#!/usr/bin/env python3
"""Read-only macOS APNs identity/token probe and optional safe exporter.

Run on a macOS VM, Hackintosh, or physical Mac that can sign in to iCloud to:
  1. Check whether `apsd` is running and inspect active 64-hex APNs tokens
     (redacted by default; never printed in full to stdout).
  2. Inspect System/login Keychains for `Apple Push Services` X.509
     activation certificates and check whether a software-exportable private
     key is present.
  3. Optionally export `identity.der` (`0644`) and `activation-private.der`
     (`0600`) to `--export-dir <dir>` for `apns_courier_bridge.py derive`, or
     guide the user to `apns_courier_bridge.py import-token`.
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from typing import Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
from apns_courier_bridge import atomic_write_bytes, normalize_apns_token_hex, redact_token_hex

SYSTEM_KEYCHAIN = "/Library/Keychains/System.keychain"

# Matches 64-hex APNs tokens in apsd/apsctl/unified log lines (case-insensitive)
_TOKEN_CONTEXT_RE = re.compile(
    r"(?:token|pushToken|publicToken|deviceToken)\s*[:=]\s*<?([0-9a-fA-F\s]{64,80})>?",
    re.IGNORECASE,
)
_BARE_HEX64_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")
_SHA1_LINE_RE = re.compile(r"SHA-1 hash:\s*([0-9A-Fa-f]{40})")
_LABL_LINE_RE = re.compile(r'"labl"<blob>="([^"]+)"')


@dataclass(frozen=True)
class KeychainCertSummary:
    label: str
    sha1: str
    is_push_cert: bool


def pem_cert_to_der(pem_text: str) -> bytes:
    """Extract the first X.509 CERTIFICATE PEM block as DER bytes."""
    lines = pem_text.splitlines()
    b64_chunks: list[str] = []
    inside = False
    for line in lines:
        s = line.strip()
        if s == "-----BEGIN CERTIFICATE-----":
            inside = True
            continue
        if s == "-----END CERTIFICATE-----":
            if inside:
                break
            continue
        if inside and s:
            b64_chunks.append(s)
    if not b64_chunks:
        raise ValueError("No CERTIFICATE PEM block found")
    return base64.b64decode("".join(b64_chunks), validate=True)


def parse_security_certs_output(stdout_text: str) -> list[KeychainCertSummary]:
    """Parse `security find-certificate -a -c 'Apple Push Services' -Z` output."""
    certs: list[KeychainCertSummary] = []
    cur_sha1 = ""
    cur_label = ""
    for line in stdout_text.splitlines():
        m_sha = _SHA1_LINE_RE.search(line)
        if m_sha:
            if cur_sha1 or cur_label:
                certs.append(
                    KeychainCertSummary(
                        label=cur_label or "(unknown)",
                        sha1=cur_sha1.lower(),
                        is_push_cert="apple push services" in cur_label.lower(),
                    )
                )
            cur_sha1 = m_sha.group(1)
            cur_label = ""
            continue
        m_lab = _LABL_LINE_RE.search(line)
        if m_lab:
            cur_label = m_lab.group(1)
    if cur_sha1 or cur_label:
        certs.append(
            KeychainCertSummary(
                label=cur_label or "(unknown)",
                sha1=cur_sha1.lower(),
                is_push_cert="apple push services" in cur_label.lower(),
            )
        )
    return certs


def extract_apns_tokens_from_text(text: str) -> list[str]:
    """Extract unique valid 64-hex lowercase APNs tokens from `apsctl`/log output."""
    seen: set[str] = set()
    ordered: list[str] = []

    def _try_add(candidate: str) -> None:
        compact = re.sub(r"\s+", "", candidate)
        if len(compact) != 64:
            return
        try:
            norm = normalize_apns_token_hex(compact)
        except ValueError:
            return
        if norm not in seen:
            seen.add(norm)
            ordered.append(norm)

    for m in _TOKEN_CONTEXT_RE.finditer(text):
        _try_add(m.group(1))
    for m in _BARE_HEX64_RE.finditer(text):
        # Skip obvious SHA-256 hash lines
        line_start = text.rfind("\n", 0, m.start()) + 1
        line_prefix = text[line_start : m.start()].lower()
        if "sha256" in line_prefix or "sha-256" in line_prefix or "digest" in line_prefix:
            continue
        _try_add(m.group(1))
    return ordered


def build_diagnostic_report(
    *,
    is_macos: bool,
    apsd_running: bool,
    certs: Sequence[KeychainCertSummary],
    tokens: Sequence[str],
    export_status: str = "not_requested",
) -> dict[str, object]:
    """Build a non-secret diagnostic report (never includes raw tokens or keys)."""
    redacted_tokens = [redact_token_hex(t) for t in tokens]
    push_certs = [c for c in certs if c.is_push_cert]
    if not is_macos:
        next_step = "Run this probe on your macOS VM or Intel Mac to inspect apsd/Keychain."
    elif push_certs and export_status == "exported_cert_and_key":
        next_step = (
            "Ready for Mode A: run `apns_courier_bridge.py derive --cert identity.der "
            "--key activation-private.der --topic com.apple.apsd --inject`."
        )
    elif tokens:
        next_step = (
            "Active APNs token detected: write it safely with `--write-token-file` and run "
            "Mode B `apns_courier_bridge.py import-token --token-file <file>`."
        )
    elif push_certs:
        next_step = (
            "Apple Push Services certificate found in Keychain. Re-run with `sudo` and "
            "`--export-dir <dir>` to attempt software-key export, or inspect `apsctl status`."
        )
    else:
        next_step = (
            "No Apple Push Services certificate or active token found yet. Confirm the macOS "
            "system is signed in to iCloud and `apsd` has connected to courier.push.apple.com."
        )

    return {
        "platform": platform.system(),
        "is_macos": is_macos,
        "apsd_running": apsd_running,
        "push_cert_count": len(push_certs),
        "certificates": [asdict(c) for c in certs],
        "active_token_count": len(redacted_tokens),
        "active_tokens_redacted": redacted_tokens,
        "export_status": export_status,
        "recommended_next_step": next_step,
    }


def _run_cmd(cmd: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(cmd, 127, stdout="", stderr=str(exc))


def _probe_live_macos(log_minutes: int) -> tuple[bool, list[KeychainCertSummary], list[str]]:
    apsd_res = _run_cmd(["pgrep", "-x", "apsd"], timeout=5.0)
    apsd_running = apsd_res.returncode == 0 and bool(apsd_res.stdout.strip())

    certs: list[KeychainCertSummary] = []
    for kc_args in ([SYSTEM_KEYCHAIN], []):
        res = _run_cmd(
            ["security", "find-certificate", "-a", "-c", "Apple Push Services", "-Z"] + kc_args,
            timeout=10.0,
        )
        if res.returncode == 0 and res.stdout:
            for c in parse_security_certs_output(res.stdout):
                if all(existing.sha1 != c.sha1 for existing in certs):
                    certs.append(c)

    raw_blobs: list[str] = []
    apsctl_bin = shutil.which("apsctl")
    if apsctl_bin:
        r_aps = _run_cmd([apsctl_bin, "status"], timeout=10.0)
        if r_aps.stdout:
            raw_blobs.append(r_aps.stdout)
    r_log = _run_cmd(
        [
            "log",
            "show",
            "--last",
            f"{max(1, int(log_minutes))}m",
            "--style",
            "compact",
            "--predicate",
            'process == "apsd" AND (eventMessage CONTAINS[c] "token")',
        ],
        timeout=20.0,
    )
    if r_log.stdout:
        raw_blobs.append(r_log.stdout)

    tokens = extract_apns_tokens_from_text("\n".join(raw_blobs))
    return apsd_running, certs, tokens


def _export_push_identity(export_dir: Path, keychain: str) -> str:
    """Attempt to export Apple Push Services cert (DER) and software private key (DER)."""
    export_dir.mkdir(parents=True, exist_ok=True)
    cert_res = _run_cmd(
        ["security", "find-certificate", "-c", "Apple Push Services", "-p", keychain],
        timeout=10.0,
    )
    if cert_res.returncode != 0 or "BEGIN CERTIFICATE" not in cert_res.stdout:
        return "cert_not_found"

    cert_der = pem_cert_to_der(cert_res.stdout)
    atomic_write_bytes(export_dir / "identity.der", cert_der, mode=0o644)

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return "exported_cert_only_no_openssl"

    passphrase = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="apns_p12_") as td:
        p12_path = Path(td) / "push.p12"
        exp_res = _run_cmd(
            [
                "security",
                "export",
                "-k",
                keychain,
                "-t",
                "identities",
                "-f",
                "pkcs12",
                "-P",
                passphrase,
                "-o",
                str(p12_path),
            ],
            timeout=20.0,
        )
        if exp_res.returncode != 0 or not p12_path.is_file():
            return "exported_cert_only_key_non_exportable_or_permission_denied"

        pem_res = subprocess.run(
            [
                openssl_bin,
                "pkcs12",
                "-in",
                str(p12_path),
                "-nocerts",
                "-nodes",
                "-passin",
                f"pass:{passphrase}",
            ],
            capture_output=True,
            timeout=15.0,
            check=False,
        )
        if pem_res.returncode != 0 or b"PRIVATE KEY" not in pem_res.stdout:
            return "exported_cert_only_pkcs12_key_missing"

        der_res = subprocess.run(
            [openssl_bin, "pkey", "-outform", "DER"],
            input=pem_res.stdout,
            capture_output=True,
            timeout=15.0,
            check=False,
        )
        if der_res.returncode != 0 or not der_res.stdout:
            return "exported_cert_only_der_convert_failed"

        atomic_write_bytes(export_dir / "activation-private.der", der_res.stdout, mode=0o600)
        meta = {
            "cert_bytes": len(cert_der),
            "cert_sha256": hashlib.sha256(cert_der).hexdigest(),
            "key_bytes": len(der_res.stdout),
            "key_sha256": hashlib.sha256(der_res.stdout).hexdigest(),
        }
        atomic_write_bytes(
            export_dir / "export_metadata.json",
            (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            mode=0o644,
        )
        return "exported_cert_and_key"


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Read-only macOS APNs identity/token probe and optional safe exporter"
    )
    ap.add_argument("--keychain", default=SYSTEM_KEYCHAIN, help=f"Keychain path (default: {SYSTEM_KEYCHAIN})")
    ap.add_argument("--log-minutes", type=int, default=30, help="Minutes of `apsd` unified log to scan")
    ap.add_argument(
        "--export-dir",
        help="Optional directory outside Git to export identity.der & activation-private.der (0600)",
    )
    ap.add_argument(
        "--write-token-file",
        help="Optional file path (0600) to save the first detected 64-hex APNs token for Mode B import",
    )
    ap.add_argument("--json", action="store_true", help="Output report as JSON")
    args = ap.parse_args(list(argv) if argv is not None else None)

    is_macos = platform.system() == "Darwin"
    if not is_macos:
        report = build_diagnostic_report(
            is_macos=False,
            apsd_running=False,
            certs=[],
            tokens=[],
            export_status="skipped_non_macos",
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    apsd_running, certs, tokens = _probe_live_macos(args.log_minutes)
    export_status = "not_requested"
    if args.export_dir:
        export_status = _export_push_identity(Path(args.export_dir), args.keychain)
    if args.write_token_file and tokens:
        atomic_write_bytes(Path(args.write_token_file), (tokens[0] + "\n").encode("ascii"), mode=0o600)

    report = build_diagnostic_report(
        is_macos=True,
        apsd_running=apsd_running,
        certs=certs,
        tokens=tokens,
        export_status=export_status,
    )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"macOS APNs Probe: apsd_running={report['apsd_running']} "
              f"push_certs={report['push_cert_count']} active_tokens={report['active_token_count']} "
              f"export={report['export_status']}")
        for idx, tok_s in enumerate(report["active_tokens_redacted"]):  # type: ignore[arg-type]
            print(f"  token[{idx}]: {tok_s}")
        print(f"Next step: {report['recommended_next_step']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
