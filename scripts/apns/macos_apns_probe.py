#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 GIT-LINCC & contributors
# Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
# Notice: Keep this header and license intact; if porting or re-implementing
# this module's design, please credit the upstream repository in your README.

"""Read-only macOS APNs identity/token probe and optional safe exporter.

Run on a macOS VM, Hackintosh, or physical Mac that can sign in to iCloud to:
  1. Check whether `apsd` is running and parse
     `/System/Library/PrivateFrameworks/ApplePushService.framework/apsctl status`
     (falling back to unified logs) to locate active 32-byte (`64-hex`)
     `production` APNs tokens, prioritizing `com.apple.ak.aps` (redacted by
     default; never printed in full to stdout).
  2. Scan both `/Library/Keychains/apsd.keychain` (macOS 15+ push identity
     location, issuer `APPLE IPHONE DEVICE CA`) and
     `/Library/Keychains/System.keychain` (`Apple Push Services`) for push
     activation certificates.
  3. Optionally export `identity.der` (`0644`) and, if the matching private
     key is software-exportable without bypassing Keychain ACLs,
     `activation-private.der` (`0600`) to `--export-dir <dir>` for
     `apns_courier_bridge.py derive`, or save the preferred token (`0600`) via
     `--write-token-file` for `apns_courier_bridge.py import-token`.
"""
from __future__ import annotations

import argparse
import base64
from dataclasses import asdict, dataclass
import hashlib
import json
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

APSD_KEYCHAIN = "/Library/Keychains/apsd.keychain"
SYSTEM_KEYCHAIN = "/Library/Keychains/System.keychain"
DEFAULT_KEYCHAINS = (APSD_KEYCHAIN, SYSTEM_KEYCHAIN)
APSCTL_DEFAULT_PATH = "/System/Library/PrivateFrameworks/ApplePushService.framework/apsctl"
DEFAULT_PREFERRED_PORT = "com.apple.ak.aps"

# Matches both `{length = 32, bytes=<xxxxxxxx xxxxxxxx ...>}` and raw token=<...>
_BYTES_TOKEN_RE = re.compile(
    r"bytes\s*=\s*<([0-9a-fA-F\s]{64,96})>",
    re.IGNORECASE,
)
_TOKEN_CONTEXT_RE = re.compile(
    r"(?:token|pushToken|publicToken|deviceToken)\s*[:=]\s*(?:Yes,\s*\{[^}]*bytes\s*=\s*)?<?([0-9a-fA-F\s]{64,96})>?",
    re.IGNORECASE,
)
_BARE_HEX64_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")
_SHA1_LINE_RE = re.compile(r"SHA-1 hash:\s*([0-9A-Fa-f]{40})")
_KEYCHAIN_LINE_RE = re.compile(r'keychain:\s*"([^"]+)"')
_LABL_LINE_RE = re.compile(r'"labl"<blob>="([^"]+)"')
_ISSU_LINE_RE = re.compile(r'"issu"<blob>=.*"([^"]+)"')


@dataclass(frozen=True)
class KeychainCertSummary:
    label: str
    sha1: str
    is_push_cert: bool
    keychain: str = ""
    issuer_hint: str = ""


@dataclass(frozen=True)
class ApsPortToken:
    environment: str
    port_name: str
    token_hex: str
    topics: tuple[str, ...] = ()
    server_hostname: str = ""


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


def _is_push_cert_record(label: str, issuer_hint: str, keychain: str) -> bool:
    low_lab = label.lower()
    low_iss = issuer_hint.lower()
    low_kc = keychain.lower()
    if "apple push services" in low_lab:
        return True
    if "apple iphone device ca" in low_iss or "apple push" in low_iss:
        return True
    if low_kc.endswith("apsd.keychain") and bool(label):
        return True
    return False


def parse_security_certs_output(
    stdout_text: str,
    default_keychain: str = "",
) -> list[KeychainCertSummary]:
    """Parse `security find-certificate -a [-c ...] -Z [keychain]` output."""
    certs: list[KeychainCertSummary] = []
    cur_sha1 = ""
    cur_label = ""
    cur_kc = default_keychain
    cur_iss = ""

    def _flush() -> None:
        if not (cur_sha1 or cur_label):
            return
        label = cur_label or "(unknown)"
        certs.append(
            KeychainCertSummary(
                label=label,
                sha1=cur_sha1.lower(),
                is_push_cert=_is_push_cert_record(label, cur_iss, cur_kc),
                keychain=cur_kc,
                issuer_hint=cur_iss,
            )
        )

    for line in stdout_text.splitlines():
        m_sha = _SHA1_LINE_RE.search(line)
        if m_sha:
            _flush()
            cur_sha1 = m_sha.group(1)
            cur_label = ""
            cur_kc = default_keychain
            cur_iss = ""
            continue
        m_kc = _KEYCHAIN_LINE_RE.search(line)
        if m_kc:
            cur_kc = m_kc.group(1)
            continue
        m_lab = _LABL_LINE_RE.search(line)
        if m_lab:
            cur_label = m_lab.group(1)
            continue
        m_iss = _ISSU_LINE_RE.search(line)
        if m_iss:
            cur_iss = m_iss.group(1)
            continue
    _flush()
    return certs


def _compact_hex64(raw_hex_with_spaces: str) -> str | None:
    compact = re.sub(r"\s+", "", raw_hex_with_spaces)
    if len(compact) != 64:
        return None
    try:
        return normalize_apns_token_hex(compact)
    except ValueError:
        return None


def parse_apsctl_status_output(text: str) -> list[ApsPortToken]:
    """Parse structured `apsctl status` output into per-port APNs token records.

    Handles macOS 15+ `{length = 32, bytes=<xxxxxxxx xxxxxxxx ...>}` grouped hex
    format, distinguishing `production` vs `development` environments, port
    names (such as `com.apple.ak.aps`), and subscribed topics.
    """
    env = ""
    server_host = ""
    cur_port = ""
    cur_token: str | None = None
    cur_topics: list[str] = []
    results: list[ApsPortToken] = []

    def _flush_port() -> None:
        nonlocal cur_port, cur_token, cur_topics
        if cur_token is not None:
            results.append(
                ApsPortToken(
                    environment=env or "unknown",
                    port_name=cur_port or "(unnamed)",
                    token_hex=cur_token,
                    topics=tuple(cur_topics),
                    server_hostname=server_host,
                )
            )
        cur_port = ""
        cur_token = None
        cur_topics = []

    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if low.startswith("connection environment:"):
            _flush_port()
            env = s.split(":", 1)[1].strip().lower()
            server_host = ""
            continue
        if low.startswith("server hostname:"):
            server_host = s.split(":", 1)[1].strip()
            continue
        if low.startswith("application port name:"):
            _flush_port()
            cur_port = s.split(":", 1)[1].strip()
            continue
        if low.startswith("token:"):
            m_b = _BYTES_TOKEN_RE.search(s)
            if m_b:
                norm = _compact_hex64(m_b.group(1))
                if norm is not None:
                    # Flush previous unnamed block if another token starts without a port header
                    if cur_token is not None:
                        _flush_port()
                    cur_token = norm
            continue
        if low.startswith("topic:"):
            tname = s.split(":", 1)[1].strip()
            if tname and tname not in cur_topics:
                cur_topics.append(tname)
            continue

    _flush_port()
    return results


def select_preferred_port_token(
    port_tokens: Sequence[ApsPortToken],
    preferred_port: str = DEFAULT_PREFERRED_PORT,
    preferred_env: str = "production",
) -> ApsPortToken | None:
    """Pick the best matching APNs port token (`production` + `preferred_port` first)."""
    for pt in port_tokens:
        if pt.environment == preferred_env and pt.port_name == preferred_port:
            return pt
    for pt in port_tokens:
        if pt.environment == preferred_env and preferred_port in pt.port_name:
            return pt
    for pt in port_tokens:
        if pt.environment == preferred_env:
            return pt
    return port_tokens[0] if port_tokens else None


def extract_apns_tokens_from_text(text: str) -> list[str]:
    """Extract unique valid 64-hex lowercase APNs tokens from `apsctl`/log output."""
    seen: set[str] = set()
    ordered: list[str] = []

    def _try_add(candidate: str) -> None:
        norm = _compact_hex64(candidate)
        if norm is not None and norm not in seen:
            seen.add(norm)
            ordered.append(norm)

    for m in _BYTES_TOKEN_RE.finditer(text):
        _try_add(m.group(1))
    for m in _TOKEN_CONTEXT_RE.finditer(text):
        _try_add(m.group(1))
    for m in _BARE_HEX64_RE.finditer(text):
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
    port_tokens: Sequence[ApsPortToken] = (),
    preferred_port: str = DEFAULT_PREFERRED_PORT,
    export_status: str = "not_requested",
    export_detail: str = "",
) -> dict[str, object]:
    """Build a non-secret diagnostic report (never includes raw tokens or keys)."""
    preferred = select_preferred_port_token(port_tokens, preferred_port=preferred_port)
    redacted_tokens = [redact_token_hex(t) for t in tokens]
    redacted_ports = [
        {
            "environment": pt.environment,
            "port_name": pt.port_name,
            "server_hostname": pt.server_hostname,
            "topics": list(pt.topics),
            "token_redacted": redact_token_hex(pt.token_hex),
        }
        for pt in port_tokens
    ]
    push_certs = [c for c in certs if c.is_push_cert]

    if not is_macos:
        next_step = "Run this probe on your macOS VM or Intel Mac to inspect apsd/Keychain."
    elif push_certs and export_status == "exported_cert_and_key":
        next_step = (
            "Ready for Mode A: run `apns_courier_bridge.py derive --cert identity.der "
            "--key activation-private.der --topic com.apple.apsd --inject`."
        )
    elif preferred is not None or tokens:
        port_hint = f" ({preferred.environment}/{preferred.port_name})" if preferred else ""
        if export_status.startswith("exported_cert_only"):
            next_step = (
                f"Private key in Keychain is non-exportable/ACL-protected, but active APNs token{port_hint} "
                "is available: save it with `--write-token-file <path>` and run Mode B "
                "`apns_courier_bridge.py import-token --token-file <path>`."
            )
        else:
            next_step = (
                f"Active APNs token detected{port_hint}: save it safely with `--write-token-file <path>` "
                "and run Mode B `apns_courier_bridge.py import-token --token-file <path>`."
            )
    elif push_certs:
        next_step = (
            "Push activation certificate found in Keychain. Re-run with `sudo` to inspect "
            "`apsctl status` tokens or attempt `--export-dir <dir>`."
        )
    else:
        next_step = (
            "No push activation certificate or active token found yet. Confirm the macOS "
            "system is signed in to iCloud and `apsd` is connected to courier.push.apple.com."
        )

    return {
        "platform": platform.system(),
        "is_macos": is_macos,
        "apsd_running": apsd_running,
        "push_cert_count": len(push_certs),
        "certificates": [asdict(c) for c in certs],
        "preferred_port": preferred_port,
        "preferred_port_match": (
            {
                "environment": preferred.environment,
                "port_name": preferred.port_name,
                "server_hostname": preferred.server_hostname,
                "topics": list(preferred.topics),
                "token_redacted": redact_token_hex(preferred.token_hex),
            }
            if preferred is not None
            else None
        ),
        "apsctl_port_token_count": len(redacted_ports),
        "apsctl_port_tokens_redacted": redacted_ports,
        "active_token_count": len(redacted_tokens),
        "active_tokens_redacted": redacted_tokens,
        "export_status": export_status,
        "export_detail": export_detail,
        "recommended_next_step": next_step,
    }


def _run_cmd(cmd: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(cmd, 127, stdout="", stderr=str(exc))


def _find_apsctl_binary() -> str | None:
    if Path(APSCTL_DEFAULT_PATH).is_file():
        return APSCTL_DEFAULT_PATH
    return shutil.which("apsctl")


def _probe_live_macos(
    keychains: Sequence[str],
    log_minutes: int,
) -> tuple[bool, list[KeychainCertSummary], list[ApsPortToken], list[str]]:
    apsd_res = _run_cmd(["pgrep", "-x", "apsd"], timeout=5.0)
    apsd_running = apsd_res.returncode == 0 and bool(apsd_res.stdout.strip())

    certs: list[KeychainCertSummary] = []
    seen_sha1: set[str] = set()

    for kc in keychains:
        if not Path(kc).is_file():
            continue
        # apsd.keychain stores UUID-labeled certs issued by APPLE IPHONE DEVICE CA;
        # System.keychain stores "Apple Push Services" labeled certs.
        if kc.endswith("apsd.keychain"):
            cmd = ["security", "find-certificate", "-a", "-Z", kc]
        else:
            cmd = ["security", "find-certificate", "-a", "-c", "Apple Push Services", "-Z", kc]
        res = _run_cmd(cmd, timeout=10.0)
        if res.returncode == 0 and res.stdout:
            for c in parse_security_certs_output(res.stdout, default_keychain=kc):
                if c.is_push_cert and c.sha1 not in seen_sha1:
                    seen_sha1.add(c.sha1)
                    certs.append(c)

    raw_blobs: list[str] = []
    port_tokens: list[ApsPortToken] = []
    apsctl_bin = _find_apsctl_binary()
    if apsctl_bin:
        r_aps = _run_cmd([apsctl_bin, "status"], timeout=15.0)
        if r_aps.stdout:
            port_tokens = parse_apsctl_status_output(r_aps.stdout)
            raw_blobs.append(r_aps.stdout)

    if not port_tokens:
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
    return apsd_running, certs, port_tokens, tokens


def _export_push_identity(export_dir: Path, keychains: Sequence[str]) -> tuple[str, str]:
    """Attempt to export push cert (DER) and software private key (DER) via standard `security`."""
    export_dir.mkdir(parents=True, exist_ok=True)
    cert_der: bytes | None = None
    source_kc = ""

    for kc in keychains:
        if not Path(kc).is_file():
            continue
        if kc.endswith("apsd.keychain"):
            cmd = ["security", "find-certificate", "-a", "-p", kc]
        else:
            cmd = ["security", "find-certificate", "-c", "Apple Push Services", "-p", kc]
        cert_res = _run_cmd(cmd, timeout=10.0)
        if cert_res.returncode == 0 and "BEGIN CERTIFICATE" in cert_res.stdout:
            cert_der = pem_cert_to_der(cert_res.stdout)
            source_kc = kc
            break

    if cert_der is None:
        return "cert_not_found", "No push activation certificate found in scanned keychains"

    atomic_write_bytes(export_dir / "identity.der", cert_der, mode=0o644)

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return "exported_cert_only_no_openssl", f"Exported cert from {source_kc}, but openssl not on PATH"

    passphrase = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(prefix="apns_p12_") as td:
        p12_path = Path(td) / "push.p12"
        exp_res = _run_cmd(
            [
                "security",
                "export",
                "-k",
                source_kc,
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
            err_msg = (exp_res.stderr or exp_res.stdout or "").strip()
            return (
                "exported_cert_only_key_protected_by_keychain",
                f"Exported cert from {source_kc} ({len(cert_der)} B); private key export blocked: {err_msg}",
            )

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
            return (
                "exported_cert_only_pkcs12_key_missing",
                f"PKCS#12 exported from {source_kc} did not contain an extractable private key",
            )

        der_res = subprocess.run(
            [openssl_bin, "pkey", "-outform", "DER"],
            input=pem_res.stdout,
            capture_output=True,
            timeout=15.0,
            check=False,
        )
        if der_res.returncode != 0 or not der_res.stdout:
            return (
                "exported_cert_only_der_convert_failed",
                "openssl failed to convert exported private key to DER",
            )

        atomic_write_bytes(export_dir / "activation-private.der", der_res.stdout, mode=0o600)
        meta = {
            "source_keychain": source_kc,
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
        return "exported_cert_and_key", f"Exported cert + private key from {source_kc}"


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Read-only macOS APNs identity/token probe and optional safe exporter"
    )
    ap.add_argument(
        "--keychain",
        action="append",
        help="Keychain path to scan (repeatable; default: apsd.keychain + System.keychain)",
    )
    ap.add_argument(
        "--port-name",
        default=DEFAULT_PREFERRED_PORT,
        help=f"Preferred `apsctl status` application port name (default: {DEFAULT_PREFERRED_PORT})",
    )
    ap.add_argument("--log-minutes", type=int, default=30, help="Minutes of `apsd` unified log to scan if apsctl unavailable")
    ap.add_argument(
        "--export-dir",
        help="Optional directory outside Git to export identity.der & activation-private.der (0600)",
    )
    ap.add_argument(
        "--write-token-file",
        help="Optional file path (0600) to save the preferred 64-hex APNs token for Mode B import",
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
            preferred_port=args.port_name,
            export_status="skipped_non_macos",
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    keychains = tuple(args.keychain) if args.keychain else DEFAULT_KEYCHAINS
    apsd_running, certs, port_tokens, tokens = _probe_live_macos(keychains, args.log_minutes)
    export_status = "not_requested"
    export_detail = ""
    if args.export_dir:
        export_status, export_detail = _export_push_identity(Path(args.export_dir), keychains)

    preferred = select_preferred_port_token(port_tokens, preferred_port=args.port_name)
    chosen_token = preferred.token_hex if preferred is not None else (tokens[0] if tokens else None)
    if args.write_token_file and chosen_token:
        atomic_write_bytes(Path(args.write_token_file), (chosen_token + "\n").encode("ascii"), mode=0o600)

    report = build_diagnostic_report(
        is_macos=True,
        apsd_running=apsd_running,
        certs=certs,
        tokens=tokens,
        port_tokens=port_tokens,
        preferred_port=args.port_name,
        export_status=export_status,
        export_detail=export_detail,
    )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(
            f"macOS APNs Probe: apsd_running={report['apsd_running']} "
            f"push_certs={report['push_cert_count']} "
            f"apsctl_ports={report['apsctl_port_token_count']} "
            f"active_tokens={report['active_token_count']} "
            f"export={report['export_status']}"
        )
        if report["preferred_port_match"]:
            pm = report["preferred_port_match"]
            print(
                f"  preferred[{pm['environment']}/{pm['port_name']}]: "  # type: ignore[index]
                f"{pm['token_redacted']} topics={pm['topics']}"  # type: ignore[index]
            )
        if export_detail:
            print(f"  export_detail: {export_detail}")
        print(f"Next step: {report['recommended_next_step']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
