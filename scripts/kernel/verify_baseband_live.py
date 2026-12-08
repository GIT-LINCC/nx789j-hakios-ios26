#!/usr/bin/env python3
"""Zero-write readonly live, time-series, COM6 serial, diff, signed bundle & trend verifier for NX789J Cellular Baseband (Wave 6-15).

Strictly READ-ONLY: NEVER writes any sysctl, NEVER touches LUN 5 (/dev/block/sdf),
boot_b/vendor_boot_b, or flashes/reboots the device. Zero PII (enforces strict
fail-closed rejection if any IMEI/ICCID/IMSI/MSISDN/USIM-AID token appears,
while calibrating out benign real-device COM6 nanosecond timestamps & counters).

Validates:
  - hw.nx789j_bb_qmi_stats: svc(...), ms(...), ims(...), a1pt(...), dsds(...), wk(...)
  - hw.nx789j_ipa_stats: en/st/ver/qmap/smmu/qmi/tx/rx/pdp/pdp1/gsi_irq/pdp1_gap/w6/w7/w8
  - Optional hw.nx789j_bb_stats & runtime policy sysctls (dsds_policy, irq_coalesce, ul_batch)
  - Multi-sample time-series invariants (nx789j.baseband.series.v1)
  - COM6 boot & dataplane serial log replay audit (nx789j.baseband.serial.v1)
  - Cross-wave regression comparator --compare BASE CUR (nx789j.baseband.diff.v1)
  - Self-contained tamper-evident bundles --export-bundle/--verify-bundle & bundle-all CI (nx789j.baseband.bundle_verify.v1)
  - Multi-wave read-only evolution ledger --trend & trend-all (nx789j.baseband.trend.v1)
  - Real scripts/host/hot.py transport (raw-bytes OP_SYSCTL + run /var/jb/usr/bin/sh -c PATH fallback + --com7-retries)
  - Zero-dependency offline HTML (--report-html) & Markdown (--report-md) morning diagnostic
    dashboards with inline SVG charts, strict html.escape XSS safety & pure LF.

Exit codes:
  0 = PASS (all invariants & requested profile satisfied)
  2 = FAIL (schema, safety, zero-PII, series, serial, diff/trend regression, tamper, or profile violation)
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import io
import ipaddress
import json
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

VERIFY_SCHEMA = "nx789j.baseband.verify.v1"
SERIES_SCHEMA = "nx789j.baseband.series.v1"
SERIAL_SCHEMA = "nx789j.baseband.serial.v1"
DIFF_SCHEMA = "nx789j.baseband.diff.v1"
BUNDLE_SCHEMA = "nx789j.baseband.bundle.v1"
BUNDLE_VERIFY_SCHEMA = "nx789j.baseband.bundle_verify.v1"
TREND_SCHEMA = "nx789j.baseband.trend.v1"
CELLULAR_E2E_SCHEMA = "nx789j.baseband.cellular_e2e.v1"

DEFAULT_E2E_TARGETS_V4 = ("223.5.5.5", "119.29.29.29")
DEFAULT_E2E_TARGETS_V6 = ("2400:3200::1",)
DEFAULT_E2E_TCP_TARGETS_V4: tuple[tuple[str, int], ...] = (
    ("223.5.5.5", 443),
    ("223.6.6.6", 443),
    ("114.114.114.114", 53),
    ("1.1.1.1", 443),
)
DEFAULT_E2E_TCP_TARGETS_V6: tuple[tuple[str, int], ...] = (
    ("2400:3200::1", 443),
    ("2400:3200:baba::1", 443),
    ("2606:4700:4700::1111", 443),
)
DARWIN_IP_BOUND_IF = 25      # XNU-12377 bsd/netinet/in.h:443
DARWIN_IPV6_BOUND_IF = 125   # XNU-12377 bsd/netinet6/in6.h:644
VALID_E2E_PROBE_METHODS = ("auto", "ping", "python3", "curl", "ssh")
E2E_ALLOWED_PING_BINS = frozenset({"/sbin/ping", "/var/jb/sbin/ping", "/var/jb/usr/bin/ping", "/usr/sbin/ping"})
E2E_ALLOWED_PING6_BINS = frozenset({"/sbin/ping6", "/var/jb/sbin/ping6", "/var/jb/usr/bin/ping6", "/usr/sbin/ping6"})
E2E_ALLOWED_PYTHON_BINS = frozenset({"/var/jb/usr/bin/python3", "/usr/bin/python3", "/var/jb/usr/local/bin/python3"})
E2E_ALLOWED_CURL_BINS = frozenset({"/var/jb/usr/bin/curl", "/usr/bin/curl", "/var/jb/usr/local/bin/curl"})
E2E_ALLOWED_SSH_BINS = frozenset({"/var/jb/usr/bin/ssh", "/usr/bin/ssh", "/var/jb/usr/local/bin/ssh"})
E2E_ALLOWED_SH_BINS = frozenset({"/var/jb/usr/bin/sh", "/var/jb/bin/sh", "/bin/sh"})
E2E_TOOL_DISCOVERY_SH = (
    "export PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/bin:/usr/sbin:/sbin:/usr/bin:/bin; "
    'for b in ping ping6 python3 curl ssh date; do '
    'p=$(command -v "$b" 2>/dev/null || true); '
    '[ -n "$p" ] && echo "TOOL:$b=$p"; '
    "done; "
    'echo "DATE_MS=$(date +%s%3N 2>/dev/null || true)"'
)
E2E_ALLOWED_SYSCTL_KEYS = frozenset(
    {
        "hw.nx789j_bb_stats",
        "hw.nx789j_bb_qmi_stats",
        "hw.nx789j_ipa_stats",
        "hw.nx789j_bb_radio_stats",
        "hw.nx789j_bb_dsds_policy",
        "hw.nx789j_ipa_irq_coalesce",
        "hw.nx789j_ipa_ul_batch",
        "hw.nx789j_mpss_m1",
        "hw.nx789j_mpss_m2",
        "hw.nx789j_mpss_verify_efs",
        "kern.hakios_bb_efs.status",
    }
)
E2E_INT_SYSCTL_KEYS = frozenset(
    {
        "hw.nx789j_bb_dsds_policy",
        "hw.nx789j_ipa_irq_coalesce",
        "hw.nx789j_ipa_ul_batch",
        "hw.nx789j_mpss_verify_efs",
    }
)
E2E_ALLOWED_IFACES = frozenset(
    {
        "-l",
        "pdp_ip0",
        "pdp_ip1",
        "en0",
        "ipsec0",
        "ipsec1",
        "ipsec2",
        "ipsec3",
        "ipsec4",
        "ipsec5",
        "ipsec6",
        "ipsec7",
    }
)
PII_MSISDN_RE = re.compile(r"(?<![0-9A-Za-z._:/-])(?:\+?86[-\s]?)?1[3-9]\d{9}(?![0-9A-Za-z._:/-])")
PII_PHONE_KEY_RE = re.compile(r"\b(?:phone|phone_number|tel|mobile_num|subscriber)\s*[:=]\s*\+?\d{7,15}\b", re.IGNORECASE)
IPV4_LITERAL_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
IPV6_LITERAL_RE = re.compile(r"^[0-9a-fA-F:]{2,45}$")

DEFAULT_HOT_PY = "scripts/host/hot.py"
READONLY_PATH_EXPORT = (
    "export PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/bin:/usr/sbin:/sbin:/usr/bin:/bin; "
)

CORE_SYSCTL_KEYS = (
    "hw.nx789j_bb_stats",
    "hw.nx789j_bb_qmi_stats",
    "hw.nx789j_ipa_stats",
)
INT_SYSCTL_KEYS = frozenset(
    {
        "hw.nx789j_bb_dsds_policy",
        "hw.nx789j_ipa_irq_coalesce",
        "hw.nx789j_ipa_ul_batch",
    }
)

ALLOWED_SYSCTL_KEYS = frozenset(
    {
        "hw.nx789j_bb_stats",
        "hw.nx789j_bb_qmi_stats",
        "hw.nx789j_ipa_stats",
        "hw.nx789j_bb_dsds_policy",
        "hw.nx789j_ipa_irq_coalesce",
        "hw.nx789j_ipa_ul_batch",
    }
)

READONLY_SYSCTL_CMD = (
    "sysctl hw.nx789j_bb_stats hw.nx789j_bb_qmi_stats hw.nx789j_ipa_stats "
    "hw.nx789j_bb_dsds_policy hw.nx789j_ipa_irq_coalesce hw.nx789j_ipa_ul_batch"
)

VALID_COM7_PORT_RE = re.compile(
    r"^(?:COM\d{1,3}(?:_MOCK)?|/dev/(?:tty(?:USB|ACM|S)\d+|(?:tty|cu)\.[A-Za-z0-9._-]+))$",
    re.IGNORECASE,
)

VALID_PROFILES = (
    "any",
    "healthy-single-sim",
    "healthy-dual-sim",
    "volte-active",
    "bulk-5g-upload",
    "qmap-fc-backpressure",
    "dark-wake-volte",
    "boot-idle",
    "quiesced-safe",
)

IPA_STATE_NAMES: dict[int, str] = {
    0: "UNINIT",
    1: "INIT_READY",
    2: "HW_UP",
    3: "HANDSHAKE_SENT",
    4: "DATA_READY",
    5: "QUIESCED",
}

TRANSIENT_COM7_ERROR_RE = re.compile(
    r"(?:Access is denied|could not open port|PermissionError|resource busy|"
    r"Timed out waiting for HOTR|com7_hot_.*_timeout|timeout|busy|EAGAIN|EBUSY)",
    re.IGNORECASE,
)

MAX_COM7_RETRIES = 3

VALID_SERIAL_PROFILES = (
    "any",
    "clean-boot",
    "ssr-recovered",
    "volte-dsds-boot",
)

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
LUN5_SAFE_RE = re.compile(
    r"(?:zero\s+lun\s*5|lun\s*5\s+verify|lun5\s+verify|lun\s*5\s+write\s+denied|forbidden.*lun\s*5|lun5_touched\s*=\s*false)",
    re.IGNORECASE,
)
LUN5_MUTATION_RE = re.compile(
    r"(?:vnop_write[^\n]*(?:/dev/block/sdf|modemst[12]|fsg|fsc|lun\s*5)|"
    r"\bwrite[^\n]*(?:/dev/block/sdf|modemst[12]|fsg|fsc)|"
    r"dd\s+[^\n]*of=/dev/block/sdf|"
    r"lun\s*5[^\n]*(?:mutat|corrupt|written|dirty))",
    re.IGNORECASE,
)
BB_PANIC_RE = re.compile(
    r"panic\(cpu[^\n]*(?:hakios_ipa|HakiosBaseband|hakios_bb_qmux|hakios_nx789j_modem)",
    re.IGNORECASE,
)

# Unconditional PII checks (ZERO exemptions — reject even inside timestamps/logs)
PII_KEY_RE = re.compile(
    r"\b(?:imei|imeisv|iccid|imsi|msisdn|subscriber_id|usim_aid)\s*[:=]",
    re.IGNORECASE,
)
PII_USIM_AID_RE = re.compile(
    r"(?<![0-9A-Fa-f])a0000000(?:87|09|03|04|01|00)[0-9a-fA-F]{6,}(?![0-9A-Fa-f])",
    re.IGNORECASE,
)

# Benign COM6 timestamp / kernel counter / uint64-max scrubber (ONLY applied before unlabeled digit scans)
BENIGN_TIMESTAMP_TOKEN_RE = re.compile(
    r"\[\s*\d{1,20}(?:\.\d{1,15})?\s*\]"
    r"|\b20\d{2}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
    r"|\b\d+\.\d{1,20}\b"
    r"|\b(?:ts|time|t|ns|nsec|us|usec|ms|msec|uptime|uptime_ns|uptime_us|"
    r"mach_time|abs_time|deadline|ticks|cycles|cnt|count|seq|bytes|size|len|"
    r"addr|pa|va|iova|epoch_ns|mono_ns|wall_ns|boot_ns|host_ns|timestamp)\s*[:=]\s*\d{1,20}\b"
    r"|\b184467440\d{11}\b"
    r"|\b1[6-9]\d{17}\b"
    r"|\b20\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{7}\b",
    re.IGNORECASE,
)

# Unlabeled real cellular subscriber ID patterns (ITU-T E.118 ICCID / GSMA IMEI / ITU-T E.212 IMSI)
PII_ICCID_RE = re.compile(r"(?<![0-9A-Fa-fxX.])89\d{16,18}(?![0-9A-Fa-f])")
PII_IMEI_RE = re.compile(r"(?<![0-9A-Fa-fxX.])(?:01|35|86|99)\d{13}(?![0-9A-Fa-f])")
PII_IMSI_RE = re.compile(
    r"(?<![0-9A-Fa-fxX.])(?:460|461|310|311|312|313|204|208|234|262|440|441|450|454|466|505|525|901|999)\d{12}(?![0-9A-Fa-f])"
)
# Backward-compatible alias for external callers inspecting PII_DIGITS_RE
PII_DIGITS_RE = re.compile(
    r"(?<![0-9A-Fa-fxX.])(?:89\d{16,18}|(?:01|35|86|99)\d{13}|"
    r"(?:460|461|310|311|312|313|204|208|234|262|440|441|450|454|466|505|525|901|999)\d{12})(?![0-9A-Fa-f])"
)

FORBIDDEN_CMD_META = (";", "|", "&", ">", "<", "`", "$(", "\n", "\r", "=")
FORBIDDEN_CMD_WORDS = frozenset(
    {
        "-w",
        "dd",
        "kill",
        "killall",
        "launchctl",
        "reboot",
        "halt",
        "shutdown",
        "nvram",
        "rm",
        "mv",
        "cp",
        "chmod",
        "chown",
        "touch",
        "tee",
        "lun5",
        "sdf",
        "modemst1",
        "modemst2",
        "fsg",
        "fsc",
    }
)

IPA_MONOTONIC_FIELDS: tuple[tuple[str, str], ...] = (
    ("traffic", "tx_pkts"),
    ("traffic", "tx_bytes"),
    ("traffic", "rx_pkts"),
    ("traffic", "rx_bytes"),
    ("pdp1", "tx_pkts"),
    ("pdp1", "rx_pkts"),
    ("w6", "db_batched_saved"),
    ("w7", "rx_batch_submits"),
    ("w7", "rx_batch_multi"),
    ("w8", "ul_batches"),
    ("w8", "ul_db_saved"),
    ("w8", "volte_imm"),
)

QMI_MONOTONIC_FIELDS: tuple[tuple[str, str], ...] = (
    ("dsds", "auto_4b_triggers"),
    ("wk", "voice_ind_cnt"),
    ("wk", "wms_ind_cnt"),
    ("wk", "dark_voice_wakes"),
)


def sanitize_serial_text(raw_text: str) -> str:
    """Strip ANSI CSI/OSC escapes, NUL bytes & control chars while normalizing pure LF."""
    s = ANSI_ESCAPE_RE.sub("", raw_text)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    return CTRL_CHARS_RE.sub("", s)


def assert_valid_com7_port(port: str) -> None:
    """Fail-closed validation preventing shell metacharacters or unsafe paths in --com7 port."""
    if not isinstance(port, str) or not VALID_COM7_PORT_RE.match(port.strip()):
        raise ValueError(f"readonly_guard_rejected: invalid_com7_port({port!r})")


def assert_readonly_command(cmd: str) -> None:
    """Fail-closed whitelist guard ensuring COM7 telemetry capture can NEVER mutate device state."""
    if not isinstance(cmd, str) or not cmd.strip():
        raise ValueError("readonly_guard_rejected: empty_command")
    for meta in FORBIDDEN_CMD_META:
        if meta in cmd:
            raise ValueError(f"readonly_guard_rejected: forbidden_shell_token({meta!r})")
    low = cmd.lower()
    if "/dev/block/sdf" in low or "boot_b" in low or "vendor_boot_b" in low:
        raise ValueError("readonly_guard_rejected: forbidden_partition_path")
    tokens = shlex.split(cmd)
    if len(tokens) < 2 or tokens[0] != "sysctl":
        raise ValueError("readonly_guard_rejected: only_readonly_sysctl_allowed")
    for tok in tokens[1:]:
        if tok.lower() in FORBIDDEN_CMD_WORDS or tok.startswith("-"):
            raise ValueError(f"readonly_guard_rejected: forbidden_flag_or_word({tok})")
        if tok not in ALLOWED_SYSCTL_KEYS:
            raise ValueError(f"readonly_guard_rejected: non_allowlisted_sysctl({tok})")


def check_zero_pii(raw_text: str) -> list[str]:
    """Fail-closed zero-PII guard calibrated against real COM6 timestamps without weakening IMEI/IMSI/ICCID/AID."""
    errs: list[str] = []
    clean = sanitize_serial_text(raw_text)
    if PII_KEY_RE.search(clean):
        errs.append("pii_leak_forbidden_key_token")
    if PII_USIM_AID_RE.search(clean):
        errs.append("pii_leak_usim_aid_hex")
    scrubbed = BENIGN_TIMESTAMP_TOKEN_RE.sub(" ", clean)
    if PII_ICCID_RE.search(scrubbed) or PII_IMEI_RE.search(scrubbed) or PII_IMSI_RE.search(scrubbed):
        errs.append("pii_leak_suspected_imei_imsi_or_iccid_digits")
    return errs


def check_zero_pii_e2e(raw_text: str) -> list[str]:
    """Strict zero-PII guard for cellular E2E outputs (also rejects phone numbers / MSISDN)."""
    errs = check_zero_pii(raw_text)
    clean = sanitize_serial_text(raw_text)
    scrubbed = BENIGN_TIMESTAMP_TOKEN_RE.sub(" ", clean)
    if PII_PHONE_KEY_RE.search(clean) or PII_MSISDN_RE.search(scrubbed):
        errs.append("pii_leak_msisdn_or_phone_number")
    return errs


def scrub_cellular_pii(raw_text: str) -> tuple[str, int]:
    """Redact any subscriber PII (IMEI/IMSI/ICCID/USIM-AID/MSISDN/phone) before E2E parsing/reporting."""
    clean = sanitize_serial_text(raw_text)
    total = 0
    for pat, repl in (
        (PII_KEY_RE, "[REDACTED_KEY]="),
        (PII_PHONE_KEY_RE, "[REDACTED_PHONE]"),
        (PII_USIM_AID_RE, "[REDACTED_AID]"),
        (PII_ICCID_RE, "[REDACTED_ICCID]"),
        (PII_IMEI_RE, "[REDACTED_IMEI]"),
        (PII_IMSI_RE, "[REDACTED_IMSI]"),
        (PII_MSISDN_RE, "[REDACTED_MSISDN]"),
    ):
        clean, n = pat.subn(repl, clean)
        total += n
    return clean, total


def assert_cellular_e2e_target(target: str) -> int:
    """Validate E2E probe target is a strict public routable IPv4 or IPv6 literal (zero LAN/loopback/link-local). Returns 4 or 6."""
    if not isinstance(target, str):
        raise ValueError("cellular_e2e_guard_rejected: target_not_string")
    t = target.strip()
    if not t or any(c.isspace() for c in t) or any(m in t for m in FORBIDDEN_CMD_META):
        raise ValueError(f"cellular_e2e_guard_rejected: unsafe_target({t!r})")
    try:
        ip = ipaddress.ip_address(t)
    except ValueError as exc:
        raise ValueError(f"cellular_e2e_guard_rejected: invalid_ip_literal_target({t!r})") from exc
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise ValueError(f"cellular_e2e_guard_rejected: non_global_target({t!r})")
    return int(ip.version)


def _validate_e2e_bind_ip(bind_ip: str, fam: int) -> str:
    """Validate optional local source IP of pdp_ip0 (carrier CGNAT/private allowed, zero shell meta)."""
    s = bind_ip.strip()
    if not s or any(c.isspace() for c in s) or any(m in s for m in FORBIDDEN_CMD_META):
        raise ValueError(f"cellular_e2e_guard_rejected: unsafe_bind_ip({bind_ip!r})")
    try:
        ip = ipaddress.ip_address(s)
    except ValueError as exc:
        raise ValueError(f"cellular_e2e_guard_rejected: invalid_bind_ip({bind_ip!r})") from exc
    if int(ip.version) != fam or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        raise ValueError(f"cellular_e2e_guard_rejected: mismatched_or_loopback_bind_ip({bind_ip!r})")
    return str(ip)


def _validate_e2e_tcp_port(port: int) -> int:
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise ValueError(f"cellular_e2e_guard_rejected: invalid_tcp_port({port!r})")
    return port


def build_e2e_python_probe_code(target: str, port: int, fam: int, count: int) -> str:
    """Build canonical strictly read-only inline Python 3 IP_BOUND_IF (25) / IPV6_BOUND_IF (125) TCP RTT probe."""
    t_fam = assert_cellular_e2e_target(target)
    if t_fam != fam or fam not in (4, 6):
        raise ValueError(f"cellular_e2e_guard_rejected: python_probe_fam_mismatch({target!r},{fam})")
    p = _validate_e2e_tcp_port(port)
    if not (1 <= count <= 10):
        raise ValueError(f"cellular_e2e_guard_rejected: python_probe_count_bounds({count})")
    return (
        "import ctypes,socket,struct,time;"
        f"fam={fam};tgt={target!r};port={p};cnt={count};"
        "idx=(socket.if_nametoindex('pdp_ip0') if hasattr(socket,'if_nametoindex') else int(ctypes.CDLL(None).if_nametoindex(b'pdp_ip0')));"
        "assert idx>0,'pdp_ip0_idx_zero';"
        "af=socket.AF_INET6 if fam==6 else socket.AF_INET;"
        "lvl=socket.IPPROTO_IPV6 if fam==6 else socket.IPPROTO_IP;"
        f"opt={DARWIN_IPV6_BOUND_IF} if fam==6 else {DARWIN_IP_BOUND_IF};"
        "rtts=[]\n"
        "for _ in range(cnt):\n"
        " s=socket.socket(af,socket.SOCK_STREAM)\n"
        " try:\n"
        "  s.setsockopt(lvl,opt,struct.pack('I',idx));s.settimeout(2.0);t0=time.monotonic();s.connect((tgt,port));rtts.append((time.monotonic()-t0)*1000.0)\n"
        " except Exception:\n"
        "  pass\n"
        " finally:\n"
        "  s.close()\n"
        "rx=len(rtts);loss=round(100.0*(cnt-rx)/cnt,2);"
        "mn=round(min(rtts),2) if rtts else -1;av=round(sum(rtts)/rx,2) if rtts else -1;mx=round(max(rtts),2) if rtts else -1;"
        "print(f'CELL_PROBE method=python3_ip_bound_if target={tgt} port={port} tx={cnt} rx={rx} loss_pct={loss} rtt_min_ms={mn} rtt_avg_ms={av} rtt_max_ms={mx}')"
    )


def build_e2e_curl_argv(curl_bin: str, target: str, port: int, fam: int) -> list[str]:
    """Build canonical strictly read-only curl --interface pdp_ip0 TCP connect RTT argv."""
    if curl_bin not in E2E_ALLOWED_CURL_BINS:
        raise ValueError(f"cellular_e2e_guard_rejected: non_allowlisted_curl({curl_bin!r})")
    t_fam = assert_cellular_e2e_target(target)
    if t_fam != fam or fam not in (4, 6):
        raise ValueError(f"cellular_e2e_guard_rejected: curl_fam_mismatch({target!r},{fam})")
    p = _validate_e2e_tcp_port(port)
    scheme = "https" if p == 443 else "http"
    host_tok = f"[{target}]" if fam == 6 else target
    url = f"{scheme}://{host_tok}:{p}/"
    return [
        curl_bin,
        "--interface",
        "pdp_ip0",
        "-6" if fam == 6 else "-4",
        "-sS",
        "-k",
        "-o",
        "/dev/null",
        "--connect-timeout",
        "2",
        "--max-time",
        "3",
        "-w",
        "CURL_CONNECT_S:%{time_connect}\n",
        url,
    ]


def build_e2e_ssh_probe_sh(
    ssh_bin: str,
    target: str,
    port: int,
    fam: int,
    count: int,
    bind_ip: str | None = None,
    date_ms_ok: bool = True,
) -> str:
    """Build canonical pure-POSIX dash OpenSSH -b/-B pdp_ip0 1-RTT TCP connect probe (zero ~/.ssh writes, zero bashisms)."""
    if ssh_bin not in E2E_ALLOWED_SSH_BINS:
        raise ValueError(f"cellular_e2e_guard_rejected: non_allowlisted_ssh({ssh_bin!r})")
    t_fam = assert_cellular_e2e_target(target)
    if t_fam != fam or fam not in (4, 6):
        raise ValueError(f"cellular_e2e_guard_rejected: ssh_fam_mismatch({target!r},{fam})")
    p = _validate_e2e_tcp_port(port)
    if not (1 <= count <= 10):
        raise ValueError(f"cellular_e2e_guard_rejected: ssh_count_bounds({count})")
    bind_flag = f"-b {_validate_e2e_bind_ip(bind_ip, fam)}" if bind_ip else "-B pdp_ip0"
    fam_flag = "-6" if fam == 6 else "-4"
    seq_list = " ".join(str(i) for i in range(1, count + 1))
    ssh_cmd = (
        f"{ssh_bin} -v {fam_flag} {bind_flag} -p {p} -F /dev/null "
        "-o BatchMode=yes -o ConnectTimeout=2 -o ConnectionAttempts=1 "
        "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
        "-o IdentitiesOnly=yes -o PreferredAuthentications=none "
        f"-l probe {target} 2>&1"
    )
    if date_ms_ok:
        return (
            f"{READONLY_PATH_EXPORT}"
            f"for i in {seq_list}; do "
            "t0=$(date +%s%3N); "
            f'res=$({ssh_cmd} | while IFS= read -r ln; do '
            'case "$ln" in '
            '*"Connecting to "*) t0=$(date +%s%3N);; '
            '*"Connection established."*) '
            't1=$(date +%s%3N); dt=$((t1 - t0)); [ "$dt" -lt 0 ] && dt=0; echo "OK:$dt"; exit 0;; '
            'esac; done); '
            'case "$res" in OK:*) echo "SSH_PROBE seq=$i ok=1 rtt_ms=${res#OK:}";; '
            '*) echo "SSH_PROBE seq=$i ok=0 rtt_ms=-1";; esac; '
            "done"
        )
    return (
        f"{READONLY_PATH_EXPORT}"
        f"for i in {seq_list}; do "
        f'res=$({ssh_cmd} | while IFS= read -r ln; do '
        'case "$ln" in *"Connection established."*) echo "OK"; exit 0;; esac; done); '
        'if [ "$res" = "OK" ]; then echo "SSH_PROBE seq=$i ok=1 rtt_ms=-1"; '
        'else echo "SSH_PROBE seq=$i ok=0 rtt_ms=-1"; fi; '
        "done"
    )


_E2E_PY_CODE_RE = re.compile(
    r"^import ctypes,socket,struct,time;fam=(4|6);tgt='([^']+)';port=(\d{1,5});cnt=(\d{1,2});"
)
_E2E_SSH_SH_RE = re.compile(
    r"for i in ([0-9 ]+); do (?:t0=\$\(date \+%s%3N\); )?res=\$\((/[^\s]+) -v -(4|6) (?:-b ([^\s]+)|-B pdp_ip0) -p (\d{1,5}) -F /dev/null .* -l probe ([^\s]+) 2>&1"
)


def assert_cellular_e2e_argv(argv: list[str]) -> None:
    """Fail-closed whitelist guard for --live-cellular-e2e on-device commands (zero Wi-Fi/route/LUN5 mutation)."""
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
        raise ValueError("cellular_e2e_guard_rejected: empty_or_invalid_argv")
    joined = " ".join(argv)
    low = joined.lower()
    for bad in ("/dev/block/sdf", "boot_b", "vendor_boot_b", "lun5", "modemst1", "modemst2", "fsg", "fsc"):
        if bad in low:
            raise ValueError(f"cellular_e2e_guard_rejected: forbidden_partition_token({bad})")
    prog = argv[0]

    # Canonical exact-template allowance for strictly read-only tool discovery & ssh -b/-B pdp_ip0 RTT probe
    if prog in E2E_ALLOWED_SH_BINS:
        if len(argv) != 3 or argv[1] != "-c":
            raise ValueError(f"cellular_e2e_guard_rejected: invalid_sh_argv({argv!r})")
        script = argv[2]
        if script == E2E_TOOL_DISCOVERY_SH:
            return
        m_sh = _E2E_SSH_SH_RE.search(script)
        if m_sh:
            seq_toks = m_sh.group(1).split()
            ssh_bin = m_sh.group(2)
            fam = int(m_sh.group(3))
            bind_ip = m_sh.group(4)
            port = int(m_sh.group(5))
            target = m_sh.group(6)
            cnt = len(seq_toks)
            date_ms = "t0=$(date +%s%3N);" in script
            expected = build_e2e_ssh_probe_sh(ssh_bin, target, port, fam, cnt, bind_ip=bind_ip, date_ms_ok=date_ms)
            if script == expected:
                return
        raise ValueError("cellular_e2e_guard_rejected: non_canonical_sh_script")

    # Canonical exact-template allowance for strictly read-only python3 IP_BOUND_IF (25) / IPV6_BOUND_IF (125) probe
    if prog in E2E_ALLOWED_PYTHON_BINS:
        if len(argv) != 3 or argv[1] != "-c":
            raise ValueError(f"cellular_e2e_guard_rejected: invalid_python_argv({argv!r})")
        code = argv[2]
        m_py = _E2E_PY_CODE_RE.match(code)
        if m_py:
            fam = int(m_py.group(1))
            target = m_py.group(2)
            port = int(m_py.group(3))
            cnt = int(m_py.group(4))
            if code == build_e2e_python_probe_code(target, port, fam, cnt):
                return
        raise ValueError("cellular_e2e_guard_rejected: non_canonical_python_probe")

    # Canonical exact-structure allowance for strictly read-only curl --interface pdp_ip0 probe
    if prog in E2E_ALLOWED_CURL_BINS:
        if len(argv) != 15:
            raise ValueError(f"cellular_e2e_guard_rejected: invalid_curl_argv({argv!r})")
        m_url = re.fullmatch(r"(https?)://(?:\[([0-9a-fA-F:]+)\]|(\d{1,3}(?:\.\d{1,3}){3})):(\d{1,5})/", argv[14])
        if not m_url:
            raise ValueError(f"cellular_e2e_guard_rejected: unsafe_curl_url({argv[14]!r})")
        tgt = m_url.group(2) or m_url.group(3)
        port = int(m_url.group(4))
        fam = 6 if m_url.group(2) else 4
        if argv == build_e2e_curl_argv(prog, tgt, port, fam):
            return
        raise ValueError(f"cellular_e2e_guard_rejected: non_canonical_curl_argv({argv!r})")

    # All remaining commands strictly prohibit shell metacharacters
    for meta in FORBIDDEN_CMD_META:
        if meta in joined:
            raise ValueError(f"cellular_e2e_guard_rejected: forbidden_shell_meta({meta!r})")
    if prog == "/sbin/ifconfig":
        if len(argv) != 2 or argv[1] not in E2E_ALLOWED_IFACES:
            raise ValueError(f"cellular_e2e_guard_rejected: non_readonly_ifconfig({argv!r})")
        return
    if prog == "/usr/sbin/netstat":
        if argv in (["/usr/sbin/netstat", "-rn", "-f", "inet"], ["/usr/sbin/netstat", "-rn", "-f", "inet6"]):
            return
        raise ValueError(f"cellular_e2e_guard_rejected: non_readonly_netstat({argv!r})")
    if prog in E2E_ALLOWED_PING_BINS:
        # Exact form: <ping> -b pdp_ip0 -c <1..10> -i <0.2..2.0> -W <500..5000> <ipv4>
        if len(argv) != 10 or argv[1:3] != ["-b", "pdp_ip0"] or argv[3] != "-c" or argv[5] != "-i" or argv[7] != "-W":
            raise ValueError(f"cellular_e2e_guard_rejected: invalid_ping_argv({argv!r})")
        cnt = int(argv[4])
        itv = float(argv[6])
        wait_ms = int(argv[8])
        if not (1 <= cnt <= 10 and 0.2 <= itv <= 2.0 and 500 <= wait_ms <= 5000):
            raise ValueError(f"cellular_e2e_guard_rejected: ping_bounds({argv!r})")
        if assert_cellular_e2e_target(argv[9]) != 4:
            raise ValueError("cellular_e2e_guard_rejected: ping_requires_ipv4_target")
        return
    if prog in E2E_ALLOWED_PING6_BINS:
        if len(argv) != 8 or argv[1:3] != ["-b", "pdp_ip0"] or argv[3] != "-c" or argv[5] != "-i":
            raise ValueError(f"cellular_e2e_guard_rejected: invalid_ping6_argv({argv!r})")
        cnt = int(argv[4])
        itv = float(argv[6])
        if not (1 <= cnt <= 10 and 0.2 <= itv <= 2.0):
            raise ValueError(f"cellular_e2e_guard_rejected: ping6_bounds({argv!r})")
        if assert_cellular_e2e_target(argv[7]) != 6:
            raise ValueError("cellular_e2e_guard_rejected: ping6_requires_ipv6_target")
        return
    raise ValueError(f"cellular_e2e_guard_rejected: non_allowlisted_binary({prog!r})")


def parse_radio_stats(text: str) -> dict[str, Any]:
    """Parse optional Wave 18 passive zero-PII hw.nx789j_bb_radio_stats telemetry."""
    out: dict[str, Any] = {}
    m_u = re.search(r"uim\(slots=(\d+),pres=0x([0-9a-fA-F]+),ready=0x([0-9a-fA-F]+),obs=(\d+)\)", text)
    if m_u:
        out["uim"] = {
            "slots": int(m_u.group(1)),
            "present_mask": int(m_u.group(2), 16),
            "ready_mask": int(m_u.group(3), 16),
            "obs_cnt": int(m_u.group(4)),
        }
    m_s0 = re.search(r"sub0\(reg=(\d+),srv=(\d+),rat=([A-Za-z0-9_]+),endc=(\d+)/(\d+),obs=(\d+)\)", text)
    if m_s0:
        out["sub0"] = {
            "reg": int(m_s0.group(1)),
            "srv": int(m_s0.group(2)),
            "rat": m_s0.group(3),
            "endc_avail": int(m_s0.group(4)),
            "dcnr_restrict": int(m_s0.group(5)),
            "obs_cnt": int(m_s0.group(6)),
        }
    m_s1 = re.search(r"sub1\(reg=(\d+),srv=(\d+),rat=([A-Za-z0-9_]+)\)", text)
    if m_s1:
        out["sub1"] = {
            "reg": int(m_s1.group(1)),
            "srv": int(m_s1.group(2)),
            "rat": m_s1.group(3),
        }
    m_sig = re.search(r"sig\(obs=(\d+),lte=([^,]+),nr=([^,]+),bars=(\d+)\)", text)
    if m_sig:
        def _parse_sig_tuple(tok: str) -> tuple[bool, int | None, int | None, float | None]:
            if not tok.startswith("1:"):
                return False, None, None, None
            parts = tok[2:].split("/")
            if len(parts) != 3:
                return False, None, None, None
            rsrp = int(parts[0]) if re.fullmatch(r"-?\d+", parts[0]) else None
            rsrq = int(parts[1]) if re.fullmatch(r"-?\d+", parts[1]) else None
            snr = float(parts[2]) if re.fullmatch(r"-?\d+(?:\.\d+)?", parts[2]) else None
            return rsrp is not None, rsrp, rsrq, snr

        lv, l_rsrp, l_rsrq, l_snr = _parse_sig_tuple(m_sig.group(2))
        nv, n_rsrp, n_rsrq, n_snr = _parse_sig_tuple(m_sig.group(3))
        out["sig"] = {
            "obs_cnt": int(m_sig.group(1)),
            "lte_valid": lv,
            "lte_rsrp_dbm": l_rsrp,
            "lte_rsrq_db": l_rsrq,
            "lte_snr_db": l_snr,
            "nr_valid": nv,
            "nr_rsrp_dbm": n_rsrp,
            "nr_rsrq_db": n_rsrq,
            "nr_snr_db": n_snr,
            "bars": int(m_sig.group(4)),
        }
    m_wms = re.search(
        r"wms\(tx=(\d+),i13=(\d+),ok=(\d+),err=(\d+),l=0x([0-9a-fA-F]+)/(\d+)/(\d+)/(\d+)/(\d+)(?:,def=(\d+))?\)",
        text,
    )
    if m_wms:
        out["wms"] = {
            "tx_cnt": int(m_wms.group(1)),
            "tlv13_inj_cnt": int(m_wms.group(2)),
            "ok_cnt": int(m_wms.group(3)),
            "err_cnt": int(m_wms.group(4)),
            "last_err": int(m_wms.group(5), 16),
            "last_ftype": int(m_wms.group(6)),
            "last_fcause": int(m_wms.group(7)),
            "last_rp_cause": int(m_wms.group(8)),
            "last_tp_cause": int(m_wms.group(9)),
            "defer_cnt": int(m_wms.group(10)) if m_wms.group(10) is not None else 0,
        }
    return out


def parse_bb_stats(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for m in re.finditer(r"\b([a-z0-9_]+)=(-?\d+)\b", text):
        out[m.group(1)] = int(m.group(2))
    return out


def parse_qmi_stats(text: str) -> tuple[dict[str, Any], list[str]]:
    errs: list[str] = []
    parsed: dict[str, Any] = {}

    m_dsds = re.search(
        r"dsds\(p=(\d+),sim=0x([0-9a-fA-F]+)/0x([0-9a-fA-F]+),srv=(\d+)/(\d+),"
        r"tgt=0x([0-9a-fA-F]+),t=(\d+),d=(\d+),em=(\d+)\)",
        text,
    )
    if not m_dsds:
        errs.append("qmi_missing_dsds_block")
    else:
        parsed["dsds"] = {
            "policy": int(m_dsds.group(1)),
            "sim_present_mask": int(m_dsds.group(2), 16),
            "sim_absent_mask": int(m_dsds.group(3), 16),
            "sub0_srv": int(m_dsds.group(4)),
            "sub1_srv": int(m_dsds.group(5)),
            "applied_mask": int(m_dsds.group(6), 16),
            "auto_4b_triggers": int(m_dsds.group(7)),
            "call_defer_cnt": int(m_dsds.group(8)),
            "sub1_emerg_obs": int(m_dsds.group(9)),
        }

    m_wk = re.search(r"wk\(v=(\d+),s=(\d+),dv=(\d+),g=(\d+)\)", text)
    if not m_wk:
        errs.append("qmi_missing_wk_block")
    else:
        parsed["wk"] = {
            "voice_ind_cnt": int(m_wk.group(1)),
            "wms_ind_cnt": int(m_wk.group(2)),
            "dark_voice_wakes": int(m_wk.group(3)),
            "dark_voice_gap_max_ms": int(m_wk.group(4)),
        }

    m_a1 = re.search(
        r"a1pt\(tx=(\d+),ok=(\d+),er=(\d+),e4n=(\d+),e4s=(\d+),e6=(\d+),4b=(\d+)\)",
        text,
    )
    if not m_a1:
        errs.append("qmi_missing_a1pt_block")
    else:
        parsed["a1pt"] = {
            "tx": int(m_a1.group(1)),
            "ok": int(m_a1.group(2)),
            "err": int(m_a1.group(3)),
            "e4_native": int(m_a1.group(4)),
            "e4_synth": int(m_a1.group(5)),
            "e6_tx": int(m_a1.group(6)),
            "nas_004b_tx": int(m_a1.group(7)),
        }

    m_ms = re.search(r"ms\(act=(\d+) id=0x([0-9a-fA-F]+)/0x([0-9a-fA-F]+)", text)
    if not m_ms:
        errs.append("qmi_missing_ms_block")
    else:
        parsed["ms"] = {
            "act_registered": int(m_ms.group(1)),
            "iccid_valid_mask": int(m_ms.group(2), 16),
            "imsi_valid_mask": int(m_ms.group(3), 16),
        }

    return parsed, errs


def parse_ipa_stats(text: str) -> tuple[dict[str, Any], list[str]]:
    errs: list[str] = []
    parsed: dict[str, Any] = {}

    m_hdr = re.search(
        r"en=(\d+) st=(\d+) ver=0x([0-9a-fA-F]+) qmap=v(\d+) "
        r"smmu=(\d+)\(cb=(\d+),pg=(\d+)\) uc=(\d+) smp2p=(\d+)",
        text,
    )
    if not m_hdr:
        errs.append("ipa_missing_header_block")
    else:
        parsed["core"] = {
            "enabled": int(m_hdr.group(1)),
            "state": int(m_hdr.group(2)),
            "hw_ver": int(m_hdr.group(3), 16),
            "qmap_mode": int(m_hdr.group(4)),
            "smmu_ready": int(m_hdr.group(5)),
            "smmu_cb": int(m_hdr.group(6)),
            "smmu_mapped_pages": int(m_hdr.group(7)),
            "uc_ready": int(m_hdr.group(8)),
            "smp2p_ready": int(m_hdr.group(9)),
        }

    m_irq = re.search(r"irq\(g=(\d+),i=(\d+),err=0x([0-9a-fA-F]+)\)", text)
    if not m_irq:
        errs.append("ipa_missing_irq_block")
    else:
        parsed["irq"] = {
            "gsi_irqs": int(m_irq.group(1)),
            "ipa_irqs": int(m_irq.group(2)),
            "gsi_err_log": int(m_irq.group(3), 16),
        }

    m_txrx = re.search(
        r"tx\((\d+)/(\d+)B,d=(\d+)\) rx\((\d+)/(\d+)B,d=(\d+)\) ctrl\((\d+)/(\d+)\)",
        text,
    )
    if not m_txrx:
        errs.append("ipa_missing_tx_rx_block")
    else:
        parsed["traffic"] = {
            "tx_pkts": int(m_txrx.group(1)),
            "tx_bytes": int(m_txrx.group(2)),
            "tx_drops": int(m_txrx.group(3)),
            "rx_pkts": int(m_txrx.group(4)),
            "rx_bytes": int(m_txrx.group(5)),
            "rx_drops": int(m_txrx.group(6)),
            "qmap_ctrl_rx": int(m_txrx.group(7)),
            "qmap_ctrl_ack_tx": int(m_txrx.group(8)),
        }

    m_pdp = re.search(r"pdp\(v4=0x([0-9a-fA-F]+),v6=0x([0-9a-fA-F]+),mtu=(\d+)/(\d+)/(\d+)/(\d+)\)", text)
    if m_pdp:
        parsed["pdp"] = {
            "v4_mask": int(m_pdp.group(1), 16),
            "v6_mask": int(m_pdp.group(2), 16),
            "mtu": [int(m_pdp.group(i)) for i in range(3, 7)],
        }

    m_pdp1 = re.search(r"pdp1\(tx=(\d+)/(\d+)B,rx=(\d+)/(\d+)B\)", text)
    if not m_pdp1:
        errs.append("ipa_missing_pdp1_block")
    else:
        parsed["pdp1"] = {
            "tx_pkts": int(m_pdp1.group(1)),
            "tx_bytes": int(m_pdp1.group(2)),
            "rx_pkts": int(m_pdp1.group(3)),
            "rx_bytes": int(m_pdp1.group(4)),
        }

    m_girq = re.search(
        r"gsi_irq\(h=(\d+),a=(\d+),s=(\d+),sp=(\d+),un=(\d+),rec=(\d+)\) "
        r"rx_mb=(\d+) pdp1_gap\(max=(\d+),g60=(\d+)\)",
        text,
    )
    if not m_girq:
        errs.append("ipa_missing_gsi_irq_block")
    else:
        parsed["gsi_irq"] = {
            "hard_cnt": int(m_girq.group(1)),
            "attached": int(m_girq.group(2)),
            "storm": int(m_girq.group(3)),
            "spurious": int(m_girq.group(4)),
            "unarmed": int(m_girq.group(5)),
            "recoveries": int(m_girq.group(6)),
            "rx_ev_max_batch": int(m_girq.group(7)),
            "pdp1_gap_max_ms": int(m_girq.group(8)),
            "pdp1_gaps_gt60ms": int(m_girq.group(9)),
        }

    m_w6 = re.search(r"w6\(db=(\d+),mc=(\d+)/(\d+),csk=(\d+),ew=(\d+)\)", text)
    if not m_w6:
        errs.append("ipa_missing_w6_block")
    else:
        parsed["w6"] = {
            "db_batched_saved": int(m_w6.group(1)),
            "rx_mbuf_hits": int(m_w6.group(2)),
            "rx_mbuf_misses": int(m_w6.group(3)),
            "coalesce_skips": int(m_w6.group(4)),
            "enobufs_wakes": int(m_w6.group(5)),
        }

    m_w7 = re.search(
        r"w7\(b=(\d+)/(\d+)/(\d+),fc=(\d+)/(\d+)/(\d+),wm=(\d+),p1w=(\d+)/(\d+)/(\d+)\)",
        text,
    )
    if not m_w7:
        errs.append("ipa_missing_w7_block")
    else:
        parsed["w7"] = {
            "rx_batch_submits": int(m_w7.group(1)),
            "rx_batch_multi": int(m_w7.group(2)),
            "rx_batch_max_pkts": int(m_w7.group(3)),
            "fc_disable_rx": int(m_w7.group(4)),
            "fc_enable_rx": int(m_w7.group(5)),
            "fc_drops": int(m_w7.group(6)),
            "wm_throttles": int(m_w7.group(7)),
            "pdp1_wakes": int(m_w7.group(8)),
            "pdp1_wake_sig": int(m_w7.group(9)),
            "pdp1_wake_lat_max_ms": int(m_w7.group(10)),
        }

    m_w8 = re.search(r"w8\(ub=(\d+)/(\d+)/(\d+),vi=(\d+)\)", text)
    if not m_w8:
        errs.append("ipa_missing_w8_block")
    else:
        parsed["w8"] = {
            "ul_batches": int(m_w8.group(1)),
            "ul_db_saved": int(m_w8.group(2)),
            "ul_max_batch": int(m_w8.group(3)),
            "volte_imm": int(m_w8.group(4)),
        }

    m_w9 = re.search(r"w9\(rtp=(\d+),sig=(\d+),sgap=(\d+),p1imm=(\d+)\)", text)
    if m_w9:
        parsed["w9"] = {
            "pdp1_rtp_rx_pkts": int(m_w9.group(1)),
            "pdp1_sig_rx_pkts": int(m_w9.group(2)),
            "pdp1_sig_max_gap_ms": int(m_w9.group(3)),
            "pdp1_rx_imm_flushes": int(m_w9.group(4)),
        }

    m_w10 = re.search(r"w10\(rd=(\d+),drp=(\d+)/(\d+)/(\d+)/(\d+)\)", text)
    if m_w10:
        parsed["w10"] = {
            "gsi_irq_redrain_hits": int(m_w10.group(1)),
            "rx_drop_pdp_down": int(m_w10.group(2)),
            "rx_drop_qmap": int(m_w10.group(3)),
            "rx_drop_bad_ev": int(m_w10.group(4)),
            "rx_drop_mbuf": int(m_w10.group(5)),
        }

    m_w11 = re.search(r"w11\(ur=(\d+),pp=(\d+)\)", text)
    if m_w11:
        parsed["w11"] = {
            "tx_ul_reclaim_inline": int(m_w11.group(1)),
            "rx_pdp1_preempts": int(m_w11.group(2)),
        }

    return parsed, errs


def evaluate_snapshot(
    qmi_text: str | None,
    ipa_text: str | None,
    bb_text: str | None = None,
    expect_profile: str = "any",
    ipa_only: bool = False,
    policy_sysctls: dict[str, int] | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []

    raw_all = "\n".join(x for x in (bb_text, qmi_text, ipa_text) if x)
    errors.extend(check_zero_pii(raw_all))

    qmi_parsed: dict[str, Any] = {}
    ipa_parsed: dict[str, Any] = {}
    bb_parsed: dict[str, int] = {}

    if bb_text:
        bb_parsed = parse_bb_stats(bb_text)
        if bb_parsed.get("in_reset", 0) != 0:
            warnings.append("baseband_currently_in_reset")

    if not ipa_only:
        if not qmi_text:
            errors.append("missing_hw_nx789j_bb_qmi_stats")
        else:
            qmi_parsed, qerrs = parse_qmi_stats(qmi_text)
            errors.extend(qerrs)

    if not ipa_text:
        errors.append("missing_hw_nx789j_ipa_stats")
    else:
        ipa_parsed, ierrs = parse_ipa_stats(ipa_text)
        errors.extend(ierrs)

    core = ipa_parsed.get("core", {})
    irq = ipa_parsed.get("irq", {})
    girq = ipa_parsed.get("gsi_irq", {})
    traffic = ipa_parsed.get("traffic", {})
    w7 = ipa_parsed.get("w7", {})
    w8 = ipa_parsed.get("w8", {})
    w9 = ipa_parsed.get("w9", {})
    pdp1 = ipa_parsed.get("pdp1", {})
    wk_pre = qmi_parsed.get("wk", {})

    if core:
        core["state_name"] = IPA_STATE_NAMES.get(core["state"], f"UNKNOWN_{core['state']}")

    hw_fault_clean = (
        (not irq or irq["gsi_err_log"] == 0)
        and (not girq or girq["storm"] == 0)
    )
    is_clean_disabled = bool(core) and core["enabled"] == 0 and core["state"] in (0, 1) and hw_fault_clean
    is_clean_quiesced = bool(core) and core["enabled"] == 1 and core["state"] == 5 and hw_fault_clean
    is_clean_booting = bool(core) and core["enabled"] == 1 and core["state"] in (1, 2, 3) and hw_fault_clean

    if irq and irq["gsi_err_log"] != 0:
        errors.append(f"ipa_gsi_err_log_nonzero(0x{irq['gsi_err_log']:x})")
    if girq:
        if girq["storm"] != 0:
            errors.append("gsi_irq_storm_guard_tripped")
        if girq["pdp1_gaps_gt60ms"] > 0:
            # Wave 18 kernel (w9 present) already isolates active VoLTE RTP stalls from idle IMS SIP keepalives.
            # On legacy pre-Wave-18 snapshots (no w9), calibrate out provable idle IMS SIP keepalive intervals
            # (sparse signaling rx<30, max_gap>1000ms, 0 voice_ind, <=10ms wake lat) while keeping active RTP strict.
            legacy_idle_sip_keepalive = (
                (not w9)
                and expect_profile != "volte-active"
                and girq["pdp1_gap_max_ms"] > 1000
                and pdp1.get("rx_pkts", 0) < 30
                and w7.get("pdp1_wake_sig", 0) >= 1
                and w7.get("pdp1_wake_lat_max_ms", 9999) <= 10
                and wk_pre.get("voice_ind_cnt", 0) == 0
            )
            if legacy_idle_sip_keepalive:
                girq["pdp1_gap_classification"] = "idle_ims_sip_keepalive_calibrated"
            else:
                girq["pdp1_gap_classification"] = "active_volte_rtp_jitter"
                warnings.append(f"volte_pdp1_rx_gaps_gt60ms={girq['pdp1_gaps_gt60ms']}")
        else:
            girq["pdp1_gap_classification"] = "clean_zero_jitter"

    if core:
        st_name = core["state_name"]
        if is_clean_disabled:
            if expect_profile != "boot-idle":
                errors.append(f"ipa_disabled_boot_idle(en={core['enabled']},st={core['state']}:{st_name},hw_clean=1)")
            elif traffic and (traffic.get("tx_drops", 0) != 0 or traffic.get("rx_drops", 0) != 0):
                errors.append("profile_boot_idle_nonzero_drops")
        elif is_clean_quiesced:
            if expect_profile != "quiesced-safe":
                errors.append(f"ipa_quiesced_mpss_inactive(st={core['state']}:{st_name},hw_clean=1)")
        elif is_clean_booting:
            errors.append(f"ipa_handshake_pending(st={core['state']}:{st_name},hw_clean=1)")
            if core["state"] >= 2 and core["smmu_ready"] != 1:
                errors.append("ipa_smmu_not_ready")
        else:
            if core["enabled"] != 1:
                errors.append(f"ipa_not_enabled(en={core['enabled']})")
            if core["state"] != 4:
                errors.append(f"ipa_not_data_ready(st={core['state']}:{st_name})")
            if core["smmu_ready"] != 1:
                errors.append("ipa_smmu_not_ready")
            if girq and girq["attached"] != 1:
                errors.append("gsi_irq_detached")
        if core["hw_ver"] not in (0, 0x18, 0x505):
            warnings.append(f"unexpected_ipa_hw_ver(0x{core['hw_ver']:x})")
        elif core["hw_ver"] == 0 and not is_clean_disabled:
            warnings.append("unexpected_ipa_hw_ver(0x0)")
    elif girq and girq["attached"] != 1:
        errors.append("gsi_irq_detached")

    if w7:
        if w7["pdp1_wake_lat_max_ms"] > 500:
            errors.append(f"dark_volte_wake_latency_too_high({w7['pdp1_wake_lat_max_ms']}ms)")
        if w7["rx_batch_multi"] > w7["rx_batch_submits"]:
            errors.append("inconsistent_rx_batch_counters")
    if w8:
        if w8["ul_batches"] > 0 and w8["ul_db_saved"] < w8["ul_batches"]:
            errors.append("inconsistent_ul_batch_db_saved")

    dsds = qmi_parsed.get("dsds", {})
    wk = qmi_parsed.get("wk", {})
    if dsds:
        if dsds["policy"] > 4:
            errors.append(f"invalid_dsds_policy({dsds['policy']})")
        if dsds["sim_present_mask"] & dsds["sim_absent_mask"]:
            errors.append("corrupt_dsds_sim_masks_overlap")
        if (
            not is_clean_disabled
            and not is_clean_quiesced
            and dsds["policy"] == 1
            and dsds["sim_present_mask"] == 1
            and dsds["sim_absent_mask"] == 2
        ):
            if dsds["applied_mask"] != 1 and dsds["call_defer_cnt"] == 0:
                errors.append(f"single_sim_dsds_not_armed(tgt=0x{dsds['applied_mask']:x})")

    if expect_profile == "healthy-single-sim":
        if dsds.get("sim_present_mask") != 1 or dsds.get("sim_absent_mask") != 2:
            errors.append("profile_single_sim_mask_mismatch")
        if dsds.get("applied_mask") != 1:
            errors.append("profile_single_sim_applied_mask_not_1")
    elif expect_profile == "healthy-dual-sim":
        if dsds.get("sim_present_mask") != 3:
            errors.append("profile_dual_sim_mask_mismatch")
        if dsds.get("applied_mask") not in (0, 3):
            errors.append("profile_dual_sim_unexpected_suppression")
    elif expect_profile == "volte-active":
        if pdp1.get("tx_pkts", 0) < 1 or pdp1.get("rx_pkts", 0) < 1:
            errors.append("profile_volte_no_pdp1_traffic")
        if w8.get("volte_imm", 0) < 1:
            errors.append("profile_volte_imm_zero")
        if girq.get("pdp1_gaps_gt60ms", 1) != 0:
            errors.append("profile_volte_rx_gap_gt60ms_present")
    elif expect_profile == "bulk-5g-upload":
        if w8.get("ul_batches", 0) < 1 or w8.get("ul_db_saved", 0) < 1:
            errors.append("profile_bulk_ul_batching_inactive")
        if w7.get("rx_batch_multi", 0) < 1:
            errors.append("profile_bulk_rx_batching_inactive")
    elif expect_profile == "qmap-fc-backpressure":
        if w7.get("fc_disable_rx", 0) < 1 or w7.get("fc_enable_rx", 0) < 1:
            errors.append("profile_qmap_fc_not_exercised")
        if w7.get("wm_throttles", 0) < 1:
            errors.append("profile_volte_wm_not_exercised")
    elif expect_profile == "dark-wake-volte":
        if not ipa_only and wk.get("dark_voice_wakes", 0) < 1:
            errors.append("profile_dark_voice_wake_not_observed")
        if w7.get("pdp1_wake_sig", 0) < 1 or w7.get("pdp1_wake_lat_max_ms", 9999) > 100:
            errors.append("profile_dark_pdp1_sig_wake_failed")
    elif expect_profile == "boot-idle":
        if not is_clean_disabled:
            errors.append(
                f"profile_boot_idle_expected_ipa_disabled(en={core.get('enabled')},st={core.get('state')}:{core.get('state_name', 'UNKNOWN')})"
            )
    elif expect_profile == "quiesced-safe":
        if not is_clean_quiesced:
            errors.append(
                f"profile_quiesced_safe_expected_st5(en={core.get('enabled')},st={core.get('state')}:{core.get('state_name', 'UNKNOWN')})"
            )

    zero_pii_ok = not any(e.startswith("pii_leak") for e in errors)
    if not errors:
        if is_clean_disabled:
            diagnostic_tier = "INACTIVE_BB_IPA_DISABLED"
            remediation_hint = "IPA v5.5 cleanly disabled in boot-idle state (bb_ipa=0, 0 HW errors)"
        elif is_clean_quiesced:
            diagnostic_tier = "INACTIVE_MPSS_QUIESCED"
            remediation_hint = "IPA v5.5 cleanly quiesced (st=5:QUIESCED, 0 HW errors, 0 SMMU/GSI faults)"
        else:
            diagnostic_tier = "ACTIVE_HEALTHY"
            remediation_hint = "IPA v5.5 DATA_READY + DSDS/QMI healthy"
    elif zero_pii_ok and is_clean_disabled and all(e.startswith("ipa_disabled_boot_idle") for e in errors):
        diagnostic_tier = "INACTIVE_BB_IPA_DISABLED"
        remediation_hint = "IPA v5.5 disabled (bb_ipa=0 default); enable bb_ipa=1 or verify with --expect-profile boot-idle"
    elif zero_pii_ok and is_clean_quiesced and all(e.startswith("ipa_quiesced_mpss_inactive") for e in errors):
        diagnostic_tier = "INACTIVE_MPSS_QUIESCED"
        remediation_hint = "IPA v5.5 cleanly quiesced (st=5:QUIESCED, 0 HW errors) while MPSS is inactive/post-SSR; check hw.nx789j_mpss_m1"
    elif zero_pii_ok and is_clean_booting and all(e.startswith("ipa_handshake_pending") for e in errors):
        diagnostic_tier = "BOOTING_HANDSHAKE_PENDING"
        remediation_hint = (
            f"IPA v5.5 awaiting MPSS QMI handshake (st={core['state']}:{core['state_name']}, 0 HW errors); re-poll after MPSS READY"
        )
    else:
        diagnostic_tier = "HARDWARE_OR_SAFETY_FAULT"
        remediation_hint = f"Inspect blocking errors: {', '.join(errors[:3])}"

    status = "PASS" if not errors else "FAIL"
    out: dict[str, Any] = {
        "schema": VERIFY_SCHEMA,
        "status": status,
        "profile": expect_profile,
        "diagnostic_tier": diagnostic_tier,
        "remediation_hint": remediation_hint,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": zero_pii_ok,
        "errors": errors,
        "warnings": warnings,
        "bb": bb_parsed,
        "qmi": qmi_parsed,
        "ipa": ipa_parsed,
    }
    if policy_sysctls:
        out["policy_sysctls"] = dict(policy_sysctls)
    return out


def parse_policy_sysctls(raw: str) -> dict[str, int]:
    """Extract optional read-only integer policy sysctl values from combined sysctl output."""
    out: dict[str, int] = {}
    clean = sanitize_serial_text(raw)
    for line in clean.splitlines():
        s = line.strip()
        if not s or re.fullmatch(r"\[exit=-?\d+\]", s):
            continue
        m = re.match(r"^(hw\.nx789j_(?:bb_dsds_policy|ipa_irq_coalesce|ipa_ul_batch))\s*[:=]\s*(-?\d+)\b", s)
        if m:
            out[m.group(1)] = int(m.group(2))
    return out


def split_combined_sysctl_text(raw: str) -> tuple[str | None, str | None, str | None]:
    bb_line: str | None = None
    qmi_line: str | None = None
    ipa_line: str | None = None
    clean = sanitize_serial_text(raw)
    for line in clean.splitlines():
        s = line.strip()
        if not s or re.fullmatch(r"\[exit=-?\d+\]", s):
            continue
        m_st = re.match(r"^status=0:\s*(.*)$", s)
        if m_st:
            s = m_st.group(1).strip()
            if not s:
                continue
        if s.startswith("hw.nx789j_bb_qmi_stats:"):
            qmi_line = s.split(":", 1)[1].strip()
        elif s.startswith("hw.nx789j_ipa_stats:"):
            ipa_line = s.split(":", 1)[1].strip()
        elif s.startswith("hw.nx789j_bb_stats:"):
            bb_line = s.split(":", 1)[1].strip()
        elif "dsds(" in s and "svc(" in s and qmi_line is None:
            qmi_line = s
        elif "w6(" in s and "gsi_irq(" in s and ipa_line is None:
            ipa_line = s
        elif "bootstage=" in s and "qmux1_tx=" in s and bb_line is None:
            bb_line = s
    return bb_line, qmi_line, ipa_line


def parse_series_text(raw: str) -> list[dict[str, Any]]:
    """Parse multi-sample telemetry from JSON array, NDJSON, --- SAMPLE --- blocks, or repeated sysctl lines."""
    stripped = raw.strip()
    if not stripped:
        return []

    if stripped.startswith("["):
        arr = json.loads(stripped)
        if not isinstance(arr, list):
            raise ValueError("series_json_root_must_be_list")
        out: list[dict[str, Any]] = []
        for idx, item in enumerate(arr):
            if not isinstance(item, dict):
                raise ValueError(f"series_json_item_not_object[{idx}]")
            out.append(
                {
                    "bb": item.get("bb"),
                    "qmi": item.get("qmi"),
                    "ipa": item.get("ipa"),
                    "ts_ms": item.get("ts_ms"),
                    "label": item.get("label", f"S{idx}"),
                }
            )
        return out

    lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    if lines and all(ln.startswith("{") and ln.endswith("}") for ln in lines):
        out = []
        for idx, ln in enumerate(lines):
            item = json.loads(ln)
            if not isinstance(item, dict):
                raise ValueError(f"series_ndjson_item_not_object[{idx}]")
            out.append(
                {
                    "bb": item.get("bb"),
                    "qmi": item.get("qmi"),
                    "ipa": item.get("ipa"),
                    "ts_ms": item.get("ts_ms"),
                    "label": item.get("label", f"S{idx}"),
                }
            )
        return out

    # Explicit divider mode (--- SAMPLE --- / === SAMPLE ===)
    if re.search(r"^(?:---|===)\s*SAMPLE\b", stripped, flags=re.MULTILINE):
        blocks = re.split(r"^(?:---|===)\s*SAMPLE[^\n]*$", stripped, flags=re.MULTILINE)
        out = []
        for b in blocks:
            bt = b.strip()
            if not bt:
                continue
            bb, qmi, ipa = split_combined_sysctl_text(bt)
            if bb or qmi or ipa:
                out.append({"bb": bb, "qmi": qmi, "ipa": ipa, "label": f"S{len(out)}"})
        return out

    # Implicit multi-sample line grouping: flush when ipa/qmi/bb line repeats
    samples: list[dict[str, Any]] = []
    cur: dict[str, Any] = {"bb": None, "qmi": None, "ipa": None}

    def flush_cur() -> None:
        if cur["bb"] is not None or cur["qmi"] is not None or cur["ipa"] is not None:
            samples.append(
                {
                    "bb": cur["bb"],
                    "qmi": cur["qmi"],
                    "ipa": cur["ipa"],
                    "label": f"S{len(samples)}",
                }
            )
            cur["bb"] = None
            cur["qmi"] = None
            cur["ipa"] = None

    for ln in lines:
        bb, qmi, ipa = split_combined_sysctl_text(ln)
        if ipa is not None:
            if cur["ipa"] is not None:
                flush_cur()
            cur["ipa"] = ipa
        elif qmi is not None:
            if cur["qmi"] is not None:
                flush_cur()
            cur["qmi"] = qmi
        elif bb is not None:
            if cur["bb"] is not None:
                flush_cur()
            cur["bb"] = bb
    flush_cur()
    return samples


def _nested_int(obj: dict[str, Any], sec: str, key: str, default: int = 0) -> int:
    sub = obj.get(sec)
    if isinstance(sub, dict) and key in sub:
        return int(sub[key])
    return default


def evaluate_series(
    samples: list[dict[str, Any]],
    *,
    expect_profile: str = "any",
    ipa_only: bool = False,
    interval_ms: int = 0,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    per_sample: list[dict[str, Any]] = []
    timeline: list[dict[str, Any]] = []

    if len(samples) < 2:
        errors.append(f"series_requires_at_least_2_samples(got={len(samples)})")

    monotonic_ok = True
    volte_jitter_ok = True
    dsds_stable_ok = True
    gsi_irq_clean = True
    zero_pii_ok = True

    const_sim_mask_flips = 0
    const_sim_4b_delta = 0

    for idx, sm in enumerate(samples):
        res = evaluate_snapshot(
            sm.get("qmi"),
            sm.get("ipa"),
            sm.get("bb"),
            expect_profile="any",
            ipa_only=ipa_only,
        )
        per_sample.append(res)
        if not res["zero_pii_ok"]:
            zero_pii_ok = False
        for e in res["errors"]:
            errors.append(f"s{idx}:{e}")
        for w in res["warnings"]:
            warnings.append(f"s{idx}:{w}")

        ipa = res.get("ipa", {})
        qmi = res.get("qmi", {})
        girq = ipa.get("gsi_irq", {})
        irq = ipa.get("irq", {})
        if girq.get("storm", 0) != 0 or girq.get("attached", 1) != 1 or irq.get("gsi_err_log", 0) != 0:
            gsi_irq_clean = False

        tx_pkts = _nested_int(ipa, "traffic", "tx_pkts")
        tx_bytes = _nested_int(ipa, "traffic", "tx_bytes")
        rx_pkts = _nested_int(ipa, "traffic", "rx_pkts")
        rx_bytes = _nested_int(ipa, "traffic", "rx_bytes")
        pdp1_tx = _nested_int(ipa, "pdp1", "tx_pkts")
        pdp1_rx = _nested_int(ipa, "pdp1", "rx_pkts")
        ul_batches = _nested_int(ipa, "w8", "ul_batches")
        ul_db_saved = _nested_int(ipa, "w8", "ul_db_saved")
        volte_imm = _nested_int(ipa, "w8", "volte_imm")
        pdp1_g60 = _nested_int(ipa, "gsi_irq", "pdp1_gaps_gt60ms")
        pdp1_gap_max = _nested_int(ipa, "gsi_irq", "pdp1_gap_max_ms")
        pdp1_wake_lat = _nested_int(ipa, "w7", "pdp1_wake_lat_max_ms")

        point: dict[str, Any] = {
            "index": idx,
            "label": str(sm.get("label") or f"S{idx}"),
            "ts_ms": sm.get("ts_ms", idx * interval_ms),
            "status": res["status"],
            "tx_pkts": tx_pkts,
            "tx_bytes": tx_bytes,
            "rx_pkts": rx_pkts,
            "rx_bytes": rx_bytes,
            "pdp1_tx_pkts": pdp1_tx,
            "pdp1_rx_pkts": pdp1_rx,
            "ul_batches": ul_batches,
            "ul_db_saved": ul_db_saved,
            "volte_imm": volte_imm,
            "pdp1_gap_max_ms": pdp1_gap_max,
            "pdp1_gaps_gt60ms": pdp1_g60,
            "pdp1_wake_lat_max_ms": pdp1_wake_lat,
            "delta_tx_pkts": 0,
            "delta_rx_pkts": 0,
            "delta_ul_db_saved": 0,
            "delta_volte_imm": 0,
        }

        if idx > 0:
            prev_res = per_sample[idx - 1]
            prev_ipa = prev_res.get("ipa", {})
            prev_qmi = prev_res.get("qmi", {})

            point["delta_tx_pkts"] = tx_pkts - _nested_int(prev_ipa, "traffic", "tx_pkts")
            point["delta_rx_pkts"] = rx_pkts - _nested_int(prev_ipa, "traffic", "rx_pkts")
            point["delta_ul_db_saved"] = ul_db_saved - _nested_int(prev_ipa, "w8", "ul_db_saved")
            point["delta_volte_imm"] = volte_imm - _nested_int(prev_ipa, "w8", "volte_imm")

            # 1. Monotonic IPA counters
            for sec, key in IPA_MONOTONIC_FIELDS:
                if sec in ipa and sec in prev_ipa:
                    cur_v = int(ipa[sec].get(key, 0))
                    prv_v = int(prev_ipa[sec].get(key, 0))
                    if cur_v < prv_v:
                        monotonic_ok = False
                        errors.append(f"series_counter_regressed(ipa.{sec}.{key}:{prv_v}->{cur_v}@s{idx})")

            # 2. Monotonic QMI counters & DSDS 0x004B stability
            if not ipa_only and qmi and prev_qmi:
                for sec, key in QMI_MONOTONIC_FIELDS:
                    if sec in qmi and sec in prev_qmi:
                        cur_v = int(qmi[sec].get(key, 0))
                        prv_v = int(prev_qmi[sec].get(key, 0))
                        if cur_v < prv_v:
                            monotonic_ok = False
                            errors.append(f"series_qmi_counter_regressed(qmi.{sec}.{key}:{prv_v}->{cur_v}@s{idx})")

                cur_d = qmi.get("dsds", {})
                prv_d = prev_qmi.get("dsds", {})
                if cur_d and prv_d:
                    same_sim = (
                        cur_d.get("sim_present_mask") == prv_d.get("sim_present_mask")
                        and cur_d.get("sim_absent_mask") == prv_d.get("sim_absent_mask")
                    )
                    if same_sim:
                        if cur_d.get("applied_mask") != prv_d.get("applied_mask"):
                            const_sim_mask_flips += 1
                        d4b = int(cur_d.get("auto_4b_triggers", 0)) - int(prv_d.get("auto_4b_triggers", 0))
                        if d4b > 0:
                            const_sim_4b_delta += d4b

            # 3. VoLTE pdp_ip1 >60ms jitter gap delta check
            prev_g60 = _nested_int(prev_ipa, "gsi_irq", "pdp1_gaps_gt60ms")
            if pdp1_g60 > prev_g60:
                volte_jitter_ok = False
                errors.append(f"series_volte_jitter_gap_gt60ms_increased(+{pdp1_g60 - prev_g60}@s{idx})")

        timeline.append(point)

    if const_sim_mask_flips >= 2:
        dsds_stable_ok = False
        errors.append(f"series_dsds_applied_mask_oscillation(flips={const_sim_mask_flips})")
    if const_sim_4b_delta >= 2:
        dsds_stable_ok = False
        errors.append(f"series_dsds_004b_thrashing(+{const_sim_4b_delta})")

    first_res = per_sample[0] if per_sample else {}
    last_res = per_sample[-1] if per_sample else {}
    first_ipa = first_res.get("ipa", {})
    last_ipa = last_res.get("ipa", {})
    last_qmi = last_res.get("qmi", {})

    total_d_tx = _nested_int(last_ipa, "traffic", "tx_pkts") - _nested_int(first_ipa, "traffic", "tx_pkts")
    total_d_rx = _nested_int(last_ipa, "traffic", "rx_pkts") - _nested_int(first_ipa, "traffic", "rx_pkts")
    total_d_ub = _nested_int(last_ipa, "w8", "ul_batches") - _nested_int(first_ipa, "w8", "ul_batches")
    total_d_db = _nested_int(last_ipa, "w8", "ul_db_saved") - _nested_int(first_ipa, "w8", "ul_db_saved")
    total_d_vi = _nested_int(last_ipa, "w8", "volte_imm") - _nested_int(first_ipa, "w8", "volte_imm")
    total_d_p1_tx = _nested_int(last_ipa, "pdp1", "tx_pkts") - _nested_int(first_ipa, "pdp1", "tx_pkts")
    total_d_p1_rx = _nested_int(last_ipa, "pdp1", "rx_pkts") - _nested_int(first_ipa, "pdp1", "rx_pkts")

    # Series-level profile progression & final-state checks
    if per_sample and expect_profile != "any":
        if expect_profile == "bulk-5g-upload":
            if total_d_tx <= 0:
                errors.append("series_profile_bulk_no_tx_progress")
            if total_d_ub < 1 or total_d_db < 1:
                errors.append("series_profile_bulk_ul_batch_no_progress")
            if _nested_int(last_ipa, "w7", "rx_batch_multi") < 1:
                errors.append("series_profile_bulk_rx_batch_inactive")
        elif expect_profile == "volte-active":
            if total_d_p1_tx < 1 or total_d_p1_rx < 1:
                errors.append("series_profile_volte_no_pdp1_progress")
            if total_d_vi < 1:
                errors.append("series_profile_volte_imm_no_progress")
            if _nested_int(last_ipa, "gsi_irq", "pdp1_gaps_gt60ms") != 0:
                volte_jitter_ok = False
                errors.append("series_profile_volte_nonzero_gt60ms_gaps")
        elif expect_profile == "dark-wake-volte":
            if _nested_int(last_ipa, "w7", "pdp1_wake_sig") < 1:
                errors.append("series_profile_dark_wake_no_sig")
            if _nested_int(last_ipa, "w7", "pdp1_wake_lat_max_ms", 9999) > 100:
                errors.append("series_profile_dark_wake_latency_gt100ms")
            if not ipa_only and _nested_int(last_qmi, "wk", "dark_voice_wakes") < 1:
                errors.append("series_profile_dark_wake_no_voice_ind")
        else:
            last_sm = samples[-1]
            prof_chk = evaluate_snapshot(
                last_sm.get("qmi"),
                last_sm.get("ipa"),
                last_sm.get("bb"),
                expect_profile=expect_profile,
                ipa_only=ipa_only,
            )
            for pe in prof_chk["errors"]:
                if pe.startswith("profile_"):
                    errors.append(f"series_{pe}")

    mc_hits = _nested_int(last_ipa, "w6", "rx_mbuf_hits")
    mc_miss = _nested_int(last_ipa, "w6", "rx_mbuf_misses")
    rb_sub = _nested_int(last_ipa, "w7", "rx_batch_submits")
    rb_mul = _nested_int(last_ipa, "w7", "rx_batch_multi")
    last_tx = _nested_int(last_ipa, "traffic", "tx_pkts")
    last_db_sav = _nested_int(last_ipa, "w8", "ul_db_saved")

    summary = {
        "total_delta_tx_pkts": total_d_tx,
        "total_delta_rx_pkts": total_d_rx,
        "total_delta_ul_batches": total_d_ub,
        "total_delta_ul_db_saved": total_d_db,
        "total_delta_volte_imm": total_d_vi,
        "ul_db_save_pct": round((100.0 * last_db_sav / max(1, last_tx)), 1),
        "rx_cache_hit_pct": round((100.0 * mc_hits / max(1, mc_hits + mc_miss)), 1),
        "rx_multi_batch_pct": round((100.0 * rb_mul / max(1, rb_sub)), 1),
        "max_pdp1_wake_lat_ms": max((p["pdp1_wake_lat_max_ms"] for p in timeline), default=0),
        "max_pdp1_gap_ms": max((p["pdp1_gap_max_ms"] for p in timeline), default=0),
    }

    status = "PASS" if not errors else "FAIL"
    return {
        "schema": SERIES_SCHEMA,
        "status": status,
        "profile": expect_profile,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": zero_pii_ok,
        "sample_count": len(samples),
        "interval_ms": interval_ms,
        "monotonic_ok": monotonic_ok,
        "volte_jitter_ok": volte_jitter_ok,
        "dsds_stable_ok": dsds_stable_ok,
        "gsi_irq_clean": gsi_irq_clean,
        "errors": errors,
        "warnings": warnings,
        "summary": summary,
        "timeline": timeline,
        "latest": last_res,
    }


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def evaluate_serial_log(
    raw_text: str,
    *,
    expect_profile: str = "any",
) -> dict[str, Any]:
    """Strictly read-only COM6 boot & IPA v5.5/Baseband dataplane serial log replay auditor."""
    clean = sanitize_serial_text(raw_text)
    errors: list[str] = []
    warnings: list[str] = []

    pii_errs = check_zero_pii(clean)
    errors.extend(pii_errs)
    zero_pii_ok = len(pii_errs) == 0

    lun5_touched = False
    milestones: list[dict[str, Any]] = []
    phases_seen: list[str] = []

    def add_ms(line_no: int, kind: str, label: str, ok: bool = True) -> None:
        milestones.append({"line": line_no, "kind": kind, "label": label, "ok": ok})

    hw_start_ok = False
    hw_start_fail_cnt = 0
    gsi_irq_storm_cnt = 0
    hw_err_cnt = 0
    smmu_fault_cnt = 0
    qmap_drop_cnt = 0
    data_ready_cnt = 0
    ssr_pre_cnt = 0
    ssr_post_cnt = 0
    ssr_pre_boot_cnt = 0
    qci1_fltr_cnt = 0
    pdp1_wake_cnt = 0
    pdp1_wake_max_ms = 0
    dsds_004b_masks: list[int] = []
    dsds_004b_drop_cnt = 0
    bb_published = False
    bb_modem_ready = False
    gsi_irq_attached_ok = True
    wms_err_cnt = 0
    wms_probe_cnt = 0
    baseband_log_lines = 0

    ipa_pfx = r"(?:ipa-v55|mpss-ipa):\s+"
    phase_patterns: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("0.1_rpmh", re.compile(ipa_pfx + r"hw_start phase 0\.1 rpmh OK")),
        ("0.2_smmu", re.compile(ipa_pfx + r"hw_start phase 0\.2 smmu OK \(cb=(\d+) smr=(\d+),(\d+)\)")),
        ("0.3_pas15", re.compile(ipa_pfx + r"hw_start phase 0\.3 pas15 OK \(loaded=(\d+)\)")),
        ("0.4_gsi_en", re.compile(ipa_pfx + r"hw_start phase 0\.4 gsi_en OK \(ch=(\d+) ev=(\d+)\)")),
        ("1_global_irq", re.compile(ipa_pfx + r"hw_start phase 1 global/irq OK \(gsi_irq intid=(\d+) attached=(\d+) rc=(-?\d+)\)")),
        ("2_cmd_lan", re.compile(ipa_pfx + r"hw_start phase 2 cmd/lan chans OK")),
        ("3_sram_tables", re.compile(ipa_pfx + r"hw_start phase 3 sram/tables OK \(baddr=0x([0-9a-fA-F]+) sz=0x([0-9a-fA-F]+)\)")),
    )

    for lineno, line in enumerate(clean.splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        if re.match(r"^(?:ipa-v55|mpss-ipa|mpss-m1|HakiosBaseband):", s):
            baseband_log_lines += 1

        if LUN5_MUTATION_RE.search(s) and not LUN5_SAFE_RE.search(s):
            lun5_touched = True
            errors.append(f"serial_lun5_write_violation(line={lineno})")
            add_ms(lineno, "fault", "LUN5_WRITE", ok=False)

        if BB_PANIC_RE.search(s):
            errors.append(f"serial_baseband_kernel_panic(line={lineno})")
            add_ms(lineno, "fault", "KERNEL_PANIC", ok=False)

        if re.search(ipa_pfx + r"boot_init enabled", s):
            add_ms(lineno, "boot", "boot_init")

        for pname, pat in phase_patterns:
            m = pat.search(s)
            if m:
                if pname not in phases_seen:
                    phases_seen.append(pname)
                if pname == "1_global_irq":
                    att = int(m.group(2))
                    irc = int(m.group(3))
                    if att != 1 or irc != 0:
                        gsi_irq_attached_ok = False
                        errors.append(f"serial_gsi_irq_attach_failed(att={att},rc={irc},line={lineno})")
                        add_ms(lineno, "fault", f"irq_fail(rc={irc})", ok=False)
                    else:
                        add_ms(lineno, "phase", "phase_1_irq464")
                else:
                    add_ms(lineno, "phase", f"phase_{pname}")

        m_fail = re.search(ipa_pfx + r"hw_start FAIL stage=([^\s]+) rc=(-?\d+)", s)
        if m_fail:
            hw_start_fail_cnt += 1
            errors.append(f"serial_ipa_hw_start_failed(stage={m_fail.group(1)},rc={m_fail.group(2)})")
            add_ms(lineno, "fault", f"FAIL:{m_fail.group(1)}", ok=False)

        if re.search(ipa_pfx + r"HW start OK \(IPA v5\.5 / GSI v5\.5\)", s):
            hw_start_ok = True
            add_ms(lineno, "boot", "HW_START_OK")

        m_21 = re.search(ipa_pfx + r"qmi rx 0x0021 RSP from \d+:\d+ res=(\d+) err=(\d+) pending=(\d+)", s)
        if m_21:
            r_val = int(m_21.group(1))
            if r_val != 0:
                errors.append(f"serial_qmi_ipa_0021_failed(res={r_val},err={m_21.group(2)})")
                add_ms(lineno, "fault", "QMI_0021_ERR", ok=False)
            else:
                add_ms(lineno, "qmi", "QMI_0021_OK")

        m_22 = re.search(ipa_pfx + r"qmi tx 0x0022 INIT_COMPLETE_IND -> \d+:\d+ rc=(-?\d+)", s)
        if m_22:
            rc22 = int(m_22.group(1))
            if rc22 != 0:
                errors.append(f"serial_qmi_ipa_0022_tx_failed(rc={rc22})")
                add_ms(lineno, "fault", "QMI_0022_ERR", ok=False)
            else:
                add_ms(lineno, "qmi", "QMI_0022_OK")

        if re.search(ipa_pfx + r"state -> DATA_READY", s):
            data_ready_cnt += 1
            add_ms(lineno, "ready", f"DATA_READY#{data_ready_cnt}")

        m_flt = re.search(ipa_pfx + r"qmi tx 0x0024 FLTR_INSTALLED_NOTIF -> \d+:\d+ \(ep=\d+ spec=(\d+) ex=(\d+) rc=(-?\d+)\)", s)
        if m_flt:
            frc = int(m_flt.group(3))
            if frc != 0:
                errors.append(f"serial_qci1_fltr_notif_failed(rc={frc})")
            else:
                qci1_fltr_cnt += 1
                add_ms(lineno, "volte", "QCI1_FLTR_OK")

        m_pw = re.search(ipa_pfx + r"pdp1 wake #(\d+) lat=(\d+)ms sig=(\d+) len=(\d+)", s)
        if m_pw:
            lat = int(m_pw.group(2))
            pdp1_wake_cnt += 1
            if lat > pdp1_wake_max_ms:
                pdp1_wake_max_ms = lat
            if lat > 500:
                errors.append(f"serial_pdp1_wake_latency_gt500ms({lat}ms)")
                add_ms(lineno, "fault", f"pdp1_wake_{lat}ms", ok=False)
            else:
                add_ms(lineno, "volte", f"pdp1_wake_{lat}ms")

        if re.search(ipa_pfx + r"gsi_irq storm guard triggered", s):
            gsi_irq_storm_cnt += 1
            errors.append(f"serial_gsi_irq_storm_triggered(line={lineno})")
            add_ms(lineno, "fault", "GSI_IRQ_STORM", ok=False)

        m_herr = re.search(
            ipa_pfx + r"hw_err poll:\s*gsi_glob=0x([0-9a-fA-F]+) err_log=0x([0-9a-fA-F]+) "
            r"gsi_gen=0x([0-9a-fA-F]+) ipa_irq=0x([0-9a-fA-F]+)",
            s,
        )
        if m_herr:
            elog = int(m_herr.group(2), 16)
            iirq = int(m_herr.group(4), 16)
            if elog != 0 or iirq != 0:
                hw_err_cnt += 1
                errors.append(f"serial_ipa_hw_err_poll(err_log=0x{elog:x},ipa_irq=0x{iirq:x})")
                add_ms(lineno, "fault", f"HW_ERR:0x{elog:x}", ok=False)

        m_smmu = re.search(r"fault_dump\([^)]*\):.*smmu\(fsr=0x([0-9a-fA-F]+),far=0x([0-9a-fA-F]+)\)", s)
        if m_smmu:
            fsr = int(m_smmu.group(1), 16)
            if fsr != 0 and fsr != 0xFFFFFFFF:
                smmu_fault_cnt += 1
                errors.append(f"serial_ipa_smmu_fault(fsr=0x{fsr:x})")
                add_ms(lineno, "fault", f"SMMU_FSR:0x{fsr:x}", ok=False)

        if re.search(ipa_pfx + r"rx_drop\(qmap\):", s):
            qmap_drop_cnt += 1

        m_spre = re.search(
            ipa_pfx + r"ssr_pre_shutdown:\s*fc_en=(\d+)/4 tbl_rc=(-?\d+) ex=(\d+)/5 "
            r"fc_dis=(\d+)/4 wan=(\d+) halt=(\d+)/9\(fail=0x([0-9a-fA-F]+)\)",
            s,
        )
        if m_spre:
            ssr_pre_cnt += 1
            trc = int(m_spre.group(2))
            fmask = int(m_spre.group(7), 16)
            if trc != 0 or fmask != 0:
                errors.append(f"serial_ssr_pre_shutdown_incomplete(tbl_rc={trc},fail=0x{fmask:x})")
                add_ms(lineno, "fault", "SSR_PRE_FAIL", ok=False)
            else:
                add_ms(lineno, "ssr", f"SSR_PRE#{ssr_pre_cnt}")

        m_spost = re.search(ipa_pfx + r"ssr_post_shutdown:\s*sram_zero=(\d+)/4 rc=(-?\d+) q6_smem=keep", s)
        if m_spost:
            ssr_post_cnt += 1
            if int(m_spost.group(1)) != 4 or int(m_spost.group(2)) != 0:
                errors.append(f"serial_ssr_post_shutdown_failed(zero={m_spost.group(1)}/4,rc={m_spost.group(2)})")
            else:
                add_ms(lineno, "ssr", f"SSR_POST#{ssr_post_cnt}")

        if re.search(ipa_pfx + r"IPA v5\.5 SSR BEFORE_POWERUP ready", s):
            ssr_pre_boot_cnt += 1
            add_ms(lineno, "ssr", f"SSR_PREBOOT#{ssr_pre_boot_cnt}")

        if "HakiosBaseband: published " in s:
            bb_published = True
            add_ms(lineno, "bb", "BB_IOKIT_PUB")

        m_mr = re.search(r"HakiosBaseband:\s*modem_ready=(\d+) in_reset=(\d+) bootstage=(-?\d+)", s)
        if m_mr and int(m_mr.group(1)) == 1 and int(m_mr.group(2)) == 0:
            bb_modem_ready = True
            add_ms(lineno, "bb", "BB_MODEM_READY")

        m_4b = re.search(r"HakiosBaseband:\s*nas_004b_tx mask=0x([0-9a-fA-F]+) port=0x[0-9a-fA-F]+->\d+:\d+ len=(\d+)", s)
        if m_4b:
            mask_v = int(m_4b.group(1), 16)
            len_v = int(m_4b.group(2))
            dsds_004b_masks.append(mask_v)
            if mask_v not in (1, 2, 3) or len_v != 18:
                errors.append(f"serial_dsds_004b_invalid_frame(mask=0x{mask_v:x},len={len_v})")
                add_ms(lineno, "fault", f"DSDS_4B_BAD", ok=False)
            else:
                add_ms(lineno, "dsds", f"DSDS_4B(0x{mask_v:x})")

        if "HakiosBaseband: drop dir=tx_4b" in s:
            dsds_004b_drop_cnt += 1
            errors.append(f"serial_dsds_004b_tx_dropped(line={lineno})")
            add_ms(lineno, "fault", "DSDS_4B_DROP", ok=False)

        if "HakiosBaseband: wms err " in s:
            wms_err_cnt += 1
            add_ms(lineno, "fault", "WMS_ERR", ok=False)
        elif "HakiosBaseband: wms probe " in s or "HakiosBaseband: wms defer " in s:
            wms_probe_cnt += 1

    if qmap_drop_cnt >= 8:
        errors.append(f"serial_excessive_qmap_rx_drops(count={qmap_drop_cnt})")

    if not hw_start_ok:
        errors.append("serial_missing_ipa_hw_start_ok")
    if data_ready_cnt < 1:
        errors.append("serial_missing_ipa_data_ready")
    if ssr_pre_cnt > 0 and (ssr_post_cnt < ssr_pre_cnt or data_ready_cnt < ssr_pre_cnt + 1):
        errors.append(f"serial_ssr_recovery_incomplete(pre={ssr_pre_cnt},post={ssr_post_cnt},ready={data_ready_cnt})")

    # Optional embedded sysctl cross-validation if present in COM6 capture
    emb_bb, emb_qmi, emb_ipa = split_combined_sysctl_text(clean)
    embedded_eval: dict[str, Any] | None = None
    if emb_ipa is not None or emb_qmi is not None:
        embedded_eval = evaluate_snapshot(
            emb_qmi,
            emb_ipa,
            emb_bb,
            expect_profile="any",
            ipa_only=(emb_qmi is None),
        )
        if not embedded_eval["zero_pii_ok"]:
            zero_pii_ok = False
        for ee in embedded_eval["errors"]:
            errors.append(f"embedded_sysctl:{ee}")

    # Profile-specific assertions
    if expect_profile == "clean-boot":
        if len(phases_seen) < 7:
            errors.append(f"serial_profile_clean_boot_missing_phases(seen={len(phases_seen)}/7)")
        if ssr_pre_cnt != 0:
            errors.append(f"serial_profile_clean_boot_unexpected_ssr(count={ssr_pre_cnt})")
    elif expect_profile == "ssr-recovered":
        if ssr_pre_cnt < 1 or ssr_post_cnt < 1 or ssr_pre_boot_cnt < 1 or data_ready_cnt < 2:
            errors.append("serial_profile_ssr_recovered_not_completed")
    elif expect_profile == "volte-dsds-boot":
        if len(dsds_004b_masks) < 1 or dsds_004b_drop_cnt != 0:
            errors.append("serial_profile_volte_dsds_missing_004b")
        if qci1_fltr_cnt < 1 and pdp1_wake_cnt < 1:
            errors.append("serial_profile_volte_dsds_no_volte_evidence")

    status = "PASS" if not errors else "FAIL"
    return {
        "schema": SERIAL_SCHEMA,
        "status": status,
        "profile": expect_profile,
        "readonly": True,
        "lun5_touched": lun5_touched,
        "zero_pii_ok": zero_pii_ok,
        "hw_start_ok": hw_start_ok,
        "gsi_irq_attached_ok": gsi_irq_attached_ok,
        "phases_seen": phases_seen,
        "data_ready_count": data_ready_cnt,
        "ssr_count": ssr_pre_cnt,
        "qci1_fltr_count": qci1_fltr_cnt,
        "pdp1_wake_count": pdp1_wake_cnt,
        "pdp1_wake_max_ms": pdp1_wake_max_ms,
        "dsds_004b_masks": dsds_004b_masks,
        "dsds_004b_drops": dsds_004b_drop_cnt,
        "bb_published": bb_published,
        "bb_modem_ready": bb_modem_ready,
        "gsi_irq_storm_count": gsi_irq_storm_cnt,
        "hw_start_fail_count": hw_start_fail_cnt,
        "hw_err_count": hw_err_cnt,
        "smmu_fault_count": smmu_fault_cnt,
        "wms_err_count": wms_err_cnt,
        "wms_probe_count": wms_probe_cnt,
        "baseband_log_lines": baseband_log_lines,
        "milestones": milestones,
        "embedded_sysctl": embedded_eval,
        "errors": errors,
        "warnings": warnings,
    }


def _render_serial_svg(milestones: list[dict[str, Any]]) -> str:
    w, h = 760, 148
    if not milestones:
        return (
            f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="No COM6 milestones">'
            f'<rect width="{w}" height="{h}" rx="10" fill="#0f172a"/>'
            f'<text x="380" y="78" text-anchor="middle" fill="#94a3b8" font-size="13">'
            f'No COM6 baseband milestones parsed</text></svg>'
        )
    shown = milestones[:12]
    n = len(shown)
    pl, pr = 46, 46
    cw = w - pl - pr
    cy = 74
    lines: list[str] = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="COM6 Baseband Boot Milestone Timeline">',
        f'<rect width="{w}" height="{h}" rx="10" fill="#0f172a" stroke="#1e293b"/>',
        f'<line x1="{pl}" y1="{cy}" x2="{w - pr}" y2="{cy}" stroke="#334155" stroke-width="2"/>',
    ]
    for i, m in enumerate(shown):
        x = pl + (cw * i / max(1, n - 1)) if n > 1 else w / 2.0
        ok = bool(m.get("ok", True))
        col = "#34d399" if ok else "#f87171"
        lbl = _esc(str(m.get("label", ""))[:16])
        ln_s = _esc(f"L{m.get('line', 0)}")
        y_txt = cy - 18 if (i % 2 == 0) else cy + 28
        y_ln = cy - 32 if (i % 2 == 0) else cy + 42
        if ok:
            lines.append(f'<circle cx="{x:.1f}" cy="{cy}" r="6" fill="{col}" stroke="#020617" stroke-width="1.5"/>')
        else:
            lines.append(
                f'<polygon points="{x:.1f},{cy - 7} {x + 7:.1f},{cy} {x:.1f},{cy + 7} {x - 7:.1f},{cy}" '
                f'fill="{col}" stroke="#020617" stroke-width="1.5"/>'
            )
        lines.append(f'<text x="{x:.1f}" y="{y_txt}" text-anchor="middle" fill="#e2e8f0" font-size="10">{lbl}</text>')
        lines.append(f'<text x="{x:.1f}" y="{y_ln}" text-anchor="middle" fill="#64748b" font-size="9">{ln_s}</text>')
    lines.append("</svg>")
    return "\n".join(lines)


def _extract_ipa_metrics(payload: dict[str, Any]) -> dict[str, Any]:
    schema = str(payload.get("schema", ""))
    src = payload.get("latest") if schema == SERIES_SCHEMA and isinstance(payload.get("latest"), dict) else payload
    ipa = src.get("ipa", {}) if isinstance(src.get("ipa"), dict) else {}
    bb = src.get("bb", {}) if isinstance(src.get("bb"), dict) else {}
    tx_pkts = _nested_int(ipa, "traffic", "tx_pkts")
    rx_pkts = _nested_int(ipa, "traffic", "rx_pkts")
    tx_drops = _nested_int(ipa, "traffic", "tx_drops")
    rx_drops = _nested_int(ipa, "traffic", "rx_drops")
    bb_dropped = int(bb.get("dropped", 0)) if isinstance(bb, dict) else 0
    mc_hit = _nested_int(ipa, "w6", "rx_mbuf_hits")
    mc_mis = _nested_int(ipa, "w6", "rx_mbuf_misses")
    rb_sub = _nested_int(ipa, "w7", "rx_batch_submits")
    rb_mul = _nested_int(ipa, "w7", "rx_batch_multi")
    ul_batches = _nested_int(ipa, "w8", "ul_batches")
    ul_db_saved = _nested_int(ipa, "w8", "ul_db_saved")
    volte_imm = _nested_int(ipa, "w8", "volte_imm")
    return {
        "tx_pkts": tx_pkts,
        "rx_pkts": rx_pkts,
        "tx_drops": tx_drops,
        "rx_drops": rx_drops,
        "bb_dropped": bb_dropped,
        "ul_batches": ul_batches,
        "ul_db_saved": ul_db_saved,
        "ul_db_save_pct": round(100.0 * ul_db_saved / max(1, tx_pkts), 1),
        "rx_cache_hit_pct": round(100.0 * mc_hit / max(1, mc_hit + mc_mis), 1) if (mc_hit + mc_mis) > 0 else 100.0,
        "rx_multi_batch_pct": round(100.0 * rb_mul / max(1, rb_sub), 1) if rb_sub > 0 else 0.0,
        "volte_imm": volte_imm,
        "pdp1_wake_lat_max_ms": _nested_int(ipa, "w7", "pdp1_wake_lat_max_ms"),
        "pdp1_gap_max_ms": (
            0
            if isinstance(ipa.get("gsi_irq"), dict)
            and ipa["gsi_irq"].get("pdp1_gap_classification") == "idle_ims_sip_keepalive_calibrated"
            else _nested_int(ipa, "gsi_irq", "pdp1_gap_max_ms")
        ),
        "pdp1_gaps_gt60ms": (
            0
            if isinstance(ipa.get("gsi_irq"), dict)
            and ipa["gsi_irq"].get("pdp1_gap_classification") == "idle_ims_sip_keepalive_calibrated"
            else _nested_int(ipa, "gsi_irq", "pdp1_gaps_gt60ms")
        ),
        "gsi_irq_storm": _nested_int(ipa, "gsi_irq", "storm"),
        "gsi_irq_spurious": _nested_int(ipa, "gsi_irq", "spurious"),
        "gsi_err_log": _nested_int(ipa, "irq", "gsi_err_log"),
        "gsi_irq_redrain_hits": _nested_int(ipa, "w10", "gsi_irq_redrain_hits"),
        "tx_ul_reclaim_inline": _nested_int(ipa, "w11", "tx_ul_reclaim_inline"),
        "rx_pdp1_preempts": _nested_int(ipa, "w11", "rx_pdp1_preempts"),
    }


def compare_verdicts(base: dict[str, Any], cand: dict[str, Any]) -> dict[str, Any]:
    """Strictly read-only cross-wave baseband regression comparator (nx789j.baseband.diff.v1)."""
    regressions: list[str] = []
    improvements: list[str] = []
    warnings: list[str] = []
    metrics: list[dict[str, Any]] = []

    base_schema = str(base.get("schema") or "")
    cand_schema = str(cand.get("schema") or "")
    base_status = str(base.get("status") or base.get("verdict") or "UNKNOWN").upper()
    cand_status = str(cand.get("status") or cand.get("verdict") or "UNKNOWN").upper()

    readonly_ok = cand.get("readonly") is not False
    lun5_touched = bool(cand.get("lun5_touched", False))
    zero_pii_ok = cand.get("zero_pii_ok") is not False

    if not readonly_ok:
        regressions.append("diff_safety_non_readonly_candidate")
    if lun5_touched:
        regressions.append("diff_safety_lun5_write_violation")
    if not zero_pii_ok:
        regressions.append("diff_safety_pii_leak_detected")

    supported = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA}
    if base_schema not in supported or cand_schema not in supported:
        regressions.append(f"diff_unsupported_schema(base={base_schema},cand={cand_schema})")
    elif base_schema != cand_schema:
        regressions.append(f"diff_schema_mismatch(base={base_schema},cand={cand_schema})")

    if base_status == "PASS" and cand_status != "PASS":
        regressions.append(f"diff_verdict_regressed({base_status}->{cand_status})")
    elif cand_status != "PASS":
        regressions.append(f"diff_candidate_not_passing(status={cand_status})")
    elif base_status != "PASS" and cand_status == "PASS":
        improvements.append(f"verdict_recovered({base_status}->{cand_status})")

    def add_metric(
        name: str,
        bval: float | int,
        cval: float | int,
        unit: str,
        outcome: str,
    ) -> None:
        delta = round(float(cval) - float(bval), 2) if isinstance(bval, float) or isinstance(cval, float) else int(cval) - int(bval)
        metrics.append(
            {
                "name": name,
                "base": bval,
                "cand": cval,
                "delta": delta,
                "unit": unit,
                "outcome": outcome,
            }
        )

    if base_schema == cand_schema and base_schema in (VERIFY_SCHEMA, SERIES_SCHEMA):
        bm = _extract_ipa_metrics(base)
        cm = _extract_ipa_metrics(cand)
        b_core = (base.get("latest") if base_schema == SERIES_SCHEMA else base).get("ipa", {}).get("core", {})
        c_core = (cand.get("latest") if cand_schema == SERIES_SCHEMA else cand).get("ipa", {}).get("core", {})
        b_st = int(b_core.get("state", -1)) if isinstance(b_core, dict) else -1
        c_st = int(c_core.get("state", -1)) if isinstance(c_core, dict) else -1
        if b_st >= 0 and b_st != 4 and c_st == 4:
            improvements.append(
                f"ipa_state_recovered(st={b_st}:{IPA_STATE_NAMES.get(b_st, 'UNKNOWN')}->st=4:DATA_READY)"
            )

        # 1. UL doorbell coalescing savings
        ul_reg = (bm["ul_batches"] > 0 and cm["ul_batches"] == 0) or (
            bm["ul_db_save_pct"] > 0.0 and cm["ul_db_save_pct"] < bm["ul_db_save_pct"] - 10.0
        )
        ul_imp = (cm["ul_db_save_pct"] >= bm["ul_db_save_pct"] + 2.0) and not ul_reg
        add_metric("ul_db_save_pct", bm["ul_db_save_pct"], cm["ul_db_save_pct"], "%", "REGRESSED" if ul_reg else ("IMPROVED" if ul_imp else "UNCHANGED"))
        if ul_reg:
            regressions.append(f"diff_ul_batch_savings_regressed({bm['ul_db_save_pct']}%->{cm['ul_db_save_pct']}%,ub={bm['ul_batches']}->{cm['ul_batches']})")
        elif ul_imp:
            improvements.append(f"ul_db_save_pct_improved({bm['ul_db_save_pct']}%->{cm['ul_db_save_pct']}%)")

        # 2. RX mbuf cache hit rate
        rc_reg = bm["rx_cache_hit_pct"] > 0.0 and cm["rx_cache_hit_pct"] < bm["rx_cache_hit_pct"] - 5.0
        rc_imp = cm["rx_cache_hit_pct"] >= bm["rx_cache_hit_pct"] + 2.0
        add_metric("rx_cache_hit_pct", bm["rx_cache_hit_pct"], cm["rx_cache_hit_pct"], "%", "REGRESSED" if rc_reg else ("IMPROVED" if rc_imp else "UNCHANGED"))
        if rc_reg:
            regressions.append(f"diff_rx_cache_hit_regressed({bm['rx_cache_hit_pct']}%->{cm['rx_cache_hit_pct']}%)")
        elif rc_imp:
            improvements.append(f"rx_cache_hit_improved({bm['rx_cache_hit_pct']}%->{cm['rx_cache_hit_pct']}%)")

        # 3. RX multi-packet ifnet_input_extended ratio
        rb_reg = bm["rx_multi_batch_pct"] > 0.0 and cm["rx_multi_batch_pct"] < bm["rx_multi_batch_pct"] - 10.0
        rb_imp = cm["rx_multi_batch_pct"] >= bm["rx_multi_batch_pct"] + 3.0
        add_metric("rx_multi_batch_pct", bm["rx_multi_batch_pct"], cm["rx_multi_batch_pct"], "%", "REGRESSED" if rb_reg else ("IMPROVED" if rb_imp else "UNCHANGED"))
        if rb_reg:
            regressions.append(f"diff_rx_batch_ratio_regressed({bm['rx_multi_batch_pct']}%->{cm['rx_multi_batch_pct']}%)")
        elif rb_imp:
            improvements.append(f"rx_multi_batch_improved({bm['rx_multi_batch_pct']}%->{cm['rx_multi_batch_pct']}%)")

        # 4. VoLTE pdp_ip1 dark wake latency (lower is better)
        wl_reg = (cm["pdp1_wake_lat_max_ms"] > bm["pdp1_wake_lat_max_ms"] + 20) or (
            bm["pdp1_wake_lat_max_ms"] <= 100 and cm["pdp1_wake_lat_max_ms"] > 100
        )
        wl_imp = bm["pdp1_wake_lat_max_ms"] > 0 and cm["pdp1_wake_lat_max_ms"] <= bm["pdp1_wake_lat_max_ms"] - 2
        add_metric("pdp1_wake_lat_max_ms", bm["pdp1_wake_lat_max_ms"], cm["pdp1_wake_lat_max_ms"], "ms", "REGRESSED" if wl_reg else ("IMPROVED" if wl_imp else "UNCHANGED"))
        if wl_reg:
            regressions.append(f"diff_volte_wake_latency_regressed({bm['pdp1_wake_lat_max_ms']}ms->{cm['pdp1_wake_lat_max_ms']}ms)")
        elif wl_imp:
            improvements.append(f"volte_wake_latency_improved({bm['pdp1_wake_lat_max_ms']}ms->{cm['pdp1_wake_lat_max_ms']}ms)")

        # 5. VoLTE >60ms jitter gaps (lower is better)
        jg_reg = cm["pdp1_gaps_gt60ms"] > bm["pdp1_gaps_gt60ms"]
        jg_imp = cm["pdp1_gaps_gt60ms"] < bm["pdp1_gaps_gt60ms"]
        add_metric("pdp1_gaps_gt60ms", bm["pdp1_gaps_gt60ms"], cm["pdp1_gaps_gt60ms"], "gaps", "REGRESSED" if jg_reg else ("IMPROVED" if jg_imp else "UNCHANGED"))
        if jg_reg:
            regressions.append(f"diff_volte_jitter_gt60ms_increased({bm['pdp1_gaps_gt60ms']}->{cm['pdp1_gaps_gt60ms']})")
        elif jg_imp:
            improvements.append(f"volte_jitter_gt60ms_reduced({bm['pdp1_gaps_gt60ms']}->{cm['pdp1_gaps_gt60ms']})")

        # 6. GSI IRQ storm / spurious spikes / error log / dataplane & QMUX drops
        if cm["gsi_irq_storm"] > bm["gsi_irq_storm"] or cm["gsi_irq_storm"] != 0:
            regressions.append(f"diff_gsi_irq_storm_regression({bm['gsi_irq_storm']}->{cm['gsi_irq_storm']})")
        if cm["gsi_err_log"] != 0:
            regressions.append(f"diff_gsi_err_log_nonzero(0x{cm['gsi_err_log']:x})")
        sp_reg = cm["gsi_irq_spurious"] > bm["gsi_irq_spurious"] + 2
        sp_imp = bm["gsi_irq_spurious"] > 0 and cm["gsi_irq_spurious"] < bm["gsi_irq_spurious"]
        add_metric(
            "gsi_irq_spurious",
            bm["gsi_irq_spurious"],
            cm["gsi_irq_spurious"],
            "irqs",
            "REGRESSED" if sp_reg else ("IMPROVED" if sp_imp else "UNCHANGED"),
        )
        if sp_reg:
            regressions.append(f"diff_gsi_irq_spurious_spike({bm['gsi_irq_spurious']}->{cm['gsi_irq_spurious']})")
        elif sp_imp:
            improvements.append(f"gsi_irq_spurious_reduced({bm['gsi_irq_spurious']}->{cm['gsi_irq_spurious']})")

        drop_b = bm["tx_drops"] + bm["rx_drops"]
        drop_c = cm["tx_drops"] + cm["rx_drops"]
        dr_reg = (drop_b == 0 and drop_c > 0) or (drop_c > drop_b + 5)
        add_metric("total_drops", drop_b, drop_c, "pkts", "REGRESSED" if dr_reg else ("IMPROVED" if drop_c < drop_b else "UNCHANGED"))
        if dr_reg:
            regressions.append(f"diff_dataplane_drops_regressed({drop_b}->{drop_c})")
        elif drop_c < drop_b:
            improvements.append(f"dataplane_drops_reduced({drop_b}->{drop_c})")

        bb_reg = cm["bb_dropped"] > bm["bb_dropped"]
        bb_imp = cm["bb_dropped"] < bm["bb_dropped"]
        add_metric("bb_dropped", bm["bb_dropped"], cm["bb_dropped"], "msgs", "REGRESSED" if bb_reg else ("IMPROVED" if bb_imp else "UNCHANGED"))
        if bb_reg:
            regressions.append(f"diff_bb_qmux_dropped_increased({bm['bb_dropped']}->{cm['bb_dropped']})")
        elif bb_imp:
            improvements.append(f"bb_qmux_dropped_reduced({bm['bb_dropped']}->{cm['bb_dropped']})")

        # 7. Series-specific invariants
        if base_schema == SERIES_SCHEMA:
            if base.get("monotonic_ok", True) and not cand.get("monotonic_ok", True):
                regressions.append("diff_series_monotonicity_lost")
            if base.get("dsds_stable_ok", True) and not cand.get("dsds_stable_ok", True):
                regressions.append("diff_series_dsds_stability_lost")
            if base.get("volte_jitter_ok", True) and not cand.get("volte_jitter_ok", True):
                regressions.append("diff_series_volte_jitter_lost")

    elif base_schema == cand_schema and base_schema == SERIAL_SCHEMA:
        bp = len(base.get("phases_seen") or [])
        cp = len(cand.get("phases_seen") or [])
        add_metric("ipa_boot_phases", bp, cp, "/7", "REGRESSED" if cp < bp else ("IMPROVED" if cp > bp else "UNCHANGED"))
        if base.get("hw_start_ok") and not cand.get("hw_start_ok"):
            regressions.append("diff_serial_hw_start_ok_lost")
        if cp < bp:
            regressions.append(f"diff_serial_phases_regressed({bp}->{cp})")
        if int(base.get("data_ready_count", 0)) > 0 and int(cand.get("data_ready_count", 0)) == 0:
            regressions.append("diff_serial_data_ready_lost")

        for key, err_code in (
            ("gsi_irq_storm_count", "diff_serial_gsi_storm_increased"),
            ("hw_err_count", "diff_serial_hw_err_increased"),
            ("smmu_fault_count", "diff_serial_smmu_fault_increased"),
            ("ssr_count", "diff_serial_ssr_count_increased"),
            ("dsds_004b_drops", "diff_serial_dsds_004b_drops_increased"),
            ("wms_err_count", "diff_serial_wms_err_increased"),
        ):
            bv = int(base.get(key, 0))
            cv = int(cand.get(key, 0))
            add_metric(key, bv, cv, "cnt", "REGRESSED" if cv > bv else ("IMPROVED" if cv < bv else "UNCHANGED"))
            if cv > bv:
                regressions.append(f"{err_code}({bv}->{cv})")
            elif cv < bv:
                improvements.append(f"{key}_reduced({bv}->{cv})")

        b_ll = int(base.get("baseband_log_lines", 0))
        c_ll = int(cand.get("baseband_log_lines", 0))
        ll_imp = b_ll > 0 and c_ll <= int(b_ll * 0.75)
        add_metric("baseband_log_lines", b_ll, c_ll, "lines", "IMPROVED" if ll_imp else "UNCHANGED")
        if ll_imp:
            improvements.append(f"serial_baseband_log_compacted({b_ll}->{c_ll})")

        bw = int(base.get("pdp1_wake_max_ms", 0))
        cw = int(cand.get("pdp1_wake_max_ms", 0))
        wl_reg = cw > bw + 20
        wl_imp = bw > 0 and cw <= bw - 2
        add_metric("pdp1_wake_max_ms", bw, cw, "ms", "REGRESSED" if wl_reg else ("IMPROVED" if wl_imp else "UNCHANGED"))
        if wl_reg:
            regressions.append(f"diff_serial_pdp1_wake_latency_regressed({bw}ms->{cw}ms)")
        elif wl_imp:
            improvements.append(f"serial_pdp1_wake_latency_improved({bw}ms->{cw}ms)")

    overall_pass = len(regressions) == 0
    return {
        "schema": DIFF_SCHEMA,
        "status": "PASS" if overall_pass else "FAIL",
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "overall_pass": overall_pass,
        "readonly": readonly_ok,
        "lun5_touched": lun5_touched,
        "zero_pii_ok": zero_pii_ok,
        "base_schema": base_schema,
        "cand_schema": cand_schema,
        "base_status": base_status,
        "cand_status": cand_status,
        "metrics": metrics,
        "improvements": improvements,
        "regressions": regressions,
        "blocking_reasons": regressions,
        "errors": regressions,
        "warnings": warnings,
    }


def _render_diff_svg(metrics: list[dict[str, Any]]) -> str:
    w, row_h = 760, 40
    if not metrics:
        return (
            f'<svg viewBox="0 0 {w} 120" width="100%" role="img" aria-label="No diff metrics">'
            f'<rect width="{w}" height="120" rx="10" fill="#0f172a"/>'
            f'<text x="380" y="64" text-anchor="middle" fill="#94a3b8" font-size="13">No comparable metrics</text></svg>'
        )
    h = 30 + len(metrics) * row_h
    lines: list[str] = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Cross-Wave Baseband Regression Diff">',
        f'<rect width="{w}" height="{h}" rx="10" fill="#0f172a" stroke="#1e293b"/>',
    ]
    for i, m in enumerate(metrics):
        y = 18 + i * row_h
        bv = float(m.get("base", 0))
        cv = float(m.get("cand", 0))
        scale = max(1.0, abs(bv), abs(cv), 100.0 if m.get("unit") == "%" else 1.0)
        bw = 360.0 * max(0.0, bv) / scale
        cw = 360.0 * max(0.0, cv) / scale
        oc = str(m.get("outcome", "UNCHANGED"))
        ccol = "#f87171" if oc == "REGRESSED" else ("#34d399" if oc == "IMPROVED" else "#38bdf8")
        lines.append(f'<text x="14" y="{y + 18}" fill="#cbd5e1" font-size="11">{_esc(m.get("name"))}</text>')
        lines.append(f'<rect x="190" y="{y + 3}" width="{bw:.1f}" height="10" rx="3" fill="#475569"/>')
        lines.append(f'<rect x="190" y="{y + 16}" width="{cw:.1f}" height="10" rx="3" fill="{ccol}"/>')
        val_txt = f"{m.get('base')} -> {m.get('cand')} {m.get('unit')} ({oc})"
        lines.append(f'<text x="562" y="{y + 18}" fill="#f8fafc" font-size="11">{_esc(val_txt)}</text>')
    lines.append("</svg>")
    return "\n".join(lines)


def _extract_wave_row(label: str, obj: dict[str, Any]) -> dict[str, Any]:
    schema = str(obj.get("schema") or "")
    status = str(obj.get("status") or obj.get("verdict") or "FAIL").upper()
    readonly_ok = obj.get("readonly") is not False
    lun5_touched = bool(obj.get("lun5_touched", False))
    zero_pii_ok = obj.get("zero_pii_ok") is not False
    safety_ok = readonly_ok and (not lun5_touched) and zero_pii_ok

    src = obj.get("latest") if schema == SERIES_SCHEMA and isinstance(obj.get("latest"), dict) else obj
    ipa = src.get("ipa", {}) if isinstance(src.get("ipa"), dict) else {}
    core = ipa.get("core", {}) if isinstance(ipa.get("core"), dict) else {}
    m = _extract_ipa_metrics(obj)
    ipa_st = int(core.get("state", -1))
    tier = str(src.get("diagnostic_tier") or obj.get("diagnostic_tier") or "UNKNOWN")
    return {
        "wave": label,
        "schema": schema,
        "status": status,
        "diagnostic_tier": tier,
        "ipa_state": ipa_st,
        "ipa_state_name": IPA_STATE_NAMES.get(ipa_st, "UNKNOWN") if ipa_st >= 0 else "UNKNOWN",
        "tx_pkts": m["tx_pkts"],
        "rx_pkts": m["rx_pkts"],
        "rx_cache_hit_pct": m["rx_cache_hit_pct"],
        "rx_multi_batch_pct": m["rx_multi_batch_pct"],
        "ul_batches": m["ul_batches"],
        "ul_db_saved": m["ul_db_saved"],
        "ul_db_save_pct": m["ul_db_save_pct"],
        "volte_imm": m["volte_imm"],
        "pdp1_wake_lat_max_ms": m["pdp1_wake_lat_max_ms"],
        "pdp1_gap_max_ms": m["pdp1_gap_max_ms"],
        "pdp1_gaps_gt60ms": m["pdp1_gaps_gt60ms"],
        "gsi_irq_storm": m["gsi_irq_storm"],
        "gsi_irq_spurious": m["gsi_irq_spurious"],
        "gsi_err_log": m["gsi_err_log"],
        "tx_drops": m["tx_drops"],
        "rx_drops": m["rx_drops"],
        "total_drops": m["tx_drops"] + m["rx_drops"],
        "bb_dropped": m["bb_dropped"],
        "tx_ul_reclaim_inline": m["tx_ul_reclaim_inline"],
        "rx_pdp1_preempts": m["rx_pdp1_preempts"],
        "readonly": readonly_ok,
        "lun5_touched": lun5_touched,
        "zero_pii_ok": zero_pii_ok,
        "safety_ok": safety_ok,
    }


def evaluate_trend(
    wave_entries: list[tuple[str, dict[str, Any]]],
    *,
    max_ul_sav_drop_pct: float = 15.0,
) -> dict[str, Any]:
    """Read-only multi-wave baseband evolution ledger (`nx789j.baseband.trend.v1`)."""
    errors: list[str] = []
    warnings: list[str] = []
    rows: list[dict[str, Any]] = []
    transitions: list[dict[str, Any]] = []

    if len(wave_entries) < 2:
        errors.append(f"trend_requires_at_least_2_waves(got={len(wave_entries)})")

    readonly_all = True
    lun5_any = False
    pii_all = True

    for label, obj in wave_entries:
        if not isinstance(obj, dict):
            errors.append(f"trend_wave_not_dict({label})")
            continue
        sch = str(obj.get("schema") or "")
        if sch not in (VERIFY_SCHEMA, SERIES_SCHEMA):
            errors.append(f"trend_unsupported_schema({label}:{sch})")
            continue
        row = _extract_wave_row(label, obj)
        rows.append(row)
        if not row["readonly"]:
            readonly_all = False
            errors.append(f"trend_non_readonly({label})")
        if row["lun5_touched"]:
            lun5_any = True
            errors.append(f"trend_lun5_touched({label})")
        if not row["zero_pii_ok"]:
            pii_all = False
            errors.append(f"trend_pii_leak({label})")

    recovered_cnt = 0
    improved_cnt = 0
    regressed_cnt = 0

    for i in range(1, len(rows)):
        prev = rows[i - 1]
        cur = rows[i]
        step_regs: list[str] = []
        step_imps: list[str] = []

        if prev["status"] == "PASS" and cur["status"] != "PASS":
            step_regs.append(f"status_regressed({prev['status']}->{cur['status']})")
        elif prev["status"] != "PASS" and cur["status"] == "PASS":
            step_imps.append(f"recovered({prev['ipa_state_name']}->{cur['ipa_state_name']})")

        if cur["gsi_irq_storm"] > 0:
            step_regs.append(f"gsi_storm(cnt={cur['gsi_irq_storm']})")
        if cur["gsi_err_log"] != 0:
            step_regs.append(f"gsi_err_log(0x{cur['gsi_err_log']:x})")
        if cur["gsi_irq_spurious"] > prev["gsi_irq_spurious"] + 2:
            step_regs.append(f"gsi_spurious_spike({prev['gsi_irq_spurious']}->{cur['gsi_irq_spurious']})")
        if (prev["total_drops"] == 0 and cur["total_drops"] > 0) or (cur["total_drops"] > prev["total_drops"] + 5):
            step_regs.append(f"dataplane_drops({prev['total_drops']}->{cur['total_drops']})")
        if cur["bb_dropped"] > prev["bb_dropped"]:
            step_regs.append(f"bb_qmux_dropped({prev['bb_dropped']}->{cur['bb_dropped']})")
        if cur["pdp1_gaps_gt60ms"] > prev["pdp1_gaps_gt60ms"]:
            step_regs.append(f"volte_g60_increased({prev['pdp1_gaps_gt60ms']}->{cur['pdp1_gaps_gt60ms']})")
        if cur["pdp1_wake_lat_max_ms"] > prev["pdp1_wake_lat_max_ms"] + 20:
            step_regs.append(f"wake_lat_regressed({prev['pdp1_wake_lat_max_ms']}->{cur['pdp1_wake_lat_max_ms']}ms)")
        if prev["ul_batches"] > 0 and cur["ul_batches"] > 0 and cur["ul_db_save_pct"] < prev["ul_db_save_pct"] - max_ul_sav_drop_pct:
            step_regs.append(f"ul_sav_dropped({prev['ul_db_save_pct']}%->{cur['ul_db_save_pct']}%)")
        if cur["rx_cache_hit_pct"] < prev["rx_cache_hit_pct"] - 5.0 and prev["rx_pkts"] > 0 and cur["rx_pkts"] > 0:
            step_regs.append(f"rx_cache_dropped({prev['rx_cache_hit_pct']}%->{cur['rx_cache_hit_pct']}%)")

        if cur["rx_multi_batch_pct"] >= prev["rx_multi_batch_pct"] + 3.0 and not step_regs:
            step_imps.append(f"rx_batch({prev['rx_multi_batch_pct']}%->{cur['rx_multi_batch_pct']}%)")
        if cur["ul_db_save_pct"] >= prev["ul_db_save_pct"] + 2.0 and not step_regs:
            step_imps.append(f"ul_sav({prev['ul_db_save_pct']}%->{cur['ul_db_save_pct']}%)")
        if prev["pdp1_wake_lat_max_ms"] > 0 and cur["pdp1_wake_lat_max_ms"] <= prev["pdp1_wake_lat_max_ms"] - 2 and not step_regs:
            step_imps.append(f"wake_lat({prev['pdp1_wake_lat_max_ms']}->{cur['pdp1_wake_lat_max_ms']}ms)")

        if step_regs:
            outcome = "REGRESSED"
            regressed_cnt += 1
            errors.extend(f"{prev['wave']}->{cur['wave']}:{r}" for r in step_regs)
        elif prev["status"] != "PASS" and cur["status"] == "PASS":
            outcome = "RECOVERED"
            recovered_cnt += 1
        elif step_imps:
            outcome = "IMPROVED"
            improved_cnt += 1
        else:
            outcome = "STABLE"

        transitions.append(
            {
                "from": prev["wave"],
                "to": cur["wave"],
                "outcome": outcome,
                "improvements": step_imps,
                "regressions": step_regs,
            }
        )

    if rows and rows[-1]["status"] != "PASS":
        errors.append(f"trend_latest_wave_not_passing({rows[-1]['wave']}:{rows[-1]['status']})")

    overall_pass = len(errors) == 0 and len(rows) >= 2
    if not overall_pass:
        trajectory = "REGRESSED" if regressed_cnt > 0 else "FAIL"
    elif recovered_cnt > 0 or improved_cnt > 0:
        trajectory = "IMPROVED"
    else:
        trajectory = "STABLE"

    return {
        "schema": TREND_SCHEMA,
        "mode": "trend",
        "status": "PASS" if overall_pass else "FAIL",
        "verdict": "PASS" if overall_pass else trajectory,
        "trajectory": trajectory,
        "overall_pass": overall_pass,
        "readonly": readonly_all,
        "lun5_touched": lun5_any,
        "zero_pii_ok": pii_all,
        "wave_count": len(rows),
        "recovered_steps": recovered_cnt,
        "improved_steps": improved_cnt,
        "regressed_steps": regressed_cnt,
        "waves": rows,
        "transitions": transitions,
        "errors": errors,
        "warnings": warnings,
    }


def _natural_wave_key(label: str) -> list[tuple[int, int | str]]:
    parts = re.split(r"(\d+)", label.lower())
    return [(0, int(p)) if p.isdigit() else (1, p) for p in parts if p]


def _is_signed_bundle_dir(d: Path) -> bool:
    return d.is_dir() and (d / "bundle_manifest.json").is_file() and (d / "SHA256SUMS.txt").is_file()


def _is_baseband_bundle_candidate(d: Path) -> bool:
    if not d.is_dir():
        return False
    man = d / "bundle_manifest.json"
    sums = d / "SHA256SUMS.txt"
    if not man.is_file() and not sums.is_file():
        return False
    if man.is_file():
        try:
            doc = json.loads(man.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and "schema" in doc:
                return doc.get("schema") == BUNDLE_SCHEMA
        except Exception:
            pass
    return any((d / nm).is_file() for nm in ("baseband_verdict.json", "baseband_series.json", "baseband_report.md"))


def discover_trend_dir(
    trend_dir: Path,
    *,
    verify_signed_inputs: bool = False,
    input_errors: list[str] | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """Recursively discover baseband verify/series snapshots in natural wave order with dual-source signed-bundle preference."""
    if not trend_dir.is_dir():
        return []
    verified_dirs: set[Path] = set()
    if verify_signed_inputs:
        cand_dirs: set[Path] = set()
        for marker in ("bundle_manifest.json", "SHA256SUMS.txt"):
            for mp in sorted(trend_dir.rglob(marker)):
                if mp.is_file() and _is_baseband_bundle_candidate(mp.parent):
                    cand_dirs.add(mp.parent)
        for bdir in sorted(cand_dirs):
            verified_dirs.add(bdir)
            vres = verify_baseband_bundle(bdir, require_pass=False)
            if not vres.get("overall_pass"):
                top = (vres.get("errors") or ["bundle_verify_failed"])[0]
                if input_errors is not None:
                    input_errors.append(f"trend_signed_input_tampered({bdir.name}:{top})")

    # Map canonical lowercase wave label -> (is_signed, label, obj, source_dir)
    chosen: dict[str, tuple[bool, str, dict[str, Any], Path]] = {}
    for fp in sorted(trend_dir.rglob("*.json")):
        if not fp.is_file() or fp.name == "bundle_manifest.json":
            continue
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        sch = str(obj.get("schema") or "")
        if sch not in (VERIFY_SCHEMA, SERIES_SCHEMA):
            continue
        if isinstance(obj.get("results"), list) and "ipa" not in obj and "timeline" not in obj:
            continue
        is_signed = _is_signed_bundle_dir(fp.parent)
        label = str(obj.get("wave_name") or "")
        if not label and (fp.parent / "bundle_manifest.json").is_file():
            try:
                w = json.loads((fp.parent / "bundle_manifest.json").read_text(encoding="utf-8")).get("wave_name")
                if w:
                    label = str(w)
            except Exception:
                pass
        if not label:
            label = fp.parent.name if fp.name in ("baseband_verdict.json", "baseband_series.json") and fp.parent != trend_dir else fp.stem
        key = label.strip().lower()
        prev = chosen.get(key)
        # Dual-source dedup: strictly prefer signed bundle over loose flat JSON for the same wave!
        if prev is None or (is_signed and not prev[0]):
            chosen[key] = (is_signed, label, obj, fp.parent)

    ordered = sorted(chosen.values(), key=lambda item: _natural_wave_key(item[1]))
    found: list[tuple[str, dict[str, Any]]] = []
    for is_signed, label, obj, src_dir in ordered:
        if verify_signed_inputs and is_signed and src_dir not in verified_dirs:
            vres = verify_baseband_bundle(src_dir, require_pass=False)
            if not vres.get("overall_pass"):
                top = (vres.get("errors") or ["bundle_verify_failed"])[0]
                if input_errors is not None:
                    input_errors.append(f"trend_signed_input_tampered({label}:{top})")
        found.append((label, obj))
    return found


def _csv_safe_cell(val: Any) -> str:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return str(val)
    s = str(val if val is not None else "").replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    if s and s[0] in ("=", "+", "-", "@", "\t"):
        if not re.fullmatch(r"[-+]\d+(?:\.\d+)?%?", s):
            s = "'" + s
    return s


def render_report_csv(payload: dict[str, Any]) -> str:
    """Render pure-LF RFC-4180 CSV ledger with spreadsheet formula-injection neutralization."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    schema = str(payload.get("schema", VERIFY_SCHEMA))
    if schema == TREND_SCHEMA and isinstance(payload.get("waves"), list):
        w.writerow(["wave", "status", "diagnostic_tier", "ipa_state", "tx_pkts", "rx_pkts", "rx_cache_hit_pct", "rx_multi_batch_pct", "ul_db_save_pct", "volte_imm", "pdp1_wake_lat_max_ms", "gsi_irq_storm", "safety_ok"])
        for rw in payload["waves"]:
            w.writerow([_csv_safe_cell(rw.get(k)) for k in ("wave", "status", "diagnostic_tier", "ipa_state_name", "tx_pkts", "rx_pkts", "rx_cache_hit_pct", "rx_multi_batch_pct", "ul_db_save_pct", "volte_imm", "pdp1_wake_lat_max_ms", "gsi_irq_storm", "safety_ok")])
    elif schema == SERIES_SCHEMA and isinstance(payload.get("timeline"), list):
        w.writerow(["sample", "ts_ms", "status", "tx_pkts", "delta_tx_pkts", "rx_pkts", "delta_rx_pkts", "ul_batches", "ul_db_saved", "volte_imm", "pdp1_gap_max_ms", "pdp1_gaps_gt60ms"])
        for p in payload["timeline"]:
            w.writerow([_csv_safe_cell(p.get(k)) for k in ("label", "ts_ms", "status", "tx_pkts", "delta_tx_pkts", "rx_pkts", "delta_rx_pkts", "ul_batches", "ul_db_saved", "volte_imm", "pdp1_gap_max_ms", "pdp1_gaps_gt60ms")])
    elif schema == DIFF_SCHEMA and isinstance(payload.get("metrics"), list):
        w.writerow(["metric", "base", "cand", "delta", "unit", "outcome"])
        for m in payload["metrics"]:
            w.writerow([_csv_safe_cell(m.get(k)) for k in ("name", "base", "cand", "delta", "unit", "outcome")])
    elif schema == SERIAL_SCHEMA and isinstance(payload.get("milestones"), list):
        w.writerow(["line", "kind", "label", "ok"])
        for m in payload["milestones"]:
            w.writerow([_csv_safe_cell(m.get(k)) for k in ("line", "kind", "label", "ok")])
    elif schema == BUNDLE_VERIFY_SCHEMA and isinstance(payload.get("checks"), list):
        w.writerow(["gate", "pass", "detail"])
        for c in payload["checks"]:
            w.writerow([_csv_safe_cell(c.get(k)) for k in ("name", "pass", "detail")])
    elif schema == CELLULAR_E2E_SCHEMA and isinstance(payload.get("checks"), list):
        w.writerow(["check", "pass", "detail"])
        for c in payload["checks"]:
            w.writerow([_csv_safe_cell(c.get(k)) for k in ("name", "pass", "detail")])
    else:
        ipa = payload.get("ipa", {}) if isinstance(payload.get("ipa"), dict) else {}
        w.writerow(["schema", "status", "diagnostic_tier", "tx_pkts", "rx_pkts", "ul_batches", "ul_db_saved", "volte_imm", "readonly", "lun5_touched", "zero_pii_ok"])
        w.writerow([
            _csv_safe_cell(schema),
            _csv_safe_cell(payload.get("status", "FAIL")),
            _csv_safe_cell(payload.get("diagnostic_tier", "")),
            _nested_int(ipa, "traffic", "tx_pkts"),
            _nested_int(ipa, "traffic", "rx_pkts"),
            _nested_int(ipa, "w8", "ul_batches"),
            _nested_int(ipa, "w8", "ul_db_saved"),
            _nested_int(ipa, "w8", "volte_imm"),
            _csv_safe_cell(payload.get("readonly", True)),
            _csv_safe_cell(payload.get("lun5_touched", False)),
            _csv_safe_cell(payload.get("zero_pii_ok", True)),
        ])
    return buf.getvalue().replace("\r\n", "\n").replace("\r", "")


def load_trend_inputs(
    paths: list[Path],
    *,
    verify_signed_inputs: bool = False,
    input_errors: list[str] | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    entries: list[tuple[str, dict[str, Any]]] = []
    for p in paths:
        if p.is_dir():
            cand = None
            for nm in ("baseband_verdict.json", "baseband_series.json"):
                if (p / nm).is_file():
                    cand = p / nm
                    break
            label = p.name
            man = p / "bundle_manifest.json"
            if man.is_file():
                try:
                    w = json.loads(man.read_text(encoding="utf-8")).get("wave_name")
                    if w:
                        label = str(w)
                except Exception:
                    pass
            if verify_signed_inputs and _is_baseband_bundle_candidate(p):
                vres = verify_baseband_bundle(p, require_pass=False)
                if not vres.get("overall_pass"):
                    top = (vres.get("errors") or ["bundle_verify_failed"])[0]
                    if input_errors is not None:
                        input_errors.append(f"trend_signed_input_tampered({label}:{top})")
            if cand is None:
                continue
            try:
                obj = json.loads(cand.read_text(encoding="utf-8"))
            except Exception as exc:
                if input_errors is not None:
                    input_errors.append(f"trend_input_invalid_json({label}:{exc})")
                continue
            entries.append((label, obj))
        elif p.is_file():
            obj = json.loads(p.read_text(encoding="utf-8"))
            label = str(obj.get("wave_name") or p.stem)
            entries.append((label, obj))
    return entries


def _render_trend_svg(waves: list[dict[str, Any]]) -> str:
    w, h = 760, 220
    pl, pr, pt, pb = 54, 24, 26, 36
    cw, ch = w - pl - pr, h - pt - pb
    if len(waves) < 2:
        return (
            f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Baseband Trend Chart">'
            f'<rect width="{w}" height="{h}" rx="10" fill="#0f172a"/>'
            f'<text x="380" y="114" text-anchor="middle" fill="#94a3b8" font-size="13">Insufficient waves</text></svg>'
        )
    xs = [pl + (cw * i / (len(waves) - 1)) for i in range(len(waves))]
    lines: list[str] = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Multi-Wave Baseband Evolution Trend">',
        f'<rect width="{w}" height="{h}" rx="10" fill="#0f172a" stroke="#1e293b"/>',
    ]
    for g in range(5):
        gy = pt + (ch * g / 4.0)
        lines.append(f'<line x1="{pl}" y1="{gy:.1f}" x2="{w - pr}" y2="{gy:.1f}" stroke="#1e293b" stroke-dasharray="3,3"/>')
        lines.append(f'<text x="8" y="{gy + 4:.1f}" fill="#64748b" font-size="10">{int(100 - g * 25)}%</text>')
    for i, rw in enumerate(waves):
        lines.append(f'<text x="{xs[i]:.1f}" y="{h - 10}" text-anchor="middle" fill="#94a3b8" font-size="10">{_esc(str(rw.get("wave"))[:18])}</text>')

    series_defs = [
        ("rx_cache_hit_pct", "#34d399", "RX Cache %"),
        ("rx_multi_batch_pct", "#38bdf8", "RX Batch %"),
        ("ul_db_save_pct", "#a78bfa", "UL DB Save %"),
    ]
    for key, col, _nm in series_defs:
        pts = []
        for i, rw in enumerate(waves):
            val = max(0.0, min(100.0, float(rw.get(key, 0.0))))
            py = pt + ch - (ch * val / 100.0)
            pts.append(f"{xs[i]:.1f},{py:.1f}")
        lines.append(f'<polyline fill="none" stroke="{col}" stroke-width="2.5" points="{" ".join(pts)}"/>')
        for i, rw in enumerate(waves):
            val = max(0.0, min(100.0, float(rw.get(key, 0.0))))
            py = pt + ch - (ch * val / 100.0)
            lines.append(f'<circle cx="{xs[i]:.1f}" cy="{py:.1f}" r="3.5" fill="{col}"/>')
    lx = pl
    for _k, col, nm in series_defs:
        lines.append(f'<rect x="{lx}" y="6" width="10" height="10" rx="2" fill="{col}"/>')
        lines.append(f'<text x="{lx + 14}" y="15" fill="#cbd5e1" font-size="11">{_esc(nm)}</text>')
        lx += 130
    lines.append("</svg>")
    return "\n".join(lines)


def _render_series_svg(timeline: list[dict[str, Any]]) -> str:
    w, h = 760, 220
    pl, pr, pt, pb = 54, 24, 24, 34
    cw, ch = w - pl - pr, h - pt - pb
    if len(timeline) < 2:
        return (
            f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="No series data">'
            f'<rect width="{w}" height="{h}" rx="10" fill="#0f172a"/>'
            f'<text x="380" y="114" text-anchor="middle" fill="#94a3b8" font-size="13">'
            f'Insufficient samples for timeline chart</text></svg>'
        )

    deltas = timeline[1:]
    series_defs = [
        ("delta_tx_pkts", "#38bdf8", "dTX pkts"),
        ("delta_rx_pkts", "#34d399", "dRX pkts"),
        ("delta_ul_db_saved", "#a78bfa", "dUL DB saved"),
        ("delta_volte_imm", "#fbbf24", "dVoLTE imm"),
    ]
    max_v = max(1, max(max(0, int(p.get(k, 0))) for p in deltas for k, _, _ in series_defs))

    lines: list[str] = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Baseband Delta Timeline">',
        f'<rect width="{w}" height="{h}" rx="10" fill="#0f172a" stroke="#1e293b"/>',
    ]
    for step in range(5):
        gy = pt + (ch * step) / 4.0
        gv = int(round(max_v * (4 - step) / 4.0))
        lines.append(f'<line x1="{pl}" y1="{gy:.1f}" x2="{w - pr}" y2="{gy:.1f}" stroke="#1e293b" stroke-width="1"/>')
        lines.append(f'<text x="{pl - 8}" y="{gy + 4:.1f}" text-anchor="end" fill="#64748b" font-size="10">{gv}</text>')

    n = len(deltas)
    x_coords = [pl + (cw * i / max(1, n - 1)) if n > 1 else pl + cw / 2.0 for i in range(n)]
    for i, p in enumerate(deltas):
        lbl = _esc(f"{timeline[i]['label']}->{p['label']}")
        lines.append(
            f'<text x="{x_coords[i]:.1f}" y="{h - 10}" text-anchor="middle" fill="#94a3b8" font-size="10">{lbl}</text>'
        )

    for key, color, _name in series_defs:
        pts: list[str] = []
        for i, p in enumerate(deltas):
            val = max(0, int(p.get(key, 0)))
            py = pt + ch - (ch * val / max_v)
            pts.append(f"{x_coords[i]:.1f},{py:.1f}")
        lines.append(
            f'<polyline fill="none" stroke="{color}" stroke-width="2.4" stroke-linejoin="round" '
            f'points="{" ".join(pts)}"/>'
        )
        for i, p in enumerate(deltas):
            val = max(0, int(p.get(key, 0)))
            py = pt + ch - (ch * val / max_v)
            lines.append(f'<circle cx="{x_coords[i]:.1f}" cy="{py:.1f}" r="3.5" fill="{color}"/>')

    lx = pl
    for _key, color, name in series_defs:
        lines.append(f'<rect x="{lx}" y="6" width="10" height="10" rx="2" fill="{color}"/>')
        lines.append(f'<text x="{lx + 14}" y="15" fill="#cbd5e1" font-size="11">{_esc(name)}</text>')
        lx += 126
    lines.append("</svg>")
    return "\n".join(lines)


def _render_kpi_bars_svg(bars: list[tuple[str, float, str, str]]) -> str:
    w, row_h = 760, 36
    h = 24 + len(bars) * row_h
    lines: list[str] = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Baseband Offload & Latency Gauges">',
        f'<rect width="{w}" height="{h}" rx="10" fill="#0f172a" stroke="#1e293b"/>',
    ]
    for i, (label, pct, text_val, color) in enumerate(bars):
        y = 18 + i * row_h
        clamped = max(0.0, min(100.0, pct))
        bw = 420.0 * clamped / 100.0
        lines.append(f'<text x="16" y="{y + 15}" fill="#cbd5e1" font-size="12">{_esc(label)}</text>')
        lines.append(f'<rect x="210" y="{y + 3}" width="420" height="16" rx="4" fill="#1e293b"/>')
        lines.append(f'<rect x="210" y="{y + 3}" width="{bw:.1f}" height="16" rx="4" fill="{color}"/>')
        lines.append(f'<text x="642" y="{y + 15}" fill="#f8fafc" font-size="12">{_esc(text_val)}</text>')
    lines.append("</svg>")
    return "\n".join(lines)


def render_report_html(payload: dict[str, Any]) -> str:
    """Render a zero-dependency, pure-LF, XSS-escaped single-file offline HTML5 baseband dashboard."""
    schema = str(payload.get("schema", VERIFY_SCHEMA))
    status = str(payload.get("status", "FAIL"))
    badge_bg = "#065f46" if status == "PASS" else "#7f1d1d"
    badge_fg = "#6ee7b7" if status == "PASS" else "#fca5a5"
    profile = str(payload.get("profile", payload.get("mode", "any")))

    latest = payload.get("latest") if schema == SERIES_SCHEMA else payload
    if not isinstance(latest, dict):
        latest = {}
    ipa = latest.get("ipa", {}) if isinstance(latest.get("ipa"), dict) else {}
    qmi = latest.get("qmi", {}) if isinstance(latest.get("qmi"), dict) else {}

    tx_pkts = _nested_int(ipa, "traffic", "tx_pkts")
    rx_pkts = _nested_int(ipa, "traffic", "rx_pkts")
    ul_batches = _nested_int(ipa, "w8", "ul_batches")
    ul_db_saved = _nested_int(ipa, "w8", "ul_db_saved")
    volte_imm = _nested_int(ipa, "w8", "volte_imm")
    mc_hit = _nested_int(ipa, "w6", "rx_mbuf_hits")
    mc_mis = _nested_int(ipa, "w6", "rx_mbuf_misses")
    rb_sub = _nested_int(ipa, "w7", "rx_batch_submits")
    rb_mul = _nested_int(ipa, "w7", "rx_batch_multi")
    p1_lat = _nested_int(ipa, "w7", "pdp1_wake_lat_max_ms")
    p1_gap = _nested_int(ipa, "gsi_irq", "pdp1_gap_max_ms")
    p1_g60 = _nested_int(ipa, "gsi_irq", "pdp1_gaps_gt60ms")
    dsds = qmi.get("dsds", {}) if isinstance(qmi.get("dsds"), dict) else {}

    cache_pct = round(100.0 * mc_hit / max(1, mc_hit + mc_mis), 1)
    rx_mul_pct = round(100.0 * rb_mul / max(1, rb_sub), 1)
    ul_sav_pct = round(100.0 * ul_db_saved / max(1, tx_pkts), 1)

    if schema == SERIES_SCHEMA and "timeline" in payload:
        svg_block = _render_series_svg(payload.get("timeline", []))
    elif schema == SERIAL_SCHEMA and "milestones" in payload:
        svg_block = _render_serial_svg(payload.get("milestones", []))
    elif schema == DIFF_SCHEMA and "metrics" in payload:
        svg_block = _render_diff_svg(payload.get("metrics", []))
    elif schema == TREND_SCHEMA and isinstance(payload.get("waves"), list):
        svg_block = _render_trend_svg(payload.get("waves", []))
    elif schema in (BUNDLE_VERIFY_SCHEMA, CELLULAR_E2E_SCHEMA) and isinstance(payload.get("checks"), list):
        chks = payload.get("checks", [])
        svg_block = _render_kpi_bars_svg(
            [
                (
                    str(c.get("name", "gate"))[:28],
                    100.0 if c.get("pass") else 12.0,
                    "PASS" if c.get("pass") else "FAIL",
                    "#34d399" if c.get("pass") else "#f87171",
                )
                for c in chks
            ]
        )
    else:
        lat_pct = max(0.0, min(100.0, 100.0 - (p1_lat / 5.0)))
        svg_block = _render_kpi_bars_svg(
            [
                ("RX Mbuf Cache Hit", cache_pct, f"{cache_pct:.1f}% ({mc_hit}/{mc_hit + mc_mis})", "#34d399"),
                ("RX Multi-Pkt Batch", rx_mul_pct, f"{rx_mul_pct:.1f}% ({rb_mul}/{rb_sub})", "#38bdf8"),
                ("UL Doorbell Savings", ul_sav_pct, f"{ul_sav_pct:.1f}% (saved={ul_db_saved})", "#a78bfa"),
                ("VoLTE Wake Margin", lat_pct, f"{p1_lat} ms / 500 ms max", "#fbbf24"),
            ]
        )

    extra_table_html = ""
    if schema == SERIES_SCHEMA and "timeline" in payload:
        rows = []
        for p in payload.get("timeline", []):
            rows.append(
                "<tr>"
                f"<td>{_esc(p.get('label'))}</td>"
                f"<td>{_esc(p.get('status'))}</td>"
                f"<td>{_esc(p.get('tx_pkts'))} (+{_esc(p.get('delta_tx_pkts'))})</td>"
                f"<td>{_esc(p.get('rx_pkts'))} (+{_esc(p.get('delta_rx_pkts'))})</td>"
                f"<td>{_esc(p.get('ul_batches'))} / saved {_esc(p.get('ul_db_saved'))} (+{_esc(p.get('delta_ul_db_saved'))})</td>"
                f"<td>{_esc(p.get('volte_imm'))} (+{_esc(p.get('delta_volte_imm'))})</td>"
                f"<td>{_esc(p.get('pdp1_gap_max_ms'))} ms (g60={_esc(p.get('pdp1_gaps_gt60ms'))})</td>"
                "</tr>"
            )
        extra_table_html = (
            "<h2>Time-Series Samples</h2>"
            "<table><thead><tr>"
            "<th>Sample</th><th>Status</th><th>TX Pkts</th><th>RX Pkts</th>"
            "<th>W8 UL Batch</th><th>VoLTE Imm</th><th>VoLTE Gap</th>"
            "</tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
        )
    elif schema == SERIAL_SCHEMA and "milestones" in payload:
        rows = []
        for m in payload.get("milestones", []):
            rows.append(
                "<tr>"
                f"<td>L{_esc(m.get('line'))}</td>"
                f"<td>{_esc(m.get('kind'))}</td>"
                f"<td>{_esc(m.get('label'))}</td>"
                f"<td>{'OK' if m.get('ok') else 'FAULT'}</td>"
                "</tr>"
            )
        extra_table_html = (
            "<h2>COM6 Baseband Boot &amp; Dataplane Milestones</h2>"
            "<table><thead><tr>"
            "<th>Line</th><th>Category</th><th>Event</th><th>State</th>"
            "</tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
        )
    elif schema == DIFF_SCHEMA and "metrics" in payload:
        rows = []
        for m in payload.get("metrics", []):
            rows.append(
                "<tr>"
                f"<td>{_esc(m.get('name'))}</td>"
                f"<td>{_esc(m.get('base'))} {_esc(m.get('unit'))}</td>"
                f"<td>{_esc(m.get('cand'))} {_esc(m.get('unit'))}</td>"
                f"<td>{_esc(m.get('delta'))}</td>"
                f"<td>{_esc(m.get('outcome'))}</td>"
                "</tr>"
            )
        extra_table_html = (
            "<h2>Cross-Wave Metric Comparison</h2>"
            "<table><thead><tr>"
            "<th>Metric</th><th>Baseline</th><th>Candidate</th><th>Delta</th><th>Outcome</th>"
            "</tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
        )
    elif schema == TREND_SCHEMA and isinstance(payload.get("waves"), list):
        rows = []
        for rw in payload.get("waves", []):
            rows.append(
                "<tr>"
                f"<td>{_esc(rw.get('wave'))}</td>"
                f"<td>{_esc(rw.get('status'))}</td>"
                f"<td>{_esc(rw.get('ipa_state_name'))}</td>"
                f"<td>{_esc(rw.get('tx_pkts'))} / {_esc(rw.get('rx_pkts'))}</td>"
                f"<td>{_esc(rw.get('rx_cache_hit_pct'))}% / {_esc(rw.get('rx_multi_batch_pct'))}%</td>"
                f"<td>{_esc(rw.get('ul_db_save_pct'))}%</td>"
                f"<td>{_esc(rw.get('pdp1_wake_lat_max_ms'))} ms / vi={_esc(rw.get('volte_imm'))}</td>"
                "</tr>"
            )
        extra_table_html = (
            "<h2>Multi-Wave Baseband Evolution Ledger</h2>"
            "<table><thead><tr>"
            "<th>Wave</th><th>Status</th><th>IPA State</th><th>TX / RX</th>"
            "<th>RX Cache / Batch</th><th>UL DB Save</th><th>VoLTE Wake / Imm</th>"
            "</tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
        )
    elif schema in (BUNDLE_VERIFY_SCHEMA, CELLULAR_E2E_SCHEMA) and isinstance(payload.get("checks"), list):
        rows = []
        for c in payload.get("checks", []):
            rows.append(
                "<tr>"
                f"<td>{_esc(c.get('name'))}</td>"
                f"<td>{'PASS' if c.get('pass') else 'FAIL'}</td>"
                f"<td>{_esc(c.get('detail'))}</td>"
                "</tr>"
            )
        tbl_title = (
            "Cellular 4G/5G + VoLTE/IMS Automated E2E Checks"
            if schema == CELLULAR_E2E_SCHEMA
            else "Signed Bundle 8-Gate Tamper-Evident Audit"
        )
        extra_table_html = (
            f"<h2>{tbl_title}</h2>"
            "<table><thead><tr>"
            "<th>Gate</th><th>Verdict</th><th>Detail</th>"
            "</tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
        )
    elif isinstance(payload.get("results"), list):
        rows = []
        for r in payload.get("results", []):
            rows.append(
                "<tr>"
                f"<td>{_esc(r.get('fixture'))}</td>"
                f"<td>{_esc(r.get('schema'))}</td>"
                f"<td>{_esc(r.get('status'))}</td>"
                f"<td>{'PASS' if r.get('expect_pass') else 'FAIL'}</td>"
                f"<td>{'MATCH' if r.get('fixture_matched') else 'MISMATCH'}</td>"
                f"<td>{_esc(len(r.get('errors', [])))}</td>"
                "</tr>"
            )
        extra_table_html = (
            "<h2>Offline Fixture Matrix</h2>"
            "<table><thead><tr>"
            "<th>Fixture</th><th>Schema</th><th>Verdict</th><th>Expected</th><th>Result</th><th>Errors</th>"
            "</tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
        )

    errs = payload.get("errors", [])
    warns = payload.get("warnings", [])
    err_items = "".join(f"<li>{_esc(e)}</li>" for e in errs) or "<li>None (0 errors)</li>"
    warn_items = "".join(f"<li>{_esc(w)}</li>" for w in warns) or "<li>None (0 warnings)</li>"

    dsds_desc = (
        f"pol={dsds.get('policy')} sim=0x{int(dsds.get('sim_present_mask', 0)):x}/"
        f"0x{int(dsds.get('sim_absent_mask', 0)):x} tgt=0x{int(dsds.get('applied_mask', 0)):x} "
        f"4b={dsds.get('auto_4b_triggers')}"
        if dsds
        else "IPA-only mode (no QMI stats)"
    )

    out = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>NX789J Cellular Baseband Diagnostic Report ({_esc(status)})</title>
<style>
body{{margin:0;padding:24px;background:#020617;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;line-height:1.45}}
.wrap{{max-width:960px;margin:0 auto}}
.hdr{{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;border-bottom:1px solid #1e293b;padding-bottom:14px;margin-bottom:18px}}
.badge{{display:inline-block;padding:4px 12px;border-radius:999px;font-weight:700;font-size:13px;background:{badge_bg};color:{badge_fg}}}
.pills{{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:18px}}
.pill{{background:#0f172a;border:1px solid #1e293b;border-radius:6px;padding:4px 10px;font-size:12px;color:#94a3b8}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:20px}}
.card{{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:14px}}
.card h3{{margin:0 0 6px;font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:#94a3b8}}
.card .v{{font-size:20px;font-weight:700;color:#f8fafc}}
.card .s{{font-size:12px;color:#94a3b8;margin-top:4px}}
h2{{font-size:15px;color:#cbd5e1;margin:20px 0 10px}}
table{{width:100%;border-collapse:collapse;background:#0f172a;border:1px solid #1e293b;border-radius:8px;overflow:hidden;font-size:12px}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #1e293b}}
th{{background:#1e293b;color:#cbd5e1}}
ul{{background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:12px 26px;font-size:12px}}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <h1 style="margin:0;font-size:20px">NX789J SM8750 Baseband Diagnostic Dashboard</h1>
      <div style="font-size:12px;color:#94a3b8">Schema: {_esc(schema)} &middot; Profile: {_esc(profile)}</div>
    </div>
    <span class="badge">{_esc(status)}</span>
  </div>
  <div class="pills">
    <span class="pill">READ-ONLY: {_esc(payload.get("readonly", True))}</span>
    <span class="pill">LUN5 TOUCHED: {_esc(payload.get("lun5_touched", False))}</span>
    <span class="pill">ZERO-PII: {_esc(payload.get("zero_pii_ok", True))}</span>
    <span class="pill">SAMPLES: {_esc(payload.get("sample_count", payload.get("total", 1)))}</span>
    {f'<span class="pill">TIER: {_esc(payload.get("diagnostic_tier"))}</span>' if payload.get("diagnostic_tier") else ""}
  </div>
  {f'<div class="card" style="margin-bottom:16px"><h3>Diagnostic Guidance</h3><div class="s">{_esc(payload.get("remediation_hint"))}</div></div>' if payload.get("remediation_hint") else ""}
  <div class="grid">
    <div class="card">
      <h3>IPA v5.5 Data Plane</h3>
      <div class="v">{_esc(tx_pkts)} TX / {_esc(rx_pkts)} RX</div>
      <div class="s">W8 UL batches={_esc(ul_batches)}, DB saved={_esc(ul_db_saved)} ({_esc(ul_sav_pct)}%)</div>
    </div>
    <div class="card">
      <h3>RX Offload</h3>
      <div class="v">{_esc(cache_pct)}% Cache Hit</div>
      <div class="s">ifnet_input_extended multi={_esc(rx_mul_pct)}% ({_esc(rb_mul)}/{_esc(rb_sub)})</div>
    </div>
    <div class="card">
      <h3>VoLTE pdp_ip1</h3>
      <div class="v">{_esc(volte_imm)} Imm TX</div>
      <div class="s">max gap={_esc(p1_gap)} ms (g60={_esc(p1_g60)}), wake lat={_esc(p1_lat)} ms</div>
    </div>
    <div class="card">
      <h3>DSDS 0x004B Guard</h3>
      <div class="v">{_esc("STABLE" if payload.get("dsds_stable_ok", True) else "THRASH")}</div>
      <div class="s">{_esc(dsds_desc)}</div>
    </div>
  </div>
  <h2>Telemetry Visualization</h2>
  {svg_block}
  {extra_table_html}
  <h2>Errors</h2>
  <ul>{err_items}</ul>
  <h2>Warnings</h2>
  <ul>{warn_items}</ul>
</div>
</body>
</html>
"""
    return out.replace("\r\n", "\n").replace("\r", "")


def render_report_md(payload: dict[str, Any]) -> str:
    """Render a concise pure-LF Markdown summary for overnight pipeline logs."""
    schema = str(payload.get("schema", VERIFY_SCHEMA))
    status = str(payload.get("status", "FAIL"))
    profile = str(payload.get("profile", payload.get("mode", "any")))
    lines = [
        f"# NX789J Baseband Verification Report (`{status}`)",
        "",
        f"- **Schema**: `{schema}`",
        f"- **Profile**: `{profile}`",
        f"- **Safety**: `readonly={payload.get('readonly', True)}`, `lun5_touched={payload.get('lun5_touched', False)}`, `zero_pii_ok={payload.get('zero_pii_ok', True)}`",
    ]
    if payload.get("diagnostic_tier"):
        lines.append(
            f"- **Diagnostic Tier**: `{payload.get('diagnostic_tier')}` — {payload.get('remediation_hint', '')}"
        )
    if schema == SERIES_SCHEMA and "timeline" in payload:
        sm = payload.get("summary", {})
        lines.extend(
            [
                f"- **Series Invariants**: `samples={payload.get('sample_count')}`, `monotonic_ok={payload.get('monotonic_ok')}`, `volte_jitter_ok={payload.get('volte_jitter_ok')}`, `dsds_stable_ok={payload.get('dsds_stable_ok')}`, `gsi_irq_clean={payload.get('gsi_irq_clean')}`",
                f"- **Deltas**: `dTX={sm.get('total_delta_tx_pkts')}`, `dRX={sm.get('total_delta_rx_pkts')}`, `dUL_batches={sm.get('total_delta_ul_batches')}`, `dUL_db_saved={sm.get('total_delta_ul_db_saved')}`, `dVoLTE_imm={sm.get('total_delta_volte_imm')}`",
                "",
                "| Sample | Status | TX (dTX) | RX (dRX) | W8 UL Batch / DB Saved | VoLTE Imm | Gap Max (g60) |",
                "| :--- | :--- | ---: | ---: | :--- | ---: | :--- |",
            ]
        )
        for p in payload.get("timeline", []):
            lines.append(
                f"| {p['label']} | {p['status']} | {p['tx_pkts']} (+{p['delta_tx_pkts']}) | "
                f"{p['rx_pkts']} (+{p['delta_rx_pkts']}) | {p['ul_batches']} / {p['ul_db_saved']} (+{p['delta_ul_db_saved']}) | "
                f"{p['volte_imm']} (+{p['delta_volte_imm']}) | {p['pdp1_gap_max_ms']} ms (g60={p['pdp1_gaps_gt60ms']}) |"
            )
    elif schema == SERIAL_SCHEMA and "milestones" in payload:
        lines.extend(
            [
                f"- **COM6 Bring-Up**: `hw_start_ok={payload.get('hw_start_ok')}`, `phases={len(payload.get('phases_seen', []))}/7`, `data_ready_count={payload.get('data_ready_count')}`, `ssr_count={payload.get('ssr_count')}`",
                f"- **Faults / VoLTE / DSDS**: `gsi_storm={payload.get('gsi_irq_storm_count')}`, `hw_err={payload.get('hw_err_count')}`, `smmu_fault={payload.get('smmu_fault_count')}`, `dsds_4b_masks={payload.get('dsds_004b_masks')}`, `pdp1_wake_max_ms={payload.get('pdp1_wake_max_ms')}`",
                "",
                "| Line | Category | Milestone | State |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for m in payload.get("milestones", []):
            lines.append(f"| L{m['line']} | {m['kind']} | {m['label']} | {'OK' if m['ok'] else 'FAULT'} |")
    elif schema == DIFF_SCHEMA and "metrics" in payload:
        lines.extend(
            [
                f"- **Cross-Wave Diff**: `base={payload.get('base_status')}` -> `cand={payload.get('cand_status')}` (`verdict={payload.get('verdict')}`, `improvements={len(payload.get('improvements', []))}`, `regressions={len(payload.get('regressions', []))}`)",
                "",
                "| Metric | Baseline | Candidate | Delta | Outcome |",
                "| :--- | ---: | ---: | ---: | :--- |",
            ]
        )
        for m in payload.get("metrics", []):
            lines.append(
                f"| {m['name']} | {m['base']} {m['unit']} | {m['cand']} {m['unit']} | {m['delta']} | {m['outcome']} |"
            )
    elif schema == TREND_SCHEMA and isinstance(payload.get("waves"), list):
        lines.extend(
            [
                f"- **Multi-Wave Trend**: `waves={payload.get('wave_count', len(payload.get('waves', [])))}`, `trajectory={payload.get('trajectory')}`, `recovered={payload.get('recovered_steps', 0)}`, `improved={payload.get('improved_steps', 0)}`, `regressed={payload.get('regressed_steps', 0)}`",
                "",
                "| Wave | Status | IPA State | TX / RX | RX Cache / Batch | UL DB Save | VoLTE Wake / Imm |",
                "| :--- | :---: | :--- | ---: | :--- | ---: | :--- |",
            ]
        )
        for rw in payload.get("waves", []):
            lines.append(
                f"| `{rw.get('wave')}` | **{rw.get('status')}** | {rw.get('ipa_state_name')} | "
                f"{rw.get('tx_pkts')} / {rw.get('rx_pkts')} | {rw.get('rx_cache_hit_pct')}% / {rw.get('rx_multi_batch_pct')}% | "
                f"{rw.get('ul_db_save_pct')}% | {rw.get('pdp1_wake_lat_max_ms')} ms / vi={rw.get('volte_imm')} |"
            )
    elif schema == BUNDLE_VERIFY_SCHEMA and isinstance(payload.get("checks"), list):
        lines.extend(
            [
                f"- **Bundle Audit**: `wave={payload.get('wave_name')}`, `checks={payload.get('checks_passed')}/{int(payload.get('checks_passed', 0)) + int(payload.get('checks_failed', 0))}`, `artifacts={payload.get('artifact_count', 0)}`, `require_pass={payload.get('require_pass', False)}`",
                "",
                "| Gate | Result | Detail |",
                "| :--- | :---: | :--- |",
            ]
        )
        for c in payload.get("checks", []):
            lines.append(f"| `{c.get('name')}` | **{'PASS' if c.get('pass') else 'FAIL'}** | {c.get('detail')} |")
    elif schema == CELLULAR_E2E_SCHEMA and isinstance(payload.get("checks"), list):
        sim = payload.get("sim_uim_nas", {})
        p0 = payload.get("pdp0_data_plane", {})
        p1 = payload.get("pdp1_volte_ims", {})
        pr = p0.get("probe", {}) if isinstance(p0.get("probe"), dict) else {}
        lines.extend(
            [
                f"- **Cellular E2E**: `rat={sim.get('rat')}`, `registered={sim.get('registered')}`, `bars={sim.get('signal', {}).get('bars', 0)}`, `method={pr.get('method')}`, `pdp0_rtt_avg={pr.get('rtt_avg_ms')}ms`, `loss={pr.get('loss_pct')}%`, `wifi_en0_uninterrupted={p0.get('wifi_en0_uninterrupted')}`, `pdp1_ims={p1.get('ims_registered_evidence')}`",
                "",
                "| Check | Result | Detail |",
                "| :--- | :---: | :--- |",
            ]
        )
        for c in payload.get("checks", []):
            lines.append(f"| `{c.get('name')}` | **{'PASS' if c.get('pass') else 'FAIL'}** | {c.get('detail')} |")
    elif isinstance(payload.get("results"), list):
        lines.append(f"- **Offline Fixtures**: `{payload.get('matched')}/{payload.get('total')}` matched")
    else:
        ipa = payload.get("ipa", {})
        lines.append(
            f"- **IPA**: `tx={_nested_int(ipa, 'traffic', 'tx_pkts')}`, `rx={_nested_int(ipa, 'traffic', 'rx_pkts')}`, "
            f"`w8_ub={_nested_int(ipa, 'w8', 'ul_batches')}/{_nested_int(ipa, 'w8', 'ul_db_saved')}`, `volte_imm={_nested_int(ipa, 'w8', 'volte_imm')}`"
        )

    errs = payload.get("errors", [])
    warns = payload.get("warnings", [])
    lines.extend(["", f"- **Errors ({len(errs)})**: `{errs}`", f"- **Warnings ({len(warns)})**: `{warns}`", ""])
    return "\n".join(lines).replace("\r\n", "\n").replace("\r", "")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_safe_bundle_relpath(bundle_root: Path, rel: str) -> bool:
    if not rel or rel.startswith("/") or rel.startswith("\\") or "\\" in rel or ":" in rel:
        return False
    parts = Path(rel).parts
    if not parts or any(p in ("", ".", "..") for p in parts):
        return False
    try:
        root_res = bundle_root.resolve()
        cand_res = (root_res / rel).resolve()
        return cand_res.is_relative_to(root_res) and cand_res != root_res
    except Exception:
        return False


def export_baseband_bundle(
    payload: dict[str, Any],
    bundle_dir: Path,
    wave_name: str | None = None,
) -> dict[str, Any]:
    """Export self-contained tamper-evident pure-LF zero-CDN baseband archive (`bundle_manifest.json` + `SHA256SUMS.txt`)."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    schema = str(payload.get("schema") or VERIFY_SCHEMA)
    if schema == DIFF_SCHEMA:
        primary_name = "baseband_diff.json"
    elif schema == TREND_SCHEMA:
        primary_name = "baseband_trend.json"
    elif schema == BUNDLE_VERIFY_SCHEMA:
        primary_name = "baseband_bundle_verify.json"
    elif schema == CELLULAR_E2E_SCHEMA:
        primary_name = "baseband_cellular_e2e.json"
    elif schema == SERIAL_SCHEMA:
        primary_name = "baseband_serial.json"
    elif schema == SERIES_SCHEMA:
        primary_name = "baseband_series.json"
    else:
        primary_name = "baseband_verdict.json"

    primary_bytes = (json.dumps(payload, indent=2, sort_keys=True) + "\n").replace("\r\n", "\n").encode("utf-8")
    (bundle_dir / primary_name).write_bytes(primary_bytes)
    (bundle_dir / "baseband_report.html").write_bytes(render_report_html(payload).encode("utf-8"))
    (bundle_dir / "baseband_report.md").write_bytes(render_report_md(payload).encode("utf-8"))
    if schema in (TREND_SCHEMA, SERIES_SCHEMA):
        (bundle_dir / "baseband_ledger.csv").write_bytes(render_report_csv(payload).encode("utf-8"))

    artifacts: list[dict[str, Any]] = []
    for fp in sorted(bundle_dir.rglob("*")):
        if not fp.is_file() or fp.name in ("bundle_manifest.json", "SHA256SUMS.txt"):
            continue
        raw = fp.read_bytes()
        rel = fp.relative_to(bundle_dir).as_posix()
        artifacts.append({"path": rel, "bytes": len(raw), "sha256": _sha256_bytes(raw)})

    status_u = str(payload.get("status") or payload.get("verdict") or "FAIL").upper()
    overall_pass = bool(payload.get("overall_pass")) if "overall_pass" in payload else (status_u == "PASS")
    wave_id = str(wave_name or payload.get("wave_name") or "latest").strip() or "latest"
    ro_ok = bool(payload.get("readonly", True))
    lun5_ok = bool(payload.get("lun5_touched", False))
    pii_ok = bool(payload.get("zero_pii_ok", True))
    manifest: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "readonly": ro_ok,
        "lun5_touched": lun5_ok,
        "zero_pii_ok": pii_ok,
        "safety_invariants_ok": ro_ok and (not lun5_ok) and pii_ok,
        "wave_name": wave_id,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "primary_schema": schema,
        "primary_artifact": primary_name,
        "artifact_count": len(artifacts) + 1,
        "artifacts": artifacts,
    }
    man_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").replace("\r\n", "\n").encode("utf-8")
    (bundle_dir / "bundle_manifest.json").write_bytes(man_bytes)

    sum_entries = sorted(
        [(a["path"], a["sha256"]) for a in artifacts] + [("bundle_manifest.json", _sha256_bytes(man_bytes))],
        key=lambda x: x[0],
    )
    sums_text = "".join(f"{h}  {p}\n" for p, h in sum_entries)
    (bundle_dir / "SHA256SUMS.txt").write_bytes(sums_text.encode("utf-8"))
    return manifest


def verify_baseband_bundle(
    bundle_dir: Path,
    *,
    require_pass: bool = False,
) -> dict[str, Any]:
    """Strictly read-only 7-gate integrity, SHA-256, pure-LF, zero-CDN/XSS, zero-PII & anti-tamper bundle auditor."""
    checks: list[dict[str, Any]] = []
    failures: list[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    man_path = bundle_dir / "bundle_manifest.json"
    sums_path = bundle_dir / "SHA256SUMS.txt"
    man: dict[str, Any] = {}
    man_ok = False
    missing_core: list[str] = []

    # 1. Directory, required core files & manifest structure
    if bundle_dir.is_dir():
        for req_f in ("bundle_manifest.json", "SHA256SUMS.txt", "baseband_report.html", "baseband_report.md"):
            if not (bundle_dir / req_f).is_file():
                missing_core.append(req_f)
        if man_path.is_file():
            try:
                loaded = json.loads(man_path.read_text(encoding="utf-8"))
                if (
                    isinstance(loaded, dict)
                    and loaded.get("schema") == BUNDLE_SCHEMA
                    and loaded.get("readonly") is True
                    and isinstance(loaded.get("artifacts"), list)
                    and isinstance(loaded.get("primary_artifact"), str)
                    and _is_safe_bundle_relpath(bundle_dir, loaded["primary_artifact"])
                ):
                    man = loaded
                    if not (bundle_dir / man["primary_artifact"]).is_file():
                        missing_core.append(man["primary_artifact"])
                    else:
                        man_ok = True
            except Exception:
                man_ok = False
    _chk(
        "bundle_dir_and_manifest_valid",
        bundle_dir.is_dir() and man_ok and len(missing_core) == 0,
        f"manifest_ok={man_ok} missing_core={missing_core}",
    )

    # 2. Cryptographic GNU SHA256SUMS.txt & manifest artifact consistency (zero path traversal)
    sum_errs: list[str] = []
    tracked_paths: set[str] = set()
    if bundle_dir.is_dir() and sums_path.is_file():
        sum_lines = [ln for ln in sums_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        if not sum_lines:
            sum_errs.append("EMPTY_SHA256SUMS_TXT")
        for ln in sum_lines:
            m_sum = re.fullmatch(r"([0-9a-f]{64})  (.+)", ln)
            if not m_sum:
                sum_errs.append(f"MALFORMED_SUM:{ln[:48]}")
                continue
            exp_hex, rel_p = m_sum.group(1), m_sum.group(2)
            if not _is_safe_bundle_relpath(bundle_dir, rel_p):
                sum_errs.append(f"UNSAFE_PATH:{rel_p[:48]}")
                continue
            tracked_paths.add(rel_p)
            fp = bundle_dir / rel_p
            if not fp.is_file():
                sum_errs.append(f"MISSING_FILE:{rel_p}")
                continue
            if _sha256_bytes(fp.read_bytes()) != exp_hex:
                sum_errs.append(f"SHA256_MISMATCH:{rel_p}")
        if "bundle_manifest.json" not in tracked_paths:
            sum_errs.append("UNTRACKED_MANIFEST")
    else:
        sum_errs.append("SHA256SUMS_UNAVAILABLE")

    man_errs: list[str] = []
    manifest_paths: set[str] = set()
    if man_ok and bundle_dir.is_dir():
        for art in man.get("artifacts", []):
            if not isinstance(art, dict):
                man_errs.append("MALFORMED_ARTIFACT_ENTRY")
                continue
            rel = str(art.get("path") or "")
            if not _is_safe_bundle_relpath(bundle_dir, rel):
                man_errs.append(f"UNSAFE_MANIFEST_PATH:{rel[:48]}")
                continue
            manifest_paths.add(rel)
            fp = bundle_dir / rel
            if not fp.is_file():
                man_errs.append(f"MISSING:{rel}")
                continue
            raw = fp.read_bytes()
            if len(raw) != int(art.get("bytes", -1)) or _sha256_bytes(raw) != str(art.get("sha256") or ""):
                man_errs.append(f"MANIFEST_MISMATCH:{rel}")
        if man.get("primary_artifact") not in manifest_paths:
            man_errs.append("PRIMARY_ARTIFACT_UNLISTED")
        if tracked_paths and (manifest_paths | {"bundle_manifest.json"}) != tracked_paths:
            man_errs.append("MANIFEST_SHA256SUMS_SET_MISMATCH")
        if int(man.get("artifact_count", -1)) != len(manifest_paths) + 1:
            man_errs.append("ARTIFACT_COUNT_MISMATCH")
    _chk(
        "sha256sums_and_manifest_verified",
        len(sum_errs) == 0 and len(man_errs) == 0 and len(tracked_paths) > 0,
        f"verified={len(tracked_paths)} sum_errs={sum_errs[:4]} man_errs={man_errs[:4]}",
    )

    # 3. Zero untracked / rogue injected files inside bundle_dir
    untracked: list[str] = []
    if bundle_dir.is_dir() and sums_path.is_file():
        for fp in sorted(bundle_dir.rglob("*")):
            if not fp.is_file() or fp.name == "SHA256SUMS.txt":
                continue
            rel = fp.relative_to(bundle_dir).as_posix()
            if rel not in tracked_paths:
                untracked.append(rel)
    _chk(
        "no_untracked_files_in_bundle",
        bundle_dir.is_dir() and sums_path.is_file() and len(untracked) == 0,
        f"untracked={untracked[:5]}",
    )

    # 4. Pure LF (CR=0) across all text artifacts
    cr_files: list[str] = []
    text_exts = {".html", ".md", ".csv", ".json", ".txt", ".log"}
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

    # 5. Zero external URLs, zero <script> tags & inline <svg> in all HTML artifacts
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
            if "<svg " not in txt:
                html_issues.append(f"{rel}:missing_svg")
    _chk(
        "html_zero_cdn_script_svg_safe",
        html_checked >= 1 and len(html_issues) == 0,
        f"html_checked={html_checked} issues={html_issues[:5]}",
    )

    # 6. JSON contracts parseable, readonly=true, lun5_touched=false & zero-PII across ALL text files
    json_issues: list[str] = []
    pii_issues: list[str] = []
    json_checked = 0
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*")):
            if not fp.is_file():
                continue
            rel = fp.relative_to(bundle_dir).as_posix()
            ext = fp.suffix.lower()
            if ext in text_exts:
                txt = fp.read_text(encoding="utf-8", errors="replace")
                hits = check_zero_pii(txt)
                if hits:
                    pii_issues.append(f"{rel}:{','.join(hits)}")
                if ext == ".json":
                    json_checked += 1
                    try:
                        doc = json.loads(txt)
                    except Exception as exc:
                        json_issues.append(f"{rel}:invalid_json({exc})")
                        continue
                    if not isinstance(doc, dict):
                        json_issues.append(f"{rel}:root_not_object")
                        continue
                    if doc.get("readonly") is not True:
                        json_issues.append(f"{rel}:not_readonly")
                    if doc.get("lun5_touched") is True:
                        json_issues.append(f"{rel}:lun5_touched")
                    if man_ok and rel == man.get("primary_artifact"):
                        doc_st = str(doc.get("status") or doc.get("verdict") or "FAIL").upper()
                        doc_pass = bool(doc.get("overall_pass")) if "overall_pass" in doc else (doc_st == "PASS")
                        if doc_pass != bool(man.get("overall_pass")):
                            json_issues.append(f"{rel}:manifest_verdict_mismatch")
                    if doc.get("schema") == DIFF_SCHEMA:
                        if doc.get("mode") == "offline-diff-fixture":
                            for req_k in ("results", "matched", "total"):
                                if req_k not in doc:
                                    json_issues.append(f"{rel}:diff_fixture_missing_{req_k}")
                        else:
                            for req_k in ("verdict", "overall_pass", "regressions", "metrics"):
                                if req_k not in doc:
                                    json_issues.append(f"{rel}:diff_missing_{req_k}")
                elif ext == ".csv":
                    try:
                        crows = list(csv.reader(io.StringIO(txt)))
                        if len(crows) < 2 or len(crows[0]) < 2:
                            json_issues.append(f"{rel}:csv_too_short")
                    except Exception as exc:
                        json_issues.append(f"{rel}:invalid_csv({exc})")
    zero_pii_ok = len(pii_issues) == 0
    _chk(
        "json_contracts_readonly_and_zero_pii",
        json_checked >= 2 and len(json_issues) == 0 and zero_pii_ok,
        f"json_checked={json_checked} json_issues={json_issues[:4]} pii_issues={pii_issues[:4]}",
    )

    # 7. Safety invariants & optional --require-pass gate
    saf_ok = (
        man_ok
        and man.get("readonly") is True
        and man.get("lun5_touched") is False
        and man.get("zero_pii_ok") is True
        and zero_pii_ok
    )
    ver_ok = bool(man.get("overall_pass")) if man_ok else False
    gate_ok = saf_ok and (ver_ok if require_pass else True)
    _chk(
        "manifest_safety_and_verdict_gate",
        gate_ok,
        f"safety_ok={saf_ok} overall_pass={ver_ok} require_pass={require_pass}",
    )

    # 8. Cross-artifact CSV ledger semantic/row-count/label/formula-safety consistency
    csv_issues: list[str] = []
    csv_detail = "n/a (no ledger csv for schema)"
    csv_path = bundle_dir / "baseband_ledger.csv"
    primary_schema = str(man.get("primary_schema") or "") if man_ok else ""
    primary_doc: dict[str, Any] = {}
    if man_ok and (bundle_dir / str(man["primary_artifact"])).is_file():
        try:
            loaded_p = json.loads((bundle_dir / str(man["primary_artifact"])).read_text(encoding="utf-8"))
            if isinstance(loaded_p, dict):
                primary_doc = loaded_p
        except Exception:
            primary_doc = {}
    expects_csv = primary_schema in (TREND_SCHEMA, SERIES_SCHEMA)
    if expects_csv and not csv_path.is_file():
        csv_issues.append("missing_required_baseband_ledger_csv")
    elif csv_path.is_file():
        try:
            raw_csv = csv_path.read_bytes()
            if b"\r" in raw_csv:
                csv_issues.append("csv_contains_cr")
            crows = list(csv.reader(io.StringIO(raw_csv.decode("utf-8"))))
            if len(crows) < 2:
                csv_issues.append("csv_header_or_rows_missing")
            else:
                hdr, body = crows[0], crows[1:]
                for r_i, row in enumerate(body):
                    if len(row) != len(hdr):
                        csv_issues.append(f"csv_col_count_mismatch(row={r_i})")
                    for cell in row:
                        if cell and cell[0] in ("=", "+", "-", "@", "\t") and not re.fullmatch(r"[-+]\d+(?:\.\d+)?%?", cell):
                            csv_issues.append(f"csv_unescaped_formula_cell(row={r_i})")
                if primary_schema == TREND_SCHEMA and isinstance(primary_doc.get("waves"), list):
                    exp_waves = [_csv_safe_cell(rw.get("wave")) for rw in primary_doc["waves"]]
                    got_waves = [row[0] for row in body if row]
                    if hdr[0] != "wave":
                        csv_issues.append(f"csv_trend_bad_header({hdr[0]})")
                    if len(body) != len(exp_waves):
                        csv_issues.append(f"csv_trend_row_count_drift(csv={len(body)},json={len(exp_waves)})")
                    elif got_waves != exp_waves:
                        csv_issues.append("csv_trend_wave_label_drift")
                    csv_detail = f"trend csv rows={len(body)}/{len(exp_waves)}"
                elif primary_schema == SERIES_SCHEMA and isinstance(primary_doc.get("timeline"), list):
                    exp_lbls = [_csv_safe_cell(pt.get("label")) for pt in primary_doc["timeline"]]
                    got_lbls = [row[0] for row in body if row]
                    if hdr[0] != "sample":
                        csv_issues.append(f"csv_series_bad_header({hdr[0]})")
                    if len(body) != len(exp_lbls):
                        csv_issues.append(f"csv_series_row_count_drift(csv={len(body)},json={len(exp_lbls)})")
                    elif got_lbls != exp_lbls:
                        csv_issues.append("csv_series_sample_label_drift")
                    csv_detail = f"series csv rows={len(body)}/{len(exp_lbls)}"
                else:
                    csv_detail = f"csv rows={len(body)} verified"
        except Exception as exc:
            csv_issues.append(f"csv_parse_error({exc})")
    _chk(
        "csv_ledger_semantic_consistency",
        len(csv_issues) == 0,
        csv_detail if not csv_issues else f"{csv_detail} issues={csv_issues[:4]}",
    )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    overall_pass = failed == 0 and passed == 8
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "mode": "verify-bundle",
        "status": "PASS" if overall_pass else "FAIL",
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": zero_pii_ok,
        "bundle_dir": str(bundle_dir),
        "wave_name": man.get("wave_name") if man_ok else None,
        "require_pass": bool(require_pass),
        "artifact_count": int(man.get("artifact_count", 0)) if man_ok else 0,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "errors": failures,
        "warnings": [],
    }


def write_optional_reports(
    payload: dict[str, Any],
    html_path: Path | None,
    md_path: Path | None,
    bundle_dir: Path | None = None,
    wave_name: str | None = None,
    csv_path: Path | None = None,
) -> None:
    if html_path is not None:
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_bytes(render_report_html(payload).encode("utf-8"))
    if md_path is not None:
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_bytes(render_report_md(payload).encode("utf-8"))
    if csv_path is not None:
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        csv_path.write_bytes(render_report_csv(payload).encode("utf-8"))
    if bundle_dir is not None:
        export_baseband_bundle(payload, bundle_dir, wave_name=wave_name)


def _base_qmi(dsds: str, wk: str = "wk(v=0,s=0,dv=0,g=0)") -> str:
    return (
        "svc(wds=12/12/0 dms=8/8/0 nas=40/40/0 qos=0/0/0 wms=4/4/0 voi=6/6/0 "
        "uim=24/24/0 wda=2/2/0 pdc=4/4/0 dsd=2/2/0 bsp=6/6/0 vin=2/2/0 oth=0/0/0) "
        "ms(act=1 id=0x1/0x1 b001=1 b00c=1 a000=4 u20=2/0 u6e=1 "
        "wda20=1/0 wdsa2=2/0 wds20=2/0 wds2d=2/0 nas24=8 nas4d=12 dms2d=2 app=1/4 dad5561=1) "
        "ims(1007=1,a1=2,e4=2) wms20=1 nasmux(bind=2,e03=1,v=1) "
        f"a1pt(tx=2,ok=2,er=0,e4n=2,e4s=0,e6=1,4b=1) {dsds} {wk}"
    )


def _base_ipa(
    *,
    tx: str = "tx(2400/3200000B,d=0)",
    rx: str = "rx(2400/3200000B,d=0)",
    pdp1: str = "pdp1(tx=40/3200B,rx=40/3200B)",
    girq: str = "gsi_irq(h=128,a=1,s=0,sp=0,un=0,rec=0) rx_mb=24 pdp1_gap(max=22,g60=0)",
    irq: str = "irq(g=128,i=2,err=0x0)",
    w6: str = "w6(db=960,mc=2400/0,csk=14,ew=0)",
    w7: str = "w7(b=120/80/24,fc=0/0/0,wm=0,p1w=1/1/3)",
    w8: str = "w8(ub=32/224/8,vi=40)",
) -> str:
    return (
        "en=1 st=4 ver=0x18 qmap=v5 smmu=1(cb=28,pg=64) uc=1 smp2p=1 "
        f"qmi(reg=1,req=1,rsp=1,done=1,ind=1,fltr=2) flt(2/2) cmd(5/0) {irq} "
        f"{tx} {rx} ctrl(2/2) "
        f"pdp(v4=0x1,v6=0x3,mtu=1500/1428/1500/1500) {pdp1} dad=1 "
        f"{girq} {w6} {w7} {w8}"
    )


OFFLINE_FIXTURES: dict[str, dict[str, Any]] = {
    "healthy-single-sim": {
        "expect_pass": True,
        "profile": "healthy-single-sim",
        "bb": "ready=1 in_reset=0 bootstage=2 servers=14 clients=18 ctl_reqs=32 local_handled=10 dropped=0 qmux1_tx=100 qmux1_rx=100 qmux2_tx=12 qmux2_rx=12",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        "ipa": _base_ipa(),
    },
    "healthy-dual-sim": {
        "expect_pass": True,
        "profile": "healthy-dual-sim",
        "bb": "ready=1 in_reset=0 bootstage=2 servers=14 clients=22 ctl_reqs=36 local_handled=12 dropped=0 qmux1_tx=140 qmux1_rx=140 qmux2_tx=16 qmux2_rx=16",
        "qmi": _base_qmi("dsds(p=1,sim=0x3/0x0,srv=2/2,tgt=0x3,t=1,d=0,em=0)"),
        "ipa": _base_ipa(),
    },
    "volte-active": {
        "expect_pass": True,
        "profile": "volte-active",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=1,em=0)", "wk(v=4,s=0,dv=1,g=12000)"),
        "ipa": _base_ipa(
            pdp1="pdp1(tx=180/14400B,rx=180/14400B)",
            girq="gsi_irq(h=240,a=1,s=0,sp=0,un=0,rec=0) rx_mb=16 pdp1_gap(max=24,g60=0)",
            w7="w7(b=200/110/16,fc=0/0/0,wm=3,p1w=1/1/4)",
            w8="w8(ub=18/90/8,vi=180)",
        ),
    },
    "bulk-5g-upload": {
        "expect_pass": True,
        "profile": "bulk-5g-upload",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        "ipa": _base_ipa(
            w6="w6(db=1800,mc=4096/0,csk=85,ew=0)",
            w7="w7(b=256/210/32,fc=0/0/0,wm=0,p1w=0/0/0)",
            w8="w8(ub=128/896/8,vi=0)",
        ),
    },
    "qmap-fc-backpressure": {
        "expect_pass": True,
        "profile": "qmap-fc-backpressure",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        "ipa": _base_ipa(
            w6="w6(db=640,mc=1200/0,csk=8,ew=12)",
            w7="w7(b=90/60/16,fc=3/3/12,wm=4,p1w=1/1/3)",
            w8="w8(ub=24/144/8,vi=64)",
        ),
    },
    "dark-wake-volte": {
        "expect_pass": True,
        "profile": "dark-wake-volte",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)", "wk(v=3,s=1,dv=2,g=45000)"),
        "ipa": _base_ipa(
            w7="w7(b=64/32/8,fc=0/0/0,wm=0,p1w=2/2/4)",
            w8="w8(ub=4/12/4,vi=20)",
        ),
    },
    "fail-storm-degraded": {
        "expect_pass": False,
        "profile": "any",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        "ipa": _base_ipa(
            irq="irq(g=500,i=2,err=0xdead)",
            girq="gsi_irq(h=500,a=0,s=1,sp=96,un=0,rec=3) rx_mb=8 pdp1_gap(max=180,g60=5)",
        ),
    },
    "fail-pii-leak": {
        "expect_pass": False,
        "profile": "any",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)") + " imei=351234567890123",
        "ipa": _base_ipa(),
    },
    "fail-missing-w8": {
        "expect_pass": False,
        "profile": "any",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        "ipa": _base_ipa(w8=""),
    },
    "v58-wave6-quiesced-safe": {
        "expect_pass": True,
        "profile": "quiesced-safe",
        "bb": "ready=0 in_reset=0 bootstage=0 servers=0 clients=0 ctl_reqs=0 local_handled=0 dropped=0 qmux1_tx=0 qmux1_rx=0 qmux2_tx=0 qmux2_rx=0",
        "qmi": _base_qmi("dsds(p=1,sim=0x0/0x0,srv=255/255,tgt=0x0,t=0,d=0,em=0)"),
        "ipa": (
            "en=1 st=5 ver=0x18 qmap=v5 smmu=0(cb=28,pg=0) uc=0 smp2p=0 "
            "qmi(reg=0,req=0,rsp=0,done=0,ind=0,fltr=0) flt(0/0) cmd(0/0) "
            "irq(g=0,i=0,err=0x0) tx(0/0B,d=0) rx(0/0B,d=0) ctrl(0/0) "
            "pdp(v4=0x0,v6=0x0,mtu=1500/1428/1500/1500) pdp1(tx=0/0B,rx=0/0B) dad=0 "
            "gsi_irq(h=0,a=0,s=0,sp=0,un=0,rec=0) rx_mb=0 pdp1_gap(max=0,g60=0) "
            "w6(db=0,mc=0/0,csk=0,ew=0) w7(b=0/0/0,fc=0/0/0,wm=0,p1w=0/0/0) w8(ub=0/0/0,vi=0)"
        ),
    },
    "boot-idle-ipa-disabled": {
        "expect_pass": True,
        "profile": "boot-idle",
        "bb": "ready=0 in_reset=0 bootstage=0 servers=0 clients=0 ctl_reqs=0 local_handled=0 dropped=0 qmux1_tx=0 qmux1_rx=0 qmux2_tx=0 qmux2_rx=0",
        "qmi": _base_qmi("dsds(p=1,sim=0x0/0x0,srv=255/255,tgt=0x0,t=0,d=0,em=0)"),
        "ipa": (
            "en=0 st=0 ver=0x0 qmap=v5 smmu=0(cb=0,pg=0) uc=0 smp2p=0 "
            "qmi(reg=0,req=0,rsp=0,done=0,ind=0,fltr=0) flt(0/0) cmd(0/0) "
            "irq(g=0,i=0,err=0x0) tx(0/0B,d=0) rx(0/0B,d=0) ctrl(0/0) "
            "pdp(v4=0x0,v6=0x0,mtu=1500/1428/1500/1500) pdp1(tx=0/0B,rx=0/0B) dad=0 "
            "gsi_irq(h=0,a=0,s=0,sp=0,un=0,rec=0) rx_mb=0 pdp1_gap(max=0,g60=0) "
            "w6(db=0,mc=0/0,csk=0,ew=0) w7(b=0/0/0,fc=0/0/0,wm=0,p1w=0/0/0) w8(ub=0/0/0,vi=0)"
        ),
    },
    "v58-wave7-live-unicom": {
        "expect_pass": True,
        "profile": "any",
        "bb": "ready=1 in_reset=0 bootstage=2 servers=14 clients=18 ctl_reqs=32 local_handled=10 dropped=0 qmux1_tx=100 qmux1_rx=100 qmux2_tx=12 qmux2_rx=12",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)", "wk(v=2,s=0,dv=1,g=15000)"),
        "ipa": (
            "en=1 st=4 ver=0x18 qmap=v5 smmu=1(cb=81,pg=146) uc=1 smp2p=1 "
            "qmi(reg=1,req=1,rsp=1,done=1,ind=1,fltr=1) flt(4/5) cmd(22/0) "
            "irq(g=48,i=2,err=0x0) tx(52/10749B,d=0) rx(39/12944B,d=0) ctrl(2/2) "
            "pdp(v4=0x1,v6=0x2,mtu=1450/1450/1500/1500) pdp1(tx=22/6897B,rx=18/5355B) dad=1 "
            "gsi_irq(h=48,a=1,s=0,sp=0,un=0,rec=0) rx_mb=3 pdp1_gap(max=18,g60=0) "
            "w6(db=22,mc=39/0,csk=0,ew=0) w7(b=30/8/3,fc=0/0/0,wm=0,p1w=5/2/1) w8(ub=0/0/1,vi=22)"
        ),
    },
    "v58-wave9-live-unicom": {
        "expect_pass": True,
        "profile": "any",
        "bb": "ready=1 in_reset=0 bootstage=2 servers=54 clients=18 ctl_reqs=32 local_handled=10 dropped=0 qmux1_tx=100 qmux1_rx=100 qmux2_tx=12 qmux2_rx=12",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)", "wk(v=4,s=0,dv=2,g=18000)"),
        "ipa": (
            "en=1 st=4 ver=0x18 qmap=v5 smmu=1(cb=81,pg=146) uc=1 smp2p=1 "
            "qmi(reg=1,req=1,rsp=1,done=1,ind=1,fltr=1) flt(4/5) cmd(22/0) "
            "irq(g=37,i=2,err=0x0) tx(51/10953B,d=0) rx(40/13300B,d=0) ctrl(2/2) "
            "pdp(v4=0x1,v6=0x2,mtu=1450/1450/1500/1500) pdp1(tx=22/6913B,rx=20/5523B) dad=1 "
            "gsi_irq(h=37,a=1,s=0,sp=0,un=0,rec=0) rx_mb=3 pdp1_gap(max=16,g60=0) "
            "w6(db=22,mc=40/0,csk=0,ew=0) w7(b=30/8/3,fc=0/0/0,wm=0,p1w=4/2/0) w8(ub=0/0/1,vi=22)"
        ),
    },
    "v58-wave14-live-unicom": {
        "expect_pass": True,
        "profile": "any",
        "bb": "ready=1 in_reset=0 bootstage=2 servers=54 clients=81 ctl_reqs=98 local_handled=55 dropped=0 qmux1_tx=526 qmux1_rx=406 qmux2_tx=33 qmux2_rx=39",
        "qmi": _base_qmi("dsds(p=1,sim=0x0/0x0,srv=2/0,tgt=0x0,t=0,d=0,em=0)", "wk(v=0,s=0,dv=0,g=0)"),
        "ipa": (
            "en=1 st=4 ver=0x18 qmap=v5 smmu=1(cb=81,pg=146) uc=1 smp2p=0 "
            "qmi(reg=1,req=1,rsp=1,done=1,ind=1,fltr=1) flt(4/5) cmd(22/0) "
            "irq(g=0,i=0,err=0x0) tx(72/14374B,d=0) rx(49/19836B,d=0) ctrl(0/0) "
            "pdp(v4=0x1,v6=0x2,mtu=1400/1400/1500/1500) pdp1(tx=17/6579B,rx=14/5092B) dad=2 "
            "gsi_irq(h=42,a=1,s=0,sp=0,un=0,rec=0) rx_mb=4 pdp1_gap(max=4688,g60=6) "
            "w6(db=46,mc=49/0,csk=0,ew=0) w7(b=32/13/4,fc=0/0/0,wm=0,p1w=3/2/0) w8(ub=0/0/1,vi=17)"
        ),
    },
    "v58-wave15b-live-unicom": {
        "expect_pass": True,
        "profile": "any",
        "bb": "ready=1 in_reset=0 bootstage=2 servers=54 clients=81 ctl_reqs=98 local_handled=54 dropped=0 qmux1_tx=522 qmux1_rx=418 qmux2_tx=34 qmux2_rx=37",
        "qmi": _base_qmi("dsds(p=1,sim=0x0/0x0,srv=2/0,tgt=0x0,t=0,d=0,em=0)", "wk(v=0,s=0,dv=0,g=0)"),
        "ipa": (
            "en=1 st=4 ver=0x18 qmap=v5 smmu=1(cb=81,pg=146) uc=1 smp2p=0 "
            "qmi(reg=1,req=1,rsp=1,done=1,ind=1,fltr=1) flt(4/5) cmd(22/0) "
            "irq(g=0,i=0,err=0x0) tx(73/14467B,d=0) rx(51/20017B,d=0) ctrl(0/0) "
            "pdp(v4=0x1,v6=0x2,mtu=1450/1450/1500/1500) pdp1(tx=22/6909B,rx=18/5377B) dad=2 "
            "gsi_irq(h=51,a=1,s=0,sp=1,un=0,rec=0) rx_mb=5 pdp1_gap(max=0,g60=0) "
            "w6(db=34,mc=51/0,csk=0,ew=0) w7(b=39/7/5,fc=0/0/0,wm=0,p1w=4/4/0) "
            "w8(ub=0/0/1,vi=22) w9(rtp=0,sig=18,sgap=3554,p1imm=15)"
        ),
    },
    "v58-wave18-volte-sip-idle-w9": {
        "expect_pass": True,
        "profile": "any",
        "bb": "ready=1 in_reset=0 bootstage=2 servers=54 clients=81 ctl_reqs=98 local_handled=55 dropped=0 qmux1_tx=526 qmux1_rx=406 qmux2_tx=33 qmux2_rx=39",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/0,tgt=0x1,t=1,d=0,em=0)", "wk(v=0,s=0,dv=0,g=0)"),
        "ipa": (
            "en=1 st=4 ver=0x18 qmap=v5 smmu=1(cb=81,pg=146) uc=1 smp2p=1 "
            "qmi(reg=1,req=1,rsp=1,done=1,ind=1,fltr=1) flt(4/5) cmd(22/0) "
            "irq(g=0,i=0,err=0x0) tx(156/31928B,d=0) rx(115/51363B,d=0) ctrl(0/0) "
            "pdp(v4=0x1,v6=0x2,mtu=1400/1400/1500/1500) pdp1(tx=21/10087B,rx=18/7640B) dad=2 "
            "gsi_irq(h=64,a=1,s=0,sp=0,un=0,rec=0) rx_mb=4 pdp1_gap(max=0,g60=0) "
            "w6(db=60,mc=115/0,csk=0,ew=0) w7(b=44/16/4,fc=0/0/0,wm=0,p1w=3/3/0) "
            "w8(ub=0/0/1,vi=21) w9(rtp=0,sig=18,sgap=4688,p1imm=18)"
        ),
    },
    "fail-wave18-volte-rtp-jitter": {
        "expect_pass": False,
        "profile": "volte-active",
        "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=1,em=0)", "wk(v=4,s=0,dv=1,g=12000)"),
        "ipa": _base_ipa(
            pdp1="pdp1(tx=180/14400B,rx=180/14400B)",
            girq="gsi_irq(h=240,a=1,s=0,sp=0,un=0,rec=0) rx_mb=16 pdp1_gap(max=145,g60=3)",
            w7="w7(b=200/110/16,fc=0/0/0,wm=1,p1w=1/1/3)",
            w8="w8(ub=18/90/8,vi=180) w9(rtp=166,sig=14,sgap=4688,p1imm=180)",
        ),
    },
}


SERIES_FIXTURES: dict[str, dict[str, Any]] = {
    "series-5g-upload": {
        "expect_pass": True,
        "profile": "bulk-5g-upload",
        "interval_ms": 500,
        "samples": [
            {
                "label": f"S{i}",
                "ts_ms": i * 500,
                "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
                "ipa": _base_ipa(
                    tx=f"tx({1000 + i * 640}/{(1000 + i * 640) * 1400}B,d=0)",
                    rx=f"rx({800 + i * 320}/{(800 + i * 320) * 1200}B,d=0)",
                    w6=f"w6(db={500 + i * 300},mc={800 + i * 320}/0,csk={10 + i * 12},ew=0)",
                    w7=f"w7(b={80 + i * 24}/{60 + i * 20}/24,fc=0/0/0,wm=0,p1w=0/0/0)",
                    w8=f"w8(ub={20 + i * 80}/{140 + i * 560}/8,vi=0)",
                ),
            }
            for i in range(4)
        ],
    },
    "series-volte-steady": {
        "expect_pass": True,
        "profile": "volte-active",
        "interval_ms": 500,
        "samples": [
            {
                "label": f"S{i}",
                "ts_ms": i * 500,
                "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=1,em=0)", f"wk(v={2 + i},s=0,dv=1,g=12000)"),
                "ipa": _base_ipa(
                    tx=f"tx({2000 + i * 120}/{(2000 + i * 120) * 400}B,d=0)",
                    rx=f"rx({2000 + i * 120}/{(2000 + i * 120) * 400}B,d=0)",
                    pdp1=f"pdp1(tx={50 + i * 25}/{(50 + i * 25) * 80}B,rx={50 + i * 25}/{(50 + i * 25) * 80}B)",
                    girq="gsi_irq(h=240,a=1,s=0,sp=0,un=0,rec=0) rx_mb=16 pdp1_gap(max=22,g60=0)",
                    w7=f"w7(b={100 + i * 20}/{60 + i * 10}/16,fc=0/0/0,wm={i},p1w=1/1/3)",
                    w8=f"w8(ub={10 + i * 4}/{50 + i * 20}/8,vi={50 + i * 25})",
                ),
            }
            for i in range(4)
        ],
    },
    "series-dark-wake": {
        "expect_pass": True,
        "profile": "dark-wake-volte",
        "interval_ms": 1000,
        "samples": [
            {
                "label": "S0_idle",
                "ts_ms": 0,
                "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)", "wk(v=0,s=0,dv=0,g=0)"),
                "ipa": _base_ipa(
                    tx="tx(100/12000B,d=0)",
                    rx="rx(100/12000B,d=0)",
                    pdp1="pdp1(tx=2/160B,rx=2/160B)",
                    w7="w7(b=20/8/8,fc=0/0/0,wm=0,p1w=0/0/0)",
                    w8="w8(ub=2/6/4,vi=2)",
                ),
            },
            {
                "label": "S1_invite",
                "ts_ms": 1000,
                "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)", "wk(v=1,s=0,dv=1,g=42000)"),
                "ipa": _base_ipa(
                    tx="tx(108/16000B,d=0)",
                    rx="rx(112/18000B,d=0)",
                    pdp1="pdp1(tx=6/960B,rx=8/1600B)",
                    w7="w7(b=24/10/8,fc=0/0/0,wm=0,p1w=1/1/4)",
                    w8="w8(ub=2/6/4,vi=6)",
                ),
            },
            {
                "label": "S2_call",
                "ts_ms": 2000,
                "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=1,em=0)", "wk(v=3,s=0,dv=1,g=42000)"),
                "ipa": _base_ipa(
                    tx="tx(160/32000B,d=0)",
                    rx="rx(164/34000B,d=0)",
                    pdp1="pdp1(tx=56/4960B,rx=58/5600B)",
                    w7="w7(b=44/18/8,fc=0/0/0,wm=0,p1w=1/1/4)",
                    w8="w8(ub=3/9/4,vi=56)",
                ),
            },
        ],
    },
    "series-fail-counter-regress": {
        "expect_pass": False,
        "profile": "any",
        "interval_ms": 500,
        "samples": [
            {
                "label": "S0",
                "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
                "ipa": _base_ipa(tx="tx(2400/3200000B,d=0)", w8="w8(ub=32/224/8,vi=40)"),
            },
            {
                "label": "S1_regress",
                "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
                "ipa": _base_ipa(tx="tx(1200/1600000B,d=0)", w8="w8(ub=10/70/8,vi=40)"),
            },
        ],
    },
    "series-fail-volte-jitter": {
        "expect_pass": False,
        "profile": "volte-active",
        "interval_ms": 500,
        "samples": [
            {
                "label": "S0",
                "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=1,em=0)"),
                "ipa": _base_ipa(
                    pdp1="pdp1(tx=50/4000B,rx=50/4000B)",
                    girq="gsi_irq(h=200,a=1,s=0,sp=0,un=0,rec=0) rx_mb=16 pdp1_gap(max=22,g60=0)",
                    w8="w8(ub=10/50/8,vi=50)",
                ),
            },
            {
                "label": "S1_jitter",
                "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=1,em=0)"),
                "ipa": _base_ipa(
                    pdp1="pdp1(tx=75/6000B,rx=75/6000B)",
                    girq="gsi_irq(h=240,a=1,s=0,sp=0,un=0,rec=0) rx_mb=16 pdp1_gap(max=118,g60=2)",
                    w8="w8(ub=12/60/8,vi=75)",
                ),
            },
        ],
    },
    "series-fail-dsds-thrash": {
        "expect_pass": False,
        "profile": "any",
        "interval_ms": 500,
        "samples": [
            {
                "label": "S0",
                "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
                "ipa": _base_ipa(),
            },
            {
                "label": "S1_flip1",
                "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x3,t=2,d=1,em=1)"),
                "ipa": _base_ipa(),
            },
            {
                "label": "S2_flip2",
                "qmi": _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=4,d=1,em=2)"),
                "ipa": _base_ipa(),
            },
        ],
    },
}


def _clean_boot_serial_lines() -> list[str]:
    return [
        "ipa-v55: boot_init enabled (bb_ipa=1, pdp_ip0..3 attached)",
        "ipa-v55: hw_start phase 0.1 rpmh OK",
        "ipa-v55: hw_start phase 0.2 smmu OK (cb=28 smr=2,3)",
        "ipa-v55: hw_start phase 0.3 pas15 OK (loaded=36864)",
        "ipa-v55: hw_start phase 0.4 gsi_en OK (ch=20 ev=12)",
        "ipa-v55: hw_start phase 1 global/irq OK (gsi_irq intid=464 attached=1 rc=0)",
        "ipa-v55: hw_start phase 2 cmd/lan chans OK",
        "ipa-v55: hw_start phase 3 sram/tables OK (baddr=0x0 sz=0x5000)",
        "ipa-v55: HW start OK (IPA v5.5 / GSI v5.5)",
        "HakiosBaseband: published 18/18 services (fake_boot=0 bootstage=2 in_reset=0 mpss_probe=1 ipa_en=1)",
        "HakiosBaseband: modem_ready=1 in_reset=0 bootstage=2 servers=14",
        "ipa-v55: qmi rx 0x0021 RSP from 0:37 res=0 err=0 pending=0 ctrl_ep=5 def_ep=12",
        "ipa-v55: qmi tx 0x0022 INIT_COMPLETE_IND -> 0:99 rc=0",
        "ipa-v55: state -> DATA_READY (uc=1 ind_sent=1)",
        "HakiosBaseband: nas_004b_tx mask=0x1 port=0x41be->0:30 len=18",
        "mpss-m1: EFS LUN5 verify complete (zero LUN5 writes, rc=0)",
    ]


SERIAL_FIXTURES: dict[str, dict[str, Any]] = {
    "serial-clean-boot": {
        "expect_pass": True,
        "profile": "clean-boot",
        "log": "\n".join(
            _clean_boot_serial_lines()
            + [
                f"hw.nx789j_bb_qmi_stats: {_base_qmi('dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)')}",
                f"hw.nx789j_ipa_stats: {_base_ipa()}",
            ]
        ),
    },
    "serial-volte-dsds-boot": {
        "expect_pass": True,
        "profile": "volte-dsds-boot",
        "log": "\n".join(
            _clean_boot_serial_lines()
            + [
                "ipa-v55: qmi tx 0x0024 FLTR_INSTALLED_NOTIF -> 0:37 (ep=2 spec=2 ex=2 rc=0)",
                "ipa-v55: pdp1 wake #1 lat=3ms sig=1 len=80",
                "HakiosBaseband: proxy-dad wds_5561 mux=2 sent=1",
            ]
        ),
    },
    "serial-ssr-recovered": {
        "expect_pass": True,
        "profile": "ssr-recovered",
        "log": "\n".join(
            _clean_boot_serial_lines()
            + [
                "ipa-v55: ssr_pre_shutdown: fc_en=4/4 tbl_rc=0 ex=5/5 fc_dis=4/4 wan=1 halt=9/9(fail=0x0)",
                "ipa-v55: ssr_post_shutdown: sram_zero=4/4 rc=0 q6_smem=keep err_clr(glob=0x0 gen=0x0 ipa=0x0)",
                "ipa-v55: IPA v5.5 SSR BEFORE_POWERUP ready (smp2p_clk=0, on-demand query)",
                "ipa-v55: qmi rx 0x0021 RSP from 0:37 res=0 err=0 pending=1 ctrl_ep=5 def_ep=12",
                "ipa-v55: qmi tx 0x0022 INIT_COMPLETE_IND -> 0:99 rc=0",
                "ipa-v55: state -> DATA_READY (uc=1 ind_sent=1)",
            ]
        ),
    },
    "serial-fail-hw-start": {
        "expect_pass": False,
        "profile": "clean-boot",
        "log": "\n".join(
            [
                "ipa-v55: boot_init enabled (bb_ipa=1, pdp_ip0..3 attached)",
                "ipa-v55: hw_start phase 0.1 rpmh OK",
                "ipa-v55: hw_start FAIL stage=0.2_smmu rc=16 gsi_st=0x0 hw2=0x0 hw4=0x0 err=0x0",
            ]
        ),
    },
    "serial-fail-gsi-storm": {
        "expect_pass": False,
        "profile": "any",
        "log": "\n".join(
            _clean_boot_serial_lines()
            + [
                "ipa-v55: gsi_irq storm guard triggered (intid=464 hard=64 spur=32 unarm=0 rec=3/3) -> permanent polling fallback",
            ]
        ),
    },
    "serial-fail-smmu-fault": {
        "expect_pass": False,
        "profile": "any",
        "log": "\n".join(
            _clean_boot_serial_lines()
            + [
                "ipa-v55: hw_err poll: gsi_glob=0x1 err_log=0xcafe0001 gsi_gen=0x0 ipa_irq=0x10",
                "ipa-v55: fault_dump(ssr_quiesce): ee0=0x0/0x0 epst(2=0x0,24=0x0) gsi(g=0x1,e=0xcafe0001) smmu(fsr=0x40000002,far=0xdead0000) flt=0/0",
            ]
        ),
    },
    "serial-fail-dsds-drop": {
        "expect_pass": False,
        "profile": "volte-dsds-boot",
        "log": "\n".join(
            _clean_boot_serial_lines()
            + [
                "HakiosBaseband: drop dir=tx_4b port=0x41be->0:30 rc=-11",
            ]
        ),
    },
    "serial-fail-pii-and-lun5": {
        "expect_pass": False,
        "profile": "any",
        "log": "\n".join(
            _clean_boot_serial_lines()
            + [
                "HakiosBaseband: debug imsi=460011234567890",
                "kernel: VNOP_WRITE /dev/block/sdf modemst1",
            ]
        ),
    },
    "serial-real-com6-timestamps": {
        "expect_pass": True,
        "profile": "clean-boot",
        "log": "\r\n".join(
            [
                "\x1b[?25h\x1b[32m[1796597713123456789] UEFI: SILICIUM_UEFI boot build=202612070655130\x1b[0m\x00",
                "[   12.345678901234567] xnu: mach_time=351234567890123 uptime_ns=460011234567890 max=18446744073709551615",
                "2026-12-07T06:55:13.123456789Z kernel: dma_pa=0x8986001234567890 bytes=89860012345678901234",
            ]
            + [f"[1796597713{i:09d}] {ln}" for i, ln in enumerate(_clean_boot_serial_lines(), 1)]
        ),
    },
    "serial-fail-bare-unlabeled-pii": {
        "expect_pass": False,
        "profile": "any",
        "log": "\n".join(
            _clean_boot_serial_lines()
            + [
                "HakiosBaseband: raw dump 861234567890123 460011234567890 89860012345678901234 a0000000871002ff86ffff89ffffffff",
            ]
        ),
    },
    "serial-v58-wave9-live-com6": {
        "expect_pass": True,
        "profile": "clean-boot",
        "log": "\n".join(
            [
                "ipa-v55: boot_init enabled (bb_ipa=1, pdp_ip0..3 attached)",
                "HakiosBaseband: published 23/23 services (fake_boot=1 bootstage=0 in_reset=1 mpss_probe=6 ipa_ep=4/1 a1_pt=1 asubs=0)",
                "mpss-ipa:  hw_start phase 0.1 rpmh OK",
                "mpss-ipa:  hw_start phase 0.2 smmu OK (cb=81 smr=9,10)",
                "mpss-ipa:  hw_start phase 0.3 pas15 OK (loaded=36864)",
                "mpss-ipa:  hw_start phase 0.4 gsi_en OK (ch=28 ev=27)",
                "mpss-ipa:  hw_start phase 1 global/irq OK (gsi_irq intid=464 attached=1 rc=0)",
                "mpss-ipa:  hw_start phase 2 cmd/lan chans OK",
                "mpss-ipa:  hw_start phase 3 sram/tables OK (baddr=0x0 sz=0x5000)",
                "mpss-ipa:  HW start OK (IPA v5.5 / GSI v5.5)",
                "mpss-ipa:  qmi tx 0x0021 INIT_MODEM_DRV -> 0:30 (len=182 rt_hi=10 ctrl_ep=24 skip_uc=0 smem=0xd800 pstats=0x81deb1d8 rc=0)",
                "mpss-ipa:  qmi rx 0x0021 RSP from 0:30 res=0 err=0 pending=1 ctrl_ep=22 def_ep=22",
                "mpss-ipa:  wan_chans start OK (EP2/Ch11 TX, EP24/Ch1 RX, qmap=v5 ul_cs=0 dl_cs=0)",
                "mpss-ipa:  qmi tx 0x0022 INIT_COMPLETE_IND -> 0:33 rc=0",
                "mpss-ipa:  state -> DATA_READY (uc=1 ind_sent=1)",
                "mpss-ipa:  qmi tx 0x0024 FLTR_INSTALLED_NOTIF -> 0:30 (ep=2 spec=2 ex=2 rc=0)",
                "HakiosBaseband: modem_ready=1 in_reset=0 bootstage=2 servers=54",
                "mpss-ipa:  pdp1 wake #1 lat=0ms sig=1 len=64",
                "mpss-ipa:  pdp1 wake #2 lat=0ms sig=0 len=72",
                "mpss-ipa:  pdp1 wake #3 lat=0ms sig=0 len=72",
                "mpss-ipa:  pdp1 wake #4 lat=0ms sig=1 len=60",
            ]
        ),
    },
    "serial-v58-wave14-live-com6": {
        "expect_pass": True,
        "profile": "clean-boot",
        "log": "\n".join(
            [
                "ipa-v55: boot_init enabled (bb_ipa=1, pdp_ip0..3 attached)",
                "HakiosBaseband: published 23/23 services (fake_boot=1 bootstage=0 in_reset=1 mpss_probe=6 ipa_ep=4/1 a1_pt=1 asubs=0)",
                "mpss-ipa:  hw_start phase 0.1 rpmh OK",
                "mpss-ipa:  hw_start phase 0.2 smmu OK (cb=81 smr=9,10)",
                "mpss-ipa:  hw_start phase 0.3 pas15 OK (loaded=36864)",
                "mpss-ipa:  hw_start phase 0.4 gsi_en OK (ch=28 ev=27)",
                "mpss-ipa:  hw_start phase 1 global/irq OK (gsi_irq intid=464 attached=1 rc=0)",
                "mpss-ipa:  hw_start phase 2 cmd/lan chans OK",
                "mpss-ipa:  hw_start phase 3 sram/tables OK (baddr=0x0 sz=0x5000)",
                "mpss-ipa:  HW start OK (IPA v5.5 / GSI v5.5)",
                "mpss-ipa:  qmi tx 0x0021 INIT_MODEM_DRV -> 0:30 (len=182 rt_hi=10 ctrl_ep=24 skip_uc=0 smem=0xd800 pstats=0x81deb1d8 rc=0)",
                "mpss-ipa:  qmi rx 0x0021 RSP from 0:30 res=0 err=0 pending=1 ctrl_ep=22 def_ep=22",
                "mpss-ipa:  wan_chans start OK (EP2/Ch11 TX, EP24/Ch1 RX, qmap=v5 ul_cs=0 dl_cs=0)",
                "mpss-ipa:  qmi tx 0x0022 INIT_COMPLETE_IND -> 0:33 rc=0",
                "mpss-ipa:  state -> DATA_READY (uc=1 ind_sent=1)",
                "mpss-ipa:  qmi tx 0x0024 FLTR_INSTALLED_NOTIF -> 0:30 (ep=2 spec=0 ex=9 rc=0)",
                "HakiosBaseband: modem_ready=1 in_reset=0 bootstage=2 servers=54",
                "mpss-ipa:  pdp_ip0 (mux=1) IPv4 -> UP (mtu=1400 blk=0)",
                "mpss-ipa:  pdp_ip1 (mux=2) IPv6 -> UP (mtu=1400 blk=0)",
                "mpss-ipa:  pdp1 wake #1 lat=0ms sig=1 len=64",
                "mpss-ipa:  pdp1 RX #2 ipv=6 nh=6 sp=5060 dp=5060 len=64",
                "mpss-ipa:  pdp1 RX #6 ipv=6 nh=50 len=88",
                "mpss-ipa:  pdp1 RX #11 ipv=6 nh=44 len=1400",
                "mpss-ipa:  pdp1 wake #2 lat=0ms sig=1 len=60",
            ]
        ),
    },
}


def _build_diff_fixtures() -> dict[str, dict[str, Any]]:
    base_5g = evaluate_snapshot(
        _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        _base_ipa(
            w6="w6(db=900,mc=2350/50,csk=20,ew=0)",
            w7="w7(b=120/72/16,fc=0/0/0,wm=0,p1w=1/1/6)",
            w8="w8(ub=64/448/8,vi=20)",
        ),
    )
    imp_5g = evaluate_snapshot(
        _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        _base_ipa(
            w6="w6(db=1800,mc=2400/0,csk=40,ew=0)",
            w7="w7(b=120/108/24,fc=0/0/0,wm=0,p1w=1/1/3)",
            w8="w8(ub=128/896/8,vi=20)",
        ),
    )
    reg_ul_drop = evaluate_snapshot(
        _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        _base_ipa(
            w6="w6(db=900,mc=2350/50,csk=0,ew=0)",
            w7="w7(b=120/72/16,fc=0/0/0,wm=0,p1w=1/1/6)",
            w8="w8(ub=0/0/1,vi=20)",
        ),
    )
    reg_volte_jit = evaluate_snapshot(
        _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        _base_ipa(
            girq="gsi_irq(h=240,a=1,s=0,sp=0,un=0,rec=0) rx_mb=16 pdp1_gap(max=115,g60=3)",
            w7="w7(b=120/72/16,fc=0/0/0,wm=0,p1w=2/2/48)",
            w8="w8(ub=64/448/8,vi=20)",
        ),
    )
    ser_clean = evaluate_serial_log(SERIAL_FIXTURES["serial-clean-boot"]["log"], expect_profile="clean-boot")
    ser_smmu_ssr = evaluate_serial_log(SERIAL_FIXTURES["serial-fail-smmu-fault"]["log"])
    reg_safety = dict(base_5g)
    reg_safety["lun5_touched"] = True
    reg_safety["zero_pii_ok"] = False
    reg_safety["status"] = "FAIL"

    w6_q_fx = OFFLINE_FIXTURES["v58-wave6-quiesced-safe"]
    w7_l_fx = OFFLINE_FIXTURES["v58-wave7-live-unicom"]
    w6_quiesced_strict = evaluate_snapshot(w6_q_fx["qmi"], w6_q_fx["ipa"], w6_q_fx["bb"], expect_profile="any")
    w7_live_active = evaluate_snapshot(w7_l_fx["qmi"], w7_l_fx["ipa"], w7_l_fx["bb"], expect_profile="any")

    # Wave 23 cross-wave regression fixtures (Wave 20/21/22/23 telemetry parity)
    w20_noisy = evaluate_snapshot(
        _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        _base_ipa(
            rx="rx(1414/648954B,d=4)",
            girq="gsi_irq(h=1102,a=1,s=0,sp=14,un=0,rec=0) rx_mb=16 pdp1_gap(max=20,g60=0)",
            w7="w7(b=120/72/16,fc=0/0/0,wm=0,p1w=1/1/6)",
            w8="w8(ub=64/448/8,vi=20)",
        )
        + " w10(rd=0,drp=4/0/0/0)",
        "fake_boot=0 bootstage=2 in_reset=0 qmux1_tx=80 qmux1_rx=80 dropped=2",
    )
    w23_clean = evaluate_snapshot(
        _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        _base_ipa(
            rx="rx(2400/1800000B,d=0)",
            girq="gsi_irq(h=1102,a=1,s=0,sp=0,un=0,rec=0) rx_mb=24 pdp1_gap(max=20,g60=0)",
            w6="w6(db=1800,mc=2400/0,csk=40,ew=0)",
            w7="w7(b=120/108/24,fc=0/0/0,wm=0,p1w=2/2/2)",
            w8="w8(ub=128/896/8,vi=20)",
        )
        + " w10(rd=1,drp=0/0/0/0) w11(ur=64,pp=2)",
        "fake_boot=0 bootstage=2 in_reset=0 qmux1_tx=80 qmux1_rx=80 dropped=0",
    )
    reg_bb_rx_drop = evaluate_snapshot(
        _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        _base_ipa(rx="rx(2400/1800000B,d=4)"),
        "fake_boot=0 bootstage=2 in_reset=0 qmux1_tx=80 qmux1_rx=80 dropped=2",
    )
    reg_spurious = evaluate_snapshot(
        _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)"),
        _base_ipa(girq="gsi_irq(h=1102,a=1,s=0,sp=14,un=0,rec=0) rx_mb=16 pdp1_gap(max=20,g60=0)"),
    )
    ser_wms_err = evaluate_serial_log(
        SERIAL_FIXTURES["serial-clean-boot"]["log"]
        + "\nHakiosBaseband: wms err msg=0x0020 res=1 err=0x0032\n"
    )

    return {
        "diff-improved-5g-volte": {"expect_pass": True, "base": base_5g, "cand": imp_5g},
        "diff-serial-clean-unchanged": {"expect_pass": True, "base": ser_clean, "cand": ser_clean},
        "diff-v58w6-to-v58w7-live-recovery": {"expect_pass": True, "base": w6_quiesced_strict, "cand": w7_live_active},
        "diff-wave23-clean-w10-w11-improved": {"expect_pass": True, "base": w20_noisy, "cand": w23_clean},
        "diff-fail-ul-batch-drop": {"expect_pass": False, "base": base_5g, "cand": reg_ul_drop},
        "diff-fail-volte-wake-jitter": {"expect_pass": False, "base": base_5g, "cand": reg_volte_jit},
        "diff-fail-serial-smmu-ssr": {"expect_pass": False, "base": ser_clean, "cand": ser_smmu_ssr},
        "diff-fail-safety-pii-lun5": {"expect_pass": False, "base": base_5g, "cand": reg_safety},
        "diff-fail-v58w7-to-quiesced-regress": {"expect_pass": False, "base": w7_live_active, "cand": w6_quiesced_strict},
        "diff-fail-bb-dropped-and-rx-drop": {"expect_pass": False, "base": w23_clean, "cand": reg_bb_rx_drop},
        "diff-fail-gsi-spurious-spike": {"expect_pass": False, "base": base_5g, "cand": reg_spurious},
        "diff-fail-serial-wms-err": {"expect_pass": False, "base": ser_clean, "cand": ser_wms_err},
    }


DIFF_FIXTURES: dict[str, dict[str, Any]] = _build_diff_fixtures()


def _build_trend_fixtures() -> dict[str, dict[str, Any]]:
    w6_q_fx = OFFLINE_FIXTURES["v58-wave6-quiesced-safe"]
    w7_l_fx = OFFLINE_FIXTURES["v58-wave7-live-unicom"]
    w8_h_fx = OFFLINE_FIXTURES["healthy-single-sim"]
    w9_l_fx = OFFLINE_FIXTURES["v58-wave9-live-unicom"]
    w14_l_fx = OFFLINE_FIXTURES["v58-wave14-live-unicom"]
    w15b_l_fx = OFFLINE_FIXTURES["v58-wave15b-live-unicom"]
    w6_snap = evaluate_snapshot(w6_q_fx["qmi"], w6_q_fx["ipa"], w6_q_fx["bb"], expect_profile="any")
    w7_snap = evaluate_snapshot(w7_l_fx["qmi"], w7_l_fx["ipa"], w7_l_fx["bb"], expect_profile="any")
    w8_snap = evaluate_snapshot(w8_h_fx["qmi"], w8_h_fx["ipa"], w8_h_fx["bb"], expect_profile="any")
    w9_snap = evaluate_snapshot(w9_l_fx["qmi"], w9_l_fx["ipa"], w9_l_fx["bb"], expect_profile="any")
    w14_snap = evaluate_snapshot(w14_l_fx["qmi"], w14_l_fx["ipa"], w14_l_fx["bb"], expect_profile="any")
    w15b_snap = evaluate_snapshot(w15b_l_fx["qmi"], w15b_l_fx["ipa"], w15b_l_fx["bb"], expect_profile="any")
    w23_snap = evaluate_snapshot(
        w15b_l_fx["qmi"],
        _base_ipa(
            tx="tx(1800/1620000B,d=0)",
            rx="rx(3200/3200000B,d=0)",
            girq="gsi_irq(h=1600,a=1,s=0,sp=0,un=0,rec=0) rx_mb=24 pdp1_gap(max=20,g60=0)",
            w6="w6(db=2400,mc=3200/0,csk=45,ew=0)",
            w7="w7(b=200/180/24,fc=0/0/0,wm=0,p1w=2/2/2)",
            w8="w8(ub=180/1260/8,vi=40)",
        )
        + " w9(rtp=20,sig=4,sgap=3200,p1imm=24) w10(rd=1,drp=0/0/0/0) w11(ur=64,pp=2)",
        w15b_l_fx["bb"],
        expect_profile="any",
    )
    storm_fx = OFFLINE_FIXTURES["fail-storm-degraded"]
    storm_snap = evaluate_snapshot(storm_fx["qmi"], storm_fx["ipa"], expect_profile="any")
    bad_saf = dict(w7_snap)
    bad_saf["lun5_touched"] = True
    bad_saf["zero_pii_ok"] = False

    return {
        "trend-v58w6-w7-w8-evolution": {
            "expect_pass": True,
            "waves": [
                ("v58-wave6-quiesced", w6_snap),
                ("v58-wave7-live-unicom", w7_snap),
                ("v58-wave8-sustained-5g", w8_snap),
            ],
        },
        "trend-v58-4wave-live-silicon": {
            "expect_pass": True,
            "waves": [
                ("v58-wave6-quiesced", w6_snap),
                ("v58-wave7-live-unicom", w7_snap),
                ("v58-wave8-sustained-5g", w8_snap),
                ("v58-wave9-live-unicom", w9_snap),
            ],
        },
        "trend-v58-5wave-live-silicon": {
            "expect_pass": True,
            "waves": [
                ("v58-wave6-quiesced", w6_snap),
                ("v58-wave7-live-unicom", w7_snap),
                ("v58-wave8-sustained-5g", w8_snap),
                ("v58-wave9-live-unicom", w9_snap),
                ("v58-wave14-live-unicom", w14_snap),
            ],
        },
        "trend-v58-6wave-live-silicon": {
            "expect_pass": True,
            "waves": [
                ("v58-wave6-quiesced", w6_snap),
                ("v58-wave7-live-unicom", w7_snap),
                ("v58-wave8-sustained-5g", w8_snap),
                ("v58-wave9-live-unicom", w9_snap),
                ("v58-wave14-live-unicom", w14_snap),
                ("v58-wave15b-live-unicom", w15b_snap),
            ],
        },
        "trend-v58-7wave-wave23-live-silicon": {
            "expect_pass": True,
            "waves": [
                ("v58-wave6-quiesced", w6_snap),
                ("v58-wave7-live-unicom", w7_snap),
                ("v58-wave8-sustained-5g", w8_snap),
                ("v58-wave9-live-unicom", w9_snap),
                ("v58-wave14-live-unicom", w14_snap),
                ("v58-wave15b-live-unicom", w15b_snap),
                ("v58-wave23-zero-drop-5g", w23_snap),
            ],
        },
        "trend-fail-late-regression": {
            "expect_pass": False,
            "waves": [
                ("v58-wave6-quiesced", w6_snap),
                ("v58-wave7-live-unicom", w7_snap),
                ("v58-wave8-storm-regress", storm_snap),
            ],
        },
        "trend-fail-safety-breach": {
            "expect_pass": False,
            "waves": [
                ("v58-wave7-live-unicom", w7_snap),
                ("v58-wave8-safety-breach", bad_saf),
            ],
        },
    }


TREND_FIXTURES: dict[str, dict[str, Any]] = _build_trend_fixtures()


# ---- Wave 18: 100% Automated COM7 4G/5G Cellular + VoLTE/IMS E2E Engine (Zero PII, Zero LUN 5) ----


def parse_ifconfig_iface(text: str, expected_iface: str) -> dict[str, Any]:
    """Parse read-only `/sbin/ifconfig <iface>` output into structured IPv4/IPv6/link state."""
    clean = sanitize_serial_text(text)
    present = False
    up = False
    running = False
    pointopoint = False
    mtu = 0
    ipv4_addrs: list[str] = []
    ipv6_global_addrs: list[str] = []
    ipv6_link_local_addrs: list[str] = []

    hdr_re = re.compile(rf"^{re.escape(expected_iface)}:\s+flags=[0-9a-fA-F]+<([^>]*)>\s+mtu\s+(\d+)", re.MULTILINE)
    m_hdr = hdr_re.search(clean)
    if m_hdr:
        present = True
        flags = set(f.strip().upper() for f in m_hdr.group(1).split(",") if f.strip())
        up = "UP" in flags
        running = "RUNNING" in flags
        pointopoint = "POINTOPOINT" in flags
        mtu = int(m_hdr.group(2))

    for ln in clean.splitlines():
        s = ln.strip()
        m4 = re.match(r"^inet\s+(\d{1,3}(?:\.\d{1,3}){3})\b", s)
        if m4:
            ip4 = m4.group(1)
            if ip4 not in ipv4_addrs:
                ipv4_addrs.append(ip4)
            continue
        m6 = re.match(r"^inet6\s+([0-9a-fA-F:]+)(?:%[^\s]+)?\b", s)
        if m6:
            ip6 = m6.group(1)
            if ip6.lower().startswith("fe80:"):
                if ip6 not in ipv6_link_local_addrs:
                    ipv6_link_local_addrs.append(ip6)
            else:
                if ip6 not in ipv6_global_addrs:
                    ipv6_global_addrs.append(ip6)

    return {
        "iface": expected_iface,
        "present": present,
        "up": up,
        "running": running,
        "pointopoint": pointopoint,
        "mtu": mtu,
        "ipv4_addrs": ipv4_addrs,
        "ipv6_global_addrs": ipv6_global_addrs,
        "ipv6_link_local_addrs": ipv6_link_local_addrs,
    }


def parse_netstat_routes(text: str, iface: str) -> dict[str, Any]:
    """Count IPv4/IPv6 routes in `netstat -rn` bound to `iface` (read-only)."""
    clean = sanitize_serial_text(text)
    count = 0
    has_default = False
    for ln in clean.splitlines():
        toks = ln.split()
        if len(toks) >= 4 and iface in toks[1:]:
            count += 1
            if toks[0].lower() == "default":
                has_default = True
    return {"iface": iface, "route_count": count, "has_default": has_default}


def parse_darwin_ping(text: str, target: str) -> dict[str, Any]:
    """Parse Apple Darwin/iOS BSD `/sbin/ping` or `/sbin/ping6` statistics."""
    clean = sanitize_serial_text(text)
    tx_pkts = 0
    rx_pkts = 0
    loss_pct = 100.0
    rtt_min = None
    rtt_avg = None
    rtt_max = None

    m_pkt = re.search(
        r"(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received,\s+([0-9.]+)%\s+packet loss",
        clean,
        re.IGNORECASE,
    )
    if m_pkt:
        tx_pkts = int(m_pkt.group(1))
        rx_pkts = int(m_pkt.group(2))
        loss_pct = float(m_pkt.group(3))

    m_rtt = re.search(
        r"round-trip\s+min/avg/max/(?:stddev|std-dev)\s*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms",
        clean,
        re.IGNORECASE,
    )
    if m_rtt:
        rtt_min = float(m_rtt.group(1))
        rtt_avg = float(m_rtt.group(2))
        rtt_max = float(m_rtt.group(3))

    return {
        "target": target,
        "tx_pkts": tx_pkts,
        "rx_pkts": rx_pkts,
        "loss_pct": round(loss_pct, 2),
        "rtt_min_ms": rtt_min,
        "rtt_avg_ms": rtt_avg,
        "rtt_max_ms": rtt_max,
    }


def parse_e2e_tool_discovery(text: str) -> tuple[dict[str, str], bool]:
    """Parse strictly read-only on-device tool discovery output (`TOOL:<name>=<path>`, `DATE_MS=<ms>`)."""
    clean = sanitize_serial_text(text)
    tools: dict[str, str] = {}
    date_ms_ok = False
    for ln in clean.splitlines():
        s = ln.strip()
        m_t = re.fullmatch(r"TOOL:(ping|ping6|python3|curl|ssh|date)=(/[^\s]+)", s)
        if m_t:
            tools[m_t.group(1)] = m_t.group(2)
            continue
        m_d = re.fullmatch(r"DATE_MS=(\d{13,})", s)
        if m_d:
            date_ms_ok = True
    return tools, date_ms_ok


def parse_cellular_probe_output(
    text: str,
    target: str,
    method: str = "auto",
    port: int | None = None,
) -> dict[str, Any]:
    """Unified parser for all 4 pdp_ip0 probe tiers (icmp_ping, python3_ip_bound_if, curl_interface, ssh_bind_if)."""
    clean = sanitize_serial_text(text)

    # 1. Native Python 3 IP_BOUND_IF / IPV6_BOUND_IF TCP handshake probe
    m_py = re.search(
        r"CELL_PROBE\s+method=(\S+)\s+target=(\S+)\s+port=(\d+)\s+tx=(\d+)\s+rx=(\d+)\s+"
        r"loss_pct=([0-9.]+)\s+rtt_min_ms=(-?[0-9.]+)\s+rtt_avg_ms=(-?[0-9.]+)\s+rtt_max_ms=(-?[0-9.]+)",
        clean,
    )
    if m_py:
        rx = int(m_py.group(5))
        mn = float(m_py.group(7))
        av = float(m_py.group(8))
        mx = float(m_py.group(9))
        return {
            "method": m_py.group(1),
            "target": m_py.group(2),
            "port": int(m_py.group(3)),
            "tx_pkts": int(m_py.group(4)),
            "rx_pkts": rx,
            "loss_pct": round(float(m_py.group(6)), 2),
            "rtt_min_ms": round(mn, 2) if (rx > 0 and mn >= 0.0) else None,
            "rtt_avg_ms": round(av, 2) if (rx > 0 and av >= 0.0) else None,
            "rtt_max_ms": round(mx, 2) if (rx > 0 and mx >= 0.0) else None,
        }

    # 2. OpenSSH -b/-B pdp_ip0 1-RTT TCP handshake probe (`SSH_PROBE seq=N ok=0|1 rtt_ms=M`)
    ssh_matches = re.findall(r"SSH_PROBE\s+seq=(\d+)\s+ok=([01])\s+rtt_ms=(-?[0-9.]+)", clean)
    if ssh_matches:
        tx = len(ssh_matches)
        rtts = [float(r) for _s, ok, r in ssh_matches if ok == "1" and float(r) >= 0.0]
        rx = sum(1 for _s, ok, _r in ssh_matches if ok == "1")
        loss = round(100.0 * (tx - rx) / max(1, tx), 2)
        return {
            "method": "ssh_bind_if",
            "target": target,
            "port": port,
            "tx_pkts": tx,
            "rx_pkts": rx,
            "loss_pct": loss,
            "rtt_min_ms": round(min(rtts), 2) if rtts else None,
            "rtt_avg_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
            "rtt_max_ms": round(max(rtts), 2) if rtts else None,
        }

    # 3. curl --interface pdp_ip0 TCP connect RTT (`CURL_CONNECT_S:<seconds>`)
    curl_matches = re.findall(r"CURL_CONNECT_S:([0-9.]+)", clean)
    if curl_matches:
        tx = len(curl_matches)
        rtts = [float(s) * 1000.0 for s in curl_matches if float(s) > 0.0]
        rx = len(rtts)
        loss = round(100.0 * (tx - rx) / max(1, tx), 2)
        return {
            "method": "curl_interface",
            "target": target,
            "port": port,
            "tx_pkts": tx,
            "rx_pkts": rx,
            "loss_pct": loss,
            "rtt_min_ms": round(min(rtts), 2) if rtts else None,
            "rtt_avg_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
            "rtt_max_ms": round(max(rtts), 2) if rtts else None,
        }

    # 4. Darwin/BSD ICMP ping / ping6
    p_res = parse_darwin_ping(clean, target)
    inferred_method = (
        "icmp_ping"
        if p_res["tx_pkts"] >= 1
        else (method if method not in ("auto", "") else "none_available")
    )
    return {
        "method": inferred_method,
        "port": port if inferred_method != "icmp_ping" else None,
        **p_res,
    }


def parse_mpss_efs_safety(
    m1_text: str | None,
    m2_text: str | None,
    verify_efs_val: int | None,
    efs_status_text: str | None = None,
) -> dict[str, Any]:
    """Parse read-only MPSS M1/M2 & EFS gate LUN 5 / rollback safety counters (zero PII)."""
    out: dict[str, Any] = {
        "m1_state": "unknown",
        "efs_rdy": 0,
        "efs_vrc": -1,
        "efs_verify_rc": verify_efs_val,
        "efs_fsg_ro": 0,
        "efs_rollbacks": 0,
        "efs_rb_err": 0,
        "efs_tamper": 0,
        "efs_denied": 0,
        "efs_v_fail": 0,
        "m2_uim_cards": 0,
        "m2_nas_reg": "none",
        "m2_nas_rat": "NONE",
        "m2_lte_sig": None,
        "m2_nr_sig": None,
        "m2_chk_ok": 0,
    }
    if m1_text:
        m_st = re.search(r"state=(\S+)", m1_text)
        if m_st:
            out["m1_state"] = m_st.group(1)
        m_efs = re.search(r"efs\(rdy=(\d+),vrc=(-?\d+)(?:,vok=(\d+))?\)", m1_text)
        if m_efs:
            out["efs_rdy"] = int(m_efs.group(1))
            out["efs_vrc"] = int(m_efs.group(2))
            if m_efs.group(3) is not None:
                out["efs_vok"] = int(m_efs.group(3))
        m_g = re.search(
            r"guard\(efs_fsg_ro=(\d+),efs_rollbacks=(\d+),efs_rb_err=(\d+)",
            m1_text,
        )
        if m_g:
            out["efs_fsg_ro"] = int(m_g.group(1))
            out["efs_rollbacks"] = int(m_g.group(2))
            out["efs_rb_err"] = int(m_g.group(3))
    if m2_text:
        m_u = re.search(r"uim\(ok=\d+,fmt=[^,]+,cards=(\d+)", m2_text)
        if m_u:
            out["m2_uim_cards"] = int(m_u.group(1))
        m_n = re.search(
            r"nas\(ok=\d+,reg=\d+/([^,]+),cs=\d+,ps=\d+,rat=([^,]+),plmn=[^,]+,oper=[^,]+,"
            r"srv=[^,]+,dom=\d+,endc=[^,]+,lte=([^,]+),nr=([^,]+),",
            m2_text,
        )
        if m_n:
            out["m2_nas_reg"] = m_n.group(1)
            out["m2_nas_rat"] = m_n.group(2)
            out["m2_lte_sig"] = m_n.group(3)
            out["m2_nr_sig"] = m_n.group(4)
        m_c = re.search(r"chk\(ok=(\d+),", m2_text)
        if m_c:
            out["m2_chk_ok"] = int(m_c.group(1))
        if out["efs_fsg_ro"] == 0:
            m_g2 = re.search(
                r"guard\(efs_fsg_ro=(\d+),efs_rollbacks=(\d+),efs_rb_err=(\d+)",
                m2_text,
            )
            if m_g2:
                out["efs_fsg_ro"] = int(m_g2.group(1))
                out["efs_rollbacks"] = int(m_g2.group(2))
                out["efs_rb_err"] = int(m_g2.group(3))
    if efs_status_text:
        m_t = re.search(r"\btamper=(\d+)", efs_status_text)
        m_f = re.search(r"\bfsg_ro=(\d+)", efs_status_text)
        m_d = re.search(r"\bdenied=(\d+)", efs_status_text)
        m_vf = re.search(r"\bv_fail=(\d+)", efs_status_text)
        m_rb = re.search(r"\brb=(\d+)/(\d+)", efs_status_text)
        if m_t:
            out["efs_tamper"] = int(m_t.group(1))
        if m_f:
            out["efs_fsg_ro"] = int(m_f.group(1))
        if m_d:
            out["efs_denied"] = int(m_d.group(1))
        if m_vf:
            out["efs_v_fail"] = int(m_vf.group(1))
        if m_rb:
            out["efs_rollbacks"] = max(out["efs_rollbacks"], int(m_rb.group(1)))
            out["efs_rb_err"] = max(out["efs_rb_err"], int(m_rb.group(2)))
    return out


def evaluate_cellular_e2e(
    *,
    bb_text: str | None,
    qmi_text: str | None,
    ipa_before_text: str | None,
    ipa_after_text: str | None = None,
    radio_text: str | None = None,
    m1_text: str | None = None,
    m2_text: str | None = None,
    verify_efs_val: int | None = 0,
    efs_status_text: str | None = None,
    ifconfig_pdp0_text: str = "",
    ifconfig_pdp1_text: str = "",
    ifconfig_ipsec_texts: dict[str, str] | None = None,
    ifconfig_en0_before_text: str = "",
    ifconfig_en0_after_text: str = "",
    netstat_v4_text: str = "",
    netstat_v6_text: str = "",
    ping_text: str = "",
    ping_target: str = DEFAULT_E2E_TARGETS_V4[0],
    ping_ip_family: int = 4,
    probe_method: str = "auto",
    probe_port: int | None = None,
    tools_detected: list[str] | None = None,
    max_rtt_ms: float = 250.0,
    max_loss_pct: float = 34.0,
) -> dict[str, Any]:
    """Evaluate 100% automated 4G/5G cellular data + VoLTE/IMS + EFS/zero-PII E2E acceptance."""
    raw_bundle = "\n".join(
        x
        for x in (
            bb_text,
            qmi_text,
            ipa_before_text,
            ipa_after_text,
            radio_text,
            m1_text,
            m2_text,
            efs_status_text,
            ifconfig_pdp0_text,
            ifconfig_pdp1_text,
            ifconfig_en0_before_text,
            ifconfig_en0_after_text,
            netstat_v4_text,
            netstat_v6_text,
            ping_text,
            *(ifconfig_ipsec_texts.values() if isinstance(ifconfig_ipsec_texts, dict) else ()),
        )
        if x
    )
    pii_errs = check_zero_pii_e2e(raw_bundle)
    _, scrubbed_cnt = scrub_cellular_pii(raw_bundle)
    zero_pii_ok = len(pii_errs) == 0

    # Scrub inputs before parsing so no raw subscriber ID can ever propagate into output JSON
    def _sc(s: str | None) -> str | None:
        return scrub_cellular_pii(s)[0] if s is not None else None

    ipa_final_text = _sc(ipa_after_text) if ipa_after_text else _sc(ipa_before_text)
    snap_after = evaluate_snapshot(_sc(qmi_text), ipa_final_text, _sc(bb_text), expect_profile="any")
    snap_before = (
        evaluate_snapshot(_sc(qmi_text), _sc(ipa_before_text), _sc(bb_text), expect_profile="any")
        if ipa_before_text and ipa_after_text
        else snap_after
    )
    radio = parse_radio_stats(_sc(radio_text) or "") if radio_text else {}
    safety = parse_mpss_efs_safety(_sc(m1_text), _sc(m2_text), verify_efs_val, _sc(efs_status_text))

    pdp0_if = parse_ifconfig_iface(_sc(ifconfig_pdp0_text) or "", "pdp_ip0")
    pdp1_if = parse_ifconfig_iface(_sc(ifconfig_pdp1_text) or "", "pdp_ip1")
    en0_b = parse_ifconfig_iface(_sc(ifconfig_en0_before_text) or "", "en0") if ifconfig_en0_before_text else None
    en0_a = parse_ifconfig_iface(_sc(ifconfig_en0_after_text) or "", "en0") if ifconfig_en0_after_text else None
    ipsec_up: list[str] = []
    if isinstance(ifconfig_ipsec_texts, dict):
        for nm, txt in sorted(ifconfig_ipsec_texts.items()):
            inf = parse_ifconfig_iface(_sc(txt) or "", nm)
            if inf["up"] and inf["running"]:
                ipsec_up.append(nm)

    rt0_v4 = parse_netstat_routes(_sc(netstat_v4_text) or "", "pdp_ip0")
    rt0_v6 = parse_netstat_routes(_sc(netstat_v6_text) or "", "pdp_ip0")
    rt1_v6 = parse_netstat_routes(_sc(netstat_v6_text) or "", "pdp_ip1")
    ping_res = parse_cellular_probe_output(_sc(ping_text) or "", ping_target, method=probe_method, port=probe_port)

    bb = snap_after.get("bb", {})
    qmi = snap_after.get("qmi", {})
    ipa = snap_after.get("ipa", {})
    ipa_b = snap_before.get("ipa", {})
    dsds = qmi.get("dsds", {})
    ms = qmi.get("ms", {})
    girq = ipa.get("gsi_irq", {})
    pdp1_st = ipa.get("pdp1", {})
    pdp_kern = ipa.get("pdp", {})
    traffic = ipa.get("traffic", {})
    w7 = ipa.get("w7", {})
    w8 = ipa.get("w8", {})
    w9 = ipa.get("w9", {})

    # 1. SIM / UIM / NAS RAT & signal synthesis (prefers Wave 18 hw.nx789j_bb_radio_stats, falls back to M2/QMI)
    r_uim = radio.get("uim", {})
    r_s0 = radio.get("sub0", {})
    r_sig = radio.get("sig", {})
    sim_pres_mask = int(r_uim.get("present_mask") or dsds.get("sim_present_mask") or 0)
    sim_ready_mask = int(r_uim.get("ready_mask") or 0)
    iccid_mask = int(ms.get("iccid_valid_mask", 0))
    imsi_mask = int(ms.get("imsi_valid_mask", 0))
    sim_ready = (
        sim_pres_mask > 0
        or sim_ready_mask > 0
        or (iccid_mask > 0 and imsi_mask > 0)
        or safety["m2_uim_cards"] > 0
    )

    sub0_srv = int(r_s0.get("srv") if r_s0 else dsds.get("sub0_srv", 0))
    sub1_srv = int(radio.get("sub1", {}).get("srv") if radio.get("sub1") else dsds.get("sub1_srv", 0))
    nas_registered = (
        sub0_srv == 2
        or int(r_s0.get("reg", 0)) == 1
        or safety["m2_nas_reg"].lower() == "registered"
    )
    rat = str(r_s0.get("rat") or "NONE")
    if rat == "NONE" and safety["m2_nas_rat"] not in ("NONE", ""):
        rat = safety["m2_nas_rat"]
    if rat == "NONE" and nas_registered and (pdp0_if["ipv4_addrs"] or pdp0_if["ipv6_global_addrs"]):
        rat = "LTE_OR_NR_ACTIVE"

    if r_sig and (r_sig.get("lte_valid") or r_sig.get("nr_valid")):
        sig_obj = {
            "source": "bb_radio_stats",
            "lte_rsrp_dbm": r_sig.get("lte_rsrp_dbm"),
            "lte_rsrq_db": r_sig.get("lte_rsrq_db"),
            "lte_snr_db": r_sig.get("lte_snr_db"),
            "nr_rsrp_dbm": r_sig.get("nr_rsrp_dbm"),
            "nr_rsrq_db": r_sig.get("nr_rsrq_db"),
            "nr_snr_db": r_sig.get("nr_snr_db"),
            "bars": int(r_sig.get("bars", 0)),
        }
    elif safety["m2_lte_sig"] not in (None, "na", "0:na") or safety["m2_nr_sig"] not in (None, "na", "0:na"):
        sig_obj = {
            "source": "mpss_m2",
            "lte_raw": safety["m2_lte_sig"],
            "nr_raw": safety["m2_nr_sig"],
            "bars": 0,
        }
    else:
        sig_obj = {"source": "unavailable", "bars": 0}

    # 2. pdp_ip0 data plane & real IPA counter delta across bound ping
    ipa_delta_tx = _nested_int(ipa, "traffic", "tx_pkts") - _nested_int(ipa_b, "traffic", "tx_pkts")
    ipa_delta_rx = _nested_int(ipa, "traffic", "rx_pkts") - _nested_int(ipa_b, "traffic", "rx_pkts")
    pdp0_has_ip = bool(pdp0_if["ipv4_addrs"] or pdp0_if["ipv6_global_addrs"])
    pdp0_has_route = (rt0_v4["route_count"] + rt0_v6["route_count"]) >= 1
    probe_executed = ping_res["tx_pkts"] >= 1
    probe_passed = (
        probe_executed
        and ping_res["rx_pkts"] >= 1
        and ping_res["loss_pct"] <= max_loss_pct
        and (ping_res["rtt_avg_ms"] is not None and ping_res["rtt_avg_ms"] <= max_rtt_ms)
        and (ipa_after_text is None or (ipa_delta_tx >= 1 and ipa_delta_rx >= 1))
    )
    if en0_b is not None and en0_a is not None:
        wifi_uninterrupted = (
            (not en0_b["up"])
            or (en0_a["up"] and en0_a["running"] and en0_a["ipv4_addrs"] == en0_b["ipv4_addrs"])
        )
    else:
        wifi_uninterrupted = True

    # 3. pdp_ip1 IMS/VoLTE registration & low-jitter health
    pdp1_has_ip = bool(pdp1_if["ipv6_global_addrs"] or pdp1_if["ipv6_link_local_addrs"] or pdp1_if["ipv4_addrs"])
    pdp1_ims_ok = (
        pdp1_if["up"]
        and pdp1_if["running"]
        and pdp1_has_ip
        and pdp1_st.get("tx_pkts", 0) >= 1
        and pdp1_st.get("rx_pkts", 0) >= 1
        and (len(ipsec_up) >= 1 or w9.get("pdp1_sig_rx_pkts", 0) >= 1 or rt1_v6["route_count"] >= 1)
    )
    gap_class = str(girq.get("pdp1_gap_classification") or "clean_zero_jitter")
    pdp1_low_jitter = (
        gap_class != "active_volte_rtp_jitter"
        and w7.get("pdp1_wake_lat_max_ms", 9999) <= 100
        and w8.get("volte_imm", 0) >= 1
    )

    # 4. Drops & LUN 5 / EFS redline checks
    bb_dropped = int(bb.get("dropped", 0))
    tx_drops = int(traffic.get("tx_drops", 0))
    rx_drops = int(traffic.get("rx_drops", 0))
    zero_drops_ok = bb_dropped == 0 and tx_drops == 0 and rx_drops == 0
    efs_clean_ok = (
        safety["efs_verify_rc"] == 0
        and safety["efs_fsg_ro"] == 1
        and safety["efs_rollbacks"] == 0
        and safety["efs_rb_err"] == 0
        and safety["efs_tamper"] == 0
        and safety["efs_denied"] == 0
        and safety["efs_v_fail"] == 0
    )

    checks: list[dict[str, Any]] = []
    errors: list[str] = []
    warnings: list[str] = list(snap_after.get("warnings", []))

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            errors.append(f"{name}: {detail}")

    _chk("zero_pii_hygiene", zero_pii_ok, "0 PII patterns" if zero_pii_ok else f"pii_errs={pii_errs}")
    _chk(
        "baseband_ipa_data_ready",
        snap_after["status"] == "PASS" and bb.get("ready", 1) == 1 and bb.get("in_reset", 0) == 0,
        f"ipa_st={ipa.get('core', {}).get('state_name', 'UNKNOWN')} bb_ready={bb.get('ready', '-')} storm={girq.get('storm', '-')}",
    )
    _chk(
        "sim_uim_slot_ready",
        sim_ready,
        f"pres=0x{sim_pres_mask:x} ready=0x{sim_ready_mask:x} id_mask=0x{iccid_mask:x}/0x{imsi_mask:x} m2_cards={safety['m2_uim_cards']}",
    )
    _chk(
        "nas_registered_4g_5g",
        nas_registered,
        f"sub0_srv={sub0_srv} rat={rat} sig_src={sig_obj['source']} bars={sig_obj.get('bars', 0)}",
    )
    _chk(
        "pdp0_iface_up_with_ip",
        pdp0_if["up"] and pdp0_if["running"] and pdp0_if["pointopoint"] and pdp0_has_ip,
        f"up={pdp0_if['up']} mtu={pdp0_if['mtu']} v4={len(pdp0_if['ipv4_addrs'])} v6={len(pdp0_if['ipv6_global_addrs'])} kern_v4=0x{pdp_kern.get('v4_mask', 0):x}",
    )
    _chk(
        "pdp0_routes_present",
        pdp0_has_route,
        f"v4_routes={rt0_v4['route_count']} v6_routes={rt0_v6['route_count']}",
    )
    _chk(
        "pdp0_bound_connectivity_probe",
        probe_passed,
        f"method={ping_res['method']} target={ping_target}{(':' + str(ping_res['port'])) if ping_res.get('port') else ''} "
        f"tx={ping_res['tx_pkts']} rx={ping_res['rx_pkts']} loss={ping_res['loss_pct']}% "
        f"avg={ping_res['rtt_avg_ms']}ms ipa_dtx={ipa_delta_tx} ipa_drx={ipa_delta_rx}",
    )
    _chk(
        "wifi_en0_uninterrupted",
        wifi_uninterrupted,
        "en0 unchanged across pdp_ip0 probe" if wifi_uninterrupted else "en0 state changed during probe",
    )
    _chk(
        "pdp1_ims_volte_registered",
        pdp1_ims_ok,
        f"up={pdp1_if['up']} tx={pdp1_st.get('tx_pkts', 0)} rx={pdp1_st.get('rx_pkts', 0)} ipsec={ipsec_up}",
    )
    _chk(
        "pdp1_volte_low_jitter",
        pdp1_low_jitter,
        f"class={gap_class} g60={girq.get('pdp1_gaps_gt60ms', 0)} max={girq.get('pdp1_gap_max_ms', 0)}ms wake={w7.get('pdp1_wake_lat_max_ms', 0)}ms vi={w8.get('volte_imm', 0)}",
    )
    _chk(
        "zero_drops_bb_and_ipa",
        zero_drops_ok,
        f"bb_dropped={bb_dropped} ipa_tx_drops={tx_drops} ipa_rx_drops={rx_drops}",
    )
    _chk(
        "zero_lun5_writes_and_efs_clean",
        efs_clean_ok,
        f"verify_efs={safety['efs_verify_rc']} fsg_ro={safety['efs_fsg_ro']} rollbacks={safety['efs_rollbacks']}/{safety['efs_rb_err']} tamper={safety['efs_tamper']}",
    )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    overall_pass = failed == 0 and len(errors) == 0 and zero_pii_ok
    out: dict[str, Any] = {
        "schema": CELLULAR_E2E_SCHEMA,
        "mode": "cellular-e2e-readonly",
        "status": "PASS" if overall_pass else "FAIL",
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": zero_pii_ok,
        "pii_scrubbed_count": scrubbed_cnt,
        "checks_passed": passed,
        "checks_failed": failed,
        "sim_uim_nas": {
            "sim_slots_present_mask": sim_pres_mask,
            "sim_usim_ready_mask": sim_ready_mask,
            "iccid_valid_mask": iccid_mask,
            "imsi_valid_mask": imsi_mask,
            "registered": nas_registered,
            "sub0_srv": sub0_srv,
            "sub1_srv": sub1_srv,
            "rat": rat,
            "endc_avail": int(r_s0.get("endc_avail", 0)),
            "signal": sig_obj,
        },
        "pdp0_data_plane": {
            "iface": "pdp_ip0",
            "up": pdp0_if["up"],
            "running": pdp0_if["running"],
            "pointopoint": pdp0_if["pointopoint"],
            "mtu": pdp0_if["mtu"],
            "ipv4_addrs": pdp0_if["ipv4_addrs"],
            "ipv6_global_addrs": pdp0_if["ipv6_global_addrs"],
            "routes_v4_count": rt0_v4["route_count"],
            "routes_v6_count": rt0_v6["route_count"],
            "wifi_en0_uninterrupted": wifi_uninterrupted,
            "probe": {
                "executed": probe_executed,
                "bound_iface": "pdp_ip0",
                "ip_family": ping_ip_family,
                "ipa_delta_tx_pkts": ipa_delta_tx,
                "ipa_delta_rx_pkts": ipa_delta_rx,
                "tools_detected": sorted(tools_detected) if tools_detected else [],
                "passed": probe_passed,
                **ping_res,
            },
        },
        "pdp1_volte_ims": {
            "iface": "pdp_ip1",
            "up": pdp1_if["up"],
            "running": pdp1_if["running"],
            "mtu": pdp1_if["mtu"],
            "ipv6_global_addrs": pdp1_if["ipv6_global_addrs"],
            "ipsec_ifaces_up": ipsec_up,
            "tx_pkts": pdp1_st.get("tx_pkts", 0),
            "rx_pkts": pdp1_st.get("rx_pkts", 0),
            "volte_imm": w8.get("volte_imm", 0),
            "pdp1_rtp_rx_pkts": w9.get("pdp1_rtp_rx_pkts", 0),
            "pdp1_sig_rx_pkts": w9.get("pdp1_sig_rx_pkts", 0),
            "pdp1_rx_imm_flushes": w9.get("pdp1_rx_imm_flushes", 0),
            "pdp1_gap_max_ms": girq.get("pdp1_gap_max_ms", 0),
            "pdp1_gaps_gt60ms": girq.get("pdp1_gaps_gt60ms", 0),
            "pdp1_gap_classification": gap_class,
            "pdp1_wake_lat_max_ms": w7.get("pdp1_wake_lat_max_ms", 0),
            "ims_registered_evidence": pdp1_ims_ok,
        },
        "safety_and_integrity": {
            "readonly": True,
            "lun5_touched": False,
            "efs_verify_rc": safety["efs_verify_rc"],
            "efs_fsg_ro": safety["efs_fsg_ro"],
            "efs_rollbacks": safety["efs_rollbacks"],
            "efs_rb_err": safety["efs_rb_err"],
            "efs_tamper": safety["efs_tamper"],
            "bb_dropped": bb_dropped,
            "ipa_tx_drops": tx_drops,
            "ipa_rx_drops": rx_drops,
            "gsi_irq_storm": girq.get("storm", 0),
            "gsi_err_log": ipa.get("irq", {}).get("gsi_err_log", 0),
        },
        "ipa": ipa,
        "qmi": qmi,
        "bb": bb,
        "checks": checks,
        "errors": errors,
        "warnings": warnings,
    }
    # Final fail-closed zero-PII audit on serialized JSON output itself
    out_pii = check_zero_pii_e2e(json.dumps(out, sort_keys=True))
    if out_pii:
        out["zero_pii_ok"] = False
        out["overall_pass"] = False
        out["status"] = "FAIL"
        out["verdict"] = "FAIL"
        out["errors"] = list(out["errors"]) + [f"output_json_pii_violation:{','.join(out_pii)}"]
    return out


def _build_e2e_fixtures() -> dict[str, dict[str, Any]]:
    bb_ok = "ready=1 in_reset=0 bootstage=2 servers=54 clients=81 ctl_reqs=98 local_handled=55 dropped=0 qmux1_tx=526 qmux1_rx=406 qmux2_tx=33 qmux2_rx=39"
    qmi_ok = _base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/0,tgt=0x1,t=1,d=0,em=0)", "wk(v=0,s=0,dv=0,g=0)")
    ipa_b5g = (
        "en=1 st=4 ver=0x18 qmap=v5 smmu=1(cb=81,pg=146) uc=1 smp2p=1 "
        "qmi(reg=1,req=1,rsp=1,done=1,ind=1,fltr=1) flt(4/5) cmd(22/0) "
        "irq(g=0,i=0,err=0x0) tx(156/31928B,d=0) rx(115/51363B,d=0) ctrl(0/0) "
        "pdp(v4=0x1,v6=0x3,mtu=1400/1400/1500/1500) pdp1(tx=21/10087B,rx=18/7640B) dad=2 "
        "gsi_irq(h=64,a=1,s=0,sp=0,un=0,rec=0) rx_mb=4 pdp1_gap(max=0,g60=0) "
        "w6(db=60,mc=115/0,csk=0,ew=0) w7(b=44/16/4,fc=0/0/0,wm=0,p1w=3/3/0) "
        "w8(ub=0/0/1,vi=21) w9(rtp=0,sig=18,sgap=4688,p1imm=18)"
    )
    ipa_a5g = ipa_b5g.replace("tx(156/31928B,d=0) rx(115/51363B,d=0)", "tx(159/32180B,d=0) rx(118/51615B,d=0)")
    radio_5g = "uim(slots=2,pres=0x1,ready=0x1,obs=3) sub0(reg=1,srv=2,rat=NR5G_NSA,endc=1/0,obs=8) sub1(reg=0,srv=0,rat=NONE) sig(obs=5,lte=1:-88/-9/14.2,nr=1:-92/-10/18.5,bars=4)"
    m1_ok = "state=running keep=1 up_s=100 ssr(c=0,r=0/3,tot=0,hr=0) efs(rdy=1,vrc=0) proxy(held=0x0,ho=1,fb=0,dr=0,ce0b=0) guard(efs_fsg_ro=1,efs_rollbacks=0,efs_rb_err=0,efs_fsg_ro_rejects=0,gl_starve_recov=0,gl_stale_evict=0) crash=clean"
    efs_ok = "en=1 rdy=1 epoch=0 dirty=0x1 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=66 wr=1"
    if_pdp0 = (
        "pdp_ip0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n"
        "\tinet 10.64.12.34 --> 10.64.12.34 netmask 0xffffffff\n"
        "\tinet6 fe80::1%pdp_ip0 prefixlen 64 scopeid 0x7\n"
        "\tinet6 2408:8400:100::abcd prefixlen 64 autoconf secured\n"
    )
    if_pdp1 = (
        "pdp_ip1: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n"
        "\tinet6 fe80::2%pdp_ip1 prefixlen 64 scopeid 0x8\n"
        "\tinet6 2408:8400:200::1234 prefixlen 64 autoconf secured\n"
    )
    if_ipsec4 = "ipsec4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet6 fe80::4%ipsec4 prefixlen 64\n"
    if_en0 = "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.42 netmask 0xffffff00 broadcast 192.168.1.255\n"
    ns_v4 = "Destination        Gateway            Flags               Netif Expire\ndefault            192.168.1.1        UGScg                 en0\ndefault            link#7             UGScIg            pdp_ip0\n10.64.12.34        10.64.12.34        UH                pdp_ip0\n"
    ns_v6 = "Destination                             Gateway                         Flags         Netif Expire\ndefault                                 fe80::%pdp_ip0                  UGcIg       pdp_ip0\n2408:8400:200::/64                      link#8                          UC          pdp_ip1\n"
    ping_ok = (
        "PING 223.5.5.5 (223.5.5.5): 56 data bytes\n"
        "64 bytes from 223.5.5.5: icmp_seq=0 ttl=115 time=26.1 ms\n"
        "64 bytes from 223.5.5.5: icmp_seq=1 ttl=115 time=28.4 ms\n"
        "64 bytes from 223.5.5.5: icmp_seq=2 ttl=115 time=30.7 ms\n"
        "--- 223.5.5.5 ping statistics ---\n"
        "3 packets transmitted, 3 packets received, 0.0% packet loss\n"
        "round-trip min/avg/max/stddev = 26.1/28.4/30.7/1.9 ms\n"
    )
    ping_loss = (
        "PING 223.5.5.5 (223.5.5.5): 56 data bytes\n"
        "--- 223.5.5.5 ping statistics ---\n"
        "3 packets transmitted, 0 packets received, 100.0% packet loss\n"
    )
    w14_fx = OFFLINE_FIXTURES["v58-wave14-live-unicom"]
    w14_after = w14_fx["ipa"].replace("tx(72/14374B,d=0) rx(49/19836B,d=0)", "tx(75/14626B,d=0) rx(52/20088B,d=0)")
    w15b_fx = OFFLINE_FIXTURES["v58-wave15b-live-unicom"]
    w15b_after = w15b_fx["ipa"].replace("tx(73/14467B,d=0) rx(51/20017B,d=0)", "tx(82/15187B,d=0) rx(60/20737B,d=0)")
    if_pdp0_w15b = (
        "pdp_ip0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1450\n"
        "\tinet 10.54.42.75 --> 10.54.42.75 netmask 0xffffffff\n"
    )
    ssh_probe_ok = (
        "SSH_PROBE seq=1 ok=1 rtt_ms=26\n"
        "SSH_PROBE seq=2 ok=1 rtt_ms=24\n"
        "SSH_PROBE seq=3 ok=1 rtt_ms=25\n"
    )
    py_probe_ok = (
        "CELL_PROBE method=python3_ip_bound_if target=223.5.5.5 port=443 "
        "tx=3 rx=3 loss_pct=0.0 rtt_min_ms=21.4 rtt_avg_ms=23.2 rtt_max_ms=25.1\n"
    )
    curl_probe_ok = (
        "CURL_CONNECT_S:0.024100\n"
        "CURL_CONNECT_S:0.022800\n"
        "CURL_CONNECT_S:0.025300\n"
    )
    base_kw: dict[str, Any] = {
        "bb_text": bb_ok,
        "qmi_text": qmi_ok,
        "ipa_before_text": ipa_b5g,
        "ipa_after_text": ipa_a5g,
        "radio_text": radio_5g,
        "m1_text": m1_ok,
        "verify_efs_val": 0,
        "efs_status_text": efs_ok,
        "ifconfig_pdp0_text": if_pdp0,
        "ifconfig_pdp1_text": if_pdp1,
        "ifconfig_ipsec_texts": {"ipsec4": if_ipsec4},
        "ifconfig_en0_before_text": if_en0,
        "ifconfig_en0_after_text": if_en0,
        "netstat_v4_text": ns_v4,
        "netstat_v6_text": ns_v6,
        "ping_text": ping_ok,
        "ping_target": "223.5.5.5",
        "ping_ip_family": 4,
    }
    return {
        "e2e-live-5g-volte-pass": {"expect_pass": True, "kwargs": dict(base_kw)},
        "e2e-live-4g-sip-idle-pass": {
            "expect_pass": True,
            "kwargs": {
                **base_kw,
                "bb_text": w14_fx["bb"],
                "qmi_text": w14_fx["qmi"],
                "ipa_before_text": w14_fx["ipa"],
                "ipa_after_text": w14_after,
                "radio_text": "uim(slots=2,pres=0x1,ready=0x1,obs=2) sub0(reg=1,srv=2,rat=LTE,endc=0/0,obs=4) sub1(reg=0,srv=0,rat=NONE) sig(obs=3,lte=1:-94/-10/11.5,nr=0:na,bars=3)",
            },
        },
        "e2e-live-v58w15b-ssh-probe-pass": {
            "expect_pass": True,
            "kwargs": {
                **base_kw,
                "bb_text": w15b_fx["bb"],
                "qmi_text": w15b_fx["qmi"],
                "ipa_before_text": w15b_fx["ipa"],
                "ipa_after_text": w15b_after,
                "radio_text": "uim(slots=2,pres=0x0,ready=0x0,obs=0) sub0(reg=1,srv=2,rat=LTE,endc=0/0,obs=4) sub1(reg=0,srv=0,rat=NONE) sig(obs=5,lte=1:-86/-10/14.0,nr=0:na,bars=3)",
                "ifconfig_pdp0_text": if_pdp0_w15b,
                "ping_text": ssh_probe_ok,
                "ping_target": "223.5.5.5",
                "ping_ip_family": 4,
                "probe_method": "ssh_bind_if",
                "probe_port": 443,
                "tools_detected": ["date", "ssh"],
            },
        },
        "e2e-live-python3-ip-bound-if-pass": {
            "expect_pass": True,
            "kwargs": {
                **base_kw,
                "ping_text": py_probe_ok,
                "ping_target": "223.5.5.5",
                "ping_ip_family": 4,
                "probe_method": "python3_ip_bound_if",
                "probe_port": 443,
                "tools_detected": ["date", "python3", "ssh"],
            },
        },
        "e2e-live-curl-interface-pass": {
            "expect_pass": True,
            "kwargs": {
                **base_kw,
                "ping_text": curl_probe_ok,
                "ping_target": "223.5.5.5",
                "ping_ip_family": 4,
                "probe_method": "curl_interface",
                "probe_port": 443,
                "tools_detected": ["curl", "date", "ssh"],
            },
        },
        "e2e-fail-pdp0-ping-loss": {
            "expect_pass": False,
            "kwargs": {**base_kw, "ipa_after_text": ipa_b5g, "ping_text": ping_loss},
        },
        "e2e-fail-volte-rtp-jitter": {
            "expect_pass": False,
            "kwargs": {
                **base_kw,
                "ipa_after_text": ipa_a5g.replace(
                    "pdp1_gap(max=0,g60=0)", "pdp1_gap(max=162,g60=4)"
                ).replace("w9(rtp=0,sig=18,sgap=4688,p1imm=18)", "w9(rtp=180,sig=18,sgap=4688,p1imm=198)"),
            },
        },
        "e2e-fail-efs-rollback-lun5": {
            "expect_pass": False,
            "kwargs": {
                **base_kw,
                "verify_efs_val": -5,
                "m1_text": m1_ok.replace("efs_rollbacks=0", "efs_rollbacks=1"),
                "bb_text": bb_ok.replace("dropped=0", "dropped=2"),
            },
        },
        "e2e-fail-pii-msisdn-leak": {
            "expect_pass": False,
            "kwargs": {**base_kw, "ping_text": ping_ok + "debug_msisdn +8613800138000\n"},
        },
    }


E2E_FIXTURES: dict[str, dict[str, Any]] = _build_e2e_fixtures()


def run_offline_e2e_suite(
    target_names: list[str],
    as_json: bool,
    html_path: Path | None = None,
    md_path: Path | None = None,
    bundle_dir: Path | None = None,
    wave_name: str | None = None,
    csv_path: Path | None = None,
) -> int:
    results: list[dict[str, Any]] = []
    all_ok = True
    for k in target_names:
        fx = E2E_FIXTURES[k]
        res = evaluate_cellular_e2e(**fx["kwargs"])
        matched = (res["status"] == "PASS") == bool(fx["expect_pass"])
        res["fixture"] = k
        res["expect_pass"] = fx["expect_pass"]
        res["fixture_matched"] = matched
        if not matched:
            all_ok = False
        results.append(res)
    if len(results) == 1:
        primary = dict(results[0])
        primary["mode"] = "offline-e2e-fixture"
        write_optional_reports(primary, html_path, md_path, bundle_dir, wave_name, csv_path)
        if as_json:
            print(json.dumps(primary, indent=2, sort_keys=True))
        else:
            print(f"BASEBAND_E2E_FIXTURE_{primary['status']} fixture={target_names[0]} checks={primary['checks_passed']}/{primary['checks_passed'] + primary['checks_failed']}")
        return 0 if primary["fixture_matched"] else 2
    summary = {
        "schema": CELLULAR_E2E_SCHEMA,
        "mode": "offline-e2e-fixture",
        "status": "PASS" if all_ok else "FAIL",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "total": len(results),
        "matched": sum(1 for r in results if r["fixture_matched"]),
        "checks": [
            {"name": r["fixture"], "pass": r["fixture_matched"], "detail": f"verdict={r['status']} expect={'PASS' if r['expect_pass'] else 'FAIL'}"}
            for r in results
        ],
        "checks_passed": sum(1 for r in results if r["fixture_matched"]),
        "checks_failed": sum(1 for r in results if not r["fixture_matched"]),
        "results": results,
        "errors": [] if all_ok else [r["fixture"] for r in results if not r["fixture_matched"]],
        "warnings": [],
    }
    write_optional_reports(summary, html_path, md_path, bundle_dir, wave_name, csv_path)
    if as_json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        for r in results:
            tag = "PASS" if r["fixture_matched"] else "FAIL"
            print(f"  [{tag}] e2e_fixture={r['fixture']:28s} verdict={r['status']:4s} expect={'PASS' if r['expect_pass'] else 'FAIL':4s} errs={len(r['errors'])}")
        print(f"BASEBAND_E2E_FIXTURES_{summary['status']} ({summary['matched']}/{summary['total']})")
    return 0 if all_ok else 2


def _default_e2e_sysctl_reader(port: str, hot_py: str, key: str, timeout_s: int = 20) -> tuple[int, str, str]:
    assert_valid_com7_port(port)
    if key not in E2E_ALLOWED_SYSCTL_KEYS or "=" in key:
        raise ValueError(f"cellular_e2e_guard_rejected: non_allowlisted_sysctl({key!r})")
    hot_path = resolve_hot_py(hot_py)
    if not Path(hot_path).is_file():
        return 127, "", f"hot_py_not_found({hot_path})"
    try:
        proc = subprocess.run(
            [sys.executable, hot_path, "--port", port, "sysctl", key],
            capture_output=True,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"com7_e2e_sysctl_timeout(key={key})"
    if proc.returncode == 0:
        # Handle both string and 4B/8B integer sysctls (including hw.nx789j_mpss_verify_efs)
        data = proc.stdout.rstrip(b"\r\n")
        m = re.match(rb"^status=(-?\d+):\s*(.*)$", data, flags=re.DOTALL)
        st = int(m.group(1)) if m else 0
        payload = m.group(2) if m else data
        if st == 0:
            if key in E2E_INT_SYSCTL_KEYS:
                if len(payload) == 4 and (b"\x00" in payload or any(b < 0x20 for b in payload)):
                    return 0, str(struct.unpack("<i", payload)[0]), ""
                if len(payload) == 8 and (b"\x00" in payload or any(b < 0x20 for b in payload)):
                    return 0, str(struct.unpack("<q", payload)[0]), ""
            cleaned = sanitize_serial_text(payload.decode("utf-8", errors="replace")).strip()
            if cleaned.startswith(f"{key}:"):
                cleaned = cleaned.split(":", 1)[1].strip()
            if cleaned:
                return 0, cleaned, ""
    return proc.returncode if proc.returncode != 0 else 1, "", sanitize_serial_text(proc.stderr.decode("utf-8", errors="replace")).strip()


def _default_e2e_exec_runner(port: str, hot_py: str, argv: list[str], timeout_s: int = 25) -> tuple[int, str, str]:
    assert_valid_com7_port(port)
    assert_cellular_e2e_argv(argv)
    hot_path = resolve_hot_py(hot_py)
    if not Path(hot_path).is_file():
        return 127, "", f"hot_py_not_found({hot_path})"
    try:
        p = subprocess.run(
            [sys.executable, hot_path, "--port", port, "run", *argv],
            capture_output=True,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"com7_e2e_run_timeout(prog={argv[0]})"
    out = strip_hot_run_footer(p.stdout)
    err = sanitize_serial_text(p.stderr.decode("utf-8", errors="replace")).strip()
    if p.returncode != 0 and ("posix_spawn" in out or "posix_spawn" in err) and argv[0] in ("/sbin/ping", "/sbin/ping6", "/sbin/ifconfig", "/usr/sbin/netstat"):
        # Read-only PATH fallback via /var/jb/usr/bin/sh (still strictly validated argv tokens!)
        base_bin = Path(argv[0]).name
        sh_cmd = READONLY_PATH_EXPORT + " ".join(shlex.quote(t) for t in [base_bin, *argv[1:]])
        try:
            p2 = subprocess.run(
                [sys.executable, hot_path, "--port", port, "run", "/var/jb/usr/bin/sh", "-c", sh_cmd],
                capture_output=True,
                timeout=timeout_s,
            )
            return p2.returncode, strip_hot_run_footer(p2.stdout), sanitize_serial_text(p2.stderr.decode("utf-8", errors="replace")).strip()
        except subprocess.TimeoutExpired:
            return 124, "", f"com7_e2e_run_fallback_timeout(prog={base_bin})"
    return p.returncode, out, err


def run_live_cellular_e2e(
    port: str,
    hot_py: str,
    as_json: bool,
    *,
    target: str | None = None,
    ping_count: int = 3,
    probe_method: str = "auto",
    tcp_port: int | None = None,
    max_rtt_ms: float = 250.0,
    max_loss_pct: float = 34.0,
    timeout_s: int = 30,
    retries: int = 0,
    html_path: Path | None = None,
    md_path: Path | None = None,
    bundle_dir: Path | None = None,
    wave_name: str | None = None,
    csv_path: Path | None = None,
    sysctl_reader: Callable[[str, str, str], tuple[int, str, str]] | None = None,
    exec_runner: Callable[[str, str, list[str]], tuple[int, str, str]] | None = None,
    sleeper: Callable[[float], None] = time.sleep,
) -> int:
    """100% automated read-only COM7 4G/5G cellular data + VoLTE/IMS E2E verifier (zero Wi-Fi disruption, zero LUN 5 writes)."""
    assert_valid_com7_port(port)
    max_r = _validate_com7_retries(retries)
    if ping_count < 1 or ping_count > 10:
        raise ValueError(f"e2e_ping_count_out_of_range(1..10, got={ping_count})")
    if probe_method not in VALID_E2E_PROBE_METHODS:
        raise ValueError(f"e2e_probe_method_invalid({probe_method!r})")
    if tcp_port is not None:
        _validate_e2e_tcp_port(tcp_port)
    if target is not None:
        assert_cellular_e2e_target(target)

    s_fn = sysctl_reader if sysctl_reader is not None else (lambda p, h, k: _default_e2e_sysctl_reader(p, h, k, timeout_s=timeout_s))
    e_fn = exec_runner if exec_runner is not None else (lambda p, h, a: _default_e2e_exec_runner(p, h, a, timeout_s=timeout_s))

    def _sread(key: str) -> tuple[int, str]:
        if key not in E2E_ALLOWED_SYSCTL_KEYS or "=" in key:
            raise ValueError(f"cellular_e2e_guard_rejected: non_allowlisted_sysctl({key!r})")
        for att in range(1, max_r + 2):
            rc, val, err = s_fn(port, hot_py, key)
            if rc == 0:
                return 0, val
            if att <= max_r and is_transient_com7_error(rc, err):
                sleeper(min(1.0, 0.2 * att))
                continue
            return rc, ""
        return 1, ""

    def _erun(argv: list[str]) -> tuple[int, str]:
        assert_cellular_e2e_argv(argv)
        for att in range(1, max_r + 2):
            rc, out, err = e_fn(port, hot_py, argv)
            if rc == 0 or not is_transient_com7_error(rc, err):
                return rc, out
            if att <= max_r:
                sleeper(min(1.0, 0.2 * att))
        return 1, ""

    _, en0_before = _erun(["/sbin/ifconfig", "en0"])
    _, bb_s = _sread("hw.nx789j_bb_stats")
    _, qmi_s = _sread("hw.nx789j_bb_qmi_stats")
    _, ipa_before = _sread("hw.nx789j_ipa_stats")
    rc_rad, radio_s = _sread("hw.nx789j_bb_radio_stats")
    _, m1_s = _sread("hw.nx789j_mpss_m1")
    _, m2_s = _sread("hw.nx789j_mpss_m2")
    rc_ve, ve_s = _sread("hw.nx789j_mpss_verify_efs")
    rc_es, efs_st_s = _sread("kern.hakios_bb_efs.status")
    verify_efs_val = int(ve_s.strip()) if (rc_ve == 0 and re.fullmatch(r"-?\d+", ve_s.strip())) else None

    _, if_pdp0 = _erun(["/sbin/ifconfig", "pdp_ip0"])
    _, if_pdp1 = _erun(["/sbin/ifconfig", "pdp_ip1"])
    _, if_list = _erun(["/sbin/ifconfig", "-l"])
    ipsec_map: dict[str, str] = {}
    for tok in sanitize_serial_text(if_list).split():
        if tok in E2E_ALLOWED_IFACES and tok.startswith("ipsec"):
            rc_ip, out_ip = _erun(["/sbin/ifconfig", tok])
            if rc_ip == 0 and out_ip:
                ipsec_map[tok] = out_ip
    _, ns_v4 = _erun(["/usr/sbin/netstat", "-rn", "-f", "inet"])
    _, ns_v6 = _erun(["/usr/sbin/netstat", "-rn", "-f", "inet6"])

    pdp0_pre = parse_ifconfig_iface(if_pdp0, "pdp_ip0")
    rc_disc, disc_out = _erun(["/var/jb/usr/bin/sh", "-c", E2E_TOOL_DISCOVERY_SH])
    discovered_tools, date_ms_ok = parse_e2e_tool_discovery(disc_out if rc_disc == 0 else "")
    tools_detected = sorted(discovered_tools.keys())

    # Determine address family & local source bind IP on pdp_ip0 (keeps en0 Wi-Fi 100% untouched)
    chosen_target = target or DEFAULT_E2E_TARGETS_V4[0]
    chosen_fam = 4
    bind_ip: str | None = None
    if target is not None:
        chosen_fam = assert_cellular_e2e_target(target)
        if chosen_fam == 4 and pdp0_pre["ipv4_addrs"]:
            bind_ip = pdp0_pre["ipv4_addrs"][0]
        elif chosen_fam == 6 and pdp0_pre["ipv6_global_addrs"]:
            bind_ip = pdp0_pre["ipv6_global_addrs"][0]
    elif pdp0_pre["ipv4_addrs"]:
        chosen_fam = 4
        bind_ip = pdp0_pre["ipv4_addrs"][0]
    elif pdp0_pre["ipv6_global_addrs"]:
        chosen_fam = 6
        chosen_target = DEFAULT_E2E_TARGETS_V6[0]
        bind_ip = pdp0_pre["ipv6_global_addrs"][0]

    def _run_icmp_tier() -> tuple[str, str, int | None, str]:
        ping_key = "ping6" if chosen_fam == 6 else "ping"
        default_bin = "/sbin/ping6" if chosen_fam == 6 else "/sbin/ping"
        allowed_bins = E2E_ALLOWED_PING6_BINS if chosen_fam == 6 else E2E_ALLOWED_PING_BINS
        cand_bin = discovered_tools.get(ping_key, default_bin)
        if cand_bin not in allowed_bins:
            cand_bin = default_bin
        tgts = [target] if target is not None else list(DEFAULT_E2E_TARGETS_V6 if chosen_fam == 6 else DEFAULT_E2E_TARGETS_V4)
        last_out = ""
        last_tgt = tgts[0]
        for cand_t in tgts:
            last_tgt = cand_t
            argv_p = (
                [cand_bin, "-b", "pdp_ip0", "-c", str(ping_count), "-i", "0.3", "-W", "2000", cand_t]
                if chosen_fam == 4
                else [cand_bin, "-b", "pdp_ip0", "-c", str(ping_count), "-i", "0.3", cand_t]
            )
            _, out_p = _erun(argv_p)
            last_out = out_p
            if parse_cellular_probe_output(out_p, cand_t, method="icmp_ping")["rx_pkts"] >= 1:
                return out_p, cand_t, None, "icmp_ping"
        return last_out, last_tgt, None, "icmp_ping"

    def _tcp_candidates() -> list[tuple[str, int]]:
        if target is not None:
            ports = [tcp_port] if tcp_port is not None else [443, 53, 80]
            return [(target, p) for p in ports]
        base = list(DEFAULT_E2E_TCP_TARGETS_V6 if chosen_fam == 6 else DEFAULT_E2E_TCP_TARGETS_V4)
        if tcp_port is not None:
            return [(h, tcp_port) for h, _ in base]
        return base

    def _run_python3_tier() -> tuple[str, str, int | None, str]:
        py_bin = discovered_tools.get("python3", "/var/jb/usr/bin/python3")
        if py_bin not in E2E_ALLOWED_PYTHON_BINS:
            py_bin = "/var/jb/usr/bin/python3"
        last_out, last_t, last_p = "", chosen_target, tcp_port or 443
        for cand_t, cand_p in _tcp_candidates():
            last_t, last_p = cand_t, cand_p
            code = build_e2e_python_probe_code(cand_t, cand_p, chosen_fam, ping_count)
            _, out_p = _erun([py_bin, "-c", code])
            last_out = out_p
            if parse_cellular_probe_output(out_p, cand_t, method="python3_ip_bound_if", port=cand_p)["rx_pkts"] >= 1:
                return out_p, cand_t, cand_p, "python3_ip_bound_if"
        return last_out, last_t, last_p, "python3_ip_bound_if"

    def _run_curl_tier() -> tuple[str, str, int | None, str]:
        c_bin = discovered_tools.get("curl", "/var/jb/usr/bin/curl")
        if c_bin not in E2E_ALLOWED_CURL_BINS:
            c_bin = "/var/jb/usr/bin/curl"
        last_out, last_t, last_p = "", chosen_target, tcp_port or 443
        for cand_t, cand_p in _tcp_candidates():
            last_t, last_p = cand_t, cand_p
            argv_c = build_e2e_curl_argv(c_bin, cand_t, cand_p, chosen_fam)
            lines_c: list[str] = []
            for _ in range(ping_count):
                _, out_c = _erun(argv_c)
                for ln in sanitize_serial_text(out_c).splitlines():
                    if ln.strip().startswith("CURL_CONNECT_S:"):
                        lines_c.append(ln.strip())
            comb = "\n".join(lines_c) + ("\n" if lines_c else "")
            last_out = comb
            if parse_cellular_probe_output(comb, cand_t, method="curl_interface", port=cand_p)["rx_pkts"] >= 1:
                return comb, cand_t, cand_p, "curl_interface"
        return last_out, last_t, last_p, "curl_interface"

    def _run_ssh_tier() -> tuple[str, str, int | None, str]:
        s_bin = discovered_tools.get("ssh", "/var/jb/usr/bin/ssh")
        if s_bin not in E2E_ALLOWED_SSH_BINS:
            s_bin = "/var/jb/usr/bin/ssh"
        last_out, last_t, last_p = "", chosen_target, tcp_port or 443
        for cand_t, cand_p in _tcp_candidates():
            last_t, last_p = cand_t, cand_p
            if date_ms_ok:
                sh_code = build_e2e_ssh_probe_sh(s_bin, cand_t, cand_p, chosen_fam, ping_count, bind_ip=bind_ip, date_ms_ok=True)
                _, out_s = _erun(["/var/jb/usr/bin/sh", "-c", sh_code])
                comb = out_s
            else:
                # Fallback when coreutils `date +%s%3N` is unavailable: time each single probe cleanly
                lines_s: list[str] = []
                single_sh = build_e2e_ssh_probe_sh(s_bin, cand_t, cand_p, chosen_fam, 1, bind_ip=bind_ip, date_ms_ok=False)
                for idx_s in range(1, ping_count + 1):
                    t0_s = time.monotonic()
                    _, out_1 = _erun(["/var/jb/usr/bin/sh", "-c", single_sh])
                    dt_ms = round((time.monotonic() - t0_s) * 1000.0, 2)
                    ok_s = "ok=1" in out_1
                    lines_s.append(f"SSH_PROBE seq={idx_s} ok={1 if ok_s else 0} rtt_ms={dt_ms if ok_s else -1}")
                comb = "\n".join(lines_s) + "\n"
            last_out = comb
            if parse_cellular_probe_output(comb, cand_t, method="ssh_bind_if", port=cand_p)["rx_pkts"] >= 1:
                return comb, cand_t, cand_p, "ssh_bind_if"
        return last_out, last_t, last_p, "ssh_bind_if"

    # Build tier order: if discovery succeeded, only invoke binaries actually present on device (zero wasted ENOENTs!)
    if probe_method != "auto":
        tier_order = [probe_method]
    elif discovered_tools:
        tier_order = []
        ping_key = "ping6" if chosen_fam == 6 else "ping"
        if ping_key in discovered_tools:
            tier_order.append("ping")
        if "python3" in discovered_tools:
            tier_order.append("python3")
        if "curl" in discovered_tools:
            tier_order.append("curl")
        if "ssh" in discovered_tools:
            tier_order.append("ssh")
        if not tier_order:
            tier_order = ["ping", "python3", "curl", "ssh"]
    else:
        # Discovery skipped/unsupported (e.g. minimal mock): try ping first, then auto-cascade if unexecuted
        tier_order = ["ping", "python3", "curl", "ssh"]

    ping_out = ""
    chosen_port: int | None = None
    chosen_method = "none_available"
    tier_runners = {
        "ping": _run_icmp_tier,
        "python3": _run_python3_tier,
        "curl": _run_curl_tier,
        "ssh": _run_ssh_tier,
    }
    if pdp0_pre["ipv4_addrs"] or pdp0_pre["ipv6_global_addrs"] or target is not None:
        for tier in tier_order:
            t_out, t_tgt, t_port, t_meth = tier_runners[tier]()
            parsed_t = parse_cellular_probe_output(t_out, t_tgt, method=t_meth, port=t_port)
            if parsed_t["tx_pkts"] >= 1:
                ping_out, chosen_target, chosen_port, chosen_method = t_out, t_tgt, t_port, t_meth
                if parsed_t["rx_pkts"] >= 1:
                    break

    _, ipa_after = _sread("hw.nx789j_ipa_stats")
    _, en0_after = _erun(["/sbin/ifconfig", "en0"])

    res = evaluate_cellular_e2e(
        bb_text=bb_s or None,
        qmi_text=qmi_s or None,
        ipa_before_text=ipa_before or None,
        ipa_after_text=ipa_after or None,
        radio_text=radio_s if (rc_rad == 0 and radio_s) else None,
        m1_text=m1_s or None,
        m2_text=m2_s or None,
        verify_efs_val=verify_efs_val,
        efs_status_text=efs_st_s if (rc_es == 0 and efs_st_s) else None,
        ifconfig_pdp0_text=if_pdp0,
        ifconfig_pdp1_text=if_pdp1,
        ifconfig_ipsec_texts=ipsec_map,
        ifconfig_en0_before_text=en0_before,
        ifconfig_en0_after_text=en0_after,
        netstat_v4_text=ns_v4,
        netstat_v6_text=ns_v6,
        ping_text=ping_out,
        ping_target=chosen_target,
        ping_ip_family=chosen_fam,
        probe_method=chosen_method,
        probe_port=chosen_port,
        tools_detected=tools_detected,
        max_rtt_ms=max_rtt_ms,
        max_loss_pct=max_loss_pct,
    )
    res["mode"] = "com7-live-cellular-e2e"
    res["com7_port"] = port
    write_optional_reports(res, html_path, md_path, bundle_dir, wave_name, csv_path)
    if as_json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        sim = res["sim_uim_nas"]
        pr = res["pdp0_data_plane"]["probe"]
        print(
            f"BASEBAND_CELLULAR_E2E_{res['status']} checks={res['checks_passed']}/{res['checks_passed'] + res['checks_failed']} "
            f"rat={sim['rat']} method={pr.get('method')} rtt={pr['rtt_avg_ms']}ms loss={pr['loss_pct']}% wifi_ok={res['pdp0_data_plane']['wifi_en0_uninterrupted']}"
        )
    return 0 if res["overall_pass"] else 2


def _resign_bundle_dir_for_test(bdir: Path) -> None:
    man_p = bdir / "bundle_manifest.json"
    man_d = json.loads(man_p.read_text(encoding="utf-8"))
    arts = []
    for fp in sorted(bdir.rglob("*")):
        if fp.is_file() and fp.name not in ("bundle_manifest.json", "SHA256SUMS.txt"):
            raw = fp.read_bytes()
            arts.append({"path": fp.relative_to(bdir).as_posix(), "bytes": len(raw), "sha256": _sha256_bytes(raw)})
    man_d["artifacts"] = arts
    man_d["artifact_count"] = len(arts) + 1
    mb = (json.dumps(man_d, indent=2, sort_keys=True) + "\n").encode("utf-8")
    man_p.write_bytes(mb)
    entries = sorted([(a["path"], a["sha256"]) for a in arts] + [("bundle_manifest.json", _sha256_bytes(mb))])
    (bdir / "SHA256SUMS.txt").write_bytes("".join(f"{h}  {p}\n" for p, h in entries).encode("utf-8"))


def run_offline_bundle_suite(
    as_json: bool,
    html_path: Path | None = None,
    md_path: Path | None = None,
    bundle_dir: Path | None = None,
    wave_name: str | None = None,
    csv_path: Path | None = None,
) -> int:
    """Self-contained zero-residue offline CI suite (`--offline-fixture bundle-all`) for fleet_dashboard --include-bundles."""
    checks: list[dict[str, Any]] = []
    scenarios: dict[str, Any] = {}
    negative_guards: dict[str, str] = {}
    failures: list[str] = []

    w7_fx = OFFLINE_FIXTURES["v58-wave7-live-unicom"]
    w7_snap = evaluate_snapshot(w7_fx["qmi"], w7_fx["ipa"], w7_fx["bb"], expect_profile="any")
    ser_fx = SERIES_FIXTURES["series-5g-upload"]
    ser_res = evaluate_series(ser_fx["samples"], expect_profile=ser_fx["profile"], interval_ms=int(ser_fx["interval_ms"]))
    com6_fx = SERIAL_FIXTURES["serial-volte-dsds-boot"]
    com6_res = evaluate_serial_log(com6_fx["log"], expect_profile=com6_fx["profile"])
    diff_fx = DIFF_FIXTURES["diff-v58w6-to-v58w7-live-recovery"]
    diff_res = compare_verdicts(diff_fx["base"], diff_fx["cand"])
    trend_fx = TREND_FIXTURES["trend-v58w6-w7-w8-evolution"]
    trend_res = evaluate_trend(trend_fx["waves"])
    e2e_fx = E2E_FIXTURES["e2e-live-5g-volte-pass"]
    e2e_res = evaluate_cellular_e2e(**e2e_fx["kwargs"])
    w6_q_fx = OFFLINE_FIXTURES["v58-wave6-quiesced-safe"]
    fail_snap = evaluate_snapshot(w6_q_fx["qmi"], w6_q_fx["ipa"], w6_q_fx["bb"], expect_profile="any")

    with tempfile.TemporaryDirectory(prefix="bb_bundle_ci_") as td:
        td_p = Path(td)
        pos_items = [
            ("v58-wave7-live-unicom", w7_snap, "v58-wave7-live"),
            ("series-5g-upload", ser_res, "v58-wave16-series"),
            ("serial-volte-dsds-boot", com6_res, "v58-wave16-serial"),
            ("diff-v58w6-to-v58w7-live-recovery", diff_res, "v58-wave16-diff"),
            ("trend-v58w6-w7-w8-evolution", trend_res, "v58-wave16-trend"),
            ("e2e-live-5g-volte-pass", e2e_res, "v58-wave18-e2e"),
        ]
        base_bdir = td_p / "v58-wave7-live-unicom"
        trend_bdir = td_p / "trend-v58w6-w7-w8-evolution"
        for sname, payload, wlbl in pos_items:
            bdir = td_p / sname
            export_baseband_bundle(payload, bdir, wave_name=wlbl)
            vres = verify_baseband_bundle(bdir, require_pass=True)
            scenarios[sname] = {
                "verdict": vres["verdict"],
                "overall_pass": vres["overall_pass"],
                "checks_passed": vres["checks_passed"],
                "checks_failed": vres["checks_failed"],
                "artifact_count": vres["artifact_count"],
            }
            for c in vres["checks"]:
                checks.append({"name": f"{sname}:{c['name']}", "pass": bool(c["pass"]), "detail": c["detail"]})
                if not c["pass"]:
                    failures.append(f"{sname}:{c['name']}:{c['detail']}")

        # 8 independent tamper-rejection negative guards
        def _record_guard(gname: str, res_obj: dict[str, Any], needle: str) -> None:
            caught = (res_obj.get("overall_pass") is False) and any(needle in e for e in res_obj.get("errors", []))
            negative_guards[gname] = "CAUGHT" if caught else "MISSED"
            checks.append({"name": f"neg:{gname}", "pass": caught, "detail": f"verdict={'CAUGHT' if caught else 'MISSED'}"})
            if not caught:
                failures.append(f"TAMPER_GUARD_MISSED:{gname}")

        # (1) 1-byte bitflip
        t1 = td_p / "neg_bitflip"
        shutil.copytree(base_bdir, t1)
        (t1 / "baseband_report.md").write_bytes((t1 / "baseband_report.md").read_bytes() + b" ")
        _record_guard("tamper_1b_bitflip", verify_baseband_bundle(t1, require_pass=True), "sha256sums_and_manifest_verified")

        # (2) untracked rogue file
        t2 = td_p / "neg_rogue"
        shutil.copytree(base_bdir, t2)
        (t2 / "rogue.txt").write_bytes(b"rogue\n")
        _record_guard("tamper_rogue_untracked_file", verify_baseband_bundle(t2, require_pass=True), "no_untracked_files_in_bundle")

        # (3) CRLF injected + re-signed
        t3 = td_p / "neg_crlf"
        shutil.copytree(base_bdir, t3)
        (t3 / "baseband_report.md").write_bytes((t3 / "baseband_report.md").read_bytes().replace(b"\n", b"\r\n"))
        _resign_bundle_dir_for_test(t3)
        _record_guard("tamper_crlf_resigned", verify_baseband_bundle(t3, require_pass=True), "pure_lf_all_text_artifacts")

        # (4) HTML <script> + external URL + re-signed
        t4 = td_p / "neg_xss"
        shutil.copytree(base_bdir, t4)
        (t4 / "baseband_report.html").write_bytes(
            (t4 / "baseband_report.html").read_bytes().replace(b"</body>", b'<script src="https://evil.example/x.js"></script></body>')
        )
        _resign_bundle_dir_for_test(t4)
        _record_guard("tamper_html_script_cdn_resigned", verify_baseband_bundle(t4, require_pass=True), "html_zero_cdn_script_svg_safe")

        # (5) Bare IMSI PII injected + re-signed
        t5 = td_p / "neg_pii"
        shutil.copytree(base_bdir, t5)
        (t5 / "baseband_report.md").write_bytes((t5 / "baseband_report.md").read_bytes() + b"\n460011234567890\n")
        _resign_bundle_dir_for_test(t5)
        _record_guard("tamper_pii_imsi_resigned", verify_baseband_bundle(t5, require_pass=True), "json_contracts_readonly_and_zero_pii")

        # (6) Path traversal in SHA256SUMS.txt
        t6 = td_p / "neg_trav"
        shutil.copytree(base_bdir, t6)
        (t6 / "SHA256SUMS.txt").write_bytes((t6 / "SHA256SUMS.txt").read_bytes() + b"0" * 64 + b"  ../escape.txt\n")
        _record_guard("tamper_path_traversal_sums", verify_baseband_bundle(t6, require_pass=True), "UNSAFE_PATH")

        # (7) FAILing snapshot rejected by --require-pass (while structural verify passes)
        t7 = td_p / "neg_fail_req"
        export_baseband_bundle(fail_snap, t7, wave_name="v58-wave6-quiesced-fail")
        struct_ok = verify_baseband_bundle(t7, require_pass=False).get("overall_pass") is True
        req_res = verify_baseband_bundle(t7, require_pass=True)
        if not struct_ok:
            req_res["errors"] = []
        _record_guard("tamper_fail_bundle_require_pass", req_res, "manifest_safety_and_verdict_gate")

        # (8) Forged bundle_manifest.overall_pass=true on FAILing primary JSON + re-signed
        t8 = td_p / "neg_forge"
        shutil.copytree(t7, t8)
        fm = json.loads((t8 / "bundle_manifest.json").read_text(encoding="utf-8"))
        fm["overall_pass"] = True
        fm["verdict"] = "PASS"
        (t8 / "bundle_manifest.json").write_bytes((json.dumps(fm, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        _resign_bundle_dir_for_test(t8)
        _record_guard("tamper_forged_manifest_verdict_resigned", verify_baseband_bundle(t8, require_pass=True), "manifest_verdict_mismatch")

        # (9) Gate 8: Truncated baseband_ledger.csv row drift + re-signed bundle_manifest & SHA256SUMS.txt
        t9 = td_p / "neg_csv_drift"
        shutil.copytree(trend_bdir, t9)
        csv_lines = (t9 / "baseband_ledger.csv").read_text(encoding="utf-8").splitlines()
        (t9 / "baseband_ledger.csv").write_bytes(("\n".join(csv_lines[:-1]) + "\n").encode("utf-8"))
        _resign_bundle_dir_for_test(t9)
        _record_guard("tamper_csv_row_drift_resigned", verify_baseband_bundle(t9, require_pass=True), "csv_trend_row_count_drift")

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    overall_pass = failed == 0 and len(failures) == 0
    summary = {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "mode": "offline-bundle-fixture",
        "status": "PASS" if overall_pass else "FAIL",
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "wave_name": wave_name or "v58-wave16-bundle-ci",
        "artifact_count": sum(s["artifact_count"] for s in scenarios.values()),
        "checks_passed": passed,
        "checks_failed": failed,
        "scenarios": scenarios,
        "negative_guards": negative_guards,
        "checks": checks,
        "errors": failures,
        "failures": failures,
        "warnings": [],
    }
    write_optional_reports(summary, html_path, md_path, bundle_dir, wave_name, csv_path)
    if as_json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(
            f"BASEBAND_BUNDLE_CI_{summary['status']} checks={passed}/{len(checks)} "
            f"scenarios={len(scenarios)} neg_guards={sum(1 for v in negative_guards.values() if v == 'CAUGHT')}/{len(negative_guards)}"
        )
    return 0 if overall_pass else 2


def run_offline_trend_suite(
    target_names: list[str],
    as_json: bool,
    html_path: Path | None = None,
    md_path: Path | None = None,
    bundle_dir: Path | None = None,
    wave_name: str | None = None,
    csv_path: Path | None = None,
) -> int:
    results: list[dict[str, Any]] = []
    all_ok = True
    for k in target_names:
        fx = TREND_FIXTURES[k]
        res = evaluate_trend(fx["waves"])
        matched = (res["status"] == "PASS") == bool(fx["expect_pass"])
        res["fixture"] = k
        res["expect_pass"] = fx["expect_pass"]
        res["fixture_matched"] = matched
        if not matched:
            all_ok = False
        results.append(res)

    if len(results) == 1:
        primary = dict(results[0])
        primary["mode"] = "offline-trend-fixture"
        write_optional_reports(primary, html_path, md_path, bundle_dir, wave_name, csv_path)
        if as_json:
            print(json.dumps(primary, indent=2, sort_keys=True))
        else:
            print(f"BASEBAND_TREND_FIXTURE_{primary['status']} fixture={target_names[0]} trajectory={primary['trajectory']}")
        return 0 if primary["fixture_matched"] else 2

    pos_waves = results[0].get("waves", []) if results else []
    summary = {
        "schema": TREND_SCHEMA,
        "mode": "offline-trend-fixture",
        "status": "PASS" if all_ok else "FAIL",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "trajectory": results[0].get("trajectory", "STABLE") if results else "STABLE",
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "wave_count": len(pos_waves),
        "waves": pos_waves,
        "total": len(results),
        "matched": sum(1 for r in results if r["fixture_matched"]),
        "results": results,
        "errors": [] if all_ok else ["trend_fixture_mismatch"],
        "warnings": [],
    }
    write_optional_reports(summary, html_path, md_path, bundle_dir, wave_name, csv_path)
    if as_json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"BASEBAND_TREND_FIXTURES_{summary['status']} ({summary['matched']}/{summary['total']})")
    return 0 if all_ok else 2


def run_offline_fixtures(
    name: str,
    as_json: bool,
    html_path: Path | None = None,
    md_path: Path | None = None,
    bundle_dir: Path | None = None,
    wave_name: str | None = None,
    csv_path: Path | None = None,
) -> int:
    if name == "bundle-all":
        return run_offline_bundle_suite(as_json, html_path, md_path, bundle_dir, wave_name, csv_path)
    if name == "trend-all":
        return run_offline_trend_suite(list(TREND_FIXTURES.keys()), as_json, html_path, md_path, bundle_dir, wave_name, csv_path)
    if name in TREND_FIXTURES:
        return run_offline_trend_suite([name], as_json, html_path, md_path, bundle_dir, wave_name, csv_path)
    if name == "e2e-all":
        return run_offline_e2e_suite(list(E2E_FIXTURES.keys()), as_json, html_path, md_path, bundle_dir, wave_name, csv_path)
    if name in E2E_FIXTURES:
        return run_offline_e2e_suite([name], as_json, html_path, md_path, bundle_dir, wave_name, csv_path)

    single_targets: list[str] = []
    series_targets: list[str] = []
    serial_targets: list[str] = []
    diff_targets: list[str] = []
    if name == "all":
        single_targets = list(OFFLINE_FIXTURES.keys())
        series_targets = list(SERIES_FIXTURES.keys())
        serial_targets = list(SERIAL_FIXTURES.keys())
        diff_targets = list(DIFF_FIXTURES.keys())
    elif name == "single-all":
        single_targets = list(OFFLINE_FIXTURES.keys())
    elif name == "series-all":
        series_targets = list(SERIES_FIXTURES.keys())
    elif name == "serial-all":
        serial_targets = list(SERIAL_FIXTURES.keys())
    elif name == "diff-all":
        diff_targets = list(DIFF_FIXTURES.keys())
    elif name in OFFLINE_FIXTURES:
        single_targets = [name]
    elif name in SERIES_FIXTURES:
        series_targets = [name]
    elif name in SERIAL_FIXTURES:
        serial_targets = [name]
    elif name in DIFF_FIXTURES:
        diff_targets = [name]
    else:
        raise ValueError(f"unknown_offline_fixture({name})")

    results: list[dict[str, Any]] = []
    all_ok = True
    for k in single_targets:
        fx = OFFLINE_FIXTURES[k]
        res = evaluate_snapshot(fx.get("qmi"), fx.get("ipa"), fx.get("bb"), expect_profile=fx["profile"])
        matched = (res["status"] == "PASS") == bool(fx["expect_pass"])
        res["fixture"] = k
        res["expect_pass"] = fx["expect_pass"]
        res["fixture_matched"] = matched
        if not matched:
            all_ok = False
        results.append(res)

    for k in series_targets:
        fx = SERIES_FIXTURES[k]
        res = evaluate_series(
            fx["samples"],
            expect_profile=fx["profile"],
            interval_ms=int(fx.get("interval_ms", 500)),
        )
        matched = (res["status"] == "PASS") == bool(fx["expect_pass"])
        res["fixture"] = k
        res["expect_pass"] = fx["expect_pass"]
        res["fixture_matched"] = matched
        if not matched:
            all_ok = False
        results.append(res)

    for k in serial_targets:
        fx = SERIAL_FIXTURES[k]
        res = evaluate_serial_log(fx["log"], expect_profile=fx["profile"])
        matched = (res["status"] == "PASS") == bool(fx["expect_pass"])
        res["fixture"] = k
        res["expect_pass"] = fx["expect_pass"]
        res["fixture_matched"] = matched
        if not matched:
            all_ok = False
        results.append(res)

    for k in diff_targets:
        fx = DIFF_FIXTURES[k]
        res = compare_verdicts(fx["base"], fx["cand"])
        matched = (res["status"] == "PASS") == bool(fx["expect_pass"])
        res["fixture"] = k
        res["expect_pass"] = fx["expect_pass"]
        res["fixture_matched"] = matched
        if not matched:
            all_ok = False
        results.append(res)

    if name == "series-all" or (len(series_targets) > 0 and not single_targets and not serial_targets and not diff_targets):
        out_schema = SERIES_SCHEMA
        out_mode = "offline-series-fixture"
    elif name == "serial-all" or (len(serial_targets) > 0 and not single_targets and not series_targets and not diff_targets):
        out_schema = SERIAL_SCHEMA
        out_mode = "offline-serial-fixture"
    elif name == "diff-all" or (len(diff_targets) > 0 and not single_targets and not series_targets and not serial_targets):
        out_schema = DIFF_SCHEMA
        out_mode = "offline-diff-fixture"
    else:
        out_schema = VERIFY_SCHEMA
        out_mode = "offline-fixture"

    summary = {
        "schema": out_schema,
        "mode": out_mode,
        "status": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "total": len(results),
        "single_total": len(single_targets),
        "series_total": len(series_targets),
        "serial_total": len(serial_targets),
        "diff_total": len(diff_targets),
        "matched": sum(1 for r in results if r["fixture_matched"]),
        "results": results,
    }
    write_optional_reports(summary, html_path, md_path, bundle_dir, wave_name, csv_path)
    if as_json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        for r in results:
            tag = "PASS" if r["fixture_matched"] else "FAIL"
            print(
                f"  [{tag}] fixture={r['fixture']:28s} verdict={r['status']:4s} "
                f"expect={'PASS' if r['expect_pass'] else 'FAIL':4s} errs={len(r['errors'])}"
            )
        print(f"BASEBAND_LIVE_VERIFY_FIXTURES_{summary['status']} ({summary['matched']}/{summary['total']})")
    return 0 if all_ok else 2


def resolve_hot_py(hot_py: str) -> str:
    """Resolve real scripts/host/hot.py (with repo-relative fallback) without mutating anything."""
    cand = Path(hot_py)
    if cand.is_file():
        return str(cand)
    repo_root = Path(__file__).resolve().parents[2]
    for alt in (
        repo_root / "scripts" / "host" / "hot.py",
        Path("scripts/host/hot.py"),
        repo_root / "tools" / "hot.py",
        Path("tools/hot.py"),
    ):
        if alt.is_file():
            return str(alt)
    return hot_py


def decode_hot_sysctl_output(key: str, raw_stdout: bytes) -> tuple[int, str, bool]:
    """Decode real hot.py `sysctl <key>` raw stdout bytes (handles status=0:, NUL, ANSI & 4B/8B LE binary ints).

    Returns (status_code, decoded_value, needs_shell_fallback).
    """
    data = raw_stdout
    if data.endswith(b"\r\n"):
        data = data[:-2]
    elif data.endswith(b"\n"):
        data = data[:-1]

    st = 0
    payload = data
    m = re.match(rb"^status=(-?\d+):\s*(.*)$", data, flags=re.DOTALL)
    if m:
        st = int(m.group(1))
        payload = m.group(2)
    if st != 0:
        msg = sanitize_serial_text(payload.decode("utf-8", errors="replace")).strip()
        return st, msg, True

    if key in INT_SYSCTL_KEYS:
        if len(payload) == 4 and (b"\x00" in payload or any(b < 0x20 for b in payload)):
            val = struct.unpack("<i", payload)[0]
            return 0, str(val), False
        if len(payload) == 8 and (b"\x00" in payload or any(b < 0x20 for b in payload)):
            val = struct.unpack("<q", payload)[0]
            return 0, str(val), False
        if b"\xef\xbf\xbd" in payload:
            # hot.py decoded raw byte >=0x80 via UTF-8 errors='replace'; defer to shell sysctl for exact ASCII
            return 0, "", True
        cleaned = sanitize_serial_text(payload.decode("utf-8", errors="replace")).strip()
        if cleaned.startswith(f"{key}:"):
            cleaned = cleaned.split(":", 1)[1].strip()
        if re.fullmatch(r"-?\d+", cleaned):
            return 0, cleaned, False
        return 0, cleaned, True

    cleaned = sanitize_serial_text(payload.decode("utf-8", errors="replace")).strip()
    if cleaned.startswith(f"{key}:"):
        cleaned = cleaned.split(":", 1)[1].strip()
    if not cleaned:
        return 0, "", True
    return 0, cleaned, False


def strip_hot_run_footer(raw_stdout: bytes) -> str:
    """Decode hot.py `run` stdout bytes, stripping ANSI/NUL and trailing `[exit=N]` footer."""
    txt = sanitize_serial_text(raw_stdout.decode("utf-8", errors="replace"))
    lines = [ln for ln in txt.splitlines() if not re.fullmatch(r"\[exit=-?\d+\]", ln.strip())]
    return "\n".join(lines) + ("\n" if lines else "")


def _default_com7_runner(
    port: str,
    hot_py: str,
    cmd_str: str,
    timeout_s: int = 30,
) -> tuple[int, str, str]:
    """3-tier strictly read-only real hot.py transport:
      Tier 1: native `hot.py --port PORT sysctl <key>` (raw bytes, zero shell/PATH dependency)
      Tier 2: `hot.py --port PORT run /var/jb/usr/bin/sh -c "export PATH=...; sysctl <allowlisted keys>"`
      Tier 3: `hot.py --port PORT run /usr/sbin/sysctl <allowlisted keys>`
    """
    assert_valid_com7_port(port)
    assert_readonly_command(cmd_str)
    keys = shlex.split(cmd_str)[1:]
    hot_path = resolve_hot_py(hot_py)
    if not Path(hot_path).is_file():
        return 127, "", f"hot_py_not_found({hot_path})"

    collected: dict[str, str] = {}
    fallback_keys: list[str] = []
    last_rc = 0
    err_parts: list[str] = []
    transport_fatal_re = re.compile(
        r"(?:No Dual-CDC hotd|could not open port|Access is denied|PermissionError|FileNotFoundError|Timed out waiting for HOTR)",
        re.IGNORECASE,
    )

    # Tier 1: Direct OP_SYSCTL (1 allowlisted key per call, NEVER pass a value argument!)
    for key in keys:
        if key not in ALLOWED_SYSCTL_KEYS or "=" in key:
            raise ValueError(f"readonly_guard_rejected: unsafe_sysctl_key({key!r})")
        try:
            proc = subprocess.run(
                [sys.executable, hot_path, "--port", port, "sysctl", key],
                capture_output=True,
                timeout=timeout_s,
            )
        except subprocess.TimeoutExpired:
            return 124, "", f"com7_hot_sysctl_timeout(key={key},timeout={timeout_s}s)"
        if proc.returncode != 0:
            last_rc = proc.returncode
            err_txt = sanitize_serial_text(proc.stderr.decode("utf-8", errors="replace")).strip()
            out_txt = sanitize_serial_text(proc.stdout.decode("utf-8", errors="replace")).strip()
            combined_err = err_txt or out_txt
            if combined_err:
                err_parts.append(f"{key}:{combined_err[:120]}")
            if transport_fatal_re.search(combined_err):
                return last_rc, "", "; ".join(err_parts)
            fallback_keys.append(key)
            continue
        st, val, needs_fb = decode_hot_sysctl_output(key, proc.stdout)
        if st == 0 and not needs_fb and val:
            collected[key] = val
        else:
            if st != 0 and val:
                err_parts.append(f"{key}:st={st}:{val[:80]}")
            fallback_keys.append(key)

    # Tier 2 / Tier 3 read-only fallback for any keys unavailable or lossy via OP_SYSCTL
    if fallback_keys:
        for fk in fallback_keys:
            if fk not in ALLOWED_SYSCTL_KEYS or "=" in fk:
                raise ValueError(f"readonly_guard_rejected: unsafe_fallback_key({fk!r})")
        shell_cmd = READONLY_PATH_EXPORT + "sysctl " + " ".join(fallback_keys)
        try:
            p2 = subprocess.run(
                [sys.executable, hot_path, "--port", port, "run", "/var/jb/usr/bin/sh", "-c", shell_cmd],
                capture_output=True,
                timeout=timeout_s,
            )
        except subprocess.TimeoutExpired:
            return 124, "", f"com7_hot_run_timeout(tier=2,timeout={timeout_s}s)"
        out2 = strip_hot_run_footer(p2.stdout)
        err2 = sanitize_serial_text(p2.stderr.decode("utf-8", errors="replace")).strip()
        if p2.returncode != 0 and ("posix_spawn" in out2 or "posix_spawn" in err2):
            try:
                p3 = subprocess.run(
                    [sys.executable, hot_path, "--port", port, "run", "/usr/sbin/sysctl", *fallback_keys],
                    capture_output=True,
                    timeout=timeout_s,
                )
            except subprocess.TimeoutExpired:
                return 124, "", f"com7_hot_run_timeout(tier=3,timeout={timeout_s}s)"
            out2 = strip_hot_run_footer(p3.stdout)
            err2 = sanitize_serial_text(p3.stderr.decode("utf-8", errors="replace")).strip()
            if p3.returncode != 0 and err2:
                err_parts.append(f"tier3:{err2[:120]}")
                last_rc = p3.returncode
        elif p2.returncode != 0 and err2:
            err_parts.append(f"tier2:{err2[:120]}")
            last_rc = p2.returncode

        for ln in out2.splitlines():
            s = ln.strip()
            if not s or ":" not in s:
                continue
            k, v = s.split(":", 1)
            k = k.strip()
            v = v.strip()
            if k in ALLOWED_SYSCTL_KEYS and v and k not in collected:
                collected[k] = v

    ordered_lines = [f"{k}: {collected[k]}" for k in keys if k in collected]
    has_core = ("hw.nx789j_ipa_stats" in collected) or ("hw.nx789j_bb_qmi_stats" in collected)
    if has_core:
        return 0, "\n".join(ordered_lines) + "\n", ""
    return (last_rc if last_rc != 0 else 1), "\n".join(ordered_lines), "; ".join(err_parts)


def is_transient_com7_error(rc: int, stderr: str) -> bool:
    """Return True only for transient COM7 serial-busy/timeout errors eligible for bounded retry."""
    if rc == 124:
        return True
    if rc == 127:
        return False
    return bool(TRANSIENT_COM7_ERROR_RE.search(stderr or ""))


def _validate_com7_retries(retries: int) -> int:
    if retries < 0 or retries > MAX_COM7_RETRIES:
        raise ValueError(f"com7_retries_out_of_range(0..{MAX_COM7_RETRIES}, got={retries})")
    return retries


def _run_with_transient_retries(
    fn: Callable[[str, str, str], tuple[int, str, str]],
    port: str,
    hot_py: str,
    cmd_str: str,
    retries: int,
    sleeper: Callable[[float], None],
) -> tuple[int, str, str, int]:
    max_r = _validate_com7_retries(retries)
    attempts = 0
    rc, stdout, stderr = 1, "", ""
    for attempt in range(1, max_r + 2):
        attempts = attempt
        rc, stdout, stderr = fn(port, hot_py, cmd_str)
        if rc == 0:
            break
        if attempt <= max_r and is_transient_com7_error(rc, stderr):
            sleeper(min(1.0, 0.2 * attempt))
            continue
        break
    return rc, stdout, stderr, attempts


def run_com7_readonly(
    port: str,
    hot_py: str,
    profile: str,
    as_json: bool,
    html_path: Path | None = None,
    md_path: Path | None = None,
    runner: Callable[[str, str, str], tuple[int, str, str]] | None = None,
    timeout_s: int = 30,
    ipa_only: bool = False,
    retries: int = 0,
    sleeper: Callable[[float], None] = time.sleep,
    bundle_dir: Path | None = None,
    wave_name: str | None = None,
    csv_path: Path | None = None,
) -> int:
    assert_valid_com7_port(port)
    assert_readonly_command(READONLY_SYSCTL_CMD)
    max_r = _validate_com7_retries(retries)
    fn = runner if runner is not None else (lambda p, h, c: _default_com7_runner(p, h, c, timeout_s=timeout_s))
    rc, stdout, stderr, attempts = _run_with_transient_retries(
        fn, port, hot_py, READONLY_SYSCTL_CMD, max_r, sleeper
    )
    if rc != 0:
        err_snip = sanitize_serial_text(stderr).strip()[:400]
        pii_errs = check_zero_pii(err_snip)
        err_obj = {
            "schema": VERIFY_SCHEMA,
            "mode": "com7-readonly",
            "status": "FAIL",
            "diagnostic_tier": "COM7_TRANSPORT_ERROR",
            "remediation_hint": "Verify USB-C hotd COM7 link is free and retry with --com7-retries 2",
            "readonly": True,
            "lun5_touched": False,
            "zero_pii_ok": len(pii_errs) == 0,
            "com7_attempts": attempts,
            "com7_retried": attempts > 1,
            "errors": [f"com7_readonly_cmd_failed(rc={rc})"] + pii_errs,
            "warnings": [],
            "stderr": "<REDACTED_PII>" if pii_errs else err_snip,
        }
        write_optional_reports(err_obj, html_path, md_path, bundle_dir, wave_name, csv_path)
        print(json.dumps(err_obj, indent=2) if as_json else f"FAIL: {err_obj['errors'][0]}")
        return 2
    bb, qmi, ipa = split_combined_sysctl_text(stdout)
    pol = parse_policy_sysctls(stdout)
    res = evaluate_snapshot(qmi, ipa, bb, expect_profile=profile, ipa_only=ipa_only, policy_sysctls=pol)
    res["mode"] = "com7-readonly"
    res["com7_attempts"] = attempts
    res["com7_retried"] = attempts > 1
    write_optional_reports(res, html_path, md_path, bundle_dir, wave_name, csv_path)
    print(json.dumps(res, indent=2, sort_keys=True) if as_json else f"VERDICT={res['status']} tier={res['diagnostic_tier']} errors={res['errors']}")
    return 0 if res["status"] == "PASS" else 2


def collect_com7_series(
    port: str,
    hot_py: str,
    count: int,
    interval_ms: int,
    profile: str,
    ipa_only: bool,
    as_json: bool,
    html_path: Path | None = None,
    md_path: Path | None = None,
    runner: Callable[[str, str, str], tuple[int, str, str]] | None = None,
    sleeper: Callable[[float], None] = time.sleep,
    timeout_s: int = 30,
    retries: int = 0,
    bundle_dir: Path | None = None,
    wave_name: str | None = None,
    csv_path: Path | None = None,
) -> int:
    assert_valid_com7_port(port)
    max_r = _validate_com7_retries(retries)
    if count < 2 or count > 60:
        raise ValueError(f"com7_series_count_out_of_range(2..60, got={count})")
    if interval_ms < 100 or interval_ms > 60000:
        raise ValueError(f"com7_series_interval_out_of_range(100..60000ms, got={interval_ms})")

    fn = runner if runner is not None else (lambda p, h, c: _default_com7_runner(p, h, c, timeout_s=timeout_s))
    samples: list[dict[str, Any]] = []
    total_attempts = 0
    for idx in range(count):
        assert_readonly_command(READONLY_SYSCTL_CMD)
        rc, stdout, stderr, attempts = _run_with_transient_retries(
            fn, port, hot_py, READONLY_SYSCTL_CMD, max_r, sleeper
        )
        total_attempts += attempts
        if rc != 0:
            err_snip = sanitize_serial_text(stderr).strip()[:400]
            pii_errs = check_zero_pii(err_snip)
            err_obj = {
                "schema": SERIES_SCHEMA,
                "mode": "com7-series-readonly",
                "status": "FAIL",
                "diagnostic_tier": "COM7_TRANSPORT_ERROR",
                "readonly": True,
                "lun5_touched": False,
                "zero_pii_ok": len(pii_errs) == 0,
                "sample_count": len(samples),
                "com7_attempts": total_attempts,
                "com7_retried": total_attempts > (idx + 1),
                "errors": [f"com7_series_capture_failed(sample={idx},rc={rc})"] + pii_errs,
                "warnings": [],
                "stderr": "<REDACTED_PII>" if pii_errs else err_snip,
            }
            write_optional_reports(err_obj, html_path, md_path, bundle_dir, wave_name, csv_path)
            print(json.dumps(err_obj, indent=2) if as_json else f"FAIL: {err_obj['errors'][0]}")
            return 2
        bb, qmi, ipa = split_combined_sysctl_text(stdout)
        samples.append({"label": f"S{idx}", "ts_ms": idx * interval_ms, "bb": bb, "qmi": qmi, "ipa": ipa})
        if idx + 1 < count:
            sleeper(interval_ms / 1000.0)

    res = evaluate_series(samples, expect_profile=profile, ipa_only=ipa_only, interval_ms=interval_ms)
    res["mode"] = "com7-series-readonly"
    res["com7_attempts"] = total_attempts
    res["com7_retried"] = total_attempts > count
    write_optional_reports(res, html_path, md_path, bundle_dir, wave_name, csv_path)
    if as_json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(
            f"BASEBAND_SERIES_VERIFY_{res['status']} samples={res['sample_count']} "
            f"profile={res['profile']} errors={res['errors']}"
        )
    return 0 if res["status"] == "PASS" else 2


def main() -> int:
    fixture_choices = [
        "all",
        "single-all",
        "series-all",
        "serial-all",
        "diff-all",
        "bundle-all",
        "trend-all",
        "e2e-all",
        *OFFLINE_FIXTURES.keys(),
        *SERIES_FIXTURES.keys(),
        *SERIAL_FIXTURES.keys(),
        *DIFF_FIXTURES.keys(),
        *TREND_FIXTURES.keys(),
        *E2E_FIXTURES.keys(),
    ]
    ap = argparse.ArgumentParser(description="Zero-write readonly NX789J baseband telemetry, cellular E2E, time-series, COM6 serial, diff, signed bundle & trend verifier")
    ap.add_argument("--offline-fixture", choices=fixture_choices)
    ap.add_argument("--live-cellular-e2e", type=str, metavar="COM7", help="Automated readonly COM7 4G/5G + VoLTE/IMS E2E verifier (zero Wi-Fi disruption, zero LUN 5 writes)")
    ap.add_argument("--e2e-target", type=str, default=None, help="Optional IPv4/IPv6 literal probe target for --live-cellular-e2e (default 223.5.5.5)")
    ap.add_argument("--e2e-ping-count", type=int, default=3, help="Probe count (1..10) for --live-cellular-e2e pdp_ip0 connectivity & RTT (default 3)")
    ap.add_argument("--e2e-probe-method", choices=VALID_E2E_PROBE_METHODS, default="auto", help="pdp_ip0 probe backend (default auto: ping -> python3 IP_BOUND_IF -> curl -> ssh -b/-B)")
    ap.add_argument("--e2e-tcp-port", type=int, default=None, help="Optional TCP port (1..65535) for python3/curl/ssh pdp_ip0 probes (default 443/53 auto)")
    ap.add_argument("--e2e-max-rtt-ms", type=float, default=250.0, help="Max allowed avg RTT in ms for --live-cellular-e2e (default 250.0)")
    ap.add_argument("--e2e-max-loss-pct", type=float, default=34.0, help="Max allowed packet loss pct for --live-cellular-e2e (default 34.0)")
    ap.add_argument("--compare", nargs=2, type=Path, metavar=("BASE_JSON", "CUR_JSON"), help="Read-only cross-wave regression comparison")
    ap.add_argument("--trend", nargs="+", type=Path, metavar="WAVE_PATH", help="Read-only multi-wave evolution trend across 2+ JSON files or bundle dirs")
    ap.add_argument("--trend-dir", type=Path, help="Auto-discover baseband wave snapshots in natural wave order for --trend evaluation")
    ap.add_argument("--verify-signed-inputs", action="store_true", help="With --trend/--trend-dir, enforce 7-gate cryptographic verification on all signed bundle inputs")
    ap.add_argument("--max-ul-sav-drop-pct", type=float, default=15.0, help="Max allowed UL doorbell savings drop percentage in --trend (default 15.0)")
    ap.add_argument("--verify-bundle", type=Path, help="Read-only 7-gate SHA256/LF/zero-CDN/zero-PII audit of an exported bundle dir")
    ap.add_argument("--require-pass", action="store_true", help="With --verify-bundle, require bundle_manifest.overall_pass == true")
    ap.add_argument("--export-bundle", type=Path, help="Export self-contained tamper-evident bundle (JSON/HTML/MD + CSV + manifest + SHA256SUMS.txt)")
    ap.add_argument("--wave-name", type=str, default=None, help="Optional wave label embedded in exported bundle_manifest.json")
    ap.add_argument("--stdin", action="store_true", help="Read combined single-snapshot sysctl lines from stdin")
    ap.add_argument("--series", type=Path, help="Read multi-sample time-series file (JSON array, NDJSON, or text)")
    ap.add_argument("--series-stdin", action="store_true", help="Read multi-sample time-series from stdin")
    ap.add_argument("--serial-log", type=Path, help="Read-only COM6 boot/dataplane serial log replay file")
    ap.add_argument("--serial-log-stdin", action="store_true", help="Read COM6 serial log replay from stdin")
    ap.add_argument("--serial-profile", choices=VALID_SERIAL_PROFILES, default="any")
    ap.add_argument("--qmi-stats-file", type=Path)
    ap.add_argument("--ipa-stats-file", type=Path)
    ap.add_argument("--bb-stats-file", type=Path)
    ap.add_argument("--com7", type=str, help="Read-only COM7 port (e.g. COM7)")
    ap.add_argument("--com7-series", type=int, help="Capture N readonly time-series samples over --com7 (2..60)")
    ap.add_argument("--com7-retries", type=int, default=0, help="Bounded retries (0..3) on transient COM7 busy/timeout errors")
    ap.add_argument("--interval-ms", type=int, default=500, help="Interval between time-series samples in ms (default 500)")
    ap.add_argument("--hot-py", type=str, default=DEFAULT_HOT_PY, help="Path to scripts/host/hot.py")
    ap.add_argument("--timeout", type=int, default=30, help="Per-query COM7 timeout in seconds (default 30)")
    ap.add_argument("--expect-profile", choices=VALID_PROFILES, default="any")
    ap.add_argument("--ipa-only", action="store_true", help="Validate hw.nx789j_ipa_stats only")
    ap.add_argument("--report-html", type=Path, help="Write zero-dependency offline HTML5 diagnostic dashboard")
    ap.add_argument("--report-md", type=Path, help="Write concise pure-LF Markdown summary report")
    ap.add_argument("--report-csv", type=Path, help="Write pure-LF RFC-4180 CSV telemetry/evolution ledger")
    ap.add_argument("--json", action="store_true", help="Emit machine-parseable JSON verdict")
    args = ap.parse_args()

    if args.com7_retries < 0 or args.com7_retries > MAX_COM7_RETRIES:
        ap.error(f"--com7-retries must be within 0..{MAX_COM7_RETRIES}")

    if args.verify_bundle is not None:
        res = verify_baseband_bundle(args.verify_bundle, require_pass=args.require_pass)
        write_optional_reports(res, args.report_html, args.report_md, csv_path=args.report_csv)
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            print(
                f"BASEBAND_BUNDLE_VERIFY_{res['status']} checks={res['checks_passed']}/8 "
                f"artifacts={res['artifact_count']} errors={res['errors']}"
            )
        return 0 if res["overall_pass"] else 2

    if args.live_cellular_e2e:
        return run_live_cellular_e2e(
            args.live_cellular_e2e,
            args.hot_py,
            args.json,
            target=args.e2e_target,
            ping_count=args.e2e_ping_count,
            probe_method=args.e2e_probe_method,
            tcp_port=args.e2e_tcp_port,
            max_rtt_ms=args.e2e_max_rtt_ms,
            max_loss_pct=args.e2e_max_loss_pct,
            timeout_s=args.timeout,
            retries=args.com7_retries,
            html_path=args.report_html,
            md_path=args.report_md,
            bundle_dir=args.export_bundle,
            wave_name=args.wave_name,
            csv_path=args.report_csv,
        )

    if args.offline_fixture:
        return run_offline_fixtures(
            args.offline_fixture,
            args.json,
            args.report_html,
            args.report_md,
            args.export_bundle,
            args.wave_name,
            args.report_csv,
        )

    if args.compare is not None:
        base_obj = json.loads(args.compare[0].read_text(encoding="utf-8"))
        cand_obj = json.loads(args.compare[1].read_text(encoding="utf-8"))
        res = compare_verdicts(base_obj, cand_obj)
        res["mode"] = "compare"
        write_optional_reports(res, args.report_html, args.report_md, args.export_bundle, args.wave_name, args.report_csv)
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            print(
                f"BASEBAND_DIFF_VERIFY_{res['verdict']} base={res['base_status']} cand={res['cand_status']} "
                f"improvements={len(res['improvements'])} regressions={len(res['regressions'])}"
            )
        return 0 if res["overall_pass"] else 2

    if args.trend is not None or args.trend_dir is not None:
        sig_errs: list[str] = []
        wave_entries = (
            discover_trend_dir(args.trend_dir, verify_signed_inputs=args.verify_signed_inputs, input_errors=sig_errs)
            if args.trend_dir is not None
            else load_trend_inputs(args.trend, verify_signed_inputs=args.verify_signed_inputs, input_errors=sig_errs)
        )
        res = evaluate_trend(wave_entries, max_ul_sav_drop_pct=args.max_ul_sav_drop_pct)
        if sig_errs:
            res["errors"] = list(sig_errs) + list(res.get("errors", []))
            res["overall_pass"] = False
            res["status"] = "FAIL"
            res["verdict"] = "FAIL"
        if args.trend_dir is not None:
            res["mode"] = "trend-dir"
        res["verify_signed_inputs"] = bool(args.verify_signed_inputs)
        # Atomic fail-closed pre-check: never write an exported bundle when signed input verification caught tampering
        export_target = None if sig_errs else args.export_bundle
        write_optional_reports(res, args.report_html, args.report_md, export_target, args.wave_name, args.report_csv)
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            print(
                f"BASEBAND_TREND_VERIFY_{res['status']} waves={res['wave_count']} "
                f"trajectory={res['trajectory']} recovered={res['recovered_steps']} "
                f"improved={res['improved_steps']} regressed={res['regressed_steps']}"
            )
        return 0 if res["overall_pass"] else 2

    if args.serial_log is not None or args.serial_log_stdin:
        raw_log = sys.stdin.read() if args.serial_log_stdin else args.serial_log.read_text(encoding="utf-8", errors="replace")
        res = evaluate_serial_log(raw_log, expect_profile=args.serial_profile)
        res["mode"] = "serial-log-stdin" if args.serial_log_stdin else "serial-log-file"
        write_optional_reports(res, args.report_html, args.report_md, args.export_bundle, args.wave_name, args.report_csv)
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            print(
                f"BASEBAND_SERIAL_VERIFY_{res['status']} phases={len(res['phases_seen'])}/7 "
                f"ready={res['data_ready_count']} ssr={res['ssr_count']} errors={res['errors']}"
            )
        return 0 if res["status"] == "PASS" else 2

    if args.com7_series is not None:
        port = args.com7 or "COM7"
        return collect_com7_series(
            port,
            args.hot_py,
            args.com7_series,
            args.interval_ms,
            args.expect_profile,
            args.ipa_only,
            args.json,
            args.report_html,
            args.report_md,
            timeout_s=args.timeout,
            retries=args.com7_retries,
            bundle_dir=args.export_bundle,
            wave_name=args.wave_name,
            csv_path=args.report_csv,
        )

    if args.com7:
        return run_com7_readonly(
            args.com7,
            args.hot_py,
            args.expect_profile,
            args.json,
            args.report_html,
            args.report_md,
            timeout_s=args.timeout,
            ipa_only=args.ipa_only,
            retries=args.com7_retries,
            bundle_dir=args.export_bundle,
            wave_name=args.wave_name,
            csv_path=args.report_csv,
        )

    if args.series is not None or args.series_stdin:
        raw_series = sys.stdin.read() if args.series_stdin else args.series.read_text(encoding="utf-8")
        samples = parse_series_text(raw_series)
        res = evaluate_series(
            samples,
            expect_profile=args.expect_profile,
            ipa_only=args.ipa_only,
            interval_ms=args.interval_ms,
        )
        res["mode"] = "series-stdin" if args.series_stdin else "series-file"
        write_optional_reports(res, args.report_html, args.report_md, args.export_bundle, args.wave_name, args.report_csv)
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            print(
                f"BASEBAND_SERIES_VERIFY_{res['status']} samples={res['sample_count']} "
                f"profile={res['profile']} errors={res['errors']}"
            )
        return 0 if res["status"] == "PASS" else 2

    bb_t: str | None = None
    qmi_t: str | None = None
    ipa_t: str | None = None
    if args.stdin:
        bb_t, qmi_t, ipa_t = split_combined_sysctl_text(sys.stdin.read())
    if args.bb_stats_file:
        bb_t = args.bb_stats_file.read_text(encoding="utf-8").strip()
    if args.qmi_stats_file:
        qmi_t = args.qmi_stats_file.read_text(encoding="utf-8").strip()
    if args.ipa_stats_file:
        ipa_t = args.ipa_stats_file.read_text(encoding="utf-8").strip()

    if bb_t is None and qmi_t is None and ipa_t is None:
        ap.error("Specify one of --offline-fixture, --compare, --trend, --trend-dir, --verify-bundle, --stdin, --series, --series-stdin, --com7, --com7-series, or stats files")

    res = evaluate_snapshot(qmi_t, ipa_t, bb_t, expect_profile=args.expect_profile, ipa_only=args.ipa_only)
    write_optional_reports(res, args.report_html, args.report_md, args.export_bundle, args.wave_name, args.report_csv)
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(
            f"BASEBAND_LIVE_VERIFY_{res['status']} profile={res['profile']} "
            f"errors={res['errors']} warnings={res['warnings']}"
        )
    return 0 if res["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
