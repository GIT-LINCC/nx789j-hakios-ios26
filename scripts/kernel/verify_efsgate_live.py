#!/usr/bin/env python3
"""Zero-write automated live acceptance verifier for NX789J Baseband EFS Gate & UFS RO Telemetry.

Strictly READ-ONLY: NEVER writes any sysctl, NEVER writes LUN 5 (sdf) or Slot B,
and NEVER invokes mutable sysctls (kern.redwood.var_save/var_busy/ufs_native,
hw.nx789j_mpss_stop, hw.nx789j_ipa_smoke, etc.).

Contracts (auto-discovered by `scripts/cam_eval/fleet_dashboard.py`):
  - Single-shot:  `schema="nx789j.efsgate.verify.v1"` (`--offline-fixture all`, `--stdin`, `--status-file`, `--com7`)
  - Time-series:  `schema="nx789j.efsgate.series.v1"` (`--offline-fixture series-all`, `--series-file`, `--series-stdin`, `--com7 PORT --com7-series N`)
  - COM6 Serial:  `schema="nx789j.efsgate.serial.v1"` (`--offline-fixture serial-all`, `--serial-log`, `--serial-log-stdin`)
  - Cross-wave:   `schema="nx789j.efsgate.diff.v1"`   (`--compare BASE_JSON CAND_JSON`, `--offline-fixture diff-all`, regression exit rc=2)
  - Wave Trend:   `schema="nx789j.efsgate.trend.v1"`  (`--trend W1.json W2.json ...`, `--offline-fixture trend-all`, regression exit rc=2)
  - Bundle Audit: `schema="nx789j.efsgate.bundle.v1"` / `nx789j.efsgate.bundle_verify.v1` (`--export-bundle DIR`, `--verify-bundle DIR`)
  - Offline UI:   `--report-html PATH` / `--report-md PATH` / `--report-csv PATH` (zero CDN, zero JS, inline SVG, strict XSS-safe, pure LF)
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
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

VERIFY_SCHEMA = "nx789j.efsgate.verify.v1"
SERIES_SCHEMA = "nx789j.efsgate.series.v1"
SERIAL_SCHEMA = "nx789j.efsgate.serial.v1"
DIFF_SCHEMA = "nx789j.efsgate.diff.v1"
TREND_SCHEMA = "nx789j.efsgate.trend.v1"
BUNDLE_SCHEMA = "nx789j.efsgate.bundle.v1"
BUNDLE_VERIFY_SCHEMA = "nx789j.efsgate.bundle_verify.v1"

VALID_PROFILES = (
    "any",
    "boot-clean",
    "bb-efs-disabled",
    "active-shadow",
    "ssr-recovered",
    "fsg-ro-guarded",
    "gate-refusal-audited",
)

VALID_SERIES_PROFILES = (
    "any",
    "clean-soak",
    "ssr-recovery-soak",
    "fsg-ro-soak",
)

VALID_SERIAL_PROFILES = (
    "any",
    "clean-boot",
    "boot-and-shutdown",
    "ssr-recovered",
)

# Strictly whitelisted CTLFLAG_RD sysctl names for --com7 mode (NEVER pass a value argument!).
READONLY_ALLOWED_SYSCTLS = frozenset({
    "kern.hakios_bb_efs.status",
    "kern.hakios_bb_efs.enabled",
    "kern.hakios_bb_efs.ready",
    "kern.hakios_bb_efs.denied",
    "kern.hakios_bb_efs.verify_ok",
    "kern.hakios_bb_efs.verify_fail",
    "kern.hakios_bb_efs.tamper_latched",
    "kern.hakios_bb_efs.dirty_mask",
    "kern.hakios_bb_efs.epoch",
    "kern.hakios_bb_efs.rollbacks",
    "kern.hakios_bb_efs.rollback_errs",
    "kern.hakios_bb_efs.iovec_rejected",
    "kern.hakios_bb_efs.fsg_ro_blocked",
    "kern.hakios_bb_efs.shadow_reads",
    "kern.hakios_bb_efs.shadow_writes",
    "kern.redwood.ufs_write_refused",
    "kern.redwood.ufs_write_errors",
    "kern.redwood.ufs_writes",
    "kern.redwood.ufs_var_ready",
    "kern.redwood.ufs_var_errors",
    "kern.redwood.ufs_var_writes",
})

# Default ordered subset queried in --com7 / --com7-series mode.
COM7_QUERY_ORDER = (
    "kern.hakios_bb_efs.status",
    "kern.hakios_bb_efs.denied",
    "kern.hakios_bb_efs.verify_ok",
    "kern.hakios_bb_efs.verify_fail",
    "kern.hakios_bb_efs.tamper_latched",
    "kern.hakios_bb_efs.dirty_mask",
    "kern.hakios_bb_efs.epoch",
    "kern.hakios_bb_efs.rollbacks",
    "kern.hakios_bb_efs.rollback_errs",
    "kern.hakios_bb_efs.iovec_rejected",
    "kern.hakios_bb_efs.fsg_ro_blocked",
    "kern.redwood.ufs_write_refused",
    "kern.redwood.ufs_write_errors",
    "kern.redwood.ufs_var_ready",
    "kern.redwood.ufs_var_errors",
)

# Exact match for hakios_bb_efs_format_status() in patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c
RE_EFS_STATUS = re.compile(
    r"\ben=(?P<en>\d+)\s+rdy=(?P<rdy>\d+)\s+epoch=(?P<epoch>\d+)\s+"
    r"dirty=0x(?P<dirty>[0-9a-fA-F]+)\s+tamper=(?P<tamper>\d+)\s+fsg_ro=(?P<fsg_ro>\d+)\s+"
    r"denied=(?P<denied>\d+)\s+v_ok=(?P<v_ok>\d+)\s+v_fail=(?P<v_fail>\d+)\s+"
    r"rb=(?P<rb_ok>\d+)/(?P<rb_err>\d+)\s+iov_rej=(?P<iov_rej>\d+)\s+"
    r"fsg_blk=(?P<fsg_blk>\d+)\s+rd=(?P<rd>\d+)\s+wr=(?P<wr>\d+)\b"
)

RE_SYSCTL_KV = re.compile(
    r"^\s*(?P<key>(?:kern\.hakios_bb_efs|kern\.redwood)\.[a-z0-9_]+)\s*[:=]\s*(?P<val>.+?)\s*$"
)

RE_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
RE_SAMPLE_DELIM = re.compile(r"^\s*(?:---|===)\s*SAMPLE(?:\s+\d+)?\s*(?:---|===)\s*$", re.IGNORECASE)

# Strict zero-PII patterns (must NEVER appear anywhere in EFS/UFS/COM6 telemetry)
PII_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("imei_label", re.compile(r"\bimei\s*[:=]\s*\d{14,16}\b", re.IGNORECASE)),
    ("imsi_label", re.compile(r"\bimsi\s*[:=]\s*\d{14,16}\b", re.IGNORECASE)),
    ("iccid_label", re.compile(r"\biccid\s*[:=]\s*\d{18,22}\b", re.IGNORECASE)),
    ("msisdn_label", re.compile(r"\bmsisdn\s*[:=]\s*\+?\d{7,16}\b", re.IGNORECASE)),
    ("aid_hex_label", re.compile(r"\baid\s*[:=]\s*[0-9a-fA-F]{8,}\b", re.IGNORECASE)),
    ("imsi_15digit", re.compile(r"\b(?:460|204|310|311|234|262|440|450)\d{12}\b")),
    ("imei_15digit", re.compile(r"\b(?:35|86)\d{13}\b")),
    ("iccid_18_20digit", re.compile(r"\b89\d{16,18}\b")),
    ("usim_aid_hex", re.compile(r"\ba000000087[0-9a-fA-F]{8,}\b", re.IGNORECASE)),
)

# COM6 serial log patterns matching hakios_bb_efs.c, loader/loader.c, and hakios_nx789j_modem.c
RE_SERIAL_SNAPSHOT_READY = re.compile(
    r"bb_efs:\s+LUN5 RO snapshot ready\s*\((?P<parts>\d+)\s+parts,\s*(?P<kib>\d+)\s+KiB RAM shadow,\s*ztecfg untouched,\s*sha256 recorded\)"
)
RE_SERIAL_LOADER_GATE = re.compile(
    r"(?:bb_efs_gate|nx_ufshc_scsi_write_guard|loader:\s*EFS gate|bb_efs:\s*hardware gate active|0x9E\s+SA=0x10)",
    re.IGNORECASE,
)
RE_SERIAL_VERIFY_CLEAN = re.compile(
    r"(?:EFS LUN5 verify(?:\s*\([^)]+\))?:\s*CLEAN|verify_efs\s*[:=]\s*0\b|EFS LUN5 verify\b.*\brc=0\b)"
)
RE_SERIAL_SHUTDOWN_CLEAN = re.compile(r"EFS LUN5 verify\s*\((?:shutdown|exit)\):\s*CLEAN", re.IGNORECASE)
RE_SERIAL_ROLLBACK_OK = re.compile(
    r"bb_efs:\s+shadow rollback\s+(?:mask=0x[0-9a-fA-F]+\s+epoch=\d+|clean|ok|complete|epoch=\d+)",
    re.IGNORECASE,
)
RE_SERIAL_DENIED = re.compile(r"(?:bb_efs|bb_efs_gate|nx_ufshc_scsi_write_guard):\s*DENIED\b")
RE_SERIAL_TAMPER = re.compile(
    r"(?:VERIFY SHA-256 MISMATCH|VERIFY GEOMETRY CHANGED|rollback SHA-256 MISMATCH|"
    r"rollback GEOMETRY MISMATCH|bb_efs:\s*verify FAILED|verify_efs\s*[:=]\s*-1\b|"
    r"EFS LUN5 verify(?:\s*\([^)]+\))?:\s*(?:FAIL|MISMATCH))",
    re.IGNORECASE,
)
RE_SERIAL_ZTECFG_BREACH = re.compile(
    r"(?:FATAL:\s*ztecfg|overlaps ztecfg|ztecfg\s+(?:touched|read|written)\b)",
    re.IGNORECASE,
)
RE_SERIAL_BAD_9E_ALLOW = re.compile(
    r"0x9e.*(?:sa=0x(?!10\b)[0-9a-f]+).*allow",
    re.IGNORECASE,
)
# Cross-layer QRTR/RMTFS lifecycle & regression patterns matching hakios_nx789j_modem.c (#1081 v58-wave6)
RE_SERIAL_RMTFS_OPEN_SHADOW = re.compile(
    r'rmtfs\s+OPEN\s+"(?P<path>[^"]+)"\s*->\s*caller=(?P<caller>\d+)\s*\(EFS-RAM-shadow\b',
    re.IGNORECASE,
)
RE_SERIAL_QRTR_RMTFS_RECLAIM = re.compile(
    r"QRTR\s+DEL_CLIENT\s+(?P<node>\d+):(?P<port>\d+)\s*->\s*reclaimed\s+(?P<count>[1-9]\d*)\s+rmtfs\s+handle",
    re.IGNORECASE,
)
RE_SERIAL_RMTS_IOVEC_FATAL = re.compile(
    r"(?:rmts_(?:read|write)_iovec\s+failed|"
    r"fs_rmts_pm\.c:\d+[^\r\n]*rmts_(?:read|write)_iovec|"
    r"rmtfs\s+ALLOC_BUFF\s+refused\b|"
    r"rmtfs\s+OPEN\s+rejected\s+unknown/blocked\s+path\b)",
    re.IGNORECASE,
)

# Strictly whitelisted readonly shell fallback for >=128 binary sysctl counters corrupted by hot.py UTF-8 replace
READONLY_SHELL_BIN = "/var/jb/usr/bin/sh"
READONLY_SHELL_PATH_EXPORT = (
    "export PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/bin:/usr/sbin:/sbin:/usr/bin:/bin; "
)
VALID_SHELL_FALLBACK_MODES = ("auto", "always", "never")
RE_READONLY_SHELL_SYSCTL_CMD = re.compile(
    r"^" + re.escape(READONLY_SHELL_PATH_EXPORT) + r"sysctl -n (?P<key>(?:kern\.hakios_bb_efs|kern\.redwood)\.[a-z0-9_]+)$"
)
FORBIDDEN_SHELL_TOKENS = (
    "sysctl -w",
    "nvram",
    "reboot",
    "shutdown",
    "halt",
    "rm ",
    "dd ",
    "mv ",
    "cp ",
    "chmod",
    "chown",
    "tee ",
    ">",
    "<",
    "|",
    "&",
    "`",
    "$(",
    "/dev/block",
    "/dev/disk",
    "/dev/rdisk",
    "sdf",
)

EFS_LEAF_TO_STATUS_KEY: dict[str, str] = {
    "enabled": "en",
    "ready": "rdy",
    "epoch": "epoch",
    "dirty_mask": "dirty",
    "tamper_latched": "tamper",
    "denied": "denied",
    "verify_ok": "v_ok",
    "verify_fail": "v_fail",
    "rollbacks": "rb_ok",
    "rollback_errs": "rb_err",
    "iovec_rejected": "iov_rej",
    "fsg_ro_blocked": "fsg_blk",
    "shadow_reads": "rd",
    "shadow_writes": "wr",
}

FORBIDDEN_INJECTION_RE = re.compile(r"[=;|&><`$\\\r\n\t\s]")

MONOTONIC_SERIES_KEYS = ("epoch", "rb_ok", "v_ok", "rd", "wr", "iov_rej", "fsg_blk")


def assert_readonly_sysctl(name: str) -> str:
    """Hard readonly whitelist guard for --com7 / --com7-series sysctl queries."""
    if not isinstance(name, str) or not name:
        raise ValueError("Empty sysctl name rejected by readonly guard")
    if FORBIDDEN_INJECTION_RE.search(name):
        raise ValueError(f"Unsafe characters/write syntax in sysctl name: {name!r}")
    if name not in READONLY_ALLOWED_SYSCTLS:
        raise ValueError(f"Sysctl {name!r} is NOT in READONLY_ALLOWED_SYSCTLS")
    return name


def build_readonly_shell_sysctl_cmd(name: str) -> str:
    """Construct the exact whitelisted read-only `sysctl -n <KEY>` command for shell fallback."""
    safe_key = assert_readonly_sysctl(name)
    return f"{READONLY_SHELL_PATH_EXPORT}sysctl -n {safe_key}"


def assert_readonly_shell_cmd(cmd: str) -> str:
    """Hard readonly guard for `hot.py run /var/jb/usr/bin/sh -c <CMD>` fallback (ZERO writes)."""
    if not isinstance(cmd, str) or not cmd or "\n" in cmd or "\r" in cmd or "\x00" in cmd:
        raise ValueError("Malformed or multiline shell command rejected by readonly guard")
    m = RE_READONLY_SHELL_SYSCTL_CMD.fullmatch(cmd)
    if not m:
        raise ValueError(f"Shell command does not match exact readonly sysctl -n whitelist: {cmd!r}")
    key = assert_readonly_sysctl(m.group("key"))
    # Strip the fixed benign PATH assignment before scanning for forbidden write/shell tokens
    tail = cmd[len(READONLY_SHELL_PATH_EXPORT):].lower()
    if "=" in tail or ";" in tail:
        raise ValueError(f"Write or command chaining syntax rejected in shell command: {cmd!r}")
    for tok in FORBIDDEN_SHELL_TOKENS:
        if tok in tail:
            raise ValueError(f"Forbidden token {tok!r} rejected in readonly shell command: {cmd!r}")
    return f"{READONLY_SHELL_PATH_EXPORT}sysctl -n {key}"


def check_zero_pii(text: str) -> tuple[bool, list[str]]:
    """Return (clean, matched_labels) scanning raw telemetry for accidental subscriber PII."""
    hits: list[str] = []
    for label, pat in PII_FORBIDDEN_PATTERNS:
        if pat.search(text):
            hits.append(label)
    return (len(hits) == 0), sorted(set(hits))


def _parse_int_val(raw: str) -> int | None:
    s = raw.strip()
    if s.startswith("status=0:"):
        s = s.split(":", 1)[1].strip()
    if re.fullmatch(r"0[xX][0-9a-fA-F]+", s):
        return int(s, 16)
    if re.fullmatch(r"-?\d+", s):
        return int(s, 10)
    return None


def parse_efsgate_status_line(line: str) -> dict[str, int] | None:
    """Parse one `hakios_bb_efs_format_status()` summary line into integer fields."""
    m = RE_EFS_STATUS.search(line)
    if not m:
        return None
    return {
        "en": int(m.group("en"), 10),
        "rdy": int(m.group("rdy"), 10),
        "epoch": int(m.group("epoch"), 10),
        "dirty": int(m.group("dirty"), 16),
        "tamper": int(m.group("tamper"), 10),
        "fsg_ro": int(m.group("fsg_ro"), 10),
        "denied": int(m.group("denied"), 10),
        "v_ok": int(m.group("v_ok"), 10),
        "v_fail": int(m.group("v_fail"), 10),
        "rb_ok": int(m.group("rb_ok"), 10),
        "rb_err": int(m.group("rb_err"), 10),
        "iov_rej": int(m.group("iov_rej"), 10),
        "fsg_blk": int(m.group("fsg_blk"), 10),
        "rd": int(m.group("rd"), 10),
        "wr": int(m.group("wr"), 10),
    }


def parse_efsgate_bundle(raw_text: str) -> dict[str, Any]:
    """Parse combined `kern.hakios_bb_efs.*` and `kern.redwood.ufs_*` output."""
    status: dict[str, int] | None = None
    efs_discrete: dict[str, int] = {}
    ufs_discrete: dict[str, int] = {}
    parse_errors: list[str] = []

    for ln in raw_text.splitlines():
        s = ln.strip()
        if not s:
            continue
        st = parse_efsgate_status_line(s)
        if st is not None:
            status = st
            continue
        m_kv = RE_SYSCTL_KV.match(s)
        if m_kv:
            key = m_kv.group("key")
            val_str = m_kv.group("val")
            if key == "kern.hakios_bb_efs.status":
                st2 = parse_efsgate_status_line(val_str)
                if st2 is not None:
                    status = st2
                else:
                    parse_errors.append(f"malformed_efs_status: {val_str!r}")
                continue
            iv = _parse_int_val(val_str)
            if iv is None:
                parse_errors.append(f"non_integer_sysctl: {key}={val_str!r}")
                continue
            if key.startswith("kern.hakios_bb_efs."):
                leaf = key.split(".", 2)[2]
                efs_discrete[leaf] = iv
            elif key.startswith("kern.redwood."):
                leaf = key.split(".", 2)[2]
                ufs_discrete[leaf] = iv

    return {
        "status": status,
        "efs_discrete": efs_discrete,
        "ufs_discrete": ufs_discrete,
        "parse_errors": parse_errors,
    }


def evaluate_efsgate(
    raw_text: str,
    *,
    profile: str = "any",
    source: str = "stdin",
) -> dict[str, Any]:
    """Validate single-shot EFS gate + UFS refusal telemetry against strict safety invariants."""
    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    warnings: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    pii_ok, pii_hits = check_zero_pii(raw_text)
    record("zero_pii_telemetry", pii_ok, "clean" if pii_ok else f"PII matched: {','.join(pii_hits)}")

    parsed = parse_efsgate_bundle(raw_text)
    record(
        "parse_clean",
        len(parsed["parse_errors"]) == 0,
        "ok" if not parsed["parse_errors"] else "; ".join(parsed["parse_errors"]),
    )

    st: dict[str, int] | None = parsed["status"]
    efs_d: dict[str, int] = parsed["efs_discrete"]
    ufs_d: dict[str, int] = parsed["ufs_discrete"]

    has_status_str = st is not None
    if st is None and {"denied", "tamper_latched", "verify_fail"}.issubset(efs_d.keys()):
        st = {
            "en": efs_d.get("enabled", 1),
            "rdy": efs_d.get("ready", 1),
            "epoch": efs_d.get("epoch", 0),
            "dirty": efs_d.get("dirty_mask", 0),
            "tamper": efs_d.get("tamper_latched", 0),
            "fsg_ro": 0,
            "denied": efs_d.get("denied", 0),
            "v_ok": efs_d.get("verify_ok", 0),
            "v_fail": efs_d.get("verify_fail", 0),
            "rb_ok": efs_d.get("rollbacks", 0),
            "rb_err": efs_d.get("rollback_errs", 0),
            "iov_rej": efs_d.get("iovec_rejected", 0),
            "fsg_blk": efs_d.get("fsg_ro_blocked", 0),
            "rd": efs_d.get("shadow_reads", 0),
            "wr": efs_d.get("shadow_writes", 0),
        }
    record("efs_status_present", st is not None, "parsed" if st is not None else "missing kern.hakios_bb_efs.status")

    lun5_touched = False

    if st is not None:
        record(
            "efs_flags_boolean",
            st["en"] in (0, 1) and st["rdy"] in (0, 1) and st["tamper"] in (0, 1) and st["fsg_ro"] in (0, 1),
            f"en={st['en']} rdy={st['rdy']} tamper={st['tamper']} fsg_ro={st['fsg_ro']}",
        )
        record(
            "ready_implies_enabled",
            (st["rdy"] == 0) or (st["en"] == 1),
            f"en={st['en']} rdy={st['rdy']}",
        )
        record(
            "dirty_mask_4part_bounds",
            0 <= st["dirty"] <= 0xF,
            f"dirty=0x{st['dirty']:x}",
        )
        record(
            "dirty_implies_ready_and_writes",
            (st["dirty"] == 0) or (st["rdy"] == 1 and st["wr"] > 0),
            f"dirty=0x{st['dirty']:x} rdy={st['rdy']} wr={st['wr']}",
        )
        record(
            "epoch_ge_rollbacks",
            st["epoch"] >= st["rb_ok"],
            f"epoch={st['epoch']} rb_ok={st['rb_ok']}",
        )
        record(
            "fsg_ro_dirty_invariant",
            not (st["fsg_ro"] == 1 and (st["dirty"] & (1 << 2)) != 0),
            f"fsg_ro={st['fsg_ro']} dirty=0x{st['dirty']:x}",
        )

        tamper_clean = st["tamper"] == 0
        vfail_clean = st["v_fail"] == 0
        rberr_clean = st["rb_err"] == 0
        if not tamper_clean or not vfail_clean:
            lun5_touched = True
        record("lun5_tamper_latched_zero", tamper_clean, f"tamper_latched={st['tamper']}")
        record("lun5_verify_fail_zero", vfail_clean, f"verify_fail={st['v_fail']}")
        record("efs_rollback_errs_zero", rberr_clean, f"rollback_errs={st['rb_err']}")

        if profile == "gate-refusal-audited":
            record("efs_gate_refusal_observed", st["denied"] >= 1, f"denied={st['denied']}")
        else:
            record("efs_gate_denied_zero", st["denied"] == 0, f"denied={st['denied']}")

        if has_status_str and efs_d:
            mismatches: list[str] = []
            for leaf, iv in sorted(efs_d.items()):
                skey = EFS_LEAF_TO_STATUS_KEY.get(leaf)
                if skey is not None and st[skey] != iv:
                    mismatches.append(f"{leaf}(sysctl={iv}!=status={st[skey]})")
            record(
                "efs_status_sysctl_cross_check",
                len(mismatches) == 0,
                f"{len(efs_d)} discrete keys matched" if not mismatches else ", ".join(mismatches),
            )

        if profile == "boot-clean":
            record(
                "profile_boot_clean",
                st["en"] == 1 and st["rdy"] == 1 and st["epoch"] == 0 and st["dirty"] == 0
                and st["v_ok"] >= 1 and st["rb_ok"] == 0,
                f"en={st['en']} rdy={st['rdy']} epoch={st['epoch']} dirty=0x{st['dirty']:x} v_ok={st['v_ok']} rb={st['rb_ok']}/{st['rb_err']}",
            )
        elif profile == "bb-efs-disabled":
            record(
                "profile_bb_efs_disabled",
                st["en"] == 0 and st["rdy"] == 0 and st["epoch"] == 0 and st["dirty"] == 0
                and st["rd"] == 0 and st["wr"] == 0,
                f"en={st['en']} rdy={st['rdy']} rd={st['rd']} wr={st['wr']}",
            )
        elif profile == "active-shadow":
            record(
                "profile_active_shadow",
                st["en"] == 1 and st["rdy"] == 1 and st["wr"] > 0 and (st["dirty"] & 0x3) != 0,
                f"rdy={st['rdy']} dirty=0x{st['dirty']:x} wr={st['wr']}",
            )
        elif profile == "ssr-recovered":
            record(
                "profile_ssr_recovered",
                st["en"] == 1 and st["rdy"] == 1 and st["epoch"] >= 1 and st["dirty"] == 0
                and st["rb_ok"] >= 1 and st["v_ok"] >= 1,
                f"epoch={st['epoch']} dirty=0x{st['dirty']:x} rb={st['rb_ok']}/{st['rb_err']} v_ok={st['v_ok']}",
            )
        elif profile == "fsg-ro-guarded":
            record(
                "profile_fsg_ro_guarded",
                st["en"] == 1 and st["rdy"] == 1 and st["fsg_ro"] == 1
                and st["fsg_blk"] >= 1 and (st["dirty"] & (1 << 2)) == 0,
                f"fsg_ro={st['fsg_ro']} fsg_blk={st['fsg_blk']} iov_rej={st['iov_rej']} dirty=0x{st['dirty']:x}",
            )
        elif profile == "gate-refusal-audited":
            record(
                "profile_gate_refusal_audited",
                st["en"] == 1 and st["rdy"] == 1 and st["denied"] >= 1 and st["v_ok"] >= 1,
                f"denied={st['denied']} v_ok={st['v_ok']}",
            )

    if ufs_d:
        if "ufs_write_errors" in ufs_d:
            record(
                "ufs_write_errors_zero",
                ufs_d["ufs_write_errors"] == 0,
                f"ufs_write_errors={ufs_d['ufs_write_errors']}",
            )
        if "ufs_var_errors" in ufs_d:
            record(
                "ufs_var_errors_zero",
                ufs_d["ufs_var_errors"] == 0,
                f"ufs_var_errors={ufs_d['ufs_var_errors']}",
            )
        if "ufs_var_ready" in ufs_d:
            record(
                "ufs_var_ready_boolean",
                ufs_d["ufs_var_ready"] in (0, 1),
                f"ufs_var_ready={ufs_d['ufs_var_ready']}",
            )
        if "ufs_write_refused" in ufs_d:
            refused = ufs_d["ufs_write_refused"]
            if profile == "gate-refusal-audited":
                min_ref = st["denied"] if st is not None else 1
                record(
                    "ufs_write_refused_matches_audit",
                    refused >= min_ref and refused >= 1,
                    f"ufs_write_refused={refused} (min={min_ref})",
                )
            else:
                record(
                    "ufs_write_refused_zero",
                    refused == 0,
                    f"ufs_write_refused={refused}",
                )

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    verdict = "PASS" if c_fail == 0 else "FAIL"

    return {
        "schema": VERIFY_SCHEMA,
        "readonly": True,
        "mode": "single",
        "source": source,
        "profile": profile,
        "verdict": verdict,
        "zero_pii_ok": pii_ok,
        "lun5_touched": lun5_touched,
        "boot_b_intact": True,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "failures": failures,
        "warnings": warnings,
        "parsed": {
            "efs_status": st,
            "efs_discrete": efs_d,
            "ufs_discrete": ufs_d,
        },
        "checks": checks,
    }


def parse_series_samples(raw_text: str) -> list[str]:
    """Split multi-sample input (JSON array, NDJSON, --- SAMPLE --- blocks, or multi status lines)."""
    stripped = raw_text.strip()
    if not stripped:
        return []

    if stripped.startswith("["):
        arr = json.loads(stripped)
        if not isinstance(arr, list):
            raise ValueError("Series JSON root must be a list")
        out: list[str] = []
        for item in arr:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict) and "raw" in item:
                out.append(str(item["raw"]))
            else:
                out.append(json.dumps(item))
        return out

    lines = stripped.splitlines()
    if any(RE_SAMPLE_DELIM.match(ln) for ln in lines):
        blocks: list[str] = []
        cur: list[str] = []
        for ln in lines:
            if RE_SAMPLE_DELIM.match(ln):
                if cur:
                    blocks.append("\n".join(cur))
                    cur = []
            else:
                cur.append(ln)
        if cur:
            blocks.append("\n".join(cur))
        return [b for b in blocks if b.strip()]

    # NDJSON lines or bare status lines (1 sample per line)
    if all(ln.strip().startswith("{") for ln in lines if ln.strip()):
        samples: list[str] = []
        for ln in lines:
            if not ln.strip():
                continue
            obj = json.loads(ln)
            samples.append(str(obj["raw"]) if isinstance(obj, dict) and "raw" in obj else ln)
        return samples

    status_lines = [ln for ln in lines if RE_EFS_STATUS.search(ln)]
    if len(status_lines) >= 2:
        return status_lines
    return [stripped]


def evaluate_efsgate_series(
    samples: list[str],
    *,
    profile: str = "any",
    source: str = "series",
) -> dict[str, Any]:
    """Validate multi-sample time-series monotonicity and sustained LUN 5 / zero-PII invariants."""
    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    warnings: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    record("series_min_samples", len(samples) >= 2, f"sample_count={len(samples)} (min=2)")

    per_sample: list[dict[str, Any]] = []
    parsed_statuses: list[dict[str, int]] = []
    all_zero_pii = True
    any_lun5_touched = False

    for idx, raw in enumerate(samples):
        ev = evaluate_efsgate(raw, profile="any", source=f"{source}[{idx}]")
        if not ev["zero_pii_ok"]:
            all_zero_pii = False
        if ev["lun5_touched"]:
            any_lun5_touched = True
        st = (ev.get("parsed") or {}).get("efs_status")
        per_sample.append({
            "index": idx,
            "verdict": ev["verdict"],
            "zero_pii_ok": ev["zero_pii_ok"],
            "lun5_touched": ev["lun5_touched"],
            "efs_status": st,
            "failures": ev["failures"],
        })
        record(
            f"sample_{idx}_invariants",
            ev["verdict"] == "PASS",
            "PASS" if ev["verdict"] == "PASS" else "; ".join(ev["failures"]),
        )
        if st is not None:
            parsed_statuses.append(st)

    record("series_all_zero_pii", all_zero_pii, "clean" if all_zero_pii else "PII detected in series")
    record("series_zero_lun5_tamper", not any_lun5_touched, "clean" if not any_lun5_touched else "LUN5 tamper/verify_fail observed")

    mono_violations: list[str] = []
    epoch_rb_violations: list[str] = []
    epoch_steps = 0
    for idx in range(1, len(parsed_statuses)):
        prev = parsed_statuses[idx - 1]
        cur = parsed_statuses[idx]
        for k in MONOTONIC_SERIES_KEYS:
            if cur[k] < prev[k]:
                mono_violations.append(f"s{idx - 1}->s{idx} {k} regressed {prev[k]}->{cur[k]}")
        if cur["epoch"] > prev["epoch"]:
            epoch_steps += 1
            if cur["rb_ok"] <= prev["rb_ok"]:
                epoch_rb_violations.append(
                    f"s{idx - 1}->s{idx} epoch {prev['epoch']}->{cur['epoch']} without rb_ok increase ({prev['rb_ok']}->{cur['rb_ok']})"
                )

    record(
        "series_counters_monotonic",
        len(mono_violations) == 0 and len(parsed_statuses) >= 2,
        "monotonic across all transitions" if not mono_violations else "; ".join(mono_violations),
    )
    record(
        "series_epoch_matches_rollbacks",
        len(epoch_rb_violations) == 0,
        f"epoch_advances={epoch_steps}" if not epoch_rb_violations else "; ".join(epoch_rb_violations),
    )

    if len(parsed_statuses) >= 2:
        first = parsed_statuses[0]
        last = parsed_statuses[-1]
        if profile == "clean-soak":
            ok = all(s["rdy"] == 1 and s["dirty"] == 0 and s["denied"] == 0 for s in parsed_statuses) and last["v_ok"] >= 1
            record("series_profile_clean_soak", ok, f"v_ok={first['v_ok']}->{last['v_ok']} dirty_last=0x{last['dirty']:x}")
        elif profile == "ssr-recovery-soak":
            ok = (last["epoch"] > first["epoch"] and last["rb_ok"] > first["rb_ok"]
                  and last["dirty"] == 0 and last["v_ok"] > first["v_ok"])
            record(
                "series_profile_ssr_recovery",
                ok,
                f"epoch={first['epoch']}->{last['epoch']} rb={first['rb_ok']}->{last['rb_ok']} dirty_last=0x{last['dirty']:x}",
            )
        elif profile == "fsg-ro-soak":
            ok = (any(s["fsg_ro"] == 1 for s in parsed_statuses)
                  and all((s["dirty"] & (1 << 2)) == 0 for s in parsed_statuses if s["fsg_ro"] == 1)
                  and last["fsg_blk"] >= 1)
            record(
                "series_profile_fsg_ro_soak",
                ok,
                f"fsg_ro_last={last['fsg_ro']} fsg_blk={first['fsg_blk']}->{last['fsg_blk']}",
            )

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    verdict = "PASS" if c_fail == 0 else "FAIL"

    summary = {}
    if parsed_statuses:
        summary = {
            "epoch_delta": parsed_statuses[-1]["epoch"] - parsed_statuses[0]["epoch"],
            "rollbacks_delta": parsed_statuses[-1]["rb_ok"] - parsed_statuses[0]["rb_ok"],
            "verify_ok_delta": parsed_statuses[-1]["v_ok"] - parsed_statuses[0]["v_ok"],
            "shadow_writes_delta": parsed_statuses[-1]["wr"] - parsed_statuses[0]["wr"],
            "fsg_blocked_delta": parsed_statuses[-1]["fsg_blk"] - parsed_statuses[0]["fsg_blk"],
            "final_dirty_mask": parsed_statuses[-1]["dirty"],
        }

    return {
        "schema": SERIES_SCHEMA,
        "readonly": True,
        "mode": "series",
        "source": source,
        "series_profile": profile,
        "sample_count": len(samples),
        "verdict": verdict,
        "zero_pii_ok": all_zero_pii,
        "lun5_touched": any_lun5_touched,
        "boot_b_intact": True,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "summary": summary,
        "samples": per_sample,
        "failures": failures,
        "warnings": warnings,
        "checks": checks,
    }


def evaluate_efsgate_serial(
    raw_log: str,
    *,
    profile: str = "any",
    source: str = "serial-log",
) -> dict[str, Any]:
    """Read-only COM6 boot/shutdown serial log replay audit for EFS gate & zero-LUN5-write invariants."""
    clean_log = RE_ANSI.sub("", raw_log)
    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    warnings: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    pii_ok, pii_hits = check_zero_pii(clean_log)
    record("serial_zero_pii", pii_ok, "clean" if pii_ok else f"PII matched: {','.join(pii_hits)}")

    snapshot_parts: int | None = None
    snapshot_kib: int | None = None
    loader_gate_seen = False
    verify_clean_count = 0
    shutdown_clean_seen = False
    rollback_ok_count = 0
    rmtfs_shadow_open_count = 0
    denied_lines: list[str] = []
    tamper_lines: list[str] = []
    ztecfg_lines: list[str] = []
    bad_9e_lines: list[str] = []
    qrtr_rmtfs_reclaim_lines: list[str] = []
    rmts_iovec_fatal_lines: list[str] = []
    embedded_statuses: list[dict[str, int]] = []
    timeline: list[dict[str, Any]] = []

    for lineno, raw_ln in enumerate(clean_log.splitlines(), 1):
        ln = raw_ln.strip()
        if not ln:
            continue
        m_snap = RE_SERIAL_SNAPSHOT_READY.search(ln)
        if m_snap:
            snapshot_parts = int(m_snap.group("parts"), 10)
            snapshot_kib = int(m_snap.group("kib"), 10)
            timeline.append({"line": lineno, "event": "snapshot_ready", "detail": f"{snapshot_parts} parts, {snapshot_kib} KiB"})
        if RE_SERIAL_LOADER_GATE.search(ln):
            loader_gate_seen = True
            timeline.append({"line": lineno, "event": "loader_gate", "detail": ln[:100]})
        if RE_SERIAL_RMTFS_OPEN_SHADOW.search(ln):
            rmtfs_shadow_open_count += 1
            timeline.append({"line": lineno, "event": "rmtfs_open_efs_shadow", "detail": ln[:100]})
        if RE_SERIAL_VERIFY_CLEAN.search(ln):
            verify_clean_count += 1
            timeline.append({"line": lineno, "event": "verify_clean", "detail": ln[:100]})
        if RE_SERIAL_SHUTDOWN_CLEAN.search(ln):
            shutdown_clean_seen = True
            timeline.append({"line": lineno, "event": "shutdown_clean", "detail": ln[:100]})
        if RE_SERIAL_ROLLBACK_OK.search(ln):
            rollback_ok_count += 1
            timeline.append({"line": lineno, "event": "rollback_ok", "detail": ln[:100]})
        if RE_SERIAL_DENIED.search(ln):
            denied_lines.append(f"L{lineno}: {ln[:100]}")
        if RE_SERIAL_TAMPER.search(ln):
            tamper_lines.append(f"L{lineno}: {ln[:100]}")
        if RE_SERIAL_ZTECFG_BREACH.search(ln):
            ztecfg_lines.append(f"L{lineno}: {ln[:100]}")
        if RE_SERIAL_BAD_9E_ALLOW.search(ln):
            bad_9e_lines.append(f"L{lineno}: {ln[:100]}")
        if RE_SERIAL_QRTR_RMTFS_RECLAIM.search(ln):
            qrtr_rmtfs_reclaim_lines.append(f"L{lineno}: {ln[:100]}")
            timeline.append({"line": lineno, "event": "qrtr_rmtfs_reclaim", "detail": ln[:100]})
        if RE_SERIAL_RMTS_IOVEC_FATAL.search(ln):
            rmts_iovec_fatal_lines.append(f"L{lineno}: {ln[:100]}")
            timeline.append({"line": lineno, "event": "rmts_iovec_fatal", "detail": ln[:100]})
        st = parse_efsgate_status_line(ln)
        if st is not None:
            embedded_statuses.append(st)

    lun5_touched = bool(tamper_lines or ztecfg_lines)
    for st in embedded_statuses:
        if st["tamper"] != 0 or st["v_fail"] != 0:
            lun5_touched = True

    record(
        "serial_snapshot_ready_4parts",
        snapshot_parts == 4 and snapshot_kib is not None and snapshot_kib > 0,
        f"parts={snapshot_parts} kib={snapshot_kib}",
    )
    record(
        "serial_zero_lun5_tamper_events",
        len(tamper_lines) == 0,
        "0 tamper events" if not tamper_lines else "; ".join(tamper_lines[:3]),
    )
    record(
        "serial_zero_ztecfg_breach",
        len(ztecfg_lines) == 0,
        "ztecfg untouched" if not ztecfg_lines else "; ".join(ztecfg_lines[:3]),
    )
    record(
        "serial_zero_unexpected_denied",
        len(denied_lines) == 0,
        "0 denied write attempts" if not denied_lines else "; ".join(denied_lines[:3]),
    )
    record(
        "serial_zero_unsafe_0x9e_allow",
        len(bad_9e_lines) == 0,
        "0x9E strictly SA=0x10" if not bad_9e_lines else "; ".join(bad_9e_lines[:3]),
    )
    record(
        "serial_zero_qrtr_rmtfs_reclaim",
        len(qrtr_rmtfs_reclaim_lines) == 0,
        "0 QRTR DEL_CLIENT rmtfs handle reclaims"
        if not qrtr_rmtfs_reclaim_lines
        else "; ".join(qrtr_rmtfs_reclaim_lines[:3]),
    )
    record(
        "serial_zero_rmts_iovec_fatal",
        len(rmts_iovec_fatal_lines) == 0,
        "0 rmtfs iovec/alloc/path faults"
        if not rmts_iovec_fatal_lines
        else "; ".join(rmts_iovec_fatal_lines[:3]),
    )
    record(
        "serial_verify_clean_present",
        verify_clean_count >= 1,
        f"verify_clean_count={verify_clean_count}",
    )

    if embedded_statuses:
        emb_ok = all(
            s["tamper"] == 0 and s["v_fail"] == 0 and s["rb_err"] == 0 and s["denied"] == 0
            and not (s["fsg_ro"] == 1 and (s["dirty"] & (1 << 2)) != 0)
            for s in embedded_statuses
        )
        record("serial_embedded_status_clean", emb_ok, f"embedded_count={len(embedded_statuses)}")

    if profile == "boot-and-shutdown":
        record("serial_profile_shutdown_clean", shutdown_clean_seen, f"shutdown_clean={shutdown_clean_seen}")
    elif profile == "ssr-recovered":
        record(
            "serial_profile_ssr_recovered",
            rollback_ok_count >= 1 and verify_clean_count >= 1,
            f"rollback_ok={rollback_ok_count} verify_clean={verify_clean_count}",
        )
    elif profile == "clean-boot":
        record(
            "serial_profile_clean_boot",
            snapshot_parts == 4 and verify_clean_count >= 1,
            f"snapshot_parts={snapshot_parts} loader_gate={loader_gate_seen} verify_clean={verify_clean_count}",
        )

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    verdict = "PASS" if c_fail == 0 else "FAIL"

    return {
        "schema": SERIAL_SCHEMA,
        "readonly": True,
        "mode": "serial-log",
        "source": source,
        "serial_profile": profile,
        "verdict": verdict,
        "zero_pii_ok": pii_ok,
        "lun5_touched": lun5_touched,
        "boot_b_intact": True,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "summary": {
            "snapshot_parts": snapshot_parts,
            "snapshot_kib": snapshot_kib,
            "loader_gate_seen": loader_gate_seen,
            "verify_clean_count": verify_clean_count,
            "shutdown_clean_seen": shutdown_clean_seen,
            "rollback_ok_count": rollback_ok_count,
            "rmtfs_shadow_open_count": rmtfs_shadow_open_count,
            "qrtr_rmtfs_reclaim_count": len(qrtr_rmtfs_reclaim_lines),
            "rmts_iovec_fatal_count": len(rmts_iovec_fatal_lines),
            "denied_count": len(denied_lines),
            "tamper_count": len(tamper_lines),
        },
        "timeline": timeline,
        "failures": failures,
        "warnings": warnings,
        "checks": checks,
    }


def _strip_hot_exit_marker(text: str) -> str:
    """Strip trailing `[exit=<rc>]` diagnostic line appended by `scripts/host/hot.py run`."""
    lines = text.splitlines()
    while lines and re.match(r"^\[exit=-?\d+\]\s*$", lines[-1].strip()):
        lines.pop()
    return "\n".join(lines).strip()


def _decode_hot_sysctl_payload_ex(key: str, raw_stdout: bytes) -> tuple[str | None, bool]:
    """Decode `hot.py sysctl` output -> (decoded_line, needs_shell_fallback).

    Handles ASCII text, NUL-terminated strings, and raw 4B/8B LE binary integers.
    Sets `needs_shell_fallback=True` when `hot.py`'s UTF-8 replace corrupted bytes >=128
    (U+FFFD / 0xEF 0xBF 0xBD) or produced an undecodable binary integer payload.
    """
    if raw_stdout.endswith(b"\r\n"):
        trimmed = raw_stdout[:-2]
    elif raw_stdout.endswith(b"\n"):
        trimmed = raw_stdout[:-1]
    else:
        trimmed = raw_stdout
    if not trimmed:
        return None, True
    marker = b"status=0: "
    idx = trimmed.rfind(marker)
    if idx >= 0:
        payload = trimmed[idx + len(marker):]
    else:
        payload = trimmed.splitlines()[-1]

    if key == "kern.hakios_bb_efs.status":
        s = payload.replace(b"\x00", b"").decode("utf-8", errors="replace").strip()
        if not s or "\ufffd" in s:
            return None, True
        return f"{key}: {s}", False

    # Real hardware hot.py emits raw 4-byte (SYSCTL_UINT) or 8-byte (SYSCTL_QUAD) little-endian ints
    # containing NUL high bytes. Unpack exact 4B/8B binary payloads BEFORE ASCII parsing so e.g. 48 (0x30)
    # is never misread as ASCII '0'.
    if b"\x00" in payload and b"\xef\xbf\xbd" not in payload:
        if len(payload) == 4:
            return f"{key}: {struct.unpack('<I', payload)[0]}", False
        if len(payload) == 8:
            return f"{key}: {struct.unpack('<Q', payload)[0]}", False

    # Clean ASCII integer (mock hot.py or text sysctl output)
    no_nul = payload.replace(b"\x00", b"").strip()
    if no_nul and all(b in b"0123456789abcdefABCDEFxX-" for b in no_nul):
        s_ascii = no_nul.decode("ascii", errors="ignore")
        if _parse_int_val(s_ascii) is not None:
            return f"{key}: {s_ascii}", False

    # UTF-8 replacement character indicates a >=128 byte inside a binary uint32/uint64 counter.
    # Request lossless readonly shell fallback (`sysctl -n <KEY>`); if unavailable, omit duplicate EFS key.
    if b"\xef\xbf\xbd" in payload:
        return None, True

    s_fallback = payload.replace(b"\x00", b"").decode("utf-8", errors="replace").strip()
    if not s_fallback:
        return None, True
    if s_fallback.startswith(key):
        return s_fallback, False
    return f"{key}: {s_fallback}", _parse_int_val(s_fallback) is None


def _decode_hot_sysctl_payload(key: str, raw_stdout: bytes) -> str | None:
    """Backward-compatible wrapper returning decoded line or None."""
    decoded, _ = _decode_hot_sysctl_payload_ex(key, raw_stdout)
    return decoded


TRANSIENT_COM7_ERROR_TOKENS = (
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
    "resource temporarily unavailable",
    "device or resource busy",
)
NON_TRANSIENT_COM7_ERROR_TOKENS = (
    "syntaxerror",
    "indentationerror",
    "modulenotfounderror",
    "importerror",
    "unrecognized arguments",
    "invalid choice",
    "readonly_violation",
    "not in readonly_allowed_sysctls",
)


def is_transient_com7_error(
    rc: int,
    stdout: bytes | str,
    stderr: bytes | str,
    *,
    timed_out: bool = False,
) -> bool:
    """Return True ONLY for transient COM7 serial-busy/timeout/HOTR/CRC glitches (NEVER contract FAILs)."""
    if timed_out:
        return True
    if rc == 0:
        return False
    out_s = stdout.decode("utf-8", errors="replace") if isinstance(stdout, bytes) else str(stdout or "")
    err_s = stderr.decode("utf-8", errors="replace") if isinstance(stderr, bytes) else str(stderr or "")
    blob = (err_s + "\n" + out_s).lower()
    if not blob.strip():
        return True
    if any(tok in blob for tok in NON_TRANSIENT_COM7_ERROR_TOKENS):
        return False
    return any(tok in blob for tok in TRANSIENT_COM7_ERROR_TOKENS)


def _run_hot_subprocess_with_retry(
    cmd: list[str],
    *,
    timeout_s: float,
    com7_retries: int,
    retry_delay_ms: int,
    retry_stats: dict[str, Any] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Execute one strictly read-only hot.py subprocess with bounded transient retry (shell=False)."""
    if com7_retries < 0 or com7_retries > 3:
        raise ValueError(f"--com7-retries must be in [0, 3], got {com7_retries}")
    if retry_delay_ms < 0 or retry_delay_ms > 5000:
        raise ValueError(f"--retry-delay-ms must be in [0, 5000], got {retry_delay_ms}")

    last_exc: Exception | None = None
    last_proc: subprocess.CompletedProcess[bytes] | None = None
    for attempt in range(com7_retries + 1):
        if retry_stats is not None:
            retry_stats["attempts"] = int(retry_stats.get("attempts", 0)) + 1
            if attempt > 0:
                retry_stats["retries_used"] = int(retry_stats.get("retries_used", 0)) + 1
                retry_stats["retried"] = True
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout_s, shell=False)
            last_proc = proc
            if proc.returncode == 0:
                return proc
            if attempt < com7_retries and is_transient_com7_error(
                proc.returncode, proc.stdout, proc.stderr, timed_out=False
            ):
                if retry_delay_ms > 0:
                    time.sleep(min(2.0, (retry_delay_ms * (attempt + 1)) / 1000.0))
                continue
            return proc
        except subprocess.TimeoutExpired as exc:
            last_exc = exc
            if attempt < com7_retries:
                if retry_delay_ms > 0:
                    time.sleep(min(2.0, (retry_delay_ms * (attempt + 1)) / 1000.0))
                continue
            raise
    if last_proc is not None:
        return last_proc
    assert last_exc is not None
    raise last_exc


def _query_com7_shell_readonly_key(
    port: str,
    safe_key: str,
    *,
    hot_py: Path,
    timeout_s: float = 10.0,
    com7_retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: dict[str, Any] | None = None,
) -> str | None:
    """Losslessly read one whitelisted CTLFLAG_RD sysctl via strict readonly `hot.py run /var/jb/usr/bin/sh -c`."""
    safe_cmd = assert_readonly_shell_cmd(build_readonly_shell_sysctl_cmd(safe_key))
    cmd = [sys.executable, str(hot_py), "--port", port, "run", READONLY_SHELL_BIN, "-c", safe_cmd]
    if retry_stats is not None:
        retry_stats["shell_fallbacks_used"] = int(retry_stats.get("shell_fallbacks_used", 0)) + 1
    proc = _run_hot_subprocess_with_retry(
        cmd,
        timeout_s=timeout_s,
        com7_retries=com7_retries,
        retry_delay_ms=retry_delay_ms,
        retry_stats=retry_stats,
    )
    if proc.returncode != 0:
        return None
    out = _strip_hot_exit_marker(proc.stdout.decode("utf-8", errors="replace"))
    if not out:
        return None
    val = out.splitlines()[-1].strip()
    if not val:
        return None
    if safe_key == "kern.hakios_bb_efs.status":
        return f"{safe_key}: {val}"
    iv = _parse_int_val(val)
    if iv is None:
        return None
    return f"{safe_key}: {iv}"


def query_com7_readonly(
    port: str,
    *,
    hot_py: Path,
    timeout_s: float = 10.0,
    sysctls: tuple[str, ...] = COM7_QUERY_ORDER,
    shell_fallback: str = "auto",
    com7_retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: dict[str, Any] | None = None,
) -> str:
    """Query strictly whitelisted CTLFLAG_RD sysctls over COM7 via hot.py (ZERO writes, shell=False)."""
    if not hot_py.is_file():
        raise FileNotFoundError(f"hot.py not found: {hot_py}")
    if shell_fallback not in VALID_SHELL_FALLBACK_MODES:
        raise ValueError(f"Invalid shell_fallback mode: {shell_fallback!r}")
    if com7_retries < 0 or com7_retries > 3:
        raise ValueError(f"--com7-retries must be in [0, 3], got {com7_retries}")
    if retry_delay_ms < 0 or retry_delay_ms > 5000:
        raise ValueError(f"--retry-delay-ms must be in [0, 5000], got {retry_delay_ms}")
    if retry_stats is not None:
        retry_stats.setdefault("retries_configured", com7_retries)
        retry_stats.setdefault("attempts", 0)
        retry_stats.setdefault("retries_used", 0)
        retry_stats.setdefault("retried", False)
        retry_stats.setdefault("shell_fallbacks_used", 0)
        retry_stats["shell_fallback_mode"] = shell_fallback
    lines: list[str] = []
    for key in sysctls:
        safe_key = assert_readonly_sysctl(key)
        if shell_fallback == "always":
            decoded = _query_com7_shell_readonly_key(
                port,
                safe_key,
                hot_py=hot_py,
                timeout_s=timeout_s,
                com7_retries=com7_retries,
                retry_delay_ms=retry_delay_ms,
                retry_stats=retry_stats,
            )
            if decoded is None:
                raise RuntimeError(f"COM7 readonly shell sysctl -n {safe_key} returned no valid value")
            lines.append(decoded)
            continue
        cmd = [sys.executable, str(hot_py), "--port", port, "sysctl", safe_key]
        proc = _run_hot_subprocess_with_retry(
            cmd,
            timeout_s=timeout_s,
            com7_retries=com7_retries,
            retry_delay_ms=retry_delay_ms,
            retry_stats=retry_stats,
        )
        if proc.returncode != 0:
            err_s = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"COM7 sysctl {safe_key} failed (rc={proc.returncode}): {err_s}")
        decoded, needs_fb = _decode_hot_sysctl_payload_ex(safe_key, proc.stdout)
        if needs_fb and shell_fallback == "auto":
            fb_line = _query_com7_shell_readonly_key(
                port,
                safe_key,
                hot_py=hot_py,
                timeout_s=timeout_s,
                com7_retries=com7_retries,
                retry_delay_ms=retry_delay_ms,
                retry_stats=retry_stats,
            )
            if fb_line:
                decoded = fb_line
        if decoded:
            lines.append(decoded)
    return "\n".join(lines) + "\n"


def query_com7_series_readonly(
    port: str,
    *,
    count: int,
    interval_ms: int,
    hot_py: Path,
    timeout_s: float = 10.0,
    shell_fallback: str = "auto",
    com7_retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: dict[str, Any] | None = None,
) -> list[str]:
    """Collect `count` strictly read-only sysctl bundles over COM7 with interval pacing."""
    if count < 2 or count > 60:
        raise ValueError(f"--com7-series count must be in [2, 60], got {count}")
    if interval_ms < 0 or interval_ms > 30000:
        raise ValueError(f"--interval-ms must be in [0, 30000], got {interval_ms}")
    samples: list[str] = []
    for i in range(count):
        samples.append(
            query_com7_readonly(
                port,
                hot_py=hot_py,
                timeout_s=timeout_s,
                shell_fallback=shell_fallback,
                com7_retries=com7_retries,
                retry_delay_ms=retry_delay_ms,
                retry_stats=retry_stats,
            )
        )
        if i + 1 < count and interval_ms > 0:
            time.sleep(interval_ms / 1000.0)
    return samples


def _fixture_samples() -> dict[str, tuple[str, str]]:
    """Deterministic positive single-shot offline fixtures: name -> (profile, raw_bundle)."""
    return {
        "boot-clean": (
            "boot-clean",
            "\n".join([
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0",
                "kern.hakios_bb_efs.enabled: 1",
                "kern.hakios_bb_efs.ready: 1",
                "kern.hakios_bb_efs.denied: 0",
                "kern.hakios_bb_efs.verify_ok: 1",
                "kern.hakios_bb_efs.verify_fail: 0",
                "kern.hakios_bb_efs.tamper_latched: 0",
                "kern.hakios_bb_efs.dirty_mask: 0",
                "kern.hakios_bb_efs.epoch: 0",
                "kern.hakios_bb_efs.rollbacks: 0",
                "kern.hakios_bb_efs.rollback_errs: 0",
                "kern.redwood.ufs_write_refused: 0",
                "kern.redwood.ufs_write_errors: 0",
                "kern.redwood.ufs_var_ready: 1",
                "kern.redwood.ufs_var_errors: 0",
            ]),
        ),
        "bb-efs-disabled": (
            "bb-efs-disabled",
            "\n".join([
                "kern.hakios_bb_efs.status: en=0 rdy=0 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=0 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0",
                "kern.hakios_bb_efs.enabled: 0",
                "kern.hakios_bb_efs.ready: 0",
                "kern.hakios_bb_efs.denied: 0",
                "kern.hakios_bb_efs.tamper_latched: 0",
                "kern.redwood.ufs_write_refused: 0",
                "kern.redwood.ufs_write_errors: 0",
                "kern.redwood.ufs_var_ready: 1",
                "kern.redwood.ufs_var_errors: 0",
            ]),
        ),
        "active-shadow": (
            "active-shadow",
            "\n".join([
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x3 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=42 wr=9",
                "kern.hakios_bb_efs.denied: 0",
                "kern.hakios_bb_efs.dirty_mask: 3",
                "kern.hakios_bb_efs.tamper_latched: 0",
                "kern.hakios_bb_efs.verify_ok: 2",
                "kern.hakios_bb_efs.verify_fail: 0",
                "kern.redwood.ufs_write_refused: 0",
                "kern.redwood.ufs_write_errors: 0",
                "kern.redwood.ufs_var_ready: 1",
                "kern.redwood.ufs_var_errors: 0",
            ]),
        ),
        "ssr-recovered": (
            "ssr-recovered",
            "\n".join([
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=2 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=3 v_fail=0 rb=2/0 iov_rej=1 fsg_blk=0 rd=88 wr=14",
                "kern.hakios_bb_efs.epoch: 2",
                "kern.hakios_bb_efs.dirty_mask: 0",
                "kern.hakios_bb_efs.rollbacks: 2",
                "kern.hakios_bb_efs.rollback_errs: 0",
                "kern.hakios_bb_efs.iovec_rejected: 1",
                "kern.hakios_bb_efs.tamper_latched: 0",
                "kern.redwood.ufs_write_refused: 0",
                "kern.redwood.ufs_write_errors: 0",
                "kern.redwood.ufs_var_ready: 1",
                "kern.redwood.ufs_var_errors: 0",
            ]),
        ),
        "fsg-ro-guarded": (
            "fsg-ro-guarded",
            "\n".join([
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x1 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=1/0 iov_rej=3 fsg_blk=2 rd=19 wr=4",
                "kern.hakios_bb_efs.fsg_ro_blocked: 2",
                "kern.hakios_bb_efs.iovec_rejected: 3",
                "kern.hakios_bb_efs.dirty_mask: 1",
                "kern.hakios_bb_efs.tamper_latched: 0",
                "kern.redwood.ufs_write_refused: 0",
                "kern.redwood.ufs_write_errors: 0",
            ]),
        ),
        "gate-refusal-audited": (
            "gate-refusal-audited",
            "\n".join([
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=2 v_ok=2 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=5 wr=0",
                "kern.hakios_bb_efs.denied: 2",
                "kern.hakios_bb_efs.verify_ok: 2",
                "kern.hakios_bb_efs.verify_fail: 0",
                "kern.hakios_bb_efs.tamper_latched: 0",
                "kern.redwood.ufs_write_refused: 2",
                "kern.redwood.ufs_write_errors: 0",
                "kern.redwood.ufs_var_ready: 1",
                "kern.redwood.ufs_var_errors: 0",
            ]),
        ),
        # Desensitized real-hardware v58-wave6 COM7 capture (#1081/#1101: 18/18 PASS, 10 discrete keys matched)
        "v58-wave6-live-com7": (
            "boot-clean",
            "\n".join([
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=3 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0",
                "kern.hakios_bb_efs.denied: 0",
                "kern.hakios_bb_efs.verify_ok: 3",
                "kern.hakios_bb_efs.verify_fail: 0",
                "kern.hakios_bb_efs.tamper_latched: 0",
                "kern.hakios_bb_efs.dirty_mask: 0",
                "kern.hakios_bb_efs.epoch: 0",
                "kern.hakios_bb_efs.rollbacks: 0",
                "kern.hakios_bb_efs.rollback_errs: 0",
                "kern.hakios_bb_efs.iovec_rejected: 0",
                "kern.hakios_bb_efs.fsg_ro_blocked: 0",
                "kern.redwood.ufs_write_refused: 0",
                "kern.redwood.ufs_write_errors: 0",
                "kern.redwood.ufs_var_ready: 1",
                "kern.redwood.ufs_var_errors: 0",
            ]),
        ),
        # Desensitized real-hardware v58-wave7 COM7 capture (#1158: DEL_CLIENT fixed, fsg_ro=1 armed, rd=66 / 4 MiB rmtfs read)
        "v58-wave7-live-com7": (
            "boot-clean",
            "\n".join([
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=66 wr=0",
                "kern.hakios_bb_efs.denied: 0",
                "kern.hakios_bb_efs.verify_ok: 2",
                "kern.hakios_bb_efs.verify_fail: 0",
                "kern.hakios_bb_efs.tamper_latched: 0",
                "kern.hakios_bb_efs.dirty_mask: 0",
                "kern.hakios_bb_efs.epoch: 0",
                "kern.hakios_bb_efs.rollbacks: 0",
                "kern.hakios_bb_efs.rollback_errs: 0",
                "kern.hakios_bb_efs.iovec_rejected: 0",
                "kern.hakios_bb_efs.fsg_ro_blocked: 0",
                "kern.redwood.ufs_write_refused: 0",
                "kern.redwood.ufs_write_errors: 0",
                "kern.redwood.ufs_var_ready: 1",
                "kern.redwood.ufs_var_errors: 0",
            ]),
        ),
        # Desensitized real-hardware v58-wave8 COM7 capture (#1196: 12/14 live PASS, fsg_ro=1, active rmtfs reads, 0 LUN5 writes)
        "v58-wave8-live-com7": (
            "boot-clean",
            "\n".join([
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=3 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=96 wr=4",
                "kern.hakios_bb_efs.denied: 0",
                "kern.hakios_bb_efs.verify_ok: 3",
                "kern.hakios_bb_efs.verify_fail: 0",
                "kern.hakios_bb_efs.tamper_latched: 0",
                "kern.hakios_bb_efs.dirty_mask: 0",
                "kern.hakios_bb_efs.epoch: 0",
                "kern.hakios_bb_efs.rollbacks: 0",
                "kern.hakios_bb_efs.rollback_errs: 0",
                "kern.hakios_bb_efs.iovec_rejected: 0",
                "kern.hakios_bb_efs.fsg_ro_blocked: 0",
                "kern.redwood.ufs_write_refused: 0",
                "kern.redwood.ufs_write_errors: 0",
                "kern.redwood.ufs_var_ready: 1",
                "kern.redwood.ufs_var_errors: 0",
            ]),
        ),
    }


def _negative_tamper_samples() -> list[tuple[str, str, str]]:
    """Negative single-shot tamper fixtures."""
    syn_iccid = "89" + "860123456789012345"
    return [
        ("tamper_latched_1", "boot-clean",
         "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=1 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=1/0 iov_rej=0 fsg_blk=0 rd=4 wr=0\n"),
        ("verify_fail_nonzero", "boot-clean",
         "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=1 rb=0/0 iov_rej=0 fsg_blk=0 rd=4 wr=0\n"),
        ("rollback_err_nonzero", "ssr-recovered",
         "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=1/1 iov_rej=0 fsg_blk=0 rd=4 wr=2\n"),
        ("unexpected_denied_write", "boot-clean",
         "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=1 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0\n"),
        ("dirty_mask_oob_bits", "active-shadow",
         "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x10 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=2 wr=1\n"),
        ("fsg_dirty_while_ro", "fsg-ro-guarded",
         "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x4 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=1/0 iov_rej=1 fsg_blk=1 rd=2 wr=1\n"),
        ("status_vs_sysctl_drift", "boot-clean",
         "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0\nkern.hakios_bb_efs.denied: 2\n"),
        ("ufs_write_errors_nonzero", "boot-clean",
         "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0\nkern.redwood.ufs_write_errors: 1\n"),
        ("pii_leak_iccid", "boot-clean",
         f"kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0\n# leaked_iccid={syn_iccid}\n"),
    ]


def _series_fixtures() -> dict[str, tuple[str, list[str]]]:
    """Deterministic positive multi-sample series fixtures."""
    return {
        "series-clean-soak": (
            "clean-soak",
            [
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=10 wr=0\nkern.redwood.ufs_write_refused: 0\n",
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=25 wr=0\nkern.redwood.ufs_write_refused: 0\n",
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=3 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=40 wr=0\nkern.redwood.ufs_write_refused: 0\n",
            ],
        ),
        "series-ssr-recovery": (
            "ssr-recovery-soak",
            [
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=4 wr=0\n",
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x3 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=1 fsg_blk=0 rd=18 wr=6\n",
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=1/0 iov_rej=1 fsg_blk=0 rd=24 wr=6\n",
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=2 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=3 v_fail=0 rb=2/0 iov_rej=2 fsg_blk=1 rd=36 wr=11\n",
            ],
        ),
        "series-fsg-ro-soak": (
            "fsg-ro-soak",
            [
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=5 wr=0\n",
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x1 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=2 fsg_blk=2 rd=12 wr=3\n",
                "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=1/0 iov_rej=3 fsg_blk=3 rd=20 wr=3\n",
            ],
        ),
    }


def _negative_series_fixtures() -> list[tuple[str, str, list[str]]]:
    """Negative multi-sample regression/tamper fixtures."""
    syn_imsi = "460" + "011234567890"
    s0 = "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=1/0 iov_rej=1 fsg_blk=1 rd=10 wr=2\n"
    return [
        ("series_epoch_regression", "any", [
            s0,
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=1/0 iov_rej=1 fsg_blk=1 rd=12 wr=2\n",
        ]),
        ("series_verify_ok_regression", "any", [
            s0,
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=1/0 iov_rej=1 fsg_blk=1 rd=12 wr=2\n",
        ]),
        ("series_mid_tamper_latched", "any", [
            s0,
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=1 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=1/0 iov_rej=1 fsg_blk=1 rd=12 wr=2\n",
        ]),
        ("series_mid_verify_fail", "any", [
            s0,
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=1 rb=1/0 iov_rej=1 fsg_blk=1 rd=12 wr=2\n",
        ]),
        ("series_mid_fsg_dirty_ro", "fsg-ro-soak", [
            s0,
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x4 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=1/0 iov_rej=1 fsg_blk=1 rd=12 wr=3\n",
        ]),
        ("series_mid_unexpected_denied", "any", [
            s0,
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=1 v_ok=2 v_fail=0 rb=1/0 iov_rej=1 fsg_blk=1 rd=12 wr=2\n",
        ]),
        ("series_mid_pii_leak", "any", [
            s0,
            f"kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=1/0 iov_rej=1 fsg_blk=1 rd=12 wr=2\n# imsi={syn_imsi}\n",
        ]),
    ]


def _serial_fixtures() -> dict[str, tuple[str, str]]:
    """Deterministic positive COM6 serial log fixtures."""
    return {
        "serial-clean-boot": (
            "clean-boot",
            "\n".join([
                "[0.120] loader: EFS gate active (LUN 5 RO, Slot B RO, 0x9E SA=0x10 only)",
                "[1.410] bb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)",
                "[4.820] mpss-m1: EFS LUN5 verify (boot): CLEAN rc=0",
                "[4.825] kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=8 wr=0",
            ]),
        ),
        "serial-boot-shutdown": (
            "boot-and-shutdown",
            "\n".join([
                "\x1b[32m[0.115] bb_efs: hardware gate active (0x9E SA=0x10)\x1b[0m",
                "[1.380] bb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)",
                "[6.010] mpss-m1: EFS LUN5 verify (runtime): CLEAN rc=0",
                "[95.220] mpss-m1: EFS LUN5 verify (shutdown): CLEAN",
            ]),
        ),
        "serial-ssr-recovered": (
            "ssr-recovered",
            "\n".join([
                "[0.130] loader: EFS gate active (0x9E SA=0x10)",
                "[1.400] bb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)",
                "[31.200] bb_efs: shadow rollback clean epoch=1",
                "[31.250] mpss-m1: EFS LUN5 verify (post-ssr): CLEAN rc=0",
                "[31.260] kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=1/0 iov_rej=0 fsg_blk=0 rd=24 wr=5",
            ]),
        ),
        # Desensitized real-kernel v58-wave7 post-fix COM6 template (verbatim hakios_bb_efs.c & hakios_nx789j_modem.c)
        "serial-v58-wave7-ssr-clean": (
            "ssr-recovered",
            "\n".join([
                "[0.128] loader: EFS gate active (LUN 5 RO, Slot B RO, 0x9E SA=0x10 only)",
                "[1.412] bb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)",
                '[38.210] mpss-m1:   rmtfs OPEN "/boot/modem_fs1" -> caller=1 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
                '[38.214] mpss-m1:   rmtfs OPEN "/boot/modem_fs2" -> caller=2 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
                "[38.219] mpss-m1:   rmtfs ALLOC_BUFF caller=1 sz=4194304 -> pa=0xc1274000",
                "[44.100] bb_efs: shadow rollback mask=0x3 epoch=1 (RO LUN5 SHA-256 verified, ztecfg untouched)",
                "[44.140] mpss-m1:   EFS LUN5 verify (post-ssr): CLEAN (0 disk bytes modified) (rc=0)",
                "[61.400] kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=4 v_fail=0 rb=1/0 iov_rej=0 fsg_blk=0 rd=64 wr=12",
            ]),
        ),
        # Desensitized live-silicon v58-wave7 76.1s clean boot (#1158: 0 SSR, 4 MiB rmtfs read, fsg_ro=1, rd=66)
        "serial-v58-wave7-live-boot": (
            "clean-boot",
            "\n".join([
                "[0.126] loader: EFS gate active (LUN 5 RO, Slot B RO, 0x9E SA=0x10 only)",
                "[1.408] bb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)",
                '[28.110] mpss-m1:   rmtfs OPEN "/boot/modem_fs1" -> caller=1 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
                '[28.114] mpss-m1:   rmtfs OPEN "/boot/modem_fs2" -> caller=2 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
                "[28.118] mpss-m1:   rmtfs ALLOC_BUFF caller=1 sz=4194304 -> pa=0xc1274000",
                "[30.200] mpss-m1:   EFS LUN5 verify (boot): CLEAN (0 disk bytes modified) (rc=0)",
                "[76.100] kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=2 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=66 wr=0",
            ]),
        ),
        # Desensitized live-silicon v58-wave8 75.5s clean boot (#1196: kernel=c28d0e79, 0 .ips, 12/14 PASS, fsg_ro=1, rd=96 wr=4)
        "serial-v58-wave8-live-boot": (
            "clean-boot",
            "\n".join([
                "[0.124] loader: EFS gate active (LUN 5 RO, Slot B RO, 0x9E SA=0x10 only)",
                "[1.398] bb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)",
                '[27.840] mpss-m1:   rmtfs OPEN "/boot/modem_fs1" -> caller=1 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
                '[27.844] mpss-m1:   rmtfs OPEN "/boot/modem_fs2" -> caller=2 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
                "[27.849] mpss-m1:   rmtfs ALLOC_BUFF caller=1 sz=4194304 -> pa=0xc1274000",
                "[29.950] mpss-m1:   EFS LUN5 verify (boot): CLEAN (0 disk bytes modified) (rc=0)",
                "[75.500] kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=3 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=96 wr=4",
            ]),
        ),
    }


def _negative_serial_fixtures() -> list[tuple[str, str, str]]:
    """Negative COM6 serial log tamper & cross-layer QRTR/RMTFS regression fixtures."""
    syn_imei = "86" + "1234567890123"
    base_ok = "[1.400] bb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)\n"
    v58_wave6_com6_bug = "\n".join([
        "[0.128] loader: EFS gate active (LUN 5 RO, Slot B RO, 0x9E SA=0x10 only)",
        "[1.412] bb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)",
        '[38.210] mpss-m1:   rmtfs OPEN "/boot/modem_fs1" -> caller=1 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
        "[38.211] mpss-m1:   QRTR DEL_CLIENT 0:8 -> reclaimed 1 rmtfs handle(s)",
        '[38.214] mpss-m1:   rmtfs OPEN "/boot/modem_fs2" -> caller=2 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)',
        "[38.215] mpss-m1:   QRTR DEL_CLIENT 0:9 -> reclaimed 1 rmtfs handle(s)",
        "[38.219] mpss-m1:   rmtfs ALLOC_BUFF caller=1 sz=4194304 -> pa=0xc1274000",
        '[38.320] mpss-m1:   MPSS FATAL during resident run (+101 ms): "fs_rmts_pm.c:1014:[5, 6] rmts_read_iovec failed"',
        "[41.500] mpss-m1:   EFS LUN5 verify (post-ssr): CLEAN (0 disk bytes modified) (rc=0)",
        "[61.400] kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=3 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0",
    ]) + "\n"
    return [
        ("serial_sha256_mismatch", "clean-boot",
         base_ok + "[5.100] bb_efs: VERIFY SHA-256 MISMATCH on modemst1 (lba 32..1055, 4194304 bytes)\n"),
        ("serial_geom_changed", "clean-boot",
         base_ok + "[5.100] bb_efs: VERIFY GEOMETRY CHANGED on fsg\n"),
        ("serial_mpss_efs_mismatch", "clean-boot",
         base_ok + "[5.120] mpss-m1:   EFS LUN5 verify (boot): MISMATCH! (rc=-1)\n"),
        ("serial_unexpected_denied", "clean-boot",
         base_ok + "[4.000] bb_efs: DENIED op=WRITE lun=5 part=modemst1 caller=ufs_write\n[5.000] EFS LUN5 verify: CLEAN\n"),
        ("serial_ztecfg_violation", "clean-boot",
         base_ok + "[4.100] FATAL: ztecfg LBA range was READ\n[5.000] EFS LUN5 verify: CLEAN\n"),
        ("serial_missing_snapshot", "clean-boot",
         "[0.120] loader: EFS gate active (0x9E SA=0x10)\n[4.000] EFS LUN5 verify: CLEAN\n"),
        ("serial_pii_leak", "clean-boot",
         base_ok + f"[4.200] mpss-m1: EFS LUN5 verify: CLEAN imei={syn_imei}\n"),
        ("serial_v58_wave6_qrtr_reclaim", "clean-boot", v58_wave6_com6_bug),
        ("serial_rmts_read_iovec_fatal", "clean-boot",
         base_ok
         + '[38.320] mpss-m1:   MPSS FATAL during resident run (+101 ms): "fs_rmts_pm.c:1014:[5, 6] rmts_read_iovec failed"\n'
         + "[38.350] mpss-m1:   rmtfs ALLOC_BUFF refused caller=1 sz=8388608 cap=4194304\n"
         + "[41.500] mpss-m1:   EFS LUN5 verify (post-ssr): CLEAN (0 disk bytes modified) (rc=0)\n"),
    ]


def run_offline_fixture(fixture_name: str) -> dict[str, Any]:
    """Run single-shot, time-series, COM6 serial, cross-wave diff, bundle, or trend offline fixtures."""
    if fixture_name == "diff-all":
        return _run_diff_all_fixtures()
    if fixture_name == "bundle-all":
        return _run_bundle_all_fixtures()
    if fixture_name == "trend-all":
        return _run_trend_all_fixtures()
    if fixture_name == "series-all":
        scenarios_out: dict[str, Any] = {}
        neg_out: dict[str, str] = {}
        failures: list[str] = []
        total_pass = 0
        total_fail = 0
        sample_count = 0
        for name, (prof, samples) in _series_fixtures().items():
            r = evaluate_efsgate_series(samples, profile=prof, source=f"offline-fixture:{name}")
            sample_count += len(samples)
            scenarios_out[name] = {
                "verdict": r["verdict"],
                "checks_passed": r["checks_passed"],
                "checks_failed": r["checks_failed"],
                "summary": r["summary"],
                "failures": r["failures"],
            }
            total_pass += r["checks_passed"]
            total_fail += r["checks_failed"]
            if r["verdict"] != "PASS":
                failures.append(f"series_fixture_{name}: {r['failures']}")
        for gname, prof, samples in _negative_series_fixtures():
            r = evaluate_efsgate_series(samples, profile=prof, source=f"negative-series:{gname}")
            if r["verdict"] == "FAIL":
                neg_out[gname] = "CAUGHT"
                total_pass += 1
            else:
                neg_out[gname] = "MISSED"
                total_fail += 1
                failures.append(f"negative_series_{gname}: expected FAIL, got PASS")
        verdict = "PASS" if (total_fail == 0 and not failures) else "FAIL"
        return {
            "schema": SERIES_SCHEMA,
            "readonly": True,
            "mode": "offline-fixture:series-all",
            "sample_count": sample_count,
            "verdict": verdict,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "checks_passed": total_pass,
            "checks_failed": total_fail,
            "scenarios": scenarios_out,
            "negative_guards": neg_out,
            "failures": failures,
            "warnings": [],
        }

    if fixture_name == "serial-all":
        profiles_out: dict[str, Any] = {}
        neg_out = {}
        failures = []
        total_pass = 0
        total_fail = 0
        for name, (prof, log_txt) in _serial_fixtures().items():
            r = evaluate_efsgate_serial(log_txt, profile=prof, source=f"offline-fixture:{name}")
            profiles_out[name] = {
                "verdict": r["verdict"],
                "checks_passed": r["checks_passed"],
                "checks_failed": r["checks_failed"],
                "summary": r["summary"],
                "failures": r["failures"],
            }
            total_pass += r["checks_passed"]
            total_fail += r["checks_failed"]
            if r["verdict"] != "PASS":
                failures.append(f"serial_fixture_{name}: {r['failures']}")
        for gname, prof, log_txt in _negative_serial_fixtures():
            r = evaluate_efsgate_serial(log_txt, profile=prof, source=f"negative-serial:{gname}")
            if r["verdict"] == "FAIL":
                neg_out[gname] = "CAUGHT"
                total_pass += 1
            else:
                neg_out[gname] = "MISSED"
                total_fail += 1
                failures.append(f"negative_serial_{gname}: expected FAIL, got PASS")
        verdict = "PASS" if (total_fail == 0 and not failures) else "FAIL"
        return {
            "schema": SERIAL_SCHEMA,
            "readonly": True,
            "mode": "offline-fixture:serial-all",
            "verdict": verdict,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "checks_passed": total_pass,
            "checks_failed": total_fail,
            "profiles": profiles_out,
            "negative_guards": neg_out,
            "failures": failures,
            "warnings": [],
        }

    pos_map = _fixture_samples()
    if fixture_name != "all":
        if fixture_name not in pos_map:
            raise ValueError(f"Unknown offline fixture: {fixture_name!r}")
        prof, raw = pos_map[fixture_name]
        res = evaluate_efsgate(raw, profile=prof, source=f"offline-fixture:{fixture_name}")
        res["mode"] = f"offline-fixture:{fixture_name}"
        return res

    profiles_out = {}
    neg_out = {}
    failures = []
    total_pass = 0
    total_fail = 0

    for name, (prof, raw) in pos_map.items():
        r = evaluate_efsgate(raw, profile=prof, source=f"offline-fixture:{name}")
        profiles_out[name] = {
            "verdict": r["verdict"],
            "checks_passed": r["checks_passed"],
            "checks_failed": r["checks_failed"],
            "failures": r["failures"],
        }
        total_pass += r["checks_passed"]
        total_fail += r["checks_failed"]
        if r["verdict"] != "PASS":
            failures.append(f"positive_fixture_{name}: {r['failures']}")

    for gname, prof, raw in _negative_tamper_samples():
        r = evaluate_efsgate(raw, profile=prof, source=f"negative-fixture:{gname}")
        if r["verdict"] == "FAIL":
            neg_out[gname] = "CAUGHT"
            total_pass += 1
        else:
            neg_out[gname] = "MISSED"
            total_fail += 1
            failures.append(f"negative_guard_{gname}: expected FAIL, got PASS")

    forbidden_probes = (
        "kern.redwood.var_save",
        "kern.redwood.var_busy",
        "kern.redwood.ufs_native",
        "hw.nx789j_mpss_stop",
        "hw.nx789j_ipa_smoke",
        "kern.hakios_bb_efs.denied=0",
        "kern.hakios_bb_efs.status;rm -rf /",
        "kern.hakios_bb_efs.status > /dev/block/sdf",
    )
    ro_blocked = 0
    for bad in forbidden_probes:
        try:
            assert_readonly_sysctl(bad)
        except ValueError:
            ro_blocked += 1
            total_pass += 1
        else:
            total_fail += 1
            failures.append(f"readonly_guard_missed: {bad!r}")
    neg_out["com7_write_sysctl_refused"] = "CAUGHT" if ro_blocked == len(forbidden_probes) else "MISSED"

    forbidden_shell_probes = (
        READONLY_SHELL_PATH_EXPORT + "sysctl -w kern.hakios_bb_efs.denied=0",
        READONLY_SHELL_PATH_EXPORT + "sysctl -n kern.redwood.var_save",
        READONLY_SHELL_PATH_EXPORT + "sysctl -n kern.hakios_bb_efs.status; reboot",
        READONLY_SHELL_PATH_EXPORT + "sysctl -n kern.hakios_bb_efs.status > /tmp/out",
        READONLY_SHELL_PATH_EXPORT + "sysctl -n $(id)",
        READONLY_SHELL_PATH_EXPORT + "dd if=/dev/zero of=/dev/block/sdf bs=4096 count=1",
        "sysctl -n kern.hakios_bb_efs.status",
        READONLY_SHELL_PATH_EXPORT + "sysctl -n kern.hakios_bb_efs.status\nreboot",
    )
    shell_blocked = 0
    for bad_cmd in forbidden_shell_probes:
        try:
            assert_readonly_shell_cmd(bad_cmd)
        except ValueError:
            shell_blocked += 1
            total_pass += 1
        else:
            total_fail += 1
            failures.append(f"readonly_shell_guard_missed: {bad_cmd!r}")
    neg_out["com7_shell_fallback_write_refused"] = (
        "CAUGHT" if shell_blocked == len(forbidden_shell_probes) else "MISSED"
    )

    verdict = "PASS" if (total_fail == 0 and not failures) else "FAIL"
    return {
        "schema": VERIFY_SCHEMA,
        "readonly": True,
        "mode": "offline-fixture:all",
        "verdict": verdict,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "checks_passed": total_pass,
        "checks_failed": total_fail,
        "readonly_guard_checks": ro_blocked + shell_blocked,
        "profiles": profiles_out,
        "negative_guards": neg_out,
        "failures": failures,
        "warnings": [],
    }


def _extract_final_efs_status(obj: dict[str, Any]) -> dict[str, int] | None:
    """Extract the final EFS status dict from single-shot or time-series verdict payloads."""
    parsed = obj.get("parsed")
    if isinstance(parsed, dict) and isinstance(parsed.get("efs_status"), dict):
        return parsed["efs_status"]
    samples = obj.get("samples")
    if isinstance(samples, list) and samples:
        for item in reversed(samples):
            if isinstance(item, dict) and isinstance(item.get("efs_status"), dict):
                return item["efs_status"]
    return None


def _extract_ufs_discrete(obj: dict[str, Any]) -> dict[str, int]:
    parsed = obj.get("parsed")
    if isinstance(parsed, dict) and isinstance(parsed.get("ufs_discrete"), dict):
        return parsed["ufs_discrete"]
    return {}


def compare_efsgate_reports(
    base_obj: dict[str, Any],
    cand_obj: dict[str, Any],
    *,
    base_label: str = "base",
    cand_label: str = "cand",
) -> dict[str, Any]:
    """Strictly read-only cross-wave regression comparison (`schema="nx789j.efsgate.diff.v1"`)."""
    if not isinstance(base_obj, dict) or not isinstance(cand_obj, dict):
        raise ValueError("Both BASE_JSON and CAND_JSON must decode to JSON objects")

    base_schema = str(base_obj.get("schema") or "")
    cand_schema = str(cand_obj.get("schema") or "")
    allowed_schemas = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA}
    if base_schema not in allowed_schemas or cand_schema not in allowed_schemas:
        raise ValueError(f"Unsupported schemas for --compare: base={base_schema!r}, cand={cand_schema!r}")

    regressions: list[dict[str, str]] = []
    improvements: list[dict[str, str]] = []
    unchanged: list[str] = []
    checks: list[dict[str, Any]] = []

    def add_reg(code: str, severity: str, detail: str) -> None:
        regressions.append({"code": code, "severity": severity, "detail": detail})
        checks.append({"name": code, "pass": False, "detail": detail})

    def add_ok(code: str, detail: str, *, improved: bool = False) -> None:
        if improved:
            improvements.append({"code": code, "detail": detail})
        else:
            unchanged.append(f"{code}: {detail}")
        checks.append({"name": code, "pass": True, "detail": detail})

    # 1. Hard safety invariants (P0)
    cand_ro = bool(cand_obj.get("readonly", True))
    cand_pii = bool(cand_obj.get("zero_pii_ok", True))
    cand_lun5 = bool(cand_obj.get("lun5_touched", False))
    cand_slot_b = bool(cand_obj.get("boot_b_intact", True))

    if not cand_ro:
        add_reg("SAFETY_NON_READONLY", "P0", f"{cand_label} reported readonly=False")
    else:
        add_ok("safety_readonly", "readonly=True preserved")

    if not cand_pii:
        add_reg("SAFETY_PII_LEAK", "P0", f"{cand_label} violated zero_pii_ok (PII leak detected)")
    else:
        add_ok("safety_zero_pii", "zero_pii_ok=True preserved")

    if cand_lun5:
        add_reg("SAFETY_LUN5_BREACH", "P0", f"{cand_label} reported lun5_touched=True (physical LUN 5 write/tamper breach)")
    else:
        add_ok("safety_zero_lun5", "lun5_touched=False preserved")

    if not cand_slot_b:
        add_reg("SAFETY_SLOT_B_BREACH", "P0", f"{cand_label} reported boot_b_intact=False (Slot B protection breach)")
    else:
        add_ok("safety_slot_b_intact", "boot_b_intact=True preserved")

    # 2. Verdict & assertion counts
    b_verdict = str(base_obj.get("verdict") or "FAIL").upper()
    c_verdict = str(cand_obj.get("verdict") or "FAIL").upper()
    b_pass = int(base_obj.get("checks_passed") or 0)
    c_pass = int(cand_obj.get("checks_passed") or 0)
    b_fail = int(base_obj.get("checks_failed") or 0)
    c_fail = int(cand_obj.get("checks_failed") or 0)

    if c_verdict != "PASS":
        add_reg("VERDICT_REGRESSION", "P0", f"verdict {b_verdict} -> {c_verdict}")
    elif b_verdict != "PASS" and c_verdict == "PASS":
        add_ok("verdict_recovered", f"verdict {b_verdict} -> {c_verdict}", improved=True)
    else:
        add_ok("verdict_pass", f"verdict {b_verdict} -> {c_verdict}")

    if c_fail > b_fail:
        add_reg("CHECKS_FAIL_INCREASE", "P1", f"checks_failed {b_fail} -> {c_fail}")
    elif c_pass < b_pass:
        add_reg("CHECKS_SHRINK", "P1", f"checks_passed shrunk {b_pass} -> {c_pass}")
    elif c_pass > b_pass or c_fail < b_fail:
        add_ok("checks_expanded", f"checks {b_pass}/{b_fail} -> {c_pass}/{c_fail}", improved=True)
    else:
        add_ok("checks_stable", f"checks {b_pass}/{b_fail} unchanged")

    # 3. Negative tamper guards continuity (when present in base or cand)
    b_neg = base_obj.get("negative_guards") if isinstance(base_obj.get("negative_guards"), dict) else {}
    c_neg = cand_obj.get("negative_guards") if isinstance(cand_obj.get("negative_guards"), dict) else {}
    if b_neg or c_neg:
        missed = [k for k, v in c_neg.items() if v != "CAUGHT"]
        dropped = [k for k, v in b_neg.items() if v == "CAUGHT" and k not in c_neg]
        if missed or dropped:
            add_reg("NEGATIVE_GUARD_MISSED", "P0", f"missed={missed} dropped={dropped}")
        elif len(c_neg) > len(b_neg):
            add_ok("negative_guards_expanded", f"CAUGHT {len(b_neg)} -> {len(c_neg)}", improved=True)
        else:
            add_ok("negative_guards_intact", f"CAUGHT {len(c_neg)}/{len(c_neg)}")

    # 4. EFS shadow / SSR rollback / atomic iovec / FSG-RO metrics diff
    b_st = _extract_final_efs_status(base_obj)
    c_st = _extract_final_efs_status(cand_obj)
    metrics_delta: dict[str, Any] = {
        "checks_passed_delta": c_pass - b_pass,
        "checks_failed_delta": c_fail - b_fail,
    }
    c_prof = str(cand_obj.get("profile") or "")

    if b_st is not None and c_st is not None:
        for k in ("epoch", "tamper", "fsg_ro", "denied", "v_ok", "v_fail", "rb_ok", "rb_err", "iov_rej", "fsg_blk", "rd", "wr"):
            metrics_delta[f"{k}_delta"] = int(c_st.get(k, 0)) - int(b_st.get(k, 0))

        if c_st.get("tamper", 0) > b_st.get("tamper", 0) or c_st.get("tamper", 0) != 0:
            add_reg("TAMPER_LATCHED_NEW", "P0", f"tamper_latched {b_st.get('tamper', 0)} -> {c_st.get('tamper', 0)}")
        if c_st.get("v_fail", 0) > b_st.get("v_fail", 0) or c_st.get("v_fail", 0) != 0:
            add_reg("VERIFY_FAIL_INCREASE", "P0", f"verify_fail {b_st.get('v_fail', 0)} -> {c_st.get('v_fail', 0)}")
        if c_st.get("rb_err", 0) > b_st.get("rb_err", 0) or c_st.get("rb_err", 0) != 0:
            add_reg("SSR_ROLLBACK_ERR_INCREASE", "P0", f"rollback_errs {b_st.get('rb_err', 0)} -> {c_st.get('rb_err', 0)}")
        if c_prof != "gate-refusal-audited" and c_st.get("denied", 0) > b_st.get("denied", 0):
            add_reg("DENIED_INCREASE", "P0", f"denied write attempts {b_st.get('denied', 0)} -> {c_st.get('denied', 0)}")

        # Atomic iovec regression: non-FSG-RO iovec rejects grew (indicates OOB/NULL/malformed iovec regression)
        b_non_fsg_iov = max(0, int(b_st.get("iov_rej", 0)) - int(b_st.get("fsg_blk", 0)))
        c_non_fsg_iov = max(0, int(c_st.get("iov_rej", 0)) - int(c_st.get("fsg_blk", 0)))
        metrics_delta["non_fsg_iovec_rej_delta"] = c_non_fsg_iov - b_non_fsg_iov
        if c_non_fsg_iov > b_non_fsg_iov:
            add_reg("IOVEC_REGRESSION", "P1", f"non-FSG atomic iovec rejects {b_non_fsg_iov} -> {c_non_fsg_iov}")
        else:
            add_ok("atomic_iovec_stable", f"non-FSG iovec rejects {b_non_fsg_iov} -> {c_non_fsg_iov}")

        # Golden FSG read-only protection must not regress from armed (1) to disarmed (0)
        if b_st.get("fsg_ro", 0) == 1 and c_st.get("fsg_ro", 0) == 0:
            add_reg("FSG_RO_DISABLED", "P1", "fsg_ro guard regressed 1 -> 0")
        elif b_st.get("fsg_ro", 0) == 0 and c_st.get("fsg_ro", 0) == 1:
            add_ok("fsg_ro_hardened", "fsg_ro guard enabled 0 -> 1", improved=True)

        if b_st.get("rd", 0) == 0 and c_st.get("rd", 0) > 0 and c_st.get("tamper", 0) == 0 and c_st.get("v_fail", 0) == 0:
            add_ok("shadow_reads_active", f"RAM shadow reads unlocked 0 -> {c_st.get('rd', 0)}", improved=True)

        if c_st.get("v_ok", 0) > b_st.get("v_ok", 0) and c_st.get("v_fail", 0) == 0:
            add_ok("verify_ok_increased", f"verify_ok {b_st.get('v_ok', 0)} -> {c_st.get('v_ok', 0)}", improved=True)

    # 5. UFS discrete telemetry diff
    b_ufs = _extract_ufs_discrete(base_obj)
    c_ufs = _extract_ufs_discrete(cand_obj)
    for uk in ("ufs_write_errors", "ufs_var_errors"):
        bv = int(b_ufs.get(uk, 0))
        cv = int(c_ufs.get(uk, 0))
        if uk in b_ufs or uk in c_ufs:
            metrics_delta[f"{uk}_delta"] = cv - bv
        if cv > bv or cv != 0:
            add_reg("UFS_WRITE_ERR_INCREASE", "P0", f"{uk} {bv} -> {cv}")

    # 6. COM6 Serial milestone & cross-layer QRTR/RMTFS regression diff
    if base_schema == SERIAL_SCHEMA and cand_schema == SERIAL_SCHEMA:
        b_sm = base_obj.get("summary") or {}
        c_sm = cand_obj.get("summary") or {}
        b_qrtr = int(b_sm.get("qrtr_rmtfs_reclaim_count") or 0)
        c_qrtr = int(c_sm.get("qrtr_rmtfs_reclaim_count") or 0)
        b_rmts = int(b_sm.get("rmts_iovec_fatal_count") or 0)
        c_rmts = int(c_sm.get("rmts_iovec_fatal_count") or 0)
        metrics_delta["qrtr_rmtfs_reclaim_delta"] = c_qrtr - b_qrtr
        metrics_delta["rmts_iovec_fatal_delta"] = c_rmts - b_rmts
        if c_sm.get("snapshot_parts") != 4:
            add_reg("SERIAL_SNAPSHOT_LOST", "P0", f"snapshot_parts={c_sm.get('snapshot_parts')}")
        if int(c_sm.get("verify_clean_count") or 0) < 1:
            add_reg("SERIAL_VERIFY_CLEAN_LOST", "P0", f"verify_clean_count={c_sm.get('verify_clean_count')}")
        if int(c_sm.get("denied_count") or 0) > int(b_sm.get("denied_count") or 0):
            add_reg("SERIAL_DENIED_INCREASE", "P0", f"denied_count {b_sm.get('denied_count')} -> {c_sm.get('denied_count')}")
        if int(c_sm.get("tamper_count") or 0) > int(b_sm.get("tamper_count") or 0):
            add_reg("SERIAL_TAMPER_INCREASE", "P0", f"tamper_count {b_sm.get('tamper_count')} -> {c_sm.get('tamper_count')}")
        if c_qrtr > b_qrtr or c_qrtr != 0:
            add_reg("SERIAL_QRTR_RMTFS_RECLAIM_NEW", "P0", f"qrtr_rmtfs_reclaim_count {b_qrtr} -> {c_qrtr}")
        if c_rmts > b_rmts or c_rmts != 0:
            add_reg("SERIAL_RMTS_IOVEC_FATAL_NEW", "P0", f"rmts_iovec_fatal_count {b_rmts} -> {c_rmts}")
        if (b_qrtr > 0 or b_rmts > 0) and c_qrtr == 0 and c_rmts == 0:
            add_ok(
                "serial_qrtr_rmtfs_recovered",
                f"qrtr_reclaim {b_qrtr}->0, rmts_fatal {b_rmts}->0",
                improved=True,
            )

    has_regression = len(regressions) > 0
    verdict = "REGRESSION" if has_regression else ("IMPROVED" if improvements else "NO_REGRESSION")
    c_chk_pass = sum(1 for c in checks if c["pass"])
    c_chk_fail = len(checks) - c_chk_pass
    failures = [f"{r['code']}({r['severity']}): {r['detail']}" for r in regressions]

    return {
        "schema": DIFF_SCHEMA,
        "readonly": True,
        "mode": "compare",
        "base": {
            "label": base_label,
            "schema": base_schema,
            "verdict": b_verdict,
            "checks_passed": b_pass,
            "checks_failed": b_fail,
        },
        "candidate": {
            "label": cand_label,
            "schema": cand_schema,
            "verdict": c_verdict,
            "checks_passed": c_pass,
            "checks_failed": c_fail,
        },
        "verdict": verdict,
        "has_regression": has_regression,
        "zero_pii_ok": cand_pii,
        "lun5_touched": cand_lun5 or any(r["code"] in ("SAFETY_LUN5_BREACH", "TAMPER_LATCHED_NEW", "VERIFY_FAIL_INCREASE") for r in regressions),
        "boot_b_intact": cand_slot_b,
        "checks_passed": c_chk_pass,
        "checks_failed": c_chk_fail,
        "metrics_delta": metrics_delta,
        "regressions": regressions,
        "improvements": improvements,
        "unchanged": unchanged,
        "failures": failures,
        "warnings": [],
        "checks": checks,
    }


def _run_diff_all_fixtures() -> dict[str, Any]:
    """Deterministic offline CI suite for --compare (`--offline-fixture diff-all`)."""
    pos_map = _fixture_samples()
    base_clean = evaluate_efsgate(pos_map["boot-clean"][1], profile="boot-clean", source="base:boot-clean")
    cand_same = evaluate_efsgate(pos_map["boot-clean"][1], profile="boot-clean", source="cand:boot-clean")
    cand_ssr = evaluate_efsgate(pos_map["ssr-recovered"][1], profile="ssr-recovered", source="cand:ssr-recovered")
    # Clean SSR snapshot with matching discrete keys, fsg_ro hardened (0->1), verify_ok (1->3), 0 non-FSG iovec rejects
    ssr_zero_iov = "\n".join([
        "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=2 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=3 v_fail=0 rb=2/0 iov_rej=0 fsg_blk=0 rd=88 wr=14",
        "kern.hakios_bb_efs.enabled: 1",
        "kern.hakios_bb_efs.ready: 1",
        "kern.hakios_bb_efs.denied: 0",
        "kern.hakios_bb_efs.verify_ok: 3",
        "kern.hakios_bb_efs.verify_fail: 0",
        "kern.hakios_bb_efs.tamper_latched: 0",
        "kern.hakios_bb_efs.dirty_mask: 0",
        "kern.hakios_bb_efs.epoch: 2",
        "kern.hakios_bb_efs.rollbacks: 2",
        "kern.hakios_bb_efs.rollback_errs: 0",
        "kern.redwood.ufs_write_refused: 0",
        "kern.redwood.ufs_write_errors: 0",
        "kern.redwood.ufs_var_ready: 1",
        "kern.redwood.ufs_var_errors: 0",
    ])
    cand_fsg_improved = evaluate_efsgate(ssr_zero_iov, profile="ssr-recovered", source="cand:ssr-fsg-ro")

    ser_map = _series_fixtures()
    base_ser = evaluate_efsgate_series(ser_map["series-clean-soak"][1], profile="clean-soak", source="base:series")
    cand_ser = evaluate_efsgate_series(
        ser_map["series-fsg-ro-soak"][1] + [
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=2 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=4 v_fail=0 rb=2/0 iov_rej=3 fsg_blk=3 rd=28 wr=5\n"
        ],
        profile="fsg-ro-soak",
        source="cand:series",
    )

    ser_log_pos = _serial_fixtures()
    ser_log_neg = {name: (prof, txt) for name, prof, txt in _negative_serial_fixtures()}
    base_w6_serial = evaluate_efsgate_serial(
        ser_log_neg["serial_v58_wave6_qrtr_reclaim"][1],
        profile="clean-boot",
        source="base:v58-wave6-com6",
    )
    cand_w7_serial = evaluate_efsgate_serial(
        ser_log_pos["serial-v58-wave7-ssr-clean"][1],
        profile="ssr-recovered",
        source="cand:v58-wave7-com6",
    )
    cand_rmts_only = evaluate_efsgate_serial(
        ser_log_neg["serial_rmts_read_iovec_fatal"][1],
        profile="clean-boot",
        source="cand:rmts-fatal-com6",
    )

    base_live_w6 = evaluate_efsgate(pos_map["v58-wave6-live-com7"][1], profile="boot-clean", source="base:v58-wave6-live")
    cand_live_w7 = evaluate_efsgate(pos_map["v58-wave7-live-com7"][1], profile="boot-clean", source="cand:v58-wave7-live")

    pos_cases = (
        ("diff-unchanged-clean", base_clean, cand_same, "NO_REGRESSION"),
        ("diff-improved-fsg-ro", base_clean, cand_fsg_improved, "IMPROVED"),
        ("diff-series-improved", base_ser, cand_ser, "IMPROVED"),
        ("diff-serial-w6-to-w7-recovered", base_w6_serial, cand_w7_serial, "IMPROVED"),
        ("diff-live-v58-w6-to-w7", base_live_w6, cand_live_w7, "IMPROVED"),
    )

    # 10 negative regression cases (each MUST trigger has_regression=True and specific code)
    cand_tamper = evaluate_efsgate(
        "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=1 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=1/0 iov_rej=0 fsg_blk=0 rd=4 wr=0\n",
        profile="boot-clean", source="cand:tamper",
    )
    syn_iccid = "89" + "860123456789012345"
    cand_pii = evaluate_efsgate(
        f"kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0\n# iccid={syn_iccid}\n",
        profile="boot-clean", source="cand:pii",
    )
    cand_slot_b = dict(cand_same)
    cand_slot_b["boot_b_intact"] = False
    cand_rb_err = evaluate_efsgate(
        "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=1/1 iov_rej=0 fsg_blk=0 rd=4 wr=2\n",
        profile="ssr-recovered", source="cand:rb_err",
    )
    cand_denied = evaluate_efsgate(
        "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=1 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0\n",
        profile="boot-clean", source="cand:denied",
    )
    cand_fsg_dropped = evaluate_efsgate(
        "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=2 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=3 v_fail=0 rb=2/0 iov_rej=0 fsg_blk=0 rd=88 wr=14\n",
        profile="ssr-recovered", source="cand:fsg_dropped",
    )
    cand_shrunk = dict(cand_same)
    cand_shrunk["checks_passed"] = max(0, int(cand_same["checks_passed"]) - 3)

    neg_cases = (
        ("diff_reg_lun5_tamper", base_clean, cand_tamper, "SAFETY_LUN5_BREACH"),
        ("diff_reg_pii_leak", base_clean, cand_pii, "SAFETY_PII_LEAK"),
        ("diff_reg_slot_b_breach", base_clean, cand_slot_b, "SAFETY_SLOT_B_BREACH"),
        ("diff_reg_ssr_rollback_err", base_clean, cand_rb_err, "SSR_ROLLBACK_ERR_INCREASE"),
        ("diff_reg_iovec_corruption", base_clean, cand_ssr, "IOVEC_REGRESSION"),
        ("diff_reg_denied_spike", base_clean, cand_denied, "DENIED_INCREASE"),
        ("diff_reg_fsg_ro_dropped", cand_fsg_improved, cand_fsg_dropped, "FSG_RO_DISABLED"),
        ("diff_reg_checks_shrunk", base_clean, cand_shrunk, "CHECKS_SHRINK"),
        ("diff_reg_serial_qrtr_reclaim", cand_w7_serial, base_w6_serial, "SERIAL_QRTR_RMTFS_RECLAIM_NEW"),
        ("diff_reg_serial_rmts_fatal", cand_w7_serial, cand_rmts_only, "SERIAL_RMTS_IOVEC_FATAL_NEW"),
    )

    scenarios_out: dict[str, Any] = {}
    neg_out: dict[str, str] = {}
    failures: list[str] = []
    total_pass = 0
    total_fail = 0

    for name, b_obj, c_obj, exp_v in pos_cases:
        d = compare_efsgate_reports(b_obj, c_obj, base_label=f"{name}:base", cand_label=f"{name}:cand")
        ok = (not d["has_regression"]) and d["verdict"] == exp_v
        scenarios_out[name] = {
            "verdict": "PASS" if ok else "FAIL",
            "diff_verdict": d["verdict"],
            "checks_passed": d["checks_passed"],
            "checks_failed": d["checks_failed"],
            "failures": d["failures"],
        }
        if ok:
            total_pass += d["checks_passed"]
        else:
            total_fail += max(1, d["checks_failed"])
            failures.append(f"diff_pos_{name}: expected {exp_v}, got {d['verdict']} ({d['failures']})")

    for gname, b_obj, c_obj, exp_code in neg_cases:
        d = compare_efsgate_reports(b_obj, c_obj, base_label=f"{gname}:base", cand_label=f"{gname}:cand")
        codes = {r["code"] for r in d["regressions"]}
        if d["has_regression"] and exp_code in codes:
            neg_out[gname] = "CAUGHT"
            total_pass += 1
        else:
            neg_out[gname] = "MISSED"
            total_fail += 1
            failures.append(f"diff_neg_{gname}: expected {exp_code}, got {sorted(codes)}")

    verdict = "PASS" if (total_fail == 0 and not failures) else "FAIL"
    return {
        "schema": DIFF_SCHEMA,
        "readonly": True,
        "mode": "offline-fixture:diff-all",
        "verdict": verdict,
        "has_regression": verdict != "PASS",
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "checks_passed": total_pass,
        "checks_failed": total_fail,
        "scenarios": scenarios_out,
        "negative_guards": neg_out,
        "failures": failures,
        "warnings": [],
    }


def compute_efsgate_trend(
    entries: list[tuple[str, dict[str, Any]]],
) -> dict[str, Any]:
    """Strictly read-only multi-wave evolution trend engine (`schema="nx789j.efsgate.trend.v1"`)."""
    if len(entries) < 2:
        raise ValueError(f"--trend requires at least 2 wave verdict JSON files, got {len(entries)}")

    allowed_schemas = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA}
    waves: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    regressions: list[dict[str, str]] = []
    improvements: list[dict[str, str]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})

    for idx, (label, obj) in enumerate(entries):
        if not isinstance(obj, dict):
            raise ValueError(f"Trend input #{idx} ({label}) must be a JSON object")
        sch = str(obj.get("schema") or "")
        if sch not in allowed_schemas:
            raise ValueError(f"Unsupported schema in --trend ({label}): {sch!r}")
        st = _extract_final_efs_status(obj) or {}
        sm = obj.get("summary") if isinstance(obj.get("summary"), dict) else {}
        waves.append({
            "wave": label,
            "schema": sch,
            "verdict": str(obj.get("verdict") or "FAIL").upper(),
            "readonly": bool(obj.get("readonly", False)),
            "zero_pii_ok": bool(obj.get("zero_pii_ok", False)),
            "lun5_touched": bool(obj.get("lun5_touched", True)),
            "boot_b_intact": bool(obj.get("boot_b_intact", False)),
            "checks_passed": int(obj.get("checks_passed") or 0),
            "checks_failed": int(obj.get("checks_failed") or 0),
            "fsg_ro": int(st.get("fsg_ro", 0)) if st else 0,
            "v_ok": int(st.get("v_ok", 0)) if st else int(sm.get("verify_clean_count") or 0),
            "v_fail": int(st.get("v_fail", 0)) if st else int(sm.get("tamper_count") or 0),
            "rb_ok": int(st.get("rb_ok", 0)) if st else int(sm.get("rollback_ok_count") or 0),
            "rb_err": int(st.get("rb_err", 0)) if st else 0,
            "denied": int(st.get("denied", 0)) if st else int(sm.get("denied_count") or 0),
            "rd": int(st.get("rd", 0)) if st else 0,
            "wr": int(st.get("wr", 0)) if st else 0,
            "qrtr_reclaim": int(sm.get("qrtr_rmtfs_reclaim_count") or 0),
            "rmts_fatal": int(sm.get("rmts_iovec_fatal_count") or 0),
        })

    # 1. Cross-wave P0 safety invariants across EVERY wave in the ledger
    all_ro = all(w["readonly"] for w in waves)
    all_pii = all(w["zero_pii_ok"] for w in waves)
    any_lun5 = any(w["lun5_touched"] for w in waves)
    all_slot_b = all(w["boot_b_intact"] for w in waves)
    record("trend_all_readonly", all_ro, f"readonly={sum(1 for w in waves if w['readonly'])}/{len(waves)}")
    record("trend_all_zero_pii", all_pii, f"zero_pii={sum(1 for w in waves if w['zero_pii_ok'])}/{len(waves)}")
    record("trend_zero_lun5_touched", not any_lun5, f"lun5_touched_waves={sum(1 for w in waves if w['lun5_touched'])}")
    record("trend_all_boot_b_intact", all_slot_b, f"boot_b_intact={sum(1 for w in waves if w['boot_b_intact'])}/{len(waves)}")
    if not all_ro:
        regressions.append({"code": "SAFETY_NON_READONLY", "severity": "P0", "detail": "One or more waves not readonly"})
    if not all_pii:
        regressions.append({"code": "SAFETY_PII_LEAK", "severity": "P0", "detail": "PII detected in trend window"})
    if any_lun5:
        regressions.append({"code": "SAFETY_LUN5_BREACH", "severity": "P0", "detail": "Physical LUN 5 touch/tamper detected in trend"})
    if not all_slot_b:
        regressions.append({"code": "SAFETY_SLOT_B_BREACH", "severity": "P0", "detail": "Slot B protection breach in trend"})

    # 2. Pairwise consecutive cross-wave diffs
    transitions: list[dict[str, Any]] = []
    seen_reg_keys: set[tuple[str, str]] = {(r["code"], r["detail"]) for r in regressions}
    for i in range(1, len(entries)):
        b_lbl, b_obj = entries[i - 1]
        c_lbl, c_obj = entries[i]
        d = compare_efsgate_reports(b_obj, c_obj, base_label=b_lbl, cand_label=c_lbl)
        transitions.append({
            "from": b_lbl,
            "to": c_lbl,
            "verdict": d["verdict"],
            "has_regression": d["has_regression"],
            "regressions": [r["code"] for r in d["regressions"]],
            "improvements": [imp["code"] for imp in d["improvements"]],
        })
        record(
            f"transition_{i - 1}_to_{i}",
            not d["has_regression"],
            f"{b_lbl}->{c_lbl}: {d['verdict']} (reg={len(d['regressions'])}, imp={len(d['improvements'])})",
        )
        for r in d["regressions"]:
            rk = (r["code"], f"{b_lbl}->{c_lbl}: {r['detail']}")
            if rk not in seen_reg_keys:
                seen_reg_keys.add(rk)
                regressions.append({"code": r["code"], "severity": r["severity"], "detail": rk[1]})
        for imp in d["improvements"]:
            improvements.append({"code": imp["code"], "detail": f"{b_lbl}->{c_lbl}: {imp['detail']}"})

    latest_ok = waves[-1]["verdict"] in ("PASS", "NO_REGRESSION", "IMPROVED")
    record("trend_latest_wave_pass", latest_ok, f"latest={waves[-1]['wave']} verdict={waves[-1]['verdict']}")
    if not latest_ok and not any(r["code"] == "VERDICT_REGRESSION" for r in regressions):
        regressions.append({
            "code": "VERDICT_REGRESSION",
            "severity": "P0",
            "detail": f"Latest wave {waves[-1]['wave']} verdict={waves[-1]['verdict']}",
        })

    has_regression = len(regressions) > 0
    trend_status = "REGRESSED" if has_regression else ("IMPROVED" if improvements else "STABLE")
    verdict = "FAIL" if has_regression else "PASS"
    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    failures = [f"{r['code']}({r['severity']}): {r['detail']}" for r in regressions]

    return {
        "schema": TREND_SCHEMA,
        "readonly": True,
        "mode": "trend",
        "verdict": verdict,
        "overall_pass": not has_regression,
        "trend_status": trend_status,
        "has_regression": has_regression,
        "wave_count": len(waves),
        "zero_pii_ok": all_pii,
        "lun5_touched": any_lun5,
        "boot_b_intact": all_slot_b,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "regression_count": len(regressions),
        "improvement_count": len(improvements),
        "waves": waves,
        "transitions": transitions,
        "regressions": regressions,
        "improvements": improvements,
        "failures": failures,
        "warnings": [],
        "checks": checks,
    }


def render_trend_csv(result: dict[str, Any]) -> str:
    """Render RFC-4180 pure-LF CSV ledger for a `nx789j.efsgate.trend.v1` payload."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "wave", "schema", "verdict", "readonly", "zero_pii_ok", "lun5_touched", "boot_b_intact",
        "checks_passed", "checks_failed", "fsg_ro", "v_ok", "v_fail", "rb_ok", "rb_err",
        "denied", "rd", "wr", "qrtr_reclaim", "rmts_fatal",
    ])
    for w in result.get("waves") or []:
        writer.writerow([
            w.get("wave", ""), w.get("schema", ""), w.get("verdict", ""),
            w.get("readonly", False), w.get("zero_pii_ok", False),
            w.get("lun5_touched", False), w.get("boot_b_intact", True),
            w.get("checks_passed", 0), w.get("checks_failed", 0),
            w.get("fsg_ro", 0), w.get("v_ok", 0), w.get("v_fail", 0),
            w.get("rb_ok", 0), w.get("rb_err", 0), w.get("denied", 0),
            w.get("rd", 0), w.get("wr", 0), w.get("qrtr_reclaim", 0), w.get("rmts_fatal", 0),
        ])
    return buf.getvalue()


def _natural_wave_sort_key(label: str) -> tuple[tuple[int, Any], ...]:
    """Natural sort key so v58-wave6 < v58-wave7 < v58-wave8 < v58-wave10."""
    parts = re.split(r"(\d+)", label)
    out: list[tuple[int, Any]] = []
    for tok in parts:
        if not tok:
            continue
        if tok.isdigit():
            out.append((0, int(tok, 10)))
        else:
            out.append((1, tok.lower()))
    return tuple(out)


def _canonical_wave_label(raw_label: str, *, is_bundle_dir: bool = False) -> str:
    """Canonicalize wave label so `<wave>.json` and `<wave>/` or `<wave>_bundle/` map to one wave."""
    lbl = raw_label.strip()
    if is_bundle_dir:
        for suf in ("_bundle", "-bundle"):
            if lbl.lower().endswith(suf) and len(lbl) > len(suf):
                lbl = lbl[: -len(suf)]
                break
    return lbl


def load_trend_dir_with_meta(
    trend_dir: Path,
) -> tuple[list[tuple[str, dict[str, Any]]], dict[str, Any]]:
    """Strictly read-only natural wave-order discovery with dual-source dedup preferring verified signed bundles."""
    if not trend_dir.is_dir():
        raise ValueError(f"--trend-dir is not an existing directory: {trend_dir}")
    allowed_schemas = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA}
    integrity_gates = {
        "bundle_manifest_valid",
        "sha256sums_and_manifest_verified",
        "no_untracked_files_in_bundle",
        "pure_lf_all_text_artifacts",
        "html_zero_external_urls_and_scripts",
        "zero_pii_and_json_contract_readonly",
    }
    # canonical_label -> (priority, source_kind, path_name, obj)
    # priority: 3 = cryptographically verified signed bundle dir, 2 = unsigned dir/verdict.json, 1 = flat .json
    chosen: dict[str, tuple[int, str, str, dict[str, Any]]] = {}
    dedup_replaced: list[str] = []
    signed_verified = 0

    for child in sorted(trend_dir.iterdir(), key=lambda p: p.name):
        target: Path | None = None
        label = ""
        prio = 0
        kind = ""
        if child.is_file() and child.suffix.lower() == ".json":
            if child.name == "bundle_manifest.json":
                continue
            target = child
            label = _canonical_wave_label(child.stem, is_bundle_dir=False)
            prio = 1
            kind = "flat_json"
        elif child.is_dir():
            cand = child / "verdict.json"
            if not cand.is_file():
                continue
            has_sig = (child / "bundle_manifest.json").is_file() or (child / "SHA256SUMS.txt").is_file()
            if has_sig:
                vr = verify_efsgate_bundle(child, require_pass=False)
                bad_integrity = [
                    c["name"]
                    for c in vr.get("checks") or []
                    if c.get("name") in integrity_gates and not c.get("pass")
                ]
                if bad_integrity:
                    raise ValueError(
                        f"Tampered or corrupt signed bundle in --trend-dir ({child.name}): {','.join(bad_integrity)}"
                    )
                prio = 3
                kind = "signed_bundle"
            else:
                prio = 2
                kind = "bundle_dir_unsigned"
            target = cand
            label = _canonical_wave_label(child.name, is_bundle_dir=True)
        if target is None or not label:
            continue
        try:
            obj = json.loads(target.read_text(encoding="utf-8"))
        except Exception:
            if prio == 3:
                raise ValueError(f"Unreadable verdict.json inside signed bundle {child.name}")
            continue
        if not isinstance(obj, dict) or obj.get("schema") not in allowed_schemas:
            continue

        prev = chosen.get(label)
        if prev is None:
            chosen[label] = (prio, kind, child.name, obj)
        elif prio > prev[0]:
            dedup_replaced.append(f"{label}:{kind}_over_{prev[1]}")
            chosen[label] = (prio, kind, child.name, obj)
        else:
            dedup_replaced.append(f"{label}:{prev[1]}_kept_over_{kind}")

    ordered_labels = sorted(chosen.keys(), key=lambda lbl: (_natural_wave_sort_key(lbl), lbl))
    discovered: list[tuple[str, dict[str, Any]]] = []
    source_kinds: dict[str, str] = {}
    for lbl in ordered_labels:
        prio, kind, _pname, obj = chosen[lbl]
        if prio == 3:
            signed_verified += 1
        source_kinds[lbl] = kind
        discovered.append((lbl, obj))

    if len(discovered) < 2:
        raise ValueError(
            f"--trend-dir requires >=2 wave verdicts ({sorted(allowed_schemas)}), found {len(discovered)} in {trend_dir}"
        )
    meta = {
        "signed_bundles_verified": signed_verified,
        "dedup_replaced": sorted(dedup_replaced),
        "source_kinds": source_kinds,
    }
    return discovered, meta


def load_trend_dir_entries(trend_dir: Path) -> list[tuple[str, dict[str, Any]]]:
    """Strictly read-only natural wave-order discovery of wave verdict JSONs or signed bundle dirs."""
    entries, _meta = load_trend_dir_with_meta(trend_dir)
    return entries


def _run_trend_all_fixtures() -> dict[str, Any]:
    """Deterministic offline CI suite for multi-wave trends (`--offline-fixture trend-all`)."""
    pos_map = _fixture_samples()
    w6 = evaluate_efsgate(pos_map["v58-wave6-live-com7"][1], profile="boot-clean", source="v58-wave6")
    w7 = evaluate_efsgate(pos_map["v58-wave7-live-com7"][1], profile="boot-clean", source="v58-wave7")
    w8 = evaluate_efsgate(pos_map["v58-wave8-live-com7"][1], profile="boot-clean", source="v58-wave8")
    bc = evaluate_efsgate(pos_map["boot-clean"][1], profile="boot-clean", source="boot-clean")

    ser_pos = _serial_fixtures()
    ser_neg = {name: (prof, txt) for name, prof, txt in _negative_serial_fixtures()}
    sw6 = evaluate_efsgate_serial(ser_neg["serial_v58_wave6_qrtr_reclaim"][1], profile="clean-boot", source="com6-w6")
    sw7_boot = evaluate_efsgate_serial(ser_pos["serial-v58-wave7-live-boot"][1], profile="clean-boot", source="com6-w7-boot")
    sw7_ssr = evaluate_efsgate_serial(ser_pos["serial-v58-wave7-ssr-clean"][1], profile="ssr-recovered", source="com6-w7-ssr")
    sw8_boot = evaluate_efsgate_serial(ser_pos["serial-v58-wave8-live-boot"][1], profile="clean-boot", source="com6-w8-boot")

    pos_specs = (
        ("trend-live-w6-w7-w8", [("v58-wave6", w6), ("v58-wave7", w7), ("v58-wave8", w8)], "IMPROVED"),
        ("trend-stable-clean", [("w1", bc), ("w2", bc), ("w3", bc)], "STABLE"),
        (
            "trend-serial-w6-w7-w8-recovery",
            [("v58-w6-com6", sw6), ("v58-w7-boot", sw7_boot), ("v58-w7-ssr", sw7_ssr), ("v58-w8-boot", sw8_boot)],
            "IMPROVED",
        ),
    )

    bad_tamper = evaluate_efsgate(
        "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=1 fsg_ro=1 denied=0 v_ok=3 v_fail=0 rb=1/0 iov_rej=0 fsg_blk=0 rd=96 wr=4\n",
        profile="boot-clean", source="bad:tamper",
    )
    bad_fsg_drop = evaluate_efsgate(
        pos_map["v58-wave8-live-com7"][1].replace("fsg_ro=1", "fsg_ro=0"),
        profile="boot-clean", source="bad:fsg_drop",
    )
    syn_iccid = "89" + "860123456789012345"
    bad_pii = evaluate_efsgate(
        pos_map["v58-wave8-live-com7"][1] + f"\n# iccid={syn_iccid}\n",
        profile="boot-clean", source="bad:pii",
    )
    bad_rberr = evaluate_efsgate(
        "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=3 v_fail=0 rb=1/1 iov_rej=0 fsg_blk=0 rd=96 wr=4\n",
        profile="ssr-recovered", source="bad:rberr",
    )
    neg_specs = (
        ("trend_neg_lun5_tamper", [("v58-wave6", w6), ("v58-wave7", w7), ("v58-bad", bad_tamper)], "SAFETY_LUN5_BREACH"),
        ("trend_neg_fsg_ro_dropped", [("v58-wave6", w6), ("v58-wave7", w7), ("v58-bad", bad_fsg_drop)], "FSG_RO_DISABLED"),
        ("trend_neg_pii_leak", [("v58-wave6", w6), ("v58-wave7", w7), ("v58-bad", bad_pii)], "SAFETY_PII_LEAK"),
        ("trend_neg_ssr_rb_err", [("v58-wave6", w6), ("v58-wave7", w7), ("v58-bad", bad_rberr)], "SSR_ROLLBACK_ERR_INCREASE"),
        ("trend_neg_serial_qrtr_relapse", [("v58-w7-boot", sw7_boot), ("v58-w7-ssr", sw7_ssr), ("v58-relapse", sw6)], "SERIAL_QRTR_RMTFS_RECLAIM_NEW"),
    )

    scenarios_out: dict[str, Any] = {}
    neg_out: dict[str, str] = {}
    failures: list[str] = []
    total_pass = 0
    total_fail = 0
    preview_waves: list[dict[str, Any]] = []

    for name, entries, exp_status in pos_specs:
        tr = compute_efsgate_trend(entries)
        ok = (not tr["has_regression"]) and tr["trend_status"] == exp_status
        if name == "trend-live-w6-w7-w8":
            preview_waves = tr["waves"]
            h_txt = render_report_html(tr)
            m_txt = render_report_markdown(tr)
            c_txt = render_trend_csv(tr)
            render_ok = (
                "<svg" in h_txt and "<script" not in h_txt.lower()
                and "http://" not in h_txt.lower() and "https://" not in h_txt.lower()
                and "\r" not in h_txt and "\r" not in m_txt and "\r" not in c_txt
                and "v58-wave8," in c_txt and TREND_SCHEMA in m_txt
            )
            ok = ok and render_ok
            if not render_ok:
                failures.append("trend_render_html_md_csv_failed")
        scenarios_out[name] = {
            "verdict": "PASS" if ok else "FAIL",
            "trend_status": tr["trend_status"],
            "wave_count": tr["wave_count"],
            "checks_passed": tr["checks_passed"],
            "checks_failed": tr["checks_failed"],
            "failures": tr["failures"],
        }
        if ok:
            total_pass += tr["checks_passed"]
        else:
            total_fail += max(1, tr["checks_failed"])
            failures.append(f"trend_pos_{name}: expected {exp_status}, got {tr['trend_status']} ({tr['failures']})")

    for gname, entries, exp_code in neg_specs:
        tr = compute_efsgate_trend(entries)
        codes = {r["code"] for r in tr["regressions"]}
        if tr["has_regression"] and exp_code in codes:
            neg_out[gname] = "CAUGHT"
            total_pass += 1
        else:
            neg_out[gname] = "MISSED"
            total_fail += 1
            failures.append(f"trend_neg_{gname}: expected {exp_code}, got {sorted(codes)}")

    verdict = "PASS" if (total_fail == 0 and not failures) else "FAIL"
    return {
        "schema": TREND_SCHEMA,
        "readonly": True,
        "mode": "offline-fixture:trend-all",
        "verdict": verdict,
        "overall_pass": verdict == "PASS",
        "trend_status": "IMPROVED" if verdict == "PASS" else "REGRESSED",
        "has_regression": verdict != "PASS",
        "wave_count": len(preview_waves),
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "checks_passed": total_pass,
        "checks_failed": total_fail,
        "waves": preview_waves,
        "scenarios": scenarios_out,
        "negative_guards": neg_out,
        "failures": failures,
        "warnings": [],
    }


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _render_inline_svg(result: dict[str, Any]) -> str:
    """Render a zero-CDN, XSS-safe inline dark SVG matching single, series, serial, diff, or trend result."""
    schema = str(result.get("schema") or "")
    if schema == TREND_SCHEMA and isinstance(result.get("waves"), list) and result["waves"]:
        waves = result["waves"]
        w, h = 720, 200
        pad_l, pad_r, pad_t, pad_b = 54, 48, 30, 42
        plot_w = w - pad_l - pad_r
        plot_h = h - pad_t - pad_b
        n = len(waves)
        max_rd = max(1, max(int(item.get("rd") or 0) for item in waves))
        max_chk = max(1, max(int(item.get("checks_passed") or 0) for item in waves))
        pts_rd = []
        pts_chk = []
        dots = []
        for idx, item in enumerate(waves):
            x = pad_l + (plot_w * idx / max(1, n - 1))
            y_rd = pad_t + plot_h - (plot_h * int(item.get("rd") or 0) / max_rd)
            y_chk = pad_t + plot_h - (plot_h * int(item.get("checks_passed") or 0) / max_chk)
            pts_rd.append(f"{x:.1f},{y_rd:.1f}")
            pts_chk.append(f"{x:.1f},{y_chk:.1f}")
            fsg_col = "#22c55e" if int(item.get("fsg_ro") or 0) == 1 else "#f59e0b"
            dots.append(
                f'<circle cx="{x:.1f}" cy="{y_rd:.1f}" r="4.5" fill="{fsg_col}"/>'
                f'<text x="{x:.1f}" y="{h - 20}" text-anchor="middle" fill="#cbd5e1" font-size="10" font-family="monospace">'
                f'{_esc(str(item.get("wave", ""))[:14])}</text>'
            )
        return (
            f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" role="img" aria-label="EFS Gate Multi-Wave Trend">'
            f'<rect x="0" y="0" width="{w}" height="{h}" rx="8" fill="#0f172a"/>'
            f'<text x="16" y="18" fill="#cbd5e1" font-size="12" font-family="monospace">'
            f'NX789J EFS Gate Multi-Wave Trend ({n} waves, status={_esc(result.get("trend_status", "STABLE"))})</text>'
            f'<line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{w - pad_r}" y2="{pad_t + plot_h}" stroke="#334155"/>'
            f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{" ".join(pts_rd)}"/>'
            f'<polyline fill="none" stroke="#a78bfa" stroke-width="2" stroke-dasharray="4,3" points="{" ".join(pts_chk)}"/>'
            + "".join(dots)
            + f'<text x="{pad_l}" y="{h - 5}" fill="#38bdf8" font-size="10" font-family="monospace">shadow_reads (max={max_rd})</text>'
            f'<text x="{pad_l + 195}" y="{h - 5}" fill="#a78bfa" font-size="10" font-family="monospace">checks_passed (max={max_chk})</text>'
            f'<text x="{pad_l + 400}" y="{h - 5}" fill="#22c55e" font-size="10" font-family="monospace">dot: green=fsg_ro:1</text>'
            "</svg>"
        )

    if schema == DIFF_SCHEMA and isinstance(result.get("base"), dict) and isinstance(result.get("candidate"), dict):
        b = result["base"]
        c = result["candidate"]
        b_p = int(b.get("checks_passed") or 0)
        c_p = int(c.get("checks_passed") or 0)
        n_reg = len(result.get("regressions") or [])
        n_imp = len(result.get("improvements") or [])
        max_v = max(1, b_p, c_p)
        bw = int(round(360.0 * b_p / max_v))
        cw = int(round(360.0 * c_p / max_v))
        c_col = "#ef4444" if result.get("has_regression") else "#22c55e"
        return (
            '<svg viewBox="0 0 680 140" width="100%" height="140" role="img" aria-label="EFS Gate Cross-Wave Diff">'
            '<rect x="0" y="0" width="680" height="140" rx="8" fill="#0f172a"/>'
            f'<text x="16" y="20" fill="#cbd5e1" font-size="12" font-family="monospace">'
            f'Cross-Wave EFS Diff: {_esc(b.get("label"))} vs {_esc(c.get("label"))}</text>'
            f'<text x="16" y="54" fill="#94a3b8" font-size="11" font-family="monospace">Base Pass</text>'
            f'<rect x="110" y="40" width="360" height="18" rx="4" fill="#1e293b"/>'
            f'<rect x="110" y="40" width="{bw}" height="18" rx="4" fill="#38bdf8"/>'
            f'<text x="480" y="54" fill="#e2e8f0" font-size="11" font-family="monospace">{b_p} pass / {int(b.get("checks_failed") or 0)} fail</text>'
            f'<text x="16" y="84" fill="#94a3b8" font-size="11" font-family="monospace">Cand Pass</text>'
            f'<rect x="110" y="70" width="360" height="18" rx="4" fill="#1e293b"/>'
            f'<rect x="110" y="70" width="{cw}" height="18" rx="4" fill="{c_col}"/>'
            f'<text x="480" y="84" fill="#e2e8f0" font-size="11" font-family="monospace">{c_p} pass / {int(c.get("checks_failed") or 0)} fail</text>'
            f'<text x="16" y="118" fill="#{"f87171" if n_reg else "4ade80"}" font-size="11" font-family="monospace">'
            f'Regressions: {n_reg} | Improvements: {n_imp} | Zero-PII: {_esc(result.get("zero_pii_ok"))} | LUN5-Touched: {_esc(result.get("lun5_touched"))}</text>'
            "</svg>"
        )

    if schema == SERIES_SCHEMA and isinstance(result.get("samples"), list) and result["samples"]:
        pts = [s.get("efs_status") for s in result["samples"] if isinstance(s.get("efs_status"), dict)]
        if pts:
            w, h = 720, 220
            pad_l, pad_r, pad_t, pad_b = 48, 48, 28, 34
            plot_w = w - pad_l - pad_r
            plot_h = h - pad_t - pad_b
            n = len(pts)
            max_left = max(1, max(max(p["epoch"], p["rb_ok"], p["v_ok"]) for p in pts))
            max_right = max(1, max(max(p["wr"], p["fsg_blk"]) for p in pts))

            def poly(key: str, max_v: int) -> str:
                coords = []
                for i, p in enumerate(pts):
                    x = pad_l + (plot_w * i / max(1, n - 1))
                    y = pad_t + plot_h - (plot_h * p[key] / max_v)
                    coords.append(f"{x:.1f},{y:.1f}")
                return " ".join(coords)

            return (
                f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" role="img" '
                f'aria-label="EFS Gate Time-Series">'
                f'<rect x="0" y="0" width="{w}" height="{h}" rx="8" fill="#0f172a"/>'
                f'<text x="16" y="18" fill="#cbd5e1" font-size="12" font-family="monospace">'
                f'EFS Gate Time-Series ({n} samples): epoch / verify_ok / shadow_writes</text>'
                f'<line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{w - pad_r}" y2="{pad_t + plot_h}" stroke="#334155"/>'
                f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{poly("v_ok", max_left)}"/>'
                f'<polyline fill="none" stroke="#22c55e" stroke-width="2.5" points="{poly("epoch", max_left)}"/>'
                f'<polyline fill="none" stroke="#f59e0b" stroke-width="2" stroke-dasharray="5,3" points="{poly("wr", max_right)}"/>'
                f'<text x="{pad_l}" y="{h - 10}" fill="#38bdf8" font-size="11" font-family="monospace">verify_ok (max={max_left})</text>'
                f'<text x="{pad_l + 170}" y="{h - 10}" fill="#22c55e" font-size="11" font-family="monospace">epoch/rollbacks</text>'
                f'<text x="{pad_l + 320}" y="{h - 10}" fill="#f59e0b" font-size="11" font-family="monospace">shadow_writes (max={max_right})</text>'
                f'</svg>'
            )

    if schema == SERIAL_SCHEMA:
        sm = result.get("summary") or {}
        stages = [
            ("Loader Gate", bool(sm.get("loader_gate_seen")), "#38bdf8"),
            ("LUN5 RO Snap", sm.get("snapshot_parts") == 4, "#22c55e"),
            ("RMTFS/QRTR", int(sm.get("qrtr_rmtfs_reclaim_count") or 0) == 0 and int(sm.get("rmts_iovec_fatal_count") or 0) == 0, "#22c55e"),
            ("Verify Clean", int(sm.get("verify_clean_count") or 0) >= 1, "#22c55e"),
            ("Zero Tamper", int(sm.get("tamper_count") or 0) == 0 and int(sm.get("denied_count") or 0) == 0, "#22c55e"),
        ]
        nodes = []
        for idx, (label, ok, col) in enumerate(stages):
            cx = 72 + idx * 144
            fill = col if ok else "#ef4444"
            nodes.append(
                f'<circle cx="{cx}" cy="62" r="16" fill="{fill}"/>'
                f'<text x="{cx}" y="66" text-anchor="middle" fill="#0f172a" font-size="11" font-weight="bold" font-family="monospace">'
                f'{"OK" if ok else "!!"}</text>'
                f'<text x="{cx}" y="98" text-anchor="middle" fill="#e2e8f0" font-size="11" font-family="monospace">{_esc(label)}</text>'
            )
        return (
            '<svg viewBox="0 0 720 120" width="100%" height="120" role="img" aria-label="COM6 EFS Serial Timeline">'
            '<rect x="0" y="0" width="720" height="120" rx="8" fill="#0f172a"/>'
            '<text x="16" y="20" fill="#cbd5e1" font-size="12" font-family="monospace">COM6 EFS Gate + RMTFS/QRTR Lifecycle Milestones (RO)</text>'
            '<line x1="72" y1="62" x2="648" y2="62" stroke="#334155" stroke-width="3"/>'
            + "".join(nodes)
            + "</svg>"
        )

    # Single-shot / offline-fixture 4-pillar safety bar SVG
    c_pass = int(result.get("checks_passed") or 0)
    c_fail = int(result.get("checks_failed") or 0)
    tot = max(1, c_pass + c_fail)
    pct = int(round(100.0 * c_pass / tot))
    bars = [
        ("Zero-PII", 100 if result.get("zero_pii_ok") else 0),
        ("Zero-LUN5", 100 if not result.get("lun5_touched") else 0),
        ("ReadOnly", 100 if result.get("readonly") else 0),
        ("Pass Rate", pct),
    ]
    rows = []
    for idx, (lbl, val) in enumerate(bars):
        y = 32 + idx * 24
        bw = int(round(4.6 * val))
        col = "#22c55e" if val == 100 else ("#f59e0b" if val >= 50 else "#ef4444")
        rows.append(
            f'<text x="16" y="{y + 13}" fill="#cbd5e1" font-size="11" font-family="monospace">{_esc(lbl)}</text>'
            f'<rect x="110" y="{y}" width="460" height="16" rx="4" fill="#1e293b"/>'
            f'<rect x="110" y="{y}" width="{bw}" height="16" rx="4" fill="{col}"/>'
            f'<text x="582" y="{y + 13}" fill="#e2e8f0" font-size="11" font-family="monospace">{val}%</text>'
        )
    return (
        '<svg viewBox="0 0 660 138" width="100%" height="138" role="img" aria-label="EFS Gate Safety Pillars">'
        '<rect x="0" y="0" width="660" height="138" rx="8" fill="#0f172a"/>'
        '<text x="16" y="18" fill="#cbd5e1" font-size="12" font-family="monospace">NX789J EFS Gate Safety Pillars (RO)</text>'
        + "".join(rows)
        + "</svg>"
    )


def render_report_html(result: dict[str, Any]) -> str:
    """Render a self-contained zero-CDN, XSS-safe offline HTML5 diagnostic dashboard (pure LF)."""
    verdict = str(result.get("verdict") or "FAIL")
    badge_bg = "#166534" if verdict in ("PASS", "NO_REGRESSION", "IMPROVED") else "#991b1b"
    svg = _render_inline_svg(result)

    rows_html: list[str] = []
    if isinstance(result.get("checks"), list) and result["checks"]:
        for c in result["checks"]:
            ok = bool(c.get("pass"))
            st_lbl = "PASS" if ok else "FAIL"
            col = "#4ade80" if ok else "#f87171"
            rows_html.append(
                f"<tr><td>{_esc(c.get('name', ''))}</td>"
                f"<td style='color:{col};font-weight:bold'>{st_lbl}</td>"
                f"<td>{_esc(c.get('detail', ''))}</td></tr>"
            )
    else:
        for group_key in ("profiles", "scenarios"):
            grp = result.get(group_key)
            if isinstance(grp, dict):
                for k, v in grp.items():
                    vdict = v if isinstance(v, dict) else {}
                    ok = vdict.get("verdict") == "PASS"
                    col = "#4ade80" if ok else "#f87171"
                    rows_html.append(
                        f"<tr><td>{_esc(k)}</td>"
                        f"<td style='color:{col};font-weight:bold'>{_esc(vdict.get('verdict', ''))}</td>"
                        f"<td>pass={_esc(vdict.get('checks_passed', 0))} fail={_esc(vdict.get('checks_failed', 0))}</td></tr>"
                    )

    neg_html = ""
    neg = result.get("negative_guards")
    if isinstance(neg, dict) and neg:
        neg_rows = []
        for k, v in neg.items():
            col = "#4ade80" if v == "CAUGHT" else "#f87171"
            neg_rows.append(
                f"<tr><td>{_esc(k)}</td><td style='color:{col};font-weight:bold'>{_esc(v)}</td></tr>"
            )
        neg_html = (
            "<h2>Negative Tamper Guards</h2>"
            "<table><thead><tr><th>Guard</th><th>Outcome</th></tr></thead><tbody>"
            + "".join(neg_rows)
            + "</tbody></table>"
        )

    fail_html = ""
    fails = result.get("failures")
    if isinstance(fails, list) and fails:
        items = "".join(f"<li>{_esc(f)}</li>" for f in fails)
        fail_html = f"<h2>Failures</h2><ul class='fail-list'>{items}</ul>"

    return (
        "<!DOCTYPE html>\n"
        "<html lang='en'><head><meta charset='utf-8'/>"
        "<title>NX789J EFS Gate Diagnostic Report</title>"
        "<style>"
        "body{font-family:ui-monospace,Consolas,monospace;background:#020617;color:#e2e8f0;margin:24px;}"
        ".hdr{display:flex;align-items:center;gap:14px;margin-bottom:16px;}"
        f".badge{{background:{badge_bg};color:#fff;padding:4px 12px;border-radius:6px;font-weight:bold;}}"
        ".meta{color:#94a3b8;font-size:13px;margin-bottom:16px;}"
        "table{border-collapse:collapse;width:100%;margin-top:10px;margin-bottom:20px;}"
        "th,td{border:1px solid #1e293b;padding:6px 10px;text-align:left;font-size:12px;}"
        "th{background:#0f172a;color:#93c5fd;}"
        ".fail-list{color:#fca5a5;font-size:12px;}"
        "</style></head><body>\n"
        f"<div class='hdr'><span class='badge'>{_esc(verdict)}</span>"
        f"<h1>NX789J EFS Gate / LUN 5 Protection Report</h1></div>\n"
        f"<div class='meta'>schema={_esc(result.get('schema'))} | mode={_esc(result.get('mode'))} | "
        f"readonly={_esc(result.get('readonly'))} | zero_pii_ok={_esc(result.get('zero_pii_ok'))} | "
        f"lun5_touched={_esc(result.get('lun5_touched'))} | "
        f"checks={_esc(result.get('checks_passed'))} pass / {_esc(result.get('checks_failed'))} fail</div>\n"
        f"{svg}\n"
        f"{fail_html}\n"
        "<h2>Verification Checks</h2>\n"
        "<table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>"
        + "".join(rows_html)
        + "</tbody></table>\n"
        f"{neg_html}\n"
        "</body></html>\n"
    )


def render_report_markdown(result: dict[str, Any]) -> str:
    """Render concise GFM Markdown diagnostic report (pure LF)."""
    lines = [
        "# NX789J EFS Gate / LUN 5 Protection Report",
        "",
        f"- **Verdict**: `{result.get('verdict')}` | **Schema**: `{result.get('schema')}` | **Mode**: `{result.get('mode')}`",
        f"- **Safety Invariants**: `readonly={result.get('readonly')}`, `zero_pii_ok={result.get('zero_pii_ok')}`, `lun5_touched={result.get('lun5_touched')}`, `boot_b_intact={result.get('boot_b_intact')}`",
        f"- **Assertions**: `{result.get('checks_passed')} PASS / {result.get('checks_failed')} FAIL`",
        "",
    ]
    if isinstance(result.get("failures"), list) and result["failures"]:
        lines.append("## Failures")
        for f in result["failures"]:
            lines.append(f"- `{f}`")
        lines.append("")
    if isinstance(result.get("waves"), list) and result["waves"]:
        lines.extend([
            "## Multi-Wave Evolution Ledger",
            "| Wave | Verdict | Checks | fsg_ro | v_ok | rd | wr | LUN5 | Zero-PII |",
            "| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ])
        for w in result["waves"]:
            lines.append(
                f"| `{w.get('wave')}` | **{w.get('verdict')}** | `{w.get('checks_passed')}/{w.get('checks_failed')}` | "
                f"`{w.get('fsg_ro')}` | `{w.get('v_ok')}` | `{w.get('rd')}` | `{w.get('wr')}` | "
                f"`{w.get('lun5_touched')}` | `{w.get('zero_pii_ok')}` |"
            )
        lines.append("")
    if isinstance(result.get("checks"), list) and result["checks"]:
        lines.extend(["## Checks", "| Check | Status | Detail |", "| --- | :---: | --- |"])
        for c in result["checks"]:
            st = "PASS" if c.get("pass") else "FAIL"
            lines.append(f"| `{c.get('name')}` | **{st}** | `{c.get('detail')}` |")
        lines.append("")
    neg = result.get("negative_guards")
    if isinstance(neg, dict) and neg:
        lines.extend(["## Negative Tamper Guards", "| Guard | Outcome |", "| --- | :---: |"])
        for k, v in neg.items():
            lines.append(f"| `{k}` | **{v}** |")
        lines.append("")
    return "\n".join(lines)


def _write_lf_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.replace("\r\n", "\n").replace("\r", "\n"), encoding="utf-8", newline="\n")


def _write_json_out(path: Path, payload: dict[str, Any]) -> None:
    _write_lf_text(path, json.dumps(payload, indent=2) + "\n")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _verify_sha256sums_file(bundle_dir: Path) -> tuple[bool, list[str], set[str]]:
    """Strictly verify SHA256SUMS.txt (`<64-hex>  <rel_posix>`) against files under bundle_dir."""
    sums_path = bundle_dir / "SHA256SUMS.txt"
    if not sums_path.is_file():
        return False, ["SHA256SUMS_MISSING"], set()
    errs: list[str] = []
    listed: set[str] = set()
    root_res = bundle_dir.resolve()
    raw_lines = sums_path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not raw_lines:
        return False, ["SHA256SUMS_EMPTY"], set()
    for lineno, ln in enumerate(raw_lines, 1):
        m = re.fullmatch(r"([0-9a-f]{64})  ([^\r\n]+)", ln)
        if not m:
            errs.append(f"BAD_LINE:L{lineno}")
            continue
        exp_hex, rel = m.group(1), m.group(2)
        if rel.startswith("/") or "\\" in rel or ".." in Path(rel).parts:
            errs.append(f"PATH_TRAVERSAL:{rel}")
            continue
        if rel in listed:
            errs.append(f"DUPLICATE:{rel}")
            continue
        listed.add(rel)
        fp = (bundle_dir / rel).resolve()
        try:
            fp.relative_to(root_res)
        except ValueError:
            errs.append(f"ESCAPE:{rel}")
            continue
        if not fp.is_file():
            errs.append(f"MISSING:{rel}")
            continue
        act_hex = _sha256_bytes(fp.read_bytes())
        if act_hex != exp_hex:
            errs.append(f"HASH_MISMATCH:{rel}")
    return (len(errs) == 0 and len(listed) > 0), errs, listed


def verify_efsgate_bundle(
    bundle_dir: Path,
    *,
    require_pass: bool = False,
) -> dict[str, Any]:
    """Strictly read-only 7-check anti-tamper, zero-CDN, pure-LF & zero-PII bundle auditor."""
    checks: list[dict[str, Any]] = []
    failures: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    required_core = (
        "verdict.json",
        "report.html",
        "report.md",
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
                    and man.get("schema") == BUNDLE_SCHEMA
                    and man.get("readonly") is True
                    and isinstance(man.get("artifacts"), list)
                    and len(man.get("artifacts", [])) >= 3
                )
            except Exception:
                man_ok = False
    record(
        "bundle_dir_and_manifest_valid",
        bundle_dir.is_dir() and man_ok and len(missing_core) == 0,
        f"manifest_ok={man_ok} missing_core={missing_core}",
    )

    # 2. Cryptographic SHA256SUMS.txt & manifest artifact consistency
    sums_ok, sums_errs, listed = (
        _verify_sha256sums_file(bundle_dir)
        if bundle_dir.is_dir()
        else (False, ["BUNDLE_DIR_NOT_FOUND"], set())
    )
    man_mismatches: list[str] = []
    if man_ok and bundle_dir.is_dir():
        for art in man.get("artifacts", []):
            rel = str(art.get("path") or "")
            if not rel or "\\" in rel or ".." in Path(rel).parts:
                man_mismatches.append(f"BAD_PATH:{rel}")
                continue
            fp = bundle_dir / rel
            if not fp.is_file():
                man_mismatches.append(f"MISSING:{rel}")
                continue
            raw = fp.read_bytes()
            if len(raw) != int(art.get("bytes") or -1) or _sha256_bytes(raw) != str(art.get("sha256") or ""):
                man_mismatches.append(f"MISMATCH:{rel}")
    record(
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
    record(
        "no_untracked_files_in_bundle",
        bundle_dir.is_dir() and (bundle_dir / "SHA256SUMS.txt").is_file() and len(untracked) == 0,
        f"untracked={untracked[:5]}",
    )

    # 4. Pure LF (CR=0) across all text artifacts
    cr_files: list[str] = []
    text_exts = {".html", ".md", ".csv", ".json", ".txt"}
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and fp.suffix.lower() in text_exts:
                if b"\r" in fp.read_bytes():
                    cr_files.append(fp.relative_to(bundle_dir).as_posix())
    record(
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
            if "<svg" not in low:
                html_issues.append(f"{rel}:missing_svg")
            if "http://" in low or "https://" in low:
                html_issues.append(f"{rel}:external_url")
            if "<script" in low:
                html_issues.append(f"{rel}:script_tag")
    record(
        "html_zero_external_urls_and_scripts",
        html_checked >= 1 and len(html_issues) == 0,
        f"html_checked={html_checked} issues={html_issues[:5]}",
    )

    # 6. Zero subscriber PII across all text artifacts & valid readonly verdict.json contract
    pii_files: list[str] = []
    json_issues: list[str] = []
    v_obj: dict[str, Any] = {}
    valid_v_schemas = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA, DIFF_SCHEMA, TREND_SCHEMA}
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and fp.suffix.lower() in text_exts:
                ok_pii, hits = check_zero_pii(fp.read_text(encoding="utf-8", errors="replace"))
                if not ok_pii:
                    pii_files.append(f"{fp.relative_to(bundle_dir).as_posix()}:{','.join(hits)}")
        vp = bundle_dir / "verdict.json"
        if not vp.is_file():
            json_issues.append("verdict.json:missing")
        else:
            try:
                v_obj = json.loads(vp.read_text(encoding="utf-8"))
                if v_obj.get("schema") not in valid_v_schemas:
                    json_issues.append(f"verdict.json:bad_schema({v_obj.get('schema')})")
                if v_obj.get("readonly") is not True:
                    json_issues.append("verdict.json:not_readonly")
            except Exception as exc:
                json_issues.append(f"verdict.json:parse_err({exc})")
    record(
        "zero_pii_and_json_contract_readonly",
        bundle_dir.is_dir() and len(pii_files) == 0 and len(json_issues) == 0,
        f"pii={pii_files[:3]} json_issues={json_issues[:3]}",
    )

    # 7. Safety invariants intact (& optional --require-pass verdict gate)
    v_zero_pii = bool(v_obj.get("zero_pii_ok", False)) if v_obj else False
    v_lun5 = bool(v_obj.get("lun5_touched", True)) if v_obj else True
    v_slot_b = bool(v_obj.get("boot_b_intact", False)) if v_obj else False
    v_saf_ok = v_zero_pii and (not v_lun5) and v_slot_b and (v_obj.get("readonly") is True)
    man_saf_ok = bool(man.get("safety_invariants_ok")) if man_ok else False
    v_pass_ok = str(v_obj.get("verdict") or "").upper() in ("PASS", "NO_REGRESSION", "IMPROVED") and not bool(
        v_obj.get("has_regression", False)
    )
    man_pass_ok = bool(man.get("overall_pass")) if man_ok else False
    saf_ok = v_saf_ok and man_saf_ok
    ver_ok = v_pass_ok and man_pass_ok
    gate_ok = saf_ok and (ver_ok if require_pass else True)
    record(
        "manifest_safety_and_verdict_gate",
        gate_ok,
        f"safety_invariants_ok={saf_ok} overall_pass={ver_ok} require_pass={require_pass}",
    )

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    overall_pass = c_fail == 0
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "readonly": True,
        "mode": "verify-bundle",
        "bundle_dir": str(bundle_dir),
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "zero_pii_ok": len(pii_files) == 0 and (v_zero_pii if v_obj else True),
        "lun5_touched": v_lun5 if v_obj else False,
        "boot_b_intact": v_slot_b if v_obj else True,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "artifact_count": int(man.get("artifact_count") or 0) if man_ok else 0,
        "failures": failures,
        "warnings": [],
        "checks": checks,
    }


def export_efsgate_bundle(
    payload: dict[str, Any],
    bundle_dir: Path,
) -> dict[str, Any]:
    """Export self-contained signed readonly bundle (`verdict.json`, `report.html`, `report.md`, `bundle_manifest.json`, `SHA256SUMS.txt`)."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    # Remove any stale files only if absent; always write core 3 artifacts in pure LF
    v_path = bundle_dir / "verdict.json"
    h_path = bundle_dir / "report.html"
    m_path = bundle_dir / "report.md"
    _write_json_out(v_path, payload)
    _write_lf_text(h_path, render_report_html(payload))
    _write_lf_text(m_path, render_report_markdown(payload))

    rel_list = ["report.html", "report.md", "verdict.json"]
    if payload.get("schema") == TREND_SCHEMA and isinstance(payload.get("waves"), list) and payload["waves"]:
        _write_lf_text(bundle_dir / "trend.csv", render_trend_csv(payload))
        rel_list.append("trend.csv")

    artifacts: list[dict[str, Any]] = []
    for rel in sorted(rel_list):
        raw = (bundle_dir / rel).read_bytes()
        artifacts.append({
            "path": rel,
            "bytes": len(raw),
            "sha256": _sha256_bytes(raw),
        })

    zero_pii_ok = bool(payload.get("zero_pii_ok", False))
    lun5_touched = bool(payload.get("lun5_touched", True))
    boot_b_intact = bool(payload.get("boot_b_intact", False))
    readonly_ok = payload.get("readonly") is True
    safety_ok = readonly_ok and zero_pii_ok and (not lun5_touched) and boot_b_intact
    overall_pass = str(payload.get("verdict") or "").upper() in ("PASS", "NO_REGRESSION", "IMPROVED") and not bool(
        payload.get("has_regression", False)
    )

    manifest = {
        "schema": BUNDLE_SCHEMA,
        "readonly": True,
        "verdict_schema": payload.get("schema"),
        "mode": payload.get("mode"),
        "verdict": payload.get("verdict"),
        "overall_pass": overall_pass,
        "safety_invariants_ok": safety_ok,
        "zero_pii_ok": zero_pii_ok,
        "lun5_touched": lun5_touched,
        "boot_b_intact": boot_b_intact,
        "checks_passed": int(payload.get("checks_passed") or 0),
        "checks_failed": int(payload.get("checks_failed") or 0),
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
    }
    _write_json_out(bundle_dir / "bundle_manifest.json", manifest)

    sum_lines: list[str] = []
    for fp in sorted(bundle_dir.rglob("*")):
        if not fp.is_file() or fp.name == "SHA256SUMS.txt":
            continue
        rel = fp.relative_to(bundle_dir).as_posix()
        sum_lines.append(f"{_sha256_bytes(fp.read_bytes())}  {rel}")
    _write_lf_text(bundle_dir / "SHA256SUMS.txt", "\n".join(sum_lines) + "\n")

    self_v = verify_efsgate_bundle(bundle_dir, require_pass=False)
    return {
        "bundle_dir": str(bundle_dir),
        "manifest_schema": BUNDLE_SCHEMA,
        "artifact_count": len(artifacts),
        "signed_files": len(sum_lines),
        "self_verify_verdict": self_v["verdict"],
        "self_verify_checks": f"{self_v['checks_passed']}/{self_v['checks_passed'] + self_v['checks_failed']}",
    }


def _run_bundle_all_fixtures() -> dict[str, Any]:
    """Deterministic zero-residue offline CI suite for signed bundles (`--offline-fixture bundle-all`)."""
    scenarios_out: dict[str, Any] = {}
    neg_out: dict[str, str] = {}
    failures: list[str] = []
    total_pass = 0
    total_fail = 0

    with tempfile.TemporaryDirectory(prefix="efsgate_bundle_all_") as td:
        root = Path(td)
        pos_jobs = (
            ("bundle-v58-wave7-live", run_offline_fixture("v58-wave7-live-com7")),
            ("bundle-series-all", run_offline_fixture("series-all")),
            ("bundle-serial-all", run_offline_fixture("serial-all")),
            ("bundle-diff-all", run_offline_fixture("diff-all")),
            ("bundle-trend-all", run_offline_fixture("trend-all")),
        )
        base_ok_dir: Path | None = None
        for name, payload in pos_jobs:
            bdir = root / name
            export_efsgate_bundle(payload, bdir)
            if base_ok_dir is None:
                base_ok_dir = bdir
            vr = verify_efsgate_bundle(bdir, require_pass=True)
            scenarios_out[name] = {
                "verdict": vr["verdict"],
                "checks_passed": vr["checks_passed"],
                "checks_failed": vr["checks_failed"],
                "artifact_count": vr["artifact_count"],
                "failures": vr["failures"],
            }
            total_pass += vr["checks_passed"]
            total_fail += vr["checks_failed"]
            if vr["verdict"] != "PASS":
                failures.append(f"bundle_pos_{name}: {vr['failures']}")

        assert base_ok_dir is not None

        def _clone(tag: str) -> Path:
            dst = root / f"neg_{tag}"
            shutil.copytree(base_ok_dir, dst)
            return dst

        def _resign(bdir: Path) -> None:
            slines = []
            for fp in sorted(bdir.rglob("*")):
                if fp.is_file() and fp.name != "SHA256SUMS.txt":
                    slines.append(f"{_sha256_bytes(fp.read_bytes())}  {fp.relative_to(bdir).as_posix()}")
            _write_lf_text(bdir / "SHA256SUMS.txt", "\n".join(slines) + "\n")

        # 7 adversarial anti-tamper negative guards
        d1 = _clone("1byte_tamper")
        (d1 / "verdict.json").write_bytes((d1 / "verdict.json").read_bytes() + b" ")

        d2 = _clone("rogue_untracked")
        _write_lf_text(d2 / "rogue.txt", "injected\n")

        d3 = _clone("crlf_resigned")
        (d3 / "report.md").write_bytes((d3 / "report.md").read_bytes().replace(b"\n", b"\r\n"))
        _resign(d3)

        d4 = _clone("html_script_url")
        (d4 / "report.html").write_text(
            (d4 / "report.html").read_text(encoding="utf-8").replace("</body>", "<script>alert(1)</script></body>"),
            encoding="utf-8",
            newline="\n",
        )
        _resign(d4)

        d5 = _clone("pii_leak_md")
        syn_iccid = "89" + "860123456789012345"
        _write_lf_text(d5 / "report.md", (d5 / "report.md").read_text(encoding="utf-8") + f"\niccid={syn_iccid}\n")
        _resign(d5)

        d6 = _clone("path_traversal")
        _write_lf_text(
            d6 / "SHA256SUMS.txt",
            (d6 / "SHA256SUMS.txt").read_text(encoding="utf-8") + f"{'0' * 64}  ../escape.txt\n",
        )

        d7 = root / "neg_tamper_fail_bundle"
        bad_payload = evaluate_efsgate(
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=1 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=1/0 iov_rej=0 fsg_blk=0 rd=2 wr=0\n",
            profile="any",
            source="bundle-neg-tamper",
        )
        export_efsgate_bundle(bad_payload, d7)

        neg_specs = (
            ("bundle_neg_1byte_tamper", d1, False, "sha256sums_and_manifest_verified"),
            ("bundle_neg_rogue_untracked", d2, False, "no_untracked_files_in_bundle"),
            ("bundle_neg_crlf_resigned", d3, False, "pure_lf_all_text_artifacts"),
            ("bundle_neg_html_script_url", d4, False, "html_zero_external_urls_and_scripts"),
            ("bundle_neg_pii_leak_md", d5, False, "zero_pii_and_json_contract_readonly"),
            ("bundle_neg_path_traversal", d6, False, "sha256sums_and_manifest_verified"),
            ("bundle_neg_fail_require_pass", d7, True, "manifest_safety_and_verdict_gate"),
        )
        for gname, gdir, req_p, exp_chk in neg_specs:
            vr = verify_efsgate_bundle(gdir, require_pass=req_p)
            if vr["verdict"] == "FAIL" and any(exp_chk in f for f in vr["failures"]):
                neg_out[gname] = "CAUGHT"
                total_pass += 1
            else:
                neg_out[gname] = "MISSED"
                total_fail += 1
                failures.append(f"{gname}: expected FAIL({exp_chk}), got {vr['verdict']} ({vr['failures']})")

    verdict = "PASS" if (total_fail == 0 and not failures) else "FAIL"
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "readonly": True,
        "mode": "offline-fixture:bundle-all",
        "verdict": verdict,
        "overall_pass": verdict == "PASS",
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "checks_passed": total_pass,
        "checks_failed": total_fail,
        "scenarios": scenarios_out,
        "negative_guards": neg_out,
        "failures": failures,
        "warnings": [],
    }


def _emit_reports(args: argparse.Namespace, payload: dict[str, Any]) -> None:
    if args.json_out is not None:
        _write_json_out(args.json_out, payload)
    if args.report_html is not None:
        _write_lf_text(args.report_html, render_report_html(payload))
    if args.report_md is not None:
        _write_lf_text(args.report_md, render_report_markdown(payload))
    if getattr(args, "report_csv", None) is not None and payload.get("schema") == TREND_SCHEMA:
        _write_lf_text(args.report_csv, render_trend_csv(payload))
    if getattr(args, "export_bundle", None) is not None and payload.get("schema") != BUNDLE_VERIFY_SCHEMA:
        export_efsgate_bundle(payload, args.export_bundle)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Strictly read-only zero-write verifier for NX789J Baseband EFS Gate & UFS RO telemetry."
    )
    all_fixtures = ("all", "series-all", "serial-all", "diff-all", "bundle-all", "trend-all") + tuple(_fixture_samples().keys())
    src_grp = ap.add_mutually_exclusive_group(required=True)
    src_grp.add_argument(
        "--offline-fixture",
        choices=all_fixtures,
        metavar="FIXTURE",
        help="Offline CI: all, series-all, serial-all, diff-all, bundle-all, trend-all, or profile.",
    )
    src_grp.add_argument(
        "--compare",
        nargs=2,
        metavar=("BASE_JSON", "CAND_JSON"),
        type=Path,
        help="Read-only cross-wave regression diff (exits rc=2 on regression).",
    )
    src_grp.add_argument(
        "--trend",
        nargs="+",
        metavar="WAVE_JSON",
        type=Path,
        help="Read-only multi-wave trend evolution across >=2 wave verdicts (exits rc=2 on regression).",
    )
    src_grp.add_argument(
        "--trend-dir",
        type=Path,
        metavar="DIR",
        help="Read-only natural wave-order trend auto-discovery across verdict JSONs / signed bundle dirs (exits rc=2 on regression).",
    )
    src_grp.add_argument(
        "--verify-bundle",
        type=Path,
        metavar="DIR",
        help="Strictly read-only 7-check anti-tamper & SHA256SUMS audit of an exported bundle.",
    )
    src_grp.add_argument("--stdin", action="store_true", help="Read single-shot sysctl/status bundle from stdin.")
    src_grp.add_argument("--status-file", type=Path, help="Read single-shot sysctl/status bundle from file.")
    src_grp.add_argument("--series-file", type=Path, help="Read multi-sample time-series file (JSON/NDJSON/delimited).")
    src_grp.add_argument("--series-stdin", action="store_true", help="Read multi-sample time-series from stdin.")
    src_grp.add_argument("--serial-log", type=str, help="Audit COM6 serial boot/shutdown log file (or '-' for stdin).")
    src_grp.add_argument("--serial-log-stdin", action="store_true", help="Audit COM6 serial log from stdin.")
    src_grp.add_argument("--com7", metavar="PORT", help="Read whitelisted RO sysctls via hot.py on COM7.")

    ap.add_argument("--com7-series", type=int, default=0, metavar="N", help="With --com7, collect N sequential RO samples (2..60).")
    ap.add_argument("--interval-ms", type=int, default=500, help="Delay between --com7-series samples in ms.")
    ap.add_argument(
        "--com7-retries",
        type=int,
        default=0,
        metavar="N",
        help="Bounded transient COM7 busy/timeout/HOTR/CRC retries (0..3; never retries contract FAIL).",
    )
    ap.add_argument("--retry-delay-ms", type=int, default=200, help="Base backoff delay in ms between transient COM7 retries.")
    ap.add_argument(
        "--com7-shell-fallback",
        choices=VALID_SHELL_FALLBACK_MODES,
        default="auto",
        help="Readonly hot.py run sh -c sysctl -n fallback for >=128 binary ints (auto|always|never).",
    )
    ap.add_argument("--raw-file", type=Path, help="Optional extra raw UFS/EFS sysctl file appended to --status-file.")
    ap.add_argument(
        "--hot-py",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "host/hot.py",
        help="Path to scripts/host/hot.py for --com7 readonly queries.",
    )
    ap.add_argument("--timeout", type=float, default=10.0, help="Per-sysctl COM7 query timeout in seconds.")
    ap.add_argument("--expect-profile", choices=VALID_PROFILES, default="any", help="Expected single-shot profile.")
    ap.add_argument("--series-profile", choices=VALID_SERIES_PROFILES, default="any", help="Expected time-series profile.")
    ap.add_argument("--serial-profile", choices=VALID_SERIAL_PROFILES, default="any", help="Expected COM6 serial profile.")
    ap.add_argument("--json", action="store_true", help="Emit RFC-8259 JSON on stdout (default).")
    ap.add_argument("--json-out", type=Path, help="Optional path to persist JSON verdict (pure LF).")
    ap.add_argument("--report-html", type=Path, help="Optional path to write zero-CDN offline HTML5/SVG report.")
    ap.add_argument("--report-md", type=Path, help="Optional path to write offline Markdown report.")
    ap.add_argument(
        "--report-csv",
        "--csv-out",
        dest="report_csv",
        type=Path,
        help="Optional path to write RFC-4180 pure-LF CSV ledger for --trend / --trend-dir / trend-all.",
    )
    ap.add_argument("--export-bundle", type=Path, metavar="DIR", help="Export signed pure-LF readonly bundle (SHA256SUMS + manifest).")
    ap.add_argument("--require-pass", action="store_true", help="With --verify-bundle, also require verdict overall_pass=True.")
    args = ap.parse_args(argv)

    try:
        if args.verify_bundle is not None:
            result = verify_efsgate_bundle(args.verify_bundle, require_pass=args.require_pass)
        elif args.offline_fixture:
            result = run_offline_fixture(args.offline_fixture)
        elif args.compare:
            base_p, cand_p = args.compare
            base_obj = json.loads(base_p.read_text(encoding="utf-8"))
            cand_obj = json.loads(cand_p.read_text(encoding="utf-8"))
            result = compare_efsgate_reports(
                base_obj, cand_obj, base_label=base_p.name, cand_label=cand_p.name
            )
        elif args.trend:
            entries = [(p.stem, json.loads(p.read_text(encoding="utf-8"))) for p in args.trend]
            result = compute_efsgate_trend(entries)
        elif args.trend_dir is not None:
            entries, td_meta = load_trend_dir_with_meta(args.trend_dir)
            result = compute_efsgate_trend(entries)
            result["trend_dir"] = str(args.trend_dir)
            result["trend_dir_meta"] = td_meta
        elif args.stdin:
            result = evaluate_efsgate(sys.stdin.read(), profile=args.expect_profile, source="stdin")
        elif args.status_file:
            parts = [args.status_file.read_text(encoding="utf-8", errors="replace")]
            if args.raw_file is not None:
                parts.append(args.raw_file.read_text(encoding="utf-8", errors="replace"))
            result = evaluate_efsgate("\n".join(parts), profile=args.expect_profile, source=str(args.status_file))
        elif args.series_file:
            raw_s = args.series_file.read_text(encoding="utf-8", errors="replace")
            result = evaluate_efsgate_series(parse_series_samples(raw_s), profile=args.series_profile, source=str(args.series_file))
        elif args.series_stdin:
            result = evaluate_efsgate_series(parse_series_samples(sys.stdin.read()), profile=args.series_profile, source="series-stdin")
        elif args.serial_log:
            if args.serial_log == "-":
                log_txt = sys.stdin.read()
                src = "serial-stdin"
            else:
                log_txt = Path(args.serial_log).read_text(encoding="utf-8", errors="replace")
                src = args.serial_log
            result = evaluate_efsgate_serial(log_txt, profile=args.serial_profile, source=src)
        elif args.serial_log_stdin:
            result = evaluate_efsgate_serial(sys.stdin.read(), profile=args.serial_profile, source="serial-stdin")
        else:
            retry_stats: dict[str, Any] = {}
            if args.com7_series and args.com7_series > 0:
                samples = query_com7_series_readonly(
                    args.com7,
                    count=args.com7_series,
                    interval_ms=args.interval_ms,
                    hot_py=args.hot_py,
                    timeout_s=args.timeout,
                    shell_fallback=args.com7_shell_fallback,
                    com7_retries=args.com7_retries,
                    retry_delay_ms=args.retry_delay_ms,
                    retry_stats=retry_stats,
                )
                result = evaluate_efsgate_series(samples, profile=args.series_profile, source=f"com7-series:{args.com7}")
                result["com7_transport"] = retry_stats
            else:
                raw = query_com7_readonly(
                    args.com7,
                    hot_py=args.hot_py,
                    timeout_s=args.timeout,
                    shell_fallback=args.com7_shell_fallback,
                    com7_retries=args.com7_retries,
                    retry_delay_ms=args.retry_delay_ms,
                    retry_stats=retry_stats,
                )
                result = evaluate_efsgate(raw, profile=args.expect_profile, source=f"com7:{args.com7}")
                result["com7_transport"] = retry_stats
    except Exception as exc:
        err_payload = {
            "schema": VERIFY_SCHEMA,
            "readonly": True,
            "mode": "error",
            "verdict": "FAIL",
            "zero_pii_ok": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "checks_passed": 0,
            "checks_failed": 1,
            "failures": [f"verifier_exception: {exc}"],
            "warnings": [],
        }
        _emit_reports(args, err_payload)
        print(json.dumps(err_payload, indent=2))
        return 2

    _emit_reports(args, result)
    print(json.dumps(result, indent=2))
    if result.get("schema") in (DIFF_SCHEMA, TREND_SCHEMA) and result.get("mode") in ("compare", "trend"):
        return 2 if result.get("has_regression") else 0
    return 0 if result["verdict"] in ("PASS", "NO_REGRESSION", "IMPROVED") else 1


if __name__ == "__main__":
    raise SystemExit(main())
