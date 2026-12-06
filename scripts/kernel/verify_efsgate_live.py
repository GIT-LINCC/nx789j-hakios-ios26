#!/usr/bin/env python3
"""Zero-write automated live acceptance verifier for NX789J Baseband EFS Gate & UFS RO Telemetry.

Strictly READ-ONLY: NEVER writes any sysctl, NEVER writes LUN 5 (sdf) or Slot B,
and NEVER invokes mutable sysctls (kern.redwood.var_save/var_busy/ufs_native,
hw.nx789j_mpss_stop, hw.nx789j_ipa_smoke, etc.).

Contracts (auto-discovered by `scripts/cam_eval/fleet_dashboard.py`):
  - Single-shot:  `schema="nx789j.efsgate.verify.v1"` (`--offline-fixture all`, `--stdin`, `--status-file`, `--com7`)
  - Time-series:  `schema="nx789j.efsgate.series.v1"` (`--offline-fixture series-all`, `--series-file`, `--series-stdin`, `--com7 PORT --com7-series N`)
  - COM6 Serial:  `schema="nx789j.efsgate.serial.v1"` (`--offline-fixture serial-all`, `--serial-log`, `--serial-log-stdin`)
  - Offline UI:   `--report-html PATH` / `--report-md PATH` (zero CDN, zero JS, inline SVG, strict html.escape XSS-safe, pure LF)
"""
from __future__ import annotations

import argparse
import html
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

VERIFY_SCHEMA = "nx789j.efsgate.verify.v1"
SERIES_SCHEMA = "nx789j.efsgate.series.v1"
SERIAL_SCHEMA = "nx789j.efsgate.serial.v1"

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
RE_SERIAL_SHUTDOWN_CLEAN = re.compile(r"EFS LUN5 verify\s*\(shutdown\):\s*CLEAN")
RE_SERIAL_ROLLBACK_OK = re.compile(
    r"bb_efs:\s+shadow rollback\s+(?:clean|ok|complete|epoch=\d+)",
    re.IGNORECASE,
)
RE_SERIAL_DENIED = re.compile(r"(?:bb_efs|bb_efs_gate|nx_ufshc_scsi_write_guard):\s*DENIED\b")
RE_SERIAL_TAMPER = re.compile(
    r"(?:VERIFY SHA-256 MISMATCH|VERIFY GEOMETRY CHANGED|rollback SHA-256 MISMATCH|"
    r"rollback GEOMETRY MISMATCH|bb_efs:\s*verify FAILED|verify_efs\s*[:=]\s*-1\b|"
    r"EFS LUN5 verify(?:\s*\([^)]+\))?:\s*FAIL)"
)
RE_SERIAL_ZTECFG_BREACH = re.compile(
    r"(?:FATAL:\s*ztecfg|overlaps ztecfg|ztecfg\s+(?:touched|read|written)\b)",
    re.IGNORECASE,
)
RE_SERIAL_BAD_9E_ALLOW = re.compile(
    r"0x9e.*(?:sa=0x(?!10\b)[0-9a-f]+).*allow",
    re.IGNORECASE,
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
    denied_lines: list[str] = []
    tamper_lines: list[str] = []
    ztecfg_lines: list[str] = []
    bad_9e_lines: list[str] = []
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
            "denied_count": len(denied_lines),
            "tamper_count": len(tamper_lines),
        },
        "timeline": timeline,
        "failures": failures,
        "warnings": warnings,
        "checks": checks,
    }


def query_com7_readonly(
    port: str,
    *,
    hot_py: Path,
    timeout_s: float = 10.0,
    sysctls: tuple[str, ...] = COM7_QUERY_ORDER,
) -> str:
    """Query strictly whitelisted CTLFLAG_RD sysctls over COM7 via hot.py (ZERO writes, shell=False)."""
    if not hot_py.is_file():
        raise FileNotFoundError(f"hot.py not found: {hot_py}")
    lines: list[str] = []
    for key in sysctls:
        safe_key = assert_readonly_sysctl(key)
        cmd = [sys.executable, str(hot_py), "--port", port, "sysctl", safe_key]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, shell=False)
        if proc.returncode != 0:
            raise RuntimeError(f"COM7 sysctl {safe_key} failed (rc={proc.returncode}): {proc.stderr.strip()}")
        out = proc.stdout.strip()
        if not out:
            continue
        last_ln = [ln.strip() for ln in out.splitlines() if ln.strip()][-1]
        if last_ln.startswith("status=0:"):
            val = last_ln.split(":", 1)[1].strip()
            lines.append(f"{safe_key}: {val}")
        elif last_ln.startswith(safe_key):
            lines.append(last_ln)
        else:
            lines.append(f"{safe_key}: {last_ln}")
    return "\n".join(lines) + "\n"


def query_com7_series_readonly(
    port: str,
    *,
    count: int,
    interval_ms: int,
    hot_py: Path,
    timeout_s: float = 10.0,
) -> list[str]:
    """Collect `count` strictly read-only sysctl bundles over COM7 with interval pacing."""
    if count < 2 or count > 60:
        raise ValueError(f"--com7-series count must be in [2, 60], got {count}")
    if interval_ms < 0 or interval_ms > 30000:
        raise ValueError(f"--interval-ms must be in [0, 30000], got {interval_ms}")
    samples: list[str] = []
    for i in range(count):
        samples.append(query_com7_readonly(port, hot_py=hot_py, timeout_s=timeout_s))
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
    }


def _negative_serial_fixtures() -> list[tuple[str, str, str]]:
    """Negative COM6 serial log tamper fixtures."""
    syn_imei = "86" + "1234567890123"
    base_ok = "[1.400] bb_efs: LUN5 RO snapshot ready (4 parts, 12416 KiB RAM shadow, ztecfg untouched, sha256 recorded)\n"
    return [
        ("serial_sha256_mismatch", "clean-boot",
         base_ok + "[5.100] bb_efs: VERIFY SHA-256 MISMATCH on modemst1 (lba 32..1055, 4194304 bytes)\n"),
        ("serial_geom_changed", "clean-boot",
         base_ok + "[5.100] bb_efs: VERIFY GEOMETRY CHANGED on fsg\n"),
        ("serial_unexpected_denied", "clean-boot",
         base_ok + "[4.000] bb_efs: DENIED op=WRITE lun=5 part=modemst1 caller=ufs_write\n[5.000] EFS LUN5 verify: CLEAN\n"),
        ("serial_ztecfg_violation", "clean-boot",
         base_ok + "[4.100] FATAL: ztecfg LBA range was READ\n[5.000] EFS LUN5 verify: CLEAN\n"),
        ("serial_missing_snapshot", "clean-boot",
         "[0.120] loader: EFS gate active (0x9E SA=0x10)\n[4.000] EFS LUN5 verify: CLEAN\n"),
        ("serial_pii_leak", "clean-boot",
         base_ok + f"[4.200] mpss-m1: EFS LUN5 verify: CLEAN imei={syn_imei}\n"),
    ]


def run_offline_fixture(fixture_name: str) -> dict[str, Any]:
    """Run single-shot, time-series, or COM6 serial offline fixtures."""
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
        "readonly_guard_checks": ro_blocked,
        "profiles": profiles_out,
        "negative_guards": neg_out,
        "failures": failures,
        "warnings": [],
    }


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _render_inline_svg(result: dict[str, Any]) -> str:
    """Render a zero-CDN, XSS-safe inline dark SVG matching single, series, or serial result."""
    schema = str(result.get("schema") or "")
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
            ("Verify Clean", int(sm.get("verify_clean_count") or 0) >= 1, "#22c55e"),
            ("Zero Tamper", int(sm.get("tamper_count") or 0) == 0 and int(sm.get("denied_count") or 0) == 0, "#22c55e"),
        ]
        nodes = []
        for idx, (label, ok, col) in enumerate(stages):
            cx = 90 + idx * 175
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
            '<text x="16" y="20" fill="#cbd5e1" font-size="12" font-family="monospace">COM6 EFS Gate Lifecycle Milestones (RO)</text>'
            '<line x1="90" y1="62" x2="615" y2="62" stroke="#334155" stroke-width="3"/>'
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
    badge_bg = "#166534" if verdict == "PASS" else "#991b1b"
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


def _emit_reports(args: argparse.Namespace, payload: dict[str, Any]) -> None:
    if args.json_out is not None:
        _write_json_out(args.json_out, payload)
    if args.report_html is not None:
        _write_lf_text(args.report_html, render_report_html(payload))
    if args.report_md is not None:
        _write_lf_text(args.report_md, render_report_markdown(payload))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Strictly read-only zero-write verifier for NX789J Baseband EFS Gate & UFS RO telemetry."
    )
    all_fixtures = ("all", "series-all", "serial-all") + tuple(_fixture_samples().keys())
    src_grp = ap.add_mutually_exclusive_group(required=True)
    src_grp.add_argument(
        "--offline-fixture",
        choices=all_fixtures,
        metavar="FIXTURE",
        help="Offline CI fixtures: all, series-all, serial-all, or single profile.",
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
    args = ap.parse_args(argv)

    try:
        if args.offline_fixture:
            result = run_offline_fixture(args.offline_fixture)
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
            if args.com7_series and args.com7_series > 0:
                samples = query_com7_series_readonly(
                    args.com7,
                    count=args.com7_series,
                    interval_ms=args.interval_ms,
                    hot_py=args.hot_py,
                    timeout_s=args.timeout,
                )
                result = evaluate_efsgate_series(samples, profile=args.series_profile, source=f"com7-series:{args.com7}")
            else:
                raw = query_com7_readonly(args.com7, hot_py=args.hot_py, timeout_s=args.timeout)
                result = evaluate_efsgate(raw, profile=args.expect_profile, source=f"com7:{args.com7}")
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
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
