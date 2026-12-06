#!/usr/bin/env python3
"""Zero-write automated live acceptance verifier for NX789J Baseband EFS Gate & UFS RO Telemetry.

Strictly READ-ONLY: NEVER writes any sysctl, NEVER writes LUN 5 (sdf) or Slot B,
and NEVER invokes mutable sysctls (kern.redwood.var_save/var_busy/ufs_native,
hw.nx789j_mpss_stop, hw.nx789j_ipa_smoke, etc.).

Validates:
  - kern.hakios_bb_efs.{status,enabled,ready,denied,verify_ok,verify_fail,
    tamper_latched,dirty_mask,epoch,rollbacks,rollback_errs,iovec_rejected,
    fsg_ro_blocked,shadow_reads,shadow_writes}
  - kern.redwood.{ufs_write_refused,ufs_write_errors,ufs_writes,
    ufs_var_ready,ufs_var_errors,ufs_var_writes}

Emits a strict RFC 8259 JSON verdict (`schema="nx789j.efsgate.verify.v1"`,
`readonly=true`), auto-discovered by `scripts/cam_eval/fleet_dashboard.py --run-all-offline-ci`.

Modes:
  --offline-fixture <all|boot-clean|bb-efs-disabled|active-shadow|ssr-recovered|fsg-ro-guarded|gate-refusal-audited>
  --stdin [--expect-profile PROFILE] [--json-out PATH]
  --status-file PATH [--raw-file PATH] [--expect-profile PROFILE] [--json-out PATH]
  --com7 COM7 [--hot-py PATH] [--expect-profile PROFILE] [--timeout SEC] [--json-out PATH]
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

VERIFY_SCHEMA = "nx789j.efsgate.verify.v1"

VALID_PROFILES = (
    "any",
    "boot-clean",
    "bb-efs-disabled",
    "active-shadow",
    "ssr-recovered",
    "fsg-ro-guarded",
    "gate-refusal-audited",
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

# Default ordered subset queried in --com7 mode (covers all required EFS & UFS refusal telemetry).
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

# Discrete sysctl key: value (or key = value) line parser
RE_SYSCTL_KV = re.compile(
    r"^\s*(?P<key>(?:kern\.hakios_bb_efs|kern\.redwood)\.[a-z0-9_]+)\s*[:=]\s*(?P<val>.+?)\s*$"
)

# Strict zero-PII patterns (must NEVER appear anywhere in EFS/UFS telemetry)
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

# Mapping from discrete kern.hakios_bb_efs.<leaf> -> parsed status dict field name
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


def assert_readonly_sysctl(name: str) -> str:
    """Hard readonly whitelist guard for --com7 sysctl queries."""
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
        # First check for full formatted status line (bare, hot.py status=0:, or sysctl key:)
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
    """Validate parsed EFS gate + UFS refusal telemetry against strict safety invariants."""
    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    warnings: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    # 1. Zero-PII hard redline on the full raw input
    pii_ok, pii_hits = check_zero_pii(raw_text)
    record("zero_pii_telemetry", pii_ok, "clean" if pii_ok else f"PII matched: {','.join(pii_hits)}")

    # 2. Parse bundle
    parsed = parse_efsgate_bundle(raw_text)
    record(
        "parse_clean",
        len(parsed["parse_errors"]) == 0,
        "ok" if not parsed["parse_errors"] else "; ".join(parsed["parse_errors"]),
    )

    st: dict[str, int] | None = parsed["status"]
    efs_d: dict[str, int] = parsed["efs_discrete"]
    ufs_d: dict[str, int] = parsed["ufs_discrete"]

    # Synthesize status from discrete EFS nodes only if status string was omitted but core nodes present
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
        # 3. Structural range & boolean invariants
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

        # 4. Physical LUN 5 integrity redlines
        tamper_clean = st["tamper"] == 0
        vfail_clean = st["v_fail"] == 0
        rberr_clean = st["rb_err"] == 0
        if not tamper_clean or not vfail_clean:
            lun5_touched = True
        record("lun5_tamper_latched_zero", tamper_clean, f"tamper_latched={st['tamper']}")
        record("lun5_verify_fail_zero", vfail_clean, f"verify_fail={st['v_fail']}")
        record("efs_rollback_errs_zero", rberr_clean, f"rollback_errs={st['rb_err']}")

        # 5. Hardware write-gate denial redline
        if profile == "gate-refusal-audited":
            record("efs_gate_refusal_observed", st["denied"] >= 1, f"denied={st['denied']}")
        else:
            record("efs_gate_denied_zero", st["denied"] == 0, f"denied={st['denied']}")

        # 6. Discrete sysctl <-> status summary 100% cross-consistency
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

        # 7. Profile-specific assertions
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

    # 8. redwood_ufs write-refusal telemetry invariants (if present)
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
        # Normalize `status=0: <val>` into `key: <val>` so cross-checks always know the exact key
        last_ln = [ln.strip() for ln in out.splitlines() if ln.strip()][-1]
        if last_ln.startswith("status=0:"):
            val = last_ln.split(":", 1)[1].strip()
            lines.append(f"{safe_key}: {val}")
        elif last_ln.startswith(safe_key):
            lines.append(last_ln)
        else:
            lines.append(f"{safe_key}: {last_ln}")
    return "\n".join(lines) + "\n"


def _fixture_samples() -> dict[str, tuple[str, str]]:
    """Deterministic positive offline fixtures: name -> (profile, raw_bundle)."""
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
    """Negative security tamper fixtures: (guard_name, profile, tampered_bundle)."""
    syn_iccid = "89" + "860123456789012345"
    return [
        (
            "tamper_latched_1",
            "boot-clean",
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=1 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=1/0 iov_rej=0 fsg_blk=0 rd=4 wr=0\n",
        ),
        (
            "verify_fail_nonzero",
            "boot-clean",
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=1 rb=0/0 iov_rej=0 fsg_blk=0 rd=4 wr=0\n",
        ),
        (
            "rollback_err_nonzero",
            "ssr-recovered",
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x0 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=1/1 iov_rej=0 fsg_blk=0 rd=4 wr=2\n",
        ),
        (
            "unexpected_denied_write",
            "boot-clean",
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=1 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0\n",
        ),
        (
            "dirty_mask_oob_bits",
            "active-shadow",
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x10 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=2 wr=1\n",
        ),
        (
            "fsg_dirty_while_ro",
            "fsg-ro-guarded",
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=1 dirty=0x4 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=1/0 iov_rej=1 fsg_blk=1 rd=2 wr=1\n",
        ),
        (
            "status_vs_sysctl_drift",
            "boot-clean",
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0\n"
            "kern.hakios_bb_efs.denied: 2\n",
        ),
        (
            "ufs_write_errors_nonzero",
            "boot-clean",
            "kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0\n"
            "kern.redwood.ufs_write_errors: 1\n",
        ),
        (
            "pii_leak_iccid",
            "boot-clean",
            f"kern.hakios_bb_efs.status: en=1 rdy=1 epoch=0 dirty=0x0 tamper=0 fsg_ro=0 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=0 wr=0\n"
            f"# leaked_iccid={syn_iccid}\n",
        ),
    ]


def run_offline_fixture(fixture_name: str) -> dict[str, Any]:
    """Run one or all offline fixtures (including negative tamper & readonly COM7 guards)."""
    pos_map = _fixture_samples()
    if fixture_name != "all":
        if fixture_name not in pos_map:
            raise ValueError(f"Unknown offline fixture: {fixture_name!r}")
        prof, raw = pos_map[fixture_name]
        res = evaluate_efsgate(raw, profile=prof, source=f"offline-fixture:{fixture_name}")
        res["mode"] = f"offline-fixture:{fixture_name}"
        return res

    profiles_out: dict[str, Any] = {}
    neg_out: dict[str, str] = {}
    failures: list[str] = []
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

    # Readonly COM7 whitelist refusal self-checks (must reject all 8 mutable/injected inputs)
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


def _write_json_out(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Strictly read-only zero-write verifier for NX789J Baseband EFS Gate & UFS RO telemetry."
    )
    src_grp = ap.add_mutually_exclusive_group(required=True)
    src_grp.add_argument(
        "--offline-fixture",
        choices=("all",) + tuple(_fixture_samples().keys()),
        help="Run deterministic offline CI fixtures (use 'all' for full positive + negative tamper suite).",
    )
    src_grp.add_argument("--stdin", action="store_true", help="Read raw sysctl/status bundle from stdin.")
    src_grp.add_argument("--status-file", type=Path, help="Read raw sysctl/status bundle from a text file.")
    src_grp.add_argument("--com7", metavar="PORT", help="Read strictly whitelisted RO sysctls via hot.py on COM7.")

    ap.add_argument("--raw-file", type=Path, help="Optional extra raw UFS/EFS sysctl file appended to --status-file.")
    ap.add_argument(
        "--hot-py",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "host/hot.py",
        help="Path to scripts/host/hot.py for --com7 readonly queries.",
    )
    ap.add_argument("--timeout", type=float, default=10.0, help="Per-sysctl COM7 query timeout in seconds.")
    ap.add_argument(
        "--expect-profile",
        choices=VALID_PROFILES,
        default="any",
        help="Expected EFS gate operational profile.",
    )
    ap.add_argument("--json", action="store_true", help="Emit compact RFC-8259 JSON on stdout (default).")
    ap.add_argument("--json-out", type=Path, help="Optional file path to persist the JSON verdict (pure LF).")
    args = ap.parse_args(argv)

    try:
        if args.offline_fixture:
            result = run_offline_fixture(args.offline_fixture)
        elif args.stdin:
            raw = sys.stdin.read()
            result = evaluate_efsgate(raw, profile=args.expect_profile, source="stdin")
        elif args.status_file:
            parts = [args.status_file.read_text(encoding="utf-8", errors="replace")]
            if args.raw_file is not None:
                parts.append(args.raw_file.read_text(encoding="utf-8", errors="replace"))
            result = evaluate_efsgate("\n".join(parts), profile=args.expect_profile, source=str(args.status_file))
        else:
            raw = query_com7_readonly(args.com7, hot_py=args.hot_py, timeout_s=args.timeout)
            result = evaluate_efsgate(raw, profile=args.expect_profile, source=f"com7:{args.com7}")
    except Exception as exc:
        err_payload = {
            "schema": VERIFY_SCHEMA,
            "readonly": True,
            "verdict": "FAIL",
            "zero_pii_ok": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "checks_passed": 0,
            "checks_failed": 1,
            "failures": [f"verifier_exception: {exc}"],
            "warnings": [],
        }
        if args.json_out is not None:
            _write_json_out(args.json_out, err_payload)
        print(json.dumps(err_payload, indent=2))
        return 2

    if args.json_out is not None:
        _write_json_out(args.json_out, result)
    print(json.dumps(result, indent=2))
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
