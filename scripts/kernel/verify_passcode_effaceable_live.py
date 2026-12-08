#!/usr/bin/env python3
"""Strictly read-only, zero-secret live & CI verification gate for NX789J Passcode / EffaceableStorage ('BAG1').

Validates verbatim kernel non-secret telemetry & boot logs without ever mutating device state or
reading secret keybag / effaceable payload bytes:
  - hw.nx789j_effaceable (state, crypto, lockers, used, cap, gen, slot, reset, gets, sets, eff, torn, fb, werr)
  - hw.nx789j_keystore   (optional enrichment: bag, passcode, sls, ss, failed, blocked, grace, gen, kdf, pending)
  - hw.nx789j_acm        (optional enrichment: active, created, deleted, expired, pass_creds, pol_ok, aks_ok, aks_miss)
  - stat metadata only   (optional size/mode of /private/var/hakios-effaceable, /private/var/hakios-keybag,
                          /private/var/keybags/systembag.kb; NEVER pulls or reads raw bytes)
  - COM6 boot serial log (--serial-log: MiniAppleEffaceableStorage / KeyStore / ACM startup, /private/var RW before
                          keybagd, loaded store / torn-write recovery, zero write errors / corrupt fallback / leaks)

Modes (100% compatible with scripts/cam_eval/fleet_dashboard.py auto-discovery):
  1. --offline-fixture <all|series-all|serial-all|diff-all|trend-all|bundle-all|name>
  2. --stdin / --bundle-file <path>
  3. --effaceable <file> [--keystore <file>] [--acm <file>] [--stat-file <file>]
  4. --series-file <path>
  5. --serial-log <path>
  6. --compare <base.json> <cur.json>
  7. --trend <a.json> <b.json> ... / --trend-dir <dir>
  8. --com7 <COMx> [--com7-series N] [--interval-ms M] [--hot-py <path>] [--timeout-sec T]
  9. --export-bundle <dir> / --verify-bundle <dir>

Outputs strict RFC 8259 JSON with fleet_dashboard.py schemas:
  - nx789j.effaceable.verify.v1
  - nx789j.effaceable.series.v1
  - nx789j.effaceable.serial.v1
  - nx789j.effaceable.diff.v1
  - nx789j.effaceable.trend.v1
  - nx789j.effaceable.bundle.v1 / nx789j.effaceable.bundle_verify.v1

Exit code: 0 = PASS, 1 = FAIL.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import io
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "nx789j.effaceable.verify.v1"
SERIES_SCHEMA_VERSION = "nx789j.effaceable.series.v1"
SERIAL_SCHEMA_VERSION = "nx789j.effaceable.serial.v1"
DIFF_SCHEMA_VERSION = "nx789j.effaceable.diff.v1"
TREND_SCHEMA_VERSION = "nx789j.effaceable.trend.v1"
BUNDLE_SCHEMA_VERSION = "nx789j.effaceable.bundle.v1"
BUNDLE_VERIFY_SCHEMA_VERSION = "nx789j.effaceable.bundle_verify.v1"

EFFACEABLE_CAPACITY = 3072
EFFACEABLE_MAX_LOCKERS = 32
EFFACEABLE_SLOT_SIZE = 4096
BAG1_RECORD_BYTES = 52
ACM_MAX_CONTEXTS = 64
MAX_FSYNC_LATENCY_US = 5_000_000  # 5s upper bound for a single 4 KiB F_FULLFSYNC slot write

_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# Exact MiniAppleEffaceableStorage.cpp & fleet_dashboard.py:2929 format (15 core fields)
EFFACEABLE_SYSCTL_RE = re.compile(
    r"\bstate=([A-Za-z0-9_-]+)\s+crypto=([A-Za-z0-9_-]+)\s+"
    r"lockers=(\d+)\s+used=(\d+)\s+cap=(\d+)\s+gen=(\d+)\s+"
    r"slot=(-?\d+)\s+reset=(\d+)\s+gets=(\d+)/(\d+)\s+"
    r"sets=(\d+)\s+eff=(\d+)\s+torn=(\d+)\s+fb=(\d+)\s+werr=(\d+)\b"
)
# Optional Wave 4 trailing durability/latency/permission telemetry (100% backward compatible)
EFFACEABLE_W4_EXT_RE = re.compile(
    r"\bfsync=(\d+)/(\d+)\s+wr_us=(\d+)/(\d+)\s+perm=(\d+)\b"
)

# Exact MiniAppleKeyStore.cpp:364,373 format
KEYSTORE_LOADED_RE = re.compile(
    r"\bbag=([A-Za-z0-9_-]+)\s+passcode=([^\s]+)\s+sls=(\d+)\s+ss=(0x[0-9a-fA-F]+|\d+)\s+"
    r"failed=(\d+)\s+blocked=(\d+)\s+grace=(\d+)\s+gen=(\d+)\s+"
    r"kdf=([A-Za-z0-9_-]+)\((\d+)KiB,(\d+)\)\s+last_ms=(\d+)\s+pending=(\d+)\b"
)
KEYSTORE_UNLOADED_RE = re.compile(
    r"\bstate=unloaded\s+crypto=([A-Za-z0-9_-]+)\s+reset=(\d+)\b"
)

# Exact MiniAppleCredentialManager.cpp:121 format
ACM_SYSCTL_RE = re.compile(
    r"\bactive=(\d+)\s+created=(\d+)\s+deleted=(\d+)\s+expired=(\d+)\s+"
    r"pass_creds=(\d+)\s+pol_ok=(\d+)\s+pol_fail=(\d+)\s+"
    r"bio_rej=(\d+)\s+sep_rej=(\d+)\s+aks_ok=(\d+)\s+aks_miss=(\d+)\b"
)

# Strictly read-only COM7 command allowlist (zero writes, zero raw file reads!)
READONLY_COM7_SYSCTLS = (
    "hw.nx789j_effaceable",
    "hw.nx789j_keystore",
    "hw.nx789j_acm",
)
READONLY_COM7_STAT_PATHS = (
    "/private/var/hakios-effaceable",
    "/private/var/hakios-keybag",
    "/private/var/keybags/systembag.kb",
)
READONLY_COM7_COMMANDS = tuple(f"sysctl -n {k}" for k in READONLY_COM7_SYSCTLS) + tuple(
    f"stat {p}" for p in READONLY_COM7_STAT_PATHS
)

FORBIDDEN_CMD_PATTERNS = (
    re.compile(r"(?:^|\s)sysctl\s+-w\b"),
    re.compile(r"[;&|`$<>]"),
    re.compile(r"\b(kill|killall|launchctl|reboot|halt|shutdown|rm|dd|tee|chmod|chown|mount|put|push|pull|get|cat|xxd|hexdump|strings|plutil|sqlite3|run)\b", re.IGNORECASE),
    re.compile(r"\b(boot_b|vendor_boot_b|lun\s*5|/dev/sdf|passcode_reset|nvram)\b", re.IGNORECASE),
    re.compile(r"hw\.nx789j_[a-z0-9_]+\s*=", re.IGNORECASE),
)

TRANSIENT_COM7_PATTERNS = (
    "busy", "timeout", "timed out", "access is denied", "permissionerror",
    "could not open port", "hotr", "crc", "short read", "broken pipe",
    "device not ready", "resource temporarily unavailable", "serialexception",
    "clearcommerror", "write timeout",
)

# Zero-secret / zero-plaintext / zero-PII leak rules
SECRET_LEAK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PLAINTEXT_PASSCODE_VALUE", re.compile(r"\bpasscode=(?!(?:set|none)\b)[^\s,;\"']+", re.IGNORECASE)),
    ("PLAINTEXT_PIN_OR_PASSPHRASE", re.compile(r"\b(?:pin|passphrase|old_?secret|new_?secret|raw_?passcode|user_?secret|secret_?bytes)\s*[:=]\s*(?!0\b|none\b|redacted\b)[^\s,;\"']+", re.IGNORECASE)),
    ("RAW_BAG1_HEX_BLOB", re.compile(r"(?:42414731|31474142)[0-9a-fA-F]{24,}")),
    ("RAW_CRYPTO_KEY_FIELD", re.compile(r"\b(?:bag1_?key|wipe_?key|wipe_?iv|tier_?root|device_?root|plain_?tier|wrapped_?tier|kdf_?salt|passcode_?key|aes_?key|acm_?handle|externalized_?ctx)\s*[:=]\s*[0-9a-fA-F]{16,}", re.IGNORECASE)),
    ("RAW_KEYBAG_PLIST_SECRET", re.compile(r"(?:_MKBENCRYPTED|_MKBIV|KeyBagKeys)\s*[:=<>]\s*[A-Za-z0-9+/=]{24,}")),
    ("LONG_RAW_SECRET_HEX", re.compile(r"\b(?:key|iv|salt|secret|digest|token|blob)\s*[:=]\s*(?:0x)?[0-9a-fA-F]{32,}\b", re.IGNORECASE)),
    ("PII_ECID_OR_IMEI", re.compile(r"\b(?:ecid\s*[:=]\s*0x[0-9a-fA-F]{8,}|imei\s*[:=]\s*\d{14,16}|imsi\s*[:=]\s*\d{14,16}|iccid\s*[:=]\s*\d{18,22})\b", re.IGNORECASE)),
)

REDLINE_FAIL_CODES = frozenset({
    "EFFACEABLE_CRYPTO_FAIL",
    "EFFACEABLE_CORRUPT_FALLBACK",
    "EFFACEABLE_WRITE_ERROR",
    "KEYSTORE_BAG_DAMAGED",
    "SECRET_OR_PLAINTEXT_LEAK_DETECTED",
    "NON_READONLY_VIOLATION",
    "SERIAL_EFFACEABLE_MISSING",
    "SERIAL_EFFACEABLE_CRYPTO_FAIL",
    "SERIAL_EFFACEABLE_CORRUPT_FALLBACK",
    "SERIAL_EFFACEABLE_WRITE_ERROR",
    "SERIAL_KEYBAGD_EFFACEABLE_FAILURE",
    "SERIAL_RO_MOUNT_RACE",
    "SERIES_CRYPTO_FAIL",
    "SERIES_WRITE_ERROR_DELTA",
    "SERIES_FALLBACK_DELTA",
    "SERIES_GENERATION_ROLLBACK",
    "EFFACEABLE_CRYPTO_REGRESSION",
    "EFFACEABLE_WRITE_ERROR_REGRESSION",
    "EFFACEABLE_FALLBACK_REGRESSION",
    "FILE_PERMISSION_OR_OWNER_VIOLATION",
})


def assert_readonly_command(cmd: str) -> None:
    """Hard write-refusal & zero-secret-read guard for COM7."""
    s = cmd.strip()
    if not s:
        raise ValueError("NON_READONLY_VIOLATION: empty command")
    for pat in FORBIDDEN_CMD_PATTERNS:
        if pat.search(s):
            raise ValueError(f"NON_READONLY_VIOLATION: forbidden write/secret-read token in {s!r}")
    if s in READONLY_COM7_COMMANDS:
        return
    raise ValueError(f"NON_READONLY_VIOLATION: command not in strict read-only allowlist: {s!r}")


def audit_zero_secret_leak(text: str) -> list[str]:
    """Scan text for any plaintext passcode, PIN, raw BAG1 key/IV hex, keybag root, or PII.

    Returns list of rule names triggered (NEVER includes the matched secret text itself!).
    """
    if not text:
        return []
    hits: list[str] = []
    for name, pat in SECRET_LEAK_RULES:
        if pat.search(text):
            hits.append(name)
    return hits


def parse_effaceable_sysctl(text: str) -> dict[str, Any]:
    """Parse verbatim `hw.nx789j_effaceable` sysctl string (`MiniAppleEffaceableStorage.cpp:231`)."""
    if not text:
        raise ValueError("empty hw.nx789j_effaceable input")
    m = EFFACEABLE_SYSCTL_RE.search(text)
    if not m:
        raise ValueError("hw.nx789j_effaceable format mismatch")
    state = m.group(1)
    crypto = m.group(2)
    crypto_ok = crypto.lower() == "ok"
    lockers = int(m.group(3))
    used = int(m.group(4))
    cap = int(m.group(5))
    gen = int(m.group(6))
    slot = int(m.group(7))
    reset = int(m.group(8))
    get_hits = int(m.group(9))
    get_misses = int(m.group(10))
    sets = int(m.group(11))
    eff = int(m.group(12))
    torn = int(m.group(13))
    fb = int(m.group(14))
    werr = int(m.group(15))
    healthy = bool(crypto_ok and state in ("ok", "ephemeral") and werr == 0 and fb == 0)
    out: dict[str, Any] = {
        "state": state,
        "crypto": crypto,
        "crypto_ok": crypto_ok,
        "lockers": lockers,
        "used": used,
        "cap": cap,
        "gen": gen,
        "slot": slot,
        "reset": reset,
        "get_hits": get_hits,
        "get_misses": get_misses,
        "sets": sets,
        "eff": eff,
        "torn": torn,
        "fb": fb,
        "werr": werr,
        "healthy": healthy,
    }
    m4 = EFFACEABLE_W4_EXT_RE.search(text)
    if m4:
        out["fsync_full"] = int(m4.group(1))
        out["fsync_fallback"] = int(m4.group(2))
        out["wr_us_last"] = int(m4.group(3))
        out["wr_us_max"] = int(m4.group(4))
        out["perm_repairs"] = int(m4.group(5))
    return out


def parse_keystore_sysctl(text: str) -> dict[str, Any] | None:
    """Parse verbatim `hw.nx789j_keystore` sysctl string (`MiniAppleKeyStore.cpp:364,373`)."""
    if not text:
        return None
    ml = KEYSTORE_LOADED_RE.search(text)
    if ml:
        bag = ml.group(1)
        passcode = ml.group(2)
        sls = int(ml.group(3))
        ss = int(ml.group(4), 0)
        failed = int(ml.group(5))
        blocked = int(ml.group(6))
        grace = int(ml.group(7))
        gen = int(ml.group(8))
        kdf_alg = ml.group(9)
        kdf_mem_kib = int(ml.group(10))
        kdf_passes = int(ml.group(11))
        last_ms = int(ml.group(12))
        pending = int(ml.group(13))
        if passcode == "none":
            phase = "passwordless"
        elif (ss & 0x1) != 0 and (ss & 0x4) == 0:
            phase = "bfu_locked"
        elif (ss & 0x1) == 0 and (ss & 0x4) != 0:
            phase = "afu_unlocked"
        elif (ss & 0x1) != 0 and (ss & 0x4) != 0:
            phase = "afu_locked"
        else:
            phase = "inconsistent"
        return {
            "loaded": True,
            "bag": bag,
            "passcode": passcode,
            "sls": sls,
            "ss": ss,
            "failed": failed,
            "blocked": blocked,
            "grace": grace,
            "gen": gen,
            "kdf_alg": kdf_alg,
            "kdf_mem_kib": kdf_mem_kib,
            "kdf_passes": kdf_passes,
            "last_ms": last_ms,
            "pending": pending,
            "bfu_locked": (passcode == "set" and (ss & 0x1) != 0 and (ss & 0x4) == 0),
            "afu_unlocked_once": bool(ss & 0x4),
            "lock_phase": phase,
        }
    # Only match unloaded keystore if it's NOT the effaceable line (effaceable has lockers=)
    for raw_ln in text.splitlines():
        if "lockers=" in raw_ln:
            continue
        mu = KEYSTORE_UNLOADED_RE.search(raw_ln)
        if mu:
            return {
                "loaded": False,
                "bag": "unloaded",
                "crypto": mu.group(1),
                "reset": int(mu.group(2)),
                "lock_phase": "unloaded",
            }
    return None


def parse_acm_sysctl(text: str) -> dict[str, Any] | None:
    """Parse verbatim `hw.nx789j_acm` sysctl string (`MiniAppleCredentialManager.cpp:121`)."""
    if not text:
        return None
    m = ACM_SYSCTL_RE.search(text)
    if not m:
        return None
    return {
        "active": int(m.group(1)),
        "created": int(m.group(2)),
        "deleted": int(m.group(3)),
        "expired": int(m.group(4)),
        "pass_creds": int(m.group(5)),
        "pol_ok": int(m.group(6)),
        "pol_fail": int(m.group(7)),
        "bio_rej": int(m.group(8)),
        "sep_rej": int(m.group(9)),
        "aks_ok": int(m.group(10)),
        "aks_miss": int(m.group(11)),
    }


def parse_file_metadata(text: str) -> dict[str, dict[str, Any]]:
    """Parse read-only file size/mode metadata (hot.py stat or ls -la lines; never file bytes)."""
    meta: dict[str, dict[str, Any]] = {}
    if not text:
        return meta
    path_map = {
        "/private/var/hakios-effaceable": "hakios_effaceable",
        "/private/var/hakios-keybag": "hakios_keybag",
        "/private/var/keybags/systembag.kb": "systembag_kb",
    }
    for raw_ln in text.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        matched_key = None
        for p, k in path_map.items():
            if p in ln:
                matched_key = k
                break
        if matched_key is None:
            continue
        entry: dict[str, Any] = {"present": True}
        if "enoent" in ln.lower() or "no such file" in ln.lower() or "status=2:" in ln.lower():
            entry["present"] = False
            entry["size"] = 0
            meta[matched_key] = entry
            continue
        msz = re.search(r"\bsize=(\d+)\b", ln)
        mmd = re.search(r"\bmode=(0?[0-7]{3,4})\b", ln)
        muid = re.search(r"\buid=(\d+|[A-Za-z0-9_-]+)\b", ln)
        mgid = re.search(r"\bgid=(\d+|[A-Za-z0-9_-]+)\b", ln)
        mtyp = re.search(r"\btype=(reg|regular|file|symlink|link|dir|fifo|chr|blk)\b", ln, re.IGNORECASE)
        if mtyp:
            tval = mtyp.group(1).lower()
            entry["is_regular"] = tval in ("reg", "regular", "file")
            entry["is_symlink"] = tval in ("symlink", "link")
        if msz:
            entry["size"] = int(msz.group(1))
        else:
            # ls -la format: -rw------- 1 root wheel 8192 Dec 8 07:25 /private/var/hakios-effaceable
            mls = re.match(r"^([-dlcbps])([-rwxstST]{9})\s+\d+\s+(\S+)\s+(\S+)\s+(\d+)\s+", ln)
            if mls:
                ftype, perm, owner, group, fsz = mls.groups()
                entry["is_regular"] = (ftype == "-")
                entry["is_symlink"] = (ftype == "l")
                entry["uid"] = owner
                entry["gid"] = group
                entry["size"] = int(fsz)
                mode_val = 0
                for idx, ch in enumerate(perm):
                    if ch != "-":
                        mode_val |= 1 << (8 - idx)
                entry["mode"] = f"0{mode_val:03o}"
        if mmd:
            entry["mode"] = f"0{int(mmd.group(1), 8) & 0o7777:04o}" if (int(mmd.group(1), 8) & 0o7000) else f"0{int(mmd.group(1), 8) & 0o777:03o}"
        if muid:
            entry["uid"] = muid.group(1)
        if mgid:
            entry["gid"] = mgid.group(1)
        meta[matched_key] = entry
    return meta


def evaluate_snapshot(
    eff_text: str,
    ks_text: str = "",
    acm_text: str = "",
    stat_text: str = "",
    *,
    expect_bag1: bool = False,
    allow_torn_recovered: bool = False,
    source: str = "input",
    mode: str = "single",
) -> dict[str, Any]:
    """Evaluate single-shot read-only EffaceableStorage + KeyStore + ACM snapshot."""
    combined_in = "\n".join(x for x in (eff_text, ks_text, acm_text, stat_text) if x)
    leak_hits = audit_zero_secret_leak(combined_in)

    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    warnings: list[str] = []
    redlines: list[str] = []

    def add_check(name: str, passed: bool, detail: str, redline_code: str | None = None) -> None:
        checks.append({"name": name, "pass": bool(passed), "detail": detail})
        if not passed:
            failures.append(f"{name}: {detail}")
            if redline_code and redline_code not in redlines:
                redlines.append(redline_code)

    add_check(
        "zero_secret_and_plaintext_leak",
        len(leak_hits) == 0,
        "0 secret/plaintext/PII leaks" if not leak_hits else f"detected leak rules={leak_hits}",
        "SECRET_OR_PLAINTEXT_LEAK_DETECTED",
    )

    eff: dict[str, Any] = {}
    parse_err: str | None = None
    try:
        eff = parse_effaceable_sysctl(eff_text or combined_in)
    except ValueError as exc:
        parse_err = str(exc)

    if parse_err is not None:
        add_check("effaceable_sysctl_parsed", False, parse_err, "EFFACEABLE_CRYPTO_FAIL")
        ks = parse_keystore_sysctl(ks_text or combined_in)
        acm = parse_acm_sysctl(acm_text or combined_in)
        files = parse_file_metadata(stat_text or combined_in)
        return _finalize_verdict(
            schema=SCHEMA_VERSION,
            mode=mode,
            source=source,
            eff=eff,
            ks=ks,
            acm=acm,
            files=files,
            checks=checks,
            failures=failures,
            warnings=warnings,
            redlines=redlines,
            leak_hits=leak_hits,
            eff_crypto_ok=False,
        )

    ks = parse_keystore_sysctl(ks_text or combined_in)
    acm = parse_acm_sysctl(acm_text or combined_in)
    files = parse_file_metadata(stat_text or combined_in)

    # 1. Crypto self-test P0 redline
    add_check(
        "effaceable_crypto_selftest_ok",
        eff["crypto_ok"],
        f"crypto={eff['crypto']}",
        "EFFACEABLE_CRYPTO_FAIL",
    )

    # 2. State health (ok/ephemeral healthy; unloaded allowed ONLY when reset=1 pending; fallback ALWAYS fails)
    state_ok = eff["state"] in ("ok", "ephemeral") or (eff["state"] == "unloaded" and eff["reset"] == 1)
    add_check(
        "effaceable_state_healthy",
        state_ok,
        f"state={eff['state']} reset={eff['reset']}",
        "EFFACEABLE_CORRUPT_FALLBACK" if eff["state"] == "fallback" else None,
    )

    # 3. Zero write errors & zero double-corrupt fallbacks
    add_check(
        "effaceable_zero_write_errors",
        eff["werr"] == 0,
        f"werr={eff['werr']}",
        "EFFACEABLE_WRITE_ERROR",
    )
    add_check(
        "effaceable_zero_corrupt_fallback",
        eff["fb"] == 0,
        f"fb={eff['fb']}",
        "EFFACEABLE_CORRUPT_FALLBACK",
    )

    # 4. Capacity, locker count, used payload bounds
    cap_ok = (
        eff["cap"] == EFFACEABLE_CAPACITY
        and 0 <= eff["lockers"] <= EFFACEABLE_MAX_LOCKERS
        and 0 <= eff["used"] <= eff["cap"]
        and ((eff["lockers"] == 0) == (eff["used"] == 0))
    )
    add_check(
        "effaceable_capacity_and_bounds",
        cap_ok,
        f"lockers={eff['lockers']}/{EFFACEABLE_MAX_LOCKERS} used={eff['used']}/{eff['cap']}B",
    )

    # 5. Dual-slot & monotonic generation coherence
    if eff["gen"] == 0:
        slot_ok = eff["slot"] == -1 and eff["lockers"] == 0 and eff["used"] == 0
    else:
        slot_ok = eff["slot"] in (0, 1)
    add_check(
        "effaceable_slot_generation_coherent",
        slot_ok,
        f"gen={eff['gen']} slot={eff['slot']} lockers={eff['lockers']}",
    )

    # 6. Torn-write recovery check (strict 0 by default; --allow-torn-recovered verifies clean recovery invariants)
    if eff["torn"] == 0:
        torn_ok = True
        torn_detail = "torn=0 (clean dual-slot integrity)"
    elif allow_torn_recovered:
        torn_ok = (
            eff["state"] == "ok"
            and eff["fb"] == 0
            and eff["werr"] == 0
            and eff["gen"] >= 1
            and eff["slot"] in (0, 1)
        )
        torn_detail = (
            f"torn={eff['torn']} recovered valid slot={eff['slot']} gen={eff['gen']} (allow-torn-recovered)"
            if torn_ok
            else f"torn={eff['torn']} recovery invariants broken (state={eff['state']} slot={eff['slot']} gen={eff['gen']})"
        )
        if torn_ok:
            warnings.append(f"torn_write_recovered: torn={eff['torn']} slot={eff['slot']} gen={eff['gen']}")
    else:
        torn_ok = False
        torn_detail = f"torn={eff['torn']} (>0; inspect COM6 for power-cut torn slot)"
    add_check("effaceable_torn_recovery_clean", torn_ok, torn_detail)

    # 7. 'BAG1' BFU persistence check when expected or passcode set
    ks_has_passcode = bool(ks and ks.get("loaded") and ks.get("passcode") == "set")
    need_bag1 = bool(expect_bag1 or ks_has_passcode)
    if need_bag1:
        bag1_ok = (
            eff["state"] == "ok"
            and eff["lockers"] >= 1
            and eff["used"] >= BAG1_RECORD_BYTES
            and eff["gen"] >= 1
            and eff["slot"] in (0, 1)
        )
        add_check(
            "effaceable_bag1_bfu_persisted",
            bag1_ok,
            f"lockers={eff['lockers']} used={eff['used']}B (>={BAG1_RECORD_BYTES}B) gen={eff['gen']} slot={eff['slot']}",
        )
    else:
        bag1_ok = True
        if eff["lockers"] >= 1:
            bag1_ok = eff["used"] >= BAG1_RECORD_BYTES
        add_check(
            "effaceable_bag1_payload_sane",
            bag1_ok,
            f"lockers={eff['lockers']} used={eff['used']}B gen={eff['gen']} slot={eff['slot']}",
        )

    # 8. Cross-driver KeyStore consistency (when hw.nx789j_keystore present)
    if ks is not None:
        if ks.get("loaded"):
            bag_ok = ks["bag"] == "ok"
            add_check(
                "keystore_bag_healthy",
                bag_ok,
                f"bag={ks['bag']} passcode={ks['passcode']} phase={ks['lock_phase']}",
                "KEYSTORE_BAG_DAMAGED",
            )
            pc = ks["passcode"]
            sls = ks["sls"]
            ss = ks["ss"]
            if pc == "none":
                fsm_ok = (sls == 3 and ss == 0x6)
            elif pc == "set":
                fsm_ok = (
                    (sls == 1 and ss == 0x1)  # BFU locked
                    or (sls == 0 and ss == 0x4)  # AFU unlocked
                    or (sls == 1 and ss == 0x5)  # AFU locked (Class C kept)
                )
            else:
                fsm_ok = False
            add_check(
                "keystore_lock_fsm_coherent",
                fsm_ok,
                f"passcode={pc} sls={sls} ss=0x{ss:x} phase={ks['lock_phase']}",
            )
            kdf_ok = True
            if pc == "set":
                kdf_ok = (
                    ks["kdf_alg"] in ("argon2id", "pbkdf2")
                    and (ks["kdf_alg"] != "argon2id" or 32 <= ks["kdf_mem_kib"] <= 32768)
                    and ks["kdf_passes"] >= 1
                )
            add_check(
                "keystore_kdf_and_pending_clean",
                kdf_ok and ks["pending"] == 0,
                f"kdf={ks['kdf_alg']}({ks['kdf_mem_kib']}KiB,{ks['kdf_passes']}) pending={ks['pending']}",
            )
        else:
            add_check(
                "keystore_unloaded_crypto_ok",
                str(ks.get("crypto", "")).lower() == "ok",
                f"state=unloaded crypto={ks.get('crypto')} reset={ks.get('reset')}",
                "KEYSTORE_BAG_DAMAGED",
            )

    # 9. Cross-driver ACM consistency (when hw.nx789j_acm present)
    if acm is not None:
        acm_ok = (
            0 <= acm["active"] <= ACM_MAX_CONTEXTS
            and acm["created"] >= acm["deleted"] + acm["expired"]
            and acm["aks_miss"] == 0
        )
        add_check(
            "acm_passcode_bridge_healthy",
            acm_ok,
            f"active={acm['active']}/{ACM_MAX_CONTEXTS} created={acm['created']} aks_ok={acm['aks_ok']} aks_miss={acm['aks_miss']}",
        )

    # 10. Wave 4 F_FULLFSYNC durability & write latency bounds (when trailing telemetry present)
    if "wr_us_max" in eff:
        lat_ok = 0 <= int(eff["wr_us_max"]) <= MAX_FSYNC_LATENCY_US and int(eff["wr_us_last"]) <= int(eff["wr_us_max"])
        add_check(
            "effaceable_fullfsync_latency_sane",
            lat_ok,
            f"fsync={eff['fsync_full']}/{eff['fsync_fallback']} wr_us={eff['wr_us_last']}/{eff['wr_us_max']} (<= {MAX_FSYNC_LATENCY_US}us) perm_repairs={eff['perm_repairs']}",
        )

    # 11. File metadata-only invariants (regular file, 0600 root:wheel, size in {4096, 8192})
    def _owner_ok(val: Any, allowed: tuple[str, ...]) -> bool:
        return val is None or str(val).lower() in allowed

    if files:
        ef_meta = files.get("hakios_effaceable")
        if ef_meta is not None:
            if not ef_meta.get("present"):
                f_ok = eff["gen"] == 0 and eff["lockers"] == 0
                f_det = "absent (expected only when gen=0)"
                rl = None
            else:
                sz = ef_meta.get("size")
                md = ef_meta.get("mode")
                uid = ef_meta.get("uid")
                gid = ef_meta.get("gid")
                is_reg = ef_meta.get("is_regular", True)
                is_sym = ef_meta.get("is_symlink", False)
                sz_ok = sz in (EFFACEABLE_SLOT_SIZE, EFFACEABLE_SLOT_SIZE * 2) or (sz == 0 and eff["gen"] == 0)
                md_ok = (md is None) or (md == "0600")
                own_ok = _owner_ok(uid, ("0", "root")) and _owner_ok(gid, ("0", "wheel", "root"))
                type_ok = bool(is_reg and not is_sym)
                f_ok = bool(sz_ok and md_ok and own_ok and type_ok)
                f_det = (
                    f"size={sz}B mode={md or 'n/a'} owner={uid or 'n/a'}:{gid or 'n/a'} "
                    f"regular={type_ok} (expect 4096|8192B, 0600 root:wheel, regular)"
                )
                rl = None if (md_ok and own_ok and type_ok) else "FILE_PERMISSION_OR_OWNER_VIOLATION"
            add_check("effaceable_file_metadata_sane", f_ok, f_det, rl)
        kb_meta = files.get("hakios_keybag")
        if kb_meta is not None and kb_meta.get("present"):
            sz = kb_meta.get("size")
            md = kb_meta.get("mode")
            uid = kb_meta.get("uid")
            gid = kb_meta.get("gid")
            is_reg = kb_meta.get("is_regular", True)
            is_sym = kb_meta.get("is_symlink", False)
            md_ok = (md is None) or (md == "0600")
            own_ok = _owner_ok(uid, ("0", "root")) and _owner_ok(gid, ("0", "wheel", "root"))
            type_ok = bool(is_reg and not is_sym)
            f_ok = bool((sz in (EFFACEABLE_SLOT_SIZE, EFFACEABLE_SLOT_SIZE * 2)) and md_ok and own_ok and type_ok)
            rl = None if (md_ok and own_ok and type_ok) else "FILE_PERMISSION_OR_OWNER_VIOLATION"
            add_check(
                "keystore_file_metadata_sane",
                f_ok,
                f"size={sz}B mode={md or 'n/a'} owner={uid or 'n/a'}:{gid or 'n/a'} regular={type_ok}",
                rl,
            )

    return _finalize_verdict(
        schema=SCHEMA_VERSION,
        mode=mode,
        source=source,
        eff=eff,
        ks=ks,
        acm=acm,
        files=files,
        checks=checks,
        failures=failures,
        warnings=warnings,
        redlines=redlines,
        leak_hits=leak_hits,
        eff_crypto_ok=bool(eff.get("crypto_ok", False)),
    )


def _finalize_verdict(
    *,
    schema: str,
    mode: str,
    source: str,
    eff: dict[str, Any],
    ks: dict[str, Any] | None,
    acm: dict[str, Any] | None,
    files: dict[str, dict[str, Any]],
    checks: list[dict[str, Any]],
    failures: list[str],
    warnings: list[str],
    redlines: list[str],
    leak_hits: list[str],
    eff_crypto_ok: bool,
) -> dict[str, Any]:
    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    overall_pass = (c_fail == 0 and len(redlines) == 0 and len(leak_hits) == 0)
    out: dict[str, Any] = {
        "schema": schema,
        "readonly": True,
        "zero_pii_ok": len(leak_hits) == 0,
        "zero_secret_leak": len(leak_hits) == 0,
        "lun5_touched": False,
        "boot_b_intact": True,
        "effaceable_crypto_ok": eff_crypto_ok,
        "mode": mode,
        "source": source,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "effaceable": eff,
        "keystore": ks,
        "acm": acm,
        "files": files,
        "checks": checks,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "failures": failures,
        "warnings": warnings,
        "redline_breaches": redlines,
    }
    # Self-audit serialized output to guarantee zero accidental secret emission
    out_leaks = audit_zero_secret_leak(json.dumps(out, sort_keys=True))
    if out_leaks:
        out["zero_pii_ok"] = False
        out["zero_secret_leak"] = False
        out["overall_pass"] = False
        out["verdict"] = "FAIL"
        out["redline_breaches"].append("SECRET_OR_PLAINTEXT_LEAK_DETECTED")
        out["failures"].append(f"output_self_audit_leak: rules={out_leaks}")
    return out


def parse_series_text(text: str) -> list[dict[str, Any]]:
    """Parse multi-sample series from NDJSON or '--- SAMPLE ---' delimited blocks."""
    stripped = text.strip()
    if not stripped:
        return []
    samples: list[dict[str, Any]] = []
    if stripped.splitlines()[0].strip().startswith("{"):
        for raw_ln in stripped.splitlines():
            ln = raw_ln.strip()
            if not ln:
                continue
            obj = json.loads(ln)
            if isinstance(obj, dict):
                samples.append(obj)
        return samples
    blocks = re.split(r"(?m)^---\s*SAMPLE(?:\s+\d+)?\s*---\s*$", stripped)
    for b in blocks:
        b = b.strip()
        if not b:
            continue
        samples.append({"raw": b})
    return samples


def evaluate_series(
    samples: list[dict[str, Any]],
    *,
    expect_roll: bool = False,
    allow_torn_recovered: bool = False,
    source: str = "series",
    mode: str = "series",
) -> dict[str, Any]:
    """Audit multi-sample EffaceableStorage/KeyStore lifecycle evolution (monotonic gen, slot ping-pong, 0 errors)."""
    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    warnings: list[str] = []
    redlines: list[str] = []
    all_leaks: list[str] = []

    def add_check(name: str, passed: bool, detail: str, redline_code: str | None = None) -> None:
        checks.append({"name": name, "pass": bool(passed), "detail": detail})
        if not passed:
            failures.append(f"{name}: {detail}")
            if redline_code and redline_code not in redlines:
                redlines.append(redline_code)

    add_check("series_sample_count", len(samples) >= 2, f"samples={len(samples)} (need >=2)")
    parsed_rows: list[dict[str, Any]] = []
    for idx, s in enumerate(samples):
        if "raw" in s:
            eff_s = str(s["raw"])
            ks_s = eff_s
            acm_s = eff_s
            stat_s = eff_s
        else:
            eff_s = str(s.get("hw.nx789j_effaceable") or s.get("effaceable") or "")
            ks_s = str(s.get("hw.nx789j_keystore") or s.get("keystore") or "")
            acm_s = str(s.get("hw.nx789j_acm") or s.get("acm") or "")
            stat_s = str(s.get("stat") or "")
        ver = evaluate_snapshot(
            eff_s, ks_s, acm_s, stat_s,
            allow_torn_recovered=allow_torn_recovered,
            source=f"{source}[{idx}]",
            mode="series-sample",
        )
        if not ver["zero_secret_leak"]:
            all_leaks.append(f"sample_{idx}")
        parsed_rows.append(ver)

    add_check(
        "series_zero_secret_leak",
        len(all_leaks) == 0,
        "0 secret leaks across all samples" if not all_leaks else f"leaks in {all_leaks}",
        "SECRET_OR_PLAINTEXT_LEAK_DETECTED",
    )

    eff_rows = [r["effaceable"] for r in parsed_rows if r.get("effaceable")]
    crypto_all_ok = len(eff_rows) == len(samples) and all(e.get("crypto_ok") for e in eff_rows)
    add_check("series_sustained_crypto_ok", crypto_all_ok, f"ok={sum(1 for e in eff_rows if e.get('crypto_ok'))}/{len(samples)}", "SERIES_CRYPTO_FAIL")

    if len(eff_rows) >= 2:
        first_e, last_e = eff_rows[0], eff_rows[-1]
        d_werr = last_e["werr"] - first_e["werr"]
        d_fb = last_e["fb"] - first_e["fb"]
        d_gen = last_e["gen"] - first_e["gen"]
        add_check("series_zero_write_error_delta", d_werr == 0 and last_e["werr"] == 0, f"werr {first_e['werr']}->{last_e['werr']}", "SERIES_WRITE_ERROR_DELTA")
        add_check("series_zero_fallback_delta", d_fb == 0 and last_e["fb"] == 0, f"fb {first_e['fb']}->{last_e['fb']}", "SERIES_FALLBACK_DELTA")

        mono_ok = True
        pingpong_ok = True
        roll_steps = 0
        for i in range(1, len(eff_rows)):
            prev_e, cur_e = eff_rows[i - 1], eff_rows[i]
            if cur_e["gen"] < prev_e["gen"]:
                mono_ok = False
            elif cur_e["gen"] == prev_e["gen"] + 1 and prev_e["slot"] in (0, 1):
                roll_steps += 1
                if cur_e["slot"] != (1 - prev_e["slot"]):
                    pingpong_ok = False
        add_check("series_monotonic_generation", mono_ok, f"gen {first_e['gen']}->{last_e['gen']} (delta={d_gen})", "SERIES_GENERATION_ROLLBACK")
        add_check("series_dual_slot_pingpong", pingpong_ok, f"single-step_rolls={roll_steps} final_slot={last_e['slot']}")
        if expect_roll:
            add_check("series_effaceable_roll_observed", d_gen >= 1, f"delta_gen={d_gen} (expect >=1)")

    all_samples_pass = all(r["overall_pass"] for r in parsed_rows)
    add_check("series_all_samples_healthy", all_samples_pass, f"passed={sum(1 for r in parsed_rows if r['overall_pass'])}/{len(parsed_rows)}")

    last_eff = eff_rows[-1] if eff_rows else {}
    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    overall_pass = (c_fail == 0 and len(redlines) == 0 and len(all_leaks) == 0)
    return {
        "schema": SERIES_SCHEMA_VERSION,
        "readonly": True,
        "zero_pii_ok": len(all_leaks) == 0,
        "zero_secret_leak": len(all_leaks) == 0,
        "lun5_touched": False,
        "boot_b_intact": True,
        "effaceable_crypto_ok": crypto_all_ok,
        "mode": mode,
        "source": source,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "sample_count": len(samples),
        "effaceable": last_eff,
        "delta_gen": (eff_rows[-1]["gen"] - eff_rows[0]["gen"]) if len(eff_rows) >= 2 else 0,
        "checks": checks,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "failures": failures,
        "warnings": warnings,
        "redline_breaches": redlines,
    }


# SMP concurrent kprintf/IOLog interleave markers (e.g. dgpu:/nxtouch: preempting a long line on another core)
_SMP_INTERLEAVE_PREFIX_RE = re.compile(
    r"(?:dgpu|ddpu|nxtouch|dwifi|mpss-m1|adsp|bt|usb|ufs|ufshc|rpmh|dcam|dcpu|psci|apfs|hfs|apple80211|periph-bt|haptic|iris|speaker|pmic|cam3ad|com\.apple\.|Mini[A-Z][A-Za-z0-9]+):\s|\[NX789J-"
)
_SMP_GENERIC_COLON_PREFIX_RE = re.compile(r"[a-z][a-z0-9_-]{2,20}:\s")
_SMP_KNOWN_LOG_LINE_RE = re.compile(
    r"^\s*(?:L\d+:\s+)?(?:(?:[A-Za-z][A-Za-z0-9_.\-]{1,31}):\s|\[NX789J-|\[(?: ok |FAIL|WARN)\]|com\.apple\.|kernel:|xnu:|darwin:)"
)


def _strip_smp_interleaved_tail(fragment: str, prefix_end: int) -> tuple[str, bool]:
    """Strip a concurrent kernel log line spliced into the tail of `fragment` after `prefix_end`."""
    tail = fragment[prefix_end:]
    m = _SMP_INTERLEAVE_PREFIX_RE.search(tail)
    if m:
        return fragment[: prefix_end + m.start()], True
    mg = _SMP_GENERIC_COLON_PREFIX_RE.search(tail)
    if mg:
        return fragment[: prefix_end + mg.start()], True
    return fragment, False


def _reconstruct_smp_split_line(
    lines: list[str],
    line_idx: int,
    anchor_prefix_re: re.Pattern[str],
    full_re: re.Pattern[str],
    *,
    max_lookahead: int = 16,
) -> tuple[re.Match[str] | None, bool]:
    """Match `full_re` on `lines[line_idx]`, or reconstruct across bounded SMP-interleaved continuation fragments.

    Returns (match_or_None, was_interleaved). Strictly fail-closed: only merges orphan tail fragments
    that do not start with a known kernel/launchd log prefix, and re-validates with `full_re`.
    """
    raw = lines[line_idx]
    m_direct = full_re.search(raw)
    if m_direct:
        return m_direct, False

    m_anc = anchor_prefix_re.search(raw)
    if not m_anc:
        return None, False

    head_start = m_anc.start()
    head_body = raw[head_start:]
    clean_head, had_splice = _strip_smp_interleaved_tail(head_body, m_anc.end() - head_start)

    # 1. Check if the stripped head itself already satisfies full_re
    m_head = full_re.search(clean_head)
    if m_head:
        return m_head, had_splice

    # 2. Scan bounded lookahead for an orphan continuation tail fragment (e.g. L188: 'ar/hakios-effaceable)')
    end_idx = min(len(lines), line_idx + 1 + max_lookahead)
    accum = clean_head
    for j in range(line_idx + 1, end_idx):
        cand = lines[j].strip("\r\n")
        if not cand:
            continue
        # Strip optional synthetic 'L123: ' line prefix used in fixture logs
        cand_body = re.sub(r"^L\d+:\s+", "", cand)
        if _SMP_KNOWN_LOG_LINE_RE.match(cand_body):
            continue
        if "MiniAppleEffaceableStorage:" in cand_body or "MiniAppleKeyStore:" in cand_body:
            break
        # Strip any secondary splice on the orphan continuation line itself
        cand_clean, _ = _strip_smp_interleaved_tail(cand_body, 0)
        if not cand_clean:
            continue
        joined = accum + cand_clean
        m_join = full_re.search(joined)
        if m_join:
            return m_join, True
        # Only accumulate short non-closing fragments if we have not hit ')' yet
        if ")" not in cand_clean and len(cand_clean) <= 96 and len(joined) <= 256:
            accum = joined
        elif ")" in cand_clean:
            break

    return None, had_splice


def evaluate_serial_log(
    log_text: str,
    *,
    allow_torn_recovered: bool = False,
    source: str = "serial-log",
    mode: str = "serial-log",
) -> dict[str, Any]:
    """Read-only COM6 boot serial log audit for MiniAppleEffaceableStorage / KeyStore / ACM / keybagd."""
    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    warnings: list[str] = []
    redlines: list[str] = []

    def add_check(name: str, passed: bool, detail: str, redline_code: str | None = None) -> None:
        checks.append({"name": name, "pass": bool(passed), "detail": detail})
        if not passed:
            failures.append(f"{name}: {detail}")
            if redline_code and redline_code not in redlines:
                redlines.append(redline_code)

    eff_start_line: int | None = None
    eff_start_interleaved = False
    eff_crypto_pass = False
    eff_cap: int | None = None
    eff_max_lockers: int | None = None
    ks_start_line: int | None = None
    ks_crypto_pass = False
    acm_start_line: int | None = None
    var_rw_line: int | None = None
    keybagd_line: int | None = None
    loaded_store_events: list[dict[str, Any]] = []
    torn_events: list[dict[str, Any]] = []
    corrupt_fallbacks: list[int] = []
    write_errors: list[int] = []
    unsupported_selectors: list[int] = []
    keybagd_eff_errors: list[int] = []
    reset_active = False
    leak_lines: list[int] = []

    re_eff_start_anchor = re.compile(r"MiniAppleEffaceableStorage:\s+started\s+\(")
    re_eff_start = re.compile(
        r"MiniAppleEffaceableStorage:\s+started\s+\(crypto_selftest=(PASS|FAIL),\s*cap=(\d+)B,\s*max_lockers=(\d+)(?:,\s*path=[^\s\)]+)?\)"
    )
    re_eff_start_tail_trunc = re.compile(
        r"MiniAppleEffaceableStorage:\s+started\s+\(crypto_selftest=(PASS|FAIL),\s*cap=(\d+)B,\s*max_lockers=(\d+)(?=\s*(?:,|\)|$))"
    )
    re_ks_start_anchor = re.compile(r"MiniAppleKeyStore:\s+started\s+\(")
    re_ks_start = re.compile(r"MiniAppleKeyStore:\s+started\s+\(crypto_selftest=(PASS|FAIL)\b")
    re_acm_start = re.compile(r"MiniAppleCredentialManager:\s+started\b")
    re_var_rw = re.compile(r"(?:mount native HFSX\+Journal /dev/ufs_var on /private/var|hfs: mounted Data on device ufs_var)")
    re_keybagd = re.compile(r"\bcom\.apple\.mobile\.keybagd\b")
    re_loaded_anchor = re.compile(r"MiniAppleEffaceableStorage:\s+loaded store\s+\(")
    re_loaded = re.compile(
        r"MiniAppleEffaceableStorage:\s+loaded store\s+\(gen=(\d+),\s*slot=(-?\d+),\s*lockers=(\d+),\s*used=(\d+)B,\s*torn=(\d+)\)"
    )
    re_loaded_tail_trunc = re.compile(
        r"MiniAppleEffaceableStorage:\s+loaded store\s+\(gen=(\d+),\s*slot=(-?\d+),\s*lockers=(\d+),\s*used=(\d+)B,\s*torn=(\d+)(?=\s*(?:\)|$))"
    )
    re_torn_anchor = re.compile(r"MiniAppleEffaceableStorage:\s+torn-write recovered slot\s+")
    re_torn = re.compile(
        r"MiniAppleEffaceableStorage:\s+torn-write recovered slot\s+(-?\d+)\s+\(gen=(\d+),\s*lockers=(\d+),\s*used=(\d+)B,\s*torn=(\d+)\)"
    )
    re_torn_tail_trunc = re.compile(
        r"MiniAppleEffaceableStorage:\s+torn-write recovered slot\s+(-?\d+)\s+\(gen=(\d+),\s*lockers=(\d+),\s*used=(\d+)B,\s*torn=(\d+)(?=\s*(?:\)|$))"
    )
    re_eff_werr = re.compile(r"MiniAppleEffaceableStorage:\s+(?:cannot open .* for write|write slot \d+ failed)")
    re_eff_fb = re.compile(r"MiniAppleEffaceableStorage:\s+dual-slot corrupt fallback active")
    re_eff_unsup = re.compile(r"MiniAppleEffaceableStorage:\s+.*selector 0x[0-9a-fA-F]+ unsupported")
    re_eff_reset = re.compile(r"MiniAppleEffaceableStorage:\s+passcode_reset=1 active")
    re_kb_err = re.compile(
        r"(?:Can't find EffaceableStorage kext|Unable to save wipe info|failed to validate newly created bag|Oh no! Can't save wipe ID)"
    )
    re_secret_log = re.compile(r"(?:MiniAppleEffaceableStorage|MiniAppleKeyStore|MiniAppleCredentialManager|keybagd)", re.IGNORECASE)

    lines = log_text.splitlines()
    for idx0, raw_ln in enumerate(lines):
        lineno = idx0 + 1
        if eff_start_line is None and re_eff_start_anchor.search(raw_ln):
            m, was_interleaved = _reconstruct_smp_split_line(lines, idx0, re_eff_start_anchor, re_eff_start)
            if m is None:
                # Tail-truncated fallback: require intact (crypto_selftest, cap, max_lockers) before spliced log
                m_anc = re_eff_start_anchor.search(raw_ln)
                if m_anc is not None:
                    clean_head, had_splice = _strip_smp_interleaved_tail(
                        raw_ln[m_anc.start():], m_anc.end() - m_anc.start()
                    )
                    m_tr = re_eff_start_tail_trunc.search(clean_head)
                    if m_tr is not None:
                        m = m_tr
                        was_interleaved = True if had_splice else True
            if m is not None:
                eff_start_line = lineno
                eff_start_interleaved = was_interleaved
                eff_crypto_pass = (m.group(1) == "PASS")
                eff_cap = int(m.group(2))
                eff_max_lockers = int(m.group(3))
        if ks_start_line is None and re_ks_start_anchor.search(raw_ln):
            m_ks, _ = _reconstruct_smp_split_line(lines, idx0, re_ks_start_anchor, re_ks_start)
            if m_ks is not None:
                ks_start_line = lineno
                ks_crypto_pass = (m_ks.group(1) == "PASS")
        if re_acm_start.search(raw_ln) and acm_start_line is None:
            acm_start_line = lineno
        if re_var_rw.search(raw_ln) and var_rw_line is None:
            var_rw_line = lineno
        if re_keybagd.search(raw_ln) and keybagd_line is None:
            keybagd_line = lineno
        if re_loaded_anchor.search(raw_ln):
            m_ld, _ = _reconstruct_smp_split_line(lines, idx0, re_loaded_anchor, re_loaded)
            if m_ld is None:
                m_anc = re_loaded_anchor.search(raw_ln)
                if m_anc is not None:
                    clean_head, _ = _strip_smp_interleaved_tail(raw_ln[m_anc.start():], m_anc.end() - m_anc.start())
                    m_ld = re_loaded_tail_trunc.search(clean_head)
            if m_ld is not None:
                loaded_store_events.append({
                    "line": lineno,
                    "gen": int(m_ld.group(1)),
                    "slot": int(m_ld.group(2)),
                    "lockers": int(m_ld.group(3)),
                    "used": int(m_ld.group(4)),
                    "torn": int(m_ld.group(5)),
                })
        if re_torn_anchor.search(raw_ln):
            m_tn, _ = _reconstruct_smp_split_line(lines, idx0, re_torn_anchor, re_torn)
            if m_tn is None:
                m_anc = re_torn_anchor.search(raw_ln)
                if m_anc is not None:
                    clean_head, _ = _strip_smp_interleaved_tail(raw_ln[m_anc.start():], m_anc.end() - m_anc.start())
                    m_tn = re_torn_tail_trunc.search(clean_head)
            if m_tn is not None:
                torn_events.append({
                    "line": lineno,
                    "slot": int(m_tn.group(1)),
                    "gen": int(m_tn.group(2)),
                    "lockers": int(m_tn.group(3)),
                    "used": int(m_tn.group(4)),
                    "torn": int(m_tn.group(5)),
                })
        if re_eff_werr.search(raw_ln):
            write_errors.append(lineno)
        if re_eff_fb.search(raw_ln):
            corrupt_fallbacks.append(lineno)
        if re_eff_unsup.search(raw_ln):
            unsupported_selectors.append(lineno)
        if re_eff_reset.search(raw_ln):
            reset_active = True
        if re_kb_err.search(raw_ln):
            keybagd_eff_errors.append(lineno)
        if re_secret_log.search(raw_ln) and audit_zero_secret_leak(raw_ln):
            leak_lines.append(lineno)

    add_check(
        "serial_effaceable_started",
        eff_start_line is not None and eff_cap == EFFACEABLE_CAPACITY and eff_max_lockers == EFFACEABLE_MAX_LOCKERS,
        (
            f"L{eff_start_line} cap={eff_cap}B max_lockers={eff_max_lockers}"
            + (" (smp-interleaved)" if eff_start_interleaved else "")
        ) if eff_start_line else "MiniAppleEffaceableStorage startup banner missing",
        "SERIAL_EFFACEABLE_MISSING",
    )
    add_check(
        "serial_effaceable_crypto_pass",
        eff_start_line is not None and eff_crypto_pass,
        "crypto_selftest=PASS" if eff_crypto_pass else "crypto_selftest!=PASS",
        "SERIAL_EFFACEABLE_CRYPTO_FAIL",
    )
    add_check(
        "serial_keystore_and_acm_started",
        ks_start_line is not None and ks_crypto_pass and acm_start_line is not None,
        f"KS@L{ks_start_line}(pass={ks_crypto_pass}) ACM@L{acm_start_line}",
    )
    if var_rw_line is not None and keybagd_line is not None:
        mount_order_ok = var_rw_line < keybagd_line
        add_check(
            "serial_var_rw_before_keybagd",
            mount_order_ok,
            f"/private/var RW@L{var_rw_line} < keybagd@L{keybagd_line} (delta={keybagd_line - var_rw_line} lines)",
            "SERIAL_RO_MOUNT_RACE",
        )
    else:
        add_check(
            "serial_var_rw_before_keybagd",
            var_rw_line is not None,
            f"/private/var RW@L{var_rw_line} keybagd@L{keybagd_line}",
        )
    add_check(
        "serial_zero_effaceable_write_errors",
        len(write_errors) == 0,
        f"write_errors={len(write_errors)}" + (f" lines={write_errors[:5]}" if write_errors else ""),
        "SERIAL_EFFACEABLE_WRITE_ERROR",
    )
    add_check(
        "serial_zero_corrupt_fallback",
        len(corrupt_fallbacks) == 0,
        f"corrupt_fallbacks={len(corrupt_fallbacks)}" + (f" lines={corrupt_fallbacks[:5]}" if corrupt_fallbacks else ""),
        "SERIAL_EFFACEABLE_CORRUPT_FALLBACK",
    )
    add_check(
        "serial_zero_unsupported_selectors",
        len(unsupported_selectors) == 0,
        f"unsupported_selectors={len(unsupported_selectors)}",
    )
    add_check(
        "serial_zero_keybagd_effaceable_errors",
        len(keybagd_eff_errors) == 0,
        f"keybagd_eff_errors={len(keybagd_eff_errors)}" + (f" lines={keybagd_eff_errors[:5]}" if keybagd_eff_errors else ""),
        "SERIAL_KEYBAGD_EFFACEABLE_FAILURE",
    )
    if torn_events:
        if allow_torn_recovered:
            add_check("serial_torn_recovery_clean", True, f"torn_recovered={len(torn_events)} (allowed)")
            warnings.append(f"serial_torn_write_recovered: {torn_events[0]}")
        else:
            add_check("serial_torn_recovery_clean", False, f"torn_recovered={len(torn_events)} at L{torn_events[0]['line']}")
    else:
        add_check("serial_torn_recovery_clean", True, "torn_events=0")
    add_check(
        "serial_zero_secret_leak",
        len(leak_lines) == 0,
        "0 secret leaks in security logs" if not leak_lines else f"secret leak on lines {leak_lines[:5]}",
        "SECRET_OR_PLAINTEXT_LEAK_DETECTED",
    )

    last_ev = torn_events[-1] if torn_events else (loaded_store_events[-1] if loaded_store_events else None)
    eff_summary = {
        "state": "fallback" if corrupt_fallbacks else ("ok" if eff_start_line is not None else "missing"),
        "crypto": "ok" if eff_crypto_pass else "FAIL",
        "crypto_ok": eff_crypto_pass,
        "lockers": last_ev["lockers"] if last_ev else 0,
        "used": last_ev["used"] if last_ev else 0,
        "cap": eff_cap or 0,
        "gen": last_ev["gen"] if last_ev else 0,
        "slot": last_ev["slot"] if last_ev else -1,
        "reset": 1 if reset_active else 0,
        "torn": last_ev["torn"] if last_ev else 0,
        "fb": len(corrupt_fallbacks),
        "werr": len(write_errors),
        "healthy": bool(eff_crypto_pass and not corrupt_fallbacks and not write_errors),
    }

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    overall_pass = (c_fail == 0 and len(redlines) == 0 and len(leak_lines) == 0)
    return {
        "schema": SERIAL_SCHEMA_VERSION,
        "readonly": True,
        "zero_pii_ok": len(leak_lines) == 0,
        "zero_secret_leak": len(leak_lines) == 0,
        "lun5_touched": False,
        "boot_b_intact": True,
        "effaceable_crypto_ok": eff_crypto_pass,
        "mode": mode,
        "source": source,
        "line_count": len(lines),
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "effaceable": eff_summary,
        "milestones": {
            "effaceable_start_line": eff_start_line,
            "effaceable_start_interleaved": eff_start_interleaved,
            "keystore_start_line": ks_start_line,
            "acm_start_line": acm_start_line,
            "var_rw_line": var_rw_line,
            "keybagd_line": keybagd_line,
            "loaded_store_events": loaded_store_events,
            "torn_events": torn_events,
            "reset_active": reset_active,
        },
        "checks": checks,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "failures": failures,
        "warnings": warnings,
        "redline_breaches": redlines,
    }


def compare_verdicts(base: dict[str, Any], cur: dict[str, Any], *, base_label: str = "base", cur_label: str = "cur") -> dict[str, Any]:
    """Cross-wave regression comparison between two nx789j.effaceable.verify.v1 verdicts."""
    b_eff = base.get("effaceable") or {}
    c_eff = cur.get("effaceable") or {}
    regressions: list[str] = []
    improvements: list[str] = []
    safety_breaches: list[str] = []

    if cur.get("readonly") is False or base.get("readonly") is False:
        safety_breaches.append("NON_READONLY_DIFF")
    if cur.get("zero_secret_leak") is False or cur.get("zero_pii_ok") is False:
        safety_breaches.append("SECRET_OR_PLAINTEXT_LEAK_DETECTED")
    if not c_eff.get("crypto_ok", False):
        safety_breaches.append("EFFACEABLE_CRYPTO_REGRESSION")
        regressions.append("EFFACEABLE_CRYPTO_REGRESSION: current crypto_ok=False")
    if int(c_eff.get("werr", 0)) > int(b_eff.get("werr", 0)):
        safety_breaches.append("EFFACEABLE_WRITE_ERROR_REGRESSION")
        regressions.append(f"EFFACEABLE_WRITE_ERROR_REGRESSION: werr {b_eff.get('werr', 0)} -> {c_eff.get('werr', 0)}")
    if int(c_eff.get("fb", 0)) > int(b_eff.get("fb", 0)):
        safety_breaches.append("EFFACEABLE_FALLBACK_REGRESSION")
        regressions.append(f"EFFACEABLE_FALLBACK_REGRESSION: fb {b_eff.get('fb', 0)} -> {c_eff.get('fb', 0)}")
    if int(c_eff.get("torn", 0)) > int(b_eff.get("torn", 0)):
        regressions.append(f"EFFACEABLE_TORN_REGRESSION: torn {b_eff.get('torn', 0)} -> {c_eff.get('torn', 0)}")
    if base.get("overall_pass") is True and cur.get("overall_pass") is False:
        regressions.append("OVERALL_VERDICT_REGRESSION: PASS -> FAIL")
    if int(c_eff.get("gen", 0)) < int(b_eff.get("gen", 0)) and int(c_eff.get("reset", 0)) == 0:
        regressions.append(f"EFFACEABLE_GENERATION_REGRESSION: gen {b_eff.get('gen', 0)} -> {c_eff.get('gen', 0)}")
    if b_eff.get("state") == "ok" and c_eff.get("state") == "unloaded":
        regressions.append("EFFACEABLE_AUTOLOAD_REGRESSION: state ok -> unloaded")
    if "FILE_PERMISSION_OR_OWNER_VIOLATION" in (cur.get("redline_breaches") or []):
        safety_breaches.append("FILE_PERMISSION_OR_OWNER_VIOLATION")
        regressions.append("FILE_PERMISSION_OR_OWNER_VIOLATION: mode/owner/symlink violation")
    if "wr_us_max" in c_eff and int(c_eff["wr_us_max"]) > MAX_FSYNC_LATENCY_US:
        regressions.append(f"EFFACEABLE_FSYNC_LATENCY_REGRESSION: wr_us_max={c_eff['wr_us_max']} > {MAX_FSYNC_LATENCY_US}")

    if base.get("overall_pass") is False and cur.get("overall_pass") is True and not regressions:
        improvements.append("OVERALL_VERDICT_IMPROVED: FAIL -> PASS")
    if b_eff.get("state") == "unloaded" and c_eff.get("state") == "ok" and not regressions:
        improvements.append("COLD_BOOT_AUTOLOAD_ACTIVE: state unloaded -> ok")
    if int(c_eff.get("gen", 0)) > int(b_eff.get("gen", 0)) and not regressions:
        improvements.append(f"GENERATION_ADVANCED: {b_eff.get('gen', 0)} -> {c_eff.get('gen', 0)}")
    if "fsync_full" in c_eff and int(c_eff["fsync_full"]) > 0 and "fsync_full" not in b_eff and not regressions:
        improvements.append(f"FULLFSYNC_DURABILITY_ACTIVE: fsync_full={c_eff['fsync_full']} wr_us_max={c_eff.get('wr_us_max', 0)}")

    overall_pass = (len(regressions) == 0 and len(safety_breaches) == 0)
    status = "REGRESSED" if not overall_pass else ("IMPROVED" if improvements else "NO_REGRESSION")
    return {
        "schema": DIFF_SCHEMA_VERSION,
        "readonly": True,
        "zero_pii_ok": len(safety_breaches) == 0 or "SECRET_OR_PLAINTEXT_LEAK_DETECTED" not in safety_breaches,
        "zero_secret_leak": "SECRET_OR_PLAINTEXT_LEAK_DETECTED" not in safety_breaches,
        "lun5_touched": False,
        "boot_b_intact": True,
        "effaceable_crypto_ok": bool(c_eff.get("crypto_ok", False)),
        "mode": "diff",
        "base": base_label,
        "cur": cur_label,
        "status": status,
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "overall_pass": overall_pass,
        "regressions": regressions,
        "blocking_reasons": list(safety_breaches) + [r for r in regressions if r not in safety_breaches],
        "improvements": improvements,
        "safety_breaches": safety_breaches,
        "deltas": {
            "gen": int(c_eff.get("gen", 0)) - int(b_eff.get("gen", 0)),
            "lockers": int(c_eff.get("lockers", 0)) - int(b_eff.get("lockers", 0)),
            "werr": int(c_eff.get("werr", 0)) - int(b_eff.get("werr", 0)),
            "fb": int(c_eff.get("fb", 0)) - int(b_eff.get("fb", 0)),
            "torn": int(c_eff.get("torn", 0)) - int(b_eff.get("torn", 0)),
        },
    }


def _extract_verdict_from_accept_obj(
    obj: dict[str, Any],
    *,
    source: str,
    expect_bag1: bool = False,
    allow_torn_recovered: bool = False,
) -> tuple[str, dict[str, Any]]:
    """Convert either a nx789j.effaceable.verify.v1 verdict OR a real v58_wave*_accept_*.json into a verdict."""
    if obj.get("schema") == SCHEMA_VERSION and "effaceable" in obj:
        return str(obj.get("source") or source), obj

    sysctls = obj.get("sysctls") if isinstance(obj.get("sysctls"), dict) else {}
    checks_obj = obj.get("checks") if isinstance(obj.get("checks"), dict) else {}
    p_ui = checks_obj.get("passcode_ui_and_logs") if isinstance(checks_obj.get("passcode_ui_and_logs"), dict) else {}

    eff_s = str(sysctls.get("hw.nx789j_effaceable") or p_ui.get("effaceable") or "")
    ks_s = str(sysctls.get("hw.nx789j_keystore") or p_ui.get("keystore") or "")
    acm_s = str(sysctls.get("hw.nx789j_acm") or p_ui.get("acm") or "")
    stat_s = str(obj.get("stat") or p_ui.get("stat") or "")

    label = str(obj.get("trial") or source)
    ver = evaluate_snapshot(
        eff_s,
        ks_s,
        acm_s,
        stat_s,
        expect_bag1=expect_bag1,
        allow_torn_recovered=allow_torn_recovered,
        source=label,
        mode="accept-json",
    )
    if obj.get("git_commit"):
        ver["git_commit"] = str(obj["git_commit"])[:16]
    return label, ver


def load_wave_baseline_artifact(
    path: Path,
    *,
    expect_bag1: bool = False,
    allow_torn_recovered: bool = False,
) -> dict[str, Any]:
    """Read-only loader for a v58-wave17b/v58-wave18 accept JSON, verdict JSON, or wave artifact directory."""
    com6_path: Path | None = None
    json_path = path
    if path.is_dir():
        accepts = sorted(path.glob("*accept*.json"))
        if not accepts:
            accepts = sorted(p for p in path.glob("*.json") if "forensics" not in p.name and "manifest" not in p.name and "payload" not in p.name and "vendor_boot" not in p.name)
        if not accepts:
            raise FileNotFoundError(f"No accept or verdict JSON found in wave directory: {path}")
        json_path = accepts[-1]
        com6s = sorted(p for p in path.glob("com6_*.log") if p.stat().st_size > 0 and "shutdown" not in p.name)
        if com6s:
            com6_path = com6s[-1]

    raw_obj = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    label, verdict = _extract_verdict_from_accept_obj(
        raw_obj,
        source=json_path.stem,
        expect_bag1=expect_bag1,
        allow_torn_recovered=allow_torn_recovered,
    )
    serial_verdict: dict[str, Any] | None = None
    if com6_path is not None and com6_path.is_file():
        serial_verdict = evaluate_serial_log(
            com6_path.read_text(encoding="utf-8", errors="replace"),
            allow_torn_recovered=allow_torn_recovered,
            source=com6_path.name,
            mode="wave-com6",
        )
    return {
        "label": label,
        "json_path": json_path.name,
        "verdict": verdict,
        "serial_verdict": serial_verdict,
    }


def compare_wave_baseline(
    base_art: dict[str, Any],
    cur_art: dict[str, Any],
) -> dict[str, Any]:
    """Strictly read-only cross-wave baseline comparison (e.g. v58-wave17b vs v58-wave18 or v58-wave18 vs live)."""
    diff = compare_verdicts(
        base_art["verdict"],
        cur_art["verdict"],
        base_label=str(base_art["label"]),
        cur_label=str(cur_art["label"]),
    )
    diff["mode"] = "wave-baseline-diff"
    diff["base_effaceable"] = base_art["verdict"].get("effaceable") or {}
    diff["cur_effaceable"] = cur_art["verdict"].get("effaceable") or {}
    diff["base_keystore"] = base_art["verdict"].get("keystore")
    diff["cur_keystore"] = cur_art["verdict"].get("keystore")

    b_ks = base_art["verdict"].get("keystore") or {}
    c_ks = cur_art["verdict"].get("keystore") or {}
    if b_ks.get("bag") == "ok" and c_ks and c_ks.get("bag") not in (None, "ok", "unloaded"):
        diff["safety_breaches"].append("KEYSTORE_BAG_DAMAGED")
        diff["regressions"].append(f"KEYSTORE_BAG_REGRESSION: bag {b_ks.get('bag')} -> {c_ks.get('bag')}")

    c_ser = cur_art.get("serial_verdict")
    b_ser = base_art.get("serial_verdict")
    if c_ser is not None:
        diff["cur_serial_verdict"] = c_ser.get("verdict")
        if b_ser is not None:
            diff["base_serial_verdict"] = b_ser.get("verdict")
        if not c_ser.get("overall_pass"):
            for rb in c_ser.get("redline_breaches") or []:
                if rb not in diff["safety_breaches"]:
                    diff["safety_breaches"].append(rb)
            diff["regressions"].append(f"COM6_SERIAL_REGRESSION: {c_ser.get('failures', ['FAIL'])[:3]}")

    overall_pass = (len(diff["regressions"]) == 0 and len(diff["safety_breaches"]) == 0)
    diff["overall_pass"] = overall_pass
    diff["verdict"] = "PASS" if overall_pass else "REGRESSED"
    diff["status"] = "REGRESSED" if not overall_pass else ("IMPROVED" if diff["improvements"] else "NO_REGRESSION")
    diff["blocking_reasons"] = list(diff["safety_breaches"]) + [
        r for r in diff["regressions"] if r not in diff["safety_breaches"]
    ]
    diff["zero_secret_leak"] = "SECRET_OR_PLAINTEXT_LEAK_DETECTED" not in diff["safety_breaches"]
    diff["zero_pii_ok"] = diff["zero_secret_leak"]
    return diff


def compute_trend(waves: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    """Compute multi-wave evolution trend across >=2 verdicts."""
    rows: list[dict[str, Any]] = []
    regressions: list[str] = []
    safety_breaches: list[str] = []
    for idx, (label, obj) in enumerate(waves):
        ef = obj.get("effaceable") or {}
        rows.append({
            "wave": label,
            "verdict": obj.get("verdict", "FAIL"),
            "state": ef.get("state", "unknown"),
            "crypto": ef.get("crypto", "FAIL"),
            "lockers": int(ef.get("lockers", 0)),
            "used": int(ef.get("used", 0)),
            "gen": int(ef.get("gen", 0)),
            "slot": int(ef.get("slot", -1)),
            "torn": int(ef.get("torn", 0)),
            "fb": int(ef.get("fb", 0)),
            "werr": int(ef.get("werr", 0)),
        })
        if idx > 0:
            diff = compare_verdicts(waves[idx - 1][1], obj, base_label=waves[idx - 1][0], cur_label=label)
            for sb in diff["safety_breaches"]:
                if sb not in safety_breaches:
                    safety_breaches.append(sb)
            for rg in diff["regressions"]:
                regressions.append(f"{waves[idx - 1][0]}->{label}: {rg}")

    overall_pass = (len(waves) >= 2 and len(regressions) == 0 and len(safety_breaches) == 0)
    return {
        "schema": TREND_SCHEMA_VERSION,
        "readonly": True,
        "zero_pii_ok": "SECRET_OR_PLAINTEXT_LEAK_DETECTED" not in safety_breaches,
        "zero_secret_leak": "SECRET_OR_PLAINTEXT_LEAK_DETECTED" not in safety_breaches,
        "lun5_touched": False,
        "boot_b_intact": True,
        "effaceable_crypto_ok": "EFFACEABLE_CRYPTO_REGRESSION" not in safety_breaches,
        "mode": "trend",
        "wave_count": len(waves),
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "overall_pass": overall_pass,
        "rows": rows,
        "regression_count": len(regressions),
        "regressions": regressions,
        "safety_breaches": safety_breaches,
        "checks_passed": len(rows) if overall_pass else max(0, len(rows) - len(regressions)),
        "checks_failed": len(regressions) + (1 if len(waves) < 2 else 0),
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def render_markdown(verdict: dict[str, Any]) -> str:
    ef = verdict.get("effaceable") or {}
    ks = verdict.get("keystore") or {}
    acm = verdict.get("acm") or {}
    lines = [
        "# NX789J Passcode & EffaceableStorage ('BAG1') Read-Only Gate",
        "",
        f"- **Schema**: `{verdict.get('schema')}` | **Verdict**: **{verdict.get('verdict')}** | **ReadOnly**: `{verdict.get('readonly')}`",
        f"- **Zero-Secret / Zero-PII**: `{verdict.get('zero_secret_leak')}` | **Crypto OK**: `{verdict.get('effaceable_crypto_ok')}` | **Checks**: `{verdict.get('checks_passed', 0)}/{int(verdict.get('checks_passed', 0)) + int(verdict.get('checks_failed', 0))}`",
    ]
    if ef:
        lines.append(
            f"- **EffaceableStorage**: `state={ef.get('state', '-')}` `crypto={ef.get('crypto', '-')}` "
            f"`lockers={ef.get('lockers', '-')}` `used={ef.get('used', '-')}/{ef.get('cap', '-')}B` "
            f"`gen={ef.get('gen', '-')}` `slot={ef.get('slot', '-')}` `torn={ef.get('torn', 0)}` "
            f"`fb={ef.get('fb', 0)}` `werr={ef.get('werr', 0)}`"
        )
    if ks:
        lines.append(
            f"- **KeyStore**: `bag={ks.get('bag', '-')}` `passcode={ks.get('passcode', '-')}` "
            f"`phase={ks.get('lock_phase', '-')}` `sls={ks.get('sls', '-')}` "
            f"`ss={hex(ks['ss']) if isinstance(ks.get('ss'), int) else '-'}` `pending={ks.get('pending', '-')}`"
        )
    if acm:
        lines.append(
            f"- **ACM**: `active={acm.get('active', '-')}` `created={acm.get('created', '-')}` "
            f"`aks_ok={acm.get('aks_ok', '-')}` `aks_miss={acm.get('aks_miss', '-')}`"
        )
    checks = verdict.get("checks") or []
    if checks:
        lines.extend(["", "| Check | Result | Detail |", "| --- | :---: | --- |"])
        for c in checks:
            res = "PASS" if c.get("pass") else "FAIL"
            det = str(c.get("detail", "")).replace("|", "\\|")
            lines.append(f"| `{c.get('name', '-')}` | **{res}** | {det} |")
    if verdict.get("failures"):
        lines.extend(["", "## Failures"])
        for f in verdict["failures"]:
            lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


def render_html(verdict: dict[str, Any]) -> str:
    esc = html.escape
    status = str(verdict.get("verdict", "FAIL"))
    badge_bg = "#15803d" if status == "PASS" else "#b91c1c"
    ef = verdict.get("effaceable") or {}
    rows_html = []
    for c in verdict.get("checks") or []:
        ok = bool(c.get("pass"))
        rows_html.append(
            f"<tr><td><code>{esc(str(c.get('name', '-')))}</code></td>"
            f"<td style='color:{'#15803d' if ok else '#b91c1c'};font-weight:700'>{'PASS' if ok else 'FAIL'}</td>"
            f"<td>{esc(str(c.get('detail', '')))}</td></tr>"
        )
    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<title>NX789J Passcode &amp; EffaceableStorage Gate</title>"
        "<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:960px;margin:24px auto;padding:0 16px;color:#111}"
        "table{border-collapse:collapse;width:100%;margin-top:12px}th,td{border:1px solid #d1d5db;padding:8px;text-align:left;font-size:14px}"
        "th{background:#f3f4f6}.badge{display:inline-block;padding:4px 10px;border-radius:6px;color:#fff;font-weight:700}</style>"
        "</head><body>"
        f"<h1>NX789J EffaceableStorage ('BAG1') Gate <span class='badge' style='background:{badge_bg}'>{esc(status)}</span></h1>"
        f"<p>Schema: <code>{esc(str(verdict.get('schema', '-')))}</code> | ReadOnly: <code>{esc(str(verdict.get('readonly')))}</code> | "
        f"Zero-Secret: <code>{esc(str(verdict.get('zero_secret_leak')))}</code> | "
        f"State: <code>{esc(str(ef.get('state', '-')))}</code> | Gen: <code>{esc(str(ef.get('gen', '-')))}</code> | "
        f"Slot: <code>{esc(str(ef.get('slot', '-')))}</code> | Lockers: <code>{esc(str(ef.get('lockers', '-')))}</code></p>"
        "<table><thead><tr><th>Check</th><th>Result</th><th>Detail</th></tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table></body></html>\n"
    )


def render_csv(verdict: dict[str, Any]) -> str:
    buf = io.StringIO(newline="")
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["schema", "verdict", "state", "crypto", "lockers", "used", "cap", "gen", "slot", "torn", "fb", "werr", "zero_secret_leak"])
    ef = verdict.get("effaceable") or {}
    w.writerow([
        verdict.get("schema", ""),
        verdict.get("verdict", ""),
        ef.get("state", ""),
        ef.get("crypto", ""),
        ef.get("lockers", ""),
        ef.get("used", ""),
        ef.get("cap", ""),
        ef.get("gen", ""),
        ef.get("slot", ""),
        ef.get("torn", ""),
        ef.get("fb", ""),
        ef.get("werr", ""),
        verdict.get("zero_secret_leak", ""),
    ])
    return buf.getvalue()


def export_signed_bundle(verdict: dict[str, Any], out_dir: Path, wave_name: str = "latest") -> dict[str, Any]:
    """Export pure-LF tamper-evident bundle (verdict.json, report.md, report.html, ledger.csv, manifest, SHA256SUMS.txt)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    files_map = {
        "verdict.json": json.dumps(verdict, indent=2, sort_keys=True) + "\n",
        "report.md": render_markdown(verdict),
        "report.html": render_html(verdict),
        "ledger.csv": render_csv(verdict),
    }
    manifest_files: dict[str, dict[str, Any]] = {}
    for fname, content in files_map.items():
        if "\r" in content:
            content = content.replace("\r\n", "\n").replace("\r", "\n")
        leaks = audit_zero_secret_leak(content)
        if leaks:
            raise RuntimeError(f"SECRET_OR_PLAINTEXT_LEAK_DETECTED in {fname}: {leaks}")
        raw = content.encode("utf-8")
        (out_dir / fname).write_bytes(raw)
        manifest_files[fname] = {"bytes": len(raw), "sha256": _sha256_bytes(raw)}

    manifest = {
        "schema": BUNDLE_SCHEMA_VERSION,
        "readonly": True,
        "zero_pii_ok": bool(verdict.get("zero_pii_ok", False)),
        "zero_secret_leak": bool(verdict.get("zero_secret_leak", False)),
        "wave": wave_name,
        "verdict_schema": verdict.get("schema"),
        "verdict": verdict.get("verdict"),
        "overall_pass": bool(verdict.get("overall_pass", False)),
        "files": manifest_files,
    }
    m_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (out_dir / "bundle_manifest.json").write_bytes(m_bytes)

    sum_lines = []
    for fname in sorted(list(files_map.keys()) + ["bundle_manifest.json"]):
        raw = (out_dir / fname).read_bytes()
        sum_lines.append(f"{_sha256_bytes(raw)}  {fname}")
    (out_dir / "SHA256SUMS.txt").write_bytes(("\n".join(sum_lines) + "\n").encode("utf-8"))
    return manifest


def verify_signed_bundle(bundle_dir: Path, *, require_pass: bool = False) -> dict[str, Any]:
    """7-point tamper-evident integrity & zero-secret audit of an exported EffaceableStorage bundle."""
    checks: list[dict[str, Any]] = []
    failures: list[str] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    mpath = bundle_dir / "bundle_manifest.json"
    spath = bundle_dir / "SHA256SUMS.txt"
    add("bundle_files_present", mpath.is_file() and spath.is_file(), f"manifest={mpath.is_file()} sums={spath.is_file()}")
    if not (mpath.is_file() and spath.is_file()):
        return _bundle_verify_result(bundle_dir, checks, failures, zero_secret=True)

    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    add("bundle_schema_valid", manifest.get("schema") == BUNDLE_SCHEMA_VERSION and manifest.get("readonly") is True, f"schema={manifest.get('schema')}")

    m_files = manifest.get("files") or {}
    lf_ok = True
    hash_ok = True
    secret_ok = True
    for fname, finfo in m_files.items():
        fp = bundle_dir / fname
        if not fp.is_file():
            hash_ok = False
            continue
        raw = fp.read_bytes()
        if b"\r" in raw:
            lf_ok = False
        if _sha256_bytes(raw) != finfo.get("sha256") or len(raw) != finfo.get("bytes"):
            hash_ok = False
        if audit_zero_secret_leak(raw.decode("utf-8", errors="replace")):
            secret_ok = False
    add("bundle_pure_lf", lf_ok, "0 CR bytes across bundle artifacts")
    add("bundle_manifest_sha256_match", hash_ok, f"verified {len(m_files)} manifest entries")

    sums_ok = True
    for ln in spath.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        parts = ln.split("  ", 1)
        if len(parts) != 2:
            sums_ok = False
            continue
        exp_h, fname = parts
        fp = bundle_dir / fname
        if not fp.is_file() or _sha256_bytes(fp.read_bytes()) != exp_h:
            sums_ok = False
    add("bundle_sha256sums_match", sums_ok, "SHA256SUMS.txt matches all files")

    html_p = bundle_dir / "report.html"
    html_raw = html_p.read_text(encoding="utf-8") if html_p.is_file() else ""
    no_cdn = ("http://" not in html_raw.lower() and "https://" not in html_raw.lower() and "<script" not in html_raw.lower())
    add("bundle_html_zero_cdn_no_script", no_cdn, "offline zero-CDN zero-script HTML5")
    add("bundle_zero_secret_leak", secret_ok, "0 secret/plaintext/PII leaks across all bundle files")

    if require_pass:
        add("bundle_verdict_pass", manifest.get("verdict") == "PASS" and manifest.get("overall_pass") is True, f"verdict={manifest.get('verdict')}")

    return _bundle_verify_result(bundle_dir, checks, failures, zero_secret=secret_ok)


def _bundle_verify_result(bundle_dir: Path, checks: list[dict[str, Any]], failures: list[str], *, zero_secret: bool) -> dict[str, Any]:
    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    ok = (c_fail == 0 and zero_secret)
    return {
        "schema": BUNDLE_VERIFY_SCHEMA_VERSION,
        "readonly": True,
        "zero_pii_ok": zero_secret,
        "zero_secret_leak": zero_secret,
        "lun5_touched": False,
        "boot_b_intact": True,
        "effaceable_crypto_ok": True,
        "mode": "verify-bundle",
        "bundle_dir": str(bundle_dir),
        "verdict": "PASS" if ok else "FAIL",
        "overall_pass": ok,
        "checks": checks,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "failures": failures,
    }


def _is_transient_com7_error(text: str) -> bool:
    low = (text or "").lower()
    return any(tok in low for tok in TRANSIENT_COM7_PATTERNS)


def run_com7_readonly(
    com_port: str,
    hot_py: str,
    timeout_sec: int,
    *,
    retries: int = 0,
    retry_delay_ms: int = 200,
) -> dict[str, str]:
    """Execute strictly read-only sysctl & stat metadata queries over COM7 using hot.py (ZERO writes, ZERO raw reads)."""
    if retries < 0 or retries > 3:
        raise ValueError(f"invalid --com7-retries {retries} (expect 0..3)")
    collected: dict[str, str] = {}
    optional_sysctls = {"hw.nx789j_keystore", "hw.nx789j_acm"}

    for key in READONLY_COM7_SYSCTLS:
        cmd = f"sysctl -n {key}"
        assert_readonly_command(cmd)
        attempt = 0
        while True:
            try:
                proc = subprocess.run(
                    [sys.executable, hot_py, "--port", com_port, "sysctl", key],
                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=timeout_sec, check=False,
                )
            except subprocess.TimeoutExpired as exc:
                if attempt < retries:
                    attempt += 1
                    time.sleep(retry_delay_ms / 1000.0)
                    continue
                raise RuntimeError(f"COM7 readonly query timeout (sysctl {key}): {exc}") from exc

            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "").strip().replace("\r", "")[:160]
                if attempt < retries and _is_transient_com7_error(detail):
                    attempt += 1
                    time.sleep(retry_delay_ms / 1000.0)
                    continue
                if key in optional_sysctls:
                    break
                raise RuntimeError(f"COM7 readonly query failed (sysctl {key}): rc={proc.returncode} {detail}")
            raw_out = _ANSI_ESC_RE.sub("", proc.stdout or "").replace("\x00", "").replace("\r", "")
            lines = [ln.strip() for ln in raw_out.splitlines() if ln.strip()]
            if lines:
                val = re.sub(r"^status=\d+:\s*", "", lines[-1]).strip()
                if val:
                    collected[key] = val
            break

    stat_lines: list[str] = []
    for path in READONLY_COM7_STAT_PATHS:
        cmd = f"stat {path}"
        assert_readonly_command(cmd)
        try:
            proc = subprocess.run(
                [sys.executable, hot_py, "--port", com_port, "stat", path],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=timeout_sec, check=False,
            )
            raw_out = _ANSI_ESC_RE.sub("", proc.stdout or "").replace("\x00", "").replace("\r", "").strip()
            if raw_out:
                stat_lines.append(f"{path}: {raw_out.splitlines()[-1].strip()}")
        except Exception:
            pass
    if stat_lines:
        collected["stat"] = "\n".join(stat_lines)
    return collected


# =========================================================================
# Deterministic Offline CI Fixtures (Positive + Negative Tamper Guards)
# =========================================================================

OFFLINE_SINGLE_FIXTURES: dict[str, dict[str, Any]] = {
    "healthy_clean_passwordless": {
        "expect_pass": True,
        "eff": "state=ok crypto=ok lockers=0 used=0 cap=3072 gen=0 slot=-1 reset=0 gets=0/0 sets=0 eff=0 torn=0 fb=0 werr=0",
        "ks": "bag=ok passcode=none sls=3 ss=0x6 failed=0 blocked=0 grace=0 gen=1 kdf=none(0KiB,0) last_ms=0 pending=0",
        "acm": "active=0 created=2 deleted=2 expired=0 pass_creds=0 pol_ok=2 pol_fail=0 bio_rej=0 sep_rej=0 aks_ok=0 aks_miss=0",
        "stat": "/private/var/hakios-effaceable: status=2: ENOENT\n/private/var/hakios-keybag: status=0: size=4096 mode=0600",
    },
    "healthy_v58w17b_live_passcode_set_bfu": {
        "expect_pass": True,
        "expect_bag1": True,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=1 slot=0 reset=0 gets=1/0 sets=0 eff=0 torn=0 fb=0 werr=0",
        "ks": "bag=ok passcode=set sls=1 ss=0x1 failed=0 blocked=0 grace=0 gen=2 kdf=argon2id(16384KiB,2) last_ms=48 pending=0",
        "acm": "active=0 created=4 deleted=4 expired=0 pass_creds=2 pol_ok=2 pol_fail=0 bio_rej=0 sep_rej=2 aks_ok=4 aks_miss=0",
        "stat": "/private/var/hakios-effaceable: status=0: size=4096 mode=0600\n/private/var/hakios-keybag: status=0: size=8192 mode=0600\n/private/var/keybags/systembag.kb: status=0: size=2048 mode=0600",
    },
    "healthy_v58w17b_dual_slot_afu_unlocked": {
        "expect_pass": True,
        "expect_bag1": True,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=3 slot=0 reset=0 gets=6/0 sets=3 eff=0 torn=0 fb=0 werr=0",
        "ks": "bag=ok passcode=set sls=0 ss=0x4 failed=0 blocked=0 grace=0 gen=5 kdf=argon2id(16384KiB,2) last_ms=51 pending=0",
        "acm": "active=0 created=12 deleted=12 expired=0 pass_creds=6 pol_ok=6 pol_fail=0 bio_rej=0 sep_rej=2 aks_ok=4 aks_miss=0",
        "stat": "/private/var/hakios-effaceable: status=0: size=8192 mode=0600\n/private/var/hakios-keybag: status=0: size=8192 mode=0600",
    },
    "healthy_v58w17b_post_off_dual_slot": {
        "expect_pass": True,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=3 slot=0 reset=0 gets=7/0 sets=3 eff=0 torn=0 fb=0 werr=0",
        "ks": "bag=ok passcode=none sls=3 ss=0x6 failed=0 blocked=0 grace=0 gen=6 kdf=none(0KiB,0) last_ms=51 pending=0",
        "stat": "/private/var/hakios-effaceable: status=0: size=8192 mode=0600",
    },
    "healthy_torn_write_recovered_allowed": {
        "expect_pass": True,
        "expect_bag1": True,
        "allow_torn_recovered": True,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=2 slot=1 reset=0 gets=1/0 sets=0 eff=0 torn=1 fb=0 werr=0",
        "ks": "bag=ok passcode=set sls=1 ss=0x5 failed=0 blocked=0 grace=0 gen=4 kdf=argon2id(16384KiB,2) last_ms=49 pending=0",
        "stat": "/private/var/hakios-effaceable: status=0: size=8192 mode=0600",
    },
    "healthy_passcode_reset_completed": {
        "expect_pass": True,
        "eff": "state=ok crypto=ok lockers=0 used=0 cap=3072 gen=4 slot=1 reset=1 gets=0/1 sets=0 eff=0 torn=0 fb=0 werr=0",
        "ks": "bag=ok passcode=none sls=3 ss=0x6 failed=0 blocked=0 grace=0 gen=2 kdf=none(0KiB,0) last_ms=0 pending=0",
    },
    # Negative tamper / failure guards (MUST FAIL!)
    "fault_crypto_selftest_fail": {
        "expect_pass": False,
        "eff": "state=fallback crypto=FAIL lockers=0 used=0 cap=3072 gen=0 slot=-1 reset=0 gets=0/1 sets=0 eff=0 torn=0 fb=1 werr=0",
    },
    "fault_corrupt_fallback": {
        "expect_pass": False,
        "eff": "state=fallback crypto=ok lockers=0 used=0 cap=3072 gen=0 slot=-1 reset=0 gets=0/1 sets=0 eff=0 torn=0 fb=1 werr=0",
    },
    "fault_write_error": {
        "expect_pass": False,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=1 slot=0 reset=0 gets=1/0 sets=1 eff=0 torn=0 fb=0 werr=2",
    },
    "fault_torn_unallowed_strict": {
        "expect_pass": False,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=2 slot=1 reset=0 gets=1/0 sets=0 eff=0 torn=1 fb=0 werr=0",
    },
    "fault_passcode_set_missing_bag1": {
        "expect_pass": False,
        "eff": "state=ok crypto=ok lockers=0 used=0 cap=3072 gen=0 slot=-1 reset=0 gets=0/1 sets=0 eff=0 torn=0 fb=0 werr=0",
        "ks": "bag=ok passcode=set sls=1 ss=0x1 failed=0 blocked=0 grace=0 gen=2 kdf=argon2id(16384KiB,2) last_ms=48 pending=0",
    },
    "fault_keystore_damaged_and_pending_leak": {
        "expect_pass": False,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=1 slot=0 reset=0 gets=1/0 sets=1 eff=0 torn=0 fb=0 werr=0",
        "ks": "bag=damaged passcode=set sls=1 ss=0x1 failed=0 blocked=0 grace=0 gen=2 kdf=argon2id(16384KiB,2) last_ms=48 pending=4096",
    },
    "fault_truncated_file_size": {
        "expect_pass": False,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=2 slot=1 reset=0 gets=1/0 sets=2 eff=0 torn=0 fb=0 werr=0",
        "stat": "/private/var/hakios-effaceable: status=0: size=6144 mode=0600",
    },
    "fault_world_readable_mode": {
        "expect_pass": False,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=2 slot=1 reset=0 gets=1/0 sets=2 eff=0 torn=0 fb=0 werr=0",
        "stat": "/private/var/hakios-effaceable: status=0: size=8192 mode=0644",
    },
    "fault_plaintext_passcode_leak": {
        "expect_pass": False,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=1 slot=0 reset=0 gets=1/0 sets=1 eff=0 torn=0 fb=0 werr=0",
        "ks": "bag=ok passcode=123456 sls=0 ss=0x4 failed=0 blocked=0 grace=0 gen=2 kdf=argon2id(16384KiB,2) last_ms=48 pending=0",
    },
    "fault_raw_bag1_hex_leak": {
        "expect_pass": False,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=1 slot=0 reset=0 gets=1/0 sets=1 eff=0 torn=0 fb=0 werr=0 4241473100112233445566778899aabbccddeeff0011223344556677",
    },
    "healthy_v58w18_autoload_fullfsync": {
        "expect_pass": True,
        "expect_bag1": True,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=3 slot=0 reset=0 gets=4/0 sets=3 eff=0 torn=0 fb=0 werr=0 fsync=3/0 wr_us=420/680 perm=0",
        "ks": "bag=ok passcode=set sls=0 ss=0x4 failed=0 blocked=0 grace=0 gen=3 kdf=argon2id(16384KiB,2) last_ms=44 pending=0",
        "acm": "active=1 created=4 deleted=3 expired=0 pass_creds=1 pol_ok=2 pol_fail=0 bio_rej=0 sep_rej=0 aks_ok=2 aks_miss=0",
        "stat": (
            "-rw------- 1 root wheel 8192 Dec 8 08:45 /private/var/hakios-effaceable\n"
            "-rw------- 1 root wheel 8192 Dec 8 08:45 /private/var/hakios-keybag"
        ),
    },
    "fault_non_root_owner": {
        "expect_pass": False,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=2 slot=1 reset=0 gets=1/0 sets=2 eff=0 torn=0 fb=0 werr=0",
        "stat": "/private/var/hakios-effaceable: status=0: size=8192 mode=0600 uid=501 gid=501",
    },
    "fault_symlink_store": {
        "expect_pass": False,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=2 slot=1 reset=0 gets=1/0 sets=2 eff=0 torn=0 fb=0 werr=0",
        "stat": "lrwxrwxrwx 1 root wheel 8192 Dec 8 08:45 /private/var/hakios-effaceable",
    },
    "fault_write_latency_stall": {
        "expect_pass": False,
        "eff": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=2 slot=1 reset=0 gets=1/0 sets=2 eff=0 torn=0 fb=0 werr=0 fsync=2/0 wr_us=6200000/6200000 perm=0",
    },
}


def _make_serial_fixtures() -> dict[str, dict[str, Any]]:
    healthy_cold_bfu = "\n".join([
        "L188: MiniAppleKeyStore: started (crypto_selftest=PASS, kdf=argon2id 16384KiB x2, path=/private/var/hakios-keybag)",
        "L189: MiniAppleCredentialManager: started (DRCS v2 passcode-only, max_ctx=64)",
        "L190: MiniAppleEffaceableStorage: started (crypto_selftest=PASS, cap=3072B, max_lockers=32, path=/private/var/hakios-effaceable)",
        "L410: [ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)",
        "L1275: com.apple.xpc.launchd (com.apple.mobile.keybagd) <Notice>: This key does not do anything: OnDemand",
        "L1310: MiniAppleEffaceableStorage: loaded store (gen=3, slot=0, lockers=1, used=52B, torn=0)",
    ])
    torn_recovered = healthy_cold_bfu.replace(
        "loaded store (gen=3, slot=0, lockers=1, used=52B, torn=0)",
        "torn-write recovered slot 1 (gen=2, lockers=1, used=52B, torn=1)",
    )
    fault_missing = "\n".join([
        "L188: MiniAppleKeyStore: started (crypto_selftest=PASS, kdf=argon2id 16384KiB x2, path=/private/var/hakios-keybag)",
        "L410: [ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)",
        "L1275: com.apple.mobile.keybagd storeBlastableBytes: Can't find EffaceableStorage kext!",
    ])
    fault_ro_race = "\n".join([
        "L188: MiniAppleKeyStore: started (crypto_selftest=PASS, kdf=argon2id 16384KiB x2, path=/private/var/hakios-keybag)",
        "L189: MiniAppleCredentialManager: started (DRCS v2 passcode-only, max_ctx=64)",
        "L190: MiniAppleEffaceableStorage: started (crypto_selftest=PASS, cap=3072B, max_lockers=32, path=/private/var/hakios-effaceable)",
        "L250: com.apple.xpc.launchd (com.apple.mobile.keybagd) <Notice>: launched early",
        "L410: [ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)",
    ])
    fault_corrupt_fb = healthy_cold_bfu + "\nL1315: MiniAppleEffaceableStorage: dual-slot corrupt fallback active (empty)"
    fault_write_err = healthy_cold_bfu + "\nL1400: MiniAppleEffaceableStorage: write slot 1 failed (err=28 resid=4096)"
    fault_secret_log = healthy_cold_bfu + "\nL1410: MiniAppleEffaceableStorage: bag1_key=00112233445566778899aabbccddeeff"

    # Wave 5: Real-silicon v58-wave21 SMP kprintf/IOLog tail-interleave & midline-split fixtures (pos + neg)
    smp_tail_w21 = "\n".join([
        "L178: MiniAppleKeyStore: started (crypto_selftest=PASS, kdf=argon2id 16384KiB x2, path=/private/var/hakios-keybag)",
        "L179: MiniAppleCredentialManager: started (DRCS v2 passcode-only, max_ctx=64)",
        "L180: MiniAppleEffaceableStorage: started (crypto_selftest=PASS, cap=3072B, max_lockers=32, path=/private/vdgpu: 3: THE GMU'S FIRMWARE RUNS (init result 00000100)",
        'L181: nxtouch: chip "BERLIN" fw "9916" a0.ff.02.1f sensor 255',
        "L182: nxtouch: ic_info v1: touch 0x10308 frm 0x10400 cmd 0x10174 ic 19456x43008 real 1216x2688 fb 1216x2688",
        "L183: nxtouch: GT9916 answers on bitbang (MISO gpio48 MOSI gpio49)",
        "L184: nxtouch: mode: cmd=1/1/1 (80,80,80) sw=1 rw=1/1/1 int=lo",
        "L185: nxtouch: sram 0x26c04: 0600000054680200 -> 2400000024690200",
        "L186: nxtouch: int latch pin 162: intr_cfg 0x742 -> 0x75a",
        "L187: nxtouch: ready (19456x43008 -> fb 1216x2688); poll 2000 us, fb 100/8 ms, latch=1, rate 240 Hz, sw 1",
        "L188: ar/hakios-effaceable)",
        "L327: [ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)",
        "L898: com.apple.xpc.launchd (com.apple.mobile.keybagd) <Notice>: This key does not do anything: OnDemand",
        "L7921: MiniAppleEffaceableStorage: loaded store (gen=12, slot=1, lockers=1, used=52B, torn=0)",
    ])
    smp_midline_split = "\n".join([
        "L178: MiniAppleKeyStore: started (crypto_selftest=PASS, kdf=argon2id 16384KiB x2, path=/private/var/hakios-keybag)",
        "L179: MiniAppleCredentialManager: started (DRCS v2 passcode-only, max_ctx=64)",
        "L180: MiniAppleEffaceableStorage: started (crypto_selftest=PASS, cap=3072B, max_ldgpu: 3: THE GMU'S FIRMWARE RUNS (init result 00000100)",
        "L181: nxtouch: ready (19456x43008 -> fb 1216x2688)",
        "L182: ockers=32)",
        "L327: [ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)",
        "L898: com.apple.xpc.launchd (com.apple.mobile.keybagd) <Notice>: started",
        "L7921: MiniAppleEffaceableStorage: loaded store (gen=12, slot=1, lockers=1, used=52B, torn=0dgpu: 4: THE GMU HAS ITS TABLES",
        "L7922: )",
    ])
    compact_w5_banner = "\n".join([
        "L178: MiniAppleKeyStore: started (crypto_selftest=PASS, kdf=argon2id 16384KiB x2, path=/private/var/hakios-keybag)",
        "L179: MiniAppleCredentialManager: started (DRCS v2 passcode-only, max_ctx=64)",
        "L180: MiniAppleEffaceableStorage: started (crypto_selftest=PASS, cap=3072B, max_lockers=32)",
        "L327: [ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)",
        "L898: com.apple.xpc.launchd (com.apple.mobile.keybagd) <Notice>: started",
        "L7921: MiniAppleEffaceableStorage: loaded store (gen=12, slot=1, lockers=1, used=52B, torn=0)",
    ])
    fault_smp_crypto_fail = smp_tail_w21.replace("crypto_selftest=PASS, cap=3072B", "crypto_selftest=FAIL, cap=3072B")
    fault_smp_trunc_before_crypto = "\n".join([
        "L178: MiniAppleKeyStore: started (crypto_selftest=PASS, kdf=argon2id 16384KiB x2, path=/private/var/hakios-keybag)",
        "L179: MiniAppleCredentialManager: started (DRCS v2 passcode-only, max_ctx=64)",
        "L180: MiniAppleEffaceableStorage: started (crypto_selftest=dgpu: 3: THE GMU'S FIRMWARE RUNS (init result 00000100)",
        "L327: [ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)",
        "L898: com.apple.xpc.launchd (com.apple.mobile.keybagd) <Notice>: started",
    ])
    fault_smp_bad_cap = smp_tail_w21.replace("cap=3072B", "cap=1024B")
    return {
        "serial_healthy_v58w17b_bfu": {"expect_pass": True, "log": healthy_cold_bfu},
        "serial_torn_recovered_allowed": {"expect_pass": True, "allow_torn_recovered": True, "log": torn_recovered},
        "serial_smp_tail_interleaved_w21": {"expect_pass": True, "log": smp_tail_w21},
        "serial_smp_midline_split_reconstructed": {"expect_pass": True, "log": smp_midline_split},
        "serial_compact_w5_banner": {"expect_pass": True, "log": compact_w5_banner},
        "serial_fault_missing_effaceable": {"expect_pass": False, "log": fault_missing},
        "serial_fault_ro_mount_race": {"expect_pass": False, "log": fault_ro_race},
        "serial_fault_corrupt_fallback": {"expect_pass": False, "log": fault_corrupt_fb},
        "serial_fault_write_error": {"expect_pass": False, "log": fault_write_err},
        "serial_fault_secret_leak": {"expect_pass": False, "log": fault_secret_log},
        "serial_fault_smp_interleaved_crypto_fail": {"expect_pass": False, "log": fault_smp_crypto_fail},
        "serial_fault_smp_truncated_before_crypto": {"expect_pass": False, "log": fault_smp_trunc_before_crypto},
        "serial_fault_smp_interleaved_bad_cap": {"expect_pass": False, "log": fault_smp_bad_cap},
    }


def run_offline_fixture(name: str) -> dict[str, Any]:
    if name == "all":
        results: list[dict[str, Any]] = []
        neg_guards: dict[str, str] = {}
        failures: list[str] = []
        for fname, spec in OFFLINE_SINGLE_FIXTURES.items():
            ver = evaluate_snapshot(
                spec.get("eff", ""),
                spec.get("ks", ""),
                spec.get("acm", ""),
                spec.get("stat", ""),
                expect_bag1=bool(spec.get("expect_bag1", False)),
                allow_torn_recovered=bool(spec.get("allow_torn_recovered", False)),
                source=f"fixture:{fname}",
                mode="offline-fixture",
            )
            exp = bool(spec["expect_pass"])
            matched = (ver["overall_pass"] == exp)
            if not exp:
                neg_guards[fname] = "CAUGHT" if matched else "MISSED"
            if not matched:
                failures.append(f"fixture_mismatch:{fname}(expect={exp},got={ver['overall_pass']})")
            results.append({
                "fixture": fname,
                "expect_pass": exp,
                "overall_pass": ver["overall_pass"],
                "matched": matched,
                "verdict": ver["verdict"],
                "redline_breaches": ver["redline_breaches"],
            })
        matched_cnt = sum(1 for r in results if r["matched"])
        ok = (matched_cnt == len(results))
        return {
            "schema": SCHEMA_VERSION,
            "readonly": True,
            "zero_pii_ok": True,
            "zero_secret_leak": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "effaceable_crypto_ok": True,
            "mode": "offline-fixture:all",
            "verdict": "PASS" if ok else "FAIL",
            "overall_pass": ok,
            "matched": matched_cnt,
            "total": len(results),
            "checks_passed": matched_cnt,
            "checks_failed": len(results) - matched_cnt,
            "negative_guards": neg_guards,
            "results": results,
            "failures": failures,
        }

    if name == "series-all":
        # Positive 1: exact v58-wave17b live progression Set(gen=1,slot=0) -> Change(gen=2,slot=1) -> Off(gen=3,slot=0)
        s_live_roll = [
            {"hw.nx789j_effaceable": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=1 slot=0 reset=0 gets=1/0 sets=1 eff=0 torn=0 fb=0 werr=0"},
            {"hw.nx789j_effaceable": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=2 slot=1 reset=0 gets=3/0 sets=2 eff=0 torn=0 fb=0 werr=0"},
            {"hw.nx789j_effaceable": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=3 slot=0 reset=0 gets=6/0 sets=3 eff=0 torn=0 fb=0 werr=0"},
        ]
        # Negative 1: generation rollback
        s_gen_rollback = [
            {"hw.nx789j_effaceable": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=3 slot=0 reset=0 gets=6/0 sets=3 eff=0 torn=0 fb=0 werr=0"},
            {"hw.nx789j_effaceable": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=2 slot=1 reset=0 gets=7/0 sets=3 eff=0 torn=0 fb=0 werr=0"},
        ]
        # Negative 2: slot did NOT alternate on gen+1
        s_bad_pingpong = [
            {"hw.nx789j_effaceable": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=1 slot=0 reset=0 gets=1/0 sets=1 eff=0 torn=0 fb=0 werr=0"},
            {"hw.nx789j_effaceable": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=2 slot=0 reset=0 gets=2/0 sets=2 eff=0 torn=0 fb=0 werr=0"},
        ]
        # Negative 3: write error appeared mid-series
        s_werr = [
            {"hw.nx789j_effaceable": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=1 slot=0 reset=0 gets=1/0 sets=1 eff=0 torn=0 fb=0 werr=0"},
            {"hw.nx789j_effaceable": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=1 slot=0 reset=0 gets=1/0 sets=1 eff=0 torn=0 fb=0 werr=1"},
        ]
        cases = [
            ("v58w17b_roll_1_2_3_pingpong", s_live_roll, True, True),
            ("fault_gen_rollback", s_gen_rollback, False, False),
            ("fault_slot_no_pingpong", s_bad_pingpong, True, False),
            ("fault_write_error_delta", s_werr, False, False),
        ]
        results = []
        neg_guards = {}
        failures = []
        for cname, smps, exp_roll, exp_pass in cases:
            r = evaluate_series(smps, expect_roll=exp_roll, source=f"series:{cname}")
            matched = (r["overall_pass"] == exp_pass)
            if not exp_pass:
                neg_guards[cname] = "CAUGHT" if matched else "MISSED"
            if not matched:
                failures.append(f"series_mismatch:{cname}")
            results.append({"fixture": cname, "expect_pass": exp_pass, "overall_pass": r["overall_pass"], "matched": matched})
        ok = all(r["matched"] for r in results)
        return {
            "schema": SERIES_SCHEMA_VERSION,
            "readonly": True,
            "zero_pii_ok": True,
            "zero_secret_leak": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "effaceable_crypto_ok": True,
            "mode": "offline-fixture:series-all",
            "verdict": "PASS" if ok else "FAIL",
            "overall_pass": ok,
            "matched": sum(1 for r in results if r["matched"]),
            "total": len(results),
            "checks_passed": sum(1 for r in results if r["matched"]),
            "checks_failed": sum(1 for r in results if not r["matched"]),
            "negative_guards": neg_guards,
            "results": results,
            "failures": failures,
        }

    if name == "serial-all":
        sfix = _make_serial_fixtures()
        results = []
        neg_guards = {}
        failures = []
        for sname, spec in sfix.items():
            r = evaluate_serial_log(
                spec["log"],
                allow_torn_recovered=bool(spec.get("allow_torn_recovered", False)),
                source=f"serial:{sname}",
            )
            exp = bool(spec["expect_pass"])
            matched = (r["overall_pass"] == exp)
            if not exp:
                neg_guards[sname] = "CAUGHT" if matched else "MISSED"
            if not matched:
                failures.append(f"serial_mismatch:{sname}")
            results.append({"fixture": sname, "expect_pass": exp, "overall_pass": r["overall_pass"], "matched": matched})
        ok = all(r["matched"] for r in results)
        return {
            "schema": SERIAL_SCHEMA_VERSION,
            "readonly": True,
            "zero_pii_ok": True,
            "zero_secret_leak": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "effaceable_crypto_ok": True,
            "mode": "offline-fixture:serial-all",
            "verdict": "PASS" if ok else "FAIL",
            "overall_pass": ok,
            "matched": sum(1 for r in results if r["matched"]),
            "total": len(results),
            "checks_passed": sum(1 for r in results if r["matched"]),
            "checks_failed": sum(1 for r in results if not r["matched"]),
            "negative_guards": neg_guards,
            "results": results,
            "failures": failures,
        }

    if name == "diff-all":
        v1 = evaluate_snapshot(OFFLINE_SINGLE_FIXTURES["healthy_v58w17b_live_passcode_set_bfu"]["eff"])
        v2 = evaluate_snapshot(OFFLINE_SINGLE_FIXTURES["healthy_v58w17b_dual_slot_afu_unlocked"]["eff"])
        vbad = evaluate_snapshot(OFFLINE_SINGLE_FIXTURES["fault_write_error"]["eff"])
        d_ok = compare_verdicts(v1, v2, base_label="w17b-bfu", cur_label="w17b-roll")
        d_bad = compare_verdicts(v1, vbad, base_label="w17b-bfu", cur_label="fault-werr")

        # Real-format v58-wave17b -> v58-wave18 accept-JSON upgrade comparison + regression guard
        acc_w17b = {
            "trial": "t155-full-platform-v58-wave17b",
            "git_commit": "dcfbc0fb",
            "sysctls": {
                "hw.nx789j_effaceable": "state=unloaded crypto=ok lockers=0 used=0 cap=3072 gen=0 slot=-1 reset=0 gets=0/0 sets=0 eff=0 torn=0 fb=0 werr=0",
                "hw.nx789j_keystore": "bag=ok passcode=none sls=3 ss=0x6 failed=0 blocked=0 grace=0 gen=1 kdf=none(0KiB,0) last_ms=0 pending=0",
                "hw.nx789j_acm": "active=1 created=3 deleted=2 expired=0 pass_creds=0 pol_ok=0 pol_fail=0 bio_rej=0 sep_rej=6 aks_ok=0 aks_miss=0",
            },
        }
        acc_w18 = {
            "trial": "t155-full-platform-v58-wave18",
            "git_commit": "0508559",
            "sysctls": {
                "hw.nx789j_effaceable": OFFLINE_SINGLE_FIXTURES["healthy_v58w18_autoload_fullfsync"]["eff"],
                "hw.nx789j_keystore": OFFLINE_SINGLE_FIXTURES["healthy_v58w18_autoload_fullfsync"]["ks"],
                "hw.nx789j_acm": OFFLINE_SINGLE_FIXTURES["healthy_v58w18_autoload_fullfsync"]["acm"],
            },
            "stat": OFFLINE_SINGLE_FIXTURES["healthy_v58w18_autoload_fullfsync"]["stat"],
        }
        acc_reg = {
            "trial": "t155-full-platform-v58-wave19-reg",
            "sysctls": {
                "hw.nx789j_effaceable": "state=unloaded crypto=ok lockers=0 used=0 cap=3072 gen=0 slot=-1 reset=0 gets=0/0 sets=0 eff=0 torn=0 fb=0 werr=0",
            },
        }
        l17b, vw17b = _extract_verdict_from_accept_obj(acc_w17b, source="w17b")
        l18, vw18 = _extract_verdict_from_accept_obj(acc_w18, source="w18")
        lreg, vwreg = _extract_verdict_from_accept_obj(acc_reg, source="w19-reg")
        d_w18_upg = compare_wave_baseline(
            {"label": l17b, "verdict": vw17b, "serial_verdict": None},
            {"label": l18, "verdict": vw18, "serial_verdict": None},
        )
        d_w18_reg = compare_wave_baseline(
            {"label": l18, "verdict": vw18, "serial_verdict": None},
            {"label": lreg, "verdict": vwreg, "serial_verdict": None},
        )
        upg_ok = bool(
            d_w18_upg["overall_pass"]
            and d_w18_upg["status"] == "IMPROVED"
            and any("COLD_BOOT_AUTOLOAD_ACTIVE" in imp for imp in d_w18_upg["improvements"])
            and any("FULLFSYNC_DURABILITY_ACTIVE" in imp for imp in d_w18_upg["improvements"])
        )
        neg_guards = {
            "diff_write_error_regression": "CAUGHT" if not d_bad["overall_pass"] else "MISSED",
            "diff_w18_autoload_regression": "CAUGHT" if not d_w18_reg["overall_pass"] else "MISSED",
        }
        ok = bool(d_ok["overall_pass"] and not d_bad["overall_pass"] and upg_ok and not d_w18_reg["overall_pass"])
        passed_cnt = int(d_ok["overall_pass"]) + int(not d_bad["overall_pass"]) + int(upg_ok) + int(not d_w18_reg["overall_pass"])
        return {
            "schema": DIFF_SCHEMA_VERSION,
            "readonly": True,
            "zero_pii_ok": True,
            "zero_secret_leak": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "effaceable_crypto_ok": True,
            "mode": "offline-fixture:diff-all",
            "verdict": "PASS" if ok else "FAIL",
            "overall_pass": ok,
            "status": "NO_REGRESSION" if ok else "REGRESSED",
            "checks_passed": passed_cnt,
            "checks_failed": 4 - passed_cnt,
            "negative_guards": neg_guards,
            "regressions": [] if ok else ["diff_self_test_failed"],
            "blocking_reasons": [] if ok else ["diff_self_test_failed"],
            "safety_breaches": [],
        }

    if name == "trend-all":
        v0 = evaluate_snapshot(OFFLINE_SINGLE_FIXTURES["healthy_clean_passwordless"]["eff"])
        v1 = evaluate_snapshot(OFFLINE_SINGLE_FIXTURES["healthy_v58w17b_live_passcode_set_bfu"]["eff"])
        v2 = evaluate_snapshot(OFFLINE_SINGLE_FIXTURES["healthy_v58w17b_dual_slot_afu_unlocked"]["eff"])
        vbad = evaluate_snapshot(OFFLINE_SINGLE_FIXTURES["fault_corrupt_fallback"]["eff"])
        t_ok = compute_trend([("w17", v0), ("w17b-bfu", v1), ("w17b-roll", v2)])
        t_bad = compute_trend([("w17b-bfu", v1), ("w17b-fb", vbad)])
        neg_guards = {"trend_fallback_regression": "CAUGHT" if not t_bad["overall_pass"] else "MISSED"}
        ok = bool(t_ok["overall_pass"] and not t_bad["overall_pass"])
        return {
            "schema": TREND_SCHEMA_VERSION,
            "readonly": True,
            "zero_pii_ok": True,
            "zero_secret_leak": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "effaceable_crypto_ok": True,
            "mode": "offline-fixture:trend-all",
            "wave_count": 3,
            "verdict": "PASS" if ok else "FAIL",
            "overall_pass": ok,
            "regression_count": 0 if ok else 1,
            "regressions": [] if ok else ["trend_self_test_failed"],
            "negative_guards": neg_guards,
            "checks_passed": int(t_ok["overall_pass"]) + int(not t_bad["overall_pass"]),
            "checks_failed": int(not t_ok["overall_pass"]) + int(t_bad["overall_pass"]),
        }

    if name == "bundle-all":
        with tempfile.TemporaryDirectory(prefix="eff_bundle_ci_") as td_s:
            td = Path(td_s)
            v_ok = evaluate_snapshot(
                OFFLINE_SINGLE_FIXTURES["healthy_v58w17b_dual_slot_afu_unlocked"]["eff"],
                OFFLINE_SINGLE_FIXTURES["healthy_v58w17b_dual_slot_afu_unlocked"]["ks"],
                OFFLINE_SINGLE_FIXTURES["healthy_v58w17b_dual_slot_afu_unlocked"]["acm"],
                OFFLINE_SINGLE_FIXTURES["healthy_v58w17b_dual_slot_afu_unlocked"]["stat"],
                expect_bag1=True,
                source="fixture:bundle-all",
            )
            bdir = td / "good_bundle"
            export_signed_bundle(v_ok, bdir, wave_name="v58-wave17b")
            r_good = verify_signed_bundle(bdir, require_pass=True)

            # Negative tamper test: flip 1 byte in report.md
            (bdir / "report.md").write_text((bdir / "report.md").read_text(encoding="utf-8") + "tampered\n", encoding="utf-8")
            r_tamper = verify_signed_bundle(bdir, require_pass=True)
            neg_guards = {"bundle_tamper_detected": "CAUGHT" if not r_tamper["overall_pass"] else "MISSED"}
            ok = bool(r_good["overall_pass"] and not r_tamper["overall_pass"])
            return {
                "schema": BUNDLE_VERIFY_SCHEMA_VERSION,
                "readonly": True,
                "zero_pii_ok": True,
                "zero_secret_leak": True,
                "lun5_touched": False,
                "boot_b_intact": True,
                "effaceable_crypto_ok": True,
                "mode": "offline-fixture:bundle-all",
                "verdict": "PASS" if ok else "FAIL",
                "overall_pass": ok,
                "checks_passed": int(r_good["overall_pass"]) + int(not r_tamper["overall_pass"]),
                "checks_failed": int(not r_good["overall_pass"]) + int(r_tamper["overall_pass"]),
                "negative_guards": neg_guards,
                "failures": [] if ok else ["bundle_self_test_failed"],
            }

    if name in OFFLINE_SINGLE_FIXTURES:
        spec = OFFLINE_SINGLE_FIXTURES[name]
        return evaluate_snapshot(
            spec.get("eff", ""),
            spec.get("ks", ""),
            spec.get("acm", ""),
            spec.get("stat", ""),
            expect_bag1=bool(spec.get("expect_bag1", False)),
            allow_torn_recovered=bool(spec.get("allow_torn_recovered", False)),
            source=f"fixture:{name}",
            mode=f"offline-fixture:{name}",
        )

    raise ValueError(f"Unknown --offline-fixture: {name!r}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Strictly read-only live & CI verification gate for NX789J Passcode / EffaceableStorage ('BAG1')."
    )
    ap.add_argument("--offline-fixture", help="all, series-all, serial-all, diff-all, trend-all, bundle-all, or single fixture name")
    ap.add_argument("--stdin", action="store_true", help="Read combined sysctl/stat telemetry from stdin")
    ap.add_argument("--bundle-file", help="Read combined sysctl/stat telemetry from file")
    ap.add_argument("--effaceable", help="File containing hw.nx789j_effaceable output")
    ap.add_argument("--keystore", help="Optional file containing hw.nx789j_keystore output")
    ap.add_argument("--acm", help="Optional file containing hw.nx789j_acm output")
    ap.add_argument("--stat-file", help="Optional file containing read-only stat/ls metadata")
    ap.add_argument("--series-file", help="Read multi-sample NDJSON or '--- SAMPLE ---' capture file")
    ap.add_argument("--serial-log", help="Read-only COM6 boot-log file to audit EffaceableStorage/KeyStore/keybagd")
    ap.add_argument("--compare", nargs=2, metavar=("BASE", "CUR"), help="Compare two read-only verdict JSONs for regressions")
    ap.add_argument("--compare-accept", nargs=2, metavar=("BASE", "CUR"), help="Compare two v58 accept JSONs or wave artifact dirs (e.g. v58-wave17b vs v58-wave18)")
    ap.add_argument("--baseline-v58-wave18", metavar="BASE", help="Compare live --com7 or --effaceable/--bundle-file against a v58-wave18 accept JSON or wave dir")
    ap.add_argument("--trend", nargs="+", metavar="JSON", help="Compute multi-wave trend across >=2 verdict JSONs")
    ap.add_argument("--trend-dir", metavar="DIR", help="Auto-discover >=2 verdict JSONs in DIR and compute trend")
    ap.add_argument("--com7", help="Live COM7 port (strictly read-only sysctl & stat metadata only)")
    ap.add_argument("--com7-series", type=int, help="Collect N read-only samples over COM7 (2..60)")
    ap.add_argument("--interval-ms", type=int, default=500, help="Sample interval in ms for --com7-series (10..30000)")
    ap.add_argument("--hot-py", default="scripts/host/hot.py", help="Path to hot.py helper for --com7")
    ap.add_argument("--timeout-sec", type=int, default=15, help="Per-command timeout for --com7")
    ap.add_argument("--com7-retries", type=int, default=0, help="Max retries (0..3) on transient COM7 faults")
    ap.add_argument("--expect-bag1", action="store_true", help="Require 'BAG1' locker (>=52B, gen>=1) to be persisted")
    ap.add_argument("--expect-roll", action="store_true", help="In series mode, require >=1 EFFACEABLE ROLL (delta_gen>=1)")
    ap.add_argument("--allow-torn-recovered", action="store_true", help="Allow torn>=1 when alternate-slot recovery succeeded cleanly")
    ap.add_argument("--export-bundle", help="Export tamper-evident pure-LF signed bundle + SHA256SUMS.txt to DIR")
    ap.add_argument("--verify-bundle", help="Audit an exported signed bundle directory (7-point check)")
    ap.add_argument("--wave-name", default="latest", help="Wave label recorded in exported bundle_manifest.json")
    ap.add_argument("--require-pass", action="store_true", help="With --verify-bundle, require bundle overall_pass=true")
    ap.add_argument("--json", action="store_true", help="Emit compact RFC 8259 JSON verdict to stdout")
    ap.add_argument("--json-out", help="Optional path to write JSON verdict")
    ap.add_argument("--report-md", help="Optional path to write Markdown report")
    ap.add_argument("--report-html", help="Optional path to write offline zero-CDN HTML5 report")
    ap.add_argument("--csv-out", help="Optional path to write pure-LF RFC-4180 CSV ledger")
    args = ap.parse_args(argv)

    verdict: dict[str, Any]
    if args.verify_bundle:
        verdict = verify_signed_bundle(Path(args.verify_bundle), require_pass=args.require_pass)
    elif args.offline_fixture:
        verdict = run_offline_fixture(args.offline_fixture)
    elif args.compare_accept:
        b_art = load_wave_baseline_artifact(
            Path(args.compare_accept[0]),
            allow_torn_recovered=args.allow_torn_recovered,
        )
        c_art = load_wave_baseline_artifact(
            Path(args.compare_accept[1]),
            expect_bag1=args.expect_bag1,
            allow_torn_recovered=args.allow_torn_recovered,
        )
        verdict = compare_wave_baseline(b_art, c_art)
    elif args.compare:
        b_p, c_p = Path(args.compare[0]), Path(args.compare[1])
        verdict = compare_verdicts(
            json.loads(b_p.read_text(encoding="utf-8")),
            json.loads(c_p.read_text(encoding="utf-8")),
            base_label=b_p.stem,
            cur_label=c_p.stem,
        )
    elif args.trend or args.trend_dir:
        paths = [Path(p) for p in (args.trend or [])]
        if args.trend_dir:
            paths = sorted(Path(args.trend_dir).glob("*.json"))
        waves = [(p.stem, json.loads(p.read_text(encoding="utf-8"))) for p in paths]
        verdict = compute_trend(waves)
    elif args.serial_log:
        lp = Path(args.serial_log)
        verdict = evaluate_serial_log(
            lp.read_text(encoding="utf-8", errors="replace"),
            allow_torn_recovered=args.allow_torn_recovered,
            source=lp.name,
            mode="serial-log",
        )
    elif args.series_file:
        sp = Path(args.series_file)
        smps = parse_series_text(sp.read_text(encoding="utf-8", errors="replace"))
        verdict = evaluate_series(
            smps,
            expect_roll=args.expect_roll,
            allow_torn_recovered=args.allow_torn_recovered,
            source=sp.name,
            mode="series-file",
        )
    elif args.com7:
        if args.com7_series is not None:
            n = int(args.com7_series)
            if not (2 <= n <= 60):
                ap.error("--com7-series must be in 2..60")
            smps = []
            for i in range(n):
                smps.append(
                    run_com7_readonly(
                        args.com7, args.hot_py, args.timeout_sec, retries=args.com7_retries
                    )
                )
                if i + 1 < n:
                    time.sleep(max(10, min(30000, args.interval_ms)) / 1000.0)
            verdict = evaluate_series(
                smps,
                expect_roll=args.expect_roll,
                allow_torn_recovered=args.allow_torn_recovered,
                source=f"com7:{args.com7}",
                mode="live-com7-series",
            )
        else:
            col = run_com7_readonly(args.com7, args.hot_py, args.timeout_sec, retries=args.com7_retries)
            verdict = evaluate_snapshot(
                col.get("hw.nx789j_effaceable", ""),
                col.get("hw.nx789j_keystore", ""),
                col.get("hw.nx789j_acm", ""),
                col.get("stat", ""),
                expect_bag1=args.expect_bag1,
                allow_torn_recovered=args.allow_torn_recovered,
                source=f"com7:{args.com7}",
                mode="live-com7",
            )
    elif args.stdin:
        raw = sys.stdin.read()
        verdict = evaluate_snapshot(
            raw, raw, raw, raw,
            expect_bag1=args.expect_bag1,
            allow_torn_recovered=args.allow_torn_recovered,
            source="stdin",
            mode="stdin",
        )
    elif args.bundle_file:
        bp = Path(args.bundle_file)
        raw = bp.read_text(encoding="utf-8", errors="replace")
        verdict = evaluate_snapshot(
            raw, raw, raw, raw,
            expect_bag1=args.expect_bag1,
            allow_torn_recovered=args.allow_torn_recovered,
            source=bp.name,
            mode="bundle-file",
        )
    elif args.effaceable:
        eff_raw = Path(args.effaceable).read_text(encoding="utf-8", errors="replace")
        ks_raw = Path(args.keystore).read_text(encoding="utf-8", errors="replace") if args.keystore else ""
        acm_raw = Path(args.acm).read_text(encoding="utf-8", errors="replace") if args.acm else ""
        stat_raw = Path(args.stat_file).read_text(encoding="utf-8", errors="replace") if args.stat_file else ""
        verdict = evaluate_snapshot(
            eff_raw, ks_raw, acm_raw, stat_raw,
            expect_bag1=args.expect_bag1,
            allow_torn_recovered=args.allow_torn_recovered,
            source=Path(args.effaceable).name,
            mode="file",
        )
    else:
        ap.error("Specify --offline-fixture, --com7, --serial-log, --series-file, --stdin, --bundle-file, --effaceable, --compare, --trend, or --verify-bundle")
        return 2

    if args.baseline_v58_wave18:
        b_art = load_wave_baseline_artifact(
            Path(args.baseline_v58_wave18),
            allow_torn_recovered=args.allow_torn_recovered,
        )
        verdict = compare_wave_baseline(
            b_art,
            {
                "label": str(verdict.get("source") or args.wave_name or "candidate"),
                "verdict": verdict,
                "serial_verdict": None,
            },
        )

    if args.export_bundle:
        export_signed_bundle(verdict, Path(args.export_bundle), wave_name=args.wave_name)

    json_txt = json.dumps(verdict, indent=2, sort_keys=True) + "\n"
    if args.json_out:
        Path(args.json_out).write_bytes(json_txt.encode("utf-8"))
    if args.report_md:
        Path(args.report_md).write_bytes(render_markdown(verdict).encode("utf-8"))
    if args.report_html:
        Path(args.report_html).write_bytes(render_html(verdict).encode("utf-8"))
    if args.csv_out:
        Path(args.csv_out).write_bytes(render_csv(verdict).encode("utf-8"))

    sys.stdout.write(json_txt)
    return 0 if verdict.get("overall_pass") else 1


if __name__ == "__main__":
    raise SystemExit(main())
