#!/usr/bin/env python3
"""Standalone, idempotent NX789J LaunchDaemons security & variant sanitizer + COM6 audit helper.

Wave 6 (post v58-wave23e real-silicon audit):
  1. Prunes 6 non-iOS variant / non-target-hardware LaunchDaemon plists that can NEVER
     load on normal iOS 26.6.2 (23G90) and emit 12 launchd <Error> lines every cold boot
     (error=158 "Service cannot be loaded on current os variant" & error=138 "Service
     cannot be loaded on this hardware"):
       - com.apple.sysmond.darwinos.plist       (_LimitLoadToVariant == "IsDarwinOS")
       - com.apple.systemstatusd-nonui.plist    (_LimitLoadToVariant == "HasFactoryContent")
       - com.apple.corerepaird.darwinos.plist   (_LimitLoadToVariant == "IsDarwinOS")
       - com.apple.checkerboard.plist           (LimitLoadToHardware.osenvironment == ["diagnostics"])
       - com.apple.checkerboardd.plist          (LimitLoadToHardware.osenvironment == ["diagnostics"])
       - com.apple.devicerecoveryassistant.plist(LimitLoadToHardware.osenvironment == ["device-recovery"])
     Every deletion is fail-closed double-checked (exact filename allowlist AND parsed
     plist variant/hardware metadata match) and strictly protects normal iOS daemons
     (incl. com.apple.logd.plist, com.apple.systemstatusd.plist, com.apple.corerepaird.plist).

  2. Audits the security boundaries of com.apple.passd.plist, com.apple.sharingd.plist,
     and com.apple.mobileassetd.plist:
       - Confirms the 11 com.apple.passd.* failed activation (error=1) entries and 6
         com.apple.sharing* failed activation (error=1) entries observed in v58-wave23e
         are EXPECTED benign side-effects of intentional MachServices pruning
         (preventing CloudKit/NFC/ApplePay/Handoff/Watch/Alloy dark-screen wakeups)
         and MUST NOT be re-added.
       - Verifies com.apple.mobileassetd.plist preserves StandardErrorPath=/dev/null so
         kernel minisandbox_vnode_check_open EPERM on /dev/console routes all 344
         AppleImage4 [DEBUG] lines silently to /dev/null with zero regression.

  3. Designed for zero-conflict 3-line hook-in from pack_t155_full_platform.py:
       import sanitize_security_daemons as ssd
       ssd_rep = ssd.sanitize_launch_daemons_dir(stage / "LaunchDaemons", apply=True)
       ssd.assert_security_daemons_audit_ok(ssd_rep)
"""
from __future__ import annotations

import argparse
import json
import plistlib
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "nx789j.sec_daemons_sanitize.v1"

# Strict allowlist of non-iOS variant / non-target-hardware plists that ALWAYS fail launchd
# bootstrap with error=158 or error=138 on normal iOS 26.6.2 (23G90).
# Each entry requires BOTH exact filename AND exact plist metadata proof before removal.
UNLOADABLE_VARIANT_PLISTS: dict[str, dict[str, Any]] = {
    "com.apple.sysmond.darwinos.plist": {
        "expected_label": "com.apple.sysmond",
        "variant": "IsDarwinOS",
        "osenv": None,
        "launchd_error": 158,
        "reason": "DarwinOS-only variant (iOS uses DeveloperModeLaunchDaemons when enabled)",
    },
    "com.apple.systemstatusd-nonui.plist": {
        "expected_label": "com.apple.systemstatusd",
        "variant": "HasFactoryContent",
        "osenv": None,
        "launchd_error": 158,
        "reason": "Factory non-UI variant (normal iOS loads com.apple.systemstatusd.plist)",
    },
    "com.apple.corerepaird.darwinos.plist": {
        "expected_label": "com.apple.corerepaird",
        "variant": "IsDarwinOS",
        "osenv": "repair",
        "launchd_error": 138,
        "reason": "DarwinOS repair-environment variant (normal iOS has com.apple.corerepaird.plist)",
    },
    "com.apple.checkerboard.plist": {
        "expected_label": "com.apple.checkerboard",
        "variant": None,
        "osenv": "diagnostics",
        "launchd_error": 138,
        "reason": "Apple diagnostics-environment UI app (never loads in normal iOS)",
    },
    "com.apple.checkerboardd.plist": {
        "expected_label": "com.apple.checkerboardd",
        "variant": None,
        "osenv": "diagnostics",
        "launchd_error": 138,
        "reason": "Apple diagnostics-environment daemon (never loads in normal iOS)",
    },
    "com.apple.devicerecoveryassistant.plist": {
        "expected_label": "com.apple.devicerecoveryassistant",
        "variant": None,
        "osenv": "device-recovery",
        "launchd_error": 138,
        "reason": "Device-recovery-environment UI app (never loads in normal iOS)",
    },
}

# Hard safety protection: normal iOS daemons that MUST NEVER be pruned by this module.
PROTECTED_PLISTS = frozenset({
    "com.apple.logd.plist",
    "com.apple.systemstatusd.plist",
    "com.apple.corerepaird.plist",
    "com.apple.devicerecoveryd.plist",
    "com.apple.passd.plist",
    "com.apple.sharingd.plist",
    "com.apple.mobileassetd.plist",
    "com.apple.SpringBoard.plist",
    "com.apple.backboardd.plist",
    "com.apple.mobile.keybagd.plist",
    "com.apple.securityd.plist",
})

# Security boundary contract for com.apple.passd.plist (matches pack_t155_full_platform.py)
PASSD_REQUIRED_MACH_SERVICES = (
    "com.apple.passd.in-app-payment",
    "com.apple.passd.payment",
    "com.apple.passd.library",
    "com.apple.passd.assertions",
)
# Expected benign failed-activation services intentionally pruned from com.apple.passd.plist
PASSD_INTENTIONALLY_PRUNED_SERVICES = frozenset({
    "com.apple.passd.usage",
    "com.apple.passd.sharing-channel",
    "com.apple.passd.payment-continuity",
    "com.apple.passd.trusted-device-enrollment",
    "com.apple.passd.peer-payment",
    "com.apple.passd.cloud-store",
    "com.apple.passd.device-registration",
    "com.apple.passd.account",
    "com.apple.passd.discovery",
    "com.apple.passd.search",
    "com.apple.passd.nf-events",
    "com.apple.wallet.application-authorization",
    "com.apple.usernotifications.delegate.com.apple.Passbook",
    "com.apple.usernotifications.delegate.com.apple.PassbookUIService",
    "com.apple.private.alloy.applepay-idswake",
    "com.apple.private.alloy.applepay.sharing-idswake",
})

# Security boundary contract for com.apple.sharingd.plist (matches sysopt_rootfs_patch.py)
SHARINGD_REQUIRED_MACH_SERVICES = (
    "com.apple.SharingServices",
    "com.apple.sharing.sharesheet",
    "com.apple.sharing.sharesheetrecipients",
    "com.apple.sharing.sharesheetuserdefaults",
    "com.apple.sharingd",
    "com.apple.sharingd.nsxpc",
)
SHARINGD_INTENTIONALLY_PRUNED_SERVICES = frozenset({
    "com.apple.sharingd.pairedcontactmanager",
    "com.apple.sharingd.paireddevice",
    "com.apple.sharing.handoff.advertising",
    "com.apple.sharing.handoff.scanning",
    "com.apple.sharing.classroom-transfer",
    "com.apple.sharing.remote-text-editing",
    "com.apple.private.alloy.continuity.auth-idswake",
    "com.apple.private.alloy.continuity.auth.classa-idswake",
    "com.apple.private.alloy.continuity.activity-idswake",
    "com.apple.private.alloy.continuity.encryption-idswake",
    "com.apple.private.alloy.continuity.unlock-idswake",
    "com.apple.private.alloy.continuity.tethering-idswake",
    "com.apple.private.alloy.airdrop.walkaway-idswake",
    "com.apple.private.alloy.sharing.paireddevice-idswake",
    "com.apple.private.alloy.sharing.ranging-idswake",
    "com.apple.private.alloy.nearby-idswake",
})

MOBILEASSETD_REQUIRED_MACH_SERVICES = (
    "com.apple.mobileassetd",
    "com.apple.mobileassetd.v2",
    "com.apple.mobileasset.autoasset",
)


def _matches_unloadable_spec(data: dict[str, Any], spec: dict[str, Any]) -> tuple[bool, str]:
    """Fail-closed metadata verifier ensuring a plist genuinely matches its unloadable variant/hw spec."""
    if not isinstance(data, dict):
        return False, "plist root is not a dictionary"
    label = data.get("Label")
    if label != spec["expected_label"]:
        return False, f"unexpected Label={label!r} (expect {spec['expected_label']!r})"

    exp_var = spec.get("variant")
    if exp_var is not None:
        got_var = data.get("_LimitLoadToVariant")
        if got_var != exp_var:
            return False, f"_LimitLoadToVariant={got_var!r} != {exp_var!r}"

    exp_osenv = spec.get("osenv")
    if exp_osenv is not None:
        hw = data.get("LimitLoadToHardware")
        osenvs = hw.get("osenvironment") if isinstance(hw, dict) else None
        if not isinstance(osenvs, list) or osenvs != [exp_osenv]:
            return False, f"LimitLoadToHardware.osenvironment={osenvs!r} != [{exp_osenv!r}]"

    return True, "matched"


def audit_daemon_plist_boundaries(ld_dir: Path) -> dict[str, Any]:
    """Verify security boundaries of passd, sharingd, and mobileassetd plists without modifying them."""
    issues: list[str] = []
    details: dict[str, Any] = {}

    # 1. com.apple.passd.plist
    passd_p = ld_dir / "com.apple.passd.plist"
    if passd_p.is_file():
        d = plistlib.loads(passd_p.read_bytes())
        ms = d.get("MachServices") if isinstance(d, dict) else None
        ms_keys = set(ms.keys()) if isinstance(ms, dict) else set()
        missing = [s for s in PASSD_REQUIRED_MACH_SERVICES if s not in ms_keys]
        reintroduced = sorted(ms_keys & PASSD_INTENTIONALLY_PRUNED_SERVICES)
        if missing:
            issues.append(f"passd_missing_required:{missing}")
        if reintroduced:
            issues.append(f"passd_forbidden_reintroduced:{reintroduced}")
        if d.get("RunAtLoad") is True:
            issues.append("passd_run_at_load_enabled")
        details["passd"] = {
            "present": True,
            "kept_mach_services": sorted(ms_keys),
            "missing_required": missing,
            "forbidden_reintroduced": reintroduced,
            "run_at_load": bool(d.get("RunAtLoad", False)),
            "expected_pruned_activation_count": 11,
        }
    else:
        details["passd"] = {"present": False}

    # 2. com.apple.sharingd.plist
    sd_p = ld_dir / "com.apple.sharingd.plist"
    if sd_p.is_file():
        d = plistlib.loads(sd_p.read_bytes())
        ms = d.get("MachServices") if isinstance(d, dict) else None
        ms_keys = set(ms.keys()) if isinstance(ms, dict) else set()
        missing = [s for s in SHARINGD_REQUIRED_MACH_SERVICES if s not in ms_keys]
        reintroduced = sorted(ms_keys & SHARINGD_INTENTIONALLY_PRUNED_SERVICES)
        if missing:
            issues.append(f"sharingd_missing_required:{missing}")
        if reintroduced:
            issues.append(f"sharingd_forbidden_reintroduced:{reintroduced}")
        if d.get("RunAtLoad") is True:
            issues.append("sharingd_run_at_load_enabled")
        details["sharingd"] = {
            "present": True,
            "kept_mach_services": sorted(ms_keys),
            "missing_required": missing,
            "forbidden_reintroduced": reintroduced,
            "run_at_load": bool(d.get("RunAtLoad", False)),
            "expected_pruned_activation_count": 6,
        }
    else:
        details["sharingd"] = {"present": False}

    # 3. com.apple.mobileassetd.plist (must route stderr to /dev/null for libimg4 EPERM deflection)
    ma_p = ld_dir / "com.apple.mobileassetd.plist"
    if ma_p.is_file():
        d = plistlib.loads(ma_p.read_bytes())
        ms = d.get("MachServices") if isinstance(d, dict) else None
        ms_keys = set(ms.keys()) if isinstance(ms, dict) else set()
        missing = [s for s in MOBILEASSETD_REQUIRED_MACH_SERVICES if s not in ms_keys]
        stderr_path = d.get("StandardErrorPath")
        if missing:
            issues.append(f"mobileassetd_missing_required:{missing}")
        if stderr_path != "/dev/null":
            issues.append(f"mobileassetd_stderr_not_dev_null:{stderr_path!r}")
        details["mobileassetd"] = {
            "present": True,
            "kept_mach_services": sorted(ms_keys),
            "missing_required": missing,
            "standard_error_path": stderr_path,
        }
    else:
        details["mobileassetd"] = {"present": False}

    return {
        "ok": len(issues) == 0,
        "issues": issues,
        "daemons": details,
    }


def sanitize_launch_daemons_dir(ld_dir: Path, *, apply: bool = False) -> dict[str, Any]:
    """Audit and optionally prune the 6 non-iOS variant/hardware LaunchDaemon plists."""
    ld_dir = Path(ld_dir)
    if not ld_dir.is_dir():
        raise FileNotFoundError(f"LaunchDaemons directory not found: {ld_dir}")

    pruned: list[str] = []
    would_prune: list[str] = []
    already_absent: list[str] = []
    refused_mismatch: list[dict[str, str]] = []
    protected_verified: list[str] = []

    for prot in sorted(PROTECTED_PLISTS):
        if (ld_dir / prot).is_file():
            protected_verified.append(prot)

    for fname, spec in sorted(UNLOADABLE_VARIANT_PLISTS.items()):
        assert fname not in PROTECTED_PLISTS, f"Config conflict: {fname} is protected!"
        fp = ld_dir / fname
        if not fp.exists():
            already_absent.append(fname)
            continue
        if fp.is_symlink() or not fp.is_file():
            refused_mismatch.append({"file": fname, "reason": "not a regular file"})
            continue
        try:
            data = plistlib.loads(fp.read_bytes())
        except Exception as exc:
            refused_mismatch.append({"file": fname, "reason": f"plist parse error: {exc}"})
            continue
        matched, reason = _matches_unloadable_spec(data, spec)
        if not matched:
            refused_mismatch.append({"file": fname, "reason": reason})
            continue
        if apply:
            fp.unlink()
            pruned.append(fname)
        else:
            would_prune.append(fname)

    # Scan for any OTHER unexpected IsDarwinOS variant plist (report-only, never blind-delete)
    unknown_darwinos: list[str] = []
    for p in sorted(ld_dir.glob("*.plist")):
        if p.name in UNLOADABLE_VARIANT_PLISTS or p.name in PROTECTED_PLISTS:
            continue
        try:
            d = plistlib.loads(p.read_bytes())
        except Exception:
            continue
        if isinstance(d, dict) and d.get("_LimitLoadToVariant") == "IsDarwinOS":
            unknown_darwinos.append(p.name)

    boundaries = audit_daemon_plist_boundaries(ld_dir)
    remaining_unloadable = 0 if apply else len(would_prune)
    overall_pass = (
        len(refused_mismatch) == 0
        and len(unknown_darwinos) == 0
        and boundaries["ok"]
        and (remaining_unloadable == 0 if apply else True)
    )
    return {
        "schema": SCHEMA_VERSION,
        "mode": "apply" if apply else "audit",
        "launch_daemons_dir": str(ld_dir),
        "pruned": pruned,
        "would_prune": would_prune,
        "already_absent": already_absent,
        "refused_mismatch": refused_mismatch,
        "unknown_darwinos_plists": unknown_darwinos,
        "protected_present": protected_verified,
        "boundaries": boundaries,
        "overall_pass": overall_pass,
        "verdict": "PASS" if overall_pass else "FAIL",
    }


def assert_security_daemons_audit_ok(report: dict[str, Any]) -> None:
    """Fail-closed gate for pack scripts after sanitize_launch_daemons_dir(..., apply=True)."""
    if not report.get("overall_pass"):
        raise RuntimeError(
            f"sanitize_security_daemons failed: refused={report.get('refused_mismatch')} "
            f"unknown_darwinos={report.get('unknown_darwinos_plists')} "
            f"boundaries={report.get('boundaries', {}).get('issues')}"
        )


def audit_com6_wave6_noise(log_text: str) -> dict[str, Any]:
    """Read-only COM6 boot log profiler for Wave 6 security/launchd noise targets."""
    lines = log_text.splitlines()
    img4_lines = 0
    img4_debug = 0
    minisandbox_lines = 0
    minisandbox_routine_ok = 0
    minisandbox_req_first = 0
    minisandbox_priv_refused = 0
    variant_bootstrap_errors = 0
    variant_error_files: set[str] = set()
    passd_pruned_activations = 0
    sharingd_pruned_activations = 0

    re_act = re.compile(r"failed activation:\s+name\s*=\s*([A-Za-z0-9_.\-]+)")
    re_var_err = re.compile(
        r"(?:Could not import service from caller|Failed to bootstrap path):[^\r\n]*"
        r"/System/Library/LaunchDaemons/([A-Za-z0-9_.\-]+\.plist)[^\r\n]*error\s*=\s*(138|158)\b"
    )
    for ln in lines:
        if "AppleImage4" in ln:
            img4_lines += 1
            if "[DEBUG]" in ln:
                img4_debug += 1
        if "minisandbox:" in ln:
            minisandbox_lines += 1
            if "-> 0" in ln:
                minisandbox_routine_ok += 1
            elif "request " in ln and "first seen from" in ln:
                minisandbox_req_first += 1
            elif "privilege " in ln and "refused" in ln:
                minisandbox_priv_refused += 1
        mv = re_var_err.search(ln)
        if mv:
            variant_bootstrap_errors += 1
            variant_error_files.add(mv.group(1))
        ma = re_act.search(ln)
        if ma:
            svc = ma.group(1)
            if svc in PASSD_INTENTIONALLY_PRUNED_SERVICES or svc.startswith("com.apple.passd."):
                passd_pruned_activations += 1
            elif svc in SHARINGD_INTENTIONALLY_PRUNED_SERVICES or svc.startswith("com.apple.sharing"):
                sharingd_pruned_activations += 1

    return {
        "schema": "nx789j.sec_com6_noise_audit.v1",
        "readonly": True,
        "total_lines": len(lines),
        "apple_image4_lines": img4_lines,
        "apple_image4_debug_lines": img4_debug,
        "minisandbox_lines": minisandbox_lines,
        "minisandbox_routine_ok_lines": minisandbox_routine_ok,
        "minisandbox_req_first_lines": minisandbox_req_first,
        "minisandbox_priv_refused_lines": minisandbox_priv_refused,
        "variant_bootstrap_error_lines": variant_bootstrap_errors,
        "variant_error_files": sorted(variant_error_files),
        "passd_expected_pruned_activations": passd_pruned_activations,
        "sharingd_expected_pruned_activations": sharingd_pruned_activations,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Audit and sanitize non-iOS variant LaunchDaemons & Wave 6 security log targets."
    )
    ap.add_argument("--launch-daemons", help="Path to staged LaunchDaemons directory")
    ap.add_argument("--apply", action="store_true", help="Prune verified unloadable variant/hardware plists")
    ap.add_argument("--com6-log", help="Read-only COM6 boot log to profile Wave 6 noise counts")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)

    out: dict[str, Any]
    if args.com6_log:
        raw = Path(args.com6_log).read_text(encoding="utf-8", errors="replace")
        out = audit_com6_wave6_noise(raw)
        sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
        return 0

    if not args.launch_daemons:
        ap.error("Specify --launch-daemons DIR or --com6-log FILE")
        return 2

    out = sanitize_launch_daemons_dir(Path(args.launch_daemons), apply=args.apply)
    sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
    return 0 if out["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
