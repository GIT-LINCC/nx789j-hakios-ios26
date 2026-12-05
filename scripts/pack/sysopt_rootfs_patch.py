#!/usr/bin/env python3
"""NX789J iOS 26.6.2 Wave-2 rootfs / LaunchDaemons system optimizer.

Two surgical, schema-validated, idempotent optimizations backed by real NX789J boot logs
(bb-m1 & trial-134v4):

1. Stop com.apple.bluetoothd 10s respawn storm when Bluetooth is off:
   - Root cause (bb-m1 com6_live.log L2401/L3179/L7251/L8871):
     23/23 of all 'Pushing respawn out' events come from com.apple.bluetoothd:
       RunAtLoad=True -> exit(0) in ~40ms -> PublishesEvents ('launching: event publisher')
       + LaunchEvents ('activation_state') + default 10s ThrottleInterval -> infinite loop.
   - Fix (mode="on-demand", default):
     * Set RunAtLoad=False (demand-spawn via MachServices when Settings/BT/hw.nx789j_bt_ctl=1 activates BT)
     * Remove KeepAlive, PublishesEvents, LaunchEvents (eliminates event-publisher respawn loop)
     * Set ThrottleInterval=60 (caps worst-case external MachService probe retry from 10s -> 60s)
     * Strictly preserve ALL 15 MachServices (incl. com.apple.bluetooth.xpc,
       com.apple.server.bluetooth, com.apple.BTAudioHALPlugin.xpc), EnvironmentVariables
       (BT_HCI_TRANSPORT=H4:POSIX, BT_CHIP=ACI BT), ExitTimeOut=5, UserName=mobile,
       and Disabled != True so dynamic Bluetooth enable/disable works identically.
   - Optional mode="keep-run-at-load": keeps RunAtLoad=True for legacy packers that assert it,
     while still pruning KeepAlive/PublishesEvents/LaunchEvents and setting ThrottleInterval=60.

2. Tune com.apple.jetsamproperties.V53.plist for 8 GiB NX789J (7,935 MiB visible):
   - Heavy 3D games / foreground apps (App.Override.Global):
     * ActiveSoftMemoryLimit=4608 (4.5 GiB soft ceiling), ActiveHardMemoryLimit=-1 (no
       artificial per-process fatal hard cap on active 3D games; kernel reclaims IDLE band first),
       InactiveSoftMemoryLimit=1024, preserving FreezerEligible=True / ThreadLimit=512.
   - Compositor & core daemons (fixing observed boot warnings & fatal JETSAM_REASON_MEMORY_PERPROCESSLIMIT kills):
     * com.apple.SpringBoard: ActiveSoft/InactiveSoft 550 -> 768 MiB (InactiveHard=-1, Pri 160)
     * com.apple.lsd: ActiveSoft 16 -> 64, InactiveHard 12 -> 32 (fixes ActiveSoft 18 MB warning every boot)
     * com.apple.linkd: ActiveSoft 14 -> 48, InactiveHard 10 -> 32 (fixes fatal 10 MB kill every boot)
     * com.apple.assetsd: InactiveHard 22 -> 64 (fixes fatal kill in trial-134v4; keeps ActiveSoft=400)
     * com.apple.containermanagerd: ActiveSoft 12 -> 32, InactiveHard -> 24
     * com.apple.wifid: ActiveSoft 19 -> 32, InactiveHard 13 -> 24
   - Native camera & Redwood daemons (preventing fallback to Daemon.Override.Global = 6 MiB / Pri 40 / 32 threads!):
     * com.redwood.cam3ad & com.apple.cam3ad: ActiveSoft=256, InactiveHard=192, Pri 140,
       ThreadLimit=128, EnablePressuredExit=False, EnergyEfficiencyMode="UserInterface"
     * com.redwood.{hotd,varstore,thermald,rtcsync}: ActiveSoft=128, InactiveHard=128, Pri 140,
       EnablePressuredExit=False
   - XPC services:
     * com.apple.MapKit.SnapshotService: ActiveSoft=64, InactiveHard=48, Pri 60 (fixes bb-m1 L10370 kill)
   - Strict non-regression redlines: NEVER lowers or removes backboardd, CommCenter, audiomxd,
     runningboardd, or cameracaptured. Emits native Apple binary plist (bplist00).
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import plistlib
from pathlib import Path
import sys
from typing import Any


REQUIRED_BTD_MACH_SERVICES = (
    "com.apple.bluetooth.xpc",
    "com.apple.server.bluetooth",
    "com.apple.BTAudioHALPlugin.xpc",
)

REQUIRED_BTD_ENV = {
    "BT_HCI_TRANSPORT": "H4:POSIX",
    "BT_CHIP": "ACI BT",
}

BTD_THROTTLE_INTERVAL_SECS = 60

# Targeted 8 GiB NX789J Jetsam tuning overrides (merged non-destructively into stock V53 plist)
JETSAM_APP_GLOBAL_UPDATES: dict[str, Any] = {
    "ActiveSoftMemoryLimit": 4608,
    "ActiveHardMemoryLimit": -1,
    "InactiveSoftMemoryLimit": 1024,
    "FreezerEligible": True,
    "MallocLargeCache": True,
    "ThreadLimit": 512,
}

JETSAM_DAEMON_UPDATES: dict[str, dict[str, Any]] = {
    "com.apple.SpringBoard": {
        "ActiveSoftMemoryLimit": 768,
        "InactiveSoftMemoryLimit": 768,
    },
    "com.apple.lsd": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.linkd": {
        "ActiveSoftMemoryLimit": 48,
        "InactiveHardMemoryLimit": 32,
    },
    "com.apple.assetsd": {
        "InactiveHardMemoryLimit": 64,
    },
    "com.apple.containermanagerd": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    "com.apple.wifid": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    # Wave-4: eliminate observed ActiveSoft 6/10 MiB Jetsam warnings on 8 GiB NX789J (v14 com6_live L2784/L3114)
    "com.apple.nehelper": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    "com.apple.liveactivitiesd": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    # v20 P0-3a: fix fatal com.apple.deviceaccessd InactiveHard=6 MiB Jetsam SIGKILL (v18-ab1 L7164-7167)
    "com.apple.deviceaccessd": {
        "ActiveSoftMemoryLimit": 32,
        "InactiveHardMemoryLimit": 24,
    },
    # v18 P1 airbag: raise audiomxd InactiveHardMemoryLimit 75 -> 160 MiB on 8 GiB NX789J
    # while strictly preserving ActiveSoftMemoryLimit=200 / JetsamPriority=140 / NoExcResourceDuringAudio=True
    "com.apple.audiomxd": {
        "InactiveHardMemoryLimit": 160,
    },
    # Native camera cam3ad (M0 bionic_elf multi-thread PT_TLS + Stock 21-lib closure, aligned with com.redwood.cam3ad.plist 384/512 MiB)
    "com.redwood.cam3ad": {
        "ActiveSoftMemoryLimit": 384,
        "InactiveHardMemoryLimit": 512,
        "JetsamPriority": 140,
        "ThreadLimit": 128,
        "EnablePressuredExit": False,
        "EnergyEfficiencyMode": "UserInterface",
    },
    "com.apple.cam3ad": {
        "ActiveSoftMemoryLimit": 384,
        "InactiveHardMemoryLimit": 512,
        "JetsamPriority": 140,
        "ThreadLimit": 128,
        "EnablePressuredExit": False,
        "EnergyEfficiencyMode": "UserInterface",
    },
    # Protect Redwood system daemons in V53 table as well (never fall back to 6 MiB Global)
    "com.redwood.hotd": {
        "ActiveSoftMemoryLimit": 128,
        "InactiveHardMemoryLimit": 128,
        "JetsamPriority": 140,
        "EnablePressuredExit": False,
    },
    "com.redwood.varstore": {
        "ActiveSoftMemoryLimit": 128,
        "InactiveHardMemoryLimit": 128,
        "JetsamPriority": 140,
        "EnablePressuredExit": False,
    },
    "com.redwood.thermald": {
        "ActiveSoftMemoryLimit": 128,
        "InactiveHardMemoryLimit": 128,
        "JetsamPriority": 140,
        "EnablePressuredExit": False,
    },
    "com.redwood.rtcsync": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 64,
        "JetsamPriority": 140,
        "EnablePressuredExit": False,
    },
    # MapKit.SnapshotService runs as type:daemon on iOS 26.6.2 (observed killed at 14 MiB in perf-trial1)
    "com.apple.MapKit.SnapshotService": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
        "JetsamPriority": 60,
    },
}

JETSAM_XPCSERVICE_UPDATES: dict[str, dict[str, Any]] = {
    "com.apple.MapKit.SnapshotService": {
        "ActiveSoftMemoryLimit": 64,
        "InactiveHardMemoryLimit": 48,
        "JetsamPriority": 60,
    },
}

# Critical system daemons whose stock limits/priorities must NEVER be reduced or deleted
PROTECTED_STOCK_DAEMONS = (
    "com.apple.backboardd",
    "com.apple.CommCenter",
    "com.apple.runningboardd",
    "com.apple.cameracaptured",
)


def _limit_ge(new_val: int, old_val: int) -> bool:
    """In Jetsam plist semantics, -1 means unlimited (> any finite positive MiB limit)."""
    if new_val == -1:
        return True
    if old_val == -1:
        return False
    return new_val >= old_val


def patch_bluetoothd_plist(raw_bytes: bytes, mode: str = "on-demand") -> tuple[bytes, dict[str, Any]]:
    """Patch com.apple.bluetoothd.plist to eliminate 10s idle respawn storms while preserving full BT enablement."""
    if mode not in ("on-demand", "keep-run-at-load"):
        raise ValueError(f"unsupported bluetoothd mode: {mode!r}")

    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or orig.get("Label") != "com.apple.bluetoothd":
        raise ValueError("input plist is not com.apple.bluetoothd")

    patched = copy.deepcopy(orig)

    # Ensure Bluetooth stays enabled & wired for H4:POSIX / ACI BT
    patched.pop("Disabled", None)
    env = dict(patched.get("EnvironmentVariables") or {})
    env.setdefault("OS_ACTIVITY_ENABLE_DYNAMIC", "1")
    for k, v in REQUIRED_BTD_ENV.items():
        env[k] = v
    patched["EnvironmentVariables"] = env

    # Validate MachServices remain completely intact (never drop any service!)
    ms = patched.get("MachServices")
    if not isinstance(ms, dict) or not ms:
        raise ValueError("com.apple.bluetoothd.plist missing MachServices")
    missing_ms = [s for s in REQUIRED_BTD_MACH_SERVICES if s not in ms]
    if missing_ms:
        raise ValueError(f"com.apple.bluetoothd.plist missing required MachServices: {missing_ms}")

    removed_keys: list[str] = []
    for k in ("KeepAlive", "PublishesEvents", "LaunchEvents"):
        if k in patched:
            patched.pop(k, None)
            removed_keys.append(k)

    patched["RunAtLoad"] = (mode == "keep-run-at-load")
    patched["ThrottleInterval"] = BTD_THROTTLE_INTERVAL_SECS
    patched["ExitTimeOut"] = int(patched.get("ExitTimeOut", 5))

    out = plistlib.dumps(patched, fmt=plistlib.FMT_XML, sort_keys=True)
    # Round-trip sanity verify
    check = plistlib.loads(out)
    assert check["MachServices"] == orig["MachServices"], "MachServices drifted during patch"
    assert check.get("Disabled") is not True
    assert check["ThrottleInterval"] == BTD_THROTTLE_INTERVAL_SECS
    assert "KeepAlive" not in check
    assert "PublishesEvents" not in check
    assert "LaunchEvents" not in check
    for k, v in REQUIRED_BTD_ENV.items():
        assert check["EnvironmentVariables"].get(k) == v

    report = {
        "label": check["Label"],
        "mode": mode,
        "run_at_load": check["RunAtLoad"],
        "throttle_interval": check["ThrottleInterval"],
        "removed_keys": removed_keys,
        "mach_services_count": len(check["MachServices"]),
        "exit_timeout": check["ExitTimeOut"],
    }
    return out, report


def patch_jetsam_v53_plist(raw_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Apply 8 GiB NX789J Jetsam budget tuning to com.apple.jetsamproperties.V53.plist (bplist00)."""
    orig = plistlib.loads(raw_bytes)
    if not isinstance(orig, dict) or "Version4" not in orig:
        raise ValueError("input plist is missing Version4 root dictionary")

    v4_orig = orig["Version4"]
    for sec in ("System", "App", "Daemon", "XPCService"):
        if sec not in v4_orig or "Override" not in v4_orig[sec]:
            raise ValueError(f"V53 plist missing Version4.{sec}.Override")

    patched = copy.deepcopy(orig)
    v4 = patched["Version4"]

    changes: dict[str, Any] = {"App.Override.Global": {}, "Daemon.Override": {}, "XPCService.Override": {}}

    # 1. App.Override.Global (heavy 3D games / foreground apps)
    app_global = dict(v4["App"]["Override"].get("Global") or {})
    for k, v in JETSAM_APP_GLOBAL_UPDATES.items():
        old_v = app_global.get(k)
        app_global[k] = v
        if old_v != v:
            changes["App.Override.Global"][k] = {"old": old_v, "new": v}
    v4["App"]["Override"]["Global"] = app_global

    # 2. Daemon.Override (SpringBoard, lsd, linkd, assetsd, containermanagerd, wifid, cam3ad, redwood daemons)
    daemons = v4["Daemon"]["Override"]
    for name, updates in JETSAM_DAEMON_UPDATES.items():
        if name in PROTECTED_STOCK_DAEMONS:
            raise AssertionError(f"refusing to override protected daemon {name}")
        cur = dict(daemons.get(name) or {})
        entry_diff: dict[str, Any] = {}
        for k, v in updates.items():
            old_v = cur.get(k)
            if isinstance(old_v, int) and isinstance(v, int) and k.endswith("MemoryLimit"):
                if not _limit_ge(v, old_v):
                    # Preserve strictly higher existing budget (monotonic non-regressive merge)
                    continue
            cur[k] = v
            if old_v != v:
                entry_diff[k] = {"old": old_v, "new": v}
        daemons[name] = cur
        if entry_diff:
            changes["Daemon.Override"][name] = entry_diff

    # 3. XPCService.Override (MapKit.SnapshotService)
    xpcs = v4["XPCService"]["Override"]
    for name, updates in JETSAM_XPCSERVICE_UPDATES.items():
        cur = dict(xpcs.get(name) or {})
        entry_diff = {}
        for k, v in updates.items():
            old_v = cur.get(k)
            cur[k] = v
            if old_v != v:
                entry_diff[k] = {"old": old_v, "new": v}
        xpcs[name] = cur
        if entry_diff:
            changes["XPCService.Override"][name] = entry_diff

    # Emit Apple-native binary plist (bplist00)
    out = plistlib.dumps(patched, fmt=plistlib.FMT_BINARY)
    if not out.startswith(b"bplist00"):
        raise RuntimeError("expected binary plist output (bplist00)")

    # Exhaustive post-serialization non-regression & integrity verification
    verify = plistlib.loads(out)
    v4_ver = verify["Version4"]
    assert set(v4_ver.keys()) == set(v4_orig.keys()), "top-level Version4 sections drifted"
    assert v4_ver["System"] == v4_orig["System"], "System section must remain untouched"

    for pname in PROTECTED_STOCK_DAEMONS:
        if pname in v4_orig["Daemon"]["Override"]:
            assert v4_ver["Daemon"]["Override"].get(pname) == v4_orig["Daemon"]["Override"][pname], (
                f"protected daemon {pname} was altered!"
            )

    # Strict monotonic non-regression check for com.apple.audiomxd (ONLY InactiveHardMemoryLimit raised 75->160)
    if "com.apple.audiomxd" in v4_orig["Daemon"]["Override"]:
        amx_orig = v4_orig["Daemon"]["Override"]["com.apple.audiomxd"]
        amx_ver = v4_ver["Daemon"]["Override"]["com.apple.audiomxd"]
        for k, v in amx_orig.items():
            if k != "InactiveHardMemoryLimit":
                assert amx_ver.get(k) == v, f"com.apple.audiomxd.{k} must remain untouched"
        assert _limit_ge(amx_ver["InactiveHardMemoryLimit"], 160), (
            f"com.apple.audiomxd InactiveHardMemoryLimit below 160: {amx_ver['InactiveHardMemoryLimit']}"
        )
        if "InactiveHardMemoryLimit" in amx_orig:
            assert _limit_ge(amx_ver["InactiveHardMemoryLimit"], amx_orig["InactiveHardMemoryLimit"])

    # Ensure no unrelated daemon was deleted or corrupted
    orig_daemons = v4_orig["Daemon"]["Override"]
    ver_daemons = v4_ver["Daemon"]["Override"]
    for k, v in orig_daemons.items():
        if k not in JETSAM_DAEMON_UPDATES:
            assert ver_daemons.get(k) == v, f"unrelated daemon {k} drifted"

    # Explicit budget assertions for key targets
    assert v4_ver["App"]["Override"]["Global"]["ActiveSoftMemoryLimit"] == 4608
    assert v4_ver["App"]["Override"]["Global"]["ActiveHardMemoryLimit"] == -1
    assert v4_ver["Daemon"]["Override"]["com.apple.SpringBoard"]["ActiveSoftMemoryLimit"] == 768
    assert v4_ver["Daemon"]["Override"]["com.apple.lsd"]["ActiveSoftMemoryLimit"] == 64
    assert v4_ver["Daemon"]["Override"]["com.apple.linkd"]["InactiveHardMemoryLimit"] == 32
    assert v4_ver["Daemon"]["Override"]["com.apple.assetsd"]["InactiveHardMemoryLimit"] == 64
    assert v4_ver["Daemon"]["Override"]["com.apple.deviceaccessd"]["ActiveSoftMemoryLimit"] == 32
    assert v4_ver["Daemon"]["Override"]["com.apple.deviceaccessd"]["InactiveHardMemoryLimit"] == 24
    assert v4_ver["Daemon"]["Override"]["com.redwood.cam3ad"]["ActiveSoftMemoryLimit"] == 384
    assert v4_ver["Daemon"]["Override"]["com.redwood.cam3ad"]["InactiveHardMemoryLimit"] == 512
    assert v4_ver["Daemon"]["Override"]["com.redwood.cam3ad"]["JetsamPriority"] == 140

    report = {
        "format": "bplist00",
        "orig_bytes": len(raw_bytes),
        "new_bytes": len(out),
        "daemon_entries_orig": len(orig_daemons),
        "daemon_entries_new": len(ver_daemons),
        "changes": changes,
    }
    return out, report


def audit_launch_daemons_dir(ld_dir: Path) -> dict[str, Any]:
    """Audit all LaunchDaemons plists in ld_dir for MachServices collisions and respawn hazards."""
    mach_owners: dict[str, list[str]] = {}
    keepalive_daemons: list[str] = []
    run_at_load_daemons: list[str] = []
    respawn_risks: list[dict[str, Any]] = []
    plist_count = 0

    for p in sorted(ld_dir.glob("*.plist")):
        if p.name == "com.apple.jetsamproperties.V53.plist":
            continue
        try:
            d = plistlib.loads(p.read_bytes())
        except Exception as exc:
            respawn_risks.append({"file": p.name, "error": f"parse_failed: {exc}"})
            continue
        if not isinstance(d, dict):
            continue
        plist_count += 1
        label = str(d.get("Label") or p.stem)
        if d.get("Disabled") is True:
            continue
        if d.get("RunAtLoad") is True:
            run_at_load_daemons.append(label)
        if d.get("KeepAlive"):
            keepalive_daemons.append(label)
        if label == "com.apple.bluetoothd":
            if d.get("PublishesEvents") or d.get("KeepAlive") or int(d.get("ThrottleInterval", 10)) < 30:
                respawn_risks.append({
                    "label": label,
                    "reason": "idle_respawn_loop_risk",
                    "RunAtLoad": d.get("RunAtLoad"),
                    "KeepAlive": d.get("KeepAlive"),
                    "PublishesEvents": d.get("PublishesEvents"),
                    "ThrottleInterval": d.get("ThrottleInterval", 10),
                })
        ms = d.get("MachServices")
        if isinstance(ms, dict):
            for svc in ms.keys():
                mach_owners.setdefault(svc, []).append(label)

    all_overlaps = {svc: owners for svc, owners in mach_owners.items() if len(owners) > 1}
    # Stock iOS plists legitimately share system-app MachServices across boot shells
    # (SpringBoard / ClarityBoard / checkerboard / devicerecoveryassistant).
    # Strictly forbid ANY collision involving com.apple.bluetoothd or com.redwood.* (incl. xpc-sink)!
    def _is_guarded_owner(label: str) -> bool:
        return label == "com.apple.bluetoothd" or label.startswith("com.redwood.")

    collisions = {
        svc: owners
        for svc, owners in all_overlaps.items()
        if any(_is_guarded_owner(o) for o in owners)
    }
    stock_overlaps_count = len(all_overlaps) - len(collisions)
    return {
        "plist_count": plist_count,
        "run_at_load_count": len(run_at_load_daemons),
        "keepalive_count": len(keepalive_daemons),
        "mach_services_total": len(mach_owners),
        "mach_collisions": collisions,
        "stock_session_overlaps": stock_overlaps_count,
        "respawn_risks": respawn_risks,
    }


def apply_to_launch_daemons_dir(
    ld_dir: Path,
    bt_mode: str = "on-demand",
    dry_run: bool = False,
) -> dict[str, Any]:
    """Apply both Wave-2 plist optimizations to a staged LaunchDaemons directory."""
    btd_path = ld_dir / "com.apple.bluetoothd.plist"
    jetsam_path = ld_dir / "com.apple.jetsamproperties.V53.plist"
    result: dict[str, Any] = {"ld_dir": str(ld_dir), "dry_run": dry_run}

    if btd_path.is_file():
        new_btd, btd_rep = patch_bluetoothd_plist(btd_path.read_bytes(), mode=bt_mode)
        if not dry_run:
            btd_path.write_bytes(new_btd)
            os.chmod(btd_path, 0o644)
        result["bluetoothd"] = btd_rep
    else:
        result["bluetoothd"] = {"skipped": "file_not_found"}

    if jetsam_path.is_file():
        new_jet, jet_rep = patch_jetsam_v53_plist(jetsam_path.read_bytes())
        if not dry_run:
            jetsam_path.write_bytes(new_jet)
            os.chmod(jetsam_path, 0o644)
        result["jetsam_v53"] = jet_rep
    else:
        result["jetsam_v53"] = {"skipped": "file_not_found"}

    result["audit"] = audit_launch_daemons_dir(ld_dir)
    if result["audit"]["mach_collisions"]:
        raise RuntimeError(f"MachServices collision detected: {result['audit']['mach_collisions']}")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="NX789J iOS 26.6.2 Wave-2 LaunchDaemons + Jetsam V53 optimizer")
    ap.add_argument("--launch-daemons-dir", type=Path, required=True, help="Path to staged LaunchDaemons directory")
    ap.add_argument(
        "--bt-mode",
        choices=("on-demand", "keep-run-at-load"),
        default="on-demand",
        help="bluetoothd launch policy (default: on-demand, zero idle boot spawn)",
    )
    ap.add_argument("--dry-run", action="store_true", help="Validate and print planned diff without modifying files")
    ap.add_argument("--verify-only", action="store_true", help="Audit LaunchDaemons dir for collisions & respawn risks")
    args = ap.parse_args(argv)

    if not args.launch_daemons_dir.is_dir():
        print(f"ERROR: directory not found: {args.launch_daemons_dir}", file=sys.stderr)
        return 2

    if args.verify_only:
        rep = audit_launch_daemons_dir(args.launch_daemons_dir)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 1 if (rep["mach_collisions"] or rep["respawn_risks"]) else 0

    rep = apply_to_launch_daemons_dir(args.launch_daemons_dir, bt_mode=args.bt_mode, dry_run=args.dry_run)
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
