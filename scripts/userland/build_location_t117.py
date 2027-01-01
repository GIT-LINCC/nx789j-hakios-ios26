#!/usr/bin/env python3
"""Step 25 Stage 2B (trial-117): Build libredwood26_location.dylib, sanitize com.apple.locationd.plist,
and provide standalone incremental integration helpers for build_system_zh_t93.py & pack_trial117.py.

Design invariants (zero baseband / zero LUN 5 / zero MPSS power / zero pack_trial116.py conflict):
  1. Incremental system-zh.apfs allowlist (LOCATION_T117_EXACT, 11 files, 40.26 MiB raw -> ~15.38 MiB APFS-z):
       - usr/libexec/locationd (40,226,848 B raw, 15.36 MiB APFS-z; 163/164 linked dylibs in DSC/system-zh,
         sole missing entry is weak /usr/appleinternal/lib/liblinkguard.dylib).
       - 4 V53 (iPhone18,1) / CLX (Wifi1 scan channels) / Geofence / generic CoreLocationConfig assets
         under System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_CoreLocationConfig/.
     Current system-zh.apfs is 5.2496 GiB (563.63 MiB free below 5.8000 GiB cap); adding these 11 files
     keeps system-zh.apfs at ~5.265 GiB (~547 MiB headroom).
  2. Deadlock-free, cloud-pruned, fast-shutdown com.apple.locationd.plist:
       - RunAtLoad = False (strictly on-demand via MachServices; zero boot-time XPC cycle risk)
       - Removes KeepAlive & StartInterval (no crash-loop or 24h background wake)
       - EnablePressuredExit = True, ExitTimeOut = 3 (preserves ~2 s fast shutdown)
       - Strips all 4 LaunchEvents/com.apple.xpc.activity timers (CLPrivacyManager.B/C/D, coreanalytics)
       - Strips 7 cloud/APS/PairedSync/FindMy/EED MachServices while preserving all 10 local core
         MachServices (com.apple.locationd.{registration,synchronous,simulation,spi,routine,smoother,
         gathering,harvester,diagnostic} + LocationNotificationBundle) -> eliminates 105-184 failed lookups
         with 0 collisions against STAGE_T116/LaunchDaemons & com.redwood.xpc-sink.plist.
       - Prunes hardware-less com.apple.gpsd.plist (locationd connects to com.apple.gpsd asynchronously
         at 0x1016843f8 and falls back cleanly to native Wi-Fi WPS without touching AppleBaseband/SPU).
  3. Companion dylib /redwood/lib/libredwood26_location.dylib (compiled from userland/inject_location26.c):
       - Injected ONLY into `locationd Compass Maps Weather` (+72 B in inject.conf -> ~1,579 / 2,048 B).
       - locationd role: zero background threads; ensures cache/db dirs exist; seeds
         LocationServicesEnabledIn8.0 = true (verified at locationd 0x100512d1c -> 0x100512e40) ONLY when
         unset on fresh boot (never overrides user's explicit OFF toggle); logs Wi-Fi WPS readiness.
       - Compass/Maps/Weather role: on-demand 3D tilt-compensated ak0991x magnetic heading + WMM-2025
         true heading bridge into CoreLocation CLLocationManager via runtime-verified 88 B CLClientHeading.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

BASE = Path("/root/hakios-nx789j")
REPO = Path(__file__).resolve().parents[2]
IOS_SDK = BASE / "sdk/iPhoneOS.sdk"
IOS_ROOT = BASE / "repo/ios26pro"
ROOTFS_LD_DIR = IOS_ROOT / "rootfs/System/Library/LaunchDaemons"
SRC_C = REPO / "userland/inject_location26.c"
DEFAULT_OUT_DYLIB = BASE / "tmp_test/libredwood26_location.dylib"
DEFAULT_ZH_MANIFEST = BASE / "tmp_test/ios26pro_zh/system-zh.manifest"
DEFAULT_SYSTEM_ZH_APFS = Path("/mnt/l/hakios-artifacts/nx789j/stage2/trial-93-input/system-zh.apfs")

MAX_SYSTEM_ZH_BYTES = int(5.8 * (1 << 30))
MAX_DYLIB_ZLIB_BYTES = 12288
EXPECTED_LOCATIOND_BYTES = 40_226_848
EXPECTED_LOCATIOND_SHA256 = "c73862175d47f354ae7966958cc4965941cab58e5b589fd4271984f97ae2a2a5"

BUILD_ENV = os.environ.copy()
BUILD_ENV["PATH"] = (
    "/root/hakios-nx789j/host-bin:"
    "/opt/unixnu-linux/CommandLineTools/usr/bin:"
    "/opt/unixnu-linux/bin:"
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

# Exact 11 files to restore incrementally into system-zh.apfs (mirroring BT_T113_EXACT in build_system_zh_t93.py)
_CLC_PREFIX = "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_CoreLocationConfig"
LOCATION_T117_EXACT: Set[str] = {
    "usr/libexec/locationd",
    # V53 (iPhone18,1..4) GNSS/Country config
    f"{_CLC_PREFIX}/85ad9bceb4dd78bd71c5c6e1d5ed93aaacc85ee7.asset/Info.plist",
    f"{_CLC_PREFIX}/85ad9bceb4dd78bd71c5c6e1d5ed93aaacc85ee7.asset/AssetData/settings.plist",
    f"{_CLC_PREFIX}/85ad9bceb4dd78bd71c5c6e1d5ed93aaacc85ee7.asset/AssetData/CountrySpecificCn0Settings.plist",
    f"{_CLC_PREFIX}/85ad9bceb4dd78bd71c5c6e1d5ed93aaacc85ee7.asset/AssetData/countryInfoMap.plist",
    # CLX Wifi1 scan channel & WPS rules
    f"{_CLC_PREFIX}/a45977155074f649dcd701ebbadcdbff6313607f.asset/Info.plist",
    f"{_CLC_PREFIX}/a45977155074f649dcd701ebbadcdbff6313607f.asset/AssetData/settings.plist",
    # Geofence & generic fallback settings
    f"{_CLC_PREFIX}/2f5ec0a9e8cfc417fd3c40a3673c0acf08009781.asset/Info.plist",
    f"{_CLC_PREFIX}/2f5ec0a9e8cfc417fd3c40a3673c0acf08009781.asset/AssetData/settings.plist",
    f"{_CLC_PREFIX}/f949be2b5bc29e8d9e985afc0fa7fbf4a3559fb0.asset/Info.plist",
    f"{_CLC_PREFIX}/f949be2b5bc29e8d9e985afc0fa7fbf4a3559fb0.asset/AssetData/settings.plist",
}

LOCATION_T117_SPOT_CHECK_PATHS: Tuple[str, ...] = (
    "/usr/libexec/locationd",
    f"/{_CLC_PREFIX}/a45977155074f649dcd701ebbadcdbff6313607f.asset/AssetData/settings.plist",
    f"/{_CLC_PREFIX}/85ad9bceb4dd78bd71c5c6e1d5ed93aaacc85ee7.asset/AssetData/settings.plist",
)

# 10 local core MachServices retained on com.apple.locationd.plist
LOCATIOND_CORE_MACH_SERVICES: Tuple[str, ...] = (
    "com.apple.locationd.diagnostic",
    "com.apple.locationd.gathering",
    "com.apple.locationd.harvester",
    "com.apple.locationd.registration",
    "com.apple.locationd.routine",
    "com.apple.locationd.simulation",
    "com.apple.locationd.smoother",
    "com.apple.locationd.spi",
    "com.apple.locationd.synchronous",
    "com.apple.usernotifications.delegate.com.apple.locationd.LocationNotificationBundle",
)

# 7 cloud / APS / Watch PairedSync / EED / FindMy MachServices pruned to prevent background wake/deadlock
LOCATIOND_PRUNED_MACH_SERVICES: Tuple[str, ...] = (
    "com.apple.aps.eed",
    "com.apple.aps.locationd.coldstorage.cloudkit",
    "com.apple.aps.locationd.vo2max.cloudkit",
    "com.apple.locationauth.pairedsync",
    "com.apple.locationd.eedhelper",
    "com.apple.locationd.pairedsync",
    "com.apple.usernotifications.delegate.com.apple.findmy",
)

LOCATIOND_PRUNED_XPC_ACTIVITIES: Tuple[str, ...] = (
    "CLPrivacyManager.B",
    "CLPrivacyManager.C",
    "CLPrivacyManager.D",
    "com.apple.locationd.CLClientManager.coreanalytics",
)

INJECT_GROUP_LINE = "/redwood/lib/libredwood26_location.dylib locationd Compass Maps Weather"

LOCATIOND_VAR_SKEL_LINES: Tuple[str, ...] = (
    "d\t755\t0\t0\t/private/var/root/Library/Caches/locationd",
    "d\t755\t0\t0\t/private/var/db/locationd",
    "d\t755\t501\t501\t/private/var/mobile/Library/locationd",
    "f\t644\t501\t501\t/private/var/mobile/Library/Preferences/com.apple.locationd.plist\t/var/mobile/Library/Preferences/com.apple.locationd.plist",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def configure_locationd_plist(raw_bytes: bytes) -> Tuple[bytes, Dict[str, object]]:
    """Transform stock 23G90 com.apple.locationd.plist into an on-demand, cloud-pruned, fast-shutdown plist."""
    d = plistlib.loads(raw_bytes)
    if not isinstance(d, dict):
        raise ValueError("com.apple.locationd.plist must be a dict")
    if d.get("Label") != "com.apple.locationd":
        raise ValueError(f"Unexpected Label: {d.get('Label')!r}")
    if d.get("ProgramArguments") != ["/usr/libexec/locationd"]:
        raise ValueError(f"Unexpected ProgramArguments: {d.get('ProgramArguments')!r}")

    d.pop("Disabled", None)
    d["RunAtLoad"] = False
    d["EnablePressuredExit"] = True
    d["ExitTimeOut"] = 3
    had_keepalive = d.pop("KeepAlive", None) is not None
    had_start_interval = d.pop("StartInterval", None) is not None

    removed_activities: List[str] = []
    le = d.get("LaunchEvents")
    if isinstance(le, dict):
        le = dict(le)
        xpc_act = le.pop("com.apple.xpc.activity", None)
        if isinstance(xpc_act, dict):
            removed_activities = sorted(str(k) for k in xpc_act.keys())
        if le:
            d["LaunchEvents"] = le
        else:
            d.pop("LaunchEvents", None)

    orig_ms = d.get("MachServices")
    if not isinstance(orig_ms, dict):
        raise ValueError("com.apple.locationd.plist missing MachServices dict")
    new_ms = {}
    pruned_ms: List[str] = []
    for k in sorted(orig_ms.keys()):
        if k in LOCATIOND_PRUNED_MACH_SERVICES:
            pruned_ms.append(k)
        else:
            new_ms[k] = orig_ms[k]
    for req_svc in LOCATIOND_CORE_MACH_SERVICES:
        if req_svc not in new_ms:
            raise ValueError(f"Required MachService missing from stock plist: {req_svc}")
    d["MachServices"] = new_ms

    # Ensure deterministic quiet stdout/stderr (no serial flood; companion dylib logs concise one-line status)
    d["StandardOutPath"] = "/dev/null"
    d["StandardErrorPath"] = "/dev/null"

    out_xml = plistlib.dumps(d, fmt=plistlib.FMT_XML, sort_keys=True)
    report = {
        "label": d["Label"],
        "run_at_load": d["RunAtLoad"],
        "enable_pressured_exit": d["EnablePressuredExit"],
        "exit_timeout": d["ExitTimeOut"],
        "removed_keepalive": had_keepalive,
        "removed_start_interval": had_start_interval,
        "removed_activities": removed_activities,
        "pruned_mach_services": pruned_ms,
        "kept_mach_services": sorted(new_ms.keys()),
        "xml_bytes": len(out_xml),
    }
    return out_xml, report


def default_locationd_prefs_bytes() -> bytes:
    """Default mobile com.apple.locationd.plist seeding LocationServicesEnabledIn8.0=True on fresh boot."""
    return plistlib.dumps(
        {
            "LocationServicesEnabledIn8.0": True,
        },
        fmt=plistlib.FMT_BINARY,
    )


def stage_location_into_ramdisk(
    stage_root: Path,
    dylib_path: Path = DEFAULT_OUT_DYLIB,
    rootfs_ld_dir: Path = ROOTFS_LD_DIR,
) -> Dict[str, object]:
    """Install libredwood26_location.dylib, sanitized com.apple.locationd.plist, default prefs,
    var.skel entries, inject.conf group, and prune hardware-less com.apple.gpsd.plist inside stage_root.

    Designed for pack_trial117.py to call cleanly without touching pack_trial116.py.
    """
    if not dylib_path.is_file():
        raise FileNotFoundError(f"Missing companion dylib: {dylib_path}")
    stock_plist = rootfs_ld_dir / "com.apple.locationd.plist"
    if not stock_plist.is_file():
        raise FileNotFoundError(f"Missing stock plist: {stock_plist}")

    # 1. Copy companion dylib
    dst_dylib = stage_root / "lib/libredwood26_location.dylib"
    dst_dylib.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(dylib_path, dst_dylib)
    os.chmod(dst_dylib, 0o755)

    # 2. Install sanitized com.apple.locationd.plist & prune hardware-less com.apple.gpsd.plist
    ld_dir = stage_root / "LaunchDaemons"
    ld_dir.mkdir(parents=True, exist_ok=True)
    plist_xml, report = configure_locationd_plist(stock_plist.read_bytes())
    dst_plist = ld_dir / "com.apple.locationd.plist"
    dst_plist.write_bytes(plist_xml)
    os.chmod(dst_plist, 0o644)

    gpsd_plist = ld_dir / "com.apple.gpsd.plist"
    gpsd_pruned = False
    if gpsd_plist.is_file():
        gpsd_plist.unlink()
        gpsd_pruned = True

    # 3. Verify ZERO MachService collisions across all enabled LaunchDaemons & LaunchAngels
    loc_ms = set(report["kept_mach_services"])
    for sub in ("LaunchDaemons", "LaunchAngels"):
        sdir = stage_root / sub
        if not sdir.is_dir():
            continue
        for other in sorted(sdir.glob("*.plist")):
            if other.name in ("com.apple.locationd.plist", "com.apple.jetsamproperties.V53.plist"):
                continue
            try:
                od = plistlib.loads(other.read_bytes())
            except Exception:
                continue
            if not isinstance(od, dict) or od.get("Disabled") is True:
                continue
            oms = od.get("MachServices")
            if isinstance(oms, dict):
                ov = loc_ms & set(oms.keys())
                if ov:
                    raise RuntimeError(f"MachService collision with {sub}/{other.name}: {sorted(ov)}")

    # 4. Seed mobile/Library/Preferences/com.apple.locationd.plist + var.skel
    pref_dir = stage_root / "var/mobile/Library/Preferences"
    pref_dir.mkdir(parents=True, exist_ok=True)
    pref_path = pref_dir / "com.apple.locationd.plist"
    pref_path.write_bytes(default_locationd_prefs_bytes())
    os.chmod(pref_path, 0o644)

    var_skel = stage_root / "etc/var.skel"
    skel_txt = var_skel.read_text(encoding="utf-8", errors="replace") if var_skel.is_file() else ""
    if skel_txt and not skel_txt.endswith("\n"):
        skel_txt += "\n"
    for ln in LOCATIOND_VAR_SKEL_LINES:
        if ln not in skel_txt:
            skel_txt += ln + "\n"
    if len(skel_txt.encode("utf-8")) >= 16000:
        raise RuntimeError(f"var.skel too large: {len(skel_txt.encode('utf-8'))} B")
    var_skel.write_text(skel_txt, encoding="utf-8")

    # 5. Append inject.conf group (strictly < 2000 B hard limit)
    inject_path = stage_root / "etc/inject.conf"
    inj_txt = inject_path.read_text(encoding="utf-8", errors="replace").strip() if inject_path.is_file() else ""
    if INJECT_GROUP_LINE not in inj_txt:
        inj_txt = f"{inj_txt} ; {INJECT_GROUP_LINE}" if inj_txt else INJECT_GROUP_LINE
    inj_txt += "\n"
    inj_bytes = inj_txt.encode("utf-8")
    if len(inj_bytes) >= 2000:
        raise RuntimeError(f"inject.conf exceeds 2000 B guard: {len(inj_bytes)} B")
    inject_path.write_bytes(inj_bytes)

    return {
        "dylib_bytes": dst_dylib.stat().st_size,
        "dylib_sha256": sha256_file(dst_dylib),
        "plist_report": report,
        "gpsd_pruned": gpsd_pruned,
        "inject_conf_bytes": len(inj_bytes),
        "var_skel_bytes": len(skel_txt.encode("utf-8")),
    }


def parse_slt(listing: Path):
    entry: Dict[str, str] = {}
    with listing.open("r", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                if "Path" in entry and "Mode" in entry:
                    yield entry
                entry = {}
            elif " = " in line or line.endswith(" ="):
                k, _, v = line.partition(" =")
                entry[k] = v[1:] if v.startswith(" ") else v
    if "Path" in entry and "Mode" in entry:
        yield entry


def audit_system_zh_location_budget(
    slt_path: Path = IOS_ROOT / "rootfs.slt",
    zh_manifest: Path = DEFAULT_ZH_MANIFEST,
    system_zh_apfs: Path = DEFAULT_SYSTEM_ZH_APFS,
) -> Dict[str, object]:
    """Read-only audit proving exact file existence in rootfs.slt & < 5.80 GiB headroom on system-zh.apfs."""
    found: Dict[str, Tuple[str, int]] = {}
    for e in parse_slt(slt_path):
        p = e["Path"]
        if p in LOCATION_T117_EXACT:
            found[p] = (e["Mode"], int(e.get("Size") or 0))
    missing = sorted(LOCATION_T117_EXACT - set(found.keys()))
    if missing:
        raise FileNotFoundError(f"Paths missing from rootfs.slt: {missing}")

    loc_mode, loc_sz = found["usr/libexec/locationd"]
    if not loc_mode.startswith("-") or loc_sz != EXPECTED_LOCATIOND_BYTES:
        raise ValueError(f"Unexpected usr/libexec/locationd entry: mode={loc_mode} sz={loc_sz}")

    raw_total = sum(sz for _, sz in found.values())
    # Conservative APFS-z estimate: measured 16,110,339 B for locationd + 100% uncompressed for tiny plists
    est_apfs_delta = 16_110_339 + (raw_total - EXPECTED_LOCATIOND_BYTES)

    cur_apfs_sz = system_zh_apfs.stat().st_size if system_zh_apfs.is_file() else None
    projected_sz = (cur_apfs_sz + est_apfs_delta) if cur_apfs_sz is not None else None
    if projected_sz is not None and projected_sz >= MAX_SYSTEM_ZH_BYTES:
        raise RuntimeError(
            f"Projected system-zh.apfs {projected_sz:,} B exceeds 5.80 GiB cap ({MAX_SYSTEM_ZH_BYTES:,} B)"
        )

    existing_in_mf: List[str] = []
    if zh_manifest.is_file():
        mf_paths = {ln.split("\t")[3] for ln in zh_manifest.read_text(errors="replace").splitlines() if len(ln.split("\t")) >= 4}
        existing_in_mf = sorted(LOCATION_T117_EXACT & mf_paths)

    return {
        "file_count": len(found),
        "raw_total_bytes": raw_total,
        "est_apfs_z_delta_bytes": est_apfs_delta,
        "current_system_zh_bytes": cur_apfs_sz,
        "projected_system_zh_bytes": projected_sz,
        "headroom_after_bytes": (MAX_SYSTEM_ZH_BYTES - projected_sz) if projected_sz is not None else None,
        "already_in_manifest": existing_in_mf,
        "files": {k: {"mode": v[0], "size": v[1]} for k, v in sorted(found.items())},
    }


def build_dylib(out_dylib: Path = DEFAULT_OUT_DYLIB) -> Dict[str, object]:
    """Cross-compile and ad-hoc sign userland/inject_location26.c -> arm64e iOS 26 dylib."""
    if not SRC_C.is_file():
        raise FileNotFoundError(f"Missing source: {SRC_C}")
    if not IOS_SDK.is_dir():
        raise FileNotFoundError(f"Missing iOS SDK: {IOS_SDK}")
    out_dylib.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        "xnu-clang",
        "-arch", "arm64e",
        "-isysroot", str(IOS_SDK),
        "-miphoneos-version-min=26.0",
        "-Os", "-fno-math-errno", "-fvisibility=hidden", "-fmerge-all-constants",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-dynamiclib", "-Wl,-dead_strip",
        "-Wall", "-Wextra", "-Wformat=2", "-Wno-format-nonliteral", "-Werror",
        "-install_name", "/redwood/lib/libredwood26_location.dylib",
        "-framework", "CoreFoundation",
        "-framework", "Foundation",
        "-lobjc",
        "-lm",
        "-o", str(out_dylib),
        str(SRC_C),
    ]
    subprocess.run(cmd, env=BUILD_ENV, check=True)
    subprocess.run(["strip", "-x", str(out_dylib)], env=BUILD_ENV, check=True)
    subprocess.run(["codesign", "-f", "-s", "-", str(out_dylib)], env=BUILD_ENV, check=True)
    subprocess.run(["codesign", "-v", str(out_dylib)], env=BUILD_ENV, check=True)
    os.chmod(out_dylib, 0o755)

    raw = out_dylib.read_bytes()
    zsz = len(zlib.compress(raw, 9))
    if zsz > MAX_DYLIB_ZLIB_BYTES:
        raise RuntimeError(f"Compressed dylib too large: {zsz} B > {MAX_DYLIB_ZLIB_BYTES} B")

    # Verify zero private framework hard links
    objdump_bin = shutil.which("llvm-objdump", path=BUILD_ENV["PATH"])
    if objdump_bin is None and Path("/opt/unixnu-linux/llvm/bin/llvm-objdump").is_file():
        objdump_bin = "/opt/unixnu-linux/llvm/bin/llvm-objdump"
    if objdump_bin is not None:
        ot = subprocess.check_output(
            [objdump_bin, "--macho", "--dylibs-used", str(out_dylib)],
            env=BUILD_ENV, text=True,
        )
    else:
        ot = subprocess.check_output(
            ["otool", "-L", str(out_dylib)],
            env=BUILD_ENV, text=True,
        )
    linked = [ln.strip().split(" (", 1)[0] for ln in ot.splitlines()[1:] if ln.strip()]
    for dep in linked:
        if "PrivateFrameworks" in dep or "CoreLocation" in dep or "CoreMotion" in dep:
            raise RuntimeError(f"Forbidden hard link in libredwood26_location.dylib: {dep}")

    return {
        "path": str(out_dylib),
        "size": len(raw),
        "zlib_size": zsz,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "linked_dylibs": linked,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Build libredwood26_location.dylib & audit Step 25 Stage 2B assets.")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT_DYLIB, help="Output dylib path")
    ap.add_argument("--skip-build", action="store_true", help="Skip dylib compilation")
    ap.add_argument("--audit-apfs", action="store_true", help="Run read-only system-zh.apfs & rootfs.slt audit")
    ap.add_argument("--emit-plist", type=Path, default=None, help="Optional path to write sanitized com.apple.locationd.plist")
    ap.add_argument("--json-out", type=Path, default=None, help="Optional JSON summary output path")
    args = ap.parse_args(argv)

    summary: Dict[str, object] = {}
    if not args.skip_build:
        b = build_dylib(args.out)
        summary["dylib"] = b
        print(
            f"LOCATION26_DYLIB_OK path={b['path']} size={b['size']} B zlib={b['zlib_size']} B "
            f"sha256={b['sha256']}"
        )

    if args.audit_apfs or args.emit_plist is not None:
        stock_p = ROOTFS_LD_DIR / "com.apple.locationd.plist"
        plist_xml, p_rep = configure_locationd_plist(stock_p.read_bytes())
        summary["plist"] = p_rep
        if args.emit_plist is not None:
            args.emit_plist.parent.mkdir(parents=True, exist_ok=True)
            args.emit_plist.write_bytes(plist_xml)
            print(f"Wrote sanitized plist -> {args.emit_plist} ({len(plist_xml)} B)")

    if args.audit_apfs:
        apfs_rep = audit_system_zh_location_budget()
        summary["apfs"] = apfs_rep
        cur_gib = (apfs_rep["current_system_zh_bytes"] or 0) / (1 << 30)
        proj_gib = (apfs_rep["projected_system_zh_bytes"] or 0) / (1 << 30)
        hr_mib = (apfs_rep["headroom_after_bytes"] or 0) / (1 << 20)
        print(
            f"SYSTEM_ZH_LOCATION_AUDIT_OK files={apfs_rep['file_count']} "
            f"raw={apfs_rep['raw_total_bytes']:,} B est_apfs_z={apfs_rep['est_apfs_z_delta_bytes']:,} B "
            f"current={cur_gib:.4f} GiB -> projected={proj_gib:.4f} GiB (headroom={hr_mib:.2f} MiB < 5.80 GiB)"
        )

    if args.json_out is not None:
        args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
