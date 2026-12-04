#!/usr/bin/env python3
"""Build, audit, and payload-budget root-bbm3.apfs for NX789J Baseband M3 (native CommCenter).

Supports two CommCenter placement strategies and exact side-by-side payload budgeting
without rebuilding the 7.72 GiB read-only system-full-t119.apfs:

  1. inline (default):
       Stages patched 23G90 CommCenter directly inside root-bbm3.apfs at /redwood/bin/CommCenter
       (stored with APFS transparent zlib decmpfs compression via mkapfs.py -z --plain fw),
       sets com.apple.CommCenter.plist ProgramArguments=["/redwood/bin/CommCenter"].
       Single-image, zero /var pre-staging dependency!
  2. var (--commcenter-on-var / --mode var):
       Omits CommCenter from root-bbm3.apfs (keeping libredwood26_bb.dylib, both LaunchDaemon
       plists, and inject.conf inside root-bbm3.apfs), sets ProgramArguments=
       ["/private/var/redwood/bin/CommCenter"], and emits commcenter_var_stage.json.

Strict isolation & verification invariants:
  - Runs 100% offline on xiaoxin (either directly with --local or dispatched from Windows host).
  - NEVER writes a single byte to /root/hakios-nx789j (uses PYTHONDONTWRITEBYTECODE=1 and checks
    RO sentinels before & after). All outputs go to /root/hakios-nx789j-bb/userland-bb/m3-root/.
  - NEVER touches COM6/COM7/ADB/fastboot/device and NEVER commits any Apple binary into git.
  - Hard-asserts:
      * apfsck -cw clean (exit 0)
      * apfs-tool census + fnvsum 100% bidirectional parity with staging tree
      * /hal contains ZERO BasebandVoice.driver (preserving BTAudioHALPlugin + RedwoodAudio)
      * com.apple.CommCenter.plist retains _LimitLoadToDeviceTree=baseband, UserName=_wireless,
        KeepAlive=True, all 16 MachServices, and zero MachServices collision with other plists
      * com.apple.abm-helper.plist present and valid
      * M5/M6 stock 23G90 LaunchDaemon plists (default ON, skip with --minimal-daemons):
          - com.apple.telephonyutilities.callservicesd.plist (M6 P0, 34 MachServices)
          - com.apple.identityservicesd.plist (M5/M6 P1, 8 MachServices)
          - com.apple.CommCenterMobileHelper.plist (M5/M6 P1, 4 MachServices)
          - com.apple.CommCenterRootHelper.plist (M5/M6 P1, 4 MachServices)
        extracted read-only from stock 23G90 rootfs APFS DMG with zero MachServices collisions
      * /hal/RedwoodAudio.driver -> /redwood/lib/RedwoodAudio.driver and signed RedwoodAudio Mach-O
        bundle audited (optional --redwood-audio-bin override for M7 audio_plugin.c)
      * /sbin/init built from userland/init.c (arm64e static, ad-hoc signed, 0755) and audited
        for the MobileGestalt cache-clear marker ("cleared MobileGestalt cache")
      * etc/inject.conf < 2048 B and contains /redwood/lib/libredwood26_bb.dylib CommCenter abm-helper
      * Real XNUP payload budget measured with mkpayload.py against PAYLOAD_MAX_BYTES (95,900,000 B).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import plistlib
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

REMOTE_HOST_DEFAULT = "xiaoxin"
REMOTE_SRC_ROOT = "/root/hakios-nx789j-bb/userland-bb/src"
REMOTE_SELF_DIR = f"{REMOTE_SRC_ROOT}/scripts/host"

# Read-only reference paths on xiaoxin (NEVER written!)
RO_STAGE_T153 = Path("/root/hakios-nx789j/tmp_test/stage2_trial153_root")
RO_ABM_HELPER_PLIST = Path("/root/hakios-nx789j/tmp_test/stage2_trial71_root/LaunchDaemons/com.apple.abm-helper.plist")
RO_STOCK_CC_PLIST = Path("/root/hakios-nx789j-bb/re/extracted/com.apple.CommCenter.plist")
RO_STOCK_23G90_ROOTFS_DMG = Path("/root/hakios-nx789j-bb/re/dmg/rootfs_out/094-95416-090.dmg")
RO_STOCK_EXTRACTED_DIR = Path("/root/hakios-nx789j-bb/re/extracted")
RO_MKAPFS = Path("/root/hakios-nx789j/repo/userland/tools/apfs/mkapfs.py")
RO_APFSCK = Path("/root/hakios-nx789j/repo/userland/xnu-deps/build/apfsprogs/apfsck/apfsck")
RO_APFS_TOOL = Path("/root/hakios-nx789j/repo/userland/apfs-work/apfs-tool")
RO_FNVSUM = Path("/root/hakios-nx789j/repo/userland/apfs-work/fnvsum")
RO_MKPAYLOAD = Path("/root/hakios-nx789j/repo/base/xnuloader/mkpayload.py")
RO_HOST_BIN = Path("/root/hakios-nx789j/host-bin")
RO_IOS_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_LIBMINI = Path("/root/hakios-nx789j/repo/userland/userland/libmini")
RO_MINI_OBJ = Path("/root/hakios-nx789j/repo/userland/userland/obj/mini.o")
RO_START_OBJ = Path("/root/hakios-nx789j/repo/userland/userland/obj/start.o")
RO_SENTINEL_INJECT = RO_STAGE_T153 / "etc/inject.conf"
RO_SENTINEL_KERNEL = Path("/root/hakios-nx789j/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837")

# Isolated writable baseband userland paths on xiaoxin
BB_USERLAND_OUT = Path("/root/hakios-nx789j-bb/userland-bb/out")
BB_M3_ROOT_WORK = Path("/root/hakios-nx789j-bb/userland-bb/m3-root")
BB_M1_KERNEL_REF = Path("/root/hakios-nx789j-bb/build/out/mach.development.bcm2837")
BB_M1_LOADER_REF = Path("/root/hakios-nx789j-bb/build/loader/loader-nx789j-bb-m1.efi")

INJECT_CONF_MAX_BYTES = 2048
INJECT_BB_ENTRY = "/redwood/lib/libredwood26_bb.dylib CommCenter abm-helper"
INIT_MG_MARKER = b"cleared MobileGestalt cache"
PAYLOAD_MAX_BYTES = 95_900_000
EXPECTED_CC_MACH_SERVICE_COUNT = 16

# M5/M6 stock 23G90 LaunchDaemons omitted by stage2_trial153_root (binaries already exist in system-full-t119.apfs)
M5_M6_EXTRA_DAEMONS: tuple[dict[str, Any], ...] = (
    {
        "filename": "com.apple.telephonyutilities.callservicesd.plist",
        "label": "com.apple.telephonyutilities.callservicesd",
        "username": "mobile",
        "program": "/System/Library/PrivateFrameworks/TelephonyUtilities.framework/callservicesd",
        "expected_mach_services": 34,
        "milestone": "M6-P0",
    },
    {
        "filename": "com.apple.identityservicesd.plist",
        "label": "com.apple.identityservicesd",
        "username": "mobile",
        "program": "/System/Library/PrivateFrameworks/IDS.framework/identityservicesd.app/identityservicesd",
        "expected_mach_services": 8,
        "milestone": "M5/M6-P1",
    },
    {
        "filename": "com.apple.CommCenterMobileHelper.plist",
        "label": "com.apple.CommCenterMobileHelper",
        "username": "mobile",
        "program": "/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenterMobileHelper",
        "expected_mach_services": 4,
        "milestone": "M5/M6-P1",
    },
    {
        "filename": "com.apple.CommCenterRootHelper.plist",
        "label": "com.apple.CommCenterRootHelper",
        "username": None,  # runs as root
        "program": "/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenterRootHelper",
        "expected_mach_services": 4,
        "milestone": "M5/M6-P1",
    },
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def fnv1a_64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def assert_writable_isolated(path: Path) -> None:
    s = str(path.resolve())
    if s == "/root/hakios-nx789j" or s.startswith("/root/hakios-nx789j/"):
        raise SystemExit(f"FATAL: Refusing to write inside read-only /root/hakios-nx789j: {s}")


def ro_sentinel_snapshot() -> dict[str, str]:
    snap: dict[str, str] = {}
    for label, p in (("inject_conf", RO_SENTINEL_INJECT), ("ro_kernel", RO_SENTINEL_KERNEL)):
        if p.exists():
            st = p.stat()
            snap[label] = f"{st.st_mtime_ns}:{st.st_size}"
        else:
            snap[label] = "ABSENT"
    return snap


def update_inject_conf_text(orig_text: str) -> str:
    base = orig_text.strip()
    if not base:
        raise ValueError("Original etc/inject.conf is empty")
    if INJECT_BB_ENTRY in base:
        updated = base + "\n"
    else:
        sep = " ; " if not base.endswith(";") else " "
        updated = base + sep + INJECT_BB_ENTRY + "\n"

    raw = updated.encode("utf-8")
    if b"\x00" in raw:
        raise ValueError("NUL byte found in inject.conf")
    if len(raw) >= INJECT_CONF_MAX_BYTES:
        raise ValueError(
            f"Updated etc/inject.conf length {len(raw)} B >= kernel exec_inject_conf[{INJECT_CONF_MAX_BYTES}]!"
        )
    if INJECT_BB_ENTRY not in updated:
        raise ValueError("Missing INJECT_BB_ENTRY after update")
    return updated


def build_commcenter_plist(stock_plist_path: Path, program_path: str) -> bytes:
    obj = plistlib.loads(stock_plist_path.read_bytes())
    if not isinstance(obj, dict):
        raise ValueError(f"{stock_plist_path} did not parse as dict")
    obj["ProgramArguments"] = [program_path]
    obj.pop("Program", None)
    return plistlib.dumps(obj, fmt=plistlib.FMT_XML, sort_keys=True)


def extract_stock_daemon_plist(filename: str, *, rootfs_dmg: Path = RO_STOCK_23G90_ROOTFS_DMG) -> tuple[bytes, str]:
    """Read a stock 23G90 LaunchDaemon plist read-only (extracted cache or directly from 094-95416-090.dmg via apfs-tool)."""
    cached = RO_STOCK_EXTRACTED_DIR / filename
    if cached.is_file():
        raw = cached.read_bytes()
        src = str(cached)
    else:
        if not rootfs_dmg.is_file():
            raise FileNotFoundError(f"Missing stock 23G90 rootfs APFS DMG for {filename}: {rootfs_dmg}")
        dmg_path = f"/System/Library/LaunchDaemons/{filename}"
        env = dict(os.environ, APFS_TOOL_VOLUME="0")
        r = subprocess.run([str(RO_APFS_TOOL), "cat", str(rootfs_dmg), dmg_path], capture_output=True, env=env)
        if r.returncode != 0 or not r.stdout:
            raise RuntimeError(
                f"Failed to read {dmg_path} from {rootfs_dmg} via apfs-tool (rc={r.returncode}): "
                f"{r.stderr.decode('utf-8', errors='replace')}"
            )
        raw = r.stdout
        src = f"{rootfs_dmg}:{dmg_path}"

    # Verify it parses cleanly as a plist dict before returning raw stock bytes verbatim
    obj = plistlib.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError(f"Extracted plist {filename} from {src} did not parse as dict")
    return raw, src


def validate_m5_m6_plist_obj(spec: dict[str, Any], obj: dict[str, Any]) -> dict[str, Any]:
    """Validate one M5/M6 LaunchDaemon plist against audited 23G90 expectations."""
    fname = spec["filename"]
    assert obj.get("Label") == spec["label"], f"{fname}: Label {obj.get('Label')!r} != {spec['label']!r}"
    assert obj.get("Disabled") is not True, f"{fname}: unexpectedly Disabled=True"
    expected_user = spec["username"]
    if expected_user is None:
        assert obj.get("UserName") in (None, "root"), f"{fname}: expected root UserName, got {obj.get('UserName')!r}"
    else:
        assert obj.get("UserName") == expected_user, f"{fname}: UserName {obj.get('UserName')!r} != {expected_user!r}"

    prog_args = obj.get("ProgramArguments")
    prog = obj.get("Program")
    actual_prog = prog_args[0] if isinstance(prog_args, list) and prog_args else prog
    assert actual_prog == spec["program"], f"{fname}: program {actual_prog!r} != {spec['program']!r}"

    ms = obj.get("MachServices")
    assert isinstance(ms, dict), f"{fname}: missing MachServices dict"
    assert len(ms) == spec["expected_mach_services"], (
        f"{fname}: expected {spec['expected_mach_services']} MachServices, got {len(ms)}"
    )
    return {
        "filename": fname,
        "label": spec["label"],
        "milestone": spec["milestone"],
        "username": obj.get("UserName") or "root",
        "program": actual_prog,
        "mach_services": len(ms),
    }


def audit_staging_tree(
    stage_dir: Path,
    mode: str,
    expected_prog: str,
    host_bin: Path,
    cc_manifest: dict[str, Any],
    *,
    include_m5_m6_daemons: bool = True,
) -> dict[str, Any]:
    """Enforce all M3/M5/M6 security, HAL isolation, LaunchDaemon, inject.conf, and signing assertions."""
    # 1. HAL isolation: BasebandVoice.driver MUST NOT exist; audit RedwoodAudio.driver placement path
    hal_dir = stage_dir / "hal"
    if not hal_dir.is_dir():
        raise AssertionError(f"Missing /hal directory in {stage_dir}")
    hal_entries = sorted(p.name for p in hal_dir.iterdir())
    for p in stage_dir.rglob("*"):
        if "basebandvoice" in p.name.lower():
            raise AssertionError(f"FORBIDDEN BasebandVoice artifact found in staging tree: {p}")
    for req_hal in ("BTAudioHALPlugin.driver", "RedwoodAudio.driver"):
        if req_hal not in hal_entries:
            raise AssertionError(f"Missing required HAL entry {req_hal!r} in {hal_entries}")

    rw_audio_link = hal_dir / "RedwoodAudio.driver"
    assert rw_audio_link.is_symlink(), f"Expected symlink at {rw_audio_link}"
    rw_audio_target = os.readlink(rw_audio_link)
    assert rw_audio_target == "/redwood/lib/RedwoodAudio.driver", (
        f"Unexpected /hal/RedwoodAudio.driver target: {rw_audio_target!r}"
    )
    rw_audio_bin = stage_dir / "lib/RedwoodAudio.driver/RedwoodAudio"
    rw_audio_plist = stage_dir / "lib/RedwoodAudio.driver/Info.plist"
    assert rw_audio_bin.is_file(), f"Missing {rw_audio_bin}"
    assert rw_audio_plist.is_file(), f"Missing {rw_audio_plist}"
    assert (rw_audio_bin.stat().st_mode & 0o755) == 0o755, f"Bad mode on {rw_audio_bin}"
    subprocess.run([str(host_bin / "codesign"), "-v", str(rw_audio_bin)], check=True)
    rw_audio_audit = {
        "hal_symlink": "/hal/RedwoodAudio.driver",
        "hal_symlink_target": rw_audio_target,
        "runtime_mount": "/System/Library/Audio/Plug-Ins/HAL/RedwoodAudio.driver",
        "bundle_binary": "/lib/RedwoodAudio.driver/RedwoodAudio",
        "bundle_info_plist": "/lib/RedwoodAudio.driver/Info.plist",
        "binary_bytes": rw_audio_bin.stat().st_size,
        "binary_sha256": sha256_file(rw_audio_bin),
        "codesign_valid": True,
    }

    # 2. LaunchDaemons: CommCenter + abm-helper + (optional) 4 M5/M6 stock daemons
    ld_dir = stage_dir / "LaunchDaemons"
    la_dir = stage_dir / "LaunchAngels"
    cc_plist_path = ld_dir / "com.apple.CommCenter.plist"
    abm_plist_path = ld_dir / "com.apple.abm-helper.plist"
    if not cc_plist_path.is_file():
        raise AssertionError("Missing LaunchDaemons/com.apple.CommCenter.plist")
    if not abm_plist_path.is_file():
        raise AssertionError("Missing LaunchDaemons/com.apple.abm-helper.plist")

    cc_pl = plistlib.loads(cc_plist_path.read_bytes())
    assert cc_pl.get("Label") == "com.apple.CommCenter", f"Bad CommCenter Label: {cc_pl.get('Label')}"
    assert cc_pl.get("_LimitLoadToDeviceTree") == "baseband", (
        f"Bad _LimitLoadToDeviceTree: {cc_pl.get('_LimitLoadToDeviceTree')}"
    )
    assert cc_pl.get("UserName") == "_wireless", f"Bad CommCenter UserName: {cc_pl.get('UserName')}"
    assert cc_pl.get("KeepAlive") is True, f"Bad CommCenter KeepAlive: {cc_pl.get('KeepAlive')}"
    assert cc_pl.get("ProgramArguments") == [expected_prog], (
        f"Unexpected ProgramArguments: {cc_pl.get('ProgramArguments')} != {[expected_prog]}"
    )
    cc_ms = cc_pl.get("MachServices")
    assert isinstance(cc_ms, dict) and len(cc_ms) == EXPECTED_CC_MACH_SERVICE_COUNT, (
        f"Expected {EXPECTED_CC_MACH_SERVICE_COUNT} CommCenter MachServices, got {len(cc_ms) if isinstance(cc_ms, dict) else type(cc_ms)}"
    )

    abm_pl = plistlib.loads(abm_plist_path.read_bytes())
    assert abm_pl.get("Label") == "com.apple.abm-helper", f"Bad abm-helper Label: {abm_pl.get('Label')}"
    assert abm_pl.get("UserName") == "_wireless", f"Bad abm-helper UserName: {abm_pl.get('UserName')}"
    assert abm_pl.get("Program") == "/System/Library/PrivateFrameworks/ABMHelper.framework/Support/abm-helper"
    abm_ms = abm_pl.get("MachServices")
    assert isinstance(abm_ms, dict) and "com.apple.abm.helper.wireless" in abm_ms

    # Track all added LaunchDaemon plists & detect both mutual and cross-daemon MachServices collisions
    added_plist_names = {"com.apple.CommCenter.plist", "com.apple.abm-helper.plist"}
    added_service_owner: dict[str, str] = {}
    for src_name, ms_dict in (
        ("com.apple.CommCenter.plist", cc_ms),
        ("com.apple.abm-helper.plist", abm_ms),
    ):
        for svc in ms_dict.keys():
            if svc in added_service_owner:
                raise AssertionError(
                    f"Mutual MachService collision between {added_service_owner[svc]} and {src_name}: {svc}"
                )
            added_service_owner[svc] = src_name

    m5_m6_audit: list[dict[str, Any]] = []
    for spec in M5_M6_EXTRA_DAEMONS:
        fname = spec["filename"]
        p_extra = ld_dir / fname
        if include_m5_m6_daemons:
            if not p_extra.is_file():
                raise AssertionError(f"Missing M5/M6 LaunchDaemon plist: LaunchDaemons/{fname}")
            obj = plistlib.loads(p_extra.read_bytes())
            rec = validate_m5_m6_plist_obj(spec, obj)
            rec["bytes"] = p_extra.stat().st_size
            rec["sha256"] = sha256_file(p_extra)
            m5_m6_audit.append(rec)
            added_plist_names.add(fname)
            for svc in obj["MachServices"].keys():
                if svc in added_service_owner:
                    raise AssertionError(
                        f"Mutual MachService collision between {added_service_owner[svc]} and {fname}: {svc}"
                    )
                added_service_owner[svc] = fname
        else:
            assert not p_extra.exists(), f"--minimal-daemons set, but LaunchDaemons/{fname} is present!"

    # Check MachServices collisions across all active LaunchDaemons & LaunchAngels
    new_services = set(added_service_owner.keys())
    for check_dir in (ld_dir, la_dir):
        if not check_dir.is_dir():
            continue
        for other in sorted(check_dir.glob("*.plist")):
            if other.name in added_plist_names:
                continue
            od = plistlib.loads(other.read_bytes())
            if od.get("Disabled") is True:
                continue
            oms = od.get("MachServices")
            if isinstance(oms, dict):
                overlap = new_services & set(oms.keys())
                if overlap:
                    raise AssertionError(f"MachService collision with {check_dir.name}/{other.name}: {sorted(overlap)}")

    # 3. etc/inject.conf
    inject_path = stage_dir / "etc/inject.conf"
    inject_raw = inject_path.read_bytes()
    inject_txt = inject_raw.decode("utf-8")
    assert len(inject_raw) < INJECT_CONF_MAX_BYTES, f"inject.conf too long: {len(inject_raw)} >= {INJECT_CONF_MAX_BYTES}"
    assert INJECT_BB_ENTRY in inject_txt, "inject.conf missing libredwood26_bb.dylib CommCenter abm-helper"

    # 4. libredwood26_bb.dylib & CommCenter signing/mode checks
    bb_dylib = stage_dir / "lib/libredwood26_bb.dylib"
    assert bb_dylib.is_file(), "Missing lib/libredwood26_bb.dylib"
    assert (bb_dylib.stat().st_mode & 0o755) == 0o755, f"Bad mode on {bb_dylib}"
    subprocess.run([str(host_bin / "codesign"), "-v", str(bb_dylib)], check=True)

    cc_staged = stage_dir / "bin/CommCenter"
    if mode == "inline":
        assert cc_staged.is_file(), "Missing bin/CommCenter in inline mode"
        assert (cc_staged.stat().st_mode & 0o755) == 0o755, f"Bad mode on {cc_staged}"
        assert sha256_file(cc_staged) == cc_manifest["output"]["sha256"], "Staged CommCenter SHA mismatch"
        subprocess.run([str(host_bin / "codesign"), "-v", str(cc_staged)], check=True)
    else:
        assert not cc_staged.exists(), "bin/CommCenter must NOT be inside root-bbm3.apfs in var mode"

    # 5. sbin/init audit (must be newly built init_bb_m3 containing MobileGestalt cache-clear marker)
    init_staged = stage_dir / "sbin/init"
    assert init_staged.is_file() and not init_staged.is_symlink(), f"Missing regular file sbin/init in {stage_dir}"
    assert (init_staged.stat().st_mode & 0o755) == 0o755, f"Bad mode on {init_staged}"
    subprocess.run([str(host_bin / "codesign"), "-v", str(init_staged)], check=True)
    init_bytes = init_staged.read_bytes()
    assert INIT_MG_MARKER in init_bytes, (
        f"Staged sbin/init missing {INIT_MG_MARKER!r} marker (stale init binary?): {init_staged}"
    )
    init_audit = {
        "path": "/sbin/init",
        "binary_bytes": len(init_bytes),
        "binary_sha256": sha256_file(init_staged),
        "codesign_valid": True,
        "clears_mobilegestalt_cache": True,
    }

    return {
        "hal_entries": hal_entries,
        "baseband_voice_present": False,
        "redwood_audio_driver": rw_audio_audit,
        "sbin_init": init_audit,
        "commcenter_mach_services": len(cc_ms),
        "abm_helper_present": True,
        "include_m5_m6_daemons": include_m5_m6_daemons,
        "m5_m6_daemons": m5_m6_audit,
        "total_added_mach_services": len(new_services),
        "mach_service_collisions": 0,
        "inject_conf_bytes": len(inject_raw),
        "inject_conf_headroom_bytes": (INJECT_CONF_MAX_BYTES - 1) - len(inject_raw),
        "commcenter_in_apfs": mode == "inline",
        "commcenter_program": expected_prog,
    }


def verify_apfs_readback(
    image: Path,
    stage_dir: Path,
    mode: str,
    *,
    include_m5_m6_daemons: bool = True,
) -> dict[str, Any]:
    """Run read-only apfsck -cw AND bidirectional apfs-tool census + fnvsum verification."""
    # 1. apfsck -cw (must exit 0 with clean container)
    r_ck = subprocess.run([str(RO_APFSCK), "-cw", str(image)], capture_output=True, text=True)
    if r_ck.returncode != 0:
        raise RuntimeError(f"apfsck -cw FAILED (rc={r_ck.returncode}): {r_ck.stdout}\n{r_ck.stderr}")

    # 2. Expected census from staging directory (mirrors check-image.py without writing to /root/hakios-nx789j)
    want: dict[str, str] = {}
    reg_files: list[tuple[str, str, list[Any]]] = []

    def walk_fs(cur_dir: Path, rel_prefix: str) -> None:
        for entry in sorted(cur_dir.iterdir(), key=lambda p: p.name):
            rel = f"{rel_prefix}/{entry.name}"
            st = os.lstat(entry)
            mode_bits = st.st_mode
            if stat.S_ISDIR(mode_bits):
                want[rel] = f"{rel}\t4\t{mode_bits:06o}\t0\t0\t0\t{0:016x}"
                walk_fs(entry, rel)
            elif stat.S_ISLNK(mode_bits):
                target = os.readlink(entry).encode("utf-8")
                want[rel] = f"{rel}\t10\t{mode_bits:06o}\t0\t0\t{len(target)}\t{fnv1a_64(target):016x}"
            elif stat.S_ISREG(mode_bits):
                reg_files.append((rel, str(entry), [8, mode_bits, 0, 0, st.st_size]))
            else:
                raise ValueError(f"Unsupported file type at {entry}: mode={oct(mode_bits)}")

    walk_fs(stage_dir, "")
    if reg_files:
        fnv_in = "\n".join(src for _, src, _ in reg_files) + "\n"
        r_fnv = subprocess.run([str(RO_FNVSUM)], input=fnv_in, capture_output=True, text=True, check=True)
        fnv_lines = r_fnv.stdout.splitlines()
        if len(fnv_lines) != len(reg_files):
            raise RuntimeError(f"fnvsum output count mismatch: {len(fnv_lines)} != {len(reg_files)}")
        for (rel, _, fields), fline in zip(reg_files, fnv_lines):
            hval = int(fline.split("\t")[0], 16)
            want[rel] = f"{rel}\t{fields[0]}\t{fields[1]:06o}\t{fields[2]}\t{fields[3]}\t{fields[4]}\t{hval:016x}"

    env = dict(os.environ, APFS_TOOL_VOLUME="0")
    r_tool = subprocess.run([str(RO_APFS_TOOL), "census", str(image)], capture_output=True, text=True, env=env)
    if r_tool.returncode != 0:
        raise RuntimeError(f"apfs-tool census failed (rc={r_tool.returncode}): {r_tool.stderr}")

    got = {line.split("\t")[0]: line for line in r_tool.stdout.splitlines() if line}
    missing = sorted(set(want) - set(got))
    extra = sorted(set(got) - set(want))
    differ = sorted(p for p in (set(want) & set(got)) if want[p] != got[p])
    if missing or extra or differ:
        raise RuntimeError(
            f"apfs-tool census mismatch: missing={missing[:5]} extra={extra[:5]} differ={differ[:5]}"
        )

    # Confirm key readback paths directly inside the verified APFS volume
    assert "/LaunchDaemons/com.apple.CommCenter.plist" in got
    assert "/LaunchDaemons/com.apple.abm-helper.plist" in got
    assert "/lib/libredwood26_bb.dylib" in got
    assert "/sbin/init" in got
    assert "/etc/inject.conf" in got
    assert "/hal/RedwoodAudio.driver" in got
    assert "/lib/RedwoodAudio.driver/RedwoodAudio" in got
    assert "/lib/RedwoodAudio.driver/Info.plist" in got
    assert not any("basebandvoice" in p.lower() for p in got), "BasebandVoice detected in APFS census!"
    for spec in M5_M6_EXTRA_DAEMONS:
        ld_entry = f"/LaunchDaemons/{spec['filename']}"
        if include_m5_m6_daemons:
            assert ld_entry in got, f"Missing {ld_entry} in APFS census!"
        else:
            assert ld_entry not in got, f"Unexpected {ld_entry} in minimal-daemons APFS census!"
    if mode == "inline":
        assert "/bin/CommCenter" in got
    else:
        assert "/bin/CommCenter" not in got

    return {
        "apfsck_cw": "clean",
        "census_entries": len(got),
        "census_bidirectional_match": True,
    }


def measure_xnup_payload(
    apfs_path: Path,
    work_dir: Path,
    tag: str,
    kernel_ref: Path,
    loader_ref: Path,
) -> dict[str, Any]:
    """Pack a real test XNUP payload with mkpayload.py to measure exact PAYLOAD_BYTES and headroom."""
    if not kernel_ref.is_file() or not loader_ref.is_file():
        return {"measured": False, "reason": f"Missing kernel/loader ref ({kernel_ref}, {loader_ref})"}

    test_payload = work_dir / f".budget-payload-{tag}.bin"
    if test_payload.exists():
        test_payload.unlink()

    sample_cmdline = (
        "rd=md0 ufs=2 dsu_unixnu=1 ufs_write=1 var_store=1 var_fs=hfs adsp=1 dadawifi=4 cam=5 "
        "nxlog-id=bbm3 bb_efs=1 mpss_probe=6 bb=1 mpss_keep=1"
    )
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    subprocess.run(
        [
            sys.executable,
            str(RO_MKPAYLOAD),
            "-o",
            str(test_payload),
            f"loader.efi={loader_ref}",
            f"kernel={kernel_ref}",
            f"ramdisk={apfs_path}",
            "--cmdline",
            sample_cmdline,
        ],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    psz = test_payload.stat().st_size
    test_payload.unlink()
    headroom = PAYLOAD_MAX_BYTES - psz
    return {
        "measured": True,
        "kernel_bytes": kernel_ref.stat().st_size,
        "loader_bytes": loader_ref.stat().st_size,
        "ramdisk_apfs_bytes": apfs_path.stat().st_size,
        "payload_bytes": psz,
        "payload_mib": round(psz / (1024 * 1024), 2),
        "payload_limit_bytes": PAYLOAD_MAX_BYTES,
        "payload_limit_mib": round(PAYLOAD_MAX_BYTES / (1024 * 1024), 2),
        "headroom_bytes": headroom,
        "headroom_mib": round(headroom / (1024 * 1024), 2),
        "fits_within_limit": psz <= PAYLOAD_MAX_BYTES,
    }


def find_llvm_nm() -> str:
    for cand in ("llvm-nm-18", "llvm-nm", "/opt/unixnu-linux/CommandLineTools/usr/bin/nm", "nm"):
        p = shutil.which(cand) if "/" not in cand else (cand if os.path.isfile(cand) else None)
        if p:
            return p
    raise FileNotFoundError("llvm-nm-18 / llvm-nm not found for RedwoodAudio export audit")


def build_m7_redwood_audio_bundle(
    src_root: Path,
    work_dir: Path,
    *,
    host_bin: Path = RO_HOST_BIN,
    ios_sdk: Path = RO_IOS_SDK,
) -> dict[str, Any]:
    """Compile, ad-hoc sign, and export-audit the M7 RedwoodAudio arm64e HAL bundle."""
    plugin_c = src_root / "userland/audio_plugin.c"
    added_sys = src_root / "patches/xnu-12377/added/bsd/sys"
    xnu_clang = host_bin / "xnu-clang"
    codesign_bin = host_bin / "codesign"
    for req in (plugin_c, added_sys / "redwood_audio.h", xnu_clang, codesign_bin):
        if not req.is_file():
            raise FileNotFoundError(f"Missing M7 RedwoodAudio build input/tool: {req}")
    if not ios_sdk.is_dir():
        raise FileNotFoundError(f"Missing iOS SDK directory: {ios_sdk}")

    build_dir = work_dir / "redwood-audio-build"
    assert_writable_isolated(build_dir)
    build_dir.mkdir(parents=True, exist_ok=True)
    out_bundle = build_dir / "RedwoodAudio"
    tmp_bundle = build_dir / f".RedwoodAudio.tmp.{os.getpid()}"

    ios_env = dict(os.environ)
    ios_env["PATH"] = f"{host_bin}:/opt/unixnu-linux/CommandLineTools/usr/bin:/usr/bin:/bin"

    subprocess.run(
        [
            str(xnu_clang),
            "-arch", "arm64e",
            "-isysroot", str(ios_sdk),
            "-O1",
            "-bundle",
            "-Wall", "-Wextra", "-Werror", "-Wno-four-char-constants",
            f"-I{added_sys}",
            "-framework", "CoreFoundation",
            "-o", str(tmp_bundle),
            str(plugin_c),
        ],
        env=ios_env,
        check=True,
    )
    os.chmod(tmp_bundle, 0o755)
    subprocess.run(
        [str(codesign_bin), "-f", "-s", "-", "-i", "RedwoodAudio", "--pagesize", "4096", str(tmp_bundle)],
        env=ios_env,
        check=True,
    )
    subprocess.run([str(codesign_bin), "-v", str(tmp_bundle)], env=ios_env, check=True)

    nm_bin = find_llvm_nm()
    nsym = subprocess.run([nm_bin, "-gU", str(tmp_bundle)], capture_output=True, text=True, check=True)
    if "_RedwoodAudio_Create" not in nsym.stdout:
        raise RuntimeError(f"M7 RedwoodAudio bundle missing _RedwoodAudio_Create export:\n{nsym.stdout}")

    os.replace(tmp_bundle, out_bundle)
    return {
        "path": str(out_bundle),
        "size": out_bundle.stat().st_size,
        "sha256": sha256_file(out_bundle),
        "source": "m7_audio_plugin_c",
    }


def build_init_bb_m3(
    src_root: Path,
    *,
    userland_out: Path = BB_USERLAND_OUT,
    host_bin: Path = RO_HOST_BIN,
    libmini_dir: Path = RO_LIBMINI,
    mini_obj: Path = RO_MINI_OBJ,
    start_obj: Path = RO_START_OBJ,
) -> dict[str, Any]:
    """Compile, ad-hoc sign, and marker-audit arm64e static sbin/init from userland/init.c."""
    init_c = src_root / "userland/init.c"
    xnu_clang = host_bin / "xnu-clang"
    codesign_bin = host_bin / "codesign"
    for req in (init_c, mini_obj, start_obj, xnu_clang, codesign_bin):
        if not req.is_file():
            raise FileNotFoundError(f"Missing init_bb_m3 build input/tool: {req}")
    if not libmini_dir.is_dir():
        raise FileNotFoundError(f"Missing libmini include directory: {libmini_dir}")

    assert_writable_isolated(userland_out)
    userland_out.mkdir(parents=True, exist_ok=True)
    out_init = userland_out / "init_bb_m3"
    tmp_init = userland_out / f".init_bb_m3.tmp.{os.getpid()}"

    ios_env = dict(os.environ)
    ios_env["PATH"] = f"{host_bin}:/opt/unixnu-linux/CommandLineTools/usr/bin:/usr/bin:/bin"
    ios_env["LC_ALL"] = "C"

    try:
        subprocess.run(
            [
                str(xnu_clang),
                "-arch", "arm64e",
                "-Os",
                "-static",
                "-nostdlib",
                "-ffreestanding",
                "-fno-stack-protector",
                "-fno-builtin",
                "-Wall", "-Wextra", "-Werror",
                f"-I{libmini_dir}",
                "-Wl,-e,_start",
                "-Wl,-pagezero_size,0x100000000",
                "-o", str(tmp_init),
                str(init_c),
                str(mini_obj),
                str(start_obj),
            ],
            env=ios_env,
            check=True,
        )
        subprocess.run([str(codesign_bin), "-f", "-s", "-", str(tmp_init)], env=ios_env, check=True)
        subprocess.run([str(codesign_bin), "-v", str(tmp_init)], env=ios_env, check=True)
        os.chmod(tmp_init, 0o755)

        init_bytes = tmp_init.read_bytes()
        if INIT_MG_MARKER not in init_bytes:
            raise RuntimeError(
                f"Built init_bb_m3 missing expected marker {INIT_MG_MARKER!r}: {tmp_init}"
            )
        os.replace(tmp_init, out_init)
    finally:
        if tmp_init.exists():
            tmp_init.unlink()

    return {
        "path": str(out_init),
        "size": out_init.stat().st_size,
        "sha256": sha256_file(out_init),
        "source": "userland_init_c",
        "clears_mobilegestalt_cache": True,
    }


def build_one_variant(
    mode: str,
    work_dir: Path,
    *,
    stage_t153: Path = RO_STAGE_T153,
    userland_out: Path = BB_USERLAND_OUT,
    host_bin: Path = RO_HOST_BIN,
    kernel_ref: Path = BB_M1_KERNEL_REF,
    loader_ref: Path = BB_M1_LOADER_REF,
    include_m5_m6_daemons: bool = True,
    stock_rootfs_dmg: Path = RO_STOCK_23G90_ROOTFS_DMG,
    redwood_audio_bin: Path | None = None,
    redwood_audio_source: str = "stock_t153",
    init_bin: Path | None = None,
    init_source: str = "userland_init_c",
) -> dict[str, Any]:
    """Stage, audit, pack with mkapfs.py, verify with apfsck -cw + apfs-tool, and budget payload."""
    assert_writable_isolated(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    tag = mode
    stage_dir = work_dir / f"stage-{tag}"
    out_apfs = work_dir / f"root-bbm3-{tag}.apfs"

    cc_bin = userland_out / "CommCenter"
    cc_manifest_path = userland_out / "commcenter_bb_manifest.json"
    bb_dylib = userland_out / "libredwood26_bb.dylib"
    for req in (stage_t153, RO_STOCK_CC_PLIST, RO_ABM_HELPER_PLIST, cc_bin, cc_manifest_path, bb_dylib):
        if not req.exists():
            raise FileNotFoundError(f"Missing required input: {req}")
    if redwood_audio_bin is not None and not redwood_audio_bin.is_file():
        raise FileNotFoundError(f"Missing --redwood-audio-bin input: {redwood_audio_bin}")
    if init_bin is not None and not init_bin.is_file():
        raise FileNotFoundError(f"Missing --init-bin input: {init_bin}")

    cc_manifest = json.loads(cc_manifest_path.read_text(encoding="utf-8"))

    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    shutil.copytree(stage_t153, stage_dir, symlinks=True)

    # 1. Stage libredwood26_bb.dylib, newly built sbin/init, and optional custom M7 RedwoodAudio bundle binary
    dst_dylib = stage_dir / "lib/libredwood26_bb.dylib"
    shutil.copy2(bb_dylib, dst_dylib)
    os.chmod(dst_dylib, 0o755)
    if init_bin is not None:
        dst_init = stage_dir / "sbin/init"
        if dst_init.is_symlink() or dst_init.exists():
            dst_init.unlink()
        dst_init.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(init_bin, dst_init)
        os.chmod(dst_init, 0o755)
    if redwood_audio_bin is not None:
        dst_rwa = stage_dir / "lib/RedwoodAudio.driver/RedwoodAudio"
        shutil.copy2(redwood_audio_bin, dst_rwa)
        os.chmod(dst_rwa, 0o755)

    # 2. Stage CommCenter (inline) or point to /private/var/redwood/bin/CommCenter (var)
    if mode == "inline":
        expected_prog = "/redwood/bin/CommCenter"
        dst_cc = stage_dir / "bin/CommCenter"
        shutil.copy2(cc_bin, dst_cc)
        os.chmod(dst_cc, 0o755)
    elif mode == "var":
        expected_prog = "/private/var/redwood/bin/CommCenter"
        var_stage_meta = {
            "schema": "hakios.bb.m3.var_stage.v1",
            "source_on_xiaoxin": str(cc_bin),
            "device_target_path": expected_prog,
            "mode": "0755",
            "sha256": cc_manifest["output"]["sha256"],
            "cdhash": cc_manifest["output"]["cdhash"],
            "size": cc_bin.stat().st_size,
        }
        (work_dir / "commcenter_var_stage.json").write_text(
            json.dumps(var_stage_meta, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    else:
        raise ValueError(f"Unsupported mode: {mode!r}")

    # 3. Restore LaunchDaemons/com.apple.CommCenter.plist & com.apple.abm-helper.plist
    cc_plist_bytes = build_commcenter_plist(RO_STOCK_CC_PLIST, expected_prog)
    (stage_dir / "LaunchDaemons/com.apple.CommCenter.plist").write_bytes(cc_plist_bytes)
    os.chmod(stage_dir / "LaunchDaemons/com.apple.CommCenter.plist", 0o644)

    dst_abm = stage_dir / "LaunchDaemons/com.apple.abm-helper.plist"
    shutil.copy2(RO_ABM_HELPER_PLIST, dst_abm)
    os.chmod(dst_abm, 0o644)

    # 3b. Restore M5/M6 stock 23G90 LaunchDaemon plists (default ON; skip with --minimal-daemons)
    m5_m6_sources: dict[str, str] = {}
    if include_m5_m6_daemons:
        for spec in M5_M6_EXTRA_DAEMONS:
            fname = spec["filename"]
            raw_pl, src_desc = extract_stock_daemon_plist(fname, rootfs_dmg=stock_rootfs_dmg)
            dst_pl = stage_dir / "LaunchDaemons" / fname
            dst_pl.write_bytes(raw_pl)
            os.chmod(dst_pl, 0o644)
            m5_m6_sources[fname] = src_desc

    # 4. Update etc/inject.conf
    inject_path = stage_dir / "etc/inject.conf"
    updated_inject = update_inject_conf_text(inject_path.read_text(encoding="utf-8"))
    inject_path.write_text(updated_inject, encoding="utf-8", newline="\n")

    # 5. Audit staging tree BEFORE packing
    stage_audit = audit_staging_tree(
        stage_dir,
        mode,
        expected_prog,
        host_bin,
        cc_manifest,
        include_m5_m6_daemons=include_m5_m6_daemons,
    )
    stage_audit["redwood_audio_driver"]["source"] = redwood_audio_source
    stage_audit["sbin_init"]["source"] = init_source
    nm_bin = find_llvm_nm()
    rwa_syms = subprocess.run(
        [nm_bin, "-gU", str(stage_dir / "lib/RedwoodAudio.driver/RedwoodAudio")],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "_RedwoodAudio_Create" in rwa_syms, "Staged RedwoodAudio missing _RedwoodAudio_Create export!"
    stage_audit["redwood_audio_driver"]["exports_create"] = True
    for rec in stage_audit["m5_m6_daemons"]:
        rec["source"] = m5_m6_sources.get(rec["filename"], "")

    # 6. Pack APFS via read-only mkapfs.py (PYTHONDONTWRITEBYTECODE=1 -> ZERO writes to /root/hakios-nx789j)
    if out_apfs.exists():
        out_apfs.unlink()
    mkapfs_cmd = [sys.executable, str(RO_MKAPFS), "-z", "--plain", "fw", "-o", str(out_apfs), f"redwood={stage_dir}"]
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    subprocess.run(mkapfs_cmd, env=env, check=True)

    # 7. Verify APFS readback via apfsck -cw + apfs-tool census
    apfs_verify = verify_apfs_readback(
        out_apfs,
        stage_dir,
        mode,
        include_m5_m6_daemons=include_m5_m6_daemons,
    )

    apfs_size = out_apfs.stat().st_size
    apfs_sha = sha256_file(out_apfs)
    (work_dir / f"root-bbm3-{tag}.apfs.sha256").write_text(
        f"{apfs_sha}  {out_apfs.name}\n", encoding="utf-8", newline="\n"
    )

    # 8. Measure exact XNUP payload budget
    budget = measure_xnup_payload(out_apfs, work_dir, tag, kernel_ref, loader_ref)

    return {
        "variant": tag,
        "mode": mode,
        "include_m5_m6_daemons": include_m5_m6_daemons,
        "apfs_path": str(out_apfs),
        "apfs_bytes": apfs_size,
        "apfs_mib": round(apfs_size / (1024 * 1024), 2),
        "apfs_sha256": apfs_sha,
        "stage_audit": stage_audit,
        "apfs_verify": apfs_verify,
        "xnup_budget": budget,
    }


def run_local(args: argparse.Namespace) -> int:
    work_dir: Path = args.work_dir
    assert_writable_isolated(work_dir)
    sentinel_before = ro_sentinel_snapshot()

    mode = "var" if args.commcenter_on_var else args.mode
    include_m5_m6 = not args.minimal_daemons
    src_root = Path(__file__).resolve().parents[2]

    if args.redwood_audio_bin is not None and args.stock_redwood_audio:
        raise ValueError("Cannot specify both --redwood-audio-bin and --stock-redwood-audio")

    if args.dry_run:
        # Read-only validation of all inputs, M5/M6 daemon extraction + MachServices collision check, HAL & inject.conf
        for req in (
            RO_STAGE_T153, RO_STOCK_CC_PLIST, RO_ABM_HELPER_PLIST, RO_MKAPFS, RO_APFSCK,
            RO_APFS_TOOL, RO_FNVSUM, RO_MKPAYLOAD, BB_USERLAND_OUT / "CommCenter",
            BB_USERLAND_OUT / "libredwood26_bb.dylib", BB_USERLAND_OUT / "commcenter_bb_manifest.json",
        ):
            if not req.exists():
                raise FileNotFoundError(f"Missing required input: {req}")
        if args.redwood_audio_bin is not None:
            if not args.redwood_audio_bin.is_file():
                raise FileNotFoundError(f"Missing --redwood-audio-bin: {args.redwood_audio_bin}")
            rwa_plan = f"custom ({args.redwood_audio_bin})"
        elif args.stock_redwood_audio:
            rwa_plan = "stock_t153 (via --stock-redwood-audio)"
        else:
            for req_m7 in (src_root / "userland/audio_plugin.c", src_root / "patches/xnu-12377/added/bsd/sys/redwood_audio.h"):
                if not req_m7.is_file():
                    raise FileNotFoundError(f"Missing M7 RedwoodAudio source: {req_m7}")
            rwa_plan = f"auto-build M7 arm64e bundle from {src_root / 'userland/audio_plugin.c'}"
        if args.init_bin is not None:
            if not args.init_bin.is_file():
                raise FileNotFoundError(f"Missing --init-bin: {args.init_bin}")
            if INIT_MG_MARKER not in args.init_bin.read_bytes():
                raise ValueError(f"--init-bin missing {INIT_MG_MARKER!r} marker: {args.init_bin}")
            init_plan = f"custom ({args.init_bin})"
        else:
            init_src = src_root / "userland/init.c"
            for req_init in (init_src, RO_MINI_OBJ, RO_START_OBJ):
                if not req_init.is_file():
                    raise FileNotFoundError(f"Missing init_bb_m3 build input: {req_init}")
            if not RO_LIBMINI.is_dir():
                raise FileNotFoundError(f"Missing libmini include dir: {RO_LIBMINI}")
            if INIT_MG_MARKER not in init_src.read_bytes():
                raise ValueError(f"userland/init.c missing {INIT_MG_MARKER!r} marker: {init_src}")
            init_plan = f"auto-build arm64e static sbin/init from {init_src} -> {BB_USERLAND_OUT / 'init_bb_m3'}"
        upd = update_inject_conf_text((RO_STAGE_T153 / "etc/inject.conf").read_text(encoding="utf-8"))
        cc_pl = plistlib.loads(RO_STOCK_CC_PLIST.read_bytes())
        abm_pl = plistlib.loads(RO_ABM_HELPER_PLIST.read_bytes())
        hal_names = sorted(p.name for p in (RO_STAGE_T153 / "hal").iterdir())
        assert not any("basebandvoice" in n.lower() for n in hal_names)
        rw_target = os.readlink(RO_STAGE_T153 / "hal/RedwoodAudio.driver")
        assert rw_target == "/redwood/lib/RedwoodAudio.driver", f"Unexpected RedwoodAudio link: {rw_target!r}"
        rw_bin = RO_STAGE_T153 / "lib/RedwoodAudio.driver/RedwoodAudio"
        assert rw_bin.is_file(), f"Missing {rw_bin}"
        assert cc_pl.get("_LimitLoadToDeviceTree") == "baseband"
        assert cc_pl.get("UserName") == "_wireless"
        assert len(cc_pl.get("MachServices", {})) == EXPECTED_CC_MACH_SERVICE_COUNT
        assert abm_pl.get("Label") == "com.apple.abm-helper"

        added_owner: dict[str, str] = {}
        for src_name, ms_dict in (
            ("com.apple.CommCenter.plist", cc_pl["MachServices"]),
            ("com.apple.abm-helper.plist", abm_pl["MachServices"]),
        ):
            for svc in ms_dict.keys():
                assert svc not in added_owner, f"Mutual MachService collision: {svc}"
                added_owner[svc] = src_name

        extra_summary: list[str] = []
        if include_m5_m6:
            for spec in M5_M6_EXTRA_DAEMONS:
                raw_pl, src_desc = extract_stock_daemon_plist(spec["filename"], rootfs_dmg=args.stock_rootfs_dmg)
                obj = plistlib.loads(raw_pl)
                rec = validate_m5_m6_plist_obj(spec, obj)
                for svc in obj["MachServices"].keys():
                    assert svc not in added_owner, (
                        f"Mutual MachService collision between {added_owner[svc]} and {spec['filename']}: {svc}"
                    )
                    added_owner[svc] = spec["filename"]
                extra_summary.append(
                    f"    - {rec['filename']} ({rec['milestone']}, {len(raw_pl)} B, user={rec['username']}, "
                    f"{rec['mach_services']} MachServices <- {src_desc})"
                )

        # Check zero MachServices collisions against all existing active t153 LaunchDaemons & LaunchAngels
        new_svcs = set(added_owner.keys())
        for check_dir in (RO_STAGE_T153 / "LaunchDaemons", RO_STAGE_T153 / "LaunchAngels"):
            if not check_dir.is_dir():
                continue
            for other in sorted(check_dir.glob("*.plist")):
                od = plistlib.loads(other.read_bytes())
                if od.get("Disabled") is True:
                    continue
                oms = od.get("MachServices")
                if isinstance(oms, dict):
                    overlap = new_svcs & set(oms.keys())
                    if overlap:
                        raise AssertionError(
                            f"MachService collision with {check_dir.name}/{other.name}: {sorted(overlap)}"
                        )

        sentinel_after = ro_sentinel_snapshot()
        if sentinel_before != sentinel_after:
            raise RuntimeError(f"FATAL: Read-only sentinel changed during dry-run: {sentinel_before} -> {sentinel_after}")

        print(
            f"=== [pack_bb_m3_root] DRY-RUN OK (mode={mode}, m5_m6_daemons={include_m5_m6}) ===\n"
            f"  inject.conf : {len(upd.encode('utf-8'))} / {INJECT_CONF_MAX_BYTES - 1} B\n"
            f"  /hal        : {hal_names} (BasebandVoice absent; RedwoodAudio.driver -> {rw_target}, stock_bin={rw_bin.stat().st_size} B)\n"
            f"  RedwoodAudio: {rwa_plan}\n"
            f"  sbin/init   : {init_plan}\n"
            f"  CommCenter  : {len(cc_pl['MachServices'])} MachServices, _LimitLoadToDeviceTree=baseband, UserName=_wireless\n"
            f"  abm-helper  : present ({abm_pl['Program']})\n"
            f"  M5/M6 plists: {len(extra_summary)}/4 ({'enabled' if include_m5_m6 else 'skipped via --minimal-daemons'}), "
            f"total added MachServices={len(new_svcs)}, collisions=0"
        )
        for ln in extra_summary:
            print(ln)
        print("PACK_BB_M3_ROOT_DRY_RUN_OK")
        return 0

    resolved_rwa_bin: Path | None = args.redwood_audio_bin
    resolved_rwa_src = "custom_bin"
    if resolved_rwa_bin is None:
        if args.stock_redwood_audio:
            resolved_rwa_src = "stock_t153"
        else:
            built_rwa = build_m7_redwood_audio_bundle(src_root, work_dir)
            resolved_rwa_bin = Path(built_rwa["path"])
            resolved_rwa_src = built_rwa["source"]

    resolved_init_bin: Path | None = args.init_bin
    resolved_init_src = "custom_bin"
    if resolved_init_bin is None:
        built_init = build_init_bb_m3(src_root)
        resolved_init_bin = Path(built_init["path"])
        resolved_init_src = built_init["source"]

    results: list[dict[str, Any]] = []
    if args.compare_both:
        results.append(
            build_one_variant(
                "inline",
                work_dir,
                include_m5_m6_daemons=include_m5_m6,
                stock_rootfs_dmg=args.stock_rootfs_dmg,
                redwood_audio_bin=resolved_rwa_bin,
                redwood_audio_source=resolved_rwa_src,
                init_bin=resolved_init_bin,
                init_source=resolved_init_src,
            )
        )
        results.append(
            build_one_variant(
                "var",
                work_dir,
                include_m5_m6_daemons=include_m5_m6,
                stock_rootfs_dmg=args.stock_rootfs_dmg,
                redwood_audio_bin=resolved_rwa_bin,
                redwood_audio_source=resolved_rwa_src,
                init_bin=resolved_init_bin,
                init_source=resolved_init_src,
            )
        )
        chosen = results[0] if mode == "inline" else results[1]
    else:
        chosen = build_one_variant(
            mode,
            work_dir,
            include_m5_m6_daemons=include_m5_m6,
            stock_rootfs_dmg=args.stock_rootfs_dmg,
            redwood_audio_bin=resolved_rwa_bin,
            redwood_audio_source=resolved_rwa_src,
            init_bin=resolved_init_bin,
            init_source=resolved_init_src,
        )
        results.append(chosen)

    # Point canonical root-bbm3.apfs + .sha256 at the selected mode
    canonical = work_dir / "root-bbm3.apfs"
    shutil.copy2(Path(chosen["apfs_path"]), canonical)
    (work_dir / "root-bbm3.apfs.sha256").write_text(
        f"{chosen['apfs_sha256']}  root-bbm3.apfs\n", encoding="utf-8", newline="\n"
    )

    sentinel_after = ro_sentinel_snapshot()
    if sentinel_before != sentinel_after:
        raise RuntimeError(f"FATAL: Read-only sentinel under /root/hakios-nx789j changed: {sentinel_before} -> {sentinel_after}")

    report = {
        "schema": "hakios.bb.m3.root_apfs.v1",
        "selected_mode": mode,
        "include_m5_m6_daemons": include_m5_m6,
        "redwood_audio_source": resolved_rwa_src,
        "init_source": resolved_init_src,
        "canonical_apfs": str(canonical),
        "canonical_sha256": chosen["apfs_sha256"],
        "ro_sentinel_unchanged": True,
        "variants": results,
    }
    report_path = work_dir / "root_bbm3_report.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")

    print("=== [pack_bb_m3_root] M3 ROOT APFS BUILD & AUDIT SUMMARY ===")
    for v in results:
        b = v["xnup_budget"]
        b_str = (
            f"payload={b['payload_bytes']} B ({b['payload_mib']} MiB / {b['payload_limit_mib']} MiB), "
            f"headroom={b['headroom_bytes']} B ({b['headroom_mib']} MiB), fits={b['fits_within_limit']}"
            if b.get("measured")
            else f"budget=unmeasured ({b.get('reason')})"
        )
        print(
            f"  [{v['variant']:14s}] apfs={v['apfs_bytes']:10d} B ({v['apfs_mib']:5.2f} MiB) "
            f"apfsck={v['apfs_verify']['apfsck_cw']} census={v['apfs_verify']['census_entries']} | {b_str}"
        )
    sa = chosen["stage_audit"]
    rwa = sa["redwood_audio_driver"]
    si = sa["sbin_init"]
    m5m6_names = [d["filename"] for d in sa["m5_m6_daemons"]]
    print(
        f"  Selected canonical: {canonical} ({chosen['apfs_bytes']} B, sha256={chosen['apfs_sha256'][:16]}...)\n"
        f"  inject.conf       : {sa['inject_conf_bytes']} / {INJECT_CONF_MAX_BYTES - 1} B "
        f"(headroom={sa['inject_conf_headroom_bytes']} B)\n"
        f"  sbin/init         : {si['path']} (src={si['source']}, {si['binary_bytes']} B, "
        f"sha256={si['binary_sha256'][:16]}..., mg_cache_clear={si['clears_mobilegestalt_cache']})\n"
        f"  M5/M6 daemons     : {len(m5m6_names)}/4 ({'enabled' if include_m5_m6 else 'minimal-daemons'}) "
        f"added_mach_svcs={sa['total_added_mach_services']} collisions={sa['mach_service_collisions']}\n"
        f"  HAL isolation     : {sa['hal_entries']} (BasebandVoice.driver absent)\n"
        f"  RedwoodAudio path : {rwa['hal_symlink']} -> {rwa['hal_symlink_target']} "
        f"(src={rwa['source']}, bin={rwa['bundle_binary']}, {rwa['binary_bytes']} B, sha256={rwa['binary_sha256'][:16]}...)\n"
        f"  Report JSON       : {report_path}\n"
        f"PACK_BB_M3_ROOT_OK"
    )
    return 0


def dispatch_to_xiaoxin(argv: list[str], host: str) -> int:
    """Sync this script + userland/init.c + M7 audio_plugin.c sources via pure-LF tar to xiaoxin and invoke with --local."""
    repo_root = Path(__file__).resolve().parents[2]
    sync_rel_paths = [
        "scripts/host/pack_bb_m3_root.py",
        "userland/init.c",
        "userland/audio_plugin.c",
        "patches/xnu-12377/added/bsd/sys/redwood_audio.h",
    ]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel in sync_rel_paths:
            src_file = repo_root / rel
            if not src_file.is_file():
                raise FileNotFoundError(f"Missing required local source for xiaoxin sync: {src_file}")
            raw = src_file.read_bytes().replace(b"\r\n", b"\n")
            if b"\r" in raw:
                raise ValueError(f"CR byte remained in {rel}")
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(raw)
            ti.mode = 0o755 if rel.endswith(".py") else 0o644
            tf.addfile(ti, io.BytesIO(raw))

    remote_script = f"{REMOTE_SELF_DIR}/pack_bb_m3_root.py"
    subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes", host,
         f"wsl -d Ubuntu-24.04 -u root -- mkdir -p {REMOTE_SRC_ROOT}"],
        check=True,
    )
    subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes", host,
         f"wsl -d Ubuntu-24.04 -u root -- tar -xzf - -C {REMOTE_SRC_ROOT}"],
        input=buf.getvalue(),
        check=True,
    )

    fwd_args = [a for a in argv if a != "--local"]
    cmd_line = " ".join(["PYTHONDONTWRITEBYTECODE=1", "python3", shlex.quote(remote_script), "--local"] + [shlex.quote(a) for a in fwd_args])
    bash_payload = f"set -euo pipefail\n{cmd_line}\n".encode("utf-8")
    proc = subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes", host, "wsl -d Ubuntu-24.04 -u root -- bash -s"],
        input=bash_payload,
    )
    return proc.returncode


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(description="Build & audit root-bbm3.apfs (inline CommCenter vs /var CommCenter).")
    ap.add_argument("--host", default=REMOTE_HOST_DEFAULT, help="Remote Linux builder SSH alias (default: xiaoxin)")
    ap.add_argument("--local", action="store_true", help="Execute directly on local Linux host (xiaoxin)")
    ap.add_argument("--mode", choices=("inline", "var"), default="inline", help="CommCenter placement strategy (default: inline)")
    ap.add_argument("--commcenter-on-var", action="store_true", help="Alias for --mode var (/private/var/redwood/bin/CommCenter)")
    ap.add_argument("--compare-both", action="store_true", help="Build & benchmark inline (-z) and var strategies side-by-side")
    ap.add_argument("--work-dir", type=Path, default=BB_M3_ROOT_WORK, help="Isolated writable output directory on xiaoxin")
    ap.add_argument("--minimal-daemons", action="store_true",
                    help="Skip injecting the 4 M5/M6 stock LaunchDaemon plists (CommCenter + abm-helper only)")
    ap.add_argument("--stock-rootfs-dmg", type=Path, default=RO_STOCK_23G90_ROOTFS_DMG,
                    help="Read-only stock 23G90 rootfs APFS DMG for extracting M5/M6 LaunchDaemon plists")
    ap.add_argument("--redwood-audio-bin", type=Path, default=None,
                    help="Optional prebuilt RedwoodAudio arm64e Mach-O bundle binary override for /lib/RedwoodAudio.driver/RedwoodAudio")
    ap.add_argument("--stock-redwood-audio", action="store_true",
                    help="Keep stock t153 RedwoodAudio binary instead of auto-building M7 userland/audio_plugin.c")
    ap.add_argument("--init-bin", type=Path, default=None,
                    help="Optional prebuilt arm64e static sbin/init binary override (default: build userland/init.c)")
    ap.add_argument("--dry-run", action="store_true", help="Validate inputs, HAL isolation, plists & inject.conf bounds without packing")
    args = ap.parse_args(raw_argv)

    if not args.local and os.name == "nt":
        return dispatch_to_xiaoxin(raw_argv, args.host)
    return run_local(args)


if __name__ == "__main__":
    raise SystemExit(main())
