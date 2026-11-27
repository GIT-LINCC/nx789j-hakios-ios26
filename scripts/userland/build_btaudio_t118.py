#!/usr/bin/env python3
"""Step 22 Track A (trial-118): Extract, verify, and stage stock iOS 26 (23G90)
BTAudioHALPlugin.driver into the NX789J boot ramdisk /hal overlay.

Root cause fixed (verified on trial-117v3 live hardware with Sony INZONE H9 / H7):
  1. scripts/userland/build_system_zh_t93.py strips System/Library/Audio/Plug-Ins/HAL/
     (so Apple hardware HALs like BuiltinAudioPlugin.driver / AppleAOPAudioPlugin.driver
     never enter system-zh.apfs), which also excluded BTAudioHALPlugin.driver.
  2. userland/init.c:512 bind-mounts /redwood/hal onto /System/Library/Audio/Plug-Ins/HAL,
     which previously contained only RedwoodAudio.driver -> /redwood/lib/RedwoodAudio.driver.
  3. Consequently, audiomxd never loaded BTAudioHALPlugin.driver, never connected to
     bluetoothd's com.apple.BTAudioHALPlugin.xpc, and VirtualAudio.plugin
     (Port_BluetoothA2DP_Aspen.cpp) never received a Bluetooth A2DP AudioServerPlugIn
     device -- leaving sound_test route stuck on Speaker alone despite healthy Classic ACL.

Design invariants:
  - Zero system-zh.apfs rebuild/reflash (stages untouched Apple-signed 4-file bundle
    directly into ramdisk /hal/BTAudioHALPlugin.driver -> exposed at
    /System/Library/Audio/Plug-Ins/HAL/BTAudioHALPlugin.driver via existing init.c:512).
  - Zero init.c / XNU kernel / cmdline changes; only ~282 KiB zlib in ramdisk payload
    (trial-117v3 has >51 MiB payload headroom).
  - All 24 linked dylibs verified present in 23G90 dyld_shared_cache_arm64e; uses
    mach_timebase_info (native 19.2 MHz compatible, zero 24 MHz hardcode, zero IOKit HW).
  - Hard guards reject forbidden Apple hardware HALs, missing RedwoodAudio.driver, or
    xpc-sink hijacking com.apple.BTAudioHALPlugin.xpc / com.apple.bluetooth.xpc.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import shutil
import struct
import subprocess
import time
import zipfile
import zlib
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

BASE = Path("/root/hakios-nx789j")
IOS = BASE / "repo/ios26pro"
DSC_DIR = IOS / "23G90__iPhone18,1"
AEA_DECRYPT = BASE / "host-bin/aea_decrypt"
UNZBM = BASE / "host-bin/unzbm"
IPSW = Path("/mnt/l/hakios-artifacts/ipsw/iPhone18,1_26.6.2_23G90_Restore.ipsw")
ROOTFS_AEA = "094-95416-090.dmg.aea"

DEFAULT_CACHE_ROOT = BASE / "tmp_test/btaudio_t118_cache"
BUNDLE_REL_ROOTFS = "System/Library/Audio/Plug-Ins/HAL/BTAudioHALPlugin.driver"
DEFAULT_BUNDLE_DIR = DEFAULT_CACHE_ROOT / BUNDLE_REL_ROOTFS

MAX_BUNDLE_ZLIB_BYTES = 327_680  # 320 KiB ceiling (measured 288,778 B = 282.0 KiB)
AUDIO_SERVER_PLUGIN_TYPE_UUID = "443ABAB8-E7B3-491A-B985-BEB9187030DB"
BTAUDIO_FACTORY_UUID = "53B219F2-4191-4DD7-97CD-DE65E85B2780"

# Exact 4-file 23G90 iPhone18,1 BTAudioHALPlugin.driver inventory (789,851 B raw)
EXPECTED_BUNDLE_FILES: Dict[str, Tuple[int, str, int]] = {
    "BTAudioHALPlugin": (
        783_888,
        "bcc154f697dead3d17691b6cb0fc9a2cb0cc52afd32bcfb4dc732b6cd5cb6d6b",
        0o755,
    ),
    "Info.plist": (
        1_339,
        "f29d81e8a587fd6ef60eac3b0951bedbb4d5b9b73c58c190565078e576a63c21",
        0o644,
    ),
    "SpatialAudio.loctable": (
        2_157,
        "b14e35b52dc3fd6009ed4f1364c1a195bf501efc19d67ff0cec056cb812ba267",
        0o644,
    ),
    "_CodeSignature/CodeResources": (
        2_467,
        "3c727b0f043e463c0227db49cef54c5567715986d08a46c98923c9bb73585e5a",
        0o644,
    ),
}

# Only these two HAL drivers may exist under /redwood/hal (bind-mounted onto /System/Library/Audio/Plug-Ins/HAL)
ALLOWED_HAL_ENTRIES = frozenset({
    "RedwoodAudio.driver",
    "BTAudioHALPlugin.driver",
})

FORBIDDEN_HARDWARE_HALS = frozenset({
    "AppleAOPAudioPlugin.driver",
    "BuiltinAudioPlugin.driver",
    "CarPlayHalogen.driver",
    "NetworkUplinkClock.driver",
    "OctaviaHalogen.driver",
    "usbaudiodxpc.driver",
})

REQUIRED_BTAUDIO_XPC_SERVICES = (
    "com.apple.BTAudioHALPlugin.xpc",
    "com.apple.BTAudioHALPluginAccessories",
    "com.apple.AudioAccessoryCommunication.xpc",
)

BUILD_ENV = os.environ.copy()
BUILD_ENV["PATH"] = (
    "/root/hakios-nx789j/host-bin:"
    "/opt/unixnu-linux/CommandLineTools/usr/bin:"
    "/opt/unixnu-linux/bin:"
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_macho64_arm64e_bundle(binary_bytes: bytes) -> Dict[str, object]:
    """Validate Mach-O 64-bit little-endian ARM64E MH_BUNDLE header without external tools."""
    if len(binary_bytes) < 32:
        raise ValueError(f"Mach-O too small: {len(binary_bytes)} B")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _res = struct.unpack_from(
        "<IIIIIIII", binary_bytes, 0
    )
    if magic != 0xFEEDFACF:
        raise ValueError(f"Unexpected Mach-O magic: {magic:#x} (expected 0xfeedfacf)")
    if cputype != 0x0100000C:  # CPU_TYPE_ARM64
        raise ValueError(f"Unexpected cputype: {cputype:#x} (expected ARM64 0x0100000c)")
    if (cpusubtype & 0x00FFFFFF) != 2:  # CPU_SUBTYPE_ARM64E
        raise ValueError(f"Unexpected cpusubtype: {cpusubtype:#x} (expected ARM64E subtype 2)")
    if filetype != 8:  # MH_BUNDLE
        raise ValueError(f"Unexpected Mach-O filetype: {filetype} (expected MH_BUNDLE=8)")
    return {
        "magic": hex(magic),
        "cputype": hex(cputype),
        "cpusubtype": hex(cpusubtype),
        "filetype": filetype,
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "flags": hex(flags),
    }


def extract_btaudio_from_ipsw(
    cache_root: Path = DEFAULT_CACHE_ROOT,
    ipsw_path: Path = IPSW,
    fcs_keys: Path = IOS / "fcs-keys.json",
    work_tmp: Path = BASE / "tmp_test/btaudio_t118_tmp",
) -> Path:
    """Extract only the 4 BTAudioHALPlugin.driver files from 23G90 IPSW and remove temporary DMG."""
    bundle_dir = cache_root / BUNDLE_REL_ROOTFS
    try:
        verify_btaudio_bundle(bundle_dir, check_tools=False, dsc_dir=None)
        return bundle_dir
    except Exception:
        pass

    if not ipsw_path.is_file():
        raise FileNotFoundError(f"Missing 23G90 IPSW: {ipsw_path}")
    if not fcs_keys.is_file():
        raise FileNotFoundError(f"Missing fcs-keys.json: {fcs_keys}")
    if not AEA_DECRYPT.is_file() or not UNZBM.is_file():
        raise FileNotFoundError(f"Missing host-bin tools: {AEA_DECRYPT} / {UNZBM}")

    cache_root.mkdir(parents=True, exist_ok=True)
    work_tmp.mkdir(parents=True, exist_ok=True)
    aea_path = work_tmp / ROOTFS_AEA
    dmg_path = work_tmp / "rootfs.dmg"
    targets = [f"{BUNDLE_REL_ROOTFS}/{rel}" for rel in sorted(EXPECTED_BUNDLE_FILES.keys())]

    try:
        with zipfile.ZipFile(ipsw_path) as zf:
            info = zf.getinfo(ROOTFS_AEA)
            if info.compress_type != 0:
                raise RuntimeError(f"Expected stored IPSW member, got compress_type={info.compress_type}")
            with ipsw_path.open("rb") as f:
                f.seek(info.header_offset)
                sig, _, _, comp, _, _, _, _, _, fn_len, ex_len = struct.unpack("<4sHHHHHIIIHH", f.read(30))
                if sig != b"PK\x03\x04" or comp != 0:
                    raise RuntimeError("Invalid stored ZIP local header for rootfs AEA")
                off = info.header_offset + 30 + fn_len + ex_len
                sz = info.file_size

        t0 = time.monotonic()
        print(f"[btaudio] streaming {ROOTFS_AEA} ({sz / 1e9:.2f} GB) from IPSW...", flush=True)
        with ipsw_path.open("rb") as src, aea_path.open("wb") as dst:
            src.seek(off)
            rem = sz
            while rem > 0:
                chunk = src.read(min(16 << 20, rem))
                if not chunk:
                    raise RuntimeError(f"Unexpected EOF streaming IPSW ({rem} B remaining)")
                dst.write(chunk)
                rem -= len(chunk)

        print(f"[btaudio] decrypting AEA -> {dmg_path} ({time.monotonic() - t0:.1f}s)...", flush=True)
        subprocess.run(
            [str(AEA_DECRYPT), "-i", str(aea_path), "--fcs-keys", str(fcs_keys), "-o", str(dmg_path)],
            env=BUILD_ENV,
            check=True,
        )
        aea_path.unlink(missing_ok=True)

        flist = work_tmp / "btaudio.files"
        flist.write_text("\n".join(targets) + "\n", encoding="utf-8")
        subprocess.run(
            ["7z", "x", "-y", f"-o{cache_root}", str(dmg_path), f"@{flist}"],
            env=BUILD_ENV,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        dmg_path.unlink(missing_ok=True)

        decmp = [str(p)[: -len(":com.apple.decmpfs")] for p in bundle_dir.rglob("*:com.apple.decmpfs")]
        if decmp:
            subprocess.run([str(UNZBM), *decmp], env=BUILD_ENV, check=True)
        left = list(bundle_dir.rglob("*:com.apple.*"))
        if left:
            raise RuntimeError(f"Unexpanded com.apple.* attributes left in bundle: {left}")
    finally:
        aea_path.unlink(missing_ok=True)
        dmg_path.unlink(missing_ok=True)
        shutil.rmtree(work_tmp, ignore_errors=True)

    verify_btaudio_bundle(bundle_dir, check_tools=False, dsc_dir=None)
    return bundle_dir


def verify_btaudio_bundle(
    bundle_dir: Path = DEFAULT_BUNDLE_DIR,
    *,
    check_tools: bool = True,
    dsc_dir: Optional[Path] = DSC_DIR,
) -> Dict[str, object]:
    """Verify exact 4-file 23G90 BTAudioHALPlugin.driver integrity, Info.plist, Mach-O,
    Apple code signature, zlib budget, and optional 24/24 DSC dylib availability."""
    if not bundle_dir.is_dir():
        raise FileNotFoundError(f"Missing BTAudioHALPlugin.driver directory: {bundle_dir}")

    # No stray xattr sidecars or unexpected files
    actual_files = sorted(
        p.relative_to(bundle_dir).as_posix()
        for p in bundle_dir.rglob("*")
        if p.is_file() or p.is_symlink()
    )
    expected_files = sorted(EXPECTED_BUNDLE_FILES.keys())
    if actual_files != expected_files:
        raise ValueError(
            f"Unexpected BTAudioHALPlugin.driver file set: got={actual_files} expected={expected_files}"
        )

    raw_total = 0
    zlib_total = 0
    file_hashes: Dict[str, str] = {}
    for rel, (exp_sz, exp_sha, _mode) in sorted(EXPECTED_BUNDLE_FILES.items()):
        fp = bundle_dir / rel
        if fp.is_symlink() or not fp.is_file():
            raise ValueError(f"Expected regular file in bundle: {fp}")
        data = fp.read_bytes()
        if len(data) != exp_sz:
            raise ValueError(f"Size mismatch for {rel}: got {len(data)} B, expected {exp_sz} B")
        got_sha = sha256_bytes(data)
        if got_sha != exp_sha:
            raise ValueError(f"SHA-256 mismatch for {rel}: got {got_sha}, expected {exp_sha}")
        raw_total += len(data)
        zlib_total += len(zlib.compress(data, 9))
        file_hashes[rel] = got_sha

    if zlib_total > MAX_BUNDLE_ZLIB_BYTES:
        raise RuntimeError(
            f"BTAudioHALPlugin.driver zlib size {zlib_total} B exceeds cap {MAX_BUNDLE_ZLIB_BYTES} B"
        )

    info = plistlib.loads((bundle_dir / "Info.plist").read_bytes())
    if info.get("CFBundleIdentifier") != "com.apple.audio.BTAudioHALPlugin":
        raise ValueError(f"Unexpected CFBundleIdentifier: {info.get('CFBundleIdentifier')!r}")
    if info.get("CFBundleExecutable") != "BTAudioHALPlugin":
        raise ValueError(f"Unexpected CFBundleExecutable: {info.get('CFBundleExecutable')!r}")
    factories = info.get("CFPlugInFactories") or {}
    if factories.get(BTAUDIO_FACTORY_UUID) != "AudioServerPlugIn_Create":
        raise ValueError(f"Unexpected CFPlugInFactories: {factories!r}")
    types = info.get("CFPlugInTypes") or {}
    if BTAUDIO_FACTORY_UUID not in (types.get(AUDIO_SERVER_PLUGIN_TYPE_UUID) or []):
        raise ValueError(f"Unexpected CFPlugInTypes: {types!r}")
    asp_ms = set(info.get("AudioServerPlugIn_MachServices") or [])
    missing_ms = [s for s in REQUIRED_BTAUDIO_XPC_SERVICES if s not in asp_ms]
    if missing_ms:
        raise ValueError(f"Info.plist AudioServerPlugIn_MachServices missing: {missing_ms}")

    bin_path = bundle_dir / "BTAudioHALPlugin"
    macho_info = parse_macho64_arm64e_bundle(bin_path.read_bytes())

    linked_dylibs: List[str] = []
    codesign_ok: Optional[bool] = None
    dsc_checked = False
    if check_tools:
        ot = subprocess.check_output(
            ["llvm-objdump", "--macho", "--dylibs-used", str(bin_path)],
            env=BUILD_ENV,
            text=True,
        )
        linked_dylibs = [ln.strip().split(" (", 1)[0] for ln in ot.splitlines()[1:] if ln.strip()]
        if len(linked_dylibs) < 20:
            raise RuntimeError(f"Unexpectedly few linked dylibs: {len(linked_dylibs)}")

        cs = subprocess.run(
            ["codesign", "-dvvv", str(bundle_dir)],
            env=BUILD_ENV,
            capture_output=True,
            text=True,
        )
        codesign_ok = cs.returncode == 0 and "com.apple.audio.BTAudioHALPlugin" in (cs.stdout + cs.stderr)
        if not codesign_ok:
            raise RuntimeError(f"codesign -dvvv failed (rc={cs.returncode}): {cs.stderr.strip()}")

        if dsc_dir is not None and (dsc_dir / "dyld_shared_cache_arm64e").is_file():
            main_dsc = (dsc_dir / "dyld_shared_cache_arm64e").read_bytes()
            missing_libs = [lib for lib in linked_dylibs if (lib.encode("ascii") + b"\x00") not in main_dsc]
            if missing_libs:
                raise RuntimeError(f"Linked dylibs missing from 23G90 DSC: {missing_libs}")
            dsc_checked = True

    return {
        "bundle_dir": str(bundle_dir),
        "file_count": len(file_hashes),
        "raw_bytes": raw_total,
        "zlib_bytes": zlib_total,
        "binary_sha256": file_hashes["BTAudioHALPlugin"],
        "file_hashes": file_hashes,
        "macho": macho_info,
        "linked_dylibs_count": len(linked_dylibs),
        "codesign_verified": codesign_ok,
        "dsc_verified": dsc_checked,
    }


def _verify_stage_launch_daemons(stage_root: Path) -> Dict[str, object]:
    """Assert bluetoothd/audiomxd/bluetoothaudiod/xpc-sink MachServices invariants in stage_root."""
    ld_dir = stage_root / "LaunchDaemons"
    if not ld_dir.is_dir():
        raise FileNotFoundError(f"Missing stage LaunchDaemons dir: {ld_dir}")

    # 1. bluetoothd owns com.apple.BTAudioHALPlugin.xpc and runs at load
    btd_p = ld_dir / "com.apple.bluetoothd.plist"
    if not btd_p.is_file():
        raise FileNotFoundError(f"Missing {btd_p}")
    btd = plistlib.loads(btd_p.read_bytes())
    if btd.get("Disabled") is True or btd.get("RunAtLoad") is not True:
        raise RuntimeError(
            f"com.apple.bluetoothd.plist must be enabled & RunAtLoad=True (got Disabled={btd.get('Disabled')}, RunAtLoad={btd.get('RunAtLoad')})"
        )
    btd_ms = set((btd.get("MachServices") or {}).keys())
    if "com.apple.BTAudioHALPlugin.xpc" not in btd_ms:
        raise RuntimeError("com.apple.bluetoothd.plist missing com.apple.BTAudioHALPlugin.xpc")

    # 2. audiomxd hosts com.apple.BTAudioHALPluginAccessories & AudioAccessoryCommunication.xpc
    amx_p = ld_dir / "com.apple.audiomxd.plist"
    if not amx_p.is_file():
        raise FileNotFoundError(f"Missing {amx_p}")
    amx = plistlib.loads(amx_p.read_bytes())
    if amx.get("Disabled") is True:
        raise RuntimeError("com.apple.audiomxd.plist must not be Disabled")
    amx_ms = set((amx.get("MachServices") or {}).keys())
    for req in ("com.apple.BTAudioHALPluginAccessories", "com.apple.AudioAccessoryCommunication.xpc"):
        if req not in amx_ms:
            raise RuntimeError(f"com.apple.audiomxd.plist missing {req}")

    # 3. bluetoothaudiod is enabled on-demand with fast shutdown ExitTimeOut <= 5
    bta_p = ld_dir / "com.apple.bluetoothaudiod.plist"
    if not bta_p.is_file():
        raise FileNotFoundError(f"Missing {bta_p}")
    bta = plistlib.loads(bta_p.read_bytes())
    if bta.get("Disabled") is True:
        raise RuntimeError("com.apple.bluetoothaudiod.plist must not be Disabled")
    if bta.get("RunAtLoad") is not False:
        raise RuntimeError(f"com.apple.bluetoothaudiod.plist must be on-demand (RunAtLoad=False), got {bta.get('RunAtLoad')!r}")
    et = bta.get("ExitTimeOut")
    if not isinstance(et, int) or et <= 0 or et > 5:
        raise RuntimeError(f"com.apple.bluetoothaudiod.plist ExitTimeOut must be 1..5s, got {et!r}")

    # 4. xpc-sink must NOT hijack bluetoothd's MachServices
    sink_p = ld_dir / "com.redwood.xpc-sink.plist"
    if sink_p.is_file():
        sink = plistlib.loads(sink_p.read_bytes())
        sink_ms = set((sink.get("MachServices") or {}).keys())
        hijacked = sorted(sink_ms & {"com.apple.BTAudioHALPlugin.xpc", "com.apple.bluetooth.xpc"})
        if hijacked:
            raise RuntimeError(f"com.redwood.xpc-sink.plist hijacks bluetoothd MachServices: {hijacked}")

    return {
        "bluetoothd_owns_btaudio_xpc": True,
        "audiomxd_owns_accessories_xpc": True,
        "bluetoothaudiod_ondemand_exit_timeout": et,
        "xpc_sink_clean": True,
    }


def stage_btaudio_into_ramdisk(
    stage_root: Path,
    bundle_src: Path = DEFAULT_BUNDLE_DIR,
    *,
    check_tools: bool = False,
) -> Dict[str, object]:
    """Install verified Apple-signed BTAudioHALPlugin.driver into stage_root/hal/
    alongside RedwoodAudio.driver so init.c:512 exposes both at /System/Library/Audio/Plug-Ins/HAL/.

    Designed for pack_trial118.py to call cleanly in one line (mirroring stage_location_into_ramdisk).
    """
    rep = verify_btaudio_bundle(bundle_src, check_tools=check_tools, dsc_dir=None)

    hal_dir = stage_root / "hal"
    if not hal_dir.is_dir():
        raise FileNotFoundError(f"Missing stage /hal directory: {hal_dir}")

    redwood_entry = hal_dir / "RedwoodAudio.driver"
    if not (redwood_entry.exists() or redwood_entry.is_symlink()):
        raise FileNotFoundError(f"Missing RedwoodAudio.driver inside {hal_dir}")

    # Reject any forbidden Apple hardware HALs before and after staging
    for bad in sorted(FORBIDDEN_HARDWARE_HALS):
        p = hal_dir / bad
        if p.exists() or p.is_symlink():
            raise RuntimeError(f"Forbidden Apple hardware HAL present in {hal_dir}: {bad}")

    dst_bundle = hal_dir / "BTAudioHALPlugin.driver"
    if dst_bundle.exists() or dst_bundle.is_symlink():
        if dst_bundle.is_symlink() or dst_bundle.is_file():
            dst_bundle.unlink()
        else:
            shutil.rmtree(dst_bundle)

    dst_bundle.mkdir(parents=True, exist_ok=True)
    os.chmod(dst_bundle, 0o755)
    (dst_bundle / "_CodeSignature").mkdir(parents=True, exist_ok=True)
    os.chmod(dst_bundle / "_CodeSignature", 0o755)

    for rel, (_exp_sz, _exp_sha, mode) in sorted(EXPECTED_BUNDLE_FILES.items()):
        src_f = bundle_src / rel
        dst_f = dst_bundle / rel
        shutil.copy2(src_f, dst_f)
        os.chmod(dst_f, mode)

    # Re-verify staged copy and strict /hal allowlist
    staged_rep = verify_btaudio_bundle(dst_bundle, check_tools=check_tools, dsc_dir=None)
    hal_entries = sorted(p.name for p in hal_dir.iterdir())
    unexpected = sorted(set(hal_entries) - ALLOWED_HAL_ENTRIES)
    if unexpected:
        raise RuntimeError(f"Unexpected entries under {hal_dir}: {unexpected}")
    if hal_entries != sorted(ALLOWED_HAL_ENTRIES):
        raise RuntimeError(f"Incomplete /hal entries: got {hal_entries}, expected {sorted(ALLOWED_HAL_ENTRIES)}")

    ld_rep = _verify_stage_launch_daemons(stage_root)
    return {
        "bundle_raw_bytes": staged_rep["raw_bytes"],
        "bundle_zlib_bytes": staged_rep["zlib_bytes"],
        "binary_sha256": staged_rep["binary_sha256"],
        "hal_entries": hal_entries,
        "launch_daemons": ld_rep,
        "source_verified": rep["binary_sha256"] == staged_rep["binary_sha256"],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Extract, verify, and stage 23G90 BTAudioHALPlugin.driver for NX789J trial-118."
    )
    ap.add_argument(
        "--bundle-dir",
        type=Path,
        default=DEFAULT_BUNDLE_DIR,
        help="Cached 23G90 BTAudioHALPlugin.driver directory",
    )
    ap.add_argument(
        "--extract-if-missing",
        action="store_true",
        help="Extract the 4 bundle files from 23G90 IPSW if not yet cached",
    )
    ap.add_argument(
        "--skip-tools",
        action="store_true",
        help="Skip llvm-objdump / codesign / DSC checks (pure Python verification only)",
    )
    ap.add_argument(
        "--stage",
        type=Path,
        default=None,
        help="Optional ramdisk stage root to install /hal/BTAudioHALPlugin.driver into",
    )
    ap.add_argument("--json-out", type=Path, default=None, help="Optional JSON report output path")
    args = ap.parse_args(argv)

    bundle_dir = args.bundle_dir
    if args.extract_if_missing:
        bundle_dir = extract_btaudio_from_ipsw(cache_root=bundle_dir.parents[4])

    summary: Dict[str, object] = {}
    vrep = verify_btaudio_bundle(
        bundle_dir,
        check_tools=not args.skip_tools,
        dsc_dir=None if args.skip_tools else DSC_DIR,
    )
    summary["verify"] = vrep
    print(
        f"BTAUDIO_T118_BUNDLE_OK files={vrep['file_count']} raw={vrep['raw_bytes']} B "
        f"zlib={vrep['zlib_bytes']} B ({vrep['zlib_bytes'] / 1024:.1f} KiB) "
        f"sha256={vrep['binary_sha256']} dylibs={vrep['linked_dylibs_count']} "
        f"codesign={vrep['codesign_verified']} dsc={vrep['dsc_verified']}"
    )

    if args.stage is not None:
        srep = stage_btaudio_into_ramdisk(args.stage, bundle_src=bundle_dir, check_tools=not args.skip_tools)
        summary["stage"] = srep
        print(
            f"BTAUDIO_T118_STAGE_OK hal={srep['hal_entries']} "
            f"zlib={srep['bundle_zlib_bytes']} B xpc_sink_clean={srep['launch_daemons']['xpc_sink_clean']}"
        )

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
