#!/usr/bin/env python3
"""Build near-full stock iOS 26 (23G90) read-only system image for NX789J (trial-119 / Milestone S3).

Expands the read-only system volume from the legacy < 5.8 GiB budget into [0, 14 GiB) (strict
cap < 13.80 GiB) after retiring the legacy [6, 14 GiB) var_store A/B archive in favor of native
HFSX+Journal /dev/ufs_var at [14, 19.5 GiB).

Design policy (strict blacklist, no BIG_PROGRAM / MAX_ASSET_CATALOG / SMALL size caps):
  - Retains virtually all stock iOS 26 /usr/libexec, /usr/sbin, /usr/bin, /usr/lib, /usr/share,
    /System/Library/Frameworks, /System/Library/PrivateFrameworks, /System/Library/CoreServices,
    /System/Library/PreferenceBundles, /Applications, ringtones, alert tones, UI sounds, audio
    tunings, wallpapers, Photos resources, CoreImage LUTs, etc.
  - Surgical 4-category blacklist ONLY:
      1. Six Apple hardware Audio HAL plugins (prevents interference with RedwoodAudio.driver,
         while explicitly keeping BTAudioHALPlugin.driver) + 3 legacy hard conflicts
         (PingFangUI.ttc handled by 20 GiB HKFONT01 VFS redirect, AppleSDGothicNeo.ttc, CommCenter).
      2. Non-zh/en foreign .lproj (keeps zh_CN/zh-Hans/zh/en/Base/English; drops zh_TW/zh_HK/etc.),
         foreign LinguisticData bundles, foreign usr/share/tokenizer entries, foreign VoiceServices.
      3. SM8750-unusable Apple Intelligence / ANE models (.hwx, ImagingNetworks/, .mlmodelc/,
         .espresso.*, .weights, .weights_nonane, .weight.bin) -- except tiny entries already in
         system-zh.manifest so this build remains a strict superset of system-zh.manifest.
      4. Closed-source Apple peripheral firmware (usr/standalone/firmware/, usr/standalone/update/,
         usr/share/firmware/, System/Library/Isp/).
  - Losslessly overlays all existing NX789J customizations:
      * All 122 verified MTLB .metallib entries (incl. 6 custom-unarchived pure MTLB) taking strict
        precedence over stock IPSW .metallib at the same canonical paths.
      * /jb rootless jailbreak bootstrap (Procursus + dpkg/apt + Sileo + ElleKit + OpenSSH) & /bin links.
      * stage0 -> /sbin/launchd (Apple launchd -> /sbin/launchd.ios), LaunchDaemons, RedwoodTriangle.app,
        RedwoodAudio.driver & RedwoodMetal.bundle symlinks, Cryptexes/{OS,App}, ExclaveOS, dyld_shared_cache.
  - Supports:
      * --dry-run         Offline manifest & safety verification (zero disk/network writes).
      * --remote-xiaoxin  Stream assembled sysroot to 16-core / 10 GB RAM xiaoxin WSL2 for fast
                          parallel mkapfs.py -z + apfsck -cw + apfs-tool verification, then pull
                          verified system-full-t119.apfs + .sha256 back to OUT_DIR.
      * --local           Build & verify locally using bounded-memory worker pool.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pack"))
from metallib_migrate_t114 import (  # noqa: E402
    SPOT_CHECK_METALLIBS,
    apply_to_system_zh_manifest,
    collect_migrated_metallibs,
    stage_into_sysroot,
)
from build_jb_t114 import JB_SPOT_CHECK_PATHS, stage_jb_into_sysroot  # noqa: E402
from build_location_t117 import LOCATION_T117_SPOT_CHECK_PATHS  # noqa: E402

BASE = Path("/root/hakios-nx789j")
REPO = BASE / "repo"
IOS = REPO / "ios26pro"
USERLAND = REPO / "userland/userland"
APFS_TOOLS_DIR = REPO / "userland/tools/apfs"
APFS_WORK_DIR = REPO / "userland/apfs-work"
APFSPROGS_BIN = REPO / "userland/xnu-deps/build/apfsprogs/apfsck/apfsck"
MKAPFS = APFS_TOOLS_DIR / "mkapfs.py"
CHECK_IMAGE = APFS_TOOLS_DIR / "check-image.sh"
APFS_TOOL = APFS_WORK_DIR / "apfs-tool"
AEA_DECRYPT = BASE / "host-bin/aea_decrypt"
UNZBM = BASE / "host-bin/unzbm"
IPSW = Path("/mnt/l/hakios-artifacts/ipsw/iPhone18,1_26.6.2_23G90_Restore.ipsw")
ROOTFS_AEA = "094-95416-090.dmg.aea"
CACHE_DIR = IOS / "23G90__iPhone18,1"

WORK = BASE / "tmp_test/ios26pro_full_t119"
PREV_ZH_MANIFEST = BASE / "tmp_test/ios26pro_zh/system-zh.manifest"
PREV_DELTA_ROOTFS = BASE / "tmp_test/ios26pro_zh/delta_rootfs"
OUT_DIR = Path("/mnt/l/hakios-artifacts/nx789j/stage2/trial-119-input")
OUT_APFS = OUT_DIR / "system-full-t119.apfs"

# Strict < 13.80 GiB ceiling (leaves >= 204.8 MiB guard margin before 14 GiB HFSX /dev/ufs_var)
MAX_SYSTEM_FULL_BYTES = int(13.80 * (1 << 30))  # 14,817,637,171 B
UNIXNU_HFS_VAR_START = 14 * (1 << 30)           # 15,032,385,536 B (rel LBA 3,670,016)

STAGED_APPS = "private/var/staged_system_apps/"

# Category 1: Six Apple hardware Audio HAL plugins (keep BTAudioHALPlugin.driver!) + 3 hard conflicts
FORBIDDEN_HARDWARE_HALS: Tuple[str, ...] = (
    "System/Library/Audio/Plug-Ins/HAL/AppleAOPAudioPlugin.driver",
    "System/Library/Audio/Plug-Ins/HAL/BuiltinAudioPlugin.driver",
    "System/Library/Audio/Plug-Ins/HAL/CarPlayHalogen.driver",
    "System/Library/Audio/Plug-Ins/HAL/NetworkUplinkClock.driver",
    "System/Library/Audio/Plug-Ins/HAL/OctaviaHalogen.driver",
    "System/Library/Audio/Plug-Ins/HAL/usbaudiodxpc.driver",
)

FORBIDDEN_CONFLICT_EXACT: Set[str] = {
    "System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/PingFangUI.ttc",
    "System/Library/Fonts/Core/AppleSDGothicNeo.ttc",
    "System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter",
}

# Category 2: Simplified Chinese + English ONLY (no zh_TW / zh_HK / zh-Hant / other foreign langs)
KEEP_LANG: Set[str] = {
    "en", "Base", "English", "en_US", "en_GB",
    "zh", "zh_CN", "zh-Hans", "zh_Hans", "zh-Hans-CN", "zh_Hans_CN",
}

KEEP_LINGUISTIC_SUBS: Set[str] = {
    "Info.plist",
    "MecabraDictionaryRapidUpdates_Info.plist",
    "RequiredAssets_root.bundle",
    "RequiredAssets_en.bundle",
    "RequiredAssets_zh.bundle",
    "RequiredAssets_zh-Hans.bundle",
    "en",
    "Latn",
    "zh",
}

# Category 4: Closed-source Apple peripheral firmware unusable on SM8750
FORBIDDEN_FIRMWARE_PREFIXES: Tuple[str, ...] = (
    "usr/standalone/firmware/",
    "usr/standalone/update/",
    "usr/share/firmware/",
)

FORBIDDEN_FIRMWARE_DIRS: Set[str] = {p.rstrip("/") for p in FORBIDDEN_FIRMWARE_PREFIXES}

# Hard spot-check paths that MUST exist in system-full-t119.apfs
FULL_ROOTFS_MUST_EXIST: Tuple[str, ...] = (
    # Core OS & previously size-capped >10 MiB programs
    "/sbin/launchd",
    "/usr/sbin/bluetoothd",
    "/usr/libexec/locationd",
    "/usr/libexec/audiomxd",
    "/usr/libexec/backboardd",
    "/usr/libexec/installd",
    # Stock BTAudioHALPlugin.driver kept (while 6 Apple HW HALs excluded)
    "/System/Library/Audio/Plug-Ins/HAL/BTAudioHALPlugin.driver/BTAudioHALPlugin",
    "/System/Library/Audio/Plug-Ins/HAL/BTAudioHALPlugin.driver/Info.plist",
    # Simplified Chinese UI, Pinyin & tokenizer
    "/System/Library/CoreServices/SpringBoard.app/zh_CN.lproj",
    "/Applications/Preferences.app/zh_CN.lproj",
    "/System/Library/PrivateFrameworks/Preferences.framework/zh_CN.lproj",
    "/System/Library/PrivateFrameworks/UIKitCore.framework/zh_CN.lproj",
    "/System/Library/PrivateFrameworks/InputTranscoder.framework/zh-Hans.lproj/models.plist",
    "/System/Library/PrivateFrameworks/TextInput.framework/zh_CN.lproj",
    "/System/Library/PrivateFrameworks/TextInputUI.framework/zh_CN.lproj",
    "/System/Library/TextInput/TextInput_zh.bundle/InputMode_zh.plist",
    "/System/Library/LinguisticData/Info.plist",
    "/System/Library/LinguisticData/RequiredAssets_zh.bundle/AssetData/reading-lookup.dat",
    "/System/Library/LinguisticData/RequiredAssets_zh-Hans.bundle/AssetData/Chinese.lm/lm.dat",
    "/System/Library/LinguisticData/RequiredAssets_zh-Hans.bundle/AssetData/sys.dic",
    "/System/Library/LinguisticData/RequiredAssets_zh-Hans.bundle/AssetData/lexicon.dat",
    "/System/Library/LinguisticData/RequiredAssets_root.bundle/AssetData/lid_han.dat",
    "/System/Library/LinguisticData/RequiredAssets_en.bundle/AssetData/en_US.lm/lm.dat",
    "/usr/share/tokenizer/tokruleLE.data",
    "/usr/share/tokenizer/zh/Hans/sys.dic",
    # Ringtones, alert tones, Assets.car, scube LUTs, tunings, UserNotifications
    "/Library/Ringtones/Hillside.m4r",
    "/Library/Ringtones/Reflected-EncoreRemix.m4r",
    "/System/Library/PrivateFrameworks/ToneLibrary.framework/AlertTones/EncoreInfinitum/Rebound-EncoreInfinitum.caf",
    "/System/Library/PrivateFrameworks/Settings/DisplayAndBrightnessSettings.framework/Assets.car",
    "/System/Library/PrivateFrameworks/MapsUI.framework/Assets.car",
    "/System/Library/PrivateFrameworks/ChatKit.framework/Assets.car",
    "/Applications/Maps.app/Assets.car",
    "/System/Library/Frameworks/CoreImage.framework/CIPhotoEffect3DVivid.scube",
    "/System/Library/PrivateFrameworks/AppleCVAPhoto.framework/Resources/StudioV2.scube",
    "/Library/Audio/Tunings/AID8021/VPVX/database.v1.0.bin",
    "/System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Info.plist",
    "/System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/616319aa31477bfe848e0c6be2396c7801c9a8b6.asset/AssetData/MobileBluetoothConfig.plist",
) + tuple(SPOT_CHECK_METALLIBS) + tuple(LOCATION_T117_SPOT_CHECK_PATHS)

FULL_OVERLAY_MUST_EXIST: Tuple[str, ...] = (
    "/sbin/launchd.ios",
    "/System/Library/Audio/Plug-Ins/HAL/RedwoodAudio.driver",
    "/System/Library/Extensions/RedwoodMetal.bundle",
    "/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
) + tuple(JB_SPOT_CHECK_PATHS)

FULL_MUST_ABSENT: Tuple[str, ...] = (
    "/System/Library/CoreServices/SpringBoard.app/zh_TW.lproj",
    "/System/Library/CoreServices/SpringBoard.app/zh_HK.lproj",
    "/System/Library/LinguisticData/RequiredAssets_zh-Hant.bundle",
    "/System/Library/LinguisticData/RequiredAssets_ja.bundle",
    "/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/PingFangUI.ttc",
    "/System/Library/Fonts/Core/AppleSDGothicNeo.ttc",
    "/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter",
    "/System/Library/Audio/Plug-Ins/HAL/AppleAOPAudioPlugin.driver",
    "/System/Library/Audio/Plug-Ins/HAL/BuiltinAudioPlugin.driver",
    "/System/Library/Audio/Plug-Ins/HAL/CarPlayHalogen.driver",
    "/System/Library/Audio/Plug-Ins/HAL/NetworkUplinkClock.driver",
    "/System/Library/Audio/Plug-Ins/HAL/OctaviaHalogen.driver",
    "/System/Library/Audio/Plug-Ins/HAL/usbaudiodxpc.driver",
    "/System/Library/ImagingNetworks",
    "/usr/standalone/firmware",
    "/usr/standalone/update",
)


def classify_blacklist(path: str, preserve_paths: Optional[Set[str]] = None) -> Optional[str]:
    """Return blacklist category string if path must be excluded, else None (keep).

    Hard conflicts (Category 1, foreign .lproj, AID8021 neural weights, Category 4 firmware)
    are ALWAYS excluded. For Category 3 ANE/ML weights/mlmodelc, tiny entries already present
    in `preserve_paths` (baseline system-zh.manifest) are retained so the resulting manifest
    remains a strict superset of system-zh.manifest.
    """
    # Category 1a: Exact conflict files (HKFONT01 / CoreText / CommCenter)
    if path in FORBIDDEN_CONFLICT_EXACT:
        return "cat1_conflict_exact"

    # Category 1b: Six Apple hardware Audio HAL plugins (keep BTAudioHALPlugin.driver)
    for hal in FORBIDDEN_HARDWARE_HALS:
        if path == hal or path.startswith(hal + "/"):
            return "cat1_hw_audio_hal"

    # Category 2a: Foreign .lproj directories and everything beneath them
    m_lproj = re.search(r"/([^/]+)\.lproj(?:/|$)", path)
    if m_lproj and m_lproj.group(1) not in KEEP_LANG:
        return "cat2_foreign_lproj"

    # Category 2b: Foreign LinguisticData bundles
    if path.startswith("System/Library/LinguisticData/"):
        parts = path.split("/")
        if len(parts) >= 4 and parts[3] not in KEEP_LINGUISTIC_SUBS:
            return "cat2_foreign_linguistic"

    # Category 2c: Foreign usr/share/tokenizer entries
    if path.startswith("usr/share/tokenizer/"):
        rest = path[len("usr/share/tokenizer/"):]
        if rest not in ("tokruleLE.data", "zh", "zh/Hans") and not rest.startswith("zh/Hans/"):
            return "cat2_foreign_tokenizer"

    # Category 2d: Foreign VoiceServices offline TTS voice packs
    if path.startswith("System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_VoiceServices_"):
        return "cat2_voiceservices"

    # Category 4: Closed-source Apple peripheral firmware (SEP / Baseband / ISP / NFC / Touch)
    if path in FORBIDDEN_FIRMWARE_DIRS or path.startswith(FORBIDDEN_FIRMWARE_PREFIXES):
        return "cat4_apple_firmware"

    # Category 3: SM8750-unusable Apple Intelligence / ANE models & weights
    pl = path.lower()
    is_ane_ml = (
        pl.endswith(".hwx")
        or path == "System/Library/ImagingNetworks"
        or path.startswith("System/Library/ImagingNetworks/")
        or ".mlmodelc/" in pl
        or pl.endswith(".mlmodelc")
        or ".espresso." in pl
        or pl.endswith(".weights")
        or pl.endswith(".weights_nonane")
        or pl.endswith(".weight.bin")
    )
    if is_ane_ml:
        # Preserve CPU MIL2BNNS AID8021/AU/weights/*.weight.bin needed by VPVX Voice_Processor AEC/NS (0 ANE).
        if (
            pl.endswith(".weight.bin")
            and path.startswith(("Library/Audio/Tunings/AID8021/AU/weights/", "System/Library/Audio/Tunings/AID8021/AU/weights/"))
        ):
            return None
        # Always drop .hwx & ImagingNetworks unconditionally
        if (
            pl.endswith(".hwx")
            or path == "System/Library/ImagingNetworks"
            or path.startswith("System/Library/ImagingNetworks/")
        ):
            return "cat3_ane_ml_hwx"
        # Preserve tiny legacy baseline entries in system-zh.manifest for strict superset invariant
        if preserve_paths and path in preserve_paths:
            return None
        return "cat3_ane_ml_hwx"

    return None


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
                key, _, value = line.partition(" =")
                entry[key] = value[1:] if value.startswith(" ") else value
    if "Path" in entry and "Mode" in entry:
        yield entry


def mode_bits(text: str) -> Optional[int]:
    kinds = {"-": stat.S_IFREG, "d": stat.S_IFDIR, "l": stat.S_IFLNK}
    if not text or text[0] not in kinds:
        return None
    mode = kinds[text[0]]
    for i, ch in enumerate(text[1:10]):
        if ch in "rwxst":
            mode |= 0o400 >> i
        if ch in "sS" and i == 2:
            mode |= stat.S_ISUID
        if ch in "sS" and i == 5:
            mode |= stat.S_ISGID
        if ch in "tT" and i == 8:
            mode |= stat.S_ISVTX
        if ch in "ST":
            mode &= ~(0o400 >> i)
    return mode


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(4 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def decrypt_rootfs_dmg(dst_dmg: Path) -> None:
    if dst_dmg.is_file() and dst_dmg.stat().st_size > 1_000_000_000:
        print(f"[reuse] {dst_dmg} ({dst_dmg.stat().st_size:,} B)", flush=True)
        return
    assert IPSW.is_file(), f"Missing IPSW: {IPSW}"
    with zipfile.ZipFile(IPSW) as z:
        info = z.getinfo(ROOTFS_AEA)
        assert info.compress_type == 0, f"Expected stored ZIP member, got {info.compress_type}"
        with IPSW.open("rb") as f:
            f.seek(info.header_offset)
            sig, _, _, comp, _, _, _, _, _, fn_len, ex_len = struct.unpack("<4sHHHHHIIIHH", f.read(30))
            assert sig == b"PK\x03\x04" and comp == 0
            off = info.header_offset + 30 + fn_len + ex_len
            sz = info.file_size
    local_aea = dst_dmg.parent / ROOTFS_AEA
    if not local_aea.is_file() or local_aea.stat().st_size != sz:
        print(f"[copy-aea] streaming {ROOTFS_AEA} ({sz / 1e9:.2f} GB) from IPSW -> {local_aea}", flush=True)
        t0 = time.monotonic()
        tmp_aea = dst_dmg.parent / (ROOTFS_AEA + ".part")
        with IPSW.open("rb") as src, tmp_aea.open("wb") as dst:
            src.seek(off)
            rem = sz
            while rem > 0:
                chunk = src.read(min(16 << 20, rem))
                assert chunk, f"Unexpected EOF reading IPSW with {rem} bytes left"
                dst.write(chunk)
                rem -= len(chunk)
        tmp_aea.replace(local_aea)
        print(f"[copy-aea] done in {time.monotonic() - t0:.1f}s", flush=True)

    print(f"[decrypt] {local_aea} -> {dst_dmg}", flush=True)
    t0 = time.monotonic()
    subprocess.run([
        str(AEA_DECRYPT),
        "-i", str(local_aea),
        "--fcs-keys", str(IOS / "fcs-keys.json"),
        "-o", str(dst_dmg),
    ], check=True)
    local_aea.unlink(missing_ok=True)
    print(f"[decrypt] done in {time.monotonic() - t0:.1f}s ({dst_dmg.stat().st_size / 1e9:.2f} GB)", flush=True)


def unzbm_all(root_dir: Path) -> None:
    targets = []
    for p in root_dir.rglob("*:com.apple.decmpfs"):
        targets.append(str(p)[:-len(":com.apple.decmpfs")])
    if targets:
        print(f"[unzbm] expanding {len(targets)} compressed files in {root_dir}...", flush=True)
        for i in range(0, len(targets), 200):
            subprocess.run([str(UNZBM), *targets[i:i + 200]], check=True)
    left = list(root_dir.rglob("*:com.apple.*"))
    assert not left, f"{len(left)} files still have :com.apple.* attributes: {left[:5]}"


def build_manifest_plan(
    slt_path: Path = IOS / "rootfs.slt",
    base_manifest_path: Path = IOS / "system.manifest",
    prev_zh_manifest_path: Path = PREV_ZH_MANIFEST,
    base_rootfs: Path = IOS / "rootfs",
    prev_delta_rootfs: Path = PREV_DELTA_ROOTFS,
):
    """Build deterministic near-full manifest, verify all invariants, and return build plan dict."""
    base_paths: Set[str] = set()
    if base_manifest_path.is_file():
        for ln in base_manifest_path.read_text(errors="replace").splitlines():
            parts = ln.split("\t")
            if len(parts) >= 4:
                base_paths.add(parts[3])

    prev_zh_paths: Set[str] = set()
    prev_zh_reg: Set[str] = set()
    if prev_zh_manifest_path.is_file():
        for ln in prev_zh_manifest_path.read_text(errors="replace").splitlines():
            parts = ln.split("\t")
            if len(parts) >= 4:
                prev_zh_paths.add(parts[3])
                if stat.S_ISREG(int(parts[0], 8)):
                    prev_zh_reg.add(parts[3])

    preserve_paths = base_paths | prev_zh_paths
    ml_entries = collect_migrated_metallibs()
    ml_paths = {e.dst_rel for e in ml_entries}

    meta: Dict[str, Tuple[int, int, int, str, int]] = {}
    source: Dict[str, str] = {}
    for e in parse_slt(slt_path):
        mode = mode_bits(e["Mode"])
        path = e["Path"]
        if mode is None:
            continue
        if path.startswith(STAGED_APPS):
            source["Applications/" + path[len(STAGED_APPS):]] = path
            path = "Applications/" + path[len(STAGED_APPS):]
        elif path.startswith("private/var/"):
            continue
        meta[path] = (
            mode,
            int(e.get("User ID") or 0),
            int(e.get("Group ID") or 0),
            e.get("Symbolic Link", ""),
            int(e.get("Size") or 0),
        )

    chosen: Set[str] = set()
    dropped_stats: Dict[str, List[int]] = defaultdict(lambda: [0, 0])

    for path, (mode, uid, gid, target, size) in meta.items():
        # Our 122 verified MTLB metallibs take strict precedence over stock IPSW entries
        if path in ml_paths:
            continue
        # Overlay mount/cryptex directories are populated directly in Step 3 (must not remain stock symlinks)
        if path in ("System/Cryptexes/OS", "System/Cryptexes/App", "private/preboot/Cryptexes/ExclaveOS"):
            continue
        cat = classify_blacklist(path, preserve_paths=preserve_paths)
        if cat is not None:
            if stat.S_ISREG(mode):
                dropped_stats[cat][0] += 1
                dropped_stats[cat][1] += size
            continue
        if stat.S_ISREG(mode) or stat.S_ISLNK(mode):
            chosen.add(path)
        elif stat.S_ISDIR(mode):
            # Keep top-level, private mountpoints, and KEEP_LANG .lproj marker dirs
            m_lproj = re.search(r"/([^/]+)\.lproj$", path)
            if (
                "/" not in path
                or path in ("private/var", "private/tmp", "private/etc", "private/preboot", "private/xarts", "private")
                or (m_lproj is not None and m_lproj.group(1) in KEEP_LANG)
                or path in preserve_paths
            ):
                chosen.add(path)

    # Ensure every ancestor directory of every chosen entry is present
    for path in list(chosen):
        cur = path
        while "/" in cur:
            cur = cur.rsplit("/", 1)[0]
            chosen.add(cur)

    # Overlay all 122 migrated MTLB .metallib entries (incl. 6 custom-unarchived pure MTLB)
    apply_to_system_zh_manifest(meta, chosen, ml_entries)

    # Strict superset verification against baseline system.manifest & system-zh.manifest
    # (only intentionally blacklisted Apple ANE .hwx files leaked by legacy select-system.py may be pruned)
    pruned_base_hwx = {p for p in (base_paths - chosen) if p.lower().endswith(".hwx")}
    lost_base = (base_paths - chosen) - pruned_base_hwx
    assert not lost_base, f"Baseline system.manifest non-hwx paths lost: {sorted(lost_base)[:10]}"
    pruned_prev_hwx: Set[str] = set()
    if prev_zh_paths:
        pruned_prev_hwx = {p for p in (prev_zh_paths - chosen) if p.lower().endswith(".hwx")}
        lost_prev = (prev_zh_paths - chosen) - pruned_prev_hwx
        assert not lost_prev, f"Previous system-zh.manifest non-hwx paths lost: {sorted(lost_prev)[:10]}"

    # Hard safety guards on manifest
    bad_hant = [p for p in chosen if re.search(r"/(zh_TW|zh_HK|zh-Hant|zh_Hant)\.lproj(?:/|$)", p)]
    assert not bad_hant, f"Unexpected Traditional Chinese lproj: {bad_hant[:5]}"
    bad_exact = [p for p in FORBIDDEN_CONFLICT_EXACT if p in chosen]
    assert not bad_exact, f"Forbidden conflict paths present: {bad_exact}"
    bad_hal = [p for p in chosen if any(p == h or p.startswith(h + "/") for h in FORBIDDEN_HARDWARE_HALS)]
    assert not bad_hal, f"Forbidden Apple HW Audio HALs present: {bad_hal[:5]}"
    bad_fw = [p for p in chosen if p in FORBIDDEN_FIRMWARE_DIRS or p.startswith(FORBIDDEN_FIRMWARE_PREFIXES)]
    assert not bad_fw, f"Forbidden Apple firmware paths present: {bad_fw[:5]}"
    bad_hwx = [p for p in chosen if p.lower().endswith(".hwx")]
    assert not bad_hwx, f"Forbidden ANE .hwx files present: {bad_hwx[:5]}"

    missing_must = [p for p in FULL_ROOTFS_MUST_EXIST if p.lstrip("/") not in chosen]
    assert not missing_must, f"Required rootfs paths missing from chosen: {missing_must}"
    unexpected_abs = [p for p in FULL_MUST_ABSENT if p.lstrip("/") in chosen]
    assert not unexpected_abs, f"Forbidden paths unexpectedly in chosen: {unexpected_abs}"

    delta_files: List[Tuple[str, str, int]] = []
    delta_links: List[Tuple[str, str]] = []
    reusable_prev_delta = 0
    total_reg = 0
    total_reg_bytes = 0
    delta_bytes = 0
    delta_dirs: List[str] = []

    for path in sorted(chosen):
        if path not in meta:
            continue
        mode, uid, gid, target, size = meta[path]
        if stat.S_ISREG(mode):
            total_reg += 1
            total_reg_bytes += size
            src_path = source.get(path, path)
            if path not in ml_paths and not (base_rootfs / src_path).is_file():
                delta_files.append((src_path, path, size))
                delta_bytes += size
                prev_fp = prev_delta_rootfs / src_path
                if prev_fp.is_file() and prev_fp.stat().st_size == size:
                    reusable_prev_delta += 1
        elif stat.S_ISLNK(mode):
            src_path = source.get(path, path)
            if path not in ml_paths and target and not (base_rootfs / src_path).is_symlink():
                delta_links.append((path, target))
        elif stat.S_ISDIR(mode):
            if path not in base_paths:
                delta_dirs.append(path)

    return {
        "meta": meta,
        "source": source,
        "chosen": chosen,
        "ml_entries": ml_entries,
        "ml_paths": ml_paths,
        "base_paths": base_paths,
        "prev_zh_paths": prev_zh_paths,
        "prev_zh_reg": prev_zh_reg,
        "dropped_stats": dict(dropped_stats),
        "delta_files": delta_files,
        "delta_links": delta_links,
        "reusable_prev_delta": reusable_prev_delta,
        "delta_bytes": delta_bytes,
        "delta_dirs": delta_dirs,
        "total_reg": total_reg,
        "total_reg_bytes": total_reg_bytes,
        "pruned_prev_hwx": len(pruned_prev_hwx),
        "preserve_paths": preserve_paths,
    }


def _bounded_mkapfs_wrapper(max_workers: int, pending_limit: int) -> str:
    return f"""
import collections, concurrent.futures, runpy, sys

class BoundedPool:
    def __init__(self, max_workers={max_workers}):
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
    def map(self, fn, iterable, chunksize=1):
        it = iter(iterable)
        pending = collections.deque()
        limit = {pending_limit}
        for _ in range(limit):
            try:
                pending.append(self._pool.submit(fn, next(it)))
            except StopIteration:
                break
        while pending:
            fut = pending.popleft()
            try:
                pending.append(self._pool.submit(fn, next(it)))
            except StopIteration:
                pass
            yield fut.result()
    def shutdown(self, wait=True):
        self._pool.shutdown(wait=wait)

concurrent.futures.ProcessPoolExecutor = BoundedPool
script = sys.argv[1]
sys.argv = sys.argv[1:]
runpy.run_path(script, run_name='__main__')
"""


def build_and_verify_remote_xiaoxin(
    sysroot: Path,
    manifest_out: Path,
    out_apfs: Path,
    *,
    ssh_host: str = "lincc@192.168.1.13",
    ssh_key_src: Path = Path("/mnt/c/Users/lcc/.ssh/id_ed25519"),
    workers: int = 12,
) -> Tuple[int, str]:
    """Stream sysroot + manifest + APFS tools to xiaoxin 16-core WSL2, run mkapfs -z + apfsck -cw
    + apfs-tool verification there, and stream verified APFS image back with end-to-end SHA-256."""
    assert APFSPROGS_BIN.is_file(), f"Missing apfsck: {APFSPROGS_BIN}"
    assert APFS_TOOL.is_file(), f"Missing apfs-tool: {APFS_TOOL}"
    assert (APFS_WORK_DIR / "fnvsum").is_file(), f"Missing fnvsum: {APFS_WORK_DIR / 'fnvsum'}"
    assert ssh_key_src.is_file(), f"Missing SSH key: {ssh_key_src}"

    remote_root = "/root/hakios-nx789j/tmp_t119_apfs"
    with tempfile.TemporaryDirectory(prefix="xx_ssh_") as td:
        key = Path(td) / "id_ed25519"
        shutil.copy2(ssh_key_src, key)
        os.chmod(key, 0o600)
        ssh_base = [
            "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "ServerAliveInterval=30", "-o", "ConnectTimeout=15",
            "-i", str(key), ssh_host,
        ]

        def xrun(bash_cmd: str, *, capture: bool = False) -> subprocess.CompletedProcess:
            # Pass remote bash script via stdin to `wsl -d Ubuntu-24.04 -u root -- bash -s`
            # (immune to Windows cmd.exe quoting/escaping issues!).
            full = ssh_base + ["wsl -d Ubuntu-24.04 -u root -- bash -s"]
            return subprocess.run(
                full,
                input=bash_cmd.encode("utf-8"),
                stdout=subprocess.PIPE if capture else None,
                stderr=subprocess.PIPE if capture else None,
                check=True,
            )

        print("=== [4a/5] Preparing xiaoxin workspace & streaming APFS tools ===", flush=True)
        xrun(f"set -euo pipefail; rm -rf {remote_root}; mkdir -p {remote_root}/tools/apfs {remote_root}/apfs-work {remote_root}/xnu-deps/build/apfsprogs/apfsck {remote_root}/sysroot")

        # Pack & stream tools + manifest (few hundred KB)
        tools_tar = Path(td) / "tools.tar"
        subprocess.run([
            "tar", "-cf", str(tools_tar),
            "-C", str(REPO / "userland"),
            "tools/apfs/mkapfs.py",
            "tools/apfs/apfs.py",
            "tools/apfs/check-image.py",
            "tools/apfs/fnvsum.c",
            "apfs-work/apfs-tool",
            "apfs-work/fnvsum",
            "xnu-deps/build/apfsprogs/apfsck/apfsck",
        ], check=True)
        with tools_tar.open("rb") as tf:
            subprocess.run(
                ssh_base + [f"wsl -d Ubuntu-24.04 -u root -- tar -xf - -C {remote_root}"],
                stdin=tf, check=True,
            )
        with manifest_out.open("rb") as mf:
            subprocess.run(
                ssh_base + [f"wsl -d Ubuntu-24.04 -u root -- dd of={remote_root}/system-full-t119.manifest status=none"],
                stdin=mf, check=True,
            )

        # Stream sysroot via tar (or tar | zstd -1 -> tar --zstd) over single TCP stream (0 cmd.exe metacharacters)
        print("=== [4b/5] Streaming sysroot -> xiaoxin ===", flush=True)
        t_sync = time.monotonic()
        has_local_zstd = shutil.which("zstd") is not None
        if has_local_zstd:
            p_tar = subprocess.Popen(["tar", "-cf", "-", "-C", str(sysroot), "."], stdout=subprocess.PIPE)
            p_zst = subprocess.Popen(["zstd", "-1", "-T4", "-q", "-c"], stdin=p_tar.stdout, stdout=subprocess.PIPE)
            p_tar.stdout.close()
            p_ssh = subprocess.Popen(
                ssh_base + [f"wsl -d Ubuntu-24.04 -u root -- tar --zstd -xf - -C {remote_root}/sysroot"],
                stdin=p_zst.stdout,
            )
            p_zst.stdout.close()
            assert p_ssh.wait() == 0, "Remote tar extract failed"
            assert p_zst.wait() == 0, "Local zstd failed"
            assert p_tar.wait() == 0, "Local tar failed"
        else:
            p_tar = subprocess.Popen(["tar", "-cf", "-", "-C", str(sysroot), "."], stdout=subprocess.PIPE)
            p_ssh = subprocess.Popen(
                ssh_base + [f"wsl -d Ubuntu-24.04 -u root -- tar -xf - -C {remote_root}/sysroot"],
                stdin=p_tar.stdout,
            )
            p_tar.stdout.close()
            assert p_ssh.wait() == 0, "Remote tar extract failed"
            assert p_tar.wait() == 0, "Local tar failed"
        print(f"  sysroot streamed to xiaoxin in {time.monotonic() - t_sync:.1f}s (zstd={has_local_zstd})", flush=True)

        # Build APFS-z on xiaoxin using 12-worker BoundedPool + run apfsck -cw + check-image.py + spot checks
        print(f"=== [4c/5] Running mkapfs.py -z (workers={workers}) + apfsck -cw + apfs-tool on xiaoxin ===", flush=True)
        must_exist_json = json.dumps(list(FULL_ROOTFS_MUST_EXIST + FULL_OVERLAY_MUST_EXIST))
        must_absent_json = json.dumps(list(FULL_MUST_ABSENT))
        remote_driver = f"""
import hashlib, json, os, subprocess, sys, time
from pathlib import Path

ROOT = Path("{remote_root}")
SYSROOT = ROOT / "sysroot"
MANIFEST = ROOT / "system-full-t119.manifest"
OUT_APFS = ROOT / "system-full-t119.apfs"
MKAPFS = ROOT / "tools/apfs/mkapfs.py"
CHECK_PY = ROOT / "tools/apfs/check-image.py"
APFS_TOOL = ROOT / "apfs-work/apfs-tool"
MAX_BYTES = {MAX_SYSTEM_FULL_BYTES}
MUST_EXIST = {must_exist_json}
MUST_ABSENT = {must_absent_json}

wrapper = {json.dumps(_bounded_mkapfs_wrapper(workers, workers * 2))}
t0 = time.monotonic()
subprocess.run([
    sys.executable, "-c", wrapper,
    str(MKAPFS), "-z", "-o", str(OUT_APFS),
    f"System={{SYSROOT}},manifest={{MANIFEST}}",
], check=True)
sz = OUT_APFS.stat().st_size
print(f"[xiaoxin] mkapfs -z done in {{time.monotonic() - t0:.1f}}s: {{sz:,}} B ({{sz / (1024**3):.3f}} GiB)", flush=True)
assert sz % 4096 == 0, f"APFS size not 4K-aligned: {{sz}}"
assert sz < MAX_BYTES, f"APFS exceeds 13.80 GiB cap: {{sz}} >= {{MAX_BYTES}}"
with OUT_APFS.open("rb") as f:
    hdr = f.read(64)
assert hdr[32:36] == b"NXSB", f"Bad APFS magic: {{hdr[32:36]!r}}"

t1 = time.monotonic()
subprocess.run([
    sys.executable, str(CHECK_PY),
    str(OUT_APFS),
    f"System={{SYSROOT}},manifest={{MANIFEST}}",
], check=True)
print(f"[xiaoxin] check-image.py (apfsck -cw + apfs-tool full readback) PASS in {{time.monotonic() - t1:.1f}}s", flush=True)

for p in MUST_EXIST:
    r = subprocess.run([str(APFS_TOOL), "stat", str(OUT_APFS), p], capture_output=True, text=True)
    assert r.returncode == 0, f"apfs-tool stat FAILED for {{p}}: {{r.stderr}}"
for p in MUST_ABSENT:
    r = subprocess.run([str(APFS_TOOL), "stat", str(OUT_APFS), p], capture_output=True, text=True)
    assert r.returncode != 0, f"Unexpected forbidden path in APFS: {{p}}"
print(f"[xiaoxin] apfs-tool spot checks PASS ({{len(MUST_EXIST)}} exist, {{len(MUST_ABSENT)}} absent)", flush=True)

h = hashlib.sha256()
with OUT_APFS.open("rb") as f:
    for chunk in iter(lambda: f.read(8 << 20), b""):
        h.update(chunk)
digest = h.hexdigest()
(ROOT / "result.json").write_text(json.dumps({{"size": sz, "sha256": digest}}))
print(f"[xiaoxin] APFS_SHA256={{digest}} SIZE={{sz}}", flush=True)
"""
        xrun(f"set -euo pipefail; cat > {remote_root}/run_build.py << 'PYEOF'\n{remote_driver}\nPYEOF\npython3 {remote_root}/run_build.py")

        res_raw = xrun(f"cat {remote_root}/result.json", capture=True).stdout.decode("utf-8")
        res_info = json.loads(res_raw)
        remote_size = int(res_info["size"])
        remote_sha = str(res_info["sha256"])

        print(f"=== [5/5] Streaming verified APFS ({remote_size / (1024**3):.3f} GiB) back from xiaoxin -> {out_apfs} ===", flush=True)
        t_pull = time.monotonic()
        out_apfs.parent.mkdir(parents=True, exist_ok=True)
        tmp_out = out_apfs.with_suffix(".apfs.part")
        p_pull = subprocess.Popen(
            ssh_base + [f"wsl -d Ubuntu-24.04 -u root -- cat {remote_root}/system-full-t119.apfs"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        h = hashlib.sha256()
        got = 0
        with tmp_out.open("wb") as dst:
            while True:
                buf = p_pull.stdout.read(8 << 20)
                if not buf:
                    break
                dst.write(buf)
                h.update(buf)
                got += len(buf)
        assert p_pull.wait() == 0, "Remote APFS pull failed"
        local_sha = h.hexdigest()
        assert got == remote_size, f"Pulled size mismatch: {got} != {remote_size}"
        assert local_sha == remote_sha, f"Pulled SHA-256 mismatch: {local_sha} != {remote_sha}"
        tmp_out.replace(out_apfs)
        print(f"  pulled & SHA-256 verified in {time.monotonic() - t_pull:.1f}s ({local_sha})", flush=True)

        # Clean remote staging directory to keep xiaoxin tidy
        xrun(f"rm -rf {remote_root}")
        return remote_size, remote_sha


def build_and_verify_local(sysroot: Path, manifest_out: Path, out_apfs: Path, workers: int = 3) -> Tuple[int, str]:
    tmp_apfs = WORK / "system-full-t119.apfs"
    for stale in (tmp_apfs, Path(str(tmp_apfs) + ".spool")):
        if stale.exists():
            stale.unlink()
    t0 = time.monotonic()
    subprocess.run([
        sys.executable, "-c", _bounded_mkapfs_wrapper(workers, workers * 2),
        str(MKAPFS), "-z", "-o", str(tmp_apfs),
        f"System={sysroot.resolve()},manifest={manifest_out.resolve()}",
    ], check=True)
    sz = tmp_apfs.stat().st_size
    print(f"  mkapfs -z finished in {time.monotonic() - t0:.1f}s: {sz / (1024**3):.3f} GiB ({sz:,} B)", flush=True)
    assert sz % 4096 == 0 and sz < MAX_SYSTEM_FULL_BYTES, f"Invalid APFS size: {sz}"

    subprocess.run([
        str(CHECK_IMAGE), str(tmp_apfs),
        f"System={sysroot.resolve()},manifest={manifest_out.resolve()}",
    ], check=True)
    for p in FULL_ROOTFS_MUST_EXIST + FULL_OVERLAY_MUST_EXIST:
        r = subprocess.run([str(APFS_TOOL), "stat", str(tmp_apfs), p], capture_output=True, text=True)
        assert r.returncode == 0, f"apfs-tool stat FAILED for {p}: {r.stderr}"
    for p in FULL_MUST_ABSENT:
        r = subprocess.run([str(APFS_TOOL), "stat", str(tmp_apfs), p], capture_output=True, text=True)
        assert r.returncode != 0, f"Unexpected forbidden path present: {p}"

    with tmp_apfs.open("rb") as f:
        assert f.read(64)[32:36] == b"NXSB"
    src_sha = sha256_file(tmp_apfs)
    out_apfs.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(tmp_apfs, out_apfs)
    dst_sha = sha256_file(out_apfs)
    assert dst_sha == src_sha
    tmp_apfs.unlink()
    return sz, dst_sha


def main() -> int:
    ap = argparse.ArgumentParser(description="Build near-full 23G90 system-full-t119.apfs (< 13.80 GiB).")
    ap.add_argument("--dry-run", action="store_true", help="Offline manifest & safety verification only.")
    ap.add_argument("--local", action="store_true", help="Run mkapfs.py -z locally instead of on xiaoxin.")
    ap.add_argument("--workers", type=int, default=12, help="Parallel zlib workers (default 12 on xiaoxin, 3 local).")
    ap.add_argument("--out-dir", type=Path, default=OUT_DIR, help="Output directory for system-full-t119.apfs.")
    args = ap.parse_args()

    t_start = time.monotonic()
    mode_tag = "DRY-RUN" if args.dry_run else "1/5"
    print(f"=== [{mode_tag}] Planning near-full 23G90 system-full-t119.manifest ===", flush=True)
    plan = build_manifest_plan()

    chosen = plan["chosen"]
    meta = plan["meta"]
    source = plan["source"]
    ml_entries = plan["ml_entries"]
    ml_paths = plan["ml_paths"]
    delta_files = plan["delta_files"]
    delta_links = plan["delta_links"]
    delta_dirs = plan["delta_dirs"]
    dropped_stats = plan["dropped_stats"]

    print(
        f"  manifest entries: {len(plan['base_paths']):,} (base) / {len(plan['prev_zh_paths']):,} (t114-zh) -> "
        f"{len(chosen):,} (+{len(chosen) - len(plan['prev_zh_paths']):,}, pruned_legacy_hwx={plan['pruned_prev_hwx']})",
        flush=True,
    )
    print(
        f"  rootfs regular files: {plan['total_reg']:,} ({plan['total_reg_bytes'] / (1024**3):.3f} GiB uncompressed), "
        f"delta_files={len(delta_files):,} ({plan['delta_bytes'] / (1024**3):.3f} GiB, "
        f"reusable_from_zh={plan['reusable_prev_delta']:,}), delta_links={len(delta_links):,}, delta_dirs={len(delta_dirs):,}",
        flush=True,
    )
    tot_drop_b = 0
    for cat, (cnt, sz) in sorted(dropped_stats.items()):
        tot_drop_b += sz
        print(f"    dropped [{cat:24s}]: {cnt:6d} files  {sz / (1024**2):8.2f} MiB", flush=True)
    print(f"    TOTAL BLACKLISTED:              {tot_drop_b / (1024**2):8.2f} MiB ({tot_drop_b / (1024**3):.3f} GiB)", flush=True)

    if args.dry_run:
        print(
            f"DRY_RUN_OK elapsed={time.monotonic() - t_start:.1f}s "
            f"(strict superset of system.manifest & system-zh.manifest; "
            f"verified {len(FULL_ROOTFS_MUST_EXIST)} must_exist & {len(FULL_MUST_ABSENT)} must_absent; cap < 13.80 GiB)",
            flush=True,
        )
        return 0

    WORK.mkdir(parents=True, exist_ok=True)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    out_apfs = args.out_dir / "system-full-t119.apfs"

    manifest_out = WORK / "system-full-t119.manifest"
    with manifest_out.open("w", encoding="utf-8", newline="\n") as mf:
        for path in sorted(chosen):
            if path not in meta:
                continue
            mode, uid, gid, target, size = meta[path]
            mf.write(f"{mode:o}\t{uid}\t{gid}\t{path}\t{target if stat.S_ISLNK(mode) else ''}\n")

    # 2. Extract missing delta files from IPSW rootfs.dmg (reusing prev_delta_rootfs hard-links first!)
    print("=== [2/5] Extracting missing near-full 23G90 files from IPSW ===", flush=True)
    delta_dir = WORK / "delta_rootfs"
    delta_dir.mkdir(parents=True, exist_ok=True)
    to_extract: List[Tuple[str, str, int]] = []
    linked_from_prev = 0
    for src, dst, expected_sz in delta_files:
        fp = delta_dir / src
        if fp.is_file() and fp.stat().st_size == expected_sz:
            continue
        prev_fp = PREV_DELTA_ROOTFS / src
        if prev_fp.is_file() and prev_fp.stat().st_size == expected_sz:
            fp.parent.mkdir(parents=True, exist_ok=True)
            if fp.exists() or fp.is_symlink():
                fp.unlink()
            os.link(prev_fp, fp)
            linked_from_prev += 1
            continue
        to_extract.append((src, dst, expected_sz))

    print(f"  hard-linked {linked_from_prev:,} files from previous delta_rootfs; need {len(to_extract):,} from IPSW", flush=True)
    if to_extract:
        rootfs_dmg = WORK / "rootfs.dmg"
        decrypt_rootfs_dmg(rootfs_dmg)
        missing_bytes = sum(sz for _, _, sz in to_extract)
        t0 = time.monotonic()
        if len(to_extract) > 5000:
            # Single sequential 7z pass is dramatically faster than matching 160k @listfile patterns
            ext_all = WORK / "dmg_extract_tmp"
            if ext_all.exists():
                shutil.rmtree(ext_all)
            ext_all.mkdir(parents=True)
            print(
                f"  sequential 7z extract of rootfs.dmg -> selecting {len(to_extract):,} files "
                f"({missing_bytes / (1024**3):.3f} GiB)...",
                flush=True,
            )
            r = subprocess.run(
                ["7z", "x", "-y", f"-o{ext_all}", str(rootfs_dmg)],
                capture_output=True, text=True,
            )
            (WORK / "extract-delta.log").write_text(r.stdout + "\n" + r.stderr, encoding="utf-8")
            print(f"  7z sequential extract finished rc={r.returncode} in {time.monotonic() - t0:.1f}s", flush=True)

            t_link = time.monotonic()
            for src, _, _ in to_extract:
                src_fp = ext_all / src
                dst_fp = delta_dir / src
                if not src_fp.exists() and not src_fp.is_symlink():
                    continue
                dst_fp.parent.mkdir(parents=True, exist_ok=True)
                if dst_fp.exists() or dst_fp.is_symlink():
                    dst_fp.unlink()
                os.link(src_fp, dst_fp)
                # Preserve Apple decmpfs / ResourceFork sidecars for unzbm
                for sc in (":com.apple.decmpfs", ":com.apple.ResourceFork"):
                    sc_src = Path(str(src_fp) + sc)
                    if sc_src.is_file():
                        sc_dst = Path(str(dst_fp) + sc)
                        if sc_dst.exists():
                            sc_dst.unlink()
                        os.link(sc_src, sc_dst)
            print(f"  hard-linked {len(to_extract):,} delta files in {time.monotonic() - t_link:.1f}s; cleaning extract tmp", flush=True)
            shutil.rmtree(ext_all)
        else:
            missing_list = WORK / "delta_missing.files"
            missing_list.write_text("\n".join(src for src, _, _ in to_extract) + "\n", encoding="utf-8")
            print(f"  extracting {len(to_extract):,} files ({missing_bytes / (1024**3):.3f} GiB) via 7z...", flush=True)
            r = subprocess.run(
                ["7z", "x", "-y", f"-o{delta_dir}", str(rootfs_dmg), f"@{missing_list}"],
                capture_output=True, text=True,
            )
            (WORK / "extract-delta.log").write_text(r.stdout + "\n" + r.stderr, encoding="utf-8")
            print(f"  7z finished rc={r.returncode} in {time.monotonic() - t0:.1f}s", flush=True)

        unzbm_all(delta_dir)

        missing = []
        wrong_sz = []
        for src, _, expected_sz in delta_files:
            fp = delta_dir / src
            if not fp.is_file():
                missing.append(src)
            elif fp.stat().st_size != expected_sz:
                wrong_sz.append((src, fp.stat().st_size, expected_sz))
        assert not missing, f"Missing {len(missing)} extracted delta files: {missing[:10]}"
        assert not wrong_sz, f"Size mismatch on {len(wrong_sz)} delta files: {wrong_sz[:10]}"
        rootfs_dmg.unlink(missing_ok=True)
        print(f"  verified all {len(delta_files):,} delta files, removed temp rootfs.dmg", flush=True)

    # 3. Assemble sysroot (hard-link clone + delta + overlays + 122 MTLB + /jb)
    print("=== [3/5] Assembling sysroot (hard-link clone + delta + overlays + 122 MTLB + /jb) ===", flush=True)
    sysroot = WORK / "sysroot"
    if sysroot.exists():
        shutil.rmtree(sysroot)
    subprocess.run(["cp", "-al", str(IOS / "rootfs"), str(sysroot)], check=True)

    for src, _, _ in delta_files:
        src_fp = delta_dir / src
        dst_fp = sysroot / src
        dst_fp.parent.mkdir(parents=True, exist_ok=True)
        if dst_fp.exists() or dst_fp.is_symlink():
            dst_fp.unlink()
        os.link(src_fp, dst_fp)

    # Exact baseline launchd/LaunchDaemons/LaunchAngels/xpc overlays
    for rel in (
        "System/Library/LaunchDaemons",
        "System/Library/NanoLaunchDaemons",
        "System/Library/LaunchAngels",
        "System/Library/xpc/launchd.plist",
    ):
        p = sysroot / rel
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        elif p.exists() or p.is_symlink():
            p.unlink()

    shutil.copytree(USERLAND / "root/LaunchDaemons", sysroot / "System/Library/LaunchDaemons")
    (sysroot / "redwood").mkdir(parents=True, exist_ok=True)
    (sysroot / "sbin").mkdir(parents=True, exist_ok=True)
    (sysroot / "System/Volumes/iOS").mkdir(parents=True, exist_ok=True)

    staged = sysroot / "private/var/staged_system_apps"
    if staged.is_dir():
        for app in staged.iterdir():
            dst = sysroot / "Applications" / app.name
            if dst.exists():
                shutil.rmtree(dst)
            shutil.move(str(app), str(dst))
        shutil.rmtree(sysroot / "private/var")

    for drel in delta_dirs:
        (sysroot / drel).mkdir(parents=True, exist_ok=True)

    # Materialize all newly restored symlinks from rootfs.slt (excluding LaunchDaemons/LaunchAngels overlays)
    skip_link_prefixes = (
        "System/Library/LaunchDaemons/",
        "System/Library/NanoLaunchDaemons/",
        "System/Library/LaunchAngels/",
        "System/Library/xpc/launchd.plist",
    )
    created_links = 0
    for lrel, ltarget in delta_links:
        if lrel.startswith(skip_link_prefixes):
            continue
        dst_l = sysroot / lrel
        dst_l.parent.mkdir(parents=True, exist_ok=True)
        if dst_l.exists() or dst_l.is_symlink():
            continue
        dst_l.symlink_to(ltarget)
        created_links += 1
    if created_links:
        print(f"  materialized {created_links:,} newly restored symlinks in sysroot", flush=True)

    # Ensure zero blacklisted Apple HW HALs / forbidden conflict files / firmware / leaked ANE .hwx exist in sysroot
    for fpath in list(FORBIDDEN_CONFLICT_EXACT) + list(FORBIDDEN_HARDWARE_HALS) + list(FORBIDDEN_FIRMWARE_DIRS):
        p = sysroot / fpath
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        elif p.exists() or p.is_symlink():
            p.unlink()
    pruned_sysroot_hwx = 0
    for rdir, _, files in os.walk(sysroot):
        for fn in files:
            if fn.lower().endswith(".hwx"):
                (Path(rdir) / fn).unlink()
                pruned_sysroot_hwx += 1
    if pruned_sysroot_hwx:
        print(f"  pruned {pruned_sysroot_hwx} legacy ANE .hwx files from base rootfs clone", flush=True)

    # stage0 as /sbin/launchd, original Apple launchd as /sbin/launchd.ios
    shutil.move(str(sysroot / "sbin/launchd"), str(sysroot / "sbin/launchd.ios"))
    shutil.copy2(USERLAND / "obj/stage0", sysroot / "sbin/launchd")

    tri_src = USERLAND / "obj/RedwoodTriangle.app"
    if tri_src.is_dir():
        tri_dst = sysroot / "Applications/RedwoodTriangle.app"
        if tri_dst.exists():
            shutil.rmtree(tri_dst)
        subprocess.run(["cp", "-a", str(tri_src), str(tri_dst)], check=True)

    # HAL audio driver symlink (coexists with stock BTAudioHALPlugin.driver) & Metal symlink
    hal_dir = sysroot / "System/Library/Audio/Plug-Ins/HAL"
    hal_dir.mkdir(parents=True, exist_ok=True)
    hal_link = hal_dir / "RedwoodAudio.driver"
    if hal_link.exists() or hal_link.is_symlink():
        hal_link.unlink()
    hal_link.symlink_to("/redwood/lib/RedwoodAudio.driver")

    ext_dir = sysroot / "System/Library/Extensions"
    ext_dir.mkdir(parents=True, exist_ok=True)
    metal_link = ext_dir / "RedwoodMetal.bundle"
    if metal_link.exists() or metal_link.is_symlink():
        metal_link.unlink()
    metal_link.symlink_to("/redwood/lib/RedwoodMetal.bundle")

    # Cryptexes, ExclaveOS & dyld_shared_cache
    crypt_dir = sysroot / "System/Cryptexes"
    crypt_dir.mkdir(parents=True, exist_ok=True)
    for cname in ("OS", "App"):
        cp_dst = crypt_dir / cname
        if cp_dst.is_symlink() or cp_dst.is_file():
            cp_dst.unlink()
        elif cp_dst.is_dir():
            shutil.rmtree(cp_dst)
    subprocess.run(["cp", "-al", str(IOS / "cryptex"), str(crypt_dir / "OS")], check=True)
    subprocess.run(["cp", "-al", str(IOS / "cryptex-app"), str(crypt_dir / "App")], check=True)

    exc_dir = sysroot / "private/preboot/Cryptexes/ExclaveOS"
    if exc_dir.is_symlink() or exc_dir.is_file():
        exc_dir.unlink()
    exc_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["cp", "-al", f"{IOS / 'exclave/root'}/.", str(exc_dir)], check=True)

    dyld_dst = crypt_dir / "OS/System/Library/Caches/com.apple.dyld"
    dyld_dst.mkdir(parents=True, exist_ok=True)
    dyld_cnt = 0
    for f in sorted(CACHE_DIR.glob("dyld_shared_cache_arm64e*")):
        if f.name.endswith(".symbols"):
            continue
        dst = dyld_dst / f.name
        if dst.exists() or dst.is_symlink():
            dst.unlink()
        os.link(f, dst)
        dyld_cnt += 1
    assert dyld_cnt >= 40, f"Unexpected dyld shared cache count: {dyld_cnt}"

    # Overlay 122 custom MTLB .metallibs (strictly AFTER IPSW delta so custom MTLBs always win) + /jb
    stage_into_sysroot(sysroot, ml_entries)
    for e in ml_entries:
        if e.kind == "reg":
            assert sha256_file(sysroot / e.dst_rel) == e.sha256, f"MTLB overlay SHA mismatch: {e.dst_rel}"
    jb_stage = stage_jb_into_sysroot(sysroot)
    print(
        f"  sysroot assembled (dyld={dyld_cnt}, custom_mtlb={len(ml_entries)} SHA-verified, "
        f"jb_apps={jb_stage['mirrored_apps']}, jb_bins={jb_stage['linked_bins']})",
        flush=True,
    )

    # 4 & 5. Build & verify APFS-z (prefer xiaoxin 16-core WSL2 unless --local)
    if args.local:
        sz, digest = build_and_verify_local(sysroot, manifest_out, out_apfs, workers=min(args.workers, 4))
    else:
        sz, digest = build_and_verify_remote_xiaoxin(sysroot, manifest_out, out_apfs, workers=args.workers)

    shutil.rmtree(sysroot)
    (args.out_dir / "system-full-t119.apfs.sha256").write_text(f"{digest}  system-full-t119.apfs\n", encoding="utf-8")
    print(
        f"SYSTEM_FULL_T119_BUILD_OK size={sz} ({sz / (1024**3):.3f} GiB / 13.800 GiB cap) "
        f"sha256={digest} elapsed={time.monotonic() - t_start:.1f}s",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
