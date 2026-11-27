#!/usr/bin/env python3
"""Build system-zh.apfs for NX789J iOS 26 (trial-93 + Phase 2 P0 assets):
- Strictly preserves 100% of the working baseline system.manifest & overlays without touching read-only /root/hakios-nx789j/repo.
- Adds Simplified Chinese UI localization markers & resources ONLY (zh_CN.lproj, zh-Hans.lproj; NO zh_TW/zh_HK).
- Adds Simplified Chinese Pinyin/Mecabra dictionaries & tokenizer:
  * System/Library/LinguisticData/Info.plist + MecabraDictionaryRapidUpdates_Info.plist
  * System/Library/LinguisticData/RequiredAssets_zh.bundle/ (14.36 MB)
  * System/Library/LinguisticData/RequiredAssets_zh-Hans.bundle/ (71.37 MB)
  * System/Library/LinguisticData/en/ + Latn/ (0.72 MB)
  * usr/share/tokenizer/tokruleLE.data + usr/share/tokenizer/zh/Hans/ (5.34 MB)
  * Tiny missing kbd/Lexicon/ProofReader/CoreNLP .dat files (0.37 MB)
- Restores full iOS 26 ringtones & ToneLibrary alert tones (~51 MiB).
- Restores audited Phase 2 P0 software assets (1,084 files / ~254.05 MiB uncompressed):
  * P0-1: Missing framework UI/camera/chat/nav/photos .caf/.wav effects (17 files)
  * P0-2: Native AID8021 tunings excl. .weight.bin/.espresso.* + IRs/AID8021 + DialogueAnchorAnalyzer (663 files)
  * P0-3: LinguisticData RequiredAssets_{root,en}.bundle + ProofReader/DataDetectors-asia/ResponseKit/CoreNLP/ContentKit (140 files)
  * P0-4: 6 high-frequency Assets.car > 4 MiB + XPCServices/Support/Helpers .loctable/.car/.png + WeatherUI/egm96 (176 files)
  * P0-5: CoreImage + AppleCVAPhoto 59 .scube 3D color LUTs + System/Library/Photos/Resources excl. FlexAudio (88 files)
- Hard guards: NEVER restores PingFangUI.ttc (hvgl v3.1, handled by 20 GiB HKFONT01 VFS redirect),
  AppleSDGothicNeo.ttc, Apple hardware Audio HALs, CommCenter, Traditional Chinese lproj, AID8021 neural weights, or FlexAudio.
- Supports --dry-run for read-only manifest & delta verification without decrypting IPSW or building APFS.
"""
import argparse
import hashlib
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import time
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pack"))
from metallib_migrate_t114 import (  # noqa: E402
    SPOT_CHECK_METALLIBS,
    apply_to_system_zh_manifest,
    collect_migrated_metallibs,
    stage_into_sysroot,
)
from build_jb_t114 import JB_SPOT_CHECK_PATHS, stage_jb_into_sysroot  # noqa: E402
from build_location_t117 import LOCATION_T117_EXACT, LOCATION_T117_SPOT_CHECK_PATHS  # noqa: E402

BASE = Path("/root/hakios-nx789j")
REPO = BASE / "repo"
IOS = REPO / "ios26pro"
USERLAND = REPO / "userland/userland"
MKAPFS = REPO / "userland/tools/apfs/mkapfs.py"
CHECK_IMAGE = REPO / "userland/tools/apfs/check-image.sh"
APFS_TOOL = REPO / "userland/apfs-work/apfs-tool"
AEA_DECRYPT = BASE / "host-bin/aea_decrypt"
UNZBM = BASE / "host-bin/unzbm"
IPSW = Path("/mnt/l/hakios-artifacts/ipsw/iPhone18,1_26.6.2_23G90_Restore.ipsw")
ROOTFS_AEA = "094-95416-090.dmg.aea"
CACHE_DIR = IOS / "23G90__iPhone18,1"

WORK = BASE / "tmp_test/ios26pro_zh"
OUT_DIR = Path("/mnt/l/hakios-artifacts/nx789j/stage2/trial-93-input")
OUT_APFS = OUT_DIR / "system-zh.apfs"

# Same baseline rules as select-system.py, extended ONLY for Simplified Chinese UI + Pinyin keyboard
WHOLE = (
    "usr/libexec/", "usr/sbin/", "usr/bin/", "usr/lib/", "usr/share/",
    "sbin/", "bin/", "private/etc/", "System/Library/", "Applications/", "Library/",
)
SKIP_SYSTEM_LIBRARY = (
    "LinguisticData", "PreinstalledAssetsV2", "NanoTimeKit", "Audio",
    "Assistant", "AccessibilityBundles", "VideoProcessors", "ScreenReader",
    "Photos", "Carrier Bundles", "NanoPreferenceBundles", "ImagingNetworks",
    "ProductDocuments", "AppPlaceholders", "UserNotifications", "Caches",
)
FRAMEWORKS = ("System/Library/Frameworks/", "System/Library/PrivateFrameworks/")
SMALL = 4 << 20
SKIP_EXT = (
    ".weights", ".weights_nonane", ".metallib", ".mov", ".pcm", ".scnz",
    ".espresso.net", ".espresso.shape", ".caf", ".m4a", ".aiff", ".mp4",
    ".heic", ".wav", ".art", ".scube", ".ds", ".dat", ".bin",
)
DATA_FRAMEWORKS = tuple(
    f"System/Library/{name}.framework/"
    for name in ("PrivateFrameworks/TextInputUI", "PrivateFrameworks/CoreEmoji", "Frameworks/CFNetwork")
)
SKIP_APP_EXT = (".mov", ".mp4", ".m4a", ".caf", ".wav", ".heic", ".aiff", ".metallib", ".scnz", ".usdz")
MAX_ASSET_CATALOG = 4 << 20
MAX_FONT = 25 << 20
TRIMMED_FONTS = (
    "System/Library/Fonts/CoreAddition/AppleColorEmoji-160px.ttc",
    "System/Library/Fonts/LanguageSupport/PingFang.ttc",
)
MAX_STRING_TABLE = 16 << 20
STAGED_APPS = "private/var/staged_system_apps/"
ALL_PICTURES = ("System/Library/PrivateFrameworks/ProgressUI.framework/",)
BIG_CATALOGS = ("System/Library/PrivateFrameworks/SFSymbols.framework/",)
HEALTH = "System/Library/Health/"
SKIP_PREFIX = (
    "usr/share/tokenizer/", "usr/share/firmware/", "usr/share/mecabra/",
    "usr/standalone/", "Library/Audio/", "Library/Ringtones/",
    HEALTH + "Assets/FitnessUIAssets.bundle/",
) + tuple(f"System/Library/{name}/" for name in SKIP_SYSTEM_LIBRARY)
BIG_PROGRAM = 10 << 20
AUDIO = (
    "Library/Audio/Plug-Ins/", "Library/Audio/Tunings/D22/",
    "Library/Audio/Tunings/V53/", "Library/Audio/Tunings/Generic/",
    "System/Library/Audio/UISounds/",
)
SKIP_AUDIO = ("System/Library/Audio/UISounds/nano/",)

# Simplified Chinese ONLY (no zh_TW / zh_HK / zh-Hant)
KEEP_LANG = (
    "en", "Base", "English", "en_US", "en_GB",
    "zh_CN", "zh-Hans", "zh_Hans", "zh-Hans-CN", "zh_Hans_CN",
)

# Surgical Simplified Chinese Pinyin/Mecabra/Tokenizer allowlist
ZH_PINYIN_EXACT = {
    "System/Library/LinguisticData/Info.plist",
    "System/Library/LinguisticData/MecabraDictionaryRapidUpdates_Info.plist",
    "usr/share/tokenizer/tokruleLE.data",
    "System/Library/PrivateFrameworks/Lexicon.framework/al-lexicon.dat",
    "System/Library/PrivateFrameworks/Lexicon.framework/confusables.dat",
    "System/Library/PrivateFrameworks/Lexicon.framework/collator.dat",
    "System/Library/PrivateFrameworks/ProofReader.framework/gbindict.dat",
    "System/Library/PrivateFrameworks/CoreNLP.framework/word.dat",
    "System/Library/PrivateFrameworks/CoreNLP.framework/cj_vocab.dat",
    "System/Library/PrivateFrameworks/CoreNLP.framework/latin_vocab.dat",
}
ZH_PINYIN_PREFIXES = (
    "System/Library/LinguisticData/RequiredAssets_zh.bundle/",
    "System/Library/LinguisticData/RequiredAssets_zh-Hans.bundle/",
    "System/Library/LinguisticData/en/",
    "System/Library/LinguisticData/Latn/",
    "usr/share/tokenizer/zh/Hans/",
)

# Restore full iOS 26 ringtones & ToneLibrary alert tones (~51 MiB; previously stripped by SKIP_PREFIX/SKIP_EXT)
TONES_PREFIXES = (
    "Library/Ringtones/",
    "System/Library/PrivateFrameworks/ToneLibrary.framework/AlertTones/",
    "System/Library/PrivateFrameworks/ToneLibrary.framework/AlarmWakeUpRingtones/",
)

# Phase 2 P0 software assets allowlist (verified MECE audit #177/#181: 1,084 files / 254.05 MiB uncompressed)
P0_PREFIXES = (
    "System/Library/LinguisticData/RequiredAssets_root.bundle/",
    "System/Library/LinguisticData/RequiredAssets_en.bundle/",
    "Library/Audio/Tunings/AID8021/",
    "System/Library/Audio/Tunings/AID8021/",
    "System/Library/Audio/Tunings/IRs/AID8021/",
    "Library/Audio/Tunings/DialogueAnchorAnalyzer/",
    "System/Library/Photos/Resources/",
)
P0_EXACT = {
    # P0-4a: High-frequency system UI Assets.car > 4 MiB
    "System/Library/PrivateFrameworks/Settings/DisplayAndBrightnessSettings.framework/Assets.car",
    "System/Library/PrivateFrameworks/MapsUI.framework/Assets.car",
    "System/Library/PrivateFrameworks/ChatKit.framework/Assets.car",
    "System/Library/PrivateFrameworks/AuthKitUI.framework/Assets.car",
    "System/Library/PrivateFrameworks/HeadphoneConfigs.framework/Assets.car",
    "System/Library/PrivateFrameworks/FitnessUI.framework/Assets.car",
    # P0-4c: Weather/Astronomy earth textures & geoid altitude correction tables
    "System/Library/PrivateFrameworks/WeatherUI.framework/c4a-aegir.art",
    "System/Library/PrivateFrameworks/WeatherUI.framework/c4n-aegir.art",
    "System/Library/PrivateFrameworks/GeoServices.framework/egm96.bin",
    "System/Library/PrivateFrameworks/VectorKit.framework/egm96.bin",
    # P0-3b: English spellcheck, Asia DataDetectors, zh-Hans/en ResponseKit, NLP/Input/Spotlight/ContentKit
    "System/Library/PrivateFrameworks/ProofReader.framework/en.lproj/bindict.dat",
    "System/Library/PrivateFrameworks/ProofReader.framework/en.lproj/Dictionary.dat",
    "System/Library/PrivateFrameworks/ProofReader.framework/en_GB.lproj/bindict.dat",
    "System/Library/PrivateFrameworks/DataDetectorsCore.framework/com.apple.datadetectorscore.cache.full.asia.system",
    "System/Library/PrivateFrameworks/ResponseKit.framework/RK_Bundle/zh-Hans.lm/fst.dat",
    "System/Library/PrivateFrameworks/ResponseKit.framework/RK_Bundle/zh-Hans.lm/lexicon.dat",
    "System/Library/PrivateFrameworks/ResponseKit.framework/RK_Bundle/en.lm/unigrams.dat",
    "System/Library/PrivateFrameworks/ResponseKit.framework/RK_Bundle/en.lm/fst.dat",
    "System/Library/PrivateFrameworks/InputToolKit.framework/al-lexicon.dat",
    "System/Library/PrivateFrameworks/NLP.framework/roman-canonical.dat",
    "System/Library/PrivateFrameworks/SpotlightLinguistics.framework/en-filters.dat",
    "System/Library/PrivateFrameworks/TextComposer.framework/allowed_attributions.dat",
    "System/Library/PrivateFrameworks/TextComposer.framework/blocked_attributions.dat",
    "System/Library/PrivateFrameworks/ContentKit.framework/magic.mgc",
}
P0_AUDIO_FRAMEWORKS = (
    "System/Library/PrivateFrameworks/UIKitCore.framework/",
    "System/Library/PrivateFrameworks/CameraUI.framework/",
    "System/Library/PrivateFrameworks/ChatKit.framework/",
    "System/Library/PrivateFrameworks/Navigation.framework/",
    "System/Library/PrivateFrameworks/PhotosUICore.framework/",
)
P0_SCUBE_FRAMEWORKS = (
    "System/Library/Frameworks/CoreImage.framework/",
    "System/Library/PrivateFrameworks/AppleCVAPhoto.framework/",
)
P0_CORENLP_MARKERS = ("cj_quant", "latin_quant", "UniversalDependencies")

# Trial-113 (Step 22 BT Stage 3 + Step 31 Settings):
# - BT_T113_EXACT: @bt-lead #416 exact 9 files (11.80 MiB, incl. usr/sbin/bluetoothd)
# - SETTINGS_T113_PREFIXES: @cam-modes #427 System/Library/UserNotifications/ (29.88 MiB after KEEP_LANG)
BT_T113_EXACT = {
    "usr/sbin/bluetoothd",
    "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/616319aa31477bfe848e0c6be2396c7801c9a8b6.asset/Info.plist",
    "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/616319aa31477bfe848e0c6be2396c7801c9a8b6.asset/AssetData/MobileBluetoothConfig.plist",
    "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/6df6675e3dfe9f5158c27c1ebdbacee24a426365.asset/Info.plist",
    "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/6df6675e3dfe9f5158c27c1ebdbacee24a426365.asset/AssetData/device_workarounds.db",
    "System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Assets.car",
    "System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Info.plist",
    "System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/InfoPlist.loctable",
    "System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Localizable.loctable",
}
SETTINGS_T113_PREFIXES = (
    "System/Library/UserNotifications/",
)
MAX_SYSTEM_ZH_BYTES = int(5.8 * (1 << 30))  # Strict < 5.8 GiB cap (var_store starts at 6.0 GiB)


def in_p0_prefixes(path: str) -> bool:
    if not path.startswith(P0_PREFIXES):
        return False
    pl = path.lower()
    # Exclude neural audio weights/espresso models under AID8021 (P1-5c)
    if path.startswith(("Library/Audio/Tunings/AID8021/", "System/Library/Audio/Tunings/AID8021/")) and (
        pl.endswith(".weight.bin") or ".espresso." in pl
    ):
        return False
    # Exclude Photos Memories background audio library (P1-5h)
    if path.startswith("System/Library/Photos/Resources/FlexAudio/") or path == "System/Library/Photos/Resources/FlexAudio":
        return False
    return True


def parse_slt(listing: Path):
    entry = {}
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


def mode_bits(text: str):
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


def wanted_file(path: str, size: int) -> bool:
    # Surgical Pinyin, Simplified Chinese tokenizer & full ringtone/alert-tone allowlists
    if path in ZH_PINYIN_EXACT or path.startswith(ZH_PINYIN_PREFIXES) or path.startswith(TONES_PREFIXES):
        return True
    lproj = re.search(r"/([^/]+)\.lproj/", path)
    if lproj and lproj.group(1) not in KEEP_LANG:
        return False
    # Phase 2 P0 software assets allowlist (strictly after KEEP_LANG filter)
    if path in P0_EXACT or in_p0_prefixes(path):
        return True
    # Trial-113 BT Stage 3 (9 files) + Trial-117 Location Stage 2B (11 files) + Settings UserNotifications
    if path in BT_T113_EXACT or path in LOCATION_T117_EXACT or path.startswith(SETTINGS_T113_PREFIXES):
        return True
    if path.startswith(P0_AUDIO_FRAMEWORKS) and path.lower().endswith((".caf", ".wav")):
        return True
    if path.startswith(P0_SCUBE_FRAMEWORKS) and path.lower().endswith(".scube"):
        return True
    if path.startswith("System/Library/PrivateFrameworks/CoreNLP.framework/") and any(
        k in path for k in P0_CORENLP_MARKERS
    ):
        return True
    if path.startswith(AUDIO):
        return not path.startswith(SKIP_AUDIO) and ".espresso." not in path
    if path.startswith(SKIP_PREFIX):
        return False
    if path.startswith("System/Library/Fonts/"):
        return size <= MAX_FONT or path in TRIMMED_FONTS
    if path.startswith(ALL_PICTURES) and path.lower().endswith(".png"):
        return True
    if path.startswith(("usr/libexec/", "usr/sbin/")):
        return size <= BIG_PROGRAM
    if path.startswith(("Applications/", HEALTH)):
        return not path.lower().endswith(SKIP_APP_EXT) and ".mlmodelc/" not in path
    if path.startswith(FRAMEWORKS):
        if re.search(r"/(XPCServices|Support|Helpers)/", path):
            if path.startswith("System/Library/PrivateFrameworks/NanoTimeKit.framework/"):
                return size <= 32 << 20 and not path.lower().endswith((".png", ".car", ".loctable", ".caml"))
            return size <= 32 << 20 and not path.lower().endswith(".caml")
        if path.endswith(".car"):
            return size <= MAX_ASSET_CATALOG or path.startswith(BIG_CATALOGS)
        if path.endswith(".loctable"):
            return size <= MAX_STRING_TABLE
        if path.startswith(DATA_FRAMEWORKS) and path.lower().endswith((".dat", ".bin")):
            return size <= SMALL
        return size <= SMALL and not path.lower().endswith(SKIP_EXT) and ".mlmodelc/" not in path
    return path.startswith(WHOLE)


def decrypt_rootfs_dmg(dst_dmg: Path):
    if dst_dmg.is_file() and dst_dmg.stat().st_size > 1_000_000_000:
        print(f"[reuse] {dst_dmg} ({dst_dmg.stat().st_size} B)", flush=True)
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
        print(f"[copy-aea] streaming {ROOTFS_AEA} ({sz/1e9:.2f} GB) from IPSW -> local ext4 {local_aea}", flush=True)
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
        print(f"[copy-aea] done in {time.monotonic() - t0:.1f}s ({local_aea.stat().st_size/1e9:.2f} GB)", flush=True)

    print(f"[decrypt] local ext4 {local_aea} -> {dst_dmg}", flush=True)
    t0 = time.monotonic()
    subprocess.run([
        str(AEA_DECRYPT),
        "-i", str(local_aea),
        "--fcs-keys", str(IOS / "fcs-keys.json"),
        "-o", str(dst_dmg),
    ], check=True)
    local_aea.unlink(missing_ok=True)
    print(f"[decrypt] done in {time.monotonic() - t0:.1f}s ({dst_dmg.stat().st_size/1e9:.2f} GB), removed temp .aea", flush=True)


def unzbm_all(root_dir: Path):
    targets = []
    for p in root_dir.rglob("*:com.apple.decmpfs"):
        targets.append(str(p)[:-len(":com.apple.decmpfs")])
    if targets:
        print(f"[unzbm] expanding {len(targets)} compressed files in {root_dir}...", flush=True)
        for i in range(0, len(targets), 200):
            subprocess.run([str(UNZBM), *targets[i:i + 200]], check=True)
    left = list(root_dir.rglob("*:com.apple.*"))
    assert not left, f"{len(left)} files still have :com.apple.* attributes: {left[:5]}"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(4 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    parser = argparse.ArgumentParser(description="Build or dry-run verify system-zh.apfs with Phase 2 P0 assets.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Offline manifest & safety verification only (no writes to WORK/OUT_DIR, no IPSW decrypt, no mkapfs).",
    )
    args = parser.parse_args()

    t_start = time.monotonic()
    if not args.dry_run:
        WORK.mkdir(parents=True, exist_ok=True)
        OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Build system-zh.manifest from rootfs.slt & verify strict superset of baseline
    mode_tag = "DRY-RUN" if args.dry_run else "1/5"
    print(f"=== [{mode_tag}] Generating system-zh.manifest & delta file list ===", flush=True)
    base_manifest_lines = (IOS / "system.manifest").read_text(errors="replace").splitlines()
    base_paths = {ln.split("\t")[3] for ln in base_manifest_lines if len(ln.split("\t")) >= 4}

    prev_zh_manifest = WORK / "system-zh.manifest"
    prev_zh_paths = set()
    prev_zh_reg = set()
    if prev_zh_manifest.is_file():
        for ln in prev_zh_manifest.read_text(errors="replace").splitlines():
            parts = ln.split("\t")
            if len(parts) >= 4:
                prev_zh_paths.add(parts[3])
                if stat.S_ISREG(int(parts[0], 8)):
                    prev_zh_reg.add(parts[3])

    meta = {}
    source = {}
    for e in parse_slt(IOS / "rootfs.slt"):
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

    chosen = set()
    for path, (mode, uid, gid, target, size) in meta.items():
        if stat.S_ISREG(mode):
            keep = wanted_file(path, size)
        elif stat.S_ISLNK(mode):
            lproj = re.search(r"/([^/]+)\.lproj/", path)
            keep = (
                "/" not in path
                or (path.startswith(WHOLE) and not path.startswith(SKIP_PREFIX))
                or path.startswith(ZH_PINYIN_PREFIXES)
                or path.startswith(TONES_PREFIXES)
                or (in_p0_prefixes(path) and not (lproj and lproj.group(1) not in KEEP_LANG))
                or (path.startswith(SETTINGS_T113_PREFIXES) and not (lproj and lproj.group(1) not in KEEP_LANG))
            )
        else:
            lproj = re.search(r"/([^/]+)\.lproj$", path)
            keep = (
                "/" not in path
                or path in ("private/var", "private/tmp", "private/etc", "private/preboot", "private/xarts", "private")
                or (
                    bool(lproj)
                    and lproj.group(1) in KEEP_LANG
                    and (
                        (path.startswith(WHOLE) and not path.startswith(SKIP_PREFIX))
                        or (path.startswith(AUDIO) and not path.startswith(SKIP_AUDIO))
                        or in_p0_prefixes(path + "/")
                        or path.startswith(SETTINGS_T113_PREFIXES)
                    )
                )
            )
        if keep:
            chosen.add(path)

    for path in list(chosen):
        while "/" in path:
            path = path.rsplit("/", 1)[0]
            chosen.add(path)

    # Trial-114 Step 28C: migrate all 122 ramdisk .metallib entries into system-zh manifest
    ml_entries = collect_migrated_metallibs()
    apply_to_system_zh_manifest(meta, chosen, ml_entries)
    ml_paths = {e.dst_rel for e in ml_entries}

    lost = base_paths - chosen
    assert not lost, f"ERROR: baseline paths would be lost: {sorted(lost)[:10]}"
    if prev_zh_paths:
        lost_prev = prev_zh_paths - chosen
        assert not lost_prev, f"ERROR: existing system-zh.manifest paths would be lost: {sorted(lost_prev)[:10]}"

    # Hard safety guards: zero Traditional Chinese lproj, zero HKFONT01/CoreText conflict fonts,
    # zero Apple Audio HALs, zero AID8021 neural weights/espresso, zero Photos FlexAudio, zero CommCenter
    bad_hant = [p for p in chosen if re.search(r"/(zh_TW|zh_HK|zh-Hant|zh_Hant)\.lproj(?:/|$)", p)]
    assert not bad_hant, f"Unexpected Traditional Chinese lproj: {bad_hant[:5]}"
    forbidden_exact = (
        "System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/PingFangUI.ttc",
        "System/Library/Fonts/Core/AppleSDGothicNeo.ttc",
        "System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter",
    )
    bad_exact = [p for p in forbidden_exact if p in chosen]
    assert not bad_exact, f"Forbidden paths present: {bad_exact}"
    bad_hal = [p for p in chosen if p.startswith("System/Library/Audio/Plug-Ins/HAL/")]
    assert not bad_hal, f"Forbidden Apple Audio HAL paths present: {bad_hal[:5]}"
    bad_aid_ml = [
        p for p in chosen
        if p.startswith(("Library/Audio/Tunings/AID8021/", "System/Library/Audio/Tunings/AID8021/"))
        and (p.lower().endswith(".weight.bin") or ".espresso." in p.lower())
    ]
    assert not bad_aid_ml, f"Forbidden AID8021 neural weights/espresso present: {bad_aid_ml[:5]}"
    bad_flex = [p for p in chosen if p.startswith("System/Library/Photos/Resources/FlexAudio")]
    assert not bad_flex, f"Forbidden Photos FlexAudio present: {bad_flex[:5]}"

    # Shared Step 5 & --dry-run spot-check lists (single source of truth)
    rootfs_must_exist = [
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
        "/usr/share/tokenizer/tokruleLE.data",
        "/usr/share/tokenizer/zh/Hans/sys.dic",
        "/System/Library/PrivateFrameworks/Lexicon.framework/al-lexicon.dat",
        "/System/Library/PrivateFrameworks/CoreNLP.framework/cj_vocab.dat",
        "/Library/Ringtones/Hillside.m4r",
        "/Library/Ringtones/Reflected-EncoreRemix.m4r",
        "/Library/Ringtones/Seedling-EncoreInfinitum.m4r",
        "/System/Library/PrivateFrameworks/ToneLibrary.framework/AlertTones/EncoreInfinitum/Rebound-EncoreInfinitum.caf",
        "/System/Library/PrivateFrameworks/ToneLibrary.framework/AlertTones/Classic/Tri-Tone.m4r",
        "/System/Library/PrivateFrameworks/ToneLibrary.framework/AlertTones/Modern/Note.m4r",
        # Phase 2 P0 spot checks (17 items)
        "/System/Library/LinguisticData/RequiredAssets_root.bundle/AssetData/lid_han.dat",
        "/System/Library/LinguisticData/RequiredAssets_en.bundle/AssetData/en_US.lm/lm.dat",
        "/System/Library/PrivateFrameworks/ProofReader.framework/en.lproj/bindict.dat",
        "/System/Library/PrivateFrameworks/DataDetectorsCore.framework/com.apple.datadetectorscore.cache.full.asia.system",
        "/System/Library/PrivateFrameworks/ContentKit.framework/magic.mgc",
        "/System/Library/PrivateFrameworks/Settings/DisplayAndBrightnessSettings.framework/Assets.car",
        "/System/Library/PrivateFrameworks/MapsUI.framework/Assets.car",
        "/System/Library/PrivateFrameworks/ChatKit.framework/Assets.car",
        "/System/Library/PrivateFrameworks/WeatherUI.framework/c4a-aegir.art",
        "/System/Library/Frameworks/CoreImage.framework/CIPhotoEffect3DVivid.scube",
        "/System/Library/PrivateFrameworks/AppleCVAPhoto.framework/Resources/StudioV2.scube",
        "/System/Library/Photos/Resources/PXSharedLibrary.bundle/Assets.car",
        "/Library/Audio/Tunings/AID8021/VPVX/database.v1.0.bin",
        "/Library/Audio/Tunings/AID8021/VAD/bottom_mic_general.austrip",
        "/System/Library/Audio/Tunings/IRs/AID8021/XTCIR_default.ir",
        "/System/Library/PrivateFrameworks/UIKitCore.framework/key_press_click.caf",
        "/System/Library/PrivateFrameworks/CameraUI.framework/camera_timer_countdown.caf",
        # Trial-113 BT Stage 3 + Settings UserNotifications spot checks
        "/usr/sbin/bluetoothd",
        "/System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/616319aa31477bfe848e0c6be2396c7801c9a8b6.asset/AssetData/MobileBluetoothConfig.plist",
        "/System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/6df6675e3dfe9f5158c27c1ebdbacee24a426365.asset/AssetData/device_workarounds.db",
        "/System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Info.plist",
        "/sbin/launchd",
    ] + list(SPOT_CHECK_METALLIBS) + list(LOCATION_T117_SPOT_CHECK_PATHS)
    overlay_must_exist = [
        "/sbin/launchd.ios",
        "/System/Library/Extensions/RedwoodMetal.bundle",
        "/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
    ] + list(JB_SPOT_CHECK_PATHS)
    must_absent = [
        "/System/Library/CoreServices/SpringBoard.app/zh_TW.lproj",
        "/System/Library/CoreServices/SpringBoard.app/zh_HK.lproj",
        "/System/Library/LinguisticData/RequiredAssets_zh-Hant.bundle",
        "/System/Library/PrivateFrameworks/FontServices.framework/CorePrivate/PingFangUI.ttc",
        "/System/Library/Fonts/Core/AppleSDGothicNeo.ttc",
        "/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter",
        "/System/Library/Audio/Plug-Ins/HAL/AppleAOPAudioPlugin.driver",
        "/System/Library/Audio/Plug-Ins/HAL/BuiltinAudioPlugin.driver",
        "/Library/Audio/Tunings/AID8021/AU/weights/sc-vires-nnet-large.weight.bin",
        "/System/Library/Photos/Resources/FlexAudio",
    ]
    missing_chosen = [p for p in rootfs_must_exist if p.lstrip("/") not in chosen]
    assert not missing_chosen, f"rootfs_must_exist paths missing from chosen: {missing_chosen}"
    unexpected_chosen = [p for p in must_absent if p.lstrip("/") in chosen]
    assert not unexpected_chosen, f"must_absent paths unexpectedly in chosen: {unexpected_chosen}"

    manifest_out = WORK / "system-zh.manifest"
    delta_list = WORK / "delta.files"
    delta_files = []
    delta_bytes = 0
    delta_dirs = []
    p0_new_reg = []
    total_reg = 0
    total_reg_bytes = 0
    base_rootfs = IOS / "rootfs"

    for path in sorted(chosen):
        if path not in meta:
            continue
        mode, uid, gid, target, size = meta[path]
        if stat.S_ISREG(mode):
            total_reg += 1
            total_reg_bytes += size
            src_path = source.get(path, path)
            existing_file = base_rootfs / src_path
            if path not in ml_paths and not existing_file.is_file():
                delta_files.append((src_path, path, size))
                delta_bytes += size
            if prev_zh_reg and path not in prev_zh_reg:
                p0_new_reg.append((path, size))
        elif stat.S_ISDIR(mode):
            if path not in base_paths:
                delta_dirs.append(path)

    print(
        f"  manifest entries: {len(base_paths)} -> {len(chosen)} (+{len(chosen) - len(base_paths)}), "
        f"regular files={total_reg} ({total_reg_bytes / 1048576:.2f} MiB), "
        f"delta dirs={len(delta_dirs)}, delta files={len(delta_files)} ({delta_bytes / 1048576:.2f} MiB)",
        flush=True,
    )
    if prev_zh_reg:
        p0_bytes = sum(sz for _, sz in p0_new_reg)
        print(
            f"  vs existing system-zh.manifest ({len(prev_zh_paths)} entries / {len(prev_zh_reg)} reg): "
            f"+{len(chosen) - len(prev_zh_paths)} entries, +{len(p0_new_reg)} reg files (+{p0_bytes / 1048576:.2f} MiB, {p0_bytes} B)",
            flush=True,
        )

    if args.dry_run:
        print(
            f"DRY_RUN_OK elapsed={time.monotonic() - t_start:.1f}s "
            f"(strict superset of system.manifest & system-zh.manifest; "
            f"verified {len(rootfs_must_exist)} must_exist & {len(must_absent)} must_absent in chosen; no files written)",
            flush=True,
        )
        return

    with manifest_out.open("w") as mf:
        for path in sorted(chosen):
            if path not in meta:
                continue
            mode, uid, gid, target, size = meta[path]
            mf.write(f"{mode:o}\t{uid}\t{gid}\t{path}\t{target if stat.S_ISLNK(mode) else ''}\n")

    delta_list.write_text("\n".join(src for src, _, _ in delta_files) + "\n")

    # 2. Extract missing delta files from IPSW rootfs.dmg (incremental: keeps already verified files in delta_rootfs)
    print("=== [2/5] Extracting delta Simplified Chinese, Pinyin & Ringtone files from IPSW ===", flush=True)
    delta_dir = WORK / "delta_rootfs"
    done_delta = WORK / ".done_delta_v2"
    delta_dir.mkdir(parents=True, exist_ok=True)
    to_extract = []
    for src, dst, expected_sz in delta_files:
        fp = delta_dir / src
        if not fp.is_file() or fp.stat().st_size != expected_sz:
            to_extract.append((src, dst, expected_sz))

    if to_extract:
        rootfs_dmg = WORK / "rootfs.dmg"
        decrypt_rootfs_dmg(rootfs_dmg)
        missing_list = WORK / "delta_missing.files"
        missing_list.write_text("\n".join(src for src, _, _ in to_extract) + "\n")
        missing_bytes = sum(sz for _, _, sz in to_extract)
        print(f"  incrementally extracting {len(to_extract)} missing delta files ({missing_bytes / 1048576:.2f} MB)...", flush=True)
        t0 = time.monotonic()
        r = subprocess.run(
            ["7z", "x", "-y", f"-o{delta_dir}", str(rootfs_dmg), f"@{missing_list}"],
            capture_output=True, text=True,
        )
        (WORK / "extract-delta.log").write_text(r.stdout + "\n" + r.stderr)
        print(f"  7z finished rc={r.returncode} in {time.monotonic() - t0:.1f}s (LZBITMAP Unsupported Method warnings expected before unzbm)", flush=True)
        unzbm_all(delta_dir)
        # Verify EVERY delta file exists with exact expected size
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
        done_delta.write_text(f"files={len(delta_files)} bytes={delta_bytes}\n")
        # Immediately delete 5GB temp rootfs.dmg to save space
        rootfs_dmg.unlink(missing_ok=True)
        print(f"  verified all {len(delta_files)} delta files ({delta_bytes / 1048576:.2f} MB), cleaned temp rootfs.dmg", flush=True)
    else:
        print(f"  reusing verified delta_rootfs ({len(delta_files)} files, {delta_bytes / 1048576:.2f} MB)", flush=True)

    # 3. Assemble sysroot exactly matching userland/build.sh + delta files/dirs
    print("=== [3/5] Assembling sysroot (hard-link clone + delta + overlays) ===", flush=True)
    sysroot = WORK / "sysroot"
    if sysroot.exists():
        shutil.rmtree(sysroot)
    subprocess.run(["cp", "-al", str(base_rootfs), str(sysroot)], check=True)

    # Merge delta files into sysroot (before staged_system_apps move, matching build.sh)
    for src, dst_manifest, expected_sz in delta_files:
        src_fp = delta_dir / src
        dst_fp = sysroot / src
        dst_fp.parent.mkdir(parents=True, exist_ok=True)
        if dst_fp.exists() or dst_fp.is_symlink():
            dst_fp.unlink()
        os.link(src_fp, dst_fp)

    # Exact build.sh lines 978-1101 overlays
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

    # Create all delta directories (including empty zh_CN.lproj marker dirs, after staged apps moved)
    for drel in delta_dirs:
        (sysroot / drel).mkdir(parents=True, exist_ok=True)

    # stage0 as /sbin/launchd, original Apple launchd as /sbin/launchd.ios
    shutil.move(str(sysroot / "sbin/launchd"), str(sysroot / "sbin/launchd.ios"))
    shutil.copy2(USERLAND / "obj/stage0", sysroot / "sbin/launchd")

    # RedwoodTriangle.app
    tri_src = USERLAND / "obj/RedwoodTriangle.app"
    if tri_src.is_dir():
        tri_dst = sysroot / "Applications/RedwoodTriangle.app"
        if tri_dst.exists():
            shutil.rmtree(tri_dst)
        subprocess.run(["cp", "-a", str(tri_src), str(tri_dst)], check=True)

    # HAL audio driver & Metal plugin symlinks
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

    # Cryptexes & ExclaveOS & dyld shared cache
    crypt_dir = sysroot / "System/Cryptexes"
    crypt_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["cp", "-al", str(IOS / "cryptex"), str(crypt_dir / "OS")], check=True)
    subprocess.run(["cp", "-al", str(IOS / "cryptex-app"), str(crypt_dir / "App")], check=True)

    exc_dir = sysroot / "private/preboot/Cryptexes/ExclaveOS"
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
    # Trial-114 Step 28C (122 .metallib) + Step 32 (/jb + Sileo.app + /bin links)
    stage_into_sysroot(sysroot, ml_entries)
    jb_stage = stage_jb_into_sysroot(sysroot)
    print(
        f"  sysroot assembled (dyld files={dyld_cnt}, metallibs={len(ml_entries)}, "
        f"jb_apps={jb_stage['mirrored_apps']}, jb_bins={jb_stage['linked_bins']})",
        flush=True,
    )

    # 4. Build system-zh.apfs via mkapfs.py -z using bounded-memory worker wrapper (no edit to read-only mkapfs.py)
    print("=== [4/5] Building system-zh.apfs with mkapfs.py -z (bounded-memory pool) ===", flush=True)
    tmp_apfs = WORK / "system-zh.apfs"
    for stale in (tmp_apfs, Path(str(tmp_apfs) + ".spool")):
        if stale.exists():
            stale.unlink()
    t0 = time.monotonic()
    wrapper_code = r"""
import collections, concurrent.futures, runpy, sys

class BoundedPool:
    def __init__(self, max_workers=3):
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
    def map(self, fn, iterable, chunksize=1):
        it = iter(iterable)
        pending = collections.deque()
        limit = 6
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
    subprocess.run([
        sys.executable, "-c", wrapper_code,
        str(MKAPFS),
        "-z", "-o", str(tmp_apfs),
        f"System={sysroot.resolve()},manifest={manifest_out.resolve()}",
    ], check=True)
    print(f"  mkapfs finished in {time.monotonic() - t0:.1f}s: {tmp_apfs.stat().st_size / (1024**3):.3f} GiB ({tmp_apfs.stat().st_size} B)", flush=True)

    # 5. Verify with check-image.sh & apfs-tool spot checks
    print("=== [5/5] Verifying system-zh.apfs (check-image.sh + apfs-tool) ===", flush=True)
    subprocess.run([
        str(CHECK_IMAGE),
        str(tmp_apfs),
        f"System={sysroot.resolve()},manifest={manifest_out.resolve()}",
    ], check=True)

    must_exist = rootfs_must_exist + overlay_must_exist
    for p in must_exist:
        r = subprocess.run([str(APFS_TOOL), "stat", str(tmp_apfs), p], capture_output=True, text=True)
        assert r.returncode == 0, f"apfs-tool stat FAILED for {p}: {r.stderr}"
    for p in must_absent:
        r = subprocess.run([str(APFS_TOOL), "stat", str(tmp_apfs), p], capture_output=True, text=True)
        assert r.returncode != 0, f"Unexpected forbidden path present: {p}"

    # Verify APFS superblock magic NXSB at offset 32 & size < 5.8 GiB (strict guard below 6 GiB var_store & 20 GiB HKFONT01)
    with tmp_apfs.open("rb") as f:
        head = f.read(64)
    assert head[32:36] == b"NXSB", f"Bad APFS magic: {head[32:36]!r}"
    assert tmp_apfs.stat().st_size < MAX_SYSTEM_ZH_BYTES, (
        f"Image too big ({tmp_apfs.stat().st_size} B >= {MAX_SYSTEM_ZH_BYTES} B 5.8 GiB cap; var_store @ 6.0 GiB)!"
    )

    # Copy to L:\hakios-artifacts\nx789j\stage2\trial-93-input\system-zh.apfs & verify SHA-256
    src_sha = sha256_file(tmp_apfs)
    print(f"  Copying verified system-zh.apfs ({tmp_apfs.stat().st_size} B, sha256={src_sha}) -> {OUT_APFS}...", flush=True)
    shutil.copy2(tmp_apfs, OUT_APFS)
    dst_sha = sha256_file(OUT_APFS)
    assert dst_sha == src_sha, f"Copy SHA mismatch: {dst_sha} != {src_sha}"

    # Cleanup large intermediates (sysroot & local tmp_apfs copy; keep delta_rootfs & manifest for fast rebuild)
    shutil.rmtree(sysroot)
    tmp_apfs.unlink()

    (OUT_DIR / "system-zh.apfs.sha256").write_text(f"{dst_sha}  system-zh.apfs\n")
    print(
        f"SYSTEM_ZH_BUILD_OK size={OUT_APFS.stat().st_size} ({OUT_APFS.stat().st_size / (1024**3):.3f} GiB) "
        f"sha256={dst_sha} elapsed={time.monotonic() - t_start:.1f}s",
        flush=True,
    )


if __name__ == "__main__":
    main()
