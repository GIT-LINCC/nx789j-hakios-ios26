#!/usr/bin/env python3
"""Step 28C (trial-114): Migrate all 122 ramdisk .metallib entries into system-zh.apfs.

Why:
  - Previously, ramdisk (root-trial113.apfs = 70.76 MiB) carried:
      * 35 full framework overlays under /frameworks/ (934 files, 132.72 MiB raw:
        49 MTLB .metallib + 3 .metallib symlinks + 882 non-.metallib files already
        identically present in system-zh.apfs), bind-mounted over /System/Library/...
        by init_t106 -- which also SHADOWED 110 entries in system-zh.apfs (including
        all 53 CoreImage/*.scube 3D color LUTs and 20 zh_CN/zh-Hans.lproj dirs/files)!
      * 70 .metallib entries (67 REG + 3 LNK, 5.16 MiB raw) under /metallib-cache/.
  - Moving all 122 verified MTLB .metallib entries (116 REG + 6 LNK, 84.27 MiB raw ->
    ~24.06 MiB APFS-z) directly to their canonical /System/Library/... paths inside
    system-zh.apfs, deleting /frameworks/ from the ramdisk, and replacing /metallib-cache/
    with a zero-byte symlink /metallib-cache/System/Library -> /System/Library:
      1. Frees ~49.77 MiB inside vendor_boot.img (payload 95.87 MB -> ~43.68 MB,
         headroom jumps from 29 KiB to ~49.8 MiB!).
      2. Unshadows all 110 previously hidden system-zh.apfs entries (53 CoreImage/*.scube,
         20 Simplified Chinese lproj dirs/files, 37 Phase 2 P0 resources).
      3. Preserves 100% identical runtime paths for AdrenoMetal / CoreImage / QuartzCore /
         Camera / Metal (both direct /System/Library/... and NativeBridgeMetalFrontend.mm's
         /redwood/metallib-cache fallback & Cryptex prefix-strip fallback).
      4. Requires ZERO changes to userland/init.c (init_t106 already guards fw_binds[] with
         `if (stat(from, &fw_st) == 0)` and skips missing /frameworks/* silently).

Integration API:
  - build_system_zh_t93.py:
      from scripts.pack.metallib_migrate_t114 import (
          collect_migrated_metallibs,
          apply_to_system_zh_manifest,
          stage_into_sysroot,
          SPOT_CHECK_METALLIBS,
      )
  - pack_trial114.py:
      from scripts.pack.metallib_migrate_t114 import prune_ramdisk_metallibs
"""
import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_SOURCE_STAGE = Path("/root/hakios-nx789j/tmp_test/stage2_trial71_root")
DEFAULT_ZH_MANIFEST = Path("/root/hakios-nx789j/tmp_test/ios26pro_zh/system-zh.manifest")

# Exact 35 framework bind-mount directories matching userland/init.c fw_binds[]
FRAMEWORK_OVERLAY_MAP: Dict[str, str] = {
    "QuartzCore.framework": "System/Library/Frameworks/QuartzCore.framework",
    "MPSCore.framework": "System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSCore.framework",
    "MPSImage.framework": "System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSImage.framework",
    "MPSFunctions.framework": "System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSFunctions.framework",
    "MPSMatrix.framework": "System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSMatrix.framework",
    "MPSRayIntersector.framework": "System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSRayIntersector.framework",
    "SiriUICore.framework": "System/Library/PrivateFrameworks/SiriUICore.framework",
    "SiriSharedUI.framework": "System/Library/PrivateFrameworks/SiriSharedUI.framework",
    "CoreUI.framework": "System/Library/PrivateFrameworks/CoreUI.framework",
    "RenderBox.framework": "System/Library/PrivateFrameworks/RenderBox.framework",
    "CoreImage.framework": "System/Library/Frameworks/CoreImage.framework",
    "IconRendering.framework": "System/Library/PrivateFrameworks/IconRendering.framework",
    "ImageIO.framework": "System/Library/Frameworks/ImageIO.framework",
    "Metal.framework": "System/Library/Frameworks/Metal.framework",
    "VectorKit.framework": "System/Library/PrivateFrameworks/VectorKit.framework",
    "ClockKitUI.framework": "System/Library/PrivateFrameworks/ClockKitUI.framework",
    "PassKitUIFoundation.framework": "System/Library/PrivateFrameworks/PassKitUIFoundation.framework",
    "PhotosUIPrivate.framework": "System/Library/PrivateFrameworks/PhotosUIPrivate.framework",
    "ActivityRingsUI.framework": "System/Library/PrivateFrameworks/ActivityRingsUI.framework",
    "WatchFacesWallpaperSupport.framework": "System/Library/PrivateFrameworks/WatchFacesWallpaperSupport.framework",
    "LocalAuthenticationPrivateUI.framework": "System/Library/PrivateFrameworks/LocalAuthenticationPrivateUI.framework",
    "TextAnimationSupport.framework": "System/Library/PrivateFrameworks/TextAnimationSupport.framework",
    "TextInputUI.framework": "System/Library/PrivateFrameworks/TextInputUI.framework",
    "HealthExperienceUI.framework": "System/Library/PrivateFrameworks/HealthExperienceUI.framework",
    "HomeAccessoryControlUI.framework": "System/Library/PrivateFrameworks/HomeAccessoryControlUI.framework",
    "Charts.framework": "System/Library/Frameworks/Charts.framework",
    "Contacts.framework": "System/Library/Frameworks/Contacts.framework",
    "MediaCoreUI.framework": "System/Library/PrivateFrameworks/MediaCoreUI.framework",
    "MusicUI.framework": "System/Library/PrivateFrameworks/MusicUI.framework",
    "SetupAssistantSupportUI.framework": "System/Library/PrivateFrameworks/SetupAssistantSupportUI.framework",
    "VisualIntelligenceUI.framework": "System/Library/PrivateFrameworks/VisualIntelligenceUI.framework",
    "Tungsten.framework": "System/Library/PrivateFrameworks/Tungsten.framework",
    "StickerKit.framework": "System/Library/Frameworks/StickerKit.framework",
    "MetalFX.framework": "System/Library/Frameworks/MetalFX.framework",
    "VisionKitCore.framework": "System/Library/PrivateFrameworks/VisionKitCore.framework",
}

EXPECTED_FW_DIRS = 35
EXPECTED_REG_COUNT = 116
EXPECTED_LNK_COUNT = 6
EXPECTED_TOTAL_COUNT = EXPECTED_REG_COUNT + EXPECTED_LNK_COUNT  # 122

# Critical spot-checks for build_system_zh_t93.py Step [5/5] apfs-tool stat verification
SPOT_CHECK_METALLIBS: Tuple[str, ...] = (
    "/System/Library/Frameworks/QuartzCore.framework/default.metallib",
    "/System/Library/Frameworks/CoreImage.framework/ci_ubershader.metallib",
    "/System/Library/Frameworks/CoreImage.framework/ubershader_archive_bin.metallib",
    "/System/Library/Frameworks/Metal.framework/default.metallib",
    "/System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSCore.framework/default.metallib",
    "/System/Library/PrivateFrameworks/CoreUI.framework/default.metallib",
    "/System/Library/PrivateFrameworks/RenderBox.framework/default.metallib",
    "/System/Library/PrivateFrameworks/SiriUICore.framework/archive.metallib",
    "/System/Library/PrivateFrameworks/VectorKit.framework/metal_libraries/binary.metallib",
    "/System/Library/PrivateFrameworks/PhotosUICore.framework/default.metallib",
    "/System/Library/PrivateFrameworks/CameraUI.framework/ShutterLiquid.metallib",
    "/System/Library/PrivateFrameworks/CameraUI.framework/default.metallib",
    "/System/Library/PrivateFrameworks/CMCapture.framework/BWPreviewStitcherNodeCoreImageArchive_bin.metallib",
    "/System/Library/NanoTimeKit/FaceBundles/KaleidoscopeFaceBundle.bundle/default.metallib",
)


@dataclass(frozen=True)
class MetallibEntry:
    dst_rel: str        # Canonical path inside system-zh.apfs (no leading slash), e.g. System/Library/...
    kind: str           # "reg" or "lnk"
    src_path: str       # Absolute source path in source_stage (empty only in synthetic tests)
    link_target: str    # Symlink target if kind == "lnk", else ""
    size: int           # Byte size if kind == "reg", else 0
    sha256: str         # Hex SHA-256 if kind == "reg", else ""
    origin: str         # "frameworks" or "metallib-cache"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _validate_rel_path(rel: str) -> None:
    if not rel or rel.startswith("/") or ".." in rel.split("/"):
        raise ValueError(f"Unsafe relative metallib path: {rel!r}")
    if not rel.startswith("System/Library/"):
        raise ValueError(f"Migrated metallib path outside System/Library/: {rel!r}")
    if not rel.endswith(".metallib"):
        raise ValueError(f"Unexpected non-.metallib entry in migration set: {rel!r}")


def collect_migrated_metallibs(
    source_stage: Path = DEFAULT_SOURCE_STAGE,
    strict_counts: bool = True,
) -> List[MetallibEntry]:
    """Scan source_stage/{frameworks,metallib-cache} and return deterministic sorted MetallibEntry list.

    NOTE: We deliberately preserve the exact verified bytes from source_stage (e.g. stage2_trial71_root)
    rather than re-extracting from IPSW/metallib-cache, because 6 camera/UI/NanoTimeKit metallibs in
    metallib-cache were custom-unarchived into pure MTLB during trial-58..71.
    """
    fw_root = source_stage / "frameworks"
    mc_root = source_stage / "metallib-cache"
    if not fw_root.is_dir():
        raise FileNotFoundError(f"Missing frameworks directory in source stage: {fw_root}")
    if not mc_root.is_dir():
        raise FileNotFoundError(f"Missing metallib-cache directory in source stage: {mc_root}")

    actual_fw_dirs = sorted(p.name for p in fw_root.iterdir() if p.is_dir())
    unknown_fw = sorted(set(actual_fw_dirs) - set(FRAMEWORK_OVERLAY_MAP))
    if unknown_fw:
        raise ValueError(f"Unmapped framework overlay dirs in {fw_root}: {unknown_fw}")
    if strict_counts:
        missing_fw = sorted(set(FRAMEWORK_OVERLAY_MAP) - set(actual_fw_dirs))
        if missing_fw or len(actual_fw_dirs) != EXPECTED_FW_DIRS:
            raise ValueError(
                f"Expected {EXPECTED_FW_DIRS} framework dirs, got {len(actual_fw_dirs)} (missing={missing_fw})"
            )

    entries: Dict[str, MetallibEntry] = {}

    # 1. Collect all *.metallib (regular files & symlinks) from frameworks/
    for fw_name in actual_fw_dirs:
        sys_base = FRAMEWORK_OVERLAY_MAP[fw_name]
        fdir = fw_root / fw_name
        for rdir, _, files in os.walk(fdir):
            for fn in sorted(files):
                if not fn.endswith(".metallib"):
                    continue
                fp = Path(rdir) / fn
                sub = fp.relative_to(fdir).as_posix()
                dst_rel = f"{sys_base}/{sub}"
                _validate_rel_path(dst_rel)
                if dst_rel in entries:
                    raise ValueError(f"Duplicate metallib target path: {dst_rel}")
                if fp.is_symlink():
                    entries[dst_rel] = MetallibEntry(
                        dst_rel=dst_rel,
                        kind="lnk",
                        src_path=str(fp),
                        link_target=os.readlink(fp),
                        size=0,
                        sha256="",
                        origin="frameworks",
                    )
                else:
                    raw_head = fp.read_bytes()[:4]
                    if raw_head != b"MTLB":
                        raise ValueError(f"Non-MTLB metallib in frameworks/: {fp} (head={raw_head.hex()})")
                    sz = fp.stat().st_size
                    if sz <= 0:
                        raise ValueError(f"Zero-byte metallib: {fp}")
                    entries[dst_rel] = MetallibEntry(
                        dst_rel=dst_rel,
                        kind="reg",
                        src_path=str(fp),
                        link_target="",
                        size=sz,
                        sha256=_sha256_file(fp),
                        origin="frameworks",
                    )

    # 2. Collect all files & symlinks from metallib-cache/
    for rdir, _, files in os.walk(mc_root):
        for fn in sorted(files):
            fp = Path(rdir) / fn
            dst_rel = fp.relative_to(mc_root).as_posix()
            _validate_rel_path(dst_rel)
            if dst_rel in entries:
                raise ValueError(f"Overlap between frameworks/ and metallib-cache/: {dst_rel}")
            if fp.is_symlink():
                entries[dst_rel] = MetallibEntry(
                    dst_rel=dst_rel,
                    kind="lnk",
                    src_path=str(fp),
                    link_target=os.readlink(fp),
                    size=0,
                    sha256="",
                    origin="metallib-cache",
                )
            else:
                raw_head = fp.read_bytes()[:4]
                if raw_head != b"MTLB":
                    raise ValueError(f"Non-MTLB metallib in metallib-cache/: {fp} (head={raw_head.hex()})")
                sz = fp.stat().st_size
                if sz <= 0:
                    raise ValueError(f"Zero-byte metallib: {fp}")
                entries[dst_rel] = MetallibEntry(
                    dst_rel=dst_rel,
                    kind="reg",
                    src_path=str(fp),
                    link_target="",
                    size=sz,
                    sha256=_sha256_file(fp),
                    origin="metallib-cache",
                )

    result = [entries[k] for k in sorted(entries)]

    # Verify every relative symlink points to a real regular entry in the migrated set
    reg_paths = {e.dst_rel for e in result if e.kind == "reg"}
    for e in result:
        if e.kind == "lnk":
            if os.path.isabs(e.link_target):
                raise ValueError(f"Unexpected absolute metallib symlink: {e.dst_rel} -> {e.link_target}")
            resolved = os.path.normpath(os.path.join(os.path.dirname(e.dst_rel), e.link_target)).replace("\\", "/")
            if resolved not in reg_paths:
                raise ValueError(f"Dangling metallib symlink: {e.dst_rel} -> {e.link_target} (resolved={resolved})")

    if strict_counts:
        n_reg = sum(1 for e in result if e.kind == "reg")
        n_lnk = sum(1 for e in result if e.kind == "lnk")
        if n_reg != EXPECTED_REG_COUNT or n_lnk != EXPECTED_LNK_COUNT:
            raise ValueError(
                f"Expected {EXPECTED_REG_COUNT} REG + {EXPECTED_LNK_COUNT} LNK = {EXPECTED_TOTAL_COUNT}, "
                f"got {n_reg} REG + {n_lnk} LNK = {len(result)}"
            )

    return result


def compute_migration_digest(entries: Sequence[MetallibEntry]) -> str:
    """Deterministic SHA-256 digest covering every migrated path, kind, size/target, and content hash."""
    h = hashlib.sha256()
    for e in sorted(entries, key=lambda x: x.dst_rel):
        line = f"{e.kind}\t{e.dst_rel}\t{e.size}\t{e.sha256 or e.link_target}\n"
        h.update(line.encode("utf-8"))
    return h.hexdigest()


def apply_to_system_zh_manifest(
    meta: Dict[str, Tuple[int, int, int, str, int]],
    chosen: Set[str],
    entries: Sequence[MetallibEntry],
) -> Dict[str, int]:
    """Merge migrated metallibs and any missing parent dirs into build_system_zh_t93.py's (meta, chosen).

    Must be called BEFORE `lost_prev = prev_zh_paths - chosen` and manifest emission so repeated
    runs of build_system_zh_t93.py remain 100% idempotent and `--dry-run` verifies every path.
    NOTE: Does NOT add to `delta_files` from IPSW rootfs.dmg; callers should skip entries whose
    path is in `{e.dst_rel for e in entries}` when computing IPSW delta extraction, and instead
    call `stage_into_sysroot(sysroot, entries)` during Step [3/5].
    """
    added_reg = 0
    added_lnk = 0
    added_dirs = 0
    raw_bytes = 0

    for e in entries:
        # Guard against overwriting any non-metallib or existing chosen IPSW regular file
        if e.dst_rel in chosen:
            existing = meta.get(e.dst_rel)
            if existing is None:
                raise ValueError(f"Path in chosen without meta: {e.dst_rel}")
            if stat.S_ISREG(existing[0]) and e.kind == "reg" and existing[4] == e.size:
                # Idempotent re-application on already-merged (meta, chosen)
                continue
            if stat.S_ISLNK(existing[0]) and e.kind == "lnk" and existing[3] == e.link_target:
                continue
            raise ValueError(f"Collision with existing system-zh.manifest entry: {e.dst_rel} ({existing})")

        if e.kind == "reg":
            meta[e.dst_rel] = (stat.S_IFREG | 0o644, 0, 0, "", e.size)
            added_reg += 1
            raw_bytes += e.size
        elif e.kind == "lnk":
            meta[e.dst_rel] = (stat.S_IFLNK | 0o755, 0, 0, e.link_target, 0)
            added_lnk += 1
        else:
            raise ValueError(f"Unknown entry kind: {e.kind!r}")
        chosen.add(e.dst_rel)

        # Ensure every ancestor directory exists in both meta & chosen
        cur = e.dst_rel
        while "/" in cur:
            cur = cur.rsplit("/", 1)[0]
            if cur not in meta:
                meta[cur] = (stat.S_IFDIR | 0o755, 0, 0, "", 0)
                added_dirs += 1
            chosen.add(cur)

    return {
        "added_reg": added_reg,
        "added_lnk": added_lnk,
        "added_dirs": added_dirs,
        "raw_bytes": raw_bytes,
    }


def stage_into_sysroot(sysroot: Path, entries: Sequence[MetallibEntry]) -> Dict[str, int]:
    """Install all migrated MTLB .metallib files and symlinks into sysroot at canonical /System/Library/..."""
    reg_staged = 0
    lnk_staged = 0
    bytes_staged = 0

    for e in entries:
        dst = sysroot / e.dst_rel
        # Create missing parent dirs with deterministic 0755 permissions
        cur = sysroot
        for part in Path(e.dst_rel).parts[:-1]:
            cur = cur / part
            if not cur.exists():
                cur.mkdir(exist_ok=True)
                os.chmod(cur, 0o755)
        if dst.exists() or dst.is_symlink():
            dst.unlink()
        if e.kind == "reg":
            src = Path(e.src_path)
            if not src.is_file():
                raise FileNotFoundError(f"Missing source metallib: {src}")
            try:
                os.link(src, dst)
            except OSError:
                shutil.copy2(src, dst)
            os.chmod(dst, 0o644)
            # Immediate readback guard: exact size and MTLB magic
            if dst.stat().st_size != e.size:
                raise RuntimeError(f"Size mismatch staging {dst}: {dst.stat().st_size} != {e.size}")
            if dst.read_bytes()[:4] != b"MTLB":
                raise RuntimeError(f"Magic mismatch staging {dst}")
            reg_staged += 1
            bytes_staged += e.size
        elif e.kind == "lnk":
            dst.symlink_to(e.link_target)
            if os.readlink(dst) != e.link_target:
                raise RuntimeError(f"Symlink target mismatch staging {dst}")
            lnk_staged += 1
        else:
            raise ValueError(f"Unknown entry kind: {e.kind!r}")

    return {
        "reg_staged": reg_staged,
        "lnk_staged": lnk_staged,
        "bytes_staged": bytes_staged,
    }


def prune_ramdisk_metallibs(stage_root: Path) -> Dict[str, int]:
    """Remove /frameworks/ and replace /metallib-cache/ with zero-byte redirect symlink in ramdisk stage.

    Result in ramdisk (stage_root):
      - /frameworks/ completely removed -> init_t106 skips all 35 fw_binds[] cleanly,
        unshadowing 110 system-zh.apfs entries (53 CoreImage/*.scube + 20 zh_CN/zh-Hans.lproj).
      - /metallib-cache/System/Library -> /System/Library symlink created (0 data blocks) so
        NativeBridgeMetalFrontend.mm's /redwood/metallib-cache fallback & Cryptex fallback
        resolve directly to the migrated MTLB files in system-zh.apfs.
    """
    removed_files = 0
    removed_bytes = 0

    for sub in ("frameworks", "metallib-cache"):
        target = stage_root / sub
        if target.is_symlink():
            target.unlink()
        elif target.is_dir():
            for rdir, _, files in os.walk(target):
                for fn in files:
                    fp = Path(rdir) / fn
                    removed_files += 1
                    if not fp.is_symlink():
                        removed_bytes += fp.stat().st_size
            shutil.rmtree(target)

    # Install zero-byte compatibility redirect: /redwood/metallib-cache/System/Library -> /System/Library
    mc_sys = stage_root / "metallib-cache" / "System"
    mc_sys.mkdir(parents=True, exist_ok=True)
    os.chmod(stage_root / "metallib-cache", 0o755)
    os.chmod(mc_sys, 0o755)
    mc_lib = mc_sys / "Library"
    if mc_lib.exists() or mc_lib.is_symlink():
        mc_lib.unlink()
    mc_lib.symlink_to("/System/Library")

    # Post-condition guards
    if (stage_root / "frameworks").exists() or (stage_root / "frameworks").is_symlink():
        raise RuntimeError(f"Failed to remove frameworks/ from {stage_root}")
    if not mc_lib.is_symlink() or os.readlink(mc_lib) != "/System/Library":
        raise RuntimeError(f"Failed to install metallib-cache/System/Library symlink in {stage_root}")
    leftover_ml = [
        p.relative_to(stage_root).as_posix()
        for p in stage_root.rglob("*.metallib")
        if p.is_file() or p.is_symlink()
    ]
    if leftover_ml:
        raise RuntimeError(f"Leftover .metallib entries still in ramdisk stage: {leftover_ml[:10]}")

    return {
        "removed_files": removed_files,
        "removed_bytes": removed_bytes,
    }


def audit_shadowed_entries(
    source_stage: Path = DEFAULT_SOURCE_STAGE,
    zh_manifest_path: Path = DEFAULT_ZH_MANIFEST,
) -> Dict[str, object]:
    """Compute exact entries in system-zh.manifest shadowed by ramdisk /frameworks/ bind mounts."""
    fw_root = source_stage / "frameworks"
    zh_paths: Set[str] = set()
    for ln in zh_manifest_path.read_text(errors="replace").splitlines():
        parts = ln.split("\t")
        if len(parts) >= 4:
            zh_paths.add(parts[3])

    shadowed: List[str] = []
    for sys_rel in sorted(zh_paths):
        for fw_name, sys_base in FRAMEWORK_OVERLAY_MAP.items():
            prefix = sys_base + "/"
            if sys_rel.startswith(prefix):
                sub = sys_rel[len(prefix):]
                cand = fw_root / fw_name / sub
                if not cand.exists() and not cand.is_symlink():
                    shadowed.append(sys_rel)
                break

    scubes = [p for p in shadowed if p.endswith(".scube")]
    zh_lproj = [p for p in shadowed if "zh_CN.lproj" in p or "zh-Hans.lproj" in p]
    return {
        "shadowed_total": len(shadowed),
        "shadowed_scubes": len(scubes),
        "shadowed_zh_lproj": len(zh_lproj),
        "sample_scubes": scubes[:5],
        "sample_zh_lproj": zh_lproj[:5],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Audit/inspect Step 28C ramdisk -> system-zh.apfs metallib migration.")
    ap.add_argument("--source-stage", type=Path, default=DEFAULT_SOURCE_STAGE)
    ap.add_argument("--zh-manifest", type=Path, default=DEFAULT_ZH_MANIFEST)
    ap.add_argument("--json-out", type=Path, default=None, help="Optional JSON inventory output path")
    args = ap.parse_args(argv)

    entries = collect_migrated_metallibs(args.source_stage, strict_counts=True)
    digest = compute_migration_digest(entries)
    n_reg = sum(1 for e in entries if e.kind == "reg")
    n_lnk = sum(1 for e in entries if e.kind == "lnk")
    raw_bytes = sum(e.size for e in entries)
    fw_cnt = sum(1 for e in entries if e.origin == "frameworks")
    mc_cnt = sum(1 for e in entries if e.origin == "metallib-cache")

    print(
        f"METALLIB_MIGRATE_T114_AUDIT entries={len(entries)} (reg={n_reg}, lnk={n_lnk}; "
        f"frameworks={fw_cnt}, metallib-cache={mc_cnt}) raw={raw_bytes:,} B ({raw_bytes/1048576:.2f} MiB) "
        f"digest={digest}"
    )
    if args.zh_manifest.is_file():
        sh = audit_shadowed_entries(args.source_stage, args.zh_manifest)
        print(
            f"UNSHADOWED_SYSTEM_ZH total={sh['shadowed_total']} "
            f"(CoreImage .scube={sh['shadowed_scubes']}, zh_CN/zh-Hans lproj={sh['shadowed_zh_lproj']})"
        )
    if args.json_out is not None:
        payload = {
            "digest": digest,
            "count": len(entries),
            "reg_count": n_reg,
            "lnk_count": n_lnk,
            "raw_bytes": raw_bytes,
            "entries": [asdict(e) for e in entries],
        }
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote JSON inventory -> {args.json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
