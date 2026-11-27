#!/usr/bin/env python3
"""Safely stream system-full-t119.apfs to /dev/block/by-name/unixnu (offset 0) from Android slot _b.

Milestone S3 (trial-119) hard safety invariants:
  1. Pre-write local validation:
     - Image exists, 4096-byte aligned, strictly < 13.80 GiB (leaves >= 204.8 MiB guard margin
       before the live HFSX+Journal /private/var volume at 14.00 GiB!).
     - APFS container superblock magic == b"NXSB" at offset 32 AND nx_block_size * nx_block_count
       equals file size and stays strictly < 13.80 GiB.
     - Local SHA-256 matches .sha256 manifest.
  2. Pre-write device validation (NEVER touches LUN 5 / sdf, Slot B, [14, 19.5 GiB) HFSX, [20 GiB] HKFONT01):
     - Model == NX789J, slot_suffix == _b, sys.boot_completed == 1.
     - readlink -f /dev/block/by-name/unixnu == /dev/block/sda13 (34,359,738,368 B = 32 GiB).
     - Slot B boot_b & vendor_boot_b SHA-256 match golden baselines.
     - [14 GiB] live HFSX+Journal volume header validated ('HX' v5 4096B journaled) + full 1 MiB
       SHA-256 snapshotted at both 14 GiB head and (19.5 GiB - 1 MiB) tail.
     - [20 GiB] HKFONT01 magic verified + full 1 MiB SHA-256 snapshotted.
  3. Chunked tmpfs streaming (512 MiB chunks, exact 4096-byte alignment, per-chunk SHA-256 before dd,
     strict per-chunk `offset + take <= MAX_SYSTEM_FULL_BYTES < 14 GiB` assertion).
  4. Post-write full verification:
     - Full on-device readback SHA-256 of [0, total_bytes) == expected SHA-256.
     - [14 GiB] HFSX volume header + (19.5 GiB - 1 MiB) tail 100% bit-identical to pre-write snapshot.
     - [20 GiB] HKFONT01 100% bit-identical to pre-write snapshot.
     - Slot B boot_b & vendor_boot_b 100% bit-identical to golden baselines.

Supports --dry-run for complete offline validation of image, APFS header, ceiling & chunk plan
without touching USB/ADB.
"""
from __future__ import annotations

import argparse
import hashlib
import shlex
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Tuple

SERIAL = "FY243261035B"
DEFAULT_IMG = Path(r"L:\hakios-artifacts\nx789j\stage2\trial-119-input\system-full-t119.apfs")
EXPECTED_B: Dict[str, str] = {
    "boot_b": "0c17a73b0b4267d326de5123d1be0ed00c874a7c386ae3e9caf36f69d6f493da",
    "vendor_boot_b": "9e0c14b0446db42e7710b93eee881d9e2cc50aaa1a290f39566898ca4b9602b5",
}

BLK = 4096
MIB = 1024 * 1024
GIB = 1024 * 1024 * 1024
CHUNK_BYTES = 512 * MIB                     # 512 MiB per tmpfs chunk (exact multiple of 4096)
MAX_SYSTEM_FULL_BYTES = int(13.80 * GIB)    # Strict < 13.80 GiB ceiling (14,817,637,171 B)
HFS_VAR_OFF_BYTES = 14 * GIB                # 14.00 GiB (15,032,385,536 B)
HFS_VAR_OFF_MIB = 14 * 1024                 # 14,336 MiB
HFS_VAR_TAIL_MIB = (19 * 1024 + 512) - 1    # 19,967 MiB (last 1 MiB inside [14, 19.5 GiB))
HKFONT_OFF_MIB = 20 * 1024                  # 20,480 MiB (20.00 GiB)
UNIXNU_BYTES = 32 * GIB                     # 34,359,738,368 B (sda13)


def validate_apfs_superblock_bytes(head64: bytes, file_bytes: int) -> Dict[str, int]:
    """Validate APFS NXSB superblock header, 4K alignment, and strict < 13.80 GiB ceiling."""
    if len(head64) < 64:
        raise ValueError(f"Header too short: {len(head64)} B")
    if file_bytes <= 0 or (file_bytes % BLK) != 0:
        raise ValueError(f"Image size {file_bytes} is not positive 4096-byte aligned")
    if file_bytes >= MAX_SYSTEM_FULL_BYTES:
        raise ValueError(
            f"Image size {file_bytes} ({file_bytes / GIB:.3f} GiB) >= 13.80 GiB safety cap "
            f"({MAX_SYSTEM_FULL_BYTES} B); live HFSX /private/var starts at 14.00 GiB!"
        )
    if head64[32:36] != b"NXSB":
        raise ValueError(f"Bad APFS magic at +32: {head64[32:36]!r}")
    nx_bsize = struct.unpack_from("<I", head64, 36)[0]
    nx_bcount = struct.unpack_from("<Q", head64, 40)[0]
    nx_bytes = nx_bsize * nx_bcount
    if nx_bsize != BLK or nx_bcount == 0:
        raise ValueError(f"Invalid APFS geometry: block_size={nx_bsize}, block_count={nx_bcount}")
    if nx_bytes != file_bytes:
        raise ValueError(f"APFS nx_size ({nx_bytes}) != file size ({file_bytes})")
    if nx_bytes >= MAX_SYSTEM_FULL_BYTES or nx_bytes >= HFS_VAR_OFF_BYTES:
        raise ValueError(f"APFS nx_size {nx_bytes} violates [0, 13.80 GiB) boundary")
    return {"block_size": nx_bsize, "block_count": nx_bcount, "nx_bytes": nx_bytes}


def validate_hfsx_superblock_bytes(blk0: bytes) -> Dict[str, int]:
    """Validate primary HFSPlusVolumeHeader at offset 1024 inside [14 GiB] block 0."""
    if len(blk0) < 1536:
        raise ValueError(f"HFSX header buffer too short: {len(blk0)} B")
    vh = blk0[1024:1536]
    sig, ver = struct.unpack_from(">HH", vh, 0)
    attr = struct.unpack_from(">I", vh, 4)[0]
    jinfo = struct.unpack_from(">I", vh, 12)[0]
    bsize = struct.unpack_from(">I", vh, 40)[0]
    total_blocks = struct.unpack_from(">I", vh, 44)[0]
    if sig != 0x4858 or ver != 5:
        raise ValueError(f"Not valid HFSX v5 header at 14 GiB: sig=0x{sig:04x}, ver={ver}")
    if bsize != 4096 or total_blocks == 0 or total_blocks > 1441792:
        raise ValueError(f"Unexpected HFSX geometry at 14 GiB: bsize={bsize}, blocks={total_blocks}")
    if (attr & 0x2000) == 0 or jinfo == 0 or jinfo >= total_blocks:
        raise ValueError(f"HFSX volume at 14 GiB not journaled: attr=0x{attr:08x}, jinfo={jinfo}")
    return {"sig": sig, "ver": ver, "bsize": bsize, "total_blocks": total_blocks, "jinfo": jinfo}


def build_chunk_plan(total_bytes: int, chunk_bytes: int = CHUNK_BYTES) -> List[Tuple[int, int]]:
    """Return deterministic [(offset, length), ...] plan strictly inside [0, 13.80 GiB) < 14 GiB."""
    if total_bytes <= 0 or (total_bytes % BLK) != 0:
        raise ValueError(f"Invalid total_bytes: {total_bytes}")
    if total_bytes >= MAX_SYSTEM_FULL_BYTES:
        raise ValueError(f"total_bytes {total_bytes} >= 13.80 GiB safety ceiling")
    if chunk_bytes <= 0 or (chunk_bytes % MIB) != 0:
        raise ValueError(f"chunk_bytes must be a positive MiB multiple: {chunk_bytes}")
    plan: List[Tuple[int, int]] = []
    off = 0
    while off < total_bytes:
        take = min(chunk_bytes, total_bytes - off)
        assert take % BLK == 0
        assert off + take <= total_bytes < MAX_SYSTEM_FULL_BYTES < HFS_VAR_OFF_BYTES
        plan.append((off, take))
        off += take
    return plan


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def adb(serial: str, *args: str, capture: bool = True, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(["adb", "-s", serial, *args], capture_output=capture, check=True, timeout=timeout)


def su(serial: str, cmd_str: str, *, timeout: int = 240) -> bytes:
    return adb(serial, "exec-out", "su -c " + shlex.quote(cmd_str), timeout=timeout).stdout


def main() -> int:
    ap = argparse.ArgumentParser(description="Safely stream system-full-t119.apfs (< 13.80 GiB) to unixnu[0..size).")
    ap.add_argument("--image", type=Path, default=DEFAULT_IMG, help="Path to system-full-t119.apfs")
    ap.add_argument("--sha256-file", type=Path, default=None, help="Path to .sha256 file (default: <image>.sha256)")
    ap.add_argument("--serial", default=SERIAL, help="Android ADB device serial")
    ap.add_argument("--dry-run", action="store_true", help="Offline local validation only (no USB/ADB)")
    ap.add_argument(
        "--allow-blank-hfs",
        action="store_true",
        help="Allow flashing even if [14 GiB] has not yet been formatted as HFSX (still verifies untouched SHA-256).",
    )
    args = ap.parse_args()

    sys_img = args.image
    sha_file = args.sha256_file or Path(str(sys_img) + ".sha256")
    tmp_chunk = sys_img.parent / "_tmp_sysfull_t119_chunk.bin"

    assert sys_img.is_file(), f"Missing image: {sys_img}"
    assert sha_file.is_file(), f"Missing SHA-256 manifest: {sha_file}"
    expected_sha = sha_file.read_text(encoding="utf-8").strip().split()[0].lower()
    assert len(expected_sha) == 64, f"Invalid SHA-256 in {sha_file}: {expected_sha!r}"

    total_bytes = sys_img.stat().st_size
    with sys_img.open("rb") as f:
        head64 = f.read(64)
    apfs_info = validate_apfs_superblock_bytes(head64, total_bytes)
    plan = build_chunk_plan(total_bytes)
    guard_mib = (HFS_VAR_OFF_BYTES - total_bytes) / MIB

    print(
        f"[precheck] image={sys_img.name} size={total_bytes:,} B ({total_bytes / GIB:.3f} GiB / 13.800 GiB cap), "
        f"guard_before_14GiB_HFSX={guard_mib:.1f} MiB, nx_blocks={apfs_info['block_count']:,}, chunks={len(plan)}",
        flush=True,
    )

    if args.dry_run:
        local_sha = sha256_file(sys_img)
        assert local_sha == expected_sha, f"Local SHA mismatch: {local_sha} != {expected_sha}"
        print(
            f"FLASH_DRY_RUN_OK bytes={total_bytes} sha256={local_sha} "
            f"chunks={len(plan)} guard_before_14GiB_MiB={guard_mib:.1f}",
            flush=True,
        )
        return 0

    print("1. Checking Android _b device state & /dev/block/sda13 (unixnu, 32 GiB)...", flush=True)
    model = adb(args.serial, "shell", "getprop", "ro.product.model").stdout.decode().strip()
    slot = adb(args.serial, "shell", "getprop", "ro.boot.slot_suffix").stdout.decode().strip()
    comp = adb(args.serial, "shell", "getprop", "sys.boot_completed").stdout.decode().strip()
    assert model == "NX789J" and slot == "_b" and comp == "1", (model, slot, comp)

    real_unixnu = su(args.serial, "readlink -f /dev/block/by-name/unixnu").decode().strip()
    unixnu_size = int(su(args.serial, "blockdev --getsize64 /dev/block/by-name/unixnu").decode().strip())
    assert real_unixnu == "/dev/block/sda13", f"Refusing unexpected unixnu node: {real_unixnu}"
    assert unixnu_size == UNIXNU_BYTES, f"Unexpected unixnu size: {unixnu_size}"
    assert su(args.serial, "stat -f -c %T /dev").decode().strip() == "tmpfs"

    print("2. Snapshotting Slot B, [14 GiB] HFSX /private/var & [20 GiB] HKFONT01 BEFORE write...", flush=True)
    for line in su(args.serial, "sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b").decode().splitlines():
        digest, path = line.split()
        name = path.rsplit("/", 1)[-1]
        assert EXPECTED_B[name] == digest, f"Pre-write {name} mismatch: {digest}"

    hfs_blk0 = su(args.serial, f"dd if=/dev/block/by-name/unixnu bs={BLK} skip={HFS_VAR_OFF_BYTES // BLK} count=1 status=none")
    if not args.allow_blank_hfs:
        hfs_meta = validate_hfsx_superblock_bytes(hfs_blk0)
        print(
            f"   [14 GiB] HFSX+Journal verified BEFORE write: sig=0x{hfs_meta['sig']:04x} v{hfs_meta['ver']} "
            f"blocks={hfs_meta['total_blocks']} jinfo={hfs_meta['jinfo']}",
            flush=True,
        )
    hfs_head_before = su(
        args.serial,
        f"dd if=/dev/block/by-name/unixnu bs={MIB} skip={HFS_VAR_OFF_MIB} count=1 status=none | sha256sum",
    ).decode().split()[0]
    hfs_tail_before = su(
        args.serial,
        f"dd if=/dev/block/by-name/unixnu bs={MIB} skip={HFS_VAR_TAIL_MIB} count=1 status=none | sha256sum",
    ).decode().split()[0]
    hk_magic_before = su(
        args.serial,
        f"dd if=/dev/block/by-name/unixnu bs={MIB} skip={HKFONT_OFF_MIB} count=1 status=none | head -c 8",
    )
    assert hk_magic_before == b"HKFONT01", f"Unexpected header at 20 GiB before write: {hk_magic_before!r}"
    hk_before = su(
        args.serial,
        f"dd if=/dev/block/by-name/unixnu bs={MIB} skip={HKFONT_OFF_MIB} count=1 status=none | sha256sum",
    ).decode().split()[0]
    print(
        f"   snapshots BEFORE write: hfs14G={hfs_head_before[:16]} hfs19.5G={hfs_tail_before[:16]} hk20G={hk_before[:16]}",
        flush=True,
    )

    print("3. Streaming system-full-t119.apfs in 512 MiB chunks -> unixnu[0..size) (strictly < 13.80 GiB)...", flush=True)
    t0 = time.monotonic()
    su(args.serial, "rm -rf /dev/nxlog-stage && mkdir -m 0777 /dev/nxlog-stage")
    try:
        full_hash = hashlib.sha256()
        with sys_img.open("rb") as f:
            for idx, (offset, take) in enumerate(plan, 1):
                assert offset + take <= MAX_SYSTEM_FULL_BYTES < HFS_VAR_OFF_BYTES
                data = f.read(take)
                assert len(data) == take and take % BLK == 0
                full_hash.update(data)
                chunk_sha = hashlib.sha256(data).hexdigest()
                tmp_chunk.write_bytes(data)
                remote = "/dev/nxlog-stage/chunk.bin"
                for attempt in range(1, 4):
                    try:
                        adb(args.serial, "push", str(tmp_chunk), remote, timeout=240)
                        dev_sha = su(args.serial, f"sha256sum {remote}").decode().split()[0]
                        if dev_sha == chunk_sha:
                            break
                        raise RuntimeError(f"chunk {idx} push SHA mismatch: {dev_sha} != {chunk_sha}")
                    except Exception as exc:
                        if attempt == 3:
                            raise
                        print(f"   Chunk {idx} push attempt {attempt} failed ({exc}); retrying after adb wait-for-device...", flush=True)
                        subprocess.run(["adb", "-s", args.serial, "wait-for-device"], timeout=60, check=False)
                        su(args.serial, "mkdir -p /dev/nxlog-stage && chmod 0777 /dev/nxlog-stage && rm -f /dev/nxlog-stage/chunk.bin")

                if offset % MIB == 0 and take % MIB == 0:
                    su(
                        args.serial,
                        f"dd if={remote} of=/dev/block/by-name/unixnu bs={MIB} seek={offset // MIB} count={take // MIB} conv=notrunc,fsync status=none",
                        timeout=240,
                    )
                else:
                    whole_mib = take // MIB
                    tail_bytes = take - whole_mib * MIB
                    if whole_mib > 0:
                        su(
                            args.serial,
                            f"dd if={remote} of=/dev/block/by-name/unixnu bs={MIB} seek={offset // MIB} count={whole_mib} conv=notrunc,fsync status=none",
                            timeout=240,
                        )
                    if tail_bytes > 0:
                        tail_off = offset + whole_mib * MIB
                        assert tail_off + tail_bytes < HFS_VAR_OFF_BYTES
                        su(
                            args.serial,
                            f"dd if={remote} of=/dev/block/by-name/unixnu bs={BLK} skip={(whole_mib * MIB) // BLK} seek={tail_off // BLK} count={tail_bytes // BLK} conv=notrunc,fsync status=none",
                            timeout=240,
                        )
                su(args.serial, f"rm -f {remote}")
                print(
                    f"   Chunk {idx:2d}/{len(plan)}: wrote {take / MIB:.1f} MiB "
                    f"({(offset + take) / GIB:.2f}/{total_bytes / GIB:.2f} GiB), sha256={chunk_sha[:16]}...",
                    flush=True,
                )
        assert full_hash.hexdigest() == expected_sha, f"Local file changed during stream: {full_hash.hexdigest()} != {expected_sha}"
    finally:
        tmp_chunk.unlink(missing_ok=True)
        try:
            su(args.serial, "rm -rf /dev/nxlog-stage 2>/dev/null || true")
        except Exception:
            pass

    print("4. Full on-device readback SHA-256 + [14 GiB] HFSX + [20 GiB] HKFONT01 + Slot B verification...", flush=True)
    su(args.serial, "sync")
    whole_mibs = total_bytes // MIB
    tail_blks = (total_bytes - whole_mibs * MIB) // BLK
    if tail_blks > 0:
        rb_cmd = (
            f"(dd if=/dev/block/by-name/unixnu bs={MIB} count={whole_mibs} status=none; "
            f"dd if=/dev/block/by-name/unixnu bs={BLK} skip={(whole_mibs * MIB) // BLK} count={tail_blks} status=none) | sha256sum"
        )
    else:
        rb_cmd = f"dd if=/dev/block/by-name/unixnu bs={MIB} count={whole_mibs} status=none | sha256sum"
    rb_sha = su(args.serial, rb_cmd, timeout=600).decode().strip().split()[0]
    print(f"   unixnu[0..{total_bytes}] readback SHA-256: {rb_sha}", flush=True)
    assert rb_sha == expected_sha, f"READBACK MISMATCH: {rb_sha} != {expected_sha}"

    hfs_head_after = su(
        args.serial,
        f"dd if=/dev/block/by-name/unixnu bs={MIB} skip={HFS_VAR_OFF_MIB} count=1 status=none | sha256sum",
    ).decode().split()[0]
    hfs_tail_after = su(
        args.serial,
        f"dd if=/dev/block/by-name/unixnu bs={MIB} skip={HFS_VAR_TAIL_MIB} count=1 status=none | sha256sum",
    ).decode().split()[0]
    hk_after = su(
        args.serial,
        f"dd if=/dev/block/by-name/unixnu bs={MIB} skip={HKFONT_OFF_MIB} count=1 status=none | sha256sum",
    ).decode().split()[0]
    assert hfs_head_after == hfs_head_before, f"[14 GiB] HFSX head modified! {hfs_head_before} -> {hfs_head_after}"
    assert hfs_tail_after == hfs_tail_before, f"[19.5 GiB] HFSX tail modified! {hfs_tail_before} -> {hfs_tail_after}"
    assert hk_after == hk_before, f"[20 GiB] HKFONT01 modified! {hk_before} -> {hk_after}"

    for line in su(args.serial, "sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b").decode().splitlines():
        digest, path = line.split()
        name = path.rsplit("/", 1)[-1]
        assert EXPECTED_B[name] == digest, f"Post-write {name} mismatch: {digest}"

    print(
        f"SYSTEM_FULL_T119_FLASH_VERIFIED_OK bytes={total_bytes} sha256={rb_sha} "
        f"hfs14G=INTACT hkfont01=INTACT slot_b=INTACT elapsed={time.monotonic() - t0:.1f}s",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
