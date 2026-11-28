#!/usr/bin/env python3
"""Safely flash the HKFONT01 CJK font bundle to unixnu @ 20 GiB on NX789J from Android slot _b.

Hard safety invariants:
  - Offline validation of HKFONT01 magic, version == 1, 1..8 entries, 4K offsets, full CRC32 per entry,
    and strict size < 1 GiB (strictly confined to [20 GiB, 21 GiB) inside 32 GiB unixnu).
  - Online checks: model == NX789J, slot == _b, unixnu == /dev/block/sda13 (32 GiB).
  - Never touches LUN 5 (sdf), Slot B, [0, 14 GiB) system, or [14, 19.5 GiB) live HFSX /private/var.
  - Snapshots Slot B & [14 GiB] HFSX before write, verifies full on-device readback SHA-256 at 20 GiB,
    and confirms Slot B & [14 GiB] remain 100% bit-identical after write.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import struct
import subprocess
import time
import zlib
from pathlib import Path
from typing import Dict, List, Optional

BLK = 4096
MIB = 1024 * 1024
GIB = 1024 * 1024 * 1024
UNIXNU_BYTES = 32 * GIB
HFS_VAR_OFF_MIB = 14 * 1024
HKFONT_OFF_MIB = 20 * 1024
MAX_HKFONT_BYTES = 1 * GIB


def resolve_serial(explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    env_serial = os.environ.get("ADB_SERIAL", "").strip()
    if env_serial:
        return env_serial
    out = subprocess.check_output(["adb", "devices"], text=True, timeout=30)
    devs = [
        line.strip().split()[0]
        for line in out.splitlines()[1:]
        if len(line.strip().split()) >= 2 and line.strip().split()[1] == "device"
    ]
    if len(devs) == 1:
        return devs[0]
    if not devs:
        raise RuntimeError("No authorized ADB device detected.")
    raise RuntimeError(f"Multiple ADB devices connected ({devs}); pass --serial <SERIAL>.")


def adb(serial: str, *args: str, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(["adb", "-s", serial, *args], capture_output=True, check=True, timeout=timeout)


def su(serial: str, cmd_str: str, *, timeout: int = 240) -> bytes:
    return adb(serial, "exec-out", "su -c " + shlex.quote(cmd_str), timeout=timeout).stdout


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_hkfont01(path: Path) -> Dict[str, object]:
    total = path.stat().st_size
    if total <= BLK or total >= MAX_HKFONT_BYTES:
        raise ValueError(f"Unexpected hkfont01 size: {total} B (must be (4 KiB, 1 GiB))")
    data_hdr = path.open("rb").read(BLK)
    magic = data_hdr[:8]
    version, count = struct.unpack_from("<II", data_hdr, 8)
    if magic != b"HKFONT01" or version != 1 or not (1 <= count <= 8):
        raise ValueError(f"Invalid HKFONT01 header: magic={magic!r} version={version} count={count}")

    entries: List[Dict[str, object]] = []
    with path.open("rb") as f:
        for i in range(count):
            off_in_hdr = 16 + i * 88
            raw_name, e_off, e_size, e_crc, _ = struct.unpack_from("<64sQQII", data_hdr, off_in_hdr)
            name = raw_name.split(b"\0", 1)[0].decode("utf-8", "strict")
            if not name or "/" in name or (e_off % BLK) != 0 or e_size == 0 or e_off + e_size > total:
                raise ValueError(f"Invalid entry #{i}: name={name!r} off={e_off} size={e_size}")
            f.seek(e_off)
            crc = 0
            rem = e_size
            while rem > 0:
                chunk = f.read(min(4 * MIB, rem))
                assert len(chunk) > 0
                crc = zlib.crc32(chunk, crc)
                rem -= len(chunk)
            crc &= 0xFFFFFFFF
            if crc != e_crc:
                raise ValueError(f"CRC32 mismatch for {name}: got {crc:08x}, want {e_crc:08x}")
            entries.append({"name": name, "offset": e_off, "size": e_size, "crc32": f"{crc:08x}"})
    return {"bytes": total, "version": version, "count": count, "entries": entries}


def load_backup_b_hashes(backup_dir: Optional[Path]) -> Dict[str, str]:
    if not backup_dir:
        return {}
    manifest = backup_dir / "sha256sums.json"
    if manifest.is_file():
        data = json.loads(manifest.read_text(encoding="utf-8"))
        parts = data.get("partitions", {})
        if "boot_b" in parts and "vendor_boot_b" in parts:
            return {"boot_b": parts["boot_b"]["sha256"], "vendor_boot_b": parts["vendor_boot_b"]["sha256"]}
    res: Dict[str, str] = {}
    for name in ("boot_b", "vendor_boot_b"):
        p = backup_dir / f"{name}.img"
        if p.is_file():
            res[name] = sha256_file(p)
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description="Flash HKFONT01 CJK font bundle to unixnu @ 20 GiB on NX789J.")
    ap.add_argument("--image", type=Path, default=Path("./release/hkfont01.bin"), help="Path to hkfont01.bin")
    ap.add_argument("--sha256-file", type=Path, default=None, help="Optional .sha256 manifest")
    ap.add_argument("--backup-dir", type=Path, default=None, help="Optional backup dir to cross-check Slot B hashes")
    ap.add_argument("--serial", default=None, help="ADB device serial (default: auto-detect single device)")
    ap.add_argument("--dry-run", action="store_true", help="Offline validation only (no USB/ADB)")
    args = ap.parse_args()

    img = args.image.resolve()
    assert img.is_file(), f"Missing image: {img}"
    meta = validate_hkfont01(img)
    local_sha = sha256_file(img)

    sha_file = args.sha256_file or Path(str(img) + ".sha256")
    if sha_file.is_file():
        expected_sha = sha_file.read_text(encoding="utf-8").strip().split()[0].lower()
        assert local_sha == expected_sha, f"Local SHA-256 mismatch: {local_sha} != {expected_sha}"

    print(
        f"[precheck] {img.name} bytes={meta['bytes']:,} ({meta['bytes'] / MIB:.2f} MiB) "
        f"entries={meta['count']} sha256={local_sha}",
        flush=True,
    )
    for e in meta["entries"]:
        print(f"   - {e['name']} ({e['size']:,} B, crc32={e['crc32']})", flush=True)

    if args.dry_run:
        print(f"HKFONT01_DRY_RUN_OK bytes={meta['bytes']} sha256={local_sha}", flush=True)
        return 0

    serial = resolve_serial(args.serial)
    model = adb(serial, "shell", "getprop", "ro.product.model").stdout.decode().strip()
    slot = adb(serial, "shell", "getprop", "ro.boot.slot_suffix").stdout.decode().strip()
    comp = adb(serial, "shell", "getprop", "sys.boot_completed").stdout.decode().strip()
    assert model == "NX789J" and slot == "_b" and comp == "1", (model, slot, comp)

    real_unixnu = su(serial, "readlink -f /dev/block/by-name/unixnu").decode().strip()
    unixnu_size = int(su(serial, "blockdev --getsize64 /dev/block/by-name/unixnu").decode().strip())
    assert real_unixnu == "/dev/block/sda13", f"Unexpected unixnu node: {real_unixnu}"
    assert unixnu_size == UNIXNU_BYTES, f"Unexpected unixnu size: {unixnu_size}"

    b_before: Dict[str, str] = {}
    for line in su(serial, "sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b").decode().splitlines():
        digest, path = line.split()
        b_before[path.rsplit("/", 1)[-1]] = digest.lower()
    backup_b = load_backup_b_hashes(args.backup_dir)
    for name, want in backup_b.items():
        assert b_before[name] == want, f"Pre-write {name} mismatch vs backup: {b_before[name]} != {want}"

    hfs_before = su(
        serial, f"dd if=/dev/block/by-name/unixnu bs={MIB} skip={HFS_VAR_OFF_MIB} count=1 status=none | sha256sum"
    ).decode().split()[0]

    total = int(meta["bytes"])
    t0 = time.monotonic()
    su(serial, "rm -rf /dev/nxlog-stage && mkdir -m 0777 /dev/nxlog-stage")
    try:
        remote = "/dev/nxlog-stage/hkfont01.bin"
        adb(serial, "push", str(img), remote, timeout=240)
        dev_sha = su(serial, f"sha256sum {remote}").decode().split()[0].lower()
        assert dev_sha == local_sha, f"Staged push SHA mismatch: {dev_sha} != {local_sha}"
        su(
            serial,
            f"dd if={remote} of=/dev/block/by-name/unixnu bs={MIB} seek={HKFONT_OFF_MIB} conv=notrunc,fsync status=none",
            timeout=240,
        )
        su(serial, "sync")
    finally:
        try:
            su(serial, "rm -rf /dev/nxlog-stage 2>/dev/null || true")
        except Exception:
            pass

    whole_mibs = total // MIB
    tail_bytes = total - whole_mibs * MIB
    if tail_bytes > 0:
        assert tail_bytes % BLK == 0
        rb_cmd = (
            f"(dd if=/dev/block/by-name/unixnu bs={MIB} skip={HKFONT_OFF_MIB} count={whole_mibs} status=none; "
            f"dd if=/dev/block/by-name/unixnu bs={BLK} skip={(HKFONT_OFF_MIB + whole_mibs) * (MIB // BLK)} count={tail_bytes // BLK} status=none) | sha256sum"
        )
    else:
        rb_cmd = f"dd if=/dev/block/by-name/unixnu bs={MIB} skip={HKFONT_OFF_MIB} count={whole_mibs} status=none | sha256sum"
    rb_sha = su(serial, rb_cmd, timeout=240).decode().strip().split()[0].lower()
    assert rb_sha == local_sha, f"Readback SHA mismatch at 20 GiB: {rb_sha} != {local_sha}"

    hfs_after = su(
        serial, f"dd if=/dev/block/by-name/unixnu bs={MIB} skip={HFS_VAR_OFF_MIB} count=1 status=none | sha256sum"
    ).decode().split()[0]
    assert hfs_after == hfs_before, f"[14 GiB] modified during HKFONT01 write: {hfs_before} -> {hfs_after}"

    for line in su(serial, "sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b").decode().splitlines():
        digest, path = line.split()
        name = path.rsplit("/", 1)[-1]
        assert b_before[name] == digest.lower(), f"Post-write {name} changed: {b_before[name]} -> {digest}"

    print(
        f"HKFONT01_FLASH_VERIFIED_OK bytes={total} sha256={rb_sha} hfs14G=INTACT slot_b=INTACT elapsed={time.monotonic() - t0:.1f}s",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
