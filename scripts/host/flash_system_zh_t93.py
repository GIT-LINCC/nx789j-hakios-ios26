#!/usr/bin/env python3
"""Safely stream system-zh.apfs to /dev/block/by-name/unixnu (offset 0) from Android slot _b:
- Verifies model NX789J, slot _b, boot_b/vendor_boot_b baseline hashes untouched.
- Verifies unixnu == /dev/block/sda13 (32 GiB) and HKFONT01 magic at 20 GiB BEFORE & AFTER write.
- Streams in 512 MiB tmpfs chunks (bs=4096 exact block alignment, conv=notrunc,fsync) with
  per-chunk SHA-256 verification and full on-device SHA-256 readback verification.
- Never touches Slot B, vbmeta, or offset >= 20 GiB (HKFONT01 CJK font bundle preserved intact).
"""
from __future__ import annotations

import hashlib
import shlex
import subprocess
import sys
import time
from pathlib import Path

SERIAL = "FY243261035B"
SYS_IMG = Path(r"L:\hakios-artifacts\nx789j\stage2\trial-93-input\system-zh.apfs")
SHA_FILE = Path(r"L:\hakios-artifacts\nx789j\stage2\trial-93-input\system-zh.apfs.sha256")
TMP_CHUNK = Path(r"L:\hakios-artifacts\nx789j\stage2\trial-93-input\_tmp_syszh_chunk.bin")
EXPECTED_B = {
    "boot_b": "0c17a73b0b4267d326de5123d1be0ed00c874a7c386ae3e9caf36f69d6f493da",
    "vendor_boot_b": "9e0c14b0446db42e7710b93eee881d9e2cc50aaa1a290f39566898ca4b9602b5",
}
BLK = 4096
CHUNK_BYTES = 512 * 1024 * 1024  # 512 MiB per tmpfs chunk (exact multiple of 4096)
HKFONT_OFF_MIB = 20480  # 20 GiB


def adb(*args, capture=True, timeout=180):
    return subprocess.run(["adb", "-s", SERIAL, *args], capture_output=capture, check=True, timeout=timeout)


def su(cmd_str, *, timeout=240) -> bytes:
    return adb("exec-out", "su -c " + shlex.quote(cmd_str), timeout=timeout).stdout


def main() -> int:
    assert SYS_IMG.is_file(), f"Missing {SYS_IMG}"
    assert SHA_FILE.is_file(), f"Missing {SHA_FILE}"
    expected_sha = SHA_FILE.read_text().strip().split()[0]
    total_bytes = SYS_IMG.stat().st_size
    assert total_bytes % BLK == 0, f"Image size {total_bytes} is not 4096-aligned"
    max_sys_bytes = int(5.8 * (1 << 30))
    assert total_bytes < max_sys_bytes, (
        f"Image size {total_bytes} exceeds 5.8 GiB safety cap (var_store @ 6 GiB, HKFONT01 @ 20 GiB)"
    )
    total_blks = total_bytes // BLK

    with SYS_IMG.open("rb") as f:
        head = f.read(64)
    assert head[32:36] == b"NXSB", f"Bad APFS magic: {head[32:36]!r}"

    print(f"1. Checking Android _b device state & unixnu partition ({total_bytes / (1024**3):.3f} GiB)...", flush=True)
    model = adb("shell", "getprop", "ro.product.model").stdout.decode().strip()
    slot = adb("shell", "getprop", "ro.boot.slot_suffix").stdout.decode().strip()
    comp = adb("shell", "getprop", "sys.boot_completed").stdout.decode().strip()
    assert model == "NX789J" and slot == "_b" and comp == "1", (model, slot, comp)

    real_unixnu = su("readlink -f /dev/block/by-name/unixnu").decode().strip()
    unixnu_size = int(su("blockdev --getsize64 /dev/block/by-name/unixnu").decode().strip())
    assert real_unixnu == "/dev/block/sda13", real_unixnu
    assert unixnu_size == 34359738368, unixnu_size
    assert su("stat -f -c %T /dev").decode().strip() == "tmpfs"

    print("2. Verifying Slot B hashes & HKFONT01 @ 20 GiB before write...", flush=True)
    for line in su("sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b").decode().splitlines():
        digest, path = line.split()
        name = path.rsplit("/", 1)[-1]
        assert EXPECTED_B[name] == digest, f"{name} mismatch: {digest}"

    hk_before = su(f"dd if=/dev/block/by-name/unixnu bs=1048576 skip={HKFONT_OFF_MIB} count=1 status=none | head -c 8")
    print(f"   HKFONT01 header before write: {hk_before!r}", flush=True)
    assert hk_before == b"HKFONT01", f"Unexpected header at 20 GiB before write: {hk_before!r}"
    vs0_before = su("dd if=/dev/block/by-name/unixnu bs=1048576 skip=6144 count=1 status=none | sha256sum").decode().split()[0]
    vs1_before = su("dd if=/dev/block/by-name/unixnu bs=1048576 skip=10240 count=1 status=none | sha256sum").decode().split()[0]
    print(f"   var_store headers before write: slot0={vs0_before[:16]} slot1={vs1_before[:16]}", flush=True)

    print("3. Streaming system-zh.apfs in 512 MiB chunks -> /dev/block/by-name/unixnu (offset 0, conv=notrunc,fsync)...", flush=True)
    t0 = time.monotonic()
    su("rm -rf /dev/nxlog-stage && mkdir -m 0777 /dev/nxlog-stage")
    try:
        full_hash = hashlib.sha256()
        offset = 0
        chunk_idx = 0
        with SYS_IMG.open("rb") as f:
            while offset < total_bytes:
                take = min(CHUNK_BYTES, total_bytes - offset)
                data = f.read(take)
                assert len(data) == take and take % BLK == 0
                full_hash.update(data)
                chunk_sha = hashlib.sha256(data).hexdigest()
                TMP_CHUNK.write_bytes(data)
                remote = "/dev/nxlog-stage/chunk.bin"
                adb("push", str(TMP_CHUNK), remote, timeout=240)
                dev_sha = su(f"sha256sum {remote}").decode().split()[0]
                assert dev_sha == chunk_sha, f"chunk {chunk_idx} push sha mismatch: {dev_sha} != {chunk_sha}"
                if offset % (1024 * 1024) == 0 and take % (1024 * 1024) == 0:
                    su(
                        f"dd if={remote} of=/dev/block/by-name/unixnu bs=1048576 seek={offset // (1024 * 1024)} count={take // (1024 * 1024)} conv=notrunc,fsync status=none",
                        timeout=240,
                    )
                else:
                    # Whole MiB prefix + 4K tail for the final non-MiB-aligned chunk
                    whole_mib = take // (1024 * 1024)
                    tail_bytes = take - whole_mib * (1024 * 1024)
                    if whole_mib > 0:
                        su(
                            f"dd if={remote} of=/dev/block/by-name/unixnu bs=1048576 seek={offset // (1024 * 1024)} count={whole_mib} conv=notrunc,fsync status=none",
                            timeout=240,
                        )
                    if tail_bytes > 0:
                        tail_off = offset + whole_mib * (1024 * 1024)
                        su(
                            f"dd if={remote} of=/dev/block/by-name/unixnu bs={BLK} skip={(whole_mib * 1024 * 1024) // BLK} seek={tail_off // BLK} count={tail_bytes // BLK} conv=notrunc,fsync status=none",
                            timeout=240,
                        )
                su(f"rm -f {remote}")
                offset += take
                chunk_idx += 1
                print(
                    f"   Chunk {chunk_idx}: wrote {take / (1024**2):.1f} MiB "
                    f"({offset / (1024**3):.2f}/{total_bytes / (1024**3):.2f} GiB), sha256={chunk_sha[:16]}...",
                    flush=True,
                )
        assert full_hash.hexdigest() == expected_sha, f"Local file changed during stream: {full_hash.hexdigest()} != {expected_sha}"
    finally:
        TMP_CHUNK.unlink(missing_ok=True)
        su("rmdir /dev/nxlog-stage 2>/dev/null || true")

    print("4. Full on-device readback SHA-256 verification + HKFONT01 @ 20 GiB + Slot B guard...", flush=True)
    su("sync")
    whole_mibs = total_bytes // (1024 * 1024)
    tail_blks = (total_bytes - whole_mibs * (1024 * 1024)) // BLK
    if tail_blks > 0:
        rb_cmd = (
            f"(dd if=/dev/block/by-name/unixnu bs=1048576 count={whole_mibs} status=none; "
            f"dd if=/dev/block/by-name/unixnu bs={BLK} skip={(whole_mibs * 1024 * 1024) // BLK} count={tail_blks} status=none) | sha256sum"
        )
    else:
        rb_cmd = f"dd if=/dev/block/by-name/unixnu bs=1048576 count={whole_mibs} status=none | sha256sum"
    rb_line = su(rb_cmd, timeout=420).decode().strip()
    rb_sha = rb_line.split()[0]
    print(f"   unixnu readback SHA-256: {rb_sha}", flush=True)
    assert rb_sha == expected_sha, f"READBACK MISMATCH: {rb_sha} != {expected_sha}"

    hk_after = su(f"dd if=/dev/block/by-name/unixnu bs=1048576 skip={HKFONT_OFF_MIB} count=1 status=none | head -c 8")
    assert hk_after == b"HKFONT01", f"HKFONT01 corrupted after write: {hk_after!r}"
    vs0_after = su("dd if=/dev/block/by-name/unixnu bs=1048576 skip=6144 count=1 status=none | sha256sum").decode().split()[0]
    vs1_after = su("dd if=/dev/block/by-name/unixnu bs=1048576 skip=10240 count=1 status=none | sha256sum").decode().split()[0]
    assert vs0_after == vs0_before and vs1_after == vs1_before, (
        f"var_store boundary modified! slot0={vs0_before}->{vs0_after} slot1={vs1_before}->{vs1_after}"
    )
    print(f"   var_store headers INTACT: slot0={vs0_after[:16]} slot1={vs1_after[:16]}", flush=True)

    for line in su("sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b").decode().splitlines():
        digest, path = line.split()
        name = path.rsplit("/", 1)[-1]
        assert EXPECTED_B[name] == digest, f"Post-write {name} mismatch: {digest}"

    print(
        f"SYSTEM_ZH_FLASH_VERIFIED_OK bytes={total_bytes} sha256={rb_sha} "
        f"hkfont01=INTACT elapsed={time.monotonic() - t0:.1f}s",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
