#!/usr/bin/env python3
"""Binary-safe, cross-platform golden backup of NX789J Slot A & Slot B boot partitions.

Avoids Windows PowerShell stdout redirection encoding corruption (UTF-16LE / CRLF) by
streaming raw partition bytes directly via Python and verifying every saved image
against on-device `sha256sum`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

PARTITIONS = ("boot_a", "vendor_boot_a", "boot_b", "vendor_boot_b")
MIB = 1024 * 1024


def resolve_serial(explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    env_serial = os.environ.get("ADB_SERIAL", "").strip()
    if env_serial:
        return env_serial
    out = subprocess.check_output(["adb", "devices"], text=True, timeout=30)
    devs: List[str] = []
    for line in out.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1] == "device":
            devs.append(parts[0])
    if len(devs) == 1:
        return devs[0]
    if not devs:
        raise RuntimeError("No authorized ADB device detected. Connect NX789J in Android _b with USB debugging enabled.")
    raise RuntimeError(f"Multiple ADB devices connected ({devs}); pass --serial <SERIAL> or set ADB_SERIAL.")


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


def main() -> int:
    ap = argparse.ArgumentParser(description="Back up stock boot_{a,b} & vendor_boot_{a,b} on NX789J (Android _b).")
    ap.add_argument("--out", type=Path, default=Path("./work/backup"), help="Backup directory (default: ./work/backup)")
    ap.add_argument("--serial", default=None, help="ADB device serial (default: auto-detect single device)")
    ap.add_argument("--force", action="store_true", help="Overwrite existing backup files")
    args = ap.parse_args()

    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    existing = [p for p in PARTITIONS if (out_dir / f"{p}.img").exists()]
    if existing and not args.force:
        raise SystemExit(
            f"Refusing to overwrite existing backup files in {out_dir}: {existing}. "
            "Keep your original stock backup safe (or pass --force to overwrite)."
        )

    serial = resolve_serial(args.serial)
    model = adb(serial, "shell", "getprop", "ro.product.model").stdout.decode().strip()
    slot = adb(serial, "shell", "getprop", "ro.boot.slot_suffix").stdout.decode().strip()
    comp = adb(serial, "shell", "getprop", "sys.boot_completed").stdout.decode().strip()
    uid = su(serial, "id -u").decode().strip()
    assert model == "NX789J", f"Unexpected model: {model!r} (expected NX789J)"
    assert slot == "_b", f"Device must be booted into Android Slot B (_b), got {slot!r}"
    assert comp == "1", f"Android boot not completed: {comp!r}"
    assert uid == "0", f"Root check failed: uid={uid!r}"

    print(f"[backup] serial={serial} model={model} slot={slot} out={out_dir}", flush=True)
    manifest: Dict[str, Dict[str, object]] = {}

    for part in PARTITIONS:
        dev = f"/dev/block/by-name/{part}"
        expected_bytes = int(su(serial, f"blockdev --getsize64 {dev}").decode().strip())
        dev_sha = su(serial, f"sha256sum {dev}", timeout=180).decode().strip().split()[0].lower()
        dst = out_dir / f"{part}.img"
        print(f"  pulling {part} ({expected_bytes // MIB} MiB)...", flush=True)
        with dst.open("wb") as f:
            proc = subprocess.run(
                ["adb", "-s", serial, "exec-out", "su -c " + shlex.quote(f"dd if={dev} bs=1048576 status=none")],
                stdout=f,
                stderr=subprocess.PIPE,
                timeout=300,
                check=True,
            )
            _ = proc
        actual_bytes = dst.stat().st_size
        local_sha = sha256_file(dst)
        assert actual_bytes == expected_bytes, f"{part}: size mismatch {actual_bytes} != {expected_bytes}"
        assert local_sha == dev_sha, f"{part}: SHA-256 mismatch {local_sha} != {dev_sha}"
        manifest[part] = {"bytes": actual_bytes, "sha256": local_sha}
        print(f"  OK {part}.img bytes={actual_bytes} sha256={local_sha}", flush=True)

    summary = {"model": model, "serial": serial, "slot": slot, "partitions": manifest}
    (out_dir / "sha256sums.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"BACKUP_VERIFIED_OK out={out_dir}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
