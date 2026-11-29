#!/usr/bin/env python3
"""Cross-platform safety-hardened deployer for NX789J Optional Route-1 Dual-Boot.

Modes:
  - slot-a (default, recommended first): flashes --image to boot_a with 100% SHA-256 readback,
    arms Slot A single-trial (retries=1 via scripts/host/slot_retry.py), and reboots into the
    120Hz menu without touching boot_b, vendor_boot_a/b, or LUN 5.
  - boot-b (permanent install, requires --confirm-boot-b): verifies your golden backup in
    --backup-dir, flashes --image to boot_b with 100% SHA-256 readback, and reboots.
  - restore-boot-b (lossless rollback): restores <backup-dir>/boot_b.img to boot_b with 100%
    SHA-256 readback and reboots to pure stock Android _b.

SPDX-License-Identifier: BSD-2-Clause-Patent
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts" / "host"))
from slot_retry import SECTOR, single_trial  # noqa: E402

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
        raise SystemExit("No authorized ADB device found. Boot NX789J into Android _b with USB debugging enabled.")
    raise SystemExit(f"Multiple ADB devices found ({devs}); pass --serial <SERIAL> or set ADB_SERIAL.")


def adb(serial: str, *args: str, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(["adb", "-s", serial, *args], capture_output=True, check=True, timeout=timeout)


def su_text(serial: str, cmd_str: str, timeout: int = 180) -> str:
    r = adb(serial, "shell", "su -c " + shlex.quote(cmd_str), timeout=timeout)
    return r.stdout.decode("utf-8", "replace").strip()


def su_bytes(serial: str, cmd_str: str, timeout: int = 180) -> bytes:
    return adb(serial, "exec-out", "su -c " + shlex.quote(cmd_str), timeout=timeout).stdout


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_backup(backup_dir: Path) -> Tuple[Path, Optional[str], Optional[str]]:
    boot_b = backup_dir / "boot_b.img"
    if not boot_b.is_file():
        raise SystemExit(
            f"Missing golden stock backup: {boot_b}\n"
            "Run `python scripts/host/backup_stock_slots.py --out ./work/backup` FIRST!"
        )
    exp_boot_b: Optional[str] = None
    exp_vboot_b: Optional[str] = None
    manifest_p = backup_dir / "sha256sums.json"
    if manifest_p.is_file():
        m = json.loads(manifest_p.read_text(encoding="utf-8"))
        parts = m.get("partitions", {})
        if "boot_b" in parts:
            exp_boot_b = str(parts["boot_b"]["sha256"]).lower()
        if "vendor_boot_b" in parts:
            exp_vboot_b = str(parts["vendor_boot_b"]["sha256"]).lower()
    actual_boot_b = sha256_file(boot_b)
    if exp_boot_b and actual_boot_b != exp_boot_b:
        raise SystemExit(f"Golden backup boot_b.img corrupted: {actual_boot_b} != {exp_boot_b}")
    return boot_b, actual_boot_b, exp_vboot_b


def flash_partition_verified(serial: str, img_path: Path, part: str) -> str:
    dev = f"/dev/block/by-name/{part}"
    part_bytes = int(su_text(serial, f"blockdev --getsize64 {dev}"))
    img_bytes = img_path.stat().st_size
    if img_bytes > part_bytes:
        raise SystemExit(f"Image ({img_bytes} B) larger than {part} ({part_bytes} B)!")

    img_sha = sha256_file(img_path)
    cur_sha = su_text(serial, f"sha256sum {dev}").split()[0].lower()
    if img_bytes == part_bytes and cur_sha == img_sha:
        print(f"[deploy] SKIP_IDENTICAL: {part} already matches ({img_sha[:12]}...)", flush=True)
        return img_sha

    remote_tmp = f"/data/local/tmp/nx789j_{part}_stage.img"
    print(f"[deploy] Pushing {img_path.name} ({img_bytes // MIB} MiB) -> {part}...", flush=True)
    adb(serial, "push", str(img_path), remote_tmp, timeout=240)
    pushed_sha = su_text(serial, f"sha256sum {remote_tmp}").split()[0].lower()
    if pushed_sha != img_sha:
        su_text(serial, f"rm -f {remote_tmp}")
        raise SystemExit(f"ADB push SHA mismatch: {pushed_sha} != {img_sha}")

    su_text(serial, f"dd if={remote_tmp} of={dev} bs=1048576 conv=fsync && rm -f {remote_tmp}", timeout=240)

    if img_bytes == part_bytes:
        rb_sha = su_text(serial, f"sha256sum {dev}").split()[0].lower()
    else:
        rb_sha = su_text(
            serial, f"head -c {img_bytes} {dev} | sha256sum"
        ).split()[0].lower()
    if rb_sha != img_sha:
        raise SystemExit(f"CRITICAL: {part} readback SHA mismatch ({rb_sha} != {img_sha})!")
    print(f"[deploy] {part} readback verified 100% ({img_sha[:12]}...)", flush=True)
    return img_sha


def arm_slot_a_single_trial(serial: str) -> None:
    # Ensure Slot A is marked bootable via IBootControl (service call 9 = setActiveBootSlot(0) or markBootable)
    # Wait: use slot_retry.py exact GPT single_trial() on /dev/block/sde (LUN 4), matching run_stage1_trial.py!
    su_text(serial, "service call android.hardware.boot.IBootControl/default 9 i32 0")
    total_lba = int(su_text(serial, "blockdev --getsize64 /dev/block/sde")) // SECTOR
    bak_first = total_lba - 33
    p_pri = su_bytes(serial, "dd if=/dev/block/sde bs=4096 count=34 status=none")
    p_bak = su_bytes(serial, f"dd if=/dev/block/sde bs=4096 skip={bak_first} count=33 status=none")
    new_pri, ch_pri = single_trial(p_pri, 0, 1)
    new_bak, ch_bak = single_trial(p_bak, bak_first, total_lba - 1)

    with tempfile.TemporaryDirectory(prefix="nx789j-gpt-") as td:
        tmp = Path(td)

        def write_sec(lba: int, data: bytes) -> None:
            p = tmp / f"sec_{lba}.bin"
            p.write_bytes(data)
            r = f"/data/local/tmp/sec_{lba}.bin"
            adb(serial, "push", str(p), r, timeout=60)
            su_text(
                serial,
                f"dd if={r} of=/dev/block/sde bs=4096 seek={lba} count=1 conv=notrunc,fsync && rm -f {r}",
            )

        for c in sorted(ch_bak):
            write_sec(bak_first + c, new_bak[c * SECTOR : (c + 1) * SECTOR])
        for c in sorted(ch_pri, reverse=True):
            write_sec(c, new_pri[c * SECTOR : (c + 1) * SECTOR])

    v_pri = su_bytes(serial, "dd if=/dev/block/sde bs=4096 count=34 status=none")
    v_bak = su_bytes(serial, f"dd if=/dev/block/sde bs=4096 skip={bak_first} count=33 status=none")
    if v_pri != new_pri or v_bak != new_bak:
        raise SystemExit("GPT readback mismatch on /dev/block/sde!")
    print("[deploy] Slot A single-trial (retries=1) armed on LUN 4 (boot_b untouched).", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Safely trial, install, or roll back NX789J Route-1 Dual-Boot.")
    ap.add_argument(
        "--mode",
        choices=("slot-a", "boot-b", "restore-boot-b"),
        default="slot-a",
        help="slot-a: safe 1-shot trial (default); boot-b: permanent install; restore-boot-b: restore stock boot_b",
    )
    ap.add_argument("--image", type=Path, default=None, help="Path to built dualboot_boot.img (required for slot-a / boot-b)")
    ap.add_argument("--backup-dir", type=Path, default=Path("./work/backup"), help="Golden stock backup dir (default: ./work/backup)")
    ap.add_argument("--serial", default=None, help="ADB device serial (default: auto-detect)")
    ap.add_argument("--confirm-boot-b", action="store_true", help="Required safety acknowledgment when using --mode boot-b")
    ap.add_argument("--no-reboot", action="store_true", help="Do not automatically reboot after flashing")
    args = ap.parse_args()

    stock_boot_b, stock_boot_b_sha, exp_vboot_b = verify_backup(args.backup_dir.resolve())
    print(f"[deploy] Verified golden backup boot_b.img ({stock_boot_b_sha[:12]}...)", flush=True)

    if args.mode in ("slot-a", "boot-b"):
        if not args.image or not args.image.is_file():
            raise SystemExit("--image <dualboot_boot.img> is required for --mode slot-a / boot-b.")
        hdr = args.image.read_bytes()[:8]
        if hdr != b"ANDROID!":
            raise SystemExit(f"Invalid Android boot image (bad magic {hdr!r}): {args.image}")
    if args.mode == "boot-b" and not args.confirm_boot_b:
        raise SystemExit(
            "Refusing to modify boot_b without --confirm-boot-b.\n"
            "First test with `--mode slot-a` (1-shot safe trial). Once verified on your device, pass `--mode boot-b --confirm-boot-b`."
        )

    serial = resolve_serial(args.serial)
    model = adb(serial, "shell", "getprop", "ro.product.model").stdout.decode().strip()
    slot = adb(serial, "shell", "getprop", "ro.boot.slot_suffix").stdout.decode().strip()
    comp = adb(serial, "shell", "getprop", "sys.boot_completed").stdout.decode().strip()
    uid = su_text(serial, "id -u")
    if model != "NX789J" or slot != "_b" or comp != "1" or uid != "0":
        raise SystemExit(
            f"Device precheck failed: model={model!r} slot={slot!r} boot_completed={comp!r} uid={uid!r} "
            "(device must be NX789J booted in Android _b with root)."
        )

    if exp_vboot_b:
        cur_vb = su_text(serial, "sha256sum /dev/block/by-name/vendor_boot_b").split()[0].lower()
        if cur_vb != exp_vboot_b:
            raise SystemExit(f"vendor_boot_b mismatch against backup manifest ({cur_vb} != {exp_vboot_b})!")
        print("[deploy] vendor_boot_b intact.", flush=True)

    if args.mode == "slot-a":
        flash_partition_verified(serial, args.image.resolve(), "boot_a")
        arm_slot_a_single_trial(serial)
    elif args.mode == "boot-b":
        flash_partition_verified(serial, args.image.resolve(), "boot_b")
    else:
        flash_partition_verified(serial, stock_boot_b, "boot_b")

    if not args.no_reboot:
        print(f"[deploy] Rebooting device ({args.mode})...", flush=True)
        su_text(serial, "svc power reboot")
    print(f"DUALBOOT_DEPLOY_{args.mode.upper().replace('-', '_')}_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
