#!/usr/bin/env python3
"""Cross-platform safety-hardened deployer for NX789J Optional Route-1 Dual-Boot.

Modes:
  - slot-a (default, recommended first): flashes --image to boot_a with 100% SHA-256 readback,
    dual-assertion LUN 4 block-target & Slot-B immutability gates, arms Slot A single-trial
    (retries=1 via scripts/host/slot_retry.py), and reboots into the 120Hz menu without
    touching boot_b, vendor_boot_a/b, or LUN 5.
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
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts" / "host"))
from slot_retry import SECTOR, single_trial, validate  # noqa: E402

MIB = 1024 * 1024
MAX_BOOT_IMAGE_BYTES = 96 * MIB
MAX_BOOT_PART_BYTES = 128 * MIB

# Strict LUN 4 partition-node allowlist: only /dev/block/sde<N> partitions are ever writable.
# This structurally blocks whole-disk writes and every other UFS LUN (including read-only LUN 5).
LUN4_PARTITION_DEV_RE = re.compile(r"^/dev/block/sde[0-9]+$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Read-only diagnostic provenance labels for known NX789J boot_b SHA-256 digests.
# Purely informational to prevent false alarms or stale-hash confusion; NEVER weakens verification.
LEGACY_STALE_BOOT_B_SHAS: Dict[str, str] = {
    "eb3f58e1cef43ced6b940b7d205f6d05a2d80eb0338c4317ac15af1f5a768639": "legacy-t134v4-stale-dualboot",
}
KNOWN_BOOT_B_SHA_LABELS: Dict[str, str] = {
    "fcee9ee8f30056aa2b8543819a6ae7b482f6a5feac5a49c2be5ded30218ad866": "nx789j-live-v58-wave17-verified",
    "0c17a73b0b4267d326de5123d1be0ed00c874a7c386ae3e9caf36f69d6f493da": "nx789j-factory-stock-backup",
}


def describe_boot_b_sha(sha: str) -> str:
    low = sha.strip().lower()
    if low in LEGACY_STALE_BOOT_B_SHAS:
        return f"STALE LEGACY ({LEGACY_STALE_BOOT_B_SHAS[low]})"
    if low in KNOWN_BOOT_B_SHA_LABELS:
        return f"known ({KNOWN_BOOT_B_SHA_LABELS[low]})"
    return "local/custom"

MODE_ALLOWED_PARTITIONS: Dict[str, FrozenSet[str]] = {
    "slot-a": frozenset({"boot_a"}),
    "boot-b": frozenset({"boot_b"}),
    "restore-boot-b": frozenset({"boot_b"}),
}

ALWAYS_FORBIDDEN_PARTITIONS: FrozenSet[str] = frozenset(
    {
        "vendor_boot_b",
        "modem_a",
        "modem_b",
        "fsg",
        "fsc",
        "modemst1",
        "modemst2",
        "persist",
        "userdata",
        "super",
        "xbl_a",
        "xbl_b",
        "xbl_config_a",
        "xbl_config_b",
        "abl_a",
        "abl_b",
    }
)


def parse_sha256_token(text: str, label: str) -> str:
    parts = text.strip().split()
    if not parts:
        raise SystemExit(f"Empty SHA-256 output for {label}!")
    digest = parts[0].lower()
    if not SHA256_HEX_RE.fullmatch(digest):
        raise SystemExit(f"Malformed SHA-256 digest for {label}: {digest!r}")
    return digest


def assert_mode_partition_policy(mode: str, part: str, confirm_boot_b: bool) -> None:
    """First safety gate: static mode <-> partition allowlist & forbidden-target assertions."""
    if mode not in MODE_ALLOWED_PARTITIONS:
        raise SystemExit(f"SAFETY BLOCK: unsupported deploy mode {mode!r}.")
    if part in ALWAYS_FORBIDDEN_PARTITIONS:
        raise SystemExit(f"SAFETY BLOCK: partition {part!r} is strictly read-only and never writable.")
    if mode == "slot-a":
        if confirm_boot_b:
            raise SystemExit(
                "SAFETY BLOCK: --confirm-boot-b cannot be combined with --mode slot-a "
                "(prevents accidental boot_b intent confusion)."
            )
        if part != "boot_a" or part in ("boot_b", "vendor_boot_b"):
            raise SystemExit(
                f"SAFETY BLOCK: --mode slot-a may ONLY write 'boot_a' (refused target {part!r})."
            )
    elif mode == "boot-b" and not confirm_boot_b:
        raise SystemExit(
            "Refusing to modify boot_b without --confirm-boot-b.\n"
            "First test with `--mode slot-a` (1-shot safe trial). Once verified on your device, pass `--mode boot-b --confirm-boot-b`."
        )
    if part not in MODE_ALLOWED_PARTITIONS[mode]:
        raise SystemExit(
            f"SAFETY BLOCK: target partition {part!r} not in allowlist {sorted(MODE_ALLOWED_PARTITIONS[mode])} for --mode {mode}."
        )


def assert_lun4_block_target(
    mode: str,
    part: str,
    target_real_dev: str,
    boot_b_real_dev: Optional[str],
    vboot_b_real_dev: Optional[str],
) -> None:
    """Second safety gate: resolved real block node MUST be a LUN 4 sde<N> partition and disjoint from Slot B."""
    tgt = target_real_dev.strip()
    if not LUN4_PARTITION_DEV_RE.fullmatch(tgt):
        raise SystemExit(
            f"SAFETY BLOCK: /dev/block/by-name/{part} resolved to {tgt!r}, which is NOT a LUN 4 "
            "partition (/dev/block/sde<N>)! Refusing write to protect LUN 5 and other UFS LUNs."
        )
    vb_dev = (vboot_b_real_dev or "").strip()
    if not vb_dev or not LUN4_PARTITION_DEV_RE.fullmatch(vb_dev):
        raise SystemExit(
            f"SAFETY BLOCK: failed to resolve /dev/block/by-name/vendor_boot_b on LUN 4 (got {vb_dev!r})."
        )
    if tgt == vb_dev:
        raise SystemExit(
            f"SAFETY BLOCK: target {part} ({tgt}) aliases vendor_boot_b ({vb_dev})!"
        )
    if mode == "slot-a":
        bb_dev = (boot_b_real_dev or "").strip()
        if not bb_dev or not LUN4_PARTITION_DEV_RE.fullmatch(bb_dev):
            raise SystemExit(
                f"SAFETY BLOCK: failed to resolve /dev/block/by-name/boot_b on LUN 4 (got {bb_dev!r})."
            )
        if tgt == bb_dev:
            raise SystemExit(
                f"SAFETY BLOCK: --mode slot-a target boot_a ({tgt}) aliases boot_b ({bb_dev})!"
            )


def assert_dd_write_command_safe(cmd: str, mode: str, part: str) -> None:
    """Third safety gate: final pre-dispatch audit of the exact `dd` shell command."""
    expected_of = f"of=/dev/block/by-name/{part}"
    of_matches = re.findall(r"\bof=([^\s;&|]+)", cmd)
    if of_matches != [f"/dev/block/by-name/{part}"]:
        raise SystemExit(
            f"SAFETY BLOCK: unexpected dd target list {of_matches!r} (expected [{expected_of!r}])."
        )
    if "vendor_boot_b" in cmd:
        raise SystemExit("SAFETY BLOCK: forbidden vendor_boot_b reference inside write command.")
    if mode == "slot-a" and "boot_b" in cmd:
        raise SystemExit("SAFETY BLOCK: forbidden boot_b reference inside --mode slot-a write command.")
    if re.search(r"/dev/block/sd[a-df-z]", cmd):
        raise SystemExit(f"SAFETY BLOCK: non-LUN4 raw block device reference in write command: {cmd!r}")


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


def verify_local_image(img_path: Path, expected_sha256: Optional[str] = None) -> Tuple[int, str]:
    """Validate Android boot magic, size bounds, optional --expected-sha256, and sibling .sha256 file."""
    if not img_path.is_file():
        raise SystemExit(f"Boot image not found: {img_path}")
    img_bytes = img_path.stat().st_size
    if img_bytes < 4096 or img_bytes > MAX_BOOT_IMAGE_BYTES:
        raise SystemExit(
            f"Invalid boot image size ({img_bytes} B; expected 4096..{MAX_BOOT_IMAGE_BYTES} B): {img_path}"
        )
    with img_path.open("rb") as f:
        hdr = f.read(8)
    if hdr != b"ANDROID!":
        raise SystemExit(f"Invalid Android boot image (bad magic {hdr!r}): {img_path}")

    actual_sha = sha256_file(img_path)
    if expected_sha256 is not None:
        exp = parse_sha256_token(expected_sha256, "--expected-sha256")
        if actual_sha != exp:
            raise SystemExit(
                f"Local image SHA-256 mismatch vs --expected-sha256: {actual_sha} != {exp}"
            )
    sidecar = img_path.with_suffix(img_path.suffix + ".sha256")
    if sidecar.is_file():
        side_sha = parse_sha256_token(sidecar.read_text(encoding="utf-8"), sidecar.name)
        if actual_sha != side_sha:
            raise SystemExit(
                f"Local image SHA-256 mismatch vs sidecar {sidecar.name}: {actual_sha} != {side_sha}"
            )
    return img_bytes, actual_sha


def verify_backup(backup_dir: Path) -> Tuple[Path, str, Optional[str]]:
    boot_b = backup_dir / "boot_b.img"
    if not boot_b.is_file():
        raise SystemExit(
            f"Missing golden stock backup: {boot_b}\n"
            "Run `python scripts/host/backup_stock_slots.py --out ./work/backup` FIRST!"
        )
    with boot_b.open("rb") as f:
        b_hdr = f.read(8)
    if b_hdr != b"ANDROID!":
        raise SystemExit(f"Golden backup boot_b.img has invalid magic {b_hdr!r}: {boot_b}")

    exp_boot_b: Optional[str] = None
    exp_vboot_b: Optional[str] = None
    manifest_p = backup_dir / "sha256sums.json"
    if manifest_p.is_file():
        m = json.loads(manifest_p.read_text(encoding="utf-8"))
        parts = m.get("partitions", {})
        if "boot_b" in parts:
            exp_boot_b = parse_sha256_token(str(parts["boot_b"]["sha256"]), "manifest boot_b")
        if "vendor_boot_b" in parts:
            exp_vboot_b = parse_sha256_token(str(parts["vendor_boot_b"]["sha256"]), "manifest vendor_boot_b")
    actual_boot_b = sha256_file(boot_b)
    if exp_boot_b and actual_boot_b != exp_boot_b:
        raise SystemExit(f"Golden backup boot_b.img corrupted: {actual_boot_b} != {exp_boot_b}")
    return boot_b, actual_boot_b, exp_vboot_b


def capture_slot_b_hashes(serial: str) -> Dict[str, str]:
    out = su_text(serial, "sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b")
    hashes: Dict[str, str] = {}
    for ln in out.splitlines():
        toks = ln.strip().split()
        if len(toks) >= 2:
            name = toks[1].rsplit("/", 1)[-1]
            hashes[name] = parse_sha256_token(toks[0], f"device {name}")
    if "boot_b" not in hashes or "vendor_boot_b" not in hashes:
        raise SystemExit(f"Failed to read Slot B hashes from device (got {hashes!r})")
    return hashes


def remote_partition_prefix_sha256(serial: str, dev: str, img_bytes: int, part_bytes: int, part: str) -> str:
    if img_bytes == part_bytes:
        return parse_sha256_token(su_text(serial, f"sha256sum {dev}"), f"{part} full readback")
    if img_bytes % 4096 == 0:
        blocks = img_bytes // 4096
        out = su_text(serial, f"dd if={dev} bs=4096 count={blocks} status=none | sha256sum")
    else:
        out = su_text(serial, f"head -c {img_bytes} {dev} | sha256sum")
    return parse_sha256_token(out, f"{part} prefix readback ({img_bytes} B)")


def flash_partition_verified(
    serial: str,
    img_path: Path,
    part: str,
    *,
    mode: Optional[str] = None,
    confirm_boot_b: bool = False,
) -> str:
    eff_mode = mode if mode is not None else ("slot-a" if part == "boot_a" else "boot-b")
    eff_confirm = confirm_boot_b if mode is not None else (part == "boot_b")
    assert_mode_partition_policy(eff_mode, part, eff_confirm)

    dev = f"/dev/block/by-name/{part}"
    target_real = su_text(serial, f"readlink -f {dev}")
    boot_b_real = su_text(serial, "readlink -f /dev/block/by-name/boot_b")
    vboot_b_real = su_text(serial, "readlink -f /dev/block/by-name/vendor_boot_b")
    assert_lun4_block_target(eff_mode, part, target_real, boot_b_real, vboot_b_real)

    part_bytes = int(su_text(serial, f"blockdev --getsize64 {dev}"))
    if part_bytes <= 0 or part_bytes > MAX_BOOT_PART_BYTES:
        raise SystemExit(
            f"SAFETY BLOCK: unexpected {part} ({target_real}) partition size {part_bytes} B (> {MAX_BOOT_PART_BYTES} B)!"
        )
    img_bytes, img_sha = verify_local_image(img_path)
    if img_bytes > part_bytes:
        raise SystemExit(f"Image ({img_bytes} B) larger than {part} ({part_bytes} B)!")

    cur_sha = remote_partition_prefix_sha256(serial, dev, img_bytes, part_bytes, part)
    if cur_sha == img_sha:
        print(f"[deploy] SKIP_IDENTICAL: {part} ({target_real}) already matches ({img_sha[:12]}...)", flush=True)
        return img_sha

    remote_tmp = f"/data/local/tmp/nx789j_{part}_stage.img"
    print(f"[deploy] Pushing {img_path.name} ({img_bytes // MIB} MiB) -> {part} ({target_real})...", flush=True)
    try:
        adb(serial, "push", str(img_path), remote_tmp, timeout=240)
        pushed_sha = parse_sha256_token(su_text(serial, f"sha256sum {remote_tmp}"), f"staged {part}")
        if pushed_sha != img_sha:
            raise SystemExit(f"ADB push SHA mismatch: {pushed_sha} != {img_sha}")

        dd_cmd = f"dd if={remote_tmp} of={dev} bs=1048576 conv=notrunc,fsync status=none"
        assert_dd_write_command_safe(dd_cmd, eff_mode, part)
        su_text(serial, dd_cmd, timeout=240)
    finally:
        try:
            su_text(serial, f"rm -f {remote_tmp}", timeout=30)
        except Exception:
            pass

    rb_sha = remote_partition_prefix_sha256(serial, dev, img_bytes, part_bytes, part)
    if rb_sha != img_sha:
        raise SystemExit(f"CRITICAL: {part} readback SHA mismatch ({rb_sha} != {img_sha})!")
    print(f"[deploy] {part} ({target_real}) readback verified 100% ({img_sha[:12]}...)", flush=True)
    return img_sha


def arm_slot_a_single_trial(serial: str) -> None:
    """Arm Slot A single-trial (retries=1) on LUN 4 (/dev/block/sde) with strict GPT & Slot B guards."""
    sde_bytes = int(su_text(serial, "blockdev --getsize64 /dev/block/sde"))
    if sde_bytes <= 0 or (sde_bytes % SECTOR) != 0:
        raise SystemExit(f"SAFETY BLOCK: /dev/block/sde size {sde_bytes} is not a multiple of {SECTOR} B!")
    total_lba = sde_bytes // SECTOR
    if total_lba < 128:
        raise SystemExit(f"SAFETY BLOCK: /dev/block/sde total_lba={total_lba} unexpectedly small!")

    # Pre-check LUN 4 GPT BEFORE touching IBootControl: boot_b MUST already be SUCCESSFUL & bootable
    bak_first = total_lba - 33
    pre_pri = su_bytes(serial, "dd if=/dev/block/sde bs=4096 count=34 status=none")
    pre_bak = su_bytes(serial, f"dd if=/dev/block/sde bs=4096 skip={bak_first} count=33 status=none")
    if len(pre_pri) != 34 * SECTOR or len(pre_bak) != 33 * SECTOR:
        raise SystemExit(f"Short read on /dev/block/sde GPT: pri={len(pre_pri)} bak={len(pre_bak)}")
    hp_pre, _, _, _, pe_pre = validate(pre_pri, 0, 1)
    hb_pre, _, _, _, be_pre = validate(pre_bak, bak_first, total_lba - 1)
    if hp_pre[9] != hb_pre[9] or hp_pre[13] != hb_pre[13] or pe_pre.keys() != be_pre.keys():
        raise SystemExit("SAFETY BLOCK: LUN 4 primary and backup GPT headers/entries are out of sync!")
    b_attr_pre = pe_pre["boot_b"]["attributes"]
    if not (b_attr_pre & (1 << 54)) or (b_attr_pre & (1 << 55)):
        raise SystemExit(
            f"SAFETY BLOCK: boot_b lacks SUCCESSFUL bit or is UNBOOTABLE ({hex(b_attr_pre)}); refusing Slot A trial!"
        )

    # Mark Slot A active via IBootControl (service call 9 = setActiveBootSlot(0))
    su_text(serial, "service call android.hardware.boot.IBootControl/default 9 i32 0")
    p_pri = su_bytes(serial, "dd if=/dev/block/sde bs=4096 count=34 status=none")
    p_bak = su_bytes(serial, f"dd if=/dev/block/sde bs=4096 skip={bak_first} count=33 status=none")
    if len(p_pri) != 34 * SECTOR or len(p_bak) != 33 * SECTOR:
        raise SystemExit(f"Short read on /dev/block/sde active-A GPT: pri={len(p_pri)} bak={len(p_bak)}")

    new_pri, ch_pri = single_trial(p_pri, 0, 1)
    new_bak, ch_bak = single_trial(p_bak, bak_first, total_lba - 1)

    allowed_pri_lbas = set(range(1, 34))
    allowed_bak_lbas = set(range(bak_first, total_lba))
    for c in ch_pri:
        if c not in allowed_pri_lbas:
            raise SystemExit(f"SAFETY BLOCK: refused primary GPT write to unexpected LBA {c}!")
    for c in ch_bak:
        if (bak_first + c) not in allowed_bak_lbas:
            raise SystemExit(f"SAFETY BLOCK: refused backup GPT write to unexpected LBA {bak_first + c}!")

    with tempfile.TemporaryDirectory(prefix="nx789j-gpt-") as td:
        tmp = Path(td)

        def write_sec(lba: int, data: bytes) -> None:
            if lba == 0 or len(data) != SECTOR:
                raise SystemExit(f"SAFETY BLOCK: invalid GPT sector write lba={lba} len={len(data)}!")
            p = tmp / f"sec_{lba}.bin"
            p.write_bytes(data)
            r = f"/data/local/tmp/sec_{lba}.bin"
            try:
                adb(serial, "push", str(p), r, timeout=60)
                su_text(
                    serial,
                    f"dd if={r} of=/dev/block/sde bs=4096 seek={lba} count=1 conv=notrunc,fsync status=none",
                )
            finally:
                try:
                    su_text(serial, f"rm -f {r}", timeout=30)
                except Exception:
                    pass

        for c in sorted(ch_bak):
            write_sec(bak_first + c, new_bak[c * SECTOR : (c + 1) * SECTOR])
        for c in sorted(ch_pri, reverse=True):
            write_sec(c, new_pri[c * SECTOR : (c + 1) * SECTOR])

    v_pri = su_bytes(serial, "dd if=/dev/block/sde bs=4096 count=34 status=none")
    v_bak = su_bytes(serial, f"dd if=/dev/block/sde bs=4096 skip={bak_first} count=33 status=none")
    if v_pri != new_pri or v_bak != new_bak:
        raise SystemExit("GPT readback mismatch on /dev/block/sde!")
    print("[deploy] Slot A single-trial (retries=1) armed on LUN 4 (boot_b untouched).", flush=True)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Safely trial, install, or roll back NX789J Route-1 Dual-Boot.")
    ap.add_argument(
        "--mode",
        choices=("slot-a", "boot-b", "restore-boot-b"),
        default="slot-a",
        help="slot-a: safe 1-shot trial (default); boot-b: permanent install; restore-boot-b: restore stock boot_b",
    )
    ap.add_argument("--image", type=Path, default=None, help="Path to built dualboot_boot.img (required for slot-a / boot-b)")
    ap.add_argument("--expected-sha256", default=None, help="Optional expected SHA-256 of --image (in addition to sibling .sha256)")
    ap.add_argument("--backup-dir", type=Path, default=Path("./work/backup"), help="Golden stock backup dir (default: ./work/backup)")
    ap.add_argument("--serial", default=None, help="ADB device serial (default: auto-detect)")
    ap.add_argument("--confirm-boot-b", action="store_true", help="Required safety acknowledgment when using --mode boot-b")
    ap.add_argument(
        "--boot-b-sha",
        default=None,
        help="In --mode slot-a, explicitly pin expected on-device boot_b SHA-256 (source=cli_explicit_boot_b_sha; vendor_boot_b still strictly matches golden backup)",
    )
    ap.add_argument(
        "--allow-custom-boot-b",
        action="store_true",
        help="In --mode slot-a, allow existing on-device boot_b to differ from stock backup (still verifies boot_b unchanged pre/post)",
    )
    ap.add_argument("--dry-run", action="store_true", help="Offline safety/image/backup preflight only (ZERO ADB/device access)")
    ap.add_argument("--no-reboot", action="store_true", help="Do not automatically reboot after flashing")
    args = ap.parse_args(argv)

    target_part = "boot_a" if args.mode == "slot-a" else "boot_b"
    assert_mode_partition_policy(args.mode, target_part, args.confirm_boot_b)

    cli_boot_b_sha: Optional[str] = None
    if args.boot_b_sha is not None:
        if args.mode != "slot-a":
            raise SystemExit(
                f"SAFETY BLOCK: --boot-b-sha is only permitted in --mode slot-a (refused in --mode {args.mode})."
            )
        cli_boot_b_sha = parse_sha256_token(args.boot_b_sha, "--boot-b-sha")
        if cli_boot_b_sha in LEGACY_STALE_BOOT_B_SHAS:
            print(
                f"[deploy] WARNING: --boot-b-sha {cli_boot_b_sha[:12]}... matches known STALE legacy hash "
                f"({LEGACY_STALE_BOOT_B_SHAS[cli_boot_b_sha]}); current verified live Slot B is fcee9ee8...",
                file=sys.stderr,
                flush=True,
            )

    backup_dir_res = args.backup_dir.resolve()
    stock_boot_b, stock_boot_b_sha, exp_vboot_b = verify_backup(backup_dir_res)
    if cli_boot_b_sha is not None:
        boot_b_source = "cli_explicit_boot_b_sha"
        exp_boot_b_live: Optional[str] = cli_boot_b_sha
    elif args.allow_custom_boot_b:
        boot_b_source = "live_device_custom_boot_b"
        exp_boot_b_live = None
    elif (backup_dir_res / "sha256sums.json").is_file():
        boot_b_source = "golden_backup_manifest"
        exp_boot_b_live = stock_boot_b_sha
    else:
        boot_b_source = "golden_backup_file"
        exp_boot_b_live = stock_boot_b_sha
    print(
        f"[deploy] Verified golden backup boot_b.img ({stock_boot_b_sha[:12]}..., "
        f"slot_b_baseline_source={boot_b_source})",
        flush=True,
    )

    img_sha: Optional[str] = None
    if args.mode in ("slot-a", "boot-b"):
        if not args.image or not args.image.is_file():
            raise SystemExit("--image <dualboot_boot.img> is required for --mode slot-a / boot-b.")
        img_bytes, img_sha = verify_local_image(args.image.resolve(), expected_sha256=args.expected_sha256)
        print(
            f"[deploy] Verified local image {args.image.name} ({img_bytes} B, sha256={img_sha[:12]}...)",
            flush=True,
        )

    if args.dry_run:
        print(
            f"[deploy] DRY-RUN PASS: mode={args.mode} target={target_part} lun=4(sde) "
            f"boot_b_source={boot_b_source} boot_b_expected={(exp_boot_b_live or 'device-live')[:12]} "
            f"boot_b_backup={stock_boot_b_sha[:12]}... image_sha={(img_sha or stock_boot_b_sha)[:12]}...",
            flush=True,
        )
        print("DUALBOOT_DEPLOY_DRY_RUN_OK", flush=True)
        return 0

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

    pre_slot_b = capture_slot_b_hashes(serial)
    if exp_vboot_b:
        if pre_slot_b["vendor_boot_b"] != exp_vboot_b:
            raise SystemExit(
                f"vendor_boot_b mismatch against backup manifest ({pre_slot_b['vendor_boot_b']} != {exp_vboot_b})!"
            )
        print("[deploy] vendor_boot_b intact.", flush=True)

    if args.mode == "slot-a":
        if exp_boot_b_live is not None and pre_slot_b["boot_b"] != exp_boot_b_live:
            exp_desc = describe_boot_b_sha(exp_boot_b_live)
            dev_desc = describe_boot_b_sha(pre_slot_b["boot_b"])
            raise SystemExit(
                f"SAFETY BLOCK: on-device boot_b SHA ({pre_slot_b['boot_b']} [{dev_desc}]) differs from expected "
                f"({exp_boot_b_live} [source={boot_b_source}, {exp_desc}])! "
                "Update --boot-b-sha / golden backup manifest or pass --allow-custom-boot-b only if boot_b intentionally carries a known DualBoot image."
            )
        flash_partition_verified(serial, args.image.resolve(), "boot_a")
        arm_slot_a_single_trial(serial)
        post_slot_b = capture_slot_b_hashes(serial)
        if post_slot_b != pre_slot_b:
            raise SystemExit(
                f"CRITICAL SAFETY VIOLATION: Slot B hash changed during --mode slot-a! pre={pre_slot_b} post={post_slot_b}"
            )
        print(
            f"[deploy] Post-flash Slot B immutability verified 100% (boot_b={post_slot_b['boot_b'][:12]}... "
            f"vendor_boot_b={post_slot_b['vendor_boot_b'][:12]}...)",
            flush=True,
        )
    elif args.mode == "boot-b":
        flash_partition_verified(serial, args.image.resolve(), "boot_b", mode="boot-b", confirm_boot_b=args.confirm_boot_b)
        post_slot_b = capture_slot_b_hashes(serial)
        if post_slot_b["vendor_boot_b"] != pre_slot_b["vendor_boot_b"]:
            raise SystemExit("CRITICAL SAFETY VIOLATION: vendor_boot_b hash changed during --mode boot-b!")
    else:
        flash_partition_verified(serial, stock_boot_b, "boot_b", mode="restore-boot-b", confirm_boot_b=False)
        post_slot_b = capture_slot_b_hashes(serial)
        if post_slot_b["vendor_boot_b"] != pre_slot_b["vendor_boot_b"]:
            raise SystemExit("CRITICAL SAFETY VIOLATION: vendor_boot_b hash changed during --mode restore-boot-b!")

    if not args.no_reboot:
        print(f"[deploy] Rebooting device ({args.mode})...", flush=True)
        su_text(serial, "svc power reboot")
    print(f"DUALBOOT_DEPLOY_{args.mode.upper().replace('-', '_')}_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
