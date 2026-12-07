#!/usr/bin/env python3
"""Emergency Qualcomm EDL (9008 / Firehose) restore helper for NX789J boot_b (LUN 4).

Strictly writes ONLY the requested boot partition on LUN 4 (refuses LUN 5 unconditionally),
validates ANDROID! header & 96 MiB ceiling, verifies 100% SHA-256 readback before resetting,
sets active slot to B, and reboots into stock Android _b.

SPDX-License-Identifier: BSD-2-Clause-Patent
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional

MIB = 1024 * 1024
MAX_BOOT_IMAGE_BYTES = 96 * MIB
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_EDL_PARTITIONS = frozenset({"boot_b", "boot_a"})


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def assert_edl_safety(partition: str, lun: int, actions: Optional[List[str]] = None) -> None:
    if lun != 4:
        raise SystemExit(
            f"SAFETY BLOCK: Refusing --lun {lun} (boot_a/boot_b reside on LUN 4; LUN 5 is strictly read-only!)."
        )
    if partition not in ALLOWED_EDL_PARTITIONS:
        raise SystemExit(
            f"SAFETY BLOCK: Refusing EDL partition {partition!r} (only boot_b/boot_a on LUN 4 allowed)."
        )
    if actions is not None:
        if any("--lun=5" in a or "vendor_boot_b" in a for a in actions):
            raise SystemExit(f"SAFETY BLOCK: forbidden LUN 5 / vendor_boot_b argument in EDL actions: {actions!r}")
        if actions and actions[0] in ("w", "r") and "--lun=4" not in actions:
            raise SystemExit(f"SAFETY BLOCK: EDL read/write missing explicit --lun=4: {actions!r}")


def run_edl(edl_dir: Path, loader: Path, label: str, actions: List[str], timeout: int = 240) -> None:
    if any("--lun=5" in a or "vendor_boot_b" in a for a in actions):
        raise SystemExit(f"SAFETY BLOCK: forbidden EDL command arguments: {actions!r}")
    cmd = [sys.executable, str(edl_dir / "edl.py"), f"--loader={loader}", *actions]
    if actions[0] not in ("reset", "setactiveslot"):
        cmd.append("--memory=ufs")
    print(f"[edl] ({label}) {' '.join(cmd)}", flush=True)
    r = subprocess.run(cmd, cwd=edl_dir, capture_output=True, timeout=timeout)
    if r.returncode != 0:
        print(r.stdout.decode("utf-8", "replace")[-2000:])
        print(r.stderr.decode("utf-8", "replace")[-2000:], file=sys.stderr)
        raise SystemExit(f"EDL step `{label}` failed (rc={r.returncode}).")
    print(f"[edl] ({label}) OK", flush=True)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Restore stock boot_b (LUN 4) via Qualcomm EDL / bkerler edl.py.")
    ap.add_argument("--backup", type=Path, required=True, help="Path to golden stock boot_b.img backup")
    ap.add_argument("--loader", type=Path, required=True, help="Path to SM8750 / NX789J Firehose programmer (.elf/.bin)")
    ap.add_argument("--edl-dir", type=Path, required=True, help="Path to bkerler/edl checkout containing edl.py")
    ap.add_argument("--partition", default="boot_b", choices=("boot_b", "boot_a"), help="Target partition on LUN 4 (default: boot_b)")
    ap.add_argument("--lun", type=int, default=4, help="Target UFS LUN (must be 4; LUN 5 is strictly blocked)")
    ap.add_argument("--expected-sha256", default=None, help="Optional SHA-256 to check --backup against (auto-reads sha256sums.json if present)")
    ap.add_argument("--no-reset", action="store_true", help="Skip setactiveslot b + system reset after verified write")
    args = ap.parse_args(argv)

    assert_edl_safety(args.partition, args.lun)
    if not args.backup.is_file():
        raise SystemExit(f"Backup image not found: {args.backup}")
    bk_bytes = args.backup.stat().st_size
    if bk_bytes < 4096 or bk_bytes > MAX_BOOT_IMAGE_BYTES:
        raise SystemExit(
            f"SAFETY BLOCK: invalid backup image size {bk_bytes} B (expected 4096..{MAX_BOOT_IMAGE_BYTES} B): {args.backup}"
        )
    with args.backup.open("rb") as f:
        hdr = f.read(8)
    if hdr != b"ANDROID!":
        raise SystemExit(f"SAFETY BLOCK: backup image missing 'ANDROID!' magic (got {hdr!r}): {args.backup}")
    if not args.loader.is_file():
        raise SystemExit(f"Firehose loader not found: {args.loader}")
    if not (args.edl_dir / "edl.py").is_file():
        raise SystemExit(f"edl.py not found in --edl-dir: {args.edl_dir}")

    expected: Optional[str] = None
    if args.expected_sha256 is not None:
        expected = args.expected_sha256.strip().lower()
        if not SHA256_HEX_RE.fullmatch(expected):
            raise SystemExit(f"Invalid --expected-sha256 format (must be 64 lowercase hex chars): {args.expected_sha256!r}")
    manifest = args.backup.parent / "sha256sums.json"
    if expected is None and manifest.is_file():
        m = json.loads(manifest.read_text(encoding="utf-8"))
        info = m.get("partitions", {}).get(args.partition)
        if info and "sha256" in info:
            expected = str(info["sha256"]).strip().lower()
            if not SHA256_HEX_RE.fullmatch(expected):
                raise SystemExit(f"Malformed SHA-256 in {manifest} for {args.partition}: {expected!r}")

    bk_sha = sha256_file(args.backup)
    if expected and bk_sha != expected:
        raise SystemExit(f"Backup SHA-256 mismatch: {bk_sha} != {expected}")
    print(f"[edl] Verified local backup {args.backup.name} ({bk_bytes} B, sha256={bk_sha[:12]}...)", flush=True)

    write_actions = ["w", args.partition, str(args.backup.resolve()), f"--lun={args.lun}"]
    assert_edl_safety(args.partition, args.lun, write_actions)
    run_edl(args.edl_dir, args.loader, f"write-{args.partition}", write_actions)

    with tempfile.TemporaryDirectory(prefix="nx789j-edl-rb-") as td:
        rb_path = Path(td) / f"{args.partition}_readback.img"
        read_actions = ["r", args.partition, str(rb_path), f"--lun={args.lun}"]
        assert_edl_safety(args.partition, args.lun, read_actions)
        run_edl(args.edl_dir, args.loader, f"readback-{args.partition}", read_actions)
        rb_sha = sha256_file(rb_path)
        if rb_sha != bk_sha:
            raise SystemExit(f"CRITICAL: Readback SHA-256 mismatch ({rb_sha} != {bk_sha})!")
        print(f"[edl] {args.partition} readback verified 100% ({rb_sha[:12]}...)", flush=True)

    if not args.no_reset:
        run_edl(args.edl_dir, args.loader, "setactiveslot-b", ["setactiveslot", "b"])
        run_edl(args.edl_dir, args.loader, "reset-system", ["reset", "--resetmode=system"], timeout=60)
    print("EDL_RESTORE_VERIFIED_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
