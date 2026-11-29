#!/usr/bin/env python3
"""Emergency Qualcomm EDL (9008 / Firehose) restore helper for NX789J boot_b (LUN 4).

Strictly writes ONLY the requested boot partition on LUN 4 (refuses LUN 5 unconditionally),
verifies 100% SHA-256 readback before resetting, sets active slot to B, and reboots into
stock Android _b.

SPDX-License-Identifier: BSD-2-Clause-Patent
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional

MIB = 1024 * 1024


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 * MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def run_edl(edl_dir: Path, loader: Path, label: str, actions: List[str], timeout: int = 240) -> None:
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


def main() -> int:
    ap = argparse.ArgumentParser(description="Restore stock boot_b (LUN 4) via Qualcomm EDL / bkerler edl.py.")
    ap.add_argument("--backup", type=Path, required=True, help="Path to golden stock boot_b.img backup")
    ap.add_argument("--loader", type=Path, required=True, help="Path to SM8750 / NX789J Firehose programmer (.elf/.bin)")
    ap.add_argument("--edl-dir", type=Path, required=True, help="Path to bkerler/edl checkout containing edl.py")
    ap.add_argument("--partition", default="boot_b", choices=("boot_b", "boot_a"), help="Target partition on LUN 4 (default: boot_b)")
    ap.add_argument("--lun", type=int, default=4, help="Target UFS LUN (must be 4; LUN 5 is strictly blocked)")
    ap.add_argument("--expected-sha256", default=None, help="Optional SHA-256 to check --backup against (auto-reads sha256sums.json if present)")
    ap.add_argument("--no-reset", action="store_true", help="Skip setactiveslot b + system reset after verified write")
    args = ap.parse_args()

    if args.lun != 4:
        raise SystemExit(f"SAFETY BLOCK: Refusing --lun {args.lun} (boot_a/boot_b reside on LUN 4; LUN 5 is strictly read-only!).")
    if not args.backup.is_file():
        raise SystemExit(f"Backup image not found: {args.backup}")
    if not args.loader.is_file():
        raise SystemExit(f"Firehose loader not found: {args.loader}")
    if not (args.edl_dir / "edl.py").is_file():
        raise SystemExit(f"edl.py not found in --edl-dir: {args.edl_dir}")

    expected = args.expected_sha256.lower() if args.expected_sha256 else None
    manifest = args.backup.parent / "sha256sums.json"
    if expected is None and manifest.is_file():
        m = json.loads(manifest.read_text(encoding="utf-8"))
        info = m.get("partitions", {}).get(args.partition)
        if info and "sha256" in info:
            expected = str(info["sha256"]).lower()

    bk_sha = sha256_file(args.backup)
    if expected and bk_sha != expected:
        raise SystemExit(f"Backup SHA-256 mismatch: {bk_sha} != {expected}")
    print(f"[edl] Verified local backup {args.backup.name} ({args.backup.stat().st_size} B, sha256={bk_sha[:12]}...)", flush=True)

    run_edl(args.edl_dir, args.loader, f"write-{args.partition}", ["w", args.partition, str(args.backup.resolve()), f"--lun={args.lun}"])

    with tempfile.TemporaryDirectory(prefix="nx789j-edl-rb-") as td:
        rb_path = Path(td) / f"{args.partition}_readback.img"
        run_edl(args.edl_dir, args.loader, f"readback-{args.partition}", ["r", args.partition, str(rb_path), f"--lun={args.lun}"])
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
