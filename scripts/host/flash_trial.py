#!/usr/bin/env python3
"""Unified one-command NX789J Slot A single-trial (retry=1) flasher.

Handles both starting states automatically:
  - Device already in Android (ADB online) -> flashes Slot A directly via run_stage1_trial.py.
  - Device currently in iOS (COM7 / hotd online) -> triggers clean reboot via
    `/jb/bin/sh -c "/jb/usr/bin/sync; /jb/usr/sbin/reboot"`, waits for Android ADB
    (`sys.boot_completed == 1`), then flashes Slot A via run_stage1_trial.py.

Hard safety guarantees (delegated to & enforced with run_stage1_trial.py):
  - Always runs offline `--dry-run` pre-flight validation BEFORE touching the phone.
  - Strictly Slot A single-trial (`retry=1`) only; NEVER touches Slot B or LUN 5 (`sdf`).
  - Defaults to verified DualBoot v9 `boot_b` SHA-256 (`fcee9ee8...`) and `--allow-any-prior-a`.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys
import time

SCRIPT_DIR = Path(__file__).resolve().parent
HOT_PY = SCRIPT_DIR / "hot.py"
RUN_STAGE1_TRIAL_PY = SCRIPT_DIR / "run_stage1_trial.py"

VERIFIED_DUALBOOT_V9_BOOT_B_SHA = (
    "fcee9ee8f30056aa2b8543819a6ae7b482f6a5feac5a49c2be5ded30218ad866"
)
IOS_SHELL = "/jb/bin/sh"
IOS_REBOOT_CMD = "/jb/usr/bin/sync; /jb/usr/sbin/reboot"


def _adb_base(serial: str | None) -> list[str]:
    return ["adb", "-s", serial] if serial else ["adb"]


def adb_devices(serial: str | None = None) -> list[str]:
    res = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=15)
    found: list[str] = []
    for line in res.stdout.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1] == "device":
            if serial is None or parts[0] == serial:
                found.append(parts[0])
    return found


def adb_boot_completed(serial: str | None = None) -> bool:
    if not adb_devices(serial):
        return False
    res = subprocess.run(
        _adb_base(serial) + ["shell", "getprop", "sys.boot_completed"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    return res.returncode == 0 and res.stdout.strip() == "1"


def hot_ping(port: str | None = None, timeout_s: float = 10.0) -> tuple[bool, str]:
    cmd = [sys.executable, str(HOT_PY)]
    if port:
        cmd += ["--port", port]
    cmd += ["ping"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        out = (res.stdout + "\n" + res.stderr).strip()
        return (res.returncode == 0 and "status=0" in res.stdout), out
    except subprocess.TimeoutExpired:
        return False, "hot.py ping timed out"


def trigger_ios_reboot(port: str | None = None) -> None:
    cmd = [sys.executable, str(HOT_PY)]
    if port:
        cmd += ["--port", port]
    cmd += ["run", IOS_SHELL, "-c", IOS_REBOOT_CMD]
    print(f"[flash_trial] Triggering iOS reboot via hotd: {' '.join(cmd)}", flush=True)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        combined = (res.stdout + "\n" + res.stderr).strip()
        if res.returncode == 0:
            print("[flash_trial] iOS reboot command returned exit=0", flush=True)
        elif re.search(r"winerr=995|Timed out waiting for HOTR|ClearCommError|WriteFile", combined):
            print(
                "[flash_trial] iOS USB-CDC dropped mid-reboot as expected (device rebooting to Slot B)",
                flush=True,
            )
        else:
            raise RuntimeError(f"Unexpected hot.py reboot failure (rc={res.returncode}):\n{combined}")
    except subprocess.TimeoutExpired:
        print(
            "[flash_trial] hot.py timed out after issuing reboot (USB drop during reboot)",
            flush=True,
        )


def wait_for_android_adb(serial: str | None, timeout_s: float, settle_s: float) -> None:
    print(f"[flash_trial] Waiting up to {timeout_s:.0f}s for Android ADB (sys.boot_completed=1)...", flush=True)
    deadline = time.monotonic() + timeout_s
    last_log = 0.0
    while time.monotonic() < deadline:
        if adb_boot_completed(serial):
            print(f"[flash_trial] Android ADB ready (sys.boot_completed=1); settling {settle_s:.1f}s...", flush=True)
            if settle_s > 0:
                time.sleep(settle_s)
            return
        now = time.monotonic()
        if now - last_log >= 9.0:
            devs = adb_devices(serial)
            state = f"devices={devs} (booting)" if devs else "no adb device yet"
            print(f"[flash_trial]   waiting... {state}", flush=True)
            last_log = now
        time.sleep(3.0)
    raise TimeoutError(f"Timed out after {timeout_s:.0f}s waiting for Android ADB")


def wait_for_ios_hotd(port: str | None, timeout_s: float) -> str:
    print(f"[flash_trial] Waiting up to {timeout_s:.0f}s for iOS hotd (COM7) after Slot A boot...", flush=True)
    deadline = time.monotonic() + timeout_s
    # Give the phone time to actually reboot out of Android first.
    time.sleep(10.0)
    while time.monotonic() < deadline:
        ok, out = hot_ping(port, timeout_s=8.0)
        if ok:
            print(f"[flash_trial] iOS hotd online: {out}", flush=True)
            return out
        time.sleep(3.0)
    raise TimeoutError(f"Timed out after {timeout_s:.0f}s waiting for iOS hotd")


def build_stage1_cmd(args: argparse.Namespace, *, dry_run: bool = False) -> list[str]:
    cmd = [
        sys.executable,
        str(RUN_STAGE1_TRIAL_PY),
        "--trial-dir",
        str(args.trial_dir.resolve()),
        "--boot-b-sha",
        args.boot_b_sha,
    ]
    if not args.strict_prior_a:
        cmd.append("--allow-any-prior-a")
    if args.serial:
        cmd += ["--serial", args.serial]
    if args.backup_dir:
        cmd += ["--backup-dir", str(args.backup_dir.resolve())]
    if args.adb_retries is not None:
        cmd += ["--adb-retries", str(args.adb_retries)]
    if args.post_write_settle is not None:
        cmd += ["--post-write-settle", str(args.post_write_settle)]
    if dry_run:
        cmd.append("--dry-run")
    return cmd


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Unified NX789J iOS/Android -> Slot A single-trial (retry=1) flasher"
    )
    ap.add_argument("--trial-dir", type=Path, required=True, help="Directory with boot.img, vendor_boot.img, payload.json")
    ap.add_argument("--boot-b-sha", default=VERIFIED_DUALBOOT_V9_BOOT_B_SHA, help="Expected Slot B boot_b SHA-256 (default: DualBoot v9)")
    ap.add_argument("--strict-prior-a", action="store_true", help="Do NOT pass --allow-any-prior-a to run_stage1_trial.py")
    ap.add_argument("--serial", default=None, help="Explicit ADB device serial")
    ap.add_argument("--port", default=None, help="Explicit hotd COM port (default: auto-detect VID_1209&PID_316E&MI_02)")
    ap.add_argument("--backup-dir", type=Path, default=None, help="Optional override backup dir for run_stage1_trial.py")
    ap.add_argument("--adb-retries", type=int, default=None, help="Forwarded --adb-retries")
    ap.add_argument("--post-write-settle", type=float, default=None, help="Forwarded --post-write-settle")
    ap.add_argument("--adb-timeout", type=float, default=150.0, help="Seconds to wait for Android ADB after iOS reboot (default: 150)")
    ap.add_argument("--adb-settle", type=float, default=3.0, help="Seconds to settle after sys.boot_completed=1 (default: 3)")
    ap.add_argument("--wait-ios", action="store_true", help="Also wait for iOS hotd (COM7) to come back online after Slot A reboot")
    ap.add_argument("--ios-timeout", type=float, default=120.0, help="Seconds to wait for iOS hotd when --wait-ios is set (default: 120)")
    ap.add_argument("--dry-run", action="store_true", help="Run offline pre-flight check only (ZERO device touches)")
    args = ap.parse_args(argv)

    # Step 1: Always validate images offline BEFORE rebooting or touching the phone.
    dry_cmd = build_stage1_cmd(args, dry_run=True)
    print(f"[flash_trial] Pre-flight check: {' '.join(dry_cmd)}", flush=True)
    dry_res = subprocess.run(dry_cmd)
    if dry_res.returncode != 0:
        return dry_res.returncode
    if args.dry_run:
        return 0

    # Step 2: Detect current OS (Android ADB vs iOS hotd).
    if adb_boot_completed(args.serial):
        print("[flash_trial] Device already in Android (ADB ready); skipping iOS reboot.", flush=True)
    elif adb_devices(args.serial):
        print("[flash_trial] Android ADB detected (still booting); waiting for sys.boot_completed=1...", flush=True)
        wait_for_android_adb(args.serial, args.adb_timeout, args.adb_settle)
    else:
        ok, out = hot_ping(args.port, timeout_s=8.0)
        if not ok:
            # One retry in case USB just woke up from suspend / replug.
            time.sleep(1.5)
            ok, out = hot_ping(args.port, timeout_s=10.0)
        if not ok:
            raise RuntimeError(
                f"Neither Android ADB nor iOS hotd responded.\nLast hot.py ping output:\n{out}"
            )
        print(f"[flash_trial] Device currently in iOS: {out}", flush=True)
        trigger_ios_reboot(args.port)
        wait_for_android_adb(args.serial, args.adb_timeout, args.adb_settle)

    # Step 3: Execute Slot A single-trial (retry=1) flash via run_stage1_trial.py.
    flash_cmd = build_stage1_cmd(args, dry_run=False)
    print(f"[flash_trial] Flashing Slot A (retry=1): {' '.join(flash_cmd)}", flush=True)
    res = subprocess.run(flash_cmd)
    if res.returncode != 0:
        return res.returncode

    if args.wait_ios:
        wait_for_ios_hotd(args.port, args.ios_timeout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
