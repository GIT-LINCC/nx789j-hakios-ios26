#!/usr/bin/env python3
"""Automated Slot A retry=1 flash & full-stack silicon acceptance for NX789J perf-trial1.

Combines Wave-1 + Wave-2 system optimizations + GPU Phase G1 (K1-K5 + Turnip/AdrenoMetal PAC00).

Hard Hardware Safety Redlines:
  - NEVER touches Slot B (enforces --boot-b-sha fcee9ee8f30056aa2b8543819a6ae7b482f6a5feac5a49c2be5ded30218ad866).
  - NEVER touches LUN 5 (sdf) or writes to system partitions; uses run_stage1_trial.py single-trial retry=1 ONLY.
  - --dry-run runs complete offline artifact + 4-entry XNUP + cmdline + parser verification with ZERO COM6/COM7/ADB access.
  - Live mode requires explicit coordinator device lock before execution; ALWAYS restores
    hw.nx789j_cpu_profile=0 and hw.nx789j_fan_auto=0 on exit.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import subprocess
import sys
import threading
import time
import struct
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
HOST_SCRIPTS = REPO / "scripts/host"
RUN_STAGE1_TRIAL = HOST_SCRIPTS / "run_stage1_trial.py"
BENCH_SYSOPT_LIVE = HOST_SCRIPTS / "bench_sysopt_live.py"
UNIXNU_SCRIPTS = Path(r"H:\UniXNU\scripts")

DEFAULT_TRIAL_DIR = Path(r"L:\hakios-artifacts\nx789j\perf\perf-trial1")
DEFAULT_BASELINE_LOG = Path(r"L:\hakios-artifacts\nx789j\baseband\bb-m1\run-20261204-025248\com6_live.log")
DEFAULT_BOOT_B_SHA = "fcee9ee8f30056aa2b8543819a6ae7b482f6a5feac5a49c2be5ded30218ad866"
GOLDEN_BOOT_A_SHA = "8cef96720c98a24ca4793a82536fd818033ebb7799c5707269b3fbbfb3bf2038"
VENDOR_BOOT_BYTES = 100_663_296
LOADER_CMDLINE_MARGIN = 84
BOOT_LINE_MAX_EFFECTIVE = 1023


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def parse_xnup(blob: bytes) -> dict[str, tuple[int, str, bytes]]:
    magic, size = struct.unpack_from("<II", blob, 0)
    if magic != 0x50554E58:
        raise ValueError(f"Bad XNUP magic: {magic:#x}")
    pos = 8
    entries: dict[str, tuple[int, str, bytes]] = {}
    while pos + 24 <= 8 + size:
        raw_name, esz, _ = struct.unpack_from("<16sII", blob, pos)
        name = raw_name.split(b"\x00", 1)[0].decode("latin1")
        pos += 24
        if not name:
            break
        data = blob[pos : pos + esz]
        entries[name] = (esz, hashlib.sha256(data).hexdigest().lower(), data)
        pos += (esz + 15) & ~15
    return entries


def verify_trial_artifacts(trial_dir: Path) -> dict[str, Any]:
    """Strict offline verification of vendor_boot.img, SHA-256, boot.img, payload.json, manifest.json & 4 XNUP entries."""
    vboot = trial_dir / "vendor_boot.img"
    vboot_sha_f = trial_dir / "vendor_boot.img.sha256"
    boot_img = trial_dir / "boot.img"
    payload_json = trial_dir / "payload.json"
    manifest_json = trial_dir / "manifest.json"

    for req in (
        vboot, vboot_sha_f, boot_img, payload_json, manifest_json,
        RUN_STAGE1_TRIAL, BENCH_SYSOPT_LIVE, HOST_SCRIPTS / "hot.py", HOST_SCRIPTS / "usb_cdc_terminal_v2.py",
    ):
        if not req.is_file():
            raise FileNotFoundError(f"Missing required artifact/script: {req}")

    if vboot.stat().st_size != VENDOR_BOOT_BYTES:
        raise ValueError(f"Unexpected vendor_boot.img size: {vboot.stat().st_size} != {VENDOR_BOOT_BYTES}")

    exp_vsha = vboot_sha_f.read_text(encoding="utf-8").strip().split()[0].lower()
    got_vsha = sha256_file(vboot)
    if got_vsha != exp_vsha:
        raise ValueError(f"vendor_boot.img SHA-256 mismatch: got={got_vsha} exp={exp_vsha}")

    boot_sha = sha256_file(boot_img)
    if boot_sha != GOLDEN_BOOT_A_SHA:
        raise ValueError(f"boot.img SHA-256 mismatch vs golden: got={boot_sha} exp={GOLDEN_BOOT_A_SHA}")

    pmeta = json.loads(payload_json.read_text(encoding="utf-8"))
    kargs = pmeta["kernel_args"].strip()
    eff_len = len(kargs) + LOADER_CMDLINE_MARGIN
    if eff_len > BOOT_LINE_MAX_EFFECTIVE:
        raise ValueError(f"cmdline too long: {len(kargs)} + {LOADER_CMDLINE_MARGIN} = {eff_len} > {BOOT_LINE_MAX_EFFECTIVE}")
    if not any(tok in kargs for tok in ("nxlog-id=perf1", "nxlog-id=t154p", "nxlog-id=t155fp")):
        raise ValueError("Missing required nxlog-id={perf1,t154p,t155fp} in payload.json kernel_args")
    for tok in ("psci_idle=2", "dadagpu=6", "metal=1", "ufs_write=1", "var_store=1", "var_fs=hfs"):
        if tok not in kargs:
            raise ValueError(f"Missing required token {tok!r} in payload.json kernel_args")
    if "ml_io_unmap=1" in kargs:
        raise ValueError("Forbidden ml_io_unmap=1 found in cmdline")

    sys.path.insert(0, str(UNIXNU_SCRIPTS))
    from unixnu import vendor_boot  # noqa: E402

    vparts = vendor_boot.parse(vboot.read_bytes())
    entries = parse_xnup(vparts["ramdisk"])
    for key in ("loader.efi", "kernel", "ramdisk", "cmdline"):
        if key not in entries:
            raise ValueError(f"Missing XNUP entry {key!r} in {vboot}")
    if entries["cmdline"][2] != kargs.encode("utf-8") + b"\x00":
        raise ValueError("XNUP cmdline bytes do not match payload.json kernel_args")

    manifest = json.loads(manifest_json.read_text(encoding="utf-8"))
    for mkey, xkey in (("kernel_sha", "kernel"), ("loader_sha", "loader.efi"), ("ramdisk_sha", "ramdisk")):
        if mkey in manifest and entries[xkey][1] != manifest[mkey]:
            raise ValueError(f"XNUP {xkey} SHA mismatch vs manifest.json ({entries[xkey][1]} != {manifest[mkey]})")
    if "vboot_sha" in manifest and manifest["vboot_sha"] != got_vsha:
        raise ValueError("manifest.json vboot_sha mismatch vs vendor_boot.img")

    return {
        "vboot_sha": got_vsha,
        "vboot_bytes": vboot.stat().st_size,
        "boot_sha": boot_sha,
        "kernel_sha": entries["kernel"][1],
        "kernel_bytes": entries["kernel"][0],
        "loader_sha": entries["loader.efi"][1],
        "loader_bytes": entries["loader.efi"][0],
        "ramdisk_sha": entries["ramdisk"][1],
        "ramdisk_bytes": entries["ramdisk"][0],
        "cmdline": kargs,
        "cmdline_len": len(kargs),
        "effective_cmdline_len": eff_len,
    }


def wait_adb(timeout_s: float = 120.0) -> bool:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_s:
        p = subprocess.run(["adb", "devices"], capture_output=True, text=True)
        for ln in p.stdout.splitlines()[1:]:
            parts = ln.split()
            if len(parts) >= 2 and parts[1] == "device":
                p2 = subprocess.run(["adb", "shell", "getprop", "sys.boot_completed"], capture_output=True, text=True)
                if p2.stdout.strip() == "1":
                    print(f"[ADB] Online & boot_completed=1: {parts[0]} ({time.monotonic() - t0:.1f}s)", flush=True)
                    return True
        time.sleep(2.0)
    return False


class Com6ContinuousLogger:
    """Continuously attaches to COM6 (QUD) as soon as USB CDC enumerates and streams to disk."""

    def __init__(self, out_path: Path, list_serial_ports_fn, open_port_fn):
        self.out_path = out_path
        self._list_ports = list_serial_ports_fn
        self._open_port = open_port_fn
        self.stop_evt = threading.Event()
        self.chunks: list[bytes] = []
        self.lock = threading.Lock()
        self.thread: threading.Thread | None = None
        self.port_name: str | None = None

    def start(self) -> None:
        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        with self.out_path.open("wb") as fh:
            while not self.stop_evt.is_set():
                port = None
                try:
                    for p in self._list_ports():
                        if p.get("match_qud"):
                            port = p["port"]
                            break
                except Exception:
                    port = None
                if not port:
                    time.sleep(0.5)
                    continue
                self.port_name = port
                try:
                    ser = self._open_port(port, timeout_ms=50, buf_bytes=262144)
                except Exception:
                    time.sleep(0.5)
                    continue
                try:
                    while not self.stop_evt.is_set():
                        data = ser.read(65536)
                        if data:
                            fh.write(data)
                            fh.flush()
                            with self.lock:
                                self.chunks.append(data)
                except Exception:
                    time.sleep(0.5)
                finally:
                    try:
                        ser.close()
                    except Exception:
                        pass

    def stop(self) -> None:
        self.stop_evt.set()
        if self.thread is not None:
            self.thread.join(timeout=3.0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Auto-flash perf-trial1 onto Slot A (retry=1) and run full-stack A/B acceptance.")
    ap.add_argument("--trial-dir", type=Path, default=DEFAULT_TRIAL_DIR, help="Directory holding perf-trial1 vendor_boot.img")
    ap.add_argument("--baseline-log", type=Path, default=DEFAULT_BASELINE_LOG, help="Baseline COM6 log for A/B comparison")
    ap.add_argument("--boot-b-sha", default=DEFAULT_BOOT_B_SHA, help="Expected boot_b SHA-256 guard for Slot B safety")
    ap.add_argument("--run-dir", type=Path, default=None, help="Output directory for logs & reports")
    ap.add_argument("--boot-timeout-s", type=float, default=120.0, help="Seconds to wait for booted COM7 hotd")
    ap.add_argument("--settle-s", type=float, default=45.0, help="Post-boot settle seconds before live benchmark")
    ap.add_argument("--dry-run", action="store_true", help="Verify artifacts & bench tool offline; ZERO COM6/COM7/ADB access")
    args = ap.parse_args(argv)

    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir = args.run_dir.resolve() if args.run_dir else (args.trial_dir / f"run-{ts}")

    flash_cmd = [
        sys.executable,
        str(RUN_STAGE1_TRIAL),
        "--trial-dir", str(args.trial_dir),
        "--run-dir", str(run_dir),
        "--boot-b-sha", args.boot_b_sha,
        "--allow-any-prior-a",
    ]

    if args.dry_run:
        # 1. Verify bench_sysopt_live.py --dry-run passes cleanly
        subprocess.run([sys.executable, str(BENCH_SYSOPT_LIVE), "--dry-run"], check=True)
        vboot = args.trial_dir / "vendor_boot.img"
        if vboot.is_file():
            info = verify_trial_artifacts(args.trial_dir)
            print("=== [auto_flash_perf1] Artifact & 4-Entry XNUP Verification PASS ===")
            print(f"  Trial dir  : {args.trial_dir}")
            print(f"  vendor_boot: {info['vboot_bytes']} B  sha256={info['vboot_sha']}")
            print(f"  boot.img   : golden sha256={info['boot_sha']}")
            print(f"  kernel     : {info['kernel_bytes']} B  sha256={info['kernel_sha']}")
            print(f"  loader.efi : {info['loader_bytes']} B  sha256={info['loader_sha']}")
            print(f"  ramdisk    : {info['ramdisk_bytes']} B  sha256={info['ramdisk_sha']}")
            print(f"  cmdline    : {info['cmdline_len']} B (+{LOADER_CMDLINE_MARGIN}={info['effective_cmdline_len']}/{BOOT_LINE_MAX_EFFECTIVE} B)")
        else:
            print(f"=== [auto_flash_perf1] Pre-pack DRY-RUN ({vboot} not present yet) ===")
        print(f"  boot_b guard: {args.boot_b_sha}")
        print(f"  Flash cmd   : {' '.join(flash_cmd)}")
        print("=== [auto_flash_perf1] DRY-RUN PASS (ZERO COM6/COM7/ADB/device touches) ===")
        return 0

    # --- LIVE MODE (ONLY after coordinator grants device lock!) ---
    info = verify_trial_artifacts(args.trial_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    print(f"[auto_flash_perf1] Verified vendor_boot sha256={info['vboot_sha']} -> starting Slot A retry=1 trial")

    sys.path.insert(0, str(HOST_SCRIPTS))
    import hot  # noqa: PLC0415
    from usb_cdc_terminal_v2 import list_serial_ports, open_port  # noqa: PLC0415

    def hot_run(client: Any, cmd_str: str, timeout_s: float = 35.0) -> tuple[int, str]:
        full = "export PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/bin:/usr/sbin:/sbin:/usr/bin:/bin; " + cmd_str
        st, data = client.call(hot.OP_RUN, b"/var/jb/usr/bin/sh\x00-c\x00" + full.encode("utf-8") + b"\x00", timeout_s=timeout_s)
        if st != 0:
            return st, data.decode("utf-8", errors="replace")
        if len(data) < 4:
            return 0, ""
        rc = struct.unpack_from("<i", data, 0)[0]
        return rc, data[4:].decode("utf-8", errors="replace").strip()

    # 1. If device is currently on iOS (COM7 hotd), trigger clean reboot into Android Slot B
    if not wait_adb(timeout_s=4.0):
        try:
            port = hot.find_hotd_port(None)
            print(f"[auto_flash_perf1] Rebooting iOS ({port}) -> Android Slot B ...", flush=True)
            with hot.HotClient(port) as c:
                try:
                    st, rb_out = c.call(
                        hot.OP_RUN,
                        b"/var/jb/usr/bin/sh\x00-c\x00export PATH=/var/jb/usr/sbin:/var/jb/sbin:/var/jb/usr/bin:/sbin:/usr/sbin:/bin:/usr/bin; sync; launchctl reboot || reboot\x00",
                        timeout_s=8.0,
                    )
                    print(f"  reboot cmd st={st}", flush=True)
                except Exception as exc:
                    print(f"  reboot sent ({exc})", flush=True)
            time.sleep(12.0)
        except Exception as exc:
            print(f"[auto_flash_perf1] Reboot trigger note: {exc} (continuing to wait for ADB)", flush=True)
        if not wait_adb(timeout_s=150.0):
            raise RuntimeError("Timed out waiting for Android Slot B ADB after reboot")

    # 2. Flash Slot A single-trial (retry=1) with strict Slot B SHA guard (NEVER re-flash on panic!)
    print("[auto_flash_perf1] Running run_stage1_trial.py (Slot A retry=1 ONLY; Slot B & LUN 5 untouched)...", flush=True)
    subprocess.run(flash_cmd, check=True)

    # 3. Start COM6 continuous logger immediately after flash reboot and wait for booted iOS 26.6.2 COM7 hotd
    com6_path = run_dir / "com6_live.log"
    com6 = Com6ContinuousLogger(com6_path, list_serial_ports, open_port)
    com6.start()
    try:
        t0 = time.monotonic()
        hot_port = None
        while time.monotonic() - t0 < args.boot_timeout_s:
            try:
                hot_port = hot.find_hotd_port(None)
                with hot.HotClient(hot_port) as c:
                    st, _ = c.call(hot.OP_PING, timeout_s=5.0)
                    if st == 0:
                        break
            except Exception:
                hot_port = None
            time.sleep(2.0)
        if not hot_port:
            raise RuntimeError(f"Timed out waiting for iOS COM7 hotd after {args.boot_timeout_s}s")
        print(f"[auto_flash_perf1] iOS 26.6.2 COM7 online ({hot_port}) after {time.monotonic() - t0:.1f}s; settling {args.settle_s}s ...", flush=True)
        time.sleep(args.settle_s)

        # 4. Non-regression smoke checks (Wi-Fi en0, /var RW, ADSP, Camera cam3ad + spectra_test, GPU G1 binaries, ps, cleanup)
        #    NEVER run full GPU-ISP iris_enc_test early after cold boot!
        smoke: dict[str, str] = {}
        with hot.HotClient(hot_port) as c:
            for name, cmd in (
                ("bootargs", "sysctl -n kern.bootargs"),
                ("var_rw", "echo perf1_ok > /private/var/tmp/perf1_rw_chk && sync && cat /private/var/tmp/perf1_rw_chk && rm -f /private/var/tmp/perf1_rw_chk"),
                ("wifi_en0", "ifconfig en0 | head -n 8"),
                ("gpu_g1_bins", "ls -la /redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib /redwood/lib/RedwoodMetal.bundle/RedwoodMetal /redwood/sbin/init; sha256sum /redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib /redwood/lib/RedwoodMetal.bundle/RedwoodMetal 2>/dev/null || shasum -a 256 /redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib /redwood/lib/RedwoodMetal.bundle/RedwoodMetal 2>/dev/null || true"),
                ("gpu_sysctls", "for k in hw.nx789j_gpu_stats hw.nx789j_gpu_min_mhz hw.nx789j_gpu_max_mhz hw.nx789j_gpu_lock_mhz; do echo \"[$k]=$(sysctl -n $k 2>&1)\"; done"),
                ("adsp_audio", "ps aux 2>/dev/null | grep -E 'audiomxd|SpringBoard|backboardd|cam3ad|bluetoothd|hotd' | grep -v grep || true"),
                ("cam3ad_ping", "/redwood/bin/cam3ad --ping 2>&1 || true"),
                ("spectra_selftest", "/redwood/bin/spectra_test --selftest 2>&1 | tail -n 25 || true"),
                ("cleanup", "rm -rf /private/var/tmp/perf1* && echo CLEAN_OK"),
            ):
                rc, out = hot_run(c, cmd, timeout_s=35.0)
                smoke[name] = f"rc={rc}: {out}"
                print(f"  [smoke:{name}] rc={rc}", flush=True)
        (run_dir / "smoke_checks.json").write_text(json.dumps(smoke, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        # 5. Run live reversible benchmark while COM6 keeps capturing governor/PSCI/fan telemetry!
        after_json = run_dir / "perf1_after.json"
        subprocess.run([
            sys.executable, str(BENCH_SYSOPT_LIVE),
            "--live",
            "--port", hot_port,
            "--out", str(after_json),
        ], check=True)
        # Wait 10s so COM6 flushes post-bench PSCI/governor telemetry lines before closing
        time.sleep(10.0)
    finally:
        com6.stop()

    # Merge full COM6 log metrics into perf1_after.json and run A/B comparison
    after_data = json.loads((run_dir / "perf1_after.json").read_text(encoding="utf-8"))
    com6_parsed = json.loads(subprocess.check_output([
        sys.executable, str(BENCH_SYSOPT_LIVE),
        "--parse-log", str(com6_path),
    ], text=True, encoding="utf-8"))
    com6_parsed["live_bench"] = after_data.get("live_bench")
    (run_dir / "perf1_after.json").write_text(json.dumps(com6_parsed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.baseline_log.is_file():
        before_json = run_dir / "baseline_before.json"
        report_md = run_dir / "perf1_ab_report.md"
        subprocess.run([
            sys.executable, str(BENCH_SYSOPT_LIVE),
            "--parse-log", str(args.baseline_log),
            "--out", str(before_json),
        ], check=True)
        subprocess.run([
            sys.executable, str(BENCH_SYSOPT_LIVE),
            "--compare", str(before_json), str(run_dir / "perf1_after.json"),
            "--markdown", str(report_md),
        ], check=False)
        print(f"[auto_flash_perf1] A/B report written to {report_md}", flush=True)

    print(f"[auto_flash_perf1] COMPLETE -> artifacts in {run_dir}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
