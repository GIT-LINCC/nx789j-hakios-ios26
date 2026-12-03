#!/usr/bin/env python3
"""Phase G2 live A/B GPU benchmark runner for NX789J (SM8750 / Adreno 830 / iOS 26).

SAFETY:
  - Must ONLY be invoked AFTER obtaining the COM7 device lock from @coordinator.
  - Strictly uses COM7 hotd (/private/var/redwood-hot/gpu-g2/) — NEVER touches
    Slot B, LUN 5 (sdf), or system rootfs files permanently.
  - Supports zero-reboot A/B testing of:
      1. Baseline vs G1 Turnip (libvulkan_freedreno.dylib vs libvulkan_freedreno_gpu1.dylib)
         via `redwood_vk_bench --turnip <path> --json`.
      2. Metal 4-Pass PBR (Shadow + RGBA16F HDR + 65K Particles + Bloom/ACES) with
         M3 game-tier OFF (REDWOOD_GAME_MODE=0, 4 MiB blocks) vs ON (REDWOOD_GAME_MODE=1, 16 MiB blocks).
      3. Staging & launching Redwood3DBench.app / vkQuake.app (+ LibreQuake pak0.pak).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HOT_PY = Path(r"H:\nx789j-hakios-ios26\scripts\hot\hot.py")
XIAOXIN_OUT = "/root/hakios-nx789j-gpu/out"
XIAOXIN_GAMES = "/root/hakios-nx789j-gpu/games/staged"
DEVICE_DIR = "/private/var/redwood-hot/gpu-g2"


def hot(port: str, *args: str, timeout: int = 180) -> str:
    cmd = [sys.executable, str(HOT_PY), "--port", port, *args]
    print(f"[HOT] {' '.join(cmd)}", flush=True)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        print(f"[HOT FAIL] rc={r.returncode}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}", file=sys.stderr)
        raise RuntimeError(f"hot.py failed: {args}")
    return r.stdout


def pull_from_xiaoxin(remote_path: str, local_path: Path) -> Path:
    local_path.parent.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "xiaoxin", f"wsl -d Ubuntu-24.04 -u root -- cat {remote_path}"],
        capture_output=True,
        check=True,
    )
    local_path.write_bytes(r.stdout)
    return local_path


def parse_json_results(output: str) -> list[dict]:
    results = []
    for line in output.splitlines():
        m = re.search(r"JSON_RESULT:(\{.*\})", line)
        if m:
            results.append(json.loads(m.group(1)))
    return results


def stage_binaries_on_device(port: str, cache_dir: Path) -> None:
    hot(port, "exec", f"mkdir -p {DEVICE_DIR}/Redwood3DBench.app")
    files = [
        (f"{XIAOXIN_OUT}/redwood_vk_bench", cache_dir / "redwood_vk_bench", f"{DEVICE_DIR}/redwood_vk_bench", True),
        (f"{XIAOXIN_OUT}/libvulkan_freedreno_gpu1.dylib", cache_dir / "libvulkan_freedreno_gpu1.dylib", f"{DEVICE_DIR}/libvulkan_freedreno_gpu1.dylib", True),
        (f"{XIAOXIN_OUT}/Redwood3DBench.app/Redwood3DBench", cache_dir / "Redwood3DBench", f"{DEVICE_DIR}/Redwood3DBench.app/Redwood3DBench", True),
        (f"{XIAOXIN_OUT}/Redwood3DBench.app/Info.plist", cache_dir / "Info.plist", f"{DEVICE_DIR}/Redwood3DBench.app/Info.plist", False),
    ]
    for remote_src, local_tmp, dev_dst, make_exec in files:
        pull_from_xiaoxin(remote_src, local_tmp)
        hot(port, "put", str(local_tmp), dev_dst, timeout=300)
        if make_exec:
            hot(port, "exec", f"chmod 755 {dev_dst}")


def run_ab_turnip(port: str, frames: int) -> dict:
    report: dict = {}
    for tag, icd in [
        ("baseline_turnip", "/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib"),
        ("g1_turnip_opt", f"{DEVICE_DIR}/libvulkan_freedreno_gpu1.dylib"),
    ]:
        out = hot(
            port,
            "exec",
            f"{DEVICE_DIR}/redwood_vk_bench --turnip {icd} --suite all --frames {frames} --json",
            timeout=240,
        )
        print(out)
        report[tag] = parse_json_results(out)
    return report


def run_ab_metal(port: str, frames: int) -> dict:
    report: dict = {}
    for tag, env_prefix in [
        ("metal_4mb_legacy", "REDWOOD_GAME_MODE=0 M2V_BLOCK_MB=4 METAL2VULKAN_RESERVE_IDLE_MS=5000 METAL2VULKAN_RESERVE_LOW_WATER_MB=1"),
        ("metal_16mb_g1_m3", "REDWOOD_GAME_MODE=1 M2V_BLOCK_MB=16 METAL2VULKAN_RESERVE_IDLE_MS=15000 METAL2VULKAN_RESERVE_LOW_WATER_MB=8"),
    ]:
        out = hot(
            port,
            "exec",
            f"{env_prefix} {DEVICE_DIR}/Redwood3DBench.app/Redwood3DBench --headless --frames {frames} --json",
            timeout=240,
        )
        print(out)
        report[tag] = parse_json_results(out)
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Phase G2 NX789J live GPU A/B benchmark runner")
    ap.add_argument("--port", default="COM7", help="hotd serial port (default COM7)")
    ap.add_argument("--mode", choices=["stage", "ab-turnip", "ab-metal", "all"], default="all")
    ap.add_argument("--frames", type=int, default=60)
    ap.add_argument("--cache-dir", default=r"L:\hakios-artifacts\nx789j\gpu-g2-cache")
    ap.add_argument("--out-json", default="")
    args = ap.parse_args()

    cache_dir = Path(args.cache_dir)
    if args.mode in ("stage", "all"):
        stage_binaries_on_device(args.port, cache_dir)

    combined: dict = {}
    if args.mode in ("ab-turnip", "all"):
        combined["turnip_ab"] = run_ab_turnip(args.port, args.frames)
    if args.mode in ("ab-metal", "all"):
        combined["metal_ab"] = run_ab_metal(args.port, args.frames)

    if args.out_json:
        Path(args.out_json).write_text(json.dumps(combined, indent=2), encoding="utf-8")
        print(f"Wrote JSON report: {args.out_json}")
    else:
        print(json.dumps(combined, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
