#!/usr/bin/env python3
"""Phase G2/G3 live A/B GPU benchmark runner for NX789J (SM8750 / Adreno 830 / iOS 26).

SAFETY:
  - Must ONLY be invoked AFTER obtaining the COM7 device lock from @coordinator.
  - Strictly uses COM7 hotd (/private/var/redwood-hot/gpu-g2/) — NEVER touches
    Slot B, LUN 5 (sdf), or system rootfs files permanently.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

HOT_PY = Path(r"H:\nx789j-hakios-ios26\scripts\host\hot.py")
ENV_BIN = "/var/jb/usr/bin/env"
XIAOXIN_OUT = "/root/hakios-nx789j-gpu/out"
DEVICE_DIR = "/private/var/redwood-hot/gpu-g2"


def hot(port: str | None, *args: str, timeout: int = 120) -> str:
    cmd = [sys.executable, str(HOT_PY)]
    if port:
        cmd += ["--port", port]
    cmd += [*args]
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


def stage_binaries_on_device(port: str | None, cache_dir: Path) -> None:
    hot(port, "run", "/bin/mkdir", "-p", f"{DEVICE_DIR}/Redwood3DBench.app")
    files = [
        (f"{XIAOXIN_OUT}/redwood_vk_bench", cache_dir / "redwood_vk_bench", f"{DEVICE_DIR}/redwood_vk_bench", "0755"),
        (f"{XIAOXIN_OUT}/libvulkan_freedreno_gpu1.dylib", cache_dir / "libvulkan_freedreno_gpu1.dylib", f"{DEVICE_DIR}/libvulkan_freedreno_gpu1.dylib", "0755"),
        (f"{XIAOXIN_OUT}/Redwood3DBench.app/Redwood3DBench", cache_dir / "Redwood3DBench", f"{DEVICE_DIR}/Redwood3DBench.app/Redwood3DBench", "0755"),
        (f"{XIAOXIN_OUT}/Redwood3DBench.app/Info.plist", cache_dir / "Info.plist", f"{DEVICE_DIR}/Redwood3DBench.app/Info.plist", "0644"),
    ]
    for remote_src, local_tmp, dev_dst, mode in files:
        if not local_tmp.exists():
            pull_from_xiaoxin(remote_src, local_tmp)
        hot(port, "push", str(local_tmp), dev_dst, "--mode", mode, timeout=180)


def run_ab_turnip(port: str | None, frames: int) -> dict:
    report: dict = {}
    bench = f"{DEVICE_DIR}/redwood_vk_bench"
    for tag, icd in [
        ("baseline_turnip", "/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib"),
        ("g1_turnip_opt", f"{DEVICE_DIR}/libvulkan_freedreno_gpu1.dylib"),
    ]:
        items = []
        for suite, extra in [
            ("pbr", ["--frames", str(frames)]),
            ("compute", ["--compute-frames", "60"]),
            ("submit", ["--storm-iters", "20"]),
            ("fence", ["--fence-iters", "300"]),
        ]:
            out = hot(port, "run", bench, "--turnip", icd, "--suite", suite, *extra, "--json")
            print(out)
            items.extend(parse_json_results(out))
        report[tag] = items
    return report


def run_ab_metal(port: str | None, frames: int) -> dict:
    report: dict = {}
    app = f"{DEVICE_DIR}/Redwood3DBench.app/Redwood3DBench"
    for tag, seg, comp, env_kv in [
        ("metal_t1_147k_c4_4mb",  "48", "4", ["REDWOOD_GAME_MODE=0", "M2V_BLOCK_MB=4"]),
        ("metal_t1_147k_c4_16mb", "48", "4", ["REDWOOD_GAME_MODE=1", "M2V_BLOCK_MB=16"]),
        ("metal_t2_262k_c6_16mb", "64", "6", ["REDWOOD_GAME_MODE=1", "M2V_BLOCK_MB=16"]),
        ("metal_t3_409k_c8_16mb", "80", "8", ["REDWOOD_GAME_MODE=1", "M2V_BLOCK_MB=16"]),
    ]:
        out = hot(port, "run", ENV_BIN, *env_kv, app, "--headless", "--seg", seg, "--complexity", comp, "--frames", str(frames), "--json")
        print(out)
        report[tag] = parse_json_results(out)
    return report


def cleanup_device(port: str | None) -> None:
    hot(port, "run", "/bin/rm", "-rf", DEVICE_DIR)


def main() -> int:
    ap = argparse.ArgumentParser(description="Phase G2/G3 NX789J live GPU A/B benchmark runner")
    ap.add_argument("--port", default=None, help="Explicit COM port (auto-detects hotd by default)")
    ap.add_argument("--mode", choices=["stage", "ab-turnip", "ab-metal", "all", "cleanup"], default="all")
    ap.add_argument("--frames", type=int, default=30)
    ap.add_argument("--cache-dir", default=r"L:\hakios-artifacts\nx789j\gpu-g2-cache")
    ap.add_argument("--out-json", default="")
    ap.add_argument("--keep", action="store_true", help="Do not clean /private/var/redwood-hot/gpu-g2 on exit")
    args = ap.parse_args()

    if args.mode == "cleanup":
        cleanup_device(args.port)
        return 0

    cache_dir = Path(args.cache_dir)
    if args.mode in ("stage", "all"):
        stage_binaries_on_device(args.port, cache_dir)

    combined: dict = {}
    try:
        if args.mode in ("ab-turnip", "all"):
            combined["turnip_ab"] = run_ab_turnip(args.port, args.frames)
        if args.mode in ("ab-metal", "all"):
            combined["metal_ab"] = run_ab_metal(args.port, args.frames)
    finally:
        if not args.keep and args.mode != "stage":
            cleanup_device(args.port)

    if args.out_json:
        Path(args.out_json).write_text(json.dumps(combined, indent=2), encoding="utf-8")
        print(f"Wrote JSON report: {args.out_json}")
    else:
        print(json.dumps(combined, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
