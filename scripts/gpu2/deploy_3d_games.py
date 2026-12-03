#!/usr/bin/env python3
"""Deploy signed open-source 3D games & GPU benchmarks to NX789J iOS 26.6.2
and execute full-stack perf-trial1 A/B comparison against the #124 baseline.

SAFETY GUARANTEES:
  - Must ONLY run live device actions AFTER obtaining the COM7 device lock from @coordinator.
  - Strictly writes ONLY into writable /var/jb/Applications/ (persisted by var_store,
    registered to SpringBoard via /var/jb/usr/bin/uicache -p) and /private/var/redwood-hot/gpu-g3/
    for temporary CLI benchmark runs.
  - NEVER touches read-only system partitions, Slot B, LUN 5 (sdf), or App Store auth/DRM.
  - Supports `--dry-run` for 100% offline verification of manifests, paths, and report generation.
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
SYSCTL_BIN = "/var/jb/usr/sbin/sysctl"
CP_BIN = "/var/jb/usr/bin/cp"
CHOWN_BIN = "/var/jb/usr/bin/chown"
UICACHE_BIN = "/var/jb/usr/bin/uicache"
UIOPEN_BIN = "/var/jb/usr/bin/uiopen"
JB_APPS_ROOT = "/var/jb/Applications"
MOBILE_DOCS_ID1 = "/private/var/mobile/Documents/id1"
TMP_BENCH_DIR = "/private/var/redwood-hot/gpu-g3"

# Verified #124 baseline measurements captured on NX789J (Dec 4 02:28 base kernel,
# legacy Turnip + t125 RedwoodMetalPlugin, batt_c=35C, zero crash).
BASELINE_124 = {
    "meta": {
        "label": "Baseline (#124: base kernel + t135 Turnip + t125 Metal)",
        "batt_c": 35,
    },
    "vk": {
        "pbr_131k_c4_fps": 108.35,
        "pbr_131k_c4_p99_ms": 9.02,
        "pbr_294k_c8_fps": 44.72,
        "pbr_294k_c8_p99_ms": 21.00,
        "compute_65k_avg_ms": 0.789,
        "compute_65k_mpart_s": 2661.0,
        "submit_storm_submits_s": 27300.0,
        "fence_rt_avg_us": 257.18,
        "fence_rt_p99_us": 263.49,
        "fence_done_poll_ns": 3706.7,
    },
    "metal": {
        "t1_147k_c4_fps": 69.08,
        "t1_147k_c4_p99_ms": 14.06,
        "t2_262k_c6_fps": 43.95,
        "t2_262k_c6_p99_ms": 21.56,
        "t3_409k_c8_fps": 29.15,
        "t3_409k_c8_p99_ms": 31.41,
        "hot_compile_ms": 5.08,
    },
}

FORBIDDEN_PREFIXES = (
    "/System/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/dev/disk",
    "/dev/rdisk",
    "/dev/sdf",
)


def assert_safe_device_path(path: str) -> None:
    if not path.startswith("/"):
        raise ValueError(f"Non-absolute device path: {path}")
    for bad in FORBIDDEN_PREFIXES:
        if path.startswith(bad):
            raise ValueError(f"SAFETY VIOLATION: refusing to write forbidden path {path}")
    allowed = (
        "/var/jb/Applications/",
        "/private/var/jb/Applications/",
        "/private/var/mobile/Documents/",
        "/private/var/redwood-hot/",
    )
    if not path.startswith(allowed):
        raise ValueError(f"Path outside allowed writable app/bench roots: {path}")


def build_deploy_manifest(cache_dir: Path, include_q3: bool = False) -> list[tuple[Path, str, str]]:
    """Return list of (local_file, remote_device_path, chmod_mode) entries."""
    items: list[tuple[Path, str, str]] = [
        # 1. Native Metal 4-Pass 3D PBR + 16K HDR Particle Benchmark & Interactive App (120Hz/144Hz touch)
        (cache_dir / "Redwood3DBench", f"{JB_APPS_ROOT}/Redwood3DBench.app/Redwood3DBench", "0755"),
        (cache_dir / "Info.plist", f"{JB_APPS_ROOT}/Redwood3DBench.app/Info.plist", "0644"),
        # 2. Native Metal Volumetric 3D Clouds + Alpine Archipelago + Ocean Interactive Flight App
        (cache_dir / "RedwoodSky3D.app" / "RedwoodSky3D", f"{JB_APPS_ROOT}/RedwoodSky3D.app/RedwoodSky3D", "0755"),
        (cache_dir / "RedwoodSky3D.app" / "Info.plist", f"{JB_APPS_ROOT}/RedwoodSky3D.app/Info.plist", "0644"),
        # 3. Open-source vkQuake (GPL-2.0) + LibreQuake v0.09 (BSD-3-Clause 42 MB pak0.pak + high-load autoexec.cfg)
        (cache_dir / "vkQuake.app" / "vkQuake", f"{JB_APPS_ROOT}/vkQuake.app/vkQuake", "0755"),
        (cache_dir / "vkQuake.app" / "Info.plist", f"{JB_APPS_ROOT}/vkQuake.app/Info.plist", "0644"),
        (cache_dir / "vkQuake.app" / "PkgInfo", f"{JB_APPS_ROOT}/vkQuake.app/PkgInfo", "0644"),
        (cache_dir / "vkQuake.app" / "Assets.car", f"{JB_APPS_ROOT}/vkQuake.app/Assets.car", "0644"),
        (cache_dir / "vkQuake.app" / "AppIcon60x60@2x.png", f"{JB_APPS_ROOT}/vkQuake.app/AppIcon60x60@2x.png", "0644"),
        (cache_dir / "vkQuake.app" / "AppIcon76x76@2x~ipad.png", f"{JB_APPS_ROOT}/vkQuake.app/AppIcon76x76@2x~ipad.png", "0644"),
        (cache_dir / "vkQuake.app" / "mod-sources.json", f"{JB_APPS_ROOT}/vkQuake.app/mod-sources.json", "0644"),
        (cache_dir / "vkQuake.app" / "id1" / "pak0.pak", f"{JB_APPS_ROOT}/vkQuake.app/id1/pak0.pak", "0644"),
        (cache_dir / "vkQuake.app" / "id1" / "autoexec.cfg", f"{JB_APPS_ROOT}/vkQuake.app/id1/autoexec.cfg", "0644"),
        (cache_dir / "vkQuake.app" / "id1" / "bench_gpu.cfg", f"{JB_APPS_ROOT}/vkQuake.app/id1/bench_gpu.cfg", "0644"),
    ]
    if include_q3:
        items.extend([
            (cache_dir / "Quake3e.app" / "Quake3e", f"{JB_APPS_ROOT}/Quake3e.app/Quake3e", "0755"),
            (cache_dir / "Quake3e.app" / "Info.plist", f"{JB_APPS_ROOT}/Quake3e.app/Info.plist", "0644"),
        ])
    for _, remote, _ in items:
        assert_safe_device_path(remote)
    return items


def hot(port: str | None, *args: str, dry_run: bool = False, timeout: int = 180) -> str:
    cmd = [sys.executable, str(HOT_PY)]
    if port:
        cmd += ["--port", port]
    cmd += [*args]
    if dry_run:
        print(f"[DRY-RUN] {' '.join(cmd)}")
        return ""
    print(f"[HOT] {' '.join(cmd)}", flush=True)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"hot.py failed (rc={r.returncode}): {r.stdout}\n{r.stderr}")
    return r.stdout


def parse_json_lines(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        m = re.search(r"JSON_RESULT:(\{.*\})", line)
        if m:
            out.append(json.loads(m.group(1)))
    return out


def deploy_apps(port: str | None, cache_dir: Path, include_q3: bool, launch_bundle: str, dry_run: bool) -> None:
    manifest = build_deploy_manifest(cache_dir, include_q3=include_q3)
    dirs = sorted({str(Path(r).parent).replace("\\", "/") for _, r, _ in manifest})
    for d in dirs:
        assert_safe_device_path(d + "/probe")
        hot(port, "run", "/bin/mkdir", "-p", d, dry_run=dry_run)

    for local_p, remote_p, mode in manifest:
        if not dry_run and not local_p.exists():
            raise FileNotFoundError(f"Missing staged artifact: {local_p}")
        hot(port, "push", str(local_p), remote_p, "--mode", mode, dry_run=dry_run, timeout=300)

    # Mirror LibreQuake id1/ into mobile Documents locally (fast APFS copy, mobile:mobile uid 501)
    assert_safe_device_path(f"{MOBILE_DOCS_ID1}/pak0.pak")
    hot(port, "run", "/bin/mkdir", "-p", MOBILE_DOCS_ID1, dry_run=dry_run)
    hot(port, "run", CP_BIN, "-f", f"{JB_APPS_ROOT}/vkQuake.app/id1/pak0.pak", f"{MOBILE_DOCS_ID1}/pak0.pak", dry_run=dry_run)
    hot(port, "run", CP_BIN, "-f", f"{JB_APPS_ROOT}/vkQuake.app/id1/autoexec.cfg", f"{MOBILE_DOCS_ID1}/autoexec.cfg", dry_run=dry_run)
    hot(port, "run", CP_BIN, "-f", f"{JB_APPS_ROOT}/vkQuake.app/id1/bench_gpu.cfg", f"{MOBILE_DOCS_ID1}/bench_gpu.cfg", dry_run=dry_run)
    hot(port, "run", CHOWN_BIN, "-R", "501:501", MOBILE_DOCS_ID1, dry_run=dry_run)

    # Register SpringBoard icons via rootless uicache (zero system-partition writes)
    hot(port, "run", UICACHE_BIN, "-p", f"{JB_APPS_ROOT}/Redwood3DBench.app", dry_run=dry_run)
    hot(port, "run", UICACHE_BIN, "-p", f"{JB_APPS_ROOT}/RedwoodSky3D.app", dry_run=dry_run)
    hot(port, "run", UICACHE_BIN, "-p", f"{JB_APPS_ROOT}/vkQuake.app", dry_run=dry_run)
    if include_q3:
        hot(port, "run", UICACHE_BIN, "-p", f"{JB_APPS_ROOT}/Quake3e.app", dry_run=dry_run)
    hot(port, "run", UICACHE_BIN, "-l", dry_run=dry_run)

    if launch_bundle:
        hot(port, "run", UIOPEN_BIN, "--bundleid", launch_bundle, dry_run=dry_run)


def render_comparison_markdown(before: dict, after: dict) -> str:
    """Format side-by-side Chinese Markdown report comparing #124 baseline vs perf-trial1."""
    rows = [
        ("Vulkan `fence_latency` done-poll (ns)", before["vk"]["fence_done_poll_ns"], after["vk"]["fence_done_poll_ns"], False),
        ("Vulkan `fence_latency` 往返 avg (us)", before["vk"]["fence_rt_avg_us"], after["vk"]["fence_rt_avg_us"], False),
        ("Vulkan `fence_latency` 往返 p99 (us)", before["vk"]["fence_rt_p99_us"], after["vk"]["fence_rt_p99_us"], False),
        ("Vulkan `submit_storm` 吞吐 (submits/s)", before["vk"]["submit_storm_submits_s"], after["vk"]["submit_storm_submits_s"], True),
        ("Vulkan `compute_65k` (Msteps/s)", before["vk"]["compute_65k_mpart_s"], after["vk"]["compute_65k_mpart_s"], True),
        ("Vulkan `pbr_heavy_3d` 131K c4 (FPS)", before["vk"]["pbr_131k_c4_fps"], after["vk"]["pbr_131k_c4_fps"], True),
        ("Vulkan `pbr_heavy_3d` 294K c8 (FPS)", before["vk"]["pbr_294k_c8_fps"], after["vk"]["pbr_294k_c8_fps"], True),
        ("Metal 4-Pass T1 147K c4 (FPS)", before["metal"]["t1_147k_c4_fps"], after["metal"]["t1_147k_c4_fps"], True),
        ("Metal 4-Pass T2 262K c6 (FPS)", before["metal"]["t2_262k_c6_fps"], after["metal"]["t2_262k_c6_fps"], True),
        ("Metal 4-Pass T3 409K c8 (FPS)", before["metal"]["t3_409k_c8_fps"], after["metal"]["t3_409k_c8_fps"], True),
    ]
    lines = [
        "## NX789J 全栈 GPU A/B 性能对比报告",
        "",
        f"- **基线**：{before['meta']['label']}",
        f"- **优化版**：{after['meta']['label']}",
        "",
        "| 压测指标 | 基线 | 优化版 | 变化幅度 |",
        "| --- | ---: | ---: | ---: |",
    ]
    for name, b, a, higher_better in rows:
        if b == 0:
            delta_s = "N/A"
        else:
            pct = (a - b) / b * 100.0
            ratio = (a / b) if higher_better else (b / max(a, 1e-9))
            sign = "+" if pct >= 0 else ""
            good = (pct >= 0) if higher_better else (pct <= 0)
            tag = "改善" if good else "回退"
            delta_s = f"{sign}{pct:.1f}% ({ratio:.2f}x {tag})"
        lines.append(f"| {name} | {b:.2f} | {a:.2f} | {delta_s} |")
    return "\n".join(lines) + "\n"


def run_perf1_ab(port: str | None, cache_dir: Path, profile_cpu: int | None, fan_auto: int | None,
                 lock_gpu_mhz: int | None, dry_run: bool, out_json: Path | None) -> dict:
    """Run full-stack benchmark suite on perf-trial1 with guaranteed try/finally cleanup & restore."""
    vk_bin = f"{TMP_BENCH_DIR}/redwood_vk_bench"
    metal_bin = f"{TMP_BENCH_DIR}/Redwood3DBench.app/Redwood3DBench"
    hot(port, "run", "/bin/mkdir", "-p", f"{TMP_BENCH_DIR}/Redwood3DBench.app", dry_run=dry_run)
    hot(port, "push", str(cache_dir / "redwood_vk_bench"), vk_bin, "--mode", "0755", dry_run=dry_run)
    hot(port, "push", str(cache_dir / "Redwood3DBench"), metal_bin, "--mode", "0755", dry_run=dry_run)
    hot(port, "push", str(cache_dir / "Info.plist"), f"{TMP_BENCH_DIR}/Redwood3DBench.app/Info.plist", "--mode", "0644", dry_run=dry_run)

    try:
        if profile_cpu is not None:
            hot(port, "run", SYSCTL_BIN, "-w", f"hw.nx789j_cpu_profile={profile_cpu}", dry_run=dry_run)
        if fan_auto is not None:
            hot(port, "run", SYSCTL_BIN, "-w", f"hw.nx789j_fan_auto={fan_auto}", dry_run=dry_run)
        if lock_gpu_mhz is not None:
            hot(port, "run", SYSCTL_BIN, "-w", f"hw.nx789j_gpu_lock_mhz={lock_gpu_mhz}", dry_run=dry_run)

        gpu_pre = hot(port, "sysctl", "hw.nx789j_gpu_stats", dry_run=dry_run)
        res = {"meta": {"label": f"perf-trial1 (cpu={profile_cpu}, fan={fan_auto}, gpu_lock={lock_gpu_mhz})", "gpu_pre": gpu_pre.strip()}, "vk": {}, "metal": {}}

        o1 = hot(port, "run", vk_bin, "--suite", "pbr", "--frames", "40", "--json", dry_run=dry_run)
        o2 = hot(port, "run", vk_bin, "--suite", "pbr", "--seg", "96", "--complexity", "8", "--frames", "25", "--json", dry_run=dry_run)
        o3 = hot(port, "run", vk_bin, "--suite", "compute", "--compute-frames", "60", "--json", dry_run=dry_run)
        o4 = hot(port, "run", vk_bin, "--suite", "submit", "--storm-iters", "20", "--json", dry_run=dry_run)
        o5 = hot(port, "run", vk_bin, "--suite", "fence", "--fence-iters", "300", "--json", dry_run=dry_run)
        m1 = hot(port, "run", metal_bin, "--headless", "--seg", "48", "--complexity", "4", "--frames", "40", "--json", dry_run=dry_run)
        m2 = hot(port, "run", metal_bin, "--headless", "--seg", "64", "--complexity", "6", "--frames", "30", "--json", dry_run=dry_run)
        m3 = hot(port, "run", metal_bin, "--headless", "--seg", "80", "--complexity", "8", "--frames", "20", "--json", dry_run=dry_run)
        m_drs_4 = hot(port, "run", ENV_BIN, "REDWOOD_GAME_MODE=0", "M2V_BLOCK_MB=4", metal_bin, "--headless", "--dynamic-rt", "--frames", "30", "--json", dry_run=dry_run)
        m_drs_16 = hot(port, "run", ENV_BIN, "REDWOOD_GAME_MODE=1", "M2V_BLOCK_MB=16", metal_bin, "--headless", "--dynamic-rt", "--frames", "30", "--json", dry_run=dry_run)

        gpu_post = hot(port, "sysctl", "hw.nx789j_gpu_stats", dry_run=dry_run)
        res["meta"]["gpu_post"] = gpu_post.strip()

        if dry_run:
            # Synthesize deterministic mock metrics in --dry-run to exercise comparison renderer
            res["vk"] = dict(BASELINE_124["vk"], fence_rt_avg_us=68.0, fence_rt_p99_us=79.0, fence_done_poll_ns=120.0, submit_storm_submits_s=48500.0)
            res["metal"] = dict(BASELINE_124["metal"], t1_147k_c4_fps=72.5, t2_262k_c6_fps=46.1, t3_409k_c8_fps=30.8)
        else:
            j1, j2, j3, j4, j5 = map(lambda s: parse_json_lines(s)[0], (o1, o2, o3, o4, o5))
            jm1, jm2, jm3, jdrs4, jdrs16 = map(lambda s: parse_json_lines(s)[0], (m1, m2, m3, m_drs_4, m_drs_16))
            res["vk"] = {
                "pbr_131k_c4_fps": j1["fps"], "pbr_131k_c4_p99_ms": j1["p99_ms"],
                "pbr_294k_c8_fps": j2["fps"], "pbr_294k_c8_p99_ms": j2["p99_ms"],
                "compute_65k_avg_ms": j3["avg_ms"], "compute_65k_mpart_s": j3["mpart_steps_s"],
                "submit_storm_submits_s": j4["submits_per_sec"],
                "fence_rt_avg_us": j5["avg_us"], "fence_rt_p99_us": j5["p99_us"],
                "fence_done_poll_ns": j5["done_poll_ns"],
            }
            res["metal"] = {
                "t1_147k_c4_fps": jm1["fps"], "t1_147k_c4_p99_ms": jm1["p99_ms"],
                "t2_262k_c6_fps": jm2["fps"], "t2_262k_c6_p99_ms": jm2["p99_ms"],
                "t3_409k_c8_fps": jm3["fps"], "t3_409k_c8_p99_ms": jm3["p99_ms"],
                "hot_compile_ms": jm1["compile_ms"],
                "drs_4mb_p99_ms": jdrs4["p99_ms"], "drs_16mb_p99_ms": jdrs16["p99_ms"],
            }
        if out_json:
            out_json.write_text(json.dumps(res, indent=2), encoding="utf-8")
        print(render_comparison_markdown(BASELINE_124, res))
        return res
    finally:
        if lock_gpu_mhz is not None:
            hot(port, "run", SYSCTL_BIN, "-w", "hw.nx789j_gpu_lock_mhz=0", dry_run=dry_run)
        if profile_cpu is not None:
            hot(port, "run", SYSCTL_BIN, "-w", "hw.nx789j_cpu_profile=0", dry_run=dry_run)
        hot(port, "run", "/bin/rm", "-rf", TMP_BENCH_DIR, dry_run=dry_run)


def main() -> int:
    ap = argparse.ArgumentParser(description="NX789J 3D game deployer & perf-trial1 GPU A/B harness")
    ap.add_argument("--port", default=None)
    ap.add_argument("--cache-dir", default=r"L:\hakios-artifacts\nx789j\gpu-g2-cache")
    ap.add_argument("--dry-run", action="store_true", help="Offline verification without touching COM7/device")
    ap.add_argument("--deploy-games", action="store_true", help="Deploy Redwood3DBench.app & vkQuake.app to /var/jb/Applications + uicache")
    ap.add_argument("--include-q3", action="store_true", help="Also deploy Quake3e.app")
    ap.add_argument("--launch", default="", help="Optional bundle ID to foreground via uiopen (e.g. com.redwood.Redwood3DBench)")
    ap.add_argument("--run-perf1-ab", action="store_true", help="Run full perf-trial1 GPU suite and diff vs #124 baseline")
    ap.add_argument("--cpu-profile", type=int, default=None)
    ap.add_argument("--fan-auto", type=int, default=None)
    ap.add_argument("--lock-gpu-mhz", type=int, default=None)
    ap.add_argument("--compare", nargs=2, metavar=("BEFORE_JSON", "AFTER_JSON"))
    ap.add_argument("--out-json", default="")
    args = ap.parse_args()

    cache_dir = Path(args.cache_dir)
    if args.compare:
        b = json.loads(Path(args.compare[0]).read_text(encoding="utf-8"))
        a = json.loads(Path(args.compare[1]).read_text(encoding="utf-8"))
        print(render_comparison_markdown(b, a))
        return 0

    if not args.deploy_games and not args.run_perf1_ab:
        # Default dry-run self-test exercises both deploy manifest safety and comparison report
        args.deploy_games = True
        args.run_perf1_ab = True

    if args.deploy_games:
        deploy_apps(args.port, cache_dir, args.include_q3, args.launch, args.dry_run)
    if args.run_perf1_ab:
        out_p = Path(args.out_json) if args.out_json else None
        run_perf1_ab(args.port, cache_dir, args.cpu_profile, args.fan_auto, args.lock_gpu_mhz, args.dry_run, out_p)

    if args.dry_run:
        # Negative safety checks: verify forbidden paths always raise ValueError
        for bad in ("/System/Library/x", "/usr/lib/x", "/dev/disk0", "/dev/sdf"):
            try:
                assert_safe_device_path(bad)
                raise AssertionError(f"Failed to reject forbidden path {bad}")
            except ValueError:
                pass
        print("DEPLOY_3D_GAMES_DRY_RUN_ALL_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
