#!/usr/bin/env python3
"""Automated hands-free Geekbench 5 + Geekbench 7 GPU benchmark runner & forensic comparator for NX789J.

Capabilities:
  - Wakes & unlocks NX789J cleanly via `/redwood/bin/rwtouch` (`com.redwood.unlock`).
  - Launches Geekbench 5 (`com.primatelabs.geekbench5`) and/or Geekbench 7 (`com.primatelabs.parkdale`)
    via `/var/jb/usr/bin/uiopen`, taps calibrated normalized UI coordinates on 1216x2688, and waits
    for fresh benchmark output files (`.gb5` / `history.db`).
  - Captures live 1 Hz kernel CPU/GPU/DDR/thermal telemetry during each run and checks CrashReporter.
  - Produces side-by-side per-workload diff tables (including per-iteration drift analysis) against
    recorded baselines and Stock Android Vulkan (19,221), highlighting regressions & thermal/clock causes.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
HOT_PY = SCRIPT_DIR / "hot.py"
PY = sys.executable

GB5_BUNDLE = "com.primatelabs.geekbench5"
GB7_BUNDLE = "com.primatelabs.parkdale"

# Calibrated normalized coordinates on NX789J 1216x2688
GB5_TAP_COMPUTE = (0.50, 0.525)
GB5_TAP_RUN = (0.50, 0.688)
GB7_TAP_GPU = (0.50, 0.630)
GB7_TAP_RUN = (0.35, 0.495)

GB5_BEST_REF = {
    "_total": 19905,
    "Sobel": 22740,
    "Canny": 12224,
    "Stereo Matching": 37448,
    "Histogram Equalization": 14139,
    "Gaussian Blur": 39035,
    "Depth of Field": 61006,
    "Face Detection": 7967,
    "Horizon Detection": 16298,
    "Feature Matching": 6956,
    "Particle Physics": 107779,
    "SFFT": 5696,
}

GB7_ANDROID_REF = {
    "_total": 19221,
    "Background Blur": 16463,
    "Face Tracking": 17388,
    "Super Resolution": 25170,
    "Horizon Detection": 26107,
    "Photo Filter": 22235,
    "Video Filter": 21170,
    "RAW": 21888,
    "Feature Matching": 23470,
    "Path Tracer": 9838,
    "Particle Physics": 24942,
    "Fluid Simulation": 11856,
}

GB7_V78_REF = {
    "_total": 14723,
    "Background Blur": 12555,
    "Face Tracking": 14673,
    "Super Resolution": 15762,
    "Horizon Detection": 20201,
    "Photo Filter": 17149,
    "Video Filter": 18429,
    "RAW": 15371,
    "Feature Matching": 15097,
    "Path Tracer": 11522,
    "Particle Physics": 14181,
    "Fluid Simulation": 10023,
}

GB7_V77_REF = {
    "_total": 14466,
    "Background Blur": 12579,
    "Face Tracking": 14587,
    "Super Resolution": 15633,
    "Horizon Detection": 20660,
    "Photo Filter": 16940,
    "Video Filter": 18450,
    "RAW": 15115,
    "Feature Matching": 14897,
    "Path Tracer": 11391,
    "Particle Physics": 12312,
    "Fluid Simulation": 9923,
}


def hot_run(cmd: str, port: str | None = None, timeout: float = 45.0) -> tuple[str, str, int]:
    base = [PY, str(HOT_PY)]
    if port:
        base += ["--port", port]
    base += [
        "run", "/var/jb/usr/bin/env",
        "PATH=/redwood/bin:/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/sbin:/var/jb/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "/var/jb/bin/sh", "-c", cmd,
    ]
    p = subprocess.run(base, capture_output=True, text=True, timeout=timeout)
    return p.stdout, p.stderr, p.returncode


def hot_pull(remote: str, local: Path, port: str | None = None) -> bool:
    base = [PY, str(HOT_PY)]
    if port:
        base += ["--port", port]
    base += ["pull", remote, str(local)]
    p = subprocess.run(base, capture_output=True, text=True, timeout=60)
    return p.returncode == 0 and local.is_file()


def parse_kv_line(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in line.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def sample_telem(port: str | None = None) -> dict[str, str]:
    out, _, _ = hot_run(
        'echo "CPU:$(sysctl -n hw.nx789j_cpu_stats)"; '
        'echo "GPU:$(sysctl -n hw.nx789j_gpu_stats)"; '
        'echo "FAN:$(sysctl -n hw.nx789j_fan_stats)"; '
        'echo "TP:$(sysctl -n kern.redwood.thermal_pressure)"',
        port=port,
        timeout=15.0,
    )
    info: dict[str, str] = {}
    for ln in out.splitlines():
        if ln.startswith("CPU:"):
            kv = parse_kv_line(ln[4:])
            for k in ("perf_khz", "prime_khz", "gpu_mhz", "gbusy", "soc_dc", "gpu_dc", "batt_dc", "btherm", "ddr_ib", "cbst", "gbr", "tpress"):
                if k in kv:
                    info[k] = kv[k]
        elif ln.startswith("GPU:"):
            kv = parse_kv_line(ln[4:])
            for k in ("cur_mhz", "slumber", "submits_r1", "preempts", "spk_flt"):
                if k in kv:
                    info["g_" + k] = kv[k]
        elif ln.startswith("FAN:"):
            kv = parse_kv_line(ln[4:])
            if "duty" in kv:
                info["fan_duty"] = kv["duty"]
            if "rpm" in kv:
                info["fan_rpm"] = kv["rpm"]
    return info


def wake_and_unlock(port: str | None = None) -> None:
    hot_run(
        'st=$(sysctl -n hw.nx789j_cpu_stats); '
        'if echo "$st" | grep -q "ddr_ib=0x200"; then rwtouch button lock 80 wait 0.6; fi; '
        'rwtouch notify com.redwood.unlock wait 0.4 swipe 0.5 0.96 0.5 0.35 200 wait 0.5',
        port=port,
        timeout=20.0,
    )


def wait_cooldown(max_gpu_dc: int, max_wait_s: float, port: str | None = None) -> None:
    if max_wait_s <= 0:
        return
    t0 = time.monotonic()
    while time.monotonic() - t0 < max_wait_s:
        t = sample_telem(port)
        gdc = int(t.get("gpu_dc", "0"))
        if gdc <= max_gpu_dc:
            print(f"[cooldown] ready: gpu={gdc/10:.1f}C soc={int(t.get('soc_dc','0'))/10:.1f}C batt={int(t.get('batt_dc','0'))/10:.1f}C", flush=True)
            return
        print(f"[cooldown] waiting... gpu={gdc/10:.1f}C > {max_gpu_dc/10:.1f}C", flush=True)
        time.sleep(4.0)


def find_containers(port: str | None = None) -> tuple[str | None, str | None]:
    out, _, _ = hot_run(
        'gb5=$(find /private/var/mobile/Containers/Data/Application -maxdepth 3 -name "Compute Benchmarks" 2>/dev/null | head -n 1); '
        'gb7=$(find /private/var/mobile/Containers/Data/Application -maxdepth 4 -name "history.db" 2>/dev/null | head -n 1); '
        'echo "GB5_DIR=$gb5"; echo "GB7_DB=$gb7"',
        port=port,
        timeout=25.0,
    )
    gb5_dir = gb7_db = None
    for ln in out.splitlines():
        if ln.startswith("GB5_DIR=") and ln[8:].strip():
            gb5_dir = ln[8:].strip()
        elif ln.startswith("GB7_DB=") and ln[7:].strip():
            gb7_db = ln[7:].strip()
    return gb5_dir, gb7_db


def summarize_telem(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        return {}
    gpu_dcs = [int(r["gpu_dc"]) for r in rows if "gpu_dc" in r]
    soc_dcs = [int(r["soc_dc"]) for r in rows if "soc_dc" in r]
    batt_dcs = [int(r["batt_dc"]) for r in rows if "batt_dc" in r]
    caps = []
    cur_mhz = []
    min_perf = 10**9
    tpress_max = 0
    for r in rows:
        gm = r.get("gpu_mhz", "")
        if "/" in gm:
            c, cap = gm.split("/", 1)
            cur_mhz.append(int(c))
            caps.append(int(cap))
        pk = r.get("perf_khz", "")
        if "/" in pk and int(r.get("gbusy", "0%").rstrip("%") or 0) >= 20:
            min_perf = min(min_perf, int(pk.split("/")[0]))
        if "tpress" in r:
            tpress_max = max(tpress_max, int(r["tpress"]))
    return {
        "samples": len(rows),
        "max_gpu_c": round(max(gpu_dcs) / 10.0, 1) if gpu_dcs else 0.0,
        "max_soc_c": round(max(soc_dcs) / 10.0, 1) if soc_dcs else 0.0,
        "max_batt_c": round(max(batt_dcs) / 10.0, 1) if batt_dcs else 0.0,
        "min_gpu_cap_mhz": min(caps) if caps else 0,
        "tpress_max": tpress_max,
        "min_active_perf_khz": min_perf if min_perf < 10**9 else 0,
    }


def run_gb5(gb5_dir: str, out_dir: Path, timeout_s: float, port: str | None) -> dict[str, Any]:
    print("\n================ AUTO-BENCH: Geekbench 5 Compute ================", flush=True)
    out, _, _ = hot_run(f'ls -1 "{gb5_dir}"/*.gb5 2>/dev/null | sort', port=port)
    before = {ln.strip() for ln in out.splitlines() if ln.strip().endswith(".gb5")}
    print(f"[GB5] existing .gb5 count = {len(before)}", flush=True)

    wake_and_unlock(port)
    hot_run(
        f'killall "Geekbench 5" "Geekbench 7" Parkdale 2>/dev/null || true; sleep 0.5; '
        f'uiopen --bundleid {GB5_BUNDLE}; sleep 6.0; '
        f'rwtouch tap {GB5_TAP_COMPUTE[0]} {GB5_TAP_COMPUTE[1]} wait 1.8 '
        f'tap {GB5_TAP_RUN[0]} {GB5_TAP_RUN[1]} wait 0.5',
        port=port,
        timeout=30.0,
    )
    print("[GB5] tapped Compute -> Run Benchmark; polling for new .gb5 & telemetry...", flush=True)

    telem: list[dict[str, Any]] = []
    t0 = time.monotonic()
    new_file: str | None = None
    last_keepalive = t0
    while time.monotonic() - t0 < timeout_s:
        time.sleep(2.0)
        tm = sample_telem(port)
        tm["t_s"] = round(time.monotonic() - t0, 1)
        telem.append(tm)
        # Keep display awake gently every 45s without hitting Cancel button (tap top-left status bar area)
        if time.monotonic() - last_keepalive > 45.0:
            hot_run("rwtouch tap 0.15 0.02", port=port, timeout=10.0)
            last_keepalive = time.monotonic()
        out2, _, _ = hot_run(f'ls -1 "{gb5_dir}"/*.gb5 2>/dev/null | sort', port=port)
        after = {ln.strip() for ln in out2.splitlines() if ln.strip().endswith(".gb5")}
        diff = sorted(after - before)
        if diff:
            new_file = diff[-1]
            # Wait 1s for file flush
            time.sleep(1.0)
            break
        if len(telem) % 5 == 0:
            print(
                f"  [GB5 {tm['t_s']:5.1f}s] gpu={tm.get('gpu_mhz','?')} gbusy={tm.get('gbusy','?')} "
                f"gdc={tm.get('gpu_dc','?')} ddr={tm.get('ddr_ib','?')} p0={tm.get('perf_khz','?')} gbr={tm.get('gbr','?')}",
                flush=True,
            )

    if not new_file:
        raise TimeoutError(f"GB5 timed out after {timeout_s:.0f}s without producing a new .gb5 file")

    local_gb5 = out_dir / "latest_gb5.gb5"
    assert hot_pull(new_file, local_gb5, port), f"Failed to pull {new_file}"
    doc = json.loads(local_gb5.read_text("utf-8", errors="replace"))
    wls = {
        w["name"]: {
            "score": w.get("score", 0),
            "runtime_ms": round(w.get("runtime", 0.0) * 1000.0, 2),
            "runtimes_ms": [round(x * 1000.0, 1) for x in w.get("runtimes", [])],
        }
        for s in doc.get("sections", [])
        for w in s.get("workloads", [])
    }
    tsum = summarize_telem(telem)
    (out_dir / "gb5_telem.json").write_text(json.dumps(telem, indent=2), encoding="utf-8")

    sc = doc.get("score", 0)
    print(f"\n=== GB5 RESULT: {sc} (vs 19,905 ref: {(sc-19905)/19905*100:+.1f}%) | telem={tsum} ===", flush=True)
    print(f"{'Workload':24s} {'Ref':>7s} {'Now':>7s} {'Delta':>8s} {'ms':>7s}  {'Drift (1st->last)'}")
    anomalies = []
    for name, info in wls.items():
        ref = GB5_BEST_REF.get(name, 0)
        now_sc = info["score"]
        delta = ((now_sc - ref) / ref * 100.0) if ref else 0.0
        rts = info["runtimes_ms"]
        drift = f"{rts[0]}->{rts[-1]}" if len(rts) >= 2 else ""
        flag = "  <-- REGRESSION!" if delta <= -5.0 else ""
        print(f"{name:24s} {ref:7d} {now_sc:7d} {delta:+7.1f}% {info['runtime_ms']:7.1f}  {drift}{flag}")
        if delta <= -5.0:
            anomalies.append(f"GB5 {name}: {ref} -> {now_sc} ({delta:+.1f}%)")
    return {"score": sc, "file": new_file, "workloads": wls, "telem": tsum, "anomalies": anomalies}


def get_gb7_max_id(gb7_db: str, tmp_db: Path, port: str | None) -> int:
    for suf in ("", "-wal", "-shm"):
        p = Path(str(tmp_db) + suf)
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass
    if not hot_pull(gb7_db, tmp_db, port):
        return 0
    # Pull SQLite WAL/SHM sidecars if present so uncheckpointed runs are visible immediately
    hot_pull(gb7_db + "-wal", Path(str(tmp_db) + "-wal"), port)
    hot_pull(gb7_db + "-shm", Path(str(tmp_db) + "-shm"), port)
    con = sqlite3.connect(str(tmp_db))
    row = con.execute("SELECT COALESCE(MAX(id), 0) FROM documents").fetchone()
    con.close()
    return int(row[0]) if row else 0


def run_gb7(gb7_db: str, out_dir: Path, timeout_s: float, port: str | None) -> dict[str, Any]:
    print("\n================ AUTO-BENCH: Geekbench 7 GPU ================", flush=True)
    tmp_db = out_dir / "latest_gb7_history.db"
    prev_id = get_gb7_max_id(gb7_db, tmp_db, port)
    print(f"[GB7] previous MAX(id) = {prev_id}", flush=True)

    wake_and_unlock(port)
    hot_run(
        f'killall "Geekbench 5" "Geekbench 7" Parkdale 2>/dev/null || true; sleep 0.5; '
        f'uiopen --bundleid {GB7_BUNDLE}; sleep 5.0; '
        f'rwtouch tap {GB7_TAP_GPU[0]} {GB7_TAP_GPU[1]} wait 1.8 '
        f'tap {GB7_TAP_RUN[0]} {GB7_TAP_RUN[1]} wait 0.5',
        port=port,
        timeout=30.0,
    )
    print("[GB7] tapped GPU Benchmark -> Run GPU Benchmark; polling history.db & telemetry...", flush=True)

    telem: list[dict[str, Any]] = []
    t0 = time.monotonic()
    new_id = prev_id
    last_keepalive = t0
    poll_n = 0
    while time.monotonic() - t0 < timeout_s:
        time.sleep(2.5)
        poll_n += 1
        tm = sample_telem(port)
        tm["t_s"] = round(time.monotonic() - t0, 1)
        telem.append(tm)
        if time.monotonic() - last_keepalive > 45.0:
            hot_run("rwtouch tap 0.15 0.02", port=port, timeout=10.0)
            last_keepalive = time.monotonic()
        # Check history.db every 10s after 90s (GB7 takes ~3.5-4.5 min)
        if tm["t_s"] >= 60.0 and poll_n % 4 == 0:
            cur_id = get_gb7_max_id(gb7_db, tmp_db, port)
            if cur_id > prev_id:
                new_id = cur_id
                break
        if poll_n % 6 == 0:
            print(
                f"  [GB7 {tm['t_s']:5.1f}s] gpu={tm.get('gpu_mhz','?')} gbusy={tm.get('gbusy','?')} "
                f"gdc={tm.get('gpu_dc','?')} ddr={tm.get('ddr_ib','?')} p0={tm.get('perf_khz','?')} gbr={tm.get('gbr','?')}",
                flush=True,
            )

    if new_id <= prev_id:
        raise TimeoutError(f"GB7 timed out after {timeout_s:.0f}s (MAX(id) stayed {prev_id})")

    con = sqlite3.connect(str(tmp_db))
    js = con.execute("SELECT json FROM documents WHERE id=?", (new_id,)).fetchone()[0]
    con.close()
    doc = json.loads(js)
    wls = {
        w["name"]: {
            "score": w.get("score", 0),
            "runtime_ms": round(w.get("runtime", 0.0) * 1000.0, 2),
            "runtimes_ms": [round(x * 1000.0, 1) for x in w.get("runtimes", [])],
        }
        for s in doc.get("sections", [])
        for w in s.get("workloads", [])
    }
    tsum = summarize_telem(telem)
    (out_dir / "gb7_telem.json").write_text(json.dumps(telem, indent=2), encoding="utf-8")

    sc = doc.get("score", 0)
    print(f"\n=== GB7 RESULT (id={new_id}): {sc} (vs v78 14,723: {(sc-14723)/14723*100:+.1f}%, vs v77b 14,466: {(sc-14466)/14466*100:+.1f}%, vs Android 19,221: {sc/19221*100:.1f}%) | telem={tsum} ===", flush=True)
    print(f"{'Workload':20s} {'v78':>6s} {'Now':>6s} {'d78':>7s} {'Andr':>6s} {'Ratio':>6s} {'ms':>7s}  {'Drift (1st->last)'}")
    anomalies = []
    for name, info in wls.items():
        r78 = GB7_V78_REF.get(name, 0)
        rand = GB7_ANDROID_REF.get(name, 0)
        now_sc = info["score"]
        d78 = ((now_sc - r78) / r78 * 100.0) if r78 else 0.0
        rat = (now_sc / rand * 100.0) if rand else 0.0
        rts = info["runtimes_ms"]
        drift = f"{rts[0]}->{rts[-1]}" if len(rts) >= 2 else ""
        flag = ""
        if len(rts) >= 4 and rts[-1] > rts[0] * 1.12:
            flag = "  <-- DRIFT!"
            anomalies.append(f"GB7 {name}: drift {rts[0]} -> {rts[-1]} ms")
        if d78 <= -4.0:
            flag += "  <-- REGRESSION!"
            anomalies.append(f"GB7 {name}: {r78} -> {now_sc} ({d78:+.1f}%)")
        print(f"{name:20s} {r78:6d} {now_sc:6d} {d78:+6.1f}% {rand:6d} {rat:5.1f}% {info['runtime_ms']:7.1f}  {drift}{flag}")
    return {"id": new_id, "score": sc, "workloads": wls, "telem": tsum, "anomalies": anomalies}


def main() -> int:
    ap = argparse.ArgumentParser(description="Hands-free Geekbench 5 + Geekbench 7 GPU benchmark runner & diagnostics")
    ap.add_argument("--suite", choices=["gb5", "gb7", "both"], default="both")
    ap.add_argument("--port", default=None)
    ap.add_argument("--fan", type=int, default=None, help="Optional fan duty 0..100 before running (restored? no, explicit)")
    ap.add_argument("--cooldown-dc", type=int, default=580, help="Wait for gpu_dc <= value before each run (default 58.0 C)")
    ap.add_argument("--cooldown-timeout", type=float, default=45.0)
    ap.add_argument("--gb5-timeout", type=float, default=180.0)
    ap.add_argument("--gb7-timeout", type=float, default=420.0)
    ap.add_argument("--out-dir", type=Path, default=Path("auto_bench_out"))
    args = ap.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    gb5_dir, gb7_db = find_containers(args.port)
    print(f"[init] GB5_DIR={gb5_dir}\n[init] GB7_DB={gb7_db}", flush=True)

    if args.fan is not None:
        hot_run(f"sysctl -w hw.nx789j_fan_duty={args.fan} >/dev/null 2>&1 || true", port=args.port)

    report: dict[str, Any] = {"suite": args.suite}
    if args.suite in ("gb5", "both"):
        assert gb5_dir, "Geekbench 5 container not found"
        wait_cooldown(args.cooldown_dc, args.cooldown_timeout, args.port)
        report["gb5"] = run_gb5(gb5_dir, args.out_dir, args.gb5_timeout, args.port)

    if args.suite in ("gb7", "both"):
        assert gb7_db, "Geekbench 7 history.db not found"
        wait_cooldown(args.cooldown_dc, args.cooldown_timeout, args.port)
        report["gb7"] = run_gb7(gb7_db, args.out_dir, args.gb7_timeout, args.port)

    crashes, _, _ = hot_run("ls -lt /private/var/mobile/Library/Logs/CrashReporter 2>/dev/null | head -n 6", port=args.port)
    report["crash_ls"] = crashes.strip()
    (args.out_dir / "summary.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[DONE] Saved report to {args.out_dir / 'summary.json'}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
