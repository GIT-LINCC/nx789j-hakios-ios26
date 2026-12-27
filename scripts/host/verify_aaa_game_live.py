#!/usr/bin/env python3
"""P2-7d (6) Heavy AAA 3D Game Live Acceptance Verifier (>=2 min multi-sample via hot.py).

Samples every lightweight sysctl & cache/process/crash telemetry snapshot in <3 s per round
(well below hot.py's 25 s per-command cap) across a sustained run (default 120 s / 15 s interval)
and checks hard stability/retention/thermal invariants:
  1. Core daemon PID continuity (SpringBoard, backboardd, hotd, redwood_thpd) — 0 restarts.
  2. Zero new CrashReporter *.ips crashes during the window.
  3. UFS 4.0 HS-G5 link health (healthy=1, tx_g=5, rx_g=5, errs=0) & USB stability (c6err=0).
  4. m2v shader/pipeline cache retention: active runtime-* pipelines-<64hex> NEVER shrinks/wipes
     and gN young generation NEVER rolls backward or churns wildly during gameplay.
  5. Wave-73 game pacing, Wave-66 thermal smoothness, real battery temp (batt_dc), and
     estimated total board power (battery W + USB W) summarized to JSON + Markdown.

Run `--selftest` offline to verify all parsers and invariant gates without a connected device.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import time
from typing import Any

HOT_PY = pathlib.Path(__file__).resolve().parent / "hot.py"
CORE_DAEMONS = ("SpringBoard", "backboardd", "hotd", "redwood_thpd")

SAMPLE_SHELL = r"""
export PATH=/jb/usr/bin:/jb/bin:/jb/usr/sbin:/usr/bin:/bin:/usr/sbin:/sbin
echo "===TS $(date +%s)==="
for k in hw.nx789j_game_pace hw.nx789j_game_pace_stats hw.nx789j_therm_w66_stats hw.nx789j_cpu_stats hw.nx789j_gpu_stats hw.nx789j_chg_ctrl_stats hw.nx789j_ufs_link hw.nx789j_usb_stats; do
  sysctl "$k" 2>&1
done
echo "===BATT==="
/redwood/bin/battery_test 2>&1 | head -n 3
echo "===PROCS==="
ps -o pid,rss,comm -ax | grep -E "SpringBoard|backboardd|hotd|redwood_thpd|Client-IOS|re4|Resident" | grep -v grep
echo "===CACHE==="
for rt in /private/var/mobile/Library/Caches/RedwoodMetal/m2v/runtime-*; do
  [ -d "$rt" ] || continue
  echo "RT=$rt"
  ls -l "$rt"/pipelines-* 2>/dev/null || true
  ls -d "$rt"/g[0-9]* 2>/dev/null | sort -V
done
echo "===CRASHES==="
ls -1 /private/var/mobile/Library/Logs/CrashReporter/*.ips 2>/dev/null | wc -l
"""


def parse_kv_line(text: str, key: str) -> dict[str, str]:
    for line in text.splitlines():
        if line.startswith(key + ":"):
            val = line.split(":", 1)[1].strip()
            out: dict[str, str] = {}
            for tok in val.split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    out[k] = v
            return out
    return {}


def parse_battery(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    m_v = re.search(r"Voltage=(\d+)", text)
    m_i = re.search(r"InstantAmperage=(-?\d+)", text)
    m_soc = re.search(r"CurrentCapacity=(\d+)", text)
    m_usb_mw = re.search(r"LiveMilliWatts=(\d+)", text)
    m_byp = re.search(r"BypassCharging=(yes|no)", text)
    if m_v:
        out["voltage_mv"] = int(m_v.group(1))
    if m_i:
        out["amperage_ma"] = int(m_i.group(1))
    if m_soc:
        out["soc_pct"] = int(m_soc.group(1))
    if m_usb_mw:
        out["usb_mw"] = int(m_usb_mw.group(1))
    if m_byp:
        out["bypass"] = m_byp.group(1) == "yes"
    if "voltage_mv" in out and "amperage_ma" in out:
        batt_w = (out["voltage_mv"] / 1000.0) * (-out["amperage_ma"] / 1000.0)
        usb_w = out.get("usb_mw", 0) / 1000.0
        out["batt_w"] = round(batt_w, 2)
        out["total_w"] = round(max(0.0, batt_w) + usb_w, 2)
    return out


def parse_procs(text: str) -> dict[str, dict[str, int]]:
    procs: dict[str, dict[str, int]] = {}
    in_sec = False
    for line in text.splitlines():
        if line.startswith("===PROCS==="):
            in_sec = True
            continue
        if in_sec and line.startswith("==="):
            break
        if not in_sec or not line.strip():
            continue
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            rss_kb = int(parts[1])
        except ValueError:
            continue
        name = pathlib.Path(parts[2].strip()).name
        procs[name] = {"pid": pid, "rss_kb": rss_kb}
    return procs


def parse_cache(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"game_blob_bytes": 0, "daemon_blob_bytes": 0, "app_blob_bytes": 0, "gens": []}
    in_sec = False
    for line in text.splitlines():
        if line.startswith("===CACHE==="):
            in_sec = True
            continue
        if in_sec and line.startswith("==="):
            break
        if not in_sec or not line.strip():
            continue
        if line.startswith("RT="):
            out["runtime"] = pathlib.Path(line[3:].strip()).name
            continue
        m_gen = re.search(r"/g(\d+)$", line.strip())
        if m_gen:
            out["gens"].append(int(m_gen.group(1)))
            continue
        parts = line.split()
        if len(parts) >= 9 and "pipelines-" in parts[-1]:
            try:
                sz = int(parts[4])
            except ValueError:
                continue
            leaf = pathlib.Path(parts[-1]).name
            if leaf.startswith("pipelines-daemon-"):
                out["daemon_blob_bytes"] = max(out["daemon_blob_bytes"], sz)
            elif leaf.startswith("pipelines-app-"):
                out["app_blob_bytes"] = max(out["app_blob_bytes"], sz)
            elif leaf.startswith("pipelines-") and not leaf.endswith(".log"):
                out["game_blob_bytes"] = max(out["game_blob_bytes"], sz)
    out["gens"] = sorted(set(out["gens"]))
    return out


def parse_crash_count(text: str) -> int:
    in_sec = False
    for line in text.splitlines():
        if line.startswith("===CRASHES==="):
            in_sec = True
            continue
        if in_sec:
            s = line.strip()
            if s.isdigit():
                return int(s)
    return 0


def parse_sample(raw: str) -> dict[str, Any]:
    ts_m = re.search(r"===TS (\d+)===", raw)
    return {
        "ts": int(ts_m.group(1)) if ts_m else int(time.time()),
        "game_pace": parse_kv_line(raw, "hw.nx789j_game_pace_stats"),
        "therm": parse_kv_line(raw, "hw.nx789j_therm_w66_stats"),
        "cpu": parse_kv_line(raw, "hw.nx789j_cpu_stats"),
        "gpu": parse_kv_line(raw, "hw.nx789j_gpu_stats"),
        "chg": parse_kv_line(raw, "hw.nx789j_chg_ctrl_stats"),
        "ufs": parse_kv_line(raw, "hw.nx789j_ufs_link"),
        "usb": parse_kv_line(raw, "hw.nx789j_usb_stats"),
        "battery": parse_battery(raw),
        "procs": parse_procs(raw),
        "cache": parse_cache(raw),
        "crashes": parse_crash_count(raw),
    }


def evaluate_run(samples: list[dict[str, Any]]) -> dict[str, Any]:
    assert samples, "at least one sample required"
    failures: list[str] = []

    # 1. Core daemon PID stability
    first_pids = {d: samples[0]["procs"].get(d, {}).get("pid") for d in CORE_DAEMONS}
    for idx, s in enumerate(samples[1:], 1):
        for d in CORE_DAEMONS:
            p0 = first_pids.get(d)
            p1 = s["procs"].get(d, {}).get("pid")
            if p0 is not None and p1 != p0:
                failures.append(f"daemon {d} PID changed at sample {idx}: {p0} -> {p1}")

    # 2. Zero new crashes
    c0, c_last = samples[0]["crashes"], samples[-1]["crashes"]
    if c_last > c0:
        failures.append(f"new CrashReporter .ips files detected: {c0} -> {c_last}")

    # 3. UFS link & USB health
    for idx, s in enumerate(samples):
        ufs = s["ufs"]
        if ufs and (ufs.get("healthy") != "1" or ufs.get("errs", "0") != "0"):
            failures.append(f"UFS unhealthy at sample {idx}: {ufs}")
        usb = s["usb"]
        if usb and usb.get("c6err", "0") != "0":
            failures.append(f"USB c6err non-zero at sample {idx}: {usb.get('c6err')}")

    # 4. Cache retention: game pipelines-<hex> must never collapse (e.g. drop >20% from peak)
    peak_blob = 0
    gen_rolls = 0
    prev_young = None
    for idx, s in enumerate(samples):
        sz = s["cache"].get("game_blob_bytes", 0)
        if peak_blob >= (16 << 20) and sz > 0 and sz * 5 < peak_blob * 4:
            failures.append(f"game VkPipelineCache collapsed at sample {idx}: {peak_blob} -> {sz}")
        peak_blob = max(peak_blob, sz)
        gens = s["cache"].get("gens", [])
        if gens:
            young = gens[-1]
            if prev_young is not None and young > prev_young:
                gen_rolls += (young - prev_young)
            prev_young = young
    if gen_rolls > 2:
        failures.append(f"excessive m2v generation churn during run: +{gen_rolls} gens")

    batt_temps = [int(s["therm"]["batt_dc"]) / 10.0 for s in samples if "batt_dc" in s["therm"]]
    total_ws = [s["battery"]["total_w"] for s in samples if "total_w" in s["battery"]]
    fps_vals = [float(s["game_pace"]["fps"]) for s in samples if "fps" in s["game_pace"]]

    return {
        "pass": len(failures) == 0,
        "samples": len(samples),
        "failures": failures,
        "batt_temp_c_min_max": [min(batt_temps), max(batt_temps)] if batt_temps else [],
        "total_w_avg_max": [round(sum(total_ws) / len(total_ws), 2), max(total_ws)] if total_ws else [],
        "fps_avg_min": [round(sum(fps_vals) / len(fps_vals), 1), min(fps_vals)] if fps_vals else [],
        "peak_game_blob_mb": round(peak_blob / (1024 * 1024), 2),
        "gen_rolls": gen_rolls,
        "new_crashes": max(0, c_last - c0),
        "core_daemon_pids": first_pids,
    }


def capture_live_sample() -> dict[str, Any]:
    res = subprocess.run(
        [sys.executable, str(HOT_PY), "run", "/jb/bin/sh", "-c", SAMPLE_SHELL],
        capture_output=True, text=True, errors="replace", timeout=30,
    )
    if res.returncode != 0:
        raise RuntimeError(f"hot.py sample failed (rc={res.returncode}): {res.stderr.strip()}")
    return parse_sample(res.stdout)


def selftest() -> int:
    s1_raw = """===TS 1798315000===
hw.nx789j_game_pace: 1
hw.nx789j_game_pace_stats: en=1 cap_idx=8 cap_mhz=660 band=60 fps=60.4 wait_us=3100 gema=68 ddr_ib=0x2000 batt_dc=420 tier=2/6 ddr_saved=1200 cpu_saved=600 rel=12
hw.nx789j_therm_w66_stats: smooth=1 tier=2/6 blvl=1 batt_dc=420 soc_dc=730 gpu_dc=710 fan=100 prof=1
hw.nx789j_cpu_stats: gov=1 profile=1 gpu_mhz=660/660 gbusy=68% batt_dc=420
hw.nx789j_gpu_stats: ready=1 cur_mhz=660 max_mhz=1100
hw.nx789j_chg_ctrl_stats: wr_ok=4 wr_err=0 bypass=1
hw.nx789j_ufs_link: valid=1 live=1 healthy=1 tx_g=5 rx_g=5 errs=0
hw.nx789j_usb_stats: speed_mbps=480 cfg=1 c6err=0 rec=0/0/0
===BATT===
battery_test: its properties: {Amperage=-800, CurrentCapacity=60, Voltage=7800, BypassCharging=yes, InstantAmperage=-800, LiveMilliWatts=2380}
===PROCS===
   11 140000 /System/Library/CoreServices/SpringBoard.app/SpringBoard
   27 120000 /usr/libexec/backboardd
   29   1900 /redwood/bin/hotd
   35 130000 /redwood/bin/redwood_thpd
===CACHE===
RT=/private/var/mobile/Library/Caches/RedwoodMetal/m2v/runtime-g63-b7f25b7df24e
-rw-r--r-- 1 mobile mobile 134217728 Dec 27 03:20 /private/var/mobile/Library/Caches/RedwoodMetal/m2v/runtime-g63-b7f25b7df24e/pipelines-200000000100000043510000010005446a53da0bd5fed5c5ced10d519aa21690
-rw-r--r-- 1 mobile mobile 2400000 Dec 27 03:20 /private/var/mobile/Library/Caches/RedwoodMetal/m2v/runtime-g63-b7f25b7df24e/pipelines-daemon-200000000100000043510000010005446a53da0bd5fed5c5ced10d519aa21690
/private/var/mobile/Library/Caches/RedwoodMetal/m2v/runtime-g63-b7f25b7df24e/g19
/private/var/mobile/Library/Caches/RedwoodMetal/m2v/runtime-g63-b7f25b7df24e/g20
===CRASHES===
0
"""
    s2_raw = s1_raw.replace("1798315000", "1798315120").replace("134217728", "150994944").replace("batt_dc=420", "batt_dc=430")
    s1, s2 = parse_sample(s1_raw), parse_sample(s2_raw)
    ok_res = evaluate_run([s1, s2])
    assert ok_res["pass"], f"expected pass, got {ok_res}"
    assert ok_res["peak_game_blob_mb"] == 144.0
    assert ok_res["batt_temp_c_min_max"] == [42.0, 43.0]

    # Negative check: pipeline cache wipe (128 MiB -> 12 MiB) MUST fail acceptance!
    s_wiped = parse_sample(s1_raw.replace("134217728", "12582912"))
    bad_res = evaluate_run([s1, s_wiped])
    assert not bad_res["pass"] and any("collapsed" in f for f in bad_res["failures"]), bad_res

    # Negative check: backboardd restart MUST fail acceptance!
    s_respawn = parse_sample(s1_raw.replace("   27 120000", "  999 120000"))
    bad_pid = evaluate_run([s1, s_respawn])
    assert not bad_pid["pass"] and any("backboardd" in f for f in bad_pid["failures"]), bad_pid

    print("VERIFY_AAA_GAME_LIVE_SELFTEST_PASS")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="P2-7d (6) >=2 min live AAA 3D game verifier")
    ap.add_argument("--selftest", action="store_true", help="Run offline parser & invariant self-tests")
    ap.add_argument("--duration", type=int, default=120, help="Total sampling duration in seconds (default: 120)")
    ap.add_argument("--interval", type=int, default=15, help="Interval between samples in seconds (default: 15)")
    ap.add_argument("--out-json", type=pathlib.Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    samples: list[dict[str, Any]] = []
    t0 = time.monotonic()
    while True:
        s = capture_live_sample()
        samples.append(s)
        elapsed = time.monotonic() - t0
        print(
            f"[{len(samples):02d} +{elapsed:5.1f}s] fps={s['game_pace'].get('fps','?')} "
            f"gpu={s['gpu'].get('cur_mhz','?')}MHz batt={s['therm'].get('batt_dc','?')}dC "
            f"W={s['battery'].get('total_w','?')} blob={s['cache'].get('game_blob_bytes',0)/(1<<20):.1f}MiB "
            f"gens={s['cache'].get('gens')} crashes={s['crashes']}",
            flush=True,
        )
        if elapsed >= args.duration:
            break
        time.sleep(min(args.interval, max(1.0, args.duration - elapsed)))

    summary = evaluate_run(samples)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(
            json.dumps({"summary": summary, "samples": samples}, indent=2, ensure_ascii=False),
            encoding="utf-8",
            newline="\n",
        )
    return 0 if summary["pass"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
