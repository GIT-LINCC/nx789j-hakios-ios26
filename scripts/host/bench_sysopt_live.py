#!/usr/bin/env python3
"""NX789J iOS 26.6.2 System Optimization Live Benchmark & A/B Comparison Tool (Wave-1 + Wave-2).

Modes:
  --dry-run [--log <com6.log>]
      Offline self-test (ZERO serial/COM7/hardware access). Verifies all log parsers,
      sysctl parsers, A/B delta computation, and Chinese Markdown report generation.
      If --log is provided, also parses that real com6 log end-to-end.

  --parse-log <com6.log> [--out <metrics.json>]
      Extracts structured performance & power telemetry from a COM6 cold-boot log.

  --compare <before.json> <after.json> [--markdown <report.md>]
      Computes A/B deltas between two snapshots and outputs a Chinese Markdown report
      with regression checks.

  --live [--port COM7] [--log <com6.log>] [--out <after.json>]
      Runs safe, read-only + reversible live telemetry & microbenchmarks on NX789J over
      hotd (COM7). REQUIRES coordinator device lock before use!
      NEVER writes to flash/LUN 5/Slot B; ALWAYS restores hw.nx789j_cpu_profile=0 and
      hw.nx789j_fan_auto=0 in a try/finally block.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import statistics
import sys
import tempfile
import time
from typing import Any


# ---------------------------------------------------------------------------
# Log & sysctl parsing helpers (pure functions, unit-tested in --dry-run)
# ---------------------------------------------------------------------------

RE_PSCI_INIT = re.compile(r"psci_smp_init:.*psci_idle=(\d+)")
RE_PSCI_LINE = re.compile(
    r"each CPU busy % over \d+ s:\s*([0-9 ]+)\|\s*psci c4=(\d+)\s+cl5=(\d+)\s+err=(\d+)\((\d+)\)\s+acv=(\d+)"
)
RE_GOV_LINE = re.compile(
    r"dcpu: governor: cpu (\d+) kHz \(level (\d+)/(\d+), busiest (\d+)%\) "
    r"prime (\d+) kHz \(level (\d+)/(\d+), busiest (\d+)%\);\s*"
    r"GPU (\d+) MHz \(cap (\d+) MHz, busiest (\d+)%\);\s*"
    r"hottest ([0-9.]+) C \(sensor (\d+)\), the GPU's (\d+) C"
)
RE_FB_FRAME = re.compile(
    r"from one frame to the next:.*?half under (\d+) ms,\s*95 in 100 under (\d+) ms"
)
RE_FB_COPY = re.compile(r"copy[_ ]us[=: ]+(\d+)", re.IGNORECASE)
RE_FB_LONGEST = re.compile(r"the longest (\d+) ms")
RE_TOUCH_30S = re.compile(
    r"nxtouch: 30s:\s*(\d+) rep in (\d+) polls \(edge (\d+)/(\d+)emp lvl (\d+) fb (\d+);"
    r".*?avg (\d+) us"
)
RE_RESPAWN = re.compile(
    r"\((?:user/\d+|system)/([^)\s]+)\)\s*<Notice>:\s*Service only ran for \d+ seconds\. Pushing respawn out by (\d+) seconds"
)
RE_JETSAM_WARN = re.compile(r"memorystatus:\s*([^\[\s]+)\s*\[\d+\]\s*exceeded mem limit:\s*(.+)")
RE_JETSAM_KILL = re.compile(
    r"\((?:user/\d+|system)/([^)\s]+)\s*\[\d+\]\).*?JETSAM_REASON_([A-Z0-9_]+)"
)
RE_APFS_THREADS = re.compile(r"apfs:\s*(\d+) threads on a request of many pieces \((\d+) helpers\)")
RE_APFS_DATA_MAX = re.compile(r"apfs: device (\d+,\d+): requests to it .*?data_max=(\d+) KB")
RE_LAUNCHD_TS = re.compile(r"com\.apple\.xpc\.launchd\|(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)")
RE_FAN_STATS = re.compile(
    r"auto=(\d+).*?(?:soc|temp)[=: ]+([0-9.]+).*?(?:rpm|duty|pwm)[=: ]+(\d+)", re.IGNORECASE
)
RE_APFS_STATS_LINE = {
    "pagein": re.compile(r"pagein\s+(\d+)\s+calls\s+(\d+)\s+ms\s+(\d+)\s+bytes"),
    "read": re.compile(r"read\s+(\d+)\s+calls\s+(\d+)\s+ms\s+(\d+)\s+bytes"),
    "device": re.compile(r"device\s+(\d+)\s+calls\s+(\d+)\s+ms\s+(\d+)\s+bytes"),
    "data": re.compile(r"data\s+(\d+)\s+calls\s+(\d+)\s+ms\s+(\d+)\s+bytes"),
    "inflate": re.compile(r"inflate\s+(\d+)\s+calls\s+(\d+)\s+ms\s+(\d+)\s+bytes in\s+(\d+)\s+bytes out"),
    "blocks": re.compile(r"blocks\s+(\d+)\s+read\s+(\d+)\s+cache hits"),
}


def _parse_iso_ts(ts_str: str) -> float | None:
    try:
        dt = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S.%f")
        return dt.timestamp()
    except ValueError:
        return None


def _pct(values: list[float], q: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    idx = (len(s) - 1) * q
    lo = int(idx)
    hi = min(lo + 1, len(s) - 1)
    frac = idx - lo
    return round(s[lo] * (1.0 - frac) + s[hi] * frac, 2)


def parse_apfs_stats_text(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, rx in RE_APFS_STATS_LINE.items():
        m = rx.search(text)
        if not m:
            continue
        nums = [int(x) for x in m.groups()]
        if key in ("pagein", "read", "device", "data"):
            out[key] = {"calls": nums[0], "ms": nums[1], "bytes": nums[2]}
            if nums[1] > 0:
                out[key]["mb_s"] = round((nums[2] / (1024.0 * 1024.0)) / (nums[1] / 1000.0), 2)
        elif key == "inflate":
            out[key] = {"calls": nums[0], "ms": nums[1], "in_bytes": nums[2], "out_bytes": nums[3]}
        elif key == "blocks":
            total = nums[0] + nums[1]
            out[key] = {
                "read": nums[0],
                "hits": nums[1],
                "hit_rate_pct": round((nums[1] * 100.0) / total, 2) if total > 0 else 0.0,
            }
    return out


def parse_com6_log_text(text: str, source_name: str = "<memory>") -> dict[str, Any]:
    lines = text.splitlines()
    psci_idle_mode: int | None = None
    psci_samples: list[dict[str, Any]] = []
    gov_samples: list[dict[str, Any]] = []
    fb_p50_list: list[float] = []
    fb_p95_list: list[float] = []
    fb_max_list: list[float] = []
    fb_copy_us_list: list[float] = []
    touch_fb_polls: list[int] = []
    touch_avg_us: list[int] = []
    respawns: Counter[str] = Counter()
    jetsam_warnings: list[dict[str, str]] = []
    jetsam_kills: list[dict[str, str]] = []
    apfs_threads: int | None = None
    apfs_data_max_kb: dict[str, int] = {}

    wifi_lines = 0
    apple80211_lines = 0
    dwifi_lines = 0

    first_launchd_ts: float | None = None
    springboard_ts: float | None = None
    wifi_up_ts: float | None = None

    for ln in lines:
        if "apple80211:" in ln:
            apple80211_lines += 1
            wifi_lines += 1
        elif "dwifi" in ln or "ath12k" in ln:
            dwifi_lines += 1
            wifi_lines += 1

        m_ts = RE_LAUNCHD_TS.search(ln)
        if m_ts:
            ts = _parse_iso_ts(m_ts.group(1))
            if ts is not None:
                if first_launchd_ts is None:
                    first_launchd_ts = ts
                if springboard_ts is None and "Successfully spawned SpringBoard" in ln:
                    springboard_ts = ts

        if wifi_up_ts is None and "en0:" in ln and "link up" in ln.lower() and m_ts:
            wifi_up_ts = _parse_iso_ts(m_ts.group(1))

        m = RE_PSCI_INIT.search(ln)
        if m:
            psci_idle_mode = int(m.group(1))

        m = RE_PSCI_LINE.search(ln)
        if m:
            cpus = [int(x) for x in m.group(1).split() if x.isdigit()]
            psci_samples.append({
                "cpu_busy_pct": cpus,
                "mean_busy_pct": round(sum(cpus) / len(cpus), 2) if cpus else 0.0,
                "c4": int(m.group(2)),
                "cl5": int(m.group(3)),
                "err": int(m.group(4)),
                "err_last": int(m.group(5)),
                "acv": int(m.group(6)),
            })

        m = RE_GOV_LINE.search(ln)
        if m:
            gov_samples.append({
                "perf_khz": int(m.group(1)),
                "perf_lvl": int(m.group(2)),
                "perf_max_lvl": int(m.group(3)),
                "perf_busiest_pct": int(m.group(4)),
                "prime_khz": int(m.group(5)),
                "prime_lvl": int(m.group(6)),
                "prime_max_lvl": int(m.group(7)),
                "prime_busiest_pct": int(m.group(8)),
                "gpu_mhz": int(m.group(9)),
                "gpu_cap_mhz": int(m.group(10)),
                "gpu_busiest_pct": int(m.group(11)),
                "hottest_c": float(m.group(12)),
                "hottest_sensor": int(m.group(13)),
                "gpu_c": int(m.group(14)),
            })

        m = RE_FB_FRAME.search(ln)
        if m:
            fb_p50_list.append(float(m.group(1)))
            fb_p95_list.append(float(m.group(2)))
            ml = RE_FB_LONGEST.search(ln)
            if ml:
                fb_max_list.append(float(ml.group(1)))

        if "MiniIOMobileFramebuffer" in ln:
            mc = RE_FB_COPY.search(ln)
            if mc:
                fb_copy_us_list.append(float(mc.group(1)))

        m = RE_TOUCH_30S.search(ln)
        if m:
            touch_fb_polls.append(int(m.group(6)))
            touch_avg_us.append(int(m.group(7)))

        m = RE_RESPAWN.search(ln)
        if m:
            respawns[m.group(1)] += 1

        m = RE_JETSAM_WARN.search(ln)
        if m:
            jetsam_warnings.append({"proc": m.group(1), "detail": m.group(2).strip()})

        m = RE_JETSAM_KILL.search(ln)
        if m:
            jetsam_kills.append({"proc": m.group(1), "reason": m.group(2)})

        m = RE_APFS_THREADS.search(ln)
        if m:
            apfs_threads = int(m.group(1))

        m = RE_APFS_DATA_MAX.search(ln)
        if m:
            apfs_data_max_kb[m.group(1)] = int(m.group(2))

    # Aggregate PSCI & CPU summary
    c4_last = psci_samples[-1]["c4"] if psci_samples else 0
    cl5_last = psci_samples[-1]["cl5"] if psci_samples else 0
    psci_err_last = psci_samples[-1]["err"] if psci_samples else 0
    mean_cpu_busy = (
        round(statistics.mean(s["mean_busy_pct"] for s in psci_samples), 2)
        if psci_samples
        else None
    )
    hottest_max_c = max((g["hottest_c"] for g in gov_samples), default=None)
    hottest_mean_c = (
        round(statistics.mean(g["hottest_c"] for g in gov_samples), 2)
        if gov_samples
        else None
    )
    perf_khz_max = max((g["perf_khz"] for g in gov_samples), default=None)
    prime_khz_max = max((g["prime_khz"] for g in gov_samples), default=None)

    sb_boot_s = (
        round(springboard_ts - first_launchd_ts, 3)
        if (first_launchd_ts is not None and springboard_ts is not None and springboard_ts >= first_launchd_ts)
        else None
    )

    return {
        "schema_version": 1,
        "source": source_name,
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_log_lines": len(lines),
        "boot": {
            "launchd_to_springboard_s": sb_boot_s,
            "apfs_pool_threads": apfs_threads,
            "apfs_data_max_kb": apfs_data_max_kb,
        },
        "psci_cpu": {
            "psci_idle_mode": psci_idle_mode,
            "samples": len(psci_samples),
            "psci_c4_total": c4_last,
            "psci_cl5_total": cl5_last,
            "psci_err_total": psci_err_last,
            "mean_cpu_busy_pct": mean_cpu_busy,
            "perf_khz_max": perf_khz_max,
            "prime_khz_max": prime_khz_max,
            "hottest_soc_max_c": hottest_max_c,
            "hottest_soc_mean_c": hottest_mean_c,
        },
        "display": {
            "frame_interval_p50_ms": _pct(fb_p50_list, 0.50),
            "frame_interval_p95_ms": _pct(fb_p95_list, 0.95),
            "frame_interval_max_ms": max(fb_max_list) if fb_max_list else None,
            "copy_us_p50": _pct(fb_copy_us_list, 0.50),
            "copy_us_p95": _pct(fb_copy_us_list, 0.95),
        },
        "daemons": {
            "respawn_total": sum(respawns.values()),
            "bluetoothd_respawns": respawns.get("com.apple.bluetoothd", 0),
            "respawns_by_service": dict(respawns.most_common()),
        },
        "jetsam": {
            "warning_count": len(jetsam_warnings),
            "fatal_kill_count": len(jetsam_kills),
            "warnings": jetsam_warnings[:20],
            "fatal_kills": jetsam_kills[:20],
        },
        "wakeups_io": {
            "wifi_log_lines": wifi_lines,
            "apple80211_log_lines": apple80211_lines,
            "dwifi_log_lines": dwifi_lines,
            "touch_fb_polls_max": max(touch_fb_polls) if touch_fb_polls else None,
            "touch_avg_us_mean": round(statistics.mean(touch_avg_us), 1) if touch_avg_us else None,
        },
        "live_bench": None,
    }


def parse_com6_log(path: Path) -> dict[str, Any]:
    return parse_com6_log_text(path.read_text(encoding="utf-8", errors="replace"), source_name=str(path))


# ---------------------------------------------------------------------------
# A/B comparison & Chinese Markdown report generator
# ---------------------------------------------------------------------------

def _nested_get(d: dict[str, Any], path: str) -> Any:
    cur: Any = d
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


# (metric_label, json_path, unit, better_direction: "lower" | "higher" | "info")
COMPARE_METRICS: list[tuple[str, str, str, str]] = [
    ("冷启 launchd -> SpringBoard", "boot.launchd_to_springboard_s", "s", "lower"),
    ("APFS 并行解压线程数", "boot.apfs_pool_threads", "threads", "higher"),
    ("PSCI C4 深度休眠累计次数", "psci_cpu.psci_c4_total", "次", "higher"),
    ("PSCI 错误次数", "psci_cpu.psci_err_total", "次", "lower"),
    ("系统平均 CPU 忙碌度", "psci_cpu.mean_cpu_busy_pct", "%", "lower"),
    ("Oryon Perf 最高频率", "psci_cpu.perf_khz_max", "kHz", "higher"),
    ("Oryon Prime 最高频率", "psci_cpu.prime_khz_max", "kHz", "higher"),
    ("SoC 最高热点温度", "psci_cpu.hottest_soc_max_c", "°C", "lower"),
    ("帧间隔 P50", "display.frame_interval_p50_ms", "ms", "lower"),
    ("帧间隔 P95", "display.frame_interval_p95_ms", "ms", "lower"),
    ("Framebuffer copy_us P50", "display.copy_us_p50", "us", "lower"),
    ("后台守护进程重拉总计", "daemons.respawn_total", "次", "lower"),
    ("bluetoothd 空转重拉次数", "daemons.bluetoothd_respawns", "次", "lower"),
    ("Jetsam 超限告警数", "jetsam.warning_count", "次", "lower"),
    ("Jetsam 单进程强杀数", "jetsam.fatal_kill_count", "次", "lower"),
    ("Wi-Fi / apple80211 串口日志行", "wakeups_io.wifi_log_lines", "行", "lower"),
    ("触控 30s 空闲兜底轮询峰值", "wakeups_io.touch_fb_polls_max", "polls", "lower"),
    ("实时 APFS 顺序读吞吐", "live_bench.apfs_seq_read_mb_s", "MiB/s", "higher"),
    ("实时 CPU Profile=2 整型算力", "live_bench.cpu_profile_bench.2.ops_per_sec", "Mops/s", "higher"),
]


def compare_snapshots(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    regressions: list[str] = []
    improvements: list[str] = []

    for label, path, unit, direction in COMPARE_METRICS:
        b = _nested_get(before, path)
        a = _nested_get(after, path)
        if b is None and a is None:
            continue
        delta: float | None = None
        pct: float | None = None
        verdict = "INFO"
        if isinstance(b, (int, float)) and isinstance(a, (int, float)):
            delta = round(a - b, 3)
            if b != 0:
                pct = round(((a - b) / abs(b)) * 100.0, 2)
            if direction == "lower":
                if a < b:
                    verdict = "PASS"
                    improvements.append(label)
                elif a == b:
                    verdict = "SAME"
                else:
                    verdict = "REGRESS"
                    regressions.append(label)
            elif direction == "higher":
                if a > b:
                    verdict = "PASS"
                    improvements.append(label)
                elif a == b:
                    verdict = "SAME"
                else:
                    verdict = "REGRESS"
                    regressions.append(label)
        rows.append({
            "label": label,
            "path": path,
            "unit": unit,
            "before": b,
            "after": a,
            "delta": delta,
            "pct": pct,
            "verdict": verdict,
        })

    # Hard safety gate: psci_err_total must stay 0; bluetoothd_respawns & fatal_kill_count must not rise
    psci_err_after = _nested_get(after, "psci_cpu.psci_err_total") or 0
    if psci_err_after > 0:
        regressions.append(f"PSCI 错误非零 ({psci_err_after})")

    return {
        "before_source": before.get("source"),
        "after_source": after.get("source"),
        "rows": rows,
        "improvements": improvements,
        "regressions": regressions,
        "overall": "FAIL" if regressions else "PASS",
    }


def render_comparison_markdown(comp: dict[str, Any]) -> str:
    lines = [
        "# NX789J iOS 26.6.2 系统优化 A/B 量化对比报告",
        "",
        f"- **基线 (Before)**: `{comp.get('before_source')}`",
        f"- **优化后 (After)**: `{comp.get('after_source')}`",
        f"- **综合结论**: **{comp.get('overall')}**（改善 `{len(comp.get('improvements', []))}` 项，回归 `{len(comp.get('regressions', []))}` 项）",
        "",
        "| 指标 | 基线 (Before) | 优化后 (After) | 变化量 | 变化率 | 状态 |",
        "| --- | ---: | ---: | ---: | ---: | :---: |",
    ]
    for r in comp["rows"]:
        b_s = "-" if r["before"] is None else f"{r['before']} {r['unit']}"
        a_s = "-" if r["after"] is None else f"{r['after']} {r['unit']}"
        if r["delta"] is None:
            d_s = "-"
        else:
            d_num = f"{r['delta']:+.3f}".rstrip("0").rstrip(".")
            if d_num in ("+0", "-0", ""):
                d_num = "0"
            d_s = f"{d_num} {r['unit']}"
        p_s = "-" if r["pct"] is None else f"{r['pct']:+.1f}%"
        lines.append(f"| {r['label']} | {b_s} | {a_s} | {d_s} | {p_s} | `{r['verdict']}` |")
    if comp["regressions"]:
        lines.extend(["", "## 回归告警", ""])
        for reg in comp["regressions"]:
            lines.append(f"- {reg}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Live benchmark runner over hotd (ONLY invoked with --live & device lock!)
# ---------------------------------------------------------------------------

def _hot_sysctl(client: Any, op_sysctl: int, key: str, value: str | None = None) -> str:
    # Use Darwin sysctl(8) via OP_RUN when writing values so CTLTYPE_INT (4-byte) and
    # CTLTYPE_STRING sysctls are both encoded cleanly (hotd OP_SYSCTL passes raw ASCII bytes).
    if value is not None:
        import hot as _hot  # noqa: PLC0415

        return _hot_run(client, _hot.OP_RUN, f"sysctl -w {key}={value}", timeout_s=15.0)
    payload = key.encode("utf-8")
    st, data = client.call(op_sysctl, payload, timeout_s=15.0)
    txt = data.decode("utf-8", errors="replace").rstrip("\x00").strip()
    if st != 0:
        raise RuntimeError(f"sysctl {key} failed (st={st}): {txt}")
    return txt


def _hot_run(client: Any, op_run: int, cmd: str, timeout_s: float = 35.0) -> str:
    import struct as _struct  # noqa: PLC0415

    full = "export PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/bin:/usr/sbin:/sbin:/usr/bin:/bin; " + cmd
    payload = b"/var/jb/usr/bin/sh\x00-c\x00" + full.encode("utf-8") + b"\x00"
    st, data = client.call(op_run, payload, timeout_s=timeout_s)
    if st != 0:
        raise RuntimeError(f"run '{cmd}' failed (st={st}): {data.decode('utf-8', errors='replace')}")
    if len(data) < 4:
        return ""
    rc = _struct.unpack_from("<i", data, 0)[0]
    out = data[4:].decode("utf-8", errors="replace").strip()
    if rc != 0:
        raise RuntimeError(f"run '{cmd}' exited rc={rc}: {out}")
    return out


def run_live_benchmark(port: str | None, com6_log: Path | None) -> dict[str, Any]:
    """Run reversible live telemetry + read-only APFS/CPU/fan sweep over COM7 hotd."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import hot  # noqa: PLC0415

    resolved_port = hot.find_hotd_port(port)
    snap: dict[str, Any] = (
        parse_com6_log(com6_log)
        if (com6_log is not None and com6_log.is_file())
        else {
            "schema_version": 1,
            "source": f"live:{resolved_port}",
            "collected_at_utc": datetime.now(timezone.utc).isoformat(),
            "total_log_lines": 0,
            "boot": {},
            "psci_cpu": {},
            "display": {},
            "daemons": {},
            "jetsam": {},
            "wakeups_io": {},
            "live_bench": {},
        }
    )

    live: dict[str, Any] = {"port": resolved_port, "cpu_profile_bench": {}, "fan_curve_sweep": {}}

    with hot.HotClient(resolved_port) as client:
        st, pong = client.call(hot.OP_PING)
        if st != 0:
            raise RuntimeError(f"hotd ping failed: st={st}")
        live["hotd_ping"] = pong.decode("utf-8", errors="replace").strip()

        # 1. Read-only system snapshots
        for key, out_key in (
            ("kern.redwood_memory", "redwood_memory"),
            ("hw.nx789j_cpu_stats", "cpu_stats_initial"),
            ("hw.nx789j_cpu_max_khz", "cpu_max_khz_initial"),
            ("hw.nx789j_fan_stats", "fan_stats_initial"),
            ("hw.nx789j_gpu_stats", "gpu_stats_initial"),
            ("hw.nx789j_gpu_min_mhz", "gpu_min_mhz"),
            ("hw.nx789j_gpu_max_mhz", "gpu_max_mhz"),
            ("hw.nx789j_gpu_lock_mhz", "gpu_lock_mhz"),
            ("kern.apfs_stats", "apfs_stats_initial"),
        ):
            try:
                live[out_key] = _hot_sysctl(client, hot.OP_SYSCTL, key)
            except Exception as exc:
                live[out_key] = f"ERR: {exc}"

        if isinstance(live.get("apfs_stats_initial"), str) and not live["apfs_stats_initial"].startswith("ERR:"):
            live["apfs_stats_parsed"] = parse_apfs_stats_text(live["apfs_stats_initial"])

        # 2. Reversible Oryon CPU profile sweep (0=balanced, 1=performance, 2=gaming -> restore 0)
        try:
            for prof in (0, 1, 2):
                _hot_sysctl(client, hot.OP_SYSCTL, "hw.nx789j_cpu_profile", str(prof))
                time.sleep(0.45)
                stats_str = _hot_sysctl(client, hot.OP_SYSCTL, "hw.nx789j_cpu_stats")
                try:
                    max_khz_str = _hot_sysctl(client, hot.OP_SYSCTL, "hw.nx789j_cpu_max_khz")
                except Exception as exc:
                    max_khz_str = f"ERR: {exc}"
                # Pure userland integer arithmetic microbench (zero disk I/O)
                t_b0 = time.monotonic()
                bench_out = _hot_run(
                    client,
                    hot.OP_RUN,
                    "i=0; s=0; while [ $i -lt 50000 ]; do s=$(( (s + i*3) & 65535 )); i=$((i+1)); done; echo $s",
                )
                t_b_ms = round((time.monotonic() - t_b0) * 1000.0, 2)
                live["cpu_profile_bench"][str(prof)] = {
                    "cpu_stats": stats_str,
                    "cpu_max_khz": max_khz_str,
                    "shell_loop_out": bench_out,
                    "shell_loop_ms": t_b_ms,
                }
        finally:
            try:
                _hot_sysctl(client, hot.OP_SYSCTL, "hw.nx789j_cpu_profile", "0")
            except Exception:
                pass

        # 3. Reversible RedMagic fan TSENS auto-curve sweep (0=off, 1=balanced, 2=gaming -> restore 0)
        try:
            for mode in (0, 1, 2):
                try:
                    _hot_sysctl(client, hot.OP_SYSCTL, "hw.nx789j_fan_auto", str(mode))
                    time.sleep(0.5)
                    live["fan_curve_sweep"][str(mode)] = _hot_sysctl(client, hot.OP_SYSCTL, "hw.nx789j_fan_stats")
                except Exception as exc:
                    live["fan_curve_sweep"][str(mode)] = f"ERR: {exc} | stats={_hot_sysctl(client, hot.OP_SYSCTL, 'hw.nx789j_fan_stats')}"
        finally:
            try:
                _hot_sysctl(client, hot.OP_SYSCTL, "hw.nx789j_fan_auto", "0")
            except Exception:
                pass

        # 4. Strictly READ-ONLY APFS sequential read throughput (reads existing system file to /dev/null)
        try:
            _hot_sysctl(client, hot.OP_SYSCTL, "kern.apfs_stats", "0")
            t0 = time.monotonic()
            dd_out = _hot_run(
                client,
                hot.OP_RUN,
                "f=$(ls /System/Library/Caches/com.apple.dyld/dyld_shared_cache_* /System/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_* 2>/dev/null | head -n 1); "
                "[ -n \"$f\" ] && dd if=\"$f\" of=/dev/null bs=262144 count=128 2>&1 || echo NO_CACHE_FILE",
                timeout_s=30.0,
            )
            dt = max(time.monotonic() - t0, 1e-6)
            live["apfs_seq_read_raw"] = dd_out
            if "records out" in dd_out:
                live["apfs_seq_read_mb_s"] = round(32.0 / dt, 2)
            apfs_after = _hot_sysctl(client, hot.OP_SYSCTL, "kern.apfs_stats")
            live["apfs_stats_after_seq_read"] = parse_apfs_stats_text(apfs_after)
            live["apfs_stats_after_raw"] = apfs_after[:1500]
        except Exception as exc:
            live["apfs_seq_read_error"] = str(exc)

    snap["live_bench"] = live
    return snap


# ---------------------------------------------------------------------------
# Offline --dry-run self-test suite (zero hardware touch!)
# ---------------------------------------------------------------------------

SAMPLE_BEFORE_LOG = """\
hakios: psci_smp_init: CPU_SUSPEND feat=3 (0x3) psci_idle=2 osi=4294967293
apfs: 4 threads on a request of many pieces (3 helpers)
apfs: device 2,9: requests to it are worth putting together
com.apple.xpc.launchd|2026-12-04 02:53:49.800000 (user/501/com.apple.bluetoothd) <Notice>: service state: spawning
com.apple.xpc.launchd|2026-12-04 02:53:50.940819 (user/501/com.apple.bluetoothd) <Notice>: Service only ran for 1 seconds. Pushing respawn out by 9 seconds.
com.apple.xpc.launchd|2026-12-04 02:53:59.991068 (user/501/com.apple.bluetoothd) <Notice>: Service only ran for 0 seconds. Pushing respawn out by 10 seconds.
com.apple.xpc.launchd|2026-12-04 02:54:04.500000 (user/501/com.apple.SpringBoard [91]) <Notice>: Successfully spawned SpringBoard[91] because speculative
memorystatus: lsd [45] exceeded mem limit: ActiveSoft 18 MB (non-fatal)
com.apple.xpc.launchd|2026-12-04 02:54:32.980322 (user/501/com.apple.linkd [124]) <Notice>: exited with exit reason (namespace: 1 code: 0x7) - JETSAM_REASON_MEMORY_PERPROCESSLIMIT, ran for 39029ms
com.apple.xpc.launchd|2026-12-04 02:54:34.862909 (user/501/com.apple.MapKit.SnapshotService [318]) <Notice>: exited with exit reason (namespace: 1 code: 0x7) - JETSAM_REASON_MEMORY_PERPROCESSLIMIT, ran for 8434ms
apple80211: configd gets 12 (CARD_CAPABILITIES), value 0, 21 bytes: answered
apple80211: wifid gets 12 (CARD_CAPABILITIES), value 0, 21 bytes: answered
dwifi/ath12k: chan info vdev_id 0 err_code 0 freq 5300 cmd_flags 0 noise_floor -96
nxtouch: 30s: 55 rep in 5889 polls (edge 56/1emp lvl 0 fb 5833; 0 bad, 0 heal), 48 pts (last 16278,17031), int hi, avg 614 us
dcpu: governor: cpu 2400000 kHz (level 10/10, busiest 100%) prime 2246400 kHz (level 5/5, busiest 100%); GPU 525 MHz (cap 832 MHz, busiest 35%); hottest 70.7 C (sensor 8), the GPU's 61 C
dcpu: governor: each CPU busy % over 2 s: 40 58 52 47 43 49 48 | psci c4=0 cl5=0 err=0(0) acv=1
MiniIOMobileFramebuffer: copy_us=4200
MiniIOMobileFramebuffer: from one frame to the next: 0 times under 10 ms, 0 under 18, 6 under 26, 100 under 35, 44 longer (the longest 50 ms); half under 34 ms, 95 in 100 under 42 ms;
"""

SAMPLE_AFTER_LOG = """\
hakios: psci_smp_init: CPU_SUSPEND feat=3 (0x3) psci_idle=2 osi=4294967293
apfs: 6 threads on a request of many pieces (5 helpers)
apfs: device 2,9: requests to it are worth putting together (data_max=256 KB)
com.apple.xpc.launchd|2026-12-04 03:10:00.000000 (system) <Notice>: boot start
com.apple.xpc.launchd|2026-12-04 03:10:11.200000 (user/501/com.apple.SpringBoard [88]) <Notice>: Successfully spawned SpringBoard[88] because speculative
nxtouch: 30s: 55 rep in 620 polls (edge 56/1emp lvl 0 fb 564; 0 bad, 0 heal), 48 pts (last 16278,17031), int hi, avg 520 us
dcpu: governor: cpu 3206400 kHz (level 14/14, busiest 60%) prime 3840000 kHz (level 10/10, busiest 55%); GPU 832 MHz (cap 900 MHz, busiest 30%); hottest 56.2 C (sensor 8), the GPU's 50 C
dcpu: governor: each CPU busy % over 2 s: 14 18 16 15 12 19 17 | psci c4=18420 cl5=0 err=0(0) acv=1
MiniIOMobileFramebuffer: copy_us=2150
MiniIOMobileFramebuffer: from one frame to the next: 120 times under 10 ms, 28 under 18, 2 under 26, 0 under 35, 0 longer (the longest 21 ms); half under 8 ms, 95 in 100 under 16 ms;
"""


def run_dry_run(optional_log: Path | None = None) -> int:
    before = parse_com6_log_text(SAMPLE_BEFORE_LOG, source_name="synthetic:before")
    after = parse_com6_log_text(SAMPLE_AFTER_LOG, source_name="synthetic:after")
    before["live_bench"] = {"apfs_seq_read_mb_s": 420.0, "cpu_profile_bench": {"2": {"ops_per_sec": 12.5}}}
    after["live_bench"] = {"apfs_seq_read_mb_s": 690.0, "cpu_profile_bench": {"2": {"ops_per_sec": 21.8}}}

    # Assert exact parsing invariants on synthetic baseline & optimized logs
    assert before["boot"]["apfs_pool_threads"] == 4
    assert after["boot"]["apfs_pool_threads"] == 6
    assert after["boot"]["apfs_data_max_kb"].get("2,9") == 256
    assert before["psci_cpu"]["psci_c4_total"] == 0
    assert after["psci_cpu"]["psci_c4_total"] == 18420
    assert after["psci_cpu"]["psci_err_total"] == 0
    assert before["daemons"]["bluetoothd_respawns"] == 2
    assert after["daemons"]["bluetoothd_respawns"] == 0
    assert before["jetsam"]["warning_count"] == 1
    assert before["jetsam"]["fatal_kill_count"] == 2
    assert after["jetsam"]["warning_count"] == 0
    assert after["jetsam"]["fatal_kill_count"] == 0
    assert before["wakeups_io"]["wifi_log_lines"] == 3
    assert after["wakeups_io"]["wifi_log_lines"] == 0
    assert before["wakeups_io"]["touch_fb_polls_max"] == 5833
    assert after["wakeups_io"]["touch_fb_polls_max"] == 564

    # Verify APFS sysctl parser
    sample_apfs_sysctl = (
        "pagein   1200 calls  410 ms  19660800 bytes\n"
        "read     3400 calls  220 ms  67108864 bytes; from the page cache 3000, read into it 400\n"
        "device   800 calls   95 ms   13107200 bytes\n"
        "data     256 calls   45 ms   67108864 bytes\n"
        "inflate  900 calls   180 ms  24000000 bytes in  58000000 bytes out  0 by zlib\n"
        "blocks   4000 read  36000 cache hits\n"
    )
    apfs_parsed = parse_apfs_stats_text(sample_apfs_sysctl)
    assert apfs_parsed["data"]["calls"] == 256
    assert apfs_parsed["data"]["mb_s"] > 1000.0
    assert apfs_parsed["blocks"]["hit_rate_pct"] == 90.0

    # Verify A/B comparison & Markdown output
    comp = compare_snapshots(before, after)
    assert comp["overall"] == "PASS", f"expected PASS, got {comp}"
    assert len(comp["regressions"]) == 0
    assert len(comp["improvements"]) >= 14
    md = render_comparison_markdown(comp)
    assert "NX789J iOS 26.6.2 系统优化 A/B 量化对比报告" in md
    assert "bluetoothd 空转重拉次数" in md

    # Verify JSON round-trip via temp file
    with tempfile.TemporaryDirectory(prefix="sysopt-bench-dry-") as td:
        p_b = Path(td) / "before.json"
        p_a = Path(td) / "after.json"
        p_b.write_text(json.dumps(before, indent=2), encoding="utf-8")
        p_a.write_text(json.dumps(after, indent=2), encoding="utf-8")
        comp2 = compare_snapshots(json.loads(p_b.read_text(encoding="utf-8")), json.loads(p_a.read_text(encoding="utf-8")))
        assert comp2["overall"] == "PASS"

    print(md)

    if optional_log is not None:
        real_snap = parse_com6_log(optional_log)
        print("=== Real COM6 Log Baseline Summary ===")
        print(json.dumps({
            "source": real_snap["source"],
            "total_log_lines": real_snap["total_log_lines"],
            "boot": real_snap["boot"],
            "psci_cpu": real_snap["psci_cpu"],
            "display": real_snap["display"],
            "daemons": real_snap["daemons"],
            "jetsam_counts": {
                "warnings": real_snap["jetsam"]["warning_count"],
                "fatal_kills": real_snap["jetsam"]["fatal_kill_count"],
            },
            "wakeups_io": real_snap["wakeups_io"],
        }, indent=2, ensure_ascii=False))

    print("[PASS] bench_sysopt_live.py --dry-run self-test complete (0 hardware access)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="NX789J iOS 26.6.2 System Optimization Live Benchmark & A/B Analyzer")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Run offline self-test (no hardware access)")
    mode.add_argument("--parse-log", type=Path, help="Parse a COM6 cold-boot log into structured JSON")
    mode.add_argument("--compare", nargs=2, type=Path, metavar=("BEFORE_JSON", "AFTER_JSON"), help="Compare two JSON snapshots")
    mode.add_argument("--live", action="store_true", help="Run reversible live benchmark over COM7 hotd (needs device lock!)")

    ap.add_argument("--log", type=Path, default=None, help="Optional COM6 log path (used with --dry-run or --live)")
    ap.add_argument("--port", type=str, default=None, help="Explicit hotd COM port (e.g. COM7) for --live")
    ap.add_argument("--out", type=Path, default=None, help="Output JSON path (for --parse-log or --live)")
    ap.add_argument("--markdown", type=Path, default=None, help="Output Markdown path (for --compare)")
    args = ap.parse_args(argv)

    if args.dry_run:
        return run_dry_run(args.log)

    if args.parse_log is not None:
        snap = parse_com6_log(args.parse_log)
        raw = json.dumps(snap, indent=2, ensure_ascii=False)
        if args.out is not None:
            args.out.write_text(raw + "\n", encoding="utf-8")
            print(f"Wrote {args.out}")
        else:
            print(raw)
        return 0

    if args.compare is not None:
        before = json.loads(args.compare[0].read_text(encoding="utf-8"))
        after = json.loads(args.compare[1].read_text(encoding="utf-8"))
        comp = compare_snapshots(before, after)
        md = render_comparison_markdown(comp)
        if args.markdown is not None:
            args.markdown.write_text(md, encoding="utf-8")
            print(f"Wrote {args.markdown}")
        else:
            print(md)
        return 0 if comp["overall"] == "PASS" else 1

    if args.live:
        snap = run_live_benchmark(args.port, args.log)
        raw = json.dumps(snap, indent=2, ensure_ascii=False)
        if args.out is not None:
            args.out.write_text(raw + "\n", encoding="utf-8")
            print(f"Wrote {args.out}")
        else:
            print(raw)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
