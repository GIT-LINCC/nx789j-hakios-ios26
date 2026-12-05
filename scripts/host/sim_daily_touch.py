#!/usr/bin/env python3
"""NX789J iOS 26.6.2 Automated Simulated Daily Touch Stress & Frame-Drop Attribution Suite.

Drives real gestures via /redwood/bin/rwtouch (through hotd OP_RUN -> /dev/redwood-touch) while
synchronously recording COM6 with monotonic timestamps, then extracts MiniIOMobileFramebuffer
frame-interval distributions (P50/P95/P99/Max, >18ms/>26ms/>35ms drops, pauses) and performs
exact +-200 ms (or sliding-window for un-timestamped logs) kernel event attribution for every
severe hitch.

Modes:
  --dry-run                100% offline self-test & scenario plan (ZERO hardware/COM6/COM7 access)
  --analyze-log FILE       100% offline forensic analysis of any recorded COM6 log
  --compare BASE.json      Compare current report against a baseline JSON for A/B delta table
  --live                   Run real-device automated daily touch stress (requires device lock!)
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import struct
import sys
import threading
import time
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
RWTOUCH_BIN = "/redwood/bin/rwtouch"
SYSCTL_BINS = ("/var/jb/usr/sbin/sysctl", "/usr/sbin/sysctl")

# ---------------------------------------------------------------------------
# Realistic Daily Usage Gesture Scenarios (each rwtouch invocation < 12 s to
# stay well under hotd's 20 s OP_RUN timeout; total 1 full cycle ~ 90 s,
# default 2 cycles ~ 3.0 min or 3 cycles ~ 4.5 min).
# Coordinates are normalized [0.0 .. 1.0] (rwtouch maps to 0..65535 on 1216x2688).
# ---------------------------------------------------------------------------

DAILY_SCENES: dict[str, dict[str, Any]] = {
    "home_paging": {
        "title": "主屏左右翻页与冷触控唤醒",
        "description": "模拟主屏左右滑动翻页，并穿插 1.4s 静置测试冷触控首帧唤醒延迟",
        "batches": [
            # Return home, cold pause 1.4s, swipe left/right twice
            ["swipe", "0.50", "0.98", "0.50", "0.40", "200",
             "wait", "1.4",
             "swipe", "0.86", "0.50", "0.14", "0.50", "210",
             "wait", "0.7",
             "swipe", "0.14", "0.50", "0.86", "0.50", "210",
             "wait", "1.4",
             "swipe", "0.86", "0.50", "0.14", "0.50", "180",
             "wait", "0.5",
             "swipe", "0.14", "0.50", "0.86", "0.50", "180"],
            # Continuous back-and-forth home page zigzag
            ["wait", "0.8",
             "swipe", "0.85", "0.48", "0.15", "0.48", "170",
             "wait", "0.4",
             "swipe", "0.85", "0.48", "0.15", "0.48", "170",
             "wait", "0.4",
             "swipe", "0.15", "0.48", "0.85", "0.48", "170",
             "wait", "0.4",
             "swipe", "0.15", "0.48", "0.85", "0.48", "170"],
        ],
    },
    "cc_nc_pulldown": {
        "title": "通知中心与控制中心下拉回弹",
        "description": "高斯模糊合成 + 高频透明图层切换（专抓 GPU Ring-0/1 同步与毛玻璃掉帧）",
        "batches": [
            # Notification Center pull down & dismiss
            ["swipe", "0.30", "0.03", "0.30", "0.70", "240",
             "wait", "0.9",
             "swipe", "0.50", "0.94", "0.50", "0.30", "200",
             "wait", "1.2",
             # Control Center pull down & dismiss
             "swipe", "0.86", "0.03", "0.86", "0.68", "240",
             "wait", "0.9",
             "swipe", "0.50", "0.94", "0.50", "0.30", "200"],
            # Rapid CC/NC repeat
            ["wait", "0.6",
             "swipe", "0.86", "0.03", "0.86", "0.68", "200",
             "wait", "0.5",
             "swipe", "0.50", "0.94", "0.50", "0.30", "180",
             "wait", "0.6",
             "swipe", "0.30", "0.03", "0.30", "0.70", "200",
             "wait", "0.5",
             "swipe", "0.50", "0.94", "0.50", "0.30", "180"],
        ],
    },
    "settings_fling": {
        "title": "长列表高速惯性滑动与 125Hz 连续拖拽",
        "description": "穿插 1.1s 惯性减速空窗与 125Hz zigzag 拖拽（专抓 800-1200ms 助推悬崖与 384MHz 慢爬）",
        "batches": [
            # Fast downward flings with 1.1s pause to test boost expiry + re-fling
            ["swipe", "0.50", "0.78", "0.50", "0.22", "150",
             "wait", "1.1",
             "swipe", "0.50", "0.78", "0.50", "0.22", "140",
             "wait", "1.1",
             "swipe", "0.50", "0.24", "0.50", "0.80", "150",
             "wait", "1.1",
             "swipe", "0.50", "0.24", "0.50", "0.80", "140"],
            # Continuous 125 Hz smooth vertical zigzag drag (8ms sample period)
            ["zigzag", "0.50", "0.76", "0.26", "420", "4", "8",
             "wait", "0.8",
             "swipe", "0.50", "0.78", "0.50", "0.20", "130",
             "wait", "1.3",
             "swipe", "0.50", "0.22", "0.50", "0.82", "130"],
        ],
    },
    "safari_scroll": {
        "title": "网页多段快速滚动与阅读再划",
        "description": "模拟 Safari 浏览：快速翻页 → 停顿 1.5s 阅读 → 突发猛划（专抓冷起 384MHz 与 WebKit 合成尖刺）",
        "batches": [
            ["swipe", "0.50", "0.80", "0.50", "0.20", "160",
             "wait", "1.5",
             "swipe", "0.50", "0.80", "0.50", "0.18", "140",
             "wait", "0.6",
             "swipe", "0.50", "0.80", "0.50", "0.18", "140",
             "wait", "1.5",
             "swipe", "0.50", "0.22", "0.50", "0.82", "160"],
            ["zigzag", "0.50", "0.75", "0.28", "500", "3", "8",
             "wait", "1.2",
             "swipe", "0.50", "0.25", "0.50", "0.85", "160"],
        ],
    },
    "photos_scroll": {
        "title": "图库网格连续高频滑动与回弹",
        "description": "高频缩略图解码 + IOSurface 批量切换（专抓 APFS/解码与显存分配抖动）",
        "batches": [
            ["zigzag", "0.50", "0.78", "0.24", "350", "5", "8",
             "wait", "0.7",
             "swipe", "0.50", "0.82", "0.50", "0.18", "130",
             "wait", "0.9",
             "swipe", "0.50", "0.20", "0.50", "0.84", "130"],
        ],
    },
    "app_switcher": {
        "title": "底部上滑停顿多任务卡片切换",
        "description": "底部手势上拉停顿触发 App Switcher，左右高速切卡并返回主屏",
        "batches": [
            # Drag up from bottom edge & hold 260ms to enter App Switcher
            ["drag", "0.50", "0.98", "0.50", "0.62", "220", "260",
             "wait", "0.6",
             "swipe", "0.20", "0.50", "0.82", "0.50", "190",
             "wait", "0.5",
             "swipe", "0.82", "0.50", "0.20", "0.50", "190",
             "wait", "0.5",
             "swipe", "0.50", "0.98", "0.50", "0.38", "180"],
        ],
    },
}

DEFAULT_SCENE_ORDER = (
    "home_paging",
    "cc_nc_pulldown",
    "settings_fling",
    "safari_scroll",
    "photos_scroll",
    "app_switcher",
)

# Pre-Cycle-1 unlock & Home-ensure gesture (v20 P1-1):
# Swipes up twice from bottom edge before recording starts so a freshly booted Lock Screen
# unlocks cleanly onto SpringBoard Home instead of letting home_paging's left-swipe launch Camera.
HOME_ENSURE_BATCH: list[str] = [
    "swipe", "0.50", "0.98", "0.50", "0.22", "220",
    "wait", "0.9",
    "swipe", "0.50", "0.98", "0.50", "0.22", "220",
    "wait", "0.6",
]

# ---------------------------------------------------------------------------
# Log Parsing & Exact +-200 ms / Sliding-Window Forensic Attribution Engine
# ---------------------------------------------------------------------------

RE_TS_PREFIX = re.compile(r"^\[\+(\d+\.\d+)s\]\s*(.*)$")
RE_LAUNCHD_TS = re.compile(r"com\.apple\.xpc\.launchd\|\d{4}-\d{2}-\d{2}\s+(\d{2}):(\d{2}):(\d{2}\.\d+)")
RE_FB_SUMMARY = re.compile(
    r"MiniIOMobileFramebuffer:\s*(\d+)\s+frames in\s+(\d+)\s+ms\s+\((\d+)\s+a second\),\s+"
    r"(\d+)\s+us each in the driver,\s+after\s+(\d+)\s+us waiting for the GPU"
)
RE_FB_HIST = re.compile(
    r"MiniIOMobileFramebuffer:\s*from one frame to the next:\s*"
    r"(\d+)\s+times under 10 ms,\s*(\d+)\s+under 18,\s*(\d+)\s+under 26,\s*"
    r"(\d+)\s+under 35,\s*(\d+)\s+longer\s+\(the longest\s+(\d+)\s+ms\);\s*"
    r"half under\s+(\d+)\s+ms,\s*95 in 100 under\s+(\d+)\s+ms;\s*(\d+)\s+p(?:auses?)?"
)
RE_FB_ACTIVE_HIST = re.compile(
    r"MiniIOMobileFramebuffer:\s*active-touch frame intervals:\s*"
    r"(\d+)\s+times under 10 ms,\s*(\d+)\s+under 18,\s*(\d+)\s+under 26,\s*"
    r"(\d+)\s+under 35,\s*(\d+)\s+longer\s+\(the longest\s+(\d+)\s+ms\);\s*"
    r"half under\s+(\d+)\s+ms,\s*95 in 100 under\s+(\d+)\s+ms;\s*(\d+)\s+p(?:auses?)?"
)
RE_FB_GESTURE_HIST = re.compile(
    r"MiniIOMobileFramebuffer:\s*gesture-active frame intervals:\s*"
    r"(\d+)\s+times under 10 ms,\s*(\d+)\s+under 18,\s*(\d+)\s+under 26,\s*"
    r"(\d+)\s+under 35,\s*(\d+)\s+longer\s+\(the longest\s+(\d+)\s+ms\);\s*"
    r"half under\s+(\d+)\s+ms,\s*95 in 100 under\s+(\d+)\s+ms;\s*(\d+)\s+p(?:auses?)?"
)
RE_FB_COPY = re.compile(r"MiniIOMobileFramebuffer:\s*(\d+)\s+frames shown from the display's buffers,\s*(\d+)\s+us a copy")
RE_FB_ZC = re.compile(
    r"MiniIOMobileFramebuffer:\s*(\d+)\s+frames shown from the display's buffers\s+"
    r"\((\d+)\s+zero-copy(?:,\s*pipe\s+(\d+))?\),\s*flip\s+(\d+)\s+us avg,\s*"
    r"latch\s+(\d+)\s+us avg,\s*(?:pipe_wait\s+(\d+)\s+us avg,\s*)?fb_fallback\s+(\d+)"
    r"(?:,\s*sw_busy\s+(\d+)\s+sw_sync\s+(\d+))?"
)
RE_DCPU = re.compile(
    r"dcpu:\s*governor:\s*cpu\s+(\d+)\s+kHz\s+\(level\s+(\d+)/(\d+),\s*busiest\s+(\d+)%\)\s+"
    r"prime\s+(\d+)\s+kHz\s+\(level\s+(\d+)/(\d+),\s*busiest\s+(\d+)%\);\s*"
    r"GPU\s+(\d+)\s+MHz\s+\(cap\s+(\d+)\s+MHz,\s*busiest\s+(\d+)%\);\s*hottest\s+(-?\d+\.\d+)\s+C"
)
RE_GPU_SYNC = re.compile(r"RedwoodGPU:\s*(\d+)\s+Ring-0 compositor submits synced Ring-1 surfaces.*?(\d+)\s+us each")
RE_DGPU_PREEMPT = re.compile(r"dgpu:\s*gpu:\s*preemption.*?(\d+)\s+us on average,\s*(\d+)\s+at most")
RE_SPEAKER_ON = re.compile(r"daudio:\s*sound:\s*AW88261 amplifiers ON.*?in\s+(\d+)\s+ms")
RE_SCENE_MARK = re.compile(r"=== SIM_TOUCH_SCENE\s+(START|END)\s+name=([A-Za-z0-9_]+)\s+cycle=(\d+)")
RE_SESSION_BEGIN = re.compile(r"=== SIM_TOUCH_SESSION_BEGIN\b")


@dataclass
class FrameWindow:
    line_no: int
    ts_s: float | None
    scene: str
    frames: int
    span_ms: int
    fps: int
    driver_us: int
    gpu_wait_us: int
    under_10: int
    under_18: int
    under_26: int
    under_35: int
    over_35: int
    max_ms: int
    p50_ms: int
    p95_ms: int
    pauses: int
    causes: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    @property
    def drops_gt18(self) -> int:
        return self.under_26 + self.under_35 + self.over_35

    @property
    def drops_gt26(self) -> int:
        return self.under_35 + self.over_35

    @property
    def drops_gt35(self) -> int:
        return self.over_35


def _parse_line_ts(line: str) -> tuple[float | None, str]:
    m = RE_TS_PREFIX.match(line)
    if m:
        return float(m.group(1)), m.group(2)
    return None, line


def _classify_context_events(ctx_lines: list[tuple[int, float | None, str]]) -> tuple[list[str], list[str]]:
    """Attribute kernel/daemon events inside +-200 ms (or fallback line window) to hitch cause buckets."""
    scores: Counter[str] = Counter()
    evidence: list[str] = []
    byte_vol = 0
    launchd_cnt = 0
    speaker_cnt = 0
    wifi_cnt = 0
    touch_cnt = 0

    for ln_no, _ts, txt in ctx_lines:
        byte_vol += len(txt)
        m_cpu = RE_DCPU.search(txt)
        if m_cpu:
            cpu_khz = int(m_cpu.group(1))
            cpu_busy = int(m_cpu.group(4))
            prime_khz = int(m_cpu.group(5))
            prime_busy = int(m_cpu.group(8))
            gpu_mhz = int(m_cpu.group(9))
            gpu_busy = int(m_cpu.group(11))
            if (cpu_khz <= 960000 and cpu_busy >= 75) or (prime_khz <= 1267200 and prime_busy >= 75):
                scores["CPU_COLD_RAMP"] += 3
                evidence.append(
                    f"L{ln_no}: dcpu cpu={cpu_khz//1000}MHz({cpu_busy}%) prime={prime_khz//1000}MHz({prime_busy}%) gpu={gpu_mhz}MHz({gpu_busy}%)"
                )
            elif gpu_mhz <= 525 and gpu_busy >= 70:
                scores["GPU_LOW_CLOCK_RAMP"] += 2
                evidence.append(f"L{ln_no}: dgpu low clock {gpu_mhz}MHz busy={gpu_busy}%")

        m_gs = RE_GPU_SYNC.search(txt)
        if m_gs and int(m_gs.group(1)) >= 10 and int(m_gs.group(2)) >= 1500:
            scores["GPU_RING_SYNC_OR_PREEMPT"] += 2
            evidence.append(f"L{ln_no}: RedwoodGPU Ring-0/1 sync {m_gs.group(1)}x avg={m_gs.group(2)}us")

        m_pr = RE_DGPU_PREEMPT.search(txt)
        if m_pr and int(m_pr.group(2)) >= 1000:
            scores["GPU_RING_SYNC_OR_PREEMPT"] += 2
            evidence.append(f"L{ln_no}: dgpu preemption max={m_pr.group(2)}us")

        if "slumber" in txt.lower() or "idle_bw" in txt.lower():
            scores["GPU_RING_SYNC_OR_PREEMPT"] += 2
            evidence.append(f"L{ln_no}: {txt[:90]}")

        if "scan starts on" in txt or "SCAN_REQ" in txt:
            scores["WIFI_41CH_SCAN_OR_CHATTER"] += 3
            evidence.append(f"L{ln_no}: {txt[:95]}")
        elif "dwifi/ath12k:" in txt or "dwifi:" in txt:
            wifi_cnt += 1

        m_spk = RE_SPEAKER_ON.search(txt)
        if m_spk:
            scores["SPEAKER_AMP_WAKE"] += 3
            evidence.append(f"L{ln_no}: AW88261 amplifiers ON in {m_spk.group(1)} ms")
        elif "speaker:" in txt:
            speaker_cnt += 1

        if "com.apple.xpc.launchd" in txt:
            launchd_cnt += 1
            if "voicebankingd" in txt or "StatusKitAgent" in txt or "homed" in txt or "get_uid_for_token" in txt:
                scores["LAUNCHD_XPC_STORM"] += 1

        if "memorystatus:" in txt or "jetsam" in txt.lower():
            scores["JETSAM_MEMORYSTATUS"] += 3
            evidence.append(f"L{ln_no}: {txt[:95]}")

        if "rmtfs[EFS-RAM]: WRITE" in txt:
            scores["RMTFS_4M_WRITE"] += 1
            evidence.append(f"L{ln_no}: rmtfs 4MiB RAM-shadow write")

        if "redwood26: input: DOWN" in txt or "redwood26: input: UP" in txt:
            touch_cnt += 1

    if speaker_cnt >= 6:
        scores["SPEAKER_AMP_WAKE"] += 2
        evidence.append(f"speaker register log burst ({speaker_cnt} lines)")
    if wifi_cnt >= 5:
        scores["WIFI_41CH_SCAN_OR_CHATTER"] += 2
        evidence.append(f"dwifi/ath12k chatter burst ({wifi_cnt} lines)")
    if launchd_cnt >= 6:
        scores["LAUNCHD_XPC_STORM"] += 2
        evidence.append(f"launchd burst ({launchd_cnt} lines)")
    if byte_vol >= 2400:
        scores["SERIAL_LOG_BURST"] += 2
        evidence.append(f"console burst ({byte_vol} B across {len(ctx_lines)} lines, touch_logs={touch_cnt})")

    ordered = [k for k, _ in scores.most_common(4)]
    return ordered, evidence[:6]


def estimate_percentile(buckets: list[tuple[int, int]], pct: float) -> int:
    """Upper-bound estimate from (ms_upper_bound, count) histogram buckets."""
    total = sum(c for _, c in buckets)
    if total == 0:
        return 0
    target = (total * pct + 99.9999) // 100.0
    acc = 0
    for ub, cnt in buckets:
        acc += cnt
        if acc >= target:
            return ub
    return buckets[-1][0]


def analyze_com6_log(log_path: Path, window_ms: float = 200.0, fallback_lines: int = 45) -> dict[str, Any]:
    """Parse a COM6 log (timestamped or raw) and build quantitative frame-drop & attribution report."""
    raw_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    # If a SIM_TOUCH_SESSION_BEGIN marker is present (written after COM6 pre-drain), slice strictly
    # from that marker onward so stale historical COM6 backlog never leaks into 'untagged'.
    session_start_idx = 0
    for idx, ln in enumerate(raw_lines):
        if RE_SESSION_BEGIN.search(ln):
            session_start_idx = idx + 1
    pre_drain_skipped = session_start_idx
    raw_lines = raw_lines[session_start_idx:]

    parsed: list[tuple[int, float | None, str]] = []
    has_timestamps = False
    for idx, ln in enumerate(raw_lines, session_start_idx + 1):
        ts, body = _parse_line_ts(ln)
        if ts is not None:
            has_timestamps = True
        parsed.append((idx, ts, body))

    windows: list[FrameWindow] = []
    active_windows: list[tuple[int, int, int, int, int, int, int, int, int]] = []
    gesture_windows: list[tuple[int, int, int, int, int, int, int, int, int]] = []
    copy_us_samples: list[tuple[int, int]] = []
    zc_samples: list[dict[str, int]] = []
    cur_scene = "untagged"
    last_scene = "untagged"
    last_scene_end_ts: float | None = None
    pending_summary: tuple[int, int, int, int, int, int] | None = None
    cause_totals: Counter[str] = Counter()

    for i, (ln_no, ts, body) in enumerate(parsed):
        ms_sc = RE_SCENE_MARK.search(body)
        if ms_sc:
            if ms_sc.group(1) == "START":
                cur_scene = ms_sc.group(2)
                last_scene = cur_scene
                last_scene_end_ts = None
            else:
                last_scene = ms_sc.group(2)
                last_scene_end_ts = ts
                cur_scene = "between_scenes"
            continue

        mc = RE_FB_COPY.search(body)
        if mc:
            copy_us_samples.append((int(mc.group(1)), int(mc.group(2))))

        mzc = RE_FB_ZC.search(body)
        if mzc:
            zc_samples.append({
                "shown": int(mzc.group(1)),
                "zc_shown": int(mzc.group(2)),
                "pipe_flips": int(mzc.group(3)) if mzc.group(3) is not None else 0,
                "flip_us": int(mzc.group(4)),
                "latch_us": int(mzc.group(5)),
                "pipe_wait_us": int(mzc.group(6)) if mzc.group(6) is not None else 0,
                "fb_fallback": int(mzc.group(7)),
                "sw_busy": int(mzc.group(8)) if mzc.group(8) is not None else 0,
                "sw_sync": int(mzc.group(9)) if mzc.group(9) is not None else 0,
            })

        mah = RE_FB_ACTIVE_HIST.search(body)
        if mah:
            active_windows.append(tuple(map(int, mah.groups())))
            continue

        mgh = RE_FB_GESTURE_HIST.search(body)
        if mgh:
            gesture_windows.append(tuple(map(int, mgh.groups())))
            continue

        ms_sum = RE_FB_SUMMARY.search(body)
        if ms_sum:
            pending_summary = (
                ln_no,
                int(ms_sum.group(1)),
                int(ms_sum.group(2)),
                int(ms_sum.group(3)),
                int(ms_sum.group(4)),
                int(ms_sum.group(5)),
            )
            continue

        mh = RE_FB_HIST.search(body)
        if not mh:
            continue

        u10, u18, u26, u35, o35, mx, p50, p95, pauses = map(int, mh.groups())
        if pending_summary is not None and (ln_no - pending_summary[0]) <= 8:
            _, frames, span_ms, fps, drv_us, gpu_w = pending_summary
        else:
            frames = u10 + u18 + u26 + u35 + o35
            span_ms = 5000
            fps = frames * 1000 // max(span_ms, 1)
            drv_us = 0
            gpu_w = 0
        pending_summary = None

        # Attribute a 5s FB flush arriving shortly after scene END (<=5.5s) to that just-ended scene.
        eff_scene = cur_scene
        if eff_scene == "between_scenes" and last_scene != "untagged":
            if ts is None or last_scene_end_ts is None or (ts - last_scene_end_ts) <= 5.5:
                eff_scene = last_scene

        fw = FrameWindow(
            line_no=ln_no,
            ts_s=ts,
            scene=eff_scene,
            frames=frames,
            span_ms=span_ms,
            fps=fps,
            driver_us=drv_us,
            gpu_wait_us=gpu_w,
            under_10=u10,
            under_18=u18,
            under_26=u26,
            under_35=u35,
            over_35=o35,
            max_ms=mx,
            p50_ms=p50,
            p95_ms=p95,
            pauses=pauses,
        )

        # Attribute severe hitch windows (>26ms, >35ms, or pauses)
        if fw.drops_gt26 > 0 or fw.over_35 > 0 or fw.max_ms >= 26 or fw.pauses > 0:
            if has_timestamps and ts is not None:
                # Exact +-window_ms (default +-200 ms) around report AND the preceding 5s summary window
                # Prioritize +-window_ms around the hitch report; if empty, widen to preceding 5.0s span.
                win_s = window_ms / 1000.0
                ctx = [
                    item for item in parsed
                    if item[1] is not None and (ts - win_s) <= item[1] <= (ts + win_s)
                ]
                if len(ctx) < 5:
                    span_s = min(max(span_ms / 1000.0, 1.0), 6.0)
                    ctx = [
                        item for item in parsed
                        if item[1] is not None and (ts - span_s) <= item[1] <= (ts + win_s)
                    ]
            else:
                lo = max(0, i - fallback_lines)
                hi = min(len(parsed), i + 5)
                ctx = parsed[lo:hi]
            causes, ev = _classify_context_events(ctx)
            fw.causes = causes
            fw.evidence = ev
            for c in causes:
                cause_totals[c] += 1

        windows.append(fw)

    tot_u10 = sum(w.under_10 for w in windows)
    tot_u18 = sum(w.under_18 for w in windows)
    tot_u26 = sum(w.under_26 for w in windows)
    tot_u35 = sum(w.under_35 for w in windows)
    tot_o35 = sum(w.over_35 for w in windows)
    tot_hist = tot_u10 + tot_u18 + tot_u26 + tot_u35 + tot_o35
    tot_pauses = sum(w.pauses for w in windows)
    max_frame_ms = max((w.max_ms for w in windows), default=0)

    # Aggregate P50 / P95 / P99 from bucketed histograms + window max
    buckets = [
        (10, tot_u10),
        (18, tot_u18),
        (26, tot_u26),
        (35, tot_u35),
        (max(max_frame_ms, 36), tot_o35),
    ]
    p50_agg = estimate_percentile(buckets, 50.0)
    p95_agg = estimate_percentile(buckets, 95.0)
    p99_agg = estimate_percentile(buckets, 99.0)
    p50_med = sorted(w.p50_ms for w in windows)[len(windows) // 2] if windows else 0
    p95_med = sorted(w.p95_ms for w in windows)[len(windows) // 2] if windows else 0

    gt18 = tot_u26 + tot_u35 + tot_o35
    gt26 = tot_u35 + tot_o35
    gt35 = tot_o35

    # Per-scene rollup
    by_scene: dict[str, dict[str, Any]] = {}
    for w in windows:
        sc = by_scene.setdefault(
            w.scene,
            {"windows": 0, "frames": 0, "gt18": 0, "gt26": 0, "gt35": 0, "pauses": 0, "max_ms": 0},
        )
        sc["windows"] += 1
        sc["frames"] += (w.under_10 + w.under_18 + w.under_26 + w.under_35 + w.over_35)
        sc["gt18"] += w.drops_gt18
        sc["gt26"] += w.drops_gt26
        sc["gt35"] += w.drops_gt35
        sc["pauses"] += w.pauses
        sc["max_ms"] = max(sc["max_ms"], w.max_ms)

    # Worst hitch windows (sorted by over_35, max_ms, drops_gt26)
    worst = sorted(
        [w for w in windows if w.drops_gt26 > 0 or w.over_35 > 0 or w.max_ms >= 26],
        key=lambda w: (w.over_35, w.max_ms, w.drops_gt26),
        reverse=True,
    )[:12]

    # Global system noise counters
    noise_counts = {
        "launchd_total": sum(1 for _, _, b in parsed if "com.apple.xpc.launchd" in b),
        "launchd_get_uid": sum(1 for _, _, b in parsed if "get_uid_for_token" in b),
        "dwifi_ath12k_lines": sum(1 for _, _, b in parsed if "dwifi/ath12k:" in b),
        "wifi_41ch_scans": sum(1 for _, _, b in parsed if "scan starts on" in b),
        "speaker_lines": sum(1 for _, _, b in parsed if "speaker:" in b),
        "speaker_amp_wakes": sum(1 for _, _, b in parsed if "AW88261 amplifiers ON" in b),
        "redwood26_touch_logs": sum(1 for _, _, b in parsed if "redwood26: input:" in b),
        "rmtfs_writes": sum(1 for _, _, b in parsed if "rmtfs[EFS-RAM]: WRITE" in b),
        "memorystatus_events": sum(1 for _, _, b in parsed if "memorystatus:" in b),
        "qcom_usb_loss_events": sum(1 for _, _, b in parsed if "QCOM USB LOSS" in b),
        "dcpu_384mhz_busy100": sum(
            1 for _, _, b in parsed
            if (m := RE_DCPU.search(b)) and int(m.group(1)) <= 960000 and int(m.group(4)) >= 80
        ),
    }

    # True per-window driver_us / gpu_wait_us (unaffected by pre-test boot idle history)
    drv_wins = [w for w in windows if w.driver_us > 0 and w.frames > 0]
    fb_driver_us_avg = (
        sum(w.driver_us * w.frames for w in drv_wins) // sum(w.frames for w in drv_wins)
        if drv_wins else 0
    )
    fb_driver_us_min = min((w.driver_us for w in drv_wins), default=0)
    fb_driver_us_max = max((w.driver_us for w in drv_wins), default=0)
    gw_wins = [w for w in windows if w.frames > 0]
    fb_gpu_wait_us_avg = (
        sum(w.gpu_wait_us * w.frames for w in gw_wins) // sum(w.frames for w in gw_wins)
        if gw_wins else 0
    )

    # Boot-lifetime cumulative copy_us vs true in-session incremental delta copy_us:
    # MiniIOMobileFramebuffer prints fScanCopying/fScanShown since boot, so pre-test idle
    # 10 FPS @ 384 MHz frames contaminate the raw average; differencing consecutive (N, avg)
    # pairs recovers the exact in-session copy_us.
    fb_copy_us_avg = (
        sum(avg_us for _, avg_us in copy_us_samples) // len(copy_us_samples)
        if copy_us_samples else 0
    )
    delta_num = 0
    delta_den = 0
    for (n1, a1), (n2, a2) in zip(copy_us_samples, copy_us_samples[1:]):
        if n2 > n1:
            dt_us = n2 * a2 - n1 * a1
            if dt_us >= 0:
                delta_num += dt_us
                delta_den += (n2 - n1)
    fb_copy_us_delta_avg = (delta_num // delta_den) if delta_den > 0 else 0

    # Active-touch companion histogram rollup (separates active scrolling from 30 Hz idle Clock animation)
    act_u10 = sum(x[0] for x in active_windows)
    act_u18 = sum(x[1] for x in active_windows)
    act_u26 = sum(x[2] for x in active_windows)
    act_u35 = sum(x[3] for x in active_windows)
    act_o35 = sum(x[4] for x in active_windows)
    act_tot = act_u10 + act_u18 + act_u26 + act_u35 + act_o35
    act_gt18 = act_u26 + act_u35 + act_o35
    act_gt26 = act_u35 + act_o35
    act_gt35 = act_o35
    act_max_ms = max((x[5] for x in active_windows), default=0)
    act_p50_med = sorted(x[6] for x in active_windows)[len(active_windows) // 2] if active_windows else 0
    act_p95_med = sorted(x[7] for x in active_windows)[len(active_windows) // 2] if active_windows else 0
    act_pauses = sum(x[8] for x in active_windows)

    # Tight gesture-active companion histogram rollup (<=500 ms of touch, excludes 30 Hz idle Clock icon)
    gest_u10 = sum(x[0] for x in gesture_windows)
    gest_u18 = sum(x[1] for x in gesture_windows)
    gest_u26 = sum(x[2] for x in gesture_windows)
    gest_u35 = sum(x[3] for x in gesture_windows)
    gest_o35 = sum(x[4] for x in gesture_windows)
    gest_tot = gest_u10 + gest_u18 + gest_u26 + gest_u35 + gest_o35
    gest_gt18 = gest_u26 + gest_u35 + gest_o35
    gest_gt26 = gest_u35 + gest_o35
    gest_gt35 = gest_o35
    gest_max_ms = max((x[5] for x in gesture_windows), default=0)
    gest_p50_med = sorted(x[6] for x in gesture_windows)[len(gesture_windows) // 2] if gesture_windows else 0
    gest_p95_med = sorted(x[7] for x in gesture_windows)[len(gesture_windows) // 2] if gesture_windows else 0
    gest_pauses = sum(x[8] for x in gesture_windows)

    # Zero-copy DPU scanout summary (latest cumulative sample in session)
    zc_last = zc_samples[-1] if zc_samples else {}

    return {
        "log_path": str(log_path),
        "total_lines": len(parsed),
        "pre_drain_lines_skipped": pre_drain_skipped,
        "has_monotonic_timestamps": has_timestamps,
        "attribution_window_ms": window_ms if has_timestamps else None,
        "frame_windows": len(windows),
        "active_touch_windows": len(active_windows),
        "gesture_touch_windows": len(gesture_windows),
        "summary": {
            "total_frames": tot_hist,
            "under_10ms": tot_u10,
            "under_18ms": tot_u18,
            "under_26ms": tot_u26,
            "under_35ms": tot_u35,
            "over_35ms": tot_o35,
            "drops_gt18ms": gt18,
            "drops_gt26ms": gt26,
            "drops_gt35ms": gt35,
            "drop_gt18_per_1k": round(gt18 * 1000.0 / max(tot_hist, 1), 2),
            "drop_gt26_per_1k": round(gt26 * 1000.0 / max(tot_hist, 1), 2),
            "drop_gt35_per_1k": round(gt35 * 1000.0 / max(tot_hist, 1), 2),
            "pauses": tot_pauses,
            "p50_ms_median_win": p50_med,
            "p95_ms_median_win": p95_med,
            "p50_ms_bucket_ub": p50_agg,
            "p95_ms_bucket_ub": p95_agg,
            "p99_ms_bucket_ub": p99_agg,
            "max_frame_ms": max_frame_ms,
            "active_touch_frames": act_tot,
            "active_touch_drop_gt18_per_1k": round(act_gt18 * 1000.0 / max(act_tot, 1), 2) if act_tot else 0.0,
            "active_touch_drop_gt26_per_1k": round(act_gt26 * 1000.0 / max(act_tot, 1), 2) if act_tot else 0.0,
            "active_touch_drop_gt35_per_1k": round(act_gt35 * 1000.0 / max(act_tot, 1), 2) if act_tot else 0.0,
            "active_touch_p50_ms": act_p50_med,
            "active_touch_p95_ms": act_p95_med,
            "active_touch_max_ms": act_max_ms,
            "active_touch_pauses": act_pauses,
            "gesture_touch_frames": gest_tot,
            "gesture_touch_drop_gt18_per_1k": round(gest_gt18 * 1000.0 / max(gest_tot, 1), 2) if gest_tot else 0.0,
            "gesture_touch_drop_gt26_per_1k": round(gest_gt26 * 1000.0 / max(gest_tot, 1), 2) if gest_tot else 0.0,
            "gesture_touch_drop_gt35_per_1k": round(gest_gt35 * 1000.0 / max(gest_tot, 1), 2) if gest_tot else 0.0,
            "gesture_touch_p50_ms": gest_p50_med,
            "gesture_touch_p95_ms": gest_p95_med,
            "gesture_touch_max_ms": gest_max_ms,
            "gesture_touch_pauses": gest_pauses,
            "fb_driver_us_avg": fb_driver_us_avg,
            "fb_driver_us_min": fb_driver_us_min,
            "fb_driver_us_max": fb_driver_us_max,
            "fb_gpu_wait_us_avg": fb_gpu_wait_us_avg,
            "fb_copy_us_delta_avg": fb_copy_us_delta_avg,
            "fb_copy_us_avg": fb_copy_us_avg,
            "fb_zc_frames": zc_last.get("zc_shown", 0),
            "fb_zc_pipe_flips": zc_last.get("pipe_flips", 0),
            "fb_zc_flip_us_avg": zc_last.get("flip_us", 0),
            "fb_zc_latch_us_avg": zc_last.get("latch_us", 0),
            "fb_zc_pipe_wait_us_avg": zc_last.get("pipe_wait_us", 0),
            "fb_zc_fallback": zc_last.get("fb_fallback", 0),
            "fb_zc_sw_busy": zc_last.get("sw_busy", 0),
            "fb_zc_sw_sync": zc_last.get("sw_sync", 0),
        },
        "cause_attribution_counts": dict(cause_totals.most_common()),
        "noise_counters": noise_counts,
        "by_scene": by_scene,
        "worst_hitches": [asdict(w) for w in worst],
    }


def render_markdown_report(report: dict[str, Any], baseline: dict[str, Any] | None = None) -> str:
    s = report["summary"]
    lines: list[str] = [
        "# NX789J iOS 26.6.2 模拟触控日用压测与掉帧归因报告",
        "",
        f"- **日志来源**: `{report['log_path']}`（`{report['total_lines']}` 行，`{report['frame_windows']}` 个帧间隔统计窗）",
        f"- **时间戳模式**: `{'单调时钟 +-%.0f ms 精确归因' % report['attribution_window_ms'] if report['has_monotonic_timestamps'] else '无单调戳（滑动窗口上下文归因）'}`",
        "",
        "## 1. MiniIOMobileFramebuffer 核心帧率与掉帧指标",
        "",
        "| 指标 | 当前值 |" + (" 基线值 | 变化 |" if baseline else ""),
        "| --- | ---: |" + (" ---: | ---: |" if baseline else ""),
    ]

    def row(label: str, key: str, unit: str = "") -> str:
        cur = s.get(key, 0)
        if baseline is None:
            return f"| {label} | {cur}{unit} |"
        base = baseline["summary"].get(key, 0)
        diff = cur - base
        if isinstance(diff, float):
            diff_s = f"{diff:+.2f}{unit}"
        else:
            diff_s = f"{diff:+d}{unit}"
        return f"| {label} | {cur}{unit} | {base}{unit} | {diff_s} |"

    for lbl, k, u in (
        ("采样总帧数", "total_frames", ""),
        ("P50 帧间隔（窗口中位数 / 桶上界）", "p50_ms_median_win", " ms"),
        ("P95 帧间隔（窗口中位数）", "p95_ms_median_win", " ms"),
        ("P99 帧间隔（直方图上界）", "p99_ms_bucket_ub", " ms"),
        ("最大单帧间隔 (Max)", "max_frame_ms", " ms"),
        (">18 ms 掉帧数（每千帧）", "drop_gt18_per_1k", " /1k"),
        (">26 ms 严重掉帧数（每千帧）", "drop_gt26_per_1k", " /1k"),
        (">35 ms 剧烈卡顿帧数（总计）", "drops_gt35ms", ""),
        (">35 ms 剧烈卡顿率（每千帧）", "drop_gt35_per_1k", " /1k"),
        ("帧停顿次数 (pauses)", "pauses", ""),
        ("Framebuffer 单窗驱动耗时均值 (driver_us)", "fb_driver_us_avg", " us"),
        ("Framebuffer 本轮增量拷贝均值 (delta copy_us)", "fb_copy_us_delta_avg", " us"),
        ("Framebuffer 累计拷贝均值 (boot-lifetime)", "fb_copy_us_avg", " us"),
    ):
        lines.append(row(lbl, k, u))

    if s.get("active_touch_frames", 0) > 0 or (baseline and baseline["summary"].get("active_touch_frames", 0) > 0):
        for lbl, k, u in (
            ("活跃触控帧数 (<=1.2s 内)", "active_touch_frames", ""),
            ("活跃触控 >18 ms 掉帧率", "active_touch_drop_gt18_per_1k", " /1k"),
            ("活跃触控 >26 ms 掉帧率", "active_touch_drop_gt26_per_1k", " /1k"),
            ("活跃触控 >35 ms 卡顿率", "active_touch_drop_gt35_per_1k", " /1k"),
            ("活跃触控 P50 / P95", "active_touch_p50_ms", " ms"),
            ("活跃触控最大单帧间隔", "active_touch_max_ms", " ms"),
        ):
            lines.append(row(lbl, k, u))

    if s.get("gesture_touch_frames", 0) > 0 or (baseline and baseline["summary"].get("gesture_touch_frames", 0) > 0):
        for lbl, k, u in (
            ("手势活跃帧数 (<=500ms 内，剥离30Hz时钟)", "gesture_touch_frames", ""),
            ("手势活跃 >18 ms 掉帧率", "gesture_touch_drop_gt18_per_1k", " /1k"),
            ("手势活跃 >26 ms 掉帧率", "gesture_touch_drop_gt26_per_1k", " /1k"),
            ("手势活跃 >35 ms 卡顿率", "gesture_touch_drop_gt35_per_1k", " /1k"),
            ("手势活跃 P50 / 最大单帧", "gesture_touch_p50_ms", " ms"),
        ):
            lines.append(row(lbl, k, u))

    if s.get("fb_zc_frames", 0) > 0 or (baseline and baseline["summary"].get("fb_zc_frames", 0) > 0):
        for lbl, k, u in (
            ("零拷贝帧数 / 流水线翻转数", "fb_zc_frames", ""),
            ("零拷贝异步流水线翻转数 (pipe)", "fb_zc_pipe_flips", ""),
            ("零拷贝 DPU 翻转均值 (flip_us)", "fb_zc_flip_us_avg", " us"),
            ("零拷贝异步 TE 锁存均值 (latch_us)", "fb_zc_latch_us_avg", " us"),
            ("零拷贝主线程等待均值 (pipe_wait_us)", "fb_zc_pipe_wait_us_avg", " us"),
            ("零拷贝非 splash 回退次数 (fb_fallback)", "fb_zc_fallback", ""),
            ("三缓冲 SwapWait 非阻塞 Busy 次数 (sw_busy)", "fb_zc_sw_busy", ""),
            ("三缓冲 SwapWait 同步等待次数 (sw_sync)", "fb_zc_sw_sync", ""),
        ):
            lines.append(row(lbl, k, u))

    lines += ["", "## 2. 剧烈掉帧事件归因排名（±200 ms / 上下文窗）", ""]
    if report["cause_attribution_counts"]:
        lines += ["| 归因类别 | 命中剧烈掉帧窗次数 |", "| --- | ---: |"]
        for k, v in report["cause_attribution_counts"].items():
            lines.append(f"| `{k}` | {v} |")
    else:
        lines.append("- 未检测到 >26 ms 严重掉帧窗。")

    lines += ["", "## 3. 系统高频噪音与尖刺计数", "", "| 计数器 | 次数 |", "| --- | ---: |"]
    for k, v in report["noise_counters"].items():
        lines.append(f"| `{k}` | {v} |")

    if report["by_scene"] and set(report["by_scene"].keys()) != {"untagged"}:
        lines += [
            "", "## 4. 分场景掉帧分布", "",
            "| 场景 | 窗口数 | 总帧数 | >18ms | >26ms | >35ms | pauses | Max(ms) |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for sc_name, sc in report["by_scene"].items():
            lines.append(
                f"| `{sc_name}` | {sc['windows']} | {sc['frames']} | {sc['gt18']} | "
                f"{sc['gt26']} | {sc['gt35']} | {sc['pauses']} | {sc['max_ms']} |"
            )

    if report["worst_hitches"]:
        lines += ["", "## 5. Top 剧烈掉帧现场明细", ""]
        for w in report["worst_hitches"][:8]:
            ts_str = f"t={w['ts_s']:.3f}s" if w["ts_s"] is not None else f"L{w['line_no']}"
            causes_s = ", ".join(w["causes"]) if w["causes"] else "UNCLASSIFIED"
            lines.append(
                f"- **{ts_str}** (`{w['scene']}`): `>35ms={w['over_35']}`, `26..35ms={w['under_35']}`, "
                f"`max={w['max_ms']}ms`, `pauses={w['pauses']}` → 归因: `{causes_s}`"
            )
            for ev in w["evidence"][:3]:
                lines.append(f"  - {ev}")

    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Live Device Runner (COM6 synchronized capture + hotd /redwood/bin/rwtouch)
# ---------------------------------------------------------------------------

class Com6Recorder:
    """Background non-blocking COM6 reader that stamps each line with monotonic elapsed seconds."""

    def __init__(self, port: str, out_path: Path, t0: float):
        self.port = port
        self.out_path = out_path
        self.t0 = t0
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._fp = None
        self.lines_written = 0

    def inject_marker(self, text: str) -> None:
        dt = time.monotonic() - self.t0
        with self._lock:
            if self._fp is not None:
                self._fp.write(f"[+{dt:.3f}s] {text}\n")
                self._fp.flush()
                self.lines_written += 1

    def start(self, pre_drain_s: float = 0.0, pre_drain_path: Path | None = None) -> int:
        sys.path.insert(0, str(SCRIPT_DIR))
        from usb_cdc_terminal_v2 import open_port  # noqa: PLC0415

        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        self._ser = open_port(self.port, timeout_ms=50, buf_bytes=262144)

        drained_bytes = 0
        if pre_drain_s > 0.0:
            drain_buf = bytearray()
            t_start = time.monotonic()
            min_deadline = t_start + pre_drain_s
            hard_deadline = min_deadline + 1.5
            while True:
                now = time.monotonic()
                try:
                    chunk = self._ser.read(65536)
                except Exception:
                    chunk = b""
                if chunk:
                    drain_buf.extend(chunk)
                    drained_bytes += len(chunk)
                    if now >= hard_deadline:
                        break
                    # Once min_deadline passes, stop as soon as burst backlog drops below 4 KiB
                    if now >= min_deadline and len(chunk) < 4096:
                        break
                else:
                    if now >= min_deadline:
                        break
                    time.sleep(0.02)
            if pre_drain_path is not None and drain_buf:
                pre_drain_path.write_bytes(bytes(drain_buf))
            # Reset monotonic epoch right after pre-drain so session starts cleanly at +0.000s
            self.t0 = time.monotonic()

        self._fp = self.out_path.open("w", encoding="utf-8", newline="\n")
        self._fp.write(f"[+0.000s] === SIM_TOUCH_SESSION_BEGIN pre_drain_s={pre_drain_s:.2f} drained_bytes={drained_bytes} ===\n")
        self._fp.flush()
        self.lines_written = 1

        def _worker() -> None:
            buf = bytearray()
            while not self._stop.is_set():
                try:
                    chunk = self._ser.read(65536)
                except Exception:
                    time.sleep(0.02)
                    continue
                if not chunk:
                    continue
                buf.extend(chunk)
                while True:
                    nl = buf.find(b"\n")
                    if nl < 0:
                        break
                    raw_line = bytes(buf[:nl]).rstrip(b"\r").decode("utf-8", errors="replace")
                    del buf[: nl + 1]
                    dt = time.monotonic() - self.t0
                    with self._lock:
                        if self._fp is not None:
                            self._fp.write(f"[+{dt:.3f}s] {raw_line}\n")
                            self.lines_written += 1
            with self._lock:
                if self._fp is not None:
                    self._fp.flush()

        self._thread = threading.Thread(target=_worker, name="com6-recorder", daemon=True)
        self._thread.start()
        return drained_bytes

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        try:
            self._ser.close()
        except Exception:
            pass
        with self._lock:
            if self._fp is not None:
                self._fp.flush()
                self._fp.close()
                self._fp = None


def _hot_run_rwtouch(client: Any, rwtouch_args: list[str], timeout_s: float = 18.0) -> tuple[int, str]:
    from hot import OP_RUN  # noqa: PLC0415

    argv = [RWTOUCH_BIN, *rwtouch_args]
    payload = b"".join(a.encode("utf-8") + b"\x00" for a in argv)
    st, data = client.call(OP_RUN, payload, timeout_s=timeout_s)
    if st != 0:
        return st, data.decode("utf-8", errors="replace")
    if len(data) >= 4:
        rc = struct.unpack_from("<i", data, 0)[0]
        out = data[4:].decode("utf-8", errors="replace")
        return rc, out
    return 0, ""


def _hot_sysctl_write(
    client: Any,
    name: str,
    value: str,
    timeout_s: float = 8.0,
    sysctl_bins: tuple[str, ...] = SYSCTL_BINS,
) -> tuple[bool, str, str]:
    """Write a kernel sysctl via hotd OP_RUN (`sysctl -w name=value`).

    hotd's OP_SYSCTL passes raw ASCII bytes directly to sysctlbyname(), which fails with EINVAL
    for CTLTYPE_INT nodes (hw.nx789j_fan_auto, hw.nx789j_cpu_profile). Invoking the iOS sysctl
    CLI (/var/jb/usr/sbin/sysctl with /usr/sbin/sysctl fallback) handles binary int encoding
    and returns exact exit status + stdout.
    """
    from hot import OP_RUN  # noqa: PLC0415

    last_bin = sysctl_bins[0] if sysctl_bins else "/usr/sbin/sysctl"
    last_err = "no sysctl binary configured"
    for bin_path in sysctl_bins:
        last_bin = bin_path
        argv = [bin_path, "-w", f"{name}={value}"]
        payload = b"".join(a.encode("utf-8") + b"\x00" for a in argv)
        st, data = client.call(OP_RUN, payload, timeout_s=timeout_s)
        if st != 0:
            last_err = f"OP_RUN st={st}: {data.decode('utf-8', errors='replace').rstrip(chr(0)).strip()}"
            continue
        if len(data) >= 4:
            rc = struct.unpack_from("<i", data, 0)[0]
            out = data[4:].decode("utf-8", errors="replace").rstrip("\x00").strip()
            if rc == 0:
                return True, bin_path, out
            last_err = f"rc={rc}: {out}"
            continue
        return True, bin_path, ""
    return False, last_bin, last_err


def _hot_sysctl(client: Any, name: str, value: str | None = None) -> str:
    if value is not None:
        ok, _bin_used, msg = _hot_sysctl_write(client, name, value)
        return msg if ok else f"ERR(write): {msg}"
    from hot import OP_SYSCTL  # noqa: PLC0415

    payload = name.encode("utf-8") + b"\x00"
    st, data = client.call(OP_SYSCTL, payload, timeout_s=8.0)
    txt = data.decode("utf-8", errors="replace").rstrip("\x00").strip()
    return txt if st == 0 else f"ERR({st}): {txt}"


def run_live_session(args: argparse.Namespace) -> int:
    sys.path.insert(0, str(SCRIPT_DIR))
    from hot import HotClient, OP_PING, find_hotd_port  # noqa: PLC0415
    from usb_cdc_terminal_v2 import list_serial_ports  # noqa: PLC0415

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / "com6_daily_touch.log"
    telemetry_path = out_dir / "telemetry_snapshots.json"

    com6_port = args.com6
    if not com6_port:
        for p in list_serial_ports():
            if p.get("match_console") or p.get("port") == "COM6":
                com6_port = p["port"]
                break
    if not com6_port:
        raise RuntimeError("Could not auto-detect COM6 console port; pass --com6")

    hotd_port = find_hotd_port(args.hotd_port)
    scene_names = [s.strip() for s in args.scenes.split(",") if s.strip()]
    for sc in scene_names:
        if sc not in DAILY_SCENES:
            raise ValueError(f"Unknown scene {sc!r}; valid: {sorted(DAILY_SCENES)}")

    t0 = time.monotonic()
    rec = Com6Recorder(com6_port, log_path, t0)
    rec_started = False
    snapshots: list[dict[str, Any]] = []

    try:
        with HotClient(hotd_port) as client:
            st, rep = client.call(OP_PING, timeout_s=8.0)
            if st != 0:
                raise RuntimeError(f"hotd ping failed: st={st} {rep!r}")

            applied_sysctls: dict[str, Any] = {}
            if args.profile is not None:
                ok_p, bin_p, out_p = _hot_sysctl_write(client, "hw.nx789j_cpu_profile", str(args.profile))
                applied_sysctls["hw.nx789j_cpu_profile"] = {"value": args.profile, "ok": ok_p, "bin": bin_p, "out": out_p}
                if not ok_p:
                    print(f"[WARN] failed to set hw.nx789j_cpu_profile={args.profile}: {out_p}", file=sys.stderr)
            if args.fan_auto is not None:
                ok_f, bin_f, out_f = _hot_sysctl_write(client, "hw.nx789j_fan_auto", str(args.fan_auto))
                applied_sysctls["hw.nx789j_fan_auto"] = {"value": args.fan_auto, "ok": ok_f, "bin": bin_f, "out": out_f}
                if not ok_f:
                    print(f"[WARN] failed to set hw.nx789j_fan_auto={args.fan_auto}: {out_f}", file=sys.stderr)

            before_snap: dict[str, Any] = {
                "phase": "before",
                "t_s": 0.0,
                "cpu_stats": _hot_sysctl(client, "hw.nx789j_cpu_stats"),
                "fan_stats": _hot_sysctl(client, "hw.nx789j_fan_stats"),
                "ipa_stats": _hot_sysctl(client, "hw.nx789j_ipa_stats"),
            }
            if applied_sysctls:
                before_snap["applied_sysctls"] = applied_sysctls
            snapshots.append(before_snap)

            # v20 P1-1: Ensure Lock Screen is dismissed onto Home BEFORE recording & Cycle 1
            # so Cycle 1 home_paging left-swipe never accidentally launches Camera[378].
            if not getattr(args, "no_unlock_guard", False):
                rc_u, out_u = _hot_run_rwtouch(client, HOME_ENSURE_BATCH)
                snapshots.append({
                    "phase": "pre_unlock_home_ensure",
                    "rc": rc_u,
                    "out": out_u[:120],
                })
                if rc_u != 0:
                    print(f"[WARN] pre-Cycle-1 unlock guard returned rc={rc_u}: {out_u[:80]}", file=sys.stderr)

            # Pre-drain COM6 immediately before Scene 1 so 0 stale lines & 0 pre-scene idle FB windows leak into untagged
            drained = rec.start(pre_drain_s=args.pre_drain_s, pre_drain_path=out_dir / "com6_pre_drain.log")
            rec_started = True
            t0 = rec.t0
            snapshots.insert(0, {"phase": "pre_drain", "drained_bytes": drained, "pre_drain_s": args.pre_drain_s})

            for cyc in range(1, args.cycles + 1):
                for sc_name in scene_names:
                    sc = DAILY_SCENES[sc_name]
                    rec.inject_marker(f"=== SIM_TOUCH_SCENE START name={sc_name} cycle={cyc} ===")
                    for batch in sc["batches"]:
                        rc, out = _hot_run_rwtouch(client, batch)
                        if rc != 0:
                            rec.inject_marker(f"=== SIM_TOUCH_WARN scene={sc_name} rc={rc} out={out[:80]} ===")
                    # Let MiniIOMobileFramebuffer flush its 5s window
                    time.sleep(args.post_scene_wait)
                    rec.inject_marker(f"=== SIM_TOUCH_SCENE END name={sc_name} cycle={cyc} ===")
                    snapshots.append({
                        "phase": f"c{cyc}_{sc_name}",
                        "t_s": round(time.monotonic() - t0, 3),
                        "cpu_stats": _hot_sysctl(client, "hw.nx789j_cpu_stats"),
                    })

            snapshots.append({
                "phase": "after",
                "t_s": round(time.monotonic() - t0, 3),
                "cpu_stats": _hot_sysctl(client, "hw.nx789j_cpu_stats"),
                "fan_stats": _hot_sysctl(client, "hw.nx789j_fan_stats"),
                "ipa_stats": _hot_sysctl(client, "hw.nx789j_ipa_stats"),
            })
    finally:
        if rec_started:
            time.sleep(1.0)
            rec.stop()

    telemetry_path.write_text(json.dumps(snapshots, indent=2, ensure_ascii=False), encoding="utf-8")
    report = analyze_com6_log(log_path, window_ms=args.window_ms)
    report["telemetry_snapshots"] = snapshots
    baseline = json.loads(Path(args.compare).read_text(encoding="utf-8")) if args.compare else None
    (out_dir / "daily_touch_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    md = render_markdown_report(report, baseline=baseline)
    (out_dir / "daily_touch_report.md").write_text(md, encoding="utf-8")
    print(md)
    return 0


def run_dry_run_self_test() -> int:
    """100% offline self-test: verifies scene syntax, exact +-200 ms attribution, and A/B diff."""
    import tempfile

    # 1. Validate every scene's rwtouch command syntax & estimated duration (< 15 s/batch)
    total_batches = 0
    for name in DEFAULT_SCENE_ORDER:
        sc = DAILY_SCENES[name]
        assert sc["batches"], f"Empty scene {name}"
        for b in sc["batches"]:
            assert len(b) >= 2 and len(" ".join(b)) < 1024
            total_batches += 1

    # 2. Synthetic timestamped COM6 log exercising pre-drain slicing, exact +-200 ms attribution & tail-flush attribution
    synth_before = "\n".join([
        "[+0.001s] MiniIOMobileFramebuffer: from one frame to the next: 100 times under 10 ms, 0 under 18, 0 under 26, 0 under 35, 99 longer (the longest 99 ms); half under 9 ms, 95 in 100 under 18 ms; 50 pauses",
        "[+0.000s] === SIM_TOUCH_SESSION_BEGIN pre_drain_s=1.50 drained_bytes=4096 ===",
        "[+10.000s] === SIM_TOUCH_SCENE START name=settings_fling cycle=1 ===",
        "[+11.000s] rmtfs[EFS-RAM]: WRITE(RAM-only) \"/boot/modem_fs2\" bytes=4194304",
        "[+15.050s] dcpu: governor: cpu 384000 kHz (level 0/10, busiest 100%) prime 1017600 kHz (level 0/5, busiest 100%); GPU 342 MHz (cap 832 MHz, busiest 88%); hottest 51.0 C (sensor 2)",
        "[+15.100s] dwifi/ath12k: wifi: scan starts on 41 channels",
        "[+15.150s] MiniIOMobileFramebuffer: 420 frames in 5004 ms (84 a second), 1850 us each in the driver, after 0 us waiting for the GPU and, 0 of them, 0 us for the next refresh",
        "[+15.155s] MiniIOMobileFramebuffer: 2400 frames shown from the display's buffers, 2660 us a copy",
        "[+15.160s] MiniIOMobileFramebuffer: from one frame to the next: 360 times under 10 ms, 40 under 18, 10 under 26, 5 under 35, 5 longer (the longest 76 ms); half under 9 ms, 95 in 100 under 18 ms; 3 pauses",
        "[+15.300s] === SIM_TOUCH_SCENE END name=settings_fling cycle=1 ===",
        "[+16.050s] MiniIOMobileFramebuffer: 3000 frames shown from the display's buffers, 2400 us a copy",
        "[+16.100s] MiniIOMobileFramebuffer: from one frame to the next: 100 times under 10 ms, 0 under 18, 0 under 26, 0 under 35, 0 longer (the longest 9 ms); half under 8 ms, 95 in 100 under 10 ms; 0 pausredwood26: input: UP finger 0",
    ]) + "\n"

    synth_after = "\n".join([
        "[+10.000s] === SIM_TOUCH_SCENE START name=settings_fling cycle=1 ===",
        "[+15.145s] MiniIOMobileFramebuffer: 1201 frames shown from the display's buffers (1201 zero-copy, pipe 1201), flip 26 us avg, latch 4100 us avg, pipe_wait 12 us avg, fb_fallback 0, sw_busy 980 sw_sync 2 (surface 1, 4608 bytes a row)",
        "[+15.150s] MiniIOMobileFramebuffer: 580 frames in 5001 ms (116 a second), 42 us each in the driver, after 0 us waiting for the GPU and, 0 of them, 0 us for the next refresh",
        "[+15.160s] MiniIOMobileFramebuffer: from one frame to the next: 565 times under 10 ms, 13 under 18, 2 under 26, 0 under 35, 0 longer (the longest 19 ms); half under 8 ms, 95 in 100 under 10 ms; 0 pauses",
        "[+15.161s] MiniIOMobileFramebuffer: active-touch frame intervals: 510 times under 10 ms, 9 under 18, 1 under 26, 0 under 35, 0 longer (the longest 19 ms); half under 8 ms, 95 in 100 under 10 ms; 0 pauses",
        "[+15.162s] MiniIOMobileFramebuffer: gesture-active frame intervals: 480 times under 10 ms, 8 under 18, 1 under 26, 0 under 35, 0 longer (the longest 19 ms); half under 8 ms, 95 in 100 under 10 ms; 0 pauses",
        "[+15.300s] === SIM_TOUCH_SCENE END name=settings_fling cycle=1 ===",
    ]) + "\n"

    with tempfile.TemporaryDirectory(prefix="sim-touch-dry-") as td:
        p_b = Path(td) / "before.log"
        p_a = Path(td) / "after.log"
        p_b.write_text(synth_before, encoding="utf-8")
        p_a.write_text(synth_after, encoding="utf-8")
        rb = analyze_com6_log(p_b, window_ms=200.0)
        ra = analyze_com6_log(p_a, window_ms=200.0)

        assert rb["has_monotonic_timestamps"] is True
        assert rb["pre_drain_lines_skipped"] == 2
        assert "untagged" not in rb["by_scene"] and "between_scenes" not in rb["by_scene"]
        assert rb["by_scene"]["settings_fling"]["windows"] == 2
        assert rb["summary"]["drops_gt35ms"] == 5 and rb["summary"]["max_frame_ms"] == 76
        assert rb["summary"]["pauses"] == 3
        assert rb["summary"]["fb_driver_us_avg"] == 1850
        # Incremental delta across (2400, 2660) -> (3000, 2400) = (7200000 - 6384000)/600 = 1360 us
        assert rb["summary"]["fb_copy_us_delta_avg"] == 1360
        assert rb["summary"]["fb_copy_us_avg"] == 2530
        causes = rb["worst_hitches"][0]["causes"]
        assert "CPU_COLD_RAMP" in causes and "WIFI_41CH_SCAN_OR_CHATTER" in causes
        # Ensure 4.1s-earlier rmtfs write was NOT falsely attributed within +-200ms!
        assert "RMTFS_4M_WRITE" not in causes
        assert ra["summary"]["drops_gt35ms"] == 0 and ra["summary"]["pauses"] == 0
        assert ra["summary"]["fb_driver_us_avg"] == 42
        assert ra["summary"]["active_touch_frames"] == 520
        assert ra["summary"]["active_touch_drop_gt18_per_1k"] == 1.92
        assert ra["summary"]["gesture_touch_frames"] == 489
        assert ra["summary"]["gesture_touch_drop_gt18_per_1k"] == 2.04
        assert ra["summary"]["fb_zc_frames"] == 1201 and ra["summary"]["fb_zc_pipe_flips"] == 1201
        assert ra["summary"]["fb_zc_flip_us_avg"] == 26 and ra["summary"]["fb_zc_latch_us_avg"] == 4100
        assert ra["summary"]["fb_zc_pipe_wait_us_avg"] == 12 and ra["summary"]["fb_zc_fallback"] == 0
        assert ra["summary"]["fb_zc_sw_busy"] == 980 and ra["summary"]["fb_zc_sw_sync"] == 2
        assert len(HOME_ENSURE_BATCH) >= 10 and HOME_ENSURE_BATCH[0] == "swipe"
        md = render_markdown_report(ra, baseline=rb)
        assert "-5" in md and "settings_fling" in md and "driver_us" in md and "delta copy_us" in md
        assert "活跃触控" in md and "手势活跃" in md and "pipe_wait_us" in md and "sw_busy" in md

    # 3. Verify _hot_sysctl_write / _hot_sysctl wire protocol with a 100% offline mock HotClient
    sys.path.insert(0, str(SCRIPT_DIR))
    from hot import OP_RUN, OP_SYSCTL  # noqa: PLC0415

    class _MockHotClient:
        def __init__(self, fail_jb: bool = False) -> None:
            self.fail_jb = fail_jb
            self.calls: list[tuple[int, bytes]] = []

        def call(self, op: int, payload: bytes = b"", timeout_s: float = 8.0) -> tuple[int, bytes]:
            self.calls.append((op, payload))
            if op == OP_RUN:
                argv = [a.decode("utf-8") for a in payload.split(b"\x00") if a]
                if self.fail_jb and argv[0].startswith("/var/jb/"):
                    return 2, b"posix_spawn /var/jb/usr/sbin/sysctl failed: No such file or directory"
                assert argv[1] == "-w" and "=" in argv[2]
                k, v = argv[2].split("=", 1)
                return 0, struct.pack("<i", 0) + f"{k}: 0 -> {v}\n".encode("utf-8")
            if op == OP_SYSCTL:
                assert b"=" not in payload, "OP_SYSCTL must never be used for integer writes!"
                return 0, b"ready=1 auto=2 rpm=14200\x00"
            raise AssertionError(f"unexpected op {op}")

    mock_primary = _MockHotClient(fail_jb=False)
    ok_f, bin_f, out_f = _hot_sysctl_write(mock_primary, "hw.nx789j_fan_auto", "2")
    assert ok_f and bin_f == "/var/jb/usr/sbin/sysctl" and "-> 2" in out_f
    assert mock_primary.calls[0] == (OP_RUN, b"/var/jb/usr/sbin/sysctl\x00-w\x00hw.nx789j_fan_auto=2\x00")
    assert "-> 2" in _hot_sysctl(mock_primary, "hw.nx789j_fan_auto", "2")
    assert _hot_sysctl(mock_primary, "hw.nx789j_fan_stats") == "ready=1 auto=2 rpm=14200"

    mock_fallback = _MockHotClient(fail_jb=True)
    ok_p, bin_p, out_p = _hot_sysctl_write(mock_fallback, "hw.nx789j_cpu_profile", "1")
    assert ok_p and bin_p == "/usr/sbin/sysctl" and "-> 1" in out_p
    assert len(mock_fallback.calls) == 2
    assert mock_fallback.calls[1] == (OP_RUN, b"/usr/sbin/sysctl\x00-w\x00hw.nx789j_cpu_profile=1\x00")

    print(
        f"[PASS] sim_daily_touch.py --dry-run OK ({len(DEFAULT_SCENE_ORDER)} scenes, {total_batches} rwtouch batches, "
        "+-200ms attribution + OP_RUN sysctl -w + delta copy_us verified, 0 hardware access)"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="NX789J Automated Simulated Daily Touch & Frame-Drop Attribution Suite")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="100%% offline self-test (zero hardware access)")
    mode.add_argument("--analyze-log", type=str, help="100%% offline forensic analysis of a COM6 log")
    mode.add_argument("--live", action="store_true", help="Run real-device automated touch stress (requires lock)")
    ap.add_argument("--com6", type=str, default=None, help="COM6 console port (live mode)")
    ap.add_argument("--hotd-port", type=str, default=None, help="COM7 hotd port (live mode)")
    ap.add_argument("--cycles", type=int, default=2, help="Number of full daily scene cycles (default 2, ~3 min)")
    ap.add_argument("--scenes", type=str, default=",".join(DEFAULT_SCENE_ORDER), help="Comma-separated scenes")
    ap.add_argument("--pre-drain-s", type=float, default=1.5, help="Seconds to drain stale COM6 backlog before Scene 1 (default 1.5)")
    ap.add_argument("--no-unlock-guard", action="store_true", help="Skip pre-Cycle-1 swipe-up unlock/Home-ensure guard")
    ap.add_argument("--post-scene-wait", type=float, default=2.0, help="Post-scene flush wait in seconds (default 2.0)")
    ap.add_argument("--profile", type=int, choices=(0, 1, 2), default=None, help="Optional hw.nx789j_cpu_profile")
    ap.add_argument("--fan-auto", type=int, choices=(0, 1, 2), default=None, help="Optional hw.nx789j_fan_auto (0=off, 1=quiet, 2=perf)")
    ap.add_argument("--window-ms", type=float, default=200.0, help="Exact +-ms attribution window for timestamped logs")
    ap.add_argument("--out-dir", type=str, default=None, help="Output directory for JSON/Markdown reports")
    ap.add_argument("--compare", type=str, default=None, help="Baseline daily_touch_report.json for A/B diff")
    args = ap.parse_args()

    if args.dry_run:
        return run_dry_run_self_test()

    if args.analyze_log:
        log_path = Path(args.analyze_log).resolve()
        rep = analyze_com6_log(log_path, window_ms=args.window_ms)
        baseline = json.loads(Path(args.compare).read_text(encoding="utf-8")) if args.compare else None
        md = render_markdown_report(rep, baseline=baseline)
        if args.out_dir:
            od = Path(args.out_dir).resolve()
            od.mkdir(parents=True, exist_ok=True)
            (od / "daily_touch_report.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
            (od / "daily_touch_report.md").write_text(md, encoding="utf-8")
        print(md)
        return 0

    if not args.out_dir:
        ap.error("--live requires --out-dir")
    return run_live_session(args)


if __name__ == "__main__":
    raise SystemExit(main())
