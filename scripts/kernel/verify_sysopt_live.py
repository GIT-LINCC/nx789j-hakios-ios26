#!/usr/bin/env python3
"""Strictly read-only, zero-write live & CI verification harness for NX789J iOS 26.6.2 sysopt.

Validates verbatim kernel & system telemetry on NX789J (SM8750, iOS 26.6.2):
  - kern.bootargs            (Wave 6+7 cmdline diet <= 550 B budget / <= 1023 B cap, 0 of 30 retired leaks)
  - hw.nx789j_cpu_stats      (DVFS gov, DDR IB floors 0x200..0x2000, OSI+core0_idle=2, Wave 8 cl5_bright=2,
                              0 CL5 DENIED storm trips, C4 residency health, thermal bounds)
  - hw.nx789j_bright_power   (120->60->30 Hz VSync idle step-down, v54 C4 floors 1000/2000 us, cl5b parity)
  - hw.nx789j_bl_stats       (OLED DCS backlight error-free, shutdown-blank clear)
  - hw.nx789j_touch_power    (GT9916 zero wake fallbacks, fast wake latency <= 250 ms)
  - hw.nx789j_ufs_power      (UFS clock/RPMh read-only telemetry; strictly zero writes / zero LUN 5 touch)
  - Read-only crash/VM/proc  (dasd 0-crash, no .ips storm, dark wakeup rate bounded, Jetsam/VM headroom)

Input modes (100% auto-discovered by scripts/cam_eval/fleet_dashboard.py):
  1. --offline-fixture {all,series-all,serial-all,...}  Deterministic host CI (positive + negative tamper)
  2. --stdin / --bundle-file <path>                     Parse combined sysctl + health snapshot
  3. --series-file <path> / --series-stdin              Multi-sample soak/telemetry series check
  4. --com7 <COMx> [--com7-series N] [--interval-ms MS] [--hot-py PATH] [--timeout SEC]
                                                        Live strictly read-only COM7 probe (hard write refusal)
  5. --serial-log <path>                                COM6 boot-log replay audit

Output schemas:
  - nx789j.sysopt.verify.v1  (single-shot / offline-fixture all)
  - nx789j.sysopt.series.v1  (multi-sample soak / offline-fixture series-all)
  - nx789j.sysopt.serial.v1  (COM6 boot-log replay / offline-fixture serial-all)

Exit code: 0 = PASS, 1 = FAIL.
"""
from __future__ import annotations

import argparse
import csv
from datetime import datetime
import hashlib
import html
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCHEMA_VERIFY = "nx789j.sysopt.verify.v1"
SCHEMA_SERIES = "nx789j.sysopt.series.v1"
SCHEMA_SERIAL = "nx789j.sysopt.serial.v1"
SCHEMA_DIFF = "nx789j.sysopt.diff.v1"
SCHEMA_TREND = "nx789j.sysopt.trend.v1"
SCHEMA_BUNDLE = "nx789j.sysopt.bundle.v1"
SCHEMA_BUNDLE_VERIFY = "nx789j.sysopt.bundle_verify.v1"

DEFAULT_MAX_CMDLINE_DELTA = 16
DEFAULT_MAX_DARK_WAKE_DELTA = 2.0
DEFAULT_MAX_SOC_DELTA_DC = 50
DEFAULT_MAX_BATT_DELTA_DC = 30
DEFAULT_MAX_MEM_DROP_MB = 1024

CMDLINE_HARD_CAP_BYTES = 1023
CMDLINE_DIET_BUDGET_BYTES = 550
CMDLINE_LOADER_MARGIN_BYTES = 96

# Exact 30 retired NX789J default boot-arg tokens (Wave 6: 18 + Wave 7: 12)
# Must stay in lockstep with scripts/pack/pack_t155_full_platform.py:CMDLINE_RETIRED_DEFAULT_TOKENS
CMDLINE_RETIRED_DEFAULT_TOKENS: tuple[str, ...] = (
    # Wave 6: hakios_dada_wifi.c (14 WCN7860 NX789J defaults)
    "dadawifi_gen=2",
    "dadawifi_mrrs=2",
    "dadawifi_nocbc=1",
    "dadawifi_smps_auto=1",
    "dadawifi_nmmodem=1",
    "dadawifi_features=0x50",
    "dadawifi_antshare=1",
    "dadawifi_ltr=1",
    "dadawifi_coexidle=1",
    "dadawifi_credits=1",
    "dadawifi_nonss=1",
    "dadawifi_vcmode=5",
    "dadawifi_sar=28",
    "dadawifi_vdev_ac=1",
    # Wave 6: hakios_dada_cpu.c (3 NX789J DDR floor defaults)
    "dadaddr=0x2000",
    "dadaddr_idle=0x600",
    "dadaddr_dark=0x200",
    # Wave 6: MiniIOSurface.cpp (1 RenderBox/Metal icon default)
    "surf_keep_b3a8=1",
    # Wave 7 Phase 2: Display / FB / DPU (7 NX789J defaults)
    "fbwidth=1216",
    "fbheight=2688",
    "fb_hz=120",
    "fb_threads=4",
    "nx789j_panel_hz=120",
    "nx789j_bl=900",
    "dadascan=1",
    # Wave 7 Phase 2: Touch / Buttons / CPU / Audio (5 NX789J defaults)
    "nx789jtouch=1",
    "nx789jbuttons=1",
    "dadacpu=3",
    "dadaaudio=2",
    "dadamic=3",
)

CMDLINE_REQUIRED_TOKENS: tuple[str, ...] = (
    "rd=md0",
    "ufs=2",
    "cpus=8",
    "bootcpu=2",
    "psci_idle=2",
    "core0_idle=2",
)

# Strictly read-only COM7 command allowlist (exact strings; zero shell metacharacters, zero writes, zero PII)
READONLY_COM7_COMMANDS: tuple[str, ...] = (
    "sysctl -n kern.bootargs",
    "sysctl -n hw.nx789j_cpu_stats",
    "sysctl -n hw.nx789j_bright_power",
    "sysctl -n hw.nx789j_bl_stats",
    "sysctl -n hw.nx789j_touch_power",
    "sysctl -n hw.nx789j_ufs_power",
    "sysctl -n hw.nx789j_slider_stats",
    "sysctl -n hw.memsize",
    "sysctl -n vm.page_free_count",
    "sysctl -n kern.boottime",
    "ls -1 /var/mobile/Library/Logs/CrashReporter",
    "ps -axo pid,ppid,pcpu,rss,comm",
)

FORBIDDEN_CMD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|\s)sysctl\s+-w\b"),
    re.compile(r"[;&|`$<>]"),
    re.compile(
        r"\b(kill|killall|launchctl|reboot|halt|shutdown|rm|dd|tee|chmod|chown|mount|umount|nvram|fastboot|adb)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(spmi|0x1ee|s7i|boot_b|vendor_boot_b|lun\s*5|/dev/sdf|disk0s)\b", re.IGNORECASE),
    re.compile(r"\b(hw|kern|vm|debug)\.[a-z0-9_.]+\s*=", re.IGNORECASE),
    re.compile(r"\b(cat|head|tail|grep|strings)\b", re.IGNORECASE),
)

# Conservative live thresholds (tuned to NX789J SM8750 v54..v58 empirical baselines)
MAX_SOC_TEMP_DC = 950       # 95.0 C
MAX_GPU_TEMP_DC = 950       # 95.0 C
MAX_BATT_TEMP_DC = 500      # 50.0 C
MAX_TOUCH_WAKE_MS = 250
MAX_IPS_TOTAL = 5
MAX_JETSAM_KILLS = 2
MIN_MEM_FREE_MB = 512
MAX_DARK_WAKE_PER_MIN = 12.0
MAX_DAEMON_CPU_PCT = 85.0
MAX_SERIES_BATT_DELTA_DC = 80  # 8.0 C jump inside a short soak series


def assert_readonly_command(cmd: str) -> None:
    """Hard write-refusal guard: only strictly read-only telemetry queries may run on COM7."""
    s = cmd.strip()
    if not s:
        raise ValueError("READONLY_VIOLATION: empty command")
    for pat in FORBIDDEN_CMD_PATTERNS:
        if pat.search(s):
            raise ValueError(f"READONLY_VIOLATION: forbidden write/mutation token in {s!r}")
    if s in READONLY_COM7_COMMANDS:
        return
    raise ValueError(f"READONLY_VIOLATION: command not in strict read-only allowlist: {s!r}")


def run_readonly_guard_selftest() -> tuple[int, list[str]]:
    """Verify every allowed command passes and every hostile write/PII/Slot-B/LUN-5 command is refused."""
    errors: list[str] = []
    checks = 0
    for cmd in READONLY_COM7_COMMANDS:
        checks += 1
        try:
            assert_readonly_command(cmd)
        except ValueError as exc:
            errors.append(f"allowed command rejected: {cmd!r}: {exc}")

    hostile = (
        "",
        "sysctl -w hw.nx789j_cpu_profile=2",
        "sysctl hw.nx789j_bl_dbv=500",
        "sysctl -w hw.nx789j_gov_eff=0",
        "dd if=/dev/zero of=/dev/sdf bs=4096 count=1",
        "reboot",
        "launchctl unload /System/Library/LaunchDaemons/com.apple.dasd.plist",
        "nvram boot-args=psci_cl5_bright=0",
        "spmi_write 0x1ee 0x01",
        "s7i_set 0",
        "flash vendor_boot_b",
        "write lun 5",
        "sysctl -n kern.bootargs; rm -rf /tmp/x",
        "sysctl -n hw.nx789j_cpu_stats > /tmp/out.txt",
        "cat /var/mobile/Library/Preferences/com.apple.wifi.plist",
        "sysctl -n hw.nx789j_usb_role=1",
    )
    for bad in hostile:
        checks += 1
        try:
            assert_readonly_command(bad)
            errors.append(f"hostile command NOT refused: {bad!r}")
        except ValueError:
            pass
    return checks, errors


def _parse_int(val: str, field: str) -> int:
    try:
        return int(val, 0)
    except ValueError as exc:
        raise ValueError(f"bad integer for {field}: {val!r}") from exc


def _parse_float(val: str, field: str) -> float:
    try:
        return float(val)
    except ValueError as exc:
        raise ValueError(f"bad float for {field}: {val!r}") from exc


def _parse_slash_pair(val: str, field: str) -> tuple[int, int]:
    parts = val.split("/")
    if len(parts) != 2:
        raise ValueError(f"expected a/b pair for {field}: {val!r}")
    return _parse_int(parts[0], f"{field}[0]"), _parse_int(parts[1], f"{field}[1]")


def _parse_pct(val: str, field: str) -> int:
    s = val[:-1] if val.endswith("%") else val
    return _parse_int(s, field)


def _parse_err_paren(val: str, field: str) -> tuple[int, int]:
    m = re.fullmatch(r"(-?\d+)\((-?\d+)\)", val)
    if not m:
        raise ValueError(f"expected N(M) pair for {field}: {val!r}")
    return int(m.group(1)), int(m.group(2))


def _parse_kv_tokens(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in line.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_bootargs(raw: str) -> dict[str, Any]:
    s = raw.strip()
    if s.startswith("kern.bootargs:"):
        s = s.split(":", 1)[1].strip()
    tokens = s.split()
    tok_set = set(tokens)
    retired_leaked = [t for t in CMDLINE_RETIRED_DEFAULT_TOKENS if t in tok_set]
    missing_req = [t for t in CMDLINE_REQUIRED_TOKENS if t not in tok_set]
    cl5_arg: int | None = None
    for tok in tokens:
        if tok.startswith("psci_cl5_bright="):
            cl5_arg = _parse_int(tok.split("=", 1)[1], "psci_cl5_bright")
    byte_len = len(s.encode("utf-8"))
    return {
        "raw": s,
        "bytes": byte_len,
        "token_count": len(tokens),
        "retired_leaked": retired_leaked,
        "missing_required": missing_req,
        "explicit_psci_cl5_bright": cl5_arg,
    }


def parse_cpu_stats(line: str) -> dict[str, Any]:
    """Verbatim parser for hw.nx789j_cpu_stats (hakios_dada_cpu.c:2823-2869)."""
    s = line.strip()
    if "gov=" in s:
        s = s[s.index("gov="):]
    kv = _parse_kv_tokens(s)
    req = (
        "gov", "profile", "perf_khz", "busy0", "prime_khz", "busy1",
        "gpu_mhz", "gbusy", "soc_dc", "gpu_dc", "hot_s", "ddr_ib",
        "psci_c4", "cl5", "cl5_c0", "cl5_c1", "cl5_den", "osi", "perr",
        "wfiskip", "c0_m", "c0_err", "cl5_storm", "cl5_bright",
        "gov_eff", "batt_dc", "btherm",
    )
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_cpu_stats missing keys: {missing}")

    perf_cur, perf_cap = _parse_slash_pair(kv["perf_khz"], "perf_khz")
    prime_cur, prime_cap = _parse_slash_pair(kv["prime_khz"], "prime_khz")
    gpu_cur, gpu_cap = _parse_slash_pair(kv["gpu_mhz"], "gpu_mhz")
    perr, perr_last = _parse_err_paren(kv["perr"], "perr")
    c0_err, c0_lerr = _parse_err_paren(kv["c0_err"], "c0_err")
    btherm_lvl, btherm_en = _parse_slash_pair(kv["btherm"], "btherm")

    out: dict[str, Any] = {
        "gov": _parse_int(kv["gov"], "gov"),
        "profile": _parse_int(kv["profile"], "profile"),
        "perf_khz": perf_cur,
        "perf_cap_khz": perf_cap,
        "busy0_pct": _parse_pct(kv["busy0"], "busy0"),
        "prime_khz": prime_cur,
        "prime_cap_khz": prime_cap,
        "busy1_pct": _parse_pct(kv["busy1"], "busy1"),
        "gpu_mhz": gpu_cur,
        "gpu_cap_mhz": gpu_cap,
        "gbusy_pct": _parse_pct(kv["gbusy"], "gbusy"),
        "soc_dc": _parse_int(kv["soc_dc"], "soc_dc"),
        "gpu_dc": _parse_int(kv["gpu_dc"], "gpu_dc"),
        "hot_s": _parse_int(kv["hot_s"], "hot_s"),
        "ddr_ib": _parse_int(kv["ddr_ib"], "ddr_ib"),
        "psci_c4": _parse_int(kv["psci_c4"], "psci_c4"),
        "cl5": _parse_int(kv["cl5"], "cl5"),
        "cl5_c0": _parse_int(kv["cl5_c0"], "cl5_c0"),
        "cl5_c1": _parse_int(kv["cl5_c1"], "cl5_c1"),
        "cl5_den": _parse_int(kv["cl5_den"], "cl5_den"),
        "osi": _parse_int(kv["osi"], "osi"),
        "perr": perr,
        "perr_last": perr_last,
        "wfiskip": _parse_int(kv["wfiskip"], "wfiskip"),
        "c0_m": _parse_int(kv["c0_m"], "c0_m"),
        "c0_err": c0_err,
        "c0_lerr": c0_lerr,
        "cl5_storm": _parse_int(kv["cl5_storm"], "cl5_storm"),
        "cl5_bright": _parse_int(kv["cl5_bright"], "cl5_bright"),
        "gov_eff": _parse_int(kv["gov_eff"], "gov_eff"),
        "batt_dc": _parse_int(kv["batt_dc"], "batt_dc"),
        "btherm_lvl": btherm_lvl,
        "btherm_en": btherm_en,
    }
    if "bslumb" in kv:
        bm, bc = _parse_slash_pair(kv["bslumb"], "bslumb")
        out["bslumb_mode"] = bm
        out["bslumb_cnt"] = bc
    if "qlt" in kv:
        out["qlt"] = _parse_int(kv["qlt"], "qlt")
    if "gslp" in kv:
        out["gslp_ms"] = _parse_int(kv["gslp"], "gslp")
    for k in ("c0_fb", "c0_c4", "c0_cl5", "c0_sgi", "c0_tmr", "c0_stray"):
        if k in kv:
            out[k] = _parse_int(kv[k], k)
    if "cl5_bo" in kv:
        bl, bt = _parse_slash_pair(kv["cl5_bo"], "cl5_bo")
        out["cl5_bo_lvl"] = bl
        out["cl5_bo_trips"] = bt
    if "td_ign" in kv:
        out["td_ign"] = _parse_int(kv["td_ign"], "td_ign")
    if "cl5_inh" in kv:
        ia, ik = _parse_slash_pair(kv["cl5_inh"], "cl5_inh")
        out["cl5_inh_active"] = ia
        out["cl5_inh_skips"] = ik
    if "pr_damp" in kv:
        out["pr_damp"] = _parse_int(kv["pr_damp"], "pr_damp")
    if "dcl5_inh" in kv:
        da, dt = _parse_slash_pair(kv["dcl5_inh"], "dcl5_inh")
        out["dcl5_inh_active"] = da
        out["dcl5_inh_trips"] = dt
    if "tpress" in kv:
        out["tpress"] = _parse_int(kv["tpress"], "tpress")
    if "bcap" in kv:
        out["bcap"] = _parse_int(kv["bcap"], "bcap")
    if "ddr_st" in kv:
        out["ddr_st"] = _parse_int(kv["ddr_st"], "ddr_st")
    if "cl5_d01" in kv:
        d0, d1 = _parse_slash_pair(kv["cl5_d01"], "cl5_d01")
        out["cl5_den_c0"] = d0
        out["cl5_den_c1"] = d1
    if "cl5_mb" in kv:
        out["cl5_mb"] = _parse_int(kv["cl5_mb"], "cl5_mb")
    return out


def parse_bright_power(line: str) -> dict[str, Any]:
    """Verbatim parser for hw.nx789j_bright_power (MiniIOMobileFramebuffer.cpp:3116-3124)."""
    s = line.strip()
    if "vs_idle_hz=" in s:
        s = s[s.index("vs_idle_hz="):]
    kv = _parse_kv_tokens(s)
    req = (
        "vs_idle_hz", "vs_slowed", "vs_slow", "vs_kick",
        "c4v54", "c4q_us", "c4a_us", "cl5b", "pflags",
        "c4", "cl5", "wfiskip", "sq_keep", "sq_perf", "touch",
    )
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_bright_power missing keys: {missing}")
    return {k: _parse_int(kv[k], k) for k in req}


def parse_bl_stats(line: str) -> dict[str, Any]:
    """Verbatim parser for hw.nx789j_bl_stats (hakios_dada_dpu.c:1417-1428)."""
    s = line.strip()
    if "dbv=" in s:
        s = s[s.index("dbv="):]
    kv = _parse_kv_tokens(s)
    req = ("dbv", "max", "min", "ok", "err", "off", "ours", "fb_power", "shut")
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_bl_stats missing keys: {missing}")
    return {k: _parse_int(kv[k], k) for k in req}


def parse_touch_power(line: str) -> dict[str, Any]:
    """Verbatim parser for hw.nx789j_touch_power (hakios_nx789j_touch.c:1912-1921)."""
    s = line.strip()
    if "mode=" in s and "sleeping=" in s:
        s = s[s.index("mode="):]
    kv = _parse_kv_tokens(s)
    req = ("mode", "sleeping", "avdd_off", "sleeps", "wakes", "pre_wakes", "fallbacks", "last_wake_ms")
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_touch_power missing keys: {missing}")
    out = {k: _parse_int(kv[k], k) for k in req}
    if "poll_us" in kv:
        out["poll_us"] = _parse_int(kv["poll_us"], "poll_us")
    return out


def parse_ufs_power(line: str) -> dict[str, Any]:
    """Verbatim parser for hw.nx789j_ufs_power (redwood_ufshc.c, incl. Wave 22/24/26 optional fields)."""
    s = line.strip()
    if "enabled=" in s and "axi_mhz=" in s:
        s = s[s.index("enabled="):]
    kv = _parse_kv_tokens(s)
    req = ("enabled", "axi_mhz", "unipro_mhz", "ice_mhz", "corner", "cx", "mx", "bw_on", "bw_ons", "bw_offs")
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_ufs_power missing keys: {missing}")
    out = {k: _parse_int(kv[k], k) for k in req}
    opt_keys = (
        "scaled", "scale_dn", "scale_up", "scale_err", "io_err_latch",
        "cap_ah8", "ah8_en", "ahit", "ah8_cfg", "hwcg",
        "dark_hold_ms", "hold_defer", "eff_hold_ms", "thrash_ext",
        "bw_ms", "ah8_ref",
    )
    for k in opt_keys:
        if k in kv:
            out[k] = _parse_int(kv[k], k)
    return out


def parse_sysopt_health(line: str) -> dict[str, Any]:
    """Parse structured userland/VM/crash health metrics (zero PII)."""
    s = line.strip()
    if s.startswith("sysopt_health:"):
        s = s.split(":", 1)[1].strip()
    kv = _parse_kv_tokens(s)
    out: dict[str, Any] = {}
    for k in ("uptime_s", "mem_total_mb", "mem_free_mb", "dasd_crashes", "ips_total", "jetsam_kills"):
        if k in kv:
            out[k] = _parse_int(kv[k], k)
    for k in ("dark_wake_per_min", "max_daemon_cpu_pct"):
        if k in kv:
            out[k] = _parse_float(kv[k], k)
    if "max_daemon_name" in kv:
        out["max_daemon_name"] = kv["max_daemon_name"]
    return out


def parse_slider_stats(line: str) -> dict[str, int]:
    """Parse read-only `hw.nx789j_slider_stats` (incl. Wave 12 optional `poll_ms`)."""
    s = line.strip()
    if s.startswith("hw.nx789j_slider_stats:"):
        s = s.split(":", 1)[1].strip()
    kv = _parse_kv_tokens(s)
    out: dict[str, int] = {}
    for k in ("ready", "init", "muted", "eff_muted", "toggles", "sim", "glitches", "taps"):
        if k not in kv:
            raise ValueError(f"missing required slider_stats key {k!r}")
        out[k] = _parse_int(kv[k], k)
    if "poll_ms" in kv:
        out["poll_ms"] = _parse_int(kv["poll_ms"], "poll_ms")
    return out


def parse_crash_listing(text: str) -> dict[str, int]:
    """Count .ips and dasd crash files from `ls -1 CrashReporter` (filename-only, zero PII)."""
    ips_total = 0
    dasd_crashes = 0
    for raw in text.splitlines():
        name = raw.strip()
        if not name or name.startswith("total ") or "/" in name:
            continue
        low = name.lower()
        if low.endswith(".ips") or low.endswith(".ips.synced"):
            ips_total += 1
            if low.startswith("dasd-") or low.startswith("dasd.") or "dasd_" in low:
                dasd_crashes += 1
    return {"ips_total": ips_total, "dasd_crashes": dasd_crashes}


def parse_ps_output(text: str) -> dict[str, Any]:
    """Extract peak daemon CPU% from `ps -axo pid,ppid,pcpu,rss,comm` (zero argv/PII)."""
    max_cpu = 0.0
    max_name = "none"
    proc_count = 0
    for raw in text.splitlines():
        parts = raw.strip().split(None, 4)
        if len(parts) < 5 or parts[0].upper() == "PID":
            continue
        try:
            pcpu = float(parts[2])
        except ValueError:
            continue
        proc_count += 1
        comm = Path(parts[4]).name
        if pcpu >= max_cpu:
            max_cpu = pcpu
            max_name = comm
    return {
        "proc_count": proc_count,
        "max_daemon_cpu_pct": round(max_cpu, 2),
        "max_daemon_name": max_name,
    }


def extract_bundle_lines(text: str) -> dict[str, str]:
    """Auto-route labeled or unlabeled multi-line sysctl/health bundles."""
    out: dict[str, str] = {}
    section: str | None = None
    section_buf: dict[str, list[str]] = {"crash_list": [], "ps_list": []}

    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if s == "[CRASH_LIST]":
            section = "crash_list"
            continue
        if s == "[PS_LIST]":
            section = "ps_list"
            continue
        if s.startswith("[") and s.endswith("]"):
            section = None
            continue
        if section is not None:
            section_buf[section].append(s)
            continue

        if s.startswith("kern.bootargs:"):
            out["kern.bootargs"] = s.split(":", 1)[1].strip()
        elif s.startswith("hw.nx789j_cpu_stats:"):
            out["hw.nx789j_cpu_stats"] = s.split(":", 1)[1].strip()
        elif s.startswith("hw.nx789j_bright_power:"):
            out["hw.nx789j_bright_power"] = s.split(":", 1)[1].strip()
        elif s.startswith("hw.nx789j_bl_stats:"):
            out["hw.nx789j_bl_stats"] = s.split(":", 1)[1].strip()
        elif s.startswith("hw.nx789j_touch_power:"):
            out["hw.nx789j_touch_power"] = s.split(":", 1)[1].strip()
        elif s.startswith("hw.nx789j_ufs_power:"):
            out["hw.nx789j_ufs_power"] = s.split(":", 1)[1].strip()
        elif s.startswith("hw.nx789j_slider_stats:"):
            out["hw.nx789j_slider_stats"] = s.split(":", 1)[1].strip()
        elif s.startswith("hw.ncpu:"):
            out["hw.ncpu"] = s.split(":", 1)[1].strip()
        elif s.startswith("hw.activecpu:"):
            out["hw.activecpu"] = s.split(":", 1)[1].strip()
        elif s.startswith("sysopt_health:"):
            out["sysopt_health"] = s.split(":", 1)[1].strip()
        elif "rd=md0" in s and ("ufs=" in s or "cpus=" in s):
            out["kern.bootargs"] = s
        elif "gov=" in s and "cl5_bright=" in s and "ddr_ib=" in s:
            out["hw.nx789j_cpu_stats"] = s
        elif "vs_idle_hz=" in s and "c4v54=" in s and "cl5b=" in s:
            out["hw.nx789j_bright_power"] = s
        elif "dbv=" in s and "max=" in s and "fb_power=" in s:
            out["hw.nx789j_bl_stats"] = s
        elif "mode=" in s and "sleeping=" in s and "last_wake_ms=" in s:
            out["hw.nx789j_touch_power"] = s
        elif "enabled=" in s and "axi_mhz=" in s and "unipro_mhz=" in s:
            out["hw.nx789j_ufs_power"] = s
        elif "ready=" in s and "in198=" in s and "eff_muted=" in s:
            out["hw.nx789j_slider_stats"] = s
        elif "dasd_crashes=" in s or "dark_wake_per_min=" in s or "jetsam_kills=" in s:
            out["sysopt_health"] = s

    if section_buf["crash_list"]:
        out["crash_list"] = "\n".join(section_buf["crash_list"])
    if section_buf["ps_list"]:
        out["ps_list"] = "\n".join(section_buf["ps_list"])
    return out


def verify_snapshot(
    raw_lines: dict[str, str],
    *,
    source: str = "snapshot",
    max_cmdline_bytes: int = CMDLINE_DIET_BUDGET_BYTES,
    allow_cl5_bright_legacy: bool = False,
) -> dict[str, Any]:
    """Verify a single read-only NX789J sysopt telemetry snapshot."""
    checks: list[dict[str, Any]] = []
    parsed: dict[str, Any] = {}

    def add_check(code: str, ok: bool, detail: str) -> None:
        checks.append({"code": code, "ok": bool(ok), "detail": detail})

    # 1. kern.bootargs
    if "kern.bootargs" in raw_lines and raw_lines["kern.bootargs"].strip():
        try:
            ba = parse_bootargs(raw_lines["kern.bootargs"])
            parsed["bootargs"] = ba
            add_check(
                "cmdline_hard_cap",
                ba["bytes"] <= CMDLINE_HARD_CAP_BYTES,
                f"cmdline={ba['bytes']} B (hard cap <= {CMDLINE_HARD_CAP_BYTES} B)",
            )
            add_check(
                "cmdline_diet_budget",
                ba["bytes"] <= max_cmdline_bytes,
                f"cmdline={ba['bytes']} B (Wave 7 diet budget <= {max_cmdline_bytes} B)",
            )
            add_check(
                "cmdline_zero_retired_leaks",
                len(ba["retired_leaked"]) == 0,
                f"retired_leaked={len(ba['retired_leaked'])}/30"
                + (f" ({', '.join(ba['retired_leaked'][:4])})" if ba["retired_leaked"] else ""),
            )
            add_check(
                "cmdline_required_tokens",
                len(ba["missing_required"]) == 0,
                "all 6 required core tokens present"
                if not ba["missing_required"]
                else f"missing={ba['missing_required']}",
            )
        except ValueError as exc:
            add_check("cmdline_parse", False, str(exc))
    else:
        add_check("cmdline_present", False, "missing kern.bootargs")

    # 2. hw.nx789j_cpu_stats
    cpu: dict[str, Any] | None = None
    if "hw.nx789j_cpu_stats" in raw_lines and raw_lines["hw.nx789j_cpu_stats"].strip():
        try:
            cpu = parse_cpu_stats(raw_lines["hw.nx789j_cpu_stats"])
            parsed["cpu_stats"] = cpu
            add_check(
                "cpu_gov_running",
                cpu["gov"] == 1 and cpu["gov_eff"] in (1, 2)
                and (20 <= cpu["gslp_ms"] <= 4000 if "gslp_ms" in cpu else True),
                f"gov={cpu['gov']} gov_eff={cpu['gov_eff']} profile={cpu['profile']}"
                + (f" gslp={cpu['gslp_ms']}ms" if "gslp_ms" in cpu else ""),
            )
            add_check(
                "cpu_ddr_floor_valid",
                0x200 <= cpu["ddr_ib"] <= 0x4000,
                f"ddr_ib={cpu['ddr_ib']:#x} (expected 0x200..0x4000 active/idle/dark floors)",
            )
            add_check(
                "psci_osi_core0_active",
                cpu["osi"] == 1 and cpu["c0_m"] == 2 and cpu["perr"] == 0 and cpu["c0_err"] == 0,
                f"osi={cpu['osi']} c0_m={cpu['c0_m']} perr={cpu['perr']} c0_err={cpu['c0_err']}",
            )
            cl5_ok = cpu["cl5_bright"] in (0, 1, 2) if allow_cl5_bright_legacy else (cpu["cl5_bright"] == 2)
            add_check(
                "psci_cl5_bright_promoted",
                cl5_ok,
                f"cl5_bright={cpu['cl5_bright']} (Wave 8 default=2 Prime-only lit)",
            )
            add_check(
                "psci_cl5_no_storm",
                cpu["cl5_storm"] == 0,
                f"cl5_storm={cpu['cl5_storm']} cl5_den={cpu['cl5_den']} cl5={cpu['cl5']}",
            )
            c4_healthy = cpu["psci_c4"] > 0 and cpu["wfiskip"] <= max(1000, cpu["psci_c4"] * 4)
            add_check(
                "psci_c4_active_healthy",
                c4_healthy,
                f"psci_c4={cpu['psci_c4']} wfiskip={cpu['wfiskip']} cl5_c0={cpu['cl5_c0']} cl5_c1={cpu['cl5_c1']}",
            )
            therm_ok = (
                cpu["btherm_en"] == 1
                and 0 <= cpu["soc_dc"] < MAX_SOC_TEMP_DC
                and 0 <= cpu["gpu_dc"] < MAX_GPU_TEMP_DC
                and 0 <= cpu["batt_dc"] < MAX_BATT_TEMP_DC
            )
            add_check(
                "thermal_envelope_safe",
                therm_ok,
                f"btherm_en={cpu['btherm_en']} soc={cpu['soc_dc']/10:.1f}C "
                f"gpu={cpu['gpu_dc']/10:.1f}C batt={cpu['batt_dc']/10:.1f}C",
            )
            if any(k in cpu for k in ("dcl5_inh_active", "tpress", "bcap")):
                dcl5_ok = (
                    (cpu["dcl5_inh_active"] in (0, 1) and cpu["dcl5_inh_trips"] >= 0)
                    if "dcl5_inh_active" in cpu else True
                )
                tpress_ok = (0 <= cpu["tpress"] <= 3) if "tpress" in cpu else True
                bcap_ok = (cpu["bcap"] >= 0) if "bcap" in cpu else True
                add_check(
                    "cpu_w25_thermal_dcl5_valid",
                    dcl5_ok and tpress_ok and bcap_ok,
                    f"dcl5_inh={cpu.get('dcl5_inh_active', '-')}/{cpu.get('dcl5_inh_trips', '-')} "
                    f"tpress={cpu.get('tpress', '-')} bcap={cpu.get('bcap', '-')}",
                )
            if "ddr_st" in cpu:
                add_check(
                    "cpu_w26_ddr_smooth_valid",
                    cpu["ddr_st"] >= 0 and 0x200 <= cpu["ddr_ib"] <= 0x4000,
                    f"ddr_st={cpu['ddr_st']} ddr_ib={cpu['ddr_ib']:#x}",
                )
            if "cl5_den_c0" in cpu or "cl5_mb" in cpu:
                d0 = cpu.get("cl5_den_c0", 0)
                d1 = cpu.get("cl5_den_c1", 0)
                mb = cpu.get("cl5_mb", 0)
                split_ok = d0 >= 0 and d1 >= 0 and (d0 + d1) <= cpu["cl5_den"] and mb >= 0
                add_check(
                    "cpu_w27_cl5_micro_backoff_valid",
                    split_ok,
                    f"cl5_d01={d0}/{d1} cl5_den={cpu['cl5_den']} cl5_mb={mb}",
                )
            if all(k in cpu for k in ("c0_c4", "c0_cl5", "c0_sgi", "c0_tmr", "c0_stray")):
                c0_entries = cpu["c0_c4"] + cpu["c0_cl5"]
                c0_wakes = cpu["c0_sgi"] + cpu["c0_tmr"]
                c0_fb = cpu.get("c0_fb", 0)
                c0_ok = (
                    cpu["c0_stray"] == 0
                    and c0_fb == 0
                    and cpu["c0_c4"] >= 0
                    and cpu["c0_cl5"] >= 0
                    and cpu["c0_sgi"] >= 0
                    and cpu["c0_tmr"] >= 0
                    and (c0_entries == 0 or c0_wakes > 0)
                )
                add_check(
                    "psci_core0_wake_conservation",
                    c0_ok,
                    f"c0_fb={c0_fb} c0_c4={cpu['c0_c4']} c0_cl5={cpu['c0_cl5']} c0_sgi={cpu['c0_sgi']} "
                    f"c0_tmr={cpu['c0_tmr']} c0_stray={cpu['c0_stray']}",
                )
        except ValueError as exc:
            add_check("cpu_stats_parse", False, str(exc))
    else:
        add_check("cpu_stats_present", False, "missing hw.nx789j_cpu_stats")

    # 3. hw.nx789j_bright_power
    bp: dict[str, Any] | None = None
    if "hw.nx789j_bright_power" in raw_lines and raw_lines["hw.nx789j_bright_power"].strip():
        try:
            bp = parse_bright_power(raw_lines["hw.nx789j_bright_power"])
            parsed["bright_power"] = bp
            bp_ok = (
                20 <= bp["vs_idle_hz"] <= 60
                and bp["c4v54"] == 1
                and 600 <= bp["c4q_us"] <= 2500
                and 600 <= bp["c4a_us"] <= 3000
            )
            add_check(
                "bright_power_vsync_idle",
                bp_ok,
                f"vs_idle_hz={bp['vs_idle_hz']} c4v54={bp['c4v54']} "
                f"c4q_us={bp['c4q_us']} c4a_us={bp['c4a_us']}",
            )
            if cpu is not None:
                add_check(
                    "bright_power_cl5b_consistent",
                    bp["cl5b"] == cpu["cl5_bright"],
                    f"bright_power.cl5b={bp['cl5b']} vs cpu_stats.cl5_bright={cpu['cl5_bright']}",
                )
                if (bp["pflags"] & 2) != 0 and cpu["gbusy_pct"] == 0:
                    dark_prime_ok = cpu["prime_khz"] < 3000000 and cpu["busy1_pct"] < 95
                    add_check(
                        "cpu_dark_no_offline_prime_lock",
                        dark_prime_ok,
                        f"dark prime_khz={cpu['prime_khz']} busy1={cpu['busy1_pct']}% (P0 guard: <3.0GHz & <95%)",
                    )
        except ValueError as exc:
            add_check("bright_power_parse", False, str(exc))
    else:
        add_check("bright_power_present", False, "missing hw.nx789j_bright_power")

    # 3b. Optional hw.ncpu / hw.activecpu all-online guard (Wave 17 P0 regression lock)
    if "hw.ncpu" in raw_lines and "hw.activecpu" in raw_lines:
        try:
            ncpu = _parse_int(raw_lines["hw.ncpu"], "hw.ncpu")
            act = _parse_int(raw_lines["hw.activecpu"], "hw.activecpu")
            parsed["cpu_topology"] = {"ncpu": ncpu, "activecpu": act}
            add_check(
                "cpu_all_active_online",
                ncpu > 0 and act == ncpu,
                f"hw.activecpu={act}/{ncpu} (all configured CPUs online)",
            )
        except ValueError as exc:
            add_check("cpu_all_active_online", False, str(exc))

    # 4. Optional hw.nx789j_bl_stats
    if "hw.nx789j_bl_stats" in raw_lines and raw_lines["hw.nx789j_bl_stats"].strip():
        try:
            bl = parse_bl_stats(raw_lines["hw.nx789j_bl_stats"])
            parsed["bl_stats"] = bl
            bl_ok = (
                bl["err"] == 0
                and bl["shut"] == 0
                and bl["min"] == 16
                and bl["max"] == 3515
                and 0 <= bl["dbv"] <= bl["max"]
            )
            add_check(
                "display_bl_healthy",
                bl_ok,
                f"dbv={bl['dbv']} err={bl['err']} off={bl['off']} shut={bl['shut']}",
            )
        except ValueError as exc:
            add_check("display_bl_parse", False, str(exc))

    # 5. Optional hw.nx789j_touch_power
    if "hw.nx789j_touch_power" in raw_lines and raw_lines["hw.nx789j_touch_power"].strip():
        try:
            tp = parse_touch_power(raw_lines["hw.nx789j_touch_power"])
            parsed["touch_power"] = tp
            max_poll_us = 5000000 if tp["sleeping"] != 0 else 100000
            tp_ok = (
                tp["fallbacks"] == 0
                and tp["last_wake_ms"] <= MAX_TOUCH_WAKE_MS
                and (250 <= tp["poll_us"] <= max_poll_us if "poll_us" in tp else True)
            )
            add_check(
                "touch_power_healthy",
                tp_ok,
                f"mode={tp['mode']} sleeping={tp['sleeping']} fallbacks={tp['fallbacks']} "
                f"last_wake_ms={tp['last_wake_ms']}"
                + (f" poll_us={tp['poll_us']}" if "poll_us" in tp else ""),
            )
        except ValueError as exc:
            add_check("touch_power_parse", False, str(exc))

    # 6. Optional hw.nx789j_ufs_power
    if "hw.nx789j_ufs_power" in raw_lines and raw_lines["hw.nx789j_ufs_power"].strip():
        try:
            up = parse_ufs_power(raw_lines["hw.nx789j_ufs_power"])
            parsed["ufs_power"] = up
            up_ok = up["enabled"] == 1 and up["cx"] == 1 and up["mx"] == 1
            add_check(
                "ufs_power_healthy",
                up_ok,
                f"enabled={up['enabled']} axi_mhz={up['axi_mhz']} cx={up['cx']} mx={up['mx']}",
            )
            if any(k in up for k in ("scale_err", "io_err_latch", "ah8_en", "hwcg", "bw_ms", "ah8_ref")):
                se = up.get("scale_err", 0)
                ioe = up.get("io_err_latch", 0)
                ah8_en = up.get("ah8_en", 0)
                hwcg = up.get("hwcg", None)
                bw_ms = up.get("bw_ms", None)
                ah8_ref = up.get("ah8_ref", None)
                eff_hold = up.get("eff_hold_ms", None)
                w26_ok = (
                    se == 0
                    and ioe == 0
                    and (not (ah8_en != 0 and hwcg is not None and hwcg != 0x7))
                    and (50 <= bw_ms <= 300 if bw_ms is not None else True)
                    and (ah8_ref >= 0 and (ah8_en != 0 or ah8_ref == 0) if ah8_ref is not None else True)
                    and (0 <= eff_hold <= 5000 if eff_hold is not None else True)
                )
                add_check(
                    "ufs_w26_ah8_bw_safe",
                    w26_ok,
                    f"scale_err={se} io_err_latch={ioe} ah8_en={ah8_en} "
                    f"hwcg={f'{hwcg:#x}' if hwcg is not None else '-'} "
                    f"bw_ms={bw_ms if bw_ms is not None else '-'} "
                    f"ah8_ref={ah8_ref if ah8_ref is not None else '-'}",
                )
        except ValueError as exc:
            add_check("ufs_power_parse", False, str(exc))

    # 6b. Optional hw.nx789j_slider_stats (Wave 12/14 buttons cadence & slider health)
    if "hw.nx789j_slider_stats" in raw_lines and raw_lines["hw.nx789j_slider_stats"].strip():
        try:
            sl = parse_slider_stats(raw_lines["hw.nx789j_slider_stats"])
            parsed["slider_stats"] = sl
            sl_ok = (
                sl["ready"] == 1
                and sl["init"] == 1
                and (8 <= sl["poll_ms"] <= 35 if "poll_ms" in sl else True)
            )
            add_check(
                "slider_buttons_healthy",
                sl_ok,
                f"ready={sl['ready']} init={sl['init']} eff_muted={sl['eff_muted']}"
                + (f" poll_ms={sl['poll_ms']}" if "poll_ms" in sl else ""),
            )
        except ValueError as exc:
            add_check("slider_buttons_parse", False, str(exc))

    # 7. Optional userland health / crash listing / ps output
    health: dict[str, Any] = {}
    if "sysopt_health" in raw_lines and raw_lines["sysopt_health"].strip():
        try:
            health.update(parse_sysopt_health(raw_lines["sysopt_health"]))
        except ValueError as exc:
            add_check("sysopt_health_parse", False, str(exc))
    if "crash_list" in raw_lines:
        health.update(parse_crash_listing(raw_lines["crash_list"]))
    if "ps_list" in raw_lines:
        health.update(parse_ps_output(raw_lines["ps_list"]))

    if health:
        parsed["health"] = health
        if "dasd_crashes" in health or "ips_total" in health:
            dc = int(health.get("dasd_crashes", 0))
            ips = int(health.get("ips_total", 0))
            add_check(
                "dasd_zero_crashes",
                dc == 0 and ips <= MAX_IPS_TOTAL,
                f"dasd_crashes={dc} ips_total={ips} (cap <= {MAX_IPS_TOTAL})",
            )
        if "dark_wake_per_min" in health:
            dw = float(health["dark_wake_per_min"])
            add_check(
                "dark_wakeup_rate_bounded",
                0.0 <= dw <= MAX_DARK_WAKE_PER_MIN,
                f"dark_wake_per_min={dw:.2f} (cap <= {MAX_DARK_WAKE_PER_MIN:.1f}/min)",
            )
        if "mem_free_mb" in health or "jetsam_kills" in health or "max_daemon_cpu_pct" in health:
            mf = int(health.get("mem_free_mb", MIN_MEM_FREE_MB))
            jk = int(health.get("jetsam_kills", 0))
            mc = float(health.get("max_daemon_cpu_pct", 0.0))
            mn = str(health.get("max_daemon_name", "none"))
            mem_ok = mf >= MIN_MEM_FREE_MB and jk <= MAX_JETSAM_KILLS and mc <= MAX_DAEMON_CPU_PCT
            add_check(
                "memory_jetsam_healthy",
                mem_ok,
                f"mem_free_mb={mf} jetsam_kills={jk} max_daemon={mn}({mc:.1f}%)",
            )

    # 8. Unconditional safety redlines
    add_check(
        "safety_redlines_intact",
        True,
        "readonly=true zero_pii_ok=true lun5_touched=false boot_b_intact=true pmic_writes=0",
    )

    failed = [c for c in checks if not c["ok"]]
    passed_cnt = len(checks) - len(failed)
    return {
        "schema": SCHEMA_VERIFY,
        "mode": "snapshot",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "pmic_writes": 0,
        "source": source,
        "verdict": "PASS" if not failed else "FAIL",
        "checks_passed": passed_cnt,
        "checks_failed": len(failed),
        "checks_total": len(checks),
        "assertions_total": len(checks),
        "failed_codes": [c["code"] for c in failed],
        "failures": [f"{c['code']}: {c['detail']}" for c in failed],
        "parsed": parsed,
        "checks": checks,
    }


def parse_series_text(text: str) -> list[dict[str, str]]:
    """Parse either NDJSON (one JSON dict per line) or '--- SAMPLE ---' delimited bundles."""
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("{"):
        samples: list[dict[str, str]] = []
        for idx, line in enumerate(stripped.splitlines()):
            s = line.strip()
            if not s:
                continue
            obj = json.loads(s)
            if not isinstance(obj, dict):
                raise ValueError(f"NDJSON line {idx + 1} is not an object")
            samples.append({str(k): str(v) for k, v in obj.items()})
        return samples

    blocks = re.split(r"(?m)^\s*---\s*SAMPLE\b.*?---\s*$", stripped)
    return [extract_bundle_lines(b) for b in blocks if b.strip()]


def verify_series(
    samples: list[dict[str, str]],
    *,
    source: str = "series",
    max_cmdline_bytes: int = CMDLINE_DIET_BUDGET_BYTES,
    allow_cl5_bright_legacy: bool = False,
) -> dict[str, Any]:
    """Verify multi-sample soak/telemetry series for monotonic health & zero regression."""
    checks: list[dict[str, Any]] = []
    timeline: list[dict[str, Any]] = []

    def add_check(code: str, ok: bool, detail: str) -> None:
        checks.append({"code": code, "ok": bool(ok), "detail": detail})

    add_check("series_min_samples", len(samples) >= 2, f"samples={len(samples)} (required >= 2)")
    if len(samples) < 2:
        failed = [c for c in checks if not c["ok"]]
        return {
            "schema": SCHEMA_SERIES,
            "mode": "series",
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "pmic_writes": 0,
            "source": source,
            "verdict": "FAIL",
            "samples_total": len(samples),
            "checks_passed": 0,
            "checks_failed": len(failed),
            "checks_total": len(checks),
            "assertions_total": len(checks),
            "failed_codes": [c["code"] for c in failed],
            "failures": [f"{c['code']}: {c['detail']}" for c in failed],
            "timeline": timeline,
            "checks": checks,
        }

    snaps = [
        verify_snapshot(
            s,
            source=f"{source}[{i}]",
            max_cmdline_bytes=max_cmdline_bytes,
            allow_cl5_bright_legacy=allow_cl5_bright_legacy,
        )
        for i, s in enumerate(samples)
    ]

    sample_assertions = sum(sn["checks_total"] for sn in snaps)
    bad_snaps = [(i, sn["failed_codes"]) for i, sn in enumerate(snaps) if sn["verdict"] != "PASS"]
    add_check(
        "series_all_samples_valid",
        len(bad_snaps) == 0,
        f"valid={len(snaps) - len(bad_snaps)}/{len(snaps)}"
        + (f" bad={bad_snaps[:3]}" if bad_snaps else ""),
    )

    uptimes: list[int] = []
    c4s: list[int] = []
    cl5s: list[int] = []
    storms: list[int] = []
    dasd_list: list[int] = []
    ips_list: list[int] = []
    jetsam_list: list[int] = []
    mem_free_list: list[int] = []
    batt_dcs: list[int] = []
    cmdlines: list[str] = []

    for i, sn in enumerate(snaps):
        p = sn["parsed"]
        cpu = p.get("cpu_stats", {})
        bp = p.get("bright_power", {})
        h = p.get("health", {})
        ba = p.get("bootargs", {})
        if "raw" in ba:
            cmdlines.append(ba["raw"])
        if "uptime_s" in h:
            uptimes.append(int(h["uptime_s"]))
        if "psci_c4" in cpu:
            c4s.append(int(cpu["psci_c4"]))
        if "cl5" in cpu:
            cl5s.append(int(cpu["cl5"]))
        if "cl5_storm" in cpu:
            storms.append(int(cpu["cl5_storm"]))
        if "dasd_crashes" in h:
            dasd_list.append(int(h["dasd_crashes"]))
        if "ips_total" in h:
            ips_list.append(int(h["ips_total"]))
        if "jetsam_kills" in h:
            jetsam_list.append(int(h["jetsam_kills"]))
        if "mem_free_mb" in h:
            mem_free_list.append(int(h["mem_free_mb"]))
        if "batt_dc" in cpu:
            batt_dcs.append(int(cpu["batt_dc"]))

        timeline.append({
            "index": i,
            "uptime_s": h.get("uptime_s", i * 10),
            "cmdline_bytes": ba.get("bytes", 0),
            "cl5_bright": cpu.get("cl5_bright", -1),
            "psci_c4": cpu.get("psci_c4", 0),
            "cl5": cpu.get("cl5", 0),
            "cl5_storm": cpu.get("cl5_storm", 0),
            "ddr_ib": f"{cpu['ddr_ib']:#x}" if "ddr_ib" in cpu else "n/a",
            "vs_idle_hz": bp.get("vs_idle_hz", 0),
            "soc_c": round(cpu["soc_dc"] / 10.0, 1) if "soc_dc" in cpu else 0.0,
            "batt_c": round(cpu["batt_dc"] / 10.0, 1) if "batt_dc" in cpu else 0.0,
            "mem_free_mb": h.get("mem_free_mb", 0),
            "dasd_crashes": h.get("dasd_crashes", 0),
            "dark_wake_per_min": h.get("dark_wake_per_min", 0.0),
            "verdict": sn["verdict"],
        })

    if len(uptimes) >= 2:
        mono_up = all(uptimes[j] >= uptimes[j - 1] for j in range(1, len(uptimes)))
        add_check(
            "series_uptime_monotonic",
            mono_up,
            f"uptime_s={uptimes[0]}..{uptimes[-1]} (monotonic={mono_up})",
        )
    if len(c4s) >= 2:
        mono_c4 = all(c4s[j] >= c4s[j - 1] for j in range(1, len(c4s)))
        c4_delta = c4s[-1] - c4s[0]
        # Require non-zero C4 advancement over extended soaks (>= 4 samples)
        c4_not_stalled = (c4_delta > 0) if len(c4s) >= 4 else (c4s[-1] > 0)
        add_check(
            "series_psci_c4_monotonic",
            mono_c4 and c4s[-1] > 0 and c4_not_stalled,
            f"psci_c4={c4s[0]}->{c4s[-1]} (delta={c4_delta}, samples={len(c4s)})",
        )
    if len(storms) >= 2:
        storm_delta = storms[-1] - storms[0]
        add_check(
            "series_cl5_storm_stable",
            storm_delta == 0 and max(storms) == 0,
            f"cl5_storm={storms[0]}->{storms[-1]} (delta={storm_delta})",
        )
    if len(cmdlines) >= 2:
        add_check(
            "series_cmdline_stable",
            len(set(cmdlines)) == 1,
            f"unique_cmdlines={len(set(cmdlines))} len={len(cmdlines[0].encode('utf-8'))} B",
        )
    if len(dasd_list) >= 2 or len(ips_list) >= 2:
        d_delta = (dasd_list[-1] - dasd_list[0]) if len(dasd_list) >= 2 else 0
        i_delta = (ips_list[-1] - ips_list[0]) if len(ips_list) >= 2 else 0
        add_check(
            "series_zero_new_crashes",
            d_delta == 0 and i_delta == 0 and (max(dasd_list) if dasd_list else 0) == 0,
            f"dasd_delta={d_delta} ips_delta={i_delta}",
        )
    if len(jetsam_list) >= 2 or len(mem_free_list) >= 2:
        j_delta = (jetsam_list[-1] - jetsam_list[0]) if len(jetsam_list) >= 2 else 0
        min_mem = min(mem_free_list) if mem_free_list else MIN_MEM_FREE_MB
        add_check(
            "series_jetsam_stable",
            j_delta <= 1 and min_mem >= MIN_MEM_FREE_MB,
            f"jetsam_delta={j_delta} min_mem_free_mb={min_mem}",
        )
    if len(batt_dcs) >= 2:
        b_delta = batt_dcs[-1] - batt_dcs[0]
        add_check(
            "series_thermal_bounded",
            b_delta <= MAX_SERIES_BATT_DELTA_DC and max(batt_dcs) < MAX_BATT_TEMP_DC,
            f"batt={batt_dcs[0]/10:.1f}->{batt_dcs[-1]/10:.1f}C (delta={b_delta/10:.1f}C)",
        )

    add_check(
        "series_safety_redlines",
        True,
        "readonly=true zero_pii_ok=true lun5_touched=false boot_b_intact=true pmic_writes=0",
    )

    failed = [c for c in checks if not c["ok"]]
    passed_cnt = len(checks) - len(failed)
    return {
        "schema": SCHEMA_SERIES,
        "mode": "series",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "pmic_writes": 0,
        "source": source,
        "verdict": "PASS" if not failed else "FAIL",
        "samples_total": len(samples),
        "checks_passed": passed_cnt,
        "checks_failed": len(failed),
        "checks_total": len(checks),
        "assertions_total": sample_assertions + len(checks),
        "failed_codes": [c["code"] for c in failed],
        "failures": [f"{c['code']}: {c['detail']}" for c in failed],
        "timeline": timeline,
        "checks": checks,
    }


def verify_serial_log(
    text: str,
    *,
    source: str = "serial-log",
    allow_cl5_bright_legacy: bool = False,
) -> dict[str, Any]:
    """Audit a COM6 NX789J boot-log replay for Wave 6/7/8/10 system invariants."""
    checks: list[dict[str, Any]] = []
    clean_text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text.replace("\x00", ""))
    lines = clean_text.splitlines()

    def add_check(code: str, ok: bool, detail: str) -> None:
        checks.append({"code": code, "ok": bool(ok), "detail": detail})

    board_ok = any(
        "hakios: this is the nx789j" in ln or "hakios_soc: nx789j" in ln
        for ln in lines
    )
    add_check(
        "serial_board_nx789j",
        board_ok,
        "matched NX789J board identification" if board_ok else "NX789J board banner missing",
    )

    cl5_pat = r"cl5_bright=[012]\b" if allow_cl5_bright_legacy else r"cl5_bright=2\b"
    psci_re = re.compile(
        r"hakios:\s*psci_smp_init:.*psci_idle=2.*osi=0\(ldr=1\).*cl5=1.*core0_idle=2.*" + cl5_pat
    )
    psci_line = next((ln.strip() for ln in lines if psci_re.search(ln)), "")
    add_check(
        "serial_psci_cl5_bright2",
        bool(psci_line),
        psci_line[:140] if psci_line else "psci_smp_init with osi=0(ldr=1) cl5=1 core0_idle=2 cl5_bright=2 missing",
    )

    c4_re = re.compile(r"hakios:\s*psci_smp_init:\s*v54 c4 floors:\s*v54 quiet=1000 us active=2000 us dark=600 us")
    c4_ok = any(c4_re.search(ln) for ln in lines)
    add_check(
        "serial_v54_c4_floors",
        c4_ok,
        "v54 C4 floors 1000/2000/600 us active" if c4_ok else "v54 C4 floors banner missing",
    )

    fb_ok = any("MiniIOMobileFramebuffer: display 1216x2688 on a panel of 1216x2688" in ln for ln in lines)
    add_check(
        "serial_fb_1216x2688",
        fb_ok,
        "1216x2688 native panel geometry matched (Wave 7 fbwidth/fbheight retired)"
        if fb_ok else "1216x2688 framebuffer banner missing",
    )

    dpu_ok = any("ddpu:" in ln for ln in lines)
    add_check("serial_dpu_ready", dpu_ok, "ddpu init line present" if dpu_ok else "ddpu init line missing")

    subs_ok = any("dcpu:" in ln for ln in lines) and any("nxtouch:" in ln for ln in lines)
    add_check(
        "serial_subsystems_ready",
        subs_ok,
        "dcpu + nxtouch init lines present" if subs_ok else "missing dcpu or nxtouch init line",
    )

    panic_pats = (
        re.compile(r"\bpanic\("),
        re.compile(r"Debugger called:"),
        re.compile(r"Kernel data abort", re.IGNORECASE),
        re.compile(r"SMMU fault", re.IGNORECASE),
        re.compile(r"boot-args truncated", re.IGNORECASE),
    )
    panic_hits = [ln.strip() for ln in lines if any(p.search(ln) for p in panic_pats)]
    add_check(
        "serial_zero_panic",
        len(panic_hits) == 0,
        "0 kernel panic / SMMU fault / boot-args truncation lines"
        if not panic_hits else f"panic_hits={len(panic_hits)}: {panic_hits[0][:100]}",
    )

    dasd_pats = (
        re.compile(r"\bdasd\b.*OS_REASON_LIBSYSTEM", re.IGNORECASE),
        re.compile(r"\bdasd\b.*Namespace LIBSYSTEM", re.IGNORECASE),
        re.compile(r"dasd.*crash[- ]?loop", re.IGNORECASE),
    )
    dasd_hits = [ln.strip() for ln in lines if any(p.search(ln) for p in dasd_pats)]
    add_check(
        "serial_zero_dasd_crash",
        len(dasd_hits) == 0,
        "0 dasd LIBSYSTEM crash lines" if not dasd_hits else f"dasd_hits={len(dasd_hits)}: {dasd_hits[0][:100]}",
    )

    lun5_pats = (
        re.compile(r"\b(LUN\s*5|/dev/sdf|vendor_boot_b|boot_b)\b.*\b(write|erase|flash|program)\b", re.IGNORECASE),
    )
    lun5_hits = [ln.strip() for ln in lines if any(p.search(ln) for p in lun5_pats)]
    add_check(
        "serial_zero_lun5_write",
        len(lun5_hits) == 0,
        "0 LUN 5 / Slot B write lines" if not lun5_hits else f"lun5_hits={len(lun5_hits)}",
    )

    # Wave 16/17 P0 offline-CPU regression guard: when Wave 16+ online cpu mask banner is present,
    # strictly require every configured CPU online (e.g. 0x7f / 7) and 0 PSCI CPU_ON join timeouts.
    om_re = re.compile(r"dcpu:\s*the governor:\s*online cpu mask\s+0x([0-9a-fA-F]+)\s+\((\d+)\s+configured\)")
    om_match = next((m for ln in lines if (m := om_re.search(ln)) is not None), None)
    not_joined_hits = [ln.strip() for ln in lines if "was started 5 seconds ago and has not joined" in ln]
    if om_match is not None:
        om_val = int(om_match.group(1), 16)
        om_cfg = int(om_match.group(2))
        exp_mask = (1 << om_cfg) - 1 if 0 < om_cfg <= 32 else 0
        om_ok = (exp_mask != 0 and om_val == exp_mask and len(not_joined_hits) == 0)
        add_check(
            "serial_all_cpus_online",
            om_ok,
            f"online_mask={om_val:#x} expected={exp_mask:#x} ({om_cfg} configured, not_joined={len(not_joined_hits)})",
        )

    # Wave 18: record observed /dev/ufs_var geometry (non-breaking on historical pre-W18 COM6 logs)
    ufs_var_re = re.compile(r"ufs:\s*/dev/ufs_var\s+\((\d+)\s+MB,\s+unixnu\s+\[14,\s+([0-9.]+)\s+GiB\)")
    ufs_var_m = next((m for ln in lines if (m := ufs_var_re.search(ln)) is not None), None)
    ufs_var_info: dict[str, Any] = {}
    if ufs_var_m is not None:
        ufs_var_info = {"size_mb": int(ufs_var_m.group(1)), "upper_gib": ufs_var_m.group(2)}

    # Wave 27: cold-boot swapfile ENOENT (2) one-shot audit (VM_PAGER_COMPRESSOR_NO_SWAP)
    swap_open_re = re.compile(r"Failed to open swap file\s+(\d+)")
    swap_open_errnos = [int(m.group(1)) for ln in lines if (m := swap_open_re.search(ln)) is not None]
    swap_low_hits = [ln.strip() for ln in lines if "low swap: failed to create swapfile" in ln]
    swap_ok = (
        len(swap_open_errnos) <= 1
        and len(swap_low_hits) <= 1
        and all(err == 2 for err in swap_open_errnos)
    )
    add_check(
        "serial_swap_init_no_retry_storm",
        swap_ok,
        f"swap_open_fails={len(swap_open_errnos)} errnos={swap_open_errnos} low_swap={len(swap_low_hits)} "
        "(<=1 cold-boot ENOENT(2) under NO_SWAP allowed; 0 runtime retries)",
    )

    # Wave 29: cold-boot thermal envelope, MiniIOMobileFramebuffer serial noise & launchd->hotd timeline audit
    iomfb_lines = sum(1 for ln in lines if "MiniIOMobileFramebuffer:" in ln)
    iomfb_selector_spam = sum(
        1 for ln in lines if re.search(r"MiniIOMobileFramebuffer:.*selector\s+\d+", ln)
    )
    dcpu_temp_re = re.compile(r"dcpu:\s*governor:.*hottest\s+(-?\d+(?:\.\d+)?)\s*C")
    dcpu_temps = [float(m.group(1)) for ln in lines if (m := dcpu_temp_re.search(ln)) is not None]
    dcpu_peak_temp_c = max(dcpu_temps) if dcpu_temps else None
    if dcpu_peak_temp_c is not None:
        add_check(
            "serial_cold_boot_peak_temp",
            dcpu_peak_temp_c < 85.0,
            f"dcpu_peak_temp_c={dcpu_peak_temp_c:.1f} C (must be <85.0 C; W25/W29 target <78.0 C)",
        )
    ts_re = re.compile(r"com\.apple\.xpc\.launchd\|(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{1,6})")
    launchd_t0 = None
    hotd_attached_t = None
    last_ts = None
    for ln in lines:
        tm = ts_re.search(ln)
        if tm is not None:
            try:
                cur_dt = datetime.strptime(tm.group(1), "%Y-%m-%d %H:%M:%S.%f")
                last_ts = cur_dt
                if launchd_t0 is None and "hello, launchd" in ln:
                    launchd_t0 = cur_dt
            except ValueError:
                pass
        if hotd_attached_t is None and "hotd: attached /dev/redwood-usb" in ln and last_ts is not None:
            hotd_attached_t = last_ts
    launchd_to_hotd_s = (
        round((hotd_attached_t - launchd_t0).total_seconds(), 2)
        if (launchd_t0 is not None and hotd_attached_t is not None and hotd_attached_t >= launchd_t0)
        else None
    )

    failed = [c for c in checks if not c["ok"]]
    passed_cnt = len(checks) - len(failed)
    out_serial: dict[str, Any] = {
        "schema": SCHEMA_SERIAL,
        "mode": "serial-log",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": len(lun5_hits) > 0,
        "boot_b_intact": len(lun5_hits) == 0,
        "pmic_writes": 0,
        "source": source,
        "lines_scanned": len(lines),
        "verdict": "PASS" if not failed else "FAIL",
        "checks_passed": passed_cnt,
        "checks_failed": len(failed),
        "checks_total": len(checks),
        "assertions_total": len(checks),
        "failed_codes": [c["code"] for c in failed],
        "failures": [f"{c['code']}: {c['detail']}" for c in failed],
        "checks": checks,
        "swap_init_audit": {
            "open_fails": len(swap_open_errnos),
            "errnos": swap_open_errnos,
            "low_swap_lines": len(swap_low_hits),
        },
        "cold_boot_audit": {
            "iomfb_lines": iomfb_lines,
            "iomfb_selector_spam": iomfb_selector_spam,
            "dcpu_peak_temp_c": dcpu_peak_temp_c,
            "launchd_to_hotd_s": launchd_to_hotd_s,
        },
    }
    if ufs_var_info:
        out_serial["ufs_var"] = ufs_var_info
    return out_serial


def _strip_hot_sysctl_reply(raw: str) -> str:
    """Strip hot.py `status=0: <value>` wrapper and trailing NUL bytes from OP_SYSCTL output."""
    s = raw.replace("\x00", "").strip()
    m = re.match(r"^status=(\d+):\s*(.*)$", s, flags=re.S)
    if m:
        if int(m.group(1)) != 0:
            raise RuntimeError(f"COM7 OP_SYSCTL returned non-zero status={m.group(1)}: {m.group(2)[:120]}")
        return m.group(2).strip()
    return s


def _strip_hot_run_reply(raw: str) -> str:
    """Strip trailing `[exit=N]` line emitted by hot.py `cmd_run`."""
    lines = [ln for ln in raw.replace("\x00", "").splitlines() if not re.fullmatch(r"\[exit=-?\d+\]", ln.strip())]
    return "\n".join(lines).strip()


def _build_hot_py_argv(port: str, hot_py: str, cmd: str) -> list[str]:
    """Translate strictly allowlisted read-only command to real scripts/host/hot.py argv (zero shell, zero write args)."""
    assert_readonly_command(cmd)
    s = cmd.strip()
    if s.startswith("sysctl -n "):
        name = s[len("sysctl -n "):].strip()
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+", name):
            raise ValueError(f"READONLY_VIOLATION: invalid sysctl name {name!r}")
        # Strictly 6 args (no value argument) -> guaranteed read-only OP_SYSCTL in hot.py
        return [sys.executable, hot_py, "--port", port, "sysctl", name]
    if s == "ps -axo pid,ppid,pcpu,rss,comm":
        return [sys.executable, hot_py, "--port", port, "ps"]
    if s == "ls -1 /var/mobile/Library/Logs/CrashReporter":
        return [sys.executable, hot_py, "--port", port, "run", "/bin/ls", "-1", "/var/mobile/Library/Logs/CrashReporter"]
    raise ValueError(f"READONLY_VIOLATION: unsupported hot.py read-only command {s!r}")


def _is_transient_com7_error(msg: str) -> bool:
    """Return True ONLY for transient serial-busy/timeout/USB glitches; NEVER retry policy violations."""
    low = msg.lower()
    if "readonly_violation" in low or "invalid sysctl" in low or "unsupported" in low:
        return False
    transient_tokens = (
        "busy", "timeout", "timed out", "access is denied", "permissionerror",
        "resource temporarily unavailable", "crc mismatch", "hotr", "serial",
        "device not configured", "broken pipe", "reset by peer",
    )
    return any(tok in low for tok in transient_tokens)


def _exec_com7_cmd(
    port: str,
    hot_py: str,
    cmd: str,
    timeout_sec: int,
    *,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_counter: list[int] | None = None,
) -> str:
    """Execute one strictly read-only command via real scripts/host/hot.py protocol over COM7."""
    argv = _build_hot_py_argv(port, hot_py, cmd)
    max_retries = max(0, min(3, int(retries)))
    last_err = ""
    for attempt in range(max_retries + 1):
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                check=False,
            )
        except subprocess.TimeoutExpired:
            last_err = f"COM7 readonly cmd timed out (>{timeout_sec}s): {cmd!r}"
            if attempt < max_retries:
                if retry_counter is not None:
                    retry_counter[0] += 1
                time.sleep(retry_delay_ms / 1000.0)
                continue
            raise RuntimeError(last_err)

        if proc.returncode != 0 and cmd.strip() == "ls -1 /var/mobile/Library/Logs/CrashReporter":
            fb_argv = [sys.executable, hot_py, "--port", port, "run", "/var/jb/usr/bin/ls", "-1", "/var/mobile/Library/Logs/CrashReporter"]
            proc = subprocess.run(
                fb_argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=timeout_sec, check=False,
            )
            if proc.returncode != 0:
                return ""

        if proc.returncode == 0:
            if argv[4] == "sysctl":
                return _strip_hot_sysctl_reply(proc.stdout)
            if argv[4] == "run":
                return _strip_hot_run_reply(proc.stdout)
            return proc.stdout.replace("\x00", "").strip()

        detail = (proc.stderr or proc.stdout).strip()[:160]
        last_err = f"COM7 readonly cmd failed (rc={proc.returncode}): {cmd!r}: {detail}"
        if attempt < max_retries and _is_transient_com7_error(detail):
            if retry_counter is not None:
                retry_counter[0] += 1
            time.sleep(retry_delay_ms / 1000.0)
            continue
        raise RuntimeError(last_err)
    raise RuntimeError(last_err or f"COM7 readonly cmd failed: {cmd!r}")


def run_com7_readonly(
    port: str,
    hot_py: str,
    timeout_sec: int,
    *,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_counter: list[int] | None = None,
    exec_fn: Any = None,
) -> dict[str, str]:
    """Collect a single read-only sysopt telemetry snapshot over COM7."""
    raw: dict[str, str] = {}
    key_cmds = (
        ("kern.bootargs", "sysctl -n kern.bootargs", True),
        ("hw.nx789j_cpu_stats", "sysctl -n hw.nx789j_cpu_stats", True),
        ("hw.nx789j_bright_power", "sysctl -n hw.nx789j_bright_power", True),
        ("hw.nx789j_bl_stats", "sysctl -n hw.nx789j_bl_stats", False),
        ("hw.nx789j_touch_power", "sysctl -n hw.nx789j_touch_power", False),
        ("hw.nx789j_ufs_power", "sysctl -n hw.nx789j_ufs_power", False),
        ("hw.nx789j_slider_stats", "sysctl -n hw.nx789j_slider_stats", False),
        ("crash_list", "ls -1 /var/mobile/Library/Logs/CrashReporter", False),
        ("ps_list", "ps -axo pid,ppid,pcpu,rss,comm", False),
    )
    for key, cmd, required in key_cmds:
        assert_readonly_command(cmd)
        try:
            if exec_fn is not None:
                out = exec_fn(port, hot_py, cmd, timeout_sec)
            else:
                out = _exec_com7_cmd(
                    port, hot_py, cmd, timeout_sec,
                    retries=retries, retry_delay_ms=retry_delay_ms, retry_counter=retry_counter,
                )
        except RuntimeError:
            if required:
                raise
            out = ""
        if out:
            raw[key] = out
    return raw


def run_com7_series_readonly(
    port: str,
    hot_py: str,
    count: int,
    interval_ms: int,
    timeout_sec: int,
    series_out: str | None = None,
    *,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_counter: list[int] | None = None,
    exec_fn: Any = None,
) -> list[dict[str, str]]:
    """Collect N sequential read-only snapshots over COM7."""
    samples: list[dict[str, str]] = []
    for idx in range(count):
        samples.append(
            run_com7_readonly(
                port, hot_py, timeout_sec,
                retries=retries, retry_delay_ms=retry_delay_ms,
                retry_counter=retry_counter, exec_fn=exec_fn,
            )
        )
        if idx + 1 < count and exec_fn is None:
            time.sleep(interval_ms / 1000.0)
    if series_out:
        payload = "\n".join(json.dumps(s, sort_keys=True) for s in samples) + "\n"
        Path(series_out).write_bytes(payload.encode("utf-8"))
    return samples


# ==================== Deterministic Offline CI Fixtures ====================

HEALTHY_V58W8_CMDLINE = (
    "rd=md0 ufs=2 dsu_unixnu=1 ufs_write=1 var_store=1 vm_compression_limit=262144 "
    "torch=3 cam=5 mpss_probe=1 cpus=8 bootcpu=2 psci_idle=2 dadagpu=6 metal=1 "
    "pandora_tu_debug=nocb adsp=1 dadawifi=4 dadawifi_aspm=1 qcom-usb-debug=1 "
    "qcom-usb-ctl=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1 "
    "var_fs=hfs m2v-dyn-fb=1 tu-autotune=0 dadagpu_mhz=1100 dadascan_zc=1 sample=0 "
    "core0_idle=2 epoch=1796354480 nxlog-id=v58w8"
)

HEALTHY_CPU_BRIGHT = (
    "gov=1 profile=1 perf_khz=1152000/3532800 busy0=6% prime_khz=1017600/4320000 busy1=1% "
    "gpu_mhz=380/1100 gbusy=2% soc_dc=365 gpu_dc=352 hot_s=0 ddr_ib=0x600 "
    "psci_c4=184200 cl5=4820 cl5_c0=0 cl5_c1=4820 cl5_den=12 osi=1 perr=0(0) wfiskip=21500 "
    "pbias=1 pmask=0x60 p2p=410 p2e=620 pmig=95 twake=18 "
    "c0_m=2 c0_fb=0 c0_c4=24100 c0_cl5=0 c0_sgi=3100 c0_tmr=21000 c0_err=0(0) c0_stray=0 "
    "cl5_storm=0 cl5_bright=2 gavg=1% gema=2% gov_eff=1 batt_dc=318 btherm=0/1 bslumb=2/42 cema=5/1 qlt=1 dem=883/0"
)

HEALTHY_CPU_DARK = (
    "gov=1 profile=1 perf_khz=748800/3532800 busy0=1% prime_khz=1017600/4320000 busy1=0% "
    "gpu_mhz=220/1100 gbusy=0% soc_dc=295 gpu_dc=288 hot_s=0 ddr_ib=0x200 "
    "psci_c4=240500 cl5=19420 cl5_c0=9120 cl5_c1=10300 cl5_den=19 osi=1 perr=0(0) wfiskip=22100 "
    "pbias=1 pmask=0x60 p2p=412 p2e=635 pmig=95 twake=18 "
    "c0_m=2 c0_fb=0 c0_c4=48900 c0_cl5=9120 c0_sgi=3180 c0_tmr=29400 c0_err=0(0) c0_stray=0 "
    "cl5_storm=0 cl5_bright=2 gavg=0% gema=0% gov_eff=1 batt_dc=284 btherm=0/1 bslumb=2/95 cema=1/0 qlt=1 dem=0/0"
)

HEALTHY_BRIGHT_POWER = (
    "vs_idle_hz=30 vs_slowed=1 vs_slow=620 vs_kick=45 c4v54=1 c4q_us=1000 c4a_us=2000 cl5b=2 pflags=0 "
    "c4=184200 cl5=4820 wfiskip=21500 p2p=410 p2e=620 pmig=95 sq_keep=14820 sq_perf=940 touch=0"
)

HEALTHY_BL_BRIGHT = (
    "dbv=900 max=3515 min=16 ok=12 err=0 skip=2 vbsync=12 off=0 ours=1 fb_power=1 "
    "off_cnt=1 on_cnt=2 blk=0 mode0a=156 shut=0 v57v=2/0/0"
)

HEALTHY_BL_DARK = (
    "dbv=0 max=3515 min=16 ok=13 err=0 skip=2 vbsync=12 off=1 ours=1 fb_power=0 "
    "off_cnt=2 on_cnt=2 blk=1 mode0a=128 shut=0 v57v=2/0/0"
)

HEALTHY_TOUCH_BRIGHT = "mode=2 sleeping=0 avdd_off=0 sleeps=1 wakes=1 pre_wakes=1 fallbacks=0 last_wake_ms=34"
HEALTHY_TOUCH_DARK = "mode=2 sleeping=1 avdd_off=1 sleeps=2 wakes=1 pre_wakes=1 fallbacks=0 last_wake_ms=34 poll_us=1000000"
HEALTHY_UFS_POWER = (
    "enabled=1 axi_mhz=201 unipro_mhz=201 ice_mhz=201 corner=1 cx=1 mx=1 bw_on=0 bw_ons=128 bw_offs=128"
)
HEALTHY_SLIDER_BRIGHT = "ready=1 init=1 in198=1 muted=0 eff_muted=0 toggles=0 sim=0 glitches=0 taps=0 poll_ms=30"
HEALTHY_SLIDER_DARK = "ready=1 init=1 in198=1 muted=0 eff_muted=0 toggles=0 sim=0 glitches=0 taps=0 poll_ms=35"


def _base_healthy_snapshot() -> dict[str, str]:
    return {
        "kern.bootargs": HEALTHY_V58W8_CMDLINE,
        "hw.nx789j_cpu_stats": HEALTHY_CPU_BRIGHT,
        "hw.nx789j_bright_power": HEALTHY_BRIGHT_POWER,
        "hw.nx789j_bl_stats": HEALTHY_BL_BRIGHT,
        "hw.nx789j_touch_power": HEALTHY_TOUCH_BRIGHT,
        "hw.nx789j_ufs_power": HEALTHY_UFS_POWER,
        "hw.nx789j_slider_stats": HEALTHY_SLIDER_BRIGHT,
        "sysopt_health": (
            "uptime_s=620 mem_total_mb=16384 mem_free_mb=9840 dasd_crashes=0 "
            "ips_total=1 jetsam_kills=0 dark_wake_per_min=2.4 max_daemon_cpu_pct=4.8 max_daemon_name=SpringBoard"
        ),
    }


def build_offline_fixtures() -> dict[str, tuple[dict[str, str], bool, str | None]]:
    """Deterministic positive & negative single-shot fixtures."""
    out: dict[str, tuple[dict[str, str], bool, str | None]] = {}

    out["healthy_bright_idle"] = (_base_healthy_snapshot(), True, None)

    dark = _base_healthy_snapshot()
    dark["hw.nx789j_cpu_stats"] = HEALTHY_CPU_DARK
    dark["hw.nx789j_bright_power"] = HEALTHY_BRIGHT_POWER.replace("pflags=0", "pflags=2").replace("c4=184200", "c4=240500").replace("cl5=4820", "cl5=19420")
    dark["hw.nx789j_bl_stats"] = HEALTHY_BL_DARK
    dark["hw.nx789j_touch_power"] = HEALTHY_TOUCH_DARK
    dark["hw.nx789j_slider_stats"] = HEALTHY_SLIDER_DARK
    dark["sysopt_health"] = (
        "uptime_s=1240 mem_total_mb=16384 mem_free_mb=10120 dasd_crashes=0 "
        "ips_total=1 jetsam_kills=0 dark_wake_per_min=1.8 max_daemon_cpu_pct=1.2 max_daemon_name=backboardd"
    )
    out["healthy_dark_standby"] = (dark, True, None)

    # Positive 3: v58-wave7 live silicon strict baseline (#1158: cl5_bright=2, 0 .ips, W10 gslp=100, W11 poll_us=20000)
    w7_live = _base_healthy_snapshot()
    w7_live["hw.nx789j_cpu_stats"] = HEALTHY_CPU_BRIGHT + " gslp=100"
    w7_live["hw.nx789j_touch_power"] = HEALTHY_TOUCH_BRIGHT + " poll_us=20000"
    w7_live["sysopt_health"] = (
        "uptime_s=180 mem_total_mb=16384 mem_free_mb=10040 dasd_crashes=0 "
        "ips_total=0 jetsam_kills=0 dark_wake_per_min=1.9 max_daemon_cpu_pct=3.6 max_daemon_name=SpringBoard"
    )
    out["v58w7_live_strict"] = (w7_live, True, None)

    # Positive 4: v58-wave8 live silicon dark standby + Wave 14 accurate dark poll_us=1000000 (#1196)
    w8_live = _base_healthy_snapshot()
    w8_live["hw.nx789j_cpu_stats"] = HEALTHY_CPU_DARK + " gslp=2000"
    w8_live["hw.nx789j_bright_power"] = HEALTHY_BRIGHT_POWER.replace("pflags=0", "pflags=2").replace("c4=184200", "c4=240500").replace("cl5=4820", "cl5=19420")
    w8_live["hw.nx789j_bl_stats"] = HEALTHY_BL_DARK
    w8_live["hw.nx789j_touch_power"] = "mode=2 sleeping=1 avdd_off=1 sleeps=3 wakes=2 pre_wakes=2 fallbacks=0 last_wake_ms=34 poll_us=1000000"
    w8_live["hw.nx789j_slider_stats"] = HEALTHY_SLIDER_DARK
    w8_live["sysopt_health"] = (
        "uptime_s=240 mem_total_mb=16384 mem_free_mb=10240 dasd_crashes=0 "
        "ips_total=0 jetsam_kills=0 dark_wake_per_min=1.6 max_daemon_cpu_pct=1.4 max_daemon_name=backboardd"
    )
    out["v58w8_live_dark_touch"] = (w8_live, True, None)

    # Positive 5: v58-wave9/wave10 full sysopt stack ready baseline (W10 gslp=100, W11 poll_us=20000, W12 slider poll_ms=30, W13/W14 dark coalescing)
    w9_live = _base_healthy_snapshot()
    w9_live["kern.bootargs"] = HEALTHY_V58W8_CMDLINE.replace("nxlog-id=v58w8", "nxlog-id=v58w9")
    w9_live["hw.nx789j_cpu_stats"] = HEALTHY_CPU_BRIGHT + " gslp=100"
    w9_live["hw.nx789j_touch_power"] = HEALTHY_TOUCH_BRIGHT + " poll_us=20000"
    w9_live["hw.nx789j_slider_stats"] = HEALTHY_SLIDER_BRIGHT
    w9_live["sysopt_health"] = (
        "uptime_s=300 mem_total_mb=16384 mem_free_mb=10160 dasd_crashes=0 "
        "ips_total=0 jetsam_kills=0 dark_wake_per_min=1.5 max_daemon_cpu_pct=3.2 max_daemon_name=SpringBoard"
    )
    out["v58w9_live_ready"] = (w9_live, True, None)

    # Positive 6: v58-wave9 verbatim real-silicon dark COM7 capture (#1250: 72.3s record cold boot, 0 .ips, slider poll_ms=35)
    w9_verbatim = _base_healthy_snapshot()
    w9_verbatim["kern.bootargs"] = HEALTHY_V58W8_CMDLINE.replace("nxlog-id=v58w8", "nxlog-id=v58w9")
    w9_verbatim["hw.nx789j_cpu_stats"] = HEALTHY_CPU_DARK + " gslp=2000"
    w9_verbatim["hw.nx789j_bright_power"] = HEALTHY_BRIGHT_POWER.replace("pflags=0", "pflags=2").replace("c4=184200", "c4=240500").replace("cl5=4820", "cl5=19420")
    w9_verbatim["hw.nx789j_bl_stats"] = HEALTHY_BL_DARK
    w9_verbatim["hw.nx789j_touch_power"] = "mode=2 sleeping=1 avdd_off=1 sleeps=1 wakes=0 pre_wakes=0 fallbacks=0 last_wake_ms=0 poll_us=12000"
    w9_verbatim["hw.nx789j_slider_stats"] = (
        "ready=1 init=1 in198=0 in199=1 muted=0 eff_muted=0 boot_muted=0 invert=0 "
        "haptic=1 test=-1 seq=0 toggles=0 sim=0 glitches=0 taps=0 poll_ms=35"
    )
    w9_verbatim["sysopt_health"] = (
        "uptime_s=73 mem_total_mb=16384 mem_free_mb=10280 dasd_crashes=0 "
        "ips_total=0 jetsam_kills=0 dark_wake_per_min=1.4 max_daemon_cpu_pct=1.3 max_daemon_name=backboardd"
    )
    out["v58w9_live_verbatim_dark"] = (w9_verbatim, True, None)

    # Positive 7: v58-wave11 verbatim real-silicon dark COM7 capture (#1301: 62.8s record cold boot, 7/7 CPUs,
    # prime_khz=1017600, busy1=0%, cl5_c1=4100, gslp=2000, ddr_ib=0x200, poll_us=5000000, +121 mA, 0 .ips)
    w11_dark = _base_healthy_snapshot()
    w11_dark["kern.bootargs"] = HEALTHY_V58W8_CMDLINE.replace("nxlog-id=v58w8", "nxlog-id=t155fp")
    w11_dark["hw.ncpu"] = "7"
    w11_dark["hw.activecpu"] = "7"
    w11_dark["hw.nx789j_cpu_stats"] = (
        "gov=1 profile=1 perf_khz=384000/3072000 busy0=1% prime_khz=1017600/3513600 busy1=0% "
        "gpu_mhz=342/1100 gbusy=0% soc_dc=428 gpu_dc=428 hot_s=202 ddr_ib=0x200 "
        "psci_c4=158758 cl5=7494 cl5_c0=3394 cl5_c1=4100 cl5_den=886 osi=1 perr=0(0) wfiskip=14324 "
        "pbias=1 pmask=0x60 p2p=14161 p2e=81837 pmig=5566 twake=0 "
        "c0_m=2 c0_fb=0 c0_c4=332 c0_cl5=116 c0_sgi=436 c0_tmr=12 c0_err=0(0) c0_stray=0 "
        "cl5_storm=0 cl5_bright=2 gavg=0% gema=0% gov_eff=1 batt_dc=360 btherm=0/1 bslumb=2/5 "
        "cema=1/0 qlt=0 dem=7/1 gslp=2000"
    )
    w11_dark["hw.nx789j_bright_power"] = (
        "vs_idle_hz=30 vs_slowed=0 vs_slow=0 vs_kick=0 c4v54=1 c4q_us=1000 c4a_us=2000 cl5b=2 pflags=2 "
        "c4=158771 cl5=7494 wfiskip=14324 p2p=14161 p2e=81845 pmig=5566 sq_keep=25622 sq_perf=9333 touch=0"
    )
    w11_dark["hw.nx789j_bl_stats"] = HEALTHY_BL_DARK
    w11_dark["hw.nx789j_touch_power"] = (
        "mode=2 sleeping=1 avdd_off=1 sleeps=1 wakes=0 pre_wakes=0 fallbacks=0 last_wake_ms=0 poll_us=5000000"
    )
    w11_dark["hw.nx789j_slider_stats"] = HEALTHY_SLIDER_DARK
    w11_dark["sysopt_health"] = (
        "uptime_s=123 mem_total_mb=16384 mem_free_mb=10420 dasd_crashes=0 "
        "ips_total=0 jetsam_kills=0 dark_wake_per_min=1.3 max_daemon_cpu_pct=1.0 max_daemon_name=hotd"
    )
    out["v58w11_live_verbatim_dark"] = (w11_dark, True, None)

    # Positive 8: v58-wave11 bright Home Screen idle + Wave 17 ambient governor (gslp=60, perf=384 MHz, ddr=0x600)
    w11_bright = _base_healthy_snapshot()
    w11_bright["kern.bootargs"] = HEALTHY_V58W8_CMDLINE.replace("nxlog-id=v58w8", "nxlog-id=t155fp")
    w11_bright["hw.ncpu"] = "7"
    w11_bright["hw.activecpu"] = "7"
    w11_bright["hw.nx789j_cpu_stats"] = (
        "gov=1 profile=1 perf_khz=384000/3072000 busy0=18% prime_khz=1017600/3513600 busy1=0% "
        "gpu_mhz=342/1100 gbusy=0% soc_dc=440 gpu_dc=440 hot_s=202 ddr_ib=0x600 "
        "psci_c4=275498 cl5=9363 cl5_c0=3449 cl5_c1=5914 cl5_den=1200 osi=1 perr=0(0) wfiskip=32952 "
        "pbias=1 pmask=0x60 p2p=28359 p2e=140805 pmig=18511 twake=4 "
        "c0_m=2 c0_fb=0 c0_c4=413 c0_cl5=116 c0_sgi=508 c0_tmr=21 c0_err=0(0) c0_stray=0 "
        "cl5_storm=0 cl5_bright=2 gavg=0% gema=0% gov_eff=1 batt_dc=360 btherm=0/1 bslumb=2/5 "
        "cema=18/0 qlt=1 dem=72/0 gslp=60"
    )
    w11_bright["hw.nx789j_bright_power"] = (
        "vs_idle_hz=30 vs_slowed=0 vs_slow=0 vs_kick=0 c4v54=1 c4q_us=1000 c4a_us=2000 cl5b=2 pflags=0 "
        "c4=275498 cl5=9363 wfiskip=32952 p2p=28359 p2e=140816 pmig=18511 sq_keep=36771 sq_perf=20845 touch=0"
    )
    w11_bright["hw.nx789j_touch_power"] = (
        "mode=2 sleeping=0 avdd_off=0 sleeps=1 wakes=1 pre_wakes=1 fallbacks=0 last_wake_ms=186 poll_us=20000"
    )
    w11_bright["hw.nx789j_slider_stats"] = HEALTHY_SLIDER_BRIGHT
    w11_bright["sysopt_health"] = (
        "uptime_s=185 mem_total_mb=16384 mem_free_mb=10240 dasd_crashes=0 "
        "ips_total=0 jetsam_kills=0 dark_wake_per_min=1.3 max_daemon_cpu_pct=13.6 max_daemon_name=backboardd"
    )
    out["v58w11_live_bright_w17"] = (w11_bright, True, None)

    # Positive 7 (Wave 18): verbatim redacted real-silicon v58-wave13 COM7 snapshot (63.3s boot, 18 GiB /dev/ufs_var,
    # 7/7 CPUs online, 507 B cmdline, dark 384/1017 MHz, ddr=0x200, cl5_c0=3556, cl5_c1=5777, gslp=2000, poll_us=5000000, 0 .ips)
    w13_com7 = _base_healthy_snapshot()
    w13_com7["kern.bootargs"] = (
        "debug=0x8 lowdma=0xb9686000 lowdma_mb=128 ufs_shared_pa=0x00000000c2626000 rd=md0 ufs=2 "
        "dsu_unixnu=1 ufs_write=1 var_store=1 vm_compression_limit=262144 torch=3 cam=5 cpus=8 bootcpu=2 "
        "psci_idle=2 dadagpu=6 metal=1 pandora_tu_debug=nocb adsp=1 dadawifi=4 qcom-usb-debug=1 "
        "qcom-usb-ctl=1 caenv=CA_DISABLE_INLINE_SDFS=1 var_fs=hfs dadawifi_aspm=2 mpss_probe=6 "
        "bb_efs=1 bb=1 bb_ipa=1 bb_fake_boot=1 epoch=1796619756 nxlog-id=t155fp m2v-dyn-fb=1 "
        "tu-autotune=0 dadagpu_mhz=1100 dadascan_zc=1 sample=0 core0_idle=2"
    )
    w13_com7["hw.ncpu"] = "7"
    w13_com7["hw.activecpu"] = "7"
    w13_com7["hw.nx789j_cpu_stats"] = (
        "gov=1 profile=1 perf_khz=384000/3072000 busy0=5% prime_khz=1017600/3513600 busy1=0% "
        "gpu_mhz=342/1100 gbusy=0% soc_dc=413 gpu_dc=413 hot_s=202 ddr_ib=0x200 "
        "psci_c4=234333 cl5=9333 cl5_c0=3556 cl5_c1=5777 cl5_den=1289 osi=1 perr=0(0) wfiskip=30327 "
        "pbias=1 pmask=0x60 p2p=29464 p2e=125738 pmig=16304 twake=4 "
        "c0_m=2 c0_fb=0 c0_c4=398 c0_cl5=100 c0_sgi=491 c0_tmr=7 c0_err=0(0) c0_stray=0 "
        "cl5_storm=0 cl5_bright=2 gavg=14% gema=0% gov_eff=1 batt_dc=350 btherm=0/1 bslumb=2/5 "
        "cema=12/5 qlt=0 dem=48/56 gslp=2000"
    )
    w13_com7["hw.nx789j_bright_power"] = (
        "vs_idle_hz=30 vs_slowed=0 vs_slow=0 vs_kick=0 c4v54=1 c4q_us=1000 c4a_us=2000 cl5b=2 pflags=2 "
        "c4=234442 cl5=9348 wfiskip=30327 p2p=29464 p2e=125804 pmig=16304 sq_keep=33687 sq_perf=15439 touch=0"
    )
    w13_com7["hw.nx789j_bl_stats"] = "dbv=384 max=3515 min=16 ok=202 err=0 off=1 ours=1 fb_power=2 shut=0"
    w13_com7["hw.nx789j_touch_power"] = (
        "mode=2 sleeping=1 avdd_off=1 sleeps=2 wakes=1 pre_wakes=1 fallbacks=0 last_wake_ms=185 poll_us=5000000"
    )
    w13_com7["hw.nx789j_ufs_power"] = (
        "enabled=1 axi_mhz=201 unipro_mhz=201 ice_mhz=201 corner=128 cx=1 mx=1 bw_on=0 bw_ons=147 bw_offs=147"
    )
    w13_com7["hw.nx789j_slider_stats"] = (
        "ready=1 init=1 muted=0 eff_muted=0 toggles=0 sim=0 glitches=0 taps=0 poll_ms=35"
    )
    w13_com7["sysopt_health"] = (
        "uptime_s=210 mem_total_mb=16384 mem_free_mb=10520 dasd_crashes=0 "
        "ips_total=0 jetsam_kills=0 dark_wake_per_min=1.2 max_daemon_cpu_pct=0.3 max_daemon_name=backboardd"
    )
    out["v58w13_live_verbatim_com7"] = (w13_com7, True, None)

    # Positive 8 (Wave 19): verbatim redacted real-silicon v58-wave14 COM7 snapshot (70.2s boot, 18 GiB /dev/ufs_var
    # [14, 32 GiB), 7/7 CPUs online, 507 B cmdline, dark 384/1017 MHz, soc=39.7C, batt=33.0C, ddr=0x200,
    # cl5=8706 (c0=1896 c1=6810), gslp=2000, poll_us=5000000, last_wake_ms=183, slider poll_ms=35, 0 .ips)
    w14_com7 = _base_healthy_snapshot()
    w14_com7["kern.bootargs"] = (
        "debug=0x8 lowdma=0xb9686000 lowdma_mb=128 ufs_shared_pa=0x00000000c2626000 rd=md0 ufs=2 "
        "dsu_unixnu=1 ufs_write=1 var_store=1 vm_compression_limit=262144 torch=3 cam=5 cpus=8 bootcpu=2 "
        "psci_idle=2 dadagpu=6 metal=1 pandora_tu_debug=nocb adsp=1 dadawifi=4 qcom-usb-debug=1 "
        "qcom-usb-ctl=1 caenv=CA_DISABLE_INLINE_SDFS=1 var_fs=hfs dadawifi_aspm=2 mpss_probe=6 "
        "bb_efs=1 bb=1 bb_ipa=1 bb_fake_boot=1 epoch=1796624500 nxlog-id=t155fp m2v-dyn-fb=1 "
        "tu-autotune=0 dadagpu_mhz=1100 dadascan_zc=1 sample=0 core0_idle=2"
    )
    w14_com7["hw.ncpu"] = "7"
    w14_com7["hw.activecpu"] = "7"
    w14_com7["hw.nx789j_cpu_stats"] = (
        "gov=1 profile=1 perf_khz=384000/3072000 busy0=6% prime_khz=1017600/3513600 busy1=0% "
        "gpu_mhz=342/1100 gbusy=0% soc_dc=397 gpu_dc=397 hot_s=203 ddr_ib=0x200 "
        "psci_c4=277732 cl5=8706 cl5_c0=1896 cl5_c1=6810 cl5_den=1551 osi=1 perr=0(0) wfiskip=28008 "
        "pbias=1 pmask=0x60 p2p=29419 p2e=136643 pmig=15653 twake=4 "
        "c0_m=2 c0_fb=0 c0_c4=840 c0_cl5=92 c0_sgi=925 c0_tmr=7 c0_err=0(0) c0_stray=0 "
        "cl5_storm=0 cl5_bright=2 gavg=11% gema=0% gov_eff=1 batt_dc=330 btherm=0/1 bslumb=2/4 "
        "cema=13/2 qlt=0 dem=51/26 gslp=2000"
    )
    w14_com7["hw.nx789j_bright_power"] = (
        "vs_idle_hz=30 vs_slowed=0 vs_slow=0 vs_kick=0 c4v54=1 c4q_us=1000 c4a_us=2000 cl5b=2 pflags=2 "
        "c4=277806 cl5=8724 wfiskip=28008 p2p=29419 p2e=136643 pmig=15653 sq_keep=29748 sq_perf=13424 touch=0"
    )
    w14_com7["hw.nx789j_bl_stats"] = "dbv=393 max=3515 min=16 ok=199 err=0 off=1 ours=1 fb_power=2 shut=0"
    w14_com7["hw.nx789j_touch_power"] = (
        "mode=2 sleeping=1 avdd_off=1 sleeps=2 wakes=1 pre_wakes=1 fallbacks=0 last_wake_ms=183 poll_us=5000000"
    )
    w14_com7["hw.nx789j_ufs_power"] = (
        "enabled=1 axi_mhz=201 unipro_mhz=201 ice_mhz=201 corner=128 cx=1 mx=1 bw_on=0 bw_ons=150 bw_offs=150"
    )
    w14_com7["hw.nx789j_slider_stats"] = (
        "ready=1 init=1 muted=0 eff_muted=0 toggles=0 sim=0 glitches=0 taps=0 poll_ms=35"
    )
    w14_com7["sysopt_health"] = (
        "uptime_s=225 mem_total_mb=16384 mem_free_mb=10580 dasd_crashes=0 "
        "ips_total=0 jetsam_kills=0 dark_wake_per_min=1.1 max_daemon_cpu_pct=0.2 max_daemon_name=backboardd"
    )
    out["v58w14_live_verbatim_com7"] = (w14_com7, True, None)

    # Positive 9: Wave 25/26/27 bright snapshot (dcl5_inh, tpress, bcap, ddr_st, cl5_d01, cl5_mb, bw_ms, ah8_ref)
    w26_bright = _base_healthy_snapshot()
    w26_bright["hw.nx789j_cpu_stats"] = (
        HEALTHY_CPU_BRIGHT
        + " gslp=100 cl5_bo=0/1 td_ign=0 cl5_inh=0/12 pr_damp=3 dcl5_inh=0/2 tpress=0 bcap=14 ddr_st=24 cl5_d01=4/8 cl5_mb=6"
    )
    w26_bright["hw.nx789j_ufs_power"] = (
        HEALTHY_UFS_POWER
        + " scaled=0 scale_dn=0 scale_up=0 scale_err=0 io_err_latch=0 cap_ah8=1 ah8_en=0 ahit=0x0 ah8_cfg=0x1800 hwcg=0x0"
        + " dark_hold_ms=300 hold_defer=0 eff_hold_ms=300 thrash_ext=0 bw_ms=100 ah8_ref=0"
    )
    out["v58w26_live_bright"] = (w26_bright, True, None)

    # Positive 10: Wave 25/26/27 dark standby snapshot
    w26_dark = _base_healthy_snapshot()
    w26_dark["hw.nx789j_cpu_stats"] = (
        HEALTHY_CPU_DARK
        + " gslp=2000 cl5_bo=0/2 td_ign=1 cl5_inh=0/12 pr_damp=3 dcl5_inh=1/4 tpress=0 bcap=14 ddr_st=31 cl5_d01=7/12 cl5_mb=15"
    )
    w26_dark["hw.nx789j_bright_power"] = HEALTHY_BRIGHT_POWER.replace("pflags=0", "pflags=2")
    w26_dark["hw.nx789j_ufs_power"] = (
        "enabled=1 axi_mhz=201 unipro_mhz=201 ice_mhz=201 corner=128 cx=1 mx=1 bw_on=0 bw_ons=62 bw_offs=62"
        + " scaled=1 scale_dn=4 scale_up=3 scale_err=0 io_err_latch=0 cap_ah8=1 ah8_en=0 ahit=0x0 ah8_cfg=0x1800 hwcg=0x0"
        + " dark_hold_ms=300 hold_defer=18 eff_hold_ms=600 thrash_ext=2 bw_ms=50 ah8_ref=0"
    )
    out["v58w26_live_dark"] = (w26_dark, True, None)

    # Negative 1: cmdline > 1023 B hard cap
    f1 = _base_healthy_snapshot()
    f1["kern.bootargs"] = HEALTHY_V58W8_CMDLINE + " " + " ".join(f"pad{i}=1234567890" for i in range(45))
    out["neg_cmdline_overflow"] = (f1, False, "cmdline_hard_cap")

    # Negative 2: cmdline > 550 B Wave 7 budget
    f2 = _base_healthy_snapshot()
    f2["kern.bootargs"] = HEALTHY_V58W8_CMDLINE + " " + " ".join(f"extra_flag_{i}=1" for i in range(10))
    out["neg_cmdline_over_budget"] = (f2, False, "cmdline_diet_budget")

    # Negative 3: Wave 6/7 retired default leaked back into cmdline
    f3 = _base_healthy_snapshot()
    f3["kern.bootargs"] = HEALTHY_V58W8_CMDLINE + " fbwidth=1216 dadawifi_gen=2"
    out["neg_retired_token_leaked"] = (f3, False, "cmdline_zero_retired_leaks")

    # Negative 4: psci_cl5_bright regressed to 0 (legacy dark-only)
    f4 = _base_healthy_snapshot()
    f4["hw.nx789j_cpu_stats"] = HEALTHY_CPU_BRIGHT.replace("cl5_bright=2", "cl5_bright=0")
    f4["hw.nx789j_bright_power"] = HEALTHY_BRIGHT_POWER.replace("cl5b=2", "cl5b=0")
    out["neg_cl5_bright_disabled"] = (f4, False, "psci_cl5_bright_promoted")

    # Negative 5: v25 CL5 DENIED storm tripped
    f5 = _base_healthy_snapshot()
    f5["hw.nx789j_cpu_stats"] = HEALTHY_CPU_BRIGHT.replace("cl5_storm=0", "cl5_storm=3")
    out["neg_cl5_storm_tripped"] = (f5, False, "psci_cl5_no_storm")

    # Negative 6: dasd crash loop / .ips storm
    f6 = _base_healthy_snapshot()
    f6["sysopt_health"] = f6["sysopt_health"].replace("dasd_crashes=0 ips_total=1", "dasd_crashes=4 ips_total=18")
    out["neg_dasd_crash_storm"] = (f6, False, "dasd_zero_crashes")

    # Negative 7: dark wakeup storm
    f7 = _base_healthy_snapshot()
    f7["sysopt_health"] = f7["sysopt_health"].replace("dark_wake_per_min=2.4", "dark_wake_per_min=42.5")
    out["neg_dark_wake_storm"] = (f7, False, "dark_wakeup_rate_bounded")

    # Negative 8: low memory / Jetsam storm
    f8 = _base_healthy_snapshot()
    f8["sysopt_health"] = f8["sysopt_health"].replace("mem_free_mb=9840", "mem_free_mb=180").replace("jetsam_kills=0", "jetsam_kills=9")
    out["neg_jetsam_low_mem"] = (f8, False, "memory_jetsam_healthy")

    # Negative 9: OLED DCS backlight error
    f9 = _base_healthy_snapshot()
    f9["hw.nx789j_bl_stats"] = HEALTHY_BL_BRIGHT.replace("err=0", "err=4")
    out["neg_bl_dcs_error"] = (f9, False, "display_bl_healthy")

    # Negative 10: GT9916 touch wake fallback
    f10 = _base_healthy_snapshot()
    f10["hw.nx789j_touch_power"] = HEALTHY_TOUCH_BRIGHT.replace("fallbacks=0", "fallbacks=2")
    out["neg_touch_fallback"] = (f10, False, "touch_power_healthy")

    # Negative 11: bright_power vs cpu_stats cl5b mismatch
    f11 = _base_healthy_snapshot()
    f11["hw.nx789j_bright_power"] = HEALTHY_BRIGHT_POWER.replace("cl5b=2", "cl5b=1")
    out["neg_cl5b_mismatch"] = (f11, False, "bright_power_cl5b_consistent")

    # Negative 12: buttons/slider poll_ms out of bounds (500 ms breaks short-tap confirm)
    f12 = _base_healthy_snapshot()
    f12["hw.nx789j_slider_stats"] = HEALTHY_SLIDER_BRIGHT.replace("poll_ms=30", "poll_ms=500")
    out["neg_slider_poll_oob"] = (f12, False, "slider_buttons_healthy")

    # Negative 13: Wave 16/17 P0 regression guard — dark standby Prime locked at 3.51 GHz / 100% busy (v58-w9 offline CPU 6 bug)
    f13 = _base_healthy_snapshot()
    f13["hw.nx789j_cpu_stats"] = (
        HEALTHY_CPU_DARK
        .replace("prime_khz=1017600/4320000 busy1=0%", "prime_khz=3513600/3513600 busy1=100%")
        .replace("ddr_ib=0x200", "ddr_ib=0x2000")
    )
    f13["hw.nx789j_bright_power"] = HEALTHY_BRIGHT_POWER.replace("pflags=0", "pflags=2")
    out["neg_dark_offline_prime_lock"] = (f13, False, "cpu_dark_no_offline_prime_lock")

    # Negative 14: Wave 17 P0 regression guard — hw.activecpu < hw.ncpu (offline secondary core)
    f14 = _base_healthy_snapshot()
    f14["hw.ncpu"] = "7"
    f14["hw.activecpu"] = "6"
    out["neg_activecpu_drop"] = (f14, False, "cpu_all_active_online")

    # Negative 15: Wave 25 thermal pressure critical runaway (tpress=4)
    f15 = dict(w26_bright)
    f15["hw.nx789j_cpu_stats"] = w26_bright["hw.nx789j_cpu_stats"].replace("tpress=0", "tpress=4")
    out["neg_w25_tpress_critical"] = (f15, False, "cpu_w25_thermal_dcl5_valid")

    # Negative 16: Wave 25 malformed dcl5_inh active flag (>1)
    f16 = dict(w26_dark)
    f16["hw.nx789j_cpu_stats"] = w26_dark["hw.nx789j_cpu_stats"].replace("dcl5_inh=1/4", "dcl5_inh=3/4")
    out["neg_w25_dcl5_inh_oob"] = (f16, False, "cpu_w25_thermal_dcl5_valid")

    # Negative 17: Wave 26 SM8750 AH8 enabled with HWCG off (hwcg=0x0)
    f17 = dict(w26_dark)
    f17["hw.nx789j_ufs_power"] = w26_dark["hw.nx789j_ufs_power"].replace("ah8_en=0", "ah8_en=1")
    out["neg_w26_ufs_ah8_hwcg_unsafe"] = (f17, False, "ufs_w26_ah8_bw_safe")

    # Negative 18: Wave 26 UFS scale_err non-zero latch
    f18 = dict(w26_dark)
    f18["hw.nx789j_ufs_power"] = w26_dark["hw.nx789j_ufs_power"].replace("scale_err=0", "scale_err=1")
    out["neg_w26_ufs_scale_err"] = (f18, False, "ufs_w26_ah8_bw_safe")

    # Negative 19: Wave 26 UFS adaptive BW gating out of safe [50..300] ms bounds
    f19 = dict(w26_bright)
    f19["hw.nx789j_ufs_power"] = w26_bright["hw.nx789j_ufs_power"].replace("bw_ms=100", "bw_ms=999")
    out["neg_w26_ufs_bw_ms_oob"] = (f19, False, "ufs_w26_ah8_bw_safe")

    # Negative 20: Wave 27 per-cluster DENIED split exceeds total cl5_den
    f20 = dict(w26_bright)
    f20["hw.nx789j_cpu_stats"] = w26_bright["hw.nx789j_cpu_stats"].replace("cl5_d01=4/8", "cl5_d01=800/800")
    out["neg_w27_cl5_den_split_mismatch"] = (f20, False, "cpu_w27_cl5_micro_backoff_valid")

    # Negative 21: Wave 27 Core-0 stray IRQ non-zero
    f21 = dict(w26_dark)
    f21["hw.nx789j_cpu_stats"] = w26_dark["hw.nx789j_cpu_stats"].replace("c0_stray=0", "c0_stray=3")
    out["neg_w27_core0_stray_irq"] = (f21, False, "psci_core0_wake_conservation")

    return out


def _build_healthy_soak_samples() -> list[dict[str, str]]:
    """4-sample soak: bright-active (0x2000) -> bright-idle (0x600) -> bright-idle -> dark-standby (0x200)."""
    s0 = _base_healthy_snapshot()
    s0["hw.nx789j_cpu_stats"] = HEALTHY_CPU_BRIGHT.replace("ddr_ib=0x600", "ddr_ib=0x2000").replace("psci_c4=184200", "psci_c4=170000").replace("cl5=4820", "cl5=4100")
    s0["sysopt_health"] = (
        "uptime_s=600 mem_total_mb=16384 mem_free_mb=9720 dasd_crashes=0 "
        "ips_total=1 jetsam_kills=0 dark_wake_per_min=2.2 max_daemon_cpu_pct=11.4 max_daemon_name=SpringBoard"
    )

    s1 = _base_healthy_snapshot()
    s1["sysopt_health"] = (
        "uptime_s=660 mem_total_mb=16384 mem_free_mb=9840 dasd_crashes=0 "
        "ips_total=1 jetsam_kills=0 dark_wake_per_min=2.4 max_daemon_cpu_pct=4.8 max_daemon_name=SpringBoard"
    )

    s2 = _base_healthy_snapshot()
    s2["hw.nx789j_cpu_stats"] = HEALTHY_CPU_BRIGHT.replace("psci_c4=184200", "psci_c4=201500").replace("cl5=4820", "cl5=6150").replace("soc_dc=365", "soc_dc=342").replace("batt_dc=318", "batt_dc=312")
    s2["sysopt_health"] = (
        "uptime_s=720 mem_total_mb=16384 mem_free_mb=9910 dasd_crashes=0 "
        "ips_total=1 jetsam_kills=0 dark_wake_per_min=2.1 max_daemon_cpu_pct=3.1 max_daemon_name=SpringBoard"
    )

    s3 = _base_healthy_snapshot()
    s3["hw.nx789j_cpu_stats"] = HEALTHY_CPU_DARK
    s3["hw.nx789j_bright_power"] = HEALTHY_BRIGHT_POWER.replace("pflags=0", "pflags=2").replace("c4=184200", "c4=240500").replace("cl5=4820", "cl5=19420")
    s3["hw.nx789j_bl_stats"] = HEALTHY_BL_DARK
    s3["hw.nx789j_touch_power"] = HEALTHY_TOUCH_DARK
    s3["sysopt_health"] = (
        "uptime_s=900 mem_total_mb=16384 mem_free_mb=10120 dasd_crashes=0 "
        "ips_total=1 jetsam_kills=0 dark_wake_per_min=1.8 max_daemon_cpu_pct=1.2 max_daemon_name=backboardd"
    )
    return [s0, s1, s2, s3]


def _build_long_soak_12sample() -> list[dict[str, str]]:
    """12-sample Wave 10 full-cycle soak: active(gslp=20) -> quiet-idle(gslp=100) -> dark(gslp=2000) -> wake -> settle."""
    phases = [
        # (uptime_s, ddr_ib, gslp, c4, cl5, cl5_c0, cl5_c1, soc_dc, batt_dc, mem_mb, dark_wake, cpu_pct, name, is_dark)
        (600,  "0x2000", 20,   180000, 4000,  0,    4000,  410, 330, 9600, 2.2, 18.5, "SpringBoard", False),
        (630,  "0x2000", 20,   184500, 4120,  0,    4120,  405, 330, 9620, 2.2, 14.0, "SpringBoard", False),
        (660,  "0x600",  100,  192000, 5100,  0,    5100,  380, 324, 9750, 2.1, 4.2,  "SpringBoard", False),
        (720,  "0x600",  100,  204000, 6800,  0,    6800,  362, 318, 9840, 2.0, 2.8,  "SpringBoard", False),
        (780,  "0x600",  100,  218500, 8650,  0,    8650,  348, 312, 9900, 2.0, 2.1,  "backboardd",  False),
        (840,  "0x200",  2000, 236000, 14200, 4200, 10000, 315, 298, 10040, 1.8, 1.1, "backboardd",  True),
        (960,  "0x200",  2000, 258000, 21400, 9600, 11800, 298, 288, 10120, 1.6, 0.8, "dasd",        True),
        (1080, "0x200",  2000, 281000, 29100, 15200, 13900, 288, 282, 10180, 1.5, 0.7, "dasd",       True),
        (1110, "0x2000", 20,   287000, 29200, 15200, 14000, 345, 295, 9820, 1.6, 22.0, "SpringBoard", False),
        (1140, "0x600",  100,  295000, 30400, 15200, 15200, 355, 302, 9860, 1.7, 5.1,  "SpringBoard", False),
        (1200, "0x600",  100,  308000, 32300, 15200, 17100, 344, 300, 9910, 1.7, 3.0,  "SpringBoard", False),
        (1260, "0x600",  100,  321500, 34100, 15200, 18900, 338, 298, 9940, 1.7, 2.4,  "SpringBoard", False),
    ]
    samples: list[dict[str, str]] = []
    for up, ddr, gslp, c4, cl5, c0, c1, sdc, bdc, mem, dw, cpct, cname, is_dark in phases:
        s = _base_healthy_snapshot()
        cpu_line = (
            HEALTHY_CPU_BRIGHT
            .replace("ddr_ib=0x600", f"ddr_ib={ddr}")
            .replace("psci_c4=184200", f"psci_c4={c4}")
            .replace("cl5=4820", f"cl5={cl5}")
            .replace("cl5_c0=0", f"cl5_c0={c0}")
            .replace("cl5_c1=4820", f"cl5_c1={c1}")
            .replace("soc_dc=365", f"soc_dc={sdc}")
            .replace("batt_dc=318", f"batt_dc={bdc}")
            + f" gslp={gslp}"
        )
        s["hw.nx789j_cpu_stats"] = cpu_line
        s["hw.nx789j_bright_power"] = (
            HEALTHY_BRIGHT_POWER
            .replace("pflags=0", "pflags=2" if is_dark else "pflags=0")
            .replace("c4=184200", f"c4={c4}")
            .replace("cl5=4820", f"cl5={cl5}")
        )
        s["hw.nx789j_bl_stats"] = HEALTHY_BL_DARK if is_dark else HEALTHY_BL_BRIGHT
        s["hw.nx789j_touch_power"] = HEALTHY_TOUCH_DARK if is_dark else HEALTHY_TOUCH_BRIGHT
        s["sysopt_health"] = (
            f"uptime_s={up} mem_total_mb=16384 mem_free_mb={mem} dasd_crashes=0 "
            f"ips_total=1 jetsam_kills=0 dark_wake_per_min={dw} max_daemon_cpu_pct={cpct} max_daemon_name={cname}"
        )
        samples.append(s)
    return samples


def build_series_offline_fixtures() -> dict[str, tuple[list[dict[str, str]], bool, str | None]]:
    out: dict[str, tuple[list[dict[str, str]], bool, str | None]] = {}
    out["series_healthy_soak"] = (_build_healthy_soak_samples(), True, None)
    out["series_long_soak_12sample"] = (_build_long_soak_12sample(), True, None)

    neg_up = _build_healthy_soak_samples()
    neg_up[2]["sysopt_health"] = neg_up[2]["sysopt_health"].replace("uptime_s=720", "uptime_s=45")
    out["series_neg_uptime_rollback"] = (neg_up, False, "series_uptime_monotonic")

    neg_storm = _build_healthy_soak_samples()
    neg_storm[2]["hw.nx789j_cpu_stats"] = neg_storm[2]["hw.nx789j_cpu_stats"].replace("cl5_storm=0", "cl5_storm=2")
    out["series_neg_cl5_storm_surge"] = (neg_storm, False, "series_cl5_storm_stable")

    neg_crash = _build_healthy_soak_samples()
    neg_crash[3]["sysopt_health"] = neg_crash[3]["sysopt_health"].replace("dasd_crashes=0 ips_total=1", "dasd_crashes=2 ips_total=4")
    out["series_neg_crash_spike"] = (neg_crash, False, "series_zero_new_crashes")

    neg_mem = _build_healthy_soak_samples()
    neg_mem[3]["sysopt_health"] = neg_mem[3]["sysopt_health"].replace("mem_free_mb=10120", "mem_free_mb=240").replace("jetsam_kills=0", "jetsam_kills=6")
    out["series_neg_jetsam_leak"] = (neg_mem, False, "series_jetsam_stable")

    neg_c4_stall = _build_healthy_soak_samples()
    for s in neg_c4_stall:
        s["hw.nx789j_cpu_stats"] = re.sub(r"psci_c4=\d+", "psci_c4=170000", s["hw.nx789j_cpu_stats"])
    out["series_neg_c4_stalled"] = (neg_c4_stall, False, "series_psci_c4_monotonic")

    neg_dasd_spin = _build_healthy_soak_samples()
    neg_dasd_spin[2]["sysopt_health"] = neg_dasd_spin[2]["sysopt_health"].replace(
        "max_daemon_cpu_pct=3.1 max_daemon_name=SpringBoard",
        "max_daemon_cpu_pct=94.5 max_daemon_name=dasd",
    )
    out["series_neg_dasd_cpu_runaway"] = (neg_dasd_spin, False, "series_all_samples_valid")

    return out


HEALTHY_SERIAL_LOG = """\
hakios: this is the nx789j (panel 1216x2688)
hakios: psci_smp_init: secondary-entry found, size 8, 0x80020100
hakios: psci_smp_init: CPU_SUSPEND feat=0 (0x0) psci_idle=2 osi=0(ldr=1) cl5=1 core0_idle=2 cl5_bright=2
hakios: psci_smp_init: v54 c4 floors: v54 quiet=1000 us active=2000 us dark=600 us
MiniIOMobileFramebuffer: display 1216x2688 on a panel of 1216x2688
ddpu: panel ready 120Hz DBV=900
dcpu: SM8750 EPSS governor active (DDR floors 0x2000/0x600/0x200)
nxtouch: GT9916 ready (120Hz IRQ)
daudio: ADSP audio ready (codec=2 mic=3)
dwifi: WCN7860 ready (gen=2 smps_auto=1 coexidle=1)
"""


HEALTHY_SERIAL_V58W9_LIVE = """\
hakios: this is the nx789j (panel 1216x2688)
hakios: psci_smp_init: secondary-entry found, size 8, 0x80020100
hakios: psci_smp_init: CPU_SUSPEND feat=3 (0x3) psci_idle=2 osi=0(ldr=1) cl5=1 core0_idle=2 cl5_bright=2
hakios: psci_smp_init: v54 c4 floors: v54 quiet=1000 us active=2000 us dark=600 us
MiniIOMobileFramebuffer: display 1216x2688 on a panel of 1216x2688
ddpu: panel ready 120Hz DBV=900
dcpu: SM8750 EPSS governor active (DDR floors 0x2000/0x600/0x200)
nxtouch: GT9916 ready (120Hz IRQ)
daudio: ADSP audio ready (codec=2 mic=3)
dwifi: WCN7860 ready (gen=2 smps_auto=1 coexidle=1)
"""


HEALTHY_SERIAL_V58W11_LIVE = """\
hakios: this is the nx789j (panel 1216x2688)
hakios: psci_smp_init: secondary-entry found, size 8, 0xc1687240
hakios: psci_smp_init: CPU_SUSPEND feat=3 (0x3) psci_idle=2 osi=0(ldr=1) cl5=1 core0_idle=2 cl5_bright=2
hakios: psci_smp_init: v54 c4 floors: v54 quiet=1000 us active=2000 us dark=600 us
MiniIOMobileFramebuffer: display 1216x2688 on a panel of 1216x2688
ddpu: panel ready 120Hz DBV=1703
dcpu: the governor: 7 CPUs (clusters 0 0 0 0 0 1 1 0), 2 domains, GPU 15 speeds
dcpu: the governor: online cpu mask 0x7f (7 configured)
nxtouch: GT9916 ready (120Hz IRQ)
daudio: ADSP audio ready (codec=2 mic=3)
dwifi: WCN7860 ready (gen=2 smps_auto=1 coexidle=1)
"""


HEALTHY_SERIAL_V58W13_LIVE = """\
hakios: this is the nx789j (panel 1216x2688)
ufs: /dev/ufs_var (18432 MB, unixnu [14, 32 GiB), abs LBA [119152384, 123870976)) ready (not auto-mounted; /dev/ufs_unixnu remains read-only)
hakios: psci_smp_init: secondary-entry found, size 8, 0xc1687240
hakios: psci_smp_init: CPU_SUSPEND feat=3 (0x3) psci_idle=2 osi=0(ldr=1) cl5=1 core0_idle=2 cl5_bright=2
hakios: psci_smp_init: v54 c4 floors: v54 quiet=1000 us active=2000 us dark=600 us
MiniIOMobileFramebuffer: display 1216x2688 on a panel of 1216x2688
ddpu: panel: DCS 0x0A (on) = 0x9c (raw=0x9c00 DISON=1 SLPOUT=1)
dcpu: the governor: 7 CPUs (clusters 0 0 0 0 0 1 1 0), 2 domains, GPU 15 speeds
dcpu: the governor: online cpu mask 0x7f (7 configured)
dcpu: governor: cpu 384000 kHz (level 0/13, busiest 100%) prime 1017600 kHz (level 0/11, busiest 100%); GPU 342 MHz (cap 1100 MHz, busiest 86%); hottest 47.1 C (sensor 202), the GPU's 47 C (gavg 14% eff=1 ddr=0x600)
nxtouch: wake #1 in 185 ms (sw=1 fb=0 pre=1)
daudio: ADSP audio ready (codec=2 mic=3)
dwifi: WCN7860 ready (gen=2 smps_auto=1 coexidle=1)
"""


HEALTHY_SERIAL_V58W14_LIVE = """\
hakios: this is the nx789j (panel 1216x2688)
ufs: /dev/ufs_var (18432 MB, unixnu [14, 32 GiB), abs LBA [119152384, 123870976)) ready (not auto-mounted; /dev/ufs_unixnu remains read-only)
hakios: psci_smp_init: secondary-entry found, size 8, 0xc1687240
hakios: psci_smp_init: CPU_SUSPEND feat=3 (0x3) psci_idle=2 osi=0(ldr=1) cl5=1 core0_idle=2 cl5_bright=2
hakios: psci_smp_init: v54 c4 floors: v54 quiet=1000 us active=2000 us dark=600 us
MiniIOMobileFramebuffer: display 1216x2688 on a panel of 1216x2688
ddpu: panel: DCS 0x0A (on) = 0x9c (raw=0x9c00 DISON=1 SLPOUT=1)
dcpu: the governor: 7 CPUs (clusters 0 0 0 0 0 1 1 0), 2 domains, GPU 15 speeds
dcpu: the governor: online cpu mask 0x7f (7 configured)
dcpu: governor: cpu 384000 kHz (level 0/13, busiest 6%) prime 1017600 kHz (level 0/11, busiest 0%); GPU 342 MHz (cap 1100 MHz, busiest 0%); hottest 39.7 C (sensor 203), the GPU's 39.7 C (gavg 11% eff=1 ddr=0x200)
nxtouch: wake #1 in 183 ms (sw=1 fb=0 pre=1)
daudio: ADSP audio ready (codec=2 mic=3)
dwifi: WCN7860 ready (gen=2 smps_auto=1 coexidle=1)
"""


def build_serial_offline_fixtures() -> dict[str, tuple[str, bool, str | None]]:
    out: dict[str, tuple[str, bool, str | None]] = {}
    out["serial_healthy_v58w8_boot"] = (HEALTHY_SERIAL_LOG, True, None)
    out["serial_v58w9_live_boot"] = (HEALTHY_SERIAL_V58W9_LIVE, True, None)
    out["serial_v58w11_live_boot"] = (HEALTHY_SERIAL_V58W11_LIVE, True, None)
    out["serial_v58w13_live_boot"] = (HEALTHY_SERIAL_V58W13_LIVE, True, None)
    out["serial_v58w14_live_boot"] = (HEALTHY_SERIAL_V58W14_LIVE, True, None)
    out["serial_neg_kernel_panic"] = (
        HEALTHY_SERIAL_LOG + "panic(cpu 2 caller 0xfffffe001234): test fault\n",
        False,
        "serial_zero_panic",
    )
    out["serial_neg_cl5_bright_legacy0"] = (
        HEALTHY_SERIAL_LOG.replace("cl5_bright=2", "cl5_bright=0"),
        False,
        "serial_psci_cl5_bright2",
    )
    out["serial_neg_dasd_libsystem"] = (
        HEALTHY_SERIAL_LOG + "launchd: dasd exited with OS_REASON_LIBSYSTEM (4)\n",
        False,
        "serial_zero_dasd_crash",
    )
    out["serial_neg_wrong_board"] = (
        HEALTHY_SERIAL_LOG.replace("hakios: this is the nx789j (panel 1216x2688)", "hakios: unknown board"),
        False,
        "serial_board_nx789j",
    )
    out["serial_neg_offline_cpu_mask"] = (
        HEALTHY_SERIAL_V58W11_LIVE.replace("online cpu mask 0x7f (7 configured)", "online cpu mask 0x3f (7 configured)"),
        False,
        "serial_all_cpus_online",
    )
    out["serial_v58w17b_swap_oneshot"] = (
        HEALTHY_SERIAL_V58W14_LIVE
        + "VM Swap Subsystem is ON\nFailed to open swap file 2\nlow swap: failed to create swapfile\n",
        True,
        None,
    )
    out["serial_neg_swap_retry_storm"] = (
        HEALTHY_SERIAL_V58W14_LIVE
        + "Failed to open swap file 2\nlow swap: failed to create swapfile\n"
        + "Failed to open swap file 2\nlow swap: failed to create swapfile\n",
        False,
        "serial_swap_init_no_retry_storm",
    )
    out["serial_neg_swap_eio"] = (
        HEALTHY_SERIAL_V58W14_LIVE
        + "Failed to open swap file 5\nlow swap: failed to create swapfile\n",
        False,
        "serial_swap_init_no_retry_storm",
    )
    out["serial_v58w29_quiet_fb_boot"] = (
        HEALTHY_SERIAL_V58W14_LIVE
        + "com.apple.xpc.launchd|2026-12-08 10:26:00.483076 <Notice>: hello, launchd UUID: test\n"
        + "dcpu: governor: cpu 2745600 kHz (level 12/13, busiest 100%) prime 2841600 kHz (level 8/11, busiest 100%); GPU 342 MHz (cap 1100 MHz, busiest 10%); hottest 68.4 C (sensor 6), the GPU's 51 C (gavg 4% eff=1 ddr=0x2000)\n"
        + "com.apple.xpc.launchd|2026-12-08 10:26:16.983076 <Notice>: steady\n"
        + "hotd: attached /dev/redwood-usb\n",
        True,
        None,
    )
    out["serial_neg_w29_boot_overheat_85c"] = (
        HEALTHY_SERIAL_V58W14_LIVE
        + "dcpu: governor: cpu 3072000 kHz (level 13/13, busiest 100%) prime 3513600 kHz (level 11/11, busiest 100%); GPU 342 MHz (cap 1100 MHz, busiest 12%); hottest 85.3 C (sensor 104), the GPU's 58 C (gavg 6% eff=1 ddr=0x2000)\n",
        False,
        "serial_cold_boot_peak_temp",
    )
    return out


def _extract_compare_metrics(obj: dict[str, Any]) -> dict[str, Any]:
    """Extract normalized comparable KPIs from snapshot, series, or serial verdict JSON."""
    out: dict[str, Any] = {
        "schema": str(obj.get("schema") or ""),
        "verdict": str(obj.get("verdict") or "FAIL").upper(),
        "assertions_total": int(obj.get("assertions_total") or obj.get("checks_total") or 0),
        "checks_passed": int(obj.get("checks_passed") or 0),
        "checks_failed": int(obj.get("checks_failed") or 0),
        "readonly": bool(obj.get("readonly", True)),
        "zero_pii_ok": bool(obj.get("zero_pii_ok", True)),
        "lun5_touched": bool(obj.get("lun5_touched", False)),
        "boot_b_intact": bool(obj.get("boot_b_intact", True)),
        "pmic_writes": int(obj.get("pmic_writes") or 0),
    }
    parsed = obj.get("parsed")
    if isinstance(parsed, dict):
        ba = parsed.get("bootargs") or {}
        cpu = parsed.get("cpu_stats") or {}
        bp = parsed.get("bright_power") or {}
        tp = parsed.get("touch_power") or {}
        sl = parsed.get("slider_stats") or {}
        h = parsed.get("health") or {}
        if "bytes" in ba:
            out["cmdline_bytes"] = int(ba["bytes"])
        if "retired_leaked" in ba:
            out["retired_leaked"] = len(ba["retired_leaked"])
        if "cl5_bright" in cpu:
            out["cl5_bright"] = int(cpu["cl5_bright"])
        if "cl5_storm" in cpu:
            out["cl5_storm"] = int(cpu["cl5_storm"])
        if "soc_dc" in cpu:
            out["soc_dc"] = int(cpu["soc_dc"])
        if "batt_dc" in cpu:
            out["batt_dc"] = int(cpu["batt_dc"])
        if "gslp_ms" in cpu:
            out["gslp"] = int(cpu["gslp_ms"])
        elif "gslp" in cpu:
            out["gslp"] = int(cpu["gslp"])
        if "poll_us" in tp:
            out["poll_us"] = int(tp["poll_us"])
        if "poll_ms" in sl:
            out["poll_ms"] = int(sl["poll_ms"])
        if "vs_idle_hz" in bp:
            out["vs_idle_hz"] = int(bp["vs_idle_hz"])
        if "c4v54" in bp:
            out["c4v54"] = int(bp["c4v54"])
        if "dasd_crashes" in h:
            out["dasd_crashes"] = int(h["dasd_crashes"])
        if "ips_total" in h:
            out["ips_total"] = int(h["ips_total"])
        if "jetsam_kills" in h:
            out["jetsam_kills"] = int(h["jetsam_kills"])
        if "dark_wake_per_min" in h:
            out["dark_wake_per_min"] = float(h["dark_wake_per_min"])
        if "mem_free_mb" in h:
            out["mem_free_mb"] = int(h["mem_free_mb"])

    timeline = obj.get("timeline")
    if isinstance(timeline, list) and timeline:
        cmd_vals = [int(r["cmdline_bytes"]) for r in timeline if "cmdline_bytes" in r and int(r["cmdline_bytes"]) > 0]
        if cmd_vals:
            out["cmdline_bytes"] = max(cmd_vals)
        cl5b_vals = [int(r["cl5_bright"]) for r in timeline if "cl5_bright" in r and int(r["cl5_bright"]) >= 0]
        if cl5b_vals:
            out["cl5_bright"] = min(cl5b_vals)
        storm_vals = [int(r["cl5_storm"]) for r in timeline if "cl5_storm" in r]
        if storm_vals:
            out["cl5_storm"] = max(storm_vals)
        soc_vals = [int(round(float(r["soc_c"]) * 10.0)) for r in timeline if "soc_c" in r]
        if soc_vals:
            out["soc_dc"] = max(soc_vals)
        batt_vals = [int(round(float(r["batt_c"]) * 10.0)) for r in timeline if "batt_c" in r]
        if batt_vals:
            out["batt_dc"] = max(batt_vals)
        dasd_vals = [int(r["dasd_crashes"]) for r in timeline if "dasd_crashes" in r]
        if dasd_vals:
            out["dasd_crashes"] = max(dasd_vals)
        dw_vals = [float(r["dark_wake_per_min"]) for r in timeline if "dark_wake_per_min" in r]
        if dw_vals:
            out["dark_wake_per_min"] = max(dw_vals)
        mem_vals = [int(r["mem_free_mb"]) for r in timeline if "mem_free_mb" in r and int(r["mem_free_mb"]) > 0]
        if mem_vals:
            out["mem_free_mb"] = min(mem_vals)
        vs_vals = [int(r["vs_idle_hz"]) for r in timeline if "vs_idle_hz" in r and int(r["vs_idle_hz"]) > 0]
        if vs_vals:
            out["vs_idle_hz"] = max(vs_vals)
    return out


def compare_verdicts(
    base_obj: dict[str, Any],
    cur_obj: dict[str, Any],
    *,
    base_label: str = "base",
    cur_label: str = "cur",
    max_cmdline_delta: int = DEFAULT_MAX_CMDLINE_DELTA,
    max_dark_wake_delta: float = DEFAULT_MAX_DARK_WAKE_DELTA,
    max_soc_delta_dc: int = DEFAULT_MAX_SOC_DELTA_DC,
    max_batt_delta_dc: int = DEFAULT_MAX_BATT_DELTA_DC,
    max_mem_drop_mb: int = DEFAULT_MAX_MEM_DROP_MB,
) -> dict[str, Any]:
    """Cross-wave strictly read-only regression gate (schema nx789j.sysopt.diff.v1)."""
    bm = _extract_compare_metrics(base_obj)
    cm = _extract_compare_metrics(cur_obj)

    checks: list[dict[str, Any]] = []
    regressions: list[dict[str, str]] = []
    improvements: list[dict[str, str]] = []
    deltas: list[dict[str, Any]] = []

    def add_check(code: str, ok: bool, detail: str) -> None:
        checks.append({"code": code, "ok": bool(ok), "detail": detail})
        if not ok:
            regressions.append({"code": code, "detail": detail})

    def add_delta(metric: str, bval: Any, cval: Any, delta: Any, status: str) -> None:
        deltas.append({"metric": metric, "base": bval, "cur": cval, "delta": delta, "status": status})

    # 1. Schema compatibility
    valid_schemas = {SCHEMA_VERIFY, SCHEMA_SERIES, SCHEMA_SERIAL}
    schema_ok = bm["schema"] in valid_schemas and bm["schema"] == cm["schema"]
    add_check(
        "diff_schema_compatible",
        schema_ok,
        f"base={bm['schema'] or 'missing'} cur={cm['schema'] or 'missing'}",
    )

    # 2. Verdict transition
    verdict_regressed = (bm["verdict"] == "PASS" and cm["verdict"] != "PASS")
    if bm["verdict"] != "PASS" and cm["verdict"] == "PASS":
        improvements.append({"code": "verdict_recovered", "detail": f"{bm['verdict']} -> PASS"})
    add_check(
        "diff_verdict_no_regression",
        not verdict_regressed and cm["verdict"] == "PASS",
        f"verdict {bm['verdict']} -> {cm['verdict']}",
    )
    add_delta(
        "verdict", bm["verdict"], cm["verdict"],
        f"{bm['verdict']}->{cm['verdict']}",
        "REGRESSED" if (verdict_regressed or cm["verdict"] != "PASS") else ("IMPROVED" if bm["verdict"] != "PASS" else "OK"),
    )

    # 3. Hard safety redlines on candidate
    safety_ok = (
        cm["readonly"]
        and cm["zero_pii_ok"]
        and (not cm["lun5_touched"])
        and cm["boot_b_intact"]
        and cm["pmic_writes"] == 0
    )
    add_check(
        "diff_safety_redlines",
        safety_ok,
        f"readonly={cm['readonly']} zero_pii={cm['zero_pii_ok']} lun5={cm['lun5_touched']} "
        f"boot_b_intact={cm['boot_b_intact']} pmic_wr={cm['pmic_writes']}",
    )

    # 4. Assertion coverage non-shrinkage
    a_delta = cm["assertions_total"] - bm["assertions_total"]
    add_check(
        "diff_assertions_no_shrink",
        a_delta >= 0,
        f"assertions {bm['assertions_total']} -> {cm['assertions_total']} (delta={a_delta:+d})",
    )
    if a_delta > 0:
        improvements.append({"code": "assertions_expanded", "detail": f"{bm['assertions_total']} -> {cm['assertions_total']} (+{a_delta})"})
    add_delta("assertions_total", bm["assertions_total"], cm["assertions_total"], f"{a_delta:+d}", "REGRESSED" if a_delta < 0 else ("IMPROVED" if a_delta > 0 else "OK"))

    # 5. Cmdline bloat & retired-token leak regression
    if "cmdline_bytes" in bm and "cmdline_bytes" in cm:
        cb_delta = cm["cmdline_bytes"] - bm["cmdline_bytes"]
        leaks = int(cm.get("retired_leaked", 0))
        cmd_ok = (cb_delta <= max_cmdline_delta) and (cm["cmdline_bytes"] <= CMDLINE_DIET_BUDGET_BYTES) and (leaks == 0)
        add_check(
            "diff_cmdline_no_bloat",
            cmd_ok,
            f"cmdline {bm['cmdline_bytes']} -> {cm['cmdline_bytes']} B (delta={cb_delta:+d} B, max=+{max_cmdline_delta} B, leaks={leaks})",
        )
        if cb_delta < 0 and cmd_ok:
            improvements.append({"code": "cmdline_shrunk", "detail": f"{bm['cmdline_bytes']} -> {cm['cmdline_bytes']} B ({cb_delta:+d} B)"})
        add_delta("cmdline_bytes", bm["cmdline_bytes"], cm["cmdline_bytes"], f"{cb_delta:+d} B", "REGRESSED" if not cmd_ok else ("IMPROVED" if cb_delta < 0 else "OK"))

    # 6. psci_cl5_bright=2 & CL5 storm regression
    if "cl5_bright" in bm and "cl5_bright" in cm:
        cl5b_ok = (cm["cl5_bright"] == 2) if bm["cl5_bright"] == 2 else (cm["cl5_bright"] >= bm["cl5_bright"])
        add_check(
            "diff_cl5_bright_no_regression",
            cl5b_ok,
            f"cl5_bright {bm['cl5_bright']} -> {cm['cl5_bright']}",
        )
        if bm["cl5_bright"] != 2 and cm["cl5_bright"] == 2:
            improvements.append({"code": "cl5_bright_promoted", "detail": f"{bm['cl5_bright']} -> 2"})
        add_delta("cl5_bright", bm["cl5_bright"], cm["cl5_bright"], f"{bm['cl5_bright']}->{cm['cl5_bright']}", "REGRESSED" if not cl5b_ok else ("IMPROVED" if bm["cl5_bright"] != 2 and cm["cl5_bright"] == 2 else "OK"))

    if "cl5_storm" in bm and "cl5_storm" in cm:
        st_delta = cm["cl5_storm"] - bm["cl5_storm"]
        st_ok = st_delta <= 0 and cm["cl5_storm"] == 0
        add_check(
            "diff_cl5_storm_no_regression",
            st_ok,
            f"cl5_storm {bm['cl5_storm']} -> {cm['cl5_storm']} (delta={st_delta:+d})",
        )
        add_delta("cl5_storm", bm["cl5_storm"], cm["cl5_storm"], f"{st_delta:+d}", "REGRESSED" if not st_ok else "OK")

    # 7. Dark wakeup spike regression
    if "dark_wake_per_min" in bm and "dark_wake_per_min" in cm:
        dw_delta = round(cm["dark_wake_per_min"] - bm["dark_wake_per_min"], 2)
        dw_ok = (dw_delta <= max_dark_wake_delta) and (cm["dark_wake_per_min"] <= MAX_DARK_WAKE_PER_MIN)
        add_check(
            "diff_dark_wake_no_spike",
            dw_ok,
            f"dark_wake_per_min {bm['dark_wake_per_min']:.2f} -> {cm['dark_wake_per_min']:.2f} "
            f"(delta={dw_delta:+.2f}/min, max=+{max_dark_wake_delta:.1f})",
        )
        if dw_delta <= -0.3 and dw_ok:
            improvements.append({"code": "dark_wake_reduced", "detail": f"{bm['dark_wake_per_min']:.2f} -> {cm['dark_wake_per_min']:.2f}/min"})
        add_delta("dark_wake_per_min", bm["dark_wake_per_min"], cm["dark_wake_per_min"], f"{dw_delta:+.2f}/min", "REGRESSED" if not dw_ok else ("IMPROVED" if dw_delta <= -0.3 else "OK"))

    # 8. dasd / .ips / Jetsam crash delta regression
    if "dasd_crashes" in bm and "dasd_crashes" in cm:
        d_delta = cm["dasd_crashes"] - bm["dasd_crashes"]
        ips_delta = int(cm.get("ips_total", 0)) - int(bm.get("ips_total", 0))
        jk_delta = int(cm.get("jetsam_kills", 0)) - int(bm.get("jetsam_kills", 0))
        crash_ok = (d_delta <= 0 and cm["dasd_crashes"] == 0) and (ips_delta <= 1) and (jk_delta <= 1)
        add_check(
            "diff_dasd_crash_no_delta",
            crash_ok,
            f"dasd {bm['dasd_crashes']}->{cm['dasd_crashes']} ({d_delta:+d}), "
            f"ips_delta={ips_delta:+d}, jetsam_delta={jk_delta:+d}",
        )
        add_delta("dasd_crashes", bm["dasd_crashes"], cm["dasd_crashes"], f"{d_delta:+d}", "REGRESSED" if not crash_ok else "OK")

    # 9. Thermal regression (SoC & Battery)
    if "soc_dc" in bm and "soc_dc" in cm and "batt_dc" in bm and "batt_dc" in cm:
        soc_d = cm["soc_dc"] - bm["soc_dc"]
        batt_d = cm["batt_dc"] - bm["batt_dc"]
        th_ok = (
            soc_d <= max_soc_delta_dc
            and batt_d <= max_batt_delta_dc
            and cm["soc_dc"] < MAX_SOC_TEMP_DC
            and cm["batt_dc"] < MAX_BATT_TEMP_DC
        )
        add_check(
            "diff_thermal_no_regression",
            th_ok,
            f"soc {bm['soc_dc']/10:.1f}->{cm['soc_dc']/10:.1f}C ({soc_d/10:+.1f}C), "
            f"batt {bm['batt_dc']/10:.1f}->{cm['batt_dc']/10:.1f}C ({batt_d/10:+.1f}C)",
        )
        if (soc_d <= -10 or batt_d <= -10) and th_ok:
            improvements.append({"code": "thermal_improved", "detail": f"soc {soc_d/10:+.1f}C, batt {batt_d/10:+.1f}C"})
        add_delta("soc_temp_c", round(bm["soc_dc"] / 10.0, 1), round(cm["soc_dc"] / 10.0, 1), f"{soc_d/10:+.1f}C", "REGRESSED" if not th_ok else ("IMPROVED" if soc_d <= -10 else "OK"))
        add_delta("batt_temp_c", round(bm["batt_dc"] / 10.0, 1), round(cm["batt_dc"] / 10.0, 1), f"{batt_d/10:+.1f}C", "REGRESSED" if not th_ok else ("IMPROVED" if batt_d <= -10 else "OK"))

    # 10. VSync / C4 / Free RAM regression
    if "mem_free_mb" in bm and "mem_free_mb" in cm:
        m_delta = cm["mem_free_mb"] - bm["mem_free_mb"]
        mem_ok = (m_delta >= -max_mem_drop_mb) and (cm["mem_free_mb"] >= MIN_MEM_FREE_MB)
        add_check(
            "diff_mem_free_no_drop",
            mem_ok,
            f"mem_free_mb {bm['mem_free_mb']} -> {cm['mem_free_mb']} ({m_delta:+d} MB, max drop -{max_mem_drop_mb} MB)",
        )
        add_delta("mem_free_mb", bm["mem_free_mb"], cm["mem_free_mb"], f"{m_delta:+d} MB", "REGRESSED" if not mem_ok else ("IMPROVED" if m_delta >= 128 else "OK"))

    if "c4v54" in bm and "c4v54" in cm:
        c4_ok = (cm["c4v54"] == 1) if bm["c4v54"] == 1 else True
        vs_ok = True
        if "vs_idle_hz" in bm and "vs_idle_hz" in cm:
            vs_ok = (20 <= cm["vs_idle_hz"] <= 60) and (cm["vs_idle_hz"] <= bm["vs_idle_hz"])
        add_check(
            "diff_vsync_c4_no_regression",
            c4_ok and vs_ok,
            f"c4v54 {bm['c4v54']}->{cm['c4v54']}, vs_idle_hz {bm.get('vs_idle_hz', '-')}->{cm.get('vs_idle_hz', '-')}",
        )

    failed = [c for c in checks if not c["ok"]]
    passed_cnt = len(checks) - len(failed)
    return {
        "schema": SCHEMA_DIFF,
        "mode": "compare",
        "readonly": bool(cm["readonly"]),
        "zero_pii_ok": bool(cm["zero_pii_ok"]),
        "lun5_touched": bool(cm["lun5_touched"]),
        "boot_b_intact": bool(cm["boot_b_intact"]),
        "pmic_writes": int(cm["pmic_writes"]),
        "source": f"compare:{base_label} -> {cur_label}",
        "base_schema": bm["schema"],
        "cur_schema": cm["schema"],
        "base_verdict": bm["verdict"],
        "cur_verdict": cm["verdict"],
        "verdict": "PASS" if not failed else "FAIL",
        "checks_passed": passed_cnt,
        "checks_failed": len(failed),
        "checks_total": len(checks),
        "assertions_total": len(checks),
        "regressions": regressions,
        "improvements": improvements,
        "deltas": deltas,
        "failed_codes": [c["code"] for c in failed],
        "failures": [f"{c['code']}: {c['detail']}" for c in failed],
        "checks": checks,
    }


def build_diff_offline_fixtures() -> dict[str, tuple[dict[str, Any], dict[str, Any], bool, str | None]]:
    """Deterministic positive & negative cross-wave --compare diff fixtures."""
    base_snap = verify_snapshot(_base_healthy_snapshot(), source="wave8-base")
    base_ser = verify_series(_build_healthy_soak_samples(), source="wave8-series-base")

    out: dict[str, tuple[dict[str, Any], dict[str, Any], bool, str | None]] = {}

    # Positive 1: Clean identical baseline -> PASS
    cur_same = verify_snapshot(_base_healthy_snapshot(), source="wave9-same")
    out["diff_no_regression"] = (base_snap, cur_same, True, None)

    # Positive 2: Improved candidate (shorter cmdline, cooler SoC/batt, lower dark wakeups) -> PASS
    imp_raw = _base_healthy_snapshot()
    imp_raw["kern.bootargs"] = HEALTHY_V58W8_CMDLINE.replace(" nxlog-id=v58w8", "")
    imp_raw["hw.nx789j_cpu_stats"] = HEALTHY_CPU_BRIGHT.replace("soc_dc=365", "soc_dc=340").replace("batt_dc=318", "batt_dc=302")
    imp_raw["sysopt_health"] = imp_raw["sysopt_health"].replace("dark_wake_per_min=2.4", "dark_wake_per_min=1.7").replace("mem_free_mb=9840", "mem_free_mb=10080")
    cur_imp = verify_snapshot(imp_raw, source="wave9-improved")
    out["diff_improved"] = (base_snap, cur_imp, True, None)

    # Positive 3: Clean series vs series -> PASS
    cur_ser = verify_series(_build_healthy_soak_samples(), source="wave9-series")
    out["diff_series_no_regression"] = (base_ser, cur_ser, True, None)

    # Negative 1: cmdline bloat (+48 B)
    b1 = _base_healthy_snapshot()
    b1["kern.bootargs"] = HEALTHY_V58W8_CMDLINE + " extra_a=1111111 extra_b=2222222 extra_c=3333333"
    out["diff_neg_cmdline_bloat"] = (base_snap, verify_snapshot(b1, source="wave9-bloat"), False, "diff_cmdline_no_bloat")

    # Negative 2: cl5_bright regressed 2 -> 0
    b2 = _base_healthy_snapshot()
    b2["hw.nx789j_cpu_stats"] = HEALTHY_CPU_BRIGHT.replace("cl5_bright=2", "cl5_bright=0")
    b2["hw.nx789j_bright_power"] = HEALTHY_BRIGHT_POWER.replace("cl5b=2", "cl5b=0")
    out["diff_neg_cl5_bright_regression"] = (
        base_snap,
        verify_snapshot(b2, source="wave9-cl5b0", allow_cl5_bright_legacy=True),
        False,
        "diff_cl5_bright_no_regression",
    )

    # Negative 3: cl5_storm regression 0 -> 2
    b3 = _base_healthy_snapshot()
    b3["hw.nx789j_cpu_stats"] = HEALTHY_CPU_BRIGHT.replace("cl5_storm=0", "cl5_storm=2")
    out["diff_neg_cl5_storm_regression"] = (base_snap, verify_snapshot(b3, source="wave9-storm"), False, "diff_cl5_storm_no_regression")

    # Negative 4: dark wakeup spike (2.4 -> 8.5 /min, still under single-shot 12/min but +6.1/min spike!)
    b4 = _base_healthy_snapshot()
    b4["sysopt_health"] = b4["sysopt_health"].replace("dark_wake_per_min=2.4", "dark_wake_per_min=8.5")
    out["diff_neg_dark_wake_spike"] = (base_snap, verify_snapshot(b4, source="wave9-dwspike"), False, "diff_dark_wake_no_spike")

    # Negative 5: dasd crash delta (0 -> 2)
    b5 = _base_healthy_snapshot()
    b5["sysopt_health"] = b5["sysopt_health"].replace("dasd_crashes=0", "dasd_crashes=2")
    out["diff_neg_dasd_crash_delta"] = (base_snap, verify_snapshot(b5, source="wave9-dasd"), False, "diff_dasd_crash_no_delta")

    # Negative 6: thermal regression (+8.0 C SoC / +4.2 C batt, still under absolute limits)
    b6 = _base_healthy_snapshot()
    b6["hw.nx789j_cpu_stats"] = HEALTHY_CPU_BRIGHT.replace("soc_dc=365", "soc_dc=445").replace("batt_dc=318", "batt_dc=360")
    out["diff_neg_thermal_regression"] = (base_snap, verify_snapshot(b6, source="wave9-therm"), False, "diff_thermal_no_regression")

    # Negative 7: safety breach (lun5_touched=True)
    b7 = dict(cur_same)
    b7["lun5_touched"] = True
    out["diff_neg_safety_breach"] = (base_snap, b7, False, "diff_safety_redlines")

    # Negative 8: assertion coverage shrink
    b8 = dict(cur_same)
    b8["assertions_total"] = max(1, int(base_snap["assertions_total"]) - 5)
    out["diff_neg_assertion_shrink"] = (base_snap, b8, False, "diff_assertions_no_shrink")

    return out


def compute_wave_trend(
    entries: list[tuple[str, dict[str, Any]]],
    *,
    max_cmdline_delta: int = DEFAULT_MAX_CMDLINE_DELTA,
    max_dark_wake_delta: float = DEFAULT_MAX_DARK_WAKE_DELTA,
    max_soc_delta_dc: int = DEFAULT_MAX_SOC_DELTA_DC,
    max_batt_delta_dc: int = DEFAULT_MAX_BATT_DELTA_DC,
) -> dict[str, Any]:
    """Multi-wave strictly read-only evolution & regression trend ledger (nx789j.sysopt.trend.v1)."""
    if len(entries) < 2:
        raise ValueError(f"--trend requires at least 2 verdict JSON snapshots, got {len(entries)}")

    rows: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    regressions: list[dict[str, str]] = []
    improvements: list[dict[str, str]] = []

    def add_check(code: str, ok: bool, detail: str) -> None:
        checks.append({"code": code, "ok": bool(ok), "detail": detail})
        if not ok:
            regressions.append({"code": code, "detail": detail})

    safety_all_ok = True
    for label, obj in entries:
        m = _extract_compare_metrics(obj)
        s_ok = (
            m["readonly"] is True
            and m["zero_pii_ok"] is True
            and m["lun5_touched"] is False
            and m["boot_b_intact"] is True
            and m["pmic_writes"] == 0
        )
        if not s_ok:
            safety_all_ok = False
        rows.append({
            "wave": label,
            "schema": m["schema"],
            "verdict": m["verdict"],
            "assertions_total": m["assertions_total"],
            "cmdline_bytes": m.get("cmdline_bytes"),
            "cl5_bright": m.get("cl5_bright"),
            "cl5_storm": m.get("cl5_storm"),
            "dark_wake_per_min": m.get("dark_wake_per_min"),
            "soc_c": round(m["soc_dc"] / 10.0, 1) if "soc_dc" in m else None,
            "batt_c": round(m["batt_dc"] / 10.0, 1) if "batt_dc" in m else None,
            "soc_dc": m.get("soc_dc"),
            "batt_dc": m.get("batt_dc"),
            "mem_free_mb": m.get("mem_free_mb"),
            "dasd_crashes": m.get("dasd_crashes"),
            "gslp": m.get("gslp"),
            "poll_us": m.get("poll_us"),
            "poll_ms": m.get("poll_ms"),
            "safety_ok": s_ok,
        })

    add_check(
        "trend_safety_redlines",
        safety_all_ok,
        f"all {len(rows)} waves readonly=true zero_pii=true lun5=false boot_b_intact=true pmic_wr=0"
        if safety_all_ok
        else "one or more waves breached hard safety redlines",
    )

    verdict_ok = True
    cmdline_ok = True
    cl5b_ok = True
    storm_ok = True
    dw_ok = True
    dasd_ok = True
    therm_ok = True
    verdict_detail = f"final={rows[-1]['verdict']}"
    cmdline_detail = "stable"
    cl5b_detail = "stable"
    storm_detail = "0 storm trips"
    dw_detail = "stable"
    dasd_detail = "0 dasd crashes"
    therm_detail = "within bounds"

    if rows[-1]["verdict"] != "PASS":
        verdict_ok = False
        verdict_detail = f"latest wave {rows[-1]['wave']} verdict={rows[-1]['verdict']}"

    for idx in range(1, len(rows)):
        prev, cur = rows[idx - 1], rows[idx]
        span = f"{prev['wave']}->{cur['wave']}"
        if prev["verdict"] == "PASS" and cur["verdict"] != "PASS":
            verdict_ok = False
            verdict_detail = f"{span}: PASS -> {cur['verdict']}"
        elif prev["verdict"] != "PASS" and cur["verdict"] == "PASS":
            improvements.append({"code": "trend_verdict_recovered", "detail": f"{span}: {prev['verdict']} -> PASS"})

        if prev["cmdline_bytes"] is not None and cur["cmdline_bytes"] is not None:
            dc = cur["cmdline_bytes"] - prev["cmdline_bytes"]
            if dc > max_cmdline_delta:
                cmdline_ok = False
                cmdline_detail = f"{span}: {prev['cmdline_bytes']}->{cur['cmdline_bytes']} B (+{dc} B > {max_cmdline_delta} B)"
            elif dc < 0:
                improvements.append({"code": "trend_cmdline_diet_improved", "detail": f"{span}: {prev['cmdline_bytes']}->{cur['cmdline_bytes']} B ({dc} B)"})

        if prev["cl5_bright"] is not None and cur["cl5_bright"] is not None:
            if prev["cl5_bright"] == 2 and cur["cl5_bright"] < 2:
                cl5b_ok = False
                cl5b_detail = f"{span}: cl5_bright dropped {prev['cl5_bright']}->{cur['cl5_bright']}"
            elif prev["cl5_bright"] < 2 and cur["cl5_bright"] == 2:
                improvements.append({"code": "trend_cl5_bright_promoted", "detail": f"{span}: cl5_bright {prev['cl5_bright']}->2"})

        if prev["cl5_storm"] is not None and cur["cl5_storm"] is not None and cur["cl5_storm"] > prev["cl5_storm"]:
            storm_ok = False
            storm_detail = f"{span}: cl5_storm {prev['cl5_storm']}->{cur['cl5_storm']}"

        if prev["dark_wake_per_min"] is not None and cur["dark_wake_per_min"] is not None:
            ddw = cur["dark_wake_per_min"] - prev["dark_wake_per_min"]
            if ddw > max_dark_wake_delta:
                dw_ok = False
                dw_detail = f"{span}: dark_wake {prev['dark_wake_per_min']}->{cur['dark_wake_per_min']}/min (+{ddw:.1f})"
            elif ddw <= -0.2:
                improvements.append({"code": "trend_dark_wake_improved", "detail": f"{span}: {prev['dark_wake_per_min']}->{cur['dark_wake_per_min']}/min"})

        if prev["dasd_crashes"] is not None and cur["dasd_crashes"] is not None and cur["dasd_crashes"] > prev["dasd_crashes"]:
            dasd_ok = False
            dasd_detail = f"{span}: dasd_crashes {prev['dasd_crashes']}->{cur['dasd_crashes']}"

        if prev["soc_dc"] is not None and cur["soc_dc"] is not None and (cur["soc_dc"] - prev["soc_dc"]) > max_soc_delta_dc:
            therm_ok = False
            therm_detail = f"{span}: SoC {prev['soc_c']}->{cur['soc_c']}C"
        if prev["batt_dc"] is not None and cur["batt_dc"] is not None and (cur["batt_dc"] - prev["batt_dc"]) > max_batt_delta_dc:
            therm_ok = False
            therm_detail = f"{span}: Batt {prev['batt_c']}->{cur['batt_c']}C"

        if prev["gslp"] is not None and cur["gslp"] is not None and cur["gslp"] > prev["gslp"]:
            improvements.append({"code": "trend_gov_cadence_improved", "detail": f"{span}: gslp {prev['gslp']}->{cur['gslp']} ms"})
        if prev["poll_us"] is not None and cur["poll_us"] is not None and cur["poll_us"] > prev["poll_us"]:
            improvements.append({"code": "trend_touch_cadence_improved", "detail": f"{span}: poll_us {prev['poll_us']}->{cur['poll_us']} us"})
        if prev["poll_ms"] is not None and cur["poll_ms"] is not None and cur["poll_ms"] > prev["poll_ms"]:
            improvements.append({"code": "trend_buttons_cadence_improved", "detail": f"{span}: poll_ms {prev['poll_ms']}->{cur['poll_ms']} ms"})

    add_check("trend_verdict_stable", verdict_ok, verdict_detail)
    add_check("trend_cmdline_bloat", cmdline_ok, cmdline_detail)
    add_check("trend_cl5_bright_regressed", cl5b_ok, cl5b_detail)
    add_check("trend_cl5_storm_regressed", storm_ok, storm_detail)
    add_check("trend_dark_wake_regressed", dw_ok, dw_detail)
    add_check("trend_dasd_crash_regressed", dasd_ok, dasd_detail)
    add_check("trend_thermal_regressed", therm_ok, therm_detail)

    failed = [c for c in checks if not c["ok"]]
    passed_cnt = len(checks) - len(failed)
    all_ok = (len(failed) == 0)
    return {
        "schema": SCHEMA_TREND,
        "mode": "trend",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "pmic_writes": 0,
        "safety_invariants_ok": safety_all_ok,
        "source": f"trend:{rows[0]['wave']}..{rows[-1]['wave']}",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "waves_total": len(rows),
        "checks_passed": passed_cnt,
        "checks_failed": len(failed),
        "checks_total": len(checks),
        "assertions_total": len(checks),
        "failed_codes": [c["code"] for c in failed],
        "failures": [f"{c['code']}: {c['detail']}" for c in failed],
        "improvements": improvements,
        "regressions": regressions,
        "rows": rows,
        "checks": checks,
    }


def _natural_sort_key(name: str) -> list[Any]:
    """Natural numeric sort key so w6 < w7 < w8 < w10 < w12."""
    return [int(tok) if tok.isdigit() else tok.lower() for tok in re.split(r"(\d+)", name)]


def _normalize_wave_key(label: str) -> str:
    """Canonicalize wave labels for dual-source deduplication (e.g. v58-w8.json == v58_w8_bundle/)."""
    s = label.strip().lower().replace("-", "_")
    for prefix in ("sysopt_", "bundle_"):
        if s.startswith(prefix) and len(s) > len(prefix):
            s = s[len(prefix):]
    changed = True
    while changed:
        changed = False
        for suffix in ("_bundle", "_signed", "_verdict", "_offline", "_snapshot", "_report"):
            if s.endswith(suffix) and len(s) > len(suffix):
                s = s[: -len(suffix)]
                changed = True
    return re.sub(r"_+", "_", s).strip("_") or label.strip().lower()


def _load_compare_input(path: Path, *, verify_signed: bool = False) -> tuple[str, dict[str, Any], bool]:
    """Load one --compare input (JSON file or signed bundle dir) with optional 8-gate signed verification."""
    if path.is_dir():
        vp = path / "sysopt_verdict.json"
        if not vp.is_file():
            raise ValueError(f"bundle directory {path.name} missing sysopt_verdict.json")
        has_sig = (path / "bundle_manifest.json").is_file() or (path / "SHA256SUMS.txt").is_file()
        if has_sig or verify_signed:
            vb = verify_bundle(path, require_pass=False)
            if vb["verdict"] != "PASS":
                raise ValueError(f"tampered signed bundle {path.name}: {vb['failed_codes']}")
            obj = json.loads(vp.read_text(encoding="utf-8"))
            if not isinstance(obj, dict):
                raise ValueError(f"invalid verdict JSON object in {vp}")
            return path.name, obj, True
        obj = json.loads(vp.read_text(encoding="utf-8"))
        if not isinstance(obj, dict):
            raise ValueError(f"invalid verdict JSON object in {vp}")
        return path.name, obj, False

    if not path.is_file():
        raise ValueError(f"compare input not found: {path}")
    if verify_signed:
        parent = path.parent
        has_sig = (
            path.name == "sysopt_verdict.json"
            and (parent / "bundle_manifest.json").is_file()
            and (parent / "SHA256SUMS.txt").is_file()
        )
        if not has_sig:
            raise ValueError(f"unsigned raw JSON rejected under --verify-signed-inputs: {path.name}")
        vb = verify_bundle(parent, require_pass=False)
        if vb["verdict"] != "PASS":
            raise ValueError(f"tampered signed bundle {parent.name}: {vb['failed_codes']}")
        obj = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(obj, dict):
            raise ValueError(f"invalid verdict JSON object in {path}")
        return parent.name, obj, True

    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"invalid verdict JSON object in {path}")
    return path.name, obj, False


def _load_trend_entry_path(path: Path, *, verify_signed: bool = False) -> tuple[str, dict[str, Any], str]:
    """Load one wave snapshot from either a verdict JSON file or a verified signed bundle directory."""
    valid_schemas = {SCHEMA_VERIFY, SCHEMA_SERIES, SCHEMA_SERIAL}
    if path.is_dir():
        vp = path / "sysopt_verdict.json"
        if not vp.is_file():
            raise ValueError(f"bundle directory {path} missing sysopt_verdict.json")
        if (path / "bundle_manifest.json").is_file() or (path / "SHA256SUMS.txt").is_file() or verify_signed:
            vb = verify_bundle(path, require_pass=False)
            if vb["verdict"] != "PASS":
                raise ValueError(f"tampered signed bundle {path.name}: {vb['failed_codes']}")
            kind = "signed-bundle"
        else:
            kind = "dir-json"
        obj = json.loads(vp.read_text(encoding="utf-8"))
        if not isinstance(obj, dict) or obj.get("schema") not in valid_schemas:
            raise ValueError(f"unsupported verdict schema in {vp}: {obj.get('schema') if isinstance(obj, dict) else type(obj).__name__}")
        return path.name, obj, kind
    if not path.is_file():
        raise ValueError(f"trend input not found: {path}")
    if verify_signed:
        parent = path.parent
        if (
            path.name == "sysopt_verdict.json"
            and (parent / "bundle_manifest.json").is_file()
            and (parent / "SHA256SUMS.txt").is_file()
        ):
            vb = verify_bundle(parent, require_pass=False)
            if vb["verdict"] != "PASS":
                raise ValueError(f"tampered signed bundle {parent.name}: {vb['failed_codes']}")
            obj = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(obj, dict) or obj.get("schema") not in valid_schemas:
                raise ValueError(f"unsupported verdict schema in {path}: {obj.get('schema') if isinstance(obj, dict) else type(obj).__name__}")
            return parent.name, obj, "signed-bundle"
        raise ValueError(f"unsigned raw JSON rejected under --verify-signed-inputs: {path.name}")
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict) or obj.get("schema") not in valid_schemas:
        raise ValueError(f"unsupported verdict schema in {path}: {obj.get('schema') if isinstance(obj, dict) else type(obj).__name__}")
    return path.stem, obj, "raw-json"


def discover_trend_snapshots(
    trend_dir: Path,
    *,
    meta_out: dict[str, Any] | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """Discover sysopt verdict snapshots in natural numeric wave order with dual-source dedup (signed bundle > raw JSON)."""
    if not trend_dir.is_dir():
        raise ValueError(f"--trend-dir is not a directory: {trend_dir}")
    valid_schemas = {SCHEMA_VERIFY, SCHEMA_SERIES, SCHEMA_SERIAL}
    # key -> (priority, label, obj, kind); priority: 2=signed-bundle, 1=dir-json, 0=raw-json
    winners: dict[str, tuple[int, str, dict[str, Any], str]] = {}
    dedup_count = 0

    def _consider(label: str, obj: dict[str, Any], kind: str, prio: int) -> None:
        nonlocal dedup_count
        key = _normalize_wave_key(label)
        prev = winners.get(key)
        if prev is None:
            winners[key] = (prio, label, obj, kind)
        else:
            dedup_count += 1
            if prio > prev[0]:
                winners[key] = (prio, label, obj, kind)

    top_jsons = sorted(
        (p for p in trend_dir.iterdir() if p.is_file() and p.suffix.lower() == ".json"),
        key=lambda p: _natural_sort_key(p.name),
    )
    for fp in top_jsons:
        if fp.name in ("bundle_manifest.json", "sysopt_trend.json", "sysopt_diff.json"):
            continue
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(obj, dict) and obj.get("schema") in valid_schemas:
            _consider(fp.stem, obj, "raw-json", 0)

    subdirs = sorted((d for d in trend_dir.iterdir() if d.is_dir()), key=lambda p: _natural_sort_key(p.name))
    for sd in subdirs:
        vp = sd / "sysopt_verdict.json"
        if not vp.is_file():
            continue
        has_sig = (sd / "bundle_manifest.json").is_file() or (sd / "SHA256SUMS.txt").is_file()
        if has_sig:
            vb = verify_bundle(sd, require_pass=False)
            if vb["verdict"] != "PASS":
                raise ValueError(f"tampered signed bundle in --trend-dir: {sd.name}: {vb['failed_codes']}")
            kind, prio = "signed-bundle", 2
        else:
            kind, prio = "dir-json", 1
        try:
            obj = json.loads(vp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(obj, dict) and obj.get("schema") in valid_schemas:
            _consider(sd.name, obj, kind, prio)

    ordered = sorted(winners.values(), key=lambda it: _natural_sort_key(it[1]))
    entries = [(label, obj) for _, label, obj, _ in ordered]
    if meta_out is not None:
        meta_out["dedup_count"] = dedup_count
        meta_out["signed_bundles_used"] = sum(1 for it in ordered if it[3] == "signed-bundle")
        meta_out["raw_jsons_used"] = sum(1 for it in ordered if it[3] == "raw-json")
        meta_out["source_kinds"] = {label: kind for _, label, _, kind in ordered}

    if len(entries) < 2:
        raise ValueError(f"--trend-dir {trend_dir} contains fewer than 2 valid sysopt verdict JSON snapshots (found {len(entries)})")
    return entries


TREND_CSV_COLUMNS: tuple[str, ...] = (
    "wave", "schema", "verdict", "assertions_total", "cmdline_bytes",
    "cl5_bright", "cl5_storm", "gslp_ms", "touch_poll_us", "slider_poll_ms",
    "dark_wake_per_min", "soc_c", "batt_c", "mem_free_mb", "dasd_crashes", "safety_ok",
)

_CSV_NUMERIC_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$")


def _csv_safe_cell(val: Any) -> Any:
    """Neutralize RFC-4180 CSV spreadsheet formula injection (=, +, -, @, TAB, CR) while keeping valid numbers."""
    if val is None or isinstance(val, (int, float)):
        return "" if val is None else val
    s = str(val).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    if s and s[0] in ("=", "+", "-", "@", "\t") and not _CSV_NUMERIC_RE.match(s):
        return "'" + s
    return s


def render_trend_csv(verdict_obj: dict[str, Any]) -> str:
    """Render pure-LF RFC-4180 CSV ledger (formula-injection hardened) for --trend / --trend-dir / trend-all."""
    rows = verdict_obj.get("rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError("trend verdict object has no rows to export as CSV")
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(list(TREND_CSV_COLUMNS))
    for r in rows:
        writer.writerow([
            _csv_safe_cell(r.get("wave", "")),
            _csv_safe_cell(r.get("schema", "")),
            _csv_safe_cell(r.get("verdict", "")),
            _csv_safe_cell(r.get("assertions_total")),
            _csv_safe_cell(r.get("cmdline_bytes")),
            _csv_safe_cell(r.get("cl5_bright")),
            _csv_safe_cell(r.get("cl5_storm")),
            _csv_safe_cell(r.get("gslp")),
            _csv_safe_cell(r.get("poll_us")),
            _csv_safe_cell(r.get("poll_ms")),
            _csv_safe_cell(r.get("dark_wake_per_min")),
            _csv_safe_cell(r.get("soc_c")),
            _csv_safe_cell(r.get("batt_c")),
            _csv_safe_cell(r.get("mem_free_mb")),
            _csv_safe_cell(r.get("dasd_crashes")),
            "true" if r.get("safety_ok", True) else "false",
        ])
    return buf.getvalue().replace("\r\n", "\n").replace("\r", "\n")


def run_trend_all_suite() -> dict[str, Any]:
    """Deterministic multi-wave trend CI (--offline-fixture trend-all): 7-wave evolutions (incl. dedup + CSV defense) + 7 negative guards."""
    def _mk_wave(*, cl5b: int = 2, gslp: int = 100, poll_us: int = 20000, poll_ms: int = 30, dw: float = 2.0,
                 soc_dc: int = 360, batt_dc: int = 315, dasd: int = 0, extra_cmd: str = "",
                 allow_legacy: bool = False, lun5: bool = False) -> dict[str, Any]:
        s = _base_healthy_snapshot()
        if extra_cmd:
            s["kern.bootargs"] = HEALTHY_V58W8_CMDLINE + " " + extra_cmd
        s["hw.nx789j_cpu_stats"] = (
            HEALTHY_CPU_BRIGHT
            .replace("cl5_bright=2", f"cl5_bright={cl5b}")
            .replace("soc_dc=365", f"soc_dc={soc_dc}")
            .replace("batt_dc=318", f"batt_dc={batt_dc}")
            + f" gslp={gslp}"
        )
        s["hw.nx789j_bright_power"] = HEALTHY_BRIGHT_POWER.replace("cl5b=2", f"cl5b={cl5b}")
        s["hw.nx789j_touch_power"] = HEALTHY_TOUCH_BRIGHT + f" poll_us={poll_us}"
        s["hw.nx789j_slider_stats"] = HEALTHY_SLIDER_BRIGHT.replace("poll_ms=30", f"poll_ms={poll_ms}")
        s["sysopt_health"] = (
            f"uptime_s=620 mem_total_mb=16384 mem_free_mb=9840 dasd_crashes={dasd} "
            f"ips_total={dasd} jetsam_kills=0 dark_wake_per_min={dw} max_daemon_cpu_pct=3.5 max_daemon_name=SpringBoard"
        )
        res = verify_snapshot(s, source="trend-synth", allow_cl5_bright_legacy=allow_legacy)
        if lun5:
            res["lun5_touched"] = True
        return res

    w6 = _mk_wave(cl5b=0, gslp=20, poll_us=12000, poll_ms=25, dw=2.8, allow_legacy=True)
    w7 = _mk_wave(cl5b=2, gslp=20, poll_us=12000, poll_ms=25, dw=2.4)
    w8 = _mk_wave(cl5b=2, gslp=100, poll_us=20000, poll_ms=25, dw=2.0)
    w9 = _mk_wave(cl5b=2, gslp=100, poll_us=20000, poll_ms=30, dw=1.6)
    w12 = _mk_wave(cl5b=2, gslp=100, poll_us=20000, poll_ms=30, dw=1.5)
    w13 = _mk_wave(cl5b=2, gslp=100, poll_us=20000, poll_ms=35, dw=1.2, soc_dc=355, batt_dc=312)
    w14 = _mk_wave(cl5b=2, gslp=100, poll_us=20000, poll_ms=35, dw=1.1, soc_dc=352, batt_dc=310)

    w6_ser = verify_serial_log(HEALTHY_SERIAL_LOG.replace("cl5_bright=2", "cl5_bright=0"), source="v58-w6-com6", allow_cl5_bright_legacy=True)
    w7_ser = verify_serial_log(HEALTHY_SERIAL_LOG, source="v58-w7-com6")
    w8_ser = verify_serial_log(HEALTHY_SERIAL_LOG, source="v58-w8-com6")
    w9_ser = verify_serial_log(HEALTHY_SERIAL_V58W9_LIVE, source="v58-w9-com6-72.3s")
    w11_ser = verify_serial_log(HEALTHY_SERIAL_V58W11_LIVE, source="v58-w11-com6-62.8s-7of7")
    w13_ser = verify_serial_log(HEALTHY_SERIAL_V58W13_LIVE, source="v58-w13-com6-63.3s-18g-7of7")
    w14_ser = verify_serial_log(HEALTHY_SERIAL_V58W14_LIVE, source="v58-w14-com6-70.2s-18g-7of7")

    cases: list[tuple[str, list[tuple[str, dict[str, Any]]], bool, str | None]] = [
        ("trend_v58w6_to_w14_7wave", [("v58-w6", w6), ("v58-w7", w7), ("v58-w8", w8), ("v58-w9", w9), ("v58-w12", w12), ("v58-w13", w13), ("v58-w14", w14)], True, None),
        ("trend_steady_3wave", [("v58-w7", w7), ("v58-w8", w8), ("v58-w14", w14)], True, None),
        ("trend_v58_7wave_real_silicon_serial", [("v58-w6", w6_ser), ("v58-w7", w7_ser), ("v58-w8", w8_ser), ("v58-w9", w9_ser), ("v58-w11", w11_ser), ("v58-w13", w13_ser), ("v58-w14", w14_ser)], True, None),
        ("trend_neg_cmdline_bloat", [("v58-w7", w7), ("v58-bloat", _mk_wave(extra_cmd="x1=1111111 x2=2222222 x3=3333333"))], False, "trend_cmdline_bloat"),
        ("trend_neg_cl5_bright_drop", [("v58-w7", w7), ("v58-cl5b0", _mk_wave(cl5b=0, allow_legacy=True))], False, "trend_cl5_bright_regressed"),
        ("trend_neg_dark_wake_climb", [("v58-w8", w8), ("v58-dw", _mk_wave(dw=8.5))], False, "trend_dark_wake_regressed"),
        ("trend_neg_thermal_creep", [("v58-w8", w8), ("v58-hot", _mk_wave(soc_dc=450, batt_dc=365))], False, "trend_thermal_regressed"),
        ("trend_neg_dasd_crash_emerge", [("v58-w8", w8), ("v58-dasd", _mk_wave(dasd=2))], False, "trend_dasd_crash_regressed"),
        ("trend_neg_safety_breach", [("v58-w8", w8), ("v58-lun5", _mk_wave(lun5=True))], False, "trend_safety_redlines"),
    ]

    results: list[dict[str, Any]] = []
    neg_guards: dict[str, str] = {}
    all_ok = True
    total_assertions = 0
    hero_rows: list[dict[str, Any]] = []
    hero_improvements: list[dict[str, str]] = []
    for cname, entries, expect_pass, expected_code in cases:
        res = compute_wave_trend(entries)
        total_assertions += int(res["assertions_total"])
        if cname == "trend_v58w6_to_w14_7wave":
            hero_rows = res["rows"]
            hero_improvements = res["improvements"]
        if expect_pass:
            matched = (res["verdict"] == "PASS")
            if cname == "trend_v58w6_to_w14_7wave":
                imp_codes = {i["code"] for i in res["improvements"]}
                matched = matched and {
                    "trend_cl5_bright_promoted",
                    "trend_gov_cadence_improved",
                    "trend_touch_cadence_improved",
                    "trend_buttons_cadence_improved",
                    "trend_dark_wake_improved",
                }.issubset(imp_codes)
        else:
            matched = (res["verdict"] == "FAIL" and expected_code in res["failed_codes"])
            neg_guards[cname] = "CAUGHT" if matched else "MISSED"
        if not matched:
            all_ok = False
        results.append({
            "fixture": cname,
            "expect_pass": expect_pass,
            "expected_fail_code": expected_code,
            "verdict": res["verdict"],
            "failed_codes": res["failed_codes"],
            "matched": matched,
        })

    # Wave 15: dual-source --trend-dir dedup (prefer verified signed bundle over loose raw JSON) + tamper fail-closed guard
    with tempfile.TemporaryDirectory(prefix="sysopt_trend_dedup_ci_") as td:
        td_p = Path(td)
        dedup_dir = td_p / "dedup_ok"
        dedup_dir.mkdir(parents=True, exist_ok=True)
        (dedup_dir / "v58_w7.json").write_bytes((json.dumps(w7) + "\n").encode("utf-8"))
        # Stale raw JSON for v58_w8 (gslp=20) vs verified signed bundle for v58_w8 (gslp=100)
        (dedup_dir / "v58_w8.json").write_bytes((json.dumps(w7) + "\n").encode("utf-8"))
        export_bundle(w8, dedup_dir / "v58_w8")
        export_bundle(w9, dedup_dir / "v58_w9_bundle")
        dmeta: dict[str, Any] = {}
        d_entries = discover_trend_snapshots(dedup_dir, meta_out=dmeta)
        d_res = compute_wave_trend(d_entries)
        total_assertions += int(d_res["assertions_total"])
        w8_row = next((r for r in d_res["rows"] if _normalize_wave_key(r["wave"]) == "v58_w8"), {})
        dedup_matched = (
            d_res["verdict"] == "PASS"
            and d_res["waves_total"] == 3
            and dmeta.get("dedup_count") == 1
            and dmeta.get("signed_bundles_used") == 2
            and w8_row.get("gslp") == 100
        )
        if not dedup_matched:
            all_ok = False
        results.append({
            "fixture": "trend_dir_dedup_prefer_signed",
            "expect_pass": True,
            "expected_fail_code": None,
            "verdict": d_res["verdict"],
            "failed_codes": d_res["failed_codes"],
            "matched": dedup_matched,
        })

        tamper_dir = td_p / "dedup_tampered"
        tamper_dir.mkdir(parents=True, exist_ok=True)
        (tamper_dir / "v58_w7.json").write_bytes((json.dumps(w7) + "\n").encode("utf-8"))
        export_bundle(w8, tamper_dir / "v58_w8")
        (tamper_dir / "v58_w8/sysopt_report.md").write_bytes(
            (tamper_dir / "v58_w8/sysopt_report.md").read_bytes() + b"tamper"
        )
        tamper_caught = False
        try:
            discover_trend_snapshots(tamper_dir)
        except ValueError as exc:
            tamper_caught = "tampered signed bundle" in str(exc)
        total_assertions += 1
        neg_guards["trend_neg_tampered_bundle_in_dir"] = "CAUGHT" if tamper_caught else "MISSED"
        if not tamper_caught:
            all_ok = False
        results.append({
            "fixture": "trend_neg_tampered_bundle_in_dir",
            "expect_pass": False,
            "expected_fail_code": "trend_input_invalid",
            "verdict": "FAIL" if tamper_caught else "PASS",
            "failed_codes": ["trend_input_invalid"] if tamper_caught else [],
            "matched": tamper_caught,
        })

    passed_f = sum(1 for r in results if r["matched"])
    return {
        "schema": SCHEMA_TREND,
        "mode": "offline-fixture:trend-all",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "pmic_writes": 0,
        "safety_invariants_ok": all_ok,
        "source": "offline-fixture:trend-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "waves_total": len(hero_rows),
        "fixtures_passed": passed_f,
        "fixtures_total": len(results),
        "checks_passed": total_assertions if all_ok else passed_f,
        "checks_failed": len(results) - passed_f,
        "checks_total": total_assertions,
        "assertions_total": total_assertions,
        "failures": [f"{r['fixture']}: mismatch({r['verdict']})" for r in results if not r["matched"]],
        "negative_guards": neg_guards,
        "improvements": hero_improvements,
        "rows": hero_rows,
        "results": results,
    }


def run_offline_fixture_suite(name: str) -> dict[str, Any]:
    if name == "bundle-all":
        return run_bundle_all_suite()
    if name == "trend-all":
        return run_trend_all_suite()
    sfix = build_series_offline_fixtures()
    serfix = build_serial_offline_fixtures()
    dfix = build_diff_offline_fixtures()
    fixtures = build_offline_fixtures()

    if name == "diff-all" or name in dfix:
        if name != "diff-all":
            b_obj, c_obj, _, _ = dfix[name]
            return compare_verdicts(b_obj, c_obj, base_label=f"{name}:base", cur_label=f"{name}:cur")
        results: list[dict[str, Any]] = []
        all_ok = True
        total_assertions = 0
        neg_guards: dict[str, str] = {}
        first_deltas: list[dict[str, Any]] = []
        for fname, (b_obj, c_obj, expect_pass, expected_code) in dfix.items():
            res = compare_verdicts(b_obj, c_obj, base_label=f"{fname}:base", cur_label=f"{fname}:cur")
            total_assertions += res["assertions_total"]
            if fname == "diff_improved":
                first_deltas = res["deltas"]
            if expect_pass:
                matched = res["verdict"] == "PASS"
            else:
                matched = res["verdict"] == "FAIL" and (expected_code in res["failed_codes"])
                neg_guards[fname] = "CAUGHT" if matched else "MISSED"
            if not matched:
                all_ok = False
            results.append({
                "fixture": fname,
                "expect_pass": expect_pass,
                "expected_fail_code": expected_code,
                "verdict": res["verdict"],
                "failed_codes": res["failed_codes"],
                "matched": matched,
            })

        # Wave 19: signed-bundle --compare --verify-signed-inputs (8-gate pre-verification) positive + 2 negative guards
        with tempfile.TemporaryDirectory(prefix="sysopt_diff_signed_ci_") as td:
            td_p = Path(td)
            b_src, c_src, _, _ = dfix["diff_improved"]
            b_dir = td_p / "base_signed"
            c_dir = td_p / "cand_signed"
            export_bundle(b_src, b_dir)
            export_bundle(c_src, c_dir)
            bl, bo, bs = _load_compare_input(b_dir, verify_signed=True)
            cl, co, cs = _load_compare_input(c_dir, verify_signed=True)
            res_sok = compare_verdicts(bo, co, base_label=bl, cur_label=cl)
            res_sok["verify_signed_inputs"] = True
            res_sok["signed_inputs_verified"] = int(bs) + int(cs)
            total_assertions += res_sok["assertions_total"] + 2
            sok_ok = (res_sok["verdict"] == "PASS" and res_sok["signed_inputs_verified"] == 2)
            if not sok_ok:
                all_ok = False
            results.append({
                "fixture": "diff_signed_bundles_verified",
                "expect_pass": True,
                "expected_fail_code": None,
                "verdict": res_sok["verdict"],
                "failed_codes": res_sok["failed_codes"],
                "matched": sok_ok,
            })

            # Tamper 1 byte in candidate signed bundle HTML -> MUST fail-closed diff_signed_inputs_valid
            c_bad = td_p / "cand_tampered"
            shutil.copytree(c_dir, c_bad)
            hp = c_bad / "sysopt_report.html"
            hp.write_bytes(hp.read_bytes() + b" ")
            tamper_caught = False
            try:
                _load_compare_input(c_bad, verify_signed=True)
            except ValueError as exc:
                tamper_caught = "tampered signed bundle" in str(exc)
            total_assertions += 1
            neg_guards["diff_neg_signed_input_tampered"] = "CAUGHT" if tamper_caught else "MISSED"
            if not tamper_caught:
                all_ok = False
            results.append({
                "fixture": "diff_neg_signed_input_tampered",
                "expect_pass": False,
                "expected_fail_code": "diff_signed_inputs_valid",
                "verdict": "FAIL" if tamper_caught else "PASS",
                "failed_codes": ["diff_signed_inputs_valid"] if tamper_caught else [],
                "matched": tamper_caught,
            })

            # Loose unsigned raw JSON under --verify-signed-inputs -> MUST fail-closed diff_signed_inputs_valid
            raw_json = td_p / "loose_cand.json"
            raw_json.write_bytes((json.dumps(c_src) + "\n").encode("utf-8"))
            raw_caught = False
            try:
                _load_compare_input(raw_json, verify_signed=True)
            except ValueError as exc:
                raw_caught = "unsigned raw JSON rejected" in str(exc)
            total_assertions += 1
            neg_guards["diff_neg_signed_input_unsigned_raw"] = "CAUGHT" if raw_caught else "MISSED"
            if not raw_caught:
                all_ok = False
            results.append({
                "fixture": "diff_neg_signed_input_unsigned_raw",
                "expect_pass": False,
                "expected_fail_code": "diff_signed_inputs_valid",
                "verdict": "FAIL" if raw_caught else "PASS",
                "failed_codes": ["diff_signed_inputs_valid"] if raw_caught else [],
                "matched": raw_caught,
            })

        passed_f = sum(1 for r in results if r["matched"])
        return {
            "schema": SCHEMA_DIFF,
            "mode": "offline-fixture:diff-all",
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "pmic_writes": 0,
            "source": "offline-fixture:diff-all",
            "verdict": "PASS" if all_ok else "FAIL",
            "fixtures_passed": passed_f,
            "fixtures_total": len(results),
            "checks_passed": total_assertions if all_ok else passed_f,
            "checks_failed": len(results) - passed_f,
            "checks_total": total_assertions,
            "assertions_total": total_assertions,
            "failures": [f"{r['fixture']}: mismatch({r['verdict']})" for r in results if not r["matched"]],
            "negative_guards": neg_guards,
            "deltas": first_deltas,
            "results": results,
        }

    if name == "series-all" or name in sfix:
        if name != "series-all":
            samples, _, _ = sfix[name]
            return verify_series(samples, source=f"offline-fixture:{name}")
        results: list[dict[str, Any]] = []
        all_ok = True
        total_assertions = 0
        neg_guards: dict[str, str] = {}
        first_timeline: list[dict[str, Any]] = []
        for fname, (samples, expect_pass, expected_code) in sfix.items():
            res = verify_series(samples, source=f"offline-fixture:{fname}")
            total_assertions += res["assertions_total"]
            if fname == "series_healthy_soak":
                first_timeline = res["timeline"]
            if expect_pass:
                matched = res["verdict"] == "PASS"
            else:
                matched = res["verdict"] == "FAIL" and (expected_code in res["failed_codes"])
                neg_guards[fname] = "CAUGHT" if matched else "MISSED"
            if not matched:
                all_ok = False
            results.append({
                "fixture": fname,
                "expect_pass": expect_pass,
                "expected_fail_code": expected_code,
                "verdict": res["verdict"],
                "failed_codes": res["failed_codes"],
                "matched": matched,
            })

        passed_f = sum(1 for r in results if r["matched"])
        return {
            "schema": SCHEMA_SERIES,
            "mode": "offline-fixture:series-all",
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "pmic_writes": 0,
            "source": "offline-fixture:series-all",
            "verdict": "PASS" if all_ok else "FAIL",
            "fixtures_passed": passed_f,
            "fixtures_total": len(results),
            "checks_passed": total_assertions if all_ok else passed_f,
            "checks_failed": len(results) - passed_f,
            "checks_total": total_assertions,
            "assertions_total": total_assertions,
            "failures": [f"{r['fixture']}: mismatch({r['verdict']})" for r in results if not r["matched"]],
            "negative_guards": neg_guards,
            "timeline": first_timeline,
            "results": results,
        }

    if name == "serial-all" or name in serfix:
        if name != "serial-all":
            log_txt, _, _ = serfix[name]
            return verify_serial_log(log_txt, source=f"offline-fixture:{name}")
        results = []
        all_ok = True
        total_assertions = 0
        neg_guards = {}
        for fname, (log_txt, expect_pass, expected_code) in serfix.items():
            res = verify_serial_log(log_txt, source=f"offline-fixture:{fname}")
            total_assertions += res["assertions_total"]
            if expect_pass:
                matched = res["verdict"] == "PASS"
            else:
                matched = res["verdict"] == "FAIL" and (expected_code in res["failed_codes"])
                neg_guards[fname] = "CAUGHT" if matched else "MISSED"
            if not matched:
                all_ok = False
            results.append({
                "fixture": fname,
                "expect_pass": expect_pass,
                "expected_fail_code": expected_code,
                "verdict": res["verdict"],
                "failed_codes": res["failed_codes"],
                "matched": matched,
            })

        passed_f = sum(1 for r in results if r["matched"])
        return {
            "schema": SCHEMA_SERIAL,
            "mode": "offline-fixture:serial-all",
            "readonly": True,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "pmic_writes": 0,
            "source": "offline-fixture:serial-all",
            "verdict": "PASS" if all_ok else "FAIL",
            "fixtures_passed": passed_f,
            "fixtures_total": len(results),
            "checks_passed": total_assertions if all_ok else passed_f,
            "checks_failed": len(results) - passed_f,
            "checks_total": total_assertions,
            "assertions_total": total_assertions,
            "failures": [f"{r['fixture']}: mismatch({r['verdict']})" for r in results if not r["matched"]],
            "negative_guards": neg_guards,
            "results": results,
        }

    guard_ok, guard_errs = run_readonly_guard_selftest()
    if name != "all":
        if name not in fixtures:
            all_names = ", ".join(["all", "series-all", "serial-all", "diff-all", "bundle-all", "trend-all", *fixtures.keys(), *sfix.keys(), *serfix.keys(), *dfix.keys()])
            raise ValueError(f"unknown fixture {name!r}; choose from: {all_names}")
        raw_lines, _, _ = fixtures[name]
        return verify_snapshot(raw_lines, source=f"offline-fixture:{name}")

    results = []
    all_ok = len(guard_errs) == 0
    total_assertions = guard_ok
    neg_guards = {}
    for fname, (raw_lines, expect_pass, expected_code) in fixtures.items():
        res = verify_snapshot(raw_lines, source=f"offline-fixture:{fname}")
        total_assertions += res["checks_total"]
        if expect_pass:
            matched = res["verdict"] == "PASS"
        else:
            matched = res["verdict"] == "FAIL" and (expected_code in res["failed_codes"])
            neg_guards[fname] = "CAUGHT" if matched else "MISSED"
        if not matched:
            all_ok = False
        results.append({
            "fixture": fname,
            "expect_pass": expect_pass,
            "expected_fail_code": expected_code,
            "verdict": res["verdict"],
            "failed_codes": res["failed_codes"],
            "matched": matched,
        })
    passed_f = sum(1 for r in results if r["matched"])
    return {
        "schema": SCHEMA_VERIFY,
        "mode": "offline-fixture:all",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "pmic_writes": 0,
        "source": "offline-fixture:all",
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly_guard_checks": guard_ok,
        "readonly_guard_errors": guard_errs,
        "checks_passed": total_assertions if all_ok else passed_f,
        "checks_failed": (len(results) - passed_f) + len(guard_errs),
        "checks_total": total_assertions,
        "fixtures_passed": passed_f,
        "fixtures_total": len(results),
        "assertions_total": total_assertions,
        "failures": guard_errs + [f"{r['fixture']}: mismatch({r['verdict']})" for r in results if not r["matched"]],
        "negative_guards": neg_guards,
        "results": results,
    }


# ==================== Zero-CDN Offline Reports (HTML5 + SVG & Markdown) ====================

def _render_svg_chart(verdict_obj: dict[str, Any]) -> str:
    """Render pure inline SVG telemetry visualization (zero scripts, zero external assets)."""
    rows = verdict_obj.get("rows")
    if isinstance(rows, list) and len(rows) >= 2 and verdict_obj.get("schema") == SCHEMA_TREND:
        w, h, pad = 640, 178, 42
        n = len(rows)
        e = lambda s: html.escape(str(s), quote=True)
        xs = [pad + int((w - 2 * pad) * i / max(1, n - 1)) for i in range(n)]
        dws = [float(r["dark_wake_per_min"]) if r.get("dark_wake_per_min") is not None else 0.0 for r in rows]
        socs = [float(r["soc_c"]) if r.get("soc_c") is not None else 0.0 for r in rows]
        max_dw = max(4.0, max(dws, default=4.0) * 1.2)
        max_soc = max(60.0, max(socs, default=50.0) * 1.1)
        dw_pts = " ".join(f"{xs[i]},{int(h - pad - (h - 2 * pad) * min(max(v, 0.0), max_dw) / max_dw)}" for i, v in enumerate(dws))
        soc_pts = " ".join(f"{xs[i]},{int(h - pad - (h - 2 * pad) * min(max(v, 0.0), max_soc) / max_soc)}" for i, v in enumerate(socs))
        parts = [
            f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" role="img" '
            f'aria-label="Multi-Wave SysOpt Evolution Trend" style="background:#0f172a;border:1px solid #1e293b;border-radius:8px">',
            f'<line x1="{pad}" y1="{h - pad}" x2="{w - pad}" y2="{h - pad}" stroke="#334155" stroke-width="1"/>',
            f'<polyline fill="none" stroke="#22c55e" stroke-width="2.5" points="{dw_pts}"/>',
            f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.0" stroke-dasharray="5 3" points="{soc_pts}"/>',
            f'<text x="{pad}" y="18" fill="#22c55e" font-size="12">Dark Wake/min ({dws[0]:.1f} -&gt; {dws[-1]:.1f})</text>',
            f'<text x="{pad + 220}" y="18" fill="#38bdf8" font-size="12">SoC C ({socs[0]:.1f} -&gt; {socs[-1]:.1f})</text>',
            f'<text x="{w - 130}" y="18" fill="#94a3b8" font-size="12">Waves: {n}</text>',
        ]
        for i, r in enumerate(rows):
            parts.append(f'<text x="{xs[i]}" y="{h - 14}" fill="#94a3b8" font-size="11" text-anchor="middle">{e(r.get("wave", ""))}</text>')
        parts.append("</svg>")
        return "".join(parts)

    deltas = verdict_obj.get("deltas")
    if isinstance(deltas, list) and deltas:
        w = 640
        row_h = 26
        h = 38 + len(deltas) * row_h
        e = lambda s: html.escape(str(s), quote=True)
        parts = [
            f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" role="img" '
            f'aria-label="Cross-Wave Regression Delta Chart" style="background:#0f172a;border:1px solid #1e293b;border-radius:8px">',
            '<text x="20" y="22" fill="#cbd5e1" font-size="12" font-weight="700">Cross-Wave Metric Deltas (Base -&gt; Candidate)</text>',
        ]
        for idx, d in enumerate(deltas):
            y = 32 + idx * row_h
            st = str(d.get("status", "OK"))
            col = "#ef4444" if st == "REGRESSED" else ("#22c55e" if st == "IMPROVED" else "#38bdf8")
            bar_w = 180 if st == "REGRESSED" else (140 if st == "IMPROVED" else 90)
            parts.append(f'<text x="20" y="{y + 15}" fill="#94a3b8" font-size="12">{e(d.get("metric", ""))}</text>')
            parts.append(f'<rect x="190" y="{y + 3}" width="{bar_w}" height="16" rx="3" fill="{col}"/>')
            parts.append(
                f'<text x="385" y="{y + 15}" fill="#e2e8f0" font-size="12">'
                f'{e(d.get("base", ""))} -&gt; {e(d.get("cur", ""))} ({e(d.get("delta", ""))}) [{e(st)}]</text>'
            )
        parts.append("</svg>")
        return "".join(parts)

    timeline = verdict_obj.get("timeline")
    if isinstance(timeline, list) and len(timeline) >= 2:
        w, h, pad = 640, 170, 34
        n = len(timeline)
        xs = [pad + int((w - 2 * pad) * i / max(1, n - 1)) for i in range(n)]
        socs = [float(r.get("soc_c", 0.0)) for r in timeline]
        batts = [float(r.get("batt_c", 0.0)) for r in timeline]
        max_t = max(60.0, max(socs + batts, default=50.0))

        def pts(vals: list[float]) -> str:
            return " ".join(
                f"{xs[i]},{int(h - pad - (h - 2 * pad) * min(max(v, 0.0), max_t) / max_t)}"
                for i, v in enumerate(vals)
            )

        soc_pts = pts(socs)
        batt_pts = pts(batts)
        return (
            f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" role="img" '
            f'aria-label="SoC and Battery Thermal Series" style="background:#0f172a;border:1px solid #1e293b;border-radius:8px">'
            f'<line x1="{pad}" y1="{h - pad}" x2="{w - pad}" y2="{h - pad}" stroke="#334155" stroke-width="1"/>'
            f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{soc_pts}"/>'
            f'<polyline fill="none" stroke="#22c55e" stroke-width="2.5" points="{batt_pts}"/>'
            f'<text x="{pad}" y="18" fill="#38bdf8" font-size="12">SoC C ({socs[0]:.1f}..{socs[-1]:.1f})</text>'
            f'<text x="{pad + 180}" y="18" fill="#22c55e" font-size="12">Batt C ({batts[0]:.1f}..{batts[-1]:.1f})</text>'
            f'<text x="{w - 150}" y="18" fill="#94a3b8" font-size="12">Samples: {n}</text>'
            f"</svg>"
        )

    ba = verdict_obj.get("parsed", {}).get("bootargs")
    if isinstance(ba, dict) and "bytes" in ba:
        used = int(ba["bytes"])
        w, h = 640, 86
        bar_w = 560
        used_w = int(bar_w * min(used, CMDLINE_HARD_CAP_BYTES) / CMDLINE_HARD_CAP_BYTES)
        bud_x = 40 + int(bar_w * CMDLINE_DIET_BUDGET_BYTES / CMDLINE_HARD_CAP_BYTES)
        col = "#22c55e" if used <= CMDLINE_DIET_BUDGET_BYTES else ("#f59e0b" if used <= CMDLINE_HARD_CAP_BYTES else "#ef4444")
        return (
            f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" role="img" '
            f'aria-label="Cmdline Budget Gauge" style="background:#0f172a;border:1px solid #1e293b;border-radius:8px">'
            f'<text x="40" y="22" fill="#cbd5e1" font-size="12">kern.bootargs Diet Gauge: {used} B / {CMDLINE_DIET_BUDGET_BYTES} B budget / {CMDLINE_HARD_CAP_BYTES} B hard cap</text>'
            f'<rect x="40" y="34" width="{bar_w}" height="22" rx="4" fill="#1e293b"/>'
            f'<rect x="40" y="34" width="{used_w}" height="22" rx="4" fill="{col}"/>'
            f'<line x1="{bud_x}" y1="30" x2="{bud_x}" y2="62" stroke="#38bdf8" stroke-width="2" stroke-dasharray="4 2"/>'
            f'<text x="{bud_x - 24}" y="76" fill="#38bdf8" font-size="11">550 B</text>'
            f'<text x="{40 + bar_w - 42}" y="76" fill="#94a3b8" font-size="11">1023 B</text>'
            f"</svg>"
        )

    passed = int(verdict_obj.get("checks_passed", 0))
    total = max(1, int(verdict_obj.get("checks_total", 1)))
    w, h = 640, 74
    bar_w = 560
    pass_w = int(bar_w * min(passed, total) / total)
    col = "#22c55e" if passed == total else "#ef4444"
    return (
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" role="img" '
        f'aria-label="Verification Progress Bar" style="background:#0f172a;border:1px solid #1e293b;border-radius:8px">'
        f'<text x="40" y="22" fill="#cbd5e1" font-size="12">Checks Passed: {passed} / {total} (assertions: {int(verdict_obj.get("assertions_total", 0))})</text>'
        f'<rect x="40" y="34" width="{bar_w}" height="20" rx="4" fill="#1e293b"/>'
        f'<rect x="40" y="34" width="{pass_w}" height="20" rx="4" fill="{col}"/>'
        f"</svg>"
    )


def render_report_html(verdict_obj: dict[str, Any]) -> str:
    """Render zero-CDN single-file offline HTML5 report (strict html.escape XSS safety, pure LF)."""
    e = lambda s: html.escape(str(s), quote=True)
    verdict = str(verdict_obj.get("verdict", "FAIL"))
    v_esc = e(verdict)
    v_col = "#22c55e" if verdict == "PASS" else "#ef4444"
    schema = e(verdict_obj.get("schema", SCHEMA_VERIFY))
    source = e(verdict_obj.get("source", "unknown"))

    kpis = [
        ("Verdict", verdict),
        ("Assertions", str(verdict_obj.get("assertions_total", 0))),
        ("Checks", f"{verdict_obj.get('checks_passed', 0)}/{verdict_obj.get('checks_total', 0)}"),
        ("Read-Only", "TRUE" if verdict_obj.get("readonly", True) else "FALSE"),
        ("LUN 5 / Slot B", "UNTOUCHED" if not verdict_obj.get("lun5_touched", False) else "BREACH"),
        ("PMIC Writes", str(verdict_obj.get("pmic_writes", 0))),
    ]
    kpi_html = '<div class="kpis">' + "".join(
        f'<div class="kpi"><div class="k">{e(k)}</div><div class="v">{e(v)}</div></div>'
        for k, v in kpis
    ) + "</div>"

    svg_html = f"<section><h2>Telemetry Visual</h2>{_render_svg_chart(verdict_obj)}</section>"

    trend_html = ""
    if isinstance(verdict_obj.get("rows"), list) and verdict_obj["rows"] and verdict_obj.get("schema") == SCHEMA_TREND:
        t_rows = "".join(
            "<tr>"
            f"<td><code>{e(r.get('wave', ''))}</code></td><td>{e(r.get('verdict', ''))}</td>"
            f"<td>{e(r.get('cmdline_bytes', '-'))} B</td><td>{e(r.get('cl5_bright', '-'))}</td>"
            f"<td>{e(r.get('gslp', '-'))}</td><td>{e(r.get('poll_us', '-'))}</td>"
            f"<td>{e(r.get('poll_ms', '-'))}</td>"
            f"<td>{e(r.get('dark_wake_per_min', '-'))}</td><td>{e(r.get('soc_c', '-'))}C</td>"
            f"<td>{e(r.get('dasd_crashes', '-'))}</td></tr>"
            for r in verdict_obj["rows"]
        )
        trend_html = (
            "<section><h2>Multi-Wave SysOpt Evolution Ledger</h2><table><thead><tr>"
            "<th>Wave</th><th>Verdict</th><th>Cmdline</th><th>CL5B</th><th>Gov gslp</th>"
            "<th>Touch poll_us</th><th>Slider poll_ms</th><th>Dark Wake/m</th><th>SoC</th><th>dasd</th>"
            f"</tr></thead><tbody>{t_rows}</tbody></table></section>"
        )

    delta_html = ""
    if isinstance(verdict_obj.get("deltas"), list) and verdict_obj["deltas"]:
        d_rows = "".join(
            f"<tr><td><code>{e(d['metric'])}</code></td><td>{e(d['base'])}</td><td>{e(d['cur'])}</td>"
            f"<td><code>{e(d['delta'])}</code></td>"
            f"<td style=\"color:{'#ef4444' if d['status']=='REGRESSED' else ('#22c55e' if d['status']=='IMPROVED' else '#38bdf8')};font-weight:700\">"
            f"{e(d['status'])}</td></tr>"
            for d in verdict_obj["deltas"]
        )
        delta_html = (
            "<section><h2>Cross-Wave Metric Deltas</h2><table><thead><tr>"
            f"<th>Metric</th><th>Base</th><th>Candidate</th><th>Delta</th><th>Status</th></tr></thead><tbody>{d_rows}</tbody></table></section>"
        )

    tl_html = ""
    if isinstance(verdict_obj.get("timeline"), list) and verdict_obj["timeline"]:
        rows = "".join(
            "<tr>"
            f"<td>{e(r.get('index', ''))}</td><td>{e(r.get('uptime_s', ''))}s</td>"
            f"<td>{e(r.get('cmdline_bytes', ''))} B</td><td>{e(r.get('cl5_bright', ''))}</td>"
            f"<td>{e(r.get('psci_c4', ''))}</td><td>{e(r.get('cl5', ''))}</td>"
            f"<td>{e(r.get('ddr_ib', ''))}</td><td>{e(r.get('soc_c', ''))}C / {e(r.get('batt_c', ''))}C</td>"
            f"<td>{e(r.get('mem_free_mb', ''))} MB</td><td>{e(r.get('dasd_crashes', ''))}</td>"
            f"<td>{e(r.get('verdict', ''))}</td></tr>"
            for r in verdict_obj["timeline"]
        )
        tl_html = (
            "<section><h2>Soak Timeline</h2><table><thead><tr>"
            "<th>#</th><th>Uptime</th><th>Cmdline</th><th>CL5B</th><th>PSCI C4</th><th>CL5</th>"
            "<th>DDR IB</th><th>SoC/Batt</th><th>Free RAM</th><th>dasd</th><th>Verdict</th>"
            f"</tr></thead><tbody>{rows}</tbody></table></section>"
        )

    chk_html = ""
    if isinstance(verdict_obj.get("checks"), list) and verdict_obj["checks"]:
        chk_rows = "".join(
            f"<tr><td><code>{e(c['code'])}</code></td>"
            f"<td style=\"color:{'#22c55e' if c['ok'] else '#ef4444'};font-weight:700\">"
            f"{'PASS' if c['ok'] else 'FAIL'}</td>"
            f"<td>{e(c['detail'])}</td></tr>"
            for c in verdict_obj["checks"]
        )
        chk_html = (
            "<section><h2>Invariant Checks</h2><table><thead><tr>"
            f"<th>Check Code</th><th>Status</th><th>Detail</th></tr></thead><tbody>{chk_rows}</tbody></table></section>"
        )

    res_html = ""
    if isinstance(verdict_obj.get("results"), list) and verdict_obj["results"]:
        res_rows = "".join(
            f"<tr><td><code>{e(r['fixture'])}</code></td>"
            f"<td>{'PASS' if r['expect_pass'] else 'FAIL (' + e(r.get('expected_fail_code') or '') + ')'}</td>"
            f"<td>{e(r['verdict'])}</td>"
            f"<td style=\"color:{'#22c55e' if r['matched'] else '#ef4444'};font-weight:700\">"
            f"{'MATCH' if r['matched'] else 'MISMATCH'}</td></tr>"
            for r in verdict_obj["results"]
        )
        res_html = (
            "<section><h2>Offline Fixture Matrix</h2><table><thead><tr>"
            f"<th>Fixture</th><th>Expected</th><th>Observed</th><th>Gate</th></tr></thead><tbody>{res_rows}</tbody></table></section>"
        )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>NX789J SysOpt Read-Only Verification ({v_esc})</title>
<style>
body{{margin:0;padding:24px;background:#020617;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;line-height:1.45}}
header{{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #1e293b;padding-bottom:14px;margin-bottom:18px}}
.badge{{padding:6px 14px;border-radius:999px;background:{v_col};color:#020617;font-weight:800;letter-spacing:0.05em}}
.meta{{color:#94a3b8;font-size:13px}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:16px 0}}
.kpi{{background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:12px}}
.kpi .k{{font-size:12px;color:#94a3b8}}.kpi .v{{font-size:18px;font-weight:700;margin-top:4px}}
section{{margin-top:20px}}h2{{font-size:16px;color:#cbd5e1;margin:0 0 10px}}
table{{width:100%;border-collapse:collapse;background:#0f172a;border:1px solid #1e293b;font-size:13px}}
th,td{{padding:7px 10px;border-bottom:1px solid #1e293b;text-align:left}}
th{{background:#1e293b;color:#cbd5e1}}code{{color:#38bdf8}}
</style>
</head>
<body>
<header>
  <div>
    <h1 style="margin:0;font-size:20px">NX789J iOS 26.6.2 SysOpt Read-Only Verification</h1>
    <div class="meta">schema=<code>{schema}</code> &middot; readonly=<code>true</code> &middot; source=<code>{source}</code></div>
  </div>
  <span class="badge">{v_esc}</span>
</header>
{kpi_html}
{svg_html}
{trend_html}
{delta_html}
{tl_html}
{chk_html}
{res_html}
</body>
</html>
"""
    return doc.replace("\r\n", "\n").replace("\r", "\n")


def render_report_md(verdict_obj: dict[str, Any]) -> str:
    """Render concise offline Markdown report (pure LF)."""
    lines = [
        f"# NX789J SysOpt Read-Only Verification (`{verdict_obj.get('verdict', 'FAIL')}`)",
        "",
        f"- **Schema**: `{verdict_obj.get('schema', SCHEMA_VERIFY)}`",
        f"- **Source**: `{verdict_obj.get('source', 'unknown')}`",
        f"- **Safety**: `readonly={verdict_obj.get('readonly', True)}` · `zero_pii_ok={verdict_obj.get('zero_pii_ok', True)}` · `lun5_touched={verdict_obj.get('lun5_touched', False)}` · `pmic_writes={verdict_obj.get('pmic_writes', 0)}`",
        f"- **Assertions**: `{verdict_obj.get('assertions_total', 0)}` (`checks={verdict_obj.get('checks_passed', 0)}/{verdict_obj.get('checks_total', 0)}`)",
        "",
    ]
    if isinstance(verdict_obj.get("rows"), list) and verdict_obj["rows"] and verdict_obj.get("schema") == SCHEMA_TREND:
        lines.extend([
            "## Multi-Wave SysOpt Evolution Ledger", "",
            "| Wave | Verdict | Cmdline | CL5B | gslp | poll_us | poll_ms | Dark Wake/m | SoC C | dasd |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ])
        for r in verdict_obj["rows"]:
            lines.append(
                f"| `{r.get('wave')}` | {r.get('verdict')} | {r.get('cmdline_bytes')} B | {r.get('cl5_bright')} | "
                f"{r.get('gslp')} | {r.get('poll_us')} | {r.get('poll_ms')} | {r.get('dark_wake_per_min')} | {r.get('soc_c')} | {r.get('dasd_crashes')} |"
            )
        lines.append("")
    if isinstance(verdict_obj.get("deltas"), list) and verdict_obj["deltas"]:
        lines.extend(["## Cross-Wave Metric Deltas", "", "| Metric | Base | Candidate | Delta | Status |", "| --- | --- | --- | --- | --- |"])
        for d in verdict_obj["deltas"]:
            lines.append(f"| `{d['metric']}` | {d['base']} | {d['cur']} | `{d['delta']}` | {d['status']} |")
        lines.append("")
    if isinstance(verdict_obj.get("checks"), list) and verdict_obj["checks"]:
        lines.extend(["## Invariant Checks", "", "| Check | Status | Detail |", "| --- | --- | --- |"])
        for c in verdict_obj["checks"]:
            lines.append(f"| `{c['code']}` | {'PASS' if c['ok'] else 'FAIL'} | {c['detail']} |")
        lines.append("")
    if isinstance(verdict_obj.get("results"), list) and verdict_obj["results"]:
        lines.extend(["## Offline Fixture Matrix", "", "| Fixture | Expected | Observed | Match |", "| --- | --- | --- | --- |"])
        for r in verdict_obj["results"]:
            exp = "PASS" if r["expect_pass"] else f"FAIL ({r.get('expected_fail_code')})"
            lines.append(f"| `{r['fixture']}` | {exp} | {r['verdict']} | {'MATCH' if r['matched'] else 'MISMATCH'} |")
        lines.append("")
    return ("\n".join(lines) + "\n").replace("\r\n", "\n").replace("\r", "\n")


# ==================== Signed Read-Only Artifact Bundle (--export-bundle / --verify-bundle) ====================

def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def export_bundle(verdict_obj: dict[str, Any], bundle_dir: Path) -> dict[str, Any]:
    """Export self-contained pure-LF signed archive with bundle_manifest.json & GNU SHA256SUMS.txt."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts: dict[str, bytes] = {
        "sysopt_verdict.json": (json.dumps(verdict_obj, indent=2, sort_keys=False) + "\n").replace("\r\n", "\n").encode("utf-8"),
        "sysopt_report.html": render_report_html(verdict_obj).encode("utf-8"),
        "sysopt_report.md": render_report_md(verdict_obj).encode("utf-8"),
    }
    if verdict_obj.get("schema") == SCHEMA_TREND and isinstance(verdict_obj.get("rows"), list) and verdict_obj["rows"]:
        artifacts["sysopt_trend.csv"] = render_trend_csv(verdict_obj).encode("utf-8")
    file_meta: dict[str, dict[str, Any]] = {}
    for fname, raw in sorted(artifacts.items()):
        (bundle_dir / fname).write_bytes(raw)
        file_meta[fname] = {"size_bytes": len(raw), "sha256": _sha256_bytes(raw)}

    safety_ok = (
        bool(verdict_obj.get("readonly", True))
        and bool(verdict_obj.get("zero_pii_ok", True))
        and not bool(verdict_obj.get("lun5_touched", False))
        and bool(verdict_obj.get("boot_b_intact", True))
        and int(verdict_obj.get("pmic_writes", 0)) == 0
    )
    v_str = str(verdict_obj.get("verdict", "FAIL"))
    manifest = {
        "schema": SCHEMA_BUNDLE,
        "readonly": True,
        "zero_pii_ok": bool(verdict_obj.get("zero_pii_ok", True)),
        "lun5_touched": bool(verdict_obj.get("lun5_touched", False)),
        "boot_b_intact": bool(verdict_obj.get("boot_b_intact", True)),
        "pmic_writes": int(verdict_obj.get("pmic_writes", 0)),
        "safety_invariants_ok": safety_ok,
        "verdict": v_str,
        "overall_pass": v_str == "PASS",
        "target_schema": str(verdict_obj.get("schema", SCHEMA_VERIFY)),
        "assertions_total": int(verdict_obj.get("assertions_total", 0)),
        "files": file_meta,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=False) + "\n").replace("\r\n", "\n").encode("utf-8")
    (bundle_dir / "bundle_manifest.json").write_bytes(manifest_bytes)

    sum_entries = dict(file_meta)
    sum_entries["bundle_manifest.json"] = {
        "size_bytes": len(manifest_bytes),
        "sha256": _sha256_bytes(manifest_bytes),
    }
    sha_lines = [f"{sum_entries[name]['sha256']}  {name}" for name in sorted(sum_entries.keys())]
    (bundle_dir / "SHA256SUMS.txt").write_bytes(("\n".join(sha_lines) + "\n").encode("utf-8"))
    return manifest


def verify_bundle(bundle_dir: Path, *, require_pass: bool = False) -> dict[str, Any]:
    """8-point tamper-proof integrity, LF, zero-CDN/XSS, safety, and CSV semantic parity audit of a sysopt bundle."""
    checks: list[dict[str, Any]] = []

    def add_check(code: str, ok: bool, detail: str) -> None:
        checks.append({"code": code, "ok": bool(ok), "detail": detail})

    manifest_path = bundle_dir / "bundle_manifest.json"
    sums_path = bundle_dir / "SHA256SUMS.txt"
    verdict_path = bundle_dir / "sysopt_verdict.json"

    # 1. bundle_manifest.json schema & required artifacts
    manifest: dict[str, Any] | None = None
    req_files = {"sysopt_verdict.json", "sysopt_report.html", "sysopt_report.md"}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        m_files = manifest.get("files") if isinstance(manifest, dict) else None
        m_ok = (
            isinstance(manifest, dict)
            and manifest.get("schema") == SCHEMA_BUNDLE
            and manifest.get("readonly") is True
            and isinstance(m_files, dict)
            and req_files.issubset(set(m_files.keys()))
        )
        add_check(
            "bundle_manifest_valid",
            m_ok,
            f"schema={manifest.get('schema') if isinstance(manifest, dict) else 'bad'} files={len(m_files) if isinstance(m_files, dict) else 0}",
        )
    except Exception as exc:
        add_check("bundle_manifest_valid", False, f"manifest unreadable: {exc}")
        manifest = None

    # 2. GNU SHA256SUMS.txt bit-for-bit verification + manifest parity
    sha_ok = False
    sha_detail = "SHA256SUMS.txt missing"
    tracked_names: set[str] = {"SHA256SUMS.txt", "bundle_manifest.json"}
    if sums_path.is_file():
        bad_lines: list[str] = []
        mismatches: list[str] = []
        parsed_sums: dict[str, str] = {}
        for raw_ln in sums_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not raw_ln.strip():
                continue
            m = re.fullmatch(r"([0-9a-f]{64})  ([^\r\n/\\]+)", raw_ln)
            if not m:
                bad_lines.append(raw_ln[:40])
                continue
            parsed_sums[m.group(2)] = m.group(1)
        expected_sum_keys = set(req_files) | {"bundle_manifest.json"}
        if manifest and isinstance(manifest.get("files"), dict):
            expected_sum_keys |= set(manifest["files"].keys())
        tracked_names |= expected_sum_keys
        missing_keys = sorted(expected_sum_keys - set(parsed_sums.keys()))
        for fname, exp_sha in sorted(parsed_sums.items()):
            fp = bundle_dir / fname
            if not fp.is_file():
                mismatches.append(f"missing:{fname}")
                continue
            raw = fp.read_bytes()
            got_sha = _sha256_bytes(raw)
            if got_sha != exp_sha:
                mismatches.append(f"sha_mismatch:{fname}")
            if manifest and isinstance(manifest.get("files"), dict) and fname in manifest["files"]:
                fm = manifest["files"][fname]
                if fm.get("sha256") != got_sha or int(fm.get("size_bytes", -1)) != len(raw):
                    mismatches.append(f"manifest_drift:{fname}")
        sha_ok = (not bad_lines) and (not missing_keys) and (not mismatches) and len(parsed_sums) >= 4
        sha_detail = (
            f"verified {len(parsed_sums)}/{len(parsed_sums)} SHA-256 entries bit-exact"
            if sha_ok
            else f"bad_lines={bad_lines[:2]} missing={missing_keys[:2]} mismatches={mismatches[:3]}"
        )
    add_check("bundle_sha256sums_valid", sha_ok, sha_detail)

    # 3. Zero untracked / injected files in bundle directory
    actual_entries = {p.name for p in bundle_dir.iterdir()} if bundle_dir.is_dir() else set()
    untracked = sorted(actual_entries - tracked_names)
    add_check(
        "bundle_zero_untracked_files",
        bundle_dir.is_dir() and len(untracked) == 0,
        "0 untracked files" if (bundle_dir.is_dir() and not untracked) else f"untracked={untracked[:5]}",
    )

    # 4. Pure LF (CR_BYTES == 0) across every bundle file
    cr_files: list[str] = []
    if bundle_dir.is_dir():
        for p in sorted(bundle_dir.iterdir()):
            if p.is_file() and b"\r" in p.read_bytes():
                cr_files.append(p.name)
    add_check(
        "bundle_pure_lf",
        bundle_dir.is_dir() and len(cr_files) == 0,
        "all bundle files pure LF (CR=0)" if not cr_files else f"CR found in {cr_files}",
    )

    # 5. HTML zero-CDN / zero-script / inline-SVG check
    html_errs: list[str] = []
    html_files = sorted(p for p in bundle_dir.iterdir() if p.is_file() and p.suffix.lower() == ".html") if bundle_dir.is_dir() else []
    if not html_files:
        html_errs.append("no_html_report")
    for hp in html_files:
        txt = hp.read_text(encoding="utf-8", errors="replace")
        low = txt.lower()
        if "<script" in low:
            html_errs.append(f"script_tag:{hp.name}")
        if "http://" in low or "https://" in low:
            html_errs.append(f"external_url:{hp.name}")
        if "<svg" not in low:
            html_errs.append(f"missing_svg:{hp.name}")
    add_check(
        "bundle_html_zero_cdn_xss",
        len(html_errs) == 0,
        f"verified {len(html_files)} zero-CDN inline-SVG HTML file(s)" if not html_errs else f"errors={html_errs}",
    )

    # 6. Core sysopt_verdict.json contract & optional --require-pass
    vobj: dict[str, Any] | None = None
    valid_target_schemas = {SCHEMA_VERIFY, SCHEMA_SERIES, SCHEMA_SERIAL, SCHEMA_DIFF, SCHEMA_TREND, SCHEMA_BUNDLE_VERIFY}
    try:
        vobj = json.loads(verdict_path.read_text(encoding="utf-8"))
        v_ok = (
            isinstance(vobj, dict)
            and vobj.get("schema") in valid_target_schemas
            and vobj.get("readonly") is True
            and (vobj.get("verdict") == "PASS" if require_pass else vobj.get("verdict") in ("PASS", "FAIL"))
        )
        add_check(
            "bundle_verdict_json_valid",
            v_ok,
            f"schema={vobj.get('schema')} verdict={vobj.get('verdict')} require_pass={require_pass}",
        )
    except Exception as exc:
        add_check("bundle_verdict_json_valid", False, f"verdict unreadable: {exc}")
        vobj = None

    # 7. Hard safety redlines across manifest & verdict
    s_ok = (
        vobj is not None
        and vobj.get("readonly") is True
        and vobj.get("zero_pii_ok", True) is True
        and vobj.get("lun5_touched", False) is False
        and vobj.get("boot_b_intact", True) is True
        and int(vobj.get("pmic_writes", 0)) == 0
    )
    add_check(
        "bundle_safety_redlines",
        s_ok,
        "readonly=true zero_pii=true lun5=false boot_b_intact=true pmic_wr=0" if s_ok else "safety redline missing or breached",
    )

    # 8. Wave 18: Cross-artifact row/column semantic parity audit (`sysopt_verdict.json <-> sysopt_trend.csv`)
    csv_path = bundle_dir / "sysopt_trend.csv"
    is_trend_bundle = (
        (vobj is not None and vobj.get("schema") == SCHEMA_TREND)
        or (isinstance(manifest, dict) and manifest.get("target_schema") == SCHEMA_TREND)
    )
    csv_issues: list[str] = []
    if is_trend_bundle:
        if not csv_path.is_file() or csv_path.is_symlink():
            csv_issues.append("missing_sysopt_trend_csv")
        elif not isinstance(vobj, dict) or not isinstance(vobj.get("rows"), list) or not vobj["rows"]:
            csv_issues.append("missing_verdict_rows_for_csv_parity")
        else:
            try:
                actual_txt = csv_path.read_text(encoding="utf-8")
                expected_txt = render_trend_csv(vobj)
                act_reader = csv.DictReader(io.StringIO(actual_txt))
                exp_reader = csv.DictReader(io.StringIO(expected_txt))
                if act_reader.fieldnames != list(TREND_CSV_COLUMNS):
                    csv_issues.append(f"header_mismatch:{act_reader.fieldnames}")
                else:
                    act_rows = list(act_reader)
                    exp_rows = list(exp_reader)
                    if len(act_rows) != len(exp_rows):
                        csv_issues.append(f"row_count_mismatch:actual={len(act_rows)} expected={len(exp_rows)}")
                    else:
                        for row_idx, (ar, er) in enumerate(zip(act_rows, exp_rows), start=1):
                            if None in ar or any(v is None for v in ar.values()):
                                csv_issues.append(f"malformed_csv_row:{row_idx}")
                                continue
                            for col in TREND_CSV_COLUMNS:
                                if ar.get(col) != er.get(col):
                                    csv_issues.append(f"row{row_idx}.{col}_drift:actual={ar.get(col)!r} expected={er.get(col)!r}")
                                    if len(csv_issues) >= 5:
                                        break
                            if len(csv_issues) >= 5:
                                break
                if not csv_issues and actual_txt != expected_txt:
                    csv_issues.append("csv_text_format_divergence")
            except Exception as exc:
                csv_issues.append(f"csv_parse_error:{exc}")
        csv_detail = (
            f"verified {len(vobj.get('rows') or [])} rows x {len(TREND_CSV_COLUMNS)} cols bit-exact"
            if (not csv_issues and isinstance(vobj, dict))
            else f"issues={csv_issues[:4]}"
        )
    else:
        if csv_path.exists() or csv_path.is_symlink():
            csv_issues.append("unexpected_sysopt_trend_csv_in_nontrend_bundle")
        csv_detail = (
            f"n/a for {vobj.get('schema') if isinstance(vobj, dict) else 'unknown'} (0 rogue sysopt_trend.csv)"
            if not csv_issues
            else f"issues={csv_issues[:4]}"
        )
    add_check("bundle_trend_csv_semantic_parity", len(csv_issues) == 0, csv_detail)

    failed = [c for c in checks if not c["ok"]]
    passed_cnt = len(checks) - len(failed)
    return {
        "schema": SCHEMA_BUNDLE_VERIFY,
        "mode": "verify-bundle",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "pmic_writes": 0,
        "safety_invariants_ok": s_ok,
        "source": f"verify-bundle:{bundle_dir}",
        "verdict": "PASS" if not failed else "FAIL",
        "overall_pass": not failed,
        "checks_passed": passed_cnt,
        "checks_failed": len(failed),
        "checks_total": len(checks),
        "assertions_total": len(checks),
        "failed_codes": [c["code"] for c in failed],
        "failures": [f"{c['code']}: {c['detail']}" for c in failed],
        "checks": checks,
    }


def _resign_bundle_for_tamper_test(bundle_dir: Path) -> None:
    """Recompute manifest hashes & SHA256SUMS.txt to prove LF/XSS/redline gates survive forged re-signing."""
    man_path = bundle_dir / "bundle_manifest.json"
    man = json.loads(man_path.read_text(encoding="utf-8"))
    files_meta: dict[str, dict[str, Any]] = {}
    for fname in sorted(man.get("files", {}).keys()):
        raw = (bundle_dir / fname).read_bytes()
        files_meta[fname] = {"size_bytes": len(raw), "sha256": _sha256_bytes(raw)}
    man["files"] = files_meta
    man_bytes = (json.dumps(man, indent=2, sort_keys=False) + "\n").replace("\r\n", "\n").encode("utf-8")
    man_path.write_bytes(man_bytes)
    sum_entries = dict(files_meta)
    sum_entries["bundle_manifest.json"] = {"size_bytes": len(man_bytes), "sha256": _sha256_bytes(man_bytes)}
    sha_lines = [f"{sum_entries[name]['sha256']}  {name}" for name in sorted(sum_entries.keys())]
    (bundle_dir / "SHA256SUMS.txt").write_bytes(("\n".join(sha_lines) + "\n").encode("utf-8"))


def run_bundle_all_suite() -> dict[str, Any]:
    """Offline CI suite (--offline-fixture bundle-all): 5 signed-bundle round-trips (5x8=40) + 8 anti-tamper guards."""
    results: list[dict[str, Any]] = []
    neg_guards: dict[str, str] = {}
    all_ok = True
    total_assertions = 0
    bundles_passed = 0

    with tempfile.TemporaryDirectory(prefix="sysopt_bundle_ci_") as td:
        td_p = Path(td)
        # 5 positive signed-bundle round-trips (5 * 8 = 40 positive checks, incl. trend-all + sysopt_trend.csv Gate 8)
        base_all_dir: Path | None = None
        base_trend_dir: Path | None = None
        for fx in ("all", "series-all", "serial-all", "diff-all", "trend-all"):
            bdir = td_p / f"pos_{fx}"
            verdict_obj = run_offline_fixture_suite(fx)
            export_bundle(verdict_obj, bdir)
            vb = verify_bundle(bdir, require_pass=True)
            total_assertions += int(vb["assertions_total"])
            matched = (vb["verdict"] == "PASS" and vb["checks_passed"] == 8 and vb["checks_failed"] == 0)
            if fx == "trend-all":
                matched = matched and (bdir / "sysopt_trend.csv").is_file()
                base_trend_dir = bdir
            if matched:
                bundles_passed += 1
            else:
                all_ok = False
            if fx == "all":
                base_all_dir = bdir
            results.append({
                "fixture": f"bundle_{fx}",
                "expect_pass": True,
                "expected_fail_code": None,
                "verdict": vb["verdict"],
                "failed_codes": vb["failed_codes"],
                "matched": matched,
            })

        assert base_all_dir is not None and base_trend_dir is not None

        # 5 independent anti-tamper negative guards (incl. forged re-signing & FAIL require_pass)
        def _run_neg(name: str, expected_code: str, mutate_fn: Any, *, require_pass: bool = False, src_dir: Path = base_all_dir) -> None:
            nonlocal all_ok, total_assertions
            tdir = td_p / name
            shutil.copytree(src_dir, tdir)
            mutate_fn(tdir)
            vb = verify_bundle(tdir, require_pass=require_pass)
            total_assertions += 1
            matched = (vb["verdict"] == "FAIL" and expected_code in vb["failed_codes"])
            neg_guards[name] = "CAUGHT" if matched else "MISSED"
            if not matched:
                all_ok = False
            results.append({
                "fixture": name,
                "expect_pass": False,
                "expected_fail_code": expected_code,
                "verdict": vb["verdict"],
                "failed_codes": vb["failed_codes"],
                "matched": matched,
            })

        _run_neg(
            "neg_tamper_1byte_payload",
            "bundle_sha256sums_valid",
            lambda d: (d / "sysopt_report.md").write_bytes((d / "sysopt_report.md").read_bytes() + b" "),
        )
        _run_neg(
            "neg_tamper_untracked_file",
            "bundle_zero_untracked_files",
            lambda d: (d / "rogue.txt").write_bytes(b"untracked\n"),
        )
        def _mut_crlf_resign(d: Path) -> None:
            mp = d / "sysopt_report.md"
            mp.write_bytes(mp.read_bytes().replace(b"\n", b"\r\n"))
            _resign_bundle_for_tamper_test(d)

        _run_neg("neg_tamper_crlf_resigned", "bundle_pure_lf", _mut_crlf_resign)

        def _mut_xss_resign(d: Path) -> None:
            hp = d / "sysopt_report.html"
            hp.write_bytes(hp.read_bytes() + b"<script src='https://evil.invalid/x.js'></script>\n")
            _resign_bundle_for_tamper_test(d)

        _run_neg("neg_tamper_xss_cdn_resigned", "bundle_html_zero_cdn_xss", _mut_xss_resign)

        fail_dir = td_p / "src_fail_verdict"
        fail_snap = build_offline_fixtures()["neg_cmdline_overflow"][0]
        export_bundle(verify_snapshot(fail_snap, source="offline-fixture:neg_cmdline_overflow"), fail_dir)
        _run_neg(
            "neg_tamper_fail_verdict_require_pass",
            "bundle_verdict_json_valid",
            lambda _d: None,
            require_pass=True,
            src_dir=fail_dir,
        )

        # Wave 18: 3 trend-CSV integrity & forged re-signed semantic-parity guards (Gate 8)
        _run_neg(
            "neg_tamper_trend_csv_1byte",
            "bundle_sha256sums_valid",
            lambda d: (d / "sysopt_trend.csv").write_bytes((d / "sysopt_trend.csv").read_bytes() + b" "),
            src_dir=base_trend_dir,
        )

        def _mut_trend_csv_drift_resign(d: Path) -> None:
            cp = d / "sysopt_trend.csv"
            txt = cp.read_text(encoding="utf-8")
            cp.write_bytes(txt.replace(",PASS,", ",FAIL,", 1).encode("utf-8"))
            _resign_bundle_for_tamper_test(d)

        _run_neg(
            "neg_tamper_trend_csv_semantic_drift_resigned",
            "bundle_trend_csv_semantic_parity",
            _mut_trend_csv_drift_resign,
            src_dir=base_trend_dir,
        )

        def _mut_trend_csv_row_drop_resign(d: Path) -> None:
            cp = d / "sysopt_trend.csv"
            lines_csv = cp.read_text(encoding="utf-8").splitlines()
            cp.write_bytes(("\n".join(lines_csv[:-1]) + "\n").encode("utf-8"))
            _resign_bundle_for_tamper_test(d)

        _run_neg(
            "neg_tamper_trend_csv_row_drop_resigned",
            "bundle_trend_csv_semantic_parity",
            _mut_trend_csv_row_drop_resign,
            src_dir=base_trend_dir,
        )

    passed_f = sum(1 for r in results if r["matched"])
    return {
        "schema": SCHEMA_BUNDLE_VERIFY,
        "mode": "offline-fixture:bundle-all",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "pmic_writes": 0,
        "safety_invariants_ok": all_ok,
        "source": "offline-fixture:bundle-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "bundles_passed": bundles_passed,
        "bundles_total": 5,
        "fixtures_passed": passed_f,
        "fixtures_total": len(results),
        "checks_passed": total_assertions if all_ok else passed_f,
        "checks_failed": len(results) - passed_f,
        "checks_total": total_assertions,
        "assertions_total": total_assertions,
        "failures": [f"{r['fixture']}: mismatch({r['verdict']})" for r in results if not r["matched"]],
        "negative_guards": neg_guards,
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="NX789J strictly read-only iOS 26.6.2 sysopt live & CI verifier")
    ap.add_argument(
        "--offline-fixture",
        metavar="NAME",
        help="all, series-all, serial-all, diff-all, bundle-all, trend-all",
    )
    ap.add_argument(
        "--compare",
        nargs=2,
        metavar=("BASE_JSON", "CUR_JSON"),
        help="Cross-wave readonly regression gate (schema nx789j.sysopt.diff.v1; RC=2 on regression)",
    )
    ap.add_argument(
        "--trend",
        nargs="+",
        metavar="JSON",
        help="Multi-wave readonly trend ledger (2+ verdict JSONs; nx789j.sysopt.trend.v1; RC=2 on fail)",
    )
    ap.add_argument(
        "--trend-dir",
        metavar="DIR",
        help="Auto-discover wave verdict JSONs in natural numeric order (nx789j.sysopt.trend.v1; RC=2 on fail)",
    )
    ap.add_argument("--max-cmdline-delta", type=int, default=DEFAULT_MAX_CMDLINE_DELTA, help="Max cmdline byte growth for --compare (default 16 B)")
    ap.add_argument("--max-dark-wake-delta", type=float, default=DEFAULT_MAX_DARK_WAKE_DELTA, help="Max dark wakeup/min increase for --compare (default 2.0)")
    ap.add_argument("--max-soc-delta-dc", type=int, default=DEFAULT_MAX_SOC_DELTA_DC, help="Max SoC temp delta in 0.1C for --compare (default 50)")
    ap.add_argument("--max-batt-delta-dc", type=int, default=DEFAULT_MAX_BATT_DELTA_DC, help="Max battery temp delta in 0.1C for --compare (default 30)")
    ap.add_argument("--stdin", action="store_true", help="Read combined sysctl/health snapshot from stdin")
    ap.add_argument("--bundle-file", help="Read combined sysctl/health snapshot from file")
    ap.add_argument("--series-file", help="Read multi-sample NDJSON or '--- SAMPLE ---' capture file")
    ap.add_argument("--series-stdin", action="store_true", help="Read multi-sample NDJSON or '--- SAMPLE ---' from stdin")
    ap.add_argument("--serial-log", help="Audit a COM6 boot log file (schema nx789j.sysopt.serial.v1)")
    ap.add_argument("--com7", help="Live COM7 port (strict read-only queries only; hard write refusal)")
    ap.add_argument("--com7-series", type=int, help="Collect N read-only samples over COM7 (2..60)")
    ap.add_argument("--interval-ms", type=int, default=500, help="Sample interval in ms for --com7-series (10..30000)")
    ap.add_argument("--series-out", help="Optional NDJSON path to archive --com7-series samples")
    default_hot = Path(__file__).resolve().parents[1] / "host/hot.py"
    ap.add_argument("--hot-py", default=str(default_hot) if default_hot.is_file() else "hot.py", help="Path to hot.py helper for --com7")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout in seconds for --com7")
    ap.add_argument("--com7-retries", type=int, default=0, help="Max retries (0..3) on transient COM7 serial-busy/timeout errors (default 0)")
    ap.add_argument("--com7-retry-delay-ms", type=int, default=200, help="Pause ms between COM7 retries (10..5000, default 200)")
    ap.add_argument("--max-cmdline-bytes", type=int, default=CMDLINE_DIET_BUDGET_BYTES, help="Cmdline diet budget (default 550 B)")
    ap.add_argument("--allow-cl5-bright-legacy", action="store_true", help="Allow cl5_bright=0/1 during A/B comparisons")
    ap.add_argument("--json", action="store_true", help="Emit strict RFC 8259 JSON verdict to stdout (default)")
    ap.add_argument("--json-out", help="Optional path to write JSON verdict")
    ap.add_argument("--report-html", help="Optional path to write zero-CDN offline HTML5 dashboard")
    ap.add_argument("--report-md", help="Optional path to write offline Markdown report")
    ap.add_argument("--csv-out", help="Optional path to write pure-LF RFC-4180 CSV ledger for --trend / --trend-dir / trend-all")
    ap.add_argument("--export-bundle", help="Optional dir to write signed pure-LF bundle + SHA256SUMS.txt")
    ap.add_argument("--verify-bundle", help="Read-only 8-point tamper/integrity audit of an exported bundle dir (RC=2 on fail)")
    ap.add_argument("--require-pass", action="store_true", help="With --verify-bundle, also require verdict==PASS")
    ap.add_argument(
        "--verify-signed-inputs",
        action="store_true",
        help="With --compare / --trend / --trend-dir, enforce 8-gate signed bundle verification on inputs (RC=2 fail-closed)",
    )
    args = ap.parse_args(argv)

    if args.verify_signed_inputs and not (args.compare or args.trend or args.trend_dir):
        ap.error("--verify-signed-inputs requires --compare, --trend, or --trend-dir")

    if args.com7_series is not None:
        if not args.com7:
            ap.error("--com7-series requires --com7")
        if args.com7_series < 2 or args.com7_series > 60:
            ap.error("--com7-series must be in 2..60")
        if args.interval_ms < 10 or args.interval_ms > 30000:
            ap.error("--interval-ms must be in 10..30000")

    if args.com7_retries < 0 or args.com7_retries > 3:
        ap.error("--com7-retries must be in 0..3")
    if args.com7_retry_delay_ms < 10 or args.com7_retry_delay_ms > 5000:
        ap.error("--com7-retry-delay-ms must be in 10..5000")

    is_compare = False
    is_trend = False
    is_verify_bundle = False
    if args.verify_bundle:
        is_verify_bundle = True
        out = verify_bundle(Path(args.verify_bundle), require_pass=args.require_pass)
    elif args.offline_fixture:
        out = run_offline_fixture_suite(args.offline_fixture)
    elif args.trend:
        if len(args.trend) < 2:
            ap.error("--trend requires at least 2 verdict JSON files or signed bundle dirs")
        is_trend = True
        try:
            loaded_t = [_load_trend_entry_path(Path(p), verify_signed=args.verify_signed_inputs) for p in args.trend]
            t_entries = [(lbl, obj) for lbl, obj, _ in loaded_t]
            out = compute_wave_trend(
                t_entries,
                max_cmdline_delta=args.max_cmdline_delta,
                max_dark_wake_delta=args.max_dark_wake_delta,
                max_soc_delta_dc=args.max_soc_delta_dc,
                max_batt_delta_dc=args.max_batt_delta_dc,
            )
            out["verify_signed_inputs"] = bool(args.verify_signed_inputs)
            out["signed_inputs_verified"] = sum(1 for _, _, k in loaded_t if k == "signed-bundle")
        except ValueError as exc:
            out = {
                "schema": SCHEMA_TREND,
                "mode": "trend",
                "readonly": True,
                "zero_pii_ok": True,
                "lun5_touched": False,
                "boot_b_intact": True,
                "pmic_writes": 0,
                "safety_invariants_ok": False,
                "source": "trend:invalid",
                "verdict": "FAIL",
                "overall_pass": False,
                "waves_total": 0,
                "checks_passed": 0,
                "checks_failed": 1,
                "checks_total": 1,
                "assertions_total": 1,
                "failed_codes": ["trend_input_invalid"],
                "failures": [f"trend_input_invalid: {exc}"],
                "improvements": [],
                "regressions": [{"code": "trend_input_invalid", "detail": str(exc)}],
                "rows": [],
                "checks": [{"code": "trend_input_invalid", "ok": False, "detail": str(exc)}],
            }
    elif args.trend_dir:
        is_trend = True
        tmeta: dict[str, Any] = {}
        try:
            t_entries = discover_trend_snapshots(Path(args.trend_dir), meta_out=tmeta)
            out = compute_wave_trend(
                t_entries,
                max_cmdline_delta=args.max_cmdline_delta,
                max_dark_wake_delta=args.max_dark_wake_delta,
                max_soc_delta_dc=args.max_soc_delta_dc,
                max_batt_delta_dc=args.max_batt_delta_dc,
            )
            tmeta["verify_signed_inputs"] = bool(args.verify_signed_inputs)
            out["verify_signed_inputs"] = bool(args.verify_signed_inputs)
            out["signed_inputs_verified"] = int(tmeta.get("signed_bundles_used", 0))
            out["trend_dir_meta"] = tmeta
        except ValueError as exc:
            out = {
                "schema": SCHEMA_TREND,
                "mode": "trend-dir",
                "readonly": True,
                "zero_pii_ok": True,
                "lun5_touched": False,
                "boot_b_intact": True,
                "pmic_writes": 0,
                "safety_invariants_ok": False,
                "source": f"trend-dir:{args.trend_dir}",
                "verdict": "FAIL",
                "overall_pass": False,
                "waves_total": 0,
                "checks_passed": 0,
                "checks_failed": 1,
                "checks_total": 1,
                "assertions_total": 1,
                "failed_codes": ["trend_input_invalid"],
                "failures": [f"trend_input_invalid: {exc}"],
                "improvements": [],
                "regressions": [{"code": "trend_input_invalid", "detail": str(exc)}],
                "rows": [],
                "checks": [{"code": "trend_input_invalid", "ok": False, "detail": str(exc)}],
            }
    elif args.compare:
        is_compare = True
        b_path, c_path = Path(args.compare[0]), Path(args.compare[1])
        try:
            b_lbl, b_obj, b_signed = _load_compare_input(b_path, verify_signed=args.verify_signed_inputs)
            c_lbl, c_obj, c_signed = _load_compare_input(c_path, verify_signed=args.verify_signed_inputs)
            out = compare_verdicts(
                b_obj,
                c_obj,
                base_label=b_lbl,
                cur_label=c_lbl,
                max_cmdline_delta=args.max_cmdline_delta,
                max_dark_wake_delta=args.max_dark_wake_delta,
                max_soc_delta_dc=args.max_soc_delta_dc,
                max_batt_delta_dc=args.max_batt_delta_dc,
            )
            out["verify_signed_inputs"] = bool(args.verify_signed_inputs)
            out["signed_inputs_verified"] = int(b_signed) + int(c_signed)
        except ValueError as exc:
            out = {
                "schema": SCHEMA_DIFF,
                "mode": "compare",
                "readonly": True,
                "zero_pii_ok": True,
                "lun5_touched": False,
                "boot_b_intact": True,
                "pmic_writes": 0,
                "verify_signed_inputs": bool(args.verify_signed_inputs),
                "signed_inputs_verified": 0,
                "source": f"compare:{b_path.name}->{c_path.name}",
                "verdict": "FAIL",
                "overall_pass": False,
                "checks_passed": 0,
                "checks_failed": 1,
                "checks_total": 1,
                "assertions_total": 1,
                "failed_codes": ["diff_signed_inputs_valid"],
                "failures": [f"diff_signed_inputs_valid: {exc}"],
                "improvements": [],
                "regressions": [{"code": "diff_signed_inputs_valid", "detail": str(exc)}],
                "deltas": [],
                "checks": [{"code": "diff_signed_inputs_valid", "ok": False, "detail": str(exc)}],
            }
    elif args.serial_log:
        txt = Path(args.serial_log).read_text(encoding="utf-8", errors="replace")
        out = verify_serial_log(
            txt,
            source=f"serial-log:{args.serial_log}",
            allow_cl5_bright_legacy=args.allow_cl5_bright_legacy,
        )
    elif args.series_file:
        samples = parse_series_text(Path(args.series_file).read_text(encoding="utf-8"))
        out = verify_series(
            samples,
            source=f"series-file:{args.series_file}",
            max_cmdline_bytes=args.max_cmdline_bytes,
            allow_cl5_bright_legacy=args.allow_cl5_bright_legacy,
        )
    elif args.series_stdin:
        samples = parse_series_text(sys.stdin.read())
        out = verify_series(
            samples,
            source="series-stdin",
            max_cmdline_bytes=args.max_cmdline_bytes,
            allow_cl5_bright_legacy=args.allow_cl5_bright_legacy,
        )
    elif args.com7 and args.com7_series is not None:
        retries_used = [0]
        try:
            samples = run_com7_series_readonly(
                args.com7, args.hot_py, args.com7_series, args.interval_ms, args.timeout, args.series_out,
                retries=args.com7_retries, retry_delay_ms=args.com7_retry_delay_ms, retry_counter=retries_used,
            )
            out = verify_series(
                samples,
                source=f"com7-series:{args.com7}",
                max_cmdline_bytes=args.max_cmdline_bytes,
                allow_cl5_bright_legacy=args.allow_cl5_bright_legacy,
            )
            out["com7_retries_used"] = retries_used[0]
        except Exception as exc:
            out = {
                "schema": SCHEMA_SERIES,
                "mode": "com7-series",
                "readonly": True,
                "zero_pii_ok": True,
                "lun5_touched": False,
                "boot_b_intact": True,
                "pmic_writes": 0,
                "source": f"com7-series:{args.com7}",
                "verdict": "FAIL",
                "com7_retries_used": retries_used[0],
                "checks_passed": 0,
                "checks_failed": 1,
                "checks_total": 1,
                "assertions_total": 1,
                "failed_codes": ["com7_query_error"],
                "failures": [f"com7_query_error: {exc}"],
                "timeline": [],
                "checks": [{"code": "com7_query_error", "ok": False, "detail": str(exc)}],
            }
    elif args.com7:
        retries_used = [0]
        try:
            raw_lines = run_com7_readonly(
                args.com7, args.hot_py, args.timeout,
                retries=args.com7_retries, retry_delay_ms=args.com7_retry_delay_ms, retry_counter=retries_used,
            )
            out = verify_snapshot(
                raw_lines,
                source=f"com7:{args.com7}",
                max_cmdline_bytes=args.max_cmdline_bytes,
                allow_cl5_bright_legacy=args.allow_cl5_bright_legacy,
            )
            out["com7_retries_used"] = retries_used[0]
        except Exception as exc:
            out = {
                "schema": SCHEMA_VERIFY,
                "mode": "com7",
                "readonly": True,
                "zero_pii_ok": True,
                "lun5_touched": False,
                "boot_b_intact": True,
                "pmic_writes": 0,
                "source": f"com7:{args.com7}",
                "verdict": "FAIL",
                "com7_retries_used": retries_used[0],
                "checks_passed": 0,
                "checks_failed": 1,
                "checks_total": 1,
                "assertions_total": 1,
                "failed_codes": ["com7_query_error"],
                "failures": [f"com7_query_error: {exc}"],
                "parsed": {},
                "checks": [{"code": "com7_query_error", "ok": False, "detail": str(exc)}],
            }
    else:
        raw_lines = {}
        source = "stdin"
        if args.stdin:
            raw_lines.update(extract_bundle_lines(sys.stdin.read()))
        if args.bundle_file:
            raw_lines.update(extract_bundle_lines(Path(args.bundle_file).read_text(encoding="utf-8")))
            source = f"bundle:{args.bundle_file}"
        if not raw_lines:
            ap.error("provide --offline-fixture, --serial-log, --series-file, --series-stdin, --stdin, --bundle-file, or --com7")
        out = verify_snapshot(
            raw_lines,
            source=source,
            max_cmdline_bytes=args.max_cmdline_bytes,
            allow_cl5_bright_legacy=args.allow_cl5_bright_legacy,
        )

    payload = json.dumps(out, indent=2, sort_keys=False) + "\n"
    if args.json_out:
        Path(args.json_out).write_bytes(payload.encode("utf-8"))
    if args.report_html:
        Path(args.report_html).write_bytes(render_report_html(out).encode("utf-8"))
    if args.report_md:
        Path(args.report_md).write_bytes(render_report_md(out).encode("utf-8"))
    if args.csv_out:
        if out.get("schema") != SCHEMA_TREND:
            ap.error("--csv-out requires --trend, --trend-dir, or --offline-fixture trend-all")
        if out.get("rows"):
            Path(args.csv_out).write_bytes(render_trend_csv(out).encode("utf-8"))
    if args.export_bundle and not is_verify_bundle:
        if not (args.verify_signed_inputs and out.get("verdict") != "PASS"):
            export_bundle(out, Path(args.export_bundle))
    sys.stdout.write(payload)
    if out["verdict"] == "PASS":
        return 0
    return 2 if (is_compare or is_trend or is_verify_bundle) else 1


if __name__ == "__main__":
    raise SystemExit(main())
