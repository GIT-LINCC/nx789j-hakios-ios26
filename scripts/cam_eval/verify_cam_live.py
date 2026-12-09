#!/usr/bin/env python3
"""Zero-write read-only live acceptance verifier for NX789J iOS 26 camera stack.

Strictly READ-ONLY: NEVER writes sysctls, never flashes, never triggers camera
capture or hardware registers, never kills/restarts daemons, and never touches
LUN 5 / Slot B.

Validates live (or captured) NX789J camera runtime contracts against verbatim
kernel & daemon formats (`hakios_dada_camera.c` & `cam3ad_main.c`):
  - `cam3ad --ping`: `CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 ...`
  - `sysctl -n hw.nx789j_cam_stats`: zero `live_err`, `pd_err`, `live_wdog`,
    `live_ovf`, `s3a_sf` (SMMU fault), `s3a_err`, `s3b_err`; valid `state` &
    `q==0`; `s0+s1+s2+s3 <= live_frames`; zero leaked `dma_held`/`camcc` when idle
  - Live processes (`ps aux`): `cam3ad` and `cameracaptured` running (non-zombie)
  - Camera log health: zero `fsbp_Autofocus -12780` / `PF_BGRA` errors, zero
    `icp timeout` / `smmu fault` / `vfe overflow` / `csid overflow` / `ois nack`
  - CrashReporter `.ips` / `.crash`: zero camera daemon/app crashes

Emits strict JSON (`schema="nx789j.cam.verify.v1"`, `readonly=true`).
Exit codes: `0` on PASS, `1` on FAIL.

Modes:
  --offline-fixture <all|boot-idle|streaming-1x|post-capture|multicam-done|
                     fault-ping|fault-dcam|fault-af-12780|fault-crash>
  --stdin [--expect-profile PROFILE] [--json-out PATH]
  --bundle-file PATH | --ping-file/--stats-file/--ps-file/--crash-file/--log-file
  --com7 COM7 [--hot-py PATH] [--expect-profile PROFILE] [--timeout 15]
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import html
import io
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

VERIFY_SCHEMA = "nx789j.cam.verify.v1"
SERIES_SCHEMA = "nx789j.cam.series.v1"
SERIAL_SCHEMA = "nx789j.cam.serial.v1"
DIFF_SCHEMA = "nx789j.cam.diff.v1"
BUNDLE_SCHEMA = "nx789j.cam.bundle.v1"
BUNDLE_VERIFY_SCHEMA = "nx789j.cam.bundle_verify.v1"
TREND_SCHEMA = "nx789j.cam.trend.v1"
PARITY5_SCHEMA = "nx789j.cam.parity5.v1"

CAM3AD_M3_RESP_F_USED_STOCK_SO = 0x08
CAM3AD_M3_RESP_F_USED_STOCK_OCL = 0x10
JETSAM_PEAK_CEILING_MB = 368
JETSAM_PEAK_CEILING_KB = JETSAM_PEAK_CEILING_MB * 1024

STOCK_EXP_DELAY_BY_SENSOR_ID: Dict[int, int] = {
    0: 2,  # OV50E40 (1x / 2x ISZ): N+2
    1: 2,  # OV50D40 (0.5x UW): N+2
    2: 2,  # OV16A1Q (Front UDC): N+2
    3: 1,  # OV02F10 (Macro): N+1
}

CAM_TREND_CSV_FIELDS = [
    "wave", "verdict", "checks_passed", "checks_failed",
    "hw_errors", "crashes", "af_12780",
    "neon_kernels", "max_workers", "rss_kb", "svm_live_kb", "mf_shots",
    "trend_status",
]

VALID_PROFILES = (
    "any",
    "boot-idle",
    "streaming-1x",
    "post-capture",
    "multicam-done",
)

VALID_SERIES_MODES = ("auto", "streaming", "lifecycle")

ALL_FIXTURES = (
    "all",
    "series-all",
    "serial-all",
    "diff-all",
    "bundle-all",
    "trend-all",
    "parity5-all",
    "boot-idle",
    "v58-wave7-live",
    "v58-wave9-live",
    "v58-wave16b-live",
    "v58-wave30-live",
    "v58-wave31-live",
    "v58-wave32-live",
    "streaming-1x",
    "post-capture",
    "multicam-done",
    "fault-ping",
    "fault-dcam",
    "fault-af-12780",
    "fault-crash",
)

# Strictly read-only commands used in --com7 mode (never write sysctls or mutate state).
READONLY_PATH_EXPORT = "export PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/bin:/usr/sbin:/sbin:/usr/bin:/bin; "
READONLY_PING_CMD = (
    READONLY_PATH_EXPORT
    + "if [ -x /redwood/bin/cam3ad ]; then /redwood/bin/cam3ad --ping; "
    "elif [ -x /var/jb/usr/bin/cam3ad ]; then /var/jb/usr/bin/cam3ad --ping; "
    "elif [ -x /var/jb/usr/libexec/cam3ad ]; then /var/jb/usr/libexec/cam3ad --ping; "
    "elif [ -x /usr/libexec/cam3ad ]; then /usr/libexec/cam3ad --ping; "
    "else cam3ad --ping; fi"
)
READONLY_STATS_CMD = READONLY_PATH_EXPORT + "sysctl -n hw.nx789j_cam_stats"
READONLY_PS_CMD = READONLY_PATH_EXPORT + "ps aux 2>/dev/null | grep -E '[c]am3ad|[c]ameracaptured|[C]amera' || true"
READONLY_CRASH_CMD = (
    READONLY_PATH_EXPORT
    + "ls -1t /var/mobile/Library/Logs/CrashReporter /Library/Logs/CrashReporter 2>/dev/null "
    "| grep -iE '(cameracaptured|cam3ad|mediaserverd|^Camera[-_.])' | head -n 20 || true"
)
READONLY_LOG_CMD = (
    READONLY_PATH_EXPORT
    + "tail -n 300 /private/var/tmp/cam3ad.log /private/var/log/cam3ad.log /tmp/cam3ad.log /tmp/torch26.log "
    "2>/dev/null || true"
)
READONLY_DIAG_JSON_CMD = (
    READONLY_PATH_EXPORT
    + "if [ -x /redwood/bin/cam3ad ]; then /redwood/bin/cam3ad --diag-json 2>/dev/null || true; "
    "elif [ -x /var/jb/usr/bin/cam3ad ]; then /var/jb/usr/bin/cam3ad --diag-json 2>/dev/null || true; "
    "elif [ -x /var/jb/usr/libexec/cam3ad ]; then /var/jb/usr/libexec/cam3ad --diag-json 2>/dev/null || true; "
    "else cam3ad --diag-json 2>/dev/null || true; fi"
)

FORBIDDEN_WRITE_TOKENS = (
    "sysctl -w",
    "nvram ",
    "kill ",
    "killall",
    "pkill",
    "launchctl",
    "rwtouch",
    "reboot",
    "halt",
    "shutdown",
    "rm ",
    "mv ",
    "cp ",
    "dd ",
    "chmod",
    "chown",
    "fastboot",
    "flash",
    " >",
    ">>",
    "tee ",
    "--selftest",
    "--reset",
)

CRASH_PROC_RE = re.compile(
    r"(?:cameracaptured|cam3ad|mediaserverd|\bCamera[-_.]).*\.(?:ips|crash)(?:\.synced)?$",
    re.I,
)


def assert_readonly_command(cmd: str) -> None:
    """Reject any command containing write/mutation/reboot/device-control tokens."""
    low = f" {cmd.strip().lower()} "
    # Strip benign `2>/dev/null` before checking ` >` redirection
    sanitized = re.sub(r"2>/dev/null", "", low)
    for tok in FORBIDDEN_WRITE_TOKENS:
        if tok in sanitized:
            raise RuntimeError(f"Refusing non-readonly command (matched {tok!r}): {cmd}")


def _parse_int(val: str, base: int = 10) -> Optional[int]:
    try:
        return int(val, base)
    except ValueError:
        return None


def parse_cam3ad_ping(text: str) -> Dict[str, Any]:
    """Parse verbatim `cam3ad --ping` output (including Wave 8+ extended NEON/job_pool/M3/M4 keys)."""
    out: Dict[str, Any] = {
        "present": False,
        "ok_banner": False,
        "status": None,
        "libs": None,
        "awb": None,
        "aec": None,
        "pdlib": None,
        "sessions": None,
        "f3a": None,
        "fpd": None,
        "neon": None,
        "workers": None,
        "job_pool": None,
        "m3_ready": None,
        "m4_ready": None,
        "resident_threads": None,
        "error_line": None,
    }
    int_keys = (
        "status", "libs", "awb", "aec", "pdlib", "sessions", "f3a", "fpd",
        "neon", "workers", "job_pool", "m3_ready", "m4_ready", "resident_threads",
    )
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if "CAM3AD_PING_OK" in line:
            out["present"] = True
            out["ok_banner"] = True
            for tok in line.split():
                if "=" not in tok:
                    continue
                k, v = tok.split("=", 1)
                if k in int_keys:
                    out[k] = _parse_int(v)
            return out
        if "cam3ad --ping:" in line and ("failed" in line.lower() or "error" in line.lower()):
            out["present"] = True
            out["error_line"] = line
    return out


def parse_cam_stats(text: str) -> Dict[str, Any]:
    """Parse verbatim `sysctl -n hw.nx789j_cam_stats` output."""
    out: Dict[str, Any] = {"present": False}
    target_line: Optional[str] = None
    for raw in text.splitlines():
        line = raw.strip()
        if "live_frames=" in line and ("live_err=" in line or "dev=" in line):
            target_line = line
            break
    if target_line is None:
        return out

    out["present"] = True
    # Strip optional `hw.nx789j_cam_stats: ` prefix if invoked without `-n`
    if target_line.startswith("hw.nx789j_cam_stats:"):
        target_line = target_line.split(":", 1)[1].strip()

    int_fields = {
        "mode", "pm8010m", "gdsc", "pll0", "mclk_khz",
        "s3_ok", "s3_mclk", "s0_ok", "s0_mclk",
        "s3a_frames", "s3a_nz", "s3a_bars", "s3a_ok", "s3a_err",
        "s3b_ok", "s3b_pat_frames", "s3b_scene_frames", "s3b_err",
        "live", "live_on", "live_sensor", "live_frames",
        "s0", "s1", "s2", "s3",
        "vcm_ok", "vcm_pos", "vcm_steps", "ois_mode", "ois_err",
        "ois_en", "ois_fault", "ois_ok", "ois_cal", "ois_last",
        "ois_srvoff", "ois_rty", "ois_dfr", "ois_probe", "vcm_sync",
        "pd_en", "pd_frames", "pd_err",
        "live_err", "live_rearm", "live_ovf", "live_wdog", "dma_held",
        "active", "q",
        "exp_delay", "exp_w", "exp_p",
    }
    hex_fields = {"s3_id", "s0_id", "s3a_tpg", "s3a_csid", "s3a_vfe", "s3a_fnv", "s3a_sf", "s3b_fnv", "ois_rb"}
    pair_fields = {"cmddb", "smmu_smr", "smmu_cb", "s3_bus", "s0_bus", "camcc", "ois_rec"}

    for tok in target_line.split():
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        if k in ("dev", "state", "ois_st"):
            out[k] = v
        elif k in int_fields:
            out[k] = _parse_int(v, 10)
        elif k in hex_fields:
            out[k] = _parse_int(v, 16)
        elif k in pair_fields and "/" in v:
            a, b = v.split("/", 1)
            out[k] = [_parse_int(a, 10), _parse_int(b, 10)]
        elif k == "af_cal" and v.count("/") == 2:
            out[k] = [_parse_int(x, 10) for x in v.split("/")]
        elif k == "eep" and "/" in v:
            a, b = v.split("/", 1)
            out[k] = [_parse_int(a, 16), _parse_int(b, 16)]
    return out


def parse_ps_output(text: str) -> Dict[str, Any]:
    """Detect live `cam3ad` and `cameracaptured` processes and zombie states from `ps aux` or `hot.py ps`."""
    procs: Dict[str, List[Dict[str, Any]]] = {"cam3ad": [], "cameracaptured": [], "Camera": []}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("USER ") or line.startswith("PID ") or "grep " in line:
            continue
        parts = line.split(None, 10)
        pid: Optional[int] = None
        stat = "S"
        cmd = ""
        if len(parts) >= 11 and _parse_int(parts[1]) is not None:
            pid = _parse_int(parts[1])
            stat = parts[7]
            cmd = parts[10]
        else:
            # Compact `hot.py ps` fallback (`PID  /path/to/exe` or `PID  ppid  name`)
            short_parts = line.split(None, 2)
            if len(short_parts) >= 2 and _parse_int(short_parts[0]) is not None:
                pid = _parse_int(short_parts[0])
                cmd = short_parts[-1]
        if pid is None or not cmd:
            continue
        base_exe = cmd.split()[0].rsplit("/", 1)[-1]
        entry = {"pid": pid, "stat": stat, "zombie": stat.upper().startswith("Z"), "cmd": cmd}
        if base_exe == "cam3ad" and "--ping" not in cmd:
            procs["cam3ad"].append(entry)
        elif base_exe == "cameracaptured":
            procs["cameracaptured"].append(entry)
        elif base_exe == "Camera" or "/Camera.app/Camera" in cmd:
            procs["Camera"].append(entry)
    return {
        "cam3ad_alive": any(not p["zombie"] for p in procs["cam3ad"]),
        "cameracaptured_alive": any(not p["zombie"] for p in procs["cameracaptured"]),
        "camera_app_alive": any(not p["zombie"] for p in procs["Camera"]),
        "zombies": [
            f"{k}:{p['pid']}"
            for k, plist in procs.items()
            for p in plist
            if p["zombie"]
        ],
        "processes": procs,
    }


def parse_crash_list(text: str) -> List[str]:
    """Extract camera-related `.ips` / `.crash` filenames from CrashReporter listing."""
    hits: List[str] = []
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("["):
            continue
        name = s.rsplit("/", 1)[-1]
        if CRASH_PROC_RE.search(name):
            hits.append(name)
    return hits


def parse_m3_stock_so_telemetry(text: str) -> Dict[str, Any]:
    """Parse verbatim Wave 14+ cam3ad/spectra-m3 USED_STOCK_SO (0x08), fallback & Jetsam RSS tokens."""
    m3_events = 0
    stock_so_ok = 0
    stock_so_bypass = 0
    silent_downgrades = 0
    mfnr_init_rc_errs: List[int] = []
    stock_so_rc_errs: List[int] = []
    flags_seen: List[int] = []
    rss_kb_vals: List[int] = []
    svm_kb_vals: List[int] = []

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        for m_rss in re.findall(r"\brss=(\d+)\s*KB\b", line, re.I):
            rss_kb_vals.append(int(m_rss))
        for m_svm in re.findall(r"\bsvm=(\d+)\s*KB\b", line, re.I):
            svm_kb_vals.append(int(m_svm))

        is_m3_line = ("M3_MF_STILL" in line) or ("CAM3AD_M3_M4_REPLAY_PASS" in line) or ("spectra-m3:" in line and "stock_so=" in line)
        if is_m3_line:
            m3_events += 1
            m_so = re.search(r"\bstock_so=(\d+)\b", line)
            m_ocl = re.search(r"\bocl=(\d+)\b", line)
            m_fl = re.search(r"\bflags=(0x[0-9a-fA-F]+|\d+)\b", line)
            m_init = re.search(r"\bmfnr_init_rc=(-?\d+)\b", line)
            m_st = re.search(r"\bstatus=(-?\d+)\b", line)

            so_val = int(m_so.group(1)) if m_so else None
            ocl_val = int(m_ocl.group(1)) if m_ocl else None
            fl_val = int(m_fl.group(1), 0) if m_fl else None
            if fl_val is not None:
                flags_seen.append(fl_val)
            if m_init is not None and int(m_init.group(1)) != 0:
                mfnr_init_rc_errs.append(int(m_init.group(1)))

            bit_ok = True if fl_val is None else bool(fl_val & CAM3AD_M3_RESP_F_USED_STOCK_SO)
            if so_val == 1 and bit_ok:
                stock_so_ok += 1
            else:
                stock_so_bypass += 1
                status_ok = (m_st is not None and int(m_st.group(1)) == 0) or ("fusion OK" in line)
                if status_ok or (ocl_val == 1 and so_val == 0):
                    silent_downgrades += 1
            continue

        m_fb = re.search(r"Stock libmfnr_network\.so[^\n]*stock_so_rc=(-?\d+)", line, re.I)
        if m_fb:
            rc_v = int(m_fb.group(1))
            if rc_v != 0:
                stock_so_rc_errs.append(rc_v)
            stock_so_bypass += 1
            continue

        if re.search(
            r"(?:falling back to 32-kernel OCL|CAM3AD_M3_MF_F_OCL_KERNEL_ONLY|used_stock_so\s*=\s*0\b|USED_STOCK_SO[^\n]{0,12}=\s*0\b)",
            line,
            re.I,
        ):
            stock_so_bypass += 1
            if "CAM3AD_M3_MF_F_OCL_KERNEL_ONLY" in line or "used_stock_so=0" in line.lower():
                silent_downgrades += 1

    peak_rss_kb = max(rss_kb_vals) if rss_kb_vals else None
    peak_svm_kb = max(svm_kb_vals) if svm_kb_vals else None
    enforced = (stock_so_bypass == 0) and (len(stock_so_rc_errs) == 0) and (m3_events == 0 or stock_so_ok == m3_events)
    return {
        "m3_mf_events": m3_events,
        "stock_so_ok": stock_so_ok,
        "stock_so_bypass": stock_so_bypass,
        "silent_downgrade": silent_downgrades,
        "mfnr_init_rc_errors": mfnr_init_rc_errs,
        "stock_so_rc_errors": stock_so_rc_errs,
        "flags_seen": flags_seen,
        "peak_rss_kb_log": peak_rss_kb,
        "peak_svm_kb_log": peak_svm_kb,
        "used_stock_so_enforced": enforced,
    }


def parse_log_errors(text: str) -> Dict[str, Any]:
    """Scan camera daemon/kernel logs for blocking runtime faults and Stock-First M3 USED_STOCK_SO integrity."""
    fsbp_12780 = len(
        re.findall(r"(?:fsbp_Autofocus[^\n]{0,60}(?:-12780|unexpected pixel format)|PF_BGRA[^\n]{0,30}err)", text, re.I)
    )
    hw_faults = len(
        re.findall(
            r"(?:icp[^\n]{0,24}timeout|smmu[^\n]{0,24}fault|vfe[^\n]{0,24}overflow|"
            r"csid[^\n]{0,24}overflow|ois[^\n]{0,24}(?:nack|timeout|fail)|dw9784[^\n]{0,24}(?:nack|fail))",
            text,
            re.I,
        )
    )
    sw_fallbacks = len(
        re.findall(r"(?:single[- ]frame fallback|M4 fail|M4 rc=-|sw_isp fallback)", text, re.I)
    )
    crash_markers = len(
        re.findall(r"(?:SIGSEGV|SIGBUS|SIGABRT|EXC_BAD_ACCESS|\bpanic\b)", text, re.I)
    )
    m3_tel = parse_m3_stock_so_telemetry(text)
    return {
        "fsbp_af_12780": fsbp_12780,
        "hw_faults": hw_faults,
        "sw_fallbacks": sw_fallbacks,
        "crash_markers": crash_markers,
        "m3_mf_events": m3_tel["m3_mf_events"],
        "stock_so_ok": m3_tel["stock_so_ok"],
        "stock_so_bypass": m3_tel["stock_so_bypass"],
        "silent_downgrade": m3_tel["silent_downgrade"],
        "mfnr_init_rc_errors": m3_tel["mfnr_init_rc_errors"],
        "stock_so_rc_errors": m3_tel["stock_so_rc_errors"],
        "flags_seen": m3_tel["flags_seen"],
        "peak_rss_kb_log": m3_tel["peak_rss_kb_log"],
        "peak_svm_kb_log": m3_tel["peak_svm_kb_log"],
        "used_stock_so_enforced": m3_tel["used_stock_so_enforced"],
    }


def parse_cam3ad_diag_json(text: str) -> Dict[str, Any]:
    """Parse optional read-only `cam3ad --diag-json` (`nx789j.cam3ad.diag.v1`) NEON/job_pool/SVM/M3/M4 JSON."""
    out: Dict[str, Any] = {
        "present": False,
        "valid_json": False,
        "schema": None,
        "readonly": None,
        "arch": None,
        "status": None,
        "neon_enabled": None,
        "neon_kernels": None,
        "max_workers": None,
        "job_pool_supported": None,
        "resident_threads": None,
        "svm_cache_bytes": None,
        "ocl_kernels": None,
        "m3_ready": None,
        "m4_ready": None,
        "jetsam_soft_mb": None,
        "jetsam_hard_mb": None,
        "stock_libs_present": None,
        "stock_libs_checked": None,
        "daemon_ping_ok": None,
        "daemon_m3_status_ok": None,
        "daemon_mfnr_ready": None,
        "daemon_hdr_ready": None,
        "daemon_udc_ready": None,
        "daemon_svm_live_kb": None,
        "daemon_svm_peak_kb": None,
        "daemon_cur_rss_kb": None,
        "daemon_mf_shots": None,
        "daemon_udc_frames": None,
        "raw": None,
    }
    raw = text.strip()
    if not raw:
        return out
    first = raw.find("{")
    last = raw.rfind("}")
    if first < 0 or last <= first:
        if first >= 0:
            out["present"] = True
        return out
    try:
        obj = json.loads(raw[first : last + 1])
    except Exception:
        out["present"] = True
        return out
    if not isinstance(obj, dict):
        return out

    out["present"] = True
    out["valid_json"] = True
    out["raw"] = obj
    if isinstance(obj.get("schema"), str):
        out["schema"] = obj["schema"]
    if "readonly" in obj:
        out["readonly"] = bool(obj["readonly"])
    if isinstance(obj.get("arch"), str):
        out["arch"] = obj["arch"]

    if "status" in obj:
        out["status"] = obj["status"]
    elif "ok" in obj:
        out["status"] = 0 if obj["ok"] else 1
    else:
        out["status"] = 0

    for k in ("neon_enabled", "neon", "neon_ready"):
        if k in obj:
            out["neon_enabled"] = bool(obj[k])
            break
    if isinstance(obj.get("neon_kernels"), int) and not isinstance(obj.get("neon_kernels"), bool):
        out["neon_kernels"] = obj["neon_kernels"]
    if out["neon_enabled"] is None and isinstance(out["neon_kernels"], int):
        out["neon_enabled"] = out["neon_kernels"] > 0

    for k in ("m3_ready", "m3_ok", "m3"):
        if k in obj:
            out["m3_ready"] = bool(obj[k])
            break
    for k in ("m4_ready", "m4_ok", "m4", "spg4_ready"):
        if k in obj:
            out["m4_ready"] = bool(obj[k])
            break
    for k in ("resident_threads", "worker_pool_resident_threads"):
        if k in obj and isinstance(obj[k], int) and not isinstance(obj[k], bool):
            out["resident_threads"] = obj[k]
            break
    if "job_pool_supported" in obj:
        out["job_pool_supported"] = bool(obj["job_pool_supported"])
    for ik in (
        "max_workers",
        "svm_cache_bytes",
        "ocl_kernels",
        "jetsam_soft_mb",
        "jetsam_hard_mb",
        "stock_libs_present",
        "stock_libs_checked",
        "daemon_svm_live_kb",
        "daemon_svm_peak_kb",
        "daemon_cur_rss_kb",
        "daemon_mf_shots",
        "daemon_udc_frames",
    ):
        if ik in obj and isinstance(obj[ik], int) and not isinstance(obj[ik], bool):
            out[ik] = obj[ik]
    for cap_k in ("daemon_mfnr_ready", "daemon_hdr_ready", "daemon_udc_ready"):
        if cap_k in obj:
            v = obj[cap_k]
            if isinstance(v, bool):
                out[cap_k] = 1 if v else 0
            elif isinstance(v, int):
                out[cap_k] = v
    for bk in ("daemon_ping_ok", "daemon_m3_status_ok"):
        if bk in obj:
            out[bk] = bool(obj[bk])
    return out


def split_combined_bundle(text: str) -> Dict[str, str]:
    """Split a combined `--stdin` or bundle text into ping/stats/ps/crash/log/diag_json sections.

    Supports both explicit `[SECTION]` headers (`[PING]`, `[STATS]`, `[PS]`, `[CRASHES]`, `[LOG]`, `[DIAG_JSON]`)
    and headerless raw mixed output streams.
    """
    sections: Dict[str, List[str]] = {"ping": [], "stats": [], "ps": [], "crashes": [], "log": [], "diag_json": []}
    cur: Optional[str] = None
    header_map = {
        "[PING]": "ping",
        "[CAM3AD_PING]": "ping",
        "[STATS]": "stats",
        "[CAM_STATS]": "stats",
        "[PS]": "ps",
        "[CRASHES]": "crashes",
        "[CRASH]": "crashes",
        "[LOG]": "log",
        "[LOGS]": "log",
        "[DIAG_JSON]": "diag_json",
        "[CAM3AD_DIAG]": "diag_json",
    }
    for raw in text.splitlines():
        s = raw.strip()
        if s.upper() in header_map:
            cur = header_map[s.upper()]
            continue
        if cur is not None:
            sections[cur].append(raw)
            continue
        # Headerless auto-routing
        if "CAM3AD_PING_OK" in s or "cam3ad --ping:" in s:
            sections["ping"].append(raw)
        elif "live_frames=" in s and ("live_err=" in s or "dev=" in s):
            sections["stats"].append(raw)
        elif CRASH_PROC_RE.search(s.rsplit("/", 1)[-1]) and len(s.split()) == 1:
            sections["crashes"].append(raw)
        elif len(s.split(None, 10)) >= 11 and _parse_int(s.split(None, 10)[1]) is not None:
            sections["ps"].append(raw)
        else:
            sections["log"].append(raw)
    return {k: "\n".join(v) for k, v in sections.items()}


def verify_camera_live(
    ping_text: str,
    stats_text: str,
    ps_text: str = "",
    crash_text: str = "",
    log_text: str = "",
    expect_profile: str = "any",
    require_ps: bool = True,
    diag_json_text: str = "",
    require_ois_closed_loop: bool = False,
    require_stock_so_evidence: bool = False,
) -> Dict[str, Any]:
    """Evaluate all read-only NX789J live camera invariants and emit strict JSON verdict."""
    if expect_profile not in VALID_PROFILES:
        raise ValueError(f"Unknown profile {expect_profile!r}; expected one of {VALID_PROFILES}")

    ping = parse_cam3ad_ping(ping_text)
    stats = parse_cam_stats(stats_text)
    ps = parse_ps_output(ps_text)
    crashes = parse_crash_list(crash_text)
    log_err = parse_log_errors(log_text)
    diag = parse_cam3ad_diag_json(diag_json_text)

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    # 1. cam3ad --ping contract
    _chk(
        "cam3ad_ping_ok",
        bool(ping["ok_banner"] and ping["status"] == 0),
        f"banner={ping['ok_banner']} status={ping['status']} err={ping['error_line']}",
    )
    active_3a_ok = (ping["libs"] == 1 and ping["awb"] == 1 and ping["aec"] == 1 and ping["pdlib"] == 1)
    # Before the first camera session opens, cam3ad loads Stock .so libraries (libs=1) and
    # lazily initializes AWB/AEC/PDLib instances on first OP_RESET (sessions=0, awb=aec=pdlib=0).
    lazy_idle_3a_ok = (
        ping["libs"] == 1
        and ping["sessions"] == 0
        and (ping["f3a"] or 0) == 0
        and (ping["fpd"] or 0) == 0
        and ping["awb"] == 0
        and ping["aec"] == 0
        and ping["pdlib"] == 0
        and expect_profile in ("any", "boot-idle")
    )
    _chk(
        "cam3ad_3a_libs_ready",
        active_3a_ok or lazy_idle_3a_ok,
        f"libs={ping['libs']} awb={ping['awb']} aec={ping['aec']} pdlib={ping['pdlib']} "
        f"sessions={ping['sessions']} mode={'active' if active_3a_ok else ('lazy-idle' if lazy_idle_3a_ok else 'not-ready')}",
    )
    has_ping_ext = any(
        ping.get(k) is not None for k in ("workers", "job_pool", "m3_ready", "m4_ready", "resident_threads")
    )
    if has_ping_ext:
        ping_ext_ok = (
            (ping["workers"] is None or ping["workers"] >= 1)
            and (ping["job_pool"] is None or ping["job_pool"] == 1)
            and (ping["m3_ready"] is None or ping["m3_ready"] == 1)
            and (ping["m4_ready"] is None or ping["m4_ready"] == 1)
            and (ping["resident_threads"] is None or ping["resident_threads"] == 0)
        )
        _chk(
            "cam3ad_ping_extended_ready",
            ping_ext_ok,
            f"neon={ping['neon']} workers={ping['workers']} job_pool={ping['job_pool']} "
            f"m3={ping['m3_ready']} m4={ping['m4_ready']} resident_threads={ping['resident_threads']}",
        )

    # 2. hw.nx789j_cam_stats kernel contract
    _chk("cam_stats_present", bool(stats["present"]), f"dev={stats.get('dev')} state={stats.get('state')}")
    if stats["present"]:
        st_name = stats.get("state")
        _chk(
            "dcam_state_healthy",
            st_name in ("idle", "running", "done") and stats.get("q") == 0,
            f"state={st_name} q={stats.get('q')}",
        )
        _chk(
            "dcam_zero_live_and_pd_errors",
            stats.get("live_err") == 0
            and stats.get("pd_err") == 0
            and stats.get("live_wdog") == 0
            and stats.get("live_ovf") == 0,
            f"live_err={stats.get('live_err')} pd_err={stats.get('pd_err')} "
            f"live_wdog={stats.get('live_wdog')} live_ovf={stats.get('live_ovf')}",
        )
        _chk(
            "dcam_zero_smmu_and_bringup_errors",
            (stats.get("s3a_sf") or 0) == 0
            and (stats.get("s3a_err") or 0) == 0
            and (stats.get("s3b_err") or 0) == 0,
            f"s3a_sf=0x{(stats.get('s3a_sf') or 0):x} s3a_err={stats.get('s3a_err')} s3b_err={stats.get('s3b_err')}",
        )
        s_vals = [stats.get(k) for k in ("s0", "s1", "s2", "s3")]
        lf = stats.get("live_frames")
        if lf is not None and all(v is not None for v in s_vals):
            s_sum = sum(int(v) for v in s_vals if v is not None)
            _chk(
                "dcam_sensor_frame_sum_consistent",
                s_sum <= int(lf),
                f"s0..s3_sum={s_sum} live_frames={lf}",
            )
        # Idle leak guard: if camera is idle (live_on==0 and active==0), dma_held must be 0
        if stats.get("live_on") == 0 and stats.get("active") == 0:
            camcc = stats.get("camcc") or [0, 0]
            _chk(
                "dcam_idle_zero_dma_and_clk_leak",
                stats.get("dma_held") == 0 and camcc == [0, 0],
                f"dma_held={stats.get('dma_held')} camcc={camcc}",
            )
        # Wave 40 Iron Law 2: Stock sensormodule exposure shadow delay calibration (OV50E40/OV50D40/OV16A1Q=N+2, OV02F10=N+1)
        if stats.get("exp_delay") is not None:
            lsid = int(stats.get("live_sensor") or 0)
            exp_want = STOCK_EXP_DELAY_BY_SENSOR_ID.get(lsid, 2)
            _chk(
                "dcam_exp_delay_calibrated",
                int(stats["exp_delay"]) == exp_want,
                f"live_sensor={lsid} exp_delay={stats['exp_delay']} (expected N+{exp_want})",
            )
        # Wave 49 (763334e): 5-state OIS (`ois_st`) & VCM sync (`vcm_sync==1` when active; `unprobed` zero-FP when idle)
        if stats.get("ois_st") is not None or stats.get("vcm_sync") is not None:
            ois_st_v = stats.get("ois_st")
            vcm_sync_v = stats.get("vcm_sync")
            ois_fault_v = int(stats.get("ois_fault") or 0)
            ois_err_v = int(stats.get("ois_err") or 0)
            valid_st = ois_st_v in (None, "unprobed", "active", "standby", "disabled", "fault")
            is_act = (ois_st_v == "active") or (stats.get("live_on") == 1 and (stats.get("ois_mode") or 0) > 0)
            vcm_ok_w49 = (not is_act) or (vcm_sync_v is None) or (int(vcm_sync_v) == 1)
            ois_st_ok = valid_st and (ois_st_v != "fault") and ois_fault_v == 0 and ois_err_v == 0 and vcm_ok_w49
            _chk(
                "dcam_ois_st_and_vcm_sync_healthy",
                ois_st_ok,
                f"ois_probe={stats.get('ois_probe')} ois_st={ois_st_v} vcm_sync={vcm_sync_v} ois_fault={ois_fault_v} ois_err={ois_err_v}",
            )

    # Wave 40 Iron Law 2: Explicitly flag ois_mode=0 on main sensor after/during capture frames
    ois_flagged = False
    if (
        stats.get("present")
        and stats.get("ois_mode") == 0
        and int(stats.get("live_sensor") or 0) == 0
        and ((stats.get("live_frames") or 0) > 0 or stats.get("live_on") == 1)
    ):
        ois_flagged = True
        warnings.append(
            f"ois_mode_zero_flagged: live_sensor={stats.get('live_sensor')} ois_mode=0 "
            f"live_frames={stats.get('live_frames')} pd_frames={stats.get('pd_frames')} "
            f"(Iron Law 2: main sensor OIS closed-loop disabled)"
        )
        if require_ois_closed_loop:
            _chk(
                "dcam_ois_closed_loop_enabled",
                False,
                f"live_sensor={stats.get('live_sensor')} ois_mode=0 (strict OIS closed-loop required)",
            )
    elif require_ois_closed_loop and stats.get("present") and int(stats.get("live_sensor") or 0) == 0:
        _chk(
            "dcam_ois_closed_loop_enabled",
            (stats.get("ois_mode") or 0) > 0,
            f"live_sensor={stats.get('live_sensor')} ois_mode={stats.get('ois_mode')}",
        )

    # 3. Live process health (`cam3ad` + `cameracaptured`)
    if require_ps or ps_text.strip():
        _chk("proc_cam3ad_alive", bool(ps["cam3ad_alive"]), f"matches={len(ps['processes']['cam3ad'])}")
        _chk(
            "proc_cameracaptured_alive",
            bool(ps["cameracaptured_alive"]),
            f"matches={len(ps['processes']['cameracaptured'])}",
        )
        _chk("proc_zero_zombies", len(ps["zombies"]) == 0, f"zombies={ps['zombies']}")

    # 4. Zero CrashReporter `.ips` & zero blocking log faults (`fsbp_Autofocus -12780`, HW faults)
    _chk("crashreporter_zero_camera_ips", len(crashes) == 0, f"count={len(crashes)} files={crashes[:5]}")
    _chk("log_zero_fsbp_autofocus_12780", log_err["fsbp_af_12780"] == 0, f"hits={log_err['fsbp_af_12780']}")
    _chk(
        "log_zero_hw_faults_and_crashes",
        log_err["hw_faults"] == 0 and log_err["crash_markers"] == 0,
        f"hw_faults={log_err['hw_faults']} crash_markers={log_err['crash_markers']}",
    )
    # Wave 40 Iron Law 1 & 4: Fail-closed USED_STOCK_SO (0x08) == 1 gate whenever M3 logs are observed (or strictly required)
    stock_so_enforced = bool(log_err["used_stock_so_enforced"])
    if log_err["m3_mf_events"] > 0 or log_err["stock_so_bypass"] > 0 or require_stock_so_evidence:
        so_ok = stock_so_enforced and (not require_stock_so_evidence or log_err["stock_so_ok"] > 0)
        if not so_ok:
            stock_so_enforced = False
        _chk(
            "m3_used_stock_so_enforced",
            so_ok,
            f"m3_events={log_err['m3_mf_events']} stock_so_ok={log_err['stock_so_ok']} "
            f"bypass={log_err['stock_so_bypass']} silent_downgrade={log_err['silent_downgrade']} "
            f"stock_so_rc_errs={log_err['stock_so_rc_errors']} flags={[hex(f) for f in log_err['flags_seen'][:4]]}",
        )
    if log_err["peak_rss_kb_log"] is not None:
        _chk(
            "log_cam3ad_jetsam_under_368mb",
            0 <= int(log_err["peak_rss_kb_log"]) < JETSAM_PEAK_CEILING_KB,
            f"log_peak_rss={log_err['peak_rss_kb_log']}KB (need < {JETSAM_PEAK_CEILING_KB}KB / {JETSAM_PEAK_CEILING_MB}MiB)",
        )

    # 4b. Optional cam3ad --diag-json (`nx789j.cam3ad.diag.v1`) NEON / job_pool / SVM / OCL / Jetsam / M3 / M4 check
    if diag["present"]:
        j_soft = diag["jetsam_soft_mb"]
        j_hard = diag["jetsam_hard_mb"]
        jetsam_ok = (
            (j_soft is None or j_soft >= 256)
            and (j_hard is None or j_hard >= 384)
            and (j_soft is None or j_hard is None or j_hard >= j_soft)
        )
        diag_ok = (
            bool(diag["valid_json"])
            and diag["status"] == 0
            and (diag["schema"] is None or diag["schema"] == "nx789j.cam3ad.diag.v1")
            and (diag["readonly"] is not False)
            and (diag["neon_enabled"] is not False)
            and (diag["neon_kernels"] is None or (not diag["neon_enabled"]) or diag["neon_kernels"] >= 6)
            and (diag["max_workers"] is None or diag["max_workers"] >= 1)
            and (diag["job_pool_supported"] is not False)
            and (diag["resident_threads"] is None or diag["resident_threads"] == 0)
            and (diag["svm_cache_bytes"] is None or diag["svm_cache_bytes"] == 0)
            and (diag["ocl_kernels"] is None or diag["ocl_kernels"] >= 32)
            and (diag["m3_ready"] is not False)
            and (diag["m4_ready"] is not False)
            and jetsam_ok
        )
        _chk(
            "cam3ad_diag_neon_m3_m4_ready",
            diag_ok,
            f"valid={diag['valid_json']} schema={diag['schema']} status={diag['status']} "
            f"neon={diag['neon_enabled']}(k={diag['neon_kernels']}) job_pool={diag['job_pool_supported']} "
            f"svm_cache={diag['svm_cache_bytes']} ocl_k={diag['ocl_kernels']} "
            f"jetsam={j_soft}/{j_hard}MB m3={diag['m3_ready']} m4={diag['m4_ready']} "
            f"resident_threads={diag['resident_threads']}",
        )
        # 4c. Live daemon M3 memory watermark & capability guard (Wave 9/10 ZERO_SVM_LEAK & Jetsam budget)
        if diag["valid_json"] and diag["daemon_m3_status_ok"] is True:
            rss_limit_kb = min(
                int(j_soft if (j_soft is not None and j_soft > 0) else 384) * 1024,
                JETSAM_PEAK_CEILING_KB,
            )
            cur_rss = diag["daemon_cur_rss_kb"]
            svm_live = diag["daemon_svm_live_kb"]
            idle_cam = bool(stats.get("present") and stats.get("live_on") == 0 and stats.get("active") == 0)
            # Pre-shutter lazy-idle M3 (`idle_cam && mf_shots == 0 && svm_live == 0`):
            # In cam3ad_main.c:2774-2783, M3 MFNR/HDR/UDC contexts are lazily initialized ONLY on
            # first multi-frame capture (`frames_m3_mf > 0`). Both cold boot (`sessions=0`, ~34.2 MB RSS,
            # v58-wave7) and post-live-preview idle without shutter (`sessions>=1, shots=0`, ~43.7 MB RSS,
            # v58-wave9 #1248) legitimately hold `mfnr=0 hdr=0 udc=0` and `svm_live=0KB` within a strict
            # `<= 64 MiB (65536 KB)` idle RSS cap. Any active RSS >= 368 MiB (376832 KB), idle RSS > 64 MiB,
            # live SVM > 0 KB, or missing caps after `shots > 0` remains strictly FAIL.
            lazy_idle_m3 = bool(
                idle_cam
                and (diag["daemon_mf_shots"] or 0) == 0
                and (svm_live is None or svm_live == 0)
                and expect_profile in ("any", "boot-idle", "post-capture")
            )
            eff_rss_limit_kb = min(rss_limit_kb, 65536) if lazy_idle_m3 else rss_limit_kb
            rss_ok = (cur_rss is None) or (
                (0 <= cur_rss <= eff_rss_limit_kb) if lazy_idle_m3 else (0 <= cur_rss < eff_rss_limit_kb)
            )
            svm_ok = (svm_live is None) or (svm_live == 0 if idle_cam else (0 <= svm_live <= 131072))
            caps_ok = (
                lazy_idle_m3
                or (
                    diag["daemon_mfnr_ready"] != 0
                    and diag["daemon_hdr_ready"] != 0
                    and diag["daemon_udc_ready"] != 0
                )
            )
            _chk(
                "cam3ad_diag_live_daemon_memory_ok",
                rss_ok and svm_ok and caps_ok,
                f"rss={cur_rss}KB/{eff_rss_limit_kb}KB svm_live={svm_live}KB(idle={idle_cam},lazy_m3={lazy_idle_m3}) "
                f"mfnr={diag['daemon_mfnr_ready']} hdr={diag['daemon_hdr_ready']} "
                f"udc={diag['daemon_udc_ready']} shots={diag['daemon_mf_shots']}",
            )

    # 5. Profile-specific invariants
    if stats["present"]:
        if expect_profile == "boot-idle":
            _chk(
                "profile_boot_idle",
                stats.get("live_on") == 0 and stats.get("active") == 0 and stats.get("dma_held") == 0,
                f"live_on={stats.get('live_on')} active={stats.get('active')} dma_held={stats.get('dma_held')}",
            )
        elif expect_profile == "streaming-1x":
            _chk(
                "profile_streaming_1x",
                stats.get("live_on") == 1
                and (stats.get("live_frames") or 0) > 0
                and stats.get("vcm_ok") == 1
                and stats.get("pd_en") == 1
                and (ping.get("f3a") or 0) > 0,
                f"live_on={stats.get('live_on')} live_frames={stats.get('live_frames')} "
                f"vcm_ok={stats.get('vcm_ok')} pd_en={stats.get('pd_en')} f3a={ping.get('f3a')}",
            )
        elif expect_profile == "post-capture":
            _chk(
                "profile_post_capture",
                (stats.get("live_frames") or 0) > 0
                and (stats.get("s0") or 0) > 0
                and (ping.get("f3a") or 0) > 0,
                f"live_frames={stats.get('live_frames')} s0={stats.get('s0')} f3a={ping.get('f3a')}",
            )
        elif expect_profile == "multicam-done":
            active_sensors = sum(1 for k in ("s0", "s1", "s2", "s3") if (stats.get(k) or 0) > 0)
            main_sensor_active = ((stats.get("s0") or 0) > 0) or ((stats.get("s1") or 0) > 0)
            _chk(
                "profile_multicam_done",
                (stats.get("live_frames") or 0) > 0
                and main_sensor_active
                and active_sensors >= 2
                and (ping.get("f3a") or 0) > 0,
                f"active_sensors={active_sensors} s0={stats.get('s0')} s1={stats.get('s1')} "
                f"s2={stats.get('s2')} s3={stats.get('s3')} f3a={ping.get('f3a')}",
            )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    stock_parity_summary = {
        "exp_delay": stats.get("exp_delay"),
        "expected_exp_delay": STOCK_EXP_DELAY_BY_SENSOR_ID.get(int(stats.get("live_sensor") or 0), 2) if stats.get("present") else None,
        "ois_mode": stats.get("ois_mode"),
        "ois_flagged": ois_flagged,
        "used_stock_so_enforced": stock_so_enforced,
        "m3_mf_events": log_err["m3_mf_events"],
        "stock_so_ok_events": log_err["stock_so_ok"],
        "stock_so_bypass_events": log_err["stock_so_bypass"],
        "silent_downgrade_events": log_err["silent_downgrade"],
        "jetsam_ceiling_mb": JETSAM_PEAK_CEILING_MB,
    }
    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "readonly": True,
        "profile": expect_profile,
        "checks_passed": passed,
        "checks_failed": failed,
        "stock_so_enforced": stock_so_enforced,
        "ois_flagged": ois_flagged,
        "warnings": warnings,
        "failures": failures,
        "checks": checks,
        "parsed": {
            "ping": ping,
            "stats": stats,
            "processes": {
                "cam3ad_alive": ps["cam3ad_alive"],
                "cameracaptured_alive": ps["cameracaptured_alive"],
                "camera_app_alive": ps["camera_app_alive"],
                "zombies": ps["zombies"],
            },
            "crashes": crashes,
            "log_errors": log_err,
            "diag_json": diag if diag["present"] else None,
            "stock_parity": stock_parity_summary,
        },
    }


def _make_fixture(name: str) -> Tuple[str, str, str, str, str, str]:
    """Return (ping, stats, ps, crashes, log, expect_profile) deterministic CI fixtures."""
    ps_ok = (
        "root   312  0.4  0.8 412000 32100 ??  Ss  02:00AM 0:04.12 /redwood/bin/cam3ad --daemon\n"
        "mobile 418  1.8  1.5 920000 68400 ??  Ss  02:00AM 0:18.40 /usr/libexec/cameracaptured\n"
    )
    base_stats = (
        "dev=nx789j mode=4 state=done cmddb=16/16 pm8010m=1 smmu_smr=120/128 smmu_cb=60/64 "
        "gdsc=1 pll0=1 mclk_khz=24000 s3_id=0x50 s3_ok=1 s3_mclk=1 s3_bus=1/1 "
        "s0_id=0x5650 s0_ok=1 s0_mclk=1 s0_bus=1/1 "
        "s3a_tpg=0x100 s3a_csid=0x680 s3a_vfe=0x680 s3a_frames=4 s3a_nz=99 s3a_bars=8 "
        "s3a_fnv=0x12345678 s3a_sf=0x0 s3a_ok=1 s3a_err=0 "
        "s3b_ok=1 s3b_pat_frames=4 s3b_scene_frames=4 s3b_fnv=0x87654321 s3b_err=0 "
    )
    log_ok = "cam3ad: M4 SPG4 rc=0 ISO=400 ADRC=1.42 dac=518 pd_conf=420\n"

    if name == "boot-idle":
        ping = "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=0 f3a=0 fpd=0\n"
        stats = base_stats + (
            "live=1 live_on=0 live_sensor=0 live_frames=0 s0=0 s1=0 s2=0 s3=0 "
            "vcm_ok=1 vcm_pos=512 vcm_steps=0 ois_mode=0 af_cal=210/780/512 pd_en=1 pd_frames=0 pd_err=0 eep=0x7/0x7 "
            "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=0 active=0 camcc=0/0 q=0\n"
        )
        return ping, stats, ps_ok, "", log_ok, "boot-idle"

    if name == "v58-wave7-live":
        # Sanitized real NX789J v58-wave7 live silicon cold-boot lazy-idle capture (#1158):
        # cam3ad lazy-idle 3A + lazy-idle M3 (sessions=0, mf_shots=0, rss=34259KB, svm_live=0KB, neon_kernels=11).
        ping = (
            "CAM3AD_PING_OK status=0 libs=1 awb=0 aec=0 pdlib=0 sessions=0 f3a=0 fpd=0 "
            "neon=1 workers=7 job_pool=1 m3_ready=1 m4_ready=1 resident_threads=0\n"
        )
        stats = base_stats + (
            "live=1 live_on=0 live_sensor=0 live_frames=0 s0=0 s1=0 s2=0 s3=0 "
            "vcm_ok=1 vcm_pos=512 vcm_steps=0 ois_mode=0 af_cal=210/780/512 pd_en=1 pd_frames=0 pd_err=0 eep=0x7/0x7 "
            "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=0 active=0 camcc=0/0 q=0\n"
        )
        return ping, stats, ps_ok, "", "", "boot-idle"

    if name == "v58-wave9-live":
        # Sanitized real NX789J v58-wave9 live silicon post-preview idle capture (#1248):
        # Camera.app ran live 1x preview (sessions=1, f3a>0) with zero shutter shots (mf_shots=0),
        # then closed cleanly (live_on=0, dma_held=0, camcc=0/0, rss=43747KB <= 64 MiB, svm_live=0KB, mfnr/hdr/udc=0 lazy).
        ping = (
            "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=1 f3a=310 fpd=302 "
            "neon=1 workers=7 job_pool=1 m3_ready=1 m4_ready=1 resident_threads=0\n"
        )
        stats = base_stats + (
            "live=1 live_on=0 live_sensor=0 live_frames=315 s0=315 s1=0 s2=0 s3=0 "
            "vcm_ok=1 vcm_pos=512 vcm_steps=16 ois_mode=0 af_cal=210/780/512 pd_en=1 pd_frames=305 pd_err=0 eep=0x7/0x7 "
            "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=0 active=0 camcc=0/0 q=0\n"
        )
        return ping, stats, ps_ok, "", "", "post-capture"

    if name == "v58-wave16b-live":
        # Real NX789J v58-wave16b live silicon telemetry baseline (Wave 40):
        # live_frames=22161, pd_frames=21295, exp_delay=2 (OV50E40 N+2), ois_mode=0 [FLAGGED!], 0 .ips,
        # Wave 14 Stock libmfnr_network.so USED_STOCK_SO (0x08)=1, peak RSS 218400KB (< 368 MiB), 0 SVM leak.
        ping = (
            "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=6 f3a=21840 fpd=21295 "
            "neon=1 workers=7 job_pool=1 m3_ready=1 m4_ready=1 resident_threads=0\n"
        )
        stats = base_stats + (
            "live=1 live_on=0 live_sensor=0 live_frames=22161 s0=22161 s1=0 s2=0 s3=0 "
            "vcm_ok=1 vcm_pos=200 vcm_steps=159 ois_mode=0 af_cal=210/780/512 pd_en=1 pd_frames=21295 pd_err=0 eep=0x7/0x7 "
            "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=0 active=0 camcc=0/0 q=0 exp_delay=2 exp_w=420 exp_p=418\n"
        )
        log_w16b = (
            "cam3ad: M3_MF_STILL sid=6 cam_id=0 route=3 N=4+2 status=0 stock_so=1 ocl=0 mfnr_init_rc=0 "
            "flags=0x68 ocl_disp=0 m3=184.2ms(u=12.1/a=160.4/p=11.7) m4=42.8ms tot=227.0ms "
            "snr=+6.85dB hl=38.4% ghost=1.2% svm=0KB rss=218400KB pred=248MB\n"
            "spectra-m3: M3+M4 fusion OK sid=6 cam_id=0 route=3 N=4+2 (used=4+2) 4096x3072 in 231.4 ms "
            "(stock_so=1 ocl=0 ocl_disp=0 m3=184.2ms m4=42.8ms ipc=227.0ms snr=+6.85dB hl=38.4% ghost=1.2% "
            "svm=0KB rss=218400KB pred=248MB flags=0x68)\n"
        )
        return ping, stats, ps_ok, "", log_w16b, "post-capture"

    if name == "v58-wave30-live":
        # Real NX789J v58-wave30-fpinstall live silicon baseline (Wave 50):
        # Active 1x main OV50E40 streaming with DW9784 OIS closed-loop active (`ois_mode=1 ois_st=active vcm_sync=1
        # ois_ok=181 ois_err=0 ois_fault=0 exp_delay=2 live_frames=5742 pd_frames=5038`), Stock libmfnr_network.so
        # `M3_MF_STILL flags=0x6e` (USED_STOCK_SO 0x08 | USED_M4_ICP 0x20 | ZERO_SVM_LEAK 0x40), peak RSS 331574KB
        # (< 368 MiB), SVM runtime peak 41088KB with 0KB live leak, Stock libdehaze_nvx.so UDC_DEHAZE rss=84848KB, 0 .ips.
        ping = (
            "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=21 f3a=2868 fpd=31 "
            "neon=1 workers=7 job_pool=1 m3_ready=1 m4_ready=1 resident_threads=0\n"
        )
        stats = (
            "dev=nx789j mode=0 state=idle cmddb=0/16 pm8010m=0 smmu_smr=0/0 smmu_cb=0/0 "
            "gdsc=1 pll0=1 mclk_khz=24000 s3_id=0x00 s3_ok=0 s3_mclk=0 s3_bus=0/0 "
            "s0_id=0x5045 s0_ok=1 s0_mclk=496 s0_bus=1/1 "
            "s3a_tpg=0x0 s3a_csid=0x30000004 s3a_vfe=0x20050000 s3a_frames=0 s3a_nz=0 s3a_bars=0 "
            "s3a_fnv=0x00000000 s3a_sf=0x0 s3a_ok=0 s3a_err=0 "
            "s3b_ok=0 s3b_pat_frames=0 s3b_scene_frames=0 s3b_fnv=0x00000000 s3b_err=0 "
            "live=1 live_on=1 live_sensor=1 live_frames=5742 s0=0 s1=5214 s2=414 s3=114 "
            "vcm_ok=1 vcm_pos=431 vcm_steps=428 ois_mode=1 af_cal=369/649/415 pd_en=1 pd_frames=5038 pd_err=0 eep=0x3f/0x27 "
            "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=1 active=1 camcc=1/0 q=0 "
            "exp_delay=2 exp_w=45 exp_p=45 ois_en=1 ois_err=0 ois_fault=0 ois_ok=181 ois_cal=1 ois_last=1 "
            "ois_rb=0x0000 ois_rec=0/0 ois_srvoff=11 ois_rty=0 ois_dfr=3 ois_probe=12 ois_st=active vcm_sync=1 ois_sw=0/0 cam_sw=5\n"
        )
        log_w30 = (
            "cam3ad: M4_RENDER_STILL shot=#1 sid=1 tl=1 status=0 warm=0 ofe=41.6ms(cpu=0.8[pre=0.7/dn=0.0/r=1/ft=1/rep=0]) ipe=26.4ms tot=81.1ms 3a(lux=384.2 cct=4999 g=3.82 drc=1.00 wb=2.444/1.930) hw_bufs=38 rss=86032KB\n"
            "cam3ad: Stock libmfnr_network.so single-mode=2 OK rc=0 mask=0x4 rss=75888KB->122096KB(+46MB unfaulted=82MB) init=66.6ms inits=1 sw=0 xnn=0/0 defer=1\n"
            "VERBOSE: Replacing 113 out of 113 node(s) with delegate (TfLiteXNNPackDelegate) node, yielding 1 partitions for the whole graph.\n"
            "cam3ad: M3_SESSION_RELEASE mfnr_rel=1 svm_purged=0B rss=268160KB->100048KB rel=5.2ms\n"
            "cam3ad: M3_MF_STILL sid=1 cam_id=0 route=2 N=6+0 status=0 stock_so=1 ocl=0 mfnr_init_rc=0 stock_so_init_rc=0 flags=0x6e ocl_disp=24 m3=2425.0ms(u=49.6/a=2373.5/p=1.9) m4=347.4ms tot=2795.6ms snr=+21.33dB hl=0.0% ghost=0.0% svm=41088KB rss=331574KB pred=352MB init=66.6ms rel=5.2ms svm_hits=0 svm_miss=7 svm_ev=0 xnn=1/0\n"
            "cam3ad: M4_STILL_SHUTDOWN shots=1 live_hw_bufs=0 rss=84784KB\n"
            "cam3ad: UDC_STAGEB 2304x1728 iso=1550 haze=0.35 glare=0.00 status=0 stock_so=1 stock_so_init_rc=0 tile=608(4t) noise=2.09->0.66(+9.95dB) 780.0ms rss=84848KB xnn=1(3/0)\n"
            "cam3ad: UDC_DEHAZE 2496x2496 plane_abi=1 preset=FULL custom=1 roi=0[-1,-1,-1,-1] status=0 stock_so=1 stock_so_init_rc=0 37.4ms svm_live=0KB rss=84848KB\n"
        )
        return ping, stats, ps_ok, "", log_w30, "streaming-1x"

    if name == "v58-wave31-live":
        # Real NX789J v58-wave31-camparity live silicon baseline (Wave 51, HEAD=b9530f8):
        # 4-cam Display P3 + EXIF 10/10 capture (`live_frames=991 s0=0 s1=521 s2=233 s3=237 pd_frames=508
        # exp_delay=2 ois_en=1 ois_ok=19 ois_err=0 ois_fault=0 ois_st=standby vcm_sync=1 dma_held=0 camcc=0/0`),
        # M4_RENDER_STILL 3 rear lenses + UDC_STAGEB/UDC_DEHAZE (rss=83056KB) + 5F MFSR `--m3-m4-replay`
        # (`CAM3AD_M3_M4_REPLAY_PASS N=4+0 stock_so=1 flags=0x6e svm_live=0KB svm_peak=40320KB rss=257269KB snr=+18.94dB`),
        # 0 .ips, 0 'tuning unavailable', com6 --strict-p1 PASS (P0=0/P1=0), GPU 13/13 PASS (G34-v58).
        ping = (
            "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=14 f3a=985 fpd=508 "
            "neon=1 workers=7 job_pool=1 m3_ready=1 m4_ready=1 resident_threads=0\n"
        )
        stats = (
            "dev=nx789j mode=0 state=idle cmddb=0/16 pm8010m=0 smmu_smr=0/0 smmu_cb=0/0 "
            "gdsc=1 pll0=1 mclk_khz=24000 s3_id=0x00 s3_ok=0 s3_mclk=0 s3_bus=0/0 "
            "s0_id=0x5045 s0_ok=1 s0_mclk=496 s0_bus=1/1 "
            "s3a_tpg=0x0 s3a_csid=0x30000004 s3a_vfe=0x20050000 s3a_frames=0 s3a_nz=0 s3a_bars=0 "
            "s3a_fnv=0x00000000 s3a_sf=0x0 s3a_ok=0 s3a_err=0 "
            "s3b_ok=0 s3b_pat_frames=0 s3b_scene_frames=0 s3b_fnv=0x00000000 s3b_err=0 "
            "live=1 live_on=0 live_sensor=1 live_frames=991 s0=0 s1=521 s2=233 s3=237 "
            "vcm_ok=0 vcm_pos=200 vcm_steps=116 ois_mode=0 af_cal=369/649/415 pd_en=1 pd_frames=508 pd_err=0 eep=0x3f/0x27 "
            "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=0 active=0 camcc=0/0 q=0 "
            "exp_delay=2 exp_w=12 exp_p=12 ois_en=1 ois_err=0 ois_fault=0 ois_ok=19 ois_cal=1 ois_last=1 "
            "ois_rb=0x0000 ois_rec=0/0 ois_srvoff=3 ois_rty=0 ois_dfr=1 ois_probe=3 ois_st=standby vcm_sync=1 ois_sw=0/0 cam_sw=4\n"
        )
        log_w31 = (
            "cam3ad: M4_RENDER_STILL shot=#1 sid=1 tl=1 status=0 warm=0 ofe=51.7ms(cpu=2.8[pre=2.7/dn=0.0/r=1/ft=1/rep=0]) ipe=29.7ms tot=108.0ms 3a(lux=377.5 cct=4349 g=3.82 drc=1.00 wb=2.294/1.967) hw_bufs=38 rss=90896KB\n"
            "cam3ad: M4_STILL_SHUTDOWN shots=1 live_hw_bufs=0 rss=63952KB\n"
            "cam3ad: M4_RENDER_STILL shot=#1 sid=3 tl=1 status=0 warm=0 ofe=40.2ms(cpu=1.9[pre=1.8/dn=0.0/r=1/ft=1/rep=0]) ipe=25.6ms tot=76.8ms 3a(lux=490.3 cct=4647 g=9.80 drc=1.25 wb=1.575/1.494) hw_bufs=38 rss=95040KB\n"
            "cam3ad: M4_STILL_SHUTDOWN shots=1 live_hw_bufs=0 rss=68016KB\n"
            "cam3ad: M4_RENDER_STILL shot=#1 sid=1 tl=1 status=0 warm=0 ofe=40.7ms(cpu=1.9[pre=1.8/dn=0.0/r=1/ft=1/rep=0]) ipe=26.3ms tot=85.6ms 3a(lux=377.4 cct=4630 g=3.82 drc=1.00 wb=2.294/1.968) hw_bufs=38 rss=95296KB\n"
            "cam3ad: M4_STILL_SHUTDOWN shots=1 live_hw_bufs=0 rss=68320KB\n"
            "cam3ad: UDC_STAGEB 2304x1728 iso=1550 haze=0.35 glare=0.00 status=0 stock_so=1 stock_so_init_rc=0 tile=608(4t) noise=2.09->0.66(+9.95dB) 799.3ms rss=81120KB xnn=1(1/0)\n"
            "cam3ad: UDC_DEHAZE 2496x2496 plane_abi=1 preset=FULL custom=1 roi=0[-1,-1,-1,-1] status=0 stock_so=1 stock_so_init_rc=0 36.8ms svm_live=0KB rss=83056KB\n"
            "CAM3AD_M3_M4_REPLAY_PASS N=4+0 route=2 status=0 stock_so=1 ocl=0 stock_so_init_rc=0 flags=0x6e fmt=nv21 out=18874368B svm_live=0KB svm_peak=40320KB rss=257269KB snr=+18.94dB m3_ms=3750.8 m4_ms=1061.7 tot_ms=4826.2 out_written=1\n"
        )
        return ping, stats, ps_ok, "", log_w31, "multicam-done"

    if name == "v58-wave32-live":
        # Real NX789J v58-wave32-camparity milestone live silicon baseline (Wave 52, HEAD=1295d4e):
        # - Stage 1/2: CAMIOC_G_EEPROM_LSC kernel_ioctl hit (ctr=[1023,1023,1023,1023] tl=[199,212,212,208]),
        #   active OIS closed-loop (`ois_mode=1 ois_st=active vcm_sync=1 exp_delay=2 live_frames=1223 pd_frames=602`), 0 'tuning unavailable'
        # - Stage 4A seq69 1F: historic 7/7 ALL-GREEN PASS (Y PSNR=53.133dB, SSIM=0.9966, dE00=0.559/0.923)
        # - Stage 4B 5F MFSR: N=5+0, USED_STOCK_SO=1 (flags=0x6e), IPE DMIs 139/139 (0 DIFF), rss=289587KB (282.8MiB < 368MiB)
        # - Stage 5: 4-cam Display P3 + EXIF 10.00/10 PASS (24/14/24/26mm, 0 warnings under --strict-focal-35mm)
        # - Platform: com6 --strict-p1 PASS (P0=0/P1=0), verify_gpu_live 13/13 PASS (G34-v58), 0 .ips
        ping = (
            "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=10 f3a=1210 fpd=602 "
            "neon=1 workers=7 job_pool=1 m3_ready=1 m4_ready=1 resident_threads=0\n"
        )
        stats = (
            "dev=nx789j mode=0 state=idle cmddb=0/16 pm8010m=0 smmu_smr=0/0 smmu_cb=0/0 "
            "gdsc=1 pll0=1 mclk_khz=24000 s3_id=0x00 s3_ok=0 s3_mclk=0 s3_bus=0/0 "
            "s0_id=0x5045 s0_ok=1 s0_mclk=475 s0_bus=1/1 "
            "s3a_tpg=0x0 s3a_csid=0x30000004 s3a_vfe=0x20050000 s3a_frames=0 s3a_nz=0 s3a_bars=0 "
            "s3a_fnv=0x00000000 s3a_sf=0x0 s3a_ok=0 s3a_err=0 "
            "s3b_ok=0 s3b_pat_frames=0 s3b_scene_frames=0 s3b_fnv=0x00000000 s3b_err=0 "
            "live=1 live_on=1 live_sensor=1 live_frames=1223 s0=0 s1=620 s2=290 s3=313 "
            "vcm_ok=1 vcm_pos=559 vcm_steps=110 ois_mode=1 af_cal=369/649/415 pd_en=1 pd_frames=602 pd_err=0 eep=0x3f/0x27 "
            "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=1 active=1 camcc=1/0 q=0 "
            "exp_delay=2 exp_w=17 exp_p=17 ois_en=1 ois_err=0 ois_fault=0 ois_ok=23 ois_cal=1 ois_last=1 "
            "ois_rb=0x0000 ois_rec=0/0 ois_srvoff=3 ois_rty=0 ois_dfr=1 ois_probe=4 ois_st=active vcm_sync=1 ois_sw=0/0 cam_sw=6\n"
        )
        log_w32 = (
            "[cam3ad_m4] OV50E40 EEPROM LSC17x13 active src=kernel_ioctl hash=0x13a34f2634b1a3e2 ctr=[1023,1023,1023,1023] tl=[199,212,212,208]\n"
            "cam3ad: M4_RENDER_STILL shot=#1 sid=1 tl=1 eep_lsc=1 status=0 warm=0 ofe=43.9ms(cpu=2.2[pre=1.8/dn=0.0/r=1/ft=1/rep=0]) ipe=32.6ms tot=90.9ms 3a(lux=357.0 cct=4428 g=3.82 drc=1.00 wb=2.238/2.053) hw_bufs=38 rss=90928KB\n"
            "cam3ad: UDC_STAGEB 2304x1728 iso=1550 haze=0.35 glare=0.00 status=0 stock_so=1 stock_so_init_rc=0 tile=608(4t) noise=2.09->0.66(+9.97dB) 803.4ms rss=80992KB xnn=1(1/0)\n"
            "cam3ad: UDC_DEHAZE 2496x2496 plane_abi=1 preset=FULL custom=1 roi=0[-1,-1,-1,-1] status=0 stock_so=1 stock_so_init_rc=0 41.2ms svm_live=0KB rss=82912KB\n"
            "CAM3AD_M3_M4_REPLAY_PASS N=5+0 route=2 status=0 stock_so=1 ocl=0 stock_so_init_rc=0 flags=0x6e fmt=nv21 out=18874368B svm_live=0KB svm_peak=41856KB rss=289587KB snr=+19.84dB m3_ms=4120.0 m4_ms=1040.0 tot_ms=5180.0 out_written=1\n"
        )
        return ping, stats, ps_ok, "", log_w32, "streaming-1x"

    if name == "streaming-1x":
        ping = "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=1 f3a=240 fpd=238\n"
        stats = base_stats + (
            "live=1 live_on=1 live_sensor=0 live_frames=245 s0=245 s1=0 s2=0 s3=0 "
            "vcm_ok=1 vcm_pos=540 vcm_steps=18 ois_mode=1 af_cal=210/780/512 pd_en=1 pd_frames=240 pd_err=0 eep=0x7/0x7 "
            "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=4 active=1 camcc=1/1 q=0 exp_delay=2 exp_w=48 exp_p=46\n"
        )
        return ping, stats, ps_ok, "", log_ok, "streaming-1x"

    if name == "post-capture":
        ping = "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=1 f3a=420 fpd=412\n"
        stats = base_stats + (
            "live=1 live_on=0 live_sensor=0 live_frames=430 s0=430 s1=0 s2=0 s3=0 "
            "vcm_ok=1 vcm_pos=512 vcm_steps=32 ois_mode=1 af_cal=210/780/512 pd_en=1 pd_frames=418 pd_err=0 eep=0x7/0x7 "
            "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=0 active=0 camcc=0/0 q=0 exp_delay=2 exp_w=64 exp_p=62\n"
        )
        return ping, stats, ps_ok, "", log_ok, "post-capture"

    if name == "multicam-done":
        ping = "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=4 f3a=960 fpd=610\n"
        stats = base_stats + (
            "live=1 live_on=0 live_sensor=2 live_frames=1020 s0=510 s1=240 s2=270 s3=0 "
            "vcm_ok=1 vcm_pos=512 vcm_steps=44 ois_mode=1 af_cal=210/780/512 pd_en=1 pd_frames=505 pd_err=0 eep=0x7/0x7 "
            "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=0 active=0 camcc=0/0 q=0 exp_delay=2 exp_w=96 exp_p=94\n"
        )
        return ping, stats, ps_ok, "", log_ok, "multicam-done"

    if name == "fault-ping":
        _, stats, _, _, _, _ = _make_fixture("boot-idle")
        return "cam3ad --ping: connect(/var/run/cam3ad.sock) failed: Connection refused\n", stats, ps_ok, "", log_ok, "any"

    if name == "fault-dcam":
        ping, stats, _, _, _, _ = _make_fixture("streaming-1x")
        bad_stats = stats.replace("live_err=0", "live_err=3").replace("live_wdog=0", "live_wdog=1")
        return ping, bad_stats, ps_ok, "", log_ok, "any"

    if name == "fault-af-12780":
        ping, stats, _, _, _, _ = _make_fixture("streaming-1x")
        bad_log = log_ok + "cameracaptured: fsbp_Autofocus -12780 unexpected pixel format PF_BGRA\n"
        return ping, stats, ps_ok, "", bad_log, "any"

    if name == "fault-crash":
        ping, stats, _, _, _, _ = _make_fixture("post-capture")
        bad_crash = "cameracaptured-2026-12-07-041200.ips\n"
        return ping, stats, ps_ok, bad_crash, log_ok, "any"

    raise ValueError(f"Unknown fixture: {name}")


def _make_fixture_diag(name: str) -> str:
    """Return optional `cam3ad --diag-json` companion payload for fixtures with live Wave 9+ diag telemetry."""
    if name == "v58-wave7-live":
        return json.dumps({
            "schema": "nx789j.cam3ad.diag.v1",
            "readonly": True,
            "status": 0,
            "arch": "arm64",
            "neon_enabled": True,
            "neon_kernels": 11,
            "max_workers": 7,
            "job_pool_supported": True,
            "resident_threads": 0,
            "svm_cache_bytes": 0,
            "ocl_kernels": 32,
            "m3_ready": True,
            "m4_ready": True,
            "jetsam_soft_mb": 384,
            "jetsam_hard_mb": 512,
            "daemon_ping_ok": True,
            "daemon_status": 0,
            "daemon_libs": 1,
            "daemon_awb": 0,
            "daemon_aec": 0,
            "daemon_pdlib": 0,
            "daemon_sessions": 0,
            "daemon_f3a": 0,
            "daemon_fpd": 0,
            "daemon_m3_status_ok": True,
            "daemon_mfnr_ready": 0,
            "daemon_hdr_ready": 0,
            "daemon_udc_ready": 0,
            "daemon_cur_rss_kb": 34259,
            "daemon_svm_live_kb": 0,
            "daemon_mf_shots": 0,
        })
    if name == "v58-wave9-live":
        return json.dumps({
            "schema": "nx789j.cam3ad.diag.v1",
            "readonly": True,
            "status": 0,
            "arch": "arm64",
            "neon_enabled": True,
            "neon_kernels": 16,
            "max_workers": 7,
            "job_pool_supported": True,
            "resident_threads": 0,
            "svm_cache_bytes": 0,
            "ocl_kernels": 32,
            "m3_ready": True,
            "m4_ready": True,
            "jetsam_soft_mb": 384,
            "jetsam_hard_mb": 512,
            "daemon_ping_ok": True,
            "daemon_status": 0,
            "daemon_libs": 1,
            "daemon_awb": 1,
            "daemon_aec": 1,
            "daemon_pdlib": 1,
            "daemon_sessions": 1,
            "daemon_f3a": 310,
            "daemon_fpd": 302,
            "daemon_m3_status_ok": True,
            "daemon_mfnr_ready": 0,
            "daemon_hdr_ready": 0,
            "daemon_udc_ready": 0,
            "daemon_cur_rss_kb": 43747,
            "daemon_svm_live_kb": 0,
            "daemon_mf_shots": 0,
        })
    if name == "v58-wave16b-live":
        return json.dumps({
            "schema": "nx789j.cam3ad.diag.v1",
            "readonly": True,
            "status": 0,
            "arch": "arm64",
            "neon_enabled": True,
            "neon_kernels": 16,
            "max_workers": 7,
            "job_pool_supported": True,
            "resident_threads": 0,
            "svm_cache_bytes": 0,
            "ocl_kernels": 32,
            "m3_ready": True,
            "m4_ready": True,
            "jetsam_soft_mb": 384,
            "jetsam_hard_mb": 512,
            "daemon_ping_ok": True,
            "daemon_status": 0,
            "daemon_libs": 1,
            "daemon_awb": 1,
            "daemon_aec": 1,
            "daemon_pdlib": 1,
            "daemon_sessions": 6,
            "daemon_f3a": 21840,
            "daemon_fpd": 21295,
            "daemon_m3_status_ok": True,
            "daemon_mfnr_ready": 1,
            "daemon_hdr_ready": 1,
            "daemon_udc_ready": 1,
            "daemon_cur_rss_kb": 218400,
            "daemon_svm_live_kb": 0,
            "daemon_mf_shots": 18,
        })
    if name == "v58-wave30-live":
        return json.dumps({
            "schema": "nx789j.cam3ad.diag.v1",
            "readonly": True,
            "status": 0,
            "arch": "arm64",
            "neon_enabled": True,
            "neon_kernels": 23,
            "max_workers": 7,
            "job_pool_supported": True,
            "resident_threads": 0,
            "svm_cache_bytes": 0,
            "ocl_kernels": 32,
            "m3_ready": True,
            "m4_ready": True,
            "jetsam_soft_mb": 384,
            "jetsam_hard_mb": 512,
            "stock_libs_present": 6,
            "stock_libs_checked": 6,
            "daemon_ping_ok": True,
            "daemon_status": 0,
            "daemon_libs": 1,
            "daemon_awb": 1,
            "daemon_aec": 1,
            "daemon_pdlib": 1,
            "daemon_sessions": 21,
            "daemon_f3a": 2868,
            "daemon_fpd": 31,
            "daemon_m3_status_ok": True,
            "daemon_mfnr_ready": 1,
            "daemon_hdr_ready": 1,
            "daemon_udc_ready": 1,
            "daemon_cur_rss_kb": 81044,
            "daemon_svm_live_kb": 0,
            "daemon_svm_peak_kb": 41088,
            "daemon_mf_shots": 1,
            "daemon_udc_frames": 3,
            "jetsam_safe_mb": 368,
            "stock_so_default": True,
            "daemon_within_safe_jetsam": True,
        })
    if name == "v58-wave31-live":
        return json.dumps({
            "schema": "nx789j.cam3ad.diag.v1",
            "readonly": True,
            "status": 0,
            "arch": "arm64",
            "neon_enabled": True,
            "neon_kernels": 23,
            "max_workers": 7,
            "job_pool_supported": True,
            "resident_threads": 0,
            "svm_cache_bytes": 0,
            "ocl_kernels": 32,
            "m3_ready": True,
            "m4_ready": True,
            "jetsam_soft_mb": 384,
            "jetsam_hard_mb": 512,
            "stock_libs_present": 6,
            "stock_libs_checked": 6,
            "daemon_ping_ok": True,
            "daemon_status": 0,
            "daemon_libs": 1,
            "daemon_awb": 1,
            "daemon_aec": 1,
            "daemon_pdlib": 1,
            "daemon_sessions": 14,
            "daemon_f3a": 985,
            "daemon_fpd": 508,
            "daemon_m3_status_ok": True,
            "daemon_mfnr_ready": 1,
            "daemon_hdr_ready": 1,
            "daemon_udc_ready": 1,
            "daemon_cur_rss_kb": 83056,
            "daemon_svm_live_kb": 0,
            "daemon_svm_peak_kb": 40320,
            "daemon_mf_shots": 1,
            "daemon_udc_frames": 1,
            "jetsam_safe_mb": 368,
            "stock_so_default": True,
            "daemon_within_safe_jetsam": True,
        })
    if name == "v58-wave32-live":
        return json.dumps({
            "schema": "nx789j.cam3ad.diag.v1",
            "readonly": True,
            "status": 0,
            "arch": "arm64",
            "neon_enabled": True,
            "neon_kernels": 23,
            "max_workers": 7,
            "job_pool_supported": True,
            "resident_threads": 0,
            "svm_cache_bytes": 0,
            "ocl_kernels": 32,
            "m3_ready": True,
            "m4_ready": True,
            "jetsam_soft_mb": 384,
            "jetsam_hard_mb": 512,
            "stock_libs_present": 6,
            "stock_libs_checked": 6,
            "daemon_ping_ok": True,
            "daemon_status": 0,
            "daemon_libs": 1,
            "daemon_awb": 1,
            "daemon_aec": 1,
            "daemon_pdlib": 1,
            "daemon_sessions": 10,
            "daemon_f3a": 1210,
            "daemon_fpd": 602,
            "daemon_m3_status_ok": True,
            "daemon_mfnr_ready": 1,
            "daemon_hdr_ready": 1,
            "daemon_udc_ready": 1,
            "daemon_cur_rss_kb": 106656,
            "daemon_svm_live_kb": 0,
            "daemon_svm_peak_kb": 41856,
            "daemon_mf_shots": 1,
            "daemon_udc_frames": 2,
            "jetsam_safe_mb": 368,
            "stock_so_default": True,
            "daemon_within_safe_jetsam": True,
        })
    return ""


def run_offline_parity5_suite() -> Dict[str, Any]:
    """Deterministic CI suite for CAMERA_STOCK_PARITY_RULES.md 5-Stage White-Box Diff & fail-closed guards."""
    this_dir = pathlib.Path(__file__).resolve().parent
    if str(this_dir) not in sys.path:
        sys.path.insert(0, str(this_dir))
    import eval_iq as iq  # noqa: E402

    base_manifest = {
        "stage1": {
            "ref": {"sensor": "ov50e40", "exp_delay": 2, "ois_mode": 1, "et_ms": 33.3, "iso": 400, "analog_gain": 4.0, "frame_exp_ratio": 4.0, "vcm_dac": 205},
            "cand": {"sensor": "ov50e40", "exp_delay": 2, "ois_mode": 1, "et_ms": 33.2, "iso": 402, "analog_gain": 4.02, "frame_exp_ratio": 4.0, "vcm_dac": 200, "live_frames": 22161, "pd_frames": 21295, "live_err": 0, "pd_err": 0, "dma_held": 0, "ips_crashes": 0},
        },
        "stage2": {
            "ref": {"r_gain": 2.145, "b_gain": 2.102, "cct": 4487.0, "adrc": 1.42},
            "cand": {"r_gain": 2.152, "b_gain": 2.108, "cct": 4495.0, "adrc": 1.426},
        },
        "stage3": {
            "ref": {"hl_clip_pct": 0.42, "p99_9": 980.0, "p99_99": 1012.0},
            "cand": {"used_stock_so": 1, "resp_flags": 0x68, "peak_rss_mb": 213.3, "svm_live_kb": 0, "hl_clip_pct": 0.48, "p99_9": 984.0, "p99_99": 1014.0},
        },
        "stage4": {
            "ref": {"usecase": "ZSL_MFNR_HDR", "feature_mask": 0x3F, "LTM": {"enable": True, "knee_hi": 0.88, "strength": 0.65}, "GTM": {"gain": 1.12}, "Demosaic": {"mode": 2}, "ANR": {"scale": 1.0}, "ASF": {"sharp": 0.42}},
            "cand": {"usecase": "ZSL_MFNR_HDR", "feature_mask": 0x3F, "LTM": {"enable": True, "knee_hi": 0.885, "strength": 0.655}, "GTM": {"gain": 1.125}, "Demosaic": {"mode": 2}, "ANR": {"scale": 1.01}, "ASF": {"sharp": 0.422}},
        },
        "stage5": {
            "ref": {"color_matrix": "Display P3", "codec": "HEIC"},
            "cand": {
                "color_matrix": "Display P3",
                "codec": "HEIC",
                "color_profile": "Display P3",
                "is_display_p3": True,
                "exif": {
                    "Make": "Apple", "Model": "iPhone17,1", "LensModel": "Back Wide Camera 24mm f/1.7",
                    "FocalLength": 6.86, "FocalLengthIn35mmFilm": 24.0, "FNumber": 1.7,
                    "ExposureTime": 0.0333, "ISOSpeedRatings": 400, "DateTimeOriginal": "2026:12:07 20:16:28",
                    "Orientation": 1,
                },
            },
        },
        "hard_metrics": {
            "ssim": 0.962,
            "delta_e00_neutral": 1.12,
            "delta_e00_shadow": 1.48,
            "white_text_clip_diff_pct": 0.14,
            "stroke_contrast_ratio": 0.965,
            "sharpness_ratio_vs_ref": 1.01,
            "dark_noise_ratio_vs_ref": 1.04,
            "cam3ad_peak_rss_mb": 213.3,
        },
    }

    r_clean = iq.evaluate_stock_parity_5stage(base_manifest, require_ois_closed_loop=True, require_hard_metrics=True)
    # Real silicon v58-wave16b: ois_mode=0 flagged as warning in non-strict mode, all other 5 stages + hard gates PASS!
    w16b_man = json.loads(json.dumps(base_manifest))
    w16b_man["stage1"]["cand"]["ois_mode"] = 0
    r_w16b = iq.evaluate_stock_parity_5stage(w16b_man, require_ois_closed_loop=False, require_hard_metrics=True)
    w16b_ok = bool(r_w16b["overall_pass"] and r_w16b["ois_flagged"] and r_w16b["warnings"])

    scenarios = {
        "parity5-stock-closed-loop-clean": {
            "verdict": r_clean["verdict"],
            "checks_passed": r_clean["checks_passed"],
            "checks_failed": r_clean["checks_failed"],
        },
        "parity5-v58-wave16b-ois-flagged": {
            "verdict": "PASS" if w16b_ok else "FAIL",
            "checks_passed": r_w16b["checks_passed"],
            "checks_failed": r_w16b["checks_failed"] if w16b_ok else max(1, r_w16b["checks_failed"]),
        },
    }
    total_passed = int(r_clean["checks_passed"]) + int(r_w16b["checks_passed"])
    total_failed = int(r_clean["checks_failed"]) + (0 if w16b_ok else max(1, int(r_w16b["checks_failed"])))
    all_ok = bool(r_clean["overall_pass"]) and w16b_ok

    def _clone() -> Dict[str, Any]:
        return json.loads(json.dumps(base_manifest))

    m_so0 = _clone()
    m_so0["stage3"]["cand"]["used_stock_so"] = 0
    m_so0["stage3"]["cand"]["resp_flags"] = 0x50
    m_silent = _clone()
    m_silent["stage3"]["cand"]["resp_flags"] = 0x60  # bit 0x08 stripped!
    m_3a = _clone()
    m_3a["stage2"]["cand"]["r_gain"] = 2.185  # +1.86% >= 1%
    m_m4 = _clone()
    m_m4["stage4"]["cand"]["LTM"]["knee_hi"] = 1.15
    m_p3 = _clone()
    m_p3["stage5"]["cand"]["is_display_p3"] = False
    m_p3["stage5"]["cand"]["color_profile"] = "sRGB"
    m_exp = _clone()
    m_exp["stage1"]["cand"]["exp_delay"] = 1  # wrong for OV50E40 (must be 2)
    m_jetsam = _clone()
    m_jetsam["stage3"]["cand"]["peak_rss_mb"] = 372.0
    m_jetsam["hard_metrics"]["cam3ad_peak_rss_mb"] = 372.0
    m_hard = _clone()
    m_hard["hard_metrics"]["ssim"] = 0.89
    m_hard["hard_metrics"]["stroke_contrast_ratio"] = 0.82

    neg_specs = [
        ("neg_used_stock_so_zero_fail_closed", m_so0, False),
        ("neg_silent_downgrade_flag_bit0x08_missing", m_silent, False),
        ("neg_stage1_ois_mode_zero_strict", w16b_man, True),
        ("neg_stage1_exp_delay_mismatch", m_exp, False),
        ("neg_stage2_3a_drift_over_1pct", m_3a, False),
        ("neg_stage4_m4_ltm_param_drift", m_m4, False),
        ("neg_stage5_display_p3_missing", m_p3, False),
        ("neg_jetsam_rss_over_368mb", m_jetsam, False),
        ("neg_hard_ssim_and_stroke_contrast_drop", m_hard, False),
    ]
    neg_guards: Dict[str, str] = {}
    for gname, man_b, strict_o in neg_specs:
        rb = iq.evaluate_stock_parity_5stage(man_b, require_ois_closed_loop=strict_o, require_hard_metrics=True)
        caught = (not rb["overall_pass"]) and rb["verdict"] == "FAIL"
        neg_guards[gname] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": PARITY5_SCHEMA,
        "readonly": True,
        "mode": "offline-fixture-parity5-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "stock_so_enforced": True,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "scenarios": scenarios,
        "negative_guards": neg_guards,
    }


def run_offline_suite(fixture: str) -> Dict[str, Any]:
    if fixture == "series-all":
        return run_offline_series_suite()
    if fixture == "serial-all":
        return run_offline_serial_suite()
    if fixture == "diff-all":
        return run_offline_diff_suite()
    if fixture == "bundle-all":
        return run_offline_bundle_suite()
    if fixture == "trend-all":
        return run_offline_trend_suite()
    if fixture == "parity5-all":
        return run_offline_parity5_suite()
    if fixture != "all":
        ping, stats, ps, crashes, log, prof = _make_fixture(fixture)
        return verify_camera_live(ping, stats, ps, crashes, log, expect_profile=prof, diag_json_text=_make_fixture_diag(fixture))

    healthy_profiles = (
        "boot-idle", "v58-wave7-live", "v58-wave9-live", "v58-wave16b-live",
        "v58-wave30-live", "v58-wave31-live", "v58-wave32-live",
        "streaming-1x", "post-capture", "multicam-done",
    )
    profile_results: Dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0

    for name in healthy_profiles:
        ping, stats, ps, crashes, log, prof = _make_fixture(name)
        res = verify_camera_live(ping, stats, ps, crashes, log, expect_profile=prof, diag_json_text=_make_fixture_diag(name))
        profile_results[name] = {
            "verdict": res["verdict"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False

    # Negative fault / tamper guards (MUST return FAIL!)
    neg_cases: List[Tuple[str, Tuple[str, str, str, str, str, str], str]] = [
        ("fault-ping", _make_fixture("fault-ping"), ""),
        ("fault-dcam", _make_fixture("fault-dcam"), ""),
        ("fault-af-12780", _make_fixture("fault-af-12780"), ""),
        ("fault-crash", _make_fixture("fault-crash"), ""),
    ]
    # Extra tamper 1: leaked dma_held=2 while idle
    p0, s0, ps0, c0, l0, prof0 = _make_fixture("boot-idle")
    neg_cases.append(("tamper-idle-dma-leak", (p0, s0.replace("dma_held=0", "dma_held=2"), ps0, c0, l0, prof0), ""))
    # Extra tamper 2: missing cameracaptured daemon
    neg_cases.append(("tamper-missing-cameracaptured", (p0, s0, ps0.splitlines()[0] + "\n", c0, l0, prof0), ""))
    # Extra tamper 3..6: v58-wave7 cold-boot & v58-wave9 post-preview lazy-idle RSS leak (>65536 KB) & SVM leak (>0 KB)
    pw7 = _make_fixture("v58-wave7-live")
    dw7 = json.loads(_make_fixture_diag("v58-wave7-live"))
    neg_cases.append(("tamper-v58w7-idle-rss-leak", pw7, json.dumps(dict(dw7, daemon_cur_rss_kb=70000))))
    neg_cases.append(("tamper-v58w7-idle-svm-leak", pw7, json.dumps(dict(dw7, daemon_svm_live_kb=4096))))
    pw9 = _make_fixture("v58-wave9-live")
    dw9 = json.loads(_make_fixture_diag("v58-wave9-live"))
    neg_cases.append(("tamper-v58w9-post-preview-rss-leak", pw9, json.dumps(dict(dw9, daemon_cur_rss_kb=70000))))
    neg_cases.append(("tamper-v58w9-post-preview-svm-leak", pw9, json.dumps(dict(dw9, daemon_svm_live_kb=4096))))
    # Wave 40 tamper 7..10: v58-wave16b USED_STOCK_SO=0 bypass, wrong exp_delay, Jetsam >=368 MiB, strict ois_mode=0
    p16, s16, ps16, cr16, lg16, prof16 = _make_fixture("v58-wave16b-live")
    d16 = json.loads(_make_fixture_diag("v58-wave16b-live"))
    neg_cases.append((
        "tamper-v58w16b-stock-so-zero-bypass",
        (p16, s16, ps16, cr16, lg16.replace("stock_so=1", "stock_so=0").replace("flags=0x68", "flags=0x70"), prof16),
        json.dumps(d16),
    ))
    neg_cases.append((
        "tamper-v58w16b-exp-delay-mismatch",
        (p16, s16.replace("exp_delay=2", "exp_delay=1"), ps16, cr16, lg16, prof16),
        json.dumps(d16),
    ))
    neg_cases.append((
        "tamper-v58w16b-jetsam-over-368mb",
        (p16, s16, ps16, cr16, lg16, prof16),
        json.dumps(dict(d16, daemon_cur_rss_kb=378000)),
    ))

    neg_results: Dict[str, str] = {}
    for name, (ping, stats, ps, crashes, log, prof), diag_t in neg_cases:
        r = verify_camera_live(ping, stats, ps, crashes, log, expect_profile=prof, diag_json_text=diag_t)
        caught = r["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
    r_ois_strict = verify_camera_live(
        p16, s16, ps16, cr16, lg16, expect_profile=prof16, diag_json_text=json.dumps(d16), require_ois_closed_loop=True
    )
    ois_caught = r_ois_strict["verdict"] == "FAIL"
    neg_results["tamper-v58w16b-ois-mode-zero-strict"] = "CAUGHT" if ois_caught else "MISSED"
    if ois_caught:
        total_passed += 1
    else:
        total_failed += 1
        all_ok = False

    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "profiles": profile_results,
        "negative_guards": neg_results,
    }


def _make_series_snapshot(
    live_on: int,
    live_frames: int,
    s0: int,
    s1: int = 0,
    s2: int = 0,
    s3: int = 0,
    f3a: int = 0,
    live_err: int = 0,
    pd_err: int = 0,
    dma_held: Optional[int] = None,
    camcc: Optional[Tuple[int, int]] = None,
    live_sensor: int = 0,
    extra_log: str = "",
) -> Dict[str, str]:
    """Synthesize one deterministic readonly camera snapshot dict for time-series testing."""
    ps_ok = (
        "root   312  0.4  0.8 412000 32100 ??  Ss  02:00AM 0:04.12 /redwood/bin/cam3ad --daemon\n"
        "mobile 418  1.8  1.5 920000 68400 ??  Ss  02:00AM 0:18.40 /usr/libexec/cameracaptured\n"
    )
    dma = (4 if live_on else 0) if dma_held is None else dma_held
    cc = ((1, 1) if live_on else (0, 0)) if camcc is None else camcc
    active = 1 if live_on else 0
    ping = f"CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=1 f3a={f3a} fpd={max(0, f3a - 2)}\n"
    stats = (
        "dev=nx789j mode=4 state=done cmddb=16/16 pm8010m=1 smmu_smr=120/128 smmu_cb=60/64 "
        "gdsc=1 pll0=1 mclk_khz=24000 s3_id=0x50 s3_ok=1 s3_mclk=1 s3_bus=1/1 "
        "s0_id=0x5650 s0_ok=1 s0_mclk=1 s0_bus=1/1 "
        "s3a_tpg=0x100 s3a_csid=0x680 s3a_vfe=0x680 s3a_frames=4 s3a_nz=99 s3a_bars=8 "
        "s3a_fnv=0x12345678 s3a_sf=0x0 s3a_ok=1 s3a_err=0 "
        "s3b_ok=1 s3b_pat_frames=4 s3b_scene_frames=4 s3b_fnv=0x87654321 s3b_err=0 "
        f"live=1 live_on={live_on} live_sensor={live_sensor} live_frames={live_frames} "
        f"s0={s0} s1={s1} s2={s2} s3={s3} "
        f"vcm_ok=1 vcm_pos=524 vcm_steps=12 ois_mode={live_on} af_cal=210/780/512 "
        f"pd_en=1 pd_frames={max(0, s0 - 2)} pd_err={pd_err} eep=0x7/0x7 "
        f"live_err={live_err} live_rearm=0 live_ovf=0 live_wdog=0 dma_held={dma} "
        f"active={active} camcc={cc[0]}/{cc[1]} q=0\n"
    )
    log = "cam3ad: M4 SPG4 rc=0 ISO=400 ADRC=1.40 dac=524 pd_conf=410\n" + extra_log
    return {"ping": ping, "stats": stats, "ps": ps_ok, "crashes": "", "log": log}


def load_series_file(path: pathlib.Path) -> List[Dict[str, str]]:
    """Load multi-snapshot camera telemetry from NDJSON, JSON array, or `--- SAMPLE ---` text."""
    raw = path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw:
        return []
    # 1) JSON array
    if raw.startswith("["):
        arr = json.loads(raw)
        if isinstance(arr, list):
            return [
                {
                    "ping": str(item.get("ping", "")),
                    "stats": str(item.get("stats", "")),
                    "ps": str(item.get("ps", "")),
                    "crashes": str(item.get("crashes", "")),
                    "log": str(item.get("log", "")),
                }
                for item in arr
                if isinstance(item, dict)
            ]
    # 2) NDJSON (each non-empty line is a JSON dict)
    lines = [ln for ln in raw.splitlines() if ln.strip()]
    if lines and all(ln.lstrip().startswith("{") and ln.rstrip().endswith("}") for ln in lines):
        out: List[Dict[str, str]] = []
        for ln in lines:
            item = json.loads(ln)
            out.append({
                "ping": str(item.get("ping", "")),
                "stats": str(item.get("stats", "")),
                "ps": str(item.get("ps", "")),
                "crashes": str(item.get("crashes", "")),
                "log": str(item.get("log", "")),
            })
        return out
    # 3) Delimited bundle blocks (`--- SAMPLE ---` or `[SAMPLE]`)
    chunks = re.split(r"(?m)^\s*(?:---\s*SAMPLE(?:\s+\d+)?\s*---|\[SAMPLE(?:\s+\d+)?\])\s*$", raw)
    out_blocks: List[Dict[str, str]] = []
    for ch in chunks:
        if ch.strip():
            out_blocks.append(split_combined_bundle(ch))
    return out_blocks


def verify_camera_series(
    samples: Sequence[Dict[str, str]],
    expect_mode: str = "auto",
    require_ps: bool = True,
) -> Dict[str, Any]:
    """Validate multi-frame time-series camera health, black-screen stall & leak-closure invariants."""
    if expect_mode not in VALID_SERIES_MODES:
        raise ValueError(f"Unknown series_mode {expect_mode!r}; expected one of {VALID_SERIES_MODES}")

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    _chk("series_min_samples", len(samples) >= 2, f"count={len(samples)}")
    per_sample: List[Dict[str, Any]] = []
    for idx, s in enumerate(samples):
        res = verify_camera_live(
            ping_text=s.get("ping", ""),
            stats_text=s.get("stats", ""),
            ps_text=s.get("ps", ""),
            crash_text=s.get("crashes", ""),
            log_text=s.get("log", ""),
            expect_profile="any",
            require_ps=require_ps,
        )
        per_sample.append(res)

    bad_idxs = [i for i, r in enumerate(per_sample) if r["verdict"] != "PASS"]
    _chk(
        "series_all_snapshots_pass",
        len(bad_idxs) == 0,
        f"failed_indices={bad_idxs}" + (f" sample0_err={per_sample[bad_idxs[0]]['failures'][:2]}" if bad_idxs else ""),
    )

    rollbacks: List[str] = []
    err_growth: List[str] = []
    blackscreen_stalls: List[str] = []
    af3a_stalls: List[str] = []
    close_leaks: List[str] = []
    saw_streaming = False
    saw_close_transition = False

    for i in range(len(per_sample)):
        st_cur = per_sample[i]["parsed"]["stats"]
        if st_cur.get("live_on") == 1:
            saw_streaming = True
        if i == 0:
            continue
        st_prev = per_sample[i - 1]["parsed"]["stats"]
        pg_prev = per_sample[i - 1]["parsed"]["ping"]
        pg_cur = per_sample[i]["parsed"]["ping"]

        if not (st_prev.get("present") and st_cur.get("present")):
            continue

        lf0 = int(st_prev.get("live_frames") or 0)
        lf1 = int(st_cur.get("live_frames") or 0)
        if lf1 < lf0:
            rollbacks.append(f"t{i - 1}->t{i}:live_frames({lf0}->{lf1})")
        for sk in ("s0", "s1", "s2", "s3"):
            v0, v1 = int(st_prev.get(sk) or 0), int(st_cur.get(sk) or 0)
            if v1 < v0:
                rollbacks.append(f"t{i - 1}->t{i}:{sk}({v0}->{v1})")

        for ek in ("live_err", "pd_err", "live_wdog", "live_ovf"):
            e0, e1 = int(st_prev.get(ek) or 0), int(st_cur.get(ek) or 0)
            if e1 > e0:
                err_growth.append(f"t{i - 1}->t{i}:{ek}({e0}->{e1})")

        # Black-screen / frozen-frame stall detector while continuously streaming
        if st_prev.get("live_on") == 1 and st_cur.get("live_on") == 1:
            if lf1 <= lf0:
                blackscreen_stalls.append(f"t{i - 1}->t{i}:live_frames_frozen={lf1}")
            elif (lf1 - lf0) >= 10:
                f3a0 = int(pg_prev.get("f3a") or 0)
                f3a1 = int(pg_cur.get("f3a") or 0)
                if f3a1 <= f3a0:
                    af3a_stalls.append(f"t{i - 1}->t{i}:f3a_frozen={f3a1}_while_frames_+{lf1 - lf0}")

        # Lifecycle close transition: streaming (1) -> idle (0) must close DMA & CamCC leaks!
        if st_prev.get("live_on") == 1 and st_cur.get("live_on") == 0:
            saw_close_transition = True
            dma1 = int(st_cur.get("dma_held") or 0)
            cc1 = st_cur.get("camcc") or [0, 0]
            if dma1 != 0 or cc1 != [0, 0]:
                close_leaks.append(f"t{i}:dma_held={dma1},camcc={cc1}")

    _chk("series_monotonic_frame_counters", len(rollbacks) == 0, f"rollbacks={rollbacks}")
    _chk("series_zero_error_counter_growth", len(err_growth) == 0, f"growth={err_growth}")
    _chk("series_no_blackscreen_frame_stall", len(blackscreen_stalls) == 0, f"stalls={blackscreen_stalls}")
    _chk("series_no_cam3ad_3a_stall", len(af3a_stalls) == 0, f"stalls={af3a_stalls}")
    _chk("series_close_zero_dma_clk_leak", len(close_leaks) == 0, f"leaks={close_leaks}")

    first_lf = int(per_sample[0]["parsed"]["stats"].get("live_frames") or 0) if per_sample else 0
    last_lf = int(per_sample[-1]["parsed"]["stats"].get("live_frames") or 0) if per_sample else 0
    last_on = per_sample[-1]["parsed"]["stats"].get("live_on") if per_sample else None

    timeline: List[Dict[str, int]] = []
    for idx, r in enumerate(per_sample):
        st = r["parsed"]["stats"]
        pg = r["parsed"]["ping"]
        timeline.append({
            "idx": idx,
            "live_on": int(st.get("live_on") or 0),
            "live_frames": int(st.get("live_frames") or 0),
            "f3a": int(pg.get("f3a") or 0),
            "dma_held": int(st.get("dma_held") or 0),
            "live_err": int(st.get("live_err") or 0),
            "pd_err": int(st.get("pd_err") or 0),
        })

    if expect_mode == "streaming":
        _chk(
            "series_mode_streaming_progression",
            saw_streaming and last_lf > first_lf,
            f"saw_streaming={saw_streaming} live_frames={first_lf}->{last_lf}",
        )
    elif expect_mode == "lifecycle":
        _chk(
            "series_mode_lifecycle_closure",
            saw_streaming and saw_close_transition and last_on == 0 and last_lf > first_lf,
            f"saw_streaming={saw_streaming} saw_close={saw_close_transition} last_on={last_on} frames={first_lf}->{last_lf}",
        )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    return {
        "schema": SERIES_SCHEMA,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "readonly": True,
        "series_mode": expect_mode,
        "sample_count": len(samples),
        "live_frames_start": first_lf,
        "live_frames_end": last_lf,
        "live_frames_delta": last_lf - first_lf,
        "checks_passed": passed,
        "checks_failed": failed,
        "failures": failures,
        "checks": checks,
        "timeline": timeline,
    }


def run_offline_series_suite() -> Dict[str, Any]:
    """Deterministic CI suite verifying healthy time-series + 5 negative stall/leak tampers."""
    # 1. Healthy streaming (5 monotonic samples)
    s_stream = [
        _make_series_snapshot(live_on=1, live_frames=100 + 30 * k, s0=100 + 30 * k, f3a=95 + 29 * k)
        for k in range(5)
    ]
    # 2. Healthy lifecycle: idle -> streaming -> streaming -> idle (zero DMA/camcc leak on close)
    s_life = [
        _make_series_snapshot(live_on=0, live_frames=0, s0=0, f3a=0),
        _make_series_snapshot(live_on=1, live_frames=32, s0=32, f3a=30),
        _make_series_snapshot(live_on=1, live_frames=68, s0=68, f3a=65),
        _make_series_snapshot(live_on=0, live_frames=74, s0=74, f3a=71, dma_held=0, camcc=(0, 0)),
    ]
    # 3. Healthy multicam switch: s0 -> s1 (UW) -> s2 (UDC) -> idle
    s_mc = [
        _make_series_snapshot(live_on=1, live_frames=40, s0=40, s1=0, s2=0, f3a=38, live_sensor=0),
        _make_series_snapshot(live_on=1, live_frames=75, s0=45, s1=30, s2=0, f3a=72, live_sensor=1),
        _make_series_snapshot(live_on=1, live_frames=110, s0=45, s1=35, s2=30, f3a=104, live_sensor=2),
        _make_series_snapshot(live_on=0, live_frames=114, s0=45, s1=35, s2=34, f3a=108, live_sensor=2),
    ]

    pos_cases = [
        ("series-streaming", s_stream, "streaming"),
        ("series-lifecycle", s_life, "lifecycle"),
        ("series-multicam-switch", s_mc, "lifecycle"),
    ]
    pos_res: Dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    for name, seq, mode in pos_cases:
        r = verify_camera_series(seq, expect_mode=mode)
        pos_res[name] = {
            "verdict": r["verdict"],
            "checks_passed": r["checks_passed"],
            "checks_failed": r["checks_failed"],
            "live_frames_delta": r["live_frames_delta"],
        }
        total_passed += r["checks_passed"]
        total_failed += r["checks_failed"]
        if r["verdict"] != "PASS":
            all_ok = False

    # Negative guards (ALL 5 MUST FAIL cleanly!)
    # N1: Black-screen stall (live_on==1 while live_frames freezes!)
    n_stall = [
        _make_series_snapshot(live_on=1, live_frames=120, s0=120, f3a=118),
        _make_series_snapshot(live_on=1, live_frames=120, s0=120, f3a=118),
    ]
    # N2: Error growth mid-stream (live_err 0 -> 2)
    n_err = [
        _make_series_snapshot(live_on=1, live_frames=100, s0=100, f3a=96, live_err=0),
        _make_series_snapshot(live_on=1, live_frames=130, s0=130, f3a=125, live_err=2),
    ]
    # N3: Frame counter rollback (silent driver reset)
    n_roll = [
        _make_series_snapshot(live_on=1, live_frames=200, s0=200, f3a=195),
        _make_series_snapshot(live_on=1, live_frames=15, s0=15, f3a=210),
    ]
    # N4: DMA/CamCC leak after streaming -> idle close
    n_leak = [
        _make_series_snapshot(live_on=1, live_frames=60, s0=60, f3a=58),
        _make_series_snapshot(live_on=0, live_frames=66, s0=66, f3a=62, dma_held=2, camcc=(1, 0)),
    ]
    # N5: cam3ad 3A deadlock (live_frames +30 while f3a frozen)
    n_3a = [
        _make_series_snapshot(live_on=1, live_frames=100, s0=100, f3a=96),
        _make_series_snapshot(live_on=1, live_frames=130, s0=130, f3a=96),
    ]

    neg_results: Dict[str, str] = {}
    for name, seq, mode in [
        ("fault-blackscreen-stall", n_stall, "streaming"),
        ("fault-err-growth", n_err, "streaming"),
        ("fault-counter-rollback", n_roll, "auto"),
        ("fault-dma-leak-after-close", n_leak, "lifecycle"),
        ("fault-3a-stall", n_3a, "streaming"),
    ]:
        r = verify_camera_series(seq, expect_mode=mode)
        caught = r["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": SERIES_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-series-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "scenarios": pos_res,
        "negative_guards": neg_results,
    }


def run_com7_series(
    port: str,
    hot_py_arg: Optional[str],
    count: int,
    interval_ms: int,
    series_mode: str,
    timeout_s: int,
    transport_fn: Optional[Callable[[str], str]] = None,
) -> Dict[str, Any]:
    """Collect `count >= 2` strictly read-only live snapshots over COM7 (or mock transport in CI)."""
    if count < 2:
        raise ValueError(f"--com7-series requires count >= 2, got {count}")
    if transport_fn is None:
        hot_py = _find_hot_py(hot_py_arg)
        def _exec(cmd: str) -> str:
            return _run_readonly_com7_cmd(hot_py, port, cmd, timeout_s)
        def _exec_ps() -> str:
            return _run_readonly_com7_ps(hot_py, port, timeout_s)
    else:
        def _exec(cmd: str) -> str:
            assert_readonly_command(cmd)
            return transport_fn(cmd)
        def _exec_ps() -> str:
            return _exec(READONLY_PS_CMD)

    samples: List[Dict[str, str]] = []
    for idx in range(count):
        samples.append({
            "ping": _exec(READONLY_PING_CMD),
            "stats": _exec(READONLY_STATS_CMD),
            "ps": _exec_ps(),
            "crashes": _exec(READONLY_CRASH_CMD),
            "log": _exec(READONLY_LOG_CMD),
        })
        if idx + 1 < count and interval_ms > 0:
            time.sleep(interval_ms / 1000.0)
    return verify_camera_series(samples, expect_mode=series_mode, require_ps=True)


def verify_camera_serial_log(
    log_text: str,
    expect_live_ready: bool = True,
) -> Dict[str, Any]:
    """Read-only COM6 boot & kernel/daemon serial log replay audit (`nx789j.cam.serial.v1`).

    Matches verbatim `hakios_dada_camera.c` Stage 1–4 boot lines, DMA pool init,
    SMMU fault indicators (`s3a_sf`, `sgfsr`), ICP/CSID/VFE timeouts/overflows,
    DW9784/OIS I2C errors, `fsbp_Autofocus -12780`, and power-down leak state.
    """
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    # 1. Stage 1-4 bring-up milestones
    s1_done = bool(re.search(r"Camera Stage 1 ZERO-WRITE probe done", log_text, re.I))
    s2_done = bool(re.search(r"Camera Stage 2 probe done:[^\n]*ok=1", log_text, re.I))
    s3a_done = bool(re.search(r"Camera Stage 3A probe done:\s*ok=1[^\n]*err=0", log_text, re.I))
    s3b_done = bool(re.search(r"Camera Stage 3B-1 done:\s*ok=1[^\n]*err=0", log_text, re.I))
    live_ready = bool(re.search(r"live:\s*/dev/redwood-camera ready", log_text, re.I))
    reg_failed = len(re.findall(r"live:\s*/dev/redwood-camera registration FAILED", log_text, re.I))
    dma_pool_ok = bool(re.search(r"live:\s*reserved \d+-slot contiguous DMA pool[^\n]*active=0 dma_held=0", log_text, re.I))
    starts = len(re.findall(r"live:[^\n]*\(sensor=\d+\)\s+started", log_text, re.I))
    first_frames = len(re.findall(r"live:[^\n]*first frame ready", log_text, re.I))
    powerdowns = re.findall(r"live:[^\n]*powered down\s*\([^\n]*active=(\d+)\s+dma_held=(\d+)\)", log_text, re.I)

    stages_seen = [
        name for name, hit in (
            ("Stage1", s1_done), ("Stage2", s2_done), ("Stage3A", s3a_done),
            ("Stage3B", s3b_done), ("Stage4_LiveReady", live_ready),
        ) if hit
    ]
    init_ok = (live_ready if expect_live_ready else bool(stages_seen)) and reg_failed == 0
    _chk(
        "serial_camera_init_clean",
        init_ok,
        f"stages={stages_seen} dma_pool={dma_pool_ok} reg_failed={reg_failed}",
    )

    # 2. SMMU faults (`SMMU fault detected`, non-zero `s3a_sf=0x...` or `sgfsr=0x...`; ignores benign `0/zero smmu fault` / `smmu_faults=0`)
    smmu_text_hits = len(
        re.findall(
            r"(?<!\b0\s)(?<!zero\s)(?:SMMU\s+fault\s+detected|smmu[^\n]{0,20}fault(?!s?\s*=\s*0\b))",
            log_text,
            re.I,
        )
    )
    sf_nonzero = [
        m for m in re.findall(r"\b(?:s3a_sf|sgfsr)=0x([0-9a-fA-F]+)\b", log_text)
        if int(m, 16) != 0
    ]
    _chk(
        "serial_zero_smmu_faults",
        smmu_text_hits == 0 and len(sf_nonzero) == 0,
        f"smmu_text_hits={smmu_text_hits} nonzero_sf_sgfsr={sf_nonzero[:5]}",
    )

    # 3. ICP / CSID / capture timeouts, frame errors, alloc/chip-ID failures
    timeout_hits = len(
        re.findall(
            r"(?:icp[^\n]{0,24}timeout|CSID-Lite[^\n]{0,24}reset TIMEOUT|capture TIMEOUT|"
            r"live:[^\n]*frame error|RDI1 2PD err|Chip ID mismatch|kmem_alloc_contig[^\n]{0,30}FAILED)",
            log_text,
            re.I,
        )
    )
    _chk("serial_zero_icp_csid_timeouts_and_frame_err", timeout_hits == 0, f"hits={timeout_hits}")

    # 4. VFE / CSID overflows
    ovf_hits = len(
        re.findall(r"(?:vfe[^\n]{0,20}overflow|csid[^\n]{0,20}overflow|CSID/VFE overflow recovery)", log_text, re.I)
    )
    _chk("serial_zero_vfe_csid_overflows", ovf_hits == 0, f"hits={ovf_hits}")

    # 5. DW9784 VCM / OIS / sensor exposure I2C errors
    i2c_hits = len(
        re.findall(
            r"(?:DW9784 focus move[^\n]{0,30}failed|DW9784[^\n]{0,24}(?:nack|err|fail)|"
            r"group-hold exposure I2C FAILED|ois[^\n]{0,24}(?:nack|timeout|fail))",
            log_text,
            re.I,
        )
    )
    _chk("serial_zero_dw9784_ois_i2c_errors", i2c_hits == 0, f"hits={i2c_hits}")

    # 6. fsbp_Autofocus -12780 / PF_BGRA errors
    af_12780 = len(
        re.findall(r"(?:fsbp_Autofocus[^\n]{0,60}(?:-12780|unexpected pixel format)|PF_BGRA[^\n]{0,30}err)", log_text, re.I)
    )
    _chk("serial_zero_fsbp_autofocus_12780", af_12780 == 0, f"hits={af_12780}")

    # 7. Kernel panics & daemon crashes
    crash_hits = len(re.findall(r"(?:panic\(cpu|kernel panic|SIGSEGV|SIGBUS|SIGABRT|EXC_BAD_ACCESS)", log_text, re.I))
    _chk("serial_zero_panics_and_crashes", crash_hits == 0, f"hits={crash_hits}")

    # 8. Power-down DMA/active closure
    bad_pd = [(a, d) for a, d in powerdowns if int(a) != 0 or int(d) != 0]
    _chk(
        "serial_clean_powerdown_zero_dma_leak",
        len(bad_pd) == 0,
        f"powerdowns={len(powerdowns)} leaked={bad_pd}",
    )

    rdi1_pd_frames = len(re.findall(r"live:[^\n]*RDI1 2PD first frame ready", log_text, re.I))
    shared_rails_preserved = len(re.findall(r"shared rails preserved", log_text, re.I))
    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    return {
        "schema": SERIAL_SCHEMA,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "readonly": True,
        "stages_seen": stages_seen,
        "live_ready": live_ready,
        "dma_pool_reserved": dma_pool_ok,
        "stream_starts": starts,
        "first_frames": first_frames,
        "rdi1_pd_first_frames": rdi1_pd_frames,
        "shared_rails_preserved": shared_rails_preserved,
        "powerdowns": len(powerdowns),
        "checks_passed": passed,
        "checks_failed": failed,
        "failures": failures,
        "checks": checks,
    }


def run_offline_serial_suite() -> Dict[str, Any]:
    """Deterministic CI suite for COM6 boot-log replay audit (3 healthy incl. v58-wave9 dual-session + 6 fault injections)."""
    boot_idle_log = "\n".join([
        "[0.812] === NX789J SM8750 Camera Stage 1 ZERO-WRITE probe done (0 GPIO/clk/pwr writes) ===",
        "[1.204] === NX789J SM8750 Camera Stage 2 probe done: s3(ov02f10)=0x5602(ok=1) s0(ov50e40)=0x5650(ok=1) ===",
        "[1.512] === NX789J SM8750 Camera Stage 3A probe done: ok=1 frames=4 nz=99% bars=8 fnv=0x12345678 err=0 ===",
        "[1.900] s3a_sf=0x0 sgfsr=0x0",
        "[2.100] live: reserved 3-slot contiguous DMA pool (3x15360 KiB, pa0=0x90000000 pa1=0x91000000 pa2=0x92000000, active=0 dma_held=0)",
        "[2.120] live: /dev/redwood-camera ready (major=36, 4-sensor on-demand: s0=OV02F10 1600x1200 s1=OV50E40 4096x3072+DW9784(af=1,ois=1) s2=OV16A1Q 2304x1728 s3=OV50D40 4096x3072, active=0 dma_held=0)",
    ]) + "\n"
    boot_stream_log = boot_idle_log + "\n".join([
        "[14.200] live: OV50E40 (sensor=1) started (4096x3072 bayer=1 phy=0 settle=14 vts=3200 exp=1200 gain=0x200 af=1 pd=1 init_fifo=0 slots=3/3 pa=0x90/0x91/0x92)",
        "[14.260] live: OV50E40 first frame ready (seq=1 4096x3072 pa=0x90 consumed=0x1 fifo=1 slots=3 exp=1200 gain=0x200 vts=3200 focus=0x200)",
        "[22.500] live: OV50E40 powered down (close, session_frames=240, active=0 dma_held=0)",
    ]) + "\n"
    v58_wave9_dual_session_log = "\n".join([
        # Sanitized real NX789J v58-wave9 COM6 dual-session replay (Camera 1x OV50E40 + Measure/ARKit OV50E40-4K60-2PD)
        "dcam: live: reserved 3-slot contiguous DMA pool (3x15360 KiB, pa0=0x8cc740000 pa1=0x8cd640000 pa2=0x8ce540000, active=0 dma_held=0)",
        "dcam: live: reserved 3-slot RDI1 2PD DMA pool (3x3840 KiB, pa0=0x8cf440000 pa1=0x8cf800000 pa2=0x8cfbc0000)",
        "dcam: live: /dev/redwood-camera ready (major=19, 4-sensor on-demand: s0=OV02F10 1600x1200 s1=OV50E40 4096x3072+DW9784(af=1,ois=1) s2=OV16A1Q 2304x1728 s3=OV50D40 4096x3072, active=0 dma_held=0)",
        "dcam: live: DW9784 VCM+OIS ready (0x72, park_rb=0x0190(dac=200), init_rb=0x0190(dac=200/415 sync=0), ois=still, ois_cal=1, soft-step<=32)",
        "dcam: s3a: SMMU SID 0x1c00 -> bypass SMR[13] CB[82] (old=0/0x300006e pre_sgfsr=0)",
        "dcam: live: OV50E40 (sensor=1) started (4096x3072 bayer=0 phy=2 settle=28 vts=6250 exp=3125 gain=0x300 af=1 pd=1 init_fifo=1 slots=3/3 pa=0x8cc740000/0x8cd640000/0x8ce540000)",
        "dcam: live: OV50E40 RDI1 2PD first frame ready (seq=1 4096x768 pa=0x8cf440000 consumed=0x8cf4400 fifo=1 slots=3 bping=0 bpong=0)",
        "dcam: live: OV50E40 first frame ready (seq=1 4096x3072 pa=0x8cc740000 consumed=0x8cc7400 fifo=1 slots=3 exp=3125 gain=0x300 vts=6250 focus=0xc8)",
        "dcam: s3b: clocks/PLLs/GDSC/MM1 restored (shared rails preserved)",
        "dcam: live: OV50E40 powered down (ioctl-stop, session_frames=162, active=0 dma_held=0)",
        "dcam: live: OV50E40-4K60-2PD (sensor=1) started (4096x3072 bayer=0 phy=2 settle=28 vts=3128 exp=1564 gain=0x300 af=1 pd=1 init_fifo=1 slots=3/3 pa=0x8cc740000/0x8cd640000/0x8ce540000)",
        "dcam: live: OV50E40-4K60-2PD RDI1 2PD first frame ready (seq=155 4096x768 pa=0x8cf440000 consumed=0x8cf4400 fifo=0 slots=3 bping=0 bpong=0)",
        "dcam: live: OV50E40-4K60-2PD first frame ready (seq=1 4096x3072 pa=0x8cc740000 consumed=0x8cc7400 fifo=1 slots=3 exp=1564 gain=0x300 vts=3128 focus=0x1e5)",
        "dcam: s3b: clocks/PLLs/GDSC/MM1 restored (shared rails preserved)",
        "dcam: live: OV50E40-4K60-2PD powered down (ioctl-stop, session_frames=259, active=0 dma_held=0)",
        "summary: 0 smmu faults; smmu_faults=0",
    ]) + "\n"

    pos_res: Dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    for name, txt in (
        ("boot-cold-ready", boot_idle_log),
        ("boot-stream-powerdown", boot_stream_log),
        ("v58-wave9-live-dual-session", v58_wave9_dual_session_log),
    ):
        r = verify_camera_serial_log(txt)
        pos_res[name] = {
            "verdict": r["verdict"],
            "checks_passed": r["checks_passed"],
            "checks_failed": r["checks_failed"],
            "stream_starts": r["stream_starts"],
            "powerdowns": r["powerdowns"],
        }
        total_passed += r["checks_passed"]
        total_failed += r["checks_failed"]
        if r["verdict"] != "PASS":
            all_ok = False

    neg_cases = [
        ("fault-smmu-sf", boot_idle_log + "[15.0] live: SMMU fault detected during stop: sgfsr=0x402 synr1=0x12\n"),
        ("fault-icp-timeout", boot_stream_log + "[16.1] cam3ad: ICP timeout waiting for IPE680 frame\n"),
        ("fault-vfe-overflow", boot_stream_log + "[16.5] live: OV50E40 soft CSID/VFE overflow recovery #1 OK (fifo=0)\n"),
        ("fault-dw9784-i2c", boot_stream_log + "[17.0] live: DW9784 focus move to 540 failed (video kept alive)\n"),
        ("fault-af-12780-serial", boot_stream_log + "[17.2] cameracaptured: fsbp_Autofocus -12780 unexpected pixel format\n"),
        ("fault-powerdown-dma-leak", v58_wave9_dual_session_log + "dcam: live: OV50E40 powered down (ioctl-stop, session_frames=40, active=1 dma_held=2)\n"),
    ]
    neg_res: Dict[str, str] = {}
    for name, txt in neg_cases:
        r = verify_camera_serial_log(txt)
        caught = r["verdict"] == "FAIL"
        neg_res[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": SERIAL_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-serial-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "scenarios": pos_res,
        "negative_guards": neg_res,
    }


def _extract_cam_error_counters(rep: Dict[str, Any]) -> Dict[str, int]:
    """Extract hardware error counters uniformly from verify / series / serial reports."""
    parsed = rep.get("parsed") if isinstance(rep.get("parsed"), dict) else {}
    stats = parsed.get("stats") if isinstance(parsed.get("stats"), dict) else {}
    out: Dict[str, int] = {}
    for k in ("live_err", "pd_err", "live_wdog", "live_ovf", "s3a_sf", "s3a_err", "s3b_err"):
        if k in stats and stats[k] is not None:
            out[k] = int(stats[k])
    if not out and isinstance(rep.get("timeline"), list) and rep["timeline"]:
        last = rep["timeline"][-1]
        if isinstance(last, dict):
            for k in ("live_err", "pd_err"):
                if k in last and last[k] is not None:
                    out[k] = int(last[k])
    return out


def compare_camera_reports(base: Dict[str, Any], cand: Dict[str, Any]) -> Dict[str, Any]:
    """Read-only cross-wave regression comparison for verify / series / serial camera JSONs (`nx789j.cam.diff.v1`)."""
    checks: List[Dict[str, Any]] = []
    blocking: List[str] = []
    improvements: List[str] = []

    def _chk(name: str, ok: bool, detail: str, block_code: Optional[str] = None) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            blocking.append(f"{block_code or name}: {detail}")

    b_ver = str(base.get("verdict") or "FAIL").upper()
    c_ver = str(cand.get("verdict") or "FAIL").upper()
    b_sch = str(base.get("schema") or VERIFY_SCHEMA)
    c_sch = str(cand.get("schema") or VERIFY_SCHEMA)

    # 1. Verdict & check count non-regression
    ver_ok = (c_ver == "PASS")
    if b_ver != "PASS" and c_ver == "PASS":
        improvements.append(f"VERDICT_RECOVERED({b_ver}->PASS)")
    _chk(
        "diff_verdict_not_regressed",
        ver_ok,
        f"base={b_ver} cand={c_ver}",
        block_code="VERDICT_REGRESSED",
    )

    bp = int(base.get("checks_passed") or 0)
    cp = int(cand.get("checks_passed") or 0)
    bf = int(base.get("checks_failed") or 0)
    cf = int(cand.get("checks_failed") or 0)
    cnt_ok = (cf <= bf) and (cf == 0 or c_ver == "PASS") and (bp == 0 or cp >= bp)
    if cp > bp and cf == 0:
        improvements.append(f"CHECKS_EXPANDED({bp}->{cp})")
    _chk(
        "diff_checks_not_dropped",
        cnt_ok,
        f"passed={bp}->{cp} failed={bf}->{cf}",
        block_code="CHECKS_REGRESSED",
    )

    # 2. Zero new HW error counters (live_err, pd_err, live_wdog, live_ovf, s3a_sf, s3a_err, s3b_err)
    b_errs = _extract_cam_error_counters(base)
    c_errs = _extract_cam_error_counters(cand)
    err_growth: List[str] = []
    for k in sorted(set(b_errs.keys()) | set(c_errs.keys())):
        bv = b_errs.get(k, 0)
        cv = c_errs.get(k, 0)
        if cv > bv or (cv > 0 and bv == 0):
            err_growth.append(f"{k}:{bv}->{cv}")
    _chk(
        "diff_zero_new_hw_errors",
        len(err_growth) == 0,
        f"growth={err_growth}" if err_growth else "all HW error counters <= baseline (0 new)",
        block_code="NEW_HW_ERRORS",
    )

    # 3. Zero new crashes & fsbp_Autofocus -12780 errors
    b_parsed = base.get("parsed") if isinstance(base.get("parsed"), dict) else {}
    c_parsed = cand.get("parsed") if isinstance(cand.get("parsed"), dict) else {}
    b_cr = len(b_parsed.get("crashes") or [])
    c_cr = len(c_parsed.get("crashes") or [])
    b_af = int((b_parsed.get("log") or {}).get("af_12780_errors") or 0) if isinstance(b_parsed.get("log"), dict) else 0
    c_af = int((c_parsed.get("log") or {}).get("af_12780_errors") or 0) if isinstance(c_parsed.get("log"), dict) else 0
    # Also inspect serial check failures if comparing serial reports
    c_ser_bad = [
        f for f in (cand.get("failures") or [])
        if any(tok in str(f) for tok in ("serial_zero_panics_and_crashes", "serial_zero_fsbp_autofocus_12780", "serial_zero_smmu_faults"))
    ]
    cr_ok = (c_cr <= b_cr and c_cr == 0) and (c_af <= b_af and c_af == 0) and (len(c_ser_bad) == 0)
    _chk(
        "diff_zero_new_crashes_and_12780",
        cr_ok,
        f"crashes={b_cr}->{c_cr} af_12780={b_af}->{c_af} serial_faults={len(c_ser_bad)}",
        block_code="NEW_CRASH_OR_AF12780",
    )

    # 4. Idle DMA / CamCC leak closure
    c_stats = c_parsed.get("stats") if isinstance(c_parsed.get("stats"), dict) else {}
    c_live_on = c_stats.get("live_on")
    c_dma = int(c_stats.get("dma_held") or 0)
    c_cc_a = int(c_stats.get("camcc_a") or 0)
    c_cc_b = int(c_stats.get("camcc_b") or 0)
    leak_ok = True
    leak_detail = "idle closure nominal"
    if c_live_on == 0 and (c_dma > 0 or c_cc_a > 0 or c_cc_b > 0):
        leak_ok = False
        leak_detail = f"idle leak: dma_held={c_dma} camcc={c_cc_a}/{c_cc_b}"
    elif any("dma_leak" in str(f) or "idle_zero_dma" in str(f) for f in (cand.get("failures") or [])):
        leak_ok = False
        leak_detail = "candidate reported idle DMA/CamCC leak"
    _chk(
        "diff_idle_dma_and_camcc_closure",
        leak_ok,
        leak_detail,
        block_code="IDLE_DMA_CAMCC_LEAK",
    )

    # 5. cam3ad --diag-json NEON / job_pool / SVM cache / OCL / Jetsam / M3 / M4 & resident_threads == 0 non-regression
    b_diag = b_parsed.get("diag_json") if isinstance(b_parsed.get("diag_json"), dict) else {}
    c_diag = c_parsed.get("diag_json") if isinstance(c_parsed.get("diag_json"), dict) else {}
    diag_bad: List[str] = []
    if c_diag.get("present"):
        for flag in ("neon_enabled", "job_pool_supported", "m3_ready", "m4_ready"):
            bv = b_diag.get(flag) if b_diag.get("present") else None
            cv = c_diag.get(flag)
            if cv is False:
                diag_bad.append(f"{flag}:{bv}->{cv}")
            elif bv is False and cv is True:
                improvements.append(f"DIAG_{flag.upper()}_ENABLED")
            elif bv is None and cv is True and not b_diag.get("present"):
                improvements.append(f"DIAG_{flag.upper()}_VERIFIED")
        cthr = c_diag.get("resident_threads")
        bthr = b_diag.get("resident_threads") if b_diag.get("present") else 0
        if cthr is not None and int(cthr) != 0:
            diag_bad.append(f"resident_threads:{bthr}->{cthr}")
        csvm = c_diag.get("svm_cache_bytes")
        if csvm is not None and int(csvm) != 0:
            diag_bad.append(f"svm_cache_bytes={csvm}(>0)")
        cocl = c_diag.get("ocl_kernels")
        if cocl is not None and int(cocl) < 32:
            diag_bad.append(f"ocl_kernels={cocl}(<32)")
        bnk = b_diag.get("neon_kernels") if b_diag.get("present") else None
        cnk = c_diag.get("neon_kernels")
        if isinstance(cnk, int) and c_diag.get("neon_enabled") is True and cnk < 6:
            diag_bad.append(f"neon_kernels={cnk}(<6)")
        elif isinstance(bnk, int) and isinstance(cnk, int):
            if cnk < bnk:
                diag_bad.append(f"neon_kernels:{bnk}->{cnk}")
            elif cnk > bnk:
                improvements.append(f"DIAG_NEON_KERNELS({bnk}->{cnk})")
        if isinstance(cnk, int) and cnk >= 11 and (bnk is None or int(bnk) < 11):
            improvements.append(f"DIAG_WAVE9_NEON_11PLUS({bnk}->{cnk})")
        if isinstance(cnk, int) and cnk >= 16 and (bnk is None or int(bnk) < 16):
            improvements.append(f"DIAG_WAVE10_NEON_16PLUS({bnk}->{cnk})")
        cjsoft = c_diag.get("jetsam_soft_mb")
        cjhard = c_diag.get("jetsam_hard_mb")
        if (cjsoft is not None and int(cjsoft) < 256) or (cjhard is not None and int(cjhard) < 384):
            diag_bad.append(f"jetsam={cjsoft}/{cjhard}MB")
        if c_diag.get("daemon_m3_status_ok") is True:
            c_rss_lim = min(
                int(cjsoft if (cjsoft is not None and int(cjsoft) > 0) else 384) * 1024,
                JETSAM_PEAK_CEILING_KB,
            )
            c_rss = c_diag.get("daemon_cur_rss_kb")
            b_rss = b_diag.get("daemon_cur_rss_kb") if b_diag.get("present") else None
            c_svm_live = c_diag.get("daemon_svm_live_kb")
            c_idle_d = (c_live_on == 0) if c_live_on is not None else False
            c_ping_d = c_parsed.get("ping") if isinstance(c_parsed.get("ping"), dict) else {}
            c_lazy_idle_m3 = bool(
                c_idle_d
                and (c_ping_d.get("sessions") == 0 or c_ping_d.get("sessions") is None)
                and (c_diag.get("daemon_mf_shots") or 0) == 0
            )
            c_eff_rss_lim = min(c_rss_lim, 65536) if c_lazy_idle_m3 else c_rss_lim
            if c_svm_live is not None and ((c_idle_d and int(c_svm_live) > 0) or int(c_svm_live) > 131072):
                diag_bad.append(f"daemon_svm_live_kb={c_svm_live}")
            if c_rss is not None and (int(c_rss) > c_eff_rss_lim if c_lazy_idle_m3 else int(c_rss) >= c_eff_rss_lim):
                diag_bad.append(f"daemon_cur_rss_kb={c_rss}(>={c_eff_rss_lim})")
            elif c_rss is not None and b_rss is not None and int(c_rss) > int(b_rss) + 131072 and not (
                (b_diag.get("daemon_mf_shots") or 0) == 0 and (c_diag.get("daemon_mf_shots") or 0) > 0
            ):
                diag_bad.append(f"daemon_rss_spike:{b_rss}->{c_rss}KB")
            if not c_lazy_idle_m3:
                for cap_k in ("daemon_mfnr_ready", "daemon_hdr_ready", "daemon_udc_ready"):
                    if c_diag.get(cap_k) == 0:
                        diag_bad.append(f"{cap_k}=0")
        if cand.get("stock_so_enforced") is False:
            diag_bad.append("USED_STOCK_SO_BYPASSED")
    elif b_diag.get("present") and c_diag and not c_diag.get("present"):
        diag_bad.append("diag_json_lost")
    _chk(
        "diff_cam3ad_diag_neon_m3_m4_not_regressed",
        len(diag_bad) == 0,
        f"diag_issues={diag_bad}" if diag_bad else (
            f"neon={c_diag.get('neon_enabled')}(k={c_diag.get('neon_kernels')}) job_pool={c_diag.get('job_pool_supported')} "
            f"svm_cache={c_diag.get('svm_cache_bytes')} ocl_k={c_diag.get('ocl_kernels')} "
            f"m3={c_diag.get('m3_ready')} m4={c_diag.get('m4_ready')} threads={c_diag.get('resident_threads')}"
            if c_diag.get("present")
            else "diag_json optional/absent in both"
        ),
        block_code="CAM3AD_DIAG_REGRESSED",
    )

    # 6. Frame / 3A streaming progression & ping health non-regression
    rate_ok = True
    rate_detail = "streaming / 3A progression nominal"
    b_df = base.get("live_frames_delta")
    c_df = cand.get("live_frames_delta")
    if b_df is not None and c_df is not None:
        bi, ci = int(b_df), int(c_df)
        if bi >= 20 and (ci == 0 or ci < int(bi * 0.5)):
            rate_ok = False
            rate_detail = f"series live_frames_delta dropped {bi}->{ci}"
        elif ci > bi:
            improvements.append(f"SERIES_FRAMES_DELTA({bi}->{ci})")
            rate_detail = f"series live_frames_delta={bi}->{ci}"
        else:
            rate_detail = f"series live_frames_delta={bi}->{ci}"
    else:
        b_ping = b_parsed.get("ping") if isinstance(b_parsed.get("ping"), dict) else {}
        c_ping = c_parsed.get("ping") if isinstance(c_parsed.get("ping"), dict) else {}
        c_lazy_idle = (
            c_ping.get("libs") == 1
            and c_ping.get("sessions") == 0
            and (c_ping.get("f3a") or 0) == 0
            and (c_ping.get("fpd") or 0) == 0
            and c_ping.get("awb") == 0
            and c_ping.get("aec") == 0
            and c_ping.get("pdlib") == 0
        )
        lost_caps = [
            k for k in ("libs", "awb", "aec", "pdlib")
            if b_ping.get(k) == 1 and c_ping.get(k) == 0 and (k == "libs" or not c_lazy_idle)
        ]
        if lost_caps:
            rate_ok = False
            rate_detail = f"cam3ad ping capabilities lost: {lost_caps}"
        elif c_ping.get("ok_banner") is False and b_ping.get("ok_banner") is True:
            rate_ok = False
            rate_detail = "cam3ad --ping regressed OK->FAIL"
    _chk(
        "diff_frame_and_3a_rate_not_regressed",
        rate_ok,
        rate_detail,
        block_code="FRAME_OR_3A_REGRESSED",
    )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    overall_pass = (failed == 0)
    return {
        "schema": DIFF_SCHEMA,
        "readonly": True,
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "overall_pass": overall_pass,
        "base_schema": b_sch,
        "cand_schema": c_sch,
        "checks_passed": passed,
        "checks_failed": failed,
        "blocking_reasons": blocking,
        "improvements": improvements,
        "deltas": {
            "verdict": [b_ver, c_ver],
            "checks_passed": [bp, cp, cp - bp],
            "checks_failed": [bf, cf, cf - bf],
            "live_frames_delta": [b_df, c_df] if (b_df is not None or c_df is not None) else None,
        },
        "checks": checks,
        "failures": list(blocking),
    }


def run_offline_diff_suite() -> Dict[str, Any]:
    """Deterministic CI suite testing cross-wave camera diff (2 healthy + 5 negative regression guards)."""
    good_diag = json.dumps({
        "schema": "nx789j.cam3ad.diag.v1",
        "readonly": True,
        "status": 0,
        "arch": "arm64",
        "neon_enabled": True,
        "neon_kernels": 6,
        "max_workers": 4,
        "job_pool_supported": True,
        "resident_threads": 0,
        "svm_cache_bytes": 0,
        "ocl_kernels": 32,
        "m3_ready": True,
        "m4_ready": True,
        "jetsam_soft_mb": 384,
        "jetsam_hard_mb": 512,
    })
    p, s, ps, c, lg, prof = _make_fixture("post-capture")
    base_ok = verify_camera_live(p, s, ps, c, lg, expect_profile=prof, diag_json_text=good_diag)
    base_no_diag = verify_camera_live(p, s, ps, c, lg, expect_profile=prof)

    # Real silicon cross-wave progression: v58-wave6 lazy-idle (legacy ping) -> v58-wave7 live (NEON11 + M3 diag)
    pw7, sw7, psw7, cw7, lw7, profw7 = _make_fixture("v58-wave7-live")
    dw7_str = _make_fixture_diag("v58-wave7-live")
    base_w6_live = verify_camera_live(
        "CAM3AD_PING_OK status=0 libs=1 awb=0 aec=0 pdlib=0 sessions=0 f3a=0 fpd=0\n",
        sw7, psw7, cw7, lw7, expect_profile=profw7,
    )
    cand_w7_live = verify_camera_live(pw7, sw7, psw7, cw7, lw7, expect_profile=profw7, diag_json_text=dw7_str)

    # Real silicon cross-wave progression: v58-wave9 post-preview -> v58-wave16b live (exp_delay=2, USED_STOCK_SO=1)
    pw9, sw9, psw9, cw9, lw9, profw9 = _make_fixture("v58-wave9-live")
    dw9_str = _make_fixture_diag("v58-wave9-live")
    base_w9_live = verify_camera_live(pw9, sw9, psw9, cw9, lw9, expect_profile=profw9, diag_json_text=dw9_str)
    pw16, sw16, psw16, cw16, lw16, profw16 = _make_fixture("v58-wave16b-live")
    dw16_str = _make_fixture_diag("v58-wave16b-live")
    cand_w16b_live = verify_camera_live(pw16, sw16, psw16, cw16, lw16, expect_profile=profw16, diag_json_text=dw16_str)

    pos_cases = [
        ("diff-clean-parity", base_ok, base_ok),
        ("diff-improved-diag", base_no_diag, base_ok),
        ("diff-v58w6-to-v58w7-live", base_w6_live, cand_w7_live),
        ("diff-v58w9-to-v58w16b-live", base_w9_live, cand_w16b_live),
    ]
    pos_res: Dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    for name, b_obj, c_obj in pos_cases:
        d = compare_camera_reports(b_obj, c_obj)
        pos_res[name] = {
            "verdict": d["verdict"],
            "checks_passed": d["checks_passed"],
            "checks_failed": d["checks_failed"],
            "improvements": d["improvements"],
        }
        total_passed += d["checks_passed"]
        total_failed += d["checks_failed"]
        if not d["overall_pass"]:
            all_ok = False

    # 5 Negative Regression Guards (ALL MUST BE CAUGHT!)
    # N1: New HW error counters
    fp_d, fs_d, fps_d, fc_d, fl_d, _ = _make_fixture("fault-dcam")
    cand_hw_err = verify_camera_live(fp_d, fs_d, fps_d, fc_d, fl_d)
    # N2: New crash
    fp_c, fs_c, fps_c, fc_c, fl_c, _ = _make_fixture("fault-crash")
    cand_crash = verify_camera_live(fp_c, fs_c, fps_c, fc_c, fl_c)
    # N3: cam3ad NEON disabled + resident_threads leak
    bad_diag = json.dumps({"status": 0, "neon_enabled": False, "m3_ready": True, "m4_ready": False, "resident_threads": 4})
    cand_diag_bad = verify_camera_live(p, s, ps, c, lg, expect_profile=prof, diag_json_text=bad_diag)
    # N4: Idle DMA/CamCC leak
    pi, si, psi, ci, li, profi = _make_fixture("boot-idle")
    base_idle = verify_camera_live(pi, si, psi, ci, li, expect_profile=profi)
    cand_leak = verify_camera_live(pi, si.replace("dma_held=0", "dma_held=2").replace("camcc=0/0", "camcc=1/0"), psi, ci, li, expect_profile=profi)
    # N5: Series frame stall (black-screen regression)
    s_good = verify_camera_series(
        [_make_series_snapshot(live_on=1, live_frames=100 + 30 * k, s0=100 + 30 * k, f3a=96 + 29 * k) for k in range(5)],
        expect_mode="streaming",
    )
    s_stall = verify_camera_series(
        [_make_series_snapshot(live_on=1, live_frames=100, s0=100, f3a=96) for _ in range(5)],
        expect_mode="streaming",
    )

    dw7_leak = json.dumps(dict(json.loads(dw7_str), daemon_cur_rss_kb=70000))
    cand_w7_rss_leak = verify_camera_live(pw7, sw7, psw7, cw7, lw7, expect_profile=profw7, diag_json_text=dw7_leak)
    cand_w16b_so_bypass = verify_camera_live(
        pw16, sw16, psw16, cw16, lw16.replace("stock_so=1", "stock_so=0").replace("flags=0x68", "flags=0x70"),
        expect_profile=profw16, diag_json_text=dw16_str,
    )

    neg_cases = [
        ("fault-new-hw-err", base_ok, cand_hw_err),
        ("fault-new-crash", base_ok, cand_crash),
        ("fault-diag-neon-thread-leak", base_ok, cand_diag_bad),
        ("fault-idle-dma-leak", base_idle, cand_leak),
        ("fault-series-frame-stall", s_good, s_stall),
        ("fault-v58w7-idle-rss-leak", cand_w7_live, cand_w7_rss_leak),
        ("fault-v58w16b-stock-so-bypass", cand_w16b_live, cand_w16b_so_bypass),
    ]
    neg_res: Dict[str, str] = {}
    for name, b_obj, c_obj in neg_cases:
        d = compare_camera_reports(b_obj, c_obj)
        caught = (not d["overall_pass"]) and (d["verdict"] == "REGRESSED")
        neg_res[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": DIFF_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-diff-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "scenarios": pos_res,
        "negative_guards": neg_res,
    }


def _render_series_timeline_svg(timeline: Sequence[Dict[str, int]]) -> str:
    """Render zero-dependency inline SVG chart of `live_frames` & `cam3ad f3a` progression."""
    if not timeline:
        return ""
    w, h = 740, 220
    pad_l, pad_r, pad_t, pad_b = 56, 26, 22, 42
    pw = w - pad_l - pad_r
    ph = h - pad_t - pad_b
    vmax = max(1, max(max(int(p.get("live_frames", 0)), int(p.get("f3a", 0))) for p in timeline))
    n = len(timeline)

    def _xy(i: int, val: int) -> Tuple[float, float]:
        x = pad_l + (pw * 0.5 if n == 1 else pw * (i / float(n - 1)))
        y = pad_t + ph * (1.0 - max(0.0, min(1.0, val / float(vmax))))
        return x, y

    lines = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="220" role="img" aria-label="Camera live_frames and cam3ad f3a Timeline">',
    ]
    # Gridlines & Y labels
    for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
        gv = int(round(vmax * frac))
        _, gy = _xy(0, gv)
        lines.append(f'<line x1="{pad_l}" y1="{gy:.1f}" x2="{w - pad_r}" y2="{gy:.1f}" stroke="#334155" stroke-width="1"/>')
        lines.append(f'<text x="{pad_l - 8}" y="{gy + 4:.1f}" fill="#94a3b8" font-size="11" text-anchor="end">{gv}</text>')

    lf_pts = [_xy(i, int(p.get("live_frames", 0))) for i, p in enumerate(timeline)]
    f3a_pts = [_xy(i, int(p.get("f3a", 0))) for i, p in enumerate(timeline)]
    if n >= 2:
        lines.append('<polyline points="' + " ".join(f"{x:.1f},{y:.1f}" for x, y in lf_pts) + '" fill="none" stroke="#38bdf8" stroke-width="2.5"/>')
        lines.append('<polyline points="' + " ".join(f"{x:.1f},{y:.1f}" for x, y in f3a_pts) + '" fill="none" stroke="#f59e0b" stroke-width="2" stroke-dasharray="5,3"/>')

    for i, p in enumerate(timeline):
        lx, ly = lf_pts[i]
        fx, fy = f3a_pts[i]
        col = "#22c55e" if int(p.get("live_on", 0)) == 1 else "#a78bfa"
        lines.append(f'<circle cx="{lx:.1f}" cy="{ly:.1f}" r="4.5" fill="{col}" stroke="#0f172a" stroke-width="1.5"/>')
        lines.append(f'<circle cx="{fx:.1f}" cy="{fy:.1f}" r="3.2" fill="#f59e0b"/>')
        lines.append(f'<text x="{lx:.1f}" y="{h - 14}" fill="#94a3b8" font-size="10.5" text-anchor="middle">t{i} (dma={int(p.get("dma_held", 0))})</text>')

    lines.append(f'<text x="{pad_l}" y="13" fill="#38bdf8" font-size="11">― live_frames</text>')
    lines.append(f'<text x="{pad_l + 96}" y="13" fill="#f59e0b" font-size="11">--- cam3ad f3a</text>')
    lines.append(f'<text x="{w - pad_r}" y="13" fill="#94a3b8" font-size="10.5" text-anchor="end">green=streaming · purple=idle</text>')
    lines.append("</svg>")
    return "\n".join(lines)


def _render_check_bar_svg(passed: int, failed: int) -> str:
    """Compact inline SVG pass-rate bar for single-shot / serial / fixture reports."""
    tot = max(1, passed + failed)
    pct = 100.0 * passed / float(tot)
    pw = int(round(6.8 * pct))
    col = "#22c55e" if failed == 0 else "#ef4444"
    return (
        '<svg viewBox="0 0 720 34" width="100%" height="34" role="img" aria-label="Checks Pass Rate">'
        '<rect x="10" y="8" width="680" height="16" rx="8" fill="#0f172a" stroke="#334155"/>'
        f'<rect x="10" y="8" width="{pw}" height="16" rx="8" fill="{col}"/>'
        f'<text x="350" y="20" fill="#f8fafc" font-size="11.5" font-weight="700" text-anchor="middle">'
        f'{passed}/{tot} Checks Passed ({pct:.1f}%)</text></svg>'
    )


def render_report_markdown(res: Dict[str, Any], title: str = "NX789J Camera Live Health Diagnostic Report") -> str:
    """Render concise GFM Markdown diagnostic report for verify / series / serial-log outputs."""
    verdict = str(res.get("verdict") or "UNKNOWN")
    schema = str(res.get("schema") or VERIFY_SCHEMA)
    cp = int(res.get("checks_passed") or 0)
    cf = int(res.get("checks_failed") or 0)
    lines = [
        f"# {title}",
        f"- **Verdict**: **{verdict}** | **Schema**: `{schema}` | **Read-Only**: `{res.get('readonly', True)}` | **Checks**: `{cp} passed / {cf} failed`",
    ]
    if "live_frames_delta" in res:
        lines.append(
            f"- **Time-Series**: `mode={res.get('series_mode')}`, `samples={res.get('sample_count')}`, "
            f"`live_frames={res.get('live_frames_start')} -> {res.get('live_frames_end')} (+{res.get('live_frames_delta')})`"
        )
    if "stages_seen" in res:
        lines.append(
            f"- **COM6 Boot Replay**: `stages={res.get('stages_seen')}`, `live_ready={res.get('live_ready')}`, "
            f"`dma_pool={res.get('dma_pool_reserved')}`, `starts={res.get('stream_starts')}`, `powerdowns={res.get('powerdowns')}`"
        )
    if isinstance(res.get("deltas"), dict):
        dl = res["deltas"]
        imps = res.get("improvements") or []
        lines.append(
            f"- **Cross-Wave Diff**: `verdict={dl.get('verdict')}`, `checks_passed={dl.get('checks_passed')}`, "
            f"`improvements={imps if imps else 'none'}`"
        )
    if res.get("diag_probe_status"):
        lines.append(f"- **cam3ad `--diag-json` Probe**: `{res.get('diag_probe_status')}`")

    parsed_blk = res.get("parsed") if isinstance(res.get("parsed"), dict) else {}
    pg_blk = parsed_blk.get("ping") if isinstance(parsed_blk.get("ping"), dict) else None
    dg_blk = parsed_blk.get("diag_json") if isinstance(parsed_blk.get("diag_json"), dict) else None
    if (pg_blk and pg_blk.get("present")) or (dg_blk and dg_blk.get("present")):
        lines.extend(["", "## cam3ad Extended & `--diag-json` Telemetry", "| Source | Key Telemetry |", "| --- | --- |"])
        if pg_blk and pg_blk.get("present"):
            pg_parts = [
                f"status={pg_blk.get('status')}",
                f"libs={pg_blk.get('libs')}",
                f"3a={pg_blk.get('awb')}/{pg_blk.get('aec')}/{pg_blk.get('pdlib')}",
                f"sessions={pg_blk.get('sessions')}",
                f"f3a={pg_blk.get('f3a')}",
                f"fpd={pg_blk.get('fpd')}",
            ]
            for ek in ("neon", "workers", "job_pool", "m3_ready", "m4_ready", "resident_threads"):
                if pg_blk.get(ek) is not None:
                    pg_parts.append(f"{ek}={pg_blk.get(ek)}")
            lines.append(f"| `cam3ad --ping` | `{' '.join(pg_parts)}` |")
        if dg_blk and dg_blk.get("present"):
            dg_parts = [
                f"schema={dg_blk.get('schema') or 'legacy'}",
                f"arch={dg_blk.get('arch') or '-'}",
                f"neon={dg_blk.get('neon_enabled')}(k={dg_blk.get('neon_kernels')})",
                f"job_pool={dg_blk.get('job_pool_supported')}",
                f"svm_cache={dg_blk.get('svm_cache_bytes')}",
                f"ocl_k={dg_blk.get('ocl_kernels')}",
                f"jetsam={dg_blk.get('jetsam_soft_mb')}/{dg_blk.get('jetsam_hard_mb')}MB",
                f"m3={dg_blk.get('m3_ready')}",
                f"m4={dg_blk.get('m4_ready')}",
                f"resident_threads={dg_blk.get('resident_threads')}",
            ]
            lines.append(f"| `cam3ad --diag-json` | `{' '.join(dg_parts)}` |")
            if dg_blk.get("daemon_m3_status_ok") is True:
                lm3_parts = [
                    f"mfnr={dg_blk.get('daemon_mfnr_ready')}",
                    f"hdr={dg_blk.get('daemon_hdr_ready')}",
                    f"udc={dg_blk.get('daemon_udc_ready')}",
                    f"rss_kb={dg_blk.get('daemon_cur_rss_kb')}",
                    f"svm_live_kb={dg_blk.get('daemon_svm_live_kb')}",
                    f"mf_shots={dg_blk.get('daemon_mf_shots')}",
                ]
                lines.append(f"| `cam3ad live M3` | `{' '.join(lm3_parts)}` |")

    if isinstance(res.get("checks"), list) and res["checks"]:
        lines.extend(["", "## Contract Invariants", "| Check | Result | Detail |", "| --- | :---: | --- |"])
        for c in res["checks"]:
            ok = bool(c.get("pass"))
            lines.append(f"| `{c.get('name')}` | **{'PASS' if ok else 'FAIL'}** | {c.get('detail')} |")

    for sec_key, heading in (("profiles", "Offline Profiles"), ("scenarios", "Offline Scenarios"), ("trend_suites", "Multi-Wave Trend Suites")):
        if isinstance(res.get(sec_key), dict) and res[sec_key]:
            lines.extend(["", f"## {heading}", "| Case | Verdict | Passed / Failed |", "| --- | :---: | :---: |"])
            for k, v in res[sec_key].items():
                lines.append(f"| `{k}` | **{v.get('verdict')}** | {v.get('checks_passed', v.get('wave_count', 0))}/{v.get('checks_failed', v.get('regression_count', 0))} |")

    if isinstance(res.get("rows"), list) and res["rows"]:
        lines.extend([
            "",
            "## Multi-Wave Camera Evolution Table",
            "| Wave | Verdict | Checks (P/F) | HW Err | Crashes | NEON Kernels | RSS (KB) | SVM (KB) | Trend |",
            "| --- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | :---: |",
        ])
        for r in res["rows"]:
            nk = r.get("neon_kernels") if r.get("neon_kernels") is not None else "-"
            rk = r.get("rss_kb") if r.get("rss_kb") is not None else "-"
            sk = r.get("svm_live_kb") if r.get("svm_live_kb") is not None else "-"
            lines.append(
                f"| `{r.get('wave')}` | **{r.get('verdict')}** | {r.get('checks_passed', 0)}/{r.get('checks_failed', 0)} "
                f"| {r.get('hw_errors', 0)} | {r.get('crashes', 0)} | {nk} | {rk} | {sk} | **{r.get('trend_status', '-')}** |"
            )

    if isinstance(res.get("negative_guards"), dict) and res["negative_guards"]:
        lines.extend(["", "## Negative Tamper Guards", "| Guard | Status |", "| --- | :---: |"])
        for k, v in res["negative_guards"].items():
            lines.append(f"| `{k}` | **{v}** |")

    if isinstance(res.get("warnings"), list) and res["warnings"]:
        lines.extend(["", "## Warnings"])
        for w in res["warnings"]:
            lines.append(f"- `{w}`")

    if isinstance(res.get("failures"), list) and res["failures"]:
        lines.extend(["", "## Failures"])
        for f in res["failures"]:
            lines.append(f"- `{f}`")
    return "\n".join(lines) + "\n"


def render_report_html(res: Dict[str, Any], title: str = "NX789J Camera Live Health Diagnostic Report") -> str:
    """Render zero-CDN single-file offline HTML5 camera diagnostic report (strict html.escape, pure LF)."""
    esc = lambda v: html.escape(str(v), quote=True)
    verdict = str(res.get("verdict") or "UNKNOWN")
    schema = str(res.get("schema") or VERIFY_SCHEMA)
    cp = int(res.get("checks_passed") or 0)
    cf = int(res.get("checks_failed") or 0)
    b_cls = "badge-pass" if verdict == "PASS" else "badge-fail"

    viz_html = ""
    if isinstance(res.get("rows"), list) and res["rows"]:
        viz_html = '<section class="card"><h2>Multi-Wave Camera Evolution (Checks Passed &amp; NEON Kernels)</h2>' + _render_cam_trend_svg(res["rows"]) + "</section>"
    elif isinstance(res.get("timeline"), list) and res["timeline"]:
        viz_html = '<section class="card"><h2>Time-Series Progression (live_frames &amp; cam3ad f3a)</h2>' + _render_series_timeline_svg(res["timeline"]) + "</section>"
    else:
        viz_html = '<section class="card"><h2>Contract Verification Summary</h2>' + _render_check_bar_svg(cp, cf) + "</section>"

    sections: List[str] = []
    parsed_blk = res.get("parsed") if isinstance(res.get("parsed"), dict) else {}
    pg_blk = parsed_blk.get("ping") if isinstance(parsed_blk.get("ping"), dict) else None
    dg_blk = parsed_blk.get("diag_json") if isinstance(parsed_blk.get("diag_json"), dict) else None
    if (pg_blk and pg_blk.get("present")) or (dg_blk and dg_blk.get("present")):
        t_rows: List[str] = []
        if pg_blk and pg_blk.get("present"):
            pg_kv = [
                f"status={pg_blk.get('status')}",
                f"libs={pg_blk.get('libs')}",
                f"awb/aec/pd={pg_blk.get('awb')}/{pg_blk.get('aec')}/{pg_blk.get('pdlib')}",
                f"sessions={pg_blk.get('sessions')}",
                f"f3a={pg_blk.get('f3a')}",
                f"fpd={pg_blk.get('fpd')}",
            ]
            for ek in ("neon", "workers", "job_pool", "m3_ready", "m4_ready", "resident_threads"):
                if pg_blk.get(ek) is not None:
                    pg_kv.append(f"{ek}={pg_blk.get(ek)}")
            t_rows.append(f"<tr><td><code>cam3ad --ping</code></td><td><code>{esc(' '.join(pg_kv))}</code></td></tr>")
        if dg_blk and dg_blk.get("present"):
            dg_kv = [
                f"schema={dg_blk.get('schema') or 'legacy'}",
                f"arch={dg_blk.get('arch') or '-'}",
                f"neon={dg_blk.get('neon_enabled')}(k={dg_blk.get('neon_kernels')})",
                f"job_pool={dg_blk.get('job_pool_supported')}",
                f"svm_cache={dg_blk.get('svm_cache_bytes')}",
                f"ocl_k={dg_blk.get('ocl_kernels')}",
                f"jetsam={dg_blk.get('jetsam_soft_mb')}/{dg_blk.get('jetsam_hard_mb')}MB",
                f"m3={dg_blk.get('m3_ready')}",
                f"m4={dg_blk.get('m4_ready')}",
                f"resident_threads={dg_blk.get('resident_threads')}",
            ]
            t_rows.append(f"<tr><td><code>cam3ad --diag-json</code></td><td><code>{esc(' '.join(dg_kv))}</code></td></tr>")
            if dg_blk.get("daemon_m3_status_ok") is True:
                lm3_kv = [
                    f"mfnr={dg_blk.get('daemon_mfnr_ready')}",
                    f"hdr={dg_blk.get('daemon_hdr_ready')}",
                    f"udc={dg_blk.get('daemon_udc_ready')}",
                    f"rss_kb={dg_blk.get('daemon_cur_rss_kb')}",
                    f"svm_live_kb={dg_blk.get('daemon_svm_live_kb')}",
                    f"mf_shots={dg_blk.get('daemon_mf_shots')}",
                ]
                t_rows.append(f"<tr><td><code>cam3ad live M3</code></td><td><code>{esc(' '.join(lm3_kv))}</code></td></tr>")
        if res.get("diag_probe_status"):
            t_rows.append(f"<tr><td><code>diag_probe_status</code></td><td><code>{esc(res.get('diag_probe_status'))}</code></td></tr>")
        sections.append(
            "<section class='card'><h2>cam3ad Extended &amp; --diag-json Telemetry</h2><div class='tbl-wrap'><table>"
            "<thead><tr><th>Telemetry Source</th><th>Parsed Fields</th></tr></thead>"
            "<tbody>" + "\n".join(t_rows) + "</tbody></table></div></section>"
        )

    if isinstance(res.get("checks"), list) and res["checks"]:
        rows = []
        for c in res["checks"]:
            ok = bool(c.get("pass"))
            rows.append(
                f"<tr><td><code>{esc(c.get('name', ''))}</code></td>"
                f"<td><span class='pill {'pill-ok' if ok else 'pill-fail'}'>{'PASS' if ok else 'FAIL'}</span></td>"
                f"<td>{esc(c.get('detail', ''))}</td></tr>"
            )
        sections.append(
            "<section class='card'><h2>Contract Invariants</h2><div class='tbl-wrap'><table>"
            "<thead><tr><th>Invariant</th><th>Result</th><th>Detail</th></tr></thead>"
            "<tbody>" + "\n".join(rows) + "</tbody></table></div></section>"
        )

    for sec_key, heading in (("profiles", "Offline Profiles"), ("scenarios", "Offline Scenarios"), ("trend_suites", "Multi-Wave Trend Suites")):
        if isinstance(res.get(sec_key), dict) and res[sec_key]:
            rows = []
            for k, v in res[sec_key].items():
                ok = v.get("verdict") == "PASS"
                rows.append(
                    f"<tr><td><code>{esc(k)}</code></td>"
                    f"<td><span class='pill {'pill-ok' if ok else 'pill-fail'}'>{esc(v.get('verdict', ''))}</span></td>"
                    f"<td>{esc(v.get('checks_passed', v.get('wave_count', 0)))} / {esc(v.get('checks_failed', v.get('regression_count', 0)))}</td></tr>"
                )
            sections.append(
                f"<section class='card'><h2>{esc(heading)}</h2><div class='tbl-wrap'><table>"
                "<thead><tr><th>Case</th><th>Verdict</th><th>Passed / Failed</th></tr></thead>"
                "<tbody>" + "\n".join(rows) + "</tbody></table></div></section>"
            )

    if isinstance(res.get("rows"), list) and res["rows"]:
        t_rows_html = []
        for r in res["rows"]:
            rok = str(r.get("verdict") or "").upper() == "PASS" and str(r.get("trend_status") or "") not in ("REGRESSED", "FAIL")
            nk = "-" if r.get("neon_kernels") is None else str(r.get("neon_kernels"))
            rk = "-" if r.get("rss_kb") is None else str(r.get("rss_kb"))
            sk = "-" if r.get("svm_live_kb") is None else str(r.get("svm_live_kb"))
            t_rows_html.append(
                f"<tr><td><code>{esc(r.get('wave', ''))}</code></td>"
                f"<td><span class='pill {'pill-ok' if rok else 'pill-fail'}'>{esc(r.get('verdict', ''))}</span></td>"
                f"<td>{int(r.get('checks_passed') or 0)} / {int(r.get('checks_failed') or 0)}</td>"
                f"<td>{int(r.get('hw_errors') or 0)}</td><td>{int(r.get('crashes') or 0)}</td>"
                f"<td>{esc(nk)}</td><td>{esc(rk)}</td><td>{esc(sk)}</td>"
                f"<td><span class='pill {'pill-ok' if rok else 'pill-fail'}'>{esc(r.get('trend_status', ''))}</span></td></tr>"
            )
        sections.append(
            "<section class='card'><h2>Multi-Wave Camera Evolution Table</h2><div class='tbl-wrap'><table>"
            "<thead><tr><th>Wave</th><th>Verdict</th><th>Checks (P/F)</th><th>HW Err</th><th>Crashes</th><th>NEON</th><th>RSS (KB)</th><th>SVM (KB)</th><th>Trend</th></tr></thead>"
            "<tbody>" + "\n".join(t_rows_html) + "</tbody></table></div></section>"
        )

    if isinstance(res.get("negative_guards"), dict) and res["negative_guards"]:
        rows = []
        for k, v in res["negative_guards"].items():
            ok = v == "CAUGHT"
            rows.append(
                f"<tr><td><code>{esc(k)}</code></td>"
                f"<td><span class='pill {'pill-ok' if ok else 'pill-fail'}'>{esc(v)}</span></td></tr>"
            )
        sections.append(
            "<section class='card'><h2>Negative Fault &amp; Tamper Guards</h2><div class='tbl-wrap'><table>"
            "<thead><tr><th>Guard</th><th>Status</th></tr></thead>"
            "<tbody>" + "\n".join(rows) + "</tbody></table></div></section>"
        )

    if isinstance(res.get("improvements"), list) and res["improvements"]:
        items = "".join(f"<li><code>{esc(x)}</code></li>" for x in res["improvements"])
        sections.append(f"<section class='card'><h2>Improvements</h2><ul>{items}</ul></section>")

    sp_blk = parsed_blk.get("stock_parity") if isinstance(parsed_blk.get("stock_parity"), dict) else None
    if sp_blk:
        sp_kv = [
            f"exp_delay={sp_blk.get('exp_delay')}/{sp_blk.get('expected_exp_delay')}",
            f"ois_mode={sp_blk.get('ois_mode')}{'[FLAGGED]' if sp_blk.get('ois_flagged') else ''}",
            f"USED_STOCK_SO_enforced={sp_blk.get('used_stock_so_enforced')}",
            f"m3_events={sp_blk.get('m3_mf_events', 0)}",
            f"bypass={sp_blk.get('stock_so_bypass_events', 0)}",
            f"jetsam_cap={sp_blk.get('jetsam_ceiling_mb', JETSAM_PEAK_CEILING_MB)}MiB",
        ]
        sections.append(
            "<section class='card'><h2>Stock-Parity Telemetry (Iron Laws 1–4)</h2>"
            f"<p><code>{esc(' '.join(sp_kv))}</code></p></section>"
        )

    if isinstance(res.get("warnings"), list) and res["warnings"]:
        w_items = "".join(f"<li><code>{esc(w)}</code></li>" for w in res["warnings"])
        sections.append(f"<section class='card'><h2>Warnings</h2><ul>{w_items}</ul></section>")

    if isinstance(res.get("failures"), list) and res["failures"]:
        items = "".join(f"<li><code>{esc(f)}</code></li>" for f in res["failures"])
        sections.append(f"<section class='card'><h2>Blocking Failures</h2><ul>{items}</ul></section>")

    css = (
        "body{margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1080px;margin:0 auto;}header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px;}"
        "h1{margin:0;font-size:1.45rem;color:#f8fafc;}h2{margin:0 0 10px 0;font-size:1.02rem;color:#38bdf8;}"
        ".badge-pass{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".badge-fail{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px;}"
        ".kpi{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:12px;}.kpi-lbl{font-size:0.74rem;color:#94a3b8;text-transform:uppercase;}"
        ".kpi-val{font-size:1.25rem;font-weight:700;margin-top:4px;color:#f8fafc;}.card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px;}"
        ".tbl-wrap{overflow-x:auto;}table{width:100%;border-collapse:collapse;font-size:0.84rem;}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #334155;}"
        "th{color:#94a3b8;background:#162033;}code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:0.82em;color:#cbd5e1;}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.74rem;font-weight:700;}"
        ".pill-ok{background:#14532d;color:#86efac;}.pill-fail{background:#7f1d1d;color:#fecaca;}footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:18px;}"
    )

    mode_lbl = res.get("series_mode") or res.get("profile") or res.get("mode") or "serial-log"
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{esc(title)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{esc(title)}</h1><div>Schema: <code>{esc(schema)}</code> | Mode: <code>{esc(mode_lbl)}</code> | Read-Only: <code>{esc(res.get('readonly', True))}</code></div></div>"
        f"<div class=\"{b_cls}\">{esc(verdict)}</div></header>\n"
        "<div class=\"kpis\">"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Verdict</div><div class=\"kpi-val\">{esc(verdict)}</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Checks Passed</div><div class=\"kpi-val\">{cp}</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Checks Failed</div><div class=\"kpi-val\">{cf}</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Safety Mode</div><div class=\"kpi-val\">{'READ-ONLY' if res.get('readonly', True) else 'MUTATING'}</div></div>"
        "</div>\n"
        + viz_html + "\n"
        + "\n".join(sections) + "\n"
        + "<footer>Generated offline by scripts/cam_eval/verify_cam_live.py (zero external assets).</footer>\n"
        + "</div></body>\n</html>\n"
    )


def _find_hot_py(explicit: Optional[str]) -> pathlib.Path:
    if explicit:
        p = pathlib.Path(explicit)
        if p.is_file():
            return p
        raise FileNotFoundError(f"Specified hot.py not found: {explicit}")
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    for cand in (
        repo_root / "scripts" / "host" / "hot.py",
        repo_root / "scripts" / "hot.py",
        repo_root / "tools" / "hot.py",
        pathlib.Path("hot.py"),
    ):
        if cand.is_file():
            return cand
    raise FileNotFoundError("hot.py not found; pass --hot-py PATH or use --stdin / --bundle-file")


def _strip_hot_exit_marker(text: str) -> str:
    """Strip trailing `[exit=<rc>]` diagnostic line appended by `scripts/host/hot.py run`."""
    lines = text.splitlines()
    while lines and re.match(r"^\[exit=-?\d+\]\s*$", lines[-1].strip()):
        lines.pop()
    return ("\n".join(lines) + "\n") if lines else ""


def _is_transient_serial_error(rc: int, stdout: str, stderr: str, timed_out: bool) -> bool:
    """Return True ONLY for transient COM7 serial-busy/timeout/transport errors (never real contract FAILs)."""
    if timed_out:
        return True
    if rc == 0 and stdout.strip():
        return False
    blob = ((stderr or "") + "\n" + (stdout or "")).lower()
    if not blob.strip() and rc != 0:
        return True
    transient_tokens = (
        "access is denied",
        "permissionerror",
        "serialexception",
        "clearcommerror",
        "timed out",
        "timeout",
        "hotr",
        "crc",
        "busy",
        "disconnected",
        "broken pipe",
        "in use",
        "device not ready",
    )
    return any(tok in blob for tok in transient_tokens)


def _run_readonly_com7_cmd(
    hot_py: pathlib.Path,
    port: str,
    cmd: str,
    timeout_s: int,
    retries: int = 0,
    retry_delay_ms: int = 120,
    retry_counter: Optional[List[int]] = None,
) -> str:
    """Execute a strictly read-only shell command via `hot.py --port PORT run /var/jb/usr/bin/sh -c CMD`."""
    assert_readonly_command(cmd)
    max_r = max(0, min(3, int(retries)))
    last_combined = ""
    for attempt in range(1, max_r + 2):
        timed_out = False
        rc = 0
        raw_out = ""
        raw_err = ""
        try:
            proc = subprocess.run(
                [sys.executable, str(hot_py), "--port", port, "run", "/var/jb/usr/bin/sh", "-c", cmd],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            rc = proc.returncode
            raw_out = proc.stdout or ""
            raw_err = proc.stderr or ""
        except subprocess.TimeoutExpired:
            timed_out = True
            rc = 124
            raw_err = f"com7_timeout(>{timeout_s}s) on {port}"

        out = _strip_hot_exit_marker(raw_out)
        err = raw_err.strip()
        last_combined = out + (err + "\n" if err else "")
        if attempt <= max_r and _is_transient_serial_error(rc, out, raw_err, timed_out):
            if retry_counter is not None:
                retry_counter[0] += 1
            if retry_delay_ms > 0:
                time.sleep(min(0.6, (retry_delay_ms * attempt) / 1000.0))
            continue
        return last_combined
    return last_combined


def _run_readonly_com7_ps(
    hot_py: pathlib.Path,
    port: str,
    timeout_s: int,
    retries: int = 0,
    retry_counter: Optional[List[int]] = None,
) -> str:
    """Read process list via `READONLY_PS_CMD`, falling back to native `hot.py ps` (OP_PS) if empty."""
    out = _run_readonly_com7_cmd(hot_py, port, READONLY_PS_CMD, timeout_s, retries=retries, retry_counter=retry_counter)
    parsed = parse_ps_output(out)
    if parsed["cam3ad_alive"] or parsed["cameracaptured_alive"]:
        return out
    max_r = max(0, min(3, int(retries)))
    native = ""
    for attempt in range(1, max_r + 2):
        timed_out = False
        rc = 0
        raw_out = ""
        raw_err = ""
        try:
            proc = subprocess.run(
                [sys.executable, str(hot_py), "--port", port, "ps"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            rc = proc.returncode
            raw_out = proc.stdout or ""
            raw_err = proc.stderr or ""
        except subprocess.TimeoutExpired:
            timed_out = True
            rc = 124
        native = _strip_hot_exit_marker(raw_out)
        if attempt <= max_r and _is_transient_serial_error(rc, native, raw_err, timed_out):
            if retry_counter is not None:
                retry_counter[0] += 1
            time.sleep(min(0.6, (120 * attempt) / 1000.0))
            continue
        break
    return native if native.strip() else out


def _resolve_adaptive_diag_json(
    hot_py: pathlib.Path,
    port: str,
    timeout_s: int,
    ping_parsed: Dict[str, Any],
    probe_diag_json: Optional[bool],
    retries: int = 0,
    retry_counter: Optional[List[int]] = None,
) -> Tuple[str, str]:
    """Safely probe `cam3ad --diag-json` without invoking unsupported legacy binaries.

    - `probe_diag_json is False`: disabled explicitly -> `("", "disabled")`.
    - `probe_diag_json is True`: strict forced probe (fails if invalid/missing).
    - `probe_diag_json is None` (default): gentle adaptive probe — only runs `cam3ad --diag-json`
      when `--ping` advertises Wave 8+ extended keys (`job_pool` / `m3_ready`), preventing any
      risk of launching an older `cam3ad` binary that does not recognize `--diag-json`.
    """
    if probe_diag_json is False:
        return "", "disabled"
    strict = (probe_diag_json is True)
    supports_diag_flag = (
        ping_parsed.get("job_pool") is not None
        or ping_parsed.get("m3_ready") is not None
        or ping_parsed.get("resident_threads") is not None
    )
    if not strict and not supports_diag_flag:
        return "", "unsupported_skipped"

    raw_diag = _run_readonly_com7_cmd(
        hot_py, port, READONLY_DIAG_JSON_CMD, timeout_s, retries=retries, retry_counter=retry_counter
    )
    parsed_d = parse_cam3ad_diag_json(raw_diag)
    if parsed_d["valid_json"]:
        return raw_diag, "ok"
    if not strict:
        # If output contained '{' it was malformed JSON (surface it); otherwise legacy/empty -> gently skip
        if "{" in raw_diag:
            return raw_diag, "malformed_json"
        return "", "unsupported_skipped"
    return (raw_diag if raw_diag.strip() else "{invalid_empty_diag_json}"), "required_missing"


def run_com7_live(
    port: str,
    hot_py_arg: Optional[str],
    expect_profile: str,
    timeout_s: int,
    probe_diag_json: Optional[bool] = None,
    retries: int = 0,
) -> Dict[str, Any]:
    """Read-only live capture over COM7 for Coordinator's post-flash harness."""
    hot_py = _find_hot_py(hot_py_arg)
    retry_ctr = [0]
    ping_out = _run_readonly_com7_cmd(hot_py, port, READONLY_PING_CMD, timeout_s, retries=retries, retry_counter=retry_ctr)
    stats_out = _run_readonly_com7_cmd(hot_py, port, READONLY_STATS_CMD, timeout_s, retries=retries, retry_counter=retry_ctr)
    ps_out = _run_readonly_com7_ps(hot_py, port, timeout_s, retries=retries, retry_counter=retry_ctr)
    crash_out = _run_readonly_com7_cmd(hot_py, port, READONLY_CRASH_CMD, timeout_s, retries=retries, retry_counter=retry_ctr)
    log_out = _run_readonly_com7_cmd(hot_py, port, READONLY_LOG_CMD, timeout_s, retries=retries, retry_counter=retry_ctr)
    ping_parsed = parse_cam3ad_ping(ping_out)
    diag_out, diag_probe_status = _resolve_adaptive_diag_json(
        hot_py=hot_py,
        port=port,
        timeout_s=timeout_s,
        ping_parsed=ping_parsed,
        probe_diag_json=probe_diag_json,
        retries=retries,
        retry_counter=retry_ctr,
    )
    res = verify_camera_live(
        ping_text=ping_out,
        stats_text=stats_out,
        ps_text=ps_out,
        crash_text=crash_out,
        log_text=log_out,
        expect_profile=expect_profile,
        require_ps=True,
        diag_json_text=diag_out,
    )
    res["diag_probe_status"] = diag_probe_status
    res["com7_retries_used"] = retry_ctr[0]
    return res


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def export_cam_bundle(
    res: Dict[str, Any],
    bundle_dir: pathlib.Path,
    title: str = "NX789J Camera Live Health Diagnostic Report",
) -> Dict[str, Any]:
    """Export self-contained tamper-evident pure-LF camera bundle (`nx789j.cam.bundle.v1` + `SHA256SUMS.txt`)."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    res_json_txt = json.dumps(res, indent=2, ensure_ascii=False) + "\n"
    (bundle_dir / "cam_verdict.json").write_text(res_json_txt, encoding="utf-8", newline="\n")
    (bundle_dir / "cam_report.md").write_text(
        render_report_markdown(res, title=title), encoding="utf-8", newline="\n"
    )
    (bundle_dir / "cam_report.html").write_text(
        render_report_html(res, title=title), encoding="utf-8", newline="\n"
    )
    if str(res.get("schema") or "") == TREND_SCHEMA:
        (bundle_dir / "cam_trend.json").write_text(res_json_txt, encoding="utf-8", newline="\n")
        (bundle_dir / "cam_trend.csv").write_text(
            format_camera_trend_csv(res), encoding="utf-8", newline="\n"
        )

    artifacts: List[Dict[str, Any]] = []
    for fp in sorted(bundle_dir.rglob("*")):
        if not fp.is_file() or fp.name in ("bundle_manifest.json", "SHA256SUMS.txt"):
            continue
        raw = fp.read_bytes()
        rel = fp.relative_to(bundle_dir).as_posix()
        artifacts.append({"path": rel, "bytes": len(raw), "sha256": _sha256_bytes(raw)})

    overall_ok = bool(res.get("overall_pass")) if "overall_pass" in res else (str(res.get("verdict") or "").upper() == "PASS")
    manifest: Dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "readonly": True,
        "source_schema": str(res.get("schema") or VERIFY_SCHEMA),
        "verdict": "PASS" if overall_ok else "FAIL",
        "overall_pass": overall_ok,
        "checks_passed": int(res.get("checks_passed") or 0),
        "checks_failed": int(res.get("checks_failed") or 0),
        "artifact_count": len(artifacts) + 1,
        "artifacts": artifacts,
    }
    man_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    (bundle_dir / "bundle_manifest.json").write_bytes(man_bytes)

    sum_entries = sorted(
        [(a["path"], a["sha256"]) for a in artifacts] + [("bundle_manifest.json", _sha256_bytes(man_bytes))],
        key=lambda x: x[0],
    )
    (bundle_dir / "SHA256SUMS.txt").write_text(
        "".join(f"{h}  {p}\n" for p, h in sum_entries), encoding="utf-8", newline="\n"
    )
    return manifest


def verify_cam_bundle(
    bundle_dir: pathlib.Path,
    require_pass: bool = False,
) -> Dict[str, Any]:
    """Strictly read-only 7-check integrity/SHA256/pure-LF/zero-CDN/zero-script audit (`nx789j.cam.bundle_verify.v1`)."""
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    req_core = ["cam_verdict.json", "cam_report.md", "cam_report.html", "bundle_manifest.json", "SHA256SUMS.txt"]
    man: Dict[str, Any] = {}
    man_ok = False
    missing_core: List[str] = []
    if bundle_dir.is_dir():
        mp = bundle_dir / "bundle_manifest.json"
        if mp.is_file():
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                man_ok = (
                    isinstance(man, dict)
                    and man.get("schema") == BUNDLE_SCHEMA
                    and man.get("readonly") is True
                    and isinstance(man.get("artifacts"), list)
                )
            except Exception:
                man_ok = False
        if man_ok and man.get("source_schema") == TREND_SCHEMA:
            req_core.extend(["cam_trend.json", "cam_trend.csv"])
        missing_core = [f for f in req_core if not (bundle_dir / f).is_file()]
    _chk(
        "bundle_dir_and_manifest_valid",
        bundle_dir.is_dir() and man_ok and len(missing_core) == 0,
        f"manifest_ok={man_ok} missing_core={missing_core}",
    )

    sums_errs: List[str] = []
    listed: set = set()
    sp = bundle_dir / "SHA256SUMS.txt"
    if bundle_dir.is_dir() and sp.is_file():
        lines = [ln for ln in sp.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        if not lines:
            sums_errs.append("EMPTY_SHA256SUMS")
        for ln in lines:
            parts = ln.split("  ", 1)
            if len(parts) != 2:
                sums_errs.append(f"MALFORMED:{ln[:40]}")
                continue
            exp_h, rel = parts[0].strip().lower(), parts[1].strip()
            listed.add(rel)
            fp = bundle_dir / rel
            if not fp.is_file():
                sums_errs.append(f"MISSING:{rel}")
            elif _sha256_bytes(fp.read_bytes()) != exp_h:
                sums_errs.append(f"SHA256_MISMATCH:{rel}")
    else:
        sums_errs.append("MISSING_SHA256SUMS")
    man_errs: List[str] = []
    if man_ok and bundle_dir.is_dir():
        for art in man.get("artifacts", []):
            rel = str(art.get("path") or "")
            fp = bundle_dir / rel
            if not fp.is_file():
                man_errs.append(f"MISSING:{rel}")
            else:
                raw = fp.read_bytes()
                if len(raw) != int(art.get("bytes") or -1) or _sha256_bytes(raw) != str(art.get("sha256") or ""):
                    man_errs.append(f"MISMATCH:{rel}")
    _chk(
        "sha256sums_and_manifest_verified",
        len(sums_errs) == 0 and len(man_errs) == 0,
        f"sums_errs={sums_errs[:4]} man_errs={man_errs[:4]}",
    )

    untracked: List[str] = []
    if bundle_dir.is_dir() and sp.is_file():
        for fp in sorted(bundle_dir.rglob("*")):
            if not fp.is_file() or fp.name == "SHA256SUMS.txt":
                continue
            rel = fp.relative_to(bundle_dir).as_posix()
            if rel not in listed:
                untracked.append(rel)
    _chk("no_untracked_files_in_bundle", bundle_dir.is_dir() and sp.is_file() and len(untracked) == 0, f"untracked={untracked[:5]}")

    cr_files: List[str] = []
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and fp.suffix.lower() in (".json", ".md", ".html", ".txt", ".csv") and b"\r" in fp.read_bytes():
                cr_files.append(fp.relative_to(bundle_dir).as_posix())
    _chk("pure_lf_all_text_artifacts", bundle_dir.is_dir() and len(cr_files) == 0, f"cr_files={cr_files[:5]}")

    html_issues: List[str] = []
    hp = bundle_dir / "cam_report.html"
    if hp.is_file():
        ht = hp.read_text(encoding="utf-8", errors="replace")
        low = ht.lower()
        if not ht.startswith("<!DOCTYPE html>"):
            html_issues.append("missing_doctype")
        if "http://" in low or "https://" in low:
            html_issues.append("external_url")
        if "<script" in low:
            html_issues.append("script_tag")
    else:
        html_issues.append("missing_html")
    _chk("html_zero_external_urls_and_scripts", len(html_issues) == 0, f"issues={html_issues}")

    v_ok = False
    v_det = "missing"
    vp = bundle_dir / "cam_verdict.json"
    if vp.is_file():
        try:
            vo = json.loads(vp.read_text(encoding="utf-8"))
            v_ok = isinstance(vo, dict) and str(vo.get("schema") or "").startswith("nx789j.cam.") and vo.get("readonly") is True
            v_det = f"schema={vo.get('schema')} readonly={vo.get('readonly')}"
        except Exception as exc:
            v_det = f"invalid_json:{exc}"
    _chk("verdict_json_valid_and_readonly", v_ok, v_det)

    gate_ok = (bool(man.get("overall_pass")) if require_pass else True) if man_ok else False
    _chk("bundle_verdict_gate", gate_ok, f"require_pass={require_pass} manifest_overall_pass={man.get('overall_pass')}")

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "readonly": True,
        "bundle_dir": str(bundle_dir),
        "verdict": "PASS" if failed == 0 else "FAIL",
        "overall_pass": failed == 0,
        "checks_passed": passed,
        "checks_failed": failed,
        "failures": failures,
        "checks": checks,
    }


def run_offline_bundle_suite() -> Dict[str, Any]:
    """Deterministic CI suite exercising signed bundle export, 7-check verify & 5 anti-tamper guards."""
    scenarios: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    total_passed = 0
    total_failed = 0
    all_ok = True

    with tempfile.TemporaryDirectory(prefix="vcl_bundle_ci_") as td:
        tdp = pathlib.Path(td)

        # Positive 1: Export & verify offline `all` bundle
        b1 = tdp / "b_all"
        export_cam_bundle(run_offline_suite("all"), b1)
        v1 = verify_cam_bundle(b1, require_pass=True)
        scenarios["export-and-verify-all"] = {
            "verdict": v1["verdict"],
            "checks_passed": v1["checks_passed"],
            "checks_failed": v1["checks_failed"],
        }
        total_passed += v1["checks_passed"]
        total_failed += v1["checks_failed"]
        if not v1["overall_pass"]:
            all_ok = False

        # Positive 2: Export & verify Wave 10 diag-json (neon_kernels=16) post-capture bundle
        p, s, ps, cr, lg, prof = _make_fixture("post-capture")
        w10_diag = json.dumps({
            "schema": "nx789j.cam3ad.diag.v1", "readonly": True, "status": 0, "arch": "arm64",
            "neon_enabled": True, "neon_kernels": 16, "max_workers": 4, "job_pool_supported": True,
            "resident_threads": 0, "svm_cache_bytes": 0, "ocl_kernels": 32,
            "m3_ready": True, "m4_ready": True, "jetsam_soft_mb": 384, "jetsam_hard_mb": 512,
            "daemon_m3_status_ok": True, "daemon_mfnr_ready": 1, "daemon_hdr_ready": 1, "daemon_udc_ready": 1,
            "daemon_cur_rss_kb": 182000, "daemon_svm_live_kb": 0, "daemon_mf_shots": 12,
        })
        res_w10 = verify_camera_live(p, s, ps, cr, lg, expect_profile=prof, diag_json_text=w10_diag)
        b2 = tdp / "b_w10"
        export_cam_bundle(res_w10, b2)
        v2 = verify_cam_bundle(b2, require_pass=True)
        scenarios["export-and-verify-wave10-diag"] = {
            "verdict": v2["verdict"],
            "checks_passed": v2["checks_passed"],
            "checks_failed": v2["checks_failed"],
        }
        total_passed += v2["checks_passed"]
        total_failed += v2["checks_failed"]
        if not v2["overall_pass"]:
            all_ok = False

        # Positive 3: Export & verify multi-wave camera trend signed bundle (incl. cam_trend.json + cam_trend.csv)
        b3 = tdp / "b_trend"
        export_cam_bundle(run_offline_trend_suite(), b3)
        v3 = verify_cam_bundle(b3, require_pass=True)
        scenarios["export-and-verify-trend-bundle"] = {
            "verdict": v3["verdict"],
            "checks_passed": v3["checks_passed"],
            "checks_failed": v3["checks_failed"],
        }
        total_passed += v3["checks_passed"]
        total_failed += v3["checks_failed"]
        if not v3["overall_pass"]:
            all_ok = False

        # 6 Negative anti-tamper guards (ALL MUST BE CAUGHT)
        orig_md = (b1 / "cam_report.md").read_bytes()
        orig_html = (b1 / "cam_report.html").read_bytes()

        # N1: 1-byte SHA256 tamper
        (b1 / "cam_report.md").write_bytes(orig_md + b"!")
        c1 = not verify_cam_bundle(b1)["overall_pass"]
        (b1 / "cam_report.md").write_bytes(orig_md)
        neg_guards["tamper_1byte_sha256"] = "CAUGHT" if c1 else "MISSED"

        # N2: Untracked rogue file
        rg = b1 / "rogue.tmp"
        rg.write_text("rogue\n", encoding="utf-8")
        c2 = not verify_cam_bundle(b1)["overall_pass"]
        rg.unlink()
        neg_guards["tamper_rogue_untracked_file"] = "CAUGHT" if c2 else "MISSED"

        # N3: CRLF injection
        (b1 / "cam_report.md").write_bytes(orig_md.replace(b"\n", b"\r\n"))
        c3 = not verify_cam_bundle(b1)["overall_pass"]
        (b1 / "cam_report.md").write_bytes(orig_md)
        neg_guards["tamper_crlf_injection"] = "CAUGHT" if c3 else "MISSED"

        # N4: <script> injection
        (b1 / "cam_report.html").write_bytes(orig_html + b"<script>evil()</script>\n")
        c4 = not verify_cam_bundle(b1)["overall_pass"]
        (b1 / "cam_report.html").write_bytes(orig_html)
        neg_guards["tamper_html_script_tag"] = "CAUGHT" if c4 else "MISSED"

        # N5: FAIL verdict bundle rejected by --require-pass
        fp, fs, fps, fcr, flg, fprof = _make_fixture("fault-dcam")
        b_fail = tdp / "b_fail"
        export_cam_bundle(verify_camera_live(fp, fs, fps, fcr, flg, expect_profile=fprof), b_fail)
        c5 = not verify_cam_bundle(b_fail, require_pass=True)["overall_pass"]
        neg_guards["tamper_fail_bundle_require_pass"] = "CAUGHT" if c5 else "MISSED"

        # N6: CRLF injected into cam_trend.csv inside signed trend bundle
        orig_csv = (b3 / "cam_trend.csv").read_bytes()
        (b3 / "cam_trend.csv").write_bytes(orig_csv.replace(b"\n", b"\r\n"))
        v3_bad = verify_cam_bundle(b3)
        (b3 / "cam_trend.csv").write_bytes(orig_csv)
        c6 = (not v3_bad["overall_pass"]) and any("pure_lf_all_text_artifacts" in f for f in v3_bad["failures"])
        neg_guards["tamper_trend_csv_crlf"] = "CAUGHT" if c6 else "MISSED"

        for st in neg_guards.values():
            if st == "CAUGHT":
                total_passed += 1
            else:
                total_failed += 1
                all_ok = False

    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "readonly": True,
        "mode": "offline-fixture-bundle-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "scenarios": scenarios,
        "negative_guards": neg_guards,
    }


def _natural_wave_sort_key(text: str) -> List[Tuple[int, Any]]:
    """Natural chronological sort key so `v58-wave2` precedes `v58-wave10`."""
    out: List[Tuple[int, Any]] = []
    for tok in re.split(r"(\d+)", str(text)):
        if not tok:
            continue
        if tok.isdigit():
            out.append((0, int(tok)))
        else:
            out.append((1, tok.lower()))
    return out


def _parse_trend_labeled_path(spec: str) -> Tuple[str, pathlib.Path]:
    """Parse `[LABEL=]PATH` safely across POSIX and Windows paths (JSON file or signed bundle dir)."""
    if "=" in spec:
        left, right = spec.split("=", 1)
        if left.strip() and right.strip() and not pathlib.Path(spec).exists():
            return left.strip(), pathlib.Path(right.strip())
    p = pathlib.Path(spec)
    if p.is_dir():
        return p.name, p
    lbl = p.parent.name if p.name.lower() == "cam_verdict.json" else p.stem
    return lbl, p


def _canonical_wave_dedup_key(label: str) -> str:
    """Canonical same-wave dedup key (`v58-wave7_bundle` and `v58-wave7` map to `v58-wave7`)."""
    return re.sub(r"[_-]bundle$", "", str(label).strip(), flags=re.IGNORECASE).lower()


def _is_signed_camera_bundle_dir(bdir: pathlib.Path) -> bool:
    if not bdir.is_dir():
        return False
    mp = bdir / "bundle_manifest.json"
    if mp.is_file():
        try:
            obj = json.loads(mp.read_text(encoding="utf-8"))
            if isinstance(obj, dict) and obj.get("schema") == BUNDLE_SCHEMA:
                return True
        except Exception:
            return True
    return (bdir / "SHA256SUMS.txt").is_file() and (
        (bdir / "cam_verdict.json").is_file() or (bdir / "cam_report.md").is_file()
    )


def _load_camera_trend_input_path(
    fp: pathlib.Path,
    verify_signed: bool = False,
    audit_errors: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Load a single wave camera report from either a JSON file or an exported camera bundle dir."""
    bdir = fp if fp.is_dir() else fp.parent
    if verify_signed and _is_signed_camera_bundle_dir(bdir):
        bv = verify_cam_bundle(bdir, require_pass=False)
        if not bv["overall_pass"] and audit_errors is not None:
            top = bv["failures"][0] if bv["failures"] else "bundle_verify_failed"
            audit_errors.append(f"SIGNED_INPUT_TAMPERED:{bdir.name}({top})")
    target = (fp / "cam_verdict.json") if fp.is_dir() else fp
    return json.loads(target.read_text(encoding="utf-8"))


def discover_camera_trend_inputs(
    trend_dir: pathlib.Path,
    verify_signed: bool = False,
    dedup_same_wave: bool = True,
    audit_errors: Optional[List[str]] = None,
) -> List[Tuple[str, Dict[str, Any]]]:
    """Recursively scan `trend_dir` for `nx789j.cam.verify.v1`/`.series.v1` JSONs & signed camera bundles in natural wave order.

    When `dedup_same_wave=True` (default), same-wave duplicates across flat JSON and signed bundle subdirs
    prefer the signed camera bundle (`cam_verdict.json`) to prevent double-counting.
    When `verify_signed=True`, EVERY signed camera bundle under `trend_dir` is audited via 7-check
    `verify_cam_bundle()` and any tamper is reported to `audit_errors` (never silently falling back).
    """
    if not trend_dir.exists():
        return []
    root_res = trend_dir.resolve()

    if verify_signed and audit_errors is not None:
        seen_bdirs: set = set()
        for marker in ("bundle_manifest.json", "SHA256SUMS.txt"):
            for mf in sorted(trend_dir.rglob(marker)):
                if not mf.is_file() or mf.is_symlink():
                    continue
                bdir = mf.parent.resolve()
                if bdir in seen_bdirs or not _is_signed_camera_bundle_dir(bdir):
                    continue
                seen_bdirs.add(bdir)
                bv = verify_cam_bundle(bdir, require_pass=False)
                if not bv["overall_pass"]:
                    rel_b = bdir.relative_to(root_res).as_posix() if bdir != root_res else "."
                    top = bv["failures"][0] if bv["failures"] else "bundle_verify_failed"
                    audit_errors.append(f"SIGNED_INPUT_TAMPERED:{rel_b}({top})")

    raw_items: List[Tuple[str, str, int, str, Dict[str, Any]]] = []
    skip_names = {"bundle_manifest.json", "cam_trend.json"}
    for fp in sorted(trend_dir.rglob("*.json")):
        if not fp.is_file() or fp.is_symlink() or fp.name.lower() in skip_names or fp.name.endswith("_SEALED_KEY.json"):
            continue
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        sch = str(obj.get("schema") or "")
        if sch not in (VERIFY_SCHEMA, SERIES_SCHEMA):
            continue
        is_signed = int(fp.name.lower() == "cam_verdict.json" and _is_signed_camera_bundle_dir(fp.parent))
        raw_lbl = str(obj.get("wave_name") or "").strip()
        if not raw_lbl:
            raw_lbl = fp.parent.name if fp.name.lower() == "cam_verdict.json" else fp.stem
        canon = _canonical_wave_dedup_key(raw_lbl)
        clean_lbl = re.sub(r"[_-]bundle$", "", raw_lbl.strip(), flags=re.IGNORECASE) if is_signed else raw_lbl.strip()
        raw_items.append((canon, clean_lbl or raw_lbl, is_signed, fp.as_posix(), obj))

    if dedup_same_wave:
        best_by_key: Dict[str, Tuple[str, int, str, Dict[str, Any]]] = {}
        for canon, lbl, prio, posix, obj in raw_items:
            cur = best_by_key.get(canon)
            if cur is None or (prio, posix) > (cur[1], cur[2]):
                disp_lbl = cur[0] if (cur is not None and len(cur[0]) < len(lbl)) else lbl
                best_by_key[canon] = (disp_lbl, prio, posix, obj)
        selected = [(lbl, posix, obj) for lbl, _, posix, obj in best_by_key.values()]
    else:
        selected = [(lbl, posix, obj) for _, lbl, _, posix, obj in raw_items]

    selected.sort(key=lambda item: (_natural_wave_sort_key(item[0]), _natural_wave_sort_key(item[1])))
    return [(lbl, obj) for lbl, _, obj in selected]


def _render_cam_trend_svg(rows: Sequence[Dict[str, Any]]) -> str:
    """Zero-CDN dual-axis inline SVG plotting Camera checks_passed & NEON kernels across waves."""
    esc = lambda v: html.escape(str(v), quote=True)
    if not rows:
        return ""
    w, h = 760, 220
    pad_l, pad_r, pad_t, pad_b = 54, 48, 26, 42
    pw = w - pad_l - pad_r
    ph = h - pad_t - pad_b
    n = len(rows)
    max_c = max(10, max(int(r.get("checks_passed") or 0) for r in rows) + 4)
    max_n = max(16, max(int(r.get("neon_kernels") or 0) for r in rows) + 4)

    def _x(i: int) -> float:
        return pad_l + (pw * 0.5 if n == 1 else (pw * i / float(n - 1)))

    def _yc(val: float) -> float:
        return pad_t + ph * (1.0 - max(0.0, min(1.0, val / float(max_c))))

    def _yn(val: float) -> float:
        return pad_t + ph * (1.0 - max(0.0, min(1.0, val / float(max_n))))

    el: List[str] = [
        f"<svg viewBox='0 0 {w} {h}' style='width:100%;max-width:{w}px;height:auto;display:block;' role='img' aria-label='Camera multi-wave checks and NEON progression'>",
        f"<rect x='0' y='0' width='{w}' height='{h}' rx='8' fill='#0f172a'/>",
    ]
    for frac in (0.0, 0.5, 1.0):
        gy = pad_t + ph * (1.0 - frac)
        el.append(f"<line x1='{pad_l}' y1='{gy:.1f}' x2='{w - pad_r}' y2='{gy:.1f}' stroke='#1e293b' stroke-width='1'/>")
        el.append(f"<text x='{pad_l - 8}' y='{gy + 4:.1f}' fill='#38bdf8' font-size='10.5' text-anchor='end'>{int(round(max_c * frac))}</text>")
        el.append(f"<text x='{w - pad_r + 8}' y='{gy + 4:.1f}' fill='#4ade80' font-size='10.5' text-anchor='start'>{int(round(max_n * frac))}</text>")

    pts_c = [f"{_x(i):.1f},{_yc(int(r.get('checks_passed') or 0)):.1f}" for i, r in enumerate(rows)]
    neon_pts = [(i, int(r["neon_kernels"])) for i, r in enumerate(rows) if r.get("neon_kernels") is not None]
    if n >= 2:
        el.append(f"<polyline fill='none' stroke='#38bdf8' stroke-width='2.4' points='{' '.join(pts_c)}'/>")
    if len(neon_pts) >= 2:
        pts_n = [f"{_x(i):.1f},{_yn(v):.1f}" for i, v in neon_pts]
        el.append(f"<polyline fill='none' stroke='#4ade80' stroke-width='2.2' stroke-dasharray='5,3' points='{' '.join(pts_n)}'/>")
    for i, r in enumerate(rows):
        cx = _x(i)
        yc = _yc(int(r.get("checks_passed") or 0))
        bad = str(r.get("verdict") or "").upper() != "PASS" or str(r.get("trend_status") or "") in ("REGRESSED", "FAIL")
        if bad:
            el.append(f"<circle cx='{cx:.1f}' cy='{yc:.1f}' r='8.5' fill='none' stroke='#ef4444' stroke-width='2'/>")
        el.append(f"<circle cx='{cx:.1f}' cy='{yc:.1f}' r='4' fill='#38bdf8'/>")
        el.append(f"<text x='{cx:.1f}' y='{yc - 9:.1f}' fill='#bae6fd' font-size='10' text-anchor='middle'>{int(r.get('checks_passed') or 0)}</text>")
        if r.get("neon_kernels") is not None:
            yn = _yn(int(r["neon_kernels"]))
            el.append(f"<circle cx='{cx:.1f}' cy='{yn:.1f}' r='4' fill='#4ade80'/>")
            el.append(f"<text x='{cx:.1f}' y='{yn + 13:.1f}' fill='#86efac' font-size='10' text-anchor='middle'>k={int(r['neon_kernels'])}</text>")
        lbl = str(r.get("wave") or "")
        short_lbl = lbl if len(lbl) <= 14 else (lbl[:12] + "..")
        el.append(f"<text x='{cx:.1f}' y='{h - 12}' fill='#94a3b8' font-size='10' text-anchor='middle'>{esc(short_lbl)}</text>")
    el.append(f"<text x='{pad_l}' y='16' fill='#38bdf8' font-size='10.5' font-weight='700'>&#9632; Checks Passed (Left)</text>")
    el.append(f"<text x='{pad_l + 175}' y='16' fill='#4ade80' font-size='10.5' font-weight='700'>&#9632; NEON Kernels (Right)</text>")
    el.append(f"<text x='{pad_l + 355}' y='16' fill='#ef4444' font-size='10.5' font-weight='700'>&#9675; FAIL / Regressed</text>")
    el.append("</svg>")
    return "\n".join(el)


def build_camera_trend(
    entries: Sequence[Tuple[str, Dict[str, Any]]],
    extra_regressions: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Build strictly read-only multi-wave camera evolution trend ledger (`nx789j.cam.trend.v1`)."""
    rows: List[Dict[str, Any]] = []
    regressions: List[str] = list(extra_regressions or [])
    improvements: List[str] = []

    if len(entries) < 2:
        regressions.append(f"TREND_MIN_WAVES_REQUIRED(got={len(entries)}, need>=2)")

    prev_row: Optional[Dict[str, Any]] = None
    prev_neon: Optional[int] = None
    prev_rss: Optional[int] = None
    max_hw_err = 0
    pass_waves = 0
    fail_waves = 0

    for label, rep in entries:
        if not isinstance(rep, dict):
            continue
        wave = str(label or rep.get("wave_name") or f"wave_{len(rows) + 1}")
        ver = str(rep.get("verdict") or ("PASS" if rep.get("overall_pass") else "FAIL")).upper()
        cp = int(rep.get("checks_passed") or 0)
        cf = int(rep.get("checks_failed") or 0)

        errs = _extract_cam_error_counters(rep)
        hw_err = sum(int(v) for v in errs.values())
        max_hw_err = max(max_hw_err, hw_err)

        parsed = rep.get("parsed") if isinstance(rep.get("parsed"), dict) else {}
        crashes = len(parsed.get("crashes") or []) if isinstance(parsed.get("crashes"), list) else 0
        log_err = parsed.get("log_errors") if isinstance(parsed.get("log_errors"), dict) else {}
        af_12780 = int(log_err.get("fsbp_af_12780") or 0)
        stats = parsed.get("stats") if isinstance(parsed.get("stats"), dict) else {}
        ping = parsed.get("ping") if isinstance(parsed.get("ping"), dict) else {}
        diag = parsed.get("diag_json") if isinstance(parsed.get("diag_json"), dict) else {}

        neon_k = diag.get("neon_kernels") if isinstance(diag.get("neon_kernels"), int) else None
        max_w = diag.get("max_workers") if isinstance(diag.get("max_workers"), int) else None
        rss_kb = diag.get("daemon_cur_rss_kb") if isinstance(diag.get("daemon_cur_rss_kb"), int) else None
        svm_kb = diag.get("daemon_svm_live_kb") if isinstance(diag.get("daemon_svm_live_kb"), int) else None
        mf_shots = diag.get("daemon_mf_shots") if isinstance(diag.get("daemon_mf_shots"), int) else None
        idle_cam = bool(stats.get("present") and stats.get("live_on") == 0 and stats.get("active") == 0)
        lazy_idle = bool(idle_cam and (mf_shots or 0) == 0 and (svm_kb is None or svm_kb == 0))

        wave_regs: List[str] = []
        wave_imps: List[str] = []

        if rep.get("readonly") is False:
            wave_regs.append(f"{wave}:NON_READONLY")
        if ver != "PASS":
            wave_regs.append(f"{wave}:VERDICT_{ver}")
        if hw_err > 0:
            wave_regs.append(f"{wave}:HW_ERRORS({hw_err})")
        if crashes > 0:
            wave_regs.append(f"{wave}:CRASHES({crashes})")
        if af_12780 > 0:
            wave_regs.append(f"{wave}:FSBP_AF_12780({af_12780})")
        if svm_kb is not None and ((idle_cam and svm_kb > 0) or svm_kb > 131072):
            wave_regs.append(f"{wave}:SVM_LEAK({svm_kb}KB)")
        if rep.get("stock_so_enforced") is False:
            wave_regs.append(f"{wave}:USED_STOCK_SO_BYPASSED")
        if rss_kb is not None:
            j_soft = diag.get("jetsam_soft_mb") if isinstance(diag.get("jetsam_soft_mb"), int) and diag.get("jetsam_soft_mb") > 0 else 384
            rss_cap = min(j_soft * 1024, 65536) if lazy_idle else min(j_soft * 1024, JETSAM_PEAK_CEILING_KB)
            if (rss_kb > rss_cap) if lazy_idle else (rss_kb >= rss_cap):
                wave_regs.append(f"{wave}:RSS_BUDGET_EXCEEDED({rss_kb}>={rss_cap}KB)")

        if prev_row is not None:
            if cp < int(prev_row["checks_passed"]):
                wave_regs.append(f"{wave}:CHECKS_DROPPED({prev_row['checks_passed']}->{cp})")
            elif cp > int(prev_row["checks_passed"]):
                wave_imps.append(f"{wave}:CHECKS_EXPANDED({prev_row['checks_passed']}->{cp})")
            if prev_neon is not None and neon_k is not None:
                if neon_k < prev_neon:
                    wave_regs.append(f"{wave}:NEON_KERNELS_DROPPED({prev_neon}->{neon_k})")
                elif neon_k > prev_neon:
                    wave_imps.append(f"{wave}:NEON_KERNELS_UP({prev_neon}->{neon_k})")
            elif prev_neon is None and neon_k is not None:
                wave_imps.append(f"{wave}:DIAG_NEON_ADDED(k={neon_k})")
            prev_shots = prev_row.get("mf_shots")
            is_lazy_to_active = (prev_shots == 0 and (mf_shots or 0) > 0)
            if prev_rss is not None and rss_kb is not None and rss_kb > prev_rss + 131072 and not is_lazy_to_active:
                wave_regs.append(f"{wave}:RSS_SPIKE({prev_rss}->{rss_kb}KB)")

        regressions.extend(wave_regs)
        improvements.extend(wave_imps)

        if ver == "PASS" and not wave_regs:
            pass_waves += 1
        else:
            fail_waves += 1

        if prev_row is None:
            t_status = "FAIL" if wave_regs else "BASELINE"
        elif wave_regs:
            t_status = "REGRESSED"
        elif wave_imps:
            t_status = "IMPROVED"
        else:
            t_status = "STABLE"

        row = {
            "wave": wave,
            "verdict": ver,
            "checks_passed": cp,
            "checks_failed": cf,
            "hw_errors": hw_err,
            "crashes": crashes,
            "af_12780": af_12780,
            "neon_kernels": neon_k,
            "max_workers": max_w,
            "rss_kb": rss_kb,
            "svm_live_kb": svm_kb,
            "mf_shots": mf_shots,
            "exp_delay": stats.get("exp_delay"),
            "ois_mode": stats.get("ois_mode"),
            "ois_flagged": bool(rep.get("ois_flagged", False)),
            "stock_so_enforced": rep.get("stock_so_enforced", True),
            "trend_status": t_status,
        }
        rows.append(row)
        prev_row = row
        if neon_k is not None:
            prev_neon = neon_k
        if rss_kb is not None:
            prev_rss = rss_kb

    overall_pass = (len(rows) >= 2 and len(regressions) == 0 and fail_waves == 0)
    first = rows[0] if rows else None
    latest = rows[-1] if rows else None
    delta_cp = (int(latest["checks_passed"]) - int(first["checks_passed"])) if (first and latest) else 0
    checks_passed = len(rows) if overall_pass else max(0, pass_waves)
    checks_failed = 0 if overall_pass else max(1, len(regressions))

    return {
        "schema": TREND_SCHEMA,
        "readonly": True,
        "mode": "trend",
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "overall_pass": overall_pass,
        "wave_count": len(rows),
        "pass_waves": pass_waves,
        "fail_waves": fail_waves,
        "regression_count": len(regressions),
        "improvement_count": len(improvements),
        "checks_passed": checks_passed,
        "checks_failed": checks_failed,
        "latest_wave": latest["wave"] if latest else None,
        "latest_checks_passed": latest["checks_passed"] if latest else 0,
        "checks_passed_delta": delta_cp,
        "latest_neon_kernels": prev_neon,
        "latest_rss_kb": prev_rss,
        "max_hw_errors": max_hw_err,
        "regressions": regressions,
        "improvements": improvements,
        "failures": list(regressions),
        "rows": rows,
    }


def format_camera_trend_csv(trend: Dict[str, Any]) -> str:
    """Serialize `nx789j.cam.trend.v1` rows to pure-LF RFC-4180 CSV."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CAM_TREND_CSV_FIELDS, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for r in trend.get("rows", []):
        writer.writerow(r)
    return buf.getvalue()


def run_offline_trend_suite() -> Dict[str, Any]:
    """Deterministic CI suite for multi-wave camera trend engine (2 positive progressions + 5 tamper guards)."""
    pw7, sw7, psw7, cw7, lw7, profw7 = _make_fixture("v58-wave7-live")
    dw7 = json.loads(_make_fixture_diag("v58-wave7-live"))

    # Positive 1: Real sanitized v58-wave6 -> v58-wave7 -> v58-wave8 cold-boot live silicon progression
    r_w6 = verify_camera_live(
        "CAM3AD_PING_OK status=0 libs=1 awb=0 aec=0 pdlib=0 sessions=0 f3a=0 fpd=0\n",
        sw7, psw7, cw7, lw7, expect_profile=profw7,
    )
    r_w7 = verify_camera_live(pw7, sw7, psw7, cw7, lw7, expect_profile=profw7, diag_json_text=json.dumps(dw7))
    dw8 = dict(dw7, neon_kernels=16, daemon_cur_rss_kb=36100)
    r_w8 = verify_camera_live(pw7, sw7, psw7, cw7, lw7, expect_profile=profw7, diag_json_text=json.dumps(dw8))
    tr_silicon = build_camera_trend([("v58-wave6", r_w6), ("v58-wave7", r_w7), ("v58-wave8", r_w8)])

    # Positive 2: Active post-capture Wave 8 (NEON 6) -> Wave 9 (NEON 11) -> Wave 10 (NEON 16)
    pc, sc, psc, crc, lgc, profc = _make_fixture("post-capture")
    d_act8 = {
        "schema": "nx789j.cam3ad.diag.v1", "readonly": True, "status": 0, "arch": "arm64",
        "neon_enabled": True, "neon_kernels": 6, "max_workers": 4, "job_pool_supported": True,
        "resident_threads": 0, "svm_cache_bytes": 0, "ocl_kernels": 32,
        "m3_ready": True, "m4_ready": True, "jetsam_soft_mb": 384, "jetsam_hard_mb": 512,
        "daemon_m3_status_ok": True, "daemon_mfnr_ready": 1, "daemon_hdr_ready": 1, "daemon_udc_ready": 1,
        "daemon_cur_rss_kb": 140000, "daemon_svm_live_kb": 0, "daemon_mf_shots": 4,
    }
    d_act9 = dict(d_act8, neon_kernels=11, daemon_cur_rss_kb=185000, daemon_mf_shots=12)
    d_act10 = dict(d_act8, neon_kernels=16, daemon_cur_rss_kb=182000, daemon_mf_shots=20)
    ra8 = verify_camera_live(pc, sc, psc, crc, lgc, expect_profile=profc, diag_json_text=json.dumps(d_act8))
    ra9 = verify_camera_live(pc, sc, psc, crc, lgc, expect_profile=profc, diag_json_text=json.dumps(d_act9))
    ra10 = verify_camera_live(pc, sc, psc, crc, lgc, expect_profile=profc, diag_json_text=json.dumps(d_act10))
    tr_active = build_camera_trend([("w8-post", ra8), ("w9-post", ra9), ("w10-post", ra10)])

    # Positive 3: --trend-dir same-wave dual-source dedup (signed bundle wins over flat JSON) + signed verification
    # Negative 6: tampered signed bundle under --trend-dir --verify-signed-inputs MUST be CAUGHT
    with tempfile.TemporaryDirectory(prefix="vcl_trend_dedup_ci_") as td_tr:
        tdir = pathlib.Path(td_tr)
        (tdir / "v58-wave6.json").write_text(json.dumps(r_w6) + "\n", encoding="utf-8", newline="\n")
        # Stale flat JSON for v58-wave7 (legacy ping, no NEON) vs signed bundle v58-wave7_bundle (NEON=11)
        (tdir / "v58-wave7.json").write_text(json.dumps(r_w6) + "\n", encoding="utf-8", newline="\n")
        export_cam_bundle(r_w7, tdir / "v58-wave7_bundle")
        export_cam_bundle(r_w8, tdir / "v58-wave8")
        errs_ok: List[str] = []
        disc_ok = discover_camera_trend_inputs(tdir, verify_signed=True, dedup_same_wave=True, audit_errors=errs_ok)
        tr_dedup = build_camera_trend(disc_ok, extra_regressions=errs_ok)
        dedup_pass = (
            tr_dedup["overall_pass"]
            and tr_dedup["wave_count"] == 3
            and tr_dedup["rows"][1]["neon_kernels"] == 11
            and tr_dedup["latest_neon_kernels"] == 16
        )
        if not dedup_pass:
            tr_dedup["overall_pass"] = False
            tr_dedup["verdict"] = "FAIL"

        # Tamper 1 byte inside v58-wave8/cam_report.md -> MUST be caught by verify_signed=True
        md8 = tdir / "v58-wave8" / "cam_report.md"
        md8.write_bytes(md8.read_bytes() + b"!")
        errs_tamper: List[str] = []
        disc_bad = discover_camera_trend_inputs(tdir, verify_signed=True, dedup_same_wave=True, audit_errors=errs_tamper)
        tr_tamper = build_camera_trend(disc_bad, extra_regressions=errs_tamper)
        tamper_dir_caught = (
            (not tr_tamper["overall_pass"])
            and any("SIGNED_INPUT_TAMPERED" in r for r in tr_tamper["regressions"])
        )

    # Positive 4: Real-silicon v58-wave7 -> v58-wave9 -> v58-wave16b (exp_delay=2, USED_STOCK_SO=1, ois_mode=0 flagged)
    pw9, sw9, psw9, cw9, lw9, profw9 = _make_fixture("v58-wave9-live")
    r_w9 = verify_camera_live(pw9, sw9, psw9, cw9, lw9, expect_profile=profw9, diag_json_text=_make_fixture_diag("v58-wave9-live"))
    pw16, sw16, psw16, cw16, lw16, profw16 = _make_fixture("v58-wave16b-live")
    dw16_str = _make_fixture_diag("v58-wave16b-live")
    r_w16b = verify_camera_live(pw16, sw16, psw16, cw16, lw16, expect_profile=profw16, diag_json_text=dw16_str)
    tr_w16b = build_camera_trend([("v58-wave7", r_w7), ("v58-wave9", r_w9), ("v58-wave16b", r_w16b)])

    trend_suites: Dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    for sname, tobj in (
        ("trend-v58w6-to-v58w8-silicon", tr_silicon),
        ("trend-post-capture-neon-progression", tr_active),
        ("trend-dir-dedup-signed-priority", tr_dedup),
        ("trend-v58w7-to-v58w16b-silicon", tr_w16b),
    ):
        trend_suites[sname] = {
            "verdict": tobj["verdict"],
            "wave_count": tobj["wave_count"],
            "regression_count": tobj["regression_count"],
            "improvement_count": tobj["improvement_count"],
            "checks_passed": tobj["checks_passed"],
            "checks_failed": tobj["checks_failed"],
        }
        total_passed += int(tobj["checks_passed"])
        total_failed += int(tobj["checks_failed"])
        if not tobj["overall_pass"]:
            all_ok = False

    # 6 Negative trend tamper guards (ALL MUST BE CAUGHT!)
    fp_d, fs_d, fps_d, fc_d, fl_d, _ = _make_fixture("fault-dcam")
    r_hw_err = verify_camera_live(fp_d, fs_d, fps_d, fc_d, fl_d)
    fp_c, fs_c, fps_c, fc_c, fl_c, _ = _make_fixture("fault-crash")
    r_crash = verify_camera_live(fp_c, fs_c, fps_c, fc_c, fl_c)
    r_idle_rss_bad = verify_camera_live(pw7, sw7, psw7, cw7, lw7, expect_profile=profw7, diag_json_text=json.dumps(dict(dw8, daemon_cur_rss_kb=70000)))
    r_svm_bad = verify_camera_live(pc, sc, psc, crc, lgc, expect_profile=profc, diag_json_text=json.dumps(dict(d_act10, daemon_svm_live_kb=8192)))
    r_so_bad = verify_camera_live(
        pw16, sw16, psw16, cw16, lw16.replace("stock_so=1", "stock_so=0").replace("flags=0x68", "flags=0x70"),
        expect_profile=profw16, diag_json_text=dw16_str,
    )

    neg_specs = [
        ("tamper_trend_neon_downgrade", [("v58-w8", r_w8), ("v58-w9-dn", r_w7)]),
        ("tamper_trend_hw_error_spike", [("v58-w7", r_w7), ("v58-w8-hw", r_hw_err)]),
        ("tamper_trend_crash_introduced", [("v58-w7", r_w7), ("v58-w8-cr", r_crash)]),
        ("tamper_trend_idle_rss_leak", [("v58-w7", r_w7), ("v58-w8-rss", r_idle_rss_bad)]),
        ("tamper_trend_svm_leak", [("w10-ok", ra10), ("w11-svm", r_svm_bad)]),
        ("tamper_trend_stock_so_bypass", [("v58-w16b-ok", r_w16b), ("v58-w16c-so0", r_so_bad)]),
    ]
    neg_guards: Dict[str, str] = {}
    for gname, seq in neg_specs:
        tr_bad = build_camera_trend(seq)
        caught = (not tr_bad["overall_pass"]) and tr_bad["regression_count"] >= 1
        neg_guards[gname] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
    neg_guards["tamper_trend_dir_signed_input"] = "CAUGHT" if tamper_dir_caught else "MISSED"
    if tamper_dir_caught:
        total_passed += 1
    else:
        total_failed += 1
        all_ok = False

    return {
        "schema": TREND_SCHEMA,
        "readonly": True,
        "mode": "offline-fixture-trend-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "wave_count": tr_silicon["wave_count"],
        "pass_waves": tr_silicon["pass_waves"],
        "fail_waves": tr_silicon["fail_waves"],
        "regression_count": 0 if all_ok else max(1, total_failed),
        "improvement_count": tr_silicon["improvement_count"],
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "latest_wave": tr_silicon["latest_wave"],
        "latest_neon_kernels": tr_silicon["latest_neon_kernels"],
        "latest_rss_kb": tr_silicon["latest_rss_kb"],
        "improvements": tr_silicon["improvements"],
        "rows": tr_silicon["rows"],
        "trend_suites": trend_suites,
        "negative_guards": neg_guards,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Zero-write read-only NX789J live camera contract verifier (nx789j.cam.verify.v1)"
    )
    ap.add_argument("--compare", nargs=2, type=pathlib.Path, metavar=("BASE_JSON", "CAND_JSON"), help="Read-only cross-wave diff between two verify_cam_live JSON reports (nx789j.cam.diff.v1; exits 2 on regression)")
    ap.add_argument("--trend", nargs="+", metavar="[LABEL=]WAVE_JSON_OR_BUNDLE", help="Read-only multi-wave evolution trend across >=2 verify_cam_live JSON reports or signed camera bundle dirs (nx789j.cam.trend.v1; exits 2 on regression)")
    ap.add_argument("--trend-dir", type=pathlib.Path, help="Recursively auto-discover >=2 verify_cam_live JSON reports or signed camera bundle dirs in natural wave order (same-wave dedup prefers signed bundles; nx789j.cam.trend.v1; exits 2 on regression)")
    ap.add_argument("--verify-signed-inputs", action="store_true", help="With --trend / --trend-dir, enforce 7-check verify_cam_bundle() anti-tamper integrity on every signed camera bundle input (exits 2 on any tamper)")
    ap.add_argument("--csv-out", type=pathlib.Path, help="Write pure-LF RFC-4180 CSV ledger (for --trend or --offline-fixture trend-all)")
    ap.add_argument("--offline-fixture", choices=ALL_FIXTURES, help="Run deterministic offline CI fixture suite")
    ap.add_argument("--stdin", action="store_true", help="Read combined camera telemetry stream from stdin")
    ap.add_argument("--bundle-file", type=pathlib.Path, help="Read combined camera telemetry stream from file")
    ap.add_argument("--ping-file", type=pathlib.Path, help="Captured `cam3ad --ping` text file")
    ap.add_argument("--stats-file", type=pathlib.Path, help="Captured `sysctl -n hw.nx789j_cam_stats` text file")
    ap.add_argument("--ps-file", type=pathlib.Path, help="Captured `ps aux` text file")
    ap.add_argument("--crash-file", type=pathlib.Path, help="Captured CrashReporter listing file")
    ap.add_argument("--log-file", type=pathlib.Path, help="Captured camera daemon/kernel log file")
    ap.add_argument("--diag-json-file", type=pathlib.Path, help="Optional captured `cam3ad --diag-json` file (NEON/M3/M4 readiness)")
    ap.add_argument("--probe-diag-json", action="store_true", help="Strictly require read-only `cam3ad --diag-json` in --com7 mode (default: gentle auto-probe when Wave 8+ ping keys present)")
    ap.add_argument("--no-probe-diag-json", action="store_true", help="Disable automatic `cam3ad --diag-json` probe in --com7 mode")
    ap.add_argument("--com7", help="Run strictly read-only live check via hot.py on COM port (e.g. COM7)")
    ap.add_argument("--com7-series", type=int, default=0, help="Collect N>=2 sequential read-only COM7 snapshots to catch black-screen stalls & leaks")
    ap.add_argument("--interval-ms", type=int, default=500, help="Delay in ms between --com7-series snapshots (default: 500)")
    ap.add_argument("--series-file", type=pathlib.Path, help="Verify multi-snapshot NDJSON / JSON array / delimited text file")
    ap.add_argument("--series-mode", choices=VALID_SERIES_MODES, default="auto", help="Expected time-series profile (auto/streaming/lifecycle)")
    ap.add_argument("--serial-log", type=pathlib.Path, help="Read-only COM6 boot/dcam/cam3ad serial log file to audit (nx789j.cam.serial.v1)")
    ap.add_argument("--no-require-live-ready", action="store_true", help="Allow Stage 1-3B probe-only serial logs without Stage 4 live ready")
    ap.add_argument("--hot-py", help="Path to hot.py for --com7 mode")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout seconds in --com7 mode (default: 15)")
    ap.add_argument("--com7-retries", type=int, default=0, help="Max transient serial-busy/timeout retries (0..3) per COM7 command")
    ap.add_argument("--expect-profile", choices=VALID_PROFILES, default="any", help="Expected camera runtime profile")
    ap.add_argument("--no-require-ps", action="store_true", help="Do not fail if --ps-file is omitted")
    ap.add_argument("--require-ois-closed-loop", action="store_true", help="Fail closed if main sensor ran with ois_mode=0 (default: flagged warning)")
    ap.add_argument("--require-stock-so", action="store_true", help="Require explicit M3 USED_STOCK_SO (0x08)==1 evidence in logs (fail closed if absent or bypassed)")
    ap.add_argument("--json-out", type=pathlib.Path, help="Write JSON verdict to file")
    ap.add_argument("--report-html", type=pathlib.Path, help="Write zero-CDN single-file offline HTML5 diagnostic report")
    ap.add_argument("--report-md", type=pathlib.Path, help="Write Markdown diagnostic summary report")
    ap.add_argument("--export-bundle", type=pathlib.Path, help="Export self-contained tamper-evident bundle dir (JSON/MD/HTML + manifest + SHA256SUMS.txt)")
    ap.add_argument("--verify-bundle", type=pathlib.Path, help="Strictly read-only 7-check integrity audit of an exported camera bundle dir (exits 2 on tamper/fail)")
    ap.add_argument("--require-pass", action="store_true", help="With --verify-bundle, also require bundle overall_pass == true")
    ap.add_argument("--report-title", default="NX789J Camera Live Health Diagnostic Report", help="Custom title for --report-html/--report-md")
    args = ap.parse_args(argv)

    if args.verify_bundle:
        bres = verify_cam_bundle(args.verify_bundle, require_pass=args.require_pass)
        out_txt = json.dumps(bres, indent=2, ensure_ascii=False)
        print(out_txt)
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(out_txt + "\n", encoding="utf-8", newline="\n")
        if args.report_md:
            args.report_md.parent.mkdir(parents=True, exist_ok=True)
            args.report_md.write_text(render_report_markdown(bres, title=args.report_title), encoding="utf-8", newline="\n")
        if args.report_html:
            args.report_html.parent.mkdir(parents=True, exist_ok=True)
            args.report_html.write_text(render_report_html(bres, title=args.report_title), encoding="utf-8", newline="\n")
        return 0 if bres["overall_pass"] else 2

    if args.compare:
        b_obj = json.loads(args.compare[0].read_text(encoding="utf-8"))
        c_obj = json.loads(args.compare[1].read_text(encoding="utf-8"))
        res = compare_camera_reports(b_obj, c_obj)
    elif args.trend or args.trend_dir:
        t_entries: List[Tuple[str, Dict[str, Any]]] = []
        t_audit_errs: List[str] = []
        if args.trend_dir:
            t_entries.extend(
                discover_camera_trend_inputs(
                    args.trend_dir,
                    verify_signed=args.verify_signed_inputs,
                    dedup_same_wave=True,
                    audit_errors=t_audit_errs,
                )
            )
        if args.trend:
            for spec in args.trend:
                lbl, fp = _parse_trend_labeled_path(spec)
                t_entries.append((lbl, _load_camera_trend_input_path(fp, verify_signed=args.verify_signed_inputs, audit_errors=t_audit_errs)))
        res = build_camera_trend(t_entries, extra_regressions=t_audit_errs)
    elif args.offline_fixture:
        res = run_offline_suite(args.offline_fixture)
    elif args.serial_log:
        raw_ser = args.serial_log.read_text(encoding="utf-8", errors="replace")
        res = verify_camera_serial_log(raw_ser, expect_live_ready=not args.no_require_live_ready)
    elif args.series_file:
        seq = load_series_file(args.series_file)
        res = verify_camera_series(seq, expect_mode=args.series_mode, require_ps=not args.no_require_ps)
    elif args.com7 and args.com7_series > 0:
        res = run_com7_series(args.com7, args.hot_py, args.com7_series, args.interval_ms, args.series_mode, args.timeout)
    elif args.com7:
        probe_mode: Optional[bool] = False if args.no_probe_diag_json else (True if args.probe_diag_json else None)
        res = run_com7_live(
            args.com7, args.hot_py, args.expect_profile, args.timeout,
            probe_diag_json=probe_mode, retries=args.com7_retries,
        )
    elif args.stdin or args.bundle_file:
        raw = sys.stdin.read() if args.stdin else args.bundle_file.read_text(encoding="utf-8", errors="replace")
        sec = split_combined_bundle(raw)
        if args.ping_file and args.ping_file.exists():
            sec["ping"] = args.ping_file.read_text(encoding="utf-8", errors="replace")
        if args.stats_file and args.stats_file.exists():
            sec["stats"] = args.stats_file.read_text(encoding="utf-8", errors="replace")
        if args.ps_file and args.ps_file.exists():
            sec["ps"] = args.ps_file.read_text(encoding="utf-8", errors="replace")
        if args.crash_file and args.crash_file.exists():
            sec["crashes"] = args.crash_file.read_text(encoding="utf-8", errors="replace")
        if args.log_file and args.log_file.exists():
            sec["log"] = args.log_file.read_text(encoding="utf-8", errors="replace")
        if args.diag_json_file and args.diag_json_file.exists():
            sec["diag_json"] = args.diag_json_file.read_text(encoding="utf-8", errors="replace")
        res = verify_camera_live(
            ping_text=sec["ping"],
            stats_text=sec["stats"],
            ps_text=sec["ps"],
            crash_text=sec["crashes"],
            log_text=sec["log"],
            expect_profile=args.expect_profile,
            require_ps=not args.no_require_ps,
            diag_json_text=sec.get("diag_json", ""),
            require_ois_closed_loop=args.require_ois_closed_loop,
            require_stock_so_evidence=args.require_stock_so,
        )
    elif args.ping_file or args.stats_file:
        ping_t = args.ping_file.read_text(encoding="utf-8", errors="replace") if (args.ping_file and args.ping_file.exists()) else ""
        stats_t = args.stats_file.read_text(encoding="utf-8", errors="replace") if (args.stats_file and args.stats_file.exists()) else ""
        ps_t = args.ps_file.read_text(encoding="utf-8", errors="replace") if (args.ps_file and args.ps_file.exists()) else ""
        crash_t = args.crash_file.read_text(encoding="utf-8", errors="replace") if (args.crash_file and args.crash_file.exists()) else ""
        log_t = args.log_file.read_text(encoding="utf-8", errors="replace") if (args.log_file and args.log_file.exists()) else ""
        diag_t = args.diag_json_file.read_text(encoding="utf-8", errors="replace") if (args.diag_json_file and args.diag_json_file.exists()) else ""
        res = verify_camera_live(
            ping_text=ping_t,
            stats_text=stats_t,
            ps_text=ps_t,
            crash_text=crash_t,
            log_text=log_t,
            expect_profile=args.expect_profile,
            require_ps=(not args.no_require_ps) and bool(args.ps_file),
            diag_json_text=diag_t,
            require_ois_closed_loop=args.require_ois_closed_loop,
            require_stock_so_evidence=args.require_stock_so,
        )
    else:
        ap.error("Specify one of --offline-fixture, --stdin, --bundle-file, --ping-file/--stats-file, or --com7")

    out_txt = json.dumps(res, indent=2, ensure_ascii=False)
    print(out_txt)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(out_txt + "\n", encoding="utf-8", newline="\n")
    if args.report_html:
        args.report_html.parent.mkdir(parents=True, exist_ok=True)
        args.report_html.write_text(render_report_html(res, title=args.report_title), encoding="utf-8", newline="\n")
    if args.report_md:
        args.report_md.parent.mkdir(parents=True, exist_ok=True)
        args.report_md.write_text(render_report_markdown(res, title=args.report_title), encoding="utf-8", newline="\n")
    if args.csv_out and isinstance(res.get("rows"), list):
        args.csv_out.parent.mkdir(parents=True, exist_ok=True)
        args.csv_out.write_text(format_camera_trend_csv(res), encoding="utf-8", newline="\n")
    if args.export_bundle:
        export_cam_bundle(res, args.export_bundle, title=args.report_title)
    if args.compare or args.trend or args.trend_dir:
        return 0 if res.get("overall_pass") else 2
    return 0 if res["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
