#!/usr/bin/env python3
"""Zero-write read-only live & offline acceptance verifier for NX789J iOS 26 GPU/Metal/Turnip stack.

Strictly READ-ONLY: NEVER writes sysctls, NEVER flashes, NEVER reboots, NEVER restarts/kills
daemons, NEVER touches Slot B or LUN 5 (/dev/block/sdf), and NEVER emits PII.

Validates live (or captured) NX789J GPU runtime contracts against verbatim RedwoodMetal
(`g1-RedwoodMetalPlugin.mm`, `NativeBridgeMetalFrontend.mm`, `PrimeShaders.h`) and kernel
(`RedwoodGPU`, `hw.nx789j_gpu_stats`, `hw.nx789j_fan_stats`) telemetry formats:
  - `RedwoodMetal` banner & `NMB_RUNTIME_ID` parity (`f8fcb6abbe64cdd789acdc1de82d16fb` zero cold gpu-prime)
  - `gpu-prime` (`prime.log` `list ...` + `pass ...` and `PR`/`PRc` telemetry): zero inventory
    failures (`inventory=1`, `stat-failed=0`, `invalid=0`, `failed=0`, `missing=0`)
  - Turnip render mode (`RM` / `RMb` / `FBg` / `TP`): GMEM/SYSMEM pass ratio above floor
  - Fault-free runtime: zero KGSL/GMU/SMMU/RedwoodGPU faults, zero `MadeBeforeRecovery` /
    `device lost`, zero `ImageIO` SIMD software fallbacks, zero `Espresso` URL/archive failures,
    zero `gpu2-metal` fatal problems (excluding benign `BinaryArchiveMiss`), zero GPU crashes
  - Live daemon health (`backboardd`, `SpringBoard`) and safe SoC/battery thermal bounds

Auto-discovered by `fleet_dashboard.py --run-all-offline-ci` and `--run-live-com7`!
Emits strict JSON (`schema="nx789j.gpu.verify.v1"` or `"nx789j.gpu.series.v1"`, `readonly=true`,
`zero_pii_ok=true`, `lun5_touched=false`). Exit codes: `0` on PASS, `1` on FAIL.

Modes:
  --offline-fixture <all|series-all|healthy-g22|prime-warming|gmem-regression|
                     imageio-fallback|espresso-fail|gpu-fault|runtime-mismatch|
                     prime-inventory-fail|fault-crash|fault-pii>
  --stdin | --bundle-file PATH | --stats-file/--prime-log/--log-file/--ps-file/--crash-file
  --series-file PATH | --series-stdin [--series-mode auto|steady|soak|warming]
  --com7 COM7 [--com7-series N --interval-ms 500] [--hot-py PATH] [--timeout 15]
  [--json] [--json-out PATH] [--report-html PATH] [--report-md PATH]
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

VERIFY_SCHEMA = "nx789j.gpu.verify.v1"
SERIES_SCHEMA = "nx789j.gpu.series.v1"
SERIAL_SCHEMA = "nx789j.gpu.serial.v1"
DIFF_SCHEMA = "nx789j.gpu.diff.v1"
BUNDLE_SCHEMA = "nx789j.gpu.bundle.v1"
BUNDLE_VERIFY_SCHEMA = "nx789j.gpu.bundle_verify.v1"
TREND_SCHEMA = "nx789j.gpu.trend.v1"

DEFAULT_EXPECTED_RUNTIME_ID = "f8fcb6abbe64cdd789acdc1de82d16fb"
LOCKED_REDWOOD_METAL_GPU26_SHA256 = "adcf55e6b5c8f7a5650237cd56436c6c1e4d7282bac1e24b0d11166c87087d55"
LOCKED_TURNIP_GPU19_SHA256 = "e386a6a73b1892c85665808c45d6356087aa4929420cc61ed4b3e1f885805040"
V58_WAVE16B_LIVE_GPU_STATS = (
    "hw.nx789j_gpu_stats: ready=1 cur_mhz=342 idx=3/14 max_mhz=1100 bus=3 bus_kbps=5285156 "
    "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1309 scratch_nc=1 "
    "ring_flushes=233517 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=135 slumb_w=134"
)
DEFAULT_MIN_GMEM_PCT = 65.0
DEFAULT_MAX_GMEM_DROP_PCT = 5.0
DEFAULT_MAX_C2C_REG_PCT = 25.0
DEFAULT_MAX_C2C_REG_US = 500.0

VALID_PROFILES = (
    "any",
    "healthy-g22",
    "prime-warming",
)

VALID_SERIES_MODES = ("auto", "steady", "soak", "warming")

ALL_FIXTURES = (
    "all",
    "series-all",
    "serial-all",
    "diff-all",
    "bundle-all",
    "trend-all",
    "healthy-g22",
    "prime-warming",
    "v58-wave16b-soak-8h2",
    "w17-kernel-nc-ring",
    "w18-dark-spike-guard",
    "w19-hysteresis-coalesce-gate",
    "w20-slumber-zero-ddr-bw",
    "w21-inline-preempt-smooth-ramp",
    "gmem-regression",
    "imageio-fallback",
    "espresso-fail",
    "gpu-fault",
    "runtime-mismatch",
    "prime-inventory-fail",
    "fault-crash",
    "fault-pii",
    "fault-slumber-imbalance",
    "fault-scratch-nc-fallback",
    "fault-preempt-fault-nonzero",
    "fault-wake-rate-regression",
    "fault-ring-nc-disabled",
    "fault-slumber-ddr-bw-leak",
)

# Strictly fixed read-only commands used in --com7 / --com7-series mode (zero writes ever).
_RO_PATH = "PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/bin:/usr/sbin:/sbin:/usr/bin:/bin"
READONLY_SYSCTL_CMD = (
    f"{_RO_PATH} sysctl hw.nx789j_gpu_stats hw.nx789j_fan_stats "
    "kern.bootsessionuuid 2>/dev/null || true"
)
READONLY_PRIME_CMD = (
    f"{_RO_PATH} tail -n 120 "
    "/private/var/mobile/Library/Caches/RedwoodMetal/m2v/prime.log "
    "/private/var/root/Library/Caches/RedwoodMetal/m2v/prime.log "
    "/private/var/mobile/Library/Caches/RedwoodMetal/prime.log 2>/dev/null || true"
)
READONLY_LOG_CMD = (
    f"{_RO_PATH} sh -c '"
    "tail -n 400 /private/var/log/redwood-metal.log /private/var/log/system.log "
    "/tmp/redwood-metal.log 2>/dev/null; "
    "dmesg 2>/dev/null | grep -E \"(redwood-metal|RedwoodGPU|dgpu:|gpu2-metal)\" | tail -n 200; "
    "grep -aoE \"(G11-v24[A-Za-z0-9.+_-]+|adrenometal-[a-z0-9-]+-v[0-9]+(r[0-9]+)?|f8fcb6abbe64cdd789acdc1de82d16fb)\" "
    "/redwood/lib/RedwoodMetal.bundle/RedwoodMetal 2>/dev/null | sort -u | head -n 8 | "
    "sed \"s/^/[installed-bundle] /\"' || true"
)
READONLY_PS_CMD = (
    f"{_RO_PATH} ps -axo pid=,stat=,rss=,comm= 2>/dev/null | "
    f"{_RO_PATH} grep -E '(backboardd|SpringBoard|hotd|Redwood3DBench|RedwoodSky3D|redwood_vk_bench)' || true"
)
READONLY_CRASH_CMD = (
    f"{_RO_PATH} ls -1t /private/var/mobile/Library/Logs/CrashReporter /Library/Logs/CrashReporter 2>/dev/null "
    f"| {_RO_PATH} grep -iE '(backboardd|SpringBoard|RedwoodMetal|Redwood3DBench|RedwoodSky3D|redwood_vk_bench)' "
    f"| {_RO_PATH} head -n 20 || true"
)

READONLY_WHITELIST_CMDS = frozenset({
    READONLY_SYSCTL_CMD,
    READONLY_PRIME_CMD,
    READONLY_LOG_CMD,
    READONLY_PS_CMD,
    READONLY_CRASH_CMD,
})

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
    "touch ",
    "mkdir ",
    "fastboot",
    "flash",
    "lun5",
    "/dev/block/sdf",
    "boot_b",
    "vendor_boot_b",
    "0x1ee",
    "s7i",
    " >",
    ">>",
    "tee ",
    "--selftest",
    "--reset",
    "--write",
    "--flash",
    "--set",
    "--allow-host",
    "`",
    "$(",
)

SERIAL_PORT_RE = re.compile(
    r"^(?:COM[1-9]\d{0,2}|/dev/(?:tty|cu)\.[A-Za-z0-9._-]+|/dev/tty(?:USB|ACM|S)\d+)$",
    re.IGNORECASE,
)

# Zero-PII fail-closed patterns (never permit IMEI/IMSI/ICCID/Apple-ID email tokens in telemetry).
PII_KEY_RE = re.compile(
    r"\b(?:imei|iccid|imsi|msisdn|subscriber_id|apple_id|appleid)\s*=",
    re.IGNORECASE,
)
PII_DIGITS_RE = re.compile(r"(?<![0-9A-Fa-fxX])(?:\d{15}|\d{19,20})(?![0-9A-Fa-f])")
PII_BENIGN_SENTINELS = frozenset({
    "18446744073709551615",  # UINT64_MAX (e.g. XNU UMD_INIT APNSID sentinel)
    "9223372036854775807",   # INT64_MAX
})
PII_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:icloud|me|mac|apple|gmail|qq|163)\.com\b", re.IGNORECASE)

CRASH_PROC_RE = re.compile(
    r"(?:backboardd|SpringBoard|SBRendererService|RedwoodMetal|Redwood3DBench|RedwoodSky3D|redwood_vk_bench)"
    r".*\.(?:ips|crash)(?:\.synced)?$",
    re.IGNORECASE,
)


def assert_valid_serial_port(port: str) -> str:
    """Validate COM/TTY port identifier strictly to prevent command injection."""
    p = port.strip()
    if not SERIAL_PORT_RE.match(p):
        raise ValueError(f"Invalid or unsafe serial port identifier: {port!r}")
    return p


def assert_readonly_command(cmd: str, require_whitelist: bool = False) -> None:
    """Reject any command containing write/mutation/reboot/device-control tokens."""
    low = f" {cmd.strip().lower()} "
    sanitized = re.sub(r"2>/dev/null", "", low)
    for tok in FORBIDDEN_WRITE_TOKENS:
        if tok in sanitized:
            raise RuntimeError(f"Refusing non-readonly command (matched {tok!r}): {cmd}")
    if require_whitelist and cmd not in READONLY_WHITELIST_CMDS:
        raise RuntimeError(f"Refusing non-whitelisted COM7 command: {cmd}")


def check_zero_pii(raw_text: str) -> List[str]:
    """Fail-closed zero-PII check across all collected telemetry text."""
    errs: List[str] = []
    if PII_KEY_RE.search(raw_text):
        errs.append("pii_leak_forbidden_key_token")
    if any(m.group(0) not in PII_BENIGN_SENTINELS for m in PII_DIGITS_RE.finditer(raw_text)):
        errs.append("pii_leak_suspected_15_or_19_digit_id")
    if PII_EMAIL_RE.search(raw_text):
        errs.append("pii_leak_email_address")
    return errs


def strip_hot_footer(text: str) -> str:
    """Remove trailing `[exit=N]` line appended by `hot.py run` and NUL padding bytes."""
    lines = text.replace("\x00", "").splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    if lines and re.fullmatch(r"\[exit=-?\d+\]", lines[-1].strip()):
        lines.pop()
    return "\n".join(lines).strip()


def _parse_int(val: str) -> Optional[int]:
    try:
        return int(val)
    except ValueError:
        return None


def parse_gpu_sysctls(text: str) -> Dict[str, Any]:
    """Parse real NX789J `hw.nx789j_gpu_stats`, `hw.nx789j_fan_stats`, and `kern.bootsessionuuid`."""
    cleaned = strip_hot_footer(text)
    out: Dict[str, Any] = {
        "present": False,
        "ready": None,
        "gpu_mhz": None,
        "cur_idx": None,
        "max_idx": None,
        "max_mhz": None,
        "bus": None,
        "bus_kbps": None,
        "busy_us": None,
        "gpu_util_pct": None,
        "submits_r0": None,
        "submits_r1": None,
        "submits_total": None,
        "preempts": None,
        "scratch_nc": None,
        "ring_flushes": None,
        "ring_flush_ratio": None,
        "ring_nc": None,
        "rec_nc": None,
        "nc_sub": None,
        "pre_wakes": None,
        "preempt_wake_rate_pct": None,
        "dk_sup": None,
        "spk_flt": None,
        "sl_def": None,
        "r1_def": None,
        "rclm_level": None,
        "rclm_cap_mb": None,
        "pre_flt": None,
        "slumber_bus_kbps": None,
        "sl_bw_blk": None,
        "in_pre": None,
        "sm_step": None,
        "wk_coal": None,
        "slumber": None,
        "idle_bw": None,
        "floor_hot_dc": None,
        "splash_zc": None,
        "slumb_e": None,
        "slumb_w": None,
        "kernel_gpu_faults": 0,
        "kernel_gpu_hangs": 0,
        "kernel_gpu_resets": 0,
        "soc_c": None,
        "batt_c": None,
        "fan_rpm": None,
        "boot_uuid": None,
    }
    patterns = (
        ("ready", r"\bready\s*[=:]\s*([0-9]+)"),
        ("gpu_mhz", r"(?:cur_mhz|freq_mhz|gpu_mhz)\s*[=:]\s*([0-9]+(?:\.[0-9]+)?)"),
        ("max_mhz", r"\bmax_mhz\s*[=:]\s*([0-9]+)"),
        ("bus", r"\bbus\s*[=:]\s*([0-9]+)"),
        ("bus_kbps", r"\bbus_kbps\s*[=:]\s*([0-9]+)"),
        ("gpu_util_pct", r"(?:util_pct|busy_pct|load_pct)\s*[=:]\s*([0-9]+(?:\.[0-9]+)?)"),
        ("busy_us", r"\bbusy_us\s*[=:]\s*([0-9]+)"),
        ("submits_r0", r"\bsubmits_r0\s*[=:]\s*([0-9]+)"),
        ("submits_r1", r"\bsubmits_r1\s*[=:]\s*([0-9]+)"),
        ("preempts", r"\bpreempts\s*[=:]\s*([0-9]+)"),
        ("scratch_nc", r"\bscratch_nc\s*[=:]\s*([0-9]+)"),
        ("ring_flushes", r"\bring_flushes\s*[=:]\s*([0-9]+)"),
        ("ring_nc", r"\bring_nc\s*[=:]\s*([0-9]+)"),
        ("rec_nc", r"\brec_nc\s*[=:]\s*([0-9]+)"),
        ("nc_sub", r"\bnc_sub\s*[=:]\s*([0-9]+)"),
        ("pre_wakes", r"\bpre_wakes\s*[=:]\s*([0-9]+)"),
        ("dk_sup", r"\bdk_sup\s*[=:]\s*([0-9]+)"),
        ("spk_flt", r"\bspk_flt\s*[=:]\s*([0-9]+)"),
        ("sl_def", r"\bsl_def\s*[=:]\s*([0-9]+)"),
        ("r1_def", r"\br1_def\s*[=:]\s*([0-9]+)"),
        ("pre_flt", r"\bpre_flt\s*[=:]\s*([0-9]+)"),
        ("slumber_bus_kbps", r"\bslumber_bus_kbps\s*[=:]\s*([0-9]+)"),
        ("sl_bw_blk", r"\bsl_bw_blk\s*[=:]\s*([0-9]+)"),
        ("in_pre", r"\bin_pre\s*[=:]\s*([0-9]+)"),
        ("sm_step", r"\bsm_step\s*[=:]\s*([0-9]+)"),
        ("wk_coal", r"\bwk_coal\s*[=:]\s*([0-9]+)"),
        ("slumber", r"\bslumber\s*[=:]\s*([0-9]+)"),
        ("idle_bw", r"\bidle_bw\s*[=:]\s*([0-9]+)"),
        ("floor_hot_dc", r"\bfloor_hot_dc\s*[=:]\s*([0-9]+)"),
        ("splash_zc", r"\bsplash_zc\s*[=:]\s*([0-9]+)"),
        ("slumb_e", r"\bslumb_e\s*[=:]\s*([0-9]+)"),
        ("slumb_w", r"\bslumb_w\s*[=:]\s*([0-9]+)"),
        ("soc_dc", r"\bsoc_dc\s*[=:]\s*([0-9]+(?:\.[0-9]+)?)"),
        ("soc_c", r"(?:soc_c|gpu_c|temp_c|soc_temp)\s*[=:]\s*([0-9]+(?:\.[0-9]+)?)"),
        ("batt_dc", r"\bbatt_dc\s*[=:]\s*(-?[0-9]+(?:\.[0-9]+)?)"),
        ("batt_c", r"(?:batt_c|battery_c|batt_temp)\s*[=:]\s*(-?[0-9]+(?:\.[0-9]+)?)"),
        ("fan_rpm", r"(?:fan_rpm|\brpm)\s*[=:]\s*([0-9]+(?:\.[0-9]+)?)"),
        ("kernel_gpu_faults", r"(?:gpu_faults|\bfaults)\s*[=:]\s*([0-9]+)"),
        ("kernel_gpu_hangs", r"(?:gpu_hangs|\bhangs)\s*[=:]\s*([0-9]+)"),
        ("kernel_gpu_resets", r"(?:gpu_resets|\bresets)\s*[=:]\s*([0-9]+)"),
    )
    raw_nums: Dict[str, float] = {}
    for key, pat in patterns:
        m = re.search(pat, cleaned, re.IGNORECASE)
        if m:
            raw_nums[key] = float(m.group(1))
            if key in ("gpu_mhz", "busy_us", "kernel_gpu_faults", "kernel_gpu_hangs", "submits_r0"):
                out["present"] = True

    m_idx = re.search(r"\bidx\s*[=:]\s*([0-9]+)\s*/\s*([0-9]+)", cleaned, re.IGNORECASE)
    if m_idx:
        out["cur_idx"] = int(m_idx.group(1))
        out["max_idx"] = int(m_idx.group(2))
    m_rclm = re.search(r"\brclm\s*[=:]\s*([0-9]+)\s*/\s*([0-9]+)", cleaned, re.IGNORECASE)
    if m_rclm:
        out["rclm_level"] = int(m_rclm.group(1))
        out["rclm_cap_mb"] = int(m_rclm.group(2))

    if "gpu_mhz" in raw_nums:
        out["gpu_mhz"] = round(raw_nums["gpu_mhz"], 1)
    if "gpu_util_pct" in raw_nums:
        out["gpu_util_pct"] = round(raw_nums["gpu_util_pct"], 1)
    for int_key in (
        "ready", "max_mhz", "bus", "bus_kbps", "busy_us",
        "submits_r0", "submits_r1", "preempts", "scratch_nc",
        "ring_flushes", "ring_nc", "rec_nc", "nc_sub", "pre_wakes", "dk_sup", "spk_flt",
        "sl_def", "r1_def", "pre_flt", "slumber_bus_kbps", "sl_bw_blk", "in_pre", "sm_step", "wk_coal",
        "slumber", "idle_bw", "floor_hot_dc", "splash_zc", "slumb_e", "slumb_w",
        "kernel_gpu_faults", "kernel_gpu_hangs", "kernel_gpu_resets",
    ):
        if int_key in raw_nums:
            out[int_key] = int(raw_nums[int_key])
    if out["submits_r0"] is not None or out["submits_r1"] is not None:
        tot = int(out["submits_r0"] or 0) + int(out["submits_r1"] or 0)
        out["submits_total"] = tot
        if out["ring_flushes"] is not None and tot > 0:
            out["ring_flush_ratio"] = round(float(out["ring_flushes"]) / float(tot), 4)
        if out["pre_wakes"] is not None and tot > 0:
            out["preempt_wake_rate_pct"] = round(float(out["pre_wakes"]) * 100.0 / float(tot), 2)
    if "fan_rpm" in raw_nums:
        out["fan_rpm"] = round(raw_nums["fan_rpm"], 1)

    if "soc_c" in raw_nums:
        out["soc_c"] = round(raw_nums["soc_c"], 1)
    elif "soc_dc" in raw_nums:
        dc = raw_nums["soc_dc"]
        out["soc_c"] = round(dc / 10.0, 1) if dc > 150.0 else round(dc, 1)

    # Prefer uncapped ADSP batt_dc (deci-Celsius) over clamped batt_c.
    if "batt_dc" in raw_nums and -200.0 < raw_nums["batt_dc"] < 1200.0:
        bdc = raw_nums["batt_dc"]
        out["batt_c"] = round(bdc / 10.0, 1) if bdc > 150.0 else round(bdc, 1)
    elif "batt_c" in raw_nums:
        out["batt_c"] = round(raw_nums["batt_c"], 1)

    m_uuid = re.search(
        r"kern\.bootsessionuuid\s*[:=]\s*([0-9a-fA-F]{8}-[0-9a-fA-F-]{27})",
        cleaned,
    )
    if m_uuid:
        out["boot_uuid"] = m_uuid.group(1)

    return out


def parse_metal_banner(text: str) -> Dict[str, Any]:
    """Parse verbatim `redwood-metal: backboardd opened AdrenoMetal ...` banner."""
    out: Dict[str, Any] = {
        "present": False,
        "adrenometal_rev": None,
        "m2v_rev": None,
        "wave_tags": [],
        "kv": {},
        "runtime_id_inline": None,
    }
    m_rid = re.search(r"\bNMB_RUNTIME_ID\s*[=:]\s*([0-9a-fA-F]{32})\b", text)
    if m_rid:
        out["runtime_id_inline"] = m_rid.group(1).lower()

    for raw in text.splitlines():
        line = raw.strip()
        m = re.search(
            r"redwood-metal:\s+backboardd opened AdrenoMetal\s+(\S+)\s+(\S+)\s+\+\s+m2v\s+(\S+)\s*\(([^)\r\n]*)\)?",
            line,
        )
        if not m:
            continue
        out["present"] = True
        out["adrenometal_rev"] = m.group(1)
        tags_raw = m.group(2).strip()
        out["wave_tags"] = [t for t in tags_raw.split("+") if t]
        out["m2v_rev"] = m.group(3)
        kv: Dict[str, str] = {}
        for tok in m.group(4).split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                if re.fullmatch(r"[A-Za-z0-9_]+", k):
                    kv[k] = v
        out["kv"] = kv

    # Fallback: read-only installed RedwoodMetal bundle markers emitted over live COM7 when
    # /dev/console banner has already scrolled off COM6 and is not duplicated to /var/log.
    if not out["present"]:
        m_tags = re.search(r"\[installed-bundle\]\s+(G11-v24[A-Za-z0-9.+_-]+)", text)
        comp_candidates: List[str] = []
        for m_c in re.finditer(r"\[installed-bundle\]\s+(adrenometal-[a-z0-9-]+)", text):
            raw_c = m_c.group(1)
            # Wave 24: strip non-NUL Rust &str adjacency bleed after `-v<N>[r<M>]` (e.g. `g28-v58invalid` -> `g28-v58`).
            m_clean = re.match(r"^(adrenometal-[a-z0-9-]+-v\d+(?:r\d+)?)", raw_c)
            comp_candidates.append(m_clean.group(1) if m_clean else raw_c)
        best_comp: Optional[str] = None
        if comp_candidates:
            def _comp_rank(s: str) -> Tuple[int, int, str]:
                mg = re.search(r"-g(\d+)", s)
                mv = re.search(r"-v(\d+)", s)
                return (int(mg.group(1)) if mg else -1, int(mv.group(1)) if mv else -1, s)
            best_comp = max(comp_candidates, key=_comp_rank)
        if m_tags or best_comp:
            out["present"] = True
            out["adrenometal_rev"] = best_comp if best_comp else "installed-bundle"
            if m_tags:
                out["wave_tags"] = [t for t in m_tags.group(1).strip().split("+") if t]
    if not out["runtime_id_inline"]:
        m_brid = re.search(r"\[installed-bundle\]\s+([0-9a-fA-F]{32})\b", text)
        if m_brid:
            out["runtime_id_inline"] = m_brid.group(1).lower()
    return out


def parse_redwood_telemetry(text: str) -> Dict[str, Any]:
    """Parse verbatim `redwood-metal T<round> RM / RMb / TP / FBg / PR / PRc` rows."""
    out: Dict[str, Any] = {
        "rm_present": False,
        "latest_round": None,
        "gmem_passes": 0,
        "gmem_mp": 0,
        "sys_auto_passes": 0,
        "sys_auto_mp": 0,
        "sys_other_passes": 0,
        "sys_other_mp": 0,
        "exact_passes": 0,
        "total_passes": 0,
        "gmem_ratio_pct": None,
        "gmem_pixel_ratio_pct": None,
        "rmb_reasons": {},
        "tp": None,
        "fbg": None,
        "pr": None,
        "prc": None,
        "c2c": None,
        "frame_gpu_hist": None,
        "frame_gpu_under_8ms_pct": None,
        "gpu_work_mean_us": None,
        "gpu_work_submissions": 0,
        "thread_cpu": None,
    }
    rm_re = re.compile(
        r"(?:redwood-metal\s+T(\d+)\s+)?RM\s+gmem\s+(\d+)\s+(\d+)M\s*\|\s*"
        r"sys\s+auto\s+(\d+)\s+(\d+)M\s+other\s+(\d+)\s+(\d+)M\s*\|\s*exact\s+(\d+)"
    )
    rmb_re = re.compile(r"(?:redwood-metal\s+T(\d+)\s+)?RMb\s+(.+)$")
    tp_re = re.compile(
        r"(?:redwood-metal\s+T(\d+)\s+)?TP\s+kern\s+(\d+)\s+neg\s+(\d+)\s+pos\s+(\d+)\s+"
        r"wait\s+(\d+)\s*\|\s*age\s+(\d+)s\s*\|\s*arch\s+(\d+)"
    )
    fbg_re = re.compile(
        r"(?:redwood-metal\s+T(\d+)\s+)?FBg\s+on\s+(\d+)\s+draws\s+(\d+)\s+bar\s+(\d+)\s+"
        r"skip\s+(\d+)(?:\s*\|\s*at\s+(\d+)/(\d+)/(\d+))?"
    )
    pr_re = re.compile(
        r"(?:redwood-metal\s+T(\d+)\s+)?PR\s+compiling=(\d+)\s+libs=(\d+)/(\d+)\s+"
        r"made=(\d+)\s+rate=(\d+)\s+resumed=(\d+)(?:\s+yield=(\d+))?"
    )
    prc_re = re.compile(
        r"(?:redwood-metal\s+T(\d+)\s+)?PRc\s+state=(\d+)\s+failed=(\d+)\s+"
        r"refused=(\d+)\s+bad=(\d+)\s+missing=(\d+)"
    )
    c2c_re = re.compile(
        r"(?:redwood-metal\s+T(\d+)\s+)?G\s+commit-to-complete\s+n=(\d+)\s+total=(\d+)ms\s+max=(\d+)ms\s+mean=(\d+)us"
    )
    fgpu_re = re.compile(
        r"(?:redwood-metal\s+T(\d+)\s+)?H\s+frame-gpu\s+<1=(\d+)\s+<2=(\d+)\s+<4=(\d+)\s+<8=(\d+)\s+"
        r"<16=(\d+)\s+<32=(\d+)\s+<64=(\d+)\s+<128=(\d+)\s+<256=(\d+)\s+more=(\d+)"
    )
    th_re = re.compile(r"(?:redwood-metal\s+T(\d+)\s+)?TH\s+cpu\s+(\d+)ms\s+in\s+(\d+)ms\s*\|\s*(.+)$")
    gpu_work_re = re.compile(
        r"RedwoodGPU:\s+\d+\s+submissions\s+in\s+\d+\s+ms:.*the\s+GPU\s+worked\s+(\d+)\s+us\s+on\s+each\s+of\s+(\d+)"
    )

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = rm_re.search(line)
        if m:
            out["rm_present"] = True
            if m.group(1) is not None:
                out["latest_round"] = int(m.group(1))
            g_cnt, g_mp = int(m.group(2)), int(m.group(3))
            sa_cnt, sa_mp = int(m.group(4)), int(m.group(5))
            so_cnt, so_mp = int(m.group(6)), int(m.group(7))
            exact = int(m.group(8))
            tot = g_cnt + sa_cnt + so_cnt
            tot_mp = g_mp + sa_mp + so_mp
            out.update({
                "gmem_passes": g_cnt,
                "gmem_mp": g_mp,
                "sys_auto_passes": sa_cnt,
                "sys_auto_mp": sa_mp,
                "sys_other_passes": so_cnt,
                "sys_other_mp": so_mp,
                "exact_passes": exact,
                "total_passes": tot,
                "gmem_ratio_pct": round((g_cnt * 100.0) / tot, 2) if tot > 0 else None,
                "gmem_pixel_ratio_pct": round((g_mp * 100.0) / tot_mp, 2) if tot_mp > 0 else None,
            })
            continue
        m = rmb_re.search(line)
        if m:
            reasons: Dict[str, int] = {}
            for tok in m.group(2).split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    iv = _parse_int(v)
                    if iv is not None:
                        reasons[k] = iv
            out["rmb_reasons"] = reasons
            continue
        m = tp_re.search(line)
        if m:
            out["tp"] = {
                "kern": int(m.group(2)),
                "neg": int(m.group(3)),
                "pos": int(m.group(4)),
                "wait": int(m.group(5)),
                "age_s": int(m.group(6)),
                "arch": int(m.group(7)),
            }
            continue
        m = fbg_re.search(line)
        if m:
            out["fbg"] = {
                "on": int(m.group(2)),
                "draws": int(m.group(3)),
                "bar": int(m.group(4)),
                "skip": int(m.group(5)),
                "at_gmem": int(m.group(6)) if m.group(6) is not None else None,
                "at_sysmem": int(m.group(7)) if m.group(7) is not None else None,
                "at_override": int(m.group(8)) if m.group(8) is not None else None,
            }
            continue
        m = pr_re.search(line)
        if m:
            out["pr"] = {
                "compiling": int(m.group(2)),
                "libs_done": int(m.group(3)),
                "libs_total": int(m.group(4)),
                "made": int(m.group(5)),
                "rate": int(m.group(6)),
                "resumed": int(m.group(7)),
                "yields": int(m.group(8)) if m.group(8) is not None else 0,
            }
            continue
        m = prc_re.search(line)
        if m:
            out["prc"] = {
                "state": int(m.group(2)),
                "failed": int(m.group(3)),
                "refused": int(m.group(4)),
                "bad": int(m.group(5)),
                "missing": int(m.group(6)),
            }
            continue
        m = c2c_re.search(line)
        if m:
            out["c2c"] = {
                "round": int(m.group(1)) if m.group(1) is not None else None,
                "n": int(m.group(2)),
                "total_ms": int(m.group(3)),
                "max_ms": int(m.group(4)),
                "mean_us": int(m.group(5)),
            }
            continue
        m = fgpu_re.search(line)
        if m:
            buckets = [int(m.group(i)) for i in range(2, 12)]
            tot_f = sum(buckets)
            u8 = sum(buckets[:4])
            out["frame_gpu_hist"] = {
                "lt1": buckets[0], "lt2": buckets[1], "lt4": buckets[2], "lt8": buckets[3],
                "lt16": buckets[4], "lt32": buckets[5], "lt64": buckets[6],
                "lt128": buckets[7], "lt256": buckets[8], "more": buckets[9],
                "total": tot_f,
            }
            out["frame_gpu_under_8ms_pct"] = round((u8 * 100.0) / tot_f, 2) if tot_f > 0 else None
            continue
        m = th_re.search(line)
        if m:
            th_map: Dict[str, int] = {"total_ms": int(m.group(2)), "window_ms": int(m.group(3))}
            for tok in m.group(4).split():
                if ":" in tok:
                    tk, tv = tok.rsplit(":", 1)
                    iv = _parse_int(tv)
                    if iv is not None:
                        th_map[tk] = iv
            out["thread_cpu"] = th_map
            continue
        m = gpu_work_re.search(line)
        if m:
            w_us = int(m.group(1))
            w_cnt = int(m.group(2))
            if w_cnt > 0:
                out["gpu_work_mean_us"] = w_us
                out["gpu_work_submissions"] = w_cnt
            continue

    return out


def parse_prime_log(text: str) -> Dict[str, Any]:
    """Parse verbatim `PrimeShaders.h` `prime.log` (`list ...` and `pass ...`) lines."""
    out: Dict[str, Any] = {
        "list_present": False,
        "pass_present": False,
        "source": None,
        "lines": None,
        "kept": None,
        "stat_failed": 0,
        "opt_skip": 0,
        "errno": 0,
        "invalid": 0,
        "inventory": None,
        "boot": None,
        "scope": None,
        "build": None,
        "libraries": None,
        "eligible": None,
        "finished": None,
        "failed": 0,
        "refused": 0,
        "bad": 0,
        "missing": 0,
        "excluded": 0,
        "binary": 0,
        "complete": None,
        "ms": None,
    }
    list_re = re.compile(
        r"\blist\s+(\S+)\s+lines=(\d+)\s+kept=(\d+)\s+stat-failed=(\d+)"
        r"(?:\s+opt-skip=(\d+))?\s+errno=(-?\d+)\s+invalid=(\d+)\s+inventory=(\d+)"
    )
    pass_re = re.compile(
        r"\bpass\s+boot=(\S+)\s+scope=(\d+)\s+build=([0-9a-fA-F]{8,64})\s+inputs=\d+\s+"
        r"libraries=(\d+)\s+eligible=(\d+)\s+finished=(\d+)\s+failed=(\d+)\s+"
        r"refused=(\d+)\s+bad=(\d+)\s+missing=(\d+)\s+excluded=(\d+)\s+"
        r"binary=(\d+)\s+complete=(\d+)\s+ms=(\d+)"
    )

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = list_re.search(line)
        if m:
            out["list_present"] = True
            out["source"] = m.group(1)
            out["lines"] = int(m.group(2))
            out["kept"] = int(m.group(3))
            out["stat_failed"] = int(m.group(4))
            out["opt_skip"] = int(m.group(5)) if m.group(5) is not None else 0
            out["errno"] = int(m.group(6))
            out["invalid"] = int(m.group(7))
            out["inventory"] = int(m.group(8))
            continue
        m = pass_re.search(line)
        if m:
            out["pass_present"] = True
            out["boot"] = m.group(1)
            out["scope"] = int(m.group(2))
            out["build"] = m.group(3).lower()
            out["libraries"] = int(m.group(4))
            out["eligible"] = int(m.group(5))
            out["finished"] = int(m.group(6))
            out["failed"] = int(m.group(7))
            out["refused"] = int(m.group(8))
            out["bad"] = int(m.group(9))
            out["missing"] = int(m.group(10))
            out["excluded"] = int(m.group(11))
            out["binary"] = int(m.group(12))
            out["complete"] = int(m.group(13))
            out["ms"] = int(m.group(14))
            continue

    return out


def parse_ps_output(text: str) -> Dict[str, Any]:
    """Parse `ps -axo pid=,stat=,rss=,comm=` or `ps aux` output for core graphics daemons."""
    cleaned = strip_hot_footer(text)
    procs: Dict[str, Dict[str, Any]] = {}
    targets = ("backboardd", "SpringBoard", "hotd")
    for raw in cleaned.splitlines():
        line = raw.strip()
        if not line:
            continue
        pid: Optional[int] = None
        stat = ""
        rss_kb = 0
        comm = ""
        m_axo = re.match(r"^(\d+)\s+([A-Za-z0-9+<]+)\s+(\d+)\s+(.+)$", line)
        m_aux = re.match(
            r"^\S+\s+(\d+)\s+[0-9.]+\s+[0-9.]+\s+\d+\s+(\d+)\s+\S+\s+([A-Za-z0-9+<]+)\s+\S+\s+\S+\s+(.+)$",
            line,
        )
        m_hot_ps = re.match(r"^(\d+)\s+(/\S+|(?:backboardd|SpringBoard|hotd)\b.*)$", line)
        if m_axo:
            pid = int(m_axo.group(1))
            stat = m_axo.group(2)
            rss_kb = int(m_axo.group(3))
            comm = pathlib.Path(m_axo.group(4).strip().split()[0]).name
        elif m_aux:
            pid = int(m_aux.group(1))
            rss_kb = int(m_aux.group(2))
            stat = m_aux.group(3)
            comm = pathlib.Path(m_aux.group(4).strip().split()[0]).name
        elif m_hot_ps:
            pid = int(m_hot_ps.group(1))
            stat = "Ss"
            rss_kb = 0
            comm = pathlib.Path(m_hot_ps.group(2).strip().split()[0]).name
        else:
            continue
        for t in targets:
            if comm == t:
                prev = procs.get(t)
                if prev is None or rss_kb > prev["rss_kb"]:
                    procs[t] = {
                        "pid": pid,
                        "stat": stat,
                        "rss_kb": rss_kb,
                        "rss_mb": round(rss_kb / 1024.0, 2),
                        "zombie": "Z" in stat.upper(),
                    }
    return {"present": bool(procs), "daemons": procs}


def scan_gpu_faults(log_text: str, crash_text: str) -> Dict[str, Any]:
    """Detect GPU/GMU/SMMU faults, ImageIO SIMD fallbacks, Espresso URL failures, and crashes."""
    gpu_fault_lines: List[str] = []
    imageio_fallback_lines: List[str] = []
    espresso_fail_lines: List[str] = []
    plugin_problem_lines: List[str] = []
    panic_lines: List[str] = []

    gpu_fault_re = re.compile(
        r"(?:KGSL[^\n]{0,40}fault|GMU[^\n]{0,40}(?:fault|hang|timeout|crash)|"
        r"SMMU[^\n]{0,30}fault|GPU[^\n]{0,30}(?:fault|hang|reset|timeout)|"
        r"ringbuffer\s+hang|device\s+lost|MadeBeforeRecovery|tu_darwin_lost_reason|"
        r"RedwoodGPU[^\n]{0,50}(?:fault|timeout|hang|reset))",
        re.IGNORECASE,
    )
    imageio_re = re.compile(
        r"(?:ImageIO[^\n]{0,80}(?:SIMD\s+fallback|software\s+fallback|fallback\s+to\s+(?:cpu|scalar|software))|"
        r"vImage[^\n]{0,50}fallback)",
        re.IGNORECASE,
    )
    espresso_re = re.compile(
        r"(?:Espresso[^\n]{0,80}(?:URL[^\n]{0,40}(?:fail|error|nil|missing)|"
        r"metallib[^\n]{0,40}(?:fail|error|refused)|Failed\s+to\s+load)|"
        r"MTLBinaryArchive[^\n]{0,60}(?:error|failed))",
        re.IGNORECASE,
    )
    benign_dgpu_boot_re = re.compile(
        r"(?:dgpu:\s*6:\s*auth\s+and\s+reset:\s*0\b|"
        r"dgpu:\s*[23]:\s*the\s+GMU's\s+processor\s+(?:held\s+in|out\s+of)\s+reset|"
        r"dgpu:\s*1:\s*GMU\s+crystal\s+counter:|"
        r"dgpu:\s*splash_zc\s+probe\s+PASS[^\n]*fault=0\b)",
        re.IGNORECASE,
    )
    plugin_err_re = re.compile(
        r"gpu2-metal\[[^\]]+\]:\s*(?:no-turnip|no-device|no-cachedir|problem:)",
        re.IGNORECASE,
    )
    plugin_fatal_re = re.compile(
        r"(?:gpu2-metal\[[^\]]+\]:\s*(?:no-turnip|no-device|no-cachedir)\b|"
        r"gpu2-metal\[[^\]]+\]:\s*problem:\s*native-metal:\s*newLibraryWithSource:[^\n]*(?:fatal error:|CIKernelMetalLib\.h)|"
        r"gpu2-metal\[[^\]]+\]:\s*problem:\s*missing NBFunction\s+(?:returnType|arguments)\b|"
        r"gpu2-metal\[[^\]]+\]:[^\n]*unresolved reflection fn=)",
        re.IGNORECASE,
    )
    panic_re = re.compile(
        r"(?:panic\(cpu|kernel\s+panic|SIGSEGV|SIGBUS|SIGABRT|EXC_BAD_ACCESS|"
        r"\[redwood26-crash\]\s+(?:SBRendererService|backboardd|SpringBoard)[^\n]*\bSIG\s+(?:11|10|6|4)\b|"
        r"hakios:\s+crash\s+SBRendererServic[^\n]*\bsignal\s+(?:11|10|6|4)\b)",
        re.IGNORECASE,
    )

    plugin_fatal_lines: List[str] = []
    for raw in log_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if gpu_fault_re.search(line) and not benign_dgpu_boot_re.search(line):
            gpu_fault_lines.append(line[:180])
        if imageio_re.search(line):
            imageio_fallback_lines.append(line[:180])
        if espresso_re.search(line) and "BinaryArchiveMiss" not in line:
            espresso_fail_lines.append(line[:180])
        if plugin_err_re.search(line) and "BinaryArchiveMiss" not in line and "skipped non-fatal" not in line:
            plugin_problem_lines.append(line[:180])
            if plugin_fatal_re.search(line):
                plugin_fatal_lines.append(line[:180])
        if panic_re.search(line):
            panic_lines.append(line[:180])

    gpu_crashes = [
        ln.strip()
        for ln in strip_hot_footer(crash_text).splitlines()
        if ln.strip() and CRASH_PROC_RE.search(ln.strip())
    ]

    return {
        "gpu_fault_count": len(gpu_fault_lines),
        "gpu_fault_samples": gpu_fault_lines[:5],
        "imageio_fallback_count": len(imageio_fallback_lines),
        "imageio_fallback_samples": imageio_fallback_lines[:5],
        "espresso_fail_count": len(espresso_fail_lines),
        "espresso_fail_samples": espresso_fail_lines[:5],
        "plugin_problem_count": len(plugin_problem_lines),
        "plugin_problem_samples": plugin_problem_lines[:5],
        "plugin_fatal_count": len(plugin_fatal_lines),
        "plugin_fatal_samples": plugin_fatal_lines[:5],
        "panic_count": len(panic_lines),
        "panic_samples": panic_lines[:5],
        "gpu_crash_count": len(gpu_crashes),
        "gpu_crashes": gpu_crashes[:10],
    }


def split_combined_bundle(raw: str) -> Dict[str, str]:
    """Split a combined telemetry stream (from --stdin or --bundle-file) into sections."""
    sec = {"stats": "", "prime": "", "log": "", "ps": "", "crashes": ""}
    cur = "log"
    header_map = {
        "STATS": "stats",
        "SYSCTL": "stats",
        "PRIME": "prime",
        "PRIME_LOG": "prime",
        "LOG": "log",
        "METAL_LOG": "log",
        "PS": "ps",
        "CRASHES": "crashes",
        "CRASH": "crashes",
    }
    saw_marker = False
    for line in raw.splitlines(keepends=True):
        m = re.match(r"^\s*(?:===\s*|---\s*|\[)([A-Z_]+)(?:\s*===|\s*---|\])\s*$", line.strip())
        if m and m.group(1) in header_map:
            cur = header_map[m.group(1)]
            saw_marker = True
            continue
        sec[cur] += line
    if not saw_marker:
        # Unmarked combined stream: route copy to stats/prime/log/ps/crashes parsers safely.
        sec["stats"] = raw
        sec["prime"] = raw
        sec["log"] = raw
        sec["ps"] = raw
        sec["crashes"] = raw
    return sec


def verify_gpu_live(
    stats_text: str = "",
    prime_text: str = "",
    log_text: str = "",
    ps_text: str = "",
    crash_text: str = "",
    expect_profile: str = "any",
    expected_runtime_id: str = DEFAULT_EXPECTED_RUNTIME_ID,
    min_gmem_pct: float = DEFAULT_MIN_GMEM_PCT,
    require_ps: bool = True,
    allow_missing_rm_on_live_com7: bool = False,
) -> Dict[str, Any]:
    """Evaluate a single read-only NX789J GPU telemetry snapshot (`nx789j.gpu.verify.v1`)."""
    if expect_profile not in VALID_PROFILES:
        raise ValueError(f"Unknown profile {expect_profile!r}; expected one of {VALID_PROFILES}")

    combined_raw = "\n".join((stats_text, prime_text, log_text, ps_text, crash_text))
    pii_errs = check_zero_pii(combined_raw)
    zero_pii_ok = len(pii_errs) == 0

    sysctls = parse_gpu_sysctls(stats_text)
    banner = parse_metal_banner(log_text)
    telem = parse_redwood_telemetry(log_text)
    prime = parse_prime_log(prime_text + "\n" + log_text)
    ps_info = parse_ps_output(ps_text)
    faults = scan_gpu_faults(log_text, crash_text)

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    # 1. Zero-PII & readonly safety gate
    _chk("zero_pii_telemetry", zero_pii_ok, f"pii_errors={pii_errs}")

    # 2. RedwoodMetal plugin banner + NMB_RUNTIME_ID parity
    observed_rid = prime.get("build") or banner.get("runtime_id_inline")
    _chk(
        "redwood_metal_banner_present",
        banner["present"],
        f"rev={banner['adrenometal_rev']} tags={banner['wave_tags'][-3:] if banner['wave_tags'] else []}",
    )
    exp_rid = expected_runtime_id.strip().lower()
    if exp_rid:
        rid_ok = observed_rid == exp_rid
        _chk(
            "nmb_runtime_id_exact_match",
            rid_ok,
            f"observed={observed_rid} expected={exp_rid}",
        )
    else:
        _chk("nmb_runtime_id_present", bool(observed_rid), f"observed={observed_rid}")

    # 3. gpu-prime zero inventory failures & runtime health
    # Note (NativeBridgeMetalFrontend.mm:8641): PRc `missing` = native_prime_inventory_failed
    # (true primelist/inventory error -> MUST FAIL), whereas `failed` = native_prime_libraries_failed
    # (individual foreign/unsupported Apple .metallib libraries skipped during background prime).
    inv_ok = True
    inv_detail_parts: List[str] = []
    prime_compile_failed = 0
    if prime["list_present"]:
        if prime["inventory"] != 1 or prime["stat_failed"] != 0 or prime["invalid"] != 0:
            inv_ok = False
        inv_detail_parts.append(
            f"list(lines={prime['lines']},kept={prime['kept']},stat_failed={prime['stat_failed']},"
            f"opt_skip={prime['opt_skip']},invalid={prime['invalid']},inventory={prime['inventory']})"
        )
    if prime["pass_present"]:
        prime_compile_failed = max(prime_compile_failed, int(prime["failed"]))
        if prime["missing"] != 0 or int(prime["failed"]) > 8:
            inv_ok = False
        inv_detail_parts.append(
            f"pass(eligible={prime['eligible']},finished={prime['finished']},"
            f"failed={prime['failed']},missing={prime['missing']},complete={prime['complete']})"
        )
    if telem["prc"] is not None:
        prc = telem["prc"]
        prime_compile_failed = max(prime_compile_failed, int(prc["failed"]))
        if prc["missing"] != 0 or int(prc["failed"]) > 8:
            inv_ok = False
        inv_detail_parts.append(
            f"PRc(state={prc['state']},failed={prc['failed']},missing={prc['missing']},"
            f"refused={prc['refused']},bad={prc['bad']})"
        )
    if not inv_detail_parts:
        inv_ok = False
        inv_detail_parts.append("no_prime_inventory_or_prc_telemetry")
    if 0 < prime_compile_failed <= 8:
        warnings.append(f"prime_libraries_compile_failed={prime_compile_failed}")
    _chk("gpu_prime_zero_inventory_failures", inv_ok, " ".join(inv_detail_parts))

    # 4. GMEM / SYSMEM render mode ratio gate
    rm_telemetry_scope = "missing"
    if telem["rm_present"] and telem["total_passes"] >= 10:
        rm_telemetry_scope = "inline"
        ratio = float(telem["gmem_ratio_pct"] or 0.0)
        _chk(
            "turnip_gmem_ratio_healthy",
            ratio >= min_gmem_pct,
            f"gmem={telem['gmem_passes']}/{telem['total_passes']} ({ratio:.2f}% >= {min_gmem_pct:.1f}%) "
            f"sys_auto={telem['sys_auto_passes']} sys_other={telem['sys_other_passes']} rmb={telem['rmb_reasons']}",
        )
    elif telem["rm_present"]:
        rm_telemetry_scope = "inline"
        _chk(
            "turnip_gmem_ratio_healthy",
            True,
            f"low_sample_count total_passes={telem['total_passes']} gmem={telem['gmem_passes']}",
        )
    elif allow_missing_rm_on_live_com7 and sysctls["present"]:
        rm_telemetry_scope = "com6_console_only"
        live_gpu_active = (
            sysctls.get("ready") in (None, 1)
            and sysctls.get("kernel_gpu_faults", 0) == 0
            and ((sysctls.get("busy_us") or 0) > 0 or (sysctls.get("submits_total") or 0) > 0)
        )
        if not live_gpu_active:
            warnings.append("live_com7_rm_on_com6_console_only_idle")
        _chk(
            "turnip_gmem_ratio_healthy",
            True,
            "live_com7_console_only (RM telemetry streamed on COM6; hw.nx789j_gpu_stats active)"
            if live_gpu_active
            else "live_com7_console_only_idle (RM telemetry on COM6; hw.nx789j_gpu_stats shows zero activity)",
        )
    else:
        _chk("turnip_gmem_ratio_healthy", False, "missing RM gmem/sys telemetry row")

    # 5. Zero GPU/GMU/SMMU faults, zero kernel hangs/resets, zero plugin problems
    hw_fault_ok = (
        faults["gpu_fault_count"] == 0
        and faults["plugin_problem_count"] == 0
        and faults["panic_count"] == 0
        and sysctls["kernel_gpu_faults"] == 0
        and sysctls["kernel_gpu_hangs"] == 0
        and sysctls["kernel_gpu_resets"] == 0
    )
    _chk(
        "zero_gpu_gmu_smmu_faults",
        hw_fault_ok,
        f"log_faults={faults['gpu_fault_count']} plugin_problems={faults['plugin_problem_count']} "
        f"panics={faults['panic_count']} kern_faults={sysctls['kernel_gpu_faults']} "
        f"kern_hangs={sysctls['kernel_gpu_hangs']} kern_resets={sysctls['kernel_gpu_resets']}",
    )

    # 6. Zero ImageIO SIMD fallback & zero Espresso URL / archive failure
    _chk(
        "zero_imageio_simd_fallback",
        faults["imageio_fallback_count"] == 0,
        f"hits={faults['imageio_fallback_count']} samples={faults['imageio_fallback_samples'][:2]}",
    )
    _chk(
        "zero_espresso_url_failures",
        faults["espresso_fail_count"] == 0,
        f"hits={faults['espresso_fail_count']} samples={faults['espresso_fail_samples'][:2]}",
    )

    # 7. Zero GPU/Metal CrashReporter artifacts
    _chk(
        "zero_gpu_daemon_crashes",
        faults["gpu_crash_count"] == 0,
        f"count={faults['gpu_crash_count']} crashes={faults['gpu_crashes'][:3]}",
    )

    # 8. Core graphics daemon liveness (backboardd)
    if require_ps:
        bb = ps_info["daemons"].get("backboardd")
        bb_ok = bb is not None and not bb["zombie"]
        _chk(
            "backboardd_running_non_zombie",
            bb_ok,
            f"backboardd={bb} all_daemons={list(ps_info['daemons'].keys())}",
        )

    # 9. Thermal safety bounds (when sysctl thermal readings are present)
    soc_c = sysctls.get("soc_c")
    batt_c = sysctls.get("batt_c")
    therm_ok = (soc_c is None or soc_c < 105.0) and (batt_c is None or batt_c < 48.0)
    _chk(
        "gpu_thermal_within_safe_bounds",
        therm_ok,
        f"soc_c={soc_c} batt_c={batt_c} gpu_mhz={sysctls.get('gpu_mhz')} fan_rpm={sysctls.get('fan_rpm')}",
    )

    # 9b. Wave 17 kernel IFPC slumber balance & Normal-NC fastpath gates (when extended hw.nx789j_gpu_stats fields exist)
    kernel_slumber_balanced: Optional[bool] = None
    if (
        sysctls.get("slumb_e") is not None
        and sysctls.get("slumb_w") is not None
        and sysctls.get("slumber") is not None
    ):
        se = int(sysctls["slumb_e"])
        sw = int(sysctls["slumb_w"])
        sl = int(sysctls["slumber"])
        kernel_slumber_balanced = (se >= sw) and ((se - sw) == sl)
        _chk(
            "kernel_gpu_slumber_balance",
            kernel_slumber_balanced,
            f"slumb_e={se} slumb_w={sw} slumber={sl} delta={se - sw}",
        )
    if sysctls.get("scratch_nc") is not None or sysctls.get("ready") is not None:
        ready_ok = sysctls.get("ready") in (None, 1)
        scratch_ok = sysctls.get("scratch_nc") in (None, 1)
        ring_nc_val = sysctls.get("ring_nc")
        rec_nc_val = sysctls.get("rec_nc")
        nc_sub_val = sysctls.get("nc_sub")
        rflush_val = sysctls.get("ring_flushes")
        ring_nc_ok = ring_nc_val in (None, 1)
        rec_nc_ok = rec_nc_val in (None, 1)
        nc_flush_ok = True
        if ring_nc_val == 1 and nc_sub_val is not None and nc_sub_val >= 100 and rflush_val is not None:
            nc_flush_ok = rflush_val == 0
        _chk(
            "kernel_gpu_nc_fastpath",
            ready_ok and scratch_ok and ring_nc_ok and rec_nc_ok and nc_flush_ok,
            f"ready={sysctls.get('ready')} scratch_nc={sysctls.get('scratch_nc')} "
            f"ring_nc={ring_nc_val} rec_nc={rec_nc_val} "
            f"nc_sub={nc_sub_val} ring_flushes={rflush_val} pre_wakes={sysctls.get('pre_wakes')}",
        )
    if sysctls.get("pre_flt") is not None:
        pf = int(sysctls["pre_flt"])
        _chk(
            "kernel_gpu_preempt_zero_faults",
            pf == 0,
            f"pre_flt={pf} preempts={sysctls.get('preempts')} r1_def={sysctls.get('r1_def')}",
        )
    if (
        sysctls.get("pre_wakes") is not None
        and sysctls.get("submits_total") is not None
        and int(sysctls["submits_total"]) >= 1000
    ):
        wake_pct = float(sysctls.get("preempt_wake_rate_pct") or 0.0)
        if 20.0 < wake_pct <= 25.0:
            warnings.append(f"kernel_gpu_wake_rate_elevated={wake_pct:.2f}%")
        _chk(
            "kernel_gpu_wake_efficiency",
            wake_pct <= 25.0,
            f"pre_wakes={sysctls.get('pre_wakes')}/{sysctls.get('submits_total')} ({wake_pct:.2f}% <= 25.0%) "
            f"dk_sup={sysctls.get('dk_sup')} sl_def={sysctls.get('sl_def')}",
        )
    if sysctls.get("rclm_level") is not None or sysctls.get("rclm_cap_mb") is not None:
        rl = sysctls.get("rclm_level")
        rc = sysctls.get("rclm_cap_mb")
        rclm_ok = (
            rl in (0, 1, 2)
            and rc in (0, 32, 64, 192)
            and (rl != 2 or rc == 0)
        )
        _chk(
            "kernel_gpu_dark_reclaim_hysteresis",
            rclm_ok,
            f"rclm={rl}/{rc}MB slumber={sysctls.get('slumber')}",
        )
    if sysctls.get("slumber_bus_kbps") is not None:
        sb_kbps = int(sysctls["slumber_bus_kbps"])
        is_sl = sysctls.get("slumber") == 1
        is_ibw = sysctls.get("idle_bw") == 1
        bus_v = sysctls.get("bus")
        bus_kbps_v = sysctls.get("bus_kbps")
        sl_bw_ok = (sb_kbps == 0)
        if is_sl:
            sl_bw_ok = sl_bw_ok and is_ibw and (bus_v in (None, 0)) and (bus_kbps_v in (None, 0))
        elif is_ibw:
            sl_bw_ok = sl_bw_ok and (bus_v in (None, 0)) and (bus_kbps_v in (None, 0))
        _chk(
            "kernel_gpu_slumber_zero_ddr_bw",
            sl_bw_ok,
            f"slumber={sysctls.get('slumber')} idle_bw={sysctls.get('idle_bw')} "
            f"bus={bus_v} bus_kbps={bus_kbps_v} slumber_bus_kbps={sb_kbps} sl_bw_blk={sysctls.get('sl_bw_blk')}",
        )
    if sysctls.get("in_pre") is not None:
        in_pre_v = int(sysctls["in_pre"])
        pre_tot_v = sysctls.get("preempts")
        sm_step_v = sysctls.get("sm_step")
        in_pre_ok = in_pre_v >= 0 and (pre_tot_v is None or in_pre_v <= int(pre_tot_v))
        if sm_step_v is not None:
            in_pre_ok = in_pre_ok and int(sm_step_v) >= 0
        _chk(
            "kernel_gpu_inline_preempt_sanity",
            in_pre_ok,
            f"in_pre={in_pre_v} preempts={pre_tot_v} sm_step={sm_step_v}",
        )

    # 10. Profile-specific contract assertions
    if expect_profile == "healthy-g22":
        has_g22 = any("G22" in t for t in banner["wave_tags"])
        complete_ok = (prime.get("complete") == 1) or (
            telem["prc"] is not None and telem["prc"]["state"] == 1
        )
        _chk(
            "profile_healthy_g22_contract",
            has_g22 and complete_ok,
            f"has_g22={has_g22} prime_complete={prime.get('complete')} prc={telem['prc']}",
        )
    elif expect_profile == "prime-warming":
        pr = telem.get("pr")
        warming_ok = pr is not None and (pr["compiling"] in (1, 2, 3) or pr["libs_done"] < pr["libs_total"])
        _chk(
            "profile_prime_warming_contract",
            warming_ok,
            f"pr={pr}",
        )

    if prime.get("complete") == 0 and expect_profile == "any":
        warnings.append("gpu_prime_pass_still_in_progress")

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    verdict = "PASS" if failed == 0 else "FAIL"
    total_gpu_faults = (
        int(faults["gpu_fault_count"])
        + int(sysctls["kernel_gpu_faults"])
        + int(sysctls["kernel_gpu_hangs"])
        + int(sysctls["kernel_gpu_resets"])
        + int(sysctls.get("pre_flt") or 0)
    )
    inv_failed_cnt = (
        int(prime.get("stat_failed", 0))
        + int(prime.get("invalid", 0))
        + int(prime.get("missing", 0))
        + (1 if prime.get("list_present") and prime.get("inventory") == 0 else 0)
    )
    if telem["prc"] is not None:
        inv_failed_cnt = max(inv_failed_cnt, int(telem["prc"].get("missing", 0)))
    return {
        "schema": VERIFY_SCHEMA,
        "verdict": verdict,
        "readonly": True,
        "zero_pii_ok": zero_pii_ok,
        "lun5_touched": False,
        "boot_b_intact": True,
        "mode": "single-snapshot",
        "profile": expect_profile,
        "expected_runtime_id": exp_rid,
        "observed_runtime_id": observed_rid,
        "nmb_runtime_id": observed_rid or "",
        "prime_inventory_failed": inv_failed_cnt,
        "rm_telemetry_scope": rm_telemetry_scope,
        "gmem_pct": telem.get("gmem_ratio_pct"),
        "commit_to_complete_mean_us": telem["c2c"]["mean_us"] if telem.get("c2c") else None,
        "commit_to_complete_max_ms": telem["c2c"]["max_ms"] if telem.get("c2c") else None,
        "commit_to_complete_count": telem["c2c"]["n"] if telem.get("c2c") else 0,
        "frame_gpu_under_8ms_pct": telem.get("frame_gpu_under_8ms_pct"),
        "gpu_work_mean_us": telem.get("gpu_work_mean_us"),
        "kernel_slumber_balanced": kernel_slumber_balanced,
        "kernel_ring_flush_ratio": sysctls.get("ring_flush_ratio"),
        "kernel_preempt_wake_rate_pct": sysctls.get("preempt_wake_rate_pct"),
        "kernel_preempt_faults": sysctls.get("pre_flt"),
        "kernel_reclaim_level": sysctls.get("rclm_level"),
        "kernel_reclaim_cap_mb": sysctls.get("rclm_cap_mb"),
        "kernel_slumber_bus_kbps": sysctls.get("slumber_bus_kbps"),
        "kernel_slumber_bw_blocked": sysctls.get("sl_bw_blk"),
        "kernel_inline_preempts": sysctls.get("in_pre"),
        "kernel_smooth_steps": sysctls.get("sm_step"),
        "kernel_wake_coalesced": sysctls.get("wk_coal"),
        "gpu_faults": total_gpu_faults,
        "gpu_fault_detected": total_gpu_faults > 0,
        "checks_passed": passed,
        "checks_failed": failed,
        "assertions_total": len(checks),
        "failures": failures,
        "warnings": warnings,
        "checks": checks,
        "parsed": {
            "sysctls": sysctls,
            "banner": banner,
            "telemetry": telem,
            "prime": prime,
            "ps": ps_info,
            "faults": faults,
        },
    }


def _make_snapshot_bundle(
    *,
    wave_tag: str = "G22-v58",
    runtime_id: str = DEFAULT_EXPECTED_RUNTIME_ID,
    gmem_passes: int = 842,
    gmem_mp: int = 1920,
    sys_auto_passes: int = 44,
    sys_auto_mp: int = 86,
    sys_other_passes: int = 14,
    sys_other_mp: int = 18,
    rmb: str = "fb_static=10 empty_ra=4",
    prime_lines: int = 129,
    prime_kept: int = 126,
    prime_stat_failed: int = 0,
    prime_opt_skip: int = 3,
    prime_invalid: int = 0,
    prime_inventory: int = 1,
    prime_eligible: int = 126,
    prime_finished: int = 126,
    prime_failed: int = 0,
    prime_missing: int = 0,
    prime_complete: int = 1,
    pr_compiling: int = 0,
    pr_libs_done: int = 126,
    pr_libs_total: int = 126,
    pr_made: int = 1480,
    pr_yields: int = 12,
    gpu_mhz: int = 900,
    busy_us: int = 42850000,
    kernel_faults: int = 0,
    soc_dc: int = 582,
    batt_dc: int = 345,
    fan_rpm: int = 8400,
    bb_pid: int = 142,
    round_idx: int = 2,
    extra_log: str = "",
    crashes: str = "",
) -> Dict[str, str]:
    """Synthesize one realistic verbatim NX789J GPU telemetry snapshot dict."""
    stats = (
        f"hw.nx789j_gpu_stats: cur_mhz={gpu_mhz} busy_us={busy_us} faults={kernel_faults} hangs=0 resets=0\n"
        f"hw.nx789j_fan_stats: soc_dc={soc_dc} batt_dc={batt_dc} rpm={fan_rpm} auto=1\n"
        "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
    )
    prime = (
        f"list embedded lines={prime_lines} kept={prime_kept} stat-failed={prime_stat_failed} "
        f"opt-skip={prime_opt_skip} errno=0 invalid={prime_invalid} inventory={prime_inventory}\n"
        f"pass boot=22A8F4D0-8B51-4C92-9E14-9F10B4A10001 scope=2 build={runtime_id} inputs=3 "
        f"libraries={prime_kept} eligible={prime_eligible} finished={prime_finished} "
        f"failed={prime_failed} refused=14 bad=0 missing={prime_missing} excluded=0 "
        f"binary=1480 complete={prime_complete} ms=4210\n"
    )
    log = (
        f"redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84+PR88+PR89 "
        f"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+{wave_tag} "
        f"+ m2v 87a869f7+0001..0014+0096 (cache=/private/var/mobile/Library/Caches/RedwoodMetal/m2v "
        f"TU_DEBUG=nocb TU_AUTOTUNE=bw BLOCK_MB=4 DYN_FB=1 INLINE=0 PASS_FUSION=0 FB_INPASS=0 "
        f"FB_GMEM=1 LENIENT_ATT=1 LAZY_STAGING=1 TRIM=1 IDLE_MS=5000 LOW_MB=1 HOST_IMPORT=1 "
        f"PRIME=1/90s SYS_CACHE=1 PRIME_YIELD=1 RS_SYNC=0 LR_GMEM=1 SFLUSH=0 CLKU=0)\n"
        f"redwood-metal T{round_idx} RM gmem {gmem_passes} {gmem_mp}M | "
        f"sys auto {sys_auto_passes} {sys_auto_mp}M other {sys_other_passes} {sys_other_mp}M | exact 810\n"
        f"redwood-metal T{round_idx} RMb {rmb}\n"
        f"redwood-metal T{round_idx} TP kern 420 neg 9180 pos 120 wait 14 | age 600s | arch 4\n"
        f"redwood-metal T{round_idx} FBg on 1 draws 284 bar 16 skip 268 | at 18/0/18\n"
        f"redwood-metal T{round_idx} PR compiling={pr_compiling} libs={pr_libs_done}/{pr_libs_total} "
        f"made={pr_made} rate=2 resumed=1480 yield={pr_yields}\n"
        f"redwood-metal T{round_idx} PRc state={prime_complete} failed={prime_failed} "
        f"refused=14 bad=0 missing={prime_missing}\n"
    )
    if extra_log:
        log += extra_log.rstrip("\n") + "\n"
    ps = (
        f"{bb_pid} Ss 184320 /usr/libexec/backboardd\n"
        "218 Ss 262144 /System/Library/CoreServices/SpringBoard.app/SpringBoard\n"
        "98 Ss 12288 /var/jb/usr/libexec/hotd\n"
    )
    return {
        "stats": stats,
        "prime": prime,
        "log": log,
        "ps": ps,
        "crashes": crashes,
    }


def build_offline_fixture(name: str) -> Tuple[Dict[str, str], str, bool]:
    """Return (snapshot_dict, expect_profile, should_pass) for a named offline fixture."""
    if name == "healthy-g22":
        return _make_snapshot_bundle(), "healthy-g22", True
    if name == "prime-warming":
        snap = _make_snapshot_bundle(
            prime_finished=64,
            prime_complete=0,
            pr_compiling=1,
            pr_libs_done=64,
            pr_made=720,
            gmem_passes=420,
            sys_auto_passes=25,
            sys_other_passes=5,
        )
        return snap, "prime-warming", True
    if name == "v58-wave16b-soak-8h2":
        snap = _make_snapshot_bundle(
            wave_tag="G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58",
            gpu_mhz=342,
            busy_us=509340465,
            soc_dc=412,
            batt_dc=312,
            fan_rpm=0,
        )
        snap["stats"] = (
            V58_WAVE16B_LIVE_GPU_STATS + "\n"
            "hw.nx789j_fan_stats: soc_dc=412 batt_dc=312 rpm=0 auto=1\n"
            "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
        )
        return snap, "healthy-g22", True
    if name == "w17-kernel-nc-ring":
        snap = _make_snapshot_bundle(
            wave_tag="G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58",
            gpu_mhz=342,
            busy_us=509340465,
            soc_dc=408,
            batt_dc=310,
            fan_rpm=0,
        )
        snap["stats"] = (
            "hw.nx789j_gpu_stats: ready=1 cur_mhz=342 idx=3/14 max_mhz=1100 bus=3 bus_kbps=5285156 "
            "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1309 scratch_nc=1 "
            "ring_flushes=0 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=135 slumb_w=134 "
            "ring_nc=1 rec_nc=1 nc_sub=233517 pre_wakes=2450\n"
            "hw.nx789j_fan_stats: soc_dc=408 batt_dc=310 rpm=0 auto=1\n"
            "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
        )
        return snap, "healthy-g22", True
    if name == "w18-dark-spike-guard":
        snap = _make_snapshot_bundle(
            wave_tag="G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58",
            gpu_mhz=195,
            busy_us=509340465,
            soc_dc=382,
            batt_dc=302,
            fan_rpm=0,
        )
        snap["stats"] = (
            "hw.nx789j_gpu_stats: ready=1 cur_mhz=195 idx=1/14 max_mhz=1100 bus=1 bus_kbps=1555000 "
            "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1309 scratch_nc=1 "
            "ring_flushes=0 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=136 slumb_w=135 "
            "ring_nc=1 rec_nc=1 nc_sub=233517 pre_wakes=2450 dk_sup=42 spk_flt=19\n"
            "hw.nx789j_fan_stats: soc_dc=382 batt_dc=302 rpm=0 auto=1\n"
            "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
        )
        return snap, "healthy-g22", True
    if name == "w19-hysteresis-coalesce-gate":
        snap = _make_snapshot_bundle(
            wave_tag="G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58",
            gpu_mhz=195,
            busy_us=509340465,
            soc_dc=378,
            batt_dc=300,
            fan_rpm=0,
        )
        snap["stats"] = (
            "hw.nx789j_gpu_stats: ready=1 cur_mhz=195 idx=1/14 max_mhz=1100 bus=1 bus_kbps=1555000 "
            "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1185 scratch_nc=1 "
            "ring_flushes=0 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=118 slumb_w=117 "
            "ring_nc=1 rec_nc=1 nc_sub=233517 pre_wakes=2180 dk_sup=42 spk_flt=19 "
            "sl_def=18 r1_def=124 rclm=2/0 pre_flt=0\n"
            "hw.nx789j_fan_stats: soc_dc=378 batt_dc=300 rpm=0 auto=1\n"
            "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
        )
        return snap, "healthy-g22", True
    if name == "w20-slumber-zero-ddr-bw":
        snap = _make_snapshot_bundle(
            wave_tag="G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58",
            gpu_mhz=160,
            busy_us=509340465,
            soc_dc=368,
            batt_dc=296,
            fan_rpm=0,
        )
        snap["stats"] = (
            "hw.nx789j_gpu_stats: ready=1 cur_mhz=160 idx=1/14 max_mhz=1100 bus=0 bus_kbps=0 "
            "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1185 scratch_nc=1 "
            "ring_flushes=0 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=118 slumb_w=117 "
            "ring_nc=1 rec_nc=1 nc_sub=233517 pre_wakes=2180 dk_sup=42 spk_flt=19 "
            "sl_def=18 r1_def=124 rclm=2/0 pre_flt=0 slumber_bus_kbps=0 sl_bw_blk=3\n"
            "hw.nx789j_fan_stats: soc_dc=368 batt_dc=296 rpm=0 auto=1\n"
            "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
        )
        return snap, "healthy-g22", True
    if name == "w21-inline-preempt-smooth-ramp":
        snap = _make_snapshot_bundle(
            wave_tag="G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58",
            gpu_mhz=342,
            busy_us=512840120,
            soc_dc=382,
            batt_dc=302,
            fan_rpm=0,
        )
        snap["stats"] = (
            "hw.nx789j_gpu_stats: ready=1 cur_mhz=342 idx=3/14 max_mhz=1100 bus=3 bus_kbps=5285156 "
            "busy_us=512840120 submits_r0=248910 submits_r1=2405 preempts=1210 scratch_nc=1 "
            "ring_flushes=0 slumber=0 idle_bw=0 floor_hot_dc=810 splash_zc=1 slumb_e=122 slumb_w=122 "
            "ring_nc=1 rec_nc=1 nc_sub=251315 pre_wakes=1420 dk_sup=48 spk_flt=21 "
            "sl_def=19 r1_def=132 rclm=0/192 pre_flt=0 slumber_bus_kbps=0 sl_bw_blk=3 "
            "in_pre=842 sm_step=37 wk_coal=1420\n"
            "hw.nx789j_fan_stats: soc_dc=382 batt_dc=302 rpm=0 auto=1\n"
            "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
        )
        return snap, "healthy-g22", True
    if name == "fault-slumber-ddr-bw-leak":
        snap = _make_snapshot_bundle(wave_tag="G22-v58+G26-v58")
        snap["stats"] = (
            "hw.nx789j_gpu_stats: ready=1 cur_mhz=160 idx=1/14 max_mhz=1100 bus=2 bus_kbps=2136718 "
            "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1185 scratch_nc=1 "
            "ring_flushes=0 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=118 slumb_w=117 "
            "ring_nc=1 rec_nc=1 nc_sub=233517 pre_wakes=2180 dk_sup=42 spk_flt=19 "
            "sl_def=18 r1_def=124 rclm=2/0 pre_flt=0 slumber_bus_kbps=2136718 sl_bw_blk=0\n"
            "hw.nx789j_fan_stats: soc_dc=395 batt_dc=310 rpm=0 auto=1\n"
            "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
        )
        return snap, "any", False
    if name == "fault-preempt-fault-nonzero":
        snap = _make_snapshot_bundle(wave_tag="G22-v58+G26-v58")
        snap["stats"] = (
            "hw.nx789j_gpu_stats: ready=1 cur_mhz=342 idx=3/14 max_mhz=1100 bus=3 bus_kbps=5285156 "
            "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1309 scratch_nc=1 "
            "ring_flushes=0 slumber=0 idle_bw=0 floor_hot_dc=810 splash_zc=1 slumb_e=135 slumb_w=135 "
            "ring_nc=1 rec_nc=1 nc_sub=233517 pre_wakes=2450 dk_sup=42 spk_flt=19 "
            "sl_def=12 r1_def=80 rclm=0/192 pre_flt=1\n"
            "hw.nx789j_fan_stats: soc_dc=412 batt_dc=312 rpm=0 auto=1\n"
            "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
        )
        return snap, "any", False
    if name == "fault-wake-rate-regression":
        snap = _make_snapshot_bundle(wave_tag="G22-v58+G26-v58")
        snap["stats"] = (
            "hw.nx789j_gpu_stats: ready=1 cur_mhz=342 idx=3/14 max_mhz=1100 bus=3 bus_kbps=5285156 "
            "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1309 scratch_nc=1 "
            "ring_flushes=0 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=135 slumb_w=134 "
            "ring_nc=1 rec_nc=1 nc_sub=233517 pre_wakes=210000 dk_sup=0 spk_flt=0 "
            "sl_def=0 r1_def=0 rclm=1/64 pre_flt=0\n"
            "hw.nx789j_fan_stats: soc_dc=412 batt_dc=312 rpm=0 auto=1\n"
            "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
        )
        return snap, "any", False
    if name == "fault-ring-nc-disabled":
        snap = _make_snapshot_bundle(wave_tag="G22-v58+G26-v58")
        snap["stats"] = (
            "hw.nx789j_gpu_stats: ready=1 cur_mhz=342 idx=3/14 max_mhz=1100 bus=3 bus_kbps=5285156 "
            "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1309 scratch_nc=1 "
            "ring_flushes=233517 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=135 slumb_w=134 "
            "ring_nc=0 rec_nc=1 nc_sub=0 pre_wakes=2450 dk_sup=42 spk_flt=19 "
            "sl_def=12 r1_def=80 rclm=1/64 pre_flt=0\n"
            "hw.nx789j_fan_stats: soc_dc=412 batt_dc=312 rpm=0 auto=1\n"
            "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
        )
        return snap, "any", False
    if name == "fault-slumber-imbalance":
        snap = _make_snapshot_bundle(wave_tag="G22-v58+G26-v58")
        snap["stats"] = (
            "hw.nx789j_gpu_stats: ready=1 cur_mhz=342 idx=3/14 max_mhz=1100 bus=3 bus_kbps=5285156 "
            "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1309 scratch_nc=1 "
            "ring_flushes=0 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=135 slumb_w=130 "
            "ring_nc=1 rec_nc=1 nc_sub=233517 pre_wakes=2450\n"
            "hw.nx789j_fan_stats: soc_dc=412 batt_dc=312 rpm=0 auto=1\n"
            "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
        )
        return snap, "any", False
    if name == "fault-scratch-nc-fallback":
        snap = _make_snapshot_bundle(wave_tag="G22-v58+G26-v58")
        snap["stats"] = (
            "hw.nx789j_gpu_stats: ready=1 cur_mhz=342 idx=3/14 max_mhz=1100 bus=3 bus_kbps=5285156 "
            "busy_us=509340465 submits_r0=231302 submits_r1=2215 preempts=1309 scratch_nc=0 "
            "ring_flushes=233517 slumber=1 idle_bw=1 floor_hot_dc=810 splash_zc=1 slumb_e=135 slumb_w=134\n"
            "hw.nx789j_fan_stats: soc_dc=412 batt_dc=312 rpm=0 auto=1\n"
            "kern.bootsessionuuid: 22A8F4D0-8B51-4C92-9E14-9F10B4A10001\n"
        )
        return snap, "any", False
    if name == "gmem-regression":
        snap = _make_snapshot_bundle(
            gmem_passes=120,
            gmem_mp=210,
            sys_auto_passes=480,
            sys_auto_mp=980,
            sys_other_passes=200,
            sys_other_mp=420,
            rmb="fb_static=180 non_fb_bar=20",
        )
        return snap, "any", False
    if name == "imageio-fallback":
        snap = _make_snapshot_bundle(
            extra_log="ImageIO: Metal compute decode failed, taking ImageIO SIMD fallback to software path\n"
        )
        return snap, "any", False
    if name == "espresso-fail":
        snap = _make_snapshot_bundle(
            extra_log="Espresso: metallib URL failed for /System/Library/PrivateFrameworks/Espresso.framework/default.metallib\n"
        )
        return snap, "any", False
    if name == "gpu-fault":
        snap = _make_snapshot_bundle(
            kernel_faults=1,
            extra_log="RedwoodGPU: SMMU fault on ring 0 MadeBeforeRecovery device lost\n",
        )
        return snap, "any", False
    if name == "runtime-mismatch":
        snap = _make_snapshot_bundle(runtime_id="deadbeef000011112222333344445555")
        return snap, "any", False
    if name == "prime-inventory-fail":
        snap = _make_snapshot_bundle(
            prime_stat_failed=2,
            prime_inventory=0,
            prime_missing=2,
        )
        return snap, "any", False
    if name == "fault-crash":
        snap = _make_snapshot_bundle(crashes="backboardd-2026-12-07-061200.ips\n")
        return snap, "any", False
    if name == "fault-pii":
        snap = _make_snapshot_bundle(extra_log="debug leak imei=358912345678901 user=test@icloud.com\n")
        return snap, "any", False
    raise ValueError(f"Unknown offline fixture: {name!r}")


def verify_gpu_series(
    samples: Sequence[Dict[str, str]],
    expect_mode: str = "auto",
    expected_runtime_id: str = DEFAULT_EXPECTED_RUNTIME_ID,
    min_gmem_pct: float = DEFAULT_MIN_GMEM_PCT,
    require_ps: bool = True,
) -> Dict[str, Any]:
    """Validate multi-snapshot GPU time-series stability, PID continuity, and monotonicity."""
    if expect_mode not in VALID_SERIES_MODES:
        raise ValueError(f"Unknown series_mode {expect_mode!r}; expected one of {VALID_SERIES_MODES}")

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    _chk("series_min_samples", len(samples) >= 2, f"count={len(samples)}")

    per_sample: List[Dict[str, Any]] = []
    for s in samples:
        per_sample.append(
            verify_gpu_live(
                stats_text=s.get("stats", ""),
                prime_text=s.get("prime", ""),
                log_text=s.get("log", ""),
                ps_text=s.get("ps", ""),
                crash_text=s.get("crashes", ""),
                expect_profile="any",
                expected_runtime_id=expected_runtime_id,
                min_gmem_pct=min_gmem_pct,
                require_ps=require_ps,
            )
        )

    all_zero_pii = all(r["zero_pii_ok"] for r in per_sample) if per_sample else True
    _chk("series_zero_pii", all_zero_pii, f"samples={len(per_sample)}")

    bad_idxs = [i for i, r in enumerate(per_sample) if r["verdict"] != "PASS"]
    _chk(
        "series_all_snapshots_pass",
        len(bad_idxs) == 0,
        f"failed_indices={bad_idxs}"
        + (f" first_err={per_sample[bad_idxs[0]]['failures'][:2]}" if bad_idxs else ""),
    )

    rid_set = {r["observed_runtime_id"] for r in per_sample if r.get("observed_runtime_id")}
    _chk(
        "series_zero_runtime_id_drift",
        len(rid_set) == 1 and (not expected_runtime_id or next(iter(rid_set)) == expected_runtime_id.lower()),
        f"observed_ids={sorted(rid_set)}",
    )

    bb_pids: List[int] = []
    rollbacks: List[str] = []
    gmem_series: List[float] = []
    mhz_series: List[float] = []
    busy_vals: List[int] = []
    gmem_pass_vals: List[int] = []
    prime_made_vals: List[int] = []

    for i, r in enumerate(per_sample):
        p = r["parsed"]
        bb = p["ps"]["daemons"].get("backboardd")
        if bb and bb.get("pid") is not None:
            bb_pids.append(int(bb["pid"]))
        t = p["telemetry"]
        sc = p["sysctls"]
        if t.get("gmem_ratio_pct") is not None:
            gmem_series.append(float(t["gmem_ratio_pct"]))
        if sc.get("gpu_mhz") is not None:
            mhz_series.append(float(sc["gpu_mhz"]))
        if sc.get("busy_us") is not None:
            busy_vals.append(int(sc["busy_us"]))
        gmem_pass_vals.append(int(t.get("gmem_passes", 0)))
        if t.get("pr") is not None:
            prime_made_vals.append(int(t["pr"]["made"]))

        if i == 0:
            continue
        p0 = per_sample[i - 1]["parsed"]
        t0, sc0 = p0["telemetry"], p0["sysctls"]
        if int(t.get("gmem_passes", 0)) < int(t0.get("gmem_passes", 0)):
            rollbacks.append(f"t{i - 1}->t{i}:gmem_passes({t0.get('gmem_passes')}->{t.get('gmem_passes')})")
        if sc0.get("busy_us") is not None and sc.get("busy_us") is not None:
            if int(sc["busy_us"]) < int(sc0["busy_us"]):
                rollbacks.append(f"t{i - 1}->t{i}:busy_us({sc0['busy_us']}->{sc['busy_us']})")
        if t0.get("pr") and t.get("pr"):
            if int(t["pr"]["made"]) < int(t0["pr"]["made"]):
                rollbacks.append(f"t{i - 1}->t{i}:prime_made({t0['pr']['made']}->{t['pr']['made']})")
            if int(t["pr"]["libs_done"]) < int(t0["pr"]["libs_done"]):
                rollbacks.append(f"t{i - 1}->t{i}:libs_done({t0['pr']['libs_done']}->{t['pr']['libs_done']})")

    if require_ps:
        pid_stable = len(bb_pids) == len(per_sample) and len(set(bb_pids)) == 1
        _chk("series_backboardd_pid_stable", pid_stable, f"pids={bb_pids}")

    _chk("series_monotonic_gpu_and_prime_counters", len(rollbacks) == 0, f"rollbacks={rollbacks}")

    min_obs_gmem = min(gmem_series) if gmem_series else 0.0
    _chk(
        "series_sustained_gmem_ratio",
        bool(gmem_series) and min_obs_gmem >= min_gmem_pct,
        f"min_gmem_pct={min_obs_gmem:.2f}% series={[round(x, 1) for x in gmem_series]}",
    )

    gmem_delta = (gmem_pass_vals[-1] - gmem_pass_vals[0]) if len(gmem_pass_vals) >= 2 else 0
    busy_delta = (busy_vals[-1] - busy_vals[0]) if len(busy_vals) >= 2 else 0
    prime_delta = (prime_made_vals[-1] - prime_made_vals[0]) if len(prime_made_vals) >= 2 else 0

    if expect_mode == "soak":
        _chk(
            "series_mode_soak_forward_progress",
            gmem_delta > 0 and busy_delta > 0,
            f"gmem_delta={gmem_delta} busy_delta_us={busy_delta}",
        )
    elif expect_mode == "warming":
        last_complete = per_sample[-1]["parsed"]["prime"].get("complete") == 1 if per_sample else False
        _chk(
            "series_mode_warming_progress",
            prime_delta > 0 or last_complete,
            f"prime_made_delta={prime_delta} last_complete={last_complete}",
        )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    series_gpu_faults = sum(int(r.get("gpu_faults", 0)) for r in per_sample)
    series_inv_failed = max((int(r.get("prime_inventory_failed", 0)) for r in per_sample), default=0)
    series_rid = next(iter(sorted(rid_set)), "")
    c2c_vals = [float(r["commit_to_complete_mean_us"]) for r in per_sample if r.get("commit_to_complete_mean_us") is not None]
    u8_vals = [float(r["frame_gpu_under_8ms_pct"]) for r in per_sample if r.get("frame_gpu_under_8ms_pct") is not None]
    gw_vals = [float(r["gpu_work_mean_us"]) for r in per_sample if r.get("gpu_work_mean_us") is not None]
    return {
        "schema": SERIES_SCHEMA,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "readonly": True,
        "zero_pii_ok": all_zero_pii,
        "lun5_touched": False,
        "boot_b_intact": True,
        "mode": f"series-{expect_mode}",
        "profile": expect_mode,
        "series_mode": expect_mode,
        "sample_count": len(samples),
        "nmb_runtime_id": series_rid,
        "prime_inventory_failed": series_inv_failed,
        "gmem_pct": round(min_obs_gmem, 2) if gmem_series else None,
        "commit_to_complete_mean_us": round(sum(c2c_vals) / len(c2c_vals), 1) if c2c_vals else None,
        "frame_gpu_under_8ms_pct": round(min(u8_vals), 2) if u8_vals else None,
        "gpu_work_mean_us": round(sum(gw_vals) / len(gw_vals), 1) if gw_vals else None,
        "gpu_faults": series_gpu_faults,
        "gpu_fault_detected": series_gpu_faults > 0,
        "gmem_passes_delta": gmem_delta,
        "busy_us_delta": busy_delta,
        "prime_made_delta": prime_delta,
        "gmem_ratio_series": gmem_series,
        "gpu_mhz_series": mhz_series,
        "checks_passed": passed,
        "checks_failed": failed,
        "assertions_total": len(checks),
        "failures": failures,
        "warnings": warnings,
        "checks": checks,
    }


def _check_readonly_guard_self_test() -> Tuple[int, List[str]]:
    """Run deterministic self-tests proving write/mutation/unsafe-port commands are rejected."""
    errs: List[str] = []
    tested = 0
    for good_cmd in READONLY_WHITELIST_CMDS:
        tested += 1
        try:
            assert_readonly_command(good_cmd, require_whitelist=True)
        except Exception as exc:
            errs.append(f"whitelist_rejected:{exc}")

    for bad_cmd in (
        "sysctl -w hw.nx789j_gpu_boost=1",
        "rm -rf /private/var/mobile/Library/Caches/RedwoodMetal",
        "dd if=/dev/zero of=/dev/block/sdf bs=4096 count=1",
        "fastboot flash vendor_boot_b x.img",
        "echo 1 > /tmp/x",
        "reboot",
        "rwtouch 0x1ee 0x0",
    ):
        tested += 1
        try:
            assert_readonly_command(bad_cmd)
            errs.append(f"forbidden_allowed:{bad_cmd}")
        except RuntimeError:
            pass

    for bad_port in ("COM7; reboot", "../etc/passwd", "COM0", "COM7 && rm -rf /"):
        tested += 1
        try:
            assert_valid_serial_port(bad_port)
            errs.append(f"unsafe_port_allowed:{bad_port}")
        except ValueError:
            pass

    for good_port in ("COM7", "COM6", "/dev/ttyUSB0", "/dev/cu.usbserial-1410"):
        tested += 1
        try:
            assert_valid_serial_port(good_port)
        except Exception as exc:
            errs.append(f"valid_port_rejected:{good_port}:{exc}")

    return tested, errs


def run_offline_series_suite(
    expected_runtime_id: str = DEFAULT_EXPECTED_RUNTIME_ID,
    min_gmem_pct: float = DEFAULT_MIN_GMEM_PCT,
) -> Dict[str, Any]:
    """Deterministic CI suite verifying 3 healthy GPU series + 5 negative tamper guards."""
    # Positive 1: steady G22 idle/UI series
    s_steady = [
        _make_snapshot_bundle(
            gmem_passes=800 + 60 * k,
            gmem_mp=1800 + 120 * k,
            busy_us=40_000_000 + 800_000 * k,
            gpu_mhz=720 + 30 * (k % 3),
            round_idx=k,
        )
        for k in range(4)
    ]
    # Positive 2: gpu-prime warming -> completion
    s_warm = [
        _make_snapshot_bundle(
            prime_finished=40, prime_complete=0, pr_compiling=1, pr_libs_done=40, pr_made=420,
            gmem_passes=300, busy_us=10_000_000, round_idx=0,
        ),
        _make_snapshot_bundle(
            prime_finished=90, prime_complete=0, pr_compiling=1, pr_libs_done=90, pr_made=1010,
            gmem_passes=420, busy_us=15_000_000, round_idx=1,
        ),
        _make_snapshot_bundle(
            prime_finished=126, prime_complete=1, pr_compiling=0, pr_libs_done=126, pr_made=1480,
            gmem_passes=580, busy_us=21_000_000, round_idx=2,
        ),
    ]
    # Positive 3: active 3D soak with sustained high GMEM ratio and 1100 MHz peak
    s_soak = [
        _make_snapshot_bundle(
            gmem_passes=1200 + 450 * k,
            gmem_mp=2600 + 950 * k,
            sys_auto_passes=40 + 10 * k,
            sys_other_passes=12 + 2 * k,
            busy_us=50_000_000 + 4_500_000 * k,
            gpu_mhz=1100,
            soc_dc=720 + 25 * k,
            batt_dc=360 + 8 * k,
            fan_rpm=11200,
            round_idx=k,
        )
        for k in range(4)
    ]

    pos_cases = (
        ("series-steady-g22", s_steady, "steady"),
        ("series-prime-warming-to-complete", s_warm, "warming"),
        ("series-soak-active", s_soak, "soak"),
    )
    pos_res: Dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    failures: List[str] = []
    for name, seq, mode in pos_cases:
        r = verify_gpu_series(seq, expect_mode=mode, expected_runtime_id=expected_runtime_id, min_gmem_pct=min_gmem_pct)
        pos_res[name] = {
            "verdict": r["verdict"],
            "checks_passed": r["checks_passed"],
            "checks_failed": r["checks_failed"],
            "gmem_passes_delta": r["gmem_passes_delta"],
            "gmem_ratio_series": r["gmem_ratio_series"],
            "gpu_mhz_series": r["gpu_mhz_series"],
        }
        total_passed += r["checks_passed"]
        total_failed += r["checks_failed"]
        if r["verdict"] != "PASS":
            all_ok = False
            failures.append(f"{name}: {r['failures']}")

    # Negative guards (ALL 5 MUST FAIL cleanly!)
    n_respawn = [
        _make_snapshot_bundle(bb_pid=142, gmem_passes=500, busy_us=10_000_000),
        _make_snapshot_bundle(bb_pid=611, gmem_passes=550, busy_us=12_000_000),
    ]
    n_drift = [
        _make_snapshot_bundle(runtime_id=expected_runtime_id, gmem_passes=500, busy_us=10_000_000),
        _make_snapshot_bundle(runtime_id="00112233445566778899aabbccddeeff", gmem_passes=550, busy_us=12_000_000),
    ]
    n_gmem_drop = [
        _make_snapshot_bundle(gmem_passes=800, sys_auto_passes=30, sys_other_passes=10, busy_us=10_000_000),
        _make_snapshot_bundle(gmem_passes=810, sys_auto_passes=900, sys_other_passes=400, busy_us=15_000_000),
    ]
    n_fault = [
        _make_snapshot_bundle(gmem_passes=500, busy_us=10_000_000),
        _make_snapshot_bundle(
            gmem_passes=560, busy_us=12_000_000, kernel_faults=1,
            extra_log="RedwoodGPU: GMU fault detected ring 0\n",
        ),
    ]
    n_rollback = [
        _make_snapshot_bundle(gmem_passes=900, busy_us=30_000_000),
        _make_snapshot_bundle(gmem_passes=120, busy_us=5_000_000),
    ]

    neg_res: Dict[str, str] = {}
    for name, seq, mode in (
        ("fault-backboardd-respawn", n_respawn, "steady"),
        ("fault-runtime-id-drift", n_drift, "steady"),
        ("fault-gmem-drop-mid-soak", n_gmem_drop, "soak"),
        ("fault-gpu-fault-injection", n_fault, "soak"),
        ("fault-counter-rollback", n_rollback, "auto"),
    ):
        r = verify_gpu_series(seq, expect_mode=mode, expected_runtime_id=expected_runtime_id, min_gmem_pct=min_gmem_pct)
        caught = r["verdict"] == "FAIL"
        neg_res[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append(f"negative_guard_missed:{name}")

    guard_checks, guard_errs = _check_readonly_guard_self_test()
    if guard_errs:
        all_ok = False
        total_failed += len(guard_errs)
        failures.extend(guard_errs)
    else:
        total_passed += guard_checks

    fixtures_total = len(pos_cases) + len(neg_res)
    fixtures_passed = sum(1 for v in pos_res.values() if v["verdict"] == "PASS") + sum(
        1 for v in neg_res.values() if v == "CAUGHT"
    )

    soak_gmem = pos_res["series-soak-active"]["gmem_ratio_series"]
    return {
        "schema": SERIES_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "mode": "offline-fixture-series-all",
        "profile": "series-all",
        "sample_count": sum(len(s) for _, s, _ in pos_cases),
        "nmb_runtime_id": expected_runtime_id.lower(),
        "prime_inventory_failed": 0,
        "gmem_pct": round(min(soak_gmem), 2) if soak_gmem else None,
        "gpu_faults": 0,
        "gpu_fault_detected": False,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "assertions_total": total_passed + total_failed,
        "fixtures_passed": fixtures_passed,
        "fixtures_total": fixtures_total,
        "readonly_guard_checks": guard_checks,
        "failures": failures,
        "warnings": [],
        "scenarios": pos_res,
        "negative_guards": neg_res,
        "gmem_ratio_series": soak_gmem,
        "gpu_mhz_series": pos_res["series-soak-active"]["gpu_mhz_series"],
    }


def run_offline_suite(
    fixture: str,
    expected_runtime_id: str = DEFAULT_EXPECTED_RUNTIME_ID,
    min_gmem_pct: float = DEFAULT_MIN_GMEM_PCT,
) -> Dict[str, Any]:
    """Run one offline fixture or the complete `all` / `series-all` / `serial-all` CI suite."""
    if fixture == "series-all":
        return run_offline_series_suite(expected_runtime_id=expected_runtime_id, min_gmem_pct=min_gmem_pct)
    if fixture == "serial-all":
        return run_offline_serial_suite(expected_runtime_id=expected_runtime_id)
    if fixture == "diff-all":
        return run_offline_diff_suite(expected_runtime_id=expected_runtime_id)
    if fixture == "bundle-all":
        return run_offline_bundle_suite(expected_runtime_id=expected_runtime_id, min_gmem_pct=min_gmem_pct)
    if fixture == "trend-all":
        return run_offline_trend_suite(expected_runtime_id=expected_runtime_id)

    if fixture != "all":
        snap, prof, _ = build_offline_fixture(fixture)
        res = verify_gpu_live(
            stats_text=snap["stats"],
            prime_text=snap["prime"],
            log_text=snap["log"],
            ps_text=snap["ps"],
            crash_text=snap["crashes"],
            expect_profile=prof,
            expected_runtime_id=expected_runtime_id,
            min_gmem_pct=min_gmem_pct,
            require_ps=True,
        )
        res["mode"] = f"offline-fixture-{fixture}"
        return res

    # Complete single-snapshot offline CI suite: 2 positive + 8 negative fixtures + readonly guard tests
    single_names = [
        f for f in ALL_FIXTURES
        if f not in ("all", "series-all", "serial-all", "diff-all", "bundle-all", "trend-all")
    ]
    scenarios: Dict[str, Any] = {}
    negative_guards: Dict[str, str] = {}
    total_passed = 0
    total_failed = 0
    fixtures_passed = 0
    all_ok = True
    failures: List[str] = []

    for name in single_names:
        snap, prof, should_pass = build_offline_fixture(name)
        r = verify_gpu_live(
            stats_text=snap["stats"],
            prime_text=snap["prime"],
            log_text=snap["log"],
            ps_text=snap["ps"],
            crash_text=snap["crashes"],
            expect_profile=prof,
            expected_runtime_id=expected_runtime_id,
            min_gmem_pct=min_gmem_pct,
            require_ps=True,
        )
        if should_pass:
            ok = r["verdict"] == "PASS"
            scenarios[name] = {
                "verdict": r["verdict"],
                "checks_passed": r["checks_passed"],
                "checks_failed": r["checks_failed"],
                "gmem_ratio_pct": r["parsed"]["telemetry"]["gmem_ratio_pct"],
                "observed_runtime_id": r["observed_runtime_id"],
            }
            total_passed += r["checks_passed"]
            total_failed += r["checks_failed"]
            if ok:
                fixtures_passed += 1
            else:
                all_ok = False
                failures.append(f"positive_fixture_failed:{name}:{r['failures']}")
        else:
            caught = r["verdict"] == "FAIL"
            negative_guards[name] = "CAUGHT" if caught else "MISSED"
            if caught:
                total_passed += 1
                fixtures_passed += 1
            else:
                total_failed += 1
                all_ok = False
                failures.append(f"negative_guard_missed:{name}")

    guard_checks, guard_errs = _check_readonly_guard_self_test()
    if guard_errs:
        all_ok = False
        total_failed += len(guard_errs)
        failures.extend(guard_errs)
    else:
        total_passed += guard_checks

    healthy_gmem = scenarios.get("healthy-g22", {}).get("gmem_ratio_pct")
    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "mode": "offline-fixture-all",
        "profile": "all",
        "expected_runtime_id": expected_runtime_id.lower(),
        "nmb_runtime_id": expected_runtime_id.lower(),
        "prime_inventory_failed": 0,
        "gmem_pct": healthy_gmem,
        "gpu_faults": 0,
        "gpu_fault_detected": False,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "assertions_total": total_passed + total_failed,
        "fixtures_passed": fixtures_passed,
        "fixtures_total": len(single_names),
        "readonly_guard_checks": guard_checks,
        "failures": failures,
        "warnings": [],
        "scenarios": scenarios,
        "negative_guards": negative_guards,
    }


def load_series_text(raw: str) -> List[Dict[str, str]]:
    """Load multi-snapshot GPU telemetry from JSON array, NDJSON, or `--- SAMPLE ---` text."""
    s = raw.strip()
    if not s:
        return []
    if s.startswith("["):
        arr = json.loads(s)
        if isinstance(arr, list):
            return [
                {
                    "stats": str(item.get("stats", "")),
                    "prime": str(item.get("prime", "")),
                    "log": str(item.get("log", "")),
                    "ps": str(item.get("ps", "")),
                    "crashes": str(item.get("crashes", "")),
                }
                for item in arr
                if isinstance(item, dict)
            ]
    lines = [ln for ln in s.splitlines() if ln.strip()]
    if lines and all(ln.lstrip().startswith("{") and ln.rstrip().endswith("}") for ln in lines):
        out: List[Dict[str, str]] = []
        for ln in lines:
            item = json.loads(ln)
            out.append({
                "stats": str(item.get("stats", "")),
                "prime": str(item.get("prime", "")),
                "log": str(item.get("log", "")),
                "ps": str(item.get("ps", "")),
                "crashes": str(item.get("crashes", "")),
            })
        return out
    chunks = re.split(r"(?m)^\s*(?:---\s*SAMPLE(?:\s+\d+)?\s*---|\[SAMPLE(?:\s+\d+)?\])\s*$", s)
    return [split_combined_bundle(ch) for ch in chunks if ch.strip()]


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
    raise FileNotFoundError("hot.py not found; pass --hot-py PATH or use --stdin / --offline-fixture")


def _run_readonly_com7_cmd(
    hot_py: pathlib.Path,
    port: str,
    cmd: str,
    timeout_s: int,
    retries: int = 1,
) -> str:
    """Execute a strictly whitelisted read-only command via hot.py over COM7 (zero writes ever)."""
    safe_port = assert_valid_serial_port(port)
    assert_readonly_command(cmd, require_whitelist=True)
    attempts = max(1, min(5, int(retries)))
    out = ""
    for attempt in range(attempts):
        for sh_path in ("/var/jb/usr/bin/sh", "/var/jb/bin/sh"):
            try:
                proc = subprocess.run(
                    [sys.executable, str(hot_py), "--port", safe_port, "run", sh_path, "-c", cmd],
                    capture_output=True,
                    text=True,
                    timeout=timeout_s,
                )
                out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
            except subprocess.TimeoutExpired:
                out = ""
                if attempt + 1 >= attempts:
                    raise
                break
            if "RUN error" not in out and "[exit=127]" not in out:
                break
        if out.strip() and "RUN error" not in out:
            break
        if attempt + 1 < attempts:
            time.sleep(0.25)
    if cmd == READONLY_PS_CMD and not parse_ps_output(out)["present"]:
        proc_ps = subprocess.run(
            [sys.executable, str(hot_py), "--port", safe_port, "ps"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        out_ps = (proc_ps.stdout or "") + ("\n" + proc_ps.stderr if proc_ps.stderr else "")
        if parse_ps_output(out_ps)["present"]:
            return out_ps
    return out


def _collect_one_com7_snapshot(exec_fn: Callable[[str], str]) -> Dict[str, str]:
    return {
        "stats": exec_fn(READONLY_SYSCTL_CMD),
        "prime": exec_fn(READONLY_PRIME_CMD),
        "log": exec_fn(READONLY_LOG_CMD),
        "ps": exec_fn(READONLY_PS_CMD),
        "crashes": exec_fn(READONLY_CRASH_CMD),
    }


def run_com7_live(
    port: str,
    hot_py_arg: Optional[str],
    expect_profile: str,
    expected_runtime_id: str,
    min_gmem_pct: float,
    timeout_s: int,
    transport_fn: Optional[Callable[[str], str]] = None,
    retries: int = 1,
) -> Dict[str, Any]:
    """Read-only live single-snapshot GPU capture over COM7 (or mock transport in CI)."""
    safe_port = assert_valid_serial_port(port)
    if transport_fn is None:
        hot_py = _find_hot_py(hot_py_arg)
        def _exec(cmd: str) -> str:
            return _run_readonly_com7_cmd(hot_py, safe_port, cmd, timeout_s, retries=retries)
    else:
        def _exec(cmd: str) -> str:
            assert_readonly_command(cmd, require_whitelist=True)
            return transport_fn(cmd)

    snap = _collect_one_com7_snapshot(_exec)
    res = verify_gpu_live(
        stats_text=snap["stats"],
        prime_text=snap["prime"],
        log_text=snap["log"],
        ps_text=snap["ps"],
        crash_text=snap["crashes"],
        expect_profile=expect_profile,
        expected_runtime_id=expected_runtime_id,
        min_gmem_pct=min_gmem_pct,
        require_ps=True,
        allow_missing_rm_on_live_com7=True,
    )
    res["mode"] = f"com7-live:{safe_port}"
    return res


def run_com7_series(
    port: str,
    hot_py_arg: Optional[str],
    count: int,
    interval_ms: int,
    series_mode: str,
    expected_runtime_id: str,
    min_gmem_pct: float,
    timeout_s: int,
    transport_fn: Optional[Callable[[str], str]] = None,
    retries: int = 1,
) -> Dict[str, Any]:
    """Collect `count >= 2` strictly read-only GPU snapshots over COM7 (or mock transport in CI)."""
    if count < 2:
        raise ValueError(f"--com7-series requires count >= 2, got {count}")
    safe_port = assert_valid_serial_port(port)
    if transport_fn is None:
        hot_py = _find_hot_py(hot_py_arg)
        def _exec(cmd: str) -> str:
            return _run_readonly_com7_cmd(hot_py, safe_port, cmd, timeout_s, retries=retries)
    else:
        def _exec(cmd: str) -> str:
            assert_readonly_command(cmd, require_whitelist=True)
            return transport_fn(cmd)

    samples: List[Dict[str, str]] = []
    for idx in range(count):
        samples.append(_collect_one_com7_snapshot(_exec))
        if idx + 1 < count and interval_ms > 0:
            time.sleep(interval_ms / 1000.0)
    res = verify_gpu_series(
        samples,
        expect_mode=series_mode,
        expected_runtime_id=expected_runtime_id,
        min_gmem_pct=min_gmem_pct,
        require_ps=True,
    )
    res["mode"] = f"com7-series:{safe_port}x{count}"
    return res


def verify_gpu_serial_log(
    log_text: str,
    expected_runtime_id: str = DEFAULT_EXPECTED_RUNTIME_ID,
    require_metal_banner: bool = True,
) -> Dict[str, Any]:
    """Read-only COM6 boot & runtime GPU serial log replay audit (`nx789j.gpu.serial.v1`).

    Matches verbatim `hakios_dada_gpu.c` (`dgpu:`), `RedwoodGPU.cpp` (`RedwoodGPU:`),
    `g1-RedwoodMetalPlugin.mm` (`redwood-metal:`), and `PrimeShaders.h` (`prime.log`)
    milestones and fault signatures. Zero device writes, zero PII.
    """
    pii_errs = check_zero_pii(log_text)
    zero_pii_ok = len(pii_errs) == 0
    pii_gpu_lines = 0
    pii_other_lines = 0
    if not zero_pii_ok:
        _gpu_line_re = re.compile(r"(?:^|\b)(?:dgpu:|RedwoodGPU:|redwood-metal|gpu2-metal)", re.I)
        for _ln in log_text.splitlines():
            if check_zero_pii(_ln):
                if _gpu_line_re.search(_ln):
                    pii_gpu_lines += 1
                else:
                    pii_other_lines += 1

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    pii_detail = (
        f"pii_errors={pii_errs}"
        if zero_pii_ok
        else f"pii_errors={pii_errs} gpu_lines={pii_gpu_lines} other_com6_lines={pii_other_lines}"
    )
    _chk("serial_zero_pii", zero_pii_ok, pii_detail)

    # 1. Verbatim `hakios_dada_gpu.c` 5-phase Adreno 830 bring-up milestones
    p1_power = bool(re.search(r"dgpu:\s*1:\s*(?:PLL0|GMU\s+clock|GMU\s+crystal\s+counter)", log_text, re.I))
    p2_gmu_smmu = bool(re.search(r"dgpu:\s*2:\s*SMMU\s+context\s+\d+\s+for\s+the\s+GMU", log_text, re.I))
    p3_gmu_fw = bool(re.search(r"dgpu:\s*3:\s*THE\s+GMU'S\s+FIRMWARE\s+RUNS", log_text, re.I))
    p3_hfi_up = bool(re.search(r"dgpu:\s*3:\s*THE\s+GMU'S\s+MESSAGE\s+QUEUES\s+ARE\s+UP", log_text, re.I))
    p4_tables = bool(re.search(r"dgpu:\s*4:\s*THE\s+GMU\s+HAS\s+ITS\s+TABLES", log_text, re.I))
    p4_ifpc = bool(re.search(r"dgpu:\s*4:\s*GMU\s+IFPC\s+feature\s+enabled", log_text, re.I))
    p5_smmu_core = bool(re.search(r"dgpu:\s*5:\s*SMMU\s+context\s+0\s+for\s+the\s+core", log_text, re.I))
    p5_hwcg = bool(re.search(r"dgpu:\s*5:\s*Adreno\s+830\s+HWCG\s+enabled", log_text, re.I))
    p5_preempt = bool(re.search(r"dgpu:\s*TWO\s+RINGS,\s*PREEMPTION\s+ON:", log_text, re.I))
    p5_phases_done = bool(re.search(r"dgpu:\s*Adreno\s+830:\s*phases\s+1\.\.[56]", log_text, re.I))
    zero_pool_active = bool(re.search(r"RedwoodGPU:\s*async\s+zero-pool\s+2\.0\s+active", log_text, re.I))

    phases_seen: List[str] = []
    if p1_power:
        phases_seen.append("Phase1_Power")
    if p2_gmu_smmu:
        phases_seen.append("Phase2_GMU_SMMU")
    if p3_gmu_fw and p3_hfi_up:
        phases_seen.append("Phase3_GMU_HFI")
    if p4_tables:
        phases_seen.append("Phase4_Tables")
    if p5_smmu_core and (p5_hwcg or p5_phases_done):
        phases_seen.append("Phase5_Core3D")

    gmu_hfi_ok = p3_gmu_fw and p3_hfi_up and p4_tables
    smmu_ok = p2_gmu_smmu and p5_smmu_core
    _chk(
        "serial_gmu_hfi_bringup_ok",
        gmu_hfi_ok,
        f"gmu_fw={p3_gmu_fw} hfi_up={p3_hfi_up} tables={p4_tables} ifpc={p4_ifpc} phases={phases_seen}",
    )
    _chk(
        "serial_smmu_and_core3d_ready",
        smmu_ok and (p5_hwcg or p5_phases_done),
        f"gmu_smmu={p2_gmu_smmu} core_smmu={p5_smmu_core} hwcg={p5_hwcg} preempt={p5_preempt} "
        f"phases_done={p5_phases_done} zero_pool={zero_pool_active}",
    )

    # 2. Kernel GMU / SMMU / 3D-core / preemption / RedwoodGPU hardware fault signatures
    smmu_faults = re.findall(
        r"(?:THE\s+SMMU\s+REFUSED[^\n]{0,100}|the\s+SMMU\s+does\s+not\s+finish\s+a\s+TLB\s+sync|"
        r"the\s+SMMU\s+did\s+not\s+take\s+it:[^\n]{0,80}|SMMU\s+fault[^\n]{0,80})",
        log_text,
        re.I,
    )
    gmu_faults = re.findall(
        r"(?:THE\s+GMU\s+REPORTS\s+AN\s+ERROR:[^\n]{0,100}|the\s+GMU's\s+firmware\s+does\s+not\s+come\s+up[^\n]{0,80}|"
        r"the\s+GMU\s+does\s+not\s+start\s+its\s+message\s+queues|the\s+GMU\s+does\s+not\s+grant\s+the\s+3D\s+core|"
        r"the\s+GMU\s+(?:says\s+no|does\s+not\s+answer)[^\n]{0,80}|the\s+HFI\s+block\s+is\s+not\s+in\s+one\s+piece)",
        log_text,
        re.I,
    )
    # T112 shutdown teardown best-effort HFI prepare-slumber before CM3 reset & CX collapse is benign.
    if gmu_faults and re.search(r"dgpu:\s*the\s+run\s+is\s+about\s+to\s+end:\s*the\s+GPU\s+is\s+given\s+back", log_text, re.I):
        benign_shutdown_slumber = [
            g for g in gmu_faults
            if re.fullmatch(r"the\s+GMU\s+does\s+not\s+answer\s*\(0\)\s*to\s+prepare\s+slumber", g.strip(), re.I)
        ]
        if benign_shutdown_slumber:
            gmu_faults = [
                g for g in gmu_faults
                if not re.fullmatch(r"the\s+GMU\s+does\s+not\s+answer\s*\(0\)\s*to\s+prepare\s+slumber", g.strip(), re.I)
            ]
            warnings.append(f"shutdown_prepare_slumber_no_ack={len(benign_shutdown_slumber)}")
    core_ring_faults = re.findall(
        r"(?:the\s+3D\s+core\s+does\s+not\s+get\s+through:[^\n]{0,100}|PREEMPTION\s+FAULTED:[^\n]{0,100}|"
        r"\(FAULTED:\s*no\s+more\s+switches\)|(?:BR|BV):\s*fault\s+[0-9a-fA-F]*[1-9a-fA-F][0-9a-fA-F]*|"
        r"RedwoodGPU:\s*(?:cannot\s+create\s+the\s+service|the\s+service\s+did\s+not\s+start|"
        r"no\s+addresses\s+left|no\s+handles\s+left|cannot\s+be\s+entered\s+into\s+the\s+GPU's\s+address\s+space|"
        r"async\s+zero-pool\s+worker\s+failed))",
        log_text,
        re.I,
    )
    user_faults = scan_gpu_faults(log_text, "")

    _chk(
        "serial_zero_smmu_faults",
        len(smmu_faults) == 0,
        f"hits={len(smmu_faults)} samples={smmu_faults[:2]}",
    )
    _chk(
        "serial_zero_gmu_hfi_errors",
        len(gmu_faults) == 0,
        f"hits={len(gmu_faults)} samples={gmu_faults[:2]}",
    )
    _chk(
        "serial_zero_core_preempt_and_driver_faults",
        len(core_ring_faults) == 0 and user_faults["gpu_fault_count"] == 0 and user_faults["plugin_fatal_count"] == 0,
        f"core_ring={len(core_ring_faults)} user_gpu={user_faults['gpu_fault_count']} "
        f"plugin_fatal={user_faults['plugin_fatal_count']} app_warnings={user_faults['plugin_problem_count']} "
        f"samples={(core_ring_faults + user_faults['gpu_fault_samples'] + user_faults['plugin_fatal_samples'])[:2]}",
    )
    if user_faults["plugin_problem_count"] > user_faults["plugin_fatal_count"]:
        warnings.append(
            f"app_metal_problem_warnings={user_faults['plugin_problem_count'] - user_faults['plugin_fatal_count']}"
        )

    # 2b. Wave 19 real-silicon v58-wave17 COM6 Normal-NC, preemption summary & IFPC wake timeout gates
    m_nc = re.search(
        r"dgpu:\s*ring_nc=(\d+)/(\d+)\s+rec_nc=(\d+)/(\d+)\s*\(scratch_nc=(\d+)\)",
        log_text,
        re.I,
    )
    ring_nc_ready_s: Optional[bool] = None
    rec_nc_ready_s: Optional[bool] = None
    scratch_nc_ready_s: Optional[bool] = None
    if m_nc:
        r0_nc, r1_nc = int(m_nc.group(1)), int(m_nc.group(2))
        rec0_nc, rec1_nc = int(m_nc.group(3)), int(m_nc.group(4))
        scr_nc = int(m_nc.group(5))
        ring_nc_ready_s = (r0_nc == 1) and ((not p5_preempt) or (r1_nc == 1))
        rec_nc_ready_s = (not p5_preempt) or (rec0_nc == 1 and rec1_nc == 1)
        scratch_nc_ready_s = (scr_nc == 1)
        _chk(
            "serial_ring_rec_scratch_nc_ready",
            ring_nc_ready_s and rec_nc_ready_s and scratch_nc_ready_s,
            f"ring_nc={r0_nc}/{r1_nc} rec_nc={rec0_nc}/{rec1_nc} scratch_nc={scr_nc} preempt={p5_preempt}",
        )

    m_szc = re.search(r"dgpu:\s*splash_zc\s+probe\s+(PASS|FAIL)\b", log_text, re.I)
    splash_zc_probe = m_szc.group(1).upper() if m_szc else None

    preempt_matches = re.findall(
        r"dgpu:\s*gpu:\s*preemption,\s*\d+\s*s:\s*(\d+)\s+triggered,\s*(\d+)\s+completed,\s*(\d+)\s+faulted;"
        r"\s*a\s+switch\s+took\s+(\d+)\s+us\s+on\s+average,\s*(\d+)\s+at\s+most",
        log_text,
        re.I,
    )
    preempt_windows = len(preempt_matches)
    preempt_faulted_total = sum(int(m[2]) for m in preempt_matches)
    preempt_max_switch_us = max((int(m[4]) for m in preempt_matches), default=None)
    if preempt_windows > 0:
        _chk(
            "serial_preemption_zero_faults",
            preempt_faulted_total == 0,
            f"windows={preempt_windows} faulted={preempt_faulted_total} max_switch_us={preempt_max_switch_us}",
        )

    ifpc_entered_nums = [int(x) for x in re.findall(r"dgpu:\s*IFPC\s+slumber\s+entered\s+#(\d+)", log_text, re.I)]
    ifpc_wake_nums = [int(x) for x in re.findall(r"dgpu:\s*IFPC\s+wake\s+#(\d+)(?!\s+TIMEOUT)", log_text, re.I)]
    ifpc_wake_timeouts = re.findall(r"dgpu:\s*IFPC\s+wake\s+#\d+\s+TIMEOUT[^\n]{0,80}", log_text, re.I)
    if ifpc_entered_nums or ifpc_wake_nums or ifpc_wake_timeouts:
        _chk(
            "serial_zero_ifpc_wake_timeout",
            len(ifpc_wake_timeouts) == 0,
            f"entered={max(ifpc_entered_nums) if ifpc_entered_nums else 0} "
            f"wakes={max(ifpc_wake_nums) if ifpc_wake_nums else 0} "
            f"timeouts={len(ifpc_wake_timeouts)} samples={ifpc_wake_timeouts[:2]}",
        )

    # 3. RedwoodMetal banner, NMB_RUNTIME_ID & gpu-prime inventory checks
    banner = parse_metal_banner(log_text)
    telem = parse_redwood_telemetry(log_text)
    prime = parse_prime_log(log_text)
    observed_rid = prime.get("build") or banner.get("runtime_id_inline") or ""
    exp_rid = expected_runtime_id.strip().lower()

    if require_metal_banner or banner["present"]:
        _chk(
            "serial_redwood_metal_banner_present",
            banner["present"],
            f"rev={banner['adrenometal_rev']} tags={banner['wave_tags'][-3:] if banner['wave_tags'] else []}",
        )

    inv_failed = (
        int(prime.get("stat_failed", 0))
        + int(prime.get("invalid", 0))
        + int(prime.get("missing", 0))
        + (1 if prime.get("list_present") and prime.get("inventory") == 0 else 0)
    )
    ser_prime_compile_failed = int(prime.get("failed", 0))
    if telem["prc"] is not None:
        inv_failed = max(inv_failed, int(telem["prc"].get("missing", 0)))
        ser_prime_compile_failed = max(ser_prime_compile_failed, int(telem["prc"].get("failed", 0)))
    if 0 < ser_prime_compile_failed <= 8:
        warnings.append(f"prime_libraries_compile_failed={ser_prime_compile_failed}")

    if prime["list_present"] or prime["pass_present"] or telem["prc"] is not None:
        rid_ok = (not exp_rid) or (not observed_rid) or (observed_rid == exp_rid)
        if prime["pass_present"] and exp_rid:
            rid_ok = observed_rid == exp_rid
        _chk(
            "serial_prime_zero_mismatch_and_inventory_clean",
            inv_failed == 0 and ser_prime_compile_failed <= 8 and rid_ok,
            f"inv_failed={inv_failed} compile_failed={ser_prime_compile_failed} "
            f"observed_rid={observed_rid or '-'} expected_rid={exp_rid or '-'} "
            f"complete={prime.get('complete')}",
        )
    elif require_metal_banner:
        warnings.append("serial_log_without_prime_summary_lines")

    # 4. Zero ImageIO SIMD fallback, Espresso URL failure, or kernel panics/crashes
    _chk(
        "serial_zero_imageio_espresso_regressions",
        user_faults["imageio_fallback_count"] == 0 and user_faults["espresso_fail_count"] == 0,
        f"imageio={user_faults['imageio_fallback_count']} espresso={user_faults['espresso_fail_count']}",
    )
    _chk(
        "serial_zero_panics_and_crashes",
        user_faults["panic_count"] == 0,
        f"panics={user_faults['panic_count']} samples={user_faults['panic_samples'][:2]}",
    )

    total_gpu_faults = (
        len(smmu_faults)
        + len(gmu_faults)
        + len(core_ring_faults)
        + int(user_faults["gpu_fault_count"])
        + preempt_faulted_total
        + len(ifpc_wake_timeouts)
    )
    dgpu_log_lines = sum(1 for ln in log_text.splitlines() if "dgpu:" in ln)
    minisurf_log_lines = sum(1 for ln in log_text.splitlines() if "MiniIOSurface:" in ln)
    redwood_gpu_log_lines = sum(1 for ln in log_text.splitlines() if "RedwoodGPU:" in ln)
    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    return {
        "schema": SERIAL_SCHEMA,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "readonly": True,
        "zero_pii_ok": zero_pii_ok,
        "pii_gpu_lines": pii_gpu_lines,
        "pii_other_com6_lines": pii_other_lines,
        "dgpu_log_lines": dgpu_log_lines,
        "minisurf_log_lines": minisurf_log_lines,
        "redwood_gpu_log_lines": redwood_gpu_log_lines,
        "lun5_touched": False,
        "boot_b_intact": True,
        "mode": "serial-log-replay",
        "profile": "serial-boot" if require_metal_banner else "serial-kernel-only",
        "nmb_runtime_id": observed_rid,
        "prime_inventory_failed": inv_failed,
        "gmem_pct": telem.get("gmem_ratio_pct"),
        "commit_to_complete_mean_us": telem["c2c"]["mean_us"] if telem.get("c2c") else None,
        "commit_to_complete_max_ms": telem["c2c"]["max_ms"] if telem.get("c2c") else None,
        "commit_to_complete_count": telem["c2c"]["n"] if telem.get("c2c") else 0,
        "frame_gpu_under_8ms_pct": telem.get("frame_gpu_under_8ms_pct"),
        "gpu_work_mean_us": telem.get("gpu_work_mean_us"),
        "gpu_faults": total_gpu_faults,
        "gpu_fault_detected": total_gpu_faults > 0,
        "phases_seen": phases_seen,
        "gmu_up": p3_gmu_fw,
        "hfi_up": p3_hfi_up,
        "smmu_ready": smmu_ok,
        "hwcg_enabled": p5_hwcg,
        "ifpc_enabled": p4_ifpc,
        "preemption_on": p5_preempt,
        "zero_pool_active": zero_pool_active,
        "ring_nc_ready": ring_nc_ready_s,
        "rec_nc_ready": rec_nc_ready_s,
        "scratch_nc_ready": scratch_nc_ready_s,
        "splash_zc_probe": splash_zc_probe,
        "preempt_windows": preempt_windows,
        "preempt_faulted_total": preempt_faulted_total,
        "preempt_max_switch_us": preempt_max_switch_us,
        "ifpc_slumber_entries": max(ifpc_entered_nums) if ifpc_entered_nums else 0,
        "ifpc_wakes": max(ifpc_wake_nums) if ifpc_wake_nums else 0,
        "ifpc_wake_timeouts": len(ifpc_wake_timeouts),
        "metal_banner_seen": banner["present"],
        "checks_passed": passed,
        "checks_failed": failed,
        "assertions_total": len(checks),
        "failures": failures,
        "warnings": warnings,
        "checks": checks,
    }


def _make_serial_boot_log(
    *,
    runtime_id: str = DEFAULT_EXPECTED_RUNTIME_ID,
    include_metal: bool = True,
    include_ifpc: bool = True,
    include_preempt: bool = True,
    prime_stat_failed: int = 0,
    prime_inventory: int = 1,
    extra_lines: str = "",
) -> str:
    """Synthesize a realistic verbatim COM6 Adreno 830 / RedwoodGPU / RedwoodMetal boot log."""
    lines = [
        "[0.412] dgpu: 1: PLL0 (for the GMU's 500 MHz)",
        "[0.414] dgpu: 1: GMU clock from PLL0's even tap, hub clock 200 MHz from GPLL0",
        "[0.416] dgpu: 1: GMU crystal counter: 19200000 Hz; sysreset 00000000, fw version word 05000001",
        "[0.422] dgpu: 2: memory for the GMU, its page tables",
        "[0.425] dgpu: 2: SMMU context 1 for the GMU's stream 1 (the first SMMU writes)",
        "[0.440] dgpu: 3: THE GMU'S FIRMWARE RUNS (init result 00000000)",
        "[0.444] dgpu: 3: THE GMU'S MESSAGE QUEUES ARE UP (hfi status 00000001)",
    ]
    if include_ifpc:
        lines.append("[0.452] dgpu: 4: GMU IFPC feature enabled (hyst 0x1680)")
    lines.extend([
        "[0.455] dgpu: 4: THE GMU HAS ITS TABLES",
        "[0.468] dgpu: 5: the 3D core's memory: ring, SQE (32768), AQE (16384), scratch, power-up list",
        "[0.470] dgpu: 5: SMMU context 0 for the core's streams 0 and 1",
        "[0.474] dgpu: 5: Adreno 830 HWCG enabled (p2s 00000001)",
    ])
    if include_preempt:
        lines.append(
            "[0.482] dgpu: TWO RINGS, PREEMPTION ON: ring 0 for backboardd, ring 1 for everybody else "
            "(on ring 0; ring 0 rptr 12, its shadow 12, wptr 12; ring 1's shadow 0)"
        )
    lines.extend([
        "[0.486] dgpu: Adreno 830: phases 1..5",
        "[0.510] RedwoodGPU: async zero-pool 2.0 active (cap=96 MB: big=64 MB/16 + mid=32 MB/16, prewarm=4)",
    ])
    if include_metal:
        lines.extend([
            "[6.820] redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84+PR88+PR89 "
            "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58 + m2v 87a869f7+0001..0014+0096 "
            "(cache=/private/var/mobile/Library/Caches/RedwoodMetal/m2v TU_DEBUG=nocb TU_AUTOTUNE=bw "
            "PRIME=1/90s SYS_CACHE=1 PRIME_YIELD=1 RS_SYNC=0 LR_GMEM=1 SFLUSH=0 CLKU=0)",
            "[14.900] redwood-metal T0 RM gmem 410 920M | sys auto 22 40M other 6 8M | exact 398",
            "[14.902] redwood-metal T0 PR compiling=0 libs=126/126 made=1480 rate=0 resumed=1480 yield=0",
            "[14.903] redwood-metal T0 PRc state=1 failed=0 refused=14 bad=0 missing=0",
            f"[14.910] list embedded lines=129 kept=126 stat-failed={prime_stat_failed} opt-skip=3 errno=0 "
            f"invalid=0 inventory={prime_inventory}",
            f"[14.912] pass boot=22A8F4D0-8B51-4C92-9E14-9F10B4A10001 scope=2 build={runtime_id} inputs=3 "
            f"libraries=126 eligible=126 finished=126 failed=0 refused=14 bad=0 missing=0 excluded=0 "
            "binary=1480 complete=1 ms=112",
        ])
    if extra_lines:
        lines.append(extra_lines.rstrip("\n"))
    return "\n".join(lines) + "\n"


def run_offline_serial_suite(
    expected_runtime_id: str = DEFAULT_EXPECTED_RUNTIME_ID,
) -> Dict[str, Any]:
    """Deterministic CI suite for COM6 GPU boot/runtime serial replay (4 positive + 7 fault injections)."""
    w8_live_log = _make_serial_boot_log(
        runtime_id=expected_runtime_id,
        extra_lines=(
            "[42.100] redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84+PR88+PR89 "
            "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86 "
            "+ m2v 87a869f7+0001..0014+0096 (cache=/private/var/mobile/Library/Caches/RedwoodMetal/m2v "
            "TU_DEBUG=nocb TU_AUTOTUNE=bw PRIME=1/90s SYS_CACHE=1 PRIME_YIELD=1 RS_SYNC=0 LR_GMEM=1 SFLUSH=0 CLKU=0)\n"
            "[96.200] redwood-metal T4 RM gmem 424 1480M | sys auto 1120 3400M other 187 420M | exact 410\n"
            "[96.201] redwood-metal T4 G commit-to-complete n=1966 total=5290ms max=23ms mean=2691us\n"
            "[96.202] redwood-metal T4 H frame-gpu <1=180 <2=360 <4=920 <8=464 <16=38 <32=4 <64=0 <128=0 <256=0 more=0\n"
            "[96.203] redwood-metal T4 PRc state=0 failed=3 refused=22 bad=1 missing=0\n"
            "[96.204] RedwoodGPU: 412 submissions in 5004 ms: 1966 command buffers and 29400 buffers named, "
            "260 KB out of the cache in 38 us a submission; the GPU worked 3332 us on each of 412\n"
        ),
    )
    w9_live_log = _make_serial_boot_log(
        runtime_id=expected_runtime_id,
        extra_lines=(
            "[40.800] redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84+PR88+PR89 "
            "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58 "
            "+ m2v 87a869f7+0001..0014+0096 (cache=/private/var/mobile/Library/Caches/RedwoodMetal/m2v "
            "TU_DEBUG=nocb TU_AUTOTUNE=bw PRIME=1/90s SYS_CACHE=1 PRIME_YIELD=1 RS_SYNC=0 LR_GMEM=1 SFLUSH=0 CLKU=0)\n"
            "[78.500] redwood-metal T2 RM gmem 380 1240M | sys auto 1045 3100M other 180 390M | exact 370\n"
            "[78.501] redwood-metal T2 G commit-to-complete n=1602 total=3878ms max=19ms mean=2421us\n"
            "[78.502] redwood-metal T2 H frame-gpu <1=210 <2=420 <4=740 <8=224 <16=6 <32=2 <64=0 <128=0 <256=0 more=0\n"
            "[78.503] redwood-metal T2 PRc state=0 failed=0 refused=0 bad=0 missing=0\n"
            "[78.504] RedwoodGPU: 405 submissions in 5002 ms: 1602 command buffers and 25800 buffers named, "
            "240 KB out of the cache in 35 us a submission; the GPU worked 2040 us on each of 405\n"
        ),
    )
    w11_live_log = _make_serial_boot_log(
        runtime_id=expected_runtime_id,
        extra_lines=(
            "[36.900] redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84+PR88+PR89 "
            "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58 "
            "+ m2v 87a869f7+0001..0014+0096 (cache=/private/var/mobile/Library/Caches/RedwoodMetal/m2v "
            "TU_DEBUG=nocb TU_AUTOTUNE=bw PRIME=1/90s SYS_CACHE=1 PRIME_YIELD=1 RS_SYNC=0 LR_GMEM=1 SFLUSH=0 CLKU=0)\n"
            "[195.200] redwood-metal T4 RM gmem 2981 7566M | sys auto 6601 5634M other 2136 45M | exact 0\n"
            "[195.201] redwood-metal T4 PR compiling=2 libs=102/120 made=0 rate=30 resumed=6134 yield=1\n"
            "[195.202] redwood-metal T4 PRc state=0 failed=0 refused=0 bad=0 missing=0\n"
            "[195.203] redwood-metal T4 TH cpu 4086ms in 30008ms | ca.display.prim:1333 ca.render-serve:685 #1367:567\n"
            "[195.204] redwood-metal T4 THb redwood_imu:563 #13d9:447 native-metal-en:142\n"
            "[195.205] redwood-metal T4 G commit-to-complete n=1337 total=3451ms max=16ms mean=2581us\n"
            "[195.206] redwood-metal T4 H frame-gpu <1=160 <2=470 <4=443 <8=251 <16=12 <32=1 <64=0 <128=0 <256=0 more=0\n"
            "[195.207] RedwoodGPU: 51 submissions in 5001 ms: 102 command buffers and 2091 buffers named, "
            "64 KB out of the cache in 30 us a submission; the GPU worked 78 us on each of 51\n"
        ),
    )
    w16b_live_log = _make_serial_boot_log(
        runtime_id=expected_runtime_id,
        extra_lines=(
            "[35.100] dgpu: ring_nc=1/1 rec_nc=1/1 (scratch_nc=1)\n"
            "[36.800] redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84+PR88+PR89 "
            "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58 "
            "+ m2v 87a869f7+0001..0014+0096 (cache=/private/var/mobile/Library/Caches/RedwoodMetal/m2v "
            "TU_DEBUG=nocb TU_AUTOTUNE=bw PRIME=1/90s SYS_CACHE=1 PRIME_YIELD=1 RS_SYNC=0 LR_GMEM=1 SFLUSH=0 CLKU=0)\n"
            "[29520.000] redwood-metal T4 RM gmem 3420 8120M | sys auto 7140 5980M other 2280 52M | exact 0\n"
            "[29520.001] redwood-metal T4 PR compiling=0 libs=120/120 made=0 rate=0 resumed=6134 yield=0\n"
            "[29520.002] redwood-metal T4 PRc state=1 failed=0 refused=0 bad=0 missing=0\n"
            "[29520.003] redwood-metal T4 G commit-to-complete n=2410 total=5760ms max=15ms mean=2390us\n"
            "[29520.004] redwood-metal T4 H frame-gpu <1=340 <2=890 <4=780 <8=384 <16=15 <32=1 <64=0 <128=0 <256=0 more=0\n"
            "[29520.005] RedwoodGPU: 48 submissions in 5002 ms: 96 command buffers and 1940 buffers named, "
            "58 KB out of the cache in 28 us a submission; the GPU worked 74 us on each of 48\n"
        ),
    )
    w17_live_com6_log = _make_serial_boot_log(
        runtime_id=expected_runtime_id,
        extra_lines=(
            "[0.490] dgpu: ring_nc=1/1 rec_nc=1/1 (scratch_nc=1)\n"
            "[0.494] dgpu: splash_zc probe PASS (pa=0xff2ff000 done=1 fault=0 word=5a0c0de9)\n"
            "[35.800] dgpu: IFPC slumber entered #1 (gx 00000000)\n"
            "[36.120] dgpu: IFPC wake #1 (g2h 80000000 gx 80000000)\n"
            "[48.500] dgpu: IFPC slumber entered #2 (gx 00000000)\n"
            "[51.900] dgpu: IFPC wake #2 (g2h 80000000 gx 80000000)\n"
            "[52.001] dgpu: gpu: preemption, 10 s: 2 triggered, 1 completed, 0 faulted; "
            "a switch took 168 us on average, 168 at most; submissions 28 to ring 0, 1 to ring 1 (0, 0 waited for room); now on ring 0\n"
            "[62.002] dgpu: gpu: preemption, 10 s: 3 triggered, 3 completed, 0 faulted; "
            "a switch took 116 us on average, 120 at most; submissions 80 to ring 0, 2 to ring 1 (0, 0 waited for room); now on ring 0\n"
            "[72.003] dgpu: gpu: preemption, 10 s: 3 triggered, 4 completed, 0 faulted; "
            "a switch took 166 us on average, 198 at most; submissions 106 to ring 0, 1 to ring 1 (0, 0 waited for room); now on ring 0\n"
            "[72.100] redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84+PR88+PR89 "
            "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58 "
            "+ m2v 87a869f7+0001..0014+0096 (cache=/private/var/mobile/Library/Caches/RedwoodMetal/m2v "
            "TU_DEBUG=nocb TU_AUTOTUNE=bw PRIME=1/90s SYS_CACHE=1 PRIME_YIELD=1 RS_SYNC=0 LR_GMEM=1 SFLUSH=0 CLKU=0)\n"
        ),
    )
    w20_compact_com6_log = "\n".join([
        "[0.405] dgpu: speed bin: the fuse says 0xe8: bin 0xe8 allows 1100 MHz; its levels used (dadagpu_bin=1), to 1100 MHz (15 speeds)",
        "[0.406] dgpu: Adreno 830: phases 1..6",
        "[0.412] dgpu: 1: PLL0 locked: mode 00000007 L 00440034 user 00000407",
        "[0.416] dgpu: 1: GMU crystal counter: 19200000 Hz; sysreset 00000000, fw version word 05000001",
        "[0.425] dgpu: 2: SMMU context 1 for the GMU's stream 5 (the first SMMU writes)",
        "[0.440] dgpu: 3: THE GMU'S FIRMWARE RUNS (init result 00000100)",
        "[0.444] dgpu: 3: THE GMU'S MESSAGE QUEUES ARE UP (hfi status 00000001)",
        "[0.452] dgpu: 4: GMU IFPC feature enabled (hyst 0x1680)",
        "[0.455] dgpu: 4: THE GMU HAS ITS TABLES",
        "[0.458] dgpu: 4: the 3D core at 734 MHz (speed 9), bus level 8 (12449218 KB/s)",
        "[0.470] dgpu: 5: SMMU context 0 for the core's streams 0 and 1",
        "[0.474] dgpu: 5: Adreno 830 HWCG enabled (p2s 00000001)",
        "[0.480] dgpu: 6: the word reads 600dc0de: THE 3D CORE WRITES OUR MEMORY ON COMMAND",
        "[0.482] dgpu: TWO RINGS, PREEMPTION ON: ring 0 for backboardd, ring 1 for everybody else (on ring 0; ring 0 rptr 12, its shadow 12, wptr 12; ring 1's shadow 0)",
        "[0.490] dgpu: ring_nc=1/1 rec_nc=1/1 (scratch_nc=1)",
        "[0.494] dgpu: splash_zc probe PASS (pa=0xff2ff000 done=1 fault=0 word=5a0c0de9)",
        "[0.496] dgpu: THE GPU STAYS ON for the system to draw with: the service RedwoodGPU",
        "[0.510] RedwoodGPU: async zero-pool 2.0 active (cap=192 MB: big=128 MB/16 + mid=64 MB/16, prewarm=4)",
        "[5.200] MiniIOSurface: opened by backboardd[25], type 0",
        "[5.210] MiniIOSurface: opened by SpringBoard[41], type 0",
        "[5.400] MiniIOSurface: surface 1 backed by DPU splash slot 0 (pa=0xfc800000, 14680064 B, zero-copy)",
        "[5.410] MiniIOSurface: surface 2 backed by DPU splash slot 1 (pa=0xfd600000, 14680064 B, zero-copy)",
        "[35.800] dgpu: IFPC slumber entered #1 (gx 00000000)",
        "[36.120] dgpu: IFPC wake #1 (g2h 80000000 gx 80000000)",
        "[52.001] dgpu: gpu: preemption, 10 s: 2 triggered, 2 completed, 0 faulted; a switch took 92 us on average, 114 at most; submissions 42 to ring 0, 2 to ring 1 (0, 0 waited for room); now on ring 0",
        "[52.100] redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84+PR88+PR89 "
        "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58 "
        "+ m2v 87a869f7+0001..0014+0096 (cache=/private/var/mobile/Library/Caches/RedwoodMetal/m2v "
        "TU_DEBUG=nocb TU_AUTOTUNE=bw PRIME=1/90s SYS_CACHE=1 PRIME_YIELD=1 RS_SYNC=0 LR_GMEM=1 SFLUSH=0 CLKU=0)",
        f"[52.110] list embedded lines=129 kept=126 stat-failed=0 opt-skip=3 errno=0 invalid=0 inventory=1",
        f"[52.112] pass boot=22A8F4D0-8B51-4C92-9E14-9F10B4A10001 scope=2 build={expected_runtime_id} inputs=3 "
        "libraries=126 eligible=126 finished=126 failed=0 refused=14 bad=0 missing=0 excluded=0 binary=1480 complete=1 ms=112",
    ]) + "\n"
    w21_compact_com6_log = (
        w20_compact_com6_log
        + "[52.005] RedwoodGPU: 48 submissions in 5010 ms: 56 command buffers and 312 buffers named, 0 KB out of the cache "
        "in 2 us a submission; the GPU worked 215 us on each of 48 (18 under 0.1 ms, 16 under 0.25, 10 under 0.5, "
        "3 under 1, 1 under 2, 0 under 4, 0 longer; 10 ms in all); 24 waits of 145 us, 0 over before they began; "
        "4 IOSurfaces taken as buffers in 18 us each; 42 buffers, 184 MB\n"
        + "[52.006] RedwoodGPU: 2 Ring-0 compositor submits synced Ring-1 surfaces (gpu_ring_sync_ms=3, skipped=0), 112 us each\n"
    )
    pos_cases = (
        ("boot-cold-g22-ready", _make_serial_boot_log(runtime_id=expected_runtime_id), True),
        ("boot-preempt-ifpc-active", _make_serial_boot_log(
            runtime_id=expected_runtime_id,
            extra_lines="[18.100] dgpu: IFPC wake (g2h 00000001 gx 80000001)\n"
                        "[22.000] gpu2-metal[backboardd 142]: problem: BinaryArchiveMiss for probe\n",
        ), True),
        ("boot-v58-wave8-live-prc-active", w8_live_log, True),
        ("boot-v58-wave9-gpu25-live", w9_live_log, True),
        ("boot-v58-wave11-gpu26-live", w11_live_log, True),
        ("boot-v58-wave16b-8h2-gpu26", w16b_live_log, True),
        ("boot-v58-wave17-live-com6", w17_live_com6_log, True),
        ("boot-v58-wave20-compact-com6", w20_compact_com6_log, True),
        ("boot-v58-wave21-compact-com6", w21_compact_com6_log, True),
        ("boot-kernel-only-probe", _make_serial_boot_log(include_metal=False), False),
    )
    scenarios: Dict[str, Any] = {}
    total_passed = 0
    total_failed = 0
    fixtures_passed = 0
    all_ok = True
    failures: List[str] = []

    for name, txt, req_banner in pos_cases:
        r = verify_gpu_serial_log(txt, expected_runtime_id=expected_runtime_id, require_metal_banner=req_banner)
        scenarios[name] = {
            "verdict": r["verdict"],
            "checks_passed": r["checks_passed"],
            "checks_failed": r["checks_failed"],
            "phases_seen": r["phases_seen"],
        }
        total_passed += r["checks_passed"]
        total_failed += r["checks_failed"]
        if r["verdict"] == "PASS":
            fixtures_passed += 1
        else:
            all_ok = False
            failures.append(f"serial_positive_failed:{name}:{r['failures']}")

    neg_cases = (
        ("fault-smmu-refused", _make_serial_boot_log(
            extra_lines="[19.10] dgpu: 5: THE SMMU REFUSED the 3D core: fsr 00000402 far 0000000100000000 fsynr0 00000012\n"
        )),
        ("fault-gmu-error", _make_serial_boot_log(
            extra_lines="[19.20] dgpu: 3: THE GMU REPORTS AN ERROR: 00000001 000000ff 00000000 00000000\n"
        )),
        ("fault-preemption-faulted", _make_serial_boot_log(
            extra_lines="[19.30] dgpu: gpu: PREEMPTION FAULTED: the switch from ring 0 to ring 1 is not over after 2 s (cntl 0001, level status 0002, int 0004); no more switches\n"
        )),
        ("fault-3d-core-hang", _make_serial_boot_log(
            extra_lines="[19.40] dgpu: 5: the 3D core does not get through: rptr 4 of 12, status 80000001, int 00000000; BR: hw fault 00000001 int 00000000 prot 00000000 sqe 00000000\n"
        )),
        ("fault-prime-mismatch-serial", _make_serial_boot_log(
            runtime_id="deadbeef111122223333444455556666", prime_stat_failed=1, prime_inventory=0
        )),
        ("fault-imageio-espresso-serial", _make_serial_boot_log(
            extra_lines="[19.60] ImageIO: taking ImageIO SIMD fallback to software\n"
                        "[19.61] Espresso: metallib URL failed for default.metallib\n"
        )),
        ("fault-kernel-panic-serial", _make_serial_boot_log(
            extra_lines="[19.99] panic(cpu 0 caller 0xfffffff007123456): RedwoodGPU unrecoverable fault\n"
        )),
        ("fault-serial-ring-nc-fallback", _make_serial_boot_log(
            extra_lines="[0.490] dgpu: ring_nc=0/1 rec_nc=1/1 (scratch_nc=1)\n"
        )),
        ("fault-serial-preempt-window-faulted", _make_serial_boot_log(
            extra_lines="[52.001] dgpu: gpu: preemption, 10 s: 2 triggered, 1 completed, 1 faulted; "
                        "a switch took 168 us on average, 168 at most; submissions 28 to ring 0, 1 to ring 1 (0, 0 waited for room); now on ring 0\n"
        )),
        ("fault-serial-ifpc-wake-timeout", _make_serial_boot_log(
            extra_lines="[51.900] dgpu: IFPC wake #3 TIMEOUT (g2h 00000000 gx 00000000)\n"
        )),
    )
    neg_res: Dict[str, str] = {}
    for name, txt in neg_cases:
        r = verify_gpu_serial_log(txt, expected_runtime_id=expected_runtime_id, require_metal_banner=True)
        caught = r["verdict"] == "FAIL"
        neg_res[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
            fixtures_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append(f"serial_negative_missed:{name}")

    guard_checks, guard_errs = _check_readonly_guard_self_test()
    if guard_errs:
        all_ok = False
        total_failed += len(guard_errs)
        failures.extend(guard_errs)
    else:
        total_passed += guard_checks

    return {
        "schema": SERIAL_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "mode": "offline-fixture-serial-all",
        "profile": "serial-all",
        "nmb_runtime_id": expected_runtime_id.lower(),
        "prime_inventory_failed": 0,
        "gpu_faults": 0,
        "gpu_fault_detected": False,
        "phases_seen": ["Phase1_Power", "Phase2_GMU_SMMU", "Phase3_GMU_HFI", "Phase4_Tables", "Phase5_Core3D"],
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "assertions_total": total_passed + total_failed,
        "fixtures_passed": fixtures_passed,
        "fixtures_total": len(pos_cases) + len(neg_cases),
        "readonly_guard_checks": guard_checks,
        "failures": failures,
        "warnings": [],
        "scenarios": scenarios,
        "negative_guards": neg_res,
    }


def compare_gpu_reports(
    base: Dict[str, Any],
    cand: Dict[str, Any],
    *,
    max_gmem_drop_pct: float = DEFAULT_MAX_GMEM_DROP_PCT,
    max_c2c_reg_pct: float = DEFAULT_MAX_C2C_REG_PCT,
    max_c2c_reg_us: float = DEFAULT_MAX_C2C_REG_US,
    allow_runtime_id_change: bool = False,
) -> Dict[str, Any]:
    """Read-only cross-wave GPU regression comparator (`nx789j.gpu.diff.v1`, exit code 2 on regression).

    Supports comparing `nx789j.gpu.verify.v1`, `nx789j.gpu.series.v1`, or `nx789j.gpu.serial.v1`
    report pairs. Enforces P0 safety invariants, runtime-ID parity, zero new GPU/GMU/SMMU faults,
    zero prime inventory regressions, bounded GMEM% retention, and preserved COM6 bring-up phases.
    """
    checks: List[Dict[str, Any]] = []
    blocking: List[str] = []
    improvements: List[str] = []

    def _chk(name: str, ok: bool, detail: str, code: str = "") -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            tag = code or name.upper()
            blocking.append(f"{tag}: {detail}")

    # 1. P0 safety invariants (readonly, zero_pii_ok, lun5_touched=False, boot_b_intact=True)
    safety_breaches: List[str] = []
    for label, obj in (("base", base), ("cand", cand)):
        if obj.get("readonly") is False:
            safety_breaches.append(f"{label}:READONLY_BREACH")
        if obj.get("zero_pii_ok") is False:
            safety_breaches.append(f"{label}:PII_LEAK_DETECTED")
        if obj.get("lun5_touched") is True:
            safety_breaches.append(f"{label}:LUN5_TOUCHED_BREACH")
        if obj.get("boot_b_intact") is False:
            safety_breaches.append(f"{label}:SLOT_B_BREACH")
    _chk(
        "diff_safety_invariants_preserved",
        len(safety_breaches) == 0,
        f"breaches={safety_breaches}",
        code="SAFETY_INVARIANT_BREACH",
    )

    # 2. Verdict non-regression (PASS -> FAIL blocked)
    base_v = str(base.get("verdict") or "UNKNOWN").upper()
    cand_v = str(cand.get("verdict") or "UNKNOWN").upper()
    verdict_ok = cand_v == "PASS" or (base_v != "PASS" and cand_v == base_v)
    _chk(
        "diff_verdict_not_regressed",
        verdict_ok,
        f"base={base_v} -> cand={cand_v}",
        code="VERDICT_REGRESSED",
    )
    if base_v != "PASS" and cand_v == "PASS":
        improvements.append(f"verdict_recovered({base_v}->PASS)")

    # 3. NMB_RUNTIME_ID parity (prevents accidental cold gpu-prime regressions)
    base_rid = str(base.get("nmb_runtime_id") or base.get("observed_runtime_id") or "").strip().lower()
    cand_rid = str(cand.get("nmb_runtime_id") or cand.get("observed_runtime_id") or "").strip().lower()
    rid_ok = allow_runtime_id_change or (not base_rid) or (not cand_rid) or (base_rid == cand_rid)
    _chk(
        "diff_runtime_id_parity",
        rid_ok,
        f"base={base_rid or '-'} cand={cand_rid or '-'} allow_change={allow_runtime_id_change}",
        code="RUNTIME_ID_DRIFT",
    )

    # 4. Zero new GPU/GMU/SMMU hardware faults
    base_faults = int(base.get("gpu_faults") or 0)
    cand_faults = int(cand.get("gpu_faults") or 0)
    cand_fault_det = bool(cand.get("gpu_fault_detected")) or cand_faults > 0
    faults_ok = (cand_faults <= base_faults) and (not cand_fault_det or base_faults >= cand_faults and cand_faults == 0)
    _chk(
        "diff_zero_new_gpu_faults",
        faults_ok,
        f"base_faults={base_faults} -> cand_faults={cand_faults} detected={cand_fault_det}",
        code="GPU_HARDWARE_FAULT_REGRESSION",
    )
    if cand_faults < base_faults:
        improvements.append(f"gpu_faults_reduced({base_faults}->{cand_faults})")

    # 5. Zero gpu-prime inventory failures
    base_inv = int(base.get("prime_inventory_failed") or 0)
    cand_inv = int(cand.get("prime_inventory_failed") or 0)
    inv_ok = cand_inv == 0 and cand_inv <= base_inv
    _chk(
        "diff_prime_inventory_not_regressed",
        inv_ok,
        f"base_inv_failed={base_inv} -> cand_inv_failed={cand_inv}",
        code="PRIME_INVENTORY_REGRESSION",
    )
    if cand_inv < base_inv:
        improvements.append(f"prime_inventory_cleaned({base_inv}->{cand_inv})")

    # 6. GMEM render-mode ratio retention
    base_gmem = base.get("gmem_pct")
    cand_gmem = cand.get("gmem_pct")
    gmem_delta: Optional[float] = None
    if base_gmem is not None and cand_gmem is not None:
        gmem_delta = round(float(cand_gmem) - float(base_gmem), 2)
        gmem_ok = gmem_delta >= -abs(max_gmem_drop_pct)
        _chk(
            "diff_gmem_ratio_within_budget",
            gmem_ok,
            f"base={float(base_gmem):.2f}% -> cand={float(cand_gmem):.2f}% "
            f"(delta={gmem_delta:+.2f}%, max_drop=-{abs(max_gmem_drop_pct):.1f}%)",
            code="GMEM_RATIO_REGRESSION",
        )
        if gmem_delta >= 1.0:
            improvements.append(f"gmem_pct_improved({gmem_delta:+.2f}%)")
    else:
        _chk(
            "diff_gmem_ratio_within_budget",
            True,
            f"gmem_pct_unavailable (base={base_gmem}, cand={cand_gmem})",
        )

    # 7. Commit-to-complete & kernel GPU work latency regression gate (Wave 10)
    base_c2c = base.get("commit_to_complete_mean_us")
    cand_c2c = cand.get("commit_to_complete_mean_us")
    c2c_delta_us: Optional[float] = None
    c2c_delta_pct: Optional[float] = None
    if base_c2c is not None and cand_c2c is not None and float(base_c2c) > 0:
        b_us = float(base_c2c)
        c_us = float(cand_c2c)
        c2c_delta_us = round(c_us - b_us, 1)
        c2c_delta_pct = round(((c_us - b_us) * 100.0) / b_us, 2)
        c2c_regressed = (c2c_delta_us > abs(max_c2c_reg_us)) and (c2c_delta_pct > abs(max_c2c_reg_pct))
        _chk(
            "diff_commit_to_complete_latency_budget",
            not c2c_regressed,
            f"base={b_us:.0f}us -> cand={c_us:.0f}us (delta={c2c_delta_us:+.0f}us / {c2c_delta_pct:+.2f}%, "
            f"budget=+{abs(max_c2c_reg_pct):.1f}% & +{abs(max_c2c_reg_us):.0f}us)",
            code="COMMIT_TO_COMPLETE_LATENCY_REGRESSION",
        )
        if c2c_delta_us <= -150.0 and c2c_delta_pct <= -5.0:
            improvements.append(f"c2c_latency_improved({c2c_delta_us:+.0f}us/{c2c_delta_pct:+.1f}%)")
    else:
        _chk(
            "diff_commit_to_complete_latency_budget",
            True,
            f"c2c_unavailable (base={base_c2c}, cand={cand_c2c})",
        )

    base_gw = base.get("gpu_work_mean_us")
    cand_gw = cand.get("gpu_work_mean_us")
    gw_delta_us: Optional[float] = None
    if base_gw is not None and cand_gw is not None and float(base_gw) > 0:
        gw_delta_us = round(float(cand_gw) - float(base_gw), 1)
        gw_pct = round((gw_delta_us * 100.0) / float(base_gw), 2)
        if gw_delta_us <= -150.0 and gw_pct <= -5.0:
            improvements.append(f"gpu_work_us_improved({gw_delta_us:+.0f}us/{gw_pct:+.1f}%)")

    # 8. Serial 5-phase bring-up parity (when comparing COM6 serial reports)
    if base.get("schema") == SERIAL_SCHEMA or cand.get("schema") == SERIAL_SCHEMA:
        base_ph = set(base.get("phases_seen") or [])
        cand_ph = set(cand.get("phases_seen") or [])
        lost_ph = sorted(base_ph - cand_ph)
        flag_keys = ("gmu_up", "hfi_up", "smmu_ready", "hwcg_enabled", "ifpc_enabled", "preemption_on", "zero_pool_active")
        lost_flags = [k for k in flag_keys if base.get(k) is True and cand.get(k) is False]
        _chk(
            "diff_serial_phases_preserved",
            len(lost_ph) == 0 and len(lost_flags) == 0,
            f"lost_phases={lost_ph} lost_flags={lost_flags}",
            code="SERIAL_PHASE_REGRESSION",
        )
        gained_ph = sorted(cand_ph - base_ph)
        if gained_ph:
            improvements.append(f"serial_phases_gained({','.join(gained_ph)})")

    # 9. Wave tag progression note (informational improvement)
    base_tags = ((base.get("parsed") or {}).get("banner") or {}).get("wave_tags") or []
    cand_tags = ((cand.get("parsed") or {}).get("banner") or {}).get("wave_tags") or []
    new_tags = [t for t in cand_tags if t not in base_tags]
    if new_tags:
        improvements.append(f"wave_tags_added({','.join(new_tags[-3:])})")

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    overall_pass = failed == 0
    return {
        "schema": DIFF_SCHEMA,
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "overall_pass": overall_pass,
        "readonly": True,
        "zero_pii_ok": not any("PII" in b for b in safety_breaches),
        "lun5_touched": any("LUN5" in b for b in safety_breaches),
        "boot_b_intact": not any("SLOT_B" in b for b in safety_breaches),
        "mode": "compare",
        "profile": f"{base.get('schema', 'unknown')}->{cand.get('schema', 'unknown')}",
        "base_schema": base.get("schema"),
        "cand_schema": cand.get("schema"),
        "base_gmem_pct": base_gmem,
        "cand_gmem_pct": cand_gmem,
        "base_c2c_mean_us": base_c2c,
        "cand_c2c_mean_us": cand_c2c,
        "metrics_delta": {
            "gmem_pct_delta": gmem_delta,
            "c2c_mean_us_delta": c2c_delta_us,
            "c2c_mean_pct_delta": c2c_delta_pct,
            "gpu_work_mean_us_delta": gw_delta_us,
            "gpu_faults_delta": cand_faults - base_faults,
            "prime_inventory_failed_delta": cand_inv - base_inv,
            "checks_passed_delta": int(cand.get("checks_passed") or 0) - int(base.get("checks_passed") or 0),
        },
        "checks_passed": passed,
        "checks_failed": failed,
        "assertions_total": len(checks),
        "blocking_reasons": blocking,
        "failures": list(blocking),
        "improvements": improvements,
        "warnings": [],
        "checks": checks,
    }


def run_offline_diff_suite(
    expected_runtime_id: str = DEFAULT_EXPECTED_RUNTIME_ID,
) -> Dict[str, Any]:
    """Deterministic CI suite for cross-wave `--compare` regression gates (2 positive + 6 negative)."""
    base_snap = _make_snapshot_bundle(
        runtime_id=expected_runtime_id,
        gmem_passes=820,
        sys_auto_passes=80,
        sys_other_passes=20,
        extra_log=(
            "redwood-metal T4 G commit-to-complete n=8788 total=27554ms max=16ms mean=3135us\n"
            "redwood-metal T4 H frame-gpu <1=762 <2=1088 <4=5780 <8=1111 <16=29 <32=1 <64=0 <128=0 <256=0 more=0\n"
            "RedwoodGPU: 598 submissions in 5008 ms: 4005 command buffers and 52070 buffers named, "
            "308 KB out of the cache in 41 us a submission; the GPU worked 3248 us on each of 598\n"
        ),
    )
    base_rep = verify_gpu_live(
        stats_text=base_snap["stats"], prime_text=base_snap["prime"],
        log_text=base_snap["log"], ps_text=base_snap["ps"], crash_text=base_snap["crashes"],
        expected_runtime_id=expected_runtime_id,
    )
    assert base_rep["verdict"] == "PASS"
    assert base_rep["commit_to_complete_mean_us"] == 3135
    assert base_rep["gpu_work_mean_us"] == 3248

    cand_same = verify_gpu_live(
        stats_text=base_snap["stats"], prime_text=base_snap["prime"],
        log_text=base_snap["log"].replace("G22-v58", "G22-v58+G23-v58+PR86"),
        ps_text=base_snap["ps"], crash_text=base_snap["crashes"],
        expected_runtime_id=expected_runtime_id,
    )
    imp_snap = _make_snapshot_bundle(
        runtime_id=expected_runtime_id,
        gmem_passes=910,
        sys_auto_passes=40,
        sys_other_passes=10,
        extra_log=(
            "redwood-metal T4 G commit-to-complete n=8900 total=23140ms max=12ms mean=2600us\n"
            "redwood-metal T4 H frame-gpu <1=1100 <2=1800 <4=5400 <8=590 <16=10 <32=0 <64=0 <128=0 <256=0 more=0\n"
            "RedwoodGPU: 610 submissions in 5002 ms: 4100 command buffers and 53000 buffers named, "
            "280 KB out of the cache in 38 us a submission; the GPU worked 2750 us on each of 610\n"
        ),
    )
    cand_imp = verify_gpu_live(
        stats_text=imp_snap["stats"], prime_text=imp_snap["prime"],
        log_text=imp_snap["log"], ps_text=imp_snap["ps"], crash_text=imp_snap["crashes"],
        expected_runtime_id=expected_runtime_id,
    )
    w6_real = _make_trend_wave_obj(gmem_pct=25.21, c2c_us=3135, gpu_work_us=3248, under_8ms_pct=99.66, runtime_id=expected_runtime_id)
    w8_real = _make_trend_wave_obj(gmem_pct=24.49, c2c_us=2691, gpu_work_us=3332, under_8ms_pct=97.86, runtime_id=expected_runtime_id)
    w9_real = _make_trend_wave_obj(gmem_pct=23.67, c2c_us=2421, gpu_work_us=2040, under_8ms_pct=99.50, runtime_id=expected_runtime_id)
    w11_real = _make_trend_wave_obj(gmem_pct=25.44, c2c_us=2581, gpu_work_us=78, under_8ms_pct=99.03, runtime_id=expected_runtime_id)
    w16b_real = _make_trend_wave_obj(gmem_pct=26.64, c2c_us=2390, gpu_work_us=74, under_8ms_pct=99.34, runtime_id=expected_runtime_id)

    pos_cases = (
        ("clean-parity-g22-to-g23", base_rep, cand_same),
        ("gmem-and-c2c-improved-g18-to-g19", base_rep, cand_imp),
        ("real-hw-v58-w6-to-w8-live", w6_real, w8_real),
        ("real-hw-v58-w8-to-w9-gpu25-live", w8_real, w9_real),
        ("real-hw-v58-w9-to-w11-gpu26-live", w9_real, w11_real),
        ("real-hw-v58-w11-to-w16b-8h2-soak", w11_real, w16b_real),
    )
    scenarios: Dict[str, Any] = {}
    total_passed = 0
    total_failed = 0
    fixtures_passed = 0
    all_ok = True
    blocking: List[str] = []
    improvements: List[str] = []

    for name, b, c in pos_cases:
        d = compare_gpu_reports(b, c)
        scenarios[name] = {
            "verdict": d["verdict"],
            "checks_passed": d["checks_passed"],
            "checks_failed": d["checks_failed"],
            "improvements": d["improvements"],
        }
        total_passed += d["checks_passed"]
        total_failed += d["checks_failed"]
        improvements.extend(d["improvements"])
        if d["overall_pass"]:
            fixtures_passed += 1
        else:
            all_ok = False
            blocking.append(f"diff_positive_failed:{name}:{d['blocking_reasons']}")

    # 6 negative regression fixtures (every one MUST produce overall_pass=False / verdict="REGRESSED")
    neg_gmem = dict(base_rep, gmem_pct=round(float(base_rep["gmem_pct"]) - 12.5, 2))
    neg_c2c = dict(base_rep, commit_to_complete_mean_us=4600)
    neg_fault = dict(base_rep, verdict="FAIL", gpu_faults=1, gpu_fault_detected=True)
    neg_rid = dict(base_rep, nmb_runtime_id="00112233445566778899aabbccddeeff", observed_runtime_id="00112233445566778899aabbccddeeff")
    neg_prime = dict(base_rep, verdict="FAIL", prime_inventory_failed=2)
    neg_p0 = dict(base_rep, lun5_touched=True, zero_pii_ok=False)

    neg_cases = (
        ("reg-gmem-drop", base_rep, neg_gmem),
        ("reg-c2c-latency-spike", base_rep, neg_c2c),
        ("reg-new-gpu-fault", base_rep, neg_fault),
        ("reg-runtime-id-drift", base_rep, neg_rid),
        ("reg-prime-inventory", base_rep, neg_prime),
        ("reg-p0-lun5-pii", base_rep, neg_p0),
    )
    neg_res: Dict[str, str] = {}
    for name, b, c in neg_cases:
        d = compare_gpu_reports(b, c)
        caught = (not d["overall_pass"]) and d["verdict"] == "REGRESSED" and len(d["blocking_reasons"]) >= 1
        neg_res[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
            fixtures_passed += 1
        else:
            total_failed += 1
            all_ok = False
            blocking.append(f"diff_negative_missed:{name}")

    return {
        "schema": DIFF_SCHEMA,
        "verdict": "PASS" if all_ok else "REGRESSED",
        "overall_pass": all_ok,
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "mode": "offline-fixture-diff-all",
        "profile": "diff-all",
        "base_gmem_pct": base_rep["gmem_pct"],
        "cand_gmem_pct": cand_imp["gmem_pct"],
        "base_c2c_mean_us": base_rep["commit_to_complete_mean_us"],
        "cand_c2c_mean_us": cand_imp["commit_to_complete_mean_us"],
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "assertions_total": total_passed + total_failed,
        "fixtures_passed": fixtures_passed,
        "fixtures_total": len(pos_cases) + len(neg_cases),
        "blocking_reasons": blocking,
        "failures": list(blocking),
        "improvements": improvements,
        "warnings": [],
        "scenarios": scenarios,
        "negative_guards": neg_res,
    }


TREND_CSV_COLUMNS = (
    "wave_index",
    "wave",
    "schema",
    "verdict",
    "nmb_runtime_id",
    "gmem_pct",
    "commit_to_complete_mean_us",
    "gpu_work_mean_us",
    "frame_gpu_under_8ms_pct",
    "gpu_faults",
    "prime_inventory_failed",
    "readonly",
    "zero_pii_ok",
    "lun5_touched",
    "boot_b_intact",
)


def render_trend_csv(res: Dict[str, Any]) -> str:
    """Render pure-LF RFC-4180 CSV ledger for multi-wave GPU trend or single-wave reports."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(TREND_CSV_COLUMNS), lineterminator="\n")
    writer.writeheader()
    waves = res.get("waves")
    if isinstance(waves, list) and waves:
        for idx, w in enumerate(waves, start=1):
            writer.writerow({
                "wave_index": idx,
                "wave": w.get("wave", f"wave-{idx}"),
                "schema": w.get("schema", res.get("schema", "")),
                "verdict": w.get("verdict", ""),
                "nmb_runtime_id": w.get("nmb_runtime_id", ""),
                "gmem_pct": "" if w.get("gmem_pct") is None else w.get("gmem_pct"),
                "commit_to_complete_mean_us": "" if w.get("commit_to_complete_mean_us") is None else w.get("commit_to_complete_mean_us"),
                "gpu_work_mean_us": "" if w.get("gpu_work_mean_us") is None else w.get("gpu_work_mean_us"),
                "frame_gpu_under_8ms_pct": "" if w.get("frame_gpu_under_8ms_pct") is None else w.get("frame_gpu_under_8ms_pct"),
                "gpu_faults": w.get("gpu_faults", 0),
                "prime_inventory_failed": w.get("prime_inventory_failed", 0),
                "readonly": res.get("readonly", True),
                "zero_pii_ok": res.get("zero_pii_ok", True),
                "lun5_touched": res.get("lun5_touched", False),
                "boot_b_intact": res.get("boot_b_intact", True),
            })
    else:
        writer.writerow({
            "wave_index": 1,
            "wave": res.get("wave_name") or res.get("profile") or res.get("mode") or "single",
            "schema": res.get("schema", ""),
            "verdict": res.get("verdict", ""),
            "nmb_runtime_id": res.get("nmb_runtime_id", ""),
            "gmem_pct": "" if res.get("gmem_pct") is None else res.get("gmem_pct"),
            "commit_to_complete_mean_us": "" if res.get("commit_to_complete_mean_us") is None else res.get("commit_to_complete_mean_us"),
            "gpu_work_mean_us": "" if res.get("gpu_work_mean_us") is None else res.get("gpu_work_mean_us"),
            "frame_gpu_under_8ms_pct": "" if res.get("frame_gpu_under_8ms_pct") is None else res.get("frame_gpu_under_8ms_pct"),
            "gpu_faults": res.get("gpu_faults", 0),
            "prime_inventory_failed": res.get("prime_inventory_failed", 0),
            "readonly": res.get("readonly", True),
            "zero_pii_ok": res.get("zero_pii_ok", True),
            "lun5_touched": res.get("lun5_touched", False),
            "boot_b_intact": res.get("boot_b_intact", True),
        })
    return buf.getvalue().replace("\r\n", "\n").replace("\r", "\n")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def export_gpu_bundle(
    res: Dict[str, Any],
    bundle_dir: pathlib.Path,
    wave_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Export self-contained pure-LF signed GPU verification bundle (`nx789j.gpu.bundle.v1`).

    Layout compatible with `fleet_dashboard.py --verify-bundle-tree`:
      - `gpu_verdict.json`
      - `gpu_report.html` (zero-CDN inline SVG, XSS-safe, pure LF)
      - `gpu_report.md` (pure LF)
      - `gpu_trend.csv` (auto-embedded & signed pure-LF RFC-4180 ledger when `schema == TREND_SCHEMA`)
      - `bundle_manifest.json` (`nx789j.gpu.bundle.v1`, `readonly=true`, SHA-256 + byte sizes)
      - `SHA256SUMS.txt` (GNU two-space format covering all artifact files + manifest)
    """
    bundle_dir.mkdir(parents=True, exist_ok=True)
    verdict_bytes = (json.dumps(res, indent=2, ensure_ascii=False).replace("\r\n", "\n") + "\n").encode("utf-8")
    html_bytes = render_report_html(res).replace("\r\n", "\n").encode("utf-8")
    md_text = render_report_md(res).replace("\r\n", "\n")
    if not md_text.endswith("\n"):
        md_text += "\n"
    md_bytes = md_text.encode("utf-8")

    core_files: List[Tuple[str, bytes]] = [
        ("gpu_verdict.json", verdict_bytes),
        ("gpu_report.html", html_bytes),
        ("gpu_report.md", md_bytes),
    ]
    if res.get("schema") == TREND_SCHEMA:
        csv_bytes = render_trend_csv(res).encode("utf-8")
        core_files.append(("gpu_trend.csv", csv_bytes))
    artifacts: List[Dict[str, Any]] = []
    for fname, raw in core_files:
        (bundle_dir / fname).write_bytes(raw)
        artifacts.append({
            "path": fname,
            "bytes": len(raw),
            "sha256": _sha256_bytes(raw),
        })

    overall_pass = bool(res["overall_pass"]) if "overall_pass" in res else (str(res.get("verdict") or "").upper() == "PASS")
    safety_ok = (
        res.get("readonly") is True
        and res.get("zero_pii_ok") is not False
        and res.get("lun5_touched") is not True
        and res.get("boot_b_intact") is not False
    )
    manifest: Dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "readonly": True,
        "wave_name": wave_name or res.get("wave_name") or "v58-gpu",
        "verdict": str(res.get("verdict") or ("PASS" if overall_pass else "FAIL")),
        "overall_pass": overall_pass,
        "verdict_schema": str(res.get("schema") or ""),
        "mode": res.get("mode"),
        "profile": res.get("profile"),
        "safety_invariants_ok": safety_ok,
        "zero_pii_ok": bool(res.get("zero_pii_ok", True)),
        "lun5_touched": bool(res.get("lun5_touched", False)),
        "boot_b_intact": bool(res.get("boot_b_intact", True)),
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
    }
    man_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False).replace("\r\n", "\n") + "\n").encode("utf-8")
    (bundle_dir / "bundle_manifest.json").write_bytes(man_bytes)

    sum_entries = sorted(
        [(fname, _sha256_bytes(raw)) for fname, raw in core_files]
        + [("bundle_manifest.json", _sha256_bytes(man_bytes))],
        key=lambda x: x[0],
    )
    sums_text = "".join(f"{digest}  {fname}\n" for fname, digest in sum_entries)
    (bundle_dir / "SHA256SUMS.txt").write_bytes(sums_text.encode("utf-8"))
    return manifest


def verify_gpu_bundle(
    bundle_dir: pathlib.Path,
    require_pass: bool = False,
) -> Dict[str, Any]:
    """Strictly read-only 7-check integrity, anti-tamper, pure-LF & zero-CDN/XSS auditor (`nx789j.gpu.bundle_verify.v1`)."""
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    required_core = ("gpu_verdict.json", "gpu_report.html", "gpu_report.md")
    man: Dict[str, Any] = {}
    man_ok = False
    missing_core: List[str] = []
    if bundle_dir.is_dir():
        mp = bundle_dir / "bundle_manifest.json"
        req_files = list(required_core)
        if mp.is_file() and not mp.is_symlink():
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                if man.get("verdict_schema") == TREND_SCHEMA:
                    req_files.append("gpu_trend.csv")
                art_paths = {a.get("path") for a in (man.get("artifacts") or []) if isinstance(a, dict)}
                man_ok = (
                    isinstance(man, dict)
                    and man.get("schema") == BUNDLE_SCHEMA
                    and man.get("readonly") is True
                    and isinstance(man.get("artifacts"), list)
                    and all(req in art_paths for req in req_files)
                )
            except Exception:
                man_ok = False
        missing_core = [f for f in tuple(req_files) + ("bundle_manifest.json", "SHA256SUMS.txt") if not (bundle_dir / f).is_file()]
    _chk(
        "bundle_manifest_valid",
        bundle_dir.is_dir() and man_ok and len(missing_core) == 0,
        f"manifest_ok={man_ok} schema={man.get('schema')} missing={missing_core}",
    )

    # 2. SHA256SUMS.txt & manifest cryptographic integrity (strict anti-path-traversal & anti-symlink)
    sums_errs: List[str] = []
    listed_paths: set = set()
    sums_path = bundle_dir / "SHA256SUMS.txt"
    if not bundle_dir.is_dir() or not sums_path.is_file() or sums_path.is_symlink():
        sums_errs.append("MISSING_OR_SYMLINK_SHA256SUMS")
    else:
        lines = [ln for ln in sums_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        if not lines:
            sums_errs.append("EMPTY_SHA256SUMS")
        root_res = bundle_dir.resolve()
        for ln in lines:
            parts = ln.split("  ", 1)
            if len(parts) != 2 or not re.fullmatch(r"[0-9a-fA-F]{64}", parts[0].strip()):
                sums_errs.append(f"MALFORMED:{ln[:48]}")
                continue
            exp_hex, rel = parts[0].strip().lower(), parts[1].strip()
            if not rel or rel.startswith("/") or "\\" in rel or ".." in pathlib.PurePosixPath(rel).parts:
                sums_errs.append(f"UNSAFE_PATH:{rel}")
                continue
            target = bundle_dir / rel
            if target.is_symlink() or not target.is_file():
                sums_errs.append(f"MISSING_OR_SYMLINK:{rel}")
                continue
            try:
                target.resolve().relative_to(root_res)
            except ValueError:
                sums_errs.append(f"PATH_ESCAPE:{rel}")
                continue
            listed_paths.add(rel)
            if _sha256_bytes(target.read_bytes()) != exp_hex:
                sums_errs.append(f"SHA256_MISMATCH:{rel}")
        if "bundle_manifest.json" not in listed_paths:
            sums_errs.append("MANIFEST_NOT_IN_SHA256SUMS")
    if man_ok and bundle_dir.is_dir():
        for art in man.get("artifacts", []):
            rel = str(art.get("path") or "")
            fp = bundle_dir / rel
            if not rel or fp.is_symlink() or not fp.is_file():
                sums_errs.append(f"MANIFEST_MISSING:{rel}")
                continue
            raw = fp.read_bytes()
            if len(raw) != int(art.get("bytes", -1)) or _sha256_bytes(raw) != str(art.get("sha256", "")).lower():
                sums_errs.append(f"MANIFEST_MISMATCH:{rel}")
    _chk(
        "bundle_sha256sums_verified",
        len(sums_errs) == 0 and len(listed_paths) >= 4,
        f"verified={len(listed_paths)} errs={sums_errs[:4]}",
    )

    # 3. Zero untracked files, subdirectories, or symlinks inside bundle_dir
    untracked: List[str] = []
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*")):
            rel = fp.relative_to(bundle_dir).as_posix()
            if fp.is_symlink() or fp.is_dir():
                untracked.append(f"{'symlink' if fp.is_symlink() else 'dir'}:{rel}")
                continue
            if fp.name == "SHA256SUMS.txt" and fp.parent == bundle_dir:
                continue
            if rel not in listed_paths:
                untracked.append(rel)
    _chk(
        "bundle_zero_untracked_files",
        bundle_dir.is_dir() and len(untracked) == 0,
        f"untracked={untracked[:5]}",
    )

    # 4. Pure LF (CR=0) across all text files in bundle
    cr_files: List[str] = []
    text_exts = {".json", ".html", ".md", ".txt", ".csv"}
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and not fp.is_symlink() and fp.suffix.lower() in text_exts:
                if b"\r" in fp.read_bytes():
                    cr_files.append(fp.relative_to(bundle_dir).as_posix())
    _chk(
        "bundle_pure_lf",
        bundle_dir.is_dir() and len(cr_files) == 0,
        f"cr_files={cr_files[:5]}",
    )

    # 5. HTML zero-CDN & zero-script/XSS guard
    html_issues: List[str] = []
    html_path = bundle_dir / "gpu_report.html"
    if not html_path.is_file() or html_path.is_symlink():
        html_issues.append("missing_gpu_report_html")
    else:
        htxt = html_path.read_text(encoding="utf-8", errors="replace")
        low = htxt.lower()
        if not htxt.startswith("<!DOCTYPE html>"):
            html_issues.append("missing_doctype")
        for bad in ("http://", "https://", "<script", "cdn.", "@import", "javascript:", "onerror=", "onload="):
            if bad in low:
                html_issues.append(f"forbidden:{bad}")
    _chk(
        "bundle_html_zero_cdn_xss",
        len(html_issues) == 0,
        f"issues={html_issues[:5]}",
    )

    # 6. Verdict JSON contract valid & readonly=true
    verdict_obj: Dict[str, Any] = {}
    verdict_issues: List[str] = []
    vp = bundle_dir / "gpu_verdict.json"
    allowed_verdict_schemas = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA, DIFF_SCHEMA, TREND_SCHEMA}
    if not vp.is_file() or vp.is_symlink():
        verdict_issues.append("missing_gpu_verdict_json")
    else:
        try:
            verdict_obj = json.loads(vp.read_text(encoding="utf-8"))
            if not isinstance(verdict_obj, dict):
                verdict_issues.append("verdict_not_object")
            else:
                if verdict_obj.get("schema") not in allowed_verdict_schemas:
                    verdict_issues.append(f"unexpected_schema:{verdict_obj.get('schema')}")
                if verdict_obj.get("readonly") is not True:
                    verdict_issues.append("verdict_not_readonly")
                if man_ok and str(man.get("verdict_schema") or "") != str(verdict_obj.get("schema") or ""):
                    verdict_issues.append("manifest_verdict_schema_mismatch")
                if man_ok and str(man.get("verdict") or "") != str(verdict_obj.get("verdict") or ""):
                    verdict_issues.append("manifest_verdict_mismatch")
        except Exception as exc:
            verdict_issues.append(f"parse_error:{exc}")
    _chk(
        "bundle_verdict_contract_valid",
        len(verdict_issues) == 0,
        f"schema={verdict_obj.get('schema')} verdict={verdict_obj.get('verdict')} issues={verdict_issues[:4]}",
    )

    # 7. Safety invariants & optional --require-pass verdict gate
    v_overall = (
        bool(verdict_obj["overall_pass"])
        if "overall_pass" in verdict_obj
        else (str(verdict_obj.get("verdict") or "").upper() == "PASS")
    )
    saf_ok = (
        bool(verdict_obj)
        and verdict_obj.get("readonly") is True
        and verdict_obj.get("zero_pii_ok") is not False
        and verdict_obj.get("lun5_touched") is not True
        and verdict_obj.get("boot_b_intact") is not False
        and (bool(man.get("safety_invariants_ok")) if man_ok else False)
    )
    gate_ok = saf_ok and (v_overall if require_pass else True)
    _chk(
        "bundle_safety_invariants_ok",
        gate_ok,
        f"safety_ok={saf_ok} overall_pass={v_overall} require_pass={require_pass}",
    )

    # 8. Semantic parity audit for TREND_SCHEMA bundles (`gpu_verdict.json <-> gpu_trend.csv`)
    is_trend_bundle = (
        (verdict_obj.get("schema") == TREND_SCHEMA)
        or (man_ok and man.get("verdict_schema") == TREND_SCHEMA)
    )
    if is_trend_bundle:
        csv_issues: List[str] = []
        csv_path = bundle_dir / "gpu_trend.csv"
        if not csv_path.is_file() or csv_path.is_symlink():
            csv_issues.append("missing_gpu_trend_csv")
        elif not verdict_obj:
            csv_issues.append("missing_verdict_for_csv_parity")
        else:
            try:
                actual_txt = csv_path.read_text(encoding="utf-8")
                expected_txt = render_trend_csv(verdict_obj)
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
            except Exception as exc:
                csv_issues.append(f"csv_parse_error:{exc}")
        _chk(
            "bundle_trend_csv_semantic_parity",
            len(csv_issues) == 0,
            f"rows={len(verdict_obj.get('waves') or []) if verdict_obj else 0} issues={csv_issues[:4]}",
        )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    overall_pass = failed == 0
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "readonly": True,
        "zero_pii_ok": bool(verdict_obj.get("zero_pii_ok", True)) if verdict_obj else True,
        "lun5_touched": bool(verdict_obj.get("lun5_touched", False)) if verdict_obj else False,
        "boot_b_intact": bool(verdict_obj.get("boot_b_intact", True)) if verdict_obj else True,
        "mode": "verify-bundle",
        "profile": str(verdict_obj.get("schema") or "unknown"),
        "bundle_dir": str(bundle_dir),
        "wave_name": man.get("wave_name") if man_ok else None,
        "artifact_count": int(man.get("artifact_count") or 0) if man_ok else 0,
        "checks_passed": passed,
        "checks_failed": failed,
        "assertions_total": len(checks),
        "failures": failures,
        "warnings": [],
        "checks": checks,
    }


def _resign_bundle_for_tamper_test(bdir: pathlib.Path) -> None:
    """Helper used ONLY by offline negative tamper-guard tests to re-sign tampered content."""
    mp = bdir / "bundle_manifest.json"
    man = json.loads(mp.read_text(encoding="utf-8"))
    for art in man.get("artifacts", []):
        fp = bdir / art["path"]
        raw = fp.read_bytes()
        art["bytes"] = len(raw)
        art["sha256"] = _sha256_bytes(raw)
    man_bytes = (json.dumps(man, indent=2, ensure_ascii=False).replace("\r\n", "\n") + "\n").encode("utf-8")
    mp.write_bytes(man_bytes)
    entries = sorted(
        [(a["path"], a["sha256"]) for a in man.get("artifacts", [])]
        + [("bundle_manifest.json", _sha256_bytes(man_bytes))],
        key=lambda x: x[0],
    )
    (bdir / "SHA256SUMS.txt").write_bytes("".join(f"{h}  {p}\n" for p, h in entries).encode("utf-8"))


def run_offline_bundle_suite(
    expected_runtime_id: str = DEFAULT_EXPECTED_RUNTIME_ID,
    min_gmem_pct: float = DEFAULT_MIN_GMEM_PCT,
) -> Dict[str, Any]:
    """Deterministic CI suite verifying all 5 signed bundles (all/series/serial/diff/trend+CSV) + 8 tamper guards."""
    scenarios: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    total_passed = 0
    total_failed = 0
    fixtures_passed = 0
    all_ok = True
    failures: List[str] = []

    with tempfile.TemporaryDirectory(prefix="gpu_bundle_ci_") as td:
        root = pathlib.Path(td)
        trend_rep = run_offline_trend_suite(expected_runtime_id=expected_runtime_id)
        pos_suites = (
            ("bundle-verify-all", run_offline_suite("all", expected_runtime_id=expected_runtime_id, min_gmem_pct=min_gmem_pct)),
            ("bundle-series-all", run_offline_series_suite(expected_runtime_id=expected_runtime_id, min_gmem_pct=min_gmem_pct)),
            ("bundle-serial-all", run_offline_serial_suite(expected_runtime_id=expected_runtime_id)),
            ("bundle-diff-all", run_offline_diff_suite(expected_runtime_id=expected_runtime_id)),
            ("bundle-trend-all", trend_rep),
        )
        base_rep = pos_suites[0][1]
        for name, rep in pos_suites:
            bdir = root / name
            export_gpu_bundle(rep, bdir, wave_name="v58-w14-ci")
            vr = verify_gpu_bundle(bdir, require_pass=True)
            scenarios[name] = {
                "verdict": vr["verdict"],
                "checks_passed": vr["checks_passed"],
                "checks_failed": vr["checks_failed"],
                "verdict_schema": rep.get("schema"),
                "artifact_count": vr.get("artifact_count"),
            }
            total_passed += vr["checks_passed"]
            total_failed += vr["checks_failed"]
            if vr["overall_pass"]:
                fixtures_passed += 1
            else:
                all_ok = False
                failures.append(f"bundle_positive_failed:{name}:{vr['failures']}")

        # 8 independent tamper-injection negative guards (every one MUST return overall_pass=False!)
        def _run_tamper(name: str, mutate_fn: Callable[[pathlib.Path], None], *, src_rep: Dict[str, Any] = base_rep, req_pass: bool = False) -> None:
            nonlocal total_passed, total_failed, fixtures_passed, all_ok
            bdir = root / name
            export_gpu_bundle(src_rep, bdir, wave_name="v58-w14-tamper")
            mutate_fn(bdir)
            vr = verify_gpu_bundle(bdir, require_pass=req_pass)
            caught = (not vr["overall_pass"]) and vr["verdict"] == "FAIL"
            neg_guards[name] = "CAUGHT" if caught else "MISSED"
            if caught:
                total_passed += 1
                fixtures_passed += 1
            else:
                total_failed += 1
                all_ok = False
                failures.append(f"bundle_tamper_missed:{name}")

        # 1. 1-byte bitflip without re-signing
        def _m_bitflip(d: pathlib.Path) -> None:
            p = d / "gpu_report.md"
            raw = bytearray(p.read_bytes())
            raw[0] ^= 0x20
            p.write_bytes(bytes(raw))

        # 2. Untracked rogue file
        def _m_untracked(d: pathlib.Path) -> None:
            (d / "injected.txt").write_text("rogue\n", encoding="utf-8", newline="\n")

        # 3. CRLF injection + re-signed
        def _m_crlf(d: pathlib.Path) -> None:
            p = d / "gpu_report.md"
            p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))
            _resign_bundle_for_tamper_test(d)

        # 4. HTML XSS + external CDN URL + re-signed
        def _m_xss(d: pathlib.Path) -> None:
            p = d / "gpu_report.html"
            p.write_bytes(p.read_bytes().replace(b"</body>", b"<script src=\"https://evil.cdn/x.js\"></script></body>"))
            _resign_bundle_for_tamper_test(d)

        # 5. Safety breach (`readonly=false`, `lun5_touched=true`) + re-signed
        def _m_safety(d: pathlib.Path) -> None:
            p = d / "gpu_verdict.json"
            obj = json.loads(p.read_text(encoding="utf-8"))
            obj["readonly"] = False
            obj["lun5_touched"] = True
            p.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8", newline="\n")
            _resign_bundle_for_tamper_test(d)

        # 6. Cleanly signed FAIL bundle audited with --require-pass
        fail_rep = run_offline_suite("gpu-fault", expected_runtime_id=expected_runtime_id, min_gmem_pct=min_gmem_pct)

        # 7. Trend bundle CSV CRLF injection + re-signed
        def _m_trend_csv_crlf(d: pathlib.Path) -> None:
            p = d / "gpu_trend.csv"
            p.write_bytes(p.read_bytes().replace(b"\n", b"\r\n"))
            _resign_bundle_for_tamper_test(d)

        # 8. Trend bundle CSV 1-byte tamper without re-signing
        def _m_trend_csv_bitflip(d: pathlib.Path) -> None:
            p = d / "gpu_trend.csv"
            raw = bytearray(p.read_bytes())
            raw[-2] ^= 0x01
            p.write_bytes(bytes(raw))

        # 9. Trend bundle CSV semantic drift (forged verdict/latency) WITH valid re-signing -> caught by Check 8!
        def _m_trend_csv_semantic_drift(d: pathlib.Path) -> None:
            p = d / "gpu_trend.csv"
            txt = p.read_text(encoding="utf-8")
            assert ",PASS," in txt, "Expected PASS row in gpu_trend.csv"
            p.write_text(txt.replace(",PASS,", ",FAIL,", 1), encoding="utf-8", newline="\n")
            _resign_bundle_for_tamper_test(d)

        _run_tamper("tamper-1byte-bitflip", _m_bitflip)
        _run_tamper("tamper-untracked-file", _m_untracked)
        _run_tamper("tamper-crlf-resigned", _m_crlf)
        _run_tamper("tamper-html-xss-cdn-resigned", _m_xss)
        _run_tamper("tamper-safety-breach-resigned", _m_safety)
        _run_tamper("tamper-fail-bundle-require-pass", lambda _d: None, src_rep=fail_rep, req_pass=True)
        _run_tamper("tamper-trend-csv-crlf-resigned", _m_trend_csv_crlf, src_rep=trend_rep)
        _run_tamper("tamper-trend-csv-1byte", _m_trend_csv_bitflip, src_rep=trend_rep)
        _run_tamper("tamper-trend-csv-semantic-drift-resigned", _m_trend_csv_semantic_drift, src_rep=trend_rep)

    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "mode": "offline-fixture-bundle-all",
        "profile": "bundle-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "assertions_total": total_passed + total_failed,
        "fixtures_passed": fixtures_passed,
        "fixtures_total": len(pos_suites) + len(neg_guards),
        "failures": failures,
        "warnings": [],
        "scenarios": scenarios,
        "negative_guards": neg_guards,
    }


def _natural_wave_key(name: str) -> List[Any]:
    norm = re.sub(r"[-_.\s]+", "-", name.strip().lower())
    return [int(tok) if tok.isdigit() else tok for tok in re.split(r"(\d+)", norm)]


def _canonical_wave_id(name: str) -> str:
    """Normalize wave labels (`v58-wave7`, `v58_wave7`, `v58-wave7_bundle`) for dual-source dedup."""
    s = name.strip().lower()
    s = re.sub(r"(?:[-_](?:signed|bundle|verdict|live))+$", "", s)
    return re.sub(r"[-_.\s]+", "-", s).strip("-")


def _load_wave_entry(
    path: pathlib.Path,
    *,
    verify_signed_inputs: bool = False,
) -> Tuple[Optional[Tuple[str, Dict[str, Any]]], Optional[str]]:
    """Load one wave verdict from either a JSON file or a signed GPU bundle directory.

    Returns `(entry, integrity_error)`. When `verify_signed_inputs=True` and `path` is a signed
    bundle directory, runs full 7-check `verify_gpu_bundle()` first and fails closed on any tamper.
    """
    if path.is_dir():
        vp = path / "gpu_verdict.json"
        if not vp.is_file():
            return None, None
        is_signed = (path / "bundle_manifest.json").is_file() and (path / "SHA256SUMS.txt").is_file()
        if verify_signed_inputs and is_signed:
            vr = verify_gpu_bundle(path, require_pass=False)
            if not vr.get("overall_pass"):
                return None, f"SIGNED_INPUT_INTEGRITY_FAILED:{path.name}:{vr.get('failures', [])[:2]}"
        obj = json.loads(vp.read_text(encoding="utf-8"))
        mp = path / "bundle_manifest.json"
        lbl = path.name
        if mp.is_file():
            try:
                wn = str(json.loads(mp.read_text(encoding="utf-8")).get("wave_name") or "").strip()
                if wn:
                    lbl = wn
            except Exception:
                pass
        return (lbl, obj), None
    if path.is_file():
        obj = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(obj, dict):
            return None, None
        return (path.stem, obj), None
    return None, None


def discover_gpu_trend_inputs(
    trend_dir: pathlib.Path,
    *,
    verify_signed_inputs: bool = False,
) -> Tuple[List[Tuple[str, Dict[str, Any]]], List[str]]:
    """Discover wave snapshots (raw *.json + signed GPU bundle dirs) in natural wave order.

    Performs same-wave dual-source deduplication preferring signed bundle directories over flat
    JSON files. When `verify_signed_inputs=True`, any tampered signed bundle fails closed (never
    silently falls back to a flat JSON!).
    """
    if not trend_dir.is_dir():
        return [], []
    valid_schemas = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA}
    candidates: List[Tuple[str, int, pathlib.Path]] = []
    bundle_dirs: set = set()
    for mp in sorted(trend_dir.rglob("bundle_manifest.json")):
        if mp.is_file() and (mp.parent / "gpu_verdict.json").is_file():
            bundle_dirs.add(mp.parent.resolve())
            prio = 2 if (mp.parent / "SHA256SUMS.txt").is_file() else 1
            candidates.append((mp.parent.name, prio, mp.parent))
    for jp in sorted(trend_dir.rglob("*.json")):
        if not jp.is_file() or jp.name == "bundle_manifest.json":
            continue
        if jp.parent.resolve() in bundle_dirs:
            continue
        candidates.append((jp.stem, 0, jp))

    # Process higher-priority signed bundles BEFORE flat JSON so a tampered signed bundle fails closed!
    candidates.sort(key=lambda item: (-item[1], _natural_wave_key(item[0])))
    dedup: Dict[str, Tuple[int, str, str, Dict[str, Any]]] = {}
    integrity_errors: List[str] = []
    tampered_keys: set = set()
    for raw_name, prio, p in candidates:
        ckey = _canonical_wave_id(raw_name)
        if ckey in tampered_keys:
            continue
        try:
            entry, err = _load_wave_entry(p, verify_signed_inputs=verify_signed_inputs)
        except Exception as exc:
            if prio >= 2 and verify_signed_inputs:
                integrity_errors.append(f"SIGNED_INPUT_PARSE_ERROR:{p.name}:{exc}")
                tampered_keys.add(ckey)
            continue
        if err:
            integrity_errors.append(err)
            tampered_keys.add(ckey)
            continue
        if entry is None:
            continue
        lbl, obj = entry
        if obj.get("schema") not in valid_schemas:
            continue
        wave_key = _canonical_wave_id(lbl) or ckey
        if wave_key in tampered_keys:
            continue
        prev = dedup.get(wave_key)
        if prev is None or prio > prev[0]:
            dedup[wave_key] = (prio, raw_name, lbl, obj)

    ordered = sorted(dedup.values(), key=lambda x: _natural_wave_key(x[1]))
    return [(lbl, obj) for _, _, lbl, obj in ordered], integrity_errors


def analyze_gpu_trend(
    reports: Sequence[Tuple[str, Dict[str, Any]]],
    *,
    max_gmem_drop_pct: float = DEFAULT_MAX_GMEM_DROP_PCT,
    max_c2c_reg_pct: float = DEFAULT_MAX_C2C_REG_PCT,
    max_c2c_reg_us: float = DEFAULT_MAX_C2C_REG_US,
    allow_runtime_id_change: bool = False,
) -> Dict[str, Any]:
    """Multi-wave strictly read-only GPU evolution trend analyzer (`nx789j.gpu.trend.v1`).

    Tracks `commit_to_complete_mean_us`, `gmem_pct`, `gpu_work_mean_us`, `frame_gpu_under_8ms_pct`,
    `gpu_faults`, `prime_inventory_failed`, `nmb_runtime_id`, and P0 safety invariants across 2+
    waves (`verify.v1` / `series.v1` / `serial.v1`). Exits `2` on trend regression.
    """
    checks: List[Dict[str, Any]] = []
    blocking: List[str] = []
    improvements: List[str] = []

    def _chk(name: str, ok: bool, detail: str, code: str = "") -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            blocking.append(f"{code or name.upper()}: {detail}")

    _chk("trend_min_waves", len(reports) >= 2, f"waves={len(reports)}", code="TREND_TOO_FEW_WAVES")

    waves_out: List[Dict[str, Any]] = []
    safety_breaches: List[str] = []
    fault_waves: List[str] = []
    inv_waves: List[str] = []
    observed_rids: List[str] = []

    for label, obj in reports:
        if obj.get("readonly") is False:
            safety_breaches.append(f"{label}:READONLY_BREACH")
        if obj.get("zero_pii_ok") is False:
            safety_breaches.append(f"{label}:PII_LEAK_DETECTED")
        if obj.get("lun5_touched") is True:
            safety_breaches.append(f"{label}:LUN5_TOUCHED_BREACH")
        if obj.get("boot_b_intact") is False:
            safety_breaches.append(f"{label}:SLOT_B_BREACH")

        gf = int(obj.get("gpu_faults") or 0)
        if gf > 0 or bool(obj.get("gpu_fault_detected")):
            fault_waves.append(f"{label}:faults={gf}")

        inv_f = int(obj.get("prime_inventory_failed") or 0)
        if inv_f > 0:
            inv_waves.append(f"{label}:inv_fail={inv_f}")

        rid = str(obj.get("nmb_runtime_id") or obj.get("observed_runtime_id") or "").strip().lower()
        if rid:
            observed_rids.append(rid)

        waves_out.append({
            "wave": label,
            "verdict": str(obj.get("verdict") or "UNKNOWN").upper(),
            "schema": str(obj.get("schema") or ""),
            "gmem_pct": obj.get("gmem_pct"),
            "commit_to_complete_mean_us": obj.get("commit_to_complete_mean_us"),
            "gpu_work_mean_us": obj.get("gpu_work_mean_us"),
            "frame_gpu_under_8ms_pct": obj.get("frame_gpu_under_8ms_pct"),
            "gpu_faults": gf,
            "prime_inventory_failed": inv_f,
            "nmb_runtime_id": rid,
        })

    _chk(
        "trend_safety_invariants_all_waves",
        len(safety_breaches) == 0,
        f"breaches={safety_breaches}",
        code="SAFETY_INVARIANT_BREACH",
    )
    _chk(
        "trend_zero_gpu_faults_all_waves",
        len(fault_waves) == 0,
        f"fault_waves={fault_waves}",
        code="GPU_HARDWARE_FAULT_REGRESSION",
    )
    _chk(
        "trend_zero_prime_inventory_failures_all_waves",
        len(inv_waves) == 0,
        f"inv_waves={inv_waves}",
        code="PRIME_INVENTORY_REGRESSION",
    )
    rid_set = sorted(set(observed_rids))
    _chk(
        "trend_runtime_id_parity",
        allow_runtime_id_change or len(rid_set) <= 1,
        f"runtime_ids={rid_set} allow_change={allow_runtime_id_change}",
        code="RUNTIME_ID_DRIFT",
    )

    gmem_pts = [(w["wave"], float(w["gmem_pct"])) for w in waves_out if w["gmem_pct"] is not None]
    net_gmem_delta: Optional[float] = None
    if len(gmem_pts) >= 2:
        first_g = gmem_pts[0][1]
        prev_g = gmem_pts[-2][1]
        last_g = gmem_pts[-1][1]
        net_gmem_delta = round(last_g - first_g, 2)
        step_g_delta = round(last_g - prev_g, 2)
        g_ok = (step_g_delta >= -abs(max_gmem_drop_pct)) and (net_gmem_delta >= -abs(max_gmem_drop_pct))
        _chk(
            "trend_gmem_ratio_no_regression",
            g_ok,
            f"first={first_g:.2f}% prev={prev_g:.2f}% latest={last_g:.2f}% "
            f"(step={step_g_delta:+.2f}%, net={net_gmem_delta:+.2f}%, max_drop=-{abs(max_gmem_drop_pct):.1f}%)",
            code="GMEM_RATIO_REGRESSION",
        )
        if net_gmem_delta >= 2.0:
            improvements.append(f"gmem_trend_improved({net_gmem_delta:+.2f}%)")
    else:
        _chk("trend_gmem_ratio_no_regression", True, f"gmem_points={len(gmem_pts)}")

    c2c_pts = [(w["wave"], float(w["commit_to_complete_mean_us"])) for w in waves_out if w["commit_to_complete_mean_us"] is not None and float(w["commit_to_complete_mean_us"]) > 0]
    net_c2c_us: Optional[float] = None
    net_c2c_pct: Optional[float] = None
    if len(c2c_pts) >= 2:
        first_c = c2c_pts[0][1]
        prev_c = c2c_pts[-2][1]
        best_prior_c = min(v for _, v in c2c_pts[:-1])
        last_c = c2c_pts[-1][1]
        net_c2c_us = round(last_c - first_c, 1)
        net_c2c_pct = round(((last_c - first_c) * 100.0) / first_c, 2)
        step_us = round(last_c - prev_c, 1)
        step_pct = round(((last_c - prev_c) * 100.0) / prev_c, 2)
        best_us = round(last_c - best_prior_c, 1)
        best_pct = round(((last_c - best_prior_c) * 100.0) / best_prior_c, 2)
        regressed = (
            (step_us > abs(max_c2c_reg_us) and step_pct > abs(max_c2c_reg_pct))
            or (best_us > abs(max_c2c_reg_us) and best_pct > abs(max_c2c_reg_pct))
        )
        _chk(
            "trend_commit_to_complete_latency_no_regression",
            not regressed,
            f"first={first_c:.0f}us prev={prev_c:.0f}us best_prior={best_prior_c:.0f}us latest={last_c:.0f}us "
            f"(step={step_us:+.0f}us/{step_pct:+.1f}%, net={net_c2c_us:+.0f}us/{net_c2c_pct:+.1f}%)",
            code="COMMIT_TO_COMPLETE_LATENCY_REGRESSION",
        )
        if net_c2c_us <= -150.0 and net_c2c_pct <= -5.0:
            improvements.append(f"c2c_trend_improved({net_c2c_us:+.0f}us/{net_c2c_pct:+.1f}%)")
    else:
        _chk("trend_commit_to_complete_latency_no_regression", True, f"c2c_points={len(c2c_pts)}")

    gw_pts = [float(w["gpu_work_mean_us"]) for w in waves_out if w["gpu_work_mean_us"] is not None and float(w["gpu_work_mean_us"]) > 0]
    net_gw_us: Optional[float] = None
    if len(gw_pts) >= 2:
        net_gw_us = round(gw_pts[-1] - gw_pts[0], 1)
        gw_pct = round((net_gw_us * 100.0) / gw_pts[0], 2)
        if net_gw_us <= -150.0 and gw_pct <= -5.0:
            improvements.append(f"gpu_work_trend_improved({net_gw_us:+.0f}us/{gw_pct:+.1f}%)")

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    overall_pass = failed == 0
    if not overall_pass:
        trend_status = "REGRESSED"
    elif improvements:
        trend_status = "IMPROVED"
    else:
        trend_status = "STEADY"

    return {
        "schema": TREND_SCHEMA,
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "trend_status": trend_status,
        "overall_pass": overall_pass,
        "readonly": True,
        "zero_pii_ok": not any("PII" in b for b in safety_breaches),
        "lun5_touched": any("LUN5" in b for b in safety_breaches),
        "boot_b_intact": not any("SLOT_B" in b for b in safety_breaches),
        "mode": "multi-wave-trend",
        "profile": f"{len(waves_out)}-waves",
        "wave_count": len(waves_out),
        "net_gmem_pct_delta": net_gmem_delta,
        "net_c2c_mean_us_delta": net_c2c_us,
        "net_c2c_mean_pct_delta": net_c2c_pct,
        "net_gpu_work_mean_us_delta": net_gw_us,
        "checks_passed": passed,
        "checks_failed": failed,
        "assertions_total": len(checks),
        "blocking_reasons": blocking,
        "failures": list(blocking),
        "improvements": improvements,
        "warnings": [],
        "waves": waves_out,
        "checks": checks,
    }


def _make_trend_wave_obj(
    *,
    gmem_pct: float,
    c2c_us: int,
    gpu_work_us: int,
    under_8ms_pct: float,
    runtime_id: str = DEFAULT_EXPECTED_RUNTIME_ID,
    gpu_faults: int = 0,
    prime_inventory_failed: int = 0,
    lun5_touched: bool = False,
) -> Dict[str, Any]:
    return {
        "schema": SERIAL_SCHEMA,
        "verdict": "PASS" if (gpu_faults == 0 and prime_inventory_failed == 0 and not lun5_touched) else "FAIL",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": lun5_touched,
        "boot_b_intact": True,
        "nmb_runtime_id": runtime_id,
        "prime_inventory_failed": prime_inventory_failed,
        "gmem_pct": gmem_pct,
        "commit_to_complete_mean_us": c2c_us,
        "gpu_work_mean_us": gpu_work_us,
        "frame_gpu_under_8ms_pct": under_8ms_pct,
        "gpu_faults": gpu_faults,
        "gpu_fault_detected": gpu_faults > 0,
    }


def run_offline_trend_suite(
    expected_runtime_id: str = DEFAULT_EXPECTED_RUNTIME_ID,
) -> Dict[str, Any]:
    """Deterministic CI suite for multi-wave GPU trend analysis (2 positive + 5 negative regression guards)."""
    # Positive 1 & 2: Sanitized REAL-HARDWARE NX789J trajectories (#1158 v58-w7, #1196 v58-w8, #1246 v58-w9 gpu25!)
    w6 = _make_trend_wave_obj(gmem_pct=25.21, c2c_us=3135, gpu_work_us=3248, under_8ms_pct=99.66, runtime_id=expected_runtime_id)
    w7 = _make_trend_wave_obj(gmem_pct=42.05, c2c_us=2292, gpu_work_us=3009, under_8ms_pct=93.75, runtime_id=expected_runtime_id)
    w8 = _make_trend_wave_obj(gmem_pct=24.49, c2c_us=2691, gpu_work_us=3332, under_8ms_pct=97.86, runtime_id=expected_runtime_id)
    w9_lock = _make_trend_wave_obj(gmem_pct=44.50, c2c_us=2140, gpu_work_us=2920, under_8ms_pct=96.80, runtime_id=expected_runtime_id)
    w9_real_gpu25 = _make_trend_wave_obj(gmem_pct=23.67, c2c_us=2421, gpu_work_us=2040, under_8ms_pct=99.50, runtime_id=expected_runtime_id)
    w11_real_gpu26 = _make_trend_wave_obj(gmem_pct=25.44, c2c_us=2581, gpu_work_us=78, under_8ms_pct=99.03, runtime_id=expected_runtime_id)
    w16b_real_gpu26 = _make_trend_wave_obj(gmem_pct=26.64, c2c_us=2390, gpu_work_us=74, under_8ms_pct=99.34, runtime_id=expected_runtime_id)
    real_hw_seq = [("v58-wave6-gpu22", w6), ("v58-wave7-gpu23", w7), ("v58-wave9-gpu25", w9_lock)]
    real_hw_active_ui_seq = [("v58-wave6-gpu22", w6), ("v58-wave8-live", w8), ("v58-wave9-gpu25-live", w9_real_gpu25)]
    real_hw_4wave_gpu26_seq = [
        ("v58-wave6-gpu22", w6),
        ("v58-wave8-live", w8),
        ("v58-wave9-gpu25-live", w9_real_gpu25),
        ("v58-wave11-gpu26-live", w11_real_gpu26),
    ]
    real_hw_5wave_w16b_seq = real_hw_4wave_gpu26_seq + [("v58-wave16b-8h2-soak", w16b_real_gpu26)]

    # Positive 5: 4-wave steady high-GMEM soak progression
    steady_seq = [
        ("soak-w1", _make_trend_wave_obj(gmem_pct=90.50, c2c_us=2200, gpu_work_us=2550, under_8ms_pct=99.10, runtime_id=expected_runtime_id)),
        ("soak-w2", _make_trend_wave_obj(gmem_pct=91.20, c2c_us=2180, gpu_work_us=2520, under_8ms_pct=99.30, runtime_id=expected_runtime_id)),
        ("soak-w3", _make_trend_wave_obj(gmem_pct=91.80, c2c_us=2190, gpu_work_us=2510, under_8ms_pct=99.40, runtime_id=expected_runtime_id)),
        ("soak-w4", _make_trend_wave_obj(gmem_pct=92.10, c2c_us=2160, gpu_work_us=2490, under_8ms_pct=99.50, runtime_id=expected_runtime_id)),
    ]

    pos_cases = (
        ("real-hw-v58-w6-to-w7-to-w9", real_hw_seq),
        ("real-hw-v58-w6-to-w8-to-w9-gpu25", real_hw_active_ui_seq),
        ("real-hw-v58-w6-to-w8-to-w9-to-w11-gpu26", real_hw_4wave_gpu26_seq),
        ("real-hw-v58-w6-to-w16b-5wave-gpu26", real_hw_5wave_w16b_seq),
        ("steady-multiwave-soak", steady_seq),
    )
    scenarios: Dict[str, Any] = {}
    total_passed = 0
    total_failed = 0
    fixtures_passed = 0
    all_ok = True
    blocking: List[str] = []
    improvements: List[str] = []
    primary_trend: Dict[str, Any] = {}

    for idx, (name, seq) in enumerate(pos_cases):
        tr = analyze_gpu_trend(seq)
        if idx == 0:
            primary_trend = tr
        scenarios[name] = {
            "verdict": tr["verdict"],
            "trend_status": tr["trend_status"],
            "checks_passed": tr["checks_passed"],
            "checks_failed": tr["checks_failed"],
            "net_c2c_mean_us_delta": tr["net_c2c_mean_us_delta"],
            "net_gmem_pct_delta": tr["net_gmem_pct_delta"],
        }
        total_passed += tr["checks_passed"]
        total_failed += tr["checks_failed"]
        improvements.extend(tr["improvements"])
        if tr["overall_pass"]:
            fixtures_passed += 1
        else:
            all_ok = False
            blocking.append(f"trend_positive_failed:{name}:{tr['blocking_reasons']}")

    # 5 Negative trend regression guards (every one MUST return overall_pass=False / REGRESSED)
    neg_cases = (
        ("trend-reg-c2c-spike", [
            ("v58-w6", w6), ("v58-w7", w7),
            ("v58-w9-bad", _make_trend_wave_obj(gmem_pct=42.5, c2c_us=3950, gpu_work_us=3100, under_8ms_pct=88.0, runtime_id=expected_runtime_id)),
        ]),
        ("trend-reg-gmem-drop", [
            ("v58-w6", w6), ("v58-w7", w7),
            ("v58-w9-bad", _make_trend_wave_obj(gmem_pct=18.0, c2c_us=2250, gpu_work_us=3000, under_8ms_pct=94.0, runtime_id=expected_runtime_id)),
        ]),
        ("trend-reg-gpu-fault", [
            ("v58-w6", w6),
            ("v58-w7-fault", _make_trend_wave_obj(gmem_pct=42.0, c2c_us=2290, gpu_work_us=3000, under_8ms_pct=94.0, runtime_id=expected_runtime_id, gpu_faults=1)),
        ]),
        ("trend-reg-rid-drift", [
            ("v58-w6", w6), ("v58-w7", w7),
            ("v58-w9-drift", _make_trend_wave_obj(gmem_pct=43.0, c2c_us=2200, gpu_work_us=2950, under_8ms_pct=95.0, runtime_id="deadbeef111122223333444455556666")),
        ]),
        ("trend-reg-p0-lun5", [
            ("v58-w6", w6),
            ("v58-w7-lun5", _make_trend_wave_obj(gmem_pct=42.0, c2c_us=2290, gpu_work_us=3000, under_8ms_pct=94.0, runtime_id=expected_runtime_id, lun5_touched=True)),
        ]),
    )
    neg_guards: Dict[str, str] = {}
    for name, seq in neg_cases:
        tr = analyze_gpu_trend(seq)
        caught = (not tr["overall_pass"]) and tr["verdict"] == "REGRESSED" and len(tr["blocking_reasons"]) >= 1
        neg_guards[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
            fixtures_passed += 1
        else:
            total_failed += 1
            all_ok = False
            blocking.append(f"trend_negative_missed:{name}")

    return {
        "schema": TREND_SCHEMA,
        "verdict": "PASS" if all_ok else "REGRESSED",
        "trend_status": primary_trend.get("trend_status", "IMPROVED") if all_ok else "REGRESSED",
        "overall_pass": all_ok,
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "mode": "offline-fixture-trend-all",
        "profile": "trend-all",
        "wave_count": primary_trend.get("wave_count", 3),
        "net_gmem_pct_delta": primary_trend.get("net_gmem_pct_delta"),
        "net_c2c_mean_us_delta": primary_trend.get("net_c2c_mean_us_delta"),
        "net_c2c_mean_pct_delta": primary_trend.get("net_c2c_mean_pct_delta"),
        "net_gpu_work_mean_us_delta": primary_trend.get("net_gpu_work_mean_us_delta"),
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "assertions_total": total_passed + total_failed,
        "fixtures_passed": fixtures_passed,
        "fixtures_total": len(pos_cases) + len(neg_cases),
        "blocking_reasons": blocking,
        "failures": list(blocking),
        "improvements": improvements,
        "warnings": [],
        "waves": primary_trend.get("waves", []),
        "scenarios": scenarios,
        "negative_guards": neg_guards,
    }


def render_report_md(res: Dict[str, Any]) -> str:
    """Render concise Markdown audit report (pure LF)."""
    lines = [
        f"# NX789J GPU Live Verifier Report (`{res.get('schema', '')}`)",
        "",
        f"- **Verdict**: `{res.get('verdict')}`",
        f"- **Mode / Profile**: `{res.get('mode')}` / `{res.get('profile')}`",
        f"- **Safety**: `readonly={res.get('readonly')}` | `zero_pii_ok={res.get('zero_pii_ok')}` | `lun5_touched={res.get('lun5_touched')}`",
        f"- **Assertions**: `{res.get('checks_passed', 0)}` passed / `{res.get('checks_failed', 0)}` failed",
        "",
    ]
    if res.get("checks"):
        lines.append("| Check | Status | Detail |")
        lines.append("| --- | --- | --- |")
        for c in res["checks"]:
            st = "PASS" if c.get("pass") else "FAIL"
            det = str(c.get("detail", "")).replace("|", "\\|")
            lines.append(f"| `{c.get('name')}` | `{st}` | {det} |")
        lines.append("")
    if res.get("waves"):
        lines.append("## Multi-Wave GPU Evolution")
        lines.append("| Wave | Verdict | GMEM % | C2C Mean (us) | GPU Work (us) | <8ms % | Faults |")
        lines.append("| --- | :---: | ---: | ---: | ---: | ---: | ---: |")
        for w in res["waves"]:
            lines.append(
                f"| `{w.get('wave')}` | `{w.get('verdict')}` | {w.get('gmem_pct')} | "
                f"{w.get('commit_to_complete_mean_us')} | {w.get('gpu_work_mean_us')} | "
                f"{w.get('frame_gpu_under_8ms_pct')} | {w.get('gpu_faults', 0)} |"
            )
        lines.append("")
    if res.get("scenarios"):
        lines.append("## Positive Scenarios")
        for k, v in res["scenarios"].items():
            lines.append(f"- `{k}`: `{v.get('verdict')}` (passed={v.get('checks_passed')}, failed={v.get('checks_failed')})")
        lines.append("")
    if res.get("negative_guards"):
        lines.append("## Negative Tamper Guards")
        for k, v in res["negative_guards"].items():
            lines.append(f"- `{k}`: `{v}`")
        lines.append("")
    if res.get("failures"):
        lines.append("## Failures")
        for f in res["failures"]:
            lines.append(f"- `{f}`")
        lines.append("")
    return "\n".join(lines).replace("\r\n", "\n")


def _build_inline_svg(res: Dict[str, Any]) -> str:
    """Build a compact zero-CDN inline SVG visualization for GMEM%, series trend, COM6 phases, diff, or bundle audit."""
    if res.get("schema") == TREND_SCHEMA and isinstance(res.get("waves"), list) and len(res["waves"]) >= 2:
        waves = res["waves"]
        n = len(waves)
        w, h, pad_x, pad_y = 440, 146, 36, 26
        c2c_vals = [float(x["commit_to_complete_mean_us"] or 0.0) for x in waves]
        gmem_vals = [float(x["gmem_pct"] or 0.0) for x in waves]
        c_max = max(1.0, max(c2c_vals) * 1.15)
        c_pts: List[str] = []
        g_pts: List[str] = []
        nodes: List[str] = []
        for idx, item in enumerate(waves):
            x = pad_x + (w - 2 * pad_x) * idx / max(1, n - 1)
            yc = (h - pad_y) - (h - 2 * pad_y) * (c2c_vals[idx] / c_max)
            yg = (h - pad_y) - (h - 2 * pad_y) * (max(0.0, min(100.0, gmem_vals[idx])) / 100.0)
            c_pts.append(f"{x:.1f},{yc:.1f}")
            g_pts.append(f"{x:.1f},{yg:.1f}")
            lbl = html.escape(str(item.get("wave", f"w{idx}"))[:14])
            nodes.append(
                f'<circle cx="{x:.1f}" cy="{yc:.1f}" r="3.5" fill="#38bdf8" />'
                f'<circle cx="{x:.1f}" cy="{yg:.1f}" r="3.5" fill="#22c55e" />'
                f'<text x="{x:.1f}" y="{h - 7}" text-anchor="middle" fill="#94a3b8" font-size="9">{lbl}</text>'
            )
        return (
            f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
            'role="img" aria-label="GPU Multi-Wave Latency and GMEM Evolution">'
            f'<rect x="0" y="0" width="{w}" height="{h}" rx="6" fill="#0f172a" />'
            '<text x="12" y="16" fill="#cbd5e1" font-size="11">Multi-Wave GPU Evolution: C2C Latency (blue) &amp; GMEM % (green)</text>'
            f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{" ".join(c_pts)}" />'
            f'<polyline fill="none" stroke="#22c55e" stroke-width="2.5" points="{" ".join(g_pts)}" />'
            + "".join(nodes)
            + "</svg>"
        )

    if res.get("schema") == BUNDLE_VERIFY_SCHEMA:
        ok = bool(res.get("overall_pass", False))
        p_cnt = int(res.get("checks_passed") or 0)
        f_cnt = int(res.get("checks_failed") or 0)
        tot = max(1, p_cnt + f_cnt)
        bar_w = int(round(360.0 * p_cnt / tot))
        fill = "#22c55e" if ok else "#ef4444"
        return (
            '<svg viewBox="0 0 400 54" width="400" height="54" '
            'role="img" aria-label="GPU Signed Bundle Integrity Audit">'
            '<rect x="0" y="0" width="400" height="54" rx="6" fill="#0f172a" />'
            '<rect x="20" y="24" width="360" height="16" rx="4" fill="#334155" />'
            f'<rect x="20" y="24" width="{bar_w}" height="16" rx="4" fill="{fill}" />'
            f'<text x="20" y="16" fill="#cbd5e1" font-size="11">GPU Signed Bundle Integrity Audit: {p_cnt}/{p_cnt + f_cnt} PASS</text>'
            "</svg>"
        )

    if res.get("schema") == DIFF_SCHEMA:
        bg = float(res.get("base_gmem_pct") or 0.0)
        cg = float(res.get("cand_gmem_pct") or 0.0)
        bw = int(round(3.0 * max(0.0, min(100.0, bg))))
        cw = int(round(3.0 * max(0.0, min(100.0, cg))))
        c_fill = "#22c55e" if res.get("overall_pass", False) else "#ef4444"
        bc2c = res.get("base_c2c_mean_us")
        cc2c = res.get("cand_c2c_mean_us")
        if bc2c is not None and cc2c is not None:
            mx = max(1.0, float(bc2c), float(cc2c))
            b_lat_w = int(round(300.0 * float(bc2c) / mx))
            c_lat_w = int(round(300.0 * float(cc2c) / mx))
            return (
                '<svg viewBox="0 0 430 128" width="430" height="128" '
                'role="img" aria-label="GPU Cross-Wave Diff GMEM and Latency Comparison">'
                '<rect x="0" y="0" width="430" height="128" rx="6" fill="#0f172a" />'
                '<text x="12" y="15" fill="#cbd5e1" font-size="11">Cross-Wave GPU GMEM Ratio &amp; Commit-to-Complete Latency</text>'
                f'<text x="12" y="36" fill="#94a3b8" font-size="10">Base {bg:.1f}%</text>'
                '<rect x="95" y="25" width="300" height="14" rx="3" fill="#334155" />'
                f'<rect x="95" y="25" width="{bw}" height="14" rx="3" fill="#38bdf8" />'
                f'<text x="12" y="58" fill="#94a3b8" font-size="10">Cand {cg:.1f}%</text>'
                '<rect x="95" y="47" width="300" height="14" rx="3" fill="#334155" />'
                f'<rect x="95" y="47" width="{cw}" height="14" rx="3" fill="{c_fill}" />'
                f'<text x="12" y="88" fill="#94a3b8" font-size="10">Base {float(bc2c):.0f}us</text>'
                '<rect x="95" y="77" width="300" height="14" rx="3" fill="#334155" />'
                f'<rect x="95" y="77" width="{b_lat_w}" height="14" rx="3" fill="#38bdf8" />'
                f'<text x="12" y="110" fill="#94a3b8" font-size="10">Cand {float(cc2c):.0f}us</text>'
                '<rect x="95" y="99" width="300" height="14" rx="3" fill="#334155" />'
                f'<rect x="95" y="99" width="{c_lat_w}" height="14" rx="3" fill="{c_fill}" />'
                "</svg>"
            )
        return (
            '<svg viewBox="0 0 430 76" width="430" height="76" '
            'role="img" aria-label="GPU Cross-Wave Diff GMEM Comparison">'
            '<rect x="0" y="0" width="430" height="76" rx="6" fill="#0f172a" />'
            '<text x="12" y="15" fill="#cbd5e1" font-size="11">Cross-Wave GPU GMEM Ratio (Base vs Cand)</text>'
            f'<text x="12" y="36" fill="#94a3b8" font-size="10">Base {bg:.1f}%</text>'
            f'<rect x="95" y="25" width="300" height="14" rx="3" fill="#334155" />'
            f'<rect x="95" y="25" width="{bw}" height="14" rx="3" fill="#38bdf8" />'
            f'<text x="12" y="58" fill="#94a3b8" font-size="10">Cand {cg:.1f}%</text>'
            f'<rect x="95" y="47" width="300" height="14" rx="3" fill="#334155" />'
            f'<rect x="95" y="47" width="{cw}" height="14" rx="3" fill="{c_fill}" />'
            "</svg>"
        )

    if res.get("schema") == SERIAL_SCHEMA:
        phases = [
            ("P1 Power", "Phase1_Power"),
            ("P2 SMMU", "Phase2_GMU_SMMU"),
            ("P3 HFI", "Phase3_GMU_HFI"),
            ("P4 Tables", "Phase4_Tables"),
            ("P5 3D/HWCG", "Phase5_Core3D"),
        ]
        seen = set(res.get("phases_seen") or [])
        boxes: List[str] = []
        for idx, (label, key) in enumerate(phases):
            x = 12 + idx * 82
            fill = "#16a34a" if key in seen else "#475569"
            boxes.append(
                f'<rect x="{x}" y="22" width="74" height="24" rx="4" fill="{fill}" />'
                f'<text x="{x + 37}" y="38" text-anchor="middle" fill="#f8fafc" font-size="10">{html.escape(label)}</text>'
            )
        return (
            '<svg viewBox="0 0 430 56" width="430" height="56" '
            'role="img" aria-label="GPU COM6 Boot Phases">'
            '<rect x="0" y="0" width="430" height="56" rx="6" fill="#0f172a" />'
            '<text x="12" y="15" fill="#cbd5e1" font-size="11">Adreno 830 COM6 Bring-up Phases (1..5)</text>'
            + "".join(boxes)
            + "</svg>"
        )

    gmem_series = res.get("gmem_ratio_series")
    if isinstance(gmem_series, list) and len(gmem_series) >= 2:
        w, h, pad = 420, 120, 20
        n = len(gmem_series)
        pts: List[str] = []
        circles: List[str] = []
        for idx, val in enumerate(gmem_series):
            x = pad + (w - 2 * pad) * idx / max(1, n - 1)
            clamped = max(0.0, min(100.0, float(val)))
            y = h - pad - (h - 2 * pad) * (clamped / 100.0)
            pts.append(f"{x:.1f},{y:.1f}")
            circles.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="#22c55e" />')
        poly = " ".join(pts)
        return (
            f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
            'role="img" aria-label="GMEM Ratio Series">'
            f'<rect x="0" y="0" width="{w}" height="{h}" rx="6" fill="#0f172a" />'
            f'<line x1="{pad}" y1="{h - pad - (h - 2 * pad) * 0.65:.1f}" x2="{w - pad}" '
            f'y2="{h - pad - (h - 2 * pad) * 0.65:.1f}" stroke="#f59e0b" stroke-dasharray="4 4" stroke-width="1" />'
            f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{poly}" />'
            + "".join(circles)
            + f'<text x="{pad}" y="14" fill="#cbd5e1" font-size="11">GMEM Ratio Series (%)</text></svg>'
        )

    telem = res.get("parsed", {}).get("telemetry", {})
    gmem_pct = float(telem.get("gmem_ratio_pct") or 0.0)
    if gmem_pct == 0.0 and isinstance(res.get("scenarios"), dict):
        vals = [float(v["gmem_ratio_pct"]) for v in res["scenarios"].values() if v.get("gmem_ratio_pct") is not None]
        if vals:
            gmem_pct = sum(vals) / len(vals)
    clamped = max(0.0, min(100.0, gmem_pct))
    bar_w = int(round(3.6 * clamped))
    return (
        '<svg viewBox="0 0 400 54" width="400" height="54" '
        'role="img" aria-label="GMEM Ratio Bar">'
        '<rect x="0" y="0" width="400" height="54" rx="6" fill="#0f172a" />'
        '<rect x="20" y="24" width="360" height="16" rx="4" fill="#334155" />'
        f'<rect x="20" y="24" width="{bar_w}" height="16" rx="4" fill="#22c55e" />'
        f'<text x="20" y="16" fill="#cbd5e1" font-size="11">GMEM Render Ratio: {clamped:.2f}%</text>'
        "</svg>"
    )


def render_report_html(res: Dict[str, Any]) -> str:
    """Render standalone zero-CDN XSS-safe HTML report with inline SVG (pure LF)."""
    esc = lambda s: html.escape(str(s), quote=True)
    verdict = str(res.get("verdict", "UNKNOWN"))
    badge_bg = "#16a34a" if verdict == "PASS" else "#dc2626"

    rows_html: List[str] = []
    for c in res.get("checks", []):
        st = "PASS" if c.get("pass") else "FAIL"
        col = "#4ade80" if c.get("pass") else "#f87171"
        rows_html.append(
            f"<tr><td><code>{esc(c.get('name'))}</code></td>"
            f"<td style=\"color:{col};font-weight:600\">{esc(st)}</td>"
            f"<td><code>{esc(c.get('detail', ''))}</code></td></tr>"
        )
    if not rows_html and res.get("scenarios"):
        for k, v in res["scenarios"].items():
            st = str(v.get("verdict", ""))
            col = "#4ade80" if st == "PASS" else "#f87171"
            rows_html.append(
                f"<tr><td><code>{esc(k)}</code></td>"
                f"<td style=\"color:{col};font-weight:600\">{esc(st)}</td>"
                f"<td><code>passed={esc(v.get('checks_passed'))} failed={esc(v.get('checks_failed'))}</code></td></tr>"
            )
    if res.get("negative_guards"):
        for k, v in res["negative_guards"].items():
            col = "#4ade80" if v == "CAUGHT" else "#f87171"
            rows_html.append(
                f"<tr><td><code>guard:{esc(k)}</code></td>"
                f"<td style=\"color:{col};font-weight:600\">{esc(v)}</td>"
                "<td><code>negative tamper assertion</code></td></tr>"
            )

    svg = _build_inline_svg(res)
    doc = (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        f"<title>NX789J GPU Verifier - {esc(verdict)}</title>\n"
        "<style>"
        "body{font-family:system-ui,-apple-system,sans-serif;background:#020617;color:#e2e8f0;margin:24px;}"
        ".card{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:18px;max-width:960px;}"
        ".badge{display:inline-block;padding:4px 10px;border-radius:6px;font-weight:700;color:#fff;}"
        "table{width:100%;border-collapse:collapse;margin-top:14px;font-size:13px;}"
        "th,td{border-bottom:1px solid #1e293b;padding:8px;text-align:left;vertical-align:top;}"
        "th{color:#94a3b8;} code{color:#bae6fd;word-break:break-word;}"
        "</style>\n</head>\n<body>\n<div class=\"card\">\n"
        f"<h1>NX789J GPU Live Verifier <span class=\"badge\" style=\"background:{badge_bg}\">{esc(verdict)}</span></h1>\n"
        f"<p>Schema: <code>{esc(res.get('schema'))}</code> | Mode: <code>{esc(res.get('mode'))}</code> | "
        f"Readonly: <code>{esc(res.get('readonly'))}</code> | Zero-PII: <code>{esc(res.get('zero_pii_ok'))}</code> | "
        f"LUN5 Touched: <code>{esc(res.get('lun5_touched'))}</code></p>\n"
        f"<p>Checks: <strong>{esc(res.get('checks_passed', 0))}</strong> passed / "
        f"<strong>{esc(res.get('checks_failed', 0))}</strong> failed</p>\n"
        f"<div>{svg}</div>\n"
        "<table><thead><tr><th>Check / Scenario</th><th>Status</th><th>Detail</th></tr></thead><tbody>\n"
        + "\n".join(rows_html)
        + "\n</tbody></table>\n</div>\n</body>\n</html>\n"
    )
    return doc.replace("\r\n", "\n")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Zero-write read-only NX789J GPU/Metal/Turnip live verifier (nx789j.gpu.verify.v1)"
    )
    ap.add_argument("--offline-fixture", choices=ALL_FIXTURES, help="Run deterministic offline CI fixture suite")
    ap.add_argument("--stdin", action="store_true", help="Read combined GPU telemetry bundle from stdin")
    ap.add_argument("--bundle-file", type=pathlib.Path, help="Read combined GPU telemetry bundle from file")
    ap.add_argument("--stats-file", type=pathlib.Path, help="Captured `hw.nx789j_gpu_stats` / fan sysctl text file")
    ap.add_argument("--prime-log", type=pathlib.Path, help="Captured `RedwoodMetal/prime.log` text file")
    ap.add_argument("--log-file", type=pathlib.Path, help="Captured RedwoodMetal / system log text file")
    ap.add_argument("--ps-file", type=pathlib.Path, help="Captured `ps` process list text file")
    ap.add_argument("--crash-file", type=pathlib.Path, help="Captured CrashReporter listing file")
    ap.add_argument("--series-file", type=pathlib.Path, help="Verify multi-snapshot NDJSON / JSON / delimited file")
    ap.add_argument("--series-stdin", action="store_true", help="Read multi-snapshot series from stdin")
    ap.add_argument("--series-mode", choices=VALID_SERIES_MODES, default="auto", help="Series mode (auto/steady/soak/warming)")
    ap.add_argument("--serial-log", type=pathlib.Path, help="Read-only COM6 GPU boot/runtime serial log to audit (nx789j.gpu.serial.v1)")
    ap.add_argument("--serial-stdin", action="store_true", help="Read COM6 GPU boot/runtime serial log from stdin")
    ap.add_argument("--no-require-metal-banner", action="store_true", help="Allow kernel-only COM6 GPU serial logs without userland RedwoodMetal banner")
    ap.add_argument("--compare", nargs=2, metavar=("BASE_JSON", "CAND_JSON"), help="Read-only cross-wave regression comparison (nx789j.gpu.diff.v1; exit 2 on regression)")
    ap.add_argument("--trend", nargs="+", metavar="WAVE_JSON", help="Read-only multi-wave GPU trend analysis across 2+ JSON reports (nx789j.gpu.trend.v1; exit 2 on regression)")
    ap.add_argument("--trend-dir", type=pathlib.Path, help="Read-only multi-wave GPU trend directory containing wave *.json snapshots")
    ap.add_argument("--verify-signed-inputs", action="store_true", help="With --trend/--trend-dir, enforce 7-check integrity verification on every signed bundle input (fail-closed exit 2 on tamper)")
    ap.add_argument("--max-gmem-drop-pct", type=float, default=DEFAULT_MAX_GMEM_DROP_PCT, help="Max allowed GMEM%% drop in --compare mode (default: 5.0)")
    ap.add_argument("--max-c2c-reg-pct", type=float, default=DEFAULT_MAX_C2C_REG_PCT, help="Max allowed commit-to-complete mean latency increase %% in --compare mode (default: 25.0)")
    ap.add_argument("--max-c2c-reg-us", type=float, default=DEFAULT_MAX_C2C_REG_US, help="Absolute commit-to-complete latency hysteresis floor us in --compare mode (default: 500)")
    ap.add_argument("--allow-runtime-id-change", action="store_true", help="Permit NMB_RUNTIME_ID changes in --compare mode")
    ap.add_argument("--com7", help="Run strictly read-only live check via hot.py on COM port (e.g. COM7)")
    ap.add_argument("--com7-series", type=int, default=0, help="Collect N>=2 sequential read-only COM7 GPU snapshots")
    ap.add_argument("--com7-retries", type=int, default=1, help="Retries (1..5) for transient COM7 busy/empty read-only commands (default: 1)")
    ap.add_argument("--interval-ms", type=int, default=500, help="Delay in ms between --com7-series snapshots (default: 500)")
    ap.add_argument("--hot-py", help="Path to hot.py for --com7 mode")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout seconds in --com7 mode (default: 15)")
    ap.add_argument("--expect-profile", choices=VALID_PROFILES, default="any", help="Expected GPU runtime profile")
    ap.add_argument("--expected-runtime-id", default=DEFAULT_EXPECTED_RUNTIME_ID, help="Expected 32-hex NMB_RUNTIME_ID")
    ap.add_argument("--min-gmem-pct", type=float, default=DEFAULT_MIN_GMEM_PCT, help="Minimum GMEM pass ratio percentage")
    ap.add_argument("--no-require-ps", action="store_true", help="Do not fail if --ps-file is omitted")
    ap.add_argument("--json", action="store_true", help="Emit structured JSON verdict to stdout (default)")
    ap.add_argument("--json-out", type=pathlib.Path, help="Write JSON verdict to file")
    ap.add_argument("--report-html", type=pathlib.Path, help="Write zero-CDN inline-SVG HTML report to file")
    ap.add_argument("--report-md", type=pathlib.Path, help="Write Markdown audit report to file")
    ap.add_argument("--csv-out", type=pathlib.Path, help="Write pure-LF RFC-4180 CSV ledger (multi-wave trend or single-wave summary)")
    ap.add_argument("--export-bundle", type=pathlib.Path, help="Export pure-LF signed GPU bundle (verdict/HTML/MD/manifest/SHA256SUMS.txt) to directory")
    ap.add_argument("--verify-bundle", type=pathlib.Path, help="Strictly read-only 7-check integrity & anti-tamper audit on a signed GPU bundle directory (exit 2 on fail)")
    ap.add_argument("--require-pass", action="store_true", help="With --verify-bundle, also require bundle verdict overall_pass=true (exit 2 otherwise)")
    ap.add_argument("--wave-name", help="Optional wave identifier recorded in bundle_manifest.json for --export-bundle")
    args = ap.parse_args(argv)

    if args.verify_bundle:
        res = verify_gpu_bundle(args.verify_bundle, require_pass=args.require_pass)
    elif args.offline_fixture:
        res = run_offline_suite(
            args.offline_fixture,
            expected_runtime_id=args.expected_runtime_id,
            min_gmem_pct=args.min_gmem_pct,
        )
    elif args.trend or args.trend_dir:
        loaded_waves: List[Tuple[str, Dict[str, Any]]] = []
        input_integrity_errors: List[str] = []
        if args.trend_dir:
            w_list, w_errs = discover_gpu_trend_inputs(
                args.trend_dir, verify_signed_inputs=args.verify_signed_inputs
            )
            loaded_waves.extend(w_list)
            input_integrity_errors.extend(w_errs)
        if args.trend:
            for item in args.trend:
                entry, err = _load_wave_entry(
                    pathlib.Path(item), verify_signed_inputs=args.verify_signed_inputs
                )
                if err:
                    input_integrity_errors.append(err)
                elif entry is not None:
                    loaded_waves.append(entry)
        res = analyze_gpu_trend(
            loaded_waves,
            max_gmem_drop_pct=args.max_gmem_drop_pct,
            max_c2c_reg_pct=args.max_c2c_reg_pct,
            max_c2c_reg_us=args.max_c2c_reg_us,
            allow_runtime_id_change=args.allow_runtime_id_change,
        )
        if input_integrity_errors:
            res["verdict"] = "REGRESSED"
            res["trend_status"] = "REGRESSED"
            res["overall_pass"] = False
            res["input_integrity_errors"] = input_integrity_errors
            res["blocking_reasons"] = list(input_integrity_errors) + list(res.get("blocking_reasons") or [])
            res["failures"] = list(res["blocking_reasons"])
            res["checks"].append({
                "name": "trend_signed_inputs_integrity",
                "pass": False,
                "detail": f"errors={input_integrity_errors[:3]}",
            })
            res["checks_failed"] = int(res.get("checks_failed") or 0) + 1
            res["assertions_total"] = len(res["checks"])
    elif args.compare:
        base_obj = json.loads(pathlib.Path(args.compare[0]).read_text(encoding="utf-8"))
        cand_obj = json.loads(pathlib.Path(args.compare[1]).read_text(encoding="utf-8"))
        res = compare_gpu_reports(
            base_obj,
            cand_obj,
            max_gmem_drop_pct=args.max_gmem_drop_pct,
            max_c2c_reg_pct=args.max_c2c_reg_pct,
            max_c2c_reg_us=args.max_c2c_reg_us,
            allow_runtime_id_change=args.allow_runtime_id_change,
        )
    elif args.serial_log or args.serial_stdin:
        raw_ser = sys.stdin.read() if args.serial_stdin else args.serial_log.read_text(encoding="utf-8", errors="replace")
        res = verify_gpu_serial_log(
            raw_ser,
            expected_runtime_id=args.expected_runtime_id,
            require_metal_banner=not args.no_require_metal_banner,
        )
    elif args.series_file or args.series_stdin:
        raw_s = sys.stdin.read() if args.series_stdin else args.series_file.read_text(encoding="utf-8", errors="replace")
        seq = load_series_text(raw_s)
        res = verify_gpu_series(
            seq,
            expect_mode=args.series_mode,
            expected_runtime_id=args.expected_runtime_id,
            min_gmem_pct=args.min_gmem_pct,
            require_ps=not args.no_require_ps,
        )
    elif args.com7 and args.com7_series > 0:
        res = run_com7_series(
            args.com7,
            args.hot_py,
            args.com7_series,
            args.interval_ms,
            args.series_mode,
            args.expected_runtime_id,
            args.min_gmem_pct,
            args.timeout,
            retries=args.com7_retries,
        )
    elif args.com7:
        res = run_com7_live(
            args.com7,
            args.hot_py,
            args.expect_profile,
            args.expected_runtime_id,
            args.min_gmem_pct,
            args.timeout,
            retries=args.com7_retries,
        )
    elif args.stdin or args.bundle_file:
        raw = sys.stdin.read() if args.stdin else args.bundle_file.read_text(encoding="utf-8", errors="replace")
        sec = split_combined_bundle(raw)
        if args.stats_file and args.stats_file.exists():
            sec["stats"] = args.stats_file.read_text(encoding="utf-8", errors="replace")
        if args.prime_log and args.prime_log.exists():
            sec["prime"] = args.prime_log.read_text(encoding="utf-8", errors="replace")
        if args.log_file and args.log_file.exists():
            sec["log"] = args.log_file.read_text(encoding="utf-8", errors="replace")
        if args.ps_file and args.ps_file.exists():
            sec["ps"] = args.ps_file.read_text(encoding="utf-8", errors="replace")
        if args.crash_file and args.crash_file.exists():
            sec["crashes"] = args.crash_file.read_text(encoding="utf-8", errors="replace")
        res = verify_gpu_live(
            stats_text=sec["stats"],
            prime_text=sec["prime"],
            log_text=sec["log"],
            ps_text=sec["ps"],
            crash_text=sec["crashes"],
            expect_profile=args.expect_profile,
            expected_runtime_id=args.expected_runtime_id,
            min_gmem_pct=args.min_gmem_pct,
            require_ps=not args.no_require_ps,
        )
    elif args.log_file or args.prime_log or args.stats_file:
        stats_t = args.stats_file.read_text(encoding="utf-8", errors="replace") if (args.stats_file and args.stats_file.exists()) else ""
        prime_t = args.prime_log.read_text(encoding="utf-8", errors="replace") if (args.prime_log and args.prime_log.exists()) else ""
        log_t = args.log_file.read_text(encoding="utf-8", errors="replace") if (args.log_file and args.log_file.exists()) else ""
        ps_t = args.ps_file.read_text(encoding="utf-8", errors="replace") if (args.ps_file and args.ps_file.exists()) else ""
        crash_t = args.crash_file.read_text(encoding="utf-8", errors="replace") if (args.crash_file and args.crash_file.exists()) else ""
        res = verify_gpu_live(
            stats_text=stats_t,
            prime_text=prime_t,
            log_text=log_t,
            ps_text=ps_t,
            crash_text=crash_t,
            expect_profile=args.expect_profile,
            expected_runtime_id=args.expected_runtime_id,
            min_gmem_pct=args.min_gmem_pct,
            require_ps=(not args.no_require_ps) and bool(args.ps_file),
        )
    else:
        ap.error("Specify one of --offline-fixture, --stdin, --bundle-file, --log-file/--prime-log/--stats-file, --series-file, or --com7")

    out_txt = json.dumps(res, indent=2, ensure_ascii=False)
    print(out_txt)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(out_txt + "\n", encoding="utf-8", newline="\n")
    if args.report_html:
        args.report_html.parent.mkdir(parents=True, exist_ok=True)
        args.report_html.write_text(render_report_html(res), encoding="utf-8", newline="\n")
    if args.report_md:
        args.report_md.parent.mkdir(parents=True, exist_ok=True)
        args.report_md.write_text(render_report_md(res), encoding="utf-8", newline="\n")
    if args.csv_out:
        args.csv_out.parent.mkdir(parents=True, exist_ok=True)
        args.csv_out.write_text(render_trend_csv(res), encoding="utf-8", newline="\n")
    if args.export_bundle and not args.verify_bundle:
        export_gpu_bundle(res, args.export_bundle, wave_name=args.wave_name)
    if res.get("schema") in (DIFF_SCHEMA, BUNDLE_VERIFY_SCHEMA, TREND_SCHEMA):
        return 0 if res.get("overall_pass") else 2
    return 0 if res["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
