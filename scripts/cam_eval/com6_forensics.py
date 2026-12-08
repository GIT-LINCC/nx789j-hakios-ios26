#!/usr/bin/env python3
"""NX789J Full-System COM6 Serial Boot & Crash Forensics Gate (`nx789j.com6.forensics.v1`).

Strictly read-only & offline (zero device I/O, zero COM6/COM7 writes, zero external CDN/JS).
Directly audits real-silicon `com6_*.log` captures for every post-flash trial (`v58-wave17b+`):
  - P0 Hard Fail-Closed Gates:
      * Any kernel `panic(...)` (captures cpu, caller, message, @file:line, backtrace LRs & quiesce context)
      * `rebooting due to critical process crashes`
      * `userabort:` and `hakios: crash <proc>[<pid>] signal <N>`
      * `exited due to SIGABRT / SIGSEGV / SIGBUS / SIGILL / SIGFPE / SIGTRAP` (ignores benign exit(0) / logout SIGKILL / teardown SIGTERM)
      * Camera Stock-First violation (`USED_STOCK_SO != 1` / `stock_so=0` / `0x08` bit cleared / OCL fallback)
  - P1 Subsystem Alerts (deduplicated inventories, exact line numbers & max counters):
      * `bluetoothd` non-zero exit (e.g. `namespace: 28 code: 0x105`)
      * `MiniAppleCredentialManager` / `MiniAppleKeyStore` `unsupported/rejected/not implemented` deduplicated inventory
      * `QCOM USB LOSS` max `overflow` / `contention` / `transport`
      * `HakiosBaseband` `wms err` deduplicated inventory & real modem `ssr` events (zero FP on `ssr_max=3`)
      * Camera `stock_so_init_rc != 0` / `mfnr_init_rc != 0` / OIS `ois_mode=0`
      * `EffaceableStorage` missing kext / `crypto_selftest != PASS`
  - Boot Confirmation Matrix:
      * `MiniAppleEffaceableStorage: started (crypto_selftest=PASS, ...)`
      * `dgpu: ring_nc=1/1 rec_nc=1/1` & `splash_zc probe PASS`
      * `psci_smp_init` (`osi` / `ldr=1` / `cl5=1` / `core0_idle=2`) & runtime governor `osi=1`
      * `dcam` 4-sensor ready + `DW9784(af=1,ois=1)` + `cam3ad` spawn
      * `mpss-m1` READY ms + `ZERO LUN5 writes` + `HakiosBaseband` services + `dwifi` PCIe L1SS/ASPM

Modes:
  --com6-log PATH [--sysctls-file PATH] [--accept-json PATH] [--json-out PATH] [--md-out PATH] [--html-out PATH] [--strict-p1] [--strict-gpu2-metal] [--fail-on-regression]
  --serial-log PATH [...]   (alias for --com6-log)
  --offline-fixture <all|wave49-all>
"""

from __future__ import annotations

import argparse
import collections
import html
import json
import pathlib
import re
import sys
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Sequence, Tuple

THIS_DIR = pathlib.Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import eval_iq as iq  # noqa: E402

COM6_FORENSICS_SCHEMA = "nx789j.com6.forensics.v1"

# Wave 48 Real-Silicon Anomaly Gate Thresholds
BATT_TEMP_DISCREPANCY_MAX_C = 3.0
BATT_TEMPCAP_DEFAULT_C = 35.0
BATT_DC_RUNAWAY_MAX = 550
BATT_TEMPCAP_RAW_MAX_DC = 500
GPU_PRE_WAKES_WARN_PCT = 20.0
GPU_PRE_WAKES_FAIL_PCT = 25.0
SENSOR_ACCEL_RATE_MAX_HZ = 50.0
SENSOR_ACCEL_TARGET_HZ_REF = 20
DEFAULT_LAUNCHD_FAILED_LOOKUP_BUDGET = 400
DEFAULT_TOP_NOISE_PREFIX_BUDGET = 400

# Wave 49 Live Sysctl & Telemetry Gate Constants
VALID_CAM_OIS_STATES = ("unprobed", "active", "standby", "disabled", "fault")
MINIMAC_MOBILEASSETD_FLOOD_THRESHOLD = 50

# ---------------------------------------------------------------------------
# P0 Hard Gate Regexes (exact real-silicon XNU/launchd/hakios formats)
# ---------------------------------------------------------------------------

PANIC_RE = re.compile(
    r"\bpanic\s*\(([^)]*)\)\s*:\s*(.+)$",
    re.IGNORECASE,
)
PANIC_TASK_RE = re.compile(r"Panicked task\b[^:]*:.*?pid\s+(\d+):\s*([^\r\n]+)")
PANIC_LR_RE = re.compile(r"\blr:\s*(0x[0-9a-fA-F]+)\s+fp:\s*(0x[0-9a-fA-F]+)")
CRITICAL_REBOOT_RE = re.compile(
    r"rebooting due to critical process crashes(?::\s*([^\r\n]+))?",
    re.IGNORECASE,
)
USERABORT_RE = re.compile(
    r"\buserabort:\s*([^\[\s]+)\[(\d+)\]\s+aborts(?:,\s*shared cache slide\s+(0x[0-9a-fA-F]+))?(?:;\s*called from:\s*([^\r\n]+))?",
)
HAKIOS_CRASH_RE = re.compile(
    r"\bhakios:\s*crash\s+([^\[\s]+)\[(\d+)\]\s+signal\s+(\d+)\s+pc\s+([0-9a-fA-F]+)\s+lr\s+([0-9a-fA-F]+)",
)
FATAL_SIG_LAUNCHD_RE = re.compile(
    r"\((?:[^)]*/)?([^\s/\[\)]+)\s*\[(\d+)\]\)\s*<[^>]+>:\s*(?:xpcproxy\s+)?exited due to\s+(SIG(?:ABRT|SEGV|BUS|ILL|FPE|TRAP))\b(?:[^,]*,\s*ran for\s+(\d+)ms)?",
)
FATAL_SIG_FALLBACK_RE = re.compile(
    r"\bexited due to\s+(SIG(?:ABRT|SEGV|BUS|ILL|FPE|TRAP))\b",
)

# ---------------------------------------------------------------------------
# P1 Subsystem Alert Regexes
# ---------------------------------------------------------------------------

BT_EXIT_REASON_RE = re.compile(
    r"\((?:[^)]*/)?com\.apple\.bluetoothd\s*\[(\d+)\]\)\s*<[^>]+>:\s*exited with exit reason\s*\(namespace:\s*(\d+)\s+code:\s*(0x[0-9a-fA-F]+|\d+)\)\s*-\s*([^,]+?)(?:,\s*ran for\s+(\d+)ms)?$",
)
BT_EXIT_CODE_RE = re.compile(
    r"\((?:[^)]*/)?com\.apple\.bluetoothd\s*\[(\d+)\]\)\s*<[^>]+>:\s*exited due to\s+(?:exit\((\d+)\)|(SIG[A-Z0-9]+))(?:[^,]*,\s*ran for\s+(\d+)ms)?",
)

ACM_UNSUP_RE = re.compile(
    r"MiniAppleCredentialManager:\s*([^\[\s]+)\[(\d+)\]\s+DRCS\s+cmd\s+(0x[0-9a-fA-F]+)\s+(unsupported/rejected|unsupported|rejected)(?:\s*\(([^)]*)\))?",
)
AKS_UNSUP_RE = re.compile(
    r"MiniAppleKeyStore:\s*([^\[\s]+)\[(\d+)\]\s+selector\s+(0x[0-9a-fA-F]+)\s+(not implemented|unsupported/rejected|unsupported|rejected)(?:\s*\(([^)]*)\))?",
)
ACM_AKS_FALLBACK_RE = re.compile(
    r"(MiniAppleCredentialManager|MiniAppleKeyStore):\s*(.+?(?:unsupported|rejected|not implemented)[^\r\n]*)",
    re.IGNORECASE,
)

USB_LOSS_RE = re.compile(
    r"QCOM USB LOSS\s+overflow=(\d+)\s+contention=(\d+)\s+transport=(\d+)",
)

BB_WMS_ERR_RE = re.compile(
    r"HakiosBaseband:\s*wms err\s+cid=(\d+)\s+msg=(0x[0-9a-fA-F]+)\s+err=(0x[0-9a-fA-F]+)(?:\s+local=(\d+))?",
)
BB_SSR_REAL_RE = re.compile(
    r"(?:HakiosBaseband|mpss[^:]*):.*\b(?:ssr\s+(?:triggered|started|crash|recovery|fatal|reset|failed|event)|ssr_cnt=[1-9]\d*|ssr_count=[1-9]\d*|modem\s+crash|err_fatal|subsystem\s+restart\s+(?:triggered|started|detected))\b",
    re.IGNORECASE,
)

CAM_STOCK_INIT_RC_RE = re.compile(r"\b(?:stock_so_init_rc|mfnr_init_rc)=(-?\d+)\b")
CAM_OIS_MODE_RE = re.compile(r"\bois_mode=(\d+)\b")
CAM_LIVE_FRAMES_RE = re.compile(r"\blive_frames=(\d+)\b")
CAM_OIS_SYSCTL_LOG_RE = re.compile(r"live:\s*sysctl\s+hw\.nx789j_cam_ois\s*->\s*(-?\d+)")
CAM_OIS_SYSCTL_KV_RE = re.compile(r"\bhw\.nx789j_cam_ois\s*[:=]\s*([^\r\n]+)")
CAM_OIS_SWITCH_RE = re.compile(
    r"DW9784 OIS mode switched\s*->\s*(\d+)\s*\(([^,)]+),\s*ois_mode=(\d+)\s+rb=(0x[0-9a-fA-F]+|\d+)\)",
)
CAM_OIS_FAULT_RE = re.compile(
    r"DW9784 OIS\s+(fault|watchdog tripped|pre-center NACK)\b([^\r\n]*)",
)
CAM_UDC_EXEC_RE = re.compile(
    r"cam3ad:\s*UDC_DEHAZE\s+(\d+)x(\d+)\b[^\r\n]*\bstatus=(-?\d+)\b[^\r\n]*\bstock_so=(\d+)\b[^\r\n]*\bstock_so_init_rc=(-?\d+)\b",
)
CAM_UDC_JETSAM_RE = re.compile(
    r"cam3ad:\s*WARN\s+UDC_DEHAZE\s+Jetsam safe ceiling exceeded\s+pre_rss=(\d+)KB\s*>\s*(\d+)KB\s*\(status=(-?\d+)\s+stock_so=(\d+)\s+stock_so_init_rc=(-?\d+)\)",
)
CAM_UDC_WARN_RE = re.compile(r"cam3ad:\s*WARN\s+UDC_DEHAZE\s+([^\r\n]+)")
CAM_UDC_RSS_RE = re.compile(r"\brss=(\d+)KB\b")
CAM_UDC_SVM_RE = re.compile(r"\bsvm_live=(\d+)(KB|B)\b")

# ---------------------------------------------------------------------------
# Boot Confirmation Regexes
# ---------------------------------------------------------------------------

EFF_STARTED_RE = re.compile(
    r"MiniAppleEffaceableStorage:\s*started\s*\(([^)]+)\)",
)
EFF_MISSING_RE = re.compile(
    r"Can't find EffaceableStorage kext!|MiniAppleEffaceableStorage:.*(?:FAIL|corrupt|fallback)",
    re.IGNORECASE,
)
DGPU_RING_NC_RE = re.compile(
    r"dgpu:\s*ring_nc=(\d+)/(\d+)\s+rec_nc=(\d+)/(\d+)(?:\s*\(scratch_nc=(\d+)\))?",
)
DGPU_SPLASH_ZC_RE = re.compile(r"dgpu:\s*splash_zc probe\s+(PASS|FAIL)\b")
PSCI_INIT_RE = re.compile(
    r"psci_smp_init:\s*CPU_SUSPEND[^\r\n]*psci_idle=(\d+)\s+osi=(\d+)\(ldr=(\d+)\)\s+cl5=(\d+)\s+core0_idle=(\d+)",
)
PSCI_GOV_OSI_RE = re.compile(
    r"\bpsci\s+c4=(\d+)\s+cl5=(\d+)\([^)]*osi=(\d+)\)\s+err=(\d+)",
)
DCAM_READY_RE = re.compile(r"dcam:\s*live:\s*/dev/redwood-camera ready\b[^\r\n]*")
DCAM_OIS_HW_RE = re.compile(r"DW9784\(af=(\d+),ois=(\d+)\)")
CAM3AD_SPAWN_RE = re.compile(r"Successfully spawned cam3ad\[(\d+)\]")
MPSS_READY_RE = re.compile(r"mpss-m1:\s*boot\s+#\d+\s+MPSS READY in\s+(\d+)\s*ms")
ZERO_LUN5_RE = re.compile(r"ZERO LUN5 writes")
BB_SERVICES_RE = re.compile(r"HakiosBaseband:\s*published\s+(\d+)/(\d+)\s+services")
WIFI_L1SS_RE = re.compile(r"dwifi:\s*ath12k:\s*(?:PCIe L1SS armed|post-boot PCIe ASPM\s*\([^)]*l1ss=1)")
DWIFI_DMA_PEAK_RE = re.compile(r"dwifi:\s*ath12k:.*?\bDMA\s+(\d+)\s+KiB\s+peak\b", re.IGNORECASE)

# Wave 48: RedwoodMetal G29-v58, 15-Subsystem Cold-Boot Waterfall & 5 Runtime Anomaly Gates
REDWOOD_METAL_GEN_RE = re.compile(r"\bRedwoodMetal_gpu(\d+)\b", re.IGNORECASE)
REDWOOD_METAL_GTAG_RE = re.compile(r"\bG(\d+)(?:r\d+)?-v(\d+)\b")
REDWOOD_METAL_M2V_RE = re.compile(r"\bm2v\s+([0-9a-fA-F]+\+[0-9a-fA-F.+]+)")
STRIPING_DUMP_FILE_RE = re.compile(r"\bStripingDump_OFE_[A-Za-z0-9_.\-]+\.txt\b", re.IGNORECASE)
STRIPING_DUMP_STAT_RE = re.compile(
    r"\bstriping_dump_(?:files|count)=(\d+)(?:[^\r\n]*?\bstriping_dump_kb=(\d+))?",
    re.IGNORECASE,
)
LAUNCHD_TS_RE = re.compile(r"com\.apple\.xpc\.launchd\|(\d{4}-\d{2}-\d{2})\s+(\d{2}):(\d{2}):(\d{2}(?:\.\d+)?)")
LAUNCHD_FAILED_LOOKUP_RE = re.compile(r"failed lookup:.*?name\s*=\s*([^\s,]+)", re.IGNORECASE)
LAUNCHD_FAILED_ACT_RE = re.compile(r"failed activation:.*?name\s*=\s*([^\s,]+)", re.IGNORECASE)
LAUNCHD_BOOTSTRAP_ERR_RE = re.compile(r"Failed to bootstrap path:.*?path\s*=\s*([^\s,]+)", re.IGNORECASE)
COM6_PREFIX_RE = re.compile(r"^\s*(?:\[([A-Za-z0-9_.\-]+)\]|([A-Za-z0-9_.\-]+)\s*:)")
BATT_DC_RE = re.compile(r"\bbatt_dc=(-?\d+)\b")
BATT_CAP_RE = re.compile(r"\bbatt_cap=(\d+)\b")
BATT_C_RE = re.compile(r"\bbatt_c=(-?\d+(?:\.\d+)?)\b")
GPU_PRE_WAKES_RE = re.compile(r"\bpre_wakes=(\d+)\b")
GPU_SUBMITS_R0_RE = re.compile(r"\bsubmits_r0=(\d+)\b")
GPU_SUBMITS_R1_RE = re.compile(r"\bsubmits_r1=(\d+)\b")
GPU_NC_SUB_RE = re.compile(r"\bnc_sub=(\d+)\b")
SENSOR_HZ_RE = re.compile(r"\bhz=(\d+)\b")
SENSOR_ACCEL_C_RE = re.compile(r"\baccel:[^\)\r\n]*?\bc=(\d+)\b")
SENSOR_ACCEL_RATE_RE = re.compile(r"\b(?:accel_rate_hz|accel_hz)=(\d+(?:\.\d+)?)\b")
SENSOR_WINDOW_S_RE = re.compile(r"\b(?:sensor_window_s|accel_window_s|uptime_s)=(\d+(?:\.\d+)?)\b")
SENSOR_RERR_RE = re.compile(r"\brerr=(\d+)(?:\(([^)]+)\))?")
PMAP_STARTUP_US_RE = re.compile(r"pmap_startup\(\)\s+init/release time:\s*(\d+)\s*microsec")
DWIFI_WAIT_MS_RE = re.compile(r"dwifi:\s*the modem is up:.*?waited=(\d+)ms", re.IGNORECASE)
DWIFI_LINK_MS_RE = re.compile(r"dwifi:\s*the link IS UP after\s+(\d+)\s*ms", re.IGNORECASE)

# Wave 49: Live sysctl telemetry (cam vcm_sync/ois_st, iris, minimac, usb) & gpu2-metal fatal error
CAM_OIS_PROBE_RE = re.compile(r"\bois_probe=(\d+)\b")
CAM_OIS_ST_RE = re.compile(r"\bois_st=([A-Za-z0-9_.\-]+)\b")
CAM_VCM_SYNC_RE = re.compile(r"\bvcm_sync=(\d+)\b")
CAM_LIVE_ON_RE = re.compile(r"\blive_on=(\d+)\b")
CAM_OIS_ERR_RE = re.compile(r"\bois_err=(\d+)\b")
CAM_OIS_FAULT_VAL_RE = re.compile(r"\bois_fault=(\d+)\b")
GPU2_METAL_FATAL_RE = re.compile(
    r"gpu2-metal\[([^\]]+)\]:\s*problem:\s*([^\r\n]*\bfatal\s+error:[^\r\n]*)",
    re.IGNORECASE,
)
KNOWN_GPU2_METAL_CIKERNEL_RE = re.compile(
    r"SBRendererService\s+\d+[^\r\n]*?CIKernelMetalLib\.h",
    re.IGNORECASE,
)
MOBILEASSETD_IMG4_LINE_RE = re.compile(r"\bmobileassetd\b[^\r\n]*\bAppleImage4\b", re.IGNORECASE)
SYSCTL_LINE_RE = re.compile(r"^\s*((?:hw|kern|machdep|vm|net|vfs|debug|security)\.[A-Za-z0-9_.\-]+)\s*(?::|=)\s*(.*)$")
SYSCTL_META_KV_RE = re.compile(r"^\s*(uptime_s|sensor_window_s|accel_window_s|striping_dump_files|striping_dump_kb)\s*(?::|=)\s*(\d+(?:\.\d+)?)\s*$", re.IGNORECASE)

# Zero-PII redaction regexes for displayed excerpts
_PII_ECID_RE = re.compile(r"\b(ECID:\s*)[0-9A-Fa-f]{8,}\b")
_PII_BLE_NM_RE = re.compile(r'(bt:\s*s3 rx LE adv[^\r\n]*\bnm=")[0-9]{15,19}(")')
_PII_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_PII_QUOTED_SECRET_RE = re.compile(r"\b(psk|pmk|passcode|password|imsi|imei|iccid|msisdn)=([^\s,;]+)", re.IGNORECASE)


def _redact_pii_excerpt(line: str, max_len: int = 200) -> str:
    """Sanitize any incidental PII/identifiers from COM6 log excerpts before storing or rendering."""
    s = str(line).strip()
    s = _PII_ECID_RE.sub(r"\1<REDACTED>", s)
    s = _PII_BLE_NM_RE.sub(r"\1<BLE_ADV_REDACTED>\2", s)
    s = _PII_MAC_RE.sub("<MAC_REDACTED>", s)
    s = _PII_QUOTED_SECRET_RE.sub(r"\1=<REDACTED>", s)
    if len(s) > max_len:
        return s[: max_len - 3] + "..."
    return s


def _parse_int_auto(tok: str) -> int:
    s = str(tok).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


def parse_cam_ois_sysctl(raw: Any) -> Dict[str, Any]:
    """Parse `hw.nx789j_cam_ois` integer sysctl across ASCII, COM6 log, and real-silicon raw binary forms.

    Real-silicon NX789J `v58-wave17b` captures can yield `hw.nx789j_cam_ois` as:
      - int/bool: `0` or `1`
      - ASCII integer: `"0"`, `"1"`, `"0x1"`, `"hw.nx789j_cam_ois: 1"`, `"live: sysctl hw.nx789j_cam_ois -> 1"`
      - Raw CTLTYPE_INT binary (1/2/4/8-byte little-endian): `"\\x01"` (`"\\u0001"`), `"\\x00"`,
        `b"\\x01"`, `b"\\x01\\x00\\x00\\x00"`, `"\\x01\\n"`
    Rejects out-of-range (`<0` or `>1`) or malformed strings fail-closed (`valid=False`, `value=None`).
    """
    if raw is None:
        return {
            "present": False,
            "valid": False,
            "value": None,
            "encoding": "none",
            "closed_loop_enabled": None,
            "error": None,
        }

    def _finish(val: int, encoding: str) -> Dict[str, Any]:
        if val not in (0, 1):
            return {
                "present": True,
                "valid": False,
                "value": None,
                "encoding": encoding,
                "closed_loop_enabled": None,
                "error": f"out_of_range:{val}",
            }
        return {
            "present": True,
            "valid": True,
            "value": int(val),
            "encoding": encoding,
            "closed_loop_enabled": bool(val == 1),
            "error": None,
        }

    if isinstance(raw, bool):
        return _finish(1 if raw else 0, "bool")
    if isinstance(raw, int):
        return _finish(raw, "int")

    if isinstance(raw, (bytes, bytearray)):
        b = bytes(raw)
        if not b:
            return {
                "present": False,
                "valid": False,
                "value": None,
                "encoding": "empty_bytes",
                "closed_loop_enabled": None,
                "error": "empty_bytes",
            }
        b_trim = b.rstrip(b"\r\n")
        has_raw_ctrl = any((x < 32 and x not in (9, 10, 13)) or x > 126 for x in b_trim)
        if has_raw_ctrl:
            if len(b_trim) in (1, 2, 4, 8):
                val = int.from_bytes(b_trim, "little", signed=False)
                return _finish(val, f"raw_binary_le{len(b_trim)}")
            return {
                "present": True,
                "valid": False,
                "value": None,
                "encoding": f"raw_binary_len{len(b_trim)}",
                "closed_loop_enabled": None,
                "error": f"invalid_binary_length:{len(b_trim)}",
            }
        # Pure printable ASCII bytes -> fall through to text parsing
        raw = b.decode("ascii", errors="replace")

    if not isinstance(raw, str):
        return {
            "present": True,
            "valid": False,
            "value": None,
            "encoding": type(raw).__name__,
            "closed_loop_enabled": None,
            "error": f"unsupported_type:{type(raw).__name__}",
        }

    # Check raw binary control-byte string (e.g. "\u0001", "\x00", "\x01\x00\x00\x00", "\x01\n")
    s_no_nl = raw.rstrip("\r\n")
    if s_no_nl and any((ord(ch) < 32 and ch not in "\t\n\r") for ch in s_no_nl):
        # Handle inline `hw.nx789j_cam_ois: \x01` as well as standalone `\x01`
        m_kv_bin = re.match(r"^\s*hw\.nx789j_cam_ois\s*[:=]\s*(.+)$", s_no_nl, re.DOTALL)
        payload_s = m_kv_bin.group(1) if m_kv_bin else s_no_nl
        if all(ord(ch) <= 255 for ch in payload_s):
            b_lat = payload_s.encode("latin-1")
            if len(b_lat) in (1, 2, 4, 8):
                val = int.from_bytes(b_lat, "little", signed=False)
                return _finish(val, f"raw_binary_le{len(b_lat)}")
        return {
            "present": True,
            "valid": False,
            "value": None,
            "encoding": "raw_binary_invalid",
            "closed_loop_enabled": None,
            "error": "invalid_raw_binary_payload",
        }

    # Strip optional hot.py `[exit=0]` trailing lines
    cleaned_lines = [
        ln.strip()
        for ln in raw.splitlines()
        if ln.strip() and not re.match(r"^\[exit=-?\d+\]$", ln.strip())
    ]
    if not cleaned_lines:
        return {
            "present": False,
            "valid": False,
            "value": None,
            "encoding": "empty",
            "closed_loop_enabled": None,
            "error": "empty_value",
        }
    text = cleaned_lines[-1]

    m_log = CAM_OIS_SYSCTL_LOG_RE.search(text)
    if m_log:
        return _finish(int(m_log.group(1), 10), "com6_log")

    m_kv = CAM_OIS_SYSCTL_KV_RE.search(text)
    if m_kv:
        rhs = m_kv.group(1).strip()
        if re.match(r"^(?:0x[0-9a-fA-F]+|-?\d+)$", rhs):
            return _finish(_parse_int_auto(rhs), "sysctl_kv")
        return {
            "present": True,
            "valid": False,
            "value": None,
            "encoding": "sysctl_kv",
            "closed_loop_enabled": None,
            "error": f"non_integer_rhs:{_redact_pii_excerpt(rhs, 40)}",
        }

    if re.match(r"^(?:0x[0-9a-fA-F]+|-?\d+)$", text):
        return _finish(_parse_int_auto(text), "ascii_int")

    return {
        "present": True,
        "valid": False,
        "value": None,
        "encoding": "unrecognized",
        "closed_loop_enabled": None,
        "error": f"unrecognized_format:{_redact_pii_excerpt(text, 40)}",
    }


def detect_redwood_metal_version(log_text: str) -> Dict[str, Any]:
    """Identify RedwoodMetal build / GPU generation tag (e.g. `RedwoodMetal_gpu29 (G29-v58)`), SMP-interleave tolerant."""
    lines = (log_text or "").splitlines()
    explicit_gen: Optional[int] = None
    max_g_num: Optional[int] = None
    max_g_tag: Optional[str] = None
    tags_seen: List[str] = []
    tags_set = set()
    m2v_rev: Optional[str] = None
    first_line: Optional[int] = None
    metal_plugin_seen = False

    for idx, ln in enumerate(lines, 1):
        if "MetalPluginName" in ln and "RedwoodMetal" in ln:
            metal_plugin_seen = True
            if first_line is None:
                first_line = idx
        m_gen = REDWOOD_METAL_GEN_RE.search(ln)
        if m_gen:
            g_i = int(m_gen.group(1))
            if explicit_gen is None or g_i > explicit_gen:
                explicit_gen = g_i
            if first_line is None:
                first_line = idx
        if "G" in ln and "-v" in ln:
            for m_gt in REDWOOD_METAL_GTAG_RE.finditer(ln):
                g_num = int(m_gt.group(1))
                tag = m_gt.group(0)
                if tag not in tags_set:
                    tags_set.add(tag)
                    tags_seen.append(tag)
                if max_g_num is None or g_num > max_g_num:
                    max_g_num = g_num
                    max_g_tag = tag
                    first_line = idx
        if m2v_rev is None and "m2v " in ln:
            m_m2v = REDWOOD_METAL_M2V_RE.search(ln)
            if m_m2v:
                m2v_rev = m_m2v.group(1)

    gpu_gen = explicit_gen if explicit_gen is not None else max_g_num
    present = bool(gpu_gen is not None or metal_plugin_seen)
    is_gpu29 = bool(
        (gpu_gen is not None and gpu_gen >= 29)
        or (max_g_tag is not None and max_g_tag.upper().startswith("G29-"))
    )
    is_gpu30 = bool(
        (gpu_gen is not None and gpu_gen >= 30)
        or (max_g_tag is not None and max_g_tag.upper().startswith("G30-"))
    )
    label: Optional[str] = None
    if gpu_gen is not None and max_g_tag:
        label = f"RedwoodMetal_gpu{gpu_gen} ({max_g_tag})"
    elif gpu_gen is not None:
        label = f"RedwoodMetal_gpu{gpu_gen}"
    elif metal_plugin_seen:
        label = "RedwoodMetal"

    return {
        "present": present,
        "gpu_gen": gpu_gen,
        "latest_tag": max_g_tag,
        "label": label,
        "is_gpu29": is_gpu29,
        "is_gpu30": is_gpu30,
        "tags_count": len(tags_seen),
        "m2v_rev": m2v_rev,
        "line": first_line,
    }


_WATERFALL_SUBSYSTEM_SPECS: Tuple[Tuple[str, str, str, str], ...] = (
    # (key, display_name, first_pattern, ready_pattern)
    ("usb_ncm_acm", "USB-C CDC-ACM / NCM / MTP", r"QCOM XNU USB CDC ACM|QCOM USB NCM init:", r"QCOM USB NCM init:|QCOM USB MTP init:"),
    ("ufs_storage", "UFS v24 Storage", r"\bufs:\s*(?:9 partitions|v24:)", r"\bufs:\s*/dev/ufs_var\b.*?\bready\b|\bufs:\s*v24:"),
    ("dcam_camera", "Camera 4-Sensor dcam / DW9784", r"dcam:\s*live:\s*/dev/redwood-camera ready", r"dcam:\s*live:\s*/dev/redwood-camera ready"),
    ("ddpu_display", "Display ddpu 3-Slot ZC & 1st Flip", r"ddpu:\s*(?:ctl0 drives pipes|ctl0:|panel:)", r"ddpu:\s*1 frames flipped|ddpu:\s*ctl0 drives pipes"),
    ("security_aks_effaceable", "KeyStore AKS & EffaceableStorage", r"MiniApple(?:KeyStore|EffaceableStorage):\s*started", r"MiniAppleEffaceableStorage:\s*started|MiniAppleKeyStore:\s*started"),
    ("nxtouch_input", "Touchscreen nxtouch (240 Hz)", r"nxtouch:\s*ready", r"nxtouch:\s*ready"),
    ("dgpu_gmu", "Adreno 830 GPU / GMU HFI / ring_nc", r"dgpu:\s*(?:1:\s*GMU|3:\s*THE GMU|ring_nc=)", r"dgpu:\s*(?:ring_nc=|TWO RINGS|3:\s*THE GMU'S MESSAGE QUEUES ARE UP)"),
    ("adsp_audio", "ADSP & daudio Dual AW88261", r"adsp:\s*the audio DSP|daudio:\s*the DSP's audio framework is ready", r"daudio:\s*the DSP's audio framework is ready|adsp:\s*the audio DSP"),
    ("sensors_fastrpc", "Sensors FastRPC sensorspd", r"sensors:\s*FastRPC sensorspd active|sensors:\s*Stage 1", r"sensors:\s*Stage 2 auto-enabled|sensors:\s*Stage 1 RO discovery done|sensors:\s*FastRPC sensorspd active"),
    ("metal_vktest", "Vulkan VKTEST & RedwoodMetal", r"VKTEST:\s*start|MetalPluginName\s*=\s*RedwoodMetal|G\d+(?:r\d+)?-v\d+", r"G\d+(?:r\d+)?-v\d+|VKTEST:\s*PASS|RedwoodMetal_gpu\d+"),
    ("launchd_ui", "launchd -> backboardd / SpringBoard", r"com\.apple\.xpc\.launchd\|.*?entering ondemand mode", r"com\.apple\.SpringBoard.*?(?:SPAWNED|running|constantly running)|com\.apple\.backboardd.*?(?:SPAWNED|running)"),
    ("mpss_baseband", "MPSS Modem & HakiosBaseband", r"HakiosBaseband:\s*published|mpss-m1:\s*=== START", r"mpss-m1:\s*boot\s+#\d+\s+MPSS READY in\s+\d+\s*ms"),
    ("iris_vpu", "Iris VPU v3.5 Firmware", r"iris:\s*firmware ready", r"iris:\s*firmware ready"),
    ("wifi_wcn7860", "WCN7860 Wi-Fi 7 PCIe / L1SS / Link", r"dwifi:\s*the modem is up|dwifi:\s*ath12k:\s*(?:starting|PCIe L1SS)", r"apple80211:\s*the station says:\s*the link,\s*1|dwifi:\s*ath12k:\s*PCIe L1SS armed|dwifi:\s*the link IS UP"),
    ("bt_qcc2072", "QCC2072 Bluetooth Stage 2 READY", r"com\.apple\.bluetoothd.*?(?:SPAWNED|uncorking)|bt:\s*Stage 2 READY", r"bt:\s*Stage 2 READY"),
)


def _launchd_ts_to_sec(m: re.Match) -> float:
    return int(m.group(2)) * 3600.0 + int(m.group(3)) * 60.0 + float(m.group(4))


def extract_cold_boot_waterfall(log_text: str) -> Dict[str, Any]:
    """Extract chronological 15-subsystem cold-boot timing waterfall & RedwoodMetal version from COM6."""
    lines = (log_text or "").splitlines()
    # Build ordered launchd wall-clock index (line_1based -> sec)
    ts_lines: List[Tuple[int, float]] = []
    for idx, ln in enumerate(lines, 1):
        if "com.apple.xpc.launchd|" in ln:
            m_ts = LAUNCHD_TS_RE.search(ln)
            if m_ts:
                ts_lines.append((idx, _launchd_ts_to_sec(m_ts)))

    t0_line: Optional[int] = ts_lines[0][0] if ts_lines else None
    t0_sec: Optional[float] = ts_lines[0][1] if ts_lines else None
    t_end_sec: Optional[float] = ts_lines[-1][1] if ts_lines else None
    launchd_span_ms: Optional[int] = None
    if t0_sec is not None and t_end_sec is not None:
        dt = t_end_sec - t0_sec
        if dt < 0:
            dt += 86400.0
        launchd_span_ms = int(round(dt * 1000.0))

    def _rel_ms_for_line(line_no: Optional[int]) -> Optional[int]:
        if line_no is None or t0_line is None or t0_sec is None or line_no < t0_line:
            return None
        # Find nearest launchd timestamp at or before line_no (or immediately after within 40 lines)
        best_sec: Optional[float] = None
        for tl, tsec in ts_lines:
            if tl <= line_no:
                best_sec = tsec
            else:
                if best_sec is None and (tl - line_no) <= 40:
                    best_sec = tsec
                break
        if best_sec is None:
            return None
        dt = best_sec - t0_sec
        if dt < -43200.0:
            dt += 86400.0
        return max(0, int(round(dt * 1000.0)))

    # Explicit kernel/driver durations
    pmap_ms: Optional[float] = None
    m_pmap = PMAP_STARTUP_US_RE.search(log_text or "")
    if m_pmap:
        pmap_ms = round(int(m_pmap.group(1)) / 1000.0, 2)
    mpss_ms: Optional[int] = None
    m_mpss = MPSS_READY_RE.search(log_text or "")
    if m_mpss:
        mpss_ms = int(m_mpss.group(1))
    dwifi_wait_ms: Optional[int] = None
    m_dw = DWIFI_WAIT_MS_RE.search(log_text or "")
    if m_dw:
        dwifi_wait_ms = int(m_dw.group(1))
    dwifi_link_ms: Optional[int] = None
    m_dl = DWIFI_LINK_MS_RE.search(log_text or "")
    if m_dl:
        dwifi_link_ms = int(m_dl.group(1))
    vktest_pass = bool(re.search(r"VKTEST:\s*PASS\b", log_text or "", re.IGNORECASE))
    rm_info = detect_redwood_metal_version(log_text or "")

    subsystems: List[Dict[str, Any]] = []
    by_key: Dict[str, Dict[str, Any]] = {}
    for key, name, first_pat, ready_pat in _WATERFALL_SUBSYSTEM_SPECS:
        rx_first = re.compile(first_pat, re.IGNORECASE)
        rx_ready = re.compile(ready_pat, re.IGNORECASE)
        first_ln: Optional[int] = None
        ready_ln: Optional[int] = None
        ready_excerpt = ""
        for idx, ln in enumerate(lines, 1):
            if first_ln is None and rx_first.search(ln):
                first_ln = idx
            if rx_ready.search(ln):
                # Prefer highest-priority ready milestone (for ddpu prefer "1 frames flipped", for wifi prefer "the link, 1", for metal prefer G-tag)
                if ready_ln is None:
                    ready_ln = idx
                    ready_excerpt = _redact_pii_excerpt(ln, 110)
                elif key == "ddpu_display" and "1 frames flipped" in ln:
                    ready_ln = idx
                    ready_excerpt = _redact_pii_excerpt(ln, 110)
                elif key == "wifi_wcn7860" and "the link, 1" in ln and "the link, 1" not in ready_excerpt:
                    ready_ln = idx
                    ready_excerpt = _redact_pii_excerpt(ln, 110)
                elif key == "metal_vktest" and ("G29-v58" in ln or REDWOOD_METAL_GTAG_RE.search(ln)) and "G29-v58" not in ready_excerpt:
                    ready_ln = idx
                    ready_excerpt = _redact_pii_excerpt(ln, 110)
        detected = (first_ln is not None or ready_ln is not None)
        anchor_ln = ready_ln if ready_ln is not None else first_ln
        phase = "userspace_post_launchd" if (anchor_ln is not None and t0_line is not None and anchor_ln >= t0_line) else "kernel_pre_launchd"
        rel_ms = _rel_ms_for_line(anchor_ln)
        exp_ms: Optional[float] = None
        if key == "mpss_baseband" and mpss_ms is not None:
            exp_ms = float(mpss_ms)
        elif key == "wifi_wcn7860" and dwifi_link_ms is not None:
            exp_ms = float(dwifi_link_ms)
        row = {
            "key": key,
            "name": name,
            "detected": detected,
            "phase": phase if detected else "absent",
            "first_line": first_ln,
            "ready_line": ready_ln,
            "launchd_rel_ms": rel_ms,
            "explicit_duration_ms": exp_ms,
            "detail": ready_excerpt or ("not seen in log" if not detected else ""),
        }
        subsystems.append(row)
        by_key[key] = row

    detected_count = sum(1 for s in subsystems if s["detected"])
    return {
        "subsystems_total": len(subsystems),
        "subsystems_detected": detected_count,
        "launchd_t0_line": t0_line,
        "launchd_span_ms": launchd_span_ms,
        "pmap_startup_ms": pmap_ms,
        "mpss_ready_ms": mpss_ms,
        "dwifi_waited_ms": dwifi_wait_ms,
        "dwifi_link_up_ms": dwifi_link_ms,
        "first_frame_flip_rel_ms": by_key["ddpu_display"]["launchd_rel_ms"],
        "wifi_link_rel_ms": by_key["wifi_wcn7860"]["launchd_rel_ms"],
        "bt_ready_rel_ms": by_key["bt_qcc2072"]["launchd_rel_ms"],
        "vktest_pass": vktest_pass,
        "redwood_metal": rm_info,
        "subsystems": subsystems,
    }


def _parse_int_kv_map(text: str) -> Dict[str, int]:
    """Extract `key=int` pairs from a single sysctl telemetry string (non-mutating)."""
    out: Dict[str, int] = {}
    for m in re.finditer(r"\b([A-Za-z0-9_]+)=(-?\d+)\b", text or ""):
        try:
            out[m.group(1)] = int(m.group(2), 10)
        except ValueError:
            pass
    return out


def parse_sysctls_text(raw: str) -> Dict[str, Any]:
    """Parse raw `sysctl hw.nx789j_*` / `sysctl -a` capture text (or JSON dict) into `runtime_telemetry`.

    Supports:
      - `hw.nx789j_*: value` and `hw.nx789j_* = value` lines (strips optional `hot.py` `[exit=N]` banners)
      - Optional metadata lines: `uptime_s: N`, `striping_dump_files: N`, `striping_dump_kb: N`, or `uptime` (`up X mins`)
      - JSON files containing `{"sysctls": {...}}` or flat `{"hw.nx789j_*": "..."}`
    """
    txt = (raw or "").strip()
    if not txt:
        return {"sysctls": {}, "source_format": "empty"}

    if txt.startswith("{"):
        try:
            obj = json.loads(txt)
            if isinstance(obj, dict):
                if isinstance(obj.get("sysctls"), dict):
                    res = dict(obj)
                    res["sysctls"] = dict(obj["sysctls"])
                    res.setdefault("source_format", "json_telemetry")
                    return res
                sysc = {str(k): v for k, v in obj.items() if str(k).startswith(("hw.", "kern.", "machdep.", "vm.", "net.", "vfs.", "debug.", "security."))}
                res = {"sysctls": sysc, "source_format": "json_sysctls"}
                for mk in ("uptime_s", "sensor_window_s", "accel_window_s", "striping_dump_files", "striping_dump_kb"):
                    if obj.get(mk) is not None:
                        res[mk] = obj[mk]
                return res
        except Exception:
            pass

    sysctls: Dict[str, str] = {}
    meta: Dict[str, Any] = {"sysctls": sysctls, "source_format": "sysctl_text"}
    striping_files_seen: List[str] = []

    for raw_ln in raw.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith("#") or re.match(r"^\[exit=-?\d+\]$", ln):
            continue
        m_meta = SYSCTL_META_KV_RE.match(ln)
        if m_meta:
            mk = m_meta.group(1).lower()
            mv = float(m_meta.group(2))
            meta[mk] = int(mv) if mk in ("striping_dump_files", "striping_dump_kb") else mv
            continue
        m_sc = SYSCTL_LINE_RE.match(ln)
        if m_sc:
            sysctls[m_sc.group(1).strip()] = m_sc.group(2).strip()
            continue
        for sd_hit in STRIPING_DUMP_FILE_RE.findall(ln):
            if sd_hit not in striping_files_seen:
                striping_files_seen.append(sd_hit)
        # Optional `uptime` line fallback (e.g., `19:55  up 32 mins, 1 user` or `up 1:05,`)
        if "uptime_s" not in meta and " up " in f" {ln} ":
            m_up_hm = re.search(r"\bup\s+(\d+):(\d{2})\b", ln)
            m_up_m = re.search(r"\bup\s+(\d+)\s+min", ln)
            m_up_s = re.search(r"\bup\s+(\d+)\s+sec", ln)
            if m_up_hm:
                meta["uptime_s"] = float(int(m_up_hm.group(1)) * 3600 + int(m_up_hm.group(2)) * 60)
            elif m_up_m:
                meta["uptime_s"] = float(int(m_up_m.group(1)) * 60)
            elif m_up_s:
                meta["uptime_s"] = float(int(m_up_s.group(1)))

    if striping_files_seen and "striping_dump_files" not in meta:
        meta["striping_dump_files"] = len(striping_files_seen)
        meta["striping_dump_sample_files"] = striping_files_seen[:5]
    return meta


def load_runtime_telemetry(
    accept_json_path: Optional[pathlib.Path] = None,
    sysctls_file_path: Optional[pathlib.Path] = None,
) -> Optional[Dict[str, Any]]:
    """Load and merge optional `--accept-json` and `--sysctls-file` into a unified read-only telemetry dict."""
    if accept_json_path is None and sysctls_file_path is None:
        return None
    merged: Dict[str, Any] = {"sysctls": {}}
    if accept_json_path is not None:
        acc_obj = json.loads(accept_json_path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(acc_obj, dict):
            merged.update(acc_obj)
            merged["sysctls"] = dict(acc_obj.get("sysctls") or {}) if isinstance(acc_obj.get("sysctls"), dict) else {}
    if sysctls_file_path is not None:
        raw_bytes = sysctls_file_path.read_bytes()
        # Preserve single-byte binary values (e.g., hw.nx789j_cam_ois: \x01) via latin-1 fallback when non-UTF8
        try:
            raw_txt = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raw_txt = raw_bytes.decode("latin-1")
        parsed = parse_sysctls_text(raw_txt)
        p_sysc = parsed.get("sysctls") if isinstance(parsed.get("sysctls"), dict) else {}
        merged["sysctls"].update(p_sysc)
        for mk, mv in parsed.items():
            if mk != "sysctls" and mv is not None:
                merged[mk] = mv
        merged["sysctls_file_loaded"] = sysctls_file_path.name
    return merged


def evaluate_runtime_anomaly_gates(
    log_text: str = "",
    *,
    runtime_telemetry: Optional[Dict[str, Any]] = None,
    launchd_failed_lookup_budget: int = DEFAULT_LAUNCHD_FAILED_LOOKUP_BUDGET,
    top_noise_prefix_budget: int = DEFAULT_TOP_NOISE_PREFIX_BUDGET,
    strict_gpu2_metal: bool = False,
) -> Dict[str, Any]:
    """Evaluate Wave 48 + Wave 49 real-silicon anomaly & telemetry CI gates across COM6 + sysctl/accept inputs."""
    rt = runtime_telemetry if isinstance(runtime_telemetry, dict) else {}
    sysctls = rt.get("sysctls") if isinstance(rt.get("sysctls"), dict) else {}
    checks_in = rt.get("checks") if isinstance(rt.get("checks"), dict) else {}

    # Gather combined text for optional sysctl / log scanning (without mutating inputs)
    text_blobs: List[str] = [log_text or ""]
    for sk in (
        "hw.nx789j_cpu_stats",
        "hw.nx789j_fan_stats",
        "hw.nx789j_chg_thermal",
        "hw.nx789j_gpu_stats",
        "hw.nx789j_sensor_stats",
    ):
        if sysctls.get(sk):
            text_blobs.append(str(sysctls[sk]))
    for cv in checks_in.values():
        if isinstance(cv, dict):
            for subk in ("out", "stdout", "logs", "striping_dump_list"):
                if cv.get(subk):
                    text_blobs.append(str(cv[subk]))
        elif isinstance(cv, str):
            text_blobs.append(cv)
    combined_blob = "\n".join(b for b in text_blobs if b)

    # --- Gate 1: StripingDump_OFE_*.txt disk leak ---
    sd_matches = STRIPING_DUMP_FILE_RE.findall(combined_blob)
    sd_unique = list(dict.fromkeys(sd_matches))
    sd_count = len(sd_unique)
    sd_kb: Optional[int] = None
    for m_sd in STRIPING_DUMP_STAT_RE.finditer(combined_blob):
        sd_count = max(sd_count, int(m_sd.group(1)))
        if m_sd.group(2):
            sd_kb = max(sd_kb or 0, int(m_sd.group(2)))
    if rt.get("striping_dump_files") is not None:
        sd_count = max(sd_count, int(rt["striping_dump_files"]))
    if rt.get("striping_dump_kb") is not None:
        sd_kb = max(sd_kb or 0, int(rt["striping_dump_kb"]))
    sd_leak = bool(sd_count > 0 or (sd_kb is not None and sd_kb > 0))
    sd_mb = round(float(sd_kb) / 1024.0, 2) if sd_kb is not None else None
    gate1 = {
        "file_count": sd_count,
        "total_kb": sd_kb,
        "total_mb": sd_mb,
        "sample_files": sd_unique[:5],
        "leak_detected": sd_leak,
        "status": "WARN" if sd_leak else "PASS",
        "code": "P1_CAMERA_STRIPING_DUMP_LEAK" if sd_leak else None,
        "detail": (
            f"StripingDump_OFE_*.txt leak detected: files={sd_count}"
            + (f" ({sd_kb} KB / {sd_mb:.1f} MiB)" if sd_kb is not None and sd_mb is not None else "")
            if sd_leak
            else "0 StripingDump_OFE_*.txt leaks"
        ),
    }

    # --- Gate 2: batt_dc vs batt_c phantom thermal discrepancy (> 3.0 C P1, battmgr_tempcap=35 aware) ---
    # Per real-silicon trace (#227): `batt_dc` is raw ADSP `qcom_battmgr` deci-C, whereas `hw.nx789j_fan_stats:batt_c`
    # may be intentionally clamped at `battmgr_tempcap=35` (or explicit `batt_cap=N`) to prevent iOS thermalmonitord
    # black-screen dimming. Uncapped sources (`hw.nx789j_chg_thermal`, `hw.nx789j_usbc_stats`) report raw C directly.
    batt_dc_val: Optional[int] = int(rt["batt_dc"]) if rt.get("batt_dc") is not None else None
    batt_c_val: Optional[float] = float(rt["batt_c"]) if rt.get("batt_c") is not None else None
    batt_cap_val: Optional[int] = int(rt["batt_cap"]) if rt.get("batt_cap") is not None else None
    batt_c_source = "explicit" if batt_c_val is not None else None
    cpu_str = str(sysctls.get("hw.nx789j_cpu_stats") or combined_blob)
    if batt_dc_val is None:
        m_bdc = BATT_DC_RE.search(cpu_str)
        if m_bdc:
            v = int(m_bdc.group(1))
            if -500 < v < 1200:
                batt_dc_val = v
    if batt_cap_val is None:
        m_bcap = BATT_CAP_RE.search(cpu_str)
        if m_bcap:
            batt_cap_val = int(m_bcap.group(1))
    if batt_c_val is None:
        for src_name, src_txt in (
            ("chg_thermal", sysctls.get("hw.nx789j_chg_thermal")),
            ("usbc_stats", sysctls.get("hw.nx789j_usbc_stats")),
            ("fan_stats", sysctls.get("hw.nx789j_fan_stats")),
            ("log", combined_blob),
        ):
            if not src_txt:
                continue
            m_bc = BATT_C_RE.search(str(src_txt))
            if m_bc:
                fv = float(m_bc.group(1))
                if -50.0 < fv < 120.0:
                    batt_c_val = fv
                    batt_c_source = src_name
                    break
    batt_dc_c = round(batt_dc_val / 10.0, 2) if batt_dc_val is not None else None
    batt_delta_c: Optional[float] = None
    batt_signed_c: Optional[float] = None
    batt_tempcap_clamped = False
    batt_alert = False
    cap_c = float(batt_cap_val) if (batt_cap_val is not None and 25 <= batt_cap_val <= 50) else BATT_TEMPCAP_DEFAULT_C
    if batt_dc_c is not None and batt_c_val is not None and batt_dc_val is not None:
        batt_signed_c = round(batt_dc_c - batt_c_val, 2)
        batt_delta_c = round(abs(batt_signed_c), 2)
        is_uncapped_raw_src = batt_c_source in ("chg_thermal", "usbc_stats")
        if batt_dc_val > BATT_DC_RUNAWAY_MAX:
            batt_alert = True
        elif is_uncapped_raw_src:
            batt_alert = bool(batt_delta_c > BATT_TEMP_DISCREPANCY_MAX_C)
        else:
            # Capped iOS thermal source (`fan_stats` / `battmgr_tempcap=35` / explicit `batt_cap`)
            if abs(batt_c_val - cap_c) < 0.05 and int(round(cap_c * 10.0)) <= batt_dc_val <= BATT_TEMPCAP_RAW_MAX_DC:
                batt_tempcap_clamped = True
                batt_alert = False
            elif (batt_c_val < cap_c and batt_delta_c > BATT_TEMP_DISCREPANCY_MAX_C) or (batt_dc_val < int(round(batt_c_val * 10.0)) - 30) or (batt_delta_c > BATT_TEMP_DISCREPANCY_MAX_C):
                batt_alert = True
    if batt_delta_c is not None and batt_dc_c is not None and batt_c_val is not None and batt_signed_c is not None:
        if batt_tempcap_clamped:
            g2_det = (
                f"battmgr_tempcap={cap_c:.0f}C clamped (raw batt_dc={batt_dc_val}={batt_dc_c:.1f}C vs capped batt_c={batt_c_val:.1f}C, expected anti-blackscreen clamp)"
            )
        else:
            g2_det = (
                f"batt_dc={batt_dc_val} ({batt_dc_c:.1f}C) vs batt_c={batt_c_val:.1f}C [{batt_c_source}] "
                f"delta={batt_signed_c:+.1f}C (|delta|={batt_delta_c:.1f}C {'>' if batt_alert else '<='} {BATT_TEMP_DISCREPANCY_MAX_C:.1f}C)"
            )
    else:
        g2_det = "batt_dc/batt_c pair not present"
    gate2 = {
        "batt_dc": batt_dc_val,
        "batt_dc_c": batt_dc_c,
        "batt_c": batt_c_val,
        "batt_c_source": batt_c_source,
        "batt_cap": batt_cap_val,
        "tempcap_clamped": batt_tempcap_clamped,
        "delta_c": batt_delta_c,
        "effective_delta_c": 0.0 if batt_tempcap_clamped else batt_delta_c,
        "signed_delta_c": batt_signed_c,
        "threshold_c": BATT_TEMP_DISCREPANCY_MAX_C,
        "status": ("WARN" if batt_alert else "PASS") if batt_delta_c is not None else "N/A",
        "code": "P1_BATT_TEMP_DISCREPANCY" if batt_alert else None,
        "detail": g2_det,
    }

    # --- Gate 3: GPU pre_wakes ratio (> 20% WARN / > 25% FAIL) ---
    gpu_blob = str(sysctls.get("hw.nx789j_gpu_stats") or combined_blob)
    pre_wakes_v: Optional[int] = int(rt["pre_wakes"]) if rt.get("pre_wakes") is not None else None
    submits_tot_v: Optional[int] = int(rt["submits_total"]) if rt.get("submits_total") is not None else None
    if pre_wakes_v is None:
        m_pw = GPU_PRE_WAKES_RE.search(gpu_blob)
        if m_pw:
            pre_wakes_v = int(m_pw.group(1))
    if submits_tot_v is None:
        m_r0 = GPU_SUBMITS_R0_RE.search(gpu_blob)
        m_r1 = GPU_SUBMITS_R1_RE.search(gpu_blob)
        if m_r0 or m_r1:
            submits_tot_v = (int(m_r0.group(1)) if m_r0 else 0) + (int(m_r1.group(1)) if m_r1 else 0)
        else:
            m_nc = GPU_NC_SUB_RE.search(gpu_blob)
            if m_nc:
                submits_tot_v = int(m_nc.group(1))
    pw_pct: Optional[float] = None
    pw_status = "N/A"
    pw_code: Optional[str] = None
    if pre_wakes_v is not None and submits_tot_v is not None and submits_tot_v > 0:
        pw_pct = round(100.0 * float(pre_wakes_v) / float(submits_tot_v), 2)
        if pw_pct > GPU_PRE_WAKES_FAIL_PCT:
            pw_status = "FAIL"
            pw_code = "GPU_PRE_WAKES_RATIO_FAIL"
        elif pw_pct > GPU_PRE_WAKES_WARN_PCT:
            pw_status = "WARN"
            pw_code = "P1_GPU_PRE_WAKES_RATIO_WARN"
        else:
            pw_status = "PASS"
    gate3 = {
        "pre_wakes": pre_wakes_v,
        "submits_total": submits_tot_v,
        "pre_wakes_pct": pw_pct,
        "warn_pct": GPU_PRE_WAKES_WARN_PCT,
        "fail_pct": GPU_PRE_WAKES_FAIL_PCT,
        "status": pw_status,
        "code": pw_code,
        "detail": (
            f"pre_wakes={pre_wakes_v}/{submits_tot_v} ({pw_pct:.2f}%, warn>{GPU_PRE_WAKES_WARN_PCT:.0f}% fail>{GPU_PRE_WAKES_FAIL_PCT:.0f}%)"
            if pw_pct is not None
            else "gpu pre_wakes telemetry not present"
        ),
    }

    # --- Gate 4: Stationary accel indication rate (> 50 Hz @ hz=20) ---
    sens_blob = str(sysctls.get("hw.nx789j_sensor_stats") or combined_blob)
    sens_hz: Optional[int] = int(rt["sensor_hz"]) if rt.get("sensor_hz") is not None else None
    accel_cnt: Optional[int] = int(rt["accel_count"]) if rt.get("accel_count") is not None else None
    accel_win_s: Optional[float] = float(rt["accel_window_s"]) if rt.get("accel_window_s") is not None else None
    accel_rate_hz: Optional[float] = float(rt["accel_rate_hz"]) if rt.get("accel_rate_hz") is not None else None
    if sens_hz is None:
        m_shz = SENSOR_HZ_RE.search(sens_blob)
        if m_shz and ("accel:" in sens_blob or "suids=" in sens_blob or "accel_rate_hz=" in sens_blob or "accel_hz=" in sens_blob):
            sens_hz = int(m_shz.group(1))
    if accel_cnt is None:
        m_ac = SENSOR_ACCEL_C_RE.search(sens_blob)
        if m_ac:
            accel_cnt = int(m_ac.group(1))
    if accel_rate_hz is None:
        m_ar = SENSOR_ACCEL_RATE_RE.search(sens_blob)
        if m_ar:
            accel_rate_hz = float(m_ar.group(1))
    if accel_win_s is None:
        for wk in ("uptime_s", "sensor_window_s", "duration_s"):
            if rt.get(wk) is not None and float(rt[wk]) > 0:
                accel_win_s = float(rt[wk])
                break
        if accel_win_s is None:
            m_ws = SENSOR_WINDOW_S_RE.search(sens_blob)
            if m_ws and float(m_ws.group(1)) > 0:
                accel_win_s = float(m_ws.group(1))
    if accel_rate_hz is None and accel_cnt is not None and accel_win_s is not None and accel_win_s > 0:
        accel_rate_hz = round(float(accel_cnt) / float(accel_win_s), 2)
    rerr_cnt: Optional[int] = None
    rerr_detail: Optional[str] = None
    m_re = SENSOR_RERR_RE.search(sens_blob)
    if m_re and ("rpc=" in sens_blob or "suids=" in sens_blob):
        rerr_cnt = int(m_re.group(1))
        rerr_detail = m_re.group(2)
    accel_limit_hz = SENSOR_ACCEL_RATE_MAX_HZ if (sens_hz is None or sens_hz <= SENSOR_ACCEL_TARGET_HZ_REF) else max(SENSOR_ACCEL_RATE_MAX_HZ, float(sens_hz) * 2.5)
    accel_alert = bool(accel_rate_hz is not None and accel_rate_hz > accel_limit_hz)
    gate4 = {
        "hz": sens_hz,
        "accel_count": accel_cnt,
        "window_s": accel_win_s,
        "accel_rate_hz": accel_rate_hz,
        "max_hz": accel_limit_hz,
        "rerr": rerr_cnt,
        "rerr_detail": rerr_detail,
        "status": ("WARN" if accel_alert else "PASS") if accel_rate_hz is not None else "N/A",
        "code": "P1_SENSOR_ACCEL_RATE_ANOMALY" if accel_alert else None,
        "detail": (
            f"accel_rate={accel_rate_hz:.2f}Hz @ hz={sens_hz if sens_hz is not None else '?'} (limit<={accel_limit_hz:.1f}Hz"
            + (f", c={accel_cnt}/{accel_win_s:.0f}s" if accel_cnt is not None and accel_win_s is not None else "")
            + ")"
            if accel_rate_hz is not None
            else "stationary accel rate telemetry not present"
        ),
    }

    # --- Gate 5: COM6 Top Noise Prefixes & launchd failed lookup / activation budget ---
    pfx_counts: "collections.Counter[str]" = collections.Counter()
    fl_counts: "collections.Counter[str]" = collections.Counter()
    fa_counts: "collections.Counter[str]" = collections.Counter()
    boot_err_total = 0
    for ln in (log_text or "").splitlines():
        has_launchd = ("com.apple.xpc.launchd|" in ln)
        if "failed lookup:" in ln:
            fl_hits = LAUNCHD_FAILED_LOOKUP_RE.findall(ln)
            for svc in (fl_hits if fl_hits else ["unknown"]):
                fl_counts[svc] += 1
        if "failed activation:" in ln:
            fa_hits = LAUNCHD_FAILED_ACT_RE.findall(ln)
            for svc in (fa_hits if fa_hits else ["unknown"]):
                fa_counts[svc] += 1
        if "Failed to bootstrap path:" in ln:
            boot_err_total += len(LAUNCHD_BOOTSTRAP_ERR_RE.findall(ln)) or 1
        if has_launchd:
            continue
        m_p = COM6_PREFIX_RE.match(ln)
        if m_p:
            tok = (m_p.group(1) or m_p.group(2) or "").strip()
            if tok and not tok.startswith("0x") and not tok.isdigit():
                pfx_counts[tok] += 1

    top_prefixes = [{"prefix": k, "lines": int(v)} for k, v in pfx_counts.most_common(15)]
    top_pfx_name = top_prefixes[0]["prefix"] if top_prefixes else None
    top_pfx_lines = top_prefixes[0]["lines"] if top_prefixes else 0
    fl_total = int(sum(fl_counts.values()))
    fa_total = int(sum(fa_counts.values()))
    top_pfx_over = bool(top_noise_prefix_budget > 0 and top_pfx_lines > top_noise_prefix_budget)
    fl_over = bool(launchd_failed_lookup_budget > 0 and fl_total > launchd_failed_lookup_budget)
    g5_codes: List[str] = []
    if top_pfx_over:
        g5_codes.append("P1_COM6_TOP_NOISE_BUDGET")
    if fl_over:
        g5_codes.append("P1_LAUNCHD_FAILED_LOOKUP_BUDGET")
    gate5 = {
        "top_prefixes": top_prefixes,
        "top_prefix_name": top_pfx_name,
        "top_prefix_lines": top_pfx_lines,
        "top_prefix_budget": int(top_noise_prefix_budget),
        "top_prefix_over_budget": top_pfx_over,
        "mobileassetd_lines": int(pfx_counts.get("mobileassetd", 0)),
        "redwood26_lines": int(pfx_counts.get("redwood26", 0)),
        "minisandbox_lines": int(pfx_counts.get("minisandbox", 0)),
        "adsp_lines": int(pfx_counts.get("adsp", 0)),
        "vktest_lines": int(pfx_counts.get("VKTEST", 0)),
        "umd_init_lines": int(pfx_counts.get("UMD_INIT", 0)),
        "launchd_failed_lookup_total": fl_total,
        "launchd_failed_lookup_unique": len(fl_counts),
        "launchd_failed_lookup_top": [{"service": k, "count": int(v)} for k, v in fl_counts.most_common(12)],
        "launchd_failed_lookup_budget": int(launchd_failed_lookup_budget),
        "launchd_failed_lookup_over_budget": fl_over,
        "launchd_failed_activation_total": fa_total,
        "launchd_failed_activation_top": [{"service": k, "count": int(v)} for k, v in fa_counts.most_common(10)],
        "launchd_bootstrap_errors_total": boot_err_total,
        "status": "WARN" if g5_codes else "PASS",
        "codes": g5_codes,
        "detail": (
            f"top_prefix={top_pfx_name or '-'}({top_pfx_lines}/{top_noise_prefix_budget}), "
            f"failed_lookup={fl_total}/{launchd_failed_lookup_budget} (unique={len(fl_counts)}), "
            f"failed_activation={fa_total}, bootstrap_err={boot_err_total}"
        ),
    }

    # --- Wave 49 Gate 6: Camera OIS 5-state (`ois_st`) & VCM sync (`vcm_sync==1`) ---
    cam_blob = str(sysctls.get("hw.nx789j_cam_stats") or "")
    if not cam_blob:
        cam_chk = checks_in.get("camera_stock_so_ois")
        if isinstance(cam_chk, dict):
            for ck in ("cam_stats_active", "cam_stats_after", "cam_stats"):
                if cam_chk.get(ck):
                    cam_blob = str(cam_chk[ck])
                    break
    if not cam_blob and ("ois_st=" in (log_text or "") or "vcm_sync=" in (log_text or "")):
        cam_blob = log_text or ""

    m_ost = CAM_OIS_ST_RE.search(cam_blob)
    m_vs = CAM_VCM_SYNC_RE.search(cam_blob)
    m_op = CAM_OIS_PROBE_RE.search(cam_blob)
    m_lo = CAM_LIVE_ON_RE.search(cam_blob)
    m_om6 = CAM_OIS_MODE_RE.search(cam_blob)
    m_oe6 = CAM_OIS_ERR_RE.search(cam_blob)
    m_of6 = CAM_OIS_FAULT_VAL_RE.search(cam_blob)
    cam_w49_present = bool(m_ost or m_vs or m_op)
    ois_st_val = m_ost.group(1) if m_ost else None
    vcm_sync_val = int(m_vs.group(1)) if m_vs else None
    ois_probe_val = int(m_op.group(1)) if m_op else None
    cam_live_on_val = int(m_lo.group(1)) if m_lo else None
    cam_ois_mode_val = int(m_om6.group(1)) if m_om6 else None
    cam_ois_err_val = int(m_oe6.group(1)) if m_oe6 else 0
    cam_ois_fault_val = int(m_of6.group(1)) if m_of6 else 0

    g6_status = "N/A"
    g6_code: Optional[str] = None
    g6_det = "hw.nx789j_cam_stats vcm_sync/ois_st not present"
    if cam_w49_present:
        bad_reasons: List[str] = []
        if ois_st_val is not None and ois_st_val not in VALID_CAM_OIS_STATES:
            bad_reasons.append(f"invalid ois_st={ois_st_val}")
        if ois_st_val == "fault" or cam_ois_fault_val > 0 or cam_ois_err_val > 0:
            bad_reasons.append(f"ois_st={ois_st_val} ois_err={cam_ois_err_val} ois_fault={cam_ois_fault_val}")
        is_active_ois = (ois_st_val == "active") or (cam_live_on_val == 1 and (cam_ois_mode_val or 0) > 0)
        if is_active_ois and vcm_sync_val is not None and vcm_sync_val != 1:
            bad_reasons.append(f"active OIS with vcm_sync={vcm_sync_val} (need 1)")
        if bad_reasons:
            g6_status = "WARN"
            g6_code = "P1_CAMERA_OIS_VCM_SYNC"
            g6_det = "; ".join(bad_reasons)
        else:
            g6_status = "PASS"
            g6_det = (
                f"ois_st={ois_st_val or '-'} ois_probe={ois_probe_val} vcm_sync={vcm_sync_val} "
                f"ois_mode={cam_ois_mode_val} live_on={cam_live_on_val} ois_err={cam_ois_err_val} ois_fault={cam_ois_fault_val}"
            )
    gate6 = {
        "present": cam_w49_present,
        "ois_probe": ois_probe_val,
        "ois_st": ois_st_val,
        "vcm_sync": vcm_sync_val,
        "live_on": cam_live_on_val,
        "ois_mode": cam_ois_mode_val,
        "ois_err": cam_ois_err_val if cam_w49_present else None,
        "ois_fault": cam_ois_fault_val if cam_w49_present else None,
        "status": g6_status,
        "code": g6_code,
        "detail": g6_det,
    }

    # --- Wave 49 Gate 7: Iris VPU v3.5 (`hw.nx789j_iris_stats` faults==0 / hangs==0 / smmu_tlb_fails==0) ---
    iris_blob = str(sysctls.get("hw.nx789j_iris_stats") or "")
    iris_kv = _parse_int_kv_map(iris_blob) if iris_blob else {}
    iris_present = bool(iris_blob and ("faults" in iris_kv or "fw" in iris_kv))
    g7_status = "N/A"
    g7_code: Optional[str] = None
    g7_det = "hw.nx789j_iris_stats not present"
    if iris_present:
        ir_faults = iris_kv.get("faults", 0)
        ir_hangs = iris_kv.get("hangs", 0)
        ir_timeouts = iris_kv.get("timeouts", 0)
        ir_oob = iris_kv.get("oob_drops", 0)
        ir_corrupt = iris_kv.get("corrupt_frames", 0)
        ir_tlb_fail = iris_kv.get("smmu_tlb_fails", 0)
        ir_msgq = iris_kv.get("msgq_drops", 0)
        if ir_faults > 0 or ir_hangs > 0 or ir_tlb_fail > 0:
            g7_status = "FAIL"
            g7_code = "IRIS_VPU_HW_FAULT"
        elif ir_timeouts > 0 or ir_oob > 0 or ir_corrupt > 0 or ir_msgq > 0:
            g7_status = "WARN"
            g7_code = "P1_IRIS_VPU_ERR"
        else:
            g7_status = "PASS"
        g7_det = (
            f"fw={iris_kv.get('fw')} hw={iris_kv.get('hw')} faults={ir_faults} hangs={ir_hangs} "
            f"timeouts={ir_timeouts} oob_drops={ir_oob} smmu_tlb_fails={ir_tlb_fail} "
            f"p010_sess={iris_kv.get('p010_sess', 0)} p010_enc={iris_kv.get('p010_enc', 0)} p010_dec={iris_kv.get('p010_dec', 0)}"
        )
    gate7 = {
        "present": iris_present,
        "fw": iris_kv.get("fw"),
        "hw": iris_kv.get("hw"),
        "faults": iris_kv.get("faults"),
        "hangs": iris_kv.get("hangs"),
        "timeouts": iris_kv.get("timeouts"),
        "oob_drops": iris_kv.get("oob_drops"),
        "corrupt_frames": iris_kv.get("corrupt_frames"),
        "smmu_tlb_fails": iris_kv.get("smmu_tlb_fails"),
        "msgq_drops": iris_kv.get("msgq_drops"),
        "p010_sess": iris_kv.get("p010_sess"),
        "p010_enc": iris_kv.get("p010_enc"),
        "p010_dec": iris_kv.get("p010_dec"),
        "enc_frames": iris_kv.get("enc_frames"),
        "dec_frames": iris_kv.get("dec_frames"),
        "status": g7_status,
        "code": g7_code,
        "detail": g7_det,
    }

    # --- Wave 49 Gate 8: MiniMAC / MiniSandbox (`hw.nx789j_minimac_stats` img4_cons_deny & sb_err==0) ---
    mm_blob = str(sysctls.get("hw.nx789j_minimac_stats") or "")
    mm_kv = _parse_int_kv_map(mm_blob) if mm_blob else {}
    mm_present = bool(mm_blob and ("img4_cons_deny" in mm_kv or "sb_ext" in mm_kv))
    ma_img4_lines = sum(1 for ln in (log_text or "").splitlines() if MOBILEASSETD_IMG4_LINE_RE.search(ln))
    sb_ok_pair: Optional[List[int]] = None
    m_sbok = re.search(r"\bsb_ok=(\d+)/(\d+)\b", mm_blob)
    if m_sbok:
        sb_ok_pair = [int(m_sbok.group(1)), int(m_sbok.group(2))]
    g8_status = "N/A"
    g8_code: Optional[str] = None
    g8_det = "hw.nx789j_minimac_stats not present"
    if mm_present:
        img4_deny = mm_kv.get("img4_cons_deny", 0)
        sb_err = mm_kv.get("sb_err", 0)
        priv_deny = mm_kv.get("priv_deny", 0)
        if sb_err > 0:
            g8_status = "WARN"
            g8_code = "P1_MINIMAC_SB_ERR"
            g8_det = f"sb_err={sb_err} (>0) img4_cons_deny={img4_deny} priv_deny={priv_deny} mobileassetd_img4_lines={ma_img4_lines}"
        elif img4_deny == 0 and ma_img4_lines >= MINIMAC_MOBILEASSETD_FLOOD_THRESHOLD:
            g8_status = "WARN"
            g8_code = "P1_MINIMAC_IMG4_CONS_DENY_INACTIVE"
            g8_det = (
                f"img4_cons_deny=0 while mobileassetd AppleImage4 COM6 lines={ma_img4_lines} "
                f"(>={MINIMAC_MOBILEASSETD_FLOOD_THRESHOLD}; console flood unmitigated)"
            )
        else:
            g8_status = "PASS"
            g8_det = (
                f"sb_ext={mm_kv.get('sb_ext')} img4_cons_deny={img4_deny} sb_ok={sb_ok_pair} "
                f"sb_err={sb_err} priv_deny={priv_deny} mobileassetd_img4_lines={ma_img4_lines}"
            )
    gate8 = {
        "present": mm_present,
        "sb_ext": mm_kv.get("sb_ext"),
        "log": mm_kv.get("log"),
        "img4_cons_deny": mm_kv.get("img4_cons_deny"),
        "sb_ok": sb_ok_pair,
        "sb_err": mm_kv.get("sb_err"),
        "priv_deny": mm_kv.get("priv_deny"),
        "mobileassetd_img4_lines": ma_img4_lines,
        "status": g8_status,
        "code": g8_code,
        "detail": g8_det,
    }

    # --- Wave 49 Gate 9: USB-C DWC3 CDC/NCM/MTP (`hw.nx789j_usb_stats` tx_err==0 / rx_err==0 / rx_ovf==0) ---
    usb_blob = str(sysctls.get("hw.nx789j_usb_stats") or "")
    usb_kv = _parse_int_kv_map(usb_blob) if usb_blob else {}
    usb_present = bool(usb_blob and ("tx_err" in usb_kv or "com7_rdy" in usb_kv))
    g9_status = "N/A"
    g9_code: Optional[str] = None
    g9_det = "hw.nx789j_usb_stats not present"
    if usb_present:
        u_tx_err = usb_kv.get("tx_err", 0)
        u_rx_err = usb_kv.get("rx_err", 0)
        u_rx_ovf = usb_kv.get("rx_ovf", 0)
        if u_tx_err > 0 or u_rx_err > 0 or u_rx_ovf > 0:
            g9_status = "WARN"
            g9_code = "P1_USB_CDC_TX_ERR"
            g9_det = f"tx_err={u_tx_err} rx_err={u_rx_err} rx_ovf={u_rx_ovf} (need all 0) com7_rdy={usb_kv.get('com7_rdy')} ncm_up={usb_kv.get('ncm_up')}"
        else:
            g9_status = "PASS"
            g9_det = (
                f"tx_err=0 rx_err=0 rx_ovf=0 com7_rdy={usb_kv.get('com7_rdy')} "
                f"tx_bytes={usb_kv.get('tx_bytes')} rx_bytes={usb_kv.get('rx_bytes')} ncm_up={usb_kv.get('ncm_up')} mtp_act={usb_kv.get('mtp_act')}"
            )
    gate9 = {
        "present": usb_present,
        "tx_err": usb_kv.get("tx_err"),
        "rx_err": usb_kv.get("rx_err"),
        "rx_ovf": usb_kv.get("rx_ovf"),
        "com7_rdy": usb_kv.get("com7_rdy"),
        "tx_bytes": usb_kv.get("tx_bytes"),
        "rx_bytes": usb_kv.get("rx_bytes"),
        "ncm_up": usb_kv.get("ncm_up"),
        "mtp_act": usb_kv.get("mtp_act"),
        "status": g9_status,
        "code": g9_code,
        "detail": g9_det,
    }

    # --- Wave 49 Gate 10: `gpu2-metal` Fatal Error COM6 Detection ---
    g2_events_map: "OrderedDict[Tuple[str, str], Dict[str, Any]]" = OrderedDict()
    g2_total = 0
    g2_known_ci = 0
    g2_unexpected = 0
    for lno, ln in enumerate((log_text or "").splitlines(), 1):
        if "gpu2-metal" not in ln:
            continue
        m_g2 = GPU2_METAL_FATAL_RE.search(ln)
        if not m_g2:
            continue
        g2_total += 1
        proc_pid = m_g2.group(1).strip()
        proc_name = proc_pid.split()[0] if proc_pid else "unknown"
        pid_val = int(proc_pid.split()[1]) if len(proc_pid.split()) >= 2 and proc_pid.split()[1].isdigit() else None
        msg_clean = _redact_pii_excerpt(m_g2.group(2).strip(), 160)
        is_known_ci = bool(KNOWN_GPU2_METAL_CIKERNEL_RE.search(ln))
        if is_known_ci:
            g2_known_ci += 1
        else:
            g2_unexpected += 1
        ekey = (proc_name, msg_clean)
        row = g2_events_map.get(ekey)
        if row is None:
            g2_events_map[ekey] = {
                "process": proc_name,
                "pid": pid_val,
                "message": msg_clean,
                "known_ci_header_bug": is_known_ci,
                "count": 1,
                "first_line": lno,
                "lines": [lno],
            }
        else:
            row["count"] += 1
            if len(row["lines"]) < 10:
                row["lines"].append(lno)

    g2_events = list(g2_events_map.values())
    g2_alert = bool(g2_unexpected > 0 or (strict_gpu2_metal and g2_total > 0))
    if g2_alert:
        g10_status = "WARN"
        g10_code: Optional[str] = "P1_GPU2_METAL_FATAL_ERROR"
        first_e = g2_events[0]
        g10_det = (
            f"gpu2-metal fatal errors={g2_total} (unexpected={g2_unexpected}, known_ci_header={g2_known_ci}) "
            f"first={first_e['process']}@L{first_e['first_line']}: {first_e['message'][:96]}"
        )
    elif g2_known_ci > 0:
        g10_status = "WARN_KNOWN"
        g10_code = "KNOWN_GPU2_METAL_CIKERNEL_HEADER"
        first_e = g2_events[0]
        g10_det = (
            f"gpu2-metal known CIKernelMetalLib.h fatal error={g2_known_ci} (unexpected=0) "
            f"{first_e['process']}@L{first_e['first_line']} (pass --strict-gpu2-metal to block)"
        )
    else:
        g10_status = "PASS"
        g10_code = None
        g10_det = "0 gpu2-metal fatal errors"
    gate10 = {
        "total_fatal": g2_total,
        "known_ci_header_fatal": g2_known_ci,
        "unexpected_fatal": g2_unexpected,
        "strict_gpu2_metal": bool(strict_gpu2_metal),
        "events": g2_events,
        "alert": g2_alert,
        "status": g10_status,
        "code": g10_code,
        "detail": g10_det,
    }

    return {
        "striping_dump_leak": gate1,
        "batt_temp_discrepancy": gate2,
        "gpu_pre_wakes": gate3,
        "sensor_accel_rate": gate4,
        "com6_noise_and_launchd_budget": gate5,
        "cam_ois_vcm_sync": gate6,
        "iris_vpu_stats": gate7,
        "minimac_img4_policy": gate8,
        "usb_cdc_stats": gate9,
        "gpu2_metal_fatal": gate10,
    }


def analyze_com6_text(
    log_text: str,
    *,
    source: str = "<memory>",
    strict_p1: bool = False,
    strict_gpu2_metal: bool = False,
    usb_loss_warn_threshold: int = 0,
    cam_ois_sysctl: Optional[Any] = None,
    runtime_telemetry: Optional[Dict[str, Any]] = None,
    launchd_failed_lookup_budget: int = DEFAULT_LAUNCHD_FAILED_LOOKUP_BUDGET,
    top_noise_prefix_budget: int = DEFAULT_TOP_NOISE_PREFIX_BUDGET,
) -> Dict[str, Any]:
    """Audit a raw COM6 serial boot log for P0 crashes/panics, P1 subsystem alerts & boot confirmations."""
    lines = log_text.splitlines()

    # --- P0 accumulators ---
    panic_sigs: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
    panic_total = 0
    quiesce_panic_hint = False
    critical_reboots: List[Dict[str, Any]] = []
    useraborts: List[Dict[str, Any]] = []
    hakios_crashes: List[Dict[str, Any]] = []
    fatal_signals: List[Dict[str, Any]] = []
    fatal_proc_counts: Dict[str, Dict[str, int]] = {}

    # --- P1 accumulators ---
    bt_nonzero_exits: List[Dict[str, Any]] = []
    acm_aks_map: "OrderedDict[Tuple[str, str, str], Dict[str, Any]]" = OrderedDict()
    usb_loss_events = 0
    usb_max_overflow = 0
    usb_max_contention = 0
    usb_max_transport = 0
    usb_first_line: Optional[int] = None
    usb_last_line: Optional[int] = None
    bb_wms_map: "OrderedDict[Tuple[int, str, str], Dict[str, Any]]" = OrderedDict()
    bb_wms_total = 0
    bb_ssr_events: List[Dict[str, Any]] = []
    cam_stock_init_rc_bad: List[Dict[str, Any]] = []
    cam_ois_zero_lines: List[int] = []
    cam_ois_modes_seen: List[int] = []
    cam_ois_sysctl_seen: List[int] = []
    cam_ois_switches: List[Dict[str, Any]] = []
    cam_ois_faults: List[Dict[str, Any]] = []
    cam_live_frames_max = 0
    udc_events = 0
    udc_ok_events = 0
    udc_jetsam_rejects: List[Dict[str, Any]] = []
    udc_stock_so_bypass = 0
    udc_other_errors: List[Dict[str, Any]] = []
    udc_max_rss_kb = 0
    udc_max_svm_live_kb = 0
    eff_errors: List[Dict[str, Any]] = []

    # --- Boot confirmations ---
    boot_conf: Dict[str, Any] = {
        "effaceable_started": False,
        "effaceable_crypto_pass": None,
        "effaceable_line": None,
        "effaceable_detail": None,
        "gpu_ring_nc_ok": False,
        "gpu_ring_nc_line": None,
        "gpu_ring_nc_detail": None,
        "gpu_splash_zc_pass": None,
        "psci_init_seen": False,
        "psci_ldr_osi": None,
        "psci_runtime_osi": None,
        "psci_max_cl5": None,
        "psci_err": None,
        "psci_line": None,
        "dcam_ready": False,
        "dcam_ois_hw": None,
        "cam_ois_sysctl_value": None,
        "cam3ad_spawned": False,
        "mpss_ready_ms": None,
        "zero_lun5_writes": False,
        "baseband_services": None,
        "wifi_pcie_aspm_l1ss": False,
        "wifi_dma_peak_kib": None,
        "redwood_metal": None,
        "redwood_metal_label": None,
        "redwood_metal_gpu29": False,
        "redwood_metal_gpu30": False,
    }

    for idx, raw_line in enumerate(lines, 1):
        # Fast-path P0 checks
        m_pan = PANIC_RE.search(raw_line)
        if m_pan:
            panic_total += 1
            hdr = m_pan.group(1).strip()
            msg = _redact_pii_excerpt(m_pan.group(2).strip(), 160)
            sig_key = f"panic({hdr}): {msg}"
            # Scan next up to 60 lines for Panicked task, backtrace LRs, or quiesce symbol context
            bt_lrs: List[str] = []
            pan_task = None
            quiesce_ctx = ("quiesce" in raw_line.lower() or "ufshc_v24_on_quiesce" in raw_line.lower())
            look_end = min(len(lines), idx + 60)
            for j in range(idx, look_end):
                nl = lines[j]
                if j > idx and PANIC_RE.search(nl):
                    break
                if "ufshc_v24_on_quiesce" in nl or "quiesce" in nl.lower():
                    quiesce_ctx = True
                if pan_task is None:
                    mt = PANIC_TASK_RE.search(nl)
                    if mt:
                        pan_task = f"pid {mt.group(1)}: {mt.group(2).strip()}"
                mlr = PANIC_LR_RE.search(nl)
                if mlr and len(bt_lrs) < 6:
                    bt_lrs.append(mlr.group(1))
            if quiesce_ctx:
                quiesce_panic_hint = True
            entry = panic_sigs.get(sig_key)
            if entry is None:
                panic_sigs[sig_key] = {
                    "header": hdr,
                    "message": msg,
                    "count": 1,
                    "first_line": idx,
                    "last_line": idx,
                    "panicked_task": pan_task,
                    "backtrace_lrs": bt_lrs,
                    "quiesce_related": quiesce_ctx,
                }
            else:
                entry["count"] += 1
                entry["last_line"] = idx
                if quiesce_ctx:
                    entry["quiesce_related"] = True
                if pan_task and not entry.get("panicked_task"):
                    entry["panicked_task"] = pan_task
                if bt_lrs and not entry.get("backtrace_lrs"):
                    entry["backtrace_lrs"] = bt_lrs
            continue

        if "ufshc_v24_on_quiesce" in raw_line and panic_total > 0:
            quiesce_panic_hint = True

        m_reb = CRITICAL_REBOOT_RE.search(raw_line)
        if m_reb:
            proc = (m_reb.group(1) or "").strip() or "unknown"
            critical_reboots.append({
                "line": idx,
                "process": proc,
                "excerpt": _redact_pii_excerpt(raw_line),
            })

        m_ua = USERABORT_RE.search(raw_line)
        if m_ua:
            useraborts.append({
                "line": idx,
                "process": m_ua.group(1),
                "pid": int(m_ua.group(2)),
                "slide": m_ua.group(3),
                "excerpt": _redact_pii_excerpt(raw_line),
            })

        m_hc = HAKIOS_CRASH_RE.search(raw_line)
        if m_hc:
            hakios_crashes.append({
                "line": idx,
                "process": m_hc.group(1),
                "pid": int(m_hc.group(2)),
                "signal": int(m_hc.group(3)),
                "pc": m_hc.group(4),
                "lr": m_hc.group(5),
                "excerpt": _redact_pii_excerpt(raw_line),
            })

        m_fs = FATAL_SIG_LAUNCHD_RE.search(raw_line)
        if m_fs:
            proc = m_fs.group(1)
            pid = int(m_fs.group(2))
            sig = m_fs.group(3)
            ran_ms = int(m_fs.group(4)) if m_fs.group(4) else None
            fatal_signals.append({
                "line": idx,
                "process": proc,
                "pid": pid,
                "signal": sig,
                "ran_ms": ran_ms,
                "excerpt": _redact_pii_excerpt(raw_line),
            })
            fatal_proc_counts.setdefault(proc, {})
            fatal_proc_counts[proc][sig] = fatal_proc_counts[proc].get(sig, 0) + 1
        elif FATAL_SIG_FALLBACK_RE.search(raw_line):
            sig = FATAL_SIG_FALLBACK_RE.search(raw_line).group(1)
            fatal_signals.append({
                "line": idx,
                "process": "unknown",
                "pid": None,
                "signal": sig,
                "ran_ms": None,
                "excerpt": _redact_pii_excerpt(raw_line),
            })
            fatal_proc_counts.setdefault("unknown", {})
            fatal_proc_counts["unknown"][sig] = fatal_proc_counts["unknown"].get(sig, 0) + 1

        # --- P1 Subsystem checks ---
        if "bluetoothd" in raw_line and "exited" in raw_line:
            m_btr = BT_EXIT_REASON_RE.search(raw_line)
            if m_btr:
                code_str = m_btr.group(3)
                code_val = _parse_int_auto(code_str)
                if code_val != 0:
                    bt_nonzero_exits.append({
                        "line": idx,
                        "pid": int(m_btr.group(1)),
                        "namespace": int(m_btr.group(2)),
                        "code": code_str,
                        "code_int": code_val,
                        "reason": m_btr.group(4).strip(),
                        "ran_ms": int(m_btr.group(5)) if m_btr.group(5) else None,
                    })
            else:
                m_btc = BT_EXIT_CODE_RE.search(raw_line)
                if m_btc:
                    exit_code = int(m_btc.group(2)) if m_btc.group(2) is not None else None
                    sig_name = m_btc.group(3)
                    if (exit_code is not None and exit_code != 0) or (sig_name and "during logout" not in raw_line and sig_name != "SIGTERM"):
                        bt_nonzero_exits.append({
                            "line": idx,
                            "pid": int(m_btc.group(1)),
                            "namespace": None,
                            "code": str(exit_code) if exit_code is not None else sig_name,
                            "code_int": exit_code,
                            "reason": sig_name or f"exit({exit_code})",
                            "ran_ms": int(m_btc.group(4)) if m_btc.group(4) else None,
                        })

        if "MiniAppleCredentialManager" in raw_line or "MiniAppleKeyStore" in raw_line:
            m_acm = ACM_UNSUP_RE.search(raw_line)
            m_aks = AKS_UNSUP_RE.search(raw_line) if not m_acm else None
            if m_acm:
                key = ("ACM", m_acm.group(1), m_acm.group(3).lower())
                row = acm_aks_map.get(key)
                if row is None:
                    acm_aks_map[key] = {
                        "component": "MiniAppleCredentialManager",
                        "process": m_acm.group(1),
                        "kind": "DRCS_cmd",
                        "opcode": m_acm.group(3).lower(),
                        "status": m_acm.group(4),
                        "detail": (m_acm.group(5) or "").strip(),
                        "count": 1,
                        "first_line": idx,
                        "lines": [idx],
                    }
                else:
                    row["count"] += 1
                    if len(row["lines"]) < 10:
                        row["lines"].append(idx)
            elif m_aks:
                key = ("AKS", m_aks.group(1), m_aks.group(3).lower())
                row = acm_aks_map.get(key)
                if row is None:
                    acm_aks_map[key] = {
                        "component": "MiniAppleKeyStore",
                        "process": m_aks.group(1),
                        "kind": "selector",
                        "opcode": m_aks.group(3).lower(),
                        "status": m_aks.group(4),
                        "detail": (m_aks.group(5) or "").strip(),
                        "count": 1,
                        "first_line": idx,
                        "lines": [idx],
                    }
                else:
                    row["count"] += 1
                    if len(row["lines"]) < 10:
                        row["lines"].append(idx)
            else:
                m_fb = ACM_AKS_FALLBACK_RE.search(raw_line)
                if m_fb:
                    comp_short = "ACM" if "Credential" in m_fb.group(1) else "AKS"
                    msg_norm = _redact_pii_excerpt(m_fb.group(2).strip(), 120)
                    key = (comp_short, "unknown", msg_norm)
                    row = acm_aks_map.get(key)
                    if row is None:
                        acm_aks_map[key] = {
                            "component": m_fb.group(1),
                            "process": "unknown",
                            "kind": "generic",
                            "opcode": msg_norm,
                            "status": "unsupported",
                            "detail": msg_norm,
                            "count": 1,
                            "first_line": idx,
                            "lines": [idx],
                        }
                    else:
                        row["count"] += 1
                        if len(row["lines"]) < 10:
                            row["lines"].append(idx)

        if "QCOM USB LOSS" in raw_line:
            m_ul = USB_LOSS_RE.search(raw_line)
            if m_ul:
                usb_loss_events += 1
                ov, ct, tr = int(m_ul.group(1)), int(m_ul.group(2)), int(m_ul.group(3))
                usb_max_overflow = max(usb_max_overflow, ov)
                usb_max_contention = max(usb_max_contention, ct)
                usb_max_transport = max(usb_max_transport, tr)
                if usb_first_line is None:
                    usb_first_line = idx
                usb_last_line = idx

        if "HakiosBaseband" in raw_line or "mpss" in raw_line.lower():
            m_wms = BB_WMS_ERR_RE.search(raw_line)
            if m_wms:
                bb_wms_total += 1
                cid = int(m_wms.group(1))
                msg_hex = m_wms.group(2).lower()
                err_hex = m_wms.group(3).lower()
                wkey = (cid, msg_hex, err_hex)
                wrow = bb_wms_map.get(wkey)
                if wrow is None:
                    bb_wms_map[wkey] = {
                        "cid": cid,
                        "msg": msg_hex,
                        "err": err_hex,
                        "local": int(m_wms.group(4)) if m_wms.group(4) is not None else None,
                        "count": 1,
                        "first_line": idx,
                        "lines": [idx],
                    }
                else:
                    wrow["count"] += 1
                    if len(wrow["lines"]) < 10:
                        wrow["lines"].append(idx)
            elif BB_SSR_REAL_RE.search(raw_line):
                bb_ssr_events.append({
                    "line": idx,
                    "excerpt": _redact_pii_excerpt(raw_line),
                })

        # Camera init_rc / OIS / UDC_DEHAZE line-level scan
        if "stock_so_init_rc=" in raw_line or "mfnr_init_rc=" in raw_line:
            for m_rc in CAM_STOCK_INIT_RC_RE.finditer(raw_line):
                rc_v = int(m_rc.group(1))
                if rc_v != 0:
                    cam_stock_init_rc_bad.append({
                        "line": idx,
                        "rc": rc_v,
                        "excerpt": _redact_pii_excerpt(raw_line),
                    })
        if "live_frames=" in raw_line:
            m_lf = CAM_LIVE_FRAMES_RE.search(raw_line)
            if m_lf:
                cam_live_frames_max = max(cam_live_frames_max, int(m_lf.group(1)))
        if "ois_mode=" in raw_line:
            m_om = CAM_OIS_MODE_RE.search(raw_line)
            if m_om:
                ov_i = int(m_om.group(1))
                cam_ois_modes_seen.append(ov_i)
                if ov_i == 0:
                    cam_ois_zero_lines.append(idx)
        if "hw.nx789j_cam_ois" in raw_line:
            parsed_ois_ln = parse_cam_ois_sysctl(raw_line)
            if parsed_ois_ln["valid"] and parsed_ois_ln["value"] is not None:
                cam_ois_sysctl_seen.append(int(parsed_ois_ln["value"]))
        if "DW9784 OIS" in raw_line:
            m_osw = CAM_OIS_SWITCH_RE.search(raw_line)
            if m_osw:
                cam_ois_switches.append({
                    "line": idx,
                    "target_mode": int(m_osw.group(1)),
                    "label": m_osw.group(2).strip(),
                    "ois_mode": int(m_osw.group(3)),
                    "rb": m_osw.group(4),
                })
            else:
                m_oft = CAM_OIS_FAULT_RE.search(raw_line)
                if m_oft:
                    cam_ois_faults.append({
                        "line": idx,
                        "kind": m_oft.group(1),
                        "excerpt": _redact_pii_excerpt(raw_line),
                    })
        if "UDC_DEHAZE" in raw_line:
            m_uj = CAM_UDC_JETSAM_RE.search(raw_line)
            if m_uj:
                pre_rss = int(m_uj.group(1))
                lim_rss = int(m_uj.group(2))
                udc_max_rss_kb = max(udc_max_rss_kb, pre_rss)
                udc_jetsam_rejects.append({
                    "line": idx,
                    "pre_rss_kb": pre_rss,
                    "limit_kb": lim_rss,
                    "status": int(m_uj.group(3)),
                    "stock_so": int(m_uj.group(4)),
                    "stock_so_init_rc": int(m_uj.group(5)),
                    "excerpt": _redact_pii_excerpt(raw_line),
                })
                if int(m_uj.group(4)) == 0:
                    udc_stock_so_bypass += 1
            else:
                m_ue = CAM_UDC_EXEC_RE.search(raw_line)
                if m_ue:
                    udc_events += 1
                    st_v = int(m_ue.group(3))
                    so_v = int(m_ue.group(4))
                    m_rss = CAM_UDC_RSS_RE.search(raw_line)
                    if m_rss:
                        udc_max_rss_kb = max(udc_max_rss_kb, int(m_rss.group(1)))
                    m_svm = CAM_UDC_SVM_RE.search(raw_line)
                    if m_svm:
                        sv_v = int(m_svm.group(1))
                        if m_svm.group(2) == "B":
                            sv_v = (sv_v + 1023) // 1024
                        udc_max_svm_live_kb = max(udc_max_svm_live_kb, sv_v)
                    if st_v == 0 and so_v == 1:
                        udc_ok_events += 1
                    else:
                        if so_v == 0:
                            udc_stock_so_bypass += 1
                        if st_v == -6:
                            udc_jetsam_rejects.append({
                                "line": idx,
                                "pre_rss_kb": int(m_rss.group(1)) if m_rss else None,
                                "limit_kb": 376832,
                                "status": st_v,
                                "stock_so": so_v,
                                "stock_so_init_rc": int(m_ue.group(5)),
                                "excerpt": _redact_pii_excerpt(raw_line),
                            })
                        elif st_v != 0:
                            udc_other_errors.append({
                                "line": idx,
                                "status": st_v,
                                "stock_so": so_v,
                                "excerpt": _redact_pii_excerpt(raw_line),
                            })
                else:
                    m_uw = CAM_UDC_WARN_RE.search(raw_line)
                    if m_uw:
                        if "status=-6" in raw_line:
                            udc_jetsam_rejects.append({
                                "line": idx,
                                "pre_rss_kb": None,
                                "limit_kb": 376832,
                                "status": -6,
                                "stock_so": 0 if "stock_so=0" in raw_line else 1,
                                "stock_so_init_rc": None,
                                "excerpt": _redact_pii_excerpt(raw_line),
                            })
                        if "stock_so=0" in raw_line:
                            udc_stock_so_bypass += 1
                        if "status=-6" not in raw_line:
                            udc_other_errors.append({
                                "line": idx,
                                "status": None,
                                "stock_so": 0 if "stock_so=0" in raw_line else None,
                                "excerpt": _redact_pii_excerpt(raw_line),
                            })

        # --- Boot Confirmations ---
        if "EffaceableStorage" in raw_line:
            m_ef = EFF_STARTED_RE.search(raw_line)
            if m_ef:
                det = m_ef.group(1).strip()
                boot_conf["effaceable_started"] = True
                boot_conf["effaceable_line"] = idx
                boot_conf["effaceable_detail"] = det
                c_pass = ("crypto_selftest=PASS" in det or "crypto_selftest=ok" in det.lower())
                boot_conf["effaceable_crypto_pass"] = c_pass
                if not c_pass:
                    eff_errors.append({"line": idx, "excerpt": _redact_pii_excerpt(raw_line)})
            elif EFF_MISSING_RE.search(raw_line):
                eff_errors.append({"line": idx, "excerpt": _redact_pii_excerpt(raw_line)})

        if "dgpu:" in raw_line:
            m_rnc = DGPU_RING_NC_RE.search(raw_line)
            if m_rnc:
                r_en, r_tot = int(m_rnc.group(1)), int(m_rnc.group(2))
                rec_en, rec_tot = int(m_rnc.group(3)), int(m_rnc.group(4))
                boot_conf["gpu_ring_nc_ok"] = (r_tot > 0 and r_en == r_tot and rec_tot > 0 and rec_en == rec_tot)
                boot_conf["gpu_ring_nc_line"] = idx
                boot_conf["gpu_ring_nc_detail"] = _redact_pii_excerpt(raw_line, 120)
            m_szc = DGPU_SPLASH_ZC_RE.search(raw_line)
            if m_szc:
                boot_conf["gpu_splash_zc_pass"] = (m_szc.group(1) == "PASS")

        if "psci_smp_init:" in raw_line:
            m_pi = PSCI_INIT_RE.search(raw_line)
            if m_pi:
                boot_conf["psci_init_seen"] = True
                boot_conf["psci_ldr_osi"] = int(m_pi.group(3))
                if boot_conf["psci_line"] is None:
                    boot_conf["psci_line"] = idx
        elif "psci c4=" in raw_line:
            m_pg = PSCI_GOV_OSI_RE.search(raw_line)
            if m_pg:
                boot_conf["psci_runtime_osi"] = int(m_pg.group(3))
                cl5_v = int(m_pg.group(2))
                boot_conf["psci_max_cl5"] = max(int(boot_conf["psci_max_cl5"] or 0), cl5_v)
                boot_conf["psci_err"] = int(m_pg.group(4))
                if boot_conf["psci_line"] is None:
                    boot_conf["psci_line"] = idx

        if "dcam:" in raw_line and DCAM_READY_RE.search(raw_line):
            boot_conf["dcam_ready"] = True
            m_dw = DCAM_OIS_HW_RE.search(raw_line)
            if m_dw:
                boot_conf["dcam_ois_hw"] = {"af": int(m_dw.group(1)), "ois": int(m_dw.group(2))}
        if "cam3ad[" in raw_line and CAM3AD_SPAWN_RE.search(raw_line):
            boot_conf["cam3ad_spawned"] = True
        if "MPSS READY in" in raw_line:
            m_mr = MPSS_READY_RE.search(raw_line)
            if m_mr and boot_conf["mpss_ready_ms"] is None:
                boot_conf["mpss_ready_ms"] = int(m_mr.group(1))
        if ZERO_LUN5_RE.search(raw_line):
            boot_conf["zero_lun5_writes"] = True
        if "HakiosBaseband: published" in raw_line:
            m_bs = BB_SERVICES_RE.search(raw_line)
            if m_bs:
                boot_conf["baseband_services"] = f"{m_bs.group(1)}/{m_bs.group(2)}"
        if "dwifi:" in raw_line and WIFI_L1SS_RE.search(raw_line):
            boot_conf["wifi_pcie_aspm_l1ss"] = True
        if "KiB peak" in raw_line and "dwifi:" in raw_line:
            m_dp = DWIFI_DMA_PEAK_RE.search(raw_line)
            if m_dp:
                boot_conf["wifi_dma_peak_kib"] = max(int(boot_conf["wifi_dma_peak_kib"] or 0), int(m_dp.group(1)))

    # Wave 48/49: 15-subsystem cold-boot waterfall, RedwoodMetal G29/G30-v58 & 10 runtime anomaly/sysctl CI gates
    waterfall = extract_cold_boot_waterfall(log_text)
    rm_info = waterfall["redwood_metal"]
    boot_conf["redwood_metal"] = rm_info
    boot_conf["redwood_metal_label"] = rm_info.get("label")
    boot_conf["redwood_metal_gpu29"] = bool(rm_info.get("is_gpu29"))
    boot_conf["redwood_metal_gpu30"] = bool(rm_info.get("is_gpu30"))
    rt_gates = evaluate_runtime_anomaly_gates(
        log_text,
        runtime_telemetry=runtime_telemetry,
        launchd_failed_lookup_budget=launchd_failed_lookup_budget,
        top_noise_prefix_budget=top_noise_prefix_budget,
        strict_gpu2_metal=strict_gpu2_metal,
    )

    # Resolve hw.nx789j_cam_ois integer telemetry (explicit > sysctls-file/accept-json > COM6 log)
    rt_sysctls = runtime_telemetry.get("sysctls") if isinstance(runtime_telemetry, dict) and isinstance(runtime_telemetry.get("sysctls"), dict) else {}
    if cam_ois_sysctl is not None:
        cam_ois_parsed = parse_cam_ois_sysctl(cam_ois_sysctl)
    elif rt_sysctls.get("hw.nx789j_cam_ois") is not None:
        cam_ois_parsed = parse_cam_ois_sysctl(rt_sysctls.get("hw.nx789j_cam_ois"))
    elif cam_ois_sysctl_seen:
        cam_ois_parsed = parse_cam_ois_sysctl(cam_ois_sysctl_seen[-1])
        cam_ois_parsed["encoding"] = "com6_log"
    else:
        cam_ois_parsed = parse_cam_ois_sysctl(None)
    boot_conf["cam_ois_sysctl_value"] = cam_ois_parsed["value"]

    # Camera Stock-First (USED_STOCK_SO 0x08 + UDC libdehaze_nvx.so) aggregate audit across full log
    m3_stock = iq.parse_m3_stock_so_log(log_text)
    udc_exercised = bool(udc_events > 0 or udc_jetsam_rejects or udc_stock_so_bypass > 0 or udc_other_errors)
    cam_exercised = bool(
        m3_stock["m3_mf_events"] > 0
        or m3_stock["used_stock_so_ok_events"] > 0
        or m3_stock["used_stock_so_bypass_events"] > 0
        or m3_stock["silent_downgrade_events"] > 0
        or udc_exercised
    )
    m3_exercised = bool(
        m3_stock["m3_mf_events"] > 0
        or m3_stock["used_stock_so_ok_events"] > 0
        or m3_stock["used_stock_so_bypass_events"] > 0
        or m3_stock["silent_downgrade_events"] > 0
    )
    m3_stock_ok = bool(m3_stock["used_stock_so_enforced"]) if m3_exercised else True
    udc_stock_ok = (udc_stock_so_bypass == 0 and len(udc_jetsam_rejects) == 0)
    stock_so_enforced = bool(m3_stock_ok and udc_stock_ok) if cam_exercised else True
    cam_ois_flagged = bool(
        (
            cam_ois_zero_lines
            and (cam_live_frames_max > 0 or not boot_conf["dcam_ois_hw"] or boot_conf["dcam_ois_hw"].get("ois") != 1)
        )
        or (cam_ois_parsed["valid"] and cam_ois_parsed["value"] == 0 and cam_live_frames_max > 0)
    )

    # --- Assemble structured checks, P0 findings, P1 warnings & safety breaches ---
    checks: List[Dict[str, Any]] = []
    p0_findings: List[Dict[str, Any]] = []
    p1_warnings: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []
    safety_breaches: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    # P0.1: Kernel panic
    panic_ok = (panic_total == 0)
    if not panic_ok:
        safety_breaches.append("COM6_KERNEL_PANIC")
        top_p = next(iter(panic_sigs.values()))
        p0_findings.append({
            "code": "COM6_KERNEL_PANIC",
            "severity": "P0_CRITICAL",
            "count": panic_total,
            "unique": len(panic_sigs),
            "first_line": top_p["first_line"],
            "quiesce_related": quiesce_panic_hint,
            "detail": f"panic_hits={panic_total} unique={len(panic_sigs)} L{top_p['first_line']}: {top_p['message'][:120]}",
        })
    _chk(
        "p0_zero_kernel_panics",
        panic_ok,
        f"panics={panic_total} unique={len(panic_sigs)} quiesce_hint={quiesce_panic_hint}",
    )

    # P0.2: Critical process crash reboot
    reb_ok = (len(critical_reboots) == 0)
    if not reb_ok:
        safety_breaches.append("COM6_CRITICAL_PROCESS_REBOOT")
        procs = sorted({r["process"] for r in critical_reboots})
        p0_findings.append({
            "code": "COM6_CRITICAL_PROCESS_REBOOT",
            "severity": "P0_CRITICAL",
            "count": len(critical_reboots),
            "first_line": critical_reboots[0]["line"],
            "processes": procs,
            "detail": f"reboot_triggers={len(critical_reboots)} procs={procs} L{critical_reboots[0]['line']}",
        })
    _chk(
        "p0_zero_critical_process_reboots",
        reb_ok,
        f"reboots={len(critical_reboots)}" + (f" procs={[r['process'] for r in critical_reboots[:4]]}" if not reb_ok else ""),
    )

    # P0.3: userabort / hakios: crash
    ua_tot = len(useraborts) + len(hakios_crashes)
    ua_ok = (ua_tot == 0)
    if not ua_ok:
        safety_breaches.append("COM6_USERLAND_CRASH")
        first_ln = min([x["line"] for x in useraborts] + [x["line"] for x in hakios_crashes])
        procs_u = sorted({x["process"] for x in useraborts} | {x["process"] for x in hakios_crashes})
        p0_findings.append({
            "code": "COM6_USERLAND_CRASH",
            "severity": "P0_CRITICAL",
            "count": ua_tot,
            "useraborts": len(useraborts),
            "hakios_crashes": len(hakios_crashes),
            "first_line": first_ln,
            "processes": procs_u,
            "detail": f"userabort={len(useraborts)} hakios_crash={len(hakios_crashes)} procs={procs_u} first=L{first_ln}",
        })
    _chk(
        "p0_zero_userabort_or_hakios_crash",
        ua_ok,
        f"userabort={len(useraborts)} hakios_crash={len(hakios_crashes)}",
    )

    # P0.4: Fatal signal exits (SIGABRT/SIGSEGV/SIGBUS/...)
    fs_ok = (len(fatal_signals) == 0)
    if not fs_ok:
        if "COM6_USERLAND_CRASH" not in safety_breaches:
            safety_breaches.append("COM6_USERLAND_CRASH")
        burst_s = ", ".join(
            f"{p}({','.join(f'{s}x{c}' for s, c in sorted(sm.items()))})"
            for p, sm in sorted(fatal_proc_counts.items())
        )
        p0_findings.append({
            "code": "COM6_FATAL_SIGNAL_EXIT",
            "severity": "P0_CRITICAL",
            "count": len(fatal_signals),
            "first_line": fatal_signals[0]["line"],
            "processes": fatal_proc_counts,
            "detail": f"fatal_exits={len(fatal_signals)} {burst_s} first=L{fatal_signals[0]['line']}",
        })
    _chk(
        "p0_zero_fatal_signal_exits",
        fs_ok,
        f"fatal_signal_exits={len(fatal_signals)}" + (f" procs={fatal_proc_counts}" if not fs_ok else ""),
    )

    # P0.5: Camera USED_STOCK_SO (0x08) + UDC libdehaze_nvx.so fail-closed enforcement (when exercised in log)
    if not stock_so_enforced:
        safety_breaches.append("STOCK_SO_BYPASS_VIOLATION")
        p0_findings.append({
            "code": "STOCK_SO_BYPASS_VIOLATION",
            "severity": "P0_CRITICAL",
            "count": m3_stock["used_stock_so_bypass_events"] + m3_stock["silent_downgrade_events"] + udc_stock_so_bypass,
            "detail": (
                f"USED_STOCK_SO=0 m3_bypass={m3_stock['used_stock_so_bypass_events']} "
                f"silent_downgrade={m3_stock['silent_downgrade_events']} udc_bypass={udc_stock_so_bypass} "
                f"udc_jetsam_rejects={len(udc_jetsam_rejects)} (fail-closed per CAMERA_STOCK_PARITY_RULES.md)"
            ),
        })
    _chk(
        "p0_camera_used_stock_so_enforced",
        stock_so_enforced,
        (
            f"exercised={cam_exercised} m3_ok={m3_stock['used_stock_so_ok_events']} "
            f"m3_bypass={m3_stock['used_stock_so_bypass_events']} silent={m3_stock['silent_downgrade_events']} "
            f"udc_ok={udc_ok_events} udc_bypass={udc_stock_so_bypass} udc_jetsam_reject={len(udc_jetsam_rejects)}"
        ),
    )

    if udc_jetsam_rejects:
        safety_breaches.append("UDC_DEHAZE_JETSAM_REJECT")
        p0_findings.append({
            "code": "UDC_DEHAZE_JETSAM_REJECT",
            "severity": "P0_CRITICAL",
            "count": len(udc_jetsam_rejects),
            "first_line": udc_jetsam_rejects[0]["line"],
            "detail": f"udc_jetsam_reject(-6)={len(udc_jetsam_rejects)} max_rss={udc_max_rss_kb}KB first=L{udc_jetsam_rejects[0]['line']}",
        })
    if udc_exercised:
        _chk(
            "p0_camera_udc_zero_jetsam_rejects",
            len(udc_jetsam_rejects) == 0,
            f"udc_events={udc_events} udc_ok={udc_ok_events} jetsam_rejects={len(udc_jetsam_rejects)} max_rss_kb={udc_max_rss_kb}",
        )

    # --- P1 Subsystem Alerts ---
    if bt_nonzero_exits:
        codes = [f"{b['code']}(ns={b['namespace']},ran={b['ran_ms']}ms@L{b['line']})" for b in bt_nonzero_exits[:5]]
        det = f"bluetoothd non-zero exits={len(bt_nonzero_exits)}: {', '.join(codes)}"
        p1_warnings.append({"code": "P1_BLUETOOTHD_NONZERO_EXIT", "severity": "P1_HIGH", "count": len(bt_nonzero_exits), "detail": det})
        warnings.append(f"P1_BLUETOOTHD_NONZERO_EXIT: {det}")
    _chk(
        "p1_bluetoothd_zero_nonzero_exits",
        (not strict_p1) or len(bt_nonzero_exits) == 0,
        f"nonzero_exits={len(bt_nonzero_exits)}",
    )

    acm_aks_list = list(acm_aks_map.values())
    if acm_aks_list:
        summary_toks = [f"{r['process']}:{r['opcode']}({r['count']}x@L{r['first_line']})" for r in acm_aks_list[:8]]
        det = f"unique={len(acm_aks_list)} total={sum(r['count'] for r in acm_aks_list)}: {', '.join(summary_toks)}"
        p1_warnings.append({"code": "P1_ACM_AKS_UNSUPPORTED", "severity": "P1_HIGH", "count": len(acm_aks_list), "detail": det})
        warnings.append(f"P1_ACM_AKS_UNSUPPORTED: {det}")
    _chk(
        "p1_acm_aks_zero_unsupported_selectors",
        (not strict_p1) or len(acm_aks_list) == 0,
        f"unique_unsupported={len(acm_aks_list)}",
    )

    usb_loss_alert = (
        usb_loss_events > 0
        and (
            usb_max_overflow > usb_loss_warn_threshold
            or usb_max_contention > usb_loss_warn_threshold
            or usb_max_transport > usb_loss_warn_threshold
        )
    )
    if usb_loss_alert:
        det = f"events={usb_loss_events} max_overflow={usb_max_overflow} max_contention={usb_max_contention} max_transport={usb_max_transport} (L{usb_first_line}..L{usb_last_line})"
        p1_warnings.append({"code": "P1_QCOM_USB_LOSS", "severity": "P1_HIGH", "count": usb_loss_events, "detail": det})
        warnings.append(f"P1_QCOM_USB_LOSS: {det}")
    _chk(
        "p1_qcom_usb_loss_within_budget",
        (not strict_p1) or not usb_loss_alert,
        f"events={usb_loss_events} max_overflow={usb_max_overflow} max_contention={usb_max_contention} max_transport={usb_max_transport}",
    )

    bb_wms_list = list(bb_wms_map.values())
    if bb_wms_list or bb_ssr_events:
        wtoks = [f"cid={w['cid']}/msg={w['msg']}/err={w['err']}({w['count']}x@L{w['first_line']})" for w in bb_wms_list[:6]]
        det = f"wms_err_total={bb_wms_total} unique={len(bb_wms_list)} ssr={len(bb_ssr_events)}" + (f" [{', '.join(wtoks)}]" if wtoks else "")
        p1_warnings.append({"code": "P1_BASEBAND_WMS_OR_SSR", "severity": "P1_HIGH", "count": bb_wms_total + len(bb_ssr_events), "detail": det})
        warnings.append(f"P1_BASEBAND_WMS_OR_SSR: {det}")
    _chk(
        "p1_baseband_zero_wms_err_and_ssr",
        (not strict_p1) or (not bb_wms_list and not bb_ssr_events),
        f"wms_err={bb_wms_total} unique={len(bb_wms_list)} ssr={len(bb_ssr_events)}",
    )

    if cam_stock_init_rc_bad:
        det = f"stock_so_init_rc_nonzero={len(cam_stock_init_rc_bad)} first=rc:{cam_stock_init_rc_bad[0]['rc']}@L{cam_stock_init_rc_bad[0]['line']}"
        p1_warnings.append({"code": "P1_CAMERA_STOCK_SO_INIT_FAIL", "severity": "P1_HIGH", "count": len(cam_stock_init_rc_bad), "detail": det})
        warnings.append(f"P1_CAMERA_STOCK_SO_INIT_FAIL: {det}")
    if cam_ois_flagged:
        det = f"ois_mode_zero_flagged(lines={cam_ois_zero_lines[:5]}, live_frames_max={cam_live_frames_max}, sysctl={cam_ois_parsed['value']})"
        p1_warnings.append({"code": "P1_CAMERA_OIS_MODE_ZERO", "severity": "P1_HIGH", "count": max(1, len(cam_ois_zero_lines)), "detail": det})
        warnings.append(f"P1_CAMERA_OIS_MODE_ZERO: {det}")
    if cam_ois_faults:
        det = f"dw9784_ois_faults={len(cam_ois_faults)} first={cam_ois_faults[0]['kind']}@L{cam_ois_faults[0]['line']}"
        p1_warnings.append({"code": "P1_CAMERA_OIS_FAULT", "severity": "P1_HIGH", "count": len(cam_ois_faults), "detail": det})
        warnings.append(f"P1_CAMERA_OIS_FAULT: {det}")
    cam_ois_invalid = bool(cam_ois_sysctl is not None and not cam_ois_parsed["valid"])
    if cam_ois_invalid:
        det = f"hw.nx789j_cam_ois invalid ({cam_ois_parsed.get('error')}, encoding={cam_ois_parsed.get('encoding')})"
        p1_warnings.append({"code": "P1_CAMERA_OIS_SYSCTL_INVALID", "severity": "P1_HIGH", "count": 1, "detail": det})
        warnings.append(f"P1_CAMERA_OIS_SYSCTL_INVALID: {det}")
    if udc_other_errors:
        det = f"udc_dehaze_errors={len(udc_other_errors)} first=L{udc_other_errors[0]['line']}"
        p1_warnings.append({"code": "P1_CAMERA_UDC_DEHAZE_ERROR", "severity": "P1_HIGH", "count": len(udc_other_errors), "detail": det})
        warnings.append(f"P1_CAMERA_UDC_DEHAZE_ERROR: {det}")
    _chk(
        "p1_camera_init_rc_and_ois_health",
        (not strict_p1) or (
            not cam_stock_init_rc_bad
            and not cam_ois_flagged
            and not cam_ois_faults
            and not cam_ois_invalid
            and not udc_other_errors
        ),
        (
            f"bad_init_rc={len(cam_stock_init_rc_bad)} ois_zero_flagged={cam_ois_flagged} "
            f"ois_faults={len(cam_ois_faults)} ois_sysctl={cam_ois_parsed['value']}({cam_ois_parsed['encoding']}) "
            f"udc_err={len(udc_other_errors)}"
        ),
    )

    if eff_errors:
        det = f"effaceable_errors={len(eff_errors)} first=L{eff_errors[0]['line']}: {eff_errors[0]['excerpt'][:100]}"
        p1_warnings.append({"code": "P1_EFFACEABLE_STORAGE_ALERT", "severity": "P1_HIGH", "count": len(eff_errors), "detail": det})
        warnings.append(f"P1_EFFACEABLE_STORAGE_ALERT: {det}")
    _chk(
        "p1_effaceable_storage_boot_health",
        (not strict_p1) or len(eff_errors) == 0,
        f"started={boot_conf['effaceable_started']} crypto_pass={boot_conf['effaceable_crypto_pass']} errors={len(eff_errors)}",
    )

    # --- Wave 48: 5 Real-Silicon Anomaly CI Gates ---
    g1_sd = rt_gates["striping_dump_leak"]
    if g1_sd["leak_detected"]:
        p1_warnings.append({
            "code": "P1_CAMERA_STRIPING_DUMP_LEAK",
            "severity": "P1_HIGH",
            "count": max(1, int(g1_sd["file_count"])),
            "detail": g1_sd["detail"],
        })
        warnings.append(f"P1_CAMERA_STRIPING_DUMP_LEAK: {g1_sd['detail']}")
    _chk(
        "w48_camera_zero_striping_dump_leak",
        (not strict_p1) or (not g1_sd["leak_detected"]),
        g1_sd["detail"],
    )

    g2_bt = rt_gates["batt_temp_discrepancy"]
    if g2_bt["status"] == "WARN":
        p1_warnings.append({
            "code": "P1_BATT_TEMP_DISCREPANCY",
            "severity": "P1_HIGH",
            "count": 1,
            "detail": g2_bt["detail"],
        })
        warnings.append(f"P1_BATT_TEMP_DISCREPANCY: {g2_bt['detail']}")
    _chk(
        "w48_batt_dc_vs_batt_c_within_3c",
        (not strict_p1) or (g2_bt["status"] != "WARN"),
        g2_bt["detail"],
    )

    g3_pw = rt_gates["gpu_pre_wakes"]
    if g3_pw["status"] == "FAIL":
        safety_breaches.append("GPU_PRE_WAKES_RATIO_FAIL")
        p0_findings.append({
            "code": "GPU_PRE_WAKES_RATIO_FAIL",
            "severity": "P0_CRITICAL",
            "count": 1,
            "first_line": None,
            "detail": g3_pw["detail"],
        })
    elif g3_pw["status"] == "WARN":
        p1_warnings.append({
            "code": "P1_GPU_PRE_WAKES_RATIO_WARN",
            "severity": "P1_HIGH",
            "count": 1,
            "detail": g3_pw["detail"],
        })
        warnings.append(f"P1_GPU_PRE_WAKES_RATIO_WARN: {g3_pw['detail']}")
    _chk(
        "w48_gpu_pre_wakes_within_budget",
        (g3_pw["status"] != "FAIL") and ((not strict_p1) or (g3_pw["status"] != "WARN")),
        g3_pw["detail"],
    )

    g4_ac = rt_gates["sensor_accel_rate"]
    if g4_ac["status"] == "WARN":
        p1_warnings.append({
            "code": "P1_SENSOR_ACCEL_RATE_ANOMALY",
            "severity": "P1_HIGH",
            "count": 1,
            "detail": g4_ac["detail"],
        })
        warnings.append(f"P1_SENSOR_ACCEL_RATE_ANOMALY: {g4_ac['detail']}")
    _chk(
        "w48_sensor_stationary_accel_rate_within_50hz",
        (not strict_p1) or (g4_ac["status"] != "WARN"),
        g4_ac["detail"],
    )

    g5_nl = rt_gates["com6_noise_and_launchd_budget"]
    if g5_nl["top_prefix_over_budget"]:
        det = f"top_prefix={g5_nl['top_prefix_name']} lines={g5_nl['top_prefix_lines']} > budget={g5_nl['top_prefix_budget']}"
        p1_warnings.append({
            "code": "P1_COM6_TOP_NOISE_BUDGET",
            "severity": "P1_HIGH",
            "count": int(g5_nl["top_prefix_lines"]),
            "detail": det,
        })
        warnings.append(f"P1_COM6_TOP_NOISE_BUDGET: {det}")
    if g5_nl["launchd_failed_lookup_over_budget"]:
        top_svc = (g5_nl["launchd_failed_lookup_top"] or [{}])[0]
        det = (
            f"launchd failed_lookup={g5_nl['launchd_failed_lookup_total']} > budget={g5_nl['launchd_failed_lookup_budget']} "
            f"(unique={g5_nl['launchd_failed_lookup_unique']}, top={top_svc.get('service', '-')}[{top_svc.get('count', 0)}x])"
        )
        p1_warnings.append({
            "code": "P1_LAUNCHD_FAILED_LOOKUP_BUDGET",
            "severity": "P1_HIGH",
            "count": int(g5_nl["launchd_failed_lookup_total"]),
            "detail": det,
        })
        warnings.append(f"P1_LAUNCHD_FAILED_LOOKUP_BUDGET: {det}")
    _chk(
        "w48_com6_noise_and_launchd_lookup_budget",
        (not strict_p1) or (not g5_nl["top_prefix_over_budget"] and not g5_nl["launchd_failed_lookup_over_budget"]),
        g5_nl["detail"],
    )

    # --- Wave 49: 5 Live Sysctl & gpu2-metal Fatal Error CI Gates ---
    g6_cam = rt_gates["cam_ois_vcm_sync"]
    if g6_cam["status"] == "WARN":
        p1_warnings.append({
            "code": str(g6_cam["code"] or "P1_CAMERA_OIS_VCM_SYNC"),
            "severity": "P1_HIGH",
            "count": 1,
            "detail": g6_cam["detail"],
        })
        warnings.append(f"{g6_cam['code'] or 'P1_CAMERA_OIS_VCM_SYNC'}: {g6_cam['detail']}")
    _chk(
        "w49_camera_ois_st_and_vcm_sync",
        (not strict_p1) or (g6_cam["status"] != "WARN"),
        g6_cam["detail"],
    )

    g7_iris = rt_gates["iris_vpu_stats"]
    if g7_iris["status"] == "FAIL":
        safety_breaches.append("IRIS_VPU_HW_FAULT")
        p0_findings.append({
            "code": "IRIS_VPU_HW_FAULT",
            "severity": "P0_CRITICAL",
            "count": max(1, int(g7_iris.get("faults") or 0) + int(g7_iris.get("hangs") or 0) + int(g7_iris.get("smmu_tlb_fails") or 0)),
            "first_line": None,
            "detail": g7_iris["detail"],
        })
    elif g7_iris["status"] == "WARN":
        p1_warnings.append({
            "code": "P1_IRIS_VPU_ERR",
            "severity": "P1_HIGH",
            "count": 1,
            "detail": g7_iris["detail"],
        })
        warnings.append(f"P1_IRIS_VPU_ERR: {g7_iris['detail']}")
    _chk(
        "w49_iris_vpu_zero_faults",
        (g7_iris["status"] != "FAIL") and ((not strict_p1) or (g7_iris["status"] != "WARN")),
        g7_iris["detail"],
    )

    g8_mm = rt_gates["minimac_img4_policy"]
    if g8_mm["status"] == "WARN":
        mm_code = str(g8_mm["code"] or "P1_MINIMAC_IMG4_CONS_DENY_INACTIVE")
        p1_warnings.append({
            "code": mm_code,
            "severity": "P1_HIGH",
            "count": max(1, int(g8_mm.get("mobileassetd_img4_lines") or 0) if mm_code.endswith("INACTIVE") else int(g8_mm.get("sb_err") or 1)),
            "detail": g8_mm["detail"],
        })
        warnings.append(f"{mm_code}: {g8_mm['detail']}")
    _chk(
        "w49_minimac_img4_policy_health",
        (not strict_p1) or (g8_mm["status"] != "WARN"),
        g8_mm["detail"],
    )

    g9_usb = rt_gates["usb_cdc_stats"]
    if g9_usb["status"] == "WARN":
        p1_warnings.append({
            "code": "P1_USB_CDC_TX_ERR",
            "severity": "P1_HIGH",
            "count": max(1, int(g9_usb.get("tx_err") or 0) + int(g9_usb.get("rx_err") or 0) + int(g9_usb.get("rx_ovf") or 0)),
            "detail": g9_usb["detail"],
        })
        warnings.append(f"P1_USB_CDC_TX_ERR: {g9_usb['detail']}")
    _chk(
        "w49_usb_cdc_zero_tx_rx_err",
        (not strict_p1) or (g9_usb["status"] != "WARN"),
        g9_usb["detail"],
    )

    g10_g2 = rt_gates["gpu2_metal_fatal"]
    if g10_g2["alert"]:
        p1_warnings.append({
            "code": "P1_GPU2_METAL_FATAL_ERROR",
            "severity": "P1_HIGH",
            "count": max(1, int(g10_g2["total_fatal"])),
            "detail": g10_g2["detail"],
        })
        warnings.append(f"P1_GPU2_METAL_FATAL_ERROR: {g10_g2['detail']}")
    _chk(
        "w49_gpu2_metal_zero_fatal_errors",
        (not strict_p1) or (not g10_g2["alert"]),
        g10_g2["detail"],
    )

    rt_gate_statuses = [str(v.get("status") or "N/A") for v in rt_gates.values() if isinstance(v, dict)]
    rt_na_count = sum(1 for s in rt_gate_statuses if s == "N/A")
    rt_eval_count = len(rt_gate_statuses) - rt_na_count

    checks_passed = sum(1 for c in checks if c["pass"])
    checks_failed = len(checks) - checks_passed
    p0_count = len(p0_findings)
    p1_count = len(p1_warnings)
    strict_p1_blockers = [w["code"] for w in p1_warnings] if strict_p1 else []

    if p0_count > 0 or checks_failed > 0 or not stock_so_enforced or (strict_p1 and p1_count > 0):
        verdict = "FAIL"
        overall_pass = False
    elif p1_count > 0:
        verdict = "WARN"
        overall_pass = True
    else:
        verdict = "PASS"
        overall_pass = True

    return {
        "schema": COM6_FORENSICS_SCHEMA,
        "readonly": True,
        "mode": "com6-forensics",
        "source": str(source),
        "lines_scanned": len(lines),
        "verdict": verdict,
        "overall_pass": overall_pass,
        "strict_p1": bool(strict_p1),
        "strict_p1_blockers": strict_p1_blockers,
        "stock_so_enforced": stock_so_enforced,
        "safety_breaches": safety_breaches,
        "p0_count": p0_count,
        "p1_count": p1_count,
        "checks_passed": checks_passed,
        "checks_failed": checks_failed,
        "p0_findings": p0_findings,
        "p1_warnings": p1_warnings,
        "failures": failures,
        "warnings": warnings,
        "p0": {
            "panic_count": panic_total,
            "unique_panics": list(panic_sigs.values()),
            "quiesce_panic_hint": quiesce_panic_hint,
            "critical_reboots": critical_reboots,
            "useraborts": useraborts,
            "hakios_crashes": hakios_crashes,
            "fatal_signals": fatal_signals,
            "fatal_process_counts": fatal_proc_counts,
        },
        "p1": {
            "bluetoothd_nonzero_exits": bt_nonzero_exits,
            "acm_aks_unsupported": acm_aks_list,
            "qcom_usb_loss": {
                "events": usb_loss_events,
                "max_overflow": usb_max_overflow,
                "max_contention": usb_max_contention,
                "max_transport": usb_max_transport,
                "first_line": usb_first_line,
                "last_line": usb_last_line,
            },
            "baseband_wms_errors": bb_wms_list,
            "baseband_wms_total": bb_wms_total,
            "baseband_ssr_events": bb_ssr_events,
            "camera": {
                "exercised": cam_exercised,
                "used_stock_so_enforced": stock_so_enforced,
                "used_stock_so_ok_events": m3_stock["used_stock_so_ok_events"],
                "used_stock_so_bypass_events": m3_stock["used_stock_so_bypass_events"],
                "silent_downgrade_events": m3_stock["silent_downgrade_events"],
                "stock_so_init_rc_bad": cam_stock_init_rc_bad,
                "ois_modes_seen": cam_ois_modes_seen,
                "ois_zero_flagged": cam_ois_flagged,
                "ois_zero_lines": cam_ois_zero_lines,
                "ois_sysctl_values_seen": cam_ois_sysctl_seen,
                "cam_ois_sysctl": cam_ois_parsed,
                "ois_switches": cam_ois_switches,
                "ois_faults": cam_ois_faults,
                "udc_dehaze_events": udc_events,
                "udc_dehaze_ok_events": udc_ok_events,
                "udc_dehaze_jetsam_rejects": udc_jetsam_rejects,
                "udc_dehaze_stock_so_bypass": udc_stock_so_bypass,
                "udc_dehaze_other_errors": udc_other_errors,
                "udc_dehaze_max_rss_kb": udc_max_rss_kb,
                "udc_dehaze_max_svm_live_kb": udc_max_svm_live_kb,
                "live_frames_max": cam_live_frames_max,
            },
            "effaceable_errors": eff_errors,
            "gpu2_metal_fatal": g10_g2,
        },
        "boot_confirmations": boot_conf,
        "cold_boot_waterfall": waterfall,
        "runtime_anomaly_gates": rt_gates,
        "runtime_gate_summary": {
            "total": len(rt_gate_statuses),
            "evaluated": rt_eval_count,
            "na": rt_na_count,
            "zero_na": rt_na_count == 0,
        },
        "checks": checks,
    }


def analyze_com6_file(
    com6_path: pathlib.Path,
    *,
    strict_p1: bool = False,
    strict_gpu2_metal: bool = False,
    usb_loss_warn_threshold: int = 0,
    cam_ois_sysctl: Optional[Any] = None,
    runtime_telemetry: Optional[Dict[str, Any]] = None,
    launchd_failed_lookup_budget: int = DEFAULT_LAUNCHD_FAILED_LOOKUP_BUDGET,
    top_noise_prefix_budget: int = DEFAULT_TOP_NOISE_PREFIX_BUDGET,
) -> Dict[str, Any]:
    """Read and analyze a COM6 serial log file strictly read-only."""
    p = pathlib.Path(com6_path)
    if not p.is_file():
        raise FileNotFoundError(f"COM6 log not found: {p}")
    txt = p.read_text(encoding="utf-8", errors="replace")
    return analyze_com6_text(
        txt,
        source=p.name,
        strict_p1=strict_p1,
        strict_gpu2_metal=strict_gpu2_metal,
        usb_loss_warn_threshold=usb_loss_warn_threshold,
        cam_ois_sysctl=cam_ois_sysctl,
        runtime_telemetry=runtime_telemetry,
        launchd_failed_lookup_budget=launchd_failed_lookup_budget,
        top_noise_prefix_budget=top_noise_prefix_budget,
    )


def format_com6_forensics_markdown(
    report: Dict[str, Any],
    title: str = "NX789J COM6 Full-System Boot & Crash Forensics",
) -> str:
    """Format COM6 forensics verdict as concise GFM Markdown."""
    ver = str(report.get("verdict") or "FAIL")
    p0 = report.get("p0") or {}
    p1 = report.get("p1") or {}
    bc = report.get("boot_confirmations") or {}
    ul = p1.get("qcom_usb_loss") or {}
    cam = p1.get("camera") or {}

    strict_lbl = "strict-p1 (zero-P1 gate)" if report.get("strict_p1") else "standard (P0 fail-closed, P1 warn)"
    cam_ois_info = cam.get("cam_ois_sysctl") or {}
    lines = [
        f"# {title}",
        (
            f"- **Verdict**: **{ver}** | **Gate Mode**: `{strict_lbl}` | **Schema**: `{report.get('schema', COM6_FORENSICS_SCHEMA)}` | "
            f"**Source**: `{report.get('source', '-')}` ({report.get('lines_scanned', 0)} lines) | "
            f"**P0 Hard Fails**: `{report.get('p0_count', 0)}` | **P1 Alerts**: `{report.get('p1_count', 0)}` | "
            f"**USED_STOCK_SO**: `{report.get('stock_so_enforced')}`"
        ),
    ]
    if report.get("strict_p1") and report.get("strict_p1_blockers"):
        lines.append(f"- **Strict-P1 Blockers**: `{', '.join(report['strict_p1_blockers'])}`")
    lines.extend([
        "",
        "## P0 Hard Gate Summary (Fail-Closed)",
        "| Check | Count | Status | First Evidence |",
        "| --- | ---: | :---: | --- |",
        f"| Kernel `panic(` | {p0.get('panic_count', 0)} | **{'PASS' if p0.get('panic_count', 0) == 0 else 'FAIL'}** | {p0['unique_panics'][0]['message'][:110] if p0.get('unique_panics') else 'none'} |",
        f"| Critical Process Reboot | {len(p0.get('critical_reboots') or [])} | **{'PASS' if not p0.get('critical_reboots') else 'FAIL'}** | {', '.join(r['process'] + '@L' + str(r['line']) for r in (p0.get('critical_reboots') or [])[:3]) or 'none'} |",
        f"| `userabort:` / `hakios: crash` | {len(p0.get('useraborts') or [])}/{len(p0.get('hakios_crashes') or [])} | **{'PASS' if not (p0.get('useraborts') or p0.get('hakios_crashes')) else 'FAIL'}** | {(', '.join(sorted({x['process'] for x in (p0.get('useraborts') or []) + (p0.get('hakios_crashes') or [])}))) or 'none'} |",
        f"| Fatal Signal Exits (`SIGABRT/SEGV/BUS`) | {len(p0.get('fatal_signals') or [])} | **{'PASS' if not p0.get('fatal_signals') else 'FAIL'}** | {p0.get('fatal_process_counts') or 'none'} |",
        f"| Camera `USED_STOCK_SO (0x08)` / UDC | {cam.get('used_stock_so_bypass_events', 0) + cam.get('udc_dehaze_stock_so_bypass', 0)} bypass | **{'PASS' if report.get('stock_so_enforced') else 'FAIL'}** | exercised={cam.get('exercised', False)}, m3_ok={cam.get('used_stock_so_ok_events', 0)}, udc_ok={cam.get('udc_dehaze_ok_events', 0)}, udc_jetsam={len(cam.get('udc_dehaze_jetsam_rejects') or [])} |",
        "",
        "## P1 Subsystem Alerts",
        f"- **`bluetoothd` non-zero exits**: `{len(p1.get('bluetoothd_nonzero_exits') or [])}`"
        + (
            " — " + ", ".join(
                f"pid={b['pid']} ns={b['namespace']} code={b['code']} ran={b['ran_ms']}ms @L{b['line']}"
                for b in (p1.get("bluetoothd_nonzero_exits") or [])[:5]
            )
            if p1.get("bluetoothd_nonzero_exits")
            else ""
        ),
        f"- **`QCOM USB LOSS`**: events=`{ul.get('events', 0)}`, max `overflow={ul.get('max_overflow', 0)}`, `contention={ul.get('max_contention', 0)}`, `transport={ul.get('max_transport', 0)}`",
        f"- **`HakiosBaseband`**: `wms err={p1.get('baseband_wms_total', 0)}` (`unique={len(p1.get('baseband_wms_errors') or [])}`), `ssr={len(p1.get('baseband_ssr_events') or [])}`",
        (
            f"- **Camera Init / OIS / UDC**: `stock_so_init_rc_bad={len(cam.get('stock_so_init_rc_bad') or [])}`, "
            f"`ois_mode_zero_flagged={cam.get('ois_zero_flagged', False)}`, `ois_faults={len(cam.get('ois_faults') or [])}`, "
            f"`hw.nx789j_cam_ois={cam_ois_info.get('value')}` (`{cam_ois_info.get('encoding', 'none')}`), "
            f"`udc_ok={cam.get('udc_dehaze_ok_events', 0)}` `udc_jetsam_rejects={len(cam.get('udc_dehaze_jetsam_rejects') or [])}`"
        ),
    ])

    acm_list = p1.get("acm_aks_unsupported") or []
    if acm_list:
        lines.extend([
            "",
            "### Deduplicated ACM / AKS Unsupported Selectors",
            "| Component | Process | Kind | Opcode | Status | Count | First Line | Detail |",
            "| --- | --- | :---: | :---: | --- | ---: | ---: | --- |",
        ])
        for row in acm_list:
            lines.append(
                f"| `{row['component']}` | `{row['process']}` | `{row['kind']}` | `{row['opcode']}` "
                f"| {row['status']} | {row['count']} | L{row['first_line']} | {row.get('detail') or '-'} |"
            )

    wms_list = p1.get("baseband_wms_errors") or []
    if wms_list:
        lines.extend([
            "",
            "### Deduplicated `HakiosBaseband` `wms err` Inventory",
            "| CID | Msg | Err | Count | First Line |",
            "| ---: | :---: | :---: | ---: | ---: |",
        ])
        for w in wms_list:
            lines.append(f"| {w['cid']} | `{w['msg']}` | `{w['err']}` | {w['count']} | L{w['first_line']} |")

    lines.extend([
        "",
        "## Boot Confirmations",
        f"- **EffaceableStorage**: started=`{bc.get('effaceable_started')}` crypto_pass=`{bc.get('effaceable_crypto_pass')}` (L{bc.get('effaceable_line') or '-'})",
        f"- **GPU Normal-NC (`ring_nc`)**: ok=`{bc.get('gpu_ring_nc_ok')}` splash_zc=`{bc.get('gpu_splash_zc_pass')}` (L{bc.get('gpu_ring_nc_line') or '-'})",
        f"- **PSCI OSI**: init=`{bc.get('psci_init_seen')}` ldr_osi=`{bc.get('psci_ldr_osi')}` runtime_osi=`{bc.get('psci_runtime_osi')}` max_cl5=`{bc.get('psci_max_cl5')}` err=`{bc.get('psci_err')}`",
        f"- **Camera / Baseband / Wi-Fi**: dcam_ready=`{bc.get('dcam_ready')}` ois_hw=`{bc.get('dcam_ois_hw')}` cam3ad=`{bc.get('cam3ad_spawned')}` mpss_ms=`{bc.get('mpss_ready_ms')}` zero_lun5=`{bc.get('zero_lun5_writes')}` bb_svcs=`{bc.get('baseband_services')}` wifi_l1ss=`{bc.get('wifi_pcie_aspm_l1ss')}`",
        f"- **RedwoodMetal GPU Banner**: `{bc.get('redwood_metal_label') or '-'}` (`gpu29={bc.get('redwood_metal_gpu29', False)}`)",
    ])

    wf = report.get("cold_boot_waterfall")
    if isinstance(wf, dict) and wf.get("subsystems"):
        lines.extend([
            "",
            f"## 15-Subsystem Cold-Boot Waterfall (`{wf.get('subsystems_detected', 0)}/{wf.get('subsystems_total', 15)}` detected, launchd_span=`{wf.get('launchd_span_ms')}ms`, 1st_flip=`+{wf.get('first_frame_flip_rel_ms')}ms`, wifi=`+{wf.get('wifi_link_rel_ms')}ms`, bt=`+{wf.get('bt_ready_rel_ms')}ms`)",
            "| # | Subsystem | Phase | Ready Line | Rel to launchd | Explicit | Detail |",
            "| ---: | --- | --- | ---: | ---: | ---: | --- |",
        ])
        for i_s, sub in enumerate(wf["subsystems"], 1):
            rel_s = f"+{sub['launchd_rel_ms']} ms" if sub.get("launchd_rel_ms") is not None else "-"
            exp_s = f"{sub['explicit_duration_ms']:.0f} ms" if sub.get("explicit_duration_ms") is not None else "-"
            rln = f"L{sub['ready_line']}" if sub.get("ready_line") is not None else "-"
            lines.append(f"| {i_s} | {sub['name']} | `{sub['phase']}` | {rln} | {rel_s} | {exp_s} | {sub.get('detail') or '-'} |")

    rtg = report.get("runtime_anomaly_gates")
    if isinstance(rtg, dict):
        rgs = report.get("runtime_gate_summary") or {}
        lines.extend([
            "",
            f"## Runtime Anomaly, Live Sysctl & Noise Budget CI Gates (Wave 48/49, evaluated=`{rgs.get('evaluated', '-')}/{rgs.get('total', 10)}`, N/A=`{rgs.get('na', '-')}`)",
            "| Gate | Status | Detail |",
            "| --- | :---: | --- |",
        ])
        for gkey, glbl in (
            ("striping_dump_leak", "Camera StripingDump_OFE_*.txt Disk Leak"),
            ("batt_temp_discrepancy", "Battery batt_dc vs batt_c Delta (>3.0C P1)"),
            ("gpu_pre_wakes", "GPU pre_wakes Ratio (>20% WARN / >25% FAIL)"),
            ("sensor_accel_rate", "Stationary accel Rate (>50 Hz @ hz=20)"),
            ("com6_noise_and_launchd_budget", "COM6 Top Noise & launchd failed lookup Budget"),
            ("cam_ois_vcm_sync", "Camera OIS 5-State (ois_st) & VCM Sync (vcm_sync==1)"),
            ("iris_vpu_stats", "Iris VPU v3.5 Telemetry (faults==0 / hangs==0 / p010)"),
            ("minimac_img4_policy", "MiniMAC Policy (img4_cons_deny & sb_err==0)"),
            ("usb_cdc_stats", "USB-C DWC3 Telemetry (tx_err==0 / rx_err==0 / rx_ovf==0)"),
            ("gpu2_metal_fatal", "gpu2-metal Fatal Error COM6 Detector"),
        ):
            gv = rtg.get(gkey) or {}
            lines.append(f"| {glbl} | **{gv.get('status', 'N/A')}** | {gv.get('detail', '-')} |")
    return "\n".join(lines) + "\n"


def render_com6_forensics_html(
    report: Dict[str, Any],
    title: str = "NX789J COM6 Full-System Boot & Crash Forensics",
) -> str:
    """Render self-contained zero-CDN XSS-safe HTML5 report for COM6 forensics."""
    esc = lambda v: html.escape(str(v), quote=True)
    ver = str(report.get("verdict") or "FAIL").upper()
    b_cls = "badge-pass" if ver == "PASS" else ("badge-warn" if ver == "WARN" else "badge-fail")
    p0_rows = []
    for f in report.get("p0_findings") or []:
        p0_rows.append(
            f"<tr><td><span class='pill pill-fail'>P0</span></td>"
            f"<td><code>{esc(f.get('code', ''))}</code></td>"
            f"<td>{int(f.get('count', 0))}</td>"
            f"<td>L{esc(f.get('first_line', '-'))}</td>"
            f"<td>{esc(f.get('detail', ''))}</td></tr>"
        )
    if not p0_rows:
        p0_rows.append("<tr><td colspan='5' class='ok-row'>0 P0 crashes / panics / critical reboots detected.</td></tr>")

    p1_rows = []
    for w in report.get("p1_warnings") or []:
        p1_rows.append(
            f"<tr><td><span class='pill pill-warn'>P1</span></td>"
            f"<td><code>{esc(w.get('code', ''))}</code></td>"
            f"<td>{int(w.get('count', 0))}</td>"
            f"<td>{esc(w.get('detail', ''))}</td></tr>"
        )
    if not p1_rows:
        p1_rows.append("<tr><td colspan='4' class='ok-row'>0 P1 subsystem alerts detected.</td></tr>")

    bc = report.get("boot_confirmations") or {}
    bc_rows = "".join(
        f"<tr><td><b>{esc(lbl)}</b></td><td><code>{esc(bc.get(k))}</code></td></tr>"
        for k, lbl in (
            ("effaceable_started", "EffaceableStorage Started"),
            ("effaceable_crypto_pass", "EffaceableStorage Crypto Self-Test PASS"),
            ("gpu_ring_nc_ok", "GPU ring_nc=1/1 & rec_nc=1/1"),
            ("gpu_splash_zc_pass", "GPU splash_zc Probe PASS"),
            ("psci_init_seen", "PSCI SMP Init Seen"),
            ("psci_ldr_osi", "PSCI Loader OSI"),
            ("psci_runtime_osi", "PSCI Runtime OSI"),
            ("psci_max_cl5", "PSCI Max CL5 Count"),
            ("dcam_ready", "Camera dcam Ready"),
            ("dcam_ois_hw", "Camera DW9784 AF/OIS HW"),
            ("cam_ois_sysctl_value", "Camera hw.nx789j_cam_ois (int)"),
            ("cam3ad_spawned", "Camera cam3ad Spawned"),
            ("mpss_ready_ms", "MPSS Ready (ms)"),
            ("zero_lun5_writes", "ZERO LUN5 Writes Confirmed"),
            ("baseband_services", "HakiosBaseband Services Published"),
            ("wifi_pcie_aspm_l1ss", "WCN7860 PCIe ASPM/L1SS Armed"),
            ("redwood_metal_label", "RedwoodMetal GPU Banner"),
            ("redwood_metal_gpu29", "RedwoodMetal_gpu29 (G29-v58) Active"),
        )
    )

    wf_section = ""
    wf = report.get("cold_boot_waterfall")
    if isinstance(wf, dict) and wf.get("subsystems"):
        wf_rows = []
        for i_s, sub in enumerate(wf["subsystems"], 1):
            rel_s = f"+{sub['launchd_rel_ms']} ms" if sub.get("launchd_rel_ms") is not None else "-"
            rln = f"L{sub['ready_line']}" if sub.get("ready_line") is not None else "-"
            wf_rows.append(
                f"<tr><td>{i_s}</td><td><b>{esc(sub['name'])}</b></td><td><code>{esc(sub['phase'])}</code></td>"
                f"<td><code>{esc(rln)}</code></td><td><code>{esc(rel_s)}</code></td>"
                f"<td>{esc(sub.get('detail') or '-')}</td></tr>"
            )
        wf_section = (
            f"<section class=\"card\"><h2>15-Subsystem Cold-Boot Waterfall ({int(wf.get('subsystems_detected', 0))}/{int(wf.get('subsystems_total', 15))} detected)</h2>"
            "<table><thead><tr><th>#</th><th>Subsystem</th><th>Phase</th><th>Ready Line</th><th>Rel to launchd</th><th>Detail</th></tr></thead>"
            "<tbody>" + "\n".join(wf_rows) + "</tbody></table></section>\n"
        )

    rtg_section = ""
    rtg = report.get("runtime_anomaly_gates")
    if isinstance(rtg, dict):
        rtg_rows = []
        for gkey, glbl in (
            ("striping_dump_leak", "StripingDump_OFE_*.txt Disk Leak"),
            ("batt_temp_discrepancy", "Battery batt_dc vs batt_c Delta (>3.0C)"),
            ("gpu_pre_wakes", "GPU pre_wakes Ratio (>20% WARN / >25% FAIL)"),
            ("sensor_accel_rate", "Stationary accel Rate (>50 Hz @ hz=20)"),
            ("com6_noise_and_launchd_budget", "COM6 Top Noise & launchd failed lookup Budget"),
            ("cam_ois_vcm_sync", "Camera OIS 5-State (ois_st) & VCM Sync"),
            ("iris_vpu_stats", "Iris VPU v3.5 Telemetry (faults==0 / p010)"),
            ("minimac_img4_policy", "MiniMAC Policy (img4_cons_deny / sb_err==0)"),
            ("usb_cdc_stats", "USB-C DWC3 Telemetry (tx_err==0 / rx_err==0)"),
            ("gpu2_metal_fatal", "gpu2-metal Fatal Error COM6 Detector"),
        ):
            gv = rtg.get(gkey) or {}
            st = str(gv.get("status") or "N/A")
            pcls = "pill-fail" if st == "FAIL" else ("pill-warn" if st in ("WARN", "WARN_KNOWN") else "pill-ok")
            rtg_rows.append(
                f"<tr><td><b>{esc(glbl)}</b></td><td><span class='pill {pcls}'>{esc(st)}</span></td>"
                f"<td>{esc(gv.get('detail', '-'))}</td></tr>"
            )
        rtg_section = (
            "<section class=\"card\"><h2>Wave 48/49 Runtime Anomaly, Live Sysctl &amp; Noise Budget CI Gates</h2>"
            "<table><thead><tr><th>Gate</th><th>Status</th><th>Evidence</th></tr></thead>"
            "<tbody>" + "\n".join(rtg_rows) + "</tbody></table></section>\n"
        )

    css = (
        "body{margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1160px;margin:0 auto;}header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px;}"
        "h1{margin:0;font-size:1.5rem;color:#f8fafc;}h2{margin:0 0 10px 0;font-size:1.02rem;color:#38bdf8;}"
        ".badge-pass{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".badge-warn{background:#78350f;color:#fde68a;border:1px solid #f59e0b;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".badge-fail{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px;}"
        "table{width:100%;border-collapse:collapse;font-size:0.84rem;}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #334155;}"
        "th{color:#94a3b8;background:#162033;}code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,Consolas,monospace;font-size:0.82em;color:#cbd5e1;}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.74rem;font-weight:700;}"
        ".pill-fail{background:#7f1d1d;color:#fecaca;}.pill-warn{background:#78350f;color:#fde68a;}.pill-ok{background:#14532d;color:#86efac;}.ok-row{color:#86efac;text-align:center;padding:10px;}"
        "footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:18px;}"
    )
    strict_tag = " [STRICT-P1]" if report.get("strict_p1") else ""
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{esc(title)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{esc(title)}</h1><div>Schema: <code>{COM6_FORENSICS_SCHEMA}</code> | Source: <code>{esc(report.get('source', '-'))}</code> ({int(report.get('lines_scanned', 0))} lines) | Strict-P1: <code>{esc(bool(report.get('strict_p1')))}</code></div></div>"
        f"<div class=\"{b_cls}\">{esc(ver)}{esc(strict_tag)} (P0={int(report.get('p0_count', 0))}, P1={int(report.get('p1_count', 0))})</div></header>\n"
        "<section class=\"card\"><h2>P0 Hard Fail-Closed Findings</h2><table><thead><tr><th>Sev</th><th>Code</th><th>Count</th><th>First Line</th><th>Evidence</th></tr></thead>"
        "<tbody>" + "\n".join(p0_rows) + "</tbody></table></section>\n"
        "<section class=\"card\"><h2>P1 Subsystem Alerts</h2><table><thead><tr><th>Sev</th><th>Code</th><th>Count</th><th>Detail</th></tr></thead>"
        "<tbody>" + "\n".join(p1_rows) + "</tbody></table></section>\n"
        "<section class=\"card\"><h2>Boot Confirmations</h2><table><thead><tr><th>Subsystem Milestone</th><th>Observed Value</th></tr></thead>"
        "<tbody>" + bc_rows + "</tbody></table></section>\n"
        + wf_section
        + rtg_section
        + "<footer>Generated offline by scripts/cam_eval/com6_forensics.py (zero external assets).</footer>\n"
        "</div></body>\n</html>\n"
    )


def _make_offline_healthy_com6_log() -> str:
    return "\n".join([
        "hakios: psci_smp_init: CPU_SUSPEND feat=3 (0x3) psci_idle=2 osi=0(ldr=1) cl5=1 core0_idle=2 cl5_bright=2",
        "dcam: live: /dev/redwood-camera ready (major=19, 4-sensor on-demand: s0=OV02F10 1600x1200 s1=OV50E40 4096x3072+DW9784(af=1,ois=1) s2=OV16A1Q 2304x1728 s3=OV50D40 4096x3072, active=0 dma_held=0)",
        "MiniAppleEffaceableStorage: started (crypto_selftest=PASS, cap=3072B, max_lockers=32, path=/private/var/hakios-effaceable)",
        "dgpu: ring_nc=1/1 rec_nc=1/1 (scratch_nc=1)",
        "dgpu: splash_zc probe PASS (pa=0xff2ff000 done=1 fault=0 word=5a0c0de9)",
        "HakiosBaseband: published 23/23 services (fake_boot=1 bootstage=0 in_reset=1 mpss_probe=6 ipa_ep=4/1 a1_pt=1 asubs=0)",
        "mpss-m1: === START M1+M2 RESIDENT+UIM/NAS MPSS MODE (mode=6, keep=1, timeout=0s, ssr_max=3, ZERO LUN5 writes) ===",
        "mpss-m1:   boot #0 MPSS READY in 589 ms (hakios_mpss_state=1)",
        "com.apple.xpc.launchd|2026-12-08 06:49:11.158344 (user/501/com.redwood.cam3ad [13]) <Notice>: Successfully spawned cam3ad[13] because speculative",
        "com.apple.xpc.launchd|2026-12-08 06:49:11.165024 (user/501/com.redwood.thermald [16]) <Notice>: exited due to exit(0), ran for 36ms",
        "dcpu: governor: each CPU busy % over 10 s: 12 10 9 8 5 3 2 | psci c4=32567 cl5=1014(0/1014,d=0,osi=1) err=0(0) acv=1",
        "dwifi: ath12k: PCIe L1SS armed (en=0xf cm=70us tpo=100us): rp cap 0x461f ctl2 0x51; ep cap 0x461f ctl2 0x51",
        "cam3ad: M3_MF_STILL sid=6 cam_id=0 route=3 N=4+2 status=0 stock_so=1 ocl=0 stock_so_init_rc=0 mfnr_init_rc=0 flags=0x68 rss=218400KB svm=0KB",
        "dcam: dev=nx789j live_frames=24000 pd_frames=23500 exp_delay=2 ois_mode=1 live_err=0 pd_err=0",
    ]) + "\n"


def _make_offline_v58w17_failure_excerpt() -> str:
    """Verbatim sanitized structure of the 6 real anomaly classes caught in v58-wave17 COM6."""
    return _make_offline_healthy_com6_log() + "\n".join([
        "MiniAppleCredentialManager: bluetoothd[51] DRCS cmd 0x1a unsupported/rejected (inLen=16)",
        "QCOM USB LOSS overflow=0 contention=80 transport=0",
        "MiniAppleCredentialManager: coreauthd[128] DRCS cmd 0x33 unsupported/rejected (inLen=44)",
        "MiniAppleKeyStore: ctkd[127] selector 0x2b not implemented (scalars 1 in, 0 out; structure 132 in, 0 out)",
        "QCOM USB LOSS overflow=0 contention=218 transport=0",
        "MiniAppleKeyStore: dasd[80] selector 0x8e not implemented (scalars 1 in, 0 out; structure 0 in, 4096 out)",
        "userabort: backboardd[23] aborts, shared cache slide 0x1ae0c000; called from: 0x1b701e41a9ee6fcc",
        "hakios: crash backboardd[23] signal 6 pc 24dd201d0 lr 1fdca57dc sp 16ebb0ea0 far 0 esr 56000080 slide 1ae0c000",
        "com.apple.xpc.launchd|2026-12-08 06:49:16.211618 (user/501/com.apple.backboardd [23]) <Notice>: exited due to SIGABRT | sent by backboardd[23], ran for 5040ms",
        "MiniAppleKeyStore: sharingd[84] selector 0x39 not implemented (scalars 1 in, 0 out; structure 0 in, 4096 out)",
        "userabort: backboardd[167] aborts, shared cache slide 0x1ae0c000; called from: 0xd25c181a9ee6fcc",
        "hakios: crash backboardd[167] signal 6 pc 24dd201d0 lr 1fdca57dc sp 16f5e8ea0 far 0 esr 56000080 slide 1ae0c000",
        "com.apple.xpc.launchd|2026-12-08 06:49:25.659888 (user/501/com.apple.backboardd [167]) <Notice>: exited due to SIGABRT | sent by backboardd[167], ran for 4446ms",
        "com.apple.xpc.launchd|2026-12-08 06:49:28.110436 (user/501/com.apple.bluetoothd [51]) <Notice>: exited with exit reason (namespace: 28 code: 0x105) - (unknown reason), ran for 15967ms",
        "HakiosBaseband: wms err cid=1 msg=0x0020 err=0x0038 local=0",
        "HakiosBaseband: wms err cid=1 msg=0x0020 err=0x0038 local=0",
        "userabort: backboardd[200] aborts, shared cache slide 0x1ae0c000; called from: 0x3b42e081a9ee6fcc",
        "hakios: crash backboardd[200] signal 6 pc 24dd201d0 lr 1fdca57dc sp 16efe0ea0 far 0 esr 56000080 slide 1ae0c000",
        "com.apple.xpc.launchd|2026-12-08 06:49:36.474709 (user/501/com.apple.backboardd [200]) <Notice>: exited due to SIGABRT | sent by backboardd[200], ran for 4463ms",
        "com.apple.xpc.launchd|2026-12-08 06:49:36.474727 <Critical>: rebooting due to critical process crashes: backboardd",
        "QCOM USB LOSS overflow=0 contention=539 transport=0",
        "panic(cpu 0 caller 0xfffffff007eea840): Attempt to take mutex 0xfffffff00841d170 with preemption disabled (2) @lock_mtx.c:184",
        "ECID: 0000052445730001",
        "Panicked task 0xfffffff685ac1820: 0 pages, 90 threads: pid 0: kernel_task",
        "ufshc_v24_on_quiesce lr: 0xfffffff007394db4 fp: 0xfffffff346cd34d0",
    ]) + "\n"


def run_offline_com6_forensics_suite() -> Dict[str, Any]:
    """Deterministic CI self-test covering healthy COM6 PASS, P1 WARN vs strict FAIL & 7 P0/P1 negative guards."""
    scenarios: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    total_passed = 0
    total_failed = 0
    all_ok = True

    def _rec(name: str, cmap: Dict[str, bool]) -> None:
        nonlocal total_passed, total_failed, all_ok
        cp = sum(1 for v in cmap.values() if v)
        cf = len(cmap) - cp
        scenarios[name] = {"verdict": "PASS" if cf == 0 else "FAIL", "checks_passed": cp, "checks_failed": cf}
        total_passed += cp
        total_failed += cf
        all_ok = all_ok and (cf == 0)

    # Positive 1: Clean healthy boot log (incl. ssr_max=3 config & exit(0) zero-FP check)
    clean_log = _make_offline_healthy_com6_log()
    r_ok = analyze_com6_text(clean_log, source="healthy_v58w17b.log")
    ht_ok = render_com6_forensics_html(r_ok, title="Clean <script>x()</script>")
    md_ok = format_com6_forensics_markdown(r_ok)
    bc = r_ok["boot_confirmations"]
    _rec("healthy-v58w17b-boot-clean", {
        "verdict_pass": r_ok["verdict"] == "PASS" and r_ok["overall_pass"] is True,
        "zero_p0_p1": r_ok["p0_count"] == 0 and r_ok["p1_count"] == 0,
        "boot_confirmations_all_true": (
            bc["effaceable_started"] is True
            and bc["effaceable_crypto_pass"] is True
            and bc["gpu_ring_nc_ok"] is True
            and bc["gpu_splash_zc_pass"] is True
            and bc["psci_ldr_osi"] == 1
            and bc["psci_runtime_osi"] == 1
            and bc["dcam_ready"] is True
            and bc["cam3ad_spawned"] is True
            and bc["mpss_ready_ms"] == 589
            and bc["zero_lun5_writes"] is True
            and bc["wifi_pcie_aspm_l1ss"] is True
        ),
        "ssr_max_zero_fp": len(r_ok["p1"]["baseband_ssr_events"]) == 0,
        "html_xss_zero_cdn_pure_lf": (
            ht_ok.startswith("<!DOCTYPE html>")
            and "\r" not in ht_ok
            and "\r" not in md_ok
            and "<script>x()</script>" not in ht_ok
            and "&lt;script&gt;x()&lt;/script&gt;" in ht_ok
            and "http://" not in ht_ok.lower()
            and "https://" not in ht_ok.lower()
        ),
    })

    # Positive 2: P1-only log -> WARN (overall_pass=True) by default, FAIL under strict_p1=True
    p1_only_log = clean_log + "QCOM USB LOSS overflow=0 contention=42 transport=0\n"
    r_w = analyze_com6_text(p1_only_log, source="p1_only.log", strict_p1=False)
    r_ws = analyze_com6_text(p1_only_log, source="p1_only.log", strict_p1=True)
    _rec("p1-warn-default-vs-strict-fail", {
        "default_warn_pass": r_w["verdict"] == "WARN" and r_w["overall_pass"] is True and r_w["p1_count"] == 1,
        "strict_p1_fail": r_ws["verdict"] == "FAIL" and r_ws["overall_pass"] is False and "P1_QCOM_USB_LOSS" in r_ws["strict_p1_blockers"],
        "usb_loss_max_exact": r_w["p1"]["qcom_usb_loss"]["max_contention"] == 42,
    })

    # Positive 3 (Wave 43): hw.nx789j_cam_ois binary/ASCII int parsing + DW9784 OIS & UDC_DEHAZE guards
    ois_bin1 = parse_cam_ois_sysctl("\u0001")
    ois_bin4 = parse_cam_ois_sysctl(b"\x01\x00\x00\x00")
    ois_kv = parse_cam_ois_sysctl("hw.nx789j_cam_ois: 1")
    ois_bad = parse_cam_ois_sysctl("2")
    r_ois_ok = analyze_com6_text(
        clean_log
        + "live: sysctl hw.nx789j_cam_ois -> 1\n"
        + "live: DW9784 OIS mode switched -> 1 (OIS_ON, ois_mode=1 rb=0x0001)\n"
        + "cam3ad: UDC_DEHAZE 2304x1728 plane_abi=1 preset=default custom=0 roi=0[0,0,0,0] status=0 stock_so=1 stock_so_init_rc=0 42.3ms svm_live=0KB rss=248000KB\n",
        source="wave43_ois_udc_ok.log",
        strict_p1=True,
        cam_ois_sysctl="\u0001",
    )
    r_udc_j = analyze_com6_text(
        clean_log
        + "cam3ad: WARN UDC_DEHAZE Jetsam safe ceiling exceeded pre_rss=382000KB > 376832KB (status=-6 stock_so=0 stock_so_init_rc=0)\n",
        source="wave43_udc_jetsam.log",
    )
    _rec("wave43-cam-ois-int-and-udc-dehaze-guards", {
        "ois_bin_u0001_parsed": ois_bin1["valid"] and ois_bin1["value"] == 1 and ois_bin1["encoding"] == "raw_binary_le1",
        "ois_bin_le4_parsed": ois_bin4["valid"] and ois_bin4["value"] == 1 and ois_bin4["encoding"] == "raw_binary_le4",
        "ois_kv_parsed": ois_kv["valid"] and ois_kv["value"] == 1,
        "ois_out_of_range_rejected": not ois_bad["valid"] and ois_bad["value"] is None,
        "ois_and_udc_strict_p1_pass": r_ois_ok["verdict"] == "PASS" and r_ois_ok["overall_pass"] is True and r_ois_ok["p1"]["camera"]["udc_dehaze_ok_events"] == 1,
        "udc_jetsam_neg6_fail_closed": (
            not r_udc_j["overall_pass"]
            and "UDC_DEHAZE_JETSAM_REJECT" in r_udc_j["safety_breaches"]
            and r_udc_j["stock_so_enforced"] is False
        ),
    })

    # Positive 4 (Wave 48): 15-subsystem waterfall + RedwoodMetal_gpu29 (G29-v58) + all 5 clean anomaly gates
    w48_clean_log = "\n".join([
        "QCOM USB NCM init: en=1 rsn=0 eps=32/16",
        "pmap_startup() init/release time: 30101 microsec",
        "ufs: /dev/ufs_var (18432 MB) ready",
        "ddpu: ctl0 drives pipes 0x3 (3-slot ZC ready)",
        "MiniAppleKeyStore: started (crypto_selftest=PASS, kdf=argon2id 16384KiB x2)",
        "nxtouch: ready (rate 240 Hz)",
        "adsp: the audio DSP is being brought up beside the system's start (adsp=1)",
        "daudio: the DSP's audio framework is ready (after 5 tries)",
        "sensors: FastRPC sensorspd active (dom=1, ext4=1)",
        "sensors: Stage 2 auto-enabled (en=0x3, found=1/5)",
        "VKTEST: start (service PandoraAdrenoGpu)",
        "VKTEST: PASS (0 failures)",
        clean_log.rstrip("\n"),
        "com.apple.xpc.launchd|2026-12-08 17:34:08.953750 (system) <Notice>: entering ondemand mode",
        "com.apple.xpc.launchd|2026-12-08 17:34:09.126409 (user/501/com.apple.SpringBoard [11]) <Notice>: service spawned",
        "iris: firmware ready: vpu35_4v.mbn (2388680 B)",
        "4+G27-v58+G28-v58+G29-v58 + m2v 87a869f7+0001..0014+0096",
        "com.apple.xpc.launchd|2026-12-08 17:34:11.828062 (user/501) <Notice>: frame ready",
        "ddpu: 1 frames flipped (1 zero-copy, 0 not taken within 40 ms)",
        "apple80211: the station says: the link, 1",
        "com.apple.xpc.launchd|2026-12-08 17:34:15.646960 (user/501) <Notice>: bt ready",
        "bt: Stage 2 READY (baud=3200000, shared_rails_touched=0)",
    ]) + "\n"
    w48_clean_rt = {
        "striping_dump_files": 0,
        "striping_dump_kb": 0,
        "uptime_s": 1920,
        "sysctls": {
            "hw.nx789j_cpu_stats": "gov=1 batt_dc=390 soc_dc=450",
            "hw.nx789j_chg_thermal": "level=1 batt_c=39.0 pmic_wr=0",
            "hw.nx789j_gpu_stats": "ready=1 submits_r0=30000 submits_r1=333 pre_wakes=3200",
            "hw.nx789j_sensor_stats": "state=running hz=20 suids=[accel:424d(n=1,st=0,c=38400)] rpc=running(rerr=0)",
        },
    }
    r_w48 = analyze_com6_text(w48_clean_log, source="wave48_clean_w23e.log", strict_p1=True, runtime_telemetry=w48_clean_rt)
    _rec("wave48-waterfall-15sub-g29-and-5-gates-clean", {
        "strict_p1_pass": r_w48["verdict"] == "PASS" and r_w48["overall_pass"] is True,
        "waterfall_15_of_15": r_w48["cold_boot_waterfall"]["subsystems_total"] == 15 and r_w48["cold_boot_waterfall"]["subsystems_detected"] == 15,
        "redwood_metal_g29_detected": r_w48["boot_confirmations"]["redwood_metal_gpu29"] is True and r_w48["boot_confirmations"]["redwood_metal_label"] == "RedwoodMetal_gpu29 (G29-v58)",
        "all_5_gates_pass": all(r_w48["runtime_anomaly_gates"][k]["status"] == "PASS" for k in ("striping_dump_leak", "batt_temp_discrepancy", "gpu_pre_wakes", "sensor_accel_rate", "com6_noise_and_launchd_budget")),
    })

    # 12 Negative fail-closed guards (7 original + 5 Wave 48 real-silicon anomalies; ALL MUST BE CAUGHT)
    # 1. Full v58-wave17 real-silicon 6-class anomaly excerpt
    r_w17 = analyze_com6_text(_make_offline_v58w17_failure_excerpt(), source="v58_wave17_real_excerpt.log")
    g1 = (
        r_w17["verdict"] == "FAIL"
        and r_w17["overall_pass"] is False
        and r_w17["p0"]["panic_count"] == 1
        and r_w17["p0"]["quiesce_panic_hint"] is True
        and len(r_w17["p0"]["critical_reboots"]) == 1
        and r_w17["p0"]["fatal_process_counts"].get("com.apple.backboardd", {}).get("SIGABRT") == 3
        and len(r_w17["p1"]["bluetoothd_nonzero_exits"]) == 1
        and r_w17["p1"]["bluetoothd_nonzero_exits"][0]["code"] == "0x105"
        and len(r_w17["p1"]["acm_aks_unsupported"]) == 5
        and r_w17["p1"]["qcom_usb_loss"]["max_contention"] == 539
        and r_w17["p1"]["baseband_wms_total"] == 2
        and "0000052445730001" not in json.dumps(r_w17)
    )
    neg_guards["neg_v58w17_all_6_anomaly_classes"] = "CAUGHT" if g1 else "MISSED"

    # 2. Isolated kernel panic
    r_pan = analyze_com6_text(clean_log + "panic(cpu 3 caller 0xfffffff007123456): test fault @vm.c:99\n")
    neg_guards["neg_isolated_kernel_panic"] = "CAUGHT" if (not r_pan["overall_pass"] and "COM6_KERNEL_PANIC" in r_pan["safety_breaches"]) else "MISSED"

    # 3. Isolated SIGSEGV / SIGBUS
    r_sig = analyze_com6_text(clean_log + "com.apple.xpc.launchd|2026-12-08 06:50:00 (user/501/com.apple.SpringBoard [42]) <Notice>: exited due to SIGSEGV | sent by kernel[0], ran for 1200ms\n")
    neg_guards["neg_isolated_sigsegv_exit"] = "CAUGHT" if (not r_sig["overall_pass"] and r_sig["p0"]["fatal_process_counts"].get("com.apple.SpringBoard", {}).get("SIGSEGV") == 1) else "MISSED"

    # 4. Isolated critical process reboot
    r_cr = analyze_com6_text(clean_log + "com.apple.xpc.launchd|2026-12-08 <Critical>: rebooting due to critical process crashes: SpringBoard\n")
    neg_guards["neg_isolated_critical_reboot"] = "CAUGHT" if (not r_cr["overall_pass"] and "COM6_CRITICAL_PROCESS_REBOOT" in r_cr["safety_breaches"]) else "MISSED"

    # 5. Isolated userabort / hakios: crash
    r_hc = analyze_com6_text(clean_log + "hakios: crash mediaserverd[77] signal 10 pc 1234 lr 5678\n")
    neg_guards["neg_isolated_hakios_crash"] = "CAUGHT" if (not r_hc["overall_pass"] and "COM6_USERLAND_CRASH" in r_hc["safety_breaches"]) else "MISSED"

    # 6. Camera USED_STOCK_SO=0 bypass + stock_so_init_rc=-22
    bad_cam_log = clean_log.replace("stock_so=1", "stock_so=0").replace("flags=0x68", "flags=0x70").replace("stock_so_init_rc=0", "stock_so_init_rc=-22")
    r_cam = analyze_com6_text(bad_cam_log)
    neg_guards["neg_camera_stock_so_bypass_and_init_rc"] = "CAUGHT" if (
        not r_cam["overall_pass"]
        and r_cam["stock_so_enforced"] is False
        and "STOCK_SO_BYPASS_VIOLATION" in r_cam["safety_breaches"]
        and len(r_cam["p1"]["camera"]["stock_so_init_rc_bad"]) == 1
    ) else "MISSED"

    # 7. Effaceable missing kext + Camera OIS=0 under --strict-p1
    bad_p1 = clean_log.replace("ois_mode=1", "ois_mode=0") + "Can't find EffaceableStorage kext!\n"
    r_ep = analyze_com6_text(bad_p1, strict_p1=True)
    neg_guards["neg_effaceable_missing_and_ois_zero"] = "CAUGHT" if (
        not r_ep["overall_pass"]
        and r_ep["p1"]["camera"]["ois_zero_flagged"] is True
        and len(r_ep["p1"]["effaceable_errors"]) == 1
    ) else "MISSED"

    # 8. Wave 48 Gate 1: StripingDump_OFE_*.txt disk leak
    r_sd = analyze_com6_text(
        clean_log + "StripingDump_OFE_TITAN980_OFE_PIPELINE_BAYER_PROCESS_DS4_frame_1_Input.txt\n",
        strict_p1=True,
        runtime_telemetry={"striping_dump_files": 288, "striping_dump_kb": 115208},
    )
    neg_guards["neg_w48_striping_dump_disk_leak"] = "CAUGHT" if (
        not r_sd["overall_pass"]
        and "P1_CAMERA_STRIPING_DUMP_LEAK" in r_sd["strict_p1_blockers"]
        and r_sd["runtime_anomaly_gates"]["striping_dump_leak"]["file_count"] == 288
    ) else "MISSED"

    # 9. Wave 48 Gate 2: batt_dc vs batt_c real sensor discrepancy (> 3.0C P1) while allowing battmgr_tempcap=35 clamp
    r_bd_cap_ok = analyze_com6_text(
        clean_log,
        strict_p1=True,
        runtime_telemetry={"sysctls": {"hw.nx789j_cpu_stats": "batt_dc=400 batt_cap=35 btherm=1/1", "hw.nx789j_fan_stats": "batt_c=35"}},
    )
    r_bd_subcap = analyze_com6_text(
        clean_log,
        strict_p1=True,
        runtime_telemetry={"sysctls": {"hw.nx789j_cpu_stats": "batt_dc=360", "hw.nx789j_fan_stats": "batt_c=30"}},
    )
    r_bd_raw_bad = analyze_com6_text(
        clean_log,
        strict_p1=True,
        runtime_telemetry={"sysctls": {"hw.nx789j_cpu_stats": "batt_dc=400", "hw.nx789j_chg_thermal": "batt_c=35.0"}},
    )
    r_bd_runaway = analyze_com6_text(
        clean_log,
        strict_p1=True,
        runtime_telemetry={"sysctls": {"hw.nx789j_cpu_stats": "batt_dc=560", "hw.nx789j_fan_stats": "batt_c=35"}},
    )
    neg_guards["neg_w48_batt_dc_vs_batt_c_discrepancy"] = "CAUGHT" if (
        r_bd_cap_ok["overall_pass"]
        and r_bd_cap_ok["runtime_anomaly_gates"]["batt_temp_discrepancy"]["tempcap_clamped"] is True
        and not r_bd_subcap["overall_pass"]
        and "P1_BATT_TEMP_DISCREPANCY" in r_bd_subcap["strict_p1_blockers"]
        and not r_bd_raw_bad["overall_pass"]
        and "P1_BATT_TEMP_DISCREPANCY" in r_bd_raw_bad["strict_p1_blockers"]
        and not r_bd_runaway["overall_pass"]
        and "P1_BATT_TEMP_DISCREPANCY" in r_bd_runaway["strict_p1_blockers"]
    ) else "MISSED"

    # 10. Wave 48 Gate 3: GPU pre_wakes 23.97% WARN & 26.0% FAIL
    r_pw_w = analyze_com6_text(
        clean_log,
        strict_p1=False,
        runtime_telemetry={"sysctls": {"hw.nx789j_gpu_stats": "submits_r0=29000 submits_r1=1333 pre_wakes=7270"}},
    )
    r_pw_f = analyze_com6_text(
        clean_log,
        strict_p1=False,
        runtime_telemetry={"sysctls": {"hw.nx789j_gpu_stats": "submits_r0=29000 submits_r1=1333 pre_wakes=7887"}},
    )
    neg_guards["neg_w48_gpu_pre_wakes_warn_and_fail"] = "CAUGHT" if (
        r_pw_w["verdict"] == "WARN"
        and r_pw_w["runtime_anomaly_gates"]["gpu_pre_wakes"]["status"] == "WARN"
        and r_pw_f["verdict"] == "FAIL"
        and not r_pw_f["overall_pass"]
        and "GPU_PRE_WAKES_RATIO_FAIL" in r_pw_f["safety_breaches"]
    ) else "MISSED"

    # 11. Wave 48 Gate 4: Stationary accel rate 101.74 Hz > 50 Hz @ hz=20
    r_ac = analyze_com6_text(
        clean_log,
        strict_p1=True,
        runtime_telemetry={
            "uptime_s": 1920,
            "sysctls": {"hw.nx789j_sensor_stats": "hz=20 suids=[accel:424d(n=1,st=0,c=195339)] rpc=running(rerr=1(16:0x24:0x14))"},
        },
    )
    neg_guards["neg_w48_sensor_accel_rate_storm"] = "CAUGHT" if (
        not r_ac["overall_pass"]
        and "P1_SENSOR_ACCEL_RATE_ANOMALY" in r_ac["strict_p1_blockers"]
        and (r_ac["runtime_anomaly_gates"]["sensor_accel_rate"]["accel_rate_hz"] or 0.0) > 100.0
    ) else "MISSED"

    # 12. Wave 48 Gate 5: COM6 top noise prefix & launchd failed lookup budget overrun
    noisy_log = (
        clean_log
        + ("mobileassetd: AppleImage4 [DEBUG] queried property: iuob\n" * 405)
        + ("com.apple.xpc.launchd|2026-12-08 17:34:10.100000 (user/501) <Warning>: failed lookup: name = com.apple.nfcd.hwmanager, error = 3\n" * 405)
    )
    r_nl = analyze_com6_text(noisy_log, strict_p1=True)
    neg_guards["neg_w48_com6_noise_and_launchd_lookup_budget"] = "CAUGHT" if (
        not r_nl["overall_pass"]
        and "P1_COM6_TOP_NOISE_BUDGET" in r_nl["strict_p1_blockers"]
        and "P1_LAUNCHD_FAILED_LOOKUP_BUDGET" in r_nl["strict_p1_blockers"]
    ) else "MISSED"

    for st in neg_guards.values():
        if st == "CAUGHT":
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": COM6_FORENSICS_SCHEMA,
        "readonly": True,
        "mode": "offline-fixture-com6-forensics-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "stock_so_enforced": True,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "scenarios": scenarios,
        "negative_guards": neg_guards,
    }


def _make_offline_wave49_sysctls_text(*, active_cam: bool = True) -> str:
    """Verbatim NX789J `sysctl hw.nx789j_*` text fixture for zero-N/A Wave 48/49 live gate verification."""
    cam_line = (
        "dev=nx789j mode=0 state=running live=1 live_on=1 live_sensor=1 live_frames=520 "
        "vcm_ok=1 vcm_pos=512 ois_mode=1 pd_en=1 pd_frames=510 pd_err=0 live_err=0 "
        "dma_held=4 active=1 camcc=1/1 q=0 exp_delay=2 exp_w=64 exp_p=62 "
        "ois_en=1 ois_err=0 ois_fault=0 ois_ok=1 ois_cal=1 ois_last=1 ois_rb=0x0000 "
        "ois_rec=0/0 ois_srvoff=0 ois_rty=0 ois_dfr=0 ois_probe=1 ois_st=active vcm_sync=1"
        if active_cam
        else "dev=nx789j mode=0 state=idle live=1 live_on=0 live_sensor=0 live_frames=0 "
        "vcm_ok=0 vcm_pos=0 ois_mode=0 pd_en=0 pd_frames=0 pd_err=0 live_err=0 "
        "dma_held=0 active=0 camcc=0/0 q=0 exp_delay=2 exp_w=0 exp_p=0 "
        "ois_en=1 ois_err=0 ois_fault=0 ois_ok=0 ois_cal=0 ois_last=0 ois_rb=0xffff "
        "ois_rec=0/0 ois_srvoff=0 ois_rty=0 ois_dfr=0 ois_probe=0 ois_st=unprobed vcm_sync=0"
    )
    return "\n".join([
        "uptime_s: 1920",
        "striping_dump_files: 0",
        "striping_dump_kb: 0",
        "hw.nx789j_cpu_stats: gov=1 batt_dc=400 batt_cap=35 soc_dc=445 cl5_den=0",
        "hw.nx789j_fan_stats: mode=1 batt_c=35 rpm=0",
        "hw.nx789j_gpu_stats: ready=1 submits_r0=30000 submits_r1=333 pre_wakes=3200 slumber_bus_kbps=0",
        "hw.nx789j_sensor_stats: state=running hz=20 suids=[accel:424d(n=1,st=0,c=38400)] rpc=running(rerr=0)",
        f"hw.nx789j_cam_stats: {cam_line}",
        "hw.nx789j_cam_ois: 1",
        "hw.nx789j_iris_stats: fw=1 hw=1 active=0 enc_sess=2 dec_sess=1 p010_sess=1 enc_frames=240 dec_frames=120 p010_enc=60 p010_dec=30 faults=0 hangs=0 timeouts=0 oob_drops=0 corrupt_frames=0 smmu_tables=4 smmu_l3_batches=12 smmu_pages_mapped=512 smmu_tlb_syncs=24 smmu_tlb_fails=0 dma_live=0 rpmh_active=0 mc0_kbps=0 cmdq_bp=0 msgq_drops=0 reaped=0 last_err=0",
        "hw.nx789j_minimac_stats: sb_ext=1 log=0 img4_cons_deny=335 sb_ok=552/280 sb_err=0 req_mask=0x104190f6 priv_deny=0",
        "hw.nx789j_usb_stats: phase=4 spd=480 mps=512 trb=32 com7_rdy=1 open=1 gen=2 rx_bytes=4096 tx_bytes=65536 tx_chunks=128 tx_zlp=4 rx_pend=0 tx_pend=0 tx_spsc=0 tx_free=4096 ep9_act=0 zlp_pend=0 tx_err=0 rx_err=0 rx_ovf=0 irq_armed=1 susp=0 ncm_up=1 mtp_act=0",
        "[exit=0]",
    ]) + "\n"


def run_offline_wave49_suite() -> Dict[str, Any]:
    """Deterministic Wave 49 CI suite: `--sysctls-file` 0-N/A ingestion + 6 new telemetry gates & 8 fail-closed guards."""
    scenarios: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    total_passed = 0
    total_failed = 0
    all_ok = True

    def _rec(name: str, cmap: Dict[str, bool]) -> None:
        nonlocal total_passed, total_failed, all_ok
        cp = sum(1 for v in cmap.values() if v)
        cf = len(cmap) - cp
        scenarios[name] = {"verdict": "PASS" if cf == 0 else "FAIL", "checks_passed": cp, "checks_failed": cf}
        total_passed += cp
        total_failed += cf
        all_ok = all_ok and (cf == 0)

    clean_log = _make_offline_healthy_com6_log() + "4+G28-v58+G29-v58+G30-v58 + m2v 87a869f7+0001..0014+0096\n"
    rt_active = parse_sysctls_text(_make_offline_wave49_sysctls_text(active_cam=True))
    r_act = analyze_com6_text(clean_log, source="wave49_active_sysctls.log", strict_p1=True, runtime_telemetry=rt_active)
    rtg = r_act["runtime_anomaly_gates"]
    _rec("wave49-sysctls-file-zero-na-active-g30-pass", {
        "strict_p1_pass": r_act["verdict"] == "PASS" and r_act["overall_pass"] is True,
        "zero_na_all_10_gates": r_act["runtime_gate_summary"]["na"] == 0 and r_act["runtime_gate_summary"]["evaluated"] == 10 and r_act["runtime_gate_summary"]["zero_na"] is True,
        "all_10_gates_pass": all(g["status"] == "PASS" for g in rtg.values()),
        "gpu30_banner_detected": r_act["boot_confirmations"]["redwood_metal_gpu30"] is True and r_act["boot_confirmations"]["redwood_metal_label"] == "RedwoodMetal_gpu30 (G30-v58)",
        "cam_vcm_sync_1_ois_active": rtg["cam_ois_vcm_sync"]["vcm_sync"] == 1 and rtg["cam_ois_vcm_sync"]["ois_st"] == "active",
        "iris_p010_and_zero_faults": rtg["iris_vpu_stats"]["faults"] == 0 and rtg["iris_vpu_stats"]["p010_sess"] == 1,
        "minimac_img4_deny_parsed": rtg["minimac_img4_policy"]["img4_cons_deny"] == 335 and rtg["minimac_img4_policy"]["sb_err"] == 0,
        "usb_zero_tx_err": rtg["usb_cdc_stats"]["tx_err"] == 0 and rtg["usb_cdc_stats"]["com7_rdy"] == 1,
    })

    # Positive 2: Idle unprobed camera (ois_probe=0 ois_st=unprobed) zero-FP + known SBRendererService CIKernelMetalLib.h visibility
    rt_idle = parse_sysctls_text(_make_offline_wave49_sysctls_text(active_cam=False))
    ci_line = "gpu2-metal[SBRendererService 220]: problem: native-metal: newLibraryWithSource: program_source:420:10: fatal error: 'CIKernelMetalLib.h' file not found\n"
    r_idl = analyze_com6_text(clean_log + ci_line, source="wave49_idle_unprobed.log", strict_p1=True, strict_gpu2_metal=False, runtime_telemetry=rt_idle)
    _rec("wave49-idle-unprobed-ois-zero-fp-and-known-ci-header-vis", {
        "idle_unprobed_pass": r_idl["verdict"] == "PASS" and r_idl["runtime_anomaly_gates"]["cam_ois_vcm_sync"]["status"] == "PASS" and r_idl["runtime_anomaly_gates"]["cam_ois_vcm_sync"]["ois_st"] == "unprobed",
        "known_ci_header_inventoried": r_idl["runtime_anomaly_gates"]["gpu2_metal_fatal"]["status"] == "WARN_KNOWN" and r_idl["runtime_anomaly_gates"]["gpu2_metal_fatal"]["known_ci_header_fatal"] == 1,
        "zero_na": r_idl["runtime_gate_summary"]["na"] == 0,
    })

    # 8 Wave 49 Fail-Closed Negative Guards
    def _mut_rt(key: str, old: str, new: str) -> Dict[str, Any]:
        c = dict(rt_active)
        c["sysctls"] = dict(rt_active["sysctls"])
        c["sysctls"][key] = str(c["sysctls"][key]).replace(old, new)
        return c

    # 1. Active camera vcm_sync=0
    r_vs0 = analyze_com6_text(clean_log, strict_p1=True, runtime_telemetry=_mut_rt("hw.nx789j_cam_stats", "vcm_sync=1", "vcm_sync=0"))
    neg_guards["neg_w49_cam_active_vcm_sync_zero"] = "CAUGHT" if (not r_vs0["overall_pass"] and "P1_CAMERA_OIS_VCM_SYNC" in r_vs0["strict_p1_blockers"]) else "MISSED"

    # 2. Camera ois_st=fault
    r_oft = analyze_com6_text(clean_log, strict_p1=True, runtime_telemetry=_mut_rt("hw.nx789j_cam_stats", "ois_st=active", "ois_st=fault"))
    neg_guards["neg_w49_cam_ois_st_fault"] = "CAUGHT" if (not r_oft["overall_pass"] and "P1_CAMERA_OIS_VCM_SYNC" in r_oft["strict_p1_blockers"]) else "MISSED"

    # 3. Iris VPU faults=1 -> P0 fail-closed even when strict_p1=False!
    r_irf = analyze_com6_text(clean_log, strict_p1=False, runtime_telemetry=_mut_rt("hw.nx789j_iris_stats", "faults=0", "faults=1"))
    neg_guards["neg_w49_iris_vpu_fault_p0"] = "CAUGHT" if (not r_irf["overall_pass"] and r_irf["verdict"] == "FAIL" and "IRIS_VPU_HW_FAULT" in r_irf["safety_breaches"]) else "MISSED"

    # 4. Iris VPU timeouts=1 -> P1 alert under strict_p1=True
    r_irt = analyze_com6_text(clean_log, strict_p1=True, runtime_telemetry=_mut_rt("hw.nx789j_iris_stats", "timeouts=0", "timeouts=1"))
    neg_guards["neg_w49_iris_vpu_timeout_p1"] = "CAUGHT" if (not r_irt["overall_pass"] and "P1_IRIS_VPU_ERR" in r_irt["strict_p1_blockers"]) else "MISSED"

    # 5. MiniMAC img4_cons_deny=0 while mobileassetd AppleImage4 floods >=50 lines
    flood_log = clean_log + ("mobileassetd: AppleImage4 [DEBUG] queried property: iuob\n" * 60)
    r_mm0 = analyze_com6_text(flood_log, strict_p1=True, runtime_telemetry=_mut_rt("hw.nx789j_minimac_stats", "img4_cons_deny=335", "img4_cons_deny=0"))
    neg_guards["neg_w49_minimac_img4_cons_deny_zero_under_flood"] = "CAUGHT" if (not r_mm0["overall_pass"] and "P1_MINIMAC_IMG4_CONS_DENY_INACTIVE" in r_mm0["strict_p1_blockers"]) else "MISSED"

    # 6. MiniMAC sb_err=2
    r_mme = analyze_com6_text(clean_log, strict_p1=True, runtime_telemetry=_mut_rt("hw.nx789j_minimac_stats", "sb_err=0", "sb_err=2"))
    neg_guards["neg_w49_minimac_sb_err_nonzero"] = "CAUGHT" if (not r_mme["overall_pass"] and "P1_MINIMAC_SB_ERR" in r_mme["strict_p1_blockers"]) else "MISSED"

    # 7. USB CDC tx_err=3
    r_utx = analyze_com6_text(clean_log, strict_p1=True, runtime_telemetry=_mut_rt("hw.nx789j_usb_stats", "tx_err=0", "tx_err=3"))
    neg_guards["neg_w49_usb_cdc_tx_err_nonzero"] = "CAUGHT" if (not r_utx["overall_pass"] and "P1_USB_CDC_TX_ERR" in r_utx["strict_p1_blockers"]) else "MISSED"

    # 8. gpu2-metal unexpected fatal error (caught default strict_p1) AND known CIKernelMetalLib.h (caught under strict_gpu2_metal=True)
    unexp_g2 = clean_log + "gpu2-metal[backboardd 25]: problem: native-metal: newLibraryWithSource: program_source:12:1: fatal error: 'metal_stdlib' crash\n"
    r_g2u = analyze_com6_text(unexp_g2, strict_p1=True, runtime_telemetry=rt_active)
    r_g2s = analyze_com6_text(clean_log + ci_line, strict_p1=True, strict_gpu2_metal=True, runtime_telemetry=rt_active)
    neg_guards["neg_w49_gpu2_metal_fatal_unexpected_and_strict_ci_header"] = "CAUGHT" if (
        not r_g2u["overall_pass"]
        and "P1_GPU2_METAL_FATAL_ERROR" in r_g2u["strict_p1_blockers"]
        and not r_g2s["overall_pass"]
        and "P1_GPU2_METAL_FATAL_ERROR" in r_g2s["strict_p1_blockers"]
    ) else "MISSED"

    for st in neg_guards.values():
        if st == "CAUGHT":
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": COM6_FORENSICS_SCHEMA,
        "readonly": True,
        "mode": "offline-fixture-com6-forensics-wave49-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "stock_so_enforced": True,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "scenarios": scenarios,
        "negative_guards": neg_guards,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="NX789J read-only COM6 serial full-system boot & crash forensics verifier"
    )
    ap.add_argument("--com6-log", "--serial-log", dest="com6_log", type=pathlib.Path, help="Path to captured COM6 serial log")
    ap.add_argument("--offline-fixture", choices=("all", "wave49-all"), help="Run deterministic offline COM6 forensics CI suite")
    ap.add_argument("--strict-p1", action="store_true", help="Treat P1 subsystem alerts as FAIL (exit 2)")
    ap.add_argument("--strict-gpu2-metal", action="store_true", help="Also treat known SBRendererService CIKernelMetalLib.h gpu2-metal fatal errors as P1 blockers")
    ap.add_argument("--usb-loss-threshold", type=int, default=0, help="Warn threshold for QCOM USB LOSS counters (default: 0)")
    ap.add_argument("--cam-ois-sysctl", default=None, help="Optional hw.nx789j_cam_ois value (ASCII int or raw binary string)")
    ap.add_argument("--cam-ois-file", type=pathlib.Path, help="Optional file containing raw hw.nx789j_cam_ois capture bytes")
    ap.add_argument("--accept-json", type=pathlib.Path, help="Optional *accept*.json for Wave 48/49 runtime anomaly & sysctl gates")
    ap.add_argument("--sysctls-file", type=pathlib.Path, help="Optional raw `sysctl hw.nx789j_*` text (or JSON) dump for zero-N/A live anomaly gates")
    ap.add_argument("--launchd-lookup-budget", type=int, default=DEFAULT_LAUNCHD_FAILED_LOOKUP_BUDGET, help=f"Budget for launchd failed lookup count (default: {DEFAULT_LAUNCHD_FAILED_LOOKUP_BUDGET})")
    ap.add_argument("--noise-prefix-budget", type=int, default=DEFAULT_TOP_NOISE_PREFIX_BUDGET, help=f"Budget for single top non-launchd COM6 prefix lines (default: {DEFAULT_TOP_NOISE_PREFIX_BUDGET})")
    ap.add_argument("--json-out", type=pathlib.Path, help="Write structured JSON report (pure LF)")
    ap.add_argument("--md-out", type=pathlib.Path, help="Write concise Markdown summary (pure LF)")
    ap.add_argument("--html-out", type=pathlib.Path, help="Write zero-CDN offline HTML5 report (pure LF)")
    ap.add_argument("--json", action="store_true", help="Print JSON to stdout instead of Markdown")
    ap.add_argument("--fail-on-regression", action="store_true", help="Exit 2 when verdict is FAIL")
    args = ap.parse_args(argv)

    if args.offline_fixture in ("all", "wave49-all"):
        res = run_offline_com6_forensics_suite() if args.offline_fixture == "all" else run_offline_wave49_suite()
        out_txt = json.dumps(res, indent=2, ensure_ascii=False)
        print(out_txt)
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(out_txt + "\n", encoding="utf-8", newline="\n")
        return 0 if res["overall_pass"] else 2

    if args.com6_log is None:
        ap.error("Specify --com6-log PATH or --offline-fixture <all|wave49-all>")

    cam_ois_raw: Optional[Any] = args.cam_ois_sysctl
    if args.cam_ois_file is not None:
        cam_ois_raw = args.cam_ois_file.read_bytes()

    rt_obj = load_runtime_telemetry(args.accept_json, args.sysctls_file)

    rep = analyze_com6_file(
        args.com6_log,
        strict_p1=args.strict_p1,
        strict_gpu2_metal=args.strict_gpu2_metal,
        usb_loss_warn_threshold=args.usb_loss_threshold,
        cam_ois_sysctl=cam_ois_raw,
        runtime_telemetry=rt_obj,
        launchd_failed_lookup_budget=args.launchd_lookup_budget,
        top_noise_prefix_budget=args.noise_prefix_budget,
    )
    jtxt = json.dumps(rep, indent=2, ensure_ascii=False) + "\n"
    mtxt = format_com6_forensics_markdown(rep)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(jtxt, encoding="utf-8", newline="\n")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(mtxt, encoding="utf-8", newline="\n")
    if args.html_out:
        args.html_out.parent.mkdir(parents=True, exist_ok=True)
        args.html_out.write_text(render_com6_forensics_html(rep), encoding="utf-8", newline="\n")

    print(jtxt.rstrip() if args.json else mtxt.rstrip())
    if (args.fail_on_regression or args.strict_p1) and not rep["overall_pass"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
