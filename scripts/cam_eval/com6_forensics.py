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
  --com6-log PATH [--json-out PATH] [--md-out PATH] [--html-out PATH] [--strict-p1] [--fail-on-regression]
  --serial-log PATH [...]   (alias for --com6-log)
  --offline-fixture all
"""

from __future__ import annotations

import argparse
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


def analyze_com6_text(
    log_text: str,
    *,
    source: str = "<memory>",
    strict_p1: bool = False,
    usb_loss_warn_threshold: int = 0,
    cam_ois_sysctl: Optional[Any] = None,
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

    # Resolve hw.nx789j_cam_ois integer telemetry (external sysctl capture overrides log-only observation)
    if cam_ois_sysctl is not None:
        cam_ois_parsed = parse_cam_ois_sysctl(cam_ois_sysctl)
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
        },
        "boot_confirmations": boot_conf,
        "checks": checks,
    }


def analyze_com6_file(
    com6_path: pathlib.Path,
    *,
    strict_p1: bool = False,
    usb_loss_warn_threshold: int = 0,
    cam_ois_sysctl: Optional[Any] = None,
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
        usb_loss_warn_threshold=usb_loss_warn_threshold,
        cam_ois_sysctl=cam_ois_sysctl,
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
    ])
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
        )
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
        ".pill-fail{background:#7f1d1d;color:#fecaca;}.pill-warn{background:#78350f;color:#fde68a;}.ok-row{color:#86efac;text-align:center;padding:10px;}"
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
        "<footer>Generated offline by scripts/cam_eval/com6_forensics.py (zero external assets).</footer>\n"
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

    # 7 Negative fail-closed guards (ALL MUST BE CAUGHT)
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


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="NX789J read-only COM6 serial full-system boot & crash forensics verifier"
    )
    ap.add_argument("--com6-log", "--serial-log", dest="com6_log", type=pathlib.Path, help="Path to captured COM6 serial log")
    ap.add_argument("--offline-fixture", choices=("all",), help="Run deterministic offline COM6 forensics CI suite")
    ap.add_argument("--strict-p1", action="store_true", help="Treat P1 subsystem alerts as FAIL (exit 2)")
    ap.add_argument("--usb-loss-threshold", type=int, default=0, help="Warn threshold for QCOM USB LOSS counters (default: 0)")
    ap.add_argument("--cam-ois-sysctl", default=None, help="Optional hw.nx789j_cam_ois value (ASCII int or raw binary string)")
    ap.add_argument("--cam-ois-file", type=pathlib.Path, help="Optional file containing raw hw.nx789j_cam_ois capture bytes")
    ap.add_argument("--json-out", type=pathlib.Path, help="Write structured JSON report (pure LF)")
    ap.add_argument("--md-out", type=pathlib.Path, help="Write concise Markdown summary (pure LF)")
    ap.add_argument("--html-out", type=pathlib.Path, help="Write zero-CDN offline HTML5 report (pure LF)")
    ap.add_argument("--json", action="store_true", help="Print JSON to stdout instead of Markdown")
    ap.add_argument("--fail-on-regression", action="store_true", help="Exit 2 when verdict is FAIL")
    args = ap.parse_args(argv)

    if args.offline_fixture == "all":
        res = run_offline_com6_forensics_suite()
        out_txt = json.dumps(res, indent=2, ensure_ascii=False)
        print(out_txt)
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(out_txt + "\n", encoding="utf-8", newline="\n")
        return 0 if res["overall_pass"] else 2

    if args.com6_log is None:
        ap.error("Specify --com6-log PATH or --offline-fixture all")

    cam_ois_raw: Optional[Any] = args.cam_ois_sysctl
    if args.cam_ois_file is not None:
        cam_ois_raw = args.cam_ois_file.read_bytes()

    rep = analyze_com6_file(
        args.com6_log,
        strict_p1=args.strict_p1,
        usb_loss_warn_threshold=args.usb_loss_threshold,
        cam_ois_sysctl=cam_ois_raw,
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
