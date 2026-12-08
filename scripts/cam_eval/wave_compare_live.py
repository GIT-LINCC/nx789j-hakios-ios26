#!/usr/bin/env python3
"""NX789J Cross-Wave Real-Silicon Regression & Noise Comparator (`nx789j.wave.compare.v1`).

Strictly READ-ONLY & offline (zero device I/O, zero sysctl writes, zero LUN 5 / Slot B touches,
zero external CDN/JS/fonts, strict XSS escaping, and zero-PII ECID/MAC/BLE redaction).

Compares two real-silicon trial waves (accept JSON + COM6 serial log, e.g. `v58-wave17b` vs `v58-wave18`):
  1. Boot & COM6 Noise: `boot_to_com7_s`, total COM6 lines, Top noise prefix deltas (`adsp`, `apple80211`,
     `HakiosBaseband`, `periph-bt`, `dwifi`, `mpss-*`, `dgpu`, `bt`), `com6_forensics` P0/P1 & `strict_p1_blockers` diff.
  2. WCN7860 Wi-Fi 7 (`hw.nx789j_wifi_stats`): dynamic 35..48+ field parser, `hp_peak_kib` (target `63785 -> ~41372 KiB`),
     `hp_oom`, `hp_bad_frees`, `rddm`, `aspm_armed`, `l1ss`, `dark_wakes`, `ctrl_fast_flush`, `tx_drop`.
  3. SM8750 Thermal & PSCI (`hw.nx789j_cpu_stats` + COM6 `dcpu: governor:`): dynamic 48..51+ field parser,
     cold-boot peak junction temp (target `85.3°C -> <78°C`, sensor 104), settled `soc_dc`, `cl5_den` & `cl5_den_pct`.
  4. Core P0/P1 Closure & Camera Stock-First (`CAMERA_STOCK_PARITY_RULES.md`):
     `bluetoothd` non-zero exits (`2 -> 0`), `ACM/AKS` unsupported selectors (`6 -> 0`),
     `QCOM USB LOSS contention` (`52 -> 0`), `HakiosBaseband` `wms err`,
     `cam3ad` post-capture RSS (`555 MiB -> <368 MiB`), `USED_STOCK_SO (0x08)==1` (M3+UDC fail-closed),
     UDC `-6` Jetsam rejects (`== 0`), `hw.nx789j_cam_ois` integer (incl. raw binary `"\\u0001"`), `.ips` crashes (`== 0`).
  5. Wave 18/19 Platform Power, Peripheral & Targeted COM6 Noise Gates:
     `hw.nx789j_gpu_stats` (`slumber_bus_kbps` `2136718 -> 0 KB/s`, fail-closed `GPU_SLUMBER_DDR_BW_LEAK`),
     `hw.nx789j_usb_pd_stats` (`temp_dc` `-2730` sentinel -> `[-200..850] dC`, `pmic_wr == 0`),
     `hw.nx789j_usb_ncm_stats` (`tx_zc`/`rx_zc` Wave 23 zero-copy counters, `rx_drop`/`rx_err == 0`),
     `hw.nx789j_haptic_stats` (`dropped` `5 -> 0`, `broken == 0`),
     `hw.nx789j_effaceable` (`state: unloaded -> ok`, `crypto == ok`, `werr == 0`),
     plus 5-subsystem targeted COM6 noise reduction (`adsp`, `dgpu`, `MiniIOSurface`, `apple80211`, `periph-bt`).

Modes:
  --base-accept PATH --base-com6 PATH --cand-accept PATH --cand-com6 PATH [--base-label L1] [--cand-label L2] [...]
  --base-dir DIR --cand-dir DIR [--base-label L1] [--cand-label L2] [...]
  --wave-dirs [LABEL=]DIR1 [LABEL=]DIR2 [[LABEL=]DIR3 ...] [--json-out PATH] [--md-out PATH] [--html-out PATH]
  --offline-fixture {all,trend-all} [--json-out PATH] [--md-out PATH] [--html-out PATH] [--json]
"""

from __future__ import annotations

import argparse
import collections
import html
import json
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

THIS_DIR = pathlib.Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import com6_forensics as c6f  # noqa: E402
import verify_cam_m3_udc_live as m3u  # noqa: E402

WAVE_COMPARE_SCHEMA = "nx789j.wave.compare.v1"
WAVE_TREND_SCHEMA = "nx789j.wave.trend.v1"
JETSAM_CEILING_MB = 368.0
JETSAM_CEILING_KB = 368 * 1024
CL5_DEN_LOW_BASE_MAX = 30
CL5_DEN_LOW_BASE_MAX_DELTA = 15
USB_PD_TEMP_DC_MIN = -200
USB_PD_TEMP_DC_MAX = 850
_TARGETED_NOISE_PREFIXES = ("adsp", "dgpu", "MiniIOSurface", "apple80211", "periph-bt")

_M3_STILL_RSS_RE = re.compile(r"M3_MF_STILL\b[^\r\n]*?\brss=(\d+)\s*KB\b", re.I)
_M3_REL_RSS_RE = re.compile(r"M3_SESSION_RELEASE\b[^\r\n]*?\brss=(\d+)\s*KB->(\d+)\s*KB\b", re.I)
_MFNR_INIT_RSS_RE = re.compile(r"Stock\s+libmfnr_network\.so\b[^\r\n]*?\brss=(\d+)\s*KB->(\d+)\s*KB\b", re.I)
_M4_SHUTDOWN_RSS_RE = re.compile(r"(?:M4_STILL_SHUTDOWN|UDC_DEHAZE|UDC_STAGEB)\b[^\r\n]*?\brss=(\d+)\s*KB\b", re.I)
_XNN_KV_RE = re.compile(r"\bxnn=(\d+)/(\d+)\b", re.I)
_XNN_REPLACE_RE = re.compile(r"Replacing\s+(\d+)\s+out\s+of\s+(\d+)\s+node\(s\)\s+with\s+delegate\s+\(TfLiteXNNPackDelegate\)", re.I)
_CAM3AD_CRASH_RE = re.compile(r"cam3ad:\s*\[CRASH\s+sig=(\d+)\]", re.I)
_IRIS_RESULT_RE = re.compile(r"===\s*RESULT:\s*(ALL_PASS|PASS|FAILED|FAIL)\s*(?:\(\s*fails=(\d+)\s*\))?\s*===", re.I)
_IRIS_FAIL_LINE_RE = re.compile(r"^\s*FAIL\s+\[(?:vt|ioctl|reclaim)\b", re.M)

_PREFIX_RE = re.compile(r"^\s*(?:\[([A-Za-z0-9_.\-]+)\]|([A-Za-z0-9_.\-]+)\s*:)")
_HOTTEST_RE = re.compile(r"hottest\s+(\d+(?:\.\d+)?)\s*C(?:\s*\(sensor\s+(\d+)\))?", re.IGNORECASE)
_PSCI_CL5_D_RE = re.compile(r"\bpsci\s+c4=(\d+)\s+cl5=(\d+)\([^)]*d=(\d+)[^)]*\)")
_PS_CAM3AD_RE = re.compile(r"^\s*(\d+)\s+(\d+)\s+.*(?:cam3ad\b)", re.IGNORECASE)
_KV_TOKEN_RE = re.compile(r"^([A-Za-z0-9_]+)=(.+)$")
_TRACKED_NOISE_PREFIXES = (
    "adsp", "apple80211", "HakiosBaseband", "periph-bt", "dwifi",
    "mpss-tftp", "mpss-m1", "mpss-ipa", "dgpu", "dcam", "speaker", "bt",
    "mobileassetd", "redwood26", "MiniIOSurface", "MiniIOMobileFramebuffer",
)


def _try_int(v: str) -> Optional[int]:
    s = str(v).strip().rstrip("%")
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    except ValueError:
        return None


def _parse_kv_sysctl(raw: str) -> Dict[str, Any]:
    """Parse arbitrary space-separated `k=v` sysctl blobs (handles 35..60+ fields cleanly, zero PII)."""
    fields: Dict[str, str] = {}
    if not raw:
        return {"present": False, "field_count": 0, "fields": fields}
    txt = str(raw).strip()
    if ":" in txt and txt.split(":", 1)[0].strip().startswith("hw."):
        txt = txt.split(":", 1)[1].strip()
    for tok in txt.split():
        m = _KV_TOKEN_RE.match(tok)
        if not m:
            continue
        k = m.group(1)
        if k.lower() in ("ssid", "bssid", "mac", "ecid", "imsi", "imei", "iccid", "psk", "pmk"):
            continue
        fields[k] = m.group(2)
    return {"present": len(fields) > 0, "field_count": len(fields), "fields": fields}


def parse_wifi_stats_full(raw: str) -> Dict[str, Any]:
    """Parse full `hw.nx789j_wifi_stats` (35..48+ fields) including `hp_peak_kib` & DMA/ASPM safety counters."""
    kv = _parse_kv_sysctl(raw)
    f = kv["fields"]
    int_keys = (
        "stage", "state", "freq", "rssi", "aspm_armed", "l1ss",
        "hp_live", "hp_peak_kib", "hp_oom", "hp_bad_frees", "hp_reclaim_kib",
        "hot_resets", "cycles", "rddm", "burst_yields", "dark_wakes",
        "hs_caps", "dark_scan_ms", "dark_scan_coal", "scan_coal", "ctrl_fast_flush",
        "rx_pkts", "tx_pkts", "tx_drop", "tx_ring_full", "tx_bp_retry", "tx_bp_ok", "tx_oom",
        "roam_cnt", "rejoin_cnt", "disc_cnt", "link_loss", "deauth_cnt", "bmiss_cnt",
        "last_reason", "vdev_dirty",
    )
    out: Dict[str, Any] = {
        "present": kv["present"],
        "field_count": kv["field_count"],
    }
    for k in int_keys:
        if k in f:
            iv = _try_int(f[k])
            if iv is not None:
                out[k] = iv
    return out


def parse_cpu_stats_full(raw: str) -> Dict[str, Any]:
    """Parse full `hw.nx789j_cpu_stats` (48..51+ fields) including `soc_dc`, `cl5_den`, `dcl5_inh`, `tpress`."""
    kv = _parse_kv_sysctl(raw)
    f = kv["fields"]
    int_keys = (
        "gov", "profile", "busy0", "busy1", "gbusy", "soc_dc", "gpu_dc", "hot_s",
        "ddr_ib", "psci_c4", "cl5", "cl5_c0", "cl5_c1", "cl5_den", "osi",
        "wfiskip", "pbias", "c0_m", "c0_c4", "c0_cl5", "cl5_storm", "cl5_bright",
        "gov_eff", "batt_dc", "tpress", "bcap",
    )
    out: Dict[str, Any] = {
        "present": kv["present"],
        "field_count": kv["field_count"],
    }
    for k in int_keys:
        if k in f:
            iv = _try_int(f[k])
            if iv is not None:
                out[k] = iv
    if "soc_dc" in out:
        out["soc_temp_c"] = round(out["soc_dc"] / 10.0, 1)
    if "gpu_dc" in out:
        out["gpu_temp_c"] = round(out["gpu_dc"] / 10.0, 1)
    if "batt_dc" in out:
        out["batt_temp_c"] = round(out["batt_dc"] / 10.0, 1)
    if "dcl5_inh" in f:
        out["dcl5_inh"] = f["dcl5_inh"]
    if "perf_khz" in f and "/" in f["perf_khz"]:
        a, b = f["perf_khz"].split("/", 1)
        out["perf_cur_khz"] = _try_int(a)
        out["perf_max_khz"] = _try_int(b)
    if "prime_khz" in f and "/" in f["prime_khz"]:
        a, b = f["prime_khz"].split("/", 1)
        out["prime_cur_khz"] = _try_int(a)
        out["prime_max_khz"] = _try_int(b)
    return out


def parse_gpu_stats_full(raw: str) -> Dict[str, Any]:
    """Parse `hw.nx789j_gpu_stats` incl. Wave 20 slumber DDR BW leak (`slumber_bus_kbps` / `bus_kbps` fallback)."""
    kv = _parse_kv_sysctl(raw)
    f = kv["fields"]
    int_keys = (
        "slumber", "idle_bw", "bus", "bus_kbps", "slumber_bus_kbps",
        "sl_bw_blk", "scratch_nc", "splash_zc", "gpu_mhz", "gbusy",
        "faults", "hangs",
    )
    out: Dict[str, Any] = {"present": kv["present"], "field_count": kv["field_count"]}
    for k in int_keys:
        if k in f:
            iv = _try_int(f[k])
            if iv is not None:
                out[k] = iv
    # Pre-W20 silicon reports `slumber=1 idle_bw=1 bus_kbps=2136718` without `slumber_bus_kbps`;
    # normalize so Wave 17b -> Wave 20 tracks `2136718 -> 0 KB/s` accurately.
    eff_sl_kbps: Optional[int] = None
    if "slumber_bus_kbps" in out:
        eff_sl_kbps = int(out["slumber_bus_kbps"])
    elif "bus_kbps" in out and (out.get("slumber") == 1 or out.get("idle_bw") == 1):
        eff_sl_kbps = int(out["bus_kbps"])
    elif out.get("slumber") == 1 and out.get("bus") == 0:
        eff_sl_kbps = 0
    out["effective_slumber_bus_kbps"] = eff_sl_kbps
    return out


def parse_usb_pd_stats_full(raw: str) -> Dict[str, Any]:
    """Parse `hw.nx789j_usb_pd_stats` (`temp_dc` sentinel vs [-200..850] dC window, `pmic_wr == 0`)."""
    kv = _parse_kv_sysctl(raw)
    f = kv["fields"]
    int_keys = ("online", "temp_dc", "pmic_wr", "vbus_mv", "ibus_ma", "batt_deci_c", "soc", "chg_state", "pd_rev")
    out: Dict[str, Any] = {"present": kv["present"], "field_count": kv["field_count"]}
    for k in int_keys:
        if k in f:
            iv = _try_int(f[k])
            if iv is not None:
                out[k] = iv
    tdc = out.get("temp_dc")
    if tdc is not None:
        valid = bool(USB_PD_TEMP_DC_MIN <= int(tdc) <= USB_PD_TEMP_DC_MAX)
        out["temp_valid"] = valid
        out["temp_c"] = round(int(tdc) / 10.0, 1) if valid else None
    else:
        out["temp_valid"] = None
        out["temp_c"] = None
    return out


def parse_usb_ncm_stats_full(raw: str) -> Dict[str, Any]:
    """Parse `hw.nx789j_usb_ncm_stats` incl. Wave 23 zero-copy `tx_zc`/`rx_zc`, `rx_drop`, `rx_err`."""
    kv = _parse_kv_sysctl(raw)
    f = kv["fields"]
    int_keys = ("rx_pkt", "tx_pkt", "rx_drop", "rx_err", "tx_drop", "tx_err", "tx_zc", "rx_zc", "link_up")
    out: Dict[str, Any] = {"present": kv["present"], "field_count": kv["field_count"]}
    for k in int_keys:
        if k in f:
            iv = _try_int(f[k])
            if iv is not None:
                out[k] = iv
    if "tx_zc" in out or "rx_zc" in out:
        out["zc_total"] = int(out.get("tx_zc") or 0) + int(out.get("rx_zc") or 0)
    else:
        out["zc_total"] = None
    return out


def parse_haptic_stats_full(raw: str) -> Dict[str, Any]:
    """Parse `hw.nx789j_haptic_stats` (`dropped` 5->0, `broken == 0`, `off_res`, `tail`, `periods`)."""
    kv = _parse_kv_sysctl(raw)
    f = kv["fields"]
    int_keys = ("dropped", "broken", "off_res", "periods", "tail", "plays", "err", "fifo_ovf")
    out: Dict[str, Any] = {"present": kv["present"], "field_count": kv["field_count"]}
    for k in int_keys:
        if k in f:
            iv = _try_int(f[k])
            if iv is not None:
                out[k] = iv
    return out


def parse_effaceable_full(raw: str) -> Dict[str, Any]:
    """Parse `hw.nx789j_effaceable` (`state=unloaded->ok`, `crypto=ok`, `werr == 0`, `lockers`)."""
    kv = _parse_kv_sysctl(raw)
    f = kv["fields"]
    out: Dict[str, Any] = {"present": kv["present"], "field_count": kv["field_count"]}
    if "state" in f:
        st = str(f["state"]).strip().lower()
        out["state"] = st
        out["state_ok"] = (st == "ok")
    if "crypto" in f:
        cr = str(f["crypto"]).strip().lower()
        out["crypto"] = cr
        out["crypto_ok"] = (cr == "ok")
    for k in ("lockers", "werr", "rerr", "writes", "reads"):
        if k in f:
            iv = _try_int(f[k])
            if iv is not None:
                out[k] = iv
    return out


def analyze_com6_noise_and_thermal(com6_text: str) -> Dict[str, Any]:
    """Extract COM6 line count, Top noise prefix counts, cold-boot peak temp & PSCI CL5 DENIED from COM6."""
    lines = (com6_text or "").splitlines()
    prefix_counts: "collections.Counter[str]" = collections.Counter()
    max_temp_c: Optional[float] = None
    max_temp_sensor: Optional[int] = None
    min_temp_c: Optional[float] = None
    max_cl5: Optional[int] = None
    max_cl5_den: Optional[int] = None

    for ln in lines:
        m_p = _PREFIX_RE.match(ln)
        if m_p:
            tok = (m_p.group(1) or m_p.group(2) or "").strip()
            if tok and not tok.startswith("0x") and not tok.isdigit():
                prefix_counts[tok] += 1
        if "hottest " in ln:
            m_t = _HOTTEST_RE.search(ln)
            if m_t:
                tc = float(m_t.group(1))
                sens = int(m_t.group(2)) if m_t.group(2) else None
                if max_temp_c is None or tc > max_temp_c:
                    max_temp_c = round(tc, 1)
                    max_temp_sensor = sens
                if min_temp_c is None or tc < min_temp_c:
                    min_temp_c = round(tc, 1)
        if "psci c4=" in ln:
            m_c = _PSCI_CL5_D_RE.search(ln)
            if m_c:
                c5 = int(m_c.group(2))
                d5 = int(m_c.group(3))
                max_cl5 = max(max_cl5 or 0, c5)
                max_cl5_den = max(max_cl5_den or 0, d5)

    top_prefixes = [{"prefix": k, "lines": int(v)} for k, v in prefix_counts.most_common(15)]
    tracked_counts = {k: int(prefix_counts.get(k, 0)) for k in _TRACKED_NOISE_PREFIXES if prefix_counts.get(k, 0) > 0}
    return {
        "total_lines": len(lines),
        "top_prefixes": top_prefixes,
        "prefix_counts": dict(prefix_counts),
        "tracked_counts": tracked_counts,
        "cold_boot_max_temp_c": max_temp_c,
        "cold_boot_hottest_sensor": max_temp_sensor,
        "com6_min_temp_c": min_temp_c,
        "com6_max_cl5": max_cl5,
        "com6_max_cl5_den": max_cl5_den,
    }


def _find_sysctl_str(acc: Dict[str, Any], key: str, fallback_check_substr: str = "") -> str:
    sysctls = acc.get("sysctls") if isinstance(acc.get("sysctls"), dict) else {}
    if key in sysctls and sysctls[key] is not None:
        return str(sysctls[key])
    checks = acc.get("checks") if isinstance(acc.get("checks"), dict) else {}
    for ck, cv in checks.items():
        if fallback_check_substr and fallback_check_substr not in str(ck).lower():
            continue
        if isinstance(cv, dict):
            for subk in ("out", "stdout", key):
                if isinstance(cv.get(subk), str) and (key in cv[subk] or "=" in cv[subk]):
                    return str(cv[subk])
    return ""


def _collect_cam_log_blob(acc: Dict[str, Any], com6_text: str) -> str:
    """Gather all read-only camera / cam3ad logs across COM6, `camera_stock_so_ois` & `camera_m3_udc_b2b`."""
    checks = acc.get("checks") if isinstance(acc.get("checks"), dict) else {}
    parts: List[str] = [com6_text or ""]
    cam_so = checks.get("camera_stock_so_ois") if isinstance(checks.get("camera_stock_so_ois"), dict) else {}
    if cam_so.get("out"):
        parts.append(str(cam_so["out"]))
    cam_b2b = checks.get("camera_m3_udc_b2b") if isinstance(checks.get("camera_m3_udc_b2b"), dict) else {}
    for subk in ("logs", "out", "stdout", "rss_after_m3"):
        if cam_b2b.get(subk):
            parts.append(str(cam_b2b[subk]))
    return "\n".join(p for p in parts if p)


def parse_cam3ad_b2b_telemetry(acc: Dict[str, Any], com6_text: str) -> Dict[str, Any]:
    """Parse `cam3ad_m3_peak_rss_kb`, `cam3ad_post_release_rss_kb`, `cam3ad_xnnpack_applied` & daemon crashes."""
    blob = _collect_cam_log_blob(acc, com6_text)
    m3_still_kb = [int(x) for x in _M3_STILL_RSS_RE.findall(blob)]
    rel_matches = _M3_REL_RSS_RE.findall(blob)
    rel_pre_kb = [int(a) for a, _ in rel_matches]
    rel_post_kb = [int(b) for _, b in rel_matches]
    init_post_kb = [int(b) for _, b in _MFNR_INIT_RSS_RE.findall(blob)]
    post_other_kb = [int(x) for x in _M4_SHUTDOWN_RSS_RE.findall(blob)]

    m3_peak_kb: Optional[int] = None
    if m3_still_kb or rel_pre_kb:
        m3_peak_kb = max(m3_still_kb + rel_pre_kb)
    elif init_post_kb:
        m3_peak_kb = max(init_post_kb)

    post_rel_kb: Optional[int] = None
    if rel_post_kb:
        post_rel_kb = rel_post_kb[-1]
    elif post_other_kb:
        post_rel_kb = post_other_kb[-1]

    xnn_applied: Optional[int] = None
    xnn_nodes: Optional[str] = None
    m_rep = _XNN_REPLACE_RE.search(blob)
    if m_rep:
        xnn_nodes = f"{m_rep.group(1)}/{m_rep.group(2)}"
        if int(m_rep.group(1)) > 0:
            xnn_applied = 1
    xnn_kvs = _XNN_KV_RE.findall(blob)
    if xnn_kvs:
        # Use latest `xnn=<applied>/<failed>` token
        last_ok = int(xnn_kvs[-1][0])
        xnn_applied = 1 if last_ok > 0 else 0
    elif xnn_applied is None and "Created TensorFlow Lite XNNPACK delegate for CPU" in blob:
        xnn_applied = 1

    crashes = _CAM3AD_CRASH_RE.findall(blob)
    return {
        "cam3ad_m3_peak_rss_kb": m3_peak_kb,
        "cam3ad_post_release_rss_kb": post_rel_kb,
        "cam3ad_xnnpack_applied": xnn_applied,
        "cam3ad_xnnpack_nodes": xnn_nodes,
        "cam3ad_crash_count": len(crashes),
        "cam3ad_crash_sigs": [int(s) for s in crashes],
    }


def parse_iris_dec_test_result(acc: Dict[str, Any], com6_text: str) -> Dict[str, Any]:
    """Parse `iris_dec_test` pass/fail count (`iris_dec_test_fails`) from accept JSON & COM6."""
    checks = acc.get("checks") if isinstance(acc.get("checks"), dict) else {}
    iris_blk = checks.get("iris_dec_test") if isinstance(checks.get("iris_dec_test"), dict) else {}
    blob = "\n".join(
        str(x) for x in (iris_blk.get("out"), iris_blk.get("stdout"), com6_text) if x
    )
    rc_val = _try_int(str(iris_blk["rc"])) if iris_blk.get("rc") is not None else None

    m_res = _IRIS_RESULT_RE.findall(blob)
    if m_res:
        ver_s, fails_s = m_res[-1]
        ver_u = ver_s.upper()
        if fails_s:
            fails = int(fails_s)
        else:
            fails = 0 if ver_u in ("ALL_PASS", "PASS") else max(1, len(_IRIS_FAIL_LINE_RE.findall(blob)))
        return {"present": True, "fails": fails, "verdict": ver_u, "rc": rc_val}

    if iris_blk:
        fail_lines = len(_IRIS_FAIL_LINE_RE.findall(blob))
        if fail_lines > 0:
            return {"present": True, "fails": fail_lines, "verdict": "FAILED", "rc": rc_val}
        if rc_val is not None and rc_val != 0:
            return {"present": True, "fails": 1, "verdict": "FAILED", "rc": rc_val}
        if "ALL_PASS" in blob:
            return {"present": True, "fails": 0, "verdict": "ALL_PASS", "rc": rc_val}
    return {"present": False, "fails": None, "verdict": None, "rc": rc_val}


def _extract_ips_crash_count(acc: Dict[str, Any]) -> Optional[int]:
    """Extract `.ips` CrashReporter count from `ips_crash_count` (str/int), `ips_after_ui`, or `ips_crashes`."""
    checks = acc.get("checks") if isinstance(acc.get("checks"), dict) else {}
    for cand_v in (
        acc.get("ips_crash_count"),
        checks.get("ips_after_ui"),
        acc.get("ips_crashes"),
        checks.get("ips_crash_count"),
    ):
        if cand_v is None:
            continue
        if isinstance(cand_v, bool):
            continue
        if isinstance(cand_v, (int, float)):
            return int(cand_v)
        if isinstance(cand_v, dict):
            for sk in ("count", "ips_crash_count", "ips_crashes", "total"):
                if cand_v.get(sk) is not None:
                    iv = _try_int(str(cand_v[sk]))
                    if iv is not None:
                        return iv
        else:
            iv = _try_int(str(cand_v))
            if iv is not None:
                return iv
    return None


def _extract_cam3ad_rss_kb(
    acc: Dict[str, Any],
    com6_text: str,
    m3u_log: Dict[str, Any],
    b2b_tel: Optional[Dict[str, Any]] = None,
) -> Optional[int]:
    """Determine peak `cam3ad` RSS (KB) across M3/UDC logs, `camera_m3_udc_b2b`, accept JSON & `ps` snapshots."""
    candidates: List[int] = []
    if int(m3u_log.get("peak_rss_kb") or 0) > 0:
        candidates.append(int(m3u_log["peak_rss_kb"]))
    if isinstance(b2b_tel, dict):
        for k in ("cam3ad_m3_peak_rss_kb", "cam3ad_post_release_rss_kb"):
            if isinstance(b2b_tel.get(k), int) and b2b_tel[k] > 0:
                candidates.append(int(b2b_tel[k]))

    checks = acc.get("checks") if isinstance(acc.get("checks"), dict) else {}
    cam_blk = checks.get("camera_stock_so_ois") if isinstance(checks.get("camera_stock_so_ois"), dict) else {}
    if isinstance(cam_blk.get("cam3ad_peak_rss_kb"), (int, float)):
        candidates.append(int(cam_blk["cam3ad_peak_rss_kb"]))
    elif isinstance(cam_blk.get("cam3ad_peak_rss_mb"), (int, float)):
        candidates.append(int(round(float(cam_blk["cam3ad_peak_rss_mb"]) * 1024.0)))
    if isinstance(acc.get("cam3ad_peak_rss_kb"), (int, float)):
        candidates.append(int(acc["cam3ad_peak_rss_kb"]))
    elif isinstance(acc.get("cam3ad_peak_rss_mb"), (int, float)):
        candidates.append(int(round(float(acc["cam3ad_peak_rss_mb"]) * 1024.0)))

    # Scan `ps` output inside `camera_stock_so_ois.out`, `camera_m3_udc_b2b`, `procs_now`, `procs_t15`, `procs_t35`
    cam_b2b = checks.get("camera_m3_udc_b2b") if isinstance(checks.get("camera_m3_udc_b2b"), dict) else {}
    blobs = [
        str(cam_blk.get("out") or ""),
        str(cam_b2b.get("logs") or ""),
        str(cam_b2b.get("rss_after_m3") or ""),
        str(acc.get("procs_now") or ""),
        str(acc.get("procs_t15") or ""),
        str(acc.get("procs_t35") or ""),
        com6_text or "",
    ]
    for blob in blobs:
        for ln in blob.splitlines():
            m_ps = _PS_CAM3AD_RE.match(ln)
            if m_ps:
                candidates.append(int(m_ps.group(2)))
    return max(candidates) if candidates else None


def extract_wave_metrics(
    accept_obj: Optional[Dict[str, Any]],
    com6_text: str,
    *,
    label: str = "wave",
    source: str = "<memory>",
) -> Dict[str, Any]:
    """Extract normalized real-silicon KPIs from an accept JSON + COM6 serial log (strictly zero-PII)."""
    acc = accept_obj if isinstance(accept_obj, dict) else {}
    checks = acc.get("checks") if isinstance(acc.get("checks"), dict) else {}
    sysctls = acc.get("sysctls") if isinstance(acc.get("sysctls"), dict) else {}
    cam_blk = checks.get("camera_stock_so_ois") if isinstance(checks.get("camera_stock_so_ois"), dict) else {}

    # Raw hw.nx789j_cam_ois (prefer post-capture cam_ois_after, fallback to sysctls)
    cam_ois_raw: Any = cam_blk.get("cam_ois_after")
    if cam_ois_raw is None:
        cam_ois_raw = sysctls.get("hw.nx789j_cam_ois")
    cam_ois_parsed = c6f.parse_cam_ois_sysctl(cam_ois_raw)

    # Full COM6 forensics (default + strict-p1, incl. Wave 48 15-sub waterfall, G29-v58 & 5 runtime anomaly gates)
    c6_strict = c6f.analyze_com6_text(
        com6_text or "",
        source=source,
        strict_p1=True,
        cam_ois_sysctl=cam_ois_raw,
        runtime_telemetry=acc,
    )
    noise = analyze_com6_noise_and_thermal(com6_text or "")
    wf = c6_strict.get("cold_boot_waterfall") or {}
    rtg = c6_strict.get("runtime_anomaly_gates") or {}
    bc = c6_strict.get("boot_confirmations") or {}
    rm_info = wf.get("redwood_metal") or {}

    # Wi-Fi 7 stats (35..48+ fields)
    wifi_raw = _find_sysctl_str(acc, "hw.nx789j_wifi_stats", fallback_check_substr="wifi")
    wifi_p = parse_wifi_stats_full(wifi_raw)

    # CPU / thermal / PSCI stats (48..51+ fields)
    cpu_raw = _find_sysctl_str(acc, "hw.nx789j_cpu_stats", fallback_check_substr="dark")
    cpu_p = parse_cpu_stats_full(cpu_raw)

    # Wave 18/19 platform power & peripheral sysctls (GPU slumber BW, USB PD/NCM, Haptic, Effaceable)
    gpu_p = parse_gpu_stats_full(_find_sysctl_str(acc, "hw.nx789j_gpu_stats", fallback_check_substr="gpu"))
    usb_pd_p = parse_usb_pd_stats_full(_find_sysctl_str(acc, "hw.nx789j_usb_pd_stats", fallback_check_substr="usb_pd"))
    usb_ncm_p = parse_usb_ncm_stats_full(_find_sysctl_str(acc, "hw.nx789j_usb_ncm_stats", fallback_check_substr="usb_ncm"))
    haptic_p = parse_haptic_stats_full(_find_sysctl_str(acc, "hw.nx789j_haptic_stats", fallback_check_substr="haptic"))
    eff_p = parse_effaceable_full(_find_sysctl_str(acc, "hw.nx789j_effaceable", fallback_check_substr="effaceable"))

    # Camera stats + combined M3/UDC logs from COM6, `camera_stock_so_ois` & `camera_m3_udc_b2b`
    cam_stats_raw = str(cam_blk.get("cam_stats_after") or sysctls.get("hw.nx789j_cam_stats") or "")
    cam_stats_p = m3u.parse_cam_stats_extended(cam_stats_raw)
    combined_cam_log = _collect_cam_log_blob(acc, com6_text or "")
    m3u_log = m3u.parse_cam3ad_m3_udc_log(combined_cam_log)
    cam_b2b_tel = parse_cam3ad_b2b_telemetry(acc, com6_text or "")
    iris_test = parse_iris_dec_test_result(acc, com6_text or "")

    cam_exercised = bool(
        len(m3u_log["m3_events"]) > 0
        or len(m3u_log["m3_non_stock_warns"]) > 0
        or len(m3u_log["udc_events"]) > 0
        or len(m3u_log["udc_jetsam_rejects"]) > 0
        or len(m3u_log["udc_unavailable_errors"]) > 0
        or cam_b2b_tel["cam3ad_m3_peak_rss_kb"] is not None
        or cam_b2b_tel["cam3ad_crash_count"] > 0
    )
    used_stock_so_enforced = bool(
        c6_strict["stock_so_enforced"]
        and (m3u_log["m3_bypass_count"] == 0)
        and (m3u_log["udc_bypass_count"] == 0)
        and (len(m3u_log["udc_jetsam_rejects"]) == 0)
    ) if cam_exercised else bool(c6_strict["stock_so_enforced"])

    cam3ad_rss_kb = _extract_cam3ad_rss_kb(acc, com6_text or "", m3u_log, b2b_tel=cam_b2b_tel)
    cam3ad_rss_mb = round(cam3ad_rss_kb / 1024.0, 1) if cam3ad_rss_kb is not None else None

    # Cold-boot peak temperature: prefer COM6 dcpu peak, fallback to settled soc_dc
    cold_max_c = noise["cold_boot_max_temp_c"]
    if cold_max_c is None and cpu_p.get("soc_temp_c") is not None:
        cold_max_c = float(cpu_p["soc_temp_c"])

    # PSCI cl5 & cl5_den: prefer hw.nx789j_cpu_stats, fallback to COM6 max
    cl5_val = cpu_p.get("cl5") if cpu_p.get("cl5") is not None else noise["com6_max_cl5"]
    cl5_den_val = cpu_p.get("cl5_den") if cpu_p.get("cl5_den") is not None else noise["com6_max_cl5_den"]
    cl5_den_pct: Optional[float] = None
    if cl5_val is not None and cl5_den_val is not None and (cl5_val + cl5_den_val) > 0:
        cl5_den_pct = round(100.0 * float(cl5_den_val) / float(cl5_val + cl5_den_val), 2)

    # Boot latency
    boot_s: Optional[float] = None
    for bk in ("boot_to_com7_s", "boot_s", "cold_boot_s"):
        if acc.get(bk) is not None:
            boot_s = round(float(acc[bk]), 1)
            break

    # CrashReporter `.ips` count (supports top-level string/int `ips_crash_count`, `ips_after_ui`, `ips_crashes`)
    ips_crashes = _extract_ips_crash_count(acc)

    p1 = c6_strict["p1"]
    acm_list = p1["acm_aks_unsupported"]
    tn_breakdown = {tp_k: int(noise["prefix_counts"].get(tp_k, 0)) for tp_k in _TARGETED_NOISE_PREFIXES}
    tn_total = sum(tn_breakdown.values())

    # Wi-Fi DMA peak KiB: prefer hw.nx789j_wifi_stats, fallback to COM6 `dwifi: ath12k: still up (DMA N KiB peak)`
    wifi_hp_peak_kib = wifi_p.get("hp_peak_kib")
    if wifi_hp_peak_kib is None and bc.get("wifi_dma_peak_kib") is not None:
        wifi_hp_peak_kib = int(bc["wifi_dma_peak_kib"])

    g1_sd = rtg.get("striping_dump_leak") or {}
    g2_bt = rtg.get("batt_temp_discrepancy") or {}
    g3_pw = rtg.get("gpu_pre_wakes") or {}
    g4_ac = rtg.get("sensor_accel_rate") or {}
    g5_nl = rtg.get("com6_noise_and_launchd_budget") or {}

    return {
        "label": str(label),
        "trial": str(acc.get("trial") or label),
        "git_commit": str(acc.get("git_commit") or "")[:7] or None,
        "boot_to_com7_s": boot_s,
        "com6_total_lines": noise["total_lines"],
        "targeted_5_noise_lines": tn_total,
        "targeted_5_noise_breakdown": tn_breakdown,
        "com6_top_prefixes": noise["top_prefixes"],
        "com6_prefix_counts": noise["prefix_counts"],
        "com6_p0_count": int(c6_strict["p0_count"]),
        "com6_p1_count": int(c6_strict["p1_count"]),
        "com6_panic_count": int(c6_strict["p0"]["panic_count"]),
        "com6_fatal_signals": len(c6_strict["p0"]["fatal_signals"]),
        "strict_p1_blockers": list(c6_strict["strict_p1_blockers"]),
        "bluetoothd_exits": len(p1["bluetoothd_nonzero_exits"]),
        "acm_aks_unique": len(acm_list),
        "acm_aks_total": sum(int(r.get("count") or 0) for r in acm_list),
        "usb_loss_events": int(p1["qcom_usb_loss"]["events"]),
        "usb_loss_max_contention": int(p1["qcom_usb_loss"]["max_contention"]),
        "usb_loss_max_overflow": int(p1["qcom_usb_loss"]["max_overflow"]),
        "usb_loss_max_transport": int(p1["qcom_usb_loss"]["max_transport"]),
        "bb_wms_total": int(p1["baseband_wms_total"]),
        "bb_wms_unique": len(p1["baseband_wms_errors"]),
        "bb_ssr_count": len(p1["baseband_ssr_events"]),
        "wifi": wifi_p,
        "wifi_field_count": int(wifi_p["field_count"]),
        "wifi_hp_peak_kib": wifi_hp_peak_kib,
        "wifi_hp_oom": wifi_p.get("hp_oom"),
        "wifi_hp_bad_frees": wifi_p.get("hp_bad_frees"),
        "wifi_rddm": wifi_p.get("rddm"),
        "wifi_aspm_armed": wifi_p.get("aspm_armed"),
        "wifi_l1ss": wifi_p.get("l1ss"),
        "cpu": cpu_p,
        "cpu_field_count": int(cpu_p["field_count"]),
        "cold_boot_max_temp_c": cold_max_c,
        "cold_boot_hottest_sensor": noise["cold_boot_hottest_sensor"],
        "settled_soc_temp_c": cpu_p.get("soc_temp_c"),
        "cl5": cl5_val,
        "cl5_den": cl5_den_val,
        "cl5_den_pct": cl5_den_pct,
        "cam_ois_sysctl": cam_ois_parsed,
        "cam_ois_value": cam_ois_parsed["value"],
        "cam_stats": cam_stats_p,
        "cam_ois_mode": cam_stats_p.get("ois_mode"),
        "cam_exp_delay": cam_stats_p.get("exp_delay"),
        "cam_exercised": cam_exercised,
        "cam_used_stock_so_enforced": used_stock_so_enforced,
        "cam_m3_events": len(m3u_log["m3_events"]),
        "cam_udc_events": len(m3u_log["udc_events"]),
        "cam_udc_jetsam_neg6": len(m3u_log["udc_jetsam_rejects"]),
        "cam3ad_peak_rss_kb": cam3ad_rss_kb,
        "cam3ad_peak_rss_mb": cam3ad_rss_mb,
        "cam3ad_m3_peak_rss_kb": cam_b2b_tel["cam3ad_m3_peak_rss_kb"],
        "cam3ad_post_release_rss_kb": cam_b2b_tel["cam3ad_post_release_rss_kb"],
        "cam3ad_xnnpack_applied": cam_b2b_tel["cam3ad_xnnpack_applied"],
        "cam3ad_xnnpack_nodes": cam_b2b_tel["cam3ad_xnnpack_nodes"],
        "cam3ad_crash_count": cam_b2b_tel["cam3ad_crash_count"],
        "iris_dec_test_fails": iris_test["fails"],
        "iris_dec_test_verdict": iris_test["verdict"],
        "ips_crash_count": ips_crashes,
        "ips_crashes": ips_crashes,
        "gpu": gpu_p,
        "gpu_slumber_bus_kbps": gpu_p.get("effective_slumber_bus_kbps"),
        "gpu_sl_bw_blk": gpu_p.get("sl_bw_blk"),
        "gpu_scratch_nc": gpu_p.get("scratch_nc"),
        "gpu_splash_zc": gpu_p.get("splash_zc"),
        "usb_pd": usb_pd_p,
        "usb_pd_temp_dc": usb_pd_p.get("temp_dc"),
        "usb_pd_temp_c": usb_pd_p.get("temp_c"),
        "usb_pd_temp_valid": usb_pd_p.get("temp_valid"),
        "usb_pd_pmic_wr": usb_pd_p.get("pmic_wr"),
        "usb_ncm": usb_ncm_p,
        "usb_ncm_tx_zc": usb_ncm_p.get("tx_zc"),
        "usb_ncm_rx_zc": usb_ncm_p.get("rx_zc"),
        "usb_ncm_zc_total": usb_ncm_p.get("zc_total"),
        "usb_ncm_rx_drop": usb_ncm_p.get("rx_drop"),
        "usb_ncm_rx_err": usb_ncm_p.get("rx_err"),
        "haptic": haptic_p,
        "haptic_dropped": haptic_p.get("dropped"),
        "haptic_broken": haptic_p.get("broken"),
        "haptic_off_res": haptic_p.get("off_res"),
        "haptic_tail": haptic_p.get("tail"),
        "haptic_periods": haptic_p.get("periods"),
        "effaceable": eff_p,
        "eff_state": eff_p.get("state"),
        "eff_state_ok": eff_p.get("state_ok"),
        "eff_crypto": eff_p.get("crypto"),
        "eff_crypto_ok": eff_p.get("crypto_ok"),
        "eff_werr": eff_p.get("werr"),
        "eff_lockers": eff_p.get("lockers"),
        # Wave 48: RedwoodMetal G29-v58, 15-subsystem waterfall & 5 runtime anomaly gates
        "redwood_metal_label": rm_info.get("label"),
        "redwood_metal_gpu_gen": rm_info.get("gpu_gen"),
        "redwood_metal_gpu29": bool(rm_info.get("is_gpu29")),
        "cold_boot_waterfall_detected": wf.get("subsystems_detected"),
        "cold_boot_waterfall_total": wf.get("subsystems_total", 15),
        "first_frame_flip_rel_ms": wf.get("first_frame_flip_rel_ms"),
        "wifi_link_rel_ms": wf.get("wifi_link_rel_ms"),
        "bt_ready_rel_ms": wf.get("bt_ready_rel_ms"),
        "mpss_ready_ms": wf.get("mpss_ready_ms"),
        "striping_dump_files": g1_sd.get("file_count"),
        "striping_dump_kb": g1_sd.get("total_kb"),
        "batt_temp_delta_c": g2_bt.get("effective_delta_c"),
        "batt_temp_raw_delta_c": g2_bt.get("delta_c"),
        "batt_tempcap_clamped": bool(g2_bt.get("tempcap_clamped", False)),
        "batt_dc_c": g2_bt.get("batt_dc_c"),
        "batt_c": g2_bt.get("batt_c"),
        "gpu_pre_wakes": g3_pw.get("pre_wakes"),
        "gpu_submits_total": g3_pw.get("submits_total"),
        "gpu_pre_wakes_pct": g3_pw.get("pre_wakes_pct"),
        "sensor_hz": g4_ac.get("hz"),
        "sensor_accel_rate_hz": g4_ac.get("accel_rate_hz"),
        "sensor_rerr": g4_ac.get("rerr"),
        "top_noise_prefix": g5_nl.get("top_prefix_name"),
        "top_noise_prefix_lines": g5_nl.get("top_prefix_lines"),
        "mobileassetd_lines": g5_nl.get("mobileassetd_lines"),
        "redwood26_lines": g5_nl.get("redwood26_lines"),
        "launchd_failed_lookup_total": g5_nl.get("launchd_failed_lookup_total"),
        "launchd_failed_lookup_unique": g5_nl.get("launchd_failed_lookup_unique"),
        "launchd_failed_activation_total": g5_nl.get("launchd_failed_activation_total"),
    }


def _pct_delta(base_v: Optional[float], cand_v: Optional[float]) -> Optional[float]:
    if base_v is None or cand_v is None or base_v == 0:
        return None
    return round(100.0 * (cand_v - base_v) / abs(base_v), 1)


def compare_waves(
    base: Dict[str, Any],
    cand: Dict[str, Any],
    *,
    max_boot_regress_s: float = 3.0,
    max_temp_regress_c: float = 2.0,
    max_wifi_peak_regress_pct: float = 5.0,
    max_com6_lines_regress_pct: float = 15.0,
) -> Dict[str, Any]:
    """Compare two extracted wave snapshots and produce a fail-closed regression/improvement verdict."""
    rows: List[Dict[str, Any]] = []
    blocking_reasons: List[str] = []
    safety_breaches: List[str] = []
    improvements: List[str] = []
    regressed_metrics: List[str] = []

    def _add_num(
        key: str,
        label: str,
        category: str,
        b_val: Optional[float],
        c_val: Optional[float],
        *,
        unit: str = "",
        lower_is_better: bool = True,
        target: str = "",
        hard_max: Optional[float] = None,
        hard_breach_code: Optional[str] = None,
        regress_abs_tol: float = 0.0,
        regress_pct_tol: float = 0.0,
        allow_increase: bool = False,
    ) -> None:
        delta: Optional[float] = None
        pct: Optional[float] = None
        status = "N/A"
        if b_val is not None and c_val is not None:
            delta = round(c_val - b_val, 2)
            if isinstance(b_val, int) and isinstance(c_val, int):
                delta = int(c_val - b_val)
            pct = _pct_delta(float(b_val), float(c_val))

        if hard_max is not None and c_val is not None and c_val > hard_max:
            status = "BREACH"
            code = hard_breach_code or f"BREACH_{key.upper()}"
            if code not in safety_breaches:
                safety_breaches.append(code)
            blocking_reasons.append(f"{code}:{key}={c_val}{unit}(>{hard_max}{unit})")
            regressed_metrics.append(key)
        elif b_val is not None and c_val is not None:
            if c_val == b_val:
                status = "UNCHANGED"
            elif lower_is_better:
                if c_val < b_val:
                    status = "IMPROVED"
                    improvements.append(f"{key}({b_val}->{c_val}{unit})")
                else:
                    inc_abs = float(c_val - b_val)
                    inc_pct = (100.0 * inc_abs / abs(float(b_val))) if b_val != 0 else 100.0
                    if (not allow_increase) and inc_abs > regress_abs_tol and inc_pct > regress_pct_tol:
                        status = "REGRESSED"
                        blocking_reasons.append(f"REGRESSED_{key.upper()}:{b_val}->{c_val}{unit}")
                        regressed_metrics.append(key)
                    else:
                        status = "UNCHANGED"
            else:
                if c_val > b_val:
                    status = "IMPROVED"
                    improvements.append(f"{key}({b_val}->{c_val}{unit})")
                elif not allow_increase:
                    status = "REGRESSED"
                    blocking_reasons.append(f"REGRESSED_{key.upper()}:{b_val}->{c_val}{unit}")
                    regressed_metrics.append(key)
                else:
                    status = "UNCHANGED"
        elif c_val is not None:
            status = "UNCHANGED"

        rows.append({
            "key": key,
            "label": label,
            "category": category,
            "base": b_val,
            "cand": c_val,
            "delta": delta,
            "delta_pct": pct,
            "unit": unit,
            "target": target,
            "status": status,
        })

    # 1. Boot & COM6 Forensics
    _add_num("boot_to_com7_s", "Cold Boot to COM7", "boot", base["boot_to_com7_s"], cand["boot_to_com7_s"], unit="s", lower_is_better=True, target="<60s", regress_abs_tol=max_boot_regress_s)
    _add_num("com6_total_lines", "COM6 Serial Total Lines", "noise", base["com6_total_lines"], cand["com6_total_lines"], unit=" lines", lower_is_better=True, target="lower", regress_pct_tol=max_com6_lines_regress_pct)
    _add_num("com6_p0_count", "COM6 P0 Hard Fails", "forensics", base["com6_p0_count"], cand["com6_p0_count"], lower_is_better=True, target="0", hard_max=0, hard_breach_code="COM6_P0_REGRESSION")
    _add_num("com6_p1_count", "COM6 P1 Subsystem Alerts", "forensics", base["com6_p1_count"], cand["com6_p1_count"], lower_is_better=True, target="0")

    # 2. P1 Closure Targets (BT / ACM-AKS / USB LOSS / Baseband WMS)
    _add_num("bluetoothd_exits", "bluetoothd Non-Zero Exits", "p1_closure", base["bluetoothd_exits"], cand["bluetoothd_exits"], lower_is_better=True, target="2 -> 0")
    _add_num("acm_aks_unique", "ACM/AKS Unsupported Selectors", "p1_closure", base["acm_aks_unique"], cand["acm_aks_unique"], lower_is_better=True, target="6 -> 0")
    _add_num("usb_loss_max_contention", "QCOM USB LOSS Max Contention", "p1_closure", base["usb_loss_max_contention"], cand["usb_loss_max_contention"], lower_is_better=True, target="52 -> 0")
    _add_num("bb_wms_total", "HakiosBaseband wms err Total", "p1_closure", base["bb_wms_total"], cand["bb_wms_total"], lower_is_better=True, target="-> 0")

    # 3. Wi-Fi 7 (`hw.nx789j_wifi_stats`)
    _add_num("wifi_hp_peak_kib", "Wi-Fi DMA Heap Peak (hp_peak_kib)", "wifi", base["wifi_hp_peak_kib"], cand["wifi_hp_peak_kib"], unit=" KiB", lower_is_better=True, target="63785 -> ~41372 KiB", regress_pct_tol=max_wifi_peak_regress_pct)
    _add_num("wifi_field_count", "hw.nx789j_wifi_stats Fields Parsed", "wifi", base["wifi_field_count"], cand["wifi_field_count"], lower_is_better=False, target=">=35 (up to 48)", allow_increase=True)
    _add_num("wifi_hp_bad_frees", "Wi-Fi DMA Bad Frees", "wifi", base["wifi_hp_bad_frees"], cand["wifi_hp_bad_frees"], lower_is_better=True, target="0", hard_max=0, hard_breach_code="WIFI_DMA_HEAP_BAD_FREE")
    _add_num("wifi_hp_oom", "Wi-Fi DMA OOM", "wifi", base["wifi_hp_oom"], cand["wifi_hp_oom"], lower_is_better=True, target="0", hard_max=0, hard_breach_code="WIFI_DMA_HEAP_OOM")
    _add_num("wifi_rddm", "Wi-Fi RDDM Crashes", "wifi", base["wifi_rddm"], cand["wifi_rddm"], lower_is_better=True, target="0", hard_max=0, hard_breach_code="WIFI_RDDM_CRASH")

    # 4. CPU Thermal & PSCI (`hw.nx789j_cpu_stats`)
    _add_num("cold_boot_max_temp_c", "Cold-Boot Peak Junction Temp", "thermal", base["cold_boot_max_temp_c"], cand["cold_boot_max_temp_c"], unit="°C", lower_is_better=True, target="85.3 -> <78°C", regress_abs_tol=max_temp_regress_c)
    # Low-baseline PSCI CL5 DENIED jitter tolerance: when cand <= 30 and delta <= 15 (e.g. 13 -> 27),
    # do NOT false-alarm REGRESSED_CL5_DEN; preserve strict regression blocking above low baseline!
    cl5_b, cl5_c = base["cl5_den"], cand["cl5_den"]
    cl5_low_jitter_ok = bool(
        cl5_b is not None
        and cl5_c is not None
        and cl5_c > cl5_b
        and cl5_c <= CL5_DEN_LOW_BASE_MAX
        and (cl5_c - cl5_b) <= CL5_DEN_LOW_BASE_MAX_DELTA
    )
    _add_num("cl5_den", "PSCI CL5 DENIED (cl5_den)", "power", cl5_b, cl5_c, lower_is_better=True, target="lower (<=30, d<=15 jitter-ok)", regress_pct_tol=10.0, allow_increase=cl5_low_jitter_ok)
    _add_num("cpu_field_count", "hw.nx789j_cpu_stats Fields Parsed", "power", base["cpu_field_count"], cand["cpu_field_count"], lower_is_better=False, target=">=48", allow_increase=True)

    # 5. Camera Stock-First (`cam3ad` RSS < 368 MiB, USED_STOCK_SO=1, UDC -6 == 0, OIS, .ips == 0)
    # Transitioning from lazy-idle base (`cam_exercised=False`, e.g. 36.5 MiB) OR a base where `cam3ad`
    # crashed before completing M3 (`cam3ad_crash_count > 0` / `cam_m3_events == 0`, e.g. wave21 120.6 MiB)
    # to an active completed M3+UDC candidate (< 368 MiB) is NOT an RSS regression;
    # the hard fail-closed ceiling (`< 368 MiB`) ALWAYS remains enforced!
    cam_lazy_to_active = bool(
        cand["cam_exercised"]
        and (
            (not base["cam_exercised"])
            or ((base.get("cam3ad_crash_count") or 0) > 0 and (cand.get("cam3ad_crash_count") or 0) == 0)
            or (int(base.get("cam_m3_events") or 0) == 0 and int(cand.get("cam_m3_events") or 0) > 0)
        )
    )
    _add_num(
        "cam3ad_peak_rss_mb",
        "cam3ad Post-Capture Peak RSS",
        "camera",
        base["cam3ad_peak_rss_mb"],
        cand["cam3ad_peak_rss_mb"],
        unit=" MiB",
        lower_is_better=True,
        target="555 -> <368 MiB",
        hard_max=JETSAM_CEILING_MB - 0.01,
        hard_breach_code="CAM3AD_JETSAM_OVER_368MB",
        regress_abs_tol=16.0,
        allow_increase=cam_lazy_to_active,
    )
    _add_num(
        "cam3ad_m3_peak_rss_kb",
        "cam3ad M3 MFNR Peak RSS (KB)",
        "camera",
        base.get("cam3ad_m3_peak_rss_kb"),
        cand.get("cam3ad_m3_peak_rss_kb"),
        unit=" KB",
        lower_is_better=True,
        target="<376832 KB (<368 MiB)",
        hard_max=JETSAM_CEILING_KB - 1,
        hard_breach_code="CAM3AD_M3_JETSAM_OVER_368MB",
        regress_abs_tol=16384.0,
        allow_increase=cam_lazy_to_active,
    )
    xnn_b, xnn_c = base.get("cam3ad_xnnpack_applied"), cand.get("cam3ad_xnnpack_applied")
    xnn_status = "N/A"
    if xnn_c is not None:
        if xnn_c == 1 and (xnn_b is None or xnn_b == 0):
            xnn_status = "IMPROVED"
            improvements.append(f"cam3ad_xnnpack_applied({xnn_b}->1)")
        elif xnn_b == 1 and xnn_c == 0:
            xnn_status = "REGRESSED"
            blocking_reasons.append("REGRESSED_CAM3AD_XNNPACK_APPLIED:1->0")
            regressed_metrics.append("cam3ad_xnnpack_applied")
        else:
            xnn_status = "UNCHANGED"
    rows.append({
        "key": "cam3ad_xnnpack_applied",
        "label": "cam3ad TFLite XNNPACK Delegate",
        "category": "camera",
        "base": xnn_b,
        "cand": xnn_c,
        "delta": (xnn_c - xnn_b) if (xnn_b is not None and xnn_c is not None) else None,
        "delta_pct": None,
        "unit": "",
        "target": "1 (XNNPACK active)",
        "status": xnn_status,
    })
    _add_num("cam3ad_crash_count", "cam3ad Daemon Crash Signals", "camera", base.get("cam3ad_crash_count"), cand.get("cam3ad_crash_count"), lower_is_better=True, target="0", hard_max=0, hard_breach_code="CAM3AD_DAEMON_CRASH")
    _add_num("cam_udc_jetsam_neg6", "Camera UDC -6 Jetsam Rejects", "camera", base["cam_udc_jetsam_neg6"], cand["cam_udc_jetsam_neg6"], lower_is_better=True, target="0", hard_max=0, hard_breach_code="UDC_DEHAZE_JETSAM_REJECT")
    _add_num("iris_dec_test_fails", "Iris VPU iris_dec_test Fails", "video", base.get("iris_dec_test_fails"), cand.get("iris_dec_test_fails"), lower_is_better=True, target="0 (ALL_PASS)", hard_max=0, hard_breach_code="IRIS_DEC_TEST_FAIL")
    _add_num("ips_crash_count", "CrashReporter .ips Crashes", "stability", base.get("ips_crash_count", base.get("ips_crashes")), cand.get("ips_crash_count", cand.get("ips_crashes")), lower_is_better=True, target="0", hard_max=0, hard_breach_code="IPS_CRASH_DETECTED")

    # Boolean / exact Stock-First & OIS invariants
    so_b, so_c = bool(base["cam_used_stock_so_enforced"]), bool(cand["cam_used_stock_so_enforced"])
    so_status = "BREACH" if not so_c else ("IMPROVED" if (not so_b and so_c) else "UNCHANGED")
    if not so_c:
        if "STOCK_SO_BYPASS_VIOLATION" not in safety_breaches:
            safety_breaches.append("STOCK_SO_BYPASS_VIOLATION")
        blocking_reasons.append("STOCK_SO_BYPASS_VIOLATION:cand_used_stock_so_enforced=False")
        regressed_metrics.append("cam_used_stock_so_enforced")
    elif not so_b and so_c:
        improvements.append("cam_used_stock_so_enforced(False->True)")
    rows.append({
        "key": "cam_used_stock_so_enforced",
        "label": "Camera USED_STOCK_SO (0x08) M3+UDC",
        "category": "camera",
        "base": so_b,
        "cand": so_c,
        "delta": None,
        "delta_pct": None,
        "unit": "",
        "target": "True (fail-closed)",
        "status": so_status,
    })

    ois_b, ois_c = base["cam_ois_value"], cand["cam_ois_value"]
    ois_status = "UNCHANGED"
    if ois_b == 0 and ois_c == 1:
        ois_status = "IMPROVED"
        improvements.append("cam_ois_value(0->1)")
    elif ois_b == 1 and ois_c == 0:
        ois_status = "REGRESSED"
        blocking_reasons.append("REGRESSED_CAM_OIS:1->0")
        regressed_metrics.append("cam_ois_value")
    elif ois_c is None and ois_b is None:
        ois_status = "N/A"
    rows.append({
        "key": "cam_ois_value",
        "label": "Camera hw.nx789j_cam_ois (int)",
        "category": "camera",
        "base": ois_b,
        "cand": ois_c,
        "delta": (ois_c - ois_b) if (ois_b is not None and ois_c is not None) else None,
        "delta_pct": None,
        "unit": "",
        "target": "1",
        "status": ois_status,
    })

    # 6. Wave 18/19 GPU Slumber DDR BW, USB PD/NCM, Haptic & Effaceable Gates
    _add_num(
        "gpu_slumber_bus_kbps",
        "GPU Slumber DDR Bus BW",
        "gpu",
        base.get("gpu_slumber_bus_kbps"),
        cand.get("gpu_slumber_bus_kbps"),
        unit=" KB/s",
        lower_is_better=True,
        target="2136718 -> 0 KB/s",
        hard_max=0,
        hard_breach_code="GPU_SLUMBER_DDR_BW_LEAK",
    )
    _add_num(
        "usb_pd_pmic_wr",
        "USB PD PMIC Writes (RO Gate)",
        "usb_pd",
        base.get("usb_pd_pmic_wr"),
        cand.get("usb_pd_pmic_wr"),
        lower_is_better=True,
        target="0 (strictly read-only)",
        hard_max=0,
        hard_breach_code="PMIC_WRITE_VIOLATION",
    )

    pd_tb, pd_tc = base.get("usb_pd_temp_dc"), cand.get("usb_pd_temp_dc")
    pd_vb, pd_vc = base.get("usb_pd_temp_valid"), cand.get("usb_pd_temp_valid")
    pd_status = "N/A"
    if pd_tc is not None:
        if pd_vc is False:
            pd_status = "BREACH"
            if "USB_PD_TEMP_SENTINEL_INVALID" not in safety_breaches:
                safety_breaches.append("USB_PD_TEMP_SENTINEL_INVALID")
            blocking_reasons.append(
                f"USB_PD_TEMP_SENTINEL_INVALID:usb_pd_temp_dc={pd_tc}(outside [{USB_PD_TEMP_DC_MIN}..{USB_PD_TEMP_DC_MAX}] dC)"
            )
            regressed_metrics.append("usb_pd_temp_dc")
        elif pd_vb is False and pd_vc is True:
            pd_status = "IMPROVED"
            improvements.append(f"usb_pd_temp_dc({pd_tb}->{pd_tc} dC valid)")
        else:
            pd_status = "UNCHANGED"
    elif pd_tb is not None:
        pd_status = "N/A"
    rows.append({
        "key": "usb_pd_temp_dc",
        "label": "USB PD Die/Batt Temp (temp_dc)",
        "category": "usb_pd",
        "base": pd_tb,
        "cand": pd_tc,
        "delta": (int(pd_tc) - int(pd_tb)) if (pd_tb is not None and pd_tc is not None and pd_vb is True and pd_vc is True) else None,
        "delta_pct": None,
        "unit": " dC",
        "target": f"[{USB_PD_TEMP_DC_MIN}..{USB_PD_TEMP_DC_MAX}] dC (no -2730)",
        "status": pd_status,
    })

    ncm_zb, ncm_zc = base.get("usb_ncm_zc_total"), cand.get("usb_ncm_zc_total")
    ncm_z_status = "N/A"
    if ncm_zc is not None:
        if (ncm_zb is None or ncm_zb == 0) and ncm_zc > 0:
            ncm_z_status = "IMPROVED"
            improvements.append(f"usb_ncm_zc_total({ncm_zb}->{ncm_zc})")
        elif ncm_zb is not None and ncm_zb > 0 and ncm_zc == 0:
            ncm_z_status = "REGRESSED"
            blocking_reasons.append(f"REGRESSED_USB_NCM_ZC_TOTAL:{ncm_zb}->0")
            regressed_metrics.append("usb_ncm_zc_total")
        else:
            ncm_z_status = "UNCHANGED"
    rows.append({
        "key": "usb_ncm_zc_total",
        "label": "USB NCM Zero-Copy (tx_zc+rx_zc)",
        "category": "usb_ncm",
        "base": ncm_zb,
        "cand": ncm_zc,
        "delta": (int(ncm_zc) - int(ncm_zb)) if (ncm_zb is not None and ncm_zc is not None) else None,
        "delta_pct": _pct_delta(float(ncm_zb), float(ncm_zc)) if (ncm_zb is not None and ncm_zc is not None) else None,
        "unit": " pkts",
        "target": ">0 (Wave 23 ZC)",
        "status": ncm_z_status,
    })
    _add_num("usb_ncm_rx_drop", "USB NCM RX Drops", "usb_ncm", base.get("usb_ncm_rx_drop"), cand.get("usb_ncm_rx_drop"), lower_is_better=True, target="0", hard_max=0, hard_breach_code="USB_NCM_RX_DROP")
    _add_num("usb_ncm_rx_err", "USB NCM RX Errors", "usb_ncm", base.get("usb_ncm_rx_err"), cand.get("usb_ncm_rx_err"), lower_is_better=True, target="0", hard_max=0, hard_breach_code="USB_NCM_RX_ERR")

    _add_num("haptic_dropped", "Haptic Dropped Effects", "haptic", base.get("haptic_dropped"), cand.get("haptic_dropped"), lower_is_better=True, target="5 -> 0")
    _add_num("haptic_broken", "Haptic Broken Faults", "haptic", base.get("haptic_broken"), cand.get("haptic_broken"), lower_is_better=True, target="0", hard_max=0, hard_breach_code="HAPTIC_BROKEN_FAULT")

    eff_sb, eff_sc = base.get("eff_state"), cand.get("eff_state")
    eff_s_status = "N/A"
    if eff_sc is not None:
        if eff_sc == "ok" and eff_sb is not None and eff_sb != "ok":
            eff_s_status = "IMPROVED"
            improvements.append(f"eff_state({eff_sb}->ok)")
        elif eff_sb == "ok" and eff_sc != "ok":
            eff_s_status = "REGRESSED"
            blocking_reasons.append(f"REGRESSED_EFFACEABLE_STATE:ok->{eff_sc}")
            regressed_metrics.append("eff_state")
        else:
            eff_s_status = "UNCHANGED"
    rows.append({
        "key": "eff_state",
        "label": "Effaceable Storage State",
        "category": "effaceable",
        "base": eff_sb,
        "cand": eff_sc,
        "delta": None,
        "delta_pct": None,
        "unit": "",
        "target": "unloaded -> ok",
        "status": eff_s_status,
    })

    eff_cb, eff_cc = base.get("eff_crypto_ok"), cand.get("eff_crypto_ok")
    eff_c_status = "N/A"
    if eff_cc is not None:
        if eff_cc is False:
            eff_c_status = "BREACH"
            if "EFFACEABLE_CRYPTO_FAIL" not in safety_breaches:
                safety_breaches.append("EFFACEABLE_CRYPTO_FAIL")
            blocking_reasons.append(f"EFFACEABLE_CRYPTO_FAIL:crypto={cand.get('eff_crypto')!r}")
            regressed_metrics.append("eff_crypto_ok")
        elif eff_cb is False and eff_cc is True:
            eff_c_status = "IMPROVED"
            improvements.append("eff_crypto_ok(False->True)")
        else:
            eff_c_status = "UNCHANGED"
    rows.append({
        "key": "eff_crypto_ok",
        "label": "Effaceable Crypto Health",
        "category": "effaceable",
        "base": base.get("eff_crypto"),
        "cand": cand.get("eff_crypto"),
        "delta": None,
        "delta_pct": None,
        "unit": "",
        "target": "ok",
        "status": eff_c_status,
    })
    _add_num("eff_werr", "Effaceable Write Errors (werr)", "effaceable", base.get("eff_werr"), cand.get("eff_werr"), lower_is_better=True, target="0", hard_max=0, hard_breach_code="EFFACEABLE_WERR_BREACH")

    # 6. Wave 48 Real-Silicon Anomaly & RedwoodMetal G29 Gates
    _add_num("striping_dump_files", "Camera StripingDump_OFE_*.txt Files", "camera", base.get("striping_dump_files"), cand.get("striping_dump_files"), lower_is_better=True, target="0", hard_max=0, hard_breach_code="CAMERA_STRIPING_DUMP_LEAK")
    _add_num("batt_temp_delta_c", "Battery batt_dc vs batt_c Delta", "thermal", base.get("batt_temp_delta_c"), cand.get("batt_temp_delta_c"), unit="°C", lower_is_better=True, target="<=3.0°C", hard_max=c6f.BATT_TEMP_DISCREPANCY_MAX_C, hard_breach_code="BATT_TEMP_DISCREPANCY_OVER_3C", regress_abs_tol=1.0)
    _add_num("gpu_pre_wakes_pct", "GPU pre_wakes Ratio", "gpu", base.get("gpu_pre_wakes_pct"), cand.get("gpu_pre_wakes_pct"), unit="%", lower_is_better=True, target="<=20% (fail>25%)", hard_max=c6f.GPU_PRE_WAKES_FAIL_PCT, hard_breach_code="GPU_PRE_WAKES_RATIO_FAIL", regress_abs_tol=5.0)
    sens_hz_c = cand.get("sensor_hz")
    accel_cap_c = c6f.SENSOR_ACCEL_RATE_MAX_HZ if (sens_hz_c is None or sens_hz_c <= c6f.SENSOR_ACCEL_TARGET_HZ_REF) else max(c6f.SENSOR_ACCEL_RATE_MAX_HZ, float(sens_hz_c) * 2.5)
    _add_num("sensor_accel_rate_hz", "Stationary accel Indication Rate", "sensors", base.get("sensor_accel_rate_hz"), cand.get("sensor_accel_rate_hz"), unit=" Hz", lower_is_better=True, target="<=50 Hz @ hz=20", hard_max=accel_cap_c, hard_breach_code="SENSOR_ACCEL_RATE_ANOMALY", regress_abs_tol=10.0)
    _add_num("launchd_failed_lookup_total", "launchd failed lookup Total", "noise", base.get("launchd_failed_lookup_total"), cand.get("launchd_failed_lookup_total"), lower_is_better=True, target="<=400 (lower)", hard_max=c6f.DEFAULT_LAUNCHD_FAILED_LOOKUP_BUDGET, hard_breach_code="LAUNCHD_FAILED_LOOKUP_OVER_BUDGET", regress_pct_tol=15.0)
    _add_num("top_noise_prefix_lines", "COM6 Top Prefix Lines", "noise", base.get("top_noise_prefix_lines"), cand.get("top_noise_prefix_lines"), unit=" lines", lower_is_better=True, target="<=400 (lower)", hard_max=c6f.DEFAULT_TOP_NOISE_PREFIX_BUDGET, hard_breach_code="COM6_TOP_NOISE_PREFIX_OVER_BUDGET", regress_pct_tol=15.0)

    rm_gb, rm_gc = base.get("redwood_metal_gpu_gen"), cand.get("redwood_metal_gpu_gen")
    rm_status = "N/A"
    if cand.get("redwood_metal_label") is not None:
        if rm_gb is not None and rm_gc is not None and rm_gc > rm_gb:
            rm_status = "IMPROVED"
            improvements.append(f"redwood_metal({base.get('redwood_metal_label')}->{cand.get('redwood_metal_label')})")
        else:
            rm_status = "UNCHANGED"
    rows.append({
        "key": "redwood_metal_label",
        "label": "RedwoodMetal GPU Banner",
        "category": "gpu",
        "base": base.get("redwood_metal_label"),
        "cand": cand.get("redwood_metal_label"),
        "delta": (rm_gc - rm_gb) if (rm_gb is not None and rm_gc is not None) else None,
        "delta_pct": None,
        "unit": "",
        "target": "RedwoodMetal_gpu29 (G29-v58)",
        "status": rm_status,
    })

    # Top COM6 Noise Source Deltas
    b_pref = base.get("com6_prefix_counts") or {}
    c_pref = cand.get("com6_prefix_counts") or {}
    all_keys = set(b_pref.keys()) | set(c_pref.keys())
    ranked_keys = sorted(all_keys, key=lambda k: max(int(b_pref.get(k, 0)), int(c_pref.get(k, 0))), reverse=True)
    noise_deltas: List[Dict[str, Any]] = []
    for k in ranked_keys[:14]:
        bv = int(b_pref.get(k, 0))
        cv = int(c_pref.get(k, 0))
        noise_deltas.append({
            "prefix": k,
            "base_lines": bv,
            "cand_lines": cv,
            "delta": cv - bv,
            "delta_pct": _pct_delta(float(bv), float(cv)) if bv > 0 else (None if cv == 0 else 100.0),
        })

    # Targeted 5-subsystem COM6 noise reduction summary (adsp, dgpu, MiniIOSurface, apple80211, periph-bt)
    tn_rows: List[Dict[str, Any]] = []
    tn_base_tot = 0
    tn_cand_tot = 0
    for tp_k in _TARGETED_NOISE_PREFIXES:
        bv = int(b_pref.get(tp_k, 0))
        cv = int(c_pref.get(tp_k, 0))
        tn_base_tot += bv
        tn_cand_tot += cv
        red_pct: Optional[float]
        if bv > 0:
            red_pct = round(100.0 * (bv - cv) / float(bv), 1)
        elif cv == 0:
            red_pct = 0.0
        else:
            red_pct = -100.0
        tn_rows.append({
            "prefix": tp_k,
            "base_lines": bv,
            "cand_lines": cv,
            "delta": cv - bv,
            "reduction_pct": red_pct,
        })
    tn_tot_red = round(100.0 * (tn_base_tot - tn_cand_tot) / float(tn_base_tot), 1) if tn_base_tot > 0 else (0.0 if tn_cand_tot == 0 else -100.0)
    targeted_noise_reduction = {
        "prefixes": list(_TARGETED_NOISE_PREFIXES),
        "rows": tn_rows,
        "total_base_lines": tn_base_tot,
        "total_cand_lines": tn_cand_tot,
        "total_delta": tn_cand_tot - tn_base_tot,
        "total_reduction_pct": tn_tot_red,
    }

    # strict_p1_blockers diff
    b_blk = set(base.get("strict_p1_blockers") or [])
    c_blk = set(cand.get("strict_p1_blockers") or [])
    strict_p1_diff = {
        "base_blockers": sorted(b_blk),
        "cand_blockers": sorted(c_blk),
        "resolved": sorted(b_blk - c_blk),
        "introduced": sorted(c_blk - b_blk),
        "persisting": sorted(b_blk & c_blk),
    }

    has_breach = len(safety_breaches) > 0
    has_reg = len(blocking_reasons) > 0
    if has_breach:
        verdict = "FAIL"
        trend_outcome = "BREACH"
        overall_pass = False
    elif has_reg:
        verdict = "REGRESSED"
        trend_outcome = "REGRESSED"
        overall_pass = False
    else:
        verdict = "PASS"
        trend_outcome = "IMPROVED" if improvements else "UNCHANGED"
        overall_pass = True

    checks_passed = sum(1 for r in rows if r["status"] in ("IMPROVED", "UNCHANGED", "N/A"))
    checks_failed = sum(1 for r in rows if r["status"] in ("REGRESSED", "BREACH"))

    return {
        "schema": WAVE_COMPARE_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "base_label": base["label"],
        "cand_label": cand["label"],
        "base_commit": base["git_commit"],
        "cand_commit": cand["git_commit"],
        "verdict": verdict,
        "trend_outcome": trend_outcome,
        "overall_pass": overall_pass,
        "has_regression": has_reg,
        "stock_so_enforced": bool(cand["cam_used_stock_so_enforced"]),
        "checks_passed": checks_passed,
        "checks_failed": checks_failed,
        "safety_breaches": safety_breaches,
        "blocking_reasons": blocking_reasons,
        "improvements": improvements,
        "regressed_metrics": regressed_metrics,
        "strict_p1_blockers_diff": strict_p1_diff,
        "metrics_table": rows,
        "noise_source_deltas": noise_deltas,
        "targeted_noise_reduction": targeted_noise_reduction,
        "base_summary": {k: v for k, v in base.items() if k not in ("com6_prefix_counts", "wifi", "cpu", "cam_stats", "gpu", "usb_pd", "usb_ncm", "haptic", "effaceable")},
        "cand_summary": {k: v for k, v in cand.items() if k not in ("com6_prefix_counts", "wifi", "cpu", "cam_stats", "gpu", "usb_pd", "usb_ncm", "haptic", "effaceable")},
    }


def _discover_wave_files(wave_dir: pathlib.Path) -> Tuple[Optional[pathlib.Path], Optional[pathlib.Path], str]:
    """Find latest `*accept*.json` and boot `com6_*.log` inside a trial directory (strictly read-only)."""
    d = pathlib.Path(wave_dir)
    if not d.is_dir():
        raise FileNotFoundError(f"Wave directory not found: {d}")
    m_lbl = re.search(r"(v\d+[-_]wave\d+[a-z0-9]*)", d.name, re.I)
    lbl = m_lbl.group(1) if m_lbl else d.name
    acc_list = sorted(p for p in d.glob("*accept*.json") if p.is_file() and p.stat().st_size > 0)
    all_com6 = sorted(p for p in d.glob("com6_*.log") if p.is_file() and p.stat().st_size > 0)
    # Exclude shutdown-only logs from earlier waves when non-shutdown boot COM6 logs exist
    non_shut = [p for p in all_com6 if "shutdown" not in p.name.lower()]
    pool = non_shut if non_shut else all_com6
    lbl_tok = lbl.lower().replace("-", "_")
    matched = [p for p in pool if (lbl_tok in p.name.lower() or lbl.lower() in p.name.lower())]
    chosen_com6 = matched[-1] if matched else (pool[-1] if pool else None)
    return (acc_list[-1] if acc_list else None), chosen_com6, lbl


def _parse_labeled_wave_dir(spec: str) -> Tuple[Optional[str], pathlib.Path]:
    """Parse optional `LABEL=DIR` syntax while preserving Windows drive letters (`C:\\...`, `L:\\...`)."""
    s = str(spec).strip()
    if "=" in s:
        lhs, rhs = s.split("=", 1)
        if lhs.strip() and rhs.strip() and not (len(lhs.strip()) == 1 and lhs.strip().isalpha()):
            return lhs.strip(), pathlib.Path(rhs.strip())
    return None, pathlib.Path(s)


def render_wave_compare_markdown(
    diff: Dict[str, Any],
    title: Optional[str] = None,
) -> str:
    """Render concise pure-LF GFM Markdown comparison table."""
    b_lbl = diff.get("base_label", "base")
    c_lbl = diff.get("cand_label", "cand")
    hdr = title or f"NX789J Cross-Wave Real-Silicon Regression & Noise Diff ({b_lbl} -> {c_lbl})"
    lines = [
        f"# {hdr}",
        (
            f"- **Verdict**: **{diff.get('verdict')}** (`{diff.get('trend_outcome')}`) | "
            f"**Schema**: `{diff.get('schema', WAVE_COMPARE_SCHEMA)}` | "
            f"**Read-Only**: `{diff.get('readonly', True)}` | **Zero-PII**: `{diff.get('zero_pii_ok', True)}` | "
            f"**Checks**: `{diff.get('checks_passed', 0)} passed / {diff.get('checks_failed', 0)} failed` | "
            f"**USED_STOCK_SO**: `{diff.get('stock_so_enforced')}`"
        ),
    ]
    sp = diff.get("strict_p1_blockers_diff") or {}
    lines.append(
        f"- **Strict-P1 Blockers**: `{len(sp.get('base_blockers') or [])} -> {len(sp.get('cand_blockers') or [])}` "
        f"(resolved: `{', '.join(sp.get('resolved') or []) or 'none'}`; introduced: `{', '.join(sp.get('introduced') or []) or 'none'}`)"
    )
    if diff.get("safety_breaches"):
        lines.append(f"- **Safety Breaches**: `{', '.join(diff['safety_breaches'])}`")

    lines.extend([
        "",
        "## Core Real-Silicon Metrics Comparison",
        f"| Metric | {b_lbl} | {c_lbl} | Delta | Target | Status |",
        "| --- | ---: | ---: | ---: | --- | :---: |",
    ])
    for r in diff.get("metrics_table") or []:
        u = r.get("unit") or ""
        bv = "-" if r["base"] is None else f"{r['base']}{u}"
        cv = "-" if r["cand"] is None else f"{r['cand']}{u}"
        if r["delta"] is None:
            dv = "-"
        else:
            ds = f"{r['delta']:+.1f}" if isinstance(r["delta"], float) else f"{r['delta']:+d}"
            ps = f" ({r['delta_pct']:+.1f}%)" if r.get("delta_pct") is not None else ""
            dv = f"{ds}{u}{ps}"
        lines.append(f"| {r['label']} | `{bv}` | `{cv}` | `{dv}` | {r.get('target') or '-'} | **{r['status']}** |")

    tnr = diff.get("targeted_noise_reduction") or {}
    if tnr.get("rows"):
        lines.extend([
            "",
            f"## Targeted 5-Subsystem COM6 Noise Reduction (`{tnr.get('total_base_lines', 0)} -> {tnr.get('total_cand_lines', 0)}` lines, `{tnr.get('total_reduction_pct', 0.0):+.1f}%` reduction)",
            f"| Target Prefix | {b_lbl} Lines | {c_lbl} Lines | Delta | Reduction |",
            "| --- | ---: | ---: | ---: | ---: |",
        ])
        for row in tnr["rows"]:
            rp = f"{row['reduction_pct']:+.1f}%" if row.get("reduction_pct") is not None else "-"
            lines.append(f"| `{row['prefix']}` | {row['base_lines']} | {row['cand_lines']} | {row['delta']:+d} | {rp} |")
        lines.append(
            f"| **TOTAL (5 targets)** | **{tnr.get('total_base_lines', 0)}** | **{tnr.get('total_cand_lines', 0)}** "
            f"| **{int(tnr.get('total_delta', 0)):+d}** | **{float(tnr.get('total_reduction_pct', 0.0)):+.1f}%** |"
        )

    nd = diff.get("noise_source_deltas") or []
    if nd:
        lines.extend([
            "",
            "## Top COM6 Serial Noise Sources Delta",
            f"| Module Prefix | {b_lbl} Lines | {c_lbl} Lines | Delta | Change |",
            "| --- | ---: | ---: | ---: | ---: |",
        ])
        for row in nd[:12]:
            ps = f"{row['delta_pct']:+.1f}%" if row.get("delta_pct") is not None else "-"
            lines.append(f"| `{row['prefix']}` | {row['base_lines']} | {row['cand_lines']} | {row['delta']:+d} | {ps} |")

    if diff.get("blocking_reasons"):
        lines.extend(["", "## Blocking Regressions / Breaches"])
        for b in diff["blocking_reasons"]:
            lines.append(f"- `{b}`")
    return "\n".join(lines) + "\n"


def _render_compare_svg(diff: Dict[str, Any]) -> str:
    """Compact zero-dependency inline SVG bar chart comparing normalized Base vs Cand key metrics."""
    by_k = {r["key"]: r for r in (diff.get("metrics_table") or [])}
    items = [
        ("Wi-Fi hp_peak_kib", by_k.get("wifi_hp_peak_kib"), "KiB"),
        ("Peak Temp (C)", by_k.get("cold_boot_max_temp_c"), "C"),
        ("cam3ad RSS (MiB)", by_k.get("cam3ad_peak_rss_mb"), "MiB"),
        ("COM6 Lines", by_k.get("com6_total_lines"), ""),
        ("PSCI cl5_den", by_k.get("cl5_den"), ""),
        ("P1 Alerts", by_k.get("com6_p1_count"), ""),
    ]
    rows_svg: List[str] = []
    y = 26
    for lbl, r, unit in items:
        if not r or (r["base"] is None and r["cand"] is None):
            continue
        bv = float(r["base"] or 0.0)
        cv = float(r["cand"] or 0.0)
        mx = max(bv, cv, 1.0)
        bw = int(round(320.0 * bv / mx))
        cw = int(round(320.0 * cv / mx))
        col_c = "#22c55e" if r["status"] in ("IMPROVED", "UNCHANGED") else "#ef4444"
        rows_svg.append(
            f'<text x="12" y="{y + 11}" fill="#cbd5e1" font-size="11.5" font-weight="600">{html.escape(lbl)}</text>'
            f'<rect x="165" y="{y}" width="{bw}" height="8" rx="3" fill="#64748b"/>'
            f'<text x="{171 + bw}" y="{y + 8}" fill="#94a3b8" font-size="10">{bv:g}{unit}</text>'
            f'<rect x="165" y="{y + 11}" width="{cw}" height="8" rx="3" fill="{col_c}"/>'
            f'<text x="{171 + cw}" y="{y + 19}" fill="#f8fafc" font-size="10" font-weight="700">{cv:g}{unit}</text>'
        )
        y += 30
    h = max(60, y + 12)
    return (
        f'<svg viewBox="0 0 640 {h}" width="100%" height="{h}" role="img" aria-label="Cross-Wave Comparison">'
        f'<rect x="0" y="0" width="640" height="{h}" rx="8" fill="#0f172a"/>'
        f'<text x="165" y="15" fill="#94a3b8" font-size="10.5">Gray = {html.escape(str(diff.get("base_label", "base")))} | Color = {html.escape(str(diff.get("cand_label", "cand")))}</text>'
        + "".join(rows_svg)
        + "</svg>"
    )


def render_wave_compare_html(
    diff: Dict[str, Any],
    title: Optional[str] = None,
) -> str:
    """Render self-contained zero-CDN XSS-safe HTML5 trend comparison report (pure LF)."""
    esc = lambda v: html.escape(str(v), quote=True)
    b_lbl = str(diff.get("base_label") or "base")
    c_lbl = str(diff.get("cand_label") or "cand")
    hdr = title or f"NX789J Cross-Wave Real-Silicon Regression Diff ({b_lbl} -> {c_lbl})"
    ok = bool(diff.get("overall_pass"))
    ver = str(diff.get("verdict") or "FAIL")

    m_rows: List[str] = []
    for r in diff.get("metrics_table") or []:
        u = r.get("unit") or ""
        bv = "-" if r["base"] is None else f"{r['base']}{u}"
        cv = "-" if r["cand"] is None else f"{r['cand']}{u}"
        if r["delta"] is None:
            dv = "-"
        else:
            ds = f"{r['delta']:+.1f}" if isinstance(r["delta"], float) else f"{r['delta']:+d}"
            ps = f" ({r['delta_pct']:+.1f}%)" if r.get("delta_pct") is not None else ""
            dv = f"{ds}{u}{ps}"
        st = r["status"]
        pcls = "pill-ok" if st == "IMPROVED" else ("pill-fail" if st in ("REGRESSED", "BREACH") else "pill-info")
        m_rows.append(
            f"<tr><td><b>{esc(r['label'])}</b></td><td><code>{esc(bv)}</code></td><td><code>{esc(cv)}</code></td>"
            f"<td><code>{esc(dv)}</code></td><td>{esc(r.get('target') or '-')}</td>"
            f"<td><span class='pill {pcls}'>{esc(st)}</span></td></tr>"
        )

    tnr = diff.get("targeted_noise_reduction") or {}
    tn_html_rows: List[str] = []
    for row in tnr.get("rows") or []:
        rp = f"{row['reduction_pct']:+.1f}%" if row.get("reduction_pct") is not None else "-"
        tn_html_rows.append(
            f"<tr><td><code>{esc(row['prefix'])}</code></td><td>{int(row['base_lines'])}</td>"
            f"<td>{int(row['cand_lines'])}</td><td>{int(row['delta']):+d}</td><td>{esc(rp)}</td></tr>"
        )
    if tn_html_rows:
        tn_html_rows.append(
            f"<tr><td><b>TOTAL (5 targets)</b></td><td><b>{int(tnr.get('total_base_lines', 0))}</b></td>"
            f"<td><b>{int(tnr.get('total_cand_lines', 0))}</b></td>"
            f"<td><b>{int(tnr.get('total_delta', 0)):+d}</b></td>"
            f"<td><b>{float(tnr.get('total_reduction_pct', 0.0)):+.1f}%</b></td></tr>"
        )

    n_rows: List[str] = []
    for row in (diff.get("noise_source_deltas") or [])[:12]:
        ps = f"{row['delta_pct']:+.1f}%" if row.get("delta_pct") is not None else "-"
        n_rows.append(
            f"<tr><td><code>{esc(row['prefix'])}</code></td><td>{int(row['base_lines'])}</td>"
            f"<td>{int(row['cand_lines'])}</td><td>{int(row['delta']):+d}</td><td>{esc(ps)}</td></tr>"
        )

    sp = diff.get("strict_p1_blockers_diff") or {}
    css = (
        "body{margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1180px;margin:0 auto;}header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px;}"
        "h1{margin:0;font-size:1.45rem;color:#f8fafc;}h2{margin:0 0 10px 0;font-size:1.02rem;color:#38bdf8;}"
        ".badge-pass{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".badge-fail{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px;}"
        "table{width:100%;border-collapse:collapse;font-size:0.84rem;}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #334155;}"
        "th{color:#94a3b8;background:#162033;}code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,Consolas,monospace;font-size:0.82em;color:#cbd5e1;}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.74rem;font-weight:700;}"
        ".pill-ok{background:#14532d;color:#86efac;}.pill-fail{background:#7f1d1d;color:#fecaca;}.pill-info{background:#1e3a5f;color:#bae6fd;}"
        "footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:18px;}"
    )
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{esc(hdr)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{esc(hdr)}</h1><div>Schema: <code>{WAVE_COMPARE_SCHEMA}</code> | "
        f"Commits: <code>{esc(diff.get('base_commit') or '-')}</code> &rarr; <code>{esc(diff.get('cand_commit') or '-')}</code> | "
        f"Strict-P1 Blockers: <code>{len(sp.get('base_blockers') or [])} &rarr; {len(sp.get('cand_blockers') or [])}</code></div></div>"
        f"<div class=\"{'badge-pass' if ok else 'badge-fail'}\">{esc(ver)} ({esc(diff.get('trend_outcome', '-'))})</div></header>\n"
        f"<section class=\"card\"><h2>Key KPI Visual Delta</h2>{_render_compare_svg(diff)}</section>\n"
        f"<section class=\"card\"><h2>Core Real-Silicon Metrics</h2><table><thead><tr><th>Metric</th><th>{esc(b_lbl)}</th><th>{esc(c_lbl)}</th><th>Delta</th><th>Target</th><th>Status</th></tr></thead>"
        "<tbody>" + "\n".join(m_rows) + "</tbody></table></section>\n"
        f"<section class=\"card\"><h2>Targeted 5-Subsystem COM6 Noise Reduction</h2><table><thead><tr><th>Target Prefix</th><th>{esc(b_lbl)}</th><th>{esc(c_lbl)}</th><th>Delta</th><th>Reduction</th></tr></thead>"
        "<tbody>" + ("\n".join(tn_html_rows) or "<tr><td colspan='5'>No targeted prefixes observed.</td></tr>") + "</tbody></table></section>\n"
        f"<section class=\"card\"><h2>Top COM6 Serial Noise Sources Delta</h2><table><thead><tr><th>Prefix</th><th>{esc(b_lbl)}</th><th>{esc(c_lbl)}</th><th>Delta</th><th>Change</th></tr></thead>"
        "<tbody>" + ("\n".join(n_rows) or "<tr><td colspan='5'>No serial prefixes observed.</td></tr>") + "</tbody></table></section>\n"
        "<footer>Generated offline by scripts/cam_eval/wave_compare_live.py (zero external assets).</footer>\n"
        "</div></body>\n</html>\n"
    )


def _make_offline_w17b_vs_w18_fixtures() -> Tuple[Dict[str, Any], str, Dict[str, Any], str]:
    """Sanitized real-silicon v58-wave17b baseline vs v58-wave18 target convergence fixtures."""
    w17b_acc = {
        "trial": "t155-full-platform-v58-wave17b",
        "git_commit": "dcfbc0fbd4a604e50edd91e4172790749e4702b5",
        "boot_to_com7_s": 61.5,
        "sysctls": {
            "hw.nx789j_wifi_stats": (
                "stage=8 state=6 freq=5180 rssi=-68 aspm_armed=1 l1ss=1 hp_live=3572 hp_peak_kib=63785 "
                "hp_oom=0 hp_bad_frees=0 hot_resets=1 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=3 "
                "dark_scan_ms=180000 dark_scan_coal=13 scan_coal=14 ctrl_fast_flush=90 rx_pkts=31897 tx_pkts=10862 "
                "tx_drop=0 tx_ring_full=0 tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 roam_cnt=0 rejoin_cnt=0 disc_cnt=0 "
                "link_loss=0 deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0"
            ),
            "hw.nx789j_cpu_stats": (
                "gov=1 profile=1 perf_khz=384000/3072000 busy0=1% prime_khz=1017600/3513600 busy1=0% "
                "gpu_mhz=342/1100 gbusy=0% soc_dc=390 gpu_dc=393 hot_s=202 ddr_ib=0x200 psci_c4=243523 "
                "cl5=9363 cl5_c0=5669 cl5_c1=3694 cl5_den=1096 osi=1 perr=0(0) wfiskip=21785 pbias=1 "
                "pmask=0x60 p2p=21901 p2e=126476 pmig=10251 twake=0 c0_m=2 c0_fb=0 c0_c4=636 c0_cl5=81 "
                "c0_sgi=683 c0_tmr=34 c0_err=0(0) c0_stray=0 cl5_storm=0 cl5_bright=2 gavg=0% gema=0% "
                "gov_eff=1 batt_dc=330 btherm=0/1 bslumb=2/4 cema=1/0 qlt=0 dem=4/0 gslp=2000 cl5_bo=0/3 td_ign=0"
            ),
            "hw.nx789j_gpu_stats": "slumber=1 idle_bw=1 bus=2 bus_kbps=2136718 scratch_nc=0 splash_zc=0",
            "hw.nx789j_usb_pd_stats": "online=1 temp_dc=-2730 pmic_wr=0 vbus_mv=5020 ibus_ma=1180",
            "hw.nx789j_usb_ncm_stats": "rx_pkt=225 tx_pkt=23 rx_drop=0 rx_err=0",
            "hw.nx789j_haptic_stats": "dropped=5 broken=0 off_res=49 periods=55 tail=8",
            "hw.nx789j_effaceable": "state=unloaded crypto=ok lockers=0 werr=0",
            "hw.nx789j_cam_ois": "\u0001",
        },
        "checks": {
            "ips_after_ui": 0,
            "camera_stock_so_ois": {
                "cam_ois_after": "\u0001",
                "cam_stats_after": "dev=nx789j live=1 live_on=0 live_sensor=1 live_frames=0 exp_delay=2 ois_mode=0 ois_en=1 ois_err=0 ois_fault=0 live_err=0 pd_err=0",
                "cam3ad_peak_rss_mb": 555.0,
                "out": (
                    "cam3ad: Stock libmfnr_network.so single-mode=2 OK rc=0 mask=0x4 rss=71232KB->118128KB xnn=0/0\n"
                    "cam3ad: M3_MF_STILL sid=1 cam_id=0 route=3 N=4+2 status=0 stock_so=1 ocl=0 mfnr_init_rc=0 stock_so_init_rc=0 flags=0x68 svm=0KB rss=568320KB pred=248MB\n"
                ),
            },
            "iris_dec_test": {
                "rc": 0,
                "out": "FAIL [vt HEVC-1080p-HLG]: enc collected=11 errors=1\n=== RESULT: FAILED (fails=1) ===\n",
            },
        },
        "ips_crash_count": "0",
        "procs_now": "  13  37344 /redwood/bin/cam3ad\n",
    }
    w17b_com6 = (
        c6f._make_offline_healthy_com6_log()
        + "ECID: 0000052445730001\n"
        + "dcpu: governor: cpu 3072000 kHz (level 13/13, busiest 100%) prime 3513600 kHz (level 11/11, busiest 100%); GPU 342 MHz; hottest 85.3 C (sensor 104), the GPU's 54 C\n"
        + "com.apple.xpc.launchd|2026-12-08 07:23:45 (user/501/com.apple.bluetoothd [52]) <Notice>: exited with exit reason (namespace: 28 code: 0x105) - (unknown reason), ran for 12000ms\n"
        + "com.apple.xpc.launchd|2026-12-08 07:24:05 (user/501/com.apple.bluetoothd [91]) <Notice>: exited with exit reason (namespace: 28 code: 0x105) - (unknown reason), ran for 11500ms\n"
        + "MiniAppleCredentialManager: bluetoothd[52] DRCS cmd 0x1a unsupported/rejected (inLen=16)\n"
        + "MiniAppleCredentialManager: coreauthd[128] DRCS cmd 0x33 unsupported/rejected (inLen=44)\n"
        + "MiniAppleKeyStore: ctkd[127] selector 0x2b not implemented (scalars 1 in, 0 out)\n"
        + "MiniAppleKeyStore: dasd[80] selector 0x8e not implemented (scalars 1 in, 0 out)\n"
        + "MiniAppleKeyStore: sharingd[84] selector 0x39 not implemented (scalars 1 in, 0 out)\n"
        + "MiniAppleKeyStore: SpringBoard[11] selector 0x87 not implemented (scalars 2 in, 0 out)\n"
        + "QCOM USB LOSS overflow=0 contention=52 transport=0\n"
        + "HakiosBaseband: wms err cid=1 msg=0x0020 err=0x0038 local=0\n"
        + "HakiosBaseband: wms err cid=1 msg=0x0020 err=0x0038 local=0\n"
        + ("adsp: ping\n" * 60)
        + ("dgpu: power state tick\n" * 40)
        + ("MiniIOSurface: stats\n" * 50)
        + ("apple80211: configd gets 12/1\n" * 40)
        + ("periph-bt: file entry\n" * 30)
    )

    w18_acc = {
        "trial": "t155-full-platform-v58-wave18",
        "git_commit": "466c4ca1234567890abcdef",
        "boot_to_com7_s": 54.2,
        "sysctls": {
            "hw.nx789j_wifi_stats": (
                w17b_acc["sysctls"]["hw.nx789j_wifi_stats"]
                .replace("hp_peak_kib=63785", "hp_peak_kib=41372")
                .replace("hot_resets=1", "hot_resets=0")
                + " hp_reclaim_kib=22413"
            ),
            "hw.nx789j_cpu_stats": (
                w17b_acc["sysctls"]["hw.nx789j_cpu_stats"]
                .replace("soc_dc=390", "soc_dc=365")
                .replace("cl5_den=1096", "cl5_den=195")
                + " dcl5_inh=12/180 tpress=0 bcap=0"
            ),
            "hw.nx789j_gpu_stats": "slumber=1 idle_bw=1 bus=0 bus_kbps=0 slumber_bus_kbps=0 sl_bw_blk=1 scratch_nc=1 splash_zc=1",
            "hw.nx789j_usb_pd_stats": "online=1 temp_dc=340 pmic_wr=0 vbus_mv=5015 ibus_ma=1150",
            "hw.nx789j_usb_ncm_stats": "rx_pkt=410 tx_pkt=128 rx_drop=0 rx_err=0 tx_zc=124 rx_zc=398",
            "hw.nx789j_haptic_stats": "dropped=0 broken=0 off_res=4 periods=55 tail=2",
            "hw.nx789j_effaceable": "state=ok crypto=ok lockers=8 werr=0",
            "hw.nx789j_cam_ois": "\u0001",
        },
        "checks": {
            "ips_after_ui": 0,
            "camera_stock_so_ois": {
                "cam_ois_after": "\u0001",
                "cam_stats_after": "dev=nx789j live=1 live_on=0 live_sensor=1 live_frames=540 exp_delay=2 ois_mode=0 ois_en=1 ois_err=0 ois_fault=0 live_err=0 pd_err=0",
                "out": (
                    "INFO: Created TensorFlow Lite XNNPACK delegate for CPU.\n"
                    "VERBOSE: Replacing 113 out of 113 node(s) with delegate (TfLiteXNNPackDelegate) node, yielding 1 partitions for the whole graph.\n"
                    "cam3ad: Stock libmfnr_network.so single-mode=2 OK rc=0 mask=0x4 rss=71344KB->123472KB xnn=1/0\n"
                    "cam3ad: M3_MF_STILL sid=6 cam_id=0 route=3 N=4+2 status=0 stock_so=1 ocl=0 mfnr_init_rc=0 stock_so_init_rc=0 flags=0x68 svm=0KB rss=218400KB pred=248MB\n"
                    "cam3ad: UDC_DEHAZE 2304x1728 plane_abi=1 preset=default custom=0 roi=0[0,0,0,0] status=0 stock_so=1 stock_so_init_rc=0 46.2ms svm_live=0KB rss=252800KB\n"
                ),
            },
            "iris_dec_test": {
                "rc": 0,
                "out": "PASS [vt HEVC-1080p-HLG]: 1920x1080 hw=1 hdr_ok=1\n=== RESULT: ALL_PASS (fails=0) ===\n",
            },
        },
        "ips_crash_count": "0",
        "procs_now": "  13  36800 /redwood/bin/cam3ad\n",
    }
    w18_com6 = (
        c6f._make_offline_healthy_com6_log()
        + "dcpu: governor: cpu 2400000 kHz (level 10/13, busiest 92%) prime 2476800 kHz (level 8/11, busiest 88%); GPU 342 MHz; hottest 74.1 C (sensor 104), the GPU's 49 C\n"
        + ("adsp: summary\n" * 10)
        + ("dgpu: slumber ok\n" * 4)
        + ("MiniIOSurface: ready\n" * 5)
        + ("apple80211: state change\n" * 5)
        + ("periph-bt: compact summary\n" * 1)
    )
    return w17b_acc, w17b_com6, w18_acc, w18_com6


def run_offline_wave_compare_suite() -> Dict[str, Any]:
    """Deterministic CI suite: 1 full v58-wave17b -> v58-wave18/19 convergence PASS + 9 fail-closed negative guards."""
    b_acc, b_c6, c_acc, c_c6 = _make_offline_w17b_vs_w18_fixtures()
    m_base = extract_wave_metrics(b_acc, b_c6, label="v58-wave17b", source="v58_wave17b.log")
    m_cand = extract_wave_metrics(c_acc, c_c6, label="v58-wave18", source="v58_wave18.log")
    d_ok = compare_waves(m_base, m_cand)
    ht_ok = render_wave_compare_html(d_ok, title="Wave 45 <script>wc()</script>")
    md_ok = render_wave_compare_markdown(d_ok)

    tnr = d_ok.get("targeted_noise_reduction") or {}
    sc_checks = {
        "verdict_pass_improved": d_ok["verdict"] == "PASS" and d_ok["trend_outcome"] == "IMPROVED" and d_ok["overall_pass"] is True,
        "strict_p1_blockers_all_resolved": len(d_ok["strict_p1_blockers_diff"]["base_blockers"]) == 4 and len(d_ok["strict_p1_blockers_diff"]["cand_blockers"]) == 0,
        "wifi_peak_reduced": m_base["wifi_hp_peak_kib"] == 63785 and m_cand["wifi_hp_peak_kib"] == 41372,
        "thermal_under_78c": m_base["cold_boot_max_temp_c"] == 85.3 and m_cand["cold_boot_max_temp_c"] == 74.1,
        "cam3ad_rss_under_368mb": m_base["cam3ad_peak_rss_mb"] == 555.0 and m_cand["cam3ad_peak_rss_mb"] < 368.0,
        "bt_acm_usb_zero": m_cand["bluetoothd_exits"] == 0 and m_cand["acm_aks_unique"] == 0 and m_cand["usb_loss_max_contention"] == 0,
        "ois_raw_byte_parsed": m_base["cam_ois_value"] == 1 and m_cand["cam_ois_value"] == 1,
        "gpu_slumber_bw_zeroed": m_base["gpu_slumber_bus_kbps"] == 2136718 and m_cand["gpu_slumber_bus_kbps"] == 0,
        "usb_pd_temp_valid_and_ro": m_base["usb_pd_temp_dc"] == -2730 and m_base["usb_pd_temp_valid"] is False and m_cand["usb_pd_temp_dc"] == 340 and m_cand["usb_pd_temp_valid"] is True and m_cand["usb_pd_pmic_wr"] == 0,
        "usb_ncm_zcopy_active": m_base["usb_ncm_zc_total"] is None and m_cand["usb_ncm_zc_total"] == 522,
        "haptic_and_effaceable_converged": m_base["haptic_dropped"] == 5 and m_cand["haptic_dropped"] == 0 and m_base["eff_state"] == "unloaded" and m_cand["eff_state"] == "ok" and m_cand["eff_werr"] == 0,
        "w47_m3_xnn_iris_ips_parsed": (
            m_base["cam3ad_m3_peak_rss_kb"] == 568320
            and m_cand["cam3ad_m3_peak_rss_kb"] == 218400
            and m_base["cam3ad_xnnpack_applied"] == 0
            and m_cand["cam3ad_xnnpack_applied"] == 1
            and m_base["iris_dec_test_fails"] == 1
            and m_cand["iris_dec_test_fails"] == 0
            and m_cand["ips_crash_count"] == 0
        ),
        "targeted_5_noise_reduction_present": len(tnr.get("rows") or []) == 5 and tnr.get("total_base_lines", 0) > tnr.get("total_cand_lines", 0) and tnr.get("total_reduction_pct", 0.0) >= 80.0 and "Targeted 5-Subsystem COM6 Noise Reduction" in md_ok and "Targeted 5-Subsystem COM6 Noise Reduction" in ht_ok,
        "html_xss_zero_cdn_zero_pii_lf": (
            ht_ok.startswith("<!DOCTYPE html>")
            and "\r" not in ht_ok and "\r" not in md_ok
            and "<script>wc()</script>" not in ht_ok
            and "&lt;script&gt;wc()&lt;/script&gt;" in ht_ok
            and "http://" not in ht_ok.lower() and "https://" not in ht_ok.lower()
            and "0000052445730001" not in json.dumps(d_ok)
        ),
    }
    sp = sum(1 for v in sc_checks.values() if v)
    sf = len(sc_checks) - sp
    scenarios = {
        "v58-wave17b-to-v58-wave18-convergence": {"verdict": "PASS" if sf == 0 else "FAIL", "checks_passed": sp, "checks_failed": sf},
    }

    # 7 Fail-Closed Negative Regression / Breach Guards (ALL MUST BE CAUGHT!)
    neg_guards: Dict[str, str] = {}
    neg_cases: List[Tuple[str, Dict[str, Any], str]] = [
        ("neg_cand_kernel_panic_p0_breach", c_acc, c_c6 + "panic(cpu 0 caller 0xfffffff007001122): test @mtx.c:184\n"),
        (
            "neg_cand_used_stock_so_zero_breach",
            c_acc,
            c_c6.replace("stock_so=1 ocl=0", "stock_so=0 ocl=1").replace("flags=0x68", "flags=0x70"),
        ),
        (
            "neg_cand_udc_jetsam_neg6_and_rss_over_368mb",
            c_acc,
            c_c6 + "cam3ad: WARN UDC_DEHAZE Jetsam safe ceiling exceeded pre_rss=382000KB > 376832KB (status=-6 stock_so=0 stock_so_init_rc=0)\n",
        ),
        (
            "neg_cand_wifi_dma_bad_free_and_peak_regression",
            dict(
                c_acc,
                sysctls=dict(
                    c_acc["sysctls"],
                    **{"hw.nx789j_wifi_stats": c_acc["sysctls"]["hw.nx789j_wifi_stats"].replace("hp_bad_frees=0", "hp_bad_frees=2").replace("hp_peak_kib=41372", "hp_peak_kib=72000")},
                ),
            ),
            c_c6,
        ),
        (
            "neg_cand_bluetoothd_and_acm_aks_p1_regression",
            c_acc,
            c_c6
            + "com.apple.xpc.launchd|2026-12-08 (user/501/com.apple.bluetoothd [99]) <Notice>: exited with exit reason (namespace: 28 code: 0x105) - (unknown), ran for 8000ms\n"
            + "MiniAppleKeyStore: SpringBoard[11] selector 0x87 not implemented (scalars 2 in, 0 out)\n",
        ),
        (
            "neg_cand_thermal_and_cl5_den_regression",
            dict(
                c_acc,
                sysctls=dict(
                    c_acc["sysctls"],
                    **{"hw.nx789j_cpu_stats": c_acc["sysctls"]["hw.nx789j_cpu_stats"].replace("cl5_den=195", "cl5_den=1850")},
                ),
            ),
            c_c6.replace("hottest 74.1 C", "hottest 91.2 C"),
        ),
        (
            "neg_cand_usb_loss_contention_regression",
            c_acc,
            c_c6 + "QCOM USB LOSS overflow=0 contention=120 transport=0\n",
        ),
        (
            "neg_cand_gpu_slumber_bw_leak_and_pd_sentinel",
            dict(
                c_acc,
                sysctls=dict(
                    c_acc["sysctls"],
                    **{
                        "hw.nx789j_gpu_stats": "slumber=1 idle_bw=1 bus=2 bus_kbps=2136718 slumber_bus_kbps=2136718",
                        "hw.nx789j_usb_pd_stats": "online=1 temp_dc=-2730 pmic_wr=1 vbus_mv=5015 ibus_ma=1150",
                    },
                ),
            ),
            c_c6,
        ),
        (
            "neg_cand_haptic_dropped_and_effaceable_werr",
            dict(
                c_acc,
                sysctls=dict(
                    c_acc["sysctls"],
                    **{
                        "hw.nx789j_haptic_stats": "dropped=5 broken=1 off_res=49 periods=55 tail=8",
                        "hw.nx789j_effaceable": "state=unloaded crypto=fail lockers=0 werr=2",
                    },
                ),
            ),
            c_c6,
        ),
        (
            "neg_cand_iris_dec_test_fail",
            dict(
                c_acc,
                checks=dict(
                    c_acc["checks"],
                    iris_dec_test={"rc": 1, "out": "FAIL [vt HEVC-4K]: timeout\n=== RESULT: FAILED (fails=1) ===\n"},
                ),
            ),
            c_c6,
        ),
        (
            "neg_cand_cam3ad_xnnpack_disabled_and_crash",
            dict(
                c_acc,
                checks=dict(
                    c_acc["checks"],
                    camera_m3_udc_b2b={
                        "logs": "cam3ad: Stock libmfnr_network.so single-mode=2 OK rc=0 rss=71344KB->123472KB xnn=0/0\ncam3ad: [CRASH sig=11] pc=0x2ad32d97c lr=0x103b0fa34 far=0\n",
                    },
                ),
            ),
            c_c6,
        ),
    ]

    tp = sp
    tf = sf
    all_ok = (sf == 0)
    # Compare against clean m_cand as baseline for pure P1 regressions where base had P1>0
    for gname, g_acc, g_c6 in neg_cases:
        mg = extract_wave_metrics(g_acc, g_c6, label=gname, source=gname)
        ref_base = m_cand if gname in (
            "neg_cand_bluetoothd_and_acm_aks_p1_regression",
            "neg_cand_usb_loss_contention_regression",
            "neg_cand_haptic_dropped_and_effaceable_werr",
            "neg_cand_cam3ad_xnnpack_disabled_and_crash",
        ) else m_base
        dg = compare_waves(ref_base, mg)
        caught = (not dg["overall_pass"]) and dg["has_regression"] is True
        neg_guards[gname] = "CAUGHT" if caught else "MISSED"
        if caught:
            tp += 1
        else:
            tf += 1
            all_ok = False

    return {
        "schema": WAVE_COMPARE_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "offline-fixture-wave-compare-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "has_regression": not all_ok,
        "stock_so_enforced": True,
        "checks_passed": tp,
        "checks_failed": tf,
        "scenarios": scenarios,
        "negative_guards": neg_guards,
    }


# ---------------------------------------------------------------------------
# Multi-Wave Chronological Evolution Trend Engine (`nx789j.wave.trend.v1`)
# ---------------------------------------------------------------------------

_TREND_SERIES_SPECS: Tuple[Tuple[str, str, str, str, bool, Optional[float], str], ...] = (
    # (key, label, unit, target, lower_is_better, threshold_val, stroke_color)
    ("wifi_hp_peak_kib", "Wi-Fi DMA Heap Peak", " KiB", "<=49152 KiB", True, 49152.0, "#38bdf8"),
    ("cold_boot_max_temp_c", "Cold-Boot Peak Temp", "°C", "<78°C", True, 78.0, "#fb923c"),
    ("cl5_den", "PSCI CL5 DENIED", "", "lower", True, None, "#a78bfa"),
    ("targeted_5_noise_lines", "COM6 Targeted 5-Sub Noise", " lines", "lower", True, None, "#22c55e"),
    ("gpu_slumber_bus_kbps", "GPU Slumber DDR Bus BW", " KB/s", "0 KB/s", True, 0.0, "#f43f5e"),
    ("cam3ad_peak_rss_mb", "cam3ad Post-Capture RSS", " MiB", "<368 MiB", True, 368.0, "#facc15"),
)

_TREND_TABLE_METRICS: Tuple[Tuple[str, str, str, str], ...] = (
    ("boot_to_com7_s", "Cold Boot to COM7", "s", "<60s"),
    ("com6_total_lines", "COM6 Serial Total Lines", "", "lower"),
    ("targeted_5_noise_lines", "Targeted 5-Sub COM6 Noise", "", "lower"),
    ("com6_p0_count", "COM6 P0 Hard Fails", "", "0"),
    ("com6_p1_count", "COM6 P1 Alerts", "", "0"),
    ("strict_p1_blockers_count", "Strict-P1 Blockers", "", "0"),
    ("bluetoothd_exits", "bluetoothd Exits", "", "0"),
    ("acm_aks_unique", "ACM/AKS Unsupported", "", "0"),
    ("usb_loss_max_contention", "USB LOSS Contention", "", "0"),
    ("bb_wms_total", "Baseband wms err", "", "0"),
    ("wifi_hp_peak_kib", "Wi-Fi hp_peak_kib", " KiB", "<=49152"),
    ("cold_boot_max_temp_c", "Cold-Boot Peak Temp", "°C", "<78°C"),
    ("cl5_den", "PSCI cl5_den", "", "lower"),
    ("cam3ad_peak_rss_mb", "cam3ad Peak RSS", " MiB", "<368"),
    ("cam3ad_m3_peak_rss_kb", "cam3ad M3 Peak RSS", " KB", "<376832"),
    ("cam3ad_xnnpack_applied", "cam3ad XNNPACK Applied", "", "1"),
    ("cam3ad_crash_count", "cam3ad Crash Signals", "", "0"),
    ("cam_used_stock_so_enforced", "USED_STOCK_SO (0x08)", "", "True"),
    ("cam_ois_value", "hw.nx789j_cam_ois", "", "1"),
    ("iris_dec_test_fails", "iris_dec_test Fails", "", "0"),
    ("ips_crash_count", "CrashReporter .ips", "", "0"),
    ("gpu_slumber_bus_kbps", "GPU Slumber DDR BW", " KB/s", "0"),
    ("usb_pd_temp_dc", "USB PD temp_dc", " dC", "[-200..850]"),
    ("usb_pd_pmic_wr", "USB PD pmic_wr", "", "0"),
    ("usb_ncm_zc_total", "USB NCM ZC (tx+rx)", "", ">0"),
    ("haptic_dropped", "Haptic Dropped", "", "0"),
    ("eff_state", "Effaceable State", "", "ok"),
    ("eff_werr", "Effaceable werr", "", "0"),
    ("redwood_metal_label", "RedwoodMetal GPU Banner", "", "G29-v58"),
    ("cold_boot_waterfall_detected", "Cold-Boot Subsystems (15)", "", "15"),
    ("first_frame_flip_rel_ms", "1st Frame Flip (+launchd)", " ms", "lower"),
    ("wifi_link_rel_ms", "Wi-Fi Link Up (+launchd)", " ms", "lower"),
    ("bt_ready_rel_ms", "BT Stage 2 READY (+launchd)", " ms", "lower"),
    ("launchd_failed_lookup_total", "launchd failed lookup", "", "<=400"),
    ("top_noise_prefix_lines", "COM6 Top Prefix Lines", "", "<=400"),
    ("mobileassetd_lines", "COM6 mobileassetd Lines", "", "lower"),
    ("redwood26_lines", "COM6 redwood26 Lines", "", "lower"),
    ("striping_dump_files", "StripingDump_OFE Files", "", "0"),
    ("batt_temp_delta_c", "Battery batt_dc vs batt_c Delta", "°C", "<=3.0°C"),
    ("gpu_pre_wakes_pct", "GPU pre_wakes Ratio", "%", "<=20%"),
    ("sensor_accel_rate_hz", "Stationary accel Rate", " Hz", "<=50 Hz"),
)


def _wave_trend_row(w: Dict[str, Any]) -> Dict[str, Any]:
    """Distill one extracted wave snapshot into a strictly zero-PII chronological ledger row."""
    return {
        "label": str(w.get("label") or "wave"),
        "commit": w.get("git_commit"),
        "boot_to_com7_s": w.get("boot_to_com7_s"),
        "com6_total_lines": w.get("com6_total_lines"),
        "targeted_5_noise_lines": w.get("targeted_5_noise_lines"),
        "targeted_5_noise_breakdown": dict(w.get("targeted_5_noise_breakdown") or {}),
        "com6_p0_count": w.get("com6_p0_count"),
        "com6_p1_count": w.get("com6_p1_count"),
        "strict_p1_blockers_count": len(w.get("strict_p1_blockers") or []),
        "strict_p1_blockers": list(w.get("strict_p1_blockers") or []),
        "bluetoothd_exits": w.get("bluetoothd_exits"),
        "acm_aks_unique": w.get("acm_aks_unique"),
        "usb_loss_max_contention": w.get("usb_loss_max_contention"),
        "bb_wms_total": w.get("bb_wms_total"),
        "wifi_hp_peak_kib": w.get("wifi_hp_peak_kib"),
        "wifi_hp_bad_frees": w.get("wifi_hp_bad_frees"),
        "wifi_rddm": w.get("wifi_rddm"),
        "cold_boot_max_temp_c": w.get("cold_boot_max_temp_c"),
        "cl5_den": w.get("cl5_den"),
        "cam3ad_peak_rss_mb": w.get("cam3ad_peak_rss_mb"),
        "cam3ad_m3_peak_rss_kb": w.get("cam3ad_m3_peak_rss_kb"),
        "cam3ad_xnnpack_applied": w.get("cam3ad_xnnpack_applied"),
        "cam3ad_xnnpack_nodes": w.get("cam3ad_xnnpack_nodes"),
        "cam3ad_crash_count": w.get("cam3ad_crash_count"),
        "cam_used_stock_so_enforced": bool(w.get("cam_used_stock_so_enforced", True)),
        "cam_udc_jetsam_neg6": w.get("cam_udc_jetsam_neg6"),
        "cam_ois_value": w.get("cam_ois_value"),
        "iris_dec_test_fails": w.get("iris_dec_test_fails"),
        "ips_crash_count": w.get("ips_crash_count", w.get("ips_crashes")),
        "ips_crashes": w.get("ips_crashes"),
        "gpu_slumber_bus_kbps": w.get("gpu_slumber_bus_kbps"),
        "usb_pd_temp_dc": w.get("usb_pd_temp_dc"),
        "usb_pd_temp_valid": w.get("usb_pd_temp_valid"),
        "usb_pd_pmic_wr": w.get("usb_pd_pmic_wr"),
        "usb_ncm_zc_total": w.get("usb_ncm_zc_total"),
        "haptic_dropped": w.get("haptic_dropped"),
        "haptic_broken": w.get("haptic_broken"),
        "eff_state": w.get("eff_state"),
        "eff_crypto": w.get("eff_crypto"),
        "eff_crypto_ok": w.get("eff_crypto_ok"),
        "eff_werr": w.get("eff_werr"),
        "redwood_metal_label": w.get("redwood_metal_label"),
        "redwood_metal_gpu_gen": w.get("redwood_metal_gpu_gen"),
        "redwood_metal_gpu29": bool(w.get("redwood_metal_gpu29", False)),
        "cold_boot_waterfall_detected": w.get("cold_boot_waterfall_detected"),
        "first_frame_flip_rel_ms": w.get("first_frame_flip_rel_ms"),
        "wifi_link_rel_ms": w.get("wifi_link_rel_ms"),
        "bt_ready_rel_ms": w.get("bt_ready_rel_ms"),
        "mpss_ready_ms": w.get("mpss_ready_ms"),
        "launchd_failed_lookup_total": w.get("launchd_failed_lookup_total"),
        "top_noise_prefix": w.get("top_noise_prefix"),
        "top_noise_prefix_lines": w.get("top_noise_prefix_lines"),
        "mobileassetd_lines": w.get("mobileassetd_lines"),
        "redwood26_lines": w.get("redwood26_lines"),
        "striping_dump_files": w.get("striping_dump_files"),
        "batt_temp_delta_c": w.get("batt_temp_delta_c"),
        "gpu_pre_wakes_pct": w.get("gpu_pre_wakes_pct"),
        "sensor_accel_rate_hz": w.get("sensor_accel_rate_hz"),
    }


def build_wave_trend(
    waves: Sequence[Dict[str, Any]],
    *,
    max_boot_regress_s: float = 3.0,
    max_temp_regress_c: float = 2.0,
    max_wifi_peak_regress_pct: float = 5.0,
    max_com6_lines_regress_pct: float = 15.0,
) -> Dict[str, Any]:
    """Build a fail-closed multi-wave chronological evolution ledger (`nx789j.wave.trend.v1`)."""
    if len(waves) < 2:
        raise ValueError("build_wave_trend requires at least 2 chronological wave snapshots")

    rows = [_wave_trend_row(w) for w in waves]
    labels = [r["label"] for r in rows]

    steps: List[Dict[str, Any]] = []
    for i in range(len(waves) - 1):
        sd = compare_waves(
            waves[i],
            waves[i + 1],
            max_boot_regress_s=max_boot_regress_s,
            max_temp_regress_c=max_temp_regress_c,
            max_wifi_peak_regress_pct=max_wifi_peak_regress_pct,
            max_com6_lines_regress_pct=max_com6_lines_regress_pct,
        )
        steps.append({
            "step_index": i + 1,
            "base_label": sd["base_label"],
            "cand_label": sd["cand_label"],
            "verdict": sd["verdict"],
            "trend_outcome": sd["trend_outcome"],
            "overall_pass": sd["overall_pass"],
            "checks_passed": sd["checks_passed"],
            "checks_failed": sd["checks_failed"],
            "safety_breaches": list(sd["safety_breaches"]),
            "blocking_reasons": list(sd["blocking_reasons"]),
            "improvements": list(sd["improvements"]),
            "strict_p1_resolved": list((sd.get("strict_p1_blockers_diff") or {}).get("resolved") or []),
            "strict_p1_introduced": list((sd.get("strict_p1_blockers_diff") or {}).get("introduced") or []),
            "targeted_noise_reduction": dict(sd.get("targeted_noise_reduction") or {}),
        })

    net_diff = compare_waves(
        waves[0],
        waves[-1],
        max_boot_regress_s=max_boot_regress_s,
        max_temp_regress_c=max_temp_regress_c,
        max_wifi_peak_regress_pct=max_wifi_peak_regress_pct,
        max_com6_lines_regress_pct=max_com6_lines_regress_pct,
    )

    series: Dict[str, Dict[str, Any]] = {}
    for key, lbl, unit, target, lower_better, thr_v, color in _TREND_SERIES_SPECS:
        vals = [r.get(key) for r in rows]
        non_null = [v for v in vals if v is not None]
        first_v = non_null[0] if non_null else None
        last_v = non_null[-1] if non_null else None
        net_d: Optional[float] = None
        net_p: Optional[float] = None
        if first_v is not None and last_v is not None and len(non_null) >= 2:
            net_d = int(last_v - first_v) if (isinstance(first_v, int) and isinstance(last_v, int)) else round(float(last_v) - float(first_v), 2)
            net_p = _pct_delta(float(first_v), float(last_v))
        series[key] = {
            "key": key,
            "label": lbl,
            "unit": unit,
            "target": target,
            "lower_is_better": lower_better,
            "threshold": thr_v,
            "color": color,
            "values": vals,
            "first": first_v,
            "latest": last_v,
            "net_delta": net_d,
            "net_delta_pct": net_p,
        }

    # 5-subsystem targeted noise chronological matrix
    noise_matrix: Dict[str, List[int]] = {
        tp_k: [int((r.get("targeted_5_noise_breakdown") or {}).get(tp_k, 0)) for r in rows]
        for tp_k in _TARGETED_NOISE_PREFIXES
    }
    noise_totals = [int(r.get("targeted_5_noise_lines") or 0) for r in rows]
    noise_first = noise_totals[0] if noise_totals else 0
    noise_last = noise_totals[-1] if noise_totals else 0
    noise_red_pct = round(100.0 * (noise_first - noise_last) / float(noise_first), 1) if noise_first > 0 else (0.0 if noise_last == 0 else -100.0)

    # Latest-step fail-closed gate (historical fixes in earlier steps are recorded without blocking if resolved in latest)
    latest_step = steps[-1]
    safety_breaches = list(latest_step["safety_breaches"])
    regressions = list(latest_step["blocking_reasons"])
    overall_pass = bool(latest_step["overall_pass"]) and len(safety_breaches) == 0 and len(regressions) == 0
    verdict = "PASS" if overall_pass else ("FAIL" if safety_breaches else "REGRESSED")
    trend_outcome = latest_step["trend_outcome"] if overall_pass else ("BREACH" if safety_breaches else "REGRESSED")

    return {
        "schema": WAVE_TREND_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "wave_count": len(rows),
        "wave_labels": labels,
        "first_wave": labels[0],
        "latest_wave": labels[-1],
        "verdict": verdict,
        "trend_outcome": trend_outcome,
        "overall_pass": overall_pass,
        "has_regression": not overall_pass,
        "regression_count": len(regressions),
        "stock_so_enforced": bool(rows[-1]["cam_used_stock_so_enforced"]),
        "checks_passed": int(latest_step["checks_passed"]),
        "checks_failed": int(latest_step["checks_failed"]),
        "safety_breaches": safety_breaches,
        "regressions": regressions,
        "blocking_reasons": regressions,
        "improvements": list(net_diff["improvements"]),
        "rows": rows,
        "steps": steps,
        "series": series,
        "targeted_noise_trend": {
            "prefixes": list(_TARGETED_NOISE_PREFIXES),
            "by_prefix": noise_matrix,
            "totals": noise_totals,
            "first_total": noise_first,
            "latest_total": noise_last,
            "total_delta": noise_last - noise_first,
            "total_reduction_pct": noise_red_pct,
        },
        "net_diff_summary": {
            "base_label": net_diff["base_label"],
            "cand_label": net_diff["cand_label"],
            "verdict": net_diff["verdict"],
            "trend_outcome": net_diff["trend_outcome"],
            "strict_p1_blockers_diff": net_diff["strict_p1_blockers_diff"],
            "improvements": net_diff["improvements"],
        },
    }


def _fmt_trend_val(val: Any, unit: str = "") -> str:
    if val is None:
        return "-"
    if isinstance(val, bool):
        return "True" if val else "False"
    if isinstance(val, float):
        return f"{val:.1f}{unit}"
    return f"{val}{unit}"


def render_wave_trend_markdown(
    trend: Dict[str, Any],
    title: Optional[str] = None,
) -> str:
    """Render concise pure-LF GFM Markdown multi-wave chronological evolution report."""
    labels = list(trend.get("wave_labels") or [])
    chain = " -> ".join(labels)
    hdr = title or f"NX789J Multi-Wave Real-Silicon Evolution Trend ({chain})"
    rows = list(trend.get("rows") or [])

    lines = [
        f"# {hdr}",
        (
            f"- **Verdict**: **{trend.get('verdict')}** (`{trend.get('trend_outcome')}`) | "
            f"**Schema**: `{trend.get('schema', WAVE_TREND_SCHEMA)}` | "
            f"**Waves**: `{trend.get('wave_count', len(rows))}` (`{chain}`) | "
            f"**Read-Only**: `{trend.get('readonly', True)}` | **Zero-PII**: `{trend.get('zero_pii_ok', True)}` | "
            f"**USED_STOCK_SO**: `{trend.get('stock_so_enforced')}`"
        ),
    ]
    if trend.get("safety_breaches"):
        lines.append(f"- **Latest Safety Breaches**: `{', '.join(trend['safety_breaches'])}`")
    if trend.get("regressions"):
        lines.append(f"- **Latest Blocking Regressions**: `{', '.join(trend['regressions'])}`")

    # 1. Chronological KPI Overview Matrix
    lines.extend([
        "",
        "## Multi-Wave Real-Silicon KPI Overview",
        "| Metric | " + " | ".join(labels) + " | Net Delta | Target |",
        "| --- | " + " | ".join("---:" for _ in labels) + " | ---: | --- |",
    ])
    for key, lbl, unit, target in _TREND_TABLE_METRICS:
        vals = [r.get(key) for r in rows]
        if all(v is None for v in vals):
            continue
        cells = [f"`{_fmt_trend_val(v, unit)}`" for v in vals]
        non_null_num = [v for v in vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
        non_null_any = [v for v in vals if v is not None]
        if len(non_null_num) >= 2:
            d = non_null_num[-1] - non_null_num[0]
            ds = f"{d:+.1f}{unit}" if isinstance(d, float) else f"{d:+d}{unit}"
            p = _pct_delta(float(non_null_num[0]), float(non_null_num[-1]))
            net_s = f"`{ds} ({p:+.1f}%)`" if p is not None else f"`{ds}`"
        elif len(non_null_any) >= 2 and non_null_any[0] != non_null_any[-1]:
            net_s = f"`{non_null_any[0]} -> {non_null_any[-1]}`"
        else:
            net_s = "`-`"
        lines.append(f"| {lbl} | " + " | ".join(cells) + f" | {net_s} | {target} |")

    # 2. Targeted 5-Subsystem COM6 Noise Evolution
    tnt = trend.get("targeted_noise_trend") or {}
    by_p = tnt.get("by_prefix") or {}
    if by_p:
        lines.extend([
            "",
            f"## Targeted 5-Subsystem COM6 Noise Evolution (`{tnt.get('first_total', 0)} -> {tnt.get('latest_total', 0)}` lines, `{float(tnt.get('total_reduction_pct', 0.0)):+.1f}%` reduction)",
            "| Target Prefix | " + " | ".join(labels) + " | Net Delta | Reduction |",
            "| --- | " + " | ".join("---:" for _ in labels) + " | ---: | ---: |",
        ])
        for pfx in tnt.get("prefixes") or _TARGETED_NOISE_PREFIXES:
            pvals = list(by_p.get(pfx) or [])
            if not pvals:
                continue
            b0, bl = pvals[0], pvals[-1]
            red = round(100.0 * (b0 - bl) / float(b0), 1) if b0 > 0 else (0.0 if bl == 0 else -100.0)
            lines.append(f"| `{pfx}` | " + " | ".join(str(v) for v in pvals) + f" | {bl - b0:+d} | {red:+.1f}% |")
        tots = list(tnt.get("totals") or [])
        if tots:
            lines.append(
                "| **TOTAL (5 targets)** | "
                + " | ".join(f"**{v}**" for v in tots)
                + f" | **{int(tnt.get('total_delta', 0)):+d}** | **{float(tnt.get('total_reduction_pct', 0.0)):+.1f}%** |"
            )

    # 3. Consecutive Wave-to-Wave Transition Audit
    steps = list(trend.get("steps") or [])
    if steps:
        lines.extend([
            "",
            "## Step-by-Step Transition Audit",
            "| Step | Transition | Verdict | Checks (P/F) | Strict-P1 Resolved | Key Notes |",
            "| ---: | --- | :---: | :---: | --- | --- |",
        ])
        for st in steps:
            res_s = ", ".join(st.get("strict_p1_resolved") or []) or "none"
            notes = st.get("blocking_reasons")[:2] if st.get("blocking_reasons") else (st.get("improvements")[:3] or ["unchanged"])
            lines.append(
                f"| {st['step_index']} | `{st['base_label']} -> {st['cand_label']}` | **{st['verdict']}** "
                f"| {st['checks_passed']}/{st['checks_failed']} | `{res_s}` | {'; '.join(notes)} |"
            )

    return "\n".join(lines) + "\n"


def _render_single_trend_panel_svg(
    labels: Sequence[str],
    spec: Dict[str, Any],
) -> str:
    """Render one zero-dependency pure inline SVG line/dot trend chart panel."""
    esc = lambda v: html.escape(str(v), quote=True)
    w, h = 540, 196
    pl, pr, pt, pb = 58, 24, 34, 34
    cw = w - pl - pr
    ch = h - pt - pb

    vals = list(spec.get("values") or [])
    unit = str(spec.get("unit") or "")
    thr = spec.get("threshold")
    stroke = str(spec.get("color") or "#38bdf8")

    num_pts = [(i, float(v)) for i, v in enumerate(vals) if isinstance(v, (int, float)) and not isinstance(v, bool)]
    n = max(len(labels), 2)

    all_y = [p[1] for p in num_pts]
    if thr is not None and isinstance(thr, (int, float)):
        all_y.append(float(thr))
    ymin = 0.0
    ymax = max(all_y) * 1.15 if all_y and max(all_y) > 0 else 10.0

    def _x(idx: int) -> float:
        return pl + (cw * 0.5 if len(labels) <= 1 else cw * float(idx) / float(n - 1))

    def _y(val: float) -> float:
        frac = max(0.0, min(1.0, (val - ymin) / max(ymax - ymin, 1e-6)))
        return pt + ch * (1.0 - frac)

    parts: List[str] = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" role="img" aria-label="{esc(spec.get("label", "Trend"))}">',
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="8" fill="#0f172a" stroke="#1e293b"/>',
        f'<text x="14" y="20" fill="#f8fafc" font-size="12" font-weight="700">{esc(spec.get("label", ""))}</text>',
        f'<text x="{w - 14}" y="20" text-anchor="end" fill="#94a3b8" font-size="10.5">Target: {esc(spec.get("target", "-"))}</text>',
    ]

    # Horizontal gridlines (0%, 50%, 100%)
    for gfrac in (0.0, 0.5, 1.0):
        gv = ymin + (ymax - ymin) * gfrac
        gy = _y(gv)
        parts.append(f'<line x1="{pl}" y1="{gy:.1f}" x2="{w - pr}" y2="{gy:.1f}" stroke="#1e293b" stroke-width="1"/>')
        lbl_g = f"{gv:.0f}" if ymax >= 20 else f"{gv:.1f}"
        parts.append(f'<text x="{pl - 6}" y="{gy + 3.5:.1f}" text-anchor="end" fill="#64748b" font-size="9.5">{esc(lbl_g)}</text>')

    # Optional target threshold dashed line
    if thr is not None and isinstance(thr, (int, float)) and float(thr) > 0.0:
        ty = _y(float(thr))
        parts.append(f'<line x1="{pl}" y1="{ty:.1f}" x2="{w - pr}" y2="{ty:.1f}" stroke="#ef4444" stroke-width="1.2" stroke-dasharray="4 3"/>')
        parts.append(f'<text x="{w - pr - 2}" y="{ty - 3.5:.1f}" text-anchor="end" fill="#fca5a5" font-size="9">limit {thr:g}{esc(unit)}</text>')

    # X-axis wave labels
    for i, lb in enumerate(labels):
        xx = _x(i)
        parts.append(f'<text x="{xx:.1f}" y="{h - 11}" text-anchor="middle" fill="#94a3b8" font-size="10">{esc(lb)}</text>')

    if len(num_pts) >= 2:
        pts_str = " ".join(f"{_x(i):.1f},{_y(v):.1f}" for i, v in num_pts)
        poly_str = f"{_x(num_pts[0][0]):.1f},{_y(ymin):.1f} " + pts_str + f" {_x(num_pts[-1][0]):.1f},{_y(ymin):.1f}"
        parts.append(f'<polygon points="{poly_str}" fill="{stroke}" fill-opacity="0.12"/>')
        parts.append(f'<polyline points="{pts_str}" fill="none" stroke="{stroke}" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round"/>')

    for i, v in num_pts:
        cx, cy = _x(i), _y(v)
        parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="4.2" fill="{stroke}" stroke="#0f172a" stroke-width="1.6"/>')
        vtxt = f"{v:g}{unit}"
        parts.append(f'<text x="{cx:.1f}" y="{max(pt + 10, cy - 8):.1f}" text-anchor="middle" fill="#f8fafc" font-size="10" font-weight="600">{esc(vtxt)}</text>')

    if not num_pts:
        parts.append(f'<text x="{w / 2:.1f}" y="{h / 2:.1f}" text-anchor="middle" fill="#64748b" font-size="11">No data recorded across waves</text>')

    parts.append("</svg>")
    return "".join(parts)


def _render_trend_noise_bars_svg(trend: Dict[str, Any]) -> str:
    """Render zero-CDN pure inline SVG grouped bar chart for the 5 targeted COM6 noise prefixes."""
    esc = lambda v: html.escape(str(v), quote=True)
    tnt = trend.get("targeted_noise_trend") or {}
    by_p = tnt.get("by_prefix") or {}
    pfxs = list(tnt.get("prefixes") or _TARGETED_NOISE_PREFIXES)
    labels = list(trend.get("wave_labels") or [])
    if not pfxs or not labels:
        return ""

    palette = ("#64748b", "#38bdf8", "#a78bfa", "#22c55e", "#f59e0b", "#ec4899")
    nw = len(labels)
    max_v = max([1] + [int(v) for p in pfxs for v in (by_p.get(p) or [])])

    w = 1100
    bar_h = 10
    row_gap = 12
    row_h = nw * (bar_h + 2) + row_gap
    top_pad = 36
    h = top_pad + len(pfxs) * row_h + 18
    x0 = 148
    bar_max_w = 840

    parts: List[str] = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" role="img" aria-label="Targeted 5-Subsystem COM6 Noise Bars">',
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="8" fill="#0f172a" stroke="#1e293b"/>',
        '<text x="14" y="22" fill="#f8fafc" font-size="12" font-weight="700">Targeted 5-Subsystem COM6 Noise Bars (lines per wave)</text>',
    ]
    # Legend
    lx = 390
    for wi, wl in enumerate(labels):
        col = palette[wi % len(palette)]
        parts.append(f'<rect x="{lx}" y="12" width="10" height="10" rx="2" fill="{col}"/>')
        parts.append(f'<text x="{lx + 14}" y="21" fill="#cbd5e1" font-size="10.5">{esc(wl)}</text>')
        lx += max(96, len(wl) * 7 + 28)

    y = top_pad
    for pfx in pfxs:
        pvals = list(by_p.get(pfx) or [0] * nw)
        mid_y = y + (nw * (bar_h + 2)) * 0.5 + 3
        parts.append(f'<text x="14" y="{mid_y:.1f}" fill="#e2e8f0" font-size="11.5" font-weight="600">{esc(pfx)}</text>')
        for wi, pv in enumerate(pvals):
            col = palette[wi % len(palette)]
            bw = int(round(bar_max_w * float(pv) / float(max_v))) if pv > 0 else 2
            by = y + wi * (bar_h + 2)
            parts.append(f'<rect x="{x0}" y="{by}" width="{bw}" height="{bar_h}" rx="2" fill="{col}"/>')
            parts.append(f'<text x="{x0 + bw + 6}" y="{by + 8.5:.1f}" fill="#cbd5e1" font-size="9.5">{int(pv)}</text>')
        y += row_h

    parts.append("</svg>")
    return "".join(parts)


def render_wave_trend_html(
    trend: Dict[str, Any],
    title: Optional[str] = None,
) -> str:
    """Render self-contained zero-CDN XSS-safe HTML5 multi-wave evolution report (pure LF, inline SVG)."""
    esc = lambda v: html.escape(str(v), quote=True)
    labels = list(trend.get("wave_labels") or [])
    chain = " -> ".join(labels)
    hdr = title or f"NX789J Multi-Wave Real-Silicon Evolution Trend ({chain})"
    ok = bool(trend.get("overall_pass"))
    ver = str(trend.get("verdict") or "FAIL")
    rows = list(trend.get("rows") or [])
    series = trend.get("series") or {}
    tnt = trend.get("targeted_noise_trend") or {}

    svg_panels = [
        f"<div class='svg-cell'>{_render_single_trend_panel_svg(labels, series[k])}</div>"
        for k, *_ in _TREND_SERIES_SPECS
        if k in series
    ]
    noise_bars_svg = _render_trend_noise_bars_svg(trend)

    # Overview matrix HTML rows
    hdr_cols = "".join(f"<th>{esc(lb)}</th>" for lb in labels)
    m_rows: List[str] = []
    for key, lbl, unit, target in _TREND_TABLE_METRICS:
        vals = [r.get(key) for r in rows]
        if all(v is None for v in vals):
            continue
        cells = "".join(f"<td><code>{esc(_fmt_trend_val(v, unit))}</code></td>" for v in vals)
        non_null_num = [v for v in vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
        non_null_any = [v for v in vals if v is not None]
        if len(non_null_num) >= 2:
            d = non_null_num[-1] - non_null_num[0]
            ds = f"{d:+.1f}{unit}" if isinstance(d, float) else f"{d:+d}{unit}"
            p = _pct_delta(float(non_null_num[0]), float(non_null_num[-1]))
            net_s = f"{ds} ({p:+.1f}%)" if p is not None else ds
        elif len(non_null_any) >= 2 and non_null_any[0] != non_null_any[-1]:
            net_s = f"{non_null_any[0]} -> {non_null_any[-1]}"
        else:
            net_s = "-"
        m_rows.append(f"<tr><td><b>{esc(lbl)}</b></td>{cells}<td><code>{esc(net_s)}</code></td><td>{esc(target)}</td></tr>")

    # Step audit rows
    st_rows: List[str] = []
    for st in trend.get("steps") or []:
        pcls = "pill-ok" if st.get("overall_pass") else "pill-fail"
        notes = st.get("blocking_reasons")[:2] if st.get("blocking_reasons") else (st.get("improvements")[:3] or ["unchanged"])
        st_rows.append(
            f"<tr><td>{int(st['step_index'])}</td><td><code>{esc(st['base_label'])} &rarr; {esc(st['cand_label'])}</code></td>"
            f"<td><span class='pill {pcls}'>{esc(st['verdict'])}</span></td>"
            f"<td>{int(st['checks_passed'])} / {int(st['checks_failed'])}</td>"
            f"<td>{esc('; '.join(notes))}</td></tr>"
        )

    css = (
        "body{margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1200px;margin:0 auto;}header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px;}"
        "h1{margin:0;font-size:1.45rem;color:#f8fafc;}h2{margin:0 0 10px 0;font-size:1.02rem;color:#38bdf8;}"
        ".badge-pass{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".badge-fail{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px;}"
        ".svg-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(440px,1fr));gap:12px;}"
        ".svg-cell{min-width:0;}"
        "table{width:100%;border-collapse:collapse;font-size:0.84rem;}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #334155;}"
        "th{color:#94a3b8;background:#162033;}code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,Consolas,monospace;font-size:0.82em;color:#cbd5e1;}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.74rem;font-weight:700;}"
        ".pill-ok{background:#14532d;color:#86efac;}.pill-fail{background:#7f1d1d;color:#fecaca;}"
        "footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:18px;}"
    )
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{esc(hdr)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{esc(hdr)}</h1><div>Schema: <code>{WAVE_TREND_SCHEMA}</code> | "
        f"Waves: <code>{int(trend.get('wave_count', len(rows)))}</code> | "
        f"Targeted 5-Sub Noise: <code>{int(tnt.get('first_total', 0))} &rarr; {int(tnt.get('latest_total', 0))}</code> "
        f"(<code>{float(tnt.get('total_reduction_pct', 0.0)):+.1f}%</code>)</div></div>"
        f"<div class=\"{'badge-pass' if ok else 'badge-fail'}\">{esc(ver)} ({esc(trend.get('trend_outcome', '-'))})</div></header>\n"
        f"<section class=\"card\"><h2>Multi-Wave KPI Trend Curves (Pure Inline SVG)</h2><div class=\"svg-grid\">{''.join(svg_panels)}</div></section>\n"
        f"<section class=\"card\"><h2>Targeted 5-Subsystem COM6 Noise Bar Comparison</h2>{noise_bars_svg}</section>\n"
        f"<section class=\"card\"><h2>Multi-Wave Real-Silicon KPI Overview</h2><table><thead><tr><th>Metric</th>{hdr_cols}<th>Net Delta</th><th>Target</th></tr></thead>"
        "<tbody>" + "\n".join(m_rows) + "</tbody></table></section>\n"
        f"<section class=\"card\"><h2>Step-by-Step Transition Audit</h2><table><thead><tr><th>#</th><th>Transition</th><th>Verdict</th><th>Checks (P/F)</th><th>Key Notes</th></tr></thead>"
        "<tbody>" + "\n".join(st_rows) + "</tbody></table></section>\n"
        "<footer>Generated offline by scripts/cam_eval/wave_compare_live.py --wave-dirs (zero external assets).</footer>\n"
        "</div></body>\n</html>\n"
    )


def _make_offline_4wave_trend_fixtures() -> List[Tuple[str, Dict[str, Any], str]]:
    """Sanitized 4-wave real-silicon progression: v58-wave17 -> v58-wave17b -> v58-wave18 -> v58-wave19."""
    w17b_acc, w17b_c6, w18_acc, w18_c6 = _make_offline_w17b_vs_w18_fixtures()

    # Wave 17: slightly noisier & higher thermal/RSS baseline before wave17b
    w17_acc = dict(
        w17b_acc,
        trial="t155-full-platform-v58-wave17",
        git_commit="a1111112222333344445555",
        boot_to_com7_s=64.0,
        sysctls=dict(
            w17b_acc["sysctls"],
            **{
                "hw.nx789j_wifi_stats": w17b_acc["sysctls"]["hw.nx789j_wifi_stats"].replace("hp_peak_kib=63785", "hp_peak_kib=65100"),
                "hw.nx789j_cpu_stats": w17b_acc["sysctls"]["hw.nx789j_cpu_stats"].replace("cl5_den=1096", "cl5_den=1420"),
            },
        ),
    )
    w17_c6 = w17b_c6.replace("hottest 85.3 C", "hottest 86.4 C") + ("adsp: ping\n" * 20) + ("apple80211: configd gets 12/1\n" * 15)

    # Wave 19: further converged target (cl5_den -> 40, temp -> 71.2 C, haptic_dropped -> 0, noise further cut)
    w19_acc = dict(
        w18_acc,
        trial="t155-full-platform-v58-wave19",
        git_commit="60d9862abcdef1234567890",
        boot_to_com7_s=51.8,
        sysctls=dict(
            w18_acc["sysctls"],
            **{
                "hw.nx789j_wifi_stats": w18_acc["sysctls"]["hw.nx789j_wifi_stats"].replace("hp_peak_kib=41372", "hp_peak_kib=39800"),
                "hw.nx789j_cpu_stats": w18_acc["sysctls"]["hw.nx789j_cpu_stats"].replace("cl5_den=195", "cl5_den=40"),
                "hw.nx789j_usb_ncm_stats": "rx_pkt=620 tx_pkt=210 rx_drop=0 rx_err=0 tx_zc=208 rx_zc=612",
            },
        ),
    )
    w19_c6 = (
        c6f._make_offline_healthy_com6_log()
        + "dcpu: governor: cpu 2400000 kHz (level 10/13, busiest 90%) prime 2476800 kHz (level 8/11, busiest 85%); GPU 342 MHz; hottest 71.2 C (sensor 104), the GPU's 47 C\n"
        + ("adsp: summary\n" * 5)
        + ("dgpu: slumber ok\n" * 2)
        + ("MiniIOSurface: ready\n" * 2)
        + ("apple80211: state change\n" * 2)
        + ("periph-bt: compact summary\n" * 1)
    )
    return [
        ("v58-wave17", w17_acc, w17_c6),
        ("v58-wave17b", w17b_acc, w17b_c6),
        ("v58-wave18", w18_acc, w18_c6),
        ("v58-wave19", w19_acc, w19_c6),
    ]


def run_offline_wave_trend_suite() -> Dict[str, Any]:
    """Deterministic CI suite for multi-wave trend engine (`nx789j.wave.trend.v1`): 4-wave PASS + 6 fail-closed guards."""
    raw_waves = _make_offline_4wave_trend_fixtures()
    ms = [extract_wave_metrics(acc, c6, label=lbl, source=f"{lbl}.log") for lbl, acc, c6 in raw_waves]
    tr = build_wave_trend(ms)
    md = render_wave_trend_markdown(tr)
    ht = render_wave_trend_html(tr, title="Wave 46 Trend <script>tr()</script>")

    sc_checks = {
        "verdict_pass_4waves": tr["verdict"] == "PASS" and tr["overall_pass"] is True and tr["wave_count"] == 4,
        "labels_ordered": tr["wave_labels"] == ["v58-wave17", "v58-wave17b", "v58-wave18", "v58-wave19"],
        "steps_count_3": len(tr["steps"]) == 3 and tr["steps"][-1]["overall_pass"] is True,
        "wifi_thermal_cl5_monotonic_drop": (
            tr["series"]["wifi_hp_peak_kib"]["first"] == 65100
            and tr["series"]["wifi_hp_peak_kib"]["latest"] == 39800
            and tr["series"]["cold_boot_max_temp_c"]["latest"] == 71.2
            and tr["series"]["cl5_den"]["latest"] == 40
        ),
        "gpu_bw_pd_haptic_eff_converged": (
            tr["rows"][-1]["gpu_slumber_bus_kbps"] == 0
            and tr["rows"][-1]["usb_pd_temp_valid"] is True
            and tr["rows"][-1]["haptic_dropped"] == 0
            and tr["rows"][-1]["eff_state"] == "ok"
        ),
        "targeted_noise_cut_over_90pct": tr["targeted_noise_trend"]["total_reduction_pct"] >= 90.0,
        "svg_and_html_xss_zero_cdn_zero_pii_lf": (
            ht.startswith("<!DOCTYPE html>")
            and "<svg " in ht and "<polyline " in ht and "<rect " in ht
            and "\r" not in ht and "\r" not in md
            and "<script>tr()</script>" not in ht
            and "&lt;script&gt;tr()&lt;/script&gt;" in ht
            and "http://" not in ht.lower() and "https://" not in ht.lower()
            and "0000052445730001" not in json.dumps(tr)
            and "Multi-Wave Real-Silicon KPI Overview" in md
        ),
    }
    sp = sum(1 for v in sc_checks.values() if v)
    sf = len(sc_checks) - sp
    scenarios = {
        "4wave-v58-wave17-to-wave19-evolution": {"verdict": "PASS" if sf == 0 else "FAIL", "checks_passed": sp, "checks_failed": sf},
    }

    w19_lbl, w19_acc, w19_c6 = raw_waves[-1]
    neg_defs: List[Tuple[str, Dict[str, Any], str]] = [
        ("neg_trend_latest_panic_p0", w19_acc, w19_c6 + "panic(cpu 0 caller 0xfffffff007001122): test @mtx.c:184\n"),
        ("neg_trend_latest_stock_so_zero", w19_acc, w19_c6.replace("stock_so=1 ocl=0", "stock_so=0 ocl=1").replace("flags=0x68", "flags=0x70")),
        ("neg_trend_latest_rss_over_368mb", dict(w19_acc, checks=dict(w19_acc["checks"], camera_stock_so_ois=dict(w19_acc["checks"]["camera_stock_so_ois"], cam3ad_peak_rss_mb=405.0))), w19_c6),
        ("neg_trend_latest_gpu_slumber_bw_leak", dict(w19_acc, sysctls=dict(w19_acc["sysctls"], **{"hw.nx789j_gpu_stats": "slumber=1 idle_bw=1 bus=2 bus_kbps=2136718 slumber_bus_kbps=2136718"})), w19_c6),
        ("neg_trend_latest_pd_sentinel_and_pmic_wr", dict(w19_acc, sysctls=dict(w19_acc["sysctls"], **{"hw.nx789j_usb_pd_stats": "online=1 temp_dc=-2730 pmic_wr=1"})), w19_c6),
        (
            "neg_trend_latest_wifi_peak_and_temp_regression",
            dict(w19_acc, sysctls=dict(w19_acc["sysctls"], **{"hw.nx789j_wifi_stats": w19_acc["sysctls"]["hw.nx789j_wifi_stats"].replace("hp_peak_kib=39800", "hp_peak_kib=72000")})),
            w19_c6.replace("hottest 71.2 C", "hottest 89.5 C"),
        ),
    ]
    neg_guards: Dict[str, str] = {}
    tp, tf = sp, sf
    all_ok = (sf == 0)
    for gname, g_acc, g_c6 in neg_defs:
        mg = extract_wave_metrics(g_acc, g_c6, label=gname, source=gname)
        tg = build_wave_trend(ms[:-1] + [mg])
        caught = (not tg["overall_pass"]) and tg["has_regression"] is True
        neg_guards[gname] = "CAUGHT" if caught else "MISSED"
        if caught:
            tp += 1
        else:
            tf += 1
            all_ok = False

    return {
        "schema": WAVE_TREND_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "offline-fixture-wave-trend-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "has_regression": not all_ok,
        "wave_count": 4,
        "regression_count": 0 if all_ok else 1,
        "stock_so_enforced": True,
        "checks_passed": tp,
        "checks_failed": tf,
        "scenarios": scenarios,
        "negative_guards": neg_guards,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="NX789J read-only cross-wave real-silicon regression & serial noise comparator"
    )
    ap.add_argument("--offline-fixture", choices=("all", "trend-all"), help="Run deterministic offline cross-wave comparison (all) or multi-wave trend (trend-all) CI suite")
    ap.add_argument("--wave-dirs", nargs="+", metavar="[LABEL=]DIR", help="Chronological real-silicon wave directories (>=2) for multi-wave trend & pure inline SVG charts")
    ap.add_argument("--base-dir", type=pathlib.Path, help="Baseline real-silicon trial directory (auto-discovers *accept*.json & com6_*.log)")
    ap.add_argument("--cand-dir", type=pathlib.Path, help="Candidate real-silicon trial directory")
    ap.add_argument("--base-accept", type=pathlib.Path, help="Baseline accept JSON path")
    ap.add_argument("--base-com6", type=pathlib.Path, help="Baseline COM6 serial log path")
    ap.add_argument("--cand-accept", type=pathlib.Path, help="Candidate accept JSON path")
    ap.add_argument("--cand-com6", type=pathlib.Path, help="Candidate COM6 serial log path")
    ap.add_argument("--base-label", default=None, help="Baseline wave label (e.g. v58-wave17b)")
    ap.add_argument("--cand-label", default=None, help="Candidate wave label (e.g. v58-wave18)")
    ap.add_argument("--title", default=None, help="Custom report title")
    ap.add_argument("--json-out", type=pathlib.Path, help="Write JSON diff report (pure LF)")
    ap.add_argument("--md-out", type=pathlib.Path, help="Write GFM Markdown trend table (pure LF)")
    ap.add_argument("--html-out", type=pathlib.Path, help="Write zero-CDN XSS-safe HTML5 report (pure LF)")
    ap.add_argument("--json", action="store_true", help="Print JSON to stdout instead of Markdown")
    ap.add_argument("--fail-on-regression", action="store_true", help="Exit 2 on FAIL / REGRESSED")
    args = ap.parse_args(argv)

    if args.offline_fixture in ("all", "trend-all"):
        rep = run_offline_wave_trend_suite() if args.offline_fixture == "trend-all" else run_offline_wave_compare_suite()
        jtxt = json.dumps(rep, indent=2, ensure_ascii=False) + "\n"
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(jtxt, encoding="utf-8", newline="\n")
        print(jtxt.rstrip())
        return 0 if rep["overall_pass"] else 2

    if args.wave_dirs:
        if len(args.wave_dirs) < 2:
            ap.error("--wave-dirs requires at least 2 chronological trial directories")
        wave_ms: List[Dict[str, Any]] = []
        for spec in args.wave_dirs:
            ov_lbl, wdir = _parse_labeled_wave_dir(spec)
            acc_p, c6_p, auto_lbl = _discover_wave_files(wdir)
            if not (acc_p or c6_p):
                ap.error(f"No *accept*.json or com6_*.log found in wave directory: {wdir}")
            acc_o = json.loads(acc_p.read_text(encoding="utf-8", errors="replace")) if (acc_p and acc_p.is_file()) else None
            c6_t = c6_p.read_text(encoding="utf-8", errors="replace") if (c6_p and c6_p.is_file()) else ""
            wave_ms.append(extract_wave_metrics(acc_o, c6_t, label=ov_lbl or auto_lbl, source=(c6_p.name if c6_p else auto_lbl)))
        trend = build_wave_trend(wave_ms)
        jtxt = json.dumps(trend, indent=2, ensure_ascii=False) + "\n"
        mtxt = render_wave_trend_markdown(trend, title=args.title)
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(jtxt, encoding="utf-8", newline="\n")
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(mtxt, encoding="utf-8", newline="\n")
        if args.html_out:
            args.html_out.parent.mkdir(parents=True, exist_ok=True)
            args.html_out.write_text(render_wave_trend_html(trend, title=args.title), encoding="utf-8", newline="\n")
        print(jtxt.rstrip() if args.json else mtxt.rstrip())
        if args.fail_on_regression and not trend["overall_pass"]:
            return 2
        return 0

    b_acc_p, b_c6_p, b_lbl = args.base_accept, args.base_com6, args.base_label
    c_acc_p, c_c6_p, c_lbl = args.cand_accept, args.cand_com6, args.cand_label
    if args.base_dir:
        da, dc, dl = _discover_wave_files(args.base_dir)
        b_acc_p = b_acc_p or da
        b_c6_p = b_c6_p or dc
        b_lbl = b_lbl or dl
    if args.cand_dir:
        da, dc, dl = _discover_wave_files(args.cand_dir)
        c_acc_p = c_acc_p or da
        c_c6_p = c_c6_p or dc
        c_lbl = c_lbl or dl

    if not (b_acc_p or b_c6_p) or not (c_acc_p or c_c6_p):
        ap.error("Specify --offline-fixture {all,trend-all}, --wave-dirs DIR1 DIR2 ..., --base-dir/--cand-dir, or --base-accept/--base-com6 and --cand-accept/--cand-com6")

    b_acc = json.loads(b_acc_p.read_text(encoding="utf-8", errors="replace")) if (b_acc_p and b_acc_p.is_file()) else None
    c_acc = json.loads(c_acc_p.read_text(encoding="utf-8", errors="replace")) if (c_acc_p and c_acc_p.is_file()) else None
    b_c6 = b_c6_p.read_text(encoding="utf-8", errors="replace") if (b_c6_p and b_c6_p.is_file()) else ""
    c_c6 = c_c6_p.read_text(encoding="utf-8", errors="replace") if (c_c6_p and c_c6_p.is_file()) else ""

    m_base = extract_wave_metrics(b_acc, b_c6, label=b_lbl or "base", source=(b_c6_p.name if b_c6_p else "base"))
    m_cand = extract_wave_metrics(c_acc, c_c6, label=c_lbl or "cand", source=(c_c6_p.name if c_c6_p else "cand"))
    diff = compare_waves(m_base, m_cand)

    jtxt = json.dumps(diff, indent=2, ensure_ascii=False) + "\n"
    mtxt = render_wave_compare_markdown(diff, title=args.title)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(jtxt, encoding="utf-8", newline="\n")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(mtxt, encoding="utf-8", newline="\n")
    if args.html_out:
        args.html_out.parent.mkdir(parents=True, exist_ok=True)
        args.html_out.write_text(render_wave_compare_html(diff, title=args.title), encoding="utf-8", newline="\n")

    print(jtxt.rstrip() if args.json else mtxt.rstrip())
    if args.fail_on_regression and not diff["overall_pass"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
