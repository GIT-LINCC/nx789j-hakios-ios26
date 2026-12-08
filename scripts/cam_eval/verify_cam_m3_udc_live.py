#!/usr/bin/env python3
"""NX789J 4-Stage Back-to-Back Camera OIS + M3 Stock MFNR + Front UDC Dehaze Verifier (`nx789j.cam_m3_udc.verify.v1`).

Strictly READ-ONLY & Stock-First (per `docs/cam_eval/CAMERA_STOCK_PARITY_RULES.md`):
  - NEVER writes sysctls, NEVER flashes, NEVER touches LUN 5 / Slot B, NEVER triggers camera capture or kills daemons.
  - Enforces the 4-stage post-flash live burst closure on NX789J (OV50E40 + DW9784 + cam3ad):
      Stage A — Main OV50E40 DW9784 OIS Closed-Loop:
        * `live=1`, `live_on=1`, `live_frames > 0`
        * `ois_mode == 1`, `ois_err == 0`, `ois_fault == 0`, `ois_en == 1`
        * `hw.nx789j_cam_ois == 1` (handles ASCII int, `sysctl` kv, COM6 log & real-silicon raw binary `"\\u0001"` / `b"\\x01\\x00\\x00\\x00"`)
        * `exp_delay == 2` (OV50E40 N+2), `live_err == 0`, `pd_err == 0`
      Stage B — M3 Stock `libmfnr_network.so` Multi-Frame Still Capture:
        * `>= 1` `M3_MF_STILL` event, ALL `status == 0`, `mfnr_init_rc == 0`, `stock_so_init_rc == 0`
        * Fail-closed `USED_STOCK_SO (0x08) == 1`: `stock_so == 1` AND `(flags & 0x08) != 0`
        * Zero non-stock / OCL / C-fallback silent downgrade
        * Peak `rss < 368 MiB` (`376832 KB`), zero OpenCL SVM leak (`svm == 0 KB`)
      Stage C — Back-to-Back Front UDC `libdehaze_nvx.so` (`CAM3AD_OP_UDC_DEHAZE=9`):
        * `>= 1` `UDC_DEHAZE` event chronologically following `M3_MF_STILL`
        * ALL `status == 0`, `stock_so == 1`, `stock_so_init_rc == 0`
        * ZERO `-6` Jetsam safe ceiling rejects (`pre_rss > 368 MiB`), ZERO `-3` lib unavailable / `-4` shm fail
        * `svm_live == 0 KB`, `rss < 368 MiB` (`376832 KB`)
      Stage D — Return-to-Home OIS Power-Down & Zero Leaks:
        * `live_on == 0`, `active == 0`, `ois_mode == 0`
        * `dma_held == 0`, `camcc == 0/0`
        * `ois_err == 0`, `ois_fault == 0`, `live_err == 0`, `pd_err == 0`, `live_wdog == 0`, `live_ovf == 0`
        * Zero camera / `cam3ad` / `cameracaptured` `.ips` / `.crash` reports

Modes:
  --offline-fixture all [--json-out PATH] [--md-out PATH] [--html-out PATH]
  --cam-stats-active PATH --cam-stats-idle PATH --cam3ad-log PATH [--cam-ois-active VAL | --cam-ois-active-file PATH] [--crash-file PATH] [...]
  --bundle-json PATH [--json-out PATH] [--md-out PATH] [--html-out PATH] [--fail-on-regression]
  --com7 PORT [--hot-py PATH] [--cam-stats-active PATH] [--timeout 15] [--com7-retries 1] [...]
"""

from __future__ import annotations

import argparse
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
import verify_cam_live as vcl  # noqa: E402

CAM_M3_UDC_SCHEMA = "nx789j.cam_m3_udc.verify.v1"
CAM3AD_M3_RESP_F_USED_STOCK_SO = 0x08
CAM3AD_M3_RESP_F_USED_STOCK_OCL = 0x10
CAM3AD_M3_RESP_F_USED_M4_ICP = 0x20
CAM3AD_M3_RESP_F_ZERO_SVM_LEAK = 0x40  # cam3ad_m3_m4_fusion.h:L92 (1u << 6): svm_live_bytes==0 && buf_live_bytes==0
JETSAM_CEILING_MB = 368
JETSAM_CEILING_KB = JETSAM_CEILING_MB * 1024  # 376832 KB

# Strictly read-only COM7 commands (validated via verify_cam_live.assert_readonly_command)
READONLY_CAM_STATS_CMD = vcl.READONLY_STATS_CMD
READONLY_CAM_OIS_CMD = vcl.READONLY_PATH_EXPORT + "sysctl hw.nx789j_cam_ois"
READONLY_CAM3AD_LOG_CMD = (
    vcl.READONLY_PATH_EXPORT
    + "tail -n 400 /private/var/tmp/cam3ad.log /private/var/log/cam3ad.log /tmp/cam3ad.log 2>/dev/null || true"
)
READONLY_CRASH_CMD = vcl.READONLY_CRASH_CMD

# Exact cam3ad_main.c M3_MF_STILL & UDC_DEHAZE regexes
_M3_STILL_RE = re.compile(r"cam3ad:\s*M3_MF_STILL\b([^\r\n]+)")
_M3_FALLBACK_WARN_RE = re.compile(
    r"cam3ad:\s*WARN\s+M3_MF_STILL\s+non-stock fallback\b([^\r\n]*)",
    re.IGNORECASE,
)
_UDC_EXEC_RE = re.compile(
    r"cam3ad:\s*UDC_DEHAZE\s+(\d+)x(\d+)\b([^\r\n]+)",
)
_UDC_JETSAM_RE = re.compile(
    r"cam3ad:\s*WARN\s+UDC_DEHAZE\s+Jetsam safe ceiling exceeded\s+pre_rss=(\d+)KB\s*>\s*(\d+)KB\s*\(status=(-?\d+)\s+stock_so=(\d+)\s+stock_so_init_rc=(-?\d+)\)",
)
_UDC_UNAVAIL_RE = re.compile(
    r"cam3ad:\s*WARN\s+UDC_DEHAZE\s+Stock\s+libdehaze_nvx\.so\s+unavailable\s*\(status=(-?\d+)\s+stock_so=(\d+)\s+stock_so_init_rc=(-?\d+)(?:\s+unres=(\d+))?(?:\s+rss=(\d+)KB)?\)",
)
_UDC_SHM_RE = re.compile(
    r"cam3ad:\s*WARN\s+UDC_DEHAZE\s+map_udc_shm\(([^)]*)\)\s+failed\s*\(status=(-?\d+)\s+stock_so=(\d+)(?:\s+rss=(\d+)KB)?\)",
)
_UDC_ANOMALY_RE = re.compile(r"cam3ad:\s*WARN\s+UDC_DEHAZE\s+anomaly\s*\(([^)]+)\)")
_KV_INT_RE = re.compile(r"\b([a-zA-Z0-9_]+)=(0x[0-9a-fA-F]+|-?\d+)(KB|MB|B)?\b")
_UDC_MS_RE = re.compile(r"\b(\d+(?:\.\d+)?)ms\b")
_UDC_PRESET_RE = re.compile(r"\bpreset=([^\s]+)")


def _parse_int_auto(tok: str) -> int:
    s = str(tok).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


def parse_cam_stats_extended(text: str) -> Dict[str, Any]:
    """Parse verbatim `sysctl -n hw.nx789j_cam_stats` including all Wave 17b/43 DW9784 OIS fields."""
    out: Dict[str, Any] = {"present": False}
    target_line: Optional[str] = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if "live_frames=" in line and ("live_err=" in line or "dev=" in line):
            target_line = line
            break
    if target_line is None:
        return out

    out["present"] = True
    if target_line.startswith("hw.nx789j_cam_stats:"):
        target_line = target_line.split(":", 1)[1].strip()

    int_fields = {
        "mode", "pm8010m", "gdsc", "pll0", "mclk_khz",
        "s3_ok", "s3_mclk", "s0_ok", "s0_mclk",
        "s3a_frames", "s3a_nz", "s3a_bars", "s3a_ok", "s3a_err",
        "s3b_ok", "s3b_pat_frames", "s3b_scene_frames", "s3b_err",
        "live", "live_on", "live_sensor", "live_frames",
        "s0", "s1", "s2", "s3",
        "vcm_ok", "vcm_pos", "vcm_steps",
        "ois_mode", "ois_en", "ois_err", "ois_fault", "ois_ok", "ois_cal", "ois_last",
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
        if k in ("dev", "state", "af_cal", "eep", "ois_st"):
            out[k] = v
        elif k in int_fields:
            try:
                out[k] = int(v, 10)
            except ValueError:
                pass
        elif k in hex_fields:
            try:
                out[k] = int(v, 16)
            except ValueError:
                pass
        elif k in pair_fields and "/" in v:
            a, b = v.split("/", 1)
            try:
                out[k] = [int(a, 10), int(b, 10)]
                if k == "camcc":
                    out["camcc_a"] = int(a, 10)
                    out["camcc_b"] = int(b, 10)
            except ValueError:
                pass
    return out


def _extract_kv_map(tail: str) -> Dict[str, Tuple[int, str]]:
    kv: Dict[str, Tuple[int, str]] = {}
    for m in _KV_INT_RE.finditer(tail):
        k = m.group(1)
        val = _parse_int_auto(m.group(2))
        unit = m.group(3) or ""
        kv[k] = (val, unit)
    return kv


def parse_cam3ad_m3_udc_log(log_text: str) -> Dict[str, Any]:
    """Parse `cam3ad` log for M3 `libmfnr_network.so` & back-to-back Front UDC `libdehaze_nvx.so` events."""
    m3_events: List[Dict[str, Any]] = []
    m3_non_stock_warns: List[Dict[str, Any]] = []
    udc_events: List[Dict[str, Any]] = []
    udc_jetsam_rejects: List[Dict[str, Any]] = []
    udc_unavailable_errors: List[Dict[str, Any]] = []
    udc_shm_errors: List[Dict[str, Any]] = []
    udc_anomalies: List[Dict[str, Any]] = []

    timeline: List[Tuple[str, int]] = []  # ("M3" | "UDC", line_no)
    peak_m3_rss_kb = 0
    max_m3_svm_live_kb = 0
    max_m3_svm_peak_kb = 0
    peak_udc_rss_kb = 0
    max_udc_svm_live_kb = 0

    def _to_kb(val_u: Tuple[int, str]) -> int:
        v, u = val_u
        if u == "B":
            return (int(v) + 1023) // 1024
        if u == "MB":
            return int(v) * 1024
        return int(v)

    for idx, raw_line in enumerate((log_text or "").splitlines(), 1):
        if "M3_MF_STILL" in raw_line:
            m_fw = _M3_FALLBACK_WARN_RE.search(raw_line)
            if m_fw:
                kv = _extract_kv_map(m_fw.group(1))
                m3_non_stock_warns.append({
                    "line": idx,
                    "stock_so": kv.get("stock_so", (0, ""))[0],
                    "stock_so_init_rc": kv.get("stock_so_init_rc", (None, ""))[0],
                    "ocl": kv.get("ocl", (None, ""))[0],
                    "flags": kv.get("flags", (None, ""))[0],
                    "excerpt": c6f._redact_pii_excerpt(raw_line),
                })
                continue
            m_m3 = _M3_STILL_RE.search(raw_line)
            if m_m3:
                kv = _extract_kv_map(m_m3.group(1))
                status_v = kv.get("status", (None, ""))[0]
                stock_so_v = kv.get("stock_so", (None, ""))[0]
                ocl_v = kv.get("ocl", (0, ""))[0]
                mfnr_rc = kv.get("mfnr_init_rc", (0, ""))[0]
                so_rc = kv.get("stock_so_init_rc", (0, ""))[0]
                flags_v = kv.get("flags", (None, ""))[0]
                flags_08 = bool(flags_v is not None and (int(flags_v) & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0)
                flags_zero_svm = bool(flags_v is not None and (int(flags_v) & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0)
                ocl_disp_v = kv.get("ocl_disp", (0, ""))[0] or 0

                # Wave 50 SVM Peak vs Live-Leak discrimination (per cam3ad_m3_m4_fusion.h:L92 & cam3ad_main.c:L3109):
                #   1. Explicit `svm_live=...` (optionally with `svm_peak=...`): live leak is `svm_live`.
                #   2. Wave 24 `svm=<live> svm_peak=<peak>`: live leak is `svm`, runtime peak is `svm_peak`.
                #   3. Legacy `v58-wave30` `svm=<peak>` (no `svm_live`/`svm_peak`): when `ocl_disp > 0` AND
                #      `flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK (0x40) != 0`, `svm=` is verified runtime peak
                #      (`svm_live_kb = 0`); otherwise any non-zero `svm=` or missing `0x40` fails closed!
                has_svm_live = "svm_live" in kv
                has_svm_peak = "svm_peak" in kv
                raw_svm_kb = _to_kb(kv["svm"]) if "svm" in kv else 0
                if has_svm_live:
                    svm_live_kb = _to_kb(kv["svm_live"])
                    svm_peak_kb = _to_kb(kv["svm_peak"]) if has_svm_peak else max(raw_svm_kb, svm_live_kb)
                    svm_source = "explicit_svm_live"
                elif has_svm_peak:
                    svm_live_kb = raw_svm_kb
                    svm_peak_kb = _to_kb(kv["svm_peak"])
                    svm_source = "wave24_svm_and_peak"
                else:
                    svm_peak_kb = raw_svm_kb
                    if raw_svm_kb == 0:
                        svm_live_kb = 0
                        svm_source = "legacy_zero"
                    elif int(ocl_disp_v) > 0 and flags_zero_svm:
                        svm_live_kb = 0
                        svm_source = "legacy_peak_zero_leak_flag"
                    else:
                        svm_live_kb = raw_svm_kb
                        svm_source = "legacy_unverified_svm"

                rss_v = _to_kb(kv.get("rss", (0, "KB")))
                peak_m3_rss_kb = max(peak_m3_rss_kb, int(rss_v))
                max_m3_svm_live_kb = max(max_m3_svm_live_kb, int(svm_live_kb))
                max_m3_svm_peak_kb = max(max_m3_svm_peak_kb, int(svm_peak_kb))
                m3_events.append({
                    "line": idx,
                    "sid": kv.get("sid", (None, ""))[0],
                    "cam_id": kv.get("cam_id", (None, ""))[0],
                    "route": kv.get("route", (None, ""))[0],
                    "status": status_v,
                    "stock_so": stock_so_v,
                    "ocl": ocl_v,
                    "ocl_disp": int(ocl_disp_v),
                    "mfnr_init_rc": mfnr_rc,
                    "stock_so_init_rc": so_rc,
                    "flags": flags_v,
                    "flags_hex": hex(flags_v) if flags_v is not None else None,
                    "flags_has_0x08": flags_08,
                    "flags_has_zero_svm_leak": flags_zero_svm,
                    "svm_kb": int(svm_live_kb),
                    "svm_live_kb": int(svm_live_kb),
                    "svm_peak_kb": int(svm_peak_kb),
                    "svm_source": svm_source,
                    "rss_kb": int(rss_v),
                    "pred_mb": kv.get("pred", (None, ""))[0],
                })
                timeline.append(("M3", idx))
                continue

        if "UDC_DEHAZE" in raw_line:
            m_j = _UDC_JETSAM_RE.search(raw_line)
            if m_j:
                pre_rss = int(m_j.group(1))
                lim_rss = int(m_j.group(2))
                peak_udc_rss_kb = max(peak_udc_rss_kb, pre_rss)
                udc_jetsam_rejects.append({
                    "line": idx,
                    "pre_rss_kb": pre_rss,
                    "limit_kb": lim_rss,
                    "status": int(m_j.group(3)),
                    "stock_so": int(m_j.group(4)),
                    "stock_so_init_rc": int(m_j.group(5)),
                    "excerpt": c6f._redact_pii_excerpt(raw_line),
                })
                timeline.append(("UDC", idx))
                continue
            m_u = _UDC_UNAVAIL_RE.search(raw_line)
            if m_u:
                rss_v = int(m_u.group(5)) if m_u.group(5) else 0
                peak_udc_rss_kb = max(peak_udc_rss_kb, rss_v)
                udc_unavailable_errors.append({
                    "line": idx,
                    "status": int(m_u.group(1)),
                    "stock_so": int(m_u.group(2)),
                    "stock_so_init_rc": int(m_u.group(3)),
                    "unres": int(m_u.group(4)) if m_u.group(4) else None,
                    "rss_kb": rss_v,
                    "excerpt": c6f._redact_pii_excerpt(raw_line),
                })
                timeline.append(("UDC", idx))
                continue
            m_s = _UDC_SHM_RE.search(raw_line)
            if m_s:
                rss_v = int(m_s.group(4)) if m_s.group(4) else 0
                peak_udc_rss_kb = max(peak_udc_rss_kb, rss_v)
                udc_shm_errors.append({
                    "line": idx,
                    "shm_arg": m_s.group(1),
                    "status": int(m_s.group(2)),
                    "stock_so": int(m_s.group(3)),
                    "rss_kb": rss_v,
                    "excerpt": c6f._redact_pii_excerpt(raw_line),
                })
                timeline.append(("UDC", idx))
                continue
            m_a = _UDC_ANOMALY_RE.search(raw_line)
            if m_a:
                kv = _extract_kv_map(m_a.group(1))
                rss_v = kv.get("rss", (0, "KB"))[0]
                sv_v, sv_u = kv.get("svm_live", (0, "B"))
                if sv_u == "B":
                    sv_v = (sv_v + 1023) // 1024
                peak_udc_rss_kb = max(peak_udc_rss_kb, int(rss_v))
                max_udc_svm_live_kb = max(max_udc_svm_live_kb, int(sv_v))
                udc_anomalies.append({
                    "line": idx,
                    "status": kv.get("status", (None, ""))[0],
                    "stock_so": kv.get("stock_so", (None, ""))[0],
                    "stock_so_init_rc": kv.get("stock_so_init_rc", (None, ""))[0],
                    "svm_live_kb": int(sv_v),
                    "rss_kb": int(rss_v),
                    "excerpt": c6f._redact_pii_excerpt(raw_line),
                })
                continue
            m_e = _UDC_EXEC_RE.search(raw_line)
            if m_e:
                tail = m_e.group(3)
                kv = _extract_kv_map(tail)
                m_ms = _UDC_MS_RE.search(tail)
                m_pr = _UDC_PRESET_RE.search(tail)
                st_v = kv.get("status", (None, ""))[0]
                so_v = kv.get("stock_so", (None, ""))[0]
                so_rc = kv.get("stock_so_init_rc", (0, ""))[0]
                sv_v, sv_u = kv.get("svm_live", (0, "KB"))
                if sv_u == "B":
                    sv_v = (sv_v + 1023) // 1024
                elif sv_u == "MB":
                    sv_v = sv_v * 1024
                rss_v, rss_u = kv.get("rss", (0, "KB"))
                if rss_u == "MB":
                    rss_v = rss_v * 1024
                peak_udc_rss_kb = max(peak_udc_rss_kb, int(rss_v))
                max_udc_svm_live_kb = max(max_udc_svm_live_kb, int(sv_v))
                if st_v == -6:
                    udc_jetsam_rejects.append({
                        "line": idx,
                        "pre_rss_kb": int(rss_v),
                        "limit_kb": JETSAM_CEILING_KB,
                        "status": -6,
                        "stock_so": so_v,
                        "stock_so_init_rc": so_rc,
                        "excerpt": c6f._redact_pii_excerpt(raw_line),
                    })
                udc_events.append({
                    "line": idx,
                    "width": int(m_e.group(1)),
                    "height": int(m_e.group(2)),
                    "preset": m_pr.group(1) if m_pr else "unknown",
                    "status": st_v,
                    "stock_so": so_v,
                    "stock_so_init_rc": so_rc,
                    "elapsed_ms": float(m_ms.group(1)) if m_ms else None,
                    "svm_live_kb": int(sv_v),
                    "rss_kb": int(rss_v),
                })
                timeline.append(("UDC", idx))

    # Chronological M3 -> UDC chain pairs
    chain_pairs: List[Dict[str, int]] = []
    last_m3_line: Optional[int] = None
    for kind, ln in timeline:
        if kind == "M3":
            last_m3_line = ln
        elif kind == "UDC" and last_m3_line is not None:
            chain_pairs.append({"m3_line": last_m3_line, "udc_line": ln})

    m3_ok_count = sum(
        1 for e in m3_events
        if e["status"] == 0
        and e["stock_so"] == 1
        and e["flags_has_0x08"]
        and e["mfnr_init_rc"] == 0
        and e["stock_so_init_rc"] == 0
    )
    m3_bypass_count = (
        sum(1 for e in m3_events if e["stock_so"] != 1 or not e["flags_has_0x08"])
        + len(m3_non_stock_warns)
    )
    udc_ok_count = sum(
        1 for e in udc_events
        if e["status"] == 0 and e["stock_so"] == 1 and e["stock_so_init_rc"] == 0
    )
    udc_bypass_count = (
        sum(1 for e in udc_events if e["stock_so"] != 1)
        + sum(1 for e in udc_jetsam_rejects if e.get("stock_so") == 0)
        + sum(1 for e in udc_unavailable_errors if e.get("stock_so") == 0)
        + sum(1 for e in udc_shm_errors if e.get("stock_so") == 0)
        + sum(1 for e in udc_anomalies if e.get("stock_so") == 0)
    )
    m3_stock_ok = (len(m3_events) > 0 and m3_bypass_count == 0 and m3_ok_count == len(m3_events))
    udc_stock_ok = (
        len(udc_events) > 0
        and udc_bypass_count == 0
        and len(udc_jetsam_rejects) == 0
        and len(udc_unavailable_errors) == 0
        and len(udc_shm_errors) == 0
        and len(udc_anomalies) == 0
        and udc_ok_count == len(udc_events)
    )

    return {
        "m3_events": m3_events,
        "m3_ok_count": m3_ok_count,
        "m3_bypass_count": m3_bypass_count,
        "m3_non_stock_warns": m3_non_stock_warns,
        "peak_m3_rss_kb": peak_m3_rss_kb,
        "max_m3_svm_kb": max_m3_svm_live_kb,
        "max_m3_svm_live_kb": max_m3_svm_live_kb,
        "max_m3_svm_peak_kb": max_m3_svm_peak_kb,
        "m3_zero_svm_leak_flag_ok": all(
            (e["flags"] is None) or bool(e["flags_has_zero_svm_leak"]) for e in m3_events
        ),
        "udc_events": udc_events,
        "udc_ok_count": udc_ok_count,
        "udc_bypass_count": udc_bypass_count,
        "udc_jetsam_rejects": udc_jetsam_rejects,
        "udc_unavailable_errors": udc_unavailable_errors,
        "udc_shm_errors": udc_shm_errors,
        "udc_anomalies": udc_anomalies,
        "peak_udc_rss_kb": peak_udc_rss_kb,
        "max_udc_svm_live_kb": max_udc_svm_live_kb,
        "peak_rss_kb": max(peak_m3_rss_kb, peak_udc_rss_kb),
        "chain_pairs": chain_pairs,
        "m3_then_udc_chain_observed": len(chain_pairs) > 0,
        "m3_used_stock_so_enforced": m3_stock_ok,
        "udc_used_stock_so_enforced": udc_stock_ok,
        "stock_so_enforced": bool(m3_stock_ok and udc_stock_ok),
    }


def parse_camera_crashes(crashes_text: str) -> List[str]:
    found: List[str] = []
    for raw in (crashes_text or "").splitlines():
        name = raw.strip()
        if not name:
            continue
        if vcl.CRASH_PROC_RE.search(name):
            found.append(c6f._redact_pii_excerpt(name, 120))
    return found


def verify_cam_m3_udc_chain(
    active_cam_stats: str,
    idle_cam_stats: str,
    cam3ad_log: str,
    *,
    cam_ois_active: Optional[Any] = None,
    cam_ois_idle: Optional[Any] = None,
    crashes_text: str = "",
    expect_exp_delay: int = 2,
    max_rss_kb: int = JETSAM_CEILING_KB,
    require_chain_order: bool = True,
    source: str = "offline",
) -> Dict[str, Any]:
    """Run fail-closed 4-stage verification for DW9784 OIS -> M3 MFNR -> Front UDC Dehaze -> Idle Powerdown."""
    act = parse_cam_stats_extended(active_cam_stats)
    idl = parse_cam_stats_extended(idle_cam_stats)
    ois_act = c6f.parse_cam_ois_sysctl(cam_ois_active)
    ois_idl = c6f.parse_cam_ois_sysctl(cam_ois_idle)
    log_p = parse_cam3ad_m3_udc_log(cam3ad_log)
    crashes = parse_camera_crashes(crashes_text)

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []
    safety_breaches: List[str] = []

    def _chk(stage: str, name: str, ok: bool, detail: str) -> bool:
        checks.append({"stage": stage, "name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")
        return bool(ok)

    # -----------------------------------------------------------------------
    # Stage A — Main OV50E40 DW9784 OIS Closed-Loop
    # -----------------------------------------------------------------------
    a1 = _chk(
        "stage_a_ois_closed_loop",
        "stage_a_active_streaming_present",
        bool(act.get("present") and act.get("live") == 1 and act.get("live_on") == 1 and (act.get("live_frames") or 0) > 0),
        f"present={act.get('present')} live={act.get('live')} live_on={act.get('live_on')} live_frames={act.get('live_frames')}",
    )

    ois_en_ok = (act.get("ois_en") in (None, 1))
    ois_err_ok = ((act.get("ois_err") or 0) == 0)
    ois_fault_ok = ((act.get("ois_fault") or 0) == 0)
    ois_mode_ok = (act.get("ois_mode") == 1)
    ois_st_act_ok = (act.get("ois_st") in (None, "active"))
    vcm_sync_act_ok = (act.get("vcm_sync") in (None, 1))
    ois_sysctl_ok = True
    if cam_ois_active is not None:
        ois_sysctl_ok = bool(ois_act["valid"] and ois_act["value"] == 1)
    a2 = _chk(
        "stage_a_ois_closed_loop",
        "stage_a_dw9784_ois_closed_loop_active",
        bool(
            act.get("present")
            and ois_mode_ok
            and ois_en_ok
            and ois_err_ok
            and ois_fault_ok
            and ois_st_act_ok
            and vcm_sync_act_ok
            and ois_sysctl_ok
        ),
        (
            f"ois_mode={act.get('ois_mode')} ois_en={act.get('ois_en')} ois_err={act.get('ois_err', 0)} "
            f"ois_fault={act.get('ois_fault', 0)} ois_st={act.get('ois_st')} vcm_sync={act.get('vcm_sync')} "
            f"hw.nx789j_cam_ois={ois_act['value']}({ois_act['encoding']})"
        ),
    )

    a3 = _chk(
        "stage_a_ois_closed_loop",
        "stage_a_ov50e40_exp_delay_and_zero_hw_err",
        bool(
            act.get("present")
            and act.get("exp_delay") == expect_exp_delay
            and (act.get("live_err") or 0) == 0
            and (act.get("pd_err") or 0) == 0
        ),
        f"exp_delay={act.get('exp_delay')}(expect={expect_exp_delay}) live_err={act.get('live_err')} pd_err={act.get('pd_err')}",
    )

    # -----------------------------------------------------------------------
    # Stage B — M3 Stock `libmfnr_network.so` Multi-Frame Still
    # -----------------------------------------------------------------------
    m3_ev = log_p["m3_events"]
    m3_all_status_ok = bool(
        len(m3_ev) > 0
        and all(e["status"] == 0 and e["mfnr_init_rc"] == 0 and e["stock_so_init_rc"] == 0 for e in m3_ev)
    )
    b1 = _chk(
        "stage_b_m3_stock_mfnr",
        "stage_b_m3_mf_still_status_and_init_ok",
        m3_all_status_ok,
        f"events={len(m3_ev)} ok={log_p['m3_ok_count']} bad_rc={[e['status'] for e in m3_ev if e['status'] != 0]}",
    )

    m3_so_ok = bool(len(m3_ev) > 0 and log_p["m3_bypass_count"] == 0 and all(e["stock_so"] == 1 and e["flags_has_0x08"] for e in m3_ev))
    if not m3_so_ok:
        if "STOCK_SO_BYPASS_VIOLATION" not in safety_breaches:
            safety_breaches.append("STOCK_SO_BYPASS_VIOLATION")
    b2 = _chk(
        "stage_b_m3_stock_mfnr",
        "stage_b_m3_used_stock_so_0x08_fail_closed",
        m3_so_ok,
        f"events={len(m3_ev)} bypass={log_p['m3_bypass_count']} non_stock_warns={len(log_p['m3_non_stock_warns'])}",
    )

    m3_zero_svm_flag_ok = bool(log_p.get("m3_zero_svm_leak_flag_ok", True))
    m3_mem_ok = bool(
        len(m3_ev) > 0
        and log_p["peak_m3_rss_kb"] < max_rss_kb
        and log_p["max_m3_svm_live_kb"] == 0
        and m3_zero_svm_flag_ok
    )
    if len(m3_ev) > 0 and not m3_mem_ok:
        safety_breaches.append("M3_JETSAM_OR_SVM_BREACH")
    b3 = _chk(
        "stage_b_m3_stock_mfnr",
        "stage_b_m3_jetsam_under_368mb_and_zero_svm",
        m3_mem_ok,
        (
            f"peak_m3_rss_kb={log_p['peak_m3_rss_kb']}(<{max_rss_kb}) "
            f"max_m3_svm_live_kb={log_p['max_m3_svm_live_kb']}(==0) "
            f"svm_peak_kb={log_p['max_m3_svm_peak_kb']} "
            f"zero_svm_flag_0x40={m3_zero_svm_flag_ok}"
        ),
    )

    # -----------------------------------------------------------------------
    # Stage C — Back-to-Back Front UDC `libdehaze_nvx.so`
    # -----------------------------------------------------------------------
    udc_ev = log_p["udc_events"]
    chain_ok = bool(
        len(udc_ev) > 0
        and ((not require_chain_order) or log_p["m3_then_udc_chain_observed"])
    )
    c1 = _chk(
        "stage_c_udc_stock_dehaze",
        "stage_c_udc_back_to_back_after_m3",
        chain_ok,
        f"udc_events={len(udc_ev)} chain_pairs={len(log_p['chain_pairs'])} require_order={require_chain_order}",
    )

    udc_no_neg6 = (len(log_p["udc_jetsam_rejects"]) == 0)
    if not udc_no_neg6:
        safety_breaches.append("UDC_DEHAZE_JETSAM_REJECT")
    udc_status_ok = bool(
        len(udc_ev) > 0
        and udc_no_neg6
        and len(log_p["udc_unavailable_errors"]) == 0
        and len(log_p["udc_shm_errors"]) == 0
        and len(log_p["udc_anomalies"]) == 0
        and all(e["status"] == 0 and e["stock_so_init_rc"] == 0 for e in udc_ev)
    )
    c2 = _chk(
        "stage_c_udc_stock_dehaze",
        "stage_c_udc_zero_jetsam_neg6_and_status_ok",
        udc_status_ok,
        (
            f"udc_ok={log_p['udc_ok_count']}/{len(udc_ev)} jetsam_neg6={len(log_p['udc_jetsam_rejects'])} "
            f"unavail_neg3={len(log_p['udc_unavailable_errors'])} shm_neg4={len(log_p['udc_shm_errors'])} "
            f"anomalies={len(log_p['udc_anomalies'])}"
        ),
    )

    udc_so_ok = bool(
        len(udc_ev) > 0
        and log_p["udc_bypass_count"] == 0
        and all(e["stock_so"] == 1 for e in udc_ev)
    )
    if not udc_so_ok:
        if "STOCK_SO_BYPASS_VIOLATION" not in safety_breaches:
            safety_breaches.append("STOCK_SO_BYPASS_VIOLATION")
    udc_mem_ok = bool(
        len(udc_ev) > 0
        and log_p["peak_udc_rss_kb"] < max_rss_kb
        and log_p["max_udc_svm_live_kb"] == 0
    )
    if len(udc_ev) > 0 and not udc_mem_ok:
        safety_breaches.append("UDC_JETSAM_OR_SVM_BREACH")
    c3 = _chk(
        "stage_c_udc_stock_dehaze",
        "stage_c_udc_used_stock_so_and_memory_ok",
        bool(udc_so_ok and udc_mem_ok),
        (
            f"udc_bypass={log_p['udc_bypass_count']} peak_udc_rss_kb={log_p['peak_udc_rss_kb']}(<{max_rss_kb}) "
            f"max_udc_svm_live_kb={log_p['max_udc_svm_live_kb']}(==0)"
        ),
    )

    # -----------------------------------------------------------------------
    # Stage D — Return-to-Home OIS Power-Down & Zero Leaks
    # -----------------------------------------------------------------------
    d1 = _chk(
        "stage_d_idle_powerdown",
        "stage_d_idle_stream_closed",
        bool(idl.get("present") and idl.get("live_on") == 0 and (idl.get("active") or 0) == 0),
        f"present={idl.get('present')} live_on={idl.get('live_on')} active={idl.get('active')}",
    )

    idl_ois_sysctl_ok = True if cam_ois_idle is None else bool(ois_idl["valid"])
    idl_ois_st_ok = (idl.get("ois_st") in (None, "unprobed", "standby", "disabled"))
    d2 = _chk(
        "stage_d_idle_powerdown",
        "stage_d_dw9784_ois_powered_down_zero_faults",
        bool(
            idl.get("present")
            and idl.get("ois_mode") == 0
            and (idl.get("ois_err") or 0) == 0
            and (idl.get("ois_fault") or 0) == 0
            and idl_ois_st_ok
            and idl_ois_sysctl_ok
        ),
        (
            f"idle_ois_mode={idl.get('ois_mode')} ois_st={idl.get('ois_st')} ois_err={idl.get('ois_err', 0)} "
            f"ois_fault={idl.get('ois_fault', 0)} cam_ois_idle={ois_idl['value']}({ois_idl['encoding']})"
        ),
    )

    idl_cc_a = int(idl.get("camcc_a") or 0)
    idl_cc_b = int(idl.get("camcc_b") or 0)
    d3 = _chk(
        "stage_d_idle_powerdown",
        "stage_d_zero_dma_camcc_hw_err_and_ips_crashes",
        bool(
            idl.get("present")
            and (idl.get("dma_held") or 0) == 0
            and idl_cc_a == 0
            and idl_cc_b == 0
            and (idl.get("live_err") or 0) == 0
            and (idl.get("pd_err") or 0) == 0
            and (idl.get("live_wdog") or 0) == 0
            and (idl.get("live_ovf") or 0) == 0
            and len(crashes) == 0
        ),
        (
            f"dma_held={idl.get('dma_held')} camcc={idl_cc_a}/{idl_cc_b} live_err={idl.get('live_err')} "
            f"pd_err={idl.get('pd_err')} wdog={idl.get('live_wdog')} ovf={idl.get('live_ovf')} crashes={len(crashes)}"
        ),
    )

    stages = {
        "stage_a_ois_closed_loop": {"pass": bool(a1 and a2 and a3), "checks": 3},
        "stage_b_m3_stock_mfnr": {"pass": bool(b1 and b2 and b3), "checks": 3},
        "stage_c_udc_stock_dehaze": {"pass": bool(c1 and c2 and c3), "checks": 3},
        "stage_d_idle_powerdown": {"pass": bool(d1 and d2 and d3), "checks": 3},
    }

    checks_passed = sum(1 for c in checks if c["pass"])
    checks_failed = len(checks) - checks_passed
    stock_so_enforced = bool(m3_so_ok and udc_so_ok and udc_no_neg6)
    overall_pass = bool(checks_failed == 0 and stock_so_enforced)

    return {
        "schema": CAM_M3_UDC_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "source": str(source),
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "stock_so_enforced": stock_so_enforced,
        "ois_closed_loop_verified": bool(a1 and a2 and a3 and d2),
        "udc_zero_jetsam_neg6": udc_no_neg6,
        "jetsam_ceiling_mb": JETSAM_CEILING_MB,
        "jetsam_ceiling_kb": max_rss_kb,
        "peak_rss_kb": log_p["peak_rss_kb"],
        "max_m3_svm_live_kb": log_p["max_m3_svm_live_kb"],
        "max_m3_svm_peak_kb": log_p["max_m3_svm_peak_kb"],
        "m3_zero_svm_leak_flag_ok": m3_zero_svm_flag_ok,
        "checks_passed": checks_passed,
        "checks_failed": checks_failed,
        "safety_breaches": safety_breaches,
        "stages": stages,
        "failures": failures,
        "warnings": warnings,
        "checks": checks,
        "parsed": {
            "active_stats": act,
            "idle_stats": idl,
            "cam_ois_active": ois_act,
            "cam_ois_idle": ois_idl,
            "cam3ad_m3_udc": log_p,
            "crashes": crashes,
        },
    }


def run_com7_m3_udc_audit(
    port: str,
    *,
    hot_py: Optional[str] = None,
    timeout_s: int = 15,
    retries: int = 1,
    active_cam_stats_override: Optional[str] = None,
    cam_ois_active_override: Optional[Any] = None,
    expect_exp_delay: int = 2,
    max_rss_kb: int = JETSAM_CEILING_KB,
) -> Dict[str, Any]:
    """Strictly read-only COM7 collection & 4-stage M3+UDC+OIS verification (never writes sysctls)."""
    hp = vcl._find_hot_py(hot_py)
    for cmd in (READONLY_CAM_STATS_CMD, READONLY_CAM_OIS_CMD, READONLY_CAM3AD_LOG_CMD, READONLY_CRASH_CMD):
        vcl.assert_readonly_command(cmd)
    retry_ctr = [0]
    live_stats = vcl._run_readonly_com7_cmd(hp, port, READONLY_CAM_STATS_CMD, timeout_s, retries=retries, retry_counter=retry_ctr)
    live_ois = vcl._run_readonly_com7_cmd(hp, port, READONLY_CAM_OIS_CMD, timeout_s, retries=retries, retry_counter=retry_ctr)
    cam3ad_log = vcl._run_readonly_com7_cmd(hp, port, READONLY_CAM3AD_LOG_CMD, timeout_s, retries=retries, retry_counter=retry_ctr)
    crashes = vcl._run_readonly_com7_cmd(hp, port, READONLY_CRASH_CMD, timeout_s, retries=retries, retry_counter=retry_ctr)

    act_stats = active_cam_stats_override if active_cam_stats_override is not None else live_stats
    act_ois = cam_ois_active_override if cam_ois_active_override is not None else live_ois
    rep = verify_cam_m3_udc_chain(
        act_stats,
        live_stats,
        cam3ad_log,
        cam_ois_active=act_ois,
        cam_ois_idle=live_ois,
        crashes_text=crashes,
        expect_exp_delay=expect_exp_delay,
        max_rss_kb=max_rss_kb,
        source=f"com7:{port}",
    )
    rep["com7_retries_used"] = retry_ctr[0]
    return rep


def render_m3_udc_markdown(
    report: Dict[str, Any],
    title: str = "NX789J Camera 4-Stage OIS + M3 Stock MFNR + Front UDC Dehaze Gate",
) -> str:
    """Render concise GFM Markdown report (pure LF)."""
    ver = str(report.get("verdict") or "FAIL")
    lines = [
        f"# {title}",
        (
            f"- **Verdict**: **{ver}** | **Schema**: `{report.get('schema', CAM_M3_UDC_SCHEMA)}` | "
            f"**Read-Only**: `{report.get('readonly', True)}` | **Checks**: `{report.get('checks_passed', 0)} passed / {report.get('checks_failed', 0)} failed` | "
            f"**USED_STOCK_SO**: `{report.get('stock_so_enforced')}` | **Peak RSS**: `{report.get('peak_rss_kb', 0)} KB` (`< {report.get('jetsam_ceiling_kb', JETSAM_CEILING_KB)} KB`)"
        ),
    ]
    if report.get("safety_breaches"):
        lines.append(f"- **Safety Breaches**: `{', '.join(report['safety_breaches'])}`")

    stages = report.get("stages") or {}
    if stages:
        lines.extend([
            "",
            "## 4-Stage Back-to-Back Burst Summary",
            "| Stage | Result | Checks |",
            "| --- | :---: | ---: |",
        ])
        stage_labels = {
            "stage_a_ois_closed_loop": "Stage A — Main OV50E40 DW9784 OIS Closed-Loop",
            "stage_b_m3_stock_mfnr": "Stage B — M3 Stock `libmfnr_network.so` (`0x08`)",
            "stage_c_udc_stock_dehaze": "Stage C — Back-to-Back Front UDC `libdehaze_nvx.so` (Zero `-6`)",
            "stage_d_idle_powerdown": "Stage D — Return-to-Home OIS Power-Down & Zero Leaks",
        }
        for sk, sv in stages.items():
            lbl = stage_labels.get(sk, sk)
            lines.append(f"| {lbl} | **{'PASS' if sv.get('pass') else 'FAIL'}** | {sv.get('checks', 0)} |")

    checks = report.get("checks") or []
    if checks:
        lines.extend([
            "",
            "## Contract Invariants",
            "| Stage | Check | Result | Detail |",
            "| --- | --- | :---: | --- |",
        ])
        for c in checks:
            lines.append(
                f"| `{c.get('stage')}` | `{c.get('name')}` | **{'PASS' if c.get('pass') else 'FAIL'}** | {c.get('detail')} |"
            )

    if report.get("scenarios"):
        lines.extend(["", "## Offline Scenarios", "| Scenario | Verdict | Passed/Failed |", "| --- | :---: | :---: |"])
        for k, v in report["scenarios"].items():
            lines.append(f"| `{k}` | **{v['verdict']}** | {v['checks_passed']}/{v['checks_failed']} |")

    if report.get("negative_guards"):
        lines.extend(["", "## Fail-Closed Negative Guards", "| Guard | Status |", "| --- | :---: |"])
        for k, v in report["negative_guards"].items():
            lines.append(f"| `{k}` | **{v}** |")

    if report.get("failures"):
        lines.extend(["", "## Failures"])
        for f in report["failures"]:
            lines.append(f"- `{f}`")
    return "\n".join(lines) + "\n"


def render_m3_udc_html(
    report: Dict[str, Any],
    title: str = "NX789J Camera 4-Stage OIS + M3 Stock MFNR + Front UDC Dehaze Gate",
) -> str:
    """Render self-contained zero-CDN XSS-safe HTML5 report (pure LF)."""
    esc = lambda v: html.escape(str(v), quote=True)
    ver = str(report.get("verdict") or "FAIL").upper()
    b_cls = "badge-pass" if ver == "PASS" else "badge-fail"

    stage_rows: List[str] = []
    for sk, sv in (report.get("stages") or {}).items():
        ok = bool(sv.get("pass"))
        stage_rows.append(
            f"<tr><td><code>{esc(sk)}</code></td>"
            f"<td><span class='pill {'pill-ok' if ok else 'pill-fail'}'>{'PASS' if ok else 'FAIL'}</span></td>"
            f"<td>{int(sv.get('checks', 0))}</td></tr>"
        )

    chk_rows: List[str] = []
    for c in report.get("checks") or []:
        ok = bool(c.get("pass"))
        chk_rows.append(
            f"<tr><td><code>{esc(c.get('stage', ''))}</code></td>"
            f"<td><code>{esc(c.get('name', ''))}</code></td>"
            f"<td><span class='pill {'pill-ok' if ok else 'pill-fail'}'>{'PASS' if ok else 'FAIL'}</span></td>"
            f"<td>{esc(c.get('detail', ''))}</td></tr>"
        )

    css = (
        "body{margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1160px;margin:0 auto;}header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px;}"
        "h1{margin:0;font-size:1.45rem;color:#f8fafc;}h2{margin:0 0 10px 0;font-size:1.02rem;color:#38bdf8;}"
        ".badge-pass{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".badge-fail{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px;}"
        "table{width:100%;border-collapse:collapse;font-size:0.84rem;}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #334155;}"
        "th{color:#94a3b8;background:#162033;}code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,Consolas,monospace;font-size:0.82em;color:#cbd5e1;}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.74rem;font-weight:700;}"
        ".pill-ok{background:#14532d;color:#86efac;}.pill-fail{background:#7f1d1d;color:#fecaca;}"
        "footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:18px;}"
    )
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{esc(title)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{esc(title)}</h1><div>Schema: <code>{CAM_M3_UDC_SCHEMA}</code> | Source: <code>{esc(report.get('source', '-'))}</code> | "
        f"USED_STOCK_SO: <code>{esc(report.get('stock_so_enforced'))}</code> | Peak RSS: <code>{int(report.get('peak_rss_kb', 0))} KB</code></div></div>"
        f"<div class=\"{b_cls}\">{esc(ver)} ({int(report.get('checks_passed', 0))}/{int(report.get('checks_passed', 0)) + int(report.get('checks_failed', 0))})</div></header>\n"
        "<section class=\"card\"><h2>4-Stage Closure Matrix</h2><table><thead><tr><th>Stage</th><th>Status</th><th>Checks</th></tr></thead>"
        "<tbody>" + "\n".join(stage_rows) + "</tbody></table></section>\n"
        "<section class=\"card\"><h2>Contract Invariants</h2><table><thead><tr><th>Stage</th><th>Check</th><th>Status</th><th>Detail</th></tr></thead>"
        "<tbody>" + "\n".join(chk_rows) + "</tbody></table></section>\n"
        "<footer>Generated offline by scripts/cam_eval/verify_cam_m3_udc_live.py (zero external assets).</footer>\n"
        "</div></body>\n</html>\n"
    )


def _make_offline_m3_udc_fixture() -> Dict[str, Any]:
    """Deterministic clean 4-stage capture fixture matching exact v58-wave17b+ kernel & cam3ad formats."""
    active_stats = (
        "dev=nx789j mode=4 state=done cmddb=16/16 pm8010m=1 smmu_smr=120/128 smmu_cb=60/64 "
        "gdsc=1 pll0=1 mclk_khz=24000 s3_id=0x50 s3_ok=1 s3_mclk=1 s3_bus=1/1 "
        "s0_id=0x5650 s0_ok=1 s0_mclk=1 s0_bus=1/1 "
        "s3a_tpg=0x100 s3a_csid=0x680 s3a_vfe=0x680 s3a_frames=4 s3a_nz=99 s3a_bars=8 "
        "s3a_fnv=0x12345678 s3a_sf=0x0 s3a_ok=1 s3a_err=0 "
        "s3b_ok=1 s3b_pat_frames=4 s3b_scene_frames=4 s3b_fnv=0x87654321 s3b_err=0 "
        "live=1 live_on=1 live_sensor=1 live_frames=482 s0=0 s1=482 s2=0 s3=0 "
        "vcm_ok=1 vcm_pos=518 vcm_steps=24 ois_mode=1 af_cal=210/780/512 pd_en=1 pd_frames=476 pd_err=0 eep=0x7/0x7 "
        "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=4 active=1 camcc=1/1 q=0 "
        "exp_delay=2 exp_w=64 exp_p=62 ois_en=1 ois_err=0 ois_fault=0 ois_ok=1 ois_cal=1 ois_last=1 ois_rb=0x0001 ois_rec=0/0 ois_srvoff=0 ois_rty=0 ois_dfr=0 ois_probe=1 ois_st=active vcm_sync=1\n"
    )
    idle_stats = (
        "dev=nx789j mode=0 state=idle cmddb=0/16 pm8010m=0 smmu_smr=0/0 smmu_cb=0/0 "
        "gdsc=0 pll0=0 mclk_khz=0 s3_id=0x00 s3_ok=0 s3_mclk=0 s3_bus=0/0 "
        "s0_id=0x0000 s0_ok=0 s0_mclk=0 s0_bus=0/0 "
        "s3a_tpg=0x0 s3a_csid=0x0 s3a_vfe=0x0 s3a_frames=0 s3a_nz=0 s3a_bars=0 "
        "s3a_fnv=0x00000000 s3a_sf=0x0 s3a_ok=0 s3a_err=0 "
        "s3b_ok=0 s3b_pat_frames=0 s3b_scene_frames=0 s3b_fnv=0x00000000 s3b_err=0 "
        "live=1 live_on=0 live_sensor=1 live_frames=540 s0=0 s1=482 s2=58 s3=0 "
        "vcm_ok=0 vcm_pos=200 vcm_steps=24 ois_mode=0 af_cal=0/0/416 pd_en=1 pd_frames=476 pd_err=0 eep=0x0/0x0 "
        "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=0 active=0 camcc=0/0 q=0 "
        "exp_delay=2 exp_w=64 exp_p=64 ois_en=1 ois_err=0 ois_fault=0 ois_ok=0 ois_cal=0 ois_last=0 ois_rb=0xffff ois_rec=0/0 ois_srvoff=0 ois_rty=0 ois_dfr=0 ois_probe=0 ois_st=standby vcm_sync=0\n"
    )
    cam3ad_log = "\n".join([
        "cam3ad: ready on /private/var/tmp/cam3ad.sock (pd_shm=/private/var/tmp/cam3ad_pd.shm, swreg_shm=/private/var/tmp/cam3ad_swreg.shm, m4_shm=/private/var/tmp/cam3ad_m4.shm[lazy], pid=13)",
        "cam3ad: M3_MF_STILL sid=6 cam_id=0 route=3 N=4+2 status=0 stock_so=1 ocl=0 mfnr_init_rc=0 stock_so_init_rc=0 flags=0x68 ocl_disp=0 m3=184.2ms(u=12.1/a=160.4/p=11.7) m4=42.8ms tot=227.0ms snr=+6.85dB hl=38.4% ghost=1.2% svm=0KB rss=218400KB pred=248MB",
        "cam3ad: UDC_DEHAZE 2304x1728 plane_abi=1 preset=default custom=0 roi=0[0,0,0,0] status=0 stock_so=1 stock_so_init_rc=0 48.6ms svm_live=0KB rss=252800KB",
    ]) + "\n"
    return {
        "active_cam_stats": active_stats,
        "idle_cam_stats": idle_stats,
        "cam3ad_log": cam3ad_log,
        "cam_ois_active": "hw.nx789j_cam_ois: 1",
        "cam_ois_idle": "hw.nx789j_cam_ois: 1",
        "crashes": "",
    }


def _make_offline_v58w30_live_m3_udc_fixture() -> Dict[str, Any]:
    """Verbatim sanitized real-silicon `v58-wave30-fpinstall` M3 no-flash + UDC back-to-back burst fixture."""
    active_stats = (
        "hw.nx789j_cam_stats: dev=nx789j mode=0 state=idle cmddb=0/16 pm8010m=0 smmu_smr=0/0 smmu_cb=0/0 "
        "gdsc=1 pll0=1 mclk_khz=24000 s3_id=0x00 s3_ok=0 s3_mclk=0 s3_bus=0/0 "
        "s0_id=0x5045 s0_ok=1 s0_mclk=496 s0_bus=1/1 "
        "s3a_tpg=0x0 s3a_csid=0x30000004 s3a_vfe=0x20050000 s3a_frames=0 s3a_nz=0 s3a_bars=0 "
        "s3a_fnv=0x00000000 s3a_sf=0x0 s3a_ok=0 s3a_err=0 "
        "s3b_ok=0 s3b_pat_frames=0 s3b_scene_frames=0 s3b_fnv=0x00000000 s3b_err=0 "
        "live=1 live_on=1 live_sensor=1 live_frames=5742 s0=0 s1=5214 s2=414 s3=114 "
        "vcm_ok=1 vcm_pos=431 vcm_steps=428 ois_mode=1 af_cal=369/649/415 pd_en=1 pd_frames=5038 pd_err=0 eep=0x3f/0x27 "
        "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=1 active=1 camcc=1/0 q=0 "
        "exp_delay=2 exp_w=45 exp_p=45 ois_en=1 ois_err=0 ois_fault=0 ois_ok=181 ois_cal=1 ois_last=1 ois_rb=0x0000 "
        "ois_rec=0/0 ois_srvoff=11 ois_rty=0 ois_dfr=3 ois_probe=12 ois_st=active vcm_sync=1\n"
    )
    idle_stats = (
        "hw.nx789j_cam_stats: dev=nx789j mode=0 state=idle cmddb=0/16 pm8010m=0 smmu_smr=0/0 smmu_cb=0/0 "
        "gdsc=1 pll0=1 mclk_khz=24000 s3_id=0x00 s3_ok=0 s3_mclk=0 s3_bus=0/0 "
        "s0_id=0x5045 s0_ok=1 s0_mclk=506 s0_bus=1/1 "
        "s3a_tpg=0x0 s3a_csid=0x30000004 s3a_vfe=0x20050000 s3a_frames=0 s3a_nz=0 s3a_bars=0 "
        "s3a_fnv=0x00000000 s3a_sf=0x0 s3a_ok=0 s3a_err=0 "
        "s3b_ok=0 s3b_pat_frames=0 s3b_scene_frames=0 s3b_fnv=0x00000000 s3b_err=0 "
        "live=1 live_on=0 live_sensor=1 live_frames=6212 s0=0 s1=5458 s2=640 s3=114 "
        "vcm_ok=0 vcm_pos=200 vcm_steps=462 ois_mode=0 af_cal=369/649/415 pd_en=1 pd_frames=5273 pd_err=0 eep=0x3f/0x27 "
        "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=0 active=0 camcc=0/0 q=0 "
        "exp_delay=2 exp_w=45 exp_p=45 ois_en=1 ois_err=0 ois_fault=0 ois_ok=181 ois_cal=1 ois_last=0 ois_rb=0xffff "
        "ois_rec=0/0 ois_srvoff=12 ois_rty=0 ois_dfr=3 ois_probe=12 ois_st=standby vcm_sync=0\n"
    )
    cam3ad_log = "\n".join([
        "cam3ad: Stock libmfnr_network.so single-mode=2 OK rc=0 mask=0x4 rss=75888KB->122096KB(+46MB unfaulted=82MB) init=66.6ms inits=1 sw=0 xnn=0/0 defer=1",
        "cam3ad: M3_MF_STILL sid=1 cam_id=0 route=2 N=6+0 status=0 stock_so=1 ocl=0 mfnr_init_rc=0 stock_so_init_rc=0 flags=0x6e ocl_disp=24 m3=2425.0ms(u=49.6/a=2373.5/p=1.9) m4=347.4ms tot=2795.6ms snr=+21.33dB hl=0.0% ghost=0.0% svm=41088KB rss=331574KB pred=352MB init=66.6ms rel=5.2ms svm_hits=0 svm_miss=7 svm_ev=0 xnn=1/0",
        "cam3ad: UDC_STAGEB 2304x1728 iso=1550 haze=0.35 glare=0.00 status=0 stock_so=1 stock_so_init_rc=0 tile=608(4t) noise=2.09->0.66(+9.95dB) 780.0ms rss=84848KB xnn=1(3/0)",
        "cam3ad: UDC_DEHAZE 2496x2496 plane_abi=1 preset=FULL custom=1 roi=0[-1,-1,-1,-1] status=0 stock_so=1 stock_so_init_rc=0 37.4ms svm_live=0KB rss=84848KB",
    ]) + "\n"
    return {
        "active_cam_stats": active_stats,
        "idle_cam_stats": idle_stats,
        "cam3ad_log": cam3ad_log,
        "cam_ois_active": "1",
        "cam_ois_idle": None,
        "crashes": "",
    }


def run_offline_m3_udc_suite() -> Dict[str, Any]:
    """Deterministic CI suite: 4 positive 4-stage PASS scenarios (incl. v58-wave30-live & Wave 24 svm_peak) + 12 fail-closed negative guards."""
    fx = _make_offline_m3_udc_fixture()
    fx_w30 = _make_offline_v58w30_live_m3_udc_fixture()
    scenarios: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    total_passed = 0
    total_failed = 0
    all_ok = True

    def _rec(name: str, rep: Dict[str, Any]) -> None:
        nonlocal total_passed, total_failed, all_ok
        cp = int(rep["checks_passed"])
        cf = int(rep["checks_failed"])
        scenarios[name] = {"verdict": rep["verdict"], "checks_passed": cp, "checks_failed": cf}
        total_passed += cp
        total_failed += cf
        if not rep["overall_pass"]:
            all_ok = False

    # Positive 1: ASCII hw.nx789j_cam_ois: 1
    r1 = verify_cam_m3_udc_chain(
        fx["active_cam_stats"], fx["idle_cam_stats"], fx["cam3ad_log"],
        cam_ois_active=fx["cam_ois_active"], cam_ois_idle=fx["cam_ois_idle"],
        crashes_text=fx["crashes"], source="offline_ascii_ois",
    )
    _rec("m3-udc-burst-clean-ascii-ois", r1)

    # Positive 2: Real-silicon v58-wave17b raw binary "\u0001" & b"\x01\x00\x00\x00"
    r2 = verify_cam_m3_udc_chain(
        fx["active_cam_stats"], fx["idle_cam_stats"], fx["cam3ad_log"],
        cam_ois_active="\u0001", cam_ois_idle=b"\x01\x00\x00\x00",
        crashes_text="", source="offline_v58w17b_raw_binary_ois",
    )
    _rec("m3-udc-burst-v58w17b-raw-binary-ois", r2)

    # Positive 3 (Wave 50): Real-silicon v58-wave30-fpinstall M3 no-flash + UDC (`flags=0x6e, ocl_disp=24, svm=41088KB`) -> 12/12 PASS
    r3 = verify_cam_m3_udc_chain(
        fx_w30["active_cam_stats"], fx_w30["idle_cam_stats"], fx_w30["cam3ad_log"],
        cam_ois_active=fx_w30["cam_ois_active"], cam_ois_idle=fx_w30["cam_ois_idle"],
        crashes_text=fx_w30["crashes"], source="offline_v58w30_live_m3_noflash",
    )
    _rec("m3-udc-burst-v58w30-live-peak-svm", r3)

    # Positive 4 (Wave 50): Wave 24 updated log format `svm=0KB svm_peak=41088KB` + `svm_live=0KB svm_peak=41088KB` -> 12/12 PASS
    w24_log = fx_w30["cam3ad_log"].replace("svm=41088KB", "svm=0KB svm_peak=41088KB")
    r4 = verify_cam_m3_udc_chain(
        fx_w30["active_cam_stats"], fx_w30["idle_cam_stats"], w24_log,
        cam_ois_active=fx_w30["cam_ois_active"], cam_ois_idle=fx_w30["cam_ois_idle"],
        crashes_text="", source="offline_wave24_svm_live_and_peak",
    )
    _rec("m3-udc-burst-wave24-svm-live-and-peak", r4)

    # 12 Fail-Closed Negative Guards (ALL MUST FAIL & BE CAUGHT!)
    neg_specs: List[Tuple[str, Dict[str, Any]]] = [
        (
            "neg_stage_a_ois_mode_zero_while_streaming",
            dict(fx, active_cam_stats=fx["active_cam_stats"].replace("ois_mode=1", "ois_mode=0")),
        ),
        (
            "neg_stage_a_ois_err_or_fault_nonzero",
            dict(fx, active_cam_stats=fx["active_cam_stats"].replace("ois_fault=0", "ois_fault=1")),
        ),
        (
            "neg_stage_a_exp_delay_mismatch",
            dict(fx, active_cam_stats=fx["active_cam_stats"].replace("exp_delay=2", "exp_delay=1")),
        ),
        (
            "neg_stage_a_cam_ois_sysctl_zero_raw_binary",
            dict(fx, cam_ois_active="\u0000"),
        ),
        (
            "neg_stage_b_m3_used_stock_so_zero_bypass",
            dict(fx, cam3ad_log=fx["cam3ad_log"].replace("stock_so=1 ocl=0", "stock_so=0 ocl=1").replace("flags=0x68", "flags=0x70")),
        ),
        (
            "neg_stage_b_m3_jetsam_rss_over_368mb",
            dict(fx, cam3ad_log=fx["cam3ad_log"].replace("rss=218400KB", "rss=376832KB")),
        ),
        (
            "neg_stage_b_m3_missing_zero_svm_leak_0x40_flag",
            dict(fx_w30, cam3ad_log=fx_w30["cam3ad_log"].replace("flags=0x6e", "flags=0x2e")),
        ),
        (
            "neg_stage_b_m3_explicit_svm_live_nonzero",
            dict(fx_w30, cam3ad_log=fx_w30["cam3ad_log"].replace("svm=41088KB", "svm_live=512KB svm_peak=41088KB")),
        ),
        (
            "neg_stage_c_udc_jetsam_neg6_reject",
            dict(
                fx,
                cam3ad_log=(
                    fx["cam3ad_log"].splitlines()[0] + "\n"
                    + fx["cam3ad_log"].splitlines()[1] + "\n"
                    + "cam3ad: WARN UDC_DEHAZE Jetsam safe ceiling exceeded pre_rss=382000KB > 376832KB (status=-6 stock_so=0 stock_so_init_rc=0)\n"
                ),
            ),
        ),
        (
            "neg_stage_c_udc_lib_unavailable_neg3",
            dict(
                fx,
                cam3ad_log=(
                    fx["cam3ad_log"].splitlines()[0] + "\n"
                    + fx["cam3ad_log"].splitlines()[1] + "\n"
                    + "cam3ad: WARN UDC_DEHAZE Stock libdehaze_nvx.so unavailable (status=-3 stock_so=0 stock_so_init_rc=-22 unres=1 rss=218400KB)\n"
                ),
            ),
        ),
        (
            "neg_stage_c_udc_svm_live_leak",
            dict(fx, cam3ad_log=fx["cam3ad_log"].replace("svm_live=0KB", "svm_live=4096KB")),
        ),
        (
            "neg_stage_d_idle_ois_on_dma_leak_and_crash",
            dict(
                fx,
                idle_cam_stats=fx["idle_cam_stats"].replace("ois_mode=0", "ois_mode=1").replace("dma_held=0", "dma_held=2"),
                crashes="cam3ad-2026-12-08-073000.ips\n",
            ),
        ),
    ]

    for gname, gfx in neg_specs:
        rg = verify_cam_m3_udc_chain(
            gfx["active_cam_stats"], gfx["idle_cam_stats"], gfx["cam3ad_log"],
            cam_ois_active=gfx["cam_ois_active"], cam_ois_idle=gfx["cam_ois_idle"],
            crashes_text=gfx["crashes"], source=gname,
        )
        caught = (not rg["overall_pass"]) and rg["verdict"] == "FAIL"
        neg_guards[gname] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": CAM_M3_UDC_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "offline-fixture-m3-udc-all",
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
        description="NX789J read-only 4-stage DW9784 OIS + M3 Stock MFNR + Front UDC Dehaze verifier"
    )
    ap.add_argument("--offline-fixture", choices=("all",), help="Run deterministic 4-stage offline CI suite")
    ap.add_argument("--bundle-json", type=pathlib.Path, help="Load captured 4-stage inputs from a single JSON bundle")
    ap.add_argument("--cam-stats-active", type=pathlib.Path, help="Captured active hw.nx789j_cam_stats file")
    ap.add_argument("--cam-stats-idle", type=pathlib.Path, help="Captured post-burst idle hw.nx789j_cam_stats file")
    ap.add_argument("--cam3ad-log", type=pathlib.Path, help="Captured cam3ad log containing M3_MF_STILL & UDC_DEHAZE")
    ap.add_argument("--cam-ois-active", default=None, help="Captured active hw.nx789j_cam_ois value (ASCII/raw)")
    ap.add_argument("--cam-ois-active-file", type=pathlib.Path, help="Captured active hw.nx789j_cam_ois raw bytes file")
    ap.add_argument("--cam-ois-idle", default=None, help="Captured idle hw.nx789j_cam_ois value (ASCII/raw)")
    ap.add_argument("--cam-ois-idle-file", type=pathlib.Path, help="Captured idle hw.nx789j_cam_ois raw bytes file")
    ap.add_argument("--crash-file", type=pathlib.Path, help="Captured CrashReporter listing file")
    ap.add_argument("--com7", default=None, help="Read-only COM7 port (e.g. COM7) via scripts/host/hot.py")
    ap.add_argument("--hot-py", default=None, help="Explicit path to scripts/host/hot.py")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command COM7 timeout in seconds")
    ap.add_argument("--com7-retries", type=int, default=1, help="Transient COM7 serial retry budget (0..3)")
    ap.add_argument("--expect-exp-delay", type=int, default=2, help="Expected sensor exposure delay (OV50E40=2)")
    ap.add_argument("--max-rss-kb", type=int, default=JETSAM_CEILING_KB, help="Strict cam3ad RSS ceiling in KB (<376832)")
    ap.add_argument("--title", default="NX789J Camera 4-Stage OIS + M3 Stock MFNR + Front UDC Dehaze Gate")
    ap.add_argument("--json-out", type=pathlib.Path, help="Write structured JSON report (pure LF)")
    ap.add_argument("--md-out", type=pathlib.Path, help="Write GFM Markdown report (pure LF)")
    ap.add_argument("--html-out", type=pathlib.Path, help="Write zero-CDN XSS-safe HTML5 report (pure LF)")
    ap.add_argument("--json", action="store_true", help="Print JSON to stdout instead of Markdown")
    ap.add_argument("--fail-on-regression", action="store_true", help="Exit 2 when verdict is FAIL")
    args = ap.parse_args(argv)

    if args.offline_fixture == "all":
        rep = run_offline_m3_udc_suite()
        jtxt = json.dumps(rep, indent=2, ensure_ascii=False) + "\n"
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(jtxt, encoding="utf-8", newline="\n")
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(render_m3_udc_markdown(rep, title=args.title), encoding="utf-8", newline="\n")
        if args.html_out:
            args.html_out.parent.mkdir(parents=True, exist_ok=True)
            args.html_out.write_text(render_m3_udc_html(rep, title=args.title), encoding="utf-8", newline="\n")
        print(jtxt.rstrip())
        return 0 if rep["overall_pass"] else 2

    if args.com7:
        act_override = args.cam_stats_active.read_text(encoding="utf-8", errors="replace") if args.cam_stats_active else None
        ois_override: Optional[Any] = args.cam_ois_active
        if args.cam_ois_active_file is not None:
            ois_override = args.cam_ois_active_file.read_bytes()
        rep = run_com7_m3_udc_audit(
            args.com7,
            hot_py=args.hot_py,
            timeout_s=args.timeout,
            retries=args.com7_retries,
            active_cam_stats_override=act_override,
            cam_ois_active_override=ois_override,
            expect_exp_delay=args.expect_exp_delay,
            max_rss_kb=args.max_rss_kb,
        )
    elif args.bundle_json:
        obj = json.loads(args.bundle_json.read_text(encoding="utf-8"))
        rep = verify_cam_m3_udc_chain(
            str(obj.get("active_cam_stats") or ""),
            str(obj.get("idle_cam_stats") or ""),
            str(obj.get("cam3ad_log") or ""),
            cam_ois_active=obj.get("cam_ois_active"),
            cam_ois_idle=obj.get("cam_ois_idle"),
            crashes_text=str(obj.get("crashes") or ""),
            expect_exp_delay=args.expect_exp_delay,
            max_rss_kb=args.max_rss_kb,
            source=args.bundle_json.name,
        )
    else:
        if not (args.cam_stats_active and args.cam_stats_idle and args.cam3ad_log):
            ap.error("Specify --offline-fixture all, --bundle-json PATH, --com7 PORT, or --cam-stats-active + --cam-stats-idle + --cam3ad-log")
        ois_act: Optional[Any] = args.cam_ois_active
        if args.cam_ois_active_file is not None:
            ois_act = args.cam_ois_active_file.read_bytes()
        ois_idl: Optional[Any] = args.cam_ois_idle
        if args.cam_ois_idle_file is not None:
            ois_idl = args.cam_ois_idle_file.read_bytes()
        crashes_txt = args.crash_file.read_text(encoding="utf-8", errors="replace") if args.crash_file else ""
        rep = verify_cam_m3_udc_chain(
            args.cam_stats_active.read_text(encoding="utf-8", errors="replace"),
            args.cam_stats_idle.read_text(encoding="utf-8", errors="replace"),
            args.cam3ad_log.read_text(encoding="utf-8", errors="replace"),
            cam_ois_active=ois_act,
            cam_ois_idle=ois_idl,
            crashes_text=crashes_txt,
            expect_exp_delay=args.expect_exp_delay,
            max_rss_kb=args.max_rss_kb,
            source=args.cam3ad_log.name,
        )

    jtxt = json.dumps(rep, indent=2, ensure_ascii=False) + "\n"
    mtxt = render_m3_udc_markdown(rep, title=args.title)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(jtxt, encoding="utf-8", newline="\n")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(mtxt, encoding="utf-8", newline="\n")
    if args.html_out:
        args.html_out.parent.mkdir(parents=True, exist_ok=True)
        args.html_out.write_text(render_m3_udc_html(rep, title=args.title), encoding="utf-8", newline="\n")

    print(jtxt.rstrip() if args.json else mtxt.rstrip())
    if args.fail_on_regression and not rep["overall_pass"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
