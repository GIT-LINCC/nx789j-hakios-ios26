#!/usr/bin/env python3
"""Read-only E2E verifier for SM8750 Iris VPU v3.5 hardware video codec & HDR10/HLG/P010 pipeline.

Schema: nx789j.iris.video_e2e.v1
Zero third-party dependencies (Python 3 stdlib only). Pure read-only: never flashes,
reboots, writes to device partitions, or mutates system files.

Usage examples:
  python3 scripts/kernel/verify_iris_video_e2e.py --offline-fixture all
  python3 scripts/kernel/verify_iris_video_e2e.py --from-file iris_run.log --report-md out.md --report-html out.html
  python3 scripts/kernel/verify_iris_video_e2e.py --stdin --json
  python3 scripts/kernel/verify_iris_video_e2e.py --series-stdin --fail-on-regression
  python3 scripts/kernel/verify_iris_video_e2e.py --live --com7 --com7-retries 2 --report-md live.md
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = "nx789j.iris.video_e2e.v1"
DEVICE_SAFE_PATH = "/redwood/bin:/var/jb/usr/sbin:/var/jb/usr/bin:/usr/sbin:/sbin:/usr/bin:/bin"
READONLY_SYSCTL_ALLOWLIST = frozenset({"hw.nx789j_iris_diag", "hw.nx789j_iris_stats"})
LIVE_PORT_RE = re.compile(
    r"^(?:COM\d{1,3}|/dev/(?:tty(?:USB|ACM|S)\d+|(?:tty|cu)\.[A-Za-z0-9._-]+))$",
    re.I,
)
HOT_STATUS_RE = re.compile(r"^status\s*=\s*(-?\d+)\s*:\s*(.*)$")

DIAG_KV_RE = re.compile(r"\b([a-zA-Z0-9_]+)=(-?\d+)\b")
DIAG_LINE_RE = re.compile(r"(?:\[(before|after)\]\s*)?hw\.nx789j_iris_diag:\s*(.+)$")
STATS_LINE_RE = re.compile(r"(?:\[(before|after)\]\s*)?hw\.nx789j_iris_stats:\s*(.+)$")
GET_INFO_RE = re.compile(
    r"GET_INFO:\s*abi=(\d+)\s+flags=0x([0-9a-fA-F]+)\s+codecs=0x([0-9a-fA-F]+)\s+max=(\d+)x(\d+)\s+fw=(\d+)\s*B"
)
AUTOLOAD_RE = re.compile(
    r"^(PASS|WARN|FAIL)\s+\[autoload\]:\s*VTIsHardwareDecodeSupported\(avc1=(\d+)\s+hvc1=(\d+)\)"
    r"(?:\s+union\(H8=(\d+)\s+AV1SW_stat=(\d+)/(\d+)B\s+AV1SW_dir=(\d+)\))?"
)
IOCTL_RE = re.compile(
    r"^(PASS|FAIL)\s+\[ioctl\s+([^\]]+)\]:\s*(.*)$"
)
VT_RE = re.compile(
    r"^(PASS|FAIL)\s+\[vt\s+([^\]]+)\]:\s*(.*)$"
)
RECLAIM_RE = re.compile(
    r"^(PASS|FAIL)\s+\[reclaim\s+([^\]]+)\]:\s*(.*)$"
)
POST_DIAG_RE = re.compile(
    r"^(PASS|FAIL)\s+\[post-diag\]:\s*(.*)$"
)
POST_STATS_RE = re.compile(
    r"^(PASS|FAIL)\s+\[post-stats\]:\s*(.*)$"
)
RESULT_RE = re.compile(r"===\s*RESULT:\s*(ALL_PASS|FAILED)\s*\(fails=(\d+)\)\s*===")

COM6_IRIS_FAULT_PATTERNS = [
    re.compile(r"nx789j_iris.*(?:panic|watchdog|timeout|smmu\s+fault|hfi\s+err|sys_error|fatal)", re.I),
    re.compile(r"(?:iris|venus|vpu).*(?:kernel\s+panic|page\s+fault|data\s+abort|synchronous\s+exception)", re.I),
    re.compile(r"SMMU.*(?:iris|vpu|0x0aa0|0x0ab0)", re.I),
]


def parse_kv_ints(text: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for k, v in DIAG_KV_RE.findall(text):
        try:
            out[k] = int(v)
        except ValueError:
            pass
    return out


def parse_diag_snapshot(raw: str) -> Dict[str, Any]:
    kv = parse_kv_ints(raw)
    required = ("fw", "hw", "active", "enc_frames", "dec_frames", "last_err", "rpmh_active", "dma_live")
    present = all(k in kv for k in required)
    return {
        "valid": present,
        "raw": raw.strip(),
        "fw": kv.get("fw", -1),
        "hw": kv.get("hw", -1),
        "active": kv.get("active", -1),
        "enc_sess": kv.get("enc_sess", 0),
        "enc_frames": kv.get("enc_frames", 0),
        "enc_avg_us": kv.get("enc_avg_us", 0),
        "enc_max_us": kv.get("enc_max_us", 0),
        "dec_sess": kv.get("dec_sess", 0),
        "dec_frames": kv.get("dec_frames", 0),
        "dec_avg_us": kv.get("dec_avg_us", 0),
        "dec_max_us": kv.get("dec_max_us", 0),
        "last_err": kv.get("last_err", -1),
        "rpmh_active": kv.get("rpmh_active", -1),
        "dma_live": kv.get("dma_live", -1),
        "mc0_kbps": kv.get("mc0_kbps", 0),
        "has_mc0_kbps": "mc0_kbps" in kv,
        "bringup_us": kv.get("bringup_us", 0),
        "rpmh_drops": kv.get("rpmh_drops", 0),
        "reaped": kv.get("reaped", 0),
        "cmdq_bp": kv.get("cmdq_bp", 0),
    }


def parse_stats_snapshot(raw: str) -> Dict[str, Any]:
    kv = parse_kv_ints(raw)
    required = (
        "fw", "hw", "active", "enc_frames", "dec_frames",
        "faults", "hangs", "timeouts", "oob_drops", "smmu_tlb_fails",
        "dma_live", "rpmh_active", "last_err",
    )
    present = all(k in kv for k in required)
    return {
        "valid": present,
        "raw": raw.strip(),
        "fw": kv.get("fw", -1),
        "hw": kv.get("hw", -1),
        "active": kv.get("active", -1),
        "enc_sess": kv.get("enc_sess", 0),
        "dec_sess": kv.get("dec_sess", 0),
        "p010_sess": kv.get("p010_sess", 0),
        "enc_frames": kv.get("enc_frames", 0),
        "dec_frames": kv.get("dec_frames", 0),
        "p010_enc": kv.get("p010_enc", 0),
        "p010_dec": kv.get("p010_dec", 0),
        "faults": kv.get("faults", -1),
        "hangs": kv.get("hangs", -1),
        "timeouts": kv.get("timeouts", -1),
        "oob_drops": kv.get("oob_drops", -1),
        "corrupt_frames": kv.get("corrupt_frames", 0),
        "smmu_tables": kv.get("smmu_tables", 0),
        "smmu_l3_batches": kv.get("smmu_l3_batches", 0),
        "smmu_pages_mapped": kv.get("smmu_pages_mapped", 0),
        "smmu_tlb_syncs": kv.get("smmu_tlb_syncs", 0),
        "smmu_tlb_fails": kv.get("smmu_tlb_fails", -1),
        "dma_live": kv.get("dma_live", -1),
        "rpmh_active": kv.get("rpmh_active", -1),
        "mc0_kbps": kv.get("mc0_kbps", 0),
        "has_mc0_kbps": "mc0_kbps" in kv,
        "cmdq_bp": kv.get("cmdq_bp", 0),
        "msgq_drops": kv.get("msgq_drops", 0),
        "reaped": kv.get("reaped", 0),
        "last_err": kv.get("last_err", -1),
    }


def parse_com6_faults(com6_text: str) -> List[str]:
    hits: List[str] = []
    if not com6_text:
        return hits
    for lineno, line in enumerate(com6_text.splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        for pat in COM6_IRIS_FAULT_PATTERNS:
            if pat.search(s):
                hits.append(f"L{lineno}: {s[:200]}")
                break
    return hits


def parse_run_log(text: str, com6_text: str = "") -> Dict[str, Any]:
    diag_before: Optional[Dict[str, Any]] = None
    diag_after: Optional[Dict[str, Any]] = None
    diag_all: List[Dict[str, Any]] = []
    stats_before: Optional[Dict[str, Any]] = None
    stats_after: Optional[Dict[str, Any]] = None
    stats_all: List[Dict[str, Any]] = []
    get_info: Optional[Dict[str, Any]] = None
    autoload: Optional[Dict[str, Any]] = None
    ioctl_cases: List[Dict[str, Any]] = []
    vt_cases: List[Dict[str, Any]] = []
    reclaim_cases: List[Dict[str, Any]] = []
    post_diag_line: Optional[Dict[str, Any]] = None
    post_stats_line: Optional[Dict[str, Any]] = None
    summary_result: Optional[Dict[str, Any]] = None

    for raw_line in text.splitlines():
        line = raw_line.replace("\x00", "").strip()
        if not line:
            continue

        hm = HOT_STATUS_RE.match(line)
        if hm:
            if int(hm.group(1)) != 0:
                continue
            line = hm.group(2).strip()
            if not line:
                continue

        dm = DIAG_LINE_RE.search(line)
        if dm:
            tag = (dm.group(1) or "").lower()
            snap = parse_diag_snapshot(dm.group(2))
            diag_all.append(snap)
            if tag == "before" or (tag == "" and diag_before is None):
                diag_before = snap
            elif tag == "after":
                diag_after = snap
            else:
                diag_after = snap
            continue

        sm = STATS_LINE_RE.search(line)
        if sm:
            tag = (sm.group(1) or "").lower()
            snap = parse_stats_snapshot(sm.group(2))
            stats_all.append(snap)
            if tag == "before" or (tag == "" and stats_before is None):
                stats_before = snap
            elif tag == "after":
                stats_after = snap
            else:
                stats_after = snap
            continue

        # Also support raw standalone `fw=1 hw=1 ...` lines (e.g. direct sysctl output)
        if line.startswith("fw=") and "faults=" in line and "smmu_tlb_fails=" in line:
            snap = parse_stats_snapshot(line)
            stats_all.append(snap)
            if stats_before is None:
                stats_before = snap
            else:
                stats_after = snap
            continue

        if line.startswith("fw=") and "dma_live=" in line and "rpmh_active=" in line:
            snap = parse_diag_snapshot(line)
            diag_all.append(snap)
            if diag_before is None:
                diag_before = snap
            else:
                diag_after = snap
            continue

        gm = GET_INFO_RE.search(line)
        if gm:
            get_info = {
                "abi": int(gm.group(1)),
                "flags": int(gm.group(2), 16),
                "codecs_mask": int(gm.group(3), 16),
                "max_width": int(gm.group(4)),
                "max_height": int(gm.group(5)),
                "fw_size": int(gm.group(6)),
            }
            continue

        am = AUTOLOAD_RE.match(line)
        if am:
            autoload = {
                "status": am.group(1),
                "avc1": int(am.group(2)),
                "hvc1": int(am.group(3)),
                "union_h8": int(am.group(4)) if am.group(4) is not None else 1,
                "av1sw_stat": int(am.group(5)) if am.group(5) is not None else 0,
                "av1sw_bytes": int(am.group(6)) if am.group(6) is not None else 0,
                "av1sw_dir": int(am.group(7)) if am.group(7) is not None else 0,
            }
            continue

        im = IOCTL_RE.match(line)
        if im:
            body = im.group(3)
            kv = parse_kv_ints(body)
            dim_m = re.search(r"\b(\d+)x(\d+)\b", body)
            avg_m = re.search(r"avg=([0-9.]+)\s*ms/f", body)
            ioctl_cases.append({
                "status": im.group(1),
                "label": im.group(2),
                "width": int(dim_m.group(1)) if dim_m else 0,
                "height": int(dim_m.group(2)) if dim_m else 0,
                "enc": kv.get("enc", 0),
                "dec": kv.get("dec", 0),
                "avg_ms": float(avg_m.group(1)) if avg_m else 0.0,
                "raw": body,
            })
            continue

        vm = VT_RE.match(line)
        if vm:
            body = vm.group(3)
            kv = parse_kv_ints(body)
            dim_m = re.search(r"\b(\d+)x(\d+)\b", body)
            fmt_m = re.search(r"fmt=0x([0-9a-fA-F]+)", body)
            id_m = re.search(r"id=([^\s]+)", body)
            avg_m = re.search(r"avg=([0-9.]+)\s*ms/f", body)
            fps_m = re.search(r"\(([0-9.]+)\s*fps\)", body)
            vt_cases.append({
                "status": vm.group(1),
                "label": vm.group(2),
                "width": int(dim_m.group(1)) if dim_m else 0,
                "height": int(dim_m.group(2)) if dim_m else 0,
                "fmt_hex": fmt_m.group(1).lower() if fmt_m else "",
                "hw": kv.get("hw", -1),
                "hdr_ok": kv.get("hdr_ok", 1),
                "pts_err": kv.get("pts_err", 0),
                "dts_err": kv.get("dts_err", 0),
                "decoder_id": id_m.group(1) if id_m else "",
                "in_frames": kv.get("in", 0),
                "out_frames": kv.get("out", 0),
                "err": kv.get("err", 0),
                "drop": kv.get("drop", 0),
                "flat": kv.get("flat", 0),
                "avg_ms": float(avg_m.group(1)) if avg_m else 0.0,
                "fps": float(fps_m.group(1)) if fps_m else 0.0,
                "raw": body,
            })
            continue

        rm = RECLAIM_RE.match(line)
        if rm:
            body = rm.group(3)
            kv = parse_kv_ints(body)
            reclaim_cases.append({
                "status": rm.group(1),
                "label": rm.group(2),
                "child_rc": kv.get("child_rc", -1),
                "active": kv.get("active", -1),
                "rpmh_active": kv.get("rpmh_active", -1),
                "dma_live": kv.get("dma_live", -1),
                "last_err": kv.get("last_err", -1),
                "raw": body,
            })
            continue

        pm = POST_DIAG_RE.match(line)
        if pm:
            post_diag_line = {
                "status": pm.group(1),
                "kv": parse_kv_ints(pm.group(2)),
                "raw": pm.group(2),
            }
            continue

        psm = POST_STATS_RE.match(line)
        if psm:
            post_stats_line = {
                "status": psm.group(1),
                "kv": parse_kv_ints(psm.group(2)),
                "raw": psm.group(2),
            }
            continue

        resm = RESULT_RE.search(line)
        if resm:
            summary_result = {
                "verdict": resm.group(1),
                "fails": int(resm.group(2)),
            }

    if diag_after is None and diag_before is not None and len(diag_all) == 1:
        diag_after = diag_before
    if stats_after is None and stats_before is not None and len(stats_all) == 1:
        stats_after = stats_before

    com6_faults = parse_com6_faults(com6_text)
    return {
        "diag_before": diag_before,
        "diag_after": diag_after,
        "stats_before": stats_before,
        "stats_after": stats_after,
        "get_info": get_info,
        "autoload": autoload,
        "ioctl_cases": ioctl_cases,
        "vt_cases": vt_cases,
        "reclaim_cases": reclaim_cases,
        "post_diag_line": post_diag_line,
        "post_stats_line": post_stats_line,
        "summary_result": summary_result,
        "com6_faults": com6_faults,
    }


def evaluate_parsed(
    parsed: Dict[str, Any],
    *,
    name: str = "run",
    require_vt: bool = False,
    require_hdr: bool = False,
    require_p010_4k: bool = False,
    require_reclaim: bool = False,
    require_stats: bool = False,
    allow_idle_only: bool = False,
) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []
    reasons: List[str] = []

    def add_check(cid: str, ok: bool, detail: str) -> None:
        checks.append({"id": cid, "pass": bool(ok), "detail": detail})
        if not ok:
            reasons.append(f"{cid}: {detail}")

    db = parsed["diag_before"]
    da = parsed["diag_after"]
    sb = parsed.get("stats_before")
    sa = parsed.get("stats_after")
    eff_after = da if (da is not None and da["valid"]) else sa
    eff_before = db if (db is not None and db["valid"]) else sb

    # 1. Kernel diag/stats presence & firmware present
    if eff_after is not None and eff_after["valid"]:
        add_check("iris_fw_present", eff_after["fw"] == 1, f"fw={eff_after['fw']} hw={eff_after['hw']}")
    else:
        add_check("iris_fw_present", False, "hw.nx789j_iris_diag / hw.nx789j_iris_stats missing or unparseable")

    # 2. Idle resource reclaim (active=0, rpmh_active=0, dma_live=0, mc0_kbps=0, last_err=0)
    if eff_after is not None and eff_after["valid"]:
        mc0_idle_ok = (not eff_after["has_mc0_kbps"]) or (eff_after["mc0_kbps"] == 0)
        idle_ok = (eff_after["active"] == 0 and eff_after["rpmh_active"] == 0 and eff_after["dma_live"] == 0 and
                   eff_after["last_err"] == 0 and mc0_idle_ok)
        add_check(
            "idle_resource_clean",
            idle_ok,
            f"active={eff_after['active']} rpmh_active={eff_after['rpmh_active']} dma_live={eff_after['dma_live']} mc0_kbps={eff_after['mc0_kbps']} last_err={eff_after['last_err']}",
        )
        add_check("dma_live_zero", eff_after["dma_live"] == 0, f"dma_live={eff_after['dma_live']}")
        add_check("rpmh_active_zero", eff_after["rpmh_active"] == 0 and mc0_idle_ok,
                  f"rpmh_active={eff_after['rpmh_active']} mc0_kbps={eff_after['mc0_kbps']}")
    else:
        add_check("idle_resource_clean", False, "missing post-run diag")
        add_check("dma_live_zero", False, "missing post-run diag")
        add_check("rpmh_active_zero", False, "missing post-run diag")

    # 2b. Wave 21 hw.nx789j_iris_stats zero-faults / zero-hangs / zero-timeouts / zero-OOB / zero-TLB-fail gate
    if sa is not None and sa["valid"]:
        stats_zero_faults = (
            sa["faults"] == 0 and sa["hangs"] == 0 and sa["timeouts"] == 0 and
            sa["oob_drops"] == 0 and sa["smmu_tlb_fails"] == 0
        )
        add_check(
            "iris_stats_zero_faults",
            stats_zero_faults,
            f"faults={sa['faults']} hangs={sa['hangs']} timeouts={sa['timeouts']} oob_drops={sa['oob_drops']} smmu_tlb_fails={sa['smmu_tlb_fails']} corrupt={sa['corrupt_frames']}",
        )
    elif require_stats:
        add_check("iris_stats_zero_faults", False, "hw.nx789j_iris_stats missing or unparseable")

    # 3. Frame counter delta when both before/after snapshots exist and codec tests ran
    enc_delta = 0
    dec_delta = 0
    if eff_before is not None and eff_after is not None and eff_before["valid"] and eff_after["valid"]:
        enc_delta = eff_after["enc_frames"] - eff_before["enc_frames"]
        dec_delta = eff_after["dec_frames"] - eff_before["dec_frames"]
        if parsed["ioctl_cases"] or parsed["vt_cases"]:
            add_check(
                "hw_frame_counters_advanced",
                enc_delta > 0 and dec_delta > 0,
                f"delta_enc={enc_delta} delta_dec={dec_delta}",
            )

    # 4. Native VideoToolbox autoload
    al = parsed["autoload"]
    if al is not None:
        al_ok = al["status"] == "PASS" and al["avc1"] == 1 and al["hvc1"] == 1
        add_check("vt_autoload_native", al_ok, f"status={al['status']} avc1={al['avc1']} hvc1={al['hvc1']}")
    elif not allow_idle_only and (parsed["vt_cases"] or require_vt):
        add_check("vt_autoload_native", False, "autoload check line missing")

    # 5. Direct ioctl cases
    if parsed["ioctl_cases"]:
        bad_ioctl = [c for c in parsed["ioctl_cases"] if c["status"] != "PASS" or c["enc"] <= 0 or c["dec"] <= 0]
        add_check(
            "ioctl_roundtrip_all_pass",
            len(bad_ioctl) == 0,
            f"passed={len(parsed['ioctl_cases']) - len(bad_ioctl)}/{len(parsed['ioctl_cases'])}",
        )

    # 6. VideoToolbox HW decode + HDR10/HLG/P010 + PTS/DTS monotonicity + flat-frame check
    vt_cases = parsed["vt_cases"]
    if vt_cases:
        sw_fallback = [c["label"] for c in vt_cases if c["hw"] != 1]
        hdr_fail = [c["label"] for c in vt_cases if c["hdr_ok"] != 1]
        pts_fail = [c["label"] for c in vt_cases if c["pts_err"] != 0 or c["dts_err"] != 0]
        flat_fail = [c["label"] for c in vt_cases if c["flat"] != 0]
        status_fail = [
            c["label"]
            for c in vt_cases
            if c["status"] != "PASS" or c["err"] != 0 or c["drop"] != 0 or c["out_frames"] <= 0
            or (c["in_frames"] > 0 and c["out_frames"] != c["in_frames"])
        ]
        p010_cases = [
            c for c in vt_cases
            if ("P010" in c["label"].upper() or "HLG" in c["label"].upper() or "HDR" in c["label"].upper())
        ]
        p010_fmt_bad = [c["label"] for c in p010_cases if c["fmt_hex"] not in ("78343230", "78663230")]

        add_check("vt_hw_accelerated", len(sw_fallback) == 0, f"sw_fallback={sw_fallback}")
        add_check("vt_hdr_metadata_ok", len(hdr_fail) == 0 and len(p010_fmt_bad) == 0,
                  f"hdr_fail={hdr_fail} p010_fmt_bad={p010_fmt_bad}")
        add_check("vt_pts_dts_monotonic", len(pts_fail) == 0, f"pts_dts_fail={pts_fail}")
        add_check("vt_no_flat_frames", len(flat_fail) == 0, f"flat_fail={flat_fail}")
        add_check("vt_cases_all_pass", len(status_fail) == 0, f"failed={status_fail}")
        if require_hdr:
            add_check("vt_hdr_coverage_present", len(p010_cases) > 0, f"hdr_cases={len(p010_cases)}")
        if require_p010_4k:
            p010_4k_ok = [
                c for c in vt_cases
                if c["status"] == "PASS"
                and (c["width"] * c["height"]) >= (3840 * 2160)
                and c["fmt_hex"] in ("78343230", "78663230")
                and c["hw"] == 1 and c["hdr_ok"] == 1
                and c["pts_err"] == 0 and c["dts_err"] == 0 and c["flat"] == 0
                and c["out_frames"] > 0
            ]
            add_check(
                "vt_p010_4k_coverage_present",
                len(p010_4k_ok) > 0,
                f"p010_4k_cases={[c['label'] for c in p010_4k_ok]}",
            )
    elif require_vt or require_p010_4k:
        add_check("vt_cases_all_pass", False, "no [vt ...] results recorded")
        if require_p010_4k:
            add_check("vt_p010_4k_coverage_present", False, "no 4K 10-bit P010 [vt ...] cases recorded")

    # 7. Abnormal exit crash-reclaim check
    rc_cases = parsed["reclaim_cases"]
    if rc_cases:
        bad_rc = [
            c for c in rc_cases
            if c["status"] != "PASS" or c["active"] != 0 or c["rpmh_active"] != 0
            or c["dma_live"] != 0 or c["last_err"] != 0
        ]
        add_check("abnormal_exit_reclaim", len(bad_rc) == 0, f"passed={len(rc_cases) - len(bad_rc)}/{len(rc_cases)}")
    elif require_reclaim:
        add_check("abnormal_exit_reclaim", False, "reclaim check missing")

    # 8. Post-diag / post-stats explicit failure line & RESULT footer
    if parsed["post_diag_line"] is not None:
        add_check("post_diag_gate", parsed["post_diag_line"]["status"] == "PASS", parsed["post_diag_line"]["raw"])
    if parsed.get("post_stats_line") is not None:
        add_check("post_stats_gate", parsed["post_stats_line"]["status"] == "PASS", parsed["post_stats_line"]["raw"])
    if parsed["summary_result"] is not None:
        sr = parsed["summary_result"]
        add_check("device_tool_result", sr["verdict"] == "ALL_PASS" and sr["fails"] == 0,
                  f"verdict={sr['verdict']} fails={sr['fails']}")

    # 9. COM6 kernel serial fault scan
    add_check("com6_zero_iris_faults", len(parsed["com6_faults"]) == 0,
              f"fault_lines={len(parsed['com6_faults'])}")

    passed = all(c["pass"] for c in checks)
    return {
        "schema_version": SCHEMA_VERSION,
        "name": name,
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict": "PASS" if passed else "FAIL",
        "passed": passed,
        "checks_passed": sum(1 for c in checks if c["pass"]),
        "checks_total": len(checks),
        "failure_reasons": reasons,
        "deltas": {"enc_frames": enc_delta, "dec_frames": dec_delta},
        "diag_before": db,
        "diag_after": da,
        "stats_before": sb,
        "stats_after": sa,
        "autoload": al,
        "ioctl_count": len(parsed["ioctl_cases"]),
        "vt_count": len(vt_cases),
        "reclaim_count": len(rc_cases),
        "com6_faults": parsed["com6_faults"],
        "checks": checks,
    }


# ---- Deterministic Offline Positive & Negative Fault Fixtures -----------------------------------

FIXTURES: Dict[str, Dict[str, Any]] = {
    "pass-full": {
        "expect_pass": True,
        "require_vt": True,
        "require_hdr": True,
        "require_reclaim": True,
        "log": """=== SM8750 Iris VPU v3.5 System-Wide Hardware Video Decoder Verification ===
  [before] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=0 enc_avg_us=0 enc_max_us=0 dec_sess=0 dec_frames=0 last_err=0 dec_avg_us=0 dec_max_us=0 rpmh_active=0 dma_live=0
  GET_INFO: abi=2 flags=0x3 codecs=0x3 max=4096x2160 fw=3524608 B
PASS [autoload]: VTIsHardwareDecodeSupported(avc1=1 hvc1=1) union(H8=1 AV1SW_stat=1/128400B AV1SW_dir=1)
PASS [ioctl H264-720p]: 1280x720 NV12 enc=15 dec=15 avg=0.92 ms/f hash=a1b2c3d4e5f60718
PASS [ioctl HEVC-720p]: 1280x720 NV12 enc=15 dec=15 avg=0.88 ms/f hash=b2c3d4e5f6071829
PASS [ioctl HEVC-1080p-P010]: 1920x1080 P010 enc=10 dec=10 avg=1.74 ms/f hash=c3d4e5f60718293a
PASS [ioctl HEVC-1080p-HLG]: 1920x1080 P010 enc=10 dec=10 avg=1.71 ms/f hash=d4e5f60718293a4b
PASS [ioctl HEVC-4K]: 3840x2160 NV12 enc=8 dec=8 avg=3.95 ms/f hash=e5f60718293a4b5c
PASS [vt H264-720p]: 1280x720 fmt=0x34323076 hw=1 hdr_ok=1 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.avc in=30 out=30 err=0 drop=0 flat=0 avg=1.20 ms/f (833.3 fps) hash=1111222233334444
PASS [vt HEVC-720p]: 1280x720 fmt=0x34323076 hw=1 hdr_ok=1 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.hevc in=30 out=30 err=0 drop=0 flat=0 avg=1.15 ms/f (869.6 fps) hash=2222333344445555
PASS [vt HEVC-1080p-P010]: 1920x1080 fmt=0x78343230 hw=1 hdr_ok=1 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.hevc in=12 out=12 err=0 drop=0 flat=0 avg=2.40 ms/f (416.7 fps) hash=3333444455556666
PASS [vt HEVC-1080p-HLG]: 1920x1080 fmt=0x78343230 hw=1 hdr_ok=1 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.hevc in=12 out=12 err=0 drop=0 flat=0 avg=2.35 ms/f (425.5 fps) hash=4444555566667777
PASS [vt HEVC-4K]: 3840x2160 fmt=0x34323076 hw=1 hdr_ok=1 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.hevc in=10 out=10 err=0 drop=0 flat=0 avg=5.60 ms/f (178.6 fps) hash=5555666677778888
PASS [reclaim crash-exit]: child_rc=0 active=0 rpmh_active=0 dma_live=0 last_err=0
  [after] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=152 enc_avg_us=2140 enc_max_us=5120 dec_sess=0 dec_frames=152 last_err=0 dec_avg_us=1890 dec_max_us=4680 rpmh_active=0 dma_live=0
=== RESULT: ALL_PASS (fails=0) ===
""",
    },
    "pass-hlg-4k60": {
        "expect_pass": True,
        "require_vt": True,
        "require_hdr": True,
        "require_p010_4k": True,
        "require_reclaim": False,
        "log": """=== SM8750 Iris VPU v3.5 System-Wide Hardware Video Decoder Verification ===
  [before] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=100 enc_avg_us=1800 enc_max_us=4200 dec_sess=0 dec_frames=100 last_err=0 dec_avg_us=1600 dec_max_us=3900 rpmh_active=0 dma_live=0 mc0_kbps=0 bringup_us=115012 rpmh_drops=2 reaped=0 cmdq_bp=0
PASS [autoload]: VTIsHardwareDecodeSupported(avc1=1 hvc1=1) union(H8=1 AV1SW_stat=1/128400B AV1SW_dir=1)
PASS [vt HEVC-4K-P010-HLG]: 3840x2160 fmt=0x78343230 hw=1 hdr_ok=1 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.hevc in=60 out=60 err=0 drop=0 flat=0 avg=6.10 ms/f (163.9 fps) hash=9988776655443322
  [after] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=160 enc_avg_us=2510 enc_max_us=6800 dec_sess=0 dec_frames=160 last_err=0 dec_avg_us=2210 dec_max_us=6100 rpmh_active=0 dma_live=0 mc0_kbps=0 bringup_us=115012 rpmh_drops=3 reaped=0 cmdq_bp=0
=== RESULT: ALL_PASS (fails=0) ===
""",
    },
    "pass-crash-reclaim": {
        "expect_pass": True,
        "require_vt": False,
        "require_hdr": False,
        "require_reclaim": True,
        "log": """=== SM8750 Iris VPU v3.5 System-Wide Hardware Video Decoder Verification ===
  [before] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=10 enc_avg_us=900 enc_max_us=1200 dec_sess=0 dec_frames=10 last_err=0 dec_avg_us=800 dec_max_us=1100 rpmh_active=0 dma_live=0
PASS [reclaim crash-exit]: child_rc=0 active=0 rpmh_active=0 dma_live=0 last_err=0
  [after] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=10 enc_avg_us=900 enc_max_us=1200 dec_sess=0 dec_frames=10 last_err=0 dec_avg_us=800 dec_max_us=1100 rpmh_active=0 dma_live=0
=== RESULT: ALL_PASS (fails=0) ===
""",
    },
    "fault-dma-leak": {
        "expect_pass": False,
        "expect_reason_sub": "dma_live_zero",
        "log": """  [before] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=0 enc_avg_us=0 enc_max_us=0 dec_sess=0 dec_frames=0 last_err=0 dec_avg_us=0 dec_max_us=0 rpmh_active=0 dma_live=0
PASS [autoload]: VTIsHardwareDecodeSupported(avc1=1 hvc1=1)
PASS [vt HEVC-1080p-P010]: 1920x1080 fmt=0x78343230 hw=1 hdr_ok=1 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.hevc in=12 out=12 err=0 drop=0 flat=0 avg=2.40 ms/f (416.7 fps) hash=3333444455556666
FAIL [reclaim crash-exit]: child_rc=0 active=1 rpmh_active=0 dma_live=4 last_err=0
  [after] hw.nx789j_iris_diag: fw=1 hw=1 active=1 enc_sess=1 enc_frames=12 enc_avg_us=2000 enc_max_us=3000 dec_sess=0 dec_frames=12 last_err=0 dec_avg_us=1500 dec_max_us=2500 rpmh_active=0 dma_live=4
=== RESULT: FAILED (fails=1) ===
""",
    },
    "fault-rpmh-stuck": {
        "expect_pass": False,
        "expect_reason_sub": "rpmh_active_zero",
        "log": """  [before] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=0 enc_avg_us=0 enc_max_us=0 dec_sess=0 dec_frames=0 last_err=0 dec_avg_us=0 dec_max_us=0 rpmh_active=0 dma_live=0
PASS [autoload]: VTIsHardwareDecodeSupported(avc1=1 hvc1=1)
PASS [vt HEVC-720p]: 1280x720 fmt=0x34323076 hw=1 hdr_ok=1 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.hevc in=30 out=30 err=0 drop=0 flat=0 avg=1.15 ms/f (869.6 fps) hash=2222333344445555
  [after] hw.nx789j_iris_diag: fw=1 hw=1 active=0 enc_sess=0 enc_frames=30 enc_avg_us=1100 enc_max_us=1800 dec_sess=0 dec_frames=30 last_err=0 dec_avg_us=1000 dec_max_us=1700 rpmh_active=1 dma_live=0
=== RESULT: FAILED (fails=1) ===
""",
    },
    "fault-hdr-meta-mismatch": {
        "expect_pass": False,
        "expect_reason_sub": "vt_hdr_metadata_ok",
        "log": """  [before] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=0 enc_avg_us=0 enc_max_us=0 dec_sess=0 dec_frames=0 last_err=0 dec_avg_us=0 dec_max_us=0 rpmh_active=0 dma_live=0
PASS [autoload]: VTIsHardwareDecodeSupported(avc1=1 hvc1=1)
FAIL [vt HEVC-1080p-P010]: 1920x1080 fmt=0x78343230 hw=1 hdr_ok=0 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.hevc in=12 out=12 err=0 drop=0 flat=0 avg=2.40 ms/f (416.7 fps) hash=3333444455556666
  [after] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=12 enc_avg_us=2000 enc_max_us=3000 dec_sess=0 dec_frames=12 last_err=0 dec_avg_us=1500 dec_max_us=2500 rpmh_active=0 dma_live=0
=== RESULT: FAILED (fails=1) ===
""",
    },
    "fault-pts-regression": {
        "expect_pass": False,
        "expect_reason_sub": "vt_pts_dts_monotonic",
        "log": """  [before] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=0 enc_avg_us=0 enc_max_us=0 dec_sess=0 dec_frames=0 last_err=0 dec_avg_us=0 dec_max_us=0 rpmh_active=0 dma_live=0
PASS [autoload]: VTIsHardwareDecodeSupported(avc1=1 hvc1=1)
FAIL [vt HEVC-1080p-HLG]: 1920x1080 fmt=0x78343230 hw=1 hdr_ok=1 pts_err=2 dts_err=1 id=com.redwood.videotoolbox.videodecoder.iris.hevc in=12 out=12 err=0 drop=0 flat=0 avg=2.35 ms/f (425.5 fps) hash=4444555566667777
  [after] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=12 enc_avg_us=2000 enc_max_us=3000 dec_sess=0 dec_frames=12 last_err=0 dec_avg_us=1500 dec_max_us=2500 rpmh_active=0 dma_live=0
=== RESULT: FAILED (fails=1) ===
""",
    },
    "fault-sw-fallback": {
        "expect_pass": False,
        "expect_reason_sub": "vt_hw_accelerated",
        "log": """  [before] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=0 enc_avg_us=0 enc_max_us=0 dec_sess=0 dec_frames=0 last_err=0 dec_avg_us=0 dec_max_us=0 rpmh_active=0 dma_live=0
PASS [autoload]: VTIsHardwareDecodeSupported(avc1=1 hvc1=1)
FAIL [vt HEVC-4K]: 3840x2160 fmt=0x34323076 hw=0 hdr_ok=1 pts_err=0 dts_err=0 id=com.apple.videotoolbox.videodecoder.hevc in=10 out=10 err=0 drop=0 flat=0 avg=29.50 ms/f (33.9 fps) hash=5555666677778888
  [after] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=10 enc_avg_us=5000 enc_max_us=7000 dec_sess=0 dec_frames=10 last_err=0 dec_avg_us=0 dec_max_us=0 rpmh_active=0 dma_live=0
=== RESULT: FAILED (fails=1) ===
""",
    },
    "fault-flat-frame": {
        "expect_pass": False,
        "expect_reason_sub": "vt_no_flat_frames",
        "log": """  [before] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=0 enc_avg_us=0 enc_max_us=0 dec_sess=0 dec_frames=0 last_err=0 dec_avg_us=0 dec_max_us=0 rpmh_active=0 dma_live=0
PASS [autoload]: VTIsHardwareDecodeSupported(avc1=1 hvc1=1)
FAIL [vt HEVC-1080p-P010]: 1920x1080 fmt=0x78343230 hw=1 hdr_ok=1 pts_err=0 dts_err=0 id=com.redwood.videotoolbox.videodecoder.iris.hevc in=12 out=10 err=0 drop=0 flat=2 avg=2.40 ms/f (416.7 fps) hash=0000000000000000
  [after] hw.nx789j_iris_diag: fw=1 hw=0 active=0 enc_sess=0 enc_frames=12 enc_avg_us=2000 enc_max_us=3000 dec_sess=0 dec_frames=12 last_err=0 dec_avg_us=1500 dec_max_us=2500 rpmh_active=0 dma_live=0
=== RESULT: FAILED (fails=1) ===
""",
    },
}


def render_markdown(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("# NX789J Iris VPU v3.5 E2E Verification Report")
    lines.append("")
    lines.append(f"- **Schema**: `{report.get('schema_version', SCHEMA_VERSION)}`")
    lines.append(f"- **Mode**: `{report.get('mode', 'single')}`")
    lines.append(f"- **Overall Verdict**: **{report.get('verdict', 'UNKNOWN')}**")
    lines.append(f"- **Timestamp (UTC)**: `{report.get('timestamp_utc', '')}`")
    lines.append("")
    runs = report.get("runs", [report] if "checks" in report else [])
    for r in runs:
        lines.append(f"## Run: `{r['name']}` ({r['verdict']} {r['checks_passed']}/{r['checks_total']})")
        lines.append("")
        lines.append("| Check | Result | Detail |")
        lines.append("| :--- | :---: | :--- |")
        for c in r.get("checks", []):
            res = "PASS" if c["pass"] else "FAIL"
            det = str(c["detail"]).replace("|", "\\|")
            lines.append(f"| `{c['id']}` | **{res}** | `{det}` |")
        lines.append("")
    return "\n".join(lines) + "\n"


def render_html(report: Dict[str, Any]) -> str:
    verdict = html.escape(str(report.get("verdict", "UNKNOWN")))
    schema = html.escape(str(report.get("schema_version", SCHEMA_VERSION)))
    ts = html.escape(str(report.get("timestamp_utc", "")))
    mode = html.escape(str(report.get("mode", "single")))
    runs = report.get("runs", [report] if "checks" in report else [])

    sections: List[str] = []
    for r in runs:
        rows: List[str] = []
        for c in r.get("checks", []):
            cls = "ok" if c["pass"] else "bad"
            lbl = "PASS" if c["pass"] else "FAIL"
            rows.append(
                f"<tr><td><code>{html.escape(str(c['id']))}</code></td>"
                f"<td class=\"{cls}\">{lbl}</td>"
                f"<td><code>{html.escape(str(c['detail']))}</code></td></tr>"
            )
        r_verdict = html.escape(str(r.get("verdict", "UNKNOWN")))
        r_name = html.escape(str(r.get("name", "run")))
        sections.append(
            f"<section><h2>{r_name} &mdash; <span class=\"{'ok' if r.get('passed') else 'bad'}\">{r_verdict}</span> "
            f"({int(r.get('checks_passed', 0))}/{int(r.get('checks_total', 0))})</h2>"
            f"<table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></section>"
        )

    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<title>NX789J Iris VPU v3.5 E2E Report</title>\n"
        "<style>\n"
        "body{font-family:system-ui,-apple-system,sans-serif;margin:24px;color:#1f2328;background:#ffffff;}\n"
        "h1{margin:0 0 8px 0;font-size:20px;} h2{margin:20px 0 8px 0;font-size:15px;}\n"
        ".meta{color:#57606a;font-size:13px;margin-bottom:16px;}\n"
        "table{border-collapse:collapse;width:100%;font-size:13px;}\n"
        "th,td{border:1px solid #d0d7de;padding:6px 8px;text-align:left;}\n"
        "th{background:#f6f8fa;} .ok{color:#1a7f37;font-weight:700;} .bad{color:#cf222e;font-weight:700;}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        f"<h1>NX789J Iris VPU v3.5 E2E Report ({verdict})</h1>\n"
        f"<div class=\"meta\">Schema: <code>{schema}</code> | Mode: <code>{mode}</code> | UTC: <code>{ts}</code></div>\n"
        f"{''.join(sections)}\n"
        "</body>\n"
        "</html>\n"
    )


def find_hot_py(explicit: Optional[str] = None) -> Optional[Path]:
    if explicit:
        ep = Path(explicit)
        return ep if ep.is_file() else None
    env_p = os.environ.get("HOT_PY")
    if env_p and Path(env_p).is_file():
        return Path(env_p)
    repo_root = Path(__file__).resolve().parents[2]
    candidates = [
        repo_root / "scripts" / "host" / "hot.py",
        repo_root / "scripts" / "hot.py",
        Path(r"H:\unixnu-work\hot.py"),
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def _validate_com7_port(port: Optional[str]) -> Optional[str]:
    if port is None:
        return None
    s = port.strip()
    if not s or s.upper() == "AUTO":
        return None
    if not LIVE_PORT_RE.match(s):
        raise ValueError(f"READONLY_VIOLATION: invalid serial port {port!r}")
    return s


def run_com7_readonly_sysctl(
    sysctl_name: str,
    *,
    port: Optional[str] = None,
    hot_py: Optional[str] = None,
    retries: int = 2,
    timeout_s: int = 30,
) -> Tuple[int, str]:
    if sysctl_name not in READONLY_SYSCTL_ALLOWLIST:
        return 2, f"READONLY_VIOLATION: sysctl not allowlisted: {sysctl_name!r}"
    hp = find_hot_py(hot_py)
    if hp is None:
        return 127, "hot.py not found (pass --hot-py PATH or set HOT_PY env var)"
    try:
        clean_port = _validate_com7_port(port)
    except ValueError as exc:
        return 2, str(exc)

    py = sys.executable or shutil.which("python3") or shutil.which("python") or "python3"
    argv: List[str] = [py, str(hp)]
    if clean_port:
        argv.extend(["--port", clean_port])
    argv.extend(["sysctl", sysctl_name])

    last_rc = 1
    last_out = ""
    for _ in range(max(1, min(3, retries))):
        try:
            cp = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                encoding="utf-8",
                errors="replace",
            )
            last_rc = cp.returncode
            raw = ((cp.stdout or "") + ("\n" + cp.stderr if cp.stderr else "")).replace("\x00", "")
            last_out = raw
            if cp.returncode == 0 and raw.strip():
                for ln in raw.splitlines():
                    s = ln.strip()
                    if not s:
                        continue
                    hm = HOT_STATUS_RE.match(s)
                    if hm:
                        if int(hm.group(1)) != 0:
                            last_rc = int(hm.group(1))
                            break
                        val = hm.group(2).strip()
                        if val:
                            return 0, f"  [after] {sysctl_name}: {val}\n"
                    elif "fw=" in s and "dma_live=" in s:
                        return 0, f"  [after] {sysctl_name}: {s}\n"
        except subprocess.TimeoutExpired as exc:
            last_rc = 124
            last_out = f"COM7 timeout after {timeout_s}s: {exc}"
    return last_rc, last_out


def run_com7_readonly_cmd(
    cmd: str,
    retries: int = 2,
    timeout_s: int = 60,
    *,
    port: Optional[str] = None,
    hot_py: Optional[str] = None,
) -> Tuple[int, str]:
    hp = find_hot_py(hot_py)
    if hp is None:
        return 127, "hot.py not found (pass --hot-py PATH or set HOT_PY env var)"
    try:
        clean_port = _validate_com7_port(port)
    except ValueError as exc:
        return 2, str(exc)

    py = sys.executable or shutil.which("python3") or shutil.which("python") or "python3"
    wrapped = f"export PATH={DEVICE_SAFE_PATH}; {cmd}"
    argv: List[str] = [py, str(hp)]
    if clean_port:
        argv.extend(["--port", clean_port])
    argv.extend(["run", "/bin/sh", "-c", wrapped])

    last_rc = 1
    last_out = ""
    for _ in range(max(1, min(3, retries))):
        try:
            cp = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                encoding="utf-8",
                errors="replace",
            )
            last_rc = cp.returncode
            last_out = ((cp.stdout or "") + ("\n" + cp.stderr if cp.stderr else "")).replace("\x00", "")
            if cp.returncode == 0 and last_out.strip():
                return 0, last_out
        except subprocess.TimeoutExpired as exc:
            last_rc = 124
            last_out = f"COM7 timeout after {timeout_s}s: {exc}"
    return last_rc, last_out


def write_lf(path: str, content: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(content.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8"))


def run_offline_fixtures(choice: str) -> Tuple[int, Dict[str, Any]]:
    names = list(FIXTURES.keys()) if choice == "all" else [choice]
    runs: List[Dict[str, Any]] = []
    all_ok = True
    for name in names:
        fx = FIXTURES[name]
        parsed = parse_run_log(fx["log"])
        ev = evaluate_parsed(
            parsed,
            name=name,
            require_vt=bool(fx.get("require_vt", False)),
            require_hdr=bool(fx.get("require_hdr", False)),
            require_p010_4k=bool(fx.get("require_p010_4k", False)),
            require_reclaim=bool(fx.get("require_reclaim", False)),
        )
        expect_pass = bool(fx["expect_pass"])
        matched = (ev["passed"] == expect_pass)
        if not expect_pass and "expect_reason_sub" in fx:
            sub = fx["expect_reason_sub"]
            if not any(sub in r for r in ev["failure_reasons"]):
                matched = False
                ev["failure_reasons"].append(f"expected fault check '{sub}' not triggered")
        ev["fixture_expect_pass"] = expect_pass
        ev["fixture_matched"] = matched
        if not matched:
            all_ok = False
        runs.append(ev)

    report = {
        "schema_version": SCHEMA_VERSION,
        "mode": f"offline-fixture:{choice}",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict": "PASS" if all_ok else "FAIL",
        "passed": all_ok,
        "fixtures_total": len(runs),
        "fixtures_matched": sum(1 for r in runs if r["fixture_matched"]),
        "runs": runs,
    }
    return (0 if all_ok else 1), report


def parse_series_stdin(raw: str) -> List[Tuple[str, str]]:
    stripped = raw.strip()
    if not stripped:
        return []
    # Support NDJSON lines with {"name": "...", "log": "..."} OR --- RUN <name> --- blocks
    if stripped.startswith("{"):
        out: List[Tuple[str, str]] = []
        for idx, line in enumerate(stripped.splitlines(), 1):
            s = line.strip()
            if not s:
                continue
            obj = json.loads(s)
            out.append((str(obj.get("name", f"run-{idx}")), str(obj.get("log", ""))))
        return out
    blocks = re.split(r"(?m)^---\s*RUN\s+([^\r\n]+?)\s*---\s*$", raw)
    if len(blocks) >= 3:
        out = []
        for i in range(1, len(blocks) - 1, 2):
            out.append((blocks[i].strip(), blocks[i + 1]))
        return out
    return [("stdin-run-1", raw)]


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="NX789J Iris VPU v3.5 read-only E2E verifier")
    src = ap.add_mutually_exclusive_group()
    src.add_argument(
        "--offline-fixture",
        choices=["all"] + list(FIXTURES.keys()),
        help="Run built-in positive & negative fault fixtures offline",
    )
    src.add_argument("--stdin", action="store_true", help="Read single iris_dec_test/sysctl log from stdin")
    src.add_argument("--from-file", metavar="PATH", help="Read iris_dec_test/sysctl log from file")
    src.add_argument("--series-stdin", action="store_true", help="Read multi-run series (NDJSON or --- RUN ---) from stdin")
    src.add_argument("--live", action="store_true", help="Collect read-only Iris telemetry from live device via COM7")
    ap.add_argument(
        "--com7",
        nargs="?",
        const="AUTO",
        default=None,
        metavar="PORT",
        help="Use COM7 hot.py transport (optional PORT, e.g. --com7 COM7; auto-detects if omitted)",
    )
    ap.add_argument(
        "--hot-py",
        metavar="PATH",
        help="Explicit path to scripts/host/hot.py (defaults to repo scripts/host/hot.py or HOT_PY env)",
    )
    ap.add_argument("--com7-retries", type=int, default=2, choices=[1, 2, 3], help="COM7 read-only retries (1..3)")
    ap.add_argument("--run-selftest", action="store_true",
                    help="With --live, also execute read-only /redwood/bin/iris_dec_test on device")
    ap.add_argument("--com6-log", metavar="PATH", help="Optional COM6 kernel serial log to scan for Iris faults")
    ap.add_argument("--require-vt", action="store_true", help="Require [vt ...] codec results")
    ap.add_argument("--require-hdr", action="store_true", help="Require HDR10/HLG P010 coverage")
    ap.add_argument("--require-p010-4k", action="store_true", help="Require 4K 10-bit P010 HDR10/HLG coverage")
    ap.add_argument("--require-reclaim", action="store_true", help="Require abnormal-exit reclaim check")
    ap.add_argument("--require-stats", action="store_true", help="Require hw.nx789j_iris_stats zero-fault telemetry")
    ap.add_argument("--json", nargs="?", const="-", metavar="PATH", help="Emit JSON summary to stdout or PATH")
    ap.add_argument("--report-md", metavar="PATH", help="Write pure-LF Markdown report")
    ap.add_argument("--report-html", metavar="PATH", help="Write static pure-LF HTML report (no JS/external URLs)")
    ap.add_argument("--fail-on-regression", action="store_true", help="Exit non-zero on any failed check")
    args = ap.parse_args(argv)

    com6_text = ""
    if args.com6_log:
        com6_text = Path(args.com6_log).read_text(encoding="utf-8", errors="replace")

    exit_code = 0
    report: Dict[str, Any]

    if args.offline_fixture:
        exit_code, report = run_offline_fixtures(args.offline_fixture)
    elif args.series_stdin:
        raw = sys.stdin.read()
        items = parse_series_stdin(raw)
        runs = []
        for rname, rlog in items:
            parsed = parse_run_log(rlog, com6_text=com6_text)
            runs.append(
                evaluate_parsed(
                    parsed,
                    name=rname,
                    require_vt=args.require_vt,
                    require_hdr=args.require_hdr,
                    require_p010_4k=args.require_p010_4k,
                    require_reclaim=args.require_reclaim,
                    require_stats=args.require_stats,
                )
            )
        all_ok = bool(runs) and all(r["passed"] for r in runs)
        report = {
            "schema_version": SCHEMA_VERSION,
            "mode": "series-stdin",
            "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "verdict": "PASS" if all_ok else "FAIL",
            "passed": all_ok,
            "runs": runs,
        }
        exit_code = 0 if all_ok else 1
    elif args.live or args.com7 is not None:
        port_arg = None if args.com7 in (None, "", "AUTO") else args.com7
        if args.run_selftest:
            cmd = "/redwood/bin/iris_dec_test --p010-4k" if args.require_p010_4k else "/redwood/bin/iris_dec_test"
            rc, out = run_com7_readonly_cmd(
                cmd,
                retries=args.com7_retries,
                timeout_s=120 if args.require_p010_4k else 90,
                port=port_arg,
                hot_py=args.hot_py,
            )
        else:
            rc, out = run_com7_readonly_sysctl(
                "hw.nx789j_iris_diag",
                retries=args.com7_retries,
                port=port_arg,
                hot_py=args.hot_py,
            )
            if rc == 0 and args.require_stats:
                rc_s, out_s = run_com7_readonly_sysctl(
                    "hw.nx789j_iris_stats",
                    retries=args.com7_retries,
                    port=port_arg,
                    hot_py=args.hot_py,
                )
                if rc_s == 0:
                    out = out + out_s
                else:
                    rc = rc_s
        parsed = parse_run_log(out, com6_text=com6_text)
        ev = evaluate_parsed(
            parsed,
            name="live-com7",
            require_vt=args.require_vt or args.run_selftest,
            require_hdr=args.require_hdr or args.run_selftest,
            require_p010_4k=args.require_p010_4k,
            require_reclaim=args.require_reclaim or (args.run_selftest and not args.require_p010_4k),
            require_stats=args.require_stats,
            allow_idle_only=not args.run_selftest,
        )
        if rc != 0:
            ev["passed"] = False
            ev["verdict"] = "FAIL"
            ev["failure_reasons"].append(f"com7_transport_rc={rc}")
        report = {
            "schema_version": SCHEMA_VERSION,
            "mode": "live-com7",
            "timestamp_utc": ev["timestamp_utc"],
            "verdict": ev["verdict"],
            "passed": ev["passed"],
            "runs": [ev],
        }
        exit_code = 0 if ev["passed"] else 1
    else:
        if args.from_file:
            raw = Path(args.from_file).read_text(encoding="utf-8", errors="replace")
            rname = Path(args.from_file).name
        elif args.stdin:
            raw = sys.stdin.read()
            rname = "stdin"
        else:
            ap.print_help(sys.stderr)
            return 2
        parsed = parse_run_log(raw, com6_text=com6_text)
        ev = evaluate_parsed(
            parsed,
            name=rname,
            require_vt=args.require_vt,
            require_hdr=args.require_hdr,
            require_p010_4k=args.require_p010_4k,
            require_reclaim=args.require_reclaim,
            require_stats=args.require_stats,
            allow_idle_only=not (args.require_vt or args.require_hdr or args.require_p010_4k or args.require_reclaim),
        )
        report = {
            "schema_version": SCHEMA_VERSION,
            "mode": "from-file" if args.from_file else "stdin",
            "timestamp_utc": ev["timestamp_utc"],
            "verdict": ev["verdict"],
            "passed": ev["passed"],
            "runs": [ev],
        }
        exit_code = 0 if ev["passed"] else 1

    if args.report_md:
        write_lf(args.report_md, render_markdown(report))
    if args.report_html:
        write_lf(args.report_html, render_html(report))

    if args.json == "-":
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=True) + "\n")
    elif args.json:
        write_lf(args.json, json.dumps(report, indent=2, ensure_ascii=True) + "\n")
    else:
        runs = report.get("runs", [])
        for r in runs:
            tag = "OK" if r.get("fixture_matched", r["passed"]) else "ERR"
            extra = ""
            if "fixture_expect_pass" in r:
                extra = f" expect={'PASS' if r['fixture_expect_pass'] else 'FAIL'}"
            print(
                f"[{tag}] {r['name']}: verdict={r['verdict']} ({r['checks_passed']}/{r['checks_total']}){extra}"
            )
            if not r.get("fixture_matched", r["passed"]) and r.get("failure_reasons"):
                for reason in r["failure_reasons"]:
                    print(f"      - {reason}")
        print(f"SUMMARY [{SCHEMA_VERSION}] verdict={report['verdict']}")

    if args.fail_on_regression and exit_code != 0:
        return exit_code
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
