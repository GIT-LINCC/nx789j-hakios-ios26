#!/usr/bin/env python3
"""NX789J Readonly Camera Video / HDR10-HLG / Slo-Mo / ARKit / Magnifier Live Verifier.

Strictly read-only (zero device/flash/LUN5/PMIC writes, zero external CDN/JS/URLs).
Auto-discovered by scripts/cam_eval/fleet_dashboard.py for:
  - --offline-fixture all        (nx789j.cam_video_arkit.verify.v1)
  - --offline-fixture series-all (nx789j.cam_video_arkit.series.v1)
  - --offline-fixture serial-all (nx789j.cam_video_arkit.serial.v1)
  - --offline-fixture diff-all   (nx789j.cam_video_arkit.diff.v1)
  - --offline-fixture bundle-all (nx789j.cam_video_arkit.bundle_verify.v1)
  - --offline-fixture trend-all  (nx789j.cam_video_arkit.trend.v1)
  - --compare BASE_JSON CAND_JSON [--json] (exit 0 clean/improved, exit 2 on regression)
  - --trend [LABEL=]WAVE_JSON_OR_BUNDLE [...] / --trend-dir DIR [--trend-csv/--csv-out PATH] [--json]
  - --com7 PORT [--com7-retries 0..3] [--com7-series N --interval-ms MS] [--hot-py PATH] [--timeout SEC] --json
  - --export-bundle DIR [--wave-name NAME] / --verify-bundle DIR [--require-pass] --json
  - --serial-log FILE [--json]
  - --report-html PATH / --report-md PATH (zero-CDN inline SVG, html.escape XSS-safe, pure LF)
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

VERIFY_SCHEMA = "nx789j.cam_video_arkit.verify.v1"
SERIES_SCHEMA = "nx789j.cam_video_arkit.series.v1"
SERIAL_SCHEMA = "nx789j.cam_video_arkit.serial.v1"
DIFF_SCHEMA = "nx789j.cam_video_arkit.diff.v1"
BUNDLE_SCHEMA = "nx789j.cam_video_arkit.bundle.v1"
BUNDLE_VERIFY_SCHEMA = "nx789j.cam_video_arkit.bundle_verify.v1"
TREND_SCHEMA = "nx789j.cam_video_arkit.trend.v1"

COM7_RETRIES_MAX = 3
COM7_RETRY_DELAY_MS_MAX = 5000
TRANSIENT_COM7_RE = re.compile(
    r"busy|access is denied|permissionerror|serialexception|resource temporarily unavailable|"
    r"timed?\s*out|hotr|crc|short read|device not configured|broken pipe|cannot open|"
    r"could not open port|port is already open|in use|i/o error|eagain|ebusy",
    re.I,
)
BUNDLE_CORE_FILES = (
    "cam_video_arkit_verdict.json",
    "cam_video_arkit_report.md",
    "cam_video_arkit_report.html",
    "bundle_manifest.json",
    "SHA256SUMS.txt",
)

EXPECTED_VOLATILE_STAMP = "v58-w10-arkit-overcost-v1"
ARKIT_REQUIRED_FORMATS = ("1920x1440-Binned", "1080p60-Binned", "720p60-Binned")

ALLOWED_READONLY_CMDS = frozenset({
    "cat /private/var/tmp/redwood_cam_volatile.stamp",
    "tail -n 400 /tmp/cameracaptured.log",
    "sysctl -n hw.nx789j_cam_stats",
    "pgrep -x cameracaptured",
})

FORBIDDEN_WRITE_PATTERNS = (
    re.compile(r"(?:^|\s)sysctl\s+-w\b", re.I),
    re.compile(r"[<>|;&`$]"),
    re.compile(r"\b(rm|mv|cp|dd|chmod|chown|kill|killall|reboot|halt|shutdown|mount|umount|nvram|rwtouch|flash|fastboot)\b", re.I),
    re.compile(r"/dev/block/sdf|\blun\s*5\b|\bboot_b\b|\bvendor_boot_b\b|\b0x1ee\b|\bs7i\b", re.I),
)

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
PII_RE = re.compile(r"\b(?:IMSI|ICCID|IMEI)\s*[:=]\s*[0-9A-Fa-f]{10,}\b", re.I)

HFR_HDR_RE = re.compile(
    r"hfr-hdr:\s+prof=(?P<prof>[A-Z0-9_]+)\s+ctag=(?P<ctag>[A-Z0-9_]+)\s+"
    r"dim=(?P<w>\d+)x(?P<h>\d+)\s+target=(?P<target>\d+)fps\s+eff=(?P<eff>[0-9.]+)fps\s+"
    r"frames=(?P<frames>\d+)\s+drops=(?P<drops>\d+)\(burst=(?P<burst>\d+)\)\s+"
    r"late=(?P<late>\d+)\s+jitter_max=(?P<jmax>[0-9.]+)ms\s+jitter_ema=(?P<jema>[0-9.]+)ms\s+"
    r"pts_clamp=(?P<clamp>\d+)\s+pool_ref=(?P<pool_ref>\d+)\s+"
    r"hdr_f=(?P<hdr_f>\d+)\s+intr_f=(?P<intr_f>\d+)"
)

PXFER_STOP_RE = re.compile(
    r"pxfer-neon stop clean\s+\(cfg=(?P<cfg>-?\d+)\s+frames=(?P<frames>\d+)\s+"
    r"bgra=(?P<bgra>\d+)\s+nv12=(?P<nv12>\d+)\s+avg=(?P<avg>[0-9.]+)ms\s+"
    r"max=(?P<max>[0-9.]+)ms\s+pool_empty=(?P<pool_empty>\d+)"
    r"(?:\s+intr_remap=(?P<intr_remap>\d+)\s+p010_hdr=(?P<p010_hdr>\d+))?\)"
)

PACE_ZOOM_RE = re.compile(
    r"pace:.*?av_drift_max=(?P<drift>[0-9.]+)ms\s+av_resync=(?P<resync>\d+)"
    r"(?:.*?hdr_jitter_max=(?P<hj>[0-9.]+)ms\s+hdr_drops=(?P<hd>\d+))?"
    r"(?:.*?zoom_isz_blk=(?P<isz_blk>\d+)\s+zoom_nr_skip=(?P<nr_skip>\d+))?"
)

ARKIT_V53_RE = re.compile(
    r"arkit_v53:\s+1920x1440-Binned=(?P<f1440>[01])\s+"
    r"1080p60-Binned=(?P<f1080>[01])\s+720p60-Binned=(?P<f720>[01])\s+"
    r"non_arkit_mc_leaks=(?P<leaks>\d+)"
)

STAMP_RE = re.compile(r"(?:volatile_stamp\s*[:=]\s*|^(?!.*(?:stale|old)))([a-z0-9][a-z0-9._-]{6,48})$", re.M)
SMMU_SF_RE = re.compile(r"\bs3a_sf\s*=\s*(0x[0-9a-fA-F]+|\d+)")
OIS_RE = re.compile(r"DW9784 OIS mode\s*->\s*(MOVIE|STILL)")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text or "")


def assert_readonly_command(cmd: str) -> None:
    s = (cmd or "").strip()
    if not s:
        raise RuntimeError("Empty command rejected by readonly guard")
    for pat in FORBIDDEN_WRITE_PATTERNS:
        if pat.search(s):
            raise RuntimeError(f"Write/unsafe token rejected by readonly guard: {s!r}")
    if s not in ALLOWED_READONLY_CMDS:
        raise RuntimeError(f"Command not in strict readonly whitelist: {s!r}")


def assert_valid_port(port: str) -> None:
    if not re.fullmatch(r"(?:COM\d+|/dev/tty[A-Za-z0-9_.-]+|mock://[A-Za-z0-9_.-]+)", (port or "").strip()):
        raise RuntimeError(f"Invalid serial port rejected: {port!r}")


def parse_snapshot_text(raw_text: str) -> Dict[str, Any]:
    text = strip_ansi(raw_text)
    hfr_recs: List[Dict[str, Any]] = []
    for m in HFR_HDR_RE.finditer(text):
        hfr_recs.append({
            "prof": m.group("prof"),
            "ctag": m.group("ctag"),
            "width": int(m.group("w")),
            "height": int(m.group("h")),
            "target_fps": int(m.group("target")),
            "eff_fps": float(m.group("eff")),
            "frames": int(m.group("frames")),
            "drops": int(m.group("drops")),
            "burst": int(m.group("burst")),
            "late": int(m.group("late")),
            "jitter_max_ms": float(m.group("jmax")),
            "jitter_ema_ms": float(m.group("jema")),
            "pts_clamp": int(m.group("clamp")),
            "pool_ref": int(m.group("pool_ref")),
            "hdr_f": int(m.group("hdr_f")),
            "intr_f": int(m.group("intr_f")),
        })

    pxfer_recs: List[Dict[str, Any]] = []
    for m in PXFER_STOP_RE.finditer(text):
        pxfer_recs.append({
            "cfg": int(m.group("cfg")),
            "frames": int(m.group("frames")),
            "bgra": int(m.group("bgra")),
            "nv12": int(m.group("nv12")),
            "avg_ms": float(m.group("avg")),
            "max_ms": float(m.group("max")),
            "pool_empty": int(m.group("pool_empty")),
            "intr_remap": int(m.group("intr_remap")) if m.group("intr_remap") is not None else 0,
            "p010_hdr": int(m.group("p010_hdr")) if m.group("p010_hdr") is not None else 0,
        })

    pace_recs: List[Dict[str, Any]] = []
    for m in PACE_ZOOM_RE.finditer(text):
        pace_recs.append({
            "av_drift_max_ms": float(m.group("drift")),
            "av_resync": int(m.group("resync")),
            "hdr_jitter_max_ms": float(m.group("hj")) if m.group("hj") is not None else 0.0,
            "hdr_drops": int(m.group("hd")) if m.group("hd") is not None else 0,
            "zoom_isz_blk": int(m.group("isz_blk")) if m.group("isz_blk") is not None else 0,
            "zoom_nr_skip": int(m.group("nr_skip")) if m.group("nr_skip") is not None else 0,
        })

    arkit_v53: Optional[Dict[str, int]] = None
    mv53 = ARKIT_V53_RE.search(text)
    if mv53:
        arkit_v53 = {
            "1920x1440-Binned": int(mv53.group("f1440")),
            "1080p60-Binned": int(mv53.group("f1080")),
            "720p60-Binned": int(mv53.group("f720")),
            "non_arkit_mc_leaks": int(mv53.group("leaks")),
        }

    stamp_val = ""
    ms = re.search(r"volatile_stamp\s*[:=]\s*([^\s]+)", text)
    if ms:
        stamp_val = ms.group(1).strip()
    elif EXPECTED_VOLATILE_STAMP in text:
        stamp_val = EXPECTED_VOLATILE_STAMP
    else:
        for ln in text.splitlines():
            ls = ln.strip()
            if re.fullmatch(r"(?:t\d+|v\d+)-[a-z0-9-]+", ls):
                stamp_val = ls
                break

    smmu_faults = 0
    for mf in SMMU_SF_RE.finditer(text):
        val = int(mf.group(1), 0)
        if val != 0:
            smmu_faults += 1
    if re.search(r"SMMU\s+fault|context\s+fault\s+fsr\s*=\s*0x[1-9a-fA-F]", text, re.I):
        smmu_faults += 1

    fsbp_12780 = len(re.findall(r"fsbp_Autofocus.*-12780|unexpected pixel format.*-12780", text))
    overcost_11872 = len(
        re.findall(r"overcost\s+error|AVFoundationErrorDomain\s+Code=-11872|\bCode=-11872\b", text, re.I)
    )
    isp_chars_aligned = bool(
        re.search(r"aligned CMCapture ISP hw characteristics\s*\(plat=\d+.*exclaves=0\)", text)
    )
    crashes = len(re.findall(r"NSInternalInconsistencyException|0x8BADF00D|\bSIGTRAP\b|\bSIGSEGV\b|kernel\s+panic", text))
    hw_faults = len(re.findall(r"ICP\s+timeout|VFE\s+overflow|DW9784\s+I2C\s+NACK", text, re.I))
    lun5_write = bool(
        re.search(r"\blun\s*5\b.*\b(write|written|modified|corrupt)", text, re.I)
        and not re.search(r"lun5_touched\s*=\s*(?:0|false)|zero\s+lun\s*5", text, re.I)
    )
    pii_hits = len(PII_RE.findall(text))
    ois_modes = OIS_RE.findall(text)
    hdr_preserved = bool(re.search(r"preserved 10-bit HDR10/HLG", text))

    return {
        "hfr_hdr": hfr_recs,
        "pxfer": pxfer_recs,
        "pace": pace_recs,
        "arkit_v53": arkit_v53,
        "volatile_stamp": stamp_val,
        "smmu_faults": smmu_faults,
        "fsbp_12780": fsbp_12780,
        "overcost_11872": overcost_11872,
        "isp_chars_aligned": isp_chars_aligned,
        "crashes": crashes,
        "hw_faults": hw_faults,
        "lun5_write": lun5_write,
        "pii_hits": pii_hits,
        "ois_modes": ois_modes,
        "hdr_preserved": hdr_preserved,
    }


def verify_snapshot(raw_text: str, profile: str = "any") -> Dict[str, Any]:
    parsed = parse_snapshot_text(raw_text)
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    # Hard redlines across every profile
    check("zero_pii", parsed["pii_hits"] == 0, f"pii_hits={parsed['pii_hits']}")
    check("zero_lun5_write", not parsed["lun5_write"], f"lun5_write={parsed['lun5_write']}")
    check("zero_smmu_fault", parsed["smmu_faults"] == 0, f"smmu_faults={parsed['smmu_faults']}")
    check("zero_fsbp_autofocus_12780", parsed["fsbp_12780"] == 0, f"hits={parsed['fsbp_12780']}")
    check("zero_arkit_overcost_11872", parsed["overcost_11872"] == 0, f"hits={parsed['overcost_11872']}")
    check("zero_crashes_or_hangs", parsed["crashes"] == 0, f"crashes={parsed['crashes']}")
    check("zero_icp_vfe_ois_hw_fault", parsed["hw_faults"] == 0, f"hw_faults={parsed['hw_faults']}")

    if parsed["volatile_stamp"]:
        check(
            "volatile_cache_stamp_w10",
            parsed["volatile_stamp"] == EXPECTED_VOLATILE_STAMP,
            f"stamp={parsed['volatile_stamp']!r} expected={EXPECTED_VOLATILE_STAMP!r}",
        )
    elif profile == "arkit-measure":
        check("volatile_cache_stamp_w10", False, f"missing {EXPECTED_VOLATILE_STAMP} stamp")

    if parsed["arkit_v53"] is not None:
        v53 = parsed["arkit_v53"]
        all_3 = all(v53.get(k) == 1 for k in ARKIT_REQUIRED_FORMATS)
        check("arkit_v53_3_binned_formats", all_3, f"v53={v53}")
        check("arkit_v53_zero_multicam_leaks", v53.get("non_arkit_mc_leaks", 1) == 0, f"leaks={v53.get('non_arkit_mc_leaks')}")

    for p in parsed["pxfer"]:
        check("pxfer_zero_pool_empty", p["pool_empty"] == 0, f"pool_empty={p['pool_empty']}")

    hfr = parsed["hfr_hdr"]
    if profile in ("4k60-hlg", "4k60-pq", "slomo-120", "slomo-240", "arkit-measure"):
        check("has_hfr_hdr_telemetry", len(hfr) > 0, f"count={len(hfr)}")
        if hfr:
            r = hfr[-1]
            check("zero_pool_refusals", r["pool_ref"] == 0, f"pool_ref={r['pool_ref']}")
            if profile == "4k60-hlg":
                check("prof_4k60_hlg", r["prof"] == "4K60_HLG", f"prof={r['prof']}")
                check("ctag_bt2020_hlg", r["ctag"] == "BT2020_HLG", f"ctag={r['ctag']}")
                check("dim_4k", r["width"] >= 3840 and r["height"] >= 2160, f"{r['width']}x{r['height']}")
                check("eff_fps_4k60", r["eff_fps"] >= 55.0, f"eff={r['eff_fps']}")
                check("hdr_all_frames_tagged", r["hdr_f"] == r["frames"] and r["frames"] > 0, f"hdr_f={r['hdr_f']}/{r['frames']}")
                check("zero_drops", r["drops"] == 0, f"drops={r['drops']}")
                check("jitter_within_6ms", r["jitter_max_ms"] <= 6.0, f"jitter_max={r['jitter_max_ms']}ms")
            elif profile == "4k60-pq":
                check("prof_4k60_pq", r["prof"] == "4K60_PQ", f"prof={r['prof']}")
                check("ctag_bt2020_pq", r["ctag"] == "BT2020_PQ", f"ctag={r['ctag']}")
                check("dim_4k", r["width"] >= 3840 and r["height"] >= 2160, f"{r['width']}x{r['height']}")
                check("eff_fps_4k60", r["eff_fps"] >= 55.0, f"eff={r['eff_fps']}")
                check("hdr_all_frames_tagged", r["hdr_f"] == r["frames"] and r["frames"] > 0, f"hdr_f={r['hdr_f']}/{r['frames']}")
                check("zero_drops", r["drops"] == 0, f"drops={r['drops']}")
            elif profile == "slomo-120":
                check("prof_slomo_120", r["prof"] == "SLOMO_120", f"prof={r['prof']}")
                check("eff_fps_120", r["eff_fps"] >= 110.0, f"eff={r['eff_fps']}")
                dp = 100.0 * r["drops"] / max(1, r["frames"] + r["drops"])
                check("slomo_120_drop_budget", dp < 1.0 and r["burst"] <= 1, f"drops={r['drops']} ({dp:.2f}%), burst={r['burst']}")
                check("slomo_120_jitter", r["jitter_max_ms"] <= 4.0, f"jitter_max={r['jitter_max_ms']}ms")
            elif profile == "slomo-240":
                check("prof_slomo_240", r["prof"] == "SLOMO_240", f"prof={r['prof']}")
                check("eff_fps_240", r["eff_fps"] >= 220.0, f"eff={r['eff_fps']}")
                dp = 100.0 * r["drops"] / max(1, r["frames"] + r["drops"])
                check("slomo_240_drop_budget", dp < 1.0 and r["burst"] <= 1, f"drops={r['drops']} ({dp:.2f}%), burst={r['burst']}")
                check("slomo_240_jitter", r["jitter_max_ms"] <= 2.5, f"jitter_max={r['jitter_max_ms']}ms")
            elif profile == "arkit-measure":
                check("prof_arkit_4x3_60", r["prof"] == "ARKIT_4X3_60", f"prof={r['prof']}")
                check("dim_1920x1440", r["width"] == 1920 and r["height"] == 1440, f"{r['width']}x{r['height']}")
                check("eff_fps_arkit_60", r["eff_fps"] >= 55.0, f"eff={r['eff_fps']}")
                check("intrinsics_all_frames", r["intr_f"] == r["frames"] and r["frames"] > 0, f"intr_f={r['intr_f']}/{r['frames']}")
                check("zero_drops", r["drops"] == 0, f"drops={r['drops']}")
    elif profile == "magnifier":
        has_zoom_guard = bool(parsed["pace"]) and any(
            p["zoom_isz_blk"] >= 0 and p["zoom_nr_skip"] >= 0 for p in parsed["pace"]
        ) and ("zoom_isz_blk=" in raw_text and "zoom_nr_skip=" in raw_text)
        check("magnifier_zoom_guard_present", has_zoom_guard, "zoom_isz_blk/zoom_nr_skip telemetry")
        if hfr:
            r = hfr[-1]
            check("magnifier_fps_healthy", r["eff_fps"] >= 28.0, f"eff={r['eff_fps']}")
            check("magnifier_zero_pool_ref", r["pool_ref"] == 0, f"pool_ref={r['pool_ref']}")
    elif profile == "any":
        if hfr:
            r = hfr[-1]
            check("any_zero_pool_ref", r["pool_ref"] == 0, f"pool_ref={r['pool_ref']}")
            check("any_frames_positive", r["frames"] > 0, f"frames={r['frames']}")
        for pc in parsed["pace"]:
            check("any_av_drift_bounded", pc["av_drift_max_ms"] <= 5.0, f"av_drift_max={pc['av_drift_max_ms']}ms")

    return {
        "schema": VERIFY_SCHEMA,
        "readonly": True,
        "mode": "single",
        "profile": profile,
        "verdict": "PASS" if not failures else "FAIL",
        "checks_passed": sum(1 for c in checks if c["ok"]),
        "checks_failed": sum(1 for c in checks if not c["ok"]),
        "checks": checks,
        "failures": failures,
        "warnings": [],
        "lun5_touched": bool(parsed["lun5_write"]),
        "zero_pii_ok": parsed["pii_hits"] == 0,
        "parsed": parsed,
    }


def parse_series_samples(raw_text: str) -> List[str]:
    txt = strip_ansi(raw_text).strip()
    if not txt:
        return []
    if txt.startswith("["):
        arr = json.loads(txt)
        if isinstance(arr, list):
            out = []
            for item in arr:
                if isinstance(item, str):
                    out.append(item)
                elif isinstance(item, dict) and "text" in item:
                    out.append(str(item["text"]))
                else:
                    out.append(json.dumps(item))
            return out
    if re.search(r"^(?:---|===)\s*SAMPLE\s*(?:---|===)$", txt, re.M):
        parts = re.split(r"^(?:---|===)\s*SAMPLE\s*(?:---|===)$", txt, flags=re.M)
        return [p.strip() for p in parts if p.strip()]
    lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
    if lines and all(ln.startswith("{") and ln.endswith("}") for ln in lines):
        out = []
        for ln in lines:
            obj = json.loads(ln)
            out.append(str(obj.get("text", ln)) if isinstance(obj, dict) else ln)
        return out
    return [ln for ln in lines if "hfr-hdr:" in ln or "pace:" in ln]


def verify_series(samples: Sequence[str], profile: str = "any") -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    timeline: List[Dict[str, Any]] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    check("series_min_samples", len(samples) >= 2, f"samples={len(samples)}")
    prev_hfr: Optional[Dict[str, Any]] = None
    any_lun5 = False
    any_pii = False

    for idx, stxt in enumerate(samples):
        sv = verify_snapshot(stxt, profile=profile)
        if sv["lun5_touched"]:
            any_lun5 = True
        if not sv["zero_pii_ok"]:
            any_pii = True
        check(f"sample_{idx}_clean", sv["verdict"] == "PASS", f"verdict={sv['verdict']} fails={sv['failures'][:2]}")
        hlist = sv["parsed"]["hfr_hdr"]
        if not hlist:
            continue
        cur = hlist[-1]
        timeline.append({
            "idx": idx,
            "prof": cur["prof"],
            "ctag": cur["ctag"],
            "eff_fps": cur["eff_fps"],
            "frames": cur["frames"],
            "drops": cur["drops"],
            "jitter_max_ms": cur["jitter_max_ms"],
            "hdr_f": cur["hdr_f"],
            "intr_f": cur["intr_f"],
        })
        if prev_hfr is not None:
            df = cur["frames"] - prev_hfr["frames"]
            dd = cur["drops"] - prev_hfr["drops"]
            dpr = cur["pool_ref"] - prev_hfr["pool_ref"]
            check(f"sample_{idx}_frames_advancing", df > 0, f"delta_frames={df} ({prev_hfr['frames']}->{cur['frames']})")
            check(f"sample_{idx}_zero_drop_growth", dd <= 0, f"delta_drops={dd}")
            check(f"sample_{idx}_zero_pool_ref_growth", dpr <= 0, f"delta_pool_ref={dpr}")
            if profile in ("4k60-hlg", "4k60-pq"):
                dh = cur["hdr_f"] - prev_hfr["hdr_f"]
                check(f"sample_{idx}_hdr_tags_continuous", dh == df and df > 0, f"delta_hdr_f={dh} delta_frames={df}")
            if profile == "arkit-measure":
                di = cur["intr_f"] - prev_hfr["intr_f"]
                check(f"sample_{idx}_intrinsics_continuous", di == df and df > 0, f"delta_intr_f={di} delta_frames={df}")
        prev_hfr = cur

    check("series_has_timeline", len(timeline) >= 2, f"timeline={len(timeline)}")
    return {
        "schema": SERIES_SCHEMA,
        "readonly": True,
        "mode": "series",
        "profile": profile,
        "sample_count": len(samples),
        "verdict": "PASS" if not failures else "FAIL",
        "checks_passed": sum(1 for c in checks if c["ok"]),
        "checks_failed": sum(1 for c in checks if not c["ok"]),
        "checks": checks,
        "failures": failures,
        "warnings": [],
        "lun5_touched": any_lun5,
        "zero_pii_ok": not any_pii,
        "timeline": timeline,
    }


def verify_serial_log(raw_text: str) -> Dict[str, Any]:
    text = strip_ansi(raw_text)
    parsed = parse_snapshot_text(text)
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    cam_ready = bool(re.search(r"hakios_dada_camera.*ready|/dev/redwood-camera|redwood_camera_device_create", text))
    check("camera_subsystem_present", cam_ready, f"cam_ready={cam_ready}")
    check("zero_pii", parsed["pii_hits"] == 0, f"pii_hits={parsed['pii_hits']}")
    check("zero_lun5_write", not parsed["lun5_write"], f"lun5_write={parsed['lun5_write']}")
    check("zero_smmu_fault", parsed["smmu_faults"] == 0, f"smmu_faults={parsed['smmu_faults']}")
    check("zero_fsbp_autofocus_12780", parsed["fsbp_12780"] == 0, f"hits={parsed['fsbp_12780']}")
    check("zero_arkit_overcost_11872", parsed["overcost_11872"] == 0, f"hits={parsed['overcost_11872']}")
    check("zero_crashes_or_panic", parsed["crashes"] == 0, f"crashes={parsed['crashes']}")
    check("zero_icp_vfe_ois_hw_fault", parsed["hw_faults"] == 0, f"hw_faults={parsed['hw_faults']}")
    if parsed["volatile_stamp"]:
        check(
            "volatile_stamp_current",
            parsed["volatile_stamp"] == EXPECTED_VOLATILE_STAMP,
            f"stamp={parsed['volatile_stamp']!r}",
        )
    if parsed["arkit_v53"] is not None:
        v53 = parsed["arkit_v53"]
        check("arkit_v53_clean", all(v53.get(k) == 1 for k in ARKIT_REQUIRED_FORMATS) and v53.get("non_arkit_mc_leaks", 1) == 0, f"v53={v53}")
    for p in parsed["pxfer"]:
        check("pxfer_zero_pool_empty", p["pool_empty"] == 0, f"pool_empty={p['pool_empty']}")
    for r in parsed["hfr_hdr"]:
        check("serial_hfr_zero_pool_ref", r["pool_ref"] == 0, f"prof={r['prof']} pool_ref={r['pool_ref']}")

    return {
        "schema": SERIAL_SCHEMA,
        "readonly": True,
        "mode": "serial-log",
        "verdict": "PASS" if not failures else "FAIL",
        "checks_passed": sum(1 for c in checks if c["ok"]),
        "checks_failed": sum(1 for c in checks if not c["ok"]),
        "checks": checks,
        "failures": failures,
        "warnings": [],
        "lun5_touched": bool(parsed["lun5_write"]),
        "zero_pii_ok": parsed["pii_hits"] == 0,
        "hfr_hdr_count": len(parsed["hfr_hdr"]),
        "pxfer_count": len(parsed["pxfer"]),
        "ois_modes": parsed["ois_modes"],
        "hdr_preserved": parsed["hdr_preserved"],
        "isp_chars_aligned": parsed["isp_chars_aligned"],
        "overcost_11872": parsed["overcost_11872"],
        "parsed": parsed,
    }


def _extract_comparable_metrics(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Extract normalized comparable telemetry from verify.v1 / series.v1 / serial.v1 payloads."""
    schema = str(obj.get("schema") or "")
    parsed = obj.get("parsed") if isinstance(obj.get("parsed"), dict) else {}
    hfr_list = parsed.get("hfr_hdr") if isinstance(parsed.get("hfr_hdr"), list) else []
    pxfer_list = parsed.get("pxfer") if isinstance(parsed.get("pxfer"), list) else []
    timeline = obj.get("timeline") if isinstance(obj.get("timeline"), list) else []

    eff_fps = 0.0
    jitter_max_ms = 0.0
    drops = 0
    pool_ref = 0
    hdr_f = 0
    intr_f = 0
    if hfr_list:
        last = hfr_list[-1]
        eff_fps = float(last.get("eff_fps") or 0.0)
        jitter_max_ms = float(last.get("jitter_max_ms") or 0.0)
        drops = int(last.get("drops") or 0)
        pool_ref = int(last.get("pool_ref") or 0)
        hdr_f = int(last.get("hdr_f") or 0)
        intr_f = int(last.get("intr_f") or 0)
    elif timeline:
        last = timeline[-1]
        eff_fps = float(last.get("eff_fps") or 0.0)
        jitter_max_ms = float(last.get("jitter_max_ms") or 0.0)
        drops = int(last.get("drops") or 0)
        hdr_f = int(last.get("hdr_f") or 0)
        intr_f = int(last.get("intr_f") or 0)

    pool_empty = sum(int(p.get("pool_empty") or 0) for p in pxfer_list if isinstance(p, dict))
    intr_remap = sum(int(p.get("intr_remap") or 0) for p in pxfer_list if isinstance(p, dict))
    v53 = parsed.get("arkit_v53") if isinstance(parsed.get("arkit_v53"), dict) else None
    arkit_formats_ok: Optional[bool] = None
    non_arkit_mc_leaks = 0
    if v53 is not None:
        arkit_formats_ok = all(v53.get(k) == 1 for k in ARKIT_REQUIRED_FORMATS)
        non_arkit_mc_leaks = int(v53.get("non_arkit_mc_leaks") or 0)

    stamp = str(parsed.get("volatile_stamp") or "")
    return {
        "schema": schema,
        "verdict": str(obj.get("verdict") or "FAIL").upper(),
        "readonly": obj.get("readonly"),
        "lun5_touched": bool(obj.get("lun5_touched", False)),
        "zero_pii_ok": obj.get("zero_pii_ok", True) is not False,
        "eff_fps": eff_fps,
        "jitter_max_ms": jitter_max_ms,
        "drops": drops,
        "pool_ref": pool_ref,
        "pool_empty": pool_empty,
        "hdr_f": hdr_f,
        "intr_f": intr_f,
        "intr_remap": intr_remap,
        "fsbp_12780": int(parsed.get("fsbp_12780") or 0),
        "overcost_11872": int(parsed.get("overcost_11872", obj.get("overcost_11872", 0)) or 0),
        "isp_chars_aligned": bool(parsed.get("isp_chars_aligned", obj.get("isp_chars_aligned", False))),
        "smmu_faults": int(parsed.get("smmu_faults") or 0),
        "crashes": int(parsed.get("crashes") or 0),
        "hw_faults": int(parsed.get("hw_faults") or 0),
        "arkit_formats_ok": arkit_formats_ok,
        "non_arkit_mc_leaks": non_arkit_mc_leaks,
        "volatile_stamp": stamp,
        "stamp_ok": (stamp == EXPECTED_VOLATILE_STAMP) if stamp else None,
        "checks_passed": int(obj.get("checks_passed") or 0),
        "checks_failed": int(obj.get("checks_failed") or 0),
    }


def compare_verdicts(base: Dict[str, Any], cand: Dict[str, Any]) -> Dict[str, Any]:
    """Cross-wave regression gate comparing baseline vs candidate verdict JSONs (exit 2 on regression)."""
    bm = _extract_comparable_metrics(base)
    cm = _extract_comparable_metrics(cand)
    checks: List[Dict[str, Any]] = []
    blocking: List[str] = []
    improvements: List[str] = []
    safety_breaches: List[str] = []

    def check(name: str, ok: bool, detail: str, reason: Optional[str] = None, is_safety: bool = False) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            msg = reason or f"{name}: {detail}"
            blocking.append(msg)
            if is_safety:
                safety_breaches.append(msg)

    allowed_schemas = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA}
    schema_ok = (bm["schema"] in allowed_schemas) and (cm["schema"] in allowed_schemas) and (bm["schema"] == cm["schema"])
    check(
        "schema_compatible",
        schema_ok,
        f"base={bm['schema']!r} cand={cm['schema']!r}",
        reason=f"SCHEMA_MISMATCH(base={bm['schema']},cand={cm['schema']})",
    )

    # Hard safety invariant checks on candidate
    check("cand_readonly", cm["readonly"] is not False, f"readonly={cm['readonly']}", reason="NON_READONLY_CANDIDATE", is_safety=True)
    check("cand_zero_lun5", not cm["lun5_touched"], f"lun5_touched={cm['lun5_touched']}", reason="LUN5_TOUCHED_BREACH", is_safety=True)
    check("cand_zero_pii", cm["zero_pii_ok"], f"zero_pii_ok={cm['zero_pii_ok']}", reason="PII_LEAK_BREACH", is_safety=True)

    # Verdict progression vs regression
    verdict_ok = not (bm["verdict"] == "PASS" and cm["verdict"] != "PASS")
    check(
        "verdict_no_regression",
        verdict_ok,
        f"{bm['verdict']}->{cm['verdict']}",
        reason=f"VERDICT_REGRESSION({bm['verdict']}->{cm['verdict']})",
    )
    if bm["verdict"] != "PASS" and cm["verdict"] == "PASS":
        improvements.append(f"verdict_recovered({bm['verdict']}->PASS)")

    # Hard error counters: overcost -11872, AF -12780, SMMU, crashes, HW faults, pool_empty, pool_ref
    check(
        "overcost_11872_no_regression",
        cm["overcost_11872"] == 0 and cm["overcost_11872"] <= bm["overcost_11872"],
        f"{bm['overcost_11872']}->{cm['overcost_11872']}",
        reason=f"ARKIT_OVERCOST_11872_REGRESSION({bm['overcost_11872']}->{cm['overcost_11872']})",
    )
    if bm["overcost_11872"] > 0 and cm["overcost_11872"] == 0:
        improvements.append(f"overcost_11872_eliminated({bm['overcost_11872']}->0)")

    check(
        "af_12780_no_regression",
        cm["fsbp_12780"] <= bm["fsbp_12780"] and cm["fsbp_12780"] == 0,
        f"{bm['fsbp_12780']}->{cm['fsbp_12780']}",
        reason=f"AF_12780_REGRESSION({bm['fsbp_12780']}->{cm['fsbp_12780']})",
    )
    if bm["fsbp_12780"] > 0 and cm["fsbp_12780"] == 0:
        improvements.append(f"af_12780_eliminated({bm['fsbp_12780']}->0)")

    check(
        "smmu_faults_zero",
        cm["smmu_faults"] == 0 and cm["smmu_faults"] <= bm["smmu_faults"],
        f"{bm['smmu_faults']}->{cm['smmu_faults']}",
        reason=f"SMMU_FAULT_REGRESSION({bm['smmu_faults']}->{cm['smmu_faults']})",
    )
    check(
        "crashes_zero",
        cm["crashes"] == 0 and cm["crashes"] <= bm["crashes"],
        f"{bm['crashes']}->{cm['crashes']}",
        reason=f"CRASH_REGRESSION({bm['crashes']}->{cm['crashes']})",
    )
    check(
        "hw_faults_zero",
        cm["hw_faults"] == 0 and cm["hw_faults"] <= bm["hw_faults"],
        f"{bm['hw_faults']}->{cm['hw_faults']}",
        reason=f"HW_FAULT_REGRESSION({bm['hw_faults']}->{cm['hw_faults']})",
    )
    check(
        "pxfer_pool_empty_no_regression",
        cm["pool_empty"] <= bm["pool_empty"],
        f"{bm['pool_empty']}->{cm['pool_empty']}",
        reason=f"PXFER_POOL_EMPTY_REGRESSION({bm['pool_empty']}->{cm['pool_empty']})",
    )
    if bm["pool_empty"] > cm["pool_empty"]:
        improvements.append(f"pool_empty_reduced({bm['pool_empty']}->{cm['pool_empty']})")

    check(
        "drops_no_regression",
        cm["drops"] <= bm["drops"],
        f"{bm['drops']}->{cm['drops']}",
        reason=f"HFR_DROPS_REGRESSION({bm['drops']}->{cm['drops']})",
    )
    if bm["drops"] > cm["drops"]:
        improvements.append(f"drops_reduced({bm['drops']}->{cm['drops']})")

    check(
        "pool_ref_no_regression",
        cm["pool_ref"] <= bm["pool_ref"],
        f"{bm['pool_ref']}->{cm['pool_ref']}",
        reason=f"POOL_REF_REGRESSION({bm['pool_ref']}->{cm['pool_ref']})",
    )

    # Effective FPS regression (>10% or >3.0 fps drop)
    fps_delta = round(cm["eff_fps"] - bm["eff_fps"], 3)
    if bm["eff_fps"] > 0.0:
        max_drop = max(3.0, bm["eff_fps"] * 0.10)
        fps_ok = (cm["eff_fps"] + max_drop) >= bm["eff_fps"]
        check(
            "eff_fps_no_regression",
            fps_ok,
            f"{bm['eff_fps']:.1f}->{cm['eff_fps']:.1f} (delta={fps_delta:+.1f}fps)",
            reason=f"FPS_REGRESSION({bm['eff_fps']:.1f}->{cm['eff_fps']:.1f})",
        )
        if fps_delta >= 2.0:
            improvements.append(f"eff_fps_gain({bm['eff_fps']:.1f}->{cm['eff_fps']:.1f})")

    # HDR attachment & ARKit 48B intrinsics continuity
    if bm["hdr_f"] > 0:
        check(
            "hdr_attachments_preserved",
            cm["hdr_f"] > 0,
            f"{bm['hdr_f']}->{cm['hdr_f']}",
            reason=f"HDR_ATTACHMENT_LOSS({bm['hdr_f']}->{cm['hdr_f']})",
        )
    if bm["intr_f"] > 0:
        check(
            "arkit_intrinsics_preserved",
            cm["intr_f"] > 0,
            f"{bm['intr_f']}->{cm['intr_f']}",
            reason=f"ARKIT_INTRINSICS_LOSS({bm['intr_f']}->{cm['intr_f']})",
        )
    if bm["intr_remap"] > 0:
        check(
            "pxfer_intrinsics_remap_preserved",
            cm["intr_remap"] > 0,
            f"{bm['intr_remap']}->{cm['intr_remap']}",
            reason=f"INTRINSICS_REMAP_LOSS({bm['intr_remap']}->{cm['intr_remap']})",
        )

    # V53 ARKit 3-format MultiCam isolation
    if bm["arkit_formats_ok"] is True and cm["arkit_formats_ok"] is False:
        check("arkit_v53_formats_preserved", False, "True->False", reason="ARKIT_V53_FORMAT_LOSS")
    check(
        "arkit_multicam_leaks_no_regression",
        cm["non_arkit_mc_leaks"] <= bm["non_arkit_mc_leaks"],
        f"{bm['non_arkit_mc_leaks']}->{cm['non_arkit_mc_leaks']}",
        reason=f"ARKIT_MULTICAM_LEAK_REGRESSION({bm['non_arkit_mc_leaks']}->{cm['non_arkit_mc_leaks']})",
    )

    # Volatile cache stamp freshness
    if bm["stamp_ok"] is True and cm["stamp_ok"] is False:
        check(
            "volatile_stamp_no_regression",
            False,
            f"{bm['volatile_stamp']!r}->{cm['volatile_stamp']!r}",
            reason=f"VOLATILE_STAMP_REGRESSION({bm['volatile_stamp']}->{cm['volatile_stamp']})",
        )
    elif bm["stamp_ok"] is False and cm["stamp_ok"] is True:
        improvements.append(f"volatile_stamp_updated({bm['volatile_stamp']}->{cm['volatile_stamp']})")

    if (not bm["isp_chars_aligned"]) and cm["isp_chars_aligned"]:
        improvements.append("isp_hw_chars_aligned(plat=4->V53)")

    overall_pass = len(blocking) == 0
    return {
        "schema": DIFF_SCHEMA,
        "readonly": True,
        "mode": "compare",
        "base_schema": bm["schema"],
        "cand_schema": cm["schema"],
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "overall_pass": overall_pass,
        "checks_passed": sum(1 for c in checks if c["ok"]),
        "checks_failed": sum(1 for c in checks if not c["ok"]),
        "checks": checks,
        "blocking_reasons": blocking,
        "failures": list(blocking),
        "improvements": improvements,
        "safety_breaches": safety_breaches,
        "deltas": {
            "eff_fps": fps_delta,
            "drops": cm["drops"] - bm["drops"],
            "pool_ref": cm["pool_ref"] - bm["pool_ref"],
            "pool_empty": cm["pool_empty"] - bm["pool_empty"],
            "fsbp_12780": cm["fsbp_12780"] - bm["fsbp_12780"],
            "overcost_11872": cm["overcost_11872"] - bm["overcost_11872"],
            "hdr_f": cm["hdr_f"] - bm["hdr_f"],
            "intr_f": cm["intr_f"] - bm["intr_f"],
        },
        "warnings": [],
        "lun5_touched": cm["lun5_touched"],
        "zero_pii_ok": cm["zero_pii_ok"],
    }


def compute_trend(wave_items: Sequence[Tuple[str, Dict[str, Any]]]) -> Dict[str, Any]:
    """Read-only multi-wave progression & regression trend engine (`nx789j.cam_video_arkit.trend.v1`)."""
    checks: List[Dict[str, Any]] = []
    blocking: List[str] = []
    improvements: List[str] = []
    safety_breaches: List[str] = []

    def check(name: str, ok: bool, detail: str, reason: Optional[str] = None, is_safety: bool = False) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            msg = reason or f"{name}: {detail}"
            blocking.append(msg)
            if is_safety:
                safety_breaches.append(msg)

    n = len(wave_items)
    check("trend_min_two_waves", n >= 2, f"waves={n}", reason=f"TREND_TOO_FEW_WAVES({n})")

    waves: List[Dict[str, Any]] = []
    for idx, (label, obj) in enumerate(wave_items):
        m = _extract_comparable_metrics(obj)
        waves.append({
            "index": idx,
            "wave": str(label),
            "schema": m["schema"],
            "verdict": m["verdict"],
            "readonly": m["readonly"],
            "eff_fps": m["eff_fps"],
            "jitter_max_ms": m["jitter_max_ms"],
            "drops": m["drops"],
            "pool_ref": m["pool_ref"],
            "pool_empty": m["pool_empty"],
            "fsbp_12780": m["fsbp_12780"],
            "overcost_11872": m["overcost_11872"],
            "hdr_f": m["hdr_f"],
            "intr_f": m["intr_f"],
            "checks_passed": m["checks_passed"],
            "checks_failed": m["checks_failed"],
            "lun5_touched": m["lun5_touched"],
            "zero_pii_ok": m["zero_pii_ok"],
        })

    all_ro = all(w["readonly"] is not False for w in waves) if waves else False
    any_lun5 = any(w["lun5_touched"] for w in waves)
    all_pii = all(w["zero_pii_ok"] for w in waves) if waves else True
    check("trend_all_waves_readonly", all_ro, f"all_ro={all_ro}", reason="TREND_NON_READONLY_WAVE", is_safety=True)
    check("trend_zero_lun5_touched", not any_lun5, f"lun5_touched={any_lun5}", reason="TREND_LUN5_TOUCHED_BREACH", is_safety=True)
    check("trend_zero_pii_ok", all_pii, f"zero_pii_ok={all_pii}", reason="TREND_PII_LEAK_BREACH", is_safety=True)

    transitions: List[Dict[str, Any]] = []
    overcost_reg_trans = 0
    af12780_reg_trans = 0
    pool_reg_trans = 0
    fps_reg_trans = 0

    for i in range(1, len(wave_items)):
        prev_label, prev_obj = wave_items[i - 1]
        curr_label, curr_obj = wave_items[i]
        diff = compare_verdicts(prev_obj, curr_obj)
        pw = waves[i - 1]
        cw = waves[i]
        if cw["overcost_11872"] > pw["overcost_11872"]:
            overcost_reg_trans += 1
        if cw["fsbp_12780"] > pw["fsbp_12780"]:
            af12780_reg_trans += 1
        if cw["pool_ref"] > pw["pool_ref"] or cw["pool_empty"] > pw["pool_empty"]:
            pool_reg_trans += 1
        if pw["eff_fps"] > 0.0 and cw["eff_fps"] > 0.0:
            max_drop = max(3.0, pw["eff_fps"] * 0.10)
            if (cw["eff_fps"] + max_drop) < pw["eff_fps"]:
                fps_reg_trans += 1
        transitions.append({
            "from_wave": prev_label,
            "to_wave": curr_label,
            "verdict": diff["verdict"],
            "overall_pass": diff["overall_pass"],
            "blocking_reasons": list(diff["blocking_reasons"]),
            "improvements": list(diff["improvements"]),
            "deltas": dict(diff["deltas"]),
        })

    if waves:
        first = waves[0]
        latest = waves[-1]
        check(
            "trend_latest_verdict_pass",
            latest["verdict"] == "PASS" and latest["checks_failed"] == 0,
            f"latest={latest['wave']} verdict={latest['verdict']} failed={latest['checks_failed']}",
            reason=f"TREND_LATEST_NOT_PASS({latest['wave']}:{latest['verdict']})",
        )
        check(
            "trend_zero_arkit_overcost_latest",
            latest["overcost_11872"] == 0 and overcost_reg_trans == 0,
            f"first={first['overcost_11872']} latest={latest['overcost_11872']} reg_steps={overcost_reg_trans}",
            reason=f"TREND_ARKIT_OVERCOST_11872_REGRESSION(latest={latest['overcost_11872']},reg_steps={overcost_reg_trans})",
        )
        check(
            "trend_zero_af_12780_latest",
            latest["fsbp_12780"] == 0 and af12780_reg_trans == 0,
            f"first={first['fsbp_12780']} latest={latest['fsbp_12780']} reg_steps={af12780_reg_trans}",
            reason=f"TREND_AF_12780_REGRESSION(latest={latest['fsbp_12780']},reg_steps={af12780_reg_trans})",
        )
        check(
            "trend_zero_pool_leak_and_drops_latest",
            latest["pool_ref"] == 0 and latest["pool_empty"] == 0 and latest["drops"] == 0 and pool_reg_trans == 0,
            f"pool_ref={latest['pool_ref']} pool_empty={latest['pool_empty']} drops={latest['drops']} reg_steps={pool_reg_trans}",
            reason=f"TREND_POOL_OR_DROP_REGRESSION(pool_ref={latest['pool_ref']},pool_empty={latest['pool_empty']},drops={latest['drops']})",
        )
        check(
            "trend_eff_fps_non_regressing",
            fps_reg_trans == 0,
            f"first={first['eff_fps']:.1f}fps latest={latest['eff_fps']:.1f}fps reg_steps={fps_reg_trans}",
            reason=f"TREND_EFF_FPS_COLLAPSE(reg_steps={fps_reg_trans})",
        )

        if first["verdict"] != "PASS" and latest["verdict"] == "PASS":
            improvements.append(f"verdict_recovered({first['wave']}:{first['verdict']}->{latest['wave']}:PASS)")
        if first["overcost_11872"] > 0 and latest["overcost_11872"] == 0:
            improvements.append(f"overcost_11872_eliminated({first['overcost_11872']}->0)")
        if first["fsbp_12780"] > 0 and latest["fsbp_12780"] == 0:
            improvements.append(f"af_12780_eliminated({first['fsbp_12780']}->0)")
        if latest["eff_fps"] >= first["eff_fps"] + 0.5:
            improvements.append(f"eff_fps_improved({first['eff_fps']:.1f}->{latest['eff_fps']:.1f})")
        if first["jitter_max_ms"] > 0.0 and latest["jitter_max_ms"] > 0.0 and latest["jitter_max_ms"] <= first["jitter_max_ms"] - 0.1:
            improvements.append(f"jitter_max_reduced({first['jitter_max_ms']:.2f}ms->{latest['jitter_max_ms']:.2f}ms)")
        if latest["intr_f"] > first["intr_f"]:
            improvements.append(f"intrinsics_frames_grew({first['intr_f']}->{latest['intr_f']})")
        delta_first_latest = {
            "eff_fps": round(latest["eff_fps"] - first["eff_fps"], 3),
            "jitter_max_ms": round(latest["jitter_max_ms"] - first["jitter_max_ms"], 3),
            "drops": latest["drops"] - first["drops"],
            "pool_ref": latest["pool_ref"] - first["pool_ref"],
            "pool_empty": latest["pool_empty"] - first["pool_empty"],
            "fsbp_12780": latest["fsbp_12780"] - first["fsbp_12780"],
            "overcost_11872": latest["overcost_11872"] - first["overcost_11872"],
            "hdr_f": latest["hdr_f"] - first["hdr_f"],
            "intr_f": latest["intr_f"] - first["intr_f"],
        }
    else:
        delta_first_latest = {}

    overall_pass = (len(blocking) == 0) and (len(safety_breaches) == 0)
    trend_status = "REGRESSED" if not overall_pass else ("IMPROVED" if improvements else "STABLE")
    return {
        "schema": TREND_SCHEMA,
        "readonly": True,
        "mode": "trend",
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "trend_status": trend_status,
        "overall_pass": overall_pass,
        "waves_total": len(waves),
        "checks_passed": sum(1 for c in checks if c["ok"]),
        "checks_failed": sum(1 for c in checks if not c["ok"]),
        "checks": checks,
        "waves": waves,
        "transitions": transitions,
        "delta_first_to_latest": delta_first_latest,
        "blocking_reasons": blocking,
        "failures": list(blocking),
        "improvements": improvements,
        "safety_breaches": safety_breaches,
        "warnings": [],
        "lun5_touched": any_lun5,
        "zero_pii_ok": all_pii,
    }


def render_trend_csv(payload: Dict[str, Any]) -> str:
    """Render RFC-4180 pure-LF CSV table of multi-wave Camera Video / ARKit telemetry."""
    buf = io.StringIO()
    cols = [
        "wave", "schema", "verdict", "eff_fps", "jitter_max_ms",
        "drops", "pool_ref", "pool_empty", "fsbp_12780", "overcost_11872",
        "hdr_f", "intr_f", "checks_passed", "checks_failed",
        "lun5_touched", "zero_pii_ok",
    ]
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(cols)
    for row in payload.get("waves") or []:
        if isinstance(row, dict):
            w.writerow([row.get(c, "") for c in cols])
    return buf.getvalue().replace("\r\n", "\n")


def _build_inline_svg(payload: Dict[str, Any]) -> str:
    waves = payload.get("waves")
    if isinstance(waves, list) and len(waves) >= 2:
        w, h, pad_l, pad_r, pad_t, pad_b = 720, 220, 44, 28, 36, 44
        n = len(waves)
        max_fps = max(max(float(pt.get("eff_fps", 0.0)) for pt in waves), 60.0)
        max_jit = max(max(float(pt.get("jitter_max_ms", 0.0)) for pt in waves), 2.0)
        fps_pts, jit_pts, markers, labels = [], [], [], []
        for i, pt in enumerate(waves):
            x = pad_l + (w - pad_l - pad_r) * i / max(1, n - 1)
            yf = h - pad_b - (h - pad_t - pad_b) * min(1.0, float(pt.get("eff_fps", 0.0)) / max_fps)
            yj = h - pad_b - (h - pad_t - pad_b) * min(1.0, float(pt.get("jitter_max_ms", 0.0)) / max_jit)
            fps_pts.append(f"{x:.1f},{yf:.1f}")
            jit_pts.append(f"{x:.1f},{yj:.1f}")
            oc = int(pt.get("overcost_11872") or 0)
            dot_col = "#ef4444" if oc > 0 or str(pt.get("verdict")) != "PASS" else "#22c55e"
            markers.append(f'<circle cx="{x:.1f}" cy="{yf:.1f}" r="4.5" fill="{dot_col}" stroke="#0f172a" stroke-width="1.2"/>')
            lbl = html.escape(str(pt.get("wave", f"w{i}"))[:18], quote=True)
            labels.append(f'<text x="{x:.1f}" y="{h - 14}" text-anchor="middle" fill="#94a3b8" font-size="10" font-family="monospace">{lbl}</text>')
        t_status = html.escape(str(payload.get("trend_status", payload.get("verdict", ""))), quote=True)
        return (
            f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
            f'style="background:#0f172a;border-radius:8px;border:1px solid #334155">'
            f'<text x="16" y="22" fill="#e2e8f0" font-size="12" font-family="monospace">'
            f'Multi-Wave Video/ARKit Trend [{t_status}] (solid=eff_fps max={max_fps:.1f}, dashed=jitter_ms max={max_jit:.2f}, red=overcost/fail)</text>'
            f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{" ".join(fps_pts)}"/>'
            f'<polyline fill="none" stroke="#f59e0b" stroke-width="2" stroke-dasharray="5,4" points="{" ".join(jit_pts)}"/>'
            + "".join(markers)
            + "".join(labels)
            + "</svg>"
        )

    tl = payload.get("timeline")
    if isinstance(tl, list) and len(tl) >= 2:
        w, h, pad = 700, 200, 36
        n = len(tl)
        max_fps = max(max(float(pt.get("eff_fps", 0.0)) for pt in tl), 60.0)
        max_jit = max(max(float(pt.get("jitter_max_ms", 0.0)) for pt in tl), 2.0)
        fps_pts, jit_pts = [], []
        for i, pt in enumerate(tl):
            x = pad + (w - 2 * pad) * i / max(1, n - 1)
            yf = h - pad - (h - 2 * pad) * min(1.0, float(pt.get("eff_fps", 0.0)) / max_fps)
            yj = h - pad - (h - 2 * pad) * min(1.0, float(pt.get("jitter_max_ms", 0.0)) / max_jit)
            fps_pts.append(f"{x:.1f},{yf:.1f}")
            jit_pts.append(f"{x:.1f},{yj:.1f}")
        return (
            f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
            f'style="background:#0f172a;border-radius:8px;border:1px solid #334155">'
            f'<text x="16" y="22" fill="#e2e8f0" font-size="12" font-family="monospace">'
            f'Video/ARKit Series Timeline (solid=eff_fps max={max_fps:.1f}, dashed=jitter_ms max={max_jit:.2f})</text>'
            f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{" ".join(fps_pts)}"/>'
            f'<polyline fill="none" stroke="#f59e0b" stroke-width="2" stroke-dasharray="5,4" points="{" ".join(jit_pts)}"/>'
            f'</svg>'
        )

    cp = int(payload.get("checks_passed") or 0)
    cf = int(payload.get("checks_failed") or 0)
    tot = max(1, cp + cf)
    ratio = cp / tot
    bar_w = int(round(560 * ratio))
    color = "#22c55e" if cf == 0 else "#ef4444"
    title = html.escape(f"{payload.get('schema', '')} | {payload.get('verdict', '')} ({cp}/{cp + cf})", quote=True)
    return (
        '<svg viewBox="0 0 620 72" width="620" height="72" '
        'style="background:#0f172a;border-radius:8px;border:1px solid #334155">'
        f'<text x="18" y="24" fill="#e2e8f0" font-size="12" font-family="monospace">{title}</text>'
        '<rect x="18" y="36" width="560" height="18" rx="4" fill="#1e293b"/>'
        f'<rect x="18" y="36" width="{bar_w}" height="18" rx="4" fill="{color}"/>'
        f'<text x="586" y="49" fill="#cbd5e1" font-size="11" font-family="monospace">{ratio * 100:.0f}%</text>'
        '</svg>'
    )


def render_report_html(payload: Dict[str, Any]) -> str:
    esc = lambda v: html.escape(str(v), quote=True)
    verdict = str(payload.get("verdict", "UNKNOWN"))
    badge_bg = "#14532d" if verdict == "PASS" else "#7f1d1d"
    badge_fg = "#86efac" if verdict == "PASS" else "#fecaca"
    svg = _build_inline_svg(payload)
    rows = []
    for c in payload.get("checks") or []:
        ok = bool(c.get("ok"))
        rows.append(
            f"<tr><td>{esc(c.get('name', ''))}</td>"
            f"<td style='color:{'#4ade80' if ok else '#f87171'}'>{'PASS' if ok else 'FAIL'}</td>"
            f"<td><code>{esc(c.get('detail', ''))}</code></td></tr>"
        )
    for k, v in (payload.get("negative_guards") or {}).items():
        rows.append(
            f"<tr><td>neg:{esc(k)}</td>"
            f"<td style='color:{'#4ade80' if v == 'CAUGHT' else '#f87171'}'>{esc(v)}</td>"
            f"<td><code>tamper guard</code></td></tr>"
        )
    fail_items = "".join(f"<li><code>{esc(f)}</code></li>" for f in (payload.get("blocking_reasons") or payload.get("failures") or []))
    fail_html = f"<h2>Failures / Blocking Reasons</h2><ul>{fail_items}</ul>" if fail_items else ""
    imp_items = "".join(f"<li><code>{esc(imp)}</code></li>" for imp in (payload.get("improvements") or []))
    imp_html = f"<h2>Improvements</h2><ul>{imp_items}</ul>" if imp_items else ""
    trend_html = ""
    if isinstance(payload.get("waves"), list) and payload["waves"]:
        trows = []
        for w in payload["waves"]:
            trows.append(
                f"<tr><td><code>{esc(w.get('wave', ''))}</code></td>"
                f"<td>{esc(w.get('verdict', ''))}</td>"
                f"<td>{esc(w.get('eff_fps', 0.0))}</td>"
                f"<td>{esc(w.get('jitter_max_ms', 0.0))}</td>"
                f"<td>{esc(w.get('drops', 0))}</td>"
                f"<td>{esc(w.get('pool_ref', 0))}</td>"
                f"<td>{esc(w.get('fsbp_12780', 0))}</td>"
                f"<td>{esc(w.get('overcost_11872', 0))}</td>"
                f"<td>{esc(w.get('hdr_f', 0))}</td>"
                f"<td>{esc(w.get('intr_f', 0))}</td></tr>"
            )
        trend_html = (
            "<h2>Multi-Wave Telemetry Progression</h2>"
            "<table><thead><tr><th>Wave</th><th>Verdict</th><th>Eff FPS</th><th>Jitter Max (ms)</th>"
            "<th>Drops</th><th>Pool Ref</th><th>AF -12780</th><th>Overcost -11872</th>"
            "<th>HDR Frames</th><th>Intrinsics</th></tr></thead><tbody>\n"
            + "\n".join(trows)
            + "\n</tbody></table>"
        )
    extra_meta = ""
    if payload.get("trend_status"):
        extra_meta += f" | Trend: <code>{esc(payload.get('trend_status'))}</code>"
    if "com7_retries_used" in payload:
        extra_meta += f" | COM7 Retries: <code>{esc(payload.get('com7_retries_used'))}</code>"
    if payload.get("bundle_dir"):
        extra_meta += f" | Bundle: <code>{esc(payload.get('bundle_dir'))}</code>"
    doc = (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc(payload.get('schema', 'cam_video_arkit'))}</title>"
        "<style>body{background:#020617;color:#e2e8f0;font-family:system-ui,sans-serif;margin:24px}"
        "table{border-collapse:collapse;width:100%;margin-top:16px}th,td{border:1px solid #334155;padding:6px 10px;text-align:left}"
        "th{background:#0f172a}code{color:#93c5fd}</style></head><body>\n"
        f"<h1>NX789J Camera Video / ARKit / Magnifier Report "
        f"<span style='background:{badge_bg};color:{badge_fg};padding:2px 10px;border-radius:6px'>{esc(verdict)}</span></h1>\n"
        f"<p>Schema: <code>{esc(payload.get('schema'))}</code> | Mode: <code>{esc(payload.get('mode'))}</code> | "
        f"Readonly: <code>{esc(payload.get('readonly'))}</code> | Checks: <code>{esc(payload.get('checks_passed'))} PASS / {esc(payload.get('checks_failed'))} FAIL</code>{extra_meta}</p>\n"
        f"{svg}\n{trend_html}\n{fail_html}\n{imp_html}\n"
        "<table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>\n"
        + "\n".join(rows)
        + "\n</tbody></table></body></html>\n"
    )
    return doc.replace("\r\n", "\n")


def render_report_md(payload: Dict[str, Any]) -> str:
    lines = [
        f"# NX789J Camera Video / ARKit / Magnifier Report ({payload.get('verdict')})",
        "",
        f"- **Schema**: `{payload.get('schema')}`",
        f"- **Mode**: `{payload.get('mode')}` | **Readonly**: `{payload.get('readonly')}`",
        f"- **Checks**: `{payload.get('checks_passed')} PASS / {payload.get('checks_failed')} FAIL`",
    ]
    if payload.get("trend_status"):
        lines.append(f"- **Trend Status**: `{payload.get('trend_status')}` ({payload.get('waves_total', 0)} waves)")
    if "com7_retries_used" in payload:
        lines.append(f"- **COM7 Retries Used**: `{payload.get('com7_retries_used')}`")
    if payload.get("bundle_dir"):
        lines.append(f"- **Bundle Dir**: `{payload.get('bundle_dir')}`")
    if isinstance(payload.get("waves"), list) and payload["waves"]:
        lines.extend([
            "",
            "## Multi-Wave Telemetry Progression",
            "",
            "| Wave | Verdict | Eff FPS | Jitter Max (ms) | Drops | Pool Ref | AF -12780 | Overcost -11872 | HDR | Intrinsics |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for w in payload["waves"]:
            lines.append(
                f"| `{w.get('wave', '')}` | **{w.get('verdict', '')}** | {w.get('eff_fps', 0.0)} | "
                f"{w.get('jitter_max_ms', 0.0)} | {w.get('drops', 0)} | {w.get('pool_ref', 0)} | "
                f"{w.get('fsbp_12780', 0)} | {w.get('overcost_11872', 0)} | {w.get('hdr_f', 0)} | {w.get('intr_f', 0)} |"
            )
    lines.extend([
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ])
    for c in payload.get("checks") or []:
        st = "PASS" if c.get("ok") else "FAIL"
        det = str(c.get("detail", "")).replace("|", "\\|")
        lines.append(f"| `{c.get('name', '')}` | **{st}** | `{det}` |")
    for k, v in (payload.get("negative_guards") or {}).items():
        lines.append(f"| `neg:{k}` | **{v}** | `tamper guard` |")
    if payload.get("improvements"):
        lines.extend(["", "## Improvements"])
        for imp in payload["improvements"]:
            lines.append(f"- `{imp}`")
    blockers = payload.get("blocking_reasons") or payload.get("failures") or []
    if blockers:
        lines.extend(["", "## Failures / Blocking Reasons"])
        for f in blockers:
            lines.append(f"- `{f}`")
    return "\n".join(lines) + "\n"


def _offline_positive_snapshots() -> Dict[str, str]:
    return {
        "4k60-hlg": (
            f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\n"
            "arkit_v53: 1920x1440-Binned=1 1080p60-Binned=1 720p60-Binned=1 non_arkit_mc_leaks=0\n"
            "redwood: media: preserved 10-bit HDR10/HLG MovieFileRecordingSettings (BT.2020 HLG/PQ)\n"
            "stream: DW9784 OIS mode -> MOVIE (video_rec=1)\n"
            "stop hfr-hdr: prof=4K60_HLG ctag=BT2020_HLG dim=3840x2160 target=60fps eff=60.0fps "
            "frames=300 drops=0(burst=0) late=0 jitter_max=1.10ms jitter_ema=0.40ms pts_clamp=0 pool_ref=0 hdr_f=300 intr_f=300\n"
            "redwood: media: pxfer-neon stop clean (cfg=2 frames=0 bgra=0 nv12=0 avg=0.00ms max=0.00ms pool_empty=0 intr_remap=0 p010_hdr=300)\n"
        ),
        "4k60-pq": (
            f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\n"
            "stop hfr-hdr: prof=4K60_PQ ctag=BT2020_PQ dim=3840x2160 target=60fps eff=59.9fps "
            "frames=180 drops=0(burst=0) late=0 jitter_max=0.90ms jitter_ema=0.35ms pts_clamp=0 pool_ref=0 hdr_f=180 intr_f=180\n"
        ),
        "slomo-120": (
            f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\n"
            "stream: DW9784 OIS mode -> MOVIE (video_rec=1)\n"
            "stop hfr-hdr: prof=SLOMO_120 ctag=BT709_VID dim=1920x1080 target=120fps eff=119.9fps "
            "frames=600 drops=0(burst=0) late=0 jitter_max=0.90ms jitter_ema=0.30ms pts_clamp=0 pool_ref=0 hdr_f=0 intr_f=600\n"
        ),
        "slomo-240": (
            f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\n"
            "stop hfr-hdr: prof=SLOMO_240 ctag=BT709_VID dim=1280x720 target=240fps eff=239.8fps "
            "frames=1200 drops=0(burst=0) late=0 jitter_max=0.50ms jitter_ema=0.20ms pts_clamp=0 pool_ref=0 hdr_f=0 intr_f=1200\n"
        ),
        "arkit-measure": (
            f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\n"
            "redwood: media: aligned CMCapture ISP hw characteristics (plat=4 fe=4x475MHz be=4x475MHz pwr=800mW exclaves=0)\n"
            "arkit_v53: 1920x1440-Binned=1 1080p60-Binned=1 720p60-Binned=1 non_arkit_mc_leaks=0\n"
            "stop hfr-hdr: prof=ARKIT_4X3_60 ctag=BT709_VID dim=1920x1440 target=60fps eff=60.0fps "
            "frames=180 drops=0(burst=0) late=0 jitter_max=1.00ms jitter_ema=0.35ms pts_clamp=0 pool_ref=0 hdr_f=0 intr_f=180\n"
            "redwood: media: pxfer-neon stop clean (cfg=5 frames=180 bgra=0 nv12=180 avg=1.70ms max=2.90ms pool_empty=0 intr_remap=180 p010_hdr=0)\n"
        ),
        "magnifier": (
            f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\n"
            "pace: 300 frames in 5.0 s, 0 of the sensor's skipped; at most 18 ms between two; "
            "4.0 ms each here (2.0 giving pictures); av_drift_max=0.35ms av_resync=0 "
            "hdr_jitter_max=1.10ms hdr_drops=0 zoom_isz_blk=14 zoom_nr_skip=32\n"
            "stop hfr-hdr: prof=SDR60 ctag=BT709_VID dim=1920x1080 target=60fps eff=59.9fps "
            "frames=300 drops=0(burst=0) late=0 jitter_max=1.20ms jitter_ema=0.35ms pts_clamp=0 pool_ref=0 hdr_f=0 intr_f=300\n"
            "redwood: media: pxfer-neon stop clean (cfg=7 frames=300 bgra=0 nv12=300 avg=1.80ms max=3.10ms pool_empty=0 intr_remap=300 p010_hdr=0)\n"
        ),
    }


def run_offline_all() -> Dict[str, Any]:
    snaps = _offline_positive_snapshots()
    profiles_out: Dict[str, Any] = {}
    total_pass = 0
    total_fail = 0
    failures: List[str] = []
    checks: List[Dict[str, Any]] = []

    for prof, txt in snaps.items():
        res = verify_snapshot(txt, profile=prof)
        profiles_out[prof] = {
            "verdict": res["verdict"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_pass += res["checks_passed"]
        total_fail += res["checks_failed"]
        checks.append({"name": f"fixture:{prof}", "ok": res["verdict"] == "PASS", "detail": f"{res['checks_passed']}/{res['checks_passed']+res['checks_failed']}"})
        if res["verdict"] != "PASS":
            failures.append(f"fixture:{prof}: {res['failures']}")

    # 9 Negative Tamper Guards
    neg_specs = [
        ("stale_volatile_stamp", "arkit-measure", snaps["arkit-measure"].replace(EXPECTED_VOLATILE_STAMP, "v58-w7-arkit-binned-v1")),
        ("v53_multicam_leak", "arkit-measure", snaps["arkit-measure"].replace("non_arkit_mc_leaks=0", "non_arkit_mc_leaks=2")),
        ("arkit_overcost_11872", "arkit-measure", snaps["arkit-measure"] + "-[AVCaptureSession _buildAndRunGraph:]: overcost error Error Domain=AVFoundationErrorDomain Code=-11872\n"),
        ("hdr_bt2020_lost", "4k60-hlg", snaps["4k60-hlg"].replace("ctag=BT2020_HLG", "ctag=BT709_VID")),
        ("slomo_240_drop_storm", "slomo-240", snaps["slomo-240"].replace("drops=0(burst=0)", "drops=30(burst=5)")),
        ("arkit_zero_intrinsics", "arkit-measure", snaps["arkit-measure"].replace("intr_f=180", "intr_f=0")),
        ("magnifier_fsbp_12780", "magnifier", snaps["magnifier"] + "fsbp_Autofocus unexpected pixel format -12780\n"),
        ("pxfer_pool_empty", "magnifier", snaps["magnifier"].replace("pool_empty=0", "pool_empty=4")),
        ("smmu_fault_s3a", "4k60-hlg", snaps["4k60-hlg"] + "s3a_sf=0x1\n"),
    ]
    neg_guards: Dict[str, str] = {}
    for gname, prof, bad_txt in neg_specs:
        vr = verify_snapshot(bad_txt, profile=prof)
        caught = vr["verdict"] == "FAIL"
        neg_guards[gname] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_pass += 1
        else:
            total_fail += 1
            failures.append(f"neg:{gname}: MISSED")

    # 12 Readonly Write-Command Refusal Checks
    bad_cmds = [
        "sysctl -w hw.nx789j_cam_debug=1",
        "rm -f /private/var/tmp/redwood_cam_volatile.stamp",
        "echo x > /tmp/cameracaptured.log",
        "dd if=/dev/zero of=/dev/block/sdf bs=4096 count=1",
        "killall -9 cameracaptured",
        "reboot",
        "rwtouch tap 100 100",
        "cat /tmp/a; rm /tmp/b",
        "cat /tmp/a && id",
        "cat /tmp/a | head",
        "sysctl -n hw.nx789j_cam_stats > /tmp/out",
        "write 0x1ee s7i",
    ]
    ro_caught = 0
    for bc in bad_cmds:
        try:
            assert_readonly_command(bc)
            total_fail += 1
            failures.append(f"ro_guard_missed: {bc}")
        except RuntimeError:
            ro_caught += 1
            total_pass += 1
    checks.append({"name": "readonly_write_guards", "ok": ro_caught == len(bad_cmds), "detail": f"refused={ro_caught}/{len(bad_cmds)}"})

    return {
        "schema": VERIFY_SCHEMA,
        "readonly": True,
        "mode": "all",
        "verdict": "PASS" if not failures else "FAIL",
        "checks_passed": total_pass,
        "checks_failed": total_fail,
        "checks": checks,
        "profiles": profiles_out,
        "negative_guards": neg_guards,
        "readonly_guard_checks": f"{ro_caught}/{len(bad_cmds)}",
        "failures": failures,
        "warnings": [],
        "lun5_touched": False,
        "zero_pii_ok": True,
    }


def run_offline_series_all() -> Dict[str, Any]:
    def mk_seq(prof: str, ctag: str, dim: str, target: int, eff: float, steps: Sequence[int], hdr_on: bool, intr_on: bool) -> List[str]:
        out = []
        for f in steps:
            hf = f if hdr_on else 0
            inf = f if intr_on else 0
            out.append(
                f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\n"
                f"hfr-hdr: prof={prof} ctag={ctag} dim={dim} target={target}fps eff={eff:.1f}fps "
                f"frames={f} drops=0(burst=0) late=0 jitter_max=0.90ms jitter_ema=0.35ms "
                f"pts_clamp=0 pool_ref=0 hdr_f={hf} intr_f={inf}\n"
                "pace: 300 frames in 5.0 s, 0 of the sensor's skipped; av_drift_max=0.30ms av_resync=0 "
                "hdr_jitter_max=0.90ms hdr_drops=0 zoom_isz_blk=4 zoom_nr_skip=8\n"
            )
        return out

    pos_scenarios = [
        ("4k60-hlg-soak", "4k60-hlg", mk_seq("4K60_HLG", "BT2020_HLG", "3840x2160", 60, 60.0, (120, 240, 360), True, True)),
        ("slomo-240-soak", "slomo-240", mk_seq("SLOMO_240", "BT709_VID", "1280x720", 240, 239.8, (400, 800, 1200), False, True)),
        ("arkit-vio-soak", "arkit-measure", mk_seq("ARKIT_4X3_60", "BT709_VID", "1920x1440", 60, 60.0, (100, 200, 300), False, True)),
        ("magnifier-zoom-soak", "magnifier", mk_seq("SDR60", "BT709_VID", "1920x1080", 60, 59.9, (150, 300, 450), False, True)),
    ]

    total_pass = 0
    total_fail = 0
    failures: List[str] = []
    checks: List[Dict[str, Any]] = []
    scenarios: Dict[str, Any] = {}
    sample_timeline: List[Dict[str, Any]] = []

    for sname, prof, seq in pos_scenarios:
        sr = verify_series(seq, profile=prof)
        scenarios[sname] = {"verdict": sr["verdict"], "samples": sr["sample_count"], "checks_passed": sr["checks_passed"]}
        total_pass += sr["checks_passed"]
        total_fail += sr["checks_failed"]
        if not sample_timeline:
            sample_timeline = sr["timeline"]
        checks.append({"name": f"series:{sname}", "ok": sr["verdict"] == "PASS", "detail": f"samples={sr['sample_count']} pass={sr['checks_passed']}"})
        if sr["verdict"] != "PASS":
            failures.append(f"series:{sname}: {sr['failures']}")

    # 5 Negative Series Tamper Guards
    s_hlg = mk_seq("4K60_HLG", "BT2020_HLG", "3840x2160", 60, 60.0, (120, 240, 360), True, True)
    s_ar = mk_seq("ARKIT_4X3_60", "BT709_VID", "1920x1440", 60, 60.0, (100, 200, 300), False, True)
    neg_specs = [
        ("freeze_stall", "4k60-hlg", [s_hlg[0], s_hlg[0]]),
        ("hdr_tag_lost_midstream", "4k60-hlg", [s_hlg[0], s_hlg[1].replace("hdr_f=240", "hdr_f=120")]),
        ("intrinsics_dropout", "arkit-measure", [s_ar[0], s_ar[1].replace("intr_f=200", "intr_f=100")]),
        ("drop_storm_growth", "4k60-hlg", [s_hlg[0], s_hlg[1].replace("drops=0(burst=0)", "drops=9(burst=3)")]),
        ("midstream_12780_fault", "arkit-measure", [s_ar[0], s_ar[1] + "fsbp_Autofocus -12780\n"]),
    ]
    neg_guards: Dict[str, str] = {}
    for gname, prof, bad_seq in neg_specs:
        vr = verify_series(bad_seq, profile=prof)
        caught = vr["verdict"] == "FAIL"
        neg_guards[gname] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_pass += 1
        else:
            total_fail += 1
            failures.append(f"neg_series:{gname}: MISSED")

    return {
        "schema": SERIES_SCHEMA,
        "readonly": True,
        "mode": "series-all",
        "sample_count": sum(len(x[2]) for x in pos_scenarios),
        "verdict": "PASS" if not failures else "FAIL",
        "checks_passed": total_pass,
        "checks_failed": total_fail,
        "checks": checks,
        "scenarios": scenarios,
        "negative_guards": neg_guards,
        "timeline": sample_timeline,
        "failures": failures,
        "warnings": [],
        "lun5_touched": False,
        "zero_pii_ok": True,
    }


def run_offline_serial_all() -> Dict[str, Any]:
    pos_logs = {
        "clean_boot_arkit": (
            "\x1b[32mhakios_dada_camera: /dev/redwood-camera ready (Stage 4 clean, s3a_sf=0x0)\x1b[0m\n"
            "redwood: media: supplying redwood_camera_device_create to sharedCaptureDeviceVendor\n"
            "redwood: media: aligned CMCapture ISP hw characteristics (plat=4 fe=4x475MHz be=4x475MHz pwr=800mW exclaves=0)\n"
            f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\n"
            "arkit_v53: 1920x1440-Binned=1 1080p60-Binned=1 720p60-Binned=1 non_arkit_mc_leaks=0\n"
            "stop hfr-hdr: prof=ARKIT_4X3_60 ctag=BT709_VID dim=1920x1440 target=60fps eff=60.0fps "
            "frames=180 drops=0(burst=0) late=0 jitter_max=0.80ms jitter_ema=0.30ms pts_clamp=0 pool_ref=0 hdr_f=0 intr_f=180\n"
        ),
        "clean_4k60_hlg_rec": (
            "hakios_dada_camera: /dev/redwood-camera ready (s3a_sf=0x0)\n"
            "redwood: media: preserved 10-bit HDR10/HLG MovieFileRecordingSettings (BT.2020 HLG/PQ)\n"
            "stream: DW9784 OIS mode -> MOVIE (video_rec=1)\n"
            "stop hfr-hdr: prof=4K60_HLG ctag=BT2020_HLG dim=3840x2160 target=60fps eff=60.0fps "
            "frames=300 drops=0(burst=0) late=0 jitter_max=1.00ms jitter_ema=0.40ms pts_clamp=0 pool_ref=0 hdr_f=300 intr_f=300\n"
            "redwood: media: pxfer-neon stop clean (cfg=1 frames=0 bgra=0 nv12=0 avg=0.00ms max=0.00ms pool_empty=0 intr_remap=0 p010_hdr=300)\n"
        ),
        "clean_magnifier_slomo": (
            "hakios_dada_camera: /dev/redwood-camera ready (s3a_sf=0x0)\n"
            "stop hfr-hdr: prof=SLOMO_240 ctag=BT709_VID dim=1280x720 target=240fps eff=239.9fps "
            "frames=1200 drops=0(burst=0) late=0 jitter_max=0.45ms jitter_ema=0.20ms pts_clamp=0 pool_ref=0 hdr_f=0 intr_f=1200\n"
            "redwood: media: pxfer-neon stop clean (cfg=3 frames=300 bgra=0 nv12=300 avg=1.75ms max=3.00ms pool_empty=0 intr_remap=300 p010_hdr=0)\n"
        ),
    }
    total_pass = 0
    total_fail = 0
    failures: List[str] = []
    checks: List[Dict[str, Any]] = []
    scenarios: Dict[str, Any] = {}

    for sname, log_txt in pos_logs.items():
        sr = verify_serial_log(log_txt)
        scenarios[sname] = {"verdict": sr["verdict"], "checks_passed": sr["checks_passed"]}
        total_pass += sr["checks_passed"]
        total_fail += sr["checks_failed"]
        checks.append({"name": f"serial:{sname}", "ok": sr["verdict"] == "PASS", "detail": f"pass={sr['checks_passed']}"})
        if sr["verdict"] != "PASS":
            failures.append(f"serial:{sname}: {sr['failures']}")

    base = pos_logs["clean_boot_arkit"]
    neg_logs = [
        ("boot_smmu_fault", base.replace("s3a_sf=0x0", "s3a_sf=0x40000002")),
        ("magnifier_12780_storm", base + "fsbp_Autofocus unexpected pixel format -12780\n"),
        ("arkit_overcost_11872", base + "-[AVCaptureSession _buildAndRunGraph:]: overcost error Error Domain=AVFoundationErrorDomain Code=-11872\n"),
        ("icp_timeout_vfe_ovf", base + "hakios_dada_camera: ICP timeout on frame 12\n"),
        ("kernel_panic", base + "panic(cpu 0): kernel panic test\n"),
        ("lun5_write_violation", base + "LUN 5 partition modified unexpectedly\n"),
    ]
    neg_guards: Dict[str, str] = {}
    for gname, bad_log in neg_logs:
        vr = verify_serial_log(bad_log)
        caught = vr["verdict"] == "FAIL"
        neg_guards[gname] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_pass += 1
        else:
            total_fail += 1
            failures.append(f"neg_serial:{gname}: MISSED")

    return {
        "schema": SERIAL_SCHEMA,
        "readonly": True,
        "mode": "serial-all",
        "verdict": "PASS" if not failures else "FAIL",
        "checks_passed": total_pass,
        "checks_failed": total_fail,
        "checks": checks,
        "scenarios": scenarios,
        "negative_guards": neg_guards,
        "failures": failures,
        "warnings": [],
        "lun5_touched": False,
        "zero_pii_ok": True,
    }


def run_offline_diff_all() -> Dict[str, Any]:
    """Self-test suite for cross-wave --compare regression gate (4 positive + 9 negative guards)."""
    snaps = _offline_positive_snapshots()
    v_arkit = verify_snapshot(snaps["arkit-measure"], profile="arkit-measure")
    v_hlg = verify_snapshot(snaps["4k60-hlg"], profile="4k60-hlg")
    v_mag = verify_snapshot(snaps["magnifier"], profile="magnifier")

    # Baseline with Wave 7/9 issues (-11872 overcost + stale stamp + lower FPS) -> Wave 10 clean fix
    v_arkit_old = verify_snapshot(
        snaps["arkit-measure"]
        .replace(EXPECTED_VOLATILE_STAMP, "v58-w7-arkit-binned-v1")
        .replace("aligned CMCapture ISP hw characteristics", "legacy_noop")
        .replace("eff=60.0fps", "eff=30.0fps")
        + "-[AVCaptureSession _buildAndRunGraph:]: overcost error Error Domain=AVFoundationErrorDomain Code=-11872\n",
        profile="arkit-measure",
    )

    # Series & serial positive pairs
    s_base = verify_series(
        [
            f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\nhfr-hdr: prof=4K60_HLG ctag=BT2020_HLG dim=3840x2160 target=60fps eff=56.0fps frames=120 drops=1(burst=1) late=0 jitter_max=1.50ms jitter_ema=0.50ms pts_clamp=0 pool_ref=0 hdr_f=120 intr_f=120\n",
            f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\nhfr-hdr: prof=4K60_HLG ctag=BT2020_HLG dim=3840x2160 target=60fps eff=56.0fps frames=240 drops=1(burst=1) late=0 jitter_max=1.50ms jitter_ema=0.50ms pts_clamp=0 pool_ref=0 hdr_f=240 intr_f=240\n",
        ],
        profile="4k60-hlg",
    )
    s_cand = verify_series(
        [
            f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\nhfr-hdr: prof=4K60_HLG ctag=BT2020_HLG dim=3840x2160 target=60fps eff=60.0fps frames=120 drops=0(burst=0) late=0 jitter_max=0.90ms jitter_ema=0.35ms pts_clamp=0 pool_ref=0 hdr_f=120 intr_f=120\n",
            f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\nhfr-hdr: prof=4K60_HLG ctag=BT2020_HLG dim=3840x2160 target=60fps eff=60.0fps frames=240 drops=0(burst=0) late=0 jitter_max=0.90ms jitter_ema=0.35ms pts_clamp=0 pool_ref=0 hdr_f=240 intr_f=240\n",
        ],
        profile="4k60-hlg",
    )
    ser_base = verify_serial_log(
        "hakios_dada_camera: /dev/redwood-camera ready (s3a_sf=0x0)\n"
        "volatile_stamp=v58-w7-arkit-binned-v1\n"
    )
    ser_cand = verify_serial_log(
        "hakios_dada_camera: /dev/redwood-camera ready (s3a_sf=0x0)\n"
        "redwood: media: aligned CMCapture ISP hw characteristics (plat=4 fe=4x475MHz be=4x475MHz pwr=800mW exclaves=0)\n"
        f"volatile_stamp={EXPECTED_VOLATILE_STAMP}\n"
    )

    pos_cases = [
        ("verify_clean_equal", v_arkit, v_arkit),
        ("verify_improved_overcost_and_fps", v_arkit_old, v_arkit),
        ("series_clean_improved", s_base, s_cand),
        ("serial_clean_improved", ser_base, ser_cand),
    ]

    total_pass = 0
    total_fail = 0
    blocking: List[str] = []
    all_improvements: List[str] = []
    checks: List[Dict[str, Any]] = []
    scenarios: Dict[str, Any] = {}

    for name, b_obj, c_obj in pos_cases:
        dr = compare_verdicts(b_obj, c_obj)
        ok = dr["overall_pass"] and dr["verdict"] == "PASS"
        scenarios[name] = {
            "verdict": dr["verdict"],
            "checks_passed": dr["checks_passed"],
            "improvements": dr["improvements"],
        }
        total_pass += dr["checks_passed"]
        total_fail += dr["checks_failed"]
        all_improvements.extend(dr["improvements"])
        checks.append({"name": f"diff:{name}", "ok": ok, "detail": f"verdict={dr['verdict']} imp={len(dr['improvements'])}"})
        if not ok:
            blocking.append(f"diff:{name}: {dr['blocking_reasons']}")

    # 9 Negative Regression & Safety Tamper Guards (each MUST trigger REGRESSED / exit 2)
    cand_overcost = verify_snapshot(
        snaps["arkit-measure"] + "-[AVCaptureSession _buildAndRunGraph:]: overcost error Error Domain=AVFoundationErrorDomain Code=-11872\n",
        profile="arkit-measure",
    )
    cand_fps_drop = verify_snapshot(
        snaps["arkit-measure"].replace("eff=60.0fps", "eff=24.0fps"),
        profile="arkit-measure",
    )
    cand_12780 = verify_snapshot(
        snaps["magnifier"] + "fsbp_Autofocus unexpected pixel format -12780\n",
        profile="magnifier",
    )
    cand_hdr_lost = verify_snapshot(
        snaps["4k60-hlg"].replace("hdr_f=300", "hdr_f=0"),
        profile="4k60-hlg",
    )
    cand_intr_lost = verify_snapshot(
        snaps["arkit-measure"].replace("intr_f=180", "intr_f=0"),
        profile="arkit-measure",
    )
    cand_stale_stamp = verify_snapshot(
        snaps["arkit-measure"].replace(EXPECTED_VOLATILE_STAMP, "v58-w7-arkit-binned-v1"),
        profile="arkit-measure",
    )
    cand_lun5 = dict(v_arkit)
    cand_lun5["lun5_touched"] = True
    cand_non_ro = dict(v_arkit)
    cand_non_ro["readonly"] = False

    neg_cases = [
        ("neg_overcost_11872_regression", v_arkit, cand_overcost),
        ("neg_fps_drop_regression", v_arkit, cand_fps_drop),
        ("neg_af_12780_regression", v_mag, cand_12780),
        ("neg_hdr_loss_regression", v_hlg, cand_hdr_lost),
        ("neg_intrinsics_loss_regression", v_arkit, cand_intr_lost),
        ("neg_stamp_stale_regression", v_arkit, cand_stale_stamp),
        ("neg_safety_lun5_tamper", v_arkit, cand_lun5),
        ("neg_safety_readonly_tamper", v_arkit, cand_non_ro),
        ("neg_schema_mismatch", v_arkit, ser_cand),
    ]
    neg_guards: Dict[str, str] = {}
    for gname, b_obj, c_obj in neg_cases:
        dr = compare_verdicts(b_obj, c_obj)
        caught = (not dr["overall_pass"]) and (dr["verdict"] == "REGRESSED") and len(dr["blocking_reasons"]) > 0
        neg_guards[gname] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_pass += 1
        else:
            total_fail += 1
            blocking.append(f"diff_guard:{gname}: MISSED")

    overall_pass = len(blocking) == 0
    return {
        "schema": DIFF_SCHEMA,
        "readonly": True,
        "mode": "diff-all",
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "overall_pass": overall_pass,
        "checks_passed": total_pass,
        "checks_failed": total_fail,
        "checks": checks,
        "scenarios": scenarios,
        "negative_guards": neg_guards,
        "blocking_reasons": blocking,
        "failures": list(blocking),
        "improvements": sorted(set(all_improvements)),
        "warnings": [],
        "lun5_touched": False,
        "zero_pii_ok": True,
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_com7_retry_args(retries: int, retry_delay_ms: int) -> Tuple[int, int]:
    r = int(retries)
    d = int(retry_delay_ms)
    if r < 0 or r > COM7_RETRIES_MAX:
        raise RuntimeError(f"com7-retries out of range (0..{COM7_RETRIES_MAX}): {r}")
    if d < 0 or d > COM7_RETRY_DELAY_MS_MAX:
        raise RuntimeError(f"com7-retry-delay-ms out of range (0..{COM7_RETRY_DELAY_MS_MAX}): {d}")
    return r, d


def _is_transient_com7_error(rc: int, out: str, err: str, timed_out: bool) -> bool:
    if timed_out:
        return True
    combined = f"{out}\n{err}"
    if TRANSIENT_COM7_RE.search(combined):
        return True
    if rc != 0 and not combined.strip():
        return True
    return False


def _run_readonly_com7_cmd(
    port: str,
    hot_py: pathlib.Path,
    cmd: str,
    timeout_s: int,
    retries: int = 0,
    retry_delay_ms: int = 120,
    retry_counter: Optional[List[int]] = None,
) -> str:
    """Execute one strictly whitelisted readonly query via real hot.py (sysctl / pull / ps) with bounded transient retry."""
    assert_valid_port(port)
    assert_readonly_command(cmd)
    max_r, delay_ms = _validate_com7_retry_args(retries, retry_delay_ms)
    if not hot_py.is_file():
        raise RuntimeError(f"hot.py not found: {hot_py}")

    last_out = ""
    for attempt in range(1, max_r + 2):
        timed_out = False
        rc = 0
        out = ""
        err = ""
        if cmd == "sysctl -n hw.nx789j_cam_stats":
            try:
                proc = subprocess.run(
                    [sys.executable, str(hot_py), "--port", port, "sysctl", "hw.nx789j_cam_stats"],
                    capture_output=True,
                    timeout=timeout_s,
                )
                rc = proc.returncode
                out = proc.stdout.replace(b"\x00", b"").decode("utf-8", errors="replace")
                err = proc.stderr.replace(b"\x00", b"").decode("utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                timed_out = True
                rc = 124
                err = f"com7_timeout(>{timeout_s}s) on {port}"
            out_clean = re.sub(r"^status=\d+:\s*", "", out.strip())
            last_out = out_clean
            if attempt <= max_r and _is_transient_com7_error(rc, out, err, timed_out):
                if retry_counter is not None:
                    retry_counter[0] += 1
                if delay_ms > 0:
                    time.sleep(min(0.6, (delay_ms * attempt) / 1000.0))
                continue
            return out_clean

        if cmd == "pgrep -x cameracaptured":
            try:
                proc = subprocess.run(
                    [sys.executable, str(hot_py), "--port", port, "ps"],
                    capture_output=True,
                    timeout=timeout_s,
                )
                rc = proc.returncode
                out = proc.stdout.replace(b"\x00", b"").decode("utf-8", errors="replace")
                err = proc.stderr.replace(b"\x00", b"").decode("utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                timed_out = True
                rc = 124
                err = f"com7_timeout(>{timeout_s}s) on {port}"
            matched = "\n".join(ln for ln in out.splitlines() if "cameracaptured" in ln)
            last_out = matched
            if attempt <= max_r and _is_transient_com7_error(rc, out, err, timed_out):
                if retry_counter is not None:
                    retry_counter[0] += 1
                if delay_ms > 0:
                    time.sleep(min(0.6, (delay_ms * attempt) / 1000.0))
                continue
            return matched

        remote = "/private/var/tmp/redwood_cam_volatile.stamp" if cmd.startswith("cat ") else "/tmp/cameracaptured.log"
        with tempfile.TemporaryDirectory(prefix="cam_w9_pull_") as td:
            local = pathlib.Path(td) / "pulled.txt"
            try:
                proc = subprocess.run(
                    [sys.executable, str(hot_py), "--port", port, "pull", remote, str(local)],
                    capture_output=True,
                    timeout=timeout_s,
                )
                rc = proc.returncode
                out = proc.stdout.replace(b"\x00", b"").decode("utf-8", errors="replace")
                err = proc.stderr.replace(b"\x00", b"").decode("utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                timed_out = True
                rc = 124
                err = f"com7_timeout(>{timeout_s}s) on {port}"
            if rc == 0 and local.is_file():
                text = local.read_bytes().replace(b"\x00", b"").decode("utf-8", errors="replace")
                if cmd.startswith("tail -n 400 "):
                    return "\n".join(text.splitlines()[-400:])
                return text
            last_out = ""
            if attempt <= max_r and _is_transient_com7_error(rc, out, err, timed_out):
                if retry_counter is not None:
                    retry_counter[0] += 1
                if delay_ms > 0:
                    time.sleep(min(0.6, (delay_ms * attempt) / 1000.0))
                continue
            return ""
    return last_out


def collect_com7_snapshot(
    port: str,
    hot_py: pathlib.Path,
    timeout_s: int,
    runner: Optional[Callable[[str, pathlib.Path, str, int], str]] = None,
    retries: int = 0,
    retry_delay_ms: int = 120,
    retry_counter: Optional[List[int]] = None,
) -> str:
    max_r, delay_ms = _validate_com7_retry_args(retries, retry_delay_ms)
    chunks: List[str] = []
    for cmd in (
        "cat /private/var/tmp/redwood_cam_volatile.stamp",
        "sysctl -n hw.nx789j_cam_stats",
        "tail -n 400 /tmp/cameracaptured.log",
    ):
        assert_readonly_command(cmd)
        if runner is not None:
            out = runner(port, hot_py, cmd, timeout_s)
        else:
            out = _run_readonly_com7_cmd(
                port,
                hot_py,
                cmd,
                timeout_s,
                retries=max_r,
                retry_delay_ms=delay_ms,
                retry_counter=retry_counter,
            )
        if cmd.startswith("cat ") and out.strip():
            chunks.append(f"volatile_stamp={out.strip().splitlines()[0]}")
        else:
            chunks.append(out)
    return "\n".join(chunks)


def _safe_bundle_member(bundle_dir: pathlib.Path, rel: str) -> Tuple[Optional[pathlib.Path], Optional[str]]:
    """Validate that `rel` is a safe relative path strictly inside `bundle_dir` (no traversal/symlinks)."""
    if not rel or rel.startswith("/") or rel.startswith("\\") or "\\" in rel or ":" in rel:
        return None, f"UNSAFE_PATH:{rel}"
    parts = pathlib.PurePosixPath(rel).parts
    if not parts or any(p in ("", ".", "..") for p in parts):
        return None, f"PATH_TRAVERSAL:{rel}"
    root_res = bundle_dir.resolve()
    cand = bundle_dir.joinpath(*parts)
    if cand.is_symlink():
        return None, f"SYMLINK_REJECTED:{rel}"
    try:
        cand_res = cand.resolve()
        cand_res.relative_to(root_res)
    except Exception:
        return None, f"ESCAPE_BUNDLE_ROOT:{rel}"
    return cand, None


def export_bundle(
    payload: Dict[str, Any],
    bundle_dir: pathlib.Path,
    wave_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Export self-contained tamper-evident pure-LF signed bundle (`nx789j.cam_video_arkit.bundle.v1`)."""
    bundle_dir = pathlib.Path(bundle_dir)
    bundle_dir.mkdir(parents=True, exist_ok=True)

    verdict_bytes = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").replace("\r\n", "\n").encode("utf-8")
    md_bytes = render_report_md(payload).replace("\r\n", "\n").encode("utf-8")
    html_bytes = render_report_html(payload).replace("\r\n", "\n").encode("utf-8")

    (bundle_dir / "cam_video_arkit_verdict.json").write_bytes(verdict_bytes)
    (bundle_dir / "cam_video_arkit_report.md").write_bytes(md_bytes)
    (bundle_dir / "cam_video_arkit_report.html").write_bytes(html_bytes)

    tracked_rels = ["cam_video_arkit_report.html", "cam_video_arkit_report.md", "cam_video_arkit_verdict.json"]
    if isinstance(payload.get("waves"), list) and payload["waves"]:
        csv_bytes = render_trend_csv(payload).replace("\r\n", "\n").encode("utf-8")
        (bundle_dir / "cam_video_arkit_trend.csv").write_bytes(csv_bytes)
        tracked_rels.append("cam_video_arkit_trend.csv")

    artifacts: List[Dict[str, Any]] = []
    for rel in sorted(tracked_rels):
        raw = (bundle_dir / rel).read_bytes()
        artifacts.append({"path": rel, "bytes": len(raw), "sha256": _sha256_bytes(raw)})

    overall_ok = (
        bool(payload.get("overall_pass"))
        if "overall_pass" in payload
        else (str(payload.get("verdict") or "").upper() == "PASS")
    )
    lun5_touched = bool(payload.get("lun5_touched", False))
    zero_pii_ok = bool(payload.get("zero_pii_ok", True))
    safety_breaches = list(payload.get("safety_breaches") or [])
    safety_ok = (not lun5_touched) and zero_pii_ok and (len(safety_breaches) == 0)

    manifest: Dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "readonly": True,
        "source_schema": str(payload.get("schema") or VERIFY_SCHEMA),
        "wave_name": wave_name or "v58-wave11",
        "verdict": "PASS" if overall_ok else "FAIL",
        "overall_pass": overall_ok,
        "safety_invariants_ok": safety_ok,
        "lun5_touched": lun5_touched,
        "zero_pii_ok": zero_pii_ok,
        "checks_passed": int(payload.get("checks_passed") or 0),
        "checks_failed": int(payload.get("checks_failed") or 0),
        "artifact_count": len(artifacts) + 1,
        "artifacts": artifacts,
    }
    man_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").replace("\r\n", "\n").encode("utf-8")
    (bundle_dir / "bundle_manifest.json").write_bytes(man_bytes)

    sum_entries = sorted(
        [(a["path"], a["sha256"]) for a in artifacts] + [("bundle_manifest.json", _sha256_bytes(man_bytes))],
        key=lambda x: x[0],
    )
    sums_bytes = "".join(f"{h}  {p}\n" for p, h in sum_entries).encode("utf-8")
    (bundle_dir / "SHA256SUMS.txt").write_bytes(sums_bytes)
    return manifest


def verify_bundle(
    bundle_dir: pathlib.Path,
    require_pass: bool = False,
) -> Dict[str, Any]:
    """Strictly read-only 7-check anti-tamper/SHA256/pure-LF/zero-CDN/PII verifier (`nx789j.cam_video_arkit.bundle_verify.v1`)."""
    bundle_dir = pathlib.Path(bundle_dir)
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    # 1. Directory, core files & manifest structure
    man: Dict[str, Any] = {}
    man_ok = False
    missing_core: List[str] = []
    if bundle_dir.is_dir():
        missing_core = [f for f in BUNDLE_CORE_FILES if not (bundle_dir / f).is_file()]
        mp = bundle_dir / "bundle_manifest.json"
        if mp.is_file() and not mp.is_symlink():
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                man_ok = (
                    isinstance(man, dict)
                    and man.get("schema") == BUNDLE_SCHEMA
                    and man.get("readonly") is True
                    and isinstance(man.get("artifacts"), list)
                    and len(man["artifacts"]) >= 3
                )
            except Exception:
                man_ok = False
    _chk(
        "bundle_dir_and_manifest_valid",
        bundle_dir.is_dir() and man_ok and len(missing_core) == 0,
        f"manifest_ok={man_ok} missing_core={missing_core}",
    )

    # 2. SHA256SUMS.txt + manifest bijection + path-traversal & symlink safety
    sums_errs: List[str] = []
    man_errs: List[str] = []
    listed: Dict[str, str] = {}
    sp = bundle_dir / "SHA256SUMS.txt"
    if bundle_dir.is_dir() and sp.is_file() and not sp.is_symlink():
        lines = [ln for ln in sp.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        if not lines:
            sums_errs.append("EMPTY_SHA256SUMS")
        for ln in lines:
            parts = ln.split("  ", 1)
            if len(parts) != 2:
                sums_errs.append(f"MALFORMED:{ln[:40]}")
                continue
            exp_h, rel = parts[0].strip().lower(), parts[1].strip()
            if not re.fullmatch(r"[0-9a-f]{64}", exp_h):
                sums_errs.append(f"BAD_HEX:{rel}")
                continue
            fp, perr = _safe_bundle_member(bundle_dir, rel)
            if perr or fp is None:
                sums_errs.append(perr or f"UNSAFE:{rel}")
                continue
            if rel in listed:
                sums_errs.append(f"DUPLICATE:{rel}")
                continue
            listed[rel] = exp_h
            if not fp.is_file():
                sums_errs.append(f"MISSING:{rel}")
            elif _sha256_bytes(fp.read_bytes()) != exp_h:
                sums_errs.append(f"SHA256_MISMATCH:{rel}")
        if "bundle_manifest.json" not in listed:
            sums_errs.append("MANIFEST_NOT_IN_SHA256SUMS")
    else:
        sums_errs.append("MISSING_SHA256SUMS")

    if man_ok and bundle_dir.is_dir():
        seen_art = set()
        for art in man.get("artifacts", []):
            if not isinstance(art, dict):
                man_errs.append("BAD_ARTIFACT_ENTRY")
                continue
            rel = str(art.get("path") or "")
            fp, perr = _safe_bundle_member(bundle_dir, rel)
            if perr or fp is None:
                man_errs.append(perr or f"UNSAFE_ART:{rel}")
                continue
            seen_art.add(rel)
            if not fp.is_file():
                man_errs.append(f"MISSING:{rel}")
                continue
            raw = fp.read_bytes()
            if len(raw) != int(art.get("bytes") or -1) or _sha256_bytes(raw) != str(art.get("sha256") or "").lower():
                man_errs.append(f"MISMATCH:{rel}")
            if rel not in listed or listed[rel] != str(art.get("sha256") or "").lower():
                man_errs.append(f"UNLISTED_IN_SUMS:{rel}")
        if int(man.get("artifact_count") or -1) != len(seen_art) + 1:
            man_errs.append(f"ARTIFACT_COUNT_MISMATCH:{man.get('artifact_count')}!={len(seen_art) + 1}")
    _chk(
        "sha256sums_and_manifest_verified",
        len(sums_errs) == 0 and len(man_errs) == 0,
        f"sums_errs={sums_errs[:4]} man_errs={man_errs[:4]}",
    )

    # 3. Zero untracked / stray files
    untracked: List[str] = []
    if bundle_dir.is_dir() and sp.is_file():
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_symlink():
                untracked.append(f"SYMLINK:{fp.name}")
                continue
            if not fp.is_file() or fp.name == "SHA256SUMS.txt":
                continue
            rel = fp.relative_to(bundle_dir).as_posix()
            if rel not in listed:
                untracked.append(rel)
    _chk(
        "no_untracked_files_in_bundle",
        bundle_dir.is_dir() and sp.is_file() and len(untracked) == 0,
        f"untracked={untracked[:5]}",
    )

    # 4. Pure LF (CR=0) across all text artifacts
    cr_files: List[str] = []
    text_exts = {".json", ".md", ".html", ".txt", ".csv"}
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and not fp.is_symlink() and fp.suffix.lower() in text_exts:
                if b"\r" in fp.read_bytes():
                    cr_files.append(fp.relative_to(bundle_dir).as_posix())
    _chk(
        "pure_lf_all_text_artifacts",
        bundle_dir.is_dir() and len(cr_files) == 0,
        f"cr_files={cr_files[:5]}",
    )

    # 5. Zero external URLs / CDN / <script> in all HTML artifacts
    html_issues: List[str] = []
    html_checked = 0
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*.html")):
            if not fp.is_file() or fp.is_symlink():
                continue
            html_checked += 1
            rel = fp.relative_to(bundle_dir).as_posix()
            ht = fp.read_text(encoding="utf-8", errors="replace")
            low = ht.lower()
            if not ht.startswith("<!DOCTYPE html>"):
                html_issues.append(f"{rel}:missing_doctype")
            if "http://" in low or "https://" in low:
                html_issues.append(f"{rel}:external_url")
            if "<script" in low:
                html_issues.append(f"{rel}:script_tag")
    _chk(
        "html_zero_external_urls_and_scripts",
        html_checked >= 1 and len(html_issues) == 0,
        f"html_checked={html_checked} issues={html_issues[:5]}",
    )

    # 6. All JSON artifacts valid, readonly=true, canonical schema & zero PII
    json_issues: List[str] = []
    json_checked = 0
    verdict_obj: Dict[str, Any] = {}
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*.json")):
            if not fp.is_file() or fp.is_symlink():
                continue
            json_checked += 1
            rel = fp.relative_to(bundle_dir).as_posix()
            try:
                obj = json.loads(fp.read_text(encoding="utf-8"))
                if not isinstance(obj, dict) or obj.get("readonly") is not True:
                    json_issues.append(f"{rel}:not_readonly")
                if rel == "cam_video_arkit_verdict.json":
                    verdict_obj = obj if isinstance(obj, dict) else {}
                    if not str(verdict_obj.get("schema") or "").startswith("nx789j.cam_video_arkit."):
                        json_issues.append(f"{rel}:bad_schema({verdict_obj.get('schema')})")
            except Exception as exc:
                json_issues.append(f"{rel}:parse_err({exc})")
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and not fp.is_symlink() and fp.suffix.lower() in text_exts:
                if PII_RE.search(fp.read_text(encoding="utf-8", errors="replace")):
                    json_issues.append(f"{fp.relative_to(bundle_dir).as_posix()}:pii_detected")
    _chk(
        "verdict_json_valid_readonly_zero_pii",
        json_checked >= 2 and bool(verdict_obj) and len(json_issues) == 0,
        f"checked={json_checked} issues={json_issues[:5]}",
    )

    # 7. Safety invariants & optional --require-pass gate
    man_pass = bool(man.get("overall_pass")) if man_ok else False
    v_pass = str(verdict_obj.get("verdict") or "").upper() == "PASS" if verdict_obj else False
    lun5_ok = (not bool(man.get("lun5_touched", False))) and (not bool(verdict_obj.get("lun5_touched", False)))
    pii_ok = bool(man.get("zero_pii_ok", True)) and bool(verdict_obj.get("zero_pii_ok", True))
    saf_ok = bool(man.get("safety_invariants_ok", False)) and lun5_ok and pii_ok if man_ok else False
    gate_ok = saf_ok and ((man_pass and v_pass) if require_pass else True) if (man_ok and verdict_obj) else False
    _chk(
        "bundle_verdict_and_safety_gate",
        gate_ok,
        f"safety_ok={saf_ok} man_pass={man_pass} verdict_pass={v_pass} require_pass={require_pass}",
    )

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "readonly": True,
        "mode": "verify-bundle",
        "bundle_dir": str(bundle_dir),
        "wave_name": man.get("wave_name") if man_ok else None,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "overall_pass": failed == 0,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "failures": failures,
        "warnings": [],
        "lun5_touched": not lun5_ok,
        "zero_pii_ok": pii_ok,
    }


def _resign_bundle_for_test(bundle_dir: pathlib.Path) -> None:
    """Recompute manifest sizes/hashes and SHA256SUMS.txt (used by negative tamper self-tests)."""
    mp = bundle_dir / "bundle_manifest.json"
    man = json.loads(mp.read_text(encoding="utf-8"))
    for art in man["artifacts"]:
        raw = (bundle_dir / art["path"]).read_bytes()
        art["bytes"] = len(raw)
        art["sha256"] = _sha256_bytes(raw)
    man_bytes = (json.dumps(man, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    mp.write_bytes(man_bytes)
    entries = sorted(
        [(a["path"], a["sha256"]) for a in man["artifacts"]] + [("bundle_manifest.json", _sha256_bytes(man_bytes))],
        key=lambda x: x[0],
    )
    (bundle_dir / "SHA256SUMS.txt").write_bytes("".join(f"{h}  {p}\n" for p, h in entries).encode("utf-8"))


def _natural_wave_sort_key(label: str) -> Tuple[Any, ...]:
    """Natural sort key so v58-wave6 < v58-wave8 < v58-wave10 < v58-wave12."""
    parts = re.split(r"(\d+)", str(label).lower())
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts if p)


def _parse_trend_labeled_path(spec: str) -> Tuple[Optional[str], pathlib.Path]:
    """Parse `[LABEL=]PATH_OR_BUNDLE` safely (does not split Windows drive letters)."""
    if "=" in spec:
        lhs, rhs = spec.split("=", 1)
        if lhs and rhs and "/" not in lhs and "\\" not in lhs and ":" not in lhs:
            return lhs.strip(), pathlib.Path(rhs.strip())
    return None, pathlib.Path(spec)


def _load_trend_input_path(path: pathlib.Path, explicit_label: Optional[str] = None) -> Tuple[str, Dict[str, Any]]:
    """Load one raw verdict/series/serial JSON or signed bundle directory for --trend / --trend-dir."""
    allowed = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA}
    if path.is_dir():
        vp = path / "cam_video_arkit_verdict.json"
        if not vp.is_file():
            raise RuntimeError(f"Signed bundle dir missing cam_video_arkit_verdict.json: {path}")
        obj = json.loads(vp.read_text(encoding="utf-8"))
        if not isinstance(obj, dict) or str(obj.get("schema") or "") not in allowed:
            raise RuntimeError(f"Unsupported schema in bundle {path}: {obj.get('schema') if isinstance(obj, dict) else type(obj)}")
        lbl = explicit_label
        if not lbl:
            mp = path / "bundle_manifest.json"
            if mp.is_file():
                try:
                    man = json.loads(mp.read_text(encoding="utf-8"))
                    if isinstance(man, dict) and man.get("wave_name"):
                        lbl = str(man["wave_name"])
                except Exception:
                    pass
        return lbl or str(obj.get("wave_name") or path.name), obj
    if not path.is_file():
        raise RuntimeError(f"--trend input path not found: {path}")
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict) or str(obj.get("schema") or "") not in allowed:
        raise RuntimeError(f"Unsupported schema in {path}: {obj.get('schema') if isinstance(obj, dict) else type(obj)}")
    return explicit_label or str(obj.get("wave_name") or path.stem), obj


def discover_trend_dir_inputs(root_dir: pathlib.Path) -> List[Tuple[str, Dict[str, Any]]]:
    """Recursively auto-discover raw verdict JSONs and signed bundle dirs in natural wave order."""
    root_dir = pathlib.Path(root_dir)
    if not root_dir.is_dir():
        raise RuntimeError(f"--trend-dir not found or not a directory: {root_dir}")
    allowed = {VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA}
    bundle_dirs: set = set()
    discovered: List[Tuple[str, str, Dict[str, Any]]] = []

    # 1. Signed bundle directories (manifest + cam_video_arkit_verdict.json)
    for mp in sorted(root_dir.rglob("bundle_manifest.json")):
        if not mp.is_file() or mp.is_symlink():
            continue
        bdir = mp.parent
        vp = bdir / "cam_video_arkit_verdict.json"
        if not vp.is_file() or vp.is_symlink():
            continue
        try:
            obj = json.loads(vp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(obj, dict) or str(obj.get("schema") or "") not in allowed:
            continue
        bundle_dirs.add(bdir.resolve())
        lbl = None
        try:
            man = json.loads(mp.read_text(encoding="utf-8"))
            if isinstance(man, dict) and man.get("wave_name"):
                lbl = str(man["wave_name"])
        except Exception:
            pass
        wave_lbl = lbl or str(obj.get("wave_name") or bdir.name)
        discovered.append((wave_lbl, bdir.relative_to(root_dir).as_posix(), obj))

    # 2. Standalone raw verdict JSON files (skip anything inside an already-discovered bundle dir)
    for fp in sorted(root_dir.rglob("*.json")):
        if not fp.is_file() or fp.is_symlink():
            continue
        if fp.name == "bundle_manifest.json" or fp.parent.resolve() in bundle_dirs:
            continue
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(obj, dict) or str(obj.get("schema") or "") not in allowed:
            continue
        wave_lbl = str(obj.get("wave_name") or fp.stem)
        discovered.append((wave_lbl, fp.relative_to(root_dir).as_posix(), obj))

    discovered.sort(key=lambda item: (_natural_wave_sort_key(item[0]), _natural_wave_sort_key(item[1])))
    if len(discovered) < 2:
        raise RuntimeError(f"--trend-dir requires at least 2 valid verdict JSONs/bundles, found {len(discovered)} in {root_dir}")
    return [(lbl, obj) for lbl, _rel, obj in discovered]


def run_offline_trend_all() -> Dict[str, Any]:
    """Deterministic multi-wave progression & regression trend CI suite (`--offline-fixture trend-all`)."""
    snaps = _offline_positive_snapshots()
    w6_overcost = verify_snapshot(
        snaps["arkit-measure"]
        + "\n-[AVCaptureSession _buildAndRunGraph:]: overcost error Error Domain=AVFoundationErrorDomain Code=-11872\n",
        profile="arkit-measure",
    )
    # #1196 sanitized v58-wave8 live silicon Measure / ARKit 60fps baseline (0 -11872, 0 Code=102, 0 crashes)
    w8_arkit = verify_snapshot(snaps["arkit-measure"], profile="arkit-measure")
    w10_hlg = verify_snapshot(snaps["4k60-hlg"], profile="4k60-hlg")
    w12_slomo240 = verify_snapshot(snaps["slomo-240"], profile="slomo-240")

    prog = compute_trend([
        ("v58-wave6-live-overcost", w6_overcost),
        ("v58-wave8-live-measure", w8_arkit),
        ("v58-wave10-4k60-hlg", w10_hlg),
        ("v58-wave12-slomo240", w12_slomo240),
    ])

    checks: List[Dict[str, Any]] = list(prog["checks"])
    failures: List[str] = list(prog["failures"])
    neg_guards: Dict[str, str] = {}

    csv_text = render_trend_csv(prog)
    csv_lines = [ln for ln in csv_text.splitlines() if ln.strip()]
    csv_ok = ("\r" not in csv_text) and len(csv_lines) == 5 and csv_lines[0].startswith("wave,schema,verdict,")
    checks.append({"name": "trend_csv_rfc4180_pure_lf", "ok": csv_ok, "detail": f"rows={len(csv_lines) - 1}"})
    if not csv_ok:
        failures.append("trend_csv_rfc4180_pure_lf")

    # Verify --trend-dir natural wave ordering across mixed raw JSON + signed bundle dirs
    with tempfile.TemporaryDirectory(prefix="cam_vid_tdir_ci_") as td_dir:
        tdr = pathlib.Path(td_dir)
        (tdr / "v58-wave10.json").write_text(json.dumps(w10_hlg, indent=2) + "\n", encoding="utf-8")
        (tdr / "v58-wave6.json").write_text(json.dumps(w6_overcost, indent=2) + "\n", encoding="utf-8")
        export_bundle(w8_arkit, tdr / "b_w8", wave_name="v58-wave8")
        (tdr / "unrelated.json").write_text('{"schema":"other.v1"}\n', encoding="utf-8")
        tdir_items = discover_trend_dir_inputs(tdr)
        tdir_labels = [lbl for lbl, _ in tdir_items]
        tdir_tr = compute_trend(tdir_items)
        tdir_ok = (tdir_labels == ["v58-wave6", "v58-wave8", "v58-wave10"] and tdir_tr["overall_pass"] is True and tdir_tr["trend_status"] == "IMPROVED")
        checks.append({"name": "trend_dir_natural_order_mixed_bundles", "ok": tdir_ok, "detail": f"order={tdir_labels} status={tdir_tr['trend_status']}"})
        if not tdir_ok:
            failures.append(f"trend_dir_natural_order_mixed_bundles:{tdir_labels}")

    # 5 independent negative trend regression / safety guards
    bad_overcost = verify_snapshot(
        snaps["arkit-measure"] + "\novercost error Error Domain=AVFoundationErrorDomain Code=-11872\n",
        profile="arkit-measure",
    )
    bad_fps = verify_snapshot(
        snaps["arkit-measure"].replace("eff=60.0fps", "eff=38.0fps"),
        profile="arkit-measure",
    )
    bad_12780 = verify_snapshot(
        snaps["arkit-measure"] + "\nfsbp_Autofocus failed -12780\n",
        profile="arkit-measure",
    )
    bad_pool = verify_snapshot(
        snaps["arkit-measure"].replace("pool_ref=0", "pool_ref=4"),
        profile="arkit-measure",
    )
    bad_lun5 = dict(w8_arkit)
    bad_lun5["lun5_touched"] = True

    neg_specs = [
        ("neg_trend_arkit_overcost_returned", [("v58-w8", w8_arkit), ("v58-bad", bad_overcost)]),
        ("neg_trend_fps_collapse", [("v58-w8", w8_arkit), ("v58-bad", bad_fps)]),
        ("neg_trend_af_12780_returned", [("v58-w8", w8_arkit), ("v58-bad", bad_12780)]),
        ("neg_trend_pool_ref_leak_drift", [("v58-w8", w8_arkit), ("v58-bad", bad_pool)]),
        ("neg_trend_lun5_breach", [("v58-w8", w8_arkit), ("v58-bad", bad_lun5)]),
    ]
    for name, items in neg_specs:
        tr = compute_trend(items)
        caught = (tr["verdict"] == "REGRESSED" and not tr["overall_pass"] and len(tr["blocking_reasons"]) >= 1)
        if name == "neg_trend_lun5_breach":
            caught = caught and len(tr["safety_breaches"]) >= 1
        neg_guards[name] = "CAUGHT" if caught else "MISSED"
        checks.append({
            "name": f"neg:{name}",
            "ok": caught,
            "detail": f"blocking={tr['blocking_reasons'][:2]}",
        })
        if not caught:
            failures.append(f"neg:{name}:MISSED")

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "schema": TREND_SCHEMA,
        "readonly": True,
        "mode": "offline-trend-all",
        "verdict": "PASS" if failed == 0 else "REGRESSED",
        "trend_status": prog["trend_status"] if failed == 0 else "REGRESSED",
        "overall_pass": failed == 0,
        "waves_total": prog["waves_total"],
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "waves": prog["waves"],
        "transitions": prog["transitions"],
        "delta_first_to_latest": prog["delta_first_to_latest"],
        "negative_guards": neg_guards,
        "improvements": prog["improvements"],
        "blocking_reasons": failures,
        "failures": failures,
        "safety_breaches": [],
        "warnings": [],
        "lun5_touched": False,
        "zero_pii_ok": True,
    }


def run_offline_bundle_all() -> Dict[str, Any]:
    """Self-contained offline signed-bundle anti-tamper CI suite (`--offline-fixture bundle-all`)."""
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    neg_guards: Dict[str, str] = {}
    bundles_summary: Dict[str, Dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="cam_video_arkit_bundle_ci_") as td:
        root = pathlib.Path(td)

        # 6 positive bundle exports & 7-check audits (42 checks)
        fail_snap = _offline_positive_snapshots()["arkit-measure"] + "\novercost error Error Domain=AVFoundationErrorDomain Code=-11872\n"
        fail_verdict = verify_snapshot(fail_snap, profile="arkit-measure")
        pos_cases = [
            ("verify", run_offline_all(), True),
            ("series", run_offline_series_all(), True),
            ("serial", run_offline_serial_all(), True),
            ("diff", run_offline_diff_all(), True),
            ("trend", run_offline_trend_all(), True),
            ("fail_archived_ro", fail_verdict, False),
        ]
        for label, payload, req_pass in pos_cases:
            bdir = root / f"pos_{label}"
            export_bundle(payload, bdir, wave_name=f"v58-w12-{label}")
            vr = verify_bundle(bdir, require_pass=req_pass)
            bundles_summary[label] = {
                "verdict": vr["verdict"],
                "checks_passed": vr["checks_passed"],
                "checks_failed": vr["checks_failed"],
            }
            for c in vr["checks"]:
                checks.append({
                    "name": f"bundle:{label}:{c['name']}",
                    "ok": c["ok"],
                    "detail": c["detail"],
                })
                if not c["ok"]:
                    failures.append(f"bundle:{label}:{c['name']}:{c['detail']}")

        # 8 independent negative tamper guards (all MUST fail audit -> CAUGHT)
        def _prep(name: str, src_payload: Dict[str, Any]) -> pathlib.Path:
            d = root / f"neg_{name}"
            export_bundle(src_payload, d, wave_name=f"neg-{name}")
            return d

        base_ok = run_offline_all()

        # 1. 1-byte flip in verdict JSON
        d1 = _prep("1byte_json", base_ok)
        vp1 = d1 / "cam_video_arkit_verdict.json"
        b1 = bytearray(vp1.read_bytes())
        b1[-2] = ord(" ") if b1[-2] != ord(" ") else ord("\t")
        vp1.write_bytes(bytes(b1))
        r1 = verify_bundle(d1, require_pass=True)

        # 2. Untracked stray file
        d2 = _prep("wild_file", base_ok)
        (d2 / "rogue.txt").write_text("untracked\n", encoding="utf-8")
        r2 = verify_bundle(d2, require_pass=True)

        # 3. Re-signed CRLF injection in Markdown
        d3 = _prep("crlf_resigned", base_ok)
        mp3 = d3 / "cam_video_arkit_report.md"
        mp3.write_bytes(mp3.read_bytes().replace(b"\n", b"\r\n", 1))
        _resign_bundle_for_test(d3)
        r3 = verify_bundle(d3, require_pass=True)

        # 4. Re-signed HTML <script> + external CDN URL injection
        d4 = _prep("html_script_cdn", base_ok)
        hp4 = d4 / "cam_video_arkit_report.html"
        hp4.write_bytes(
            hp4.read_bytes().replace(
                b"</body>",
                b'<script src="https://cdn.example.invalid/x.js"></script></body>',
            )
        )
        _resign_bundle_for_test(d4)
        r4 = verify_bundle(d4, require_pass=True)

        # 5. Path traversal entry in SHA256SUMS.txt
        d5 = _prep("path_traversal", base_ok)
        sp5 = d5 / "SHA256SUMS.txt"
        sp5.write_bytes(sp5.read_bytes() + b"0" * 64 + b"  ../escape.txt\n")
        r5 = verify_bundle(d5, require_pass=True)

        # 6. Re-signed readonly=false tampering
        d6 = _prep("readonly_false", base_ok)
        vp6 = d6 / "cam_video_arkit_verdict.json"
        o6 = json.loads(vp6.read_text(encoding="utf-8"))
        o6["readonly"] = False
        vp6.write_bytes((json.dumps(o6, indent=2) + "\n").encode("utf-8"))
        _resign_bundle_for_test(d6)
        r6 = verify_bundle(d6, require_pass=True)

        # 7. FAIL bundle with --require-pass
        d7 = root / "pos_fail_archived_ro"
        r7 = verify_bundle(d7, require_pass=True)

        # 8. Missing bundle directory
        r8 = verify_bundle(root / "does_not_exist_bundle", require_pass=True)

        neg_cases = [
            ("tamper_1byte_verdict_json", r1),
            ("tamper_untracked_wild_file", r2),
            ("tamper_crlf_resigned", r3),
            ("tamper_html_script_cdn_resigned", r4),
            ("tamper_path_traversal_sums", r5),
            ("tamper_readonly_false_resigned", r6),
            ("tamper_fail_bundle_require_pass", r7),
            ("tamper_missing_bundle_dir", r8),
        ]
        for nname, nr in neg_cases:
            caught = (nr["verdict"] == "FAIL" and not nr["overall_pass"])
            neg_guards[nname] = "CAUGHT" if caught else "MISSED"
            checks.append({
                "name": f"neg:{nname}",
                "ok": caught,
                "detail": f"failures={nr['failures'][:2]}",
            })
            if not caught:
                failures.append(f"neg:{nname}:MISSED")

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "readonly": True,
        "mode": "offline-bundle-all",
        "verdict": "PASS" if failed == 0 else "FAIL",
        "overall_pass": failed == 0,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "bundles": bundles_summary,
        "negative_guards": neg_guards,
        "failures": failures,
        "warnings": [],
        "lun5_touched": False,
        "zero_pii_ok": True,
    }


def _write_optional_reports(payload: Dict[str, Any], html_path: Optional[str], md_path: Optional[str]) -> None:
    if html_path:
        p = pathlib.Path(html_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(render_report_html(payload).encode("utf-8"))
    if md_path:
        p = pathlib.Path(md_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(render_report_md(payload).encode("utf-8"))


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Readonly NX789J Camera Video / HDR10-HLG / Slo-Mo / ARKit / Magnifier verifier.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    ap.add_argument(
        "--offline-fixture",
        choices=["all", "series-all", "serial-all", "diff-all", "bundle-all", "trend-all"],
        help="Offline CI: all|series-all|serial-all|diff-all|bundle-all|trend-all",
    )
    ap.add_argument(
        "--compare",
        nargs=2,
        metavar=("BASE_JSON", "CAND_JSON"),
        help="Cross-wave readonly regression gate (exit 0 clean/improved, exit 2 on regression)",
    )
    ap.add_argument(
        "--trend",
        nargs="+",
        metavar="[LABEL=]WAVE_JSON_OR_BUNDLE",
        help="Multi-wave readonly trend gate (2+ JSONs or signed bundle dirs, exit 2 on regression)",
    )
    ap.add_argument(
        "--trend-dir",
        metavar="DIR",
        help="Auto-discover >=2 raw verdict JSONs or signed bundle dirs in natural wave order",
    )
    ap.add_argument("--trend-csv", "--csv-out", dest="trend_csv", metavar="PATH", help="Write RFC-4180 pure-LF CSV ledger for --trend / --trend-dir / trend-all")
    ap.add_argument("--verify-bundle", metavar="DIR", help="Readonly 7-check anti-tamper audit of a signed bundle (exit 2 on fail)")
    ap.add_argument("--require-pass", action="store_true", help="With --verify-bundle, require archived verdict PASS")
    ap.add_argument("--export-bundle", metavar="DIR", help="Export self-contained pure-LF signed bundle with SHA256SUMS.txt")
    ap.add_argument("--wave-name", default=None, help="Optional wave label recorded in bundle_manifest.json")
    ap.add_argument("--stdin", action="store_true", help="Read single snapshot log from stdin")
    ap.add_argument("--series-stdin", action="store_true", help="Read multi-sample series from stdin")
    ap.add_argument("--series-file", help="Read multi-sample series from file")
    ap.add_argument("--serial-log", help="Readonly COM6/boot/camera serial log replay (or '-' for stdin)")
    ap.add_argument("--com7", help="Readonly live COM7 port (e.g. COM7)")
    ap.add_argument("--com7-series", type=int, default=0, help="Readonly multi-sample COM7 count (2..60)")
    ap.add_argument("--com7-retries", type=int, default=0, help="Transient COM7 serial retry count (0..3)")
    ap.add_argument("--com7-retry-delay-ms", type=int, default=120, help="Transient COM7 retry backoff base ms (0..5000)")
    ap.add_argument("--interval-ms", type=int, default=500, help="Interval between COM7 series samples (ms)")
    ap.add_argument("--hot-py", default="scripts/host/hot.py", help="Path to hot.py for readonly COM7 queries")
    ap.add_argument("--timeout", type=int, default=20, help="Per-query timeout in seconds")
    ap.add_argument(
        "--profile",
        default="any",
        choices=["any", "4k60-hlg", "4k60-pq", "slomo-120", "slomo-240", "arkit-measure", "magnifier"],
        help="Target camera video/ARKit profile",
    )
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON verdict to stdout")
    ap.add_argument("--report-html", help="Write zero-CDN single-file offline HTML5/SVG report")
    ap.add_argument("--report-md", help="Write offline Markdown report")
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)

    try:
        _validate_com7_retry_args(args.com7_retries, args.com7_retry_delay_ms)
        if args.verify_bundle and args.export_bundle:
            raise RuntimeError("--verify-bundle and --export-bundle are mutually exclusive")

        strict_rc2_mode = False
        if args.verify_bundle:
            strict_rc2_mode = True
            payload = verify_bundle(pathlib.Path(args.verify_bundle), require_pass=args.require_pass)
        elif args.offline_fixture == "all":
            payload = run_offline_all()
        elif args.offline_fixture == "series-all":
            payload = run_offline_series_all()
        elif args.offline_fixture == "serial-all":
            payload = run_offline_serial_all()
        elif args.offline_fixture == "diff-all":
            payload = run_offline_diff_all()
        elif args.offline_fixture == "bundle-all":
            strict_rc2_mode = True
            payload = run_offline_bundle_all()
        elif args.offline_fixture == "trend-all":
            strict_rc2_mode = True
            payload = run_offline_trend_all()
        elif args.trend or args.trend_dir:
            strict_rc2_mode = True
            wave_items: List[Tuple[str, Dict[str, Any]]] = []
            if args.trend_dir:
                wave_items.extend(discover_trend_dir_inputs(pathlib.Path(args.trend_dir)))
            if args.trend:
                for pstr in args.trend:
                    explicit_lbl, fp = _parse_trend_labeled_path(pstr)
                    wave_items.append(_load_trend_input_path(fp, explicit_label=explicit_lbl))
            if len(wave_items) < 2:
                raise RuntimeError(f"--trend/--trend-dir requires at least 2 wave inputs, got {len(wave_items)}")
            payload = compute_trend(wave_items)
        elif args.compare:
            strict_rc2_mode = True
            base_obj = json.loads(pathlib.Path(args.compare[0]).read_text(encoding="utf-8"))
            cand_obj = json.loads(pathlib.Path(args.compare[1]).read_text(encoding="utf-8"))
            if not isinstance(base_obj, dict) or not isinstance(cand_obj, dict):
                raise RuntimeError("--compare requires two JSON object files")
            payload = compare_verdicts(base_obj, cand_obj)
        elif args.serial_log:
            raw = sys.stdin.read() if args.serial_log == "-" else pathlib.Path(args.serial_log).read_text(encoding="utf-8", errors="replace")
            payload = verify_serial_log(raw)
        elif args.series_stdin or args.series_file:
            raw = sys.stdin.read() if args.series_stdin else pathlib.Path(args.series_file).read_text(encoding="utf-8", errors="replace")
            payload = verify_series(parse_series_samples(raw), profile=args.profile)
        elif args.stdin:
            payload = verify_snapshot(sys.stdin.read(), profile=args.profile)
        elif args.com7:
            hot_py = pathlib.Path(args.hot_py)
            retry_ctr = [0]
            if args.com7_series >= 2:
                if args.com7_series > 60:
                    raise RuntimeError(f"com7-series out of range (2..60): {args.com7_series}")
                samples = []
                for i in range(args.com7_series):
                    samples.append(
                        collect_com7_snapshot(
                            args.com7,
                            hot_py,
                            args.timeout,
                            retries=args.com7_retries,
                            retry_delay_ms=args.com7_retry_delay_ms,
                            retry_counter=retry_ctr,
                        )
                    )
                    if i + 1 < args.com7_series:
                        time.sleep(max(0.05, args.interval_ms / 1000.0))
                payload = verify_series(samples, profile=args.profile)
            else:
                snap = collect_com7_snapshot(
                    args.com7,
                    hot_py,
                    args.timeout,
                    retries=args.com7_retries,
                    retry_delay_ms=args.com7_retry_delay_ms,
                    retry_counter=retry_ctr,
                )
                payload = verify_snapshot(snap, profile=args.profile)
            payload["com7_retries_used"] = retry_ctr[0]
        else:
            ap.print_help()
            return 2

        if args.trend_csv and isinstance(payload.get("waves"), list):
            cp = pathlib.Path(args.trend_csv)
            cp.parent.mkdir(parents=True, exist_ok=True)
            cp.write_bytes(render_trend_csv(payload).encode("utf-8"))

        if args.export_bundle:
            export_bundle(payload, pathlib.Path(args.export_bundle), wave_name=args.wave_name)

        _write_optional_reports(payload, args.report_html, args.report_md)
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(
                f"{payload['schema']} verdict={payload['verdict']} "
                f"passed={payload['checks_passed']} failed={payload['checks_failed']}"
            )
        if strict_rc2_mode:
            return 0 if payload.get("overall_pass") and payload["verdict"] == "PASS" else 2
        return 0 if payload["verdict"] == "PASS" else 1
    except Exception as exc:
        err_payload = {
            "schema": VERIFY_SCHEMA,
            "readonly": True,
            "verdict": "FAIL",
            "checks_passed": 0,
            "checks_failed": 1,
            "failures": [str(exc)],
            "warnings": [],
            "lun5_touched": False,
            "zero_pii_ok": True,
        }
        if args.json:
            print(json.dumps(err_payload, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
