#!/usr/bin/env python3
"""Overnight Wave Camera Capture -> Automated IQ Evaluation & Regression Gate Bridge.

Strictly read-only on input photos & logs (zero device/COM7 interaction).
Consumes a directory of pulled wave photos (HEIC/PNG/JPEG) + optional camera
daemon/kernel log + optional Stock Android reference + optional baseline JSON:
  1. Auto-classifies shots by filename & EXIF (0.5x UW / 1x Main / 2x ISZ / UDC).
  2. Parses camera telemetry log for M3/M4/SPG4/fallback/dcam/AF error counters.
  3. Runs eval_iq.py 1x reference parity, --multicam cross-lens consistency,
     --compare wave-over-wave regression gates, and --blind-out anonymization.
  4. Emits unified wave_verdict.json + wave_verdict.md (exit 2 on regression
     when --fail-on-regression is set).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

THIS_DIR = pathlib.Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import eval_iq as iq  # noqa: E402
import golden_raw_replay as grr  # noqa: E402

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".heic", ".heif", ".tif", ".tiff", ".webp"}
VIDEO_EXTS = {".mov", ".mp4", ".m4v", ".mkv"}


def classify_lens_from_file(path: pathlib.Path, exif: Optional[Dict[str, Any]] = None) -> str:
    """Classify a pulled photo into '0.5x', '1x', '2x', or 'udc' from name & EXIF."""
    name = path.name.lower()
    if any(k in name for k in ("udc", "front", "selfie", "sid2")):
        return "udc"
    if any(k in name for k in ("0.5x", "0p5x", "_uw", "uw_", "ultrawide", "sid1")):
        return "0.5x"
    if any(k in name for k in ("2x", "isz", "tele", "zoom2")):
        return "2x"
    if any(k in name for k in ("1x", "main", "wide", "sid0")):
        return "1x"

    ex = exif or {}
    lens_model = str(ex.get("LensModel", "")).lower()
    if "front" in lens_model or "udc" in lens_model or "truedepth" in lens_model:
        return "udc"
    fl35_raw = ex.get("FocalLengthIn35mmFilm")
    try:
        fl35 = float(fl35_raw) if fl35_raw is not None else None
    except (TypeError, ValueError):
        fl35 = None
    if fl35 is not None:
        if fl35 <= 18.0:
            return "0.5x"
        if fl35 >= 42.0:
            return "2x"
        return "1x"
    return "1x"


def parse_camera_telemetry_log(log_text: str) -> Dict[str, Any]:
    """Extract objective pipeline, Stock-First USED_STOCK_SO (0x08), OIS, exp_delay & Jetsam telemetry."""
    m4_ok = len(re.findall(r"(?:M4|SPG4|spectra-mfnr|spectra-m4).*?(?:rc=0|ok|done|5F)", log_text, re.I))
    m3_ok = len(re.findall(r"(?:M3|M3_MF_STILL|spectra-m3|DeghostHDR|m3_m4).*?(?:rc=0|status=0|ok|done)", log_text, re.I))
    sw_fallback = len(re.findall(r"(?:fallback|sw_isp|single[- ]frame fallback|M4 fail)", log_text, re.I))
    dcam_err = len(re.findall(r"(?:live_err=[1-9]\d*|pd_err=[1-9]\d*|icp.*timeout|smmu.*fault|vfe.*overflow|i2c.*nack)", log_text, re.I))
    crashes = len(re.findall(r"(?:SIGSEGV|SIGBUS|SIGABRT|EXC_BAD_ACCESS|panic)", log_text, re.I))
    af_focus = len(re.findall(r"(?:AF|PDLib|dw9784).*?(?:dac|at)=\d+", log_text, re.I))
    iso_vals = [int(m) for m in re.findall(r"\bISO[=:\s]+(\d{2,5})\b", log_text, re.I)]
    adrc_vals = [float(m) for m in re.findall(r"\bADRC[=:\s]+([0-9]+(?:\.[0-9]+)?)\b", log_text, re.I)]
    exp_delay_vals = [int(m) for m in re.findall(r"\bexp_delay[=:\s]+(\d+)\b", log_text, re.I)]
    ois_mode_vals = [int(m) for m in re.findall(r"\bois_mode[=:\s]+(\d+)\b", log_text, re.I)]
    live_frames_vals = [int(m) for m in re.findall(r"\blive_frames[=:\s]+(\d+)\b", log_text, re.I)]
    m3_stock = iq.parse_m3_stock_so_log(log_text)
    ois_zero_flagged = bool(
        ois_mode_vals
        and (0 in ois_mode_vals)
        and (not live_frames_vals or max(live_frames_vals) > 0)
    )
    jetsam_over_368mb = bool(
        m3_stock["peak_rss_kb"] is not None and m3_stock["peak_rss_kb"] >= iq.JETSAM_PEAK_CEILING_KB
    )
    return {
        "m4_ok_events": m4_ok,
        "m3_ok_events": m3_ok,
        "sw_fallback_events": sw_fallback,
        "dcam_hw_errors": dcam_err,
        "crash_markers": crashes,
        "af_telemetry_events": af_focus,
        "iso_range": [min(iso_vals), max(iso_vals)] if iso_vals else None,
        "adrc_range": [round(min(adrc_vals), 2), round(max(adrc_vals), 2)] if adrc_vals else None,
        "exp_delay_vals": exp_delay_vals,
        "ois_mode_vals": ois_mode_vals,
        "ois_zero_flagged": ois_zero_flagged,
        "used_stock_so_enforced": m3_stock["used_stock_so_enforced"],
        "used_stock_so_ok_events": m3_stock["used_stock_so_ok_events"],
        "used_stock_so_bypass_events": m3_stock["used_stock_so_bypass_events"],
        "silent_downgrade_events": m3_stock["silent_downgrade_events"],
        "peak_rss_kb": m3_stock["peak_rss_kb"],
        "peak_rss_mb": m3_stock["peak_rss_mb"],
        "jetsam_over_368mb": jetsam_over_368mb,
        "log_healthy": (
            dcam_err == 0
            and crashes == 0
            and m3_stock["used_stock_so_enforced"]
            and not jetsam_over_368mb
        ),
    }


def discover_wave_captures(wave_dir: pathlib.Path) -> Dict[str, List[pathlib.Path]]:
    """Scan a pulled wave folder and bucket newest captures per lens class."""
    buckets: Dict[str, List[pathlib.Path]] = {"0.5x": [], "1x": [], "2x": [], "udc": []}
    if not wave_dir.exists():
        return buckets
    files = sorted(
        (p for p in wave_dir.iterdir() if p.is_file() and p.suffix.lower() in IMAGE_EXTS),
        key=lambda p: (p.stat().st_mtime, p.name),
    )
    for p in files:
        # Read EXIF lightly without decoding pixel arrays if filename already resolves
        lens = classify_lens_from_file(p)
        if lens == "1x" and not any(k in p.name.lower() for k in ("1x", "main", "wide", "sid0")):
            try:
                _, exif = iq.load_image_rgb(p)
                lens = classify_lens_from_file(p, exif)
            except Exception:
                pass
        buckets[lens].append(p)
    return buckets


def run_wave_pipeline(
    wave_dir: pathlib.Path,
    wave_name: str,
    out_dir: pathlib.Path,
    ref_1x: Optional[pathlib.Path] = None,
    udc_ref: Optional[pathlib.Path] = None,
    baseline_json: Optional[pathlib.Path] = None,
    log_file: Optional[pathlib.Path] = None,
    make_blind: bool = True,
    crop_size: int = 512,
    seed: Optional[int] = None,
    video_path: Optional[pathlib.Path] = None,
    video_mode: str = "standard",
    live_verify_json: Optional[pathlib.Path] = None,
    exif_audit: bool = False,
    require_p3: bool = False,
    expect_lens: Optional[str] = None,
    parity_5stage_manifest: Optional[pathlib.Path] = None,
    golden_raw_dir: Optional[pathlib.Path] = None,
    golden_raw_manifest: Optional[pathlib.Path] = None,
    require_ois_closed_loop: bool = False,
    stock_parity_gates: bool = False,
) -> Dict[str, Any]:
    """Execute the full automated wave evaluation & verdict pipeline."""
    out_dir.mkdir(parents=True, exist_ok=True)
    buckets = discover_wave_captures(wave_dir)
    selected: Dict[str, pathlib.Path] = {k: v[-1] for k, v in buckets.items() if v}
    do_exif = bool(exif_audit or require_p3 or expect_lens)

    verdict: Dict[str, Any] = {
        "wave_name": wave_name,
        "wave_dir": str(wave_dir),
        "selected_captures": {k: str(v) for k, v in selected.items()},
        "telemetry_log": None,
        "eval_1x": None,
        "exif_audit": None,
        "regression_diff": None,
        "multicam": None,
        "blind_package": None,
        "stock_parity_5stage": None,
        "golden_raw": None,
        "hard_parity_gates": None,
        "warnings": [],
        "gate_failures": [],
        "overall_pass": True,
    }
    md_sections: List[str] = [f"# Automated Camera Wave Verdict — `{wave_name}`"]

    # 1. Optional telemetry log check (with Wave 40 fail-closed USED_STOCK_SO & Jetsam <368 MiB gates)
    log_text_raw = ""
    if log_file is not None and log_file.exists():
        log_text_raw = log_file.read_text(encoding="utf-8", errors="replace")
        tinfo = parse_camera_telemetry_log(log_text_raw)
        verdict["telemetry_log"] = tinfo
        if tinfo["dcam_hw_errors"] > 0 or tinfo["crash_markers"] > 0:
            verdict["gate_failures"].append(
                f"LOG_ERRORS(dcam={tinfo['dcam_hw_errors']}, crashes={tinfo['crash_markers']})"
            )
        if not tinfo["used_stock_so_enforced"]:
            verdict["gate_failures"].append(
                f"STOCK_SO_BYPASSED_FAIL_CLOSED(bypass={tinfo['used_stock_so_bypass_events']}, silent={tinfo['silent_downgrade_events']})"
            )
        if tinfo["jetsam_over_368mb"]:
            verdict["gate_failures"].append(
                f"CAM3AD_JETSAM_OVER_368MB(peak_rss_mb={tinfo['peak_rss_mb']})"
            )
        if tinfo["ois_zero_flagged"]:
            verdict["warnings"].append(f"ois_mode_zero_flagged(ois_mode_vals={tinfo['ois_mode_vals']})")
            if require_ois_closed_loop:
                verdict["gate_failures"].append("OIS_MODE_ZERO_STRICT_FAIL")
        md_sections.append(
            f"### Telemetry Log Health (`{log_file.name}`)\n"
            f"- `M4_OK={tinfo['m4_ok_events']}`, `M3_OK={tinfo['m3_ok_events']}`, "
            f"`USED_STOCK_SO_Enforced={tinfo['used_stock_so_enforced']}` (`ok={tinfo['used_stock_so_ok_events']}`, `bypass={tinfo['used_stock_so_bypass_events']}`), "
            f"`OIS_Flagged={tinfo['ois_zero_flagged']}`, `PeakRSS={tinfo['peak_rss_mb']}MiB`, "
            f"`SW_Fallback={tinfo['sw_fallback_events']}`, `DCAM_HW_Err={tinfo['dcam_hw_errors']}`, "
            f"`CrashMarkers={tinfo['crash_markers']}`, `ISO={tinfo['iso_range']}`, `ADRC={tinfo['adrc_range']}`"
        )

    # 2. Optional EXIF & Display P3 metadata completeness audit across selected captures
    if do_exif and selected:
        exif_targets = [selected[k] for k in ("0.5x", "1x", "2x", "udc") if k in selected]
        exif_rep = iq.evaluate_exif_audit(exif_targets, require_p3=require_p3, expect_lens=expect_lens)
        (out_dir / "exif_audit.json").write_text(
            json.dumps(exif_rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
        )
        verdict["exif_audit"] = exif_rep
        md_sections.append(iq.format_exif_audit_markdown(exif_rep))
        if not exif_rep["overall_pass"]:
            verdict["gate_failures"].append(
                f"EXIF_AUDIT_FAIL({exif_rep['failed_count']}/{exif_rep['file_count']} failed, score={exif_rep['mean_exif_score_10']:.2f})"
            )

    # 3. 1x Main reference parity + optional --blind-out + optional --compare regression diff
    eval_1x_path = out_dir / "eval_1x.json"
    if "1x" in selected and ref_1x is not None and ref_1x.exists():
        blind_dir = (out_dir / "blind_audit") if make_blind else None
        key_path = (out_dir / "blind_audit_SEALED_KEY.json") if make_blind else None
        mlist, binfo = iq.evaluate_scene(
            {"label": "AndroidStock_1x", "path": str(ref_1x)},
            [{"label": wave_name, "path": str(selected["1x"])}],
            blind_out=blind_dir,
            key_out=key_path,
            crop_size=crop_size,
            seed=seed,
        )
        e1x_payload = {
            "reference": "AndroidStock_1x",
            "samples": [iq.asdict(m) for m in mlist],
            "blind_package": binfo,
        }
        eval_1x_path.write_text(
            json.dumps(e1x_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
        )
        verdict["eval_1x"] = e1x_payload
        verdict["blind_package"] = binfo
        md_sections.append("### 1x Main Parity vs Android Stock\n" + iq.format_markdown_table(mlist, "AndroidStock_1x"))

        if stock_parity_gates and len(mlist) >= 2:
            t_rss_mb = verdict["telemetry_log"].get("peak_rss_mb") if isinstance(verdict.get("telemetry_log"), dict) else None
            hg = iq.evaluate_hard_parity_gates(mlist[1], ref_metrics=mlist[0], cam3ad_peak_rss_mb=t_rss_mb)
            (out_dir / "hard_parity_gates.json").write_text(
                json.dumps(hg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
            )
            verdict["hard_parity_gates"] = hg
            if not hg["overall_pass"]:
                verdict["gate_failures"].append(f"HARD_PARITY_GATES_FAIL({hg['checks_failed']} failed)")

        if baseline_json is not None and baseline_json.exists():
            base_payload = json.loads(baseline_json.read_text(encoding="utf-8"))
            diff = iq.compare_reports(
                base_payload,
                e1x_payload,
                exif_audit=do_exif,
                require_p3=require_p3,
                expect_lens=expect_lens,
                cand_exif_payload=verdict.get("exif_audit"),
                stock_parity_gates=stock_parity_gates,
            )
            (out_dir / "regression_diff.json").write_text(
                json.dumps(diff, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
            )
            verdict["regression_diff"] = diff
            md_sections.append(iq.format_compare_markdown(diff))
            if not diff["overall_pass"]:
                verdict["gate_failures"].append(f"REGRESSION_DIFF_FAIL({diff['summary']['failed']} failed)")

    # 3. MultiCam cross-lens consistency (whenever >=2 rear lenses or UDC present)
    lens_specs: List[Dict[str, Any]] = []
    for k in ("0.5x", "1x", "2x", "udc"):
        if k in selected:
            lens_specs.append(iq.parse_lens_spec(f"{k}={selected[k]}"))
    rear_cnt = sum(1 for e in lens_specs if e["role"] == "rear")
    if rear_cnt >= 2 or any(e["role"] == "front" for e in lens_specs):
        mc = iq.evaluate_multicam(lens_specs, udc_ref_path=udc_ref)
        (out_dir / "multicam.json").write_text(json.dumps(mc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        verdict["multicam"] = mc
        md_sections.append(iq.format_multicam_markdown(mc))
        if not mc["overall_pass"]:
            verdict["gate_failures"].append(f"MULTICAM_FAIL(score={mc['multicam_score_10']:.2f})")

    # 4. Optional video stream audit (explicit --video or newest .mov/.mp4 in wave_dir)
    vpath = video_path
    if vpath is None and wave_dir.exists():
        vids = sorted(
            (p for p in wave_dir.iterdir() if p.is_file() and p.suffix.lower() in VIDEO_EXTS),
            key=lambda p: (p.stat().st_mtime, p.name),
        )
        if vids:
            vpath = vids[-1]
    verdict["video"] = None
    if vpath is not None and vpath.exists():
        vrep = iq.evaluate_video(vpath, video_mode=video_mode)
        (out_dir / "video_audit.json").write_text(json.dumps(vrep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        verdict["video"] = vrep
        md_sections.append(iq.format_video_markdown(vrep))
        if not vrep["overall_pass"]:
            verdict["gate_failures"].append(f"VIDEO_FAIL(score={vrep['video_score_10']:.2f})")

    if (
        not selected
        and verdict["video"] is None
        and parity_5stage_manifest is None
        and golden_raw_dir is None
        and golden_raw_manifest is None
    ):
        verdict["gate_failures"].append("NO_CAPTURES_FOUND")

    # 4b. Optional Stock-Parity 5-Stage White-Box Diff (`nx789j.cam.parity5.v1`)
    if parity_5stage_manifest is not None and parity_5stage_manifest.exists():
        p5_man = json.loads(parity_5stage_manifest.read_text(encoding="utf-8"))
        p5_rep = iq.evaluate_stock_parity_5stage(
            p5_man,
            cand_log=log_text_raw,
            require_ois_closed_loop=require_ois_closed_loop,
            require_hard_metrics=stock_parity_gates,
        )
        (out_dir / "stock_parity_5stage.json").write_text(
            json.dumps(p5_rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
        )
        verdict["stock_parity_5stage"] = p5_rep
        verdict["warnings"].extend(p5_rep.get("warnings") or [])
        md_sections.append(iq.format_stock_parity_5stage_markdown(p5_rep))
        if not p5_rep["overall_pass"]:
            verdict["gate_failures"].append(f"STOCK_PARITY_5STAGE_FAIL({p5_rep['checks_failed']} failed)")

    # 4c. Optional Golden-RAW Same-Input Replay Suite (`nx789j.cam.golden_raw.v1`)
    if (golden_raw_manifest is not None and golden_raw_manifest.exists()) or (
        golden_raw_dir is not None and golden_raw_dir.exists()
    ):
        gr_scenes: List[Dict[str, Any]] = []
        if golden_raw_manifest is not None and golden_raw_manifest.exists():
            mobj = json.loads(golden_raw_manifest.read_text(encoding="utf-8"))
            raw_list = (
                mobj.get("scenes")
                if isinstance(mobj, dict) and isinstance(mobj.get("scenes"), list)
                else (mobj if isinstance(mobj, list) else ([mobj] if isinstance(mobj, dict) else []))
            )
            base_dir = golden_raw_manifest.parent
            for item in raw_list:
                if not isinstance(item, dict):
                    continue
                sp_copy = dict(item)
                for pk in ("stock_pack", "ios_pack", "stock_image", "ios_image"):
                    if sp_copy.get(pk) and not pathlib.Path(sp_copy[pk]).is_absolute():
                        sp_copy[pk] = str((base_dir / sp_copy[pk]).resolve())
                gr_scenes.append(sp_copy)
        elif golden_raw_dir is not None and golden_raw_dir.exists():
            gr_scenes = grr.discover_golden_raw_suite_dir(golden_raw_dir)
        gr_rep = grr.run_golden_raw_suite(
            gr_scenes,
            require_ois_closed_loop=require_ois_closed_loop,
            require_hard_metrics=True,
            wave_name=wave_name,
        )
        (out_dir / "golden_raw_report.json").write_text(
            json.dumps(gr_rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
        )
        (out_dir / "golden_raw_report.csv").write_text(
            grr.format_golden_raw_csv(gr_rep), encoding="utf-8", newline="\n"
        )
        gr_md = grr.format_golden_raw_markdown(gr_rep, title=f"Golden-RAW 5-Stage Replay — {wave_name}")
        (out_dir / "golden_raw_report.md").write_text(gr_md, encoding="utf-8", newline="\n")
        (out_dir / "golden_raw_report.html").write_text(
            grr.render_golden_raw_html(gr_rep, title=f"NX789J Golden-RAW Replay — {wave_name}"),
            encoding="utf-8",
            newline="\n",
        )
        verdict["golden_raw"] = gr_rep
        verdict["warnings"].extend(gr_rep.get("warnings") or [])
        md_sections.append(gr_md)
        if not gr_rep["overall_pass"]:
            verdict["gate_failures"].append(
                f"GOLDEN_RAW_REPLAY_FAIL(red={gr_rep['scenes_red']}, same_raw={gr_rep['same_raw_verified']}, stock_so={gr_rep['stock_so_enforced']})"
            )

    # 5. Automated root-cause triage correlation across all collected reports + log
    triage = iq.correlate_triage_suspects([verdict], log_text=log_text_raw)
    verdict["triage"] = triage
    if triage["suspect_count"] > 0:
        (out_dir / "triage.json").write_text(json.dumps(triage, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        md_sections.append(iq.format_triage_markdown(triage))

    # Optional live-camera contract report (`verify_cam_live.py`, schema=nx789j.cam.verify.v1)
    verdict["live_verify"] = None
    if live_verify_json is not None and live_verify_json.exists():
        lv_obj = json.loads(live_verify_json.read_text(encoding="utf-8"))
        verdict["live_verify"] = lv_obj
        if lv_obj.get("verdict") != "PASS":
            verdict["gate_failures"].append(f"LIVE_CAM_VERIFY_FAIL({lv_obj.get('checks_failed', 0)} failed)")

    verdict["overall_pass"] = len(verdict["gate_failures"]) == 0
    banner = "**PASS (PROMOTE)**" if verdict["overall_pass"] else f"**FAIL (HOLD: {', '.join(verdict['gate_failures'])})**"
    md_sections.insert(1, f"**Verdict**: {banner}\n- Selected lenses: `{verdict['selected_captures']}`")
    md_text = "\n\n".join(md_sections) + "\n"

    (out_dir / "wave_verdict.md").write_text(md_text, encoding="utf-8", newline="\n")
    (out_dir / "wave_verdict.json").write_text(
        json.dumps(verdict, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )

    # 6. Single-file offline HTML morning dashboard
    dash_inputs: List[Tuple[str, Dict[str, Any]]] = [(wave_name, verdict)]
    if isinstance(verdict.get("live_verify"), dict):
        dash_inputs.append(("live_verify", verdict["live_verify"]))
    if isinstance(verdict.get("exif_audit"), dict):
        dash_inputs.append(("exif_audit", verdict["exif_audit"]))
    dash_bundle = iq.build_dashboard_bundle(dash_inputs, log_text=log_text_raw)
    (out_dir / "dashboard.html").write_text(
        iq.render_dashboard_html(dash_bundle, title=f"NX789J Camera Wave Dashboard — {wave_name}"),
        encoding="utf-8",
        newline="\n",
    )

    verdict["markdown"] = md_text
    return verdict


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Automated wave capture -> IQ evaluation & regression gate bridge")
    ap.add_argument("--wave-dir", type=pathlib.Path, required=True, help="Directory containing pulled wave captures")
    ap.add_argument("--wave-name", required=True, help="Wave identifier (e.g. v58-wave6)")
    ap.add_argument("--out-dir", type=pathlib.Path, required=True, help="Output directory for verdict, JSON, and blind crops")
    ap.add_argument("--ref-1x", type=pathlib.Path, help="Same-scene Android Stock 1x reference photo")
    ap.add_argument("--udc-ref", type=pathlib.Path, help="Optional Android Stock Front UDC reference photo")
    ap.add_argument("--baseline-json", type=pathlib.Path, help="Prior wave eval_1x.json or wave_verdict.json for --compare regression gating")
    ap.add_argument("--log-file", type=pathlib.Path, help="Optional pulled cam3ad/dcam log file for telemetry health check")
    ap.add_argument("--no-blind", action="store_true", help="Skip generating anonymized blind-audit crops")
    ap.add_argument("--crop-size", type=int, default=512, help="1:1 crop size for blind package (default: 512)")
    ap.add_argument("--seed", type=int, default=None, help="Optional shuffle seed for blind audit")
    ap.add_argument("--video", type=pathlib.Path, help="Optional video clip or frame dir to audit alongside photos")
    ap.add_argument("--video-mode", choices=("standard", "zoom_ramp"), default="standard", help="Video audit profile")
    ap.add_argument("--live-verify", type=pathlib.Path, help="Optional verify_cam_live.py JSON verdict to gate & include in dashboard")
    ap.add_argument("--exif-audit", action="store_true", help="Audit EXIF & Display P3 metadata on selected captures, persist exif_audit.json, and gate --compare")
    ap.add_argument("--require-p3", action="store_true", help="Require Display P3 ICC/nclx profile in --exif-audit (implies --exif-audit)")
    ap.add_argument("--expect-lens", choices=("0.5x", "1x", "2x", "udc"), default=None, help="Verify focal length matches expected lens in --exif-audit (implies --exif-audit)")
    ap.add_argument("--parity-5stage", type=pathlib.Path, help="Optional Stock-Parity 5-Stage manifest JSON (nx789j.cam.parity5.v1) with fail-closed USED_STOCK_SO gate")
    ap.add_argument("--golden-raw-dir", type=pathlib.Path, help="Optional Golden-RAW suite directory (<dir>/<scene>/{stock,ios}) for same-input 5-stage replay")
    ap.add_argument("--golden-raw-manifest", type=pathlib.Path, help="Optional Golden-RAW multi-scene manifest JSON for same-input 5-stage replay")
    ap.add_argument("--require-ois-closed-loop", action="store_true", help="Fail closed when main sensor ois_mode=0 (default: flagged warning)")
    ap.add_argument("--stock-parity-gates", action="store_true", help="Enforce Iron Law 3/4 objective hard metric gates (SSIM/dE00/white-text/stroke/sharpness/noise/Jetsam)")
    ap.add_argument("--fail-on-regression", action="store_true", help="Exit 2 if any verdict gate fails")
    args = ap.parse_args(argv)

    v = run_wave_pipeline(
        wave_dir=args.wave_dir,
        wave_name=args.wave_name,
        out_dir=args.out_dir,
        ref_1x=args.ref_1x,
        udc_ref=args.udc_ref,
        baseline_json=args.baseline_json,
        log_file=args.log_file,
        make_blind=not args.no_blind,
        crop_size=args.crop_size,
        seed=args.seed,
        video_path=args.video,
        video_mode=args.video_mode,
        live_verify_json=args.live_verify,
        exif_audit=args.exif_audit,
        require_p3=args.require_p3,
        expect_lens=args.expect_lens,
        parity_5stage_manifest=args.parity_5stage,
        golden_raw_dir=args.golden_raw_dir,
        golden_raw_manifest=args.golden_raw_manifest,
        require_ois_closed_loop=args.require_ois_closed_loop,
        stock_parity_gates=args.stock_parity_gates,
    )
    print(v["markdown"])
    if args.fail_on_regression and not v["overall_pass"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
