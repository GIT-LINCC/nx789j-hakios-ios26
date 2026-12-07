#!/usr/bin/env python3
"""Golden-RAW Same-Input Replay & 5-Stage White-Box Traffic-Light Orchestrator.

Implements CAMERA_STOCK_PARITY_RULES.md Iron Law 3 (Golden RAW Same-Input Replay +
5-Stage White-Box Diff + 7 Objective Hard Metric Gates) in strictly read-only mode
on input reference packs and candidate outputs.

Consumes:
  - Stock Android reference pack(s): [RAW + HEIC/PNG/JPEG + camx_3a_ofe_ipe.json]
  - iOS cam3ad same-RAW candidate pack(s): [same RAW (or raw_sha256) + HEIC/PNG/JPEG +
    cam3ad_3a_ofe_ipe.json / cam3ad.log / hw.nx789j_cam_stats]

Enforces:
  - Byte-exact RAW input SHA-256 identity (zero hand-shake/scene/lighting drift)
  - Stage 1 (Capture, sensor exp_delay N+2/N+1, OIS ois_mode closed-loop & flagging)
  - Stage 2 (Stock 3A R/B/CCT/ADRC < 1.0% relative error)
  - Stage 3 (M3 Multi-Frame MANDATORY fail-closed USED_STOCK_SO (0x08) == 1 & Jetsam < 368 MiB)
  - Stage 4 (M4 OFE+IPE parameter pack recursive diff: usecase/mask/LTM/GTM/Demosaic/ANR/ASF)
  - Stage 5 (Display P3 color space & EXIF completeness)
  - 7 Hard Objective IQ Gates (SSIM >= 0.92, dE00 < 2.5, white-text >=253 clip diff < 0.5%,
    stroke peak-valley contrast >= 90%, sharpness 0.90x~1.10x, dark noise <= 1.15x, Jetsam < 368 MiB)

Emits:
  - Archivable JSON (`schema="nx789j.cam.golden_raw.v1"`, `readonly=true`)
  - Pure-LF RFC-4180 CSV ledger (`golden_raw_report.csv`)
  - Concise Markdown traffic-light report (`GREEN` / `YELLOW` / `RED`)
  - Zero-CDN self-contained offline HTML5 traffic-light report (strict `html.escape`, pure LF)
  - Tamper-evident signed bundle (`--export-bundle` / `--verify-bundle` with Gate 8 JSON<->CSV parity)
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
import sys
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

THIS_DIR = pathlib.Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import eval_iq as iq  # noqa: E402

GOLDEN_RAW_SCHEMA = "nx789j.cam.golden_raw.v1"
GOLDEN_RAW_BUNDLE_SCHEMA = "nx789j.cam.golden_raw_bundle.v1"
GOLDEN_RAW_BUNDLE_VERIFY_SCHEMA = "nx789j.cam.golden_raw_bundle_verify.v1"

CANONICAL_GOLDEN_SCENES = (
    "dark_screen_white_text",
    "strong_backlight_window",
    "indoor_standard",
    "low_light_night",
    "macro_text",
    "zoom_2x_isz",
)

RAW_EXTS = {".raw10", ".raw16", ".raw", ".bin", ".dng", ".npy"}
IMAGE_EXTS = {".heic", ".heif", ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".webp"}

GOLDEN_RAW_CSV_FIELDS = [
    "scene", "sensor", "raw_sha256", "same_raw_verified",
    "stage1_light", "stage2_light", "stage3_light", "stage4_light", "stage5_light",
    "hard_light", "overall_light",
    "used_stock_so", "ois_mode", "ois_flagged", "exp_delay",
    "ssim", "delta_e00_max", "white_text_clip_diff_pct", "stroke_contrast_ratio",
    "sharpness_ratio", "dark_noise_ratio", "peak_rss_mb",
    "verdict",
]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _compute_raw_bundle_sha256(raw_paths: Sequence[pathlib.Path]) -> Optional[str]:
    """Compute deterministic composite SHA-256 across one or more ordered RAW frame files."""
    files = [p for p in raw_paths if p is not None and p.is_file()]
    if not files:
        return None
    if len(files) == 1:
        return _sha256_file(files[0])
    h = hashlib.sha256()
    for p in sorted(files, key=lambda x: x.name):
        h.update(p.name.encode("utf-8"))
        h.update(b"\x00")
        h.update(_sha256_file(p).encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


def _discover_pack_artifacts(pack_dir: pathlib.Path) -> Dict[str, Any]:
    """Auto-discover RAW frames, output photo, 3A/OFE/IPE JSON, and optional logs in a pack directory."""
    raws: List[pathlib.Path] = []
    images: List[pathlib.Path] = []
    meta_json: Optional[pathlib.Path] = None
    hard_json: Optional[pathlib.Path] = None
    log_files: List[pathlib.Path] = []
    if pack_dir.is_dir():
        for p in sorted(pack_dir.iterdir(), key=lambda x: x.name):
            if not p.is_file():
                continue
            low = p.name.lower()
            suf = p.suffix.lower()
            if suf in RAW_EXTS:
                raws.append(p)
            elif suf in IMAGE_EXTS:
                images.append(p)
            elif suf == ".json":
                if any(k in low for k in ("camx", "3a", "ofe", "ipe", "cam3ad", "meta", "parity")):
                    if meta_json is None or "camx" in low or "3a_ofe_ipe" in low:
                        meta_json = p
                elif any(k in low for k in ("hard", "metrics", "eval")):
                    hard_json = p
                elif meta_json is None:
                    meta_json = p
            elif suf in (".log", ".txt"):
                if "sha256" not in low:
                    log_files.append(p)
    return {
        "raw_files": raws,
        "image_file": images[-1] if images else None,
        "meta_json": meta_json,
        "hard_json": hard_json,
        "log_files": log_files,
    }


def _normalize_camx_3a_ofe_ipe_doc(doc: Dict[str, Any], log_text: str = "") -> Dict[str, Any]:
    """Normalize either structured stage1..stage5 JSON or flat camx_3a_ofe_ipe.json (+ log fallback) into 5-stage blocks."""
    out: Dict[str, Dict[str, Any]] = {
        "stage1": {}, "stage2": {}, "stage3": {}, "stage4": {}, "stage5": {}, "hard_metrics": {},
    }
    if isinstance(doc.get("stage1"), dict):
        s1_in = doc["stage1"].get("cand") if isinstance(doc["stage1"].get("cand"), dict) else doc["stage1"]
        out["stage1"] = dict(s1_in)
    else:
        cap = doc.get("capture") if isinstance(doc.get("capture"), dict) else doc
        for k in ("sensor", "live_sensor", "exp_delay", "ois_mode", "et_ms", "iso", "analog_gain", "frame_exp_ratio", "vcm_dac", "live_frames", "pd_frames", "live_err", "pd_err", "dma_held", "ips_crashes"):
            if k in cap:
                out["stage1"][k] = cap[k]

    if isinstance(doc.get("stage2"), dict):
        s2_in = doc["stage2"].get("cand") if isinstance(doc["stage2"].get("cand"), dict) else doc["stage2"]
        out["stage2"] = dict(s2_in)
    else:
        blk3a = doc.get("3a") or doc.get("camx_3a") or doc.get("stats_3a") or {}
        if isinstance(blk3a, dict):
            for k in ("r_gain", "b_gain", "cct", "adrc", "ccm", "lux"):
                if k in blk3a:
                    out["stage2"][k] = blk3a[k]
        for k in ("r_gain", "b_gain", "cct", "adrc", "ccm"):
            if k in doc and k not in out["stage2"]:
                out["stage2"][k] = doc[k]

    if isinstance(doc.get("stage3"), dict):
        s3_in = doc["stage3"].get("cand") if isinstance(doc["stage3"].get("cand"), dict) else doc["stage3"]
        out["stage3"] = dict(s3_in)
    else:
        blk3 = doc.get("m3") or doc.get("multiframe") or {}
        if isinstance(blk3, dict):
            out["stage3"].update(blk3)
        for k in ("used_stock_so", "resp_flags", "peak_rss_mb", "peak_rss_kb", "svm_live_kb", "hl_clip_pct", "p99_9", "p99_99", "ocl_fallback", "silent_downgrade", "stock_so_rc", "mfnr_init_rc"):
            if k in doc and k not in out["stage3"]:
                out["stage3"][k] = doc[k]

    if isinstance(doc.get("stage4"), dict):
        s4_in = doc["stage4"].get("cand") if isinstance(doc["stage4"].get("cand"), dict) else doc["stage4"]
        out["stage4"] = dict(s4_in)
    else:
        blk4 = doc.get("ofe_ipe") or doc.get("m4") or doc.get("m4_ofe_ipe") or {}
        if isinstance(blk4, dict):
            out["stage4"].update(blk4)
        for k in ("usecase", "feature_mask", "LTM", "GTM", "Demosaic", "GAMMA", "ANR", "TF", "ASF", "ICA", "CVP", "BPS", "OFE", "IPE"):
            if k in doc and k not in out["stage4"]:
                out["stage4"][k] = doc[k]

    if isinstance(doc.get("stage5"), dict):
        s5_in = doc["stage5"].get("cand") if isinstance(doc["stage5"].get("cand"), dict) else doc["stage5"]
        out["stage5"] = dict(s5_in)
    else:
        blk5 = doc.get("encoding") or doc.get("color_exif") or {}
        if isinstance(blk5, dict):
            out["stage5"].update(blk5)
        for k in ("is_display_p3", "color_profile", "color_matrix", "codec", "exif", "exif_audit"):
            if k in doc and k not in out["stage5"]:
                out["stage5"][k] = doc[k]

    if isinstance(doc.get("hard_metrics"), dict):
        out["hard_metrics"] = dict(doc["hard_metrics"])

    # Enrich missing telemetry fields from raw cam3ad / dcam log if provided
    if log_text:
        if "exp_delay" not in out["stage1"]:
            m = re.search(r"\bexp_delay=(\d+)\b", log_text)
            if m:
                out["stage1"]["exp_delay"] = int(m.group(1))
        if "ois_mode" not in out["stage1"]:
            m = re.search(r"\bois_mode=(\d+)\b", log_text)
            if m:
                out["stage1"]["ois_mode"] = int(m.group(1))
        if "live_frames" not in out["stage1"]:
            m = re.search(r"\blive_frames=(\d+)\b", log_text)
            if m:
                out["stage1"]["live_frames"] = int(m.group(1))
        if "pd_frames" not in out["stage1"]:
            m = re.search(r"\bpd_frames=(\d+)\b", log_text)
            if m:
                out["stage1"]["pd_frames"] = int(m.group(1))
        if "r_gain" not in out["stage2"] or "b_gain" not in out["stage2"]:
            m_wb = re.search(r"\bwb=([0-9]+(?:\.[0-9]+)?)/(?:[0-9]+(?:\.[0-9]+)?/)?([0-9]+(?:\.[0-9]+)?)\b", log_text)
            if m_wb:
                out["stage2"].setdefault("r_gain", float(m_wb.group(1)))
                out["stage2"].setdefault("b_gain", float(m_wb.group(2)))
        if "cct" not in out["stage2"]:
            m_cct = re.search(r"\bcct=([0-9]+(?:\.[0-9]+)?)K?\b", log_text, re.I)
            if m_cct:
                out["stage2"]["cct"] = float(m_cct.group(1))
        if "adrc" not in out["stage2"]:
            m_drc = re.search(r"\b(?:adrc|drc)=([0-9]+(?:\.[0-9]+)?)\b", log_text, re.I)
            if m_drc:
                out["stage2"]["adrc"] = float(m_drc.group(1))
        m3_log = iq.parse_m3_stock_so_log(log_text)
        if m3_log["m3_mf_events"] > 0 or m3_log["used_stock_so_bypass_events"] > 0:
            if "used_stock_so" not in out["stage3"]:
                out["stage3"]["used_stock_so"] = 1 if m3_log["used_stock_so_enforced"] else 0
            if "resp_flags" not in out["stage3"] and m3_log["flags_seen"]:
                out["stage3"]["resp_flags"] = m3_log["flags_seen"][-1]
        if "peak_rss_mb" not in out["stage3"] and "peak_rss_kb" not in out["stage3"] and m3_log["peak_rss_mb"] is not None:
            out["stage3"]["peak_rss_mb"] = m3_log["peak_rss_mb"]
    return out


def _stage_light(stage_ok: bool, has_warnings: bool = False) -> str:
    if not stage_ok:
        return "RED"
    return "YELLOW" if has_warnings else "GREEN"


def evaluate_golden_raw_scene(
    scene_name: str,
    stock_pack: Optional[pathlib.Path] = None,
    ios_pack: Optional[pathlib.Path] = None,
    *,
    stock_doc: Optional[Dict[str, Any]] = None,
    ios_doc: Optional[Dict[str, Any]] = None,
    stock_raw_sha256: Optional[str] = None,
    ios_raw_sha256: Optional[str] = None,
    ios_log_text: str = "",
    stock_image: Optional[pathlib.Path] = None,
    ios_image: Optional[pathlib.Path] = None,
    hard_metrics_override: Optional[Dict[str, Any]] = None,
    thresholds: Optional[iq.StockParity5Thresholds] = None,
    require_ois_closed_loop: bool = False,
    require_hard_metrics: bool = True,
    replay_fn: Optional[Callable[[pathlib.Path, pathlib.Path], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run one Golden-RAW same-input 5-stage white-box & hard-IQ replay audit."""
    s_art = _discover_pack_artifacts(stock_pack) if stock_pack is not None else {"raw_files": [], "image_file": None, "meta_json": None, "hard_json": None, "log_files": []}
    c_art = _discover_pack_artifacts(ios_pack) if ios_pack is not None else {"raw_files": [], "image_file": None, "meta_json": None, "hard_json": None, "log_files": []}

    # Optional replay callback (strictly into isolated ios_pack dir)
    rep_extra_log = ""
    rep_overrides: Optional[Dict[str, Any]] = None
    if replay_fn is not None and stock_pack is not None and ios_pack is not None:
        rep_out = replay_fn(stock_pack, ios_pack)
        if isinstance(rep_out, dict):
            if isinstance(rep_out.get("log_text"), str):
                rep_extra_log = rep_out["log_text"]
            rep_overrides = {k: v for k, v in rep_out.items() if k != "log_text"}
        c_art = _discover_pack_artifacts(ios_pack)

    s_raw_doc = dict(stock_doc) if stock_doc is not None else (
        json.loads(s_art["meta_json"].read_text(encoding="utf-8")) if s_art["meta_json"] is not None else {}
    )
    if ios_doc is not None:
        c_raw_doc = dict(ios_doc)
    else:
        c_raw_doc = json.loads(c_art["meta_json"].read_text(encoding="utf-8")) if c_art["meta_json"] is not None else {}
        if rep_overrides:
            c_raw_doc.update(rep_overrides)

    log_parts: List[str] = []
    if ios_log_text:
        log_parts.append(ios_log_text)
    if rep_extra_log:
        log_parts.append(rep_extra_log)
    for lf in c_art["log_files"]:
        log_parts.append(lf.read_text(encoding="utf-8", errors="replace"))
    combined_log = "\n".join(log_parts)

    # 1. Verify Same-RAW SHA-256 identity (eliminates hand-shake / lighting / focus variance!)
    s_sha = stock_raw_sha256 or s_raw_doc.get("raw_sha256") or _compute_raw_bundle_sha256(s_art["raw_files"])
    c_sha = ios_raw_sha256 or c_raw_doc.get("raw_sha256") or _compute_raw_bundle_sha256(c_art["raw_files"])
    if s_sha is None:
        same_raw_verified = False
        raw_detail = "missing Stock Golden RAW input / raw_sha256"
    elif c_sha is None:
        # When iOS pack replayed directly from stock_pack without duplicating the RAW bytes,
        # require explicit raw_sha256 attestation in ios_doc (fail closed if missing!)
        same_raw_verified = False
        raw_detail = f"missing iOS input RAW / raw_sha256 attestation (stock={str(s_sha)[:16]})"
    else:
        same_raw_verified = (str(s_sha).strip().lower() == str(c_sha).strip().lower())
        raw_detail = (
            f"sha256={str(s_sha)[:16]} (exact match)"
            if same_raw_verified
            else f"MISMATCH stock={str(s_sha)[:16]} != ios={str(c_sha)[:16]}"
        )

    # 2. Normalize Stock & iOS 5-stage parameter documents
    s_norm = _normalize_camx_3a_ofe_ipe_doc(s_raw_doc)
    c_norm = _normalize_camx_3a_ofe_ipe_doc(c_raw_doc, log_text=combined_log)

    # 3. Compute pixel-level hard metrics + Stage 5 EXIF/P3 from images when available
    s_img = stock_image or s_art["image_file"]
    c_img = ios_image or c_art["image_file"]
    hm: Dict[str, Any] = {}
    if isinstance(c_norm.get("hard_metrics"), dict):
        hm.update(c_norm["hard_metrics"])
    if c_art["hard_json"] is not None and not hm:
        try:
            hm_loaded = json.loads(c_art["hard_json"].read_text(encoding="utf-8"))
            if isinstance(hm_loaded, dict):
                hm.update(hm_loaded)
        except Exception:
            pass
    if hard_metrics_override:
        hm.update(hard_metrics_override)

    if s_img is not None and c_img is not None and s_img.is_file() and c_img.is_file() and iq.np is not None and iq.Image is not None:
        s_rgb, s_ex = iq.load_image_rgb(s_img)
        c_rgb, c_ex = iq.load_image_rgb(c_img)
        m_ref = iq.analyze_photo(s_rgb, "AndroidStock", str(s_img), s_ex)
        m_cand = iq.analyze_photo(c_rgb, f"iOS_{scene_name}", str(c_img), c_ex)
        iq.score_against_reference(m_ref, m_ref, s_rgb, s_rgb, is_self=True)
        iq.score_against_reference(m_cand, m_ref, c_rgb, s_rgb, is_self=False)
        for mk in (
            "ssim", "delta_e00_neutral", "delta_e00_shadow", "white_text_clip_diff_pct",
            "stroke_contrast_ratio", "sharpness_ratio_vs_ref", "dark_noise_ratio_vs_ref",
        ):
            val = getattr(m_cand, mk, None)
            if val is not None and mk not in hm:
                hm[mk] = val
        if "exif_audit" not in c_norm["stage5"] and "exif" not in c_norm["stage5"]:
            try:
                c_norm["stage5"]["exif_audit"] = iq.evaluate_single_exif(c_img, require_p3=True)
            except Exception:
                pass

    # 4. Run 5-stage white-box diff engine
    p5_manifest = {
        "stage1": {"ref": s_norm["stage1"], "cand": c_norm["stage1"]},
        "stage2": {"ref": s_norm["stage2"], "cand": c_norm["stage2"]},
        "stage3": {"ref": s_norm["stage3"], "cand": c_norm["stage3"]},
        "stage4": {"ref": s_norm["stage4"], "cand": c_norm["stage4"]},
        "stage5": {"ref": s_norm["stage5"], "cand": c_norm["stage5"]},
        "hard_metrics": hm,
    }
    p5 = iq.evaluate_stock_parity_5stage(
        p5_manifest,
        cand_log=combined_log,
        thresholds=thresholds,
        require_ois_closed_loop=require_ois_closed_loop,
        require_hard_metrics=require_hard_metrics,
    )

    checks = [{"name": "golden_raw_input_sha256_match", "pass": bool(same_raw_verified), "detail": raw_detail}] + list(p5["checks"])
    failures = list(p5["failures"])
    if not same_raw_verified:
        failures.insert(0, f"golden_raw_input_sha256_match: {raw_detail}")
    warnings = list(p5["warnings"])

    st = p5["stages"]
    s1_light = _stage_light(bool(st["stage1"]["pass"]), bool(st["stage1"].get("warnings")))
    s2_light = _stage_light(bool(st["stage2"]["pass"]))
    s3_light = _stage_light(bool(st["stage3"]["pass"]))
    s4_light = _stage_light(bool(st["stage4"]["pass"]))
    s5_light = _stage_light(bool(st["stage5"]["pass"]))
    hm_rep = p5.get("hard_metrics") or {}
    hard_ok = bool(hm_rep.get("overall_pass", not require_hard_metrics))
    hard_light = _stage_light(hard_ok)

    all_lights = [s1_light, s2_light, s3_light, s4_light, s5_light, hard_light]
    if (not same_raw_verified) or (not p5["overall_pass"]) or ("RED" in all_lights):
        overall_light = "RED"
    elif "YELLOW" in all_lights or warnings:
        overall_light = "YELLOW"
    else:
        overall_light = "GREEN"

    overall_pass = (overall_light != "RED")
    cp = sum(1 for c in checks if c["pass"])
    cf = len(checks) - cp
    hm_vals = hm_rep.get("values") if isinstance(hm_rep.get("values"), dict) else {}

    row = {
        "scene": scene_name,
        "sensor": st["stage1"].get("sensor"),
        "raw_sha256": str(s_sha)[:16] if s_sha else "",
        "same_raw_verified": bool(same_raw_verified),
        "stage1_light": s1_light,
        "stage2_light": s2_light,
        "stage3_light": s3_light,
        "stage4_light": s4_light,
        "stage5_light": s5_light,
        "hard_light": hard_light,
        "overall_light": overall_light,
        "used_stock_so": p5.get("used_stock_so"),
        "ois_mode": st["stage1"].get("ois_mode"),
        "ois_flagged": bool(p5.get("ois_flagged")),
        "exp_delay": st["stage1"].get("exp_delay"),
        "ssim": hm_vals.get("ssim"),
        "delta_e00_max": hm_vals.get("delta_e00_max"),
        "white_text_clip_diff_pct": hm_vals.get("white_text_clip_diff_pct"),
        "stroke_contrast_ratio": hm_vals.get("stroke_contrast_ratio"),
        "sharpness_ratio": hm_vals.get("sharpness_ratio"),
        "dark_noise_ratio": hm_vals.get("dark_noise_ratio"),
        "peak_rss_mb": st["stage3"].get("peak_rss_mb") if st["stage3"].get("peak_rss_mb") is not None else hm_vals.get("cam3ad_peak_rss_mb"),
        "verdict": "PASS" if overall_pass else "FAIL",
    }
    return {
        "scene": scene_name,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "overall_light": overall_light,
        "same_raw_verified": bool(same_raw_verified),
        "stock_raw_sha256": s_sha,
        "ios_raw_sha256": c_sha,
        "stock_so_enforced": bool(p5["stock_so_enforced"]),
        "ois_flagged": bool(p5["ois_flagged"]),
        "checks_passed": cp,
        "checks_failed": cf,
        "lights": {
            "stage1": s1_light, "stage2": s2_light, "stage3": s3_light,
            "stage4": s4_light, "stage5": s5_light, "hard_metrics": hard_light,
            "overall": overall_light,
        },
        "row": row,
        "parity5": p5,
        "checks": checks,
        "warnings": warnings,
        "failures": failures,
    }


def run_golden_raw_suite(
    scene_specs: Sequence[Dict[str, Any]],
    *,
    thresholds: Optional[iq.StockParity5Thresholds] = None,
    require_ois_closed_loop: bool = False,
    require_hard_metrics: bool = True,
    wave_name: str = "golden-raw",
) -> Dict[str, Any]:
    """Orchestrate Golden-RAW same-input replay across N scenes and aggregate traffic-light verdicts."""
    scenes: List[Dict[str, Any]] = []
    rows: List[Dict[str, Any]] = []
    all_warnings: List[str] = []
    all_failures: List[str] = []

    for idx, spec in enumerate(scene_specs):
        sname = str(spec.get("name") or f"scene_{idx + 1}")
        sp = pathlib.Path(spec["stock_pack"]) if spec.get("stock_pack") else None
        ip = pathlib.Path(spec["ios_pack"]) if spec.get("ios_pack") else None
        s_img = pathlib.Path(spec["stock_image"]) if spec.get("stock_image") else None
        c_img = pathlib.Path(spec["ios_image"]) if spec.get("ios_image") else None
        res = evaluate_golden_raw_scene(
            sname,
            stock_pack=sp,
            ios_pack=ip,
            stock_doc=spec.get("stock_doc"),
            ios_doc=spec.get("ios_doc"),
            stock_raw_sha256=spec.get("stock_raw_sha256"),
            ios_raw_sha256=spec.get("ios_raw_sha256"),
            ios_log_text=str(spec.get("ios_log_text") or ""),
            stock_image=s_img,
            ios_image=c_img,
            hard_metrics_override=spec.get("hard_metrics"),
            thresholds=thresholds,
            require_ois_closed_loop=bool(spec.get("require_ois_closed_loop", require_ois_closed_loop)),
            require_hard_metrics=bool(spec.get("require_hard_metrics", require_hard_metrics)),
            replay_fn=spec.get("replay_fn"),
        )
        scenes.append(res)
        rows.append(res["row"])
        for w in res["warnings"]:
            all_warnings.append(f"[{sname}] {w}")
        for f in res["failures"]:
            all_failures.append(f"[{sname}] {f}")

    if not scenes:
        all_failures.append("NO_GOLDEN_RAW_SCENES_PROVIDED")

    n_green = sum(1 for s in scenes if s["overall_light"] == "GREEN")
    n_yellow = sum(1 for s in scenes if s["overall_light"] == "YELLOW")
    n_red = sum(1 for s in scenes if s["overall_light"] == "RED")
    same_raw_all = bool(scenes) and all(s["same_raw_verified"] for s in scenes)
    stock_so_all = bool(scenes) and all(s["stock_so_enforced"] for s in scenes)
    ois_flagged_any = any(s["ois_flagged"] for s in scenes)
    cp = sum(int(s["checks_passed"]) for s in scenes)
    cf = sum(int(s["checks_failed"]) for s in scenes)
    if not scenes:
        cf = 1
    overall_pass = bool(scenes) and n_red == 0 and same_raw_all and stock_so_all
    overall_light = "RED" if not overall_pass else ("YELLOW" if n_yellow > 0 else "GREEN")

    return {
        "schema": GOLDEN_RAW_SCHEMA,
        "readonly": True,
        "mode": "golden-raw-replay",
        "wave_name": wave_name,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "overall_light": overall_light,
        "same_raw_verified": same_raw_all,
        "stock_so_enforced": stock_so_all,
        "ois_flagged": ois_flagged_any,
        "scenes_total": len(scenes),
        "scenes_green": n_green,
        "scenes_yellow": n_yellow,
        "scenes_red": n_red,
        "checks_passed": cp,
        "checks_failed": cf,
        "warnings": all_warnings,
        "failures": all_failures,
        "rows": rows,
        "scenes": scenes,
    }


def discover_golden_raw_suite_dir(suite_dir: pathlib.Path) -> List[Dict[str, Any]]:
    """Auto-discover `<suite_dir>/<scene>/{stock,ios}` scene folders in deterministic order."""
    specs: List[Dict[str, Any]] = []
    if not suite_dir.is_dir():
        return specs
    for sub in sorted(p for p in suite_dir.iterdir() if p.is_dir()):
        stock_dir = sub / "stock"
        ios_dir = sub / "ios"
        if not stock_dir.is_dir():
            stock_dir = sub / "android_stock"
        if not ios_dir.is_dir():
            ios_dir = sub / "ios_cam3ad"
        if stock_dir.is_dir() and ios_dir.is_dir():
            specs.append({
                "name": sub.name,
                "stock_pack": str(stock_dir),
                "ios_pack": str(ios_dir),
            })
    return specs


def format_golden_raw_csv(report: Dict[str, Any]) -> str:
    """Serialize Golden-RAW 5-stage traffic-light matrix to pure-LF RFC-4180 CSV."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=GOLDEN_RAW_CSV_FIELDS, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for r in report.get("rows", []):
        writer.writerow(r)
    return buf.getvalue()


def format_golden_raw_markdown(report: Dict[str, Any], title: str = "NX789J Golden-RAW Same-Input 5-Stage Parity Report") -> str:
    """Format multi-scene Golden-RAW traffic-light matrix as concise Markdown."""
    ver = str(report.get("verdict") or "FAIL")
    ol = str(report.get("overall_light") or "RED")
    lines = [
        f"# {title}",
        f"- **Verdict**: **{ver} ({ol})** | **Schema**: `{report.get('schema', GOLDEN_RAW_SCHEMA)}` | "
        f"**Same-RAW**: `{report.get('same_raw_verified')}` | **USED_STOCK_SO**: `{report.get('stock_so_enforced')}` | "
        f"**Scenes**: `GREEN={report.get('scenes_green', 0)} YELLOW={report.get('scenes_yellow', 0)} RED={report.get('scenes_red', 0)}`",
        "",
        "| Scene | Sensor | RAW SHA | S1 (Cap/OIS) | S2 (3A<1%) | S3 (STOCK_SO) | S4 (OFE/IPE) | S5 (P3/EXIF) | Hard IQ | SSIM | dE00 | WT Clip | Stroke | RSS (MiB) | Overall |",
        "| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for r in report.get("rows", []):
        ssim_s = f"{r['ssim']:.3f}" if r.get("ssim") is not None else "-"
        de_s = f"{r['delta_e00_max']:.2f}" if r.get("delta_e00_max") is not None else "-"
        wt_s = f"{r['white_text_clip_diff_pct']:.2f}%" if r.get("white_text_clip_diff_pct") is not None else "-"
        st_s = f"{r['stroke_contrast_ratio']:.3f}" if r.get("stroke_contrast_ratio") is not None else "-"
        rss_s = f"{r['peak_rss_mb']:.1f}" if r.get("peak_rss_mb") is not None else "-"
        lines.append(
            f"| `{r['scene']}` | {r.get('sensor') or '-'} | `{(r.get('raw_sha256') or '-')[:10]}` | "
            f"**{r['stage1_light']}** | **{r['stage2_light']}** | **{r['stage3_light']}** | "
            f"**{r['stage4_light']}** | **{r['stage5_light']}** | **{r['hard_light']}** | "
            f"{ssim_s} | {de_s} | {wt_s} | {st_s} | {rss_s} | **{r['overall_light']}** |"
        )
    if report.get("warnings"):
        lines.extend(["", "## Warnings"])
        for w in report["warnings"]:
            lines.append(f"- `{w}`")
    if report.get("failures"):
        lines.extend(["", "## Blocking Failures"])
        for f in report["failures"]:
            lines.append(f"- `{f}`")
    return "\n".join(lines) + "\n"


def _svg_golden_raw_stage_bars(report: Dict[str, Any]) -> str:
    """Render zero-CDN inline SVG summary of per-stage GREEN/YELLOW/RED scene counts."""
    rows = report.get("rows") or []
    if not rows:
        return ""
    stages = [
        ("Stage 1: Cap/OIS", "stage1_light"),
        ("Stage 2: 3A <1%", "stage2_light"),
        ("Stage 3: STOCK_SO", "stage3_light"),
        ("Stage 4: OFE+IPE", "stage4_light"),
        ("Stage 5: P3/EXIF", "stage5_light"),
        ("7 Hard IQ Gates", "hard_light"),
    ]
    n = max(1, len(rows))
    w, h = 760, 26 * len(stages) + 34
    bar_x, bar_w = 175, 480
    elems = [
        f"<svg viewBox='0 0 {w} {h}' style='width:100%;max-width:{w}px;height:auto;display:block;' role='img' aria-label='Golden-RAW 5-stage traffic-light summary'>",
        f"<rect x='0' y='0' width='{w}' height='{h}' rx='8' fill='#0f172a'/>",
    ]
    for idx, (label, col) in enumerate(stages):
        y = 18 + idx * 26
        g = sum(1 for r in rows if r.get(col) == "GREEN")
        yw = sum(1 for r in rows if r.get(col) == "YELLOW")
        rd = sum(1 for r in rows if r.get(col) == "RED")
        gw = bar_w * g / float(n)
        yww = bar_w * yw / float(n)
        rdw = bar_w * rd / float(n)
        elems.append(f"<text x='{bar_x - 10}' y='{y + 13}' fill='#cbd5e1' font-size='11.5' text-anchor='end'>{html.escape(label)}</text>")
        cx = float(bar_x)
        if gw > 0:
            elems.append(f"<rect x='{cx:.1f}' y='{y}' width='{gw:.1f}' height='17' rx='3' fill='#22c55e'/>")
            cx += gw
        if yww > 0:
            elems.append(f"<rect x='{cx:.1f}' y='{y}' width='{yww:.1f}' height='17' rx='3' fill='#eab308'/>")
            cx += yww
        if rdw > 0:
            elems.append(f"<rect x='{cx:.1f}' y='{y}' width='{rdw:.1f}' height='17' rx='3' fill='#ef4444'/>")
        elems.append(f"<text x='{bar_x + bar_w + 10}' y='{y + 13}' fill='#94a3b8' font-size='11'>G:{g} Y:{yw} R:{rd}</text>")
    elems.append("</svg>")
    return "\n".join(elems)


def render_golden_raw_html(report: Dict[str, Any], title: str = "NX789J Golden-RAW Same-Input 5-Stage Parity Dashboard") -> str:
    """Render zero-CDN self-contained offline HTML5 Golden-RAW traffic-light dashboard (strict html.escape, pure LF)."""
    esc = lambda v: html.escape(str(v), quote=True)
    ol = str(report.get("overall_light") or "RED")
    badge_cls = "b-green" if ol == "GREEN" else ("b-yellow" if ol == "YELLOW" else "b-red")

    def _pill(light: str) -> str:
        cls = "p-g" if light == "GREEN" else ("p-y" if light == "YELLOW" else "p-r")
        return f"<span class='pill {cls}'>{esc(light)}</span>"

    t_rows: List[str] = []
    for r in report.get("rows", []):
        ssim_s = f"{r['ssim']:.3f}" if r.get("ssim") is not None else "-"
        de_s = f"{r['delta_e00_max']:.2f}" if r.get("delta_e00_max") is not None else "-"
        wt_s = f"{r['white_text_clip_diff_pct']:.2f}%" if r.get("white_text_clip_diff_pct") is not None else "-"
        st_s = f"{r['stroke_contrast_ratio']:.3f}" if r.get("stroke_contrast_ratio") is not None else "-"
        rss_s = f"{r['peak_rss_mb']:.1f}" if r.get("peak_rss_mb") is not None else "-"
        t_rows.append(
            f"<tr><td><code>{esc(r.get('scene', ''))}</code></td>"
            f"<td>{esc(r.get('sensor') or '-')}</td>"
            f"<td><code>{esc((r.get('raw_sha256') or '-')[:12])}</code></td>"
            f"<td>{_pill(str(r.get('stage1_light', 'RED')))}</td>"
            f"<td>{_pill(str(r.get('stage2_light', 'RED')))}</td>"
            f"<td>{_pill(str(r.get('stage3_light', 'RED')))}</td>"
            f"<td>{_pill(str(r.get('stage4_light', 'RED')))}</td>"
            f"<td>{_pill(str(r.get('stage5_light', 'RED')))}</td>"
            f"<td>{_pill(str(r.get('hard_light', 'RED')))}</td>"
            f"<td>{esc(ssim_s)}</td><td>{esc(de_s)}</td><td>{esc(wt_s)}</td><td>{esc(st_s)}</td><td>{esc(rss_s)}</td>"
            f"<td>{_pill(str(r.get('overall_light', 'RED')))}</td></tr>"
        )

    extra_sections: List[str] = []
    if report.get("warnings"):
        w_li = "".join(f"<li><code>{esc(w)}</code></li>" for w in report["warnings"])
        extra_sections.append(f"<section class='card'><h2>Warnings ({len(report['warnings'])})</h2><ul>{w_li}</ul></section>")
    if report.get("failures"):
        f_li = "".join(f"<li><code>{esc(f)}</code></li>" for f in report["failures"])
        extra_sections.append(f"<section class='card'><h2>Blocking Failures ({len(report['failures'])})</h2><ul>{f_li}</ul></section>")

    css = (
        "body{margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1240px;margin:0 auto;}header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px;}"
        "h1{margin:0;font-size:1.45rem;color:#f8fafc;}h2{margin:0 0 10px 0;font-size:1.02rem;color:#38bdf8;}"
        ".b-green{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;}"
        ".b-yellow{background:#713f12;color:#fde047;border:1px solid #eab308;padding:6px 14px;border-radius:999px;font-weight:700;}"
        ".b-red{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;}"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:16px;}"
        ".kpi{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:12px;}.kpi-l{font-size:0.74rem;color:#94a3b8;text-transform:uppercase;}"
        ".kpi-v{font-size:1.2rem;font-weight:700;margin-top:4px;color:#f8fafc;}.card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px;}"
        ".tbl{overflow-x:auto;}table{width:100%;border-collapse:collapse;font-size:0.82rem;}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #334155;}"
        "th{color:#94a3b8;background:#162033;}code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:0.82em;color:#cbd5e1;}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.72rem;font-weight:700;}"
        ".p-g{background:#14532d;color:#86efac;}.p-y{background:#713f12;color:#fde047;}.p-r{background:#7f1d1d;color:#fecaca;}"
        "footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:18px;}"
    )
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{esc(title)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{esc(title)}</h1><div>Schema: <code>{esc(report.get('schema', GOLDEN_RAW_SCHEMA))}</code> | "
        f"Wave: <code>{esc(report.get('wave_name', '-'))}</code> | Same-RAW: <code>{esc(report.get('same_raw_verified'))}</code> | "
        f"USED_STOCK_SO: <code>{esc(report.get('stock_so_enforced'))}</code></div></div>"
        f"<div class=\"{badge_cls}\">{esc(report.get('verdict', 'FAIL'))} ({esc(ol)})</div></header>\n"
        "<div class=\"kpis\">"
        f"<div class=\"kpi\"><div class=\"kpi-l\">Scenes (G/Y/R)</div><div class=\"kpi-v\">{int(report.get('scenes_green') or 0)} / {int(report.get('scenes_yellow') or 0)} / {int(report.get('scenes_red') or 0)}</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-l\">Checks (P/F)</div><div class=\"kpi-v\">{int(report.get('checks_passed') or 0)} / {int(report.get('checks_failed') or 0)}</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-l\">USED_STOCK_SO (0x08)</div><div class=\"kpi-v\">{'ENFORCED' if report.get('stock_so_enforced') else 'BYPASSED'}</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-l\">OIS Flagged</div><div class=\"kpi-v\">{'YES (ois_mode=0)' if report.get('ois_flagged') else 'NO (Closed-Loop)'}</div></div>"
        "</div>\n"
        f"<section class='card'><h2>Per-Stage Traffic-Light Distribution</h2>{_svg_golden_raw_stage_bars(report)}</section>\n"
        "<section class='card'><h2>5-Stage Golden-RAW Same-Input Matrix</h2><div class='tbl'><table>"
        "<thead><tr><th>Scene</th><th>Sensor</th><th>RAW SHA</th><th>S1</th><th>S2</th><th>S3</th><th>S4</th><th>S5</th><th>Hard</th><th>SSIM</th><th>dE00</th><th>WT Clip</th><th>Stroke</th><th>RSS</th><th>Overall</th></tr></thead>"
        "<tbody>" + "\n".join(t_rows) + "</tbody></table></div></section>\n"
        + "\n".join(extra_sections) + "\n"
        + "<footer>Generated offline by scripts/cam_eval/golden_raw_replay.py (zero external assets).</footer>\n"
        + "</div></body>\n</html>\n"
    )


def export_golden_raw_bundle(
    report: Dict[str, Any],
    bundle_dir: pathlib.Path,
    title: str = "NX789J Golden-RAW Same-Input 5-Stage Parity Dashboard",
) -> Dict[str, Any]:
    """Export self-contained tamper-evident pure-LF Golden-RAW bundle with Gate 8 JSON<->CSV parity."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    json_txt = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    (bundle_dir / "golden_raw_report.json").write_text(json_txt, encoding="utf-8", newline="\n")
    (bundle_dir / "golden_raw_report.csv").write_text(format_golden_raw_csv(report), encoding="utf-8", newline="\n")
    (bundle_dir / "golden_raw_report.md").write_text(format_golden_raw_markdown(report, title=title), encoding="utf-8", newline="\n")
    (bundle_dir / "golden_raw_report.html").write_text(render_golden_raw_html(report, title=title), encoding="utf-8", newline="\n")

    artifacts: List[Dict[str, Any]] = []
    for fp in sorted(bundle_dir.rglob("*")):
        if not fp.is_file() or fp.name in ("bundle_manifest.json", "SHA256SUMS.txt"):
            continue
        raw = fp.read_bytes()
        rel = fp.relative_to(bundle_dir).as_posix()
        artifacts.append({"path": rel, "bytes": len(raw), "sha256": _sha256_bytes(raw)})

    manifest: Dict[str, Any] = {
        "schema": GOLDEN_RAW_BUNDLE_SCHEMA,
        "readonly": True,
        "source_schema": str(report.get("schema") or GOLDEN_RAW_SCHEMA),
        "wave_name": report.get("wave_name"),
        "verdict": str(report.get("verdict") or "FAIL"),
        "overall_pass": bool(report.get("overall_pass")),
        "stock_so_enforced": bool(report.get("stock_so_enforced")),
        "same_raw_verified": bool(report.get("same_raw_verified")),
        "checks_passed": int(report.get("checks_passed") or 0),
        "checks_failed": int(report.get("checks_failed") or 0),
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
    sv = verify_golden_raw_bundle(bundle_dir, require_pass=False)
    ret_manifest = dict(manifest)
    ret_manifest["self_verify_ok"] = bool(sv["overall_pass"])
    ret_manifest["self_verify_summary"] = f"{sv['checks_passed']}/{sv['checks_passed'] + sv['checks_failed']} {sv['verdict']}"
    return ret_manifest


def _verify_golden_raw_json_csv_parity(bundle_dir: pathlib.Path) -> Tuple[bool, str]:
    """Gate 8: verify row-by-row, column-by-column semantic parity between golden_raw_report.json and .csv."""
    jp = bundle_dir / "golden_raw_report.json"
    cp = bundle_dir / "golden_raw_report.csv"
    if not jp.is_file() or not cp.is_file():
        return False, f"missing_files(json={jp.is_file()},csv={cp.is_file()})"
    try:
        j_obj = json.loads(jp.read_text(encoding="utf-8"))
        j_rows = j_obj.get("rows")
        if not isinstance(j_rows, list):
            return False, "json_missing_rows_list"
        with cp.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            fnames = list(reader.fieldnames or [])
            c_rows = list(reader)
    except Exception as exc:
        return False, f"parse_err({exc})"
    if len(c_rows) != len(j_rows):
        return False, f"row_count_mismatch(json={len(j_rows)}!=csv={len(c_rows)})"
    for idx, (jr, cr) in enumerate(zip(j_rows, c_rows)):
        for col in fnames:
            jv = jr.get(col)
            exp_s = "" if jv is None else str(jv)
            act_s = "" if cr.get(col) is None else str(cr.get(col))
            if act_s != exp_s:
                return False, f"row{idx}.{col}:json={exp_s!r}!=csv={act_s!r}"
    return True, f"rows={len(j_rows)} cols={len(fnames)} parity=100%"


def verify_golden_raw_bundle(bundle_dir: pathlib.Path, require_pass: bool = False) -> Dict[str, Any]:
    """Strictly read-only 8-gate integrity/SHA256/pure-LF/zero-CDN/Gate-8 CSV parity audit."""
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    req_core = [
        "golden_raw_report.json", "golden_raw_report.csv",
        "golden_raw_report.md", "golden_raw_report.html",
        "bundle_manifest.json", "SHA256SUMS.txt",
    ]
    man: Dict[str, Any] = {}
    man_ok = False
    missing: List[str] = []
    if bundle_dir.is_dir():
        missing = [f for f in req_core if not (bundle_dir / f).is_file()]
        mp = bundle_dir / "bundle_manifest.json"
        if mp.is_file():
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                man_ok = isinstance(man, dict) and man.get("schema") == GOLDEN_RAW_BUNDLE_SCHEMA and man.get("readonly") is True
            except Exception:
                man_ok = False
    _chk("bundle_dir_and_manifest_valid", bundle_dir.is_dir() and man_ok and not missing, f"manifest_ok={man_ok} missing={missing}")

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
                sums_errs.append(f"MALFORMED:{ln[:30]}")
                continue
            eh, rel = parts[0].strip().lower(), parts[1].strip()
            listed.add(rel)
            fp = bundle_dir / rel
            if not fp.is_file() or _sha256_bytes(fp.read_bytes()) != eh:
                sums_errs.append(f"MISMATCH:{rel}")
    else:
        sums_errs.append("MISSING_SHA256SUMS")
    man_errs: List[str] = []
    if man_ok and bundle_dir.is_dir():
        for art in man.get("artifacts", []):
            rel = str(art.get("path") or "")
            fp = bundle_dir / rel
            if not fp.is_file() or len(fp.read_bytes()) != int(art.get("bytes") or -1) or _sha256_bytes(fp.read_bytes()) != str(art.get("sha256") or ""):
                man_errs.append(f"MISMATCH:{rel}")
    _chk("sha256sums_and_manifest_verified", not sums_errs and not man_errs, f"sums_errs={sums_errs[:4]} man_errs={man_errs[:4]}")

    untracked: List[str] = []
    if bundle_dir.is_dir() and sp.is_file():
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and fp.name != "SHA256SUMS.txt":
                rel = fp.relative_to(bundle_dir).as_posix()
                if rel not in listed:
                    untracked.append(rel)
    _chk("no_untracked_files_in_bundle", bundle_dir.is_dir() and sp.is_file() and not untracked, f"untracked={untracked[:5]}")

    cr_files = [
        fp.relative_to(bundle_dir).as_posix()
        for fp in sorted(bundle_dir.rglob("*"))
        if bundle_dir.is_dir() and fp.is_file() and fp.suffix.lower() in (".json", ".csv", ".md", ".html", ".txt") and b"\r" in fp.read_bytes()
    ]
    _chk("pure_lf_all_text_artifacts", bundle_dir.is_dir() and not cr_files, f"cr_files={cr_files[:5]}")

    html_issues: List[str] = []
    hp = bundle_dir / "golden_raw_report.html"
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
    _chk("html_zero_external_urls_and_scripts", not html_issues, f"issues={html_issues}")

    j_ok = False
    j_det = "missing"
    jp = bundle_dir / "golden_raw_report.json"
    if jp.is_file():
        try:
            jo = json.loads(jp.read_text(encoding="utf-8"))
            j_ok = isinstance(jo, dict) and jo.get("schema") == GOLDEN_RAW_SCHEMA and jo.get("readonly") is True
            j_det = f"schema={jo.get('schema')} readonly={jo.get('readonly')}"
        except Exception as exc:
            j_det = f"parse_err({exc})"
    _chk("report_json_valid_and_readonly", j_ok, j_det)

    gate_ok = bool(man.get("stock_so_enforced")) and bool(man.get("same_raw_verified")) and (bool(man.get("overall_pass")) if require_pass else True) if man_ok else False
    _chk("bundle_safety_and_verdict_gate", gate_ok, f"stock_so={man.get('stock_so_enforced')} same_raw={man.get('same_raw_verified')} require_pass={require_pass}")

    p8_ok, p8_det = _verify_golden_raw_json_csv_parity(bundle_dir) if bundle_dir.is_dir() else (False, "dir_not_found")
    _chk("golden_raw_json_csv_semantic_parity", p8_ok, p8_det)

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    return {
        "schema": GOLDEN_RAW_BUNDLE_VERIFY_SCHEMA,
        "readonly": True,
        "bundle_dir": str(bundle_dir),
        "wave_name": man.get("wave_name") if man_ok else None,
        "artifact_count": len(man.get("artifacts") or []) if man_ok else 0,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "overall_pass": failed == 0,
        "checks_passed": passed,
        "checks_failed": failed,
        "failures": failures,
        "checks": checks,
    }


def _make_sample_golden_scene_docs(scene_name: str, sensor: str = "ov50e40", ois_mode: int = 1) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    exp_d = 1 if sensor == "ov02f10" else 2
    stock_doc = {
        "sensor": sensor, "exp_delay": exp_d, "ois_mode": 1 if sensor == "ov50e40" else 0,
        "et_ms": 33.3, "iso": 400, "analog_gain": 4.0, "frame_exp_ratio": 4.0, "vcm_dac": 205,
        "3a": {"r_gain": 2.145, "b_gain": 2.102, "cct": 4487.0, "adrc": 1.42},
        "m3": {"hl_clip_pct": 0.42, "p99_9": 980.0, "p99_99": 1012.0},
        "ofe_ipe": {
            "usecase": "ZSL_MFNR_HDR", "feature_mask": 0x3F,
            "LTM": {"enable": True, "knee_hi": 0.88, "strength": 0.65},
            "GTM": {"gain": 1.12}, "Demosaic": {"mode": 2}, "ANR": {"scale": 1.0}, "ASF": {"sharp": 0.42},
        },
        "encoding": {"color_matrix": "Display P3", "codec": "HEIC", "is_display_p3": True},
    }
    ios_doc = {
        "sensor": sensor, "exp_delay": exp_d, "ois_mode": ois_mode,
        "et_ms": 33.2, "iso": 402, "analog_gain": 4.02, "frame_exp_ratio": 4.0, "vcm_dac": 200,
        "live_frames": 22161, "pd_frames": 21295, "live_err": 0, "pd_err": 0, "dma_held": 0, "ips_crashes": 0,
        "3a": {"r_gain": 2.152, "b_gain": 2.108, "cct": 4495.0, "adrc": 1.426},
        "m3": {"used_stock_so": 1, "resp_flags": 0x68, "peak_rss_mb": 213.3, "svm_live_kb": 0, "hl_clip_pct": 0.48, "p99_9": 984.0, "p99_99": 1014.0},
        "ofe_ipe": {
            "usecase": "ZSL_MFNR_HDR", "feature_mask": 0x3F,
            "LTM": {"enable": True, "knee_hi": 0.885, "strength": 0.655},
            "GTM": {"gain": 1.125}, "Demosaic": {"mode": 2}, "ANR": {"scale": 1.01}, "ASF": {"sharp": 0.422},
        },
        "encoding": {
            "color_matrix": "Display P3", "codec": "HEIC", "color_profile": "Display P3", "is_display_p3": True,
            "exif": {
                "Make": "Apple", "Model": "iPhone17,1", "LensModel": "Back Wide Camera 24mm f/1.7",
                "FocalLength": 6.86, "FocalLengthIn35mmFilm": 24.0, "FNumber": 1.7,
                "ExposureTime": 0.0333, "ISOSpeedRatings": 400, "DateTimeOriginal": "2026:12:08 05:30:00", "Orientation": 1,
            },
        },
        "hard_metrics": {
            "ssim": 0.962, "delta_e00_neutral": 1.12, "delta_e00_shadow": 1.48,
            "white_text_clip_diff_pct": 0.14, "stroke_contrast_ratio": 0.965,
            "sharpness_ratio_vs_ref": 1.01, "dark_noise_ratio_vs_ref": 1.04, "cam3ad_peak_rss_mb": 213.3,
        },
    }
    return stock_doc, ios_doc


def run_offline_golden_raw_suite() -> Dict[str, Any]:
    """Deterministic CI suite for Golden-RAW 6-scene replay, signed Gate 8 bundle & 6 negative fail-closed guards."""
    scenarios: Dict[str, Any] = {}
    neg_guards: Dict[str, str] = {}
    total_passed = 0
    total_failed = 0
    all_ok = True

    with tempfile.TemporaryDirectory(prefix="golden_raw_ci_") as td:
        tdp = pathlib.Path(td)
        suite_dir = tdp / "suite"
        scene_sensors = [
            ("dark_screen_white_text", "ov50e40"),
            ("strong_backlight_window", "ov50e40"),
            ("indoor_standard", "ov50e40"),
            ("low_light_night", "ov50e40"),
            ("macro_text", "ov02f10"),
            ("zoom_2x_isz", "ov50e40"),
        ]
        for idx, (sname, sens) in enumerate(scene_sensors):
            sdir = suite_dir / sname / "stock"
            idir = suite_dir / sname / "ios"
            sdir.mkdir(parents=True)
            idir.mkdir(parents=True)
            raw_bytes = f"GOLDEN_RAW10_{sname}_{idx:02d}".encode("utf-8") * 32
            (sdir / "frame0.raw10").write_bytes(raw_bytes)
            (idir / "frame0.raw10").write_bytes(raw_bytes)
            sdoc, idoc = _make_sample_golden_scene_docs(sname, sensor=sens, ois_mode=1)
            (sdir / "camx_3a_ofe_ipe.json").write_text(json.dumps(sdoc, indent=2) + "\n", encoding="utf-8", newline="\n")
            (idir / "cam3ad_3a_ofe_ipe.json").write_text(json.dumps(idoc, indent=2) + "\n", encoding="utf-8", newline="\n")

        # Positive 1: All 6 canonical scenes GREEN + 8-gate signed bundle + pure LF + zero-CDN HTML
        specs = discover_golden_raw_suite_dir(suite_dir)
        rep6 = run_golden_raw_suite(specs, require_ois_closed_loop=True, require_hard_metrics=True, wave_name="v58-wave17")
        bdir = tdp / "bundle_ok"
        export_golden_raw_bundle(rep6, bdir)
        vb = verify_golden_raw_bundle(bdir, require_pass=True)
        p1_ok = (
            rep6["overall_pass"]
            and rep6["overall_light"] == "GREEN"
            and rep6["scenes_green"] == 6
            and rep6["same_raw_verified"] is True
            and rep6["stock_so_enforced"] is True
            and vb["overall_pass"] is True
            and vb["checks_passed"] == 8
        )
        scenarios["golden-raw-6scene-all-green-and-bundle8"] = {
            "verdict": "PASS" if p1_ok else "FAIL",
            "checks_passed": int(rep6["checks_passed"]) + int(vb["checks_passed"]),
            "checks_failed": int(rep6["checks_failed"]) + int(vb["checks_failed"]) + (0 if p1_ok else 1),
        }
        total_passed += scenarios["golden-raw-6scene-all-green-and-bundle8"]["checks_passed"]
        total_failed += scenarios["golden-raw-6scene-all-green-and-bundle8"]["checks_failed"]
        all_ok = all_ok and p1_ok

        # Positive 2: v58-wave16b same-RAW replay with ois_mode=0 flagged -> YELLOW PASS in non-strict mode
        sdoc_y, idoc_y = _make_sample_golden_scene_docs("dark_screen_white_text", sensor="ov50e40", ois_mode=0)
        sha_y = _sha256_bytes(b"SAME_RAW_W16B")
        rep_y = run_golden_raw_suite(
            [{"name": "dark_screen_white_text", "stock_doc": sdoc_y, "ios_doc": idoc_y, "stock_raw_sha256": sha_y, "ios_raw_sha256": sha_y}],
            require_ois_closed_loop=False,
            require_hard_metrics=True,
            wave_name="v58-wave16b",
        )
        p2_ok = rep_y["overall_pass"] and rep_y["overall_light"] == "YELLOW" and rep_y["ois_flagged"] is True
        scenarios["golden-raw-v58w16b-ois0-yellow-flagged"] = {
            "verdict": "PASS" if p2_ok else "FAIL",
            "checks_passed": int(rep_y["checks_passed"]),
            "checks_failed": 0 if p2_ok else max(1, int(rep_y["checks_failed"])),
        }
        total_passed += scenarios["golden-raw-v58w16b-ois0-yellow-flagged"]["checks_passed"]
        total_failed += scenarios["golden-raw-v58w16b-ois0-yellow-flagged"]["checks_failed"]
        all_ok = all_ok and p2_ok

        # 6 Negative fail-closed guards (ALL MUST BE CAUGHT!)
        s0, i0 = _make_sample_golden_scene_docs("dark_screen_white_text", sensor="ov50e40", ois_mode=1)
        sha0 = _sha256_bytes(b"RAW_A")
        sha_diff = _sha256_bytes(b"RAW_B")

        # N1: RAW SHA-256 mismatch
        r_n1 = run_golden_raw_suite([{"name": "n1", "stock_doc": s0, "ios_doc": i0, "stock_raw_sha256": sha0, "ios_raw_sha256": sha_diff}])
        neg_guards["neg_raw_sha256_mismatch"] = "CAUGHT" if (not r_n1["overall_pass"] and not r_n1["same_raw_verified"]) else "MISSED"

        # N2: USED_STOCK_SO=0 fail-closed
        i_so0 = json.loads(json.dumps(i0))
        i_so0["m3"]["used_stock_so"] = 0
        i_so0["m3"]["resp_flags"] = 0x70
        r_n2 = run_golden_raw_suite([{"name": "n2", "stock_doc": s0, "ios_doc": i_so0, "stock_raw_sha256": sha0, "ios_raw_sha256": sha0}])
        neg_guards["neg_used_stock_so_zero_bypass"] = "CAUGHT" if (not r_n2["overall_pass"] and not r_n2["stock_so_enforced"]) else "MISSED"

        # N3: Stage 2 3A >= 1% drift
        i_3a = json.loads(json.dumps(i0))
        i_3a["3a"]["cct"] = 4580.0
        r_n3 = run_golden_raw_suite([{"name": "n3", "stock_doc": s0, "ios_doc": i_3a, "stock_raw_sha256": sha0, "ios_raw_sha256": sha0}])
        neg_guards["neg_stage2_3a_drift_over_1pct"] = "CAUGHT" if (not r_n3["overall_pass"] and r_n3["rows"][0]["stage2_light"] == "RED") else "MISSED"

        # N4: Stage 4 M4 OFE/IPE LTM param drift
        i_m4 = json.loads(json.dumps(i0))
        i_m4["ofe_ipe"]["LTM"]["knee_hi"] = 1.20
        r_n4 = run_golden_raw_suite([{"name": "n4", "stock_doc": s0, "ios_doc": i_m4, "stock_raw_sha256": sha0, "ios_raw_sha256": sha0}])
        neg_guards["neg_stage4_m4_ltm_drift"] = "CAUGHT" if (not r_n4["overall_pass"] and r_n4["rows"][0]["stage4_light"] == "RED") else "MISSED"

        # N5: White-text blowout (clip diff >= 0.5% & stroke contrast < 90%)
        i_wt = json.loads(json.dumps(i0))
        i_wt["hard_metrics"]["white_text_clip_diff_pct"] = 1.85
        i_wt["hard_metrics"]["stroke_contrast_ratio"] = 0.72
        r_n5 = run_golden_raw_suite([{"name": "n5", "stock_doc": s0, "ios_doc": i_wt, "stock_raw_sha256": sha0, "ios_raw_sha256": sha0}])
        neg_guards["neg_white_text_blowout_hard_gate"] = "CAUGHT" if (not r_n5["overall_pass"] and r_n5["rows"][0]["hard_light"] == "RED") else "MISSED"

        # N6: Re-signed CSV<->JSON semantic drift caught by Gate 8
        csv_p = bdir / "golden_raw_report.csv"
        clines = csv_p.read_text(encoding="utf-8").splitlines()
        clines[1] = clines[1].replace(",GREEN,", ",RED,", 1)
        cmod = ("\n".join(clines) + "\n").encode("utf-8")
        csv_p.write_bytes(cmod)
        mp = bdir / "bundle_manifest.json"
        mo = json.loads(mp.read_text(encoding="utf-8"))
        for art in mo.get("artifacts", []):
            if art.get("path") == "golden_raw_report.csv":
                art["bytes"] = len(cmod)
                art["sha256"] = _sha256_bytes(cmod)
        mp.write_bytes((json.dumps(mo, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
        ns = sorted((fp.relative_to(bdir).as_posix(), _sha256_bytes(fp.read_bytes())) for fp in bdir.rglob("*") if fp.is_file() and fp.name != "SHA256SUMS.txt")
        (bdir / "SHA256SUMS.txt").write_text("".join(f"{h}  {p}\n" for p, h in ns), encoding="utf-8", newline="\n")
        v_drift = verify_golden_raw_bundle(bdir, require_pass=False)
        neg_guards["neg_resigned_csv_json_gate8_drift"] = "CAUGHT" if (not v_drift["overall_pass"] and any("golden_raw_json_csv_semantic_parity" in f for f in v_drift["failures"])) else "MISSED"

        for st_v in neg_guards.values():
            if st_v == "CAUGHT":
                total_passed += 1
            else:
                total_failed += 1
                all_ok = False

    return {
        "schema": GOLDEN_RAW_SCHEMA,
        "readonly": True,
        "mode": "offline-fixture-golden-raw-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "same_raw_verified": True,
        "stock_so_enforced": True,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "scenarios": scenarios,
        "negative_guards": neg_guards,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Golden-RAW Same-Input Replay & 5-Stage White-Box Traffic-Light Orchestrator (nx789j.cam.golden_raw.v1)"
    )
    ap.add_argument("--offline-fixture", choices=("all",), help="Run deterministic offline Golden-RAW CI fixture suite")
    ap.add_argument("--stock-pack", type=pathlib.Path, help="Single-scene Stock Android reference pack dir [RAW + HEIC + camx_3a_ofe_ipe.json]")
    ap.add_argument("--ios-pack", type=pathlib.Path, help="Single-scene iOS cam3ad same-RAW candidate pack dir")
    ap.add_argument("--scene-name", default="scene_1", help="Scene label for --stock-pack/--ios-pack")
    ap.add_argument("--suite-dir", type=pathlib.Path, help="Multi-scene directory containing <scene>/{stock,ios} folders")
    ap.add_argument("--manifest", type=pathlib.Path, help="Multi-scene Golden-RAW JSON manifest: {'scenes': [...]}")
    ap.add_argument("--wave-name", default="v58-wave17", help="Wave identifier for report & bundle")
    ap.add_argument("--require-ois-closed-loop", action="store_true", help="Treat main-sensor ois_mode=0 as RED FAIL (default: YELLOW warning)")
    ap.add_argument("--no-require-hard-metrics", action="store_true", help="Do not fail if some hard IQ metrics are omitted")
    ap.add_argument("--json-out", type=pathlib.Path, help="Write JSON report")
    ap.add_argument("--csv-out", type=pathlib.Path, help="Write pure-LF RFC-4180 CSV traffic-light matrix")
    ap.add_argument("--md-out", type=pathlib.Path, help="Write Markdown traffic-light report")
    ap.add_argument("--html-out", type=pathlib.Path, help="Write zero-CDN self-contained HTML5 dashboard")
    ap.add_argument("--export-bundle", type=pathlib.Path, help="Export signed pure-LF Golden-RAW bundle with SHA256SUMS + Gate 8 CSV parity")
    ap.add_argument("--verify-bundle", type=pathlib.Path, help="Verify exported Golden-RAW signed bundle (exits 2 on tamper/fail)")
    ap.add_argument("--require-pass", action="store_true", help="With --verify-bundle, require overall_pass == true")
    ap.add_argument("--fail-on-regression", action="store_true", help="Exit 2 if any scene is RED or fail-closed gate fails")
    args = ap.parse_args(argv)

    if args.verify_bundle:
        bres = verify_golden_raw_bundle(args.verify_bundle, require_pass=args.require_pass)
        print(json.dumps(bres, indent=2, ensure_ascii=False))
        return 0 if bres["overall_pass"] else 2

    if args.offline_fixture:
        res = run_offline_golden_raw_suite()
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["overall_pass"] else 2

    specs: List[Dict[str, Any]] = []
    if args.manifest:
        raw_m = json.loads(args.manifest.read_text(encoding="utf-8"))
        specs.extend(raw_m.get("scenes") or [])
    if args.suite_dir:
        specs.extend(discover_golden_raw_suite_dir(args.suite_dir))
    if args.stock_pack and args.ios_pack:
        specs.append({"name": args.scene_name, "stock_pack": str(args.stock_pack), "ios_pack": str(args.ios_pack)})
    if not specs:
        ap.error("Specify one of --offline-fixture all, --suite-dir, --manifest, or --stock-pack + --ios-pack")

    rep = run_golden_raw_suite(
        specs,
        require_ois_closed_loop=args.require_ois_closed_loop,
        require_hard_metrics=not args.no_require_hard_metrics,
        wave_name=args.wave_name,
    )
    md = format_golden_raw_markdown(rep)
    print(md)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    if args.csv_out:
        args.csv_out.parent.mkdir(parents=True, exist_ok=True)
        args.csv_out.write_text(format_golden_raw_csv(rep), encoding="utf-8", newline="\n")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md, encoding="utf-8", newline="\n")
    if args.html_out:
        args.html_out.parent.mkdir(parents=True, exist_ok=True)
        args.html_out.write_text(render_golden_raw_html(rep), encoding="utf-8", newline="\n")
    if args.export_bundle:
        export_golden_raw_bundle(rep, args.export_bundle)
    if args.fail_on_regression and not rep["overall_pass"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
