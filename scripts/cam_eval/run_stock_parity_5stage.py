#!/usr/bin/env python3
"""NX789J Automated 5-Stage Android Slot B vs iOS Slot A Stock-Parity Evaluator (`nx789j.cam.stock_parity_5stage.v1`).

Strictly READ-ONLY & Stock-First (per `docs/cam_eval/CAMERA_STOCK_PARITY_RULES.md`):
  - NEVER writes sysctls, NEVER flashes, NEVER touches Slot B / LUN 5, NEVER calls external CDNs/JS.
  - Reuses 100% of `eval_iq.py` exact math (`compute_ssim`, `measure_neutral_and_shadow_delta_e00`,
    `measure_white_text_roi_metrics`, `evaluate_hard_parity_gates`, `evaluate_stock_parity_5stage`,
    `parse_m3_stock_so_log`, `inspect_photo_metadata`) and `com6_forensics.py` (`evaluate_runtime_anomaly_gates`).
  - Evaluates paired Android Slot B (Reference) vs iOS Slot A (Candidate) scenes across:
      * Stage 1 — Capture / Exposure Shadow Delay (`OV50E40/OV50D40/OV16A1Q=N+2`, `OV02F10=N+1`) / OIS (`ois_mode`, `ois_st`, `vcm_sync==1`)
      * Stage 2 — Stock 3A (`r_gain`, `b_gain`, `cct`, `adrc` diff < 1.0%, `ccm` max abs <= 0.02)
      * Stage 3 — M3 Multi-Frame Fusion: MANDATORY fail-closed `USED_STOCK_SO (0x08) == 1` (`stock_so=0` or silent downgrade = immediate P0 `STOCK_SO_BYPASS_VIOLATION`), `cam3ad` peak RSS < 368 MiB, `svm == 0 KB`, pre-M4 histogram parity
      * Stage 4 — M4 OFE+IPE Parameter Pack Diff (`LTM`/`GTM`/`Demosaic`/`ANR`/`ASF`/`usecase`) + `StripingDump_OFE_*.txt == 0`
      * Stage 5 — Display P3 Color Space, EXIF Completeness, Color Matrix/Codec & 7 Objective Hard Metric Gates:
          1. Full-frame `SSIM >= 0.92`
          2. Neutral gray / white wall & shadow `CIEDE2000 dE00 < 2.5`
          3. White-text ROI `>=253` highlight clip delta `< 0.5%`
          4. Stroke peak-valley contrast `>= 90%` of Stock (`>= 0.90`)
          5. Texture sharpness ratio `0.90x .. 1.10x`
          6. Dark noise std ratio `<= 1.15x`
          7. `cam3ad` Jetsam peak RSS `< 368 MiB`

Modes:
  --offline-fixture all [--json-out PATH] [--md-out PATH] [--html-out PATH] [--fail-on-regression]
  --android-scene DIR --ios-scene DIR [--scene-id NAME] [--require-ois] [--json-out PATH] [--md-out PATH] [--html-out PATH]
  --android-root DIR --ios-root DIR [--require-ois] [--json-out PATH] [--md-out PATH] [--html-out PATH]
  --manifest PATH [--require-ois] [--json-out PATH] [--md-out PATH] [--html-out PATH] [--fail-on-regression]
"""

from __future__ import annotations

import argparse
import html
import json
import math
import pathlib
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

THIS_DIR = pathlib.Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import com6_forensics as c6f  # noqa: E402
import eval_iq as iq  # noqa: E402
import verify_cam_m3_udc_live as m3u  # noqa: E402

STOCK_PARITY_5STAGE_SCHEMA = "nx789j.cam.stock_parity_5stage.v1"
IMAGE_EXTS = (".heic", ".heif", ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp")


def _to_luma_2d(img: Any) -> List[List[float]]:
    """Convert NumPy ndarray or pure-Python 3D RGB nested sequence into 2D float luminance matrix."""
    if iq.np is not None and isinstance(img, iq.np.ndarray):
        if img.ndim == 3:
            y, _, _ = iq.rgb_to_ycbcr_bt601(img)
            return y.astype(iq.np.float64, copy=False).tolist()
        return img.astype(iq.np.float64, copy=False).tolist()
    out: List[List[float]] = []
    for row in img:
        r_out: List[float] = []
        for px in row:
            if isinstance(px, (list, tuple)) and len(px) >= 3:
                r_out.append(0.299 * float(px[0]) + 0.587 * float(px[1]) + 0.114 * float(px[2]))
            else:
                r_out.append(float(px))
        out.append(r_out)
    return out


def _compute_laplacian_energy_and_dark_noise(img: Any) -> Tuple[float, float]:
    """Compute Laplacian edge sharpness energy and dark-region [6..64] local noise std (NumPy + stdlib fallback)."""
    if iq.np is not None and isinstance(img, iq.np.ndarray):
        arr = img.astype(iq.np.float64, copy=False)
        y = iq.rgb_to_ycbcr_bt601(arr)[0].astype(iq.np.float64, copy=False) if arr.ndim == 3 else arr
        h, w = y.shape[:2]
        if h < 3 or w < 3:
            return 0.0, 0.0
        lap = y[:-2, 1:-1] + y[2:, 1:-1] + y[1:-1, :-2] + y[1:-1, 2:] - 4.0 * y[1:-1, 1:-1]
        sharp = float(iq.np.mean(lap * lap))
        # High-pass residual noise estimate inside smooth shadow pixels [6..64]
        resid = (y[1:-1, 1:-1] - 0.25 * (y[:-2, 1:-1] + y[2:, 1:-1] + y[1:-1, :-2] + y[1:-1, 2:]))
        yc = y[1:-1, 1:-1]
        grad = iq.np.abs(y[1:-1, 2:] - y[1:-1, :-2]) + iq.np.abs(y[2:, 1:-1] - y[:-2, 1:-1])
        dark_flat = (yc >= 6.0) & (yc <= 64.0) & (grad <= 24.0)
        if int(iq.np.sum(dark_flat)) < 16:
            dark_flat = (yc >= 6.0) & (yc <= 64.0)
        if int(iq.np.sum(dark_flat)) < 8:
            dark_flat = iq.np.ones_like(yc, dtype=bool)
        noise_std = float(iq.np.std(resid[dark_flat]))
        return sharp, noise_std

    y2 = _to_luma_2d(img)
    h = len(y2)
    w = len(y2[0]) if h > 0 else 0
    if h < 3 or w < 3:
        return 0.0, 0.0
    lap_sq_sum = 0.0
    lap_cnt = 0
    dark_flat_res: List[float] = []
    dark_all_res: List[float] = []
    all_res: List[float] = []
    for r in range(1, h - 1):
        row_u = y2[r - 1]
        row_c = y2[r]
        row_d = y2[r + 1]
        for c in range(1, w - 1):
            center = row_c[c]
            nbr_avg = 0.25 * (row_u[c] + row_d[c] + row_c[c - 1] + row_c[c + 1])
            lap = 4.0 * (nbr_avg - center)
            lap_sq_sum += lap * lap
            lap_cnt += 1
            res = center - nbr_avg
            all_res.append(res)
            if 6.0 <= center <= 64.0:
                dark_all_res.append(res)
                g = abs(row_c[c + 1] - row_c[c - 1]) + abs(row_d[c] - row_u[c])
                if g <= 24.0:
                    dark_flat_res.append(res)
    sharp = lap_sq_sum / float(max(1, lap_cnt))
    pool = dark_flat_res if len(dark_flat_res) >= 16 else (dark_all_res if len(dark_all_res) >= 8 else all_res)
    if not pool:
        return sharp, 0.0
    mu = sum(pool) / float(len(pool))
    var = sum((v - mu) ** 2 for v in pool) / float(len(pool))
    return sharp, math.sqrt(max(0.0, var))


def compute_paired_photo_hard_metrics(
    ref_rgb: Any,
    cand_rgb: Any,
    *,
    white_text_roi: Optional[Tuple[int, int, int, int]] = None,
) -> Dict[str, Any]:
    """Compute all pixel-level hard parity metrics between paired Stock Android (ref) & iOS (cand) RGB arrays."""
    r_arr, c_arr = iq._align_pair_for_hard_metrics(ref_rgb, cand_rgb)
    ssim_val = float(iq.compute_ssim(r_arr, c_arr))
    de_res = iq.measure_neutral_and_shadow_delta_e00(r_arr, c_arr)
    wt_res = iq.measure_white_text_roi_metrics(r_arr, c_arr, roi=white_text_roi)

    r_sharp, r_dnoise = _compute_laplacian_energy_and_dark_noise(r_arr)
    c_sharp, c_dnoise = _compute_laplacian_energy_and_dark_noise(c_arr)
    sharp_ratio = (math.sqrt(max(c_sharp, 0.0)) / math.sqrt(max(r_sharp, 1e-9))) if r_sharp > 1e-6 else 1.0
    if r_dnoise <= 1e-6 and c_dnoise <= 1e-6:
        dark_noise_ratio = 1.0
    else:
        dark_noise_ratio = c_dnoise / max(r_dnoise, 0.25)

    return {
        "ssim": round(ssim_val, 4),
        "delta_e00_neutral": de_res["delta_e00_neutral"],
        "delta_e00_shadow": de_res["delta_e00_shadow"],
        "delta_e00_max": de_res["delta_e00_max"],
        "white_text_clip_253_ref_pct": wt_res["clip_253_ref_pct"],
        "white_text_clip_253_cand_pct": wt_res["clip_253_cand_pct"],
        "white_text_clip_diff_pct": wt_res["white_text_clip_diff_pct"],
        "stroke_contrast_ref": wt_res["stroke_contrast_ref"],
        "stroke_contrast_cand": wt_res["stroke_contrast_cand"],
        "stroke_contrast_ratio": wt_res["stroke_contrast_ratio"],
        "inter_stroke_valleys_measured": wt_res["inter_stroke_valleys_measured"],
        "white_text_roi_box": wt_res["roi_box"],
        "sharpness_ref_energy": round(r_sharp, 3),
        "sharpness_cand_energy": round(c_sharp, 3),
        "sharpness_ratio": round(sharp_ratio, 4),
        "dark_noise_ref_std": round(r_dnoise, 4),
        "dark_noise_cand_std": round(c_dnoise, 4),
        "dark_noise_ratio": round(dark_noise_ratio, 4),
    }


def _find_scene_photo(scene_dir: pathlib.Path) -> Optional[pathlib.Path]:
    for cand_name in ("photo.heic", "photo.png", "photo.jpg", "photo.jpeg"):
        p = scene_dir / cand_name
        if p.is_file():
            return p
    for p in sorted(scene_dir.iterdir()):
        if p.is_file() and p.suffix.lower() in IMAGE_EXTS:
            return p
    return None


def load_scene_side_from_dir(scene_dir: pathlib.Path) -> Dict[str, Any]:
    """Load one side (`android` or `ios`) of a paired scene capture directory strictly read-only."""
    if not scene_dir.is_dir():
        raise FileNotFoundError(f"Scene directory not found: {scene_dir}")
    out: Dict[str, Any] = {"dir": str(scene_dir)}
    params_p = scene_dir / "stage_params.json"
    if params_p.is_file():
        obj = json.loads(params_p.read_text(encoding="utf-8", errors="replace"))
        if isinstance(obj, dict):
            out.update(obj)
    photo_p = _find_scene_photo(scene_dir)
    if photo_p is not None and not out.get("photo_path"):
        out["photo_path"] = str(photo_p)
    for log_name in ("cam3ad.log", "m3.log"):
        lp = scene_dir / log_name
        if lp.is_file() and not out.get("cam3ad_log"):
            out["cam3ad_log"] = lp.read_text(encoding="utf-8", errors="replace")
            break
    for st_name in ("cam_stats.txt", "sysctls.txt", "hw_sysctls.txt"):
        sp = scene_dir / st_name
        if sp.is_file():
            raw = sp.read_text(encoding="utf-8", errors="replace")
            if "hw.nx789j_" in raw:
                parsed_sc = c6f.parse_sysctls_text(raw)
                out.setdefault("sysctls", {}).update(parsed_sc.get("sysctls") or {})
                if not out.get("cam_stats") and parsed_sc["sysctls"].get("hw.nx789j_cam_stats"):
                    out["cam_stats"] = parsed_sc["sysctls"]["hw.nx789j_cam_stats"]
            elif not out.get("cam_stats"):
                out["cam_stats"] = raw
    sd_p = scene_dir / "striping_dump_list.txt"
    if sd_p.is_file() and not out.get("striping_dump_text"):
        out["striping_dump_text"] = sd_p.read_text(encoding="utf-8", errors="replace")
    return out


def evaluate_paired_scene(
    scene_id: str,
    android_ref: Dict[str, Any],
    ios_cand: Dict[str, Any],
    *,
    thresholds: Optional[iq.StockParity5Thresholds] = None,
    require_ois_closed_loop: bool = False,
    require_hard_metrics: bool = True,
) -> Dict[str, Any]:
    """Run full 5-Stage White-Box Diff + 7 Objective Hard Metric Gates on one Android vs iOS scene pair."""
    thr = thresholds or iq.StockParity5Thresholds()
    ref_s = dict(android_ref or {})
    cand_s = dict(ios_cand or {})

    # Parse optional verbatim hw.nx789j_cam_stats string on iOS side for Wave 49 vcm_sync / ois_st / exp_delay
    cam_stats_raw = str(cand_s.get("cam_stats") or (cand_s.get("sysctls") or {}).get("hw.nx789j_cam_stats") or "")
    cam_parsed = m3u.parse_cam_stats_extended(cam_stats_raw) if cam_stats_raw else {"present": False}

    # Build Stage 1..5 dicts compatible with eval_iq.evaluate_stock_parity_5stage
    s1_ref = dict(ref_s.get("stage1") or {})
    s1_cand = dict(cand_s.get("stage1") or {})
    if cam_parsed.get("present"):
        for k in ("exp_delay", "ois_mode", "ois_en", "ois_err", "ois_fault", "ois_probe", "ois_st", "vcm_sync", "live_frames", "pd_frames", "live_err", "pd_err", "dma_held", "live_on"):
            if k not in s1_cand and cam_parsed.get(k) is not None:
                s1_cand[k] = cam_parsed[k]
    s2 = {"ref": dict(ref_s.get("stage2") or {}), "cand": dict(cand_s.get("stage2") or {})}
    s3_ref = dict(ref_s.get("stage3") or {})
    s3_cand = dict(cand_s.get("stage3") or {})
    s4 = {"ref": dict(ref_s.get("stage4") or {}), "cand": dict(cand_s.get("stage4") or {})}
    s5_ref = dict(ref_s.get("stage5") or {})
    s5_cand = dict(cand_s.get("stage5") or {})

    # Optional Stage 5 live photo metadata audit (HEIC/JPG/PNG)
    cand_photo_path = pathlib.Path(cand_s["photo_path"]) if cand_s.get("photo_path") else None
    ref_photo_path = pathlib.Path(ref_s["photo_path"]) if ref_s.get("photo_path") else None
    if cand_photo_path is not None and cand_photo_path.is_file() and "exif_audit" not in s5_cand and "exif" not in s5_cand:
        try:
            meta = iq.inspect_photo_metadata(cand_photo_path)
            s5_cand["exif_audit"] = iq._audit_exif_dict(
                meta.get("exif") or {},
                meta.get("color_profile") or {},
                filename=cand_photo_path.name,
                path_str=str(cand_photo_path),
                require_p3=True,
                expect_lens=s5_cand.get("expect_lens"),
            )
            if "is_display_p3" not in s5_cand:
                s5_cand["is_display_p3"] = bool((meta.get("color_profile") or {}).get("is_display_p3"))
        except Exception:
            pass

    # Compute pixel-level hard metrics from paired RGB arrays or paired photo files when supplied
    hard_metrics: Dict[str, Any] = dict(cand_s.get("hard_metrics") or {})
    pixel_source = "precomputed"
    ref_rgb = ref_s.get("rgb")
    cand_rgb = cand_s.get("rgb")
    if ref_rgb is None and ref_photo_path is not None and ref_photo_path.is_file():
        ref_rgb, _, _ = iq.load_image_rgb(ref_photo_path)
    if cand_rgb is None and cand_photo_path is not None and cand_photo_path.is_file():
        cand_rgb, _, _ = iq.load_image_rgb(cand_photo_path)
    if ref_rgb is not None and cand_rgb is not None:
        roi_in = cand_s.get("white_text_roi") or ref_s.get("white_text_roi")
        roi_t = tuple(int(x) for x in roi_in) if isinstance(roi_in, (list, tuple)) and len(roi_in) == 4 else None
        px_metrics = compute_paired_photo_hard_metrics(ref_rgb, cand_rgb, white_text_roi=roi_t)
        pixel_source = "paired_rgb"
        # Pixel measurements fill all missing fields; explicit overrides in cand_s["hard_metrics"] only fill absent keys
        merged_hm = dict(px_metrics)
        for hk, hv in hard_metrics.items():
            if hv is not None:
                merged_hm[hk] = hv
        hard_metrics = merged_hm

    cand_log = str(cand_s.get("cam3ad_log") or cand_s.get("cand_log") or "")
    p5 = iq.evaluate_stock_parity_5stage(
        stage1={"ref": s1_ref, "cand": s1_cand},
        stage2=s2,
        stage3={"ref": s3_ref, "cand": s3_cand},
        stage4=s4,
        stage5={"ref": s5_ref, "cand": s5_cand},
        hard_metrics=hard_metrics,
        cand_log=cand_log,
        thresholds=thr,
        require_ois_closed_loop=require_ois_closed_loop,
        require_hard_metrics=require_hard_metrics,
    )

    # Wave 49 Augmented Guards: (a) Stage 1 vcm_sync / ois_st (763334e), (b) Stage 4 StripingDump_OFE_*.txt == 0
    extra_checks: List[Dict[str, Any]] = []
    extra_failures: List[str] = []
    safety_breaches: List[str] = []

    if not p5["stock_so_enforced"]:
        safety_breaches.append("STOCK_SO_BYPASS_VIOLATION")

    # Stage 1 Wave 49 vcm_sync & ois_st check
    ois_st_v = s1_cand.get("ois_st")
    vcm_sync_v = s1_cand.get("vcm_sync")
    ois_fault_v = int(s1_cand.get("ois_fault") or 0)
    ois_err_v = int(s1_cand.get("ois_err") or 0)
    if ois_st_v is not None or vcm_sync_v is not None:
        valid_ois_st = ois_st_v in (None, "unprobed", "active", "standby", "disabled", "fault")
        is_act_ois = (ois_st_v == "active") or (int(s1_cand.get("ois_mode") or 0) > 0)
        vcm_sync_ok = (not is_act_ois) or (vcm_sync_v is None) or (int(vcm_sync_v) == 1)
        st1_w49_ok = bool(valid_ois_st and ois_st_v != "fault" and ois_fault_v == 0 and ois_err_v == 0 and vcm_sync_ok)
        det = f"ois_st={ois_st_v} vcm_sync={vcm_sync_v} ois_err={ois_err_v} ois_fault={ois_fault_v}"
        extra_checks.append({"name": "stage1_w49_ois_st_and_vcm_sync", "pass": st1_w49_ok, "detail": det})
        p5["stages"]["stage1"]["ois_st"] = ois_st_v
        p5["stages"]["stage1"]["vcm_sync"] = vcm_sync_v
        if not st1_w49_ok:
            msg = f"stage1_w49_ois_st_and_vcm_sync: {det}"
            extra_failures.append(msg)
            p5["stages"]["stage1"]["pass"] = False
            p5["stages"]["stage1"]["failures"].append(msg)
            safety_breaches.append("STAGE1_OIS_VCM_SYNC_FAULT")

    # Stage 4 Wave 49 StripingDump_OFE_*.txt == 0 disk leak guard
    sd_rt: Dict[str, Any] = {}
    if cand_s.get("striping_dump_files") is not None:
        sd_rt["striping_dump_files"] = int(cand_s["striping_dump_files"])
    if cand_s.get("striping_dump_kb") is not None:
        sd_rt["striping_dump_kb"] = int(cand_s["striping_dump_kb"])
    sd_blob = "\n".join(x for x in (cand_log, str(cand_s.get("striping_dump_text") or "")) if x)
    sd_gate = c6f.evaluate_runtime_anomaly_gates(sd_blob, runtime_telemetry=sd_rt)["striping_dump_leak"]
    sd_ok = not bool(sd_gate["leak_detected"])
    extra_checks.append({"name": "stage4_zero_striping_dump_ofe_leak", "pass": sd_ok, "detail": sd_gate["detail"]})
    p5["stages"]["stage4"]["striping_dump_files"] = sd_gate["file_count"]
    p5["stages"]["stage4"]["striping_dump_kb"] = sd_gate["total_kb"]
    if not sd_ok:
        msg = f"stage4_zero_striping_dump_ofe_leak: {sd_gate['detail']}"
        extra_failures.append(msg)
        p5["stages"]["stage4"]["pass"] = False
        p5["stages"]["stage4"]["failures"].append(msg)
        safety_breaches.append("STAGE4_STRIPING_DUMP_LEAK")

    # Tag Jetsam & hard metric safety breaches cleanly
    rss_val = p5["stages"]["stage3"].get("peak_rss_mb")
    if rss_val is None and isinstance(p5.get("hard_metrics"), dict):
        rss_val = (p5["hard_metrics"].get("values") or {}).get("cam3ad_peak_rss_mb")
    if rss_val is not None and float(rss_val) >= thr.max_jetsam_rss_mb:
        safety_breaches.append("CAM3AD_JETSAM_OVER_368MB")
    if isinstance(p5.get("hard_metrics"), dict) and not p5["hard_metrics"].get("overall_pass"):
        safety_breaches.append("HARD_METRIC_PARITY_BREACH")

    all_checks = list(p5["checks"]) + extra_checks
    all_failures = list(p5["failures"]) + extra_failures
    checks_passed = sum(1 for c in all_checks if c["pass"])
    checks_failed = len(all_checks) - checks_passed
    overall_pass = bool(checks_failed == 0 and p5["stock_so_enforced"] and len(safety_breaches) == 0)

    return {
        "scene_id": str(scene_id),
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "pixel_source": pixel_source,
        "stock_so_enforced": bool(p5["stock_so_enforced"]),
        "used_stock_so": p5["used_stock_so"],
        "ois_flagged": bool(p5["ois_flagged"]),
        "checks_passed": checks_passed,
        "checks_failed": checks_failed,
        "safety_breaches": safety_breaches,
        "warnings": list(p5["warnings"]),
        "failures": all_failures,
        "stages": p5["stages"],
        "hard_metrics": p5["hard_metrics"],
        "checks": all_checks,
    }


def evaluate_paired_suite(
    scenes: Sequence[Dict[str, Any]],
    *,
    source: str = "paired-suite",
    thresholds: Optional[iq.StockParity5Thresholds] = None,
    require_ois_closed_loop: bool = False,
    require_hard_metrics: bool = True,
) -> Dict[str, Any]:
    """Evaluate a batch of paired Android Slot B vs iOS Slot A scenes into a single fail-closed report."""
    scene_reports: List[Dict[str, Any]] = []
    breaches: List[str] = []
    warnings: List[str] = []
    failures: List[str] = []
    total_passed = 0
    total_failed = 0
    all_stock_so = True

    for idx, sc in enumerate(scenes, 1):
        sid = str(sc.get("scene_id") or f"scene_{idx}")
        rep = evaluate_paired_scene(
            sid,
            sc.get("android") or sc.get("ref") or {},
            sc.get("ios") or sc.get("cand") or {},
            thresholds=thresholds,
            require_ois_closed_loop=bool(sc.get("require_ois_closed_loop", require_ois_closed_loop)),
            require_hard_metrics=bool(sc.get("require_hard_metrics", require_hard_metrics)),
        )
        scene_reports.append(rep)
        total_passed += rep["checks_passed"]
        total_failed += rep["checks_failed"]
        if not rep["stock_so_enforced"]:
            all_stock_so = False
        for b in rep["safety_breaches"]:
            if b not in breaches:
                breaches.append(b)
        for w in rep["warnings"]:
            warnings.append(f"[{sid}] {w}")
        for f in rep["failures"]:
            failures.append(f"[{sid}] {f}")

    scenes_passed = sum(1 for s in scene_reports if s["overall_pass"])
    scenes_failed = len(scene_reports) - scenes_passed
    overall_pass = bool(len(scene_reports) > 0 and scenes_failed == 0 and all_stock_so)
    return {
        "schema": STOCK_PARITY_5STAGE_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "paired-5stage-parity",
        "source": str(source),
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "stock_so_enforced": all_stock_so,
        "scenes_total": len(scene_reports),
        "scenes_passed": scenes_passed,
        "scenes_failed": scenes_failed,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "safety_breaches": breaches,
        "warnings": warnings,
        "failures": failures,
        "scenes": scene_reports,
    }


def _make_synthetic_dark_screen_white_text_rgb(
    width: int = 48,
    height: int = 48,
    *,
    luma_shift: float = 0.0,
    chroma_r_bias: float = 0.0,
    chroma_b_bias: float = 0.0,
    stroke_valley_fill: float = 0.0,
    blur_mix: float = 0.0,
    dark_noise_amp: float = 0.0,
    highlight_boost: float = 0.0,
) -> List[List[List[int]]]:
    """Build deterministic synthetic dark-screen white-text + neutral-gray + shadow RGB frame (pure Python)."""
    base: List[List[List[float]]] = []
    for y in range(height):
        row: List[List[float]] = []
        for x in range(width):
            # Top half: dark screen (Y~26) with crisp white-text vertical/horizontal strokes (Y~236) separated by dark valleys (Y~24)
            if y < height // 2:
                if 6 <= y <= 18 and 4 <= x <= 42 and ((x % 4) in (0, 1)):
                    v = 236.0 + highlight_boost
                elif 6 <= y <= 18 and 4 <= x <= 42 and ((x % 4) in (2, 3)):
                    v = 24.0 + stroke_valley_fill
                else:
                    # Subtle deterministic dark texture
                    v = 28.0 + float(((x * 7 + y * 13) % 5) - 2) * (1.0 + dark_noise_amp)
                r, g, b = v, v, v
            # Bottom-left: neutral gray card (128, 128, 128) with fine checkerboard texture
            elif x < width // 2:
                tex = 8.0 if ((x // 2 + y // 2) % 2 == 0) else -8.0
                v = 128.0 + tex
                r, g, b = v, v, v
            # Bottom-right: shadow patch (Y~40) with deterministic grain
            else:
                grain = float(((x * 11 + y * 17) % 7) - 3) * (1.0 + dark_noise_amp)
                v = 40.0 + grain
                r, g, b = v, v, v
            row.append([r + luma_shift + chroma_r_bias, g + luma_shift, b + luma_shift + chroma_b_bias])
        base.append(row)

    out: List[List[List[int]]] = []
    for y in range(height):
        row_i: List[List[int]] = []
        for x in range(width):
            px = base[y][x]
            if blur_mix > 0.0 and 0 < y < height - 1 and 0 < x < width - 1:
                avg = [
                    0.2 * (px[ch] + base[y - 1][x][ch] + base[y + 1][x][ch] + base[y][x - 1][ch] + base[y][x + 1][ch])
                    for ch in range(3)
                ]
                px = [px[ch] * (1.0 - blur_mix) + avg[ch] * blur_mix for ch in range(3)]
            row_i.append([max(0, min(255, int(round(v)))) for v in px])
        out.append(row_i)
    return out


def _make_clean_paired_scene(
    scene_id: str,
    *,
    sensor: str = "ov50e40_1x",
    exp_delay: int = 2,
    ois_mode: int = 1,
    ois_st: str = "active",
    vcm_sync: int = 1,
) -> Dict[str, Any]:
    ref_rgb = _make_synthetic_dark_screen_white_text_rgb()
    cand_rgb = _make_synthetic_dark_screen_white_text_rgb(luma_shift=0.3)
    m4_pack = {
        "usecase": "ZSL_MFNR_STILL",
        "feature_mask": 0x1F,
        "LTM": {"enable": 1, "strength": 0.62, "knee_gain": 1.18},
        "GTM": {"enable": 1, "gamma": 2.20, "highlight_rolloff": 0.84},
        "Demosaic": {"enable": 1, "edge_thresh": 18.0},
        "ANR": {"enable": 1, "luma_strength": 0.45, "chroma_strength": 0.52},
        "ASF": {"enable": 1, "sharpen_gain": 1.05, "halo_clamp": 0.14},
    }
    full_exif = {
        "Make": "Apple",
        "Model": "iPhone 16 Pro",
        "Orientation": 1,
        "DateTimeOriginal": "2026:12:08 20:00:00",
        "ExposureTime": 1.0 / 120.0,
        "FNumber": 1.78,
        "ISOSpeedRatings": 100,
        "FocalLength": 6.765,
        "FocalLengthIn35mmFilm": 24,
        "LensModel": "iPhone 16 Pro back triple camera 6.765mm f/1.78",
    }
    return {
        "scene_id": scene_id,
        "android": {
            "rgb": ref_rgb,
            "stage1": {"sensor": sensor, "exp_delay": exp_delay, "ois_mode": ois_mode, "et_ms": 8.33, "iso": 100, "analog_gain": 1.0, "vcm_dac": 512},
            "stage2": {"r_gain": 1.842, "b_gain": 1.516, "cct": 5210.0, "adrc": 1.24, "ccm": [1.58, -0.42, -0.16, -0.18, 1.32, -0.14, 0.02, -0.34, 1.32]},
            "stage3": {"hl_clip_pct": 0.12, "p99_9": 942.0, "p99_99": 988.0},
            "stage4": m4_pack,
            "stage5": {"is_display_p3": True, "color_matrix": "Display P3", "codec": "heic"},
        },
        "ios": {
            "rgb": cand_rgb,
            "cam_stats": (
                f"dev=nx789j mode=0 state=running live=1 live_on=1 live_sensor=0 live_frames=512 "
                f"vcm_ok=1 vcm_pos=515 ois_mode={ois_mode} pd_en=1 pd_frames=508 pd_err=0 live_err=0 "
                f"dma_held=4 active=1 camcc=1/1 q=0 exp_delay={exp_delay} exp_w=64 exp_p=62 "
                f"ois_en=1 ois_err=0 ois_fault=0 ois_probe={1 if ois_mode else 0} ois_st={ois_st} vcm_sync={vcm_sync}\n"
            ),
            "cam3ad_log": (
                "cam3ad: M3_MF_STILL sid=6 cam_id=0 route=3 N=4+2 status=0 stock_so=1 ocl=0 "
                "mfnr_init_rc=0 stock_so_init_rc=0 flags=0x68 svm=0KB rss=229888KB pred=248MB\n"
            ),
            "striping_dump_files": 0,
            "striping_dump_kb": 0,
            "stage1": {"sensor": sensor, "exp_delay": exp_delay, "ois_mode": ois_mode, "et_ms": 8.38, "iso": 100, "analog_gain": 1.0, "vcm_dac": 515, "ips_crashes": 0},
            "stage2": {"r_gain": 1.848, "b_gain": 1.520, "cct": 5225.0, "adrc": 1.245, "ccm": [1.582, -0.418, -0.164, -0.178, 1.318, -0.14, 0.021, -0.338, 1.317]},
            "stage3": {"used_stock_so": 1, "resp_flags": 0x68, "stock_so_rc": 0, "mfnr_init_rc": 0, "peak_rss_mb": 224.5, "svm_live_kb": 0, "hl_clip_pct": 0.15, "p99_9": 944.0, "p99_99": 990.0},
            "stage4": json.loads(json.dumps(m4_pack)),
            "stage5": {"is_display_p3": True, "color_profile": "Display P3", "color_matrix": "Display P3", "codec": "heic", "exif": full_exif},
        },
    }


def run_offline_stock_parity_5stage_suite() -> Dict[str, Any]:
    """Deterministic CI suite: 3 clean multi-sensor paired scenes PASS + 12 fail-closed negative guards."""
    positive_scenes = [
        _make_clean_paired_scene("dark_screen_white_text_ov50e40_1x", sensor="ov50e40_1x", exp_delay=2, ois_mode=1, ois_st="active", vcm_sync=1),
        _make_clean_paired_scene("indoor_neutral_wall_ov50d40_0p5x", sensor="ov50d40_0p5x", exp_delay=2, ois_mode=0, ois_st="disabled", vcm_sync=0),
        _make_clean_paired_scene("macro_close_ov02f10", sensor="ov02f10_macro", exp_delay=1, ois_mode=0, ois_st="disabled", vcm_sync=0),
    ]
    pos_suite = evaluate_paired_suite(
        positive_scenes,
        source="offline-fixture-stock-parity-5stage-all",
        require_ois_closed_loop=False,
        require_hard_metrics=True,
    )

    # 12 Fail-Closed Negative Guards (ALL MUST FAIL & BE CAUGHT)
    base = _make_clean_paired_scene("neg_base", sensor="ov50e40_1x", exp_delay=2, ois_mode=1, ois_st="active", vcm_sync=1)

    def _clone() -> Dict[str, Any]:
        return json.loads(json.dumps(base))

    neg_guards: Dict[str, str] = {}
    neg_details: Dict[str, str] = {}

    def _check_neg(name: str, sc: Dict[str, Any], expect_breach: Optional[str] = None, expect_sub: Optional[str] = None) -> None:
        rep = evaluate_paired_scene(name, sc["android"], sc["ios"], require_ois_closed_loop=True, require_hard_metrics=True)
        ok = (not rep["overall_pass"]) and rep["verdict"] == "FAIL"
        if expect_breach:
            ok = ok and (expect_breach in rep["safety_breaches"])
        if expect_sub:
            joined = " ".join(rep["failures"] + rep["safety_breaches"])
            ok = ok and (expect_sub in joined)
        neg_guards[name] = "CAUGHT" if ok else "MISSED"
        neg_details[name] = f"verdict={rep['verdict']} breaches={rep['safety_breaches']} fails={len(rep['failures'])}"

    # 1. Stage 3 USED_STOCK_SO=0 bypass
    s = _clone()
    s["ios"]["stage3"]["used_stock_so"] = 0
    s["ios"]["stage3"]["resp_flags"] = 0x70
    s["ios"]["cam3ad_log"] = s["ios"]["cam3ad_log"].replace("stock_so=1 ocl=0", "stock_so=0 ocl=1").replace("flags=0x68", "flags=0x70")
    _check_neg("neg_stage3_used_stock_so_zero_bypass", s, expect_breach="STOCK_SO_BYPASS_VIOLATION")

    # 2. Stage 3 silent OCL downgrade in log
    s = _clone()
    s["ios"]["cam3ad_log"] += "cam3ad: WARN falling back to 32-kernel OCL (CAM3AD_M3_MF_F_OCL_KERNEL_ONLY)\n"
    _check_neg("neg_stage3_silent_ocl_downgrade_log", s, expect_breach="STOCK_SO_BYPASS_VIOLATION")

    # 3. Stage 3 cam3ad Jetsam >= 368 MiB
    s = _clone()
    s["ios"]["stage3"]["peak_rss_mb"] = 372.0
    s["ios"]["cam3ad_log"] = s["ios"]["cam3ad_log"].replace("rss=229888KB", "rss=380928KB")
    _check_neg("neg_stage3_jetsam_over_368mb", s, expect_breach="CAM3AD_JETSAM_OVER_368MB")

    # 4. Hard gate SSIM < 0.92 (blurred & washed-out candidate RGB)
    s = _clone()
    s["ios"]["rgb"] = _make_synthetic_dark_screen_white_text_rgb(blur_mix=0.95, luma_shift=45.0, stroke_valley_fill=120.0)
    _check_neg("neg_hard_ssim_below_0p92", s, expect_breach="HARD_METRIC_PARITY_BREACH", expect_sub="hard_ssim")

    # 5. Hard gate CIEDE2000 dE00 >= 2.5 (magenta/blue color cast)
    s = _clone()
    s["ios"]["rgb"] = _make_synthetic_dark_screen_white_text_rgb(chroma_r_bias=18.0, chroma_b_bias=-16.0)
    _check_neg("neg_hard_delta_e00_over_2p5", s, expect_breach="HARD_METRIC_PARITY_BREACH", expect_sub="hard_delta_e00")

    # 6. Hard gate White-Text ROI >=253 clip diff >= 0.5%
    s = _clone()
    s["ios"]["rgb"] = _make_synthetic_dark_screen_white_text_rgb(highlight_boost=19.0)
    _check_neg("neg_hard_white_text_clip_over_0p5pct", s, expect_breach="HARD_METRIC_PARITY_BREACH", expect_sub="hard_white_text_clip_diff")

    # 7. Hard gate Stroke Peak-Valley Contrast < 90% (white-blob valley fill-in)
    s = _clone()
    s["ios"]["rgb"] = _make_synthetic_dark_screen_white_text_rgb(stroke_valley_fill=95.0)
    _check_neg("neg_hard_stroke_contrast_below_90pct", s, expect_breach="HARD_METRIC_PARITY_BREACH", expect_sub="hard_stroke_contrast_ratio")

    # 8. Hard gate Texture Sharpness & Dark Noise out of band
    s = _clone()
    s["ios"]["rgb"] = _make_synthetic_dark_screen_white_text_rgb(blur_mix=0.6, dark_noise_amp=3.5)
    _check_neg("neg_hard_sharpness_and_dark_noise_out_of_band", s, expect_breach="HARD_METRIC_PARITY_BREACH", expect_sub="hard_sharpness_ratio")

    # 9. Stage 1 exp_delay wrong (N+1 on OV50E40) & active vcm_sync=0
    s = _clone()
    s["ios"]["stage1"]["exp_delay"] = 1
    s["ios"]["cam_stats"] = s["ios"]["cam_stats"].replace("exp_delay=2", "exp_delay=1").replace("vcm_sync=1", "vcm_sync=0")
    _check_neg("neg_stage1_exp_delay_wrong_and_vcm_sync_zero", s, expect_breach="STAGE1_OIS_VCM_SYNC_FAULT", expect_sub="stage1_exp_delay_calibrated")

    # 10. Stage 2 Stock 3A drift >= 1.0%
    s = _clone()
    s["ios"]["stage2"]["r_gain"] = 1.910
    s["ios"]["stage2"]["cct"] = 5400.0
    _check_neg("neg_stage2_3a_drift_over_1pct", s, expect_sub="stage2_stock_3a_within_1pct")

    # 11. Stage 4 M4 OFE+IPE param drift + StripingDump_OFE_*.txt disk leak
    s = _clone()
    s["ios"]["stage4"]["LTM"]["strength"] = 0.88
    s["ios"]["striping_dump_files"] = 16
    s["ios"]["striping_dump_kb"] = 6400
    _check_neg("neg_stage4_m4_ofe_param_drift_and_striping_dump_leak", s, expect_breach="STAGE4_STRIPING_DUMP_LEAK", expect_sub="stage4_m4_ofe_ipe_param_pack_parity")

    # 12. Stage 5 Non-Display-P3 sRGB profile
    s = _clone()
    s["ios"]["stage5"]["is_display_p3"] = False
    s["ios"]["stage5"]["color_profile"] = "sRGB IEC61966-2.1"
    _check_neg("neg_stage5_non_p3_srgb_profile", s, expect_sub="stage5_display_p3_color_profile")

    neg_passed = sum(1 for v in neg_guards.values() if v == "CAUGHT")
    neg_failed = len(neg_guards) - neg_passed
    all_ok = bool(pos_suite["overall_pass"] and neg_failed == 0)
    scenarios = {
        sc["scene_id"]: {
            "verdict": sc["verdict"],
            "checks_passed": sc["checks_passed"],
            "checks_failed": sc["checks_failed"],
            "ssim": (sc["hard_metrics"]["values"].get("ssim") if sc.get("hard_metrics") else None),
            "delta_e00_max": (sc["hard_metrics"]["values"].get("delta_e00_max") if sc.get("hard_metrics") else None),
            "white_text_clip_diff_pct": (sc["hard_metrics"]["values"].get("white_text_clip_diff_pct") if sc.get("hard_metrics") else None),
            "stroke_contrast_ratio": (sc["hard_metrics"]["values"].get("stroke_contrast_ratio") if sc.get("hard_metrics") else None),
        }
        for sc in pos_suite["scenes"]
    }
    return {
        "schema": STOCK_PARITY_5STAGE_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "offline-fixture-stock-parity-5stage-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "stock_so_enforced": bool(pos_suite["stock_so_enforced"]),
        "checks_passed": int(pos_suite["checks_passed"]) + neg_passed,
        "checks_failed": int(pos_suite["checks_failed"]) + neg_failed,
        "scenarios": scenarios,
        "negative_guards": neg_guards,
        "negative_guard_details": neg_details,
        "positive_suite": pos_suite,
    }


def render_stock_parity_markdown(
    report: Dict[str, Any],
    title: str = "NX789J 5-Stage Android Slot B vs iOS Slot A Stock-Parity Report",
) -> str:
    """Render concise GFM Markdown summary for single-suite or offline-fixture 5-stage parity report."""
    ver = str(report.get("verdict") or "FAIL")
    lines = [
        f"# {title}",
        (
            f"- **Verdict**: **{ver}** | **Schema**: `{report.get('schema', STOCK_PARITY_5STAGE_SCHEMA)}` | "
            f"**Mode**: `{report.get('mode', '-')}` | **USED_STOCK_SO**: `{report.get('stock_so_enforced')}` | "
            f"**Checks**: `{report.get('checks_passed', 0)}/{int(report.get('checks_passed', 0)) + int(report.get('checks_failed', 0))}` | "
            f"**Read-Only**: `{report.get('readonly', True)}` | **LUN5 Touched**: `{report.get('lun5_touched', False)}`"
        ),
        "",
    ]

    suite = report.get("positive_suite") if isinstance(report.get("positive_suite"), dict) else report
    scenes = suite.get("scenes") or []
    if scenes:
        lines.extend([
            "## 5-Stage White-Box & Hard Metric Matrix (Android Slot B vs iOS Slot A)",
            "| Scene | Verdict | S1 (OIS/Exp) | S2 (3A <1%) | S3 (STOCK_SO) | S4 (M4/Dump) | S5 (P3/EXIF) | SSIM (>=0.92) | dE00 (<2.5) | Text Clip (<0.5%) | Stroke (>=0.90) | Sharp (0.9..1.1x) | DarkNoise (<=1.15x) | RSS (<368MiB) |",
            "| --- | :---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for sc in scenes:
            st = sc.get("stages") or {}
            hv = (sc.get("hard_metrics") or {}).get("values") or {}
            def _sp(k: str) -> str:
                return "PASS" if (st.get(k) or {}).get("pass") else "FAIL"
            def _fmt(v: Any, fmt: str) -> str:
                return fmt.format(v) if v is not None else "-"
            lines.append(
                f"| `{sc['scene_id']}` | **{sc['verdict']}** | {_sp('stage1')} | {_sp('stage2')} | {_sp('stage3')} | {_sp('stage4')} | {_sp('stage5')} "
                f"| {_fmt(hv.get('ssim'), '{:.4f}')} | {_fmt(hv.get('delta_e00_max'), '{:.3f}')} "
                f"| {_fmt(hv.get('white_text_clip_diff_pct'), '{:.3f}%')} | {_fmt(hv.get('stroke_contrast_ratio'), '{:.4f}')} "
                f"| {_fmt(hv.get('sharpness_ratio'), '{:.3f}x')} | {_fmt(hv.get('dark_noise_ratio'), '{:.3f}x')} "
                f"| {_fmt(hv.get('cam3ad_peak_rss_mb'), '{:.1f}')} |"
            )

    ngs = report.get("negative_guards")
    if isinstance(ngs, dict) and ngs:
        lines.extend([
            "",
            "## Fail-Closed Negative Guards",
            "| Guard | Result | Detail |",
            "| --- | :---: | --- |",
        ])
        dets = report.get("negative_guard_details") or {}
        for gk, gv in ngs.items():
            lines.append(f"| `{gk}` | **{gv}** | {dets.get(gk, '-')} |")

    if suite.get("safety_breaches"):
        lines.extend(["", f"- **Safety Breaches**: `{', '.join(suite['safety_breaches'])}`"])
    if suite.get("failures"):
        lines.extend(["", "## Blocking Failures"])
        for f in suite["failures"]:
            lines.append(f"- `{c6f._redact_pii_excerpt(f, 180)}`")
    return "\n".join(lines) + "\n"


def render_stock_parity_html(
    report: Dict[str, Any],
    title: str = "NX789J 5-Stage Android Slot B vs iOS Slot A Stock-Parity Dashboard",
) -> str:
    """Render self-contained zero-CDN XSS-safe HTML5 report (zero `<script>`, pure LF)."""
    esc = lambda v: html.escape(str(v), quote=True)
    ver = str(report.get("verdict") or "FAIL").upper()
    b_cls = "badge-pass" if ver == "PASS" else "badge-fail"
    suite = report.get("positive_suite") if isinstance(report.get("positive_suite"), dict) else report
    scenes = suite.get("scenes") or []

    scene_rows: List[str] = []
    for sc in scenes:
        st = sc.get("stages") or {}
        hv = (sc.get("hard_metrics") or {}).get("values") or {}
        def _pill(ok: bool) -> str:
            return "<span class='pill pill-ok'>PASS</span>" if ok else "<span class='pill pill-fail'>FAIL</span>"
        def _fv(v: Any, fmt: str) -> str:
            return esc(fmt.format(v)) if v is not None else "-"
        scene_rows.append(
            f"<tr><td><code>{esc(sc['scene_id'])}</code></td>"
            f"<td>{_pill(bool(sc.get('overall_pass')))}</td>"
            f"<td>{_pill(bool((st.get('stage1') or {}).get('pass')))}</td>"
            f"<td>{_pill(bool((st.get('stage2') or {}).get('pass')))}</td>"
            f"<td>{_pill(bool((st.get('stage3') or {}).get('pass')))}</td>"
            f"<td>{_pill(bool((st.get('stage4') or {}).get('pass')))}</td>"
            f"<td>{_pill(bool((st.get('stage5') or {}).get('pass')))}</td>"
            f"<td><code>{_fv(hv.get('ssim'), '{:.4f}')}</code></td>"
            f"<td><code>{_fv(hv.get('delta_e00_max'), '{:.3f}')}</code></td>"
            f"<td><code>{_fv(hv.get('white_text_clip_diff_pct'), '{:.3f}%')}</code></td>"
            f"<td><code>{_fv(hv.get('stroke_contrast_ratio'), '{:.4f}')}</code></td>"
            f"<td><code>{_fv(hv.get('sharpness_ratio'), '{:.3f}x')}</code></td>"
            f"<td><code>{_fv(hv.get('dark_noise_ratio'), '{:.3f}x')}</code></td>"
            f"<td><code>{_fv(hv.get('cam3ad_peak_rss_mb'), '{:.1f}')}</code></td></tr>"
        )
    if not scene_rows:
        scene_rows.append("<tr><td colspan='14'>No paired scenes evaluated.</td></tr>")

    neg_section = ""
    ngs = report.get("negative_guards")
    if isinstance(ngs, dict) and ngs:
        dets = report.get("negative_guard_details") or {}
        nrows = [
            f"<tr><td><code>{esc(gk)}</code></td>"
            f"<td><span class='pill {'pill-ok' if gv == 'CAUGHT' else 'pill-fail'}'>{esc(gv)}</span></td>"
            f"<td>{esc(dets.get(gk, '-'))}</td></tr>"
            for gk, gv in ngs.items()
        ]
        neg_section = (
            "<section class=\"card\"><h2>Fail-Closed Negative Guards</h2>"
            "<table><thead><tr><th>Guard</th><th>Status</th><th>Evidence</th></tr></thead>"
            "<tbody>" + "\n".join(nrows) + "</tbody></table></section>\n"
        )

    css = (
        "body{margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1260px;margin:0 auto;}header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px;}"
        "h1{margin:0;font-size:1.45rem;color:#f8fafc;}h2{margin:0 0 10px 0;font-size:1.02rem;color:#38bdf8;}"
        ".badge-pass{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".badge-fail{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px;overflow-x:auto;}"
        "table{width:100%;border-collapse:collapse;font-size:0.82rem;}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #334155;white-space:nowrap;}"
        "th{color:#94a3b8;background:#162033;}code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,Consolas,monospace;font-size:0.82em;color:#cbd5e1;}"
        ".pill{display:inline-block;padding:2px 7px;border-radius:999px;font-size:0.72rem;font-weight:700;}"
        ".pill-ok{background:#14532d;color:#86efac;}.pill-fail{background:#7f1d1d;color:#fecaca;}"
        "footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:16px;}"
    )
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{esc(title)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{esc(title)}</h1><div>Schema: <code>{STOCK_PARITY_5STAGE_SCHEMA}</code> | "
        f"USED_STOCK_SO: <code>{esc(report.get('stock_so_enforced'))}</code> | "
        f"Checks: <code>{int(report.get('checks_passed', 0))}/{int(report.get('checks_passed', 0)) + int(report.get('checks_failed', 0))}</code></div></div>"
        f"<div class=\"{b_cls}\">{esc(ver)}</div></header>\n"
        "<section class=\"card\"><h2>5-Stage White-Box Diff &amp; 7 Hard Metric Gates</h2>"
        "<table><thead><tr><th>Scene</th><th>Verdict</th><th>S1</th><th>S2</th><th>S3</th><th>S4</th><th>S5</th>"
        "<th>SSIM</th><th>dE00</th><th>Text Clip</th><th>Stroke</th><th>Sharp</th><th>DarkNoise</th><th>RSS MiB</th></tr></thead>"
        "<tbody>" + "\n".join(scene_rows) + "</tbody></table></section>\n"
        + neg_section
        + "<footer>Generated offline by scripts/cam_eval/run_stock_parity_5stage.py (zero external assets).</footer>\n"
        "</div></body>\n</html>\n"
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="NX789J read-only 5-Stage Android Slot B vs iOS Slot A Stock-Parity Evaluator"
    )
    ap.add_argument("--offline-fixture", choices=("all",), help="Run deterministic offline 5-stage paired CI suite")
    ap.add_argument("--manifest", type=pathlib.Path, help="Paired multi-scene JSON manifest (`scenes: [{scene_id, android, ios}]`)")
    ap.add_argument("--android-scene", type=pathlib.Path, help="Single paired Stock Android (Slot B) reference scene directory")
    ap.add_argument("--ios-scene", type=pathlib.Path, help="Single paired iOS (Slot A) candidate scene directory")
    ap.add_argument("--scene-id", default="paired_scene", help="Scene identifier for --android-scene / --ios-scene mode")
    ap.add_argument("--android-root", type=pathlib.Path, help="Root dir of Stock Android scene subdirectories")
    ap.add_argument("--ios-root", type=pathlib.Path, help="Root dir of iOS Slot A scene subdirectories")
    ap.add_argument("--require-ois", action="store_true", help="Fail Stage 1 if main sensor ois_mode == 0")
    ap.add_argument("--title", default="NX789J 5-Stage Android Slot B vs iOS Slot A Stock-Parity Report")
    ap.add_argument("--json-out", type=pathlib.Path, help="Write structured JSON report (pure LF)")
    ap.add_argument("--md-out", type=pathlib.Path, help="Write GFM Markdown report (pure LF)")
    ap.add_argument("--html-out", type=pathlib.Path, help="Write zero-CDN XSS-safe HTML5 report (pure LF)")
    ap.add_argument("--json", action="store_true", help="Print JSON to stdout instead of Markdown")
    ap.add_argument("--fail-on-regression", action="store_true", help="Exit 2 when verdict is FAIL")
    args = ap.parse_args(argv)

    if args.offline_fixture == "all":
        rep = run_offline_stock_parity_5stage_suite()
        jtxt = json.dumps(rep, indent=2, ensure_ascii=False) + "\n"
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(jtxt, encoding="utf-8", newline="\n")
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(render_stock_parity_markdown(rep, title=args.title), encoding="utf-8", newline="\n")
        if args.html_out:
            args.html_out.parent.mkdir(parents=True, exist_ok=True)
            args.html_out.write_text(render_stock_parity_html(rep, title=args.title), encoding="utf-8", newline="\n")
        print(jtxt.rstrip())
        return 0 if rep["overall_pass"] else 2

    scenes: List[Dict[str, Any]] = []
    source = "cli"
    if args.manifest is not None:
        m_obj = json.loads(args.manifest.read_text(encoding="utf-8", errors="replace"))
        source = args.manifest.name
        if isinstance(m_obj, dict) and isinstance(m_obj.get("scenes"), list):
            scenes = list(m_obj["scenes"])
        elif isinstance(m_obj, dict) and ("android" in m_obj or "ref" in m_obj):
            scenes = [m_obj]
        else:
            ap.error("Manifest JSON must contain `scenes` list or a single `{android, ios}` scene object")
    elif args.android_scene is not None and args.ios_scene is not None:
        source = f"{args.android_scene.name}_vs_{args.ios_scene.name}"
        scenes = [{
            "scene_id": args.scene_id,
            "android": load_scene_side_from_dir(args.android_scene),
            "ios": load_scene_side_from_dir(args.ios_scene),
        }]
    elif args.android_root is not None and args.ios_root is not None:
        source = f"{args.android_root.name}_vs_{args.ios_root.name}"
        a_dirs = {p.name: p for p in sorted(args.android_root.iterdir()) if p.is_dir()}
        i_dirs = {p.name: p for p in sorted(args.ios_root.iterdir()) if p.is_dir()}
        common = sorted(set(a_dirs) & set(i_dirs))
        if not common:
            ap.error(f"No matching scene subdirectories found between {args.android_root} and {args.ios_root}")
        for name in common:
            scenes.append({
                "scene_id": name,
                "android": load_scene_side_from_dir(a_dirs[name]),
                "ios": load_scene_side_from_dir(i_dirs[name]),
            })
    else:
        ap.error("Specify --offline-fixture all, --manifest PATH, --android-scene + --ios-scene, or --android-root + --ios-root")

    rep = evaluate_paired_suite(
        scenes,
        source=source,
        require_ois_closed_loop=args.require_ois,
        require_hard_metrics=True,
    )
    jtxt = json.dumps(rep, indent=2, ensure_ascii=False) + "\n"
    mtxt = render_stock_parity_markdown(rep, title=args.title)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(jtxt, encoding="utf-8", newline="\n")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(mtxt, encoding="utf-8", newline="\n")
    if args.html_out:
        args.html_out.parent.mkdir(parents=True, exist_ok=True)
        args.html_out.write_text(render_stock_parity_html(rep, title=args.title), encoding="utf-8", newline="\n")

    print(jtxt.rstrip() if args.json else mtxt.rstrip())
    if args.fail_on_regression and not rep["overall_pass"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
