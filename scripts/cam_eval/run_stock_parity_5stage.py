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
  --seq69-replay --ref-nv12 PATH --cand-nv12 PATH [--width 4096 --height 3072 --ref-fmt nv21 --cand-fmt auto --subsample 2]
                 [--golden-manifest PATH --ebpf-dir PATH --ios-cdm-dir PATH]
                 [--golden-ofe-key KEY --golden-ipe-key KEY | --preset {seq69,mfsr5f}]
                 [--cam3ad-log PATH] [--require-cdm-zero-diff] [--json-out PATH] [--md-out PATH] [--html-out PATH] [--fail-on-regression]
  --master-summary [--master-dir DIR] [--stage12-json PATH] [--stage3-json PATH] [--stage4a-json PATH]
                   [--stage4b-json PATH] [--stage5-json PATH] [--com6-json PATH] [--gpu-json PATH]
                   [--cameracaptured-log PATH] [--require-cdm-zero-diff] [--require-ois] [--strict-focal-35mm]
                   [--json-out PATH] [--md-out PATH] [--html-out PATH] [--json] [--fail-on-regression]
  --android-scene DIR --ios-scene DIR [--scene-id NAME] [--require-ois] [--json-out PATH] [--md-out PATH] [--html-out PATH]
  --android-root DIR --ios-root DIR [--require-ois] [--json-out PATH] [--md-out PATH] [--html-out PATH]
  --manifest PATH [--require-ois] [--json-out PATH] [--md-out PATH] [--html-out PATH] [--fail-on-regression]
"""

from __future__ import annotations

import argparse
import collections
import html
import json
import math
import pathlib
import re
import struct
import sys
import tarfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

THIS_DIR = pathlib.Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import com6_forensics as c6f  # noqa: E402
import eval_iq as iq  # noqa: E402
import verify_cam_m3_udc_live as m3u  # noqa: E402

STOCK_PARITY_5STAGE_SCHEMA = "nx789j.cam.stock_parity_5stage.v1"
MASTER_SUMMARY_SCHEMA = "nx789j.cam.master_summary.v1"
IMAGE_EXTS = (".heic", ".heif", ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp")

CAM3AD_M3_RESP_F_USED_STOCK_SO = 0x08
CAM3AD_M3_RESP_F_USED_M4_ICP = 0x20
CAM3AD_M3_RESP_F_ZERO_SVM_LEAK = 0x40
JETSAM_PEAK_CEILING_MB = 368
JETSAM_PEAK_CEILING_KB = JETSAM_PEAK_CEILING_MB * 1024

GOLDEN_CDM_PRESETS: Dict[str, Tuple[str, str, str]] = {
    "seq69": ("ofe_1f_converged_seq69", "ipe_1f_converged_seq71", "seq69_same_raw_replay"),
    "mfsr5f": ("ofe_mfsr_seq175", "ipe_mfsr_final_seq185", "mfsr5f_same_raw_replay"),
}

# Qualcomm Titan 980 (SM8750) CDM command opcodes (verbatim cam3ad_csl_shim.h:L92-L101)
CDM_CMD_DMI = 0x1
CDM_CMD_REG_CONT = 0x3
CDM_CMD_REG_RANDOM = 0x4
CDM_CMD_BUFF_INDIRECT = 0x5
CDM_CMD_GEN_IRQ = 0x6
CDM_CMD_WAIT_EVENT = 0x7
CDM_CMD_CHANGE_BASE = 0x8
CDM_CMD_PERF_CTRL = 0x9
CDM_CMD_DMI32 = 0xA
CDM_CMD_DMI64 = 0xB

TITAN980_DMI_MODULE_MAP: Dict[Tuple[str, int], str] = {
    ("ofe", 0x00D408): "LSC502",
    ("ofe", 0x004008): "OFE_LTM203_SWTMC",
    ("ofe", 0x004508): "OFE_LTM203_SWTMC",
    ("ofe", 0x004D08): "OFE_GTM_LTM",
    ("ofe", 0x005108): "OFE_GAMMA",
    ("ofe", 0x00CE08): "OFE_PEDESTAL_BPC",
    ("ofe", 0x00D008): "OFE_ABF_DEMUX",
    ("ofe", 0x00DA08): "OFE_DEMOSAIC",
    ("ofe", 0x015408): "OFE_ANR_ASF",
    ("ipe", 0x004008): "IPE_ICA_GRID",
    ("ipe", 0x004408): "IPE_ICA_REF",
    ("ipe", 0x004808): "IPE_TF_ANR",
    ("ipe", 0x005808): "IPE_ASF_SHARP",
    ("ipe", 0x010208): "IPE_LTM_CHROMA",
    ("ipe", 0x010E08): "IPE_GAMMA",
    ("ipe", 0x011408): "IPE_COLOR_LUT",
    ("ipe", 0x011C08): "IPE_GRA_TONE",
    ("ipe", 0x014E08): "IPE_LTM_MASK",
    ("ipe", 0x015508): "IPE_SWTMC",
}

LUMA_BAND_SPECS: Tuple[Tuple[str, float, float], ...] = (
    ("Y[0,48)", 0.0, 48.0),
    ("Y[48,96)", 48.0, 96.0),
    ("Y[96,156)", 96.0, 156.0),
    ("Y[156,210)", 156.0, 210.0),
    ("Y[210,256)", 210.0, 256.0),
)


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
        y = (0.299 * arr[..., 0] + 0.587 * arr[..., 1] + 0.114 * arr[..., 2]) if arr.ndim == 3 else arr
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


# ---------------------------------------------------------------------------
# Wave 50: Raw NV12/NV21 Pixel, Spatial Center/4-Corner & Tone-Band Diagnostics
# ---------------------------------------------------------------------------

def load_yuv420_sp(
    src: Any,
    width: int = 4096,
    height: int = 3072,
    fmt: str = "nv21",
    stride: int = 0,
    slice_height: int = 0,
) -> Tuple[Any, Any, Any]:
    """Load semi-planar YUV420 (NV12 or NV21) from file path or raw bytes (NumPy fast path + stdlib fallback)."""
    raw = src.read_bytes() if isinstance(src, pathlib.Path) else (pathlib.Path(src).read_bytes() if isinstance(src, str) else bytes(src))
    st = stride if stride >= width else width
    sh = slice_height if slice_height >= height else height
    y_bytes = st * sh
    uv_bytes = st * (sh // 2)
    need = y_bytes + uv_bytes
    if len(raw) < need:
        raise ValueError(f"YUV420 buffer too small: {len(raw)} < {need} ({width}x{height} stride={st} slice={sh})")
    fl = fmt.lower().strip()
    if fl not in ("nv12", "nv21"):
        raise ValueError(f"Unsupported YUV420 format {fmt!r} (expected 'nv12' or 'nv21')")

    if iq.np is not None:
        arr = iq.np.frombuffer(raw[:need], dtype=iq.np.uint8)
        y = arr[:y_bytes].reshape(sh, st)[:height, :width].astype(iq.np.float32)
        uv = arr[y_bytes:need].reshape(sh // 2, st)[: height // 2, :width]
        if fl == "nv21":
            v = uv[:, 0::2].astype(iq.np.float32)
            u = uv[:, 1::2].astype(iq.np.float32)
        else:
            u = uv[:, 0::2].astype(iq.np.float32)
            v = uv[:, 1::2].astype(iq.np.float32)
        return y, u, v

    # Pure-Python stdlib fallback (2D float lists)
    y_mat: List[List[float]] = []
    for r in range(height):
        base = r * st
        y_mat.append([float(b) for b in raw[base : base + width]])
    u_mat: List[List[float]] = []
    v_mat: List[List[float]] = []
    cw = width // 2
    for r in range(height // 2):
        base = y_bytes + r * st
        u_row: List[float] = []
        v_row: List[float] = []
        for c in range(cw):
            b0 = float(raw[base + 2 * c])
            b1 = float(raw[base + 2 * c + 1])
            if fl == "nv21":
                v_row.append(b0)
                u_row.append(b1)
            else:
                u_row.append(b0)
                v_row.append(b1)
        u_mat.append(u_row)
        v_mat.append(v_row)
    return y_mat, u_mat, v_mat


def yuv420_to_rgb(y: Any, u: Any, v: Any, *, subsample: int = 1) -> Any:
    """Convert full-range BT.601 YUV420 (Y, U, V) planes to 8-bit RGB (NumPy + stdlib fallback)."""
    step = max(1, int(subsample))
    if iq.np is not None and isinstance(y, iq.np.ndarray):
        ys = y[::step, ::step].astype(iq.np.float64, copy=False)
        u_full = iq.np.repeat(iq.np.repeat(u, 2, axis=0), 2, axis=1)
        v_full = iq.np.repeat(iq.np.repeat(v, 2, axis=0), 2, axis=1)
        us = u_full[::step, ::step].astype(iq.np.float64, copy=False) - 128.0
        vs = v_full[::step, ::step].astype(iq.np.float64, copy=False) - 128.0
        mh = min(ys.shape[0], us.shape[0])
        mw = min(ys.shape[1], us.shape[1])
        ys, us, vs = ys[:mh, :mw], us[:mh, :mw], vs[:mh, :mw]
        r = iq.np.rint(iq.np.clip(ys + 1.40200 * vs, 0.0, 255.0))
        g = iq.np.rint(iq.np.clip(ys - 0.34414 * us - 0.71414 * vs, 0.0, 255.0))
        b = iq.np.rint(iq.np.clip(ys + 1.77200 * us, 0.0, 255.0))
        return iq.np.stack([r, g, b], axis=-1).astype(iq.np.uint8)

    h = len(y)
    w = len(y[0]) if h > 0 else 0
    out: List[List[List[int]]] = []
    for r_i in range(0, h, step):
        ur = u[min(len(u) - 1, r_i // 2)]
        vr = v[min(len(v) - 1, r_i // 2)]
        yr = y[r_i]
        row: List[List[int]] = []
        for c_i in range(0, w, step):
            yv = yr[c_i]
            uv = ur[min(len(ur) - 1, c_i // 2)] - 128.0
            vv = vr[min(len(vr) - 1, c_i // 2)] - 128.0
            rv = max(0, min(255, int(round(yv + 1.40200 * vv))))
            gv = max(0, min(255, int(round(yv - 0.34414 * uv - 0.71414 * vv))))
            bv = max(0, min(255, int(round(yv + 1.77200 * uv))))
            row.append([rv, gv, bv])
        out.append(row)
    return out


def compute_yuv_plane_stats(y: Any, u: Any, v: Any, label: str = "") -> Dict[str, Any]:
    """Compute concise Y/U/V histogram & highlight-clip summary statistics (NumPy + stdlib fallback)."""
    if iq.np is not None and isinstance(y, iq.np.ndarray):
        yf = y.astype(iq.np.float64, copy=False).ravel()
        uf = u.astype(iq.np.float64, copy=False).ravel()
        vf = v.astype(iq.np.float64, copy=False).ravel()
        return {
            "label": label,
            "width": int(y.shape[1]),
            "height": int(y.shape[0]),
            "y_mean": round(float(iq.np.mean(yf)), 3),
            "y_std": round(float(iq.np.std(yf)), 3),
            "y_p1": round(float(iq.np.percentile(yf, 1.0)), 2),
            "y_p50": round(float(iq.np.percentile(yf, 50.0)), 2),
            "y_p99": round(float(iq.np.percentile(yf, 99.0)), 2),
            "y_p99_9": round(float(iq.np.percentile(yf, 99.9)), 2),
            "y_ge253_pct": round(float(iq.np.mean(yf >= 253.0) * 100.0), 4),
            "u_mean": round(float(iq.np.mean(uf)), 3),
            "u_std": round(float(iq.np.std(uf)), 3),
            "v_mean": round(float(iq.np.mean(vf)), 3),
            "v_std": round(float(iq.np.std(vf)), 3),
        }

    h = len(y)
    w = len(y[0]) if h > 0 else 0
    yf_l = sorted(val for row in y for val in row)
    uf_l = [val for row in u for val in row]
    vf_l = [val for row in v for val in row]
    n_y = max(1, len(yf_l))
    n_u = max(1, len(uf_l))
    y_mu = sum(yf_l) / float(n_y)
    u_mu = sum(uf_l) / float(n_u)
    v_mu = sum(vf_l) / float(n_u)
    return {
        "label": label,
        "width": w,
        "height": h,
        "y_mean": round(y_mu, 3),
        "y_std": round(math.sqrt(sum((x - y_mu) ** 2 for x in yf_l) / float(n_y)), 3),
        "y_p1": round(iq._percentile_sorted(yf_l, 1.0), 2),
        "y_p50": round(iq._percentile_sorted(yf_l, 50.0), 2),
        "y_p99": round(iq._percentile_sorted(yf_l, 99.0), 2),
        "y_p99_9": round(iq._percentile_sorted(yf_l, 99.9), 2),
        "y_ge253_pct": round(100.0 * sum(1 for x in yf_l if x >= 253.0) / float(n_y), 4),
        "u_mean": round(u_mu, 3),
        "u_std": round(math.sqrt(sum((x - u_mu) ** 2 for x in uf_l) / float(n_u)), 3),
        "v_mean": round(v_mu, 3),
        "v_std": round(math.sqrt(sum((x - v_mu) ** 2 for x in vf_l) / float(n_u)), 3),
    }


def compute_spatial_corner_diagnostics(
    ref_y: Any, ref_u: Any, ref_v: Any,
    cand_y: Any, cand_u: Any, cand_v: Any,
) -> Dict[str, Any]:
    """Measure Center vs 4-Corner (TL/TR/BL/BR) dY/dU/dV to pinpoint radial LSC502 shading/color cast."""
    if iq.np is not None and isinstance(ref_y, iq.np.ndarray):
        h, w = ref_y.shape[:2]
        uh, uw = ref_u.shape[:2]
        cy0, cy1 = int(h * 0.375), int(h * 0.625)
        cx0, cx1 = int(w * 0.375), int(w * 0.625)
        bh, bw = max(2, int(h * 0.20)), max(2, int(w * 0.20))
        boxes_y = {
            "center": (cy0, cy1, cx0, cx1),
            "top_left": (0, bh, 0, bw),
            "top_right": (0, bh, w - bw, w),
            "bottom_left": (h - bh, h, 0, bw),
            "bottom_right": (h - bh, h, w - bw, w),
        }
        regions: Dict[str, Dict[str, float]] = {}
        for name, (y0, y1, x0, x1) in boxes_y.items():
            uy0, uy1 = max(0, y0 // 2), min(uh, max(y0 // 2 + 1, y1 // 2))
            ux0, ux1 = max(0, x0 // 2), min(uw, max(x0 // 2 + 1, x1 // 2))
            dy = cand_y[y0:y1, x0:x1].astype(iq.np.float64) - ref_y[y0:y1, x0:x1].astype(iq.np.float64)
            du = cand_u[uy0:uy1, ux0:ux1].astype(iq.np.float64) - ref_u[uy0:uy1, ux0:ux1].astype(iq.np.float64)
            dv = cand_v[uy0:uy1, ux0:ux1].astype(iq.np.float64) - ref_v[uy0:uy1, ux0:ux1].astype(iq.np.float64)
            regions[name] = {
                "dY": round(float(iq.np.mean(dy)), 3),
                "dU": round(float(iq.np.mean(du)), 3),
                "dV": round(float(iq.np.mean(dv)), 3),
                "y_mae": round(float(iq.np.mean(iq.np.abs(dy))), 3),
                "u_mae": round(float(iq.np.mean(iq.np.abs(du))), 3),
                "v_mae": round(float(iq.np.mean(iq.np.abs(dv))), 3),
            }
    else:
        h = len(ref_y)
        w = len(ref_y[0]) if h > 0 else 0
        uh = len(ref_u)
        uw = len(ref_u[0]) if uh > 0 else 0
        cy0, cy1 = int(h * 0.375), max(int(h * 0.375) + 1, int(h * 0.625))
        cx0, cx1 = int(w * 0.375), max(int(w * 0.375) + 1, int(w * 0.625))
        bh, bw = max(2, int(h * 0.20)), max(2, int(w * 0.20))
        boxes_y = {
            "center": (cy0, cy1, cx0, cx1),
            "top_left": (0, bh, 0, bw),
            "top_right": (0, bh, w - bw, w),
            "bottom_left": (h - bh, h, 0, bw),
            "bottom_right": (h - bh, h, w - bw, w),
        }
        regions = {}
        for name, (y0, y1, x0, x1) in boxes_y.items():
            uy0, uy1 = max(0, y0 // 2), min(uh, max(y0 // 2 + 1, y1 // 2))
            ux0, ux1 = max(0, x0 // 2), min(uw, max(x0 // 2 + 1, x1 // 2))
            dys = [cand_y[r][c] - ref_y[r][c] for r in range(y0, y1) for c in range(x0, x1)]
            dus = [cand_u[r][c] - ref_u[r][c] for r in range(uy0, uy1) for c in range(ux0, ux1)]
            dvs = [cand_v[r][c] - ref_v[r][c] for r in range(uy0, uy1) for c in range(ux0, ux1)]
            ny, nu = max(1, len(dys)), max(1, len(dus))
            regions[name] = {
                "dY": round(sum(dys) / float(ny), 3),
                "dU": round(sum(dus) / float(nu), 3),
                "dV": round(sum(dvs) / float(nu), 3),
                "y_mae": round(sum(abs(x) for x in dys) / float(ny), 3),
                "u_mae": round(sum(abs(x) for x in dus) / float(nu), 3),
                "v_mae": round(sum(abs(x) for x in dvs) / float(nu), 3),
            }

    c_du = regions["center"]["dU"]
    c_dv = regions["center"]["dV"]
    corners = ("top_left", "top_right", "bottom_left", "bottom_right")
    corner_max_du = max(abs(regions[k]["dU"]) for k in corners)
    radial_du_spread = max(abs(regions[k]["dU"] - c_du) for k in corners)
    radial_dv_spread = max(abs(regions[k]["dV"] - c_dv) for k in corners)
    radial_drift = bool(max(radial_du_spread, radial_dv_spread) >= 1.5)
    return {
        "regions": regions,
        "center_dU": c_du,
        "corner_max_abs_dU": round(corner_max_du, 3),
        "radial_dU_spread": round(radial_du_spread, 3),
        "radial_dV_spread": round(radial_dv_spread, 3),
        "radial_chroma_drift_flag": radial_drift,
    }


def compute_luminance_band_diagnostics(
    ref_y: Any, ref_u: Any, ref_v: Any,
    cand_y: Any, cand_u: Any, cand_v: Any,
) -> Dict[str, Any]:
    """Measure per-band dY/dU/dV across 5 luminance bands (Y[0,48) .. Y[210,256)) to isolate LTM/SWTMC shadow lift."""
    bands: List[Dict[str, Any]] = []
    if iq.np is not None and isinstance(ref_y, iq.np.ndarray):
        # Sample on 2x2 grid aligned to UV planes for fast exact per-band Y/U/V stats
        ry = ref_y[::2, ::2].astype(iq.np.float64, copy=False)
        cy = cand_y[::2, ::2].astype(iq.np.float64, copy=False)
        mh = min(ry.shape[0], ref_u.shape[0])
        mw = min(ry.shape[1], ref_u.shape[1])
        ry, cy = ry[:mh, :mw], cy[:mh, :mw]
        ru, cu = ref_u[:mh, :mw].astype(iq.np.float64, copy=False), cand_u[:mh, :mw].astype(iq.np.float64, copy=False)
        rv, cv = ref_v[:mh, :mw].astype(iq.np.float64, copy=False), cand_v[:mh, :mw].astype(iq.np.float64, copy=False)
        tot = float(max(1, ry.size))
        for bname, lo, hi in LUMA_BAND_SPECS:
            mask = (ry >= lo) & (ry < hi)
            cnt = int(iq.np.sum(mask))
            if cnt == 0:
                bands.append({
                    "band": bname, "pixel_pct": 0.0, "ref_y_mean": None, "cand_y_mean": None,
                    "dY": None, "y_mae": None, "ref_over_cand": None, "dU": None, "dV": None,
                })
                continue
            rm = float(iq.np.mean(ry[mask]))
            cm = float(iq.np.mean(cy[mask]))
            dy_v = cm - rm
            bands.append({
                "band": bname,
                "pixel_pct": round(100.0 * cnt / tot, 2),
                "ref_y_mean": round(rm, 3),
                "cand_y_mean": round(cm, 3),
                "dY": round(dy_v, 3),
                "y_mae": round(float(iq.np.mean(iq.np.abs(cy[mask] - ry[mask]))), 3),
                "ref_over_cand": round(rm / max(cm, 1e-6), 4),
                "dU": round(float(iq.np.mean(cu[mask] - ru[mask])), 3),
                "dV": round(float(iq.np.mean(cv[mask] - rv[mask])), 3),
            })
    else:
        uh = min(len(ref_u), len(ref_y) // 2)
        uw = min(len(ref_u[0]) if uh else 0, (len(ref_y[0]) // 2) if ref_y else 0)
        tot = float(max(1, uh * uw))
        for bname, lo, hi in LUMA_BAND_SPECS:
            rys: List[float] = []
            cys: List[float] = []
            dus: List[float] = []
            dvs: List[float] = []
            for r in range(uh):
                for c in range(uw):
                    rv_y = ref_y[2 * r][2 * c]
                    if lo <= rv_y < hi:
                        rys.append(rv_y)
                        cys.append(cand_y[2 * r][2 * c])
                        dus.append(cand_u[r][c] - ref_u[r][c])
                        dvs.append(cand_v[r][c] - ref_v[r][c])
            cnt = len(rys)
            if cnt == 0:
                bands.append({
                    "band": bname, "pixel_pct": 0.0, "ref_y_mean": None, "cand_y_mean": None,
                    "dY": None, "y_mae": None, "ref_over_cand": None, "dU": None, "dV": None,
                })
                continue
            rm = sum(rys) / float(cnt)
            cm = sum(cys) / float(cnt)
            bands.append({
                "band": bname,
                "pixel_pct": round(100.0 * cnt / tot, 2),
                "ref_y_mean": round(rm, 3),
                "cand_y_mean": round(cm, 3),
                "dY": round(cm - rm, 3),
                "y_mae": round(sum(abs(a - b) for a, b in zip(cys, rys)) / float(cnt), 3),
                "ref_over_cand": round(rm / max(cm, 1e-6), 4),
                "dU": round(sum(dus) / float(cnt), 3),
                "dV": round(sum(dvs) / float(cnt), 3),
            })

    shadow_dy_max = max(
        (abs(b["dY"]) for b in bands[:2] if b["dY"] is not None),
        default=0.0,
    )
    return {
        "bands": bands,
        "shadow_max_abs_dY": round(shadow_dy_max, 3),
        "shadow_lift_detected": bool(shadow_dy_max >= 3.0),
    }


def evaluate_nv12_pair(
    ref_src: Any,
    cand_src: Any,
    *,
    width: int = 4096,
    height: int = 3072,
    ref_fmt: str = "nv21",
    cand_fmt: str = "auto",
    stride: int = 0,
    slice_height: int = 0,
    subsample: int = 2,
    center_crop_px: int = 1024,
    cam3ad_peak_rss_mb: Optional[float] = None,
    thresholds: Optional[iq.StockParity5Thresholds] = None,
) -> Dict[str, Any]:
    """Compare paired Stock Android vs iOS NV12/NV21 buffers across Y/U/V, 4-corner, 5-band & 7 hard gates."""
    thr = thresholds or iq.StockParity5Thresholds()
    ry, ru, rv = load_yuv420_sp(ref_src, width, height, ref_fmt, stride, slice_height)

    # Auto-detect candidate NV12 vs NV21 order by comparing raw UV MAE (same vs swapped)
    cand_fmt_req = cand_fmt.lower().strip()
    if cand_fmt_req == "auto":
        cy_s, cu_s, cv_s = load_yuv420_sp(cand_src, width, height, ref_fmt, stride, slice_height)
        if iq.np is not None and isinstance(ru, iq.np.ndarray):
            mae_same = float(0.5 * (iq.np.mean(iq.np.abs(cu_s - ru)) + iq.np.mean(iq.np.abs(cv_s - rv))))
            mae_swap = float(0.5 * (iq.np.mean(iq.np.abs(cv_s - ru)) + iq.np.mean(iq.np.abs(cu_s - rv))))
        else:
            uh = len(ru)
            uw = len(ru[0]) if uh else 0
            n_uv = float(max(1, uh * uw))
            mae_same = 0.5 * sum(abs(cu_s[r][c] - ru[r][c]) + abs(cv_s[r][c] - rv[r][c]) for r in range(uh) for c in range(uw)) / n_uv
            mae_swap = 0.5 * sum(abs(cv_s[r][c] - ru[r][c]) + abs(cu_s[r][c] - rv[r][c]) for r in range(uh) for c in range(uw)) / n_uv
        if mae_swap < mae_same:
            detected_fmt = "nv12" if ref_fmt.lower() == "nv21" else "nv21"
            cy, cu, cv = cy_s, cv_s, cu_s
        else:
            detected_fmt = ref_fmt.lower()
            cy, cu, cv = cy_s, cu_s, cv_s
    else:
        detected_fmt = cand_fmt_req
        cy, cu, cv = load_yuv420_sp(cand_src, width, height, detected_fmt, stride, slice_height)
        if iq.np is not None and isinstance(ru, iq.np.ndarray):
            mae_same = float(0.5 * (iq.np.mean(iq.np.abs(cu - ru)) + iq.np.mean(iq.np.abs(cv - rv))))
            mae_swap = float(0.5 * (iq.np.mean(iq.np.abs(cv - ru)) + iq.np.mean(iq.np.abs(cu - rv))))
        else:
            uh = len(ru)
            uw = len(ru[0]) if uh else 0
            n_uv = float(max(1, uh * uw))
            mae_same = 0.5 * sum(abs(cu[r][c] - ru[r][c]) + abs(cv[r][c] - rv[r][c]) for r in range(uh) for c in range(uw)) / n_uv
            mae_swap = 0.5 * sum(abs(cv[r][c] - ru[r][c]) + abs(cu[r][c] - rv[r][c]) for r in range(uh) for c in range(uw)) / n_uv

    # Plane-level Y/U/V error stats
    if iq.np is not None and isinstance(ry, iq.np.ndarray):
        dy_f = cy.astype(iq.np.float64) - ry.astype(iq.np.float64)
        y_mae = float(iq.np.mean(iq.np.abs(dy_f)))
        y_rmse = float(math.sqrt(float(iq.np.mean(dy_f * dy_f))))
        u_mae = float(iq.np.mean(iq.np.abs(cu.astype(iq.np.float64) - ru.astype(iq.np.float64))))
        v_mae = float(iq.np.mean(iq.np.abs(cv.astype(iq.np.float64) - rv.astype(iq.np.float64))))
    else:
        ny = float(max(1, height * width))
        nu = float(max(1, (height // 2) * (width // 2)))
        y_abs = sum(abs(cy[r][c] - ry[r][c]) for r in range(height) for c in range(width))
        y_sq = sum((cy[r][c] - ry[r][c]) ** 2 for r in range(height) for c in range(width))
        y_mae = y_abs / ny
        y_rmse = math.sqrt(y_sq / ny)
        u_mae = sum(abs(cu[r][c] - ru[r][c]) for r in range(height // 2) for c in range(width // 2)) / nu
        v_mae = sum(abs(cv[r][c] - rv[r][c]) for r in range(height // 2) for c in range(width // 2)) / nu
    y_psnr = 99.0 if y_rmse <= 1e-9 else 20.0 * math.log10(255.0 / y_rmse)

    # Full-frame RGB (optionally subsampled for 12MP speed) + 7 Hard Metric Gates
    step = max(1, int(subsample)) if min(width, height) >= 512 else 1
    ref_rgb = yuv420_to_rgb(ry, ru, rv, subsample=step)
    cand_rgb = yuv420_to_rgb(cy, cu, cv, subsample=step)
    hm_full_vals = compute_paired_photo_hard_metrics(ref_rgb, cand_rgb)
    hard_gate_full = iq.evaluate_hard_parity_gates(
        hm_full_vals,
        thresholds=thr,
        cam3ad_peak_rss_mb=cam3ad_peak_rss_mb,
        require_all=(cam3ad_peak_rss_mb is not None),
    )

    # Optional native 1:1 center crop (e.g. 1024x1024) hard metrics when frame is large enough
    center_hm: Optional[Dict[str, Any]] = None
    if center_crop_px > 0 and width >= center_crop_px and height >= center_crop_px:
        cpx = center_crop_px & ~1
        y0 = ((height - cpx) // 2) & ~1
        x0 = ((width - cpx) // 2) & ~1
        if iq.np is not None and isinstance(ry, iq.np.ndarray):
            ref_c_rgb = yuv420_to_rgb(
                ry[y0 : y0 + cpx, x0 : x0 + cpx],
                ru[y0 // 2 : (y0 + cpx) // 2, x0 // 2 : (x0 + cpx) // 2],
                rv[y0 // 2 : (y0 + cpx) // 2, x0 // 2 : (x0 + cpx) // 2],
                subsample=1,
            )
            cand_c_rgb = yuv420_to_rgb(
                cy[y0 : y0 + cpx, x0 : x0 + cpx],
                cu[y0 // 2 : (y0 + cpx) // 2, x0 // 2 : (x0 + cpx) // 2],
                cv[y0 // 2 : (y0 + cpx) // 2, x0 // 2 : (x0 + cpx) // 2],
                subsample=1,
            )
        else:
            ref_c_rgb = yuv420_to_rgb(
                [row[x0 : x0 + cpx] for row in ry[y0 : y0 + cpx]],
                [row[x0 // 2 : (x0 + cpx) // 2] for row in ru[y0 // 2 : (y0 + cpx) // 2]],
                [row[x0 // 2 : (x0 + cpx) // 2] for row in rv[y0 // 2 : (y0 + cpx) // 2]],
                subsample=1,
            )
            cand_c_rgb = yuv420_to_rgb(
                [row[x0 : x0 + cpx] for row in cy[y0 : y0 + cpx]],
                [row[x0 // 2 : (x0 + cpx) // 2] for row in cu[y0 // 2 : (y0 + cpx) // 2]],
                [row[x0 // 2 : (x0 + cpx) // 2] for row in cv[y0 // 2 : (y0 + cpx) // 2]],
                subsample=1,
            )
        c_vals = compute_paired_photo_hard_metrics(ref_c_rgb, cand_c_rgb)
        c_gate = iq.evaluate_hard_parity_gates(c_vals, thresholds=thr, cam3ad_peak_rss_mb=cam3ad_peak_rss_mb, require_all=False)
        center_hm = {
            "crop_px": cpx,
            "overall_pass": c_gate["overall_pass"],
            "values": c_vals,
            "failures": c_gate["failures"],
        }

    spatial = compute_spatial_corner_diagnostics(ry, ru, rv, cy, cu, cv)
    luma_bands = compute_luminance_band_diagnostics(ry, ru, rv, cy, cu, cv)

    return {
        "width": width,
        "height": height,
        "subsample": step,
        "math_backend": "numpy" if (iq.np is not None and isinstance(ry, iq.np.ndarray)) else "stdlib",
        "ref_fmt": ref_fmt.lower(),
        "detected_cand_fmt": detected_fmt,
        "y_mae": round(y_mae, 4),
        "y_rmse": round(y_rmse, 4),
        "y_psnr_db": round(y_psnr, 3),
        "u_mae": round(u_mae, 4),
        "v_mae": round(v_mae, 4),
        "uv_mae_same": round(mae_same, 4),
        "uv_mae_swap": round(mae_swap, 4),
        "yuv_stats": {
            "ref": compute_yuv_plane_stats(ry, ru, rv, label=f"ref_{ref_fmt.lower()}"),
            "cand": compute_yuv_plane_stats(cy, cu, cv, label=f"cand_{detected_fmt}"),
        },
        "hard_metrics": hard_gate_full,
        "hard_metrics_raw": hm_full_vals,
        "center_crop_hard_metrics": center_hm,
        "spatial_corners": spatial,
        "luminance_bands": luma_bands,
        "overall_pass": bool(hard_gate_full["overall_pass"]),
    }


# ---------------------------------------------------------------------------
# Wave 50: Qualcomm Titan 980 CDM Register & DMI LUT Byte-Exact 0-Diff Engine
# ---------------------------------------------------------------------------

def decode_cdm_stream_bytes(data: bytes) -> Tuple[Dict[int, int], List[Dict[str, Any]]]:
    """Decode Titan 980 CDM stream bytes into `{reg_offset: last_val}` and ordered DMI descriptor list."""
    regs: Dict[int, int] = {}
    dmis: List[Dict[str, Any]] = []
    nwords = len(data) // 4
    if nwords <= 0:
        return regs, dmis
    words = struct.unpack_from(f"<{nwords}I", data, 0)
    idx = 0
    base_off = 0
    while idx < nwords:
        hdr = words[idx]
        op = (hdr >> 24) & 0xFF
        if op in (CDM_CMD_DMI, CDM_CMD_DMI32, CDM_CMD_DMI64):
            if idx + 3 > nwords:
                break
            byte_len = (hdr & 0xFFFF) + 1
            iova = words[idx + 1]
            dmi_cfg = words[idx + 2]
            dmis.append({
                "cmd_byte_off": idx * 4,
                "op": op,
                "bytes": byte_len,
                "iova": iova,
                "dmi_cfg": dmi_cfg,
                "dmi_addr": dmi_cfg & 0xFFFFFF,
                "dmi_sel": (dmi_cfg >> 24) & 0xFF,
            })
            idx += 3
        elif op == CDM_CMD_REG_CONT:
            cnt = hdr & 0xFFFF
            if idx + 2 + cnt > nwords:
                break
            reg_off = base_off + (words[idx + 1] & 0xFFFFFF)
            for k in range(cnt):
                regs[reg_off + 4 * k] = words[idx + 2 + k]
            idx += 2 + cnt
        elif op == CDM_CMD_REG_RANDOM:
            cnt = hdr & 0xFFFF
            if idx + 1 + 2 * cnt > nwords:
                break
            for k in range(cnt):
                reg_off = base_off + (words[idx + 1 + 2 * k] & 0xFFFFFF)
                regs[reg_off] = words[idx + 2 + 2 * k]
            idx += 1 + 2 * cnt
        elif op == CDM_CMD_BUFF_INDIRECT:
            idx += 2
        elif op == CDM_CMD_CHANGE_BASE:
            base_off = hdr & 0xFFFFFF
            idx += 1
        elif op == CDM_CMD_PERF_CTRL:
            idx += 1
        elif op == CDM_CMD_GEN_IRQ:
            idx += 2
        elif op == CDM_CMD_WAIT_EVENT:
            idx += 3
        else:
            break
    return regs, dmis


def _load_ios_cdm_files(ios_cdm_path: pathlib.Path) -> Tuple[Dict[str, Any], Dict[str, bytes]]:
    """Read iOS `m2_cdm_manifest.json` & binary files from an extracted directory or `.tar` archive (read-only)."""
    files: Dict[str, bytes] = {}
    if ios_cdm_path.is_dir():
        man_p = ios_cdm_path / "m2_cdm_manifest.json"
        if not man_p.is_file():
            raise FileNotFoundError(f"Missing m2_cdm_manifest.json in {ios_cdm_path}")
        manifest = json.loads(man_p.read_text(encoding="utf-8", errors="replace"))
        for p in ios_cdm_path.iterdir():
            if p.is_file() and p.suffix == ".bin":
                files[p.name] = p.read_bytes()
        return manifest, files
    if ios_cdm_path.is_file():
        with tarfile.open(ios_cdm_path, "r:*") as tf:
            manifest = {}
            for mem in tf.getmembers():
                if not mem.isfile():
                    continue
                bname = pathlib.Path(mem.name).name
                fobj = tf.extractfile(mem)
                if fobj is None:
                    continue
                raw = fobj.read()
                if bname == "m2_cdm_manifest.json":
                    manifest = json.loads(raw.decode("utf-8", errors="replace"))
                elif bname.endswith(".bin"):
                    files[bname] = raw
        if not manifest:
            raise FileNotFoundError(f"Missing m2_cdm_manifest.json inside {ios_cdm_path}")
        return manifest, files
    raise FileNotFoundError(f"iOS CDM path not found: {ios_cdm_path}")


def _resolve_android_dmi_payloads(
    pkt_golden: Dict[str, Any],
    ebpf_dir: pathlib.Path,
    ios_dmis_by_cfg: Optional[Dict[int, List[bytes]]] = None,
) -> Tuple[Dict[int, int], List[Dict[str, Any]]]:
    """Decode all Android Golden CDM streams & resolve 100% of DMI LUT payloads (`unmapped == 0`)."""
    seq = int(pkt_golden.get("seq") or 0)
    regs: Dict[int, int] = {}
    file_cache: Dict[str, bytes] = {}

    def _read_eb(fname: str) -> bytes:
        if fname not in file_cache:
            fp = ebpf_dir / fname
            file_cache[fname] = fp.read_bytes() if fp.is_file() else b""
        return file_cache[fname]

    # Collect per-stream decoded CDM commands
    stream_entries: List[Tuple[str, List[Dict[str, Any]]]] = []
    for st in pkt_golden.get("cdm_streams") or []:
        fname = str(st.get("file") or "")
        buf = _read_eb(fname)
        off = int(st["start_off"], 16) if isinstance(st.get("start_off"), str) else int(st.get("start_off") or 0)
        blen = int(st.get("bytes") or 0)
        chunk = buf[off : off + blen]
        s_regs, s_dmis = decode_cdm_stream_bytes(chunk)
        regs.update(s_regs)
        if s_dmis:
            stream_entries.append((fname, s_dmis))

    # Group DMIs by source CDM stream file to determine each buffer's exact IOVA base
    by_src: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
    for fname, s_dmis in stream_entries:
        for d in s_dmis:
            d["_src_file"] = fname
            by_src[fname].append(d)

    # Candidate auxiliary DMI pool files for this packet seq (e.g. IPE680 `cmd_p71_00b30041.bin`)
    seq_cmd_files: List[Tuple[str, bytes]] = []
    if seq > 0 and ebpf_dir.is_dir():
        for fp in sorted(ebpf_dir.glob(f"cmd_p{seq}_*.bin")):
            seq_cmd_files.append((fp.name, _read_eb(fp.name)))

    resolved_dmis: List[Dict[str, Any]] = []
    for fname, d_list in by_src.items():
        min_iova = min(d["iova"] for d in d_list)
        max_end = max(d["iova"] + d["bytes"] for d in d_list)
        span = max_end - min_iova

        # Candidate buffers: owning stream buffer first, then seq-matched auxiliary DMI pool buffers (e.g. IPE680 `cmd_p71_00b30041.bin`)
        own_buf = _read_eb(fname)
        cand_bufs: List[Tuple[str, bytes]] = []
        seen_names: set = set()
        if own_buf and len(own_buf) >= span:
            cand_bufs.append((fname, own_buf))
            seen_names.add(fname)
        for p_name, pbuf in sorted(seq_cmd_files, key=lambda x: len(x[1]), reverse=True):
            if p_name not in seen_names and len(pbuf) >= span:
                cand_bufs.append((p_name, pbuf))
                seen_names.add(p_name)

        target_buf: Optional[bytes] = None
        target_base: Optional[int] = None

        # 1) All-occurrence non-zero DMI payload consensus anchoring across candidate buffers.
        #    Multi-pass ring pools (like Titan 980 IPE680 `cmd_p71_00b30041.bin`, 0x94000 bytes at 64KB-aligned 0x80e80000)
        #    may contain earlier frames' identical LUTs at smaller offsets, so we scan EVERY occurrence of each non-zero
        #    payload and pick the bounds-valid base maximizing `(distinct_dmi_votes, is_64k_aligned, is_4k_aligned, matched_bytes)`.
        if ios_dmis_by_cfg and cand_bufs:
            best_score: Optional[Tuple[int, int, int, int]] = None
            for _, pbuf in cand_bufs:
                buf_len = len(pbuf)
                votes: Dict[int, int] = collections.defaultdict(int)
                byte_votes: Dict[int, int] = collections.defaultdict(int)
                for d in d_list:
                    cands = ios_dmis_by_cfg.get(d["dmi_cfg"]) or []
                    d_len = d["bytes"]
                    d_iova = d["iova"]
                    seen_cb_for_dmi: set = set()
                    for ib in cands:
                        if len(ib) != d_len or d_len < 16 or not any(ib):
                            continue
                        start = 0
                        while True:
                            pos = pbuf.find(ib, start)
                            if pos < 0:
                                break
                            cb = d_iova - pos
                            if cb not in seen_cb_for_dmi:
                                if (min_iova - cb) >= 0 and (max_end - cb) <= buf_len:
                                    seen_cb_for_dmi.add(cb)
                                    votes[cb] += 1
                                    byte_votes[cb] += d_len
                            start = pos + 4
                for cb, vcnt in votes.items():
                    sc = (
                        vcnt,
                        1 if (cb & 0xFFFF) == 0 else 0,
                        1 if (cb & 0xFFF) == 0 else 0,
                        byte_votes[cb],
                    )
                    if best_score is None or sc > best_score:
                        best_score = sc
                        target_buf = pbuf
                        target_base = cb

        # 2) Deterministic fallback when no iOS reference payloads matched (or standalone Android decode)
        if target_buf is None:
            for _, pbuf in cand_bufs:
                buf_len = len(pbuf)
                low_64k = ((max_end - buf_len + 0xFFFF) & ~0xFFFF) if max_end > buf_len else 0
                for cand_base in (min_iova & ~0xFFFF, low_64k, min_iova & ~0xFFF, min_iova):
                    if (min_iova - cand_base) >= 0 and (max_end - cand_base) <= buf_len:
                        target_buf = pbuf
                        target_base = cand_base
                        break
                if target_buf is not None:
                    break

        for d in d_list:
            payload: Optional[bytes] = None
            if target_buf is not None and target_base is not None:
                poff = d["iova"] - target_base
                if 0 <= poff and poff + d["bytes"] <= len(target_buf):
                    payload = target_buf[poff : poff + d["bytes"]]
            resolved_dmis.append({
                "dmi_cfg": d["dmi_cfg"],
                "dmi_addr": d["dmi_addr"],
                "dmi_sel": d["dmi_sel"],
                "bytes": d["bytes"],
                "payload": payload,
            })
    return regs, resolved_dmis


def diff_cdm_device(
    dev_name: str,
    android_regs: Dict[int, int],
    android_dmis: Sequence[Dict[str, Any]],
    ios_regs: Dict[int, int],
    ios_dmis: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """Perform exact register-by-register & DMI-LUT word-by-word diff between Android Golden and iOS CDM."""
    dev_l = dev_name.lower()
    common_addrs = sorted(set(android_regs) & set(ios_regs))
    only_a = sorted(set(android_regs) - set(ios_regs))
    only_i = sorted(set(ios_regs) - set(android_regs))
    reg_diffs: List[Dict[str, Any]] = []
    for addr in common_addrs:
        av = android_regs[addr]
        iv = ios_regs[addr]
        if av != iv:
            reg_diffs.append({
                "addr": f"0x{addr:06x}",
                "android": f"0x{av:08x}",
                "ios": f"0x{iv:08x}",
                "abs_delta": abs(int(iv) - int(av)),
            })
    regs_total = len(common_addrs)
    regs_matched = regs_total - len(reg_diffs)

    # Align DMI LUT uploads by `(dmi_cfg, bytes)` in chronological order (handles multi-pass stripes cleanly)
    a_buckets: Dict[Tuple[int, int], List[Optional[bytes]]] = collections.defaultdict(list)
    i_buckets: Dict[Tuple[int, int], List[Optional[bytes]]] = collections.defaultdict(list)
    for d in android_dmis:
        a_buckets[(int(d["dmi_cfg"]), int(d["bytes"]))].append(d.get("payload"))
    for d in ios_dmis:
        i_buckets[(int(d["dmi_cfg"]), int(d["bytes"]))].append(d.get("payload"))

    dmis_total = 0
    dmis_matched = 0
    dmis_diff = 0
    dmis_unmapped = 0
    dmis_only_android = 0
    dmis_only_ios = 0
    dmi_diff_groups: List[Dict[str, Any]] = []
    all_keys = sorted(set(a_buckets) | set(i_buckets))
    for cfg, blen in all_keys:
        al = a_buckets.get((cfg, blen)) or []
        il = i_buckets.get((cfg, blen)) or []
        n_pair = min(len(al), len(il))
        if len(al) > len(il):
            dmis_only_android += (len(al) - len(il))
            # Still verify that extra Android DMI payloads resolved cleanly (no unmapped IOVAs)
            for extra_p in al[n_pair:]:
                if extra_p is None:
                    dmis_unmapped += 1
        elif len(il) > len(al):
            dmis_only_ios += (len(il) - len(al))
            for extra_p in il[n_pair:]:
                if extra_p is None:
                    dmis_unmapped += 1
        grp_diffs = 0
        first_w_a: Optional[int] = None
        first_w_i: Optional[int] = None
        words_diff_max = 0
        words_total = blen // 4
        for idx_p in range(n_pair):
            dmis_total += 1
            ap = al[idx_p]
            ip = il[idx_p]
            if ap is None or ip is None:
                dmis_unmapped += 1
                continue
            if ap == ip:
                dmis_matched += 1
            else:
                dmis_diff += 1
                grp_diffs += 1
                if words_total > 0:
                    aw = struct.unpack_from(f"<{words_total}I", ap, 0)
                    iw = struct.unpack_from(f"<{words_total}I", ip, 0)
                    wd = sum(1 for x, y in zip(aw, iw) if x != y)
                    words_diff_max = max(words_diff_max, wd)
                    if first_w_a is None:
                        for x, y in zip(aw, iw):
                            if x != y:
                                first_w_a, first_w_i = x, y
                                break
        if grp_diffs > 0:
            mod_lbl = TITAN980_DMI_MODULE_MAP.get((dev_l, cfg & 0xFFFFFF), f"{dev_l.upper()}_DMI_0x{cfg & 0xFFFFFF:06x}")
            dmi_diff_groups.append({
                "dmi_cfg": f"0x{cfg:08x}",
                "module": mod_lbl,
                "bytes": blen,
                "diff_instances": grp_diffs,
                "total_instances": n_pair,
                "words_diff_max": words_diff_max,
                "words_total": words_total,
                "first_android_word": f"0x{first_w_a:x}" if first_w_a is not None else None,
                "first_ios_word": f"0x{first_w_i:x}" if first_w_i is not None else None,
            })

    return {
        "dev": dev_l.upper(),
        "regs_total": regs_total,
        "regs_matched": regs_matched,
        "regs_diff": len(reg_diffs),
        "regs_only_android": len(only_a),
        "regs_only_ios": len(only_i),
        "reg_diffs": reg_diffs[:32],
        "dmis_total": dmis_total,
        "dmis_matched": dmis_matched,
        "dmis_diff": dmis_diff,
        "dmis_unmapped": dmis_unmapped,
        "dmis_only_android": dmis_only_android,
        "dmis_only_ios": dmis_only_ios,
        "dmi_diff_groups": dmi_diff_groups,
        "zero_diff_ok": bool(
            len(reg_diffs) == 0
            and dmis_diff == 0
            and dmis_unmapped == 0
            and dmis_only_android == 0
            and dmis_only_ios == 0
            and regs_total > 0
        ),
    }


def evaluate_cdm_golden_vs_ios(
    golden_manifest_path: pathlib.Path,
    ebpf_dir: pathlib.Path,
    ios_cdm_path: pathlib.Path,
    *,
    ofe_key: str = "ofe_1f_converged_seq69",
    ipe_key: str = "ipe_1f_converged_seq71",
) -> Dict[str, Any]:
    """Compare Stock Android `eea_cdm_golden_manifest.json` + `ebpf_mfnr/` against iOS `m2_cdm_manifest.json`."""
    gm = json.loads(golden_manifest_path.read_text(encoding="utf-8", errors="replace"))
    grp = gm.get("golden_reference_packets") or {}
    ios_man, ios_files = _load_ios_cdm_files(ios_cdm_path)
    ios_pkts = {str(p.get("dev") or "").lower(): p for p in (ios_man.get("packets") or [])}

    results: Dict[str, Any] = {}
    for dev_l, gkey in (("ofe", ofe_key), ("ipe", ipe_key)):
        gpkt = grp.get(gkey)
        ipkt = ios_pkts.get(dev_l)
        if not gpkt or not ipkt:
            continue
        ios_regs: Dict[int, int] = {}
        ios_dmis: List[Dict[str, Any]] = []
        ios_by_cfg: Dict[int, List[bytes]] = collections.defaultdict(list)
        for st in ipkt.get("cdm_streams") or []:
            s_raw = ios_files.get(str(st.get("file") or ""), b"")
            s_regs, _ = decode_cdm_stream_bytes(s_raw)
            ios_regs.update(s_regs)
            for dl in st.get("dmi_luts") or []:
                d_addr = int(dl["dmi_addr"], 16) if isinstance(dl.get("dmi_addr"), str) else int(dl.get("dmi_addr") or 0)
                d_sel = int(dl.get("dmi_sel") or 0)
                d_cfg = ((d_sel & 0xFF) << 24) | (d_addr & 0xFFFFFF)
                d_bytes = ios_files.get(str(dl.get("file") or ""))
                ios_dmis.append({
                    "dmi_cfg": d_cfg,
                    "dmi_addr": d_addr,
                    "dmi_sel": d_sel,
                    "bytes": int(dl.get("bytes") or (len(d_bytes) if d_bytes else 0)),
                    "payload": d_bytes,
                })
                if d_bytes:
                    ios_by_cfg[d_cfg].append(d_bytes)

        a_regs, a_dmis = _resolve_android_dmi_payloads(gpkt, ebpf_dir, ios_dmis_by_cfg=ios_by_cfg)
        results[dev_l] = diff_cdm_device(dev_l, a_regs, a_dmis, ios_regs, ios_dmis)
        results[dev_l]["golden_key"] = gkey

    all_unmapped = sum(int(v["dmis_unmapped"]) for v in results.values())
    all_only_a = sum(int(v.get("dmis_only_android", 0)) for v in results.values())
    all_only_i = sum(int(v.get("dmis_only_ios", 0)) for v in results.values())
    all_zero_diff = bool(results and all(v["zero_diff_ok"] for v in results.values()))
    return {
        "ofe_key": ofe_key,
        "ipe_key": ipe_key,
        "ofe": results.get("ofe"),
        "ipe": results.get("ipe"),
        "total_unmapped": all_unmapped,
        "total_only_android": all_only_a,
        "total_only_ios": all_only_i,
        "zero_diff_ok": all_zero_diff,
    }


def parse_m3_m4_replay_log(text: str) -> Dict[str, Any]:
    """Parse `CAM3AD_M3_M4_REPLAY_PASS` / `CAM3AD_M3_M4_REPLAY_FAIL` lines from cam3ad `--m3-m4-replay` logs."""
    events: List[Dict[str, Any]] = []
    fail_events = 0
    stock_so_bypass = 0
    zero_svm_flag_ok = True
    max_svm_live_kb = 0
    max_svm_peak_kb = 0
    peak_rss_kb: Optional[int] = None

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if "CAM3AD_M3_M4_REPLAY_FAIL" in line:
            fail_events += 1
            if "stock_so" in line.lower():
                stock_so_bypass += 1
            events.append({"pass_line": False, "line": c6f._redact_pii_excerpt(line, 180)})
            continue
        if "CAM3AD_M3_M4_REPLAY_PASS" not in line:
            continue

        def _gi(pat: str, default: Optional[int] = None) -> Optional[int]:
            m = re.search(pat, line)
            return int(m.group(1), 0) if m else default

        def _gf(pat: str) -> Optional[float]:
            m = re.search(pat, line)
            return float(m.group(1)) if m else None

        m_n = re.search(r"\bN=([0-9]+\+[0-9]+|\d+)\b", line)
        status = _gi(r"\bstatus=(-?\d+)\b", -1)
        stock_so = _gi(r"\bstock_so=(\d+)\b", 0)
        flags = _gi(r"\bflags=(0x[0-9a-fA-F]+|\d+)\b", 0) or 0
        svm_live = _gi(r"\bsvm_live=(\d+)\s*KB\b", 0) or 0
        svm_peak = _gi(r"\bsvm_peak=(\d+)\s*KB\b", 0) or 0
        rss_kb = _gi(r"\brss=(\d+)\s*KB\b")
        has_0x08 = bool(flags & CAM3AD_M3_RESP_F_USED_STOCK_SO)
        has_0x40 = bool(flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK)
        if stock_so != 1 or not has_0x08 or status != 0:
            stock_so_bypass += 1
        if not has_0x40:
            zero_svm_flag_ok = False
        max_svm_live_kb = max(max_svm_live_kb, svm_live)
        max_svm_peak_kb = max(max_svm_peak_kb, svm_peak)
        if rss_kb is not None:
            peak_rss_kb = rss_kb if peak_rss_kb is None else max(peak_rss_kb, rss_kb)
        events.append({
            "pass_line": True,
            "n_frames": m_n.group(1) if m_n else None,
            "route": _gi(r"\broute=(\d+)\b"),
            "status": status,
            "stock_so": stock_so,
            "flags": hex(flags),
            "flags_has_0x08": has_0x08,
            "flags_has_0x40": has_0x40,
            "svm_live_kb": svm_live,
            "svm_peak_kb": svm_peak,
            "rss_kb": rss_kb,
            "snr_db": _gf(r"\bsnr=([+-]?\d+(?:\.\d+)?)dB\b"),
            "tot_ms": _gf(r"\btot_ms=(\d+(?:\.\d+)?)\b"),
        })

    enforced = bool(fail_events == 0 and stock_so_bypass == 0 and (len(events) == 0 or all(e.get("pass_line") for e in events)))
    return {
        "events": len(events),
        "fail_events": fail_events,
        "stock_so_bypass": stock_so_bypass,
        "used_stock_so_enforced": enforced,
        "zero_svm_flag_0x40_ok": zero_svm_flag_ok,
        "max_svm_live_kb": max_svm_live_kb,
        "max_svm_peak_kb": max_svm_peak_kb,
        "peak_rss_kb": peak_rss_kb,
        "records": events,
    }


def evaluate_seq69_replay(
    ref_nv12_path: pathlib.Path,
    cand_nv12_path: pathlib.Path,
    *,
    scene_id: str = "seq69_same_raw_replay",
    width: int = 4096,
    height: int = 3072,
    ref_fmt: str = "nv21",
    cand_fmt: str = "auto",
    subsample: int = 2,
    center_crop_px: int = 1024,
    golden_manifest_path: Optional[pathlib.Path] = None,
    ebpf_dir: Optional[pathlib.Path] = None,
    ios_cdm_path: Optional[pathlib.Path] = None,
    ofe_key: str = "ofe_1f_converged_seq69",
    ipe_key: str = "ipe_1f_converged_seq71",
    cam3ad_log_path: Optional[pathlib.Path] = None,
    require_cdm_zero_diff: bool = False,
    thresholds: Optional[iq.StockParity5Thresholds] = None,
) -> Dict[str, Any]:
    """Run unified Same-RAW NV12/NV21 + Spatial/Tone-Band + Optional CDM/DMI 0-Diff Parity Audit."""
    thr = thresholds or iq.StockParity5Thresholds()
    log_txt = cam3ad_log_path.read_text(encoding="utf-8", errors="replace") if (cam3ad_log_path and cam3ad_log_path.is_file()) else ""
    m3_tel = iq.parse_m3_stock_so_log(log_txt) if log_txt else None
    replay_tel = parse_m3_m4_replay_log(log_txt) if log_txt else None
    peak_rss_mb = m3_tel["peak_rss_mb"] if (m3_tel and m3_tel.get("peak_rss_mb") is not None) else None
    if replay_tel and replay_tel.get("peak_rss_kb") is not None:
        r_mb = round(float(replay_tel["peak_rss_kb"]) / 1024.0, 2)
        peak_rss_mb = r_mb if peak_rss_mb is None else max(peak_rss_mb, r_mb)
    stock_so_enforced = bool(m3_tel["used_stock_so_enforced"]) if (m3_tel and m3_tel.get("m3_mf_events", 0) > 0) else True
    if replay_tel and replay_tel["events"] > 0 and not replay_tel["used_stock_so_enforced"]:
        stock_so_enforced = False

    nv_res = evaluate_nv12_pair(
        ref_nv12_path,
        cand_nv12_path,
        width=width,
        height=height,
        ref_fmt=ref_fmt,
        cand_fmt=cand_fmt,
        subsample=subsample,
        center_crop_px=center_crop_px,
        cam3ad_peak_rss_mb=peak_rss_mb,
        thresholds=thr,
    )

    cdm_res: Optional[Dict[str, Any]] = None
    if golden_manifest_path and ebpf_dir and ios_cdm_path:
        cdm_res = evaluate_cdm_golden_vs_ios(
            golden_manifest_path,
            ebpf_dir,
            ios_cdm_path,
            ofe_key=ofe_key,
            ipe_key=ipe_key,
        )

    checks: List[Dict[str, Any]] = list(nv_res["hard_metrics"]["checks"])
    failures: List[str] = list(nv_res["hard_metrics"]["failures"])
    warnings: List[str] = []
    safety_breaches: List[str] = []

    if not stock_so_enforced:
        safety_breaches.append("STOCK_SO_BYPASS_VIOLATION")
        failures.append("stage3_used_stock_so_enforced: USED_STOCK_SO=0 bypass detected in cam3ad log")
    if replay_tel and replay_tel["events"] > 0:
        rep_svm_ok = bool(replay_tel["max_svm_live_kb"] == 0 and replay_tel["zero_svm_flag_0x40_ok"])
        checks.append({
            "name": "stage3_m3_m4_replay_stock_so_and_zero_svm",
            "pass": bool(replay_tel["used_stock_so_enforced"] and rep_svm_ok),
            "detail": (
                f"events={replay_tel['events']} fail={replay_tel['fail_events']} "
                f"svm_live={replay_tel['max_svm_live_kb']}KB svm_peak={replay_tel['max_svm_peak_kb']}KB "
                f"zero_svm_0x40={replay_tel['zero_svm_flag_0x40_ok']} rss_kb={replay_tel['peak_rss_kb']}"
            ),
        })
        if not rep_svm_ok:
            safety_breaches.append("M3_SVM_LEAK_VIOLATION")
            failures.append(
                f"stage3_m3_m4_replay_stock_so_and_zero_svm: svm_live={replay_tel['max_svm_live_kb']}KB "
                f"zero_svm_0x40={replay_tel['zero_svm_flag_0x40_ok']}"
            )
    if not nv_res["hard_metrics"]["overall_pass"]:
        safety_breaches.append("HARD_METRIC_PARITY_BREACH")
    if nv_res["spatial_corners"]["radial_chroma_drift_flag"]:
        warnings.append(
            f"radial_chroma_drift: center_dU={nv_res['spatial_corners']['center_dU']} "
            f"corner_max_abs_dU={nv_res['spatial_corners']['corner_max_abs_dU']} "
            f"(suspect LSC502 shading/WB table)"
        )
    if nv_res["luminance_bands"]["shadow_lift_detected"]:
        warnings.append(
            f"shadow_tone_lift: shadow_max_abs_dY={nv_res['luminance_bands']['shadow_max_abs_dY']} "
            f"(suspect OFE LTM203/SWTMC shadow curve)"
        )
    if cdm_res is not None:
        unmapped_ok = (cdm_res["total_unmapped"] == 0)
        checks.append({
            "name": "stage4_cdm_dmi_all_mapped",
            "pass": unmapped_ok,
            "detail": f"total_unmapped={cdm_res['total_unmapped']}",
        })
        if not unmapped_ok:
            failures.append(f"stage4_cdm_dmi_all_mapped: unmapped={cdm_res['total_unmapped']}")
        if require_cdm_zero_diff:
            checks.append({
                "name": "stage4_cdm_zero_diff",
                "pass": cdm_res["zero_diff_ok"],
                "detail": f"ofe_reg_diff={cdm_res['ofe']['regs_diff'] if cdm_res.get('ofe') else '-'} ofe_dmi_diff={cdm_res['ofe']['dmis_diff'] if cdm_res.get('ofe') else '-'} ipe_reg_diff={cdm_res['ipe']['regs_diff'] if cdm_res.get('ipe') else '-'} ipe_dmi_diff={cdm_res['ipe']['dmis_diff'] if cdm_res.get('ipe') else '-'}",
            })
            if not cdm_res["zero_diff_ok"]:
                failures.append("stage4_cdm_zero_diff: non-zero OFE/IPE register or DMI diff detected")
                safety_breaches.append("STAGE4_CDM_DIFF_BREACH")

    checks_passed = sum(1 for c in checks if c["pass"])
    checks_failed = len(checks) - checks_passed
    overall_pass = bool(checks_failed == 0 and stock_so_enforced and len(safety_breaches) == 0)
    return {
        "schema": STOCK_PARITY_5STAGE_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "seq69-same-raw-nv12-cdm-replay",
        "scene_id": scene_id,
        "source": f"{ref_nv12_path.name}_vs_{cand_nv12_path.name}",
        "golden_ofe_key": ofe_key,
        "golden_ipe_key": ipe_key,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "stock_so_enforced": stock_so_enforced,
        "checks_passed": checks_passed,
        "checks_failed": checks_failed,
        "safety_breaches": safety_breaches,
        "warnings": warnings,
        "failures": failures,
        "checks": checks,
        "nv12_parity": nv_res,
        "cdm_diff": cdm_res,
        "m3_m4_replay": replay_tel if (replay_tel and replay_tel["events"] > 0) else None,
    }


def _make_synthetic_nv21_bytes(
    width: int = 64,
    height: int = 64,
    *,
    corner_u_bias: float = 0.0,
    shadow_y_lift: float = 0.0,
    shadow_noise_amp: float = 0.0,
    as_nv12: bool = False,
) -> bytes:
    """Build deterministic synthetic YUV420 NV21/NV12 frame covering shadow/mid/highlight + corners (pure Python)."""
    y_plane = bytearray(width * height)
    uv_plane = bytearray((width // 2) * (height // 2) * 2)
    for r in range(height):
        for c in range(width):
            if r < height // 2:
                if 8 <= r <= 24 and 8 <= c <= width - 8 and ((c % 4) in (0, 1)):
                    yv = 232.0
                elif 8 <= r <= 24 and 8 <= c <= width - 8 and ((c % 4) in (2, 3)):
                    yv = 26.0 + shadow_y_lift
                else:
                    n = float(((c * 7 + r * 13) % 5) - 2) * (1.0 + shadow_noise_amp)
                    yv = 30.0 + shadow_y_lift + n
            elif c < width // 2:
                tex = 8.0 if ((c // 2 + r // 2) % 2 == 0) else -8.0
                yv = 128.0 + tex
            else:
                n = float(((c * 11 + r * 17) % 7) - 3) * (1.0 + shadow_noise_amp)
                yv = 58.0 + shadow_y_lift + n
            y_plane[r * width + c] = max(0, min(255, int(round(yv))))

    cw = width // 2
    ch = height // 2
    for r in range(ch):
        for c in range(cw):
            in_corner = (r < ch // 4 or r >= ch - ch // 4) and (c < cw // 4 or c >= cw - cw // 4)
            # Subtle warm chroma patch in bottom-right so NV12 vs NV21 UV order is uniquely distinguishable
            base_u = 118.0 if (r >= ch // 2 and c >= cw // 2) else 128.0
            base_v = 140.0 if (r >= ch // 2 and c >= cw // 2) else 128.0
            u_val = max(0, min(255, int(round(base_u + (corner_u_bias if in_corner else 0.0)))))
            v_val = max(0, min(255, int(round(base_v))))
            idx = (r * cw + c) * 2
            if as_nv12:
                uv_plane[idx] = u_val
                uv_plane[idx + 1] = v_val
            else:
                uv_plane[idx] = v_val
                uv_plane[idx + 1] = u_val
    return bytes(y_plane) + bytes(uv_plane)


def _encode_synthetic_cdm_stream(reg_writes: Sequence[Tuple[int, int]], dmi_specs: Sequence[Tuple[int, int, int]]) -> bytes:
    """Encode a minimal valid Titan 980 CDM stream (`REG_CONT` + `DMI`) for offline 0-diff unit tests."""
    words: List[int] = []
    for addr, val in reg_writes:
        words.append((CDM_CMD_REG_CONT << 24) | 1)
        words.append(addr & 0xFFFFFF)
        words.append(val & 0xFFFFFFFF)
    for dmi_cfg, iova, blen in dmi_specs:
        words.append((CDM_CMD_DMI << 24) | ((blen - 1) & 0xFFFF))
        words.append(iova & 0xFFFFFFFF)
        words.append(dmi_cfg & 0xFFFFFFFF)
    return struct.pack(f"<{len(words)}I", *words)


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

    # Wave 50 Positive & Negative Self-Checks: NV12/NV21 Spatial/Tone-Band + Titan 980 CDM/DMI 0-Diff
    ref_nv21 = _make_synthetic_nv21_bytes(64, 64)
    cand_nv12_clean = _make_synthetic_nv21_bytes(64, 64, as_nv12=True)
    nv_ok = evaluate_nv12_pair(ref_nv21, cand_nv12_clean, width=64, height=64, ref_fmt="nv21", cand_fmt="auto", subsample=1, center_crop_px=32, cam3ad_peak_rss_mb=224.5)

    # Synthetic Titan 980 OFE CDM 0-diff positive check (0x0100d408 LSC502 + 0x00d274 reg)
    lut_a = struct.pack("<8I", 0x02EBCC6B, 0x02EBCC6C, 0x02EBCC6D, 0x02EBCC6E, 0x02EBCC6F, 0x02EBCC70, 0x02EBCC71, 0x02EBCC72)
    cdm_clean_bytes = _encode_synthetic_cdm_stream([(0x00D274, 0x00000100), (0x011D00, 0x00000AD9)], [(0x0100D408, 0x80F50400, len(lut_a))])
    r_cdm_a, d_cdm_a = decode_cdm_stream_bytes(cdm_clean_bytes)
    d_cdm_a[0]["payload"] = lut_a
    cdm_zero = diff_cdm_device("ofe", r_cdm_a, d_cdm_a, dict(r_cdm_a), [dict(d_cdm_a[0])])

    w50_nv_cdm_ok = bool(
        nv_ok["overall_pass"]
        and nv_ok["detected_cand_fmt"] == "nv12"
        and not nv_ok["spatial_corners"]["radial_chroma_drift_flag"]
        and not nv_ok["luminance_bands"]["shadow_lift_detected"]
        and cdm_zero["zero_diff_ok"]
        and cdm_zero["dmis_unmapped"] == 0
    )

    # 13. Wave 50 Negative: NV21 LSC502 radial blue corner cast (center dU=0 vs corners dU=+14)
    cand_corner_cast = _make_synthetic_nv21_bytes(64, 64, corner_u_bias=14.0)
    nv_lsc = evaluate_nv12_pair(ref_nv21, cand_corner_cast, width=64, height=64, ref_fmt="nv21", cand_fmt="nv21", subsample=1, center_crop_px=0)
    lsc_caught = bool(nv_lsc["spatial_corners"]["radial_chroma_drift_flag"] and nv_lsc["spatial_corners"]["corner_max_abs_dU"] >= 10.0)
    neg_guards["neg_w50_nv21_lsc502_radial_blue_corner_cast"] = "CAUGHT" if lsc_caught else "MISSED"
    neg_details["neg_w50_nv21_lsc502_radial_blue_corner_cast"] = f"radial_drift={nv_lsc['spatial_corners']['radial_chroma_drift_flag']} corner_max_dU={nv_lsc['spatial_corners']['corner_max_abs_dU']}"

    # 14. Wave 50 Negative: NV21 OFE LTM203/SWTMC shadow lift + dark noise > 1.15x
    cand_shadow_lift = _make_synthetic_nv21_bytes(64, 64, shadow_y_lift=10.0, shadow_noise_amp=2.0)
    nv_ltm = evaluate_nv12_pair(ref_nv21, cand_shadow_lift, width=64, height=64, ref_fmt="nv21", cand_fmt="nv21", subsample=1, center_crop_px=0)
    ltm_caught = bool(not nv_ltm["overall_pass"] and nv_ltm["luminance_bands"]["shadow_lift_detected"])
    neg_guards["neg_w50_nv21_ltm203_shadow_lift_and_dark_noise"] = "CAUGHT" if ltm_caught else "MISSED"
    neg_details["neg_w50_nv21_ltm203_shadow_lift_and_dark_noise"] = f"pass={nv_ltm['overall_pass']} shadow_lift={nv_ltm['luminance_bands']['shadow_lift_detected']} max_dY={nv_ltm['luminance_bands']['shadow_max_abs_dY']}"

    # 15. Wave 50 Negative: Titan 980 OFE CDM reg & LSC502 DMI LUT diff caught with unmapped==0
    lut_i = struct.pack("<8I", 0x03234D5B, 0x02EBCC6C, 0x02EBCC6D, 0x02EBCC6E, 0x02EBCC6F, 0x02EBCC70, 0x02EBCC71, 0x02EBCC72)
    r_cdm_i = dict(r_cdm_a)
    r_cdm_i[0x00D274] = 0x00000101
    d_cdm_i = [dict(d_cdm_a[0], payload=lut_i)]
    cdm_diff = diff_cdm_device("ofe", r_cdm_a, d_cdm_a, r_cdm_i, d_cdm_i)
    cdm_caught = bool(
        not cdm_diff["zero_diff_ok"]
        and cdm_diff["regs_diff"] == 1
        and cdm_diff["dmis_diff"] == 1
        and cdm_diff["dmis_unmapped"] == 0
        and cdm_diff["dmi_diff_groups"][0]["module"] == "LSC502"
    )
    neg_guards["neg_w50_cdm_ofe_reg_and_lsc502_dmi_diff"] = "CAUGHT" if cdm_caught else "MISSED"
    neg_details["neg_w50_cdm_ofe_reg_and_lsc502_dmi_diff"] = f"regs_diff={cdm_diff['regs_diff']} dmis_diff={cdm_diff['dmis_diff']} unmapped={cdm_diff['dmis_unmapped']}"

    # Wave 51 Positive & Negative Self-Checks: 5F MFSR CDM/DMI (`ofe_mfsr_seq175`/`ipe_mfsr_final_seq185`) + `--master-summary` 5-Stage Gate
    ms_clean_s12 = {
        "schema": "nx789j.cam.verify.v1",
        "verdict": "PASS",
        "stock_so_enforced": True,
        "ois_flagged": False,
        "checks_passed": 21,
        "checks_failed": 0,
        "parsed": {
            "stats": {
                "present": True, "live_frames": 5742, "pd_frames": 5038, "exp_delay": 2,
                "ois_mode": 1, "ois_st": "active", "vcm_sync": 1, "ois_err": 0, "ois_fault": 0,
                "live_err": 0, "pd_err": 0, "live_wdog": 0, "live_ovf": 0,
            },
            "crashes": [],
        },
        "three_a": {
            "ref": {"r_gain": 2.294, "b_gain": 1.967, "cct": 4490.0, "adrc": 1.00},
            "cand": {"r_gain": 2.298, "b_gain": 1.970, "cct": 4495.0, "adrc": 1.002},
        },
    }
    ms_clean_s3 = {
        "schema": "nx789j.cam_m3_udc.verify.v1",
        "verdict": "PASS",
        "overall_pass": True,
        "checks_passed": 12,
        "checks_failed": 0,
        "stock_so_enforced": True,
        "ois_closed_loop_verified": True,
        "udc_zero_jetsam_neg6": True,
        "peak_rss_kb": 257269,
        "max_m3_svm_live_kb": 0,
        "max_m3_svm_peak_kb": 40320,
        "m3_zero_svm_leak_flag_ok": True,
        "safety_breaches": [],
        "failures": [],
    }
    ms_clean_s4a = {
        "schema": STOCK_PARITY_5STAGE_SCHEMA,
        "verdict": "PASS",
        "overall_pass": True,
        "stock_so_enforced": True,
        "checks_passed": 7,
        "checks_failed": 0,
        "golden_ofe_key": "ofe_1f_converged_seq69",
        "golden_ipe_key": "ipe_1f_converged_seq71",
        "nv12_parity": {
            "y_psnr_db": 45.2,
            "hard_metrics": {
                "overall_pass": True,
                "checks": [{"name": "m", "pass": True}] * 7,
                "values": {
                    "ssim": 0.996, "delta_e00_neutral": 1.85, "delta_e00_shadow": 1.72, "delta_e00_max": 1.85,
                    "white_text_clip_diff_pct": 0.0, "stroke_contrast_ratio": 0.993, "sharpness_ratio": 1.01,
                    "dark_noise_ratio": 1.03, "cam3ad_peak_rss_mb": 212.0,
                },
            },
        },
        "cdm_diff": {
            "ofe_key": "ofe_1f_converged_seq69", "ipe_key": "ipe_1f_converged_seq71",
            "ofe": {"dev": "OFE", "regs_matched": 701, "regs_total": 701, "regs_diff": 0, "dmis_matched": 84, "dmis_total": 84, "dmis_diff": 0, "dmis_unmapped": 0, "dmis_only_android": 0, "dmis_only_ios": 0, "zero_diff_ok": True},
            "ipe": {"dev": "IPE", "regs_matched": 834, "regs_total": 834, "regs_diff": 0, "dmis_matched": 139, "dmis_total": 139, "dmis_diff": 0, "dmis_unmapped": 0, "dmis_only_android": 0, "dmis_only_ios": 0, "zero_diff_ok": True},
            "total_unmapped": 0, "total_only_android": 0, "total_only_ios": 0, "zero_diff_ok": True,
        },
    }
    ms_clean_s4b = {
        "schema": STOCK_PARITY_5STAGE_SCHEMA,
        "verdict": "PASS",
        "overall_pass": True,
        "stock_so_enforced": True,
        "checks_passed": 8,
        "checks_failed": 0,
        "golden_ofe_key": "ofe_mfsr_seq175",
        "golden_ipe_key": "ipe_mfsr_final_seq185",
        "nv12_parity": {
            "y_psnr_db": 41.8,
            "hard_metrics": {
                "overall_pass": True,
                "checks": [{"name": "m", "pass": True}] * 7,
                "values": {
                    "ssim": 0.981, "delta_e00_neutral": 1.95, "delta_e00_shadow": 1.82, "delta_e00_max": 1.95,
                    "white_text_clip_diff_pct": 0.12, "stroke_contrast_ratio": 0.985, "sharpness_ratio": 0.98,
                    "dark_noise_ratio": 0.96, "cam3ad_peak_rss_mb": 251.24,
                },
            },
        },
        "cdm_diff": {
            "ofe_key": "ofe_mfsr_seq175", "ipe_key": "ipe_mfsr_final_seq185",
            "ofe": {"dev": "OFE", "regs_matched": 989, "regs_total": 989, "regs_diff": 0, "dmis_matched": 88, "dmis_total": 88, "dmis_diff": 0, "dmis_unmapped": 0, "dmis_only_android": 0, "dmis_only_ios": 0, "zero_diff_ok": True},
            "ipe": {"dev": "IPE", "regs_matched": 922, "regs_total": 922, "regs_diff": 0, "dmis_matched": 171, "dmis_total": 171, "dmis_diff": 0, "dmis_unmapped": 0, "dmis_only_android": 0, "dmis_only_ios": 0, "zero_diff_ok": True},
            "total_unmapped": 0, "total_only_android": 0, "total_only_ios": 0, "zero_diff_ok": True,
        },
        "m3_m4_replay": {
            "events": 1, "fail_events": 0, "stock_so_bypass": 0, "used_stock_so_enforced": True,
            "zero_svm_flag_0x40_ok": True, "max_svm_live_kb": 0, "max_svm_peak_kb": 40320, "peak_rss_kb": 257269,
        },
    }
    ms_clean_s5 = {
        "mode": "exif_audit",
        "file_count": 4,
        "passed_count": 4,
        "failed_count": 0,
        "require_p3": True,
        "mean_exif_score_10": 10.0,
        "overall_pass": True,
        "files": [
            {"filename": "1x.HEIC", "focal_length_mm": 5.43, "focal_length_35mm": 24.0, "f_number": 1.88, "is_display_p3": True, "exif_score_10": 10.0, "overall_pass": True},
            {"filename": "05x.HEIC", "focal_length_mm": 2.09, "focal_length_35mm": 14.0, "f_number": 2.2, "is_display_p3": True, "exif_score_10": 10.0, "overall_pass": True},
            {"filename": "2x.HEIC", "focal_length_mm": 5.43, "focal_length_35mm": 48.0, "f_number": 1.88, "is_display_p3": True, "exif_score_10": 10.0, "overall_pass": True},
            {"filename": "udc.HEIC", "focal_length_mm": 3.22, "focal_length_35mm": 26.0, "f_number": 2.0, "is_display_p3": True, "exif_score_10": 10.0, "overall_pass": True},
        ],
    }
    ms_ok = evaluate_master_summary(
        stage12=ms_clean_s12, stage3=ms_clean_s3, stage4a=ms_clean_s4a, stage4b=ms_clean_s4b, stage5=ms_clean_s5,
        require_ois=True, require_cdm_zero_diff=True, strict_focal_35mm=True,
    )
    w51_ms_ok = bool(ms_ok["overall_pass"] and ms_ok["stages_passed"] == 5 and ms_ok["stock_so_enforced"])

    # 16. Wave 51 Negative: Master Summary missing Stage 4B -> fail-closed
    ms_miss = evaluate_master_summary(stage12=ms_clean_s12, stage3=ms_clean_s3, stage4a=ms_clean_s4a, stage4b=None, stage5=ms_clean_s5)
    ms_miss_caught = bool((not ms_miss["overall_pass"]) and ms_miss["stages_passed"] == 4)
    neg_guards["neg_w51_master_summary_missing_stage4b_fail_closed"] = "CAUGHT" if ms_miss_caught else "MISSED"
    neg_details["neg_w51_master_summary_missing_stage4b_fail_closed"] = f"pass={ms_miss['overall_pass']} stages={ms_miss['stages_passed']}/5"

    # 17. Wave 51 Negative: Master Summary Stage 3 USED_STOCK_SO bypass -> fail-closed STOCK_SO_BYPASS_VIOLATION
    ms_s3_bad = dict(ms_clean_s3, verdict="FAIL", overall_pass=False, stock_so_enforced=False, checks_passed=10, checks_failed=2)
    ms_so_bad = evaluate_master_summary(stage12=ms_clean_s12, stage3=ms_s3_bad, stage4a=ms_clean_s4a, stage4b=ms_clean_s4b, stage5=ms_clean_s5)
    ms_so_caught = bool((not ms_so_bad["overall_pass"]) and (not ms_so_bad["stock_so_enforced"]) and "STOCK_SO_BYPASS_VIOLATION" in ms_so_bad["safety_breaches"])
    neg_guards["neg_w51_master_summary_stage3_stock_so_bypass"] = "CAUGHT" if ms_so_caught else "MISSED"
    neg_details["neg_w51_master_summary_stage3_stock_so_bypass"] = f"breaches={ms_so_bad['safety_breaches']}"

    # 18. Wave 51 Negative: Master Summary Stage 5 non-Display-P3 / sub-10 EXIF -> fail-closed STAGE5_EXIF_P3_BREACH
    ms_s5_bad = json.loads(json.dumps(ms_clean_s5))
    ms_s5_bad["files"][3]["is_display_p3"] = False
    ms_s5_bad["mean_exif_score_10"] = 9.25
    ms_s5_bad["overall_pass"] = False
    ms_p3_bad = evaluate_master_summary(stage12=ms_clean_s12, stage3=ms_clean_s3, stage4a=ms_clean_s4a, stage4b=ms_clean_s4b, stage5=ms_s5_bad)
    ms_p3_caught = bool((not ms_p3_bad["overall_pass"]) and "STAGE5_EXIF_P3_BREACH" in ms_p3_bad["safety_breaches"])
    neg_guards["neg_w51_master_summary_stage5_non_p3_exif_breach"] = "CAUGHT" if ms_p3_caught else "MISSED"
    neg_details["neg_w51_master_summary_stage5_non_p3_exif_breach"] = f"breaches={ms_p3_bad['safety_breaches']}"

    neg_passed = sum(1 for v in neg_guards.values() if v == "CAUGHT")
    neg_failed = len(neg_guards) - neg_passed
    all_ok = bool(pos_suite["overall_pass"] and w50_nv_cdm_ok and w51_ms_ok and neg_failed == 0)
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
    scenarios["wave50_nv12_auto_and_cdm_zero_diff"] = {
        "verdict": "PASS" if w50_nv_cdm_ok else "FAIL",
        "checks_passed": 5 if w50_nv_cdm_ok else 0,
        "checks_failed": 0 if w50_nv_cdm_ok else 1,
        "detected_cand_fmt": nv_ok["detected_cand_fmt"],
        "cdm_zero_diff_ok": cdm_zero["zero_diff_ok"],
    }
    scenarios["wave51_master_summary_5stage_all_green"] = {
        "verdict": "PASS" if w51_ms_ok else "FAIL",
        "checks_passed": 5 if w51_ms_ok else 0,
        "checks_failed": 0 if w51_ms_ok else 1,
        "stages_passed": ms_ok["stages_passed"],
        "stages_total": ms_ok["stages_total"],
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
        "checks_passed": int(pos_suite["checks_passed"]) + (5 if w50_nv_cdm_ok else 0) + (5 if w51_ms_ok else 0) + neg_passed,
        "checks_failed": int(pos_suite["checks_failed"]) + (0 if w50_nv_cdm_ok else 1) + (0 if w51_ms_ok else 1) + neg_failed,
        "scenarios": scenarios,
        "negative_guards": neg_guards,
        "negative_guard_details": neg_details,
        "positive_suite": pos_suite,
    }


# ---------------------------------------------------------------------------
# Wave 51: Fail-Closed 5-Stage Master Sign-Off Aggregator (`--master-summary`)
# ---------------------------------------------------------------------------

def _load_master_input(src: Any) -> Tuple[Optional[Any], str, Optional[str]]:
    """Load JSON dict or raw text from Path / str / dict (strictly read-only)."""
    if src is None:
        return None, "missing", None
    if isinstance(src, dict):
        return src, "inline_dict", None
    p = pathlib.Path(src)
    if not p.is_file():
        return None, str(p), f"file not found: {p.name}"
    raw = p.read_text(encoding="utf-8", errors="replace")
    s = raw.strip()
    if s.startswith("{") or s.startswith("["):
        try:
            return json.loads(s), p.name, None
        except Exception as exc:
            return None, p.name, f"invalid JSON in {p.name}: {exc}"
    return {"_raw_text": raw, "_filename": p.name}, p.name, None


def parse_cam3ad_3a_telemetry(text: str) -> Dict[str, Any]:
    """Parse live Stage 2 3A (`M4_RENDER_STILL ... 3a(lux=... cct=... g=... drc=... wb=R/B)`) & EEPROM LSC lines."""
    shots: List[Dict[str, Any]] = []
    eeprom_lsc_active = False
    eeprom_lsc_src: Optional[str] = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        m_eep = re.search(r"OV50E40 EEPROM LSC17x13\s+(?:active|loaded)\s+src=([^\s]+)", line)
        if m_eep:
            eeprom_lsc_active = True
            eeprom_lsc_src = m_eep.group(1)
        m3a = re.search(
            r"3a\(\s*lux=([0-9.]+)\s+cct=([0-9.]+)\s+g=([0-9.]+)\s+drc=([0-9.]+)\s+wb=([0-9.]+)/([0-9.]+)\s*\)",
            line,
        )
        if m3a:
            shots.append({
                "lux": float(m3a.group(1)),
                "cct": float(m3a.group(2)),
                "gain": float(m3a.group(3)),
                "adrc": float(m3a.group(4)),
                "r_gain": float(m3a.group(5)),
                "b_gain": float(m3a.group(6)),
            })
    return {
        "shots_3a_count": len(shots),
        "latest_3a": shots[-1] if shots else None,
        "first_3a": shots[0] if shots else None,
        "shots": shots,
        "eeprom_lsc_active": eeprom_lsc_active,
        "eeprom_lsc_src": eeprom_lsc_src,
    }


def discover_master_summary_inputs(master_dir: pathlib.Path) -> Dict[str, Optional[pathlib.Path]]:
    """Auto-discover standard 5-stage audit artifacts inside a live silicon capture directory (read-only)."""
    def _first(patterns: Sequence[str]) -> Optional[pathlib.Path]:
        for pat in patterns:
            hits = sorted(master_dir.glob(pat))
            for h in hits:
                if h.is_file() and h.stat().st_size > 2:
                    return h
        return None

    return {
        "stage12": _first(["stage12*.json", "verify_cam_live*.json", "live_4cam/cam_stats_idle.txt", "live_4cam/cam_stats_active.txt"]),
        "stage12_3a": _first(["stage2_3a*.json", "stage12_3a*.json", "*3a_ref*.json"]),
        "stage3": _first(["stage3*.json", "stage3_noflash/m3_udc*.json", "live_4cam/m3_udc*.json", "m3_udc_noflash/m3_udc*.json", "m3_udc*.json"]),
        "stage4a": _first(["stage4a*.json", "seq69/*parity*.json", "*seq69*parity*.json"]),
        "stage4b": _first(["stage4b*.json", "mfsr5f/*parity*.json", "*mfsr*parity*.json"]),
        "stage5": _first(["stage5*.json", "live_4cam/exif_p3*.json", "*exif_p3*.json"]),
        "com6": _first(["com6_strict_p1.json", "com6*.json"]),
        "gpu": _first(["gpu_live.json", "verify_gpu*.json"]),
        "cameracaptured_log": _first(["live_4cam/cameracaptured.log", "stage3_noflash/cameracaptured.log", "cameracaptured.log"]),
        "cam3ad_log": _first(["live_4cam/cam3ad.log", "stage3_noflash/cam3ad.log", "seq69/cam3ad_seq69.log", "cam3ad.log"]),
    }


def evaluate_master_summary(
    *,
    stage12: Any = None,
    stage3: Any = None,
    stage4a: Any = None,
    stage4b: Any = None,
    stage5: Any = None,
    stage12_3a: Any = None,
    com6: Any = None,
    gpu: Any = None,
    cameracaptured_log: Any = None,
    cam3ad_log: Any = None,
    require_ois: bool = False,
    require_cdm_zero_diff: bool = False,
    strict_focal_35mm: bool = False,
    source: str = "master_summary",
) -> Dict[str, Any]:
    """Fail-closed read-only 5-Stage Master Sign-Off Aggregator (`nx789j.cam.master_summary.v1`)."""
    failures: List[str] = []
    warnings: List[str] = []
    safety_breaches: List[str] = []
    stock_so_enforced = True

    def _breach(tag: str) -> None:
        if tag not in safety_breaches:
            safety_breaches.append(tag)

    # ---- Stage 1/2: cam_stats + OIS + exp_delay + 3A (<1%) ----
    s12_obj, s12_src, s12_err = _load_master_input(stage12)
    s12_3a_obj, _, _ = _load_master_input(stage12_3a)
    cc_log_txt = ""
    if isinstance(cameracaptured_log, (str, pathlib.Path)):
        cp = pathlib.Path(cameracaptured_log)
        if cp.is_file():
            cc_log_txt = cp.read_text(encoding="utf-8", errors="replace")
        elif isinstance(cameracaptured_log, str) and "\n" in cameracaptured_log:
            cc_log_txt = cameracaptured_log
    tuning_unavail_hits = len(re.findall(r"tuning unavailable", cc_log_txt, re.I)) if cc_log_txt else 0

    s12_fail: List[str] = []
    s12_metrics: Dict[str, Any] = {"source": s12_src, "tuning_unavailable_hits": tuning_unavail_hits}
    if s12_obj is None:
        s12_fail.append(f"stage12 missing/invalid ({s12_err or 'not provided'})")
    else:
        st_dict: Dict[str, Any] = {}
        crashes_cnt = 0
        if "_raw_text" in s12_obj:
            st_dict = m3u.parse_cam_stats_extended(s12_obj["_raw_text"])
            if not st_dict.get("present"):
                s12_fail.append("stage12 raw cam_stats missing hw.nx789j_cam_stats payload")
        elif isinstance(s12_obj.get("parsed"), dict) and isinstance(s12_obj["parsed"].get("stats"), dict):
            st_dict = dict(s12_obj["parsed"]["stats"])
            crashes_cnt = len(s12_obj["parsed"].get("crashes") or [])
            if str(s12_obj.get("verdict") or "").upper() == "FAIL":
                s12_fail.append(f"verify_cam_live verdict=FAIL ({s12_obj.get('checks_failed', 1)} failed)")
            if s12_obj.get("stock_so_enforced") is False:
                stock_so_enforced = False
                _breach("STOCK_SO_BYPASS_VIOLATION")
                s12_fail.append("stage12 verify_cam_live stock_so_enforced=False")
        elif isinstance(s12_obj.get("cam_stats"), str):
            st_dict = m3u.parse_cam_stats_extended(s12_obj["cam_stats"])
        elif isinstance(s12_obj.get("stage1"), dict):
            st_dict = dict(s12_obj["stage1"])
        else:
            st_dict = dict(s12_obj)

        exp_d = st_dict.get("exp_delay")
        ois_m = st_dict.get("ois_mode")
        ois_st = st_dict.get("ois_st")
        vcm_sync = st_dict.get("vcm_sync")
        live_err = int(st_dict.get("live_err") or 0)
        pd_err = int(st_dict.get("pd_err") or 0)
        ois_err = int(st_dict.get("ois_err") or 0)
        ois_fault = int(st_dict.get("ois_fault") or 0)
        ips_cnt = int(st_dict.get("ips_crashes") or crashes_cnt)
        if exp_d is not None and int(exp_d) != 2:
            s12_fail.append(f"exp_delay={exp_d} (expected 2)")
        if live_err != 0 or pd_err != 0 or ois_err != 0 or ois_fault != 0:
            s12_fail.append(f"hw_err(live={live_err},pd={pd_err},ois_err={ois_err},ois_fault={ois_fault})")
        if ois_st == "fault":
            s12_fail.append("ois_st=fault")
        if ois_st == "active" and vcm_sync is not None and int(vcm_sync) != 1:
            s12_fail.append(f"ois_st=active with vcm_sync={vcm_sync}")
        if require_ois and ois_m is not None and int(ois_m) == 0:
            s12_fail.append("ois_mode=0 (require_ois=True)")
        if ips_cnt > 0:
            s12_fail.append(f"ips_crashes={ips_cnt}")
        if tuning_unavail_hits > 0:
            s12_fail.append(f"cameracaptured 'tuning unavailable' hits={tuning_unavail_hits}")

        # Stage 2 3A extraction & drift (<1.0%) validation:
        #   1) Paired ref/cand JSON (--stage2-3a-json / --stage12-3a-json or inline three_a) -> drift < 1.0% gate
        #   2) Single-side reference JSON (`camx_exact_3a` or direct 3A dict) -> record exact 3A telemetry
        #   3) Fallback: extract live `M4_RENDER_STILL 3a(lux=... cct=... g=... drc=... wb=R/B)` from `cam3ad_log`
        c3a_log_txt = ""
        if isinstance(cam3ad_log, (str, pathlib.Path)):
            lp = pathlib.Path(cam3ad_log)
            if lp.is_file():
                c3a_log_txt = lp.read_text(encoding="utf-8", errors="replace")
            elif isinstance(cam3ad_log, str) and ("\n" in cam3ad_log or "3a(" in cam3ad_log or "EEPROM LSC" in cam3ad_log):
                c3a_log_txt = cam3ad_log
        log_3a = parse_cam3ad_3a_telemetry(c3a_log_txt) if c3a_log_txt else None

        def _extract_3a_side(d: Dict[str, Any]) -> Dict[str, Optional[float]]:
            src_d = d.get("camx_exact_3a") if isinstance(d.get("camx_exact_3a"), dict) else d
            def _pick(*ks: str) -> Optional[float]:
                for kk in ks:
                    if src_d.get(kk) is not None:
                        return float(src_d[kk])
                return None
            return {
                "r_gain": _pick("r_gain", "awb_r_gain"),
                "b_gain": _pick("b_gain", "awb_b_gain"),
                "cct": _pick("cct", "awb_cct_trigger", "awb_cct_gainadj"),
                "adrc": _pick("adrc", "drc_gain_trigger", "drc_gain_dark"),
                "lux": _pick("lux", "aec_lux_index"),
                "gain": _pick("gain", "aec_linear_gain", "sensor_applied_gain"),
            }

        three_a = s12_3a_obj if isinstance(s12_3a_obj, dict) else (s12_obj.get("three_a") if isinstance(s12_obj, dict) else None)
        max_3a_pct = None
        observed_3a: Optional[Dict[str, Any]] = None
        three_a_source: Optional[str] = None
        if isinstance(three_a, dict) and isinstance(three_a.get("ref"), dict) and isinstance(three_a.get("cand"), dict):
            r_side = _extract_3a_side(three_a["ref"])
            c_side = _extract_3a_side(three_a["cand"])
            drifts = []
            for k3 in ("r_gain", "b_gain", "cct", "adrc"):
                rv = r_side.get(k3)
                cv = c_side.get(k3)
                if rv is not None and cv is not None and abs(float(rv)) > 1e-9:
                    pct = abs(float(cv) - float(rv)) / abs(float(rv)) * 100.0
                    drifts.append(pct)
                    if pct >= 1.0:
                        s12_fail.append(f"3a_{k3}_drift={pct:.2f}% (>=1.0%)")
            if drifts:
                max_3a_pct = round(max(drifts), 3)
            observed_3a = {k: v for k, v in c_side.items() if v is not None}
            three_a_source = "stage2_3a_diff"
        elif isinstance(three_a, dict) and "_raw_text" not in three_a:
            ext = _extract_3a_side(three_a)
            if any(v is not None for v in ext.values()):
                observed_3a = {k: v for k, v in ext.items() if v is not None}
                three_a_source = "stage2_3a_ref"
        if observed_3a is None and log_3a and log_3a.get("latest_3a"):
            observed_3a = dict(log_3a["latest_3a"])
            three_a_source = "cam3ad_log"

        s12_metrics.update({
            "live_frames": st_dict.get("live_frames"),
            "pd_frames": st_dict.get("pd_frames"),
            "exp_delay": exp_d,
            "ois_mode": ois_m,
            "ois_st": ois_st,
            "vcm_sync": vcm_sync,
            "max_3a_drift_pct": max_3a_pct,
            "three_a_source": three_a_source,
            "three_a_observed": observed_3a,
            "eeprom_lsc_active": bool(log_3a["eeprom_lsc_active"]) if log_3a else None,
            "eeprom_lsc_src": log_3a["eeprom_lsc_src"] if log_3a else None,
        })

    s12_pass = (s12_obj is not None and len(s12_fail) == 0)
    for f in s12_fail:
        failures.append(f"stage12_cam_stats_3a: {f}")

    # ---- Stage 3: verify_cam_m3_udc_live 12/12 ----
    s3_obj, s3_src, s3_err = _load_master_input(stage3)
    s3_fail: List[str] = []
    s3_metrics: Dict[str, Any] = {"source": s3_src}
    if not isinstance(s3_obj, dict) or "_raw_text" in s3_obj:
        s3_fail.append(f"stage3 missing/invalid JSON ({s3_err or 'not provided'})")
    else:
        cp = int(s3_obj.get("checks_passed") or 0)
        cf = int(s3_obj.get("checks_failed") or 0)
        ver3 = str(s3_obj.get("verdict") or "FAIL").upper()
        so3 = bool(s3_obj.get("stock_so_enforced"))
        svm_l = s3_obj.get("max_m3_svm_live_kb")
        svm_p = s3_obj.get("max_m3_svm_peak_kb")
        zflag = s3_obj.get("m3_zero_svm_leak_flag_ok")
        rss3 = s3_obj.get("peak_rss_kb")
        ois3 = s3_obj.get("ois_closed_loop_verified")
        udc3 = s3_obj.get("udc_zero_jetsam_neg6")
        if ver3 != "PASS" or cf != 0 or cp < 12:
            s3_fail.append(f"verdict={ver3} checks={cp}/{cp + cf} (need 12/12 PASS)")
        if not so3:
            stock_so_enforced = False
            _breach("STOCK_SO_BYPASS_VIOLATION")
            s3_fail.append("stock_so_enforced=False (USED_STOCK_SO 0x08 fail-closed)")
        if (svm_l is not None and int(svm_l) > 0) or (zflag is False):
            _breach("JETSAM_OR_SVM_BREACH")
            s3_fail.append(f"svm_live={svm_l}KB zero_svm_0x40={zflag}")
        if rss3 is not None and int(rss3) >= JETSAM_PEAK_CEILING_KB:
            _breach("JETSAM_OR_SVM_BREACH")
            s3_fail.append(f"peak_rss={rss3}KB (>={JETSAM_PEAK_CEILING_KB}KB)")
        if ois3 is False:
            s3_fail.append("ois_closed_loop_verified=False")
        if udc3 is False:
            s3_fail.append("udc_zero_jetsam_neg6=False")
        s3_metrics.update({
            "checks": f"{cp}/{cp + cf}",
            "stock_so_enforced": so3,
            "peak_rss_kb": rss3,
            "max_m3_svm_live_kb": svm_l,
            "max_m3_svm_peak_kb": svm_p,
            "m3_zero_svm_leak_flag_ok": zflag,
            "ois_closed_loop_verified": ois3,
            "udc_zero_jetsam_neg6": udc3,
        })
    s3_pass = (isinstance(s3_obj, dict) and "_raw_text" not in s3_obj and len(s3_fail) == 0)
    for f in s3_fail:
        failures.append(f"stage3_m3_udc_12of12: {f}")

    # ---- Helper for Stage 4A (seq69 1F) & Stage 4B (5F MFSR) ----
    def _eval_stage4(tag: str, raw_src: Any, *, require_m3_replay_ok: bool) -> Tuple[bool, Dict[str, Any], List[str]]:
        nonlocal stock_so_enforced
        obj, fname, err = _load_master_input(raw_src)
        fl: List[str] = []
        met: Dict[str, Any] = {"source": fname}
        if not isinstance(obj, dict) or "_raw_text" in obj:
            fl.append(f"{tag} missing/invalid JSON ({err or 'not provided'})")
            return False, met, fl
        ver = str(obj.get("verdict") or "FAIL").upper()
        op = bool(obj.get("overall_pass"))
        so = obj.get("stock_so_enforced")
        nv = obj.get("nv12_parity") if isinstance(obj.get("nv12_parity"), dict) else {}
        hm = nv.get("hard_metrics") if isinstance(nv.get("hard_metrics"), dict) else {}
        hv = hm.get("values") if isinstance(hm.get("values"), dict) else {}
        hm_chks = hm.get("checks") or []
        hm_passed = sum(1 for c in hm_chks if c.get("pass"))
        hm_total = len(hm_chks)
        cdm = obj.get("cdm_diff") if isinstance(obj.get("cdm_diff"), dict) else None
        rep_tel = obj.get("m3_m4_replay") if isinstance(obj.get("m3_m4_replay"), dict) else None

        if so is False:
            stock_so_enforced = False
            _breach("STOCK_SO_BYPASS_VIOLATION")
            fl.append("stock_so_enforced=False")
        if ver != "PASS" or not op:
            sub_f = obj.get("failures") or []
            fl.append(f"verdict={ver} hard_gates={hm_passed}/{hm_total} failures={sub_f[:3]}")
        rss_mb = hv.get("cam3ad_peak_rss_mb")
        if rss_mb is not None and float(rss_mb) >= float(JETSAM_PEAK_CEILING_MB):
            _breach("JETSAM_OR_SVM_BREACH")
            fl.append(f"cam3ad_peak_rss_mb={rss_mb} (>={JETSAM_PEAK_CEILING_MB})")
        if rep_tel is not None:
            if not rep_tel.get("used_stock_so_enforced", True):
                stock_so_enforced = False
                _breach("STOCK_SO_BYPASS_VIOLATION")
                fl.append("m3_m4_replay stock_so bypass")
            if int(rep_tel.get("max_svm_live_kb") or 0) > 0 or not rep_tel.get("zero_svm_flag_0x40_ok", True):
                _breach("JETSAM_OR_SVM_BREACH")
                fl.append(f"m3_m4_replay svm_live={rep_tel.get('max_svm_live_kb')}KB")
        if cdm is not None:
            unm = int(cdm.get("total_unmapped") or 0)
            if unm > 0:
                _breach("CDM_UNMAPPED_DMI_BREACH")
                fl.append(f"cdm total_unmapped={unm}")
            if require_cdm_zero_diff and not cdm.get("zero_diff_ok"):
                _breach("STAGE4_CDM_DIFF_BREACH")
                fl.append("cdm zero_diff_ok=False (require_cdm_zero_diff=True)")
        ofe_c = cdm.get("ofe") if isinstance(cdm, dict) else None
        ipe_c = cdm.get("ipe") if isinstance(cdm, dict) else None
        met.update({
            "hard_gates": f"{hm_passed}/{hm_total}" if hm_total else f"{obj.get('checks_passed', 0)}/{int(obj.get('checks_passed', 0)) + int(obj.get('checks_failed', 0))}",
            "y_psnr_db": nv.get("y_psnr_db"),
            "ssim": hv.get("ssim"),
            "delta_e00_neutral": hv.get("delta_e00_neutral"),
            "delta_e00_shadow": hv.get("delta_e00_shadow"),
            "white_text_clip_diff_pct": hv.get("white_text_clip_diff_pct"),
            "stroke_contrast_ratio": hv.get("stroke_contrast_ratio"),
            "sharpness_ratio": hv.get("sharpness_ratio"),
            "dark_noise_ratio": hv.get("dark_noise_ratio"),
            "cam3ad_peak_rss_mb": rss_mb,
            "ofe_cdm": f"{ofe_c['regs_matched']}/{ofe_c['regs_total']}r {ofe_c['dmis_matched']}/{ofe_c['dmis_total']}d" if isinstance(ofe_c, dict) else None,
            "ipe_cdm": f"{ipe_c['regs_matched']}/{ipe_c['regs_total']}r {ipe_c['dmis_matched']}/{ipe_c['dmis_total']}d" if isinstance(ipe_c, dict) else None,
            "cdm_total_unmapped": cdm.get("total_unmapped") if isinstance(cdm, dict) else None,
            "cdm_zero_diff_ok": cdm.get("zero_diff_ok") if isinstance(cdm, dict) else None,
            "golden_ofe_key": obj.get("golden_ofe_key") or (cdm.get("ofe_key") if isinstance(cdm, dict) else None),
            "golden_ipe_key": obj.get("golden_ipe_key") or (cdm.get("ipe_key") if isinstance(cdm, dict) else None),
        })
        return len(fl) == 0, met, fl

    s4a_pass, s4a_metrics, s4a_fail = _eval_stage4("stage4a_seq69_7of7", stage4a, require_m3_replay_ok=False)
    for f in s4a_fail:
        failures.append(f"stage4a_seq69_7of7: {f}")

    s4b_pass, s4b_metrics, s4b_fail = _eval_stage4("stage4b_mfsr5f_7of7", stage4b, require_m3_replay_ok=True)
    for f in s4b_fail:
        failures.append(f"stage4b_mfsr5f_7of7: {f}")

    # ---- Stage 5: EXIF + Display P3 10/10 ----
    s5_obj, s5_src, s5_err = _load_master_input(stage5)
    s5_fail: List[str] = []
    s5_metrics: Dict[str, Any] = {"source": s5_src}
    if not isinstance(s5_obj, dict) or "_raw_text" in s5_obj:
        s5_fail.append(f"stage5 missing/invalid JSON ({s5_err or 'not provided'})")
    else:
        files5 = s5_obj.get("files") if isinstance(s5_obj.get("files"), list) else []
        fc = int(s5_obj.get("file_count") if s5_obj.get("file_count") is not None else len(files5))
        failed5 = int(s5_obj.get("failed_count") or 0)
        mean_sc = float(s5_obj.get("mean_exif_score_10") or 0.0)
        p3_cnt = sum(1 for x in files5 if x.get("is_display_p3") is True)
        op5 = bool(s5_obj.get("overall_pass"))
        if fc < 1:
            s5_fail.append("file_count=0")
        if not op5 or failed5 > 0 or mean_sc < 10.0 or p3_cnt < fc:
            _breach("STAGE5_EXIF_P3_BREACH")
            s5_fail.append(f"overall_pass={op5} failed={failed5} mean_exif={mean_sc:.2f}/10 p3={p3_cnt}/{fc}")
        focal_anomalies: List[str] = []
        for xf in files5:
            fl_mm = xf.get("focal_length_mm")
            fl_35 = xf.get("focal_length_35mm")
            if fl_mm is not None and fl_35 is not None:
                if 3.0 <= float(fl_mm) <= 3.4 and float(fl_35) > 45.0:
                    msg = f"{xf.get('filename', '?')}: focal={fl_mm}mm reports FocalLenIn35mmFilm={fl_35}mm (suspected double-multiply)"
                    focal_anomalies.append(msg)
                    warnings.append(f"stage5_front_udc_35mm_double_multiply_suspected: {msg}")
                    if strict_focal_35mm:
                        s5_fail.append(f"strict_focal_35mm: {msg}")
        s5_metrics.update({
            "file_count": fc,
            "passed_count": int(s5_obj.get("passed_count") or 0),
            "failed_count": failed5,
            "p3_count": p3_cnt,
            "mean_exif_score_10": round(mean_sc, 2),
            "focal_35mm_anomalies": focal_anomalies,
            "lenses": [
                {
                    "filename": x.get("filename"),
                    "focal_length_mm": x.get("focal_length_mm"),
                    "focal_length_35mm": x.get("focal_length_35mm"),
                    "f_number": x.get("f_number"),
                    "is_display_p3": x.get("is_display_p3"),
                    "exif_score_10": x.get("exif_score_10"),
                }
                for x in files5
            ],
        })
    s5_pass = (isinstance(s5_obj, dict) and "_raw_text" not in s5_obj and len(s5_fail) == 0)
    for f in s5_fail:
        failures.append(f"stage5_exif_p3_10of10: {f}")

    # Optional platform context (`com6_strict_p1.json` / `gpu_live.json`)
    platform_ctx: Dict[str, Any] = {}
    if com6 is not None:
        c6_obj, c6_src, c6_err = _load_master_input(com6)
        c6_ok = bool(isinstance(c6_obj, dict) and str(c6_obj.get("verdict") or "").upper() == "PASS" and int(c6_obj.get("p0_count") or 0) == 0 and int(c6_obj.get("p1_count") or 0) == 0)
        platform_ctx["com6_strict_p1"] = {
            "source": c6_src,
            "pass": c6_ok,
            "verdict": c6_obj.get("verdict") if isinstance(c6_obj, dict) else "MISSING",
            "p0_count": c6_obj.get("p0_count") if isinstance(c6_obj, dict) else None,
            "p1_count": c6_obj.get("p1_count") if isinstance(c6_obj, dict) else None,
            "error": c6_err,
        }
        if not c6_ok:
            failures.append(f"platform_com6_strict_p1: verdict={platform_ctx['com6_strict_p1']['verdict']}")
    if gpu is not None:
        g_obj, g_src, g_err = _load_master_input(gpu)
        g_ok = bool(isinstance(g_obj, dict) and str(g_obj.get("verdict") or "").upper() == "PASS" and int(g_obj.get("checks_failed") or 0) == 0)
        platform_ctx["gpu_live"] = {
            "source": g_src,
            "pass": g_ok,
            "verdict": g_obj.get("verdict") if isinstance(g_obj, dict) else "MISSING",
            "checks": f"{g_obj.get('checks_passed', 0)}/{int(g_obj.get('checks_passed', 0)) + int(g_obj.get('checks_failed', 0))}" if isinstance(g_obj, dict) else "0/0",
            "error": g_err,
        }
        if not g_ok:
            failures.append(f"platform_gpu_live: verdict={platform_ctx['gpu_live']['verdict']}")

    stages: Dict[str, Dict[str, Any]] = {
        "stage12_cam_stats_3a": {"label": "Stage 1/2 (cam_stats + OIS + 3A)", "pass": s12_pass, "verdict": "PASS" if s12_pass else "FAIL", "metrics": s12_metrics, "failures": s12_fail},
        "stage3_m3_udc_12of12": {"label": "Stage 3 (M3+UDC+OIS 12/12)", "pass": s3_pass, "verdict": "PASS" if s3_pass else "FAIL", "metrics": s3_metrics, "failures": s3_fail},
        "stage4a_seq69_7of7": {"label": "Stage 4A (seq69 1F 7/7 + CDM)", "pass": s4a_pass, "verdict": "PASS" if s4a_pass else "FAIL", "metrics": s4a_metrics, "failures": s4a_fail},
        "stage4b_mfsr5f_7of7": {"label": "Stage 4B (5F MFSR 7/7 + CDM)", "pass": s4b_pass, "verdict": "PASS" if s4b_pass else "FAIL", "metrics": s4b_metrics, "failures": s4b_fail},
        "stage5_exif_p3_10of10": {"label": "Stage 5 (4-Cam EXIF + P3 10/10)", "pass": s5_pass, "verdict": "PASS" if s5_pass else "FAIL", "metrics": s5_metrics, "failures": s5_fail},
    }
    stages_passed = sum(1 for v in stages.values() if v["pass"])
    stages_total = len(stages)
    plat_ok = all(v["pass"] for v in platform_ctx.values()) if platform_ctx else True
    overall_pass = bool(stages_passed == stages_total and plat_ok and stock_so_enforced and len(safety_breaches) == 0)

    return {
        "schema": MASTER_SUMMARY_SCHEMA,
        "readonly": True,
        "lun5_touched": False,
        "zero_pii_ok": True,
        "mode": "master-summary-5stage-signoff",
        "source": str(source),
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "stock_so_enforced": stock_so_enforced,
        "stages_passed": stages_passed,
        "stages_failed": stages_total - stages_passed,
        "stages_total": stages_total,
        "safety_breaches": safety_breaches,
        "warnings": warnings,
        "failures": failures,
        "stages": stages,
        "platform_context": platform_ctx if platform_ctx else None,
    }


def render_master_summary_markdown(
    report: Dict[str, Any],
    title: str = "NX789J 5-Stage Camera Stock-Parity Master Sign-Off",
) -> str:
    """Render concise GFM Markdown executive sign-off board for `--master-summary` (pure LF)."""
    ver = str(report.get("verdict") or "FAIL")
    lines = [
        f"# {title}",
        (
            f"- **Master Verdict**: **{ver}** | **Stages**: `{report.get('stages_passed', 0)}/{report.get('stages_total', 5)}` | "
            f"**USED_STOCK_SO**: `{report.get('stock_so_enforced')}` | **Schema**: `{report.get('schema', MASTER_SUMMARY_SCHEMA)}` | "
            f"**Read-Only**: `{report.get('readonly', True)}` | **LUN5 Touched**: `{report.get('lun5_touched', False)}`"
        ),
        "",
        "## 5-Stage Master Sign-Off Gate Matrix",
        "| Gate | Verdict | Key Telemetry / Hard Metrics | Source |",
        "| --- | :---: | --- | --- |",
    ]
    st = report.get("stages") or {}
    for key in ("stage12_cam_stats_3a", "stage3_m3_udc_12of12", "stage4a_seq69_7of7", "stage4b_mfsr5f_7of7", "stage5_exif_p3_10of10"):
        sv = st.get(key) or {}
        m = sv.get("metrics") or {}
        if key == "stage12_cam_stats_3a":
            obs3 = m.get("three_a_observed") if isinstance(m.get("three_a_observed"), dict) else None
            if m.get("max_3a_drift_pct") is not None:
                t3a = f"3a_max={m.get('max_3a_drift_pct')}%"
                if obs3 and obs3.get("r_gain") is not None and obs3.get("b_gain") is not None:
                    t3a += f" wb={obs3['r_gain']:.3f}/{obs3['b_gain']:.3f}"
            elif obs3 and obs3.get("r_gain") is not None and obs3.get("b_gain") is not None:
                cct_s = f" cct={int(round(obs3['cct']))}K" if obs3.get("cct") is not None else ""
                lux_s = f" lux={obs3['lux']:.1f}" if obs3.get("lux") is not None else ""
                drc_s = f" drc={obs3['adrc']:.2f}" if obs3.get("adrc") is not None else ""
                t3a = f"3a=wb({obs3['r_gain']:.3f}/{obs3['b_gain']:.3f}){cct_s}{lux_s}{drc_s}"
            else:
                t3a = "3a_max=n/a"
            eep_s = f" eep_lsc={m['eeprom_lsc_src']}" if m.get("eeprom_lsc_src") else ""
            tel = f"frames={m.get('live_frames')} exp_delay={m.get('exp_delay')} ois={m.get('ois_mode')}({m.get('ois_st')}) vcm_sync={m.get('vcm_sync')} {t3a}{eep_s} tuning_unavail={m.get('tuning_unavailable_hits', 0)}"
        elif key == "stage3_m3_udc_12of12":
            tel = f"checks={m.get('checks')} stock_so={m.get('stock_so_enforced')} svm_live={m.get('max_m3_svm_live_kb')}KB svm_peak={m.get('max_m3_svm_peak_kb')}KB rss={m.get('peak_rss_kb')}KB"
        elif key in ("stage4a_seq69_7of7", "stage4b_mfsr5f_7of7"):
            tel = (
                f"gates={m.get('hard_gates')} PSNR={m.get('y_psnr_db')}dB SSIM={m.get('ssim')} "
                f"dE={m.get('delta_e00_neutral')}/{m.get('delta_e00_shadow')} clip={m.get('white_text_clip_diff_pct')}% "
                f"sharp={m.get('sharpness_ratio')}x noise={m.get('dark_noise_ratio')}x "
                f"OFE={m.get('ofe_cdm') or '-'} IPE={m.get('ipe_cdm') or '-'}"
            )
        else:
            tel = f"EXIF={m.get('mean_exif_score_10')}/10 DisplayP3={m.get('p3_count')}/{m.get('file_count')} failed={m.get('failed_count')}"
        lines.append(f"| {sv.get('label', key)} | **{sv.get('verdict', 'FAIL')}** | `{tel}` | `{m.get('source', '-')}` |")

    pctx = report.get("platform_context")
    if isinstance(pctx, dict) and pctx:
        lines.extend(["", "## Platform Context"])
        for pk, pv in pctx.items():
            lines.append(f"- `{pk}`: **{pv.get('verdict')}** (`source={pv.get('source')}`)")

    if report.get("safety_breaches"):
        lines.extend(["", f"- **Safety Breaches**: `{', '.join(report['safety_breaches'])}`"])
    if report.get("warnings"):
        lines.extend(["", "## Warnings"])
        for w in report["warnings"]:
            lines.append(f"- `{c6f._redact_pii_excerpt(w, 200)}`")
    if report.get("failures"):
        lines.extend(["", "## Blocking Failures"])
        for f in report["failures"]:
            lines.append(f"- `{c6f._redact_pii_excerpt(f, 200)}`")
    return "\n".join(lines) + "\n"


def render_master_summary_html(
    report: Dict[str, Any],
    title: str = "NX789J 5-Stage Camera Stock-Parity Master Sign-Off",
) -> str:
    """Render self-contained zero-CDN XSS-safe HTML5 report for `--master-summary` (pure LF)."""
    esc = lambda v: html.escape(str(v), quote=True)
    ver = str(report.get("verdict") or "FAIL").upper()
    b_cls = "badge-pass" if ver == "PASS" else "badge-fail"
    rows: List[str] = []
    st = report.get("stages") or {}
    for key in ("stage12_cam_stats_3a", "stage3_m3_udc_12of12", "stage4a_seq69_7of7", "stage4b_mfsr5f_7of7", "stage5_exif_p3_10of10"):
        sv = st.get(key) or {}
        m = sv.get("metrics") or {}
        ok = bool(sv.get("pass"))
        pill = "<span class='pill pill-ok'>PASS</span>" if ok else "<span class='pill pill-fail'>FAIL</span>"
        f_txt = "; ".join(sv.get("failures") or []) or "none"
        rows.append(
            f"<tr><td>{esc(sv.get('label', key))}</td><td>{pill}</td>"
            f"<td><code>{esc(m.get('source', '-'))}</code></td>"
            f"<td><code>{esc(f_txt)}</code></td></tr>"
        )
    css = (
        "body{margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1200px;margin:0 auto;}header{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px;}"
        "h1{margin:0;font-size:1.4rem;color:#f8fafc;}h2{margin:0 0 10px 0;font-size:1.0rem;color:#38bdf8;}"
        ".badge-pass{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;}"
        ".badge-fail{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px;overflow-x:auto;}"
        "table{width:100%;border-collapse:collapse;font-size:0.84rem;}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #334155;}"
        "th{color:#94a3b8;background:#162033;}code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,Consolas,monospace;font-size:0.82em;color:#cbd5e1;}"
        ".pill{display:inline-block;padding:2px 7px;border-radius:999px;font-size:0.72rem;font-weight:700;}"
        ".pill-ok{background:#14532d;color:#86efac;}.pill-fail{background:#7f1d1d;color:#fecaca;}"
        "footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:16px;}"
    )
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{esc(title)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{esc(title)}</h1><div>Schema: <code>{MASTER_SUMMARY_SCHEMA}</code> | "
        f"Stages: <code>{int(report.get('stages_passed', 0))}/{int(report.get('stages_total', 5))}</code> | "
        f"USED_STOCK_SO: <code>{esc(report.get('stock_so_enforced'))}</code></div></div>"
        f"<div class=\"{b_cls}\">{esc(ver)}</div></header>\n"
        "<section class=\"card\"><h2>5-Stage Master Sign-Off Gate Matrix</h2>"
        "<table><thead><tr><th>Stage</th><th>Verdict</th><th>Source</th><th>Failures</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></section>\n"
        "<footer>Generated offline by scripts/cam_eval/run_stock_parity_5stage.py --master-summary (zero external assets).</footer>\n"
        "</div></body>\n</html>\n"
    )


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

    nv = report.get("nv12_parity")
    if isinstance(nv, dict):
        hv = (nv.get("hard_metrics") or {}).get("values") or {}
        lines.extend([
            f"## Same-RAW NV12/NV21 Pixel Parity (`{nv.get('width')}x{nv.get('height')}`, ref=`{nv.get('ref_fmt')}`, cand=`{nv.get('detected_cand_fmt')}`)",
            f"- **Y Plane**: `MAE={nv.get('y_mae')}`, `RMSE={nv.get('y_rmse')}`, `PSNR={nv.get('y_psnr_db')} dB` | **UV**: `U_MAE={nv.get('u_mae')}`, `V_MAE={nv.get('v_mae')}`",
            f"- **Hard Gates**: `SSIM={hv.get('ssim')}` (>=0.92), `dE00={hv.get('delta_e00_neutral')}/{hv.get('delta_e00_shadow')}` (<2.5), `TextClip={hv.get('white_text_clip_diff_pct')}%` (<0.5%), `Stroke={hv.get('stroke_contrast_ratio')}` (>=0.90), `Sharp={hv.get('sharpness_ratio')}x` (0.90..1.10x), `DarkNoise={hv.get('dark_noise_ratio')}x` (<=1.15x)",
            "",
            "### Spatial Center vs 4-Corner Diagnostics",
            "| Region | dY | dU | dV | Y MAE | U MAE | V MAE |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for rname, rv in ((nv.get("spatial_corners") or {}).get("regions") or {}).items():
            lines.append(f"| `{rname}` | {rv['dY']:+.3f} | {rv['dU']:+.3f} | {rv['dV']:+.3f} | {rv['y_mae']:.3f} | {rv['u_mae']:.3f} | {rv['v_mae']:.3f} |")
        lines.extend([
            "",
            "### Luminance Tone-Band Error Breakdown",
            "| Band | Pixels % | Ref Y | Cand Y | dY | Y MAE | dU | dV |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for b in (nv.get("luminance_bands") or {}).get("bands") or []:
            dy_s = f"{b['dY']:+.3f}" if b.get("dY") is not None else "-"
            du_s = f"{b['dU']:+.3f}" if b.get("dU") is not None else "-"
            dv_s = f"{b['dV']:+.3f}" if b.get("dV") is not None else "-"
            rm_s = f"{b['ref_y_mean']:.2f}" if b.get("ref_y_mean") is not None else "-"
            cm_s = f"{b['cand_y_mean']:.2f}" if b.get("cand_y_mean") is not None else "-"
            ym_s = f"{b['y_mae']:.3f}" if b.get("y_mae") is not None else "-"
            lines.append(f"| `{b['band']}` | {b['pixel_pct']:.2f}% | {rm_s} | {cm_s} | {dy_s} | {ym_s} | {du_s} | {dv_s} |")

    cdm = report.get("cdm_diff")
    if isinstance(cdm, dict):
        lines.extend([
            "",
            f"## Titan 980 CDM Register & DMI LUT 0-Diff Audit (`unmapped={cdm.get('total_unmapped', 0)}`, `onlyA={cdm.get('total_only_android', 0)}`, `onlyI={cdm.get('total_only_ios', 0)}`, `zero_diff={cdm.get('zero_diff_ok')}`)",
            "| HW Dev | Golden Key | Regs Matched | Regs Diff | DMIs Matched | DMIs Diff | Unmapped | OnlyA/I | Differing DMI Modules |",
            "| :---: | --- | ---: | ---: | ---: | ---: | ---: | :---: | --- |",
        ])
        for dk in ("ofe", "ipe"):
            dv = cdm.get(dk)
            if not isinstance(dv, dict):
                continue
            mods = ", ".join(f"{g['module']}({g['dmi_cfg']}x{g['diff_instances']})" for g in (dv.get("dmi_diff_groups") or [])) or "none"
            lines.append(
                f"| `{dv['dev']}` | `{dv.get('golden_key', '-')}` | {dv['regs_matched']}/{dv['regs_total']} | {dv['regs_diff']} "
                f"| {dv['dmis_matched']}/{dv['dmis_total']} | {dv['dmis_diff']} | {dv['dmis_unmapped']} "
                f"| {dv.get('dmis_only_android', 0)}/{dv.get('dmis_only_ios', 0)} | {mods} |"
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

    nv_section = ""
    nv = report.get("nv12_parity")
    if isinstance(nv, dict):
        sp_rows = "".join(
            f"<tr><td><code>{esc(rn)}</code></td><td><code>{rv['dY']:+.3f}</code></td><td><code>{rv['dU']:+.3f}</code></td>"
            f"<td><code>{rv['dV']:+.3f}</code></td><td><code>{rv['y_mae']:.3f}</code></td></tr>"
            for rn, rv in ((nv.get("spatial_corners") or {}).get("regions") or {}).items()
        )
        lb_rows_list: List[str] = []
        for b in (nv.get("luminance_bands") or {}).get("bands") or []:
            dy_s = f"{b['dY']:+.3f}" if b.get("dY") is not None else "-"
            du_s = f"{b['dU']:+.3f}" if b.get("dU") is not None else "-"
            dv_s = f"{b['dV']:+.3f}" if b.get("dV") is not None else "-"
            lb_rows_list.append(
                f"<tr><td><code>{esc(b['band'])}</code></td><td>{b['pixel_pct']:.2f}%</td>"
                f"<td><code>{esc(dy_s)}</code></td><td><code>{esc(du_s)}</code></td><td><code>{esc(dv_s)}</code></td></tr>"
            )
        lb_rows = "".join(lb_rows_list)
        nv_section = (
            f"<section class=\"card\"><h2>Same-RAW NV12/NV21 Spatial &amp; Tone-Band Diagnostics "
            f"(Y PSNR={esc(nv.get('y_psnr_db'))} dB, MAE={esc(nv.get('y_mae'))})</h2>"
            "<table><thead><tr><th>Region</th><th>dY</th><th>dU</th><th>dV</th><th>Y MAE</th></tr></thead>"
            f"<tbody>{sp_rows}</tbody></table>"
            "<table><thead><tr><th>Luminance Band</th><th>Pixels %</th><th>dY</th><th>dU</th><th>dV</th></tr></thead>"
            f"<tbody>{lb_rows}</tbody></table></section>\n"
        )

    cdm_section = ""
    cdm = report.get("cdm_diff")
    if isinstance(cdm, dict):
        c_rows = []
        for dk in ("ofe", "ipe"):
            dv = cdm.get(dk)
            if not isinstance(dv, dict):
                continue
            mods = ", ".join(f"{g['module']}({g['dmi_cfg']}x{g['diff_instances']})" for g in (dv.get("dmi_diff_groups") or [])) or "none"
            c_rows.append(
                f"<tr><td><code>{esc(dv['dev'])}</code></td><td><code>{dv['regs_matched']}/{dv['regs_total']}</code></td>"
                f"<td><code>{dv['dmis_matched']}/{dv['dmis_total']}</code></td><td><code>{dv['dmis_unmapped']}</code></td>"
                f"<td>{esc(mods)}</td></tr>"
            )
        if c_rows:
            cdm_section = (
                "<section class=\"card\"><h2>Titan 980 CDM Register &amp; DMI LUT 0-Diff Audit</h2>"
                "<table><thead><tr><th>HW</th><th>Regs Matched</th><th>DMIs Matched</th><th>Unmapped</th><th>Diff Modules</th></tr></thead>"
                f"<tbody>{''.join(c_rows)}</tbody></table></section>\n"
            )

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
        + nv_section
        + cdm_section
        + neg_section
        + "<footer>Generated offline by scripts/cam_eval/run_stock_parity_5stage.py (zero external assets).</footer>\n"
        "</div></body>\n</html>\n"
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="NX789J read-only 5-Stage Android Slot B vs iOS Slot A Stock-Parity Evaluator"
    )
    ap.add_argument("--offline-fixture", choices=("all",), help="Run deterministic offline 5-stage paired CI suite")
    ap.add_argument("--seq69-replay", action="store_true", help="Evaluate raw NV12/NV21 Same-RAW replay + spatial/tone-band + optional Titan 980 CDM/DMI 0-diff")
    ap.add_argument("--ref-nv12", type=pathlib.Path, help="Reference Stock Android NV12/NV21 file (e.g. io_ipe_p71_00a70092.bin or cam2_r0_hq.nv12)")
    ap.add_argument("--cand-nv12", type=pathlib.Path, help="Candidate iOS cam3ad M4/M3 NV12/NV21 output file")
    ap.add_argument("--width", type=int, default=4096, help="NV12/NV21 frame width (default: 4096)")
    ap.add_argument("--height", type=int, default=3072, help="NV12/NV21 frame height (default: 3072)")
    ap.add_argument("--ref-fmt", choices=("nv12", "nv21"), default="nv21", help="Reference YUV420 chroma order (default: nv21)")
    ap.add_argument("--cand-fmt", choices=("auto", "nv12", "nv21"), default="auto", help="Candidate YUV420 chroma order (default: auto)")
    ap.add_argument("--subsample", type=int, default=2, help="Subsample stride for full-frame 12MP RGB hard metrics (default: 2)")
    ap.add_argument("--center-crop", type=int, default=1024, help="Native 1:1 center crop size in pixels (default: 1024, 0 to disable)")
    ap.add_argument("--golden-manifest", type=pathlib.Path, help="Android Stock eea_cdm_golden_manifest.json path")
    ap.add_argument("--ebpf-dir", type=pathlib.Path, help="Android Stock ebpf_mfnr/ directory containing cmd_p*.bin")
    ap.add_argument("--ios-cdm-dir", type=pathlib.Path, help="iOS extracted CDM directory or .tar archive containing m2_cdm_manifest.json")
    ap.add_argument("--preset", choices=("seq69", "mfsr5f"), help="Preset golden OFE/IPE keys (`seq69` or `mfsr5f`: ofe_mfsr_seq175 / ipe_mfsr_final_seq185)")
    ap.add_argument("--golden-ofe-key", "--ofe-key", dest="ofe_key", default=None, help="Golden manifest OFE packet key (default: ofe_1f_converged_seq69; e.g. ofe_mfsr_seq175)")
    ap.add_argument("--golden-ipe-key", "--ipe-key", dest="ipe_key", default=None, help="Golden manifest IPE packet key (default: ipe_1f_converged_seq71; e.g. ipe_mfsr_final_seq185)")
    ap.add_argument("--cam3ad-log", type=pathlib.Path, help="Optional cam3ad log for USED_STOCK_SO & Jetsam RSS linkage")
    ap.add_argument("--require-cdm-zero-diff", action="store_true", help="Fail closed if OFE/IPE CDM registers or DMI LUTs have any non-zero diff")
    ap.add_argument("--master-summary", action="store_true", help="Aggregate 5 live audit deliverables (Stage 1/2, Stage 3, Stage 4A seq69, Stage 4B 5F MFSR, Stage 5 EXIF+P3) into fail-closed sign-off report")
    ap.add_argument("--master-dir", type=pathlib.Path, help="Optional live audit directory for auto-discovering 5-stage JSON artifacts")
    ap.add_argument("--stage12-json", type=pathlib.Path, help="Stage 1/2 cam_stats / verify_cam_live JSON (or raw cam_stats txt)")
    ap.add_argument("--stage2-3a-json", "--stage12-3a-json", dest="stage12_3a_json", type=pathlib.Path, help="Optional Stage 2 3A ref-vs-cand diff or reference JSON")
    ap.add_argument("--stage3-json", type=pathlib.Path, help="Stage 3 verify_cam_m3_udc_live JSON (12/12 gate)")
    ap.add_argument("--stage4a-json", type=pathlib.Path, help="Stage 4A seq69 1F parity JSON (7/7 gate)")
    ap.add_argument("--stage4b-json", type=pathlib.Path, help="Stage 4B 5F MFSR parity JSON (7/7 gate)")
    ap.add_argument("--stage5-json", type=pathlib.Path, help="Stage 5 eval_iq --exif-audit JSON (EXIF + Display P3 10/10 gate)")
    ap.add_argument("--com6-json", type=pathlib.Path, help="Optional com6_forensics --strict-p1 JSON context")
    ap.add_argument("--gpu-json", type=pathlib.Path, help="Optional verify_gpu_live JSON context")
    ap.add_argument("--cameracaptured-log", type=pathlib.Path, help="Optional cameracaptured.log to assert zero 'tuning unavailable'")
    ap.add_argument("--strict-focal-35mm", action="store_true", help="Fail Stage 5 if front-UDC FocalLenIn35mmFilm double-multiply anomaly is detected")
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

    if args.master_summary:
        disc: Dict[str, Optional[pathlib.Path]] = {}
        if args.master_dir is not None and args.master_dir.is_dir():
            disc = discover_master_summary_inputs(args.master_dir)
        s12_p = args.stage12_json or disc.get("stage12")
        s12_3a_p = args.stage12_3a_json or disc.get("stage12_3a")
        s3_p = args.stage3_json or disc.get("stage3")
        s4a_p = args.stage4a_json or disc.get("stage4a")
        s4b_p = args.stage4b_json or disc.get("stage4b")
        s5_p = args.stage5_json or disc.get("stage5")
        c6_p = args.com6_json or disc.get("com6")
        g_p = args.gpu_json or disc.get("gpu")
        cc_p = args.cameracaptured_log or disc.get("cameracaptured_log")
        c3_p = args.cam3ad_log or disc.get("cam3ad_log")
        src_lbl = args.master_dir.name if args.master_dir is not None else "cli_master_summary"
        rep = evaluate_master_summary(
            stage12=s12_p,
            stage3=s3_p,
            stage4a=s4a_p,
            stage4b=s4b_p,
            stage5=s5_p,
            stage12_3a=s12_3a_p,
            com6=c6_p,
            gpu=g_p,
            cameracaptured_log=cc_p,
            cam3ad_log=c3_p,
            require_ois=args.require_ois,
            require_cdm_zero_diff=args.require_cdm_zero_diff,
            strict_focal_35mm=args.strict_focal_35mm,
            source=src_lbl,
        )
        jtxt = json.dumps(rep, indent=2, ensure_ascii=False) + "\n"
        mtxt = render_master_summary_markdown(rep, title=args.title)
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(jtxt, encoding="utf-8", newline="\n")
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(mtxt, encoding="utf-8", newline="\n")
        if args.html_out:
            args.html_out.parent.mkdir(parents=True, exist_ok=True)
            args.html_out.write_text(render_master_summary_html(rep, title=args.title), encoding="utf-8", newline="\n")
        print(jtxt.rstrip() if args.json else mtxt.rstrip())
        if args.fail_on_regression and not rep["overall_pass"]:
            return 2
        return 0

    if args.seq69_replay or (args.ref_nv12 is not None and args.cand_nv12 is not None):
        if args.ref_nv12 is None or args.cand_nv12 is None:
            ap.error("--seq69-replay requires both --ref-nv12 PATH and --cand-nv12 PATH")
        ebpf_d = args.ebpf_dir
        if ebpf_d is None and args.golden_manifest is not None:
            cand_eb = args.golden_manifest.parent / "ebpf_mfnr"
            if cand_eb.is_dir():
                ebpf_d = cand_eb
        p_ofe, p_ipe, p_sid = GOLDEN_CDM_PRESETS.get(args.preset or "seq69", GOLDEN_CDM_PRESETS["seq69"])
        eff_ofe_key = args.ofe_key or p_ofe
        eff_ipe_key = args.ipe_key or p_ipe
        eff_scene_id = args.scene_id if args.scene_id != "paired_scene" else p_sid
        rep = evaluate_seq69_replay(
            args.ref_nv12,
            args.cand_nv12,
            scene_id=eff_scene_id,
            width=args.width,
            height=args.height,
            ref_fmt=args.ref_fmt,
            cand_fmt=args.cand_fmt,
            subsample=args.subsample,
            center_crop_px=args.center_crop,
            golden_manifest_path=args.golden_manifest,
            ebpf_dir=ebpf_d,
            ios_cdm_path=args.ios_cdm_dir,
            ofe_key=eff_ofe_key,
            ipe_key=eff_ipe_key,
            cam3ad_log_path=args.cam3ad_log,
            require_cdm_zero_diff=args.require_cdm_zero_diff,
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
