#!/usr/bin/env python3
"""Automated Multi-Scene Camera IQ Evaluation Suite & Blind-Audit Crop Generator.

Pure-Python + NumPy + Pillow (zero mandatory OpenCV/SciPy dependency).
Supports PNG/JPEG/TIFF/WebP directly and HEIC/HEIF via pillow_heif, ffmpeg,
heif-convert, or macOS sips.

Computes objective parity telemetry against a same-scene reference photo:
  - Luminance histogram (meanY, RGB means, p1/p5/p25/p50/p75/p95/p99, DR stops)
  - Exposure delta (dEV linear-mean, dEV linear-median, dEV gamma-mean)
  - Shadow & midtone color cast (BT.601 Cb/Cr, shadow dCb/dCr, chroma cast norm)
  - Center & corner sharpness (ISO 12233-style slanted-edge MTF50 cy/px + Tenengrad)
  - Flat-patch luma & chroma noise (detrended MAD sigma_Y, sigma_Cb, sigma_Cr, dark sigma_Y)
  - Highlight clipping % (Y>=253, any-channel>=254, all-channel>=254) & shadow crush % (Y<=5)
  - Ghosting / alignment residual (single-frame bimodal LSF double-edge ratio +
    reference-paired FFT phase-correlation registration & local edge-NCC outlier %)
  - Heuristic 0..10 parity score across 6 objective axes (complements blind human review)

Also generates anonymized blind-audit packages (--blind-out) with shared-ROI 1:1
crops (center, detail/text, shadow, highlight, corner), EXIF-stripped full PNGs,
a sealed key JSON outside the blind dir, and a side-by-side contact sheet grid.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import html
import io
import json
import math
import os
import pathlib
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

if os.environ.get("EVAL_IQ_STDLIB_ONLY") == "1":
    np = None  # type: ignore[assignment]
    ExifTags = Image = ImageDraw = ImageFont = ImageOps = None  # type: ignore[assignment]
else:
    try:
        import numpy as np
    except ImportError:  # pragma: no cover - stdlib-only dashboard hosts (e.g. Linux CI without numpy)
        np = None  # type: ignore[assignment]

    try:
        from PIL import ExifTags, Image, ImageDraw, ImageFont, ImageOps
    except ImportError:  # pragma: no cover - stdlib-only dashboard hosts
        ExifTags = Image = ImageDraw = ImageFont = ImageOps = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Color & Transfer Helpers (BT.601 Full-Range matching iOS / CamX / ZTE NV12)
# ---------------------------------------------------------------------------

def srgb_to_linear(x: np.ndarray) -> np.ndarray:
    """Exact IEC 61966-2-1 sRGB EOTF for float array in [0, 1]."""
    x = np.clip(x, 0.0, 1.0)
    return np.where(x <= 0.04045, x / 12.92, np.power((x + 0.055) / 1.055, 2.4))


def rgb_to_ycbcr_bt601(rgb: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Convert uint8/float RGB [0..255] to BT.601 full-range Y, Cb, Cr [0..255]."""
    f = rgb.astype(np.float32, copy=False)
    r, g, b = f[..., 0], f[..., 1], f[..., 2]
    y = 0.299 * r + 0.587 * g + 0.114 * b
    cb = -0.168736 * r - 0.331264 * g + 0.5 * b + 128.0
    cr = 0.5 * r - 0.418688 * g - 0.081312 * b + 128.0
    return y, cb, cr


# ---------------------------------------------------------------------------
# Multi-Format Image Loader (PNG/JPEG/HEIC) + EXIF Extractor
# ---------------------------------------------------------------------------

def _extract_exif_from_obj(raw: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if not raw:
        return out
    try:
        inv = {k: v for k, v in ExifTags.TAGS.items()}
        wanted = {
            "Make", "Model", "Software", "Orientation",
            "LensMake", "LensModel",
            "DateTimeOriginal", "DateTime",
            "ExposureTime", "FNumber", "ISOSpeedRatings", "PhotographicSensitivity",
            "FocalLength", "FocalLengthIn35mmFilm", "ExposureBiasValue",
            "ColorSpace", "WhiteBalance", "PixelXDimension", "PixelYDimension",
        }
        # Merge base IFD + Exif sub-IFD (0x8769)
        items = dict(raw.items())
        try:
            sub = raw.get_ifd(0x8769)
            if sub:
                items.update(sub.items())
        except Exception:
            pass
        for tag_id, val in items.items():
            name = inv.get(tag_id, str(tag_id))
            if name not in wanted:
                continue
            if hasattr(val, "numerator") and hasattr(val, "denominator"):
                val = float(val) if val.denominator else 0.0
            elif isinstance(val, bytes):
                val = val.decode("utf-8", "replace").strip("\x00")
            elif isinstance(val, (tuple, list)):
                val = [float(v) if hasattr(v, "numerator") else v for v in val]
            out[name] = val
    except Exception:
        pass
    return out


def _extract_exif(im: Image.Image) -> Dict[str, Any]:
    try:
        return _extract_exif_from_obj(im.getexif())
    except Exception:
        return {}


def _parse_icc_profile_name(icc_bytes: Optional[bytes]) -> Dict[str, Any]:
    """Parse ICC v2/v4 `desc` / `mluc` description tag in pure Python (detects Display P3 / sRGB)."""
    if not icc_bytes or len(icc_bytes) < 132 or icc_bytes[36:40] != b"acsp":
        return {"present": False, "name": None, "is_display_p3": False, "size_bytes": 0}
    desc_text = ""
    try:
        tag_count = int.from_bytes(icc_bytes[128:132], "big")
        for i in range(min(tag_count, 256)):
            pos = 132 + i * 12
            if pos + 12 > len(icc_bytes):
                break
            sig = icc_bytes[pos : pos + 4]
            if sig != b"desc":
                continue
            off = int.from_bytes(icc_bytes[pos + 4 : pos + 8], "big")
            sz = int.from_bytes(icc_bytes[pos + 8 : pos + 12], "big")
            if off + 12 > len(icc_bytes):
                break
            blob = icc_bytes[off : min(len(icc_bytes), off + sz)]
            if blob[:4] == b"desc" and len(blob) >= 12:
                slen = int.from_bytes(blob[8:12], "big")
                desc_text = blob[12 : 12 + slen].decode("ascii", "replace").strip("\x00 ").strip()
            elif blob[:4] == b"mluc" and len(blob) >= 28:
                rcnt = int.from_bytes(blob[8:12], "big")
                if rcnt >= 1:
                    rlen = int.from_bytes(blob[20:24], "big")
                    roff = int.from_bytes(blob[24:28], "big")
                    if roff + rlen <= len(blob):
                        desc_text = blob[roff : roff + rlen].decode("utf-16-be", "replace").strip("\x00 ").strip()
            break
    except Exception:
        pass
    low = desc_text.lower()
    is_p3 = ("display p3" in low) or ("dci-p3" in low) or (low == "p3") or ("p3 d65" in low)
    return {
        "present": True,
        "name": desc_text or "Embedded ICC",
        "is_display_p3": is_p3,
        "size_bytes": len(icc_bytes),
    }


def _parse_tiff_exif_stdlib(tiff_bytes: bytes) -> Dict[str, Any]:
    """Pure-Python minimal TIFF/EXIF IFD0 + ExifIFD parser (zero Pillow dependency for headless HEIC audits)."""
    if len(tiff_bytes) < 8:
        return {}
    hdr = tiff_bytes[:2]
    if hdr == b"II":
        bo = "<"
    elif hdr == b"MM":
        bo = ">"
    else:
        return {}
    magic = struct.unpack(bo + "H", tiff_bytes[2:4])[0]
    if magic != 42:
        return {}
    ifd0_off = struct.unpack(bo + "I", tiff_bytes[4:8])[0]

    tag_names = {
        0x010F: "Make",
        0x0110: "Model",
        0x0112: "Orientation",
        0x0132: "DateTime",
        0x829A: "ExposureTime",
        0x829D: "FNumber",
        0x8827: "ISOSpeedRatings",
        0x9003: "DateTimeOriginal",
        0x920A: "FocalLength",
        0xA001: "ColorSpace",
        0xA405: "FocalLengthIn35mmFilm",
        0xA434: "LensModel",
    }
    type_sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
    out: Dict[str, Any] = {}

    def _read_ifd(off: int) -> Optional[int]:
        exif_sub_off: Optional[int] = None
        if off <= 0 or off + 2 > len(tiff_bytes):
            return None
        cnt = struct.unpack(bo + "H", tiff_bytes[off : off + 2])[0]
        pos = off + 2
        for _ in range(min(cnt, 256)):
            if pos + 12 > len(tiff_bytes):
                break
            tag, ftype, count, val_raw = struct.unpack(bo + "HHII", tiff_bytes[pos : pos + 12])
            val_field = tiff_bytes[pos + 8 : pos + 12]
            pos += 12
            if tag == 0x8769:
                exif_sub_off = val_raw
                continue
            name = tag_names.get(tag)
            if not name or ftype not in type_sizes or count == 0 or count > 4096:
                continue
            nbytes = type_sizes[ftype] * count
            if nbytes <= 4:
                raw_slice = val_field[:nbytes]
            else:
                if val_raw + nbytes > len(tiff_bytes):
                    continue
                raw_slice = tiff_bytes[val_raw : val_raw + nbytes]
            if ftype == 2:
                txt = raw_slice.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
                if txt:
                    out[name] = txt
            elif ftype == 3 and len(raw_slice) >= 2:
                out[name] = struct.unpack(bo + "H", raw_slice[:2])[0]
            elif ftype == 4 and len(raw_slice) >= 4:
                out[name] = struct.unpack(bo + "I", raw_slice[:4])[0]
            elif ftype == 5 and len(raw_slice) >= 8:
                num, den = struct.unpack(bo + "II", raw_slice[:8])
                if den != 0:
                    out[name] = round(float(num) / float(den), 6)
            elif ftype == 10 and len(raw_slice) >= 8:
                num, den = struct.unpack(bo + "ii", raw_slice[:8])
                if den != 0:
                    out[name] = round(float(num) / float(den), 6)
        return exif_sub_off

    sub = _read_ifd(ifd0_off)
    if sub is not None:
        _read_ifd(sub)
    return out


def _extract_heic_bmff_metadata(path: pathlib.Path) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Pure-Python ISO-BMFF EXIF + `colr` (ICC/nclx Display P3) extractor for HEIC/HEIF."""
    data = path.read_bytes()
    exif_dict: Dict[str, Any] = {}
    color_info: Dict[str, Any] = {"present": False, "name": None, "is_display_p3": False, "size_bytes": 0, "source": None}

    # 1. Locate Exif\x00\x00 followed by TIFF header (II*\x00 or MM\x00*)
    idx = 0
    while True:
        hit = data.find(b"Exif\x00\x00", idx)
        if hit < 0:
            break
        if hit + 10 <= len(data) and data[hit + 6 : hit + 10] in (b"II*\x00", b"MM\x00*"):
            chunk = data[hit : min(len(data), hit + 131072)]
            if Image is not None:
                try:
                    ex = Image.Exif()
                    ex.load(chunk)
                    parsed = _extract_exif_from_obj(ex)
                    if parsed:
                        exif_dict = parsed
                        break
                except Exception:
                    pass
            parsed_std = _parse_tiff_exif_stdlib(chunk[6:])
            if parsed_std:
                exif_dict = parsed_std
                break
        idx = hit + 6

    # 2. Scan ISO-BMFF `colr` boxes (prof / rICC / nclx)
    cidx = 4
    while True:
        hit = data.find(b"colr", cidx)
        if hit < 4 or hit + 8 > len(data):
            break
        box_sz = int.from_bytes(data[hit - 4 : hit], "big")
        ctype = data[hit + 4 : hit + 8]
        if 12 <= box_sz <= 65536 and hit - 4 + box_sz <= len(data):
            payload = data[hit + 8 : hit - 4 + box_sz]
            if ctype in (b"prof", b"rICC"):
                ic = _parse_icc_profile_name(payload)
                if ic["present"]:
                    color_info = dict(ic)
                    color_info["source"] = f"heic:{ctype.decode('ascii')}"
                    break
            elif ctype == b"nclx" and len(payload) >= 6 and not color_info["present"]:
                prim = int.from_bytes(payload[0:2], "big")
                trc = int.from_bytes(payload[2:4], "big")
                mat = int.from_bytes(payload[4:6], "big")
                prim_map = {1: "sRGB/BT.709 (nclx)", 9: "BT.2020 (nclx)", 12: "Display P3 (nclx)"}
                color_info = {
                    "present": True,
                    "name": prim_map.get(prim, f"nclx(p={prim},t={trc},m={mat})"),
                    "is_display_p3": (prim == 12),
                    "size_bytes": 0,
                    "source": "heic:nclx",
                }
        cidx = hit + 4

    return exif_dict, color_info


def _decode_heic_via_cli(src: pathlib.Path, dst_png: pathlib.Path) -> bool:
    """Try ffmpeg, heif-convert, or macOS sips to convert HEIC/HEIF -> PNG."""
    candidates = [
        (["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-i", str(src), "-frames:v", "1", str(dst_png)], "ffmpeg"),
        (["heif-convert", "-q", "100", str(src), str(dst_png)], "heif-convert"),
        (["sips", "-s", "format", "png", str(src), "--out", str(dst_png)], "sips"),
    ]
    for cmd, exe in candidates:
        if shutil.which(exe) is None:
            continue
        r = subprocess.run(cmd, capture_output=True)
        if r.returncode == 0 and dst_png.exists() and dst_png.stat().st_size > 0:
            return True
    return False


def load_image_rgb(path: pathlib.Path) -> Tuple[np.ndarray, Dict[str, Any]]:
    """Load image (PNG/JPG/HEIC/TIFF) as upright uint8 RGB (H, W, 3) + EXIF dict (preserving HEIC BMFF EXIF/P3)."""
    if np is None or Image is None:
        raise RuntimeError(f"Cannot decode pixels for '{path}': numpy and Pillow are required")
    suffix = path.suffix.lower()
    if suffix in (".heic", ".heif"):
        bmff_exif, bmff_color = _extract_heic_bmff_metadata(path)
        try:
            import pillow_heif  # type: ignore
            pillow_heif.register_heif_opener()
            with Image.open(path) as im:
                exif = _extract_exif(im)
                for k, v in bmff_exif.items():
                    exif.setdefault(k, v)
                if bmff_color.get("present"):
                    exif.setdefault("ColorProfile", bmff_color.get("name"))
                    exif.setdefault("IsDisplayP3", bool(bmff_color.get("is_display_p3")))
                im = ImageOps.exif_transpose(im).convert("RGB")
                return np.asarray(im, dtype=np.uint8), exif
        except ImportError:
            pass
        with tempfile.TemporaryDirectory(prefix="cam_eval_heic_") as td:
            tmp_png = pathlib.Path(td) / "decoded.png"
            if not _decode_heic_via_cli(path, tmp_png):
                raise RuntimeError(
                    f"Cannot decode HEIC '{path}': install pillow-heif, ffmpeg, heif-convert, or sips"
                )
            with Image.open(tmp_png) as im:
                exif = _extract_exif(im)
                # CLI decoders (ffmpeg/heif-convert) frequently strip EXIF & ICC from PNG; backfill from BMFF.
                for k, v in bmff_exif.items():
                    exif.setdefault(k, v)
                if bmff_color.get("present"):
                    exif.setdefault("ColorProfile", bmff_color.get("name"))
                    exif.setdefault("IsDisplayP3", bool(bmff_color.get("is_display_p3")))
                im = ImageOps.exif_transpose(im).convert("RGB")
                return np.asarray(im, dtype=np.uint8), exif

    with Image.open(path) as im:
        exif = _extract_exif(im)
        im = ImageOps.exif_transpose(im).convert("RGB")
        return np.asarray(im, dtype=np.uint8), exif


# ---------------------------------------------------------------------------
# Slanted-Edge MTF50 (cy/px) + Edge Double-Peak Ghost Detector
# ---------------------------------------------------------------------------

def _sobel_gradients(y: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Fast pure-NumPy 3x3 Sobel gx, gy and magnitude."""
    p = np.pad(y, 1, mode="edge")
    gx = (
        -p[:-2, :-2] + p[:-2, 2:]
        - 2.0 * p[1:-1, :-2] + 2.0 * p[1:-1, 2:]
        - p[2:, :-2] + p[2:, 2:]
    ) * 0.125
    gy = (
        -p[:-2, :-2] - 2.0 * p[:-2, 1:-1] - p[:-2, 2:]
        + p[2:, :-2] + 2.0 * p[2:, 1:-1] + p[2:, 2:]
    ) * 0.125
    mag = np.hypot(gx, gy)
    return gx, gy, mag


def _laplacian_var(y: np.ndarray) -> float:
    p = np.pad(y, 1, mode="edge")
    lap = p[:-2, 1:-1] + p[2:, 1:-1] + p[1:-1, :-2] + p[1:-1, 2:] - 4.0 * p[1:-1, 1:-1]
    return float(np.var(lap))


def _measure_roi_sharpness_and_ghost(
    y_roi: np.ndarray,
    max_edges: int = 120,
    half_len: int = 8,
    supersample: int = 4,
) -> Dict[str, float]:
    """Estimate ISO-12233-inspired edge MTF50 (cy/px), Tenengrad, and double-edge ratio.

    Samples 1D profiles normal to the strongest, cleanest local edges in the ROI,
    aligns sub-pixel edge centroids onto a supersampled ESF grid, differentiates
    into a Hamming-windowed LSF, and evaluates FFT MTF50 (cycles/pixel).
    Also detects bimodal LSF side-lobes (2..7 px off-center) indicative of
    multi-frame misalignment ghosting or heavy ringing.
    """
    h, w = y_roi.shape
    if h < 2 * half_len + 6 or w < 2 * half_len + 6:
        return {
            "mtf50_cy_px": 0.0,
            "tenengrad": 0.0,
            "laplacian_var": 0.0,
            "double_edge_ratio": 0.0,
            "edges_used": 0.0,
        }

    gx, gy, mag = _sobel_gradients(y_roi)
    tenengrad = float(np.mean(mag * mag))
    lap_v = _laplacian_var(y_roi)

    # Interior mask excluding profile border
    margin = half_len + 2
    inner = mag[margin : h - margin, margin : w - margin]
    if inner.size == 0:
        return {
            "mtf50_cy_px": 0.0,
            "tenengrad": tenengrad,
            "laplacian_var": lap_v,
            "double_edge_ratio": 0.0,
            "edges_used": 0.0,
        }

    # Non-maximum suppression on a 4x4 stride to avoid sampling adjacent pixels on same edge
    thresh = max(float(np.percentile(inner, 96.0)), 6.0)
    cand_y, cand_x = np.where(inner >= thresh)
    if cand_y.size == 0:
        return {
            "mtf50_cy_px": 0.0,
            "tenengrad": tenengrad,
            "laplacian_var": lap_v,
            "double_edge_ratio": 0.0,
            "edges_used": 0.0,
        }

    # Sort strongest first and spatially thin (min 6 px separation)
    strengths = inner[cand_y, cand_x]
    order = np.argsort(strengths)[::-1]
    selected: List[Tuple[int, int]] = []
    grid_used = set()
    for idx in order[: max_edges * 12]:
        cy = int(cand_y[idx]) + margin
        cx = int(cand_x[idx]) + margin
        cell = (cy // 6, cx // 6)
        if cell in grid_used:
            continue
        grid_used.add(cell)
        selected.append((cy, cx))
        if len(selected) >= max_edges:
            break

    # Supersampled 1D sampling along local gradient normal
    n_bins = (2 * half_len) * supersample
    t_steps = np.linspace(-half_len, half_len, n_bins, endpoint=False, dtype=np.float32) + (0.5 / supersample)

    mtf50_vals: List[float] = []
    double_ratios: List[float] = []

    win = np.hamming(n_bins - 1).astype(np.float64)
    freqs = np.fft.rfftfreq(n_bins - 1, d=1.0 / supersample)  # cycles / pixel

    for cy, cx in selected:
        g_mag = float(mag[cy, cx])
        if g_mag < 1e-3:
            continue
        nx = float(gx[cy, cx]) / g_mag
        ny = float(gy[cy, cx]) / g_mag

        # Bilinear sample along normal
        xs = cx + t_steps * nx
        ys = cy + t_steps * ny
        x0 = np.floor(xs).astype(np.int32)
        y0 = np.floor(ys).astype(np.int32)
        fx = xs - x0
        fy = ys - y0
        prof = (
            (1.0 - fx) * (1.0 - fy) * y_roi[y0, x0]
            + fx * (1.0 - fy) * y_roi[y0, x0 + 1]
            + (1.0 - fx) * fy * y_roi[y0 + 1, x0]
            + fx * fy * y_roi[y0 + 1, x0 + 1]
        )

        # Ensure rising edge orientation (positive contrast)
        lo = float(np.mean(prof[: supersample * 2]))
        hi = float(np.mean(prof[-supersample * 2 :]))
        contrast = hi - lo
        if abs(contrast) < 12.0:
            continue
        if contrast < 0.0:
            prof = prof[::-1]
            contrast = -contrast

        # Normalize ESF to [0, 1] and differentiate -> LSF
        esf = (prof - float(np.mean(prof[: supersample * 2]))) / max(contrast, 1e-3)
        lsf = np.diff(esf)

        # Reject noisy / non-monotonic patches where peak isn't near center
        peak_idx = int(np.argmax(lsf))
        center_idx = len(lsf) // 2
        if abs(peak_idx - center_idx) > 2 * supersample:
            continue
        peak_val = float(lsf[peak_idx])
        if peak_val <= 1e-4:
            continue

        # Re-center LSF around peak for clean Hamming windowing
        shift = center_idx - peak_idx
        lsf_c = np.roll(lsf, shift)
        if shift > 0:
            lsf_c[:shift] = 0.0
        elif shift < 0:
            lsf_c[shift:] = 0.0

        # Monotonic staircase ghosting check: secondary same-sign lobe at 1.75..6.5 px
        # ONLY counted when there is NO deep opposing-polarity edge between primary & secondary
        # peaks (separates genuine multi-frame misalignment double-steps from dense adjacent text!)
        inner_excl = int(1.75 * supersample)
        outer_lim = min(int(6.5 * supersample), center_idx - 1)
        if outer_lim > inner_excl:
            sec_best = 0.0
            # Right side (center_idx + inner_excl .. center_idx + outer_lim)
            r_seg = lsf_c[center_idx + inner_excl : center_idx + outer_lim]
            if r_seg.size:
                r_rel = int(np.argmax(r_seg))
                r_val = float(r_seg[r_rel])
                if r_val > 0.0:
                    between = lsf_c[center_idx + 1 : center_idx + inner_excl + r_rel]
                    if between.size == 0 or float(np.min(between)) > -0.20 * peak_val:
                        sec_best = max(sec_best, r_val / peak_val)
            # Left side (center_idx - outer_lim .. center_idx - inner_excl)
            l_seg = lsf_c[center_idx - outer_lim : center_idx - inner_excl]
            if l_seg.size:
                l_rel = int(np.argmax(l_seg))
                l_val = float(l_seg[l_rel])
                if l_val > 0.0:
                    l_pos = center_idx - outer_lim + l_rel
                    between = lsf_c[l_pos + 1 : center_idx]
                    if between.size == 0 or float(np.min(between)) > -0.20 * peak_val:
                        sec_best = max(sec_best, l_val / peak_val)
            double_ratios.append(max(0.0, sec_best))

        # Windowed FFT -> MTF
        lsf_w = lsf_c * win
        spec = np.abs(np.fft.rfft(lsf_w))
        dc = float(spec[0])
        if dc <= 1e-6:
            continue
        mtf = spec / dc

        # Find first crossing below 0.5 up to Nyquist (0.5 cy/px)
        nyq_mask = freqs <= 0.5
        f_nyq = freqs[nyq_mask]
        m_nyq = mtf[nyq_mask]
        below = np.where(m_nyq <= 0.5)[0]
        if below.size == 0:
            mtf50 = 0.5
        else:
            k = int(below[0])
            if k == 0:
                mtf50 = 0.0
            else:
                m0, m1 = float(m_nyq[k - 1]), float(m_nyq[k])
                f0, f1 = float(f_nyq[k - 1]), float(f_nyq[k])
                frac = (m0 - 0.5) / max(m0 - m1, 1e-6)
                mtf50 = f0 + np.clip(frac, 0.0, 1.0) * (f1 - f0)
        if 0.02 <= mtf50 <= 0.5:
            mtf50_vals.append(float(mtf50))

    if not mtf50_vals:
        return {
            "mtf50_cy_px": 0.0,
            "tenengrad": tenengrad,
            "laplacian_var": lap_v,
            "double_edge_ratio": 0.0,
            "edges_used": 0.0,
        }

    # Upper-quartile median (75th pct) tracks in-focus edges rather than DoF-blurred background
    return {
        "mtf50_cy_px": float(np.percentile(mtf50_vals, 75.0)),
        "tenengrad": tenengrad,
        "laplacian_var": lap_v,
        "double_edge_ratio": float(np.median(double_ratios)) if double_ratios else 0.0,
        "edges_used": float(len(mtf50_vals)),
    }


# ---------------------------------------------------------------------------
# Flat-Patch Detrended Luma & Chroma Noise Estimator
# ---------------------------------------------------------------------------

def _measure_flat_patch_noise(
    y: np.ndarray,
    cb: np.ndarray,
    cr: np.ndarray,
    block: int = 16,
) -> Dict[str, float]:
    """Select flattest 15% non-clipped blocks, detrend linear lighting slope, measure MAD sigma."""
    h, w = y.shape
    nh = h // block
    nw = w // block
    if nh < 2 or nw < 2:
        return {"sigma_y": 0.0, "sigma_cb": 0.0, "sigma_cr": 0.0, "sigma_y_dark": 0.0}

    y_blk = y[: nh * block, : nw * block].reshape(nh, block, nw, block).transpose(0, 2, 1, 3)
    cb_blk = cb[: nh * block, : nw * block].reshape(nh, block, nw, block).transpose(0, 2, 1, 3)
    cr_blk = cr[: nh * block, : nw * block].reshape(nh, block, nw, block).transpose(0, 2, 1, 3)

    means = y_blk.mean(axis=(2, 3))
    bmin = y_blk.min(axis=(2, 3))
    bmax = y_blk.max(axis=(2, 3))
    # Local high-frequency gradient energy (first differences) to rank flatness
    dx = np.diff(y_blk, axis=3)
    dy = np.diff(y_blk, axis=2)
    grad_energy = 0.5 * (np.mean(dx * dx, axis=(2, 3)) + np.mean(dy * dy, axis=(2, 3)))

    # Exclude crushed near-black / quantized-floor blocks (mean < 20 or clipped pixels)
    # so underexposed photos do not report artificially zero sigma_y from flat black crush.
    valid = (means >= 20.0) & (means <= 240.0) & (bmin >= 2.0) & (bmax <= 253.0)
    if int(np.sum(valid)) < 8:
        valid = (means >= 8.0) & (means <= 245.0)
    if not np.any(valid):
        valid = np.ones_like(means, dtype=bool)

    # Precompute orthonormal 2D plane basis for fast linear detrending inside each block
    u = np.linspace(-1.0, 1.0, block, dtype=np.float32)
    uu, vv = np.meshgrid(u, u)
    uu_n = uu / math.sqrt(float(np.sum(uu * uu)))
    vv_n = vv / math.sqrt(float(np.sum(vv * vv)))

    def detrend_mad(blocks: np.ndarray) -> float:
        if blocks.shape[0] == 0:
            return 0.0
        b0 = blocks - blocks.mean(axis=(1, 2), keepdims=True)
        cx = np.sum(b0 * uu_n[None, :, :], axis=(1, 2), keepdims=True)
        cy = np.sum(b0 * vv_n[None, :, :], axis=(1, 2), keepdims=True)
        resid = b0 - cx * uu_n[None, :, :] - cy * vv_n[None, :, :]
        # Per-block robust MAD -> median across selected flat blocks
        med = np.median(resid, axis=(1, 2), keepdims=True)
        mads = 1.4826 * np.median(np.abs(resid - med), axis=(1, 2))
        return float(np.median(mads))

    # Global flattest 15% of valid blocks
    v_ge = grad_energy[valid]
    k_sel = max(4, int(math.ceil(0.15 * v_ge.size)))
    flat_thresh = float(np.partition(v_ge, min(k_sel - 1, v_ge.size - 1))[min(k_sel - 1, v_ge.size - 1)])
    sel = valid & (grad_energy <= flat_thresh)

    sig_y = detrend_mad(y_blk[sel])
    sig_cb = detrend_mad(cb_blk[sel])
    sig_cr = detrend_mad(cr_blk[sel])

    # Dark shadow band (10 <= meanY <= 65, uncrushed) flattest 25%
    dark_valid = (means >= 10.0) & (means <= 65.0) & (bmin >= 2.0)
    if int(np.sum(dark_valid)) < 4:
        dark_valid = (means >= 8.0) & (means <= 65.0)
    if np.sum(dark_valid) >= 4:
        d_ge = grad_energy[dark_valid]
        kd = max(3, int(math.ceil(0.25 * d_ge.size)))
        d_thresh = float(np.partition(d_ge, min(kd - 1, d_ge.size - 1))[min(kd - 1, d_ge.size - 1)])
        sig_y_dark = detrend_mad(y_blk[dark_valid & (grad_energy <= d_thresh)])
    else:
        sig_y_dark = sig_y

    return {
        "sigma_y": sig_y,
        "sigma_cb": sig_cb,
        "sigma_cr": sig_cr,
        "sigma_y_dark": sig_y_dark,
    }


# ---------------------------------------------------------------------------
# Reference-Paired Registration & Ghosting / Alignment Residual
# ---------------------------------------------------------------------------

def _phase_correlate_shift(ref_y: np.ndarray, cand_y: np.ndarray) -> Tuple[float, float, float]:
    """2D FFT phase correlation shift (dy, dx) + peak response in [0, 1]."""
    h, w = ref_y.shape
    wy = np.hanning(h).astype(np.float32)[:, None]
    wx = np.hanning(w).astype(np.float32)[None, :]
    win = wy * wx
    a = (ref_y - float(np.mean(ref_y))) * win
    b = (cand_y - float(np.mean(cand_y))) * win
    fa = np.fft.rfft2(a)
    fb = np.fft.rfft2(b)
    cross = fa * np.conj(fb)
    denom = np.abs(cross) + 1e-8
    corr = np.fft.irfft2(cross / denom, s=(h, w))
    idx = int(np.argmax(corr))
    py, px = divmod(idx, w)
    peak = float(corr[py, px])
    dy = float(py if py <= h // 2 else py - h)
    dx = float(px if px <= w // 2 else px - w)
    return dy, dx, peak


def _measure_ref_alignment(ref_rgb: np.ndarray, cand_rgb: np.ndarray) -> Dict[str, float]:
    """Register candidate onto reference via global FFT phase correlation and score local edge NCC."""
    # Downsample both to common working grid (max 640 px wide) for fast scale-invariant registration
    rh, rw = ref_rgb.shape[:2]
    work_w = min(640, rw, cand_rgb.shape[1])
    work_h = max(64, int(round(work_w * (rh / float(rw)))))

    def to_gray_work(arr: np.ndarray) -> np.ndarray:
        im = Image.fromarray(arr).resize((work_w, work_h), Image.Resampling.BILINEAR)
        y, _, _ = rgb_to_ycbcr_bt601(np.asarray(im, dtype=np.uint8))
        return y

    ry = to_gray_work(ref_rgb)
    cy = to_gray_work(cand_rgb)

    _, _, rmag = _sobel_gradients(ry)
    _, _, cmag = _sobel_gradients(cy)

    dy, dx, peak = _phase_correlate_shift(rmag, cmag)
    idy, idx = int(round(dy)), int(round(dx))

    # Clamp shift to <= 15% of frame (larger shifts indicate different scene framing)
    max_dy = int(0.15 * work_h)
    max_dx = int(0.15 * work_w)
    if abs(idy) > max_dy or abs(idx) > max_dx:
        idy, idx = 0, 0

    # Overlap region after shifting candidate by (idy, idx)
    y0_r = max(0, idy)
    y1_r = min(work_h, work_h + idy)
    x0_r = max(0, idx)
    x1_r = min(work_w, work_w + idx)
    y0_c = y0_r - idy
    y1_c = y1_r - idy
    x0_c = x0_r - idx
    x1_c = x1_r - idx

    rm = rmag[y0_r:y1_r, x0_r:x1_r]
    cm = cmag[y0_c:y1_c, x0_c:x1_c]

    # Tile-wise normalized cross-correlation on high-edge tiles (ghosting / local shift detector)
    tile = 32
    th = rm.shape[0] // tile
    tw = rm.shape[1] // tile
    nccs: List[float] = []
    if th >= 2 and tw >= 2:
        edge_thresh = max(float(np.percentile(rm, 60.0)), 2.0)
        for ty in range(th):
            for tx in range(tw):
                rt = rm[ty * tile : (ty + 1) * tile, tx * tile : (tx + 1) * tile]
                ct = cm[ty * tile : (ty + 1) * tile, tx * tile : (tx + 1) * tile]
                if float(np.mean(rt)) < edge_thresh:
                    continue
                rt0 = rt - float(np.mean(rt))
                ct0 = ct - float(np.mean(ct))
                den = math.sqrt(float(np.sum(rt0 * rt0) * np.sum(ct0 * ct0)))
                if den > 1e-5:
                    nccs.append(float(np.sum(rt0 * ct0) / den))

    mean_ncc = float(np.mean(nccs)) if nccs else 0.0
    p10_ncc = float(np.percentile(nccs, 10.0)) if nccs else 0.0
    outlier_pct = float(100.0 * np.mean([v < 0.55 for v in nccs])) if nccs else 0.0

    # Convert shift back to reference full-res pixels
    scale = rw / float(work_w)
    return {
        "align_shift_x_px": round(dx * scale, 2),
        "align_shift_y_px": round(dy * scale, 2),
        "align_phase_peak": round(peak, 4),
        "align_edge_ncc_mean": round(mean_ncc, 4),
        "align_edge_ncc_p10": round(p10_ncc, 4),
        "ghost_tile_outlier_pct": round(outlier_pct, 2),
    }


# ---------------------------------------------------------------------------
# Wave 40 Stock-Parity Objective Hard Metrics (SSIM, CIEDE2000, White-Text ROI)
# ---------------------------------------------------------------------------

PARITY5_SCHEMA = "nx789j.cam.parity5.v1"
CAM3AD_M3_RESP_F_USED_STOCK_SO = 0x08
CAM3AD_M3_RESP_F_USED_STOCK_OCL = 0x10
CAM3AD_M3_RESP_F_USED_M4_ICP = 0x20
CAM3AD_M3_RESP_F_ZERO_SVM_LEAK = 0x40
JETSAM_PEAK_CEILING_MB = 368.0
JETSAM_PEAK_CEILING_KB = int(JETSAM_PEAK_CEILING_MB * 1024)

STOCK_EXP_DELAY_BY_SENSOR: Dict[str, int] = {
    "ov50e40": 2,
    "ov50e40_1x": 2,
    "ov50e40_2x": 2,
    "1x": 2,
    "2x": 2,
    "isz": 2,
    "main": 2,
    "0": 2,
    "ov50d40": 2,
    "ov50d40_0p5x": 2,
    "0.5x": 2,
    "uw": 2,
    "ultrawide": 2,
    "1": 2,
    "ov16a1q": 2,
    "ov16a1q_udc": 2,
    "udc": 2,
    "front": 2,
    "2": 2,
    "ov02f10": 1,
    "ov02f10_macro": 1,
    "macro": 1,
    "3": 1,
}


def expected_exp_delay_for_sensor(sensor: Any) -> Optional[int]:
    """Return Stock NX789J sensormodule exposure shadow delay (N+2=2 for OV50E40/OV50D40/OV16A1Q, N+1=1 for OV02F10)."""
    if sensor is None:
        return None
    key = str(sensor).strip().lower()
    if key in STOCK_EXP_DELAY_BY_SENSOR:
        return STOCK_EXP_DELAY_BY_SENSOR[key]
    for tok, delay in (
        ("ov50e40", 2), ("ov50d40", 2), ("ov16a1q", 2), ("ov02f10", 1),
        ("isz", 2), ("udc", 2), ("macro", 1),
    ):
        if tok in key:
            return delay
    return None


def _is_main_rear_sensor(sensor: Any) -> bool:
    if sensor is None:
        return True
    key = str(sensor).strip().lower()
    return key in ("0", "1x", "2x", "isz", "main", "wide", "ov50e40", "ov50e40_1x", "ov50e40_2x") or "ov50e40" in key


def _extract_registered_overlap(
    ref_rgb: Any,
    cand_rgb: Any,
    shift_y: int = 0,
    shift_x: int = 0,
) -> Tuple[Any, Any]:
    """Return same-shape overlapping region between ref_rgb and cand_rgb after clamped integer shift."""
    if np is not None and isinstance(ref_rgb, np.ndarray) and isinstance(cand_rgb, np.ndarray):
        rh, rw = ref_rgb.shape[:2]
        ch, cw = cand_rgb.shape[:2]
        if (ch, cw) != (rh, rw):
            orig_rh, orig_rw = rh, rw
            ref_rgb, cand_rgb = _align_pair_for_hard_metrics(ref_rgb, cand_rgb)
            rh, rw = ref_rgb.shape[:2]
            if orig_rh > 0 and orig_rw > 0:
                shift_y = int(round(float(shift_y) * float(rh) / float(orig_rh)))
                shift_x = int(round(float(shift_x) * float(rw) / float(orig_rw)))
        max_dy = int(0.15 * rh)
        max_dx = int(0.15 * rw)
        dy = shift_y if abs(shift_y) <= max_dy else 0
        dx = shift_x if abs(shift_x) <= max_dx else 0
        y0_r = max(0, dy)
        y1_r = min(rh, rh + dy)
        x0_r = max(0, dx)
        x1_r = min(rw, rw + dx)
        y0_c = y0_r - dy
        y1_c = y1_r - dy
        x0_c = x0_r - dx
        x1_c = x1_r - dx
        if (y1_r - y0_r) < 4 or (x1_r - x0_r) < 4:
            return ref_rgb, cand_rgb
        return ref_rgb[y0_r:y1_r, x0_r:x1_r], cand_rgb[y0_c:y1_c, x0_c:x1_c]
    # Pure-Python nested sequence fallback
    rh = min(len(ref_rgb), len(cand_rgb))
    rw = min(len(ref_rgb[0]), len(cand_rgb[0])) if rh > 0 else 0
    return [row[:rw] for row in ref_rgb[:rh]], [row[:rw] for row in cand_rgb[:rh]]


def _align_pair_for_hard_metrics(ref_arr: Any, cand_arr: Any) -> Tuple[Any, Any]:
    """Align mismatched same-scene resolutions (e.g. 4096x3072 Stock vs 4032x3024 iOS) without top-left crop drift.

    O(1) zero-copy passthrough when shapes already match. When shapes differ, aspect-matches via centered crop
    if aspect ratio differs by >2%, then resizes the larger array down to the common (min_h, min_w) via BICUBIC.
    """
    if np is None or not isinstance(ref_arr, np.ndarray) or not isinstance(cand_arr, np.ndarray):
        return ref_arr, cand_arr
    rh, rw = ref_arr.shape[:2]
    ch, cw = cand_arr.shape[:2]
    if (rh, rw) == (ch, cw) or rh == 0 or rw == 0 or ch == 0 or cw == 0:
        return ref_arr, cand_arr

    a = ref_arr
    b = cand_arr
    r_ar = float(rw) / float(rh)
    c_ar = float(cw) / float(ch)
    if abs(r_ar - c_ar) / max(r_ar, c_ar) > 0.02:
        if r_ar > c_ar:
            new_rw = max(1, int(round(rh * c_ar)))
            x0 = max(0, (rw - new_rw) // 2)
            a = a[:, x0 : x0 + new_rw]
        else:
            new_cw = max(1, int(round(ch * r_ar)))
            x0 = max(0, (cw - new_cw) // 2)
            b = b[:, x0 : x0 + new_cw]
        rh, rw = a.shape[:2]
        ch, cw = b.shape[:2]

    th = min(rh, ch)
    tw = min(rw, cw)

    def _resize_to(arr: np.ndarray, h_dst: int, w_dst: int) -> np.ndarray:
        if arr.shape[0] == h_dst and arr.shape[1] == w_dst:
            return arr
        if Image is not None:
            if arr.ndim == 3 and arr.shape[2] == 3:
                im = Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8))
                return np.asarray(im.resize((w_dst, h_dst), Image.Resampling.BICUBIC), dtype=arr.dtype)
            if arr.ndim == 2:
                im = Image.fromarray(arr.astype(np.float32), mode="F")
                return np.asarray(im.resize((w_dst, h_dst), Image.Resampling.BICUBIC), dtype=arr.dtype)
        # Pure-NumPy fallback resampling
        ys = np.linspace(0, arr.shape[0] - 1, h_dst).round().astype(np.intp)
        xs = np.linspace(0, arr.shape[1] - 1, w_dst).round().astype(np.intp)
        return arr[np.ix_(ys, xs)] if arr.ndim == 2 else arr[ys[:, None], xs[None, :], :]

    return _resize_to(a, th, tw), _resize_to(b, th, tw)


def _gaussian_kernel_1d_py(size: int, sigma: float) -> List[float]:
    r = size // 2
    raw = [math.exp(-0.5 * ((i - r) / sigma) ** 2) for i in range(size)]
    s = sum(raw)
    return [v / s for v in raw]


def compute_ssim(
    ref_y: Any,
    cand_y: Any,
    win_size: int = 11,
    sigma: float = 1.5,
    max_dim: Optional[int] = 1024,
) -> float:
    """Exact Wang et al. (2004) luminance SSIM on [0, 255] (NumPy fast path + pure-Python stdlib fallback)."""
    c1 = (0.01 * 255.0) ** 2  # 6.5025
    c2 = (0.03 * 255.0) ** 2  # 58.5225

    if np is not None and isinstance(ref_y, np.ndarray) and isinstance(cand_y, np.ndarray):
        a = ref_y.astype(np.float64, copy=False)
        b = cand_y.astype(np.float64, copy=False)
        if a.ndim == 3:
            a, _, _ = rgb_to_ycbcr_bt601(a)
            a = a.astype(np.float64, copy=False)
        if b.ndim == 3:
            b, _, _ = rgb_to_ycbcr_bt601(b)
            b = b.astype(np.float64, copy=False)
        a, b = _align_pair_for_hard_metrics(a, b)
        mh, mw = a.shape[0], a.shape[1]
        if max_dim is not None and max(mh, mw) > max_dim:
            step = max(1, int(math.ceil(max(mh, mw) / float(max_dim))))
            a = a[::step, ::step]
            b = b[::step, ::step]
            mh, mw = a.shape
        if mh == 0 or mw == 0:
            return 0.0
        k = min(win_size, mh if (mh % 2 == 1) else max(1, mh - 1), mw if (mw % 2 == 1) else max(1, mw - 1))
        if k < 3:
            mx = float(np.mean(a))
            my = float(np.mean(b))
            vx = max(0.0, float(np.mean((a - mx) ** 2)))
            vy = max(0.0, float(np.mean((b - my) ** 2)))
            cxy = float(np.mean((a - mx) * (b - my)))
            return float(((2.0 * mx * my + c1) * (2.0 * cxy + c2)) / ((mx * mx + my * my + c1) * (vx + vy + c2)))

        w1d = _gaussian_kernel_1d_py(k, sigma)

        def _blur(img: np.ndarray) -> np.ndarray:
            oh = img.shape[0] - k + 1
            ow = img.shape[1] - k + 1
            tmp = np.zeros((img.shape[0], ow), dtype=np.float64)
            for i, wt in enumerate(w1d):
                tmp += wt * img[:, i : i + ow]
            out = np.zeros((oh, ow), dtype=np.float64)
            for i, wt in enumerate(w1d):
                out += wt * tmp[i : i + oh, :]
            return out

        mu_x = _blur(a)
        mu_y = _blur(b)
        mu_x2 = mu_x * mu_x
        mu_y2 = mu_y * mu_y
        mu_xy = mu_x * mu_y
        sig_x2 = np.maximum(0.0, _blur(a * a) - mu_x2)
        sig_y2 = np.maximum(0.0, _blur(b * b) - mu_y2)
        sig_xy = _blur(a * b) - mu_xy
        num = (2.0 * mu_xy + c1) * (2.0 * sig_xy + c2)
        den = (mu_x2 + mu_y2 + c1) * (sig_x2 + sig_y2 + c2)
        return float(np.mean(num / den))

    # Pure-Python stdlib fallback (identical separable Gaussian math for 2D/3D nested sequences)
    def _to_luma_2d(arr: Any) -> List[List[float]]:
        rows: List[List[float]] = []
        for row in arr:
            out_r: List[float] = []
            for px in row:
                if isinstance(px, (list, tuple)) and len(px) >= 3:
                    out_r.append(0.299 * float(px[0]) + 0.587 * float(px[1]) + 0.114 * float(px[2]))
                else:
                    out_r.append(float(px))
            rows.append(out_r)
        return rows

    a2 = _to_luma_2d(ref_y)
    b2 = _to_luma_2d(cand_y)
    mh = min(len(a2), len(b2))
    mw = min(len(a2[0]), len(b2[0])) if mh > 0 else 0
    if mh == 0 or mw == 0:
        return 0.0
    if max_dim is not None and max(mh, mw) > max_dim:
        step = max(1, int(math.ceil(max(mh, mw) / float(max_dim))))
        a2 = [r[:mw:step] for r in a2[:mh:step]]
        b2 = [r[:mw:step] for r in b2[:mh:step]]
        mh = len(a2)
        mw = len(a2[0]) if mh > 0 else 0
    else:
        a2 = [r[:mw] for r in a2[:mh]]
        b2 = [r[:mw] for r in b2[:mh]]
    k = min(win_size, mh if (mh % 2 == 1) else max(1, mh - 1), mw if (mw % 2 == 1) else max(1, mw - 1))
    if k < 3:
        n = float(mh * mw)
        mx = sum(sum(r) for r in a2) / n
        my = sum(sum(r) for r in b2) / n
        vx = max(0.0, sum((a2[y][x] - mx) ** 2 for y in range(mh) for x in range(mw)) / n)
        vy = max(0.0, sum((b2[y][x] - my) ** 2 for y in range(mh) for x in range(mw)) / n)
        cxy = sum((a2[y][x] - mx) * (b2[y][x] - my) for y in range(mh) for x in range(mw)) / n
        return ((2.0 * mx * my + c1) * (2.0 * cxy + c2)) / ((mx * mx + my * my + c1) * (vx + vy + c2))

    w1d = _gaussian_kernel_1d_py(k, sigma)
    oh = mh - k + 1
    ow = mw - k + 1

    def _blur_py(mat: List[List[float]]) -> List[List[float]]:
        tmp = [
            [sum(w1d[i] * row[x + i] for i in range(k)) for x in range(ow)]
            for row in mat
        ]
        return [
            [sum(w1d[i] * tmp[y + i][x] for i in range(k)) for x in range(ow)]
            for y in range(oh)
        ]

    a_sq = [[v * v for v in r] for r in a2]
    b_sq = [[v * v for v in r] for r in b2]
    ab = [[a2[y][x] * b2[y][x] for x in range(mw)] for y in range(mh)]
    mu_x = _blur_py(a2)
    mu_y = _blur_py(b2)
    g_xx = _blur_py(a_sq)
    g_yy = _blur_py(b_sq)
    g_xy = _blur_py(ab)
    total = 0.0
    for y in range(oh):
        for x in range(ow):
            mx = mu_x[y][x]
            my = mu_y[y][x]
            mx2 = mx * mx
            my2 = my * my
            mxy = mx * my
            vx = max(0.0, g_xx[y][x] - mx2)
            vy = max(0.0, g_yy[y][x] - my2)
            cxy = g_xy[y][x] - mxy
            total += ((2.0 * mxy + c1) * (2.0 * cxy + c2)) / ((mx2 + my2 + c1) * (vx + vy + c2))
    return total / float(oh * ow)


def srgb_pixel_to_lab_d65(r: float, g: float, b: float) -> Tuple[float, float, float]:
    """Convert 8-bit sRGB [0..255] pixel to CIE L*a*b* (D65 reference illuminant)."""
    def _lin(u: float) -> float:
        c = max(0.0, min(1.0, u / 255.0))
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    rl, gl, bl = _lin(r), _lin(g), _lin(b)
    x = (0.4124564 * rl + 0.3575761 * gl + 0.1804375 * bl) / 0.95047
    y = (0.2126729 * rl + 0.7151522 * gl + 0.0721750 * bl) / 1.00000
    z = (0.0193339 * rl + 0.1191920 * gl + 0.9503041 * bl) / 1.08883
    eps = 216.0 / 24389.0
    kap = 24389.0 / 27.0

    def _f(t: float) -> float:
        return (t ** (1.0 / 3.0)) if t > eps else ((kap * t + 16.0) / 116.0)

    fx, fy, fz = _f(x), _f(y), _f(z)
    return 116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz)


def ciede2000_scalar(
    lab1: Tuple[float, float, float],
    lab2: Tuple[float, float, float],
    k_l: float = 1.0,
    k_c: float = 1.0,
    k_h: float = 1.0,
) -> float:
    """Exact CIEDE2000 color-difference formula (Sharma, Wu & Dalal 2005)."""
    l1, a1, b1 = float(lab1[0]), float(lab1[1]), float(lab1[2])
    l2, a2, b2 = float(lab2[0]), float(lab2[1]), float(lab2[2])

    c1 = math.hypot(a1, b1)
    c2 = math.hypot(a2, b2)
    c_bar = 0.5 * (c1 + c2)
    c_bar7 = c_bar ** 7
    pow25_7 = 6103515625.0  # 25^7
    g = 0.5 * (1.0 - math.sqrt(c_bar7 / (c_bar7 + pow25_7)))
    a1p = (1.0 + g) * a1
    a2p = (1.0 + g) * a2
    c1p = math.hypot(a1p, b1)
    c2p = math.hypot(a2p, b2)

    h1p = 0.0 if (a1p == 0.0 and b1 == 0.0) else (math.degrees(math.atan2(b1, a1p)) % 360.0)
    h2p = 0.0 if (a2p == 0.0 and b2 == 0.0) else (math.degrees(math.atan2(b2, a2p)) % 360.0)

    dlp = l2 - l1
    dcp = c2p - c1p
    if c1p * c2p == 0.0:
        dhp = 0.0
    else:
        diff_h = h2p - h1p
        if abs(diff_h) <= 180.0:
            dhp = diff_h
        elif diff_h > 180.0:
            dhp = diff_h - 360.0
        else:
            dhp = diff_h + 360.0
    d_hp = 2.0 * math.sqrt(c1p * c2p) * math.sin(math.radians(0.5 * dhp))

    lp_bar = 0.5 * (l1 + l2)
    cp_bar = 0.5 * (c1p + c2p)
    if c1p * c2p == 0.0:
        hp_bar = h1p + h2p
    else:
        if abs(h1p - h2p) <= 180.0:
            hp_bar = 0.5 * (h1p + h2p)
        elif (h1p + h2p) < 360.0:
            hp_bar = 0.5 * (h1p + h2p + 360.0)
        else:
            hp_bar = 0.5 * (h1p + h2p - 360.0)

    t_val = (
        1.0
        - 0.17 * math.cos(math.radians(hp_bar - 30.0))
        + 0.24 * math.cos(math.radians(2.0 * hp_bar))
        + 0.32 * math.cos(math.radians(3.0 * hp_bar + 6.0))
        - 0.20 * math.cos(math.radians(4.0 * hp_bar - 63.0))
    )
    d_theta = 30.0 * math.exp(-(((hp_bar - 275.0) / 25.0) ** 2))
    cp_bar7 = cp_bar ** 7
    r_c = 2.0 * math.sqrt(cp_bar7 / (cp_bar7 + pow25_7))
    lp_m50_sq = (lp_bar - 50.0) ** 2
    s_l = 1.0 + (0.015 * lp_m50_sq) / math.sqrt(20.0 + lp_m50_sq)
    s_c = 1.0 + 0.045 * cp_bar
    s_h = 1.0 + 0.015 * cp_bar * t_val
    r_t = -math.sin(math.radians(2.0 * d_theta)) * r_c

    tl = dlp / (k_l * s_l)
    tc = dcp / (k_c * s_c)
    th = d_hp / (k_h * s_h)
    return math.sqrt(max(0.0, tl * tl + tc * tc + th * th + r_t * tc * th))


def _rgb_to_lab_d65_np(rgb: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    lin = srgb_to_linear(rgb.astype(np.float64, copy=False) / 255.0)
    r, g, b = lin[..., 0], lin[..., 1], lin[..., 2]
    x = (0.4124564 * r + 0.3575761 * g + 0.1804375 * b) / 0.95047
    y = (0.2126729 * r + 0.7151522 * g + 0.0721750 * b) / 1.00000
    z = (0.0193339 * r + 0.1191920 * g + 0.9503041 * b) / 1.08883
    eps = 216.0 / 24389.0
    kap = 24389.0 / 27.0

    def _f(v: np.ndarray) -> np.ndarray:
        return np.where(v > eps, np.cbrt(np.maximum(v, 0.0)), (kap * v + 16.0) / 116.0)

    fx, fy, fz = _f(x), _f(y), _f(z)
    return 116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz)


def _ciede2000_np(
    l1: np.ndarray, a1: np.ndarray, b1: np.ndarray,
    l2: np.ndarray, a2: np.ndarray, b2: np.ndarray,
) -> np.ndarray:
    pow25_7 = 6103515625.0
    c1 = np.hypot(a1, b1)
    c2 = np.hypot(a2, b2)
    c_bar = 0.5 * (c1 + c2)
    c_bar7 = np.power(c_bar, 7)
    g = 0.5 * (1.0 - np.sqrt(c_bar7 / (c_bar7 + pow25_7)))
    a1p = (1.0 + g) * a1
    a2p = (1.0 + g) * a2
    c1p = np.hypot(a1p, b1)
    c2p = np.hypot(a2p, b2)

    h1p = np.where((a1p == 0.0) & (b1 == 0.0), 0.0, np.degrees(np.arctan2(b1, a1p)) % 360.0)
    h2p = np.where((a2p == 0.0) & (b2 == 0.0), 0.0, np.degrees(np.arctan2(b2, a2p)) % 360.0)

    dlp = l2 - l1
    dcp = c2p - c1p
    prod = c1p * c2p
    diff_h = h2p - h1p
    dhp = np.where(
        prod == 0.0,
        0.0,
        np.where(np.abs(diff_h) <= 180.0, diff_h, np.where(diff_h > 180.0, diff_h - 360.0, diff_h + 360.0)),
    )
    d_hp = 2.0 * np.sqrt(np.maximum(prod, 0.0)) * np.sin(np.radians(0.5 * dhp))

    lp_bar = 0.5 * (l1 + l2)
    cp_bar = 0.5 * (c1p + c2p)
    sum_h = h1p + h2p
    hp_bar = np.where(
        prod == 0.0,
        sum_h,
        np.where(
            np.abs(h1p - h2p) <= 180.0,
            0.5 * sum_h,
            np.where(sum_h < 360.0, 0.5 * (sum_h + 360.0), 0.5 * (sum_h - 360.0)),
        ),
    )

    t_val = (
        1.0
        - 0.17 * np.cos(np.radians(hp_bar - 30.0))
        + 0.24 * np.cos(np.radians(2.0 * hp_bar))
        + 0.32 * np.cos(np.radians(3.0 * hp_bar + 6.0))
        - 0.20 * np.cos(np.radians(4.0 * hp_bar - 63.0))
    )
    d_theta = 30.0 * np.exp(-np.square((hp_bar - 275.0) / 25.0))
    cp_bar7 = np.power(cp_bar, 7)
    r_c = 2.0 * np.sqrt(cp_bar7 / (cp_bar7 + pow25_7))
    lp_m50_sq = np.square(lp_bar - 50.0)
    s_l = 1.0 + (0.015 * lp_m50_sq) / np.sqrt(20.0 + lp_m50_sq)
    s_c = 1.0 + 0.045 * cp_bar
    s_h = 1.0 + 0.015 * cp_bar * t_val
    r_t = -np.sin(np.radians(2.0 * d_theta)) * r_c

    tl = dlp / s_l
    tc = dcp / s_c
    th = d_hp / s_h
    return np.sqrt(np.maximum(0.0, tl * tl + tc * tc + th * th + r_t * tc * th))


def measure_neutral_and_shadow_delta_e00(
    ref_rgb: Any,
    cand_rgb: Any,
    max_dim: Optional[int] = 512,
) -> Dict[str, Any]:
    """Compute CIEDE2000 (dE00) across neutral-gray/white-wall and shadow [6..64] bands (NumPy + stdlib fallback)."""
    if np is not None and isinstance(ref_rgb, np.ndarray) and isinstance(cand_rgb, np.ndarray):
        r_arr, c_arr = _align_pair_for_hard_metrics(ref_rgb, cand_rgb)
        mh, mw = r_arr.shape[0], r_arr.shape[1]
        if max_dim is not None and max(mh, mw) > max_dim:
            step = max(1, int(math.ceil(max(mh, mw) / float(max_dim))))
            r_arr = r_arr[::step, ::step]
            c_arr = c_arr[::step, ::step]
        l1, a1, b1 = _rgb_to_lab_d65_np(r_arr)
        l2, a2, b2 = _rgb_to_lab_d65_np(c_arr)
        de_map = _ciede2000_np(l1, a1, b1, l2, a2, b2)
        y_ref, _, _ = rgb_to_ycbcr_bt601(r_arr)

        c_ref = np.hypot(a1, b1)
        neut_mask = (c_ref <= 12.0) & (l1 >= 15.0) & (l1 <= 95.0)
        if int(np.sum(neut_mask)) < 16:
            neut_mask = c_ref <= 18.0
        if not np.any(neut_mask):
            neut_mask = np.ones_like(l1, dtype=bool)
        de_neutral = float(np.mean(de_map[neut_mask]))

        sh_mask = (y_ref >= 6.0) & (y_ref <= 64.0)
        if int(np.sum(sh_mask)) < 16:
            p25 = float(np.percentile(y_ref, 25.0))
            sh_mask = (y_ref >= 6.0) & (y_ref <= max(p25, 64.0))
        if not np.any(sh_mask):
            sh_mask = np.ones_like(y_ref, dtype=bool)
        de_shadow = float(np.mean(de_map[sh_mask]))
        return {
            "delta_e00_neutral": round(de_neutral, 3),
            "delta_e00_shadow": round(de_shadow, 3),
            "delta_e00_max": round(max(de_neutral, de_shadow), 3),
            "neutral_pixel_count": int(np.sum(neut_mask)),
            "shadow_pixel_count": int(np.sum(sh_mask)),
        }

    # Pure-Python stdlib fallback for 3D RGB nested sequences (aligned with NumPy max_dim & fallback masks)
    mh = min(len(ref_rgb), len(cand_rgb))
    mw = min(len(ref_rgb[0]), len(cand_rgb[0])) if mh > 0 else 0
    step = 1
    if max_dim is not None and max(mh, mw) > max_dim:
        step = max(1, int(math.ceil(max(mh, mw) / float(max_dim))))
    neut_vals: List[float] = []
    neut_fb_vals: List[float] = []
    sh_vals: List[float] = []
    all_vals: List[float] = []
    all_y: List[float] = []
    for y in range(0, mh, step):
        rr_row = ref_rgb[y]
        cr_row = cand_rgb[y]
        for x in range(0, mw, step):
            rp = rr_row[x]
            cp = cr_row[x]
            rr, rg, rb = float(rp[0]), float(rp[1]), float(rp[2])
            cr, cg, cb = float(cp[0]), float(cp[1]), float(cp[2])
            lab1 = srgb_pixel_to_lab_d65(rr, rg, rb)
            lab2 = srgb_pixel_to_lab_d65(cr, cg, cb)
            de = ciede2000_scalar(lab1, lab2)
            all_vals.append(de)
            c_ref = math.hypot(lab1[1], lab1[2])
            if c_ref <= 18.0:
                neut_fb_vals.append(de)
                if c_ref <= 12.0 and 15.0 <= lab1[0] <= 95.0:
                    neut_vals.append(de)
            yr = 0.299 * rr + 0.587 * rg + 0.114 * rb
            all_y.append(yr)
            if 6.0 <= yr <= 64.0:
                sh_vals.append(de)
    if len(neut_vals) < 16:
        neut_vals = neut_fb_vals
    if not neut_vals:
        neut_vals = all_vals or [0.0]
    if len(sh_vals) < 16 and all_y:
        p25 = _percentile_sorted(sorted(all_y), 25.0)
        sh_hi = max(p25, 64.0)
        sh_vals = [de for de, yr in zip(all_vals, all_y) if 6.0 <= yr <= sh_hi]
    if not sh_vals:
        sh_vals = all_vals or [0.0]
    de_n = sum(neut_vals) / float(len(neut_vals))
    de_s = sum(sh_vals) / float(len(sh_vals))
    return {
        "delta_e00_neutral": round(de_n, 3),
        "delta_e00_shadow": round(de_s, 3),
        "delta_e00_max": round(max(de_n, de_s), 3),
        "neutral_pixel_count": len(neut_vals),
        "shadow_pixel_count": len(sh_vals),
    }


def _to_luma_2d_list(img: Any) -> List[List[float]]:
    if np is not None and isinstance(img, np.ndarray):
        if img.ndim == 3:
            y, _, _ = rgb_to_ycbcr_bt601(img)
            return y.astype(np.float64, copy=False).tolist()
        return img.astype(np.float64, copy=False).tolist()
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


def _percentile_sorted(vals: Sequence[float], q: float) -> float:
    if not vals:
        return 0.0
    idx = max(0.0, min(float(len(vals) - 1), (q / 100.0) * float(len(vals) - 1)))
    lo = int(math.floor(idx))
    hi = min(len(vals) - 1, lo + 1)
    frac = idx - lo
    return vals[lo] * (1.0 - frac) + vals[hi] * frac


def _pick_white_text_roi_box(ref_y: Any) -> Tuple[int, int, int, int]:
    """Auto-locate dark-screen white-text ROI (y0, y1, x0, x1); falls back to highest-contrast tile."""
    if np is not None and isinstance(ref_y, np.ndarray):
        h, w = ref_y.shape[:2]
        if min(h, w) <= 96:
            return (0, h, 0, w)
        th = max(64, min(256, h // 3))
        tw = max(64, min(256, w // 3))
        sh = max(32, th // 2)
        sw = max(32, tw // 2)
        best_score = -1.0
        best_box = (h // 4, min(h, h // 4 + th), w // 4, min(w, w // 4 + tw))
        for y0 in range(0, max(1, h - th + 1), sh):
            y1 = min(h, y0 + th)
            for x0 in range(0, max(1, w - tw + 1), sw):
                x1 = min(w, x0 + tw)
                tile = ref_y[y0:y1, x0:x1]
                p25, p98 = np.percentile(tile, [25.0, 98.0])
                grad = float(np.mean(np.abs(np.diff(tile, axis=1))) + np.mean(np.abs(np.diff(tile, axis=0))))
                # Strong preference for dark background (p25<=75) + bright white text (p98>=190)
                dark_bonus = 3.0 if (p25 <= 75.0 and p98 >= 190.0) else 1.0
                score = dark_bonus * max(0.0, float(p98 - p25)) * (1.0 + grad * 0.1)
                if score > best_score:
                    best_score = score
                    best_box = (y0, y1, x0, x1)
        return best_box

    h = len(ref_y)
    w = len(ref_y[0]) if h > 0 else 0
    if min(h, w) <= 96:
        return (0, h, 0, w)
    th = max(64, min(256, h // 3))
    tw = max(64, min(256, w // 3))
    sh = max(32, th // 2)
    sw = max(32, tw // 2)
    best_score = -1.0
    best_box = (h // 4, min(h, h // 4 + th), w // 4, min(w, w // 4 + tw))
    for y0 in range(0, max(1, h - th + 1), sh):
        y1 = min(h, y0 + th)
        for x0 in range(0, max(1, w - tw + 1), sw):
            x1 = min(w, x0 + tw)
            rows_t = [ref_y[yy][x0:x1] for yy in range(y0, y1)]
            flat = sorted(v for r in rows_t for v in r)
            if not flat:
                continue
            p25 = _percentile_sorted(flat, 25.0)
            p98 = _percentile_sorted(flat, 98.0)
            th_c = len(rows_t)
            tw_c = len(rows_t[0])
            gx_sum = 0.0
            gx_cnt = max(1, th_c * max(0, tw_c - 1))
            for r in rows_t:
                for xi in range(tw_c - 1):
                    gx_sum += abs(r[xi + 1] - r[xi])
            gy_sum = 0.0
            gy_cnt = max(1, max(0, th_c - 1) * tw_c)
            for yi in range(th_c - 1):
                ra, rb = rows_t[yi], rows_t[yi + 1]
                for xi in range(tw_c):
                    gy_sum += abs(rb[xi] - ra[xi])
            grad = (gx_sum / float(gx_cnt)) + (gy_sum / float(gy_cnt))
            dark_bonus = 3.0 if (p25 <= 75.0 and p98 >= 190.0) else 1.0
            score = dark_bonus * max(0.0, p98 - p25) * (1.0 + grad * 0.1)
            if score > best_score:
                best_score = score
                best_box = (y0, y1, x0, x1)
    return best_box


def _measure_profile_stroke_contrasts(
    ref_prof: Sequence[float],
    cand_prof: Sequence[float],
) -> Tuple[List[float], List[float]]:
    """Measure paired inter-stroke peak-valley Michelson contrast along one 1D scanline."""
    n = min(len(ref_prof), len(cand_prof))
    if n < 5:
        return [], []
    pmin = min(ref_prof[:n])
    pmax = max(ref_prof[:n])
    if pmax < 150.0 or pmin > 105.0 or (pmax - pmin) < 60.0:
        return [], []
    thresh = max(120.0, min(210.0, pmin + 0.55 * (pmax - pmin)))
    # Locate contiguous bright stroke runs >= thresh and find each run's peak index
    peaks: List[int] = []
    i = 0
    while i < n:
        if ref_prof[i] >= thresh:
            j = i
            best_idx = i
            best_val = ref_prof[i]
            while j < n and ref_prof[j] >= thresh:
                if ref_prof[j] > best_val:
                    best_val = ref_prof[j]
                    best_idx = j
                j += 1
            # For flat bright plateaus, use run center for stable peak indexing
            if best_val == ref_prof[i] and (j - i) > 1:
                best_idx = (i + j - 1) // 2
            peaks.append(best_idx)
            i = j
        else:
            i += 1
    if len(peaks) < 2:
        return [], []

    ref_cs: List[float] = []
    cand_cs: List[float] = []
    for k in range(len(peaks) - 1):
        pa, pb = peaks[k], peaks[k + 1]
        if pb - pa < 2 or pb - pa > 32:
            continue
        # Locate deepest reference valley strictly between stroke peaks pa and pb
        v_idx = pa + 1
        v_val = ref_prof[v_idx]
        for idx in range(pa + 1, pb):
            if ref_prof[idx] < v_val:
                v_val = ref_prof[idx]
                v_idx = idx
        r_pk = 0.5 * (ref_prof[pa] + ref_prof[pb])
        if r_pk - v_val < 30.0:
            continue
        r_c = (r_pk - v_val) / max(r_pk + v_val, 1.0)
        # Evaluate candidate at exact same stroke-valley geometry (catches white-blob valley fill-in!)
        c_pk = 0.5 * (cand_prof[pa] + cand_prof[pb])
        c_val = cand_prof[v_idx]
        c_c = max(0.0, (c_pk - c_val) / max(c_pk + c_val, 1.0))
        ref_cs.append(r_c)
        cand_cs.append(c_c)
    return ref_cs, cand_cs


def measure_white_text_roi_metrics(
    ref_rgb: Any,
    cand_rgb: Any,
    roi: Optional[Tuple[int, int, int, int]] = None,
) -> Dict[str, Any]:
    """Measure bright-text-on-dark-screen ROI >=253 clip diff (%) and stroke peak-valley contrast ratio vs Stock."""
    if np is not None and isinstance(ref_rgb, np.ndarray) and isinstance(cand_rgb, np.ndarray):
        r_sub, c_sub = _align_pair_for_hard_metrics(ref_rgb, cand_rgb)
        mh, mw = r_sub.shape[0], r_sub.shape[1]
        if r_sub.ndim == 3:
            rf64 = r_sub.astype(np.float64, copy=False)
            ry = 0.299 * rf64[..., 0] + 0.587 * rf64[..., 1] + 0.114 * rf64[..., 2]
        else:
            ry = r_sub.astype(np.float64, copy=False)
        if c_sub.ndim == 3:
            cf64 = c_sub.astype(np.float64, copy=False)
            cy = 0.299 * cf64[..., 0] + 0.587 * cf64[..., 1] + 0.114 * cf64[..., 2]
        else:
            cy = c_sub.astype(np.float64, copy=False)
        if roi is not None:
            y0, y1, x0, x1 = max(0, int(roi[0])), min(mh, int(roi[1])), max(0, int(roi[2])), min(mw, int(roi[3]))
        else:
            y0, y1, x0, x1 = _pick_white_text_roi_box(ry)
        r_roi = ry[y0:y1, x0:x1]
        c_roi = cy[y0:y1, x0:x1]
        if r_roi.size == 0 or c_roi.size == 0:
            return {
                "roi_box": [y0, y1, x0, x1],
                "clip_253_ref_pct": 0.0,
                "clip_253_cand_pct": 0.0,
                "white_text_clip_diff_pct": 0.0,
                "stroke_contrast_ref": 0.0,
                "stroke_contrast_cand": 0.0,
                "stroke_contrast_ratio": 1.0,
                "inter_stroke_valleys_measured": 0,
            }
        clip_ref = float(100.0 * np.mean(r_roi >= 253.0))
        clip_cand = float(100.0 * np.mean(c_roi >= 253.0))
        r_list = r_roi.tolist()
        c_list = c_roi.tolist()
    else:
        r_full = _to_luma_2d_list(ref_rgb)
        c_full = _to_luma_2d_list(cand_rgb)
        mh = min(len(r_full), len(c_full))
        mw = min(len(r_full[0]), len(c_full[0])) if mh > 0 else 0
        if roi is not None:
            y0, y1, x0, x1 = max(0, int(roi[0])), min(mh, int(roi[1])), max(0, int(roi[2])), min(mw, int(roi[3]))
        else:
            y0, y1, x0, x1 = _pick_white_text_roi_box([row[:mw] for row in r_full[:mh]])
        r_list = [row[x0:x1] for row in r_full[y0:y1]]
        c_list = [row[x0:x1] for row in c_full[y0:y1]]
        rh_r = len(r_list)
        rw_r = len(r_list[0]) if rh_r > 0 else 0
        if rh_r == 0 or rw_r == 0:
            return {
                "roi_box": [y0, y1, x0, x1],
                "clip_253_ref_pct": 0.0,
                "clip_253_cand_pct": 0.0,
                "white_text_clip_diff_pct": 0.0,
                "stroke_contrast_ref": 0.0,
                "stroke_contrast_cand": 0.0,
                "stroke_contrast_ratio": 1.0,
                "inter_stroke_valleys_measured": 0,
            }
        tot = float(rh_r * rw_r)
        clip_ref = 100.0 * sum(1 for row in r_list for v in row if v >= 253.0) / tot
        clip_cand = 100.0 * sum(1 for row in c_list for v in row if v >= 253.0) / tot

    rh_r = len(r_list)
    rw_r = len(r_list[0])
    step_y = max(1, rh_r // 64)
    step_x = max(1, rw_r // 64)
    ref_cs: List[float] = []
    cand_cs: List[float] = []
    for yi in range(0, rh_r, step_y):
        rc_i, cc_i = _measure_profile_stroke_contrasts(r_list[yi], c_list[yi])
        ref_cs.extend(rc_i)
        cand_cs.extend(cc_i)
    for xi in range(0, rw_r, step_x):
        rc_i, cc_i = _measure_profile_stroke_contrasts(
            [r_list[yi][xi] for yi in range(rh_r)],
            [c_list[yi][xi] for yi in range(rh_r)],
        )
        ref_cs.extend(rc_i)
        cand_cs.extend(cc_i)

    if len(ref_cs) >= 2:
        ref_cs_s = sorted(ref_cs)
        cand_cs_s = sorted(cand_cs)
        sc_ref = _percentile_sorted(ref_cs_s, 50.0)
        sc_cand = _percentile_sorted(cand_cs_s, 50.0)
    else:
        r_flat = sorted(v for row in r_list for v in row)
        c_flat = sorted(v for row in c_list for v in row)
        rp95, rp5 = _percentile_sorted(r_flat, 95.0), _percentile_sorted(r_flat, 5.0)
        cp95, cp5 = _percentile_sorted(c_flat, 95.0), _percentile_sorted(c_flat, 5.0)
        sc_ref = max(0.0, (rp95 - rp5) / max(rp95 + rp5, 1.0))
        sc_cand = max(0.0, (cp95 - cp5) / max(cp95 + cp5, 1.0))

    sc_ratio = (sc_cand / sc_ref) if sc_ref > 1e-4 else 1.0
    return {
        "roi_box": [y0, y1, x0, x1],
        "clip_253_ref_pct": round(clip_ref, 3),
        "clip_253_cand_pct": round(clip_cand, 3),
        "white_text_clip_diff_pct": round(abs(clip_cand - clip_ref), 3),
        "stroke_contrast_ref": round(sc_ref, 4),
        "stroke_contrast_cand": round(sc_cand, 4),
        "stroke_contrast_ratio": round(sc_ratio, 4),
        "inter_stroke_valleys_measured": len(ref_cs),
    }


@dataclass
class StockParity5Thresholds:
    max_stage1_exp_rel_err_pct: float = 5.0
    max_stage1_vcm_dac_delta: int = 25
    max_3a_rel_err_pct: float = 1.0
    max_stage3_hl_clip_delta_pct: float = 0.5
    max_stage3_peak_rel_err_pct: float = 2.0
    max_stage4_param_rel_err_pct: float = 2.0
    min_ssim: float = 0.92
    max_delta_e00: float = 2.5
    max_white_text_clip_diff_pct: float = 0.5
    min_stroke_contrast_ratio: float = 0.90
    min_sharpness_ratio: float = 0.90
    max_sharpness_ratio: float = 1.10
    max_dark_noise_ratio: float = 1.15
    max_jetsam_rss_mb: float = JETSAM_PEAK_CEILING_MB


def evaluate_hard_parity_gates(
    cand_metrics: Any,
    ref_metrics: Optional[Any] = None,
    thresholds: Optional[StockParity5Thresholds] = None,
    cam3ad_peak_rss_mb: Optional[float] = None,
    require_all: bool = False,
) -> Dict[str, Any]:
    """Evaluate all 7 CAMERA_STOCK_PARITY_RULES.md Iron Law 3/4 objective hard metric gates."""
    thr = thresholds or StockParity5Thresholds()
    cm = asdict(cand_metrics) if isinstance(cand_metrics, PhotoMetrics) else dict(cand_metrics or {})
    rm = (asdict(ref_metrics) if isinstance(ref_metrics, PhotoMetrics) else dict(ref_metrics)) if ref_metrics is not None else {}

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    # 1. Full-frame SSIM >= 0.92
    ssim_v = _as_float(cm.get("ssim"))
    if ssim_v is not None:
        _chk("hard_ssim", ssim_v >= thr.min_ssim, f"ssim={ssim_v:.4f} (need >= {thr.min_ssim:.2f})")
    elif require_all:
        _chk("hard_ssim", False, "ssim=MISSING")

    # 2. Neutral gray / white wall & shadow CIEDE2000 < 2.5
    de_n = _as_float(cm.get("delta_e00_neutral"))
    de_s = _as_float(cm.get("delta_e00_shadow"))
    de_max = _as_float(cm.get("delta_e00_max"))
    if de_max is None and (de_n is not None or de_s is not None):
        de_max = max(v for v in (de_n, de_s) if v is not None)
    if de_max is not None:
        _chk(
            "hard_delta_e00",
            de_max < thr.max_delta_e00,
            f"dE00_neutral={de_n} dE00_shadow={de_s} max={de_max:.3f} (need < {thr.max_delta_e00:.2f})",
        )
    elif require_all:
        _chk("hard_delta_e00", False, "delta_e00=MISSING")

    # 3. White-text ROI >=253 clip diff < 0.5%
    wt_diff = _as_float(cm.get("white_text_clip_diff_pct"))
    if wt_diff is not None:
        _chk(
            "hard_white_text_clip_diff",
            wt_diff < thr.max_white_text_clip_diff_pct,
            f"clip_253_diff={wt_diff:.3f}% (need < {thr.max_white_text_clip_diff_pct:.2f}%)",
        )
    elif require_all:
        _chk("hard_white_text_clip_diff", False, "white_text_clip_diff_pct=MISSING")

    # 4. Stroke peak-valley contrast >= 90% of Stock
    sc_rat = _as_float(cm.get("stroke_contrast_ratio"))
    if sc_rat is not None:
        _chk(
            "hard_stroke_contrast_ratio",
            sc_rat >= thr.min_stroke_contrast_ratio,
            f"stroke_contrast_ratio={sc_rat:.4f} (need >= {thr.min_stroke_contrast_ratio:.2f})",
        )
    elif require_all:
        _chk("hard_stroke_contrast_ratio", False, "stroke_contrast_ratio=MISSING")

    # 5. Texture/keycap sharpness ratio within [0.90x, 1.10x] of Stock
    sh_rat = _as_float(cm.get("sharpness_ratio_vs_ref"))
    if sh_rat is None:
        sh_rat = _as_float(cm.get("sharpness_ratio"))
    if sh_rat is None and rm:
        c_mtf = _as_float(cm.get("mtf50_center"))
        r_mtf = _as_float(rm.get("mtf50_center"))
        if c_mtf is not None and r_mtf is not None and r_mtf > 1e-4:
            sh_rat = c_mtf / r_mtf
    if sh_rat is not None:
        _chk(
            "hard_sharpness_ratio",
            thr.min_sharpness_ratio <= sh_rat <= thr.max_sharpness_ratio,
            f"sharpness_ratio={sh_rat:.4f}x (need {thr.min_sharpness_ratio:.2f}x..{thr.max_sharpness_ratio:.2f}x)",
        )
    elif require_all:
        _chk("hard_sharpness_ratio", False, "sharpness_ratio=MISSING")

    # 6. Dark noise std <= 1.15x of Stock
    dn_rat = _as_float(cm.get("dark_noise_ratio_vs_ref"))
    if dn_rat is None:
        dn_rat = _as_float(cm.get("dark_noise_ratio"))
    if dn_rat is None and rm:
        c_dn = _as_float(cm.get("noise_sigma_y_dark"))
        r_dn = _as_float(rm.get("noise_sigma_y_dark"))
        if c_dn is not None and r_dn is not None:
            dn_rat = 1.0 if (c_dn <= 1e-6 and r_dn <= 1e-6) else (c_dn / max(r_dn, 0.25))
    if dn_rat is not None:
        _chk(
            "hard_dark_noise_ratio",
            dn_rat <= thr.max_dark_noise_ratio,
            f"dark_noise_ratio={dn_rat:.4f}x (need <= {thr.max_dark_noise_ratio:.2f}x)",
        )
    elif require_all:
        _chk("hard_dark_noise_ratio", False, "dark_noise_ratio=MISSING")

    # 7. cam3ad Jetsam peak RSS < 368 MiB
    rss_mb = _as_float(cam3ad_peak_rss_mb)
    if rss_mb is None:
        rss_mb = _as_float(cm.get("cam3ad_peak_rss_mb"))
    if rss_mb is None and cm.get("cam3ad_peak_rss_kb") is not None:
        rkb = _as_float(cm.get("cam3ad_peak_rss_kb"))
        rss_mb = (rkb / 1024.0) if rkb is not None else None
    if rss_mb is not None:
        _chk(
            "hard_cam3ad_jetsam_rss",
            0.0 <= rss_mb < thr.max_jetsam_rss_mb,
            f"cam3ad_peak_rss={rss_mb:.2f}MiB (need < {thr.max_jetsam_rss_mb:.1f}MiB)",
        )
    elif require_all:
        _chk("hard_cam3ad_jetsam_rss", False, "cam3ad_peak_rss_mb=MISSING")

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    return {
        "overall_pass": failed == 0 and len(checks) > 0,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "failures": failures,
        "values": {
            "ssim": round(ssim_v, 4) if ssim_v is not None else None,
            "delta_e00_neutral": round(de_n, 3) if de_n is not None else None,
            "delta_e00_shadow": round(de_s, 3) if de_s is not None else None,
            "delta_e00_max": round(de_max, 3) if de_max is not None else None,
            "white_text_clip_diff_pct": round(wt_diff, 3) if wt_diff is not None else None,
            "stroke_contrast_ratio": round(sc_rat, 4) if sc_rat is not None else None,
            "sharpness_ratio": round(sh_rat, 4) if sh_rat is not None else None,
            "dark_noise_ratio": round(dn_rat, 4) if dn_rat is not None else None,
            "cam3ad_peak_rss_mb": round(rss_mb, 2) if rss_mb is not None else None,
        },
    }


def parse_m3_stock_so_log(log_text: str) -> Dict[str, Any]:
    """Parse verbatim Wave 14+ cam3ad / spectra-m3 USED_STOCK_SO (0x08), fallback & Jetsam RSS tokens."""
    m3_events = 0
    stock_so_ok = 0
    stock_so_bypass = 0
    silent_downgrades = 0
    mfnr_init_rc_errs: List[int] = []
    stock_so_rc_errs: List[int] = []
    flags_seen: List[int] = []
    rss_kb_vals: List[int] = []
    svm_kb_vals: List[int] = []

    for raw in log_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        for m_rss in re.findall(r"\brss=(\d+)\s*KB\b", line, re.I):
            rss_kb_vals.append(int(m_rss))
        for m_svm in re.findall(r"\bsvm=(\d+)\s*KB\b", line, re.I):
            svm_kb_vals.append(int(m_svm))

        is_m3_line = ("M3_MF_STILL" in line) or ("spectra-m3:" in line and "stock_so=" in line)
        if is_m3_line:
            m3_events += 1
            m_so = re.search(r"\bstock_so=(\d+)\b", line)
            m_ocl = re.search(r"\bocl=(\d+)\b", line)
            m_fl = re.search(r"\bflags=(0x[0-9a-fA-F]+|\d+)\b", line)
            m_init = re.search(r"\bmfnr_init_rc=(-?\d+)\b", line)
            m_st = re.search(r"\bstatus=(-?\d+)\b", line)

            so_val = int(m_so.group(1)) if m_so else None
            ocl_val = int(m_ocl.group(1)) if m_ocl else None
            fl_val = int(m_fl.group(1), 0) if m_fl else None
            if fl_val is not None:
                flags_seen.append(fl_val)
            if m_init is not None and int(m_init.group(1)) != 0:
                mfnr_init_rc_errs.append(int(m_init.group(1)))

            bit_ok = True if fl_val is None else bool(fl_val & CAM3AD_M3_RESP_F_USED_STOCK_SO)
            if so_val == 1 and bit_ok:
                stock_so_ok += 1
            else:
                stock_so_bypass += 1
                status_ok = (m_st is not None and int(m_st.group(1)) == 0) or ("fusion OK" in line)
                if status_ok or (ocl_val == 1 and so_val == 0):
                    silent_downgrades += 1
            continue

        m_fb = re.search(r"Stock libmfnr_network\.so[^\n]*stock_so_rc=(-?\d+)", line, re.I)
        if m_fb:
            rc_v = int(m_fb.group(1))
            if rc_v != 0:
                stock_so_rc_errs.append(rc_v)
            stock_so_bypass += 1
            continue

        if re.search(r"(?:falling back to 32-kernel OCL|CAM3AD_M3_MF_F_OCL_KERNEL_ONLY|used_stock_so\s*=\s*0\b|USED_STOCK_SO[^\n]{0,12}=\s*0\b)", line, re.I):
            stock_so_bypass += 1
            if "CAM3AD_M3_MF_F_OCL_KERNEL_ONLY" in line or "used_stock_so=0" in line.lower():
                silent_downgrades += 1

    peak_rss_kb = max(rss_kb_vals) if rss_kb_vals else None
    peak_svm_kb = max(svm_kb_vals) if svm_kb_vals else None
    enforced = (stock_so_bypass == 0) and (len(stock_so_rc_errs) == 0) and (m3_events == 0 or stock_so_ok == m3_events)
    return {
        "m3_mf_events": m3_events,
        "used_stock_so_ok_events": stock_so_ok,
        "used_stock_so_bypass_events": stock_so_bypass,
        "silent_downgrade_events": silent_downgrades,
        "mfnr_init_rc_errors": mfnr_init_rc_errs,
        "stock_so_rc_errors": stock_so_rc_errs,
        "flags_seen": flags_seen,
        "peak_rss_kb": peak_rss_kb,
        "peak_rss_mb": round(peak_rss_kb / 1024.0, 2) if peak_rss_kb is not None else None,
        "peak_svm_kb": peak_svm_kb,
        "used_stock_so_enforced": enforced,
    }


def _rel_diff_pct(ref_val: float, cand_val: float) -> float:
    if abs(ref_val) <= 1e-9:
        return 0.0 if abs(cand_val) <= 1e-6 else 100.0
    return abs(cand_val - ref_val) / abs(ref_val) * 100.0


def _diff_m4_param_tree(
    ref_node: Any,
    cand_node: Any,
    prefix: str,
    max_rel_err_pct: float,
    mismatches: List[str],
    checked_counter: List[int],
) -> None:
    """Recursively diff Stage 4 M4 OFE+IPE parameter pack trees (exact discrete, tolerance-checked numeric)."""
    if isinstance(ref_node, dict):
        if not isinstance(cand_node, dict):
            checked_counter[0] += 1
            mismatches.append(f"{prefix or 'root'}:type_mismatch(ref=dict,cand={type(cand_node).__name__})")
            return
        for k, rv in ref_node.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            if k not in cand_node:
                checked_counter[0] += 1
                mismatches.append(f"{path}:missing_in_cand")
                continue
            _diff_m4_param_tree(rv, cand_node[k], path, max_rel_err_pct, mismatches, checked_counter)
        return

    if isinstance(ref_node, list):
        if not isinstance(cand_node, list) or len(cand_node) != len(ref_node):
            checked_counter[0] += 1
            clen = len(cand_node) if isinstance(cand_node, list) else -1
            mismatches.append(f"{prefix}:len_mismatch(ref={len(ref_node)},cand={clen})")
            return
        for idx, (rv, cv) in enumerate(zip(ref_node, cand_node)):
            _diff_m4_param_tree(rv, cv, f"{prefix}[{idx}]", max_rel_err_pct, mismatches, checked_counter)
        return

    checked_counter[0] += 1
    leaf = prefix.rsplit(".", 1)[-1].lower()
    if isinstance(ref_node, bool) or isinstance(cand_node, bool) or isinstance(ref_node, str):
        if ref_node != cand_node:
            mismatches.append(f"{prefix}:exact_mismatch(ref={ref_node!r},cand={cand_node!r})")
        return

    if isinstance(ref_node, (int, float)) and isinstance(cand_node, (int, float)):
        discrete_keys = ("usecase", "feature_mask", "mask", "mode", "hw_core", "enable", "enabled", "bypass", "version", "id")
        if isinstance(ref_node, int) and isinstance(cand_node, int) and any(dk == leaf or leaf.endswith("_" + dk) for dk in discrete_keys):
            if ref_node != cand_node:
                mismatches.append(f"{prefix}:discrete_mismatch(ref={ref_node},cand={cand_node})")
            return
        rf, cf = float(ref_node), float(cand_node)
        if abs(cf - rf) <= 1e-4:
            return
        rerr = _rel_diff_pct(rf, cf)
        if rerr > max_rel_err_pct:
            mismatches.append(f"{prefix}:drift({rf:.4g}->{cf:.4g},{rerr:.2f}%>{max_rel_err_pct:.2f}%)")
        return

    if ref_node != cand_node:
        mismatches.append(f"{prefix}:mismatch(ref={ref_node!r},cand={cand_node!r})")


def evaluate_stock_parity_5stage(
    manifest: Optional[Dict[str, Any]] = None,
    *,
    stage1: Optional[Dict[str, Any]] = None,
    stage2: Optional[Dict[str, Any]] = None,
    stage3: Optional[Dict[str, Any]] = None,
    stage4: Optional[Dict[str, Any]] = None,
    stage5: Optional[Dict[str, Any]] = None,
    hard_metrics: Optional[Dict[str, Any]] = None,
    cand_log: str = "",
    thresholds: Optional[StockParity5Thresholds] = None,
    require_ois_closed_loop: bool = False,
    require_hard_metrics: bool = False,
) -> Dict[str, Any]:
    """Execute CAMERA_STOCK_PARITY_RULES.md 5-Stage White-Box Diff + Mandatory USED_STOCK_SO Fail-Closed Gate (`nx789j.cam.parity5.v1`)."""
    m = dict(manifest or {})
    thr = thresholds or StockParity5Thresholds()
    s1 = dict(stage1 if stage1 is not None else (m.get("stage1") or {}))
    s2 = dict(stage2 if stage2 is not None else (m.get("stage2") or {}))
    s3 = dict(stage3 if stage3 is not None else (m.get("stage3") or {}))
    s4 = dict(stage4 if stage4 is not None else (m.get("stage4") or {}))
    s5 = dict(stage5 if stage5 is not None else (m.get("stage5") or {}))
    hm_in = dict(hard_metrics if hard_metrics is not None else (m.get("hard_metrics") or {}))
    log_txt = cand_log or str(m.get("cand_log") or "")
    strict_ois = bool(require_ois_closed_loop or m.get("require_ois_closed_loop", False))
    strict_hm = bool(require_hard_metrics or m.get("require_hard_metrics", False))

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []

    def _chk(name: str, ok: bool, detail: str, stage_list: Optional[List[str]] = None) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            msg = f"{name}: {detail}"
            failures.append(msg)
            if stage_list is not None:
                stage_list.append(msg)

    # ---- Stage 1: Capture, Exposure Shadow Delay & OIS ----
    s1_cand = dict(s1.get("cand") if isinstance(s1.get("cand"), dict) else s1)
    s1_ref = dict(s1.get("ref") or {}) if isinstance(s1.get("ref"), dict) else {}
    s1_fails: List[str] = []
    s1_warns: List[str] = []

    sensor_id = s1_cand.get("sensor", s1_cand.get("live_sensor", "ov50e40"))
    exp_expected = expected_exp_delay_for_sensor(sensor_id)
    exp_actual = s1_cand.get("exp_delay")
    if exp_expected is not None and exp_actual is not None:
        _chk(
            "stage1_exp_delay_calibrated",
            int(exp_actual) == exp_expected,
            f"sensor={sensor_id} exp_delay={exp_actual} (expected N+{exp_expected})",
            s1_fails,
        )
    elif exp_expected is not None:
        _chk("stage1_exp_delay_calibrated", False, f"sensor={sensor_id} exp_delay=MISSING (expected N+{exp_expected})", s1_fails)

    ois_mode = s1_cand.get("ois_mode")
    ois_flagged = False
    if _is_main_rear_sensor(sensor_id) and ois_mode is not None and int(ois_mode) == 0:
        ois_flagged = True
        wmsg = f"stage1_ois_mode_zero_flagged: sensor={sensor_id} ois_mode=0 (Iron Law 2: main OIS loop unclosed)"
        warnings.append(wmsg)
        s1_warns.append(wmsg)
        if strict_ois:
            _chk("stage1_ois_closed_loop", False, f"sensor={sensor_id} ois_mode=0 (strict OIS required)", s1_fails)
        else:
            _chk("stage1_ois_telemetry_recorded", True, f"sensor={sensor_id} ois_mode=0 [FLAGGED]", s1_fails)
    elif ois_mode is not None:
        _chk("stage1_ois_closed_loop", int(ois_mode) > 0 or not _is_main_rear_sensor(sensor_id), f"sensor={sensor_id} ois_mode={ois_mode}", s1_fails)

    live_err = int(s1_cand.get("live_err") or 0)
    pd_err = int(s1_cand.get("pd_err") or 0)
    dma_held = int(s1_cand.get("dma_held") or 0)
    ips_crashes = int(s1_cand.get("ips_crashes") or s1_cand.get("crashes") or 0)
    _chk(
        "stage1_zero_capture_errors_and_crashes",
        live_err == 0 and pd_err == 0 and ips_crashes == 0 and (dma_held == 0 or int(s1_cand.get("live_on") or 0) == 1),
        f"live_err={live_err} pd_err={pd_err} dma_held={dma_held} ips={ips_crashes}",
        s1_fails,
    )

    s1_ref_diffs: Dict[str, Any] = {}
    if s1_ref:
        bad_s1: List[str] = []
        for k in ("et_ms", "iso", "analog_gain", "frame_exp_ratio"):
            rv = _as_float(s1_ref.get(k))
            cv = _as_float(s1_cand.get(k))
            if rv is not None and cv is not None:
                d_pct = _rel_diff_pct(rv, cv)
                s1_ref_diffs[k] = {"ref": rv, "cand": cv, "rel_err_pct": round(d_pct, 3)}
                if d_pct > thr.max_stage1_exp_rel_err_pct:
                    bad_s1.append(f"{k}:{rv}->{cv}({d_pct:.2f}%)")
        if s1_ref.get("vcm_dac") is not None and s1_cand.get("vcm_dac") is not None:
            dvcm = abs(int(s1_cand["vcm_dac"]) - int(s1_ref["vcm_dac"]))
            s1_ref_diffs["vcm_dac"] = {"ref": int(s1_ref["vcm_dac"]), "cand": int(s1_cand["vcm_dac"]), "delta": dvcm}
            if dvcm > thr.max_stage1_vcm_dac_delta:
                bad_s1.append(f"vcm_dac:{s1_ref['vcm_dac']}->{s1_cand['vcm_dac']}(d={dvcm})")
        if s1_ref_diffs:
            _chk("stage1_capture_parity_vs_stock", len(bad_s1) == 0, f"diffs={bad_s1}" if bad_s1 else f"matched={list(s1_ref_diffs.keys())}", s1_fails)

    stage1_rep = {
        "pass": len(s1_fails) == 0,
        "sensor": sensor_id,
        "exp_delay": exp_actual,
        "expected_exp_delay": exp_expected,
        "ois_mode": ois_mode,
        "ois_flagged": ois_flagged,
        "live_frames": s1_cand.get("live_frames"),
        "pd_frames": s1_cand.get("pd_frames"),
        "ref_diffs": s1_ref_diffs,
        "warnings": s1_warns,
        "failures": s1_fails,
    }

    # ---- Stage 2: Stock 3A Parity (R/B gains, CCT, ADRC < 1.0%) ----
    s2_ref = dict(s2.get("ref") or {}) if isinstance(s2.get("ref"), dict) else {}
    s2_cand = dict(s2.get("cand") or {}) if isinstance(s2.get("cand"), dict) else {}
    s2_fails: List[str] = []
    s2_diffs: Dict[str, Any] = {}
    s2_over: List[str] = []
    for key in ("r_gain", "b_gain", "cct", "adrc"):
        rv = _as_float(s2_ref.get(key))
        cv = _as_float(s2_cand.get(key))
        if rv is None and cv is None:
            continue
        if rv is None or cv is None:
            s2_over.append(f"{key}:missing(ref={rv},cand={cv})")
            continue
        err_pct = _rel_diff_pct(rv, cv)
        s2_diffs[key] = {"ref": rv, "cand": cv, "rel_err_pct": round(err_pct, 4)}
        if err_pct >= thr.max_3a_rel_err_pct:
            s2_over.append(f"{key}:{rv}->{cv}({err_pct:.3f}%>={thr.max_3a_rel_err_pct:.2f}%)")
    if isinstance(s2_ref.get("ccm"), list) and isinstance(s2_cand.get("ccm"), list):
        r_ccm = [float(v) for v in s2_ref["ccm"]]
        c_ccm = [float(v) for v in s2_cand["ccm"]]
        if len(r_ccm) == len(c_ccm) and len(r_ccm) > 0:
            max_abs = max(abs(a - b) for a, b in zip(r_ccm, c_ccm))
            s2_diffs["ccm_max_abs_err"] = round(max_abs, 4)
            if max_abs > 0.02:
                s2_over.append(f"ccm_max_abs={max_abs:.4f}(>0.02)")
        else:
            s2_over.append(f"ccm_len_mismatch({len(r_ccm)}!={len(c_ccm)})")
    if not s2_diffs and not s2_over:
        _chk("stage2_stock_3a_within_1pct", False, "no 3A R/B/CCT/ADRC comparison metrics provided", s2_fails)
    else:
        _chk(
            "stage2_stock_3a_within_1pct",
            len(s2_over) == 0,
            f"drifts={s2_over}" if s2_over else ", ".join(f"{k}={v['rel_err_pct']:.3f}%" for k, v in s2_diffs.items() if isinstance(v, dict)),
            s2_fails,
        )
    stage2_rep = {"pass": len(s2_fails) == 0, "diffs": s2_diffs, "failures": s2_fails}

    # ---- Stage 3: M3 Multi-Frame Fusion — MANDATORY USED_STOCK_SO (0x08) == 1 FAIL-CLOSED ----
    s3_cand = dict(s3.get("cand") if isinstance(s3.get("cand"), dict) else s3)
    s3_ref = dict(s3.get("ref") or {}) if isinstance(s3.get("ref"), dict) else {}
    s3_fails: List[str] = []
    m3_log = parse_m3_stock_so_log(log_txt) if log_txt else None

    resp_flags = s3_cand.get("resp_flags")
    if isinstance(resp_flags, str):
        try:
            resp_flags = int(resp_flags, 0)
        except ValueError:
            resp_flags = None
    flag_bit_set = (int(resp_flags) & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0 if isinstance(resp_flags, int) else None

    raw_used = s3_cand.get("used_stock_so")
    if raw_used is None and flag_bit_set is not None:
        used_stock_so_val: Optional[int] = 1 if flag_bit_set else 0
    elif raw_used is None and m3_log is not None and m3_log["m3_mf_events"] > 0:
        used_stock_so_val = 1 if m3_log["used_stock_so_enforced"] else 0
    elif raw_used is None:
        used_stock_so_val = None
    else:
        used_stock_so_val = 1 if bool(int(raw_used)) else 0

    ocl_fallback = bool(s3_cand.get("ocl_fallback") or s3_cand.get("silent_downgrade") or (isinstance(resp_flags, int) and (resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_OCL) != 0 and not flag_bit_set))
    log_bypass = bool(m3_log is not None and not m3_log["used_stock_so_enforced"])
    stock_so_rc = s3_cand.get("stock_so_rc")
    mfnr_init_rc = s3_cand.get("mfnr_init_rc")
    rc_bad = (stock_so_rc is not None and int(stock_so_rc) != 0) or (mfnr_init_rc is not None and int(mfnr_init_rc) != 0)

    stock_so_enforced = bool(
        used_stock_so_val == 1
        and (flag_bit_set is not False)
        and (not ocl_fallback)
        and (not log_bypass)
        and (not rc_bad)
    )
    _chk(
        "stage3_used_stock_so_fail_closed",
        stock_so_enforced,
        f"USED_STOCK_SO={used_stock_so_val} resp_flags={hex(resp_flags) if isinstance(resp_flags, int) else None} "
        f"bit0x08={flag_bit_set} ocl_fallback={ocl_fallback} log_bypass={log_bypass} "
        f"stock_so_rc={stock_so_rc} mfnr_init_rc={mfnr_init_rc}",
        s3_fails,
    )

    # Jetsam peak RSS < 368 MiB & zero SVM leak
    peak_rss_mb = _as_float(s3_cand.get("peak_rss_mb"))
    if peak_rss_mb is None and s3_cand.get("peak_rss_kb") is not None:
        rkb = _as_float(s3_cand.get("peak_rss_kb"))
        peak_rss_mb = (rkb / 1024.0) if rkb is not None else None
    if peak_rss_mb is None and m3_log is not None:
        peak_rss_mb = m3_log["peak_rss_mb"]
    if peak_rss_mb is not None:
        _chk(
            "stage3_cam3ad_jetsam_under_368mb",
            0.0 <= peak_rss_mb < thr.max_jetsam_rss_mb,
            f"peak_rss={peak_rss_mb:.2f}MiB (need < {thr.max_jetsam_rss_mb:.1f}MiB)",
            s3_fails,
        )
    svm_live_kb = s3_cand.get("svm_live_kb")
    if svm_live_kb is not None:
        _chk("stage3_zero_svm_leak", int(svm_live_kb) == 0, f"svm_live_kb={svm_live_kb}", s3_fails)

    s3_pre_m4_diffs: Dict[str, Any] = {}
    if s3_ref:
        bad_s3: List[str] = []
        r_hl = _as_float(s3_ref.get("hl_clip_pct"))
        c_hl = _as_float(s3_cand.get("hl_clip_pct"))
        if r_hl is not None and c_hl is not None:
            d_hl = abs(c_hl - r_hl)
            s3_pre_m4_diffs["hl_clip_pct"] = {"ref": r_hl, "cand": c_hl, "diff_pct": round(d_hl, 3)}
            if d_hl >= thr.max_stage3_hl_clip_delta_pct:
                bad_s3.append(f"hl_clip:{r_hl:.2f}%->{c_hl:.2f}%(d={d_hl:.2f}%)")
        for pk in ("p99_9", "p99_99"):
            rp = _as_float(s3_ref.get(pk))
            cp = _as_float(s3_cand.get(pk))
            if rp is not None and cp is not None:
                pe = _rel_diff_pct(rp, cp)
                s3_pre_m4_diffs[pk] = {"ref": rp, "cand": cp, "rel_err_pct": round(pe, 3)}
                if pe > thr.max_stage3_peak_rel_err_pct:
                    bad_s3.append(f"{pk}:{rp}->{cp}({pe:.2f}%)")
        if s3_pre_m4_diffs:
            _chk("stage3_pre_m4_histogram_parity", len(bad_s3) == 0, f"diffs={bad_s3}" if bad_s3 else "pre-M4 peaks within tolerance", s3_fails)

    stage3_rep = {
        "pass": len(s3_fails) == 0,
        "used_stock_so": used_stock_so_val,
        "used_stock_so_enforced": stock_so_enforced,
        "resp_flags": hex(resp_flags) if isinstance(resp_flags, int) else None,
        "peak_rss_mb": round(peak_rss_mb, 2) if peak_rss_mb is not None else None,
        "pre_m4_diffs": s3_pre_m4_diffs,
        "log_summary": m3_log,
        "failures": s3_fails,
    }

    # ---- Stage 4: M4 OFE + IPE Parameter Pack Diff ----
    s4_ref = dict(s4.get("ref") or {}) if isinstance(s4.get("ref"), dict) else {}
    s4_cand = dict(s4.get("cand") or {}) if isinstance(s4.get("cand"), dict) else {}
    s4_fails: List[str] = []
    s4_mismatches: List[str] = []
    s4_checked = [0]
    if s4_ref and s4_cand:
        _diff_m4_param_tree(s4_ref, s4_cand, "", thr.max_stage4_param_rel_err_pct, s4_mismatches, s4_checked)
        _chk(
            "stage4_m4_ofe_ipe_param_pack_parity",
            len(s4_mismatches) == 0 and s4_checked[0] > 0,
            f"checked={s4_checked[0]} mismatches={s4_mismatches[:6]}" if s4_mismatches else f"checked={s4_checked[0]} fields 100% within tolerance",
            s4_fails,
        )
    else:
        _chk("stage4_m4_ofe_ipe_param_pack_parity", False, "missing ref/cand M4 OFE+IPE parameter pack", s4_fails)
    stage4_rep = {
        "pass": len(s4_fails) == 0,
        "fields_checked": s4_checked[0],
        "mismatches": s4_mismatches,
        "failures": s4_fails,
    }

    # ---- Stage 5: Encoding, Display P3 Color Space & EXIF Completeness ----
    s5_cand = dict(s5.get("cand") if isinstance(s5.get("cand"), dict) else s5)
    s5_ref = dict(s5.get("ref") or {}) if isinstance(s5.get("ref"), dict) else {}
    s5_fails: List[str] = []
    exif_audit_res: Optional[Dict[str, Any]] = None
    if isinstance(s5_cand.get("exif_audit"), dict):
        exif_audit_res = dict(s5_cand["exif_audit"])
    elif isinstance(s5_cand.get("exif"), dict):
        cp_name = s5_cand.get("color_profile")
        is_p3 = bool(s5_cand.get("is_display_p3")) if s5_cand.get("is_display_p3") is not None else (
            "display p3" in str(cp_name or "").lower() or "dci-p3" in str(cp_name or "").lower()
        )
        exif_audit_res = _audit_exif_dict(
            s5_cand["exif"],
            {"present": bool(cp_name) or is_p3, "name": cp_name or ("Display P3" if is_p3 else None), "is_display_p3": is_p3, "size_bytes": 0, "source": "stage5"},
            filename=str(s5_cand.get("filename") or "cand.heic"),
            require_p3=True,
            expect_lens=s5_cand.get("expect_lens"),
        )

    is_p3_ok = bool(exif_audit_res.get("is_display_p3")) if exif_audit_res is not None else bool(s5_cand.get("is_display_p3"))
    _chk(
        "stage5_display_p3_color_profile",
        is_p3_ok,
        f"is_display_p3={is_p3_ok} profile={exif_audit_res.get('color_profile') if exif_audit_res else s5_cand.get('color_profile')}",
        s5_fails,
    )
    if exif_audit_res is not None:
        _chk(
            "stage5_exif_completeness",
            bool(exif_audit_res.get("overall_pass")),
            f"score={exif_audit_res.get('exif_score_10')}/10 failures={exif_audit_res.get('failures')}",
            s5_fails,
        )
    if s5_ref.get("color_matrix") and s5_cand.get("color_matrix"):
        _chk(
            "stage5_color_matrix_match",
            str(s5_ref["color_matrix"]).strip().lower() == str(s5_cand["color_matrix"]).strip().lower(),
            f"ref={s5_ref['color_matrix']} cand={s5_cand['color_matrix']}",
            s5_fails,
        )
    if s5_ref.get("codec") and s5_cand.get("codec"):
        _chk(
            "stage5_codec_match",
            str(s5_ref["codec"]).strip().lower() == str(s5_cand["codec"]).strip().lower(),
            f"ref={s5_ref['codec']} cand={s5_cand['codec']}",
            s5_fails,
        )
    stage5_rep = {
        "pass": len(s5_fails) == 0,
        "is_display_p3": is_p3_ok,
        "exif_audit": exif_audit_res,
        "failures": s5_fails,
    }

    # ---- Objective Hard Metric Gates (if supplied or required) ----
    hard_rep: Optional[Dict[str, Any]] = None
    if hm_in or strict_hm:
        hard_rep = evaluate_hard_parity_gates(
            hm_in,
            thresholds=thr,
            cam3ad_peak_rss_mb=peak_rss_mb,
            require_all=strict_hm,
        )
        for hc in hard_rep["checks"]:
            checks.append(hc)
            if not hc["pass"]:
                failures.append(f"{hc['name']}: {hc['detail']}")

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    overall_pass = (failed == 0) and stock_so_enforced
    return {
        "schema": PARITY5_SCHEMA,
        "readonly": True,
        "mode": "parity-5stage",
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "stock_so_enforced": stock_so_enforced,
        "used_stock_so": used_stock_so_val,
        "ois_flagged": ois_flagged,
        "checks_passed": passed,
        "checks_failed": failed,
        "warnings": warnings,
        "failures": failures,
        "checks": checks,
        "stages": {
            "stage1": stage1_rep,
            "stage2": stage2_rep,
            "stage3": stage3_rep,
            "stage4": stage4_rep,
            "stage5": stage5_rep,
        },
        "hard_metrics": hard_rep,
        "thresholds": asdict(thr),
    }


def format_stock_parity_5stage_markdown(rep: Dict[str, Any]) -> str:
    """Format 5-Stage Stock-Parity white-box diff verdict as concise Markdown."""
    verdict = str(rep.get("verdict") or "FAIL")
    st = rep.get("stages") or {}
    lines = [
        f"### Camera Stock-Parity 5-Stage White-Box Diff — **{verdict}** "
        f"(`checks={rep.get('checks_passed', 0)}/{rep.get('checks_passed', 0) + rep.get('checks_failed', 0)}`, "
        f"`USED_STOCK_SO={rep.get('used_stock_so')}`, `OIS_FLAGGED={rep.get('ois_flagged')}`)",
        "| Stage | Domain | Verdict | Key Telemetry / Diff |",
        "| :---: | --- | :---: | --- |",
    ]
    stage_labels = [
        ("stage1", "Capture / exp_delay / OIS"),
        ("stage2", "Stock 3A (R/B/CCT/ADRC <1%)"),
        ("stage3", "M3 Multi-Frame (USED_STOCK_SO=1 / Jetsam)"),
        ("stage4", "M4 OFE+IPE Param Pack"),
        ("stage5", "Encoding / Display P3 / EXIF"),
    ]
    for sk, sname in stage_labels:
        sd = st.get(sk) or {}
        sp = "**PASS**" if sd.get("pass") else "**FAIL**"
        if sk == "stage1":
            det = f"sensor={sd.get('sensor')}, exp_delay={sd.get('exp_delay')}/{sd.get('expected_exp_delay')}, ois_mode={sd.get('ois_mode')}{' [FLAGGED]' if sd.get('ois_flagged') else ''}"
        elif sk == "stage2":
            diffs = sd.get("diffs") or {}
            det = ", ".join(f"{k}:{v['rel_err_pct']:.2f}%" for k, v in diffs.items() if isinstance(v, dict)) or "no 3A diffs"
        elif sk == "stage3":
            det = f"USED_STOCK_SO={sd.get('used_stock_so')}, flags={sd.get('resp_flags')}, rss={sd.get('peak_rss_mb')}MiB"
        elif sk == "stage4":
            det = f"fields={sd.get('fields_checked', 0)}, mismatches={len(sd.get('mismatches') or [])}"
        else:
            det = f"P3={sd.get('is_display_p3')}, failures={len(sd.get('failures') or [])}"
        lines.append(f"| `{sk}` | {sname} | {sp} | {det} |")
    if rep.get("warnings"):
        lines.append("")
        lines.append("**Warnings**: " + "; ".join(f"`{w}`" for w in rep["warnings"]))
    if rep.get("failures"):
        lines.append("")
        lines.append("**Blocking Failures**: " + "; ".join(f"`{f}`" for f in rep["failures"]))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Full Single-Photo Metric Extraction & Parity Scoring
# ---------------------------------------------------------------------------

@dataclass
class PhotoMetrics:
    label: str
    path: str
    width: int
    height: int
    mean_y: float
    mean_r: float
    mean_g: float
    mean_b: float
    p1: float
    p5: float
    p25: float
    p50: float
    p75: float
    p95: float
    p99: float
    lin_mean_y: float
    lin_p50_y: float
    dr_stops: float
    mean_cb: float
    mean_cr: float
    shadow_cb: float
    shadow_cr: float
    mid_cb: float
    mid_cr: float
    hl_clip_luma_pct: float
    hl_clip_any_ch_pct: float
    hl_clip_all_ch_pct: float
    shadow_crush_pct: float
    mtf50_center: float
    mtf50_corner: float
    corner_sharpness_ratio: float
    tenengrad_center: float
    laplacian_var_center: float
    double_edge_ratio: float
    noise_sigma_y: float
    noise_sigma_y_dark: float
    noise_sigma_cb: float
    noise_sigma_cr: float
    exif: Dict[str, Any]
    # Reference-paired fields (populated when reference is supplied)
    delta_ev_lin_mean: Optional[float] = None
    delta_ev_lin_p50: Optional[float] = None
    delta_ev_gamma_mean: Optional[float] = None
    shadow_delta_cb: Optional[float] = None
    shadow_delta_cr: Optional[float] = None
    shadow_cast_norm: Optional[float] = None
    mid_delta_cb: Optional[float] = None
    mid_delta_cr: Optional[float] = None
    align_shift_x_px: Optional[float] = None
    align_shift_y_px: Optional[float] = None
    align_phase_peak: Optional[float] = None
    align_registered: Optional[bool] = None
    align_edge_ncc_mean: Optional[float] = None
    align_edge_ncc_p10: Optional[float] = None
    ghost_tile_outlier_pct: Optional[float] = None
    parity_subscores: Optional[Dict[str, float]] = None
    parity_score_10: Optional[float] = None
    color_profile: Optional[str] = None
    is_display_p3: Optional[bool] = None
    # Wave 40 Stock-Parity hard objective metrics (populated when reference is supplied)
    ssim: Optional[float] = None
    delta_e00_neutral: Optional[float] = None
    delta_e00_shadow: Optional[float] = None
    white_text_clip_253_pct: Optional[float] = None
    white_text_clip_diff_pct: Optional[float] = None
    stroke_contrast: Optional[float] = None
    stroke_contrast_ratio: Optional[float] = None
    sharpness_ratio_vs_ref: Optional[float] = None
    dark_noise_ratio_vs_ref: Optional[float] = None


def analyze_photo(
    rgb: np.ndarray,
    label: str,
    path: str,
    exif: Optional[Dict[str, Any]] = None,
    center_crop_rgb: Optional[np.ndarray] = None,
    corner_crop_rgb: Optional[np.ndarray] = None,
) -> PhotoMetrics:
    h, w = rgb.shape[:2]
    y, cb, cr = rgb_to_ycbcr_bt601(rgb)

    mean_r = float(np.mean(rgb[..., 0]))
    mean_g = float(np.mean(rgb[..., 1]))
    mean_b = float(np.mean(rgb[..., 2]))
    mean_y = float(np.mean(y))

    pcts = np.percentile(y, [1, 5, 25, 50, 75, 95, 99])
    p1, p5, p25, p50, p75, p95, p99 = [float(v) for v in pcts]

    y_lin = srgb_to_linear(y / 255.0)
    lin_mean_y = float(np.mean(y_lin))
    lin_p5 = float(srgb_to_linear(np.array([p5 / 255.0]))[0])
    lin_p50 = float(srgb_to_linear(np.array([p50 / 255.0]))[0])
    lin_p95 = float(srgb_to_linear(np.array([p95 / 255.0]))[0])
    dr_stops = float(math.log2(max(lin_p95, 1e-4) / max(lin_p5, 1e-4)))

    mean_cb = float(np.mean(cb))
    mean_cr = float(np.mean(cr))

    # Shadow color cast over true dark-to-lower-shadow luminance band [6, 64]
    # (avoids diluting true shadows with midtones on bright scenes where p25 > 64)
    sh_mask = (y >= 6.0) & (y <= 64.0)
    if np.sum(sh_mask) < max(64, int(0.005 * y.size)):
        sh_mask = (y >= 6.0) & (y <= max(p25, 64.0))
    if np.sum(sh_mask) < 64:
        sh_mask = y <= max(p25, 64.0)
    shadow_cb = float(np.mean(cb[sh_mask])) if np.any(sh_mask) else mean_cb
    shadow_cr = float(np.mean(cr[sh_mask])) if np.any(sh_mask) else mean_cr

    mid_mask = (y > p25) & (y < p75)
    mid_cb = float(np.mean(cb[mid_mask])) if np.any(mid_mask) else mean_cb
    mid_cr = float(np.mean(cr[mid_mask])) if np.any(mid_mask) else mean_cr

    # Clipping & shadow crush
    hl_clip_luma_pct = float(100.0 * np.mean(y >= 253.0))
    hl_clip_any_ch_pct = float(100.0 * np.mean(np.max(rgb, axis=2) >= 254))
    hl_clip_all_ch_pct = float(100.0 * np.mean(np.min(rgb, axis=2) >= 254))
    shadow_crush_pct = float(100.0 * np.mean(y <= 5.0))

    # Sharpness & noise: prefer native 1:1 crop overrides if caller supplies downsampled full previews
    if center_crop_rgb is not None:
        yc, cbc, crc = rgb_to_ycbcr_bt601(center_crop_rgb)
        c_stats = _measure_roi_sharpness_and_ghost(yc, max_edges=140)
        n_stats = _measure_flat_patch_noise(yc, cbc, crc)
    else:
        cy0, cy1 = int(0.30 * h), int(0.70 * h)
        cx0, cx1 = int(0.30 * w), int(0.70 * w)
        c_stats = _measure_roi_sharpness_and_ghost(y[cy0:cy1, cx0:cx1], max_edges=140)
        n_stats = _measure_flat_patch_noise(y, cb, cr)

    if corner_crop_rgb is not None:
        yk, _, _ = rgb_to_ycbcr_bt601(corner_crop_rgb)
        mtf50_corner = _measure_roi_sharpness_and_ghost(yk, max_edges=80)["mtf50_cy_px"]
    else:
        iy, ix = int(0.05 * h), int(0.05 * w)
        ch, cw = int(0.20 * h), int(0.20 * w)
        corners = [
            y[iy : iy + ch, ix : ix + cw],
            y[iy : iy + ch, w - ix - cw : w - ix],
            y[h - iy - ch : h - iy, ix : ix + cw],
            y[h - iy - ch : h - iy, w - ix - cw : w - ix],
        ]
        corner_mtfs = []
        for cr_roi in corners:
            st = _measure_roi_sharpness_and_ghost(cr_roi, max_edges=60)
            if st["mtf50_cy_px"] > 0.0:
                corner_mtfs.append(st["mtf50_cy_px"])
        mtf50_corner = float(np.mean(corner_mtfs)) if corner_mtfs else 0.0
    ratio = (mtf50_corner / c_stats["mtf50_cy_px"]) if c_stats["mtf50_cy_px"] > 1e-4 else 0.0

    return PhotoMetrics(
        label=label,
        path=path,
        width=w,
        height=h,
        mean_y=round(mean_y, 2),
        mean_r=round(mean_r, 2),
        mean_g=round(mean_g, 2),
        mean_b=round(mean_b, 2),
        p1=round(p1, 2),
        p5=round(p5, 2),
        p25=round(p25, 2),
        p50=round(p50, 2),
        p75=round(p75, 2),
        p95=round(p95, 2),
        p99=round(p99, 2),
        lin_mean_y=round(lin_mean_y, 5),
        lin_p50_y=round(lin_p50, 5),
        dr_stops=round(dr_stops, 2),
        mean_cb=round(mean_cb, 2),
        mean_cr=round(mean_cr, 2),
        shadow_cb=round(shadow_cb, 2),
        shadow_cr=round(shadow_cr, 2),
        mid_cb=round(mid_cb, 2),
        mid_cr=round(mid_cr, 2),
        hl_clip_luma_pct=round(hl_clip_luma_pct, 3),
        hl_clip_any_ch_pct=round(hl_clip_any_ch_pct, 3),
        hl_clip_all_ch_pct=round(hl_clip_all_ch_pct, 3),
        shadow_crush_pct=round(shadow_crush_pct, 3),
        mtf50_center=round(c_stats["mtf50_cy_px"], 4),
        mtf50_corner=round(mtf50_corner, 4),
        corner_sharpness_ratio=round(ratio, 3),
        tenengrad_center=round(c_stats["tenengrad"], 2),
        laplacian_var_center=round(c_stats["laplacian_var"], 2),
        double_edge_ratio=round(c_stats["double_edge_ratio"], 4),
        noise_sigma_y=round(n_stats["sigma_y"], 3),
        noise_sigma_y_dark=round(n_stats["sigma_y_dark"], 3),
        noise_sigma_cb=round(n_stats["sigma_cb"], 3),
        noise_sigma_cr=round(n_stats["sigma_cr"], 3),
        exif=exif or {},
    )


def score_against_reference(
    cand: PhotoMetrics,
    ref: PhotoMetrics,
    cand_rgb: np.ndarray,
    ref_rgb: np.ndarray,
    is_self: bool = False,
) -> PhotoMetrics:
    """Populate reference-paired deltas and calibrated 0..10 objective parity subscores."""
    cand.delta_ev_lin_mean = round(
        math.log2(max(cand.lin_mean_y, 1e-5) / max(ref.lin_mean_y, 1e-5)), 3
    )
    cand.delta_ev_lin_p50 = round(
        math.log2(max(cand.lin_p50_y, 1e-5) / max(ref.lin_p50_y, 1e-5)), 3
    )
    cand.delta_ev_gamma_mean = round(
        math.log2(max(cand.mean_y, 1e-3) / max(ref.mean_y, 1e-3)), 3
    )

    cand.shadow_delta_cb = round(cand.shadow_cb - ref.shadow_cb, 2)
    cand.shadow_delta_cr = round(cand.shadow_cr - ref.shadow_cr, 2)
    cand.shadow_cast_norm = round(math.hypot(cand.shadow_delta_cb, cand.shadow_delta_cr), 2)
    cand.mid_delta_cb = round(cand.mid_cb - ref.mid_cb, 2)
    cand.mid_delta_cr = round(cand.mid_cr - ref.mid_cr, 2)

    if is_self:
        cand.align_shift_x_px = 0.0
        cand.align_shift_y_px = 0.0
        cand.align_phase_peak = 1.0
        cand.align_registered = True
        cand.align_edge_ncc_mean = 1.0
        cand.align_edge_ncc_p10 = 1.0
        cand.ghost_tile_outlier_pct = 0.0
    else:
        al = _measure_ref_alignment(ref_rgb, cand_rgb)
        cand.align_shift_x_px = al["align_shift_x_px"]
        cand.align_shift_y_px = al["align_shift_y_px"]
        cand.align_phase_peak = al["align_phase_peak"]
        cand.align_registered = bool(al["align_phase_peak"] >= 0.08)
        cand.align_edge_ncc_mean = al["align_edge_ncc_mean"]
        cand.align_edge_ncc_p10 = al["align_edge_ncc_p10"]
        cand.ghost_tile_outlier_pct = al["ghost_tile_outlier_pct"]

    # Objective sub-scores (0..10; 10.0 = parity with or cleaner than reference)
    # 1. Exposure parity: penalize |dEV_lin_mean| and |dEV_lin_p50| (1.0 EV off -> ~6.5, 2.0 EV -> ~3.0)
    ev_err = 0.55 * abs(cand.delta_ev_lin_mean) + 0.45 * abs(cand.delta_ev_lin_p50)
    s_exp = float(np.clip(10.0 - 3.0 * ev_err, 0.0, 10.0))

    # 2. Dynamic range & tone curve (black-point lift/crush + highlight clip excess + p95/p5 match)
    p5_err = abs(cand.p5 - ref.p5) / 15.0
    p95_err = abs(cand.p95 - ref.p95) / 45.0
    clip_excess = max(0.0, cand.hl_clip_any_ch_pct - ref.hl_clip_any_ch_pct) * 0.6
    crush_excess = max(0.0, cand.shadow_crush_pct - ref.shadow_crush_pct) * 0.25
    s_dr = float(np.clip(10.0 - 2.2 * p5_err - 2.2 * p95_err - clip_excess - crush_excess, 0.0, 10.0))

    # 3. Color & shadow WB parity
    mid_cast = math.hypot(cand.mid_delta_cb, cand.mid_delta_cr)
    s_color = float(np.clip(10.0 - 0.55 * cand.shadow_cast_norm - 0.45 * mid_cast, 0.0, 10.0))

    # 4. Sharpness parity (MTF50 center + corner ratio vs reference)
    if ref.mtf50_center > 1e-4:
        c_ratio = min(cand.mtf50_center / ref.mtf50_center, 1.10)
    else:
        c_ratio = 1.0
    if ref.mtf50_corner > 1e-4:
        k_ratio = min(cand.mtf50_corner / ref.mtf50_corner, 1.10)
    else:
        k_ratio = c_ratio
    sharp_rel = 0.70 * min(c_ratio, 1.0) + 0.30 * min(k_ratio, 1.0)
    s_sharp = float(np.clip(10.0 * sharp_rel, 0.0, 10.0))

    # 5. Noise control parity (penalize excess sigma_Y, dark sigma_Y, chroma sigma vs ref)
    ny_ex = max(0.0, cand.noise_sigma_y - ref.noise_sigma_y)
    nyd_ex = max(0.0, cand.noise_sigma_y_dark - ref.noise_sigma_y_dark)
    nc_ex = max(0.0, (cand.noise_sigma_cb + cand.noise_sigma_cr) - (ref.noise_sigma_cb + ref.noise_sigma_cr))
    s_noise = float(np.clip(10.0 - 1.1 * ny_ex - 0.7 * nyd_ex - 0.9 * nc_ex, 0.0, 10.0))

    # 6. Ghosting & alignment parity (single-frame monotonic double-edge;
    #    apply paired pixel tile-NCC penalty ONLY when phase correlation confirms registration!)
    de_pen = max(0.0, cand.double_edge_ratio - max(ref.double_edge_ratio, 0.08)) * 18.0
    if cand.align_registered:
        ncc_pen = max(0.0, 0.85 - cand.align_edge_ncc_mean) * 8.0
        out_pen = max(0.0, cand.ghost_tile_outlier_pct - 10.0) * 0.08
    else:
        ncc_pen = 0.0
        out_pen = 0.0
    s_ghost = float(np.clip(10.0 - de_pen - ncc_pen - out_pen, 0.0, 10.0))

    subs = {
        "exposure": round(s_exp, 2),
        "dynamic_range": round(s_dr, 2),
        "color_wb": round(s_color, 2),
        "sharpness": round(s_sharp, 2),
        "noise": round(s_noise, 2),
        "alignment_ghost": round(s_ghost, 2),
    }
    cand.parity_subscores = subs
    cand.parity_score_10 = round(sum(subs.values()) / float(len(subs)), 2)

    # Wave 40 Stock-Parity objective hard metrics (SSIM, CIEDE2000, white-text ROI clip & stroke contrast)
    cand.sharpness_ratio_vs_ref = round(
        (cand.mtf50_center / ref.mtf50_center) if ref.mtf50_center > 1e-4 else (
            (cand.tenengrad_center / ref.tenengrad_center) if ref.tenengrad_center > 1e-4 else 1.0
        ),
        4,
    )
    if ref.noise_sigma_y_dark <= 1e-6 and cand.noise_sigma_y_dark <= 1e-6:
        cand.dark_noise_ratio_vs_ref = 1.0
    else:
        cand.dark_noise_ratio_vs_ref = round(
            cand.noise_sigma_y_dark / max(ref.noise_sigma_y_dark, 0.25), 4
        )
    if is_self:
        wt_self = measure_white_text_roi_metrics(ref_rgb, ref_rgb)
        cand.ssim = 1.0
        cand.delta_e00_neutral = 0.0
        cand.delta_e00_shadow = 0.0
        cand.white_text_clip_253_pct = wt_self["clip_253_cand_pct"]
        cand.white_text_clip_diff_pct = 0.0
        cand.stroke_contrast = wt_self["stroke_contrast_cand"]
        cand.stroke_contrast_ratio = 1.0
    else:
        r_ov, c_ov = _extract_registered_overlap(
            ref_rgb,
            cand_rgb,
            shift_y=int(round(cand.align_shift_y_px or 0.0)) if cand.align_registered else 0,
            shift_x=int(round(cand.align_shift_x_px or 0.0)) if cand.align_registered else 0,
        )
        ry_ov, _, _ = rgb_to_ycbcr_bt601(r_ov)
        cy_ov, _, _ = rgb_to_ycbcr_bt601(c_ov)
        cand.ssim = round(compute_ssim(ry_ov, cy_ov), 4)
        de_info = measure_neutral_and_shadow_delta_e00(r_ov, c_ov)
        cand.delta_e00_neutral = de_info["delta_e00_neutral"]
        cand.delta_e00_shadow = de_info["delta_e00_shadow"]
        wt_info = measure_white_text_roi_metrics(r_ov, c_ov)
        cand.white_text_clip_253_pct = wt_info["clip_253_cand_pct"]
        cand.white_text_clip_diff_pct = wt_info["white_text_clip_diff_pct"]
        cand.stroke_contrast = wt_info["stroke_contrast_cand"]
        cand.stroke_contrast_ratio = wt_info["stroke_contrast_ratio"]
    return cand


# ---------------------------------------------------------------------------
# Automated Blind-Audit Crop & Contact Grid Generator
# ---------------------------------------------------------------------------

def _pick_auto_rois(ref_rgb: np.ndarray, crop_size: int) -> Dict[str, Tuple[float, float]]:
    """Choose 5 normalized (cx, cy) ROI centers from reference photo."""
    h, w = ref_rgb.shape[:2]
    y, _, _ = rgb_to_ycbcr_bt601(ref_rgb)
    _, _, mag = _sobel_gradients(y)

    cs = min(crop_size, h // 2, w // 2)
    half_y = cs / (2.0 * h)
    half_x = cs / (2.0 * w)

    # Scan coarse grid of candidate windows
    grid_n = 7
    ys = np.linspace(half_y + 0.02, 1.0 - half_y - 0.02, grid_n)
    xs = np.linspace(half_x + 0.02, 1.0 - half_x - 0.02, grid_n)

    best_detail = (0.5, 0.45)
    best_detail_val = -1.0
    best_shadow = (0.35, 0.72)
    best_shadow_val = -1.0
    best_hl = (0.55, 0.25)
    best_hl_val = -1.0

    for cy_f in ys:
        for cx_f in xs:
            y0 = max(0, int(round(cy_f * h - cs / 2)))
            x0 = max(0, int(round(cx_f * w - cs / 2)))
            patch_y = y[y0 : y0 + cs, x0 : x0 + cs]
            patch_m = mag[y0 : y0 + cs, x0 : x0 + cs]
            my = float(np.mean(patch_y))
            mm = float(np.mean(patch_m))
            p95 = float(np.percentile(patch_y, 95.0))

            # Detail: strongest edge energy away from dead center
            if mm > best_detail_val:
                best_detail_val = mm
                best_detail = (float(cx_f), float(cy_f))

            # Shadow: low meanY (10..70) with some structure (not flat black)
            if 8.0 <= my <= 75.0:
                score_sh = (80.0 - my) + 2.0 * min(mm, 15.0)
                if score_sh > best_shadow_val:
                    best_shadow_val = score_sh
                    best_shadow = (float(cx_f), float(cy_f))

            # Highlight: high p95 + strong contrast
            score_hl = p95 + 1.5 * min(mm, 20.0)
            if score_hl > best_hl_val:
                best_hl_val = score_hl
                best_hl = (float(cx_f), float(cy_f))

    return {
        "center": (0.50, 0.50),
        "detail": best_detail,
        "shadow": best_shadow,
        "highlight": best_hl,
        "corner": (min(0.85, 1.0 - half_x - 0.03), min(0.85, 1.0 - half_y - 0.03)),
    }


def _extract_crop(rgb: np.ndarray, cx_f: float, cy_f: float, crop_size: int) -> Image.Image:
    h, w = rgb.shape[:2]
    cs = min(crop_size, h, w)
    x0 = int(np.clip(round(cx_f * w - cs / 2), 0, max(0, w - cs)))
    y0 = int(np.clip(round(cy_f * h - cs / 2), 0, max(0, h - cs)))
    crop = rgb[y0 : y0 + cs, x0 : x0 + cs]
    return Image.fromarray(crop)


def generate_blind_package(
    samples: Sequence[Tuple[str, np.ndarray]],
    ref_rgb: np.ndarray,
    blind_dir: pathlib.Path,
    key_out: pathlib.Path,
    prefix: str = "S",
    crop_size: int = 512,
    full_max_dim: int = 1600,
    seed: Optional[int] = None,
) -> Dict[str, Any]:
    """Emit EXIF-stripped anonymized full PNGs, 1:1 crops, contact grid, and sealed key JSON."""
    blind_dir.mkdir(parents=True, exist_ok=True)
    rois = _pick_auto_rois(ref_rgb, crop_size)

    order = list(range(len(samples)))
    if seed is not None:
        rng = random.Random(seed)
        rng.shuffle(order)

    mapping: Dict[str, str] = {}
    crops_by_id: Dict[str, Dict[str, Image.Image]] = {}
    ids: List[str] = []

    for out_idx, src_idx in enumerate(order, 1):
        label, rgb = samples[src_idx]
        cid = f"{prefix}{out_idx}"
        ids.append(cid)
        mapping[cid] = label

        # Save metadata-free full preview PNG (capped to full_max_dim on long edge)
        im_full = Image.fromarray(rgb)
        if full_max_dim > 0 and max(im_full.size) > full_max_dim:
            im_full.thumbnail((full_max_dim, full_max_dim), Image.Resampling.LANCZOS)
        im_full.save(blind_dir / f"sample_{cid}_full.png", format="PNG")

        crops_by_id[cid] = {}
        for roi_name, (cx_f, cy_f) in rois.items():
            cr_im = _extract_crop(rgb, cx_f, cy_f, crop_size)
            cr_im.save(blind_dir / f"sample_{cid}_crop_{roi_name}.png", format="PNG")
            crops_by_id[cid][roi_name] = cr_im

    # Build side-by-side contact sheet grid (rows = ROIs, cols = anonymized sample IDs)
    roi_names = list(rois.keys())
    thumb = min(320, crop_size)
    pad = 8
    header_h = 34
    label_w = 110
    grid_w = label_w + len(ids) * (thumb + pad) + pad
    grid_h = header_h + len(roi_names) * (thumb + pad) + pad
    grid = Image.new("RGB", (grid_w, grid_h), (24, 24, 24))
    draw = ImageDraw.Draw(grid)
    font = ImageFont.load_default()

    for col, cid in enumerate(ids):
        x = label_w + pad + col * (thumb + pad)
        draw.text((x + thumb // 2 - 14, 10), cid, fill=(240, 240, 240), font=font)

    for row, roi_name in enumerate(roi_names):
        y = header_h + pad + row * (thumb + pad)
        draw.text((10, y + thumb // 2 - 6), roi_name, fill=(220, 220, 220), font=font)
        for col, cid in enumerate(ids):
            x = label_w + pad + col * (thumb + pad)
            tile_im = crops_by_id[cid][roi_name].resize((thumb, thumb), Image.Resampling.LANCZOS)
            grid.paste(tile_im, (x, y))

    grid_path = blind_dir / "blind_contact_grid.png"
    grid.save(grid_path, format="PNG")

    # Write sealed key outside blind_dir
    key_out.parent.mkdir(parents=True, exist_ok=True)
    key_payload = {
        "prefix": prefix,
        "seed": seed,
        "crop_size": crop_size,
        "rois_normalized": {k: [round(v[0], 4), round(v[1], 4)] for k, v in rois.items()},
        "mapping": mapping,
        "contact_grid": str(grid_path),
    }
    key_out.write_text(json.dumps(key_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return key_payload


# ---------------------------------------------------------------------------
# Report Formatting (Markdown + JSON)
# ---------------------------------------------------------------------------

def format_markdown_table(metrics_list: Sequence[PhotoMetrics], ref_label: Optional[str]) -> str:
    hdr = (
        "| Sample | Res | MeanY | p5 / p50 / p95 | dEV (lin/p50) | "
        "Shadow dCb/dCr | MTF50 C/K (cy/px) | Noise Y/Dark/C | HLClip% | "
        "DoubleEdge / NCC | ObjParity/10 |"
    )
    sep = "| --- | :---: | ---: | :---: | :---: | :---: | :---: | :---: | ---: | :---: | ---: |"
    rows = [hdr, sep]
    for m in metrics_list:
        tag = f"**{m.label}** (REF)" if m.label == ref_label else m.label
        dev_str = (
            f"{m.delta_ev_lin_mean:+.2f} / {m.delta_ev_lin_p50:+.2f}"
            if m.delta_ev_lin_mean is not None and m.delta_ev_lin_p50 is not None
            else "-"
        )
        sh_str = (
            f"{m.shadow_delta_cb:+.1f} / {m.shadow_delta_cr:+.1f}"
            if m.shadow_delta_cb is not None and m.shadow_delta_cr is not None
            else f"{m.shadow_cb:.1f} / {m.shadow_cr:.1f}"
        )
        mtf_str = f"{m.mtf50_center:.3f} / {m.mtf50_corner:.3f}"
        noise_str = f"{m.noise_sigma_y:.2f} / {m.noise_sigma_y_dark:.2f} / {0.5*(m.noise_sigma_cb+m.noise_sigma_cr):.2f}"
        if m.align_registered and m.align_edge_ncc_mean is not None:
            ghost_str = f"{m.double_edge_ratio:.3f} / {m.align_edge_ncc_mean:.3f}"
        else:
            ghost_str = f"{m.double_edge_ratio:.3f} / N/R"
        score_str = f"**{m.parity_score_10:.2f}**" if m.parity_score_10 is not None else "-"
        rows.append(
            f"| {tag} | {m.width}x{m.height} | {m.mean_y:.1f} | "
            f"{m.p5:.1f} / {m.p50:.1f} / {m.p95:.1f} | {dev_str} | "
            f"{sh_str} | {mtf_str} | {noise_str} | {m.hl_clip_any_ch_pct:.2f}% | "
            f"{ghost_str} | {score_str} |"
        )
    return "\n".join(rows)


def _parse_labeled_arg(spec: str) -> Tuple[str, pathlib.Path]:
    # Support "label=path" (ignoring Windows drive colon "C:\...")
    if "=" in spec:
        idx = spec.index("=")
        label = spec[:idx].strip()
        p = pathlib.Path(spec[idx + 1 :].strip())
        if label:
            return label, p
    p = pathlib.Path(spec)
    return p.stem, p


def evaluate_scene(
    ref_entry: Dict[str, Any],
    cand_entries: Sequence[Dict[str, Any]],
    blind_out: Optional[pathlib.Path] = None,
    key_out: Optional[pathlib.Path] = None,
    blind_prefix: str = "S",
    crop_size: int = 512,
    seed: Optional[int] = None,
) -> Tuple[List[PhotoMetrics], Optional[Dict[str, Any]]]:
    """Evaluate one scene (reference + N candidates) with optional native 1:1 crop overrides."""
    def _load_opt(entry: Dict[str, Any], key: str) -> Optional[np.ndarray]:
        val = entry.get(key)
        if not val:
            return None
        arr, _ = load_image_rgb(pathlib.Path(val))
        return arr

    ref_label = ref_entry["label"]
    ref_path = pathlib.Path(ref_entry["path"])
    ref_rgb, ref_exif = load_image_rgb(ref_path)
    ref_m = analyze_photo(
        ref_rgb,
        ref_label,
        str(ref_path),
        ref_exif,
        center_crop_rgb=_load_opt(ref_entry, "crop_center"),
        corner_crop_rgb=_load_opt(ref_entry, "crop_corner"),
    )
    try:
        _re, _rc = inspect_photo_metadata(ref_path)
        if _re and not ref_m.exif:
            ref_m.exif = _re
        ref_m.color_profile = _rc.get("name")
        ref_m.is_display_p3 = bool(_rc.get("is_display_p3")) if _rc.get("present") else False
    except Exception:
        pass
    score_against_reference(ref_m, ref_m, ref_rgb, ref_rgb, is_self=True)

    loaded_samples: List[Tuple[str, np.ndarray]] = [(ref_label, ref_rgb)]
    metrics_list: List[PhotoMetrics] = [ref_m]

    for entry in cand_entries:
        clabel = entry["label"]
        cpath = pathlib.Path(entry["path"])
        crgb, cexif = load_image_rgb(cpath)
        cm = analyze_photo(
            crgb,
            clabel,
            str(cpath),
            cexif,
            center_crop_rgb=_load_opt(entry, "crop_center"),
            corner_crop_rgb=_load_opt(entry, "crop_corner"),
        )
        try:
            _ce, _cc = inspect_photo_metadata(cpath)
            if _ce and not cm.exif:
                cm.exif = _ce
            cm.color_profile = _cc.get("name")
            cm.is_display_p3 = bool(_cc.get("is_display_p3")) if _cc.get("present") else False
        except Exception:
            pass
        score_against_reference(cm, ref_m, crgb, ref_rgb, is_self=False)
        loaded_samples.append((clabel, crgb))
        metrics_list.append(cm)

    blind_info = None
    if blind_out is not None:
        kp = key_out or (blind_out.parent / f"{blind_out.name}_sealed_key.json")
        blind_info = generate_blind_package(
            loaded_samples,
            ref_rgb,
            blind_out,
            kp,
            prefix=blind_prefix,
            crop_size=crop_size,
            seed=seed,
        )
    return metrics_list, blind_info


# ---------------------------------------------------------------------------
# Automated Wave-over-Wave Regression Diff Engine (--compare)
# ---------------------------------------------------------------------------

@dataclass
class RegressionThresholds:
    max_dev: float = 0.35
    max_dev_reg: float = 0.20
    max_shadow_cast: float = 3.0
    max_shadow_drift: float = 1.5
    max_mtf_drop_pct: float = 10.0
    max_hlclip_delta_pct: float = 1.0
    max_hlclip_abs_pct: float = 3.0
    max_crush_delta_pct: float = 1.0
    max_noise_delta: float = 0.50
    max_ghost_delta: float = 0.05
    max_ghost_abs: float = 0.10
    max_parity_drop: float = 0.35
    warn_parity_drop: float = 0.15


def _normalize_report_scenes(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Normalize either single-scene, multi-scene eval_iq JSON, or wave_verdict JSON into a scene list."""
    if isinstance(payload.get("eval_1x"), dict) and "scenes" not in payload and "samples" not in payload:
        payload = payload["eval_1x"]
    if "scenes" in payload and isinstance(payload["scenes"], list):
        return [
            {
                "name": sc.get("name", f"scene_{i + 1}"),
                "reference": sc.get("reference", ""),
                "samples": sc.get("samples", []),
            }
            for i, sc in enumerate(payload["scenes"])
        ]
    return [
        {
            "name": payload.get("name", "default"),
            "reference": payload.get("reference", ""),
            "samples": payload.get("samples", []),
        }
    ]


def _evaluate_sample_diff(
    scene_name: str,
    base: Dict[str, Any],
    cand: Dict[str, Any],
    thr: RegressionThresholds,
    stock_parity_gates: bool = False,
    parity_thr: Optional[StockParity5Thresholds] = None,
) -> Dict[str, Any]:
    """Compare one candidate sample dict against a baseline sample dict."""
    b_dev = float(base.get("delta_ev_lin_mean") or 0.0)
    c_dev = float(cand.get("delta_ev_lin_mean") or 0.0)
    dev_delta = c_dev - b_dev
    abs_dev_reg = abs(c_dev) - abs(b_dev)

    b_cb = float(base.get("shadow_delta_cb") or 0.0)
    b_cr = float(base.get("shadow_delta_cr") or 0.0)
    c_cb = float(cand.get("shadow_delta_cb") or 0.0)
    c_cr = float(cand.get("shadow_delta_cr") or 0.0)
    b_cast = float(base.get("shadow_cast_norm") if base.get("shadow_cast_norm") is not None else math.hypot(b_cb, b_cr))
    c_cast = float(cand.get("shadow_cast_norm") if cand.get("shadow_cast_norm") is not None else math.hypot(c_cb, c_cr))
    cast_drift = c_cast - b_cast

    b_mtf = float(base.get("mtf50_center") or 0.0)
    c_mtf = float(cand.get("mtf50_center") or 0.0)
    mtf_pct = ((c_mtf - b_mtf) / b_mtf * 100.0) if b_mtf >= 0.05 else 0.0

    b_hl = float(base.get("hl_clip_any_ch_pct") or 0.0)
    c_hl = float(cand.get("hl_clip_any_ch_pct") or 0.0)
    hl_delta = c_hl - b_hl

    b_crush = float(base.get("shadow_crush_pct") or 0.0)
    c_crush = float(cand.get("shadow_crush_pct") or 0.0)
    crush_delta = c_crush - b_crush

    b_ny = float(base.get("noise_sigma_y") or 0.0)
    c_ny = float(cand.get("noise_sigma_y") or 0.0)
    ny_delta = c_ny - b_ny

    b_nyd = float(base.get("noise_sigma_y_dark") or 0.0)
    c_nyd = float(cand.get("noise_sigma_y_dark") or 0.0)
    nyd_delta = c_nyd - b_nyd

    b_de = float(base.get("double_edge_ratio") or 0.0)
    c_de = float(cand.get("double_edge_ratio") or 0.0)
    de_delta = c_de - b_de

    b_par = float(base.get("parity_score_10") if base.get("parity_score_10") is not None else 0.0)
    c_par = float(cand.get("parity_score_10") if cand.get("parity_score_10") is not None else 0.0)
    par_delta = c_par - b_par

    failures: List[str] = []
    warnings: List[str] = []
    improvements: List[str] = []

    # 1. Exposure delta gate (both absolute |dEV| > 0.35 and regression delta)
    if abs(c_dev) > thr.max_dev:
        failures.append(f"DEV_ABS(|{c_dev:+.2f}|>{thr.max_dev:.2f})")
    if abs_dev_reg > thr.max_dev_reg:
        failures.append(f"DEV_REG({b_dev:+.2f}->{c_dev:+.2f})")
    elif abs_dev_reg < -0.20:
        improvements.append(f"DEV({b_dev:+.2f}->{c_dev:+.2f})")

    # 2. Shadow color cast gate (dCb / dCr & cast norm drift)
    c_cast_max = max(abs(c_cb), abs(c_cr))
    if cast_drift > thr.max_shadow_drift:
        failures.append(f"SHADOW_WB_DRIFT({cast_drift:+.2f}, dCb={c_cb:+.1f}/dCr={c_cr:+.1f})")
    elif c_cast_max > thr.max_shadow_cast and cast_drift > -2.0:
        failures.append(f"SHADOW_WB_ABS(dCb={c_cb:+.1f}/dCr={c_cr:+.1f}>{thr.max_shadow_cast:.1f})")
    elif cast_drift < -1.5:
        improvements.append(f"SHADOW_WB({b_cast:.1f}->{c_cast:.1f})")

    # 3. Sharpness MTF50 drop gate
    if b_mtf >= 0.05 and mtf_pct < -thr.max_mtf_drop_pct:
        failures.append(f"MTF50_DROP({mtf_pct:+.1f}%, {b_mtf:.3f}->{c_mtf:.3f})")
    elif b_mtf >= 0.05 and mtf_pct > 8.0:
        improvements.append(f"MTF50({mtf_pct:+.1f}%)")

    # 4. Highlight clip & shadow crush regression
    if hl_delta > thr.max_hlclip_delta_pct or (c_hl > thr.max_hlclip_abs_pct and hl_delta > 0.3):
        failures.append(f"HLCLIP_REG({b_hl:.2f}%->{c_hl:.2f}%)")
    if crush_delta > thr.max_crush_delta_pct:
        failures.append(f"CRUSH_REG({b_crush:.2f}%->{c_crush:.2f}%)")

    # 5. Flat-patch luma & dark noise regression
    if ny_delta > thr.max_noise_delta or nyd_delta > (thr.max_noise_delta * 1.5):
        failures.append(f"NOISE_REG(Y:{b_ny:.2f}->{c_ny:.2f}, D:{b_nyd:.2f}->{c_nyd:.2f})")
    elif ny_delta < -0.40:
        improvements.append(f"NOISE_Y({b_ny:.2f}->{c_ny:.2f})")

    # 6. Double-edge ghosting regression
    if de_delta > thr.max_ghost_delta and c_de > thr.max_ghost_abs:
        failures.append(f"GHOST_REG({b_de:.3f}->{c_de:.3f})")

    # 7. Composite objective parity score drop
    if par_delta < -thr.max_parity_drop:
        failures.append(f"PARITY_DROP({b_par:.2f}->{c_par:.2f})")
    elif par_delta < -thr.warn_parity_drop:
        warnings.append(f"PARITY_WARN({b_par:.2f}->{c_par:.2f})")
    elif par_delta > 0.25:
        improvements.append(f"PARITY({b_par:.2f}->{c_par:.2f})")

    # 8. Optional Wave 40 Stock-Parity hard quantitative gates (SSIM, dE00, white-text ROI, stroke contrast, sharpness, dark noise, Jetsam)
    hard_gate_res: Optional[Dict[str, Any]] = None
    if stock_parity_gates:
        hard_gate_res = evaluate_hard_parity_gates(cand, thresholds=parity_thr)
        for hf in hard_gate_res["failures"]:
            failures.append(f"HARD_PARITY_{hf}")

    status = "FAIL" if failures else ("WARN" if warnings else "PASS")
    row_out: Dict[str, Any] = {
        "scene": scene_name,
        "base_label": base.get("label", ""),
        "cand_label": cand.get("label", ""),
        "status": status,
        "failures": failures,
        "warnings": warnings,
        "improvements": improvements,
        "deltas": {
            "delta_ev_lin_mean": [round(b_dev, 3), round(c_dev, 3), round(dev_delta, 3)],
            "shadow_delta_cb": [round(b_cb, 2), round(c_cb, 2), round(c_cb - b_cb, 2)],
            "shadow_delta_cr": [round(b_cr, 2), round(c_cr, 2), round(c_cr - b_cr, 2)],
            "shadow_cast_norm": [round(b_cast, 2), round(c_cast, 2), round(cast_drift, 2)],
            "mtf50_center": [round(b_mtf, 4), round(c_mtf, 4), round(mtf_pct, 2)],
            "hl_clip_any_ch_pct": [round(b_hl, 3), round(c_hl, 3), round(hl_delta, 3)],
            "shadow_crush_pct": [round(b_crush, 3), round(c_crush, 3), round(crush_delta, 3)],
            "noise_sigma_y": [round(b_ny, 3), round(c_ny, 3), round(ny_delta, 3)],
            "noise_sigma_y_dark": [round(b_nyd, 3), round(c_nyd, 3), round(nyd_delta, 3)],
            "double_edge_ratio": [round(b_de, 4), round(c_de, 4), round(de_delta, 4)],
            "parity_score_10": [round(b_par, 2), round(c_par, 2), round(par_delta, 2)],
        },
    }
    if hard_gate_res is not None:
        row_out["hard_parity_gates"] = hard_gate_res
    return row_out


_EXIF_TRACKED_FIELDS = (
    "make", "model", "lens_model", "focal_length_mm", "focal_length_35mm",
    "f_number", "exposure_time_s", "iso", "datetime",
)


def _match_precomputed_exif(
    precomputed: Optional[Dict[str, Any]],
    sample: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """Find matching single-file EXIF audit dict inside a precomputed `--exif-audit` JSON."""
    if not isinstance(precomputed, dict):
        return None
    if "exif_score_10" in precomputed and "files" not in precomputed:
        return dict(precomputed)
    files = precomputed.get("files")
    if not isinstance(files, list) or not files:
        return None
    spath = str(sample.get("path") or "")
    sname = pathlib.Path(spath).name if spath else ""
    if sname:
        for it in files:
            if isinstance(it, dict) and str(it.get("filename") or "") == sname:
                return dict(it)
    if len(files) == 1 and isinstance(files[0], dict):
        return dict(files[0])
    return None


def _resolve_sample_exif_audit(
    sample: Dict[str, Any],
    require_p3: bool = False,
    expect_lens: Optional[str] = None,
    precomputed_exif: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Resolve EXIF & Display P3 audit for a sample from precomputed audit, live photo path, or inline JSON."""
    matched = _match_precomputed_exif(precomputed_exif, sample)
    if matched is None and isinstance(sample.get("exif_audit"), dict) and "exif_score_10" in sample["exif_audit"]:
        matched = dict(sample["exif_audit"])
    if matched is not None:
        # Re-apply optional require_p3 / expect_lens constraints onto precomputed item
        failures = list(matched.get("failures") or [])
        if require_p3 and not bool(matched.get("is_display_p3")):
            if not any("MISSING_DISPLAY_P3_PROFILE" in f for f in failures):
                failures.append(f"MISSING_DISPLAY_P3_PROFILE(got={matched.get('color_profile')!r})")
        if expect_lens:
            fl35 = _as_float(matched.get("focal_length_35mm"))
            lm = str(matched.get("lens_model") or "")
            el = expect_lens.strip().lower()
            lens_ok = True
            if el in ("0.5x", "uw"):
                lens_ok = fl35 is not None and fl35 <= 18.5
            elif el in ("1x", "main", "wide"):
                lens_ok = fl35 is not None and 19.0 <= fl35 <= 36.0
            elif el in ("2x", "isz"):
                lens_ok = fl35 is not None and fl35 >= 40.0
            elif el in ("udc", "front"):
                lens_ok = ("front" in lm.lower() or "udc" in lm.lower() or (fl35 is not None and 18.0 <= fl35 <= 35.0))
            if not lens_ok and not any("LENS_FOCAL_MISMATCH" in f for f in failures):
                failures.append(f"LENS_FOCAL_MISMATCH(expect={el},fl35={fl35},lens={lm!r})")
        matched["failures"] = failures
        matched["overall_pass"] = len(failures) == 0
        return matched

    spath = str(sample.get("path") or "").strip()
    if spath:
        p = pathlib.Path(spath)
        if p.is_file():
            try:
                return evaluate_single_exif(p, require_p3=require_p3, expect_lens=expect_lens)
            except Exception:
                pass

    has_inline = (
        isinstance(sample.get("exif"), dict) and len(sample["exif"]) > 0
    ) or (sample.get("color_profile") is not None) or (sample.get("is_display_p3") is not None)
    if has_inline:
        cp_name = sample.get("color_profile")
        is_p3 = bool(sample.get("is_display_p3")) if sample.get("is_display_p3") is not None else (
            "display p3" in str(cp_name or "").lower() or "dci-p3" in str(cp_name or "").lower()
        )
        cinfo = {
            "present": bool(cp_name) or is_p3,
            "name": cp_name or ("Display P3" if is_p3 else None),
            "is_display_p3": is_p3,
            "size_bytes": 0,
            "source": "inline_json",
        }
        fname = pathlib.Path(spath).name if spath else str(sample.get("label") or "sample")
        return _audit_exif_dict(
            sample.get("exif") or {},
            cinfo,
            filename=fname,
            path_str=spath,
            require_p3=require_p3,
            expect_lens=expect_lens,
        )
    return None


def _evaluate_exif_diff(
    base_ex: Optional[Dict[str, Any]],
    cand_ex: Optional[Dict[str, Any]],
    require_p3: bool = False,
) -> Dict[str, Any]:
    """Compare EXIF & Display P3 metadata between baseline and candidate to catch metadata regressions."""
    failures: List[str] = []
    improvements: List[str] = []
    fields_lost: List[str] = []
    fields_gained: List[str] = []

    if cand_ex is None:
        failures.append("EXIF_CAND_UNAVAILABLE")
        return {
            "status": "FAIL",
            "base_score_10": base_ex.get("exif_score_10") if base_ex else None,
            "cand_score_10": None,
            "base_color_profile": base_ex.get("color_profile") if base_ex else None,
            "cand_color_profile": None,
            "base_is_display_p3": base_ex.get("is_display_p3") if base_ex else None,
            "cand_is_display_p3": None,
            "fields_lost": [],
            "fields_gained": [],
            "failures": failures,
            "improvements": improvements,
        }

    b_p3 = bool(base_ex.get("is_display_p3")) if base_ex else None
    c_p3 = bool(cand_ex.get("is_display_p3"))
    b_cp = base_ex.get("color_profile") if base_ex else None
    c_cp = cand_ex.get("color_profile")

    if b_p3 is True and not c_p3:
        failures.append(f"EXIF_P3_LOST(Display P3->{c_cp or 'NONE'})")
    elif require_p3 and not c_p3:
        failures.append(f"EXIF_MISSING_DISPLAY_P3(got={c_cp or 'NONE'})")
    elif b_p3 is False and c_p3:
        improvements.append(f"EXIF_P3_GAINED({b_cp or 'NONE'}->{c_cp or 'Display P3'})")

    if b_cp and not c_cp:
        failures.append(f"EXIF_COLOR_PROFILE_LOST({b_cp}->NONE)")

    if base_ex is not None:
        for fk in _EXIF_TRACKED_FIELDS:
            bv = base_ex.get(fk)
            cv = cand_ex.get(fk)
            if bv is not None and cv is None:
                fields_lost.append(fk)
            elif bv is None and cv is not None:
                fields_gained.append(fk)
        if fields_lost:
            failures.append(f"EXIF_FIELDS_LOST({','.join(fields_lost)})")
        if fields_gained:
            improvements.append(f"EXIF_FIELDS_GAINED({','.join(fields_gained)})")

        bs = float(base_ex.get("exif_score_10") or 0.0)
        cs = float(cand_ex.get("exif_score_10") or 0.0)
        if cs < bs - 0.01:
            failures.append(f"EXIF_SCORE_DROP({bs:.2f}->{cs:.2f})")
        elif cs > bs + 0.01:
            improvements.append(f"EXIF_SCORE({bs:.2f}->{cs:.2f})")
    else:
        # No baseline metadata: still enforce candidate completeness failures if any
        for cf in cand_ex.get("failures") or []:
            if cf not in failures:
                failures.append(f"EXIF_{cf}")

    for cf in cand_ex.get("failures") or []:
        if "LENS_FOCAL_MISMATCH" in cf and cf not in failures:
            failures.append(cf)

    return {
        "status": "FAIL" if failures else "PASS",
        "base_score_10": base_ex.get("exif_score_10") if base_ex else None,
        "cand_score_10": cand_ex.get("exif_score_10"),
        "base_color_profile": b_cp,
        "cand_color_profile": c_cp,
        "base_is_display_p3": b_p3,
        "cand_is_display_p3": c_p3,
        "fields_lost": fields_lost,
        "fields_gained": fields_gained,
        "failures": failures,
        "improvements": improvements,
    }


def compare_reports(
    baseline_payload: Dict[str, Any],
    candidate_payload: Dict[str, Any],
    thresholds: Optional[RegressionThresholds] = None,
    explicit_pairs: Optional[Sequence[Tuple[str, str]]] = None,
    exif_audit: bool = False,
    require_p3: bool = False,
    expect_lens: Optional[str] = None,
    base_exif_payload: Optional[Dict[str, Any]] = None,
    cand_exif_payload: Optional[Dict[str, Any]] = None,
    stock_parity_gates: bool = False,
    parity_thresholds: Optional[StockParity5Thresholds] = None,
) -> Dict[str, Any]:
    """Compare candidate eval_iq JSON report against baseline JSON report (with optional EXIF/P3 regression audit)."""
    thr = thresholds or RegressionThresholds()
    b_scenes = _normalize_report_scenes(baseline_payload)
    c_scenes = _normalize_report_scenes(candidate_payload)
    c_by_name = {sc["name"]: sc for sc in c_scenes}

    b_exif_top = base_exif_payload if base_exif_payload is not None else (
        baseline_payload.get("exif_audit") if isinstance(baseline_payload.get("exif_audit"), dict) else None
    )
    c_exif_top = cand_exif_payload if cand_exif_payload is not None else (
        candidate_payload.get("exif_audit") if isinstance(candidate_payload.get("exif_audit"), dict) else None
    )

    scene_pairs: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = []
    if len(b_scenes) == 1 and len(c_scenes) == 1:
        sname = c_scenes[0]["name"] if c_scenes[0]["name"] != "default" else b_scenes[0]["name"]
        scene_pairs.append((sname, b_scenes[0], c_scenes[0]))
    else:
        for bsc in b_scenes:
            if bsc["name"] in c_by_name:
                scene_pairs.append((bsc["name"], bsc, c_by_name[bsc["name"]]))

    comparisons: List[Dict[str, Any]] = []
    n_exif_fail = 0
    for sname, bsc, csc in scene_pairs:
        b_ref = bsc.get("reference", "")
        c_ref = csc.get("reference", "")
        b_map = {s["label"]: s for s in bsc.get("samples", []) if s.get("label") != b_ref}
        c_map = {s["label"]: s for s in csc.get("samples", []) if s.get("label") != c_ref}
        b_all = {s["label"]: s for s in bsc.get("samples", [])}
        c_all = {s["label"]: s for s in csc.get("samples", [])}

        sample_pairs: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
        if explicit_pairs:
            for bl, cl in explicit_pairs:
                if bl in b_all and cl in c_all:
                    sample_pairs.append((b_all[bl], c_all[cl]))
        else:
            for lbl, bs in b_map.items():
                if lbl in c_map:
                    sample_pairs.append((bs, c_map[lbl]))
            if not sample_pairs and len(b_map) == 1 and len(c_map) == 1:
                sample_pairs.append((next(iter(b_map.values())), next(iter(c_map.values()))))

        for bs, cs in sample_pairs:
            row = _evaluate_sample_diff(
                sname,
                bs,
                cs,
                thr,
                stock_parity_gates=stock_parity_gates,
                parity_thr=parity_thresholds,
            )
            if exif_audit:
                b_ex = _resolve_sample_exif_audit(bs, require_p3=False, expect_lens=None, precomputed_exif=b_exif_top)
                c_ex = _resolve_sample_exif_audit(cs, require_p3=require_p3, expect_lens=expect_lens, precomputed_exif=c_exif_top)
                ed = _evaluate_exif_diff(b_ex, c_ex, require_p3=require_p3)
                row["exif_diff"] = ed
                if ed["failures"]:
                    n_exif_fail += 1
                    row["failures"].extend(ed["failures"])
                    row["status"] = "FAIL"
                if ed["improvements"]:
                    row["improvements"].extend(ed["improvements"])
            comparisons.append(row)

    n_fail = sum(1 for r in comparisons if r["status"] == "FAIL")
    n_warn = sum(1 for r in comparisons if r["status"] == "WARN")
    n_pass = sum(1 for r in comparisons if r["status"] == "PASS")
    summary: Dict[str, Any] = {
        "compared": len(comparisons),
        "passed": n_pass,
        "warned": n_warn,
        "failed": n_fail,
    }
    if exif_audit:
        summary["exif_failed"] = n_exif_fail
    return {
        "overall_pass": (n_fail == 0 and len(comparisons) > 0),
        "exif_audit_enabled": bool(exif_audit),
        "thresholds": asdict(thr),
        "summary": summary,
        "comparisons": comparisons,
    }


def format_compare_markdown(diff_report: Dict[str, Any]) -> str:
    """Format regression diff report as a concise Markdown table (plus optional EXIF/P3 section)."""
    sm = diff_report["summary"]
    verdict = "PASS" if diff_report["overall_pass"] else f"FAIL ({sm['failed']} regression(s))"
    exif_tag = f" exif_fail={sm.get('exif_failed', 0)}" if diff_report.get("exif_audit_enabled") else ""
    lines = [
        f"### Camera IQ Regression Diff — **{verdict}** (`compared={sm['compared']} pass={sm['passed']} warn={sm['warned']} fail={sm['failed']}{exif_tag}`)",
        "| Scene | Pair (Base -> Cand) | dEV_lin | Shadow dCb/dCr | MTF50 C | HLClip% | NoiseY | Parity/10 | Status & Flags |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in diff_report["comparisons"]:
        d = r["deltas"]
        pair_s = r["base_label"] if r["base_label"] == r["cand_label"] else f"{r['base_label']} -> {r['cand_label']}"
        dev_s = f"{d['delta_ev_lin_mean'][0]:+.2f}->{d['delta_ev_lin_mean'][1]:+.2f}"
        sh_s = f"{d['shadow_delta_cb'][1]:+.1f}/{d['shadow_delta_cr'][1]:+.1f} ({d['shadow_cast_norm'][2]:+.1f})"
        mtf_s = f"{d['mtf50_center'][0]:.3f}->{d['mtf50_center'][1]:.3f} ({d['mtf50_center'][2]:+.1f}%)"
        hl_s = f"{d['hl_clip_any_ch_pct'][0]:.2f}->{d['hl_clip_any_ch_pct'][1]:.2f}%"
        ny_s = f"{d['noise_sigma_y'][0]:.2f}->{d['noise_sigma_y'][1]:.2f}"
        par_s = f"{d['parity_score_10'][0]:.2f}->{d['parity_score_10'][1]:.2f} ({d['parity_score_10'][2]:+.2f})"
        tags = r["failures"] + r["warnings"] + [f"+{x}" for x in r["improvements"]]
        flag_s = f"**{r['status']}**" + (": " + ", ".join(tags) if tags else "")
        lines.append(f"| {r['scene']} | {pair_s} | {dev_s} | {sh_s} | {mtf_s} | {hl_s} | {ny_s} | {par_s} | {flag_s} |")
    if not diff_report["comparisons"]:
        lines.append("| (none) | No matching scenes/samples (use `--pair BASE=CAND`) | - | - | - | - | - | - | **FAIL** |")

    if diff_report.get("exif_audit_enabled") and diff_report["comparisons"]:
        lines.extend([
            "",
            "#### EXIF & Display P3 Metadata Regression Audit",
            "| Scene | Pair | Color Profile (Base -> Cand) | P3 (Base -> Cand) | EXIF Score/10 | Lost / Gained | Status |",
            "| --- | --- | :---: | :---: | :---: | --- | :---: |",
        ])
        for r in diff_report["comparisons"]:
            ed = r.get("exif_diff") or {}
            pair_s = r["base_label"] if r["base_label"] == r["cand_label"] else f"{r['base_label']} -> {r['cand_label']}"
            cp_s = f"{ed.get('base_color_profile') or 'NONE'} -> {ed.get('cand_color_profile') or 'NONE'}"
            bp3 = "P3" if ed.get("base_is_display_p3") else ("non-P3" if ed.get("base_is_display_p3") is False else "-")
            cp3 = "P3" if ed.get("cand_is_display_p3") else ("non-P3" if ed.get("cand_is_display_p3") is False else "-")
            bs = f"{ed['base_score_10']:.2f}" if ed.get("base_score_10") is not None else "-"
            cs = f"{ed['cand_score_10']:.2f}" if ed.get("cand_score_10") is not None else "-"
            lg_parts = []
            if ed.get("fields_lost"):
                lg_parts.append("lost:" + ",".join(ed["fields_lost"]))
            if ed.get("fields_gained"):
                lg_parts.append("gained:" + ",".join(ed["fields_gained"]))
            lg_s = "; ".join(lg_parts) if lg_parts else "none"
            lines.append(f"| {r['scene']} | {pair_s} | {cp_s} | {bp3} -> {cp3} | {bs} -> {cs} | {lg_s} | **{ed.get('status', 'N/A')}** |")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Multi-Modality Batch Cross-Wave Comparison Engine (--compare-batch)
# ---------------------------------------------------------------------------

COMPARE_BATCH_SCHEMA = "nx789j.cam_iq.compare_batch.v1"

_MODALITY_ORDER = ("eval_1x", "multicam", "video", "portrait", "raw_audit", "exif_audit")
_MODALITY_LABELS = {
    "eval_1x": "1x Main Parity & Exposure/MTF50",
    "multicam": "MultiCam 0.5x / 1x / 2x / UDC",
    "video": "Video Pacing / Flicker / Zoom",
    "portrait": "Portrait Bokeh & Edge Matting",
    "raw_audit": "Bayer RAW Calibration",
    "exif_audit": "EXIF & Display P3 Metadata",
}


def _discover_wave_modalities(wave_dir: pathlib.Path) -> Dict[str, Dict[str, Any]]:
    """Scan a wave directory (or single wave_verdict.json) and bucket reports by modality."""
    mods: Dict[str, Dict[str, Any]] = {}
    if wave_dir.is_file():
        files = [wave_dir]
    elif wave_dir.is_dir():
        files = sorted(p for p in wave_dir.rglob("*.json") if p.is_file() and not p.name.endswith("_SEALED_KEY.json"))
    else:
        return mods

    # Process wave_verdict.json first so dedicated per-modality files can refine/supplement cleanly
    files.sort(key=lambda p: (0 if p.name == "wave_verdict.json" else 1, p.as_posix()))
    for fp in files:
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        if "wave_name" in obj and any(k in obj for k in ("eval_1x", "multicam", "video", "portrait", "raw_audit", "exif_audit")):
            for mk in _MODALITY_ORDER:
                if isinstance(obj.get(mk), dict):
                    mods[mk] = obj[mk]
            continue
        mode = str(obj.get("mode") or "")
        if mode in ("multicam", "video", "portrait", "raw_audit", "exif_audit"):
            mods[mode] = obj
        elif ("scenes" in obj and isinstance(obj.get("scenes"), list)) or ("samples" in obj and isinstance(obj.get("samples"), list)):
            mods["eval_1x"] = obj
    return mods


def compare_wave_dirs(
    base_dir: pathlib.Path,
    cand_dir: pathlib.Path,
    thresholds: Optional[RegressionThresholds] = None,
    require_p3: bool = False,
    expect_lens: Optional[str] = None,
    max_modality_score_drop: float = 0.35,
) -> Dict[str, Any]:
    """Batch-compare all camera modalities (`eval_1x`/`multicam`/`video`/`portrait`/`raw_audit`/`exif_audit`) across two wave dirs."""
    thr = thresholds or RegressionThresholds()
    b_mods = _discover_wave_modalities(base_dir)
    c_mods = _discover_wave_modalities(cand_dir)

    rows: List[Dict[str, Any]] = []
    blocking: List[str] = []
    cnt_pass = cnt_imp = cnt_reg = cnt_miss = cnt_add = 0

    for mk in _MODALITY_ORDER:
        bm = b_mods.get(mk)
        cm = c_mods.get(mk)
        if bm is None and cm is None:
            continue
        if bm is not None and cm is None:
            cnt_miss += 1
            b_ok = bool(bm.get("overall_pass", True))
            rs = ["MODALITY_MISSING_IN_CANDIDATE"]
            if b_ok:
                blocking.append(f"{mk}: MODALITY_MISSING_IN_CANDIDATE")
            rows.append({
                "modality": mk, "label": _MODALITY_LABELS[mk],
                "base_score_10": None, "cand_score_10": None, "delta": None,
                "base_pass": b_ok, "cand_pass": False,
                "outcome": "REGRESSED", "reasons": rs, "improvements": [],
            })
            continue
        if bm is None and cm is not None:
            cnt_add += 1
            c_ok = bool(cm.get("overall_pass", True))
            rs = [] if c_ok else [f"NEW_MODALITY_FAIL({','.join(cm.get('failures') or ['failed'])})"]
            outcome = "ADDED" if c_ok else "REGRESSED"
            if not c_ok:
                cnt_reg += 1
                blocking.append(f"{mk}: {rs[0]}")
            rows.append({
                "modality": mk, "label": _MODALITY_LABELS[mk],
                "base_score_10": None, "cand_score_10": _extract_modality_score(mk, cm), "delta": None,
                "base_pass": None, "cand_pass": c_ok,
                "outcome": outcome, "reasons": rs, "improvements": [],
            })
            continue

        assert bm is not None and cm is not None
        reasons: List[str] = []
        improvements: List[str] = []
        detail: Optional[Dict[str, Any]] = None

        if mk == "eval_1x":
            do_ex = bool(b_mods.get("exif_audit") or c_mods.get("exif_audit") or require_p3)
            d1x = compare_reports(
                bm, cm, thresholds=thr, exif_audit=do_ex, require_p3=require_p3, expect_lens=expect_lens,
                base_exif_payload=b_mods.get("exif_audit"), cand_exif_payload=c_mods.get("exif_audit"),
            )
            detail = d1x
            b_sc = _extract_modality_score(mk, bm)
            c_sc = _extract_modality_score(mk, cm)
            b_ok = True
            c_ok = bool(d1x["overall_pass"])
            for comp in d1x.get("comparisons", []):
                reasons.extend(comp.get("failures") or [])
                improvements.extend(comp.get("improvements") or [])
            if not c_ok and not reasons:
                reasons.append("EVAL_1X_COMPARE_FAIL")
        elif mk == "exif_audit":
            b_sc = _extract_modality_score(mk, bm)
            c_sc = _extract_modality_score(mk, cm)
            b_ok = bool(bm.get("overall_pass", True))
            c_ok = bool(cm.get("overall_pass", True))
            bf = bm.get("files") or []
            cf = cm.get("files") or []
            b_by_name = {str(x.get("filename") or i): x for i, x in enumerate(bf) if isinstance(x, dict)}
            c_by_name = {str(x.get("filename") or i): x for i, x in enumerate(cf) if isinstance(x, dict)}
            pairs_ex: List[Tuple[Optional[Dict[str, Any]], Dict[str, Any]]] = []
            for fn, citem in c_by_name.items():
                if fn in b_by_name:
                    pairs_ex.append((b_by_name[fn], citem))
                elif len(bf) == 1 and len(cf) == 1:
                    pairs_ex.append((bf[0], citem))
                else:
                    pairs_ex.append((None, citem))
            for bx, cx in pairs_ex:
                ed = _evaluate_exif_diff(bx, cx, require_p3=require_p3)
                reasons.extend(ed["failures"])
                improvements.extend(ed["improvements"])
            if b_ok and not c_ok and not reasons:
                reasons.append("EXIF_AUDIT_STATUS_REGRESSED")
        else:
            b_sc = _extract_modality_score(mk, bm)
            c_sc = _extract_modality_score(mk, cm)
            b_ok = bool(bm.get("overall_pass", True))
            c_ok = bool(cm.get("overall_pass", True))
            if b_ok and not c_ok:
                reasons.append(f"STATUS_REGRESSED(PASS->FAIL:{','.join(cm.get('failures') or ['fail'])})")
            elif not c_ok:
                reasons.append(f"CANDIDATE_FAIL({','.join(cm.get('failures') or ['fail'])})")
            if b_sc is not None and c_sc is not None:
                if (c_sc - b_sc) < -abs(max_modality_score_drop):
                    reasons.append(f"SCORE_DROP({b_sc:.2f}->{c_sc:.2f})")
                elif (c_sc - b_sc) >= 0.20:
                    improvements.append(f"SCORE({b_sc:.2f}->{c_sc:.2f})")
            if mk == "video":
                if float(cm.get("drop_pct") or 0.0) - float(bm.get("drop_pct") or 0.0) > 1.0:
                    reasons.append(f"VIDEO_DROP_PCT({bm.get('drop_pct')}->{cm.get('drop_pct')})")
                if float(cm.get("freeze_pct") or 0.0) - float(bm.get("freeze_pct") or 0.0) > 1.0:
                    reasons.append(f"VIDEO_FREEZE_PCT({bm.get('freeze_pct')}->{cm.get('freeze_pct')})")
                if int(cm.get("af_hunting_cycles") or 0) > int(bm.get("af_hunting_cycles") or 0):
                    reasons.append(f"VIDEO_AF_HUNT({bm.get('af_hunting_cycles')}->{cm.get('af_hunting_cycles')})")
            elif mk == "portrait":
                if float(cm.get("edge_halo_width_px") or 0.0) - float(bm.get("edge_halo_width_px") or 0.0) > 1.5:
                    reasons.append(f"PORTRAIT_HALO_GROWTH({bm.get('edge_halo_width_px')}->{cm.get('edge_halo_width_px')}px)")
            elif mk == "raw_audit":
                if int(cm.get("defect_cluster_count") or 0) > int(bm.get("defect_cluster_count") or 0):
                    reasons.append(f"RAW_CLUSTER_GROWTH({bm.get('defect_cluster_count')}->{cm.get('defect_cluster_count')})")

        delta = round(c_sc - b_sc, 2) if (b_sc is not None and c_sc is not None) else None
        if reasons:
            outcome = "REGRESSED"
            cnt_reg += 1
            blocking.append(f"{mk}: {'; '.join(reasons[:3])}")
        elif improvements or (delta is not None and delta >= 0.20):
            outcome = "IMPROVED"
            cnt_imp += 1
            cnt_pass += 1
        else:
            outcome = "PASS"
            cnt_pass += 1

        row_entry: Dict[str, Any] = {
            "modality": mk, "label": _MODALITY_LABELS[mk],
            "base_score_10": round(b_sc, 2) if b_sc is not None else None,
            "cand_score_10": round(c_sc, 2) if c_sc is not None else None,
            "delta": delta,
            "base_pass": b_ok, "cand_pass": c_ok,
            "outcome": outcome, "reasons": reasons, "improvements": improvements,
        }
        if detail is not None:
            row_entry["detail"] = detail
        rows.append(row_entry)

    overall_pass = (len(blocking) == 0 and len(rows) > 0)
    return {
        "schema": COMPARE_BATCH_SCHEMA,
        "readonly": True,
        "base_dir": str(base_dir),
        "cand_dir": str(cand_dir),
        "verdict": "PASS" if overall_pass else "REGRESSED",
        "overall_pass": overall_pass,
        "summary": {
            "modalities_compared": len(rows),
            "passed": cnt_pass,
            "improved": cnt_imp,
            "regressed": cnt_reg,
            "missing": cnt_miss,
            "added": cnt_add,
        },
        "blocking_reasons": blocking,
        "modalities": rows,
    }


def _extract_modality_score(modality: str, payload: Dict[str, Any]) -> Optional[float]:
    if modality == "multicam":
        v = payload.get("multicam_score_10")
        return float(v) if v is not None else None
    if modality == "video":
        v = payload.get("video_score_10")
        return float(v) if v is not None else None
    if modality == "portrait":
        v = payload.get("portrait_score_10")
        return float(v) if v is not None else None
    if modality == "raw_audit":
        v = payload.get("raw_score_10")
        return float(v) if v is not None else None
    if modality == "exif_audit":
        v = payload.get("mean_exif_score_10")
        return float(v) if v is not None else None
    if modality == "eval_1x":
        scenes = _normalize_report_scenes(payload)
        vals: List[float] = []
        for sc in scenes:
            ref_l = sc.get("reference", "")
            for s in sc.get("samples", []):
                if s.get("label") != ref_l and s.get("parity_score_10") is not None:
                    vals.append(float(s["parity_score_10"]))
        return round(sum(vals) / float(len(vals)), 2) if vals else None
    return None


def format_compare_batch_markdown(rep: Dict[str, Any], title: str = "NX789J Multi-Modality Camera Batch Regression Diff") -> str:
    """Render concise GFM Markdown table for `--compare-batch`."""
    sm = rep["summary"]
    verdict = "**PASS (NO REGRESSIONS)**" if rep["overall_pass"] else f"**REGRESSED (HOLD: {len(rep['blocking_reasons'])} issue(s))**"
    lines = [
        f"# {title}",
        f"- **Gate Verdict**: {verdict} | Modalities: `{sm['modalities_compared']} total ({sm['passed']} pass, {sm['improved']} improved, {sm['regressed']} regressed, {sm['missing']} missing, {sm['added']} added)`",
        "",
        "| Modality | Score/10 (Base -> Cand / d) | Outcome | Reasons / Improvements |",
        "| --- | :---: | :---: | --- |",
    ]
    for r in rep["modalities"]:
        bs = f"{r['base_score_10']:.2f}" if r["base_score_10"] is not None else "-"
        cs = f"{r['cand_score_10']:.2f}" if r["cand_score_10"] is not None else "-"
        ds = f" ({r['delta']:+.2f})" if r["delta"] is not None else ""
        notes = r["reasons"][:3] if r["reasons"] else ([f"+{x}" for x in r["improvements"][:3]] or ["none"])
        lines.append(f"| **{r['label']}** (`{r['modality']}`) | {bs} -> {cs}{ds} | **{r['outcome']}** | {'; '.join(notes)} |")
    if rep["blocking_reasons"]:
        lines.extend(["", "## Blocking Regressions"])
        for b in rep["blocking_reasons"]:
            lines.append(f"- `{b}`")
    return "\n".join(lines) + "\n"


def render_compare_batch_html(rep: Dict[str, Any], title: str = "NX789J Multi-Modality Camera Batch Regression Diff") -> str:
    """Render zero-CDN single-file offline HTML5 `--compare-batch` report (strict XSS-safe, pure LF)."""
    esc = lambda v: html.escape(str(v), quote=True)
    ok = bool(rep["overall_pass"])
    sm = rep["summary"]
    rows_html: List[str] = []
    svg_bars: List[str] = []
    mods = rep.get("modalities", [])
    svg_h = max(60, 28 + 34 * len(mods))
    svg_bars.append(f"<svg viewBox='0 0 760 {svg_h}' style='width:100%;max-width:760px;height:auto;display:block;' role='img' aria-label='Modality Score Comparison'>")
    svg_bars.append(f"<rect x='0' y='0' width='760' height='{svg_h}' rx='8' fill='#0f172a'/>")

    for idx, r in enumerate(mods):
        oc = r["outcome"]
        pcls = "pill-fail" if oc == "REGRESSED" else ("pill-ok" if oc in ("PASS", "IMPROVED") else "pill-info")
        bs = f"{r['base_score_10']:.2f}" if r["base_score_10"] is not None else "-"
        cs = f"{r['cand_score_10']:.2f}" if r["cand_score_10"] is not None else "-"
        ds = f" ({r['delta']:+.2f})" if r["delta"] is not None else ""
        notes = r["reasons"][:3] if r["reasons"] else ([f"+{x}" for x in r["improvements"][:3]] or ["none"])
        rows_html.append(
            f"<tr><td><b>{esc(r['label'])}</b> <code>{esc(r['modality'])}</code></td>"
            f"<td>{esc(bs)} &rarr; <b>{esc(cs)}</b>{esc(ds)}</td>"
            f"<td><span class='pill {pcls}'>{esc(oc)}</span></td>"
            f"<td>{esc('; '.join(notes))}</td></tr>"
        )
        y0 = 18 + idx * 34
        svg_bars.append(f"<text x='12' y='{y0 + 13}' fill='#cbd5e1' font-size='11'>{esc(r['modality'])}</text>")
        bval = float(r["base_score_10"] or 0.0)
        cval = float(r["cand_score_10"] or 0.0)
        bw = int(round(max(0.0, min(10.0, bval)) * 52.0))
        cw = int(round(max(0.0, min(10.0, cval)) * 52.0))
        ccol = "#ef4444" if oc == "REGRESSED" else ("#22c55e" if oc == "IMPROVED" else "#38bdf8")
        svg_bars.append(f"<rect x='115' y='{y0}' width='{bw}' height='9' rx='4' fill='#64748b'/>")
        svg_bars.append(f"<rect x='115' y='{y0 + 11}' width='{cw}' height='11' rx='4' fill='{ccol}'/>")
        svg_bars.append(f"<text x='650' y='{y0 + 16}' fill='#e2e8f0' font-size='10.5'>{esc(bs)} -> {esc(cs)}</text>")
    svg_bars.append("</svg>")

    blk_html = ""
    if rep["blocking_reasons"]:
        blk_html = "<section class='card'><h2>Blocking Regressions</h2><ul>" + "".join(
            f"<li><code>{esc(b)}</code></li>" for b in rep["blocking_reasons"]
        ) + "</ul></section>"

    css = (
        "body{margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1080px;margin:0 auto;}header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px;}"
        "h1{margin:0;font-size:1.45rem;color:#f8fafc;}h2{margin:0 0 10px 0;font-size:1.02rem;color:#38bdf8;}"
        ".badge-pass{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".badge-fail{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.84rem;}"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:16px;}"
        ".kpi{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:12px;}.kpi-lbl{font-size:0.74rem;color:#94a3b8;text-transform:uppercase;}"
        ".kpi-val{font-size:1.25rem;font-weight:700;margin-top:4px;color:#f8fafc;}.card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px;}"
        ".tbl-wrap{overflow-x:auto;}table{width:100%;border-collapse:collapse;font-size:0.84rem;}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #334155;}"
        "th{color:#94a3b8;background:#162033;}code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:0.82em;color:#cbd5e1;}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.74rem;font-weight:700;}"
        ".pill-ok{background:#14532d;color:#86efac;}.pill-fail{background:#7f1d1d;color:#fecaca;}.pill-info{background:#1e3a5f;color:#bae6fd;}"
        "footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:18px;}"
    )
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{esc(title)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{esc(title)}</h1><div>Schema: <code>{COMPARE_BATCH_SCHEMA}</code> | Zero-CDN Multi-Modality Camera Diff</div></div>"
        f"<div class=\"{'badge-pass' if ok else 'badge-fail'}\">{'PASS — NO REGRESSIONS' if ok else 'REGRESSED — HOLD'}</div></header>\n"
        "<div class=\"kpis\">"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Modalities</div><div class=\"kpi-val\">{sm['modalities_compared']}</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Passed / Improved</div><div class=\"kpi-val\">{sm['passed']} / {sm['improved']}</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Regressed / Missing</div><div class=\"kpi-val\">{sm['regressed']} / {sm['missing']}</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Added</div><div class=\"kpi-val\">{sm['added']}</div></div>"
        "</div>\n"
        f"<section class=\"card\"><h2>Modality Score Bars (Gray=Base, Color=Cand)</h2>{''.join(svg_bars)}</section>\n"
        "<section class=\"card\"><h2>Modality Regression Table</h2><div class=\"tbl-wrap\"><table>"
        "<thead><tr><th>Modality</th><th>Score/10</th><th>Outcome</th><th>Reasons / Improvements</th></tr></thead>"
        "<tbody>" + "\n".join(rows_html) + "</tbody></table></div></section>\n"
        + blk_html + "\n"
        + "<footer>Generated offline by scripts/cam_eval/eval_iq.py --compare-batch (zero external assets).</footer>\n"
        + "</div></body>\n</html>\n"
    )


# ---------------------------------------------------------------------------
# MultiCam Cross-Lens Consistency Engine (--multicam: 0.5x / 1x / 2x / UDC)
# ---------------------------------------------------------------------------

@dataclass
class MulticamThresholds:
    max_pair_dev: float = 0.30
    max_pair_awb_chroma: float = 4.0
    max_pair_rgb_ratio_pct: float = 7.0
    max_pair_mired: float = 35.0
    min_zoom_step_ratio: float = 1.15
    min_corner_ratio: float = 0.50
    max_udc_p5: float = 22.0
    max_udc_purple: float = 0.08
    max_udc_shadow_cast: float = 6.0


def parse_lens_spec(spec: str) -> Dict[str, Any]:
    """Parse '--lens 0.5x=uw.HEIC' / '1x=main.png' / '2x=isz.HEIC' / 'udc=front.png'."""
    if "=" not in spec:
        raise ValueError(f"--lens must be 'LENS=PATH' (e.g. 0.5x=uw.HEIC, 1x=main.HEIC, 2x=isz.HEIC, udc=front.HEIC), got: {spec}")
    raw_k, raw_p = spec.split("=", 1)
    k = raw_k.strip().lower()
    path = pathlib.Path(raw_p.strip())
    if k in ("udc", "front", "selfie", "front_udc"):
        return {"lens_id": "udc", "role": "front", "zoom": 1.0, "path": path}
    if k in ("uw", "ultrawide", "0.5", "0.5x"):
        return {"lens_id": "0.5x", "role": "rear", "zoom": 0.5, "path": path}
    if k in ("1x", "1.0x", "1", "main", "wide"):
        return {"lens_id": "1x", "role": "rear", "zoom": 1.0, "path": path}
    if k in ("2x", "2.0x", "2", "isz", "isz2x"):
        return {"lens_id": "2x", "role": "rear", "zoom": 2.0, "path": path}
    if k.endswith("x"):
        try:
            z = float(k[:-1])
            if z > 0.0:
                lbl = f"{z:g}x"
                return {"lens_id": lbl, "role": "rear", "zoom": z, "path": path}
        except ValueError:
            pass
    raise ValueError(f"Unrecognized lens identifier '{raw_k}'; expected 0.5x/uw, 1x/main, 2x/isz, <N>x, or udc/front")


def _center_fraction_crop(rgb: np.ndarray, frac: float) -> np.ndarray:
    """Extract centered sub-image spanning linear fraction `frac` in (0, 1]."""
    h, w = rgb.shape[:2]
    f = float(np.clip(frac, 0.08, 1.0))
    ch = max(32, int(round(h * f)))
    cw = max(32, int(round(w * f)))
    y0 = max(0, (h - ch) // 2)
    x0 = max(0, (w - cw) // 2)
    return rgb[y0 : y0 + ch, x0 : x0 + cw, :]


def _estimate_cct_mccamy(lin_r: float, lin_g: float, lin_b: float) -> float:
    """Estimate correlated color temperature (K) from mean linear sRGB via CIE XYZ + McCamy."""
    # Standard D65 sRGB -> CIE 1931 XYZ
    X = 0.4124564 * lin_r + 0.3575761 * lin_g + 0.1804375 * lin_b
    Y = 0.2126729 * lin_r + 0.7151522 * lin_g + 0.0721750 * lin_b
    Z = 0.0193339 * lin_r + 0.1191920 * lin_g + 0.9503041 * lin_b
    s = X + Y + Z
    if s <= 1e-9:
        return 6500.0
    x = X / s
    y = Y / s
    denom = 0.1858 - y
    if abs(denom) < 1e-4:
        return 6500.0
    n = (x - 0.3320) / denom
    cct = 449.0 * (n ** 3) + 3525.0 * (n ** 2) + 6823.3 * n + 5520.33
    return float(np.clip(cct, 1800.0, 15000.0))


def _roi_color_and_exposure(rgb: np.ndarray) -> Dict[str, float]:
    """Compute linear exposure, BT.601 chroma, shadow chroma, linear RGB ratios & CCT on an ROI."""
    y, cb, cr = rgb_to_ycbcr_bt601(rgb)
    lin = srgb_to_linear(rgb.astype(np.float32) / 255.0)
    lin_y = 0.2126 * lin[:, :, 0] + 0.7152 * lin[:, :, 1] + 0.0722 * lin[:, :, 2]
    lin_r = float(np.mean(lin[:, :, 0]))
    lin_g = float(np.mean(lin[:, :, 1]))
    lin_b = float(np.mean(lin[:, :, 2]))
    rg = lin_r / max(lin_g, 1e-5)
    bg = lin_b / max(lin_g, 1e-5)
    cct = _estimate_cct_mccamy(lin_r, lin_g, lin_b)
    sh = (y >= 6.0) & (y <= 64.0)
    sh_cb = float(np.mean(cb[sh])) if int(np.sum(sh)) >= 64 else float(np.mean(cb))
    sh_cr = float(np.mean(cr[sh])) if int(np.sum(sh)) >= 64 else float(np.mean(cr))
    sharp = _measure_roi_sharpness_and_ghost(y, max_edges=120)
    return {
        "mean_y": float(np.mean(y)),
        "lin_mean_y": float(np.mean(lin_y)),
        "lin_p50_y": float(np.percentile(lin_y, 50.0)),
        "mean_cb": float(np.mean(cb)),
        "mean_cr": float(np.mean(cr)),
        "shadow_cb": sh_cb,
        "shadow_cr": sh_cr,
        "rg_ratio": rg,
        "bg_ratio": bg,
        "cct_k": cct,
        "mtf50": sharp["mtf50_cy_px"],
    }


def _analyze_udc_health(
    rgb: np.ndarray,
    metrics: PhotoMetrics,
    thr: MulticamThresholds,
    udc_ref_metrics: Optional[PhotoMetrics] = None,
) -> Dict[str, Any]:
    """Evaluate Front UDC-specific haze/veil, highlight purple-fringe & color neutrality."""
    arr01 = rgb.astype(np.float32) / 255.0
    y01 = 0.299 * arr01[:, :, 0] + 0.587 * arr01[:, :, 1] + 0.114 * arr01[:, :, 2]
    purp_map = 0.5 * (arr01[:, :, 0] + arr01[:, :, 2]) - arr01[:, :, 1]
    pmask = (y01 > (140.0 / 255.0)) & (purp_map > 0.03)
    p_cnt = int(np.sum(pmask))
    p_pct = 100.0 * p_cnt / float(max(y01.size, 1))
    p_excess = float(np.mean(purp_map[pmask])) if p_cnt >= 16 else 0.0
    veil_ratio = metrics.p5 / max(metrics.p50, 1.0)
    if udc_ref_metrics is not None:
        sh_dcb = metrics.shadow_cb - udc_ref_metrics.shadow_cb
        sh_dcr = metrics.shadow_cr - udc_ref_metrics.shadow_cr
        sh_cast = math.hypot(sh_dcb, sh_dcr)
        dev_ref = math.log2(max(metrics.lin_mean_y, 1e-5) / max(udc_ref_metrics.lin_mean_y, 1e-5))
    else:
        sh_dcb = metrics.shadow_cb - 128.0
        sh_dcr = metrics.shadow_cr - 128.0
        sh_cast = math.hypot(sh_dcb, sh_dcr)
        dev_ref = None

    failures: List[str] = []
    if metrics.p5 > thr.max_udc_p5:
        failures.append(f"UDC_HAZE_VEIL(p5={metrics.p5:.1f}>{thr.max_udc_p5:.1f})")
    if p_excess > thr.max_udc_purple and p_pct > 0.5:
        failures.append(f"UDC_PURPLE_FRINGE({p_excess:+.3f} over {p_pct:.2f}% px)")
    if sh_cast > thr.max_udc_shadow_cast:
        failures.append(f"UDC_SHADOW_CAST(norm={sh_cast:.1f}>{thr.max_udc_shadow_cast:.1f})")
    if dev_ref is not None and abs(dev_ref) > 0.45:
        failures.append(f"UDC_DEV_VS_REF({dev_ref:+.2f}EV)")

    s_veil = float(np.clip(10.0 - max(0.0, metrics.p5 - 12.0) * 0.35, 0.0, 10.0))
    s_purp = float(np.clip(10.0 - max(0.0, p_excess - 0.03) * 60.0 * min(p_pct / 0.5, 1.0), 0.0, 10.0))
    s_wb = float(np.clip(10.0 - max(0.0, sh_cast - 2.0) * 0.75, 0.0, 10.0))
    score_10 = round((s_veil + s_purp + s_wb) / 3.0, 2)
    return {
        "lens_id": "udc",
        "status": "FAIL" if failures else "PASS",
        "failures": failures,
        "p5": metrics.p5,
        "p50": metrics.p50,
        "veil_ratio": round(veil_ratio, 4),
        "purple_hi_excess": round(p_excess, 4),
        "purple_hi_pct": round(p_pct, 3),
        "shadow_cast_norm": round(sh_cast, 2),
        "delta_ev_vs_ref": round(dev_ref, 3) if dev_ref is not None else None,
        "udc_score_10": score_10,
    }


def evaluate_multicam(
    lens_entries: Sequence[Dict[str, Any]],
    thresholds: Optional[MulticamThresholds] = None,
    udc_ref_path: Optional[pathlib.Path] = None,
) -> Dict[str, Any]:
    """Evaluate cross-lens exposure/AWB continuity & sharpness step across 0.5x/1x/2x/UDC."""
    thr = thresholds or MulticamThresholds()
    loaded: List[Tuple[Dict[str, Any], np.ndarray, PhotoMetrics]] = []
    for entry in lens_entries:
        p = pathlib.Path(entry["path"])
        rgb, exif = load_image_rgb(p)
        m = analyze_photo(rgb, entry["lens_id"], str(p), exif)
        loaded.append((entry, rgb, m))

    rear = sorted([x for x in loaded if x[0]["role"] == "rear"], key=lambda x: x[0]["zoom"])
    front = [x for x in loaded if x[0]["role"] == "front"]

    transitions: List[Dict[str, Any]] = []
    for i in range(len(rear) - 1):
        ea, rgb_a, ma = rear[i]
        eb, rgb_b, mb = rear[i + 1]
        za, zb = float(ea["zoom"]), float(eb["zoom"])
        zoom_ratio = zb / max(za, 1e-4)
        # FOV-matched overlap: central (0.90 / zoom_ratio) of wider lens A matches central 0.90 of tighter lens B
        roi_a = _center_fraction_crop(rgb_a, 0.90 / max(zoom_ratio, 1.0))
        roi_b = _center_fraction_crop(rgb_b, 0.90)
        sa = _roi_color_and_exposure(roi_a)
        sb = _roi_color_and_exposure(roi_b)

        dev_lin = math.log2(max(sb["lin_mean_y"], 1e-5) / max(sa["lin_mean_y"], 1e-5))
        dev_p50 = math.log2(max(sb["lin_p50_y"], 1e-5) / max(sa["lin_p50_y"], 1e-5))
        dcb = sb["mean_cb"] - sa["mean_cb"]
        dcr = sb["mean_cr"] - sa["mean_cr"]
        awb_norm = math.hypot(dcb, dcr)
        sh_dcb = sb["shadow_cb"] - sa["shadow_cb"]
        sh_dcr = sb["shadow_cr"] - sa["shadow_cr"]
        drg_pct = (sb["rg_ratio"] / max(sa["rg_ratio"], 1e-5) - 1.0) * 100.0
        dbg_pct = (sb["bg_ratio"] / max(sa["bg_ratio"], 1e-5) - 1.0) * 100.0
        dcct_k = sb["cct_k"] - sa["cct_k"]
        dmired = (1e6 / sb["cct_k"]) - (1e6 / sa["cct_k"])

        # Effective sharpness step: compare tighter lens B center MTF50 vs digital-crop equivalent of A
        mtf_a_equiv = sa["mtf50"] / max(zoom_ratio, 1.0)
        if sa["mtf50"] >= 0.08 and zoom_ratio >= 1.25:
            step_ratio = mb.mtf50_center / max(mtf_a_equiv, 0.02)
            if step_ratio >= 1.50:
                step_grade = "OPTICAL_OR_ISZ_GAIN"
            elif step_ratio >= thr.min_zoom_step_ratio:
                step_grade = "MODERATE_GAIN"
            else:
                step_grade = "DIGITAL_CROP_EQUIV"
        else:
            step_ratio = 0.0
            step_grade = "N/A"

        failures: List[str] = []
        if abs(dev_lin) > thr.max_pair_dev:
            failures.append(f"X_DEV(|{dev_lin:+.2f}|>{thr.max_pair_dev:.2f})")
        if awb_norm > thr.max_pair_awb_chroma:
            failures.append(f"X_AWB_CHROMA(norm={awb_norm:.1f}>{thr.max_pair_awb_chroma:.1f})")
        if max(abs(drg_pct), abs(dbg_pct)) > thr.max_pair_rgb_ratio_pct:
            failures.append(f"X_AWB_RGB(R/G={drg_pct:+.1f}%,B/G={dbg_pct:+.1f}%)")
        if abs(dmired) > thr.max_pair_mired:
            failures.append(f"X_CCT({dcct_k:+.0f}K/{dmired:+.0f}mired)")
        if zoom_ratio >= 1.8 and sa["mtf50"] >= 0.15 and step_ratio < thr.min_zoom_step_ratio:
            failures.append(f"SHARPNESS_STEP_FLAT(ratio={step_ratio:.2f}<{thr.min_zoom_step_ratio:.2f})")

        s_ev = float(np.clip(10.0 - abs(dev_lin) * 12.0, 0.0, 10.0))
        s_wb = float(np.clip(10.0 - 0.85 * awb_norm - 0.18 * max(abs(drg_pct), abs(dbg_pct)), 0.0, 10.0))
        if step_ratio > 0.0:
            s_sh = float(np.clip(10.0 * min(step_ratio / 1.60, 1.0), 0.0, 10.0))
            pair_score = round((s_ev + s_wb + s_sh) / 3.0, 2)
        else:
            s_sh = None
            pair_score = round(0.5 * (s_ev + s_wb), 2)

        transitions.append({
            "pair": f"{ea['lens_id']} -> {eb['lens_id']}",
            "from_lens": ea["lens_id"],
            "to_lens": eb["lens_id"],
            "zoom_ratio": round(zoom_ratio, 3),
            "fov_delta_ev_lin_mean": round(dev_lin, 3),
            "fov_delta_ev_lin_p50": round(dev_p50, 3),
            "fov_delta_cb": round(dcb, 2),
            "fov_delta_cr": round(dcr, 2),
            "fov_awb_chroma_norm": round(awb_norm, 2),
            "fov_shadow_delta_cb": round(sh_dcb, 2),
            "fov_shadow_delta_cr": round(sh_dcr, 2),
            "fov_delta_rg_pct": round(drg_pct, 2),
            "fov_delta_bg_pct": round(dbg_pct, 2),
            "cct_from_k": round(sa["cct_k"], 0),
            "cct_to_k": round(sb["cct_k"], 0),
            "delta_cct_k": round(dcct_k, 0),
            "delta_mired": round(dmired, 1),
            "mtf50_from_roi": round(sa["mtf50"], 4),
            "mtf50_to_center": round(mb.mtf50_center, 4),
            "sharpness_step_ratio": round(step_ratio, 3),
            "sharpness_step_grade": step_grade,
            "status": "FAIL" if failures else "PASS",
            "failures": failures,
            "pair_score_10": pair_score,
        })

    udc_health = None
    if front:
        udc_ref_m = None
        if udc_ref_path is not None:
            r_rgb, r_ex = load_image_rgb(udc_ref_path)
            udc_ref_m = analyze_photo(r_rgb, "udc_ref", str(udc_ref_path), r_ex)
        _, f_rgb, f_m = front[0]
        udc_health = _analyze_udc_health(f_rgb, f_m, thr, udc_ref_m)

    scores = [t["pair_score_10"] for t in transitions]
    if udc_health is not None:
        scores.append(udc_health["udc_score_10"])
    overall_score = round(sum(scores) / float(len(scores)), 2) if scores else 0.0
    n_fail = sum(1 for t in transitions if t["status"] == "FAIL") + (1 if (udc_health and udc_health["status"] == "FAIL") else 0)
    return {
        "mode": "multicam",
        "overall_pass": (n_fail == 0 and (len(transitions) > 0 or udc_health is not None)),
        "multicam_score_10": overall_score,
        "thresholds": asdict(thr),
        "lenses": [
            {"lens_id": e["lens_id"], "role": e["role"], "zoom": e["zoom"], "metrics": asdict(m)}
            for e, _, m in loaded
        ],
        "transitions": transitions,
        "udc_health": udc_health,
    }


def format_multicam_markdown(rep: Dict[str, Any]) -> str:
    """Format MultiCam cross-lens consistency report as Markdown."""
    verdict = "PASS" if rep["overall_pass"] else "FAIL"
    lines = [
        f"### MultiCam Cross-Lens Consistency Audit — **{verdict}** (`Score={rep['multicam_score_10']:.2f}/10`)",
        "#### Per-Lens Telemetry",
        "| Lens | Role | Res | MeanY | p5 / p50 / p95 | DR | MTF50 C/K | Corner/Ctr | Noise Y/Dark | HLClip% |",
        "| --- | :---: | :---: | ---: | :---: | ---: | :---: | ---: | :---: | ---: |",
    ]
    for item in rep["lenses"]:
        m = item["metrics"]
        lines.append(
            f"| **{item['lens_id']}** | {item['role']} | {m['width']}x{m['height']} | {m['mean_y']:.1f} "
            f"| {m['p5']:.1f} / {m['p50']:.1f} / {m['p95']:.1f} | {m['dr_stops']:.1f} "
            f"| {m['mtf50_center']:.3f} / {m['mtf50_corner']:.3f} | {m['corner_sharpness_ratio']:.2f} "
            f"| {m['noise_sigma_y']:.2f} / {m['noise_sigma_y_dark']:.2f} | {m['hl_clip_any_ch_pct']:.2f}% |"
        )
    if rep["transitions"]:
        lines += [
            "",
            "#### FOV-Matched Rear Transitions (`0.5x -> 1x -> 2x`)",
            "| Transition | FOV dEV (lin/p50) | FOV dCb/dCr | d(R/G)% / d(B/G)% | dCCT (K / mired) | Sharpness Step | Score/10 | Status |",
            "| --- | :---: | :---: | :---: | :---: | :---: | ---: | --- |",
        ]
        for t in rep["transitions"]:
            st = f"**{t['status']}**" + (": " + ", ".join(t["failures"]) if t["failures"] else "")
            step_s = f"{t['sharpness_step_ratio']:.2f}x ({t['sharpness_step_grade']})" if t["sharpness_step_ratio"] > 0 else "N/A"
            lines.append(
                f"| {t['pair']} | {t['fov_delta_ev_lin_mean']:+.2f} / {t['fov_delta_ev_lin_p50']:+.2f} "
                f"| {t['fov_delta_cb']:+.1f} / {t['fov_delta_cr']:+.1f} "
                f"| {t['fov_delta_rg_pct']:+.1f}% / {t['fov_delta_bg_pct']:+.1f}% "
                f"| {t['delta_cct_k']:+.0f}K ({t['delta_mired']:+.0f}) "
                f"| {step_s} | **{t['pair_score_10']:.2f}** | {st} |"
            )
    if rep["udc_health"]:
        u = rep["udc_health"]
        st = f"**{u['status']}**" + (": " + ", ".join(u["failures"]) if u["failures"] else "")
        dev_ref_s = f"{u['delta_ev_vs_ref']:+.2f}" if u["delta_ev_vs_ref"] is not None else "N/A"
        lines += [
            "",
            "#### Front UDC Health (Haze / Purple-Fringe / Shadow Neutrality)",
            "| Lens | p5 / p50 (Veil) | PurpleHi Excess (%px) | ShadowCast | dEV vs Ref | Score/10 | Status |",
            "| --- | :---: | :---: | ---: | :---: | ---: | --- |",
            f"| **udc** | {u['p5']:.1f} / {u['p50']:.1f} ({u['veil_ratio']:.3f}) "
            f"| {u['purple_hi_excess']:+.4f} ({u['purple_hi_pct']:.2f}%) "
            f"| {u['shadow_cast_norm']:.1f} | {dev_ref_s} "
            f"| **{u['udc_score_10']:.2f}** | {st} |",
        ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Video Stream Objective Audit Engine (--video: 4K60 / 1080p60 / Magnifier Zoom)
# ---------------------------------------------------------------------------

@dataclass
class VideoThresholds:
    max_dt_p99_ratio: float = 1.75
    max_drop_pct: float = 2.0
    max_freeze_pct: float = 5.0
    max_flicker_ev_p95: float = 0.06
    max_flicker_ev_max: float = 0.15
    max_awb_jitter: float = 1.20
    max_af_hunting_cycles: int = 1
    max_zoom_stall_pct: float = 20.0
    max_zoom_jerk_ratio: float = 0.90
    max_zoom_single_jump_ratio: float = 1.12


def _parse_ffprobe_rate(rate_str: str) -> float:
    if not rate_str or rate_str == "0/0":
        return 0.0
    if "/" in rate_str:
        num, den = rate_str.split("/", 1)
        try:
            d = float(den)
            return float(num) / d if d > 0 else 0.0
        except ValueError:
            return 0.0
    try:
        return float(rate_str)
    except ValueError:
        return 0.0


def _probe_video_stream(path: pathlib.Path, max_frames: int = 360) -> Tuple[Dict[str, Any], List[float]]:
    """Use ffprobe to extract stream metadata and exact per-frame pts_time timestamps."""
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        raise RuntimeError("ffprobe is required to inspect video files (install ffmpeg/ffprobe or pass a frame directory)")
    s_cmd = [
        ffprobe, "-v", "error", "-select_streams", "v:0",
        "-show_entries", "stream=width,height,codec_name,avg_frame_rate,r_frame_rate,nb_frames,duration",
        "-of", "json", str(path),
    ]
    sr = subprocess.run(s_cmd, capture_output=True, text=True, check=False)
    if sr.returncode != 0:
        raise RuntimeError(f"ffprobe stream inspection failed on {path}: {sr.stderr.strip()}")
    s_info = (json.loads(sr.stdout).get("streams") or [{}])[0]
    fps_avg = _parse_ffprobe_rate(str(s_info.get("avg_frame_rate", "")))
    fps_r = _parse_ffprobe_rate(str(s_info.get("r_frame_rate", "")))
    declared_fps = fps_avg if fps_avg > 1.0 else (fps_r if fps_r > 1.0 else 30.0)
    meta = {
        "width": int(s_info.get("width") or 0),
        "height": int(s_info.get("height") or 0),
        "codec": str(s_info.get("codec_name") or "unknown"),
        "declared_fps": round(declared_fps, 3),
        "duration_s": float(s_info.get("duration") or 0.0),
    }

    p_cmd = [
        ffprobe, "-v", "error", "-select_streams", "v:0",
        "-show_entries", "frame=best_effort_timestamp_time,pkt_pts_time",
        "-read_intervals", f"%+#{max_frames}",
        "-of", "csv=p=0", str(path),
    ]
    pr = subprocess.run(p_cmd, capture_output=True, text=True, check=False)
    pts: List[float] = []
    if pr.returncode == 0:
        for ln in pr.stdout.splitlines():
            toks = [t.strip() for t in ln.split(",") if t.strip() and t.strip() != "N/A"]
            if toks:
                try:
                    pts.append(float(toks[0]))
                except ValueError:
                    pass
    return meta, pts[:max_frames]


def load_video_frames(
    path: pathlib.Path,
    max_frames: int = 360,
    analyze_width: int = 480,
    target_fps: Optional[float] = None,
) -> Tuple[List[np.ndarray], List[float], Dict[str, Any]]:
    """Load frames + per-frame timestamps from a video file (ffmpeg/ffprobe) or image directory."""
    if path.is_dir():
        exts = {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".webp"}
        files = sorted(p for p in path.iterdir() if p.is_file() and p.suffix.lower() in exts)[:max_frames]
        if len(files) < 2:
            raise RuntimeError(f"Frame directory {path} contains fewer than 2 images")
        frames: List[np.ndarray] = []
        src_w = src_h = 0
        for idx, fp in enumerate(files):
            with Image.open(fp) as im:
                im_rgb = ImageOps.exif_transpose(im).convert("RGB")
                if idx == 0:
                    src_w, src_h = im_rgb.size
                if analyze_width > 0 and im_rgb.width > analyze_width:
                    nh = max(32, int(round(im_rgb.height * (analyze_width / float(im_rgb.width)))) & ~1)
                    im_rgb = im_rgb.resize((analyze_width, nh), Image.Resampling.BILINEAR)
                frames.append(np.asarray(im_rgb, dtype=np.uint8))
        ts_path = path / "timestamps.json"
        fps_use = float(target_fps) if (target_fps and target_fps > 0) else 60.0
        if ts_path.exists():
            raw_ts = json.loads(ts_path.read_text(encoding="utf-8"))
            ts_list = [float(x) for x in raw_ts][: len(frames)]
        else:
            ts_list = [i / fps_use for i in range(len(frames))]
        meta = {
            "width": src_w,
            "height": src_h,
            "codec": "image_sequence",
            "declared_fps": round(fps_use, 3),
            "duration_s": round(ts_list[-1] - ts_list[0], 3) if len(ts_list) >= 2 else 0.0,
        }
        return frames, ts_list, meta

    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise RuntimeError("ffmpeg is required to decode video files")
    meta, pts = _probe_video_stream(path, max_frames=max_frames)
    src_w = meta["width"]
    src_h = meta["height"]
    if src_w <= 0 or src_h <= 0:
        raise RuntimeError(f"Could not determine video dimensions for {path}")
    out_w = min(src_w, analyze_width) if analyze_width > 0 else src_w
    out_w = max(32, out_w & ~1)
    out_h = max(32, int(round(src_h * (out_w / float(src_w)))) & ~1)

    cmd = [
        ffmpeg, "-v", "error", "-i", str(path),
        "-vsync", "0",
        "-vframes", str(max_frames),
        "-vf", f"scale={out_w}:{out_h}:flags=bilinear",
        "-f", "rawvideo", "-pix_fmt", "rgb24", "pipe:1",
    ]
    res = subprocess.run(cmd, capture_output=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"ffmpeg decode failed for {path}: {res.stderr.decode('utf-8', 'replace').strip()}")
    frame_bytes = out_w * out_h * 3
    n_dec = len(res.stdout) // frame_bytes
    if n_dec < 2:
        raise RuntimeError(f"Decoded fewer than 2 frames from {path}")
    buf = np.frombuffer(res.stdout[: n_dec * frame_bytes], dtype=np.uint8).reshape(n_dec, out_h, out_w, 3)
    frames = [buf[i].copy() for i in range(n_dec)]
    fps_use = float(target_fps) if (target_fps and target_fps > 0) else float(meta["declared_fps"] or 30.0)
    if len(pts) < n_dec:
        pts = [i / fps_use for i in range(n_dec)]
    else:
        pts = pts[:n_dec]
    return frames, pts, meta


class _LogPolarZoomTracker:
    """Fast bilinear log-polar sampler + radial phase-correlation zoom ratio estimator."""

    def __init__(self, h: int, w: int, n_r: int = 128, n_th: int = 64):
        self.h = h
        self.w = w
        self.n_r = n_r
        self.n_th = n_th
        r_min = max(4.0, 0.06 * min(h, w))
        r_max = max(r_min + 8.0, 0.46 * min(h, w))
        self.d_log_r = math.log(r_max / r_min) / float(n_r - 1)
        radii = np.exp(np.linspace(math.log(r_min), math.log(r_max), n_r, dtype=np.float32))
        thetas = np.linspace(0.0, 2.0 * math.pi, n_th, endpoint=False, dtype=np.float32)
        cy = (h - 1) * 0.5
        cx = (w - 1) * 0.5
        yy = cy + radii[:, None] * np.sin(thetas[None, :])
        xx = cx + radii[:, None] * np.cos(thetas[None, :])
        self.y0 = np.clip(np.floor(yy).astype(np.int32), 0, h - 2)
        self.x0 = np.clip(np.floor(xx).astype(np.int32), 0, w - 2)
        self.wy = (yy - self.y0).astype(np.float32)
        self.wx = (xx - self.x0).astype(np.float32)
        self.win = np.hanning(n_r - 1).astype(np.float32)[:, None]

    def sample_radial_grad(self, y_plane: np.ndarray) -> np.ndarray:
        v00 = y_plane[self.y0, self.x0]
        v01 = y_plane[self.y0, self.x0 + 1]
        v10 = y_plane[self.y0 + 1, self.x0]
        v11 = y_plane[self.y0 + 1, self.x0 + 1]
        lp = (
            v00 * (1.0 - self.wy) * (1.0 - self.wx)
            + v01 * (1.0 - self.wy) * self.wx
            + v10 * self.wy * (1.0 - self.wx)
            + v11 * self.wy * self.wx
        )
        # Radial derivative removes DC illumination / AE flicker bias cleanly
        dl = np.diff(lp, axis=0)
        dl = dl - np.mean(dl, axis=0, keepdims=True)
        return dl * self.win

    def estimate_log_zoom(self, g0: np.ndarray, g1: np.ndarray) -> Tuple[float, float]:
        """Return (log(z_t / z_{t-1}), correlation_peak) via 1D radial FFT phase correlation."""
        f0 = np.fft.rfft(g0, axis=0)
        f1 = np.fft.rfft(g1, axis=0)
        cross = np.sum(f1 * np.conj(f0), axis=1)
        mag = np.abs(cross)
        if float(np.max(mag)) < 1e-6:
            return 0.0, 0.0
        cps = cross / (mag + 1e-6)
        corr = np.fft.irfft(cps, n=g0.shape[0])
        n = corr.size
        max_shift = min(24, n // 4)
        # Search only physically plausible shifts [-max_shift .. +max_shift]
        idxs = list(range(0, max_shift + 1)) + list(range(n - max_shift, n))
        best_i = max(idxs, key=lambda idx: float(corr[idx]))
        peak = float(corr[best_i])
        # Parabolic sub-bin refinement
        c_prev = float(corr[(best_i - 1) % n])
        c_mid = peak
        c_next = float(corr[(best_i + 1) % n])
        denom = c_prev - 2.0 * c_mid + c_next
        sub = float(np.clip(0.5 * (c_prev - c_next) / denom, -0.5, 0.5)) if abs(denom) > 1e-9 else 0.0
        signed = float(best_i - n) if best_i > n // 2 else float(best_i)
        return (signed + sub) * self.d_log_r, peak


def _count_af_hunting(sharp_series: np.ndarray) -> Tuple[int, int]:
    """Count significant peak/trough sharpness reversals (>=10% relative swing)."""
    n = sharp_series.size
    if n < 5:
        return 0, 0
    med = float(np.median(sharp_series))
    if med <= 1e-5:
        return 0, 0
    # Light 3-point smooth to reject single-frame shot noise
    sm = np.convolve(np.pad(sharp_series, 1, mode="edge"), [0.25, 0.5, 0.25], mode="valid")
    swing_thr = 0.10 * med
    direction = 0  # +1 rising, -1 falling
    ext_val = float(sm[0])
    reversals = 0
    for v in sm[1:]:
        vf = float(v)
        if direction == 0:
            if vf >= ext_val + swing_thr:
                direction = 1
                ext_val = vf
            elif vf <= ext_val - swing_thr:
                direction = -1
                ext_val = vf
        elif direction == 1:
            if vf > ext_val:
                ext_val = vf
            elif vf <= ext_val - swing_thr:
                direction = -1
                ext_val = vf
                reversals += 1
        else:
            if vf < ext_val:
                ext_val = vf
            elif vf >= ext_val + swing_thr:
                direction = 1
                ext_val = vf
                reversals += 1
    return reversals, reversals // 2


def analyze_video_frames(
    frames: Sequence[np.ndarray],
    timestamps_s: Sequence[float],
    target_fps: float = 60.0,
    thresholds: Optional[VideoThresholds] = None,
    video_mode: str = "standard",
    stream_meta: Optional[Dict[str, Any]] = None,
    source_path: str = "",
) -> Dict[str, Any]:
    """Compute objective pacing, AE flicker, AF hunting & stepless zoom smoothness metrics."""
    thr = thresholds or VideoThresholds()
    n = len(frames)
    if n < 2:
        raise ValueError("analyze_video_frames requires at least 2 frames")
    pts = np.asarray(timestamps_s[:n], dtype=np.float64)
    dts_ms = np.diff(pts) * 1000.0
    pos_dts = dts_ms[dts_ms > 0.01]
    nom_ms = 1000.0 / max(target_fps, 1.0)
    if pos_dts.size > 0:
        dt_mean = float(np.mean(pos_dts))
        dt_std = float(np.std(pos_dts))
        dt_p50 = float(np.percentile(pos_dts, 50.0))
        dt_p95 = float(np.percentile(pos_dts, 95.0))
        dt_p99 = float(np.percentile(pos_dts, 99.0))
        dt_max = float(np.max(pos_dts))
        eff_fps = 1000.0 / max(dt_mean, 1e-3)
        dropped = int(np.sum(np.maximum(0, np.rint(pos_dts / nom_ms).astype(np.int64) - 1)[pos_dts > 1.55 * nom_ms]))
        drop_pct = 100.0 * dropped / float(max(n + dropped - 1, 1))
    else:
        dt_mean = dt_p50 = dt_p95 = dt_p99 = dt_max = nom_ms
        dt_std = 0.0
        eff_fps = target_fps
        dropped = 0
        drop_pct = 0.0

    h, w = frames[0].shape[:2]
    cy0, cy1 = int(0.20 * h), int(0.80 * h)
    cx0, cx1 = int(0.20 * w), int(0.80 * w)
    tracker = _LogPolarZoomTracker(h, w)

    lin_means = np.zeros(n, dtype=np.float64)
    cb_means = np.zeros(n, dtype=np.float64)
    cr_means = np.zeros(n, dtype=np.float64)
    sharp_norm = np.zeros(n, dtype=np.float64)
    frame_mad = np.zeros(n - 1, dtype=np.float64)
    log_zooms = np.zeros(n - 1, dtype=np.float64)
    zoom_peaks = np.zeros(n - 1, dtype=np.float64)

    prev_y: Optional[np.ndarray] = None
    prev_lp: Optional[np.ndarray] = None
    for i, rgb in enumerate(frames):
        y, cb, cr = rgb_to_ycbcr_bt601(rgb)
        lin = srgb_to_linear(rgb.astype(np.float32) / 255.0)
        lin_y = 0.2126 * lin[:, :, 0] + 0.7152 * lin[:, :, 1] + 0.0722 * lin[:, :, 2]
        lin_means[i] = max(float(np.mean(lin_y)), 1e-5)
        cb_means[i] = float(np.mean(cb))
        cr_means[i] = float(np.mean(cr))

        yc = y[cy0:cy1, cx0:cx1]
        _, _, mag = _sobel_gradients(yc)
        sharp_norm[i] = float(np.mean(mag)) / max(float(np.std(yc)), 4.0)

        cur_lp = tracker.sample_radial_grad(y)
        if prev_y is not None and prev_lp is not None:
            mad = float(np.mean(np.abs(y - prev_y)))
            frame_mad[i - 1] = mad
            if mad < 0.35:
                log_zooms[i - 1] = 0.0
                zoom_peaks[i - 1] = 1.0
            else:
                lz, pk = tracker.estimate_log_zoom(prev_lp, cur_lp)
                log_zooms[i - 1] = lz if pk >= 0.08 else 0.0
                zoom_peaks[i - 1] = pk
        prev_y = y
        prev_lp = cur_lp

    # Duplicate/frozen frame detection (only meaningful when clip actually contains motion/zoom;
    # use p90 / max so severe >75% stutter holds still recognize that the clip is non-static!)
    clip_has_motion = bool(
        frame_mad.size > 0
        and (float(np.percentile(frame_mad, 90.0)) >= 1.2 or float(np.max(frame_mad)) >= 3.0)
    )
    frozen_dups = int(np.sum(frame_mad < 0.35)) if clip_has_motion else 0
    freeze_pct = 100.0 * frozen_dups / float(max(n - 1, 1))
    hitch_intervals = int(np.sum((dts_ms > 1.55 * nom_ms) | ((frame_mad < 0.35) if clip_has_motion else False)))
    hitch_pct = 100.0 * hitch_intervals / float(max(n - 1, 1))

    # AE exposure flicker & AWB jitter via high-pass 2nd-difference (immune to smooth pans/ramps)
    log2_luma = np.log2(lin_means)
    if n >= 3:
        hp_ev = log2_luma[1:-1] - 0.5 * (log2_luma[:-2] + log2_luma[2:])
        flicker_rms = float(np.sqrt(np.mean(hp_ev ** 2)))
        flicker_p95 = float(np.percentile(np.abs(hp_ev), 95.0))
        flicker_max = float(np.max(np.abs(hp_ev)))
        hp_cb = cb_means[1:-1] - 0.5 * (cb_means[:-2] + cb_means[2:])
        hp_cr = cr_means[1:-1] - 0.5 * (cr_means[:-2] + cr_means[2:])
        awb_jitter = float(math.hypot(float(np.sqrt(np.mean(hp_cb ** 2))), float(np.sqrt(np.mean(hp_cr ** 2)))))
    else:
        flicker_rms = flicker_p95 = flicker_max = awb_jitter = 0.0

    # AF hunting / focus breathing
    af_reversals, af_cycles = _count_af_hunting(sharp_norm)
    sharp_med = float(np.median(sharp_norm))
    sharp_min_ratio = float(np.min(sharp_norm)) / max(sharp_med, 1e-5)

    # Continuous zoom ramp smoothness (Magnifier rapid slider drag & pinch zoom)
    cum_log_z = np.concatenate([[0.0], np.cumsum(log_zooms)])
    zoom_span = float(math.exp(float(np.max(cum_log_z) - np.min(cum_log_z))))
    # Identify active zoom intervals (where local 5-frame window has net zoom velocity)
    win_k = min(5, max(1, log_zooms.size))
    local_v = np.convolve(np.abs(log_zooms), np.ones(win_k) / float(win_k), mode="same")
    active_mask = local_v >= 0.004
    zoom_active = bool(zoom_span >= 1.15 or (video_mode == "zoom_ramp" and int(np.sum(active_mask)) >= 4))

    if zoom_active and int(np.sum(active_mask)) >= 4:
        act_v = log_zooms[active_mask]
        abs_act = np.abs(act_v)
        zoom_stall_pct = 100.0 * float(np.mean(abs_act < 0.0025))
        nonzero_v = abs_act[abs_act >= 0.0025]
        med_step = float(np.median(nonzero_v)) if nonzero_v.size > 0 else 0.0
        jerk = np.abs(np.diff(act_v)) if act_v.size >= 2 else np.zeros(1)
        jerk_p95 = float(np.percentile(jerk, 95.0))
        jerk_ratio = jerk_p95 / max(float(np.mean(abs_act)), 0.004)
        max_jump_ratio = float(math.exp(float(np.max(abs_act))))
        # 0..10 smoothness score (10 = perfectly stepless; drops on stalls/jerks)
        s_stall = float(np.clip(10.0 - max(0.0, zoom_stall_pct - 5.0) * 0.22, 0.0, 10.0))
        s_jerk = float(np.clip(10.0 - max(0.0, jerk_ratio - 0.30) * 6.0, 0.0, 10.0))
        zoom_smoothness_10 = round(0.55 * s_stall + 0.45 * s_jerk, 2)
    else:
        zoom_stall_pct = 0.0
        med_step = 0.0
        jerk_ratio = 0.0
        max_jump_ratio = 1.0
        zoom_smoothness_10 = 10.0

    # Gates & composite score
    failures: List[str] = []
    if dt_p99 > thr.max_dt_p99_ratio * nom_ms:
        failures.append(f"FRAME_PACING_JITTER(p99={dt_p99:.1f}ms>{thr.max_dt_p99_ratio * nom_ms:.1f}ms)")
    if drop_pct > thr.max_drop_pct:
        failures.append(f"FRAME_DROPS({dropped}f/{drop_pct:.1f}%>{thr.max_drop_pct:.1f}%)")
    if freeze_pct > thr.max_freeze_pct:
        failures.append(f"FROZEN_STUTTER({frozen_dups}f/{freeze_pct:.1f}%>{thr.max_freeze_pct:.1f}%)")
    if flicker_p95 > thr.max_flicker_ev_p95 or flicker_max > thr.max_flicker_ev_max:
        failures.append(f"AE_FLICKER(p95={flicker_p95:.3f}EV,max={flicker_max:.3f}EV)")
    if awb_jitter > thr.max_awb_jitter:
        failures.append(f"AWB_FLICKER(rms={awb_jitter:.2f}>{thr.max_awb_jitter:.2f})")
    if af_cycles > thr.max_af_hunting_cycles:
        failures.append(f"AF_HUNTING(cycles={af_cycles}>{thr.max_af_hunting_cycles})")
    if zoom_active:
        if zoom_stall_pct > thr.max_zoom_stall_pct:
            failures.append(f"ZOOM_STEPPED_STALL({zoom_stall_pct:.1f}%>{thr.max_zoom_stall_pct:.1f}%)")
        if jerk_ratio > thr.max_zoom_jerk_ratio:
            failures.append(f"ZOOM_JERK_HITCH(jerk={jerk_ratio:.2f}>{thr.max_zoom_jerk_ratio:.2f})")
        if max_jump_ratio > thr.max_zoom_single_jump_ratio and math.exp(med_step) < 1.05:
            failures.append(f"ZOOM_STEP_JUMP(max={max_jump_ratio:.2f}x)")

    s_pace = float(np.clip(10.0 - max(0.0, dt_p99 / nom_ms - 1.15) * 4.5 - drop_pct * 0.8 - freeze_pct * 0.4, 0.0, 10.0))
    s_ae = float(np.clip(10.0 - flicker_p95 * 60.0 - max(0.0, awb_jitter - 0.3) * 3.0, 0.0, 10.0))
    s_af = float(np.clip(10.0 - af_cycles * 3.0, 0.0, 10.0))
    subs = {
        "pacing": round(s_pace, 2),
        "ae_awb_stability": round(s_ae, 2),
        "af_stability": round(s_af, 2),
        "zoom_smoothness": zoom_smoothness_10,
    }
    score_10 = round(sum(subs.values()) / float(len(subs)), 2)

    return {
        "mode": "video",
        "video_mode": video_mode,
        "path": source_path,
        "stream": stream_meta or {"width": w, "height": h, "codec": "array", "declared_fps": target_fps},
        "frames_analyzed": n,
        "target_fps": round(target_fps, 3),
        "effective_fps": round(eff_fps, 2),
        "dt_mean_ms": round(dt_mean, 2),
        "dt_std_ms": round(dt_std, 2),
        "dt_p50_ms": round(dt_p50, 2),
        "dt_p95_ms": round(dt_p95, 2),
        "dt_p99_ms": round(dt_p99, 2),
        "dt_max_ms": round(dt_max, 2),
        "dropped_frames": dropped,
        "drop_pct": round(drop_pct, 2),
        "frozen_dup_frames": frozen_dups,
        "freeze_pct": round(freeze_pct, 2),
        "hitch_pct": round(hitch_pct, 2),
        "flicker_ev_rms": round(flicker_rms, 4),
        "flicker_ev_p95": round(flicker_p95, 4),
        "flicker_ev_max": round(flicker_max, 4),
        "awb_jitter_cb_cr": round(awb_jitter, 3),
        "sharpness_median": round(sharp_med, 4),
        "sharpness_min_ratio": round(sharp_min_ratio, 3),
        "af_hunting_reversals": af_reversals,
        "af_hunting_cycles": af_cycles,
        "zoom_active": zoom_active,
        "zoom_span_ratio": round(zoom_span, 3),
        "zoom_stall_pct": round(zoom_stall_pct, 2),
        "zoom_jerk_ratio": round(jerk_ratio, 3),
        "zoom_max_step_ratio": round(max_jump_ratio, 3),
        "zoom_step_smoothness_10": zoom_smoothness_10,
        "subscores": subs,
        "video_score_10": score_10,
        "overall_pass": len(failures) == 0,
        "failures": failures,
    }


def evaluate_video(
    video_path: pathlib.Path,
    target_fps: Optional[float] = None,
    max_frames: int = 360,
    analyze_width: int = 480,
    video_mode: str = "standard",
    thresholds: Optional[VideoThresholds] = None,
) -> Dict[str, Any]:
    """Load and objectively audit a video file or frame directory."""
    frames, pts, meta = load_video_frames(
        video_path, max_frames=max_frames, analyze_width=analyze_width, target_fps=target_fps
    )
    fps_use = float(target_fps) if (target_fps and target_fps > 0) else float(meta.get("declared_fps") or 30.0)
    return analyze_video_frames(
        frames,
        pts,
        target_fps=fps_use,
        thresholds=thresholds,
        video_mode=video_mode,
        stream_meta=meta,
        source_path=str(video_path),
    )


def format_video_markdown(rep: Dict[str, Any]) -> str:
    """Format video objective audit report as Markdown."""
    verdict = "PASS" if rep["overall_pass"] else f"FAIL ({len(rep['failures'])} issue(s))"
    st = rep["stream"]
    z_info = (
        f"span={rep['zoom_span_ratio']:.2f}x, stall={rep['zoom_stall_pct']:.1f}%, jerk={rep['zoom_jerk_ratio']:.2f} ({rep['zoom_step_smoothness_10']:.1f}/10)"
        if rep["zoom_active"]
        else "static (10.0/10)"
    )
    flags = ", ".join(rep["failures"]) if rep["failures"] else "none"
    lines = [
        f"### Video Stream Objective Audit — **{verdict}** (`Score={rep['video_score_10']:.2f}/10`, mode=`{rep['video_mode']}`)",
        "| Stream | Frames | FPS (Eff/Tgt) | dt p50/p95/p99 (ms) | Drops / Freeze | Flicker EV (p95/max) | AWB Jitter | AF Hunt | Zoom Smoothness | Flags |",
        "| --- | ---: | :---: | :---: | :---: | :---: | ---: | :---: | :---: | --- |",
        f"| {st.get('width', 0)}x{st.get('height', 0)} {st.get('codec', '')} | {rep['frames_analyzed']} "
        f"| {rep['effective_fps']:.1f} / {rep['target_fps']:.1f} "
        f"| {rep['dt_p50_ms']:.1f} / {rep['dt_p95_ms']:.1f} / {rep['dt_p99_ms']:.1f} "
        f"| {rep['dropped_frames']} ({rep['drop_pct']:.1f}%) / {rep['frozen_dup_frames']} ({rep['freeze_pct']:.1f}%) "
        f"| {rep['flicker_ev_p95']:.3f} / {rep['flicker_ev_max']:.3f} "
        f"| {rep['awb_jitter_cb_cr']:.2f} | {rep['af_hunting_cycles']} cyc | {z_info} | {flags} |",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Portrait Bokeh & Edge-Matting Objective Audit Engine (--portrait)
# ---------------------------------------------------------------------------

@dataclass
class PortraitThresholds:
    min_bokeh_separation: float = 1.60
    min_fg_retention: float = 0.80
    max_halo_width_px: float = 6.0
    max_edge_bleed_dn: float = 14.0
    max_skin_delta_norm: float = 5.5
    min_skin_hue_deg: float = 100.0
    max_skin_hue_deg: float = 162.0
    max_skin_chroma: float = 44.0


def _box_sum_bool(mask: np.ndarray, radius: int) -> np.ndarray:
    """Exact O(H*W) 2D box sum over (2*radius+1)x(2*radius+1) window using integral image."""
    if radius <= 0:
        return mask.astype(np.int32)
    h, w = mask.shape
    r = int(radius)
    # Pad by clamping edge values
    pad = np.pad(mask.astype(np.int32), ((r, r), (r, r)), mode="edge")
    # Horizontal prefix sum
    csx = np.cumsum(np.pad(pad, ((0, 0), (1, 0)), mode="constant"), axis=1)
    hs = csx[:, 2 * r + 1 :] - csx[:, : -(2 * r + 1)]
    # Vertical prefix sum
    csy = np.cumsum(np.pad(hs, ((1, 0), (0, 0)), mode="constant"), axis=0)
    return csy[2 * r + 1 :, :] - csy[: -(2 * r + 1), :]


def _morph_dilate(mask: np.ndarray, radius: int) -> np.ndarray:
    if radius <= 0:
        return mask.astype(bool)
    return _box_sum_bool(mask, radius) > 0


def _morph_erode(mask: np.ndarray, radius: int) -> np.ndarray:
    if radius <= 0:
        return mask.astype(bool)
    side = 2 * int(radius) + 1
    return _box_sum_bool(mask, radius) >= (side * side)


def _block_sharpness_map(y: np.ndarray, block: int = 16) -> np.ndarray:
    """Compute contrast-aware local gradient sharpness per block, upsampled back to HxW."""
    h, w = y.shape
    _, _, mag = _sobel_gradients(y)
    nh, nw = max(1, h // block), max(1, w // block)
    m_blk = mag[: nh * block, : nw * block].reshape(nh, block, nw, block).mean(axis=(1, 3))
    up = np.repeat(np.repeat(m_blk, block, axis=0), block, axis=1)
    if up.shape[0] < h or up.shape[1] < w:
        up = np.pad(up, ((0, h - up.shape[0]), (0, w - up.shape[1])), mode="edge")
    return up[:h, :w]


def _estimate_portrait_fg_mask(
    rgb: np.ndarray,
    sharp_rgb: Optional[np.ndarray] = None,
    mask_arr: Optional[np.ndarray] = None,
) -> Tuple[np.ndarray, str]:
    """Return (binary FG mask, mask_source) from explicit matte, paired sharp photo, or single-frame."""
    h, w = rgb.shape[:2]
    if mask_arr is not None:
        m = mask_arr.astype(np.float32)
        if m.ndim == 3:
            m = m[:, :, 0]
        if m.shape != (h, w):
            m = np.asarray(
                Image.fromarray(np.clip(m, 0, 255).astype(np.uint8)).resize((w, h), Image.Resampling.BILINEAR),
                dtype=np.float32,
            )
        if float(np.max(m)) > 1.5:
            m = m / 255.0
        return m >= 0.5, "explicit_mask"

    y, cb, cr = rgb_to_ycbcr_bt601(rgb)
    sm_p = _block_sharpness_map(y, block=16)

    if sharp_rgb is not None:
        sr = sharp_rgb
        if sr.shape[:2] != (h, w):
            sr = np.asarray(Image.fromarray(sr).resize((w, h), Image.Resampling.BILINEAR), dtype=np.uint8)
        ys, _, _ = rgb_to_ycbcr_bt601(sr)
        sm_s = _block_sharpness_map(ys, block=16)
        # Blocks that kept high sharpness vs unblurred reference are foreground; strongly blurred are BG
        textured = sm_s >= max(4.0, float(np.percentile(sm_s, 35.0)))
        ratio = sm_p / np.maximum(sm_s, 1.0)
        fg = textured & (ratio >= 0.65)
        if int(np.sum(fg)) >= int(0.03 * h * w) and int(np.sum(~fg)) >= int(0.05 * h * w):
            # Close small internal flat holes inside foreground subject
            fg = _morph_erode(_morph_dilate(fg, 12), 12)
            return fg, "paired_sharp_ratio"

    # Single-frame automatic center-weighted sharp/skin foreground estimation
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    cy, cx = 0.52 * h, 0.50 * w
    center_prior = (((yy - cy) / (0.38 * h)) ** 2 + ((xx - cx) / (0.30 * w)) ** 2) <= 1.0
    skin = (y >= 40.0) & (cb >= 77.0) & (cb <= 127.0) & (cr >= 133.0) & (cr <= 173.0)
    # Compare inner sharpness against outer margin sharpness
    outer_bg = ~(((yy - cy) / (0.44 * h)) ** 2 + ((xx - cx) / (0.38 * w)) ** 2 <= 1.0)
    bg_ref_s = float(np.percentile(sm_p[outer_bg], 65.0)) if np.any(outer_bg) else float(np.median(sm_p))
    sharp_fg = center_prior & ((sm_p >= max(bg_ref_s * 1.35, 6.0)) | skin)
    if int(np.sum(sharp_fg)) >= int(0.04 * h * w):
        fg = _morph_erode(_morph_dilate(sharp_fg, 10), 10)
        return fg, "auto_single_frame"
    return center_prior, "center_ellipse_fallback"


def evaluate_portrait(
    portrait_path: pathlib.Path,
    sharp_path: Optional[pathlib.Path] = None,
    mask_path: Optional[pathlib.Path] = None,
    ref_path: Optional[pathlib.Path] = None,
    thresholds: Optional[PortraitThresholds] = None,
) -> Dict[str, Any]:
    """Objectively audit portrait bokeh separation, hairline halo/bleed & skin-tone fidelity."""
    thr = thresholds or PortraitThresholds()
    rgb, _ = load_image_rgb(portrait_path)
    sharp_rgb: Optional[np.ndarray] = None
    if sharp_path is not None:
        sharp_rgb, _ = load_image_rgb(sharp_path)
        if sharp_rgb.shape[:2] != rgb.shape[:2]:
            sharp_rgb = np.asarray(
                Image.fromarray(sharp_rgb).resize((rgb.shape[1], rgb.shape[0]), Image.Resampling.BILINEAR),
                dtype=np.uint8,
            )
    ref_rgb: Optional[np.ndarray] = None
    if ref_path is not None:
        ref_rgb, _ = load_image_rgb(ref_path)
    mask_arr: Optional[np.ndarray] = None
    if mask_path is not None:
        with Image.open(mask_path) as mim:
            mask_arr = np.asarray(ImageOps.exif_transpose(mim).convert("L"), dtype=np.uint8)

    # Cap analysis resolution to <= 960px long edge for fast O(H*W) concentric halo analysis
    h0, w0 = rgb.shape[:2]
    scale = 1.0
    if max(h0, w0) > 960:
        scale = 960.0 / float(max(h0, w0))
        nw, nh = max(64, int(round(w0 * scale))), max(64, int(round(h0 * scale)))
        rgb = np.asarray(Image.fromarray(rgb).resize((nw, nh), Image.Resampling.BILINEAR), dtype=np.uint8)
        if sharp_rgb is not None:
            sharp_rgb = np.asarray(Image.fromarray(sharp_rgb).resize((nw, nh), Image.Resampling.BILINEAR), dtype=np.uint8)
        if mask_arr is not None:
            mask_arr = np.asarray(Image.fromarray(mask_arr).resize((nw, nh), Image.Resampling.BILINEAR), dtype=np.uint8)

    h, w = rgb.shape[:2]
    fg_mask, mask_src = _estimate_portrait_fg_mask(rgb, sharp_rgb=sharp_rgb, mask_arr=mask_arr)
    y, cb, cr = rgb_to_ycbcr_bt601(rgb)
    _, _, mag = _sobel_gradients(y)

    fg_core = _morph_erode(fg_mask, 4)
    if int(np.sum(fg_core)) < 64:
        fg_core = fg_mask
    bg_far = ~_morph_dilate(fg_mask, 16)
    if int(np.sum(bg_far)) < 64:
        bg_far = ~fg_mask

    # 1. Foreground vs Background Bokeh Separation
    fg_sharp = float(np.percentile(mag[fg_core], 85.0)) if np.any(fg_core) else 0.0
    bg_sharp = float(np.percentile(mag[bg_far], 85.0)) if np.any(bg_far) else 1.0
    bokeh_sep = fg_sharp / max(bg_sharp, 0.5)

    fg_retention: Optional[float] = None
    if sharp_rgb is not None:
        ys, _, _ = rgb_to_ycbcr_bt601(sharp_rgb)
        _, _, mag_s = _sobel_gradients(ys)
        fg_sharp_s = float(np.percentile(mag_s[fg_core], 85.0)) if np.any(fg_core) else 1.0
        fg_retention = fg_sharp / max(fg_sharp_s, 0.5)

    # 2. Boundary Hair/Glasses Halo Width & Color Bleed
    rgb_f = rgb.astype(np.float32)
    fg_mean_rgb = rgb_f[fg_core].mean(axis=0) if np.any(fg_core) else np.zeros(3, dtype=np.float32)
    bg_mean_rgb = rgb_f[bg_far].mean(axis=0) if np.any(bg_far) else np.zeros(3, dtype=np.float32)
    fg_bg_vec = fg_mean_rgb - bg_mean_rgb
    fg_bg_norm = float(np.linalg.norm(fg_bg_vec))

    halo_rings = 0
    max_bleed_dn = 0.0
    inner_bleed_px = 0
    prev_dil = fg_mask
    for d in range(1, 17):
        cur_dil = _morph_dilate(fg_mask, d)
        ring = cur_dil & (~prev_dil)
        prev_dil = cur_dil
        if int(np.sum(ring)) < 16:
            continue
        if sharp_rgb is not None:
            # Paired mode: compare outer ring color pull toward FG vs sharp ground truth!
            sh_f = sharp_rgb.astype(np.float32)
            diff_p = rgb_f[ring].mean(axis=0) - bg_mean_rgb
            diff_s = sh_f[ring].mean(axis=0) - sh_f[bg_far].mean(axis=0)
            bleed = float(np.linalg.norm(diff_p - diff_s))
        else:
            # Single-frame mode: foreground-ward color pull + bright rim overshoot
            ring_rgb = rgb_f[ring].mean(axis=0)
            delta_vec = ring_rgb - bg_mean_rgb
            pull = float(np.dot(delta_vec, fg_bg_vec) / max(fg_bg_norm, 1.0)) if fg_bg_norm >= 12.0 else 0.0
            bright_over = max(0.0, float(np.mean(y[ring])) - max(float(np.mean(y[fg_core])), float(np.mean(y[bg_far]))))
            bleed = max(pull, bright_over)
        if d >= 2:
            max_bleed_dn = max(max_bleed_dn, bleed)
            if bleed > 8.0 and (fg_bg_norm < 12.0 or bleed > 0.12 * fg_bg_norm):
                halo_rings += 1

    if sharp_rgb is not None:
        # Check inner FG boundary for bokeh eating into hair/glasses
        sh_f = sharp_rgb.astype(np.float32)
        prev_er = fg_mask
        for d in range(1, 11):
            cur_er = _morph_erode(fg_mask, d)
            in_ring = prev_er & (~cur_er)
            prev_er = cur_er
            if int(np.sum(in_ring)) < 16:
                continue
            p75_err = float(np.percentile(np.mean(np.abs(rgb_f[in_ring] - sh_f[in_ring]), axis=1), 75.0))
            if p75_err > 10.0:
                inner_bleed_px += 1

    halo_width_px = float(halo_rings + inner_bleed_px) / max(scale, 1e-3)

    # 3. Skin-Tone Fidelity inside Foreground
    # When aligned sharp_rgb is present, anchor the skin ROI on sharp_rgb so severe green/blue
    # portrait skin casts cannot escape detection by falling outside the candidate YCbCr skin gamut!
    skin_ref_cb: Optional[float] = None
    skin_ref_cr: Optional[float] = None
    if sharp_rgb is not None:
        ys_s, cbs_s, crs_s = rgb_to_ycbcr_bt601(sharp_rgb)
        skin_mask = fg_core & (ys_s >= 40.0) & (cbs_s >= 77.0) & (cbs_s <= 127.0) & (crs_s >= 133.0) & (crs_s <= 173.0)
        if int(np.sum(skin_mask)) >= 32:
            skin_ref_cb = float(np.mean(cbs_s[skin_mask]))
            skin_ref_cr = float(np.mean(crs_s[skin_mask]))
    else:
        skin_mask = fg_core & (y >= 40.0) & (cb >= 77.0) & (cb <= 127.0) & (cr >= 133.0) & (cr <= 173.0)
    if int(np.sum(skin_mask)) < 32:
        skin_mask = fg_core & (y >= 40.0) & (cb >= 77.0) & (cb <= 127.0) & (cr >= 133.0) & (cr <= 173.0)

    skin_cnt = int(np.sum(skin_mask))
    skin_pct = 100.0 * skin_cnt / float(max(int(np.sum(fg_core)), 1))
    skin_delta_norm: Optional[float] = None
    if skin_cnt >= 32:
        skin_cb = float(np.mean(cb[skin_mask]))
        skin_cr = float(np.mean(cr[skin_mask]))
        skin_hue_deg = float(math.degrees(math.atan2(skin_cr - 128.0, skin_cb - 128.0)))
        if skin_hue_deg < 0.0:
            skin_hue_deg += 360.0
        skin_chroma = float(math.hypot(skin_cb - 128.0, skin_cr - 128.0))
        if ref_rgb is not None:
            yr, cbr, crr = rgb_to_ycbcr_bt601(ref_rgb)
            rmask = (yr >= 40.0) & (cbr >= 77.0) & (cbr <= 127.0) & (crr >= 133.0) & (crr <= 173.0)
            if int(np.sum(rmask)) >= 32:
                skin_delta_norm = float(math.hypot(skin_cb - float(np.mean(cbr[rmask])), skin_cr - float(np.mean(crr[rmask]))))
        elif skin_ref_cb is not None and skin_ref_cr is not None:
            skin_delta_norm = float(math.hypot(skin_cb - skin_ref_cb, skin_cr - skin_ref_cr))
    else:
        skin_cb = skin_cr = 128.0
        skin_hue_deg = 130.0
        skin_chroma = 0.0

    # Gates & Subscores
    failures: List[str] = []
    if bokeh_sep < thr.min_bokeh_separation:
        failures.append(f"WEAK_BOKEH_SEPARATION({bokeh_sep:.2f}<{thr.min_bokeh_separation:.2f})")
    if fg_retention is not None and fg_retention < thr.min_fg_retention:
        failures.append(f"FG_SUBJECT_OVERBLURRED({fg_retention:.2f}<{thr.min_fg_retention:.2f})")
    if halo_width_px > thr.max_halo_width_px or max_bleed_dn > thr.max_edge_bleed_dn:
        failures.append(f"MATTE_HALO_BLEED(w={halo_width_px:.1f}px,bleed={max_bleed_dn:.1f}DN)")
    if skin_cnt >= 32:
        if skin_hue_deg < thr.min_skin_hue_deg or skin_hue_deg > thr.max_skin_hue_deg or skin_chroma > thr.max_skin_chroma:
            failures.append(f"SKIN_TONE_CAST(hue={skin_hue_deg:.1f}deg,sat={skin_chroma:.1f})")
        if skin_delta_norm is not None and skin_delta_norm > thr.max_skin_delta_norm:
            failures.append(f"SKIN_TONE_SHIFT(d={skin_delta_norm:.1f}>{thr.max_skin_delta_norm:.1f})")

    s_bokeh = float(np.clip(10.0 * min(bokeh_sep / 2.6, 1.0), 0.0, 10.0))
    s_fg = float(np.clip(10.0 * min((fg_retention if fg_retention is not None else 1.0) / 0.95, 1.0), 0.0, 10.0))
    s_halo = float(np.clip(10.0 - max(0.0, halo_width_px - 2.0) * 0.65 - max(0.0, max_bleed_dn - 8.0) * 0.25, 0.0, 10.0))
    s_skin = 10.0
    if skin_cnt >= 32:
        hue_pen = max(0.0, thr.min_skin_hue_deg - skin_hue_deg) + max(0.0, skin_hue_deg - thr.max_skin_hue_deg)
        sat_pen = max(0.0, skin_chroma - thr.max_skin_chroma)
        ref_pen = max(0.0, (skin_delta_norm or 0.0) - 2.0) * 1.2
        s_skin = float(np.clip(10.0 - 0.35 * hue_pen - 0.30 * sat_pen - ref_pen, 0.0, 10.0))
    subs = {
        "bokeh_separation": round(s_bokeh, 2),
        "fg_preservation": round(s_fg, 2),
        "edge_matting": round(s_halo, 2),
        "skin_fidelity": round(s_skin, 2),
    }
    score_10 = round(sum(subs.values()) / float(len(subs)), 2)

    return {
        "mode": "portrait",
        "path": str(portrait_path),
        "width": w0,
        "height": h0,
        "mask_source": mask_src,
        "fg_area_pct": round(100.0 * float(np.mean(fg_mask)), 2),
        "fg_sharpness": round(fg_sharp, 2),
        "bg_sharpness": round(bg_sharp, 2),
        "bokeh_separation_ratio": round(bokeh_sep, 2),
        "fg_retention_ratio": round(fg_retention, 3) if fg_retention is not None else None,
        "edge_halo_width_px": round(halo_width_px, 1),
        "edge_inner_bleed_px": inner_bleed_px,
        "edge_max_bleed_dn": round(max_bleed_dn, 2),
        "skin_pixel_pct": round(skin_pct, 2),
        "skin_cb": round(skin_cb, 2),
        "skin_cr": round(skin_cr, 2),
        "skin_hue_deg": round(skin_hue_deg, 1),
        "skin_chroma": round(skin_chroma, 2),
        "skin_delta_norm_ref": round(skin_delta_norm, 2) if skin_delta_norm is not None else None,
        "subscores": subs,
        "portrait_score_10": score_10,
        "overall_pass": len(failures) == 0,
        "failures": failures,
    }


def format_portrait_markdown(rep: Dict[str, Any]) -> str:
    """Format portrait bokeh & matting objective report as Markdown."""
    verdict = "PASS" if rep["overall_pass"] else f"FAIL ({len(rep['failures'])} issue(s))"
    fg_ret = f"{rep['fg_retention_ratio']:.2f}" if rep["fg_retention_ratio"] is not None else "N/A"
    skin_s = (
        f"hue={rep['skin_hue_deg']:.1f}deg sat={rep['skin_chroma']:.1f}"
        + (f" dRef={rep['skin_delta_norm_ref']:.1f}" if rep["skin_delta_norm_ref"] is not None else "")
        if rep["skin_pixel_pct"] > 0.1
        else "no_skin"
    )
    flags = ", ".join(rep["failures"]) if rep["failures"] else "none"
    lines = [
        f"### Portrait Bokeh & Edge-Matting Audit — **{verdict}** (`Score={rep['portrait_score_10']:.2f}/10`, mask=`{rep['mask_source']}`)",
        "| Resolution | FG% | FG/BG Sharp (Sep) | FG Retain | Halo Width / Bleed | Skin Fidelity | Score/10 | Flags |",
        "| :---: | ---: | :---: | :---: | :---: | :---: | ---: | --- |",
        f"| {rep['width']}x{rep['height']} | {rep['fg_area_pct']:.1f}% "
        f"| {rep['fg_sharpness']:.1f} / {rep['bg_sharpness']:.1f} (**{rep['bokeh_separation_ratio']:.2f}x**) "
        f"| {fg_ret} | {rep['edge_halo_width_px']:.1f} px / {rep['edge_max_bleed_dn']:.1f} DN "
        f"| {skin_s} | **{rep['portrait_score_10']:.2f}** | {flags} |",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Multi-Wave Historical Regression Trend Ledger (--trend / --trend-dir)
# ---------------------------------------------------------------------------

TREND_CSV_FIELDS = [
    "wave", "scene", "sample", "delta_ev_lin_mean", "delta_ev_lin_p50",
    "shadow_delta_cb", "shadow_delta_cr", "shadow_cast_norm",
    "mtf50_center", "mtf50_corner", "noise_sigma_y", "noise_sigma_y_dark",
    "hl_clip_any_ch_pct", "shadow_crush_pct", "double_edge_ratio",
    "parity_score_10", "parity_delta_prev", "multicam_score_10", "video_score_10",
    "trend_status",
]


def _extract_rows_from_report(wave_tag: str, payload: Dict[str, Any], scene_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    """Extract normalized historical ledger rows from eval_iq JSON or wave_verdict JSON."""
    mc_score = None
    vid_score = None
    if "wave_name" in payload and ("eval_1x" in payload or "multicam" in payload or "video" in payload):
        wave_tag = str(payload.get("wave_name") or wave_tag)
        if isinstance(payload.get("multicam"), dict):
            mc_score = payload["multicam"].get("multicam_score_10")
        if isinstance(payload.get("video"), dict):
            vid_score = payload["video"].get("video_score_10")
        inner = payload.get("eval_1x")
        if not isinstance(inner, dict):
            return [{
                "wave": wave_tag,
                "scene": "wave_summary",
                "sample": wave_tag,
                "delta_ev_lin_mean": None, "delta_ev_lin_p50": None,
                "shadow_delta_cb": None, "shadow_delta_cr": None, "shadow_cast_norm": None,
                "mtf50_center": None, "mtf50_corner": None, "noise_sigma_y": None, "noise_sigma_y_dark": None,
                "hl_clip_any_ch_pct": None, "shadow_crush_pct": None, "double_edge_ratio": None,
                "parity_score_10": None, "multicam_score_10": mc_score, "video_score_10": vid_score,
            }]
        payload = inner

    scenes = _normalize_report_scenes(payload)
    rows: List[Dict[str, Any]] = []
    for sc in scenes:
        sname = sc["name"]
        if scene_filter and sname != scene_filter:
            continue
        ref_lbl = sc.get("reference", "")
        for s in sc.get("samples", []):
            if s.get("label") == ref_lbl:
                continue
            rows.append({
                "wave": wave_tag if len(sc.get("samples", [])) <= 2 else f"{wave_tag}:{s.get('label', '')}",
                "scene": sname,
                "sample": s.get("label", ""),
                "delta_ev_lin_mean": s.get("delta_ev_lin_mean"),
                "delta_ev_lin_p50": s.get("delta_ev_lin_p50"),
                "shadow_delta_cb": s.get("shadow_delta_cb"),
                "shadow_delta_cr": s.get("shadow_delta_cr"),
                "shadow_cast_norm": s.get("shadow_cast_norm"),
                "mtf50_center": s.get("mtf50_center"),
                "mtf50_corner": s.get("mtf50_corner"),
                "noise_sigma_y": s.get("noise_sigma_y"),
                "noise_sigma_y_dark": s.get("noise_sigma_y_dark"),
                "hl_clip_any_ch_pct": s.get("hl_clip_any_ch_pct"),
                "shadow_crush_pct": s.get("shadow_crush_pct"),
                "double_edge_ratio": s.get("double_edge_ratio"),
                "parity_score_10": s.get("parity_score_10"),
                "multicam_score_10": mc_score,
                "video_score_10": vid_score,
            })
    return rows


def build_trend_ledger(
    entries: Sequence[Tuple[str, Dict[str, Any]]],
    scene_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Assemble chronological multi-wave regression trend ledger with per-scene deltas."""
    rows: List[Dict[str, Any]] = []
    for tag, payload in entries:
        rows.extend(_extract_rows_from_report(tag, payload, scene_filter=scene_filter))

    prev_by_scene: Dict[str, float] = {}
    first_by_scene: Dict[str, float] = {}
    best_row: Optional[Dict[str, Any]] = None
    for r in rows:
        sc = r["scene"]
        p = r.get("parity_score_10")
        if p is not None:
            pf = float(p)
            if sc not in first_by_scene:
                first_by_scene[sc] = pf
            if sc in prev_by_scene:
                dp = round(pf - prev_by_scene[sc], 2)
                r["parity_delta_prev"] = dp
                r["trend_status"] = "IMPROVED" if dp >= 0.15 else ("REGRESSED" if dp <= -0.15 else "STABLE")
            else:
                r["parity_delta_prev"] = 0.0
                r["trend_status"] = "BASELINE"
            prev_by_scene[sc] = pf
            if best_row is None or pf > float(best_row["parity_score_10"]):
                best_row = r
        else:
            r["parity_delta_prev"] = None
            r["trend_status"] = "INFO"

    net_progress = {
        sc: round(prev_by_scene[sc] - first_by_scene[sc], 2)
        for sc in first_by_scene
        if sc in prev_by_scene
    }
    return {
        "mode": "trend",
        "total_rows": len(rows),
        "best_wave": best_row["wave"] if best_row else None,
        "best_parity_10": best_row["parity_score_10"] if best_row else None,
        "net_parity_progress_by_scene": net_progress,
        "rows": rows,
    }


def format_trend_csv(ledger: Dict[str, Any]) -> str:
    """Serialize trend ledger as RFC-4180 LF-only CSV."""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=TREND_CSV_FIELDS, lineterminator="\n", extrasaction="ignore")
    w.writeheader()
    for r in ledger["rows"]:
        w.writerow(r)
    return buf.getvalue()


def format_trend_markdown(ledger: Dict[str, Any]) -> str:
    """Format multi-wave historical regression trend ledger as Markdown."""
    def _f(v: Any, fmt: str) -> str:
        return format(v, fmt) if v is not None else "-"

    lines = [
        f"### Camera Multi-Wave Historical Regression Ledger (`rows={ledger['total_rows']}`, best=`{ledger['best_wave']}` @ `{ledger['best_parity_10']}`)",
        "| Wave | Scene | dEV_lin | Shadow dCb/dCr | MTF50 C | NoiseY | HLClip% | Crush% | ObjParity/10 (dPrev) | MultiCam | Video | Trend |",
        "| --- | --- | :---: | :---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | :---: |",
    ]
    for r in ledger["rows"]:
        sh = f"{_f(r['shadow_delta_cb'], '+.1f')}/{_f(r['shadow_delta_cr'], '+.1f')}"
        dp = f" ({r['parity_delta_prev']:+.2f})" if r.get("parity_delta_prev") is not None else ""
        par = f"**{_f(r['parity_score_10'], '.2f')}**{dp}" if r["parity_score_10"] is not None else "-"
        lines.append(
            f"| {r['wave']} | {r['scene']} | {_f(r['delta_ev_lin_mean'], '+.2f')} | {sh} "
            f"| {_f(r['mtf50_center'], '.3f')} | {_f(r['noise_sigma_y'], '.2f')} "
            f"| {_f(r['hl_clip_any_ch_pct'], '.2f')}% | {_f(r['shadow_crush_pct'], '.2f')}% "
            f"| {par} | {_f(r['multicam_score_10'], '.2f')} | {_f(r['video_score_10'], '.2f')} | **{r['trend_status']}** |"
        )
    if ledger["net_parity_progress_by_scene"]:
        prog = ", ".join(f"`{k}`: `{v:+.2f}`" for k, v in ledger["net_parity_progress_by_scene"].items())
        lines.append(f"\n- Cumulative parity progress (first -> latest): {prog}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Bayer RAW10 / RAW16 Sensor Calibration Audit Engine (--raw-audit)
# ---------------------------------------------------------------------------

# Verbatim stock NX789J calibration parameters extracted from:
#   - vendor-periph-dump/camera/etc_camera/mfnr_network_denoise_config.xml
#   - vendor-periph-dump/camera/etc_camera/mfnr_network_denoise_config_underdisplay.xml
STOCK_SENSOR_PROFILES: Dict[str, Dict[str, Any]] = {
    "ov50e40_1x": {
        "camera_id": 0,
        "width": 4096,
        "height": 3072,
        "cfa": "RGGB",
        "black_level": 64.0,
        "white_level": 1023.0,
        "max_analog_iso": 6400.0,
        "k1": 0.00041826991508885845,
        "k2": 0.013188102514390065,
        "s1": 2.9741541841394963e-07,
        "s2": -0.00017242411677708585,
        "s3": 0.4670686185580353,
    },
    "ov50e40_2x_isz": {
        "camera_id": 30,
        "width": 4096,
        "height": 3072,
        "cfa": "RGGB",
        "black_level": 64.0,
        "white_level": 1023.0,
        "max_analog_iso": 1000.0,
        "k1": 0.002552345824231276,
        "k2": -0.10097591470975864,
        "s1": 3.7649900071354448e-06,
        "s2": 0.011049621685699814,
        "s3": 1.9368848365514852,
    },
    "ov50d40_uw": {
        "camera_id": 2,
        "width": 4096,
        "height": 3072,
        "cfa": "BGGR",
        "black_level": 64.0,
        "white_level": 1023.0,
        "max_analog_iso": 1550.0,
        "k1": 0.0008858594465080693,
        "k2": 0.06499332344670083,
        "s1": 5.381108493783843e-07,
        "s2": 0.008811838945401515,
        "s3": -0.8483607015540349,
    },
    "ov16a1q_udc": {
        "camera_id": 1,
        "width": 2304,
        "height": 1728,
        "cfa": "GBRG",
        "black_level": 64.0,
        "white_level": 1023.0,
        "max_analog_iso": 1550.0,
        "k1": 0.0006155879892700972,
        "k2": 0.006329710337662275,
        "s1": 2.3486753656424665e-07,
        "s2": 0.0020021984650020613,
        "s3": 0.11683027604183581,
    },
}


@dataclass
class RawAuditThresholds:
    max_bl_underflow_dn: float = 6.0
    max_bl_channel_spread_dn: float = 8.0
    max_gr_gb_imbalance_pct: float = 6.0
    max_hot_ppm: float = 250.0
    max_dead_ppm: float = 250.0
    max_defect_clusters: int = 10
    max_lsc_corner_asym_pct: float = 15.0
    min_noise_k_ratio: float = 0.45
    max_noise_k_ratio: float = 2.20
    max_read_noise_ratio: float = 2.50


def stock_expected_noise(sensor: str, iso: float) -> Tuple[float, float]:
    """Compute stock XML expected (k_shot_dn, sigma2_read_dn2) for a sensor & ISO."""
    prof = STOCK_SENSOR_PROFILES[sensor]
    iso_c = float(max(iso, 25.0))
    k = max(prof["k1"] * iso_c + prof["k2"], 1e-4)
    s2 = max(prof["s1"] * iso_c * iso_c + prof["s2"] * iso_c + prof["s3"], 0.01)
    return float(k), float(s2)


def unpack_mipi_raw10(raw_bytes: bytes, width: int, height: int, stride: Optional[int] = None) -> np.ndarray:
    """Vectorized MIPI CSI-2 packed RAW10 unpacker (5 bytes -> 4 uint16 pixels)."""
    if width % 4 != 0:
        raise ValueError(f"MIPI RAW10 width must be divisible by 4, got {width}")
    min_stride = (width * 5) // 4
    row_stride = stride if (stride and stride >= min_stride) else min_stride
    need = height * row_stride
    if len(raw_bytes) < need:
        raise ValueError(f"MIPI RAW10 buffer too small: got {len(raw_bytes)} B, need {need} B ({width}x{height} stride={row_stride})")
    rows = np.frombuffer(raw_bytes[:need], dtype=np.uint8).reshape(height, row_stride)
    packed = rows[:, :min_stride].reshape(height, width // 4, 5).astype(np.uint16)
    lsb = packed[:, :, 4]
    out = np.empty((height, width), dtype=np.uint16)
    out[:, 0::4] = (packed[:, :, 0] << 2) | (lsb & 0x03)
    out[:, 1::4] = (packed[:, :, 1] << 2) | ((lsb >> 2) & 0x03)
    out[:, 2::4] = (packed[:, :, 2] << 2) | ((lsb >> 4) & 0x03)
    out[:, 3::4] = (packed[:, :, 3] << 2) | ((lsb >> 6) & 0x03)
    return out


def pack_mipi_raw10(bayer_u16: np.ndarray) -> bytes:
    """Pack uint16 [0..1023] Bayer image into MIPI CSI-2 packed RAW10 bytes."""
    h, w = bayer_u16.shape
    if w % 4 != 0:
        raise ValueError(f"MIPI RAW10 width must be divisible by 4, got {w}")
    v = np.clip(bayer_u16, 0, 1023).astype(np.uint16).reshape(h, w // 4, 4)
    out = np.empty((h, w // 4, 5), dtype=np.uint8)
    out[:, :, 0] = (v[:, :, 0] >> 2).astype(np.uint8)
    out[:, :, 1] = (v[:, :, 1] >> 2).astype(np.uint8)
    out[:, :, 2] = (v[:, :, 2] >> 2).astype(np.uint8)
    out[:, :, 3] = (v[:, :, 3] >> 2).astype(np.uint8)
    out[:, :, 4] = (
        (v[:, :, 0] & 0x03)
        | ((v[:, :, 1] & 0x03) << 2)
        | ((v[:, :, 2] & 0x03) << 4)
        | ((v[:, :, 3] & 0x03) << 6)
    ).astype(np.uint8)
    return out.tobytes()


def load_bayer_raw(
    path: pathlib.Path,
    width: int,
    height: int,
    raw_fmt: str = "auto",
    stride: Optional[int] = None,
) -> Tuple[np.ndarray, str]:
    """Load Bayer RAW10 (MIPI packed), RAW16 (uint16 LE), or .npy into float32 HxW."""
    if path.suffix.lower() == ".npy":
        arr = np.load(path)
        if arr.ndim != 2:
            raise ValueError(f"Expected 2D Bayer .npy array, got shape {arr.shape}")
        return arr.astype(np.float32), "npy"
    raw_bytes = path.read_bytes()
    min_mipi = (width * 5) // 4
    fmt = raw_fmt.lower()
    if fmt == "auto":
        if len(raw_bytes) == width * height * 2:
            fmt = "u16"
        elif len(raw_bytes) >= height * min_mipi and (len(raw_bytes) % height == 0):
            fmt = "mipi10"
        elif len(raw_bytes) >= width * height * 2:
            fmt = "u16"
        else:
            fmt = "mipi10"
    if fmt == "mipi10":
        eff_stride = stride if stride else (len(raw_bytes) // height if len(raw_bytes) % height == 0 else min_mipi)
        return unpack_mipi_raw10(raw_bytes, width, height, stride=eff_stride).astype(np.float32), "mipi10"
    if fmt == "u16":
        need = width * height * 2
        if len(raw_bytes) < need:
            raise ValueError(f"RAW16 buffer too small: got {len(raw_bytes)} B, need {need} B")
        return np.frombuffer(raw_bytes[:need], dtype="<u2").reshape(height, width).astype(np.float32), "u16"
    raise ValueError(f"Unsupported --raw-fmt '{raw_fmt}'; expected auto, mipi10, or u16")


def _split_bayer_channels(bayer: np.ndarray, cfa: str) -> Dict[str, np.ndarray]:
    """Split HxW Bayer plane into canonical {'R', 'Gr', 'Gb', 'B'} half-res planes."""
    h, w = bayer.shape
    h2, w2 = h & ~1, w & ~1
    b = bayer[:h2, :w2]
    p00 = b[0::2, 0::2]
    p01 = b[0::2, 1::2]
    p10 = b[1::2, 0::2]
    p11 = b[1::2, 1::2]
    c = cfa.upper()
    if c == "RGGB":
        return {"R": p00, "Gr": p01, "Gb": p10, "B": p11}
    if c == "GRBG":
        return {"Gr": p00, "R": p01, "B": p10, "Gb": p11}
    if c == "GBRG":
        return {"Gb": p00, "B": p01, "R": p10, "Gr": p11}
    if c == "BGGR":
        return {"B": p00, "Gb": p01, "Gr": p10, "R": p11}
    raise ValueError(f"Unsupported Bayer CFA '{cfa}'; expected RGGB, GRBG, GBRG, or BGGR")


def _detect_plane_defects(plane: np.ndarray, bl: float, wl: float) -> Tuple[int, int, int]:
    """Fast vectorized same-color 8-neighbor defect detector returning (hot, dead, clusters)."""
    if plane.shape[0] < 4 or plane.shape[1] < 4:
        return 0, 0, 0
    # 8-neighbor mean (exclude center pixel so hot/dead pixel does not pollute its own reference)
    pad = np.pad(plane, 1, mode="edge")
    nbr_sum = (
        pad[:-2, :-2] + pad[:-2, 1:-1] + pad[:-2, 2:]
        + pad[1:-1, :-2] + pad[1:-1, 2:]
        + pad[2:, :-2] + pad[2:, 1:-1] + pad[2:, 2:]
    )
    nbr_mean = nbr_sum * (1.0 / 8.0)
    # Local 3x3 neighbor max/min to avoid flagging real high-contrast image edges as defects!
    nbr_max = np.maximum.reduce([
        pad[:-2, :-2], pad[:-2, 1:-1], pad[:-2, 2:],
        pad[1:-1, :-2], pad[1:-1, 2:],
        pad[2:, :-2], pad[2:, 1:-1], pad[2:, 2:],
    ])
    nbr_min = np.minimum.reduce([
        pad[:-2, :-2], pad[:-2, 1:-1], pad[:-2, 2:],
        pad[1:-1, :-2], pad[1:-1, 2:],
        pad[2:, :-2], pad[2:, 1:-1], pad[2:, 2:],
    ])
    # Genuine single/cluster hot pixels protrude strongly ABOVE the highest surrounding neighbor
    # (edges have at least 2-3 bright neighbors so val - nbr_max <= 0 on clean edges!)
    resid = plane - nbr_mean
    mad = float(1.4826 * np.median(np.abs(resid)))
    hot_margin = max(85.0, 12.0 * mad)
    hot_mask = ((plane - nbr_max) > hot_margin) | ((plane >= wl - 1.0) & (nbr_mean < wl - 220.0) & ((plane - nbr_max) > 45.0))
    dead_margin = max(75.0, 10.0 * mad)
    dead_mask = ((nbr_min - plane) > dead_margin) & (nbr_min > bl + 40.0) & (plane <= max(bl * 0.65, 16.0))

    # Also detect 2x2 hot/dead clusters via 5x5 outer-ring median comparison
    def_mask = hot_mask | dead_mask
    # A 2x2 defective block has >= 1 defective pixel adjacent in 3x3 -> check on dilated/neighbor sum
    # First also catch 2x2 saturated hot cluster surrounded by dark outer 5x5 ring
    p2 = np.pad(plane, 2, mode="edge")
    ring5_max = np.maximum.reduce([
        p2[:-4, :-4], p2[:-4, 2:-2], p2[:-4, 4:],
        p2[2:-2, :-4], p2[2:-2, 4:],
        p2[4:, :-4], p2[4:, 2:-2], p2[4:, 4:],
    ])
    ring5_min = np.minimum.reduce([
        p2[:-4, :-4], p2[:-4, 2:-2], p2[:-4, 4:],
        p2[2:-2, :-4], p2[2:-2, 4:],
        p2[4:, :-4], p2[4:, 2:-2], p2[4:, 4:],
    ])
    hot_cl = (plane - ring5_max) > max(120.0, 14.0 * mad)
    dead_cl = ((ring5_min - plane) > max(100.0, 12.0 * mad)) & (ring5_min > bl + 50.0) & (plane <= max(bl * 0.65, 16.0))
    hot_all = hot_mask | hot_cl
    dead_all = dead_mask | dead_cl
    def_all = hot_all | dead_all

    # Count defective pixels that have at least one defective 8-neighbor (cluster members)
    dp = np.pad(def_all.astype(np.int32), 1, mode="constant")
    d_nbr = (
        dp[:-2, :-2] + dp[:-2, 1:-1] + dp[:-2, 2:]
        + dp[1:-1, :-2] + dp[1:-1, 2:]
        + dp[2:, :-2] + dp[2:, 1:-1] + dp[2:, 2:]
    )
    cluster_px = int(np.sum(def_all & (d_nbr >= 1)))
    # Approximate cluster count (~cluster_px / 3, at least 1 if any cluster pixel exists)
    clusters = (cluster_px + 2) // 3 if cluster_px > 0 else 0
    return int(np.sum(hot_all)), int(np.sum(dead_all)), clusters


def _estimate_poisson_gaussian_noise(
    channels: Dict[str, np.ndarray],
    bl: float,
    wl: float,
    block: int = 16,
) -> Dict[str, Any]:
    """Empirical PTC linear regression var(mu) = k * mu + sigma2 over flat detrended Bayer blocks."""
    u = np.linspace(-1.0, 1.0, block, dtype=np.float32)
    uu, vv = np.meshgrid(u, u)
    uu_n = uu / math.sqrt(float(np.sum(uu * uu)))
    vv_n = vv / math.sqrt(float(np.sum(vv * vv)))
    hi_lim = 0.85 * (wl - bl)

    mus_all: List[np.ndarray] = []
    vars_all: List[np.ndarray] = []
    ges_all: List[np.ndarray] = []
    for name in ("Gr", "Gb"):  # Use the two matched Green planes for maximum sample density
        pl = np.maximum(channels[name] - bl, 0.0)
        nh, nw = pl.shape[0] // block, pl.shape[1] // block
        if nh < 2 or nw < 2:
            continue
        blk = pl[: nh * block, : nw * block].reshape(nh, block, nw, block).transpose(0, 2, 1, 3)
        mu = blk.mean(axis=(2, 3))
        bmax = blk.max(axis=(2, 3))
        bmin = blk.min(axis=(2, 3))
        valid = (mu >= 1.5) & (mu <= hi_lim) & (bmax < (wl - bl - 2.0)) & (bmin >= 0.0)
        if not np.any(valid):
            continue
        dx = np.diff(blk, axis=3)
        dy = np.diff(blk, axis=2)
        ge = 0.5 * (np.mean(dx * dx, axis=(2, 3)) + np.mean(dy * dy, axis=(2, 3)))
        b0 = blk[valid] - mu[valid][:, None, None]
        cx = np.sum(b0 * uu_n[None, :, :], axis=(1, 2), keepdims=True)
        cy = np.sum(b0 * vv_n[None, :, :], axis=(1, 2), keepdims=True)
        resid = b0 - cx * uu_n[None, :, :] - cy * vv_n[None, :, :]
        med = np.median(resid, axis=(1, 2), keepdims=True)
        sig = 1.4826 * np.median(np.abs(resid - med), axis=(1, 2))
        mus_all.append(mu[valid])
        vars_all.append(sig * sig)
        ges_all.append(ge[valid])

    if not mus_all:
        return {"k_meas": 0.0, "sigma2_meas": 0.0, "read_noise_dn": 0.0, "r2": 0.0, "bins_used": 0}
    mu_v = np.concatenate(mus_all)
    var_v = np.concatenate(vars_all)
    ge_v = np.concatenate(ges_all)

    # Bin by intensity deciles; within each bin keep the flattest 35% of blocks to reject texture!
    n_bins = 10
    edges = np.unique(np.percentile(mu_v, np.linspace(0.0, 100.0, n_bins + 1)))
    bin_mu: List[float] = []
    bin_var: List[float] = []
    for i in range(len(edges) - 1):
        m_bin = (mu_v >= edges[i]) & (mu_v <= edges[i + 1])
        if int(np.sum(m_bin)) < 6:
            continue
        gv = ge_v[m_bin]
        vv_b = var_v[m_bin]
        mv_b = mu_v[m_bin]
        g_thr = float(np.percentile(gv, 35.0))
        sel = gv <= g_thr
        if int(np.sum(sel)) < 3:
            sel = np.ones_like(gv, dtype=bool)
        bin_mu.append(float(np.median(mv_b[sel])))
        bin_var.append(float(np.median(vv_b[sel])))

    if len(bin_mu) < 2:
        # Uniform flat/dark field: report read-noise / total variance at single mean level
        s2_flat = float(np.median(var_v[ge_v <= np.percentile(ge_v, 30.0)])) if var_v.size else 0.0
        return {
            "k_meas": 0.0,
            "sigma2_meas": round(s2_flat, 4),
            "read_noise_dn": round(math.sqrt(max(s2_flat, 0.0)), 3),
            "r2": 0.0,
            "bins_used": len(bin_mu),
        }

    x = np.asarray(bin_mu, dtype=np.float64)
    y = np.asarray(bin_var, dtype=np.float64)
    x_span = float(np.max(x) - np.min(x))
    if x_span < 8.0:
        s2_flat = float(np.median(y))
        return {
            "k_meas": 0.0,
            "sigma2_meas": round(s2_flat, 4),
            "read_noise_dn": round(math.sqrt(max(s2_flat, 0.0)), 3),
            "r2": 0.0,
            "bins_used": len(bin_mu),
        }
    xm, ym = float(np.mean(x)), float(np.mean(y))
    sxx = float(np.sum((x - xm) ** 2))
    k_est = float(np.sum((x - xm) * (y - ym)) / max(sxx, 1e-9))
    s2_est = ym - k_est * xm
    if k_est < 0.0:
        k_est = 0.0
        s2_est = float(np.median(y))
    y_hat = k_est * x + s2_est
    ss_res = float(np.sum((y - y_hat) ** 2))
    ss_tot = float(np.sum((y - ym) ** 2))
    r2 = float(np.clip(1.0 - ss_res / max(ss_tot, 1e-9), 0.0, 1.0)) if ss_tot > 1e-9 else 0.0
    return {
        "k_meas": round(k_est, 6),
        "sigma2_meas": round(max(s2_est, 0.0), 4),
        "read_noise_dn": round(math.sqrt(max(s2_est, 0.0)), 3),
        "r2": round(r2, 4),
        "bins_used": len(bin_mu),
    }


def analyze_bayer_raw(
    bayer: np.ndarray,
    sensor: str = "ov50e40_1x",
    cfa: Optional[str] = None,
    iso: Optional[float] = None,
    flat_field: bool = False,
    thresholds: Optional[RawAuditThresholds] = None,
    raw_fmt: str = "array",
    source_path: str = "",
) -> Dict[str, Any]:
    """Run 4-axis Bayer RAW calibration audit (BL, defects, LSC symmetry, Poisson-Gaussian noise)."""
    thr = thresholds or RawAuditThresholds()
    prof = STOCK_SENSOR_PROFILES.get(sensor, STOCK_SENSOR_PROFILES["ov50e40_1x"])
    use_cfa = (cfa or prof["cfa"]).upper()
    bl = float(prof["black_level"])
    wl = float(prof["white_level"])
    h, w = bayer.shape[:2]
    ch = _split_bayer_channels(bayer, use_cfa)

    # 1. 4-channel Black-Level Floor & Gr/Gb Balance
    p95_all = float(np.percentile(bayer, 95.0))
    is_dark_frame = p95_all < (bl + 25.0)
    bl_per_ch: Dict[str, float] = {}
    bl_off_per_ch: Dict[str, float] = {}
    mean_per_ch: Dict[str, float] = {}
    for k in ("R", "Gr", "Gb", "B"):
        val_floor = float(np.median(ch[k])) if is_dark_frame else float(np.percentile(ch[k], 0.5))
        bl_per_ch[k] = round(val_floor, 2)
        bl_off_per_ch[k] = round(val_floor - bl, 2)
        mean_per_ch[k] = round(float(np.mean(ch[k])), 2)
    bl_spread = max(bl_per_ch.values()) - min(bl_per_ch.values())
    bl_min = min(bl_per_ch.values())
    gr_sig = max(mean_per_ch["Gr"] - bl, 0.0)
    gb_sig = max(mean_per_ch["Gb"] - bl, 0.0)
    gr_gb_imbal_pct = (
        100.0 * abs(gr_sig - gb_sig) / max(0.5 * (gr_sig + gb_sig), 1.0)
        if 0.5 * (gr_sig + gb_sig) >= 15.0
        else 0.0
    )

    # 2. Hot / Dead Pixels & Defect Clusters across all 4 Bayer planes
    tot_hot = tot_dead = tot_clusters = 0
    for k in ("R", "Gr", "Gb", "B"):
        nh, nd, nc = _detect_plane_defects(ch[k], bl, wl)
        tot_hot += nh
        tot_dead += nd
        tot_clusters += nc
    n_px = float(max(h * w, 1))
    hot_ppm = 1e6 * tot_hot / n_px
    dead_ppm = 1e6 * tot_dead / n_px

    # 3. LSC Vignetting Falloff & 4-Corner Symmetry on Green plane
    g_lin = np.maximum(0.5 * (ch["Gr"] + ch["Gb"]) - bl, 0.0)
    gh, gw = g_lin.shape
    cy0, cy1 = int(0.40 * gh), int(0.60 * gh)
    cx0, cx1 = int(0.40 * gw), int(0.60 * gw)
    ctr_patch = g_lin[cy0:cy1, cx0:cx1]
    ctr_mean = float(np.mean(ctr_patch))
    ctr_cv = float(np.std(ctr_patch)) / max(ctr_mean, 1.0)
    global_mean = float(np.mean(g_lin))
    global_cv = float(np.std(g_lin)) / max(global_mean, 1.0)
    kh, kw = max(4, int(0.15 * gh)), max(4, int(0.15 * gw))
    corners = {
        "TL": float(np.mean(g_lin[:kh, :kw])),
        "TR": float(np.mean(g_lin[:kh, gw - kw :])),
        "BL": float(np.mean(g_lin[gh - kh :, :kw])),
        "BR": float(np.mean(g_lin[gh - kh :, gw - kw :])),
    }
    if ctr_mean >= 10.0:
        c_ratios = {k: round(v / ctr_mean, 3) for k, v in corners.items()}
        r_vals = list(c_ratios.values())
        mean_corner_ratio = float(np.mean(r_vals))
        corner_asym_pct = 100.0 * (max(r_vals) - min(r_vals)) / max(mean_corner_ratio, 1e-4)
    else:
        c_ratios = {k: 0.0 for k in corners}
        mean_corner_ratio = 0.0
        corner_asym_pct = 0.0
    is_uniform_field = bool(flat_field or (ctr_mean >= 20.0 and ctr_cv < 0.15 and global_cv < 0.25))

    # 4. Empirical Poisson-Gaussian Noise Regression vs Stock Sensor Calibration
    nreg = _estimate_poisson_gaussian_noise(ch, bl, wl)
    k_exp = s2_exp = k_ratio = rn_ratio = None
    if iso is not None and sensor in STOCK_SENSOR_PROFILES:
        k_exp, s2_exp = stock_expected_noise(sensor, iso)
        if nreg["k_meas"] > 0.0 and nreg["bins_used"] >= 3:
            k_ratio = round(nreg["k_meas"] / max(k_exp, 1e-5), 3)
        if nreg["sigma2_meas"] > 0.0:
            rn_ratio = round(math.sqrt(nreg["sigma2_meas"]) / math.sqrt(max(s2_exp, 0.01)), 3)

    # Gates & Subscores
    failures: List[str] = []
    if bl_min < (bl - thr.max_bl_underflow_dn):
        failures.append(f"BLACK_LEVEL_UNDERFLOW(min={bl_min:.1f}<{bl - thr.max_bl_underflow_dn:.1f})")
    if bl_spread > thr.max_bl_channel_spread_dn:
        failures.append(f"BLACK_LEVEL_IMBALANCE(spread={bl_spread:.1f}DN>{thr.max_bl_channel_spread_dn:.1f})")
    if gr_gb_imbal_pct > thr.max_gr_gb_imbalance_pct:
        failures.append(f"GR_GB_IMBALANCE({gr_gb_imbal_pct:.1f}%>{thr.max_gr_gb_imbalance_pct:.1f}%)")
    if hot_ppm > thr.max_hot_ppm:
        failures.append(f"EXCESS_HOT_PIXELS({tot_hot}/{hot_ppm:.1f}ppm>{thr.max_hot_ppm:.0f})")
    if dead_ppm > thr.max_dead_ppm:
        failures.append(f"EXCESS_DEAD_PIXELS({tot_dead}/{dead_ppm:.1f}ppm>{thr.max_dead_ppm:.0f})")
    if tot_clusters > thr.max_defect_clusters:
        failures.append(f"DEFECT_CLUSTERS({tot_clusters}>{thr.max_defect_clusters})")
    if is_uniform_field and corner_asym_pct > thr.max_lsc_corner_asym_pct:
        failures.append(f"LSC_CORNER_ASYM({corner_asym_pct:.1f}%>{thr.max_lsc_corner_asym_pct:.1f}%)")
    if k_ratio is not None and (k_ratio < thr.min_noise_k_ratio or k_ratio > thr.max_noise_k_ratio):
        failures.append(f"NOISE_GAIN_MISMATCH(k_ratio={k_ratio:.2f}x vs {sensor}@ISO{int(iso)})")
    if rn_ratio is not None and rn_ratio > thr.max_read_noise_ratio:
        failures.append(f"READ_NOISE_EXCESS(rn_ratio={rn_ratio:.2f}x vs {sensor}@ISO{int(iso)})")

    s_bl = float(np.clip(10.0 - max(0.0, bl - bl_min - 2.0) * 0.45 - max(0.0, bl_spread - 2.0) * 0.6 - max(0.0, gr_gb_imbal_pct - 2.0) * 0.5, 0.0, 10.0))
    s_def = float(np.clip(10.0 - (hot_ppm + dead_ppm) / 80.0 - tot_clusters * 0.25, 0.0, 10.0))
    s_lsc = float(np.clip(10.0 - max(0.0, corner_asym_pct - 5.0) * 0.35, 0.0, 10.0)) if is_uniform_field else 10.0
    s_noise = 10.0
    if k_ratio is not None:
        s_noise = float(np.clip(10.0 - abs(math.log2(max(k_ratio, 0.05))) * 4.5, 0.0, 10.0))
    elif rn_ratio is not None:
        s_noise = float(np.clip(10.0 - max(0.0, rn_ratio - 1.2) * 3.5, 0.0, 10.0))
    subs = {
        "black_level": round(s_bl, 2),
        "defects": round(s_def, 2),
        "lsc_symmetry": round(s_lsc, 2),
        "noise_calibration": round(s_noise, 2),
    }
    score_10 = round(sum(subs.values()) / float(len(subs)), 2)

    return {
        "mode": "raw_audit",
        "path": source_path,
        "sensor": sensor,
        "cfa": use_cfa,
        "raw_fmt": raw_fmt,
        "width": w,
        "height": h,
        "iso": iso,
        "expected_black_level": bl,
        "expected_white_level": wl,
        "is_dark_frame": is_dark_frame,
        "is_uniform_field": is_uniform_field,
        "bl_per_channel": bl_per_ch,
        "bl_offset_per_channel": bl_off_per_ch,
        "bl_channel_spread_dn": round(bl_spread, 2),
        "mean_per_channel": mean_per_ch,
        "gr_gb_imbalance_pct": round(gr_gb_imbal_pct, 2),
        "hot_pixel_count": tot_hot,
        "hot_pixel_ppm": round(hot_ppm, 2),
        "dead_pixel_count": tot_dead,
        "dead_pixel_ppm": round(dead_ppm, 2),
        "defect_cluster_count": tot_clusters,
        "lsc_corner_ratios": c_ratios,
        "lsc_mean_corner_ratio": round(mean_corner_ratio, 3),
        "lsc_corner_asym_pct": round(corner_asym_pct, 2),
        "noise_k_meas": nreg["k_meas"],
        "noise_sigma2_meas": nreg["sigma2_meas"],
        "noise_read_dn": nreg["read_noise_dn"],
        "noise_r2": nreg["r2"],
        "noise_bins_used": nreg["bins_used"],
        "stock_k_expected": round(k_exp, 6) if k_exp is not None else None,
        "stock_sigma2_expected": round(s2_exp, 4) if s2_exp is not None else None,
        "noise_k_ratio": k_ratio,
        "read_noise_ratio": rn_ratio,
        "subscores": subs,
        "raw_score_10": score_10,
        "overall_pass": len(failures) == 0,
        "failures": failures,
    }


def evaluate_raw_audit(
    raw_path: pathlib.Path,
    sensor: str = "ov50e40_1x",
    width: Optional[int] = None,
    height: Optional[int] = None,
    raw_fmt: str = "auto",
    stride: Optional[int] = None,
    cfa: Optional[str] = None,
    iso: Optional[float] = None,
    flat_field: bool = False,
    thresholds: Optional[RawAuditThresholds] = None,
) -> Dict[str, Any]:
    """Load a Bayer RAW10/RAW16/.npy capture and run full calibration audit."""
    prof = STOCK_SENSOR_PROFILES.get(sensor, STOCK_SENSOR_PROFILES["ov50e40_1x"])
    use_w = int(width or prof["width"])
    use_h = int(height or prof["height"])
    bayer, det_fmt = load_bayer_raw(raw_path, use_w, use_h, raw_fmt=raw_fmt, stride=stride)
    return analyze_bayer_raw(
        bayer,
        sensor=sensor,
        cfa=cfa,
        iso=iso,
        flat_field=flat_field,
        thresholds=thresholds,
        raw_fmt=det_fmt,
        source_path=str(raw_path),
    )


def format_raw_audit_markdown(rep: Dict[str, Any]) -> str:
    """Format Bayer RAW calibration audit report as Markdown."""
    verdict = "PASS" if rep["overall_pass"] else f"FAIL ({len(rep['failures'])} issue(s))"
    blc = rep["bl_per_channel"]
    bl_s = f"R={blc['R']:.1f} Gr={blc['Gr']:.1f} Gb={blc['Gb']:.1f} B={blc['B']:.1f} (spr={rep['bl_channel_spread_dn']:.1f})"
    def_s = f"hot={rep['hot_pixel_count']} ({rep['hot_pixel_ppm']:.1f}ppm) / dead={rep['dead_pixel_count']} / cl={rep['defect_cluster_count']}"
    lsc_s = f"ratio={rep['lsc_mean_corner_ratio']:.2f}, asym={rep['lsc_corner_asym_pct']:.1f}%" + (" [flat]" if rep["is_uniform_field"] else " [scene]")
    kr = f" ({rep['noise_k_ratio']:.2f}x exp)" if rep["noise_k_ratio"] is not None else ""
    ns_s = f"k={rep['noise_k_meas']:.4f}{kr}, RN={rep['noise_read_dn']:.2f}DN (R2={rep['noise_r2']:.2f})"
    flags = ", ".join(rep["failures"]) if rep["failures"] else "none"
    lines = [
        f"### Bayer RAW Calibration Audit — **{verdict}** (`{rep['sensor']}`, `{rep['cfa']}`, `{rep['width']}x{rep['height']}` `{rep['raw_fmt']}`, `Score={rep['raw_score_10']:.2f}/10`)",
        "| Black-Level Floor (DN) | Gr/Gb Imbal | Defects (Hot/Dead/Cl) | LSC Corner Symmetry | Poisson-Gaussian Noise | Score/10 | Flags |",
        "| :---: | ---: | :---: | :---: | :---: | ---: | --- |",
        f"| {bl_s} | {rep['gr_gb_imbalance_pct']:.2f}% | {def_s} | {lsc_s} | {ns_s} | **{rep['raw_score_10']:.2f}** | {flags} |",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Automated Root-Cause Triage Engine (--triage: Visual Defects <-> Telemetry)
# ---------------------------------------------------------------------------

def parse_nx789j_cam_log(log_text: str) -> Dict[str, Any]:
    """Parse NX789J cam3ad / cameracaptured / dcam / oslog telemetry tokens."""
    def _floats(pat: str) -> List[float]:
        out: List[float] = []
        for m in re.findall(pat, log_text, re.I):
            try:
                out.append(float(m))
            except ValueError:
                pass
        return out

    def _ints(pat: str) -> List[int]:
        out: List[int] = []
        for m in re.findall(pat, log_text, re.I):
            try:
                out.append(int(m))
            except ValueError:
                pass
        return out

    iso_vals = _ints(r"\bISO[=:\s]+(\d{2,5})\b")
    adrc_vals = _floats(r"\b(?:ADRC|raw_adrc|drc_gain)[=:\s]+([0-9]+(?:\.[0-9]+)?)\b")
    et_ms_vals = _floats(r"\b(?:et_ms|exp_ms)[=:\s]+([0-9]+(?:\.[0-9]+)?)\b") + _floats(
        r"\bet[=:\s]+([0-9]+(?:\.[0-9]+)?)\s*ms\b"
    )
    af_dacs = _ints(r"\b(?:dac|af_dac|vcm|dw9784[^0-9\n]{0,8}at)[=:\s]+(\d{1,4})\b")
    pd_confs = _ints(r"\b(?:pd_conf|conf)[=:\s]+(\d{1,4})\b")
    spg4_tiers = _ints(r"\b(?:SPG4|OFE|IPE680|ISO[^\n]{0,12}->)[^\n]{0,24}\bT(\d{1,2})\b")

    live_err_vals = _ints(r"\blive_err[=:\s]+(\d+)\b")
    pd_err_vals = _ints(r"\bpd_err[=:\s]+(\d+)\b")
    zoom_isz_blk = _ints(r"\bzoom_isz_blk[=:\s]+(\d+)\b")
    zoom_nr_skip = _ints(r"\bzoom_nr_skip[=:\s]+(\d+)\b")
    av_resync = _ints(r"\bav_resync[=:\s]+(\d+)\b")
    hdr_drops = _ints(r"\bhdr_drops[=:\s]+(\d+)\b")
    exp_delay_vals = _ints(r"\bexp_delay[=:\s]+(\d+)\b")
    ois_mode_vals = _ints(r"\bois_mode[=:\s]+(\d+)\b")
    live_frames_vals = _ints(r"\blive_frames[=:\s]+(\d+)\b")
    m3_stock = parse_m3_stock_so_log(log_text)
    ois_zero_flagged = bool(
        ois_mode_vals
        and (0 in ois_mode_vals)
        and (not live_frames_vals or max(live_frames_vals) > 0)
    )
    jetsam_over_368mb = bool(
        m3_stock["peak_rss_kb"] is not None and m3_stock["peak_rss_kb"] >= JETSAM_PEAK_CEILING_KB
    )

    return {
        "has_log": bool(log_text.strip()),
        "iso_vals": iso_vals,
        "iso_max": max(iso_vals) if iso_vals else None,
        "adrc_vals": adrc_vals,
        "adrc_min": round(min(adrc_vals), 3) if adrc_vals else None,
        "adrc_max": round(max(adrc_vals), 3) if adrc_vals else None,
        "et_ms_max": round(max(et_ms_vals), 2) if et_ms_vals else None,
        "af_dacs": af_dacs,
        "pd_confs": pd_confs,
        "spg4_tiers": sorted(set(spg4_tiers)),
        "m4_ok": len(re.findall(r"(?:M4|SPG4|spectra-mfnr|spectra-m4)[^\n]{0,40}(?:rc=0|\bok\b|done|5F)", log_text, re.I)),
        "m3_active": len(re.findall(r"(?:M3|M3_MF_STILL|spectra-m3|DeghostHDR|m3_m4|4N\+2S|3N\+2S)", log_text, re.I)),
        "sw_fallback": len(re.findall(r"(?:fallback|sw_isp|single[- ]frame fallback|M4 fail|M4 rc=-)", log_text, re.I)),
        "ccm_warn": len(re.findall(r"(?:CCM[^\n]{0,24}(?:identity|fallback|invalid)|Tintless232[^\n]{0,24}(?:mismatch|stale|err))", log_text, re.I)),
        "fsbp_af_err": len(re.findall(r"(?:fsbp_Autofocus[^\n]{0,60}(?:-12780|unexpected pixel format)|PF_BGRA[^\n]{0,30}err)", log_text, re.I)),
        "ois_i2c_err": len(re.findall(r"(?:ois[^\n]{0,30}(?:fail|err|nack|timeout)|dw9784[^\n]{0,30}(?:nack|err|fail)|i2c[^\n]{0,20}nack)", log_text, re.I)),
        "dcam_hw_err": (
            sum(1 for v in live_err_vals if v > 0)
            + sum(1 for v in pd_err_vals if v > 0)
            + len(re.findall(r"(?:icp[^\n]{0,24}timeout|smmu[^\n]{0,24}fault|vfe[^\n]{0,24}overflow|csid[^\n]{0,24}overflow)", log_text, re.I))
        ),
        "crash_markers": len(re.findall(r"(?:SIGSEGV|SIGBUS|SIGABRT|EXC_BAD_ACCESS|\bpanic\b)", log_text, re.I)),
        "zoom_isz_blk_max": max(zoom_isz_blk) if zoom_isz_blk else 0,
        "zoom_nr_skip_max": max(zoom_nr_skip) if zoom_nr_skip else 0,
        "av_resync_max": max(av_resync) if av_resync else 0,
        "hdr_drops_max": max(hdr_drops) if hdr_drops else 0,
        "exp_delay_vals": exp_delay_vals,
        "ois_mode_vals": ois_mode_vals,
        "ois_zero_flagged": ois_zero_flagged,
        "used_stock_so_enforced": m3_stock["used_stock_so_enforced"],
        "used_stock_so_ok_events": m3_stock["used_stock_so_ok_events"],
        "used_stock_so_bypass_events": m3_stock["used_stock_so_bypass_events"],
        "silent_downgrade_events": m3_stock["silent_downgrade_events"],
        "cam3ad_peak_rss_kb": m3_stock["peak_rss_kb"],
        "jetsam_over_368mb": jetsam_over_368mb,
    }


def _collect_triage_blocks(reports: Sequence[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """Flatten arbitrary eval_iq / wave_verdict JSON dicts into typed sections."""
    buckets: Dict[str, List[Dict[str, Any]]] = {
        "still_samples": [],
        "multicam": [],
        "video": [],
        "portrait": [],
        "raw_audit": [],
    }

    def _ingest(obj: Dict[str, Any]) -> None:
        if not isinstance(obj, dict):
            return
        if "wave_name" in obj and ("eval_1x" in obj or "multicam" in obj or "video" in obj):
            for k in ("eval_1x", "multicam", "video", "portrait", "raw_audit"):
                if isinstance(obj.get(k), dict):
                    _ingest(obj[k])
            return
        mode = obj.get("mode")
        if mode == "multicam":
            buckets["multicam"].append(obj)
            return
        if mode == "multicam_batch":
            for sc in obj.get("scenes", []):
                _ingest(sc)
            return
        if mode == "video":
            buckets["video"].append(obj)
            return
        if mode == "portrait":
            buckets["portrait"].append(obj)
            return
        if mode == "raw_audit":
            buckets["raw_audit"].append(obj)
            return
        if "scenes" in obj and isinstance(obj["scenes"], list):
            for sc in obj["scenes"]:
                ref_l = sc.get("reference", "")
                ref_s = next((x for x in sc.get("samples", []) if x.get("label") == ref_l), None)
                for s in sc.get("samples", []):
                    if s.get("label") != ref_l:
                        s_copy = dict(s)
                        s_copy["_scene"] = sc.get("name", "scene")
                        if ref_s is not None:
                            s_copy["_ref"] = ref_s
                        buckets["still_samples"].append(s_copy)
            return
        if "samples" in obj and isinstance(obj["samples"], list):
            ref_l = obj.get("reference", "")
            ref_s = next((x for x in obj.get("samples", []) if x.get("label") == ref_l), None)
            for s in obj["samples"]:
                if s.get("label") != ref_l:
                    s_copy = dict(s)
                    s_copy["_scene"] = obj.get("name", "default")
                    if ref_s is not None:
                        s_copy["_ref"] = ref_s
                    buckets["still_samples"].append(s_copy)

    for rep in reports:
        _ingest(rep)
    return buckets


def correlate_triage_suspects(
    reports: Sequence[Dict[str, Any]],
    log_text: Optional[str] = None,
) -> Dict[str, Any]:
    """Correlate eval_iq visual defects with NX789J cam3ad/dcam/AF telemetry into ranked suspects."""
    tel = parse_nx789j_cam_log(log_text or "")
    blocks = _collect_triage_blocks(reports)
    suspects: List[Dict[str, Any]] = []

    def _add(
        severity: str,
        confidence: float,
        defect_code: str,
        stage: str,
        evidence: str,
        files: str,
        remediation: str,
    ) -> None:
        suspects.append({
            "severity": severity,
            "confidence": round(min(0.99, max(0.1, float(confidence))), 2),
            "defect_code": defect_code,
            "pipeline_stage": stage,
            "evidence": evidence,
            "likely_files": files,
            "remediation": remediation,
        })

    # 1. P0 Hardware / Kernel / Crash Faults & Stock-First USED_STOCK_SO Violations from log
    if tel["crash_markers"] > 0 or tel["dcam_hw_err"] > 0:
        _add(
            "P0_CRITICAL",
            0.98,
            "HW_OR_DAEMON_FAULT",
            "Kernel dcam / ICP / SMMU / cam3ad",
            f"dcam_hw_err={tel['dcam_hw_err']}, crash_markers={tel['crash_markers']}",
            "patches/xnu-12377/added/bsd/dev/redwood_dcam.c, userland/cam3ad/cam3ad_main.c",
            "Inspect CrashReporter .ips & dmesg for ICP timeout / SMMU fault / park_m4_warm shm lifecycle before tuning IQ.",
        )
    if not tel["used_stock_so_enforced"]:
        _add(
            "P0_CRITICAL",
            0.99,
            "STOCK_SO_BYPASSED_OR_SILENT_DOWNGRADE",
            "M3 Multi-Frame Stock libmfnr_network.so (Iron Law 1)",
            f"used_stock_so_bypass={tel['used_stock_so_bypass_events']}, silent_downgrade={tel['silent_downgrade_events']}, ok={tel['used_stock_so_ok_events']}",
            "userland/cam3ad/cam3ad_m3_m4_fusion.c, userland/cam3ad/cam3ad_mfnr_network.c, userland/camera_isp_spectra.c",
            "Restore genuine Stock libmfnr_network.so execution (USED_STOCK_SO 0x08 == 1); fix bionic/OpenCL/TFLite shim rather than falling back to custom C.",
        )
    if tel["jetsam_over_368mb"]:
        _add(
            "P1_HIGH",
            0.96,
            "CAM3AD_JETSAM_OVER_368MB",
            "cam3ad Jetsam Memory Budget (Iron Law 4)",
            f"cam3ad_peak_rss_kb={tel['cam3ad_peak_rss_kb']} (>= {JETSAM_PEAK_CEILING_KB} KB / 368 MiB)",
            "userland/cam3ad/cam3ad_m3_m4_fusion.c, userland/cam3ad/cam3ad_main.c",
            "Keep cam3ad peak RSS < 368 MiB (park M4 warm session / purge SHM / cap burst N safely).",
        )
    if tel["ois_zero_flagged"]:
        _add(
            "P1_HIGH",
            0.90,
            "OIS_DISABLED_OIS_MODE_ZERO",
            "Main Sensor DW9784 OIS Closed-Loop (Iron Law 2)",
            f"ois_mode_vals={tel['ois_mode_vals']} (ois_mode=0 detected with live frames)",
            "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c",
            "Enable DW9784 OIS closed-loop stabilization instead of running handheld multi-frame captures at ois_mode=0.",
        )

    # 2. Still-photo IQ defects correlated with AEC/ADRC/M3/M4/AF/CCM telemetry
    for s in blocks["still_samples"]:
        tag = f"{s.get('_scene', 'default')}:{s.get('label', '?')}"
        dev = s.get("delta_ev_lin_mean")
        crush = float(s.get("shadow_crush_pct") or 0.0)
        hl = float(s.get("hl_clip_any_ch_pct") or 0.0)
        p5 = float(s.get("p5") or 0.0)
        dcb = float(s.get("shadow_delta_cb") or 0.0)
        dcr = float(s.get("shadow_delta_cr") or 0.0)
        mtf = float(s.get("mtf50_center") or 0.0)
        de = float(s.get("double_edge_ratio") or 0.0)
        ny = float(s.get("noise_sigma_y") or 0.0)
        nyd = float(s.get("noise_sigma_y_dark") or 0.0)

        # 2a. Severe underexposure / shadow crush
        if (dev is not None and dev < -0.45) or crush > 2.5:
            adrc_low = tel["adrc_min"] is not None and tel["adrc_min"] < 1.15
            m3_corr = tel["m3_active"] > 0 or adrc_low
            conf = 0.94 if m3_corr else 0.78
            dev_s = f"{dev:+.2f}" if dev is not None else "N/A"
            ev_s = f"[{tag}] dEV_lin={dev_s} crush={crush:.2f}%"
            if m3_corr:
                ev_s += f" + log(M3={tel['m3_active']}, adrc_min={tel['adrc_min']})"
            _add(
                "P1_HIGH",
                conf,
                "UNDEREXPOSURE_ADRC_HDR",
                "M3 DeghostHDR / ADRC Soft-Knee & AEC Target",
                ev_s,
                "userland/cam3ad/cam3ad_m3_m4_fusion.c, userland/camera_isp_spectra.c",
                "Verify DeghostHDR EV0 anchoring, night raw_adrc >= 1.25 floor, and sp_clamp_freerun_adrc soft-knee.",
            )

        # 2b. Overexposure / highlight blowout / lifted gray black-point (reference-aware)
        ref_s = s.get("_ref") or {}
        ref_hl = float(ref_s.get("hl_clip_any_ch_pct") or 0.0)
        ref_p5 = float(ref_s.get("p5") or 0.0)
        hl_bad = hl > max(3.0, ref_hl + 1.5) if ref_hl > 0.0 else (hl > 3.0)
        p5_bad = p5 > max(18.0, ref_p5 + 6.0) if ref_p5 > 0.0 else (p5 > 18.0)
        if (dev is not None and dev > 0.35) or hl_bad or p5_bad:
            adrc_hi = tel["adrc_max"] is not None and tel["adrc_max"] > 2.2
            conf = 0.90 if (adrc_hi or tel["sw_fallback"] > 0) else 0.76
            dev_s = f"{dev:+.2f}" if dev is not None else "N/A"
            ev_s = f"[{tag}] dEV_lin={dev_s} HLClip={hl:.2f}% p5={p5:.1f}"
            if adrc_hi:
                ev_s += f" + log(adrc_max={tel['adrc_max']})"
            _add(
                "P1_HIGH",
                conf,
                "OVEREXPOSURE_OR_LIFTED_BLACK",
                "AEC Highlight Headroom / OFE Black-Level & DRC",
                ev_s,
                "userland/camera_isp_spectra.c, userland/cam3ad/cam3ad_main.c",
                "Check OFE BL=64 subtraction, tighten highlight-protection knee, and cap freerun ADRC boost.",
            )

        # 2c. Shadow color cast (blue/cool or green/magenta)
        if abs(dcb) > 3.0 or abs(dcr) > 3.0:
            hi_iso = tel["iso_max"] is not None and tel["iso_max"] >= 1600
            conf = 0.91 if (hi_iso or tel["ccm_warn"] > 0) else 0.78
            tint = "cool/blue" if dcb > 3.0 else ("warm/yellow" if dcb < -3.0 else "magenta/green")
            ev_s = f"[{tag}] shadow dCb={dcb:+.1f} dCr={dcr:+.1f} ({tint})"
            if hi_iso:
                ev_s += f" + log(ISO_max={tel['iso_max']})"
            if tel["ccm_warn"] > 0:
                ev_s += f" + log(ccm/tintless_warn={tel['ccm_warn']})"
            _add(
                "P1_HIGH",
                conf,
                "SHADOW_CHROMA_CAST",
                "M3 High-ISO Dark-Spike / Tintless232 / Shadow AWB-CCM",
                ev_s,
                "userland/cam3ad/cam3ad_m3_m4_fusion.c, userland/cam3ad/cam3ad_main.c",
                "Verify dark-zone 5.0*sigma outlier rejection at ISO>=1600, !sp.is_isz_2x Tintless232 guard, and shadow WB calibration.",
            )

        # 2d. Low center sharpness -> distinguish AF mis-focus vs SW ISP fallback vs optical blur
        ref_mtf = float(ref_s.get("mtf50_center") or 0.0)
        mtf_low = 0.0 < mtf < 0.30 and (ref_mtf <= 0.0 or mtf < ref_mtf * 0.85)
        if mtf_low:
            af_stuck = bool(tel["af_dacs"]) and (max(tel["af_dacs"]) <= 10 or (max(tel["af_dacs"]) - min(tel["af_dacs"]) == 0 and tel["pd_confs"] and max(tel["pd_confs"]) == 0))
            if af_stuck or tel["ois_i2c_err"] > 0 or tel["fsbp_af_err"] > 0:
                _add(
                    "P1_HIGH",
                    0.95,
                    "AF_MISFOCUS_OR_OIS_FAULT",
                    "AF / DW9784 VCM / PDLib / fsbp_Autofocus",
                    f"[{tag}] MTF50_center={mtf:.3f} + log(dacs={tel['af_dacs'][:4]}, ois_i2c={tel['ois_i2c_err']}, fsbp_af={tel['fsbp_af_err']})",
                    "userland/camera_device_stream.inc, userland/cam3ad/",
                    "Inspect DW9784 I2C DAC sweep convergence, PDLib confidence, and ensure YUV 420f format reaches fsbp_Autofocus.",
                )
            elif tel["sw_fallback"] > 0:
                _add(
                    "P1_HIGH",
                    0.92,
                    "M4_FALLBACK_SOFT_ISP",
                    "M4 SPG4 Still Routing -> SW ISP Fallback",
                    f"[{tag}] MTF50_center={mtf:.3f} + log(sw_fallback={tel['sw_fallback']})",
                    "userland/cam3ad/cam3ad_main.c, userland/camera_isp_spectra.c",
                    "Diagnose why M4 SPG4 fell back to single-frame SW ISP (check cam3ad op=7/op=10 return code & memory budget).",
                )
            else:
                _add(
                    "P2_MEDIUM",
                    0.72,
                    "LOW_CENTER_SHARPNESS",
                    "AF Convergence / ASF352 Sharpening / Motion Blur",
                    f"[{tag}] MTF50_center={mtf:.3f} (<0.30 cy/px)",
                    "userland/camera_isp_spectra.c, userland/camera_device_stream.inc",
                    "Check still_wait_frames AF lock settle, shutter speed (ET), and IPE680 ASF352 tier selection.",
                )

        # 2e. Multi-frame ghosting (reference-aware to prevent false alerts on periodic stripes)
        ref_de = float(ref_s.get("double_edge_ratio") or 0.0)
        de_bad = de > max(0.10, ref_de + 0.04) if ref_de > 0.0 else (de > 0.10)
        if de_bad or (s.get("align_registered") and float(s.get("align_edge_ncc_mean") or 1.0) < 0.78):
            conf = 0.90 if (tel["m3_active"] > 0 or tel["m4_ok"] > 0 or (tel["et_ms_max"] or 0) > 33.0) else 0.76
            _add(
                "P1_HIGH",
                conf,
                "MULTIFRAME_GHOSTING",
                "M3/M4 Tile Alignment & Deghosting",
                f"[{tag}] double_edge={de:.3f}, et_max={tel['et_ms_max']}ms, M3={tel['m3_active']}",
                "userland/cam3ad/cam3ad_m3_m4_fusion.c, userland/cam3ad/cam3ad_stock_opencl_hdr_kernels.inc",
                "Tighten motion-rejection weight in DeghostHDR/MFNR alignment and verify OIS lock during burst capture.",
            )

        # 2f. High noise
        if ny > 2.2 or nyd > 3.0:
            conf = 0.88 if (tel["sw_fallback"] > 0 or (tel["iso_max"] or 0) >= 1600) else 0.74
            _add(
                "P2_MEDIUM",
                conf,
                "EXCESS_LUMA_NOISE",
                "M3 MFNR / M4 IPE680 ANR142 Gain Mapping",
                f"[{tag}] NoiseY={ny:.2f}, NoiseDark={nyd:.2f}, sw_fallback={tel['sw_fallback']}, ISO_max={tel['iso_max']}",
                "userland/cam3ad/cam3ad_m3_m4_fusion.c, userland/camera_isp_spectra.c",
                "Verify 5F/8F MFNR engaged (no SW fallback) and check camera_id=30 2x ISZ eff_sensor_gain scaling.",
            )

    # 3. Video / Magnifier stepless zoom defects
    for v in blocks["video"]:
        vf = set(f.split("(")[0] for f in v.get("failures", []))
        if vf & {"FROZEN_STUTTER", "ZOOM_STEPPED_STALL", "ZOOM_JERK_HITCH", "ZOOM_STEP_JUMP", "FRAME_PACING_JITTER", "FRAME_DROPS"}:
            corr_hits = tel["fsbp_af_err"] + tel["zoom_isz_blk_max"] + tel["hdr_drops_max"] + tel["av_resync_max"]
            conf = 0.96 if corr_hits > 0 else 0.82
            _add(
                "P1_HIGH",
                conf,
                "VIDEO_STUTTER_OR_STEPPED_ZOOM",
                "Video Stream / Magnifier Zoom Ramp / Pixel Format",
                f"video_flags={sorted(vf)}, p99={v.get('dt_p99_ms')}ms, stall={v.get('zoom_stall_pct')}% + log(fsbp_af={tel['fsbp_af_err']}, zoom_isz_blk={tel['zoom_isz_blk_max']}, hdr_drops={tel['hdr_drops_max']})",
                "userland/camera_device_stream.inc, userland/inject_torch26.c",
                "Ensure cam_zoom_drag_guard blocks ISZ reconfig during drag, keep worker mutex <0.1ms, and avoid PF_BGRA into fsbp_Autofocus.",
            )
        if vf & {"AE_FLICKER", "AWB_FLICKER", "AF_HUNTING"}:
            _add(
                "P2_MEDIUM",
                0.80,
                "VIDEO_AE_AWB_AF_INSTABILITY",
                "Continuous Video AEC / AWB / CAF Loop",
                f"video_flags={sorted(vf)}, flicker_p95={v.get('flicker_ev_p95')}EV, af_cycles={v.get('af_hunting_cycles')}",
                "userland/camera_device_stream.inc, userland/camera_isp_spectra.c",
                "Check anti-banding 50/60Hz shutter snapping, AEC damping, and CAF hysteresis window.",
            )

    # 4. MultiCam & UDC defects
    for mc in blocks["multicam"]:
        for t in mc.get("transitions", []):
            tf = set(f.split("(")[0] for f in t.get("failures", []))
            if tf & {"X_DEV", "X_AWB_CHROMA", "X_AWB_RGB", "X_CCT"}:
                _add(
                    "P1_HIGH",
                    0.86,
                    "MULTICAM_AE_AWB_DISCONTINUITY",
                    f"MultiCam Sync ({t.get('pair')})",
                    f"{t.get('pair')}: FOV dEV={float(t.get('fov_delta_ev_lin_mean') or 0.0):+.2f}, dCb/dCr={float(t.get('fov_delta_cb') or 0.0):+.1f}/{float(t.get('fov_delta_cr') or 0.0):+.1f}, dMired={float(t.get('delta_mired') or 0.0):+.0f}",
                    "userland/camera_isp_spectra.c, userland/cam3ad/cam3ad_main.c",
                    "Align cross-sensor AE target & master-to-slave AWB/CCM handoff between OV50D40 UW, OV50E40 1x, and 2x ISZ.",
                )
            if "SHARPNESS_STEP_FLAT" in tf:
                _add(
                    "P1_HIGH",
                    0.88,
                    "ISZ_2X_DIGITAL_FALLBACK",
                    f"2x ISZ Mode-0 Routing ({t.get('pair')})",
                    f"{t.get('pair')}: step_ratio={float(t.get('sharpness_step_ratio') or 0.0):.2f}x ({t.get('sharpness_step_grade')})",
                    "userland/camera_device_stream.inc, userland/camera_isp_spectra.c",
                    "Verify 50MP Mode-0 crop (camera_id=30) actually engages at 2x instead of digitally upscaling 1x binned frames.",
                )
        u = mc.get("udc_health")
        if isinstance(u, dict) and u.get("failures"):
            uf = set(f.split("(")[0] for f in u["failures"])
            if "UDC_HAZE_VEIL" in uf:
                _add(
                    "P1_HIGH",
                    0.92,
                    "UDC_OLED_HAZE_VEIL",
                    "Front UDC Stage A Dehaze / Preview Anti-Veil",
                    f"UDC p5={u.get('p5')}, veil_ratio={u.get('veil_ratio')}",
                    "docs/cam_eval/STOCK_UDC_MATH_SPEC.md, userland/cam3ad/cam3ad_main.c",
                    "Confirm Stage A libdehaze_nvx.so (op=9) is active for UDC stills and librmMug-lib.so Block 1 LUT+3x3 CLAHE for preview.",
                )
            if "UDC_PURPLE_FRINGE" in uf:
                _add(
                    "P2_MEDIUM",
                    0.85,
                    "UDC_BACKLIGHT_PURPLE_FRINGE",
                    "Front UDC Backlight Diffraction Guard",
                    f"UDC purple_hi_excess={float(u.get('purple_hi_excess') or 0.0):+.4f} over {float(u.get('purple_hi_pct') or 0.0):.2f}% px",
                    "docs/cam_eval/STOCK_UDC_MATH_SPEC.md (§4.3)",
                    "Apply depurple_544_544 (R4|G4|B4 [0,1] DIRECT) blended strictly under highlight-magenta mask (Y>140, 0.5*(R+B)-G>0.03).",
                )

    # 5. Portrait & RAW Calibration defects
    for pr in blocks["portrait"]:
        if pr.get("failures"):
            _add(
                "P2_MEDIUM",
                0.84,
                "PORTRAIT_MATTING_OR_SKIN_DEFECT",
                "Portrait Depth Segmentation / Bokeh Composite",
                f"portrait_flags={pr['failures']}, sep={pr.get('bokeh_separation_ratio')}x, halo={pr.get('edge_halo_width_px')}px",
                "userland/camera_device_stream.inc, userland/cam3ad/",
                "Pre-blur background with hole-filled alpha matte before foreground composite to avoid halo bleed & subject overblur.",
            )
    for rw in blocks["raw_audit"]:
        if rw.get("failures"):
            _add(
                "P1_HIGH",
                0.93,
                "RAW_SENSOR_CALIBRATION_FAULT",
                f"Sensor Hardware / CSI / Tuning ({rw.get('sensor')})",
                f"raw_flags={rw['failures']}, BL={rw.get('bl_per_channel')}, k_ratio={rw.get('noise_k_ratio')}",
                "patches/xnu-12377/added/bsd/dev/redwood_dcam.c, userland/camera_isp_spectra.c",
                "Verify sensor pedestal BL=64, Bayer CFA order (RGGB/BGGR/GBRG), analog gain table, and DPC/LSC calibration.",
            )

    sev_rank = {"P0_CRITICAL": 0, "P1_HIGH": 1, "P2_MEDIUM": 2}
    suspects.sort(key=lambda x: (sev_rank.get(x["severity"], 9), -x["confidence"], x["defect_code"]))
    has_blocking = any(s["severity"] in ("P0_CRITICAL", "P1_HIGH") for s in suspects)
    return {
        "mode": "triage",
        "overall_pass": not has_blocking,
        "suspect_count": len(suspects),
        "telemetry_summary": tel,
        "suspects": suspects,
    }


def format_triage_markdown(triage: Dict[str, Any]) -> str:
    """Format ranked root-cause triage report as Markdown."""
    verdict = "CLEAN (0 P0/P1 suspects)" if triage["overall_pass"] else f"ACTION REQUIRED ({triage['suspect_count']} suspect(s))"
    lines = [
        f"### Automated Camera Root-Cause Triage — **{verdict}**",
        "| Rank | Sev | Conf | Defect Code | Pipeline Stage | Evidence | Likely Files & Remediation |",
        "| ---: | :---: | ---: | --- | --- | --- | --- |",
    ]
    for i, s in enumerate(triage["suspects"], 1):
        lines.append(
            f"| {i} | **{s['severity']}** | {s['confidence']:.2f} | `{s['defect_code']}` "
            f"| {s['pipeline_stage']} | {s['evidence']} | `{s['likely_files']}` — {s['remediation']} |"
        )
    if not triage["suspects"]:
        lines.append("| - | **OK** | 1.00 | `NONE` | All inspected stages nominal | No visual or log anomalies | Ready to promote |")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Single-File Offline HTML Morning Summary Dashboard (--dashboard)
# ---------------------------------------------------------------------------

def _svg_trend_chart(rows: Sequence[Dict[str, Any]]) -> str:
    """Render a zero-dependency inline SVG polyline chart of chronological ObjParity/10."""
    pts: List[Tuple[str, float, str]] = []
    for r in rows:
        p = r.get("parity_score_10")
        if p is None:
            continue
        lbl = str(r.get("wave") or r.get("sample") or "")
        pts.append((lbl, float(p), str(r.get("trend_status") or "BASELINE")))

    if not pts:
        return '<div class="empty-note">No chronological ObjParity/10 rows available for trend plot.</div>'

    w, h = 760, 220
    pad_l, pad_r, pad_t, pad_b = 46, 24, 20, 44
    pw = w - pad_l - pad_r
    ph = h - pad_t - pad_b

    def _xy(idx: int, val: float) -> Tuple[float, float]:
        x = pad_l + (pw * 0.5 if len(pts) == 1 else pw * (idx / float(len(pts) - 1)))
        y = pad_t + ph * (1.0 - max(0.0, min(10.0, val)) / 10.0)
        return x, y

    svg_lines = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="220" role="img" aria-label="Objective Parity Trend Chart">',
        '<defs><linearGradient id="pFill" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0%" stop-color="#38bdf8" stop-opacity="0.32"/>'
        '<stop offset="100%" stop-color="#38bdf8" stop-opacity="0.02"/>'
        "</linearGradient></defs>",
    ]
    # Horizontal gridlines at 0, 2.5, 5.0, 7.5, 10.0
    for gv in (0.0, 2.5, 5.0, 7.5, 10.0):
        _, gy = _xy(0, gv)
        svg_lines.append(
            f'<line x1="{pad_l}" y1="{gy:.1f}" x2="{w - pad_r}" y2="{gy:.1f}" stroke="#334155" stroke-width="1"/>'
        )
        svg_lines.append(
            f'<text x="{pad_l - 8}" y="{gy + 4:.1f}" fill="#94a3b8" font-size="11" text-anchor="end">{gv:.1f}</text>'
        )

    # Target 9.0/10 dashed reference line
    _, ty = _xy(0, 9.0)
    svg_lines.append(
        f'<line x1="{pad_l}" y1="{ty:.1f}" x2="{w - pad_r}" y2="{ty:.1f}" '
        f'stroke="#22c55e" stroke-width="1.2" stroke-dasharray="5,4"/>'
    )
    svg_lines.append(
        f'<text x="{w - pad_r}" y="{ty - 4:.1f}" fill="#4ade80" font-size="10" text-anchor="end">Target 9.0/10</text>'
    )

    coords = [_xy(i, v) for i, (_, v, _) in enumerate(pts)]
    if len(coords) >= 2:
        poly_pts = " ".join(f"{x:.1f},{y:.1f}" for x, y in coords)
        area_pts = f"{coords[0][0]:.1f},{pad_t + ph:.1f} {poly_pts} {coords[-1][0]:.1f},{pad_t + ph:.1f}"
        svg_lines.append(f'<polygon points="{area_pts}" fill="url(#pFill)"/>')
        svg_lines.append(f'<polyline points="{poly_pts}" fill="none" stroke="#38bdf8" stroke-width="2.5"/>')

    status_colors = {
        "IMPROVED": "#22c55e",
        "REGRESSED": "#ef4444",
        "FLAT": "#38bdf8",
        "BASELINE": "#a78bfa",
    }
    max_lbls = 10
    step = max(1, (len(pts) + max_lbls - 1) // max_lbls)
    for i, ((lbl, val, st), (x, y)) in enumerate(zip(pts, coords)):
        col = status_colors.get(st, "#38bdf8")
        svg_lines.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="{col}" stroke="#0f172a" stroke-width="1.5"/>'
        )
        svg_lines.append(
            f'<text x="{x:.1f}" y="{max(12.0, y - 9.0):.1f}" fill="#e2e8f0" font-size="10.5" text-anchor="middle">{val:.2f}</text>'
        )
        if i % step == 0 or i == len(pts) - 1:
            short_lbl = lbl if len(lbl) <= 14 else (lbl[:12] + "..")
            svg_lines.append(
                f'<text x="{x:.1f}" y="{h - 14}" fill="#94a3b8" font-size="10.5" text-anchor="middle">{html.escape(short_lbl)}</text>'
            )
    svg_lines.append("</svg>")
    return "\n".join(svg_lines)


def build_dashboard_bundle(
    reports: Sequence[Tuple[str, Dict[str, Any]]],
    log_text: Optional[str] = None,
    scene_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Assemble wave_verdict, trend ledger, triage, subsystem & live-verify payloads for HTML dashboard."""
    trend_entries: List[Tuple[str, Dict[str, Any]]] = []
    explicit_trend: Optional[Dict[str, Any]] = None
    explicit_triage: Optional[Dict[str, Any]] = None
    live_verify: Optional[Dict[str, Any]] = None
    latest_wave: Optional[Dict[str, Any]] = None
    latest_multicam: Optional[Dict[str, Any]] = None
    latest_video: Optional[Dict[str, Any]] = None
    latest_portrait: Optional[Dict[str, Any]] = None
    latest_raw: Optional[Dict[str, Any]] = None
    latest_exif: Optional[Dict[str, Any]] = None
    latest_eval_1x: Optional[Dict[str, Any]] = None
    triage_inputs: List[Dict[str, Any]] = []

    for tag, obj in reports:
        if not isinstance(obj, dict):
            continue
        if obj.get("schema") in ("nx789j.cam.verify.v1", "nx789j.cam.series.v1"):
            live_verify = obj
            continue
        mode = obj.get("mode")
        if mode == "trend":
            explicit_trend = obj
            continue
        if mode == "triage":
            explicit_triage = obj
            continue
        if mode == "exif_audit":
            latest_exif = obj
            continue
        if mode == "multicam":
            latest_multicam = obj
            triage_inputs.append(obj)
            continue
        if mode == "video":
            latest_video = obj
            triage_inputs.append(obj)
            continue
        if mode == "portrait":
            latest_portrait = obj
            triage_inputs.append(obj)
            continue
        if mode == "raw_audit":
            latest_raw = obj
            triage_inputs.append(obj)
            continue
        if "wave_name" in obj and ("eval_1x" in obj or "multicam" in obj or "video" in obj):
            latest_wave = obj
            trend_entries.append((str(obj.get("wave_name") or tag), obj))
            if isinstance(obj.get("eval_1x"), dict):
                latest_eval_1x = obj["eval_1x"]
            if isinstance(obj.get("multicam"), dict):
                latest_multicam = obj["multicam"]
            if isinstance(obj.get("video"), dict):
                latest_video = obj["video"]
            if isinstance(obj.get("portrait"), dict):
                latest_portrait = obj["portrait"]
            if isinstance(obj.get("raw_audit"), dict):
                latest_raw = obj["raw_audit"]
            if isinstance(obj.get("exif_audit"), dict):
                latest_exif = obj["exif_audit"]
            continue
        if "scenes" in obj or "samples" in obj:
            trend_entries.append((tag, obj))
            latest_eval_1x = obj
            triage_inputs.append(obj)

    ledger = explicit_trend or (build_trend_ledger(trend_entries, scene_filter=scene_filter) if trend_entries else {
        "mode": "trend", "wave_count": 0, "row_count": 0, "best_wave": None,
        "best_parity_10": None, "net_parity_progress_by_scene": {}, "rows": [],
    })

    if explicit_triage is not None:
        triage = explicit_triage
    elif latest_wave is not None and isinstance(latest_wave.get("triage"), dict) and not triage_inputs and not log_text:
        triage = latest_wave["triage"]
    else:
        combined_triage_in: List[Dict[str, Any]] = []
        if latest_wave is not None:
            combined_triage_in.append(latest_wave)
        combined_triage_in.extend(triage_inputs)
        triage = correlate_triage_suspects(combined_triage_in, log_text=log_text)

    # Extract latest candidate subscores for bar visualization
    latest_subscores: Optional[Dict[str, float]] = None
    latest_sample_label: Optional[str] = None
    if isinstance(latest_eval_1x, dict):
        sample_list: List[Dict[str, Any]] = []
        ref_l = latest_eval_1x.get("reference", "")
        if "samples" in latest_eval_1x:
            sample_list = [s for s in latest_eval_1x.get("samples", []) if s.get("label") != ref_l]
        elif "scenes" in latest_eval_1x and latest_eval_1x["scenes"]:
            sc0 = latest_eval_1x["scenes"][-1]
            rl0 = sc0.get("reference", "")
            sample_list = [s for s in sc0.get("samples", []) if s.get("label") != rl0]
        if sample_list:
            cand_last = sample_list[-1]
            latest_sample_label = str(cand_last.get("label") or "")
            if isinstance(cand_last.get("subscores"), dict):
                latest_subscores = cand_last["subscores"]

    # Determine overall banner pass/fail
    overall_pass = True
    hold_reasons: List[str] = []
    if latest_wave is not None and not latest_wave.get("overall_pass", True):
        overall_pass = False
        hold_reasons.extend(str(x) for x in latest_wave.get("gate_failures", []))
    if live_verify is not None and live_verify.get("verdict") != "PASS":
        overall_pass = False
        hold_reasons.append(f"LIVE_CAM_VERIFY_FAIL({live_verify.get('checks_failed', 0)} failed)")
    if triage is not None and not triage.get("overall_pass", True):
        overall_pass = False
        p01 = sum(1 for s in triage.get("suspects", []) if s.get("severity") in ("P0_CRITICAL", "P1_HIGH"))
        hold_reasons.append(f"TRIAGE_BLOCKERS({p01} P0/P1)")

    return {
        "mode": "dashboard",
        "overall_pass": overall_pass,
        "hold_reasons": hold_reasons,
        "latest_wave_name": (
            str(latest_wave["wave_name"])
            if latest_wave and latest_wave.get("wave_name")
            else (str(ledger["rows"][-1]["wave"]) if ledger.get("rows") else "current")
        ),
        "latest_sample_label": latest_sample_label,
        "latest_subscores": latest_subscores,
        "ledger": ledger,
        "triage": triage,
        "multicam": latest_multicam,
        "video": latest_video,
        "portrait": latest_portrait,
        "raw_audit": latest_raw,
        "exif_audit": latest_exif,
        "live_verify": live_verify,
    }


def render_dashboard_html(
    bundle: Dict[str, Any],
    title: str = "NX789J Overnight Camera IQ & Health Dashboard",
) -> str:
    """Render a completely self-contained offline HTML5 morning review dashboard (zero CDN)."""
    esc = html.escape
    ledger = bundle.get("ledger") or {}
    rows = ledger.get("rows") or []
    triage = bundle.get("triage") or {"overall_pass": True, "suspect_count": 0, "suspects": []}
    mc = bundle.get("multicam")
    vid = bundle.get("video")
    pr = bundle.get("portrait")
    rw = bundle.get("raw_audit")
    ex_aud = bundle.get("exif_audit")
    lv = bundle.get("live_verify")
    subscores = bundle.get("latest_subscores")

    banner_cls = "badge-pass" if bundle.get("overall_pass") else "badge-fail"
    banner_txt = (
        "PASS — READY TO PROMOTE"
        if bundle.get("overall_pass")
        else ("HOLD — " + ", ".join(bundle.get("hold_reasons") or ["GATE_FAIL"]))
    )

    best_par = ledger.get("best_parity_10")
    best_wave = ledger.get("best_wave") or "-"
    net_map = ledger.get("net_parity_progress_by_scene") or {}
    net_str = ", ".join(f"{k}: {v:+.2f}" for k, v in net_map.items()) if net_map else "single point"

    mc_kpi = f"{mc['multicam_score_10']:.2f}/10" if isinstance(mc, dict) and mc.get("multicam_score_10") is not None else "N/A"
    vid_kpi = f"{vid['video_score_10']:.2f}/10" if isinstance(vid, dict) and vid.get("video_score_10") is not None else "N/A"
    lv_kpi = (
        f"{lv['verdict']} ({lv.get('checks_passed', 0)}/{lv.get('checks_passed', 0) + lv.get('checks_failed', 0)})"
        if isinstance(lv, dict)
        else "N/A"
    )
    lv_cls = "kpi-ok" if (isinstance(lv, dict) and lv.get("verdict") == "PASS") else ("kpi-bad" if isinstance(lv, dict) else "")
    tr_cnt = int(triage.get("suspect_count") or 0)
    tr_cls = "kpi-ok" if triage.get("overall_pass") else "kpi-bad"
    tr_kpi = "CLEAN (0 P0/P1)" if triage.get("overall_pass") else f"{tr_cnt} Suspect(s)"

    # 1. Subscore bars HTML
    sub_html = ""
    if isinstance(subscores, dict) and subscores:
        bar_rows = []
        axis_names = [
            ("exposure", "Exposure Parity"),
            ("dynamic_range", "Dynamic Range & Tone"),
            ("color_wb", "Color & Shadow WB"),
            ("sharpness", "Sharpness (MTF50)"),
            ("noise", "Noise Control"),
            ("ghosting", "Ghosting & Alignment"),
        ]
        for key, label in axis_names:
            if key not in subscores:
                continue
            v = float(subscores[key])
            pct = max(0.0, min(100.0, v * 10.0))
            col = "#22c55e" if v >= 8.5 else ("#f59e0b" if v >= 6.5 else "#ef4444")
            bar_rows.append(
                f'<div class="bar-row"><span class="bar-lbl">{esc(label)}</span>'
                f'<div class="bar-track"><div class="bar-fill" style="width:{pct:.1f}%;background:{col};"></div></div>'
                f'<span class="bar-val">{v:.2f}/10</span></div>'
            )
        if bar_rows:
            sample_tag = f" ({esc(str(bundle.get('latest_sample_label') or ''))})" if bundle.get("latest_sample_label") else ""
            sub_html = f'<section class="card"><h2>Latest 1x Objective Subscores{sample_tag}</h2>' + "\n".join(bar_rows) + "</section>"

    # 2. Triage table HTML
    tr_rows = []
    for i, s in enumerate(triage.get("suspects", []), 1):
        sev = str(s.get("severity") or "P2_MEDIUM")
        scls = "pill-p0" if sev == "P0_CRITICAL" else ("pill-p1" if sev == "P1_HIGH" else "pill-p2")
        tr_rows.append(
            f"<tr><td>{i}</td><td><span class='pill {scls}'>{esc(sev)}</span></td>"
            f"<td>{float(s.get('confidence') or 0.0):.2f}</td>"
            f"<td><code>{esc(str(s.get('defect_code') or ''))}</code></td>"
            f"<td>{esc(str(s.get('pipeline_stage') or ''))}</td>"
            f"<td>{esc(str(s.get('evidence') or ''))}</td>"
            f"<td><code>{esc(str(s.get('likely_files') or ''))}</code><br/>{esc(str(s.get('remediation') or ''))}</td></tr>"
        )
    if not tr_rows:
        tr_rows.append("<tr><td colspan='7' class='ok-row'>All inspected visual &amp; telemetry stages nominal — 0 blocking suspects.</td></tr>")
    triage_html = (
        '<section class="card"><h2>Automated Root-Cause Triage (--triage)</h2>'
        '<div class="tbl-wrap"><table><thead><tr>'
        '<th>#</th><th>Sev</th><th>Conf</th><th>Defect Code</th><th>Stage</th><th>Evidence</th><th>Likely Files &amp; Remediation</th>'
        '</tr></thead><tbody>' + "\n".join(tr_rows) + "</tbody></table></div></section>"
    )

    # 3. Chronological Trend Ledger HTML
    led_rows = []
    for r in rows:
        st = str(r.get("trend_status") or "")
        st_cls = "pill-ok" if st == "IMPROVED" else ("pill-p0" if st == "REGRESSED" else "pill-p2")
        dev_s = f"{r['delta_ev_lin_mean']:+.2f}" if r.get("delta_ev_lin_mean") is not None else "-"
        sh_s = f"{r['shadow_cast_norm']:.1f}" if r.get("shadow_cast_norm") is not None else "-"
        mtf_s = f"{r['mtf50_center']:.3f}" if r.get("mtf50_center") is not None else "-"
        ny_s = f"{r['noise_sigma_y']:.2f}" if r.get("noise_sigma_y") is not None else "-"
        par_s = f"{r['parity_score_10']:.2f}" if r.get("parity_score_10") is not None else "-"
        dp_s = f"{r['parity_delta_prev']:+.2f}" if r.get("parity_delta_prev") is not None else "-"
        led_rows.append(
            f"<tr><td>{esc(str(r.get('wave') or ''))}</td><td>{esc(str(r.get('scene') or ''))}</td>"
            f"<td>{esc(str(r.get('sample') or ''))}</td><td>{dev_s}</td><td>{sh_s}</td><td>{mtf_s}</td>"
            f"<td>{ny_s}</td><td><b>{par_s}</b></td><td>{dp_s}</td>"
            f"<td><span class='pill {st_cls}'>{esc(st)}</span></td></tr>"
        )
    trend_html = (
        '<section class="card"><h2>Multi-Wave Objective Parity Trend</h2>'
        + _svg_trend_chart(rows)
        + ('<div class="tbl-wrap"><table><thead><tr>'
           '<th>Wave</th><th>Scene</th><th>Sample</th><th>dEV_lin</th><th>ShadowCast</th>'
           '<th>MTF50 C</th><th>NoiseY</th><th>ObjParity/10</th><th>dPrev</th><th>Status</th>'
           '</tr></thead><tbody>' + "\n".join(led_rows) + "</tbody></table></div>" if led_rows else "")
        + "</section>"
    )

    # 4. Optional Subsystem Cards (MultiCam, Video, Portrait, RAW, Live Verify)
    extra_cards: List[str] = []
    if isinstance(mc, dict):
        t_rows = []
        for t in mc.get("transitions", []):
            fl = ", ".join(t.get("failures") or []) or "none"
            t_rows.append(
                f"<tr><td>{esc(str(t.get('pair')))}</td><td>{float(t.get('fov_delta_ev_lin_mean') or 0):+.2f}</td>"
                f"<td>{float(t.get('fov_delta_cb') or 0):+.1f}/{float(t.get('fov_delta_cr') or 0):+.1f}</td>"
                f"<td>{float(t.get('delta_mired') or 0):+.0f}</td>"
                f"<td>{float(t.get('sharpness_step_ratio') or 0):.2f}x ({esc(str(t.get('sharpness_step_grade')))})</td>"
                f"<td>{esc(fl)}</td></tr>"
            )
        extra_cards.append(
            f"<section class='card'><h2>MultiCam Consistency (Score {mc.get('multicam_score_10', 0):.2f}/10)</h2>"
            "<div class='tbl-wrap'><table><thead><tr><th>Pair</th><th>FOV dEV</th><th>dCb/dCr</th><th>dMired</th><th>Sharpness Step</th><th>Flags</th></tr></thead>"
            "<tbody>" + ("\n".join(t_rows) or "<tr><td colspan='6'>Single-lens or UDC-only report</td></tr>") + "</tbody></table></div></section>"
        )

    if isinstance(vid, dict):
        vfl = ", ".join(vid.get("failures") or []) or "none"
        extra_cards.append(
            f"<section class='card'><h2>Video &amp; Zoom Smoothness Audit (Score {vid.get('video_score_10', 0):.2f}/10)</h2>"
            "<div class='tbl-wrap'><table><thead><tr><th>Frames</th><th>Eff/Tgt FPS</th><th>dt p95/p99 (ms)</th><th>Drops/Freeze</th><th>Flicker p95</th><th>AF Hunt</th><th>Zoom Smooth</th><th>Flags</th></tr></thead><tbody>"
            f"<tr><td>{vid.get('frames_analyzed', 0)}</td><td>{vid.get('effective_fps', 0):.1f}/{vid.get('target_fps', 0):.1f}</td>"
            f"<td>{vid.get('dt_p95_ms', 0):.1f}/{vid.get('dt_p99_ms', 0):.1f}</td>"
            f"<td>{vid.get('dropped_frames', 0)}/{vid.get('frozen_dup_frames', 0)}</td>"
            f"<td>{vid.get('flicker_ev_p95', 0):.3f} EV</td><td>{vid.get('af_hunting_cycles', 0)}</td>"
            f"<td>{vid.get('zoom_step_smoothness_10', 10):.1f}/10</td><td>{esc(vfl)}</td></tr></tbody></table></div></section>"
        )

    if isinstance(pr, dict):
        pfl = ", ".join(pr.get("failures") or []) or "none"
        extra_cards.append(
            f"<section class='card'><h2>Portrait Bokeh &amp; Matting Audit (Score {pr.get('portrait_score_10', 0):.2f}/10)</h2>"
            f"<p>Mask: <code>{esc(str(pr.get('mask_source')))}</code> | Bokeh Sep: <b>{pr.get('bokeh_separation_ratio', 0):.2f}x</b> | "
            f"Halo: <b>{pr.get('edge_halo_width_px', 0):.1f} px</b> (bleed {pr.get('edge_max_bleed_dn', 0):.1f} DN) | "
            f"Skin Hue: <b>{pr.get('skin_hue_deg', 0):.1f}deg</b> | Flags: <code>{esc(pfl)}</code></p></section>"
        )

    if isinstance(rw, dict):
        rfl = ", ".join(rw.get("failures") or []) or "none"
        extra_cards.append(
            f"<section class='card'><h2>Bayer RAW Calibration Audit — {esc(str(rw.get('sensor')))} ({rw.get('raw_score_10', 0):.2f}/10)</h2>"
            f"<p>CFA: <code>{esc(str(rw.get('cfa')))}</code> | BL: <code>{esc(str(rw.get('bl_per_channel')))}</code> | "
            f"Hot/Dead/Clusters: <b>{rw.get('hot_pixel_count', 0)}/{rw.get('dead_pixel_count', 0)}/{rw.get('defect_cluster_count', 0)}</b> | "
            f"Noise k_ratio: <b>{rw.get('noise_k_ratio')}</b> (R2={rw.get('noise_r2')}) | Flags: <code>{esc(rfl)}</code></p></section>"
        )

    if isinstance(ex_aud, dict):
        ex_rows = []
        for it in ex_aud.get("files", []):
            efl = ", ".join(it.get("failures") or []) or "none"
            ex_rows.append(
                f"<tr><td>{esc(str(it.get('filename')))}</td><td>{esc(str(it.get('lens_model') or '-'))}</td>"
                f"<td>{it.get('focal_length_mm') or '-'}/{it.get('focal_length_35mm') or '-'}mm</td>"
                f"<td>f/{it.get('f_number') or '-'}</td><td>{it.get('exposure_time_s') or '-'}s / ISO {it.get('iso') or '-'}</td>"
                f"<td>{esc(str(it.get('color_profile') or 'NONE'))}</td><td><b>{it.get('exif_score_10', 0):.2f}</b></td><td>{esc(efl)}</td></tr>"
            )
        extra_cards.append(
            f"<section class='card'><h2>EXIF &amp; Display P3 Color-Profile Audit (Mean {ex_aud.get('mean_exif_score_10', 0):.2f}/10)</h2>"
            "<div class='tbl-wrap'><table><thead><tr><th>File</th><th>LensModel</th><th>Focal</th><th>f/</th><th>ET / ISO</th><th>Color Profile</th><th>Score</th><th>Flags</th></tr></thead>"
            "<tbody>" + ("\n".join(ex_rows) or "<tr><td colspan='8'>No files</td></tr>") + "</tbody></table></div></section>"
        )

    if isinstance(lv, dict):
        lv_rows = []
        for c in lv.get("checks", []):
            ok = bool(c.get("pass"))
            lv_rows.append(
                f"<tr><td><code>{esc(str(c.get('name')))}</code></td>"
                f"<td><span class='pill {'pill-ok' if ok else 'pill-p0'}'>{'PASS' if ok else 'FAIL'}</span></td>"
                f"<td>{esc(str(c.get('detail')))}</td></tr>"
            )
        extra_cards.append(
            f"<section class='card'><h2>Live Camera Health Contract (<code>{esc(str(lv.get('schema')))}</code>, profile=<code>{esc(str(lv.get('profile')))}</code>)</h2>"
            "<div class='tbl-wrap'><table><thead><tr><th>Invariant</th><th>Result</th><th>Detail</th></tr></thead>"
            "<tbody>" + ("\n".join(lv_rows) or "<tr><td colspan='3'>Fixture summary only</td></tr>") + "</tbody></table></div></section>"
        )

    css = (
        "body{margin:0;padding:24px;background:#0f172a;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1180px;margin:0 auto;}header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:20px;}"
        "h1{margin:0;font-size:1.5rem;color:#f8fafc;}h2{margin:0 0 12px 0;font-size:1.05rem;color:#38bdf8;letter-spacing:0.02em;}"
        ".badge-pass{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.85rem;}"
        ".badge-fail{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.85rem;}"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:18px;}"
        ".kpi{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:14px;}.kpi-lbl{font-size:0.76rem;color:#94a3b8;text-transform:uppercase;}"
        ".kpi-val{font-size:1.35rem;font-weight:700;margin-top:4px;color:#f8fafc;}.kpi-sub{font-size:0.78rem;color:#94a3b8;margin-top:2px;}"
        ".kpi-ok .kpi-val{color:#4ade80;}.kpi-bad .kpi-val{color:#f87171;}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:16px;}"
        ".tbl-wrap{overflow-x:auto;}table{width:100%;border-collapse:collapse;font-size:0.84rem;}"
        "th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #334155;vertical-align:top;}th{color:#94a3b8;font-weight:600;background:#162033;}"
        "code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:0.82em;color:#cbd5e1;}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.74rem;font-weight:700;}"
        ".pill-ok{background:#14532d;color:#86efac;}.pill-p0{background:#7f1d1d;color:#fecaca;}.pill-p1{background:#78350f;color:#fde68a;}.pill-p2{background:#1e3a5f;color:#bae6fd;}"
        ".bar-row{display:flex;align-items:center;gap:10px;margin:7px 0;}.bar-lbl{width:180px;font-size:0.85rem;color:#cbd5e1;}"
        ".bar-track{flex:1;height:10px;background:#0f172a;border-radius:6px;overflow:hidden;}.bar-fill{height:100%;border-radius:6px;}"
        ".bar-val{width:64px;text-align:right;font-size:0.84rem;font-weight:600;}.ok-row{color:#86efac;text-align:center;padding:12px;}"
        ".empty-note{color:#94a3b8;font-size:0.86rem;padding:8px 0;}footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:20px;}"
    )

    best_kpi = f"{best_par:.2f}/10" if best_par is not None else "N/A"
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{esc(title)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{esc(title)}</h1><div class=\"kpi-sub\">Latest Wave: <code>{esc(str(bundle.get('latest_wave_name')))}</code> | Offline Self-Contained Report</div></div>"
        f"<div class=\"{banner_cls}\">{esc(banner_txt)}</div></header>\n"
        "<div class=\"kpis\">"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Best ObjParity</div><div class=\"kpi-val\">{esc(best_kpi)}</div><div class=\"kpi-sub\">Wave: {esc(str(best_wave))} ({esc(net_str)})</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">MultiCam Score</div><div class=\"kpi-val\">{esc(mc_kpi)}</div><div class=\"kpi-sub\">0.5x / 1x / 2x / UDC</div></div>"
        f"<div class=\"kpi\"><div class=\"kpi-lbl\">Video Smoothness</div><div class=\"kpi-val\">{esc(vid_kpi)}</div><div class=\"kpi-sub\">Pacing / Flicker / Zoom</div></div>"
        f"<div class=\"kpi {lv_cls}\"><div class=\"kpi-lbl\">Live Daemon Contract</div><div class=\"kpi-val\">{esc(lv_kpi)}</div><div class=\"kpi-sub\">nx789j.cam.verify.v1</div></div>"
        f"<div class=\"kpi {tr_cls}\"><div class=\"kpi-lbl\">Root-Cause Triage</div><div class=\"kpi-val\">{esc(tr_kpi)}</div><div class=\"kpi-sub\">Visual &lt;-&gt; Telemetry</div></div>"
        "</div>\n"
        + trend_html + "\n"
        + sub_html + "\n"
        + triage_html + "\n"
        + "\n".join(extra_cards) + "\n"
        + "<footer>Generated offline by scripts/cam_eval/eval_iq.py --dashboard (zero external assets).</footer>\n"
        + "</div></body>\n</html>\n"
    )


# ---------------------------------------------------------------------------
# EXIF & Display P3 Color-Profile Completeness Audit (--exif-audit)
# ---------------------------------------------------------------------------

def _as_float(v: Any) -> Optional[float]:
    if isinstance(v, (list, tuple)) and v:
        v = v[0]
    try:
        if v is None:
            return None
        out = float(v)
        return out if math.isfinite(out) else None
    except (TypeError, ValueError):
        return None


def inspect_photo_metadata(path: pathlib.Path) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Extract EXIF & ICC/nclx color profile metadata from HEIC/JPEG/PNG/TIFF."""
    suffix = path.suffix.lower()
    exif: Dict[str, Any] = {}
    color_info: Dict[str, Any] = {"present": False, "name": None, "is_display_p3": False, "size_bytes": 0, "source": None}

    if suffix in (".heic", ".heif"):
        if Image is not None:
            try:
                import pillow_heif  # type: ignore
                pillow_heif.register_heif_opener()
                with Image.open(path) as im:
                    exif = _extract_exif(im)
                    ic = _parse_icc_profile_name(im.info.get("icc_profile"))
                    if ic["present"]:
                        color_info = dict(ic)
                        color_info["source"] = "pillow_heif:icc"
            except Exception:
                pass
        if not exif or not color_info["present"]:
            bmff_exif, bmff_color = _extract_heic_bmff_metadata(path)
            if not exif:
                exif = bmff_exif
            if not color_info["present"] and bmff_color["present"]:
                color_info = bmff_color
    elif Image is not None:
        with Image.open(path) as im:
            exif = _extract_exif(im)
            ic = _parse_icc_profile_name(im.info.get("icc_profile"))
            if ic["present"]:
                color_info = dict(ic)
                color_info["source"] = "icc_profile"

    # Fallback to EXIF ColorSpace tag if no embedded ICC / nclx
    if not color_info["present"] and "ColorSpace" in exif:
        cs = exif.get("ColorSpace")
        if cs == 1:
            color_info = {"present": True, "name": "sRGB (EXIF)", "is_display_p3": False, "size_bytes": 0, "source": "exif:ColorSpace"}
        elif cs == 65535:
            color_info = {"present": True, "name": "Uncalibrated/WideGamut (EXIF)", "is_display_p3": False, "size_bytes": 0, "source": "exif:ColorSpace"}
    return exif, color_info


def _audit_exif_dict(
    exif: Dict[str, Any],
    color_info: Dict[str, Any],
    filename: str,
    path_str: str = "",
    require_p3: bool = False,
    expect_lens: Optional[str] = None,
) -> Dict[str, Any]:
    """Audit EXIF & Display P3 color-profile completeness from already-extracted metadata dicts."""
    failures: List[str] = []
    exif = exif or {}
    cinfo = dict(color_info or {})
    if not cinfo.get("present") and "ColorSpace" in exif:
        cs = exif.get("ColorSpace")
        if cs == 1:
            cinfo = {"present": True, "name": "sRGB (EXIF)", "is_display_p3": False, "size_bytes": 0, "source": "exif:ColorSpace"}
        elif cs == 65535:
            cinfo = {"present": True, "name": "Uncalibrated/WideGamut (EXIF)", "is_display_p3": False, "size_bytes": 0, "source": "exif:ColorSpace"}
    cinfo.setdefault("present", bool(cinfo.get("name")))
    cinfo.setdefault("name", None)
    cinfo.setdefault("is_display_p3", False)
    cinfo.setdefault("size_bytes", 0)
    cinfo.setdefault("source", None)

    make = str(exif.get("Make") or "").strip()
    model = str(exif.get("Model") or "").strip()
    lens_model = str(exif.get("LensModel") or "").strip()
    dt = str(exif.get("DateTimeOriginal") or exif.get("DateTime") or "").strip()
    fl = _as_float(exif.get("FocalLength"))
    fl35 = _as_float(exif.get("FocalLengthIn35mmFilm"))
    fnum = _as_float(exif.get("FNumber"))
    et = _as_float(exif.get("ExposureTime"))
    iso = _as_float(exif.get("ISOSpeedRatings") if exif.get("ISOSpeedRatings") is not None else exif.get("PhotographicSensitivity"))
    orient = _as_float(exif.get("Orientation"))

    checks_total = 6
    checks_ok = 0

    if make and model:
        checks_ok += 1
    else:
        failures.append(f"MISSING_MAKE_MODEL(make={make!r},model={model!r})")

    if lens_model:
        checks_ok += 1
    else:
        failures.append("MISSING_LENS_MODEL")

    optics_ok = (
        fl is not None and 0.5 <= fl <= 200.0
        and fl35 is not None and 10.0 <= fl35 <= 300.0
        and fnum is not None and 0.9 <= fnum <= 22.0
    )
    if optics_ok:
        checks_ok += 1
    else:
        failures.append(f"MISSING_OR_INVALID_OPTICS(fl={fl},fl35={fl35},f={fnum})")

    exp_ok = (
        et is not None and 1e-6 <= et <= 30.0
        and iso is not None and 10.0 <= iso <= 102400.0
    )
    if exp_ok:
        checks_ok += 1
    else:
        failures.append(f"MISSING_OR_INVALID_EXPOSURE_ISO(et={et},iso={iso})")

    if dt and (orient is None or 1.0 <= orient <= 8.0):
        checks_ok += 1
    else:
        failures.append(f"MISSING_TIMESTAMP_OR_BAD_ORIENT(dt={dt!r},orient={orient})")

    if require_p3:
        if cinfo["is_display_p3"]:
            checks_ok += 1
        else:
            failures.append(f"MISSING_DISPLAY_P3_PROFILE(got={cinfo.get('name')!r})")
    else:
        if cinfo["present"]:
            checks_ok += 1
        else:
            failures.append("MISSING_COLOR_PROFILE")

    if expect_lens:
        checks_total += 1
        el = expect_lens.strip().lower()
        lens_match = True
        if el in ("0.5x", "uw"):
            lens_match = fl35 is not None and fl35 <= 18.5
        elif el in ("1x", "main", "wide"):
            lens_match = fl35 is not None and 19.0 <= fl35 <= 36.0
        elif el in ("2x", "isz"):
            lens_match = fl35 is not None and fl35 >= 40.0
        elif el in ("udc", "front"):
            lens_match = ("front" in lens_model.lower() or "udc" in lens_model.lower() or (fl35 is not None and 18.0 <= fl35 <= 35.0))
        if lens_match:
            checks_ok += 1
        else:
            failures.append(f"LENS_FOCAL_MISMATCH(expect={el},fl35={fl35},lens={lens_model!r})")

    score_10 = round(10.0 * checks_ok / float(checks_total), 2)
    return {
        "path": path_str,
        "filename": filename,
        "make": make or None,
        "model": model or None,
        "lens_model": lens_model or None,
        "focal_length_mm": round(fl, 2) if fl is not None else None,
        "focal_length_35mm": round(fl35, 1) if fl35 is not None else None,
        "f_number": round(fnum, 2) if fnum is not None else None,
        "exposure_time_s": round(et, 6) if et is not None else None,
        "iso": int(round(iso)) if iso is not None else None,
        "datetime": dt or None,
        "orientation": int(round(orient)) if orient is not None else None,
        "color_profile": cinfo["name"],
        "color_profile_source": cinfo.get("source"),
        "icc_size_bytes": int(cinfo.get("size_bytes") or 0),
        "is_display_p3": bool(cinfo["is_display_p3"]),
        "exif_score_10": score_10,
        "overall_pass": len(failures) == 0,
        "failures": failures,
    }


def evaluate_single_exif(
    path: pathlib.Path,
    require_p3: bool = False,
    expect_lens: Optional[str] = None,
) -> Dict[str, Any]:
    """Audit EXIF & color-profile completeness for a single captured photo."""
    exif, color_info = inspect_photo_metadata(path)
    return _audit_exif_dict(
        exif,
        color_info,
        filename=path.name,
        path_str=str(path),
        require_p3=require_p3,
        expect_lens=expect_lens,
    )


def evaluate_exif_audit(
    targets: Sequence[pathlib.Path],
    require_p3: bool = False,
    expect_lens: Optional[str] = None,
) -> Dict[str, Any]:
    """Audit EXIF & Display P3 metadata completeness across files or directories."""
    img_exts = {".heic", ".heif", ".jpg", ".jpeg", ".png", ".tif", ".tiff", ".webp"}
    files: List[pathlib.Path] = []
    for t in targets:
        if t.is_dir():
            files.extend(sorted(p for p in t.iterdir() if p.is_file() and p.suffix.lower() in img_exts))
        elif t.is_file():
            files.append(t)
    items = [evaluate_single_exif(fp, require_p3=require_p3, expect_lens=expect_lens) for fp in files]
    mean_score = round(sum(it["exif_score_10"] for it in items) / float(len(items)), 2) if items else 0.0
    passed = sum(1 for it in items if it["overall_pass"])
    return {
        "mode": "exif_audit",
        "file_count": len(items),
        "passed_count": passed,
        "failed_count": len(items) - passed,
        "require_p3": bool(require_p3),
        "mean_exif_score_10": mean_score,
        "overall_pass": len(items) > 0 and passed == len(items),
        "files": items,
    }


def format_exif_audit_markdown(rep: Dict[str, Any]) -> str:
    """Format EXIF & Display P3 metadata audit report as Markdown."""
    verdict = "PASS" if rep["overall_pass"] else f"FAIL ({rep['failed_count']}/{rep['file_count']} failed)"
    lines = [
        f"### Camera EXIF & Color-Profile Audit — **{verdict}** (`MeanScore={rep['mean_exif_score_10']:.2f}/10`)",
        "| File | Make / Model | LensModel | Focal (mm / 35mm) | f/ | ET (s) / ISO | Color Profile (P3?) | Score/10 | Flags |",
        "| --- | --- | --- | :---: | :---: | :---: | :---: | ---: | --- |",
    ]
    for it in rep["files"]:
        mm = f"{it['make'] or '-'} / {it['model'] or '-'}"
        fls = f"{it['focal_length_mm'] or '-'} / {it['focal_length_35mm'] or '-'}"
        et_iso = f"{it['exposure_time_s'] or '-'} / {it['iso'] or '-'}"
        cp = f"{it['color_profile'] or 'NONE'} ({'P3' if it['is_display_p3'] else 'non-P3'})"
        fl = ", ".join(it["failures"]) if it["failures"] else "none"
        lines.append(
            f"| {it['filename']} | {mm} | {it['lens_model'] or '-'} | {fls} | {it['f_number'] or '-'} "
            f"| {et_iso} | {cp} | **{it['exif_score_10']:.2f}** | {fl} |"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Dual-Mode (Paired-Reference & No-Reference) Real-Silicon IMG_*.HEIC Spot-Check
# ---------------------------------------------------------------------------

HEIC_SPOTCHECK_SCHEMA = "nx789j.cam.heic_spotcheck.v1"


def audit_heic_parity_spotcheck(
    cand_path: pathlib.Path,
    ref_path: Optional[pathlib.Path] = None,
    *,
    stage3_log: str = "",
    cam3ad_peak_rss_mb: Optional[float] = None,
    require_p3: bool = True,
    require_pixels: bool = False,
    expect_lens: Optional[str] = None,
    thresholds: Optional[StockParity5Thresholds] = None,
) -> Dict[str, Any]:
    """Dual-mode real-silicon IMG_*.HEIC / photo spot-check auditor (`CAMERA_STOCK_PARITY_RULES.md`).

    - Paired-reference mode (`ref_path` provided): enforces full Iron Law 4 pixel hard gates
      (SSIM >= 0.92, dE00 < 2.5, white-text >=253 clip diff < 0.5%, stroke peak-valley contrast >= 90%,
      sharpness 0.90x..1.10x, dark noise <= 1.15x) with aspect-preserving resolution alignment
      (e.g. 4096x3072 Stock Android vs 4032x3024 iOS). Fails closed if HEIC pixel decoder is unavailable.
    - No-reference mode (`ref_path is None`): honestly records `same_raw_verified=False`, audits Stage 5
      ISO-BMFF EXIF + Display P3 (works even headless without Pillow/ffmpeg) and, when pixels decode,
      standalone exposure/DR/clip/shadow-WB/ghosting sanity bounds.
    - Always enforces Stage 3 `USED_STOCK_SO (0x08)==1` and `cam3ad` Jetsam `< 368 MiB` when log/RSS supplied.
    """
    thr = thresholds or StockParity5Thresholds()
    cp = pathlib.Path(cand_path)
    rp = pathlib.Path(ref_path) if ref_path is not None else None
    mode = "paired-reference" if rp is not None else "no-reference"
    same_raw_verified = bool(rp is not None)

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    # 1. Stage 5: Pure-Python ISO-BMFF EXIF & Display P3 Color-Profile Audit
    exif_rep = evaluate_single_exif(cp, require_p3=require_p3, expect_lens=expect_lens)
    if require_p3:
        _chk(
            "stage5_display_p3_profile",
            bool(exif_rep["is_display_p3"]),
            f"profile={exif_rep.get('color_profile')!r} source={exif_rep.get('color_profile_source')!r}",
        )
    elif exif_rep.get("color_profile"):
        _chk(
            "stage5_color_profile_present",
            True,
            f"profile={exif_rep.get('color_profile')!r} source={exif_rep.get('color_profile_source')!r}",
        )
    else:
        warnings.append("stage5_color_profile_missing (allowed because require_p3=False)")
    non_p3_exif_fails = [f for f in (exif_rep.get("failures") or []) if not f.startswith("MISSING_DISPLAY_P3") and f != "MISSING_COLOR_PROFILE"]
    if non_p3_exif_fails:
        warnings.append("stage5_exif_incomplete: " + ", ".join(non_p3_exif_fails))

    # 2. Optional Stage 3: Mandatory USED_STOCK_SO (0x08) == 1 & cam3ad Jetsam RSS < 368 MiB
    stage3_rep: Optional[Dict[str, Any]] = None
    eff_rss_mb = _as_float(cam3ad_peak_rss_mb)
    if stage3_log and stage3_log.strip():
        stage3_rep = parse_m3_stock_so_log(stage3_log)
        _chk(
            "stage3_used_stock_so_enforced",
            bool(stage3_rep["used_stock_so_enforced"]),
            f"m3_events={stage3_rep['m3_mf_events']} ok={stage3_rep['used_stock_so_ok_events']} bypass={stage3_rep['used_stock_so_bypass_events']}",
        )
        if eff_rss_mb is None and stage3_rep.get("peak_rss_mb") is not None:
            eff_rss_mb = _as_float(stage3_rep["peak_rss_mb"])
    if eff_rss_mb is not None:
        _chk(
            "hard_cam3ad_jetsam_rss",
            0.0 <= eff_rss_mb < thr.max_jetsam_rss_mb,
            f"cam3ad_peak_rss={eff_rss_mb:.2f}MiB (need < {thr.max_jetsam_rss_mb:.1f}MiB)",
        )

    # 3. Pixel Decode & Dual-Mode Quality Audit
    pixel_decoded = False
    pixel_decode_note: Optional[str] = None
    hard_gates_rep: Optional[Dict[str, Any]] = None
    standalone_metrics: Optional[Dict[str, Any]] = None

    if rp is not None:
        # Paired-Reference mode MUST decode pixels (fail-closed if HEIC decoder unavailable!)
        try:
            ref_rgb, ref_exif = load_image_rgb(rp)
            cand_rgb, cand_exif = load_image_rgb(cp)
            pixel_decoded = True
        except Exception as exc:
            pixel_decode_note = str(exc)
            _chk("paired_heic_pixel_decode", False, f"HEIC_PIXEL_DECODER_UNAVAILABLE: {exc}")
        if pixel_decoded:
            ref_m = analyze_photo(ref_rgb, "StockRef", str(rp), exif=ref_exif)
            cand_m = analyze_photo(cand_rgb, cp.stem, str(cp), exif=cand_exif)
            score_against_reference(cand_m, ref_m, cand_rgb, ref_rgb, is_self=False)
            hard_gates_rep = evaluate_hard_parity_gates(
                asdict(cand_m),
                asdict(ref_m),
                cam3ad_peak_rss_mb=eff_rss_mb,
                thresholds=thr,
                require_all=False,
            )
            for hc in hard_gates_rep["checks"]:
                if hc["name"] == "hard_cam3ad_jetsam_rss" and any(c["name"] == "hard_cam3ad_jetsam_rss" for c in checks):
                    continue
                _chk(hc["name"], hc["pass"], hc["detail"])
            standalone_metrics = {
                "width": cand_m.width,
                "height": cand_m.height,
                "ref_width": ref_m.width,
                "ref_height": ref_m.height,
                "mean_y": cand_m.mean_y,
                "dr_stops": cand_m.dr_stops,
                "hl_clip_any_ch_pct": cand_m.hl_clip_any_ch_pct,
                "shadow_cb": cand_m.shadow_cb,
                "shadow_cr": cand_m.shadow_cr,
                "double_edge_ratio": cand_m.double_edge_ratio,
                "parity_score_10": cand_m.parity_score_10,
            }
    else:
        warnings.append("NO_REFERENCE_MODE: same_raw_verified=False (Stage 5 P3/EXIF + standalone sanity only; provide --heic-ref for Iron Law 4 paired SSIM/dE00/stroke verification)")
        try:
            cand_rgb, cand_exif = load_image_rgb(cp)
            pixel_decoded = True
        except Exception as exc:
            pixel_decode_note = str(exc)
            if require_pixels:
                _chk("noref_heic_pixel_decode", False, f"HEIC_PIXEL_DECODER_UNAVAILABLE: {exc}")
            else:
                warnings.append(f"pixel_decode_skipped: {exc}")
        if pixel_decoded:
            cand_m = analyze_photo(cand_rgb, cp.stem, str(cp), exif=cand_exif)
            wt_self = measure_white_text_roi_metrics(cand_rgb, cand_rgb)
            standalone_metrics = {
                "width": cand_m.width,
                "height": cand_m.height,
                "mean_y": cand_m.mean_y,
                "p5": cand_m.p5,
                "p95": cand_m.p95,
                "dr_stops": cand_m.dr_stops,
                "hl_clip_any_ch_pct": cand_m.hl_clip_any_ch_pct,
                "shadow_cb": cand_m.shadow_cb,
                "shadow_cr": cand_m.shadow_cr,
                "double_edge_ratio": cand_m.double_edge_ratio,
                "mtf50_center": cand_m.mtf50_center,
                "noise_sigma_y_dark": cand_m.noise_sigma_y_dark,
                "white_text_clip_253_pct": wt_self["clip_253_cand_pct"],
                "stroke_contrast_standalone": wt_self["stroke_contrast_cand"],
            }
            _chk(
                "noref_dynamic_range_non_blank",
                cand_m.dr_stops >= 1.5 and (cand_m.p95 - cand_m.p5) >= 20.0,
                f"dr_stops={cand_m.dr_stops:.2f} p95-p5={cand_m.p95 - cand_m.p5:.1f}",
            )
            _chk(
                "noref_highlight_clip_sanity",
                cand_m.hl_clip_any_ch_pct < 15.0,
                f"hl_clip_any_ch={cand_m.hl_clip_any_ch_pct:.2f}% (need < 15.0%)",
            )
            sh_dcb = cand_m.shadow_cb - 128.0
            sh_dcr = cand_m.shadow_cr - 128.0
            _chk(
                "noref_shadow_wb_neutral",
                abs(sh_dcb) < 8.0 and abs(sh_dcr) < 8.0,
                f"shadow_dCb={sh_dcb:+.2f} shadow_dCr={sh_dcr:+.2f} (cb={cand_m.shadow_cb:.2f} cr={cand_m.shadow_cr:.2f}, need |dCb,dCr| < 8.0)",
            )
            _chk(
                "noref_double_edge_ghost_sanity",
                cand_m.double_edge_ratio < 0.18,
                f"double_edge_ratio={cand_m.double_edge_ratio:.4f} (need < 0.18)",
            )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    return {
        "schema": HEIC_SPOTCHECK_SCHEMA,
        "readonly": True,
        "mode": mode,
        "same_raw_verified": same_raw_verified,
        "cand_path": str(cp),
        "ref_path": str(rp) if rp is not None else None,
        "pixel_decoded": pixel_decoded,
        "pixel_decode_note": pixel_decode_note,
        "verdict": "PASS" if (failed == 0 and len(checks) > 0) else "FAIL",
        "overall_pass": failed == 0 and len(checks) > 0,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "failures": failures,
        "warnings": warnings,
        "stage5_exif": exif_rep,
        "stage3_stock_so": stage3_rep,
        "hard_gates": hard_gates_rep,
        "standalone_metrics": standalone_metrics,
    }


def format_heic_spotcheck_markdown(rep: Dict[str, Any]) -> str:
    """Format dual-mode real-silicon HEIC spot-check report as pure-LF GFM Markdown."""
    lines = [
        f"### NX789J Real-Silicon HEIC Parity Spot-Check — **{rep['verdict']}** (`mode={rep['mode']}`, `same_raw_verified={rep['same_raw_verified']}`)",
        (
            f"- **Schema**: `{rep.get('schema', HEIC_SPOTCHECK_SCHEMA)}` | "
            f"**Candidate**: `{pathlib.Path(rep['cand_path']).name}` | "
            f"**Reference**: `{pathlib.Path(rep['ref_path']).name if rep.get('ref_path') else 'NONE (no-reference)'}` | "
            f"**Pixels Decoded**: `{rep.get('pixel_decoded')}` | "
            f"**Checks**: `{rep.get('checks_passed', 0)} passed / {rep.get('checks_failed', 0)} failed`"
        ),
        "| Check | Verdict | Detail |",
        "| --- | :---: | --- |",
    ]
    for c in rep.get("checks") or []:
        lines.append(f"| `{c['name']}` | **{'PASS' if c['pass'] else 'FAIL'}** | {c['detail']} |")
    if rep.get("warnings"):
        lines.append("")
        lines.append("#### Notes / Warnings")
        for w in rep["warnings"]:
            lines.append(f"- {w}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Automated multi-scene Camera IQ evaluation, MultiCam, Video, Portrait, RAW Calibration, Triage, Dashboard, Trend Ledger & blind-audit suite"
    )
    ap.add_argument(
        "--parity-5stage",
        type=pathlib.Path,
        metavar="MANIFEST_JSON",
        help="Run CAMERA_STOCK_PARITY_RULES.md 5-Stage White-Box Diff + mandatory USED_STOCK_SO (0x08) fail-closed gate (nx789j.cam.parity5.v1)",
    )
    ap.add_argument("--require-ois-closed-loop", action="store_true", help="Treat main-sensor ois_mode=0 as hard FAIL in --parity-5stage (default: flagged warning)")
    ap.add_argument("--require-hard-metrics", action="store_true", help="Require all 7 objective hard metrics (SSIM/dE00/white-text/stroke/sharpness/noise/Jetsam) in --parity-5stage")
    ap.add_argument("--stock-parity-gates", action="store_true", help="Enforce Stock-Parity hard metric gates in --compare")
    ap.add_argument(
        "--heic-spotcheck",
        type=pathlib.Path,
        metavar="CAND_PHOTO",
        help="Run dual-mode real-silicon IMG_*.HEIC spot-check (Stage 5 Display P3/EXIF + optional --heic-ref Iron Law 4 paired gates)",
    )
    ap.add_argument("--heic-ref", type=pathlib.Path, default=None, help="Optional Stock Android reference photo for paired --heic-spotcheck")
    ap.add_argument("--heic-stage3-log", type=pathlib.Path, default=None, help="Optional cam3ad Stage 3 log for mandatory USED_STOCK_SO (0x08)==1 & RSS check")
    ap.add_argument("--heic-rss-mb", type=float, default=None, help="Optional explicit cam3ad peak RSS (MiB) for --heic-spotcheck (< 368 MiB)")
    ap.add_argument("--allow-non-p3", action="store_true", help="Do not fail --heic-spotcheck when Display P3 ICC/nclx profile is absent")
    ap.add_argument("--require-pixels", action="store_true", help="Fail no-reference --heic-spotcheck if HEIC pixel decoder is unavailable")
    ap.add_argument(
        "--exif-audit",
        nargs="*",
        default=None,
        type=pathlib.Path,
        metavar="PHOTO_OR_DIR",
        help="Audit EXIF & Display P3 metadata on photo(s)/dir, or combine with --compare (0 paths=use report metadata, or 2 paths=BASE_EXIF CAND_EXIF)",
    )
    ap.add_argument("--require-p3", action="store_true", help="Fail --exif-audit if Display P3 ICC/nclx profile is missing")
    ap.add_argument("--expect-lens", choices=("0.5x", "1x", "2x", "udc"), default=None, help="Verify focal length matches expected lens in --exif-audit")
    ap.add_argument(
        "--dashboard",
        type=pathlib.Path,
        help="Generate single-file offline HTML morning dashboard from a wave_verdict.json, eval_iq JSON, or waves directory",
    )
    ap.add_argument("--dashboard-out", type=pathlib.Path, help="Output HTML file path for --dashboard")
    ap.add_argument(
        "--dashboard-extra",
        action="append",
        type=pathlib.Path,
        default=[],
        help="Additional JSON report(s) (verify_cam_live/triage/raw/portrait/video/multicam) to include in --dashboard",
    )
    ap.add_argument(
        "--dashboard-title",
        default="NX789J Overnight Camera IQ & Health Dashboard",
        help="Custom header title for --dashboard HTML",
    )
    ap.add_argument(
        "--triage",
        type=pathlib.Path,
        help="Run automated root-cause triage correlating eval_iq / wave_verdict JSON with camera telemetry logs",
    )
    ap.add_argument("--triage-log", type=pathlib.Path, help="Optional cam3ad/dcam/oslog text log for --triage correlation")
    ap.add_argument(
        "--triage-extra",
        action="append",
        type=pathlib.Path,
        default=[],
        help="Additional eval_iq JSON report(s) (multicam/video/portrait/raw) to include in --triage",
    )
    ap.add_argument(
        "--raw-audit",
        type=pathlib.Path,
        help="Run offline Bayer RAW10/RAW16/.npy sensor calibration audit (black level, defects, LSC symmetry, Poisson-Gaussian noise)",
    )
    ap.add_argument(
        "--sensor",
        choices=tuple(STOCK_SENSOR_PROFILES.keys()),
        default="ov50e40_1x",
        help="Stock NX789J sensor profile for --raw-audit (default: ov50e40_1x)",
    )
    ap.add_argument("--raw-width", type=int, default=None, help="RAW sensor width (default: from --sensor profile)")
    ap.add_argument("--raw-height", type=int, default=None, help="RAW sensor height (default: from --sensor profile)")
    ap.add_argument("--raw-stride", type=int, default=None, help="Optional MIPI RAW10 row stride in bytes")
    ap.add_argument("--raw-fmt", choices=("auto", "mipi10", "u16"), default="auto", help="RAW binary format (default: auto)")
    ap.add_argument("--cfa", choices=("RGGB", "GRBG", "GBRG", "BGGR"), default=None, help="Override Bayer CFA order")
    ap.add_argument("--raw-iso", type=float, default=None, help="Capture ISO for stock XML noise calibration comparison")
    ap.add_argument("--raw-flat-field", action="store_true", help="Enforce LSC 4-corner radial symmetry gate on flat-field RAW")
    ap.add_argument(
        "--portrait",
        type=pathlib.Path,
        help="Run objective portrait bokeh & edge-matting audit (separation, hairline halo/bleed, skin fidelity)",
    )
    ap.add_argument("--portrait-sharp", type=pathlib.Path, help="Optional unblurred same-scene 1x photo paired with --portrait")
    ap.add_argument("--portrait-mask", type=pathlib.Path, help="Optional foreground alpha matte PNG paired with --portrait")
    ap.add_argument("--portrait-ref", type=pathlib.Path, help="Optional Stock Android portrait reference for skin/tone delta")
    ap.add_argument(
        "--trend",
        nargs="+",
        metavar="[LABEL=]REPORT_JSON",
        help="Build multi-wave historical CSV/Markdown regression ledger from chronological eval_iq / wave_verdict JSONs",
    )
    ap.add_argument(
        "--trend-dir",
        type=pathlib.Path,
        help="Scan a directory chronologically for wave_verdict.json / *.json reports to build a --trend ledger",
    )
    ap.add_argument("--scene", default=None, help="Filter --trend ledger to a single scene name")
    ap.add_argument("--csv-out", type=pathlib.Path, help="Write RFC-4180 CSV output (for --trend)")
    ap.add_argument(
        "--video",
        type=pathlib.Path,
        help="Run objective video stream audit on a .mov/.mp4 file or frame directory (pacing, drops, flicker, AF hunting, stepless zoom)",
    )
    ap.add_argument("--target-fps", type=float, default=None, help="Override target FPS for --video (default: auto from stream)")
    ap.add_argument("--max-frames", type=int, default=360, help="Max frames to analyze in --video (default: 360)")
    ap.add_argument("--analyze-width", type=int, default=480, help="Analysis width for --video pixel metrics (default: 480)")
    ap.add_argument(
        "--video-mode",
        choices=("standard", "zoom_ramp"),
        default="standard",
        help="Video audit profile ('zoom_ramp' enforces Magnifier/pinch stepless zoom checks)",
    )
    ap.add_argument(
        "--multicam",
        action="store_true",
        help="Run cross-lens consistency audit (0.5x UW / 1x Main / 2x ISZ / Front UDC) using --lens",
    )
    ap.add_argument(
        "--multicam-manifest",
        type=pathlib.Path,
        help="Multi-scene MultiCam JSON manifest: {'scenes': [{'name':..., 'lenses': [{'lens':'0.5x','path':...}, ...]}]}",
    )
    ap.add_argument(
        "--lens",
        action="append",
        default=[],
        help="Lens capture for --multicam as 'LENS=PATH' (0.5x/uw, 1x/main, 2x/isz, <N>x, udc/front)",
    )
    ap.add_argument("--udc-ref", type=pathlib.Path, help="Optional Stock Android UDC reference photo for --multicam")
    ap.add_argument("--max-pair-dev", type=float, default=0.30, help="Max FOV-matched |dEV| between adjacent lenses (default: 0.30)")
    ap.add_argument("--max-pair-awb", type=float, default=4.0, help="Max FOV-matched AWB chroma norm between lenses (default: 4.0)")
    ap.add_argument("--max-pair-mired", type=float, default=35.0, help="Max FOV-matched CCT shift in mireds (default: 35.0)")
    ap.add_argument(
        "--compare",
        nargs=2,
        type=pathlib.Path,
        metavar=("BASELINE_JSON", "CANDIDATE_JSON"),
        help="Compare two eval_iq JSON reports and flag exposure/WB/MTF50/clip/noise regressions",
    )
    ap.add_argument(
        "--compare-batch",
        nargs=2,
        type=pathlib.Path,
        metavar=("BASE_DIR", "CAND_DIR"),
        help="Batch-compare all camera modalities (eval_1x/multicam/video/portrait/raw_audit/exif_audit) across two wave dirs",
    )
    ap.add_argument("--html-out", type=pathlib.Path, help="Write zero-CDN single-file offline HTML5 report (for --compare-batch)")
    ap.add_argument(
        "--pair",
        action="append",
        default=[],
        help="Explicit 'BASE_LABEL=CAND_LABEL' sample pair for --compare (repeatable)",
    )
    ap.add_argument("--fail-on-regression", action="store_true", help="Exit 2 in --compare/--multicam mode if any gate fails")
    ap.add_argument("--max-dev", type=float, default=0.35, help="Max allowed |dEV_lin_mean| in --compare (default: 0.35)")
    ap.add_argument("--max-shadow-cast", type=float, default=3.0, help="Max allowed |shadow dCb/dCr| in --compare (default: 3.0)")
    ap.add_argument("--max-mtf-drop-pct", type=float, default=10.0, help="Max allowed MTF50 center drop %% (default: 10.0)")
    ap.add_argument("--max-hlclip-delta", type=float, default=1.0, help="Max allowed HLClip%% increase (default: 1.0)")
    ap.add_argument("--max-crush-delta", type=float, default=1.0, help="Max allowed ShadowCrush%% increase (default: 1.0)")
    ap.add_argument("--max-noise-delta", type=float, default=0.50, help="Max allowed flat-patch sigma_Y increase (default: 0.50)")
    ap.add_argument("--max-parity-drop", type=float, default=0.35, help="Max allowed ObjParity/10 drop (default: 0.35)")
    ap.add_argument(
        "--manifest",
        type=pathlib.Path,
        help="Multi-scene JSON manifest: {'scenes': [{'name':..., 'ref': {'label','path',...}, 'cands': [...]}]}",
    )
    ap.add_argument(
        "--ref",
        help="Single-scene reference photo as 'label=path' or 'path' (e.g. AndroidStock=ref.png)",
    )
    ap.add_argument(
        "--cand",
        action="append",
        default=[],
        help="Single-scene candidate photo as 'label=path' or 'path' (repeatable)",
    )
    ap.add_argument("--json-out", type=pathlib.Path, help="Write full JSON metrics report")
    ap.add_argument("--md-out", type=pathlib.Path, help="Write Markdown summary table")
    ap.add_argument("--blind-out", type=pathlib.Path, help="Generate anonymized blind-audit dir + contact grid")
    ap.add_argument("--key-out", type=pathlib.Path, help="Sealed mapping key JSON path (keep outside --blind-out)")
    ap.add_argument("--blind-prefix", default="S", help="Prefix for blind sample IDs (default: S)")
    ap.add_argument("--crop-size", type=int, default=512, help="1:1 crop square size in pixels (default: 512)")
    ap.add_argument("--seed", type=int, default=None, help="Optional shuffle seed for blind sample order")
    args = ap.parse_args(argv)

    if args.parity_5stage:
        p5_manifest = json.loads(args.parity_5stage.read_text(encoding="utf-8"))
        log_txt = args.triage_log.read_text(encoding="utf-8", errors="replace") if (args.triage_log and args.triage_log.exists()) else ""
        p5_rep = evaluate_stock_parity_5stage(
            p5_manifest,
            cand_log=log_txt,
            require_ois_closed_loop=args.require_ois_closed_loop,
            require_hard_metrics=args.require_hard_metrics,
        )
        md = format_stock_parity_5stage_markdown(p5_rep)
        print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md + "\n", encoding="utf-8", newline="\n")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(p5_rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        if args.fail_on_regression and not p5_rep["overall_pass"]:
            return 2
        return 0

    if args.heic_spotcheck:
        s3_txt = args.heic_stage3_log.read_text(encoding="utf-8", errors="replace") if (args.heic_stage3_log and args.heic_stage3_log.exists()) else ""
        hrep = audit_heic_parity_spotcheck(
            args.heic_spotcheck,
            args.heic_ref,
            stage3_log=s3_txt,
            cam3ad_peak_rss_mb=args.heic_rss_mb,
            require_p3=(not args.allow_non_p3),
            require_pixels=args.require_pixels,
            expect_lens=args.expect_lens,
        )
        md = format_heic_spotcheck_markdown(hrep)
        print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md + "\n", encoding="utf-8", newline="\n")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(hrep, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8", newline="\n")
        if args.fail_on_regression and not hrep["overall_pass"]:
            return 2
        return 0

    if args.exif_audit is not None and not args.compare:
        if not args.exif_audit:
            ap.error("--exif-audit requires at least one PHOTO_OR_DIR when not combined with --compare")
        erep = evaluate_exif_audit(args.exif_audit, require_p3=args.require_p3, expect_lens=args.expect_lens)
        md = format_exif_audit_markdown(erep)
        print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md + "\n", encoding="utf-8", newline="\n")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(erep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        if args.fail_on_regression and not erep["overall_pass"]:
            return 2
        return 0

    if args.dashboard:
        dash_reports: List[Tuple[str, Dict[str, Any]]] = []
        dp = args.dashboard
        if dp.is_dir():
            cand_files = sorted(dp.rglob("wave_verdict.json"))
            if not cand_files:
                cand_files = sorted(p for p in dp.glob("*.json") if p.is_file())
            for fp in cand_files:
                tag = fp.parent.name if fp.name == "wave_verdict.json" else fp.stem
                dash_reports.append((tag, json.loads(fp.read_text(encoding="utf-8"))))
            for lv_name in ("cam_live_verify.json", "verify_cam_live.json"):
                lv_hits = sorted(dp.rglob(lv_name))
                if lv_hits:
                    dash_reports.append((lv_hits[-1].stem, json.loads(lv_hits[-1].read_text(encoding="utf-8"))))
                    break
        else:
            tag = dp.parent.name if dp.name == "wave_verdict.json" else dp.stem
            dash_reports.append((tag, json.loads(dp.read_text(encoding="utf-8"))))
        for ep in args.dashboard_extra:
            dash_reports.append((ep.stem, json.loads(ep.read_text(encoding="utf-8"))))
        log_txt = args.triage_log.read_text(encoding="utf-8", errors="replace") if (args.triage_log and args.triage_log.exists()) else None
        bundle = build_dashboard_bundle(dash_reports, log_text=log_txt, scene_filter=args.scene)
        html_txt = render_dashboard_html(bundle, title=args.dashboard_title)
        out_html = args.dashboard_out or (
            (dp / "dashboard.html") if dp.is_dir() else (dp.parent / f"{dp.stem}_dashboard.html")
        )
        out_html.parent.mkdir(parents=True, exist_ok=True)
        out_html.write_text(html_txt, encoding="utf-8", newline="\n")
        print(f"DASHBOARD_WRITTEN: {out_html} ({len(html_txt.encode('utf-8'))} B, overall_pass={bundle['overall_pass']})")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if args.fail_on_regression and not bundle["overall_pass"]:
            return 2
        return 0

    if args.triage:
        t_reps = [json.loads(args.triage.read_text(encoding="utf-8"))]
        for ep in args.triage_extra:
            t_reps.append(json.loads(ep.read_text(encoding="utf-8")))
        log_txt = args.triage_log.read_text(encoding="utf-8", errors="replace") if (args.triage_log and args.triage_log.exists()) else None
        trep = correlate_triage_suspects(t_reps, log_text=log_txt)
        md = format_triage_markdown(trep)
        print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md + "\n", encoding="utf-8")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(trep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if args.fail_on_regression and not trep["overall_pass"]:
            return 2
        return 0

    if args.raw_audit:
        rrep = evaluate_raw_audit(
            args.raw_audit,
            sensor=args.sensor,
            width=args.raw_width,
            height=args.raw_height,
            raw_fmt=args.raw_fmt,
            stride=args.raw_stride,
            cfa=args.cfa,
            iso=args.raw_iso,
            flat_field=args.raw_flat_field,
        )
        md = format_raw_audit_markdown(rrep)
        print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md + "\n", encoding="utf-8")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(rrep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if args.fail_on_regression and not rrep["overall_pass"]:
            return 2
        return 0

    if args.portrait:
        prep = evaluate_portrait(
            args.portrait,
            sharp_path=args.portrait_sharp,
            mask_path=args.portrait_mask,
            ref_path=args.portrait_ref,
        )
        md = format_portrait_markdown(prep)
        print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md + "\n", encoding="utf-8")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(prep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if args.fail_on_regression and not prep["overall_pass"]:
            return 2
        return 0

    if args.trend or args.trend_dir:
        trend_entries: List[Tuple[str, Dict[str, Any]]] = []
        if args.trend_dir:
            cand_files = sorted(args.trend_dir.rglob("wave_verdict.json"))
            if not cand_files:
                cand_files = sorted(p for p in args.trend_dir.glob("*.json") if p.is_file())
            for fp in cand_files:
                tag = fp.parent.name if fp.name == "wave_verdict.json" else fp.stem
                trend_entries.append((tag, json.loads(fp.read_text(encoding="utf-8"))))
        for spec in (args.trend or []):
            tag, fp = _parse_labeled_arg(spec)
            trend_entries.append((tag, json.loads(fp.read_text(encoding="utf-8"))))
        ledger = build_trend_ledger(trend_entries, scene_filter=args.scene)
        md = format_trend_markdown(ledger)
        print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md + "\n", encoding="utf-8")
        if args.csv_out:
            args.csv_out.parent.mkdir(parents=True, exist_ok=True)
            args.csv_out.write_text(format_trend_csv(ledger), encoding="utf-8", newline="\n")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(ledger, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return 0

    if args.video:
        vrep = evaluate_video(
            args.video,
            target_fps=args.target_fps,
            max_frames=args.max_frames,
            analyze_width=args.analyze_width,
            video_mode=args.video_mode,
        )
        md = format_video_markdown(vrep)
        print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md + "\n", encoding="utf-8")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(vrep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if args.fail_on_regression and not vrep["overall_pass"]:
            return 2
        return 0

    if args.multicam or args.multicam_manifest:
        mthr = MulticamThresholds(
            max_pair_dev=args.max_pair_dev,
            max_pair_awb_chroma=args.max_pair_awb,
            max_pair_mired=args.max_pair_mired,
        )
        if args.multicam_manifest:
            spec = json.loads(args.multicam_manifest.read_text(encoding="utf-8"))
            scene_reps: List[Dict[str, Any]] = []
            md_parts: List[str] = []
            all_pass = True
            for idx, sc in enumerate(spec.get("scenes", [])):
                sname = sc.get("name", f"multicam_scene_{idx + 1}")
                entries = [parse_lens_spec(f"{ln['lens']}={ln['path']}") for ln in sc.get("lenses", [])]
                uref = pathlib.Path(sc["udc_ref"]) if sc.get("udc_ref") else args.udc_ref
                rep = evaluate_multicam(entries, thresholds=mthr, udc_ref_path=uref)
                rep["name"] = sname
                all_pass = all_pass and bool(rep["overall_pass"])
                scene_reps.append(rep)
                md_parts.append(f"## Scene: {sname}\n" + format_multicam_markdown(rep))
            md = "\n\n".join(md_parts)
            print(md)
            out_obj = {"mode": "multicam_batch", "overall_pass": all_pass, "scenes": scene_reps}
        else:
            if not args.lens:
                ap.error("--multicam requires at least one --lens SPEC (e.g. --lens 0.5x=uw.HEIC --lens 1x=main.HEIC)")
            entries = [parse_lens_spec(s) for s in args.lens]
            out_obj = evaluate_multicam(entries, thresholds=mthr, udc_ref_path=args.udc_ref)
            all_pass = bool(out_obj["overall_pass"])
            md = format_multicam_markdown(out_obj)
            print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md + "\n", encoding="utf-8")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(out_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if args.fail_on_regression and not all_pass:
            return 2
        return 0

    if args.compare_batch:
        thr = RegressionThresholds(
            max_dev=args.max_dev,
            max_shadow_cast=args.max_shadow_cast,
            max_mtf_drop_pct=args.max_mtf_drop_pct,
            max_hlclip_delta_pct=args.max_hlclip_delta,
            max_crush_delta_pct=args.max_crush_delta,
            max_noise_delta=args.max_noise_delta,
            max_parity_drop=args.max_parity_drop,
        )
        brep = compare_wave_dirs(
            args.compare_batch[0],
            args.compare_batch[1],
            thresholds=thr,
            require_p3=args.require_p3,
            expect_lens=args.expect_lens,
        )
        md = format_compare_batch_markdown(brep)
        print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md, encoding="utf-8", newline="\n")
        if args.html_out:
            args.html_out.parent.mkdir(parents=True, exist_ok=True)
            args.html_out.write_text(render_compare_batch_html(brep), encoding="utf-8", newline="\n")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(brep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        if args.fail_on_regression and not brep["overall_pass"]:
            return 2
        return 0

    if args.compare:
        base_json = json.loads(args.compare[0].read_text(encoding="utf-8"))
        cand_json = json.loads(args.compare[1].read_text(encoding="utf-8"))
        explicit_pairs: List[Tuple[str, str]] = []
        for spec in args.pair:
            if "=" not in spec:
                ap.error(f"--pair must be 'BASE_LABEL=CAND_LABEL', got: {spec}")
            bl, cl = spec.split("=", 1)
            explicit_pairs.append((bl.strip(), cl.strip()))
        thr = RegressionThresholds(
            max_dev=args.max_dev,
            max_shadow_cast=args.max_shadow_cast,
            max_mtf_drop_pct=args.max_mtf_drop_pct,
            max_hlclip_delta_pct=args.max_hlclip_delta,
            max_crush_delta_pct=args.max_crush_delta,
            max_noise_delta=args.max_noise_delta,
            max_parity_drop=args.max_parity_drop,
        )
        do_exif = args.exif_audit is not None
        base_ex_p: Optional[Dict[str, Any]] = None
        cand_ex_p: Optional[Dict[str, Any]] = None
        if do_exif and args.exif_audit:
            if len(args.exif_audit) != 2:
                ap.error("With --compare, --exif-audit accepts either 0 paths (use report metadata/paths) or 2 paths (BASE_EXIF CAND_EXIF)")

            def _load_exif_arg(p: pathlib.Path, req_p3: bool, exp_l: Optional[str]) -> Dict[str, Any]:
                if p.suffix.lower() == ".json":
                    return json.loads(p.read_text(encoding="utf-8"))
                return evaluate_exif_audit([p], require_p3=req_p3, expect_lens=exp_l)

            base_ex_p = _load_exif_arg(args.exif_audit[0], False, None)
            cand_ex_p = _load_exif_arg(args.exif_audit[1], args.require_p3, args.expect_lens)

        diff = compare_reports(
            base_json,
            cand_json,
            thresholds=thr,
            explicit_pairs=explicit_pairs or None,
            exif_audit=do_exif,
            require_p3=args.require_p3,
            expect_lens=args.expect_lens,
            base_exif_payload=base_ex_p,
            cand_exif_payload=cand_ex_p,
            stock_parity_gates=args.stock_parity_gates,
        )
        md = format_compare_markdown(diff)
        print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md + "\n", encoding="utf-8", newline="\n")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(diff, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        if args.fail_on_regression and not diff["overall_pass"]:
            return 2
        return 0

    if args.manifest:
        spec = json.loads(args.manifest.read_text(encoding="utf-8"))
        md_blocks: List[str] = []
        scene_reports: List[Dict[str, Any]] = []
        agg_scores: Dict[str, List[float]] = {}
        for sidx, sc in enumerate(spec.get("scenes", [])):
            sname = sc.get("name", f"scene_{sidx + 1}")
            sb_out = (args.blind_out / sname) if args.blind_out else None
            sk_out = (args.blind_out.parent / f"{args.blind_out.name}_{sname}_key.json") if args.blind_out else None
            mlist, binfo = evaluate_scene(
                sc["ref"],
                sc.get("cands", []),
                blind_out=sb_out,
                key_out=sk_out,
                blind_prefix=sc.get("blind_prefix", args.blind_prefix),
                crop_size=sc.get("crop_size", args.crop_size),
                seed=args.seed,
            )
            md_blocks.append(f"### Scene: {sname}\n" + format_markdown_table(mlist, sc["ref"]["label"]))
            scene_reports.append({
                "name": sname,
                "reference": sc["ref"]["label"],
                "samples": [asdict(m) for m in mlist],
                "blind_package": binfo,
            })
            for m in mlist:
                if m.parity_score_10 is not None:
                    agg_scores.setdefault(m.label, []).append(m.parity_score_10)
        if len(scene_reports) > 1:
            agg_rows = ["### Multi-Scene Mean Objective Parity", "| Sample | Scenes | Mean ObjParity/10 |", "| --- | ---: | ---: |"]
            for lbl, vals in sorted(agg_scores.items(), key=lambda kv: -float(np.mean(kv[1]))):
                agg_rows.append(f"| {lbl} | {len(vals)} | **{float(np.mean(vals)):.2f}** |")
            md_blocks.append("\n".join(agg_rows))
        md = "\n\n".join(md_blocks)
        print(md)
        if args.md_out:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(md + "\n", encoding="utf-8")
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps({"scenes": scene_reports}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return 0

    if not args.ref:
        ap.error("one of --ref, --manifest, --compare, --multicam, --multicam-manifest, --video, --portrait, --raw-audit, --triage, --dashboard, --exif-audit, --heic-spotcheck, --trend, or --trend-dir is required")

    ref_label, ref_path = _parse_labeled_arg(args.ref)
    cand_entries = [{"label": l, "path": str(p)} for l, p in (_parse_labeled_arg(c) for c in args.cand)]
    metrics_list, blind_info = evaluate_scene(
        {"label": ref_label, "path": str(ref_path)},
        cand_entries,
        blind_out=args.blind_out,
        key_out=args.key_out,
        blind_prefix=args.blind_prefix,
        crop_size=args.crop_size,
        seed=args.seed,
    )

    md = format_markdown_table(metrics_list, ref_label)
    print(md)

    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md + "\n", encoding="utf-8")

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "reference": ref_label,
            "samples": [asdict(m) for m in metrics_list],
            "blind_package": blind_info,
        }
        args.json_out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
