#!/usr/bin/env python3
"""Quantitative Same-Frame Golden Evaluator (PSNR / SSIM / CIE Delta-E 2000) for NX789J Titan 980 NV12/NV21.

Compares a candidate M4 Dynamic Stock OFE+IPE680 output against a same-frame Android 15 Stock
reference NV12/NV21 capture, reporting:
  - Per-channel Y / U / V PSNR (dB), MAE (LSB), Pearson correlation
  - Tiled 8x8 Wang-et-al. SSIM on the Y luma plane
  - Exact CIEDE2000 (Sharma et al. 2005) color difference (mean / p50 / p95 / p99)
  - Shadow / Midtone / Highlight luminance ratio diagnostics (separates 3A/ADRC drift from ISP parity)
  - Optional +/-2 px registration check (--check-shift)
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

import numpy as np


def load_yuv420_sp(
    path: Path,
    width: int,
    height: int,
    fmt: str,
    stride: int = 0,
    slice_height: int = 0,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    st = stride if stride >= width else width
    sh = slice_height if slice_height >= height else height
    need = st * sh + st * (sh // 2)
    raw = path.read_bytes()
    if len(raw) < need:
        raise ValueError(f"{path}: size {len(raw)} < required {need} ({width}x{height} stride={st} slice={sh})")
    arr = np.frombuffer(raw[:need], dtype=np.uint8)
    y = arr[: st * sh].reshape(sh, st)[:height, :width].astype(np.float64)
    uv = arr[st * sh : need].reshape(sh // 2, st)[: height // 2, :width]
    if fmt.lower() == "nv21":
        v = uv[:, 0::2].astype(np.float64)
        u = uv[:, 1::2].astype(np.float64)
    elif fmt.lower() == "nv12":
        u = uv[:, 0::2].astype(np.float64)
        v = uv[:, 1::2].astype(np.float64)
    else:
        raise ValueError(f"Unsupported format: {fmt} (expected nv12|nv21)")
    return y, u, v


def center_crop_yuv(
    y: np.ndarray, u: np.ndarray, v: np.ndarray, crop_w: int, crop_h: int
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    h, w = y.shape
    if crop_w == w and crop_h == h:
        return y, u, v
    if crop_w > w or crop_h > h or (crop_w & 1) or (crop_h & 1):
        raise ValueError(f"Invalid crop {crop_w}x{crop_h} for {w}x{h}")
    x0 = ((w - crop_w) // 2) & ~1
    y0 = ((h - crop_h) // 2) & ~1
    return (
        y[y0 : y0 + crop_h, x0 : x0 + crop_w],
        u[y0 // 2 : (y0 + crop_h) // 2, x0 // 2 : (x0 + crop_w) // 2],
        v[y0 // 2 : (y0 + crop_h) // 2, x0 // 2 : (x0 + crop_w) // 2],
    )


def psnr_mae_corr(ref: np.ndarray, cand: np.ndarray) -> dict[str, float]:
    diff = cand - ref
    mse = float(np.mean(diff * diff))
    mae = float(np.mean(np.abs(diff)))
    psnr = 99.0 if mse <= 1e-12 else 10.0 * math.log10((255.0 * 255.0) / mse)
    r0 = ref - np.mean(ref)
    c0 = cand - np.mean(cand)
    denom = float(np.sqrt(np.sum(r0 * r0) * np.sum(c0 * c0)))
    corr = float(np.sum(r0 * c0) / denom) if denom > 1e-12 else 1.0
    return {
        "psnr_db": round(psnr, 4),
        "mae": round(mae, 4),
        "rmse": round(math.sqrt(mse), 4),
        "corr": round(corr, 6),
        "ref_mean": round(float(np.mean(ref)), 3),
        "cand_mean": round(float(np.mean(cand)), 3),
    }


def compute_ssim_8x8(ref: np.ndarray, cand: np.ndarray) -> float:
    h, w = ref.shape
    bh, bw = h // 8, w // 8
    r = ref[: bh * 8, : bw * 8].reshape(bh, 8, bw, 8).transpose(0, 2, 1, 3).reshape(bh * bw, 64)
    c = cand[: bh * 8, : bw * 8].reshape(bh, 8, bw, 8).transpose(0, 2, 1, 3).reshape(bh * bw, 64)
    mu_r = np.mean(r, axis=1)
    mu_c = np.mean(c, axis=1)
    dr = r - mu_r[:, None]
    dc = c - mu_c[:, None]
    var_r = np.mean(dr * dr, axis=1)
    var_c = np.mean(dc * dc, axis=1)
    cov = np.mean(dr * dc, axis=1)
    c1 = (0.01 * 255.0) ** 2
    c2 = (0.03 * 255.0) ** 2
    ssim_map = ((2.0 * mu_r * mu_c + c1) * (2.0 * cov + c2)) / (
        (mu_r * mu_r + mu_c * mu_c + c1) * (var_r + var_c + c2)
    )
    return float(np.mean(ssim_map))


def yuv_full_to_lab(y: np.ndarray, u: np.ndarray, v: np.ndarray, step: int = 4) -> np.ndarray:
    """Convert subsampled full-range BT.601 YCbCr -> sRGB -> CIE Lab (D65)."""
    ys = y[::step, ::step]
    us = u[:: max(1, step // 2), :: max(1, step // 2)]
    vs = v[:: max(1, step // 2), :: max(1, step // 2)]
    mh = min(ys.shape[0], us.shape[0])
    mw = min(ys.shape[1], us.shape[1])
    ys = ys[:mh, :mw]
    us = us[:mh, :mw] - 128.0
    vs = vs[:mh, :mw] - 128.0

    r = np.clip(ys + 1.40200 * vs, 0.0, 255.0) / 255.0
    g = np.clip(ys - 0.344136 * us - 0.714136 * vs, 0.0, 255.0) / 255.0
    b = np.clip(ys + 1.77200 * us, 0.0, 255.0) / 255.0

    def srgb_to_lin(ch: np.ndarray) -> np.ndarray:
        return np.where(ch <= 0.04045, ch / 12.92, np.power((ch + 0.055) / 1.055, 2.4))

    rl, gl, bl = srgb_to_lin(r), srgb_to_lin(g), srgb_to_lin(b)
    # sRGB D65 -> CIE XYZ normalized by D65 white (Xn=0.95047, Yn=1.00000, Zn=1.08883)
    x = (0.4124564 * rl + 0.3575761 * gl + 0.1804375 * bl) / 0.95047
    yy = 0.2126729 * rl + 0.7151522 * gl + 0.0721750 * bl
    z = (0.0193339 * rl + 0.1191920 * gl + 0.9503041 * bl) / 1.08883

    eps = 216.0 / 24389.0
    kappa = 24389.0 / 27.0

    def f_xyz(t: np.ndarray) -> np.ndarray:
        return np.where(t > eps, np.cbrt(t), (kappa * t + 16.0) / 116.0)

    fx, fy, fz = f_xyz(x), f_xyz(yy), f_xyz(z)
    L = 116.0 * fy - 16.0
    a = 500.0 * (fx - fy)
    bb = 200.0 * (fy - fz)
    return np.stack([L, a, bb], axis=-1)


def ciede2000(lab1: np.ndarray, lab2: np.ndarray) -> np.ndarray:
    """Exact Sharma et al. (2005) CIEDE2000 color difference."""
    L1, a1, b1 = lab1[..., 0], lab1[..., 1], lab1[..., 2]
    L2, a2, b2 = lab2[..., 0], lab2[..., 1], lab2[..., 2]

    C1 = np.hypot(a1, b1)
    C2 = np.hypot(a2, b2)
    C_bar = 0.5 * (C1 + C2)
    C_bar7 = np.power(C_bar, 7)
    G = 0.5 * (1.0 - np.sqrt(C_bar7 / (C_bar7 + 25.0 ** 7)))

    a1p = (1.0 + G) * a1
    a2p = (1.0 + G) * a2
    C1p = np.hypot(a1p, b1)
    C2p = np.hypot(a2p, b2)

    h1p = np.degrees(np.arctan2(b1, a1p)) % 360.0
    h2p = np.degrees(np.arctan2(b2, a2p)) % 360.0
    h1p = np.where((C1p == 0.0), 0.0, h1p)
    h2p = np.where((C2p == 0.0), 0.0, h2p)

    dLp = L2 - L1
    dCp = C2p - C1p
    Cprod = C1p * C2p
    dh = h2p - h1p
    dhp = np.where(Cprod == 0.0, 0.0, np.where(np.abs(dh) <= 180.0, dh, np.where(dh > 180.0, dh - 360.0, dh + 360.0)))
    dHp = 2.0 * np.sqrt(Cprod) * np.sin(np.radians(0.5 * dhp))

    L_barp = 0.5 * (L1 + L2)
    C_barp = 0.5 * (C1p + C2p)
    hsum = h1p + h2p
    h_barp = np.where(
        Cprod == 0.0,
        hsum,
        np.where(
            np.abs(dh) <= 180.0,
            0.5 * hsum,
            np.where(hsum < 360.0, 0.5 * (hsum + 360.0), 0.5 * (hsum - 360.0)),
        ),
    )

    T = (
        1.0
        - 0.17 * np.cos(np.radians(h_barp - 30.0))
        + 0.24 * np.cos(np.radians(2.0 * h_barp))
        + 0.32 * np.cos(np.radians(3.0 * h_barp + 6.0))
        - 0.20 * np.cos(np.radians(4.0 * h_barp - 63.0))
    )
    dtheta = 30.0 * np.exp(-(((h_barp - 275.0) / 25.0) ** 2))
    C_barp7 = np.power(C_barp, 7)
    RC = 2.0 * np.sqrt(C_barp7 / (C_barp7 + 25.0 ** 7))
    L50 = (L_barp - 50.0) ** 2
    SL = 1.0 + (0.015 * L50) / np.sqrt(20.0 + L50)
    SC = 1.0 + 0.045 * C_barp
    SH = 1.0 + 0.015 * C_barp * T
    RT = -np.sin(np.radians(2.0 * dtheta)) * RC

    tL = dLp / SL
    tC = dCp / SC
    tH = dHp / SH
    return np.sqrt(np.maximum(0.0, tL * tL + tC * tC + tH * tH + RT * tC * tH))


def tone_band_ratios(ref_y: np.ndarray, cand_y: np.ndarray) -> dict[str, float]:
    out: dict[str, float] = {}
    for name, lo, hi in [("shadow", 8.0, 64.0), ("midtone", 64.0, 192.0), ("highlight", 192.0, 250.0)]:
        mask = (ref_y >= lo) & (ref_y < hi)
        if np.any(mask):
            rm = float(np.mean(ref_y[mask]))
            cm = float(np.mean(cand_y[mask]))
            out[f"{name}_ref_over_cand"] = round(rm / max(cm, 1e-6), 4)
        else:
            out[f"{name}_ref_over_cand"] = 0.0
    return out


def check_shift(ref_y: np.ndarray, cand_y: np.ndarray, radius: int = 2) -> dict[str, float]:
    r = ref_y[::4, ::4]
    c = cand_y[::4, ::4]
    best_corr = -2.0
    best_dx, best_dy = 0, 0
    for dy in range(-radius, radius + 1):
        for dx in range(-radius, radius + 1):
            ra = r[radius : r.shape[0] - radius, radius : r.shape[1] - radius]
            ca = c[radius + dy : c.shape[0] - radius + dy, radius + dx : c.shape[1] - radius + dx]
            r0 = ra - np.mean(ra)
            c0 = ca - np.mean(ca)
            den = float(np.sqrt(np.sum(r0 * r0) * np.sum(c0 * c0)))
            cc = float(np.sum(r0 * c0) / den) if den > 1e-12 else 0.0
            if cc > best_corr:
                best_corr = cc
                best_dx, best_dy = dx * 4, dy * 4
    return {"best_dx_px": best_dx, "best_dy_px": best_dy, "best_corr": round(best_corr, 6)}


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Quantitative PSNR/SSIM/CIEDE2000 evaluator for NV12/NV21 pairs")
    ap.add_argument("--ref", required=True, type=Path, help="Reference Stock Android 15 NV12/NV21 file")
    ap.add_argument("--cand", required=True, type=Path, help="Candidate M4 NV12/NV21 file")
    ap.add_argument("--width", type=int, default=4096)
    ap.add_argument("--height", type=int, default=3072)
    ap.add_argument("--ref-fmt", choices=["nv12", "nv21"], default="nv12")
    ap.add_argument("--cand-fmt", choices=["nv12", "nv21"], default="nv12")
    ap.add_argument("--stride", type=int, default=0)
    ap.add_argument("--slice", type=int, default=0)
    ap.add_argument("--crop", type=str, default="", help="Optional center crop WxH (e.g. 4032x3024)")
    ap.add_argument("--de-step", type=int, default=4, help="Subsample stride for CIEDE2000 (default 4)")
    ap.add_argument("--check-shift", action="store_true", help="Check +/-8px shift registration")
    ap.add_argument("--json", type=Path, default=None, help="Optional JSON report output path")
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    ry, ru, rv = load_yuv420_sp(args.ref, args.width, args.height, args.ref_fmt, args.stride, args.slice)
    cy, cu, cv = load_yuv420_sp(args.cand, args.width, args.height, args.cand_fmt, args.stride, args.slice)
    if args.crop:
        cw_s, ch_s = args.crop.lower().split("x")
        cw, ch = int(cw_s), int(ch_s)
        ry, ru, rv = center_crop_yuv(ry, ru, rv, cw, ch)
        cy, cu, cv = center_crop_yuv(cy, cu, cv, cw, ch)

    y_stat = psnr_mae_corr(ry, cy)
    u_stat = psnr_mae_corr(ru, cu)
    v_stat = psnr_mae_corr(rv, cv)
    ssim_y = round(compute_ssim_8x8(ry, cy), 6)

    lab_r = yuv_full_to_lab(ry, ru, rv, step=max(2, args.de_step))
    lab_c = yuv_full_to_lab(cy, cu, cv, step=max(2, args.de_step))
    de = ciede2000(lab_r, lab_c)
    de_stats = {
        "mean": round(float(np.mean(de)), 4),
        "p50": round(float(np.percentile(de, 50)), 4),
        "p95": round(float(np.percentile(de, 95)), 4),
        "p99": round(float(np.percentile(de, 99)), 4),
    }

    report = {
        "ref": str(args.ref),
        "cand": str(args.cand),
        "shape": [int(ry.shape[1]), int(ry.shape[0])],
        "ref_fmt": args.ref_fmt,
        "cand_fmt": args.cand_fmt,
        "y": y_stat,
        "u": u_stat,
        "v": v_stat,
        "ssim_y": ssim_y,
        "delta_e2000": de_stats,
        "tone_ratios": tone_band_ratios(ry, cy),
    }
    if args.check_shift:
        report["shift_check"] = check_shift(ry, cy)

    print(
        f"M4_GOLDEN_EVAL {ry.shape[1]}x{ry.shape[0]} "
        f"Y(psnr={y_stat['psnr_db']:.2f}dB,mae={y_stat['mae']:.2f},corr={y_stat['corr']:.6f},mean={y_stat['cand_mean']:.1f}/{y_stat['ref_mean']:.1f}) "
        f"U(psnr={u_stat['psnr_db']:.2f}dB,mae={u_stat['mae']:.2f}) "
        f"V(psnr={v_stat['psnr_db']:.2f}dB,mae={v_stat['mae']:.2f}) "
        f"SSIM={ssim_y:.5f} dE00(mean={de_stats['mean']:.2f},p50={de_stats['p50']:.2f},p95={de_stats['p95']:.2f}) "
        f"ratio(sh={report['tone_ratios']['shadow_ref_over_cand']:.2f},mid={report['tone_ratios']['midtone_ref_over_cand']:.2f},hi={report['tone_ratios']['highlight_ref_over_cand']:.2f})"
    )
    if args.json is not None:
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
