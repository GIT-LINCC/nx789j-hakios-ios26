#!/usr/bin/env python3
"""Host unit & synthetic physics verification suite for scripts/cam_eval/eval_iq.py."""

from __future__ import annotations

import json
import math
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

import numpy as np
from PIL import Image

THIS_DIR = pathlib.Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import eval_iq as iq  # noqa: E402


def _linear_to_srgb(x: np.ndarray) -> np.ndarray:
    x = np.clip(x, 0.0, 1.0)
    return np.where(x <= 0.0031308, x * 12.92, 1.055 * np.power(x, 1.0 / 2.4) - 0.055)


def _gauss_blur_1d(arr: np.ndarray, sigma: float, axis: int) -> np.ndarray:
    if sigma <= 0.05:
        return arr.copy()
    r = max(2, int(math.ceil(3.5 * sigma)))
    k = np.arange(-r, r + 1, dtype=np.float64)
    w = np.exp(-0.5 * (k / sigma) ** 2)
    w /= np.sum(w)
    return np.apply_along_axis(lambda v: np.convolve(np.pad(v, r, mode="edge"), w, mode="valid"), axis, arr)


def _gauss_blur_2d(arr: np.ndarray, sigma: float) -> np.ndarray:
    return _gauss_blur_1d(_gauss_blur_1d(arr, sigma, axis=1), sigma, axis=0)


def _make_slanted_edge_scene(h: int = 384, w: int = 384, blur_sigma: float = 0.8) -> np.ndarray:
    """Create a rich synthetic scene with high-contrast slanted edges in center & corners + flat zones."""
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float64)
    # Smooth gray background with subtle gradient
    base = 110.0 + 18.0 * (xx / w - 0.5) + 12.0 * (yy / h - 0.5)

    # Center slanted square (rotated ~7 deg)
    cx, cy = w * 0.5, h * 0.5
    th = math.radians(7.0)
    rx = (xx - cx) * math.cos(th) - (yy - cy) * math.sin(th)
    ry = (xx - cx) * math.sin(th) + (yy - cy) * math.cos(th)
    mask_c = (np.abs(rx) < w * 0.14) & (np.abs(ry) < h * 0.14)
    img = np.where(mask_c, 215.0, base)

    # Corner slanted rectangles
    for kx, ky in [(0.14, 0.14), (0.86, 0.14), (0.14, 0.86), (0.86, 0.86)]:
        rxc = (xx - w * kx) * math.cos(th) - (yy - h * ky) * math.sin(th)
        ryc = (xx - w * kx) * math.sin(th) + (yy - h * ky) * math.cos(th)
        mc = (np.abs(rxc) < w * 0.06) & (np.abs(ryc) < h * 0.06)
        img = np.where(mc, 200.0, img)

    # Dark shadow strip along bottom-middle
    sh_mask = (yy > h * 0.72) & (yy < h * 0.84) & (xx > w * 0.25) & (xx < w * 0.75)
    img = np.where(sh_mask, 28.0, img)

    img = _gauss_blur_2d(img, blur_sigma)
    u8 = np.clip(np.rint(img), 0, 255).astype(np.uint8)
    return np.stack([u8, u8, u8], axis=-1)


class TestEvalIQ(unittest.TestCase):
    def test_01_lf_line_endings(self) -> None:
        for p in [THIS_DIR / "eval_iq.py", THIS_DIR / "test_eval_iq_host.py"]:
            raw = p.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"CRLF detected in {p.name}")

    def test_02_exposure_delta_ev_exact(self) -> None:
        ref = _make_slanted_edge_scene(320, 320, blur_sigma=0.8)
        lin = iq.srgb_to_linear(ref.astype(np.float64) / 255.0)
        # Apply exact -1.0 EV attenuation in linear light
        dark = np.clip(np.rint(_linear_to_srgb(lin * 0.5) * 255.0), 0, 255).astype(np.uint8)

        m_ref = iq.analyze_photo(ref, "ref", "ref.png")
        m_dark = iq.analyze_photo(dark, "dark", "dark.png")
        iq.score_against_reference(m_ref, m_ref, ref, ref, is_self=True)
        iq.score_against_reference(m_dark, m_ref, dark, ref, is_self=False)

        self.assertAlmostEqual(m_dark.delta_ev_lin_mean, -1.0, delta=0.05)
        self.assertAlmostEqual(m_dark.delta_ev_lin_p50, -1.0, delta=0.06)
        self.assertEqual(m_ref.parity_score_10, 10.0)
        self.assertLess(m_dark.parity_subscores["exposure"], 7.5)

    def test_03_shadow_color_cast_detection(self) -> None:
        ref = _make_slanted_edge_scene(320, 320, blur_sigma=0.8)
        tinted = ref.copy().astype(np.int16)
        y_ref, _, _ = iq.rgb_to_ycbcr_bt601(ref)
        sh = y_ref < 50.0
        # Inject cool blue-violet shadow cast (R - 5, B + 16)
        tinted[sh, 0] = np.clip(tinted[sh, 0] - 5, 0, 255)
        tinted[sh, 2] = np.clip(tinted[sh, 2] + 16, 0, 255)
        tinted_u8 = tinted.astype(np.uint8)

        m_ref = iq.analyze_photo(ref, "ref", "ref.png")
        m_tint = iq.analyze_photo(tinted_u8, "tint", "tint.png")
        iq.score_against_reference(m_tint, m_ref, tinted_u8, ref, is_self=False)

        self.assertGreater(m_tint.shadow_delta_cb, 6.0)
        self.assertGreater(m_tint.shadow_cast_norm, 6.0)
        self.assertLess(abs(m_tint.mid_delta_cb), 1.0)
        self.assertLess(m_tint.parity_subscores["color_wb"], 7.5)

    def test_04_mtf50_accuracy_and_monotonicity(self) -> None:
        sharp = _make_slanted_edge_scene(384, 384, blur_sigma=0.7)
        med = _make_slanted_edge_scene(384, 384, blur_sigma=1.5)
        soft = _make_slanted_edge_scene(384, 384, blur_sigma=2.6)

        ms = iq.analyze_photo(sharp, "sharp", "s.png")
        mm = iq.analyze_photo(med, "med", "m.png")
        ml = iq.analyze_photo(soft, "soft", "l.png")

        self.assertGreater(ms.mtf50_center, mm.mtf50_center)
        self.assertGreater(mm.mtf50_center, ml.mtf50_center)
        self.assertGreater(ms.mtf50_corner, ml.mtf50_corner)
        # Analytical MTF50 for Gaussian sigma=1.5 is sqrt(2 ln 2)/(2*pi*1.5) ~= 0.125 cy/px
        self.assertGreater(mm.mtf50_center, 0.08)
        self.assertLess(mm.mtf50_center, 0.18)

    def test_05_flat_patch_noise_detrending(self) -> None:
        rng = np.random.default_rng(12345)
        h, w = 256, 256
        yy, xx = np.mgrid[0:h, 0:w].astype(np.float64)
        # Strong smooth ramp (must NOT be miscounted as noise after linear detrending)
        ramp = 80.0 + 90.0 * (xx / w) + 40.0 * (yy / h)

        clean_rgb = np.stack([ramp, ramp, ramp], axis=-1)
        clean_u8 = np.clip(np.rint(clean_rgb), 0, 255).astype(np.uint8)

        # Inject known sigma=5.0 luma noise + chroma noise
        ny = rng.normal(0.0, 5.0, size=(h, w))
        nc = rng.normal(0.0, 6.0, size=(h, w))
        noisy_rgb = np.stack([ramp + ny + nc, ramp + ny - 0.5 * nc, ramp + ny + nc], axis=-1)
        noisy_u8 = np.clip(np.rint(noisy_rgb), 0, 255).astype(np.uint8)

        mc = iq.analyze_photo(clean_u8, "clean", "c.png")
        mn = iq.analyze_photo(noisy_u8, "noisy", "n.png")
        self.assertLess(mc.noise_sigma_y, 0.5)
        self.assertAlmostEqual(mn.noise_sigma_y, 5.0, delta=1.2)
        self.assertGreater(mn.noise_sigma_cb + mn.noise_sigma_cr, 3.0)

    def test_06_highlight_clip_and_shadow_crush(self) -> None:
        arr = np.full((200, 200, 3), 120, dtype=np.uint8)
        arr[:20, :, :] = 255  # 10% clipped highlights
        arr[-10:, :, :] = 2   # 5% crushed shadows
        m = iq.analyze_photo(arr, "clip", "clip.png")
        self.assertAlmostEqual(m.hl_clip_luma_pct, 10.0, delta=0.2)
        self.assertAlmostEqual(m.hl_clip_all_ch_pct, 10.0, delta=0.2)
        self.assertAlmostEqual(m.shadow_crush_pct, 5.0, delta=0.2)

    def test_07_ghosting_and_phase_alignment(self) -> None:
        ref = _make_slanted_edge_scene(384, 384, blur_sigma=0.8)
        # Global pure translation (dx=+8, dy=-5) should register cleanly with high NCC
        shifted = np.roll(np.roll(ref, -5, axis=0), 8, axis=1)
        # Multi-frame misalignment ghost: 70% ref + 30% 4px-shifted copy
        ghost = np.clip(np.rint(0.70 * ref.astype(np.float64) + 0.30 * np.roll(ref, 4, axis=1).astype(np.float64)), 0, 255).astype(np.uint8)

        m_ref = iq.analyze_photo(ref, "ref", "r.png")
        m_sh = iq.analyze_photo(shifted, "shifted", "sh.png")
        m_gh = iq.analyze_photo(ghost, "ghost", "gh.png")
        iq.score_against_reference(m_sh, m_ref, shifted, ref, is_self=False)
        iq.score_against_reference(m_gh, m_ref, ghost, ref, is_self=False)

        self.assertAlmostEqual(m_sh.align_shift_x_px, -8.0, delta=2.0)
        self.assertAlmostEqual(m_sh.align_shift_y_px, 5.0, delta=2.0)
        self.assertGreater(m_sh.align_edge_ncc_mean, 0.85)
        self.assertGreater(m_gh.double_edge_ratio, m_ref.double_edge_ratio * 2.0)

    def test_08_blind_package_and_cli_e2e(self) -> None:
        ref = _make_slanted_edge_scene(384, 384, blur_sigma=0.8)
        cand = _make_slanted_edge_scene(384, 384, blur_sigma=1.6)
        with tempfile.TemporaryDirectory(prefix="test_eval_iq_") as td:
            tdp = pathlib.Path(td)
            p_ref = tdp / "secret_android_stock.png"
            p_cand = tdp / "secret_ios_wave4.png"
            Image.fromarray(ref).save(p_ref)
            Image.fromarray(cand).save(p_cand)

            blind_dir = tdp / "blind_out"
            key_out = tdp / "sealed_key.json"
            json_out = tdp / "report.json"
            md_out = tdp / "report.md"

            cmd = [
                sys.executable,
                str(THIS_DIR / "eval_iq.py"),
                "--ref", f"AndroidStock={p_ref}",
                "--cand", f"iOSWave4={p_cand}",
                "--blind-out", str(blind_dir),
                "--key-out", str(key_out),
                "--blind-prefix", "T",
                "--crop-size", "128",
                "--seed", "42",
                "--json-out", str(json_out),
                "--md-out", str(md_out),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"CLI failed: {r.stderr}")

            # Verify JSON & Markdown
            rep = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(rep["reference"], "AndroidStock")
            self.assertEqual(len(rep["samples"]), 2)
            self.assertIn("AndroidStock", md_out.read_text(encoding="utf-8"))

            # Verify blind dir contains ONLY anonymized PNGs (no key, no secret labels!)
            blind_files = sorted(f.name for f in blind_dir.iterdir())
            self.assertIn("blind_contact_grid.png", blind_files)
            self.assertIn("sample_T1_full.png", blind_files)
            self.assertIn("sample_T2_crop_center.png", blind_files)
            for fn in blind_files:
                self.assertNotIn("android", fn.lower())
                self.assertNotIn("ios", fn.lower())
                self.assertNotIn("key", fn.lower())
            # Sealed key must exist outside blind_dir with exact 2-sample mapping
            key_data = json.loads(key_out.read_text(encoding="utf-8"))
            self.assertEqual(set(key_data["mapping"].values()), {"AndroidStock", "iOSWave4"})
            # Verify stripped EXIF on output PNG
            with Image.open(blind_dir / "sample_T1_full.png") as bim:
                self.assertEqual(len(bim.getexif()), 0)

    def test_09_heic_missing_decoder_or_decode(self) -> None:
        sample_heic = pathlib.Path(
            r"C:\Users\lcc\.gemini\antigravity\brain\e04f8cbf-483b-46cb-a5d8-651c1a6fe73e\t153_live_photos\IMG_0219.HEIC"
        )
        if sample_heic.exists() and shutil.which("ffmpeg"):
            arr, _ = iq.load_image_rgb(sample_heic)
            self.assertEqual(arr.ndim, 3)
            self.assertEqual(arr.shape[2], 3)
            self.assertGreater(arr.shape[0], 1000)

    def test_10_dense_stripes_not_flagged_as_ghost_and_manifest_batch(self) -> None:
        # Dense alternating stripes (simulating sharp small text 4px apart) must NOT trigger staircase ghost!
        h, w = 256, 256
        stripes = np.full((h, w), 40.0, dtype=np.float64)
        for x in range(40, 216, 8):
            stripes[40:216, x : x + 4] = 220.0
        stripes_u8 = np.clip(np.rint(_gauss_blur_2d(stripes, 0.7)), 0, 255).astype(np.uint8)
        stripes_rgb = np.stack([stripes_u8] * 3, axis=-1)
        m_st = iq.analyze_photo(stripes_rgb, "stripes", "st.png")
        self.assertLess(m_st.double_edge_ratio, 0.08)

        # Multi-scene --manifest CLI test with native crop override
        s1_ref = _make_slanted_edge_scene(256, 256, blur_sigma=0.8)
        s1_cand = _make_slanted_edge_scene(256, 256, blur_sigma=1.4)
        with tempfile.TemporaryDirectory(prefix="test_manifest_") as td:
            tdp = pathlib.Path(td)
            p_r = tdp / "r.png"
            p_c = tdp / "c.png"
            Image.fromarray(s1_ref).save(p_r)
            Image.fromarray(s1_cand).save(p_c)
            manifest = {
                "scenes": [
                    {
                        "name": "indoor_desk",
                        "ref": {"label": "Stock", "path": str(p_r), "crop_center": str(p_r)},
                        "cands": [{"label": "Wave4", "path": str(p_c), "crop_center": str(p_c)}],
                    },
                    {
                        "name": "lowlight_desk",
                        "ref": {"label": "Stock", "path": str(p_r)},
                        "cands": [{"label": "Wave4", "path": str(p_c)}],
                    },
                ]
            }
            mp = tdp / "scenes.json"
            mp.write_text(json.dumps(manifest), encoding="utf-8")
            jout = tdp / "multi.json"
            mout = tdp / "multi.md"
            r = subprocess.run(
                [sys.executable, str(THIS_DIR / "eval_iq.py"), "--manifest", str(mp), "--json-out", str(jout), "--md-out", str(mout)],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            rep = json.loads(jout.read_text(encoding="utf-8"))
            self.assertEqual(len(rep["scenes"]), 2)
            self.assertIn("Multi-Scene Mean Objective Parity", mout.read_text(encoding="utf-8"))

    def test_11_compare_regression_diff_all_gates(self) -> None:
        base_sample = {
            "label": "iOS_v57",
            "delta_ev_lin_mean": -0.15,
            "shadow_delta_cb": 1.0,
            "shadow_delta_cr": -0.5,
            "shadow_cast_norm": 1.12,
            "mtf50_center": 0.400,
            "hl_clip_any_ch_pct": 1.50,
            "shadow_crush_pct": 0.80,
            "noise_sigma_y": 1.10,
            "noise_sigma_y_dark": 1.40,
            "double_edge_ratio": 0.030,
            "parity_score_10": 9.10,
        }
        base_doc = {"reference": "AndroidStock", "samples": [{"label": "AndroidStock"}, base_sample]}

        # 1) Clean improvement (wave label changed -> auto-paired!)
        good_sample = dict(base_sample, label="iOS_v58w5", delta_ev_lin_mean=-0.05, mtf50_center=0.440, parity_score_10=9.45)
        good_doc = {"reference": "AndroidStock", "samples": [{"label": "AndroidStock"}, good_sample]}
        d_good = iq.compare_reports(base_doc, good_doc)
        self.assertTrue(d_good["overall_pass"])
        self.assertEqual(d_good["summary"]["passed"], 1)
        self.assertEqual(d_good["comparisons"][0]["status"], "PASS")
        self.assertTrue(any("MTF50" in x for x in d_good["comparisons"][0]["improvements"]))

        # 2) Exposure regression (|dEV| > 0.35 + regression delta)
        bad_ev = dict(base_sample, label="iOS_bad_ev", delta_ev_lin_mean=-1.40, parity_score_10=7.68)
        d_ev = iq.compare_reports(base_doc, {"reference": "AndroidStock", "samples": [{"label": "AndroidStock"}, bad_ev]})
        self.assertFalse(d_ev["overall_pass"])
        f_ev = d_ev["comparisons"][0]["failures"]
        self.assertTrue(any(x.startswith("DEV_ABS") for x in f_ev), f_ev)
        self.assertTrue(any(x.startswith("DEV_REG") for x in f_ev), f_ev)
        self.assertTrue(any(x.startswith("PARITY_DROP") for x in f_ev), f_ev)

        # 3) Shadow WB drift + MTF50 drop + HLClip jump + Noise jump + Ghost jump
        bad_all = dict(
            base_sample,
            label="iOS_bad_all",
            shadow_delta_cb=6.5,
            shadow_delta_cr=-1.5,
            shadow_cast_norm=6.67,
            mtf50_center=0.310,
            hl_clip_any_ch_pct=3.40,
            shadow_crush_pct=2.50,
            noise_sigma_y=1.95,
            double_edge_ratio=0.145,
            parity_score_10=7.90,
        )
        d_all = iq.compare_reports(base_doc, {"reference": "AndroidStock", "samples": [{"label": "AndroidStock"}, bad_all]})
        self.assertFalse(d_all["overall_pass"])
        flags = " ".join(d_all["comparisons"][0]["failures"])
        for expected_tag in ("SHADOW_WB_DRIFT", "MTF50_DROP", "HLCLIP_REG", "CRUSH_REG", "NOISE_REG", "GHOST_REG", "PARITY_DROP"):
            self.assertIn(expected_tag, flags, f"Missing {expected_tag} in {flags}")

    def test_12_compare_cli_and_multiscene(self) -> None:
        base_multi = {
            "scenes": [
                {
                    "name": "night_1x",
                    "reference": "Stock",
                    "samples": [
                        {"label": "Stock", "parity_score_10": 10.0},
                        {
                            "label": "W1_v57", "delta_ev_lin_mean": -0.20,
                            "shadow_delta_cb": -1.2, "shadow_delta_cr": -0.5, "shadow_cast_norm": 1.30,
                            "mtf50_center": 0.400, "hl_clip_any_ch_pct": 1.50, "shadow_crush_pct": 0.80,
                            "noise_sigma_y": 1.10, "noise_sigma_y_dark": 1.40, "double_edge_ratio": 0.04,
                            "parity_score_10": 9.05,
                        },
                    ],
                },
                {
                    "name": "day_2x",
                    "reference": "Stock",
                    "samples": [
                        {"label": "Stock", "parity_score_10": 10.0},
                        {
                            "label": "W1_v57", "delta_ev_lin_mean": -0.10,
                            "shadow_delta_cb": 0.5, "shadow_delta_cr": 0.2, "shadow_cast_norm": 0.54,
                            "mtf50_center": 0.420, "hl_clip_any_ch_pct": 0.90, "shadow_crush_pct": 0.30,
                            "noise_sigma_y": 0.85, "noise_sigma_y_dark": 0.95, "double_edge_ratio": 0.02,
                            "parity_score_10": 9.40,
                        },
                    ],
                },
            ]
        }
        cand_multi = json.loads(json.dumps(base_multi))
        # Regress night_1x exposure & sharpness; keep day_2x clean
        cand_multi["scenes"][0]["samples"][1].update({
            "label": "W3_v58w3", "delta_ev_lin_mean": -1.35, "mtf50_center": 0.340, "parity_score_10": 7.70
        })
        cand_multi["scenes"][1]["samples"][1].update({"label": "W3_v58w3"})

        with tempfile.TemporaryDirectory(prefix="test_cmp_cli_") as td:
            tdp = pathlib.Path(td)
            p_b = tdp / "base.json"
            p_c = tdp / "cand.json"
            p_j = tdp / "diff.json"
            p_m = tdp / "diff.md"
            p_b.write_text(json.dumps(base_multi), encoding="utf-8")
            p_c.write_text(json.dumps(cand_multi), encoding="utf-8")

            r_fail = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--compare", str(p_b), str(p_c),
                    "--pair", "W1_v57=W3_v58w3",
                    "--fail-on-regression",
                    "--json-out", str(p_j),
                    "--md-out", str(p_m),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_fail.returncode, 2, r_fail.stdout + r_fail.stderr)
            dj = json.loads(p_j.read_text(encoding="utf-8"))
            self.assertFalse(dj["overall_pass"])
            self.assertEqual(dj["summary"]["compared"], 2)
            self.assertEqual(dj["summary"]["passed"], 1)
            self.assertEqual(dj["summary"]["failed"], 1)
            self.assertIn("DEV_ABS", p_m.read_text(encoding="utf-8"))

            # Clean self-comparison must exit 0 even with --fail-on-regression
            r_pass = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--compare", str(p_b), str(p_b),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_pass.returncode, 0, r_pass.stdout + r_pass.stderr)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestEvalIQ)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    if not res.wasSuccessful():
        raise SystemExit(1)
    print("TEST_EVAL_IQ_HOST_PASS")
