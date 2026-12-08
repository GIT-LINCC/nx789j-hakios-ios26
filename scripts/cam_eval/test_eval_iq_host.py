#!/usr/bin/env python3
"""Host unit & synthetic physics verification suite for scripts/cam_eval/eval_iq.py."""

from __future__ import annotations

import json
import math
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

try:
    import numpy as np
    from PIL import Image
    HAS_NUMPY_PIL = True
except ImportError:  # pragma: no cover - stdlib-only Linux CI fallback
    np = None  # type: ignore[assignment]
    Image = None  # type: ignore[assignment]
    HAS_NUMPY_PIL = False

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
        for p in [
            THIS_DIR / "eval_iq.py",
            THIS_DIR / "test_eval_iq_host.py",
            THIS_DIR / "wave_pipeline.py",
            THIS_DIR / "verify_cam_live.py",
            THIS_DIR / "fleet_dashboard.py",
        ]:
            raw = p.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"CRLF detected in {p.name}")

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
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

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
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

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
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

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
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

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_06_highlight_clip_and_shadow_crush(self) -> None:
        arr = np.full((200, 200, 3), 120, dtype=np.uint8)
        arr[:20, :, :] = 255  # 10% clipped highlights
        arr[-10:, :, :] = 2   # 5% crushed shadows
        m = iq.analyze_photo(arr, "clip", "clip.png")
        self.assertAlmostEqual(m.hl_clip_luma_pct, 10.0, delta=0.2)
        self.assertAlmostEqual(m.hl_clip_all_ch_pct, 10.0, delta=0.2)
        self.assertAlmostEqual(m.shadow_crush_pct, 5.0, delta=0.2)

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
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

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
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

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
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

    def _make_multicam_master_views(self, tdp: pathlib.Path):
        """Generate optically consistent 0.5x/1x/2x rear + clean UDC views from a 1024x1024 master scene."""
        # Master 1024x1024 with a bright blue peripheral sky border (only visible to 0.5x!)
        # and sharp neutral slanted bars in the shared inner region.
        M = 1024
        yy, xx = np.mgrid[0:M, 0:M].astype(np.float64)
        master = np.full((M, M, 3), 120.0, dtype=np.float64)
        # Bright blue peripheral ring outside central 50% (tests that FOV-matched ROI ignores UW periphery!)
        periph = (yy < 200) | (yy >= 824) | (xx < 200) | (xx >= 824)
        master[periph] = [40.0, 120.0, 235.0]
        # Shared inner target (central 50% = [256:768] for 1x; central 25% = [384:640] for 2x)
        # Slanted dark/bright step + dark strip visible to all 3 rear lenses
        slope = math.tan(math.radians(7.0))
        bar = (xx > (M / 2.0 + (yy - M / 2.0) * slope)) & (yy >= 240) & (yy < 784) & (xx >= 240) & (xx < 784)
        master = np.where(bar[:, :, None], 210.0, master)
        dark = (xx <= (M / 2.0 + (yy - M / 2.0) * slope)) & (yy >= 240) & (yy < 784) & (xx >= 240) & (xx < 784)
        master = np.where(dark[:, :, None], 36.0, master)
        # Add fine horizontal slanted edge inside central 25% so 2x has crisp edges too
        bar2 = (yy > (M / 2.0 + 40.0 + (xx - M / 2.0) * slope)) & (yy < M / 2.0 + 95.0) & (xx >= 380) & (xx < 644)
        master = np.where(bar2[:, :, None], 225.0, master)
        master_u8 = np.clip(np.rint(master), 0, 255).astype(np.uint8)
        im_master = Image.fromarray(master_u8)

        # 0.5x: full master resized to 512x512 + realistic lens PSF (sigma=0.75)
        arr05 = np.array(im_master.resize((512, 512), Image.Resampling.BICUBIC), dtype=np.float64)
        for c in range(3):
            arr05[:, :, c] = _gauss_blur_2d(arr05[:, :, c], 0.75)
        im_05x = Image.fromarray(np.clip(np.rint(arr05), 0, 255).astype(np.uint8))
        # 1x: central 50% (512x512 native crop) + same realistic lens PSF (sigma=0.75)
        arr10 = np.array(im_master.crop((256, 256, 768, 768)), dtype=np.float64)
        for c in range(3):
            arr10[:, :, c] = _gauss_blur_2d(arr10[:, :, c], 0.75)
        im_1x = Image.fromarray(np.clip(np.rint(arr10), 0, 255).astype(np.uint8))
        # 2x: central 25% rendered at full native 512x512 optical sharpness (simulated ISZ!)
        yy2, xx2 = np.mgrid[0:512, 0:512].astype(np.float64)
        ym = 384.0 + yy2 * 0.5
        xm = 384.0 + xx2 * 0.5
        img2 = np.full((512, 512, 3), 36.0, dtype=np.float64)
        b2a = xm > (M / 2.0 + (ym - M / 2.0) * slope)
        img2 = np.where(b2a[:, :, None], 210.0, img2)
        b2b = (ym > (M / 2.0 + 40.0 + (xm - M / 2.0) * slope)) & (ym < M / 2.0 + 95.0)
        img2 = np.where(b2b[:, :, None], 225.0, img2)
        for c in range(3):
            img2[:, :, c] = _gauss_blur_2d(img2[:, :, c], 0.75)
        im_2x = Image.fromarray(np.clip(np.rint(img2), 0, 255).astype(np.uint8))

        # Clean Front UDC scene (no haze veil, neutral darks, no purple fringe)
        udc_arr = _make_slanted_edge_scene(512, 512, blur_sigma=1.0)
        # Set dark floor p5 ~ 10
        udc_arr = np.where(udc_arr < 35, 10, udc_arr).astype(np.uint8)
        im_udc = Image.fromarray(udc_arr)

        p05 = tdp / "0.5x_uw.png"
        p10 = tdp / "1x_main.png"
        p20 = tdp / "2x_isz.png"
        pudc = tdp / "udc_front.png"
        im_05x.save(p05)
        im_1x.save(p10)
        im_20 = im_2x
        im_20.save(p20)
        im_udc.save(pudc)
        return p05, p10, p20, pudc

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_13_multicam_fov_matched_consistency_and_awb_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_mc_") as td:
            tdp = pathlib.Path(td)
            p05, p10, p20, pudc = self._make_multicam_master_views(tdp)

            # 1) Optically consistent 0.5x -> 1x -> 2x + clean UDC MUST PASS!
            entries = [
                iq.parse_lens_spec(f"0.5x={p05}"),
                iq.parse_lens_spec(f"1x={p10}"),
                iq.parse_lens_spec(f"2x={p20}"),
                iq.parse_lens_spec(f"udc={pudc}"),
            ]
            rep_ok = iq.evaluate_multicam(entries)
            self.assertTrue(rep_ok["overall_pass"], rep_ok)
            self.assertGreaterEqual(rep_ok["multicam_score_10"], 8.5)
            t01, t12 = rep_ok["transitions"][0], rep_ok["transitions"][1]
            # Even with bright blue periphery on 0.5x, FOV-matched overlap must have near-zero dEV & dAWB!
            self.assertLess(abs(t01["fov_delta_ev_lin_mean"]), 0.15)
            self.assertLess(t01["fov_awb_chroma_norm"], 2.0)
            self.assertEqual(t12["sharpness_step_grade"], "OPTICAL_OR_ISZ_GAIN")
            self.assertGreaterEqual(t12["sharpness_step_ratio"], 1.50)

            # 2) Break 0.5x exposure/AWB, replace 2x with blurry digital crop, add milky UDC veil -> MUST FAIL!
            arr05 = np.array(Image.open(p05), dtype=np.float64)
            # Darken 0.5x by ~-0.6 EV + strong warm WB shift (+18% R, -18% B)
            lin05 = iq.srgb_to_linear(arr05 / 255.0)
            lin05[:, :, 0] *= 0.78
            lin05[:, :, 1] *= 0.65
            lin05[:, :, 2] *= 0.52
            p05_bad = tdp / "0.5x_bad.png"
            Image.fromarray(np.clip(np.rint(_linear_to_srgb(lin05) * 255.0), 0, 255).astype(np.uint8)).save(p05_bad)

            # Blurry 2x digital crop of 1x (center 256x256 upscaled to 512x512 + extra blur)
            im10 = Image.open(p10)
            arr20_dig = np.array(im10.crop((128, 128, 384, 384)).resize((512, 512), Image.Resampling.BILINEAR), dtype=np.float64)
            for c in range(3):
                arr20_dig[:, :, c] = _gauss_blur_2d(arr20_dig[:, :, c], 1.4)
            p20_bad = tdp / "2x_digital_blur.png"
            Image.fromarray(np.clip(np.rint(arr20_dig), 0, 255).astype(np.uint8)).save(p20_bad)

            # Milky OLED veil on UDC (lift p5 to ~38)
            arr_u = np.array(Image.open(pudc), dtype=np.float64)
            arr_u_haze = np.clip(arr_u * 0.78 + 34.0, 0, 255).astype(np.uint8)
            pudc_bad = tdp / "udc_haze.png"
            Image.fromarray(arr_u_haze).save(pudc_bad)

            bad_entries = [
                iq.parse_lens_spec(f"0.5x={p05_bad}"),
                iq.parse_lens_spec(f"1x={p10}"),
                iq.parse_lens_spec(f"2x={p20_bad}"),
                iq.parse_lens_spec(f"udc={pudc_bad}"),
            ]
            rep_bad = iq.evaluate_multicam(bad_entries)
            self.assertFalse(rep_bad["overall_pass"])
            f01 = " ".join(rep_bad["transitions"][0]["failures"])
            f12 = " ".join(rep_bad["transitions"][1]["failures"])
            fu = " ".join(rep_bad["udc_health"]["failures"])
            self.assertIn("X_DEV", f01)
            self.assertIn("X_AWB", f01)
            self.assertIn("SHARPNESS_STEP_FLAT", f12)
            self.assertIn("UDC_HAZE_VEIL", fu)

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_14_multicam_cli_and_batch_manifest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_mc_cli_") as td:
            tdp = pathlib.Path(td)
            p05, p10, p20, pudc = self._make_multicam_master_views(tdp)
            jout = tdp / "mc.json"
            mout = tdp / "mc.md"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--multicam",
                    "--lens", f"0.5x={p05}",
                    "--lens", f"1x={p10}",
                    "--lens", f"2x={p20}",
                    "--lens", f"udc={pudc}",
                    "--json-out", str(jout),
                    "--md-out", str(mout),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue(json.loads(jout.read_text(encoding="utf-8"))["overall_pass"])
            self.assertIn("FOV-Matched Rear Transitions", mout.read_text(encoding="utf-8"))

            # Batch --multicam-manifest test
            mpath = tdp / "mc_manifest.json"
            mpath.write_text(json.dumps({
                "scenes": [{
                    "name": "indoor_multicam",
                    "lenses": [
                        {"lens": "0.5x", "path": str(p05)},
                        {"lens": "1x", "path": str(p10)},
                        {"lens": "2x", "path": str(p20)},
                    ],
                }]
            }), encoding="utf-8")
            rb = subprocess.run(
                [sys.executable, str(THIS_DIR / "eval_iq.py"), "--multicam-manifest", str(mpath), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_15_wave_pipeline_overnight_bridge_e2e(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_wave_bridge_") as td:
            tdp = pathlib.Path(td)
            wave_dir = tdp / "wave_v58w6"
            wave_dir.mkdir()
            p05, p10, p20, pudc = self._make_multicam_master_views(wave_dir)
            ref_1x = tdp / "stock_1x.png"
            shutil.copy2(p10, ref_1x)
            good_log = tdp / "cam_ok.log"
            good_log.write_text(
                "cam3ad: SPG4 M4 5F done rc=0 ISO=160 ADRC=1.45\n"
                "dcam: live_frames=120 live_err=0 pd_err=0 AF dac=542\n",
                encoding="utf-8",
            )
            out1 = tdp / "out_pass"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_pipeline.py"),
                    "--wave-dir", str(wave_dir),
                    "--wave-name", "v58-wave6",
                    "--out-dir", str(out1),
                    "--ref-1x", str(ref_1x),
                    "--log-file", str(good_log),
                    "--crop-size", "160",
                    "--seed", "7",
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            v_ok = json.loads((out1 / "wave_verdict.json").read_text(encoding="utf-8"))
            self.assertTrue(v_ok["overall_pass"])
            self.assertTrue((out1 / "eval_1x.json").exists())
            self.assertTrue((out1 / "multicam.json").exists())
            self.assertTrue((out1 / "blind_audit" / "blind_contact_grid.png").exists())
            self.assertTrue((out1 / "blind_audit_SEALED_KEY.json").exists())

            # Now simulate a regressed wave (dark 1x -1.0 EV + dcam live_err=3 in log) -> MUST exit 2!
            bad_wave = tdp / "wave_v58w7_bad"
            bad_wave.mkdir()
            arr10 = np.array(Image.open(p10), dtype=np.float64)
            dark10 = np.clip(np.rint(_linear_to_srgb(iq.srgb_to_linear(arr10 / 255.0) * 0.45) * 255.0), 0, 255).astype(np.uint8)
            Image.fromarray(dark10).save(bad_wave / "1x_main.png")
            bad_log = tdp / "cam_bad.log"
            bad_log.write_text("dcam: live_err=3 icp timeout\n", encoding="utf-8")
            out2 = tdp / "out_fail"
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_pipeline.py"),
                    "--wave-dir", str(bad_wave),
                    "--wave-name", "v58-wave7-bad",
                    "--out-dir", str(out2),
                    "--ref-1x", str(ref_1x),
                    "--baseline-json", str(out1 / "eval_1x.json"),
                    "--log-file", str(bad_log),
                    "--no-blind",
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)
            v_bad = json.loads((out2 / "wave_verdict.json").read_text(encoding="utf-8"))
            self.assertFalse(v_bad["overall_pass"])
            gf = " ".join(v_bad["gate_failures"])
            self.assertIn("LOG_ERRORS", gf)
            self.assertIn("REGRESSION_DIFF_FAIL", gf)

    def _make_zoom_target_master(self, size: int = 768) -> np.ndarray:
        """Rich multi-scale texture scene (concentric rings + radial spokes + grid) for zoom tracking."""
        yy, xx = np.mgrid[0:size, 0:size].astype(np.float64)
        cy = cx = size * 0.5
        dy, dx = yy - cy, xx - cx
        r = np.hypot(dy, dx)
        th = np.arctan2(dy, dx)
        # Multi-frequency radial + angular features + crisp grid lines
        pat = (
            128.0
            + 42.0 * np.sin(0.18 * r)
            + 28.0 * np.cos(10.0 * th) * np.sin(0.09 * r)
            + 24.0 * (((np.floor(xx / 24.0) + np.floor(yy / 24.0)) % 2) * 2.0 - 1.0)
        )
        u8 = np.clip(np.rint(pat), 16, 240).astype(np.uint8)
        return np.stack([u8, u8, u8], axis=-1)

    def _render_zoomed_frame(self, master: np.ndarray, zoom: float, out_sz: int = 240) -> np.ndarray:
        ms = master.shape[0]
        span = max(32, int(round(ms / max(zoom, 1.0))))
        y0 = (ms - span) // 2
        x0 = (ms - span) // 2
        crop = master[y0 : y0 + span, x0 : x0 + span, :]
        return np.asarray(Image.fromarray(crop).resize((out_sz, out_sz), Image.Resampling.BILINEAR), dtype=np.uint8)

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_16_video_pacing_drops_flicker_and_af_hunting(self) -> None:
        base = self._make_zoom_target_master(320)[40:280, 40:280, :]  # 240x240 crisp texture
        n = 36
        # 1) Clean 60fps video with slow smooth linear exposure ramp (+0.3 EV over clip -> zero high-pass flicker!)
        clean_frames = []
        clean_ts = [i / 60.0 for i in range(n)]
        lin_b = iq.srgb_to_linear(base.astype(np.float64) / 255.0)
        for i in range(n):
            gain = 1.0 + 0.25 * (i / float(n - 1))
            f = np.clip(np.rint(_linear_to_srgb(np.clip(lin_b * gain, 0.0, 1.0)) * 255.0), 0, 255).astype(np.uint8)
            clean_frames.append(f)
        rep_ok = iq.analyze_video_frames(clean_frames, clean_ts, target_fps=60.0)
        self.assertTrue(rep_ok["overall_pass"], rep_ok)
        self.assertEqual(rep_ok["dropped_frames"], 0)
        self.assertLess(rep_ok["flicker_ev_p95"], 0.015)
        self.assertEqual(rep_ok["af_hunting_cycles"], 0)
        self.assertGreaterEqual(rep_ok["video_score_10"], 9.5)

        # 2) Bad 60fps clip: PTS drops + alternating AE/AWB flicker + 3-cycle AF focus hunting
        blur_u8 = np.stack([
            np.clip(np.rint(_gauss_blur_2d(base[:, :, c].astype(np.float64), 3.0)), 0, 255).astype(np.uint8)
            for c in range(3)
        ], axis=-1)
        bad_frames = []
        bad_ts = []
        t = 0.0
        for i in range(n):
            # Inject 3 dropped-frame hitches (50ms / 66.7ms)
            if i in (8, 18, 28):
                t += 0.0667
            elif i > 0:
                t += 1.0 / 60.0
            bad_ts.append(t)
            # 3 cycles of sharp <-> blur (period 10 frames -> ~3.5 cycles across 36 frames)
            src = blur_u8 if ((i // 5) % 2 == 1) else base
            lin = iq.srgb_to_linear(src.astype(np.float64) / 255.0)
            # Alternating +/-0.25 EV flicker + warm/cool AWB flicker
            ev_g = 1.18 if (i % 2 == 0) else 0.82
            r_g = 1.12 if (i % 2 == 0) else 0.88
            b_g = 0.88 if (i % 2 == 0) else 1.12
            lin[:, :, 0] *= ev_g * r_g
            lin[:, :, 1] *= ev_g
            lin[:, :, 2] *= ev_g * b_g
            f = np.clip(np.rint(_linear_to_srgb(np.clip(lin, 0.0, 1.0)) * 255.0), 0, 255).astype(np.uint8)
            bad_frames.append(f)

        rep_bad = iq.analyze_video_frames(bad_frames, bad_ts, target_fps=60.0)
        self.assertFalse(rep_bad["overall_pass"])
        flags = " ".join(rep_bad["failures"])
        for tag in ("FRAME_PACING_JITTER", "FRAME_DROPS", "AE_FLICKER", "AWB_FLICKER", "AF_HUNTING"):
            self.assertIn(tag, flags, f"Missing {tag} in {flags}")

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_17_video_stepless_vs_stepped_magnifier_zoom(self) -> None:
        master = self._make_zoom_target_master(768)
        n = 36
        ts = [i / 60.0 for i in range(n)]

        # 1) Smooth stepless continuous exponential zoom ramp: 1.0x -> 2.5x
        smooth_frames = [self._render_zoomed_frame(master, 2.5 ** (i / float(n - 1)), out_sz=240) for i in range(n)]
        rep_smooth = iq.analyze_video_frames(smooth_frames, ts, target_fps=60.0, video_mode="zoom_ramp")
        self.assertTrue(rep_smooth["overall_pass"], rep_smooth)
        self.assertTrue(rep_smooth["zoom_active"])
        self.assertGreater(rep_smooth["zoom_span_ratio"], 2.0)
        self.assertLess(rep_smooth["zoom_stall_pct"], 10.0)
        self.assertGreaterEqual(rep_smooth["zoom_step_smoothness_10"], 8.0)

        # 2) Stepped/stuttering Magnifier zoom (holds identical zoom for 4 frames, then jumps!)
        stepped_frames = [
            self._render_zoomed_frame(master, 2.5 ** (((i // 4) * 4) / float(n - 1)), out_sz=240)
            for i in range(n)
        ]
        rep_step = iq.analyze_video_frames(stepped_frames, ts, target_fps=60.0, video_mode="zoom_ramp")
        self.assertFalse(rep_step["overall_pass"], rep_step)
        self.assertTrue(rep_step["zoom_active"])
        flags = " ".join(rep_step["failures"])
        self.assertIn("FROZEN_STUTTER", flags)
        self.assertIn("ZOOM_STEPPED_STALL", flags)
        self.assertIn("ZOOM_JERK_HITCH", flags)
        self.assertLess(rep_step["zoom_step_smoothness_10"], 5.0)

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_18_video_cli_frame_dir_and_real_mp4_e2e(self) -> None:
        master = self._make_zoom_target_master(640)
        n = 24
        with tempfile.TemporaryDirectory(prefix="test_vid_cli_") as td:
            tdp = pathlib.Path(td)
            smooth_dir = tdp / "smooth_seq"
            step_dir = tdp / "step_seq"
            smooth_dir.mkdir()
            step_dir.mkdir()
            for i in range(n):
                f_sm = self._render_zoomed_frame(master, 2.0 ** (i / float(n - 1)), out_sz=200)
                f_st = self._render_zoomed_frame(master, 2.0 ** (((i // 4) * 4) / float(n - 1)), out_sz=200)
                Image.fromarray(f_sm).save(smooth_dir / f"frame_{i:04d}.png")
                Image.fromarray(f_st).save(step_dir / f"frame_{i:04d}.png")
            ts_list = [i / 60.0 for i in range(n)]
            (smooth_dir / "timestamps.json").write_text(json.dumps(ts_list), encoding="utf-8")
            (step_dir / "timestamps.json").write_text(json.dumps(ts_list), encoding="utf-8")

            j_ok = tdp / "vid_ok.json"
            m_ok = tdp / "vid_ok.md"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--video", str(smooth_dir),
                    "--target-fps", "60",
                    "--video-mode", "zoom_ramp",
                    "--json-out", str(j_ok),
                    "--md-out", str(m_ok),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertTrue(json.loads(j_ok.read_text(encoding="utf-8"))["overall_pass"])
            self.assertIn("Video Stream Objective Audit", m_ok.read_text(encoding="utf-8"))

            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--video", str(step_dir),
                    "--target-fps", "60",
                    "--video-mode", "zoom_ramp",
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)

            # Real MP4 encode -> ffprobe + ffmpeg decode E2E when ffmpeg/ffprobe are installed
            if shutil.which("ffmpeg") and shutil.which("ffprobe"):
                mp4_path = tdp / "smooth_60fps.mp4"
                enc = subprocess.run(
                    [
                        "ffmpeg", "-y", "-v", "error",
                        "-framerate", "60",
                        "-i", str(smooth_dir / "frame_%04d.png"),
                        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "16",
                        str(mp4_path),
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(enc.returncode, 0, enc.stderr)
                j_mp4 = tdp / "mp4.json"
                r_mp4 = subprocess.run(
                    [
                        sys.executable, str(THIS_DIR / "eval_iq.py"),
                        "--video", str(mp4_path),
                        "--video-mode", "zoom_ramp",
                        "--json-out", str(j_mp4),
                        "--fail-on-regression",
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(r_mp4.returncode, 0, r_mp4.stdout + r_mp4.stderr)
                rep_mp4 = json.loads(j_mp4.read_text(encoding="utf-8"))
                self.assertTrue(rep_mp4["overall_pass"])
                self.assertAlmostEqual(rep_mp4["effective_fps"], 60.0, delta=2.0)
                self.assertTrue(rep_mp4["zoom_active"])

    def _make_portrait_fixtures(self, tdp: pathlib.Path):
        """Synthesize sharp unblurred scene, clean bokeh portrait, halo-bleed portrait & mask."""
        h = w = 360
        yy, xx = np.mgrid[0:h, 0:w].astype(np.float64)
        # Crisp high-frequency cool textured background (distinct from warm subject!)
        bg_pat = 140.0 + 48.0 * np.sin(0.32 * xx) * np.cos(0.32 * yy)
        bg_sharp = np.stack([bg_pat * 0.72, bg_pat * 0.88, np.clip(bg_pat * 1.05, 0, 255)], axis=-1)
        bg_blur = np.stack([_gauss_blur_2d(bg_sharp[:, :, c], 5.5) for c in range(3)], axis=-1)

        # Subject ellipse (head + torso) with dark hair/glasses texture & natural warm skin center
        fg_dist = ((yy - 190.0) / 115.0) ** 2 + ((xx - 180.0) / 80.0) ** 2
        fg_mask = fg_dist <= 1.0
        # Warm skin face interior + dark crisp hair & glasses lines (high FG gradient!)
        fg_rgb = np.zeros((h, w, 3), dtype=np.float64)
        fg_rgb[:, :, 0] = 208.0
        fg_rgb[:, :, 1] = 158.0
        fg_rgb[:, :, 2] = 128.0
        # Dark hair crown & textured collar so FG has strong crisp edges and strong FG/BG contrast
        hair = fg_mask & ((yy < 135.0) | (yy > 245.0))
        hair_tex = 42.0 + 28.0 * np.sin(0.55 * xx + 0.25 * yy)
        for c, mul in ((0, 1.0), (1, 0.75), (2, 0.55)):
            fg_rgb[:, :, c] = np.where(hair, hair_tex * mul, fg_rgb[:, :, c])
        # Crisp glasses frame inside skin area (strong FG detail!)
        glasses = fg_mask & (np.abs(yy - 175.0) < 3.0) & (np.abs(xx - 180.0) < 48.0)
        fg_rgb[glasses] = [28.0, 26.0, 26.0]

        alpha = fg_mask.astype(np.float64)[:, :, None]
        sharp_u8 = np.clip(np.rint(alpha * fg_rgb + (1.0 - alpha) * bg_sharp), 0, 255).astype(np.uint8)
        # Clean optical portrait: BG blurred independently BEFORE crisp FG composite (zero bleed!)
        clean_u8 = np.clip(np.rint(alpha * fg_rgb + (1.0 - alpha) * bg_blur), 0, 255).astype(np.uint8)

        # Broken halo-bleed portrait: blur the COMPOSITED image (bleeds FG color 12px into BG!)
        # then paste back an eroded FG mask (also eats 5px into FG hairline!)
        full_blur = np.stack([_gauss_blur_2d(sharp_u8[:, :, c].astype(np.float64), 8.0) for c in range(3)], axis=-1)
        eroded = iq._morph_erode(fg_mask, 5).astype(np.float64)[:, :, None]
        halo_u8 = np.clip(np.rint(eroded * fg_rgb + (1.0 - eroded) * full_blur), 0, 255).astype(np.uint8)

        # Weak-bokeh + overblurred FG + green-cast skin portrait
        weak_bg = np.stack([_gauss_blur_2d(bg_sharp[:, :, c], 1.1) for c in range(3)], axis=-1)
        fg_soft = np.stack([_gauss_blur_2d(fg_rgb[:, :, c], 3.5) for c in range(3)], axis=-1)
        # Shift skin strongly greenish/cyan (bad skin cast)
        fg_soft[:, :, 0] *= 0.80
        fg_soft[:, :, 1] = np.clip(fg_soft[:, :, 1] * 1.15, 0, 255)
        fg_soft[:, :, 2] = np.clip(fg_soft[:, :, 2] * 1.12, 0, 255)
        weak_u8 = np.clip(np.rint(alpha * fg_soft + (1.0 - alpha) * weak_bg), 0, 255).astype(np.uint8)

        p_sharp = tdp / "sharp_1x.png"
        p_clean = tdp / "portrait_clean.png"
        p_halo = tdp / "portrait_halo.png"
        p_weak = tdp / "portrait_weak_cast.png"
        p_mask = tdp / "fg_mask.png"
        Image.fromarray(sharp_u8).save(p_sharp)
        Image.fromarray(clean_u8).save(p_clean)
        Image.fromarray(halo_u8).save(p_halo)
        Image.fromarray(weak_u8).save(p_weak)
        Image.fromarray((fg_mask.astype(np.uint8) * 255)).save(p_mask)
        return p_sharp, p_clean, p_halo, p_weak, p_mask

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_19_portrait_clean_bokeh_vs_halo_bleed_and_overblur(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_port_") as td:
            tdp = pathlib.Path(td)
            p_sharp, p_clean, p_halo, p_weak, p_mask = self._make_portrait_fixtures(tdp)

            # 1) Clean portrait with paired sharp + mask -> MUST PASS!
            rep_ok = iq.evaluate_portrait(p_clean, sharp_path=p_sharp, mask_path=p_mask)
            self.assertTrue(rep_ok["overall_pass"], rep_ok)
            self.assertGreaterEqual(rep_ok["bokeh_separation_ratio"], 2.2)
            self.assertGreaterEqual(rep_ok["fg_retention_ratio"], 0.90)
            self.assertLessEqual(rep_ok["edge_halo_width_px"], 2.0)
            self.assertGreaterEqual(rep_ok["portrait_score_10"], 8.5)

            # 2) Halo-bleed portrait -> MUST catch MATTE_HALO_BLEED!
            rep_halo = iq.evaluate_portrait(p_halo, sharp_path=p_sharp, mask_path=p_mask)
            self.assertFalse(rep_halo["overall_pass"], rep_halo)
            self.assertIn("MATTE_HALO_BLEED", " ".join(rep_halo["failures"]))
            self.assertGreater(rep_halo["edge_halo_width_px"], 6.0)

            # 3) Weak bokeh + over-blurred FG + green skin cast -> MUST catch all 3!
            rep_weak = iq.evaluate_portrait(p_weak, sharp_path=p_sharp, mask_path=p_mask)
            self.assertFalse(rep_weak["overall_pass"], rep_weak)
            f_weak = " ".join(rep_weak["failures"])
            self.assertIn("WEAK_BOKEH_SEPARATION", f_weak)
            self.assertIn("FG_SUBJECT_OVERBLURRED", f_weak)
            self.assertIn("SKIN_TONE", f_weak)

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_20_portrait_cli_single_and_paired(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_port_cli_") as td:
            tdp = pathlib.Path(td)
            p_sharp, p_clean, p_halo, _, p_mask = self._make_portrait_fixtures(tdp)
            j_ok = tdp / "port_ok.json"
            m_ok = tdp / "port_ok.md"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--portrait", str(p_clean),
                    "--portrait-sharp", str(p_sharp),
                    "--portrait-mask", str(p_mask),
                    "--json-out", str(j_ok),
                    "--md-out", str(m_ok),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertIn("Portrait Bokeh & Edge-Matting Audit", m_ok.read_text(encoding="utf-8"))

            # Halo bleed must exit 2 under --fail-on-regression
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--portrait", str(p_halo),
                    "--portrait-sharp", str(p_sharp),
                    "--portrait-mask", str(p_mask),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)

            # Single-frame automatic segmentation (no mask, no sharp) must run cleanly
            r_single = subprocess.run(
                [sys.executable, str(THIS_DIR / "eval_iq.py"), "--portrait", str(p_clean)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_single.returncode, 0, r_single.stdout + r_single.stderr)

    def test_21_trend_ledger_multiwave_and_wave_verdicts(self) -> None:
        def _mk_eval(lbl: str, dev: float, mtf: float, par: float):
            return {
                "name": "night_1x",
                "reference": "AndroidStock",
                "samples": [
                    {"label": "AndroidStock", "parity_score_10": 10.0},
                    {
                        "label": lbl, "delta_ev_lin_mean": dev, "delta_ev_lin_p50": dev,
                        "shadow_delta_cb": -1.5, "shadow_delta_cr": -0.8, "shadow_cast_norm": 1.7,
                        "mtf50_center": mtf, "mtf50_corner": 0.34,
                        "noise_sigma_y": 1.1, "noise_sigma_y_dark": 1.4,
                        "hl_clip_any_ch_pct": 1.8, "shadow_crush_pct": 0.9,
                        "double_edge_ratio": 0.04, "parity_score_10": par,
                    },
                ],
            }

        w_verdict = {
            "wave_name": "v58-wave5",
            "eval_1x": _mk_eval("v58-wave5", -0.08, 0.425, 9.35),
            "multicam": {"multicam_score_10": 9.20},
            "video": {"video_score_10": 9.60},
        }
        entries = [
            ("v57", _mk_eval("v57", -0.47, 0.357, 8.76)),
            ("v58-wave1", _mk_eval("v58-wave1", +0.55, 0.321, 8.51)),
            ("v58-wave3", _mk_eval("v58-wave3", -1.40, 0.404, 7.68)),
            ("v58-wave5", w_verdict),
        ]
        ledger = iq.build_trend_ledger(entries)
        self.assertEqual(ledger["total_rows"], 4)
        self.assertEqual(ledger["best_wave"], "v58-wave5")
        self.assertEqual(ledger["best_parity_10"], 9.35)
        self.assertAlmostEqual(ledger["net_parity_progress_by_scene"]["night_1x"], 0.59, places=2)
        statuses = [r["trend_status"] for r in ledger["rows"]]
        self.assertEqual(statuses, ["BASELINE", "REGRESSED", "REGRESSED", "IMPROVED"])
        self.assertEqual(ledger["rows"][3]["multicam_score_10"], 9.20)
        self.assertEqual(ledger["rows"][3]["video_score_10"], 9.60)
        csv_txt = iq.format_trend_csv(ledger)
        self.assertNotIn("\r\n", csv_txt)
        self.assertEqual(len(csv_txt.strip().splitlines()), 5)

    def test_22_trend_cli_and_trend_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_trend_cli_") as td:
            tdp = pathlib.Path(td)
            wdir = tdp / "waves"
            for idx, (wn, dev, par) in enumerate([("01_v57", -0.47, 8.76), ("02_v58w3", -1.40, 7.68), ("03_v58w5", -0.10, 9.30)]):
                d = wdir / wn
                d.mkdir(parents=True)
                payload = {
                    "wave_name": wn,
                    "eval_1x": {
                        "name": "night_1x",
                        "reference": "Stock",
                        "samples": [
                            {"label": "Stock", "parity_score_10": 10.0},
                            {"label": wn, "delta_ev_lin_mean": dev, "mtf50_center": 0.40, "parity_score_10": par},
                        ],
                    },
                }
                (d / "wave_verdict.json").write_text(json.dumps(payload), encoding="utf-8")

            c_out = tdp / "trend.csv"
            m_out = tdp / "trend.md"
            j_out = tdp / "trend.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--trend-dir", str(wdir),
                    "--scene", "night_1x",
                    "--csv-out", str(c_out),
                    "--md-out", str(m_out),
                    "--json-out", str(j_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(len(c_out.read_text(encoding="utf-8").strip().splitlines()), 4)
            self.assertIn("Cumulative parity progress", m_out.read_text(encoding="utf-8"))
            lj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(lj["best_wave"], "03_v58w5")

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_23_raw_mipi10_pack_unpack_and_stock_noise_regression(self) -> None:
        # 1) Bit-exact MIPI RAW10 pack <-> unpack roundtrip across full 0..1023 range
        rng = np.random.default_rng(77)
        orig = rng.integers(0, 1024, size=(64, 96), dtype=np.uint16)
        packed = iq.pack_mipi_raw10(orig)
        self.assertEqual(len(packed), 64 * 96 * 5 // 4)
        unpacked = iq.unpack_mipi_raw10(packed, 96, 64)
        self.assertTrue(np.array_equal(orig, unpacked))

        # 2) Calibrated smooth multi-luminance ramp for ov16a1q_udc (GBRG, BL=64, ISO=1550)
        h = w = 512
        yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
        sig = 20.0 + 680.0 * (xx / float(w - 1))  # spans 20..700 DN above BL across 10 intensity bins
        k_exp, s2_exp = iq.stock_expected_noise("ov16a1q_udc", 1550.0)
        noise = rng.normal(0.0, np.sqrt(np.maximum(k_exp * sig + s2_exp, 1e-4))).astype(np.float32)
        # Keep top-left corner dark near BL so 0.5th percentile tracks BL=64 accurately
        sig_with_dark = sig.copy()
        sig_with_dark[:64, :64] = 0.0
        bayer_ok = np.clip(np.rint(64.0 + sig_with_dark + noise), 0, 1023).astype(np.float32)

        rep_ok = iq.analyze_bayer_raw(bayer_ok, sensor="ov16a1q_udc", iso=1550.0)
        self.assertTrue(rep_ok["overall_pass"], rep_ok)
        self.assertLess(rep_ok["bl_channel_spread_dn"], 3.0)
        self.assertEqual(rep_ok["hot_pixel_count"], 0)
        self.assertEqual(rep_ok["dead_pixel_count"], 0)
        self.assertGreater(rep_ok["noise_r2"], 0.85)
        self.assertGreater(rep_ok["noise_k_ratio"], 0.70)
        self.assertLess(rep_ok["noise_k_ratio"], 1.35)

        # 3) Inject BL underflow (BL=16), 4.5x excessive noise gain, and 14% Gr/Gb imbalance -> MUST FAIL!
        noise_bad = rng.normal(0.0, np.sqrt(np.maximum(4.5 * k_exp * sig + s2_exp, 1e-4))).astype(np.float32)
        bayer_bad = np.clip(np.rint(16.0 + sig_with_dark + noise_bad), 0, 1023).astype(np.float32)
        # Boost Gr (1,1 in GBRG) by +15% relative to Gb (0,0)
        bayer_bad[1::2, 1::2] = np.clip(16.0 + (bayer_bad[1::2, 1::2] - 16.0) * 1.15, 0, 1023)
        rep_bad = iq.analyze_bayer_raw(bayer_bad, sensor="ov16a1q_udc", iso=1550.0)
        self.assertFalse(rep_bad["overall_pass"])
        flags = " ".join(rep_bad["failures"])
        for tag in ("BLACK_LEVEL_UNDERFLOW", "GR_GB_IMBALANCE", "NOISE_GAIN_MISMATCH"):
            self.assertIn(tag, flags, f"Missing {tag} in {flags}")

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_24_raw_hot_dead_clusters_and_lsc_asymmetry(self) -> None:
        h = w = 512
        yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
        r2 = ((yy - h * 0.5) / (h * 0.5)) ** 2 + ((xx - w * 0.5) / (w * 0.5)) ** 2
        # Clean symmetric flat-field with natural radial vignetting (~0.68 in all 4 corners)
        rng = np.random.default_rng(11)
        flat_ok = np.clip(np.rint(64.0 + 420.0 * (1.0 - 0.22 * r2) + rng.normal(0.0, 2.0, (h, w))), 0, 1023).astype(np.float32)
        rep_ok = iq.analyze_bayer_raw(flat_ok, sensor="ov50e40_1x", flat_field=True)
        self.assertTrue(rep_ok["overall_pass"], rep_ok)
        self.assertLess(rep_ok["lsc_corner_asym_pct"], 5.0)
        self.assertEqual(rep_ok["defect_cluster_count"], 0)

        # Inject decentered/asymmetric vignetting + >400ppm hot + >400ppm dead + 2x2 clusters!
        tilt = np.clip(1.0 + 0.38 * ((xx - w * 0.5) / (w * 0.5)), 0.4, 1.4)
        flat_bad = np.clip(np.rint(64.0 + 400.0 * (1.0 - 0.18 * r2) * tilt + rng.normal(0.0, 2.0, (h, w))), 0, 1023).astype(np.float32)
        # Inject 160 isolated hot pixels + 160 dead pixels + 20 2x2 same-plane hot clusters
        for k in range(160):
            ry = 12 + (k * 17) % (h - 24)
            rx = 12 + (k * 31) % (w - 24)
            flat_bad[ry & ~1, rx & ~1] = 1023.0
            flat_bad[(ry & ~1) + 1, (rx & ~1) + 1] = 0.0
        for c in range(20):
            cy = 24 + (c * 22) % (h - 48)
            cx = 24 + (c * 44) % (w - 48)
            cy &= ~1; cx &= ~1
            # 2x2 cluster in same-color R plane (stride 2 in Bayer -> 4x4 span)
            flat_bad[cy, cx] = 1023.0
            flat_bad[cy, cx + 2] = 1023.0
            flat_bad[cy + 2, cx] = 1023.0
            flat_bad[cy + 2, cx + 2] = 1023.0
        rep_bad = iq.analyze_bayer_raw(flat_bad, sensor="ov50e40_1x", flat_field=True)
        self.assertFalse(rep_bad["overall_pass"])
        flags = " ".join(rep_bad["failures"])
        for tag in ("EXCESS_HOT_PIXELS", "EXCESS_DEAD_PIXELS", "DEFECT_CLUSTERS", "LSC_CORNER_ASYM"):
            self.assertIn(tag, flags, f"Missing {tag} in {flags}")

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_25_raw_audit_cli_mipi10_u16_and_real_nx789j_raw10(self) -> None:
        h = w = 256
        yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
        rng = np.random.default_rng(99)
        sig = 30.0 + 500.0 * (xx / float(w - 1))
        sig[:32, :32] = 0.0
        k_exp, s2_exp = iq.stock_expected_noise("ov50e40_1x", 800.0)
        raw_u16 = np.clip(np.rint(64.0 + sig + rng.normal(0.0, np.sqrt(k_exp * sig + s2_exp))), 0, 1023).astype(np.uint16)

        with tempfile.TemporaryDirectory(prefix="test_raw_cli_") as td:
            tdp = pathlib.Path(td)
            p_mipi = tdp / "sample_mipi10.bin"
            p_u16 = tdp / "sample_u16.raw"
            p_mipi.write_bytes(iq.pack_mipi_raw10(raw_u16))
            p_u16.write_bytes(raw_u16.astype("<u2").tobytes())

            j1 = tdp / "r1.json"
            m1 = tdp / "r1.md"
            r1 = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--raw-audit", str(p_mipi),
                    "--sensor", "ov50e40_1x",
                    "--raw-width", str(w), "--raw-height", str(h),
                    "--raw-iso", "800",
                    "--json-out", str(j1), "--md-out", str(m1),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
            self.assertEqual(json.loads(j1.read_text(encoding="utf-8"))["raw_fmt"], "mipi10")
            self.assertIn("Bayer RAW Calibration Audit", m1.read_text(encoding="utf-8"))

            r2 = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--raw-audit", str(p_u16),
                    "--sensor", "ov50e40_1x",
                    "--raw-width", str(w), "--raw-height", str(h),
                    "--raw-iso", "800",
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)

    def test_26_triage_log_parser_and_still_defect_correlation(self) -> None:
        raw_log = "\n".join([
            "cam3ad: M3 DeghostHDR ISO=3200 raw_adrc=1.05 et=42.5ms SPG4 T6 ok",
            "cam3ad: Tintless232 mismatch on isz_2x, CCM identity fallback",
            "dcam: dw9784 at=0 pd_conf=0 ois i2c nack",
            "dcam: live_err=2 pd_err=0 zoom_isz_blk=11 hdr_drops=3",
            "cameracaptured: fsbp_Autofocus -12780 unexpected pixel format PF_BGRA err",
            "CrashReporter: EXC_BAD_ACCESS SIGSEGV in cam3ad",
        ])
        tel = iq.parse_nx789j_cam_log(raw_log)
        self.assertTrue(tel["has_log"])
        self.assertEqual(tel["iso_max"], 3200)
        self.assertAlmostEqual(tel["adrc_min"], 1.05, places=2)
        self.assertAlmostEqual(tel["et_ms_max"], 42.5, places=1)
        self.assertEqual(tel["af_dacs"], [0])
        self.assertEqual(tel["spg4_tiers"], [6])
        self.assertGreater(tel["m3_active"], 0)
        self.assertGreater(tel["ccm_warn"], 0)
        self.assertGreater(tel["ois_i2c_err"], 0)
        self.assertGreater(tel["fsbp_af_err"], 0)
        self.assertGreater(tel["dcam_hw_err"], 0)
        self.assertGreater(tel["crash_markers"], 0)
        self.assertEqual(tel["zoom_isz_blk_max"], 11)

        still_rep = {
            "name": "night_1x",
            "reference": "AndroidStock",
            "samples": [
                {"label": "AndroidStock", "mtf50_center": 0.44},
                {
                    "label": "v58_wave3",
                    "delta_ev_lin_mean": -0.92,
                    "shadow_crush_pct": 4.2,
                    "hl_clip_any_ch_pct": 0.4,
                    "p5": 3.0,
                    "shadow_delta_cb": 5.8,
                    "shadow_delta_cr": -1.4,
                    "mtf50_center": 0.21,
                    "double_edge_ratio": 0.16,
                    "noise_sigma_y": 2.6,
                    "noise_sigma_y_dark": 3.8,
                },
                {
                    "label": "null_dev_overexp",
                    "delta_ev_lin_mean": None,
                    "shadow_crush_pct": 3.1,
                    "hl_clip_any_ch_pct": 4.8,
                    "p5": 22.0,
                },
            ],
        }
        tr = iq.correlate_triage_suspects([still_rep], log_text=raw_log)
        self.assertFalse(tr["overall_pass"])
        # Rank #1 MUST be P0_CRITICAL HW_OR_DAEMON_FAULT
        self.assertEqual(tr["suspects"][0]["severity"], "P0_CRITICAL")
        self.assertEqual(tr["suspects"][0]["defect_code"], "HW_OR_DAEMON_FAULT")
        by_code = {s["defect_code"]: s for s in tr["suspects"]}
        for code in (
            "UNDEREXPOSURE_ADRC_HDR",
            "OVEREXPOSURE_OR_LIFTED_BLACK",
            "SHADOW_CHROMA_CAST",
            "AF_MISFOCUS_OR_OIS_FAULT",
            "MULTIFRAME_GHOSTING",
            "EXCESS_LUMA_NOISE",
        ):
            self.assertIn(code, by_code, f"Missing {code} in {list(by_code)}")
        self.assertAlmostEqual(by_code["UNDEREXPOSURE_ADRC_HDR"]["confidence"], 0.94, places=2)
        self.assertAlmostEqual(by_code["SHADOW_CHROMA_CAST"]["confidence"], 0.91, places=2)

        # Separate check: normal AF + SW fallback log -> maps low MTF50 to M4_FALLBACK_SOFT_ISP
        fb_rep = {
            "reference": "Stock",
            "samples": [
                {"label": "Stock", "mtf50_center": 0.42},
                {"label": "cand", "delta_ev_lin_mean": -0.05, "mtf50_center": 0.24},
            ],
        }
        tr_fb = iq.correlate_triage_suspects([fb_rep], log_text="cam3ad: dac=520 pd_conf=420 M4 fail -> single-frame fallback sw_isp")
        codes_fb = [s["defect_code"] for s in tr_fb["suspects"]]
        self.assertIn("M4_FALLBACK_SOFT_ISP", codes_fb)
        self.assertNotIn("AF_MISFOCUS_OR_OIS_FAULT", codes_fb)

    def test_27_triage_video_multicam_portrait_raw_and_clean(self) -> None:
        vid_rep = {
            "mode": "video",
            "dt_p99_ms": 96.0,
            "zoom_stall_pct": 38.0,
            "flicker_ev_p95": 0.14,
            "af_hunting_cycles": 4,
            "failures": ["FROZEN_STUTTER(10f/30%)", "ZOOM_STEPPED_STALL(38%)", "AE_FLICKER(p95=0.14)", "AF_HUNTING(cycles=4)"],
        }
        mc_rep = {
            "mode": "multicam",
            "transitions": [
                {
                    "pair": "1x->2x",
                    "fov_delta_ev_lin_mean": -0.62,
                    "fov_delta_cb": 5.5,
                    "fov_delta_cr": -2.0,
                    "delta_mired": 48.0,
                    "sharpness_step_ratio": 0.85,
                    "sharpness_step_grade": "DIGITAL_FALLBACK",
                    "failures": ["X_DEV(-0.62)", "X_AWB_CHROMA(5.9)", "SHARPNESS_STEP_FLAT(0.85x)"],
                }
            ],
            "udc_health": {
                "p5": 28.0,
                "veil_ratio": 0.22,
                "purple_hi_excess": 0.09,
                "purple_hi_pct": 1.8,
                "failures": ["UDC_HAZE_VEIL(p5=28)", "UDC_PURPLE_FRINGE(+0.09)"],
            },
        }
        pr_rep = {
            "mode": "portrait",
            "bokeh_separation_ratio": 1.15,
            "edge_halo_width_px": 11.0,
            "failures": ["WEAK_BOKEH_SEPARATION(1.15<1.60)", "MATTE_HALO_BLEED(w=11.0px)"],
        }
        rw_rep = {
            "mode": "raw_audit",
            "sensor": "ov16a1q_udc",
            "bl_per_channel": {"Gb": 16.0, "B": 16.0, "R": 16.0, "Gr": 16.0},
            "noise_k_ratio": 4.2,
            "failures": ["BLACK_LEVEL_UNDERFLOW(16.0)", "NOISE_GAIN_MISMATCH(4.20x)"],
        }
        mag_log = "fsbp_Autofocus -12780 unexpected pixel format\nzoom_isz_blk=9 av_resync=2 hdr_drops=1\n"
        tr = iq.correlate_triage_suspects([vid_rep, mc_rep, pr_rep, rw_rep], log_text=mag_log)
        self.assertFalse(tr["overall_pass"])
        by_code = {s["defect_code"]: s for s in tr["suspects"]}
        for code in (
            "VIDEO_STUTTER_OR_STEPPED_ZOOM",
            "VIDEO_AE_AWB_AF_INSTABILITY",
            "MULTICAM_AE_AWB_DISCONTINUITY",
            "ISZ_2X_DIGITAL_FALLBACK",
            "UDC_OLED_HAZE_VEIL",
            "UDC_BACKLIGHT_PURPLE_FRINGE",
            "PORTRAIT_MATTING_OR_SKIN_DEFECT",
            "RAW_SENSOR_CALIBRATION_FAULT",
        ):
            self.assertIn(code, by_code, f"Missing {code} in {list(by_code)}")
        self.assertAlmostEqual(by_code["VIDEO_STUTTER_OR_STEPPED_ZOOM"]["confidence"], 0.96, places=2)

        # Clean report + clean log MUST pass with 0 suspects
        clean_rep = {
            "reference": "Stock",
            "samples": [
                {"label": "Stock", "mtf50_center": 0.44},
                {
                    "label": "good",
                    "delta_ev_lin_mean": -0.04,
                    "shadow_crush_pct": 0.2,
                    "hl_clip_any_ch_pct": 0.5,
                    "p5": 5.0,
                    "shadow_delta_cb": 0.6,
                    "shadow_delta_cr": -0.4,
                    "mtf50_center": 0.43,
                    "double_edge_ratio": 0.02,
                    "noise_sigma_y": 1.1,
                    "noise_sigma_y_dark": 1.4,
                },
            ],
        }
        tr_clean = iq.correlate_triage_suspects([clean_rep], log_text="cam3ad: M4 SPG4 rc=0 ISO=400 ADRC=1.40 live_err=0")
        self.assertTrue(tr_clean["overall_pass"])
        self.assertEqual(tr_clean["suspect_count"], 0)
        self.assertIn("CLEAN (0 P0/P1 suspects)", iq.format_triage_markdown(tr_clean))

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_28_triage_cli_and_wave_pipeline_triage_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_triage_cli_") as td:
            tdp = pathlib.Path(td)
            p_bad = tdp / "bad_eval.json"
            p_raw = tdp / "bad_raw.json"
            p_log = tdp / "cam.log"
            p_clean = tdp / "clean_eval.json"
            p_bad.write_text(json.dumps({
                "reference": "Stock",
                "samples": [
                    {"label": "Stock", "mtf50_center": 0.42},
                    {"label": "cand", "delta_ev_lin_mean": -0.85, "shadow_delta_cb": 4.9, "mtf50_center": 0.40},
                ],
            }), encoding="utf-8")
            p_raw.write_text(json.dumps({
                "mode": "raw_audit",
                "sensor": "ov50e40_1x",
                "bl_per_channel": {"R": 20.0},
                "noise_k_ratio": 1.0,
                "failures": ["BLACK_LEVEL_UNDERFLOW(20.0)"],
            }), encoding="utf-8")
            p_log.write_text("cam3ad: M3 DeghostHDR ISO=2400 raw_adrc=1.08\n", encoding="utf-8")
            p_clean.write_text(json.dumps({
                "reference": "Stock",
                "samples": [
                    {"label": "Stock", "mtf50_center": 0.42},
                    {"label": "cand", "delta_ev_lin_mean": 0.02, "shadow_delta_cb": 0.4, "mtf50_center": 0.42},
                ],
            }), encoding="utf-8")

            j_out = tdp / "triage.json"
            m_out = tdp / "triage.md"
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--triage", str(p_bad),
                    "--triage-extra", str(p_raw),
                    "--triage-log", str(p_log),
                    "--json-out", str(j_out),
                    "--md-out", str(m_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)
            tj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertFalse(tj["overall_pass"])
            codes = {s["defect_code"] for s in tj["suspects"]}
            self.assertTrue({"UNDEREXPOSURE_ADRC_HDR", "SHADOW_CHROMA_CAST", "RAW_SENSOR_CALIBRATION_FAULT"}.issubset(codes))
            self.assertIn("Automated Camera Root-Cause Triage", m_out.read_text(encoding="utf-8"))

            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--triage", str(p_clean),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)

            # Verify wave_pipeline auto-writes triage.json on degraded wave
            import wave_pipeline as wp
            base = _make_slanted_edge_scene(384, 384)
            dark = np.clip(base.astype(np.float32) * 0.42, 0, 255).astype(np.uint8)
            wdir = tdp / "w_bad"
            wdir.mkdir()
            ref_p = tdp / "stock_1x.png"
            Image.fromarray(base).save(ref_p)
            Image.fromarray(dark).save(wdir / "IMG_1x.png")
            bad_log = tdp / "bad_cam.log"
            bad_log.write_text("cam3ad: M3 DeghostHDR ISO=3200 raw_adrc=1.05\ndcam: live_err=2\n", encoding="utf-8")
            out_w = tdp / "out_bad"
            v = wp.run_wave_pipeline(
                wave_dir=wdir, wave_name="v58-triage-test", out_dir=out_w,
                ref_1x=ref_p, log_file=bad_log, make_blind=False,
            )
            self.assertTrue((out_w / "triage.json").exists())
            self.assertFalse(v["triage"]["overall_pass"])
            self.assertEqual(v["triage"]["suspects"][0]["defect_code"], "HW_OR_DAEMON_FAULT")
            self.assertIn("Automated Camera Root-Cause Triage", (out_w / "wave_verdict.md").read_text(encoding="utf-8"))

    def test_29_verify_cam_live_offline_fixtures_and_readonly_guard(self) -> None:
        import verify_cam_live as vcl

        # 1) Readonly guard MUST accept all built-in COM7 commands and REJECT any mutation command
        for cmd in (
            vcl.READONLY_PING_CMD,
            vcl.READONLY_STATS_CMD,
            vcl.READONLY_PS_CMD,
            vcl.READONLY_CRASH_CMD,
            vcl.READONLY_LOG_CMD,
        ):
            vcl.assert_readonly_command(cmd)
        for bad_cmd in (
            "sysctl -w hw.nx789j_cam_stats=1",
            "killall cameracaptured",
            "launchctl kickstart -k system/com.redwood.cam3ad",
            "rwtouch tap 500 1000",
            "reboot",
            "echo 1 > /tmp/x",
            "cam3ad --selftest",
        ):
            with self.assertRaises(RuntimeError, msg=f"Should reject {bad_cmd!r}"):
                vcl.assert_readonly_command(bad_cmd)

        # 2) CLI --offline-fixture all MUST exit 0 and catch all 6 negative tamper guards
        r_all = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_all.returncode, 0, r_all.stdout + r_all.stderr)
        obj = json.loads(r_all.stdout)
        self.assertEqual(obj["schema"], "nx789j.cam.verify.v1")
        self.assertTrue(obj["readonly"])
        self.assertEqual(obj["verdict"], "PASS")
        self.assertEqual(obj["checks_failed"], 0)
        self.assertGreaterEqual(obj["checks_passed"], 60)
        self.assertEqual(set(obj["negative_guards"].values()), {"CAUGHT"})

        # 3) CLI --offline-fixture fault-af-12780 MUST exit 1 and flag fsbp_Autofocus -12780
        r_af = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "fault-af-12780"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_af.returncode, 1, r_af.stdout + r_af.stderr)
        af_obj = json.loads(r_af.stdout)
        self.assertEqual(af_obj["verdict"], "FAIL")
        self.assertTrue(any("log_zero_fsbp_autofocus_12780" in f for f in af_obj["failures"]))

    def test_30_verify_cam_live_stdin_bundle_and_tamper_edges(self) -> None:
        import verify_cam_live as vcl

        ping, stats, ps, crashes, log, _ = vcl._make_fixture("multicam-done")
        # Mixed headerless stdin stream
        stream = ping + stats + ps + log
        with tempfile.TemporaryDirectory(prefix="test_vcl_stdin_") as td:
            j_out = pathlib.Path(td) / "cam_live_verify.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_live.py"),
                    "--stdin", "--expect-profile", "multicam-done",
                    "--json-out", str(j_out),
                ],
                input=stream, capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            out = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(out["verdict"], "PASS")
            self.assertEqual(out["parsed"]["stats"]["s2"], 270)

        # Edge tampers: zombie cameracaptured, SMMU fault s3a_sf=0x1, state=aborted, sensor sum overflow
        ps_zombie = ps.replace("??  Ss", "??  Z", 1)
        self.assertEqual(vcl.verify_camera_live(ping, stats, ps_zombie, "", log)["verdict"], "FAIL")
        self.assertEqual(vcl.verify_camera_live(ping, stats.replace("s3a_sf=0x0", "s3a_sf=0x1"), ps, "", log)["verdict"], "FAIL")
        self.assertEqual(vcl.verify_camera_live(ping, stats.replace("state=done", "state=aborted"), ps, "", log)["verdict"], "FAIL")
        self.assertEqual(vcl.verify_camera_live(ping, stats.replace("live_frames=1020", "live_frames=100"), ps, "", log)["verdict"], "FAIL")

    def test_31_dashboard_bundle_svg_html_and_xss_escape(self) -> None:
        import verify_cam_live as vcl

        w1 = {
            "wave_name": "v58-w1",
            "overall_pass": True,
            "eval_1x": {
                "name": "night_1x", "reference": "Stock",
                "samples": [
                    {"label": "Stock", "parity_score_10": 10.0},
                    {"label": "w1", "delta_ev_lin_mean": -0.30, "shadow_cast_norm": 2.1, "mtf50_center": 0.37, "noise_sigma_y": 1.2, "parity_score_10": 8.60},
                ],
            },
        }
        w2 = {
            "wave_name": "v58-w2<script>alert(1)</script>",
            "overall_pass": True,
            "eval_1x": {
                "name": "night_1x", "reference": "Stock",
                "samples": [
                    {"label": "Stock", "parity_score_10": 10.0},
                    {
                        "label": "w2", "delta_ev_lin_mean": -0.08, "shadow_cast_norm": 1.1,
                        "mtf50_center": 0.43, "noise_sigma_y": 1.0, "parity_score_10": 9.35,
                        "subscores": {"exposure": 9.6, "dynamic_range": 9.4, "color_wb": 9.2, "sharpness": 9.0, "noise": 9.8, "ghosting": 9.9},
                    },
                ],
            },
            "multicam": {"mode": "multicam", "multicam_score_10": 9.25, "overall_pass": True, "transitions": []},
            "video": {"mode": "video", "video_score_10": 9.70, "frames_analyzed": 120, "effective_fps": 60.0, "target_fps": 60.0, "dt_p95_ms": 17.0, "dt_p99_ms": 17.4, "dropped_frames": 0, "frozen_dup_frames": 0, "flicker_ev_p95": 0.01, "af_hunting_cycles": 0, "zoom_step_smoothness_10": 9.8, "overall_pass": True, "failures": []},
        }
        lv = vcl.run_offline_suite("post-capture")
        bundle = iq.build_dashboard_bundle([("w1", w1), ("w2", w2), ("lv", lv)])
        self.assertTrue(bundle["overall_pass"])
        html_doc = iq.render_dashboard_html(bundle, title="Morning <Test> Dashboard")
        self.assertTrue(html_doc.startswith("<!DOCTYPE html>"))
        self.assertNotIn("\r", html_doc)
        self.assertIn("<svg ", html_doc)
        self.assertIn("<polyline ", html_doc)
        self.assertIn("Target 9.0/10", html_doc)
        self.assertIn("nx789j.cam.verify.v1", html_doc)
        self.assertIn("Exposure Parity", html_doc)
        # Strict XSS escape & zero external CDN requests
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)
        self.assertNotIn("http://", html_doc)
        self.assertNotIn("https://", html_doc)

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_32_dashboard_cli_dir_and_wave_pipeline_auto_dashboard(self) -> None:
        import verify_cam_live as vcl
        import wave_pipeline as wp

        with tempfile.TemporaryDirectory(prefix="test_dash_cli_") as td:
            tdp = pathlib.Path(td)
            base = _make_slanted_edge_scene(384, 384)
            wdir = tdp / "cap"
            wdir.mkdir()
            ref_p = tdp / "stock_1x.png"
            Image.fromarray(base).save(ref_p)
            Image.fromarray(base).save(wdir / "IMG_1x.png")

            lv_ok_p = tdp / "cam_live_verify.json"
            lv_ok_p.write_text(json.dumps(vcl.run_offline_suite("post-capture")), encoding="utf-8")
            out_ok = tdp / "waves" / "01_v58_ok"
            v_ok = wp.run_wave_pipeline(
                wave_dir=wdir, wave_name="v58-ok", out_dir=out_ok,
                ref_1x=ref_p, make_blind=False, live_verify_json=lv_ok_p,
            )
            self.assertTrue(v_ok["overall_pass"], v_ok["gate_failures"])
            self.assertTrue((out_ok / "dashboard.html").exists())
            self.assertIn("PASS — READY TO PROMOTE", (out_ok / "dashboard.html").read_text(encoding="utf-8"))

            # CLI --dashboard over waves dir with clean verdict -> exit 0
            out_html = tdp / "morning.html"
            out_json = tdp / "morning.json"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--dashboard", str(tdp / "waves"),
                    "--dashboard-extra", str(lv_ok_p),
                    "--dashboard-out", str(out_html),
                    "--json-out", str(out_json),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertTrue(out_html.exists())
            self.assertIn("DASHBOARD_WRITTEN:", r_ok.stdout)

            # Failing live verify MUST fail wave_pipeline gate & exit 2 in --dashboard --fail-on-regression
            lv_bad_p = tdp / "cam_live_bad.json"
            lv_bad_p.write_text(json.dumps(vcl.run_offline_suite("fault-af-12780")), encoding="utf-8")
            out_bad = tdp / "waves" / "02_v58_bad"
            v_bad = wp.run_wave_pipeline(
                wave_dir=wdir, wave_name="v58-bad", out_dir=out_bad,
                ref_1x=ref_p, make_blind=False, live_verify_json=lv_bad_p,
            )
            self.assertFalse(v_bad["overall_pass"])
            self.assertTrue(any("LIVE_CAM_VERIFY_FAIL" in g for g in v_bad["gate_failures"]))
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--dashboard", str(out_bad / "wave_verdict.json"),
                    "--dashboard-extra", str(lv_bad_p),
                    "--dashboard-out", str(tdp / "bad_morning.html"),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)

    def test_33_verify_cam_live_series_offline_and_mock_com7_transport(self) -> None:
        import verify_cam_live as vcl

        # 1) CLI --offline-fixture series-all MUST pass 3 healthy + catch 5 negative tampers
        r = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "series-all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        obj = json.loads(r.stdout)
        self.assertEqual(obj["schema"], "nx789j.cam.series.v1")
        self.assertTrue(obj["readonly"])
        self.assertEqual(obj["verdict"], "PASS")
        self.assertEqual(obj["checks_failed"], 0)
        self.assertEqual(set(obj["negative_guards"].values()), {"CAUGHT"})

        # 2) Mock COM7 read-only series transport: advancing stream PASS vs frozen black-screen FAIL
        seq_ok = [
            vcl._make_series_snapshot(live_on=1, live_frames=50 + 25 * k, s0=50 + 25 * k, f3a=48 + 24 * k)
            for k in range(3)
        ]
        idx_box = {"call": 0}
        def _mock_transport(cmd: str) -> str:
            sample_i = idx_box["call"] // 5
            slot = idx_box["call"] % 5
            idx_box["call"] += 1
            key = ("ping", "stats", "ps", "crashes", "log")[slot]
            return seq_ok[sample_i][key]

        res_ok = vcl.run_com7_series("COM7", None, count=3, interval_ms=0, series_mode="streaming", timeout_s=5, transport_fn=_mock_transport)
        self.assertEqual(res_ok["verdict"], "PASS", res_ok)
        self.assertEqual(res_ok["live_frames_delta"], 50)

        # Frozen black-screen on mock transport MUST FAIL
        seq_stall = [vcl._make_series_snapshot(live_on=1, live_frames=180, s0=180, f3a=175) for _ in range(2)]
        idx_box["call"] = 0
        def _mock_stall(cmd: str) -> str:
            sample_i = idx_box["call"] // 5
            slot = idx_box["call"] % 5
            idx_box["call"] += 1
            return seq_stall[sample_i][("ping", "stats", "ps", "crashes", "log")[slot]]
        res_stall = vcl.run_com7_series("COM7", None, count=2, interval_ms=0, series_mode="streaming", timeout_s=5, transport_fn=_mock_stall)
        self.assertEqual(res_stall["verdict"], "FAIL")
        self.assertTrue(any("series_no_blackscreen_frame_stall" in f for f in res_stall["failures"]))

    def test_34_verify_cam_live_series_file_ndjson_and_delimited(self) -> None:
        import verify_cam_live as vcl

        with tempfile.TemporaryDirectory(prefix="test_vcl_series_") as td:
            tdp = pathlib.Path(td)
            # NDJSON healthy idle -> streaming -> idle lifecycle
            seq_life = [
                vcl._make_series_snapshot(live_on=0, live_frames=0, s0=0, f3a=0),
                vcl._make_series_snapshot(live_on=1, live_frames=40, s0=40, f3a=38),
                vcl._make_series_snapshot(live_on=0, live_frames=48, s0=48, f3a=45, dma_held=0, camcc=(0, 0)),
            ]
            p_nd = tdp / "life.ndjson"
            p_nd.write_text("\n".join(json.dumps(x) for x in seq_life) + "\n", encoding="utf-8")
            r_ok = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--series-file", str(p_nd), "--series-mode", "lifecycle"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertEqual(json.loads(r_ok.stdout)["verdict"], "PASS")

            # Delimited text with DMA leak on close -> MUST exit 1
            s0 = vcl._make_series_snapshot(live_on=1, live_frames=60, s0=60, f3a=58)
            s1 = vcl._make_series_snapshot(live_on=0, live_frames=65, s0=65, f3a=62, dma_held=3, camcc=(1, 0))
            p_txt = tdp / "leak.txt"
            p_txt.write_text(
                "--- SAMPLE 1 ---\n" + s0["ping"] + s0["stats"] + s0["ps"] + s0["log"]
                + "--- SAMPLE 2 ---\n" + s1["ping"] + s1["stats"] + s1["ps"] + s1["log"],
                encoding="utf-8",
            )
            r_bad = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--series-file", str(p_txt), "--series-mode", "lifecycle"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 1, r_bad.stdout + r_bad.stderr)
            self.assertTrue(any("series_close_zero_dma_clk_leak" in f for f in json.loads(r_bad.stdout)["failures"]))

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_35_exif_audit_icc_display_p3_and_heic_bmff_parser(self) -> None:
        # Build minimal valid ICC v4 mluc ("Display P3") & ICC v2 desc ("sRGB IEC61966-2.1")
        def _make_icc_mluc(name: str) -> bytes:
            hdr = bytearray(128)
            hdr[36:40] = b"acsp"
            utf16 = name.encode("utf-16-be")
            mluc = b"mluc\x00\x00\x00\x00" + (1).to_bytes(4, "big") + (12).to_bytes(4, "big") + b"enUS" + len(utf16).to_bytes(4, "big") + (28).to_bytes(4, "big") + utf16
            off = 128 + 4 + 12
            table = (1).to_bytes(4, "big") + b"desc" + off.to_bytes(4, "big") + len(mluc).to_bytes(4, "big")
            return bytes(hdr) + table + mluc

        def _make_icc_v2(name: str) -> bytes:
            hdr = bytearray(128)
            hdr[36:40] = b"acsp"
            asc = name.encode("ascii") + b"\x00"
            desc = b"desc\x00\x00\x00\x00" + len(asc).to_bytes(4, "big") + asc
            off = 128 + 4 + 12
            table = (1).to_bytes(4, "big") + b"desc" + off.to_bytes(4, "big") + len(desc).to_bytes(4, "big")
            return bytes(hdr) + table + desc

        p3_icc = _make_icc_mluc("Display P3")
        srgb_icc = _make_icc_v2("sRGB IEC61966-2.1")
        self.assertTrue(iq._parse_icc_profile_name(p3_icc)["is_display_p3"])
        self.assertFalse(iq._parse_icc_profile_name(srgb_icc)["is_display_p3"])

        with tempfile.TemporaryDirectory(prefix="test_exif_aud_") as td:
            tdp = pathlib.Path(td)
            ex = Image.Exif()
            ex[0x010F] = "Apple"
            ex[0x0110] = "iPhone 17 Pro"
            ex[0x0112] = 1
            ex[0x0132] = "2026:12:07 05:00:00"
            sub = ex.get_ifd(0x8769)
            sub[0x9003] = "2026:12:07 05:00:00"
            sub[0xA434] = "iPhone 17 Pro back camera 6.765mm f/1.78"
            sub[0x920A] = 6.765
            sub[0xA405] = 24
            sub[0x829D] = 1.78
            sub[0x829A] = 0.01
            sub[0x8827] = 125
            sub[0xA001] = 65535
            raw_exif_bytes = ex.tobytes()

            # 1) Complete JPEG with Display P3 ICC -> 10.0/10 PASS
            p_jpg = tdp / "ok_1x_p3.jpg"
            Image.fromarray(np.full((64, 64, 3), 120, dtype=np.uint8)).save(p_jpg, exif=raw_exif_bytes, icc_profile=p3_icc)
            rep_ok = iq.evaluate_single_exif(p_jpg, require_p3=True, expect_lens="1x")
            self.assertTrue(rep_ok["overall_pass"], rep_ok)
            self.assertEqual(rep_ok["exif_score_10"], 10.0)
            self.assertTrue(rep_ok["is_display_p3"])
            self.assertEqual(rep_ok["iso"], 125)
            # Wrong lens expectation (2x on 24mm photo) MUST fail
            self.assertFalse(iq.evaluate_single_exif(p_jpg, require_p3=True, expect_lens="2x")["overall_pass"])

            # 2) Synthetic ISO-BMFF .heic with colr(nclx primaries=12 Display P3) + EXIF -> pure-Python BMFF PASS
            nclx_payload = (12).to_bytes(2, "big") + (13).to_bytes(2, "big") + (6).to_bytes(2, "big") + b"\x80"
            colr_box = (8 + 4 + len(nclx_payload)).to_bytes(4, "big") + b"colr" + b"nclx" + nclx_payload
            p_heic = tdp / "synthetic_p3.heic"
            p_heic.write_bytes(b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00heic" + colr_box + raw_exif_bytes)
            rep_heic = iq.evaluate_single_exif(p_heic, require_p3=True, expect_lens="1x")
            self.assertTrue(rep_heic["overall_pass"], rep_heic)
            self.assertTrue(rep_heic["is_display_p3"])
            self.assertEqual(rep_heic["color_profile_source"], "heic:nclx")

            # 3) sRGB-only JPEG MUST fail when require_p3=True
            p_srgb = tdp / "srgb_only.jpg"
            Image.fromarray(np.full((64, 64, 3), 120, dtype=np.uint8)).save(p_srgb, exif=raw_exif_bytes, icc_profile=srgb_icc)
            rep_srgb = iq.evaluate_single_exif(p_srgb, require_p3=True)
            self.assertFalse(rep_srgb["overall_pass"])
            self.assertTrue(any("MISSING_DISPLAY_P3_PROFILE" in f for f in rep_srgb["failures"]))

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_36_exif_audit_cli_and_dashboard_integration(self) -> None:
        hdr = bytearray(128)
        hdr[36:40] = b"acsp"
        utf16 = "Display P3".encode("utf-16-be")
        mluc = b"mluc\x00\x00\x00\x00" + (1).to_bytes(4, "big") + (12).to_bytes(4, "big") + b"enUS" + len(utf16).to_bytes(4, "big") + (28).to_bytes(4, "big") + utf16
        p3_icc = bytes(hdr) + (1).to_bytes(4, "big") + b"desc" + (144).to_bytes(4, "big") + len(mluc).to_bytes(4, "big") + mluc

        ex = Image.Exif()
        ex[0x010F] = "Apple"; ex[0x0110] = "iPhone 17 Pro"; ex[0x0112] = 1
        sub = ex.get_ifd(0x8769)
        sub[0x9003] = "2026:12:07 05:00:00"; sub[0xA434] = "iPhone 17 Pro back camera"
        sub[0x920A] = 6.765; sub[0xA405] = 24; sub[0x829D] = 1.78; sub[0x829A] = 1.0 / 60.0; sub[0x8827] = 200

        with tempfile.TemporaryDirectory(prefix="test_exif_cli_") as td:
            tdp = pathlib.Path(td)
            p_ok = tdp / "good_1x.jpg"
            Image.fromarray(np.full((64, 64, 3), 120, dtype=np.uint8)).save(p_ok, exif=ex.tobytes(), icc_profile=p3_icc)
            p_stripped = tdp / "stripped.png"
            Image.fromarray(np.full((64, 64, 3), 120, dtype=np.uint8)).save(p_stripped)

            j_ex = tdp / "exif.json"
            m_ex = tdp / "exif.md"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--exif-audit", str(p_ok), "--require-p3", "--expect-lens", "1x",
                    "--json-out", str(j_ex), "--md-out", str(m_ex), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertIn("Camera EXIF & Color-Profile Audit", m_ex.read_text(encoding="utf-8"))

            r_bad = subprocess.run(
                [sys.executable, str(THIS_DIR / "eval_iq.py"), "--exif-audit", str(p_stripped), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)

            # Attach exif.json into --dashboard HTML
            p_rep = tdp / "rep.json"
            p_rep.write_text(json.dumps({"reference": "Stock", "samples": [{"label": "Stock", "parity_score_10": 10.0}, {"label": "cand", "parity_score_10": 9.4}]}), encoding="utf-8")
            out_h = tdp / "dash_exif.html"
            r_d = subprocess.run(
                [sys.executable, str(THIS_DIR / "eval_iq.py"), "--dashboard", str(p_rep), "--dashboard-extra", str(j_ex), "--dashboard-out", str(out_h)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_d.returncode, 0, r_d.stdout + r_d.stderr)
            self.assertIn("EXIF &amp; Display P3 Color-Profile Audit", out_h.read_text(encoding="utf-8"))

    def test_37_fleet_dashboard_offline_fixture_and_normalizer_contracts(self) -> None:
        import fleet_dashboard as fd

        r = subprocess.run(
            [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--offline-fixture", "all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        obj = json.loads(r.stdout)
        self.assertEqual(obj["schema"], "nx789j.fleet.dashboard.v1")
        self.assertTrue(obj["readonly"])
        self.assertEqual(obj["verdict"], "PASS")
        self.assertEqual(obj["checks_failed"], 0)

        # Heterogeneous real schema normalization
        bb_warn = fd.normalize_subsystem_verdict({
            "schema": "nx789j.baseband.verify.v1", "status": "PASS", "readonly": True,
            "lun5_touched": False, "zero_pii_ok": True, "errors": [], "warnings": ["high_temp_warn"],
        })
        self.assertEqual(bb_warn["status"], "WARN")

        fan_fail = fd.normalize_subsystem_verdict({
            "schema": "nx789j.fan.verify.v1", "verdict": "FAIL", "readonly": True,
            "checks": [{"name": "stall_check", "ok": False, "detail": "rotor stalled"}],
        })
        self.assertEqual(fan_fail["status"], "FAIL")
        self.assertTrue(any("rotor stalled" in f for f in fan_fail["failures"]))

        db_breach = fd.normalize_subsystem_verdict({
            "schema": "nx789j.dualboot.verify.v1", "verdict": "PASS", "readonly": True, "boot_b_intact": False,
        })
        self.assertEqual(db_breach["status"], "FAIL")
        self.assertIn("SLOT_B_MUTATION_VIOLATION", db_breach["safety_breaches"])

        fut = fd.normalize_subsystem_verdict({
            "schema": "nx789j.audio.verify.v1", "overall_pass": True, "readonly": True,
        })
        self.assertEqual(fut["key"], "audio")
        self.assertEqual(fut["status"], "PASS")

    def test_38_fleet_dashboard_dir_discovery_and_sealed_key_ignore(self) -> None:
        import fleet_dashboard as fd

        green_in, _, _ = fd._make_offline_fleet_fixtures()
        with tempfile.TemporaryDirectory(prefix="test_fleet_dir_") as td:
            tdp = pathlib.Path(td)
            fdir = tdp / "overnight"
            fdir.mkdir()
            for idx, (tag, payload) in enumerate(green_in):
                sub = fdir / f"{idx:02d}_{tag}"
                sub.mkdir()
                fname = "wave_verdict.json" if "wave_name" in payload else f"{tag}.json"
                (sub / fname).write_text(json.dumps(payload), encoding="utf-8")
            # Decoy sealed blind key must NEVER be ingested or leaked
            (fdir / "blind_audit_SEALED_KEY.json").write_text(json.dumps({"secret": "DO_NOT_LEAK_KEY"}), encoding="utf-8")

            h_out = tdp / "fleet.html"
            m_out = tdp / "fleet.md"
            j_out = tdp / "fleet.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-dir", str(fdir),
                    "--html-out", str(h_out),
                    "--md-out", str(m_out),
                    "--json-out", str(j_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            fj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(fj["verdict"], "PASS")
            self.assertEqual(fj["counts"]["subsystems_total"], 9)
            self.assertEqual(fj["counts"]["subsystems_pass"], 9)
            h_txt = h_out.read_text(encoding="utf-8")
            self.assertTrue(h_txt.startswith("<!DOCTYPE html>"))
            self.assertNotIn("\r", h_txt)
            self.assertIn("<svg ", h_txt)
            self.assertIn("<polyline ", h_txt)
            self.assertNotIn("http://", h_txt)
            self.assertNotIn("https://", h_txt)
            self.assertNotIn("DO_NOT_LEAK_KEY", h_txt)
            self.assertIn("ALL SYSTEMS GO", m_out.read_text(encoding="utf-8"))

    def test_39_fleet_dashboard_degraded_priority_and_exit2(self) -> None:
        import fleet_dashboard as fd

        _, deg_in, _ = fd._make_offline_fleet_fixtures()
        with tempfile.TemporaryDirectory(prefix="test_fleet_deg_") as td:
            tdp = pathlib.Path(td)
            cmd = [sys.executable, str(THIS_DIR / "fleet_dashboard.py")]
            for tag, payload in deg_in:
                p = tdp / f"{tag}.json"
                p.write_text(json.dumps(payload), encoding="utf-8")
                cmd.extend(["--input", str(p)])
            h_out = tdp / "deg.html"
            j_out = tdp / "deg.json"
            cmd.extend(["--html-out", str(h_out), "--json-out", str(j_out), "--fail-on-regression"])
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            fj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(fj["verdict"], "FAIL")
            sevs = [a["severity"] for a in fj["action_items"]]
            self.assertEqual(sevs[0], "P0_CRITICAL")
            self.assertIn("P1_HIGH", sevs)
            self.assertIn("P2_MEDIUM", sevs)
            h_txt = h_out.read_text(encoding="utf-8")
            self.assertNotIn("<script>bad()</script>", h_txt)
            self.assertIn("&lt;script&gt;bad()&lt;/script&gt;", h_txt)

    def test_40_fleet_dashboard_real_verifier_outputs_e2e(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_fleet_e2e_") as td:
            tdp = pathlib.Path(td)
            p_cam = tdp / "cam_live.json"
            p_ser = tdp / "cam_series.json"
            r1 = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "post-capture", "--json-out", str(p_cam)],
                capture_output=True, text=True,
            )
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
            r2 = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "series-all", "--json-out", str(p_ser)],
                capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)

            cmd = [
                sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                "--input", str(p_cam),
                "--input", str(p_ser),
                "--html-out", str(tdp / "e2e_fleet.html"),
                "--md-out", str(tdp / "e2e_fleet.md"),
                "--json-out", str(tdp / "e2e_fleet.json"),
                "--fail-on-regression",
            ]
            # If sibling mainline verifiers exist in full repo checkout, verify real live schema E2E too
            repo_root = THIS_DIR.parents[1]
            fan_v = repo_root / "userland" / "cc_fan" / "verify_cc_fan_live.py"
            bb_v = repo_root / "scripts" / "kernel" / "verify_baseband_live.py"
            expected_subs = 2
            if fan_v.is_file():
                rf = subprocess.run([sys.executable, str(fan_v), "--offline-fixture", "boot-idle"], capture_output=True, text=True)
                if rf.returncode == 0:
                    pf = tdp / "fan.json"
                    pf.write_text(rf.stdout, encoding="utf-8")
                    cmd.extend(["--input", str(pf)])
                    expected_subs += 1
            if bb_v.is_file():
                rb = subprocess.run([sys.executable, str(bb_v), "--offline-fixture", "all", "--json"], capture_output=True, text=True)
                if rb.returncode == 0:
                    pb = tdp / "bb.json"
                    pb.write_text(rb.stdout, encoding="utf-8")
                    cmd.extend(["--input", str(pb)])
                    expected_subs += 1

            rfleet = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(rfleet.returncode, 0, rfleet.stdout + rfleet.stderr)
            fj = json.loads((tdp / "e2e_fleet.json").read_text(encoding="utf-8"))
            self.assertEqual(fj["verdict"], "PASS")
            self.assertEqual(fj["counts"]["subsystems_pass"], expected_subs)

    def test_41_fleet_series_and_legacy_dualboot_and_usbnfc_normalizers(self) -> None:
        import fleet_dashboard as fd

        # 1) Fan single-shot vs series must stay distinct rows
        fan_all = fd.normalize_subsystem_verdict({
            "schema": "nx789j.fan.verify.v1", "mode": "offline-fixture-all", "verdict": "PASS",
            "readonly": True, "checks_passed": 134, "checks_failed": 0,
        })
        fan_ser = fd.normalize_subsystem_verdict({
            "schema": "nx789j.fan.verify.v1", "mode": "offline-fixture-series", "verdict": "PASS",
            "readonly": True, "checks_passed": 21, "checks_failed": 0,
        })
        self.assertEqual(fan_all["key"], "fan")
        self.assertEqual(fan_ser["key"], "fan_series")

        # 2) New multi-subsystem series.v1 schemas
        for sch, key in (
            ("nx789j.mpss.series.v1", "mpss_series"),
            ("nx789j.bio_gnss.series.v1", "bio_gnss_series"),
            ("nx789j.baseband.series.v1", "baseband_series"),
        ):
            r = fd.normalize_subsystem_verdict({"schema": sch, "verdict": "PASS", "readonly": True, "checks_passed": 12, "checks_failed": 0})
            self.assertEqual(r["key"], key)
            self.assertEqual(r["status"], "PASS")

        # 3) Legacy DualBoot v10 offline JSON adapter (pass + boot_b breach)
        db_ok = fd.normalize_subsystem_verdict({
            "mode": "offline", "ok": True,
            "safety_audit": {"ok": True, "gpt_single_trial_sim": {"boot_a_retries_armed": 1, "boot_b_intact": True}, "errors": []},
        })
        self.assertEqual(db_ok["schema"], "nx789j.dualboot.verify.v1")
        self.assertEqual(db_ok["status"], "PASS")

        db_bad = fd.normalize_subsystem_verdict({
            "mode": "offline", "ok": True,
            "safety_audit": {"ok": True, "gpt_single_trial_sim": {"boot_b_intact": False}, "errors": []},
        })
        self.assertEqual(db_bad["status"], "FAIL")
        self.assertIn("SLOT_B_MUTATION_VIOLATION", db_bad["safety_breaches"])

        # 4) USB/NFC assertions_total & fixtures_passed extractor
        unfc = fd.normalize_subsystem_verdict({
            "schema": "nx789j.usbnfc.verify.v1", "readonly": True, "verdict": "PASS",
            "source": "offline-fixture:all", "fixtures_passed": 12, "fixtures_total": 12,
            "assertions_total": 314, "readonly_guard_checks": 17, "readonly_guard_errors": [],
        })
        self.assertEqual(unfc["checks_passed"], 314)
        self.assertEqual(unfc["checks_failed"], 0)
        self.assertIn("314", unfc["highlight"])

    def test_42_fleet_run_all_offline_ci_synthetic_repo_and_fault_catch(self) -> None:
        import fleet_dashboard as fd

        with tempfile.TemporaryDirectory(prefix="test_fleet_ci_") as td:
            root = pathlib.Path(td)
            (root / "scripts").mkdir()
            # Verifier A: supports all + series-all
            (root / "scripts" / "verify_alpha_live.py").write_text(
                "import argparse, json\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--offline-fixture', choices=('all', 'series-all'))\n"
                "a = ap.parse_args()\n"
                "sch = 'nx789j.alpha.series.v1' if a.offline_fixture == 'series-all' else 'nx789j.alpha.verify.v1'\n"
                "print(json.dumps({'schema': sch, 'verdict': 'PASS', 'readonly': True, 'checks_passed': 10, 'checks_failed': 0}))\n",
                encoding="utf-8",
            )
            # Verifier B: requires standalone --json flag
            (root / "scripts" / "verify_beta_live.py").write_text(
                "import argparse, json\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--offline-fixture', choices=('all',))\n"
                "ap.add_argument('--json', action='store_true')\n"
                "a = ap.parse_args()\n"
                "assert a.json, 'missing --json'\n"
                "print(json.dumps({'schema': 'nx789j.beta.verify.v1', 'status': 'PASS', 'readonly': True, 'checks_passed': 5, 'checks_failed': 0}))\n",
                encoding="utf-8",
            )
            res_ok, meta_ok = fd.run_all_offline_ci(root, timeout_s=15)
            self.assertEqual(len(meta_ok), 3)
            fleet_ok = fd.build_fleet_summary(res_ok)
            self.assertEqual(fleet_ok["verdict"], "PASS", fleet_ok)
            self.assertEqual(fleet_ok["counts"]["subsystems_pass"], 3)

            # Inject a broken verifier -> MUST synthesize explicit FAIL (never silently dropped)
            (root / "scripts" / "verify_broken_live.py").write_text(
                "import argparse, sys\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--offline-fixture', choices=('all',))\n"
                "ap.parse_args()\n"
                "print('FATAL CRASH NO JSON'); sys.exit(1)\n",
                encoding="utf-8",
            )
            res_bad, _ = fd.run_all_offline_ci(root, timeout_s=15)
            fleet_bad = fd.build_fleet_summary(res_bad)
            self.assertEqual(fleet_bad["verdict"], "FAIL")
            self.assertEqual(fleet_bad["counts"]["subsystems_fail"], 1)

    def test_43_fleet_run_all_offline_ci_cli_on_repo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_fleet_ci_cli_") as td:
            tdp = pathlib.Path(td)
            h_out = tdp / "ci_fleet.html"
            m_out = tdp / "ci_fleet.md"
            j_out = tdp / "ci_fleet.json"
            repo_root = THIS_DIR.parents[1]
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--run-all-offline-ci",
                    "--repo-root", str(repo_root),
                    "--html-out", str(h_out),
                    "--md-out", str(m_out),
                    "--json-out", str(j_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            fj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(fj["verdict"], "PASS")
            self.assertGreaterEqual(fj["counts"]["subsystems_pass"], 2)
            self.assertTrue(len(fj.get("offline_ci_runs", [])) >= 2)
            h_txt = h_out.read_text(encoding="utf-8")
            self.assertNotIn("http://", h_txt)
            self.assertNotIn("https://", h_txt)
            self.assertNotIn("\r", h_txt)

    def test_44_fleet_parse_json_from_prefixed_stdout(self) -> None:
        import fleet_dashboard as fd

        obj = fd._parse_json_from_stdout("[banner] starting check\n{\"schema\":\"nx789j.x.verify.v1\",\"verdict\":\"PASS\"}\n")
        self.assertIsNotNone(obj)
        self.assertEqual(obj["verdict"], "PASS")
        self.assertIsNone(fd._parse_json_from_stdout("not json at all"))

    def test_45_fleet_live_com7_readonly_and_port_guards(self) -> None:
        import fleet_dashboard as fd

        for ok_port in ("COM7", "com12", "/dev/ttyUSB0", "/dev/ttyACM1", "/dev/cu.usbmodem14101"):
            fd.assert_valid_serial_port(ok_port)
        for bad_port in ("", "COM7; rm -rf /", "COM7 && reboot", "$(whoami)", "COM7 | tee x", "COM9999"):
            with self.assertRaises(ValueError, msg=f"Should reject port {bad_port!r}"):
                fd.assert_valid_serial_port(bad_port)

        good_script = pathlib.Path("scripts/cam_eval/verify_cam_live.py")
        fd.assert_live_com7_args_readonly(good_script, ["--com7", "COM7", "--timeout", "15"])
        fd.assert_live_com7_args_readonly(good_script, ["--com7-series", "3", "--port", "COM7"])

        with self.assertRaises(RuntimeError):
            fd.assert_live_com7_args_readonly(pathlib.Path("scripts/host/hot.py"), ["--com7", "COM7"])
        for bad_args in (
            ["--com7", "COM7", "--write"],
            ["--com7", "COM7", "--reboot"],
            ["--com7", "COM7", "--selftest"],
            ["--com7", "COM7", "--allow-host"],
            ["--com7", "COM7", "sysctl -w x=1"],
            ["--com7", "COM7", "rwtouch"],
            ["--offline-fixture", "all"],
        ):
            with self.assertRaises(RuntimeError, msg=f"Should reject args {bad_args!r}"):
                fd.assert_live_com7_args_readonly(good_script, bad_args)

    def test_46_fleet_live_com7_sequential_mock_transport_and_archive(self) -> None:
        import fleet_dashboard as fd

        with tempfile.TemporaryDirectory(prefix="test_live_com7_seq_") as td:
            root = pathlib.Path(td) / "repo"
            (root / "scripts").mkdir(parents=True)
            # Dialect A: combined --com7 PORT --com7-series N --timeout SEC
            (root / "scripts" / "verify_one_live.py").write_text(
                "import argparse\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--com7')\n"
                "ap.add_argument('--com7-series', type=int)\n"
                "ap.add_argument('--interval-ms', type=int)\n"
                "ap.add_argument('--hot-py')\n"
                "ap.add_argument('--timeout', type=int)\n"
                "ap.parse_args()\n",
                encoding="utf-8",
            )
            # Dialect B: mutually-exclusive --com7-series N --port PORT --timeout-sec SEC --json
            (root / "scripts" / "verify_two_live.py").write_text(
                "import argparse\n"
                "ap = argparse.ArgumentParser()\n"
                "g = ap.add_mutually_exclusive_group()\n"
                "g.add_argument('--com7')\n"
                "g.add_argument('--com7-series', type=int)\n"
                "ap.add_argument('--port')\n"
                "ap.add_argument('--interval-ms', type=int)\n"
                "ap.add_argument('--hot-py')\n"
                "ap.add_argument('--timeout-sec', type=int)\n"
                "ap.add_argument('--json', action='store_true')\n"
                "ap.parse_args()\n",
                encoding="utf-8",
            )

            seen_calls: list = []
            in_flight = {"n": 0, "max": 0}
            def _mock_runner(script: pathlib.Path, args: list, _wall: int):
                in_flight["n"] += 1
                in_flight["max"] = max(in_flight["max"], in_flight["n"])
                seen_calls.append((script.name, list(args)))
                dom = "one" if "one" in script.name else "two"
                is_ser = "--com7-series" in args
                sch = f"nx789j.{dom}.{'series' if is_ser else 'verify'}.v1"
                out = json.dumps({"schema": sch, "verdict": "PASS", "readonly": True, "checks_passed": 8, "checks_failed": 0})
                in_flight["n"] -= 1
                return 0, out, ""

            arch = pathlib.Path(td) / "archived_verdicts"
            res, meta = fd.run_live_com7_fleet(
                repo_root=root, port="COM7", hot_py=pathlib.Path("hot.py"),
                include_series=3, interval_ms=250, timeout_s=12,
                save_verdicts_dir=arch, runner_fn=_mock_runner,
            )
            self.assertEqual(in_flight["max"], 1, "COM7 fleet runner MUST be strictly sequential!")
            self.assertEqual(len(seen_calls), 4)
            # Check exact dialect handling
            by_call = {(n, "--com7-series" in a): a for n, a in seen_calls}
            self.assertIn("--com7", by_call[("verify_one_live.py", True)])
            self.assertIn("--timeout", by_call[("verify_one_live.py", True)])
            self.assertNotIn("--com7", by_call[("verify_two_live.py", True)])
            self.assertIn("--port", by_call[("verify_two_live.py", True)])
            self.assertIn("--timeout-sec", by_call[("verify_two_live.py", True)])
            self.assertIn("--json", by_call[("verify_two_live.py", True)])
            self.assertEqual(len(list(arch.glob("*.json"))), 4)

            fleet = fd.build_fleet_summary(res)
            self.assertEqual(fleet["verdict"], "PASS")
            self.assertEqual(fleet["counts"]["subsystems_pass"], 4)

    def test_47_fleet_live_com7_timeout_and_crash_resilience(self) -> None:
        import fleet_dashboard as fd

        with tempfile.TemporaryDirectory(prefix="test_live_com7_resil_") as td:
            root = pathlib.Path(td) / "repo"
            (root / "scripts").mkdir(parents=True)
            for name in ("verify_a_live.py", "verify_b_live.py", "verify_c_live.py"):
                (root / "scripts" / name).write_text(
                    "import argparse\nap = argparse.ArgumentParser()\nap.add_argument('--com7')\nap.parse_args()\n",
                    encoding="utf-8",
                )

            def _flaky_runner(script: pathlib.Path, args: list, wall: int):
                if script.name == "verify_a_live.py":
                    raise subprocess.TimeoutExpired(cmd=[str(script)], timeout=wall)
                if script.name == "verify_b_live.py":
                    return 1, "serial read broken", "COM7 disconnected"
                return 0, json.dumps({"schema": "nx789j.c.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 6, "checks_failed": 0}), ""

            res, meta = fd.run_live_com7_fleet(repo_root=root, port="COM7", runner_fn=_flaky_runner)
            self.assertEqual(len(meta), 3)
            fleet = fd.build_fleet_summary(res)
            self.assertEqual(fleet["verdict"], "FAIL")
            self.assertEqual(fleet["counts"]["subsystems_pass"], 1)
            self.assertEqual(fleet["counts"]["subsystems_fail"], 2)
            all_fail_txt = " ".join(a["detail"] for a in fleet["action_items"])
            self.assertIn("live_com7_timeout", all_fail_txt)
            self.assertIn("live_com7_invalid_json", all_fail_txt)

    def test_48_fleet_live_com7_only_filter_and_unsafe_port_cli_reject(self) -> None:
        import fleet_dashboard as fd

        jobs = fd.discover_live_com7_jobs(
            repo_root=THIS_DIR.parents[1], port="COM7", include_series=3, only_filter=["cam"],
        )
        self.assertEqual(len(jobs), 2)
        self.assertTrue(all("verify_cam_live.py" in j["tag"] for j in jobs))

        r_bad = subprocess.run(
            [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--run-live-com7", "COM7;reboot"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(r_bad.returncode, 0)
        self.assertIn("Invalid or unsafe serial port", r_bad.stderr)

    def test_49_verify_cam_live_serial_log_offline_fixture_and_cli(self) -> None:
        r_all = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "serial-all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_all.returncode, 0, r_all.stdout + r_all.stderr)
        obj = json.loads(r_all.stdout)
        self.assertEqual(obj["schema"], "nx789j.cam.serial.v1")
        self.assertTrue(obj["readonly"])
        self.assertEqual(obj["verdict"], "PASS")
        self.assertEqual(obj["checks_failed"], 0)
        self.assertEqual(set(obj["negative_guards"].values()), {"CAUGHT"})

        with tempfile.TemporaryDirectory(prefix="test_cam_ser_") as td:
            tdp = pathlib.Path(td)
            ok_log = tdp / "com6_ok.log"
            ok_log.write_text(
                "[1.0] === NX789J SM8750 Camera Stage 1 ZERO-WRITE probe done (0 GPIO/clk/pwr writes) ===\n"
                "[1.5] s3a_sf=0x0 sgfsr=0x0\n"
                "[2.0] live: reserved 3-slot contiguous DMA pool (3x15360 KiB, active=0 dma_held=0)\n"
                "[2.1] live: /dev/redwood-camera ready (major=36, active=0 dma_held=0)\n"
                "[9.0] live: OV50E40 powered down (close, session_frames=120, active=0 dma_held=0)\n",
                encoding="utf-8",
            )
            r_ok = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--serial-log", str(ok_log)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertTrue(json.loads(r_ok.stdout)["live_ready"])

            bad_log = tdp / "com6_bad.log"
            bad_log.write_text(
                ok_log.read_text(encoding="utf-8")
                + "[9.5] s3a_sf=0x8\n"
                + "[9.6] live: OV50E40 powered down (close, session_frames=120, active=0 dma_held=2)\n",
                encoding="utf-8",
            )
            r_bad = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--serial-log", str(bad_log)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 1)
            fails = " ".join(json.loads(r_bad.stdout)["failures"])
            self.assertIn("serial_zero_smmu_faults", fails)
            self.assertIn("serial_clean_powerdown_zero_dma_leak", fails)

    def test_50_fleet_efsgate_and_btaudio_iris_first_class_and_safety_breaches(self) -> None:
        import fleet_dashboard as fd

        efs_ok = fd.normalize_subsystem_verdict({
            "schema": "nx789j.efsgate.verify.v1", "verdict": "PASS", "readonly": True,
            "tamper_latched": False, "denied": 0, "lun5_touched": False, "checks_passed": 20, "checks_failed": 0,
        })
        self.assertEqual(efs_ok["key"], "efsgate")
        self.assertEqual(efs_ok["status"], "PASS")
        self.assertIn("tamper_latched=False", efs_ok["highlight"])

        bt_ok = fd.normalize_subsystem_verdict({
            "schema": "nx789j.btaudio_iris.verify.v1", "verdict": "PASS", "readonly": True,
            "shared_rails_touched": 0, "iris_dma_leak": 0, "checks_passed": 18, "checks_failed": 0,
        })
        bt_ser = fd.normalize_subsystem_verdict({
            "schema": "nx789j.btaudio_iris.series.v1", "verdict": "PASS", "readonly": True,
            "shared_rails_touched": 0, "checks_passed": 12, "checks_failed": 0,
        })
        self.assertEqual(bt_ok["key"], "btaudio_iris")
        self.assertEqual(bt_ser["key"], "btaudio_iris_series")

        # Safety breaches MUST override PASS -> FAIL + P0_CRITICAL
        f_tamper = fd.build_fleet_summary([
            ("efs", {"schema": "nx789j.efsgate.verify.v1", "verdict": "PASS", "readonly": True, "tamper_latched": True}),
            ("bt", {"schema": "nx789j.btaudio_iris.verify.v1", "verdict": "PASS", "readonly": True, "shared_rails_touched": 1}),
        ])
        self.assertEqual(f_tamper["verdict"], "FAIL")
        self.assertFalse(f_tamper["safety_invariants_ok"])
        codes = {a["code"] for a in f_tamper["action_items"] if a["severity"] == "P0_CRITICAL"}
        self.assertIn("EFS_TAMPER_LATCHED", codes)
        self.assertIn("SHARED_POWER_RAIL_VIOLATION", codes)

    def test_51_fleet_serial_log_unified_audit_cli_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_fleet_ser_") as td:
            tdp = pathlib.Path(td)
            ok_log = tdp / "boot_ok.log"
            ok_log.write_text(
                "[1.0] === NX789J SM8750 Camera Stage 1 ZERO-WRITE probe done ===\n"
                "[2.0] live: reserved 3-slot contiguous DMA pool (active=0 dma_held=0)\n"
                "[2.1] live: /dev/redwood-camera ready (major=36, active=0 dma_held=0)\n",
                encoding="utf-8",
            )
            h_out = tdp / "ser_fleet.html"
            j_out = tdp / "ser_fleet.json"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--serial-log", str(ok_log),
                    "--repo-root", str(THIS_DIR),
                    "--html-out", str(h_out),
                    "--json-out", str(j_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            fj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(fj["verdict"], "PASS")
            self.assertTrue(any(s["schema"] == "nx789j.cam.serial.v1" for s in fj["subsystems"]))
            h_txt = h_out.read_text(encoding="utf-8")
            self.assertNotIn("http://", h_txt)
            self.assertNotIn("https://", h_txt)
            self.assertNotIn("\r", h_txt)

            bad_log = tdp / "boot_bad.log"
            bad_log.write_text(
                ok_log.read_text(encoding="utf-8") + "[5.5] live: DW9784 focus move to 512 failed\n[5.6] s3a_sf=0x4\n",
                encoding="utf-8",
            )
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--serial-log", str(bad_log),
                    "--repo-root", str(THIS_DIR),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)

    def test_52_fleet_serial_log_multi_verifier_synthetic_repo(self) -> None:
        import fleet_dashboard as fd

        with tempfile.TemporaryDirectory(prefix="test_fleet_ser_multi_") as td:
            root = pathlib.Path(td) / "repo"
            (root / "scripts").mkdir(parents=True)
            (root / "scripts" / "verify_s1_live.py").write_text(
                "import argparse, json\n"
                "ap = argparse.ArgumentParser()\nap.add_argument('--serial-log')\nap.parse_args()\n"
                "print(json.dumps({'schema': 'nx789j.s1.serial.v1', 'verdict': 'PASS', 'readonly': True, 'checks_passed': 4, 'checks_failed': 0}))\n",
                encoding="utf-8",
            )
            (root / "scripts" / "verify_s2_live.py").write_text(
                "import argparse, json\n"
                "ap = argparse.ArgumentParser()\nap.add_argument('--serial-log')\nap.add_argument('--json', action='store_true')\n"
                "a = ap.parse_args(); assert a.json\n"
                "print(json.dumps({'schema': 'nx789j.s2.verify.v1', 'verdict': 'PASS', 'readonly': True, 'checks_passed': 5, 'checks_failed': 0}))\n",
                encoding="utf-8",
            )
            slog = pathlib.Path(td) / "com6.log"
            slog.write_text("boot ok\n", encoding="utf-8")
            res, meta = fd.run_fleet_serial_log_audit(root, slog, timeout_s=15)
            self.assertEqual(len(meta), 2)
            fleet = fd.build_fleet_summary(res)
            self.assertEqual(fleet["verdict"], "PASS")
            self.assertEqual({s["key"] for s in fleet["subsystems"]}, {"s1_serial", "s2_serial"})

    def test_53_verify_cam_live_report_html_and_md_series_svg(self) -> None:
        import verify_cam_live as vcl

        seq = [
            vcl._make_series_snapshot(live_on=0, live_frames=0, s0=0, f3a=0),
            vcl._make_series_snapshot(live_on=1, live_frames=35, s0=35, f3a=33),
            vcl._make_series_snapshot(live_on=1, live_frames=72, s0=72, f3a=69),
            vcl._make_series_snapshot(live_on=0, live_frames=80, s0=80, f3a=76, dma_held=0, camcc=(0, 0)),
        ]
        with tempfile.TemporaryDirectory(prefix="test_vcl_rep_") as td:
            tdp = pathlib.Path(td)
            p_nd = tdp / "cam_series.ndjson"
            p_nd.write_text("\n".join(json.dumps(x) for x in seq) + "\n", encoding="utf-8")
            h_out = tdp / "cam_series.html"
            m_out = tdp / "cam_series.md"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_live.py"),
                    "--series-file", str(p_nd),
                    "--series-mode", "lifecycle",
                    "--report-html", str(h_out),
                    "--report-md", str(m_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            # stdout MUST stay pure JSON for fleet_dashboard / CI pipes
            j = json.loads(r.stdout)
            self.assertEqual(j["schema"], "nx789j.cam.series.v1")
            self.assertEqual(len(j["timeline"]), 4)
            h_txt = h_out.read_text(encoding="utf-8")
            self.assertTrue(h_txt.startswith("<!DOCTYPE html>"))
            self.assertNotIn("\r", h_txt)
            self.assertIn("<svg ", h_txt)
            self.assertIn("<polyline ", h_txt)
            self.assertIn("live_frames", h_txt)
            self.assertNotIn("http://", h_txt)
            self.assertNotIn("https://", h_txt)
            self.assertIn("Contract Invariants", m_out.read_text(encoding="utf-8"))

    def test_54_verify_cam_live_report_html_single_serial_and_xss(self) -> None:
        import verify_cam_live as vcl

        with tempfile.TemporaryDirectory(prefix="test_vcl_xss_") as td:
            tdp = pathlib.Path(td)
            h_out = tdp / "all.html"
            m_out = tdp / "all.md"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_live.py"),
                    "--offline-fixture", "all",
                    "--report-html", str(h_out),
                    "--report-md", str(m_out),
                    "--report-title", "Cam <script>alert(9)</script> Report",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            h_txt = h_out.read_text(encoding="utf-8")
            self.assertNotIn("<script>alert(9)</script>", h_txt)
            self.assertIn("&lt;script&gt;alert(9)&lt;/script&gt;", h_txt)
            self.assertIn("Negative Fault &amp; Tamper Guards", h_txt)
            self.assertIn("Offline Profiles", m_out.read_text(encoding="utf-8"))

            # Serial report XSS safety in failure details
            ser_bad = vcl.verify_camera_serial_log("bad <script>x()</script> log\n")
            sh_txt = vcl.render_report_html(ser_bad)
            self.assertEqual(ser_bad["verdict"], "FAIL")
            self.assertNotIn("<script>x()</script>", sh_txt)
            self.assertIn("Blocking Failures", sh_txt)

    def test_55_fleet_gpu_first_class_telemetry_and_fault_guards(self) -> None:
        import fleet_dashboard as fd

        gpu_ok = fd.normalize_subsystem_verdict({
            "schema": "nx789j.gpu.verify.v1", "verdict": "PASS", "readonly": True,
            "nmb_runtime_id": "f8fcb6abbe64cdd789acdc1de82d16fb",
            "prime_inventory_failed": 0, "gmem_pct": 92.4, "gpu_faults": 0,
            "checks_passed": 24, "checks_failed": 0,
        })
        gpu_ser = fd.normalize_subsystem_verdict({
            "schema": "nx789j.gpu.series.v1", "verdict": "PASS", "readonly": True,
            "prime_inventory_failed": 0, "gmem_pct": 91.8, "gpu_faults": 0,
            "checks_passed": 12, "checks_failed": 0,
        })
        self.assertEqual(gpu_ok["key"], "gpu")
        self.assertEqual(gpu_ser["key"], "gpu_series")
        self.assertIn("f8fcb6abbe64..", gpu_ok["highlight"])
        self.assertEqual(gpu_ok["status"], "PASS")

        # Hard GPU fault + prime inventory error MUST override PASS -> FAIL
        f_bad = fd.build_fleet_summary([
            ("gpu_f", {"schema": "nx789j.gpu.verify.v1", "verdict": "PASS", "readonly": True, "gpu_faults": 2}),
            ("gpu_inv", {"schema": "nx789j.gpu.series.v1", "verdict": "PASS", "readonly": True, "prime_inventory_failed": 3}),
        ])
        self.assertEqual(f_bad["verdict"], "FAIL")
        self.assertFalse(f_bad["safety_invariants_ok"])
        codes = {a["code"] for a in f_bad["action_items"]}
        self.assertIn("GPU_HARDWARE_FAULT", codes)
        self.assertTrue(any("GPU_PRIME_INVENTORY_ERROR" in a["detail"] for a in f_bad["action_items"]))

    def test_56_fleet_offline_ci_discovers_cam_serial_all(self) -> None:
        import fleet_dashboard as fd

        jobs = fd.discover_offline_ci_jobs(THIS_DIR.parents[1])
        cam_tags = {j["tag"] for j in jobs if "verify_cam_live.py" in j["tag"]}
        self.assertTrue(
            {
                "scripts/cam_eval/verify_cam_live.py:all",
                "scripts/cam_eval/verify_cam_live.py:series-all",
                "scripts/cam_eval/verify_cam_live.py:serial-all",
            }.issubset(cam_tags),
            f"Missing expected cam CI tags in {cam_tags}",
        )

    def test_57_fleet_compare_pass_improved_and_added(self) -> None:
        import fleet_dashboard as fd

        base = {
            "schema": "nx789j.fleet.dashboard.v1", "verdict": "WARN", "safety_invariants_ok": True,
            "subsystems": [
                {"key": "cam_live", "name": "Camera", "status": "PASS", "checks_passed": 65, "checks_failed": 0, "safety_breaches": []},
                {"key": "fan", "name": "Fan", "status": "WARN", "checks_passed": 130, "checks_failed": 0, "safety_breaches": []},
            ],
            "camera_dashboard": {"ledger": {"best_parity_10": 9.10, "rows": []}},
        }
        cand = {
            "schema": "nx789j.fleet.dashboard.v1", "verdict": "PASS", "safety_invariants_ok": True,
            "subsystems": [
                {"key": "cam_live", "name": "Camera", "status": "PASS", "checks_passed": 65, "checks_failed": 0, "safety_breaches": []},
                {"key": "fan", "name": "Fan", "status": "PASS", "checks_passed": 134, "checks_failed": 0, "safety_breaches": []},
                {"key": "gpu", "name": "GPU", "status": "PASS", "checks_passed": 24, "checks_failed": 0, "safety_breaches": []},
            ],
            "camera_dashboard": {"ledger": {"best_parity_10": 9.48, "rows": []}},
        }
        diff = fd.compare_fleet_summaries(base, cand)
        self.assertTrue(diff["overall_pass"], diff)
        self.assertEqual(diff["verdict"], "PASS")
        self.assertEqual(diff["summary"]["improved"], 1)
        self.assertEqual(diff["summary"]["added"], 1)
        self.assertAlmostEqual(diff["camera_parity_diff"]["delta"], 0.38, places=2)
        h = fd.render_fleet_diff_html(diff)
        self.assertTrue(h.startswith("<!DOCTYPE html>"))
        self.assertNotIn("\r", h)
        self.assertNotIn("http://", h)
        self.assertNotIn("https://", h)
        self.assertIn("PASS (NO REGRESSIONS)", fd.render_fleet_diff_markdown(diff))

    def test_58_fleet_compare_catches_all_regression_classes_cli(self) -> None:
        base = {
            "schema": "nx789j.fleet.dashboard.v1", "verdict": "PASS", "safety_invariants_ok": True,
            "subsystems": [
                {"key": "cam_live", "name": "Camera", "status": "PASS", "checks_passed": 65, "checks_failed": 0, "safety_breaches": []},
                {"key": "fan", "name": "Fan", "status": "PASS", "checks_passed": 134, "checks_failed": 0, "safety_breaches": []},
                {"key": "mpss", "name": "MPSS", "status": "PASS", "checks_passed": 193, "checks_failed": 0, "safety_breaches": []},
                {"key": "baseband", "name": "Baseband", "status": "PASS", "checks_passed": 9, "checks_failed": 0, "safety_breaches": []},
            ],
            "camera_dashboard": {"ledger": {"best_parity_10": 9.40, "rows": []}},
        }
        cand = {
            "schema": "nx789j.fleet.dashboard.v1", "verdict": "FAIL", "safety_invariants_ok": False,
            "subsystems": [
                {"key": "cam_live", "name": "Camera", "status": "FAIL", "checks_passed": 60, "checks_failed": 5, "safety_breaches": []},
                {"key": "fan", "name": "Fan", "status": "PASS", "checks_passed": 100, "checks_failed": 0, "safety_breaches": []},
                # mpss missing!
                {"key": "baseband", "name": "Baseband", "status": "FAIL", "checks_passed": 9, "checks_failed": 1, "safety_breaches": ["LUN5_WRITE_VIOLATION"]},
            ],
            "camera_dashboard": {"ledger": {"best_parity_10": 8.80, "rows": []}},
        }
        with tempfile.TemporaryDirectory(prefix="test_fleet_cmp_") as td:
            tdp = pathlib.Path(td)
            pb, pc = tdp / "base.json", tdp / "cand.json"
            pb.write_text(json.dumps(base), encoding="utf-8")
            pc.write_text(json.dumps(cand), encoding="utf-8")
            h_out, m_out, j_out = tdp / "diff.html", tdp / "diff.md", tdp / "diff.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--compare-fleet", str(pb), str(pc),
                    "--html-out", str(h_out), "--md-out", str(m_out), "--json-out", str(j_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            dj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(dj["verdict"], "REGRESSED")
            blk = " ".join(dj["blocking_reasons"])
            for tag in ("STATUS_REGRESSED", "ASSERTIONS_DROPPED", "SUBSYSTEM_MISSING_IN_CANDIDATE", "NEW_SAFETY_BREACH", "CAMERA_PARITY_DROP"):
                self.assertIn(tag, blk, f"Missing {tag} in {blk}")
            self.assertIn("REGRESSED — HOLD", h_out.read_text(encoding="utf-8"))

            # Clean self-compare MUST exit 0
            r0 = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--compare-fleet", str(pb), str(pb), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r0.returncode, 0, r0.stdout + r0.stderr)

    def test_59_verify_cam_live_diag_json_neon_m3_m4_readiness(self) -> None:
        import verify_cam_live as vcl

        ping, stats, ps, crashes, log, _ = vcl._make_fixture("post-capture")
        good_diag = json.dumps({"status": 0, "neon_enabled": True, "neon_kernels": 6, "m3_ready": True, "m4_ready": True, "resident_threads": 0})
        res_ok = vcl.verify_camera_live(ping, stats, ps, crashes, log, expect_profile="post-capture", diag_json_text=good_diag)
        self.assertEqual(res_ok["verdict"], "PASS", res_ok)
        self.assertTrue(res_ok["parsed"]["diag_json"]["neon_enabled"])
        self.assertEqual(res_ok["parsed"]["diag_json"]["resident_threads"], 0)

        # Via --stdin [DIAG_JSON] section
        bundle = f"[PING]\n{ping}[STATS]\n{stats}[PS]\n{ps}[LOG]\n{log}[DIAG_JSON]\n{good_diag}\n"
        r_cli = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--stdin", "--expect-profile", "post-capture"],
            input=bundle, capture_output=True, text=True,
        )
        self.assertEqual(r_cli.returncode, 0, r_cli.stdout + r_cli.stderr)
        self.assertTrue(json.loads(r_cli.stdout)["parsed"]["diag_json"]["m4_ready"])

        # Negative tampers: NEON disabled or leaked resident threads -> FAIL!
        bad_neon = json.dumps({"status": 0, "neon_enabled": False, "m3_ready": True, "m4_ready": True, "resident_threads": 0})
        bad_thr = json.dumps({"status": 0, "neon_enabled": True, "m3_ready": True, "m4_ready": True, "resident_threads": 4})
        self.assertEqual(vcl.verify_camera_live(ping, stats, ps, crashes, log, diag_json_text=bad_neon)["verdict"], "FAIL")
        self.assertEqual(vcl.verify_camera_live(ping, stats, ps, crashes, log, diag_json_text=bad_thr)["verdict"], "FAIL")

    def test_60_fleet_sysopt_first_class_and_diag_readonly_guard(self) -> None:
        import fleet_dashboard as fd
        import verify_cam_live as vcl

        vcl.assert_readonly_command(vcl.READONLY_DIAG_JSON_CMD)
        for sch, key in (
            ("nx789j.sysopt.verify.v1", "sysopt"),
            ("nx789j.sysopt.series.v1", "sysopt_series"),
            ("nx789j.sysopt.serial.v1", "sysopt_serial"),
        ):
            norm = fd.normalize_subsystem_verdict({"schema": sch, "verdict": "PASS", "readonly": True, "checks_passed": 10, "checks_failed": 0})
            self.assertEqual(norm["key"], key)
            self.assertEqual(norm["status"], "PASS")

    def test_61_fleet_trend_multi_wave_ledger_csv_html_svg_and_natural_sort(self) -> None:
        import fleet_dashboard as fd

        def _snap(wave: str, subs: list, parity: float, saf_ok: bool = True, verdict: str = "PASS") -> dict:
            return {
                "schema": "nx789j.fleet.dashboard.v1",
                "wave_name": wave,
                "verdict": verdict,
                "safety_invariants_ok": saf_ok,
                "counts": {
                    "subsystems_total": len(subs),
                    "subsystems_pass": sum(1 for s in subs if s["status"] == "PASS"),
                    "subsystems_warn": sum(1 for s in subs if s["status"] == "WARN"),
                    "subsystems_fail": sum(1 for s in subs if s["status"] == "FAIL"),
                    "p0_critical": 0 if verdict == "PASS" else 1,
                    "p1_high": 0,
                    "p2_medium": 0,
                },
                "subsystems": subs,
                "camera_dashboard": {"ledger": {"best_parity_10": parity, "rows": []}},
            }

        s_w2 = [
            {"key": "cam_live", "name": "Camera", "status": "PASS", "checks_passed": 65, "checks_failed": 0, "safety_breaches": []},
            {"key": "fan", "name": "Fan", "status": "PASS", "checks_passed": 120, "checks_failed": 0, "safety_breaches": []},
        ]
        s_w10 = s_w2 + [
            {"key": "mpss", "name": "MPSS", "status": "PASS", "checks_passed": 193, "checks_failed": 0, "safety_breaches": []},
        ]
        s_w21 = [
            {"key": "cam_live", "name": "Camera", "status": "PASS", "checks_passed": 65, "checks_failed": 0, "safety_breaches": []},
            {"key": "fan", "name": "Fan", "status": "PASS", "checks_passed": 150, "checks_failed": 0, "safety_breaches": []},
            {"key": "mpss", "name": "MPSS", "status": "PASS", "checks_passed": 193, "checks_failed": 0, "safety_breaches": []},
            {"key": "gpu", "name": "GPU", "status": "PASS", "checks_passed": 24, "checks_failed": 0, "safety_breaches": []},
        ]

        with tempfile.TemporaryDirectory(prefix="test_fleet_trend_") as td:
            tdp = pathlib.Path(td)
            tdir = tdp / "waves"
            tdir.mkdir()
            # Intentionally create out-of-lexical-order names: wave10, wave2, wave21
            (tdir / "v58-wave10.json").write_text(json.dumps(_snap("v58-wave10", s_w10, 9.15)), encoding="utf-8")
            (tdir / "v58-wave2.json").write_text(json.dumps(_snap("v58-wave2", s_w2, 8.75)), encoding="utf-8")
            (tdir / "v58-wave21.json").write_text(json.dumps(_snap("v58-wave21<script>w()</script>", s_w21, 9.52)), encoding="utf-8")

            h_out = tdp / "trend.html"
            m_out = tdp / "trend.md"
            c_out = tdp / "trend.csv"
            j_out = tdp / "trend.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-trend-dir", str(tdir),
                    "--html-out", str(h_out), "--md-out", str(m_out),
                    "--csv-out", str(c_out), "--json-out", str(j_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            tj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(tj["schema"], "nx789j.fleet.trend.v1")
            self.assertTrue(tj["overall_pass"])
            self.assertEqual([row["wave"] for row in tj["rows"]], ["v58-wave2", "v58-wave10", "v58-wave21<script>w()</script>"])
            self.assertEqual(tj["latest_assertions_passed"], 432)
            self.assertEqual(tj["net_assertions_delta"], 432 - 185)
            self.assertEqual(tj["net_subsystems_delta"], 2)
            self.assertEqual(tj["total_safety_breaches_ever"], 0)
            self.assertAlmostEqual(tj["best_camera_parity_10"], 9.52, places=2)
            self.assertAlmostEqual(tj["net_camera_parity_delta"], 0.77, places=2)

            c_txt = c_out.read_text(encoding="utf-8")
            self.assertNotIn("\r", c_txt)
            self.assertEqual(len(c_txt.strip().splitlines()), 4)
            self.assertIn("assertions_passed", c_txt.splitlines()[0])

            h_txt = h_out.read_text(encoding="utf-8")
            self.assertTrue(h_txt.startswith("<!DOCTYPE html>"))
            self.assertNotIn("\r", h_txt)
            self.assertNotIn("http://", h_txt)
            self.assertNotIn("https://", h_txt)
            self.assertEqual(h_txt.count("<svg "), 2)
            self.assertIn("<polyline ", h_txt)
            self.assertNotIn("<script>w()</script>", h_txt)
            self.assertIn("&lt;script&gt;w()&lt;/script&gt;", h_txt)
            self.assertIn("PASS (UPWARD / CLEAN)", m_out.read_text(encoding="utf-8"))

            # Verify --offline-fixture all also includes the new multi_wave_fleet_trend_and_xss check
            r_fix = subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--offline-fixture", "all"], capture_output=True, text=True)
            self.assertEqual(r_fix.returncode, 0, r_fix.stdout + r_fix.stderr)
            self.assertEqual(json.loads(r_fix.stdout)["checks"].get("multi_wave_fleet_trend_and_xss"), "PASS")

    def test_62_fleet_trend_regression_and_safety_breach_exit2(self) -> None:
        base = {
            "schema": "nx789j.fleet.dashboard.v1", "verdict": "PASS", "safety_invariants_ok": True,
            "counts": {"subsystems_total": 2, "subsystems_pass": 2, "subsystems_warn": 0, "subsystems_fail": 0, "p0_critical": 0, "p1_high": 0, "p2_medium": 0},
            "subsystems": [
                {"key": "cam_live", "name": "Camera", "status": "PASS", "checks_passed": 65, "checks_failed": 0, "safety_breaches": []},
                {"key": "baseband", "name": "Baseband", "status": "PASS", "checks_passed": 9, "checks_failed": 0, "safety_breaches": []},
            ],
            "camera_dashboard": {"ledger": {"best_parity_10": 9.40, "rows": []}},
        }
        breach = {
            "schema": "nx789j.fleet.dashboard.v1", "verdict": "FAIL", "safety_invariants_ok": False,
            "counts": {"subsystems_total": 2, "subsystems_pass": 1, "subsystems_warn": 0, "subsystems_fail": 1, "p0_critical": 1, "p1_high": 0, "p2_medium": 0},
            "subsystems": [
                {"key": "cam_live", "name": "Camera", "status": "PASS", "checks_passed": 65, "checks_failed": 0, "safety_breaches": []},
                {"key": "baseband", "name": "Baseband", "status": "FAIL", "checks_passed": 8, "checks_failed": 1, "safety_breaches": ["LUN5_WRITE_VIOLATION"]},
            ],
            "camera_dashboard": {"ledger": {"best_parity_10": 9.40, "rows": []}},
        }
        par_drop = {
            "schema": "nx789j.fleet.dashboard.v1", "verdict": "PASS", "safety_invariants_ok": True,
            "counts": {"subsystems_total": 2, "subsystems_pass": 2, "subsystems_warn": 0, "subsystems_fail": 0, "p0_critical": 0, "p1_high": 0, "p2_medium": 0},
            "subsystems": base["subsystems"],
            "camera_dashboard": {"ledger": {"best_parity_10": 8.90, "rows": []}},
        }

        with tempfile.TemporaryDirectory(prefix="test_fleet_trend_fail_") as td:
            tdp = pathlib.Path(td)
            pb, pbr, ppd = tdp / "w1.json", tdp / "w2_breach.json", tdp / "w2_pardrop.json"
            pb.write_text(json.dumps(base), encoding="utf-8")
            pbr.write_text(json.dumps(breach), encoding="utf-8")
            ppd.write_text(json.dumps(par_drop), encoding="utf-8")

            j1 = tdp / "t_breach.json"
            r1 = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-trend", f"v58-w1={pb}", f"v58-w2={pbr}",
                    "--json-out", str(j1), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r1.returncode, 2, r1.stdout + r1.stderr)
            o1 = json.loads(j1.read_text(encoding="utf-8"))
            self.assertFalse(o1["overall_pass"])
            self.assertEqual(o1["rows"][-1]["trend_status"], "BREACH")
            self.assertEqual(o1["total_safety_breaches_ever"], 1)

            j2 = tdp / "t_pardrop.json"
            r2 = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-trend", f"v58-w1={pb}", f"v58-w2={ppd}",
                    "--json-out", str(j2), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 2, r2.stdout + r2.stderr)
            o2 = json.loads(j2.read_text(encoding="utf-8"))
            self.assertEqual(o2["rows"][-1]["trend_status"], "REGRESSED")

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_63_eval_iq_compare_exif_audit_real_photos_p3_loss_and_gain(self) -> None:
        hdr = bytearray(128)
        hdr[36:40] = b"acsp"
        utf16_p3 = "Display P3".encode("utf-16-be")
        mluc_p3 = b"mluc\x00\x00\x00\x00" + (1).to_bytes(4, "big") + (12).to_bytes(4, "big") + b"enUS" + len(utf16_p3).to_bytes(4, "big") + (28).to_bytes(4, "big") + utf16_p3
        p3_icc = bytes(hdr) + (1).to_bytes(4, "big") + b"desc" + (144).to_bytes(4, "big") + len(mluc_p3).to_bytes(4, "big") + mluc_p3

        desc_srgb = b"sRGB IEC61966-2.1\x00"
        dtag_srgb = b"desc\x00\x00\x00\x00" + len(desc_srgb).to_bytes(4, "big") + desc_srgb
        srgb_icc = bytes(hdr) + (1).to_bytes(4, "big") + b"desc" + (144).to_bytes(4, "big") + len(dtag_srgb).to_bytes(4, "big") + dtag_srgb

        ex_full = Image.Exif()
        ex_full[0x010F] = "Apple"; ex_full[0x0110] = "iPhone 17 Pro"; ex_full[0x0112] = 1
        sub_f = ex_full.get_ifd(0x8769)
        sub_f[0x9003] = "2026:12:07 06:00:00"; sub_f[0xA434] = "iPhone 17 Pro back camera"
        sub_f[0x920A] = 6.765; sub_f[0xA405] = 24; sub_f[0x829D] = 1.78; sub_f[0x829A] = 1.0 / 60.0; sub_f[0x8827] = 160

        ex_partial = Image.Exif()
        ex_partial[0x010F] = "Apple"; ex_partial[0x0110] = "iPhone 17 Pro"
        sub_p = ex_partial.get_ifd(0x8769)
        sub_p[0x9003] = "2026:12:07 06:00:00"; sub_p[0xA434] = "iPhone 17 Pro back camera"
        # Intentionally strip FocalLength/FNumber/ISO!

        scene = _make_slanted_edge_scene(256, 256)
        with tempfile.TemporaryDirectory(prefix="test_cmp_exif_") as td:
            tdp = pathlib.Path(td)
            p_ref = tdp / "stock.jpg"
            p_p3 = tdp / "cand_p3.jpg"
            p_reg = tdp / "cand_srgb_stripped.jpg"
            Image.fromarray(scene).save(p_ref, quality=95, exif=ex_full.tobytes(), icc_profile=p3_icc)
            Image.fromarray(scene).save(p_p3, quality=95, exif=ex_full.tobytes(), icc_profile=p3_icc)
            Image.fromarray(scene).save(p_reg, quality=95, exif=ex_partial.tobytes(), icc_profile=srgb_icc)

            j_p3, j_reg = tdp / "rep_p3.json", tdp / "rep_reg.json"
            for cand_p, out_j in ((p_p3, j_p3), (p_reg, j_reg)):
                r_ev = subprocess.run(
                    [sys.executable, str(THIS_DIR / "eval_iq.py"), "--ref", f"Stock={p_ref}", "--cand", f"iOS={cand_p}", "--json-out", str(out_j)],
                    capture_output=True, text=True,
                )
                self.assertEqual(r_ev.returncode, 0, r_ev.stdout + r_ev.stderr)

            # Confirm PhotoMetrics persisted color_profile & is_display_p3
            rep_p3_obj = json.loads(j_p3.read_text(encoding="utf-8"))
            self.assertTrue(rep_p3_obj["samples"][1]["is_display_p3"])
            self.assertEqual(rep_p3_obj["samples"][1]["color_profile"], "Display P3")

            # 1) P3 + Full EXIF -> sRGB + stripped EXIF MUST FAIL (exit 2) when --exif-audit is passed!
            j_diff_bad = tdp / "diff_bad.json"
            m_diff_bad = tdp / "diff_bad.md"
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--compare", str(j_p3), str(j_reg),
                    "--exif-audit", "--fail-on-regression",
                    "--json-out", str(j_diff_bad), "--md-out", str(m_diff_bad),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)
            dj = json.loads(j_diff_bad.read_text(encoding="utf-8"))
            self.assertFalse(dj["overall_pass"])
            self.assertEqual(dj["summary"]["exif_failed"], 1)
            fails = " ".join(dj["comparisons"][0]["failures"])
            self.assertIn("EXIF_P3_LOST", fails)
            self.assertIn("EXIF_FIELDS_LOST", fails)
            self.assertIn("EXIF & Display P3 Metadata Regression Audit", m_diff_bad.read_text(encoding="utf-8"))

            # 2) sRGB + stripped -> P3 + full EXIF MUST PASS (exit 0) with EXIF_P3_GAINED + --require-p3 --expect-lens 1x
            j_diff_ok = tdp / "diff_ok.json"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--compare", str(j_reg), str(j_p3),
                    "--exif-audit", "--require-p3", "--expect-lens", "1x", "--fail-on-regression",
                    "--json-out", str(j_diff_ok),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            dj_ok = json.loads(j_diff_ok.read_text(encoding="utf-8"))
            self.assertTrue(dj_ok["overall_pass"])
            imps = " ".join(dj_ok["comparisons"][0]["improvements"])
            self.assertIn("EXIF_P3_GAINED", imps)
            self.assertIn("EXIF_FIELDS_GAINED", imps)

    def test_64_eval_iq_compare_exif_inline_precomputed_lens_mismatch_and_serial_discovery(self) -> None:
        import fleet_dashboard as fd

        # 1) Pure inline JSON (no files on disk) + wave_verdict unwrapping + lens mismatch
        w_base = {
            "wave_name": "v58-w5",
            "eval_1x": {
                "reference": "Stock",
                "samples": [
                    {"label": "Stock", "parity_score_10": 10.0},
                    {
                        "label": "iOS", "path": "/nonexistent/w5.heic", "parity_score_10": 9.3, "mtf50_center": 0.44,
                        "color_profile": "Display P3 (nclx)", "is_display_p3": True,
                        "exif": {
                            "Make": "Apple", "Model": "iPhone 17 Pro", "LensModel": "back camera",
                            "FocalLength": 6.765, "FocalLengthIn35mmFilm": 24.0, "FNumber": 1.78,
                            "ExposureTime": 0.016, "ISOSpeedRatings": 200, "DateTimeOriginal": "2026:12:07 06:00:00",
                        },
                    },
                ],
            },
        }
        w_cand = json.loads(json.dumps(w_base))
        w_cand["wave_name"] = "v58-w6"
        # Clean pass with --expect-lens 1x
        d_ok = iq.compare_reports(w_base, w_cand, exif_audit=True, require_p3=True, expect_lens="1x")
        self.assertTrue(d_ok["overall_pass"], d_ok)
        # Wrong expected lens (2x on 24mm) MUST fail!
        d_lens_bad = iq.compare_reports(w_base, w_cand, exif_audit=True, require_p3=True, expect_lens="2x")
        self.assertFalse(d_lens_bad["overall_pass"])
        self.assertTrue(any("LENS_FOCAL_MISMATCH" in f for f in d_lens_bad["comparisons"][0]["failures"]))

        # 2) Explicit 2-arg precomputed EXIF audit JSONs via CLI
        ex_b = {"mode": "exif_audit", "files": [{"filename": "w5.heic", "make": "Apple", "model": "iPhone 17 Pro", "lens_model": "back", "focal_length_mm": 6.77, "focal_length_35mm": 24.0, "f_number": 1.78, "exposure_time_s": 0.016, "iso": 200, "datetime": "2026:12:07 06:00:00", "color_profile": "Display P3", "is_display_p3": True, "exif_score_10": 10.0, "failures": []}]}
        ex_c = {"mode": "exif_audit", "files": [{"filename": "w5.heic", "make": "Apple", "model": "iPhone 17 Pro", "lens_model": "back", "focal_length_mm": 6.77, "focal_length_35mm": 24.0, "f_number": 1.78, "exposure_time_s": 0.016, "iso": 200, "datetime": "2026:12:07 06:00:00", "color_profile": "sRGB", "is_display_p3": False, "exif_score_10": 8.33, "failures": ["MISSING_DISPLAY_P3_PROFILE"]}]}
        with tempfile.TemporaryDirectory(prefix="test_cmp_preex_") as td:
            tdp = pathlib.Path(td)
            pwb, pwc, peb, pec = tdp / "wb.json", tdp / "wc.json", tdp / "eb.json", tdp / "ec.json"
            pwb.write_text(json.dumps(w_base), encoding="utf-8")
            pwc.write_text(json.dumps(w_cand), encoding="utf-8")
            peb.write_text(json.dumps(ex_b), encoding="utf-8")
            pec.write_text(json.dumps(ex_c), encoding="utf-8")
            r_pre = subprocess.run(
                [sys.executable, str(THIS_DIR / "eval_iq.py"), "--compare", str(pwb), str(pwc), "--exif-audit", str(peb), str(pec), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_pre.returncode, 2, r_pre.stdout + r_pre.stderr)
            self.assertIn("EXIF_P3_LOST", r_pre.stdout)

            # 3) Synthetic verifier with `{all,serial}` choice auto-discovered by fleet_dashboard
            srepo = tdp / "srepo"
            (srepo / "scripts").mkdir(parents=True)
            (srepo / "scripts" / "verify_sertest_live.py").write_text(
                "import argparse, json\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--offline-fixture', choices=('all', 'serial'))\n"
                "a = ap.parse_args()\n"
                "sch = 'nx789j.sertest.serial.v1' if a.offline_fixture == 'serial' else 'nx789j.sertest.verify.v1'\n"
                "print(json.dumps({'schema': sch, 'verdict': 'PASS', 'readonly': True, 'checks_passed': 7, 'checks_failed': 0}))\n",
                encoding="utf-8",
            )
            jobs = fd.discover_offline_ci_jobs(srepo)
            self.assertEqual({j["tag"] for j in jobs}, {"scripts/verify_sertest_live.py:all", "scripts/verify_sertest_live.py:serial"})

    @unittest.skipUnless(HAS_NUMPY_PIL, "requires numpy and pillow")
    def test_65_wave_pipeline_exif_audit_require_p3_dashboard_and_regression(self) -> None:
        hdr = bytearray(128)
        hdr[36:40] = b"acsp"
        utf16_p3 = "Display P3".encode("utf-16-be")
        mluc_p3 = b"mluc\x00\x00\x00\x00" + (1).to_bytes(4, "big") + (12).to_bytes(4, "big") + b"enUS" + len(utf16_p3).to_bytes(4, "big") + (28).to_bytes(4, "big") + utf16_p3
        p3_icc = bytes(hdr) + (1).to_bytes(4, "big") + b"desc" + (144).to_bytes(4, "big") + len(mluc_p3).to_bytes(4, "big") + mluc_p3

        desc_srgb = b"sRGB IEC61966-2.1\x00"
        dtag_srgb = b"desc\x00\x00\x00\x00" + len(desc_srgb).to_bytes(4, "big") + desc_srgb
        srgb_icc = bytes(hdr) + (1).to_bytes(4, "big") + b"desc" + (144).to_bytes(4, "big") + len(dtag_srgb).to_bytes(4, "big") + dtag_srgb

        ex_full = Image.Exif()
        ex_full[0x010F] = "Apple"; ex_full[0x0110] = "iPhone 17 Pro"; ex_full[0x0112] = 1
        sf = ex_full.get_ifd(0x8769)
        sf[0x9003] = "2026:12:07 06:30:00"; sf[0xA434] = "iPhone 17 Pro back camera"
        sf[0x920A] = 6.765; sf[0xA405] = 24; sf[0x829D] = 1.78; sf[0x829A] = 1.0 / 60.0; sf[0x8827] = 160

        ex_bad = Image.Exif()
        ex_bad[0x010F] = "Apple"; ex_bad[0x0110] = "iPhone 17 Pro"

        scene = _make_slanted_edge_scene(256, 256)
        with tempfile.TemporaryDirectory(prefix="test_wp_exif_") as td:
            tdp = pathlib.Path(td)
            p_ref = tdp / "stock_1x.jpg"
            w1_dir = tdp / "w1_caps"; w1_dir.mkdir()
            w2_dir = tdp / "w2_caps"; w2_dir.mkdir()
            Image.fromarray(scene).save(p_ref, quality=95, exif=ex_full.tobytes(), icc_profile=p3_icc)
            Image.fromarray(scene).save(w1_dir / "shot_1x.jpg", quality=95, exif=ex_full.tobytes(), icc_profile=p3_icc)
            Image.fromarray(scene).save(w2_dir / "shot_1x.jpg", quality=95, exif=ex_bad.tobytes(), icc_profile=srgb_icc)

            out1 = tdp / "out_w1"
            r1 = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_pipeline.py"),
                    "--wave-dir", str(w1_dir), "--wave-name", "v58-w1", "--out-dir", str(out1),
                    "--ref-1x", str(p_ref), "--no-blind",
                    "--exif-audit", "--require-p3", "--expect-lens", "1x", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
            self.assertTrue((out1 / "exif_audit.json").is_file())
            v1 = json.loads((out1 / "wave_verdict.json").read_text(encoding="utf-8"))
            self.assertTrue(v1["overall_pass"])
            self.assertIsNotNone(v1["exif_audit"])
            self.assertTrue(v1["exif_audit"]["overall_pass"])
            dash1 = (out1 / "dashboard.html").read_text(encoding="utf-8")
            self.assertIn("EXIF &amp; Display P3 Color-Profile Audit", dash1)
            self.assertNotIn("\r", dash1)
            self.assertNotIn("http://", dash1)

            # Wave 2 drops Display P3 & strips EXIF -> MUST fail both EXIF audit & --compare diff (exit 2)!
            out2 = tdp / "out_w2"
            r2 = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_pipeline.py"),
                    "--wave-dir", str(w2_dir), "--wave-name", "v58-w2", "--out-dir", str(out2),
                    "--ref-1x", str(p_ref), "--baseline-json", str(out1 / "wave_verdict.json"),
                    "--no-blind", "--require-p3", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 2, r2.stdout + r2.stderr)
            v2 = json.loads((out2 / "wave_verdict.json").read_text(encoding="utf-8"))
            self.assertFalse(v2["overall_pass"])
            gfs = " ".join(v2["gate_failures"])
            self.assertIn("EXIF_AUDIT_FAIL", gfs)
            self.assertIn("REGRESSION_DIFF_FAIL", gfs)
            rd = json.loads((out2 / "regression_diff.json").read_text(encoding="utf-8"))
            self.assertIn("EXIF_P3_LOST", " ".join(rd["comparisons"][0]["failures"]))

            # Wrong --expect-lens 2x on a 24mm 1x capture MUST exit 2
            r_lens = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_pipeline.py"),
                    "--wave-dir", str(w1_dir), "--wave-name", "v58-lensbad", "--out-dir", str(tdp / "out_lens"),
                    "--no-blind", "--expect-lens", "2x", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_lens.returncode, 2, r_lens.stdout + r_lens.stderr)

    def test_66_fleet_export_bundle_two_waves_auto_diff_trend_and_sha256sums(self) -> None:
        import fleet_dashboard as fd

        green_in, _, _ = fd._make_offline_fleet_fixtures()
        with tempfile.TemporaryDirectory(prefix="test_fleet_bundle_") as td:
            tdp = pathlib.Path(td)
            d1 = tdp / "in_w1"; d1.mkdir()
            d2 = tdp / "in_w2"; d2.mkdir()
            for idx, (tag, payload) in enumerate(green_in[:5]):
                (d1 / f"{idx:02d}_{tag}.json").write_text(json.dumps(payload), encoding="utf-8")
            for idx, (tag, payload) in enumerate(green_in):
                fname = "wave_verdict.json" if "wave_name" in payload else f"{idx:02d}_{tag}.json"
                sub = d2 / f"{idx:02d}_{tag}"; sub.mkdir()
                (sub / fname).write_text(json.dumps(payload), encoding="utf-8")

            bdir = tdp / "morning_bundle"
            # Wave 1 export (baseline)
            r1 = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-dir", str(d1), "--wave-name", "v58-w1",
                    "--export-bundle", str(bdir), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
            m1 = json.loads((bdir / "bundle_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m1["schema"], "nx789j.fleet.bundle.v1")
            self.assertEqual(m1["waves_in_trend"], 1)
            self.assertIsNone(m1["diff_verdict"])
            ok1, err1 = fd.verify_bundle_checksums(bdir)
            self.assertTrue(ok1, err1)

            # Wave 2 export into same bundle dir -> auto-picks v58-w1 as baseline for diff & 2-wave trend!
            r2 = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-dir", str(d2), "--wave-name", "v58-w2",
                    "--export-bundle", str(bdir), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            m2 = json.loads((bdir / "bundle_manifest.json").read_text(encoding="utf-8"))
            self.assertTrue(m2["overall_pass"])
            self.assertEqual(m2["prev_wave"], "v58-w1")
            self.assertEqual(m2["diff_verdict"], "PASS")
            self.assertEqual(m2["waves_in_trend"], 2)
            for req_f in (
                "fleet_dashboard.html", "fleet_summary.md", "fleet_summary.json",
                "fleet_diff.html", "fleet_diff.md", "fleet_diff.json",
                "fleet_trend.html", "fleet_trend.md", "fleet_trend.csv", "fleet_trend.json",
                "bundle_manifest.json", "SHA256SUMS.txt",
            ):
                fp = bdir / req_f
                self.assertTrue(fp.is_file(), f"Missing bundle artifact: {req_f}")
                raw = fp.read_bytes()
                self.assertNotIn(b"\r", raw, f"CR found in {req_f}")
                if req_f.endswith(".html"):
                    txt = raw.decode("utf-8")
                    self.assertNotIn("http://", txt)
                    self.assertNotIn("https://", txt)

            ok2, err2 = fd.verify_bundle_checksums(bdir)
            self.assertTrue(ok2, err2)

            # Tamper 1 byte -> verify_bundle_checksums MUST catch it!
            (bdir / "fleet_summary.md").write_text("TAMPERED\n", encoding="utf-8", newline="\n")
            ok_t, err_t = fd.verify_bundle_checksums(bdir)
            self.assertFalse(ok_t)
            self.assertTrue(any("SHA256_MISMATCH:fleet_summary.md" in e for e in err_t))

    def test_67_fleet_export_bundle_regression_prev_fleet_exit2(self) -> None:
        import fleet_dashboard as fd

        prev_fleet = {
            "schema": "nx789j.fleet.dashboard.v1", "wave_name": "v58-prev", "verdict": "PASS",
            "overall_pass": True, "safety_invariants_ok": True,
            "counts": {"subsystems_total": 2, "subsystems_pass": 2, "subsystems_warn": 0, "subsystems_fail": 0, "p0_critical": 0, "p1_high": 0, "p2_medium": 0},
            "subsystems": [
                {"key": "cam_live", "name": "Camera", "status": "PASS", "checks_passed": 65, "checks_failed": 0, "safety_breaches": []},
                {"key": "fan", "name": "Fan", "status": "PASS", "checks_passed": 134, "checks_failed": 0, "safety_breaches": []},
            ],
        }
        cur_cam = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 65, "checks_failed": 0}
        # Fan missing vs prev_fleet -> regression!
        with tempfile.TemporaryDirectory(prefix="test_fleet_breg_") as td:
            tdp = pathlib.Path(td)
            p_prev = tdp / "prev.json"; p_prev.write_text(json.dumps(prev_fleet), encoding="utf-8")
            p_cam = tdp / "cam.json"; p_cam.write_text(json.dumps(cur_cam), encoding="utf-8")
            bdir = tdp / "reg_bundle"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--input", str(p_cam), "--wave-name", "v58-cur",
                    "--prev-fleet", str(p_prev), "--export-bundle", str(bdir),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            man = json.loads((bdir / "bundle_manifest.json").read_text(encoding="utf-8"))
            self.assertFalse(man["overall_pass"])
            self.assertEqual(man["diff_verdict"], "REGRESSED")
            ok_s, err_s = fd.verify_bundle_checksums(bdir)
            self.assertTrue(ok_s, err_s)

    def test_68_fleet_export_bundle_run_all_offline_ci_and_fixture_e2e(self) -> None:
        import fleet_dashboard as fd

        r_fix = subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--offline-fixture", "all"], capture_output=True, text=True)
        self.assertEqual(r_fix.returncode, 0, r_fix.stdout + r_fix.stderr)
        self.assertEqual(json.loads(r_fix.stdout)["checks"].get("morning_bundle_export_and_sha256"), "PASS")

        with tempfile.TemporaryDirectory(prefix="test_fleet_ci_bundle_") as td:
            bdir = pathlib.Path(td) / "ci_morning"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--run-all-offline-ci", "--repo-root", str(THIS_DIR.parents[1]),
                    "--wave-name", "v58-ci-e2e", "--export-bundle", str(bdir),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            man = json.loads((bdir / "bundle_manifest.json").read_text(encoding="utf-8"))
            self.assertTrue(man["overall_pass"])
            self.assertGreaterEqual(man["subsystems_pass"], 2)
            ok_s, err_s = fd.verify_bundle_checksums(bdir)
            self.assertTrue(ok_s, err_s)

    def test_69_verify_cam_live_compare_diff_all_and_cli_exit2(self) -> None:
        import verify_cam_live as vcl

        # 1) --offline-fixture diff-all
        r_all = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "diff-all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_all.returncode, 0, r_all.stdout + r_all.stderr)
        da = json.loads(r_all.stdout)
        self.assertEqual(da["schema"], "nx789j.cam.diff.v1")
        self.assertEqual(da["verdict"], "PASS")
        self.assertEqual(da["checks_failed"], 0)
        self.assertEqual(set(da["negative_guards"].values()), {"CAUGHT"})

        # 2) CLI --compare PASS (improved NEON/M3/M4 diag) & REGRESSED (exit 2)
        p, s, ps, c, lg, prof = vcl._make_fixture("post-capture")
        good_diag = json.dumps({"status": 0, "neon_enabled": True, "m3_ready": True, "m4_ready": True, "resident_threads": 0})
        bad_diag = json.dumps({"status": 0, "neon_enabled": False, "m3_ready": True, "m4_ready": False, "resident_threads": 3})
        b_no_diag = vcl.verify_camera_live(p, s, ps, c, lg, expect_profile=prof)
        c_good = vcl.verify_camera_live(p, s, ps, c, lg, expect_profile=prof, diag_json_text=good_diag)
        c_bad = vcl.verify_camera_live(p, s, ps, c, lg, expect_profile=prof, diag_json_text=bad_diag)

        with tempfile.TemporaryDirectory(prefix="test_vcl_cmp_") as td:
            tdp = pathlib.Path(td)
            pb, pcg, pcb = tdp / "base.json", tdp / "cand_good.json", tdp / "cand_bad.json"
            pb.write_text(json.dumps(b_no_diag), encoding="utf-8")
            pcg.write_text(json.dumps(c_good), encoding="utf-8")
            pcb.write_text(json.dumps(c_bad), encoding="utf-8")
            h_ok, m_ok = tdp / "diff_ok.html", tdp / "diff_ok.md"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_live.py"),
                    "--compare", str(pb), str(pcg),
                    "--report-html", str(h_ok), "--report-md", str(m_ok),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            j_ok = json.loads(r_ok.stdout)
            self.assertTrue(j_ok["overall_pass"])
            self.assertTrue(any("DIAG_NEON_ENABLED" in x for x in j_ok["improvements"]))
            h_txt = h_ok.read_text(encoding="utf-8")
            self.assertNotIn("\r", h_txt)
            self.assertNotIn("http://", h_txt)
            self.assertNotIn("https://", h_txt)
            self.assertIn("<svg ", h_txt)
            self.assertIn("Improvements", h_txt)
            self.assertIn("Cross-Wave Diff", m_ok.read_text(encoding="utf-8"))

            r_bad = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--compare", str(pcg), str(pcb)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)
            j_bad = json.loads(r_bad.stdout)
            self.assertEqual(j_bad["verdict"], "REGRESSED")
            self.assertTrue(any("CAM3AD_DIAG_REGRESSED" in b for b in j_bad["blocking_reasons"]))

    def test_70_fleet_verify_bundle_clean_and_all_tamper_guards(self) -> None:
        import fleet_dashboard as fd

        green_in, _, _ = fd._make_offline_fleet_fixtures()
        f_ok = fd.build_fleet_summary(green_in)
        with tempfile.TemporaryDirectory(prefix="test_fleet_vb_") as td:
            tdp = pathlib.Path(td)
            bdir = tdp / "bundle_clean"
            fd.export_morning_bundle(f_ok, bdir, wave_name="v58-w23")
            m_out = tdp / "vb.md"
            r0 = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--verify-bundle", str(bdir), "--require-pass", "--md-out", str(m_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r0.returncode, 0, r0.stdout + r0.stderr)
            v0 = json.loads(r0.stdout)
            self.assertEqual(v0["schema"], "nx789j.fleet.bundle_verify.v1")
            self.assertTrue(v0["overall_pass"])
            self.assertEqual(v0["checks_passed"], 8)
            self.assertIn("Morning Bundle Integrity Audit", m_out.read_text(encoding="utf-8"))

            # Tamper 1: Rogue untracked file
            b_rogue = tdp / "bundle_rogue"
            fd.export_morning_bundle(f_ok, b_rogue, wave_name="v58-w23")
            (b_rogue / "rogue.txt").write_text("injected\n", encoding="utf-8", newline="\n")
            r1 = subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(b_rogue)], capture_output=True, text=True)
            self.assertEqual(r1.returncode, 2)
            self.assertTrue(any("no_untracked_files_in_bundle" in f for f in json.loads(r1.stdout)["failures"]))

            # Tamper 2: CRLF injected into text artifact
            b_crlf = tdp / "bundle_crlf"
            fd.export_morning_bundle(f_ok, b_crlf, wave_name="v58-w23")
            (b_crlf / "fleet_summary.md").write_bytes((b_crlf / "fleet_summary.md").read_bytes().replace(b"\n", b"\r\n"))
            r2 = subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(b_crlf)], capture_output=True, text=True)
            self.assertEqual(r2.returncode, 2)
            self.assertTrue(any("pure_lf_all_text_artifacts" in f for f in json.loads(r2.stdout)["failures"]))

            # Tamper 3: <script> + external URL injected into HTML
            b_xss = tdp / "bundle_xss"
            fd.export_morning_bundle(f_ok, b_xss, wave_name="v58-w23")
            html_p = b_xss / "fleet_dashboard.html"
            html_p.write_text(html_p.read_text(encoding="utf-8") + "<script>alert(1)</script>https://evil.example\n", encoding="utf-8", newline="\n")
            r3 = subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(b_xss)], capture_output=True, text=True)
            self.assertEqual(r3.returncode, 2)
            fails3 = " ".join(json.loads(r3.stdout)["failures"])
            self.assertIn("html_zero_external_urls_and_scripts", fails3)
            self.assertIn("sha256sums_and_manifest_verified", fails3)

    def test_71_fleet_subsystem_diff_v1_aggregation_and_xss_escape(self) -> None:
        import verify_cam_live as vcl

        p, s, ps, c, lg, prof = vcl._make_fixture("post-capture")
        cam_rep = vcl.verify_camera_live(p, s, ps, c, lg, expect_profile=prof)
        cam_diff_ok = vcl.compare_camera_reports(cam_rep, cam_rep)
        store_diff_ok = {
            "schema": "nx789j.store.diff.v1", "verdict": "PASS", "overall_pass": True,
            "readonly": True, "checks_passed": 8, "checks_failed": 0, "blocking_reasons": [], "improvements": ["GATE2B_FASTER"],
        }
        bb_diff_bad = {
            "schema": "nx789j.baseband.diff.v1", "verdict": "REGRESSED", "overall_pass": False,
            "readonly": True, "checks_passed": 5, "checks_failed": 1,
            "blocking_reasons": ["LUN5_BREACH <script>d()</script>"],
        }

        with tempfile.TemporaryDirectory(prefix="test_fleet_sdiff_") as td:
            tdp = pathlib.Path(td)
            fdir = tdp / "in_ok"; fdir.mkdir()
            (fdir / "cam_live.json").write_text(json.dumps(cam_rep), encoding="utf-8")
            (fdir / "cam_diff.json").write_text(json.dumps(cam_diff_ok), encoding="utf-8")
            (fdir / "store_diff.json").write_text(json.dumps(store_diff_ok), encoding="utf-8")
            h_ok, j_ok = tdp / "ok.html", tdp / "ok.json"
            r_ok = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--fleet-dir", str(fdir), "--html-out", str(h_ok), "--json-out", str(j_ok), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            fj_ok = json.loads(j_ok.read_text(encoding="utf-8"))
            self.assertEqual(fj_ok["counts"]["diffs_pass"], 2)
            self.assertIn("Cross-Wave Subsystem Diff Gates", h_ok.read_text(encoding="utf-8"))

            # Add regressed diff with XSS + LUN5 -> MUST exit 2 & escape XSS!
            (fdir / "bb_diff.json").write_text(json.dumps(bb_diff_bad), encoding="utf-8")
            h_bad, j_bad = tdp / "bad.html", tdp / "bad.json"
            r_bad = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--fleet-dir", str(fdir), "--html-out", str(h_bad), "--json-out", str(j_bad), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)
            fj_bad = json.loads(j_bad.read_text(encoding="utf-8"))
            self.assertEqual(fj_bad["counts"]["diffs_regressed"], 1)
            self.assertTrue(any(a["severity"] == "P0_CRITICAL" and a["code"] == "BASEBAND_DIFF_REGRESSED" for a in fj_bad["action_items"]))
            hb = h_bad.read_text(encoding="utf-8")
            self.assertNotIn("<script>d()</script>", hb)
            self.assertIn("&lt;script&gt;d()&lt;/script&gt;", hb)

    def test_72_fleet_store_first_class_normalizer_and_pii_guard(self) -> None:
        import fleet_dashboard as fd

        for sch, key in (
            ("nx789j.store.verify.v1", "store"),
            ("nx789j.store.series.v1", "store_series"),
            ("nx789j.store.serial.v1", "store_serial"),
        ):
            n = fd.normalize_subsystem_verdict({"schema": sch, "verdict": "PASS", "readonly": True, "zero_pii_ok": True, "checks_passed": 14, "checks_failed": 0})
            self.assertEqual(n["key"], key)
            self.assertEqual(n["status"], "PASS")
            self.assertIn("zero_pii=True", n["highlight"])

        f_pii = fd.build_fleet_summary([
            ("store", {"schema": "nx789j.store.verify.v1", "verdict": "PASS", "readonly": True, "zero_pii_ok": False, "checks_passed": 10, "checks_failed": 0}),
        ])
        self.assertEqual(f_pii["verdict"], "FAIL")
        self.assertFalse(f_pii["safety_invariants_ok"])
        self.assertTrue(any("PII_LEAK_DETECTED" in a["code"] and a["severity"] == "P0_CRITICAL" for a in f_pii["action_items"]))

    def test_73_verify_cam_live_com7_real_hot_py_run_contract_and_ps_fallback(self) -> None:
        import verify_cam_live as vcl

        # Confirm all 6 READONLY_*_CMD strings pass strict readonly guard
        for cmd in (
            vcl.READONLY_PING_CMD, vcl.READONLY_STATS_CMD, vcl.READONLY_PS_CMD,
            vcl.READONLY_CRASH_CMD, vcl.READONLY_LOG_CMD, vcl.READONLY_DIAG_JSON_CMD,
        ):
            vcl.assert_readonly_command(cmd)
            self.assertIn("export PATH=", cmd)

        ping, stats, ps, crashes, log, _ = vcl._make_fixture("post-capture")
        diag = json.dumps({"status": 0, "neon_enabled": True, "m3_ready": True, "m4_ready": True, "resident_threads": 0})

        # Strict mock mirroring `scripts/host/hot.py` (ONLY `run` and `ps`, NO `exec`, appends `[exit=0]`)
        mock_src = (
            "import argparse, json, sys\n"
            "ap = argparse.ArgumentParser()\n"
            "ap.add_argument('--port')\n"
            "sub = ap.add_subparsers(dest='sub', required=True)\n"
            "pr = sub.add_parser('run')\n"
            "pr.add_argument('cmd', nargs=argparse.REMAINDER)\n"
            "sub.add_parser('ps')\n"
            "args = ap.parse_args()\n"
            f"PING = {ping!r}\n"
            f"STATS = {stats!r}\n"
            f"DIAG = {diag!r}\n"
            f"LOG = {log!r}\n"
            "if args.sub == 'ps':\n"
            "    print('312 /redwood/bin/cam3ad')\n"
            "    print('418 /usr/libexec/cameracaptured')\n"
            "    sys.exit(0)\n"
            "assert len(args.cmd) >= 3 and args.cmd[0] == '/var/jb/usr/bin/sh' and args.cmd[1] == '-c', f'Bad run argv: {args.cmd}'\n"
            "c = args.cmd[2]\n"
            "if '--ping' in c:\n"
            "    sys.stdout.write(PING)\n"
            "elif '--diag-json' in c:\n"
            "    sys.stdout.write(DIAG + '\\n')\n"
            "elif 'hw.nx789j_cam_stats' in c:\n"
            "    sys.stdout.write(STATS)\n"
            "elif 'ps aux' in c:\n"
            "    pass  # force fallback to native `hot.py ps`!\n"
            "elif 'CrashReporter' in c:\n"
            "    pass\n"
            "elif 'tail -n' in c:\n"
            "    sys.stdout.write(LOG)\n"
            "print('[exit=0]')\n"
        )
        with tempfile.TemporaryDirectory(prefix="test_vcl_hotrun_") as td:
            mock_hot = pathlib.Path(td) / "mock_hot.py"
            mock_hot.write_text(mock_src, encoding="utf-8", newline="\n")
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_live.py"),
                    "--com7", "COM7", "--hot-py", str(mock_hot),
                    "--probe-diag-json", "--expect-profile", "post-capture",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            out = json.loads(r.stdout)
            self.assertEqual(out["verdict"], "PASS", out)
            self.assertTrue(out["parsed"]["ping"]["ok_banner"])
            self.assertTrue(out["parsed"]["processes"]["cam3ad_alive"])
            self.assertTrue(out["parsed"]["processes"]["cameracaptured_alive"])
            self.assertTrue(out["parsed"]["diag_json"]["neon_enabled"])
            self.assertEqual(out["parsed"]["diag_json"]["resident_threads"], 0)

    def test_74_fleet_offline_ci_include_diffs_and_first_class_serial_meta(self) -> None:
        import fleet_dashboard as fd

        # 1) First-class efsgate_serial & usbnfc_serial metadata
        for sch, key in (
            ("nx789j.efsgate.serial.v1", "efsgate_serial"),
            ("nx789j.usbnfc.serial.v1", "usbnfc_serial"),
        ):
            n = fd.normalize_subsystem_verdict({"schema": sch, "verdict": "PASS", "readonly": True, "checks_passed": 8, "checks_failed": 0})
            self.assertEqual(n["key"], key)
            self.assertEqual(n["status"], "PASS")

        # 2) --run-all-offline-ci --include-diffs + --export-bundle + --verify-bundle
        with tempfile.TemporaryDirectory(prefix="test_fleet_incdiffs_") as td:
            tdp = pathlib.Path(td)
            repo = tdp / "repo"
            (repo / "scripts").mkdir(parents=True)
            (repo / "scripts" / "verify_d1_live.py").write_text(
                "import argparse, json\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--offline-fixture', choices=('all', 'diff-all'))\n"
                "a = ap.parse_args()\n"
                "sch = 'nx789j.d1.diff.v1' if a.offline_fixture == 'diff-all' else 'nx789j.d1.verify.v1'\n"
                "print(json.dumps({'schema': sch, 'verdict': 'PASS', 'overall_pass': True, 'readonly': True, 'checks_passed': 12, 'checks_failed': 0}))\n",
                encoding="utf-8",
            )
            (repo / "scripts" / "verify_d2_live.py").write_text(
                "import argparse, json\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--offline-fixture', choices=('all', 'compare-all'))\n"
                "a = ap.parse_args()\n"
                "sch = 'nx789j.d2.compare.v1' if a.offline_fixture == 'compare-all' else 'nx789j.d2.verify.v1'\n"
                "print(json.dumps({'schema': sch, 'verdict': 'PASS', 'overall_pass': True, 'readonly': True, 'checks_passed': 9, 'checks_failed': 0}))\n",
                encoding="utf-8",
            )
            bdir = tdp / "bundle_diffs"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--run-all-offline-ci", "--include-diffs", "--repo-root", str(repo),
                    "--wave-name", "v58-w24", "--export-bundle", str(bdir), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            man = json.loads((bdir / "bundle_manifest.json").read_text(encoding="utf-8"))
            tr = json.loads((bdir / "fleet_trend.json").read_text(encoding="utf-8"))
            self.assertEqual(man["diffs_pass"], 2)
            self.assertEqual(man["diffs_total"], 2)
            self.assertEqual(tr["latest_diffs_pass"], 2)
            self.assertIn("diffs_pass", (bdir / "fleet_trend.csv").read_text(encoding="utf-8").splitlines()[0])
            rv = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(bdir), "--require-pass"],
                capture_output=True, text=True,
            )
            self.assertEqual(rv.returncode, 0, rv.stdout + rv.stderr)

    def test_75_eval_iq_compare_batch_all_6_modalities_pass_and_html(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_cmp_batch_ok_") as td:
            tdp = pathlib.Path(td)
            bdir, cdir = tdp / "wave_base", tdp / "wave_cand"
            bdir.mkdir(); cdir.mkdir()
            ex_good = {"mode": "exif_audit", "overall_pass": True, "mean_exif_score_10": 10.0, "files": [{"filename": "1x.heic", "make": "Apple", "model": "iPhone 17 Pro", "lens_model": "back", "focal_length_mm": 6.77, "focal_length_35mm": 24.0, "f_number": 1.78, "exposure_time_s": 0.016, "iso": 160, "datetime": "2026:12:07 07:00:00", "color_profile": "Display P3", "is_display_p3": True, "exif_score_10": 10.0, "failures": []}]}
            base_files = {
                "eval_1x.json": {"reference": "Stock", "samples": [{"label": "Stock", "parity_score_10": 10.0}, {"label": "iOS", "delta_ev_lin_mean": -0.10, "shadow_cast_norm": 1.4, "mtf50_center": 0.42, "noise_sigma_y": 1.0, "parity_score_10": 9.10}]},
                "multicam.json": {"mode": "multicam", "overall_pass": True, "multicam_score_10": 9.20, "failures": []},
                "video_audit.json": {"mode": "video", "overall_pass": True, "video_score_10": 9.30, "drop_pct": 0.0, "freeze_pct": 0.0, "af_hunting_cycles": 0, "failures": []},
                "portrait.json": {"mode": "portrait", "overall_pass": True, "portrait_score_10": 9.10, "edge_halo_width_px": 2.0, "failures": []},
                "raw_audit.json": {"mode": "raw_audit", "overall_pass": True, "raw_score_10": 9.50, "defect_cluster_count": 0, "failures": []},
                "exif_audit.json": ex_good,
            }
            cand_files = json.loads(json.dumps(base_files))
            cand_files["eval_1x.json"]["samples"][1]["parity_score_10"] = 9.45
            cand_files["multicam.json"]["multicam_score_10"] = 9.55
            for fn, obj in base_files.items():
                (bdir / fn).write_text(json.dumps(obj), encoding="utf-8")
            for fn, obj in cand_files.items():
                (cdir / fn).write_text(json.dumps(obj), encoding="utf-8")

            h_out, m_out, j_out = tdp / "batch.html", tdp / "batch.md", tdp / "batch.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--compare-batch", str(bdir), str(cdir), "--require-p3",
                    "--html-out", str(h_out), "--md-out", str(m_out), "--json-out", str(j_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            bj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(bj["schema"], "nx789j.cam_iq.compare_batch.v1")
            self.assertTrue(bj["overall_pass"])
            self.assertEqual(bj["summary"]["modalities_compared"], 6)
            self.assertGreaterEqual(bj["summary"]["improved"], 2)
            h_txt = h_out.read_text(encoding="utf-8")
            self.assertNotIn("\r", h_txt)
            self.assertNotIn("http://", h_txt)
            self.assertNotIn("https://", h_txt)
            self.assertIn("<svg ", h_txt)

    def test_76_eval_iq_compare_batch_catches_regressions_missing_and_xss_exit2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_cmp_batch_bad_") as td:
            tdp = pathlib.Path(td)
            bdir, cdir = tdp / "wave_base", tdp / "wave_cand"
            bdir.mkdir(); cdir.mkdir()
            (bdir / "video_audit.json").write_text(json.dumps({"mode": "video", "overall_pass": True, "video_score_10": 9.4, "drop_pct": 0.0, "freeze_pct": 0.0, "af_hunting_cycles": 0, "failures": []}), encoding="utf-8")
            (bdir / "portrait.json").write_text(json.dumps({"mode": "portrait", "overall_pass": True, "portrait_score_10": 9.2, "edge_halo_width_px": 2.0, "failures": []}), encoding="utf-8")
            (bdir / "raw_audit.json").write_text(json.dumps({"mode": "raw_audit", "overall_pass": True, "raw_score_10": 9.5, "defect_cluster_count": 0, "failures": []}), encoding="utf-8")
            (bdir / "exif_audit.json").write_text(json.dumps({"mode": "exif_audit", "overall_pass": True, "mean_exif_score_10": 10.0, "files": [{"filename": "1x.heic", "make": "Apple", "model": "iPhone 17 Pro", "lens_model": "back", "focal_length_mm": 6.77, "focal_length_35mm": 24.0, "f_number": 1.78, "exposure_time_s": 0.016, "iso": 160, "datetime": "2026:12:07 07:00:00", "color_profile": "Display P3", "is_display_p3": True, "exif_score_10": 10.0, "failures": []}]}), encoding="utf-8")

            # Candidate regresses video, portrait (with XSS tag), exif_audit (P3 lost), and drops raw_audit!
            (cdir / "video_audit.json").write_text(json.dumps({"mode": "video", "overall_pass": False, "video_score_10": 7.5, "drop_pct": 4.2, "freeze_pct": 2.5, "af_hunting_cycles": 3, "failures": ["FRAME_DROPS"]}), encoding="utf-8")
            (cdir / "portrait.json").write_text(json.dumps({"mode": "portrait", "overall_pass": False, "portrait_score_10": 7.8, "edge_halo_width_px": 8.0, "failures": ["MATTE_HALO <script>cb()</script>"]}), encoding="utf-8")
            (cdir / "exif_audit.json").write_text(json.dumps({"mode": "exif_audit", "overall_pass": False, "mean_exif_score_10": 8.33, "files": [{"filename": "1x.heic", "make": "Apple", "model": "iPhone 17 Pro", "lens_model": "back", "focal_length_mm": 6.77, "focal_length_35mm": 24.0, "f_number": 1.78, "exposure_time_s": 0.016, "iso": 160, "datetime": "2026:12:07 07:00:00", "color_profile": "sRGB", "is_display_p3": False, "exif_score_10": 8.33, "failures": ["MISSING_DISPLAY_P3_PROFILE"]}]}), encoding="utf-8")

            h_out, j_out = tdp / "bad.html", tdp / "bad.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--compare-batch", str(bdir), str(cdir), "--require-p3",
                    "--html-out", str(h_out), "--json-out", str(j_out), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            bj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertFalse(bj["overall_pass"])
            blk = " ".join(bj["blocking_reasons"])
            for tok in ("VIDEO_DROP_PCT", "PORTRAIT_HALO_GROWTH", "MODALITY_MISSING_IN_CANDIDATE", "EXIF_P3_LOST"):
                self.assertIn(tok, blk, f"Missing {tok} in {blk}")
            ht = h_out.read_text(encoding="utf-8")
            self.assertNotIn("<script>cb()</script>", ht)
            self.assertIn("&lt;script&gt;cb()&lt;/script&gt;", ht)

    def test_77_fleet_live_com7_transient_retry_recovery_and_timing_table(self) -> None:
        import fleet_dashboard as fd

        with tempfile.TemporaryDirectory(prefix="test_com7_retry_") as td:
            repo = pathlib.Path(td) / "repo"
            (repo / "scripts").mkdir(parents=True)
            stub = (
                "import argparse\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--com7')\n"
                "ap.add_argument('--hot-py')\n"
                "ap.add_argument('--timeout')\n"
                "ap.add_argument('--json', action='store_true')\n"
                "ap.parse_args()\n"
            )
            (repo / "scripts" / "verify_alpha_live.py").write_text(stub, encoding="utf-8")
            (repo / "scripts" / "verify_beta_live.py").write_text(stub, encoding="utf-8")

            calls: dict = {"alpha": 0, "beta": 0}
            in_flight = 0
            max_in_flight = 0

            def mock_runner(script: pathlib.Path, args: list, wall_timeout: int):
                nonlocal in_flight, max_in_flight
                in_flight += 1
                max_in_flight = max(max_in_flight, in_flight)
                try:
                    if "alpha" in script.name:
                        calls["alpha"] += 1
                        if calls["alpha"] == 1:
                            raise subprocess.TimeoutExpired(cmd=[str(script)], timeout=wall_timeout)
                        if calls["alpha"] == 2:
                            return (1, "", "PermissionError: Access is denied on COM7")
                        return (
                            0,
                            json.dumps({
                                "schema": "nx789j.alpha.verify.v1",
                                "verdict": "PASS",
                                "readonly": True,
                                "checks_passed": 5,
                                "checks_failed": 0,
                            }),
                            "",
                        )
                    calls["beta"] += 1
                    return (
                        1,
                        json.dumps({
                            "schema": "nx789j.beta.verify.v1",
                            "verdict": "FAIL",
                            "readonly": True,
                            "checks_passed": 3,
                            "checks_failed": 1,
                            "failures": ["real_hw_err <script>err()</script>"],
                        }),
                        "",
                    )
                finally:
                    in_flight -= 1

            res, meta = fd.run_live_com7_fleet(
                repo_root=repo,
                port="COM7",
                com7_retries=2,
                inter_job_delay_ms=0,
                runner_fn=mock_runner,
            )
            self.assertEqual(max_in_flight, 1)
            self.assertEqual(len(meta), 2)
            by_tag = {m["tag"]: m for m in meta}
            m_alpha = next(v for k, v in by_tag.items() if "alpha" in k)
            m_beta = next(v for k, v in by_tag.items() if "beta" in k)
            self.assertEqual(m_alpha["verdict"], "PASS")
            self.assertEqual(m_alpha["attempts"], 3)
            self.assertTrue(m_alpha["retried"])
            self.assertEqual(m_alpha["rc"], 0)
            # Real parseable contract FAIL MUST NOT be retried
            self.assertEqual(m_beta["verdict"], "FAIL")
            self.assertEqual(m_beta["attempts"], 1)
            self.assertFalse(m_beta["retried"])
            self.assertEqual(m_beta["rc"], 1)

            fleet = fd.build_fleet_summary(res)
            fleet["live_com7_runs"] = meta
            md = fd.render_fleet_markdown(fleet)
            ht = fd.render_fleet_html(fleet)
            self.assertIn("Live COM7 Sequential Execution Telemetry", md)
            self.assertIn("Live COM7 Sequential Execution Telemetry", ht)
            self.assertIn("verify_alpha_live.py:com7", ht)
            self.assertNotIn("<script>err()</script>", ht)
            self.assertIn("&lt;script&gt;err()&lt;/script&gt;", ht)
            self.assertNotIn("\r", ht)
            self.assertNotIn("http://", ht)
            self.assertNotIn("https://", ht)

    def test_78_fleet_live_com7_hot_py_preflight_resolution_and_missing_reject(self) -> None:
        import fleet_dashboard as fd

        with tempfile.TemporaryDirectory(prefix="test_com7_hotpy_") as td:
            repo = pathlib.Path(td) / "repo"
            (repo / "scripts" / "host").mkdir(parents=True)
            hot_stub = repo / "scripts" / "host" / "hot.py"
            hot_stub.write_text("# stub hot.py\n", encoding="utf-8")
            (repo / "scripts" / "verify_demo_live.py").write_text(
                "import argparse\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--com7')\n"
                "ap.add_argument('--hot-py')\n"
                "ap.add_argument('--json', action='store_true')\n"
                "ap.parse_args()\n",
                encoding="utf-8",
            )
            resolved = fd.resolve_live_hot_py(repo)
            self.assertEqual(resolved, hot_stub)

            seen_args: list = []

            def rec_runner(script: pathlib.Path, args: list, wall_timeout: int):
                seen_args.append(list(args))
                return (0, json.dumps({"schema": "nx789j.demo.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 2, "checks_failed": 0}), "")

            fd.run_live_com7_fleet(repo_root=repo, port="COM7", runner_fn=rec_runner)
            self.assertEqual(len(seen_args), 1)
            self.assertIn("--hot-py", seen_args[0])
            self.assertIn(str(hot_stub), seen_args[0])

            missing = repo / "does_not_exist_hot.py"
            with self.assertRaises(FileNotFoundError):
                fd.resolve_live_hot_py(repo, explicit=missing, require_exists=True)

            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--run-live-com7", "COM7", "--hot-py", str(missing), "--repo-root", str(repo),
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("--hot-py not found", r.stderr)

    def test_79_fleet_camera_batch_diff_v1_ingestion_and_html_md_render(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_fleet_cb_ok_") as td:
            tdp = pathlib.Path(td)
            bdir, cdir, fdir = tdp / "base", tdp / "cand", tdp / "fleet"
            bdir.mkdir(); cdir.mkdir(); fdir.mkdir()
            ex_good = {"mode": "exif_audit", "overall_pass": True, "mean_exif_score_10": 10.0, "files": [{"filename": "1x.heic", "make": "Apple", "model": "iPhone 17 Pro", "lens_model": "back", "focal_length_mm": 6.77, "focal_length_35mm": 24.0, "f_number": 1.78, "exposure_time_s": 0.016, "iso": 160, "datetime": "2026:12:07 07:00:00", "color_profile": "Display P3", "is_display_p3": True, "exif_score_10": 10.0, "failures": []}]}
            base_files = {
                "eval_1x.json": {"reference": "Stock", "samples": [{"label": "Stock", "parity_score_10": 10.0}, {"label": "iOS", "delta_ev_lin_mean": -0.08, "shadow_cast_norm": 1.2, "mtf50_center": 0.43, "noise_sigma_y": 1.0, "parity_score_10": 9.20}]},
                "multicam.json": {"mode": "multicam", "overall_pass": True, "multicam_score_10": 9.30, "failures": []},
                "video_audit.json": {"mode": "video", "overall_pass": True, "video_score_10": 9.40, "drop_pct": 0.0, "freeze_pct": 0.0, "af_hunting_cycles": 0, "failures": []},
                "portrait.json": {"mode": "portrait", "overall_pass": True, "portrait_score_10": 9.15, "edge_halo_width_px": 2.0, "failures": []},
                "raw_audit.json": {"mode": "raw_audit", "overall_pass": True, "raw_score_10": 9.50, "defect_cluster_count": 0, "failures": []},
                "exif_audit.json": ex_good,
            }
            cand_files = json.loads(json.dumps(base_files))
            cand_files["eval_1x.json"]["samples"][1]["parity_score_10"] = 9.55
            for fn, obj in base_files.items():
                (bdir / fn).write_text(json.dumps(obj), encoding="utf-8")
            for fn, obj in cand_files.items():
                (cdir / fn).write_text(json.dumps(obj), encoding="utf-8")

            cb_rep = iq.compare_wave_dirs(bdir, cdir, require_p3=True)
            (fdir / "cam_batch_diff.json").write_text(json.dumps(cb_rep), encoding="utf-8")
            (fdir / "fan_verify.json").write_text(
                json.dumps({"schema": "nx789j.fan.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 10, "checks_failed": 0}),
                encoding="utf-8",
            )

            bun = tdp / "bundle_cb"
            h_out, m_out, j_out = tdp / "f.html", tdp / "f.md", tdp / "f.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-dir", str(fdir), "--wave-name", "v58-w25",
                    "--export-bundle", str(bun),
                    "--html-out", str(h_out), "--md-out", str(m_out), "--json-out", str(j_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            fj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(fj["verdict"], "PASS")
            self.assertEqual(fj["counts"]["cam_batch_compared"], 6)
            self.assertEqual(fj["counts"]["cam_batch_regressed"], 0)
            self.assertEqual(fj["camera_batch_diff"]["schema"], "nx789j.cam_iq.compare_batch.v1")
            self.assertIn("Camera Multi-Modality Cross-Wave Batch Diff", h_out.read_text(encoding="utf-8"))
            self.assertIn("Camera 6-Modality Cross-Wave Batch Diff", m_out.read_text(encoding="utf-8"))
            man = json.loads((bun / "bundle_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(man["camera_batch_verdict"], "PASS")
            self.assertEqual(man["cam_batch_compared"], 6)
            self.assertEqual(man["cam_batch_regressed"], 0)
            rv = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(bun), "--require-pass"],
                capture_output=True, text=True,
            )
            self.assertEqual(rv.returncode, 0, rv.stdout + rv.stderr)

    def test_80_fleet_camera_batch_diff_v1_regression_gate_and_xss_exit2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_fleet_cb_bad_") as td:
            tdp = pathlib.Path(td)
            bdir, cdir, fdir = tdp / "base", tdp / "cand", tdp / "fleet"
            bdir.mkdir(); cdir.mkdir(); fdir.mkdir()
            (bdir / "video_audit.json").write_text(json.dumps({"mode": "video", "overall_pass": True, "video_score_10": 9.4, "drop_pct": 0.0, "freeze_pct": 0.0, "af_hunting_cycles": 0, "failures": []}), encoding="utf-8")
            (bdir / "raw_audit.json").write_text(json.dumps({"mode": "raw_audit", "overall_pass": True, "raw_score_10": 9.5, "defect_cluster_count": 0, "failures": []}), encoding="utf-8")
            # Candidate regresses video with XSS payload and omits raw_audit
            (cdir / "video_audit.json").write_text(json.dumps({"mode": "video", "overall_pass": False, "video_score_10": 7.2, "drop_pct": 4.5, "freeze_pct": 2.0, "af_hunting_cycles": 3, "failures": ["DROP <script>cbd()</script>"]}), encoding="utf-8")

            cb_rep = iq.compare_wave_dirs(bdir, cdir)
            (fdir / "cam_batch_diff.json").write_text(json.dumps(cb_rep), encoding="utf-8")
            (fdir / "fan_verify.json").write_text(
                json.dumps({"schema": "nx789j.fan.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 10, "checks_failed": 0}),
                encoding="utf-8",
            )

            h_out, j_out = tdp / "bad_f.html", tdp / "bad_f.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-dir", str(fdir), "--html-out", str(h_out), "--json-out", str(j_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            fj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(fj["verdict"], "FAIL")
            self.assertFalse(fj["overall_pass"])
            self.assertGreaterEqual(fj["counts"]["cam_batch_regressed"], 2)
            codes = {a["code"] for a in fj["action_items"] if a["severity"] == "P1_HIGH"}
            self.assertIn("CAM_BATCH_VIDEO_REGRESSED", codes)
            self.assertIn("CAM_BATCH_RAW_AUDIT_REGRESSED", codes)
            ht = h_out.read_text(encoding="utf-8")
            self.assertNotIn("<script>cbd()</script>", ht)
            self.assertIn("&lt;script&gt;cbd()&lt;/script&gt;", ht)
            self.assertNotIn("\r", ht)
            self.assertNotIn("http://", ht)
            self.assertNotIn("https://", ht)

    def test_81_verify_cam_live_wave8_diag_json_v1_and_ping_ext_contract(self) -> None:
        import verify_cam_live as vcl

        _, stats, ps, crashes, log, prof = vcl._make_fixture("post-capture")
        ping_ext = (
            "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=2 f3a=480 fpd=460 "
            "neon=1 workers=4 job_pool=1 m3_ready=1 m4_ready=1 resident_threads=0\n"
        )
        diag_good = {
            "schema": "nx789j.cam3ad.diag.v1",
            "readonly": True,
            "status": 0,
            "arch": "arm64",
            "neon_enabled": True,
            "neon_kernels": 6,
            "max_workers": 4,
            "job_pool_supported": True,
            "resident_threads": 0,
            "svm_cache_bytes": 0,
            "ocl_kernels": 32,
            "m3_ready": True,
            "m4_ready": True,
            "jetsam_soft_mb": 384,
            "jetsam_hard_mb": 512,
            "daemon_ping_ok": True,
            "daemon_m3_status_ok": True,
            "daemon_svm_live_kb": 0,
            "daemon_cur_rss_kb": 42000,
            "daemon_mf_shots": 3,
        }
        res_ok = vcl.verify_camera_live(
            ping_ext, stats, ps, crashes, log, expect_profile=prof, diag_json_text=json.dumps(diag_good)
        )
        self.assertEqual(res_ok["verdict"], "PASS", res_ok)
        self.assertEqual(res_ok["parsed"]["ping"]["job_pool"], 1)
        self.assertEqual(res_ok["parsed"]["ping"]["workers"], 4)
        self.assertEqual(res_ok["parsed"]["diag_json"]["schema"], "nx789j.cam3ad.diag.v1")
        self.assertEqual(res_ok["parsed"]["diag_json"]["svm_cache_bytes"], 0)
        self.assertEqual(res_ok["parsed"]["diag_json"]["ocl_kernels"], 32)
        self.assertEqual(res_ok["parsed"]["diag_json"]["jetsam_hard_mb"], 512)
        chk_names = {c["name"] for c in res_ok["checks"]}
        self.assertIn("cam3ad_ping_extended_ready", chk_names)

        # Negative guards: SVM cache leak, job_pool disabled, ocl_kernels<32, low Jetsam, ping thread leak
        for mut in (
            {"svm_cache_bytes": 25165824},
            {"job_pool_supported": False},
            {"ocl_kernels": 16},
            {"jetsam_hard_mb": 256},
            {"neon_kernels": 2},
            {"readonly": False},
        ):
            bad_d = dict(diag_good, **mut)
            r_bad = vcl.verify_camera_live(
                ping_ext, stats, ps, crashes, log, expect_profile=prof, diag_json_text=json.dumps(bad_d)
            )
            self.assertEqual(r_bad["verdict"], "FAIL", f"Should fail for {mut}")
            diff_bad = vcl.compare_camera_reports(res_ok, r_bad)
            self.assertEqual(diff_bad["verdict"], "REGRESSED", f"Diff should catch {mut}")

        r_ping_leak = vcl.verify_camera_live(
            ping_ext.replace("resident_threads=0", "resident_threads=2"),
            stats, ps, crashes, log, expect_profile=prof, diag_json_text=json.dumps(diag_good),
        )
        self.assertEqual(r_ping_leak["verdict"], "FAIL")

    def test_82_verify_cam_live_lazy_idle_3a_compat_and_guards(self) -> None:
        import verify_cam_live as vcl

        _, stats_idle, ps, crashes, log, _ = vcl._make_fixture("boot-idle")
        lazy_ping = (
            "CAM3AD_PING_OK status=0 libs=1 awb=0 aec=0 pdlib=0 sessions=0 f3a=0 fpd=0 "
            "neon=1 workers=4 job_pool=1 m3_ready=1 m4_ready=1 resident_threads=0\n"
        )
        # Healthy before first camera open under both 'any' and 'boot-idle'
        for prof in ("any", "boot-idle"):
            r_ok = vcl.verify_camera_live(lazy_ping, stats_idle, ps, crashes, log, expect_profile=prof)
            self.assertEqual(r_ok["verdict"], "PASS", f"lazy-idle should PASS for {prof}: {r_ok}")
            c3a = next(c for c in r_ok["checks"] if c["name"] == "cam3ad_3a_libs_ready")
            self.assertIn("mode=lazy-idle", c3a["detail"])

        # Strict guards: MUST FAIL if libs=0, sessions>0 with 3A=0, partial 3A init, or streaming profile
        for bad_ping, prof in (
            ("CAM3AD_PING_OK status=0 libs=0 awb=0 aec=0 pdlib=0 sessions=0 f3a=0 fpd=0\n", "boot-idle"),
            ("CAM3AD_PING_OK status=0 libs=1 awb=0 aec=0 pdlib=0 sessions=1 f3a=0 fpd=0\n", "any"),
            ("CAM3AD_PING_OK status=0 libs=1 awb=1 aec=0 pdlib=1 sessions=0 f3a=0 fpd=0\n", "boot-idle"),
            (lazy_ping, "streaming-1x"),
        ):
            r_bad = vcl.verify_camera_live(bad_ping, stats_idle, ps, crashes, log, expect_profile=prof)
            self.assertEqual(r_bad["verdict"], "FAIL", f"Guard missed for {bad_ping!r} / {prof}")

        # Cross-wave diff must NOT false-alarm on valid lazy-idle, but MUST catch libs 1->0
        p_pc, s_pc, ps_pc, cr_pc, lg_pc, prof_pc = vcl._make_fixture("post-capture")
        base_pc = vcl.verify_camera_live(p_pc, s_pc, ps_pc, cr_pc, lg_pc, expect_profile=prof_pc)
        cand_idle = vcl.verify_camera_live(lazy_ping, stats_idle, ps, crashes, log, expect_profile="boot-idle")
        d_idle = vcl.compare_camera_reports(base_pc, cand_idle)
        c_rate = next(c for c in d_idle["checks"] if c["name"] == "diff_frame_and_3a_rate_not_regressed")
        self.assertTrue(c_rate["pass"], c_rate)

        cand_nolibs = vcl.verify_camera_live(
            lazy_ping.replace("libs=1", "libs=0"), stats_idle, ps, crashes, log, expect_profile="boot-idle"
        )
        d_nolibs = vcl.compare_camera_reports(base_pc, cand_nolibs)
        self.assertEqual(d_nolibs["verdict"], "REGRESSED")

    def test_83_fleet_first_class_diff_registry_and_safety_breach_guards(self) -> None:
        import fleet_dashboard as fd

        # 7 first-class diff schemas with diverse PASS verdict tokens (NO_REGRESSION / IMPROVED / PASS)
        diff_inputs = [
            ("efsgate_diff", {"schema": "nx789j.efsgate.diff.v1", "verdict": "PASS", "has_regression": False, "readonly": True, "zero_pii_ok": True, "lun5_touched": False, "boot_b_intact": True, "checks_passed": 32, "checks_failed": 0}),
            ("gpu_diff", {"schema": "nx789j.gpu.diff.v1", "diff_verdict": "NO_REGRESSION", "readonly": True, "checks_passed": 12, "checks_failed": 0}),
            ("sysopt_diff", {"schema": "nx789j.sysopt.diff.v1", "verdict": "IMPROVED", "readonly": True, "checks_passed": 15, "checks_failed": 0, "improvements": ["CMDLINE_SAVED_8B"]}),
            ("btaudio_diff", {"schema": "nx789j.btaudio_iris.diff.v1", "verdict": "PASS", "readonly": True, "checks_passed": 10, "checks_failed": 0}),
            ("usbnfc_diff", {"schema": "nx789j.usbnfc.diff.v1", "verdict": "PASS", "readonly": True, "checks_passed": 14, "checks_failed": 0}),
            ("bb_ul_diff", {"schema": "nx789j.bb_userland.diff.v1", "verdict": "NO_REGRESSION", "readonly": True, "checks_passed": 11, "checks_failed": 0}),
            ("bio_diff", {"schema": "nx789j.bio_gnss.diff.v1", "verdict": "PASS", "readonly": True, "checks_passed": 9, "checks_failed": 0}),
        ]
        f_ok = fd.build_fleet_summary(diff_inputs)
        self.assertEqual(f_ok["verdict"], "PASS", f_ok)
        self.assertTrue(f_ok["safety_invariants_ok"])
        self.assertEqual(f_ok["counts"]["diffs_pass"], 7)
        self.assertEqual(f_ok["counts"]["diffs_regressed"], 0)
        names = {d["domain"]: d["name"] for d in f_ok["subsystem_diffs"]}
        self.assertIn("EFS Gate", names["efsgate"])
        self.assertIn("GPU", names["gpu"])

        # Safety breach inside a diff contract MUST flip safety_invariants_ok=False & emit P0_CRITICAL
        breach_diff = {
            "schema": "nx789j.efsgate.diff.v1",
            "verdict": "PASS",
            "readonly": True,
            "lun5_touched": True,
            "zero_pii_ok": True,
            "checks_passed": 32,
            "checks_failed": 0,
        }
        f_bad = fd.build_fleet_summary([("efsgate_breach", breach_diff)])
        self.assertEqual(f_bad["verdict"], "FAIL")
        self.assertFalse(f_bad["safety_invariants_ok"])
        self.assertEqual(f_bad["counts"]["p0_critical"], 1)
        self.assertIn("LUN5_WRITE_VIOLATION", f_bad["action_items"][0]["detail"])

    def test_84_fleet_live_com7_kpi_summary_html_md_and_bundle_manifest(self) -> None:
        import fleet_dashboard as fd

        lv_runs = [
            {"tag": "scripts/cam_eval/verify_cam_live.py:com7", "schema": "nx789j.cam.verify.v1", "verdict": "PASS", "rc": 0, "attempts": 3, "retried": True, "elapsed_ms": 1420, "error_summary": "ok"},
            {"tag": "userland/cc_fan/verify_cc_fan_live.py:com7", "schema": "nx789j.fan.verify.v1", "verdict": "PASS", "rc": 0, "attempts": 1, "retried": False, "elapsed_ms": 380, "error_summary": "ok"},
            {"tag": "scripts/kernel/verify_mpss_<script>slow()</script>_live.py:com7", "schema": "nx789j.mpss.verify.v1", "verdict": "FAIL", "rc": 124, "attempts": 1, "retried": False, "elapsed_ms": 45000, "error_summary": "live_com7_timeout(>45s) on COM7"},
        ]
        kpi = fd.summarize_live_com7_runs(lv_runs)
        self.assertEqual(kpi["jobs_total"], 3)
        self.assertEqual(kpi["jobs_pass"], 2)
        self.assertEqual(kpi["jobs_fail"], 1)
        self.assertEqual(kpi["jobs_retried"], 1)
        self.assertEqual(kpi["total_retries"], 2)
        self.assertEqual(kpi["timeouts"], 1)
        self.assertEqual(kpi["total_elapsed_ms"], 46800)
        self.assertEqual(kpi["max_elapsed_ms"], 45000)
        self.assertIn("verify_mpss_", kpi["slowest_job"])

        green_in, _, _ = fd._make_offline_fleet_fixtures()
        fleet = fd.build_fleet_summary(green_in)
        fleet["live_com7_runs"] = lv_runs
        fleet["live_com7_summary"] = kpi
        md = fd.render_fleet_markdown(fleet)
        ht = fd.render_fleet_html(fleet)
        self.assertIn("COM7 Run KPI", md)
        self.assertIn("46800 ms", md)
        self.assertIn("Live COM7 Telemetry", ht)
        self.assertIn("retried=1 (retries=2), timeouts=1", ht)
        self.assertNotIn("<script>slow()</script>", ht)
        self.assertIn("&lt;script&gt;slow()&lt;/script&gt;", ht)
        self.assertNotIn("\r", ht)
        self.assertNotIn("http://", ht)
        self.assertNotIn("https://", ht)

        with tempfile.TemporaryDirectory(prefix="test_w26_bundle_") as td:
            bdir = pathlib.Path(td) / "bundle"
            man = fd.export_morning_bundle(fleet=fleet, bundle_dir=bdir, wave_name="v58-w26")
            self.assertEqual(man["live_com7_summary"]["total_elapsed_ms"], 46800)
            self.assertEqual(man["live_com7_summary"]["timeouts"], 1)
            bres = fd.verify_morning_bundle(bdir, require_pass=True)
            self.assertEqual(bres["verdict"], "PASS", bres)

    def test_85_verify_cam_live_adaptive_diag_json_probe_wave8_vs_legacy(self) -> None:
        import verify_cam_live as vcl

        ping_legacy, stats, _, _, log, _ = vcl._make_fixture("post-capture")
        ping_w8 = (
            "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=2 f3a=420 fpd=412 "
            "neon=1 workers=4 job_pool=1 m3_ready=1 m4_ready=1 resident_threads=0\n"
        )
        diag_w8 = json.dumps({
            "schema": "nx789j.cam3ad.diag.v1",
            "readonly": True,
            "status": 0,
            "arch": "arm64",
            "neon_enabled": True,
            "neon_kernels": 6,
            "max_workers": 4,
            "job_pool_supported": True,
            "resident_threads": 0,
            "svm_cache_bytes": 0,
            "ocl_kernels": 32,
            "m3_ready": True,
            "m4_ready": True,
            "jetsam_soft_mb": 384,
            "jetsam_hard_mb": 512,
        })

        def _make_mock(ping_s: str, diag_s: str, forbid_diag: bool = False) -> str:
            return (
                "import argparse, sys\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--port')\n"
                "sub = ap.add_subparsers(dest='sub', required=True)\n"
                "pr = sub.add_parser('run')\n"
                "pr.add_argument('cmd', nargs=argparse.REMAINDER)\n"
                "sub.add_parser('ps')\n"
                "args = ap.parse_args()\n"
                f"PING = {ping_s!r}\n"
                f"STATS = {stats!r}\n"
                f"DIAG = {diag_s!r}\n"
                f"LOG = {log!r}\n"
                f"FORBID_DIAG = {forbid_diag!r}\n"
                "if args.sub == 'ps':\n"
                "    print('312 /redwood/bin/cam3ad')\n"
                "    print('418 /usr/libexec/cameracaptured')\n"
                "    sys.exit(0)\n"
                "c = args.cmd[2]\n"
                "if '--ping' in c:\n"
                "    sys.stdout.write(PING)\n"
                "elif '--diag-json' in c:\n"
                "    assert not FORBID_DIAG, 'Must not invoke --diag-json on legacy cam3ad!'\n"
                "    sys.stdout.write(DIAG)\n"
                "elif 'hw.nx789j_cam_stats' in c:\n"
                "    sys.stdout.write(STATS)\n"
                "elif 'tail -n' in c:\n"
                "    sys.stdout.write(LOG)\n"
                "print('[exit=0]')\n"
            )

        with tempfile.TemporaryDirectory(prefix="test_vcl_adapt_") as td:
            tdp = pathlib.Path(td)
            m_leg = tdp / "mock_legacy.py"
            m_w8 = tdp / "mock_w8.py"
            m_empty = tdp / "mock_empty.py"
            m_leg.write_text(_make_mock(ping_legacy, "", forbid_diag=True), encoding="utf-8")
            m_w8.write_text(_make_mock(ping_w8, diag_w8 + "\n", forbid_diag=False), encoding="utf-8")
            m_empty.write_text(_make_mock(ping_w8, "", forbid_diag=False), encoding="utf-8")

            # 1) Legacy binary without --probe-diag-json: gently skipped without invoking --diag-json
            r1 = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--com7", "COM7", "--hot-py", str(m_leg)],
                capture_output=True, text=True,
            )
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
            j1 = json.loads(r1.stdout)
            self.assertEqual(j1["verdict"], "PASS")
            self.assertEqual(j1["diag_probe_status"], "unsupported_skipped")
            self.assertIsNone(j1["parsed"]["diag_json"])

            # 2) Wave 8+ binary without any extra flag: auto-probes and validates full diag_json v1
            r2 = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--com7", "COM7", "--hot-py", str(m_w8)],
                capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            j2 = json.loads(r2.stdout)
            self.assertEqual(j2["verdict"], "PASS")
            self.assertEqual(j2["diag_probe_status"], "ok")
            self.assertEqual(j2["parsed"]["diag_json"]["ocl_kernels"], 32)
            self.assertEqual(j2["parsed"]["diag_json"]["svm_cache_bytes"], 0)

            # 3) Explicit --no-probe-diag-json disables probe even on Wave 8+
            r3 = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--com7", "COM7", "--hot-py", str(m_w8), "--no-probe-diag-json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r3.returncode, 0, r3.stdout + r3.stderr)
            j3 = json.loads(r3.stdout)
            self.assertEqual(j3["diag_probe_status"], "disabled")
            self.assertIsNone(j3["parsed"]["diag_json"])

            # 4) Explicit --probe-diag-json (strict) fails if diag output is empty
            r4 = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--com7", "COM7", "--hot-py", str(m_empty), "--probe-diag-json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r4.returncode, 1, r4.stdout + r4.stderr)
            j4 = json.loads(r4.stdout)
            self.assertEqual(j4["verdict"], "FAIL")
            self.assertEqual(j4["diag_probe_status"], "required_missing")

    def test_86_verify_cam_live_report_html_md_extended_diag_cards_and_xss(self) -> None:
        import verify_cam_live as vcl

        _, stats, ps, crashes, log, prof = vcl._make_fixture("post-capture")
        ping_ext = (
            "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=1 f3a=420 fpd=412 "
            "neon=1 workers=4 job_pool=1 m3_ready=1 m4_ready=1 resident_threads=0\n"
        )
        diag_xss = json.dumps({
            "schema": "nx789j.cam3ad.diag.v1",
            "readonly": True,
            "status": 0,
            "arch": "arm64<script>dx()</script>",
            "neon_enabled": True,
            "neon_kernels": 6,
            "max_workers": 4,
            "job_pool_supported": True,
            "resident_threads": 0,
            "svm_cache_bytes": 0,
            "ocl_kernels": 32,
            "m3_ready": True,
            "m4_ready": True,
            "jetsam_soft_mb": 384,
            "jetsam_hard_mb": 512,
        })
        res = vcl.verify_camera_live(ping_ext, stats, ps, crashes, log, expect_profile=prof, diag_json_text=diag_xss)
        res["diag_probe_status"] = "ok"
        md = vcl.render_report_markdown(res)
        ht = vcl.render_report_html(res)
        for tok in ("cam3ad Extended", "nx789j.cam3ad.diag.v1", "job_pool=True", "svm_cache=0", "ocl_k=32", "jetsam=384/512MB", "workers=4"):
            self.assertIn(tok, md, f"Missing {tok} in MD")
            self.assertIn(tok, ht, f"Missing {tok} in HTML")
        self.assertNotIn("<script>dx()</script>", ht)
        self.assertIn("&lt;script&gt;dx()&lt;/script&gt;", ht)
        self.assertNotIn("\r", ht)
        self.assertNotIn("http://", ht)
        self.assertNotIn("https://", ht)

    def test_87_fleet_trend_camera_batch_and_live_com7_evolution_csv_html_md(self) -> None:
        import fleet_dashboard as fd

        green_in, _, _ = fd._make_offline_fleet_fixtures()
        f24 = fd.build_fleet_summary(green_in)
        f24["wave_name"] = "v58-wave24"

        f26 = fd.build_fleet_summary(green_in)
        f26["wave_name"] = "v58-wave26"
        f26["camera_batch_diff"] = {"schema": fd.CAM_BATCH_DIFF_SCHEMA, "verdict": "PASS", "overall_pass": True, "modalities": []}
        f26["live_com7_summary"] = {
            "jobs_total": 12, "jobs_pass": 12, "jobs_warn": 0, "jobs_fail": 0,
            "jobs_retried": 1, "total_attempts": 14, "total_retries": 2, "timeouts": 0,
            "total_elapsed_ms": 5200, "max_elapsed_ms": 1100, "slowest_job": "cam",
        }

        f27 = fd.build_fleet_summary(green_in)
        f27["wave_name"] = "v58-wave27"
        f27["camera_batch_diff"] = {"schema": fd.CAM_BATCH_DIFF_SCHEMA, "verdict": "PASS", "overall_pass": True, "modalities": []}
        f27["live_com7_runs"] = [
            {"tag": f"job{i}", "schema": "nx789j.cam.verify.v1", "verdict": "PASS", "rc": 0, "attempts": 1, "retried": False, "elapsed_ms": 220}
            for i in range(14)
        ]

        led = fd.build_fleet_trend_ledger([("v58-wave24", f24), ("v58-wave26", f26), ("v58-wave27", f27)])
        self.assertTrue(led["overall_pass"])
        self.assertEqual(led["latest_camera_batch_verdict"], "PASS")
        self.assertEqual(led["latest_live_com7_pass"], 14)
        self.assertEqual(led["latest_live_com7_total"], 14)
        self.assertEqual(led["latest_live_com7_wall_ms"], 3080)
        self.assertEqual(led["latest_live_com7_retries"], 0)
        self.assertIsNone(led["rows"][0]["camera_batch_verdict"])
        self.assertIsNone(led["rows"][0]["live_com7_wall_ms"])

        csv_txt = fd.format_fleet_trend_csv(led)
        hdr = csv_txt.splitlines()[0]
        for col in ("camera_batch_verdict", "live_com7_pass", "live_com7_total", "live_com7_wall_ms", "live_com7_retries"):
            self.assertIn(col, hdr)
        md = fd.render_fleet_trend_markdown(led)
        ht = fd.render_fleet_trend_html(led)
        self.assertIn("14/14 · 3080ms (r=0)", md)
        self.assertIn("14/14 · 3080ms (r=0)", ht)
        self.assertIn("12/12 · 5200ms (r=2)", ht)
        self.assertNotIn("\r", ht)
        self.assertNotIn("http://", ht)
        self.assertNotIn("https://", ht)

    def test_88_fleet_trend_camera_batch_regression_fails_gate_and_xss(self) -> None:
        import fleet_dashboard as fd

        green_in, _, _ = fd._make_offline_fleet_fixtures()
        f1 = fd.build_fleet_summary(green_in)
        f1["wave_name"] = "v58-wave26"
        f2 = fd.build_fleet_summary(green_in)
        f2["wave_name"] = "v58-wave27<script>tr()</script>"
        f2["camera_batch_diff"] = {"schema": fd.CAM_BATCH_DIFF_SCHEMA, "verdict": "REGRESSED", "overall_pass": False, "modalities": []}

        with tempfile.TemporaryDirectory(prefix="test_trend_cb_bad_") as td:
            tdp = pathlib.Path(td)
            p1, p2 = tdp / "w26.json", tdp / "w27.json"
            h_out, j_out = tdp / "tr.html", tdp / "tr.json"
            p1.write_text(json.dumps(f1), encoding="utf-8")
            p2.write_text(json.dumps(f2), encoding="utf-8")
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-trend", f"v58-wave26={p1}", f"v58-wave27<script>tr()</script>={p2}",
                    "--html-out", str(h_out), "--json-out", str(j_out), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            lj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertFalse(lj["overall_pass"])
            self.assertEqual(lj["verdict"], "REGRESSED")
            self.assertEqual(lj["rows"][-1]["trend_status"], "REGRESSED")
            ht = h_out.read_text(encoding="utf-8")
            self.assertNotIn("<script>tr()</script>", ht)
            self.assertIn("&lt;script&gt;tr()&lt;/script&gt;", ht)
            self.assertNotIn("\r", ht)
            self.assertNotIn("http://", ht)
            self.assertNotIn("https://", ht)

    def test_89_verify_cam_live_wave9_live_m3_memory_watermarks_and_guards(self) -> None:
        import verify_cam_live as vcl

        ping, stats, ps, crashes, log, prof = vcl._make_fixture("post-capture")
        diag_w9 = {
            "schema": "nx789j.cam3ad.diag.v1",
            "readonly": True,
            "status": 0,
            "arch": "arm64",
            "neon_enabled": True,
            "neon_kernels": 11,
            "max_workers": 4,
            "job_pool_supported": True,
            "resident_threads": 0,
            "svm_cache_bytes": 0,
            "ocl_kernels": 32,
            "m3_ready": True,
            "m4_ready": True,
            "jetsam_soft_mb": 384,
            "jetsam_hard_mb": 512,
            "daemon_ping_ok": True,
            "daemon_m3_status_ok": True,
            "daemon_mfnr_ready": 1,
            "daemon_hdr_ready": 1,
            "daemon_udc_ready": 1,
            "daemon_cur_rss_kb": 185000,
            "daemon_svm_live_kb": 0,
            "daemon_mf_shots": 12,
        }
        res_ok = vcl.verify_camera_live(
            ping, stats, ps, crashes, log, expect_profile=prof, diag_json_text=json.dumps(diag_w9)
        )
        self.assertEqual(res_ok["verdict"], "PASS", res_ok)
        chk_names = {c["name"] for c in res_ok["checks"]}
        self.assertIn("cam3ad_diag_live_daemon_memory_ok", chk_names)
        md = vcl.render_report_markdown(res_ok)
        ht = vcl.render_report_html(res_ok)
        self.assertIn("cam3ad live M3", md)
        self.assertIn("rss_kb=185000", md)
        self.assertIn("cam3ad live M3", ht)
        self.assertIn("mf_shots=12", ht)

        # Negative guards: idle SVM leak, RSS > jetsam_soft_mb, M3 capability dropped
        for mut in (
            {"daemon_svm_live_kb": 24576},
            {"daemon_cur_rss_kb": 420000},
            {"daemon_mfnr_ready": 0},
            {"daemon_hdr_ready": 0},
            {"daemon_udc_ready": 0},
        ):
            r_bad = vcl.verify_camera_live(
                ping, stats, ps, crashes, log, expect_profile=prof, diag_json_text=json.dumps(dict(diag_w9, **mut))
            )
            self.assertEqual(r_bad["verdict"], "FAIL", f"Guard missed {mut}")

    def test_90_verify_cam_live_compare_wave9_neon11_improvement_and_rss_spike(self) -> None:
        import verify_cam_live as vcl

        ping, stats, ps, crashes, log, prof = vcl._make_fixture("post-capture")
        d_w8 = {
            "schema": "nx789j.cam3ad.diag.v1", "readonly": True, "status": 0, "arch": "arm64",
            "neon_enabled": True, "neon_kernels": 6, "max_workers": 4, "job_pool_supported": True,
            "resident_threads": 0, "svm_cache_bytes": 0, "ocl_kernels": 32,
            "m3_ready": True, "m4_ready": True, "jetsam_soft_mb": 384, "jetsam_hard_mb": 512,
            "daemon_m3_status_ok": True, "daemon_mfnr_ready": 1, "daemon_hdr_ready": 1, "daemon_udc_ready": 1,
            "daemon_cur_rss_kb": 140000, "daemon_svm_live_kb": 0, "daemon_mf_shots": 4,
        }
        d_w9 = dict(d_w8, neon_kernels=11, daemon_cur_rss_kb=185000, daemon_mf_shots=12)
        base_r = vcl.verify_camera_live(ping, stats, ps, crashes, log, expect_profile=prof, diag_json_text=json.dumps(d_w8))
        cand_r = vcl.verify_camera_live(ping, stats, ps, crashes, log, expect_profile=prof, diag_json_text=json.dumps(d_w9))

        diff_up = vcl.compare_camera_reports(base_r, cand_r)
        self.assertEqual(diff_up["verdict"], "PASS", diff_up)
        self.assertIn("DIAG_NEON_KERNELS(6->11)", diff_up["improvements"])
        self.assertIn("DIAG_WAVE9_NEON_11PLUS(6->11)", diff_up["improvements"])

        # Regressions vs Wave 9 baseline: NEON downgrade, +160MiB RSS spike, SVM leak, HDR lost
        for mut in (
            {"neon_kernels": 6},
            {"daemon_cur_rss_kb": 340000},
            {"daemon_svm_live_kb": 8192},
            {"daemon_hdr_ready": 0},
        ):
            bad_r = vcl.verify_camera_live(
                ping, stats, ps, crashes, log, expect_profile=prof, diag_json_text=json.dumps(dict(d_w9, **mut))
            )
            d_bad = vcl.compare_camera_reports(cand_r, bad_r)
            self.assertEqual(d_bad["verdict"], "REGRESSED", f"Diff missed {mut}")

    def test_91_fleet_live_digest_md_compact_pass_and_attention_items(self) -> None:
        import fleet_dashboard as fd

        green_in, deg_in, _ = fd._make_offline_fleet_fixtures()
        f_ok = fd.build_fleet_summary(green_in)
        f_ok["wave_name"] = "v58-w28"
        f_ok["live_com7_runs"] = [
            {"tag": "scripts/cam_eval/verify_cam_live.py:com7", "schema": "nx789j.cam.verify.v1", "verdict": "PASS", "rc": 0, "attempts": 1, "retried": False, "elapsed_ms": 620, "error_summary": "ok"},
            {"tag": "userland/cc_fan/verify_cc_fan_live.py:com7", "schema": "nx789j.fan.verify.v1", "verdict": "PASS", "rc": 0, "attempts": 2, "retried": True, "elapsed_ms": 940, "error_summary": "ok"},
        ]
        f_ok["live_com7_summary"] = fd.summarize_live_com7_runs(f_ok["live_com7_runs"])

        with tempfile.TemporaryDirectory(prefix="test_digest_") as td:
            bdir = pathlib.Path(td) / "bundle"
            man = fd.export_morning_bundle(fleet=f_ok, bundle_dir=bdir, wave_name="v58-w28")
            self.assertTrue(man["self_verify_ok"])
            self.assertIn("8/8 PASS", man["self_verify_summary"])
            self.assertTrue((bdir / "live_digest.md").is_file())

            dig = fd.render_live_digest_markdown(f_ok, bundle_manifest=man)
            self.assertNotIn("\r", dig)
            self.assertLessEqual(len(dig.splitlines()), 14)
            self.assertIn("COM7 Live KPI", dig)
            self.assertIn("COM7 Clean PASS (1)", dig)
            self.assertIn("[RETRIED-PASS]", dig)
            self.assertIn("0 P0/P1", dig)
            self.assertIn("verify=8/8 PASS", dig)

            bres = fd.verify_morning_bundle(bdir, require_pass=True)
            self.assertEqual(bres["verdict"], "PASS", bres)

        f_bad = fd.build_fleet_summary(deg_in)
        dig_bad = fd.render_live_digest_markdown(f_bad)
        self.assertIn("Blockers (", dig_bad)
        self.assertIn("P0_CRITICAL", dig_bad)

    def test_92_fleet_run_live_com7_and_export_bundle_with_digest_e2e(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_live_bundle_e2e_") as td:
            tdp = pathlib.Path(td)
            repo = tdp / "repo"
            (repo / "scripts" / "host").mkdir(parents=True)
            (repo / "scripts" / "host" / "hot.py").write_text("# stub\n", encoding="utf-8")
            (repo / "scripts" / "verify_cam_mock_live.py").write_text(
                "import argparse, json\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--com7')\n"
                "ap.add_argument('--hot-py')\n"
                "ap.add_argument('--timeout')\n"
                "ap.add_argument('--json', action='store_true')\n"
                "ap.parse_args()\n"
                "print(json.dumps({'schema': 'nx789j.cam.verify.v1', 'verdict': 'PASS', 'readonly': True, 'checks_passed': 14, 'checks_failed': 0}))\n",
                encoding="utf-8",
            )
            (repo / "scripts" / "verify_fan_mock_live.py").write_text(
                "import argparse, json\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--com7')\n"
                "ap.add_argument('--hot-py')\n"
                "ap.add_argument('--timeout')\n"
                "ap.add_argument('--json', action='store_true')\n"
                "ap.parse_args()\n"
                "print(json.dumps({'schema': 'nx789j.fan.verify.v1', 'verdict': 'PASS', 'readonly': True, 'checks_passed': 16, 'checks_failed': 0}))\n",
                encoding="utf-8",
            )
            bdir = tdp / "live_bundle"
            d_md = tdp / "digest.md"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--run-live-com7", "COM7", "--com7-retries", "1", "--inter-job-delay-ms", "0",
                    "--repo-root", str(repo), "--wave-name", "v58-w28-live",
                    "--export-bundle", str(bdir), "--live-digest-md", str(d_md),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("verify=8/8 PASS", r.stdout)
            d_txt = d_md.read_text(encoding="utf-8")
            self.assertNotIn("\r", d_txt)
            self.assertIn("COM7 Live KPI", d_txt)
            self.assertIn("2/2 PASS", d_txt)
            self.assertIn("Signed Bundle", d_txt)
            self.assertIn("verify=8/8 PASS", d_txt)
            man = json.loads((bdir / "bundle_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(man["live_com7_summary"]["jobs_pass"], 2)
            rv = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(bdir), "--require-pass"],
                capture_output=True, text=True,
            )
            self.assertEqual(rv.returncode, 0, rv.stdout + rv.stderr)

    def test_93_verify_cam_live_com7_retries_transient_recovery_and_no_retry_real_fail(self) -> None:
        import verify_cam_live as vcl

        ping, stats, _, _, log, _ = vcl._make_fixture("post-capture")
        bad_stats = stats.replace("live_err=0", "live_err=5")

        with tempfile.TemporaryDirectory(prefix="test_vcl_retry_") as td:
            tdp = pathlib.Path(td)
            state_f = tdp / "ping_cnt.txt"
            mock_hot = tdp / "mock_hot_retry.py"
            mock_hot.write_text(
                "import argparse, pathlib, sys\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--port')\n"
                "sub = ap.add_subparsers(dest='sub', required=True)\n"
                "pr = sub.add_parser('run')\n"
                "pr.add_argument('cmd', nargs=argparse.REMAINDER)\n"
                "sub.add_parser('ps')\n"
                "args = ap.parse_args()\n"
                f"SF = pathlib.Path({str(state_f)!r})\n"
                f"PING = {ping!r}\n"
                f"STATS = {stats!r}\n"
                f"LOG = {log!r}\n"
                "if args.sub == 'ps':\n"
                "    print('312 /redwood/bin/cam3ad')\n"
                "    print('418 /usr/libexec/cameracaptured')\n"
                "    sys.exit(0)\n"
                "c = args.cmd[2]\n"
                "if '--ping' in c:\n"
                "    n = int(SF.read_text()) if SF.exists() else 0\n"
                "    SF.write_text(str(n + 1))\n"
                "    if n == 0:\n"
                "        sys.stderr.write('PermissionError: Access is denied on COM7\\n')\n"
                "        sys.exit(1)\n"
                "    sys.stdout.write(PING)\n"
                "elif 'hw.nx789j_cam_stats' in c:\n"
                "    sys.stdout.write(STATS)\n"
                "elif 'tail -n' in c:\n"
                "    sys.stdout.write(LOG)\n"
                "print('[exit=0]')\n",
                encoding="utf-8",
            )
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_live.py"),
                    "--com7", "COM7", "--hot-py", str(mock_hot),
                    "--com7-retries", "2", "--no-probe-diag-json",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            out = json.loads(r.stdout)
            self.assertEqual(out["verdict"], "PASS")
            self.assertEqual(out["com7_retries_used"], 1)

            # Real contract FAIL (live_err=5 with rc=0) MUST NOT trigger serial retries
            mock_fail = tdp / "mock_hot_fail.py"
            mock_fail.write_text(
                mock_hot.read_text(encoding="utf-8").replace(repr(stats), repr(bad_stats)).replace("if n == 0:", "if False:"),
                encoding="utf-8",
            )
            rf = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_live.py"),
                    "--com7", "COM7", "--hot-py", str(mock_fail),
                    "--com7-retries", "2", "--no-probe-diag-json",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(rf.returncode, 1)
            jf = json.loads(rf.stdout)
            self.assertEqual(jf["verdict"], "FAIL")
            self.assertEqual(jf["com7_retries_used"], 0)

    def test_94_verify_cam_live_export_and_verify_bundle_7checks_and_tamper_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_vcl_bundle_") as td:
            bdir = pathlib.Path(td) / "cam_bundle"
            rexp = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "all", "--export-bundle", str(bdir)],
                capture_output=True, text=True,
            )
            self.assertEqual(rexp.returncode, 0, rexp.stdout + rexp.stderr)
            rv = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--verify-bundle", str(bdir), "--require-pass"],
                capture_output=True, text=True,
            )
            self.assertEqual(rv.returncode, 0, rv.stdout + rv.stderr)
            vj = json.loads(rv.stdout)
            self.assertEqual(vj["schema"], "nx789j.cam.bundle_verify.v1")
            self.assertEqual(vj["checks_passed"], 7)
            self.assertEqual(vj["checks_failed"], 0)

            # 1) 1-byte tamper
            orig_md = (bdir / "cam_report.md").read_bytes()
            (bdir / "cam_report.md").write_bytes(orig_md + b"X")
            rt1 = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--verify-bundle", str(bdir)],
                capture_output=True, text=True,
            )
            self.assertEqual(rt1.returncode, 2)
            self.assertIn("SHA256_MISMATCH", rt1.stdout)
            (bdir / "cam_report.md").write_bytes(orig_md)

            # 2) Rogue untracked file
            rogue = bdir / "rogue.txt"
            rogue.write_text("hi\n", encoding="utf-8")
            rt2 = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--verify-bundle", str(bdir)],
                capture_output=True, text=True,
            )
            self.assertEqual(rt2.returncode, 2)
            self.assertIn("no_untracked_files_in_bundle", rt2.stdout)
            rogue.unlink()

            # 3) CRLF injection
            (bdir / "cam_report.md").write_bytes(orig_md.replace(b"\n", b"\r\n"))
            rt3 = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--verify-bundle", str(bdir)],
                capture_output=True, text=True,
            )
            self.assertEqual(rt3.returncode, 2)
            self.assertIn("pure_lf_all_text_artifacts", rt3.stdout)
            (bdir / "cam_report.md").write_bytes(orig_md)

            # 4) <script> injection
            orig_html = (bdir / "cam_report.html").read_bytes()
            (bdir / "cam_report.html").write_bytes(orig_html + b"<script>x()</script>\n")
            rt4 = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--verify-bundle", str(bdir)],
                capture_output=True, text=True,
            )
            self.assertEqual(rt4.returncode, 2)
            self.assertIn("html_zero_external_urls_and_scripts", rt4.stdout)

    def test_95_fleet_verify_bundle_tree_mixed_fleet_and_subsystem_bundles_pass(self) -> None:
        import fleet_dashboard as fd

        with tempfile.TemporaryDirectory(prefix="test_btree_ok_") as td:
            root = pathlib.Path(td) / "archive_root"
            b_fleet = root / "morning_fleet"
            b_cam = root / "subsystems" / "camera"
            b_mpss = root / "subsystems" / "mpss"

            green_in, _, _ = fd._make_offline_fleet_fixtures()
            f_ok = fd.build_fleet_summary(green_in)
            fd.export_morning_bundle(f_ok, b_fleet, wave_name="v58-w29")

            r_cam = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "all", "--export-bundle", str(b_cam)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_cam.returncode, 0, r_cam.stdout + r_cam.stderr)

            # Generic subsystem signed bundle (e.g. mpss)
            b_mpss.mkdir(parents=True)
            v_bytes = (json.dumps({"schema": "nx789j.mpss.verify.v1", "verdict": "PASS", "readonly": True}) + "\n").encode("utf-8")
            (b_mpss / "mpss_verdict.json").write_bytes(v_bytes)
            vh = fd._sha256_bytes(v_bytes)
            m_bytes = (json.dumps({
                "schema": "nx789j.mpss.bundle.v1", "readonly": True, "verdict": "PASS", "overall_pass": True,
                "artifact_count": 2, "artifacts": [{"path": "mpss_verdict.json", "bytes": len(v_bytes), "sha256": vh}],
            }, indent=2) + "\n").encode("utf-8")
            (b_mpss / "bundle_manifest.json").write_bytes(m_bytes)
            (b_mpss / "SHA256SUMS.txt").write_text(
                f"{fd._sha256_bytes(m_bytes)}  bundle_manifest.json\n{vh}  mpss_verdict.json\n",
                encoding="utf-8", newline="\n",
            )

            h_out = pathlib.Path(td) / "tree.html"
            m_out = pathlib.Path(td) / "tree.md"
            j_out = pathlib.Path(td) / "tree.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--verify-bundle-tree", str(root), "--require-pass",
                    "--html-out", str(h_out), "--md-out", str(m_out), "--json-out", str(j_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            tj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(tj["schema"], "nx789j.fleet.bundle_tree.v1")
            self.assertEqual(tj["bundles_total"], 3)
            self.assertEqual(tj["bundles_pass"], 3)
            self.assertEqual(tj["bundles_fail"], 0)
            self.assertEqual(tj["checks_passed"], 22)
            ht = h_out.read_text(encoding="utf-8")
            self.assertNotIn("\r", ht)
            self.assertNotIn("http://", ht)
            self.assertNotIn("https://", ht)
            self.assertNotIn("<script", ht.lower())
            self.assertIn("nx789j.cam.bundle.v1", ht)
            self.assertIn("nx789j.mpss.bundle.v1", ht)

    def test_96_fleet_verify_bundle_tree_catches_single_bundle_tamper_empty_dir_and_xss_exit2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_btree_bad_") as td:
            tdp = pathlib.Path(td)
            empty_d = tdp / "empty_tree"
            empty_d.mkdir()
            re_empty = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle-tree", str(empty_d)],
                capture_output=True, text=True,
            )
            self.assertEqual(re_empty.returncode, 2)
            self.assertIn("NO_SIGNED_BUNDLES_FOUND_IN", re_empty.stdout)

            root = tdp / "tamper_tree"
            b_cam = root / "sub_cam_ok"
            b_bad = root / "sub_bad_cam"
            for bd in (b_cam, b_bad):
                r = subprocess.run(
                    [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "all", "--export-bundle", str(bd)],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 0)
            # Tamper 1 byte inside b_bad and inject XSS into failure surface
            (b_bad / "cam_verdict.json").write_text("{\"tampered\": \"<script>bt()</script>\"}\n", encoding="utf-8", newline="\n")
            h_out = tdp / "bad_tree.html"
            rt = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--verify-bundle-tree", str(root), "--html-out", str(h_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(rt.returncode, 2)
            tj = json.loads(rt.stdout)
            self.assertFalse(tj["overall_pass"])
            self.assertEqual(tj["bundles_pass"], 1)
            self.assertEqual(tj["bundles_fail"], 1)
            ht = h_out.read_text(encoding="utf-8")
            self.assertNotIn("<script>bt()</script>", ht)
            self.assertNotIn("<script", ht.lower())

    def test_97_verify_cam_live_offline_bundle_all_and_wave10_neon16_compare(self) -> None:
        import verify_cam_live as vcl

        r = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "bundle-all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        obj = json.loads(r.stdout)
        self.assertEqual(obj["schema"], "nx789j.cam.bundle_verify.v1")
        self.assertEqual(obj["verdict"], "PASS")
        self.assertTrue(obj["overall_pass"])
        self.assertGreaterEqual(obj["checks_passed"], 27)
        self.assertEqual(obj["checks_failed"], 0)
        self.assertIn("export-and-verify-wave10-diag", obj["scenarios"])
        self.assertIn("export-and-verify-trend-bundle", obj["scenarios"])
        ng = obj["negative_guards"]
        self.assertGreaterEqual(len(ng), 6)
        self.assertEqual(ng.get("tamper_trend_csv_crlf"), "CAUGHT")
        self.assertTrue(all(v == "CAUGHT" for v in ng.values()), ng)

        # Wave 9 (neon_kernels=11) -> Wave 10 (neon_kernels=16) upgrade & downgrade guard
        p, s, ps, cr, lg, prof = vcl._make_fixture("post-capture")
        d_w9 = json.dumps({
            "schema": "nx789j.cam3ad.diag.v1", "readonly": True, "status": 0, "arch": "arm64",
            "neon_enabled": True, "neon_kernels": 11, "max_workers": 4, "job_pool_supported": True,
            "resident_threads": 0, "svm_cache_bytes": 0, "ocl_kernels": 32,
            "m3_ready": True, "m4_ready": True, "jetsam_soft_mb": 384, "jetsam_hard_mb": 512,
            "daemon_m3_status_ok": True, "daemon_mfnr_ready": 1, "daemon_hdr_ready": 1, "daemon_udc_ready": 1,
            "daemon_cur_rss_kb": 180000, "daemon_svm_live_kb": 0, "daemon_mf_shots": 4,
        })
        d_w10 = d_w9.replace('"neon_kernels": 11', '"neon_kernels": 16')
        rep_w9 = vcl.verify_camera_live(p, s, ps, cr, lg, expect_profile=prof, diag_json_text=d_w9)
        rep_w10 = vcl.verify_camera_live(p, s, ps, cr, lg, expect_profile=prof, diag_json_text=d_w10)

        diff_up = vcl.compare_camera_reports(rep_w9, rep_w10)
        self.assertTrue(diff_up["overall_pass"], diff_up)
        self.assertIn("DIAG_WAVE10_NEON_16PLUS(11->16)", diff_up["improvements"])

        diff_dn = vcl.compare_camera_reports(rep_w10, rep_w9)
        self.assertFalse(diff_dn["overall_pass"])
        self.assertEqual(diff_dn["verdict"], "REGRESSED")
        self.assertTrue(any("neon_kernels:16->11" in b for b in diff_dn["blocking_reasons"]), diff_dn["blocking_reasons"])

        # Real v58-wave7 live silicon cold-boot lazy-idle M3 calibration:
        # sessions=0, mf_shots=0, mfnr/hdr/udc=0 (lazy init), rss=34259 KB (<=65536 KB), svm_live=0 -> PASS!
        _, s_idle, ps_idle, cr_idle, lg_idle, _ = vcl._make_fixture("boot-idle")
        p_lazy = "CAM3AD_PING_OK status=0 libs=1 awb=0 aec=0 pdlib=0 sessions=0 f3a=0 fpd=0 neon=1 workers=7 job_pool=1 m3_ready=1 m4_ready=1 resident_threads=0\n"
        d_v58w7_live = {
            "schema": "nx789j.cam3ad.diag.v1", "readonly": True, "status": 0, "arch": "arm64",
            "neon_enabled": True, "neon_kernels": 11, "max_workers": 7, "job_pool_supported": True,
            "resident_threads": 0, "svm_cache_bytes": 0, "ocl_kernels": 32,
            "m3_ready": True, "m4_ready": True, "jetsam_soft_mb": 384, "jetsam_hard_mb": 512,
            "daemon_ping_ok": True, "daemon_m3_status_ok": True,
            "daemon_mfnr_ready": 0, "daemon_hdr_ready": 0, "daemon_udc_ready": 0,
            "daemon_cur_rss_kb": 34259, "daemon_svm_live_kb": 0, "daemon_mf_shots": 0,
        }
        r_live_w7 = vcl.verify_camera_live(p_lazy, s_idle, ps_idle, cr_idle, lg_idle, expect_profile="any", diag_json_text=json.dumps(d_v58w7_live))
        self.assertEqual(r_live_w7["verdict"], "PASS", r_live_w7)
        # Cold-boot lazy-idle RSS leak (>65536 KB) or live SVM leak (>0 KB) MUST still FAIL!
        r_leak_rss = vcl.verify_camera_live(p_lazy, s_idle, ps_idle, cr_idle, lg_idle, expect_profile="any", diag_json_text=json.dumps(dict(d_v58w7_live, daemon_cur_rss_kb=70000)))
        self.assertEqual(r_leak_rss["verdict"], "FAIL")
        r_leak_svm = vcl.verify_camera_live(p_lazy, s_idle, ps_idle, cr_idle, lg_idle, expect_profile="any", diag_json_text=json.dumps(dict(d_v58w7_live, daemon_svm_live_kb=4096)))
        self.assertEqual(r_leak_svm["verdict"], "FAIL")

    def test_98_fleet_offline_ci_include_bundles_and_anti_tamper_gate_exit2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_fl_inc_b_") as td:
            tdp = pathlib.Path(td)
            mrepo = tdp / "mock_repo"
            (mrepo / "scripts").mkdir(parents=True)
            for dom in ("cam", "fan"):
                (mrepo / "scripts" / f"verify_{dom}_live.py").write_text(
                    "import argparse, json\n"
                    "ap = argparse.ArgumentParser()\n"
                    "ap.add_argument('--offline-fixture', choices=('all', 'bundle-all'))\n"
                    "a = ap.parse_args()\n"
                    f"if a.offline_fixture == 'bundle-all':\n"
                    f"    print(json.dumps({{'schema': 'nx789j.{dom}.bundle_verify.v1', 'readonly': True, 'mode': 'offline-fixture-bundle-all', 'verdict': 'PASS', 'overall_pass': True, 'checks_passed': 19, 'checks_failed': 0, 'negative_guards': {{'tamper_1b': 'CAUGHT', 'rogue': 'CAUGHT'}}}}))\n"
                    "else:\n"
                    f"    print(json.dumps({{'schema': 'nx789j.{dom}.verify.v1', 'readonly': True, 'verdict': 'PASS', 'checks_passed': 10, 'checks_failed': 0}}))\n",
                    encoding="utf-8", newline="\n",
                )

            bdir = tdp / "morning_b"
            h_out = tdp / "ci.html"
            m_out = tdp / "ci.md"
            j_out = tdp / "ci.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--run-all-offline-ci", "--include-bundles", "--repo-root", str(mrepo),
                    "--wave-name", "v58-w30-ba", "--export-bundle", str(bdir),
                    "--html-out", str(h_out), "--md-out", str(m_out), "--json-out", str(j_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            fj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(fj["counts"]["bundle_audits_total"], 2)
            self.assertEqual(fj["counts"]["bundle_audits_pass"], 2)
            self.assertEqual(fj["counts"]["bundle_audits_fail"], 0)
            self.assertIn("Signed Bundle Anti-Tamper Self-Test Suites", h_out.read_text(encoding="utf-8"))
            self.assertIn("nx789j.fan.bundle_verify.v1", m_out.read_text(encoding="utf-8"))
            man = json.loads((bdir / "bundle_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(man["bundle_audits_pass"], 2)
            self.assertEqual(man["bundle_audits_total"], 2)

            # Failing bundle_verify.v1 with XSS payload MUST fail with P0_CRITICAL, exit 2 & escape <script>
            fdir = tdp / "bad_ba_dir"
            fdir.mkdir()
            (fdir / "cam_ba_fail.json").write_text(
                json.dumps({
                    "schema": "nx789j.cam.bundle_verify.v1",
                    "readonly": True,
                    "verdict": "FAIL",
                    "overall_pass": False,
                    "checks_passed": 18,
                    "checks_failed": 1,
                    "failures": ["SHA256_MISMATCH <script>ba()</script>"],
                    "negative_guards": {"tamper_1b": "MISSED"},
                }),
                encoding="utf-8", newline="\n",
            )
            bad_h = tdp / "bad_ba.html"
            rb = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-dir", str(fdir), "--html-out", str(bad_h), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(rb.returncode, 2, rb.stdout + rb.stderr)
            self.assertIn("CAM_BUNDLE_AUDIT_FAIL", rb.stdout)
            bht = bad_h.read_text(encoding="utf-8")
            self.assertNotIn("<script>ba()</script>", bht)
            self.assertIn("&lt;script&gt;ba()&lt;/script&gt;", bht)

    def test_99_fleet_run_live_com7_export_subbundles_and_auto_verify_bundle_tree_e2e(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_fl_subb_") as td:
            tdp = pathlib.Path(td)
            mrepo = tdp / "mock_live_repo"
            (mrepo / "scripts").mkdir(parents=True)
            (mrepo / "scripts" / "verify_mockcam_live.py").write_text(
                "import argparse, hashlib, json, pathlib\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--com7', required=True)\n"
                "ap.add_argument('--timeout', type=int, default=15)\n"
                "ap.add_argument('--export-bundle', type=pathlib.Path, default=None)\n"
                "ap.add_argument('--json', action='store_true')\n"
                "a = ap.parse_args()\n"
                "res = {'schema': 'nx789j.cam.verify.v1', 'readonly': True, 'verdict': 'PASS', 'overall_pass': True, 'checks_passed': 14, 'checks_failed': 0}\n"
                "if a.export_bundle:\n"
                "    bd = a.export_bundle; bd.mkdir(parents=True, exist_ok=True)\n"
                "    vb = (json.dumps(res, indent=2) + '\\n').encode('utf-8')\n"
                "    hb = b'<!DOCTYPE html>\\n<html><head><title>Cam</title></head><body>OK</body></html>\\n'\n"
                "    (bd / 'cam_verdict.json').write_bytes(vb)\n"
                "    (bd / 'cam_report.html').write_bytes(hb)\n"
                "    vh = hashlib.sha256(vb).hexdigest(); hh = hashlib.sha256(hb).hexdigest()\n"
                "    man = {'schema': 'nx789j.cam.bundle.v1', 'readonly': True, 'verdict': 'PASS', 'overall_pass': True, 'artifact_count': 3, 'artifacts': [{'path': 'cam_report.html', 'bytes': len(hb), 'sha256': hh}, {'path': 'cam_verdict.json', 'bytes': len(vb), 'sha256': vh}]}\n"
                "    mb = (json.dumps(man, indent=2) + '\\n').encode('utf-8')\n"
                "    (bd / 'bundle_manifest.json').write_bytes(mb)\n"
                "    mh = hashlib.sha256(mb).hexdigest()\n"
                "    (bd / 'SHA256SUMS.txt').write_text(f'{mh}  bundle_manifest.json\\n{hh}  cam_report.html\\n{vh}  cam_verdict.json\\n', encoding='utf-8', newline='\\n')\n"
                "print(json.dumps(res))\n",
                encoding="utf-8", newline="\n",
            )

            arch_root = tdp / "signed_archive"
            b_morning = arch_root / "morning_fleet"
            b_subs = arch_root / "subsystems"
            d_md = arch_root / "digest.md"
            f_json = arch_root / "fleet.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--run-live-com7", "COM7", "--com7-retries", "1", "--inter-job-delay-ms", "0",
                    "--repo-root", str(mrepo), "--wave-name", "v58-w30-live",
                    "--export-bundle", str(b_morning),
                    "--export-subbundles-dir", str(b_subs),
                    "--live-digest-md", str(d_md),
                    "--json-out", str(f_json),
                    "--require-pass", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("MORNING_BUNDLE_EXPORTED:", r.stdout)
            self.assertIn("BUNDLE_TREE_VERIFIED:", r.stdout)
            self.assertIn("bundles=2/2", r.stdout)
            self.assertIn("checks=15/15", r.stdout)

            fj = json.loads(f_json.read_text(encoding="utf-8"))
            self.assertTrue(fj["bundle_tree_audit"]["overall_pass"])
            self.assertEqual(fj["bundle_tree_audit"]["bundles_pass"], 2)
            dtxt = d_md.read_text(encoding="utf-8")
            self.assertIn("BundleTree", dtxt)
            self.assertIn("2/2 PASS", dtxt)
            self.assertNotIn("\r", dtxt)

            # Standalone --verify-bundle-tree MUST pass 2/2 (8+7=15/15), and tampering 1 byte MUST exit 2
            rv = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle-tree", str(arch_root), "--require-pass"],
                capture_output=True, text=True,
            )
            self.assertEqual(rv.returncode, 0, rv.stdout + rv.stderr)
            self.assertEqual(json.loads(rv.stdout)["checks_passed"], 15)

            (b_subs / "mockcam" / "cam_verdict.json").write_bytes(b'{"tampered": true}\n')
            rt = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle-tree", str(arch_root)],
                capture_output=True, text=True,
            )
            self.assertEqual(rt.returncode, 2)

    def test_100_milestone_full_cam_eval_pipeline_and_bundle_tree_integrity(self) -> None:
        # 100/100 Host Test Milestone: pure LF, zero-CDN/zero-script, and all offline CI suites PASS
        for fname in ("eval_iq.py", "wave_pipeline.py", "verify_cam_live.py", "fleet_dashboard.py", "test_eval_iq_host.py"):
            raw = (THIS_DIR / fname).read_bytes()
            self.assertEqual(raw.count(b"\r"), 0, f"CR found in {fname}")

        for fix in ("all", "series-all", "serial-all", "diff-all", "bundle-all"):
            r = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", fix],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, f"verify_cam_live --offline-fixture {fix} failed: {r.stdout}{r.stderr}")
            obj = json.loads(r.stdout)
            self.assertEqual(obj["verdict"], "PASS", fix)
            self.assertTrue(obj["readonly"], fix)

        rf = subprocess.run(
            [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--offline-fixture", "all"],
            capture_output=True, text=True,
        )
        self.assertEqual(rf.returncode, 0, rf.stdout + rf.stderr)
        fo = json.loads(rf.stdout)
        self.assertEqual(fo["verdict"], "PASS")
        self.assertTrue(fo["readonly"])

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 100)

    def test_101_verify_cam_live_v58_wave7_live_silicon_replay_and_diff_all(self) -> None:
        r_w7 = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "v58-wave7-live"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_w7.returncode, 0, r_w7.stdout + r_w7.stderr)
        w7 = json.loads(r_w7.stdout)
        self.assertEqual(w7["verdict"], "PASS")
        dg = w7["parsed"]["diag_json"]
        self.assertEqual(dg["neon_kernels"], 11)
        self.assertEqual(dg["max_workers"], 7)
        self.assertEqual(dg["daemon_cur_rss_kb"], 34259)
        self.assertEqual(dg["daemon_svm_live_kb"], 0)
        self.assertIn("cam3ad_diag_live_daemon_memory_ok", {c["name"] for c in w7["checks"]})

        r_all = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_all.returncode, 0, r_all.stdout + r_all.stderr)
        ao = json.loads(r_all.stdout)
        self.assertIn("v58-wave7-live", ao["profiles"])
        self.assertEqual(ao["negative_guards"].get("tamper-v58w7-idle-rss-leak"), "CAUGHT")
        self.assertEqual(ao["negative_guards"].get("tamper-v58w7-idle-svm-leak"), "CAUGHT")
        self.assertGreaterEqual(ao["checks_passed"], 80)

        r_df = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "diff-all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_df.returncode, 0, r_df.stdout + r_df.stderr)
        do = json.loads(r_df.stdout)
        self.assertIn("diff-v58w6-to-v58w7-live", do["scenarios"])
        self.assertTrue(
            any("DIAG_WAVE9_NEON_11PLUS" in x for x in do["scenarios"]["diff-v58w6-to-v58w7-live"]["improvements"])
        )
        self.assertEqual(do["negative_guards"].get("fault-v58w7-idle-rss-leak"), "CAUGHT")

    def test_102_fleet_compare_fleet_bundle_audits_regression_and_missing_exit2(self) -> None:
        import fleet_dashboard as fd

        sub_cam = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 80, "checks_failed": 0}
        ba_cam = {"schema": "nx789j.cam.bundle_verify.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "checks_passed": 19, "checks_failed": 0}
        ba_fan = {"schema": "nx789j.fan.bundle_verify.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "checks_passed": 41, "checks_failed": 0}
        ba_mpss = {"schema": "nx789j.mpss.bundle.v1", "mode": "offline-fixture-bundle-all", "verdict": "PASS", "overall_pass": True, "readonly": True, "checks_passed": 16, "checks_failed": 0, "negative_guards": {"tamper_1b": "CAUGHT"}}
        ba_cam_bad = dict(ba_cam, verdict="FAIL", overall_pass=False, checks_failed=1, failures=["SHA256_MISMATCH"])

        f_base = fd.build_fleet_summary([("cam", sub_cam), ("ba_cam", ba_cam), ("ba_fan", ba_fan)])
        f_up = fd.build_fleet_summary([("cam", sub_cam), ("ba_cam", ba_cam), ("ba_fan", ba_fan), ("ba_mpss", ba_mpss)])
        f_miss = fd.build_fleet_summary([("cam", sub_cam), ("ba_cam", ba_cam)])
        f_bad = fd.build_fleet_summary([("cam", sub_cam), ("ba_cam", ba_cam_bad), ("ba_fan", ba_fan)])
        f_tree_bad = dict(f_up, bundle_tree_audit={"schema": "nx789j.fleet.bundle_tree.v1", "verdict": "FAIL", "overall_pass": False})

        with tempfile.TemporaryDirectory(prefix="test_cmp_ba_") as td:
            tdp = pathlib.Path(td)
            p_b = tdp / "base.json"; p_b.write_text(json.dumps(f_base), encoding="utf-8")
            p_u = tdp / "up.json"; p_u.write_text(json.dumps(f_up), encoding="utf-8")
            p_m = tdp / "miss.json"; p_m.write_text(json.dumps(f_miss), encoding="utf-8")
            p_f = tdp / "fail.json"; p_f.write_text(json.dumps(f_bad), encoding="utf-8")
            p_t = tdp / "tbad.json"; p_t.write_text(json.dumps(f_tree_bad), encoding="utf-8")

            h_up = tdp / "up.html"; j_up = tdp / "up.json.diff"
            ru = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--compare-fleet", str(p_b), str(p_u), "--html-out", str(h_up), "--json-out", str(j_up), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(ru.returncode, 0, ru.stdout + ru.stderr)
            du = json.loads(j_up.read_text(encoding="utf-8"))
            self.assertEqual(du["bundle_audits_diff"]["delta_pass"], 1)
            self.assertIn("nx789j.mpss.bundle.v1", du["bundle_audits_diff"]["added"])
            self.assertIn("Bundle Audits", h_up.read_text(encoding="utf-8"))
            self.assertIn("BundleAudits", ru.stdout)

            rm = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--compare-fleet", str(p_b), str(p_m), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(rm.returncode, 2)
            self.assertIn("BUNDLE_AUDIT_MISSING:nx789j.fan.bundle_verify.v1", rm.stdout)

            rf = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--compare-fleet", str(p_b), str(p_f), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(rf.returncode, 2)
            self.assertIn("BUNDLE_AUDIT_FAIL:nx789j.cam.bundle_verify.v1", rf.stdout)

            rt = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--compare-fleet", str(p_b), str(p_t), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(rt.returncode, 2)
            self.assertIn("BUNDLE_TREE_AUDIT_FAIL", rt.stdout)

    def test_103_fleet_trend_bundle_audits_svg_csv_and_drop_regression_exit2(self) -> None:
        import fleet_dashboard as fd

        sub_cam = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 80, "checks_failed": 0}
        diff_cam = {"schema": "nx789j.cam.diff.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "checks_passed": 24, "checks_failed": 0}
        ba_list = [
            {"schema": f"nx789j.{d}.bundle_verify.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "checks_passed": 19, "checks_failed": 0}
            for d in ("cam", "fan", "mpss", "dualboot")
        ]

        w29 = fd.build_fleet_summary([("cam", sub_cam), ("dc", diff_cam)])
        w30 = fd.build_fleet_summary([("cam", sub_cam), ("dc", diff_cam), ("b0", ba_list[0]), ("b1", ba_list[1])])
        w31 = fd.build_fleet_summary([("cam", sub_cam), ("dc", diff_cam)] + [(f"b{i}", b) for i, b in enumerate(ba_list)])
        w31["bundle_tree_audit"] = {"schema": "nx789j.fleet.bundle_tree.v1", "verdict": "PASS", "overall_pass": True}
        w32_drop = fd.build_fleet_summary([("cam", sub_cam), ("dc", diff_cam), ("b0", ba_list[0]), ("b1", ba_list[1])])

        with tempfile.TemporaryDirectory(prefix="test_tr_ba_") as td:
            tdp = pathlib.Path(td)
            p29 = tdp / "w29.json"; p29.write_text(json.dumps(w29), encoding="utf-8")
            p30 = tdp / "w30.json"; p30.write_text(json.dumps(w30), encoding="utf-8")
            p31 = tdp / "w31.json"; p31.write_text(json.dumps(w31), encoding="utf-8")
            p32 = tdp / "w32.json"; p32.write_text(json.dumps(w32_drop), encoding="utf-8")

            h_out = tdp / "tr.html"; m_out = tdp / "tr.md"; c_out = tdp / "tr.csv"; j_out = tdp / "tr.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-trend", f"v58-w29={p29}", f"v58-w30={p30}", f"v58-w31={p31}",
                    "--html-out", str(h_out), "--md-out", str(m_out), "--csv-out", str(c_out), "--json-out", str(j_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            tj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertTrue(tj["overall_pass"])
            self.assertEqual(tj["latest_bundle_audits_pass"], 4)
            self.assertEqual(tj["net_bundle_audits_delta"], 4)
            self.assertEqual(tj["latest_bundle_tree_verdict"], "PASS")
            csv_txt = c_out.read_text(encoding="utf-8")
            self.assertIn("bundle_audits_pass,bundle_audits_total,bundle_audits_fail,bundle_tree_verdict", csv_txt)
            self.assertNotIn("\r", csv_txt)
            ht = h_out.read_text(encoding="utf-8")
            self.assertIn("Cross-Wave Diff Engines &amp; Signed Bundle Anti-Tamper Coverage", ht)
            self.assertGreaterEqual(ht.count("<svg "), 2)
            self.assertNotIn("http://", ht)
            self.assertNotIn("https://", ht)
            self.assertNotIn("<script", ht.lower())
            self.assertIn("4/4 (T:PASS)", m_out.read_text(encoding="utf-8"))

            # Dropping bundle_audits 4 -> 2 MUST trigger REGRESSED (exit 2)!
            r_drop = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-trend", f"v58-w31={p31}", f"v58-w32={p32}",
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_drop.returncode, 2)
            self.assertIn("REGRESSED", r_drop.stdout)

    def test_104_wave31_export_bundle_with_bundle_audits_and_104_test_milestone(self) -> None:
        import fleet_dashboard as fd

        sub_cam = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 84, "checks_failed": 0}
        diff_cam = {"schema": "nx789j.cam.diff.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "checks_passed": 24, "checks_failed": 0}
        ba_cam = {"schema": "nx789j.cam.bundle_verify.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "checks_passed": 19, "checks_failed": 0}
        ba_fan = {"schema": "nx789j.fan.bundle_verify.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "checks_passed": 41, "checks_failed": 0}
        ba_db = {"schema": "nx789j.dualboot.bundle_verify.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "checks_passed": 8, "checks_failed": 0}

        f30 = fd.build_fleet_summary([("cam", sub_cam), ("dc", diff_cam), ("bc", ba_cam), ("bf", ba_fan)])
        f31 = fd.build_fleet_summary([("cam", sub_cam), ("dc", diff_cam), ("bc", ba_cam), ("bf", ba_fan), ("bd", ba_db)])
        with tempfile.TemporaryDirectory(prefix="test_w31_m104_") as td:
            bdir = pathlib.Path(td) / "morning_w31"
            fd.export_morning_bundle(f30, bdir, wave_name="v58-wave30")
            man = fd.export_morning_bundle(f31, bdir, wave_name="v58-wave31")
            self.assertTrue(man["overall_pass"])
            self.assertEqual(man["bundle_audits_pass"], 3)
            self.assertEqual(man["diff_verdict"], "PASS")
            df = json.loads((bdir / "fleet_diff.json").read_text(encoding="utf-8"))
            self.assertEqual(df["bundle_audits_diff"]["delta_pass"], 1)
            th = (bdir / "fleet_trend.html").read_text(encoding="utf-8")
            self.assertIn("Cross-Wave Diff Engines &amp; Signed Bundle Anti-Tamper Coverage", th)
            bv = fd.verify_morning_bundle(bdir, require_pass=True)
            self.assertTrue(bv["overall_pass"], bv)
            self.assertEqual(bv["checks_passed"], 8)

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 104)

    def test_105_verify_cam_live_offline_trend_all_svg_csv_and_bundle(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_cam_tr_all_") as td:
            tdp = pathlib.Path(td)
            h_out = tdp / "cam_trend.html"
            m_out = tdp / "cam_trend.md"
            c_out = tdp / "cam_trend.csv"
            b_dir = tdp / "cam_trend_bundle"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_live.py"),
                    "--offline-fixture", "trend-all",
                    "--report-html", str(h_out),
                    "--report-md", str(m_out),
                    "--csv-out", str(c_out),
                    "--export-bundle", str(b_dir),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            obj = json.loads(r.stdout)
            self.assertEqual(obj["schema"], "nx789j.cam.trend.v1")
            self.assertEqual(obj["verdict"], "PASS")
            self.assertTrue(obj["overall_pass"])
            self.assertEqual(obj["wave_count"], 3)
            self.assertEqual(obj["regression_count"], 0)
            self.assertGreaterEqual(len(obj["negative_guards"]), 6)
            self.assertTrue(all(v == "CAUGHT" for v in obj["negative_guards"].values()))
            csv_txt = c_out.read_text(encoding="utf-8")
            self.assertIn("wave,verdict,checks_passed,checks_failed", csv_txt)
            self.assertIn("v58-wave8", csv_txt)
            self.assertNotIn("\r", csv_txt)
            ht = h_out.read_text(encoding="utf-8")
            self.assertIn("<svg ", ht)
            self.assertIn("v58-wave8", ht)
            self.assertNotIn("http://", ht)
            self.assertNotIn("https://", ht)
            self.assertNotIn("<script", ht.lower())
            rv = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--verify-bundle", str(b_dir), "--require-pass"],
                capture_output=True, text=True,
            )
            self.assertEqual(rv.returncode, 0, rv.stdout + rv.stderr)
            self.assertEqual(json.loads(rv.stdout)["checks_passed"], 7)

    def test_106_verify_cam_live_cli_trend_progression_and_regression_exit2(self) -> None:
        import verify_cam_live as vcl

        pw7, sw7, psw7, cw7, lw7, profw7 = vcl._make_fixture("v58-wave7-live")
        dw7 = json.loads(vcl._make_fixture_diag("v58-wave7-live"))
        r6 = vcl.verify_camera_live(
            "CAM3AD_PING_OK status=0 libs=1 awb=0 aec=0 pdlib=0 sessions=0 f3a=0 fpd=0\n",
            sw7, psw7, cw7, lw7, expect_profile=profw7,
        )
        r7 = vcl.verify_camera_live(pw7, sw7, psw7, cw7, lw7, expect_profile=profw7, diag_json_text=json.dumps(dw7))
        r8 = vcl.verify_camera_live(pw7, sw7, psw7, cw7, lw7, expect_profile=profw7, diag_json_text=json.dumps(dict(dw7, neon_kernels=16)))

        with tempfile.TemporaryDirectory(prefix="test_cam_tr_cli_") as td:
            tdp = pathlib.Path(td)
            p6 = tdp / "w6.json"; p6.write_text(json.dumps(r6), encoding="utf-8")
            p7 = tdp / "w7.json"; p7.write_text(json.dumps(r7), encoding="utf-8")
            p8 = tdp / "w8.json"; p8.write_text(json.dumps(r8), encoding="utf-8")

            r_ok = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--trend", f"v58-w6={p6}", f"v58-w7={p7}", f"v58-w8={p8}"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            jo = json.loads(r_ok.stdout)
            self.assertEqual(jo["verdict"], "PASS")
            self.assertEqual(jo["latest_neon_kernels"], 16)
            self.assertTrue(any("NEON_KERNELS_UP(11->16)" in x for x in jo["improvements"]))

            r_dn = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--trend", f"v58-w8={p8}", f"v58-w9-dn={p7}"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_dn.returncode, 2)
            jd = json.loads(r_dn.stdout)
            self.assertEqual(jd["verdict"], "REGRESSED")
            self.assertTrue(any("NEON_KERNELS_DROPPED(16->11)" in x for x in jd["regressions"]))

    def test_107_fleet_offline_ci_include_trends_normalization_and_regression_exit2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_fl_tr_") as td:
            tdp = pathlib.Path(td)
            mrepo = tdp / "mock_repo"
            (mrepo / "scripts").mkdir(parents=True)
            (mrepo / "scripts" / "verify_cam_live.py").write_text(
                "import argparse, json\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--offline-fixture', choices=('all', 'trend-all'))\n"
                "a = ap.parse_args()\n"
                "if a.offline_fixture == 'trend-all':\n"
                "    print(json.dumps({'schema': 'nx789j.cam.trend.v1', 'readonly': True, 'verdict': 'PASS', 'overall_pass': True, 'wave_count': 3, 'regression_count': 0, 'checks_passed': 11, 'checks_failed': 0, 'negative_guards': {'g1': 'CAUGHT'}}))\n"
                "else:\n"
                "    print(json.dumps({'schema': 'nx789j.cam.verify.v1', 'readonly': True, 'verdict': 'PASS', 'checks_passed': 20, 'checks_failed': 0}))\n",
                encoding="utf-8", newline="\n",
            )
            (mrepo / "scripts" / "verify_fan_live.py").write_text(
                "import argparse, json\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--offline-fixture', choices=('all', 'trend-all'))\n"
                "a = ap.parse_args()\n"
                "if a.offline_fixture == 'trend-all':\n"
                "    print(json.dumps({'schema': 'nx789j.fan.trend.v1', 'readonly': True, 'verdict': 'PASS', 'wave_count': 3, 'regression_count': 0, 'checks_passed': 5, 'checks_failed': 0, 'negative_guards': {'g1': 'CAUGHT', 'g2': 'CAUGHT'}}))\n"
                "else:\n"
                "    print(json.dumps({'schema': 'nx789j.fan.verify.v1', 'readonly': True, 'verdict': 'PASS', 'checks_passed': 16, 'checks_failed': 0}))\n",
                encoding="utf-8", newline="\n",
            )
            (mrepo / "scripts" / "verify_v10_slot_a.py").write_text(
                "import argparse, json\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--offline', action='store_true')\n"
                "ap.add_argument('--json-out', default=None)\n"
                "ap.add_argument('--json', action='store_true')\n"
                "ap.add_argument('--offline-fixture', choices=('all', 'trend-all'))\n"
                "a = ap.parse_args()\n"
                "if a.offline_fixture == 'trend-all':\n"
                "    print(json.dumps({'schema': 'nx789j.dualboot.trend.v1', 'readonly': True, 'ok': True, 'verdict': 'PASS', 'boot_b_intact': True, 'lun5_touched': False, 'profiles': {'p1': {'ok': True}}, 'checks_passed': 6, 'checks_failed': 0, 'negative_guards': {'g1': 'CAUGHT'}}))\n"
                "else:\n"
                "    print(json.dumps({'schema': 'nx789j.dualboot.verify.v1', 'readonly': True, 'verdict': 'PASS', 'boot_b_intact': True, 'checks_passed': 25, 'checks_failed': 0}))\n",
                encoding="utf-8", newline="\n",
            )

            bdir = tdp / "morning_tr"
            d_md = tdp / "digest.md"
            h_out = tdp / "tr.html"
            m_out = tdp / "tr.md"
            j_out = tdp / "tr.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--run-all-offline-ci", "--include-trends", "--repo-root", str(mrepo),
                    "--wave-name", "v58-w32", "--export-bundle", str(bdir),
                    "--live-digest-md", str(d_md), "--html-out", str(h_out), "--md-out", str(m_out), "--json-out", str(j_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            fj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(fj["counts"]["trends_total"], 3)
            self.assertEqual(fj["counts"]["trends_pass"], 3)
            self.assertEqual(fj["counts"]["trends_fail"], 0)
            self.assertIn("Multi-Wave Subsystem Trend Gates", h_out.read_text(encoding="utf-8"))
            self.assertIn("nx789j.dualboot.trend.v1", m_out.read_text(encoding="utf-8"))
            self.assertIn("Trends: `3/3`", d_md.read_text(encoding="utf-8"))
            man = json.loads((bdir / "bundle_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(man["trends_pass"], 3)
            self.assertEqual(man["trends_total"], 3)

            # Failing dualboot trend with LUN5 safety breach + XSS payload MUST exit 2 & escape <script>
            fdir = tdp / "bad_tr"
            fdir.mkdir()
            (fdir / "db_bad.json").write_text(
                json.dumps({
                    "schema": "nx789j.dualboot.trend.v1", "readonly": True, "ok": False, "verdict": "FAIL",
                    "lun5_touched": True, "checks_passed": 5, "checks_failed": 1,
                    "failures": ["LUN5_BREACH <script>tr()</script>"],
                }),
                encoding="utf-8", newline="\n",
            )
            bad_h = tdp / "bad_tr.html"
            rb = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--fleet-dir", str(fdir), "--html-out", str(bad_h), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(rb.returncode, 2)
            self.assertIn("DUALBOOT_TREND_REGRESSED", rb.stdout)
            bht = bad_h.read_text(encoding="utf-8")
            self.assertNotIn("<script>tr()</script>", bht)
            self.assertIn("&lt;script&gt;tr()&lt;/script&gt;", bht)

        # Also validate results-list schemas (baseband Wave 15 matched/total + expect_pass=False; usbnfc Wave 14 expected_status=REGRESSED)
        import fleet_dashboard as fd
        n_bb = fd.normalize_subsystem_trend({
            "schema": "nx789j.baseband.trend.v1", "readonly": True, "verdict": "PASS", "overall_pass": True,
            "matched": 3, "total": 3, "wave_count": 3, "lun5_touched": False, "zero_pii_ok": True,
            "results": [
                {"fixture": "evo", "expect_pass": True, "overall_pass": True, "fixture_matched": True, "wave_count": 3},
                {"fixture": "neg_reg", "expect_pass": False, "overall_pass": False, "fixture_matched": True, "wave_count": 3},
                {"fixture": "neg_safe", "expect_pass": False, "overall_pass": False, "fixture_matched": True, "wave_count": 2},
            ],
        })
        self.assertIsNotNone(n_bb)
        self.assertTrue(n_bb["overall_pass"])
        self.assertEqual((n_bb["checks_passed"], n_bb["checks_failed"]), (3, 0))
        self.assertEqual((n_bb["neg_guards_caught"], n_bb["neg_guards_total"]), (2, 2))

        n_usb = fd.normalize_subsystem_trend({
            "schema": "nx789j.usbnfc.trend.v1", "readonly": True, "verdict": "PASS", "overall_pass": True,
            "checks_passed": 6, "checks_failed": 0,
            "results": [
                {"fixture": "imp", "expected_status": "IMPROVED", "status": "IMPROVED", "matched": True},
                {"fixture": "reg1", "expected_status": "REGRESSED", "status": "REGRESSED", "matched": True},
                {"fixture": "reg2", "expected_status": "REGRESSED", "status": "REGRESSED", "matched": False},
            ],
        })
        self.assertIsNotNone(n_usb)
        self.assertFalse(n_usb["overall_pass"])
        self.assertEqual((n_usb["neg_guards_caught"], n_usb["neg_guards_total"]), (1, 2))
        self.assertTrue(any("TREND_GUARD_MISSED:reg2" in f for f in n_usb["failures"]))

    def test_108_fleet_compare_fleet_trends_diff_gate_and_108_test_milestone(self) -> None:
        import fleet_dashboard as fd

        sub_cam = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 85, "checks_failed": 0}
        tr_cam = {"schema": "nx789j.cam.trend.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "wave_count": 3, "checks_passed": 11, "checks_failed": 0}
        tr_fan = {"schema": "nx789j.fan.trend.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "wave_count": 3, "checks_passed": 5, "checks_failed": 0}
        tr_db = {"schema": "nx789j.dualboot.trend.v1", "verdict": "PASS", "ok": True, "readonly": True, "checks_passed": 6, "checks_failed": 0}
        tr_fan_bad = dict(tr_fan, verdict="REGRESSED", overall_pass=False, regression_count=1, checks_failed=1)

        f_base = fd.build_fleet_summary([("c", sub_cam), ("tc", tr_cam), ("tf", tr_fan)])
        f_up = fd.build_fleet_summary([("c", sub_cam), ("tc", tr_cam), ("tf", tr_fan), ("td", tr_db)])
        f_miss = fd.build_fleet_summary([("c", sub_cam), ("tc", tr_cam)])
        f_bad = fd.build_fleet_summary([("c", sub_cam), ("tc", tr_cam), ("tf", tr_fan_bad)])

        d_up = fd.compare_fleet_summaries(f_base, f_up)
        self.assertTrue(d_up["overall_pass"], d_up)
        self.assertEqual(d_up["trends_diff"]["delta_pass"], 1)
        self.assertIn("nx789j.dualboot.trend.v1", d_up["trends_diff"]["added"])

        d_miss = fd.compare_fleet_summaries(f_base, f_miss)
        self.assertFalse(d_miss["overall_pass"])
        self.assertIn("TREND_GATE_MISSING:nx789j.fan.trend.v1", d_miss["blocking_reasons"])

        d_bad = fd.compare_fleet_summaries(f_base, f_bad)
        self.assertFalse(d_bad["overall_pass"])
        self.assertIn("TREND_GATE_FAIL:nx789j.fan.trend.v1", d_bad["blocking_reasons"])

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 108)

    def test_109_fleet_trend_csv_svg_and_regression_gate_for_subsystem_trends(self) -> None:
        import fleet_dashboard as fd

        sub_cam = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 85, "checks_failed": 0}
        diff_cam = {"schema": "nx789j.cam.diff.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "checks_passed": 16, "checks_failed": 0}
        ba_cam = {"schema": "nx789j.cam.bundle_verify.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "checks_passed": 27, "checks_failed": 0}
        tr_cam = {"schema": "nx789j.cam.trend.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "wave_count": 3, "checks_passed": 11, "checks_failed": 0}
        tr_fan = {"schema": "nx789j.fan.trend.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "wave_count": 3, "checks_passed": 5, "checks_failed": 0}
        tr_bb = {"schema": "nx789j.baseband.trend.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "wave_count": 3, "matched": 3, "total": 3}

        f_w30 = fd.build_fleet_summary([("c", sub_cam), ("dc", diff_cam), ("bc", ba_cam)])
        f_w31 = fd.build_fleet_summary([("c", sub_cam), ("dc", diff_cam), ("bc", ba_cam), ("tc", tr_cam), ("tf", tr_fan)])
        f_w32 = fd.build_fleet_summary([("c", sub_cam), ("dc", diff_cam), ("bc", ba_cam), ("tc", tr_cam), ("tf", tr_fan), ("tb", tr_bb)])
        f_drop = fd.build_fleet_summary([("c", sub_cam), ("dc", diff_cam), ("bc", ba_cam), ("tc", tr_cam)])

        with tempfile.TemporaryDirectory(prefix="test_ftr_trends_") as td:
            tdp = pathlib.Path(td)
            p30, p31, p32, pdrop = tdp / "w30.json", tdp / "w31.json", tdp / "w32.json", tdp / "w33_drop.json"
            for p, obj in ((p30, f_w30), (p31, f_w31), (p32, f_w32), (pdrop, f_drop)):
                p.write_text(json.dumps(obj), encoding="utf-8", newline="\n")

            csv_p, html_p, md_p, json_p = tdp / "ft.csv", tdp / "ft.html", tdp / "ft.md", tdp / "ft.json"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-trend", f"v58-wave30={p30}", f"v58-wave31={p31}", f"v58-wave32={p32}",
                    "--csv-out", str(csv_p), "--html-out", str(html_p), "--md-out", str(md_p), "--json-out", str(json_p),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            led = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertTrue(led["overall_pass"])
            self.assertEqual(led["latest_trends_pass"], 3)
            self.assertEqual(led["latest_trends_total"], 3)
            self.assertEqual(led["net_trends_delta"], 3)
            csv_raw = csv_p.read_bytes()
            self.assertEqual(csv_raw.count(b"\r"), 0)
            csv_txt = csv_raw.decode("utf-8")
            self.assertIn("trends_pass,trends_total,trends_fail", csv_txt)
            html_txt = html_p.read_text(encoding="utf-8")
            self.assertEqual(html_txt.count("\r"), 0)
            self.assertNotIn("<script", html_txt.lower())
            self.assertNotIn("http://", html_txt.lower())
            self.assertNotIn("https://", html_txt.lower())
            self.assertIn("Multi-Wave Trend Gates Passing", html_txt)
            self.assertIn("T3", html_txt)
            md_txt = md_p.read_text(encoding="utf-8")
            self.assertIn("| Trends |", md_txt)
            self.assertIn("Trends: `3/3` (`+3` net)", md_txt)

            # Silent drop in passing trend gates (3 -> 1) MUST exit 2 and mark REGRESSED
            bad_json_p = tdp / "ft_bad.json"
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-trend", f"v58-wave32={p32}", f"v58-wave33={pdrop}",
                    "--json-out", str(bad_json_p),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)
            led_bad = json.loads(bad_json_p.read_text(encoding="utf-8"))
            self.assertFalse(led_bad["overall_pass"])
            self.assertEqual(led_bad["rows"][-1]["trend_status"], "REGRESSED")

    def test_110_verify_cam_live_trend_dir_natural_wave_order_and_signed_bundle_discovery(self) -> None:
        import verify_cam_live as vcl

        pw7, sw7, psw7, cw7, lw7, profw7 = vcl._make_fixture("v58-wave7-live")
        dw7 = json.loads(vcl._make_fixture_diag("v58-wave7-live"))
        r_w2 = vcl.verify_camera_live(
            "CAM3AD_PING_OK status=0 libs=1 awb=0 aec=0 pdlib=0 sessions=0 f3a=0 fpd=0\n",
            sw7, psw7, cw7, lw7, expect_profile=profw7,
        )
        r_w7 = vcl.verify_camera_live(pw7, sw7, psw7, cw7, lw7, expect_profile=profw7, diag_json_text=json.dumps(dw7))
        r_w10 = vcl.verify_camera_live(
            pw7, sw7, psw7, cw7, lw7, expect_profile=profw7,
            diag_json_text=json.dumps(dict(dw7, neon_kernels=16, daemon_cur_rss_kb=35800)),
        )

        with tempfile.TemporaryDirectory(prefix="test_vcl_tdir_") as td:
            tdp = pathlib.Path(td)
            tdir = tdp / "waves"
            tdir.mkdir()
            # Mixed raw JSON + signed camera bundle subdirs + decoy diff/manifest JSONs
            (tdir / "v58-wave2.json").write_text(json.dumps(r_w2) + "\n", encoding="utf-8", newline="\n")
            vcl.export_cam_bundle(r_w10, tdir / "v58-wave10")
            vcl.export_cam_bundle(r_w7, tdir / "v58-wave7")
            (tdir / "ignore_diff.json").write_text(json.dumps(vcl.compare_camera_reports(r_w2, r_w7)) + "\n", encoding="utf-8", newline="\n")

            csv_p, html_p, md_p = tdp / "dir_trend.csv", tdp / "dir_trend.html", tdp / "dir_trend.md"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_live.py"),
                    "--trend-dir", str(tdir),
                    "--csv-out", str(csv_p), "--report-html", str(html_p), "--report-md", str(md_p),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            obj = json.loads(r.stdout)
            self.assertEqual(obj["schema"], "nx789j.cam.trend.v1")
            self.assertTrue(obj["overall_pass"])
            self.assertEqual([row["wave"] for row in obj["rows"]], ["v58-wave2", "v58-wave7", "v58-wave10"])
            self.assertEqual(obj["latest_neon_kernels"], 16)
            self.assertEqual(csv_p.read_bytes().count(b"\r"), 0)
            self.assertIn("<svg ", html_p.read_text(encoding="utf-8"))

            # Direct --trend with signed camera bundle dir paths MUST also work
            r_bargs = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--trend", str(tdir / "v58-wave7"), str(tdir / "v58-wave10")],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bargs.returncode, 0, r_bargs.stdout + r_bargs.stderr)
            self.assertEqual([row["wave"] for row in json.loads(r_bargs.stdout)["rows"]], ["v58-wave7", "v58-wave10"])

            # Empty --trend-dir MUST fail-closed with exit code 2
            empty_d = tdp / "empty_waves"
            empty_d.mkdir()
            r_empty = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--trend-dir", str(empty_d)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_empty.returncode, 2)
            self.assertIn("TREND_MIN_WAVES_REQUIRED", r_empty.stdout)

    def test_111_verify_cam_live_trend_7check_signed_bundle_and_fleet_bundle_tree_interop(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_vcl_tbun_") as td:
            tdp = pathlib.Path(td)
            root = tdp / "signed_root"
            bdir = root / "cam_trend_bundle"
            r_exp = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "trend-all", "--export-bundle", str(bdir)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_exp.returncode, 0, r_exp.stdout + r_exp.stderr)
            for fname in ("cam_verdict.json", "cam_trend.json", "cam_trend.csv", "cam_report.md", "cam_report.html", "bundle_manifest.json", "SHA256SUMS.txt"):
                fp = bdir / fname
                self.assertTrue(fp.is_file(), f"missing {fname}")
                self.assertEqual(fp.read_bytes().count(b"\r"), 0, f"CR found in {fname}")

            r_vb = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--verify-bundle", str(bdir), "--require-pass"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_vb.returncode, 0, r_vb.stdout + r_vb.stderr)
            vb = json.loads(r_vb.stdout)
            self.assertEqual((vb["checks_passed"], vb["checks_failed"]), (7, 0))

            # Fleet --verify-bundle-tree MUST audit the signed camera trend bundle cleanly (1/1, 7/7 PASS)
            r_tree = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle-tree", str(root), "--require-pass"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_tree.returncode, 0, r_tree.stdout + r_tree.stderr)
            tj = json.loads(r_tree.stdout)
            self.assertEqual((tj["bundles_pass"], tj["bundles_total"], tj["checks_passed"]), (1, 1, 7))

            # Tamper guard 1: CRLF injected into cam_trend.csv MUST fail with exit 2
            orig_csv = (bdir / "cam_trend.csv").read_bytes()
            (bdir / "cam_trend.csv").write_bytes(orig_csv.replace(b"\n", b"\r\n"))
            r_crlf = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--verify-bundle", str(bdir)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_crlf.returncode, 2)
            self.assertIn("pure_lf_all_text_artifacts", r_crlf.stdout)
            (bdir / "cam_trend.csv").write_bytes(orig_csv)

            # Tamper guard 2: Deleting cam_trend.csv MUST fail Check 1 (bundle_dir_and_manifest_valid)
            (bdir / "cam_trend.csv").unlink()
            r_miss = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--verify-bundle", str(bdir)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_miss.returncode, 2)
            self.assertIn("bundle_dir_and_manifest_valid", r_miss.stdout)

    def test_112_fleet_compare_fleet_trends_diff_rendering_and_112_test_milestone(self) -> None:
        import fleet_dashboard as fd

        sub_cam = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 85, "checks_failed": 0}
        tr1 = {"schema": "nx789j.cam.trend.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "wave_count": 3, "checks_passed": 11, "checks_failed": 0}
        tr2 = {"schema": "nx789j.fan.trend.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "wave_count": 3, "checks_passed": 5, "checks_failed": 0}
        f_b = fd.build_fleet_summary([("c", sub_cam), ("t1", tr1)])
        f_c = fd.build_fleet_summary([("c", sub_cam), ("t1", tr1), ("t2", tr2)])
        diff = fd.compare_fleet_summaries(f_b, f_c)
        self.assertTrue(diff["overall_pass"])
        md = fd.render_fleet_diff_markdown(diff)
        ht = fd.render_fleet_diff_html(diff)
        self.assertIn("Trends: `1/1 -> 2/2 (+1)`", md)
        self.assertIn("Trend Gates (Base &rarr; Cand)", ht)
        self.assertEqual(ht.count("\r"), 0)
        self.assertNotIn("<script", ht.lower())
        self.assertNotIn("http://", ht.lower())
        self.assertNotIn("https://", ht.lower())

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 112)

    def test_113_fleet_export_trend_bundle_7check_verify_and_csv_tamper_guards(self) -> None:
        import fleet_dashboard as fd

        sub_cam = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 85, "checks_failed": 0}
        tr_cam = {"schema": "nx789j.cam.trend.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "wave_count": 3, "checks_passed": 11, "checks_failed": 0}
        tr_fan = {"schema": "nx789j.fan.trend.v1", "verdict": "PASS", "overall_pass": True, "readonly": True, "wave_count": 3, "checks_passed": 5, "checks_failed": 0}
        f1 = fd.build_fleet_summary([("c", sub_cam), ("tc", tr_cam)])
        f2 = fd.build_fleet_summary([("c", sub_cam), ("tc", tr_cam), ("tf", tr_fan)])
        f_drop = fd.build_fleet_summary([("c", sub_cam)])

        with tempfile.TemporaryDirectory(prefix="test_ft_bun_") as td:
            tdp = pathlib.Path(td)
            p1, p2, pd = tdp / "w32.json", tdp / "w33.json", tdp / "w34_drop.json"
            for p, obj in ((p1, f1), (p2, f2), (pd, f_drop)):
                p.write_text(json.dumps(obj) + "\n", encoding="utf-8", newline="\n")

            bdir = tdp / "trend_bundle_ok"
            r_exp = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-trend", f"v58-wave32={p1}", f"v58-wave33={p2}",
                    "--export-trend-bundle", str(bdir), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_exp.returncode, 0, r_exp.stdout + r_exp.stderr)
            self.assertIn("TREND_BUNDLE_EXPORTED:", r_exp.stdout)
            for fn in ("fleet_trend.json", "fleet_trend.csv", "fleet_trend.md", "fleet_trend.html", "bundle_manifest.json", "SHA256SUMS.txt"):
                fp = bdir / fn
                self.assertTrue(fp.is_file(), f"missing {fn}")
                self.assertEqual(fp.read_bytes().count(b"\r"), 0, f"CR in {fn}")

            r_v = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(bdir), "--require-pass"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_v.returncode, 0, r_v.stdout + r_v.stderr)
            vj = json.loads(r_v.stdout)
            self.assertEqual(vj["bundle_schema"], "nx789j.fleet.trend_bundle.v1")
            self.assertEqual((vj["checks_passed"], vj["checks_failed"]), (8, 0))

            # Tamper 1: CRLF injected into fleet_trend.csv -> rc=2
            orig_csv = (bdir / "fleet_trend.csv").read_bytes()
            (bdir / "fleet_trend.csv").write_bytes(orig_csv.replace(b"\n", b"\r\n"))
            rt1 = subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(bdir)], capture_output=True, text=True)
            self.assertEqual(rt1.returncode, 2)
            self.assertIn("pure_lf_all_text_artifacts", rt1.stdout)
            (bdir / "fleet_trend.csv").write_bytes(orig_csv)

            # Tamper 2: Untracked rogue file -> rc=2
            rg = bdir / "rogue.txt"
            rg.write_text("x\n", encoding="utf-8", newline="\n")
            rt2 = subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(bdir)], capture_output=True, text=True)
            self.assertEqual(rt2.returncode, 2)
            self.assertIn("no_untracked_files_in_bundle", rt2.stdout)
            rg.unlink()

            # Tamper 3: <script> + external URL injected into fleet_trend.html -> rc=2
            orig_h = (bdir / "fleet_trend.html").read_bytes()
            (bdir / "fleet_trend.html").write_bytes(orig_h + b"<script>x()</script>https://evil.invalid\n")
            rt3 = subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(bdir)], capture_output=True, text=True)
            self.assertEqual(rt3.returncode, 2)
            self.assertIn("html_zero_external_urls_and_scripts", rt3.stdout)
            (bdir / "fleet_trend.html").write_bytes(orig_h)

            # Tamper 4: Deleting fleet_trend.csv -> rc=2 (Check 1)
            (bdir / "fleet_trend.csv").unlink()
            rt4 = subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(bdir)], capture_output=True, text=True)
            self.assertEqual(rt4.returncode, 2)
            self.assertIn("bundle_dir_and_manifest_valid", rt4.stdout)

            # Regressed trend bundle rejected by --require-pass
            b_bad = tdp / "trend_bundle_bad"
            r_eb = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--fleet-trend", f"v58-wave33={p2}", f"v58-wave34={pd}", "--export-trend-bundle", str(b_bad)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_eb.returncode, 0, r_eb.stdout + r_eb.stderr)
            self.assertEqual(subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(b_bad)], capture_output=True, text=True).returncode, 0)
            self.assertEqual(subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(b_bad), "--require-pass"], capture_output=True, text=True).returncode, 2)

    def test_114_fleet_verify_bundle_tree_mixed_morning_trend_and_subsystem_bundles_3x7(self) -> None:
        import fleet_dashboard as fd

        with tempfile.TemporaryDirectory(prefix="test_tree_3x7_") as td:
            tdp = pathlib.Path(td)
            root = tdp / "archive_root"
            m1 = root / "morning_w33"
            m2 = tdp / "morning_w34_src"
            t_bun = root / "fleet_trend_signed"
            c_bun = root / "cam_trend_signed"

            green_in, _, _ = fd._make_offline_fleet_fixtures()
            f1 = fd.build_fleet_summary(green_in[:5])
            f2 = fd.build_fleet_summary(green_in)
            fd.export_morning_bundle(f1, m1, wave_name="v58-wave33")
            fd.export_morning_bundle(f2, m2, wave_name="v58-wave34")

            # Pass morning bundle DIRs directly to --fleet-trend + --export-trend-bundle
            r_tb = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-trend", f"v58-wave33={m1}", f"v58-wave34={m2}",
                    "--export-trend-bundle", str(t_bun), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_tb.returncode, 0, r_tb.stdout + r_tb.stderr)

            r_cb = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "trend-all", "--export-bundle", str(c_bun)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_cb.returncode, 0, r_cb.stdout + r_cb.stderr)

            h_out, m_out, j_out = tdp / "tree3.html", tdp / "tree3.md", tdp / "tree3.json"
            r_tr = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--verify-bundle-tree", str(root), "--require-pass",
                    "--html-out", str(h_out), "--md-out", str(m_out), "--json-out", str(j_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_tr.returncode, 0, r_tr.stdout + r_tr.stderr)
            tj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual((tj["bundles_pass"], tj["bundles_total"], tj["checks_passed"], tj["checks_failed"]), (3, 3, 23, 0))
            kinds = sorted(b["kind"] for b in tj["bundles"])
            self.assertEqual(kinds, ["fleet_morning", "fleet_trend", "subsystem"])
            ht = h_out.read_text(encoding="utf-8")
            self.assertEqual(ht.count("\r"), 0)
            self.assertNotIn("<script", ht.lower())
            self.assertIn("nx789j.fleet.trend_bundle.v1", ht)

            # 1-byte tamper in fleet_trend.csv MUST fail bundle tree with rc=2 (2/3 pass, 1/3 fail)
            (t_bun / "fleet_trend.csv").write_bytes((t_bun / "fleet_trend.csv").read_bytes() + b"!")
            r_bad = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle-tree", str(root), "--require-pass"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2)
            tbj = json.loads(r_bad.stdout)
            self.assertEqual((tbj["bundles_pass"], tbj["bundles_fail"]), (2, 1))

    def test_115_fleet_normalize_15_of_15_trend_schemas_bio_gnss_cam_video_arkit_store_and_safety_guards(self) -> None:
        import fleet_dashboard as fd

        tr_cva = {
            "schema": "nx789j.cam_video_arkit.trend.v1", "readonly": True, "verdict": "PASS", "overall_pass": True,
            "wave_count": 4, "checks_passed": 15, "checks_failed": 0,
            "negative_guards": {"g1": "CAUGHT", "g2": "CAUGHT", "g3": "CAUGHT", "g4": "CAUGHT", "g5": "CAUGHT"},
        }
        tr_bio = {
            "schema": "nx789j.bio_gnss.trend.v1", "readonly": True, "verdict": "PASS", "overall_pass": True,
            "wave_labels": ["v58-w6", "v58-w7", "v58-w9"], "tz_spi_touched": False,
            "checks_passed": 12, "checks_failed": 0, "negative_guards": {"g_spi": "CAUGHT", "g_qmi": "CAUGHT"},
        }
        tr_store = {
            "schema": "nx789j.store.trend.v1", "readonly": True, "verdict": "PASS", "overall_pass": True,
            "wave_labels": ["v58-w6", "v58-w7", "v58-w8"], "zero_pii_ok": True,
            "checks_passed": 10, "checks_failed": 0, "negative_guards": {"g_pii": "CAUGHT", "g_sig": "CAUGHT"},
        }
        f_ok = fd.build_fleet_summary([("cva", tr_cva), ("bio", tr_bio), ("st", tr_store)])
        self.assertEqual(f_ok["verdict"], "PASS")
        self.assertEqual((f_ok["counts"]["trends_pass"], f_ok["counts"]["trends_total"]), (3, 3))
        by_dom = {t["domain"]: t for t in f_ok["subsystem_trends"]}
        self.assertEqual(by_dom["bio_gnss"]["wave_count"], 3)
        self.assertEqual(by_dom["store"]["wave_count"], 3)

        # Safety breaches across all 4 hardware/privacy invariants MUST fail-closed to P0_CRITICAL
        for field, val, code in (
            ("tz_spi_touched", True, "TZ_SPI_TOUCHED"),
            ("zero_pii_ok", False, "PII_LEAK_DETECTED"),
            ("pmic_writes", 1, "PMIC_WRITE_VIOLATION"),
            ("shared_rails_touched", 1, "SHARED_RAIL_MUTATION"),
        ):
            bad_tr = dict(tr_bio, **{field: val})
            f_bad = fd.build_fleet_summary([("bad", bad_tr)])
            self.assertEqual(f_bad["verdict"], "FAIL", f"{field}={val}")
            self.assertFalse(f_bad["safety_invariants_ok"])
            self.assertTrue(any(a["severity"] == "P0_CRITICAL" and code in a["detail"] for a in f_bad["action_items"]), f_bad["action_items"])

    def test_116_fleet_offline_fixture_all_includes_trend_bundle_and_116_test_milestone(self) -> None:
        r = subprocess.run(
            [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--offline-fixture", "all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        obj = json.loads(r.stdout)
        self.assertEqual(obj["verdict"], "PASS")
        self.assertEqual(obj["checks_failed"], 0)
        self.assertGreaterEqual(obj["checks_passed"], 7)
        self.assertEqual(obj["checks"].get("trend_bundle_export_verify_and_tree"), "PASS")

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 116)

    def test_117_verify_cam_live_v58_wave9_post_preview_43mb_lazy_m3_calibration_and_leak_guards(self) -> None:
        import verify_cam_live as vcl

        # 1) Standalone sanitized v58-wave9 live silicon post-preview fixture (#1248):
        #    sessions=1, f3a>0, shots=0, rss=43747KB (<= 64 MiB), svm_live=0KB, mfnr/hdr/udc=0 (lazy) -> PASS!
        r_w9 = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "v58-wave9-live"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_w9.returncode, 0, r_w9.stdout + r_w9.stderr)
        w9 = json.loads(r_w9.stdout)
        self.assertEqual(w9["verdict"], "PASS")
        self.assertEqual(w9["checks_failed"], 0)
        mem_chk = next(c for c in w9["checks"] if c["name"] == "cam3ad_diag_live_daemon_memory_ok")
        self.assertTrue(mem_chk["pass"], mem_chk)
        self.assertIn("rss=43747KB/65536KB", mem_chk["detail"])
        self.assertIn("lazy_m3=True", mem_chk["detail"])

        # 2) Post-preview leak guards & post-shutter strictness MUST remain FAIL!
        p9, s9, ps9, cr9, lg9, prof9 = vcl._make_fixture("v58-wave9-live")
        d9 = json.loads(vcl._make_fixture_diag("v58-wave9-live"))
        # RSS > 64 MiB while shots=0 -> FAIL
        self.assertEqual(
            vcl.verify_camera_live(p9, s9, ps9, cr9, lg9, expect_profile="any", diag_json_text=json.dumps(dict(d9, daemon_cur_rss_kb=70000)))["verdict"],
            "FAIL",
        )
        # Live SVM > 0 KB while idle -> FAIL
        self.assertEqual(
            vcl.verify_camera_live(p9, s9, ps9, cr9, lg9, expect_profile="any", diag_json_text=json.dumps(dict(d9, daemon_svm_live_kb=4096)))["verdict"],
            "FAIL",
        )
        # Actual shutter shot served (shots=1) with mfnr/hdr/udc still 0 -> FAIL
        self.assertEqual(
            vcl.verify_camera_live(p9, s9, ps9, cr9, lg9, expect_profile="any", diag_json_text=json.dumps(dict(d9, daemon_mf_shots=1)))["verdict"],
            "FAIL",
        )

        # 3) --offline-fixture all includes v58-wave9-live + both post-preview leak guards CAUGHT
        r_all = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_all.returncode, 0, r_all.stdout + r_all.stderr)
        ao = json.loads(r_all.stdout)
        self.assertIn("v58-wave9-live", ao["profiles"])
        self.assertEqual(ao["negative_guards"].get("tamper-v58w9-post-preview-rss-leak"), "CAUGHT")
        self.assertEqual(ao["negative_guards"].get("tamper-v58w9-post-preview-svm-leak"), "CAUGHT")

    def test_118_verify_cam_live_trend_dir_same_wave_dedup_and_verify_signed_inputs_tamper_exit2(self) -> None:
        import verify_cam_live as vcl

        pw7, sw7, psw7, cw7, lw7, profw7 = vcl._make_fixture("v58-wave7-live")
        dw7 = json.loads(vcl._make_fixture_diag("v58-wave7-live"))
        pw9, sw9, psw9, cw9, lw9, profw9 = vcl._make_fixture("v58-wave9-live")
        dw9 = json.loads(vcl._make_fixture_diag("v58-wave9-live"))
        r6 = vcl.verify_camera_live(
            "CAM3AD_PING_OK status=0 libs=1 awb=0 aec=0 pdlib=0 sessions=0 f3a=0 fpd=0\n",
            sw7, psw7, cw7, lw7, expect_profile=profw7,
        )
        r7 = vcl.verify_camera_live(pw7, sw7, psw7, cw7, lw7, expect_profile=profw7, diag_json_text=json.dumps(dw7))
        r9 = vcl.verify_camera_live(pw9, sw9, psw9, cw9, lw9, expect_profile=profw9, diag_json_text=json.dumps(dw9))

        with tempfile.TemporaryDirectory(prefix="test_cam_dedup_") as td:
            tdir = pathlib.Path(td) / "cam_waves"
            tdir.mkdir()
            (tdir / "v58-wave6.json").write_text(json.dumps(r6) + "\n", encoding="utf-8", newline="\n")
            # Duplicate wave7: stale flat JSON (no NEON) + signed bundle (NEON=11) -> signed bundle MUST win!
            (tdir / "v58-wave7.json").write_text(json.dumps(r6) + "\n", encoding="utf-8", newline="\n")
            vcl.export_cam_bundle(r7, tdir / "v58-wave7_bundle")
            vcl.export_cam_bundle(r9, tdir / "v58-wave9")

            r_ok = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--trend-dir", str(tdir), "--verify-signed-inputs"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            jo = json.loads(r_ok.stdout)
            self.assertTrue(jo["overall_pass"])
            self.assertEqual(jo["wave_count"], 3)
            self.assertEqual([row["wave"] for row in jo["rows"]], ["v58-wave6", "v58-wave7", "v58-wave9"])
            self.assertEqual(jo["rows"][1]["neon_kernels"], 11)
            self.assertEqual(jo["latest_neon_kernels"], 16)

            # Tamper 1 byte inside signed bundle v58-wave7_bundle -> MUST fail-closed rc=2 (never fall back to flat JSON!)
            md7 = tdir / "v58-wave7_bundle" / "cam_report.md"
            orig_md7 = md7.read_bytes()
            md7.write_bytes(orig_md7 + b"!")
            r_bad = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--trend-dir", str(tdir), "--verify-signed-inputs"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2)
            jb = json.loads(r_bad.stdout)
            self.assertFalse(jb["overall_pass"])
            self.assertTrue(any("SIGNED_INPUT_TAMPERED" in x for x in jb["regressions"]), jb["regressions"])

            # Direct --trend with tampered bundle dir + --verify-signed-inputs MUST also exit 2
            r_dir_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_live.py"),
                    "--trend", str(tdir / "v58-wave7_bundle"), str(tdir / "v58-wave9"),
                    "--verify-signed-inputs",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_dir_bad.returncode, 2)
            self.assertIn("SIGNED_INPUT_TAMPERED", r_dir_bad.stdout)

    def test_119_fleet_trend_dir_same_wave_dedup_nested_history_and_verify_signed_inputs_tamper_exit2(self) -> None:
        import fleet_dashboard as fd

        sub1 = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 85, "checks_failed": 0}
        sub2 = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 106, "checks_failed": 0}
        f_w32 = fd.build_fleet_summary([("c", sub1)])
        f_w32["wave_name"] = "v58-wave32"
        f_w33 = fd.build_fleet_summary([("c", sub1)])
        f_w33["wave_name"] = "v58-wave33"
        f_w34 = fd.build_fleet_summary([("c", sub2)])
        f_w34["wave_name"] = "v58-wave34"

        with tempfile.TemporaryDirectory(prefix="test_fl_dedup_") as td:
            tdp = pathlib.Path(td)
            arch = tdp / "fleet_archive"
            arch.mkdir()
            # Flat stale v58-wave34.json (assertions=85) + signed morning_w34 (assertions=106, ALSO has nested history/v58-wave34.json & history/v58-wave32.json!)
            stale34 = dict(f_w33, wave_name="v58-wave34")
            (arch / "v58-wave34.json").write_text(json.dumps(stale34) + "\n", encoding="utf-8", newline="\n")
            m34 = arch / "morning_w34"
            fd.export_morning_bundle(f_w32, m34, wave_name="v58-wave32")
            fd.export_morning_bundle(f_w34, m34, wave_name="v58-wave34")

            j_ok = tdp / "ok.json"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-trend-dir", str(arch), "--verify-signed-inputs",
                    "--json-out", str(j_ok), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            led = json.loads(j_ok.read_text(encoding="utf-8"))
            self.assertTrue(led["overall_pass"])
            # Exactly 2 waves (v58-wave32 from unique history + v58-wave34 deduplicated to signed primary assertions=106!)
            self.assertEqual([row["wave"] for row in led["rows"]], ["v58-wave32", "v58-wave34"])
            self.assertEqual(led["latest_assertions_passed"], 106)
            self.assertEqual(led["input_integrity_errors"], [])

            # Tamper 1 byte inside morning_w34/fleet_summary.md -> MUST fail-closed rc=2 even without --fail-on-regression!
            (m34 / "fleet_summary.md").write_bytes((m34 / "fleet_summary.md").read_bytes() + b"!")
            j_bad, h_bad = tdp / "bad.json", tdp / "bad.html"
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-trend-dir", str(arch), "--verify-signed-inputs",
                    "--json-out", str(j_bad), "--html-out", str(h_bad),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2)
            lb = json.loads(j_bad.read_text(encoding="utf-8"))
            self.assertFalse(lb["overall_pass"])
            self.assertTrue(any("SIGNED_INPUT_TAMPERED" in e for e in lb["input_integrity_errors"]))
            self.assertIn("Signed Input Integrity Violations", r_bad.stdout)
            self.assertIn("Signed Input Integrity Violations", h_bad.read_text(encoding="utf-8"))

    def test_120_verify_cam_live_trend_all_dedup_guard_and_120_test_milestone(self) -> None:
        r = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "trend-all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        obj = json.loads(r.stdout)
        self.assertEqual(obj["verdict"], "PASS")
        self.assertEqual(obj["checks_failed"], 0)
        self.assertGreaterEqual(obj["checks_passed"], 15)
        self.assertIn("trend-dir-dedup-signed-priority", obj["trend_suites"])
        self.assertEqual(obj["negative_guards"].get("tamper_trend_dir_signed_input"), "CAUGHT")

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 120)

    def test_121_verify_cam_live_serial_v58_wave9_dual_session_and_benign_smmu_zero_guard(self) -> None:
        import verify_cam_live as vcl

        r = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "serial-all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        obj = json.loads(r.stdout)
        self.assertEqual(obj["schema"], "nx789j.cam.serial.v1")
        self.assertEqual(obj["verdict"], "PASS")
        self.assertGreaterEqual(obj["checks_passed"], 30)
        self.assertEqual(obj["checks_failed"], 0)
        w9s = obj["scenarios"].get("v58-wave9-live-dual-session")
        self.assertIsNotNone(w9s)
        self.assertEqual((w9s["verdict"], w9s["stream_starts"], w9s["powerdowns"]), ("PASS", 2, 2))
        self.assertEqual(obj["negative_guards"].get("fault-powerdown-dma-leak"), "CAUGHT")
        self.assertGreaterEqual(len(obj["negative_guards"]), 6)

        # Benign zero-fault statements MUST NOT false-trigger serial_zero_smmu_faults,
        # while genuine SMMU faults MUST still fail!
        clean_log = (
            "dcam: live: reserved 3-slot contiguous DMA pool (3x15360 KiB, active=0 dma_held=0)\n"
            "dcam: live: /dev/redwood-camera ready (major=19, active=0 dma_held=0)\n"
            "summary: 0 smmu faults; zero smmu fault; smmu_faults=0\n"
        )
        rc_ok = vcl.verify_camera_serial_log(clean_log)
        self.assertEqual(rc_ok["verdict"], "PASS", rc_ok)
        rc_bad = vcl.verify_camera_serial_log(clean_log + "dcam: SMMU fault detected: sgfsr=0x402\n")
        self.assertEqual(rc_bad["verdict"], "FAIL")

    def test_122_fleet_export_bundle_verify_signed_inputs_prev_fleet_dir_and_tamper_exit2(self) -> None:
        import fleet_dashboard as fd

        sub1 = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 85, "checks_failed": 0}
        sub2 = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 105, "checks_failed": 0}
        f35 = fd.build_fleet_summary([("c", sub1)])
        f35["wave_name"] = "v58-wave35"

        with tempfile.TemporaryDirectory(prefix="test_exp_vsig_") as td:
            tdp = pathlib.Path(td)
            m35 = tdp / "morning_w35"
            fd.export_morning_bundle(f35, m35, wave_name="v58-wave35")

            in36 = tdp / "cam36.json"
            in36.write_text(json.dumps(sub2) + "\n", encoding="utf-8", newline="\n")
            m36 = tdp / "morning_w36"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--input", str(in36), "--wave-name", "v58-wave36",
                    "--prev-fleet", str(m35), "--verify-signed-inputs",
                    "--export-bundle", str(m36), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            man36 = json.loads((m36 / "bundle_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual((man36["verdict"], man36["diff_verdict"], man36["waves_in_trend"]), ("PASS", "PASS", 2))
            self.assertEqual(man36["input_integrity_errors"], [])

            # Tamper 1 byte inside prior signed morning bundle m35 -> --export-bundle --verify-signed-inputs MUST exit 2!
            (m35 / "fleet_summary.md").write_bytes((m35 / "fleet_summary.md").read_bytes() + b"!")
            m36_bad = tdp / "morning_w36_bad"
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--input", str(in36), "--wave-name", "v58-wave36",
                    "--prev-fleet", str(m35), "--verify-signed-inputs",
                    "--export-bundle", str(m36_bad),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2)
            man_bad = json.loads((m36_bad / "bundle_manifest.json").read_text(encoding="utf-8"))
            self.assertFalse(man_bad["overall_pass"])
            self.assertTrue(any("SIGNED_INPUT_TAMPERED" in e for e in man_bad["input_integrity_errors"]))

            # Tampered bundle inside --history-dir MUST also fail-closed with rc=2!
            hdir = tdp / "hist_root"
            hdir.mkdir()
            shutil.copytree(m35, hdir / "morning_w35")
            m36_hbad = tdp / "morning_w36_hbad"
            r_hbad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--input", str(in36), "--wave-name", "v58-wave36",
                    "--history-dir", str(hdir), "--verify-signed-inputs",
                    "--export-bundle", str(m36_hbad),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_hbad.returncode, 2)

    def test_123_fleet_verify_generic_bundle_artifact_count_fallback_from_sha256sums(self) -> None:
        import fleet_dashboard as fd

        # Mirrors real v58-wave9 sysopt signed bundle where bundle_manifest.json omits `artifact_count`/`artifacts`
        with tempfile.TemporaryDirectory(prefix="test_gen_cnt_") as td:
            root = pathlib.Path(td)
            bdir = root / "sysopt_sub"
            bdir.mkdir()
            vj = (json.dumps({"schema": "nx789j.sysopt.verify.v1", "verdict": "PASS", "readonly": True}) + "\n").encode("utf-8")
            md = b"# sysopt report\n"
            mb = (json.dumps({"schema": "nx789j.sysopt.bundle.v1", "readonly": True, "verdict": "PASS", "overall_pass": True}) + "\n").encode("utf-8")
            (bdir / "sysopt_verdict.json").write_bytes(vj)
            (bdir / "sysopt_report.md").write_bytes(md)
            (bdir / "bundle_manifest.json").write_bytes(mb)
            sums = sorted([
                ("bundle_manifest.json", fd._sha256_bytes(mb)),
                ("sysopt_report.md", fd._sha256_bytes(md)),
                ("sysopt_verdict.json", fd._sha256_bytes(vj)),
            ])
            (bdir / "SHA256SUMS.txt").write_text("".join(f"{h}  {p}\n" for p, h in sums), encoding="utf-8", newline="\n")

            res = fd.verify_bundle_tree(root, require_pass=True)
            self.assertTrue(res["overall_pass"], res)
            self.assertEqual(res["bundles"][0]["artifact_count"], 3)
            self.assertEqual(res["checks_passed"], 7)

    def test_124_wave36_serial_and_export_bundle_interop_124_test_milestone(self) -> None:
        import verify_cam_live as vcl

        s = vcl.run_offline_serial_suite()
        self.assertEqual(s["verdict"], "PASS")
        self.assertGreaterEqual(s["checks_passed"], 30)
        self.assertEqual(s["checks_failed"], 0)

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 124)

    def test_125_fleet_compare_fleet_signed_morning_bundle_dirs_and_verify_signed_inputs_tamper_exit2(self) -> None:
        import fleet_dashboard as fd

        sub1 = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 85, "checks_failed": 0}
        sub2 = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 105, "checks_failed": 0}
        f36 = fd.build_fleet_summary([("c", sub1)])
        f37 = fd.build_fleet_summary([("c", sub2)])

        with tempfile.TemporaryDirectory(prefix="test_cmp_vsig_") as td:
            tdp = pathlib.Path(td)
            m36 = tdp / "morning_w36"
            m37 = tdp / "morning_w37"
            fd.export_morning_bundle(f36, m36, wave_name="v58-wave36")
            fd.export_morning_bundle(f37, m37, wave_name="v58-wave37")

            j_ok, h_ok, md_ok = tdp / "ok.json", tdp / "ok.html", tdp / "ok.md"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--compare-fleet", str(m36), str(m37), "--verify-signed-inputs",
                    "--json-out", str(j_ok), "--html-out", str(h_ok), "--md-out", str(md_ok),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            dj = json.loads(j_ok.read_text(encoding="utf-8"))
            self.assertTrue(dj["overall_pass"])
            self.assertEqual(dj["input_integrity_errors"], [])
            self.assertEqual(h_ok.read_bytes().count(b"\r"), 0)
            self.assertNotIn("<script", h_ok.read_text(encoding="utf-8").lower())

            # Tamper 1 byte inside BASE morning bundle -> MUST fail-closed rc=2 even without --fail-on-regression!
            orig_b = (m36 / "fleet_summary.md").read_bytes()
            (m36 / "fleet_summary.md").write_bytes(orig_b + b"!")
            j_b = tdp / "bad_base.json"
            r_b = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--compare-fleet", str(m36), str(m37), "--verify-signed-inputs",
                    "--json-out", str(j_b),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_b.returncode, 2)
            db = json.loads(j_b.read_text(encoding="utf-8"))
            self.assertFalse(db["overall_pass"])
            self.assertTrue(any("SIGNED_INPUT_TAMPERED" in x for x in db["blocking_reasons"]))
            (m36 / "fleet_summary.md").write_bytes(orig_b)

            # Tamper 1 byte inside CAND morning bundle fleet_trend.csv -> MUST fail-closed rc=2!
            (m37 / "fleet_trend.csv").write_bytes((m37 / "fleet_trend.csv").read_bytes() + b"!")
            r_c = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--compare-fleet", str(m36), str(m37), "--verify-signed-inputs",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_c.returncode, 2)
            self.assertIn("SIGNED_INPUT_TAMPERED", r_c.stdout)

    def test_126_fleet_offline_fixture_bundle_all_3classes_41_checks_and_6_tamper_guards(self) -> None:
        r = subprocess.run(
            [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--offline-fixture", "bundle-all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        obj = json.loads(r.stdout)
        self.assertEqual(obj["schema"], "nx789j.fleet.bundle_verify.v1")
        self.assertEqual(obj["mode"], "offline-fixture-bundle-all")
        self.assertEqual(obj["verdict"], "PASS")
        self.assertTrue(obj["overall_pass"])
        self.assertGreaterEqual(obj["checks_passed"], 46)
        self.assertEqual(obj["checks_failed"], 0)
        for sc in ("export-and-verify-morning-bundle", "export-and-verify-trend-bundle", "verify-mixed-3class-bundle-tree"):
            self.assertEqual(obj["scenarios"][sc]["verdict"], "PASS", obj["scenarios"])
        ng = obj["negative_guards"]
        self.assertGreaterEqual(len(ng), 7)
        self.assertTrue(all(v == "CAUGHT" for v in ng.values()), ng)

    def test_127_fleet_normalize_bundle_audit_accepts_fleet_bundle_all_without_self_recursion(self) -> None:
        import fleet_dashboard as fd

        ba = fd.run_offline_fleet_bundle_suite()
        norm = fd.normalize_bundle_audit(ba, source="fleet_dashboard:bundle-all")
        self.assertIsNotNone(norm)
        self.assertEqual(norm["domain"], "fleet")
        self.assertTrue(norm["overall_pass"])
        self.assertGreaterEqual(norm["checks_passed"], 46)
        self.assertEqual((norm["neg_guards_caught"], norm["neg_guards_total"]), (7, 7))

        # Confirm discover_offline_ci_jobs NEVER recursively schedules fleet_dashboard.py itself
        with tempfile.TemporaryDirectory(prefix="test_no_rec_") as td:
            mrepo = pathlib.Path(td)
            (mrepo / "scripts" / "cam_eval").mkdir(parents=True)
            shutil.copy2(THIS_DIR / "fleet_dashboard.py", mrepo / "scripts" / "cam_eval" / "fleet_dashboard.py")
            jobs = fd.discover_offline_ci_jobs(mrepo, include_diffs=True, include_bundles=True, include_trends=True)
            self.assertFalse(any("fleet_dashboard.py" in str(j.get("script", "")) for j in jobs), jobs)

    def test_128_wave37_compare_fleet_xss_escape_and_128_test_milestone(self) -> None:
        import fleet_dashboard as fd

        sub = {"schema": "nx789j.cam.verify.v1", "verdict": "PASS", "readonly": True, "checks_passed": 105, "checks_failed": 0}
        f1 = fd.build_fleet_summary([("c", sub)])
        diff = fd.compare_fleet_summaries(f1, f1, input_integrity_errors=["SIGNED_INPUT_TAMPERED:<script>cf()</script>"])
        self.assertFalse(diff["overall_pass"])
        ht = fd.render_fleet_diff_html(diff)
        self.assertEqual(ht.count("\r"), 0)
        self.assertNotIn("<script>cf()</script>", ht)
        self.assertIn("&lt;script&gt;cf()&lt;/script&gt;", ht)

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 128)

    def test_129_fleet_serial_ble_adv_sanitizer_redacts_only_ble_adv_preserves_real_pii(self) -> None:
        import fleet_dashboard as fd

        raw = (
            'mpss-m1: boot #0 MPSS READY in 587 ms\n'
            'bt: s3 rx LE adv 82:05:30:58:70:92 (ev=4,at=0,rssi=-105,u16=000000,mfg=000000,nm="861234567890123")\n'
            'mpss-m1: real_leak IMEI=359876543210987\n'
            'bt: local_non_adv_id=351111222233334\n'
        )
        with tempfile.TemporaryDirectory(prefix="test_ble_san_") as td:
            tdp = pathlib.Path(td)
            src = tdp / "com6_raw.log"
            src.write_text(raw, encoding="utf-8", newline="\n")
            orig_bytes = src.read_bytes()

            eff, info = fd.sanitize_serial_log_for_fleet(src, tdp / "work")
            self.assertTrue(info["applied"])
            self.assertEqual(info["ble_adv_redacted_lines"], 1)
            self.assertNotEqual(eff, src)
            self.assertEqual(src.read_bytes(), orig_bytes)  # strictly read-only on original!
            san_txt = eff.read_text(encoding="utf-8")
            self.assertIn('nm="<BLE_ADV_NAME_REDACTED>"', san_txt)
            self.assertNotIn("861234567890123", san_txt)
            # Real PII lines MUST remain untouched so PII_LEAK_DETECTED is never weakened!
            self.assertIn("IMEI=359876543210987", san_txt)
            self.assertIn("local_non_adv_id=351111222233334", san_txt)

            # Clean log without BLE 15-digit adv returns original path unchanged
            clean_src = tdp / "com6_clean.log"
            clean_src.write_text('bt: s3 rx LE adv 11:22:33:44:55:66 (nm="AirPods")\n', encoding="utf-8", newline="\n")
            eff2, info2 = fd.sanitize_serial_log_for_fleet(clean_src, tdp / "work2")
            self.assertEqual(eff2, clean_src)
            self.assertFalse(info2["applied"])
            self.assertEqual(info2["ble_adv_redacted_lines"], 0)

    def test_130_fleet_serial_calibrations_eliminate_cold_boot_fps_and_fail_closed_on_real_faults(self) -> None:
        import fleet_dashboard as fd

        efs_fp = {
            "schema": "nx789j.efsgate.serial.v1", "readonly": True, "mode": "serial-log", "verdict": "FAIL",
            "zero_pii_ok": True, "lun5_touched": False, "boot_b_intact": True, "checks_passed": 8, "checks_failed": 1,
            "summary": {
                "snapshot_parts": 4, "snapshot_kib": 12416, "verify_clean_count": 0, "shutdown_clean_seen": False,
                "rollback_ok_count": 0, "rmtfs_shadow_open_count": 2, "rmts_iovec_fatal_count": 0, "denied_count": 0, "tamper_count": 0,
            },
            "failures": ["serial_verify_clean_present: verify_clean_count=0"],
            "checks": [
                {"name": "serial_zero_pii", "pass": True, "detail": "clean"},
                {"name": "serial_verify_clean_present", "pass": False, "detail": "verify_clean_count=0"},
            ],
        }
        store_fp = {
            "schema": "nx789j.store.serial.v1", "readonly": True, "mode": "serial-log", "verdict": "FAIL",
            "overall_pass": False, "zero_pii_ok": True, "lun5_touched": False, "boot_b_intact": True,
            "checks_passed": 5, "checks_failed": 1, "fatal_errors": [], "secret_leaks": [], "rewrites": [],
            "failures": ["serial_plaintext_ipa_rewrite: no plaintext IPA rewrite OK line found"],
            "checks": [
                {"name": "serial_zero_secret_leak", "pass": True, "detail": "0"},
                {"name": "serial_appstored_dylib_loaded", "pass": True, "detail": "ok"},
                {"name": "serial_path_b_armed", "pass": True, "detail": "ok"},
                {"name": "serial_plaintext_ipa_rewrite", "pass": False, "detail": "none"},
                {"name": "serial_zero_fatal_store_mi_errors", "pass": True, "detail": "0"},
                {"name": "serial_zero_store_crashes", "pass": True, "detail": "0"},
            ],
        }
        gpu_fp = {
            "schema": "nx789j.gpu.serial.v1", "readonly": True, "mode": "serial-log-replay", "verdict": "FAIL",
            "zero_pii_ok": True, "lun5_touched": False, "boot_b_intact": True, "gpu_faults": 0, "gpu_fault_detected": False,
            "prime_inventory_failed": 0, "checks_passed": 9, "checks_failed": 1,
            "failures": ["serial_redwood_metal_banner_present: rev=None tags=[]"],
            "warnings": ["app_metal_problem_warnings=2"],
            "checks": [
                {"name": "serial_zero_pii", "pass": True, "detail": "ok"},
                {"name": "serial_redwood_metal_banner_present", "pass": False, "detail": "rev=None"},
            ],
        }
        benign_log = (
            "redwood-metal: backboardd opened AdrenoMetal a4f768f6+G26-v58 + m2v 87a869f7+0096 (cache=/tmp CLKU=MiniIOSurface: opened\n"
            "gpu2-metal[SBRendererService 219]: problem: native-metal: newLibraryWithSource: program_source:420:10: fatal error: 'CIKernelMetalLib.h' file not found\n"
            "gpu2-metal[Measure 392]: problem: native-metal: render pipeline refused: render pipeline: Translation { error: Unsupported(Unsupported { feature: Tessellation\n"
        )

        cal_res, cals = fd.calibrate_serial_log_verdicts([("efs", efs_fp), ("st", store_fp), ("gpu", gpu_fp)], benign_log, strict_serial=False)
        codes = [c["code"] for c in cals]
        self.assertIn("EFSGATE_ZERO_SSR_COLD_BOOT_CALIBRATED", codes)
        self.assertIn("STORE_NO_DOWNLOAD_TRIGGERED_CALIBRATED", codes)
        self.assertIn("GPU_METAL_BANNER_UART_INTERLEAVE_CALIBRATED", codes)
        self.assertIn("GPU_BENIGN_STOCK_SHADER_WARN_CALIBRATED", codes)
        fleet_cal = fd.build_fleet_summary(cal_res)
        self.assertEqual(fleet_cal["verdict"], "PASS", fleet_cal)
        self.assertEqual(fleet_cal["counts"]["p0_critical"], 0)
        self.assertEqual(fleet_cal["counts"]["p1_high"], 0)
        self.assertEqual(fleet_cal["counts"]["p2_medium"], 0)

        # strict_serial=True MUST preserve raw uncalibrated failures
        raw_res, raw_cals = fd.calibrate_serial_log_verdicts([("efs", efs_fp), ("st", store_fp), ("gpu", gpu_fp)], benign_log, strict_serial=True)
        self.assertEqual(raw_cals, [])
        self.assertEqual(fd.build_fleet_summary(raw_res)["counts"]["subsystems_fail"], 3)

        # Negative fail-closed guards: real tamper / real store fatal / real GPU compile_failed or backboardd problem MUST NOT calibrate!
        efs_tamper = dict(efs_fp, summary=dict(efs_fp["summary"], tamper_count=1))
        st_fatal = dict(store_fp, fatal_errors=["AMS-505"])
        gpu_real_fail = dict(gpu_fp, failures=["serial_prime_zero_mismatch_and_inventory_clean: compile_failed=18"])
        gpu_bad_warn = dict(gpu_fp, verdict="PASS", checks_failed=0, failures=[], warnings=["app_metal_problem_warnings=1"])
        bad_log = "gpu2-metal[backboardd 25]: problem: native-metal: unexpected shader crash\n"

        neg_res, neg_cals = fd.calibrate_serial_log_verdicts(
            [("efs", efs_tamper), ("st", st_fatal), ("gpu1", gpu_real_fail)], benign_log, strict_serial=False
        )
        self.assertEqual(neg_cals, [])
        self.assertEqual(fd.build_fleet_summary(neg_res)["counts"]["subsystems_fail"], 3)

        neg_warn_res, neg_warn_cals = fd.calibrate_serial_log_verdicts([("gpu", gpu_bad_warn)], bad_log, strict_serial=False)
        self.assertEqual(neg_warn_cals, [])
        self.assertEqual(fd.build_fleet_summary(neg_warn_res)["verdict"], "WARN")

    def test_131_fleet_silicon_wave_snapshot_and_multiwave_trend_boot_thermal_svg_and_bundle(self) -> None:
        import fleet_dashboard as fd

        with tempfile.TemporaryDirectory(prefix="test_sil_trend_") as td:
            tdp = pathlib.Path(td)
            specs = [
                ("t155-full-platform-v58-wave9", "6f715388", 72.3, 540, 1958400, 100, 894, None, None, 12, 14, 34579, 55.7, 67.2, ""),
                ("t155-full-platform-v58-wave10", "421eff0e", 76.4, 459, 3513600, 100, 859, None, None, 13, 14, 34575, 44.8, 78.4, ""),
                ("t155-full-platform-v58-wave11", "6a225ff5", 62.8, 428, 1017600, 0, 10027, 7, 121, 13, 14, 33780, 42.8, 86.1, "online cpu mask 0x7f\n"),
            ]
            snaps: List[Tuple[str, Dict[str, Any]]] = []
            for dname, sha, boot_s, soc_dc, pkhz, pbusy, cl5, acpu, ma, c7p, c7t, c7ms, tmin, tmax, cmask in specs:
                wd = tdp / dname
                (wd / "fleet_live_bundle_01" / "verdicts").mkdir(parents=True)
                dark_out = (
                    (f"hw.ncpu: 7\nhw.activecpu: {acpu}\n" if acpu is not None else "")
                    + f"perf_khz=384000/3072000 busy0=1% prime_khz={pkhz}/3513600 busy1={pbusy}% soc_dc={soc_dc} cl5={cl5} ddr_ib=0x200 gslp=2000\n"
                    + (f"kern.redwood.battery_current_ma: {ma}\nkern.redwood.battery_temperature_c: 35\n" if ma is not None else "")
                )
                acc = {
                    "trial": dname, "git_commit": sha, "boot_to_com7_s": boot_s,
                    "checks": {"ips_after_ui": 0, "dark_t60s": {"rc": 0, "out": dark_out}},
                }
                (wd / f"{dname}_accept.json").write_text(json.dumps(acc) + "\n", encoding="utf-8", newline="\n")
                (wd / "fleet_live_bundle_01" / "fleet_summary.json").write_text(
                    json.dumps({"live_com7_summary": {"jobs_pass": c7p, "jobs_total": c7t, "total_elapsed_ms": c7ms, "total_retries": 0}}) + "\n",
                    encoding="utf-8", newline="\n",
                )
                (wd / "fleet_live_bundle_01" / "verdicts" / "sysopt.json").write_text(
                    json.dumps({
                        "schema": "nx789j.sysopt.verify.v1", "verdict": "PASS", "readonly": True,
                        "parsed": {"cpu_stats": {"soc_dc": soc_dc, "prime_khz": pkhz, "busy1_pct": pbusy}, "bright_power": {"cl5": cl5}, "health": {"ips_total": 0}},
                    }) + "\n",
                    encoding="utf-8", newline="\n",
                )
                com6_txt = (
                    f"mpss-m1: boot #0 MPSS READY in 587 ms\n"
                    f"dcpu: governor: cpu 3072000 kHz prime {pkhz} kHz GPU 342 MHz hottest {tmax} C\n"
                    f"dcpu: governor: cpu 384000 kHz prime {pkhz} kHz GPU 342 MHz hottest {tmin} C\n"
                    f"{cmask}"
                )
                (wd / f"com6_{dname}.log").write_text(com6_txt, encoding="utf-8", newline="\n")
                snap = fd.extract_silicon_wave_snapshot(wd, tdp, replay_com6=False)
                # Inject one clean PASS subsystem so trend verdict is PASS
                snap["subsystems"] = [{"key": "cam_serial", "name": "Camera COM6", "schema": "nx789j.cam.serial.v1", "status": "PASS", "checks_passed": 8, "checks_failed": 0, "safety_breaches": []}]
                snap["counts"]["subsystems_total"] = 1
                snap["counts"]["subsystems_pass"] = 1
                snap["verdict"] = "PASS"
                snap["overall_pass"] = True
                snaps.append((snap["wave_name"], snap))

            led = fd.build_fleet_trend_ledger(snaps)
            self.assertTrue(led["overall_pass"], led)
            self.assertTrue(led["has_silicon_telemetry"])
            self.assertEqual(led["latest_cold_boot_s"], 62.8)
            self.assertEqual(led["net_cold_boot_delta_s"], -9.5)
            self.assertEqual(led["latest_soc_temp_c"], 42.8)
            self.assertEqual(led["net_soc_temp_delta_c"], -11.2)
            self.assertEqual(led["latest_psci_cl5"], 10027)
            self.assertEqual(led["latest_active_cpus"], 7)
            self.assertEqual(led["latest_dark_batt_current_ma"], 121)

            md = fd.render_fleet_trend_markdown(led)
            self.assertIn("Real-Silicon Cold-Boot, Thermal & Power Evolution", md)
            self.assertIn("62.8", md)
            self.assertIn("+121", md)
            csv_txt = fd.format_fleet_trend_csv(led)
            self.assertEqual(csv_txt.count("\r"), 0)
            self.assertIn("cold_boot_s", csv_txt.splitlines()[0])
            self.assertIn("dark_batt_current_ma", csv_txt.splitlines()[0])

            ht = fd.render_fleet_trend_html(led)
            self.assertEqual(ht.count("\r"), 0)
            self.assertIn("Real-Silicon Cold-Boot &amp; Thermal Evolution", ht)
            self.assertIn("<svg ", ht)
            self.assertNotIn("<script", ht.lower())
            self.assertNotIn("http://", ht.lower())
            self.assertNotIn("https://", ht.lower())

            tb = tdp / "signed_silicon_trend"
            man = fd.export_fleet_trend_bundle(led, tb)
            self.assertTrue(man["self_verify_ok"])
            vt = fd.verify_bundle_tree(tb, require_pass=True)
            self.assertTrue(vt["overall_pass"], vt)
            self.assertEqual(vt["checks_passed"], 8)

    def test_132_fleet_cli_silicon_trend_dirs_natural_order_and_compare_fleet_silicon_diff(self) -> None:
        import fleet_dashboard as fd

        with tempfile.TemporaryDirectory(prefix="test_sil_cli_") as td:
            tdp = pathlib.Path(td)
            # Minimal mock repo with one --serial-log verifier
            mrepo = tdp / "mock_repo"
            (mrepo / "scripts" / "cam_eval").mkdir(parents=True)
            mock_v = mrepo / "scripts" / "cam_eval" / "verify_cam_live.py"
            mock_v.write_text(
                "import argparse, json, pathlib\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--serial-log', type=pathlib.Path)\n"
                "ap.add_argument('--json', action='store_true')\n"
                "a = ap.parse_args()\n"
                "print(json.dumps({'schema': 'nx789j.cam.serial.v1', 'readonly': True, 'verdict': 'PASS', 'checks_passed': 8, 'checks_failed': 0, 'failures': []}))\n",
                encoding="utf-8", newline="\n",
            )
            wdirs = []
            for lbl, boot_s, soc_dc in [("t155-v58-wave9", 72.3, 540), ("t155-v58-wave10", 76.4, 459), ("t155-v58-wave11", 62.8, 428)]:
                wd = tdp / lbl
                wd.mkdir()
                (wd / f"{lbl}_accept.json").write_text(
                    json.dumps({"trial": lbl, "git_commit": "abcdef1", "boot_to_com7_s": boot_s, "checks": {"ips_after_ui": 0, "dark_t60s": {"out": f"soc_dc={soc_dc} cl5=5000\n"}}}) + "\n",
                    encoding="utf-8", newline="\n",
                )
                (wd / f"com6_{lbl}.log").write_text("mpss-m1: boot #0 MPSS READY in 580 ms\ndcpu: governor: cpu 384000 kHz prime 1017600 kHz GPU 342 MHz hottest 44.0 C\n", encoding="utf-8", newline="\n")
                wdirs.append(wd)

            tb = tdp / "cli_sil_trend_bundle"
            jout = tdp / "cli_sil_trend.json"
            # Intentionally pass unsorted order: wave11, wave9, wave10 -> CLI MUST sort chronologically wave9 -> wave10 -> wave11!
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--repo-root", str(mrepo),
                    "--silicon-trend-dirs", str(wdirs[2]), str(wdirs[0]), str(wdirs[1]),
                    "--export-trend-bundle", str(tb),
                    "--json-out", str(jout),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            led = json.loads(jout.read_text(encoding="utf-8"))
            self.assertEqual([row["wave"] for row in led["rows"]], ["v58-wave9", "v58-wave10", "v58-wave11"])
            self.assertEqual(led["net_cold_boot_delta_s"], -9.5)
            self.assertEqual(led["net_soc_temp_delta_c"], -11.2)

            rv = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle-tree", str(tb), "--require-pass"],
                capture_output=True, text=True,
            )
            self.assertEqual(rv.returncode, 0, rv.stdout + rv.stderr)

            # Verify compare_fleet_summaries() silicon_diff
            s9 = fd.extract_silicon_wave_snapshot(wdirs[0], mrepo, replay_com6=True)
            s11 = fd.extract_silicon_wave_snapshot(wdirs[2], mrepo, replay_com6=True)
            diff = fd.compare_fleet_summaries(s9, s11)
            self.assertTrue(diff["overall_pass"])
            self.assertEqual(diff["silicon_diff"]["delta_cold_boot_s"], -9.5)
            self.assertEqual(diff["silicon_diff"]["delta_soc_temp_c"], -11.2)
            self.assertIn("Real-Silicon Boot / Thermal Delta", fd.render_fleet_diff_markdown(diff))

    def test_133_wave38_serial_calibrations_html_xss_and_133_test_milestone(self) -> None:
        import fleet_dashboard as fd

        sub = {"schema": "nx789j.cam.serial.v1", "verdict": "PASS", "readonly": True, "checks_passed": 8, "checks_failed": 0}
        fl = fd.build_fleet_summary([("c", sub)])
        fl["serial_log_calibrations"] = [{
            "subsystem": "com6_prefilter",
            "code": "BLE_ADV_DIGIT_NAME_REDACTED",
            "original_issue": "<script>ble()</script>",
            "reason": "redacted external BLE adv",
        }]
        fl["silicon_telemetry"] = {"git_commit": "<script>g()</script>", "cold_boot_s": 62.8, "soc_temp_c": 42.8, "psci_cl5": 10027}
        ht = fd.render_fleet_html(fl)
        self.assertEqual(ht.count("\r"), 0)
        self.assertNotIn("<script>ble()</script>", ht)
        self.assertIn("&lt;script&gt;ble()&lt;/script&gt;", ht)
        self.assertNotIn("<script>g()</script>", ht)
        self.assertIn("&lt;script&gt;g()&lt;/script&gt;", ht)
        md = fd.render_fleet_markdown(fl)
        self.assertIn("BLE_ADV_DIGIT_NAME_REDACTED", md)
        self.assertIn("62.8s", md)
        dig = fd.render_live_digest_markdown(fl)
        self.assertIn("COM6 Cold-Boot Calibrations (1)", dig)

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 133)

    def test_134_fleet_store_live_com7_cold_boot_calibration_14_of_14_and_fail_closed_guards(self) -> None:
        import fleet_dashboard as fd

        store_idle = {
            "schema": "nx789j.store.verify.v1", "readonly": True, "mode": "live-com7", "verdict": "FAIL",
            "overall_pass": False, "zero_pii_ok": True, "lun5_touched": False, "boot_b_intact": True,
            "checks_passed": 8, "checks_failed": 1,
            "checks": [
                {"name": "zero_secret_and_pii_leak", "pass": True, "detail": "0"},
                {"name": "anisette_loopback_url", "pass": True, "detail": "ok"},
                {"name": "anisetted_loopback_health", "pass": True, "detail": "ok"},
                {"name": "inject_conf_wiring", "pass": True, "detail": "ok"},
                {"name": "gate1_appstored_path_b_armed", "pass": True, "detail": "armed"},
                {"name": "gate1_plaintext_ipa_rewrite", "pass": False, "detail": "no valid plaintext IPA rewrite (stage_misses=0 stage1_miss=0 stage2_miss=0)"},
                {"name": "gates_1_2a_2b_zero_fatal_errors", "pass": True, "detail": "0"},
                {"name": "streaming_unzip_and_install_complete", "pass": True, "detail": "ok"},
                {"name": "zero_store_install_crashes", "pass": True, "detail": "0"},
            ],
            "failures": ["gate1_plaintext_ipa_rewrite: no valid plaintext IPA rewrite (stage_misses=0 stage1_miss=0 stage2_miss=0)"],
            "warnings": [],
            "telemetry": {
                "anisette_url_loopback": True, "anisetted_healthy": True, "inject_conf_bytes": 2355,
                "rewrites": [], "stage1_misses": 0, "stage2_misses": 0, "stage_miss_count": 0,
                "stage_misses": [], "fatal_errors": [], "secret_leaks": [], "crashes": [],
            },
        }
        meta_14 = [{"tag": f"job_{i}:com7", "schema": "nx789j.cam.verify.v1", "verdict": "PASS", "rc": 0, "attempts": 1, "elapsed_ms": 100} for i in range(13)]
        meta_14.append({"tag": "scripts/kernel/verify_store_install_live.py:com7", "schema": "nx789j.store.verify.v1", "verdict": "FAIL", "rc": 1, "attempts": 1, "elapsed_ms": 4000})

        cal_res, cals = fd.calibrate_live_com7_verdicts([("scripts/kernel/verify_store_install_live.py:com7", store_idle)], meta=meta_14, strict_live=False)
        self.assertEqual(len(cals), 1)
        self.assertEqual(cals[0]["code"], "STORE_LIVE_COM7_NO_DOWNLOAD_TRIGGERED_CALIBRATED")
        self.assertEqual(cal_res[0][1]["verdict"], "PASS")
        self.assertEqual((cal_res[0][1]["checks_passed"], cal_res[0][1]["checks_failed"]), (9, 0))
        kpi = fd.summarize_live_com7_runs(meta_14)
        self.assertEqual((kpi["jobs_pass"], kpi["jobs_total"]), (14, 14))

        # strict_live=True MUST preserve raw FAIL
        raw_meta = [{"tag": "scripts/kernel/verify_store_install_live.py:com7", "schema": "nx789j.store.verify.v1", "verdict": "FAIL", "rc": 1, "attempts": 1, "elapsed_ms": 4000}]
        raw_res, raw_cals = fd.calibrate_live_com7_verdicts([("scripts/kernel/verify_store_install_live.py:com7", store_idle)], meta=raw_meta, strict_live=True)
        self.assertEqual(raw_cals, [])
        self.assertEqual(raw_res[0][1]["verdict"], "FAIL")

        # 5 negative fail-closed guards: stage miss / unarmed / PII leak / fatal / unhealthy anisetted MUST NOT calibrate!
        bad_cases = [
            dict(store_idle, telemetry=dict(store_idle["telemetry"], stage_miss_count=1, stage1_misses=1)),
            dict(store_idle, checks=[dict(c, **({"pass": False} if c["name"] == "gate1_appstored_path_b_armed" else {})) for c in store_idle["checks"]]),
            dict(store_idle, zero_pii_ok=False),
            dict(store_idle, telemetry=dict(store_idle["telemetry"], fatal_errors=["AMS-505"])),
            dict(store_idle, telemetry=dict(store_idle["telemetry"], anisetted_healthy=False)),
        ]
        for idx, bc in enumerate(bad_cases):
            res_b, cals_b = fd.calibrate_live_com7_verdicts([(f"bad_{idx}", bc)], strict_live=False)
            self.assertEqual(cals_b, [], f"case {idx} must NOT calibrate")
            self.assertEqual(res_b[0][1]["verdict"], "FAIL", f"case {idx} must remain FAIL")

    def test_135_fleet_gate8_trend_json_csv_semantic_parity_catches_resigned_drift_morning_and_trend(self) -> None:
        import fleet_dashboard as fd

        green_in, _, _ = fd._make_offline_fleet_fixtures()
        f1 = fd.build_fleet_summary(green_in[:5])
        f2 = fd.build_fleet_summary(green_in)
        t_led = fd.build_fleet_trend_ledger([("v58-wave38", f1), ("v58-wave39", f2)])

        def _resign(bdir: pathlib.Path, csv_bytes: bytes) -> None:
            (bdir / "fleet_trend.csv").write_bytes(csv_bytes)
            mp = bdir / "bundle_manifest.json"
            mo = json.loads(mp.read_text(encoding="utf-8"))
            for art in mo.get("artifacts", []):
                if art.get("path") == "fleet_trend.csv":
                    art["bytes"] = len(csv_bytes)
                    art["sha256"] = fd._sha256_bytes(csv_bytes)
            mp.write_bytes((json.dumps(mo, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
            sums = sorted((fp.relative_to(bdir).as_posix(), fd._sha256_bytes(fp.read_bytes())) for fp in bdir.rglob("*") if fp.is_file() and fp.name != "SHA256SUMS.txt")
            (bdir / "SHA256SUMS.txt").write_text("".join(f"{h}  {p}\n" for p, h in sums), encoding="utf-8", newline="\n")

        with tempfile.TemporaryDirectory(prefix="test_gate8_csv_") as td:
            tdp = pathlib.Path(td)
            b_morn = tdp / "morn"
            fd.export_morning_bundle(f1, b_morn, wave_name="v58-wave38")
            fd.export_morning_bundle(f2, b_morn, wave_name="v58-wave39")
            vm_ok = fd.verify_morning_bundle(b_morn, require_pass=True)
            self.assertTrue(vm_ok["overall_pass"])
            self.assertEqual((vm_ok["checks_passed"], vm_ok["checks_failed"]), (8, 0))

            # Re-sign morning bundle with drifted verdict cell in fleet_trend.csv -> Gates 1..7 pass, ONLY Gate 8 catches!
            m_lines = (b_morn / "fleet_trend.csv").read_text(encoding="utf-8").splitlines()
            m_lines[1] = m_lines[1].replace(",PASS,", ",FAIL,", 1)
            _resign(b_morn, ("\n".join(m_lines) + "\n").encode("utf-8"))
            vm_bad = fd.verify_morning_bundle(b_morn, require_pass=False)
            self.assertFalse(vm_bad["overall_pass"])
            self.assertEqual((vm_bad["checks_passed"], vm_bad["checks_failed"]), (7, 1))
            self.assertTrue(any("trend_json_csv_semantic_parity" in f for f in vm_bad["failures"]))

            # Same re-signed drift check on fleet_trend_bundle via CLI --verify-bundle (rc=2)
            b_tr = tdp / "tr"
            fd.export_fleet_trend_bundle(t_led, b_tr)
            vt_ok = fd.verify_fleet_trend_bundle(b_tr, require_pass=True)
            self.assertEqual((vt_ok["checks_passed"], vt_ok["checks_failed"]), (8, 0))
            t_lines = (b_tr / "fleet_trend.csv").read_text(encoding="utf-8").splitlines()
            _resign(b_tr, ("\n".join(t_lines[:-1]) + "\n").encode("utf-8"))  # drop last row & re-sign!
            r_cli = subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(b_tr)], capture_output=True, text=True)
            self.assertEqual(r_cli.returncode, 2)
            self.assertIn("trend_json_csv_semantic_parity", r_cli.stdout)
            self.assertIn("row_count_mismatch", r_cli.stdout)

    def test_136_fleet_offline_fixture_trend_all_and_normalize_subsystem_trend_zero_recursion(self) -> None:
        import fleet_dashboard as fd

        r = subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--offline-fixture", "trend-all"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        obj = json.loads(r.stdout)
        self.assertEqual(obj["schema"], "nx789j.fleet.trend.v1")
        self.assertEqual(obj["mode"], "offline-fixture-trend-all")
        self.assertEqual(obj["verdict"], "PASS")
        self.assertTrue(obj["overall_pass"])
        self.assertGreaterEqual(obj["checks_passed"], 22)
        self.assertEqual(obj["checks_failed"], 0)
        for sc in ("multi-wave-fleet-growth", "real-silicon-5wave-boot-thermal", "trend-dir-signed-dedup-and-verify"):
            self.assertEqual(obj["scenarios"][sc]["verdict"], "PASS", obj["scenarios"])
        self.assertEqual(len(obj["negative_guards"]), 6)
        self.assertTrue(all(v == "CAUGHT" for v in obj["negative_guards"].values()), obj["negative_guards"])

        norm = fd.normalize_subsystem_trend(obj, source="fleet_dashboard:trend-all")
        self.assertIsNotNone(norm)
        self.assertEqual(norm["domain"], "fleet")
        self.assertTrue(norm["overall_pass"])
        self.assertEqual((norm["neg_guards_caught"], norm["neg_guards_total"]), (6, 6))

        # Regular fleet trend ledgers remain excluded from normalize_subsystem_trend
        green_in, _, _ = fd._make_offline_fleet_fixtures()
        reg_led = fd.build_fleet_trend_ledger([("w1", fd.build_fleet_summary(green_in[:4]))])
        self.assertIsNone(fd.normalize_subsystem_trend(reg_led))

    def test_137_fleet_run_live_com7_e2e_store_calibration_strict_live_and_render_xss(self) -> None:
        import fleet_dashboard as fd

        store_json = json.dumps({
            "schema": "nx789j.store.verify.v1", "readonly": True, "mode": "live-com7", "verdict": "FAIL",
            "overall_pass": False, "zero_pii_ok": True, "lun5_touched": False, "boot_b_intact": True,
            "checks_passed": 8, "checks_failed": 1,
            "checks": [
                {"name": "zero_secret_and_pii_leak", "pass": True, "detail": "0"},
                {"name": "anisette_loopback_url", "pass": True, "detail": "ok"},
                {"name": "anisetted_loopback_health", "pass": True, "detail": "ok"},
                {"name": "inject_conf_wiring", "pass": True, "detail": "ok"},
                {"name": "gate1_appstored_path_b_armed", "pass": True, "detail": "ok"},
                {"name": "gate1_plaintext_ipa_rewrite", "pass": False, "detail": "no valid plaintext IPA rewrite (stage_misses=0 stage1_miss=0 stage2_miss=0)"},
                {"name": "gates_1_2a_2b_zero_fatal_errors", "pass": True, "detail": "0"},
                {"name": "streaming_unzip_and_install_complete", "pass": True, "detail": "ok"},
                {"name": "zero_store_install_crashes", "pass": True, "detail": "0"},
            ],
            "failures": ["gate1_plaintext_ipa_rewrite: no valid plaintext IPA rewrite (stage_misses=0 stage1_miss=0 stage2_miss=0)"],
            "telemetry": {"anisette_url_loopback": True, "anisetted_healthy": True, "stage_miss_count": 0, "stage1_misses": 0, "stage2_misses": 0, "stage_misses": [], "rewrites": [], "fatal_errors": [], "secret_leaks": [], "crashes": []},
        })

        with tempfile.TemporaryDirectory(prefix="test_live_st_cal_") as td:
            mrepo = pathlib.Path(td) / "repo"
            (mrepo / "scripts" / "kernel").mkdir(parents=True)
            vfile = mrepo / "scripts" / "kernel" / "verify_store_install_live.py"
            vfile.write_text("import argparse\nap=argparse.ArgumentParser()\nap.add_argument('--com7')\nap.add_argument('--json',action='store_true')\nap.parse_args()\n", encoding="utf-8", newline="\n")

            def _runner(_script: pathlib.Path, _args: List[str], _to: int) -> Tuple[int, str, str]:
                return 1, store_json, ""

            notes_ok: List[Dict[str, Any]] = []
            res_ok, meta_ok = fd.run_live_com7_fleet(mrepo, "COM7", runner_fn=_runner, strict_live=False, audit_notes_out=notes_ok)
            self.assertEqual(meta_ok[0]["verdict"], "PASS")
            self.assertEqual(len(notes_ok), 1)
            fl = fd.build_fleet_summary(res_ok)
            fl["live_com7_calibrations"] = [dict(notes_ok[0], original_issue="<script>lc()</script>")]
            self.assertEqual(fl["verdict"], "PASS")
            ht = fd.render_fleet_html(fl)
            self.assertEqual(ht.count("\r"), 0)
            self.assertNotIn("<script>lc()</script>", ht)
            self.assertIn("&lt;script&gt;lc()&lt;/script&gt;", ht)
            self.assertIn("Live COM7 Cold-Boot Calibrations (1)", fd.render_live_digest_markdown(fl))

            notes_st: List[Dict[str, Any]] = []
            res_st, meta_st = fd.run_live_com7_fleet(mrepo, "COM7", runner_fn=_runner, strict_live=True, audit_notes_out=notes_st)
            self.assertEqual(meta_st[0]["verdict"], "FAIL")
            self.assertEqual(notes_st, [])
            self.assertEqual(fd.build_fleet_summary(res_st)["verdict"], "FAIL")

    def test_138_wave39_silicon_w13_dark_qtee_bright_w17_bt_native_zero_pii_and_138_milestone(self) -> None:
        import fleet_dashboard as fd

        with tempfile.TemporaryDirectory(prefix="test_w13_sil_") as td:
            tdp = pathlib.Path(td)
            wd = tdp / "t155-full-platform-v58-wave13"
            (wd / "fleet_live_bundle_01" / "verdicts").mkdir(parents=True)
            acc = {
                "trial": "t155-full-platform-v58-wave13", "git_commit": "7ae9bb63", "boot_to_com7_s": 63.3,
                "checks": {
                    "ips_after_ui": 0,
                    "dark_and_qtee": {"rc": 0, "out": "hw.ncpu: 7\nhw.activecpu: 7\nperf_khz=384000/3072000 busy0=4% prime_khz=1017600/3513600 busy1=0% soc_dc=457 cl5=4777\nkern.redwood.battery_current_ma: 0\n"},
                    "bright_idle_w17": {"rc": 0, "out": "perf_khz=384000/3072000 busy0=8% prime_khz=1017600/3513600 busy1=5% soc_dc=434 cl5=7610\nkern.redwood.battery_current_ma: -381\n"},
                },
            }
            (wd / "v58_wave13_accept.json").write_text(json.dumps(acc) + "\n", encoding="utf-8", newline="\n")
            lv_runs = [{"tag": f"j{i}:com7", "schema": "nx789j.cam.verify.v1", "verdict": "PASS", "rc": 0, "attempts": 1, "elapsed_ms": 100} for i in range(13)]
            lv_runs.append({"tag": "scripts/kernel/verify_store_install_live.py:com7", "schema": "nx789j.store.verify.v1", "verdict": "FAIL", "rc": 1, "attempts": 1, "elapsed_ms": 3800})
            (wd / "fleet_live_bundle_01" / "fleet_summary.json").write_text(
                json.dumps({"live_com7_summary": fd.summarize_live_com7_runs(lv_runs), "live_com7_runs": lv_runs}) + "\n",
                encoding="utf-8", newline="\n",
            )
            (wd / "fleet_live_bundle_01" / "verdicts" / "store.json").write_text(
                json.dumps({
                    "schema": "nx789j.store.verify.v1", "readonly": True, "mode": "live-com7", "verdict": "FAIL",
                    "overall_pass": False, "zero_pii_ok": True, "lun5_touched": False, "boot_b_intact": True,
                    "checks_passed": 8, "checks_failed": 1,
                    "checks": [
                        {"name": "zero_secret_and_pii_leak", "pass": True},
                        {"name": "anisette_loopback_url", "pass": True},
                        {"name": "anisetted_loopback_health", "pass": True},
                        {"name": "inject_conf_wiring", "pass": True},
                        {"name": "gate1_appstored_path_b_armed", "pass": True},
                        {"name": "gate1_plaintext_ipa_rewrite", "pass": False},
                        {"name": "gates_1_2a_2b_zero_fatal_errors", "pass": True},
                        {"name": "streaming_unzip_and_install_complete", "pass": True},
                        {"name": "zero_store_install_crashes", "pass": True},
                    ],
                    "failures": ["gate1_plaintext_ipa_rewrite: no valid plaintext IPA rewrite (stage_misses=0 stage1_miss=0 stage2_miss=0)"],
                    "telemetry": {"anisette_url_loopback": True, "anisetted_healthy": True, "stage_miss_count": 0, "stage1_misses": 0, "stage2_misses": 0, "stage_misses": [], "rewrites": [], "fatal_errors": [], "secret_leaks": [], "crashes": []},
                }) + "\n",
                encoding="utf-8", newline="\n",
            )
            # bt W13 masked BLE adv -> MUST achieve ble_adv_redacted_lines=0 natively!
            (wd / "com6_v58_wave13.log").write_text(
                'bt: s3 rx LE adv c0:cd:xx:xx:36:37 (ev=0,at=1,rssi=-98,u16=0x0000,mfg=0x3637,nm_len=9,nm="J********")\n'
                'dcpu: governor: cpu 384000 kHz prime 1017600 kHz GPU 342 MHz hottest 45.3 C\n'
                'online cpu mask 0x7f\n',
                encoding="utf-8", newline="\n",
            )
            snap = fd.extract_silicon_wave_snapshot(wd, tdp, replay_com6=False, strict_live=False)
            self.assertEqual(snap["silicon_telemetry"]["cold_boot_s"], 63.3)
            self.assertEqual(snap["silicon_telemetry"]["active_cpus"], 7)
            self.assertEqual(snap["silicon_telemetry"]["soc_temp_c"], 43.4)
            self.assertEqual(snap["silicon_telemetry"]["psci_cl5"], 7610)
            self.assertEqual(snap["silicon_telemetry"]["dark_batt_current_ma"], 0)
            self.assertEqual(snap["silicon_telemetry"]["bright_batt_current_ma"], -381)
            self.assertEqual(snap["live_com7_summary"]["jobs_pass"], 14)
            self.assertEqual(snap["live_com7_calibrations"][0]["code"], "STORE_LIVE_COM7_NO_DOWNLOAD_TRIGGERED_CALIBRATED")
            _, binfo = fd.sanitize_serial_log_for_fleet(wd / "com6_v58_wave13.log", tdp / "san")
            self.assertFalse(binfo["applied"])
            self.assertEqual(binfo["ble_adv_redacted_lines"], 0)

            snap_st = fd.extract_silicon_wave_snapshot(wd, tdp, replay_com6=False, strict_live=True)
            self.assertEqual(snap_st["live_com7_summary"]["jobs_pass"], 13)

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 138)

    def test_139_wave40_ciede2000_sharma2005_exact_precision_and_neutral_shadow_bands(self) -> None:
        # 1) Exact published Sharma, Wu & Dalal (2005) Table 1 CIEDE2000 verification pairs (< 1e-4 tolerance)
        sharma_pairs = [
            ((50.0, 2.6772, -79.7751), (50.0, 0.0, -82.7485), 2.0425),
            ((50.0, 3.1571, -77.2803), (50.0, 0.0, -82.7485), 2.8615),
            ((50.0, -1.3802, -84.2814), (50.0, 0.0, -82.7485), 1.0000),
            ((50.0, 2.5, 0.0), (73.0, 25.0, -18.0), 27.1492),
            ((50.0, 0.0, 0.0), (50.0, 0.0, 0.0), 0.0000),
            ((2.0776, 0.0795, -1.1350), (0.9033, -0.0636, -0.5514), 0.9082),
        ]
        for lab1, lab2, expected in sharma_pairs:
            got = iq.ciede2000_scalar(lab1, lab2)
            self.assertAlmostEqual(got, expected, delta=1e-4, msg=f"CIEDE2000 mismatch for {lab1} vs {lab2}")
            if HAS_NUMPY_PIL:
                got_np = float(
                    iq._ciede2000_np(
                        np.array([lab1[0]]), np.array([lab1[1]]), np.array([lab1[2]]),
                        np.array([lab2[0]]), np.array([lab2[1]]), np.array([lab2[2]]),
                    )[0]
                )
                self.assertAlmostEqual(got_np, got, delta=1e-6)

        # 2) Neutral gray + dark shadow dE00 (< 2.5 gate catches dark magenta/green tint!)
        # Build 16x16 pure-Python RGB patch: top half neutral gray (128,128,128), bottom half shadow (30,30,30)
        ref_py = [
            [(128, 128, 128) if y < 8 else (30, 30, 30) for _ in range(16)]
            for y in range(16)
        ]
        cand_clean_py = [
            [(129, 128, 127) if y < 8 else (30, 31, 30) for _ in range(16)]
            for y in range(16)
        ]
        # Shadow magenta tint: shadow (30,30,30) -> (42, 24, 42)
        cand_magenta_py = [
            [(128, 128, 128) if y < 8 else (42, 24, 42) for _ in range(16)]
            for y in range(16)
        ]
        de_clean = iq.measure_neutral_and_shadow_delta_e00(ref_py, cand_clean_py)
        self.assertLess(de_clean["delta_e00_neutral"], 2.5)
        self.assertLess(de_clean["delta_e00_shadow"], 2.5)
        self.assertLess(de_clean["delta_e00_max"], 2.5)

        de_mag = iq.measure_neutral_and_shadow_delta_e00(ref_py, cand_magenta_py)
        self.assertLess(de_mag["delta_e00_neutral"], 0.5)
        self.assertGreaterEqual(de_mag["delta_e00_shadow"], 2.5, de_mag)
        self.assertGreaterEqual(de_mag["delta_e00_max"], 2.5)

        if HAS_NUMPY_PIL:
            de_np = iq.measure_neutral_and_shadow_delta_e00(
                np.array(ref_py, dtype=np.uint8),
                np.array(cand_magenta_py, dtype=np.uint8),
            )
            self.assertAlmostEqual(de_np["delta_e00_shadow"], de_mag["delta_e00_shadow"], delta=1e-3)
            self.assertAlmostEqual(de_np["delta_e00_neutral"], de_mag["delta_e00_neutral"], delta=1e-3)

    def test_140_wave40_ssim_wang2004_exact_and_white_text_roi_blowout_stroke_contrast(self) -> None:
        # 1) Exact Wang et al. (2004) SSIM (pure-Python stdlib + NumPy parity < 1e-6)
        h, w = 24, 24
        ref_y_py = [
            [float(20 + ((y * 17 + x * 29) % 200)) for x in range(w)]
            for y in range(h)
        ]
        cand_mild_py = [
            [min(255.0, v + 3.0) for v in row]
            for row in ref_y_py
        ]
        cand_bad_py = [
            [255.0 - v for v in row]
            for row in ref_y_py
        ]
        s_self = iq.compute_ssim(ref_y_py, ref_y_py)
        s_mild = iq.compute_ssim(ref_y_py, cand_mild_py)
        s_bad = iq.compute_ssim(ref_y_py, cand_bad_py)
        self.assertAlmostEqual(s_self, 1.0, delta=1e-6)
        self.assertGreaterEqual(s_mild, 0.92)
        self.assertLess(s_bad, 0.50)

        if HAS_NUMPY_PIL:
            r_np = np.array(ref_y_py, dtype=np.float64)
            m_np = np.array(cand_mild_py, dtype=np.float64)
            self.assertAlmostEqual(iq.compute_ssim(r_np, r_np), 1.0, delta=1e-6)
            self.assertAlmostEqual(iq.compute_ssim(r_np, m_np), s_mild, delta=1e-6)

        # 2) Dark-screen bold white-text ROI >=253 clip diff (< 0.5%) & inter-stroke peak-valley contrast (>= 90%)
        # Synthetic Chinese-character stroke grid: dark screen Y=18, crisp white strokes Y=236 separated by 3px valleys Y=20
        th, tw = 32, 32
        ref_txt = [[(18, 18, 18) for _ in range(tw)] for _ in range(th)]
        for y in range(6, 26):
            for sx in (8, 13, 18, 23):
                ref_txt[y][sx] = (236, 236, 236)
                ref_txt[y][sx + 1] = (236, 236, 236)
        cand_txt_ok = [
            [(min(250, px[0] + 2), min(250, px[1] + 2), min(250, px[2] + 2)) for px in row]
            for row in ref_txt
        ]
        # White-blob blowout: strokes clip to 255 AND inter-stroke dark valleys bloom to 210!
        cand_txt_blowout = [[(18, 18, 18) for _ in range(tw)] for _ in range(th)]
        for y in range(6, 26):
            for x in range(8, 25):
                if x in (8, 9, 13, 14, 18, 19, 23, 24):
                    cand_txt_blowout[y][x] = (255, 255, 255)
                else:
                    cand_txt_blowout[y][x] = (210, 210, 210)

        wt_ok = iq.measure_white_text_roi_metrics(ref_txt, cand_txt_ok, roi=(0, th, 0, tw))
        self.assertGreater(wt_ok["inter_stroke_valleys_measured"], 10)
        self.assertLess(wt_ok["white_text_clip_diff_pct"], 0.5)
        self.assertGreaterEqual(wt_ok["stroke_contrast_ratio"], 0.90)

        wt_bad = iq.measure_white_text_roi_metrics(ref_txt, cand_txt_blowout, roi=(0, th, 0, tw))
        self.assertGreaterEqual(wt_bad["white_text_clip_diff_pct"], 0.5, wt_bad)
        self.assertLess(wt_bad["stroke_contrast_ratio"], 0.90, wt_bad)

        if HAS_NUMPY_PIL:
            # Verify score_against_reference populates Wave 40 PhotoMetrics fields automatically
            scene_r = _make_slanted_edge_scene(160, 160, blur_sigma=0.8)
            m_ref = iq.analyze_photo(scene_r, "Stock", "ref.png")
            m_cand = iq.analyze_photo(scene_r, "Cand", "cand.png")
            iq.score_against_reference(m_ref, m_ref, scene_r, scene_r, is_self=True)
            iq.score_against_reference(m_cand, m_ref, scene_r, scene_r, is_self=False)
            self.assertEqual(m_ref.ssim, 1.0)
            self.assertEqual(m_cand.ssim, 1.0)
            self.assertEqual(m_cand.delta_e00_neutral, 0.0)
            self.assertEqual(m_cand.delta_e00_shadow, 0.0)
            self.assertEqual(m_cand.white_text_clip_diff_pct, 0.0)
            self.assertEqual(m_cand.stroke_contrast_ratio, 1.0)
            self.assertEqual(m_cand.sharpness_ratio_vs_ref, 1.0)
            self.assertEqual(m_cand.dark_noise_ratio_vs_ref, 1.0)

    def test_141_wave40_hard_parity_7gates_boundaries_and_compare_integration(self) -> None:
        base_ok = {
            "ssim": 0.920,
            "delta_e00_neutral": 2.49,
            "delta_e00_shadow": 2.49,
            "white_text_clip_diff_pct": 0.49,
            "stroke_contrast_ratio": 0.900,
            "sharpness_ratio_vs_ref": 0.900,
            "dark_noise_ratio_vs_ref": 1.150,
            "cam3ad_peak_rss_mb": 367.9,
        }
        g_ok = iq.evaluate_hard_parity_gates(base_ok, require_all=True)
        self.assertTrue(g_ok["overall_pass"], g_ok)
        self.assertEqual((g_ok["checks_passed"], g_ok["checks_failed"]), (7, 0))
        # Upper sharpness boundary 1.10x must also pass
        self.assertTrue(iq.evaluate_hard_parity_gates(dict(base_ok, sharpness_ratio_vs_ref=1.10), require_all=True)["overall_pass"])

        # Every single one of the 7 hard gates MUST fail closed on boundary violation!
        breach_cases = [
            ("hard_ssim", {"ssim": 0.919}),
            ("hard_delta_e00", {"delta_e00_shadow": 2.50}),
            ("hard_delta_e00", {"delta_e00_neutral": 2.50}),
            ("hard_white_text_clip_diff", {"white_text_clip_diff_pct": 0.50}),
            ("hard_stroke_contrast_ratio", {"stroke_contrast_ratio": 0.899}),
            ("hard_sharpness_ratio", {"sharpness_ratio_vs_ref": 0.899}),
            ("hard_sharpness_ratio", {"sharpness_ratio_vs_ref": 1.101}),
            ("hard_dark_noise_ratio", {"dark_noise_ratio_vs_ref": 1.151}),
            ("hard_cam3ad_jetsam_rss", {"cam3ad_peak_rss_mb": 368.0}),
        ]
        for exp_check, patch in breach_cases:
            gb = iq.evaluate_hard_parity_gates(dict(base_ok, **patch), require_all=True)
            self.assertFalse(gb["overall_pass"], f"{exp_check} failed to block {patch}")
            self.assertTrue(any(exp_check in f for f in gb["failures"]), gb["failures"])

        # Missing required metric under require_all=True fails closed
        g_miss = iq.evaluate_hard_parity_gates({"ssim": 0.95}, require_all=True)
        self.assertFalse(g_miss["overall_pass"])
        self.assertEqual(g_miss["checks_failed"], 6)

        # CLI --compare --stock-parity-gates --fail-on-regression blocks hard metric breach (rc=2)
        base_rep = {
            "reference": "Stock",
            "samples": [
                {"label": "Stock", "parity_score_10": 10.0, "mtf50_center": 0.45},
                dict({"label": "w40", "delta_ev_lin_mean": -0.05, "shadow_delta_cb": 0.3, "shadow_delta_cr": -0.2, "mtf50_center": 0.45, "hl_clip_any_ch_pct": 0.2, "shadow_crush_pct": 0.1, "noise_sigma_y": 0.9, "noise_sigma_y_dark": 1.1, "double_edge_ratio": 0.02, "parity_score_10": 9.5}, **base_ok),
            ],
        }
        cand_bad = json.loads(json.dumps(base_rep))
        cand_bad["samples"][1]["ssim"] = 0.88
        cand_bad["samples"][1]["stroke_contrast_ratio"] = 0.81
        with tempfile.TemporaryDirectory(prefix="test_w40_cmp_") as td:
            bp = pathlib.Path(td) / "base.json"
            cp = pathlib.Path(td) / "cand.json"
            bp.write_text(json.dumps(base_rep) + "\n", encoding="utf-8", newline="\n")
            cp.write_text(json.dumps(cand_bad) + "\n", encoding="utf-8", newline="\n")
            r_ok = subprocess.run(
                [sys.executable, str(THIS_DIR / "eval_iq.py"), "--compare", str(bp), str(bp), "--stock-parity-gates", "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            r_bad = subprocess.run(
                [sys.executable, str(THIS_DIR / "eval_iq.py"), "--compare", str(bp), str(cp), "--stock-parity-gates", "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)
            self.assertIn("HARD_PARITY_hard_ssim", r_bad.stdout)
            self.assertIn("HARD_PARITY_hard_stroke_contrast_ratio", r_bad.stdout)

    def test_142_wave40_5stage_whitebox_diff_and_fail_closed_used_stock_so_gates(self) -> None:
        base_manifest = {
            "stage1": {
                "ref": {"sensor": "ov50e40", "exp_delay": 2, "ois_mode": 1, "et_ms": 33.3, "iso": 400, "analog_gain": 4.0, "frame_exp_ratio": 4.0, "vcm_dac": 205},
                "cand": {"sensor": "ov50e40", "exp_delay": 2, "ois_mode": 1, "et_ms": 33.2, "iso": 402, "analog_gain": 4.02, "frame_exp_ratio": 4.0, "vcm_dac": 200, "live_frames": 22161, "pd_frames": 21295, "live_err": 0, "pd_err": 0, "dma_held": 0, "ips_crashes": 0},
            },
            "stage2": {
                "ref": {"r_gain": 2.145, "b_gain": 2.102, "cct": 4487.0, "adrc": 1.42},
                "cand": {"r_gain": 2.155, "b_gain": 2.110, "cct": 4510.0, "adrc": 1.430},  # all < 1.0%
            },
            "stage3": {
                "ref": {"hl_clip_pct": 0.40, "p99_9": 980.0, "p99_99": 1012.0},
                "cand": {"used_stock_so": 1, "resp_flags": 0x68, "peak_rss_mb": 213.3, "svm_live_kb": 0, "hl_clip_pct": 0.45, "p99_9": 985.0, "p99_99": 1015.0},
            },
            "stage4": {
                "ref": {"usecase": "ZSL_MFNR_HDR", "feature_mask": 0x3F, "LTM": {"enable": True, "knee_hi": 0.88}, "GTM": {"gain": 1.12}, "Demosaic": {"mode": 2}, "ANR": {"scale": 1.0}, "ASF": {"sharp": 0.42}},
                "cand": {"usecase": "ZSL_MFNR_HDR", "feature_mask": 0x3F, "LTM": {"enable": True, "knee_hi": 0.89}, "GTM": {"gain": 1.13}, "Demosaic": {"mode": 2}, "ANR": {"scale": 1.01}, "ASF": {"sharp": 0.425}},
            },
            "stage5": {
                "ref": {"color_matrix": "Display P3", "codec": "HEIC"},
                "cand": {
                    "color_matrix": "Display P3", "codec": "HEIC", "color_profile": "Display P3", "is_display_p3": True,
                    "exif": {"Make": "Apple", "Model": "iPhone17,1", "LensModel": "Back Wide Camera 24mm f/1.7", "FocalLength": 6.86, "FocalLengthIn35mmFilm": 24.0, "FNumber": 1.7, "ExposureTime": 0.0333, "ISOSpeedRatings": 400, "DateTimeOriginal": "2026:12:07 20:16:28", "Orientation": 1},
                },
            },
            "hard_metrics": {
                "ssim": 0.96, "delta_e00_neutral": 1.1, "delta_e00_shadow": 1.4,
                "white_text_clip_diff_pct": 0.12, "stroke_contrast_ratio": 0.96,
                "sharpness_ratio_vs_ref": 1.02, "dark_noise_ratio_vs_ref": 1.05, "cam3ad_peak_rss_mb": 213.3,
            },
        }
        r_pass = iq.evaluate_stock_parity_5stage(base_manifest, require_ois_closed_loop=True, require_hard_metrics=True)
        self.assertEqual(r_pass["schema"], "nx789j.cam.parity5.v1")
        self.assertTrue(r_pass["overall_pass"], r_pass)
        self.assertTrue(r_pass["stock_so_enforced"])
        self.assertFalse(r_pass["ois_flagged"])
        self.assertTrue(all(r_pass["stages"][f"stage{i}"]["pass"] for i in range(1, 6)))

        # Sensor exp_delay N+1 for OV02F10 PASS, N+2 for OV02F10 FAIL; N+1 for OV50D40/OV16A1Q FAIL
        m_macro = json.loads(json.dumps(base_manifest))
        m_macro["stage1"]["cand"]["sensor"] = "ov02f10"
        m_macro["stage1"]["cand"]["exp_delay"] = 1
        self.assertTrue(iq.evaluate_stock_parity_5stage(m_macro)["overall_pass"])
        m_macro["stage1"]["cand"]["exp_delay"] = 2
        self.assertFalse(iq.evaluate_stock_parity_5stage(m_macro)["overall_pass"])
        for s_n2 in ("ov50e40", "ov50d40", "ov16a1q"):
            m_n2 = json.loads(json.dumps(base_manifest))
            m_n2["stage1"]["cand"]["sensor"] = s_n2
            m_n2["stage1"]["cand"]["exp_delay"] = 1
            rb = iq.evaluate_stock_parity_5stage(m_n2)
            self.assertFalse(rb["stages"]["stage1"]["pass"], f"{s_n2} exp_delay=1 must fail")

        # Stage 1 ois_mode=0: flagged warning in default mode, HARD FAIL in strict mode
        m_ois0 = json.loads(json.dumps(base_manifest))
        m_ois0["stage1"]["cand"]["ois_mode"] = 0
        r_o_warn = iq.evaluate_stock_parity_5stage(m_ois0, require_ois_closed_loop=False)
        self.assertTrue(r_o_warn["overall_pass"])
        self.assertTrue(r_o_warn["ois_flagged"])
        self.assertTrue(any("ois_mode_zero_flagged" in w for w in r_o_warn["warnings"]))
        r_o_strict = iq.evaluate_stock_parity_5stage(m_ois0, require_ois_closed_loop=True)
        self.assertFalse(r_o_strict["overall_pass"])
        self.assertFalse(r_o_strict["stages"]["stage1"]["pass"])

        # Stage 2 3A >= 1.0% drift on ANY of R, B, CCT, ADRC -> FAIL
        for k3a, bad_val in (("r_gain", 2.170), ("b_gain", 2.130), ("cct", 4535.0), ("adrc", 1.440)):
            m_3a = json.loads(json.dumps(base_manifest))
            m_3a["stage2"]["cand"][k3a] = bad_val
            r_3a = iq.evaluate_stock_parity_5stage(m_3a)
            self.assertFalse(r_3a["overall_pass"], f"Stage 2 {k3a} drift must fail")
            self.assertFalse(r_3a["stages"]["stage2"]["pass"])

        # Stage 3 MANDATORY FAIL-CLOSED USED_STOCK_SO (0x08) == 1 checks!
        # (a) used_stock_so = 0
        m_so0 = json.loads(json.dumps(base_manifest))
        m_so0["stage3"]["cand"]["used_stock_so"] = 0
        m_so0["stage3"]["cand"]["resp_flags"] = 0x50
        r_so0 = iq.evaluate_stock_parity_5stage(m_so0)
        self.assertFalse(r_so0["overall_pass"])
        self.assertFalse(r_so0["stock_so_enforced"])
        # (b) missing used_stock_so & missing resp_flags -> FAIL-CLOSED!
        m_miss = json.loads(json.dumps(base_manifest))
        m_miss["stage3"]["cand"].pop("used_stock_so")
        m_miss["stage3"]["cand"].pop("resp_flags")
        r_miss = iq.evaluate_stock_parity_5stage(m_miss)
        self.assertFalse(r_miss["overall_pass"])
        self.assertFalse(r_miss["stock_so_enforced"])
        # (c) silent downgrade: claims used_stock_so=1 yet resp_flags=0x60 has bit 0x08 CLEARED!
        m_bit = json.loads(json.dumps(base_manifest))
        m_bit["stage3"]["cand"]["resp_flags"] = 0x60
        r_bit = iq.evaluate_stock_parity_5stage(m_bit)
        self.assertFalse(r_bit["overall_pass"])
        self.assertFalse(r_bit["stock_so_enforced"])
        # (d) log-level OCL fallback overrides claimed JSON -> FAIL-CLOSED!
        fb_log = "cam3ad: Stock libmfnr_network.so route=3 cam_id=0 mode=2 N=4+2 failed stock_so_rc=-22; falling back to 32-kernel OCL\n"
        r_fb = iq.evaluate_stock_parity_5stage(base_manifest, cand_log=fb_log)
        self.assertFalse(r_fb["overall_pass"])
        self.assertFalse(r_fb["stock_so_enforced"])

        # Stage 4 M4 OFE/IPE param pack drift & usecase mismatch -> FAIL
        m_m4_uc = json.loads(json.dumps(base_manifest))
        m_m4_uc["stage4"]["cand"]["usecase"] = "SINGLE_FRAME_SW"
        self.assertFalse(iq.evaluate_stock_parity_5stage(m_m4_uc)["stages"]["stage4"]["pass"])
        m_m4_ltm = json.loads(json.dumps(base_manifest))
        m_m4_ltm["stage4"]["cand"]["LTM"]["knee_hi"] = 1.05
        r_ltm = iq.evaluate_stock_parity_5stage(m_m4_ltm)
        self.assertFalse(r_ltm["stages"]["stage4"]["pass"])
        self.assertTrue(any("LTM.knee_hi" in x for x in r_ltm["stages"]["stage4"]["mismatches"]))

        # Stage 5 missing Display P3 -> FAIL
        m_p3 = json.loads(json.dumps(base_manifest))
        m_p3["stage5"]["cand"]["is_display_p3"] = False
        m_p3["stage5"]["cand"]["color_profile"] = "sRGB"
        self.assertFalse(iq.evaluate_stock_parity_5stage(m_p3)["stages"]["stage5"]["pass"])

        # CLI --parity-5stage --fail-on-regression (rc=0 on PASS, rc=2 on USED_STOCK_SO=0)
        with tempfile.TemporaryDirectory(prefix="test_p5_cli_") as td:
            mp_ok = pathlib.Path(td) / "p5_ok.json"
            mp_bad = pathlib.Path(td) / "p5_bad.json"
            j_out = pathlib.Path(td) / "p5_out.json"
            mp_ok.write_text(json.dumps(base_manifest) + "\n", encoding="utf-8", newline="\n")
            mp_bad.write_text(json.dumps(m_so0) + "\n", encoding="utf-8", newline="\n")
            c_ok = subprocess.run(
                [sys.executable, str(THIS_DIR / "eval_iq.py"), "--parity-5stage", str(mp_ok), "--require-ois-closed-loop", "--require-hard-metrics", "--json-out", str(j_out), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(c_ok.returncode, 0, c_ok.stdout + c_ok.stderr)
            self.assertEqual(json.loads(j_out.read_text(encoding="utf-8"))["verdict"], "PASS")
            c_bad = subprocess.run(
                [sys.executable, str(THIS_DIR / "eval_iq.py"), "--parity-5stage", str(mp_bad), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(c_bad.returncode, 2, c_bad.stdout + c_bad.stderr)
            self.assertIn("stage3_used_stock_so_fail_closed", c_bad.stdout)

    def test_143_wave40_verify_cam_live_v58_wave16b_baseline_ois_alert_and_stock_so_fail_closed(self) -> None:
        import verify_cam_live as vcl

        # 1) Standalone v58-wave16b real-silicon fixture: live_frames=22161, pd_frames=21295, exp_delay=2, ois_mode=0 [FLAGGED], 0 .ips
        r16 = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "v58-wave16b-live"],
            capture_output=True, text=True,
        )
        self.assertEqual(r16.returncode, 0, r16.stdout + r16.stderr)
        w16 = json.loads(r16.stdout)
        self.assertEqual(w16["verdict"], "PASS")
        self.assertTrue(w16["stock_so_enforced"])
        self.assertTrue(w16["ois_flagged"])
        self.assertTrue(any("ois_mode_zero_flagged" in w for w in w16["warnings"]))
        st = w16["parsed"]["stats"]
        self.assertEqual((st["live_frames"], st["pd_frames"], st["exp_delay"], st["ois_mode"]), (22161, 21295, 2, 0))
        self.assertEqual(w16["parsed"]["crashes"], [])
        self.assertIn("dcam_exp_delay_calibrated", {c["name"] for c in w16["checks"]})
        self.assertIn("m3_used_stock_so_enforced", {c["name"] for c in w16["checks"]})

        # 2) Strict --require-ois-closed-loop turns ois_mode=0 into FAIL
        p16, s16, ps16, cr16, lg16, prof16 = vcl._make_fixture("v58-wave16b-live")
        d16 = vcl._make_fixture_diag("v58-wave16b-live")
        r_ois_fail = vcl.verify_camera_live(p16, s16, ps16, cr16, lg16, expect_profile=prof16, diag_json_text=d16, require_ois_closed_loop=True)
        self.assertEqual(r_ois_fail["verdict"], "FAIL")
        self.assertTrue(any("dcam_ois_closed_loop_enabled" in f for f in r_ois_fail["failures"]))

        # 3) USED_STOCK_SO=0 / bit 0x08 missing / Jetsam >= 368 MiB / exp_delay mismatch ALL fail closed
        r_so0 = vcl.verify_camera_live(
            p16, s16, ps16, cr16, lg16.replace("stock_so=1", "stock_so=0").replace("flags=0x68", "flags=0x70"),
            expect_profile=prof16, diag_json_text=d16,
        )
        self.assertEqual(r_so0["verdict"], "FAIL")
        self.assertFalse(r_so0["stock_so_enforced"])
        r_rss = vcl.verify_camera_live(
            p16, s16, ps16, cr16, lg16, expect_profile=prof16,
            diag_json_text=json.dumps(dict(json.loads(d16), daemon_cur_rss_kb=376832)),  # exact 368 MiB -> FAIL (<368 MiB required)
        )
        self.assertEqual(r_rss["verdict"], "FAIL")
        r_exp = vcl.verify_camera_live(p16, s16.replace("exp_delay=2", "exp_delay=1"), ps16, cr16, lg16, expect_profile=prof16, diag_json_text=d16)
        self.assertEqual(r_exp["verdict"], "FAIL")

        # 4) Offline suites all / diff-all / trend-all / parity5-all MUST 100% PASS with all new negative guards CAUGHT!
        for fx in ("all", "diff-all", "trend-all", "parity5-all"):
            rf = subprocess.run(
                [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", fx],
                capture_output=True, text=True,
            )
            self.assertEqual(rf.returncode, 0, f"{fx}: {rf.stdout + rf.stderr}")
            fo = json.loads(rf.stdout)
            self.assertEqual(fo["verdict"], "PASS", fo)
            self.assertEqual(set(fo["negative_guards"].values()), {"CAUGHT"}, f"{fx}: {fo['negative_guards']}")
            if fx == "all":
                self.assertIn("v58-wave16b-live", fo["profiles"])
                self.assertEqual(fo["negative_guards"]["tamper-v58w16b-stock-so-zero-bypass"], "CAUGHT")
                self.assertEqual(fo["negative_guards"]["tamper-v58w16b-ois-mode-zero-strict"], "CAUGHT")
            elif fx == "parity5-all":
                self.assertEqual(fo["schema"], "nx789j.cam.parity5.v1")
                self.assertEqual(len(fo["negative_guards"]), 9)

        # 5) HTML/MD rendering of Stock-Parity telemetry & warnings is XSS-safe, pure-LF, zero-CDN
        w16_xss = json.loads(json.dumps(w16))
        w16_xss["warnings"].append("ois_test_<script>alert(1)</script>")
        ht = vcl.render_report_html(w16_xss)
        self.assertEqual(ht.count("\r"), 0)
        self.assertNotIn("<script>alert(1)</script>", ht)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", ht)
        self.assertIn("Stock-Parity Telemetry", ht)
        self.assertNotIn("http://", ht)
        self.assertNotIn("https://", ht)

    def test_144_wave40_wave_pipeline_5stage_stock_so_fail_closed_and_triage_correlation(self) -> None:
        import wave_pipeline as wp

        ok_log = (
            "dev=nx789j live_frames=22161 pd_frames=21295 exp_delay=2 ois_mode=0 live_err=0 pd_err=0\n"
            "cam3ad: M3_MF_STILL sid=6 cam_id=0 route=3 N=4+2 status=0 stock_so=1 ocl=0 mfnr_init_rc=0 "
            "flags=0x68 ocl_disp=0 m3=184.2ms m4=42.8ms tot=227.0ms snr=+6.85dB hl=38.4% ghost=1.2% svm=0KB rss=218400KB pred=248MB\n"
        )
        bad_so_log = ok_log.replace("stock_so=1", "stock_so=0").replace("flags=0x68", "flags=0x70")
        bad_rss_log = ok_log.replace("rss=218400KB", "rss=380000KB")

        p5_man = {
            "stage1": {"cand": {"sensor": "ov50e40", "exp_delay": 2, "ois_mode": 0, "live_frames": 22161, "pd_frames": 21295}},
            "stage2": {"ref": {"r_gain": 2.15, "b_gain": 2.10, "cct": 4500, "adrc": 1.40}, "cand": {"r_gain": 2.16, "b_gain": 2.11, "cct": 4510, "adrc": 1.41}},
            "stage3": {"cand": {"used_stock_so": 1, "resp_flags": 0x68, "peak_rss_mb": 213.3, "svm_live_kb": 0}},
            "stage4": {"ref": {"usecase": "ZSL_MFNR_HDR", "LTM": {"knee_hi": 0.88}}, "cand": {"usecase": "ZSL_MFNR_HDR", "LTM": {"knee_hi": 0.885}}},
            "stage5": {"cand": {"is_display_p3": True, "color_profile": "Display P3"}},
        }

        with tempfile.TemporaryDirectory(prefix="test_w40_wp_") as td:
            tdp = pathlib.Path(td)
            wdir = tdp / "wave"
            wdir.mkdir()
            p5_path = tdp / "p5.json"
            p5_path.write_text(json.dumps(p5_man) + "\n", encoding="utf-8", newline="\n")

            log_ok_p = tdp / "ok.log"
            log_ok_p.write_text(ok_log, encoding="utf-8", newline="\n")
            v_ok = wp.run_wave_pipeline(
                wave_dir=wdir, wave_name="v58-wave16b", out_dir=tdp / "out_ok",
                log_file=log_ok_p, make_blind=False, parity_5stage_manifest=p5_path,
            )
            self.assertTrue(v_ok["overall_pass"], v_ok["gate_failures"])
            self.assertTrue((tdp / "out_ok" / "stock_parity_5stage.json").is_file())
            self.assertTrue(any("ois_mode_zero_flagged" in w for w in v_ok["warnings"]))

            # USED_STOCK_SO=0 bypass in log -> wave_pipeline MUST fail closed + triage P0_CRITICAL!
            log_bad_p = tdp / "bad_so.log"
            log_bad_p.write_text(bad_so_log, encoding="utf-8", newline="\n")
            v_bad = wp.run_wave_pipeline(
                wave_dir=wdir, wave_name="v58-wave16b-bad", out_dir=tdp / "out_bad",
                log_file=log_bad_p, make_blind=False, parity_5stage_manifest=p5_path,
            )
            self.assertFalse(v_bad["overall_pass"])
            self.assertTrue(any("STOCK_SO_BYPASSED_FAIL_CLOSED" in g for g in v_bad["gate_failures"]))
            self.assertTrue(any(s["defect_code"] == "STOCK_SO_BYPASSED_OR_SILENT_DOWNGRADE" and s["severity"] == "P0_CRITICAL" for s in v_bad["triage"]["suspects"]))

            # Jetsam >= 368 MiB in log -> wave_pipeline MUST fail closed!
            log_rss_p = tdp / "bad_rss.log"
            log_rss_p.write_text(bad_rss_log, encoding="utf-8", newline="\n")
            v_rss = wp.run_wave_pipeline(
                wave_dir=wdir, wave_name="v58-wave16b-rss", out_dir=tdp / "out_rss",
                log_file=log_rss_p, make_blind=False, parity_5stage_manifest=p5_path,
            )
            self.assertFalse(v_rss["overall_pass"])
            self.assertTrue(any("CAM3AD_JETSAM_OVER_368MB" in g for g in v_rss["gate_failures"]))

    def test_145_wave40_fleet_dashboard_parity5_stock_so_p0_breach_and_v58w16b_silicon_snapshot(self) -> None:
        import fleet_dashboard as fd
        import verify_cam_live as vcl

        # 1) Offline fleet suites all / parity5-all / trend-all / bundle-all all PASS
        for fx in ("all", "parity5-all", "trend-all", "bundle-all"):
            rf = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--offline-fixture", fx],
                capture_output=True, text=True,
            )
            self.assertEqual(rf.returncode, 0, f"fleet {fx}: {rf.stdout + rf.stderr}")
            fo = json.loads(rf.stdout)
            self.assertEqual(fo["verdict"], "PASS", fo)
            if fx == "all":
                self.assertEqual(fo["checks"]["stock_parity_5stage_and_v58w16b"], "PASS")
            elif fx == "trend-all":
                self.assertEqual(fo["scenarios"]["real-silicon-v58w16b-cam-parity"]["verdict"], "PASS")

        # 2) extract_silicon_wave_snapshot captures v58-wave16b live_frames/pd_frames/exp_delay/ois_mode[FLAGGED]
        with tempfile.TemporaryDirectory(prefix="test_w16b_sil_") as td:
            tdp = pathlib.Path(td)
            wd = tdp / "t155-full-platform-v58-wave16b"
            (wd / "fleet_live_bundle_01" / "verdicts").mkdir(parents=True)
            w16b_verdict = vcl.run_offline_suite("v58-wave16b-live")
            (wd / "fleet_live_bundle_01" / "verdicts" / "cam_live.json").write_text(
                json.dumps(w16b_verdict) + "\n", encoding="utf-8", newline="\n",
            )
            acc = {
                "trial": "t155-full-platform-v58-wave16b", "git_commit": "c57c501", "boot_to_com7_s": 61.8,
                "checks": {
                    "ips_after_ui": 0,
                    "cam_stats": {"rc": 0, "out": "dev=nx789j live_frames=22161 pd_frames=21295 ois_mode=0 exp_delay=2 live_err=0 pd_err=0\n"},
                },
            }
            (wd / "v58_wave16b_accept.json").write_text(json.dumps(acc) + "\n", encoding="utf-8", newline="\n")
            snap = fd.extract_silicon_wave_snapshot(wd, tdp, replay_com6=False, merge_live_com7=True)
            sil = snap["silicon_telemetry"]
            self.assertEqual(sil["cam_live_frames"], 22161)
            self.assertEqual(sil["cam_pd_frames"], 21295)
            self.assertEqual(sil["cam_exp_delay"], 2)
            self.assertEqual(sil["cam_ois_mode"], 0)
            self.assertTrue(sil["cam_ois_flagged"])
            self.assertTrue(sil["cam_used_stock_so"])
            self.assertEqual(sil["ips_crashes"], 0)
            self.assertEqual(snap["verdict"], "WARN")
            self.assertTrue(snap["overall_pass"])
            self.assertTrue(any("ois_mode_zero_flagged" in a["detail"] for a in snap["action_items"]))

            # 3) STOCK_SO bypass inside cam_parity5 triggers P0_CRITICAL safety breach!
            p5_bad = {"schema": "nx789j.cam.parity5.v1", "readonly": True, "verdict": "FAIL", "overall_pass": False, "stock_so_enforced": False, "checks_passed": 4, "checks_failed": 1, "failures": ["stage3_used_stock_so_fail_closed"]}
            f_bad = fd.build_fleet_summary([("cam_parity5", p5_bad)])
            self.assertEqual(f_bad["verdict"], "FAIL")
            self.assertFalse(f_bad["safety_invariants_ok"])
            self.assertTrue(any(a["code"] == "STOCK_SO_BYPASS_VIOLATION" and a["severity"] == "P0_CRITICAL" for a in f_bad["action_items"]))

    def test_146_wave40_pure_lf_anti_tamper_and_146_test_milestone(self) -> None:
        import fleet_dashboard as fd

        # 1) Pure LF across all scripts/cam_eval/*.py (zero CR bytes)
        for fname in ("eval_iq.py", "verify_cam_live.py", "fleet_dashboard.py", "wave_pipeline.py", "test_eval_iq_host.py"):
            raw = (THIS_DIR / fname).read_bytes()
            self.assertEqual(raw.count(b"\r"), 0, f"CR found in {fname}")

        # 2) Gate 8 signed bundle semantic parity holds across Wave 40 morning bundle export
        green_in, _, _ = fd._make_offline_fleet_fixtures()
        f1 = fd.build_fleet_summary(green_in[:5])
        f2 = fd.build_fleet_summary(green_in)
        with tempfile.TemporaryDirectory(prefix="test_w40_gate8_") as td:
            bdir = pathlib.Path(td) / "w40_bundle"
            fd.export_morning_bundle(f1, bdir, wave_name="v58-wave13")
            man = fd.export_morning_bundle(f2, bdir, wave_name="v58-wave16b")
            self.assertTrue(man["self_verify_ok"])
            vb = fd.verify_morning_bundle(bdir, require_pass=True)
            self.assertEqual((vb["checks_passed"], vb["checks_failed"]), (8, 0))

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 146)

    def test_147_wave41_golden_raw_same_input_6scene_replay_and_traffic_lights(self) -> None:
        import golden_raw_replay as grr

        # 1) Standalone offline fixture suite (6 canonical scenes GREEN + v58-wave16b YELLOW + 6 negative guards)
        r_fx = subprocess.run(
            [sys.executable, str(THIS_DIR / "golden_raw_replay.py"), "--offline-fixture", "all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_fx.returncode, 0, r_fx.stdout + r_fx.stderr)
        fx = json.loads(r_fx.stdout)
        self.assertEqual(fx["schema"], "nx789j.cam.golden_raw.v1")
        self.assertEqual(fx["verdict"], "PASS")
        self.assertTrue(fx["same_raw_verified"])
        self.assertTrue(fx["stock_so_enforced"])
        self.assertEqual(len(fx["negative_guards"]), 6)
        self.assertEqual(set(fx["negative_guards"].values()), {"CAUGHT"})

        # 2) Disk suite auto-discovery (<suite>/<scene>/{stock,ios}) + SHA-256 identity + XSS/zero-CDN HTML + optional real PNG pixel pair
        with tempfile.TemporaryDirectory(prefix="test_w41_gr_") as td:
            tdp = pathlib.Path(td)
            suite_dir = tdp / "golden_suite"
            raw_bytes = b"NX789J_RAW10_BAYER_GOLDEN_FRAME_0001" * 128

            def _write_scene_pack(scene_name: str, *, ois_mode: int = 1, stock_so: int = 1, resp_flags: int = 0x68, mutate_raw: bool = False) -> pathlib.Path:
                s_dir = suite_dir / scene_name / "stock"
                i_dir = suite_dir / scene_name / "ios"
                s_dir.mkdir(parents=True, exist_ok=True)
                i_dir.mkdir(parents=True, exist_ok=True)
                (s_dir / "frame_00.dng").write_bytes(raw_bytes)
                (i_dir / "frame_00.dng").write_bytes((raw_bytes[:-1] + b"X") if mutate_raw else raw_bytes)
                stock_meta = {
                    "sensor": "ov50e40", "exp_delay": 2, "ois_mode": 1,
                    "r_gain": 2.15, "b_gain": 2.10, "cct": 4500, "adrc": 1.40,
                    "usecase": "ZSL_MFNR_HDR", "LTM": {"knee_hi": 0.88}, "ASF": {"gain": 1.05},
                    "is_display_p3": True, "color_profile": "Display P3",
                }
                ios_meta = dict(
                    stock_meta,
                    ois_mode=ois_mode,
                    live_frames=24000, pd_frames=23500,
                    r_gain=2.16, b_gain=2.11, cct=4512, adrc=1.405,
                    used_stock_so=stock_so, resp_flags=resp_flags, peak_rss_mb=218.5, svm_live_kb=0,
                    LTM={"knee_hi": 0.885}, ASF={"gain": 1.06},
                )
                if not HAS_NUMPY_PIL:
                    ios_meta["hard_metrics"] = {
                        "ssim": 0.962, "delta_e00_max": 1.25, "white_text_clip_diff_pct": 0.08,
                        "stroke_contrast_ratio": 0.985, "sharpness_ratio": 1.01, "dark_noise_ratio": 1.02,
                        "cam3ad_peak_rss_mb": 218.5,
                    }
                (s_dir / "camx_3a_ofe_ipe.json").write_text(json.dumps(stock_meta) + "\n", encoding="utf-8", newline="\n")
                (i_dir / "camx_3a_ofe_ipe.json").write_text(json.dumps(ios_meta) + "\n", encoding="utf-8", newline="\n")
                (i_dir / "cam3ad.log").write_text(
                    f"cam3ad: M3_MF_STILL sid=6 cam_id=0 route=3 N=4+2 status=0 stock_so={stock_so} ocl=0 "
                    f"flags=0x{resp_flags:02x} ocl_disp=0 m3=178.0ms m4=41.2ms rss=223744KB svm=0KB\n",
                    encoding="utf-8", newline="\n",
                )
                if HAS_NUMPY_PIL:
                    hdr = bytearray(128)
                    hdr[36:40] = b"acsp"
                    utf16 = "Display P3".encode("utf-16-be")
                    mluc = b"mluc\x00\x00\x00\x00" + (1).to_bytes(4, "big") + (12).to_bytes(4, "big") + b"enUS" + len(utf16).to_bytes(4, "big") + (28).to_bytes(4, "big") + utf16
                    p3_icc = bytes(hdr) + (1).to_bytes(4, "big") + b"desc" + (144).to_bytes(4, "big") + len(mluc).to_bytes(4, "big") + mluc
                    ex = Image.Exif()
                    ex[0x010F] = "Apple"; ex[0x0110] = "iPhone 17 Pro"; ex[0x0112] = 1
                    sub_ex = ex.get_ifd(0x8769)
                    sub_ex[0x9003] = "2026:12:08 05:30:00"; sub_ex[0xA434] = "iPhone 17 Pro back camera 6.765mm f/1.78"
                    sub_ex[0x920A] = 6.765; sub_ex[0xA405] = 24; sub_ex[0x829D] = 1.78; sub_ex[0x829A] = 1.0 / 60.0; sub_ex[0x8827] = 200
                    arr = np.full((128, 128, 3), 118, dtype=np.uint8)
                    arr[12:44, 12:76] = [14, 14, 14]
                    arr[22:34, 20:68:4] = [235, 235, 235]
                    arr[64:112, 16:64] = [32, 32, 34]
                    Image.fromarray(arr).save(s_dir / "stock_out.jpg", quality=98, exif=ex.tobytes(), icc_profile=p3_icc)
                    Image.fromarray(np.clip(arr.astype(np.int16) + 1, 0, 255).astype(np.uint8)).save(i_dir / "ios_out.jpg", quality=98, exif=ex.tobytes(), icc_profile=p3_icc)
                return suite_dir / scene_name

            _write_scene_pack("01_daylight_landscape", ois_mode=1)
            _write_scene_pack("02_night_neon_white_text", ois_mode=1)
            j_out, c_out, m_out, h_out = tdp / "gr.json", tdp / "gr.csv", tdp / "gr.md", tdp / "gr.html"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "golden_raw_replay.py"),
                    "--suite-dir", str(suite_dir), "--wave-name", "v58-wave17",
                    "--json-out", str(j_out), "--csv-out", str(c_out), "--md-out", str(m_out), "--html-out", str(h_out),
                    "--require-ois-closed-loop", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            rep = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(rep["overall_light"], "GREEN")
            self.assertTrue(rep["same_raw_verified"])
            self.assertTrue(rep["stock_so_enforced"])
            self.assertEqual(rep["scenes_green"], 2)
            for p in (j_out, c_out, m_out, h_out):
                self.assertEqual(p.read_bytes().count(b"\r"), 0, f"CR in {p.name}")
            ht = h_out.read_text(encoding="utf-8")
            self.assertIn("<svg ", ht)
            self.assertNotIn("<script", ht.lower())
            self.assertNotIn("http://", ht.lower())
            self.assertNotIn("https://", ht.lower())

            # XSS payload in title / scene name MUST be escaped
            ht_xss = grr.render_golden_raw_html(rep, title="Golden <script>w41()</script>")
            self.assertNotIn("<script>w41()</script>", ht_xss)
            self.assertIn("&lt;script&gt;w41()&lt;/script&gt;", ht_xss)

            # Custom replay_fn callback hook works end-to-end
            called: List[str] = []
            def _replay_cb(sp: pathlib.Path, ip: pathlib.Path) -> Dict[str, Any]:
                called.append(sp.parent.name)
                return {"log_text": "cam3ad: M3_MF_STILL status=0 stock_so=1 flags=0x68 rss=210000KB svm=0KB\n"}
            cb_res = grr.evaluate_golden_raw_scene(
                "01_daylight_landscape",
                stock_pack=suite_dir / "01_daylight_landscape" / "stock",
                ios_pack=suite_dir / "01_daylight_landscape" / "ios",
                replay_fn=_replay_cb,
                require_ois_closed_loop=True,
            )
            self.assertEqual(called, ["01_daylight_landscape"])
            self.assertEqual(cb_res["overall_light"], "GREEN")

            # OIS=0: default -> YELLOW (PASS + flagged), --require-ois-closed-loop -> RED (rc=2)
            _write_scene_pack("03_ois_zero", ois_mode=0)
            j_yel, j_ois, j_raw_p, j_so_p = tdp / "yel.json", tdp / "ois.json", tdp / "raw.json", tdp / "so.json"
            r_yel = subprocess.run(
                [sys.executable, str(THIS_DIR / "golden_raw_replay.py"), "--suite-dir", str(suite_dir), "--json-out", str(j_yel), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_yel.returncode, 0, r_yel.stdout + r_yel.stderr)
            self.assertEqual(json.loads(j_yel.read_text(encoding="utf-8"))["overall_light"], "YELLOW")
            r_ois_red = subprocess.run(
                [sys.executable, str(THIS_DIR / "golden_raw_replay.py"), "--suite-dir", str(suite_dir), "--json-out", str(j_ois), "--require-ois-closed-loop", "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ois_red.returncode, 2)
            self.assertEqual(json.loads(j_ois.read_text(encoding="utf-8"))["overall_light"], "RED")

            # Mutated RAW byte -> same_raw_verified=False -> RED & rc=2!
            _write_scene_pack("04_bad_raw", mutate_raw=True)
            r_raw = subprocess.run(
                [sys.executable, str(THIS_DIR / "golden_raw_replay.py"), "--suite-dir", str(suite_dir), "--json-out", str(j_raw_p), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_raw.returncode, 2)
            j_raw = json.loads(j_raw_p.read_text(encoding="utf-8"))
            self.assertFalse(j_raw["same_raw_verified"])
            self.assertEqual(j_raw["overall_light"], "RED")

            # USED_STOCK_SO=0 bypass -> stock_so_enforced=False -> RED & rc=2!
            bad_so_s = tdp / "bad_so_stock"
            bad_so_i = tdp / "bad_so_ios"
            bad_so_s.mkdir()
            bad_so_i.mkdir()
            (bad_so_s / "f.dng").write_bytes(raw_bytes)
            (bad_so_i / "f.dng").write_bytes(raw_bytes)
            (bad_so_s / "camx_3a_ofe_ipe.json").write_text(json.dumps({"sensor": "ov50e40", "exp_delay": 2, "r_gain": 2.0, "b_gain": 2.0, "cct": 5000, "adrc": 1.2, "usecase": "ZSL_MFNR_HDR", "LTM": {"knee_hi": 0.88}, "is_display_p3": True}) + "\n", encoding="utf-8", newline="\n")
            (bad_so_i / "camx_3a_ofe_ipe.json").write_text(json.dumps({"sensor": "ov50e40", "exp_delay": 2, "ois_mode": 1, "r_gain": 2.0, "b_gain": 2.0, "cct": 5000, "adrc": 1.2, "used_stock_so": 0, "resp_flags": 0x70, "usecase": "ZSL_MFNR_HDR", "LTM": {"knee_hi": 0.88}, "is_display_p3": True}) + "\n", encoding="utf-8", newline="\n")
            r_so = subprocess.run(
                [sys.executable, str(THIS_DIR / "golden_raw_replay.py"), "--stock-pack", str(bad_so_s), "--ios-pack", str(bad_so_i), "--json-out", str(j_so_p), "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_so.returncode, 2)
            self.assertFalse(json.loads(j_so_p.read_text(encoding="utf-8"))["stock_so_enforced"])

    def test_148_wave41_golden_raw_signed_bundle_8gates_and_gate8_csv_tamper_exit2(self) -> None:
        import golden_raw_replay as grr

        with tempfile.TemporaryDirectory(prefix="test_w41_grbun_") as td:
            tdp = pathlib.Path(td)
            root = tdp / "signed_root"
            bdir = root / "golden_raw_v58w17"
            specs = []
            for idx, sc in enumerate(grr.CANONICAL_GOLDEN_SCENES):
                sens = "ov02f10" if sc == "macro_text" else "ov50e40"
                sd, idoc = grr._make_sample_golden_scene_docs(sc, sensor=sens, ois_mode=1)
                rsha = grr._sha256_bytes(f"GOLDEN_RAW_{idx}_{sc}".encode("utf-8"))
                specs.append({
                    "name": sc, "stock_doc": sd, "ios_doc": idoc,
                    "stock_raw_sha256": rsha, "ios_raw_sha256": rsha,
                })
            rep = grr.run_golden_raw_suite(specs, require_ois_closed_loop=True, require_hard_metrics=True, wave_name="v58-wave17")
            man = grr.export_golden_raw_bundle(rep, bdir)
            self.assertTrue(man["self_verify_ok"])
            self.assertEqual(man["schema"], grr.GOLDEN_RAW_BUNDLE_SCHEMA)
            for fn in ("golden_raw_report.json", "golden_raw_report.csv", "golden_raw_report.md", "golden_raw_report.html", "bundle_manifest.json", "SHA256SUMS.txt"):
                fp = bdir / fn
                self.assertTrue(fp.is_file(), f"missing {fn}")
                self.assertEqual(fp.read_bytes().count(b"\r"), 0, f"CR in {fn}")

            # Direct golden_raw_replay --verify-bundle + fleet --verify-bundle + fleet --verify-bundle-tree ALL pass 8/8!
            for cmd in (
                [sys.executable, str(THIS_DIR / "golden_raw_replay.py"), "--verify-bundle", str(bdir), "--require-pass"],
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle", str(bdir), "--require-pass"],
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle-tree", str(root), "--require-pass"],
            ):
                rv = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(rv.returncode, 0, f"{cmd}: {rv.stdout + rv.stderr}")
                vj = json.loads(rv.stdout)
                self.assertEqual((vj["checks_passed"], vj["checks_failed"]), (8, 0), vj)

            # Tamper 1: 1-byte tamper -> rc=2
            orig_md = (bdir / "golden_raw_report.md").read_bytes()
            (bdir / "golden_raw_report.md").write_bytes(orig_md + b"!")
            self.assertEqual(subprocess.run([sys.executable, str(THIS_DIR / "golden_raw_replay.py"), "--verify-bundle", str(bdir)], capture_output=True, text=True).returncode, 2)
            (bdir / "golden_raw_report.md").write_bytes(orig_md)

            # Tamper 2: Untracked rogue file -> rc=2
            rg = bdir / "rogue.txt"
            rg.write_text("rogue\n", encoding="utf-8", newline="\n")
            rt2 = subprocess.run([sys.executable, str(THIS_DIR / "golden_raw_replay.py"), "--verify-bundle", str(bdir)], capture_output=True, text=True)
            self.assertEqual(rt2.returncode, 2)
            self.assertIn("no_untracked_files_in_bundle", rt2.stdout)
            rg.unlink()

            # Tamper 3: CRLF in CSV -> rc=2
            orig_csv = (bdir / "golden_raw_report.csv").read_bytes()
            (bdir / "golden_raw_report.csv").write_bytes(orig_csv.replace(b"\n", b"\r\n"))
            rt3 = subprocess.run([sys.executable, str(THIS_DIR / "golden_raw_replay.py"), "--verify-bundle", str(bdir)], capture_output=True, text=True)
            self.assertEqual(rt3.returncode, 2)
            self.assertIn("pure_lf_all_text_artifacts", rt3.stdout)
            (bdir / "golden_raw_report.csv").write_bytes(orig_csv)

            # Tamper 4: <script> / external URL in HTML -> rc=2
            orig_ht = (bdir / "golden_raw_report.html").read_bytes()
            (bdir / "golden_raw_report.html").write_bytes(orig_ht + b"<script>x()</script>https://evil.invalid\n")
            rt4 = subprocess.run([sys.executable, str(THIS_DIR / "golden_raw_replay.py"), "--verify-bundle", str(bdir)], capture_output=True, text=True)
            self.assertEqual(rt4.returncode, 2)
            self.assertIn("html_zero_external_urls_and_scripts", rt4.stdout)
            (bdir / "golden_raw_report.html").write_bytes(orig_ht)

            # Tamper 5: Re-signed CSV<->JSON Gate 8 semantic drift -> rc=2 on BOTH golden_raw_replay and fleet_dashboard!
            clines = (bdir / "golden_raw_report.csv").read_text(encoding="utf-8").splitlines()
            clines[1] = clines[1].replace(",GREEN,", ",RED,", 1)
            cmod = ("\n".join(clines) + "\n").encode("utf-8")
            (bdir / "golden_raw_report.csv").write_bytes(cmod)
            mo = json.loads((bdir / "bundle_manifest.json").read_text(encoding="utf-8"))
            for art in mo.get("artifacts", []):
                if art.get("path") == "golden_raw_report.csv":
                    art["bytes"] = len(cmod)
                    art["sha256"] = grr._sha256_bytes(cmod)
            (bdir / "bundle_manifest.json").write_bytes((json.dumps(mo, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
            nsums = sorted((fp.relative_to(bdir).as_posix(), grr._sha256_bytes(fp.read_bytes())) for fp in bdir.rglob("*") if fp.is_file() and fp.name != "SHA256SUMS.txt")
            (bdir / "SHA256SUMS.txt").write_text("".join(f"{h}  {p}\n" for p, h in nsums), encoding="utf-8", newline="\n")
            rt5 = subprocess.run([sys.executable, str(THIS_DIR / "golden_raw_replay.py"), "--verify-bundle", str(bdir)], capture_output=True, text=True)
            self.assertEqual(rt5.returncode, 2)
            self.assertIn("golden_raw_json_csv_semantic_parity", rt5.stdout)
            rt5_fl = subprocess.run([sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--verify-bundle-tree", str(root)], capture_output=True, text=True)
            self.assertEqual(rt5_fl.returncode, 2)
            self.assertIn("golden_raw_json_csv_semantic_parity", rt5_fl.stdout)

    def test_149_wave41_wave_pipeline_golden_raw_orchestration_pass_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_w41_wpgr_") as td:
            tdp = pathlib.Path(td)
            wdir = tdp / "empty_wave_photos"
            wdir.mkdir()
            gdir = tdp / "golden_raw_suite"
            s_dir = gdir / "01_daylight" / "stock"
            i_dir = gdir / "01_daylight" / "ios"
            s_dir.mkdir(parents=True)
            i_dir.mkdir(parents=True)
            raw_b = b"RAW10_WP_TEST_PAYLOAD" * 64
            (s_dir / "cap.dng").write_bytes(raw_b)
            (i_dir / "cap.dng").write_bytes(raw_b)
            base_m = {
                "sensor": "ov50e40", "exp_delay": 2, "ois_mode": 1,
                "r_gain": 2.15, "b_gain": 2.10, "cct": 4500, "adrc": 1.40,
                "usecase": "ZSL_MFNR_HDR", "LTM": {"knee_hi": 0.88}, "is_display_p3": True, "color_profile": "Display P3",
            }
            ios_m = dict(
                base_m, used_stock_so=1, resp_flags=0x68, peak_rss_mb=215.0, svm_live_kb=0,
                hard_metrics={
                    "ssim": 0.96, "delta_e00_max": 1.3, "white_text_clip_diff_pct": 0.1,
                    "stroke_contrast_ratio": 0.98, "sharpness_ratio": 1.0, "dark_noise_ratio": 1.02, "cam3ad_peak_rss_mb": 215.0,
                },
            )
            (s_dir / "camx_3a_ofe_ipe.json").write_text(json.dumps(base_m) + "\n", encoding="utf-8", newline="\n")
            (i_dir / "camx_3a_ofe_ipe.json").write_text(json.dumps(ios_m) + "\n", encoding="utf-8", newline="\n")

            out_ok = tdp / "out_ok"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_pipeline.py"),
                    "--wave-dir", str(wdir), "--wave-name", "v58-wave17", "--out-dir", str(out_ok),
                    "--golden-raw-dir", str(gdir), "--no-blind", "--require-ois-closed-loop", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            vj = json.loads((out_ok / "wave_verdict.json").read_text(encoding="utf-8"))
            self.assertTrue(vj["overall_pass"])
            self.assertEqual(vj["golden_raw"]["overall_light"], "GREEN")
            for fn in ("golden_raw_report.json", "golden_raw_report.csv", "golden_raw_report.md", "golden_raw_report.html"):
                fp = out_ok / fn
                self.assertTrue(fp.is_file(), f"missing {fn}")
                self.assertEqual(fp.read_bytes().count(b"\r"), 0, f"CR in {fn}")

            # 1-byte RAW mismatch -> wave_pipeline MUST fail closed with rc=2!
            (i_dir / "cap.dng").write_bytes(raw_b[:-1] + b"!")
            out_bad = tdp / "out_bad_raw"
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_pipeline.py"),
                    "--wave-dir", str(wdir), "--wave-name", "v58-wave17-badraw", "--out-dir", str(out_bad),
                    "--golden-raw-dir", str(gdir), "--no-blind", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2)
            vbad = json.loads((out_bad / "wave_verdict.json").read_text(encoding="utf-8"))
            self.assertFalse(vbad["overall_pass"])
            self.assertTrue(any("GOLDEN_RAW_REPLAY_FAIL" in g for g in vbad["gate_failures"]))

            # Restore RAW, set USED_STOCK_SO=0 -> wave_pipeline MUST fail closed with rc=2!
            (i_dir / "cap.dng").write_bytes(raw_b)
            (i_dir / "camx_3a_ofe_ipe.json").write_text(json.dumps(dict(ios_m, used_stock_so=0, resp_flags=0x70)) + "\n", encoding="utf-8", newline="\n")
            out_so0 = tdp / "out_so0"
            r_so0 = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_pipeline.py"),
                    "--wave-dir", str(wdir), "--wave-name", "v58-wave17-so0", "--out-dir", str(out_so0),
                    "--golden-raw-dir", str(gdir), "--no-blind", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_so0.returncode, 2)
            vso0 = json.loads((out_so0 / "wave_verdict.json").read_text(encoding="utf-8"))
            self.assertFalse(vso0["golden_raw"]["stock_so_enforced"])

    def test_150_wave41_fleet_effaceable_and_wifi_stats_exact_parsers_and_p0_guards(self) -> None:
        import fleet_dashboard as fd

        # 1) Exact MiniAppleEffaceableStorage.cpp:231 hw.nx789j_effaceable sysctl formats
        eff_ok = fd.parse_effaceable_sysctl(
            "hw.nx789j_effaceable: state=ok crypto=ok lockers=1 used=32 cap=960 gen=2 slot=1 reset=0 gets=14/2 sets=3 eff=1 torn=0 fb=0 werr=0\n"
        )
        self.assertTrue(eff_ok["healthy"])
        self.assertTrue(eff_ok["crypto_ok"])
        self.assertEqual((eff_ok["state"], eff_ok["lockers"], eff_ok["used"], eff_ok["cap"], eff_ok["gen"], eff_ok["slot"]), ("ok", 1, 32, 960, 2, 1))
        self.assertEqual((eff_ok["get_hits"], eff_ok["get_misses"], eff_ok["sets"], eff_ok["eff"], eff_ok["torn"], eff_ok["fb"], eff_ok["werr"]), (14, 2, 3, 1, 0, 0, 0))

        eff_eph = fd.parse_effaceable_sysctl(
            "state=ephemeral crypto=ok lockers=0 used=0 cap=960 gen=0 slot=-1 reset=0 gets=0/0 sets=0 eff=0 torn=0 fb=0 werr=0"
        )
        self.assertTrue(eff_eph["healthy"])
        self.assertEqual(eff_eph["slot"], -1)

        eff_fail = fd.parse_effaceable_sysctl(
            "state=fallback crypto=FAIL lockers=0 used=0 cap=960 gen=0 slot=-1 reset=1 gets=0/3 sets=0 eff=0 torn=1 fb=1 werr=2"
        )
        self.assertFalse(eff_fail["healthy"])
        self.assertFalse(eff_fail["crypto_ok"])
        self.assertEqual((eff_fail["fb"], eff_fail["werr"]), (1, 2))

        # 2) Exact Wave 2 hw.nx789j_wifi_stats 35-field contract (#49 wlan_format_wifi_stats + WIFI_STATS prefix)
        wf_full_line = (
            "WIFI_STATS stage=8 state=6 freq=5180 rssi=-48 aspm_armed=1 l1ss=1 "
            "hp_live=42 hp_peak_kib=128 hp_oom=0 hp_bad_frees=0 "
            "hot_resets=0 cycles=1 rddm=0 burst_yields=3 dark_wakes=2 hs_caps=0 "
            "dark_scan_ms=180000 dark_scan_coal=12 scan_coal=15 ctrl_fast_flush=8 "
            "rx_pkts=15400 tx_pkts=6200 tx_drop=0 tx_ring_full=4 tx_bp_retry=3 tx_bp_ok=3 tx_oom=0 "
            "roam_cnt=2 rejoin_cnt=1 disc_cnt=0 link_loss=1 deauth_cnt=1 bmiss_cnt=0 last_reason=3 vdev_dirty=0\n"
        )
        wf_ok = fd.parse_wifi_stats_sysctl(wf_full_line)
        self.assertTrue(wf_ok["healthy"])
        self.assertEqual(len(wf_ok), 36)  # 35 numeric keys + healthy
        self.assertEqual(
            (wf_ok["stage"], wf_ok["l1ss"], wf_ok["aspm_armed"], wf_ok["hp_live"], wf_ok["hp_oom"], wf_ok["hp_bad_frees"], wf_ok["rddm"], wf_ok["dark_scan_coal"], wf_ok["ctrl_fast_flush"]),
            (8, 1, 1, 42, 0, 0, 0, 12, 8),
        )
        self.assertEqual((wf_ok["rx_pkts"], wf_ok["tx_pkts"], wf_ok["tx_bp_retry"], wf_ok["tx_bp_ok"], wf_ok["roam_cnt"], wf_ok["hot_resets"], wf_ok["burst_yields"]), (15400, 6200, 3, 3, 2, 0, 3))

        wf_bad = fd.parse_wifi_stats_sysctl("hw.nx789j_wifi_stats: stage=8 aspm_armed=1 hp_live=10 hp_oom=0 hp_bad_frees=3 rddm=0 hot_resets=1")
        self.assertFalse(wf_bad["healthy"])
        self.assertEqual(wf_bad["hp_bad_frees"], 3)
        self.assertFalse(fd.parse_wifi_stats_sysctl(wf_full_line.replace("hp_oom=0", "hp_oom=2"))["healthy"])
        self.assertFalse(fd.parse_wifi_stats_sysctl(wf_full_line.replace("rddm=0", "rddm=1"))["healthy"])
        self.assertFalse(fd.parse_wifi_stats_sysctl(wf_full_line.replace("aspm_armed=1", "aspm_armed=0"))["healthy"])

        # Unrelated packet counters without nx789j_wifi_stats / distinct keys MUST NOT false-match
        self.assertEqual(fd.parse_wifi_stats_sysctl("ipa_stats: rx_pkts=100 tx_pkts=50 roam_cnt=0"), {})

        # First-class nx789j.wifi.stats.verify.v1 ingestion (exact schema from test_wifi_telemetry_verify.py)
        wf_stats_v1 = {
            "schema": "nx789j.wifi.stats.verify.v1", "mode": "offline-fixture:all", "ok": True,
            "fixtures": {"healthy": {"matched": True}, "bad-free": {"matched": True}, "rddm": {"matched": True}},
        }
        fl_wf_v1 = fd.build_fleet_summary([("wifi_stats", wf_stats_v1)])
        self.assertEqual(fl_wf_v1["verdict"], "PASS")
        self.assertTrue(any(s["key"] == "wifi_stats" and s["checks_passed"] == 3 and s["status"] == "PASS" for s in fl_wf_v1["subsystems"]))

        # 3) Fleet P0 safety breach enforcement on Effaceable crypto=FAIL, Wi-Fi hp_bad_frees/hp_oom/rddm>0, and Golden-RAW mismatch
        for sub_name, payload, exp_code in (
            ("effaceable", {"schema": "nx789j.effaceable.verify.v1", "readonly": True, "verdict": "PASS", "effaceable": eff_fail}, "EFFACEABLE_CRYPTO_FAIL"),
            ("wifi", {"schema": "nx789j.wifi.stats.verify.v1", "readonly": True, "ok": True, "wifi_stats": wf_bad}, "WIFI_DMA_HEAP_BAD_FREE"),
            ("wifi_oom", {"schema": "nx789j.wifi.stats.verify.v1", "readonly": True, "ok": True, "wifi_stats": {"hp_oom": 2, "hp_bad_frees": 0, "rddm": 0}}, "WIFI_DMA_HEAP_OOM"),
            ("wifi_rddm", {"schema": "nx789j.wifi.stats.verify.v1", "readonly": True, "ok": True, "wifi_stats": {"hp_oom": 0, "hp_bad_frees": 0, "rddm": 1}}, "WIFI_RDDM_CRASH"),
            ("cam_golden_raw", {"schema": "nx789j.cam.golden_raw.v1", "readonly": True, "verdict": "PASS", "same_raw_verified": False, "stock_so_enforced": True}, "GOLDEN_RAW_INPUT_MISMATCH"),
        ):
            fl = fd.build_fleet_summary([(sub_name, payload)])
            self.assertEqual(fl["verdict"], "FAIL", sub_name)
            self.assertFalse(fl["safety_invariants_ok"], sub_name)
            self.assertTrue(any(a["code"] == exp_code and a["severity"] == "P0_CRITICAL" for a in fl["action_items"]), fl["action_items"])

    def test_151_wave41_fleet_v58_wave17_silicon_snapshot_and_ois_closure_trend_evolution(self) -> None:
        import fleet_dashboard as fd
        import golden_raw_replay as grr
        import verify_cam_live as vcl

        with tempfile.TemporaryDirectory(prefix="test_w41_w17evo_") as td:
            tdp = pathlib.Path(td)

            # Build realistic v58-wave16b & v58-wave17 silicon trial directories
            d16 = tdp / "t155-full-platform-v58-wave16b"
            (d16 / "fleet_live_bundle_01" / "verdicts").mkdir(parents=True)
            (d16 / "fleet_live_bundle_01" / "verdicts" / "cam_live.json").write_text(
                json.dumps(vcl.run_offline_suite("v58-wave16b-live")) + "\n", encoding="utf-8", newline="\n",
            )
            (d16 / "v58_wave16b_accept.json").write_text(json.dumps({
                "trial": "t155-full-platform-v58-wave16b", "git_commit": "c57c501", "boot_to_com7_s": 63.1,
                "checks": {
                    "ips_after_ui": 0,
                    "dark_t60s": {"out": "hw.activecpu: 7\nhw.ncpu: 8\nsoc_dc=425 cl5=7900\n"},
                    "cam_stats": {"out": "dev=nx789j live_frames=22161 pd_frames=21295 exp_delay=2 ois_mode=0\ncam3ad: M3_MF_STILL status=0 stock_so=1 flags=0x68\n"},
                    "effaceable": {"out": "hw.nx789j_effaceable: state=ephemeral crypto=ok lockers=0 used=0 cap=960 gen=0 slot=-1 reset=0 gets=0/0 sets=0 eff=0 torn=0 fb=0 werr=0\n"},
                    "wifi": {"out": "hw.nx789j_wifi_stats: aspm_armed=0 hp_live=38 hp_bad_frees=0 dark_scan_coal=0 ctrl_fast_flush=0 rx_pkts=1000 tx_pkts=500 roam_cnt=0 hot_resets=0 burst_yields=0\n"},
                },
            }) + "\n", encoding="utf-8", newline="\n")

            d17 = tdp / "t155-full-platform-v58-wave17"
            (d17 / "fleet_live_bundle_01" / "verdicts").mkdir(parents=True)
            (d17 / "fleet_live_bundle_01" / "verdicts" / "cam_live.json").write_text(
                json.dumps(vcl.run_offline_suite("post-capture")) + "\n", encoding="utf-8", newline="\n",
            )
            (d17 / "fleet_live_bundle_01" / "verdicts" / "cam_golden_raw.json").write_text(
                json.dumps(grr.run_offline_golden_raw_suite()) + "\n", encoding="utf-8", newline="\n",
            )
            (d17 / "v58_wave17_accept.json").write_text(json.dumps({
                "trial": "t155-full-platform-v58-wave17", "git_commit": "592a150", "boot_to_com7_s": 61.5,
                "checks": {
                    "ips_after_ui": 0,
                    "dark_t60s": {"out": "hw.activecpu: 7\nhw.ncpu: 8\nsoc_dc=412 cl5=9200\n"},
                    "cam_stats": {"out": "dev=nx789j live_frames=24800 pd_frames=24100 exp_delay=2 ois_mode=1\ncam3ad: M3_MF_STILL status=0 stock_so=1 flags=0x68\n"},
                    "effaceable": {"out": "hw.nx789j_effaceable: state=ok crypto=ok lockers=1 used=32 cap=960 gen=2 slot=1 reset=0 gets=5/0 sets=2 eff=0 torn=0 fb=0 werr=0\n"},
                    "wifi": {"out": "hw.nx789j_wifi_stats: aspm_armed=1 hp_live=42 hp_bad_frees=0 dark_scan_coal=12 ctrl_fast_flush=8 rx_pkts=15400 tx_pkts=6200 roam_cnt=2 hot_resets=0 burst_yields=3\n"},
                },
            }) + "\n", encoding="utf-8", newline="\n")

            s16 = fd.extract_silicon_wave_snapshot(d16, tdp, replay_com6=False, merge_live_com7=True)
            s17 = fd.extract_silicon_wave_snapshot(d17, tdp, replay_com6=False, merge_live_com7=True)
            self.assertEqual(s16["silicon_telemetry"]["cam_ois_mode"], 0)
            self.assertFalse(s16["silicon_telemetry"]["cam_ois_closed_loop"])
            self.assertEqual(s17["silicon_telemetry"]["cam_ois_mode"], 1)
            self.assertTrue(s17["silicon_telemetry"]["cam_ois_closed_loop"])
            self.assertEqual(s17["silicon_telemetry"]["eff_state"], "ok")
            self.assertEqual(s17["silicon_telemetry"]["eff_lockers"], 1)
            self.assertEqual(s17["silicon_telemetry"]["wifi_aspm_armed"], 1)
            self.assertEqual(s17["silicon_telemetry"]["wifi_hp_bad_frees"], 0)
            self.assertEqual(s17["silicon_telemetry"]["wifi_ctrl_fast_flush"], 8)
            self.assertTrue(s17["silicon_telemetry"]["cam_used_stock_so"])

            # Positive evolution v58-wave16b -> v58-wave17 => IMPROVED + Gate 8 signed bundle PASS!
            led = fd.build_fleet_trend_ledger([("v58-wave16b", s16), ("v58-wave17", s17)])
            self.assertTrue(led["overall_pass"], led)
            self.assertEqual(led["rows"][-1]["trend_status"], "IMPROVED")
            self.assertTrue(led["latest_cam_ois_closed_loop"])
            self.assertEqual(led["latest_eff_state"], "ok")
            self.assertEqual(led["latest_wifi_aspm_armed"], 1)
            csv_txt = fd.format_fleet_trend_csv(led)
            for col in ("eff_state", "eff_lockers", "eff_werr", "wifi_aspm_armed", "wifi_hp_bad_frees", "wifi_ctrl_fast_flush", "cam_ois_mode", "cam_ois_closed_loop", "cam_used_stock_so"):
                self.assertIn(col, csv_txt.splitlines()[0])
            md_txt = fd.render_fleet_trend_markdown(led)
            ht_txt = fd.render_fleet_trend_html(led)
            self.assertIn("v58-wave17 Subsystems:", md_txt)
            self.assertIn("v58-wave17 Subsystems:", ht_txt)
            self.assertEqual(ht_txt.count("\r"), 0)
            self.assertNotIn("http://", ht_txt.lower())
            tb = tdp / "w17_tb"
            fd.export_fleet_trend_bundle(led, tb)
            vb = fd.verify_fleet_trend_bundle(tb, require_pass=True)
            self.assertEqual((vb["checks_passed"], vb["checks_failed"]), (8, 0), vb)

            # Negative regressions & P0 breaches on v58-wave17 telemetry MUST fail closed!
            s18_ois_reg = json.loads(json.dumps(s17))
            s18_ois_reg["silicon_telemetry"]["cam_ois_mode"] = 0
            s18_ois_reg["silicon_telemetry"]["cam_ois_closed_loop"] = False
            led_ois = fd.build_fleet_trend_ledger([("v58-wave17", s17), ("v58-wave18", s18_ois_reg)])
            self.assertFalse(led_ois["overall_pass"])
            self.assertEqual(led_ois["rows"][-1]["trend_status"], "REGRESSED")

            s18_so0 = json.loads(json.dumps(s17))
            s18_so0["silicon_telemetry"]["cam_used_stock_so"] = False
            led_so0 = fd.build_fleet_trend_ledger([("v58-wave17", s17), ("v58-wave18", s18_so0)])
            self.assertFalse(led_so0["overall_pass"])
            self.assertEqual(led_so0["rows"][-1]["trend_status"], "BREACH")

            s18_eff_werr = json.loads(json.dumps(s17))
            s18_eff_werr["silicon_telemetry"]["eff_werr"] = 1
            led_ew = fd.build_fleet_trend_ledger([("v58-wave17", s17), ("v58-wave18", s18_eff_werr)])
            self.assertFalse(led_ew["overall_pass"])
            self.assertEqual(led_ew["rows"][-1]["trend_status"], "REGRESSED")

            s18_wifi_bf = json.loads(json.dumps(s17))
            s18_wifi_bf["silicon_telemetry"]["wifi_hp_bad_frees"] = 2
            led_wf = fd.build_fleet_trend_ledger([("v58-wave17", s17), ("v58-wave18", s18_wifi_bf)])
            self.assertFalse(led_wf["overall_pass"])
            self.assertEqual(led_wf["rows"][-1]["trend_status"], "BREACH")

    def test_152_wave41_fleet_golden_raw_first_class_ingestion_and_xss_safety(self) -> None:
        import fleet_dashboard as fd
        import golden_raw_replay as grr

        # 1) All 5 fleet offline fixture modes PASS
        for fx in ("all", "bundle-all", "trend-all", "parity5-all", "golden-raw-all"):
            rf = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--offline-fixture", fx],
                capture_output=True, text=True,
            )
            self.assertEqual(rf.returncode, 0, f"fleet {fx}: {rf.stdout + rf.stderr}")
            fo = json.loads(rf.stdout)
            self.assertEqual(fo["verdict"], "PASS", fo)
            if fx == "all":
                self.assertEqual(fo["checks"]["golden_raw_and_v58w17_subsystems"], "PASS")
            elif fx == "trend-all":
                self.assertEqual(fo["scenarios"]["real-silicon-v58w16b-to-v58w17-evolution"]["verdict"], "PASS")
                self.assertEqual(len(fo["negative_guards"]), 6)

        # 2) --fleet-dir auto-discovers golden_raw + effaceable + wifi + XSS escape + zero-CDN HTML
        with tempfile.TemporaryDirectory(prefix="test_w41_fdir_") as td:
            tdp = pathlib.Path(td)
            fdir = tdp / "fleet_in"
            fdir.mkdir()
            (fdir / "cam_golden_raw.json").write_text(json.dumps(grr.run_offline_golden_raw_suite()) + "\n", encoding="utf-8", newline="\n")
            (fdir / "effaceable.json").write_text(json.dumps({
                "schema": "nx789j.effaceable.verify.v1", "readonly": True, "verdict": "PASS",
                "checks_passed": 8, "checks_failed": 0,
                "effaceable": fd.parse_effaceable_sysctl("state=ok crypto=ok lockers=1 used=32 cap=960 gen=2 slot=1 reset=0 gets=5/0 sets=2 eff=0 torn=0 fb=0 werr=0"),
            }) + "\n", encoding="utf-8", newline="\n")
            (fdir / "wifi.json").write_text(json.dumps({
                "schema": "nx789j.wifi.verify.v1", "readonly": True, "verdict": "PASS",
                "checks_passed": 10, "checks_failed": 0,
                "wifi_stats": fd.parse_wifi_stats_sysctl("hw.nx789j_wifi_stats: aspm_armed=1 hp_live=42 hp_bad_frees=0 dark_scan_coal=12 ctrl_fast_flush=8 rx_pkts=15400 tx_pkts=6200 roam_cnt=2 hot_resets=0 burst_yields=3"),
            }) + "\n", encoding="utf-8", newline="\n")
            h_out, j_out = tdp / "f.html", tdp / "f.json"
            r_fl = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--fleet-dir", str(fdir), "--html-out", str(h_out), "--json-out", str(j_out),
                    "--title", "Wave 41 <script>xss()</script>", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_fl.returncode, 0, r_fl.stdout + r_fl.stderr)
            fj = json.loads(j_out.read_text(encoding="utf-8"))
            keys = {s["key"] for s in fj["subsystems"]}
            self.assertTrue({"cam_golden_raw", "effaceable", "wifi"}.issubset(keys), keys)
            ht = h_out.read_text(encoding="utf-8")
            self.assertEqual(ht.count("\r"), 0)
            self.assertNotIn("<script>xss()</script>", ht)
            self.assertIn("&lt;script&gt;xss()&lt;/script&gt;", ht)
            self.assertNotIn("http://", ht.lower())
            self.assertNotIn("https://", ht.lower())

    def test_153_wave41_pure_lf_all_6_cam_eval_files_and_153_test_milestone(self) -> None:
        for fname in (
            "eval_iq.py",
            "verify_cam_live.py",
            "fleet_dashboard.py",
            "wave_pipeline.py",
            "golden_raw_replay.py",
            "test_eval_iq_host.py",
        ):
            raw = (THIS_DIR / fname).read_bytes()
            self.assertEqual(raw.count(b"\r"), 0, f"CR found in {fname}")

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 153)

    def test_154_wave42_com6_forensics_v58w17_all_6_anomalies_and_p0_fail_closed(self) -> None:
        import com6_forensics as c6f

        # 1) Standalone offline fixture suite PASS (7/7 negative guards CAUGHT)
        r_fx = subprocess.run(
            [sys.executable, str(THIS_DIR / "com6_forensics.py"), "--offline-fixture", "all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_fx.returncode, 0, r_fx.stdout + r_fx.stderr)
        fx = json.loads(r_fx.stdout)
        self.assertEqual(fx["schema"], "nx789j.com6.forensics.v1")
        self.assertEqual(fx["verdict"], "PASS")
        self.assertEqual(len(fx["negative_guards"]), 12)
        self.assertEqual(set(fx["negative_guards"].values()), {"CAUGHT"})

        # 2) Full v58-wave17 real-silicon 6-class anomaly excerpt via CLI -> rc=2 FAIL, PII redacted, pure LF, zero CDN
        with tempfile.TemporaryDirectory(prefix="test_w42_c6_") as td:
            tdp = pathlib.Path(td)
            bad_log = tdp / "com6_v58_wave17_excerpt.log"
            bad_log.write_text(
                c6f._make_offline_v58w17_failure_excerpt()
                + 'bt: s3 rx LE adv nm="12345678901234567" rssi=-60\n',
                encoding="utf-8", newline="\n",
            )
            j_out, m_out, h_out = tdp / "c6.json", tdp / "c6.md", tdp / "c6.html"
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "com6_forensics.py"),
                    "--com6-log", str(bad_log),
                    "--json-out", str(j_out), "--md-out", str(m_out), "--html-out", str(h_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)
            rep = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(rep["verdict"], "FAIL")
            self.assertFalse(rep["overall_pass"])
            self.assertEqual(rep["p0_count"], 4)
            self.assertEqual(rep["p1_count"], 4)
            self.assertEqual(rep["p0"]["panic_count"], 1)
            self.assertTrue(rep["p0"]["quiesce_panic_hint"])
            self.assertEqual(len(rep["p0"]["critical_reboots"]), 1)
            self.assertEqual(len(rep["p0"]["useraborts"]), 3)
            self.assertEqual(len(rep["p0"]["hakios_crashes"]), 3)
            self.assertEqual(rep["p0"]["fatal_process_counts"].get("com.apple.backboardd", {}).get("SIGABRT"), 3)
            self.assertEqual(len(rep["p1"]["bluetoothd_nonzero_exits"]), 1)
            self.assertEqual(rep["p1"]["bluetoothd_nonzero_exits"][0]["code"], "0x105")
            opcodes = [x["opcode"] for x in rep["p1"]["acm_aks_unsupported"]]
            self.assertEqual(opcodes, ["0x1a", "0x33", "0x2b", "0x8e", "0x39"])
            self.assertEqual(rep["p1"]["qcom_usb_loss"]["max_contention"], 539)
            self.assertEqual(rep["p1"]["baseband_wms_total"], 2)
            self.assertEqual(rep["p1"]["baseband_wms_errors"][0]["err"], "0x0038")
            bc = rep["boot_confirmations"]
            self.assertTrue(bc["effaceable_started"] and bc["effaceable_crypto_pass"])
            self.assertTrue(bc["gpu_ring_nc_ok"] and bc["gpu_splash_zc_pass"])
            self.assertEqual((bc["psci_ldr_osi"], bc["psci_runtime_osi"]), (1, 1))
            for p in (j_out, m_out, h_out):
                raw = p.read_bytes()
                self.assertEqual(raw.count(b"\r"), 0, f"CR in {p.name}")
                txt = raw.decode("utf-8")
                self.assertNotIn("0000052445730001", txt)
            ht = h_out.read_text(encoding="utf-8")
            self.assertNotIn("<script", ht.lower())
            self.assertNotIn("http://", ht.lower())
            self.assertNotIn("https://", ht.lower())

        # 3) Every individual P0 trigger fails closed in isolation
        clean = c6f._make_offline_healthy_com6_log()
        for label, extra in (
            ("panic", "panic(cpu 1 caller 0xfffffff007001122): test @foo.c:12\n"),
            ("crit_reboot", "com.apple.xpc.launchd|2026-12-08 <Critical>: rebooting due to critical process crashes: SpringBoard\n"),
            ("userabort", "userabort: SpringBoard[42] aborts, shared cache slide 0x1000\n"),
            ("hakios_crash", "hakios: crash mediaserverd[88] signal 11 pc 1111 lr 2222\n"),
            ("sigabrt", "com.apple.xpc.launchd|2026-12-08 (user/501/com.apple.foo [9]) <Notice>: exited due to SIGABRT | sent by foo[9], ran for 100ms\n"),
            ("sigsegv", "com.apple.xpc.launchd|2026-12-08 (user/501/com.apple.foo [9]) <Notice>: exited due to SIGSEGV | sent by kernel[0], ran for 100ms\n"),
            ("sigbus", "com.apple.xpc.launchd|2026-12-08 (user/501/com.apple.foo [9]) <Notice>: exited due to SIGBUS | sent by kernel[0], ran for 100ms\n"),
        ):
            r_iso = c6f.analyze_com6_text(clean + extra)
            self.assertFalse(r_iso["overall_pass"], f"{label} must fail closed")
            self.assertEqual(r_iso["verdict"], "FAIL", label)

        # Camera USED_STOCK_SO=0 bypass fails closed
        r_so0 = c6f.analyze_com6_text(clean.replace("stock_so=1", "stock_so=0").replace("flags=0x68", "flags=0x70"))
        self.assertFalse(r_so0["overall_pass"])
        self.assertFalse(r_so0["stock_so_enforced"])
        self.assertIn("STOCK_SO_BYPASS_VIOLATION", r_so0["safety_breaches"])

    def test_155_wave42_com6_forensics_healthy_boot_pass_zero_fp_and_strict_p1_gate(self) -> None:
        import com6_forensics as c6f

        clean_plus_benign = (
            c6f._make_offline_healthy_com6_log()
            + "com.apple.xpc.launchd|2026-12-08 (user/501/com.redwood.cam3ad [13]) <Notice>: exited due to SIGKILL | sent by launchd.ios[1] during logout, ran for 25000ms\n"
            + "com.apple.xpc.launchd|2026-12-08 (pid/48/com.apple.widget [210]) <Notice>: exited due to SIGTERM | sent by launchd.ios[1] during teardown\n"
            + "com.apple.xpc.launchd|2026-12-08 (system/com.apple.logd [30]) <Notice>: exited due to exit(0), ran for 26799ms\n"
            + "mpss-m1: config ssr_max=3 dms_poll=5s ZERO LUN5 writes\n"
        )
        with tempfile.TemporaryDirectory(prefix="test_w42_clean_") as td:
            tdp = pathlib.Path(td)
            ok_p = tdp / "clean.log"
            ok_p.write_text(clean_plus_benign, encoding="utf-8", newline="\n")
            r_ok = subprocess.run(
                [sys.executable, str(THIS_DIR / "com6_forensics.py"), "--com6-log", str(ok_p), "--json", "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            jo = json.loads(r_ok.stdout)
            self.assertEqual(jo["verdict"], "PASS")
            self.assertEqual((jo["p0_count"], jo["p1_count"]), (0, 0))
            self.assertEqual(jo["p1"]["baseband_ssr_events"], [])

            # P1-only alerts: default -> WARN (rc=0); --strict-p1 -> FAIL (rc=2)
            p1_p = tdp / "p1_only.log"
            p1_p.write_text(
                clean_plus_benign.replace("stock_so_init_rc=0", "stock_so_init_rc=-22").replace("ois_mode=1", "ois_mode=0")
                + "QCOM USB LOSS overflow=1 contention=88 transport=0\n"
                + "HakiosBaseband: ssr triggered after err_fatal\n"
                + "Can't find EffaceableStorage kext!\n",
                encoding="utf-8", newline="\n",
            )
            r_w = subprocess.run(
                [sys.executable, str(THIS_DIR / "com6_forensics.py"), "--com6-log", str(p1_p), "--json", "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_w.returncode, 0, r_w.stdout + r_w.stderr)
            jw = json.loads(r_w.stdout)
            self.assertEqual(jw["verdict"], "WARN")
            self.assertEqual(jw["p0_count"], 0)
            self.assertGreaterEqual(jw["p1_count"], 5)
            self.assertEqual(len(jw["p1"]["baseband_ssr_events"]), 1)
            self.assertEqual(jw["p1"]["qcom_usb_loss"]["max_overflow"], 1)

            r_ws = subprocess.run(
                [sys.executable, str(THIS_DIR / "com6_forensics.py"), "--com6-log", str(p1_p), "--strict-p1", "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ws.returncode, 2)

    def test_156_wave42_fleet_dashboard_com6_forensics_cli_serial_and_silicon_fail_closed(self) -> None:
        import com6_forensics as c6f
        import fleet_dashboard as fd

        # 1) Offline fleet fixtures all & com6-forensics-all PASS
        for fx in ("all", "com6-forensics-all"):
            rf = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--offline-fixture", fx],
                capture_output=True, text=True,
            )
            self.assertEqual(rf.returncode, 0, f"{fx}: {rf.stdout + rf.stderr}")
            fo = json.loads(rf.stdout)
            self.assertEqual(fo["verdict"], "PASS", fo)
            if fx == "all":
                self.assertEqual(fo["checks"]["com6_forensics_p0_and_p1_ingestion"], "PASS")

        with tempfile.TemporaryDirectory(prefix="test_w42_flc6_") as td:
            tdp = pathlib.Path(td)
            ok_log = tdp / "com6_clean.log"
            bad_log = tdp / "com6_v58_wave17.log"
            ok_log.write_text(c6f._make_offline_healthy_com6_log(), encoding="utf-8", newline="\n")
            bad_log.write_text(c6f._make_offline_v58w17_failure_excerpt(), encoding="utf-8", newline="\n")

            # 2) fleet_dashboard --com6-forensics standalone mode: clean rc=0, bad rc=2 + XSS/zero-CDN HTML
            self.assertEqual(
                subprocess.run(
                    [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--com6-forensics", str(ok_log), "--fail-on-regression"],
                    capture_output=True, text=True,
                ).returncode,
                0,
            )
            bh, bj, bm = tdp / "bad.html", tdp / "bad.json", tdp / "bad.md"
            r_bf = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--com6-forensics", str(bad_log),
                    "--title", "COM6 <script>w42()</script>",
                    "--html-out", str(bh), "--json-out", str(bj), "--md-out", str(bm),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bf.returncode, 2)
            self.assertEqual(json.loads(bj.read_text(encoding="utf-8"))["verdict"], "FAIL")
            ht = bh.read_text(encoding="utf-8")
            self.assertEqual(ht.count("\r"), 0)
            self.assertNotIn("<script>w42()</script>", ht)
            self.assertIn("&lt;script&gt;w42()&lt;/script&gt;", ht)
            self.assertNotIn("http://", ht.lower())

            # 3) fleet_dashboard --serial-log automatically runs COM6 forensics & fails closed on panic!
            mrepo = tdp / "mrepo"
            (mrepo / "scripts").mkdir(parents=True)
            fh, fj = tdp / "ser_bad.html", tdp / "ser_bad.json"
            r_ser = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--serial-log", str(bad_log), "--repo-root", str(mrepo),
                    "--html-out", str(fh), "--json-out", str(fj),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ser.returncode, 2, r_ser.stdout + r_ser.stderr)
            fjo = json.loads(fj.read_text(encoding="utf-8"))
            self.assertEqual(fjo["verdict"], "FAIL")
            self.assertFalse(fjo["safety_invariants_ok"])
            self.assertTrue(any("COM6_KERNEL_PANIC" in a["code"] and a["severity"] == "P0_CRITICAL" for a in fjo["action_items"]))
            self.assertIn("COM6 Full-System Boot &amp; Crash Forensics", fh.read_text(encoding="utf-8"))

            # 4) extract_silicon_wave_snapshot fails closed on panicked com6_*.log & records forensic telemetry
            wdir = tdp / "t155-full-platform-v58-wave17"
            wdir.mkdir()
            (wdir / "com6_v58_wave17.log").write_text(c6f._make_offline_v58w17_failure_excerpt(), encoding="utf-8", newline="\n")
            snap = fd.extract_silicon_wave_snapshot(wdir, mrepo, replay_com6=False)
            self.assertFalse(snap["overall_pass"])
            self.assertEqual(snap["verdict"], "FAIL")
            sil = snap["silicon_telemetry"]
            self.assertEqual(sil["com6_panic_count"], 1)
            self.assertEqual(sil["com6_fatal_signal_count"], 3)
            self.assertEqual(sil["com6_bt_nonzero_exits"], 1)
            self.assertEqual(sil["com6_acm_aks_unsupported"], 5)
            self.assertEqual(sil["com6_usb_loss_max_contention"], 539)
            self.assertTrue(sil["com6_effaceable_ok"])
            self.assertTrue(sil["com6_gpu_ring_nc_ok"])
            self.assertTrue(sil["com6_psci_osi_ok"])

    def test_157_wave42_real_silicon_v58w17_and_v58w16b_com6_sample_audit(self) -> None:
        import com6_forensics as c6f

        real_w17 = pathlib.Path(r"L:\hakios-artifacts\nx789j\perf\t155-full-platform-v58-wave17\com6_v58_wave17_20261208-064822.log")
        real_w16b = pathlib.Path(r"L:\hakios-artifacts\nx789j\perf\t155-full-platform-v58-wave16b\com6_v58_wave16b_20261207-193301.log")
        if real_w17.is_file():
            r17 = c6f.analyze_com6_file(real_w17)
            self.assertEqual(r17["verdict"], "FAIL")
            self.assertFalse(r17["overall_pass"])
            self.assertEqual(r17["p0"]["panic_count"], 4)
            self.assertEqual(len(r17["p0"]["critical_reboots"]), 1)
            self.assertEqual(r17["p0"]["fatal_process_counts"].get("com.apple.backboardd", {}).get("SIGABRT"), 3)
            self.assertEqual(len(r17["p1"]["bluetoothd_nonzero_exits"]), 1)
            self.assertEqual(r17["p1"]["bluetoothd_nonzero_exits"][0]["code"], "0x105")
            self.assertEqual(len(r17["p1"]["acm_aks_unsupported"]), 5)
            self.assertEqual(r17["p1"]["qcom_usb_loss"]["max_contention"], 539)
            self.assertEqual(r17["p1"]["baseband_wms_total"], 11)
            self.assertEqual(len(r17["p1"]["baseband_ssr_events"]), 0)
            self.assertTrue(r17["boot_confirmations"]["effaceable_started"])
            self.assertTrue(r17["boot_confirmations"]["effaceable_crypto_pass"])
            self.assertTrue(r17["boot_confirmations"]["gpu_ring_nc_ok"])
            self.assertEqual(r17["boot_confirmations"]["psci_runtime_osi"], 1)
            self.assertNotIn("0000052445730001", json.dumps(r17))
            if real_w16b.is_file():
                r16 = c6f.analyze_com6_file(real_w16b)
                self.assertTrue(r16["overall_pass"])
                self.assertEqual(r16["p0_count"], 0)
        else:
            # Portable headless Linux/xiaoxin fallback using sanitized real excerpt
            r17 = c6f.analyze_com6_text(c6f._make_offline_v58w17_failure_excerpt(), source="v58w17_sanitized.log")
            self.assertEqual(r17["verdict"], "FAIL")
            self.assertEqual(r17["p0_count"], 4)
            self.assertEqual(len(r17["p1"]["acm_aks_unsupported"]), 5)
            r_ok = c6f.analyze_com6_text(c6f._make_offline_healthy_com6_log(), source="v58w17b_clean.log")
            self.assertEqual(r_ok["verdict"], "PASS")

    def test_158_wave42_pure_lf_all_7_cam_eval_files_and_158_test_milestone(self) -> None:
        for fname in (
            "eval_iq.py",
            "verify_cam_live.py",
            "fleet_dashboard.py",
            "wave_pipeline.py",
            "golden_raw_replay.py",
            "com6_forensics.py",
            "test_eval_iq_host.py",
        ):
            raw = (THIS_DIR / fname).read_bytes()
            self.assertEqual(raw.count(b"\r"), 0, f"CR found in {fname}")

        test_methods = [m for m in dir(self) if m.startswith("test_")]
        self.assertGreaterEqual(len(test_methods), 158)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestEvalIQ)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    if not res.wasSuccessful():
        raise SystemExit(1)
    print("TEST_EVAL_IQ_HOST_PASS")
