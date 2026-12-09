#!/usr/bin/env python3
"""Host-side unit tests for Wave 43 COM6 Forensics (`--strict-p1`, `hw.nx789j_cam_ois`) & 4-stage M3+UDC+OIS verifier.

Stdlib-only (zero external deps, zero skips on headless Linux `xiaoxin` and Windows).
Strictly read-only (never touches live COM6/COM7, phone flashing, or LUN 5).
"""

from __future__ import annotations

import json
import math
import pathlib
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

THIS_DIR = pathlib.Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import com6_forensics as c6f  # noqa: E402
import eval_iq as eiq  # noqa: E402
import fleet_dashboard as fd  # noqa: E402
import run_stock_parity_5stage as sp5  # noqa: E402
import verify_cam_live as vcl  # noqa: E402
import verify_cam_m3_udc_live as m3u  # noqa: E402
import wave_compare_live as wcl  # noqa: E402


def _build_minimal_heic_bytes(*, is_p3: bool = True, include_exif: bool = True) -> bytes:
    """Build a minimal valid ISO-BMFF HEIC container with optional TIFF EXIF + colr/nclx (pure Python)."""
    def _box(btype: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", 8 + len(payload)) + btype + payload

    ftyp = _box(b"ftyp", b"heic" + struct.pack(">I", 0) + b"mif1heic")
    prim = 12 if is_p3 else 1  # 12 = Display P3, 1 = sRGB/BT.709
    colr = _box(b"colr", b"nclx" + struct.pack(">HHHB", prim, 13, 6, 0x80))
    if not include_exif:
        return ftyp + colr

    # Minimal little-endian TIFF (II*\x00) with IFD0 + ExifIFD covering all 6 eval_iq EXIF audit groups
    entries_ifd0: list[tuple[int, int, int, bytes]] = []
    entries_exif: list[tuple[int, int, int, bytes]] = []
    # Data area starts after IFD0 (8 + 2 + 5*12 + 4 = 74) and ExifIFD (2 + 7*12 + 4 = 90) => offset 164
    ifd0_off = 8
    exif_ifd_off = 8 + 2 + 5 * 12 + 4
    data_buf = bytearray()
    data_base = exif_ifd_off + 2 + 7 * 12 + 4

    def _pack_val(ftype: int, raw: bytes, count: int) -> bytes:
        if len(raw) <= 4:
            return raw.ljust(4, b"\x00")
        off = data_base + len(data_buf)
        data_buf.extend(raw)
        if len(data_buf) % 2 == 1:
            data_buf.append(0)
        return struct.pack("<I", off)

    make_b = b"Apple\x00"
    model_b = b"iPhone 16 Pro\x00"
    dt_b = b"2026:12:08 08:00:00\x00"
    lens_b = b"iPhone 16 Pro back triple camera 6.765mm f/1.78\x00"

    entries_ifd0.append((0x010F, 2, len(make_b), _pack_val(2, make_b, len(make_b))))
    entries_ifd0.append((0x0110, 2, len(model_b), _pack_val(2, model_b, len(model_b))))
    entries_ifd0.append((0x0112, 3, 1, struct.pack("<HH", 1, 0)))
    entries_ifd0.append((0x0132, 2, len(dt_b), _pack_val(2, dt_b, len(dt_b))))
    entries_ifd0.append((0x8769, 4, 1, struct.pack("<I", exif_ifd_off)))

    entries_exif.append((0x829A, 5, 1, _pack_val(5, struct.pack("<II", 1, 120), 1)))
    entries_exif.append((0x829D, 5, 1, _pack_val(5, struct.pack("<II", 178, 100), 1)))
    entries_exif.append((0x8827, 3, 1, struct.pack("<HH", 100, 0)))
    entries_exif.append((0x9003, 2, len(dt_b), _pack_val(2, dt_b, len(dt_b))))
    entries_exif.append((0x920A, 5, 1, _pack_val(5, struct.pack("<II", 6765, 1000), 1)))
    entries_exif.append((0xA405, 3, 1, struct.pack("<HH", 24, 0)))
    entries_exif.append((0xA434, 2, len(lens_b), _pack_val(2, lens_b, len(lens_b))))

    def _emit_ifd(ents: list[tuple[int, int, int, bytes]]) -> bytes:
        b = bytearray(struct.pack("<H", len(ents)))
        for tag, ft, cnt, val4 in ents:
            b.extend(struct.pack("<HHI", tag, ft, cnt) + val4)
        b.extend(struct.pack("<I", 0))
        return bytes(b)

    tiff = b"II" + struct.pack("<HI", 42, ifd0_off) + _emit_ifd(entries_ifd0) + _emit_ifd(entries_exif) + bytes(data_buf)
    exif_box = _box(b"Exif", struct.pack(">I", 0) + b"Exif\x00\x00" + tiff)
    return ftyp + colr + exif_box


class TestCom6ForensicsAndM3UdcHost(unittest.TestCase):
    def test_01_cam_ois_sysctl_all_integer_and_raw_binary_formats(self) -> None:
        # Positive valid cases: int, bool, ASCII decimal/hex, sysctl kv, COM6 log, real v58-wave17b raw binary bytes
        valid_cases = [
            (0, 0, False),
            (1, 1, True),
            (False, 0, False),
            (True, 1, True),
            ("0", 0, False),
            ("1", 1, True),
            ("0x1", 1, True),
            ("0x0", 0, False),
            ("hw.nx789j_cam_ois: 1", 1, True),
            ("hw.nx789j_cam_ois: 0", 0, False),
            ("hw.nx789j_cam_ois=1", 1, True),
            ("live: sysctl hw.nx789j_cam_ois -> 1", 1, True),
            ("live: sysctl hw.nx789j_cam_ois -> 0", 0, False),
            ("\u0001", 1, True),              # Real v58-wave17b accept JSON cam_ois_after!
            ("\u0000", 0, False),
            ("\x01\n", 1, True),
            ("\x01\x00\x00\x00", 1, True),    # 4-byte LE CTLTYPE_INT string
            ("\x00\x00\x00\x00", 0, False),
            ("hw.nx789j_cam_ois: \x01", 1, True),
            (b"\x01", 1, True),
            (b"\x00", 0, False),
            (b"\x01\n", 1, True),
            (b"\x01\x00\x00\x00", 1, True),
            (b"\x00\x00\x00\x00", 0, False),
            (b"hw.nx789j_cam_ois: 1\n", 1, True),
            ("1\n[exit=0]\n", 1, True),
        ]
        for raw, exp_val, exp_en in valid_cases:
            res = c6f.parse_cam_ois_sysctl(raw)
            self.assertTrue(res["present"], f"raw={raw!r} -> {res}")
            self.assertTrue(res["valid"], f"raw={raw!r} -> {res}")
            self.assertEqual(res["value"], exp_val, f"raw={raw!r} -> {res}")
            self.assertEqual(res["closed_loop_enabled"], exp_en, f"raw={raw!r} -> {res}")
            self.assertIsNone(res["error"], f"raw={raw!r} -> {res}")

        # Real v58-wave17b raw single-byte encoding tag check
        self.assertEqual(c6f.parse_cam_ois_sysctl("\u0001")["encoding"], "raw_binary_le1")
        self.assertEqual(c6f.parse_cam_ois_sysctl(b"\x01\x00\x00\x00")["encoding"], "raw_binary_le4")

        # None -> absent
        none_res = c6f.parse_cam_ois_sysctl(None)
        self.assertFalse(none_res["present"])
        self.assertFalse(none_res["valid"])
        self.assertIsNone(none_res["value"])

        # Negative fail-closed cases: out-of-range, malformed strings, bad binary length
        invalid_cases = [
            2, -1, 99, "2", "-1", "abc", "enabled", "hw.nx789j_cam_ois: on",
            "\x02", b"\x02", b"\x02\x00\x00\x00", b"\x01\x00\x00", "", "   \n", b"",
        ]
        for raw in invalid_cases:
            res = c6f.parse_cam_ois_sysctl(raw)
            self.assertFalse(res["valid"], f"Must reject {raw!r}: {res}")
            self.assertIsNone(res["value"], f"Value must be None for {raw!r}: {res}")

    def test_02_com6_strict_p1_exit2_without_fail_on_regression_and_blockers(self) -> None:
        clean = c6f._make_offline_healthy_com6_log()
        p1_only = (
            clean
            + "com.apple.xpc.launchd|2026-12-08 07:23:10 (user/501/com.apple.bluetoothd [51]) <Notice>: exited with exit reason (namespace: 28 code: 0x105) - (unknown reason), ran for 12000ms\n"
            + "QCOM USB LOSS overflow=0 contention=52 transport=0\n"
            + "MiniAppleKeyStore: SpringBoard[40] selector 0x87 not implemented (scalars 1 in, 0 out)\n"
            + "HakiosBaseband: wms err cid=1 msg=0x0020 err=0x0038 local=0\n"
        )
        with tempfile.TemporaryDirectory(prefix="test_w43_strict_p1_") as td:
            tdp = pathlib.Path(td)
            p_ok = tdp / "clean.log"
            p_p1 = tdp / "p1_only.log"
            p_ok.write_text(clean, encoding="utf-8", newline="\n")
            p_p1.write_text(p1_only, encoding="utf-8", newline="\n")

            # Clean log under --strict-p1 -> rc=0 PASS
            r_ok = subprocess.run(
                [sys.executable, str(THIS_DIR / "com6_forensics.py"), "--com6-log", str(p_ok), "--strict-p1", "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            j_ok = json.loads(r_ok.stdout)
            self.assertEqual(j_ok["verdict"], "PASS")
            self.assertTrue(j_ok["strict_p1"])
            self.assertEqual(j_ok["strict_p1_blockers"], [])

            # P1-only log default -> WARN, rc=0
            r_warn = subprocess.run(
                [sys.executable, str(THIS_DIR / "com6_forensics.py"), "--com6-log", str(p_p1), "--json", "--fail-on-regression"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_warn.returncode, 0, r_warn.stdout + r_warn.stderr)
            j_warn = json.loads(r_warn.stdout)
            self.assertEqual(j_warn["verdict"], "WARN")
            self.assertTrue(j_warn["overall_pass"])
            self.assertEqual(j_warn["p0_count"], 0)
            self.assertEqual(j_warn["p1_count"], 4)
            self.assertEqual(j_warn["strict_p1_blockers"], [])

            # P1-only log with --strict-p1 ALONE (even without --fail-on-regression) -> FAIL, rc=2!
            j_out, m_out, h_out = tdp / "strict.json", tdp / "strict.md", tdp / "strict.html"
            r_str = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "com6_forensics.py"),
                    "--com6-log", str(p_p1), "--strict-p1",
                    "--json-out", str(j_out), "--md-out", str(m_out), "--html-out", str(h_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_str.returncode, 2, r_str.stdout + r_str.stderr)
            js = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(js["verdict"], "FAIL")
            self.assertFalse(js["overall_pass"])
            self.assertTrue(js["strict_p1"])
            self.assertEqual(
                set(js["strict_p1_blockers"]),
                {
                    "P1_BLUETOOTHD_NONZERO_EXIT",
                    "P1_ACM_AKS_UNSUPPORTED",
                    "P1_QCOM_USB_LOSS",
                    "P1_BASEBAND_WMS_OR_SSR",
                },
            )
            md = m_out.read_text(encoding="utf-8")
            ht = h_out.read_text(encoding="utf-8")
            self.assertIn("strict-p1 (zero-P1 gate)", md)
            self.assertIn("Strict-P1 Blockers", md)
            self.assertIn("[STRICT-P1]", ht)
            self.assertEqual(md.count("\r"), 0)
            self.assertEqual(ht.count("\r"), 0)
            self.assertNotIn("http://", ht.lower())
            self.assertNotIn("https://", ht.lower())
            self.assertNotIn("<script", ht.lower())

    def test_03_com6_dw9784_ois_faults_switches_and_udc_dehaze_neg6_guards(self) -> None:
        clean = c6f._make_offline_healthy_com6_log()
        with tempfile.TemporaryDirectory(prefix="test_w43_c6_ois_") as td:
            tdp = pathlib.Path(td)
            ok_log = tdp / "ois_udc_ok.log"
            ok_log.write_text(
                clean
                + "live: sysctl hw.nx789j_cam_ois -> 1\n"
                + "live: DW9784 OIS mode switched -> 1 (OIS_ON, ois_mode=1 rb=0x0001)\n"
                + "cam3ad: UDC_DEHAZE 2304x1728 plane_abi=1 preset=default custom=0 roi=0[0,0,0,0] status=0 stock_so=1 stock_so_init_rc=0 45.2ms svm_live=0KB rss=248000KB\n",
                encoding="utf-8", newline="\n",
            )
            ois_bin = tdp / "cam_ois_raw.bin"
            ois_bin.write_bytes(b"\x01")
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "com6_forensics.py"),
                    "--com6-log", str(ok_log), "--cam-ois-file", str(ois_bin),
                    "--strict-p1", "--json",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            jo = json.loads(r_ok.stdout)
            self.assertEqual(jo["verdict"], "PASS")
            self.assertEqual(jo["boot_confirmations"]["cam_ois_sysctl_value"], 1)
            cam = jo["p1"]["camera"]
            self.assertEqual(cam["cam_ois_sysctl"]["value"], 1)
            self.assertEqual(cam["cam_ois_sysctl"]["encoding"], "raw_binary_le1")
            self.assertEqual(len(cam["ois_switches"]), 1)
            self.assertEqual(cam["udc_dehaze_ok_events"], 1)
            self.assertEqual(cam["udc_dehaze_jetsam_rejects"], [])

            # DW9784 OIS fault / watchdog / pre-center NACK -> P1_CAMERA_OIS_FAULT, strict-p1 FAIL (rc=2)
            for fline in (
                "live: DW9784 OIS fault (wr=1 rb_ok=0 rb=0xffff exp=0x0001 err=1); safely degraded to center-hold (ois_mode=0, VCM AF preserved)\n",
                "live: DW9784 OIS watchdog tripped (rb_ok=0 rb=0xffff err=2); safely degraded to center-hold (ois_mode=0, VCM AF preserved)\n",
                "live: DW9784 OIS pre-center NACK; degraded to ois_mode=0 (VCM AF preserved)\n",
            ):
                rf = c6f.analyze_com6_text(clean + fline, strict_p1=True)
                self.assertEqual(rf["verdict"], "FAIL")
                self.assertIn("P1_CAMERA_OIS_FAULT", rf["strict_p1_blockers"])
                self.assertEqual(len(rf["p1"]["camera"]["ois_faults"]), 1)

            # UDC_DEHAZE Jetsam -6 reject -> P0 fail-closed even without --strict-p1!
            r_j6 = c6f.analyze_com6_text(
                clean
                + "cam3ad: WARN UDC_DEHAZE Jetsam safe ceiling exceeded pre_rss=382000KB > 376832KB (status=-6 stock_so=0 stock_so_init_rc=0)\n",
                strict_p1=False,
            )
            self.assertEqual(r_j6["verdict"], "FAIL")
            self.assertFalse(r_j6["overall_pass"])
            self.assertFalse(r_j6["stock_so_enforced"])
            self.assertIn("UDC_DEHAZE_JETSAM_REJECT", r_j6["safety_breaches"])
            self.assertIn("STOCK_SO_BYPASS_VIOLATION", r_j6["safety_breaches"])

            # UDC_DEHAZE stock_so=0 -> P0 fail-closed!
            r_uso0 = c6f.analyze_com6_text(
                clean
                + "cam3ad: UDC_DEHAZE 2304x1728 plane_abi=1 preset=default custom=0 roi=0[0,0,0,0] status=0 stock_so=0 stock_so_init_rc=-22 45.2ms svm_live=0KB rss=248000KB\n",
                strict_p1=False,
            )
            self.assertEqual(r_uso0["verdict"], "FAIL")
            self.assertFalse(r_uso0["stock_so_enforced"])
            self.assertIn("STOCK_SO_BYPASS_VIOLATION", r_uso0["safety_breaches"])

            # Invalid binary hw.nx789j_cam_ois file (0x05) -> P1_CAMERA_OIS_SYSCTL_INVALID, strict-p1 FAIL rc=2
            bad_bin = tdp / "cam_ois_bad.bin"
            bad_bin.write_bytes(b"\x05")
            r_bi = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "com6_forensics.py"),
                    "--com6-log", str(ok_log), "--cam-ois-file", str(bad_bin),
                    "--strict-p1", "--json",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bi.returncode, 2)
            jbi = json.loads(r_bi.stdout)
            self.assertIn("P1_CAMERA_OIS_SYSCTL_INVALID", jbi["strict_p1_blockers"])

    def test_04_com6_real_silicon_v58w17_and_v58w17b_strict_p1_and_accept_ois_byte(self) -> None:
        real_w17b = pathlib.Path(
            r"L:\hakios-artifacts\nx789j\perf\t155-full-platform-v58-wave17b\com6_v58_wave17b_20261208-072239.log"
        )
        real_w17b_acc = pathlib.Path(
            r"L:\hakios-artifacts\nx789j\perf\t155-full-platform-v58-wave17b\v58_wave17b_accept_20261208-072655.json"
        )
        real_w17 = pathlib.Path(
            r"L:\hakios-artifacts\nx789j\perf\t155-full-platform-v58-wave17\com6_v58_wave17_20261208-064822.log"
        )
        if real_w17b.is_file() and real_w17b_acc.is_file():
            acc = json.loads(real_w17b_acc.read_text(encoding="utf-8"))
            cam_blk = acc["checks"]["camera_stock_so_ois"]
            ois_raw = cam_blk["cam_ois_after"]  # literal "\u0001" from real NX789J!
            ois_p = c6f.parse_cam_ois_sysctl(ois_raw)
            self.assertTrue(ois_p["valid"])
            self.assertEqual(ois_p["value"], 1)
            self.assertEqual(ois_p["encoding"], "raw_binary_le1")

            st_p = m3u.parse_cam_stats_extended(cam_blk["cam_stats_after"])
            self.assertTrue(st_p["present"])
            self.assertEqual(st_p["exp_delay"], 2)
            self.assertEqual(st_p["ois_en"], 1)
            self.assertEqual(st_p["ois_err"], 0)
            self.assertEqual(st_p["ois_fault"], 0)
            self.assertEqual(st_p["ois_mode"], 0)
            self.assertEqual(st_p["ois_rb"], 0xFFFF)

            r_def = c6f.analyze_com6_file(real_w17b, strict_p1=False, cam_ois_sysctl=ois_raw)
            self.assertEqual(r_def["verdict"], "WARN")
            self.assertTrue(r_def["overall_pass"])
            self.assertEqual(r_def["p0_count"], 0)
            self.assertEqual(r_def["p1_count"], 4)
            self.assertEqual(r_def["boot_confirmations"]["cam_ois_sysctl_value"], 1)

            r_str = c6f.analyze_com6_file(real_w17b, strict_p1=True, cam_ois_sysctl=ois_raw)
            self.assertEqual(r_str["verdict"], "FAIL")
            self.assertFalse(r_str["overall_pass"])
            self.assertEqual(len(r_str["strict_p1_blockers"]), 4)

            if real_w17.is_file():
                r17 = c6f.analyze_com6_file(real_w17)
                self.assertEqual(r17["verdict"], "FAIL")
                self.assertEqual(r17["p0_count"], 4)
                self.assertNotIn("0000052445730001", json.dumps(r17))
        else:
            # Portable headless Linux/xiaoxin fallback using sanitized v58-wave17b structure
            ois_p = c6f.parse_cam_ois_sysctl("\u0001")
            self.assertTrue(ois_p["valid"] and ois_p["value"] == 1 and ois_p["encoding"] == "raw_binary_le1")
            w17b_sim = (
                c6f._make_offline_healthy_com6_log()
                + "com.apple.xpc.launchd|2026-12-08 (user/501/com.apple.bluetoothd [51]) <Notice>: exited with exit reason (namespace: 28 code: 0x105) - (unknown reason), ran for 15000ms\n"
                + "QCOM USB LOSS overflow=0 contention=52 transport=0\n"
                + "MiniAppleKeyStore: SpringBoard[40] selector 0x87 not implemented (scalars 1 in, 0 out)\n"
                + "HakiosBaseband: wms err cid=1 msg=0x0020 err=0x0038 local=0\n"
            )
            r_def = c6f.analyze_com6_text(w17b_sim, strict_p1=False, cam_ois_sysctl="\u0001")
            self.assertEqual((r_def["verdict"], r_def["p0_count"], r_def["p1_count"]), ("WARN", 0, 4))
            r_str = c6f.analyze_com6_text(w17b_sim, strict_p1=True, cam_ois_sysctl="\u0001")
            self.assertEqual(r_str["verdict"], "FAIL")
            self.assertEqual(len(r_str["strict_p1_blockers"]), 4)

    def test_05_verify_cam_m3_udc_offline_fixture_all_and_reports(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_w43_m3u_fx_") as td:
            tdp = pathlib.Path(td)
            j_out, m_out, h_out = tdp / "m3u.json", tdp / "m3u.md", tdp / "m3u.html"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_m3_udc_live.py"),
                    "--offline-fixture", "all",
                    "--title", "Wave 43 <script>u()</script>",
                    "--json-out", str(j_out), "--md-out", str(m_out), "--html-out", str(h_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            obj = json.loads(r.stdout)
            self.assertEqual(obj["schema"], m3u.CAM_M3_UDC_SCHEMA)
            self.assertTrue(obj["readonly"])
            self.assertFalse(obj["lun5_touched"])
            self.assertTrue(obj["zero_pii_ok"])
            self.assertEqual(obj["verdict"], "PASS")
            self.assertTrue(obj["overall_pass"])
            self.assertEqual(len(obj["scenarios"]), 4)
            self.assertEqual(len(obj["negative_guards"]), 12)
            self.assertEqual(set(obj["negative_guards"].values()), {"CAUGHT"})

            for fp in (j_out, m_out, h_out):
                raw = fp.read_bytes()
                self.assertEqual(raw.count(b"\r"), 0, f"CR found in {fp.name}")
            ht = h_out.read_text(encoding="utf-8")
            self.assertNotIn("<script>u()</script>", ht)
            self.assertIn("&lt;script&gt;u()&lt;/script&gt;", ht)
            self.assertNotIn("http://", ht.lower())
            self.assertNotIn("https://", ht.lower())

    def test_06_verify_cam_m3_udc_cli_file_and_bundle_modes_pass(self) -> None:
        fx = m3u._make_offline_m3_udc_fixture()
        with tempfile.TemporaryDirectory(prefix="test_w43_m3u_cli_") as td:
            tdp = pathlib.Path(td)
            f_act = tdp / "act.txt"
            f_idl = tdp / "idl.txt"
            f_log = tdp / "cam3ad.log"
            f_ois = tdp / "ois.bin"
            f_cr = tdp / "crashes.txt"
            f_act.write_text(fx["active_cam_stats"], encoding="utf-8", newline="\n")
            f_idl.write_text(fx["idle_cam_stats"], encoding="utf-8", newline="\n")
            f_log.write_text(fx["cam3ad_log"], encoding="utf-8", newline="\n")
            f_ois.write_bytes(b"\x01")
            f_cr.write_text("", encoding="utf-8", newline="\n")

            j_out, m_out, h_out = tdp / "r.json", tdp / "r.md", tdp / "r.html"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_m3_udc_live.py"),
                    "--cam-stats-active", str(f_act),
                    "--cam-stats-idle", str(f_idl),
                    "--cam3ad-log", str(f_log),
                    "--cam-ois-active-file", str(f_ois),
                    "--cam-ois-idle-file", str(f_ois),
                    "--crash-file", str(f_cr),
                    "--json-out", str(j_out), "--md-out", str(m_out), "--html-out", str(h_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            rep = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(rep["verdict"], "PASS")
            self.assertEqual((rep["checks_passed"], rep["checks_failed"]), (12, 0))
            self.assertTrue(rep["stock_so_enforced"])
            self.assertTrue(rep["ois_closed_loop_verified"])
            self.assertTrue(rep["udc_zero_jetsam_neg6"])
            self.assertEqual(rep["peak_rss_kb"], 252800)
            self.assertTrue(all(st["pass"] for st in rep["stages"].values()))

            # Bundle JSON mode with raw "\u0001"
            b_path = tdp / "bundle.json"
            b_path.write_text(json.dumps(dict(fx, cam_ois_active="\u0001")), encoding="utf-8", newline="\n")
            rb = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_m3_udc_live.py"),
                    "--bundle-json", str(b_path), "--json", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)
            self.assertEqual(json.loads(rb.stdout)["verdict"], "PASS")

    def test_07_verify_cam_m3_udc_stage_a_ois_and_exp_delay_fail_closed(self) -> None:
        fx = m3u._make_offline_m3_udc_fixture()
        cases = [
            ("ois_mode_0", dict(fx, active_cam_stats=fx["active_cam_stats"].replace("ois_mode=1", "ois_mode=0"))),
            ("ois_err_1", dict(fx, active_cam_stats=fx["active_cam_stats"].replace("ois_err=0", "ois_err=1"))),
            ("ois_fault_1", dict(fx, active_cam_stats=fx["active_cam_stats"].replace("ois_fault=0", "ois_fault=1"))),
            ("ois_en_0", dict(fx, active_cam_stats=fx["active_cam_stats"].replace("ois_en=1", "ois_en=0"))),
            ("exp_delay_1", dict(fx, active_cam_stats=fx["active_cam_stats"].replace("exp_delay=2", "exp_delay=1"))),
            ("live_err_1", dict(fx, active_cam_stats=fx["active_cam_stats"].replace("live_err=0", "live_err=1"))),
            ("pd_err_1", dict(fx, active_cam_stats=fx["active_cam_stats"].replace("pd_err=0", "pd_err=1"))),
            ("ois_sysctl_raw0", dict(fx, cam_ois_active="\u0000")),
            ("ois_sysctl_bad", dict(fx, cam_ois_active="2")),
        ]
        with tempfile.TemporaryDirectory(prefix="test_w43_st_a_") as td:
            tdp = pathlib.Path(td)
            for lbl, mfx in cases:
                bp = tdp / f"{lbl}.json"
                bp.write_text(json.dumps(mfx), encoding="utf-8", newline="\n")
                r = subprocess.run(
                    [
                        sys.executable, str(THIS_DIR / "verify_cam_m3_udc_live.py"),
                        "--bundle-json", str(bp), "--json", "--fail-on-regression",
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 2, f"{lbl} must fail closed: {r.stdout}")
                obj = json.loads(r.stdout)
                self.assertFalse(obj["stages"]["stage_a_ois_closed_loop"]["pass"], lbl)

    def test_08_verify_cam_m3_udc_stage_b_m3_stock_so_and_jetsam_fail_closed(self) -> None:
        fx = m3u._make_offline_m3_udc_fixture()
        cases = [
            (
                "m3_stock_so_0",
                fx["cam3ad_log"].replace("stock_so=1 ocl=0", "stock_so=0 ocl=1").replace("flags=0x68", "flags=0x70"),
                "STOCK_SO_BYPASS_VIOLATION",
            ),
            (
                "m3_missing_0x08_bit",
                fx["cam3ad_log"].replace("flags=0x68", "flags=0x70"),
                "STOCK_SO_BYPASS_VIOLATION",
            ),
            (
                "m3_non_stock_warn",
                fx["cam3ad_log"] + "cam3ad: WARN M3_MF_STILL non-stock fallback (stock_so=0 stock_so_init_rc=-2 ocl=1 flags=0x70 sid=7 cam_id=0 route=3)\n",
                "STOCK_SO_BYPASS_VIOLATION",
            ),
            (
                "m3_init_rc_bad",
                fx["cam3ad_log"].replace("mfnr_init_rc=0", "mfnr_init_rc=-22"),
                None,
            ),
            (
                "m3_rss_at_368mb",
                fx["cam3ad_log"].replace("rss=218400KB", "rss=376832KB"),
                "M3_JETSAM_OR_SVM_BREACH",
            ),
            (
                "m3_svm_leak",
                fx["cam3ad_log"].replace("svm=0KB", "svm=2048KB"),
                "M3_JETSAM_OR_SVM_BREACH",
            ),
        ]
        for lbl, bad_log, exp_breach in cases:
            rep = m3u.verify_cam_m3_udc_chain(
                fx["active_cam_stats"], fx["idle_cam_stats"], bad_log,
                cam_ois_active=fx["cam_ois_active"], cam_ois_idle=fx["cam_ois_idle"],
            )
            self.assertEqual(rep["verdict"], "FAIL", lbl)
            self.assertFalse(rep["stages"]["stage_b_m3_stock_mfnr"]["pass"], lbl)
            if exp_breach:
                self.assertIn(exp_breach, rep["safety_breaches"], lbl)

    def test_09_verify_cam_m3_udc_stage_c_udc_neg6_order_and_memory_fail_closed(self) -> None:
        fx = m3u._make_offline_m3_udc_fixture()
        l0, l1, l2 = fx["cam3ad_log"].splitlines()
        cases = [
            (
                "udc_jetsam_neg6",
                f"{l0}\n{l1}\ncam3ad: WARN UDC_DEHAZE Jetsam safe ceiling exceeded pre_rss=382000KB > 376832KB (status=-6 stock_so=0 stock_so_init_rc=0)\n",
                "UDC_DEHAZE_JETSAM_REJECT",
            ),
            (
                "udc_unavail_neg3",
                f"{l0}\n{l1}\ncam3ad: WARN UDC_DEHAZE Stock libdehaze_nvx.so unavailable (status=-3 stock_so=0 stock_so_init_rc=-22 unres=1 rss=220000KB)\n",
                "STOCK_SO_BYPASS_VIOLATION",
            ),
            (
                "udc_shm_neg4",
                f"{l0}\n{l1}\ncam3ad: WARN UDC_DEHAZE map_udc_shm(1234) failed (status=-4 stock_so=0 rss=220000KB)\n",
                "STOCK_SO_BYPASS_VIOLATION",
            ),
            (
                "udc_stock_so_0",
                f"{l0}\n{l1}\n" + l2.replace("stock_so=1", "stock_so=0") + "\n",
                "STOCK_SO_BYPASS_VIOLATION",
            ),
            (
                "udc_svm_live_leak",
                f"{l0}\n{l1}\n" + l2.replace("svm_live=0KB", "svm_live=1024KB") + "\n",
                "UDC_JETSAM_OR_SVM_BREACH",
            ),
            (
                "udc_rss_over_368mb",
                f"{l0}\n{l1}\n" + l2.replace("rss=252800KB", "rss=380000KB") + "\n",
                "UDC_JETSAM_OR_SVM_BREACH",
            ),
            (
                "udc_before_m3_wrong_order",
                f"{l0}\n{l2}\n{l1}\n",
                None,
            ),
            (
                "udc_missing_completely",
                f"{l0}\n{l1}\n",
                None,
            ),
        ]
        for lbl, bad_log, exp_breach in cases:
            rep = m3u.verify_cam_m3_udc_chain(
                fx["active_cam_stats"], fx["idle_cam_stats"], bad_log,
                cam_ois_active=fx["cam_ois_active"], cam_ois_idle=fx["cam_ois_idle"],
            )
            self.assertEqual(rep["verdict"], "FAIL", lbl)
            self.assertFalse(rep["stages"]["stage_c_udc_stock_dehaze"]["pass"], lbl)
            if exp_breach:
                self.assertIn(exp_breach, rep["safety_breaches"], lbl)
            if lbl == "udc_jetsam_neg6":
                self.assertFalse(rep["udc_zero_jetsam_neg6"])
                self.assertFalse(rep["stock_so_enforced"])

    def test_10_verify_cam_m3_udc_stage_d_idle_powerdown_and_crash_fail_closed(self) -> None:
        fx = m3u._make_offline_m3_udc_fixture()
        cases = [
            ("idle_ois_still_on", fx["idle_cam_stats"].replace("ois_mode=0", "ois_mode=1"), ""),
            ("idle_live_on_1", fx["idle_cam_stats"].replace("live_on=0", "live_on=1"), ""),
            ("idle_active_1", fx["idle_cam_stats"].replace("active=0", "active=1"), ""),
            ("idle_dma_held_1", fx["idle_cam_stats"].replace("dma_held=0", "dma_held=1"), ""),
            ("idle_camcc_1_0", fx["idle_cam_stats"].replace("camcc=0/0", "camcc=1/0"), ""),
            ("idle_ois_err_1", fx["idle_cam_stats"].replace("ois_err=0", "ois_err=1"), ""),
            ("idle_ois_fault_1", fx["idle_cam_stats"].replace("ois_fault=0", "ois_fault=1"), ""),
            ("idle_cam3ad_crash", fx["idle_cam_stats"], "cam3ad-2026-12-08-074500.ips\n"),
            ("idle_cameracaptured_crash", fx["idle_cam_stats"], "cameracaptured-2026-12-08-074501.ips\n"),
        ]
        for lbl, bad_idle, bad_cr in cases:
            rep = m3u.verify_cam_m3_udc_chain(
                fx["active_cam_stats"], bad_idle, fx["cam3ad_log"],
                cam_ois_active=fx["cam_ois_active"], cam_ois_idle=fx["cam_ois_idle"],
                crashes_text=bad_cr,
            )
            self.assertEqual(rep["verdict"], "FAIL", lbl)
            self.assertFalse(rep["stages"]["stage_d_idle_powerdown"]["pass"], lbl)

    def test_11_verify_cam_m3_udc_com7_readonly_mock_and_write_guard(self) -> None:
        # 1) Write/mutation command MUST be blocked by readonly guard
        for bad_cmd in (
            "sysctl -w hw.nx789j_cam_ois=1",
            "rm -rf /tmp/x",
            "dd if=/dev/zero of=/dev/disk0",
            "echo 1 > /tmp/foo",
            "reboot",
        ):
            with self.assertRaises(RuntimeError, msg=bad_cmd):
                vcl.assert_readonly_command(bad_cmd)

        # 2) Mock hot.py records every COM7 command and verifies strictly read-only execution
        fx = m3u._make_offline_m3_udc_fixture()
        with tempfile.TemporaryDirectory(prefix="test_w43_com7_") as td:
            tdp = pathlib.Path(td)
            cmd_log = tdp / "cmds.jsonl"
            act_f = tdp / "active_stats.txt"
            ois_f = tdp / "active_ois.bin"
            act_f.write_text(fx["active_cam_stats"], encoding="utf-8", newline="\n")
            ois_f.write_bytes(b"\x01")
            mock_hot = tdp / "mock_hot.py"
            mock_hot.write_text(
                "import argparse, json, pathlib, sys\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--port')\n"
                "sub = ap.add_subparsers(dest='sub', required=True)\n"
                "pr = sub.add_parser('run')\n"
                "pr.add_argument('cmd', nargs=argparse.REMAINDER)\n"
                "args = ap.parse_args()\n"
                f"LOGF = pathlib.Path({str(cmd_log)!r})\n"
                f"IDLE_STATS = {fx['idle_cam_stats']!r}\n"
                f"CAM3AD_LOG = {fx['cam3ad_log']!r}\n"
                "c = args.cmd[2]\n"
                "with LOGF.open('a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps(c) + '\\n')\n"
                "if 'hw.nx789j_cam_stats' in c:\n"
                "    sys.stdout.write(IDLE_STATS)\n"
                "elif 'hw.nx789j_cam_ois' in c:\n"
                "    sys.stdout.write('hw.nx789j_cam_ois: 1\\n')\n"
                "elif 'cam3ad.log' in c:\n"
                "    sys.stdout.write(CAM3AD_LOG)\n"
                "elif 'CrashReporter' in c:\n"
                "    sys.stdout.write('')\n"
                "print('[exit=0]')\n",
                encoding="utf-8", newline="\n",
            )
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_m3_udc_live.py"),
                    "--com7", "COM7", "--hot-py", str(mock_hot),
                    "--cam-stats-active", str(act_f),
                    "--cam-ois-active-file", str(ois_f),
                    "--json", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            out = json.loads(r.stdout)
            self.assertEqual(out["verdict"], "PASS")
            self.assertTrue(out["readonly"])
            self.assertFalse(out["lun5_touched"])
            cmds = [json.loads(ln) for ln in cmd_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(cmds), 4)
            for c in cmds:
                vcl.assert_readonly_command(c)

    def test_12_wave43_fleet_interop_and_pure_lf_hygiene(self) -> None:
        # 1) fleet_dashboard.normalize_subsystem_verdict cleanly ingests both Wave 43 schemas
        c6_rep = c6f.analyze_com6_text(c6f._make_offline_healthy_com6_log(), cam_ois_sysctl="\u0001")
        n_c6 = fd.normalize_subsystem_verdict(c6_rep, "com6.json")
        self.assertIsNotNone(n_c6)
        self.assertEqual(n_c6["status"], "PASS")
        self.assertEqual(n_c6["key"], "com6_forensics")
        self.assertTrue(n_c6["readonly"])

        m3u_rep = m3u.run_offline_m3_udc_suite()
        n_m3u = fd.normalize_subsystem_verdict(m3u_rep, "m3_udc.json")
        self.assertIsNotNone(n_m3u)
        self.assertEqual(n_m3u["status"], "PASS")
        self.assertEqual(n_m3u["key"], "cam_m3_udc")
        self.assertTrue(n_m3u["readonly"])

        # 2) Pure LF (zero CR bytes) across all Wave 43/44/45/49 files
        for fname in (
            "com6_forensics.py",
            "verify_cam_live.py",
            "verify_cam_m3_udc_live.py",
            "run_stock_parity_5stage.py",
            "wave_compare_live.py",
            "fleet_dashboard.py",
            "eval_iq.py",
            "test_com6_forensics_host.py",
        ):
            raw = (THIS_DIR / fname).read_bytes()
            self.assertEqual(raw.count(b"\r"), 0, f"CR found in {fname}")

    def test_13_wave_compare_offline_fixture_all_and_schema(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_w44_wc_fx_") as td:
            j_out = pathlib.Path(td) / "wc_fx.json"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_compare_live.py"),
                    "--offline-fixture", "all", "--json-out", str(j_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            obj = json.loads(r.stdout)
            self.assertEqual(obj["schema"], wcl.WAVE_COMPARE_SCHEMA)
            self.assertTrue(obj["readonly"])
            self.assertFalse(obj["lun5_touched"])
            self.assertTrue(obj["zero_pii_ok"])
            self.assertEqual(obj["verdict"], "PASS")
            self.assertTrue(obj["overall_pass"])
            self.assertFalse(obj["has_regression"])
            self.assertEqual(len(obj["negative_guards"]), 11)
            self.assertEqual(set(obj["negative_guards"].values()), {"CAUGHT"})
            self.assertEqual(j_out.read_bytes().count(b"\r"), 0)

    def test_14_wave_compare_cli_files_and_dirs_w17b_vs_w18_convergence_xss_zero_pii(self) -> None:
        b_acc, b_c6, c_acc, c_c6 = wcl._make_offline_w17b_vs_w18_fixtures()
        with tempfile.TemporaryDirectory(prefix="test_w44_wc_cli_") as td:
            tdp = pathlib.Path(td)
            bdir = tdp / "t155-full-platform-v58-wave17b"
            cdir = tdp / "t155-full-platform-v58-wave18"
            bdir.mkdir()
            cdir.mkdir()
            (bdir / "v58_wave17b_accept.json").write_text(json.dumps(b_acc) + "\n", encoding="utf-8", newline="\n")
            (bdir / "com6_v58_wave17b.log").write_text(b_c6, encoding="utf-8", newline="\n")
            (cdir / "v58_wave18_accept.json").write_text(json.dumps(c_acc) + "\n", encoding="utf-8", newline="\n")
            (cdir / "com6_v58_wave18.log").write_text(c_c6, encoding="utf-8", newline="\n")

            j_out, m_out, h_out = tdp / "cmp.json", tdp / "cmp.md", tdp / "cmp.html"
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_compare_live.py"),
                    "--base-dir", str(bdir), "--cand-dir", str(cdir),
                    "--title", "Wave 44 <script>cmp()</script>",
                    "--json-out", str(j_out), "--md-out", str(m_out), "--html-out", str(h_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            dj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(dj["verdict"], "PASS")
            self.assertEqual(dj["trend_outcome"], "IMPROVED")
            self.assertEqual((dj["base_label"], dj["cand_label"]), ("v58-wave17b", "v58-wave18"))
            by_k = {row["key"]: row for row in dj["metrics_table"]}
            self.assertEqual((by_k["wifi_hp_peak_kib"]["base"], by_k["wifi_hp_peak_kib"]["cand"]), (63785, 41372))
            self.assertEqual((by_k["cold_boot_max_temp_c"]["base"], by_k["cold_boot_max_temp_c"]["cand"]), (85.3, 74.1))
            self.assertEqual((by_k["cl5_den"]["base"], by_k["cl5_den"]["cand"]), (1096, 195))
            self.assertEqual((by_k["bluetoothd_exits"]["base"], by_k["bluetoothd_exits"]["cand"]), (2, 0))
            self.assertEqual((by_k["acm_aks_unique"]["base"], by_k["acm_aks_unique"]["cand"]), (6, 0))
            self.assertEqual((by_k["usb_loss_max_contention"]["base"], by_k["usb_loss_max_contention"]["cand"]), (52, 0))
            self.assertLess(by_k["cam3ad_peak_rss_mb"]["cand"], 368.0)
            self.assertTrue(by_k["cam_used_stock_so_enforced"]["cand"])
            self.assertEqual(len(dj["strict_p1_blockers_diff"]["resolved"]), 4)
            self.assertEqual(dj["strict_p1_blockers_diff"]["cand_blockers"], [])

            nd = {row["prefix"]: row for row in dj["noise_source_deltas"]}
            self.assertLess(nd["adsp"]["delta"], 0)
            self.assertLess(nd["apple80211"]["delta"], 0)
            self.assertLess(nd["periph-bt"]["delta"], 0)

            for fp in (j_out, m_out, h_out):
                raw = fp.read_bytes()
                self.assertEqual(raw.count(b"\r"), 0, f"CR in {fp.name}")
                self.assertNotIn(b"0000052445730001", raw)
            ht = h_out.read_text(encoding="utf-8")
            self.assertNotIn("<script>cmp()</script>", ht)
            self.assertIn("&lt;script&gt;cmp()&lt;/script&gt;", ht)
            self.assertNotIn("http://", ht.lower())
            self.assertNotIn("https://", ht.lower())

    def test_15_wave_compare_all_regression_and_breach_gates_exit2(self) -> None:
        _, _, c_acc, c_c6 = wcl._make_offline_w17b_vs_w18_fixtures()
        bad_cases = [
            ("panic", c_acc, c_c6 + "panic(cpu 0 caller 0xfffffff007001122): test @mtx.c:184\n", "COM6_P0_REGRESSION"),
            ("stock_so_0", c_acc, c_c6.replace("stock_so=1 ocl=0", "stock_so=0 ocl=1").replace("flags=0x68", "flags=0x70"), "STOCK_SO_BYPASS_VIOLATION"),
            ("udc_neg6", c_acc, c_c6 + "cam3ad: WARN UDC_DEHAZE Jetsam safe ceiling exceeded pre_rss=382000KB > 376832KB (status=-6 stock_so=0 stock_so_init_rc=0)\n", "UDC_DEHAZE_JETSAM_REJECT"),
            ("cam_rss_400mb", dict(c_acc, checks=dict(c_acc["checks"], camera_stock_so_ois=dict(c_acc["checks"]["camera_stock_so_ois"], cam3ad_peak_rss_mb=400.0))), c_c6, "CAM3AD_JETSAM_OVER_368MB"),
            ("wifi_bad_free", dict(c_acc, sysctls=dict(c_acc["sysctls"], **{"hw.nx789j_wifi_stats": c_acc["sysctls"]["hw.nx789j_wifi_stats"].replace("hp_bad_frees=0", "hp_bad_frees=1")})), c_c6, "WIFI_DMA_HEAP_BAD_FREE"),
            ("bt_p1_reg", c_acc, c_c6 + "com.apple.xpc.launchd|2026-12-08 (user/501/com.apple.bluetoothd [55]) <Notice>: exited with exit reason (namespace: 28 code: 0x105) - (unknown), ran for 9000ms\n", None),
            ("usb_p1_reg", c_acc, c_c6 + "QCOM USB LOSS overflow=0 contention=80 transport=0\n", None),
            ("therm_reg", c_acc, c_c6.replace("hottest 74.1 C", "hottest 89.5 C"), None),
        ]
        with tempfile.TemporaryDirectory(prefix="test_w44_wc_bad_") as td:
            tdp = pathlib.Path(td)
            ba = tdp / "b_acc.json"
            bc = tdp / "b_c6.log"
            ba.write_text(json.dumps(c_acc) + "\n", encoding="utf-8", newline="\n")
            bc.write_text(c_c6, encoding="utf-8", newline="\n")
            for lbl, g_acc, g_c6, exp_sb in bad_cases:
                ca = tdp / f"{lbl}_acc.json"
                cc = tdp / f"{lbl}_c6.log"
                ca.write_text(json.dumps(g_acc) + "\n", encoding="utf-8", newline="\n")
                cc.write_text(g_c6, encoding="utf-8", newline="\n")
                r = subprocess.run(
                    [
                        sys.executable, str(THIS_DIR / "wave_compare_live.py"),
                        "--base-accept", str(ba), "--base-com6", str(bc),
                        "--cand-accept", str(ca), "--cand-com6", str(cc),
                        "--json", "--fail-on-regression",
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 2, f"{lbl} must exit 2: {r.stdout}")
                dj = json.loads(r.stdout)
                self.assertFalse(dj["overall_pass"], lbl)
                self.assertTrue(dj["has_regression"], lbl)
                if exp_sb:
                    self.assertIn(exp_sb, dj["safety_breaches"], lbl)

    def test_16_wave_compare_real_silicon_v58w17b_baseline_extraction(self) -> None:
        real_w17b_dir = pathlib.Path(r"L:\hakios-artifacts\nx789j\perf\t155-full-platform-v58-wave17b")
        _, _, w18_acc, w18_c6 = wcl._make_offline_w17b_vs_w18_fixtures()
        if real_w17b_dir.is_dir() and list(real_w17b_dir.glob("*accept*.json")) and list(real_w17b_dir.glob("com6_*.log")):
            with tempfile.TemporaryDirectory(prefix="test_w44_real_w17b_") as td:
                cdir = pathlib.Path(td) / "t155-full-platform-v58-wave18"
                cdir.mkdir()
                (cdir / "v58_wave18_accept.json").write_text(json.dumps(w18_acc) + "\n", encoding="utf-8", newline="\n")
                (cdir / "com6_v58_wave18.log").write_text(w18_c6, encoding="utf-8", newline="\n")
                r = subprocess.run(
                    [
                        sys.executable, str(THIS_DIR / "wave_compare_live.py"),
                        "--base-dir", str(real_w17b_dir), "--cand-dir", str(cdir),
                        "--json", "--fail-on-regression",
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                dj = json.loads(r.stdout)
                bs = dj["base_summary"]
                self.assertEqual(bs["com6_total_lines"], 9536)
                self.assertEqual(bs["wifi_hp_peak_kib"], 63785)
                self.assertGreaterEqual(bs["wifi_field_count"], 35)
                self.assertGreaterEqual(bs["cpu_field_count"], 48)
                self.assertEqual(bs["cold_boot_max_temp_c"], 85.3)
                self.assertEqual(bs["cold_boot_hottest_sensor"], 104)
                self.assertEqual(bs["cl5_den"], 1096)
                self.assertEqual(bs["bluetoothd_exits"], 2)
                self.assertEqual(bs["acm_aks_unique"], 6)
                self.assertEqual(bs["usb_loss_max_contention"], 52)
                self.assertEqual(bs["cam_ois_value"], 1)
                self.assertEqual(bs["gpu_slumber_bus_kbps"], 2136718)
                self.assertEqual(bs["usb_pd_temp_dc"], -2730)
                self.assertFalse(bs["usb_pd_temp_valid"])
                self.assertEqual(bs["usb_pd_pmic_wr"], 0)
                self.assertEqual(bs["haptic_dropped"], 5)
                self.assertEqual(bs["haptic_broken"], 0)
                self.assertEqual(bs["eff_state"], "unloaded")
                self.assertEqual(bs["eff_crypto"], "ok")
                self.assertEqual(bs["eff_werr"], 0)
                tnr = dj["targeted_noise_reduction"]
                tnr_by_p = {row["prefix"]: row["base_lines"] for row in tnr["rows"]}
                self.assertEqual(tnr_by_p, {"adsp": 319, "dgpu": 109, "MiniIOSurface": 138, "apple80211": 190, "periph-bt": 150})
                self.assertEqual(tnr["total_base_lines"], 906)
                self.assertEqual(dj["verdict"], "PASS")
                self.assertEqual(dj["trend_outcome"], "IMPROVED")
                self.assertNotIn("0000052445730001", r.stdout)
        else:
            # Portable headless Linux/xiaoxin fallback using sanitized v58-wave17b fixture
            b_acc, b_c6, _, _ = wcl._make_offline_w17b_vs_w18_fixtures()
            mb = wcl.extract_wave_metrics(b_acc, b_c6, label="v58-wave17b")
            mc = wcl.extract_wave_metrics(w18_acc, w18_c6, label="v58-wave18")
            dj = wcl.compare_waves(mb, mc)
            self.assertEqual((mb["wifi_hp_peak_kib"], mb["cold_boot_max_temp_c"], mb["cl5_den"]), (63785, 85.3, 1096))
            self.assertEqual((dj["verdict"], dj["trend_outcome"]), ("PASS", "IMPROVED"))

    def test_17_fleet_dashboard_w44_offline_ci_discovery_strict_p1_and_com7_filter(self) -> None:
        repo_root = THIS_DIR.parents[1]

        # 1) discover_offline_ci_jobs discovers verify_cam_m3_udc_live.py, com6_forensics.py & wave_compare_live.py
        ci_jobs = fd.discover_offline_ci_jobs(repo_root)
        ci_tags = [j["tag"] for j in ci_jobs]
        self.assertTrue(any("verify_cam_m3_udc_live.py:all" in t for t in ci_tags), ci_tags)
        self.assertTrue(any("com6_forensics.py:all" in t for t in ci_tags), ci_tags)
        self.assertTrue(any("wave_compare_live.py:all" in t for t in ci_tags), ci_tags)

        # 2) discover_live_com7_jobs skips burst-only verify_cam_m3_udc_live.py by default, includes with --only cam_m3_udc
        live_def = fd.discover_live_com7_jobs(repo_root, "COM7")
        self.assertFalse(any("verify_cam_m3_udc_live.py" in j["tag"] for j in live_def))
        live_opt = fd.discover_live_com7_jobs(repo_root, "COM7", only_filter=["cam_m3_udc"])
        self.assertEqual(len(live_opt), 1)
        self.assertIn("verify_cam_m3_udc_live.py", live_opt[0]["tag"])

        # 3) fleet_dashboard --offline-fixture m3-udc-all & wave-compare-all PASS
        for fx_name in ("m3-udc-all", "wave-compare-all"):
            r_fx = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--offline-fixture", fx_name],
                capture_output=True, text=True,
            )
            self.assertEqual(r_fx.returncode, 0, f"{fx_name}: {r_fx.stdout + r_fx.stderr}")
            self.assertEqual(json.loads(r_fx.stdout)["verdict"], "PASS")

        # 4) --strict-p1 forwarding across --com6-forensics, --serial-log & extract_silicon_wave_snapshot
        p1_only = c6f._make_offline_healthy_com6_log() + "QCOM USB LOSS overflow=0 contention=52 transport=0\n"
        with tempfile.TemporaryDirectory(prefix="test_w44_fl_sp1_") as td:
            tdp = pathlib.Path(td)
            p1_log = tdp / "com6_p1.log"
            p1_log.write_text(p1_only, encoding="utf-8", newline="\n")
            mrepo = tdp / "mrepo"
            (mrepo / "scripts").mkdir(parents=True)

            # Standalone --com6-forensics --strict-p1 exits 2 even without --fail-on-regression
            r_c6s = subprocess.run(
                [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--com6-forensics", str(p1_log), "--strict-p1"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_c6s.returncode, 2)

            # Combined --serial-log --strict-p1 exits 2 and includes strict_p1=True in fleet JSON
            fj_out = tdp / "ser_sp1.json"
            r_sers = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "fleet_dashboard.py"),
                    "--serial-log", str(p1_log), "--repo-root", str(mrepo),
                    "--strict-p1", "--json-out", str(fj_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_sers.returncode, 2)
            fj = json.loads(fj_out.read_text(encoding="utf-8"))
            self.assertFalse(fj["overall_pass"])
            self.assertTrue(fj["com6_forensics"]["strict_p1"])

            # extract_silicon_wave_snapshot(..., strict_p1=True) fails closed on P1
            wdir = tdp / "t155-full-platform-v58-wave17b"
            wdir.mkdir()
            (wdir / "com6_v58_wave17b.log").write_text(p1_only, encoding="utf-8", newline="\n")
            snap_def = fd.extract_silicon_wave_snapshot(wdir, mrepo, replay_com6=False, strict_p1=False)
            snap_str = fd.extract_silicon_wave_snapshot(wdir, mrepo, replay_com6=False, strict_p1=True)
            self.assertTrue(snap_def["overall_pass"])
            self.assertFalse(snap_str["overall_pass"])
            self.assertEqual(snap_str["verdict"], "FAIL")
            self.assertTrue(snap_str["silicon_telemetry"]["com6_strict_p1"])
            self.assertIn("P1_QCOM_USB_LOSS", snap_str["silicon_telemetry"]["com6_strict_p1_blockers"])

    def test_18_wave44_run_all_host_tests_other_zero_and_fleet_diff_interop(self) -> None:
        # 1) normalize_subsystem_diff ingests nx789j.wave.compare.v1 as first-class `wave_compare`
        wc_ok = wcl.run_offline_wave_compare_suite()
        nd = fd.normalize_subsystem_diff(wc_ok, "wave_compare.json")
        self.assertIsNotNone(nd)
        self.assertEqual(nd["domain"], "wave_compare")
        self.assertEqual(nd["verdict"], "PASS")
        self.assertTrue(nd["readonly"])

        # 2) scripts/kernel/run_all_host_tests.py --list preserves `other == 0` when present in repo
        runner = THIS_DIR.parents[1] / "scripts" / "kernel" / "run_all_host_tests.py"
        if runner.is_file():
            r_ls = subprocess.run(
                [sys.executable, str(runner), "--list"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ls.returncode, 0, r_ls.stdout + r_ls.stderr)
            self.assertNotIn("[other/", r_ls.stdout)
            self.assertNotIn("other:", r_ls.stdout)
            self.assertIn("test_com6_forensics_host.py", r_ls.stdout)

    def test_19_wave45_gpu_pd_ncm_haptic_eff_and_targeted_noise_gates(self) -> None:
        b_acc, b_c6, c_acc, c_c6 = wcl._make_offline_w17b_vs_w18_fixtures()
        mb = wcl.extract_wave_metrics(b_acc, b_c6, label="v58-wave17b")
        mc = wcl.extract_wave_metrics(c_acc, c_c6, label="v58-wave19")
        diff = wcl.compare_waves(mb, mc)
        self.assertEqual((diff["verdict"], diff["trend_outcome"], diff["overall_pass"]), ("PASS", "IMPROVED", True))

        by_k = {r["key"]: r for r in diff["metrics_table"]}
        self.assertEqual((by_k["gpu_slumber_bus_kbps"]["base"], by_k["gpu_slumber_bus_kbps"]["cand"], by_k["gpu_slumber_bus_kbps"]["status"]), (2136718, 0, "IMPROVED"))
        self.assertEqual((by_k["usb_pd_temp_dc"]["base"], by_k["usb_pd_temp_dc"]["cand"], by_k["usb_pd_temp_dc"]["status"]), (-2730, 340, "IMPROVED"))
        self.assertEqual((by_k["usb_pd_pmic_wr"]["cand"], by_k["usb_pd_pmic_wr"]["status"]), (0, "UNCHANGED"))
        self.assertEqual((by_k["usb_ncm_zc_total"]["base"], by_k["usb_ncm_zc_total"]["cand"], by_k["usb_ncm_zc_total"]["status"]), (None, 522, "IMPROVED"))
        self.assertEqual((by_k["haptic_dropped"]["base"], by_k["haptic_dropped"]["cand"], by_k["haptic_dropped"]["status"]), (5, 0, "IMPROVED"))
        self.assertEqual((by_k["haptic_broken"]["cand"], by_k["haptic_broken"]["status"]), (0, "UNCHANGED"))
        self.assertEqual((by_k["eff_state"]["base"], by_k["eff_state"]["cand"], by_k["eff_state"]["status"]), ("unloaded", "ok", "IMPROVED"))
        self.assertEqual((by_k["eff_crypto_ok"]["cand"], by_k["eff_crypto_ok"]["status"]), ("ok", "UNCHANGED"))
        self.assertEqual((by_k["eff_werr"]["cand"], by_k["eff_werr"]["status"]), (0, "UNCHANGED"))

        tnr = diff["targeted_noise_reduction"]
        self.assertEqual(tnr["prefixes"], ["adsp", "dgpu", "MiniIOSurface", "apple80211", "periph-bt"])
        self.assertEqual(len(tnr["rows"]), 5)
        self.assertGreater(tnr["total_base_lines"], tnr["total_cand_lines"])
        self.assertGreater(tnr["total_reduction_pct"], 80.0)
        md = wcl.render_wave_compare_markdown(diff)
        ht = wcl.render_wave_compare_html(diff)
        self.assertIn("Targeted 5-Subsystem COM6 Noise Reduction", md)
        self.assertIn("Targeted 5-Subsystem COM6 Noise Reduction", ht)
        self.assertIn("MiniIOSurface", md)
        self.assertIn("MiniIOSurface", ht)

        # Every individual fail-closed breach & regression MUST be caught!
        def _mut_sysctl(key: str, val: str) -> dict:
            return dict(c_acc, sysctls=dict(c_acc["sysctls"], **{key: val}))

        neg_cases = [
            ("gpu_slumber_bw_leak", _mut_sysctl("hw.nx789j_gpu_stats", "slumber=1 idle_bw=1 bus=2 bus_kbps=2136718 slumber_bus_kbps=2136718"), "GPU_SLUMBER_DDR_BW_LEAK"),
            ("gpu_slumber_legacy_fallback_leak", _mut_sysctl("hw.nx789j_gpu_stats", "slumber=1 idle_bw=1 bus=2 bus_kbps=1500000"), "GPU_SLUMBER_DDR_BW_LEAK"),
            ("usb_pd_pmic_wr", _mut_sysctl("hw.nx789j_usb_pd_stats", "online=1 temp_dc=340 pmic_wr=1"), "PMIC_WRITE_VIOLATION"),
            ("usb_pd_temp_sentinel", _mut_sysctl("hw.nx789j_usb_pd_stats", "online=1 temp_dc=-2730 pmic_wr=0"), "USB_PD_TEMP_SENTINEL_INVALID"),
            ("usb_pd_temp_overheat", _mut_sysctl("hw.nx789j_usb_pd_stats", "online=1 temp_dc=1200 pmic_wr=0"), "USB_PD_TEMP_SENTINEL_INVALID"),
            ("usb_ncm_zc_reg", _mut_sysctl("hw.nx789j_usb_ncm_stats", "rx_pkt=410 tx_pkt=128 rx_drop=0 rx_err=0 tx_zc=0 rx_zc=0"), None),
            ("usb_ncm_rx_drop", _mut_sysctl("hw.nx789j_usb_ncm_stats", "rx_pkt=410 tx_pkt=128 rx_drop=3 rx_err=0 tx_zc=124 rx_zc=398"), "USB_NCM_RX_DROP"),
            ("haptic_dropped_reg", _mut_sysctl("hw.nx789j_haptic_stats", "dropped=5 broken=0 off_res=4 periods=55 tail=2"), None),
            ("haptic_broken", _mut_sysctl("hw.nx789j_haptic_stats", "dropped=0 broken=1 off_res=4 periods=55 tail=2"), "HAPTIC_BROKEN_FAULT"),
            ("eff_state_reg", _mut_sysctl("hw.nx789j_effaceable", "state=unloaded crypto=ok lockers=0 werr=0"), None),
            ("eff_crypto_fail", _mut_sysctl("hw.nx789j_effaceable", "state=ok crypto=fail lockers=8 werr=0"), "EFFACEABLE_CRYPTO_FAIL"),
            ("eff_werr", _mut_sysctl("hw.nx789j_effaceable", "state=ok crypto=ok lockers=8 werr=1"), "EFFACEABLE_WERR_BREACH"),
        ]
        for lbl, mut_acc, exp_breach in neg_cases:
            mm = wcl.extract_wave_metrics(mut_acc, c_c6, label=lbl)
            dm = wcl.compare_waves(mc, mm)
            self.assertFalse(dm["overall_pass"], f"{lbl} must fail closed: {dm}")
            self.assertTrue(dm["has_regression"], lbl)
            if exp_breach:
                self.assertIn(exp_breach, dm["safety_breaches"], lbl)

    def test_20_wave45_eval_iq_nan_inf_guard_and_resolution_aligned_hard_metrics(self) -> None:
        # 1) _as_float strictly rejects NaN / +/-Inf so hard parity gates never emit invalid JSON or false PASS
        for bad_v in (float("nan"), float("inf"), float("-inf"), "nan", "inf", "-inf"):
            self.assertIsNone(eiq._as_float(bad_v), f"_as_float({bad_v!r}) must be None")
        self.assertEqual(eiq._as_float(0.95), 0.95)

        hg_nan = eiq.evaluate_hard_parity_gates(
            {
                "ssim": float("nan"),
                "delta_e00_max": float("inf"),
                "white_text_clip_diff_pct": 0.1,
                "stroke_contrast_ratio": 0.98,
                "sharpness_ratio": 1.0,
                "dark_noise_ratio": 1.0,
                "cam3ad_peak_rss_mb": 240.0,
            },
            require_all=True,
        )
        self.assertFalse(hg_nan["overall_pass"])
        self.assertIsNone(hg_nan["values"]["ssim"])
        self.assertIsNone(hg_nan["values"]["delta_e00_max"])
        # Must serialize cleanly as strict RFC-8259 JSON (no NaN/Infinity tokens)
        json.dumps(hg_nan, allow_nan=False)

        # 2) Pure-Python stdlib ISO-BMFF EXIF + Display P3 extraction (zero Pillow dependency)
        with tempfile.TemporaryDirectory(prefix="test_w45_bmff_") as td:
            p_p3 = pathlib.Path(td) / "IMG_P3.HEIC"
            p_p3.write_bytes(_build_minimal_heic_bytes(is_p3=True, include_exif=True))
            ex, ci = eiq._extract_heic_bmff_metadata(p_p3)
            self.assertEqual(ex.get("Make"), "Apple")
            self.assertEqual(ex.get("Model"), "iPhone 16 Pro")
            self.assertEqual(ex.get("FocalLengthIn35mmFilm"), 24)
            self.assertTrue(ci["present"])
            self.assertTrue(ci["is_display_p3"])

            # 3) Aspect-preserving resolution alignment (400x300 vs 394x296 ~ 4096x3072 vs 4032x3024)
            if eiq.np is not None and eiq.Image is not None:
                np = eiq.np
                ref = np.full((300, 400, 3), 24, dtype=np.uint8)
                # Neutral gray midtone block + shadow block + crisp white vertical text strokes on dark bg
                ref[20:120, 20:160] = 140
                ref[20:120, 180:360] = 42
                for sx in range(50, 340, 12):
                    ref[150:250, sx : sx + 4] = 242
                cand_aligned = np.asarray(
                    eiq.Image.fromarray(ref).resize((394, 296), eiq.Image.Resampling.BICUBIC),
                    dtype=np.uint8,
                )
                ssim_v = eiq.compute_ssim(ref, cand_aligned)
                de_v = eiq.measure_neutral_and_shadow_delta_e00(ref, cand_aligned)
                wt_v = eiq.measure_white_text_roi_metrics(ref, cand_aligned)
                self.assertGreaterEqual(ssim_v, 0.92, f"aligned SSIM={ssim_v}")
                self.assertLess(de_v["delta_e00_max"], 2.5, f"aligned dE00={de_v}")
                self.assertLess(wt_v["white_text_clip_diff_pct"], 0.5, f"aligned clip={wt_v}")
                self.assertGreaterEqual(wt_v["stroke_contrast_ratio"], 0.90, f"aligned stroke={wt_v}")

                # Degraded candidate (green color cast + clipped white blob filling stroke valleys) MUST fail
                cand_bad = cand_aligned.copy()
                cand_bad[..., 1] = np.clip(cand_bad[..., 1].astype(np.int16) + 28, 0, 255).astype(np.uint8)
                cand_bad[146:248, 46:336] = 255
                de_bad = eiq.measure_neutral_and_shadow_delta_e00(ref, cand_bad)
                wt_bad = eiq.measure_white_text_roi_metrics(ref, cand_bad)
                self.assertGreaterEqual(de_bad["delta_e00_max"], 2.5)
                self.assertGreaterEqual(wt_bad["white_text_clip_diff_pct"], 0.5)
                self.assertLess(wt_bad["stroke_contrast_ratio"], 0.90)

    def test_21_wave45_heic_dual_mode_spotcheck_paired_and_noref_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_w45_spot_") as td:
            tdp = pathlib.Path(td)
            p_p3 = tdp / "IMG_0001.HEIC"
            p_srgb = tdp / "IMG_0002.HEIC"
            p_p3.write_bytes(_build_minimal_heic_bytes(is_p3=True, include_exif=True))
            p_srgb.write_bytes(_build_minimal_heic_bytes(is_p3=False, include_exif=True))

            s3_ok = tdp / "s3_ok.log"
            s3_bad = tdp / "s3_bad.log"
            s3_ok.write_text(
                "cam3ad: M3_MF_STILL sid=6 cam_id=0 route=3 N=4+2 status=0 stock_so=1 ocl=0 mfnr_init_rc=0 stock_so_init_rc=0 flags=0x68 svm=0KB rss=218400KB\n",
                encoding="utf-8", newline="\n",
            )
            s3_bad.write_text(
                "cam3ad: M3_MF_STILL sid=6 cam_id=0 route=3 N=4+2 status=0 stock_so=0 ocl=1 mfnr_init_rc=0 stock_so_init_rc=-2 flags=0x70 svm=0KB rss=218400KB\n",
                encoding="utf-8", newline="\n",
            )

            # 1) No-reference HEIC with Display P3 + Stage 3 stock_so=1 -> PASS & honestly same_raw_verified=False
            j_out, m_out = tdp / "nr.json", tdp / "nr.md"
            r_nr = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--heic-spotcheck", str(p_p3),
                    "--heic-stage3-log", str(s3_ok),
                    "--expect-lens", "1x",
                    "--json-out", str(j_out), "--md-out", str(m_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_nr.returncode, 0, r_nr.stdout + r_nr.stderr)
            nr_obj = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(nr_obj["schema"], eiq.HEIC_SPOTCHECK_SCHEMA)
            self.assertEqual(nr_obj["mode"], "no-reference")
            self.assertFalse(nr_obj["same_raw_verified"])
            self.assertTrue(nr_obj["overall_pass"])
            self.assertTrue(nr_obj["stage5_exif"]["is_display_p3"])
            self.assertEqual(nr_obj["stage5_exif"]["exif_score_10"], 10.0)
            self.assertEqual(j_out.read_bytes().count(b"\r"), 0)
            self.assertEqual(m_out.read_bytes().count(b"\r"), 0)

            # 2) No-reference sRGB HEIC (non-P3) MUST fail closed under default Display P3 gate
            r_srgb = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--heic-spotcheck", str(p_srgb), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_srgb.returncode, 2)

            # 3) No-reference HEIC with USED_STOCK_SO=0 or RSS >= 368 MiB or --require-pixels MUST fail closed
            for extra_args in (
                ["--heic-stage3-log", str(s3_bad)],
                ["--heic-rss-mb", "390.0"],
                ["--require-pixels"],
            ):
                r_bad = subprocess.run(
                    [
                        sys.executable, str(THIS_DIR / "eval_iq.py"),
                        "--heic-spotcheck", str(p_p3), *extra_args, "--fail-on-regression",
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(r_bad.returncode, 2, f"Expected exit 2 for {extra_args}: {r_bad.stdout}")

            # 4) Paired-reference un-decodable HEIC MUST fail closed (NEVER fake SSIM PASS!)
            j_pfail = tdp / "pfail.json"
            r_pf = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "eval_iq.py"),
                    "--heic-spotcheck", str(p_p3), "--heic-ref", str(p_p3),
                    "--json-out", str(j_pfail), "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_pf.returncode, 2)
            pf_obj = json.loads(j_pfail.read_text(encoding="utf-8"))
            self.assertEqual(pf_obj["mode"], "paired-reference")
            self.assertFalse(pf_obj["overall_pass"])
            self.assertTrue(any("HEIC_PIXEL_DECODER_UNAVAILABLE" in f for f in pf_obj["failures"]), pf_obj["failures"])

            # 5) Paired-reference decoded PNG pair (400x300 vs 394x296) -> PASS on clean, FAIL on degraded
            if eiq.np is not None and eiq.Image is not None:
                np = eiq.np
                ref = np.full((300, 400, 3), 26, dtype=np.uint8)
                ref[18:120, 18:160] = 148
                ref[18:120, 180:360] = 44
                for sx in range(48, 340, 12):
                    ref[150:250, sx : sx + 4] = 240
                ref_png = tdp / "stock_ref.png"
                cand_ok_png = tdp / "ios_ok.png"
                cand_bad_png = tdp / "ios_bad.png"
                eiq.Image.fromarray(ref).save(ref_png)
                cand_ok = eiq.Image.fromarray(ref).resize((394, 296), eiq.Image.Resampling.BICUBIC)
                cand_ok.save(cand_ok_png)
                bad_arr = np.asarray(cand_ok, dtype=np.uint8).copy()
                bad_arr[..., 1] = np.clip(bad_arr[..., 1].astype(np.int16) + 32, 0, 255).astype(np.uint8)
                bad_arr[146:248, 46:336] = 255
                eiq.Image.fromarray(bad_arr).save(cand_bad_png)

                j_pok = tdp / "pok.json"
                r_pok = subprocess.run(
                    [
                        sys.executable, str(THIS_DIR / "eval_iq.py"),
                        "--heic-spotcheck", str(cand_ok_png), "--heic-ref", str(ref_png),
                        "--heic-stage3-log", str(s3_ok), "--allow-non-p3",
                        "--json-out", str(j_pok), "--fail-on-regression",
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(r_pok.returncode, 0, r_pok.stdout + r_pok.stderr)
                pok = json.loads(j_pok.read_text(encoding="utf-8"))
                self.assertEqual(pok["verdict"], "PASS")
                self.assertTrue(pok["same_raw_verified"])
                self.assertTrue(pok["pixel_decoded"])
                self.assertTrue(pok["hard_gates"]["overall_pass"])

                r_pbad = subprocess.run(
                    [
                        sys.executable, str(THIS_DIR / "eval_iq.py"),
                        "--heic-spotcheck", str(cand_bad_png), "--heic-ref", str(ref_png),
                        "--heic-stage3-log", str(s3_ok), "--allow-non-p3",
                        "--fail-on-regression",
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(r_pbad.returncode, 2, r_pbad.stdout + r_pbad.stderr)

                # 6) No-reference decoded PNG: neutral shadow WB (Cb/Cr ~ 128) PASSES, green cast FAILS
                j_nr_px = tdp / "nr_px.json"
                r_nr_ok = subprocess.run(
                    [
                        sys.executable, str(THIS_DIR / "eval_iq.py"),
                        "--heic-spotcheck", str(cand_ok_png), "--allow-non-p3",
                        "--json-out", str(j_nr_px), "--fail-on-regression",
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(r_nr_ok.returncode, 0, r_nr_ok.stdout + r_nr_ok.stderr)
                nr_px = json.loads(j_nr_px.read_text(encoding="utf-8"))
                self.assertTrue(nr_px["pixel_decoded"])
                self.assertFalse(nr_px["same_raw_verified"])
                self.assertTrue(nr_px["overall_pass"])

                r_nr_bad = subprocess.run(
                    [
                        sys.executable, str(THIS_DIR / "eval_iq.py"),
                        "--heic-spotcheck", str(cand_bad_png), "--allow-non-p3",
                        "--fail-on-regression",
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(r_nr_bad.returncode, 2, r_nr_bad.stdout + r_nr_bad.stderr)

    def test_22_wave46_fleet_dashboard_new_verifiers_iris_effaceable_quiesce(self) -> None:
        repo_root = THIS_DIR.parents[1]

        # 1) Offline CI discovery MUST include iris_video_e2e, effaceable, dualboot_quiesce & wave_compare:trend-all
        ci_jobs = fd.discover_offline_ci_jobs(repo_root, include_diffs=True, include_bundles=True, include_trends=True)
        ci_tags = {j["tag"]: j["args"] for j in ci_jobs}
        if (repo_root / "scripts/kernel/verify_iris_video_e2e.py").is_file():
            self.assertIn("scripts/kernel/verify_iris_video_e2e.py:all", ci_tags)
            self.assertIn("--json", ci_tags["scripts/kernel/verify_iris_video_e2e.py:all"])
        if (repo_root / "scripts/kernel/verify_passcode_effaceable_live.py").is_file():
            self.assertIn("scripts/kernel/verify_passcode_effaceable_live.py:all", ci_tags)
            self.assertIn("scripts/kernel/verify_passcode_effaceable_live.py:serial-all", ci_tags)
        if (repo_root / "scripts/kernel/verify_dualboot_quiesce_live.py").is_file():
            self.assertIn("scripts/kernel/verify_dualboot_quiesce_live.py:all", ci_tags)
            self.assertIn("scripts/kernel/verify_dualboot_quiesce_live.py:serial-all", ci_tags)
        self.assertIn("scripts/cam_eval/wave_compare_live.py:trend-all", ci_tags)

        # 2) Live COM7 discovery MUST include verify_iris_video_e2e.py (strictly RO --live --com7 --json, zero --run-selftest)
        live_jobs = {j["tag"]: j["args"] for j in fd.discover_live_com7_jobs(repo_root, "COM7")}
        if (repo_root / "scripts/kernel/verify_iris_video_e2e.py").is_file():
            self.assertIn("scripts/kernel/verify_iris_video_e2e.py:com7", live_jobs)
            iris_args = live_jobs["scripts/kernel/verify_iris_video_e2e.py:com7"]
            self.assertEqual(iris_args, ["--live", "--com7", "--json"])
            with self.assertRaises(RuntimeError):
                fd.assert_live_com7_args_readonly(
                    repo_root / "scripts/kernel/verify_iris_video_e2e.py",
                    ["--live", "--com7", "--run-selftest", "--json"],
                )
        if (repo_root / "scripts/kernel/verify_passcode_effaceable_live.py").is_file():
            self.assertIn("scripts/kernel/verify_passcode_effaceable_live.py:com7", live_jobs)
        if (repo_root / "scripts/kernel/verify_dualboot_quiesce_live.py").is_file():
            self.assertIn("scripts/kernel/verify_dualboot_quiesce_live.py:com7", live_jobs)

        # 3) normalize_subsystem_verdict ingests schema_version nx789j.iris.video_e2e.v1, dualboot_quiesce & effaceable cleanly
        if (repo_root / "scripts/kernel/verify_iris_video_e2e.py").is_file():
            ri = subprocess.run(
                [sys.executable, str(repo_root / "scripts/kernel/verify_iris_video_e2e.py"), "--offline-fixture", "all", "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(ri.returncode, 0, ri.stdout + ri.stderr)
            ni = fd.normalize_subsystem_verdict(json.loads(ri.stdout), "iris_e2e.json")
            self.assertIsNotNone(ni)
            self.assertEqual(ni["key"], "iris_video_e2e")
            self.assertEqual(ni["name"], "Iris VPU v3.5 Hardware Video E2E (HDR10/HLG/VT)")
            self.assertEqual(ni["status"], "PASS")
            self.assertEqual((ni["checks_passed"], ni["checks_failed"]), (9, 0))
            self.assertIn("fixtures=9/9", ni["highlight"])

        # Live Iris DMA leak / RPMh stuck MUST trigger fail-closed safety breaches in normalize_subsystem_verdict
        iris_leak = {
            "schema_version": "nx789j.iris.video_e2e.v1",
            "mode": "live-com7",
            "verdict": "PASS",
            "passed": True,
            "runs": [{
                "name": "live-com7",
                "passed": True,
                "checks_passed": 4,
                "checks_total": 4,
                "diag_after": {"fw": 1, "active": 0, "dma_live": 2, "rpmh_active": 1},
            }],
        }
        ni_bad = fd.normalize_subsystem_verdict(iris_leak, "iris_leak.json")
        self.assertIsNotNone(ni_bad)
        self.assertEqual(ni_bad["status"], "FAIL")
        self.assertIn("IRIS_DMA_BUFFER_LEAK", ni_bad["safety_breaches"])
        self.assertIn("IRIS_RPMH_VOTE_STUCK", ni_bad["safety_breaches"])

        if (repo_root / "scripts/kernel/verify_dualboot_quiesce_live.py").is_file():
            rq = subprocess.run(
                [sys.executable, str(repo_root / "scripts/kernel/verify_dualboot_quiesce_live.py"), "--offline-fixture", "all", "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(rq.returncode, 0, rq.stdout + rq.stderr)
            nq = fd.normalize_subsystem_verdict(json.loads(rq.stdout), "quiesce.json")
            self.assertIsNotNone(nq)
            self.assertEqual(nq["key"], "dualboot_quiesce")
            self.assertEqual(nq["name"], "DualBoot Quiesce & Slot-B Integrity")
            self.assertEqual(nq["criticality"], 0)
            self.assertEqual(nq["status"], "PASS")
            self.assertIn("boot_b_intact=True", nq["highlight"])

        if (repo_root / "scripts/kernel/verify_passcode_effaceable_live.py").is_file():
            re_p = subprocess.run(
                [sys.executable, str(repo_root / "scripts/kernel/verify_passcode_effaceable_live.py"), "--offline-fixture", "all", "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(re_p.returncode, 0, re_p.stdout + re_p.stderr)
            ne = fd.normalize_subsystem_verdict(json.loads(re_p.stdout), "eff.json")
            self.assertIsNotNone(ne)
            self.assertEqual(ne["key"], "effaceable")
            self.assertEqual(ne["status"], "PASS")
            self.assertIn("neg_caught=", ne["highlight"])
            self.assertIn("lun5=False", ne["highlight"])

        # 4) fleet_dashboard --offline-fixture wave-trend-all & normalize_subsystem_trend interop
        rt = subprocess.run(
            [sys.executable, str(THIS_DIR / "fleet_dashboard.py"), "--offline-fixture", "wave-trend-all"],
            capture_output=True, text=True,
        )
        self.assertEqual(rt.returncode, 0, rt.stdout + rt.stderr)
        tr_fx = json.loads(rt.stdout)
        nt = fd.normalize_subsystem_trend(tr_fx, "wave_trend.json")
        self.assertIsNotNone(nt)
        self.assertEqual(nt["verdict"], "PASS")
        self.assertEqual(nt["wave_count"], 4)
        self.assertEqual((nt["neg_guards_caught"], nt["neg_guards_total"]), (6, 6))

    def test_23_wave46_wave_compare_multiwave_trend_cli_svg_and_fail_closed(self) -> None:
        # 1) --offline-fixture trend-all PASS + 6/6 fail-closed negative guards
        with tempfile.TemporaryDirectory(prefix="test_w46_tr_") as td:
            tdp = pathlib.Path(td)
            fx_j = tdp / "trend_fx.json"
            r_fx = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_compare_live.py"),
                    "--offline-fixture", "trend-all", "--json-out", str(fx_j),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_fx.returncode, 0, r_fx.stdout + r_fx.stderr)
            fx_o = json.loads(r_fx.stdout)
            self.assertEqual(fx_o["schema"], wcl.WAVE_TREND_SCHEMA)
            self.assertEqual((fx_o["verdict"], fx_o["overall_pass"], fx_o["wave_count"]), ("PASS", True, 4))
            self.assertEqual(len(fx_o["negative_guards"]), 6)
            self.assertEqual(set(fx_o["negative_guards"].values()), {"CAUGHT"})
            self.assertEqual(fx_j.read_bytes().count(b"\r"), 0)

            # 2) --wave-dirs CLI with 4 chronological wave dirs (plus decoy shutdown & 0B log in wave18)
            raw_waves = wcl._make_offline_4wave_trend_fixtures()
            wdirs: list[pathlib.Path] = []
            for lbl, acc, c6 in raw_waves:
                wd = tdp / f"t155-full-platform-{lbl}"
                wd.mkdir()
                (wd / f"{lbl.replace('-', '_')}_accept.json").write_text(json.dumps(acc) + "\n", encoding="utf-8", newline="\n")
                (wd / f"com6_{lbl.replace('-', '_')}_20261208.log").write_text(c6, encoding="utf-8", newline="\n")
                if lbl == "v58-wave18":
                    # Decoy shutdown log & 0-byte log must NEVER shadow the real boot COM6 log!
                    (wd / "com6_v58_wave17b_shutdown_20261208.log").write_text("panic(cpu 0): decoy\n", encoding="utf-8", newline="\n")
                    (wd / "com6_v58_wave18_empty.log").write_bytes(b"")
                wdirs.append(wd)

            j_out, m_out, h_out = tdp / "tr.json", tdp / "tr.md", tdp / "tr.html"
            r_cli = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_compare_live.py"),
                    "--wave-dirs", *(str(d) for d in wdirs),
                    "--title", "Wave 46 <script>tr()</script>",
                    "--json-out", str(j_out), "--md-out", str(m_out), "--html-out", str(h_out),
                    "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_cli.returncode, 0, r_cli.stdout + r_cli.stderr)
            tr = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(tr["schema"], wcl.WAVE_TREND_SCHEMA)
            self.assertEqual(tr["verdict"], "PASS")
            self.assertEqual(tr["wave_labels"], ["v58-wave17", "v58-wave17b", "v58-wave18", "v58-wave19"])
            self.assertEqual(len(tr["steps"]), 3)
            self.assertGreaterEqual(tr["targeted_noise_trend"]["total_reduction_pct"], 90.0)

            for fp in (j_out, m_out, h_out):
                raw = fp.read_bytes()
                self.assertEqual(raw.count(b"\r"), 0, f"CR found in {fp.name}")
                self.assertNotIn(b"0000052445730001", raw)
            md = m_out.read_text(encoding="utf-8")
            ht = h_out.read_text(encoding="utf-8")
            self.assertIn("Multi-Wave Real-Silicon KPI Overview", md)
            self.assertIn("Targeted 5-Subsystem COM6 Noise Evolution", md)
            self.assertIn("Step-by-Step Transition Audit", md)
            self.assertNotIn("<script", ht.lower())
            self.assertIn("&lt;script&gt;tr()&lt;/script&gt;", ht)
            self.assertNotIn("http://", ht.lower())
            self.assertNotIn("https://", ht.lower())
            self.assertIn("<svg ", ht)
            self.assertIn("<polyline ", ht)
            self.assertIn("<circle ", ht)
            self.assertIn("<rect ", ht)

            # 3) Fail-closed regression in latest wave dir MUST exit 2 under --fail-on-regression
            bad_w19_dir = tdp / "t155-full-platform-v58-wave19bad"
            bad_w19_dir.mkdir()
            _, w19_acc, w19_c6 = raw_waves[-1]
            bad_acc = dict(
                w19_acc,
                sysctls=dict(w19_acc["sysctls"], **{"hw.nx789j_gpu_stats": "slumber=1 idle_bw=1 bus=2 bus_kbps=2136718 slumber_bus_kbps=2136718"}),
            )
            (bad_w19_dir / "v58_wave19bad_accept.json").write_text(json.dumps(bad_acc) + "\n", encoding="utf-8", newline="\n")
            (bad_w19_dir / "com6_v58_wave19bad.log").write_text(w19_c6, encoding="utf-8", newline="\n")
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "wave_compare_live.py"),
                    "--wave-dirs", str(wdirs[0]), str(wdirs[1]), str(wdirs[2]), str(bad_w19_dir),
                    "--json", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)
            tb = json.loads(r_bad.stdout)
            self.assertFalse(tb["overall_pass"])
            self.assertIn("GPU_SLUMBER_DDR_BW_LEAK", tb["safety_breaches"])

    def test_24_wave46_real_silicon_3wave_trend_v58w17_w17b_w18_and_pure_lf(self) -> None:
        perf_root = pathlib.Path(r"L:\hakios-artifacts\nx789j\perf")
        real_dirs = [
            perf_root / "t155-full-platform-v58-wave17",
            perf_root / "t155-full-platform-v58-wave17b",
            perf_root / "t155-full-platform-v58-wave18",
            perf_root / "t155-full-platform-v58-wave19",
            perf_root / "t155-full-platform-v58-wave20",
            perf_root / "t155-full-platform-v58-wave21",
        ]
        if all(d.is_dir() for d in real_dirs):
            with tempfile.TemporaryDirectory(prefix="test_w47_real6_") as td:
                tdp = pathlib.Path(td)
                j_out, m_out, h_out = tdp / "r6.json", tdp / "r6.md", tdp / "r6.html"
                r = subprocess.run(
                    [
                        sys.executable, str(THIS_DIR / "wave_compare_live.py"),
                        "--wave-dirs", *(str(d) for d in real_dirs),
                        "--json-out", str(j_out), "--md-out", str(m_out), "--html-out", str(h_out),
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                tr = json.loads(j_out.read_text(encoding="utf-8"))
                self.assertEqual(tr["wave_count"], 6)
                self.assertEqual(
                    tr["wave_labels"],
                    ["v58-wave17", "v58-wave17b", "v58-wave18", "v58-wave19", "v58-wave20", "v58-wave21"],
                )
                rows = tr["rows"]
                r17b, r18, r19, r20, r21 = rows[1], rows[2], rows[3], rows[4], rows[5]
                self.assertEqual(
                    [r["cold_boot_max_temp_c"] for r in (r17b, r18, r19, r20, r21)],
                    [85.3, 72.6, 80.6, 65.1, 70.3],
                )
                self.assertEqual(
                    [r["wifi_hp_peak_kib"] for r in (r17b, r18, r19, r20, r21)],
                    [63785, 46245, 46721, 46605, 46567],
                )
                self.assertEqual([r["cl5_den"] for r in (r17b, r18, r19, r20, r21)], [1096, 51, 13, 27, 17])
                self.assertEqual([r["gpu_slumber_bus_kbps"] for r in (r17b, r18, r19, r20, r21)], [2136718, 0, 0, 0, 0])
                self.assertEqual([r["usb_pd_temp_dc"] for r in (r17b, r18, r19, r20, r21)], [-2730, 340, 380, 350, 380])
                self.assertEqual([r["eff_state"] for r in (r17b, r18, r19, r20, r21)], ["unloaded", "ok", "ok", "ok", "ok"])
                self.assertEqual([r["targeted_5_noise_lines"] for r in rows], [933, 906, 171, 173, 166, 165])
                self.assertEqual([r["cam3ad_m3_peak_rss_kb"] for r in rows], [None, None, 612568, 612504, 515456, 123472])
                self.assertEqual([r["cam3ad_xnnpack_applied"] for r in rows], [None, None, None, None, 0, 1])
                self.assertEqual(r21["cam3ad_xnnpack_nodes"], "113/113")
                self.assertEqual([r["cam3ad_crash_count"] for r in rows], [0, 0, 0, 0, 0, 1])
                self.assertEqual([r["iris_dec_test_fails"] for r in rows], [None, None, None, 1, 0, 0])
                self.assertEqual([r["ips_crash_count"] for r in rows], [None, None, 0, 0, 0, 0])
                # Step v58-wave19 -> v58-wave20: cl5_den 13 -> 27 MUST NOT false-alarm REGRESSED_CL5_DEN!
                st_19_20 = tr["steps"][3]
                self.assertFalse(any("REGRESSED_CL5_DEN" in b for b in st_19_20["blocking_reasons"]), st_19_20)
                # Step v58-wave20 -> v58-wave21: genuine pre-fix cam3ad [CRASH sig=11] MUST be caught fail-closed!
                st_20_21 = tr["steps"][4]
                self.assertIn("CAM3AD_DAEMON_CRASH", st_20_21["safety_breaches"])
                md_txt = m_out.read_text(encoding="utf-8")
                self.assertIn("`unloaded -> ok`", md_txt)
                self.assertNotIn("`None -> ok`", md_txt)
                for fp in (j_out, m_out, h_out):
                    raw = fp.read_bytes()
                    self.assertEqual(raw.count(b"\r"), 0, f"CR in {fp.name}")
                    self.assertNotIn(b"0000052445730001", raw)
                self.assertIn("<svg ", h_out.read_text(encoding="utf-8"))
        else:
            # Portable headless Linux/xiaoxin fallback (0 skips)
            raw_waves = wcl._make_offline_4wave_trend_fixtures()
            ms = [wcl.extract_wave_metrics(a, c, label=l) for l, a, c in raw_waves]
            tr = wcl.build_wave_trend(ms)
            self.assertEqual((tr["verdict"], tr["wave_count"]), ("PASS", 4))
            self.assertIn("<svg ", wcl.render_wave_trend_html(tr))

    def test_25_wave47_cl5_den_low_baseline_jitter_and_xnn_iris_ips_fleet_gates(self) -> None:
        _, _, c_acc, c_c6 = wcl._make_offline_w17b_vs_w18_fixtures()

        def _with_cl5(val: int) -> dict:
            cpu_s = c_acc["sysctls"]["hw.nx789j_cpu_stats"].replace("cl5_den=195", f"cl5_den={val}")
            return dict(c_acc, sysctls=dict(c_acc["sysctls"], **{"hw.nx789j_cpu_stats": cpu_s}))

        # 1) Exhaustive cl5_den low-baseline jitter boundary matrix (cand <= 30 AND delta <= 15)
        for b_v, c_v, expect_pass in (
            (13, 27, True),    # real v58-wave19 -> v58-wave20 jitter: cand<=30, delta=14<=15 -> tolerated
            (15, 30, True),    # exact boundary cand==30, delta==15 -> tolerated
            (0, 15, True),     # exact boundary base==0, delta==15 -> tolerated
            (10, 26, False),   # cand<=30 BUT delta=16>15 -> REGRESSED_CL5_DEN
            (20, 31, False),   # delta=11<=15 BUT cand=31>30 -> REGRESSED_CL5_DEN
            (0, 16, False),    # base==0, delta=16>15 -> REGRESSED_CL5_DEN
            (195, 1850, False),  # high-baseline real regression -> REGRESSED_CL5_DEN
        ):
            mb = wcl.extract_wave_metrics(_with_cl5(b_v), c_c6, label=f"b{b_v}")
            mc = wcl.extract_wave_metrics(_with_cl5(c_v), c_c6, label=f"c{c_v}")
            dm = wcl.compare_waves(mb, mc)
            cl5_row = {r["key"]: r for r in dm["metrics_table"]}["cl5_den"]
            if expect_pass:
                self.assertTrue(dm["overall_pass"], f"cl5_den {b_v}->{c_v} should tolerate jitter: {dm['blocking_reasons']}")
                self.assertEqual(cl5_row["status"], "UNCHANGED", f"cl5_den {b_v}->{c_v}")
            else:
                self.assertFalse(dm["overall_pass"], f"cl5_den {b_v}->{c_v} MUST regress")
                self.assertEqual(cl5_row["status"], "REGRESSED", f"cl5_den {b_v}->{c_v}")
                self.assertTrue(any("REGRESSED_CL5_DEN" in b for b in dm["blocking_reasons"]), dm["blocking_reasons"])

        # 2) Wave 47 XNNPACK, M3 peak RSS, cam3ad crash, iris_dec_test_fails & string ips_crash_count gates
        mc_clean = wcl.extract_wave_metrics(c_acc, c_c6, label="w22_clean")
        self.assertEqual(mc_clean["cam3ad_m3_peak_rss_kb"], 218400)
        self.assertEqual(mc_clean["cam3ad_xnnpack_applied"], 1)
        self.assertEqual(mc_clean["cam3ad_xnnpack_nodes"], "113/113")
        self.assertEqual(mc_clean["cam3ad_crash_count"], 0)
        self.assertEqual(mc_clean["iris_dec_test_fails"], 0)
        self.assertEqual(mc_clean["ips_crash_count"], 0)

        # 0->1 XNNPACK & 1->0 iris_dec_test_fails MUST register as IMPROVED
        w20_like = dict(
            c_acc,
            checks=dict(
                c_acc["checks"],
                camera_m3_udc_b2b={
                    "logs": (
                        "cam3ad: Stock libmfnr_network.so single-mode=2 OK rc=0 mask=0x4 rss=71232KB->118128KB xnn=0/0\n"
                        "cam3ad: M3_MF_STILL sid=1 cam_id=0 route=2 N=3+0 status=0 stock_so=1 ocl=0 mfnr_init_rc=0 stock_so_init_rc=0 flags=0x6e svm=0KB rss=506215KB\n"
                        "cam3ad: M3_SESSION_RELEASE mfnr_rel=1 svm_purged=0B rss=515456KB->101136KB rel=12.4ms\n"
                    ),
                },
                iris_dec_test={"rc": 0, "out": "FAIL [vt HEVC-1080p-HLG]: err\n=== RESULT: FAILED (fails=1) ===\n"},
            ),
            ips_crash_count="0",
        )
        m20 = wcl.extract_wave_metrics(w20_like, c_c6, label="w20_like")
        self.assertEqual((m20["cam3ad_m3_peak_rss_kb"], m20["cam3ad_post_release_rss_kb"], m20["cam3ad_xnnpack_applied"], m20["iris_dec_test_fails"], m20["ips_crash_count"]), (515456, 101136, 0, 1, 0))
        d_imp = wcl.compare_waves(m20, mc_clean)
        self.assertTrue(d_imp["overall_pass"], d_imp["blocking_reasons"])
        imp_by_k = {r["key"]: r["status"] for r in d_imp["metrics_table"]}
        self.assertEqual(imp_by_k["cam3ad_m3_peak_rss_kb"], "IMPROVED")
        self.assertEqual(imp_by_k["cam3ad_xnnpack_applied"], "IMPROVED")
        self.assertEqual(imp_by_k["iris_dec_test_fails"], "IMPROVED")

        # Crashed base (sig=11 at 123472KB before M3) -> clean M3 cand (348768KB < 368MiB) MUST NOT false-alarm RSS regression,
        # whereas >=368MiB (380000KB) MUST still fail closed!
        w21_crash_base = dict(
            c_acc,
            checks=dict(
                c_acc["checks"],
                camera_m3_udc_b2b={"logs": "cam3ad: Stock libmfnr_network.so single-mode=2 OK rc=0 rss=71344KB->123472KB xnn=1/0\ncam3ad: [CRASH sig=11] pc=0x2ad32d97c\n"},
            ),
        )
        m21_cr = wcl.extract_wave_metrics(w21_crash_base, c_c6, label="w21_crash")
        w22_ok_rss = dict(
            c_acc,
            checks=dict(
                c_acc["checks"],
                camera_m3_udc_b2b={
                    "logs": (
                        "cam3ad: Stock libmfnr_network.so single-mode=2 OK rc=0 rss=71280KB->308800KB xnn=1/0\n"
                        "cam3ad: M3_MF_STILL sid=1 cam_id=0 route=2 N=3+0 status=0 stock_so=1 ocl=0 mfnr_init_rc=0 stock_so_init_rc=0 flags=0x6e svm=0KB rss=348768KB\n"
                    ),
                },
            ),
        )
        m22_ok = wcl.extract_wave_metrics(w22_ok_rss, c_c6, label="w22_under368")
        d_rec = wcl.compare_waves(m21_cr, m22_ok)
        self.assertTrue(d_rec["overall_pass"], f"Crash recovery under 368MiB must pass: {d_rec['blocking_reasons']}")
        w22_over = dict(
            w22_ok_rss,
            checks=dict(
                w22_ok_rss["checks"],
                camera_m3_udc_b2b={"logs": w22_ok_rss["checks"]["camera_m3_udc_b2b"]["logs"].replace("rss=348768KB", "rss=380000KB")},
            ),
        )
        d_over = wcl.compare_waves(m21_cr, wcl.extract_wave_metrics(w22_over, c_c6, label="w22_over368"))
        self.assertFalse(d_over["overall_pass"])
        self.assertIn("CAM3AD_M3_JETSAM_OVER_368MB", d_over["safety_breaches"])

        # Negative fail-closed gates: xnn 1->0, cam3ad [CRASH sig=11], iris fails=1, string ips_crash_count="2"
        neg_w47 = [
            ("xnn_disabled", dict(c_acc, checks=dict(c_acc["checks"], camera_m3_udc_b2b={"logs": "cam3ad: Stock libmfnr_network.so single-mode=2 OK rc=0 rss=71232KB->118128KB xnn=0/0\ncam3ad: M3_MF_STILL sid=1 cam_id=0 route=2 N=3+0 status=0 stock_so=1 ocl=0 mfnr_init_rc=0 stock_so_init_rc=0 flags=0x6e svm=0KB rss=218400KB\n"})), None, "REGRESSED_CAM3AD_XNNPACK_APPLIED"),
            ("cam3ad_sig11", dict(c_acc, checks=dict(c_acc["checks"], camera_m3_udc_b2b={"logs": "cam3ad: Stock libmfnr_network.so single-mode=2 OK rc=0 rss=71344KB->123472KB xnn=1/0\ncam3ad: [CRASH sig=11] pc=0x2ad32d97c\n"})), "CAM3AD_DAEMON_CRASH", "CAM3AD_DAEMON_CRASH"),
            ("iris_fail", dict(c_acc, checks=dict(c_acc["checks"], iris_dec_test={"rc": 1, "out": "=== RESULT: FAILED (fails=1) ===\n"})), "IRIS_DEC_TEST_FAIL", "IRIS_DEC_TEST_FAIL"),
            ("ips_str_2", dict(c_acc, ips_crash_count="2", checks=dict(c_acc["checks"], ips_after_ui=None)), "IPS_CRASH_DETECTED", "IPS_CRASH_DETECTED"),
        ]
        for lbl, mut_acc, exp_sb, exp_blk in neg_w47:
            mm = wcl.extract_wave_metrics(mut_acc, c_c6, label=lbl)
            dm = wcl.compare_waves(mc_clean, mm)
            self.assertFalse(dm["overall_pass"], f"{lbl} must fail closed")
            self.assertTrue(any(exp_blk in b for b in dm["blocking_reasons"]), f"{lbl}: {dm['blocking_reasons']}")
            if exp_sb:
                self.assertIn(exp_sb, dm["safety_breaches"], lbl)

        # 3) fleet_dashboard.extract_silicon_wave_snapshot + Markdown/HTML + non-shutdown COM6 filter
        with tempfile.TemporaryDirectory(prefix="test_w47_fd_sil_") as td:
            tdp = pathlib.Path(td)
            mrepo = tdp / "mrepo"
            (mrepo / "scripts").mkdir(parents=True)
            wdir = tdp / "t155-full-platform-v58-wave22"
            wdir.mkdir()
            acc_w22 = {
                "trial": "t155-full-platform-v58-wave22",
                "git_commit": "bc6864f1234567890",
                "boot_to_com7_s": 54.2,
                "ips_crash_count": "0",
                "checks": {
                    "camera_m3_udc_b2b": {
                        "logs": (
                            "INFO: Created TensorFlow Lite XNNPACK delegate for CPU.\n"
                            "INFO: Replacing 113 out of 113 node(s) with delegate (TfLiteXNNPackDelegate) node, yielding 1 partitions for the whole graph.\n"
                            "cam3ad: Stock libmfnr_network.so single-mode=2 OK rc=0 mask=0x4 rss=71344KB->123472KB xnn=1/0\n"
                            "cam3ad: M3_MF_STILL sid=1 cam_id=0 route=2 N=3+0 status=0 stock_so=1 ocl=0 mfnr_init_rc=0 stock_so_init_rc=0 flags=0x6e svm=0KB rss=218400KB\n"
                            "cam3ad: M3_SESSION_RELEASE mfnr_rel=1 svm_purged=0B rss=220000KB->98000KB rel=11.0ms\n"
                        ),
                    },
                    "iris_dec_test": {"rc": 0, "out": "PASS [vt HEVC-1080p-HLG]\n=== RESULT: ALL_PASS (fails=0) ===\n"},
                },
            }
            (wdir / "v58_wave22_accept.json").write_text(json.dumps(acc_w22) + "\n", encoding="utf-8", newline="\n")
            (wdir / "com6_v58_wave22_20261208.log").write_text(c_c6, encoding="utf-8", newline="\n")
            (wdir / "com6_v58_wave21_shutdown_20261208.log").write_text("panic(cpu 0): decoy shutdown\n", encoding="utf-8", newline="\n")

            snap = fd.extract_silicon_wave_snapshot(wdir, mrepo, replay_com6=False)
            self.assertTrue(snap["overall_pass"], snap)
            sil = snap["silicon_telemetry"]
            self.assertEqual((sil["ips_crash_count"], sil["ips_crashes"]), (0, 0))
            self.assertEqual((sil["cam3ad_m3_peak_rss_kb"], sil["cam3ad_post_release_rss_kb"]), (220000, 98000))
            self.assertEqual((sil["cam3ad_xnnpack_applied"], sil["cam3ad_xnnpack_nodes"], sil["cam3ad_crash_count"]), (1, "113/113", 0))
            self.assertEqual((sil["iris_dec_test_fails"], sil["iris_dec_test_verdict"]), (0, "ALL_PASS"))

            md = fd.render_fleet_markdown(snap)
            ht = fd.render_fleet_html(snap)
            for txt in (md, ht):
                self.assertIn("220000", txt)
                self.assertIn("113/113", txt)
                self.assertIn("ALL_PASS", txt)
                self.assertNotIn("\r", txt)
            self.assertNotIn("http://", ht.lower())
            self.assertNotIn("https://", ht.lower())

    def test_26_wave48_5_runtime_anomaly_gates_batt_tempcap_pre_wakes_accel_striping_noise(self) -> None:
        base_log = "\n".join([
            "QCOM USB NCM init: en=1 rsn=0 eps=32/16",
            "pmap_startup() init/release time: 30101 microsec",
            "ufs: /dev/ufs_var (18432 MB) ready",
            "ddpu: ctl0 drives pipes 0x3 (3-slot ZC ready)",
            "MiniAppleKeyStore: started (crypto_selftest=PASS, kdf=argon2id 16384KiB x2)",
            "nxtouch: ready (rate 240 Hz)",
            "adsp: the audio DSP is being brought up beside the system's start (adsp=1)",
            "daudio: the DSP's audio framework is ready (after 5 tries)",
            "sensors: FastRPC sensorspd active (dom=1, ext4=1)",
            "sensors: Stage 2 auto-enabled (en=0x3, found=1/5)",
            "VKTEST: start (service PandoraAdrenoGpu)",
            "VKTEST: PASS (0 failures)",
            c6f._make_offline_healthy_com6_log().rstrip("\n"),
            "com.apple.xpc.launchd|2026-12-08 17:34:08.953750 (system) <Notice>: entering ondemand mode",
            "com.apple.xpc.launchd|2026-12-08 17:34:09.126409 (user/501/com.apple.SpringBoard [11]) <Notice>: service spawned",
            "iris: firmware ready: vpu35_4v.mbn (2388680 B)",
            "4+G27-v58+G28-v58+G29-v58 + m2v 87a869f7+0001..0014+0096",
            "com.apple.xpc.launchd|2026-12-08 17:34:11.828062 (user/501) <Notice>: frame ready",
            "ddpu: 1 frames flipped (1 zero-copy, 0 not taken within 40 ms)",
            "apple80211: the station says: the link, 1",
            "com.apple.xpc.launchd|2026-12-08 17:34:15.646960 (user/501) <Notice>: bt ready",
            "bt: Stage 2 READY (baud=3200000, shared_rails_touched=0)",
        ]) + "\n"

        # Gate 1: StripingDump_OFE_*.txt disk leak (0 PASS, 288 files / 115208 KB CAUGHT)
        r_sd_ok = c6f.analyze_com6_text(base_log, strict_p1=True, runtime_telemetry={"striping_dump_files": 0, "striping_dump_kb": 0})
        self.assertEqual(r_sd_ok["verdict"], "PASS")
        self.assertEqual(r_sd_ok["runtime_anomaly_gates"]["striping_dump_leak"]["status"], "PASS")
        r_sd_bad = c6f.analyze_com6_text(
            base_log + "StripingDump_OFE_TITAN980_OFE_PIPELINE_BAYER_PROCESS_DS4_frame_1_Input.txt\n",
            strict_p1=True,
            runtime_telemetry={"striping_dump_files": 288, "striping_dump_kb": 115208},
        )
        self.assertFalse(r_sd_bad["overall_pass"])
        self.assertIn("P1_CAMERA_STRIPING_DUMP_LEAK", r_sd_bad["strict_p1_blockers"])
        self.assertEqual(r_sd_bad["runtime_anomaly_gates"]["striping_dump_leak"]["file_count"], 288)

        # Gate 2: batt_dc vs batt_c (>3.0C P1) WITH battmgr_tempcap=35 awareness (#227)
        for lbl, sysc, expect_pass, expect_clamped in (
            ("tempcap_35_at_40c_ok", {"hw.nx789j_cpu_stats": "batt_dc=400 batt_cap=35", "hw.nx789j_fan_stats": "batt_c=35"}, True, True),
            ("tempcap_35_implicit_40c_ok", {"hw.nx789j_cpu_stats": "batt_dc=400", "hw.nx789j_fan_stats": "batt_c=35"}, True, True),
            ("raw_chg_39_vs_390_ok", {"hw.nx789j_cpu_stats": "batt_dc=390", "hw.nx789j_chg_thermal": "batt_c=39.0"}, True, False),
            ("subcap_30_vs_360_fail", {"hw.nx789j_cpu_stats": "batt_dc=360", "hw.nx789j_fan_stats": "batt_c=30"}, False, False),
            ("inverted_35_vs_310_fail", {"hw.nx789j_cpu_stats": "batt_dc=310", "hw.nx789j_fan_stats": "batt_c=35"}, False, False),
            ("runaway_560_vs_35_fail", {"hw.nx789j_cpu_stats": "batt_dc=560", "hw.nx789j_fan_stats": "batt_c=35"}, False, False),
            ("uncapped_raw_chg_35_vs_400_fail", {"hw.nx789j_cpu_stats": "batt_dc=400", "hw.nx789j_chg_thermal": "batt_c=35.0"}, False, False),
        ):
            rb = c6f.analyze_com6_text(base_log, strict_p1=True, runtime_telemetry={"sysctls": sysc})
            g2 = rb["runtime_anomaly_gates"]["batt_temp_discrepancy"]
            self.assertEqual(rb["overall_pass"], expect_pass, f"{lbl}: {g2}")
            self.assertEqual(g2["tempcap_clamped"], expect_clamped, lbl)
            if not expect_pass:
                self.assertIn("P1_BATT_TEMP_DISCREPANCY", rb["strict_p1_blockers"], lbl)

        # Gate 3: GPU pre_wakes (>20% WARN / >25% FAIL)
        for lbl, pw, tot, exp_st, exp_ver_std in (
            ("10pct_pass", 3200, 30333, "PASS", "PASS"),
            ("20pct_exact_pass", 6066, 30333, "PASS", "PASS"),
            ("23_97pct_w23e_warn", 7270, 30333, "WARN", "WARN"),
            ("25pct_exact_warn", 7583, 30333, "WARN", "WARN"),
            ("26pct_fail", 7887, 30333, "FAIL", "FAIL"),
        ):
            rp = c6f.analyze_com6_text(
                base_log,
                strict_p1=False,
                runtime_telemetry={"sysctls": {"hw.nx789j_gpu_stats": f"submits_r0={tot} submits_r1=0 pre_wakes={pw}"}},
            )
            self.assertEqual(rp["runtime_anomaly_gates"]["gpu_pre_wakes"]["status"], exp_st, lbl)
            self.assertEqual(rp["verdict"], exp_ver_std, lbl)
            if exp_st == "FAIL":
                self.assertFalse(rp["overall_pass"], lbl)
                self.assertIn("GPU_PRE_WAKES_RATIO_FAIL", rp["safety_breaches"], lbl)

        # Gate 4: Stationary accel indication rate (>50 Hz @ hz=20)
        for lbl, ac_cnt, win_s, exp_pass in (
            ("20hz_ok", 38400, 1920, True),
            ("50hz_boundary_ok", 96000, 1920, True),
            ("101_74hz_w23e_storm_fail", 195339, 1920, False),
        ):
            ra = c6f.analyze_com6_text(
                base_log,
                strict_p1=True,
                runtime_telemetry={
                    "uptime_s": win_s,
                    "sysctls": {"hw.nx789j_sensor_stats": f"hz=20 suids=[accel:424d(n=1,st=0,c={ac_cnt})] rpc=running(rerr=1(16:0x24:0x14))"},
                },
            )
            self.assertEqual(ra["overall_pass"], exp_pass, lbl)
            g4 = ra["runtime_anomaly_gates"]["sensor_accel_rate"]
            self.assertEqual(g4["rerr"], 1)
            if not exp_pass:
                self.assertIn("P1_SENSOR_ACCEL_RATE_ANOMALY", ra["strict_p1_blockers"])

        # Gate 5: COM6 Top Noise Prefixes & launchd failed lookup custom budget enforcement
        noisy = (
            base_log
            + ("mobileassetd: AppleImage4 [DEBUG] queried property: iuob\n" * 180)
            + ("com.apple.xpc.launchd|2026-12-08 17:34:12.000000 (user/501) <Warning>: failed lookup: name = com.apple.nfcd.hwmanager, error = 3\n" * 220)
        )
        r_nl_def = c6f.analyze_com6_text(noisy, strict_p1=True)
        self.assertTrue(r_nl_def["overall_pass"])
        r_nl_tight = c6f.analyze_com6_text(noisy, strict_p1=True, launchd_failed_lookup_budget=200, top_noise_prefix_budget=150)
        self.assertFalse(r_nl_tight["overall_pass"])
        self.assertIn("P1_COM6_TOP_NOISE_BUDGET", r_nl_tight["strict_p1_blockers"])
        self.assertIn("P1_LAUNCHD_FAILED_LOOKUP_BUDGET", r_nl_tight["strict_p1_blockers"])

        # Fleet Dashboard & wave_compare_live integration + pure LF / zero-CDN / XSS check
        with tempfile.TemporaryDirectory(prefix="test_w48_fd_") as td:
            tdp = pathlib.Path(td)
            mrepo = tdp / "mrepo"
            (mrepo / "scripts").mkdir(parents=True)
            wdir = tdp / "t155-full-platform-v58-wave23e"
            wdir.mkdir()
            acc_23e = {
                "trial": "t155-full-platform-v58-wave23e",
                "git_commit": "d02771a000000",
                "uptime_s": 1920,
                "striping_dump_files": 0,
                "sysctls": {
                    "hw.nx789j_cpu_stats": "batt_dc=400 batt_cap=35 soc_dc=440 cl5_den=0",
                    "hw.nx789j_fan_stats": "batt_c=35",
                    "hw.nx789j_gpu_stats": "ready=1 submits_r0=29000 submits_r1=1333 pre_wakes=3500 slumber_bus_kbps=0",
                    "hw.nx789j_sensor_stats": "hz=20 suids=[accel:424d(n=1,st=0,c=38400)] rpc=running(rerr=0)",
                },
            }
            (wdir / "v58_wave23e_accept.json").write_text(json.dumps(acc_23e) + "\n", encoding="utf-8", newline="\n")
            (wdir / "com6_v58_wave23e_boot_20261208-173113.log").write_text(base_log, encoding="utf-8", newline="\n")
            snap = fd.extract_silicon_wave_snapshot(wdir, mrepo, replay_com6=False, strict_p1=True)
            self.assertTrue(snap["overall_pass"], snap)
            sil = snap["silicon_telemetry"]
            self.assertTrue(sil["redwood_metal_gpu29"])
            self.assertEqual(sil["redwood_metal_label"], "RedwoodMetal_gpu29 (G29-v58)")
            self.assertEqual(sil["cold_boot_waterfall_detected"], 15)
            self.assertTrue(sil["batt_tempcap_clamped"])
            md = fd.render_fleet_markdown(snap)
            ht = fd.render_fleet_html(snap, title="Wave 48 <script>w48()</script>")
            self.assertIn("RedwoodMetal_gpu29 (G29-v58)", md)
            self.assertIn("RedwoodMetal_gpu29 (G29-v58)", ht)
            self.assertIn("15/15", md)
            self.assertNotIn("<script>w48()</script>", ht)
            self.assertIn("&lt;script&gt;w48()&lt;/script&gt;", ht)
            self.assertNotIn("\r", md)
            self.assertNotIn("\r", ht)

            # wave_compare_live catches all 4 hard breaches when injected into candidate
            m_clean = wcl.extract_wave_metrics(acc_23e, base_log, label="clean")
            for b_lbl, mut_acc, exp_sb in (
                ("sd_leak", dict(acc_23e, striping_dump_files=12), "CAMERA_STRIPING_DUMP_LEAK"),
                ("batt_raw", dict(acc_23e, sysctls=dict(acc_23e["sysctls"], **{"hw.nx789j_chg_thermal": "batt_c=35.0"})), "BATT_TEMP_DISCREPANCY_OVER_3C"),
                ("pw_fail", dict(acc_23e, sysctls=dict(acc_23e["sysctls"], **{"hw.nx789j_gpu_stats": "submits_r0=30000 submits_r1=333 pre_wakes=8000"})), "GPU_PRE_WAKES_RATIO_FAIL"),
                ("accel_storm", dict(acc_23e, sysctls=dict(acc_23e["sysctls"], **{"hw.nx789j_sensor_stats": "hz=20 suids=[accel:424d(n=1,st=0,c=195339)]"})), "SENSOR_ACCEL_RATE_ANOMALY"),
            ):
                dm = wcl.compare_waves(m_clean, wcl.extract_wave_metrics(mut_acc, base_log, label=b_lbl))
                self.assertFalse(dm["overall_pass"], f"{b_lbl} must fail closed")
                self.assertIn(exp_sb, dm["safety_breaches"], b_lbl)

    def test_27_wave48_real_silicon_v58w23e_15sub_waterfall_g29_and_8wave_trend(self) -> None:
        perf_root = pathlib.Path(r"L:\hakios-artifacts\nx789j\perf")
        real_8_dirs = [
            perf_root / "t155-full-platform-v58-wave16",
            perf_root / "t155-full-platform-v58-wave17",
            perf_root / "t155-full-platform-v58-wave18",
            perf_root / "t155-full-platform-v58-wave19",
            perf_root / "t155-full-platform-v58-wave20",
            perf_root / "t155-full-platform-v58-wave21",
            perf_root / "t155-full-platform-v58-wave23",
            perf_root / "t155-full-platform-v58-wave23e",
        ]
        w23e_log = perf_root / "t155-full-platform-v58-wave23e" / "com6_v58_wave23e_boot_20261208-173113.log"
        if w23e_log.is_file() and all(d.is_dir() for d in real_8_dirs):
            # 1) Direct com6_forensics audit on real v58-wave23e boot log
            rep = c6f.analyze_com6_file(w23e_log, strict_p1=True)
            self.assertEqual((rep["verdict"], rep["p0_count"], rep["p1_count"]), ("PASS", 0, 0))
            self.assertEqual(rep["lines_scanned"], 6661)
            self.assertTrue(rep["boot_confirmations"]["redwood_metal_gpu29"])
            self.assertEqual(rep["boot_confirmations"]["redwood_metal_label"], "RedwoodMetal_gpu29 (G29-v58)")
            self.assertEqual(rep["boot_confirmations"]["wifi_dma_peak_kib"], 43755)
            wf = rep["cold_boot_waterfall"]
            self.assertEqual((wf["subsystems_detected"], wf["subsystems_total"]), (15, 15))
            self.assertEqual(wf["mpss_ready_ms"], 582)
            g5 = rep["runtime_anomaly_gates"]["com6_noise_and_launchd_budget"]
            self.assertEqual(g5["launchd_failed_lookup_total"], 288)
            self.assertEqual(g5["mobileassetd_lines"], 338)
            self.assertEqual(g5["redwood26_lines"], 179)

            # 2) Full 8-wave real-silicon trend (v58-wave16..wave23e) MUST exit 0 under --fail-on-regression
            with tempfile.TemporaryDirectory(prefix="test_w48_real8_") as td:
                tdp = pathlib.Path(td)
                j_out, m_out, h_out = tdp / "r8.json", tdp / "r8.md", tdp / "r8.html"
                r = subprocess.run(
                    [
                        sys.executable, str(THIS_DIR / "wave_compare_live.py"),
                        "--wave-dirs", *(str(d) for d in real_8_dirs),
                        "--json-out", str(j_out), "--md-out", str(m_out), "--html-out", str(h_out),
                        "--fail-on-regression",
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                tr = json.loads(j_out.read_text(encoding="utf-8"))
                self.assertEqual((tr["verdict"], tr["trend_outcome"], tr["wave_count"]), ("PASS", "IMPROVED", 8))
                rows = tr["rows"]
                self.assertTrue(all(row["cold_boot_waterfall_detected"] == 15 for row in rows))
                self.assertEqual(rows[0]["redwood_metal_label"], "RedwoodMetal_gpu26 (G26-v58)")
                self.assertEqual(rows[-2]["redwood_metal_label"], "RedwoodMetal_gpu27 (G27-v58)")
                self.assertEqual(rows[-1]["redwood_metal_label"], "RedwoodMetal_gpu29 (G29-v58)")
                self.assertTrue(rows[-1]["redwood_metal_gpu29"])
                self.assertEqual((rows[0]["com6_total_lines"], rows[-1]["com6_total_lines"]), (10534, 6661))
                self.assertEqual((rows[0]["targeted_5_noise_lines"], rows[-1]["targeted_5_noise_lines"]), (923, 154))
                self.assertLess(rows[-1]["wifi_link_rel_ms"], rows[0]["wifi_link_rel_ms"])
                self.assertLess(rows[-1]["bt_ready_rel_ms"], rows[0]["bt_ready_rel_ms"])
                for fp in (j_out, m_out, h_out):
                    raw = fp.read_bytes()
                    self.assertEqual(raw.count(b"\r"), 0, f"CR in {fp.name}")
                    self.assertNotIn(b"0000052445730001", raw)
                self.assertIn("<svg ", h_out.read_text(encoding="utf-8"))

            # 3) fleet_dashboard silicon snapshot on real v58-wave23e
            snap23e = fd.extract_silicon_wave_snapshot(real_8_dirs[-1], THIS_DIR.parents[1], replay_com6=False, strict_p1=True)
            self.assertTrue(snap23e["overall_pass"])
            self.assertTrue(snap23e["silicon_telemetry"]["redwood_metal_gpu29"])
            self.assertEqual(snap23e["silicon_telemetry"]["cold_boot_waterfall_detected"], 15)
        else:
            # Portable headless Linux/xiaoxin fallback: 8-wave synthetic evolution (v58-wave16..wave23e, 0 skips)
            raw4 = wcl._make_offline_4wave_trend_fixtures()
            w19_acc, w19_c6 = raw4[-1][1], raw4[-1][2]
            synth_labels = ("v58-wave16", "v58-wave17", "v58-wave18", "v58-wave19", "v58-wave20", "v58-wave21", "v58-wave23", "v58-wave23e")
            ms = []
            for idx_w, lbl in enumerate(synth_labels):
                gtag = "G26-v58" if idx_w < 6 else ("G27-v58" if idx_w == 6 else "G29-v58")
                c6 = w19_c6 + f"4+{gtag} + m2v 87a869f7+0001..0014+0096\n"
                ms.append(wcl.extract_wave_metrics(w19_acc, c6, label=lbl, source=f"{lbl}.log"))
            tr = wcl.build_wave_trend(ms)
            self.assertEqual((tr["verdict"], tr["wave_count"]), ("PASS", 8))
            self.assertEqual(tr["rows"][-1]["redwood_metal_label"], "RedwoodMetal_gpu29 (G29-v58)")
            self.assertTrue(tr["rows"][-1]["redwood_metal_gpu29"])
            self.assertIn("<svg ", wcl.render_wave_trend_html(tr))

    def test_28_wave49_com6_sysctls_file_live_zero_na_6_new_gates_and_verify_cam_vcm_sync(self) -> None:
        # 1) CLI --offline-fixture wave49-all -> PASS with 8/8 fail-closed negative guards CAUGHT
        r_fx = subprocess.run(
            [sys.executable, str(THIS_DIR / "com6_forensics.py"), "--offline-fixture", "wave49-all"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_fx.returncode, 0, r_fx.stdout + r_fx.stderr)
        fx = json.loads(r_fx.stdout)
        self.assertEqual(fx["verdict"], "PASS")
        self.assertTrue(fx["overall_pass"])
        self.assertEqual(len(fx["negative_guards"]), 8)
        self.assertEqual(set(fx["negative_guards"].values()), {"CAUGHT"})

        # 2) CLI --sysctls-file (raw sysctl text + optional --accept-json merge) -> 10/10 evaluated, ZERO N/A!
        clean_log = (
            c6f._make_offline_healthy_com6_log()
            + "4+G28-v58+G29-v58+G30-v58 + m2v 87a869f7+0001..0014+0096\n"
        )
        sysc_txt = c6f._make_offline_wave49_sysctls_text(active_cam=True)
        with tempfile.TemporaryDirectory(prefix="test_w49_sysc_") as td:
            tdp = pathlib.Path(td)
            p_log = tdp / "boot_w24.log"
            p_sc = tdp / "sysctls_w24.txt"
            j_out, m_out, h_out = tdp / "w49.json", tdp / "w49.md", tdp / "w49.html"
            p_log.write_text(clean_log, encoding="utf-8", newline="\n")
            p_sc.write_text(sysc_txt, encoding="utf-8", newline="\n")

            r_cli = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "com6_forensics.py"),
                    "--com6-log", str(p_log), "--sysctls-file", str(p_sc),
                    "--strict-p1", "--json-out", str(j_out), "--md-out", str(m_out), "--html-out", str(h_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_cli.returncode, 0, r_cli.stdout + r_cli.stderr)
            rep = json.loads(j_out.read_text(encoding="utf-8"))
            self.assertEqual(rep["verdict"], "PASS")
            self.assertTrue(rep["runtime_gate_summary"]["zero_na"])
            self.assertEqual(rep["runtime_gate_summary"]["na"], 0)
            self.assertEqual(rep["runtime_gate_summary"]["evaluated"], 10)
            self.assertTrue(rep["boot_confirmations"]["redwood_metal_gpu30"])
            self.assertEqual(rep["boot_confirmations"]["redwood_metal_label"], "RedwoodMetal_gpu30 (G30-v58)")
            self.assertEqual(rep["boot_confirmations"]["cam_ois_sysctl_value"], 1)
            md = m_out.read_text(encoding="utf-8")
            ht = h_out.read_text(encoding="utf-8")
            self.assertIn("N/A=`0`", md)
            self.assertIn("Iris VPU v3.5", md)
            self.assertIn("MiniMAC Policy", ht)
            self.assertEqual(md.count("\r"), 0)
            self.assertEqual(ht.count("\r"), 0)
            self.assertNotIn("<script", ht.lower())
            self.assertNotIn("http://", ht.lower())
            self.assertNotIn("https://", ht.lower())

            # Negative CLI: Iris faults=1 in --sysctls-file -> exit 2 even WITHOUT --strict-p1 (P0 fail-closed)
            p_sc_ir = tdp / "sysctls_iris_fault.txt"
            p_sc_ir.write_text(sysc_txt.replace("faults=0", "faults=1"), encoding="utf-8", newline="\n")
            r_ir = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "com6_forensics.py"),
                    "--com6-log", str(p_log), "--sysctls-file", str(p_sc_ir),
                    "--json", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ir.returncode, 2, r_ir.stdout + r_ir.stderr)
            jir = json.loads(r_ir.stdout)
            self.assertIn("IRIS_VPU_HW_FAULT", jir["safety_breaches"])

            # Negative CLI: USB tx_err=4 & MiniMAC img4_cons_deny=0 under flood -> exit 2 under --strict-p1
            p_sc_bad = tdp / "sysctls_bad.txt"
            p_sc_bad.write_text(
                sysc_txt.replace("tx_err=0", "tx_err=4").replace("img4_cons_deny=335", "img4_cons_deny=0").replace("vcm_sync=1", "vcm_sync=0"),
                encoding="utf-8", newline="\n",
            )
            p_log_fl = tdp / "flood.log"
            p_log_fl.write_text(
                clean_log
                + ("mobileassetd: AppleImage4 [DEBUG] queried property: iuob\n" * 60)
                + "gpu2-metal[backboardd 25]: problem: native-metal: newLibraryWithSource: program_source:1:1: fatal error: shader fault\n",
                encoding="utf-8", newline="\n",
            )
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "com6_forensics.py"),
                    "--com6-log", str(p_log_fl), "--sysctls-file", str(p_sc_bad),
                    "--strict-p1", "--json",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)
            jbad = json.loads(r_bad.stdout)
            for code in (
                "P1_CAMERA_OIS_VCM_SYNC",
                "P1_MINIMAC_IMG4_CONS_DENY_INACTIVE",
                "P1_USB_CDC_TX_ERR",
                "P1_GPU2_METAL_FATAL_ERROR",
            ):
                self.assertIn(code, jbad["strict_p1_blockers"], f"missing {code}")

        # 3) verify_cam_live & verify_cam_m3_udc_live Wave 19 ois_probe / ois_st / vcm_sync parsing & fail-closed checks
        act_st = (
            "dev=nx789j mode=0 state=running live=1 live_on=1 live_sensor=0 live_frames=512 "
            "s0=512 s1=0 s2=0 s3=0 vcm_ok=1 vcm_pos=510 ois_mode=1 pd_en=1 pd_frames=500 pd_err=0 "
            "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=4 active=1 camcc=1/1 q=0 "
            "exp_delay=2 exp_w=64 exp_p=62 ois_en=1 ois_err=0 ois_fault=0 ois_probe=1 ois_st=active vcm_sync=1\n"
        )
        idl_unprobed = (
            "dev=nx789j mode=0 state=idle live=1 live_on=0 live_sensor=0 live_frames=0 "
            "s0=0 s1=0 s2=0 s3=0 vcm_ok=0 vcm_pos=0 ois_mode=0 pd_en=0 pd_frames=0 pd_err=0 "
            "live_err=0 live_rearm=0 live_ovf=0 live_wdog=0 dma_held=0 active=0 camcc=0/0 q=0 "
            "exp_delay=2 exp_w=0 exp_p=0 ois_en=1 ois_err=0 ois_fault=0 ois_probe=0 ois_st=unprobed vcm_sync=0\n"
        )
        ping_ok = "CAM3AD_PING_OK status=0 libs=1 awb=1 aec=1 pdlib=1 sessions=1 f3a=100 fpd=100\n"
        ping_idle = "CAM3AD_PING_OK status=0 libs=1 awb=0 aec=0 pdlib=0 sessions=0 f3a=0 fpd=0\n"
        ps_ok = "root 13 0.0 0.5 0 0 ?? Ss 00:00 0:00 /redwood/bin/cam3ad\nmobile 40 0.0 0.5 0 0 ?? Ss 00:00 0:00 /usr/libexec/cameracaptured\n"
        self.assertEqual(vcl.verify_camera_live(ping_ok, act_st, ps_ok)["verdict"], "PASS")
        self.assertEqual(vcl.verify_camera_live(ping_idle, idl_unprobed, ps_ok, expect_profile="boot-idle")["verdict"], "PASS")
        self.assertEqual(vcl.verify_camera_live(ping_ok, act_st.replace("vcm_sync=1", "vcm_sync=0"), ps_ok)["verdict"], "FAIL")
        self.assertEqual(vcl.verify_camera_live(ping_ok, act_st.replace("ois_st=active", "ois_st=fault"), ps_ok)["verdict"], "FAIL")

        m3fx = m3u._make_offline_m3_udc_fixture()
        self.assertEqual(m3u.parse_cam_stats_extended(m3fx["active_cam_stats"])["vcm_sync"], 1)
        self.assertEqual(m3u.parse_cam_stats_extended(m3fx["active_cam_stats"])["ois_st"], "active")
        self.assertFalse(
            m3u.verify_cam_m3_udc_chain(
                m3fx["active_cam_stats"].replace("vcm_sync=1", "vcm_sync=0"),
                m3fx["idle_cam_stats"],
                m3fx["cam3ad_log"],
                cam_ois_active=m3fx["cam_ois_active"],
            )["overall_pass"]
        )
        self.assertFalse(
            m3u.verify_cam_m3_udc_chain(
                m3fx["active_cam_stats"],
                m3fx["idle_cam_stats"].replace("ois_st=standby", "ois_st=fault"),
                m3fx["cam3ad_log"],
                cam_ois_active=m3fx["cam_ois_active"],
            )["overall_pass"]
        )

        # 4) Real-silicon v58-wave24-diag-usb23e COM6 log audit (with portable headless xiaoxin fallback, 0 skips)
        w24_log = pathlib.Path(
            r"L:\hakios-artifacts\nx789j\perf\t155-full-platform-v58-wave24-diag-usb23e\com6_diag_usb23e_20261208-195427.log"
        )
        if w24_log.is_file():
            r24 = c6f.analyze_com6_file(w24_log, strict_p1=True, runtime_telemetry=c6f.parse_sysctls_text(sysc_txt))
            self.assertEqual((r24["verdict"], r24["p0_count"], r24["p1_count"]), ("PASS", 0, 0))
            self.assertEqual(r24["lines_scanned"], 5915)
            self.assertTrue(r24["runtime_gate_summary"]["zero_na"])
            self.assertTrue(r24["boot_confirmations"]["redwood_metal_gpu30"])
            self.assertEqual(r24["boot_confirmations"]["redwood_metal_label"], "RedwoodMetal_gpu30 (G30-v58)")
            self.assertEqual(r24["cold_boot_waterfall"]["subsystems_detected"], 15)
            g2 = r24["runtime_anomaly_gates"]["gpu2_metal_fatal"]
            self.assertEqual((g2["total_fatal"], g2["known_ci_header_fatal"], g2["unexpected_fatal"]), (1, 1, 0))
            self.assertEqual(g2["status"], "WARN_KNOWN")
            self.assertEqual(g2["events"][0]["process"], "SBRendererService")
            r24_sg2 = c6f.analyze_com6_file(w24_log, strict_p1=True, strict_gpu2_metal=True)
            self.assertEqual(r24_sg2["verdict"], "FAIL")
            self.assertIn("P1_GPU2_METAL_FATAL_ERROR", r24_sg2["strict_p1_blockers"])
        else:
            sim24 = (
                clean_log
                + "gpu2-metal[SBRendererService 220]: problem: native-metal: newLibraryWithSource: program_source:420:10: fatal error: 'CIKernelMetalLib.h' file not found\n"
            )
            r24 = c6f.analyze_com6_text(sim24, strict_p1=True, runtime_telemetry=c6f.parse_sysctls_text(sysc_txt))
            self.assertEqual(r24["verdict"], "PASS")
            self.assertTrue(r24["runtime_gate_summary"]["zero_na"])
            self.assertEqual(r24["runtime_anomaly_gates"]["gpu2_metal_fatal"]["status"], "WARN_KNOWN")
            r24_sg2 = c6f.analyze_com6_text(sim24, strict_p1=True, strict_gpu2_metal=True)
            self.assertEqual(r24_sg2["verdict"], "FAIL")
            self.assertIn("P1_GPU2_METAL_FATAL_ERROR", r24_sg2["strict_p1_blockers"])

    def test_29_wave49_run_stock_parity_5stage_paired_evaluator_and_fail_closed_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test_w49_sp5_") as td:
            tdp = pathlib.Path(td)
            j_out, m_out, h_out = tdp / "sp5.json", tdp / "sp5.md", tdp / "sp5.html"
            # 1) CLI --offline-fixture all -> PASS, 3 scenes, 12/12 negative guards CAUGHT, pure LF, XSS-safe, zero CDN
            r = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"),
                    "--offline-fixture", "all",
                    "--title", "Wave 49 <script>p5()</script>",
                    "--json-out", str(j_out), "--md-out", str(m_out), "--html-out", str(h_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            obj = json.loads(r.stdout)
            self.assertEqual(obj["schema"], sp5.STOCK_PARITY_5STAGE_SCHEMA)
            self.assertTrue(obj["readonly"])
            self.assertFalse(obj["lun5_touched"])
            self.assertTrue(obj["zero_pii_ok"])
            self.assertEqual(obj["verdict"], "PASS")
            self.assertTrue(obj["overall_pass"])
            self.assertTrue(obj["stock_so_enforced"])
            self.assertEqual(len(obj["scenarios"]), 5)
            self.assertEqual(len(obj["negative_guards"]), 18)
            self.assertEqual(set(obj["negative_guards"].values()), {"CAUGHT"})
            for sc in obj["positive_suite"]["scenes"]:
                self.assertEqual(sc["pixel_source"], "paired_rgb")
                hv = sc["hard_metrics"]["values"]
                self.assertGreaterEqual(hv["ssim"], 0.92)
                self.assertLess(hv["delta_e00_max"], 2.5)
                self.assertLess(hv["white_text_clip_diff_pct"], 0.5)
                self.assertGreaterEqual(hv["stroke_contrast_ratio"], 0.90)
                self.assertGreaterEqual(hv["sharpness_ratio"], 0.90)
                self.assertLessEqual(hv["sharpness_ratio"], 1.10)
                self.assertLessEqual(hv["dark_noise_ratio"], 1.15)
                self.assertLess(hv["cam3ad_peak_rss_mb"], 368.0)

            for fp in (j_out, m_out, h_out):
                raw = fp.read_bytes()
                self.assertEqual(raw.count(b"\r"), 0, f"CR found in {fp.name}")
            ht = h_out.read_text(encoding="utf-8")
            self.assertNotIn("<script>p5()</script>", ht)
            self.assertIn("&lt;script&gt;p5()&lt;/script&gt;", ht)
            self.assertNotIn("http://", ht.lower())
            self.assertNotIn("https://", ht.lower())

            # 2) Paired --android-scene / --ios-scene directory CLI + --manifest CLI + --fail-on-regression exit 2
            clean_sc = sp5._make_clean_paired_scene("dark_text_cli_pair")
            a_dir = tdp / "android_root" / "dark_text_cli_pair"
            i_dir = tdp / "ios_root" / "dark_text_cli_pair"
            a_dir.mkdir(parents=True)
            i_dir.mkdir(parents=True)
            (a_dir / "stage_params.json").write_text(json.dumps(clean_sc["android"]) + "\n", encoding="utf-8", newline="\n")
            ios_params = dict(clean_sc["ios"])
            cam_log = ios_params.pop("cam3ad_log")
            cam_st = ios_params.pop("cam_stats")
            (i_dir / "stage_params.json").write_text(json.dumps(ios_params) + "\n", encoding="utf-8", newline="\n")
            (i_dir / "cam3ad.log").write_text(cam_log, encoding="utf-8", newline="\n")
            (i_dir / "cam_stats.txt").write_text(cam_st, encoding="utf-8", newline="\n")

            r_dir = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"),
                    "--android-root", str(tdp / "android_root"),
                    "--ios-root", str(tdp / "ios_root"),
                    "--require-ois", "--json", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_dir.returncode, 0, r_dir.stdout + r_dir.stderr)
            jdir = json.loads(r_dir.stdout)
            self.assertEqual((jdir["verdict"], jdir["scenes_passed"], jdir["scenes_total"]), ("PASS", 1, 1))

            # Inject USED_STOCK_SO=0 in manifest -> MUST exit 2 with STOCK_SO_BYPASS_VIOLATION
            bad_sc = json.loads(json.dumps(clean_sc))
            bad_sc["ios"]["stage3"]["used_stock_so"] = 0
            bad_sc["ios"]["stage3"]["resp_flags"] = 0x70
            bad_sc["ios"]["cam3ad_log"] = bad_sc["ios"]["cam3ad_log"].replace("stock_so=1", "stock_so=0").replace("flags=0x68", "flags=0x70")
            p_man = tdp / "bad_manifest.json"
            p_man.write_text(json.dumps({"scenes": [bad_sc]}) + "\n", encoding="utf-8", newline="\n")
            r_fail = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"),
                    "--manifest", str(p_man), "--json", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_fail.returncode, 2, r_fail.stdout + r_fail.stderr)
            jf = json.loads(r_fail.stdout)
            self.assertEqual(jf["verdict"], "FAIL")
            self.assertFalse(jf["stock_so_enforced"])
            self.assertIn("STOCK_SO_BYPASS_VIOLATION", jf["safety_breaches"])

    def test_30_wave50_m3_svm_peak_vs_live_v58w30_fixture_and_real_live_m3_noflash_12of12_pass(self) -> None:
        # 1) verify_cam_live.py --offline-fixture v58-wave30-live baseline PASS (OIS active, exp_delay=2, stock_so=1, neon=23)
        r_v30 = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "v58-wave30-live"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_v30.returncode, 0, r_v30.stdout + r_v30.stderr)
        j30 = json.loads(r_v30.stdout)
        self.assertEqual(j30["verdict"], "PASS")
        self.assertEqual(j30["checks_failed"], 0)
        self.assertTrue(j30["stock_so_enforced"])
        self.assertFalse(j30["ois_flagged"])
        st30 = j30["parsed"]["stats"]
        self.assertEqual((st30["live_frames"], st30["pd_frames"], st30["exp_delay"]), (5742, 5038, 2))
        self.assertEqual((st30["ois_mode"], st30["ois_st"], st30["vcm_sync"]), (1, "active", 1))
        dg30 = j30["parsed"]["diag_json"]
        self.assertEqual((dg30["neon_kernels"], dg30["daemon_svm_live_kb"], dg30["daemon_svm_peak_kb"]), (23, 0, 41088))

        # 2) M3 SVM Peak vs Live-Leak discriminator (CAM3AD_M3_RESP_F_ZERO_SVM_LEAK = 1u<<6 = 0x40)
        self.assertEqual(m3u.CAM3AD_M3_RESP_F_USED_M4_ICP, 0x20)
        self.assertEqual(m3u.CAM3AD_M3_RESP_F_ZERO_SVM_LEAK, 0x40)
        fx30 = m3u._make_offline_v58w30_live_m3_udc_fixture()
        r_leg = m3u.verify_cam_m3_udc_chain(
            fx30["active_cam_stats"], fx30["idle_cam_stats"], fx30["cam3ad_log"],
            cam_ois_active=fx30["cam_ois_active"], cam_ois_idle=fx30["cam_ois_idle"],
        )
        self.assertTrue(r_leg["overall_pass"], r_leg["failures"])
        self.assertEqual((r_leg["checks_passed"], r_leg["checks_failed"]), (12, 0))
        self.assertEqual(r_leg["safety_breaches"], [])
        self.assertEqual(r_leg["max_m3_svm_live_kb"], 0)
        self.assertEqual(r_leg["max_m3_svm_peak_kb"], 41088)
        self.assertTrue(r_leg["m3_zero_svm_leak_flag_ok"])
        self.assertEqual(r_leg["peak_rss_kb"], 331574)

        # Wave 24 dual-field `svm=0KB svm_peak=41088KB` and explicit `svm_live=0KB svm_peak=41088KB` -> 12/12 PASS
        for rep_str in ("svm=0KB svm_peak=41088KB", "svm_live=0KB svm_peak=41088KB"):
            r_w24 = m3u.verify_cam_m3_udc_chain(
                fx30["active_cam_stats"], fx30["idle_cam_stats"],
                fx30["cam3ad_log"].replace("svm=41088KB", rep_str),
                cam_ois_active=fx30["cam_ois_active"], cam_ois_idle=fx30["cam_ois_idle"],
            )
            self.assertTrue(r_w24["overall_pass"], f"{rep_str}: {r_w24['failures']}")
            self.assertEqual((r_w24["checks_passed"], r_w24["checks_failed"]), (12, 0))
            self.assertEqual((r_w24["max_m3_svm_live_kb"], r_w24["max_m3_svm_peak_kb"]), (0, 41088))

        # Fail-closed rejections: missing ZERO_SVM_LEAK 0x40 bit, live SVM leak > 0, or ocl_disp=0 non-zero svm
        neg_logs = [
            ("missing_0x40_flag", fx30["cam3ad_log"].replace("flags=0x6e", "flags=0x2e")),
            ("explicit_svm_live_512", fx30["cam3ad_log"].replace("svm=41088KB", "svm_live=512KB svm_peak=41088KB")),
            ("wave24_svm_live_512", fx30["cam3ad_log"].replace("svm=41088KB", "svm=512KB svm_peak=41088KB")),
            ("ocl_disp_zero_svm_nonzero", fx30["cam3ad_log"].replace("ocl_disp=24", "ocl_disp=0")),
        ]
        for lbl, bad_log in neg_logs:
            rb = m3u.verify_cam_m3_udc_chain(
                fx30["active_cam_stats"], fx30["idle_cam_stats"], bad_log,
                cam_ois_active=fx30["cam_ois_active"], cam_ois_idle=fx30["cam_ois_idle"],
            )
            self.assertFalse(rb["overall_pass"], f"{lbl} MUST fail closed")
            self.assertIn("M3_JETSAM_OR_SVM_BREACH", rb["safety_breaches"], lbl)

        # 3) Real-silicon v58-wave30 live_m3_noflash CLI audit -> exact 12/12 PASS (with portable xiaoxin fallback, 0 skips)
        live_dir = pathlib.Path(
            r"C:\Users\lcc\.gemini\antigravity\brain\299eb0a9-eaa1-4397-a5de-29e7587285f0\scratch\cam_parity_audit\live_m3_noflash"
        )
        with tempfile.TemporaryDirectory(prefix="test_w50_m3_live_") as td:
            tdp = pathlib.Path(td)
            if (live_dir / "cam_stats_active.txt").is_file() and (live_dir / "cam3ad_log.txt").is_file():
                f_act = live_dir / "cam_stats_active.txt"
                f_idl = live_dir / "cam_stats_idle.txt"
                f_log = live_dir / "cam3ad_log.txt"
                f_cr = live_dir / "crashes.txt"
            else:
                f_act = tdp / "cam_stats_active.txt"
                f_idl = tdp / "cam_stats_idle.txt"
                f_log = tdp / "cam3ad_log.txt"
                f_cr = tdp / "crashes.txt"
                f_act.write_text(fx30["active_cam_stats"] + "hw.nx789j_cam_ois: 1\n", encoding="utf-8", newline="\n")
                f_idl.write_text(fx30["idle_cam_stats"] + "hw.nx789j_cam_ois: 1\n", encoding="utf-8", newline="\n")
                f_log.write_text(fx30["cam3ad_log"], encoding="utf-8", newline="\n")
                f_cr.write_text("", encoding="utf-8", newline="\n")
            r_cli = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "verify_cam_m3_udc_live.py"),
                    "--cam-stats-active", str(f_act),
                    "--cam-stats-idle", str(f_idl),
                    "--cam3ad-log", str(f_log),
                    "--crash-file", str(f_cr),
                    "--json", "--fail-on-regression",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_cli.returncode, 0, r_cli.stdout + r_cli.stderr)
            jc = json.loads(r_cli.stdout)
            self.assertEqual((jc["verdict"], jc["checks_passed"], jc["checks_failed"]), ("PASS", 12, 0))
            self.assertEqual(jc["safety_breaches"], [])
            self.assertEqual((jc["max_m3_svm_live_kb"], jc["max_m3_svm_peak_kb"]), (0, 41088))
            self.assertEqual(jc["peak_rss_kb"], 331574)
            self.assertTrue(jc["m3_zero_svm_leak_flag_ok"])
            self.assertTrue(jc["stock_so_enforced"])
            self.assertTrue(jc["ois_closed_loop_verified"])
            self.assertTrue(jc["udc_zero_jetsam_neg6"])

    def test_31_wave50_seq69_nv12_spatial_tone_and_cdm_dmi_real_silicon_audit(self) -> None:
        # 1) Synthetic --seq69-replay CLI (clean NV21/NV12 + multi-pass 64KB-aligned ring-pool CDM/DMI in .tar & dir)
        with tempfile.TemporaryDirectory(prefix="test_w50_seq69_") as td:
            tdp = pathlib.Path(td)
            eb_dir = tdp / "ebpf_mfnr"
            ios_dir = tdp / "ios_cdm"
            eb_dir.mkdir()
            ios_dir.mkdir()

            ref_nv = sp5._make_synthetic_nv21_bytes(64, 64)
            cand_nv_clean = sp5._make_synthetic_nv21_bytes(64, 64, as_nv12=True)
            cand_nv_bad = sp5._make_synthetic_nv21_bytes(64, 64, corner_u_bias=14.0, shadow_y_lift=10.0, shadow_noise_amp=2.0)
            p_ref = tdp / "ref.nv21"
            p_ok = tdp / "cand_ok.nv12"
            p_bad = tdp / "cand_bad.nv21"
            p_ref.write_bytes(ref_nv)
            p_ok.write_bytes(cand_nv_clean)
            p_bad.write_bytes(cand_nv_bad)

            # Build Android eBPF CDM + 64KB-aligned multi-pass ring-pool (0x80e80000 with decoy earlier LUT copy!)
            lut_ofe = struct.pack("<8I", 0x02EBCC6B, 0x02EBCC6C, 0x02EBCC6D, 0x02EBCC6E, 0x02EBCC6F, 0x02EBCC70, 0x02EBCC71, 0x02EBCC72)
            lut_ipe_a = struct.pack("<8I", 0x00002828, 0x11223344, 0x55667788, 0x99AABBCC, 0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10)
            lut_ipe_b = struct.pack("<8I", 0x00008038, 0xAABBCCDD, 0x12345678, 0x87654321, 0xCAFEBABE, 0xDEADBEEF, 0x10203040, 0x50607080)

            ofe_cdm = sp5._encode_synthetic_cdm_stream([(0x00D274, 0x044B044A)], [(0x0100D408, 0x80F50400, len(lut_ofe))])
            ofe_buf = bytearray(0x2000)
            ofe_buf[0:len(ofe_cdm)] = ofe_cdm
            ofe_buf[0x400:0x400 + len(lut_ofe)] = lut_ofe
            (eb_dir / "cmd_p69_00bc004a.bin").write_bytes(bytes(ofe_buf))

            # IPE680 ring-pool at base 0x80e80000: decoy copy of lut_ipe_a at +0x1000, real current pass at +0x4a6c0 & +0x4b000
            ipe_cdm = sp5._encode_synthetic_cdm_stream(
                [(0x011D00, 0x00000AD9)],
                [(0x05010208, 0x80ECA6C0, len(lut_ipe_a)), (0x0B011C08, 0x80ECB000, len(lut_ipe_b))],
            )
            ipe_stream_buf = bytearray(0x2000)
            ipe_stream_buf[0:len(ipe_cdm)] = ipe_cdm
            (eb_dir / "cmd_p71_00ff008a.bin").write_bytes(bytes(ipe_stream_buf))
            ipe_pool = bytearray(0x60000)
            ipe_pool[0x1000:0x1000 + len(lut_ipe_a)] = lut_ipe_a  # earlier ping-pong slot decoy
            ipe_pool[0x4A6C0:0x4A6C0 + len(lut_ipe_a)] = lut_ipe_a
            ipe_pool[0x4B000:0x4B000 + len(lut_ipe_b)] = lut_ipe_b
            (eb_dir / "cmd_p71_00b30041.bin").write_bytes(bytes(ipe_pool))

            gman = {
                "golden_reference_packets": {
                    "ofe_1f_converged_seq69": {
                        "seq": 69, "dev": "OFE",
                        "cdm_streams": [{"file": "cmd_p69_00bc004a.bin", "start_off": "0x0", "bytes": len(ofe_cdm)}],
                    },
                    "ipe_1f_converged_seq71": {
                        "seq": 71, "dev": "IPE680",
                        "cdm_streams": [{"file": "cmd_p71_00ff008a.bin", "start_off": "0x0", "bytes": len(ipe_cdm)}],
                    },
                }
            }
            p_gman = tdp / "eea_cdm_golden_manifest.json"
            p_gman.write_text(json.dumps(gman) + "\n", encoding="utf-8", newline="\n")

            (ios_dir / "pkt_001_ofe_cdm00.bin").write_bytes(ofe_cdm)
            (ios_dir / "pkt_001_ofe_cdm00_dmi00.bin").write_bytes(lut_ofe)
            (ios_dir / "pkt_002_ipe_cdm00.bin").write_bytes(ipe_cdm)
            (ios_dir / "pkt_002_ipe_cdm00_dmi00.bin").write_bytes(lut_ipe_a)
            (ios_dir / "pkt_002_ipe_cdm00_dmi01.bin").write_bytes(lut_ipe_b)
            ios_man = {
                "packets": [
                    {
                        "dev": "ofe",
                        "cdm_streams": [{
                            "file": "pkt_001_ofe_cdm00.bin",
                            "dmi_luts": [{"dmi_sel": 1, "dmi_addr": "0x00d408", "bytes": len(lut_ofe), "file": "pkt_001_ofe_cdm00_dmi00.bin"}],
                        }],
                    },
                    {
                        "dev": "ipe",
                        "cdm_streams": [{
                            "file": "pkt_002_ipe_cdm00.bin",
                            "dmi_luts": [
                                {"dmi_sel": 5, "dmi_addr": "0x010208", "bytes": len(lut_ipe_a), "file": "pkt_002_ipe_cdm00_dmi00.bin"},
                                {"dmi_sel": 11, "dmi_addr": "0x011c08", "bytes": len(lut_ipe_b), "file": "pkt_002_ipe_cdm00_dmi01.bin"},
                            ],
                        }],
                    },
                ]
            }
            (ios_dir / "m2_cdm_manifest.json").write_text(json.dumps(ios_man) + "\n", encoding="utf-8", newline="\n")
            p_tar = tdp / "ios_cdm.tar"
            with tarfile.open(p_tar, "w") as tf:
                for fp in sorted(ios_dir.iterdir()):
                    tf.add(fp, arcname=fp.name)

            # Clean --seq69-replay with .tar + --require-cdm-zero-diff -> rc=0 PASS, unmapped=0, XSS-safe, pure LF
            md_o, ht_o = tdp / "ok.md", tdp / "ok.html"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"),
                    "--seq69-replay", "--ref-nv12", str(p_ref), "--cand-nv12", str(p_ok),
                    "--width", "64", "--height", "64", "--subsample", "1", "--center-crop", "32",
                    "--golden-manifest", str(p_gman), "--ebpf-dir", str(eb_dir), "--ios-cdm-dir", str(p_tar),
                    "--require-cdm-zero-diff", "--fail-on-regression", "--json",
                    "--title", "Wave50 <script>seq69()</script>",
                    "--md-out", str(md_o), "--html-out", str(ht_o),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            jok = json.loads(r_ok.stdout)
            self.assertEqual(jok["verdict"], "PASS")
            self.assertEqual(jok["nv12_parity"]["detected_cand_fmt"], "nv12")
            self.assertFalse(jok["nv12_parity"]["spatial_corners"]["radial_chroma_drift_flag"])
            self.assertFalse(jok["nv12_parity"]["luminance_bands"]["shadow_lift_detected"])
            self.assertTrue(jok["cdm_diff"]["zero_diff_ok"])
            self.assertEqual(jok["cdm_diff"]["total_unmapped"], 0)
            self.assertEqual((jok["cdm_diff"]["ipe"]["dmis_matched"], jok["cdm_diff"]["ipe"]["dmis_total"]), (2, 2))
            for fp in (md_o, ht_o):
                self.assertEqual(fp.read_bytes().count(b"\r"), 0)
            ht_s = ht_o.read_text(encoding="utf-8")
            self.assertNotIn("<script>seq69()</script>", ht_s)
            self.assertIn("&lt;script&gt;seq69()&lt;/script&gt;", ht_s)
            self.assertNotIn("http://", ht_s.lower())
            self.assertNotIn("https://", ht_s.lower())

            # Inject LSC502 corner cast + shadow lift + OFE LSC502 DMI LUT diff -> MUST exit 2 FAIL!
            lut_ofe_bad = struct.pack("<8I", 0x03234D5B, 0x02EBCC6C, 0x02EBCC6D, 0x02EBCC6E, 0x02EBCC6F, 0x02EBCC70, 0x02EBCC71, 0x02EBCC72)
            (ios_dir / "pkt_001_ofe_cdm00_dmi00.bin").write_bytes(lut_ofe_bad)
            r_bad = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"),
                    "--seq69-replay", "--ref-nv12", str(p_ref), "--cand-nv12", str(p_bad),
                    "--width", "64", "--height", "64", "--subsample", "1", "--center-crop", "0",
                    "--golden-manifest", str(p_gman), "--ebpf-dir", str(eb_dir), "--ios-cdm-dir", str(ios_dir),
                    "--require-cdm-zero-diff", "--fail-on-regression", "--json",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)
            jbad = json.loads(r_bad.stdout)
            self.assertEqual(jbad["verdict"], "FAIL")
            self.assertTrue(jbad["nv12_parity"]["spatial_corners"]["radial_chroma_drift_flag"])
            self.assertTrue(jbad["nv12_parity"]["luminance_bands"]["shadow_lift_detected"])
            self.assertFalse(jbad["cdm_diff"]["zero_diff_ok"])
            self.assertEqual(jbad["cdm_diff"]["ofe"]["dmi_diff_groups"][0]["module"], "LSC502")
            self.assertIn("STAGE4_CDM_DIFF_BREACH", jbad["safety_breaches"])

        # 2) Real-silicon seq69 Same-RAW NV21 + OFE/IPE CDM/DMI 0-unmapped reconciliation (Windows real artifacts; headless already verified above, 0 skips)
        a_nv = pathlib.Path(r"L:\hakios-artifacts\nx789j\slotb_gt\20261205_103431_S2_v19_cdm\ebpf_mfnr\io_ipe_p71_00a70092.bin")
        i_nv = pathlib.Path(r"C:\Users\lcc\.gemini\antigravity\brain\299eb0a9-eaa1-4397-a5de-29e7587285f0\scratch\cam_parity_audit\seq69_replay\golden_seq69_ios.nv12")
        g_man = pathlib.Path(r"L:\hakios-artifacts\nx789j\slotb_gt\20261205_103431_S2_v19_cdm\eea_cdm_golden_manifest.json")
        g_eb = pathlib.Path(r"L:\hakios-artifacts\nx789j\slotb_gt\20261205_103431_S2_v19_cdm\ebpf_mfnr")
        i_tar = pathlib.Path(r"C:\Users\lcc\.gemini\antigravity\brain\299eb0a9-eaa1-4397-a5de-29e7587285f0\scratch\cam_parity_audit\seq69_replay\golden_seq69_cdm.tar")
        if a_nv.is_file() and i_nv.is_file() and g_man.is_file() and i_tar.is_file():
            rep_real = sp5.evaluate_seq69_replay(
                a_nv, i_nv, width=4096, height=3072, ref_fmt="nv21", cand_fmt="auto",
                subsample=2, center_crop_px=1024,
                golden_manifest_path=g_man, ebpf_dir=g_eb, ios_cdm_path=i_tar,
            )
            nv_r = rep_real["nv12_parity"]
            self.assertEqual(nv_r["detected_cand_fmt"], "nv21")
            self.assertAlmostEqual(nv_r["y_mae"], 3.0077, places=2)
            self.assertGreater(nv_r["y_psnr_db"], 35.0)
            self.assertGreaterEqual(nv_r["hard_metrics"]["values"]["ssim"], 0.99)
            self.assertTrue(nv_r["center_crop_hard_metrics"]["overall_pass"])
            self.assertTrue(nv_r["spatial_corners"]["radial_chroma_drift_flag"])
            self.assertTrue(nv_r["luminance_bands"]["shadow_lift_detected"])
            cdm_r = rep_real["cdm_diff"]
            self.assertEqual(cdm_r["total_unmapped"], 0)
            self.assertEqual((cdm_r["ofe"]["regs_matched"], cdm_r["ofe"]["regs_total"]), (700, 701))
            self.assertEqual((cdm_r["ofe"]["dmis_matched"], cdm_r["ofe"]["dmis_total"], cdm_r["ofe"]["dmis_unmapped"]), (68, 84, 0))
            self.assertEqual({g["module"] for g in cdm_r["ofe"]["dmi_diff_groups"]}, {"LSC502", "OFE_LTM203_SWTMC"})
            self.assertEqual((cdm_r["ipe"]["regs_matched"], cdm_r["ipe"]["regs_total"]), (831, 834))
            self.assertEqual((cdm_r["ipe"]["dmis_matched"], cdm_r["ipe"]["dmis_total"], cdm_r["ipe"]["dmis_unmapped"]), (137, 139, 0))
            self.assertEqual({g["dmi_cfg"] for g in cdm_r["ipe"]["dmi_diff_groups"]}, {"0x05010208", "0x0b011c08"})

    def test_32_wave51_mfsr5f_cdm_keys_replay_log_and_v58w31_live_baseline(self) -> None:
        # 1) verify_cam_live.py --offline-fixture v58-wave31-live (4-cam P3+EXIF 10/10 + MFSR5F replay baseline)
        r_v31 = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "v58-wave31-live"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_v31.returncode, 0, r_v31.stdout + r_v31.stderr)
        j31 = json.loads(r_v31.stdout)
        self.assertEqual((j31["verdict"], j31["checks_failed"]), ("PASS", 0))
        self.assertTrue(j31["stock_so_enforced"])
        self.assertFalse(j31["ois_flagged"])
        st31 = j31["parsed"]["stats"]
        self.assertEqual((st31["live_frames"], st31["s1"], st31["s2"], st31["s3"]), (991, 521, 233, 237))
        self.assertEqual((st31["exp_delay"], st31["ois_st"], st31["vcm_sync"]), (2, "standby", 1))
        dg31 = j31["parsed"]["diag_json"]
        self.assertEqual((dg31["neon_kernels"], dg31["daemon_svm_live_kb"], dg31["daemon_svm_peak_kb"]), (23, 0, 40320))

        # 2) --seq69-replay with --preset mfsr5f / --golden-ofe-key ofe_mfsr_seq175 --golden-ipe-key ipe_mfsr_final_seq185
        #    + CAM3AD_M3_M4_REPLAY_PASS/FAIL fail-closed parsing + dmis_only_android vs dmis_unmapped==0 separation
        with tempfile.TemporaryDirectory(prefix="test_w51_mfsr_") as td:
            tdp = pathlib.Path(td)
            eb_dir = tdp / "ebpf_mfnr"
            ios_dir = tdp / "ios_cdm"
            eb_dir.mkdir()
            ios_dir.mkdir()
            p_ref = tdp / "ref.nv21"
            p_cand = tdp / "cand.nv21"
            nv_raw = sp5._make_synthetic_nv21_bytes(64, 64)
            p_ref.write_bytes(nv_raw)
            p_cand.write_bytes(nv_raw)

            lut1 = struct.pack("<8I", 0x02EB4C73, 0x11223344, 0x22334455, 0x33445566, 0x44556677, 0x55667788, 0x66778899, 0x778899AA)
            lut2 = struct.pack("<8I", 0x0000A8A8, 0xAABBCCDD, 0xBBCCDDEE, 0xCCDDEEFF, 0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10)
            lut_extra = struct.pack("<8I", 0x10203040, 0x20304050, 0x30405060, 0x40506070, 0x50607080, 0x60708090, 0x708090A0, 0x8090A0B0)

            ofe_cdm = sp5._encode_synthetic_cdm_stream([(0x00D274, 0x044B044A)], [(0x0100D408, 0x81240400, len(lut1))])
            ofe_buf = bytearray(0x2000)
            ofe_buf[0:len(ofe_cdm)] = ofe_cdm
            ofe_buf[0x400:0x400 + len(lut1)] = lut1
            (eb_dir / "cmd_p175_015200b9.bin").write_bytes(bytes(ofe_buf))

            # Android MFSR IPE emits 2 DMIs (lut2 + lut_extra), iOS emits 2 (exact) or 1 (testing onlyA=1, unmapped=0!)
            ipe_cdm_a = sp5._encode_synthetic_cdm_stream(
                [(0x011D00, 0x00000AD9)],
                [(0x05010208, 0x810C0800, len(lut2)), (0x01004808, 0x810C0900, len(lut_extra))],
            )
            ipe_buf = bytearray(0x2000)
            ipe_buf[0:len(ipe_cdm_a)] = ipe_cdm_a
            ipe_buf[0x800:0x800 + len(lut2)] = lut2
            ipe_buf[0x900:0x900 + len(lut_extra)] = lut_extra
            (eb_dir / "cmd_p185_015000a5.bin").write_bytes(bytes(ipe_buf))

            gman = {
                "golden_reference_packets": {
                    "ofe_mfsr_seq175": {"seq": 175, "dev": "OFE", "cdm_streams": [{"file": "cmd_p175_015200b9.bin", "start_off": "0x0", "bytes": len(ofe_cdm)}]},
                    "ipe_mfsr_final_seq185": {"seq": 185, "dev": "IPE680", "cdm_streams": [{"file": "cmd_p185_015000a5.bin", "start_off": "0x0", "bytes": len(ipe_cdm_a)}]},
                }
            }
            p_gman = tdp / "eea_cdm_golden_manifest.json"
            p_gman.write_text(json.dumps(gman) + "\n", encoding="utf-8", newline="\n")

            (ios_dir / "pkt_001_ofe.bin").write_bytes(ofe_cdm)
            (ios_dir / "pkt_001_ofe_d0.bin").write_bytes(lut1)
            (ios_dir / "pkt_002_ipe.bin").write_bytes(ipe_cdm_a)
            (ios_dir / "pkt_002_ipe_d0.bin").write_bytes(lut2)
            (ios_dir / "pkt_002_ipe_d1.bin").write_bytes(lut_extra)
            ios_man_exact = {
                "packets": [
                    {"dev": "ofe", "cdm_streams": [{"file": "pkt_001_ofe.bin", "dmi_luts": [{"dmi_sel": 1, "dmi_addr": "0x00d408", "bytes": len(lut1), "file": "pkt_001_ofe_d0.bin"}]}]},
                    {"dev": "ipe", "cdm_streams": [{"file": "pkt_002_ipe.bin", "dmi_luts": [
                        {"dmi_sel": 5, "dmi_addr": "0x010208", "bytes": len(lut2), "file": "pkt_002_ipe_d0.bin"},
                        {"dmi_sel": 1, "dmi_addr": "0x004808", "bytes": len(lut_extra), "file": "pkt_002_ipe_d1.bin"},
                    ]}]},
                ]
            }
            (ios_dir / "m2_cdm_manifest.json").write_text(json.dumps(ios_man_exact) + "\n", encoding="utf-8", newline="\n")

            p_log_ok = tdp / "mfsr_ok.log"
            p_log_ok.write_text(
                "CAM3AD_M3_M4_REPLAY_PASS N=4+0 route=2 status=0 stock_so=1 ocl=0 stock_so_init_rc=0 flags=0x6e "
                "fmt=nv21 out=18874368B svm_live=0KB svm_peak=40320KB rss=257269KB snr=+18.94dB m3_ms=3750.8 m4_ms=1061.7 tot_ms=4826.2 out_written=1\n",
                encoding="utf-8", newline="\n",
            )
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"),
                    "--seq69-replay", "--preset", "mfsr5f",
                    "--ref-nv12", str(p_ref), "--cand-nv12", str(p_cand),
                    "--width", "64", "--height", "64", "--subsample", "1", "--center-crop", "0",
                    "--golden-manifest", str(p_gman), "--ebpf-dir", str(eb_dir), "--ios-cdm-dir", str(ios_dir),
                    "--cam3ad-log", str(p_log_ok), "--require-cdm-zero-diff", "--fail-on-regression", "--json",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            jok = json.loads(r_ok.stdout)
            self.assertEqual((jok["verdict"], jok["golden_ofe_key"], jok["golden_ipe_key"]), ("PASS", "ofe_mfsr_seq175", "ipe_mfsr_final_seq185"))
            self.assertTrue(jok["cdm_diff"]["zero_diff_ok"])
            self.assertEqual((jok["cdm_diff"]["total_unmapped"], jok["cdm_diff"]["total_only_android"]), (0, 0))
            self.assertEqual(jok["m3_m4_replay"]["records"][0]["snr_db"], 18.94)
            self.assertEqual(jok["m3_m4_replay"]["max_svm_live_kb"], 0)

            # Structural extra Android DMI (iOS drops lut_extra): unmapped MUST stay 0, onlyA==1, zero_diff_ok==False!
            ios_man_partial = json.loads(json.dumps(ios_man_exact))
            ios_man_partial["packets"][1]["cdm_streams"][0]["dmi_luts"].pop()
            (ios_dir / "m2_cdm_manifest.json").write_text(json.dumps(ios_man_partial) + "\n", encoding="utf-8", newline="\n")
            r_part = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"),
                    "--seq69-replay", "--golden-ofe-key", "ofe_mfsr_seq175", "--golden-ipe-key", "ipe_mfsr_final_seq185",
                    "--ref-nv12", str(p_ref), "--cand-nv12", str(p_cand),
                    "--width", "64", "--height", "64", "--subsample", "1", "--center-crop", "0",
                    "--golden-manifest", str(p_gman), "--ebpf-dir", str(eb_dir), "--ios-cdm-dir", str(ios_dir),
                    "--require-cdm-zero-diff", "--fail-on-regression", "--json",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_part.returncode, 2)
            jpart = json.loads(r_part.stdout)
            self.assertEqual((jpart["cdm_diff"]["total_unmapped"], jpart["cdm_diff"]["total_only_android"]), (0, 1))
            self.assertFalse(jpart["cdm_diff"]["zero_diff_ok"])

            # Fail-closed replay log violations: REPLAY_FAIL stock_so_unavailable, flags=0x2e (missing 0x40), svm_live=512KB
            for lbl, bad_txt, exp_br in (
                ("replay_fail_so", "CAM3AD_M3_M4_REPLAY_FAIL stock_so_unavailable N=4+0\n", "STOCK_SO_BYPASS_VIOLATION"),
                ("missing_0x40", p_log_ok.read_text(encoding="utf-8").replace("flags=0x6e", "flags=0x2e"), "M3_SVM_LEAK_VIOLATION"),
                ("svm_live_512", p_log_ok.read_text(encoding="utf-8").replace("svm_live=0KB", "svm_live=512KB"), "M3_SVM_LEAK_VIOLATION"),
            ):
                pl = tdp / f"{lbl}.log"
                pl.write_text(bad_txt, encoding="utf-8", newline="\n")
                rb = sp5.evaluate_seq69_replay(p_ref, p_cand, width=64, height=64, subsample=1, center_crop_px=0, cam3ad_log_path=pl)
                self.assertFalse(rb["overall_pass"], lbl)
                self.assertIn(exp_br, rb["safety_breaches"], lbl)

        # 3) Real-silicon w31 5F MFSR + ofe_mfsr_seq175 / ipe_mfsr_final_seq185 audit (Windows real files; headless already tested above, 0 skips)
        gt = pathlib.Path(r"L:\hakios-artifacts\nx789j\slotb_gt\20261205_103431_S2_v19_cdm")
        w31 = pathlib.Path(r"C:\Users\lcc\.gemini\antigravity\brain\299eb0a9-eaa1-4397-a5de-29e7587285f0\scratch\cam_parity_w31_live")
        if (gt / "ebpf_mfnr" / "io_ipe_p185_00a700b7.bin").is_file() and (w31 / "mfsr5f" / "w31_mfsr5f_out.nv21").is_file():
            rep_m5 = sp5.evaluate_seq69_replay(
                gt / "ebpf_mfnr" / "io_ipe_p185_00a700b7.bin",
                w31 / "mfsr5f" / "w31_mfsr5f_out.nv21",
                width=4096, height=3072, ref_fmt="nv21", cand_fmt="auto", subsample=2, center_crop_px=1024,
                golden_manifest_path=gt / "eea_cdm_golden_manifest.json",
                ebpf_dir=gt / "ebpf_mfnr",
                ios_cdm_path=w31 / "seq69" / "w31_seq69_cdm.tar",
                ofe_key="ofe_mfsr_seq175",
                ipe_key="ipe_mfsr_final_seq185",
                cam3ad_log_path=w31 / "mfsr5f" / "cam3ad_mfsr5f.log",
            )
            self.assertTrue(rep_m5["stock_so_enforced"])
            self.assertEqual(rep_m5["cdm_diff"]["total_unmapped"], 0)
            self.assertEqual((rep_m5["cdm_diff"]["ofe"]["dmis_only_android"], rep_m5["cdm_diff"]["ipe"]["dmis_only_android"]), (4, 32))
            self.assertEqual(rep_m5["m3_m4_replay"]["max_svm_live_kb"], 0)
            self.assertEqual(rep_m5["m3_m4_replay"]["max_svm_peak_kb"], 40320)
            self.assertEqual(rep_m5["m3_m4_replay"]["peak_rss_kb"], 257269)

    def test_33_wave51_master_summary_5stage_signoff_gate_and_real_w31_audit(self) -> None:
        # 1) Synthetic --master-summary CLI end-to-end (5/5 ALL-GREEN PASS + 6 fail-closed negative guards + XSS/LF/CDN)
        with tempfile.TemporaryDirectory(prefix="test_w51_ms_") as td:
            tdp = pathlib.Path(td)
            p_s12 = tdp / "stage12.json"
            p_s3 = tdp / "stage3.json"
            p_s4a = tdp / "stage4a.json"
            p_s4b = tdp / "stage4b.json"
            p_s5 = tdp / "stage5.json"
            p_c6 = tdp / "com6.json"
            p_gpu = tdp / "gpu.json"
            p_cc = tdp / "cameracaptured.log"

            s12 = vcl.run_offline_suite("v58-wave30-live")
            s3 = {
                "schema": m3u.CAM_M3_UDC_SCHEMA, "verdict": "PASS", "overall_pass": True,
                "checks_passed": 12, "checks_failed": 0, "stock_so_enforced": True,
                "ois_closed_loop_verified": True, "udc_zero_jetsam_neg6": True,
                "peak_rss_kb": 257269, "max_m3_svm_live_kb": 0, "max_m3_svm_peak_kb": 40320, "m3_zero_svm_leak_flag_ok": True,
            }
            s4a = {
                "schema": sp5.STOCK_PARITY_5STAGE_SCHEMA, "verdict": "PASS", "overall_pass": True, "stock_so_enforced": True,
                "checks_passed": 7, "checks_failed": 0, "golden_ofe_key": "ofe_1f_converged_seq69", "golden_ipe_key": "ipe_1f_converged_seq71",
                "nv12_parity": {"y_psnr_db": 45.0, "hard_metrics": {"overall_pass": True, "checks": [{"name": "c", "pass": True}] * 7, "values": {"ssim": 0.996, "delta_e00_neutral": 1.8, "delta_e00_shadow": 1.7, "white_text_clip_diff_pct": 0.0, "stroke_contrast_ratio": 0.99, "sharpness_ratio": 1.01, "dark_noise_ratio": 1.02, "cam3ad_peak_rss_mb": 210.0}}},
                "cdm_diff": {"ofe_key": "ofe_1f_converged_seq69", "ipe_key": "ipe_1f_converged_seq71", "ofe": {"regs_matched": 701, "regs_total": 701, "dmis_matched": 84, "dmis_total": 84, "dmis_unmapped": 0}, "ipe": {"regs_matched": 834, "regs_total": 834, "dmis_matched": 139, "dmis_total": 139, "dmis_unmapped": 0}, "total_unmapped": 0, "zero_diff_ok": True},
            }
            s4b = json.loads(json.dumps(s4a))
            s4b["golden_ofe_key"] = "ofe_mfsr_seq175"
            s4b["golden_ipe_key"] = "ipe_mfsr_final_seq185"
            s4b["m3_m4_replay"] = {"events": 1, "used_stock_so_enforced": True, "zero_svm_flag_0x40_ok": True, "max_svm_live_kb": 0, "max_svm_peak_kb": 40320, "peak_rss_kb": 257269}
            s5 = {
                "mode": "exif_audit", "file_count": 4, "passed_count": 4, "failed_count": 0, "require_p3": True,
                "mean_exif_score_10": 10.0, "overall_pass": True,
                "files": [
                    {"filename": "1x.HEIC", "focal_length_mm": 5.43, "focal_length_35mm": 24.0, "f_number": 1.88, "is_display_p3": True, "exif_score_10": 10.0},
                    {"filename": "05x.HEIC", "focal_length_mm": 2.09, "focal_length_35mm": 14.0, "f_number": 2.2, "is_display_p3": True, "exif_score_10": 10.0},
                    {"filename": "2x.HEIC", "focal_length_mm": 5.43, "focal_length_35mm": 48.0, "f_number": 1.88, "is_display_p3": True, "exif_score_10": 10.0},
                    {"filename": "udc.HEIC", "focal_length_mm": 3.22, "focal_length_35mm": 26.0, "f_number": 2.0, "is_display_p3": True, "exif_score_10": 10.0},
                ],
            }
            p_s12.write_text(json.dumps(s12) + "\n", encoding="utf-8", newline="\n")
            p_s3.write_text(json.dumps(s3) + "\n", encoding="utf-8", newline="\n")
            p_s4a.write_text(json.dumps(s4a) + "\n", encoding="utf-8", newline="\n")
            p_s4b.write_text(json.dumps(s4b) + "\n", encoding="utf-8", newline="\n")
            p_s5.write_text(json.dumps(s5) + "\n", encoding="utf-8", newline="\n")
            p_c6.write_text(json.dumps({"verdict": "PASS", "p0_count": 0, "p1_count": 0}) + "\n", encoding="utf-8", newline="\n")
            p_gpu.write_text(json.dumps({"verdict": "PASS", "checks_passed": 13, "checks_failed": 0}) + "\n", encoding="utf-8", newline="\n")
            p_cc.write_text("cameracaptured: 4-cam Display P3 capture complete\n", encoding="utf-8", newline="\n")

            j_out, m_out, h_out = tdp / "ms.json", tdp / "ms.md", tdp / "ms.html"
            r_ok = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"),
                    "--master-summary", "--stage12-json", str(p_s12), "--stage3-json", str(p_s3),
                    "--stage4a-json", str(p_s4a), "--stage4b-json", str(p_s4b), "--stage5-json", str(p_s5),
                    "--com6-json", str(p_c6), "--gpu-json", str(p_gpu), "--cameracaptured-log", str(p_cc),
                    "--require-ois", "--require-cdm-zero-diff", "--strict-focal-35mm", "--fail-on-regression", "--json",
                    "--title", "Wave51 Master <script>m()</script>",
                    "--json-out", str(j_out), "--md-out", str(m_out), "--html-out", str(h_out),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            jok = json.loads(r_ok.stdout)
            self.assertEqual((jok["schema"], jok["verdict"], jok["stages_passed"], jok["stages_total"]), (sp5.MASTER_SUMMARY_SCHEMA, "PASS", 5, 5))
            self.assertTrue(jok["stock_so_enforced"])
            for fp in (j_out, m_out, h_out):
                self.assertEqual(fp.read_bytes().count(b"\r"), 0)
            ht = h_out.read_text(encoding="utf-8")
            self.assertNotIn("<script>m()</script>", ht)
            self.assertIn("&lt;script&gt;m()&lt;/script&gt;", ht)
            self.assertNotIn("http://", ht.lower())
            self.assertNotIn("https://", ht.lower())

            # Negative 1: Missing Stage 4B -> exit 2 FAIL
            r_miss = subprocess.run(
                [
                    sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"),
                    "--master-summary", "--stage12-json", str(p_s12), "--stage3-json", str(p_s3),
                    "--stage4a-json", str(p_s4a), "--stage5-json", str(p_s5), "--fail-on-regression", "--json",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r_miss.returncode, 2)
            self.assertEqual(json.loads(r_miss.stdout)["stages_passed"], 4)

            # Negative 2..6: stock_so bypass, RSS >= 368 MiB, non-P3, UDC 65mm strict vs warn, tuning unavailable
            s5_65 = json.loads(json.dumps(s5))
            s5_65["files"][3]["focal_length_35mm"] = 65.0
            r_warn = sp5.evaluate_master_summary(stage12=s12, stage3=s3, stage4a=s4a, stage4b=s4b, stage5=s5_65, strict_focal_35mm=False)
            self.assertTrue(r_warn["overall_pass"])
            self.assertTrue(any("65.0mm" in w for w in r_warn["warnings"]))
            r_str = sp5.evaluate_master_summary(stage12=s12, stage3=s3, stage4a=s4a, stage4b=s4b, stage5=s5_65, strict_focal_35mm=True)
            self.assertFalse(r_str["overall_pass"])

            s4b_rss = json.loads(json.dumps(s4b))
            s4b_rss["nv12_parity"]["hard_metrics"]["values"]["cam3ad_peak_rss_mb"] = 375.0
            r_rss = sp5.evaluate_master_summary(stage12=s12, stage3=s3, stage4a=s4a, stage4b=s4b_rss, stage5=s5)
            self.assertFalse(r_rss["overall_pass"])
            self.assertIn("JETSAM_OR_SVM_BREACH", r_rss["safety_breaches"])

            r_tu = sp5.evaluate_master_summary(
                stage12=s12, stage3=s3, stage4a=s4a, stage4b=s4b, stage5=s5,
                cameracaptured_log="cam3ad: s2 tuning unavailable; using built-in C ISP\n",
            )
            self.assertFalse(r_tu["overall_pass"])
            self.assertFalse(r_tu["stages"]["stage12_cam_stats_3a"]["pass"])

        # 2) Real-silicon v58-wave31 --master-summary --master-dir audit (Windows real files; headless already tested above, 0 skips)
        w31 = pathlib.Path(r"C:\Users\lcc\.gemini\antigravity\brain\299eb0a9-eaa1-4397-a5de-29e7587285f0\scratch\cam_parity_w31_live")
        if w31.is_dir() and (w31 / "seq69" / "seq69_w31_parity.json").is_file():
            r_w31 = subprocess.run(
                [sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"), "--master-summary", "--master-dir", str(w31), "--fail-on-regression", "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_w31.returncode, 2)
            jw = json.loads(r_w31.stdout)
            self.assertEqual((jw["verdict"], jw["stages_passed"], jw["stages_total"]), ("FAIL", 2, 5))
            self.assertTrue(jw["stages"]["stage12_cam_stats_3a"]["pass"])
            self.assertEqual(jw["stages"]["stage12_cam_stats_3a"]["metrics"]["tuning_unavailable_hits"], 0)
            self.assertTrue(jw["stages"]["stage5_exif_p3_10of10"]["pass"])
            self.assertEqual((jw["stages"]["stage5_exif_p3_10of10"]["metrics"]["p3_count"], jw["stages"]["stage5_exif_p3_10of10"]["metrics"]["mean_exif_score_10"]), (4, 10.0))
            self.assertTrue(any("65.0mm" in w for w in jw["warnings"]))
            self.assertEqual(jw["stages"]["stage4a_seq69_7of7"]["metrics"]["ofe_cdm"], "700/701r 80/84d")
            self.assertEqual(jw["stages"]["stage4a_seq69_7of7"]["metrics"]["ipe_cdm"], "831/834r 137/139d")
            self.assertTrue(jw["platform_context"]["com6_strict_p1"]["pass"])
            self.assertTrue(jw["platform_context"]["gpu_live"]["pass"])

    def test_34_wave52_numpy_vs_stdlib_exact_hard_metric_determinism(self) -> None:
        # 1) Synthesize 256x256 NV21 pair (>96px so sliding-tile ROI auto-locator runs) with controlled blur/clip/chroma shift.
        #    Verify NumPy backend and pure-Python stdlib backend (`eiq.np = None`) produce 100.000% identical metrics & ROI box!
        w_sz, h_sz = 256, 256
        ref_nv = sp5._make_synthetic_nv21_bytes(w_sz, h_sz)
        cand_nv = sp5._make_synthetic_nv21_bytes(w_sz, h_sz, corner_u_bias=6.0, shadow_y_lift=4.0, shadow_noise_amp=0.5)
        r_default = sp5.evaluate_nv12_pair(ref_nv, cand_nv, width=w_sz, height=h_sz, ref_fmt="nv21", cand_fmt="nv21", subsample=1, center_crop_px=0)
        hm_a = r_default["hard_metrics_raw"]

        orig_np = eiq.np
        try:
            eiq.np = None
            r_stdlib = sp5.evaluate_nv12_pair(ref_nv, cand_nv, width=w_sz, height=h_sz, ref_fmt="nv21", cand_fmt="nv21", subsample=1, center_crop_px=0)
        finally:
            eiq.np = orig_np
        hm_b = r_stdlib["hard_metrics_raw"]
        self.assertEqual(r_stdlib["math_backend"], "stdlib")
        for k in (
            "ssim", "delta_e00_neutral", "delta_e00_shadow", "delta_e00_max",
            "white_text_clip_253_ref_pct", "white_text_clip_253_cand_pct", "white_text_clip_diff_pct",
            "stroke_contrast_ratio", "sharpness_ratio", "dark_noise_ratio", "white_text_roi_box",
        ):
            self.assertEqual(hm_a[k], hm_b[k], f"NumPy vs stdlib mismatch on {k}: {hm_a[k]} vs {hm_b[k]}")

        # Also prove CLI invariance across --preset / --scene-id flags on identical NV21 files
        with tempfile.TemporaryDirectory(prefix="test_w52_det_") as td:
            tdp = pathlib.Path(td)
            p_r, p_c = tdp / "r.nv21", tdp / "c.nv21"
            p_r.write_bytes(ref_nv)
            p_c.write_bytes(cand_nv)
            j1 = json.loads(subprocess.run(
                [sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"), "--seq69-replay", "--ref-nv12", str(p_r), "--cand-nv12", str(p_c), "--width", str(w_sz), "--height", str(h_sz), "--subsample", "1", "--center-crop", "0", "--json"],
                capture_output=True, text=True, check=True,
            ).stdout)["nv12_parity"]["hard_metrics_raw"]
            j2 = json.loads(subprocess.run(
                [sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"), "--seq69-replay", "--preset", "mfsr5f", "--scene-id", "mfsr_5f_hq_same_raw_replay", "--ref-nv12", str(p_r), "--cand-nv12", str(p_c), "--width", str(w_sz), "--height", str(h_sz), "--subsample", "1", "--center-crop", "0", "--json"],
                capture_output=True, text=True, check=True,
            ).stdout)["nv12_parity"]["hard_metrics_raw"]
            self.assertEqual(j1, j2)

        # 2) Real-silicon w32 seq69 7/7 ALL-GREEN milestone (53.133 dB) + mfsr5f determinism (Windows real files, 0 skips)
        gt = pathlib.Path(r"L:\hakios-artifacts\nx789j\slotb_gt\20261205_103431_S2_v19_cdm")
        w32 = pathlib.Path(r"C:\Users\lcc\.gemini\antigravity\brain\299eb0a9-eaa1-4397-a5de-29e7587285f0\scratch\cam_parity_w32_live")
        if (gt / "ebpf_mfnr" / "io_ipe_p71_00a70092.bin").is_file() and (w32 / "seq69" / "w32_seq69_out.nv21").is_file():
            r69 = sp5.evaluate_seq69_replay(
                gt / "ebpf_mfnr" / "io_ipe_p71_00a70092.bin",
                w32 / "seq69" / "w32_seq69_out.nv21",
                width=4096, height=3072, ref_fmt="nv21", cand_fmt="auto", subsample=2, center_crop_px=1024,
                golden_manifest_path=gt / "eea_cdm_golden_manifest.json",
                ebpf_dir=gt / "ebpf_mfnr",
                ios_cdm_path=w32 / "seq69" / "w32_seq69_cdm.tar",
            )
            self.assertEqual(r69["verdict"], "PASS")
            self.assertTrue(r69["overall_pass"])
            self.assertGreater(r69["nv12_parity"]["y_psnr_db"], 53.0)
            hv69 = r69["nv12_parity"]["hard_metrics"]["values"]
            self.assertGreaterEqual(hv69["ssim"], 0.996)
            self.assertLess(hv69["delta_e00_max"], 1.0)
            self.assertEqual(hv69["white_text_clip_diff_pct"], 0.0)
            self.assertEqual(r69["cdm_diff"]["total_unmapped"], 0)
            self.assertEqual((r69["cdm_diff"]["ofe"]["dmis_matched"], r69["cdm_diff"]["ofe"]["dmis_total"]), (80, 84))
            self.assertEqual((r69["cdm_diff"]["ipe"]["dmis_matched"], r69["cdm_diff"]["ipe"]["dmis_total"]), (137, 139))

    def test_35_wave52_v58w32_milestone_baseline_and_master_summary_stage2_3a(self) -> None:
        # 1) verify_cam_live.py --offline-fixture v58-wave32-live milestone PASS
        r_v32 = subprocess.run(
            [sys.executable, str(THIS_DIR / "verify_cam_live.py"), "--offline-fixture", "v58-wave32-live"],
            capture_output=True, text=True,
        )
        self.assertEqual(r_v32.returncode, 0, r_v32.stdout + r_v32.stderr)
        j32 = json.loads(r_v32.stdout)
        self.assertEqual((j32["verdict"], j32["checks_failed"]), ("PASS", 0))
        self.assertTrue(j32["stock_so_enforced"])
        self.assertFalse(j32["ois_flagged"])
        st32 = j32["parsed"]["stats"]
        self.assertEqual((st32["live_frames"], st32["pd_frames"], st32["exp_delay"]), (1223, 602, 2))
        self.assertEqual((st32["ois_mode"], st32["ois_st"], st32["vcm_sync"]), (1, "active", 1))

        # 2) --master-summary Stage 2 3A: (a) --stage2-3a-json ref/cand diff (<1% PASS, >=1% FAIL), (b) cam3ad.log fallback
        s12 = vcl.run_offline_suite("v58-wave32-live")
        s3 = {
            "schema": m3u.CAM_M3_UDC_SCHEMA, "verdict": "PASS", "overall_pass": True,
            "checks_passed": 12, "checks_failed": 0, "stock_so_enforced": True,
            "ois_closed_loop_verified": True, "udc_zero_jetsam_neg6": True,
            "peak_rss_kb": 289587, "max_m3_svm_live_kb": 0, "max_m3_svm_peak_kb": 41856, "m3_zero_svm_leak_flag_ok": True,
        }
        s4a = {
            "schema": sp5.STOCK_PARITY_5STAGE_SCHEMA, "verdict": "PASS", "overall_pass": True, "stock_so_enforced": True,
            "checks_passed": 7, "checks_failed": 0,
            "nv12_parity": {"y_psnr_db": 53.133, "hard_metrics": {"overall_pass": True, "checks": [{"name": "c", "pass": True}] * 6, "values": {"ssim": 0.9966, "delta_e00_neutral": 0.559, "delta_e00_shadow": 0.923, "white_text_clip_diff_pct": 0.0, "stroke_contrast_ratio": 1.0009, "sharpness_ratio": 1.0115, "dark_noise_ratio": 1.0106}}},
        }
        s5 = {
            "mode": "exif_audit", "file_count": 4, "passed_count": 4, "failed_count": 0, "require_p3": True,
            "mean_exif_score_10": 10.0, "overall_pass": True,
            "files": [
                {"filename": "1x.HEIC", "focal_length_mm": 5.43, "focal_length_35mm": 24.0, "f_number": 1.88, "is_display_p3": True, "exif_score_10": 10.0},
                {"filename": "05x.HEIC", "focal_length_mm": 2.09, "focal_length_35mm": 14.0, "f_number": 2.2, "is_display_p3": True, "exif_score_10": 10.0},
                {"filename": "2x.HEIC", "focal_length_mm": 5.43, "focal_length_35mm": 48.0, "f_number": 1.88, "is_display_p3": True, "exif_score_10": 10.0},
                {"filename": "udc.HEIC", "focal_length_mm": 3.22, "focal_length_35mm": 26.0, "f_number": 2.0, "is_display_p3": True, "exif_score_10": 10.0},
            ],
        }
        # Fallback from cam3ad.log -> populates wb/cct/lux/drc + eeprom_lsc_src
        log_3a = (
            "[cam3ad_m4] OV50E40 EEPROM LSC17x13 active src=kernel_ioctl hash=0x13a34f2634b1a3e2 ctr=[1023,1023,1023,1023]\n"
            "cam3ad: M4_RENDER_STILL shot=#1 sid=1 tl=1 eep_lsc=1 status=0 3a(lux=357.0 cct=4428 g=3.82 drc=1.00 wb=2.238/2.053) rss=90928KB\n"
        )
        r_fb = sp5.evaluate_master_summary(stage12=s12, stage3=s3, stage4a=s4a, stage4b=s4a, stage5=s5, cam3ad_log=log_3a, strict_focal_35mm=True)
        self.assertTrue(r_fb["overall_pass"])
        m12 = r_fb["stages"]["stage12_cam_stats_3a"]["metrics"]
        self.assertEqual(m12["three_a_source"], "cam3ad_log")
        self.assertEqual((m12["three_a_observed"]["cct"], m12["three_a_observed"]["r_gain"], m12["eeprom_lsc_src"]), (4428.0, 2.238, "kernel_ioctl"))
        md_fb = sp5.render_master_summary_markdown(r_fb)
        self.assertIn("3a=wb(2.238/2.053) cct=4428K lux=357.0 drc=1.00 eep_lsc=kernel_ioctl", md_fb)
        self.assertNotIn("3a_max=n/a", md_fb)

        # CLI --stage2-3a-json with <1% PASS and >=1% FAIL
        with tempfile.TemporaryDirectory(prefix="test_w52_s23a_") as td:
            tdp = pathlib.Path(td)
            for fn, obj in (("s12.json", s12), ("s3.json", s3), ("s4a.json", s4a), ("s4b.json", s4a), ("s5.json", s5)):
                (tdp / fn).write_text(json.dumps(obj) + "\n", encoding="utf-8", newline="\n")
            p_3a_ok = tdp / "3a_ok.json"
            p_3a_bad = tdp / "3a_bad.json"
            p_3a_ok.write_text(json.dumps({"ref": {"awb_r_gain": 2.090, "awb_b_gain": 2.122, "awb_cct_trigger": 4385.0, "drc_gain_trigger": 1.015}, "cand": {"r_gain": 2.095, "b_gain": 2.125, "cct": 4390.0, "adrc": 1.016}}) + "\n", encoding="utf-8", newline="\n")
            p_3a_bad.write_text(json.dumps({"ref": {"r_gain": 2.090, "b_gain": 2.122, "cct": 4385.0, "adrc": 1.015}, "cand": {"r_gain": 2.150, "b_gain": 2.125, "cct": 4390.0, "adrc": 1.016}}) + "\n", encoding="utf-8", newline="\n")
            r_cli_ok = subprocess.run(
                [sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"), "--master-summary", "--stage12-json", str(tdp / "s12.json"), "--stage2-3a-json", str(p_3a_ok), "--stage3-json", str(tdp / "s3.json"), "--stage4a-json", str(tdp / "s4a.json"), "--stage4b-json", str(tdp / "s4b.json"), "--stage5-json", str(tdp / "s5.json"), "--strict-focal-35mm", "--fail-on-regression", "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_cli_ok.returncode, 0, r_cli_ok.stdout + r_cli_ok.stderr)
            jok = json.loads(r_cli_ok.stdout)
            self.assertLess(jok["stages"]["stage12_cam_stats_3a"]["metrics"]["max_3a_drift_pct"], 0.3)
            r_cli_bad = subprocess.run(
                [sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"), "--master-summary", "--stage12-json", str(tdp / "s12.json"), "--stage2-3a-json", str(p_3a_bad), "--stage3-json", str(tdp / "s3.json"), "--stage4a-json", str(tdp / "s4a.json"), "--stage4b-json", str(tdp / "s4b.json"), "--stage5-json", str(tdp / "s5.json"), "--fail-on-regression", "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_cli_bad.returncode, 2)

        # 3) Real-silicon cam_parity_w32_live --master-summary --master-dir --strict-focal-35mm (Windows real files, 0 skips)
        w32 = pathlib.Path(r"C:\Users\lcc\.gemini\antigravity\brain\299eb0a9-eaa1-4397-a5de-29e7587285f0\scratch\cam_parity_w32_live")
        if w32.is_dir() and (w32 / "seq69" / "seq69_w32_parity.json").is_file():
            r_w32 = subprocess.run(
                [sys.executable, str(THIS_DIR / "run_stock_parity_5stage.py"), "--master-summary", "--master-dir", str(w32), "--strict-focal-35mm", "--fail-on-regression", "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(r_w32.returncode, 2)
            jw = json.loads(r_w32.stdout)
            self.assertEqual((jw["stages_passed"], jw["stages_total"]), (3, 5))
            self.assertTrue(jw["stages"]["stage12_cam_stats_3a"]["pass"])
            self.assertEqual(jw["stages"]["stage12_cam_stats_3a"]["metrics"]["three_a_source"], "cam3ad_log")
            self.assertEqual(jw["stages"]["stage12_cam_stats_3a"]["metrics"]["three_a_observed"]["cct"], 4421.0)
            self.assertEqual(jw["stages"]["stage3_m3_udc_12of12"]["metrics"]["checks"], "11/12")
            self.assertTrue(jw["stages"]["stage3_m3_udc_12of12"]["metrics"]["stock_so_enforced"])
            self.assertTrue(jw["stages"]["stage4a_seq69_7of7"]["pass"])
            self.assertGreater(jw["stages"]["stage4a_seq69_7of7"]["metrics"]["y_psnr_db"], 53.0)
            self.assertTrue(jw["stages"]["stage5_exif_p3_10of10"]["pass"])
            self.assertEqual(jw["warnings"], [])
            self.assertTrue(jw["platform_context"]["com6_strict_p1"]["pass"])
            self.assertTrue(jw["platform_context"]["gpu_live"]["pass"])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestCom6ForensicsAndM3UdcHost)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    if not res.wasSuccessful():
        raise SystemExit(1)
    print("TEST_COM6_FORENSICS_HOST_PASS")
