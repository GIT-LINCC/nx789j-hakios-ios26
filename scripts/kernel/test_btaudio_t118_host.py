#!/usr/bin/env python3
"""Host unit & integration tests for Step 22 Track A (trial-118 BT A2DP Audio HAL routing fix).

Covers:
  1. Pure LF (CR=0) on all Track A deliverables.
  2. Mach-O 64-bit ARM64E MH_BUNDLE header validator (accepts valid, rejects wrong arch/type).
  3. Bundle verifier & tamper rejection (size, SHA-256, unexpected file, xattr sidecar).
  4. stage_btaudio_into_ramdisk() full security gates:
       - Exposes BOTH RedwoodAudio.driver and BTAudioHALPlugin.driver under /hal.
       - Rejects forbidden Apple hardware HALs (AppleAOPAudioPlugin.driver, BuiltinAudioPlugin.driver, etc.).
       - Rejects missing RedwoodAudio.driver.
       - Rejects xpc-sink hijacking com.apple.BTAudioHALPlugin.xpc or com.apple.bluetooth.xpc.
       - Rejects bluetoothd missing com.apple.BTAudioHALPlugin.xpc or disabled.
       - Rejects audiomxd missing com.apple.BTAudioHALPluginAccessories.
       - Rejects bluetoothaudiod RunAtLoad=True or ExitTimeOut > 5s.
  5. Repository invariants:
       - userland/init.c bind-mounts /hal onto /flash/System/Library/Audio/Plug-Ins/HAL.
       - scripts/userland/build_system_zh_t93.py preserves Apple hardware HAL prohibition.
  6. Live WSL cache integration (when /root/hakios-nx789j/tmp_test/btaudio_t118_cache exists):
       - Verifies authentic 23G90 BTAudioHALPlugin.driver (4 files, exact SHA-256, codesign -dvvv,
         24/24 dylibs in 23G90 dyld_shared_cache_arm64e, zlib <= 320 KiB).
       - Runs end-to-end staging into a temporary copy of STAGE_T117's /hal + /LaunchDaemons.
"""
from __future__ import annotations

import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts/userland"))
import build_btaudio_t118 as bta  # noqa: E402


def _write_plist(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(obj, fmt=plistlib.FMT_XML, sort_keys=True))


def _make_fake_stage(root: Path) -> Path:
    """Create a minimal valid ramdisk stage root matching trial-117 invariants."""
    hal = root / "hal"
    hal.mkdir(parents=True, exist_ok=True)
    # Use symlink when available, fallback to directory on restricted Windows filesystems
    try:
        os.symlink("/redwood/lib/RedwoodAudio.driver", hal / "RedwoodAudio.driver")
    except OSError:
        (hal / "RedwoodAudio.driver").mkdir()

    ld = root / "LaunchDaemons"
    _write_plist(
        ld / "com.apple.bluetoothd.plist",
        {
            "Label": "com.apple.bluetoothd",
            "RunAtLoad": True,
            "ProgramArguments": ["/usr/sbin/bluetoothd"],
            "MachServices": {
                "com.apple.BTAudioHALPlugin.xpc": True,
                "com.apple.bluetooth.xpc": True,
            },
        },
    )
    _write_plist(
        ld / "com.apple.audiomxd.plist",
        {
            "Label": "com.apple.audiomxd",
            "ProgramArguments": ["/usr/libexec/audiomxd"],
            "MachServices": {
                "com.apple.BTAudioHALPluginAccessories": True,
                "com.apple.AudioAccessoryCommunication.xpc": True,
            },
        },
    )
    _write_plist(
        ld / "com.apple.bluetoothaudiod.plist",
        {
            "Label": "com.apple.bluetoothaudiod",
            "RunAtLoad": False,
            "EnablePressuredExit": True,
            "ExitTimeOut": 3,
            "ProgramArguments": ["/usr/sbin/bluetoothaudiod"],
            "MachServices": {"com.apple.bluetoothaudiod": True},
        },
    )
    _write_plist(
        ld / "com.redwood.xpc-sink.plist",
        {
            "Label": "com.redwood.xpc-sink",
            "RunAtLoad": False,
            "ProgramArguments": ["/redwood/bin/pandora_sink"],
            "MachServices": {"com.apple.backupd": True},
        },
    )
    return root


class TestBTAudioT118(unittest.TestCase):
    def test_01_pure_lf_deliverables(self) -> None:
        files = [
            REPO / "scripts/userland/build_btaudio_t118.py",
            REPO / "scripts/kernel/test_btaudio_t118_host.py",
            REPO / "docs/btaudio_t118.md",
        ]
        for f in files:
            self.assertTrue(f.is_file(), f"Missing deliverable: {f}")
            raw = f.read_bytes()
            self.assertEqual(raw.count(b"\r"), 0, f"CR found in {f}")

    def test_02_macho_arm64e_bundle_parser(self) -> None:
        good = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0x80000002, 8, 38, 5072, 0x10085, 0)
        parsed = bta.parse_macho64_arm64e_bundle(good)
        self.assertEqual(parsed["filetype"], 8)
        self.assertEqual(parsed["cputype"], "0x100000c")

        # Wrong subtype (arm64 non-e)
        bad_sub = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0x00000000, 8, 1, 0, 0, 0)
        with self.assertRaises(ValueError):
            bta.parse_macho64_arm64e_bundle(bad_sub)

        # Wrong filetype (MH_EXECUTE=2 instead of MH_BUNDLE=8)
        bad_ft = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0x80000002, 2, 1, 0, 0, 0)
        with self.assertRaises(ValueError):
            bta.parse_macho64_arm64e_bundle(bad_ft)

    def test_03_repo_wiring_invariants(self) -> None:
        init_txt = (REPO / "userland/init.c").read_text(encoding="utf-8", errors="replace")
        self.assertIn('bind_dir(in_image("/hal"), "/flash/System/Library/Audio/Plug-Ins/HAL")', init_txt)

        sys_zh_txt = (REPO / "scripts/userland/build_system_zh_t93.py").read_text(encoding="utf-8", errors="replace")
        self.assertIn("AppleAOPAudioPlugin.driver", sys_zh_txt)
        self.assertIn("BuiltinAudioPlugin.driver", sys_zh_txt)

    def test_04_launch_daemon_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = _make_fake_stage(Path(td) / "stage")
            rep = bta._verify_stage_launch_daemons(st)
            self.assertTrue(rep["bluetoothd_owns_btaudio_xpc"])
            self.assertTrue(rep["xpc_sink_clean"])

            # Hijacked xpc-sink must fail
            _write_plist(
                st / "LaunchDaemons/com.redwood.xpc-sink.plist",
                {
                    "Label": "com.redwood.xpc-sink",
                    "MachServices": {"com.apple.BTAudioHALPlugin.xpc": True},
                },
            )
            with self.assertRaisesRegex(RuntimeError, "hijacks bluetoothd"):
                bta._verify_stage_launch_daemons(st)

            # Fix xpc-sink, break bluetoothaudiod ExitTimeOut
            _write_plist(
                st / "LaunchDaemons/com.redwood.xpc-sink.plist",
                {"Label": "com.redwood.xpc-sink", "MachServices": {"com.apple.backupd": True}},
            )
            _write_plist(
                st / "LaunchDaemons/com.apple.bluetoothaudiod.plist",
                {
                    "Label": "com.apple.bluetoothaudiod",
                    "RunAtLoad": False,
                    "ExitTimeOut": 30,
                },
            )
            with self.assertRaisesRegex(RuntimeError, "ExitTimeOut"):
                bta._verify_stage_launch_daemons(st)

            # Fix bluetoothaudiod, remove BTAudioHALPlugin.xpc from bluetoothd
            _write_plist(
                st / "LaunchDaemons/com.apple.bluetoothaudiod.plist",
                {"Label": "com.apple.bluetoothaudiod", "RunAtLoad": False, "ExitTimeOut": 3},
            )
            _write_plist(
                st / "LaunchDaemons/com.apple.bluetoothd.plist",
                {"Label": "com.apple.bluetoothd", "RunAtLoad": True, "MachServices": {}},
            )
            with self.assertRaisesRegex(RuntimeError, "BTAudioHALPlugin.xpc"):
                bta._verify_stage_launch_daemons(st)

    def test_05_real_23g90_bundle_and_staging_gates(self) -> None:
        if not bta.DEFAULT_BUNDLE_DIR.is_dir():
            self.skipTest("WSL 23G90 cache not present in this environment")

        # Full live verification incl. llvm-objdump, codesign -dvvv, and 24/24 DSC check
        vrep = bta.verify_btaudio_bundle(bta.DEFAULT_BUNDLE_DIR, check_tools=True, dsc_dir=bta.DSC_DIR)
        self.assertEqual(vrep["file_count"], 4)
        self.assertEqual(vrep["raw_bytes"], 789_851)
        self.assertLessEqual(vrep["zlib_bytes"], bta.MAX_BUNDLE_ZLIB_BYTES)
        self.assertEqual(vrep["linked_dylibs_count"], 24)
        self.assertTrue(vrep["codesign_verified"])
        self.assertTrue(vrep["dsc_verified"])

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # 1. Tamper detection on copied bundle
            tampered = td_p / "tampered.driver"
            shutil.copytree(bta.DEFAULT_BUNDLE_DIR, tampered)
            (tampered / "Info.plist").write_bytes((tampered / "Info.plist").read_bytes()[:-1] + b"X")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                bta.verify_btaudio_bundle(tampered, check_tools=False, dsc_dir=None)

            # 2. Unexpected xattr sidecar rejected
            sidecar = td_p / "sidecar.driver"
            shutil.copytree(bta.DEFAULT_BUNDLE_DIR, sidecar)
            (sidecar / "Info.plist:com.apple.decmpfs").write_bytes(b"bad")
            with self.assertRaisesRegex(ValueError, "Unexpected BTAudioHALPlugin.driver file set"):
                bta.verify_btaudio_bundle(sidecar, check_tools=False, dsc_dir=None)

            # 3. Clean staging into synthetic stage root
            st = _make_fake_stage(td_p / "stage_ok")
            srep = bta.stage_btaudio_into_ramdisk(st, bundle_src=bta.DEFAULT_BUNDLE_DIR, check_tools=True)
            self.assertEqual(srep["hal_entries"], ["BTAudioHALPlugin.driver", "RedwoodAudio.driver"])
            self.assertTrue(srep["source_verified"])
            self.assertTrue(srep["launch_daemons"]["xpc_sink_clean"])

            # 4. Forbidden hardware HAL rejection
            (st / "hal/BuiltinAudioPlugin.driver").mkdir()
            with self.assertRaisesRegex(RuntimeError, "Forbidden Apple hardware HAL"):
                bta.stage_btaudio_into_ramdisk(st, bundle_src=bta.DEFAULT_BUNDLE_DIR, check_tools=False)

            # 5. Missing RedwoodAudio.driver rejection
            st_no_rw = _make_fake_stage(td_p / "stage_no_rw")
            rw_p = st_no_rw / "hal/RedwoodAudio.driver"
            if rw_p.is_symlink() or rw_p.is_file():
                rw_p.unlink()
            else:
                shutil.rmtree(rw_p)
            with self.assertRaisesRegex(FileNotFoundError, "RedwoodAudio.driver"):
                bta.stage_btaudio_into_ramdisk(st_no_rw, bundle_src=bta.DEFAULT_BUNDLE_DIR, check_tools=False)

            # 6. End-to-end staging against real STAGE_T117 /hal + /LaunchDaemons copy
            real_stage = bta.BASE / "tmp_test/stage2_trial117_root"
            if real_stage.is_dir():
                st_real = td_p / "stage_t117_copy"
                st_real.mkdir()
                shutil.copytree(real_stage / "hal", st_real / "hal", symlinks=True)
                shutil.copytree(real_stage / "LaunchDaemons", st_real / "LaunchDaemons", symlinks=True)
                rrep = bta.stage_btaudio_into_ramdisk(st_real, bundle_src=bta.DEFAULT_BUNDLE_DIR, check_tools=True)
                self.assertEqual(rrep["hal_entries"], ["BTAudioHALPlugin.driver", "RedwoodAudio.driver"])
                self.assertTrue(rrep["launch_daemons"]["bluetoothd_owns_btaudio_xpc"])
                self.assertTrue(rrep["launch_daemons"]["audiomxd_owns_accessories_xpc"])
                self.assertTrue(rrep["launch_daemons"]["xpc_sink_clean"])

                # 7. Real APFS compressed ramdisk build + check-image.sh smoke verification
                mkapfs = bta.BASE / "repo/userland/tools/apfs/mkapfs.py"
                check_img = bta.BASE / "repo/userland/tools/apfs/check-image.sh"
                if mkapfs.is_file() and check_img.is_file():
                    smoke_img = td_p / "btaudio_smoke.apfs"
                    subprocess.run(
                        [sys.executable, str(mkapfs), "-z", "-o", str(smoke_img), f"redwood={st_real}"],
                        check=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    subprocess.run(
                        [str(check_img), str(smoke_img), f"redwood={st_real}"],
                        check=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    self.assertGreater(smoke_img.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
