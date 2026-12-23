#!/usr/bin/env python3
"""Compile universal (arm64 + arm64e USR00) RedwoodFPSMeter.dylib and package rootless .deb."""
import gzip
import hashlib
import io
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

BASE = Path("/root/hakios-nx789j")
IOS_SDK = BASE / "sdk/iPhoneOS.sdk"
SRC_M = Path(__file__).resolve().parents[2] / "userland/tweak_fpsmeter.m"
OUT_DIR = Path(os.environ.get("FPSMETER_OUT_DIR", BASE / "tmp_test/fpsmeter"))
OUT_DEB = OUT_DIR / "com.redwood.fpsmeter_1.0.1_iphoneos-arm64.deb"

BUILD_ENV = os.environ.copy()
BUILD_ENV["PATH"] = f"{BASE}/clang-bin:{BASE}/host-bin:/opt/unixnu-linux/bin:" + BUILD_ENV.get("PATH", "")


def make_ar_member(name: str, data: bytes, mtime: int) -> bytes:
    header = (
        f"{name:<16}"
        f"{mtime:<12}"
        f"{0:<6}"
        f"{0:<6}"
        f"{'100644':<8}"
        f"{len(data):<10}"
        "`\n"
    ).encode("ascii")
    assert len(header) == 60, len(header)
    pad = b"\n" if (len(data) % 2) == 1 else b""
    return header + data + pad


def make_tar_gz(entries) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=1764200000) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for arcname, mode, is_dir, data in entries:
                ti = tarfile.TarInfo(name=arcname)
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "wheel"
                ti.mtime = 1764200000
                ti.mode = mode
                if is_dir:
                    ti.type = tarfile.DIRTYPE
                    ti.size = 0
                    tf.addfile(ti)
                else:
                    ti.type = tarfile.REGTYPE
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    dylib_out = OUT_DIR / "RedwoodFPSMeter.dylib"

    with tempfile.TemporaryDirectory(prefix="fpsmeter_build_") as td:
        td_path = Path(td)
        slices = []
        for arch in ("arm64", "arm64e"):
            sl = td_path / f"RedwoodFPSMeter_{arch}.dylib"
            cmd = [
                "xnu-clang",
                "-arch", arch,
                "-isysroot", str(IOS_SDK),
                "-miphoneos-version-min=17.0",
                "-Os", "-fobjc-arc", "-fblocks", "-dynamiclib",
                "-Wall", "-Wextra", "-Werror",
                "-install_name", "/var/jb/usr/lib/TweakInject/RedwoodFPSMeter.dylib",
                "-framework", "Foundation",
                "-framework", "UIKit",
                "-framework", "QuartzCore",
                "-framework", "CoreGraphics",
                "-lobjc",
                "-o", str(sl),
                str(SRC_M),
            ]
            subprocess.run(cmd, env=BUILD_ENV, check=True)
            subprocess.run(["codesign", "-f", "-s", "-", str(sl)], env=BUILD_ENV, check=True)
            subprocess.run(["codesign", "-v", str(sl)], env=BUILD_ENV, check=True)
            slices.append(sl)

        lipo_bin = (
            shutil.which("lipo", path=BUILD_ENV["PATH"])
            or shutil.which("llvm-lipo", path=BUILD_ENV["PATH"])
            or next(
                (str(p) for root in (Path("/opt/unixnu-linux"), BASE) for p in root.rglob("*lipo*") if p.is_file() and os.access(p, os.X_OK)),
                None,
            )
        )
        assert lipo_bin, "Missing lipo/llvm-lipo in toolchain"
        subprocess.run([lipo_bin, "-create", str(slices[0]), str(slices[1]), "-output", str(dylib_out)],
                       env=BUILD_ENV, check=True)
        os.chmod(dylib_out, 0o755)
        file_out = subprocess.run(["file", str(dylib_out)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout.strip()
        print("DYLIB:", file_out)

    dylib_bytes = dylib_out.read_bytes()
    filter_plist = plistlib.dumps(
        {"Filter": {"Bundles": ["com.apple.springboard"]}},
        fmt=plistlib.FMT_XML,
    )

    prefs_plist = plistlib.dumps(
        {
            "entry": {
                "bundle": "Preferences",
                "cell": "PSLinkCell",
                "detail": "PSListController",
                "isController": True,
                "label": "实时刷新率",
            },
            "title": "实时刷新率",
            "items": [
                {
                    "cell": "PSGroupCell",
                    "label": "屏幕角标显示",
                    "footerText": "FPS 和纯数字统计系统合成后的出帧率，包含屏幕叠层。Hz 显示桌面刷新回调频率。旧内核缺少出帧计数时自动显示 Hz。息屏自动暂停。",
                },
                {
                    "cell": "PSSwitchCell",
                    "default": True,
                    "defaults": "com.redwood.fpsmeter",
                    "key": "enabled",
                    "label": "显示实时刷新率",
                    "PostNotification": "com.redwood.fpsmeter/reload",
                },
                {
                    "cell": "PSLinkListCell",
                    "detail": "PSListItemsController",
                    "default": 0,
                    "defaults": "com.redwood.fpsmeter",
                    "key": "corner",
                    "label": "显示位置",
                    "validTitles": [
                        "右上角（状态栏外侧·推荐）",
                        "左上角（状态栏下方）",
                        "右上角（状态栏下方）",
                        "右下角",
                        "左下角",
                    ],
                    "validValues": [0, 1, 2, 3, 4],
                    "PostNotification": "com.redwood.fpsmeter/reload",
                },
                {
                    "cell": "PSLinkListCell",
                    "detail": "PSListItemsController",
                    "default": 1,
                    "defaults": "com.redwood.fpsmeter",
                    "key": "format",
                    "label": "显示格式",
                    "validTitles": ["刷新回调 (Hz)", "合成帧率 (FPS)", "合成帧率 (纯数字)"],
                    "validValues": [0, 1, 2],
                    "PostNotification": "com.redwood.fpsmeter/reload",
                },
            ],
        },
        fmt=plistlib.FMT_XML,
    )

    installed_kb = max(1, (len(dylib_bytes) + len(filter_plist) + len(prefs_plist) + 1023) // 1024)
    control_text = (
        "Package: com.redwood.fpsmeter\n"
        "Name: 实时刷新率 (FPSMeter)\n"
        "Version: 1.0.1\n"
        "Architecture: iphoneos-arm64\n"
        "Description: 在屏幕角落实时显示刷新率/帧率（原生适配 iOS 26 120Hz，支持在「设置」中切换开关、四角位置与格式，息屏自动零耗电）。\n"
        "Maintainer: NX789J-iOS26\n"
        "Author: NX789J-iOS26\n"
        "Section: Tweaks\n"
        "Depends: ellekit (>= 1.0)\n"
        f"Installed-Size: {installed_kb}\n"
    ).encode("utf-8")

    control_tar_gz = make_tar_gz([
        ("./", 0o755, True, b""),
        ("./control", 0o644, False, control_text),
    ])

    data_tar_gz = make_tar_gz([
        ("./", 0o755, True, b""),
        ("./var/", 0o755, True, b""),
        ("./var/jb/", 0o755, True, b""),
        ("./var/jb/usr/", 0o755, True, b""),
        ("./var/jb/usr/lib/", 0o755, True, b""),
        ("./var/jb/usr/lib/TweakInject/", 0o755, True, b""),
        ("./var/jb/usr/lib/TweakInject/RedwoodFPSMeter.dylib", 0o755, False, dylib_bytes),
        ("./var/jb/usr/lib/TweakInject/RedwoodFPSMeter.plist", 0o644, False, filter_plist),
        ("./var/jb/Library/", 0o755, True, b""),
        ("./var/jb/Library/PreferenceLoader/", 0o755, True, b""),
        ("./var/jb/Library/PreferenceLoader/Preferences/", 0o755, True, b""),
        ("./var/jb/Library/PreferenceLoader/Preferences/RedwoodFPSMeter.plist", 0o644, False, prefs_plist),
    ])

    now = int(time.time())
    deb_bytes = (
        b"!<arch>\n"
        + make_ar_member("debian-binary", b"2.0\n", now)
        + make_ar_member("control.tar.gz", control_tar_gz, now)
        + make_ar_member("data.tar.gz", data_tar_gz, now)
    )
    OUT_DEB.write_bytes(deb_bytes)
    sha = hashlib.sha256(deb_bytes).hexdigest()
    print(f"DEB_OK path={OUT_DEB} size={len(deb_bytes)} dylib={len(dylib_bytes)} sha256={sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
