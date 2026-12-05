#!/usr/bin/env python3
"""Build native iOS 26.6.2 (23G90) Control Center cooling fan module for NX789J.

Produces:
  1. RedwoodFanModule.bundle/ (native ControlCenterUIKit MH_BUNDLE, universal arm64 + arm64e)
       - RedwoodFanModule (Mach-O bundle, signed per-slice + universal)
       - Info.plist (with CCUISettingsIconDescriptor & NSPrincipalClass)
       - InfoPlist.loctable (bplist, en + zh_CN + zh_HK + zh_TW)
       - en.lproj/InfoPlist.strings & zh_CN.lproj/InfoPlist.strings (bplist fallback)
  2. RedwoodCCFanSupport.dylib + RedwoodCCFanSupport.plist
       - SpringBoard-only TweakInject hook (ZERO PrivateFrameworks link deps!)
  3. rw-fanctl
       - Minimal strictly-scoped setuid-root fallback helper (for v26-all zero-reboot hot-test)
  4. com.redwood.ccfan_1.0.0_iphoneos-arm64.deb (rootless .deb for Sileo / dpkg)
  5. cc_fan_hotdeploy.tar.gz (zero-reboot hot-deploy archive for v26-all + overlay input for v27)
  6. manifest.json (sizes & SHA-256 digests of all deliverables)
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

BASE_DEFAULT = Path("/root/hakios-nx789j")
OUT_DEFAULT = Path("/root/hakios-nx789j-ccfan/out")
FIXED_MTIME = 1765000000

CONTROLCENTERUIKIT_STUB_M = """\
#import <UIKit/UIKit.h>

@interface CCUIButtonModuleViewController : UIViewController
@end
@implementation CCUIButtonModuleViewController
@end

@interface CCUIMenuModuleViewController : CCUIButtonModuleViewController
@end
@implementation CCUIMenuModuleViewController
@end

@interface CCUIMenuModuleItem : NSObject
@end
@implementation CCUIMenuModuleItem
@end

@interface CCUIStatusUpdate : NSObject
@end
@implementation CCUIStatusUpdate
@end

@interface CCUIContentModuleContext : NSObject
@end
@implementation CCUIContentModuleContext
@end
"""


def make_build_env(base: Path) -> dict[str, str]:
    env = os.environ.copy()
    prefix = ":".join([
        str(base / "clang-bin"),
        str(base / "host-bin"),
        "/opt/unixnu-linux/bin",
        "/opt/unixnu-linux/CommandLineTools/usr/bin",
    ])
    env["PATH"] = prefix + ":" + env.get("PATH", "")
    return env


def run_cmd(cmd: list[str], env: dict[str, str], capture: bool = False) -> subprocess.CompletedProcess[str]:
    if capture:
        res = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"Command failed (rc={res.returncode}): {' '.join(cmd)}\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
        return res
    res = subprocess.run(cmd, env=env, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed (rc={res.returncode}): {' '.join(cmd)}")
    return res


def find_lipo(env: dict[str, str], base: Path) -> str:
    for cand in ("lipo", "llvm-lipo"):
        p = shutil.which(cand, path=env["PATH"])
        if p:
            return p
    for root in (Path("/opt/unixnu-linux"), base):
        if root.exists():
            for p in root.rglob("*lipo*"):
                if p.is_file() and os.access(p, os.X_OK):
                    return str(p)
    raise RuntimeError("Missing lipo/llvm-lipo in toolchain")


def strict_syntax_check(
    src_files: list[tuple[Path, list[str]]],
    ios_sdk: Path,
    src_dir: Path,
    env: dict[str, str],
) -> None:
    """Run raw LLVM clang with -Wall -Wextra -Werror (since xnu-clang wrapper strips -Werror)."""
    raw_clang = Path("/opt/unixnu-linux/llvm/bin/clang")
    if not raw_clang.is_file():
        print("[warn] raw llvm clang not found; skipping strict -Werror syntax pass")
        return
    for src, extra in src_files:
        cmd = [
            str(raw_clang),
            "-target", "arm64e-apple-ios17.0",
            "-isysroot", str(ios_sdk),
            "-I", str(src_dir),
            "-fsyntax-only",
            "-Wall", "-Wextra", "-Werror",
            *extra,
            str(src),
        ]
        run_cmd(cmd, env=env, capture=True)
        print(f"[strict -Werror OK] {src.name}")


def compile_universal_macho(
    out_path: Path,
    src_file: Path,
    extra_flags: list[str],
    ios_sdk: Path,
    src_dir: Path,
    env: dict[str, str],
    lipo_bin: str,
    arch_extra_flags: dict[str, list[str]] | None = None,
) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"ccfan_{out_path.name}_") as td:
        td_path = Path(td)
        slices: list[Path] = []
        for arch in ("arm64", "arm64e"):
            sl = td_path / f"{out_path.name}.{arch}"
            per_arch = arch_extra_flags.get(arch, []) if arch_extra_flags else []
            cmd = [
                "xnu-clang",
                "-arch", arch,
                "-isysroot", str(ios_sdk),
                "-miphoneos-version-min=17.0",
                "-I", str(src_dir),
                "-Os",
                "-Wall", "-Wextra",
                *extra_flags,
                *per_arch,
                "-o", str(sl),
                str(src_file),
            ]
            run_cmd(cmd, env=env)
            run_cmd(["codesign", "-f", "-s", "-", str(sl)], env=env)
            run_cmd(["codesign", "-v", str(sl)], env=env)
            slices.append(sl)

        run_cmd([lipo_bin, "-create", str(slices[0]), str(slices[1]), "-output", str(out_path)], env=env)
        os.chmod(out_path, 0o755)


def build_bundle_metadata() -> dict[str, bytes]:
    info_plist = plistlib.dumps(
        {
            "CFBundleDevelopmentRegion": "en",
            "CFBundleDisplayName": "Cooling Fan",
            "CFBundleExecutable": "RedwoodFanModule",
            "CFBundleIdentifier": "com.redwood.control-center.FanModule",
            "CFBundleInfoDictionaryVersion": "6.0",
            "CFBundleName": "RedwoodFanModule",
            "CFBundlePackageType": "BNDL",
            "CFBundleShortVersionString": "1.0",
            "CFBundleSupportedPlatforms": ["iPhoneOS"],
            "CFBundleVersion": "1",
            "DTPlatformName": "iphoneos",
            "MinimumOSVersion": "17.0",
            "NSPrincipalClass": "RWFanControlCenterModule",
            "UIDeviceFamily": [1, 2],
            "UIRequiredDeviceCapabilities": ["arm64e"],
            "CCUISettingsIconDescriptor": {
                "BackgroundColor": {
                    "SystemColorName": "systemCyanColor",
                },
                "ModuleImage": {
                    "InternalSymbolName": "fan.fill",
                    "SymbolWeight": "medium",
                },
            },
        },
        fmt=plistlib.FMT_XML,
    )

    loctable = plistlib.dumps(
        {
            "en": {"CFBundleDisplayName": "Cooling Fan"},
            "zh_CN": {"CFBundleDisplayName": "散热风扇"},
            "zh-Hans": {"CFBundleDisplayName": "散热风扇"},
            "zh_HK": {"CFBundleDisplayName": "散熱風扇"},
            "zh_TW": {"CFBundleDisplayName": "散熱風扇"},
            "LocProvenance": {
                "en": 1,
                "zh_CN": 1,
                "zh-Hans": 1,
                "zh_HK": 1,
                "zh_TW": 1,
            },
        },
        fmt=plistlib.FMT_BINARY,
    )

    en_strings = plistlib.dumps({"CFBundleDisplayName": "Cooling Fan"}, fmt=plistlib.FMT_BINARY)
    zh_strings = plistlib.dumps({"CFBundleDisplayName": "散热风扇"}, fmt=plistlib.FMT_BINARY)

    return {
        "Info.plist": info_plist,
        "InfoPlist.loctable": loctable,
        "en.lproj/InfoPlist.strings": en_strings,
        "zh_CN.lproj/InfoPlist.strings": zh_strings,
    }


def audit_macho(
    path: Path,
    env: dict[str, str],
    lipo_bin: str,
    forbid_private_frameworks: bool,
    require_libs: list[str],
    require_symbols: list[str],
) -> dict[str, str]:
    file_out = run_cmd(["file", str(path)], env=env, capture=True).stdout.strip()
    if "arm64" not in file_out or "arm64e" not in file_out:
        raise RuntimeError(f"Expected universal arm64+arm64e Mach-O for {path}, got: {file_out}")

    # Verify per-slice ad-hoc signatures (host codesign operates on thin Mach-O slices)
    with tempfile.TemporaryDirectory(prefix="ccfan_verify_") as vtd:
        for arch in ("arm64", "arm64e"):
            thin = Path(vtd) / f"{path.name}.{arch}"
            run_cmd([lipo_bin, "-thin", arch, str(path), "-output", str(thin)], env=env, capture=True)
            run_cmd(["codesign", "-v", str(thin)], env=env, capture=True)

    otool_out = run_cmd(["otool", "-L", str(path)], env=env, capture=True).stdout
    dep_lines = "\n".join(line for line in otool_out.splitlines() if line.startswith("\t"))
    if "/root/" in dep_lines or "/mnt/" in dep_lines or "/tmp/" in dep_lines:
        raise RuntimeError(f"Host build path leaked in otool -L for {path}:\n{otool_out}")
    if forbid_private_frameworks and "PrivateFrameworks" in dep_lines:
        raise RuntimeError(f"Forbidden PrivateFrameworks linkage in {path}:\n{otool_out}")
    for req in require_libs:
        if req not in dep_lines:
            raise RuntimeError(f"Missing required library {req!r} in {path}:\n{otool_out}")

    if require_symbols:
        nm_out = run_cmd(["nm", "-gU", "-arch", "arm64e", str(path)], env=env, capture=True).stdout
        for sym in require_symbols:
            if sym not in nm_out:
                raise RuntimeError(f"Missing exported arm64e symbol {sym!r} in {path}")

    print(f"[audit OK] {path.name}: {file_out.splitlines()[0]}")
    return {"file": file_out, "otool": otool_out.strip()}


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


def make_tar(entries: list[tuple[str, int, bool, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for arcname, mode, is_dir, data in entries:
            ti = tarfile.TarInfo(name=arcname)
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "wheel"
            ti.mtime = FIXED_MTIME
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


def make_tar_gz(entries: list[tuple[str, int, bool, bytes]]) -> bytes:
    raw_tar = make_tar(entries)
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=FIXED_MTIME) as gz:
        gz.write(raw_tar)
    return buf.getvalue()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Build NX789J iOS 26.6.2 Control Center fan module")
    repo_root = Path(__file__).resolve().parents[2]
    parser.add_argument("--src-dir", type=Path, default=repo_root / "userland/cc_fan")
    parser.add_argument("--out-dir", type=Path, default=OUT_DEFAULT)
    parser.add_argument("--base-dir", type=Path, default=BASE_DEFAULT)
    args = parser.parse_args()

    src_dir = args.src_dir.resolve()
    out_dir = args.out_dir.resolve()
    base_dir = args.base_dir.resolve()
    ios_sdk = base_dir / "sdk/iPhoneOS.sdk"
    if not ios_sdk.is_dir():
        raise RuntimeError(f"iPhoneOS SDK not found at {ios_sdk}")

    env = make_build_env(base_dir)
    lipo_bin = find_lipo(env, base_dir)

    fan_module_m = src_dir / "RedwoodFanModule.m"
    support_m = src_dir / "RedwoodCCFanSupport.m"
    fanctl_c = src_dir / "rw_fanctl.c"
    for p in (fan_module_m, support_m, fanctl_c, src_dir / "rw_fan_core.h"):
        if not p.is_file():
            raise RuntimeError(f"Missing required source file: {p}")

    # Step 1: Strict -Wall -Wextra -Werror syntax check on raw llvm clang
    strict_syntax_check(
        [
            (fan_module_m, ["-fobjc-arc", "-fblocks"]),
            (support_m, ["-fobjc-arc", "-fblocks"]),
            (fanctl_c, ["-std=c11"]),
        ],
        ios_sdk=ios_sdk,
        src_dir=src_dir,
        env=env,
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    bundle_dir = out_dir / "RedwoodFanModule.bundle"
    if bundle_dir.exists():
        shutil.rmtree(bundle_dir)
    bundle_dir.mkdir(parents=True, exist_ok=True)

    # Step 2: Build temporary per-arch ControlCenterUIKit link stub dylibs (install_name matches 23G90 DSC)
    with tempfile.TemporaryDirectory(prefix="ccfan_stub_") as td:
        td_path = Path(td)
        stub_m = td_path / "ControlCenterUIKitStub.m"
        stub_m.write_text(CONTROLCENTERUIKIT_STUB_M, encoding="utf-8")
        stub_by_arch: dict[str, list[str]] = {}
        for arch in ("arm64", "arm64e"):
            stub_dylib = td_path / f"libControlCenterUIKit.{arch}.dylib"
            run_cmd(
                [
                    "xnu-clang",
                    "-arch", arch,
                    "-isysroot", str(ios_sdk),
                    "-miphoneos-version-min=17.0",
                    "-dynamiclib",
                    "-compatibility_version", "1.0",
                    "-current_version", "1.0",
                    "-install_name",
                    "/System/Library/PrivateFrameworks/ControlCenterUIKit.framework/ControlCenterUIKit",
                    "-framework", "Foundation",
                    "-framework", "UIKit",
                    "-lobjc",
                    "-o", str(stub_dylib),
                    str(stub_m),
                ],
                env=env,
            )
            stub_by_arch[arch] = [str(stub_dylib)]

        bundle_bin = bundle_dir / "RedwoodFanModule"
        compile_universal_macho(
            out_path=bundle_bin,
            src_file=fan_module_m,
            extra_flags=[
                "-fobjc-arc",
                "-fblocks",
                "-bundle",
                "-framework", "Foundation",
                "-framework", "UIKit",
                "-framework", "CoreGraphics",
                "-lobjc",
            ],
            ios_sdk=ios_sdk,
            src_dir=src_dir,
            env=env,
            lipo_bin=lipo_bin,
            arch_extra_flags=stub_by_arch,
        )

    support_dylib = out_dir / "RedwoodCCFanSupport.dylib"
    compile_universal_macho(
        out_path=support_dylib,
        src_file=support_m,
        extra_flags=[
            "-fobjc-arc",
            "-fblocks",
            "-dynamiclib",
            "-install_name", "/var/jb/usr/lib/TweakInject/RedwoodCCFanSupport.dylib",
            "-framework", "Foundation",
            "-framework", "CoreFoundation",
            "-lobjc",
        ],
        ios_sdk=ios_sdk,
        src_dir=src_dir,
        env=env,
        lipo_bin=lipo_bin,
    )

    fanctl_bin = out_dir / "rw-fanctl"
    compile_universal_macho(
        out_path=fanctl_bin,
        src_file=fanctl_c,
        extra_flags=["-std=c11"],
        ios_sdk=ios_sdk,
        src_dir=src_dir,
        env=env,
        lipo_bin=lipo_bin,
    )

    # Step 3: Write bundle plist/localization resources and TweakInject filter plist
    meta_files = build_bundle_metadata()
    for rel, raw in meta_files.items():
        dst = bundle_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(raw)
        os.chmod(dst, 0o644)

    filter_plist_bytes = plistlib.dumps(
        {"Filter": {"Bundles": ["com.apple.springboard"]}},
        fmt=plistlib.FMT_XML,
    )
    filter_plist_path = out_dir / "RedwoodCCFanSupport.plist"
    filter_plist_path.write_bytes(filter_plist_bytes)
    os.chmod(filter_plist_path, 0o644)

    # Step 4: Validate all plist/loctable/strings files and audit all Mach-O binaries
    plutil = shutil.which("plutil", path=env["PATH"])
    for rel in meta_files:
        p = bundle_dir / rel
        # Parse back with Python plistlib to guarantee structural validity
        parsed = plistlib.loads(p.read_bytes())
        assert isinstance(parsed, dict) and len(parsed) > 0, f"Invalid plist: {p}"
        if plutil:
            run_cmd([plutil, "-lint", str(p)], env=env, capture=True)
    if plutil:
        run_cmd([plutil, "-lint", str(filter_plist_path)], env=env, capture=True)
    print("[plutil OK] all bundle plists & loctables valid")

    audit_bundle = audit_macho(
        bundle_bin,
        env=env,
        lipo_bin=lipo_bin,
        forbid_private_frameworks=False,
        require_libs=[
            "/System/Library/PrivateFrameworks/ControlCenterUIKit.framework/ControlCenterUIKit",
            "/System/Library/Frameworks/UIKit.framework/UIKit",
        ],
        require_symbols=[
            "_OBJC_CLASS_$_RWFanControlCenterModule",
            "_OBJC_CLASS_$_RWFanModuleViewController",
        ],
    )
    audit_support = audit_macho(
        support_dylib,
        env=env,
        lipo_bin=lipo_bin,
        forbid_private_frameworks=True,
        require_libs=["/System/Library/Frameworks/Foundation.framework/Foundation"],
        require_symbols=[],
    )
    audit_fanctl = audit_macho(
        fanctl_bin,
        env=env,
        lipo_bin=lipo_bin,
        forbid_private_frameworks=True,
        require_libs=["/usr/lib/libSystem.B.dylib"],
        require_symbols=[],
    )

    # Step 5: Build data payload entries (shared between .deb and hot-deploy .tar.gz)
    bundle_bin_bytes = bundle_bin.read_bytes()
    support_dylib_bytes = support_dylib.read_bytes()
    fanctl_bytes = fanctl_bin.read_bytes()

    data_entries: list[tuple[str, int, bool, bytes]] = [
        ("./", 0o755, True, b""),
        ("./var/", 0o755, True, b""),
        ("./var/jb/", 0o755, True, b""),
        ("./var/jb/Library/", 0o755, True, b""),
        ("./var/jb/Library/ControlCenter/", 0o755, True, b""),
        ("./var/jb/Library/ControlCenter/Bundles/", 0o755, True, b""),
        ("./var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/", 0o755, True, b""),
        ("./var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/RedwoodFanModule", 0o755, False, bundle_bin_bytes),
        ("./var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/Info.plist", 0o644, False, meta_files["Info.plist"]),
        ("./var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/InfoPlist.loctable", 0o644, False, meta_files["InfoPlist.loctable"]),
        ("./var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/en.lproj/", 0o755, True, b""),
        ("./var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/en.lproj/InfoPlist.strings", 0o644, False, meta_files["en.lproj/InfoPlist.strings"]),
        ("./var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/zh_CN.lproj/", 0o755, True, b""),
        ("./var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/zh_CN.lproj/InfoPlist.strings", 0o644, False, meta_files["zh_CN.lproj/InfoPlist.strings"]),
        ("./var/jb/usr/", 0o755, True, b""),
        ("./var/jb/usr/lib/", 0o755, True, b""),
        ("./var/jb/usr/lib/TweakInject/", 0o755, True, b""),
        ("./var/jb/usr/lib/TweakInject/RedwoodCCFanSupport.dylib", 0o755, False, support_dylib_bytes),
        ("./var/jb/usr/lib/TweakInject/RedwoodCCFanSupport.plist", 0o644, False, filter_plist_bytes),
        ("./var/jb/usr/libexec/", 0o755, True, b""),
        ("./var/jb/usr/libexec/rw-fanctl", 0o4755, False, fanctl_bytes),
    ]
    data_tar = make_tar(data_entries)
    data_tar_gz = make_tar_gz(data_entries)

    hotdeploy_tar = out_dir / "cc_fan_hotdeploy.tar"
    hotdeploy_tar.write_bytes(data_tar)
    hotdeploy_tgz = out_dir / "cc_fan_hotdeploy.tar.gz"
    hotdeploy_tgz.write_bytes(data_tar_gz)

    total_payload_bytes = sum(len(d) for _, _, is_dir, d in data_entries if not is_dir)
    installed_kb = max(1, (total_payload_bytes + 1023) // 1024)

    control_text = (
        "Package: com.redwood.ccfan\n"
        "Name: 散热风扇控制中心模块 (Cooling Fan CC)\n"
        "Version: 1.0.0\n"
        "Architecture: iphoneos-arm64\n"
        "Description: iOS 26.6.2 原生系统控制中心红魔主动散热风扇控制模块（单击开关，长按展开关闭/静音自动/性能自动/满速 100% 菜单并实时显示转速与温度；关闭控制中心零唤醒零耗电）。\n"
        "Maintainer: NX789J-iOS26\n"
        "Author: NX789J-iOS26\n"
        "Section: Control Center (Modules)\n"
        "Depends: ellekit (>= 1.0)\n"
        f"Installed-Size: {installed_kb}\n"
    ).encode("utf-8")

    postinst_text = (
        "#!/bin/sh\n"
        "set -e\n"
        "if [ -f /var/jb/usr/libexec/rw-fanctl ]; then\n"
        "    chown 0:0 /var/jb/usr/libexec/rw-fanctl\n"
        "    chmod 4755 /var/jb/usr/libexec/rw-fanctl\n"
        "fi\n"
        "exit 0\n"
    ).encode("utf-8")

    control_tar_gz = make_tar_gz([
        ("./", 0o755, True, b""),
        ("./control", 0o644, False, control_text),
        ("./postinst", 0o755, False, postinst_text),
    ])

    deb_bytes = (
        b"!<arch>\n"
        + make_ar_member("debian-binary", b"2.0\n", FIXED_MTIME)
        + make_ar_member("control.tar.gz", control_tar_gz, FIXED_MTIME)
        + make_ar_member("data.tar.gz", data_tar_gz, FIXED_MTIME)
    )
    out_deb = out_dir / "com.redwood.ccfan_1.0.0_iphoneos-arm64.deb"
    out_deb.write_bytes(deb_bytes)

    # Verify .deb structure with dpkg-deb if available
    dpkg_deb = shutil.which("dpkg-deb", path=env["PATH"])
    if dpkg_deb:
        deb_info = run_cmd([dpkg_deb, "-I", str(out_deb)], env=env, capture=True).stdout
        deb_contents = run_cmd([dpkg_deb, "-c", str(out_deb)], env=env, capture=True).stdout
        assert "com.redwood.ccfan" in deb_info
        assert "RedwoodFanModule.bundle/RedwoodFanModule" in deb_contents
        assert "RedwoodCCFanSupport.dylib" in deb_contents
        assert "rw-fanctl" in deb_contents
        print("[dpkg-deb OK] package metadata & archive contents verified")

    manifest = {
        "generated_at": int(time.time()),
        "files": {
            "RedwoodFanModule.bundle/RedwoodFanModule": {
                "size": len(bundle_bin_bytes),
                "sha256": sha256_bytes(bundle_bin_bytes),
            },
            "RedwoodCCFanSupport.dylib": {
                "size": len(support_dylib_bytes),
                "sha256": sha256_bytes(support_dylib_bytes),
            },
            "RedwoodCCFanSupport.plist": {
                "size": len(filter_plist_bytes),
                "sha256": sha256_bytes(filter_plist_bytes),
            },
            "rw-fanctl": {
                "size": len(fanctl_bytes),
                "sha256": sha256_bytes(fanctl_bytes),
            },
            "cc_fan_hotdeploy.tar": {
                "size": len(data_tar),
                "sha256": sha256_bytes(data_tar),
            },
            "cc_fan_hotdeploy.tar.gz": {
                "size": len(data_tar_gz),
                "sha256": sha256_bytes(data_tar_gz),
            },
            "com.redwood.ccfan_1.0.0_iphoneos-arm64.deb": {
                "size": len(deb_bytes),
                "sha256": sha256_bytes(deb_bytes),
            },
        },
        "audits": {
            "RedwoodFanModule": audit_bundle,
            "RedwoodCCFanSupport.dylib": audit_support,
            "rw-fanctl": audit_fanctl,
        },
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print("\n=== BUILD COMPLETE ===")
    for name, info in manifest["files"].items():
        print(f"  {name:44s} size={info['size']:7d}  sha256={info['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
