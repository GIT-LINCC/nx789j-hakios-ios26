#!/usr/bin/env python3
"""Reproducible Stage 4 userland build & audit script for NX789J iOS 26 (23G90 / V53 / iPhone18,1).

Builds and verifies all 4 Stage 4 userland deliverables into /root/hakios-nx789j/tmp_test/:
  1. CMCaptureResources/V53/ (19 sanitized V53 binary plists via scripts/userland/mkcameraresources.py)
  2. init_t105               (userland/init.c with V53 bindfs mount, arm64e ad-hoc signed)
  3. camera_avtest_stage4    (userland/camera_avtest.m + camera_avtest.entitlements, arm64e signed)
  4. libredwood-torch26.dylib (userland/inject_torch26.c + camera_device.c + camera_isp.c,
                              arm64e -Os -Wall -Wextra -Werror, two-level namespace, ad-hoc signed)

Also performs automated link/symbol/ABI/size audits and computes exact compressed payload budget.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

REPO = Path("/mnt/h/nx789j-hakios-ios26")
USERLAND = REPO / "userland"
SYS_INC = REPO / "patches/xnu-12377/added/bsd/sys"
MKCAMRES = REPO / "scripts/userland/mkcameraresources.py"

BASE = Path("/root/hakios-nx789j")
IOS_SDK = BASE / "sdk/iPhoneOS.sdk"
TMP_TEST = BASE / "tmp_test"
V53_OUT = TMP_TEST / "CMCaptureResources/V53"
INIT_OUT = TMP_TEST / "init_t105"
AVTEST_OUT = TMP_TEST / "camera_avtest_stage4"
DYLIB_OUT = TMP_TEST / "libredwood-torch26.dylib"

BUILD_ENV = os.environ.copy()
BUILD_ENV["PATH"] = (
    "/root/hakios-nx789j/host-bin:"
    "/opt/unixnu-linux/CommandLineTools/usr/bin:"
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def zlib_size(p: Path) -> int:
    return len(zlib.compress(p.read_bytes(), 9))


def run(cmd, **kwargs):
    print("$", " ".join(str(x) for x in cmd))
    return subprocess.run(cmd, env=BUILD_ENV, check=True, **kwargs)


def build_v53_resources():
    print("\n=== [1/4] Generating V53 CMCaptureResources ===")
    run([
        sys.executable, str(MKCAMRES),
        "--emit-formats", str(USERLAND / "camera_formats_v53.inc"),
        str(V53_OUT),
    ])
    plists = sorted(V53_OUT.glob("*.plist"))
    assert len(plists) == 19, f"Expected 19 V53 plists, got {len(plists)}"
    raw_tot = sum(p.stat().st_size for p in plists)
    z_tot = sum(zlib_size(p) for p in plists)
    print(f"V53_RESOURCES_OK: {len(plists)} plists, raw={raw_tot} B, zlib={z_tot} B")
    return {"count": len(plists), "raw": raw_tot, "zlib": z_tot}


def build_init():
    print("\n=== [2/4] Building init_t105 ===")
    src = USERLAND / "init.c"
    libmini = BASE / "repo/userland/userland/libmini"
    mini_obj = BASE / "repo/userland/userland/obj/mini.o"
    start_obj = BASE / "repo/userland/userland/obj/start.o"
    assert src.is_file(), f"Missing {src}"
    assert mini_obj.is_file() and start_obj.is_file(), "Missing libmini objects"
    run([
        "xnu-clang", "-arch", "arm64e",
        "-Os", "-static", "-nostdlib", "-ffreestanding",
        "-fno-stack-protector", "-fno-builtin",
        "-Wall", "-Wextra",
        f"-I{libmini}",
        "-Wl,-e,_start", "-Wl,-pagezero_size,0x100000000",
        "-o", str(INIT_OUT),
        str(src), str(mini_obj), str(start_obj),
    ])
    run(["codesign", "-f", "-s", "-", str(INIT_OUT)])
    run(["codesign", "-v", str(INIT_OUT)])
    os.chmod(INIT_OUT, 0o755)
    sz = INIT_OUT.stat().st_size
    zsz = zlib_size(INIT_OUT)
    sha = sha256_file(INIT_OUT)
    print(f"INIT_T105_OK: {INIT_OUT} size={sz} B zlib={zsz} B sha256={sha}")
    return {"path": str(INIT_OUT), "size": sz, "zlib": zsz, "sha256": sha}


def build_avtest():
    print("\n=== [3/4] Building camera_avtest_stage4 ===")
    src = USERLAND / "camera_avtest.m"
    ent = USERLAND / "camera_avtest.entitlements"
    assert src.is_file() and ent.is_file()
    run([
        "xnu-clang", "-arch", "arm64e",
        "-isysroot", str(IOS_SDK),
        "-miphoneos-version-min=17.0",
        "-Os", "-fobjc-arc", "-Wall", "-Wextra", "-Werror",
        "-framework", "Foundation",
        "-framework", "AVFoundation",
        "-framework", "CoreMedia",
        "-framework", "CoreVideo",
        "-o", str(AVTEST_OUT),
        str(src),
    ])
    run(["codesign", "-f", "-s", "-", "--entitlements", str(ent), str(AVTEST_OUT)])
    run(["codesign", "-v", str(AVTEST_OUT)])
    os.chmod(AVTEST_OUT, 0o755)
    sz = AVTEST_OUT.stat().st_size
    zsz = zlib_size(AVTEST_OUT)
    sha = sha256_file(AVTEST_OUT)
    print(f"CAMERA_AVTEST_OK: {AVTEST_OUT} size={sz} B zlib={zsz} B sha256={sha}")
    return {"path": str(AVTEST_OUT), "size": sz, "zlib": zsz, "sha256": sha}


def build_torch26_dylib():
    print("\n=== [4/4] Building libredwood-torch26.dylib (Camera + Torch + Path B1 Media Bridge) ===")
    sources = [
        USERLAND / "inject_torch26.c",
        USERLAND / "camera_device.c",
        USERLAND / "camera_isp.c",
        USERLAND / "camera_pdaf.c",
        USERLAND / "cam3ad_client.c",
    ]
    for s in sources:
        assert s.is_file(), f"Missing {s}"

    with tempfile.TemporaryDirectory(prefix="cmcap_stub_") as td:
        stub_c = Path(td) / "cmcapture_stub.c"
        stub_dylib = Path(td) / "CMCapture.dylib"
        stub_c.write_text("int FigCapturePreloadShaders(void) { return 0; }\n", encoding="utf-8")
        run([
            "xnu-clang", "-arch", "arm64e",
            "-isysroot", str(IOS_SDK),
            "-miphoneos-version-min=17.0",
            "-dynamiclib",
            "-install_name", "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture",
            "-o", str(stub_dylib),
            str(stub_c),
        ])

        run([
            "xnu-clang", "-arch", "arm64e",
            "-isysroot", str(IOS_SDK),
            "-miphoneos-version-min=17.0",
            "-Os", "-fblocks", "-dynamiclib",
            "-Wall", "-Wextra", "-Werror",
            "-install_name", "/redwood/lib/libredwood-torch26.dylib",
            f"-I{SYS_INC}",
            f"-I{USERLAND}",
            "-framework", "CoreFoundation",
            "-framework", "CoreMedia",
            "-framework", "CoreVideo",
            "-framework", "IOSurface",
            "-framework", "Metal",
            "-lobjc", "-lm",
            "-o", str(DYLIB_OUT),
            *(str(s) for s in sources),
            str(stub_dylib),
        ])

    run(["codesign", "-f", "-s", "-", str(DYLIB_OUT)])
    run(["codesign", "-v", str(DYLIB_OUT)])
    os.chmod(DYLIB_OUT, 0o755)

    # Audit install name, dependencies, exports, and zero annibale references
    otool_l = subprocess.run(["otool", "-L", str(DYLIB_OUT)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout
    nm_def = subprocess.run(["nm", "-gU", str(DYLIB_OUT)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout
    nm_undef = subprocess.run(["nm", "-u", str(DYLIB_OUT)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout
    strings_out = subprocess.run(["strings", str(DYLIB_OUT)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout

    print("\n--- otool -L ---")
    print(otool_l.strip())
    print("\n--- nm -gU (defined globals) ---")
    print(nm_def.strip())

    assert "/redwood/lib/libredwood-torch26.dylib" in otool_l
    assert "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture" in otool_l
    assert "_redwood_camera_device_create" in nm_def
    assert "_redwood_media_log_line" in nm_def
    assert "_FigCapturePreloadShaders" in nm_undef
    assert "_MTLCreateSystemDefaultDevice" in nm_undef
    assert "__os_feature_enabled_impl" in nm_undef
    assert "annibale" not in strings_out.lower(), "Unexpected 'annibale' string inside libredwood-torch26.dylib!"
    assert "RedwoodFlashlightVendor26" in strings_out
    assert "isActiveDefaultDeviceAvailableToFlashlight:" in strings_out
    assert "copyStreamWithoutControlFromDevice:position:deviceType:error:" in strings_out
    assert "FigPulseGenerator" in strings_out
    assert "NativeAdrenoMetalDevice" in strings_out
    assert "initWithAcceleratorPort:" in strings_out
    assert "bundleWithPath:" in strings_out
    assert "loadAndReturnError:" in strings_out
    assert "principalClass" in strings_out
    assert "BWGraph" in strings_out
    assert "/tmp/cameracaptured.log" in strings_out
    assert "/dev/redwood-camera" in strings_out
    assert "/dev/redwood-torch" in strings_out
    assert "VCPHEVC.videocodec" in strings_out

    sz = DYLIB_OUT.stat().st_size
    zsz = zlib_size(DYLIB_OUT)
    sha = sha256_file(DYLIB_OUT)
    print(f"\nLIBREDWOOD_TORCH26_OK: {DYLIB_OUT} size={sz} B zlib={zsz} B sha256={sha}")
    return {"path": str(DYLIB_OUT), "size": sz, "zlib": zsz, "sha256": sha}


def audit_source_cleanliness():
    print("\n=== Source Cleanliness & V53 SensorID Audit ===")
    cam_files = [
        "inject_torch26.c",
        "camera_device.c",
        "camera_device_stream.inc",
        "camera_device_native.inc",
        "camera_device_focus.inc",
        "camera_isp.c",
        "camera_isp.h",
        "camera_isp_demosaic.inc",
        "camera_formats_v53.inc",
    ]
    for fn in cam_files:
        txt = (USERLAND / fn).read_text(encoding="utf-8")
        hits = re.findall(r"annibale", txt, re.I)
        assert not hits, f"{fn} contains leftover annibale references: {hits}"
    stream_txt = (USERLAND / "camera_device_stream.inc").read_text(encoding="utf-8")
    assert "0x0904" not in stream_txt, "V57 sensor ID 0x0904 leaked into camera_device_stream.inc!"
    assert stream_txt.count("0x0903") >= 2, "Expected V53 sensor ID 0x0903 in both stream_module_info and deliver!"
    print("SOURCE_CLEANLINESS_OK: 0 annibale tokens, V53 sensorID 0x0903 verified in both ModuleInfo & Still metadata")


def main():
    audit_source_cleanliness()
    v53 = build_v53_resources()
    init_r = build_init()
    av_r = build_avtest()
    dy_r = build_torch26_dylib()

    print("\n=== Stage 4 Userland Deliverables Summary ===")
    print(f"  1. V53/*.plist ({v53['count']} files): raw={v53['raw']} B, zlib={v53['zlib']} B")
    print(f"  2. init_t105:                raw={init_r['size']} B, zlib={init_r['zlib']} B, sha256={init_r['sha256']}")
    print(f"  3. camera_avtest_stage4:     raw={av_r['size']} B, zlib={av_r['zlib']} B, sha256={av_r['sha256']}")
    print(f"  4. libredwood-torch26.dylib: raw={dy_r['size']} B, zlib={dy_r['zlib']} B, sha256={dy_r['sha256']}")
    print("BUILD_CAMERA_STAGE4_ALL_OK")


if __name__ == "__main__":
    main()
