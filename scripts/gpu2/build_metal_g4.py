#!/usr/bin/env python3
"""Fast Phase G4 builder for RedwoodMetal_gpu3 (M4a interactive game worker QoS
+ M4b 512M Mesa shader disk cache + M3+ /var/jb/Applications/ detection)
and upgraded Redwood3DBench.app (120Hz/144Hz touch + 16K HDR particles + --sustained).

Reuses the already-built arm64e Rust staticlib libnative_metal_bridge.a so
ObjC++ recompile + link + codesign finishes in ~6 seconds without modifying *_gpu1 or *_gpu2!
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

WORK_ROOT = Path("/root/hakios-nx789j-gpu/gpu2-opt")
AM_DIR = WORK_ROOT / "AdrenoMetal"
BP_DIR = WORK_ROOT / "build-plugin-g4"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = Path("/root/hakios-nx789j-gpu/out")
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu3"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_MESA_INC = Path("/root/hakios-nx789j/gpu2-work/mesa/include")
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], cwd: Path | None = None, capture: bool = False) -> str:
    print(f"[RUN] {' '.join(cmd)}", flush=True)
    r = subprocess.run(cmd, cwd=cwd, capture_output=capture, text=True)
    if r.returncode != 0:
        if capture:
            print(r.stdout)
            print(r.stderr, file=sys.stderr)
        sys.exit(r.returncode)
    return r.stdout if capture else ""


def patch_adrenometal_m4a() -> Path:
    """Apply M4a in NativeBridgeMetalFrontend.mm: foreground 3D games with
    REDWOOD_INTERACTIVE_WORKERS=1 also spawn metal2vulkan runtime workers at
    QOS_CLASS_USER_INTERACTIVE (extending PR #84 beyond backboardd)."""
    fe = AM_DIR / "NativeBridgeMetalFrontend.mm"
    s = fe.read_text(encoding="utf-8")
    old = " gDevice=nativeIsRenderServer()?nmb_device_open_with_worker_start(loader,cache,renderWorkerStart):nmb_device_open(loader,cache);"
    new = (
        " const char *rwInteractive=getenv(\"REDWOOD_INTERACTIVE_WORKERS\");\n"
        " const bool useInteractiveWorkers=nativeIsRenderServer()||(rwInteractive&&!strcmp(rwInteractive,\"1\"));\n"
        " gDevice=useInteractiveWorkers?nmb_device_open_with_worker_start(loader,cache,renderWorkerStart):nmb_device_open(loader,cache);"
    )
    if "REDWOOD_INTERACTIVE_WORKERS" not in s:
        assert old in s, "M4a anchor not found in NativeBridgeMetalFrontend.mm"
        s = s.replace(old, new, 1)
        fe.write_text(s, encoding="utf-8", newline="\n")
        print("Applied M4a in NativeBridgeMetalFrontend.mm")
    else:
        print("M4a already present in NativeBridgeMetalFrontend.mm")

    diff = run(["git", "diff", "NativeBridgeMetalFrontend.mm"], cwd=AM_DIR, capture=True)
    patch_p = OUT_DIR / "g3-adrenometal-g4.patch"
    patch_p.write_text(diff, encoding="utf-8", newline="\n")
    print(f"Exported {patch_p} ({patch_p.stat().st_size} B)")
    return patch_p


def build_redwood_metal_gpu3() -> Path:
    BP_DIR.mkdir(parents=True, exist_ok=True)
    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"
    sdk_compat = WORK_ROOT / "metal_sdk_compat.h"
    bridge_a = OUT_BRIDGE / "libnative_metal_bridge.a"
    assert plugin_mm.exists() and fe_mm.exists() and bridge_a.exists() and RO_PM4_O.exists()

    common_flags = [
        CLANGXX,
        "-target", "arm64e-apple-ios26.0",
        "-isysroot", str(RO_SDK),
        "-std=c++17", "-O2", "-fobjc-arc", "-fstack-protector-strong",
        "-include", str(sdk_compat),
        "-I", str(AM_DIR),
        "-I", str(AM_DIR / "bridge"),
        "-I", str(AM_DIR / "ShaderCache"),
        "-I", str(RO_GEN_DIR),
        "-I", str(RO_MESA_INC),
        "-x", "objective-c++",
    ]
    fe_o = BP_DIR / "NativeBridgeMetalFrontend.o"
    pl_o = BP_DIR / "RedwoodMetalPlugin.o"

    run(common_flags + ["-c", str(fe_mm), "-o", str(fe_o)])
    run(common_flags + ["-c", str(plugin_mm), "-o", str(pl_o)])

    bundle_bin = BP_DIR / "RedwoodMetal"
    run([
        CLANGXX,
        "-target", "arm64e-apple-ios26.0",
        "-isysroot", str(RO_SDK),
        f"--ld-path={LD64}",
        "-bundle",
        "-fstack-protector-strong",
        str(RO_PM4_O), str(fe_o), str(pl_o), str(bridge_a),
        "-Wl,-exported_symbol,_OBJC_CLASS_$_NativeAdrenoMetalDevice",
        "-Wl,-exported_symbol,_OBJC_METACLASS_$_NativeAdrenoMetalDevice",
        "-lobjc", "-lc++", "-lz",
        "-framework", "Foundation",
        "-framework", "Metal",
        "-framework", "IOSurface",
        "-framework", "IOKit",
        "-framework", "CoreFoundation",
        "-o", str(bundle_bin),
    ])
    run([STRIP, "-x", str(bundle_bin)])
    run([CODESIGN, "-s", "-", "-f", "--identifier", "com.apple.RedwoodMetal", str(bundle_bin)])
    run([CODESIGN, "-v", str(bundle_bin)])
    shutil.copy2(bundle_bin, OUT_BIN)
    run([CODESIGN, "-v", str(OUT_BIN)])

    # Verify architecture, system deps, symbols, and G4 markers
    ft = run(["file", str(OUT_BIN)], capture=True).strip()
    print(f"  file: {ft}")
    assert "arm64e" in ft
    deps = run([OTOOL, "-L", str(OUT_BIN)], capture=True)
    for line in deps.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Non-system dep: {dep}"
    nm_out = run([NM, "-gU", str(OUT_BIN)], capture=True)
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out
    raw = OUT_BIN.read_bytes()
    for m in (
        b"REDWOOD_INTERACTIVE_WORKERS",
        b"m2v-game-qos=0",
        b"MESA_SHADER_CACHE_MAX_SIZE",
        b"512M",
        b"game-tier active",
        b"MESA_MAX=",
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu3"
        print(f"  marker OK: {m.decode('ascii')}")
    print(f"SHA256 RedwoodMetal_gpu3 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU3_ALL_OK")
    return OUT_BIN


if __name__ == "__main__":
    patch_adrenometal_m4a()
    build_redwood_metal_gpu3()
