#!/usr/bin/env python3
"""Rebuild RedwoodMetal plugin for trial-108 (includes Stage 4A Mach-O MTLB slicer + command-buffer-scoped IOSurface useCount fix)."""
import hashlib
import os
import pathlib
import shutil
import subprocess

root = pathlib.Path("/root/hakios-nx789j/gpu2-work")
stage = pathlib.Path("/root/hakios-nx789j/tmp_test")
stage.mkdir(parents=True, exist_ok=True)

env = os.environ.copy()
env["PATH"] = "/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")

plugin_mm = root / "build-plugin/RedwoodMetalPlugin.mm"
nm = root / "adrenometal"
fe = nm / "NativeBridgeMetalFrontend.mm"
b = root / "build-plugin"
compat_h = b / "gen/metal_sdk_compat.h"
ios_cxx = str(root / "bin/ios-clang++")
bridge = str(root / "out-bridge/libnative_metal_bridge.a")
out_pl = root / "out-plugin/RedwoodMetal.bundle/RedwoodMetal"

assert plugin_mm.is_file() and fe.is_file() and compat_h.is_file() and pathlib.Path(bridge).is_file()
fe_text = fe.read_text()
assert "extractEmbeddedMtlbSlice" in fe_text, "NativeBridgeMetalFrontend.mm missing extractEmbeddedMtlbSlice"
assert "countedSurfaces" in fe_text, "NativeBridgeMetalFrontend.mm missing command-buffer-scoped countedSurfaces fix"
assert "- (void)countUse" not in fe_text, "NativeBridgeMetalFrontend.mm still has legacy NBTexture countUse!"

subprocess.run([
    ios_cxx, "-O2", "-g", "-fstack-protector-strong", "-std=c++17", "-fobjc-arc",
    "-Wno-deprecated-declarations", "-bundle",
    "-include", str(compat_h),
    "-I", str(nm), "-I", str(root / "adreno740"), "-I", str(root / "mesa/include"),
    "-x", "objective-c++",
    str(plugin_mm),
    str(fe),
    "-x", "none",
    bridge,
    "-Wl,-dead_strip", "-lobjc", "-lz",
    "-framework", "Foundation", "-framework", "Metal", "-framework", "IOSurface", "-framework", "CoreFoundation",
    "-o", str(out_pl),
], env=env, check=True)
subprocess.run(["strip", "-x", str(out_pl)], env=env, check=True)
subprocess.run(["codesign", "-s", "-", "-f", str(out_pl)], env=env, check=True)
subprocess.run(["codesign", "-v", str(out_pl)], env=env, check=True)

dst = stage / "RedwoodMetal_t108"
shutil.copy2(out_pl, dst)
d_pl = dst.read_bytes()
print(f"PLUGIN_T108_OK size={len(d_pl)} sha256={hashlib.sha256(d_pl).hexdigest()}")
