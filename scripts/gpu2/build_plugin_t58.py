#!/usr/bin/env python3
"""Rebuild RedwoodMetal plugin for trial-58 (linking Stage 3 bridge + Stage 4A Mach-O MTLB slicer)."""
import hashlib
import os
import pathlib
import shutil
import subprocess

root = pathlib.Path("/root/hakios-nx789j/gpu2-work")
stage = pathlib.Path("/mnt/l/hakios-artifacts/nx789j/stage2/trial-58-staging")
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
assert "extractEmbeddedMtlbSlice" in fe.read_text(), "NativeBridgeMetalFrontend.mm missing extractEmbeddedMtlbSlice"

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

shutil.copy2(out_pl, stage / "RedwoodMetal")
d_pl = out_pl.read_bytes()
print(f"PLUGIN_T58_OK size={len(d_pl)} sha256={hashlib.sha256(d_pl).hexdigest()}")
