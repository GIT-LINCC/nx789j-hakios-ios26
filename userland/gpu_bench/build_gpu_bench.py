#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 GIT-LINCC & contributors
# Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
# Notice: Keep this header and license intact; if porting or re-implementing
# this module's design, please credit the upstream repository in your README.

"""Build high-load 3D GPU benchmarks for NX789J (SM8750 / Adreno 830 / iOS 26) on xiaoxin.

Outputs (strictly isolated to /root/hakios-nx789j-gpu/out/):
  1. redwood_vk_bench            (arm64e CLI Vulkan PBR + Compute + Submit/Fence benchmark)
  2. Redwood3DBench.app/         (arm64e UIKit + headless CLI 4-Pass Metal PBR + Shadow + Particle + Bloom app)
"""
from __future__ import annotations

import hashlib
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

SRC_DIR = Path("/root/hakios-nx789j-gpu/gpu-bench-src")
BUILD_DIR = Path("/root/hakios-nx789j-gpu/build-gpu-bench")
OUT_DIR = Path("/root/hakios-nx789j-gpu/out")

RO_SDK = "/root/hakios-nx789j/sdk/iPhoneOS.sdk"
RO_MESA_INC = "/root/hakios-nx789j/gpu2-work/mesa/include"
CLANG = "/opt/unixnu-linux/llvm/bin/clang"
CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run(cmd: list[str], label: str) -> None:
    print(f"[RUN {label}] {' '.join(cmd)}", flush=True)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"[FAIL {label}] rc={r.returncode}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}", file=sys.stderr)
        sys.exit(r.returncode)
    if r.stdout.strip():
        print(r.stdout.strip())


def compile_shaders() -> Path:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    glslang = shutil.which("glslangValidator")
    if not glslang:
        sys.exit("glslangValidator not found")
    spirv_val = shutil.which("spirv-val")

    shaders = [
        ("pbr_heavy.vert", "pbr_heavy_vert_spv"),
        ("pbr_heavy.frag", "pbr_heavy_frag_spv"),
        ("particles.comp", "particles_comp_spv"),
        ("noop_fence.comp", "noop_fence_comp_spv"),
    ]
    header_lines = [
        "/* Auto-generated SPIR-V binaries for redwood_vk_bench (vulkan1.1) */",
        "#pragma once",
        "#include <stdint.h>",
        "",
    ]
    for fname, sym in shaders:
        src = SRC_DIR / "shaders" / fname
        spv = BUILD_DIR / (fname + ".spv")
        run([glslang, "-V", "--target-env", "vulkan1.1", "-o", str(spv), str(src)], f"glsl-{fname}")
        if spirv_val:
            run([spirv_val, "--target-env", "vulkan1.1", str(spv)], f"spirv-val-{fname}")
        data = spv.read_bytes()
        assert len(data) % 4 == 0 and len(data) > 0
        words = struct.unpack(f"<{len(data) // 4}I", data)
        header_lines.append(f"static const uint32_t {sym}[{len(words)}] = {{")
        for i in range(0, len(words), 8):
            chunk = ", ".join(f"0x{w:08x}u" for w in words[i : i + 8])
            header_lines.append(f"    {chunk},")
        header_lines.append("};")
        header_lines.append("")
        print(f"  SPIR-V OK: {fname} -> {len(data)} bytes ({len(words)} words)")

    hdr = BUILD_DIR / "gpu_bench_spv.h"
    hdr.write_text("\n".join(header_lines), encoding="utf-8", newline="\n")
    return hdr


def verify_ios_bin(p: Path, expect_bundle: bool = False) -> None:
    run([CODESIGN, "-v", str(p)], f"codesign-v-{p.name}")
    ft = subprocess.check_output(["file", str(p)], text=True).strip()
    print(f"  file: {ft}")
    assert "arm64e" in ft, f"Not arm64e: {ft}"
    deps = subprocess.check_output([OTOOL, "-L", str(p)], text=True)
    for line in deps.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Non-system dep: {dep}"
    print(f"  OK {p} ({p.stat().st_size:,} B, sha256={sha256(p)})")


def build_vk_bench() -> Path:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / "redwood_vk_bench"
    run(
        [
            CLANG,
            "-target", "arm64e-apple-ios26.0",
            "-isysroot", RO_SDK,
            f"--ld-path={LD64}",
            "-std=gnu11", "-O2", "-fstack-protector-strong",
            "-Wall", "-Wextra", "-Werror",
            "-I", RO_MESA_INC,
            "-I", str(BUILD_DIR),
            str(SRC_DIR / "redwood_vk_bench.c"),
            "-lm",
            "-o", str(out),
        ],
        "build-redwood_vk_bench",
    )
    run([STRIP, "-x", str(out)], "strip-vk_bench")
    run([CODESIGN, "-s", "-", "-f", "--identifier", "com.redwood.vkbench", str(out)], "codesign-vk_bench")
    verify_ios_bin(out)
    return out


def build_metal_bench_app() -> Path:
    app_dir = OUT_DIR / "Redwood3DBench.app"
    app_dir.mkdir(parents=True, exist_ok=True)
    out = app_dir / "Redwood3DBench"
    run(
        [
            CLANGXX,
            "-target", "arm64e-apple-ios26.0",
            "-isysroot", RO_SDK,
            f"--ld-path={LD64}",
            "-std=c++17", "-O2", "-fobjc-arc", "-fstack-protector-strong",
            "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-deprecated-declarations",
            "-x", "objective-c++",
            str(SRC_DIR / "redwood_metal_bench.mm"),
            "-framework", "Foundation",
            "-framework", "CoreGraphics",
            "-framework", "Metal",
            "-framework", "QuartzCore",
            "-framework", "UIKit",
            "-lobjc", "-lm",
            "-o", str(out),
        ],
        "build-Redwood3DBench",
    )
    run([STRIP, "-x", str(out)], "strip-Redwood3DBench")
    shutil.copy2(SRC_DIR / "Info.plist", app_dir / "Info.plist")
    run([CODESIGN, "-s", "-", "-f", "--identifier", "com.redwood.Redwood3DBench", str(out)], "codesign-Redwood3DBench")
    verify_ios_bin(out)
    return app_dir


def build_sky3d_app() -> Path:
    app_dir = OUT_DIR / "RedwoodSky3D.app"
    app_dir.mkdir(parents=True, exist_ok=True)
    out = app_dir / "RedwoodSky3D"
    run(
        [
            CLANGXX,
            "-target", "arm64e-apple-ios26.0",
            "-isysroot", RO_SDK,
            f"--ld-path={LD64}",
            "-std=c++17", "-O2", "-fobjc-arc", "-fstack-protector-strong",
            "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-deprecated-declarations",
            "-x", "objective-c++",
            str(SRC_DIR / "redwood_sky3d.mm"),
            "-framework", "Foundation",
            "-framework", "CoreGraphics",
            "-framework", "Metal",
            "-framework", "QuartzCore",
            "-framework", "UIKit",
            "-lobjc", "-lm",
            "-o", str(out),
        ],
        "build-RedwoodSky3D",
    )
    run([STRIP, "-x", str(out)], "strip-RedwoodSky3D")
    shutil.copy2(SRC_DIR / "Info_sky3d.plist", app_dir / "Info.plist")
    run([CODESIGN, "-s", "-", "-f", "--identifier", "com.redwood.RedwoodSky3D", str(out)], "codesign-RedwoodSky3D")
    verify_ios_bin(out)
    return app_dir


def main() -> int:
    compile_shaders()
    build_vk_bench()
    build_metal_bench_app()
    build_sky3d_app()
    print("GPU_BENCH_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
