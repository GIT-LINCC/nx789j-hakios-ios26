#!/usr/bin/env python3
"""Reproducible Phase G9 builder for RedwoodMetal_gpu8 (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of RedwoodMetal_gpu7 (M4a..M7b) and fixes the live v15-all
MapKit.SnapshotService render-pass refusal (`Refused(AttachmentUsage { pixel_format: BGRA8UnormSRGB })`):
  - G9-M1 (AdrenoMetal/NativeBridgeMetalFrontend.mm):
      Add `isColorRenderableIOSurfaceFormat(uint64_t fmt)` and promote single-plane
      2D color-renderable IOSurface textures with default swizzle and explicit non-empty
      usage (such as default MTLTextureUsageShaderRead) to include MTLTextureUsageRenderTarget
      when creating the underlying metal2vulkan buffer-backed texture, matching real Apple Metal's
      implicit renderability of IOSurfaces while preserving:
        * Read-only buffer rejection safety (automatic fallback to origUsage if nmb rejects)
        * Non-default swizzle rejection safety (only DEFAULT swizzle promoted)
        * Unmodified ObjC descriptor `d.usage` (gSurfaceViewReadOnly telemetry untouched)

Strictly isolated to /root/hakios-nx789j-gpu/gpu2-opt and
/root/hakios-nx789j-gpu/out/RedwoodMetal_gpu8; NEVER modifies *_gpu1..gpu7.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

WORK_ROOT = Path("/root/hakios-nx789j-gpu/gpu2-opt")
AM_DIR = WORK_ROOT / "AdrenoMetal"
M2V_DIR = WORK_ROOT / "metal2vulkan"
BB_DIR = WORK_ROOT / "build-bridge"
BP_DIR = WORK_ROOT / "build-plugin-g8"
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = Path("/root/hakios-nx789j-gpu/out")
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu8"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu8.a"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PAUTH_JSON = RO_T117_ROOT / "arm64e-apple-ios-pauth.json"
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_IOS_CLANG = "/root/hakios-nx789j/gpu2-work/bin/ios-clang"
RO_MESA_INC = Path("/root/hakios-nx789j/gpu2-work/mesa/include")
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
CARGO = "/root/.cargo/bin/cargo"

COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr84-nx789j-g8-srgb-rt"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], env: dict[str, str] | None = None, cwd: Path | None = None, capture: bool = False) -> str:
    t0 = time.monotonic()
    print(f"[RUN] {' '.join(cmd)}", flush=True)
    r = subprocess.run(cmd, env=env, cwd=cwd, capture_output=capture, text=True)
    dt = time.monotonic() - t0
    if r.returncode != 0:
        if capture:
            print(r.stdout[-4000:])
            print(r.stderr[-4000:], file=sys.stderr)
        print(f"[FAIL] rc={r.returncode} time={dt:.1f}s", file=sys.stderr)
        sys.exit(r.returncode)
    print(f"[PASS] time={dt:.1f}s", flush=True)
    return r.stdout if capture else ""


def apply_g9_m1(fe_mm: Path) -> None:
    s = fe_mm.read_text(encoding="utf-8")
    if "isColorRenderableIOSurfaceFormat" in s:
        print("G9-M1 already present in NativeBridgeMetalFrontend.mm")
        return

    old_block = (
        "static NBTexture *textureOnBuffer(NBBuffer *buffer,MTLTextureDescriptor *d,NSUInteger offset,NSUInteger row,bool surface) {\n"
        " NmbTextureDescriptor descriptor;if(!buffer || !textureDescriptor(d,&descriptor))return nil;\n"
        " NmbTexture *handle=nmb_texture_new_on_buffer(buffer.handle,&descriptor,offset,row,surface);\n"
        " if(!handle){NBLOG(@\"native-metal: texture over buffer refused: %@\",lastError());return nil;}\n"
        " NBTexture *texture=[NBTexture new];texture.handle=handle;nmb_texture_describe(handle,&descriptor);texture.descriptor=descriptor;\n"
        " texture.buffer=buffer;texture.offset=offset;texture.rowBytes=row;return texture;\n"
        "}"
    )
    new_block = (
        "static bool isColorRenderableIOSurfaceFormat(uint64_t fmt) {\n"
        " switch(fmt) {\n"
        "  case MTLPixelFormatRGBA8Unorm:\n"
        "  case MTLPixelFormatRGBA8Unorm_sRGB:\n"
        "  case MTLPixelFormatBGRA8Unorm:\n"
        "  case MTLPixelFormatBGRA8Unorm_sRGB:\n"
        "  case MTLPixelFormatRGB10A2Unorm:\n"
        "  case MTLPixelFormatBGR10A2Unorm:\n"
        "  case MTLPixelFormatRGBA16Float:\n"
        "   return true;\n"
        "  default:\n"
        "   return false;\n"
        " }\n"
        "}\n"
        "static NBTexture *textureOnBuffer(NBBuffer *buffer,MTLTextureDescriptor *d,NSUInteger offset,NSUInteger row,bool surface) {\n"
        " NmbTextureDescriptor descriptor;if(!buffer || !textureDescriptor(d,&descriptor))return nil;\n"
        " // G9-M1: Real Apple Metal permits rendering into single-plane color-renderable IOSurface textures\n"
        " // even when callers (e.g. MapKit.SnapshotService) omit MTLTextureUsageRenderTarget (default ShaderRead).\n"
        " // Only promote default-swizzle 2D color formats, and fall back to origUsage if the backing buffer rejects writes.\n"
        " const uint64_t origUsage=descriptor.usage;\n"
        " const bool promotedSurfaceRT=(surface && origUsage!=0 && !(origUsage & MTLTextureUsageRenderTarget) &&\n"
        "  descriptor.type==MTLTextureType2D &&\n"
        "  descriptor.swizzle==packedSwizzle(MTLTextureSwizzleChannelsDefault) &&\n"
        "  isColorRenderableIOSurfaceFormat(descriptor.format));\n"
        " if(promotedSurfaceRT)descriptor.usage|=MTLTextureUsageRenderTarget;\n"
        " NmbTexture *handle=nmb_texture_new_on_buffer(buffer.handle,&descriptor,offset,row,surface);\n"
        " if(!handle && promotedSurfaceRT) {\n"
        "  descriptor.usage=origUsage;\n"
        "  handle=nmb_texture_new_on_buffer(buffer.handle,&descriptor,offset,row,surface);\n"
        " }\n"
        " if(!handle){NBLOG(@\"native-metal: texture over buffer refused: %@\",lastError());return nil;}\n"
        " NBTexture *texture=[NBTexture new];texture.handle=handle;nmb_texture_describe(handle,&descriptor);texture.descriptor=descriptor;\n"
        " texture.buffer=buffer;texture.offset=offset;texture.rowBytes=row;return texture;\n"
        "}"
    )
    assert old_block in s, "textureOnBuffer anchor not found in NativeBridgeMetalFrontend.mm"
    s = s.replace(old_block, new_block, 1)
    fe_mm.write_text(s, encoding="utf-8", newline="\n")
    print("Applied G9-M1 (NativeBridgeMetalFrontend.mm IOSurface BGRA8Unorm_sRGB RenderTarget promotion)")


def compute_runtime_id() -> str:
    rev = subprocess.check_output(["git", "-C", str(M2V_DIR), "rev-parse", "HEAD"], text=True)
    diff = subprocess.check_output(["git", "-C", str(M2V_DIR), "diff", "HEAD"], text=True)
    return hashlib.sha256((rev + diff).encode("utf-8")).hexdigest()[:32]


def bridge_env(rid: str, for_ios: bool, jobs: int = 2) -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"/root/.cargo/bin:{env.get('PATH', '')}"
    env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"] = "/usr/bin/cc"
    env["CARGO_BUILD_JOBS"] = str(jobs)
    env["RAYON_NUM_THREADS"] = "2"
    env["NMB_RUNTIME_ID"] = rid
    env["NMB_COMPONENT_ID"] = COMPONENT_ID
    env["NMB_FIXTURE_AIR"] = str(BB_DIR / "runtime_examples.air")
    env["NMB_FC_AIR"] = str(BB_DIR / "function_constant.air")
    env["NMB_SCANOUT_AIR"] = str(BB_DIR / "scanout_convert.air")
    env["NMB_YCBCR_AIR"] = str(BB_DIR / "ycbcr_convert.air")
    env["NMB_ROTATE_AIR"] = str(BB_DIR / "rotate_surface.air")
    if for_ios:
        env["IPHONEOS_DEPLOYMENT_TARGET"] = "26.0"
        env["PAUTHTEST_SYSROOT"] = str(RO_SDK)
        env["CC_arm64e_apple_ios_pauth"] = RO_IOS_CLANG
        env["CFLAGS_arm64e_apple_ios_pauth"] = f"-target arm64e-apple-ios26.0 -isysroot {RO_SDK}"
        env["AR_arm64e_apple_ios_pauth"] = shutil.which("llvm-ar") or "/opt/unixnu-linux/CommandLineTools/usr/bin/ar"
        env["RUSTFLAGS"] = (
            "-Zpointer-authentication=+calls,+return-addresses,+auth-traps,+intrinsics "
            "-C codegen-units=16 -C debuginfo=0 -C llvm-args=-threads=2"
        )
    else:
        env["RUSTFLAGS"] = "-C codegen-units=16 -C debuginfo=0 -C llvm-args=-threads=2"
    return env


def run_all_bridge_host_tests(rid: str) -> None:
    env = bridge_env(rid, for_ios=False, jobs=4)
    out = run([
        CARGO, "+nightly", "test", "-j4", "--offline",
        "--manifest-path", str(BB_DIR / "Cargo.toml"), "--lib",
        "--target-dir", str(HOST_TARGET_DIR),
    ], env=env, capture=True)
    for line in out.splitlines():
        if "test result:" in line or "running " in line:
            print(" ", line)
    assert "test result: ok." in out, "Host bridge tests failed"


def build_rust_ios_bridge(rid: str) -> Path:
    OUT_BRIDGE.mkdir(parents=True, exist_ok=True)
    env = bridge_env(rid, for_ios=True, jobs=2)
    run([
        CARGO, "+nightly", "build", "--release", "-j2", "--offline",
        "--manifest-path", str(BB_DIR / "Cargo.toml"),
        "--target", str(RO_PAUTH_JSON),
        "-Zjson-target-spec", "-Zbuild-std=std,panic_unwind",
        "--target-dir", str(TARGET_DIR),
        "--lib",
    ], env=env)
    src_a = TARGET_DIR / "arm64e-apple-ios-pauth/release/libnative_metal_bridge.a"
    assert src_a.exists(), f"Missing built staticlib: {src_a}"
    shutil.copy2(src_a, BRIDGE_A)
    print(f"Built staticlib: {BRIDGE_A} ({BRIDGE_A.stat().st_size:,} B, sha256={sha256_file(BRIDGE_A)})")
    return BRIDGE_A


def build_redwood_metal_gpu8() -> Path:
    prev_shas = {}
    for prev_name in ("RedwoodMetal_gpu4", "RedwoodMetal_gpu6", "RedwoodMetal_gpu7"):
        prev = OUT_DIR / prev_name
        if prev.exists():
            prev_shas[prev_name] = sha256_file(prev)

    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"
    apply_g9_m1(fe_mm)

    rid = compute_runtime_id()
    print(f"Runtime ID: {rid}")
    run_all_bridge_host_tests(rid)
    bridge_a = build_rust_ios_bridge(rid)

    BP_DIR.mkdir(parents=True, exist_ok=True)
    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    sdk_compat = WORK_ROOT / "metal_sdk_compat.h"
    for req in (plugin_mm, fe_mm, sdk_compat, bridge_a, RO_PM4_O):
        assert req.exists(), f"Missing required input: {req}"

    common_flags = [
        CLANGXX,
        "-target", "arm64e-apple-ios26.0",
        "-isysroot", str(RO_SDK),
        "-std=c++17", "-O2", "-fobjc-arc", "-fstack-protector-strong",
        "-include", str(sdk_compat),
        "-I", str(WORK_ROOT),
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

    ft = run(["file", str(OUT_BIN)], capture=True).strip()
    print(f"  file: {ft}")
    assert "arm64e" in ft, f"Unexpected arch: {ft}"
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
        b"MESA_SHADER_CACHE_MAX_SIZE",
        b"REDWOOD_DISK_CACHE_MAX_MB",
        b"NBArgumentEncoder",
        b"gpuResourceID",
        COMPONENT_ID.encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu8"
        print(f"  marker OK: {m.decode('ascii')}")

    am_diff = run(["git", "diff", "--", "NativeBridgeMetalFrontend.mm"], cwd=AM_DIR, capture=True)
    patch_p = OUT_DIR / "g9-adrenometal-srgb-rt.patch"
    patch_p.write_text(am_diff, encoding="utf-8", newline="\n")
    print(f"Exported {patch_p} ({patch_p.stat().st_size} B)")

    for prev_name, expected_sha in prev_shas.items():
        got = sha256_file(OUT_DIR / prev_name)
        assert got == expected_sha, f"{prev_name} modified! {got} != {expected_sha}"
        print(f"  preserved {prev_name}: {got[:16]}... OK")

    print(f"SHA256 RedwoodMetal_gpu8 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU8_BUILD_ALL_OK")
    return OUT_BIN


if __name__ == "__main__":
    build_redwood_metal_gpu8()
