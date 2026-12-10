#!/usr/bin/env python3
"""Host verification suite for v58 Wave 36 RedwoodMetal_gpu36 (Native AppleMetalGLRenderer GLIR + SPIs).

Dual-compiler (clang++ & g++) C++17 -Wall -Wextra -Werror with ASan+UBSan and TSan
exercising the EXACT verbatim M36_PURE_CPP_HELPERS embedded in build_metal_g36_v58.py,
plus static patch/binary hygiene checks.
"""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def load_builder_module(script_dir: Path):
    cands = [
        script_dir / "build_metal_g36_v58.py",
        Path("/root/hakios-nx789j-gpu/build_metal_g36_v58.py"),
    ]
    for p in cands:
        if p.is_file():
            spec = importlib.util.spec_from_file_location("build_metal_g36_v58", p)
            assert spec and spec.loader
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod, p
    raise FileNotFoundError(f"Could not find build_metal_g36_v58.py in {cands}")


CPP_HARNESS = r"""
#include <atomic>
#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <thread>
#include <vector>

__M36_PURE_CPP_HELPERS__

static void test_glir_payload_and_cache_key() {
 // 1. Valid GLESIR payload + inputsDescription
 std::vector<uint8_t> glir(4 + 13, 0);
 m36WriteU32LE(glir.data(), 13u);
 for(size_t i = 0; i < 13; ++i) glir[4 + i] = static_cast<uint8_t>(0x30 + i);
 const uint8_t inputs[7] = {1, 2, 3, 4, 5, 6, 7};

 uint32_t bodyLen = 0u;
 std::string err;
 assert(m36ValidateGlirPayload(glir.data(), inputs, sizeof inputs, bodyLen, &err));
 assert(bodyLen == 13u && err.empty());

 std::vector<uint8_t> keyA, keyB, keyNoIn;
 assert(m36BuildGlirCacheKey(glir.data() + 4, bodyLen, inputs, sizeof inputs, true, keyA, &err));
 assert(keyA.size() == 16u + 13u + 7u);
 assert(m36ReadU32LE(keyA.data() + 0u) == kM36GlvmCacheKeyType);
 assert(m36ReadU32LE(keyA.data() + 4u) == 1u);
 assert(m36ReadU32LE(keyA.data() + 8u) == 13u);
 assert(m36ReadU32LE(keyA.data() + 12u) == 7u);
 assert(memcmp(keyA.data() + 16u, glir.data() + 4, 13) == 0);
 assert(memcmp(keyA.data() + 29u, inputs, 7) == 0);

 // Distinct cache keys for different inputs or isGLES flag
 assert(m36BuildGlirCacheKey(glir.data() + 4, bodyLen, inputs, sizeof inputs, false, keyB, &err));
 assert(keyA != keyB);
 assert(m36BuildGlirCacheKey(glir.data() + 4, bodyLen, nullptr, 0, true, keyNoIn, &err));
 assert(keyNoIn.size() == 16u + 13u && keyNoIn != keyA);

 // 2. Validation rejection / bounds checks
 assert(!m36ValidateGlirPayload(nullptr, nullptr, 0, bodyLen, &err));
 assert(!m36ValidateGlirPayload(glir.data(), nullptr, 4, bodyLen, &err));
 assert(!m36ValidateGlirPayload(glir.data(), inputs, kM36GlirMaxInputsBytes + 1u, bodyLen, &err));

 uint8_t badShort[8] = {};
 m36WriteU32LE(badShort, 3u);
 assert(!m36ValidateGlirPayload(badShort, nullptr, 0, bodyLen, &err));
 m36WriteU32LE(badShort, 0u);
 assert(!m36ValidateGlirPayload(badShort, nullptr, 0, bodyLen, &err));
 m36WriteU32LE(badShort, kM36GlirMaxBodyBytes + 1u);
 assert(!m36ValidateGlirPayload(badShort, nullptr, 0, bodyLen, &err));
 m36WriteU32LE(badShort, UINT32_MAX);
 assert(!m36ValidateGlirPayload(badShort, nullptr, 0, bodyLen, &err));

 // 3. AIR bitcode magic checks (raw LLVM bitcode + Darwin wrapper + rejections)
 const uint8_t rawBc[4] = {'B', 'C', 0xc0, 0xde};
 const uint8_t wrapBc[4] = {0xde, 0xc0, 0x17, 0x0b};
 const uint8_t badBc[4] = {'M', 'T', 'L', 'B'};
 assert(m36HasAirBitcodeMagic(rawBc, sizeof rawBc));
 assert(m36HasAirBitcodeMagic(wrapBc, sizeof wrapBc));
 assert(!m36HasAirBitcodeMagic(badBc, sizeof badBc));
 assert(!m36HasAirBitcodeMagic(rawBc, 3u));
 assert(!m36HasAirBitcodeMagic(nullptr, 4u));
}

static void test_air_metadata_normalization_rules() {
 // 1. Closed allowlist of 22 named metadata keys matching metal2vulkan-air/src/abi/module.rs
 assert(m36IsAllowedAirNamedMetadata("air.version", 11u));
 assert(m36IsAllowedAirNamedMetadata("air.language_version", 20u));
 assert(m36IsAllowedAirNamedMetadata("air.compile_options", 19u));
 assert(m36IsAllowedAirNamedMetadata("air.vertex", 10u));
 assert(m36IsAllowedAirNamedMetadata("air.fragment", 12u));
 assert(m36IsAllowedAirNamedMetadata("air.kernel", 10u));
 assert(m36IsAllowedAirNamedMetadata("llvm.module.flags", 17u));
 assert(m36IsAllowedAirNamedMetadata("llvm.ident", 10u));
 assert(m36IsAllowedAirNamedMetadata("llvm.dbg.cu", 11u));
 // Reject GL-only & unknown named metadata lists
 assert(!m36IsAllowedAirNamedMetadata("opengl.kernel_arg_info", 22u));
 assert(!m36IsAllowedAirNamedMetadata("air.geometry", 12u));
 assert(!m36IsAllowedAirNamedMetadata("air.tess_control", 16u));
 assert(!m36IsAllowedAirNamedMetadata("", 0u));
 assert(!m36IsAllowedAirNamedMetadata(nullptr, 0u));

 // 2. Language version rewrite trigger
 assert(m36ShouldRewriteLanguageVersion("OpenGL ES GLSL", 14u));
 assert(m36ShouldRewriteLanguageVersion("OpenGL ES Program", 17u));
 assert(m36ShouldRewriteLanguageVersion("", 0u));
 assert(m36ShouldRewriteLanguageVersion(nullptr, 0u));
 assert(!m36ShouldRewriteLanguageVersion("Metal", 5u));
 assert(m36ShouldRewriteLanguageVersion("Metal2", 6u));

 // 3. Compile options allowlist + filtering (strips native_double_disable, resolves conflicts)
 assert(m36IsAllowedAirCompileOption("air.compile.fast_math_enable", 28u));
 assert(m36IsAllowedAirCompileOption("air.compile.fast_math_disable", 29u));
 assert(m36IsAllowedAirCompileOption("air.compile.framebuffer_fetch_enable", 36u));
 assert(m36IsAllowedAirCompileOption("air.compile.framebuffer_fetch_disable", 37u));
 assert(m36IsAllowedAirCompileOption("air.compile.denorms_disable", 27u));
 assert(!m36IsAllowedAirCompileOption("air.compile.native_double_disable", 33u));
 assert(!m36IsAllowedAirCompileOption("", 0u));
 assert(!m36IsAllowedAirCompileOption(nullptr, 0u));

 // Exact libGLVMPlugin GLSL trio -> drops native_double_disable, keeps fast_math_enable + denorms_disable
 {
  const std::vector<std::string> glvmOpts = {
   "air.compile.fast_math_enable",
   "air.compile.denorms_disable",
   "air.compile.native_double_disable",
  };
  const auto kept = m36FilterCompileOptions(glvmOpts);
  assert(kept.size() == 2u);
  assert(kept[0] == "air.compile.fast_math_enable");
  assert(kept[1] == "air.compile.denorms_disable");
 }
 // Deduplication + enable/disable conflict resolution (last wins)
 {
  const std::vector<std::string> conflictOpts = {
   "air.compile.fast_math_enable",
   "air.compile.fast_math_disable",
   "air.compile.denorms_disable",
   "air.compile.denorms_disable",
   "air.compile.framebuffer_fetch_disable",
   "air.compile.framebuffer_fetch_enable",
  };
  const auto kept = m36FilterCompileOptions(conflictOpts);
  assert(kept.size() == 3u);
  assert(kept[0] == "air.compile.fast_math_disable");
  assert(kept[1] == "air.compile.framebuffer_fetch_enable");
  assert(kept[2] == "air.compile.denorms_disable");
 }
 // Cache key bumped to GLV3 so pre-r3 unnormalized entries are bypassed, canonical AIR 2.4.0
 static_assert(kM36GlvmCacheKeyType == 0x474c5633u, "r3 cache key must be GLV3");
 static_assert(kM36AirMajor == 2u && kM36AirMinor == 4u && kM36AirPatch == 0u, "canonical AIR version must be 2.4.0");
}

static void test_write_swizzle_and_swizzle_key() {
 // Identity RGBA = (R=2, G=3, B=4, A=5) -> 0x05040302
 constexpr uint64_t kIdent = 2ull | (3ull << 8) | (4ull << 16) | (5ull << 24);
 // OpenGL Depth32Float (fmt 252) swizzle [R, 0, 0, 1] -> (2, 0, 0, 1)
 constexpr uint64_t kDepthSwiz = 2ull | (0ull << 8) | (0ull << 16) | (1ull << 24);
 // OpenGL GL_RGB emulated on RGBA8 -> [R, G, B, 1] -> (2, 3, 4, 1)
 constexpr uint64_t kRgbSwiz = 2ull | (3ull << 8) | (4ull << 16) | (1ull << 24);
 constexpr uint64_t kShaderRead = 1ull;

 static_assert(kM36SwizzleChannelsDefault == kIdent, "default swizzle constant mismatch");

 // Public Metal API (writeSwizzleEnabled == false): NEVER strip, keep strict validation!
 assert(!m36ShouldStripWriteSwizzle(false, kShaderRead | kM36UsageRenderTarget, kDepthSwiz));
 assert(!m36ShouldStripWriteSwizzle(false, kM36UsageShaderWrite, kRgbSwiz));
 assert(!m36ShouldStripWriteSwizzle(false, kShaderRead | kM36UsageRenderTarget | kM36UsageShaderWrite, kDepthSwiz));

 // AppleMetalGLRenderer (writeSwizzleEnabled == true):
 //   - RenderTarget or ShaderWrite + non-identity swizzle -> MUST strip to identity
 assert(m36ShouldStripWriteSwizzle(true, kShaderRead | kM36UsageRenderTarget, kDepthSwiz));
 assert(m36ShouldStripWriteSwizzle(true, kM36UsageRenderTarget, kRgbSwiz));
 assert(m36ShouldStripWriteSwizzle(true, kM36UsageShaderWrite, kRgbSwiz));
 assert(m36ShouldStripWriteSwizzle(true, kShaderRead | kM36UsageRenderTarget | kM36UsageShaderWrite, kDepthSwiz));
 //   - ShaderRead-only texture (no write usage) -> preserve swizzle directly!
 assert(!m36ShouldStripWriteSwizzle(true, kShaderRead, kDepthSwiz));
 assert(!m36ShouldStripWriteSwizzle(true, 0ull, kDepthSwiz));
 //   - Already identity swizzle -> no-op
 assert(!m36ShouldStripWriteSwizzle(true, kShaderRead | kM36UsageRenderTarget, kIdent));

 // swizzleKey matches Metal.framework _MTLTextureSwizzleChannelsToKey (identity low 32 bits)
 assert(m36TextureSwizzleKey(kIdent) == 0x05040302u);
 assert(m36TextureSwizzleKey(kDepthSwiz) == 0x01000002u);
 assert(m36TextureSwizzleKey(kRgbSwiz) == 0x01040302u);
 assert(m36TextureSwizzleKey(0xdeadbeef01040302ull) == 0x01040302u);
}

static void test_yinvert_and_blit_math() {
 // Viewport flip: AppleMetalGLRenderer FBO viewport (0, 64, 64, -64) -> (0, 0, 64, +64)
 double vp[6] = {0.0, 64.0, 64.0, -64.0, 0.0, 1.0};
 m36FlipViewportY(vp, 64u);
 assert(vp[0] == 0.0 && vp[1] == 0.0 && vp[2] == 64.0 && vp[3] == 64.0 && vp[4] == 0.0 && vp[5] == 1.0);
 // Involution: flipping twice restores original
 m36FlipViewportY(vp, 64u);
 assert(vp[1] == 64.0 && vp[3] == -64.0);

 // Partial sub-viewport: GL bottom-left [10..30] on H=100 -> AppleMetalGLRenderer passes originY=30, height=-20
 double subVp[6] = {5.0, 30.0, 40.0, -20.0, 0.1, 0.9};
 m36FlipViewportY(subVp, 100u);
 // Flipped top-down Metal viewport should cover rows [70..90] -> originY=70, height=+20
 assert(subVp[1] == 70.0 && subVp[3] == 20.0);

 // Scissor flip: bottom 20px (y=0, h=20) on H=100 -> top-down rows y=80, h=20
 uint64_t sc[4] = {10, 0, 30, 20};
 m36FlipScissorY(sc, 100u);
 assert(sc[0] == 10 && sc[1] == 80 && sc[2] == 30 && sc[3] == 20);
 m36FlipScissorY(sc, 100u);
 assert(sc[1] == 0 && sc[3] == 20);

 // Adversarial oversized scissor (no uint64 underflow)
 uint64_t oobSc[4] = {0, 999999ull, 50, 999999ull};
 m36FlipScissorY(oobSc, 64u);
 assert(oobSc[1] == 0ull && oobSc[3] == 0ull);
 uint64_t partialOob[4] = {0, 40, 50, 100};
 m36FlipScissorY(partialOob, 64u);
 assert(partialOob[1] == 0ull && partialOob[3] == 24ull);

 // Winding flip
 assert(m36FlipWinding(0ull, false) == 0ull);
 assert(m36FlipWinding(1ull, false) == 1ull);
 assert(m36FlipWinding(0ull, true) == 1ull);
 assert(m36FlipWinding(1ull, true) == 0ull);
 assert(m36FlipWinding(7ull, true) == 7ull);

 // Blit quad pixel -> NDC conversion (64x64 full quad [0..64] x [0..64])
 const float quad[24] = {
  0.0f,  0.0f, 0.0f, 1.0f,
  64.0f, 0.0f, 0.0f, 1.0f,
  0.0f, 64.0f, 0.0f, 1.0f,
  64.0f, 0.0f, 0.0f, 1.0f,
  64.0f,64.0f, 0.0f, 1.0f,
  0.0f, 64.0f, 0.0f, 1.0f,
 };
 float ndc[24] = {};
 assert(m36TransformBlitVerticesToNdc(quad, sizeof quad, 64u, 64u, ndc));
 assert(std::fabs(ndc[0] - (-1.0f)) < 1e-5f && std::fabs(ndc[1] - 1.0f) < 1e-5f);
 assert(std::fabs(ndc[4] - 1.0f) < 1e-5f && std::fabs(ndc[5] - 1.0f) < 1e-5f);
 assert(std::fabs(ndc[8] - (-1.0f)) < 1e-5f && std::fabs(ndc[9] - (-1.0f)) < 1e-5f);
 assert(std::fabs(ndc[16] - 1.0f) < 1e-5f && std::fabs(ndc[17] - (-1.0f)) < 1e-5f);

 // Reject non-96B, non-unit w, NaN, zero target
 assert(!m36TransformBlitVerticesToNdc(quad, 48u, 64u, 64u, ndc));
 assert(!m36TransformBlitVerticesToNdc(quad, sizeof quad, 0u, 64u, ndc));
 float badW[24];
 memcpy(badW, quad, sizeof quad);
 badW[3] = 2.0f;
 assert(!m36TransformBlitVerticesToNdc(badW, sizeof badW, 64u, 64u, ndc));
 memcpy(badW, quad, sizeof quad);
 badW[0] = std::numeric_limits<float>::quiet_NaN();
 assert(!m36TransformBlitVerticesToNdc(badW, sizeof badW, 64u, 64u, ndc));
}

static void test_late_resolve_state() {
 assert(!m36NeedsShaderResolve(1u, 1u, false));
 assert(m36NeedsShaderResolve(4u, 1u, false));
 assert(m36NeedsShaderResolve(1u, 1u, true));
 assert(m36NeedsShaderResolve(4u, 1u, true));

 int fakeSrc = 1, fakeDst = 2;
 M36LateResolveState st;
 M36LateResolveEntry e{};
 e.srcTex = &fakeSrc;
 e.dstTex = &fakeDst;
 e.srcSamples = 4u;
 e.dstSamples = 1u;
 e.dstFormat = 70u; // RGBA8Unorm
 e.width = 64u;
 e.height = 64u;
 e.slot = 0u;
 e.yInvert = true;
 e.active = true;
 st.setSlot(e);
 assert(st.hasSlot(0u));
 assert(!st.hasSlot(1u));
 assert(!st.hasSlot(99u));

 // MTLStoreActionMultisampleResolve(2) -> Store(1), active=true
 assert(st.updateStoreAction(0u, 2ull) == 1ull);
 auto act = st.collectActive();
 assert(act.size() == 1u && act[0].slot == 0u && act[0].yInvert);

 // MTLStoreActionDontCare(0) -> DontCare(0), active=false
 assert(st.updateStoreAction(0u, 0ull) == 0ull);
 assert(st.collectActive().empty());

 // MTLStoreActionStoreAndMultisampleResolve(3) -> Store(1), active=true
 assert(st.updateStoreAction(0u, 3ull) == 1ull);
 assert(st.collectActive().size() == 1u);

 // OOB slot safely ignored
 e.slot = 8u;
 st.setSlot(e);
 assert(st.collectActive().size() == 1u);
}

static void test_concurrent_stress() {
 std::atomic<uint64_t> okCount{0};
 std::vector<std::thread> threads;
 for(int t = 0; t < 8; ++t) {
  threads.emplace_back([&, t]{
   for(int iter = 0; iter < 5000; ++iter) {
    std::vector<uint8_t> glir(4 + 16 + (iter & 7), static_cast<uint8_t>(t + iter));
    m36WriteU32LE(glir.data(), static_cast<uint32_t>(glir.size() - 4));
    uint32_t bodyLen = 0u;
    std::vector<uint8_t> key;
    std::string err;
    assert(m36ValidateGlirPayload(glir.data(), nullptr, 0, bodyLen, &err));
    assert(m36BuildGlirCacheKey(glir.data() + 4, bodyLen, nullptr, 0, (iter & 1) != 0, key, &err));
    assert(m36ShouldStripWriteSwizzle(true, kM36UsageRenderTarget, 0x01000002ull));
    assert(m36TextureSwizzleKey(0x01000002ull) == 0x01000002u);
    assert(m36ShouldRewriteLanguageVersion("OpenGL ES GLSL", 14u));
    assert(!m36IsAllowedAirCompileOption("air.compile.native_double_disable", 33u));
    double vp[6] = {0.0, 128.0, 128.0, -128.0, 0.0, 1.0};
    m36FlipViewportY(vp, 128u);
    assert(vp[1] == 0.0 && vp[3] == 128.0);
    okCount.fetch_add(1, std::memory_order_relaxed);
   }
  });
 }
 for(auto &th : threads) th.join();
 assert(okCount.load() == 40000ull);
}

int main() {
 test_glir_payload_and_cache_key();
 test_air_metadata_normalization_rules();
 test_write_swizzle_and_swizzle_key();
 test_yinvert_and_blit_math();
 test_late_resolve_state();
 test_concurrent_stress();
 std::printf("M36_HOST_UNIT_ALL_PASS\n");
 return 0;
}
"""


def run_cmd(cmd: list[str], env: dict[str, str] | None = None) -> str:
    print(f"  $ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
    if res.returncode != 0:
        if res.stdout:
            print(res.stdout)
        if res.stderr:
            print(res.stderr)
        raise AssertionError(f"Command failed ({res.returncode}): {' '.join(cmd)}")
    return res.stdout


def test_patches_hygiene(script_dir: Path) -> None:
    print("=== [STATIC] Patch & Contract Hygiene Checks ===", flush=True)
    patch_dirs = [
        script_dir.parent.parent / "patches/gpu2",
        Path("/root/hakios-nx789j-gpu/out"),
    ]
    fe_patch = None
    pl_patch = None
    for d in patch_dirs:
        if (d / "g36-v58-frontend.patch").is_file() and (d / "g36-v58-plugin.patch").is_file():
            fe_patch = d / "g36-v58-frontend.patch"
            pl_patch = d / "g36-v58-plugin.patch"
            break
    if not fe_patch or not pl_patch:
        print("  (skipped patch checks: g36-v58-*.patch not found in search paths)")
        return

    fe_raw = fe_patch.read_bytes()
    pl_raw = pl_patch.read_bytes()
    assert b"\r" not in fe_raw, f"CRLF found in {fe_patch}"
    assert b"\r" not in pl_raw, f"CRLF found in {pl_patch}"
    fe_txt = fe_raw.decode("utf-8")
    pl_txt = pl_raw.decode("utf-8")

    # Verify zero metal2vulkan edits in patches
    assert "metal2vulkan" not in pl_txt.split("consoleLog")[0]
    for sym in (
        "- (id<MTLFunction>)newFunctionWithGLESIR:(void *)glir inputsDescription:(dispatch_data_t)inputs functionType:(MTLFunctionType)type",
        "- (id<MTLFunction>)newFunctionWithGLESIR:(void *)glir functionType:(MTLFunctionType)type",
        "- (id<MTLFunction>)newFunctionWithGLIR:(void *)glir inputsDescription:(dispatch_data_t)inputs functionType:(MTLFunctionType)type",
        "sampledRenderCommandEncoderWithDescriptor:(MTLRenderPassDescriptor *)d",
        "- (void)setDepthCleared",
        "- (void)setStencilCleared",
        "setColorResolveTexture:(id<MTLTexture>)texture slice:(NSUInteger)slice depthPlane:(NSUInteger)depthPlane",
        "- (void)setViewportTransformEnabled:(BOOL)enabled",
        "- (void)setCommandDataCorruptModeSPI:(NSUInteger)mode",
        "- (NSUInteger)maxFramebufferStorageBits {return 512;}",
        "- (NSUInteger)deviceLinearTextureAlignmentBytes {return 64;}",
        "- (void)generateMipmapLevel:(NSUInteger)level slice:(NSUInteger)slice",
        "- (uint32_t)swizzleKey {return m36TextureSwizzleKey(_descriptor.swizzle);}",
        "- (BOOL)isWriteSwizzleEnabled {return NO;}",
        "m36ShouldStripWriteSwizzle",
        "m36ValidateGlirPayload",
        "m36BuildGlirCacheKey",
        "oglCodeGenServiceGenerateIR",
        "LLVMWriteBitcodeToMemoryBuffer",
        "_ZN4llvm11NamedMDNode15eraseFromParentEv",
        "m36NormalizeGlvmModule",
        "m36FilterCompileOptions",
        "m36IsAllowedAirNamedMetadata",
        "m36FlipViewportY",
        "m36TransformBlitVerticesToNdc",
        "m36LateResolvePipeline",
    ):
        assert sym in fe_txt, f"Missing required symbol {sym} in {fe_patch}"
    assert "kM36RequestTypeDowngrade" not in fe_txt, "Stale type=7 downgrade request must be removed in r2"
    assert "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g36-v58" in pl_txt
    assert "+G35-v58+G36-v58" in pl_txt
    print(f"  patch hygiene OK: {fe_patch.name} ({len(fe_txt.splitlines())} lines), {pl_patch.name} ({len(pl_txt.splitlines())} lines), CR=0")


def main() -> int:
    script_dir = Path(__file__).resolve().parent
    mod, mod_path = load_builder_module(script_dir)
    print(f"Loaded verbatim M36_PURE_CPP_HELPERS from {mod_path}", flush=True)
    cpp_src = CPP_HARNESS.replace("__M36_PURE_CPP_HELPERS__", mod.M36_PURE_CPP_HELPERS)

    compilers = [c for c in ("clang++", "g++") if shutil.which(c)]
    assert compilers, "Neither clang++ nor g++ found on host"

    with tempfile.TemporaryDirectory(prefix="m36_host_test_") as td:
        src_path = Path(td) / "test_m36.cpp"
        src_path.write_text(cpp_src, encoding="utf-8")

        for cc in compilers:
            print(f"=== [{cc}] ASan + UBSan (-std=c++17 -Wall -Wextra -Werror) ===", flush=True)
            bin_asan = Path(td) / f"test_m36_{cc}_asan"
            run_cmd([
                cc, "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                "-pthread", str(src_path), "-o", str(bin_asan),
            ])
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            out = run_cmd([str(bin_asan)], env=env)
            assert "M36_HOST_UNIT_ALL_PASS" in out

            print(f"=== [{cc}] TSan (-std=c++17 -Wall -Wextra -Werror) ===", flush=True)
            bin_tsan = Path(td) / f"test_m36_{cc}_tsan"
            run_cmd([
                cc, "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                "-pthread", str(src_path), "-o", str(bin_tsan),
            ])
            env_t = os.environ.copy()
            env_t["TSAN_OPTIONS"] = "halt_on_error=1"
            tsan_cmd = [str(bin_tsan)]
            if shutil.which("setarch"):
                tsan_cmd = ["setarch", "-R", str(bin_tsan)]
            out_t = run_cmd(tsan_cmd, env=env_t)
            assert "M36_HOST_UNIT_ALL_PASS" in out_t

    test_patches_hygiene(script_dir)
    print("TEST_GPU_G36_V58_HOST_ALL_PASS", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
