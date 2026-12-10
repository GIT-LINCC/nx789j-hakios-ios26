#!/usr/bin/env python3
"""v58 Wave 36 RedwoodMetal_gpu36 builder (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of `RedwoodMetal_gpu35` (live-verified on `v58-wave40`),
strictly preserving the EXACT frozen 6-file `metal2vulkan` baseline
(`NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb` -> ZERO cold `gpu-prime`, ZERO new
boot-args!) and reusing the verified Rust staticlib `libnative_metal_bridge_gpu28.a`:

  - M27-1..M35-4 (preserved): All G27..G35 fixes including M34-1 timestamps, M34-2
      `NBParallelRenderEncoder`, M34-3 foreground-app hardware MSAA, M34-4 non-fatal
      `BufferOffsetAlignment`, M35-1 dense 8 KB shadow-slot visibility accumulator,
      M35-2 fallback full-screen quad vertex shader, M35-3 MPS FP32 bilinear nearest
      sampler remap, and CoreImage/CIKL reflection parity.
  - M36-1 (NEW, `NativeBridgeMetalFrontend.mm` — Direct In-Process `libGLVMPlugin` + `libLLVM` GLIR Compiler + AIR Metadata Normalization, r3):
      Disassembly of iOS 26.6.2 `libGLVMPlugin.dylib` (`_oglCodeGenServiceGenerateIR`,
      `_glpLLVMCGTopLevel`, `_gleLLVMCreateFunctionMetadata`) and `metal2vulkan-air/src/abi/module.rs`
      proves:
        1. `libGLVMPlugin` omits `!air.version`, causing `MTLCompiler(type=7)`'s
           `downgradeAIRModule` to crash (`SIGBUS far=0x30`) on unchecked
           `getNamedMetadata("air.version")->getOperand(0)`.
        2. `libGLVMPlugin` emits `!air.language_version = !{!{!"OpenGL ES GLSL"|"OpenGL ES Program", 1, 0, 0}}`
           and appends `!{!"air.compile.native_double_disable"}` to `!air.compile_options` (and may
           emit `!opengl.kernel_arg_info`), all of which `metal2vulkan-air`'s closed ABI decoder
           rejects (`Abi(BadValue)` / `Abi(UnknownKey)`).
      `RedwoodMetal_gpu36` (r3) loads Apple's in-DSC `libGLVMPlugin.dylib` and `/usr/lib/libLLVM.dylib`
      directly, compiles GLIR via `oglCodeGenServiceGenerateIR`, then normalizes the live
      `LLVMModuleRef` in-place before `LLVMWriteBitcodeToMemoryBuffer`:
        * Prunes any named metadata list outside `metal2vulkan-air`'s 22-entry allowlist;
        * Rewrites non-`"Metal"` `!air.language_version` to `!{!"Metal", i32 2, i32 4, i32 0}`;
        * Synthesizes `!air.version = !{!{i32 2, i32 4, i32 0}}` when absent;
        * Filters `!air.compile_options` to the exact 5 accepted Metal AIR options (stripping
          `air.compile.native_double_disable`, deduplicating, resolving enable/disable conflicts);
        * Bumps disk shader-cache key magic to `'GLV3'` so any pre-r3 unnormalized entries are
          automatically bypassed;
      then feeds the canonical AIR bitcode directly into `nmb_library_new(..., air=true)` with
      ZERO `metal2vulkan` modifications (`NMB_RUNTIME_ID` frozen).
  - M36-2 (NEW, `NativeBridgeMetalFrontend.mm` — Full `AppleMetalGLRenderer` SPI + Write-Swizzle Parity, r2):
      Implements every Metal private SPI queried by iOS 26.6.2 `AppleMetalGLRenderer`:
        * `NBCommandBuffer`: `sampledRenderCommandEncoderWithDescriptor:programInfoBuffer:capacity:`
          (delegates directly to `renderCommandEncoderWithDescriptor:`),
          `setCommandDataCorruptModeSPI:`.
        * `NBRenderEncoder`: `setDepthCleared`, `setStencilCleared`,
          `setColorResolveTexture:slice:depthPlane:level:yInvert:atIndex:`,
          `setColorResolveTexture:slice:depthPlane:level:atIndex:`,
          `setViewportTransformEnabled:`, `setCommandDataCorruptModeSPI:`,
          `setProvokingVertexMode:`, `setAlphaTestReferenceValue:`.
        * `NBDeviceMethods`: `maxFramebufferStorageBits` (`512`, preventing `GLDFramebufferRec`
          completeness rejection), `deviceLinearTextureAlignmentBytes` (`64`, preventing
          zero-stride linear texture allocations), `familyName`, `getShaderCacheKeys`,
          `mapShaderSampleBufferWithBuffer:capacity:size:`, `unmapShaderSampleBuffer`,
          `setCommandDataCorruptModeSPI:`.
        * `NBTexture`: guarded CPU 2x2 downsample `generateMipmapLevel:slice:`,
          `swizzleKey` (identity matching `_MTLTextureSwizzleChannelsToKey` so
          `GLRTextureResource::updateSampleViewIfNeeded` creates sample-only swizzled views
          whenever base swizzle differs), and `isWriteSwizzleEnabled`.
        * `textureDescriptor()`: detects private SPI `writeSwizzleEnabled` set by
          `AppleMetalGLRenderer!GLDTextureRec::updateDescriptor` on `RenderTarget|ShaderWrite`
          textures (e.g. `Depth32Float` fmt 252, `GL_RED`, `GL_RG`, `GL_RGB`) and resets the
          base texture descriptor swizzle to identity so `metal2vulkan` never refuses
          `TextureSwizzleWithWrites` (while keeping public Metal callers with
          `writeSwizzleEnabled == NO` 100% strict!).
  - M36-3 (NEW, `NativeBridgeMetalFrontend.mm` — OpenGL `yInvert`, Blit NDC & Late Resolve):
      * Detects `yInvert == YES` on `MTLRenderPassColorAttachmentDescriptor` (`CAEAGLLayer`
        IOSurface drawables expecting Apple PBE Y-flip) and applies exact self-consistent
        Y-inversion to `MTLViewport`, `MTLScissorRect`, and `frontFacingWinding` (`CW <-> CCW`)
        with zero overhead when `yInvert == NO` (normal Metal apps & offscreen GL FBOs).
      * When `setViewportTransformEnabled:NO` (used by `_gldBlitFramebufferData` passing 6
        window-pixel `float4` vertices at index 0), converts the 96-byte pixel-coordinate
        quad to Metal NDC on the stack so Vulkan rasterizes the exact destination rectangle.
      * Handles late `setColorResolveTexture:` by upgrading deferred `MTLStoreActionMultisampleResolve`
        to `MTLStoreActionStore` and executing a post-pass fast `nmb_blit_copy_texture` (1x
        non-inverted) or lazily-cached built-in MSL resolve/Y-flip pass (MSAA / `yInvert`),
        with pipeline lookup performed strictly on the calling thread before `encodeLaterPinned`.
  - M36-4 (NEW, `g1-RedwoodMetalPlugin.mm` — `g36-v58` Hygiene & Markers):
      Preserves M34-3 foreground MSAA policy (`m2v-msaa=0` rollback intact), updates explicit
      NUL-terminated component ID to `adrenometal-...-g36-v58` and wave banner to `+G36-v58`.

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu35 or Turnip *_gpu1..gpu23).
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

GPU_ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = GPU_ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")

BRIDGE_A_G28 = WORK_ROOT / "out-bridge/libnative_metal_bridge_gpu28.a"
PRIMELIST_G22 = WORK_ROOT / "build-plugin-g22-v58/nx789j_ios26_g22.primelist"
SNAP_DIR = GPU_ROOT / ".g36_metal_pre"
BP_DIR = WORK_ROOT / "build-plugin-g36-v58"
OUT_DIR = GPU_ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu36"
OUT_FE_PATCH = OUT_DIR / "g36-v58-frontend.patch"
OUT_PL_PATCH = OUT_DIR / "g36-v58-plugin.patch"

CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

EXPECTED_GPU17_RID = "f8fcb6abbe64cdd789acdc1de82d16fb"
EXPECTED_G35_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g35-v58"
EXPECTED_G36_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g36-v58"


# ---------------------------------------------------------------------------
# Pure C++17 helpers embedded verbatim in NativeBridgeMetalFrontend.mm AND
# extracted verbatim by test_gpu_g36_v58_host.py for dual-compiler ASan/UBSan/TSan.
# ---------------------------------------------------------------------------
M36_PURE_CPP_HELPERS = r"""
// =========================================================================
// M36-1r2/M36-2r2/M36-3 (Wave 36 r2): Pure C++17 GLIR payload validator &
// cache-key codec, write-swizzle / swizzleKey parity, OpenGL yInvert
// coordinate transforms, blit pixel->NDC conversion, and late color-resolve
// planning (host dual-compiler ASan+UBSan+TSan verified).
// =========================================================================
static constexpr uint32_t kM36GlirMaxBodyBytes = 64u << 20;
static constexpr uint32_t kM36GlirMaxInputsBytes = 16u << 20;
static constexpr uint32_t kM36GlvmCacheKeyType = 0x474c5633u; // 'GLV3' (r3 normalized AIR)
static constexpr uint32_t kM36AirMajor = 2u;
static constexpr uint32_t kM36AirMinor = 4u;
static constexpr uint32_t kM36AirPatch = 0u;
static constexpr size_t kM36MaxColorAttachments = 8u;
static constexpr size_t kM36BlitQuadByteLength = 96u; // 6 vertices * float4
static constexpr uint64_t kM36UsageShaderWrite = 2ull;   // MTLTextureUsageShaderWrite
static constexpr uint64_t kM36UsageRenderTarget = 4ull;  // MTLTextureUsageRenderTarget
static constexpr uint64_t kM36SwizzleChannelsDefault =
    2ull | (3ull << 8) | (4ull << 16) | (5ull << 24);    // R=2, G=3, B=4, A=5

static inline uint32_t m36ReadU32LE(const uint8_t *p) {
 uint32_t v = 0;
 memcpy(&v, p, sizeof v);
 return v;
}
static inline void m36WriteU32LE(uint8_t *p, uint32_t v) {
 memcpy(p, &v, sizeof v);
}

static inline bool m36ValidateGlirPayload(const void *glir,
                                          const void *inputsData,
                                          size_t inputsLen,
                                          uint32_t &outBodyLen,
                                          std::string *err) {
 outBodyLen = 0u;
 if(!glir) {
  if(err) *err = "null GLIR pointer";
  return false;
 }
 if(inputsLen > 0u && !inputsData) {
  if(err) *err = "null GLIR inputsDescription with non-zero length";
  return false;
 }
 if(inputsLen > kM36GlirMaxInputsBytes) {
  if(err) *err = "GLIR inputsDescription exceeds 16 MiB cap";
  return false;
 }
 const uint8_t *raw = static_cast<const uint8_t *>(glir);
 const uint32_t bodyLen = m36ReadU32LE(raw);
 if(bodyLen < 4u || bodyLen > kM36GlirMaxBodyBytes) {
  if(err) *err = "invalid GLIR payload length";
  return false;
 }
 outBodyLen = bodyLen;
 return true;
}

static inline bool m36BuildGlirCacheKey(const void *glirBody,
                                        uint32_t bodyLen,
                                        const void *inputsData,
                                        size_t inputsLen,
                                        bool isGLES,
                                        std::vector<uint8_t> &outKey,
                                        std::string *err) {
 outKey.clear();
 if(!glirBody || bodyLen < 4u || bodyLen > kM36GlirMaxBodyBytes) {
  if(err) *err = "invalid GLIR body for cache key";
  return false;
 }
 if(inputsLen > kM36GlirMaxInputsBytes || (inputsLen > 0u && !inputsData)) {
  if(err) *err = "invalid GLIR inputs for cache key";
  return false;
 }
 const uint64_t total = 16ull + static_cast<uint64_t>(bodyLen) + static_cast<uint64_t>(inputsLen);
 if(total > 0x10000000ull) {
  if(err) *err = "GLIR cache key size overflow";
  return false;
 }
 outKey.resize(static_cast<size_t>(total));
 uint8_t *dst = outKey.data();
 m36WriteU32LE(dst + 0u, kM36GlvmCacheKeyType);
 m36WriteU32LE(dst + 4u, isGLES ? 1u : 0u);
 m36WriteU32LE(dst + 8u, bodyLen);
 m36WriteU32LE(dst + 12u, static_cast<uint32_t>(inputsLen));
 memcpy(dst + 16u, glirBody, bodyLen);
 if(inputsLen > 0u) memcpy(dst + 16u + bodyLen, inputsData, inputsLen);
 return true;
}

static inline bool m36HasAirBitcodeMagic(const uint8_t *p, size_t len) {
 if(!p || len < 4u) return false;
 // Raw LLVM bitcode: 'B','C',0xc0,0xde
 if(p[0] == 0x42u && p[1] == 0x43u && p[2] == 0xc0u && p[3] == 0xdeu) return true;
 // Darwin bitcode wrapper: 0x0b17c0de (little-endian: 0xde,0xc0,0x17,0x0b)
 if(p[0] == 0xdeu && p[1] == 0xc0u && p[2] == 0x17u && p[3] == 0x0bu) return true;
 return false;
}

// M36-1r3: Closed-set AIR metadata normalization rules matching metal2vulkan-air/src/abi/module.rs
// (strictly 0 metal2vulkan edits; keeps frozen NMB_RUNTIME_ID).
static inline bool m36StrEq(const char *s, size_t len, const char *lit) {
 if(!s || !lit) return false;
 const size_t litLen = strlen(lit);
 return len == litLen && memcmp(s, lit, litLen) == 0;
}

static inline bool m36IsAllowedAirNamedMetadata(const char *name, size_t len) {
 if(!name || len == 0u) return false;
 static const char *const kAllowed[] = {
  "air.version",
  "air.language_version",
  "air.compile_options",
  "air.kernel",
  "air.vertex",
  "air.fragment",
  "air.object",
  "air.mesh",
  "air.function_constants",
  "air.sampler_states",
  "air.global_bindings",
  "air.visible_function_references",
  "air.visible",
  "air.ci",
  "air.signature",
  "air.source_file_name",
  "llvm.module.flags",
  "llvm.ident",
  "llvm.commandline",
  "llvm_utils.workingdir",
  "llvm_utils.sources",
  "llvm.dbg.cu",
 };
 for(const char *cand : kAllowed) {
  if(m36StrEq(name, len, cand)) return true;
 }
 return false;
}

static inline bool m36ShouldRewriteLanguageVersion(const char *lang, size_t len) {
 return !m36StrEq(lang, len, "Metal");
}

static inline bool m36IsAllowedAirCompileOption(const char *opt, size_t len) {
 if(!opt || len == 0u) return false;
 static const char *const kAllowed[] = {
  "air.compile.fast_math_enable",
  "air.compile.fast_math_disable",
  "air.compile.framebuffer_fetch_enable",
  "air.compile.framebuffer_fetch_disable",
  "air.compile.denorms_disable",
 };
 for(const char *cand : kAllowed) {
  if(m36StrEq(opt, len, cand)) return true;
 }
 return false;
}

// Filters !air.compile_options operands: drops GL-only keys like air.compile.native_double_disable,
// deduplicates repeats, and resolves enable/disable pairs (last wins) so metal2vulkan never raises
// AbiError::UnknownKey or AbiError::BadValue.
static inline std::vector<std::string> m36FilterCompileOptions(const std::vector<std::string> &rawOpts) {
 int fastMath = 0;   // 0=unset, 1=enable, -1=disable
 int fbFetch = 0;    // 0=unset, 1=enable, -1=disable
 bool denormsDisable = false;
 for(const auto &opt : rawOpts) {
  if(opt == "air.compile.fast_math_enable") fastMath = 1;
  else if(opt == "air.compile.fast_math_disable") fastMath = -1;
  else if(opt == "air.compile.framebuffer_fetch_enable") fbFetch = 1;
  else if(opt == "air.compile.framebuffer_fetch_disable") fbFetch = -1;
  else if(opt == "air.compile.denorms_disable") denormsDisable = true;
 }
 std::vector<std::string> out;
 if(fastMath > 0) out.emplace_back("air.compile.fast_math_enable");
 else if(fastMath < 0) out.emplace_back("air.compile.fast_math_disable");
 if(fbFetch > 0) out.emplace_back("air.compile.framebuffer_fetch_enable");
 else if(fbFetch < 0) out.emplace_back("air.compile.framebuffer_fetch_disable");
 if(denormsDisable) out.emplace_back("air.compile.denorms_disable");
 return out;
}

// M36-2r2: AppleMetalGLRenderer!GLDTextureRec::updateDescriptor sets private SPI
// [desc setWriteSwizzleEnabled:YES] alongside RenderTarget|ShaderRead usage and non-identity
// swizzle (e.g. Depth32Float fmt 252, GL_RED/RG/RGB). Stripping base descriptor swizzle ONLY
// when writeSwizzleEnabled is true prevents metal2vulkan Refusal::TextureSwizzleWithWrites
// while preserving strict public Metal validation when writeSwizzleEnabled == NO.
static inline bool m36ShouldStripWriteSwizzle(bool writeSwizzleEnabled,
                                              uint64_t usage,
                                              uint64_t packedSwizzleValue) {
 if(!writeSwizzleEnabled) return false;
 if((usage & (kM36UsageShaderWrite | kM36UsageRenderTarget)) == 0ull) return false;
 return (packedSwizzleValue & 0xffffffffull) != kM36SwizzleChannelsDefault;
}

// M36-2r2: Metal.framework's _MTLTextureSwizzleChannelsToKey / _MTLTextureSwizzleKeyToChannels
// are identity functions (ret): uint32_t key = r | (g << 8) | (b << 16) | (a << 24).
static inline uint32_t m36TextureSwizzleKey(uint64_t packedSwizzleValue) {
 return static_cast<uint32_t>(packedSwizzleValue & 0xffffffffull);
}

static inline void m36FlipViewportY(double vp[6], uint32_t targetH) {
 if(!vp || targetH == 0u) return;
 vp[1] = static_cast<double>(targetH) - vp[1];
 vp[3] = -vp[3];
}

static inline void m36FlipScissorY(uint64_t sc[4], uint32_t targetH) {
 if(!sc || targetH == 0u) return;
 const uint64_t H = static_cast<uint64_t>(targetH);
 const uint64_t y = sc[1] < H ? sc[1] : H;
 const uint64_t maxH = H - y;
 const uint64_t h = sc[3] < maxH ? sc[3] : maxH;
 sc[1] = H - (y + h);
 sc[3] = h;
}

static inline uint64_t m36FlipWinding(uint64_t winding, bool yInvert) {
 if(!yInvert) return winding;
 if(winding == 0ull) return 1ull; // MTLWindingClockwise -> CounterClockwise
 if(winding == 1ull) return 0ull; // MTLWindingCounterClockwise -> Clockwise
 return winding;
}

static inline bool m36TransformBlitVerticesToNdc(const void *srcBytes,
                                                 size_t length,
                                                 uint32_t targetW,
                                                 uint32_t targetH,
                                                 float outFloats[24]) {
 if(!srcBytes || !outFloats || length != kM36BlitQuadByteLength || targetW == 0u || targetH == 0u)
  return false;
 float inFloats[24];
 memcpy(inFloats, srcBytes, kM36BlitQuadByteLength);
 for(size_t v = 0; v < 6u; ++v) {
  const float x = inFloats[v * 4u + 0u];
  const float y = inFloats[v * 4u + 1u];
  const float z = inFloats[v * 4u + 2u];
  const float w = inFloats[v * 4u + 3u];
  if(!std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z) || !std::isfinite(w))
   return false;
  if(std::fabs(w - 1.0f) > 1e-4f) return false;
 }
 const float invW = 2.0f / static_cast<float>(targetW);
 const float invH = 2.0f / static_cast<float>(targetH);
 for(size_t v = 0; v < 6u; ++v) {
  outFloats[v * 4u + 0u] = inFloats[v * 4u + 0u] * invW - 1.0f;
  outFloats[v * 4u + 1u] = 1.0f - inFloats[v * 4u + 1u] * invH;
  outFloats[v * 4u + 2u] = inFloats[v * 4u + 2u];
  outFloats[v * 4u + 3u] = 1.0f;
 }
 return true;
}

struct M36LateResolveEntry {
 void *srcTex = nullptr;
 uint64_t srcLevel = 0;
 uint64_t srcSlice = 0;
 uint64_t srcDepth = 0;
 uint32_t srcSamples = 1;
 void *dstTex = nullptr;
 uint64_t dstLevel = 0;
 uint64_t dstSlice = 0;
 uint64_t dstDepth = 0;
 uint32_t dstSamples = 1;
 uint64_t dstFormat = 0;
 uint32_t width = 0;
 uint32_t height = 0;
 uint8_t slot = 0;
 bool yInvert = false;
 bool active = false;
 void *pipelineHandle = nullptr;
};

static inline bool m36NeedsShaderResolve(uint32_t srcSamples, uint32_t dstSamples, bool yInvert) {
 return srcSamples > 1u || dstSamples > 1u || yInvert;
}

static inline uint64_t m36ResolveStoreActionForSlot(uint64_t rawAction, bool hasLateResolve, bool *outActive) {
 if(outActive) *outActive = false;
 if(!hasLateResolve) return rawAction;
 // MTLStoreAction: DontCare=0, Store=1, MultisampleResolve=2, StoreAndMultisampleResolve=3, Unknown=4
 if(rawAction == 2ull || rawAction == 3ull || rawAction == 4ull) {
  if(outActive) *outActive = true;
  return 1ull; // MTLStoreActionStore so source attachment is preserved for post-pass resolve
 }
 return rawAction;
}

class M36LateResolveState {
public:
 void setSlot(const M36LateResolveEntry &e) {
  if(e.slot >= kM36MaxColorAttachments) return;
  entries_[e.slot] = e;
  present_[e.slot] = (e.srcTex != nullptr && e.dstTex != nullptr && e.width > 0u && e.height > 0u);
 }
 bool hasSlot(uint8_t slot) const {
  return slot < kM36MaxColorAttachments && present_[slot];
 }
 uint64_t updateStoreAction(uint8_t slot, uint64_t rawAction) {
  if(!hasSlot(slot)) return rawAction;
  bool active = false;
  const uint64_t mapped = m36ResolveStoreActionForSlot(rawAction, true, &active);
  entries_[slot].active = active;
  return mapped;
 }
 std::vector<M36LateResolveEntry> collectActive() const {
  std::vector<M36LateResolveEntry> out;
  for(size_t i = 0; i < kM36MaxColorAttachments; ++i) {
   if(present_[i] && entries_[i].active) out.push_back(entries_[i]);
  }
  return out;
 }
private:
 M36LateResolveEntry entries_[kM36MaxColorAttachments] = {};
 bool present_[kM36MaxColorAttachments] = {};
};
"""


def run(cmd: list[str], cwd: Path | None = None, capture: bool = False, timeout: int = 300) -> str:
    print(f"  $ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=capture, text=True, timeout=timeout)
    if res.returncode != 0:
        if capture:
            if res.stdout:
                print(res.stdout, flush=True)
            if res.stderr:
                print(res.stderr, flush=True)
        raise subprocess.CalledProcessError(res.returncode, cmd)
    return res.stdout if capture else ""


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def replace_once(src: str, old: str, new: str, label: str) -> str:
    cnt = src.count(old)
    assert cnt == 1, f"[{label}] expected 1 occurrence, found {cnt}"
    return src.replace(old, new, 1)


def patch_frontend(src: str) -> str:
    # Verify clean g35 baseline markers before patching
    assert "M35-1" in src and "m35FallbackQuadVertexFunction" in src and "withNearestPixelFilter" in src, \
        "Frontend snapshot does not contain expected G35 markers"
    assert "m36ValidateGlirPayload" not in src, "Frontend already patched with G36"

    # 1. Insert M36_PURE_CPP_HELPERS + direct libGLVMPlugin/libLLVM GLIR->AIR compiler
    old_codegen = """static char gCompilerLoaded[16]="untried";
static std::atomic<uint32_t> gStitchMade,gStitchFailed;"""
    new_codegen = M36_PURE_CPP_HELPERS + r"""
static_assert(kM36UsageShaderWrite == (uint64_t)MTLTextureUsageShaderWrite, "M36 ShaderWrite mismatch");
static_assert(kM36UsageRenderTarget == (uint64_t)MTLTextureUsageRenderTarget, "M36 RenderTarget mismatch");
static_assert(kM36SwizzleChannelsDefault == ((uint64_t)MTLTextureSwizzleRed | ((uint64_t)MTLTextureSwizzleGreen << 8) |
                                             ((uint64_t)MTLTextureSwizzleBlue << 16) | ((uint64_t)MTLTextureSwizzleAlpha << 24)),
              "M36 SwizzleDefault mismatch");

static char gCompilerLoaded[16]="untried";
static std::atomic<uint32_t> gStitchMade,gStitchFailed;
static std::atomic<uint32_t> gM36GlirCompiled,gM36GlirFailed;

// M36-1r3: Direct in-process Apple libGLVMPlugin.dylib + libLLVM.dylib GLIR -> canonical AIR
// bitcode compiler. Avoids MTLCompiler's MTLDowngradeModule(type=7) SIGBUS far=0x30 AND normalizes
// libGLVMPlugin's GL-specific module metadata (!air.language_version "OpenGL ES GLSL" -> "Metal",
// !air.compile_options stripping air.compile.native_double_disable, synthesizing !air.version,
// and pruning non-AIR named metadata lists) before serializing bitcode for metal2vulkan.
struct M36GlvmService {
 void *(*generateIR)(void *llvmCtx,const void *glirBody,size_t bodyLen)=nullptr;
 void *(*contextCreate)(void)=nullptr;
 void (*contextDispose)(void *)=nullptr;
 void (*disposeModule)(void *)=nullptr;
 void *(*writeBitcode)(void *)=nullptr;
 const char *(*bufStart)(void *)=nullptr;
 size_t (*bufSize)(void *)=nullptr;
 void (*bufDispose)(void *)=nullptr;
 // Metadata normalization C-API + NamedMDNode::eraseFromParent (all verified in iOS 26.6.2 libLLVM.dylib)
 void *(*getFirstNamedMD)(void *mod)=nullptr;
 void *(*getNextNamedMD)(void *nmd)=nullptr;
 const char *(*getNamedMDName)(void *nmd,size_t *nameLen)=nullptr;
 void *(*getNamedMD)(void *mod,const char *name,size_t nameLen)=nullptr;
 unsigned (*getNamedMDNumOps)(void *mod,const char *name)=nullptr;
 void (*getNamedMDOps)(void *mod,const char *name,void **dest)=nullptr;
 void (*addNamedMDOp)(void *mod,const char *name,void *val)=nullptr;
 unsigned (*getMDNodeNumOps)(void *val)=nullptr;
 void (*getMDNodeOps)(void *val,void **dest)=nullptr;
 const char *(*getMDString)(void *val,unsigned *len)=nullptr;
 void *(*mdStringInContext)(void *ctx,const char *str,unsigned len)=nullptr;
 void *(*mdNodeInContext)(void *ctx,void **vals,unsigned count)=nullptr;
 void *(*int32TypeInContext)(void *ctx)=nullptr;
 void *(*constInt)(void *intTy,unsigned long long n,int signExtend)=nullptr;
 void (*eraseNamedMD)(void *nmd)=nullptr;
 unsigned char pluginUuid[16]={};
 bool ready=false;
 std::mutex lock;
};
static M36GlvmService &m36EnsureGlvmService() {
 static M36GlvmService st;
 static dispatch_once_t once;
 dispatch_once(&once,^{
  static const char kGlvmPath[]="/System/Library/Frameworks/OpenGLES.framework/libGLVMPlugin.dylib";
  static const char kLlvmPath[]="/usr/lib/libLLVM.dylib";
  void *glvmLib=dlopen(kGlvmPath,RTLD_NOW);
  void *llvmLib=dlopen(kLlvmPath,RTLD_NOW);
  if(!glvmLib || !llvmLib) {
   NBLOG(@"native-metal: M36 GLVM load failed (glvm=%p llvm=%p err=%s)",glvmLib,llvmLib,dlerror()?:"none");
   return;
  }
  void (*initFn)(void)=(void (*)(void))dlsym(glvmLib,"oglCodeGenServiceInitialize");
  st.generateIR=(void *(*)(void *,const void *,size_t))dlsym(glvmLib,"oglCodeGenServiceGenerateIR");
  st.contextCreate=(void *(*)(void))dlsym(llvmLib,"LLVMContextCreate");
  st.contextDispose=(void (*)(void *))dlsym(llvmLib,"LLVMContextDispose");
  st.disposeModule=(void (*)(void *))dlsym(llvmLib,"LLVMDisposeModule");
  st.writeBitcode=(void *(*)(void *))dlsym(llvmLib,"LLVMWriteBitcodeToMemoryBuffer");
  st.bufStart=(const char *(*)(void *))dlsym(llvmLib,"LLVMGetBufferStart");
  st.bufSize=(size_t (*)(void *))dlsym(llvmLib,"LLVMGetBufferSize");
  st.bufDispose=(void (*)(void *))dlsym(llvmLib,"LLVMDisposeMemoryBuffer");
  st.getFirstNamedMD=(void *(*)(void *))dlsym(llvmLib,"LLVMGetFirstNamedMetadata");
  st.getNextNamedMD=(void *(*)(void *))dlsym(llvmLib,"LLVMGetNextNamedMetadata");
  st.getNamedMDName=(const char *(*)(void *,size_t *))dlsym(llvmLib,"LLVMGetNamedMetadataName");
  st.getNamedMD=(void *(*)(void *,const char *,size_t))dlsym(llvmLib,"LLVMGetNamedMetadata");
  st.getNamedMDNumOps=(unsigned (*)(void *,const char *))dlsym(llvmLib,"LLVMGetNamedMetadataNumOperands");
  st.getNamedMDOps=(void (*)(void *,const char *,void **))dlsym(llvmLib,"LLVMGetNamedMetadataOperands");
  st.addNamedMDOp=(void (*)(void *,const char *,void *))dlsym(llvmLib,"LLVMAddNamedMetadataOperand");
  st.getMDNodeNumOps=(unsigned (*)(void *))dlsym(llvmLib,"LLVMGetMDNodeNumOperands");
  st.getMDNodeOps=(void (*)(void *,void **))dlsym(llvmLib,"LLVMGetMDNodeOperands");
  st.getMDString=(const char *(*)(void *,unsigned *))dlsym(llvmLib,"LLVMGetMDString");
  st.mdStringInContext=(void *(*)(void *,const char *,unsigned))dlsym(llvmLib,"LLVMMDStringInContext");
  st.mdNodeInContext=(void *(*)(void *,void **,unsigned))dlsym(llvmLib,"LLVMMDNodeInContext");
  st.int32TypeInContext=(void *(*)(void *))dlsym(llvmLib,"LLVMInt32TypeInContext");
  st.constInt=(void *(*)(void *,unsigned long long,int))dlsym(llvmLib,"LLVMConstInt");
  st.eraseNamedMD=(void (*)(void *))dlsym(llvmLib,"_ZN4llvm11NamedMDNode15eraseFromParentEv");
  if(!initFn || !st.generateIR || !st.contextCreate || !st.contextDispose ||
     !st.disposeModule || !st.writeBitcode || !st.bufStart || !st.bufSize || !st.bufDispose ||
     !st.getFirstNamedMD || !st.getNextNamedMD || !st.getNamedMDName || !st.getNamedMD ||
     !st.getNamedMDNumOps || !st.getNamedMDOps || !st.addNamedMDOp || !st.getMDNodeNumOps ||
     !st.getMDNodeOps || !st.getMDString || !st.mdStringInContext || !st.mdNodeInContext ||
     !st.int32TypeInContext || !st.constInt || !st.eraseNamedMD) {
   NBLOG(@"native-metal: M36 GLVM missing required libGLVMPlugin/libLLVM symbol(s)");
   return;
  }
  initFn();
  Dl_info info;
  if(dladdr((const void *)st.generateIR,&info) && info.dli_fbase) {
   const mach_header_64 *header=(const mach_header_64 *)info.dli_fbase;
   const uint8_t *cmd=(const uint8_t *)(header+1);
   for(uint32_t i=0;i<header->ncmds;i++,cmd+=((const load_command *)cmd)->cmdsize)
    if(((const load_command *)cmd)->cmd==LC_UUID){memcpy(st.pluginUuid,((const uuid_command *)cmd)->uuid,16);break;}
  }
  st.ready=true;
  GLOG(@"native-metal: M36r3 GLVM+LLVM direct AIR compiler & metadata normalizer ready");
 });
 return st;
}

static void m36NormalizeGlvmModule(M36GlvmService &glvm,void *ctx,void *mod) {
 // 1. Prune any named metadata list outside metal2vulkan-air's 22-entry allowlist (e.g. opengl.kernel_arg_info).
 for(void *nmd=glvm.getFirstNamedMD(mod);nmd;) {
  void *next=glvm.getNextNamedMD(nmd);
  size_t nameLen=0;
  const char *name=glvm.getNamedMDName(nmd,&nameLen);
  if(!m36IsAllowedAirNamedMetadata(name,nameLen)) {
   glvm.eraseNamedMD(nmd);
  }
  nmd=next;
 }
 void *i32Ty=glvm.int32TypeInContext(ctx);
 // 2. Rewrite !air.language_version when absent or non-"Metal" (libGLVMPlugin emits "OpenGL ES GLSL" / "OpenGL ES Program").
 bool needLangRewrite=true;
 if(void *langNmd=glvm.getNamedMD(mod,"air.language_version",20u)) {
  const unsigned nOps=glvm.getNamedMDNumOps(mod,"air.language_version");
  if(nOps==1u) {
   void *op0=nullptr;
   glvm.getNamedMDOps(mod,"air.language_version",&op0);
   if(op0 && glvm.getMDNodeNumOps(op0)==4u) {
    void *elems[4]={};
    glvm.getMDNodeOps(op0,elems);
    unsigned slen=0u;
    const char *s=elems[0]?glvm.getMDString(elems[0],&slen):nullptr;
    if(!m36ShouldRewriteLanguageVersion(s,slen))needLangRewrite=false;
   }
  }
  if(needLangRewrite)glvm.eraseNamedMD(langNmd);
 }
 if(needLangRewrite && i32Ty) {
  void *vals[4]={
   glvm.mdStringInContext(ctx,"Metal",5u),
   glvm.constInt(i32Ty,kM36AirMajor,0),
   glvm.constInt(i32Ty,kM36AirMinor,0),
   glvm.constInt(i32Ty,kM36AirPatch,0),
  };
  if(vals[0] && vals[1] && vals[2] && vals[3]) {
   void *node=glvm.mdNodeInContext(ctx,vals,4u);
   if(node)glvm.addNamedMDOp(mod,"air.language_version",node);
  }
 }
 // 3. Synthesize !air.version = !{!{i32 2, i32 4, i32 0}} if absent.
 if(!glvm.getNamedMD(mod,"air.version",11u) && i32Ty) {
  void *vals[3]={
   glvm.constInt(i32Ty,kM36AirMajor,0),
   glvm.constInt(i32Ty,kM36AirMinor,0),
   glvm.constInt(i32Ty,kM36AirPatch,0),
  };
  if(vals[0] && vals[1] && vals[2]) {
   void *node=glvm.mdNodeInContext(ctx,vals,3u);
   if(node)glvm.addNamedMDOp(mod,"air.version",node);
  }
 }
 // 4. Filter !air.compile_options to the 5 Metal AIR options accepted by metal2vulkan
 //    (strips air.compile.native_double_disable and resolves duplicates/conflicts).
 if(void *coNmd=glvm.getNamedMD(mod,"air.compile_options",19u)) {
  const unsigned nOps=glvm.getNamedMDNumOps(mod,"air.compile_options");
  std::vector<std::string> rawOpts;
  if(nOps>0u && nOps<=256u) {
   std::vector<void *> ops(nOps,nullptr);
   glvm.getNamedMDOps(mod,"air.compile_options",ops.data());
   for(void *op:ops) {
    if(!op || glvm.getMDNodeNumOps(op)!=1u)continue;
    void *c0=nullptr;
    glvm.getMDNodeOps(op,&c0);
    unsigned slen=0u;
    const char *s=c0?glvm.getMDString(c0,&slen):nullptr;
    if(s && slen>0u && m36IsAllowedAirCompileOption(s,slen))rawOpts.emplace_back(s,slen);
   }
  }
  const std::vector<std::string> kept=m36FilterCompileOptions(rawOpts);
  glvm.eraseNamedMD(coNmd);
  for(const auto &opt:kept) {
   void *ms=glvm.mdStringInContext(ctx,opt.data(),(unsigned)opt.size());
   if(!ms)continue;
   void *mn=glvm.mdNodeInContext(ctx,&ms,1u);
   if(mn)glvm.addNamedMDOp(mod,"air.compile_options",mn);
  }
 }
}

static NSData *m36CompileGlirToAirDirect(const void *glirBody,uint32_t bodyLen,
                                         const void *inputsPtr,size_t inputsLen,
                                         bool isGLES,NSString **failure) {
 M36GlvmService &glvm=m36EnsureGlvmService();
 if(!glvm.ready){*failure=@"libGLVMPlugin/libLLVM direct GLIR compiler unavailable";return nil;}
 std::vector<uint8_t> cacheKey;
 std::string keyErr;
 if(!m36BuildGlirCacheKey(glirBody,bodyLen,inputsPtr,inputsLen,isGLES,cacheKey,&keyErr)) {
  *failure=@(keyErr.c_str());
  return nil;
 }
 NSString *cachedName=shaderCacheName(glvm.pluginUuid,kM36GlvmCacheKeyType,cacheKey);
 NSString *cached=shaderCachePath(cachedName);
 NSData *kept=nil;NSString *keptWarnings=nil;
 if(shaderCacheRead(cached,cachedName,&kept,&keptWarnings)) {
  gCompileCached++;
  *failure=nil;
  return kept;
 }
 __block NSData *airData=nil;
 __block NSString *message=nil;
 {
  std::lock_guard<std::mutex> guard(glvm.lock);
  const uint64_t compileBegan=nowUs();
  onLargeStack(^{
   void *ctx=glvm.contextCreate();
   if(!ctx){message=@"LLVMContextCreate failed";return;}
   void *mod=glvm.generateIR(ctx,glirBody,bodyLen);
   if(!mod){
    glvm.contextDispose(ctx);
    message=@"oglCodeGenServiceGenerateIR returned null module";
    return;
   }
   m36NormalizeGlvmModule(glvm,ctx,mod);
   void *mb=glvm.writeBitcode(mod);
   if(!mb) {
    glvm.disposeModule(mod);
    glvm.contextDispose(ctx);
    message=@"LLVMWriteBitcodeToMemoryBuffer returned null";
    return;
   }
   const char *ptr=glvm.bufStart(mb);
   const size_t len=glvm.bufSize(mb);
   if(!ptr || len<4u || !m36HasAirBitcodeMagic(reinterpret_cast<const uint8_t *>(ptr),len)) {
    message=@"GLVM LLVM bitcode output empty or invalid magic";
   } else {
    airData=[NSData dataWithBytes:ptr length:len];
   }
   glvm.bufDispose(mb);
   glvm.disposeModule(mod);
   glvm.contextDispose(ctx);
  });
  gTimeCompile.add(compileBegan);
 }
 *failure=message;
 if(!message && airData)shaderCacheWrite(cached,airData,nil);
 return message?nil:airData;
}"""
    src = replace_once(src, old_codegen, new_codegen, "M36-1r2 direct libGLVMPlugin+libLLVM compiler")

    # 1b. M36-2r2: Strip base descriptor swizzle ONLY when writeSwizzleEnabled SPI is set with write usage
    old_tex_desc = """ *out={(uint64_t)d.textureType,(uint64_t)d.pixelFormat,d.width,d.height,d.depth,d.mipmapLevelCount,d.sampleCount,d.arrayLength,(uint64_t)d.usage,(uint64_t)d.resourceOptions,
       textureRotation(d),textureFlag(d,"framebufferOnly"),textureFlag(d,"isDrawable"),packedSwizzle(d.swizzle),(uint64_t)d.allowGPUOptimizedContents};"""
    new_tex_desc = """ *out={(uint64_t)d.textureType,(uint64_t)d.pixelFormat,d.width,d.height,d.depth,d.mipmapLevelCount,d.sampleCount,d.arrayLength,(uint64_t)d.usage,(uint64_t)d.resourceOptions,
       textureRotation(d),textureFlag(d,"framebufferOnly"),textureFlag(d,"isDrawable"),packedSwizzle(d.swizzle),(uint64_t)d.allowGPUOptimizedContents};
 if(m36ShouldStripWriteSwizzle(textureFlag(d,"writeSwizzleEnabled")!=0,out->usage,out->swizzle)) {
  out->swizzle=kM36SwizzleChannelsDefault;
 }"""
    src = replace_once(src, old_tex_desc, new_tex_desc, "M36-2r2 textureDescriptor writeSwizzleEnabled guard")

    # 1c. M36-2r2: Expose NBTexture::swizzleKey and isWriteSwizzleEnabled for AppleMetalGLRenderer
    old_nbtex_swizzle = """- (MTLTextureSwizzleChannels)swizzle {
 const uint64_t s=_descriptor.swizzle;
 return MTLTextureSwizzleChannelsMake((MTLTextureSwizzle)(s&255),(MTLTextureSwizzle)((s>>8)&255),(MTLTextureSwizzle)((s>>16)&255),(MTLTextureSwizzle)((s>>24)&255));
}"""
    new_nbtex_swizzle = """- (MTLTextureSwizzleChannels)swizzle {
 const uint64_t s=_descriptor.swizzle;
 return MTLTextureSwizzleChannelsMake((MTLTextureSwizzle)(s&255),(MTLTextureSwizzle)((s>>8)&255),(MTLTextureSwizzle)((s>>16)&255),(MTLTextureSwizzle)((s>>24)&255));
}
// M36-2r2: AppleMetalGLRenderer!GLRTextureResource::updateSampleViewIfNeeded queries [tex swizzleKey]
// and automatically creates a sample-only swizzled view when it differs from the GL swizzle.
- (uint32_t)swizzleKey {return m36TextureSwizzleKey(_descriptor.swizzle);}
- (BOOL)isWriteSwizzleEnabled {return NO;}"""
    src = replace_once(src, old_nbtex_swizzle, new_nbtex_swizzle, "M36-2r2 NBTexture swizzleKey")

    # 2. Add NBTexture::generateMipmapLevel:slice: (M36-2 guarded CPU 2x2 box-filter mipmap)
    old_tex_end = """- (id<MTLTexture>)newTextureViewWithPixelFormat:(MTLPixelFormat)format {
 const uint32_t origXr10=(_xr10 && isXr10Format(format))?(uint32_t)format:0;"""
    new_tex_end = """// M36-2: AppleMetalGLRenderer CPU mipmap fallback (GLDTextureRec::generateMipmapsWithCPU).
- (void)generateMipmapLevel:(NSUInteger)level slice:(NSUInteger)slice {
 if(level==0 || level>=_descriptor.levels || slice>=_descriptor.array_length)return;
 if(self.storageMode==MTLStorageModePrivate || _descriptor.samples>1)return;
 const uint64_t fmt=_descriptor.format;
 const bool is4bpp=(fmt==MTLPixelFormatRGBA8Unorm || fmt==MTLPixelFormatRGBA8Unorm_sRGB ||
                    fmt==MTLPixelFormatBGRA8Unorm || fmt==MTLPixelFormatBGRA8Unorm_sRGB);
 if(!is4bpp)return;
 const NSUInteger sw=std::max<NSUInteger>(1,(NSUInteger)_descriptor.width>>(level-1));
 const NSUInteger sh=std::max<NSUInteger>(1,(NSUInteger)_descriptor.height>>(level-1));
 const NSUInteger dw=std::max<NSUInteger>(1,(NSUInteger)_descriptor.width>>level);
 const NSUInteger dh=std::max<NSUInteger>(1,(NSUInteger)_descriptor.height>>level);
 if(sw>16384 || sh>16384 || dw>16384 || dh>16384)return;
 const size_t sRow=sw*4u, dRow=dw*4u;
 std::vector<uint8_t> srcBuf(sRow*sh,0), dstBuf(dRow*dh,0);
 [self getBytes:srcBuf.data() bytesPerRow:sRow bytesPerImage:sRow*sh
     fromRegion:MTLRegionMake2D(0,0,sw,sh) mipmapLevel:level-1 slice:slice];
 for(NSUInteger y=0;y<dh;++y) {
  const NSUInteger sy0=std::min(y*2u,sh-1u), sy1=std::min(sy0+1u,sh-1u);
  for(NSUInteger x=0;x<dw;++x) {
   const NSUInteger sx0=std::min(x*2u,sw-1u), sx1=std::min(sx0+1u,sw-1u);
   const uint8_t *p00=&srcBuf[sy0*sRow+sx0*4u];
   const uint8_t *p10=&srcBuf[sy0*sRow+sx1*4u];
   const uint8_t *p01=&srcBuf[sy1*sRow+sx0*4u];
   const uint8_t *p11=&srcBuf[sy1*sRow+sx1*4u];
   uint8_t *out=&dstBuf[y*dRow+x*4u];
   for(unsigned c=0;c<4u;++c)out[c]=(uint8_t)(((uint32_t)p00[c]+p10[c]+p01[c]+p11[c]+2u)>>2);
  }
 }
 [self replaceRegion:MTLRegionMake2D(0,0,dw,dh) mipmapLevel:level slice:slice
           withBytes:dstBuf.data() bytesPerRow:dRow bytesPerImage:dRow*dh];
}
- (id<MTLTexture>)newTextureViewWithPixelFormat:(MTLPixelFormat)format {
 const uint32_t origXr10=(_xr10 && isXr10Format(format))?(uint32_t)format:0;"""
    src = replace_once(src, old_tex_end, new_tex_end, "M36-2 NBTexture generateMipmapLevel:slice:")

    # 3. Add lazy built-in MSL late-resolve render pipeline cache (right after m35FallbackQuadVertexFunction)
    old_m35_quad_end = """ return cachedFn;
}
@implementation NBArgumentEncoder"""
    new_m35_quad_end = r""" return cachedFn;
}

// M36-3: Lazy built-in MSL render pipeline for late MSAA resolve / yInvert resolve
// triggered by AppleMetalGLRenderer setColorResolveTexture:slice:depthPlane:level:[yInvert:]atIndex:.
// Compiled & cached strictly on the calling thread before encodeLaterPinned so the encode queue
// never invokes ObjC or MTLCompiler.
struct M36ResolveParams {
 uint32_t level;
 uint32_t yInvert;
 uint32_t width;
 uint32_t height;
};
@class NBRenderPipeline;
static NBRenderPipeline *m36LateResolvePipeline(MTLPixelFormat dstFormat,bool isMsaa) {
 static std::mutex lock;
 static NmbDevice *cachedDev=nullptr;
 static id<MTLLibrary> cachedLib=nil;
 static std::unordered_map<uint64_t,__strong NBRenderPipeline *> cachedPipes;
 const uint64_t key=((uint64_t)dstFormat<<1)|(isMsaa?1ull:0ull);
 {
  std::lock_guard<std::mutex> g(lock);
  if(cachedDev!=gDevice){cachedDev=gDevice;cachedLib=nil;cachedPipes.clear();}
  auto it=cachedPipes.find(key);
  if(it!=cachedPipes.end())return it->second;
 }
 id<MTLDevice> dev=(id<MTLDevice>)gDeviceObject;
 if(!dev)return nil;
 id<MTLLibrary> lib=nil;
 {
  std::lock_guard<std::mutex> g(lock);
  lib=cachedLib;
 }
 if(!lib) {
  static NSString *const kResolveSrc=
      @"#include <metal_stdlib>\n"
       "using namespace metal;\n"
       "struct M36ResOut { float4 pos [[position]]; };\n"
       "struct M36ResParams { uint level; uint yInvert; uint width; uint height; };\n"
       "vertex M36ResOut m36_late_resolve_vs(uint vid [[vertex_id]]) {\n"
       " const float2 p[4]={float2(-1,-1),float2(1,-1),float2(-1,1),float2(1,1)};\n"
       " M36ResOut o; o.pos=float4(p[vid&3u],0.0f,1.0f); return o;\n"
       "}\n"
       "fragment float4 m36_late_resolve_ms_fs(M36ResOut in [[stage_in]],\n"
       "                                       texture2d_ms<float> src [[texture(0)]],\n"
       "                                       constant M36ResParams &p [[buffer(0)]]) {\n"
       " uint w=src.get_width(), h=src.get_height();\n"
       " uint x=min((uint)in.pos.x, w>0u?w-1u:0u);\n"
       " uint y=min((uint)in.pos.y, h>0u?h-1u:0u);\n"
       " if(p.yInvert && h>0u) y=(h-1u)-y;\n"
       " uint n=max(src.get_num_samples(),1u);\n"
       " float4 sum=float4(0.0f);\n"
       " for(uint s=0u;s<n;++s) sum+=src.read(uint2(x,y),s);\n"
       " return sum/float(n);\n"
       "}\n"
       "fragment float4 m36_late_resolve_2d_fs(M36ResOut in [[stage_in]],\n"
       "                                       texture2d<float> src [[texture(0)]],\n"
       "                                       constant M36ResParams &p [[buffer(0)]]) {\n"
       " uint w=src.get_width(p.level), h=src.get_height(p.level);\n"
       " uint x=min((uint)in.pos.x, w>0u?w-1u:0u);\n"
       " uint y=min((uint)in.pos.y, h>0u?h-1u:0u);\n"
       " if(p.yInvert && h>0u) y=(h-1u)-y;\n"
       " return src.read(uint2(x,y),p.level);\n"
       "}\n";
  NSError *err=nil;
  lib=[dev newLibraryWithSource:kResolveSrc options:nil error:&err];
  if(!lib){NBLOG(@"native-metal: M36 late-resolve library compile failed: %@",err.localizedDescription);return nil;}
  std::lock_guard<std::mutex> g(lock);
  if(cachedDev==gDevice && !cachedLib)cachedLib=lib;
  else if(cachedLib)lib=cachedLib;
 }
 id<MTLFunction> vs=[lib newFunctionWithName:@"m36_late_resolve_vs"];
 id<MTLFunction> fs=[lib newFunctionWithName:isMsaa?@"m36_late_resolve_ms_fs":@"m36_late_resolve_2d_fs"];
 if(!vs || !fs)return nil;
 MTLRenderPipelineDescriptor *rpd=[MTLRenderPipelineDescriptor new];
 rpd.vertexFunction=vs;
 rpd.fragmentFunction=fs;
 rpd.colorAttachments[0].pixelFormat=dstFormat;
 NSError *perr=nil;
 id<MTLRenderPipelineState> pso=[dev newRenderPipelineStateWithDescriptor:rpd error:&perr];
 if(!pso || ![(id)pso isKindOfClass:[NBRenderPipeline class]]) {
  NBLOG(@"native-metal: M36 late-resolve pipeline failed (fmt %lu msaa %d): %@",(unsigned long)dstFormat,(int)isMsaa,perr.localizedDescription);
  return nil;
 }
 std::lock_guard<std::mutex> g(lock);
 if(cachedDev==gDevice)cachedPipes[key]=(NBRenderPipeline *)pso;
 return (NBRenderPipeline *)pso;
}
@implementation NBArgumentEncoder"""
    src = replace_once(src, old_m35_quad_end, new_m35_quad_end, "M36-3 m36LateResolvePipeline")

    # 4. Add M36LateResolveState * pointer on NBEncoder + cleanup in nbEncoderCleanup + execute in endEncoding
    old_nbenc_ivars = """ DrawStateNote *_drawNote;
 M35VisibilityState *_visibilityState;
}"""
    new_nbenc_ivars = """ DrawStateNote *_drawNote;
 M35VisibilityState *_visibilityState;
 M36LateResolveState *_m36LateResolves;
}"""
    src = replace_once(src, old_nbenc_ivars, new_nbenc_ivars, "M36-3 NBEncoder ivar _m36LateResolves")

    old_nbenc_cleanup = """ if(e->_visibilityState){delete e->_visibilityState;e->_visibilityState=nullptr;}
}"""
    new_nbenc_cleanup = """ if(e->_visibilityState){delete e->_visibilityState;e->_visibilityState=nullptr;}
 if(e->_m36LateResolves){delete e->_m36LateResolves;e->_m36LateResolves=nullptr;}
}"""
    src = replace_once(src, old_nbenc_cleanup, new_nbenc_cleanup, "M36-3 nbEncoderCleanup")

    old_end_enc_pre = """  }
 }
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,visPlan,visAccumHandle]{
  std::unique_ptr<M35VisResolvePlan> visGuard(visPlan);"""
    new_end_enc_pre = """  }
 }
 std::vector<M36LateResolveEntry> *latePlan=nullptr;
 if(__builtin_expect(_m36LateResolves!=nullptr,0)) {
  std::vector<M36LateResolveEntry> active=_m36LateResolves->collectActive();
  delete _m36LateResolves;
  _m36LateResolves=nullptr;
  if(!active.empty()) {
   for(auto &e:active) {
    if(m36NeedsShaderResolve(e.srcSamples,e.dstSamples,e.yInvert)) {
     NBRenderPipeline *rp=m36LateResolvePipeline((MTLPixelFormat)e.dstFormat,e.srcSamples>1u);
     if(rp && rp.handle) {
      [_commandBuffer own:rp];
      e.pipelineHandle=rp.handle;
     }
    }
   }
   latePlan=new std::vector<M36LateResolveEntry>(std::move(active));
  }
 }
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,visPlan,visAccumHandle,latePlan]{
  std::unique_ptr<M35VisResolvePlan> visGuard(visPlan);
  std::unique_ptr<std::vector<M36LateResolveEntry>> lateGuard(latePlan);"""
    src = replace_once(src, old_end_enc_pre, new_end_enc_pre, "M36-3 NBEncoder endEncoding latePlan capture")

    old_end_enc_post = """    encCheck(enc,nmb_encoder_end(comp),"visibility resolve compute end");
   }
  }
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);"""
    new_end_enc_post = """    encCheck(enc,nmb_encoder_end(comp),"visibility resolve compute end");
   }
  }
  if(__builtin_expect(lateGuard && !lateGuard->empty(),0)) {
   for(const auto &lr:*lateGuard) {
    NmbTexture *srcH=static_cast<NmbTexture *>(lr.srcTex);
    NmbTexture *dstH=static_cast<NmbTexture *>(lr.dstTex);
    if(!srcH || !dstH || !lr.width || !lr.height)continue;
    if(!m36NeedsShaderResolve(lr.srcSamples,lr.dstSamples,lr.yInvert)) {
     NmbEncoder *blit=nmb_blit_encoder_new(enc->_commandBuffer.handle);
     if(!blit){[enc check:false what:"late color resolve blit"];continue;}
     const uint64_t srcOrg[3]={0,0,lr.srcDepth}, dstOrg[3]={0,0,lr.dstDepth}, sz[3]={lr.width,lr.height,1};
     encCheck(enc,nmb_blit_copy_texture(blit,srcH,lr.srcSlice,lr.srcLevel,srcOrg,sz,dstH,lr.dstSlice,lr.dstLevel,dstOrg),"late color resolve copy");
     encCheck(enc,nmb_encoder_end(blit),"late color resolve blit end");
    } else if(lr.pipelineHandle) {
     NmbRenderPassDescriptor rpd={};
     rpd.colors[0].texture=dstH;
     rpd.colors[0].level=lr.dstLevel;
     rpd.colors[0].slice=lr.dstSlice;
     rpd.colors[0].depth_plane=lr.dstDepth;
     rpd.colors[0].load=MTLLoadActionDontCare;
     rpd.colors[0].store=MTLStoreActionStore;
     rpd.width=lr.width;
     rpd.height=lr.height;
     rpd.samples=1;
     NmbEncoder *re=nmb_render_encoder_new(enc->_commandBuffer.handle,&rpd);
     if(!re){[enc check:false what:"late color resolve render"];continue;}
     encCheck(enc,nmb_render_set_pipeline(re,static_cast<NmbRenderPipeline *>(lr.pipelineHandle)),"late resolve pipeline");
     encCheck(enc,nmb_encoder_set_texture(re,2,srcH,0),"late resolve src texture");
     const M36ResolveParams params={(uint32_t)lr.srcLevel,lr.yInvert?1u:0u,lr.width,lr.height};
     encCheck(enc,nmb_encoder_set_bytes(re,2,&params,sizeof params,0),"late resolve params");
     encCheck(enc,nmb_render_draw(re,MTLPrimitiveTypeTriangleStrip,0,4,1,0),"late resolve draw");
     encCheck(enc,nmb_encoder_end(re),"late resolve render end");
    }
   }
  }
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);"""
    src = replace_once(src, old_end_enc_post, new_end_enc_post, "M36-3 NBEncoder endEncoding latePlan execute")

    # 5. Add NBRenderEncoder OpenGL state ivars + yInvert + setViewportTransformEnabled + 6 SPIs
    old_re_ivars = """ bool _hasViewport1,_hasScissor1,_hasPipeline,_hasDepthStencil;
}"""
    new_re_ivars = """ bool _hasViewport1,_hasScissor1,_hasPipeline,_hasDepthStencil;
 // M36-2/M36-3: AppleMetalGLRenderer yInvert, viewportTransformEnabled & color attachment metadata
 uint32_t _glTargetW,_glTargetH;
 bool _glYInvert;
 bool _viewportTransformEnabled;
 NmbTexture *_glColorTex[8];
 uint64_t _glColorLevel[8],_glColorSlice[8],_glColorDepth[8],_glColorFormat[8];
 uint32_t _glColorSamples[8],_glColorW[8],_glColorH[8];
}"""
    src = replace_once(src, old_re_ivars, new_re_ivars, "M36-3 NBRenderEncoder ivars")

    # 5b. Intercept setVertexBytes when _viewportTransformEnabled == false (Blit pixel->NDC)
    old_set_vbytes = """- (void)setVertexBytes:(const void *)p length:(NSUInteger)n atIndex:(NSUInteger)i {[self bytes:p length:n index:i stage:1];}"""
    new_set_vbytes = """- (void)setVertexBytes:(const void *)p length:(NSUInteger)n atIndex:(NSUInteger)i {
 if(__builtin_expect(!_viewportTransformEnabled && i==0 && n==kM36BlitQuadByteLength,0)) {
  float ndc[24];
  if(m36TransformBlitVerticesToNdc(p,n,_glTargetW,_glTargetH,ndc)) {
   [self bytes:ndc length:sizeof ndc index:i stage:1];
   return;
  }
 }
 [self bytes:p length:n index:i stage:1];
}"""
    src = replace_once(src, old_set_vbytes, new_set_vbytes, "M36-3 setVertexBytes pixel->NDC")

    # 5c. Apply yInvert flip in setViewport:, setViewports:count:, setScissorRect:, setScissorRects:count:, setFrontFacingWinding:
    old_set_vp = """- (void)setViewport:(MTLViewport)v {
 MetalTimeScope mtlScope;
 const std::array<double,6> values={v.originX,v.originY,v.width,v.height,v.znear,v.zfar};"""
    new_set_vp = """- (void)setViewport:(MTLViewport)v {
 MetalTimeScope mtlScope;
 std::array<double,6> values={v.originX,v.originY,v.width,v.height,v.znear,v.zfar};
 if(__builtin_expect(_glYInvert && _glTargetH>0,0))m36FlipViewportY(values.data(),_glTargetH);"""
    src = replace_once(src, old_set_vp, new_set_vp, "M36-3 setViewport yInvert")

    old_set_vps = """  dst[0]=v[i].originX;dst[1]=v[i].originY;dst[2]=v[i].width;dst[3]=v[i].height;dst[4]=v[i].znear;dst[5]=v[i].zfar;
 }"""
    new_set_vps = """  dst[0]=v[i].originX;dst[1]=v[i].originY;dst[2]=v[i].width;dst[3]=v[i].height;dst[4]=v[i].znear;dst[5]=v[i].zfar;
  if(__builtin_expect(_glYInvert && _glTargetH>0,0))m36FlipViewportY(dst,_glTargetH);
 }"""
    src = replace_once(src, old_set_vps, new_set_vps, "M36-3 setViewports yInvert")

    old_set_scs = """  dst[0]=r[i].x;dst[1]=r[i].y;dst[2]=r[i].width;dst[3]=r[i].height;
 }"""
    new_set_scs = """  dst[0]=r[i].x;dst[1]=r[i].y;dst[2]=r[i].width;dst[3]=r[i].height;
  if(__builtin_expect(_glYInvert && _glTargetH>0,0))m36FlipScissorY(dst,_glTargetH);
 }"""
    src = replace_once(src, old_set_scs, new_set_scs, "M36-3 setScissorRects yInvert")

    old_set_sc = """- (void)setScissorRect:(MTLScissorRect)r {
 MetalTimeScope mtlScope;
 const std::array<uint64_t,4> values={r.x,r.y,r.width,r.height};"""
    new_set_sc = """- (void)setScissorRect:(MTLScissorRect)r {
 MetalTimeScope mtlScope;
 std::array<uint64_t,4> values={r.x,r.y,r.width,r.height};
 if(__builtin_expect(_glYInvert && _glTargetH>0,0)) {
  m36FlipScissorY(values.data(),_glTargetH);
  r.y=(NSUInteger)values[1];r.height=(NSUInteger)values[3];
 }"""
    src = replace_once(src, old_set_sc, new_set_sc, "M36-3 setScissorRect yInvert")

    old_set_wind = """- (void)setFrontFacingWinding:(MTLWinding)w {
 const uint64_t v=(uint64_t)w;"""
    new_set_wind = """- (void)setFrontFacingWinding:(MTLWinding)w {
 const uint64_t v=m36FlipWinding((uint64_t)w,_glYInvert);"""
    src = replace_once(src, old_set_wind, new_set_wind, "M36-3 setFrontFacingWinding yInvert")

    # 5d. Upgrade setColorStoreAction:atIndex: for late resolves + add all NBRenderEncoder GL SPIs
    old_color_store = """- (void)setColorStoreAction:(MTLStoreAction)action atIndex:(NSUInteger)index {
 const uint64_t rawAction=(uint64_t)action;
 const uint32_t slot=(uint32_t)index;
 __unsafe_unretained NBRenderEncoder *enc=self;
 encodeLaterPinned(enc,[enc,rawAction,slot]{
  const uint64_t runtimeAction=slot<8?updateSingleSampleStoreAction(enc,(uint8_t)slot,rawAction):rawAction;
  encCheck(enc,nmb_render_set_color_store_action(enc->_handle,runtimeAction,slot),"setColorStoreAction");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}"""
    new_color_store = """- (void)setColorStoreAction:(MTLStoreAction)action atIndex:(NSUInteger)index {
 uint64_t rawAction=(uint64_t)action;
 const uint32_t slot=(uint32_t)index;
 if(__builtin_expect(_m36LateResolves!=nullptr && slot<kM36MaxColorAttachments,0)) {
  rawAction=_m36LateResolves->updateStoreAction((uint8_t)slot,rawAction);
 }
 __unsafe_unretained NBRenderEncoder *enc=self;
 encodeLaterPinned(enc,[enc,rawAction,slot]{
  const uint64_t runtimeAction=slot<8?updateSingleSampleStoreAction(enc,(uint8_t)slot,rawAction):rawAction;
  encCheck(enc,nmb_render_set_color_store_action(enc->_handle,runtimeAction,slot),"setColorStoreAction");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
// M36-2: AppleMetalGLRenderer private render-encoder SPIs
- (void)setDepthCleared {}
- (void)setStencilCleared {}
- (void)setCommandDataCorruptModeSPI:(NSUInteger)mode {(void)mode;}
- (void)setProvokingVertexMode:(NSUInteger)mode {(void)mode;}
- (void)setAlphaTestReferenceValue:(float)value {(void)value;}
- (void)setViewportTransformEnabled:(BOOL)enabled {
 _viewportTransformEnabled=enabled?true:false;
}
- (void)setColorResolveTexture:(id<MTLTexture>)texture slice:(NSUInteger)slice depthPlane:(NSUInteger)depthPlane
                         level:(NSUInteger)level yInvert:(BOOL)yInvert atIndex:(NSUInteger)index {
 if(index>=kM36MaxColorAttachments)return;
 if(!texture)return;
 if(![(id)texture isKindOfClass:[NBTexture class]]){[self.commandBuffer refuse:@"foreign color resolve texture"];return;}
 NBTexture *dst=(NBTexture *)texture;
 [self.commandBuffer own:dst];
 [self.commandBuffer noteSurfaceWrite:dst];
 if(dst.surface)[self.commandBuffer.surfaces addObject:dst];
 if(!_glColorTex[index])return;
 if(!_m36LateResolves)_m36LateResolves=new M36LateResolveState();
 M36LateResolveEntry e{};
 e.srcTex=_glColorTex[index];
 e.srcLevel=_glColorLevel[index];
 e.srcSlice=_glColorSlice[index];
 e.srcDepth=_glColorDepth[index];
 e.srcSamples=_glColorSamples[index]?_glColorSamples[index]:1u;
 e.dstTex=dst.handle;
 e.dstLevel=(uint64_t)level;
 e.dstSlice=(uint64_t)slice;
 e.dstDepth=(uint64_t)depthPlane;
 e.dstSamples=dst.sampleCount?(uint32_t)dst.sampleCount:1u;
 e.dstFormat=(uint64_t)dst.pixelFormat;
 const uint32_t dstW=std::max<uint32_t>(1u,(uint32_t)(dst.width>>level));
 const uint32_t dstH=std::max<uint32_t>(1u,(uint32_t)(dst.height>>level));
 e.width=std::min(_glColorW[index]?_glColorW[index]:dstW,dstW);
 e.height=std::min(_glColorH[index]?_glColorH[index]:dstH,dstH);
 e.slot=(uint8_t)index;
 e.yInvert=yInvert?true:false;
 e.active=true;
 _m36LateResolves->setSlot(e);
}
- (void)setColorResolveTexture:(id<MTLTexture>)texture slice:(NSUInteger)slice depthPlane:(NSUInteger)depthPlane
                         level:(NSUInteger)level atIndex:(NSUInteger)index {
 [self setColorResolveTexture:texture slice:slice depthPlane:depthPlane level:level yInvert:NO atIndex:index];
}"""
    src = replace_once(src, old_color_store, new_color_store, "M36-2/M36-3 NBRenderEncoder GL SPIs")

    # 6. Capture color attachment metadata + yInvert in NBCommandBuffer::renderCommandEncoderWithDescriptor:
    #    and expose sampledRenderCommandEncoderWithDescriptor:programInfoBuffer:capacity: + setCommandDataCorruptModeSPI:
    old_cb_pass_start = """ NmbRenderPassDescriptor pass={};
 std::vector<SingleSampleCopy> resolveCopies;"""
    new_cb_pass_start = """ NmbRenderPassDescriptor pass={};
 std::vector<SingleSampleCopy> resolveCopies;
 bool glYInvert=false;
 NmbTexture *glColorTex[8]={};
 uint64_t glColorLevel[8]={},glColorSlice[8]={},glColorDepth[8]={},glColorFormat[8]={};
 uint32_t glColorSamples[8]={},glColorW[8]={},glColorH[8]={};
 static SEL kSelYInvert=sel_registerName("yInvert");"""
    src = replace_once(src, old_cb_pass_start, new_cb_pass_start, "M36-3 NBCommandBuffer yInvert locals")

    old_cb_att_set = """  out.texture=texture.handle;out.level=a.level;out.slice=a.slice;out.depth_plane=a.depthPlane;out.load=a.loadAction;out.store=a.storeAction;"""
    new_cb_att_set = """  out.texture=texture.handle;out.level=a.level;out.slice=a.slice;out.depth_plane=a.depthPlane;out.load=a.loadAction;out.store=a.storeAction;
  if(attachmentIndex<8) {
   glColorTex[attachmentIndex]=texture.handle;
   glColorLevel[attachmentIndex]=a.level;
   glColorSlice[attachmentIndex]=a.slice;
   glColorDepth[attachmentIndex]=a.depthPlane;
   glColorFormat[attachmentIndex]=(uint64_t)texture.pixelFormat;
   glColorSamples[attachmentIndex]=texture.sampleCount?(uint32_t)texture.sampleCount:1u;
   glColorW[attachmentIndex]=std::max<uint32_t>(1u,(uint32_t)(texture.width>>a.level));
   glColorH[attachmentIndex]=std::max<uint32_t>(1u,(uint32_t)(texture.height>>a.level));
   if(attachmentIndex==0 && [a respondsToSelector:kSelYInvert]) {
    if(((BOOL (*)(id,SEL))objc_msgSend)(a,kSelYInvert))glYInvert=true;
   }
  }"""
    src = replace_once(src, old_cb_att_set, new_cb_att_set, "M36-3 NBCommandBuffer capture color attachment + yInvert")

    old_cb_ret = """ encoder.passKey=(t0?(uint64_t)t0.pixelFormat:0)|(color0Load<<16)|
  (uint64_t)([(id)t0 isKindOfClass:[NBTexture class]] && ((NBTexture *)t0).surface?1:0)<<18|big<<19;
 return (id<MTLRenderCommandEncoder>)encoder;
}"""
    new_cb_ret = """ encoder.passKey=(t0?(uint64_t)t0.pixelFormat:0)|(color0Load<<16)|
  (uint64_t)([(id)t0 isKindOfClass:[NBTexture class]] && ((NBTexture *)t0).surface?1:0)<<18|big<<19;
 encoder->_viewportTransformEnabled=true;
 encoder->_glYInvert=glYInvert;
 memcpy(encoder->_glColorTex,glColorTex,sizeof glColorTex);
 memcpy(encoder->_glColorLevel,glColorLevel,sizeof glColorLevel);
 memcpy(encoder->_glColorSlice,glColorSlice,sizeof glColorSlice);
 memcpy(encoder->_glColorDepth,glColorDepth,sizeof glColorDepth);
 memcpy(encoder->_glColorFormat,glColorFormat,sizeof glColorFormat);
 memcpy(encoder->_glColorSamples,glColorSamples,sizeof glColorSamples);
 memcpy(encoder->_glColorW,glColorW,sizeof glColorW);
 memcpy(encoder->_glColorH,glColorH,sizeof glColorH);
 {
  const uint32_t tw=pass.width?(uint32_t)pass.width:(glColorW[0]?glColorW[0]:(t0?(uint32_t)t0.width:0u));
  const uint32_t th=pass.height?(uint32_t)pass.height:(glColorH[0]?glColorH[0]:(t0?(uint32_t)t0.height:0u));
  encoder->_glTargetW=tw;
  encoder->_glTargetH=th;
  if(__builtin_expect(glYInvert && tw>0u && th>0u,0)) {
   // Default Metal viewport (0,0,tw,th) flipped for PBE yInvert -> (0,th,tw,-th), and default CW winding flipped -> CCW.
   [encoder setViewport:(MTLViewport){0.0,0.0,(double)tw,(double)th,0.0,1.0}];
   [encoder setFrontFacingWinding:MTLWindingClockwise];
  }
 }
 return (id<MTLRenderCommandEncoder>)encoder;
}
// M36-2: AppleMetalGLRenderer calls sampledRenderCommandEncoderWithDescriptor:programInfoBuffer:capacity:
// to open every OpenGL render pass; delegate directly to renderCommandEncoderWithDescriptor:.
- (id<MTLRenderCommandEncoder>)sampledRenderCommandEncoderWithDescriptor:(MTLRenderPassDescriptor *)d
                                                       programInfoBuffer:(void *)buf
                                                                capacity:(NSUInteger)cap {
 (void)buf;(void)cap;
 return [self renderCommandEncoderWithDescriptor:d];
}
- (void)setCommandDataCorruptModeSPI:(NSUInteger)mode {(void)mode;}"""
    src = replace_once(src, old_cb_ret, new_cb_ret, "M36-2/M36-3 NBCommandBuffer yInvert init & sampledRenderCommandEncoder")

    # 7. Add NBDeviceMethods SPIs (M36-1 GLIR compilation + M36-2 maxFramebufferStorageBits / alignment / familyName / etc.)
    old_dev_props = """- (NSUInteger)iosurfaceTextureAlignmentBytes {return 16;}
- (NSUInteger)iosurfaceReadOnlyTextureAlignmentBytes {return 16;}"""
    new_dev_props = """- (NSUInteger)iosurfaceTextureAlignmentBytes {return 16;}
- (NSUInteger)iosurfaceReadOnlyTextureAlignmentBytes {return 16;}
// M36-2: AppleMetalGLRenderer required device SPIs (without these, FBO completeness fails with 0
// storage bits and linear texture stride aligns with &(-0)==0 producing 0-byte buffers).
- (NSUInteger)maxFramebufferStorageBits {return 512;}
- (NSUInteger)deviceLinearTextureAlignmentBytes {return 64;}
- (NSString *)familyName {return gName?:@"Qualcomm Adreno 830";}
- (id)getShaderCacheKeys {return nil;}
- (BOOL)mapShaderSampleBufferWithBuffer:(void *)buffer capacity:(size_t)capacity size:(size_t)size {(void)buffer;(void)capacity;(void)size;return NO;}
- (void)unmapShaderSampleBuffer {}
- (void)setCommandDataCorruptModeSPI:(NSUInteger)mode {(void)mode;}"""
    src = replace_once(src, old_dev_props, new_dev_props, "M36-2 NBDeviceMethods SPIs")

    old_dev_newlib = """- (id<MTLLibrary>)newDefaultLibrary {return [(id<MTLDevice>)self newDefaultLibraryWithBundle:[NSBundle mainBundle] error:nil];}"""
    new_dev_newlib = """- (id<MTLLibrary>)newDefaultLibrary {return [(id<MTLDevice>)self newDefaultLibraryWithBundle:[NSBundle mainBundle] error:nil];}
// M36-1r2: Direct in-process libGLVMPlugin + libLLVM GLESIR / GLIR compilation for AppleMetalGLRenderer.
static id<MTLFunction> m36CompileGlirFunction(void *glir,dispatch_data_t inputs,MTLFunctionType type,bool isGLES) {
 if(!glir || !gDevice)return nil;
 const void *inputsPtr=nullptr;
 size_t inputsLen=0;
 dispatch_data_t mappedInputs=nil;
 if(inputs)mappedInputs=dispatch_data_create_map(inputs,&inputsPtr,&inputsLen);
 uint32_t bodyLen=0u;
 std::string valErr;
 if(!m36ValidateGlirPayload(glir,inputsPtr,inputsLen,bodyLen,&valErr)) {
  gM36GlirFailed++;
  NBLOG(@"native-metal: M36 GLIR payload invalid: %s",valErr.c_str());
  (void)mappedInputs;
  return nil;
 }
 const uint8_t *glirBody=static_cast<const uint8_t *>(glir)+4u;
 NSString *failure=nil;
 NSData *airData=m36CompileGlirToAirDirect(glirBody,bodyLen,inputsPtr,inputsLen,isGLES,&failure);
 if(!airData || !airData.length) {
  gM36GlirFailed++;
  NBLOG(@"native-metal: M36 GLIR direct compile failed (type=%lu): %@",(unsigned long)type,failure?:@"empty");
  noteProblem([@"GLIR compile: " stringByAppendingString:[(failure?:@"empty") substringToIndex:MIN((failure?:@"empty").length,(NSUInteger)120)]]);
  (void)mappedInputs;
  return nil;
 }
 const uint64_t libBegan=nowUs();
 NmbLibrary *libHandle=nmb_library_new(gDevice,airData.bytes,airData.length,true);
 gTimeLibrary.add(libBegan);
 if(!libHandle) {
  gM36GlirFailed++;
  NBLOG(@"native-metal: M36 GLIR AIR library load failed (%lu B): %@",(unsigned long)airData.length,lastError());
  (void)mappedInputs;
  return nil;
 }
 const uint32_t fnCount=nmb_library_function_count(libHandle);
 NmbFunction *chosenHandle=nullptr;
 NSString *chosenName=nil;
 NmbFunction *firstHandle=nullptr;
 NSString *firstName=nil;
 for(uint32_t i=0;i<fnCount;++i) {
  char stackBuf[1024]={};
  size_t need=nmb_library_function_name(libHandle,i,stackBuf,sizeof stackBuf);
  std::string fnStr;
  if(need>0 && need<sizeof stackBuf) {
   fnStr.assign(stackBuf);
  } else if(need>=sizeof stackBuf && need<65536u) {
   std::vector<char> dyn(need+2u,0);
   nmb_library_function_name(libHandle,i,dyn.data(),dyn.size());
   fnStr.assign(dyn.data());
  }
  if(fnStr.empty())continue;
  NmbFunction *fh=nmb_function_new(libHandle,fnStr.c_str());
  if(!fh)continue;
  NSString *nsName=[NSString stringWithUTF8String:fnStr.c_str()];
  if(!firstHandle){firstHandle=fh;firstName=nsName;}
  if(type!=0 && nmb_function_type(fh)==(uint64_t)type) {
   chosenHandle=fh;chosenName=nsName;
   if(firstHandle && firstHandle!=fh)nmb_function_release(firstHandle);
   firstHandle=nullptr;
   break;
  }
  if(fh!=firstHandle)nmb_function_release(fh);
 }
 if(!chosenHandle){chosenHandle=firstHandle;chosenName=firstName;}
 if(!chosenHandle) {
  nmb_library_release(libHandle);
  gM36GlirFailed++;
  NBLOG(@"native-metal: M36 GLIR AIR module yielded 0 usable functions (count=%u, type=%lu)",fnCount,(unsigned long)type);
  (void)mappedInputs;
  return nil;
 }
 NBLibrary *lib=[NBLibrary new];
 lib.handle=libHandle;
 lib.storage=airData;
 libraryAirBytes(lib,airData.bytes,airData.length);
 NBFunction *fn=[NBFunction new];
 fn.handle=chosenHandle;
 fn.name=chosenName?:(type==MTLFunctionTypeFragment?@"fragmentShader":@"vertexShader");
 fn.sourceName=fn.name;
 const uint64_t actualType=nmb_function_type(chosenHandle);
 fn.functionType=actualType?(MTLFunctionType)actualType:type;
 fn.library=lib;
 // Deterministic SHA-256 bitCodeHash over (glirBody, inputsDescription, type, isGLES)
 // so AppleMetalGLRenderer's GLRFunctionCache deduplicates identical GL shaders cleanly.
 {
  CC_SHA256_CTX ctx;
  CC_SHA256_Init(&ctx);
  const uint32_t meta[2]={(uint32_t)type,isGLES?1u:0u};
  CC_SHA256_Update(&ctx,meta,sizeof meta);
  CC_SHA256_Update(&ctx,glirBody,bodyLen);
  if(inputsPtr && inputsLen>0)CC_SHA256_Update(&ctx,inputsPtr,(CC_LONG)inputsLen);
  NSMutableData *digest=[NSMutableData dataWithLength:CC_SHA256_DIGEST_LENGTH];
  CC_SHA256_Final((unsigned char *)digest.mutableBytes,&ctx);
  fn.bitCodeHashData=digest;
 }
 (void)mappedInputs;
 gM36GlirCompiled++;
 return (id<MTLFunction>)fn;
}
- (id<MTLFunction>)newFunctionWithGLESIR:(void *)glir inputsDescription:(dispatch_data_t)inputs functionType:(MTLFunctionType)type {
 return m36CompileGlirFunction(glir,inputs,type,true);
}
- (id<MTLFunction>)newFunctionWithGLESIR:(void *)glir functionType:(MTLFunctionType)type {
 return m36CompileGlirFunction(glir,nil,type,true);
}
// Matches iOS 26.6.2 Metal.framework -[_MTLDevice newFunctionWithGLIR:*] which always sets isGLES=1.
- (id<MTLFunction>)newFunctionWithGLIR:(void *)glir inputsDescription:(dispatch_data_t)inputs functionType:(MTLFunctionType)type {
 return m36CompileGlirFunction(glir,inputs,type,true);
}
- (id<MTLFunction>)newFunctionWithGLIR:(void *)glir functionType:(MTLFunctionType)type {
 return m36CompileGlirFunction(glir,nil,type,true);
}"""
    src = replace_once(src, old_dev_newlib, new_dev_newlib, "M36-1 NBDeviceMethods newFunctionWithGLESIR/GLIR")

    return src


def patch_plugin(src: str) -> str:
    assert EXPECTED_G35_COMP in src, "Plugin snapshot does not contain expected G35 component ID"
    assert EXPECTED_G36_COMP not in src, "Plugin already patched with G36"

    src = replace_once(
        src,
        f'// M35-4: Explicit NUL-terminated component ID in __TEXT,__cstring so live bundle probes never\n'
        f'// collide with non-NUL Rust &str literals in libnative_metal_bridge_gpu28.a.\n'
        f'__attribute__((used)) static const char kRedwoodMetalComponentId[] =\n'
        f'    "{EXPECTED_G35_COMP}";',
        f'// M36-4: Explicit NUL-terminated component ID in __TEXT,__cstring so live bundle probes never\n'
        f'// collide with non-NUL Rust &str literals in libnative_metal_bridge_gpu28.a.\n'
        f'__attribute__((used)) static const char kRedwoodMetalComponentId[] =\n'
        f'    "{EXPECTED_G36_COMP}";',
        "M36-4 component ID",
    )
    src = replace_once(
        src,
        "// M34-3 (preserved in G35): Enable true hardware 2x/4x MSAA (Turnip A830 GMEM resolve)",
        "// M34-3 (preserved in G35/G36): Enable true hardware 2x/4x MSAA (Turnip A830 GMEM resolve)",
        "M36-4 MSAA preservation comment",
    )
    src = replace_once(
        src,
        "+G34-v58+G35-v58 + m2v",
        "+G34-v58+G35-v58+G36-v58 + m2v",
        "M36-4 wave banner",
    )
    return src


def emit_unified_diff(orig_path: Path, new_path: Path, rel_name: str, out_patch: Path) -> None:
    res = subprocess.run(
        ["diff", "-u", "--label", f"a/{rel_name}", "--label", f"b/{rel_name}", str(orig_path), str(new_path)],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 1, f"Expected diff exit 1 for {rel_name}, got {res.returncode}"
    patch_text = res.stdout.replace("\r\n", "\n")
    out_patch.write_bytes(patch_text.encode("utf-8"))
    assert b"\r" not in out_patch.read_bytes(), f"CR found in {out_patch}"
    print(f"  wrote {out_patch} ({len(patch_text.splitlines())} lines, LF-only)", flush=True)


def main() -> int:
    print("=== [M36] Wave 36 RedwoodMetal_gpu36 Builder (Native AppleMetalGLRenderer GLIR + SPIs) ===", flush=True)
    fe_dst = AM_DIR / "NativeBridgeMetalFrontend.mm"
    pl_dst = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    assert fe_dst.is_file(), f"Missing {fe_dst}"
    assert pl_dst.is_file(), f"Missing {pl_dst}"
    assert BRIDGE_A_G28.is_file(), f"Missing frozen Rust staticlib: {BRIDGE_A_G28}"

    # Preserve SHA-256 of ALL historical RedwoodMetal_gpu1..35 + Turnip gpu1..23 artifacts
    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != "RedwoodMetal_gpu36" and p.is_file():
            preserved[p.name] = sha256_file(p)
    for p in sorted(OUT_DIR.glob("libvulkan_freedreno_gpu*.dylib")):
        if p.is_file():
            preserved[p.name] = sha256_file(p)
    print(f"  snapshotted {len(preserved)} historical artifacts for bit-identical preservation", flush=True)

    # First-run snapshot of clean G35 sources; subsequent runs restore from snapshot for idempotency
    SNAP_DIR.mkdir(parents=True, exist_ok=True)
    fe_snap = SNAP_DIR / "NativeBridgeMetalFrontend.mm"
    pl_snap = SNAP_DIR / "g1-RedwoodMetalPlugin.mm"
    if not fe_snap.is_file():
        shutil.copy2(fe_dst, fe_snap)
        print(f"  created clean G35 snapshot: {fe_snap}", flush=True)
    if not pl_snap.is_file():
        shutil.copy2(pl_dst, pl_snap)
        print(f"  created clean G35 snapshot: {pl_snap}", flush=True)

    fe_orig = fe_snap.read_text(encoding="utf-8")
    pl_orig = pl_snap.read_text(encoding="utf-8")
    fe_new = patch_frontend(fe_orig)
    pl_new = patch_plugin(pl_orig)

    fe_dst.write_bytes(fe_new.replace("\r\n", "\n").encode("utf-8"))
    pl_dst.write_bytes(pl_new.replace("\r\n", "\n").encode("utf-8"))
    emit_unified_diff(fe_snap, fe_dst, "AdrenoMetal/NativeBridgeMetalFrontend.mm", OUT_FE_PATCH)
    emit_unified_diff(pl_snap, pl_dst, "g1-RedwoodMetalPlugin.mm", OUT_PL_PATCH)

    print("=== [BUILD] arm64e PAC00 Cross-Build + Bundle Link + Binary Verification ===", flush=True)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    assert PRIMELIST_G22.is_file(), f"Missing G22 tiered primelist: {PRIMELIST_G22}"
    primelist_path = BP_DIR / "nx789j_ios26_g36.primelist"
    shutil.copy2(PRIMELIST_G22, primelist_path)
    n_prime = len([ln for ln in primelist_path.read_text(encoding="utf-8").splitlines() if ln.strip()])
    assert n_prime == 129, f"Expected 129-entry tiered primelist, got {n_prime}"

    sdk_compat = WORK_ROOT / "metal_sdk_compat.h"
    common_flags = [
        CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(RO_SDK),
        "-std=c++17", "-O2", "-fobjc-arc", "-fstack-protector-strong",
        "-include", str(sdk_compat),
        "-I", str(WORK_ROOT), "-I", str(AM_DIR), "-I", str(AM_DIR / "bridge"), "-I", str(AM_DIR / "ShaderCache"),
        "-I", str(RO_GEN_DIR), "-I", str(RO_MESA_INC),
        "-x", "objective-c++",
    ]
    fe_o = BP_DIR / "NativeBridgeMetalFrontend.o"
    pl_o = BP_DIR / "RedwoodMetalPlugin.o"
    run(common_flags + ["-c", str(fe_dst), "-o", str(fe_o)], timeout=180)
    run(common_flags + ["-c", str(pl_dst), "-o", str(pl_o)], timeout=180)

    bundle_bin = BP_DIR / "RedwoodMetal"
    run(
        [
            CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(RO_SDK), f"--ld-path={LD64}",
            "-bundle", "-fstack-protector-strong",
            str(RO_PM4_O), str(fe_o), str(pl_o), str(BRIDGE_A_G28),
            "-Wl,-sectcreate,__DATA,__primelist," + str(primelist_path),
            "-Wl,-exported_symbol,_OBJC_CLASS_$_NativeAdrenoMetalDevice",
            "-Wl,-exported_symbol,_OBJC_METACLASS_$_NativeAdrenoMetalDevice",
            "-lobjc", "-lc++", "-lz",
            "-framework", "Foundation", "-framework", "Metal", "-framework", "IOSurface",
            "-framework", "IOKit", "-framework", "CoreFoundation",
            "-o", str(bundle_bin),
        ],
        timeout=180,
    )
    run([STRIP, "-x", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-s", "-", "-f", "--identifier", "com.apple.RedwoodMetal", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-v", str(bundle_bin)], timeout=60)
    shutil.copy2(bundle_bin, OUT_BIN)
    run([CODESIGN, "-v", str(OUT_BIN)], timeout=60)

    ft = run(["file", str(OUT_BIN)], capture=True, timeout=30).strip()
    print(f"  file: {ft}")
    assert "arm64e" in ft
    deps = run([OTOOL, "-L", str(OUT_BIN)], capture=True, timeout=30)
    for line in deps.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Non-system dep: {dep}"
    sect = run([OTOOL, "-l", str(OUT_BIN)], capture=True, timeout=30)
    assert "__primelist" in sect
    nm_out = run([NM, "-gU", str(OUT_BIN)], capture=True, timeout=30)
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out

    raw = OUT_BIN.read_bytes()
    for m in (
        b"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58+G34-v58+G35-v58+G36-v58",
        b"m35_vis_accum",
        b"m35_fallback_quad_vs",
        b"m36_late_resolve_vs",
        b"m36_late_resolve_ms_fs",
        b"m36_late_resolve_2d_fs",
        b"newFunctionWithGLESIR:inputsDescription:functionType:",
        b"newFunctionWithGLESIR:functionType:",
        b"newFunctionWithGLIR:inputsDescription:functionType:",
        b"sampledRenderCommandEncoderWithDescriptor:programInfoBuffer:capacity:",
        b"setDepthCleared",
        b"setStencilCleared",
        b"setColorResolveTexture:slice:depthPlane:level:yInvert:atIndex:",
        b"setColorResolveTexture:slice:depthPlane:level:atIndex:",
        b"setViewportTransformEnabled:",
        b"setCommandDataCorruptModeSPI:",
        b"maxFramebufferStorageBits",
        b"deviceLinearTextureAlignmentBytes",
        b"generateMipmapLevel:slice:",
        b"swizzleKey",
        b"isWriteSwizzleEnabled",
        b"writeSwizzleEnabled",
        b"libGLVMPlugin.dylib",
        b"oglCodeGenServiceGenerateIR",
        b"LLVMWriteBitcodeToMemoryBuffer",
        b"_ZN4llvm11NamedMDNode15eraseFromParentEv",
        b"LLVMGetFirstNamedMetadata",
        b"LLVMAddNamedMetadataOperand",
        b"air.language_version",
        b"air.compile_options",
        b"familyName",
        EXPECTED_GPU17_RID.encode("ascii"),
        (EXPECTED_G36_COMP + "\x00").encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu36"
        label = m.rstrip(b"\x00").decode("ascii")
        print(f"  marker OK: {label}")

    for k, expected in preserved.items():
        got = sha256_file(OUT_DIR / k)
        assert got == expected, f"{k} modified! {got} != {expected}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK")

    print(f"Runtime ID = {EXPECTED_GPU17_RID} (ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu36 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU36_V58_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
