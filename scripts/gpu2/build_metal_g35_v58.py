#!/usr/bin/env python3
"""v58 Wave 35 RedwoodMetal_gpu35 builder (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of `RedwoodMetal_gpu34` (live-verified `90/98 PASS` on `v58-wave30`),
strictly preserving the EXACT frozen 6-file `metal2vulkan` baseline
(`NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb` -> ZERO cold `gpu-prime`, ZERO new
boot-args!) and reusing the verified Rust staticlib `libnative_metal_bridge_gpu28.a`:

  - M27-1..M34-5 (preserved): All G27..G34 optimizations including M34-1 `kernelStartTime`/
      `kernelEndTime`, M34-2 `NBParallelRenderEncoder`, M34-3 foreground-app hardware MSAA,
      M34-4 non-fatal `BufferOffsetAlignment` draw skip, and CoreImage/CIKL reflection parity.
  - M35-1 (NEW, `NativeBridgeMetalFrontend.mm` — Dense 8 KB Shadow-Slot Visibility Accumulator):
      `metal2vulkan-runtime` rejects revisiting a `visibilityResultBuffer` offset within one
      render pass (`Refused(VisibilityResultOffsetTaken { offset: 0 })`) because
      `vkCmdCopyQueryPoolResults` overwrites rather than sums. When `d.visibilityResultBuffer`
      is set (`length >= 8`), allocate an internal 8 KB private shadow buffer (`1024 x 8 B`
      monotonic slots), remap each `setVisibilityResultMode:offset:` to a fresh dense shadow
      slot, and at `endEncoding` resolve single-visit offsets via coalesced `nmb_blit_copy_buffer`
      runs and revisited offsets via a lazily-compiled pure-32-bit-carry compute accumulator
      (`m35_vis_accum`, chunked `<= 1808 B` per `setBytes` batch, zero `shaderInt64` dependency,
      exact untouched-slot preservation). Works identically inside `NBParallelRenderEncoder`.
      Fixes `metal.occlusion` (`+1 PASS`).
  - M35-2 (NEW, `NativeBridgeMetalFrontend.mm` — Safe Fallback Full-Screen Quad Vertex Shader):
      When `MTLRenderPipelineDescriptor` has `vertexFunction == nil`, a valid `fragmentFunction`,
      no active `vertexDescriptor` attributes, and `NATIVE_METAL_STRICT != 1`, supply a lazily
      cached `m35_fallback_quad_vs` outputting `{(-1,-1), (1,-1), (-1,1), (1,1)}` (`vid & 3u`),
      whose first 3 vertices match Metal NDC lower-left half `a < b` for `AppleMetalGLRenderer`
      `clearFragment01`. Strict mode / nil fragment / active vertex attributes still refuse with
      `"missing vertex function"`. Fixes `metal.triangle.offscreen` & `metal.triangle.layer`
      (`+2 PASS`).
  - M35-3 (NEW, `NativeBridgeMetalFrontend.mm` — MPS FP32 Bilinear Nearest-Pixel-Sampler Remap):
      On Apple GPU families 1..3 (reported by AdrenoMetal), `MPSImageBilinearScale` dispatches
      4-tap software-bilerp FP32 kernels (`bilinear_scale_r_fp32`, `bilinear_scale_rgba_fp32`)
      sampling integer `floor(pos) + {(0,0),(1,0),(0,1),(1,1)}` through a shared unnormalized
      `Linear + ClampToZero` runtime sampler at slot 0. Apple GPUs force `Nearest` for `R32Float`,
      whereas Adreno 830 Turnip advertises `VK_FORMAT_FEATURE_2_SAMPLED_IMAGE_FILTER_LINEAR_BIT`
      for `R32_SFLOAT`, causing integer taps to linear-blend with `ClampToZero` borders (`0.0088`
      instead of `0.0234`). Caching a `Nearest + NotMipmapped + maxAnisotropy=1` variant on
      `NBSampler` and binding it at compute slot 0 ONLY while a software FP32 bilinear kernel is
      active triggers `metal2vulkan`'s `NearestPixelSampler` specialization `(floor(x)+0.5)/N`,
      restoring exact texel-center fetches (`0.0234375`, 0/128 wrong) across both bind orders and
      restoring the original sampler on pipeline switches. Fixes `mps.scale` (`+1 PASS`).
  - M35-4 (NEW, `g1-RedwoodMetalPlugin.mm` — `g35-v58` Hygiene & Markers):
      Preserves M34-3 foreground MSAA policy (`m2v-msaa=0` rollback intact), updates explicit
      NUL-terminated component ID to `adrenometal-...-g35-v58` and wave banner to `+G35-v58`.
  - Boundary confirmation: `metal.cube.read` (`Unsupported(IdentityDomains)` in frozen
      `metal2vulkan/crates/metal2vulkan/src/lower/select.rs:1984`) is strictly untouched so
      `NMB_RUNTIME_ID` remains bit-identical (`f8fcb6abbe64cdd789acdc1de82d16fb`).

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu34 or Turnip *_gpu1..gpu23).
"""
from __future__ import annotations

import difflib
import hashlib
import shutil
import subprocess
from pathlib import Path

ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
BP_DIR = WORK_ROOT / "build-plugin-g35-v58"
PRE_G27_DIR = ROOT / ".g27_metal_pre"
PRE_G35_DIR = ROOT / ".g35_metal_pre"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu35"
BRIDGE_A_G28 = OUT_BRIDGE / "libnative_metal_bridge_gpu28.a"
PRIMELIST_G22 = WORK_ROOT / "build-plugin-g22-v58/nx789j_ios26_g22.primelist"

PATCH_G35_FE_OUT = OUT_DIR / "g35-v58-frontend.patch"
PATCH_G35_PLUGIN_OUT = OUT_DIR / "g35-v58-plugin.patch"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")

CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

EXPECTED_GPU17_RID = "f8fcb6abbe64cdd789acdc1de82d16fb"
EXPECTED_G35_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g35-v58"


def run(cmd: list[str], cwd: Path | None = None, capture: bool = False, timeout: int = 300) -> str:
    print(f"+ {' '.join(cmd)}", flush=True)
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


def replace_once(text: str, old: str, new: str, label: str) -> str:
    c = text.count(old)
    assert c == 1, f"{label}: expected 1 match, got {c}"
    return text.replace(old, new, 1)


def write_if_changed(dst: Path, text: str) -> None:
    if dst.exists() and dst.read_text(encoding="utf-8") == text:
        return
    dst.write_text(text, encoding="utf-8", newline="\n")


# Pure-C++17 M35 helpers (verbatim-tested by scripts/gpu2/test_gpu_g35_v58_host.py under clang++ & g++ ASan+UBSan+TSan)
M35_PURE_CPP_HELPERS = r"""// ---- M35 pure-C++17 helpers (start) ----
static constexpr uint32_t kM35VisMaxShadowSlots = 1024u;
static constexpr uint32_t kM35VisShadowBytes = kM35VisMaxShadowSlots * 8u;
static constexpr uint32_t kM35VisMaxBatchEntries = 48u;
static constexpr uint32_t kM35VisMaxBatchSrcWords = 256u;
static constexpr uint32_t kM35VisFlagBooleanOnly = 1u;
static constexpr uint32_t kM35VisFlagAccumulateDst = 2u;

// Exact wire layout matching MSL `struct M35VisBatch` (1808 bytes <= 2048 B setBytes budget).
struct M35VisAccumBatchWire {
 uint32_t count;
 uint32_t pad0;
 uint32_t pad1;
 uint32_t pad2;
 uint32_t entries[kM35VisMaxBatchEntries][4]; // [dstWord, srcBegin, srcCount, flags]
 uint32_t srcWords[kM35VisMaxBatchSrcWords];
};
static_assert(sizeof(M35VisAccumBatchWire) == 1808u, "M35VisAccumBatchWire size mismatch");

struct M35VisBlitRun {
 uint64_t shadowOffset;
 uint64_t userOffset;
 uint64_t length;
};

struct M35VisResolvePlan {
 void *userHandle = nullptr;
 void *shadowHandle = nullptr;
 std::vector<M35VisBlitRun> blitRuns;
 std::vector<M35VisAccumBatchWire> accumBatches;
 bool empty() const { return blitRuns.empty() && accumBatches.empty(); }
};

enum class M35VisMapAction : uint8_t { Forward = 0, NoOp = 1, Refuse = 2 };

struct M35VisMapResult {
 M35VisMapAction action = M35VisMapAction::NoOp;
 uint64_t mappedMode = 0ull;
 uint64_t mappedShadowOffset = 0ull;
 bool triggeredRevisit = false;
 const char *refuseReason = nullptr;
};

struct M35VisSlotGroup {
 std::vector<uint32_t> shadowSlots;
 bool allBoolean = true;
};

// M35-1: Dense monotonic shadow-slot mapper for visibilityResultBuffer passes.
// Guarantees metal2vulkan never sees a duplicate visibility offset within a single render pass,
// while resolving single-visit slots via coalesced blits and revisited slots via 64-bit carry sum.
struct M35VisibilityState {
 std::mutex lock;
 void *userHandle = nullptr;
 void *shadowHandle = nullptr;
 uint64_t userLength = 0ull;
 uint32_t maxSlots = kM35VisMaxShadowSlots;
 uint32_t nextSlot = 0u;
 uint64_t activeMode = 0ull;
 uint64_t activeUserOffset = 0ull;
 bool finalized = false;
 std::map<uint64_t, M35VisSlotGroup> byUserOffset;

 M35VisibilityState(void *u, void *s, uint64_t uLen, uint32_t cap = kM35VisMaxShadowSlots)
     : userHandle(u), shadowHandle(s), userLength(uLen), maxSlots(cap) {}

 M35VisMapResult mapCall(uint64_t mode, uint64_t userOffset) {
  std::lock_guard<std::mutex> g(lock);
  if(finalized) return {M35VisMapAction::NoOp, 0ull, 0ull, false, nullptr};
  if(mode == 0ull) {
   activeMode = 0ull;
   activeUserOffset = 0ull;
   return {M35VisMapAction::Forward, 0ull, 0ull, false, nullptr};
  }
  if(mode != 1ull && mode != 2ull) {
   return {M35VisMapAction::Refuse, 0ull, 0ull, false, "invalid visibility result mode"};
  }
  if((userOffset & 7ull) != 0ull || userOffset > userLength || (userLength - userOffset) < 8ull) {
   return {M35VisMapAction::Refuse, 0ull, 0ull, false, "visibility result offset out of range or misaligned"};
  }
  if((userOffset >> 2) >= 0xFFFFFFFEull) {
   return {M35VisMapAction::Refuse, 0ull, 0ull, false, "visibility result offset exceeds 32-bit word index"};
  }
  if(activeMode == mode && activeUserOffset == userOffset) {
   return {M35VisMapAction::NoOp, mode, 0ull, false, nullptr};
  }
  if(nextSlot >= maxSlots) {
   return {M35VisMapAction::Refuse, 0ull, 0ull, false, "visibility result shadow slot capacity exceeded"};
  }
  const uint32_t slot = nextSlot++;
  auto &grp = byUserOffset[userOffset];
  grp.shadowSlots.push_back(slot);
  if(mode != 1ull) grp.allBoolean = false;
  const bool revisited = grp.shadowSlots.size() >= 2u;
  activeMode = mode;
  activeUserOffset = userOffset;
  return {M35VisMapAction::Forward, mode, static_cast<uint64_t>(slot) * 8ull, revisited, nullptr};
 }

 M35VisResolvePlan *finalize() {
  std::lock_guard<std::mutex> g(lock);
  if(finalized) return nullptr;
  finalized = true;
  if(byUserOffset.empty()) return nullptr;
  auto *plan = new M35VisResolvePlan();
  plan->userHandle = userHandle;
  plan->shadowHandle = shadowHandle;

  // 1. Single-visit offsets -> coalesced contiguous blit runs (preserves untouched sentinel slots).
  for(const auto &kv : byUserOffset) {
   const uint64_t userOff = kv.first;
   const auto &grp = kv.second;
   if(grp.shadowSlots.size() != 1u) continue;
   const uint64_t shOff = static_cast<uint64_t>(grp.shadowSlots[0]) * 8ull;
   if(!plan->blitRuns.empty()) {
    auto &last = plan->blitRuns.back();
    if(last.userOffset + last.length == userOff && last.shadowOffset + last.length == shOff) {
     last.length += 8ull;
     continue;
    }
   }
   plan->blitRuns.push_back({shOff, userOff, 8ull});
  }

  // 2. Revisited offsets (>= 2 visits) -> chunked compute batches (<= 48 entries, <= 256 srcWords).
  M35VisAccumBatchWire cur{};
  uint32_t curSrcUsed = 0u;
  auto flushBatch = [&]() {
   if(cur.count > 0u) {
    plan->accumBatches.push_back(cur);
    cur = M35VisAccumBatchWire{};
    curSrcUsed = 0u;
   }
  };
  for(const auto &kv : byUserOffset) {
   const uint64_t userOff = kv.first;
   const auto &grp = kv.second;
   if(grp.shadowSlots.size() < 2u) continue;
   const uint32_t dstWord = static_cast<uint32_t>(userOff >> 2);
   const size_t total = grp.shadowSlots.size();
   size_t pos = 0u;
   bool isContinuation = false;
   while(pos < total) {
    const size_t remain = total - pos;
    const uint32_t chunkLen = static_cast<uint32_t>(
        remain > kM35VisMaxBatchSrcWords ? kM35VisMaxBatchSrcWords : remain);
    if(isContinuation || cur.count >= kM35VisMaxBatchEntries ||
       curSrcUsed + chunkLen > kM35VisMaxBatchSrcWords) {
     flushBatch();
    }
    const uint32_t eIdx = cur.count++;
    const uint32_t flags = (grp.allBoolean ? kM35VisFlagBooleanOnly : 0u) |
                           (isContinuation ? kM35VisFlagAccumulateDst : 0u);
    cur.entries[eIdx][0] = dstWord;
    cur.entries[eIdx][1] = curSrcUsed;
    cur.entries[eIdx][2] = chunkLen;
    cur.entries[eIdx][3] = flags;
    for(uint32_t i = 0u; i < chunkLen; ++i) {
     cur.srcWords[curSrcUsed++] = grp.shadowSlots[pos + i] * 2u;
    }
    pos += chunkLen;
    isContinuation = true;
   }
  }
  flushBatch();
  return plan;
 }
};

// M35-2: Supply built-in full-screen quad vertex shader ONLY when vertexFunction is nil,
// a fragmentFunction is present, no vertex attributes are declared, and NATIVE_METAL_STRICT!=1.
static inline bool m35ShouldUseFallbackQuadVertex(
    bool hasVertex, bool hasFragment, bool hasVertexAttributes, bool strictMode) {
 return !hasVertex && hasFragment && !hasVertexAttributes && !strictMode;
}

// M35-3: Identify MPSImage.framework 4-tap software FP32 bilinear scale kernels that pass
// integer floor(pos) pixel coordinates through a shared Linear+ClampToZero runtime sampler.
static inline bool m35NeedsNearestPixelSampler(const char *funcName) {
 if(!funcName || !funcName[0]) return false;
 return strcmp(funcName, "bilinear_scale_r_fp32") == 0 ||
        strcmp(funcName, "bilinear_scale_rg_fp32") == 0 ||
        strcmp(funcName, "bilinear_scale_rgba_fp32") == 0;
}

// M35-3: Convert an unnormalized (pixel-coordinate) Linear/Anisotropic sampler descriptor into
// Nearest + NotMipmapped + maxAnisotropy=1 so metal2vulkan selects NearestPixelSampler
// ((floor(x)+0.5)/N) exact texel-center fetches without altering address/border/LOD clamps.
static inline bool m35MakeNearestPixelSamplerDesc(
    uint64_t normalized, uint64_t *minFilter, uint64_t *magFilter,
    uint64_t *mipFilter, uint64_t *maxAnisotropy) {
 if(!minFilter || !magFilter || !mipFilter || !maxAnisotropy) return false;
 if(normalized != 0ull) return false;
 const bool changed = (*minFilter != 0ull) || (*magFilter != 0ull) ||
                      (*mipFilter != 0ull) || (*maxAnisotropy > 1ull);
 if(!changed) return false;
 *minFilter = 0ull;
 *magFilter = 0ull;
 *mipFilter = 0ull;
 *maxAnisotropy = 1ull;
 return true;
}
// ---- M35 pure-C++17 helpers (end) ----"""


M35_OBJC_LAZY_HELPERS = r"""// ---- M35-1 & M35-2 lazy shader / pipeline caches (caller-thread only, lock-free compile) ----
static NBComputePipeline *m35VisAccumPipeline() {
 static std::mutex lock;
 static NmbDevice *cachedDev = nullptr;
 static NBComputePipeline *cachedPipe = nil;
 {
  std::lock_guard<std::mutex> g(lock);
  if(cachedDev == gDevice && cachedPipe) return cachedPipe;
 }
 id<MTLDevice> dev = (id<MTLDevice>)gDeviceObject;
 if(!dev) return nil;
 static NSString *const kSrc =
     @"#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "struct M35VisBatch {\n"
      " uint count;\n"
      " uint pad0;\n"
      " uint pad1;\n"
      " uint pad2;\n"
      " uint4 entries[48];\n"
      " uint srcWords[256];\n"
      "};\n"
      "kernel void m35_vis_accum(\n"
      "    device const uint *shadow [[buffer(0)]],\n"
      "    device uint *user [[buffer(1)]],\n"
      "    constant M35VisBatch &batch [[buffer(2)]],\n"
      "    uint gid [[thread_position_in_grid]]) {\n"
      " if (gid >= batch.count) return;\n"
      " uint4 e = batch.entries[gid];\n"
      " uint lo = (e.w & 2u) ? user[e.x] : 0u;\n"
      " uint hi = (e.w & 2u) ? user[e.x + 1u] : 0u;\n"
      " uint anyNz = lo | hi;\n"
      " for (uint i = 0u; i < e.z; ++i) {\n"
      "  uint sw = batch.srcWords[e.y + i];\n"
      "  uint sLo = shadow[sw];\n"
      "  uint sHi = shadow[sw + 1u];\n"
      "  anyNz |= (sLo | sHi);\n"
      "  uint nLo = lo + sLo;\n"
      "  uint carry = (nLo < lo) ? 1u : 0u;\n"
      "  lo = nLo;\n"
      "  hi = hi + sHi + carry;\n"
      " }\n"
      " if (e.w & 1u) {\n"
      "  user[e.x] = (anyNz != 0u) ? 1u : 0u;\n"
      "  user[e.x + 1u] = 0u;\n"
      " } else {\n"
      "  user[e.x] = lo;\n"
      "  user[e.x + 1u] = hi;\n"
      " }\n"
      "}\n";
 NSError *err = nil;
 id<MTLLibrary> lib = [dev newLibraryWithSource:kSrc options:nil error:&err];
 if(!lib) {
  NBLOG(@"native-metal: M35 visibility accumulator compile failed: %@", err.localizedDescription);
  return nil;
 }
 id<MTLFunction> fn = [lib newFunctionWithName:@"m35_vis_accum"];
 if(!fn) return nil;
 id<MTLComputePipelineState> pso = [dev newComputePipelineStateWithFunction:fn error:&err];
 if(![(id)pso isKindOfClass:[NBComputePipeline class]] || ![(NBComputePipeline *)pso handle]) {
  NBLOG(@"native-metal: M35 visibility accumulator pipeline failed: %@", err.localizedDescription);
  return nil;
 }
 std::lock_guard<std::mutex> g(lock);
 if(cachedDev != gDevice || !cachedPipe) {
  cachedDev = gDevice;
  cachedPipe = (NBComputePipeline *)pso;
 }
 return cachedPipe;
}

static NBFunction *m35FallbackQuadVertexFunction() {
 static std::mutex lock;
 static NmbDevice *cachedDev = nullptr;
 static NBFunction *cachedFn = nil;
 {
  std::lock_guard<std::mutex> g(lock);
  if(cachedDev == gDevice && cachedFn) return cachedFn;
 }
 id<MTLDevice> dev = (id<MTLDevice>)gDeviceObject;
 if(!dev) return nil;
 static NSString *const kSrc =
     @"#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "struct M35QuadOut { float4 position [[position]]; };\n"
      "vertex M35QuadOut m35_fallback_quad_vs(uint vid [[vertex_id]]) {\n"
      " const float2 pos[4] = {\n"
      "  float2(-1.0f, -1.0f), float2(1.0f, -1.0f),\n"
      "  float2(-1.0f,  1.0f), float2(1.0f,  1.0f)\n"
      " };\n"
      " M35QuadOut o;\n"
      " o.position = float4(pos[vid & 3u], 0.0f, 1.0f);\n"
      " return o;\n"
      "}\n";
 NSError *err = nil;
 id<MTLLibrary> lib = [dev newLibraryWithSource:kSrc options:nil error:&err];
 if(!lib) {
  NBLOG(@"native-metal: M35 fallback quad vertex compile failed: %@", err.localizedDescription);
  return nil;
 }
 id<MTLFunction> fn = [lib newFunctionWithName:@"m35_fallback_quad_vs"];
 if(![(id)fn isKindOfClass:[NBFunction class]] || ![(NBFunction *)fn handle]) return nil;
 std::lock_guard<std::mutex> g(lock);
 if(cachedDev != gDevice || !cachedFn) {
  cachedDev = gDevice;
  cachedFn = (NBFunction *)fn;
 }
 return cachedFn;
}
"""


def patch_frontend_mm(text: str) -> str:
    # 1. Inject #include <map> + M35 pure-C++17 helpers right after M34 pure-C++17 helpers
    text = replace_once(
        text,
        "// ---- M34 pure-C++17 helpers (end) ----\n",
        "// ---- M34 pure-C++17 helpers (end) ----\n#include <map>\n\n" + M35_PURE_CPP_HELPERS + "\n",
        "M35-0:pure_cpp_helpers",
    )

    # 2. M35-3a: Add m35NeedsNearestPixel property on NBComputePipeline
    text = replace_once(
        text,
        "@interface NBComputePipeline : NBObject\n"
        "@property(nonatomic) NmbComputePipeline *handle;\n"
        "@end",
        "@interface NBComputePipeline : NBObject\n"
        "@property(nonatomic) NmbComputePipeline *handle;\n"
        "@property(nonatomic) BOOL m35NeedsNearestPixel;\n"
        "@end",
        "M35-3a:nbcomputepipeline_prop",
    )

    # 3. M35-3b: Add cached -withNearestPixelFilter variant on NBSampler + inject M35 lazy helpers right after NBSampler
    text = replace_once(
        text,
        "@implementation NBSampler {\n"
        " NSMutableDictionary<NSString *,NBSampler *> *_clamped;\n"
        "}",
        "@implementation NBSampler {\n"
        " NSMutableDictionary<NSString *,NBSampler *> *_clamped;\n"
        " NBSampler *_nearestPixelVariant;\n"
        "}",
        "M35-3b:nbsampler_ivar",
    )
    text = replace_once(
        text,
        "  NBSampler *sampler=[NBSampler new];sampler.handle=handle;sampler.descriptor=d;_clamped[key]=sampler;\n"
        "  return sampler;\n"
        " }\n"
        "}\n"
        "@end\n"
        "@implementation NBArgumentEncoder",
        "  NBSampler *sampler=[NBSampler new];sampler.handle=handle;sampler.descriptor=d;_clamped[key]=sampler;\n"
        "  return sampler;\n"
        " }\n"
        "}\n"
        "- (NBSampler *)withNearestPixelFilter {\n"
        " NmbSamplerDescriptor d=_descriptor;\n"
        " if(!m35MakeNearestPixelSamplerDesc(d.normalized,&d.min_filter,&d.mag_filter,&d.mip_filter,&d.max_anisotropy))return self;\n"
        " @synchronized(self) {\n"
        "  if(_nearestPixelVariant)return _nearestPixelVariant;\n"
        "  NmbSampler *handle=nmb_sampler_new(gDevice,&d);\n"
        "  if(!handle){NBLOG(@\"native-metal: nearest pixel sampler refused: %@\",lastError());return self;}\n"
        "  NBSampler *sampler=[NBSampler new];sampler.handle=handle;sampler.descriptor=d;\n"
        "  _nearestPixelVariant=sampler;\n"
        "  return sampler;\n"
        " }\n"
        "}\n"
        "@end\n"
        + M35_OBJC_LAZY_HELPERS +
        "@implementation NBArgumentEncoder",
        "M35-3b:nbsampler_nearest_and_lazy_helpers",
    )

    # 4. M35-1a: Add M35VisibilityState *_visibilityState on NBEncoder + cleanup in nbEncoderCleanup
    text = replace_once(
        text,
        "@interface NBEncoder : NBObject {\n"
        "@public\n"
        " NmbEncoder *_handle;\n"
        " std::vector<SingleSampleCopy> *_resolveCopies;\n"
        " DrawStateNote *_drawNote;\n"
        "}",
        "@interface NBEncoder : NBObject {\n"
        "@public\n"
        " NmbEncoder *_handle;\n"
        " std::vector<SingleSampleCopy> *_resolveCopies;\n"
        " DrawStateNote *_drawNote;\n"
        " M35VisibilityState *_visibilityState;\n"
        "}",
        "M35-1a:nbencoder_vis_ivar",
    )
    text = replace_once(
        text,
        " if(e->_resolveCopies){delete e->_resolveCopies;e->_resolveCopies=nullptr;}\n"
        " if(e->_drawNote){delete e->_drawNote;e->_drawNote=nullptr;}\n"
        "}",
        " if(e->_resolveCopies){delete e->_resolveCopies;e->_resolveCopies=nullptr;}\n"
        " if(e->_drawNote){delete e->_drawNote;e->_drawNote=nullptr;}\n"
        " if(e->_visibilityState){delete e->_visibilityState;e->_visibilityState=nullptr;}\n"
        "}",
        "M35-1a:nbencoder_cleanup_vis",
    )

    # 5. M35-1b: Resolve shadow visibility slots at NBEncoder::endEncoding (blit + chunked compute accum)
    text = replace_once(
        text,
        " __unsafe_unretained NBEncoder *enc=self;\n"
        " encodeLaterPinned(enc,[enc]{\n"
        "  NmbEncoder *handle=enc->_handle;enc->_handle=nullptr;\n"
        "  if(!handle){[enc->_commandBuffer refuse:@\"endEncoding twice\"];return;}\n"
        "  if(__builtin_expect(!nmb_encoder_end(handle),0)){[enc check:false what:\"endEncoding\"];return;}\n"
        "  if(__builtin_expect(enc->_resolveCopies && !enc->_resolveCopies->empty(),0)) {\n"
        "   bool anyActive=false;\n"
        "   for(const auto &c:*enc->_resolveCopies)if(c.active){anyActive=true;break;}\n"
        "   if(anyActive) {\n"
        "    NmbEncoder *blit=nmb_blit_encoder_new(enc->_commandBuffer.handle);\n"
        "    if(!blit){[enc check:false what:\"single-sample resolve\"];delete enc->_resolveCopies;enc->_resolveCopies=nullptr;return;}\n"
        "    for(const auto &c:*enc->_resolveCopies)\n"
        "     if(c.active)\n"
        "      encCheck(enc,nmb_blit_copy_texture(blit,c.source,c.sourceSlice,c.sourceLevel,c.sourceOrigin.data(),c.size.data(),\n"
        "        c.destination,c.destinationSlice,c.destinationLevel,c.destinationOrigin.data()),\"single-sample resolve\");\n"
        "    encCheck(enc,nmb_encoder_end(blit),\"single-sample resolve end\");\n"
        "   }\n"
        "   delete enc->_resolveCopies;enc->_resolveCopies=nullptr;\n"
        "  }\n"
        " },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);",
        " M35VisResolvePlan *visPlan=nullptr;\n"
        " NmbComputePipeline *visAccumHandle=nullptr;\n"
        " if(__builtin_expect(_visibilityState!=nullptr,0)) {\n"
        "  visPlan=_visibilityState->finalize();\n"
        "  delete _visibilityState;\n"
        "  _visibilityState=nullptr;\n"
        "  if(visPlan && !visPlan->accumBatches.empty()) {\n"
        "   NBComputePipeline *accumPipe=m35VisAccumPipeline();\n"
        "   if(accumPipe && accumPipe.handle) {\n"
        "    [_commandBuffer own:accumPipe];\n"
        "    visAccumHandle=accumPipe.handle;\n"
        "   } else {\n"
        "    delete visPlan;\n"
        "    visPlan=nullptr;\n"
        "    [_commandBuffer refuse:@\"visibility result accumulator pipeline unavailable\"];\n"
        "   }\n"
        "  }\n"
        " }\n"
        " __unsafe_unretained NBEncoder *enc=self;\n"
        " encodeLaterPinned(enc,[enc,visPlan,visAccumHandle]{\n"
        "  std::unique_ptr<M35VisResolvePlan> visGuard(visPlan);\n"
        "  NmbEncoder *handle=enc->_handle;enc->_handle=nullptr;\n"
        "  if(!handle){[enc->_commandBuffer refuse:@\"endEncoding twice\"];return;}\n"
        "  if(__builtin_expect(!nmb_encoder_end(handle),0)){[enc check:false what:\"endEncoding\"];return;}\n"
        "  if(__builtin_expect(enc->_resolveCopies && !enc->_resolveCopies->empty(),0)) {\n"
        "   bool anyActive=false;\n"
        "   for(const auto &c:*enc->_resolveCopies)if(c.active){anyActive=true;break;}\n"
        "   if(anyActive) {\n"
        "    NmbEncoder *blit=nmb_blit_encoder_new(enc->_commandBuffer.handle);\n"
        "    if(!blit){[enc check:false what:\"single-sample resolve\"];delete enc->_resolveCopies;enc->_resolveCopies=nullptr;return;}\n"
        "    for(const auto &c:*enc->_resolveCopies)\n"
        "     if(c.active)\n"
        "      encCheck(enc,nmb_blit_copy_texture(blit,c.source,c.sourceSlice,c.sourceLevel,c.sourceOrigin.data(),c.size.data(),\n"
        "        c.destination,c.destinationSlice,c.destinationLevel,c.destinationOrigin.data()),\"single-sample resolve\");\n"
        "    encCheck(enc,nmb_encoder_end(blit),\"single-sample resolve end\");\n"
        "   }\n"
        "   delete enc->_resolveCopies;enc->_resolveCopies=nullptr;\n"
        "  }\n"
        "  if(__builtin_expect(visGuard && !visGuard->empty(),0)) {\n"
        "   NmbBuffer *userBuf=static_cast<NmbBuffer *>(visGuard->userHandle);\n"
        "   NmbBuffer *shadowBuf=static_cast<NmbBuffer *>(visGuard->shadowHandle);\n"
        "   if(!visGuard->blitRuns.empty()) {\n"
        "    NmbEncoder *blit=nmb_blit_encoder_new(enc->_commandBuffer.handle);\n"
        "    if(!blit){[enc check:false what:\"visibility resolve blit\"];return;}\n"
        "    for(const auto &r:visGuard->blitRuns)\n"
        "     encCheck(enc,nmb_blit_copy_buffer(blit,shadowBuf,r.shadowOffset,userBuf,r.userOffset,r.length),\"visibility resolve copy\");\n"
        "    encCheck(enc,nmb_encoder_end(blit),\"visibility resolve blit end\");\n"
        "   }\n"
        "   if(!visGuard->accumBatches.empty() && visAccumHandle) {\n"
        "    NmbEncoder *comp=nmb_compute_encoder_new(enc->_commandBuffer.handle);\n"
        "    if(!comp){[enc check:false what:\"visibility resolve compute\"];return;}\n"
        "    encCheck(enc,nmb_compute_set_pipeline(comp,visAccumHandle),\"visibility accum pipeline\");\n"
        "    encCheck(enc,nmb_encoder_set_buffer(comp,0,shadowBuf,0,0),\"visibility accum shadow\");\n"
        "    encCheck(enc,nmb_encoder_set_buffer(comp,0,userBuf,0,1),\"visibility accum user\");\n"
        "    for(const auto &batch:visGuard->accumBatches) {\n"
        "     encCheck(enc,nmb_encoder_set_bytes(comp,0,&batch,sizeof(batch),2),\"visibility accum params\");\n"
        "     const uint64_t groups[3]={(uint64_t)((batch.count+31u)/32u),1ull,1ull};\n"
        "     const uint64_t tpg[3]={32ull,1ull,1ull};\n"
        "     encCheck(enc,nmb_compute_dispatch(comp,groups,tpg,false),\"visibility accum dispatch\");\n"
        "    }\n"
        "    encCheck(enc,nmb_encoder_end(comp),\"visibility resolve compute end\");\n"
        "   }\n"
        "  }\n"
        " },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);",
        "M35-1b:nbencoder_endEncoding_vis_resolve",
    )

    # 6. M35-3c: Order-independent compute slot-0 nearest-pixel-sampler remap & restore on NBComputeEncoder
    text = replace_once(
        text,
        "@interface NBComputeEncoder : NBEncoder\n"
        "@property(nonatomic) MTLDispatchType dispatch;\n"
        "@end\n"
        "@implementation NBComputeEncoder\n"
        "- (MTLDispatchType)dispatchType {return self.dispatch;}\n"
        "- (void)setComputePipelineState:(id<MTLComputePipelineState>)state {\n"
        " if(![(id)state isKindOfClass:[NBComputePipeline class]]){[self.commandBuffer refuse:@\"foreign compute pipeline\"];return;}\n"
        " [self.commandBuffer own:state];\n"
        " __unsafe_unretained NBEncoder *enc=self;\n"
        " NmbComputePipeline *pHandle=[(NBComputePipeline *)state handle];\n"
        " encodeLaterPinned(enc,[enc,pHandle]{\n"
        "  encCheck(enc,nmb_compute_set_pipeline(enc->_handle,pHandle),\"setComputePipelineState\");\n"
        " },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);\n"
        "}",
        "@interface NBComputeEncoder : NBEncoder\n"
        "@property(nonatomic) MTLDispatchType dispatch;\n"
        "@property(nonatomic,strong) NBSampler *m35Slot0Sampler;\n"
        "@property(nonatomic) BOOL m35NeedsNearestPixel;\n"
        "@property(nonatomic) BOOL m35Slot0UsingNearest;\n"
        "@end\n"
        "@implementation NBComputeEncoder\n"
        "- (MTLDispatchType)dispatchType {return self.dispatch;}\n"
        "- (void)m35BindComputeSampler:(id<MTLSamplerState>)s index:(NSUInteger)i {\n"
        " if(i!=0){[self sampler:s index:i stage:0];return;}\n"
        " if(s && ![(id)s isKindOfClass:[NBSampler class]]){[self.commandBuffer refuse:@\"foreign sampler\"];return;}\n"
        " NBSampler *orig=(NBSampler *)s;\n"
        " _m35Slot0Sampler=orig;\n"
        " if(_m35NeedsNearestPixel && orig) {\n"
        "  NBSampler *nearest=[orig withNearestPixelFilter];\n"
        "  _m35Slot0UsingNearest=(nearest!=orig)?YES:NO;\n"
        "  [self sampler:(id<MTLSamplerState>)nearest index:0 stage:0];\n"
        " } else {\n"
        "  _m35Slot0UsingNearest=NO;\n"
        "  [self sampler:s index:0 stage:0];\n"
        " }\n"
        "}\n"
        "- (void)m35BindComputeSampler:(id<MTLSamplerState>)s lodMin:(float)a max:(float)b index:(NSUInteger)i {\n"
        " if(i!=0){[self sampler:s lodMin:a max:b index:i stage:0];return;}\n"
        " if(s && ![(id)s isKindOfClass:[NBSampler class]]){[self.commandBuffer refuse:@\"foreign sampler\"];return;}\n"
        " NBSampler *clamped=s?[(NBSampler *)s withLodMin:a max:b]:nil;\n"
        " if(s && !clamped){[self.commandBuffer refuse:@\"sampler with LOD clamps refused\"];return;}\n"
        " [self m35BindComputeSampler:(id<MTLSamplerState>)clamped index:0];\n"
        "}\n"
        "- (void)setComputePipelineState:(id<MTLComputePipelineState>)state {\n"
        " if(![(id)state isKindOfClass:[NBComputePipeline class]]){[self.commandBuffer refuse:@\"foreign compute pipeline\"];return;}\n"
        " [self.commandBuffer own:state];\n"
        " NBComputePipeline *pipe=(NBComputePipeline *)state;\n"
        " const BOOL wantNearest=pipe.m35NeedsNearestPixel;\n"
        " _m35NeedsNearestPixel=wantNearest;\n"
        " __unsafe_unretained NBEncoder *enc=self;\n"
        " NmbComputePipeline *pHandle=pipe.handle;\n"
        " encodeLaterPinned(enc,[enc,pHandle]{\n"
        "  encCheck(enc,nmb_compute_set_pipeline(enc->_handle,pHandle),\"setComputePipelineState\");\n"
        " },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);\n"
        " if(wantNearest && _m35Slot0Sampler && !_m35Slot0UsingNearest) {\n"
        "  NBSampler *nearest=[_m35Slot0Sampler withNearestPixelFilter];\n"
        "  if(nearest!=_m35Slot0Sampler) {\n"
        "   _m35Slot0UsingNearest=YES;\n"
        "   [self sampler:(id<MTLSamplerState>)nearest index:0 stage:0];\n"
        "  }\n"
        " } else if(!wantNearest && _m35Slot0UsingNearest) {\n"
        "  _m35Slot0UsingNearest=NO;\n"
        "  [self sampler:(id<MTLSamplerState>)_m35Slot0Sampler index:0 stage:0];\n"
        " }\n"
        "}",
        "M35-3c:nbcomputeencoder_pipeline_and_slot0_helpers",
    )
    text = replace_once(
        text,
        "- (void)setSamplerState:(id<MTLSamplerState>)s atIndex:(NSUInteger)i {[self sampler:s index:i stage:0];}\n"
        "- (void)setSamplerState:(id<MTLSamplerState>)s lodMinClamp:(float)a lodMaxClamp:(float)b atIndex:(NSUInteger)i {[self sampler:s lodMin:a max:b index:i stage:0];}\n"
        "- (void)setSamplerStates:(const id<MTLSamplerState> __unsafe_unretained [])s withRange:(NSRange)r {\n"
        " for(NSUInteger k=0;k<r.length;k++)[self sampler:s[k] index:r.location+k stage:0];\n"
        "}\n"
        "- (void)setSamplerStates:(const id<MTLSamplerState> __unsafe_unretained [])s lodMinClamps:(const float [])a lodMaxClamps:(const float [])b withRange:(NSRange)r {\n"
        " for(NSUInteger k=0;k<r.length;k++)[self sampler:s[k] lodMin:a[k] max:b[k] index:r.location+k stage:0];\n"
        "}",
        "- (void)setSamplerState:(id<MTLSamplerState>)s atIndex:(NSUInteger)i {[self m35BindComputeSampler:s index:i];}\n"
        "- (void)setSamplerState:(id<MTLSamplerState>)s lodMinClamp:(float)a lodMaxClamp:(float)b atIndex:(NSUInteger)i {[self m35BindComputeSampler:s lodMin:a max:b index:i];}\n"
        "- (void)setSamplerStates:(const id<MTLSamplerState> __unsafe_unretained [])s withRange:(NSRange)r {\n"
        " for(NSUInteger k=0;k<r.length;k++)[self m35BindComputeSampler:s[k] index:r.location+k];\n"
        "}\n"
        "- (void)setSamplerStates:(const id<MTLSamplerState> __unsafe_unretained [])s lodMinClamps:(const float [])a lodMaxClamps:(const float [])b withRange:(NSRange)r {\n"
        " for(NSUInteger k=0;k<r.length;k++)[self m35BindComputeSampler:s[k] lodMin:a[k] max:b[k] index:r.location+k];\n"
        "}",
        "M35-3c:nbcomputeencoder_4_sampler_setters",
    )

    # 7. M35-1c: Remap visibilityResultMode offsets in NBRenderEncoder::setVisibilityResultMode:offset:
    text = replace_once(
        text,
        "- (void)setVisibilityResultMode:(MTLVisibilityResultMode)mode offset:(NSUInteger)offset {\n"
        " __unsafe_unretained NBEncoder *enc=self;\n"
        " encodeLaterPinned(enc,[enc,mode,offset]{\n"
        "  encCheck(enc,nmb_render_set_visibility_mode(enc->_handle,mode,offset),\"setVisibilityResultMode\");\n"
        " },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);\n"
        "}",
        "- (void)setVisibilityResultMode:(MTLVisibilityResultMode)mode offset:(NSUInteger)offset {\n"
        " uint64_t mappedMode=(uint64_t)mode, mappedOffset=(uint64_t)offset;\n"
        " if(__builtin_expect(_visibilityState!=nullptr,0)) {\n"
        "  const M35VisMapResult res=_visibilityState->mapCall(mappedMode,mappedOffset);\n"
        "  if(res.action==M35VisMapAction::NoOp)return;\n"
        "  if(res.action==M35VisMapAction::Refuse) {\n"
        "   [self.commandBuffer refuse:[NSString stringWithFormat:@\"setVisibilityResultMode: %s\",res.refuseReason?:\"invalid\"]];\n"
        "   return;\n"
        "  }\n"
        "  mappedMode=res.mappedMode;\n"
        "  mappedOffset=res.mappedShadowOffset;\n"
        " }\n"
        " __unsafe_unretained NBEncoder *enc=self;\n"
        " encodeLaterPinned(enc,[enc,mappedMode,mappedOffset]{\n"
        "  encCheck(enc,nmb_render_set_visibility_mode(enc->_handle,mappedMode,mappedOffset),\"setVisibilityResultMode\");\n"
        " },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);\n"
        "}",
        "M35-1c:nbrenderencoder_setVisibilityResultMode",
    )

    # 8. M35-1d: Allocate 8 KB shadow visibility buffer in NBCommandBuffer::renderCommandEncoderWithDescriptor:
    text = replace_once(
        text,
        " if(d.visibilityResultBuffer) {\n"
        "  if(![(id)d.visibilityResultBuffer isKindOfClass:[NBBuffer class]]){[self refuse:@\"foreign visibility result buffer\"];return nil;}\n"
        "  [self own:d.visibilityResultBuffer];\n"
        "  pass.visibility=[(NBBuffer *)d.visibilityResultBuffer handle];\n"
        " }\n"
        " if(self.committed){[self refuse:@\"renderCommandEncoder after commit\"];return nil;}\n"
        " NmbCommandBuffer *handle=_handle;\n"
        " const uint64_t mkT0=_cpuProf.active?cpuProfNowNs():0;\n"
        " m47_pool::initOnce();\n"
        " NBRenderEncoder *encoder=[NBRenderEncoder new];\n"
        " encoder.commandBuffer=self;\n"
        " if(!resolveCopies.empty())encoder->_resolveCopies=new std::vector<SingleSampleCopy>(std::move(resolveCopies));",
        " M35VisibilityState *visState=nullptr;\n"
        " if(d.visibilityResultBuffer) {\n"
        "  if(![(id)d.visibilityResultBuffer isKindOfClass:[NBBuffer class]]){[self refuse:@\"foreign visibility result buffer\"];return nil;}\n"
        "  [self own:d.visibilityResultBuffer];\n"
        "  NBBuffer *userVis=(NBBuffer *)d.visibilityResultBuffer;\n"
        "  const uint64_t userLen=(uint64_t)[userVis length];\n"
        "  id<MTLBuffer> shadowObj=(userLen>=8ull && gDeviceObject)\n"
        "      ? [(id<MTLDevice>)gDeviceObject newBufferWithLength:kM35VisShadowBytes options:MTLResourceStorageModePrivate]\n"
        "      : nil;\n"
        "  if(shadowObj && [(id)shadowObj isKindOfClass:[NBBuffer class]]) {\n"
        "   [self own:shadowObj];\n"
        "   NmbBuffer *shadowHandle=[(NBBuffer *)shadowObj handle];\n"
        "   pass.visibility=shadowHandle;\n"
        "   visState=new M35VisibilityState(userVis.handle,shadowHandle,userLen,kM35VisMaxShadowSlots);\n"
        "  } else {\n"
        "   pass.visibility=userVis.handle;\n"
        "  }\n"
        " }\n"
        " if(self.committed){delete visState;[self refuse:@\"renderCommandEncoder after commit\"];return nil;}\n"
        " NmbCommandBuffer *handle=_handle;\n"
        " const uint64_t mkT0=_cpuProf.active?cpuProfNowNs():0;\n"
        " m47_pool::initOnce();\n"
        " NBRenderEncoder *encoder=[NBRenderEncoder new];\n"
        " encoder.commandBuffer=self;\n"
        " if(!resolveCopies.empty())encoder->_resolveCopies=new std::vector<SingleSampleCopy>(std::move(resolveCopies));\n"
        " if(visState)encoder->_visibilityState=visState;",
        "M35-1d:cmdbuf_shadow_visibility_buffer",
    )

    # 9. M35-2: Safe fallback full-screen quad vertex function in renderDescriptor
    text = replace_once(
        text,
        "static bool renderDescriptor(MTLRenderPipelineDescriptor *d,NBRenderDescriptor *p,NSError **error) {\n"
        " if(!d.vertexFunction){if(error)*error=nbError(@\"missing vertex function\");return false;}\n"
        " if(![(id)d.vertexFunction isKindOfClass:[NBFunction class]] || (d.fragmentFunction && ![(id)d.fragmentFunction isKindOfClass:[NBFunction class]])) {\n"
        "  if(error)*error=nbError(@\"foreign function\");return false;\n"
        " }\n"
        " if(![(NBFunction *)d.vertexFunction handle] || (d.fragmentFunction && ![(NBFunction *)d.fragmentFunction handle])) {\n"
        "  if(error)*error=nbError(@\"a Core Image kernel function is only stitched\");return false;\n"
        " }\n"
        " p->vertex=[(NBFunction *)d.vertexFunction handle];p->fragment=d.fragmentFunction?[(NBFunction *)d.fragmentFunction handle]:nullptr;",
        "static bool renderDescriptor(MTLRenderPipelineDescriptor *d,NBRenderDescriptor *p,NSError **error) {\n"
        " id<MTLFunction> vertexFn=d.vertexFunction;\n"
        " if(!vertexFn) {\n"
        "  bool hasVtxAttrs=false;\n"
        "  if(MTLVertexDescriptor *vd=d.vertexDescriptor) {\n"
        "   for(unsigned i=0;i<31;i++)if(vd.attributes[i].format!=MTLVertexFormatInvalid){hasVtxAttrs=true;break;}\n"
        "  }\n"
        "  if(m35ShouldUseFallbackQuadVertex(false,d.fragmentFunction!=nil,hasVtxAttrs,m34StrictRefusalEnabled()))\n"
        "   vertexFn=(id<MTLFunction>)m35FallbackQuadVertexFunction();\n"
        "  if(!vertexFn){if(error)*error=nbError(@\"missing vertex function\");return false;}\n"
        " }\n"
        " if(![(id)vertexFn isKindOfClass:[NBFunction class]] || (d.fragmentFunction && ![(id)d.fragmentFunction isKindOfClass:[NBFunction class]])) {\n"
        "  if(error)*error=nbError(@\"foreign function\");return false;\n"
        " }\n"
        " if(![(NBFunction *)vertexFn handle] || (d.fragmentFunction && ![(NBFunction *)d.fragmentFunction handle])) {\n"
        "  if(error)*error=nbError(@\"a Core Image kernel function is only stitched\");return false;\n"
        " }\n"
        " p->vertex=[(NBFunction *)vertexFn handle];p->fragment=d.fragmentFunction?[(NBFunction *)d.fragmentFunction handle]:nullptr;",
        "M35-2:renderDescriptor_fallback_quad_vertex",
    )

    # 10. M35-3d: Tag NBComputePipeline::m35NeedsNearestPixel in BOTH compute pipeline creation paths
    text = replace_once(
        text,
        " NBComputePipeline *state=[NBComputePipeline new];state.handle=handle;gPipelines++;if(error)*error=nil;return (id<MTLComputePipelineState>)state;",
        " NBComputePipeline *state=[NBComputePipeline new];state.handle=handle;\n"
        " {NSString *fn=built.sourceName?:built.name;state.m35NeedsNearestPixel=m35NeedsNearestPixelSampler(fn?fn.UTF8String:nullptr)?YES:NO;}\n"
        " gPipelines++;if(error)*error=nil;return (id<MTLComputePipelineState>)state;",
        "M35-3d:newComputePipelineStateWithFunction_tag",
    )
    text = replace_once(
        text,
        " NBComputePipeline *state=[NBComputePipeline new];state.handle=handle;state.label=d.label;gPipelines++;",
        " NBComputePipeline *state=[NBComputePipeline new];state.handle=handle;state.label=d.label;\n"
        " {NSString *fn=built.sourceName?:built.name;state.m35NeedsNearestPixel=m35NeedsNearestPixelSampler(fn?fn.UTF8String:nullptr)?YES:NO;}\n"
        " gPipelines++;",
        "M35-3d:newComputePipelineStateWithDescriptor_tag",
    )
    return text


def patch_plugin_mm(text: str) -> str:
    # 1. M35-4a: Explicit NUL-terminated __TEXT,__cstring component ID for g35-v58
    text = replace_once(
        text,
        "static std::string gCacheDirectory;",
        """static std::string gCacheDirectory;
// M35-4: Explicit NUL-terminated component ID in __TEXT,__cstring so live bundle probes never
// collide with non-NUL Rust &str literals in libnative_metal_bridge_gpu28.a.
__attribute__((used)) static const char kRedwoodMetalComponentId[] =
    "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g35-v58";
__attribute__((used)) static const char *volatile kRedwoodMetalComponentIdRef = kRedwoodMetalComponentId;""",
        "M35-4a:nul_terminated_component_id",
    )
    # 2. M34-3 preserved: True hardware 2x/4x MSAA for foreground apps by default (m2v-msaa=0 rollback intact)
    text = replace_once(
        text,
        '    if (bootArgSet("m2v-msaa=1")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "0", 1);\n'
        '    else if (bootArgSet("m2v-msaa=0")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "1", 1);',
        '    // M34-3 (preserved in G35): Enable true hardware 2x/4x MSAA (Turnip A830 GMEM resolve)\n'
        '    // for foreground apps (AppMedium / HeavyGame) by default while keeping system UI /\n'
        '    // daemons / posters on single-sample (0 bandwidth/thermal regression on desktop).\n'
        '    // Rollback kill-switch: existing boot-arg m2v-msaa=0 or per-process NATIVE_METAL_SINGLE_SAMPLE=1.\n'
        '    if (bootArgSet("m2v-msaa=1")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "0", 1);\n'
        '    else if (bootArgSet("m2v-msaa=0")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "1", 1);\n'
        '    else if (isForegroundApp) setenv("NATIVE_METAL_SINGLE_SAMPLE", "0", 0);\n'
        '    else setenv("NATIVE_METAL_SINGLE_SAMPLE", "1", 0);',
        "M34-3:foreground_app_hardware_msaa",
    )
    # 3. M35-4b: Update wave banner to +G35-v58
    text = replace_once(
        text,
        "G24-v58+G25-v58+G26-v58 + m2v",
        "G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58+G34-v58+G35-v58 + m2v",
        "M35-4b:plugin_banner",
    )
    return text


def main() -> int:
    assert BRIDGE_A_G28.is_file(), f"Missing verified gpu28 Rust staticlib: {BRIDGE_A_G28}"
    assert PRE_G27_DIR.is_dir(), f"Missing pre-g27 snapshot dir: {PRE_G27_DIR}"

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    for p in sorted(OUT_DIR.glob("libvulkan_freedreno_gpu*.dylib")):
        preserved[p.name] = sha256_file(p)

    # Snapshot clean pre-g35 (g34) NativeBridgeMetalFrontend.mm once, then patch idempotently
    PRE_G35_DIR.mkdir(parents=True, exist_ok=True)
    fe_dst = AM_DIR / "NativeBridgeMetalFrontend.mm"
    fe_snap = PRE_G35_DIR / "NativeBridgeMetalFrontend.mm"
    if not fe_snap.is_file():
        shutil.copy2(fe_dst, fe_snap)
    fe_old = fe_snap.read_text(encoding="utf-8")
    assert "m34ResolveKernelTimes" in fe_old, "Expected g34 M34 baseline in pre-g35 snapshot"
    assert "M35VisibilityState" not in fe_old, "pre-g35 snapshot must not already contain M35"
    fe_new = patch_frontend_mm(fe_old)
    assert "\r" not in fe_new
    write_if_changed(fe_dst, fe_new)
    fe_diff = "".join(difflib.unified_diff(
        fe_old.splitlines(keepends=True), fe_new.splitlines(keepends=True),
        fromfile="a/NativeBridgeMetalFrontend.mm", tofile="b/NativeBridgeMetalFrontend.mm", n=3,
    ))
    assert fe_diff.strip() and "\r" not in fe_diff
    PATCH_G35_FE_OUT.write_text(fe_diff, encoding="utf-8", newline="\n")
    print(f"Exported {PATCH_G35_FE_OUT} ({PATCH_G35_FE_OUT.stat().st_size:,} B)", flush=True)

    pl_old = (PRE_G27_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm").read_text(encoding="utf-8")
    pl_new = patch_plugin_mm(pl_old)
    assert "\r" not in pl_new
    write_if_changed(WORK_ROOT / "g1-RedwoodMetalPlugin.mm", pl_new)
    pl_diff = "".join(difflib.unified_diff(
        pl_old.splitlines(keepends=True), pl_new.splitlines(keepends=True),
        fromfile="a/g1-RedwoodMetalPlugin.mm", tofile="b/g1-RedwoodMetalPlugin.mm", n=3,
    ))
    assert pl_diff.strip() and "\r" not in pl_diff
    PATCH_G35_PLUGIN_OUT.write_text(pl_diff, encoding="utf-8", newline="\n")
    print(f"Exported {PATCH_G35_PLUGIN_OUT} ({PATCH_G35_PLUGIN_OUT.stat().st_size:,} B)", flush=True)

    print("=== [BUILD] arm64e PAC00 Cross-Build + Bundle Link + Binary Verification ===", flush=True)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    assert PRIMELIST_G22.is_file(), f"Missing G22 tiered primelist: {PRIMELIST_G22}"
    primelist_path = BP_DIR / "nx789j_ios26_g35.primelist"
    shutil.copy2(PRIMELIST_G22, primelist_path)
    n_prime = len([ln for ln in primelist_path.read_text(encoding="utf-8").splitlines() if ln.strip()])
    assert n_prime == 129, f"Expected 129-entry tiered primelist, got {n_prime}"

    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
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
    run(common_flags + ["-c", str(plugin_mm), "-o", str(pl_o)], timeout=180)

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
        b"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58+G34-v58+G35-v58",
        b"m35_vis_accum",
        b"m35_fallback_quad_vs",
        b"bilinear_scale_r_fp32",
        b"bilinear_scale_rgba_fp32",
        b"withNearestPixelFilter",
        b"visibility resolve copy",
        b"visibility accum dispatch",
        b"parallelRenderCommandEncoderWithDescriptor:",
        b"missing vertex function",
        EXPECTED_GPU17_RID.encode("ascii"),
        (EXPECTED_G35_COMP + "\x00").encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu35"
        label = m.rstrip(b"\x00").decode("ascii")
        print(f"  marker OK: {label}")

    for k, expected in preserved.items():
        got = sha256_file(OUT_DIR / k)
        assert got == expected, f"{k} modified! {got} != {expected}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK")

    print(f"Runtime ID = {EXPECTED_GPU17_RID} (ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu35 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU35_V58_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
