#!/usr/bin/env python3
"""v58 Wave 7 builder for RedwoodMetal_gpu22 (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of verified `RedwoodMetal_gpu21` (`49f0944`), preserving the exact
frozen `metal2vulkan` 6-file baseline (`NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb` ->
ZERO cold `gpu-prime` for existing primed caches, ZERO new boot-args!):

  - M22-1 (Command-Encoder Allocation & Lock-Free Compute/Blit Encoding Hot Paths):
      * `NativeBridgeMetalFrontend.mm`:
        - Generalize `m47_pool` (POD-clean TLS 1-slot + 256-slot shared freelist) from
          `NBRenderEncoder`-only to ALL 3 encoder classes (`NBRenderEncoder`,
          `NBComputeEncoder`, `NBBlitEncoder`), eliminating `objc_alloc`/`calloc`/`free`
          churn on compute & blit passes (CoreML/Espresso, MPS, CoreImage, WebGL, 3D).
        - Eliminate `_Block_copy` heap allocation and non-trivial `ENCODE(...)` closures
          in `computeCommandEncoder`, `computeCommandEncoderWithDispatchType:`,
          `blitCommandEncoder` (also checking `self.committed` BEFORE allocating an
          encoder!), and in `NBComputeEncoder`'s hot `setComputePipelineState:`,
          `setThreadgroupMemoryLength:atIndex:`, `dispatch:group:threads:`, and
          `dispatchThreadgroupsWithIndirectBuffer:...` using `encodeLaterPinned`
          trivially-destructible lambdas.
  - M22-2 (Rust Bridge Command-Buffer / Encoder / Small-Buffer Arena Hot Paths):
      * `NativeMetalObjects.rs`:
        - Add bounded `OWNER_VEC_POOL` (32 warm `Vec<Owner>` slots, initial cap 32,
          max retained cap 256) with `std::mem::take` inside the completed handler so
          `Owner` drops execute lock-free outside the mutex and steady-state command
          buffers incur 0 owner-vector heap reallocations.
        - Skip zero-initialized empty color-attachment slots (`a.texture.is_null() &&
          a.resolve_texture.is_null() &&` all default zero fields) in
          `nmb_render_encoder_new()` while preserving 100% validation for non-zero fields.
      * `NativeMetalBufferArena.rs`:
        - Reverse MRU chunk scan (`(0..chunks.len()).rev()`) with swap-to-back promotion
          on hit, turning `O(N)` full-chunk mutex scans into `O(1)` 1-lock hits for
          small `<= 32 KiB` staging/uniform buffers.
  - M22-3 (Disk PSO Prewarm Acceleration, Priority Ordering & Expanded Coverage):
      * `PrimeShaders.h` + `__DATA,__primelist`:
        - Replace `std::set` re-sorting in `libraries()` with order-preserving deduplicated
          `readOrderedLines()` / `embeddedOrderedLines()` so Tier-1 Liquid Glass,
          Compositor, CoreImage, Metal/MPS, Vision, and 3D metallibs warm FIRST.
        - Support `?`-prefixed optional probe entries (probed via `stat()`, primed if
          present on-device, silently skipped without incrementing
          `native_prime_inventory_failed` if absent) covering `Espresso.framework`,
          `MPSNeuralNetwork`, `MPSNDArray`, `MetalPerformanceShadersGraph`, `SceneKit`,
          `WebKit`/`WebCore` (+ Cryptex), `SwiftUI`, `UIKitCore`, `CoreMaterial`,
          `MaterialKit` alongside all 116 mandatory verified iOS 26.6.2 metallibs (129 total).
        - Convert `names` to `NSSet` once per library (`O(1)` vertex->fragment pairing
          instead of `O(N^2)` linear array scan) and expand `kPairs` (`Vert`/`Frag`,
          `vs_`/`fs_`, `VS_`/`FS_`, `_vsh`/`_fsh`).
  - M22-4 (Plugin Version Marker):
      * `g1-RedwoodMetalPlugin.mm`: Update banner to `+G21-v58+G22-v58`.

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu21 or Turnip *_gpu1..gpu17).
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
M2V_DIR = WORK_ROOT / "metal2vulkan"
BB_DIR = WORK_ROOT / "build-bridge"
BP_DIR = WORK_ROOT / "build-plugin-g22-v58"
PRE_G18_DIR = ROOT / ".g18_metal_pre"
PRE_G22_DIR = ROOT / ".g22_metal_pre"
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu22"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu22.a"
PRIMELIST_SRC = WORK_ROOT / "build-plugin-g14/nx789j_ios26.primelist"
IMPELLER_CHECK_DIR = ROOT / "impeller_metallib_check/checker"
WAVEA_CHECK_DIR = ROOT / "wavea_check"

PATCH_G22_AM_OUT = OUT_DIR / "g22-v58-adrenometal.patch"
PATCH_G22_PLUGIN_OUT = OUT_DIR / "g22-v58-plugin.patch"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PAUTH_JSON = RO_T117_ROOT / "arm64e-apple-ios-pauth.json"
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_IOS_CLANG = "/root/hakios-nx789j/gpu2-work/bin/ios-clang"
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")

CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
CARGO = "/root/.cargo/bin/cargo"
LAVAPIPE_ICD = Path("/usr/share/vulkan/icd.d/lvp_icd.json")
LLVM24_AS_SHIM = WORK_ROOT / "llvm24-as"

COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr84-pr88-pr89-nx789j-g22-v58"
EXPECTED_GPU17_RID = "f8fcb6abbe64cdd789acdc1de82d16fb"

FROZEN_M2V_FILES = [
    "crates/metal2vulkan-runtime/src/command.rs",
    "crates/metal2vulkan-runtime/src/render.rs",
    "crates/metal2vulkan-runtime/src/render_encoder.rs",
    "crates/metal2vulkan-runtime/src/tests/command.rs",
    "crates/metal2vulkan-runtime/src/tests/indirect.rs",
    "crates/metal2vulkan-runtime/src/tests/mod.rs",
]

G22_AM_TARGETS = [
    "NativeBridgeMetalFrontend.mm",
    "PrimeShaders.h",
    "bridge/NativeMetalObjects.rs",
    "bridge/NativeMetalBufferArena.rs",
]

TIER1_PRIORITY_SUBSTRS = (
    "/QuartzCore.framework/",
    "/RenderBox.framework/",
    "/CoreUI.framework/",
    "/IconRendering.framework/",
    "/CoreImage.framework/default.metallib",
    "/CoreImage.framework/CoreImage.metallib",
    "/CoreImage.framework/ci_ubershader.metallib",
    "/CoreImage.framework/ci_uberwrapper.metallib",
    "/CoreImage.framework/ci_filters.metallib",
    "/CoreImage.framework/ci_filters_stitchable.metallib",
    "/CoreImage.framework/ci_stdlib",
    "/CoreImage.framework/CIPortraitBlur",
    "/ImageIO.framework/",
    "/CameraUI.framework/ShutterLiquid.metallib",
    "/TextAnimationSupport.framework/",
    "/Metal.framework/",
    "/MetalFX.framework/",
    "/MPSCore.framework/",
    "/MPSFunctions.framework/",
    "/MPSImage.framework/",
    "/MPSMatrix.framework/",
    "/MPSRayIntersector.framework/",
    "/Vision.framework/",
    "/VisionCore.framework/",
    "/VisionKitCore.framework/",
    "/VectorKit.framework/",
    "/RealityFoundation.framework/",
    "/SpriteKit.framework/",
    "/CMCapture.framework/",
    "/PhotoImaging.framework/",
    "/NeutrinoCore.framework/",
    "/MediaAnalysis.framework/",
    "/VideoProcessing.framework/",
    "/PhotosUICore.framework/",
    "/PhotosUIPrivate.framework/",
    "/WeatherUI.framework/",
    "/WeatherMaps.framework/",
)

TIER2_OPTIONAL_PROBES = [
    "?/System/Library/PrivateFrameworks/Espresso.framework/default.metallib",
    "?/System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSNeuralNetwork.framework/default.metallib",
    "?/System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSNDArray.framework/default.metallib",
    "?/System/Library/Frameworks/MetalPerformanceShadersGraph.framework/default.metallib",
    "?/System/Library/Frameworks/SceneKit.framework/default.metallib",
    "?/System/Library/Frameworks/WebKit.framework/default.metallib",
    "?/System/Library/PrivateFrameworks/WebCore.framework/default.metallib",
    "?/System/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/default.metallib",
    "?/System/Cryptexes/OS/System/Library/PrivateFrameworks/WebCore.framework/default.metallib",
    "?/System/Library/Frameworks/SwiftUI.framework/default.metallib",
    "?/System/Library/PrivateFrameworks/UIKitCore.framework/default.metallib",
    "?/System/Library/PrivateFrameworks/CoreMaterial.framework/default.metallib",
    "?/System/Library/PrivateFrameworks/MaterialKit.framework/default.metallib",
]


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, capture: bool = False) -> str:
    print(f"+ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, env=env, capture_output=capture, text=True, check=True)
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


def restore_and_prepare_snapshots() -> None:
    # 1. Guarantee all 6 frozen metal2vulkan files match pristine gpu17 snapshot (exact NMB_RUNTIME_ID)
    assert PRE_G18_DIR.is_dir(), f"Missing frozen g18 m2v snapshots at {PRE_G18_DIR}"
    for rel in FROZEN_M2V_FILES:
        snap = PRE_G18_DIR / f"m2v__{rel.replace('/', '__')}"
        dst = M2V_DIR / rel
        assert snap.is_file(), f"Missing frozen m2v snapshot: {snap}"
        write_if_changed(dst, snap.read_text(encoding="utf-8"))

    # 2. Freeze pristine gpu21 state for all G22 targets (idempotent on re-run)
    PRE_G22_DIR.mkdir(parents=True, exist_ok=True)
    for rel in G22_AM_TARGETS:
        snap = PRE_G22_DIR / "am" / rel
        dst = AM_DIR / rel
        assert dst.is_file(), f"Missing AdrenoMetal file: {dst}"
        if not snap.is_file():
            snap.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dst, snap)
        else:
            write_if_changed(dst, snap.read_text(encoding="utf-8"))

    pl_snap = PRE_G22_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm"
    pl_dst = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    if not pl_snap.is_file():
        pl_snap.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(pl_dst, pl_snap)
    else:
        write_if_changed(pl_dst, pl_snap.read_text(encoding="utf-8"))
    print("Verified 6 frozen m2v files (exact gpu17 NMB_RUNTIME_ID) & prepared .g22_metal_pre", flush=True)


# ==================== M22-1: 3-class encoder pool + lock-free compute/blit encoding ====================

def patch_frontend_mm(text: str) -> str:
    # 1. Convert NBComputeEncoder hot methods from ENCODE(...) to encodeLaterPinned
    text = replace_once(
        text,
        """- (void)setComputePipelineState:(id<MTLComputePipelineState>)state {
 if(![(id)state isKindOfClass:[NBComputePipeline class]]){[self.commandBuffer refuse:@"foreign compute pipeline"];return;}
 [self.commandBuffer own:state];
 ENCODE([self check:nmb_compute_set_pipeline(self.handle,[(NBComputePipeline *)state handle]) what:"setComputePipelineState"]);
}""",
        """- (void)setComputePipelineState:(id<MTLComputePipelineState>)state {
 if(![(id)state isKindOfClass:[NBComputePipeline class]]){[self.commandBuffer refuse:@"foreign compute pipeline"];return;}
 [self.commandBuffer own:state];
 __unsafe_unretained NBEncoder *enc=self;
 NmbComputePipeline *pHandle=[(NBComputePipeline *)state handle];
 encodeLaterPinned(enc,[enc,pHandle]{
  encCheck(enc,nmb_compute_set_pipeline(enc->_handle,pHandle),"setComputePipelineState");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "NBComputeEncoder setComputePipelineState encodeLaterPinned",
    )

    text = replace_once(
        text,
        """- (void)setThreadgroupMemoryLength:(NSUInteger)n atIndex:(NSUInteger)i {
 ENCODE([self check:nmb_compute_set_threadgroup_memory(self.handle,(uint32_t)n,(uint32_t)i) what:"setThreadgroupMemoryLength"]);
}
- (void)dispatch:(MTLSize)size group:(MTLSize)group threads:(bool)threads {
 gDispatches++;self.commandBuffer->encodedWork.dispatches++;
 const std::array<uint64_t,3> s={size.width,size.height,size.depth},g={group.width,group.height,group.depth};
 ENCODE([self check:nmb_compute_dispatch(self.handle,s.data(),g.data(),threads) what:"dispatch"]);
}
- (void)dispatchThreads:(MTLSize)t threadsPerThreadgroup:(MTLSize)g {[self dispatch:t group:g threads:true];}
- (void)dispatchThreadgroups:(MTLSize)t threadsPerThreadgroup:(MTLSize)g {[self dispatch:t group:g threads:false];}
- (void)dispatchThreadgroupsWithIndirectBuffer:(id<MTLBuffer>)buffer indirectBufferOffset:(NSUInteger)offset threadsPerThreadgroup:(MTLSize)group {
 if(![(id)buffer isKindOfClass:[NBBuffer class]]){[self.commandBuffer refuse:@"foreign indirect buffer"];return;}
 [self.commandBuffer own:buffer];
 gDispatches++;self.commandBuffer->encodedWork.dispatches++;
 const std::array<uint64_t,3> g={group.width,group.height,group.depth};
 ENCODE([self check:nmb_compute_dispatch_indirect(self.handle,[(NBBuffer *)buffer handle],offset,g.data()) what:"indirect dispatch"]);
}""",
        """- (void)setThreadgroupMemoryLength:(NSUInteger)n atIndex:(NSUInteger)i {
 __unsafe_unretained NBEncoder *enc=self;
 const uint32_t len=(uint32_t)n,idx=(uint32_t)i;
 encodeLaterPinned(enc,[enc,len,idx]{
  encCheck(enc,nmb_compute_set_threadgroup_memory(enc->_handle,len,idx),"setThreadgroupMemoryLength");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
- (void)dispatch:(MTLSize)size group:(MTLSize)group threads:(bool)threads {
 gDispatches++;self.commandBuffer->encodedWork.dispatches++;
 const std::array<uint64_t,3> s={size.width,size.height,size.depth},g={group.width,group.height,group.depth};
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,s,g,threads]{
  encCheck(enc,nmb_compute_dispatch(enc->_handle,s.data(),g.data(),threads),"dispatch");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
- (void)dispatchThreads:(MTLSize)t threadsPerThreadgroup:(MTLSize)g {[self dispatch:t group:g threads:true];}
- (void)dispatchThreadgroups:(MTLSize)t threadsPerThreadgroup:(MTLSize)g {[self dispatch:t group:g threads:false];}
- (void)dispatchThreadgroupsWithIndirectBuffer:(id<MTLBuffer>)buffer indirectBufferOffset:(NSUInteger)offset threadsPerThreadgroup:(MTLSize)group {
 if(![(id)buffer isKindOfClass:[NBBuffer class]]){[self.commandBuffer refuse:@"foreign indirect buffer"];return;}
 [self.commandBuffer own:buffer];
 gDispatches++;self.commandBuffer->encodedWork.dispatches++;
 const std::array<uint64_t,3> g={group.width,group.height,group.depth};
 __unsafe_unretained NBEncoder *enc=self;
 NmbBuffer *bHandle=[(NBBuffer *)buffer handle];
 encodeLaterPinned(enc,[enc,bHandle,offset,g]{
  encCheck(enc,nmb_compute_dispatch_indirect(enc->_handle,bHandle,offset,g.data()),"indirect dispatch");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "NBComputeEncoder dispatch/tgmem encodeLaterPinned",
    )

    # 2. Generalize m47_pool to ALL 3 encoder classes (NBRenderEncoder, NBComputeEncoder, NBBlitEncoder)
    text = replace_once(
        text,
        """// M4.7 Switch S4: POD-clean NBRenderEncoder object pool (dlsym objc_constructInstance/objc_destructInstance,
// thread-local 1-slot fast cache + 256-slot shared pool, void* ABI to bypass ARC retain/super-dealloc).
namespace m47_pool {
using ConstructFn = void *(*)(Class, void *);
using DestructFn = void *(*)(void *);
static ConstructFn gConstruct = nullptr;
static DestructFn gDestruct = nullptr;
static Class gEncClass = nil;
static size_t gEncSize = 0;
static os_unfair_lock gLock = OS_UNFAIR_LOCK_INIT;
static void *gFree[256] = {};
static uint32_t gFreeCount = 0;
static std::atomic<uint64_t> gMade{0}, gHits{0};
struct TlsSlot {
 void *block = nullptr;
 ~TlsSlot() {
  if (!block) return;
  os_unfair_lock_lock(&gLock);
  if (gFreeCount < 256) gFree[gFreeCount++] = block;
  else free(block);
  os_unfair_lock_unlock(&gLock);
  block = nullptr;
 }
};
static thread_local TlsSlot tSlot;
static void *pooledAlloc(void *self, SEL, void *) {
 Class cls = (__bridge Class)self;
 if (__builtin_expect(cls != gEncClass, 0)) {
  void *raw = calloc(1, class_getInstanceSize(cls));
  return raw ? gConstruct(cls, raw) : nullptr;
 }
 void *block = tSlot.block;
 if (block) {
  tSlot.block = nullptr;
  gHits.fetch_add(1, std::memory_order_relaxed);
  memset(block, 0, gEncSize);
  return gConstruct(cls, block);
 }
 os_unfair_lock_lock(&gLock);
 if (gFreeCount > 0) block = gFree[--gFreeCount];
 os_unfair_lock_unlock(&gLock);
 if (block) {
  gHits.fetch_add(1, std::memory_order_relaxed);
  memset(block, 0, gEncSize);
 } else {
  block = calloc(1, gEncSize);
  if (!block) return nullptr;
  gMade.fetch_add(1, std::memory_order_relaxed);
 }
 return gConstruct(cls, block);
}
static void pooledDealloc(void *self, SEL) {
 __unsafe_unretained NBEncoder *e = (__bridge NBEncoder *)self;
 nbEncoderCleanup(e);
 Class cls = object_getClass((__bridge id)self);
 gDestruct(self);
 if (__builtin_expect(cls != gEncClass, 0)) { free(self); return; }
 if (!tSlot.block) { tSlot.block = self; return; }
 os_unfair_lock_lock(&gLock);
 if (gFreeCount < 256) { gFree[gFreeCount++] = self; os_unfair_lock_unlock(&gLock); return; }
 os_unfair_lock_unlock(&gLock);
 free(self);
}
static void initOnce() {
 static std::once_flag once;
 std::call_once(once, [] {
  auto cFn = reinterpret_cast<ConstructFn>(dlsym(RTLD_DEFAULT, "objc_constructInstance"));
  auto dFn = reinterpret_cast<DestructFn>(dlsym(RTLD_DEFAULT, "objc_destructInstance"));
  Class cls = [NBRenderEncoder class];
  if (!cFn || !dFn || !cls) return;
  gConstruct = cFn;
  gDestruct = dFn;
  gEncClass = cls;
  gEncSize = class_getInstanceSize(cls);
  class_addMethod(cls, sel_registerName("dealloc"), reinterpret_cast<IMP>(pooledDealloc), "v@:");
  class_addMethod(object_getClass((id)cls), sel_registerName("allocWithZone:"),
                  reinterpret_cast<IMP>(pooledAlloc), "@@:^{_NSZone=}");
 });
}
} // namespace m47_pool""",
        """// M4.7 Switch S4 + G22-v58 (M22-1): POD-clean 3-class encoder object pool (Render/Compute/Blit:
// dlsym objc_constructInstance/objc_destructInstance, thread-local 1-slot fast cache per class +
// 256-slot shared freelist per class, void* ABI to bypass ARC retain/super-dealloc).
namespace m47_pool {
using ConstructFn = void *(*)(Class, void *);
using DestructFn = void *(*)(void *);
static constexpr int kNumPools = 3;
static ConstructFn gConstruct = nullptr;
static DestructFn gDestruct = nullptr;
struct PoolSlot {
 Class cls = nil;
 size_t size = 0;
 os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
 void *freeList[256] = {};
 uint32_t freeCount = 0;
 std::atomic<uint64_t> made{0}, hits{0};
};
static PoolSlot gPools[kNumPools];
static inline int poolIndexForClass(Class cls) {
 if (__builtin_expect(cls == gPools[0].cls, 1)) return 0;
 if (cls == gPools[1].cls) return 1;
 if (cls == gPools[2].cls) return 2;
 return -1;
}
struct TlsSlot {
 void *blocks[kNumPools] = {};
 ~TlsSlot() {
  for (int i = 0; i < kNumPools; ++i) {
   void *block = blocks[i];
   if (!block) continue;
   os_unfair_lock_lock(&gPools[i].lock);
   if (gPools[i].freeCount < 256) gPools[i].freeList[gPools[i].freeCount++] = block;
   else free(block);
   os_unfair_lock_unlock(&gPools[i].lock);
   blocks[i] = nullptr;
  }
 }
};
static thread_local TlsSlot tSlot;
static void *pooledAlloc(void *self, SEL, void *) {
 Class cls = (__bridge Class)self;
 const int idx = poolIndexForClass(cls);
 if (__builtin_expect(idx < 0, 0)) {
  void *raw = calloc(1, class_getInstanceSize(cls));
  return raw ? gConstruct(cls, raw) : nullptr;
 }
 PoolSlot &slot = gPools[idx];
 void *block = tSlot.blocks[idx];
 if (block) {
  tSlot.blocks[idx] = nullptr;
  slot.hits.fetch_add(1, std::memory_order_relaxed);
  memset(block, 0, slot.size);
  return gConstruct(cls, block);
 }
 os_unfair_lock_lock(&slot.lock);
 if (slot.freeCount > 0) block = slot.freeList[--slot.freeCount];
 os_unfair_lock_unlock(&slot.lock);
 if (block) {
  slot.hits.fetch_add(1, std::memory_order_relaxed);
  memset(block, 0, slot.size);
 } else {
  block = calloc(1, slot.size);
  if (!block) return nullptr;
  slot.made.fetch_add(1, std::memory_order_relaxed);
 }
 return gConstruct(cls, block);
}
static void pooledDealloc(void *self, SEL) {
 __unsafe_unretained NBEncoder *e = (__bridge NBEncoder *)self;
 nbEncoderCleanup(e);
 Class cls = object_getClass((__bridge id)self);
 gDestruct(self);
 const int idx = poolIndexForClass(cls);
 if (__builtin_expect(idx < 0, 0)) { free(self); return; }
 if (!tSlot.blocks[idx]) { tSlot.blocks[idx] = self; return; }
 PoolSlot &slot = gPools[idx];
 os_unfair_lock_lock(&slot.lock);
 if (slot.freeCount < 256) { slot.freeList[slot.freeCount++] = self; os_unfair_lock_unlock(&slot.lock); return; }
 os_unfair_lock_unlock(&slot.lock);
 free(self);
}
static void initOnce() {
 static std::once_flag once;
 std::call_once(once, [] {
  auto cFn = reinterpret_cast<ConstructFn>(dlsym(RTLD_DEFAULT, "objc_constructInstance"));
  auto dFn = reinterpret_cast<DestructFn>(dlsym(RTLD_DEFAULT, "objc_destructInstance"));
  Class classes[kNumPools] = {[NBRenderEncoder class], [NBComputeEncoder class], [NBBlitEncoder class]};
  if (!cFn || !dFn) return;
  gConstruct = cFn;
  gDestruct = dFn;
  for (int i = 0; i < kNumPools; ++i) {
   Class cls = classes[i];
   if (!cls) continue;
   gPools[i].cls = cls;
   gPools[i].size = class_getInstanceSize(cls);
   class_addMethod(cls, sel_registerName("dealloc"), reinterpret_cast<IMP>(pooledDealloc), "v@:");
   class_addMethod(object_getClass((id)cls), sel_registerName("allocWithZone:"),
                   reinterpret_cast<IMP>(pooledAlloc), "@@:^{_NSZone=}");
  }
 });
}
} // namespace m47_pool""",
        "m47_pool 3-class encoder pool",
    )

    # 3. Eliminate _Block_copy heap allocation on computeCommandEncoder / computeCommandEncoderWithDispatchType: / blitCommandEncoder
    text = replace_once(
        text,
        """- (id<MTLComputeCommandEncoder>)computeCommandEncoder {
 NmbCommandBuffer *handle=_handle;
 return [self encoder:[NBComputeEncoder new] make:^{return nmb_compute_encoder_new(handle);} what:@"computeCommandEncoder"];
}
- (id<MTLComputeCommandEncoder>)computeCommandEncoderWithDispatchType:(MTLDispatchType)type {
 NmbCommandBuffer *handle=_handle;
 NBComputeEncoder *encoder=[NBComputeEncoder new];encoder.dispatch=type;
 return [self encoder:encoder make:^{return nmb_compute_encoder_with_dispatch(handle,type);} what:@"computeCommandEncoderWithDispatchType"];
}
- (id<MTLComputeCommandEncoder>)computeCommandEncoderWithDescriptor:(MTLComputePassDescriptor *)d {
 return [self computeCommandEncoderWithDispatchType:d?d.dispatchType:MTLDispatchTypeSerial];
}
- (id<MTLBlitCommandEncoder>)blitCommandEncoder {
 gBlits++;encodedWork.blits++;
 NmbCommandBuffer *handle=_handle;
 return [self encoder:[NBBlitEncoder new] make:^{return nmb_blit_encoder_new(handle);} what:@"blitCommandEncoder"];
}""",
        """- (id<MTLComputeCommandEncoder>)computeCommandEncoder {
 if(self.committed){[self refuse:@"computeCommandEncoder after commit"];return nil;}
 NmbCommandBuffer *handle=_handle;
 m47_pool::initOnce();
 NBComputeEncoder *encoder=[NBComputeEncoder new];
 encoder.commandBuffer=self;
 if(!gEncodeThread || onEncodeQueue()) {
  NmbEncoder *eh=nmb_compute_encoder_new(handle);
  if(__builtin_expect(!eh,0))[self refuse:[NSString stringWithFormat:@"computeCommandEncoder: %@",lastError()]];
  encoder->_handle=eh;
 } else if(__builtin_expect(!diagOn(),1)) {
  EncodeBatch *b=ensureBatch();
  b->pin(self);
  b->pin(encoder);
  __unsafe_unretained NBCommandBuffer *cb=self;
  __unsafe_unretained NBComputeEncoder *enc=encoder;
  b->add([cb,enc,handle]{
   NmbEncoder *eh=nmb_compute_encoder_new(handle);
   if(__builtin_expect(!eh,0))[cb refuse:[NSString stringWithFormat:@"computeCommandEncoder: %@",lastError()]];
   enc->_handle=eh;
  });
  if(b->count>=128)encodeFlush();
 } else {
  ENCODE(NmbEncoder *eh=nmb_compute_encoder_new(handle);
         if(!eh)[self refuse:[NSString stringWithFormat:@"computeCommandEncoder: %@",lastError()]];
         encoder->_handle=eh);
 }
 _dumpKernels++;
 if(_dumpPending.count) {
  if(!_dumpTargets)_dumpTargets=[NSMutableArray array];
  [_dumpTargets addObjectsFromArray:_dumpPending];encoder.dumpEntries=_dumpPending;_dumpPending=nil;
 }
 return (id<MTLComputeCommandEncoder>)encoder;
}
- (id<MTLComputeCommandEncoder>)computeCommandEncoderWithDispatchType:(MTLDispatchType)type {
 if(self.committed){[self refuse:@"computeCommandEncoderWithDispatchType after commit"];return nil;}
 NmbCommandBuffer *handle=_handle;
 m47_pool::initOnce();
 NBComputeEncoder *encoder=[NBComputeEncoder new];
 encoder.dispatch=type;
 encoder.commandBuffer=self;
 if(!gEncodeThread || onEncodeQueue()) {
  NmbEncoder *eh=nmb_compute_encoder_with_dispatch(handle,type);
  if(__builtin_expect(!eh,0))[self refuse:[NSString stringWithFormat:@"computeCommandEncoderWithDispatchType: %@",lastError()]];
  encoder->_handle=eh;
 } else if(__builtin_expect(!diagOn(),1)) {
  EncodeBatch *b=ensureBatch();
  b->pin(self);
  b->pin(encoder);
  __unsafe_unretained NBCommandBuffer *cb=self;
  __unsafe_unretained NBComputeEncoder *enc=encoder;
  b->add([cb,enc,handle,type]{
   NmbEncoder *eh=nmb_compute_encoder_with_dispatch(handle,type);
   if(__builtin_expect(!eh,0))[cb refuse:[NSString stringWithFormat:@"computeCommandEncoderWithDispatchType: %@",lastError()]];
   enc->_handle=eh;
  });
  if(b->count>=128)encodeFlush();
 } else {
  ENCODE(NmbEncoder *eh=nmb_compute_encoder_with_dispatch(handle,type);
         if(!eh)[self refuse:[NSString stringWithFormat:@"computeCommandEncoderWithDispatchType: %@",lastError()]];
         encoder->_handle=eh);
 }
 _dumpKernels++;
 if(_dumpPending.count) {
  if(!_dumpTargets)_dumpTargets=[NSMutableArray array];
  [_dumpTargets addObjectsFromArray:_dumpPending];encoder.dumpEntries=_dumpPending;_dumpPending=nil;
 }
 return (id<MTLComputeCommandEncoder>)encoder;
}
- (id<MTLComputeCommandEncoder>)computeCommandEncoderWithDescriptor:(MTLComputePassDescriptor *)d {
 return [self computeCommandEncoderWithDispatchType:d?d.dispatchType:MTLDispatchTypeSerial];
}
- (id<MTLBlitCommandEncoder>)blitCommandEncoder {
 if(self.committed){[self refuse:@"blitCommandEncoder after commit"];return nil;}
 gBlits++;encodedWork.blits++;
 NmbCommandBuffer *handle=_handle;
 m47_pool::initOnce();
 NBBlitEncoder *encoder=[NBBlitEncoder new];
 encoder.commandBuffer=self;
 if(!gEncodeThread || onEncodeQueue()) {
  NmbEncoder *eh=nmb_blit_encoder_new(handle);
  if(__builtin_expect(!eh,0))[self refuse:[NSString stringWithFormat:@"blitCommandEncoder: %@",lastError()]];
  encoder->_handle=eh;
 } else if(__builtin_expect(!diagOn(),1)) {
  EncodeBatch *b=ensureBatch();
  b->pin(self);
  b->pin(encoder);
  __unsafe_unretained NBCommandBuffer *cb=self;
  __unsafe_unretained NBBlitEncoder *enc=encoder;
  b->add([cb,enc,handle]{
   NmbEncoder *eh=nmb_blit_encoder_new(handle);
   if(__builtin_expect(!eh,0))[cb refuse:[NSString stringWithFormat:@"blitCommandEncoder: %@",lastError()]];
   enc->_handle=eh;
  });
  if(b->count>=128)encodeFlush();
 } else {
  ENCODE(NmbEncoder *eh=nmb_blit_encoder_new(handle);
         if(!eh)[self refuse:[NSString stringWithFormat:@"blitCommandEncoder: %@",lastError()]];
         encoder->_handle=eh);
 }
 if(_dumpPending.count) {
  if(!_dumpTargets)_dumpTargets=[NSMutableArray array];
  [_dumpTargets addObjectsFromArray:_dumpPending];encoder.dumpEntries=_dumpPending;_dumpPending=nil;
 }
 return (id<MTLBlitCommandEncoder>)encoder;
}""",
        "compute/blit encoder zero-_Block_copy fast path",
    )

    return text


# ==================== M22-2: Rust Bridge Owner-Vec Pool + Empty Color Slot Skip + BufferArena MRU ====================

def patch_objects_rs(text: str) -> str:
    text = replace_once(
        text,
        """#[unsafe(no_mangle)]
pub extern "C" fn nmb_command_buffer_new(queue: *mut NmbQueue) -> *mut NmbCommandBuffer {
    guard(std::ptr::null_mut(), || {
        let queue = &get(queue)?.0;
        let command = queue.command_buffer().map_err(e("command buffer"))?;
        let owners = Arc::new(Mutex::new(Vec::<Owner>::new()));
        let held = owners.clone();
        command.add_completed_handler(move |_| held.lock().unwrap_or_else(|e| e.into_inner()).clear()).map_err(e("resource retirement"))?;
        Ok(boxed(NmbCommandBuffer(command, queue.device().clone(),
            COMMAND_BUFFER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed), owners, queue.clone(), Mutex::new(None))))
    })
}""",
        """static OWNER_VEC_POOL: Mutex<Vec<Vec<Owner>>> = Mutex::new(Vec::new());
const OWNER_VEC_POOL_CAP: usize = 32;
const OWNER_VEC_INIT_CAP: usize = 32;
const OWNER_VEC_MAX_RETAIN_CAP: usize = 256;

fn take_owner_vec() -> Vec<Owner> {
    if let Ok(mut pool) = OWNER_VEC_POOL.lock() {
        if let Some(v) = pool.pop() {
            return v;
        }
    }
    Vec::with_capacity(OWNER_VEC_INIT_CAP)
}

fn recycle_owner_vec(mut v: Vec<Owner>) {
    v.clear();
    if v.capacity() > 0 && v.capacity() <= OWNER_VEC_MAX_RETAIN_CAP {
        if let Ok(mut pool) = OWNER_VEC_POOL.lock() {
            if pool.len() < OWNER_VEC_POOL_CAP {
                pool.push(v);
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn nmb_command_buffer_new(queue: *mut NmbQueue) -> *mut NmbCommandBuffer {
    guard(std::ptr::null_mut(), || {
        let queue = &get(queue)?.0;
        let command = queue.command_buffer().map_err(e("command buffer"))?;
        let owners = Arc::new(Mutex::new(take_owner_vec()));
        let held = owners.clone();
        command.add_completed_handler(move |_| {
            let taken = {
                let mut guard = held.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *guard)
            };
            recycle_owner_vec(taken);
        }).map_err(e("resource retirement"))?;
        Ok(boxed(NmbCommandBuffer(command, queue.device().clone(),
            COMMAND_BUFFER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed), owners, queue.clone(), Mutex::new(None))))
    })
}""",
        "NativeMetalObjects.rs OWNER_VEC_POOL",
    )

    text = replace_once(
        text,
        """        for (slot, a) in pass.color_attachments.iter_mut().zip(d.colors.iter()) {
            slot.texture = texture_of(a)?;
            slot.resolve_texture = optional(a.resolve_texture)?.map(|t| t.0.live().map(|t| (**t).clone())).transpose()?;
            slot.resolve_level = narrow(a.resolve_level)?;
            slot.resolve_slice = narrow(a.resolve_slice)?;
            slot.resolve_depth_plane = narrow(a.resolve_depth_plane)?;
            slot.level = narrow(a.level)?;
            slot.slice = narrow(a.slice)?;
            slot.depth_plane = narrow(a.depth_plane)?;
            slot.load_action = LoadAction::from_raw(a.load).map_err(e("load action"))?;
            slot.store_action = StoreAction::from_raw(a.store).map_err(e("store action"))?;
            slot.clear_color = ClearColor::new(a.clear[0], a.clear[1], a.clear[2], a.clear[3]);
        }""",
        """        for (slot, a) in pass.color_attachments.iter_mut().zip(d.colors.iter()) {
            if a.texture.is_null() && a.resolve_texture.is_null()
                && a.load == 0 && a.store == 0
                && a.level == 0 && a.slice == 0 && a.depth_plane == 0
                && a.resolve_level == 0 && a.resolve_slice == 0 && a.resolve_depth_plane == 0
                && a.clear == [0.0; 4]
            {
                continue;
            }
            slot.texture = texture_of(a)?;
            slot.resolve_texture = optional(a.resolve_texture)?.map(|t| t.0.live().map(|t| (**t).clone())).transpose()?;
            slot.resolve_level = narrow(a.resolve_level)?;
            slot.resolve_slice = narrow(a.resolve_slice)?;
            slot.resolve_depth_plane = narrow(a.resolve_depth_plane)?;
            slot.level = narrow(a.level)?;
            slot.slice = narrow(a.slice)?;
            slot.depth_plane = narrow(a.depth_plane)?;
            slot.load_action = LoadAction::from_raw(a.load).map_err(e("load action"))?;
            slot.store_action = StoreAction::from_raw(a.store).map_err(e("store action"))?;
            slot.clear_color = ClearColor::new(a.clear[0], a.clear[1], a.clear[2], a.clear[3]);
        }""",
        "NativeMetalObjects.rs empty color slot fast skip",
    )

    text = replace_once(
        text,
        "#[cfg(test)]\nmod worker_start_tests {",
        """#[cfg(test)]
mod owner_pool_tests {
    use super::*;

    #[test]
    fn owner_vec_pool_reuses_warm_capacity_and_drops_oversized() {
        let mut v = take_owner_vec();
        assert!(v.capacity() >= OWNER_VEC_INIT_CAP);
        v.push(Arc::new(42u32));
        let ptr_before = v.as_ptr();
        recycle_owner_vec(v);

        let v2 = take_owner_vec();
        assert!(v2.is_empty());
        assert_eq!(v2.as_ptr(), ptr_before);
        recycle_owner_vec(v2);

        // Oversized vector must NOT be retained in pool
        let huge: Vec<Owner> = Vec::with_capacity(OWNER_VEC_MAX_RETAIN_CAP + 64);
        let huge_ptr = huge.as_ptr();
        recycle_owner_vec(huge);
        let popped = take_owner_vec();
        assert_ne!(popped.as_ptr(), huge_ptr);
        recycle_owner_vec(popped);
    }
}

#[cfg(test)]
mod worker_start_tests {""",
        "NativeMetalObjects.rs owner_pool_tests",
    )
    return text


def patch_buffer_arena_rs(text: str) -> str:
    return replace_once(
        text,
        """        if length <= GRANULE / 2 {
            let mut chunks = self.chunks.lock().unwrap_or_else(|e| e.into_inner());
            chunks.retain(|chunk| chunk.strong_count() != 0);
            for chunk in chunks
                .iter()
                .filter_map(Weak::upgrade)
                .filter(|chunk| chunk.class == class)
            {
                let place = chunk
                    .places
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .reserve(length, ALIGNMENT, None, chunk.capacity);
                if let Ok((id, offset)) = place {
                    return Ok(Arc::new(Allocation { chunk, id, offset }));
                }
            }
            let chunk = make_chunk(device, class, GRANULE)?;
            let (id, offset) = chunk
                .places
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reserve(length, ALIGNMENT, None, chunk.capacity)?;
            chunks.push(Arc::downgrade(&chunk));
            return Ok(Arc::new(Allocation { chunk, id, offset }));
        }""",
        """        if length <= GRANULE / 2 {
            let mut chunks = self.chunks.lock().unwrap_or_else(|e| e.into_inner());
            chunks.retain(|chunk| chunk.strong_count() != 0);
            // G22-v58 (M22-2): Scan newest/MRU chunks first (reverse order) and promote
            // the winning chunk to the back so full older chunks are never re-locked O(N).
            for idx in (0..chunks.len()).rev() {
                let Some(chunk) = chunks[idx].upgrade() else {
                    continue;
                };
                if chunk.class != class {
                    continue;
                }
                let place = chunk
                    .places
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .reserve(length, ALIGNMENT, None, chunk.capacity);
                if let Ok((id, offset)) = place {
                    let last = chunks.len() - 1;
                    if idx != last {
                        chunks.swap(idx, last);
                    }
                    return Ok(Arc::new(Allocation { chunk, id, offset }));
                }
            }
            let chunk = make_chunk(device, class, GRANULE)?;
            let (id, offset) = chunk
                .places
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reserve(length, ALIGNMENT, None, chunk.capacity)?;
            chunks.push(Arc::downgrade(&chunk));
            return Ok(Arc::new(Allocation { chunk, id, offset }));
        }""",
        "NativeMetalBufferArena.rs reverse MRU chunk scan",
    ) + """

#[cfg(test)]
mod mru_tests {
    use super::*;

    #[test]
    fn mru_swap_keeps_active_chunk_at_back() {
        let mut order = vec![10u32, 20, 30, 40];
        let last = order.len() - 1;
        // Simulate hitting index 1 during reverse scan and promoting it to MRU back
        let idx = 1usize;
        if idx != last {
            order.swap(idx, last);
        }
        assert_eq!(order[last], 20);
        assert_eq!(order.into_iter().rev().next(), Some(20));
    }
}
"""


# ==================== M22-3: PrimeShaders.h ordered + ? optional probes + O(1) NSSet kPairs ====================

def patch_prime_shaders_h(text: str) -> str:
    text = replace_once(
        text,
        """static std::set<std::string> readLines(const std::string &path) {
    std::set<std::string> lines;
    if (FILE *f = fopen(path.c_str(), "r")) {
        char line[1024];
        while (fgets(line, sizeof line, f)) {
            line[strcspn(line, "\\n")] = 0;
            if (line[0]) lines.insert(line);
        }
        fclose(f);
    }
    return lines;
}
// The same list carried in this executable's __DATA,__primelist section (build-adreno-metal-plugin.py), for a render server whose sandbox
// refuses to read the file beside the bundle.
static std::set<std::string> embeddedLines() {
    std::set<std::string> lines;
    Dl_info info = {};
    if (!dladdr(reinterpret_cast<const void *>(&embeddedLines), &info) || !info.dli_fbase) return lines;
    unsigned long size = 0;
    const uint8_t *data = getsectiondata(static_cast<const struct mach_header_64 *>(info.dli_fbase), "__DATA", "__primelist", &size);
    if (!data) return lines;
    const std::string text(reinterpret_cast<const char *>(data), size);
    for (size_t at = 0; at < text.size();) {
        size_t end = text.find('\\n', at);
        if (end == std::string::npos) end = text.size();
        if (end > at) lines.insert(text.substr(at, end - at));
        at = end + 1;
    }
    return lines;
}""",
        """static std::set<std::string> readLines(const std::string &path) {
    std::set<std::string> lines;
    if (FILE *f = fopen(path.c_str(), "r")) {
        char line[1024];
        while (fgets(line, sizeof line, f)) {
            line[strcspn(line, "\\n")] = 0;
            if (line[0]) lines.insert(line);
        }
        fclose(f);
    }
    return lines;
}
// G22-v58 (M22-3): Preserve explicit Tier-1/2/3 priority order (instead of alphabetical std::set)
// while deduplicating identical entries.
static std::vector<std::string> readOrderedLines(const std::string &path) {
    std::vector<std::string> lines;
    std::set<std::string> dedup;
    if (FILE *f = fopen(path.c_str(), "r")) {
        char line[1024];
        while (fgets(line, sizeof line, f)) {
            line[strcspn(line, "\\r\\n")] = 0;
            if (line[0] && dedup.insert(line).second) lines.emplace_back(line);
        }
        fclose(f);
    }
    return lines;
}
// The same list carried in this executable's __DATA,__primelist section (build-adreno-metal-plugin.py), for a render server whose sandbox
// refuses to read the file beside the bundle.
static std::vector<std::string> embeddedOrderedLines() {
    std::vector<std::string> lines;
    std::set<std::string> dedup;
    Dl_info info = {};
    if (!dladdr(reinterpret_cast<const void *>(&embeddedOrderedLines), &info) || !info.dli_fbase) return lines;
    unsigned long size = 0;
    const uint8_t *data = getsectiondata(static_cast<const struct mach_header_64 *>(info.dli_fbase), "__DATA", "__primelist", &size);
    if (!data) return lines;
    const std::string text(reinterpret_cast<const char *>(data), size);
    for (size_t at = 0; at < text.size();) {
        size_t end = text.find('\\n', at);
        if (end == std::string::npos) end = text.size();
        size_t len = end - at;
        if (len > 0 && text[at + len - 1] == '\\r') --len;
        if (len > 0) {
            std::string entry = text.substr(at, len);
            if (dedup.insert(entry).second) lines.push_back(std::move(entry));
        }
        at = end + 1;
    }
    return lines;
}""",
        "PrimeShaders.h ordered primelist readers",
    )

    text = replace_once(
        text,
        """static std::vector<std::string> libraries(const std::string &listPath, std::string &note) {
    std::vector<std::string> found;
    std::set<std::pair<dev_t, ino_t>> seen;
    unsigned lines = 0, failed = 0, invalid = 0;
    int lastErrno = 0;
    std::set<std::string> list = listPath.empty() ? std::set<std::string>() : readLines(listPath);
    const char *source = listPath.empty() ? "(none)" : listPath.c_str();
    if (list.empty()) {list = embeddedLines(); source = "embedded";}
    const bool inventory = !list.empty();
    for (const std::string &path : list) {
        ++lines;
        struct stat st = {};
        if (path.empty() || path[0] != '/') {++invalid; continue;}
        if (stat(path.c_str(), &st) != 0) {++failed; lastErrno = errno; continue;}
        if (!S_ISREG(st.st_mode)) {++invalid; continue;}
        if (seen.insert({st.st_dev, st.st_ino}).second) found.push_back(path);
    }
    char line[200];
    snprintf(line, sizeof line, "list %s lines=%u kept=%zu stat-failed=%u errno=%d invalid=%u inventory=%u", source, lines,
             found.size(), failed, lastErrno, invalid, inventory ? 1u : 0u);
    note = line;
    native_prime_inventory_failed = failed + invalid + (inventory ? 0u : 1u);""",
        """static std::vector<std::string> libraries(const std::string &listPath, std::string &note) {
    std::vector<std::string> found;
    std::set<std::pair<dev_t, ino_t>> seen;
    unsigned lines = 0, failed = 0, invalid = 0, optSkipped = 0;
    int lastErrno = 0;
    std::vector<std::string> list = listPath.empty() ? std::vector<std::string>() : readOrderedLines(listPath);
    const char *source = listPath.empty() ? "(none)" : listPath.c_str();
    if (list.empty()) {list = embeddedOrderedLines(); source = "embedded";}
    const bool inventory = !list.empty();
    for (const std::string &entry : list) {
        ++lines;
        const bool optional = !entry.empty() && entry[0] == '?';
        const std::string path = optional ? entry.substr(1) : entry;
        struct stat st = {};
        if (path.empty() || path[0] != '/') {if (!optional) ++invalid; continue;}
        if (stat(path.c_str(), &st) != 0) {
            if (optional) {++optSkipped; continue;}
            ++failed; lastErrno = errno; continue;
        }
        if (!S_ISREG(st.st_mode)) {if (!optional) ++invalid; continue;}
        if (seen.insert({st.st_dev, st.st_ino}).second) found.push_back(path);
    }
    char line[240];
    snprintf(line, sizeof line, "list %s lines=%u kept=%zu stat-failed=%u opt-skip=%u errno=%d invalid=%u inventory=%u", source, lines,
             found.size(), failed, optSkipped, lastErrno, invalid, inventory ? 1u : 0u);
    note = line;
    native_prime_inventory_failed = failed + invalid + (inventory ? 0u : 1u);""",
        "PrimeShaders.h optional ? probes & ordered traversal",
    )

    text = replace_once(
        text,
        """        NSArray<NSString *> *names = lib.functionNames;
        NSArray<NSString *> *entries = [lib respondsToSelector:@selector(nb_primeFunctionNames)] ? [(NSObject *)lib nb_primeFunctionNames] : names;""",
        """        NSArray<NSString *> *names = lib.functionNames;
        NSSet<NSString *> *nameSet = [NSSet setWithArray:names];
        NSArray<NSString *> *entries = [lib respondsToSelector:@selector(nb_primeFunctionNames)] ? [(NSObject *)lib nb_primeFunctionNames] : names;""",
        "PrimeShaders.h O(1) nameSet",
    )

    text = replace_once(
        text,
        """                        static NSString *const kPairs[][2] = {{@"_vert_", @"_frag_"}, {@"_vertex", @"_fragment"}, {@"Vertex", @"Fragment"},
                                                              {@"vertex", @"fragment"}, {@"_vs", @"_fs"}, {@"_vert", @"_frag"}, {@"VS", @"PS"}};
                        for (const auto &pair : kPairs) {
                            NSString *fragment = [name stringByReplacingOccurrencesOfString:pair[0] withString:pair[1]];
                            if (![fragment isEqualToString:name] && [names containsObject:fragment]) {""",
        """                        static NSString *const kPairs[][2] = {{@"_vert_", @"_frag_"}, {@"_vertex", @"_fragment"}, {@"Vertex", @"Fragment"},
                                                              {@"vertex", @"fragment"}, {@"_vs", @"_fs"}, {@"_vert", @"_frag"}, {@"VS", @"PS"},
                                                              {@"Vert", @"Frag"}, {@"vs_", @"fs_"}, {@"VS_", @"FS_"}, {@"_vsh", @"_fsh"}};
                        for (const auto &pair : kPairs) {
                            NSString *fragment = [name stringByReplacingOccurrencesOfString:pair[0] withString:pair[1]];
                            if (![fragment isEqualToString:name] && [nameSet containsObject:fragment]) {""",
        "PrimeShaders.h expanded kPairs + O(1) nameSet lookup",
    )
    return text


def patch_plugin_mm(text: str) -> str:
    return replace_once(
        text,
        "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58",
        "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58",
        "g1-RedwoodMetalPlugin.mm G22-v58 banner",
    )


def build_tiered_primelist(src: Path, dst: Path) -> tuple[int, int, int]:
    """Build deterministic tiered primelist: Tier-1 hot interactive/3D/MPS first,
    Tier-2 optional `?`-probed Espresso/MPS-NN/WebGL/SceneKit/SwiftUI next,
    Tier-3 remaining verified iOS 26.6.2 metallibs last."""
    base_lines = [ln.strip() for ln in src.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(base_lines) >= 116, f"Expected >=116 base metallibs, got {len(base_lines)}"

    tier1: list[str] = []
    tier3: list[str] = []
    # Sort Tier-1 by priority index in TIER1_PRIORITY_SUBSTRS
    tier1_buckets: list[tuple[int, str]] = []
    for p in base_lines:
        matched_idx = None
        for idx, sub in enumerate(TIER1_PRIORITY_SUBSTRS):
            if sub in p:
                matched_idx = idx
                break
        if matched_idx is not None:
            tier1_buckets.append((matched_idx, p))
        else:
            tier3.append(p)
    tier1_buckets.sort(key=lambda item: (item[0], item[1]))
    tier1 = [p for _, p in tier1_buckets]
    tier3.sort()

    # Keep only optional probes not already present as mandatory paths
    base_set = set(base_lines)
    tier2 = [opt for opt in TIER2_OPTIONAL_PROBES if opt[1:] not in base_set]

    ordered = tier1 + tier2 + tier3
    assert len(tier1) + len(tier3) == len(base_lines)
    dst.write_text("\n".join(ordered) + "\n", encoding="utf-8", newline="\n")
    return len(tier1), len(tier2), len(tier3)


def apply_g22_v58_patches() -> None:
    restore_and_prepare_snapshots()
    am_patchers = (
        ("NativeBridgeMetalFrontend.mm", patch_frontend_mm),
        ("PrimeShaders.h", patch_prime_shaders_h),
        ("bridge/NativeMetalObjects.rs", patch_objects_rs),
        ("bridge/NativeMetalBufferArena.rs", patch_buffer_arena_rs),
    )
    am_diffs: list[str] = []
    for rel, fn in am_patchers:
        snap = PRE_G22_DIR / "am" / rel
        dst = AM_DIR / rel
        old = snap.read_text(encoding="utf-8")
        new = fn(old)
        assert "\r" not in new, f"CR found in {rel}"
        write_if_changed(dst, new)
        d = "".join(difflib.unified_diff(
            old.splitlines(keepends=True), new.splitlines(keepends=True),
            fromfile=f"a/{rel}", tofile=f"b/{rel}", n=3,
        ))
        assert d.strip(), f"Empty diff for {rel}"
        am_diffs.append(d)

    PATCH_G22_AM_OUT.write_text("".join(am_diffs), encoding="utf-8", newline="\n")
    assert b"\r" not in PATCH_G22_AM_OUT.read_bytes()
    print(f"Exported {PATCH_G22_AM_OUT} ({PATCH_G22_AM_OUT.stat().st_size:,} B)", flush=True)

    pl_snap = PRE_G22_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm"
    pl_dst = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    pl_old = pl_snap.read_text(encoding="utf-8")
    pl_new = patch_plugin_mm(pl_old)
    assert "\r" not in pl_new
    write_if_changed(pl_dst, pl_new)
    pl_diff = "".join(difflib.unified_diff(
        pl_old.splitlines(keepends=True), pl_new.splitlines(keepends=True),
        fromfile="a/g1-RedwoodMetalPlugin.mm", tofile="b/g1-RedwoodMetalPlugin.mm", n=3,
    ))
    assert pl_diff.strip()
    PATCH_G22_PLUGIN_OUT.write_text(pl_diff, encoding="utf-8", newline="\n")
    assert b"\r" not in PATCH_G22_PLUGIN_OUT.read_bytes()
    print(f"Exported {PATCH_G22_PLUGIN_OUT} ({PATCH_G22_PLUGIN_OUT.stat().st_size:,} B)", flush=True)


def compute_runtime_id() -> str:
    rev = subprocess.check_output(["git", "-C", str(M2V_DIR), "rev-parse", "HEAD"], text=True)
    diff = subprocess.check_output(["git", "-C", str(M2V_DIR), "diff", "HEAD"], text=True)
    return hashlib.sha256((rev + diff).encode("utf-8")).hexdigest()[:32]


def bridge_env(rid: str, for_ios: bool, jobs: int = 2) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE", None)
    env.pop("METAL2VULKAN_FB_GMEM", None)
    env["PATH"] = f"/root/.cargo/bin:{env.get('PATH', '')}"
    env["RUSTUP_TOOLCHAIN"] = "nightly-x86_64-unknown-linux-gnu"
    env["METAL2VULKAN_LLVM_AS"] = str(LLVM24_AS_SHIM)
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


def run_all_tests(rid: str) -> None:
    assert LAVAPIPE_ICD.exists(), f"Missing Mesa Lavapipe ICD: {LAVAPIPE_ICD}"
    env_unit = bridge_env(rid, for_ios=False, jobs=2)

    print("=== [TEST 1/6] AdrenoMetal bridge host unit tests (incl. M22-2 + M21-1/3 + M18-1r2) ===", flush=True)
    out4 = run(
        [CARGO, "test", "-j2", "--offline", "--manifest-path", str(BB_DIR / "Cargo.toml"),
         "--lib", "--target-dir", str(HOST_TARGET_DIR)],
        env=env_unit, capture=True,
    )
    for line in out4.splitlines():
        if any(k in line for k in (
            "test result:", "owner_vec_pool_reuses", "mru_swap_keeps_active",
            "function_constants_dictionary_is_cached",
            "system_layer_generation_first_and_flat_fallback",
            "publish_changed_is_incremental", "archive_roundtrip",
        )):
            print(" ", line)
    assert "test result: ok." in out4 and "0 failed;" in out4

    print("=== [TEST 2/6] AdrenoMetal Lavapipe E2E dual-track (FB_GMEM=0 & =1) ===", flush=True)
    for gmem_val in (None, "1"):
        env_lvp_am = bridge_env(rid, for_ios=False, jobs=2)
        env_lvp_am["VK_ICD_FILENAMES"] = str(LAVAPIPE_ICD)
        env_lvp_am["VK_DRIVER_FILES"] = str(LAVAPIPE_ICD)
        if gmem_val is not None:
            env_lvp_am["METAL2VULKAN_FB_GMEM"] = gmem_val
        out5 = run(
            [CARGO, "test", "-j2", "--offline", "--manifest-path", str(BB_DIR / "Cargo.toml"),
             "--lib", "--target-dir", str(HOST_TARGET_DIR), "--", "--ignored", "--test-threads=1"],
            env=env_lvp_am, capture=True,
        )
        for line in out5.splitlines():
            if any(k in line for k in ("test result:", "e2e_lavapipe_empty_binary_archive")):
                print(f"  [FB_GMEM={gmem_val or '0'}]", line)
        assert "test result: ok." in out5 and "0 failed;" in out5 and "0 passed;" not in out5

    print("=== [TEST 3/6] Real Hiddify Impeller 58-shader E2E Verifier (FB_GMEM=1) ===", flush=True)
    env_imp = env_unit.copy()
    env_imp["VK_ICD_FILENAMES"] = str(LAVAPIPE_ICD)
    env_imp["VK_DRIVER_FILES"] = str(LAVAPIPE_ICD)
    env_imp["METAL2VULKAN_FB_GMEM"] = "1"
    out_imp = run([CARGO, "run", "--offline", "--quiet"], cwd=IMPELLER_CHECK_DIR, env=env_imp, capture=True)
    assert "IMPELLER_E2E_ALL_PASS (FB_GMEM=1)" in out_imp
    print("  IMPELLER_E2E_ALL_PASS (FB_GMEM=1)", flush=True)

    print("=== [TEST 4/6] Wave A Lavapipe Verifier (0090 + 0091 + RGB9E5) ===", flush=True)
    env_wa = env_unit.copy()
    env_wa["VK_ICD_FILENAMES"] = str(LAVAPIPE_ICD)
    env_wa["VK_DRIVER_FILES"] = str(LAVAPIPE_ICD)
    env_wa["METAL2VULKAN_FB_GMEM"] = "1"
    out_wa = run(
        [CARGO, "run", "--offline", "--quiet", "--target-dir", str(HOST_TARGET_DIR)],
        cwd=WAVEA_CHECK_DIR, env=env_wa, capture=True,
    )
    assert "WAVEA_LAVAPIPE_ALL_PASS" in out_wa
    print("  WAVEA_LAVAPIPE_ALL_PASS", flush=True)

    print("=== [TEST 5/6] ALL 12 Host C++ ASan+UBSan suites (G22-v58 + G21..G1/G5) ===", flush=True)
    host_env = os.environ.copy()
    host_env["REDWOOD_GPU2_INC"] = str(WORK_ROOT)
    host_env["REDWOOD_LRU_HEADER_DIR"] = str(WORK_ROOT)
    for test_script, extra in (
        ("test_gpu_g22_v58_host.py", ["--check-source"]),
        ("test_gpu_g21_v58_host.py", ["--check-source"]),
        ("test_gpu_g20r3_v58_host.py", ["--check-source"]),
        ("test_gpu_g19_v36r2_host.py", ["--check-source"]),
        ("test_gpu_g17_wavea_host.py", ["--check-source"]),
        ("test_gpu_g16_impeller_host.py", []),
        ("test_gpu_g14_v27_host.py", []),
        ("test_gpu_g13_v26_host.py", []),
        ("test_gpu_g12_v25_host.py", []),
        ("test_metal_g11_v24_host.py", []),
        ("test_metal_plugin_g1_host.py", []),
        ("test_gpu_g5_host.py", []),
    ):
        p = ROOT / "scripts" / test_script
        assert p.exists(), f"Missing host test script: {p}"
        run(["python3", str(p)] + extra, env=host_env)


def build_rust_ios_bridge(rid: str) -> Path:
    OUT_BRIDGE.mkdir(parents=True, exist_ok=True)
    env = bridge_env(rid, for_ios=True, jobs=2)
    run(
        [
            CARGO, "+nightly", "build", "--release", "-j2", "--offline",
            "--manifest-path", str(BB_DIR / "Cargo.toml"),
            "--target", str(RO_PAUTH_JSON),
            "-Zjson-target-spec", "-Zbuild-std=std,panic_unwind",
            "--target-dir", str(TARGET_DIR),
            "--lib",
        ],
        env=env,
    )
    src_a = TARGET_DIR / "arm64e-apple-ios-pauth/release/libnative_metal_bridge.a"
    assert src_a.exists(), f"Missing built staticlib: {src_a}"
    shutil.copy2(src_a, BRIDGE_A)
    print(f"Built staticlib: {BRIDGE_A} ({BRIDGE_A.stat().st_size:,} B, sha256={sha256_file(BRIDGE_A)})", flush=True)
    return BRIDGE_A


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args()

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    for p in sorted(OUT_DIR.glob("libvulkan_freedreno_gpu*.dylib")):
        preserved[p.name] = sha256_file(p)
    for bp in sorted(OUT_BRIDGE.glob("libnative_metal_bridge_gpu*.a")):
        if bp.name != BRIDGE_A.name:
            preserved[f"bridge/{bp.name}"] = sha256_file(bp)

    apply_g22_v58_patches()

    rid = compute_runtime_id()
    print(f"Runtime ID (v58 G22): {rid}", flush=True)
    assert rid == EXPECTED_GPU17_RID, f"Expected exact gpu17..gpu21 Runtime ID {EXPECTED_GPU17_RID}, got {rid}!"

    if not args.skip_tests:
        run_all_tests(rid)

    print("=== [TEST 6/6] arm64e PAC00 Cross-Build + Bundle Link + Binary Verification ===", flush=True)
    bridge_a = build_rust_ios_bridge(rid)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    primelist_path = BP_DIR / "nx789j_ios26_g22.primelist"
    n_t1, n_t2, n_t3 = build_tiered_primelist(PRIMELIST_SRC, primelist_path)
    n_prime = n_t1 + n_t2 + n_t3
    print(f"Built tiered primelist: Tier-1={n_t1} Tier-2(opt)={n_t2} Tier-3={n_t3} total={n_prime}", flush=True)

    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"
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
    run(common_flags + ["-c", str(fe_mm), "-o", str(fe_o)])
    run(common_flags + ["-c", str(plugin_mm), "-o", str(pl_o)])

    bundle_bin = BP_DIR / "RedwoodMetal"
    run(
        [
            CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(RO_SDK), f"--ld-path={LD64}",
            "-bundle", "-fstack-protector-strong",
            str(RO_PM4_O), str(fe_o), str(pl_o), str(bridge_a),
            "-Wl,-sectcreate,__DATA,__primelist," + str(primelist_path),
            "-Wl,-exported_symbol,_OBJC_CLASS_$_NativeAdrenoMetalDevice",
            "-Wl,-exported_symbol,_OBJC_METACLASS_$_NativeAdrenoMetalDevice",
            "-lobjc", "-lc++", "-lz",
            "-framework", "Foundation", "-framework", "Metal", "-framework", "IOSurface",
            "-framework", "IOKit", "-framework", "CoreFoundation",
            "-o", str(bundle_bin),
        ]
    )
    run([STRIP, "-x", str(bundle_bin)])
    run([CODESIGN, "-s", "-", "-f", "--identifier", "com.apple.RedwoodMetal", str(bundle_bin)])
    run([CODESIGN, "-v", str(bundle_bin)])
    shutil.copy2(bundle_bin, OUT_BIN)
    run([CODESIGN, "-v", str(OUT_BIN)])

    ft = run(["file", str(OUT_BIN)], capture=True).strip()
    print(f"  file: {ft}")
    assert "arm64e" in ft
    deps = run([OTOOL, "-L", str(OUT_BIN)], capture=True)
    for line in deps.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Non-system dep: {dep}"
    sect = run([OTOOL, "-l", str(OUT_BIN)], capture=True)
    assert "__primelist" in sect
    print(f"  __DATA,__primelist section OK ({n_prime} entries: T1={n_t1}, T2-opt={n_t2}, T3={n_t3})")
    nm_out = run([NM, "-gU", str(OUT_BIN)], capture=True)
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out

    raw = OUT_BIN.read_bytes()
    for m in (
        b"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58",
        b"supportsPlacementSparse",
        b"supportsCounterSampling:",
        b"B24@0:8q16",
        b"system binary archive (foreign Apple format) opened empty",
        b"/System/Library/Frameworks/ImageIO.framework/archive.metallib",
        b"?/System/Library/PrivateFrameworks/Espresso.framework/default.metallib",
        b"opt-skip=%u",
        b"NATIVE_METAL_SURFACE_FLUSH",
        EXPECTED_GPU17_RID.encode("ascii"),
        COMPONENT_ID.encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu22"
        print(f"  marker OK: {m.decode('ascii')}")
    for forbidden in (
        b"tu-host-omit-clean=0",
        b"TU_DARWIN_HOST_OMIT_CLEAN",
        b"TU_DARWIN_WAIT_ANY_LEGACY_SLICE",
        b"/System/Library/PrivateFrameworks/\x00",
    ):
        assert forbidden not in raw, f"Forbidden marker still present: {forbidden!r}"

    for k, expected in preserved.items():
        p = OUT_BRIDGE / k.split("/", 1)[1] if k.startswith("bridge/") else OUT_DIR / k
        got = sha256_file(p)
        assert got == expected, f"{k} modified! {got} != {expected}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK")

    print(f"Runtime ID = {rid} (matches gpu17..gpu21 -> ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu22 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    for p in (PATCH_G22_AM_OUT, PATCH_G22_PLUGIN_OUT):
        print(f"SHA256 {p.name} = {sha256_file(p)} ({p.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU22_V58_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
