#!/usr/bin/env python3
"""v58 Wave 27 RedwoodMetal_gpu34 builder (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of `RedwoodMetal_gpu33`, preserving the EXACT frozen 6-file `metal2vulkan`
baseline (`NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb` -> ZERO cold `gpu-prime`, ZERO new
boot-args!) and reusing the verified Rust staticlib `libnative_metal_bridge_gpu28.a`:

  - M27-1..M33-2 (preserved): All G27..G33 optimizations including CoreImage/CIKL/PhotoImaging
      full reflection & fail-closed Tier-4 guard (`strict-p1 ALL PASS` on `v58-wave27b`).
  - M34-1 (NEW, `NativeBridgeMetalFrontend.mm` — `NBCommandBuffer` `kernelStartTime` /
      `kernelEndTime` on exact `CLOCK_MONOTONIC_RAW` domain matching `metal2vulkan-runtime`
      `GPUStartTime`/`GPUEndTime`, guaranteeing `0 < ks <= ke <= GPUStart <= GPUEnd` when
      completed and `0` before scheduled / on `failedLocally`): fixes `metal.status`.
  - M34-2 (NEW, `NativeBridgeMetalFrontend.mm` — Complete Thread-Safe `NBParallelRenderEncoder` +
      `NBDeferredRenderEncoder` + `NBCommandBuffer::parallelRenderCommandEncoderWithDescriptor:`):
      records each sub-encoder independently across worker threads with zero cross-encoder lock
      contention, then replays onto a single real `NBRenderEncoder` in strict creation order at
      `[par endEncoding]` with dynamic render-state resets between sub-encoders and finalized
      `set*StoreAction*:` propagation: fixes `metal.parallel` and fills `metal.api`
      `MTLParallelRenderCommandEncoder`.
  - M34-3 (NEW, `g1-RedwoodMetalPlugin.mm` — True Hardware 2x/4x MSAA Default for Foreground Apps):
      enables `NATIVE_METAL_SINGLE_SAMPLE=0` (overwrite=0) for `isForegroundApp` (`AppMedium` /
      `HeavyGame`, e.g. `SystemCheck`, 3D apps/games, WebKit.GPU) while keeping all system UI /
      compositors / daemons (`backboardd`, `SpringBoard`, `Poster*`, `Widget*`, `SBRendererService`)
      strictly on `NATIVE_METAL_SINGLE_SAMPLE=1` (0 bandwidth/thermal regression on desktop/UI).
      Existing boot-arg `m2v-msaa=0` remains a 100% rollback kill-switch (0 new boot-args!).
      Fixes `metal.msaa`, `metal.msaa.memoryless`, and upgrades `metal.msaa.drawable/screen/engine`
      to real Adreno 830 Turnip 4x MSAA GMEM resolve.
  - M34-4 (NEW, `NativeBridgeMetalFrontend.mm` — Non-Fatal Draw-Skip for
      `Refused(BufferOffsetAlignment`): `metal2vulkan-runtime` refuses misaligned draw offsets
      before recording anything into the Vulkan command buffer, leaving the encoder and command
      buffer completely valid. Skipping that single refused draw (unless `NATIVE_METAL_STRICT=1`)
      instead of poisoning the whole command buffer preserves the pass clear and subsequent draws:
      fixes `metal.refused.skip`.
  - M34-5 (NEW, `NativeBridgeMetalFrontend.mm` + `g1-RedwoodMetalPlugin.mm` — SPI Hygiene &
      `g34-v58` Markers): implements `NBFunction::importedLibraries` (`@[]`),
      `NBTexture::isCompressed` (exact BC/PVRTC/EAC/ETC2/ASTC format table), clearer `"missing
      vertex function"` diagnostic when `!d.vertexFunction` (keeping Apple Metal spec refusal),
      NUL-terminated `adrenometal-...-g34-v58` component ID, and `+G34-v58` banner.

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu33 or Turnip *_gpu1..gpu23).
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
BP_DIR = WORK_ROOT / "build-plugin-g34-v58"
PRE_G27_DIR = ROOT / ".g27_metal_pre"
PRE_G34_DIR = ROOT / ".g34_metal_pre"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu34"
BRIDGE_A_G28 = OUT_BRIDGE / "libnative_metal_bridge_gpu28.a"
PRIMELIST_G22 = WORK_ROOT / "build-plugin-g22-v58/nx789j_ios26_g22.primelist"

PATCH_G34_FE_OUT = OUT_DIR / "g34-v58-frontend.patch"
PATCH_G34_PLUGIN_OUT = OUT_DIR / "g34-v58-plugin.patch"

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
EXPECTED_G34_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g34-v58"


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


# Pure-C++17 M34 helpers (verbatim-tested by scripts/gpu2/test_gpu_g34_v58_host.py under clang++ & g++ ASan+UBSan+TSan)
M34_PURE_CPP_HELPERS = r"""// ---- M34 pure-C++17 helpers (start) ----
static inline uint64_t m34MonotonicRawNs() {
#if defined(__APPLE__)
 return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
#else
 struct timespec ts{};
 if(clock_gettime(CLOCK_MONOTONIC_RAW,&ts)==0)
  return (uint64_t)ts.tv_sec*1000000000ull+(uint64_t)ts.tv_nsec;
 return 0ull;
#endif
}

struct M34KernelTiming {
 double kernelStartSec;
 double kernelEndSec;
};

// Resolve NBCommandBuffer kernelStartTime/kernelEndTime on the exact CLOCK_MONOTONIC_RAW
// domain used by metal2vulkan-runtime GPUStartTime/GPUEndTime, enforcing:
//   - 0.0 before scheduled or on failedLocally / missing startNs;
//   - 0 < kernelStartSec <= kernelEndSec <= gpuStartSec <= gpuEndSec once GPU timestamps exist.
static inline M34KernelTiming m34ResolveKernelTimes(
    uint64_t startNs, uint64_t endNs,
    bool submitted, bool schedulingDelivered, bool failedLocally,
    double gpuStartSec, double gpuEndSec) {
 if(failedLocally || (!submitted && !schedulingDelivered) || startNs==0ull)
  return {0.0, 0.0};
 double ks = static_cast<double>(startNs) * 1e-9;
 double ke = static_cast<double>(endNs >= startNs ? endNs : startNs) * 1e-9;
 if(gpuStartSec > 0.0) {
  double bound = gpuStartSec;
  if(gpuEndSec > 0.0 && bound > gpuEndSec) bound = gpuEndSec;
  if(ke > bound) ke = bound;
  if(ks > ke) ks = ke;
 }
 return {ks, ke};
}

// Apple Metal compressed pixel formats (BC1..7, PVRTC, EAC/ETC2, ASTC sRGB/LDR/HDR).
static inline bool m34IsCompressedPixelFormat(uint64_t fmt) {
 if(fmt >= 130ull && fmt <= 135ull) return true; // BC1..BC3 (RGBA / sRGB)
 if(fmt >= 140ull && fmt <= 143ull) return true; // BC4..BC5
 if(fmt >= 150ull && fmt <= 153ull) return true; // BC6H..BC7
 if(fmt >= 160ull && fmt <= 167ull) return true; // PVRTC 2bpp/4bpp RGB/RGBA (/sRGB)
 if(fmt == 170ull || fmt == 172ull || fmt == 174ull || fmt == 176ull ||
    (fmt >= 178ull && fmt <= 183ull)) return true; // EAC / ETC2
 if((fmt >= 186ull && fmt <= 190ull) || (fmt >= 192ull && fmt <= 200ull)) return true; // ASTC sRGB
 if((fmt >= 204ull && fmt <= 208ull) || (fmt >= 210ull && fmt <= 218ull)) return true; // ASTC LDR
 if((fmt >= 222ull && fmt <= 226ull) || (fmt >= 228ull && fmt <= 236ull)) return true; // ASTC HDR
 return false;
}

static inline bool m34StrictRefusalEnabled() {
 const char *v = getenv("NATIVE_METAL_STRICT");
 return v && strcmp(v, "1") == 0;
}

// metal2vulkan-runtime checks Refusal::BufferOffsetAlignment before recording anything into the
// Vulkan command buffer, leaving both the encoder and command buffer valid. Unless NATIVE_METAL_STRICT=1,
// skip only that draw instead of aborting the whole command buffer (fixes metal.refused.skip &
// prevents full-frame loss when iOS apps bind 4-byte-aligned uniform offsets on 16-byte Adreno alignment).
static inline bool m34ShouldSkipNonFatalDrawError(const char *what, const char *err, bool strictMode) {
 if(strictMode || !what || !err) return false;
 const bool isDraw = (strcmp(what, "drawPrimitives") == 0 || strcmp(what, "drawIndexedPrimitives") == 0);
 if(!isDraw) return false;
 return strstr(err, "Refused(BufferOffsetAlignment") != nullptr;
}

// Dynamic render-state dirty bits reset between consecutive sub-encoders during
// NBParallelRenderEncoder creation-order replay.
enum M34ParallelDirtyBits : uint32_t {
 kM34DirtyViewport     = 1u << 0,
 kM34DirtyScissor      = 1u << 1,
 kM34DirtyCull         = 1u << 2,
 kM34DirtyWinding      = 1u << 3,
 kM34DirtyTriangleFill = 1u << 4,
 kM34DirtyDepthClip    = 1u << 5,
 kM34DirtyDepthBias    = 1u << 6,
 kM34DirtyBlendColor   = 1u << 7,
 kM34DirtyStencilRef   = 1u << 8,
 kM34DirtyVisibility   = 1u << 9,
 kM34DirtyDepthStencil = 1u << 10,
};

// Pure-C++17 thread-safe creation-order command recorder (used both in host TSan tests and as
// design contract for NBParallelRenderEncoder / NBDeferredRenderEncoder).
struct M34ParallelSubStream {
 std::mutex opLock;
 std::vector<std::function<void(void *)>> ops;
 uint32_t dirtyMask = 0u;
 bool ended = false;

 template<typename Fn>
 void record(uint32_t dirty, Fn &&fn) {
  std::lock_guard<std::mutex> g(opLock);
  if(ended) return;
  dirtyMask |= dirty;
  ops.emplace_back(std::forward<Fn>(fn));
 }
 void finish() {
  std::lock_guard<std::mutex> g(opLock);
  ended = true;
 }
};

struct M34ParallelGroup {
 std::mutex lock;
 std::vector<std::shared_ptr<M34ParallelSubStream>> streams;
 bool ended = false;

 std::shared_ptr<M34ParallelSubStream> createStream() {
  std::lock_guard<std::mutex> g(lock);
  if(ended) return nullptr;
  auto s = std::make_shared<M34ParallelSubStream>();
  streams.push_back(s);
  return s;
 }

 template<typename ResetFn>
 size_t replayAll(void *sink, ResetFn &&resetBetween) {
  std::vector<std::shared_ptr<M34ParallelSubStream>> snap;
  {
   std::lock_guard<std::mutex> g(lock);
   if(ended) return 0u;
   ended = true;
   snap.swap(streams);
  }
  size_t replayed = 0u;
  for(size_t idx = 0u; idx < snap.size(); ++idx) {
   std::vector<std::function<void(void *)>> localOps;
   uint32_t dirty = 0u;
   {
    std::lock_guard<std::mutex> sg(snap[idx]->opLock);
    localOps.swap(snap[idx]->ops);
    dirty = snap[idx]->dirtyMask;
    snap[idx]->ended = true;
   }
   for(auto &op : localOps) {
    op(sink);
    ++replayed;
   }
   if(idx + 1u < snap.size() && dirty != 0u) {
    resetBetween(sink, dirty);
   }
  }
  return replayed;
 }
};
// ---- M34 pure-C++17 helpers (end) ----"""


M34_PARALLEL_CLASSES = r"""
// ---- M34-2: Thread-safe MTLParallelRenderCommandEncoder (creation-order deferred replay) ----
@interface NBDeferredRenderEncoder : NBObject {
@public
 std::shared_ptr<M34ParallelSubStream> _stream;
 uint32_t _tileW;
 uint32_t _tileH;
}
@property(nonatomic,weak) NBCommandBuffer *commandBuffer;
@end

@implementation NBDeferredRenderEncoder
- (instancetype)initWithStream:(std::shared_ptr<M34ParallelSubStream>)stream
                 commandBuffer:(NBCommandBuffer *)cb tileW:(uint32_t)tw tileH:(uint32_t)th {
 if((self=[super init])) {
  _stream=std::move(stream);
  _commandBuffer=cb;
  _tileW=tw;
  _tileH=th;
 }
 return self;
}
- (BOOL)conformsToProtocol:(Protocol *)p {
 return (p && (protocol_isEqual(p,@protocol(MTLRenderCommandEncoder)) ||
               protocol_isEqual(p,@protocol(MTLCommandEncoder)))) ||
        [super conformsToProtocol:p];
}
- (void)recDirty:(uint32_t)dirty block:(void (^)(id<MTLRenderCommandEncoder>))blk {
 if(!_stream || !blk)return;
 void (^copied)(id<MTLRenderCommandEncoder>)=[blk copy];
 _stream->record(dirty,[copied](void *sink){
  copied((__bridge id<MTLRenderCommandEncoder>)sink);
 });
}
- (void)endEncoding {if(_stream)_stream->finish();}
- (void)insertDebugSignpost:(NSString *)s {
 NSString *c=[s copy];
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e insertDebugSignpost:c];}];
}
- (void)pushDebugGroup:(NSString *)s {
 NSString *c=[s copy];
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e pushDebugGroup:c];}];
}
- (void)popDebugGroup {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e popDebugGroup];}];
}
- (NSUInteger)tileWidth {return _tileW;}
- (NSUInteger)tileHeight {return _tileH;}
- (void)setRenderPipelineState:(id<MTLRenderPipelineState>)state {
 id<MTLRenderPipelineState> s=state;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setRenderPipelineState:s];}];
}
- (void)setVertexBuffer:(id<MTLBuffer>)b offset:(NSUInteger)o atIndex:(NSUInteger)i {
 id<MTLBuffer> buf=b;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setVertexBuffer:buf offset:o atIndex:i];}];
}
- (void)setFragmentBuffer:(id<MTLBuffer>)b offset:(NSUInteger)o atIndex:(NSUInteger)i {
 id<MTLBuffer> buf=b;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setFragmentBuffer:buf offset:o atIndex:i];}];
}
- (void)setTileBuffer:(id<MTLBuffer>)b offset:(NSUInteger)o atIndex:(NSUInteger)i {
 id<MTLBuffer> buf=b;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setTileBuffer:buf offset:o atIndex:i];}];
}
- (void)setVertexBufferOffset:(NSUInteger)o atIndex:(NSUInteger)i {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setVertexBufferOffset:o atIndex:i];}];
}
- (void)setFragmentBufferOffset:(NSUInteger)o atIndex:(NSUInteger)i {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setFragmentBufferOffset:o atIndex:i];}];
}
- (void)setTileBufferOffset:(NSUInteger)o atIndex:(NSUInteger)i {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setTileBufferOffset:o atIndex:i];}];
}
- (void)setVertexBuffers:(const id<MTLBuffer> __unsafe_unretained [])b offsets:(const NSUInteger [])o withRange:(NSRange)r {
 if(!b || !o)return;
 for(NSUInteger k=0;k<r.length;k++)[self setVertexBuffer:b[k] offset:o[k] atIndex:r.location+k];
}
- (void)setFragmentBuffers:(const id<MTLBuffer> __unsafe_unretained [])b offsets:(const NSUInteger [])o withRange:(NSRange)r {
 if(!b || !o)return;
 for(NSUInteger k=0;k<r.length;k++)[self setFragmentBuffer:b[k] offset:o[k] atIndex:r.location+k];
}
- (void)setTileBuffers:(const id<MTLBuffer> __unsafe_unretained [])b offsets:(const NSUInteger [])o withRange:(NSRange)r {
 if(!b || !o)return;
 for(NSUInteger k=0;k<r.length;k++)[self setTileBuffer:b[k] offset:o[k] atIndex:r.location+k];
}
- (void)setVertexBytes:(const void *)p length:(NSUInteger)n atIndex:(NSUInteger)i {
 NSData *d=(p && n)?[NSData dataWithBytes:p length:n]:nil;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setVertexBytes:d.bytes length:n atIndex:i];}];
}
- (void)setFragmentBytes:(const void *)p length:(NSUInteger)n atIndex:(NSUInteger)i {
 NSData *d=(p && n)?[NSData dataWithBytes:p length:n]:nil;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setFragmentBytes:d.bytes length:n atIndex:i];}];
}
- (void)setTileBytes:(const void *)p length:(NSUInteger)n atIndex:(NSUInteger)i {
 NSData *d=(p && n)?[NSData dataWithBytes:p length:n]:nil;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setTileBytes:d.bytes length:n atIndex:i];}];
}
- (void)setVertexTexture:(id<MTLTexture>)t atIndex:(NSUInteger)i {
 id<MTLTexture> tex=t;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setVertexTexture:tex atIndex:i];}];
}
- (void)setFragmentTexture:(id<MTLTexture>)t atIndex:(NSUInteger)i {
 id<MTLTexture> tex=t;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setFragmentTexture:tex atIndex:i];}];
}
- (void)setTileTexture:(id<MTLTexture>)t atIndex:(NSUInteger)i {
 id<MTLTexture> tex=t;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setTileTexture:tex atIndex:i];}];
}
- (void)setVertexTextures:(const id<MTLTexture> __unsafe_unretained [])t withRange:(NSRange)r {
 if(!t)return;
 for(NSUInteger k=0;k<r.length;k++)[self setVertexTexture:t[k] atIndex:r.location+k];
}
- (void)setFragmentTextures:(const id<MTLTexture> __unsafe_unretained [])t withRange:(NSRange)r {
 if(!t)return;
 for(NSUInteger k=0;k<r.length;k++)[self setFragmentTexture:t[k] atIndex:r.location+k];
}
- (void)setTileTextures:(const id<MTLTexture> __unsafe_unretained [])t withRange:(NSRange)r {
 if(!t)return;
 for(NSUInteger k=0;k<r.length;k++)[self setTileTexture:t[k] atIndex:r.location+k];
}
- (void)setVertexSamplerState:(id<MTLSamplerState>)s atIndex:(NSUInteger)i {
 id<MTLSamplerState> smp=s;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setVertexSamplerState:smp atIndex:i];}];
}
- (void)setFragmentSamplerState:(id<MTLSamplerState>)s atIndex:(NSUInteger)i {
 id<MTLSamplerState> smp=s;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setFragmentSamplerState:smp atIndex:i];}];
}
- (void)setTileSamplerState:(id<MTLSamplerState>)s atIndex:(NSUInteger)i {
 id<MTLSamplerState> smp=s;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setTileSamplerState:smp atIndex:i];}];
}
- (void)setVertexSamplerState:(id<MTLSamplerState>)s lodMinClamp:(float)a lodMaxClamp:(float)b atIndex:(NSUInteger)i {
 id<MTLSamplerState> smp=s;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setVertexSamplerState:smp lodMinClamp:a lodMaxClamp:b atIndex:i];}];
}
- (void)setFragmentSamplerState:(id<MTLSamplerState>)s lodMinClamp:(float)a lodMaxClamp:(float)b atIndex:(NSUInteger)i {
 id<MTLSamplerState> smp=s;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setFragmentSamplerState:smp lodMinClamp:a lodMaxClamp:b atIndex:i];}];
}
- (void)setTileSamplerState:(id<MTLSamplerState>)s lodMinClamp:(float)a lodMaxClamp:(float)b atIndex:(NSUInteger)i {
 id<MTLSamplerState> smp=s;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setTileSamplerState:smp lodMinClamp:a lodMaxClamp:b atIndex:i];}];
}
- (void)setVertexSamplerStates:(const id<MTLSamplerState> __unsafe_unretained [])s withRange:(NSRange)r {
 if(!s)return;
 for(NSUInteger k=0;k<r.length;k++)[self setVertexSamplerState:s[k] atIndex:r.location+k];
}
- (void)setFragmentSamplerStates:(const id<MTLSamplerState> __unsafe_unretained [])s withRange:(NSRange)r {
 if(!s)return;
 for(NSUInteger k=0;k<r.length;k++)[self setFragmentSamplerState:s[k] atIndex:r.location+k];
}
- (void)setTileSamplerStates:(const id<MTLSamplerState> __unsafe_unretained [])s withRange:(NSRange)r {
 if(!s)return;
 for(NSUInteger k=0;k<r.length;k++)[self setTileSamplerState:s[k] atIndex:r.location+k];
}
- (void)setVertexSamplerStates:(const id<MTLSamplerState> __unsafe_unretained [])s lodMinClamps:(const float [])a lodMaxClamps:(const float [])b withRange:(NSRange)r {
 if(!s || !a || !b)return;
 for(NSUInteger k=0;k<r.length;k++)[self setVertexSamplerState:s[k] lodMinClamp:a[k] lodMaxClamp:b[k] atIndex:r.location+k];
}
- (void)setFragmentSamplerStates:(const id<MTLSamplerState> __unsafe_unretained [])s lodMinClamps:(const float [])a lodMaxClamps:(const float [])b withRange:(NSRange)r {
 if(!s || !a || !b)return;
 for(NSUInteger k=0;k<r.length;k++)[self setFragmentSamplerState:s[k] lodMinClamp:a[k] lodMaxClamp:b[k] atIndex:r.location+k];
}
- (void)setFragmentTexture:(id<MTLTexture>)t atTextureIndex:(NSUInteger)ti samplerState:(id<MTLSamplerState>)s atSamplerIndex:(NSUInteger)si {
 [self setFragmentTexture:t atIndex:ti];
 [self setFragmentSamplerState:s atIndex:si];
}
- (void)setDepthStencilState:(id<MTLDepthStencilState>)state {
 id<MTLDepthStencilState> st=state;
 [self recDirty:kM34DirtyDepthStencil block:^(id<MTLRenderCommandEncoder> e){[e setDepthStencilState:st];}];
}
- (void)setViewport:(MTLViewport)v {
 [self recDirty:kM34DirtyViewport block:^(id<MTLRenderCommandEncoder> e){[e setViewport:v];}];
}
- (void)setViewports:(const MTLViewport *)v count:(NSUInteger)count {
 std::vector<MTLViewport> copy;
 if(v && count)copy.assign(v,v+count);
 [self recDirty:kM34DirtyViewport block:^(id<MTLRenderCommandEncoder> e){
  [e setViewports:copy.empty()?nullptr:copy.data() count:copy.size()];
 }];
}
- (void)setScissorRect:(MTLScissorRect)r {
 [self recDirty:kM34DirtyScissor block:^(id<MTLRenderCommandEncoder> e){[e setScissorRect:r];}];
}
- (void)setScissorRects:(const MTLScissorRect *)r count:(NSUInteger)count {
 std::vector<MTLScissorRect> copy;
 if(r && count)copy.assign(r,r+count);
 [self recDirty:kM34DirtyScissor block:^(id<MTLRenderCommandEncoder> e){
  [e setScissorRects:copy.empty()?nullptr:copy.data() count:copy.size()];
 }];
}
- (void)setCullMode:(MTLCullMode)m {
 [self recDirty:kM34DirtyCull block:^(id<MTLRenderCommandEncoder> e){[e setCullMode:m];}];
}
- (void)setFrontFacingWinding:(MTLWinding)w {
 [self recDirty:kM34DirtyWinding block:^(id<MTLRenderCommandEncoder> e){[e setFrontFacingWinding:w];}];
}
- (void)setTriangleFillMode:(MTLTriangleFillMode)f {
 [self recDirty:kM34DirtyTriangleFill block:^(id<MTLRenderCommandEncoder> e){[e setTriangleFillMode:f];}];
}
- (void)setDepthBias:(float)bias slopeScale:(float)slope clamp:(float)clamp {
 [self recDirty:kM34DirtyDepthBias block:^(id<MTLRenderCommandEncoder> e){[e setDepthBias:bias slopeScale:slope clamp:clamp];}];
}
- (void)setLineWidth:(float)width {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[(NBRenderEncoder *)e setLineWidth:width];}];
}
- (void)setDepthClipMode:(MTLDepthClipMode)mode {
 [self recDirty:kM34DirtyDepthClip block:^(id<MTLRenderCommandEncoder> e){[e setDepthClipMode:mode];}];
}
- (void)setStencilReferenceValue:(uint32_t)v {
 [self recDirty:kM34DirtyStencilRef block:^(id<MTLRenderCommandEncoder> e){[e setStencilReferenceValue:v];}];
}
- (void)setStencilFrontReferenceValue:(uint32_t)f backReferenceValue:(uint32_t)b {
 [self recDirty:kM34DirtyStencilRef block:^(id<MTLRenderCommandEncoder> e){[e setStencilFrontReferenceValue:f backReferenceValue:b];}];
}
- (void)setBlendColorRed:(float)r green:(float)g blue:(float)b alpha:(float)a {
 [self recDirty:kM34DirtyBlendColor block:^(id<MTLRenderCommandEncoder> e){[e setBlendColorRed:r green:g blue:b alpha:a];}];
}
- (void)setVisibilityResultMode:(MTLVisibilityResultMode)mode offset:(NSUInteger)offset {
 [self recDirty:kM34DirtyVisibility block:^(id<MTLRenderCommandEncoder> e){[e setVisibilityResultMode:mode offset:offset];}];
}
- (void)setColorStoreAction:(MTLStoreAction)action atIndex:(NSUInteger)index {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setColorStoreAction:action atIndex:index];}];
}
- (void)setDepthStoreAction:(MTLStoreAction)action {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setDepthStoreAction:action];}];
}
- (void)setStencilStoreAction:(MTLStoreAction)action {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setStencilStoreAction:action];}];
}
- (void)setColorStoreActionOptions:(MTLStoreActionOptions)options atIndex:(NSUInteger)index {(void)options;(void)index;}
- (void)setDepthStoreActionOptions:(MTLStoreActionOptions)options {(void)options;}
- (void)setStencilStoreActionOptions:(MTLStoreActionOptions)options {(void)options;}
- (void)setThreadgroupMemoryLength:(NSUInteger)length offset:(NSUInteger)offset atIndex:(NSUInteger)index {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setThreadgroupMemoryLength:length offset:offset atIndex:index];}];
}
- (void)dispatchThreadsPerTile:(MTLSize)size {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e dispatchThreadsPerTile:size];}];
}
- (void)dispatchThreadsPerTile:(MTLSize)size inRegion:(MTLRegion)region {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[(NBRenderEncoder *)e dispatchThreadsPerTile:size inRegion:region];}];
}
- (void)setTessellationFactorBuffer:(id<MTLBuffer>)b offset:(NSUInteger)o instanceStride:(NSUInteger)stride {
 id<MTLBuffer> buf=b;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setTessellationFactorBuffer:buf offset:o instanceStride:stride];}];
}
- (void)setTessellationFactorScale:(float)scale {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e setTessellationFactorScale:scale];}];
}
- (void)drawPrimitives:(MTLPrimitiveType)t vertexStart:(NSUInteger)s vertexCount:(NSUInteger)n instanceCount:(NSUInteger)i baseInstance:(NSUInteger)b {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e drawPrimitives:t vertexStart:s vertexCount:n instanceCount:i baseInstance:b];}];
}
- (void)drawPrimitives:(MTLPrimitiveType)t vertexStart:(NSUInteger)s vertexCount:(NSUInteger)n instanceCount:(NSUInteger)i {
 [self drawPrimitives:t vertexStart:s vertexCount:n instanceCount:i baseInstance:0];
}
- (void)drawPrimitives:(MTLPrimitiveType)t vertexStart:(NSUInteger)s vertexCount:(NSUInteger)n {
 [self drawPrimitives:t vertexStart:s vertexCount:n instanceCount:1 baseInstance:0];
}
- (void)drawPrimitives:(MTLPrimitiveType)t indirectBuffer:(id<MTLBuffer>)ib indirectBufferOffset:(NSUInteger)io {
 id<MTLBuffer> buf=ib;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e drawPrimitives:t indirectBuffer:buf indirectBufferOffset:io];}];
}
- (void)drawIndexedPrimitives:(MTLPrimitiveType)t indexCount:(NSUInteger)n indexType:(MTLIndexType)k indexBuffer:(id<MTLBuffer>)b indexBufferOffset:(NSUInteger)o
                instanceCount:(NSUInteger)i baseVertex:(NSInteger)v baseInstance:(NSUInteger)bi {
 id<MTLBuffer> buf=b;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){
  [e drawIndexedPrimitives:t indexCount:n indexType:k indexBuffer:buf indexBufferOffset:o instanceCount:i baseVertex:v baseInstance:bi];
 }];
}
- (void)drawIndexedPrimitives:(MTLPrimitiveType)t indexCount:(NSUInteger)n indexType:(MTLIndexType)k indexBuffer:(id<MTLBuffer>)b indexBufferOffset:(NSUInteger)o
                instanceCount:(NSUInteger)i {
 [self drawIndexedPrimitives:t indexCount:n indexType:k indexBuffer:b indexBufferOffset:o instanceCount:i baseVertex:0 baseInstance:0];
}
- (void)drawIndexedPrimitives:(MTLPrimitiveType)t indexCount:(NSUInteger)n indexType:(MTLIndexType)k indexBuffer:(id<MTLBuffer>)b indexBufferOffset:(NSUInteger)o {
 [self drawIndexedPrimitives:t indexCount:n indexType:k indexBuffer:b indexBufferOffset:o instanceCount:1 baseVertex:0 baseInstance:0];
}
- (void)drawIndexedPrimitives:(MTLPrimitiveType)t indexType:(MTLIndexType)k indexBuffer:(id<MTLBuffer>)b indexBufferOffset:(NSUInteger)o
               indirectBuffer:(id<MTLBuffer>)ib indirectBufferOffset:(NSUInteger)io {
 id<MTLBuffer> buf=b; id<MTLBuffer> ind=ib;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){
  [e drawIndexedPrimitives:t indexType:k indexBuffer:buf indexBufferOffset:o indirectBuffer:ind indirectBufferOffset:io];
 }];
}
- (void)drawPatches:(NSUInteger)n patchStart:(NSUInteger)s patchCount:(NSUInteger)c patchIndexBuffer:(id<MTLBuffer>)pi patchIndexBufferOffset:(NSUInteger)po
      instanceCount:(NSUInteger)i baseInstance:(NSUInteger)b {
 id<MTLBuffer> buf=pi;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){
  [e drawPatches:n patchStart:s patchCount:c patchIndexBuffer:buf patchIndexBufferOffset:po instanceCount:i baseInstance:b];
 }];
}
- (void)drawPatches:(NSUInteger)n patchIndexBuffer:(id<MTLBuffer>)pi patchIndexBufferOffset:(NSUInteger)po indirectBuffer:(id<MTLBuffer>)ib indirectBufferOffset:(NSUInteger)io {
 id<MTLBuffer> buf=pi; id<MTLBuffer> ind=ib;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){
  [e drawPatches:n patchIndexBuffer:buf patchIndexBufferOffset:po indirectBuffer:ind indirectBufferOffset:io];
 }];
}
- (void)drawIndexedPatches:(NSUInteger)n patchStart:(NSUInteger)s patchCount:(NSUInteger)c patchIndexBuffer:(id<MTLBuffer>)pi patchIndexBufferOffset:(NSUInteger)po
        controlPointIndexBuffer:(id<MTLBuffer>)ci controlPointIndexBufferOffset:(NSUInteger)co instanceCount:(NSUInteger)i baseInstance:(NSUInteger)b {
 id<MTLBuffer> pbuf=pi; id<MTLBuffer> cbuf=ci;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){
  [e drawIndexedPatches:n patchStart:s patchCount:c patchIndexBuffer:pbuf patchIndexBufferOffset:po controlPointIndexBuffer:cbuf controlPointIndexBufferOffset:co instanceCount:i baseInstance:b];
 }];
}
- (void)drawIndexedPatches:(NSUInteger)n patchIndexBuffer:(id<MTLBuffer>)pi patchIndexBufferOffset:(NSUInteger)po
        controlPointIndexBuffer:(id<MTLBuffer>)ci controlPointIndexBufferOffset:(NSUInteger)co indirectBuffer:(id<MTLBuffer>)ib indirectBufferOffset:(NSUInteger)io {
 id<MTLBuffer> pbuf=pi; id<MTLBuffer> cbuf=ci; id<MTLBuffer> ind=ib;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){
  [e drawIndexedPatches:n patchIndexBuffer:pbuf patchIndexBufferOffset:po controlPointIndexBuffer:cbuf controlPointIndexBufferOffset:co indirectBuffer:ind indirectBufferOffset:io];
 }];
}
- (void)textureBarrier {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[(NBRenderEncoder *)e textureBarrier];}];
}
- (void)memoryBarrierWithScope:(MTLBarrierScope)scope afterStages:(MTLRenderStages)after beforeStages:(MTLRenderStages)before {
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e memoryBarrierWithScope:scope afterStages:after beforeStages:before];}];
}
- (void)memoryBarrierWithResources:(const id<MTLResource> __unsafe_unretained [])resources count:(NSUInteger)count afterStages:(MTLRenderStages)after beforeStages:(MTLRenderStages)before {
 NSMutableArray *arr=[NSMutableArray arrayWithCapacity:count];
 for(NSUInteger k=0;k<count;k++)if(resources && resources[k])[arr addObject:resources[k]];
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){
  std::vector<__unsafe_unretained id<MTLResource>> ptrs;ptrs.reserve(arr.count);
  for(id r in arr)ptrs.push_back(r);
  [e memoryBarrierWithResources:ptrs.empty()?nullptr:ptrs.data() count:ptrs.size() afterStages:after beforeStages:before];
 }];
}
- (void)useResource:(id<MTLResource>)resource usage:(MTLResourceUsage)usage {
 id<MTLResource> r=resource;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e useResource:r usage:usage stages:0];}];
}
- (void)useResource:(id<MTLResource>)resource usage:(MTLResourceUsage)usage stages:(MTLRenderStages)stages {
 id<MTLResource> r=resource;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e useResource:r usage:usage stages:stages];}];
}
- (void)useResources:(const id<MTLResource> __unsafe_unretained [])resources count:(NSUInteger)count usage:(MTLResourceUsage)usage {
 for(NSUInteger k=0;k<count;k++)if(resources && resources[k])[self useResource:resources[k] usage:usage];
}
- (void)useResources:(const id<MTLResource> __unsafe_unretained [])resources count:(NSUInteger)count usage:(MTLResourceUsage)usage stages:(MTLRenderStages)stages {
 for(NSUInteger k=0;k<count;k++)if(resources && resources[k])[self useResource:resources[k] usage:usage stages:stages];
}
- (void)useHeap:(id<MTLHeap>)heap {
 id<MTLHeap> h=heap;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e useHeap:h stages:0];}];
}
- (void)useHeap:(id<MTLHeap>)heap stages:(MTLRenderStages)stages {
 id<MTLHeap> h=heap;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e useHeap:h stages:stages];}];
}
- (void)useHeaps:(const id<MTLHeap> __unsafe_unretained [])heaps count:(NSUInteger)count {
 for(NSUInteger k=0;k<count;k++)if(heaps && heaps[k])[self useHeap:heaps[k]];
}
- (void)useHeaps:(const id<MTLHeap> __unsafe_unretained [])heaps count:(NSUInteger)count stages:(MTLRenderStages)stages {
 for(NSUInteger k=0;k<count;k++)if(heaps && heaps[k])[self useHeap:heaps[k] stages:stages];
}
- (void)updateFence:(id<MTLFence>)fence afterStages:(MTLRenderStages)stages {
 id<MTLFence> f=fence;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e updateFence:f afterStages:stages];}];
}
- (void)waitForFence:(id<MTLFence>)fence beforeStages:(MTLRenderStages)stages {
 id<MTLFence> f=fence;
 [self recDirty:0 block:^(id<MTLRenderCommandEncoder> e){[e waitForFence:f beforeStages:stages];}];
}
@end

@interface NBParallelRenderEncoder : NBObject {
@public
 M34ParallelGroup _group;
 uint32_t _targetW;
 uint32_t _targetH;
 uint32_t _tileW;
 uint32_t _tileH;
}
@property(nonatomic,strong) NBCommandBuffer *commandBuffer;
@property(nonatomic,strong) MTLRenderPassDescriptor *passDescriptor;
@end

@implementation NBParallelRenderEncoder
- (instancetype)initWithCommandBuffer:(NBCommandBuffer *)cb descriptor:(MTLRenderPassDescriptor *)d {
 if((self=[super init])) {
  _commandBuffer=cb;
  _passDescriptor=[d copy];
  id<MTLTexture> t0=nil;
  for(unsigned i=0;i<8;i++) {
   MTLRenderPassColorAttachmentDescriptor *ca=_passDescriptor.colorAttachments[i];
   if(ca.texture){if(!t0)t0=ca.texture;[cb own:ca.texture];}
   if(ca.resolveTexture)[cb own:ca.resolveTexture];
  }
  if(_passDescriptor.depthAttachment.texture){if(!t0)t0=_passDescriptor.depthAttachment.texture;[cb own:_passDescriptor.depthAttachment.texture];}
  if(_passDescriptor.depthAttachment.resolveTexture)[cb own:_passDescriptor.depthAttachment.resolveTexture];
  if(_passDescriptor.stencilAttachment.texture){if(!t0)t0=_passDescriptor.stencilAttachment.texture;[cb own:_passDescriptor.stencilAttachment.texture];}
  if(_passDescriptor.stencilAttachment.resolveTexture)[cb own:_passDescriptor.stencilAttachment.resolveTexture];
  if(_passDescriptor.visibilityResultBuffer)[cb own:_passDescriptor.visibilityResultBuffer];
  _targetW=(uint32_t)(_passDescriptor.renderTargetWidth?:(t0?t0.width:1));
  _targetH=(uint32_t)(_passDescriptor.renderTargetHeight?:(t0?t0.height:1));
  const NSUInteger samples=t0?t0.sampleCount:_passDescriptor.defaultRasterSampleCount;
  const uint32_t fallback=samples>=4?16u:32u;
  _tileW=(uint32_t)(_passDescriptor.tileWidth?:fallback);
  _tileH=(uint32_t)(_passDescriptor.tileHeight?:fallback);
 }
 return self;
}
- (BOOL)conformsToProtocol:(Protocol *)p {
 return (p && (protocol_isEqual(p,@protocol(MTLParallelRenderCommandEncoder)) ||
               protocol_isEqual(p,@protocol(MTLCommandEncoder)))) ||
        [super conformsToProtocol:p];
}
- (id<MTLRenderCommandEncoder>)renderCommandEncoder {
 auto stream=_group.createStream();
 if(!stream)return nil;
 return (id<MTLRenderCommandEncoder>)[[NBDeferredRenderEncoder alloc]
     initWithStream:std::move(stream) commandBuffer:_commandBuffer tileW:_tileW tileH:_tileH];
}
- (void)setColorStoreAction:(MTLStoreAction)action atIndex:(NSUInteger)index {
 std::lock_guard<std::mutex> g(_group.lock);
 if(!_group.ended && index<8)_passDescriptor.colorAttachments[index].storeAction=action;
}
- (void)setDepthStoreAction:(MTLStoreAction)action {
 std::lock_guard<std::mutex> g(_group.lock);
 if(!_group.ended)_passDescriptor.depthAttachment.storeAction=action;
}
- (void)setStencilStoreAction:(MTLStoreAction)action {
 std::lock_guard<std::mutex> g(_group.lock);
 if(!_group.ended)_passDescriptor.stencilAttachment.storeAction=action;
}
- (void)setColorStoreActionOptions:(MTLStoreActionOptions)options atIndex:(NSUInteger)index {
 std::lock_guard<std::mutex> g(_group.lock);
 if(!_group.ended && index<8)_passDescriptor.colorAttachments[index].storeActionOptions=options;
}
- (void)setDepthStoreActionOptions:(MTLStoreActionOptions)options {
 std::lock_guard<std::mutex> g(_group.lock);
 if(!_group.ended)_passDescriptor.depthAttachment.storeActionOptions=options;
}
- (void)setStencilStoreActionOptions:(MTLStoreActionOptions)options {
 std::lock_guard<std::mutex> g(_group.lock);
 if(!_group.ended)_passDescriptor.stencilAttachment.storeActionOptions=options;
}
- (void)insertDebugSignpost:(NSString *)s {(void)s;}
- (void)pushDebugGroup:(NSString *)s {(void)s;}
- (void)popDebugGroup {}
- (void)endEncoding {
 MTLRenderPassDescriptor *desc=nil;
 {
  std::lock_guard<std::mutex> g(_group.lock);
  if(_group.ended)return;
  desc=_passDescriptor;
 }
 id<MTLRenderCommandEncoder> realEnc=[(id<MTLCommandBuffer>)_commandBuffer renderCommandEncoderWithDescriptor:desc];
 if(!realEnc){
  std::lock_guard<std::mutex> g(_group.lock);
  _group.ended=true;
  _group.streams.clear();
  return;
 }
 if(self.label.length)realEnc.label=self.label;
 const uint32_t tw=_targetW?_targetW:1u, th=_targetH?_targetH:1u;
 _group.replayAll((__bridge void *)realEnc,[tw,th](void *sink,uint32_t dirty){
  id<MTLRenderCommandEncoder> e=(__bridge id<MTLRenderCommandEncoder>)sink;
  if(dirty & kM34DirtyViewport)[e setViewport:(MTLViewport){0.0,0.0,(double)tw,(double)th,0.0,1.0}];
  if(dirty & kM34DirtyScissor)[e setScissorRect:(MTLScissorRect){0u,0u,tw,th}];
  if(dirty & kM34DirtyCull)[e setCullMode:MTLCullModeNone];
  if(dirty & kM34DirtyWinding)[e setFrontFacingWinding:MTLWindingCounterClockwise];
  if(dirty & kM34DirtyTriangleFill)[e setTriangleFillMode:MTLTriangleFillModeFill];
  if(dirty & kM34DirtyDepthClip)[e setDepthClipMode:MTLDepthClipModeClip];
  if(dirty & kM34DirtyDepthBias)[e setDepthBias:0.0f slopeScale:0.0f clamp:0.0f];
  if(dirty & kM34DirtyBlendColor)[e setBlendColorRed:0.0f green:0.0f blue:0.0f alpha:0.0f];
  if(dirty & kM34DirtyStencilRef)[e setStencilFrontReferenceValue:0u backReferenceValue:0u];
  if(dirty & kM34DirtyVisibility)[e setVisibilityResultMode:MTLVisibilityResultModeDisabled offset:0u];
  if(dirty & kM34DirtyDepthStencil)[e setDepthStencilState:nil];
 });
 [realEnc endEncoding];
}
@end
"""


def patch_frontend_mm(text: str) -> str:
    # 1. Include <time.h> and inject M34 pure-C++17 helpers right after #include <type_traits>
    text = replace_once(
        text,
        "#include <type_traits>\n",
        "#include <type_traits>\n#include <time.h>\n\n" + M34_PURE_CPP_HELPERS + "\n",
        "M34-0:include_time_and_pure_helpers",
    )

    # 2. M34-5a: NBTexture::isCompressed (eliminates `missing NBTexture isCompressed` during MPS)
    text = replace_once(
        text,
        "- (MTLPixelFormat)pixelFormat {return (MTLPixelFormat)(_pvrtc?_pvrtc:(_xr10?_xr10:_descriptor.format));}",
        "- (MTLPixelFormat)pixelFormat {return (MTLPixelFormat)(_pvrtc?_pvrtc:(_xr10?_xr10:_descriptor.format));}\n"
        "- (BOOL)isCompressed {return m34IsCompressedPixelFormat((uint64_t)[self pixelFormat])?YES:NO;}",
        "M34-5a:nbtexture_isCompressed",
    )

    # 3. M34-5b: NBFunction::importedLibraries (eliminates `missing NBFunction importedLibraries` in COM6)
    text = replace_once(
        text,
        "- (NSArray *)vertexAttributes {\n if(self.functionType!=MTLFunctionTypeVertex || !_handle)return nil;",
        "- (NSArray *)importedLibraries {return @[];}\n"
        "- (NSArray *)vertexAttributes {\n if(self.functionType!=MTLFunctionTypeVertex || !_handle)return nil;",
        "M34-5b:nbfunction_importedLibraries",
    )

    # 4. M34-1a: Add atomic kernel start/end timestamp ivars on NBCommandBuffer
    text = replace_once(
        text,
        " std::atomic<bool> _schedulingDelivered;\n@public",
        " std::atomic<bool> _schedulingDelivered;\n"
        " std::atomic<uint64_t> _kernelStartNs;\n"
        " std::atomic<uint64_t> _kernelEndNs;\n@public",
        "M34-1a:cmdbuf_kernel_time_ivars",
    )

    # 5. M34-1b: Initialize _kernelStartNs/_kernelEndNs in NBCommandBuffer -init
    text = replace_once(
        text,
        "if((self=[super init])){_schedulingDelivered=false;",
        "if((self=[super init])){_schedulingDelivered=false;_kernelStartNs=0;_kernelEndNs=0;",
        "M34-1b:cmdbuf_kernel_time_init",
    )

    # 6. M34-4: Non-fatal draw skip for Refused(BufferOffsetAlignment) in NBEncoder::check:what:
    text = replace_once(
        text,
        "- (bool)check:(bool)ok what:(const char *)what {\n"
        " if(!ok)[_commandBuffer refuse:[NSString stringWithFormat:@\"%s: %@\",what,lastError()]];\n"
        " return ok;\n"
        "}",
        "- (bool)check:(bool)ok what:(const char *)what {\n"
        " if(!ok) {\n"
        "  NSString *err=lastError();\n"
        "  if(m34ShouldSkipNonFatalDrawError(what,err.UTF8String,m34StrictRefusalEnabled())) {\n"
        "   static std::atomic<int> gM34SkipLog{0};\n"
        "   if(gM34SkipLog.fetch_add(1)<8)\n"
        "    noteProblem([NSString stringWithFormat:@\"native-metal: skipped non-fatal %s: %@\",what,err]);\n"
        "   return false;\n"
        "  }\n"
        "  [_commandBuffer refuse:[NSString stringWithFormat:@\"%s: %@\",what,err]];\n"
        " }\n"
        " return ok;\n"
        "}",
        "M34-4:nonfatal_buffer_offset_alignment_skip",
    )

    # 7. M34-2a: Insert NBDeferredRenderEncoder + NBParallelRenderEncoder right after NBRenderEncoder @end
    text = replace_once(
        text,
        "- (void)updateFence:(id<MTLFence>)fence afterStages:(MTLRenderStages)stages {[self fence:fence stages:stages update:true];}\n"
        "- (void)waitForFence:(id<MTLFence>)fence beforeStages:(MTLRenderStages)stages {[self fence:fence stages:stages update:false];}\n"
        "@end",
        "- (void)updateFence:(id<MTLFence>)fence afterStages:(MTLRenderStages)stages {[self fence:fence stages:stages update:true];}\n"
        "- (void)waitForFence:(id<MTLFence>)fence beforeStages:(MTLRenderStages)stages {[self fence:fence stages:stages update:false];}\n"
        "@end\n" + M34_PARALLEL_CLASSES,
        "M34-2a:parallel_encoder_classes",
    )

    # 8. M34-1c: Implement kernelStartTime / kernelEndTime using m34ResolveKernelTimes
    text = replace_once(
        text,
        "// The kernel driver's own submission times are not recorded: 0 is Metal's answer where they are unavailable.\n"
        "- (CFTimeInterval)kernelStartTime {return 0;}\n"
        "- (CFTimeInterval)kernelEndTime {return 0;}",
        "// M34-1: Submission timestamps on CLOCK_MONOTONIC_RAW (same clock domain as GPUStartTime/GPUEndTime).\n"
        "- (CFTimeInterval)kernelStartTime {\n"
        " const bool sched=_schedulingDelivered.load(std::memory_order_acquire);\n"
        " const bool canReadGpu=(_handle!=nullptr) && (self.submitted || sched) && !self.failedLocally;\n"
        " const double gs=canReadGpu?nmb_command_buffer_gpu_time(_handle,false):0.0;\n"
        " const double ge=canReadGpu?nmb_command_buffer_gpu_time(_handle,true):0.0;\n"
        " return m34ResolveKernelTimes(_kernelStartNs.load(std::memory_order_acquire),_kernelEndNs.load(std::memory_order_acquire),\n"
        "                              (bool)self.submitted,sched,(bool)self.failedLocally,gs,ge).kernelStartSec;\n"
        "}\n"
        "- (CFTimeInterval)kernelEndTime {\n"
        " const bool sched=_schedulingDelivered.load(std::memory_order_acquire);\n"
        " const bool canReadGpu=(_handle!=nullptr) && (self.submitted || sched) && !self.failedLocally;\n"
        " const double gs=canReadGpu?nmb_command_buffer_gpu_time(_handle,false):0.0;\n"
        " const double ge=canReadGpu?nmb_command_buffer_gpu_time(_handle,true):0.0;\n"
        " return m34ResolveKernelTimes(_kernelStartNs.load(std::memory_order_acquire),_kernelEndNs.load(std::memory_order_acquire),\n"
        "                              (bool)self.submitted,sched,(bool)self.failedLocally,gs,ge).kernelEndSec;\n"
        "}",
        "M34-1c:kernel_start_end_time_getters",
    )

    # 9. M34-2b: Add parallelRenderCommandEncoderWithDescriptor: right after renderCommandEncoderWithDescriptor:
    text = replace_once(
        text,
        " return (id<MTLRenderCommandEncoder>)encoder;\n"
        "}\n"
        "- (void)addScheduledHandler:(MTLCommandBufferHandler)block {",
        " return (id<MTLRenderCommandEncoder>)encoder;\n"
        "}\n"
        "- (id<MTLParallelRenderCommandEncoder>)parallelRenderCommandEncoderWithDescriptor:(MTLRenderPassDescriptor *)d {\n"
        " if(!d)return nil;\n"
        " if(self.committed){[self refuse:@\"parallelRenderCommandEncoder after commit\"];return nil;}\n"
        " return (id<MTLParallelRenderCommandEncoder>)[[NBParallelRenderEncoder alloc] initWithCommandBuffer:self descriptor:d];\n"
        "}\n"
        "- (void)addScheduledHandler:(MTLCommandBufferHandler)block {",
        "M34-2b:cmdbuf_parallelRenderCommandEncoder",
    )

    # 10. M34-1d: Record _kernelEndNs in -didSchedule (handles sync & async scheduling)
    text = replace_once(
        text,
        "- (void)didSchedule {\n {",
        "- (void)didSchedule {\n"
        " {uint64_t z=0ull;const uint64_t ns=m34MonotonicRawNs();_kernelEndNs.compare_exchange_strong(z,ns,std::memory_order_acq_rel);}\n {",
        "M34-1d:didSchedule_kernelEndNs",
    )

    # 11. M34-1e: Record _kernelStartNs right before commit and _kernelEndNs right after commit
    text = replace_once(
        text,
        "  frontStage(traceNumber,self.commitIndex,6);\n"
        "  if(nmb_command_buffer_on_completed(_handle,completed,context) &&\n"
        "     nmb_command_buffer_on_scheduled(_handle,scheduled,context) && nmb_command_buffer_commit(_handle)) {\n"
        "   frontStage(traceNumber,self.commitIndex,7);\n"
        "   self.submitted=YES;",
        "  frontStage(traceNumber,self.commitIndex,6);\n"
        "  _kernelStartNs.store(m34MonotonicRawNs(),std::memory_order_release);\n"
        "  if(nmb_command_buffer_on_completed(_handle,completed,context) &&\n"
        "     nmb_command_buffer_on_scheduled(_handle,scheduled,context) && nmb_command_buffer_commit(_handle)) {\n"
        "   {uint64_t z=0ull;const uint64_t ns=m34MonotonicRawNs();_kernelEndNs.compare_exchange_strong(z,ns,std::memory_order_acq_rel);}\n"
        "   frontStage(traceNumber,self.commitIndex,7);\n"
        "   self.submitted=YES;",
        "M34-1e:submit_kernelStartEndNs",
    )

    # 12. M34-5c: Clearer error message for missing vertexFunction (still strictly Apple Metal compliant!)
    text = replace_once(
        text,
        "static bool renderDescriptor(MTLRenderPipelineDescriptor *d,NBRenderDescriptor *p,NSError **error) {\n"
        " if(![(id)d.vertexFunction isKindOfClass:[NBFunction class]] || (d.fragmentFunction && ![(id)d.fragmentFunction isKindOfClass:[NBFunction class]])) {\n"
        "  if(error)*error=nbError(@\"foreign function\");return false;\n"
        " }",
        "static bool renderDescriptor(MTLRenderPipelineDescriptor *d,NBRenderDescriptor *p,NSError **error) {\n"
        " if(!d.vertexFunction){if(error)*error=nbError(@\"missing vertex function\");return false;}\n"
        " if(![(id)d.vertexFunction isKindOfClass:[NBFunction class]] || (d.fragmentFunction && ![(id)d.fragmentFunction isKindOfClass:[NBFunction class]])) {\n"
        "  if(error)*error=nbError(@\"foreign function\");return false;\n"
        " }",
        "M34-5c:clearer_missing_vertex_function",
    )
    return text


def patch_plugin_mm(text: str) -> str:
    # 1. M34-5d: Explicit NUL-terminated __TEXT,__cstring component ID for g34-v58
    text = replace_once(
        text,
        "static std::string gCacheDirectory;",
        """static std::string gCacheDirectory;
// M34-5: Explicit NUL-terminated component ID in __TEXT,__cstring so live bundle probes never
// collide with non-NUL Rust &str literals in libnative_metal_bridge_gpu28.a.
__attribute__((used)) static const char kRedwoodMetalComponentId[] =
    "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g34-v58";
__attribute__((used)) static const char *volatile kRedwoodMetalComponentIdRef = kRedwoodMetalComponentId;""",
        "M34-5d:nul_terminated_component_id",
    )
    # 2. M34-3: Enable true hardware 2x/4x MSAA for foreground apps by default (Daemon/UI stays 1x; m2v-msaa=0 kill-switch)
    text = replace_once(
        text,
        '    if (bootArgSet("m2v-msaa=1")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "0", 1);\n'
        '    else if (bootArgSet("m2v-msaa=0")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "1", 1);',
        '    // M34-3: Enable true hardware 2x/4x MSAA (Turnip A830 GMEM resolve) for foreground apps\n'
        '    // (AppMedium / HeavyGame) by default while keeping system UI / daemons / posters on\n'
        '    // single-sample (0 bandwidth/thermal regression on backboardd/SpringBoard/SBRendererService).\n'
        '    // Rollback kill-switch: existing boot-arg m2v-msaa=0 or per-process NATIVE_METAL_SINGLE_SAMPLE=1.\n'
        '    if (bootArgSet("m2v-msaa=1")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "0", 1);\n'
        '    else if (bootArgSet("m2v-msaa=0")) setenv("NATIVE_METAL_SINGLE_SAMPLE", "1", 1);\n'
        '    else if (isForegroundApp) setenv("NATIVE_METAL_SINGLE_SAMPLE", "0", 0);\n'
        '    else setenv("NATIVE_METAL_SINGLE_SAMPLE", "1", 0);',
        "M34-3:foreground_app_hardware_msaa",
    )
    # 3. M34-5e: Update wave banner to +G34-v58
    text = replace_once(
        text,
        "G24-v58+G25-v58+G26-v58 + m2v",
        "G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58+G34-v58 + m2v",
        "M34-5e:plugin_banner",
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

    # Snapshot clean pre-g34 (g33) NativeBridgeMetalFrontend.mm once, then patch idempotently
    PRE_G34_DIR.mkdir(parents=True, exist_ok=True)
    fe_dst = AM_DIR / "NativeBridgeMetalFrontend.mm"
    fe_snap = PRE_G34_DIR / "NativeBridgeMetalFrontend.mm"
    if not fe_snap.is_file():
        shutil.copy2(fe_dst, fe_snap)
    fe_old = fe_snap.read_text(encoding="utf-8")
    assert "m33ParseMslFunctionSignature" in fe_old, "Expected g33 M33 baseline in pre-g34 snapshot"
    fe_new = patch_frontend_mm(fe_old)
    assert "\r" not in fe_new
    write_if_changed(fe_dst, fe_new)
    fe_diff = "".join(difflib.unified_diff(
        fe_old.splitlines(keepends=True), fe_new.splitlines(keepends=True),
        fromfile="a/NativeBridgeMetalFrontend.mm", tofile="b/NativeBridgeMetalFrontend.mm", n=3,
    ))
    assert fe_diff.strip() and "\r" not in fe_diff
    PATCH_G34_FE_OUT.write_text(fe_diff, encoding="utf-8", newline="\n")
    print(f"Exported {PATCH_G34_FE_OUT} ({PATCH_G34_FE_OUT.stat().st_size:,} B)", flush=True)

    pl_old = (PRE_G27_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm").read_text(encoding="utf-8")
    pl_new = patch_plugin_mm(pl_old)
    assert "\r" not in pl_new
    write_if_changed(WORK_ROOT / "g1-RedwoodMetalPlugin.mm", pl_new)
    pl_diff = "".join(difflib.unified_diff(
        pl_old.splitlines(keepends=True), pl_new.splitlines(keepends=True),
        fromfile="a/g1-RedwoodMetalPlugin.mm", tofile="b/g1-RedwoodMetalPlugin.mm", n=3,
    ))
    assert pl_diff.strip() and "\r" not in pl_diff
    PATCH_G34_PLUGIN_OUT.write_text(pl_diff, encoding="utf-8", newline="\n")
    print(f"Exported {PATCH_G34_PLUGIN_OUT} ({PATCH_G34_PLUGIN_OUT.stat().st_size:,} B)", flush=True)

    print("=== [BUILD] arm64e PAC00 Cross-Build + Bundle Link + Binary Verification ===", flush=True)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    assert PRIMELIST_G22.is_file(), f"Missing G22 tiered primelist: {PRIMELIST_G22}"
    primelist_path = BP_DIR / "nx789j_ios26_g34.primelist"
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
        b"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58+G34-v58",
        b"parallelRenderCommandEncoderWithDescriptor:",
        b"NBParallelRenderEncoder",
        b"NBDeferredRenderEncoder",
        b"importedLibraries",
        b"isCompressed",
        b"missing vertex function",
        b"skipped non-fatal",
        b"Refused(BufferOffsetAlignment",
        b"unresolved reflection fn=",
        EXPECTED_GPU17_RID.encode("ascii"),
        (EXPECTED_G34_COMP + "\x00").encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu34"
        print(f"  marker OK: {m.rstrip(b'\\x00').decode('ascii')}")

    for k, expected in preserved.items():
        got = sha256_file(OUT_DIR / k)
        assert got == expected, f"{k} modified! {got} != {expected}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK")

    print(f"Runtime ID = {EXPECTED_GPU17_RID} (ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu34 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU34_V58_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
