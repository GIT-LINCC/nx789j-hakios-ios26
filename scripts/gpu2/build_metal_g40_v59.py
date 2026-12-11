#!/usr/bin/env python3
"""v59 Wave 58 RedwoodMetal_gpu40 builder (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of `RedwoodMetal_gpu39` (strictly preserving the frozen
`libnative_metal_bridge_gpu39.a` and `NMB_RUNTIME_ID = 85160f48c6e0949faa94ffe32b719681`
-> ZERO cold `gpu-prime`, ZERO Rust rebuild, ZERO Geekbench 5 Metal Compute regression):

  - M40-1 (`NBObject` / `NB_RESOURCE_SPI` / `NBCommandBuffer`):
      Implements `IOGPUMetalResource` private SPI `- (BOOL)isComplete` and `- (BOOL)isPurgeable`.
      Previously `NBTexture`/`NBBuffer` answered `nil` (`NO`) via `answerMissing:` for `isComplete`,
      causing `AppleMetalGLRenderer` / `CVOpenGLESTextureCacheFlush` to treat every OpenGL ES
      `CVOpenGLESTexture` and dynamic GL buffer as permanently in-flight on the GPU:
        * `CVOpenGLESTextureCacheFlush` never evicted any frame's `texY`/`texUV`/`texOut`,
        * `IOSurfaceIsInUse` stayed `1` forever so `CVPixelBufferPool` could never recycle buffers,
        * Video players using `EAGLContext` + `CVOpenGLESTextureCache` (e.g. Bilibili
          `BGROffscreenRender`) leaked ~10 MB/frame (~450 IOSurfaces + ~1,160 RedwoodGPU BOs =
          4.89 GB wired in ~15-80s), triggering system-wide Jetsam storms and
          `[ BGROffscreenRender ] create pixelbuffer failed !!!`.
      Now `NBObject` carries lock-free `std::atomic<uint32_t> _inFlightUses`, tracked 1-for-1 in
      `-[NBCommandBuffer own:]` (covering the resource, its `NBTexture.buffer`, and its full
      `NBTexture.parent` view chain) and released atomically in `-[NBCommandBuffer disown]` under
      private `std::mutex _inFlightLock` (preserving PR #79 deadlock immunity).
  - M40-2 (`m36ShouldStripWriteSwizzle` in `NativeBridgeMetalFrontend.mm`):
      Recognizes `MTLTextureUsageUnknown` (`usage == 0`) as implicitly writable (matching
      `metal2vulkan-runtime`'s `usage_taken()`). `AppleMetalGLRenderer` creates NV12
      `GL_LUMINANCE` (`R8Unorm`, `sw=RRR1`) and `GL_LUMINANCE_ALPHA` (`RG8Unorm`, `sw=RRRG`)
      IOSurface textures with `usage=0x0` and `writeSwizzleEnabled=YES`; previously
      `m36ShouldStripWriteSwizzle` returned `false` for `usage == 0`, causing `metal2vulkan` to
      refuse both NV12 video planes with `Refused(TextureSwizzleWithWrites)` -> black video.
      Stripping base swizzle lets base IOSurface textures succeed while `[tex swizzleKey]`
      triggers `GLRTextureResource::updateSampleViewIfNeeded` to create hardware-swizzled
      read-only views (`RRR1`/`RRRG`).
  - M40-3 (`g1-RedwoodMetalPlugin.mm`):
      Component ID `g40-v59` + banner `+G40-v59`.
"""
from __future__ import annotations

import difflib
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

GPU_ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = GPU_ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")

BRIDGE_A_G39 = WORK_ROOT / "out-bridge/libnative_metal_bridge_gpu39.a"
PRIMELIST_G39 = WORK_ROOT / "build-plugin-g39-v59/nx789j_ios26_g39.primelist"
SNAP_DIR = GPU_ROOT / ".g40_metal_pre"
BP_DIR = WORK_ROOT / "build-plugin-g40-v59"
OUT_DIR = GPU_ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu40"
OUT_FE_PATCH = OUT_DIR / "g40-v59-frontend.patch"
OUT_PL_PATCH = OUT_DIR / "g40-v59-plugin.patch"

CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

EXPECTED_G39_RID = "85160f48c6e0949faa94ffe32b719681"
EXPECTED_G39_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g39-v59"
EXPECTED_G40_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g40-v59"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], timeout: int = 180) -> None:
    print(f"[RUN] {' '.join(cmd)}", flush=True)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        print(f"[FAIL] rc={r.returncode}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}", file=sys.stderr)
        sys.exit(r.returncode)
    if r.stdout.strip():
        print(r.stdout.strip(), flush=True)


def replace_once(src: str, old: str, new: str, label: str) -> str:
    n = src.count(old)
    if n != 1:
        raise RuntimeError(f"Anchor mismatch for {label}: expected 1 occurrence, found {n}")
    return src.replace(old, new, 1)


def emit_unified_diff(orig_path: Path, new_path: Path, rel_name: str, out_patch: Path) -> None:
    a = orig_path.read_text(encoding="utf-8").splitlines(keepends=True)
    b = new_path.read_text(encoding="utf-8").splitlines(keepends=True)
    diff = "".join(difflib.unified_diff(a, b, fromfile=f"a/{rel_name}", tofile=f"b/{rel_name}"))
    out_patch.write_text(diff, encoding="utf-8", newline="\n")
    print(f"  wrote patch {out_patch} ({len(diff)} B)", flush=True)


def patch_frontend(src: str) -> str:
    # M40-2: treat MTLTextureUsageUnknown (0) as implicitly writable in m36ShouldStripWriteSwizzle
    src = replace_once(
        src,
        """static inline bool m36ShouldStripWriteSwizzle(bool writeSwizzleEnabled,
                                              uint64_t usage,
                                              uint64_t packedSwizzleValue) {
 if(!writeSwizzleEnabled) return false;
 if((usage & (kM36UsageShaderWrite | kM36UsageRenderTarget)) == 0ull) return false;
 return (packedSwizzleValue & 0xffffffffull) != kM36SwizzleChannelsDefault;
}""",
        """static inline bool m36ShouldStripWriteSwizzle(bool writeSwizzleEnabled,
                                              uint64_t usage,
                                              uint64_t packedSwizzleValue) {
 if(!writeSwizzleEnabled) return false;
 // M40-2: MTLTextureUsageUnknown (0) implies ShaderRead|ShaderWrite|RenderTarget|PixelFormatView
 // (matching metal2vulkan-runtime usage_taken()). AppleMetalGLRenderer passes usage=0 alongside
 // writeSwizzleEnabled=YES and RRR1/RRRG swizzle for CVOpenGLESTextureCache NV12 planes.
 const bool mayWrite = (usage == 0ull) ||
                       ((usage & (kM36UsageShaderWrite | kM36UsageRenderTarget)) != 0ull);
 if(!mayWrite) return false;
 return (packedSwizzleValue & 0xffffffffull) != kM36SwizzleChannelsDefault;
}""",
        "M40-2 m36ShouldStripWriteSwizzle",
    )

    # M40-1a: add lock-free _inFlightUses atomic counter to NBObject
    src = replace_once(
        src,
        """@interface NBObject : NSObject
@property(atomic,copy) NSString *label;""",
        """@interface NBObject : NSObject {
@public
 std::atomic<uint32_t> _inFlightUses;
}
@property(atomic,copy) NSString *label;""",
        "M40-1a NBObject _inFlightUses ivar",
    )

    # M40-1b: expose IOGPUMetalResource isComplete & isPurgeable on NB_RESOURCE_SPI (NBBuffer + NBTexture)
    src = replace_once(
        src,
        """#define NB_RESOURCE_SPI \\
- (uint64_t)protectionOptions {return 0;} \\
- (id<MTLHeap>)heap {return _parentHeap;} \\
- (int)setOwnerWithIdentity:(unsigned)identity {(void)identity;return 46; /* KERN_NOT_SUPPORTED */} \\
- (void)waitUntilComplete {waitForResource(self);}""",
        """#define NB_RESOURCE_SPI \\
- (uint64_t)protectionOptions {return 0;} \\
- (id<MTLHeap>)heap {return _parentHeap;} \\
- (int)setOwnerWithIdentity:(unsigned)identity {(void)identity;return 46; /* KERN_NOT_SUPPORTED */} \\
- (void)waitUntilComplete {waitForResource(self);} \\
- (BOOL)isComplete {return _inFlightUses.load(std::memory_order_acquire)==0;} \\
- (BOOL)isPurgeable {return _purgeCounted!=0;}""",
        "M40-1b NB_RESOURCE_SPI isComplete+isPurgeable",
    )

    # M40-1c: add private _inFlightLock mutex to NBCommandBuffer (never acquires @synchronized(self))
    src = replace_once(
        src,
        """ std::mutex _callbackLock;
 std::mutex _surfaceUseLock;""",
        """ std::mutex _callbackLock;
 std::mutex _surfaceUseLock;
 std::mutex _inFlightLock;""",
        "M40-1c NBCommandBuffer _inFlightLock",
    )

    # M40-1d: add _inFlightTracked storage to @implementation NBCommandBuffer
    src = replace_once(
        src,
        """@implementation NBCommandBuffer {
 std::vector<IOSurfaceRef> _countedSurfaces;""",
        """@implementation NBCommandBuffer {
 std::vector<IOSurfaceRef> _countedSurfaces;
 std::vector<NBObject *> _inFlightTracked;""",
        "M40-1d NBCommandBuffer _inFlightTracked",
    )

    # M40-1e: increment _inFlightUses in -[NBCommandBuffer own:] for resource, texture.buffer, and texture.parent chain
    src = replace_once(
        src,
        """ if(_resourceOwners.count!=before) {
  if(gCountsSurfaceUse && surfaceUseCmdbufEnabled() && [resource isKindOfClass:[NBTexture class]]) {""",
        """ if(_resourceOwners.count!=before) {
  {
   std::lock_guard<std::mutex> lock(_inFlightLock);
   auto trackInFlight=[&](NBObject *obj) {
    if(!obj)return;
    obj->_inFlightUses.fetch_add(1,std::memory_order_acq_rel);
    _inFlightTracked.push_back(obj);
   };
   if([resource isKindOfClass:[NBObject class]])trackInFlight((NBObject *)resource);
   if([resource isKindOfClass:[NBTexture class]]) {
    NBTexture *t=(NBTexture *)resource;
    if(t.buffer && [t.buffer isKindOfClass:[NBObject class]])trackInFlight((NBObject *)t.buffer);
    for(id<MTLTexture> p=t.parent; p && [p isKindOfClass:[NBTexture class]]; p=((NBTexture *)p).parent)
     trackInFlight((NBObject *)p);
   }
  }
  if(gCountsSurfaceUse && surfaceUseCmdbufEnabled() && [resource isKindOfClass:[NBTexture class]]) {""",
        "M40-1e NBCommandBuffer own: in-flight tracking",
    )

    # M40-1f: atomically release _inFlightTracked in -[NBCommandBuffer disown]
    src = replace_once(
        src,
        """ for(NBObject *resource in _resourceOwners)[resource purgeHold:NO];
 [_resourceOwners removeAllObjects];
 std::vector<IOSurfaceRef> releaseSurfaces;""",
        """ for(NBObject *resource in _resourceOwners)[resource purgeHold:NO];
 [_resourceOwners removeAllObjects];
 std::vector<NBObject *> releaseInFlight;
 {std::lock_guard<std::mutex> lock(_inFlightLock);releaseInFlight.swap(_inFlightTracked);}
 for(NBObject *obj : releaseInFlight)obj->_inFlightUses.fetch_sub(1,std::memory_order_acq_rel);
 std::vector<IOSurfaceRef> releaseSurfaces;""",
        "M40-1f NBCommandBuffer disown in-flight release",
    )
    return src


def patch_plugin(src: str) -> str:
    src = replace_once(src, EXPECTED_G39_COMP, EXPECTED_G40_COMP, "M40-3 component id")
    src = replace_once(src, "+G39-v59", "+G39-v59+G40-v59", "M40-3 banner")
    return src


def run_host_unit_tests() -> None:
    print("=== [TEST] M40-1 & M40-2 Host C++17 ASan+UBSan Unit Tests ===", flush=True)
    harness = r"""
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

static constexpr uint64_t kM36UsageShaderRead = 1ull;
static constexpr uint64_t kM36UsageShaderWrite = 2ull;
static constexpr uint64_t kM36UsageRenderTarget = 4ull;
static constexpr uint64_t kM36UsagePixelFormatView = 16ull;
static constexpr uint64_t kM36SwizzleChannelsDefault =
    2ull | (3ull << 8) | (4ull << 16) | (5ull << 24);
static constexpr uint64_t kSwizRRR1 =
    2ull | (2ull << 8) | (2ull << 16) | (1ull << 24);
static constexpr uint64_t kSwizRRRG =
    2ull | (2ull << 8) | (2ull << 16) | (3ull << 24);

static inline bool m36ShouldStripWriteSwizzle(bool writeSwizzleEnabled,
                                              uint64_t usage,
                                              uint64_t packedSwizzleValue) {
    if (!writeSwizzleEnabled) return false;
    const bool mayWrite = (usage == 0ull) ||
                          ((usage & (kM36UsageShaderWrite | kM36UsageRenderTarget)) != 0ull);
    if (!mayWrite) return false;
    return (packedSwizzleValue & 0xffffffffull) != kM36SwizzleChannelsDefault;
}

struct MockResource {
    std::atomic<uint32_t> inFlightUses{0};
    uint8_t purgeCounted{0};
    std::shared_ptr<MockResource> buffer;
    std::shared_ptr<MockResource> parent;
    bool isComplete() const { return inFlightUses.load(std::memory_order_acquire) == 0; }
    bool isPurgeable() const { return purgeCounted != 0; }
};

struct MockCommandBuffer {
    std::mutex lock;
    std::vector<std::shared_ptr<MockResource>> tracked;

    void own(const std::shared_ptr<MockResource> &r) {
        std::lock_guard<std::mutex> g(lock);
        auto track = [&](const std::shared_ptr<MockResource> &obj) {
            if (!obj) return;
            obj->inFlightUses.fetch_add(1, std::memory_order_acq_rel);
            tracked.push_back(obj);
        };
        track(r);
        if (r->buffer) track(r->buffer);
        for (auto p = r->parent; p; p = p->parent) track(p);
    }

    void disown() {
        std::vector<std::shared_ptr<MockResource>> rel;
        {
            std::lock_guard<std::mutex> g(lock);
            rel.swap(tracked);
        }
        for (const auto &obj : rel) {
            uint32_t prev = obj->inFlightUses.fetch_sub(1, std::memory_order_acq_rel);
            assert(prev > 0);
        }
    }

    ~MockCommandBuffer() { disown(); }
};

int main() {
    // 1. M40-2 swizzle stripping truth table
    // NV12 GL_LUMINANCE / GL_LUMINANCE_ALPHA from AppleMetalGLRenderer (usage=0, writeSwizzleEnabled=1)
    assert(m36ShouldStripWriteSwizzle(true, 0ull, (1ull << 32) | kSwizRRR1));
    assert(m36ShouldStripWriteSwizzle(true, 0ull, (1ull << 32) | kSwizRRRG));
    // Default swizzle never stripped
    assert(!m36ShouldStripWriteSwizzle(true, 0ull, (1ull << 32) | kM36SwizzleChannelsDefault));
    // Public Metal (writeSwizzleEnabled=false) never stripped even with usage=0 or RenderTarget
    assert(!m36ShouldStripWriteSwizzle(false, 0ull, (1ull << 32) | kSwizRRR1));
    assert(!m36ShouldStripWriteSwizzle(false, kM36UsageRenderTarget, (1ull << 32) | kSwizRRR1));
    // Explicit read-only usage keeps native swizzle
    assert(!m36ShouldStripWriteSwizzle(true, kM36UsageShaderRead, (1ull << 32) | kSwizRRR1));
    assert(!m36ShouldStripWriteSwizzle(true, kM36UsageShaderRead | kM36UsagePixelFormatView, (1ull << 32) | kSwizRRRG));
    // Explicit writable usages strip
    assert(m36ShouldStripWriteSwizzle(true, kM36UsageShaderRead | kM36UsageRenderTarget, (1ull << 32) | kSwizRRR1));
    assert(m36ShouldStripWriteSwizzle(true, kM36UsageShaderWrite, (1ull << 32) | kSwizRRRG));

    // 2. M40-1 isComplete / isPurgeable / parent+buffer propagation / double-disown / abandon
    auto buf = std::make_shared<MockResource>();
    auto baseTex = std::make_shared<MockResource>();
    baseTex->buffer = buf;
    auto swizView = std::make_shared<MockResource>();
    swizView->parent = baseTex;
    swizView->buffer = buf;

    assert(buf->isComplete() && baseTex->isComplete() && swizView->isComplete());
    assert(!baseTex->isPurgeable());
    baseTex->purgeCounted = 3; // Volatile
    assert(baseTex->isPurgeable());
    baseTex->purgeCounted = 0;
    assert(!baseTex->isPurgeable());

    {
        MockCommandBuffer cb1, cb2;
        cb1.own(swizView);
        assert(!swizView->isComplete());
        assert(!baseTex->isComplete());
        assert(!buf->isComplete());

        cb2.own(baseTex);
        cb1.disown();
        // cb2 still in flight -> baseTex and buf remain incomplete, swizView is complete
        assert(swizView->isComplete());
        assert(!baseTex->isComplete());
        assert(!buf->isComplete());

        // Double disown on cb1 is a safe no-op
        cb1.disown();
        assert(!baseTex->isComplete());

        // Abandon cb2 without explicit disown (destructor calls disown)
    }
    assert(swizView->isComplete() && baseTex->isComplete() && buf->isComplete());

    // 3. Multi-threaded own/disown/isComplete stress (simulating GL flush + completion thread)
    auto sharedTex = std::make_shared<MockResource>();
    auto sharedView = std::make_shared<MockResource>();
    sharedView->parent = sharedTex;
    std::atomic<bool> stop{false};
    std::thread poller([&]() {
        uint64_t polls = 0;
        while (!stop.load(std::memory_order_acquire)) {
            (void)sharedTex->isComplete();
            (void)sharedView->isComplete();
            polls++;
        }
        assert(polls > 0);
    });
    for (int i = 0; i < 4000; ++i) {
        auto cb = std::make_shared<MockCommandBuffer>();
        cb->own(sharedView);
        assert(!sharedTex->isComplete());
        std::thread completer([cb]() { cb->disown(); });
        completer.join();
        assert(sharedTex->isComplete());
        assert(sharedView->isComplete());
    }
    stop.store(true, std::memory_order_release);
    poller.join();
    assert(sharedTex->inFlightUses.load() == 0);
    assert(sharedView->inFlightUses.load() == 0);
    std::printf("M40_HOST_UNIT_TESTS_PASS\n");
    return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="test_g40_") as td:
        src = Path(td) / "test_g40.cpp"
        src.write_text(harness, encoding="utf-8")
        for cc in ("clang++", "g++"):
            out = Path(td) / f"test_g40_{cc}"
            subprocess.run(
                [cc, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-pthread", "-fsanitize=address,undefined", str(src), "-o", str(out)],
                check=True,
            )
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=0"
            subprocess.run([str(out)], check=True, env=env)
            print(f"  PASS ({cc} ASan+UBSan)", flush=True)


def main() -> int:
    run_host_unit_tests()

    assert BRIDGE_A_G39.is_file(), f"Missing {BRIDGE_A_G39}"
    assert PRIMELIST_G39.is_file(), f"Missing {PRIMELIST_G39}"

    preserved = {
        p.name: sha256_file(p)
        for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*"))
        if p.name != "RedwoodMetal_gpu40"
    }

    fe_dst = AM_DIR / "NativeBridgeMetalFrontend.mm"
    pl_dst = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    SNAP_DIR.mkdir(parents=True, exist_ok=True)
    fe_snap = SNAP_DIR / "NativeBridgeMetalFrontend.mm"
    pl_snap = SNAP_DIR / "g1-RedwoodMetalPlugin.mm"
    if not fe_snap.is_file():
        shutil.copy2(fe_dst, fe_snap)
        print(f"  created clean G39 snapshot: {fe_snap}", flush=True)
    if not pl_snap.is_file():
        shutil.copy2(pl_dst, pl_snap)
        print(f"  created clean G39 snapshot: {pl_snap}", flush=True)

    fe_new = patch_frontend(fe_snap.read_text(encoding="utf-8"))
    pl_new = patch_plugin(pl_snap.read_text(encoding="utf-8"))
    fe_dst.write_bytes(fe_new.replace("\r\n", "\n").encode("utf-8"))
    pl_dst.write_bytes(pl_new.replace("\r\n", "\n").encode("utf-8"))
    emit_unified_diff(fe_snap, fe_dst, "AdrenoMetal/NativeBridgeMetalFrontend.mm", OUT_FE_PATCH)
    emit_unified_diff(pl_snap, pl_dst, "g1-RedwoodMetalPlugin.mm", OUT_PL_PATCH)

    print("=== [BUILD] arm64e PAC00 Cross-Build RedwoodMetal_gpu40 ===", flush=True)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    primelist_path = BP_DIR / "nx789j_ios26_g40.primelist"
    shutil.copy2(PRIMELIST_G39, primelist_path)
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
            str(RO_PM4_O), str(fe_o), str(pl_o), str(BRIDGE_A_G39),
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

    raw = OUT_BIN.read_bytes()
    for m in (
        b"+G39-v59+G40-v59",
        b"isComplete",
        b"isPurgeable",
        EXPECTED_G39_RID.encode("ascii"),
        (EXPECTED_G40_COMP + "\x00").encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu40"
    for k, expected in preserved.items():
        assert sha256_file(OUT_DIR / k) == expected, f"{k} modified!"

    print(f"Runtime ID = {EXPECTED_G39_RID} (FROZEN from g39, ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu40 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU40_V59_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
