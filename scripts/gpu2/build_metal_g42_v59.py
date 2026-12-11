#!/usr/bin/env python3
"""v59 Wave 60 RedwoodMetal_gpu42 builder (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of `RedwoodMetal_gpu41` (strictly preserving the frozen
`libnative_metal_bridge_gpu41.a` and `NMB_RUNTIME_ID = b83b970ea7ec3cba58621f8b618b9d52`
-> ZERO Rust rebuild, ZERO cold `gpu-prime`, ZERO Geekbench 5 Metal Compute regression):

  - M42-1 (`NativeBridgeMetalFrontend.mm` — AppleMetalGLRenderer Private Primitive Topologies):
      Apple's iOS 26.6.2 `AppleMetalGLRenderer` passes private `MTLPrimitiveType` values
      `5` (`GL_LINE_LOOP`) and `6` (`GL_TRIANGLE_FAN`) directly to `drawPrimitives:` and
      `drawIndexedPrimitives:`. Previously `metal2vulkan` rejected every call with
      `drawPrimitives: primitive 6 is not a Metal value`, refusing 1,431+ command buffers in
      Bilibili (`BGROffscreenRender` / `ijkplayer` draws video quads with
      `glDrawArrays(GL_TRIANGLE_FAN, 0, 4)`), leaving video frames all-zero black and
      causing app-level stalls.
      Now `NBEncoder` lowers both private topologies transparently on the frontend:
        * Unindexed `GL_TRIANGLE_FAN` (`6`): 3..4096 vertices use a lazily allocated,
          immutable 24 KiB shared `uint16_t` index buffer `(0,1,2), (0,2,3), ...` with
          `MTLPrimitiveTypeTriangle` + `baseVertex = vertexStart` (zero per-draw allocation,
          exact winding order & `gl_VertexID`); larger fans use a transient `uint32_t` index
          buffer; degenerate `< 3` vertices are a valid GL no-op.
        * Unindexed `GL_LINE_LOOP` (`5`): `>= 2` vertices expand to `[0, 1, ..., n-1, 0]`
          as `MTLPrimitiveTypeLineStrip` with `baseVertex = vertexStart`; `< 2` is a no-op.
        * Indexed `GL_TRIANGLE_FAN` (`6`) and `GL_LINE_LOOP` (`5`): expand `uint16_t` or
          `uint32_t` caller index buffers with full bounds checking and OpenGL ES 3.0
          primitive restart (`0xFFFF` / `0xFFFFFFFF`) handling into transient `uint32_t`
          `MTLPrimitiveTypeTriangle` / `MTLPrimitiveTypeLineStrip` draws.
  - M42-2 (`g1-RedwoodMetalPlugin.mm`):
      Updates component ID to `g42-v59` and boot banner to `+G42-v59`.
"""
from __future__ import annotations

import difflib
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

BRIDGE_A_G41 = WORK_ROOT / "out-bridge/libnative_metal_bridge_gpu41.a"
PRIMELIST_G41 = WORK_ROOT / "build-plugin-g41-v59/nx789j_ios26_g41.primelist"
SNAP_DIR = GPU_ROOT / ".g42_metal_pre"
BP_DIR = WORK_ROOT / "build-plugin-g42-v59"
OUT_DIR = GPU_ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu42"
OUT_FE_PATCH = OUT_DIR / "g42-v59-frontend.patch"
OUT_PL_PATCH = OUT_DIR / "g42-v59-plugin.patch"

CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

EXPECTED_G41_RID = "b83b970ea7ec3cba58621f8b618b9d52"
EXPECTED_G41_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g41-v59"
EXPECTED_G42_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g42-v59"


M42_PURE_HELPERS = r"""// M42-1: Pure host-testable lowering for AppleMetalGLRenderer private MTLPrimitiveType values:
//   5 = GL_LINE_LOOP  -> MTLPrimitiveTypeLineStrip (2)
//   6 = GL_TRIANGLE_FAN -> MTLPrimitiveTypeTriangle (3)
static constexpr uint64_t kM42PrimitiveLineLoop = 5ull;
static constexpr uint64_t kM42PrimitiveTriangleFan = 6ull;
static constexpr uint32_t kM42StaticFanMaxVerts = 4096u;
static constexpr uint32_t kM42MaxExpandedVerts = 1048576u;

static inline bool m42IsPrivateGlPrimitive(uint64_t prim) {
 return prim == kM42PrimitiveLineLoop || prim == kM42PrimitiveTriangleFan;
}

static inline void m42FillStaticFanU16(uint16_t *dst, uint32_t maxVerts) {
 if (!dst || maxVerts < 3u) return;
 size_t at = 0u;
 for (uint32_t i = 1u; i + 1u < maxVerts; ++i) {
  dst[at++] = 0u;
  dst[at++] = (uint16_t)i;
  dst[at++] = (uint16_t)(i + 1u);
 }
}

static inline bool m42BuildUnindexedFanU32(uint32_t vertexCount, uint32_t vertexOffset,
                                           std::vector<uint32_t> &out) {
 out.clear();
 if (vertexCount < 3u || vertexCount > kM42MaxExpandedVerts) return false;
 const size_t tris = (size_t)(vertexCount - 2u);
 out.reserve(tris * 3u);
 for (uint32_t i = 1u; i + 1u < vertexCount; ++i) {
  out.push_back(vertexOffset);
  out.push_back(vertexOffset + i);
  out.push_back(vertexOffset + i + 1u);
 }
 return !out.empty();
}

static inline bool m42BuildUnindexedLineLoopU32(uint32_t vertexCount, uint32_t vertexOffset,
                                                std::vector<uint32_t> &out) {
 out.clear();
 if (vertexCount < 2u || vertexCount > kM42MaxExpandedVerts) return false;
 out.reserve((size_t)vertexCount + 1u);
 for (uint32_t i = 0u; i < vertexCount; ++i) out.push_back(vertexOffset + i);
 out.push_back(vertexOffset);
 return !out.empty();
}

// Expands an indexed GL_LINE_LOOP (5) or GL_TRIANGLE_FAN (6) index buffer into uint32_t indices
// for MTLPrimitiveTypeLineStrip (2) or MTLPrimitiveTypeTriangle (3), honoring ES 3.0 primitive
// restart (0xFFFF for U16, 0xFFFFFFFF for U32). Returns false on OOB/invalid input; returns true
// with empty `out` when degenerate (<2 / <3 vertices per run).
static inline bool m42ExpandIndexedGlPrimitive(uint64_t prim, bool isU32,
                                               const void *bufBase, size_t bufLen,
                                               size_t byteOffset, uint32_t indexCount,
                                               std::vector<uint32_t> &out,
                                               uint64_t *outMtlPrim) {
 out.clear();
 if (!outMtlPrim || !m42IsPrivateGlPrimitive(prim)) return false;
 *outMtlPrim = (prim == kM42PrimitiveTriangleFan) ? 3ull /* Triangle */ : 2ull /* LineStrip */;
 if (indexCount == 0u) return true;
 if (indexCount > kM42MaxExpandedVerts) return false;
 const size_t elemBytes = isU32 ? 4u : 2u;
 if (!bufBase || byteOffset > bufLen || (size_t)indexCount > (bufLen - byteOffset) / elemBytes)
  return false;
 const uint8_t *p = static_cast<const uint8_t *>(bufBase) + byteOffset;
 const uint32_t restart = isU32 ? 0xffffffffu : 0xffffu;
 auto readIdx = [&](uint32_t k) -> uint32_t {
  if (isU32) {
   uint32_t v = 0u;
   memcpy(&v, p + (size_t)k * 4u, 4u);
   return v;
  }
  uint16_t v = 0u;
  memcpy(&v, p + (size_t)k * 2u, 2u);
  return (uint32_t)v;
 };
 if (prim == kM42PrimitiveTriangleFan) {
  out.reserve(indexCount >= 3u ? (size_t)(indexCount - 2u) * 3u : 0u);
  bool havePivot = false;
  uint32_t pivot = 0u;
  bool havePrev = false;
  uint32_t prev = 0u;
  for (uint32_t k = 0u; k < indexCount; ++k) {
   const uint32_t idx = readIdx(k);
   if (idx == restart) { havePivot = false; havePrev = false; continue; }
   if (!havePivot) { pivot = idx; havePivot = true; }
   else if (!havePrev) { prev = idx; havePrev = true; }
   else {
    out.push_back(pivot);
    out.push_back(prev);
    out.push_back(idx);
    prev = idx;
   }
  }
 } else {
  out.reserve((size_t)indexCount + 4u);
  bool inRun = false;
  uint32_t runFirst = 0u;
  uint32_t runLen = 0u;
  bool emittedAny = false;
  auto flushRun = [&]() {
   if (inRun && runLen >= 2u) {
    out.push_back(runFirst);
    emittedAny = true;
   } else if (inRun && runLen == 1u) {
    out.pop_back();
    if (emittedAny && !out.empty() && out.back() == 0xffffffffu) out.pop_back();
   }
   inRun = false;
   runLen = 0u;
  };
  for (uint32_t k = 0u; k < indexCount; ++k) {
   const uint32_t idx = readIdx(k);
   if (idx == restart) { flushRun(); continue; }
   if (!inRun) {
    if (emittedAny) out.push_back(0xffffffffu);
    runFirst = idx;
    inRun = true;
    runLen = 1u;
    out.push_back(idx);
   } else {
    out.push_back(idx);
    runLen++;
   }
  }
  flushRun();
 }
 return true;
}
"""


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], capture: bool = False, timeout: int = 180) -> str:
    print(f"[RUN] {' '.join(cmd)}", flush=True)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        print(f"[FAIL] rc={r.returncode}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}", file=sys.stderr)
        sys.exit(r.returncode)
    if not capture and r.stdout.strip():
        print(r.stdout.strip(), flush=True)
    return r.stdout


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
    # 1. Insert M42-1 pure helpers + static fan index buffer helper right before drawPrimitives:
    anchor_draw = """- (void)drawPrimitives:(MTLPrimitiveType)t vertexStart:(NSUInteger)s vertexCount:(NSUInteger)n instanceCount:(NSUInteger)i baseInstance:(NSUInteger)b {
 MetalTimeScope mtlScope;
 if([self skipDraw])return;"""

    helper_block = (
        M42_PURE_HELPERS
        + """
static id<MTLBuffer> m42StaticFanIndexBuffer(void) {
 static id<MTLBuffer> buf = nil;
 static dispatch_once_t once;
 dispatch_once(&once, ^{
  if (!gDeviceObject) return;
  const size_t count = (size_t)(kM42StaticFanMaxVerts - 2u) * 3u;
  std::vector<uint16_t> idx(count);
  m42FillStaticFanU16(idx.data(), kM42StaticFanMaxVerts);
  buf = [gDeviceObject newBufferWithBytes:idx.data() length:count * sizeof(uint16_t) options:MTLResourceStorageModeShared];
 });
 return buf;
}
"""
    )

    # Put pure C++ helpers at file scope right before @implementation NBEncoder (or right after m36ShouldStripWriteSwizzle!)
    src = replace_once(
        src,
        "static inline bool m36ShouldStripWriteSwizzle(",
        M42_PURE_HELPERS + "\nstatic inline bool m36ShouldStripWriteSwizzle(",
        "M42-1a insert pure helpers",
    )

    # Insert m42StaticFanIndexBuffer right before @implementation NBEncoder (after gDeviceObject is declared)
    src = replace_once(
        src,
        "@implementation NBEncoder",
        """static id<MTLBuffer> m42StaticFanIndexBuffer(void) {
 static id<MTLBuffer> buf = nil;
 static dispatch_once_t once;
 dispatch_once(&once, ^{
  if (!gDeviceObject) return;
  const size_t count = (size_t)(kM42StaticFanMaxVerts - 2u) * 3u;
  std::vector<uint16_t> idx(count);
  m42FillStaticFanU16(idx.data(), kM42StaticFanMaxVerts);
  buf = [gDeviceObject newBufferWithBytes:idx.data() length:count * sizeof(uint16_t) options:MTLResourceStorageModeShared];
 });
 return buf;
}
@implementation NBEncoder""",
        "M42-1b m42StaticFanIndexBuffer helper",
    )

    # 2. Lower private primitive 5 (GL_LINE_LOOP) and 6 (GL_TRIANGLE_FAN) in drawPrimitives:
    src = replace_once(
        src,
        anchor_draw,
        """- (void)drawPrimitives:(MTLPrimitiveType)t vertexStart:(NSUInteger)s vertexCount:(NSUInteger)n instanceCount:(NSUInteger)i baseInstance:(NSUInteger)b {
 if (m42IsPrivateGlPrimitive((uint64_t)t)) {
  if ((uint64_t)t == kM42PrimitiveTriangleFan) {
   if (n < 3) return;
   if (n <= kM42StaticFanMaxVerts && s <= (NSUInteger)INT32_MAX) {
    id<MTLBuffer> fanBuf = m42StaticFanIndexBuffer();
    if (fanBuf) {
     [self drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:(n - 2) * 3 indexType:MTLIndexTypeUInt16
                     indexBuffer:fanBuf indexBufferOffset:0 instanceCount:i baseVertex:(NSInteger)s baseInstance:b];
     return;
    }
   }
   std::vector<uint32_t> idx;
   const uint32_t baseOff = (s <= (NSUInteger)INT32_MAX) ? 0u : (uint32_t)s;
   const NSInteger baseVert = (s <= (NSUInteger)INT32_MAX) ? (NSInteger)s : 0;
   if (!m42BuildUnindexedFanU32((uint32_t)n, baseOff, idx) || !gDeviceObject) return;
   id<MTLBuffer> tmp = [gDeviceObject newBufferWithBytes:idx.data() length:idx.size() * sizeof(uint32_t) options:MTLResourceStorageModeShared];
   if (!tmp) { [self.commandBuffer refuse:@"drawPrimitives: failed to allocate triangle-fan index buffer"]; return; }
   [self drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:idx.size() indexType:MTLIndexTypeUInt32
                   indexBuffer:tmp indexBufferOffset:0 instanceCount:i baseVertex:baseVert baseInstance:b];
   return;
  } else {
   if (n < 2) return;
   std::vector<uint32_t> idx;
   const uint32_t baseOff = (s <= (NSUInteger)INT32_MAX) ? 0u : (uint32_t)s;
   const NSInteger baseVert = (s <= (NSUInteger)INT32_MAX) ? (NSInteger)s : 0;
   if (!m42BuildUnindexedLineLoopU32((uint32_t)n, baseOff, idx) || !gDeviceObject) return;
   id<MTLBuffer> tmp = [gDeviceObject newBufferWithBytes:idx.data() length:idx.size() * sizeof(uint32_t) options:MTLResourceStorageModeShared];
   if (!tmp) { [self.commandBuffer refuse:@"drawPrimitives: failed to allocate line-loop index buffer"]; return; }
   [self drawIndexedPrimitives:MTLPrimitiveTypeLineStrip indexCount:idx.size() indexType:MTLIndexTypeUInt32
                   indexBuffer:tmp indexBufferOffset:0 instanceCount:i baseVertex:baseVert baseInstance:b];
   return;
  }
 }
 MetalTimeScope mtlScope;
 if([self skipDraw])return;""",
        "M42-1c drawPrimitives lowering",
    )

    # 3. Lower private primitive 5 (GL_LINE_LOOP) and 6 (GL_TRIANGLE_FAN) in drawIndexedPrimitives:
    anchor_indexed = """- (void)drawIndexedPrimitives:(MTLPrimitiveType)t indexCount:(NSUInteger)n indexType:(MTLIndexType)k indexBuffer:(id<MTLBuffer>)b indexBufferOffset:(NSUInteger)o
                instanceCount:(NSUInteger)i baseVertex:(NSInteger)v baseInstance:(NSUInteger)bi {
 MetalTimeScope mtlScope;
 if(![(id)b isKindOfClass:[NBBuffer class]]){[self.commandBuffer refuse:@"foreign index buffer"];return;}"""

    src = replace_once(
        src,
        anchor_indexed,
        """- (void)drawIndexedPrimitives:(MTLPrimitiveType)t indexCount:(NSUInteger)n indexType:(MTLIndexType)k indexBuffer:(id<MTLBuffer>)b indexBufferOffset:(NSUInteger)o
                instanceCount:(NSUInteger)i baseVertex:(NSInteger)v baseInstance:(NSUInteger)bi {
 if (m42IsPrivateGlPrimitive((uint64_t)t)) {
  if (![(id)b isKindOfClass:[NBBuffer class]]) { [self.commandBuffer refuse:@"foreign index buffer"]; return; }
  std::vector<uint32_t> expanded;
  uint64_t mtlPrim = (uint64_t)MTLPrimitiveTypeTriangle;
  if (!m42ExpandIndexedGlPrimitive((uint64_t)t, k == MTLIndexTypeUInt32, b.contents, (size_t)b.length,
                                   (size_t)o, (uint32_t)n, expanded, &mtlPrim)) {
   [self.commandBuffer refuse:@"drawIndexedPrimitives: invalid private GL primitive index buffer"];
   return;
  }
  if (expanded.empty()) return;
  if (!gDeviceObject) return;
  id<MTLBuffer> tmp = [gDeviceObject newBufferWithBytes:expanded.data() length:expanded.size() * sizeof(uint32_t) options:MTLResourceStorageModeShared];
  if (!tmp) { [self.commandBuffer refuse:@"drawIndexedPrimitives: failed to allocate expanded GL index buffer"]; return; }
  [self drawIndexedPrimitives:(MTLPrimitiveType)mtlPrim indexCount:expanded.size() indexType:MTLIndexTypeUInt32
                  indexBuffer:tmp indexBufferOffset:0 instanceCount:i baseVertex:v baseInstance:bi];
  return;
 }
 MetalTimeScope mtlScope;
 if(![(id)b isKindOfClass:[NBBuffer class]]){[self.commandBuffer refuse:@"foreign index buffer"];return;}""",
        "M42-1d drawIndexedPrimitives lowering",
    )
    return src


def patch_plugin(src: str) -> str:
    src = replace_once(src, EXPECTED_G41_COMP, EXPECTED_G42_COMP, "M42-2 component ID")
    src = replace_once(src, "+G41-v59", "+G41-v59+G42-v59", "M42-2 banner")
    return src


def main() -> int:
    assert BRIDGE_A_G41.is_file(), f"Missing frozen gpu41 staticlib: {BRIDGE_A_G41}"
    assert PRIMELIST_G41.is_file(), f"Missing gpu41 primelist: {PRIMELIST_G41}"

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)

    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"
    pl_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    SNAP_DIR.mkdir(parents=True, exist_ok=True)
    fe_snap = SNAP_DIR / "NativeBridgeMetalFrontend.mm"
    pl_snap = SNAP_DIR / "g1-RedwoodMetalPlugin.mm"
    for dst, snap in ((fe_mm, fe_snap), (pl_mm, pl_snap)):
        if not snap.is_file():
            shutil.copy2(dst, snap)
        else:
            dst.write_text(snap.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")

    fe_mm.write_text(patch_frontend(fe_mm.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
    pl_mm.write_text(patch_plugin(pl_mm.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")

    emit_unified_diff(fe_snap, fe_mm, "AdrenoMetal/NativeBridgeMetalFrontend.mm", OUT_FE_PATCH)
    emit_unified_diff(pl_snap, pl_mm, "g1-RedwoodMetalPlugin.mm", OUT_PL_PATCH)

    BP_DIR.mkdir(parents=True, exist_ok=True)
    primelist_path = BP_DIR / "nx789j_ios26_g42.primelist"
    shutil.copy2(PRIMELIST_G41, primelist_path)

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
    run(common_flags + ["-c", str(fe_mm), "-o", str(fe_o)], timeout=180)
    run(common_flags + ["-c", str(pl_mm), "-o", str(pl_o)], timeout=180)

    bundle_bin = BP_DIR / "RedwoodMetal"
    run(
        [
            CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(RO_SDK), f"--ld-path={LD64}",
            "-bundle", "-fstack-protector-strong",
            str(RO_PM4_O), str(fe_o), str(pl_o), str(BRIDGE_A_G41),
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
    assert "arm64e" in ft, ft
    deps = run([OTOOL, "-L", str(OUT_BIN)], capture=True, timeout=30)
    for line in deps.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Non-system dep: {dep}"
    raw = OUT_BIN.read_bytes()
    for m in (
        b"+G41-v59+G42-v59",
        EXPECTED_G41_RID.encode("ascii"),
        EXPECTED_G42_COMP.encode("ascii"),
        b"drawPrimitives: failed to allocate triangle-fan index buffer",
        b"drawIndexedPrimitives: invalid private GL primitive index buffer",
    ):
        assert m in raw, f"Missing marker {m!r}"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for k, expected in preserved.items():
        assert sha256_file(OUT_DIR / k) == expected, f"Modified {k}!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"Runtime ID = {EXPECTED_G41_RID} (frozen from gpu41 -> ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu42 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU42_V59_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
