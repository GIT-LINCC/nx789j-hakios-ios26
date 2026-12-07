#!/usr/bin/env python3
"""v58 Wave 11 builder for RedwoodMetal_gpu24 (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of live-verified `RedwoodMetal_gpu23` (`v58-wave7`: -26.9% real-HW
commit-to-complete latency `3135us -> 2292us`, +16.84% GMEM `25.21% -> 42.05%`, 0 faults,
0 crashes!), preserving the exact frozen `metal2vulkan` 6-file baseline
(`NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb` -> ZERO cold `gpu-prime`, ZERO new boot-args!):

  - M24-1 (`NBEncoder` 4/4 remaining hot sites -> 100% zero-`_Block_copy`):
      * `declareResource:usage:stages:`, `useHeap:stages:`, `barrierAfter:before:`, and
        `fence:stages:update:` (adding `[_commandBuffer own:fence]` for lifetime safety)
        migrated from `ENCODE(...)` heap `_Block_copy` to trivially-destructible `encodeLaterPinned`.
  - M24-2 (`NBRenderEncoder` 14/14 remaining sites -> ZERO `ENCODE(...)` left in Render/Compute/Blit!):
      * `setViewports:count:` and `setScissorRects:count:` use exact `EncodeBatch::allocData(...)`
        inline bump-copy on the hot `!diagOn()` path (zero heap malloc, zero unused-slot copy).
      * `setDepthBias:slopeScale:clamp:`, `setLineWidth:`, `setVisibilityResultMode:offset:`,
        `setThreadgroupMemoryLength:offset:atIndex:`, `dispatchThreadsPerTile:` (x2),
        `setStencilReferenceValue:` (x2), `setBlendColorRed:green:blue:alpha:`,
        `setTessellationFactorBuffer:offset:instanceStride:`, `setTessellationFactorScale:`, and
        `patches:...` (drawPatches) all migrated to trivially-destructible `encodeLaterPinned`.
  - M24-3 (`NBCommandBuffer::event:value:signal:` + Banner):
      * `encodeSignalEvent:` / `encodeWaitForEvent:` (`event:value:signal:`) pins `[self own:event]`
        and uses `encodeLaterPinned`.
      * Updates plugin banner to `+G22-v58+G23-v58+PR86+G24-v58` (129-entry `__DATA,__primelist`).

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu23 or Turnip *_gpu1..gpu19).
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
BP_DIR = WORK_ROOT / "build-plugin-g24-v58"
PRE_G18_DIR = ROOT / ".g18_metal_pre"
PRE_G24_DIR = ROOT / ".g24_metal_pre"
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu24"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu24.a"
PRIMELIST_G22 = WORK_ROOT / "build-plugin-g22-v58/nx789j_ios26_g22.primelist"
IMPELLER_CHECK_DIR = ROOT / "impeller_metallib_check/checker"
WAVEA_CHECK_DIR = ROOT / "wavea_check"

PATCH_G24_AM_OUT = OUT_DIR / "g24-v58-adrenometal.patch"
PATCH_G24_PLUGIN_OUT = OUT_DIR / "g24-v58-plugin.patch"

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

COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g24-v58"
EXPECTED_GPU17_RID = "f8fcb6abbe64cdd789acdc1de82d16fb"

FROZEN_M2V_FILES = [
    "crates/metal2vulkan-runtime/src/command.rs",
    "crates/metal2vulkan-runtime/src/render.rs",
    "crates/metal2vulkan-runtime/src/render_encoder.rs",
    "crates/metal2vulkan-runtime/src/tests/command.rs",
    "crates/metal2vulkan-runtime/src/tests/indirect.rs",
    "crates/metal2vulkan-runtime/src/tests/mod.rs",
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
    assert PRE_G18_DIR.is_dir(), f"Missing frozen g18 m2v snapshots at {PRE_G18_DIR}"
    for rel in FROZEN_M2V_FILES:
        snap = PRE_G18_DIR / f"m2v__{rel.replace('/', '__')}"
        dst = M2V_DIR / rel
        assert snap.is_file(), f"Missing frozen m2v snapshot: {snap}"
        write_if_changed(dst, snap.read_text(encoding="utf-8"))

    PRE_G24_DIR.mkdir(parents=True, exist_ok=True)
    fe_snap = PRE_G24_DIR / "am" / "NativeBridgeMetalFrontend.mm"
    fe_dst = AM_DIR / "NativeBridgeMetalFrontend.mm"
    assert fe_dst.is_file(), f"Missing AdrenoMetal frontend: {fe_dst}"
    if not fe_snap.is_file():
        fe_snap.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(fe_dst, fe_snap)
    else:
        write_if_changed(fe_dst, fe_snap.read_text(encoding="utf-8"))

    pl_snap = PRE_G24_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm"
    pl_dst = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    if not pl_snap.is_file():
        pl_snap.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(pl_dst, pl_snap)
    else:
        write_if_changed(pl_dst, pl_snap.read_text(encoding="utf-8"))
    print("Verified 6 frozen m2v files (exact gpu17..gpu23 NMB_RUNTIME_ID) & prepared .g24_metal_pre", flush=True)


def patch_frontend_mm(text: str) -> str:
    # ==================== M24-1: NBEncoder 4/4 remaining hot sites ====================
    text = replace_once(
        text,
        """ NBBuffer *buffer=[(id)resource isKindOfClass:[NBBuffer class]]?(NBBuffer *)resource:nil;
 NBTexture *texture=[(id)resource isKindOfClass:[NBTexture class]]?(NBTexture *)resource:nil;
 ENCODE([self check:nmb_encoder_use_resource(self.handle,buffer.handle,texture.handle,usage,stages) what:"useResource"]);
}""",
        """ NBBuffer *buffer=[(id)resource isKindOfClass:[NBBuffer class]]?(NBBuffer *)resource:nil;
 NBTexture *texture=[(id)resource isKindOfClass:[NBTexture class]]?(NBTexture *)resource:nil;
 __unsafe_unretained NBEncoder *enc=self;
 NmbBuffer *bHandle=buffer?buffer.handle:nullptr;
 NmbTexture *tHandle=texture?texture.handle:nullptr;
 encodeLaterPinned(enc,[enc,bHandle,tHandle,usage,stages]{
  encCheck(enc,nmb_encoder_use_resource(enc->_handle,bHandle,tHandle,usage,stages),"useResource");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M24-1 NBEncoder declareResource",
    )

    text = replace_once(
        text,
        """ [self.commandBuffer own:heap];
 ENCODE([self check:nmb_encoder_use_heap(self.handle,self.commandBuffer.handle,[(NBHeap *)heap handle],stages) what:"useHeap"]);
}""",
        """ [self.commandBuffer own:heap];
 __unsafe_unretained NBEncoder *enc=self;
 NmbCommandBuffer *cbHandle=self.commandBuffer.handle;
 NmbHeap *hHandle=[(NBHeap *)heap handle];
 encodeLaterPinned(enc,[enc,cbHandle,hHandle,stages]{
  encCheck(enc,nmb_encoder_use_heap(enc->_handle,cbHandle,hHandle,stages),"useHeap");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M24-1 NBEncoder useHeap",
    )

    text = replace_once(
        text,
        """- (void)barrierAfter:(MTLRenderStages)after before:(MTLRenderStages)before {
 ENCODE([self check:nmb_encoder_memory_barrier(self.handle,after,before) what:"memoryBarrier"]);
}""",
        """- (void)barrierAfter:(MTLRenderStages)after before:(MTLRenderStages)before {
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,after,before]{
  encCheck(enc,nmb_encoder_memory_barrier(enc->_handle,after,before),"memoryBarrier");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M24-1 NBEncoder barrierAfter",
    )

    text = replace_once(
        text,
        """- (void)fence:(id<MTLFence>)fence stages:(uint64_t)stages update:(bool)update {
 if(![(id)fence isKindOfClass:[NBFence class]]){[_commandBuffer refuse:@"foreign fence"];return;}
 ENCODE(NmbFence *handle=[(NBFence *)fence handle];
        [self check:update?nmb_encoder_update_fence(self->_handle,handle,stages):nmb_encoder_wait_fence(self->_handle,handle,stages)
               what:update?"updateFence":"waitForFence"]);
}""",
        """- (void)fence:(id<MTLFence>)fence stages:(uint64_t)stages update:(bool)update {
 if(![(id)fence isKindOfClass:[NBFence class]]){[_commandBuffer refuse:@"foreign fence"];return;}
 [_commandBuffer own:fence];
 __unsafe_unretained NBEncoder *enc=self;
 NmbFence *fHandle=[(NBFence *)fence handle];
 encodeLaterPinned(enc,[enc,fHandle,stages,update]{
  encCheck(enc,update?nmb_encoder_update_fence(enc->_handle,fHandle,stages):nmb_encoder_wait_fence(enc->_handle,fHandle,stages),
           update?"updateFence":"waitForFence");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M24-1 NBEncoder fence",
    )

    # ==================== M24-2: NBRenderEncoder 14/14 remaining sites ====================
    text = replace_once(
        text,
        """ for(NSUInteger i=0;i<count;i++) {
  double *dst=values.data()+i*6;
  dst[0]=v[i].originX;dst[1]=v[i].originY;dst[2]=v[i].width;dst[3]=v[i].height;dst[4]=v[i].znear;dst[5]=v[i].zfar;
 }
 ENCODE([self check:nmb_render_set_viewports(self.handle,values.data(),count) what:"setViewports"]);
}""",
        """ for(NSUInteger i=0;i<count;i++) {
  double *dst=values.data()+i*6;
  dst[0]=v[i].originX;dst[1]=v[i].originY;dst[2]=v[i].width;dst[3]=v[i].height;dst[4]=v[i].znear;dst[5]=v[i].zfar;
 }
 if(!gEncodeThread || onEncodeQueue()){encCheck(self,nmb_render_set_viewports(_handle,values.data(),count),"setViewports");return;}
 if(__builtin_expect(!diagOn(),1)) {
  EncodeBatch *b=ensureBatch();
  b->pin(self);
  const double *copied=(const double *)b->allocData(values.data(),count*6*sizeof(double));
  __unsafe_unretained NBEncoder *enc=self;
  b->add([enc,copied,count]{
   encCheck(enc,nmb_render_set_viewports(enc->_handle,copied,count),"setViewports");
  });
  if(b->count>=128)encodeFlush();
  return;
 }
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,values,count]{
  encCheck(enc,nmb_render_set_viewports(enc->_handle,values.data(),count),"setViewports");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M24-2 NBRenderEncoder setViewports",
    )

    text = replace_once(
        text,
        """ for(NSUInteger i=0;i<count;i++) {
  uint64_t *dst=values.data()+i*4;
  dst[0]=r[i].x;dst[1]=r[i].y;dst[2]=r[i].width;dst[3]=r[i].height;
 }
 ENCODE([self check:nmb_render_set_scissors(self.handle,values.data(),count) what:"setScissorRects"]);
}""",
        """ for(NSUInteger i=0;i<count;i++) {
  uint64_t *dst=values.data()+i*4;
  dst[0]=r[i].x;dst[1]=r[i].y;dst[2]=r[i].width;dst[3]=r[i].height;
 }
 if(!gEncodeThread || onEncodeQueue()){encCheck(self,nmb_render_set_scissors(_handle,values.data(),count),"setScissorRects");return;}
 if(__builtin_expect(!diagOn(),1)) {
  EncodeBatch *b=ensureBatch();
  b->pin(self);
  const uint64_t *copied=(const uint64_t *)b->allocData(values.data(),count*4*sizeof(uint64_t));
  __unsafe_unretained NBEncoder *enc=self;
  b->add([enc,copied,count]{
   encCheck(enc,nmb_render_set_scissors(enc->_handle,copied,count),"setScissorRects");
  });
  if(b->count>=128)encodeFlush();
  return;
 }
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,values,count]{
  encCheck(enc,nmb_render_set_scissors(enc->_handle,values.data(),count),"setScissorRects");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M24-2 NBRenderEncoder setScissorRects",
    )

    text = replace_once(
        text,
        """- (void)setDepthBias:(float)bias slopeScale:(float)slope clamp:(float)clamp {
 if(drawStatsOn())[self noteState:kDSOther key:UINT32_MAX object:nullptr value:0];ENCODE([self check:nmb_render_set_depth_bias(self.handle,bias,slope,clamp) what:"setDepthBias"]);
}
- (void)setLineWidth:(float)width {ENCODE([self check:nmb_render_set_line_width(self.handle,width) what:"setLineWidth"]);}""",
        """- (void)setDepthBias:(float)bias slopeScale:(float)slope clamp:(float)clamp {
 if(drawStatsOn())[self noteState:kDSOther key:UINT32_MAX object:nullptr value:0];
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,bias,slope,clamp]{
  encCheck(enc,nmb_render_set_depth_bias(enc->_handle,bias,slope,clamp),"setDepthBias");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
- (void)setLineWidth:(float)width {
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,width]{
  encCheck(enc,nmb_render_set_line_width(enc->_handle,width),"setLineWidth");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M24-2 NBRenderEncoder setDepthBias + setLineWidth",
    )

    text = replace_once(
        text,
        """- (void)setVisibilityResultMode:(MTLVisibilityResultMode)mode offset:(NSUInteger)offset {
 ENCODE([self check:nmb_render_set_visibility_mode(self.handle,mode,offset) what:"setVisibilityResultMode"]);
}""",
        """- (void)setVisibilityResultMode:(MTLVisibilityResultMode)mode offset:(NSUInteger)offset {
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,mode,offset]{
  encCheck(enc,nmb_render_set_visibility_mode(enc->_handle,mode,offset),"setVisibilityResultMode");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M24-2 NBRenderEncoder setVisibilityResultMode",
    )

    text = replace_once(
        text,
        """- (void)setThreadgroupMemoryLength:(NSUInteger)length offset:(NSUInteger)offset atIndex:(NSUInteger)index {
 ENCODE([self check:nmb_render_set_threadgroup_memory_length(self.handle,length,offset,(uint32_t)index) what:"setThreadgroupMemoryLength"]);
}
- (void)dispatchThreadsPerTile:(MTLSize)size {
 const uint64_t threads[3]={size.width,size.height,size.depth};gTileDispatches++;
 ENCODE([self check:nmb_render_dispatch_threads_per_tile(self.handle,threads) what:"dispatchThreadsPerTile"]);
}
- (void)dispatchThreadsPerTile:(MTLSize)size inRegion:(MTLRegion)region {
 const uint64_t threads[3]={size.width,size.height,size.depth};
 const uint64_t words[6]={region.origin.x,region.origin.y,region.origin.z,region.size.width,region.size.height,region.size.depth};gTileDispatches++;
 ENCODE([self check:nmb_render_dispatch_threads_per_tile_in_region(self.handle,threads,words) what:"dispatchThreadsPerTile"]);
}
- (void)setStencilReferenceValue:(uint32_t)v {if(drawStatsOn())[self noteState:kDSOther key:UINT32_MAX object:nullptr value:0];ENCODE([self check:nmb_render_set_stencil_reference(self.handle,v,v) what:"setStencilReferenceValue"]);}
- (void)setStencilFrontReferenceValue:(uint32_t)f backReferenceValue:(uint32_t)b {
 if(drawStatsOn())[self noteState:kDSOther key:UINT32_MAX object:nullptr value:0];ENCODE([self check:nmb_render_set_stencil_reference(self.handle,f,b) what:"setStencilReferenceValues"]);
}
- (void)setBlendColorRed:(float)r green:(float)g blue:(float)b alpha:(float)a {
 const std::array<float,4> c={r,g,b,a};if(drawStatsOn())[self noteState:kDSOther key:UINT32_MAX object:nullptr value:0];ENCODE([self check:nmb_render_set_blend_color(self.handle,c.data()) what:"setBlendColor"]);
}""",
        """- (void)setThreadgroupMemoryLength:(NSUInteger)length offset:(NSUInteger)offset atIndex:(NSUInteger)index {
 __unsafe_unretained NBEncoder *enc=self;
 const uint32_t idx=(uint32_t)index;
 encodeLaterPinned(enc,[enc,length,offset,idx]{
  encCheck(enc,nmb_render_set_threadgroup_memory_length(enc->_handle,length,offset,idx),"setThreadgroupMemoryLength");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
- (void)dispatchThreadsPerTile:(MTLSize)size {
 const std::array<uint64_t,3> threads={size.width,size.height,size.depth};gTileDispatches++;
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,threads]{
  encCheck(enc,nmb_render_dispatch_threads_per_tile(enc->_handle,threads.data()),"dispatchThreadsPerTile");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
- (void)dispatchThreadsPerTile:(MTLSize)size inRegion:(MTLRegion)region {
 const std::array<uint64_t,3> threads={size.width,size.height,size.depth};
 const std::array<uint64_t,6> words={region.origin.x,region.origin.y,region.origin.z,region.size.width,region.size.height,region.size.depth};gTileDispatches++;
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,threads,words]{
  encCheck(enc,nmb_render_dispatch_threads_per_tile_in_region(enc->_handle,threads.data(),words.data()),"dispatchThreadsPerTile");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
- (void)setStencilReferenceValue:(uint32_t)v {
 if(drawStatsOn())[self noteState:kDSOther key:UINT32_MAX object:nullptr value:0];
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,v]{
  encCheck(enc,nmb_render_set_stencil_reference(enc->_handle,v,v),"setStencilReferenceValue");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
- (void)setStencilFrontReferenceValue:(uint32_t)f backReferenceValue:(uint32_t)b {
 if(drawStatsOn())[self noteState:kDSOther key:UINT32_MAX object:nullptr value:0];
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,f,b]{
  encCheck(enc,nmb_render_set_stencil_reference(enc->_handle,f,b),"setStencilReferenceValues");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
- (void)setBlendColorRed:(float)r green:(float)g blue:(float)b alpha:(float)a {
 const std::array<float,4> c={r,g,b,a};
 if(drawStatsOn())[self noteState:kDSOther key:UINT32_MAX object:nullptr value:0];
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,c]{
  encCheck(enc,nmb_render_set_blend_color(enc->_handle,c.data()),"setBlendColor");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M24-2 NBRenderEncoder tile + stencil + blendColor",
    )

    text = replace_once(
        text,
        """- (void)setTessellationFactorBuffer:(id<MTLBuffer>)b offset:(NSUInteger)o instanceStride:(NSUInteger)stride {
 if(![self own:b what:@"tessellation factor buffer"])return;
 ENCODE([self check:nmb_render_set_tessellation_factor_buffer(self.handle,b?[(NBBuffer *)b handle]:nullptr,o,stride) what:"setTessellationFactorBuffer"]);
}
- (void)setTessellationFactorScale:(float)scale {
 ENCODE([self check:nmb_render_set_tessellation_factor_scale(self.handle,scale) what:"setTessellationFactorScale"]);
}
- (void)patches:(NSUInteger)points start:(NSUInteger)start count:(NSUInteger)count patchIndex:(id<MTLBuffer>)pi offset:(NSUInteger)po
          points:(id<MTLBuffer>)ci offset:(NSUInteger)co instances:(NSUInteger)instances base:(NSUInteger)base indirect:(id<MTLBuffer>)ib offset:(NSUInteger)io {
 if(![self own:pi what:@"patch index buffer"] || ![self own:ci what:@"control point index buffer"] || ![self own:ib what:@"indirect buffer"])return;
 if([self skipDraw])return;
 gDraws++;self.commandBuffer->encodedWork.draws++;if(drawStatsOn())[self noteDraw];[self noteDrawArea];
 if(dumpMaybe(self.commandBuffer))[self dumpDraw:[NSString stringWithFormat:@"patches %lu start %lu count %lu instances %lu base %lu%@",(unsigned long)points,(unsigned long)start,
                 (unsigned long)count,(unsigned long)instances,(unsigned long)base,ib?@" indirect":@""]];
 ENCODE([self check:nmb_render_draw_patches(self.handle,(uint32_t)points,(uint32_t)start,(uint32_t)count,pi?[(NBBuffer *)pi handle]:nullptr,po,
     ci?[(NBBuffer *)ci handle]:nullptr,co,(uint32_t)instances,(uint32_t)base,ib?[(NBBuffer *)ib handle]:nullptr,io) what:"drawPatches"]);
}""",
        """- (void)setTessellationFactorBuffer:(id<MTLBuffer>)b offset:(NSUInteger)o instanceStride:(NSUInteger)stride {
 if(![self own:b what:@"tessellation factor buffer"])return;
 __unsafe_unretained NBEncoder *enc=self;
 NmbBuffer *bHandle=b?[(NBBuffer *)b handle]:nullptr;
 encodeLaterPinned(enc,[enc,bHandle,o,stride]{
  encCheck(enc,nmb_render_set_tessellation_factor_buffer(enc->_handle,bHandle,o,stride),"setTessellationFactorBuffer");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
- (void)setTessellationFactorScale:(float)scale {
 __unsafe_unretained NBEncoder *enc=self;
 encodeLaterPinned(enc,[enc,scale]{
  encCheck(enc,nmb_render_set_tessellation_factor_scale(enc->_handle,scale),"setTessellationFactorScale");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
- (void)patches:(NSUInteger)points start:(NSUInteger)start count:(NSUInteger)count patchIndex:(id<MTLBuffer>)pi offset:(NSUInteger)po
          points:(id<MTLBuffer>)ci offset:(NSUInteger)co instances:(NSUInteger)instances base:(NSUInteger)base indirect:(id<MTLBuffer>)ib offset:(NSUInteger)io {
 if(![self own:pi what:@"patch index buffer"] || ![self own:ci what:@"control point index buffer"] || ![self own:ib what:@"indirect buffer"])return;
 if([self skipDraw])return;
 gDraws++;self.commandBuffer->encodedWork.draws++;if(drawStatsOn())[self noteDraw];[self noteDrawArea];
 if(dumpMaybe(self.commandBuffer))[self dumpDraw:[NSString stringWithFormat:@"patches %lu start %lu count %lu instances %lu base %lu%@",(unsigned long)points,(unsigned long)start,
                 (unsigned long)count,(unsigned long)instances,(unsigned long)base,ib?@" indirect":@""]];
 __unsafe_unretained NBEncoder *enc=self;
 const uint32_t pts=(uint32_t)points,st=(uint32_t)start,cnt=(uint32_t)count,inst=(uint32_t)instances,baseIdx=(uint32_t)base;
 NmbBuffer *piH=pi?[(NBBuffer *)pi handle]:nullptr,*ciH=ci?[(NBBuffer *)ci handle]:nullptr,*ibH=ib?[(NBBuffer *)ib handle]:nullptr;
 encodeLaterPinned(enc,[enc,pts,st,cnt,piH,po,ciH,co,inst,baseIdx,ibH,io]{
  encCheck(enc,nmb_render_draw_patches(enc->_handle,pts,st,cnt,piH,po,ciH,co,inst,baseIdx,ibH,io),"drawPatches");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M24-2 NBRenderEncoder tessellation + patches",
    )

    # ==================== M24-3: NBCommandBuffer::event:value:signal: ====================
    text = replace_once(
        text,
        """- (void)event:(id<MTLEvent>)event value:(uint64_t)value signal:(bool)signal {
 if(![(id)event isKindOfClass:[NBEvent class]]){[self refuse:@"foreign event"];return;}
 if(self.committed){[self refuse:@"event encoded after commit"];return;}
 ENCODE(NmbEvent *handle=[(NBEvent *)event handle];
        if(!(signal?nmb_command_buffer_signal_event(self->_handle,handle,value):nmb_command_buffer_wait_event(self->_handle,handle,value)))
         [self refuse:[NSString stringWithFormat:@"%s: %@",signal?"encodeSignalEvent":"encodeWaitForEvent",lastError()]]);
}""",
        """- (void)event:(id<MTLEvent>)event value:(uint64_t)value signal:(bool)signal {
 if(![(id)event isKindOfClass:[NBEvent class]]){[self refuse:@"foreign event"];return;}
 if(self.committed){[self refuse:@"event encoded after commit"];return;}
 [self own:event];
 __unsafe_unretained NBCommandBuffer *cb=self;
 NmbEvent *eHandle=[(NBEvent *)event handle];
 encodeLaterPinned(cb,[cb,eHandle,value,signal]{
  if(__builtin_expect(!(signal?nmb_command_buffer_signal_event(cb->_handle,eHandle,value):nmb_command_buffer_wait_event(cb->_handle,eHandle,value)),0))
   [cb refuse:[NSString stringWithFormat:@"%s: %@",signal?"encodeSignalEvent":"encodeWaitForEvent",lastError()]];
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M24-3 NBCommandBuffer event",
    )
    return text


def patch_plugin_mm(text: str) -> str:
    return replace_once(
        text,
        "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86",
        "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58",
        "M24-3 g1-RedwoodMetalPlugin.mm banner tag",
    )


def apply_g24_v58_patches() -> None:
    restore_and_prepare_snapshots()

    fe_snap = PRE_G24_DIR / "am" / "NativeBridgeMetalFrontend.mm"
    fe_dst = AM_DIR / "NativeBridgeMetalFrontend.mm"
    fe_old = fe_snap.read_text(encoding="utf-8")
    fe_new = patch_frontend_mm(fe_old)
    assert "\r" not in fe_new
    write_if_changed(fe_dst, fe_new)
    am_diff = "".join(difflib.unified_diff(
        fe_old.splitlines(keepends=True), fe_new.splitlines(keepends=True),
        fromfile="a/NativeBridgeMetalFrontend.mm", tofile="b/NativeBridgeMetalFrontend.mm", n=3,
    ))
    assert am_diff.strip(), "Empty diff for NativeBridgeMetalFrontend.mm"
    PATCH_G24_AM_OUT.write_text(am_diff, encoding="utf-8", newline="\n")
    assert b"\r" not in PATCH_G24_AM_OUT.read_bytes()
    print(f"Exported {PATCH_G24_AM_OUT} ({PATCH_G24_AM_OUT.stat().st_size:,} B)", flush=True)

    pl_snap = PRE_G24_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm"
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
    PATCH_G24_PLUGIN_OUT.write_text(pl_diff, encoding="utf-8", newline="\n")
    assert b"\r" not in PATCH_G24_PLUGIN_OUT.read_bytes()
    print(f"Exported {PATCH_G24_PLUGIN_OUT} ({PATCH_G24_PLUGIN_OUT.stat().st_size:,} B)", flush=True)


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

    print("=== [TEST 1/6] AdrenoMetal bridge host unit tests (45/45) ===", flush=True)
    out4 = run(
        [CARGO, "test", "-j2", "--offline", "--manifest-path", str(BB_DIR / "Cargo.toml"),
         "--lib", "--target-dir", str(HOST_TARGET_DIR)],
        env=env_unit, capture=True,
    )
    for line in out4.splitlines():
        if any(k in line for k in ("test result:", "owner_vec_pool_reuses", "mru_swap_keeps_active")):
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
            if "test result:" in line:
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

    print("=== [TEST 5/6] ALL 14 Host C++ ASan+UBSan suites (G24-v58 + G23..G1/G5) ===", flush=True)
    host_env = os.environ.copy()
    host_env["REDWOOD_GPU2_INC"] = str(WORK_ROOT)
    host_env["REDWOOD_LRU_HEADER_DIR"] = str(WORK_ROOT)
    for test_script, extra in (
        ("test_gpu_g24_v58_host.py", ["--check-source"]),
        ("test_gpu_g23_v58_host.py", ["--check-source"]),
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

    apply_g24_v58_patches()

    rid = compute_runtime_id()
    print(f"Runtime ID (v58 G24): {rid}", flush=True)
    assert rid == EXPECTED_GPU17_RID, f"Expected exact gpu17..gpu23 Runtime ID {EXPECTED_GPU17_RID}, got {rid}!"

    if not args.skip_tests:
        run_all_tests(rid)

    print("=== [TEST 6/6] arm64e PAC00 Cross-Build + Bundle Link + Binary Verification ===", flush=True)
    bridge_a = build_rust_ios_bridge(rid)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    assert PRIMELIST_G22.is_file(), f"Missing G22 tiered primelist: {PRIMELIST_G22}"
    primelist_path = BP_DIR / "nx789j_ios26_g24.primelist"
    shutil.copy2(PRIMELIST_G22, primelist_path)
    n_prime = len([ln for ln in primelist_path.read_text(encoding="utf-8").splitlines() if ln.strip()])
    assert n_prime == 129, f"Expected 129-entry tiered primelist, got {n_prime}"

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
    print(f"  __DATA,__primelist section OK ({n_prime} entries)")
    nm_out = run([NM, "-gU", str(OUT_BIN)], capture=True)
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out

    raw = OUT_BIN.read_bytes()
    for m in (
        b"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58",
        b"supportsPlacementSparse",
        b"supportsCounterSampling:",
        b"B24@0:8q16",
        b"system binary archive (foreign Apple format) opened empty",
        b"/System/Library/Frameworks/ImageIO.framework/archive.metallib",
        b"?/System/Library/PrivateFrameworks/Espresso.framework/default.metallib",
        b"opt-skip=%u",
        b"NATIVE_METAL_SURFACE_FLUSH",
        b"generateMipmapsForTexture: (pixel format %u, type %u, %u levels)",
        EXPECTED_GPU17_RID.encode("ascii"),
        COMPONENT_ID.encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu24"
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

    print(f"Runtime ID = {rid} (matches gpu17..gpu23 -> ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu24 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    for p in (PATCH_G24_AM_OUT, PATCH_G24_PLUGIN_OUT):
        print(f"SHA256 {p.name} = {sha256_file(p)} ({p.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU24_V58_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
