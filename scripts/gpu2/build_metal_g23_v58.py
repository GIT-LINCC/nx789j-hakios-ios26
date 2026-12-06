#!/usr/bin/env python3
"""v58 Wave 9 builder for RedwoodMetal_gpu23 (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of verified live-booted `RedwoodMetal_gpu22` (120 Hz, 0 crashes,
0 cold gpu-prime), preserving the exact frozen `metal2vulkan` 6-file baseline
(`NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb` -> ZERO cold `gpu-prime` for existing
primed caches, ZERO new boot-args!):

  - M23-1 (Upstream `unixnu/AdrenoMetal` PR #86 — Apple XR10 wide-color/HDR formats):
      * Carry GPU-owned Apple XR10 textures (`550, 552, 554, 555, 576, 577`) and
        render/tile pipelines on `MTLPixelFormatRGBA16Float` (115) across `NBTexture`
        (`xr10` property, `pixelFormat`, all 3 `newTextureViewWithPixelFormat:*` overloads),
        `renderDescriptor` color attachments, `NBHeap::textureWithDescriptor:offset:`,
        `heapTextureSizeAndAlignWithDescriptor:`, `newTextureWithDescriptor:`, and
        `newRenderPipelineStateWithTileDescriptor:`.
      * IOSurface-backed textures remain strictly untouched so scanout/window-server
        memory layout is never reinterpreted.
  - M23-2 (`NativeBridgeMetalFrontend.mm` — `NBBlitEncoder` 100% Zero-`_Block_copy`):
      * Convert all 6 `NBBlitEncoder` encoding methods (`copyFromBuffer:toBuffer:`,
        `fillBuffer:range:value:`, `copyFromTexture:toTexture:`,
        `copyFromBuffer:toTexture:options:`, `copyFromTexture:toBuffer:options:`,
        `generateMipmapsForTexture:`) from legacy `ENCODE(...)` heap `_Block_copy`
        closures to trivially-destructible `encodeLaterPinned` lambdas, plus lazy
        stack-buffer error formatting on `generateMipmapsForTexture:` (eliminating
        `NSString` + `std::string` + `_Block_copy` allocations on every mipmap pass!).
      * Completes 100% 3-class encoder pooling AND 100% zero-`_Block_copy` across
        `NBRenderEncoder`, `NBComputeEncoder`, and `NBBlitEncoder`.
  - M23-3 (`g1-RedwoodMetalPlugin.mm` Version Marker):
      * Update banner to `+G22-v58+G23-v58+PR86` while keeping the 129-entry tiered
        `__DATA,__primelist` intact.

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu22 or Turnip *_gpu1..gpu19).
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
BP_DIR = WORK_ROOT / "build-plugin-g23-v58"
PRE_G18_DIR = ROOT / ".g18_metal_pre"
PRE_G23_DIR = ROOT / ".g23_metal_pre"
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu23"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu23.a"
PRIMELIST_G22 = WORK_ROOT / "build-plugin-g22-v58/nx789j_ios26_g22.primelist"
IMPELLER_CHECK_DIR = ROOT / "impeller_metallib_check/checker"
WAVEA_CHECK_DIR = ROOT / "wavea_check"

PATCH_G23_AM_OUT = OUT_DIR / "g23-v58-adrenometal.patch"
PATCH_G23_PLUGIN_OUT = OUT_DIR / "g23-v58-plugin.patch"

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

COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g23-v58"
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
    # 1. Guarantee all 6 frozen metal2vulkan files match pristine gpu17 snapshot (exact NMB_RUNTIME_ID)
    assert PRE_G18_DIR.is_dir(), f"Missing frozen g18 m2v snapshots at {PRE_G18_DIR}"
    for rel in FROZEN_M2V_FILES:
        snap = PRE_G18_DIR / f"m2v__{rel.replace('/', '__')}"
        dst = M2V_DIR / rel
        assert snap.is_file(), f"Missing frozen m2v snapshot: {snap}"
        write_if_changed(dst, snap.read_text(encoding="utf-8"))

    # 2. Freeze pristine gpu22 state for G23 targets (idempotent on re-run)
    PRE_G23_DIR.mkdir(parents=True, exist_ok=True)
    fe_snap = PRE_G23_DIR / "am" / "NativeBridgeMetalFrontend.mm"
    fe_dst = AM_DIR / "NativeBridgeMetalFrontend.mm"
    assert fe_dst.is_file(), f"Missing AdrenoMetal frontend: {fe_dst}"
    if not fe_snap.is_file():
        fe_snap.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(fe_dst, fe_snap)
    else:
        write_if_changed(fe_dst, fe_snap.read_text(encoding="utf-8"))

    pl_snap = PRE_G23_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm"
    pl_dst = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    if not pl_snap.is_file():
        pl_snap.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(pl_dst, pl_snap)
    else:
        write_if_changed(pl_dst, pl_snap.read_text(encoding="utf-8"))
    print("Verified 6 frozen m2v files (exact gpu17..gpu22 NMB_RUNTIME_ID) & prepared .g23_metal_pre", flush=True)


def patch_frontend_mm(text: str) -> str:
    # ==================== M23-1: Upstream AdrenoMetal PR #86 (XR10 carrier) ====================
    text = replace_once(
        text,
        """@interface NBTexture : NBObject
@property(nonatomic) NmbTexture *handle;
@property(nonatomic) uint32_t pvrtc;   // the PVRTC format the texture was asked for, decoded into its RGBA8 (0: none)""",
        """@interface NBTexture : NBObject
@property(nonatomic) NmbTexture *handle;
@property(nonatomic) uint32_t pvrtc;   // the PVRTC format the texture was asked for, decoded into its RGBA8 (0: none)
@property(nonatomic) uint32_t xr10;    // the Apple XR10 format asked for, carried on RGBA16Float (0: none)""",
        "M23-1 NBTexture xr10 property",
    )

    text = replace_once(
        text,
        """static bool isPvrtc(uint64_t format) {return format>=160 && format<=167;}
static uint64_t pvrtcCarrier(uint64_t format) {return (format&1)?71 /* RGBA8Unorm_sRGB */:70 /* RGBA8Unorm */;}""",
        """static bool isPvrtc(uint64_t format) {return format>=160 && format<=167;}
static uint64_t pvrtcCarrier(uint64_t format) {return (format&1)?71 /* RGBA8Unorm_sRGB */:70 /* RGBA8Unorm */;}
// Carry GPU-owned Apple XR10 textures and render/tile pipelines on RGBA16Float (115) when the backend
// does not support ExtendedRange textures or blended XR10 render pipelines directly.
static bool isXr10Format(uint64_t format) {return format==550 || format==552 || format==554 || format==555 || format==576 || format==577;}
static uint64_t xr10Carrier(uint64_t format) {(void)format;return 115 /* MTLPixelFormatRGBA16Float */;}""",
        "M23-1 isXr10Format & xr10Carrier helpers",
    )

    text = replace_once(
        text,
        "- (MTLPixelFormat)pixelFormat {return (MTLPixelFormat)(_pvrtc?_pvrtc:_descriptor.format);}",
        "- (MTLPixelFormat)pixelFormat {return (MTLPixelFormat)(_pvrtc?_pvrtc:(_xr10?_xr10:_descriptor.format));}",
        "M23-1 NBTexture pixelFormat",
    )

    text = replace_once(
        text,
        """- (id<MTLTexture>)newTextureViewWithPixelFormat:(MTLPixelFormat)format {
 if(isPvrtc(format))format=(MTLPixelFormat)pvrtcCarrier(format);
 return [self view:nmb_texture_new_view(_handle,format,0,nullptr,nullptr,true)];
}
- (id<MTLTexture>)newTextureViewWithPixelFormat:(MTLPixelFormat)format textureType:(MTLTextureType)type levels:(NSRange)levels slices:(NSRange)slices {
 const uint64_t l[2]={levels.location,levels.length},s[2]={slices.location,slices.length};
 if(isPvrtc(format))format=(MTLPixelFormat)pvrtcCarrier(format);
 type=normalizeSingleSampleType(type);
 NBTexture *v=(NBTexture *)[self view:nmb_texture_new_view(_handle,format,type,l,s,false)];
 if(v){v.parentRelativeLevel=levels.location;v.parentRelativeSlice=slices.location;}
 return (id<MTLTexture>)v;
}
- (id<MTLTexture>)newTextureViewWithPixelFormat:(MTLPixelFormat)format textureType:(MTLTextureType)type levels:(NSRange)levels slices:(NSRange)slices swizzle:(MTLTextureSwizzleChannels)swizzle {
 const uint64_t l[2]={levels.location,levels.length},r[2]={slices.location,slices.length};
 if(isPvrtc(format))format=(MTLPixelFormat)pvrtcCarrier(format);
 type=normalizeSingleSampleType(type);
 NBTexture *v=(NBTexture *)[self view:nmb_texture_new_view_swizzle(_handle,format,type,l,r,packedSwizzle(swizzle))];
 if(v){v.parentRelativeLevel=levels.location;v.parentRelativeSlice=slices.location;}
 return (id<MTLTexture>)v;
}""",
        """- (id<MTLTexture>)newTextureViewWithPixelFormat:(MTLPixelFormat)format {
 const uint32_t origXr10=(_xr10 && isXr10Format(format))?(uint32_t)format:0;
 if(isPvrtc(format))format=(MTLPixelFormat)pvrtcCarrier(format);
 else if(origXr10)format=(MTLPixelFormat)xr10Carrier(format);
 NBTexture *v=(NBTexture *)[self view:nmb_texture_new_view(_handle,format,0,nullptr,nullptr,true)];
 if(v && origXr10)v.xr10=origXr10;
 return (id<MTLTexture>)v;
}
- (id<MTLTexture>)newTextureViewWithPixelFormat:(MTLPixelFormat)format textureType:(MTLTextureType)type levels:(NSRange)levels slices:(NSRange)slices {
 const uint64_t l[2]={levels.location,levels.length},s[2]={slices.location,slices.length};
 const uint32_t origXr10=(_xr10 && isXr10Format(format))?(uint32_t)format:0;
 if(isPvrtc(format))format=(MTLPixelFormat)pvrtcCarrier(format);
 else if(origXr10)format=(MTLPixelFormat)xr10Carrier(format);
 type=normalizeSingleSampleType(type);
 NBTexture *v=(NBTexture *)[self view:nmb_texture_new_view(_handle,format,type,l,s,false)];
 if(v){v.parentRelativeLevel=levels.location;v.parentRelativeSlice=slices.location;if(origXr10)v.xr10=origXr10;}
 return (id<MTLTexture>)v;
}
- (id<MTLTexture>)newTextureViewWithPixelFormat:(MTLPixelFormat)format textureType:(MTLTextureType)type levels:(NSRange)levels slices:(NSRange)slices swizzle:(MTLTextureSwizzleChannels)swizzle {
 const uint64_t l[2]={levels.location,levels.length},r[2]={slices.location,slices.length};
 const uint32_t origXr10=(_xr10 && isXr10Format(format))?(uint32_t)format:0;
 if(isPvrtc(format))format=(MTLPixelFormat)pvrtcCarrier(format);
 else if(origXr10)format=(MTLPixelFormat)xr10Carrier(format);
 type=normalizeSingleSampleType(type);
 NBTexture *v=(NBTexture *)[self view:nmb_texture_new_view_swizzle(_handle,format,type,l,r,packedSwizzle(swizzle))];
 if(v){v.parentRelativeLevel=levels.location;v.parentRelativeSlice=slices.location;if(origXr10)v.xr10=origXr10;}
 return (id<MTLTexture>)v;
}""",
        "M23-1 NBTexture 3x newTextureViewWithPixelFormat XR10",
    )

    text = replace_once(
        text,
        """ for(unsigned i=0;i<8;i++) {
  MTLRenderPipelineColorAttachmentDescriptor *a=d.colorAttachments[i];
  p->colors[i]={(uint64_t)a.pixelFormat,(uint64_t)a.writeMask,(uint64_t)a.blendingEnabled,(uint64_t)a.sourceRGBBlendFactor,(uint64_t)a.destinationRGBBlendFactor,
      (uint64_t)a.rgbBlendOperation,(uint64_t)a.sourceAlphaBlendFactor,(uint64_t)a.destinationAlphaBlendFactor,(uint64_t)a.alphaBlendOperation};
 }""",
        """ for(unsigned i=0;i<8;i++) {
  MTLRenderPipelineColorAttachmentDescriptor *a=d.colorAttachments[i];
  const uint64_t fmt=isXr10Format((uint64_t)a.pixelFormat)?xr10Carrier((uint64_t)a.pixelFormat):(uint64_t)a.pixelFormat;
  p->colors[i]={fmt,(uint64_t)a.writeMask,(uint64_t)a.blendingEnabled,(uint64_t)a.sourceRGBBlendFactor,(uint64_t)a.destinationRGBBlendFactor,
      (uint64_t)a.rgbBlendOperation,(uint64_t)a.sourceAlphaBlendFactor,(uint64_t)a.destinationAlphaBlendFactor,(uint64_t)a.alphaBlendOperation};
 }""",
        "M23-1 renderDescriptor XR10 color attachments",
    )

    text = replace_once(
        text,
        """- (id<MTLTexture>)textureWithDescriptor:(MTLTextureDescriptor *)d offset:(uint64_t)offset {
 NmbTextureDescriptor descriptor;if(!textureDescriptor(d,&descriptor))return nil;
 NmbTexture *handle=nmb_heap_new_texture(_handle,&descriptor,offset);""",
        """- (id<MTLTexture>)textureWithDescriptor:(MTLTextureDescriptor *)d offset:(uint64_t)offset {
 NmbTextureDescriptor descriptor;if(!textureDescriptor(d,&descriptor))return nil;
 if(isXr10Format(descriptor.format))descriptor.format=xr10Carrier(descriptor.format);
 NmbTexture *handle=nmb_heap_new_texture(_handle,&descriptor,offset);""",
        "M23-1 NBHeap textureWithDescriptor XR10 carrier",
    )

    text = replace_once(
        text,
        """ NBTexture *texture=[NBTexture new];texture.handle=handle;nmb_texture_describe(handle,&descriptor);texture.descriptor=descriptor;
 if(isPvrtc(d.pixelFormat))texture.pvrtc=(uint32_t)d.pixelFormat;
 texture.parentHeap=(id<MTLHeap>)self;texture.heapOffset=offset==UINT64_MAX?0:offset;return (id<MTLTexture>)texture;""",
        """ NBTexture *texture=[NBTexture new];texture.handle=handle;nmb_texture_describe(handle,&descriptor);texture.descriptor=descriptor;
 if(isPvrtc(d.pixelFormat))texture.pvrtc=(uint32_t)d.pixelFormat;
 else if(isXr10Format(d.pixelFormat))texture.xr10=(uint32_t)d.pixelFormat;
 texture.parentHeap=(id<MTLHeap>)self;texture.heapOffset=offset==UINT64_MAX?0:offset;return (id<MTLTexture>)texture;""",
        "M23-1 NBHeap textureWithDescriptor xr10 tag",
    )

    text = replace_once(
        text,
        """- (MTLSizeAndAlign)heapTextureSizeAndAlignWithDescriptor:(MTLTextureDescriptor *)d {
 NmbTextureDescriptor descriptor;uint64_t answer[2]={0,0};
 if(textureDescriptor(d,&descriptor)&&!nmb_device_heap_texture_size_and_align(gDevice,&descriptor,answer))
  NBLOG(@"native-metal: heap texture size (fmt %lu %lux%lu, %lu levels) refused: %@",\
(unsigned long)d.pixelFormat,(unsigned long)d.width,(unsigned long)d.height,(unsigned long)d.mipmapLevelCount,lastError());""",
        """- (MTLSizeAndAlign)heapTextureSizeAndAlignWithDescriptor:(MTLTextureDescriptor *)d {
 NmbTextureDescriptor descriptor;uint64_t answer[2]={0,0};
 if(textureDescriptor(d,&descriptor)){if(isXr10Format(descriptor.format))descriptor.format=xr10Carrier(descriptor.format);if(!nmb_device_heap_texture_size_and_align(gDevice,&descriptor,answer))
  NBLOG(@"native-metal: heap texture size (fmt %lu %lux%lu, %lu levels) refused: %@",\
(unsigned long)d.pixelFormat,(unsigned long)d.width,(unsigned long)d.height,(unsigned long)d.mipmapLevelCount,lastError());}""",
        "M23-1 heapTextureSizeAndAlignWithDescriptor XR10",
    )

    text = replace_once(
        text,
        """- (id<MTLTexture>)newTextureWithDescriptor:(MTLTextureDescriptor *)d {
 NmbTextureDescriptor descriptor;if(!textureDescriptor(d,&descriptor))return nil;
 NmbTexture *handle=nmb_texture_new(gDevice,&descriptor);noteFormat((uint32_t)descriptor.format,handle!=nullptr);""",
        """- (id<MTLTexture>)newTextureWithDescriptor:(MTLTextureDescriptor *)d {
 NmbTextureDescriptor descriptor;if(!textureDescriptor(d,&descriptor))return nil;
 if(isXr10Format(descriptor.format))descriptor.format=xr10Carrier(descriptor.format);
 NmbTexture *handle=nmb_texture_new(gDevice,&descriptor);noteFormat((uint32_t)descriptor.format,handle!=nullptr);""",
        "M23-1 newTextureWithDescriptor XR10 carrier",
    )

    text = replace_once(
        text,
        """ NBTexture *texture=[NBTexture new];texture.handle=handle;nmb_texture_describe(handle,&descriptor);texture.descriptor=descriptor;
 if(isPvrtc(d.pixelFormat))texture.pvrtc=(uint32_t)d.pixelFormat;
 return (id<MTLTexture>)texture;
}""",
        """ NBTexture *texture=[NBTexture new];texture.handle=handle;nmb_texture_describe(handle,&descriptor);texture.descriptor=descriptor;
 if(isPvrtc(d.pixelFormat))texture.pvrtc=(uint32_t)d.pixelFormat;
 else if(isXr10Format(d.pixelFormat))texture.xr10=(uint32_t)d.pixelFormat;
 return (id<MTLTexture>)texture;
}""",
        "M23-1 newTextureWithDescriptor xr10 tag",
    )

    text = replace_once(
        text,
        " for(unsigned i=0;i<8;i++)p.formats[i]=d.colorAttachments[i].pixelFormat;",
        " for(unsigned i=0;i<8;i++){const uint64_t f=(uint64_t)d.colorAttachments[i].pixelFormat;p.formats[i]=isXr10Format(f)?xr10Carrier(f):f;}",
        "M23-1 newRenderPipelineStateWithTileDescriptor XR10",
    )

    # ==================== M23-2: NBBlitEncoder 100% zero-_Block_copy encodeLaterPinned ====================
    text = replace_once(
        text,
        """- (void)copyFromBuffer:(id<MTLBuffer>)s sourceOffset:(NSUInteger)so toBuffer:(id<MTLBuffer>)d destinationOffset:(NSUInteger)dO size:(NSUInteger)n {
 if(![self buffers:NB_OBJECTS(s,d) count:2])return;
 ENCODE([self check:nmb_blit_copy_buffer(self.handle,[(NBBuffer *)s handle],so,[(NBBuffer *)d handle],dO,n) what:"copyFromBuffer:toBuffer:"]);
}
- (void)fillBuffer:(id<MTLBuffer>)b range:(NSRange)r value:(uint8_t)v {
 if(![self buffers:NB_OBJECTS(b) count:1])return;
 ENCODE([self check:nmb_blit_fill_buffer(self.handle,[(NBBuffer *)b handle],r.location,r.location+r.length,v) what:"fillBuffer"]);
}
- (void)copyFromTexture:(id<MTLTexture>)s sourceSlice:(NSUInteger)ss sourceLevel:(NSUInteger)sl sourceOrigin:(MTLOrigin)so sourceSize:(MTLSize)z
              toTexture:(id<MTLTexture>)d destinationSlice:(NSUInteger)ds destinationLevel:(NSUInteger)dl destinationOrigin:(MTLOrigin)dO {
 if(![self textures:NB_OBJECTS(s,d) count:2])return;
 [self.commandBuffer noteSurfaceWrite:(NBTexture *)d];
 const std::array<uint64_t,3> a={so.x,so.y,so.z},size={z.width,z.height,z.depth},b={dO.x,dO.y,dO.z};
 ENCODE([self check:nmb_blit_copy_texture(self.handle,[(NBTexture *)s handle],ss,sl,a.data(),size.data(),[(NBTexture *)d handle],ds,dl,b.data())
                what:"copyFromTexture:toTexture:"]);
}""",
        """- (void)copyFromBuffer:(id<MTLBuffer>)s sourceOffset:(NSUInteger)so toBuffer:(id<MTLBuffer>)d destinationOffset:(NSUInteger)dO size:(NSUInteger)n {
 if(![self buffers:NB_OBJECTS(s,d) count:2])return;
 __unsafe_unretained NBEncoder *enc=self;
 NmbBuffer *sHandle=[(NBBuffer *)s handle],*dHandle=[(NBBuffer *)d handle];
 encodeLaterPinned(enc,[enc,sHandle,so,dHandle,dO,n]{
  encCheck(enc,nmb_blit_copy_buffer(enc->_handle,sHandle,so,dHandle,dO,n),"copyFromBuffer:toBuffer:");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
- (void)fillBuffer:(id<MTLBuffer>)b range:(NSRange)r value:(uint8_t)v {
 if(![self buffers:NB_OBJECTS(b) count:1])return;
 __unsafe_unretained NBEncoder *enc=self;
 NmbBuffer *bHandle=[(NBBuffer *)b handle];
 const uint64_t start=r.location,end=r.location+r.length;
 encodeLaterPinned(enc,[enc,bHandle,start,end,v]{
  encCheck(enc,nmb_blit_fill_buffer(enc->_handle,bHandle,start,end,v),"fillBuffer");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}
- (void)copyFromTexture:(id<MTLTexture>)s sourceSlice:(NSUInteger)ss sourceLevel:(NSUInteger)sl sourceOrigin:(MTLOrigin)so sourceSize:(MTLSize)z
              toTexture:(id<MTLTexture>)d destinationSlice:(NSUInteger)ds destinationLevel:(NSUInteger)dl destinationOrigin:(MTLOrigin)dO {
 if(![self textures:NB_OBJECTS(s,d) count:2])return;
 [self.commandBuffer noteSurfaceWrite:(NBTexture *)d];
 const std::array<uint64_t,3> a={so.x,so.y,so.z},size={z.width,z.height,z.depth},b={dO.x,dO.y,dO.z};
 __unsafe_unretained NBEncoder *enc=self;
 NmbTexture *sHandle=[(NBTexture *)s handle],*dHandle=[(NBTexture *)d handle];
 encodeLaterPinned(enc,[enc,sHandle,ss,sl,a,size,dHandle,ds,dl,b]{
  encCheck(enc,nmb_blit_copy_texture(enc->_handle,sHandle,ss,sl,a.data(),size.data(),dHandle,ds,dl,b.data()),"copyFromTexture:toTexture:");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M23-2 NBBlitEncoder copyBuf/fillBuf/copyTex encodeLaterPinned",
    )

    text = replace_once(
        text,
        """ const std::array<uint64_t,3> size={z.width,z.height,z.depth},b={dO.x,dO.y,dO.z};
 [self.commandBuffer noteSurfaceWrite:(NBTexture *)d];
 ENCODE([self check:nmb_blit_buffer_to_texture_options(self.handle,[(NBBuffer *)s handle],o,row,image,size.data(),[(NBTexture *)d handle],slice,level,b.data(),opt)
                what:"copyFromBuffer:toTexture:options:"]);
}""",
        """ const std::array<uint64_t,3> size={z.width,z.height,z.depth},b={dO.x,dO.y,dO.z};
 [self.commandBuffer noteSurfaceWrite:(NBTexture *)d];
 __unsafe_unretained NBEncoder *enc=self;
 NmbBuffer *sHandle=[(NBBuffer *)s handle];
 NmbTexture *dHandle=[(NBTexture *)d handle];
 encodeLaterPinned(enc,[enc,sHandle,o,row,image,size,dHandle,slice,level,b,opt]{
  encCheck(enc,nmb_blit_buffer_to_texture_options(enc->_handle,sHandle,o,row,image,size.data(),dHandle,slice,level,b.data(),opt),"copyFromBuffer:toTexture:options:");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M23-2 NBBlitEncoder copyFromBuffer:toTexture:options: encodeLaterPinned",
    )

    text = replace_once(
        text,
        """ const std::array<uint64_t,3> a={so.x,so.y,so.z},size={z.width,z.height,z.depth};
 const uint64_t opt=(uint64_t)options;
 ENCODE([self check:nmb_blit_texture_to_buffer_options(self.handle,[(NBTexture *)s handle],slice,level,a.data(),size.data(),[(NBBuffer *)d handle],o,row,image,opt)
                what:"copyFromTexture:toBuffer:options:"]);
}""",
        """ const std::array<uint64_t,3> a={so.x,so.y,so.z},size={z.width,z.height,z.depth};
 const uint64_t opt=(uint64_t)options;
 __unsafe_unretained NBEncoder *enc=self;
 NmbTexture *sHandle=[(NBTexture *)s handle];
 NmbBuffer *dHandle=[(NBBuffer *)d handle];
 encodeLaterPinned(enc,[enc,sHandle,slice,level,a,size,dHandle,o,row,image,opt]{
  encCheck(enc,nmb_blit_texture_to_buffer_options(enc->_handle,sHandle,slice,level,a.data(),size.data(),dHandle,o,row,image,opt),"copyFromTexture:toBuffer:options:");
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M23-2 NBBlitEncoder copyFromTexture:toBuffer:options: encodeLaterPinned",
    )

    text = replace_once(
        text,
        """- (void)generateMipmapsForTexture:(id<MTLTexture>)t {
 if(![self textures:NB_OBJECTS(t) count:1])return;
 // A refusal names the texture's pixel format, type and levels: what decides whether the runtime can filter it.
 const std::string what=[NSString stringWithFormat:@"generateMipmapsForTexture: (pixel format %lu, type %lu, %lu levels)",
                         (unsigned long)t.pixelFormat,(unsigned long)t.textureType,(unsigned long)t.mipmapLevelCount].UTF8String;
 ENCODE([self check:nmb_blit_generate_mipmaps(self.handle,[(NBTexture *)t handle]) what:what.c_str()]);
}""",
        """- (void)generateMipmapsForTexture:(id<MTLTexture>)t {
 if(![self textures:NB_OBJECTS(t) count:1])return;
 // A refusal names the texture's pixel format, type and levels: what decides whether the runtime can filter it.
 // Format diagnostic text only on failure so the hot path avoids NSString + std::string + _Block_copy allocations.
 __unsafe_unretained NBEncoder *enc=self;
 NmbTexture *tHandle=[(NBTexture *)t handle];
 const uint32_t pf=(uint32_t)t.pixelFormat,tt=(uint32_t)t.textureType,lv=(uint32_t)t.mipmapLevelCount;
 encodeLaterPinned(enc,[enc,tHandle,pf,tt,lv]{
  if(__builtin_expect(!nmb_blit_generate_mipmaps(enc->_handle,tHandle),0)) {
   char what[128];
   snprintf(what,sizeof(what),"generateMipmapsForTexture: (pixel format %u, type %u, %u levels)",pf,tt,lv);
   encCheck(enc,false,what);
  }
 },__func__,__LINE__,diagOn()?encodeCommandOf(self):0);
}""",
        "M23-2 NBBlitEncoder generateMipmapsForTexture: encodeLaterPinned",
    )
    return text


def patch_plugin_mm(text: str) -> str:
    return replace_once(
        text,
        "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58",
        "G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86",
        "g1-RedwoodMetalPlugin.mm G23-v58+PR86 banner",
    )


def apply_g23_v58_patches() -> None:
    restore_and_prepare_snapshots()

    fe_snap = PRE_G23_DIR / "am" / "NativeBridgeMetalFrontend.mm"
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
    PATCH_G23_AM_OUT.write_text(am_diff, encoding="utf-8", newline="\n")
    assert b"\r" not in PATCH_G23_AM_OUT.read_bytes()
    print(f"Exported {PATCH_G23_AM_OUT} ({PATCH_G23_AM_OUT.stat().st_size:,} B)", flush=True)

    pl_snap = PRE_G23_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm"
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
    PATCH_G23_PLUGIN_OUT.write_text(pl_diff, encoding="utf-8", newline="\n")
    assert b"\r" not in PATCH_G23_PLUGIN_OUT.read_bytes()
    print(f"Exported {PATCH_G23_PLUGIN_OUT} ({PATCH_G23_PLUGIN_OUT.stat().st_size:,} B)", flush=True)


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

    print("=== [TEST 5/6] ALL 13 Host C++ ASan+UBSan suites (G23-v58 + G22..G1/G5) ===", flush=True)
    host_env = os.environ.copy()
    host_env["REDWOOD_GPU2_INC"] = str(WORK_ROOT)
    host_env["REDWOOD_LRU_HEADER_DIR"] = str(WORK_ROOT)
    for test_script, extra in (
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

    apply_g23_v58_patches()

    rid = compute_runtime_id()
    print(f"Runtime ID (v58 G23): {rid}", flush=True)
    assert rid == EXPECTED_GPU17_RID, f"Expected exact gpu17..gpu22 Runtime ID {EXPECTED_GPU17_RID}, got {rid}!"

    if not args.skip_tests:
        run_all_tests(rid)

    print("=== [TEST 6/6] arm64e PAC00 Cross-Build + Bundle Link + Binary Verification ===", flush=True)
    bridge_a = build_rust_ios_bridge(rid)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    assert PRIMELIST_G22.is_file(), f"Missing G22 tiered primelist: {PRIMELIST_G22}"
    primelist_path = BP_DIR / "nx789j_ios26_g23.primelist"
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
        b"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86",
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
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu23"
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

    print(f"Runtime ID = {rid} (matches gpu17..gpu22 -> ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu23 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    for p in (PATCH_G23_AM_OUT, PATCH_G23_PLUGIN_OUT):
        print(f"SHA256 {p.name} = {sha256_file(p)} ({p.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU23_V58_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
