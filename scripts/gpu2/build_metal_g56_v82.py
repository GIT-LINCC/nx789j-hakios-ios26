#!/usr/bin/env python3
"""Wave 8 / G56 (v82) builder for RedwoodMetal_gpu56 on xiaoxin (cleanly layers on live G55):
  Fixes landscape Control Center & Notification Center Liquid Glass backdrop corruption and
  squished pull-down animation (exact Apple M4 hardware semantics, cf. tiann/iDroid PR #976):
  - `AdrenoMetal/shaders/rotate_surface.ll`:
    Keep legacy `@rotate_surface` compute kernel for existing unit tests, and add
    `@rotate_turn_vertex` + `@rotate_turn_fragment` full-screen triangle render pass shaders
    (exact Apple M4 coordinate mapping for rotations 1, 2, 3; assembled to `rotate_surface.air`
    with `llvm-as-18`, zero runtime MTLCompilerService dependency).
  - `AdrenoMetal/bridge/NativeMetalTexture.rs`:
    On rotated IOSurface textures (`descriptor.rotation != 0`), keep `self.raw` as the PHYSICAL
    stored IOSurface plane texture (`stored_width x stored_height`, e.g. `1216x2688 @ 4864 B`,
    `usage |= RENDER_TARGET | SHADER_READ`) while reporting logical dimensions (`2688x1216`)
    and `rotation` in `self.descriptor`. Store the private logical drawing target (`twin`) inside
    `RotatedSurface`, and mirror texture views (`new_texture_view_with_swizzle`) onto BOTH the
    physical surface texture AND `twin` while preserving logical view dimensions & rotation.
    Result: Fragment shaders / Liquid Glass backdrops / blits / IOSurface aliases reading a
    rotated framebuffer texture see the physical portrait plane (`1216x2688`) and rotated pixels
    in the same command buffer, exactly matching Apple M4 Metal silicon.
  - `AdrenoMetal/bridge/NativeMetalRotation.rs`:
    Replace staging-buffer + blit + compute with direct texture-to-texture render pass
    (`encode_load` with `4 - r`, `encode_store` with `r`), saving ~39 MiB wired GPU RAM (3x 13 MiB
    staging buffers), halving DDR bandwidth per pass, and giving 100% native `metal2vulkan`
    texture hazard & IOSurface tracking. Allow both `framebufferOnly=YES` and `NO`.
  - `AdrenoMetal/bridge/NativeMetalObjects.rs` + `NativeMetalObjects.h` + `NativeBridgeMetalFrontend.mm`:
    * Substitute `rot.twin` ONLY for render pass color & resolve attachments in
      `nmb_render_encoder_new`; track all 8 color/resolve rotated slots in `NmbEncoder::rot_slots`
      so late `setColorStoreAction:atIndex:` (e.g. `MTLStoreActionUnknown -> Store`) triggers
      `encode_store` in `nmb_encoder_end`.
    * Remove stale `is_rotated_row_pitch_short()` blit refusals on physical `self.raw` (`1216x2688`
      covers its full `4864 B` row pitch).
    * Add `nmb_single_sample_resolve_copy` so `NATIVE_METAL_SINGLE_SAMPLE=1` resolve copies into a
      rotated `resolveTexture` copy into `rot.twin` and rotate-store to the physical surface.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

GPU_ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = GPU_ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
M2V_DIR = WORK_ROOT / "metal2vulkan"
BB_DIR = WORK_ROOT / "build-bridge"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
BP_DIR = WORK_ROOT / "build-plugin-g56"
OUT_DIR = GPU_ROOT / "out"
PRE_DIR = GPU_ROOT / ".g56_metal_pre"

OUT_BIN = OUT_DIR / "RedwoodMetal_gpu56"
COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g56-v82"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu56.a"
OUT_PATCH = OUT_DIR / "g56-v82-rotated-backdrop.patch"
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_PAUTH_JSON = RO_T117_ROOT / "arm64e-apple-ios-pauth.json"
RO_IOS_CLANG = "/root/hakios-nx789j/clang-bin/ios-clang"
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")
PRIMELIST_G53 = WORK_ROOT / "build-plugin-g53/nx789j_ios26_g53.primelist"

CARGO = "/root/.cargo/bin/cargo"
CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
LLVM_AS = "/usr/bin/llvm-as-18"
EXPECTED_G55_COMP = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g55-v81"

ROTATE_SURFACE_LL_NEW = r"""; SPDX-License-Identifier: MIT
; GPU rotation shaders for rotated IOSurfaces (iOS 26 QuartzCore landscape rotation).
;   1. `@rotate_surface` (legacy compute kernel kept for existing partition-probe tests).
;   2. `@rotate_turn_vertex` + `@rotate_turn_fragment` (G56 direct texture-to-texture render pass
;      matching Apple M4 rotated-framebuffer semantics: render attachments draw into logical twin,
;      shader reads/blits see the physical IOSurface plane).
target datalayout = "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-f32:32:32-f64:64:64-v16:16:16-v24:32:32-v32:32:32-v48:64:64-v64:64:64-v96:128:128-v128:128:128-v192:256:256-v256:256:256-v512:512:512-v1024:1024:1024-n8:16:32"
target triple = "air64_v28-apple-macosx26.0.0"

define void @rotate_surface(ptr addrspace(1) noundef readonly "air-buffer-no-alias" %src, ptr addrspace(1) noundef "air-buffer-no-alias" %dst, ptr addrspace(2) noundef readonly align 4 dereferenceable(32) "air-buffer-no-alias" %p, <2 x i32> noundef %gid) local_unnamed_addr #0 {
entry:
  %w = load i32, ptr addrspace(2) %p, align 4
  %ph = getelementptr inbounds i32, ptr addrspace(2) %p, i64 1
  %h = load i32, ptr addrspace(2) %ph, align 4
  %pls = getelementptr inbounds i32, ptr addrspace(2) %p, i64 2
  %lstride = load i32, ptr addrspace(2) %pls, align 4
  %pss = getelementptr inbounds i32, ptr addrspace(2) %p, i64 3
  %sstride = load i32, ptr addrspace(2) %pss, align 4
  %prot = getelementptr inbounds i32, ptr addrspace(2) %p, i64 4
  %rot = load i32, ptr addrspace(2) %prot, align 4
  %pdir = getelementptr inbounds i32, ptr addrspace(2) %p, i64 5
  %dir = load i32, ptr addrspace(2) %pdir, align 4
  %pwpt = getelementptr inbounds i32, ptr addrspace(2) %p, i64 6
  %wpt = load i32, ptr addrspace(2) %pwpt, align 4
  %poff = getelementptr inbounds i32, ptr addrspace(2) %p, i64 7
  %poff_w = load i32, ptr addrspace(2) %poff, align 4
  %x = extractelement <2 x i32> %gid, i64 0
  %y = extractelement <2 x i32> %gid, i64 1
  %inx = icmp ult i32 %x, %w
  %iny = icmp ult i32 %y, %h
  %in = and i1 %inx, %iny
  br i1 %in, label %body, label %done

body:
  %wm1 = add i32 %w, -1
  %hm1 = add i32 %h, -1
  %wm1_x = sub i32 %wm1, %x
  %hm1_y = sub i32 %hm1, %y
  %is_r1 = icmp eq i32 %rot, 1
  %is_r2 = icmp eq i32 %rot, 2
  %is_r3 = icmp eq i32 %rot, 3
  %is_load = icmp ne i32 %dir, 0
  %sx_4 = select i1 %is_load, i32 %y, i32 %hm1_y
  %sx_3 = select i1 %is_r3, i32 %y, i32 %sx_4
  %sx_2 = select i1 %is_r2, i32 %wm1_x, i32 %sx_3
  %sx = select i1 %is_r1, i32 %hm1_y, i32 %sx_2
  %sy_3 = select i1 %is_r3, i32 %wm1_x, i32 %x
  %sy_2 = select i1 %is_r2, i32 %hm1_y, i32 %sy_3
  %sy = select i1 %is_r1, i32 %x, i32 %sy_2
  %x64 = zext i32 %x to i64
  %y64 = zext i32 %y to i64
  %sx64 = zext i32 %sx to i64
  %sy64 = zext i32 %sy to i64
  %ls64 = zext i32 %lstride to i64
  %ss64 = zext i32 %sstride to i64
  %wpt64 = zext i32 %wpt to i64
  %poff64 = zext i32 %poff_w to i64
  %lrow = mul i64 %y64, %ls64
  %lx = mul i64 %x64, %wpt64
  %lidx = add i64 %lrow, %lx
  %srow = mul i64 %sy64, %ss64
  %sxw = mul i64 %sx64, %wpt64
  %srel = add i64 %srow, %sxw
  %sidx = add i64 %poff64, %srel
  %ridx = select i1 %is_load, i64 %sidx, i64 %lidx
  %widx = select i1 %is_load, i64 %lidx, i64 %sidx
  %sp0 = getelementptr inbounds i32, ptr addrspace(1) %src, i64 %ridx
  %v0 = load i32, ptr addrspace(1) %sp0, align 4
  %dp0 = getelementptr inbounds i32, ptr addrspace(1) %dst, i64 %widx
  store i32 %v0, ptr addrspace(1) %dp0, align 4
  %has2 = icmp ugt i32 %wpt, 1
  br i1 %has2, label %word1, label %done

word1:
  %ridx1 = add i64 %ridx, 1
  %widx1 = add i64 %widx, 1
  %sp1 = getelementptr inbounds i32, ptr addrspace(1) %src, i64 %ridx1
  %v1 = load i32, ptr addrspace(1) %sp1, align 4
  %dp1 = getelementptr inbounds i32, ptr addrspace(1) %dst, i64 %widx1
  store i32 %v1, ptr addrspace(1) %dp1, align 4
  br label %done

done:
  ret void
}

; Full-screen triangle vertex shader: vid=0 -> (-1,-1), vid=1 -> (3,-1), vid=2 -> (-1,3).
define <4 x float> @rotate_turn_vertex(i32 noundef %vid) local_unnamed_addr #1 {
entry:
  %sh = shl i32 %vid, 1
  %xi = and i32 %sh, 2
  %yi = and i32 %vid, 2
  %xf = uitofp i32 %xi to float
  %yf = uitofp i32 %yi to float
  %x2 = fmul float %xf, 2.000000e+00
  %y2 = fmul float %yf, 2.000000e+00
  %xn = fadd float %x2, -1.000000e+00
  %yn = fadd float %y2, -1.000000e+00
  %v0 = insertelement <4 x float> <float poison, float poison, float 0.000000e+00, float 1.000000e+00>, float %xn, i64 0
  %v1 = insertelement <4 x float> %v0, float %yn, i64 1
  ret <4 x float> %v1
}

; Direct texture-to-texture rotation fragment shader (exact Apple M4 quarter-turn mapping).
; rot == 1: t = (sy, h - 1 - sx)
; rot == 3: t = (w - 1 - sy, sx)
; rot == 2: t = (w - 1 - sx, h - 1 - sy)
; else:     t = (sx, sy)
define <4 x float> @rotate_turn_fragment(<4 x float> %pos, ptr addrspace(1) nocapture readonly %drawn, ptr addrspace(2) noundef readonly align 4 dereferenceable(4) "air-buffer-no-alias" %prot) local_unnamed_addr #2 {
entry:
  %pxf = extractelement <4 x float> %pos, i64 0
  %pyf = extractelement <4 x float> %pos, i64 1
  %sx = fptoui float %pxf to i32
  %sy = fptoui float %pyf to i32
  %w = tail call i32 @air.get_width_texture_2d(ptr addrspace(1) nocapture readonly %drawn, i32 0) #3
  %h = tail call i32 @air.get_height_texture_2d(ptr addrspace(1) nocapture readonly %drawn, i32 0) #3
  %rot = load i32, ptr addrspace(2) %prot, align 4
  %wm1 = add i32 %w, -1
  %hm1 = add i32 %h, -1
  %wm1_sx = sub i32 %wm1, %sx
  %wm1_sy = sub i32 %wm1, %sy
  %hm1_sx = sub i32 %hm1, %sx
  %hm1_sy = sub i32 %hm1, %sy
  %is_r1 = icmp eq i32 %rot, 1
  %is_r2 = icmp eq i32 %rot, 2
  %is_r3 = icmp eq i32 %rot, 3
  %tx_2 = select i1 %is_r2, i32 %wm1_sx, i32 %sx
  %tx_3 = select i1 %is_r3, i32 %wm1_sy, i32 %tx_2
  %tx_raw = select i1 %is_r1, i32 %sy, i32 %tx_3
  %ty_2 = select i1 %is_r2, i32 %hm1_sy, i32 %sy
  %ty_3 = select i1 %is_r3, i32 %sx, i32 %ty_2
  %ty_raw = select i1 %is_r1, i32 %hm1_sx, i32 %ty_3
  %tx_lt = icmp ult i32 %tx_raw, %wm1
  %tx = select i1 %tx_lt, i32 %tx_raw, i32 %wm1
  %ty_lt = icmp ult i32 %ty_raw, %hm1
  %ty = select i1 %ty_lt, i32 %ty_raw, i32 %hm1
  %c0 = insertelement <2 x i32> poison, i32 %tx, i64 0
  %coord = insertelement <2 x i32> %c0, i32 %ty, i64 1
  %samp = tail call ptr addrspace(2) @air.get_read_sampler() #4
  %texel = tail call { <4 x float>, i8 } @air.read_texture_2d.v4f32(ptr addrspace(1) nocapture readonly %drawn, ptr addrspace(2) %samp, <2 x i32> %coord, <2 x i32> zeroinitializer, i32 0, i32 1) #5
  %rgba = extractvalue { <4 x float>, i8 } %texel, 0
  ret <4 x float> %rgba
}

declare i32 @air.get_width_texture_2d(ptr addrspace(1) nocapture readonly, i32) local_unnamed_addr #3
declare i32 @air.get_height_texture_2d(ptr addrspace(1) nocapture readonly, i32) local_unnamed_addr #3
declare ptr addrspace(2) @air.get_read_sampler() local_unnamed_addr #4
declare { <4 x float>, i8 } @air.read_texture_2d.v4f32(ptr addrspace(1) nocapture readonly, ptr addrspace(2), <2 x i32>, <2 x i32>, i32, i32) local_unnamed_addr #5

attributes #0 = { mustprogress nofree norecurse nosync nounwind willreturn "frame-pointer"="all" "min-legal-vector-width"="0" "no-builtins" "no-trapping-math"="true" "stack-protector-buffer-size"="8" }
attributes #1 = { mustprogress nofree norecurse nosync nounwind readnone willreturn "frame-pointer"="all" "min-legal-vector-width"="128" "no-builtins" "no-trapping-math"="true" "stack-protector-buffer-size"="8" }
attributes #2 = { mustprogress nofree nounwind readonly willreturn "frame-pointer"="all" "min-legal-vector-width"="128" "no-builtins" "no-trapping-math"="true" "stack-protector-buffer-size"="8" }
attributes #3 = { mustprogress nofree nounwind readonly willreturn }
attributes #4 = { inaccessiblememonly mustprogress nofree nounwind readonly willreturn }
attributes #5 = { argmemonly mustprogress nofree nounwind readonly willreturn }

!llvm.module.flags = !{!0, !1, !2, !3, !4, !5, !6, !7, !8}
!air.kernel = !{!9}
!air.vertex = !{!21}
!air.fragment = !{!25}
!air.compile_options = !{!16, !17}
!llvm.ident = !{!18}
!air.version = !{!19}
!air.language_version = !{!20}

!0 = !{i32 2, !"SDK Version", [2 x i32] [i32 27, i32 0]}
!1 = !{i32 1, !"wchar_size", i32 4}
!2 = !{i32 7, !"frame-pointer", i32 2}
!3 = !{i32 7, !"air.max_device_buffers", i32 31}
!4 = !{i32 7, !"air.max_constant_buffers", i32 31}
!5 = !{i32 7, !"air.max_threadgroup_buffers", i32 31}
!6 = !{i32 7, !"air.max_textures", i32 128}
!7 = !{i32 7, !"air.max_read_write_textures", i32 8}
!8 = !{i32 7, !"air.max_samplers", i32 16}
!9 = !{ptr @rotate_surface, !10, !11}
!10 = !{}
!11 = !{!12, !13, !14, !15}
!12 = !{i32 0, !"air.buffer", !"air.location_index", i32 0, i32 1, !"air.read", !"air.address_space", i32 1, !"air.arg_type_size", i32 4, !"air.arg_type_align_size", i32 4, !"air.arg_type_name", !"uint", !"air.arg_name", !"src"}
!13 = !{i32 1, !"air.buffer", !"air.location_index", i32 1, i32 1, !"air.read_write", !"air.address_space", i32 1, !"air.arg_type_size", i32 4, !"air.arg_type_align_size", i32 4, !"air.arg_type_name", !"uint", !"air.arg_name", !"dst"}
!14 = !{i32 2, !"air.buffer", !"air.buffer_size", i32 32, !"air.location_index", i32 2, i32 1, !"air.read", !"air.address_space", i32 2, !"air.arg_type_size", i32 4, !"air.arg_type_align_size", i32 4, !"air.arg_type_name", !"uint", !"air.arg_name", !"p"}
!15 = !{i32 3, !"air.thread_position_in_grid", !"air.arg_type_name", !"uint2", !"air.arg_name", !"gid"}
!16 = !{!"air.compile.denorms_disable"}
!17 = !{!"air.compile.fast_math_enable"}
!18 = !{!"Apple metal version 32023.921 (metalfe-32023.921.6)"}
!19 = !{i32 2, i32 8, i32 0}
!20 = !{!"Metal", i32 4, i32 0, i32 0}
!21 = !{ptr @rotate_turn_vertex, !22, !24}
!22 = !{!23}
!23 = !{!"air.position", !"air.arg_type_name", !"float4", !"air.arg_name", !"position"}
!24 = !{!31}
!25 = !{ptr @rotate_turn_fragment, !26, !28}
!26 = !{!27}
!27 = !{!"air.render_target", i32 0, i32 0, !"air.arg_type_name", !"float4"}
!28 = !{!29, !30, !32}
!29 = !{i32 0, !"air.position", !"air.center", !"air.no_perspective", !"air.arg_type_name", !"float4", !"air.arg_name", !"position"}
!30 = !{i32 1, !"air.texture", !"air.location_index", i32 0, i32 1, !"air.read", !"air.arg_type_name", !"texture2d<float, read>", !"air.arg_name", !"drawn"}
!31 = !{i32 0, !"air.vertex_id", !"air.arg_type_name", !"uint", !"air.arg_name", !"vid"}
!32 = !{i32 2, !"air.buffer", !"air.buffer_size", i32 4, !"air.location_index", i32 0, i32 1, !"air.read", !"air.address_space", i32 2, !"air.arg_type_size", i32 4, !"air.arg_type_align_size", i32 4, !"air.arg_type_name", !"uint", !"air.arg_name", !"rotation"}
"""

NATIVE_METAL_ROTATION_RS_NEW = r"""// SPDX-License-Identifier: MIT
//! Consumer-side rotated framebuffer IOSurface support for runtime v2 (iOS 26 landscape rotation).
//!
//! On iOS 26 (23G90), QuartzCore `CA::OGL::MetalContext::set_destination_iosurface` wraps a
//! portrait display IOSurface (e.g. 1216x2688, bytesPerRow = 4864) with a swapped landscape
//! descriptor (`2688x1216`, `framebufferOnly = YES`, `rotation = 3`).
//!
//! Exact Apple M4 Metal semantics (G56/v82):
//! - The returned `Texture`'s `raw` is the PHYSICAL IOSurface texture (`1216x2688 @ 4864 B`),
//!   while its Metal metadata (`descriptor`) reports the logical dimensions (`2688x1216`) and
//!   `rotation`.
//! - Any shader reading the texture (e.g. CoreAnimation Liquid Glass `CABackdropLayer` blur/refract),
//!   texture view, blit, or second alias texture over the same IOSurface sees the physical portrait
//!   plane (`1216x2688`) and rotated pixels in the exact same command buffer.
//! - Render passes substitute the private logical drawing target (`twin`, `2688x1216`) ONLY for
//!   color and resolve attachments, running a single full-screen triangle render pass
//!   (`rotate_turn_vertex` + `rotate_turn_fragment`) on `Load` (inverse turn `4 - r`: physical ->
//!   twin) and on `Store`/resolve (forward turn `r`: twin -> physical), respecting late
//!   `setColorStoreAction:atIndex:` updates.

use crate::library::Library;
use crate::pipelines::RenderPipelineState;
use crate::texture::TextureDescriptor;
use metal2vulkan::metal::{
    PixelFormat, PrimitiveType, TextureSwizzleChannels, TextureType, TextureUsage,
};
use metal2vulkan::pipeline::{
    ColorAttachmentDescriptor, RenderPipelineDescriptor, StageSource,
};
use metal2vulkan_runtime::{
    self as rt, LoadAction, RenderPassDescriptor, StoreAction,
};
use std::collections::HashMap;
use std::ops::Range;
use std::sync::{Arc, Mutex};

/// Assembled AIR bitcode of `shaders/rotate_surface.ll` (compute + vertex/fragment turn shaders).
static ROTATE_SURFACE_AIR: &[u8] = include_bytes!(env!("NMB_ROTATE_AIR"));

/// Metal's linear plane alignment for rotated IOSurfaces (16 bytes).
pub const LINEAR_ALIGNMENT: u64 = 16;

/// Validated layout of a rotated framebuffer texture over an IOSurface buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotatedPlan {
    pub rotation: u8,
    pub logical_width: u32,
    pub logical_height: u32,
    pub stored_width: u32,
    pub stored_height: u32,
    pub bytes_per_pixel: u64,
    pub offset: u64,
    pub bytes_per_row: u64,
    pub stored_end: u64,
    /// True when `bytes_per_row < logical_width * bytes_per_pixel` (iOS quarter-turn landscape
    /// framebuffer over portrait IOSurface).
    pub row_pitch_short: bool,
}

/// Whether `rotation` is a quarter turn (90/270 deg), swapping stored width and height.
pub fn is_quarter_turn(rotation: u8) -> bool {
    matches!(rotation, 1 | 3 | 4)
}

/// Normalize quarter-turn code into Apple Metal's 1..=3 turn ring (legacy 4 maps to 1).
pub fn turn_code(rotation: u8) -> u32 {
    match rotation {
        1 | 4 => 1,
        2 => 2,
        3 => 3,
        _ => 0,
    }
}

/// Exact inverse turn code for `LoadAction::Load` (physical -> logical).
pub fn inverse_turn_code(rotation: u8) -> u32 {
    let r = turn_code(rotation);
    if r == 0 { 0 } else { 4 - r }
}

/// Pure pixel-coordinate mapping used by `rotate_turn_fragment` (host-testable).
pub fn map_turn_coord(sx: u32, sy: u32, src_w: u32, src_h: u32, turn_rot: u32) -> (u32, u32) {
    let wm1 = src_w.saturating_sub(1);
    let hm1 = src_h.saturating_sub(1);
    let (tx, ty) = match turn_rot {
        1 => (sy, hm1.saturating_sub(sx)),
        3 => (wm1.saturating_sub(sy), sx),
        2 => (wm1.saturating_sub(sx), hm1.saturating_sub(sy)),
        _ => (sx, sy),
    };
    (tx.min(wm1), ty.min(hm1))
}

/// Extent stored in the underlying IOSurface plane for logical `[width, height]` at `rotation`.
pub fn stored_extent(rotation: u8, [width, height]: [u32; 2]) -> [u32; 2] {
    if is_quarter_turn(rotation) {
        [height, width]
    } else {
        [width, height]
    }
}

/// Supported texel byte width (4 or 8 bytes) for rotated IOSurface validation.
pub fn rotated_bpp(format: PixelFormat) -> Option<u64> {
    match format {
        PixelFormat::BGRA8Unorm
        | PixelFormat::BGRA8UnormSRGB
        | PixelFormat::RGBA8Unorm
        | PixelFormat::RGBA8UnormSRGB
        | PixelFormat::RGB10A2Unorm
        | PixelFormat::BGR10A2Unorm
        | PixelFormat::BGR10XR
        | PixelFormat::BGR10XRSRGB => Some(4),
        PixelFormat::RGBA16Float
        | PixelFormat::RGBA16Unorm
        | PixelFormat::BGRA10XR
        | PixelFormat::BGRA10XRSRGB => Some(8),
        _ => None,
    }
}

/// Validate a rotated IOSurface plane texture.
///
/// Both `framebufferOnly = true` and `framebufferOnly = false` are accepted (matching Apple M4).
/// When `allow_stored_row_pitch` is true (iOS), `bytes_per_row` is validated against the stored
/// extent (`stored_w * bpp`) rather than the pre-rotation logical width (`logical_w * bpp`).
pub fn plan_rotated_surface(
    desc: &TextureDescriptor,
    offset: u64,
    bytes_per_row: u64,
    buffer_len: u64,
    allow_stored_row_pitch: bool,
) -> Result<RotatedPlan, String> {
    let rotation = u8::try_from(desc.rotation)
        .ok()
        .filter(|&r| (1..=4).contains(&r))
        .ok_or_else(|| format!("invalid rotated texture rotation {}", desc.rotation))?;
    if desc.texture_type != TextureType::Type2D
        || desc.depth != 1
        || desc.mipmap_level_count != 1
        || desc.sample_count != 1
        || desc.array_length != 1
    {
        return Err("rotated texture must be single-level 2D single-sample".into());
    }
    let width = u32::try_from(desc.width)
        .ok()
        .filter(|&w| w > 0)
        .ok_or_else(|| "invalid rotated texture width".to_owned())?;
    let height = u32::try_from(desc.height)
        .ok()
        .filter(|&h| h > 0)
        .ok_or_else(|| "invalid rotated texture height".to_owned())?;
    let bpp = rotated_bpp(desc.pixel_format)
        .ok_or_else(|| format!("unsupported rotated texture pixel format {:?}", desc.pixel_format))?;
    if !offset.is_multiple_of(LINEAR_ALIGNMENT)
        || !bytes_per_row.is_multiple_of(LINEAR_ALIGNMENT)
        || !offset.is_multiple_of(bpp)
        || !bytes_per_row.is_multiple_of(bpp)
    {
        return Err(format!(
            "unaligned rotated texture layout: offset={offset} bytes_per_row={bytes_per_row}"
        ));
    }
    let logical_row = u64::from(width)
        .checked_mul(bpp)
        .ok_or_else(|| "rotated logical row overflow".to_owned())?;
    if !allow_stored_row_pitch && bytes_per_row < logical_row {
        return Err(format!(
            "rotated texture row pitch {bytes_per_row} shorter than logical row {logical_row}"
        ));
    }
    let [stored_width, stored_height] = stored_extent(rotation, [width, height]);
    let stored_row = u64::from(stored_width)
        .checked_mul(bpp)
        .ok_or_else(|| "rotated stored row overflow".to_owned())?;
    if bytes_per_row < stored_row {
        return Err(format!(
            "rotated texture row pitch {bytes_per_row} shorter than stored row {stored_row}"
        ));
    }
    let stored_end = u64::from(stored_height - 1)
        .checked_mul(bytes_per_row)
        .and_then(|s| s.checked_add(stored_row))
        .and_then(|s| s.checked_add(offset))
        .ok_or_else(|| "rotated stored span overflow".to_owned())?;
    if stored_end > buffer_len {
        return Err(format!(
            "rotated texture stored span {stored_end} exceeds buffer length {buffer_len}"
        ));
    }
    Ok(RotatedPlan {
        rotation,
        logical_width: width,
        logical_height: height,
        stored_width,
        stored_height,
        bytes_per_pixel: bpp,
        offset,
        bytes_per_row,
        stored_end,
        row_pitch_short: bytes_per_row < logical_row,
    })
}

/// Lazily compiled `rotate_turn_vertex` + `rotate_turn_fragment` render pipelines cached per format.
pub struct Rotator {
    library: Mutex<Option<Arc<Library>>>,
    pipelines: Mutex<HashMap<PixelFormat, RenderPipelineState>>,
}

impl Default for Rotator {
    fn default() -> Self {
        Self::new()
    }
}

impl Rotator {
    pub fn new() -> Self {
        Self {
            library: Mutex::new(None),
            pipelines: Mutex::new(HashMap::new()),
        }
    }

    fn library(&self) -> Result<Arc<Library>, String> {
        {
            let guard = self.library.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref lib) = *guard {
                return Ok(Arc::clone(lib));
            }
        }
        let lib = Arc::new(
            Library::from_air(ROTATE_SURFACE_AIR)
                .map_err(|e| format!("rotate_surface air: {e:?}"))?,
        );
        let mut guard = self.library.lock().unwrap_or_else(|e| e.into_inner());
        Ok(Arc::clone(guard.get_or_insert_with(|| Arc::clone(&lib))))
    }

    pub fn render_pipeline(
        &self,
        device: &rt::Device,
        format: PixelFormat,
    ) -> Result<RenderPipelineState, String> {
        {
            let guard = self.pipelines.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(p) = guard.get(&format) {
                return Ok(p.clone());
            }
        }
        let lib = self.library()?;
        let vfn = lib
            .new_function_with_name("rotate_turn_vertex")
            .map_err(|e| format!("rotate_turn_vertex fn: {e:?}"))?;
        let ffn = lib
            .new_function_with_name("rotate_turn_fragment")
            .map_err(|e| format!("rotate_turn_fragment fn: {e:?}"))?;
        let mut desc = RenderPipelineDescriptor::new(StageSource::Function(vfn.function_descriptor()));
        desc.fragment = Some(StageSource::Function(ffn.function_descriptor()));
        desc.color_attachments[0] = Some(ColorAttachmentDescriptor::new(format));
        // Compile outside the mutex so concurrent threads or Registry hooks never deadlock.
        let state = crate::pipelines::render(device, &desc)?;
        let mut guard = self.pipelines.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.entry(format).or_insert_with(|| state.clone()).clone())
    }
}

/// Private logical drawing target (`twin`) paired with a rotated IOSurface physical texture.
///
/// The physical IOSurface texture lives directly in `Texture::raw`; `RotatedSurface::twin` is
/// substituted ONLY when the texture is attached as a render pass color or resolve target.
pub struct RotatedSurface {
    pub twin: rt::Texture,
    pub plan: RotatedPlan,
    _twin_owner: Arc<crate::ownership::Ownership>,
}

impl RotatedSurface {
    pub fn new(
        device: &rt::Device,
        twin_desc: &TextureDescriptor,
        plan: RotatedPlan,
    ) -> Result<Self, String> {
        let mut d = twin_desc.clone();
        d.rotation = 0;
        d.framebuffer_only = false;
        d.width = u64::from(plan.logical_width);
        d.height = u64::from(plan.logical_height);
        d.resource_options = crate::resources::ResourceOptions::private();
        d.usage = TextureUsage::RENDER_TARGET
            | TextureUsage::SHADER_READ
            | TextureUsage::PIXEL_FORMAT_VIEW;
        let runtime = d.runtime()?;
        let index = crate::ownership::reserve(device, rt::IndexClass::Texture)?;
        let twin = device
            .new_texture(&runtime, Some(index.index()))
            .map_err(|e| format!("rotated twin texture: {e:?}"))?;
        Ok(Self {
            twin,
            plan,
            _twin_owner: crate::ownership::Ownership::new(vec![index.owner()]),
        })
    }

    /// Mirror a texture view onto the private logical drawing target so views of rotated
    /// framebuffers can also act as render attachments and be read by `rotate_turn_fragment`.
    pub fn make_view(
        &self,
        device: &rt::Device,
        format: PixelFormat,
        kind: TextureType,
        levels: Range<u32>,
        slices: Range<u32>,
        swizzle: TextureSwizzleChannels,
    ) -> Result<Self, String> {
        let index = crate::ownership::reserve(device, rt::IndexClass::Texture)?;
        let twin = self
            .twin
            .new_texture_view_with_swizzle(
                format,
                kind,
                levels,
                slices,
                swizzle,
                Some(index.index()),
            )
            .map_err(|e| format!("rotated twin view: {e:?}"))?;
        let mut plan = self.plan;
        let td = twin.descriptor();
        plan.logical_width = td.width;
        plan.logical_height = td.height;
        Ok(Self {
            twin,
            plan,
            _twin_owner: crate::ownership::Ownership::new(vec![index.owner()]),
        })
    }

    fn encode_turn(
        &self,
        cb: &rt::CommandBuffer,
        device: &rt::Device,
        physical: &rt::Texture,
        load: bool,
    ) -> Result<(), String> {
        let (src, dst) = if load {
            (physical, &self.twin)
        } else {
            (&self.twin, physical)
        };
        let format = dst.descriptor().pixel_format;
        let registry = crate::archive::Registry::for_device(device)?;
        let pipeline = registry.rotator.render_pipeline(device, format)?;
        let rot_word = if load {
            inverse_turn_code(self.plan.rotation)
        } else {
            turn_code(self.plan.rotation)
        };
        let mut pass = RenderPassDescriptor::default();
        pass.color_attachments[0].texture = Some(dst.clone());
        pass.color_attachments[0].load_action = LoadAction::DontCare;
        pass.color_attachments[0].store_action = StoreAction::Store;
        let mut enc = cb
            .render_command_encoder(&pass)
            .map_err(|e| format!("rotate turn render encoder: {e:?}"))?;
        enc.set_render_pipeline_state(&pipeline)
            .map_err(|e| format!("rotate turn set pipeline: {e:?}"))?;
        enc.set_fragment_texture(Some(src), 0)
            .map_err(|e| format!("rotate turn set texture: {e:?}"))?;
        enc.set_fragment_bytes(&rot_word.to_le_bytes(), 0)
            .map_err(|e| format!("rotate turn set rotation: {e:?}"))?;
        enc.draw_primitives(PrimitiveType::Triangle, 0, 3, 1, 0)
            .map_err(|e| format!("rotate turn draw: {e:?}"))?;
        enc.end_encoding();
        Ok(())
    }

    /// Before a render pass with `LoadAction::Load`: inverse-turn physical IOSurface -> logical twin.
    pub fn encode_load(
        &self,
        cb: &rt::CommandBuffer,
        device: &rt::Device,
        physical: &rt::Texture,
    ) -> Result<(), String> {
        self.encode_turn(cb, device, physical, true)
    }

    /// After a render pass with `StoreAction::Store` or resolve: turn logical twin -> physical IOSurface.
    pub fn encode_store(
        &self,
        cb: &rt::CommandBuffer,
        device: &rt::Device,
        physical: &rt::Texture,
    ) -> Result<(), String> {
        self.encode_turn(cb, device, physical, false)
    }
}

/// Per-color-attachment slot tracked across a render encoder so late `setColorStoreAction:atIndex:`
/// calls (e.g. `StoreAction::Unknown -> StoreAction::Store`) decide whether to emit `encode_store`.
pub struct PendingRotateSlot {
    pub color: Option<(Arc<RotatedSurface>, rt::Texture)>,
    pub resolve: Option<(Arc<RotatedSurface>, rt::Texture)>,
    pub store: StoreAction,
}

impl PendingRotateSlot {
    pub fn should_store_color(&self) -> bool {
        self.color.is_some()
            && matches!(
                self.store,
                StoreAction::Store | StoreAction::StoreAndMultisampleResolve
            )
    }

    pub fn should_store_resolve(&self) -> bool {
        self.resolve.is_some()
            && matches!(
                self.store,
                StoreAction::MultisampleResolve | StoreAction::StoreAndMultisampleResolve
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn landscape_fb(rotation: u64) -> TextureDescriptor {
        let mut d = TextureDescriptor::texture_2d(PixelFormat::BGRA8Unorm, 2688, 1216, false);
        d.framebuffer_only = true;
        d.rotation = rotation;
        d.usage = TextureUsage::RENDER_TARGET;
        d
    }

    #[test]
    fn ios_quartzcore_rotated_framebuffer_pitch_validated_against_stored_extent() {
        let portrait_bpr: u64 = 1216 * 4; // 4864
        let alloc_len: u64 = portrait_bpr * 2688; // 13,074,432

        // Non-iOS policy keeps pre-rotation pitch rejection semantics.
        assert!(plan_rotated_surface(&landscape_fb(3), 0, portrait_bpr, alloc_len, false).is_err());

        // iOS policy accepts quarter-turn rotations (1, 3, 4) over the 1216x2688 portrait plane.
        for rot in [1u64, 3, 4] {
            let plan = plan_rotated_surface(&landscape_fb(rot), 0, portrait_bpr, alloc_len, true)
                .expect("iOS quarter-turn framebuffer over 1216x2688 IOSurface must be accepted");
            assert_eq!(plan.rotation, rot as u8);
            assert_eq!(plan.logical_width, 2688);
            assert_eq!(plan.logical_height, 1216);
            assert_eq!(plan.stored_width, 1216);
            assert_eq!(plan.stored_height, 2688);
            assert_eq!(plan.stored_end, alloc_len);
            assert!(plan.row_pitch_short);
        }

        // G56: non-framebufferOnly rotated surfaces are also accepted (matching Apple M4).
        let mut non_fb = landscape_fb(3);
        non_fb.framebuffer_only = false;
        assert!(plan_rotated_surface(&non_fb, 0, portrait_bpr, alloc_len, true).is_ok());

        // 180-degree rotation (2) stores 2688x1216 (row = 10752 > 4864) -> still refused!
        assert!(plan_rotated_surface(&landscape_fb(2), 0, portrait_bpr, alloc_len, true).is_err());

        // Stored pitch below 1216*4 (4848 < 4864) -> refused!
        assert!(plan_rotated_surface(&landscape_fb(3), 0, 4848, alloc_len, true).is_err());

        // Pitch not a multiple of 16 -> refused!
        assert!(plan_rotated_surface(&landscape_fb(3), 0, 4868, alloc_len, true).is_err());

        // Buffer shorter than stored 1216x2688 frame -> refused!
        assert!(plan_rotated_surface(&landscape_fb(3), 0, portrait_bpr, alloc_len - 4096, true).is_err());

        // Rotation > 4 -> refused!
        assert!(plan_rotated_surface(&landscape_fb(5), 0, portrait_bpr, alloc_len, true).is_err());
    }

    #[test]
    fn apple_m4_rotation_mapping_exact_and_invertible_all_orientations() {
        // Matches tiann/iDroid PR #976 metalsurf.m Apple M4 ground-truth formula on 64x96 portrait.
        let (pw, ph) = (64u32, 96u32);
        for r in [1u8, 2, 3] {
            let [lw, lh] = stored_extent(r, [pw, ph]);
            let fwd = turn_code(r);
            let inv = inverse_turn_code(r);
            for py in 0..ph {
                for px in 0..pw {
                    let (u, v) = map_turn_coord(px, py, lw, lh, fwd);
                    let want_u = match r {
                        1 => py,
                        2 => pw - 1 - px,
                        3 => ph - 1 - py,
                        _ => unreachable!(),
                    };
                    let want_v = match r {
                        1 => pw - 1 - px,
                        2 => ph - 1 - py,
                        3 => px,
                        _ => unreachable!(),
                    };
                    assert_eq!((u, v), (want_u, want_v), "store mismatch r={r} at ({px},{py})");
                    let (px2, py2) = map_turn_coord(u, v, pw, ph, inv);
                    assert_eq!((px2, py2), (px, py), "load inverse mismatch r={r} at ({px},{py})");
                }
            }
        }
    }

    #[test]
    fn rotate_turn_vertex_and_fragment_air_translate_to_valid_spirv() {
        let lib = Library::from_air(ROTATE_SURFACE_AIR)
            .expect("rotate_surface.air must decode as valid AIR");
        let names = lib.function_names();
        assert!(names.iter().any(|n| n == "rotate_surface"), "functions={names:?}");
        assert!(names.iter().any(|n| n == "rotate_turn_vertex"), "functions={names:?}");
        assert!(names.iter().any(|n| n == "rotate_turn_fragment"), "functions={names:?}");

        let profile_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../metal2vulkan/crates/metal2vulkan-validation/profiles/runtime-floor.json");
        let json = std::fs::read_to_string(&profile_path)
            .expect("read runtime-floor.json profile");
        let desc_vk = metal2vulkan::device::DeviceDescription::from_khronos_json(&json, None)
            .expect("runtime-floor profile parses");
        let dev = metal2vulkan::device::Device::from_queries(
            desc_vk,
            metal2vulkan::device::DevicePolicy::default(),
        )
        .expect("runtime-floor device derives");

        // Verify legacy compute kernel still translates cleanly.
        let kfn = lib.new_function_with_name("rotate_surface").unwrap();
        let cdesc = metal2vulkan::pipeline::ComputePipelineDescriptor::new(
            StageSource::Function(kfn.function_descriptor()),
        );
        let ccompiled = dev
            .compile_compute_pipeline(&cdesc, &metal2vulkan::Budget::default())
            .expect("rotate_surface must translate cleanly to SPIR-V");
        assert!(!ccompiled.stage.spirv.is_empty());

        // Verify G56 vertex+fragment turn pipeline translates cleanly across iOS display formats.
        let vfn = lib.new_function_with_name("rotate_turn_vertex").unwrap();
        let ffn = lib.new_function_with_name("rotate_turn_fragment").unwrap();
        for fmt in [
            PixelFormat::BGRA8Unorm,
            PixelFormat::BGRA8UnormSRGB,
            PixelFormat::RGBA8Unorm,
            PixelFormat::RGBA16Float,
            PixelFormat::RGB10A2Unorm,
        ] {
            let mut rdesc = RenderPipelineDescriptor::new(
                StageSource::Function(vfn.function_descriptor()),
            );
            rdesc.fragment = Some(StageSource::Function(ffn.function_descriptor()));
            rdesc.color_attachments[0] = Some(ColorAttachmentDescriptor::new(fmt));
            let rcompiled = dev
                .compile_render_pipeline(&rdesc, &metal2vulkan::Budget::default())
                .unwrap_or_else(|e| panic!("rotate_turn render compile failed for {fmt:?}: {e:?}"));
            assert_eq!(rcompiled.stages.len(), 2, "expected vertex + fragment stages for {fmt:?}");
            assert!(rcompiled.stages.iter().all(|s| !s.spirv.is_empty()));
        }
    }
}
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], *, env: dict[str, str] | None = None, timeout: int = 600) -> None:
    print(f"$ {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, env=env, check=True, timeout=timeout)


def snapshot_or_restore(path: Path, key: str) -> str:
    PRE_DIR.mkdir(parents=True, exist_ok=True)
    snap = PRE_DIR / key
    if snap.exists():
        text = snap.read_text(encoding="utf-8")
        path.write_text(text, encoding="utf-8", newline="\n")
        return text
    text = path.read_text(encoding="utf-8")
    snap.write_text(text, encoding="utf-8", newline="\n")
    return text


def replace_once(text: str, old: str, new: str, label: str) -> str:
    cnt = text.count(old)
    assert cnt == 1, f"{label}: expected 1 match, got {cnt}"
    return text.replace(old, new, 1)


def patch_texture_rs(src: str) -> str:
    old_over = """        if descriptor.rotation != 0 {
            let plan = crate::rotation::plan_rotated_surface(
                descriptor,
                offset,
                bytes_per_row,
                buffer.length(),
                cfg!(target_os = "ios"),
            )?;
            let mut twin_desc = descriptor.clone();
            twin_desc.rotation = 0;
            twin_desc.framebuffer_only = false;
            twin_desc.resource_options = ResourceOptions::private();
            twin_desc.usage |= TextureUsage::RENDER_TARGET;
            let runtime = twin_desc.runtime()?;
            let index = if texture_needs_index(runtime.pixel_format, runtime.usage) {
                Some(crate::ownership::reserve(device, rt::IndexClass::Texture)?)
            } else {
                None
            };
            let raw = device
                .new_texture(&runtime, index.as_ref().map(|r| r.index()))
                .map_err(|e| format!("rotated twin texture: {e:?}"))?;
            let rotated = Arc::new(crate::rotation::RotatedSurface::new(
                device,
                buffer.clone(),
                plan,
            )?);
            let mut owners: Vec<crate::ownership::Owner> = Vec::with_capacity(3);
            if let Some(index) = index {
                owners.push(index.owner());
            }
            owners.push(buffer.ownership.clone());
            owners.push(rotated.staging_buffer.ownership.clone());
            return Ok(Self {
                raw,
                descriptor: descriptor.clone(),
                device: device.clone(),
                state: Arc::new(AtomicU64::new(2)),
                ownership: crate::ownership::Ownership::new(owners),
                backing_size: buffer.length(),
                backing: crate::ownership::Ownership::new(vec![buffer.ownership.clone()]),
                lease: None,
                ycbcr: None,
                rotated: Some(rotated),
            });
        }"""

    new_over = """        if descriptor.rotation != 0 {
            let plan = crate::rotation::plan_rotated_surface(
                descriptor,
                offset,
                bytes_per_row,
                buffer.length(),
                cfg!(target_os = "ios"),
            )?;
            // G56/v82 (Apple M4 rotated-framebuffer semantics): `self.raw` is the PHYSICAL
            // stored IOSurface texture (`stored_width x stored_height`, e.g. 1216x2688 @ 4864 B)
            // so fragment shaders / Liquid Glass backdrops / views / blits sample the physical
            // plane, while `rotated.twin` holds the private logical render target (`2688x1216`).
            let mut phys_desc = descriptor.clone();
            phys_desc.rotation = 0;
            phys_desc.width = u64::from(plan.stored_width);
            phys_desc.height = u64::from(plan.stored_height);
            phys_desc.framebuffer_only = false;
            if !phys_desc.usage.is_empty() {
                phys_desc.usage |= TextureUsage::RENDER_TARGET | TextureUsage::SHADER_READ;
            }
            let phys_runtime = phys_desc.runtime()?;
            let index = Some(crate::ownership::reserve(device, rt::IndexClass::Texture)?);
            let raw = (**buffer)
                .new_texture(
                    &phys_runtime,
                    index.as_ref().map(|r| r.index()),
                    offset,
                    bytes_per_row,
                )
                .map_err(|e| format!("rotated physical texture over buffer: {e:?}"))?;
            let rotated = Arc::new(crate::rotation::RotatedSurface::new(
                device,
                descriptor,
                plan,
            )?);
            let mut owners: Vec<crate::ownership::Owner> = Vec::with_capacity(2);
            if let Some(index) = index {
                owners.push(index.owner());
            }
            owners.push(buffer.ownership.clone());
            return Ok(Self {
                raw,
                descriptor: descriptor.clone(),
                device: device.clone(),
                state: Arc::new(AtomicU64::new(2)),
                ownership: crate::ownership::Ownership::new(owners),
                backing_size: buffer.length(),
                backing: crate::ownership::Ownership::new(vec![buffer.ownership.clone()]),
                lease: None,
                ycbcr: None,
                rotated: Some(rotated),
            });
        }"""

    src = replace_once(src, old_over, new_over, "NativeMetalTexture::over_buffer")

    old_view = """        let runtime = raw.descriptor();
        let mut descriptor = self.descriptor.clone();
        descriptor.texture_type = runtime.texture_type;
        descriptor.pixel_format = if self.ycbcr.is_some() && format == self.descriptor.pixel_format
        {
            format
        } else {
            runtime.pixel_format
        };
        descriptor.width = runtime.width as u64;
        descriptor.height = runtime.height as u64;
        descriptor.depth = runtime.depth as u64;
        descriptor.array_length = runtime.array_length as u64;
        descriptor.mipmap_level_count = runtime.mipmap_level_count as u64;
        descriptor.swizzle = runtime.swizzle;
        let mut owners: Vec<crate::ownership::Owner> = Vec::with_capacity(2);
        if let Some(index) = index {
            owners.push(index.owner());
        }
        owners.push(self.backing.clone());
        Ok(Self {
            raw,
            descriptor,
            device: self.device.clone(),
            state: self.state.clone(),
            ownership: crate::ownership::Ownership::new(owners),
            backing: self.backing.clone(),
            backing_size: self.backing_size,
            lease: self.lease.clone(),
            ycbcr: self.ycbcr.clone(),
            rotated: self.rotated.clone(),
        })"""

    new_view = """        let rotated = if let Some(ref rot) = self.rotated {
            Some(Arc::new(rot.make_view(
                &self.device,
                runtime_format,
                kind,
                narrow(levels.start)?..narrow(levels.end)?,
                narrow(slices.start)?..narrow(slices.end)?,
                swizzle,
            )?))
        } else {
            None
        };
        let runtime = raw.descriptor();
        let mut descriptor = self.descriptor.clone();
        descriptor.texture_type = runtime.texture_type;
        descriptor.pixel_format = if self.ycbcr.is_some() && format == self.descriptor.pixel_format
        {
            format
        } else {
            runtime.pixel_format
        };
        if let Some(ref rot) = rotated {
            let td = rot.twin.descriptor();
            descriptor.width = td.width as u64;
            descriptor.height = td.height as u64;
        } else {
            descriptor.width = runtime.width as u64;
            descriptor.height = runtime.height as u64;
        }
        descriptor.depth = runtime.depth as u64;
        descriptor.array_length = runtime.array_length as u64;
        descriptor.mipmap_level_count = runtime.mipmap_level_count as u64;
        descriptor.swizzle = runtime.swizzle;
        let mut owners: Vec<crate::ownership::Owner> = Vec::with_capacity(2);
        if let Some(index) = index {
            owners.push(index.owner());
        }
        owners.push(self.backing.clone());
        Ok(Self {
            raw,
            descriptor,
            device: self.device.clone(),
            state: self.state.clone(),
            ownership: crate::ownership::Ownership::new(owners),
            backing: self.backing.clone(),
            backing_size: self.backing_size,
            lease: self.lease.clone(),
            ycbcr: self.ycbcr.clone(),
            rotated,
        })"""

    src = replace_once(src, old_view, new_view, "NativeMetalTexture::new_texture_view_with_swizzle")
    return src


def patch_objects_rs(src: str) -> str:
    src = replace_once(
        src,
        """pub struct NmbEncoder {
    command_buffer_id: u64,
    kind: NmbEncoderKind,
    post_rotate_cb: Option<(CommandBuffer, Device)>,
    post_rotates: Vec<crate::rotation::PendingRotate>,
    separated_depth_stencil: Option<crate::depth_stencil::Emulation>,
}""",
        """pub struct NmbEncoder {
    command_buffer_id: u64,
    kind: NmbEncoderKind,
    post_rotate_cb: Option<(CommandBuffer, Device)>,
    rot_slots: [Option<crate::rotation::PendingRotateSlot>; 8],
    separated_depth_stencil: Option<crate::depth_stencil::Emulation>,
}""",
        "NmbEncoder struct",
    )

    src = replace_once(
        src,
        """            post_rotate_cb: None,
            post_rotates: Vec::new(),
            separated_depth_stencil: None,
        }))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn nmb_blit_encoder_new(command_buffer: *mut NmbCommandBuffer) -> *mut NmbEncoder {
    guard(std::ptr::null_mut(), || {
        let cb = get(command_buffer)?;
        Ok(boxed(NmbEncoder {
            command_buffer_id: cb.2,
            kind: NmbEncoderKind::Blit(cb.0.blit_command_encoder().map_err(e("blit encoder"))?),
            post_rotate_cb: None,
            post_rotates: Vec::new(),
            separated_depth_stencil: None,""",
        """            post_rotate_cb: None,
            rot_slots: std::array::from_fn(|_| None),
            separated_depth_stencil: None,
        }))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn nmb_blit_encoder_new(command_buffer: *mut NmbCommandBuffer) -> *mut NmbEncoder {
    guard(std::ptr::null_mut(), || {
        let cb = get(command_buffer)?;
        Ok(boxed(NmbEncoder {
            command_buffer_id: cb.2,
            kind: NmbEncoderKind::Blit(cb.0.blit_command_encoder().map_err(e("blit encoder"))?),
            post_rotate_cb: None,
            rot_slots: std::array::from_fn(|_| None),
            separated_depth_stencil: None,""",
        "compute/blit encoder init",
    )

    old_render_rot = """        let cb = get(command_buffer)?;
        let mut post_rotates: Vec<crate::rotation::PendingRotate> = Vec::new();
        for a in d.colors.iter() {
            let load = LoadAction::from_raw(a.load).map_err(e("load action"))?;
            let store = StoreAction::from_raw(a.store).map_err(e("store action"))?;
            if !a.texture.is_null() {
                let tex = get(a.texture)?.0.live()?;
                if let Some(rot) = tex.rotated_surface() {
                    if load == LoadAction::Load {
                        rot.encode_load(&cb.0, &cb.1, &*tex)?;
                    }
                    if matches!(store, StoreAction::Store | StoreAction::StoreAndMultisampleResolve) {
                        post_rotates.push(crate::rotation::PendingRotate {
                            surface: Arc::clone(rot),
                            twin: (**tex).clone(),
                        });
                    }
                }
            }
            if !a.resolve_texture.is_null() {
                let rtex = get(a.resolve_texture)?.0.live()?;
                if let Some(rot) = rtex.rotated_surface() {
                    if matches!(store, StoreAction::MultisampleResolve | StoreAction::StoreAndMultisampleResolve) {
                        post_rotates.push(crate::rotation::PendingRotate {
                            surface: Arc::clone(rot),
                            twin: (**rtex).clone(),
                        });
                    }
                }
            }
        }
        let mut separated_depth_stencil = None;
        let encoder = match cb.0.render_command_encoder(&pass) {
            Ok(encoder) => encoder,
            Err(metal2vulkan_runtime::Error::Unsupported(metal2vulkan_runtime::Gap::RenderPass {
                kind: metal2vulkan_runtime::RenderPassKind::DepthStencilViews,
            })) => {
                let emulation = crate::depth_stencil::Emulation::prepare(
                    &cb.6,
                    &cb.1,
                    &cb.0,
                    &mut pass,
                    get(d.depth.texture)?.0.live()?.backing_identity(),
                    get(d.stencil.texture)?.0.live()?.backing_identity(),
                )?;
                cb.3.lock().unwrap_or_else(|e| e.into_inner()).push(emulation.owner());
                let encoder = cb.0.render_command_encoder(&pass).map_err(e("packed depth/stencil encoder"))?;
                separated_depth_stencil = Some(emulation);
                encoder
            }
            Err(error) => return Err(format!("render encoder: {error:?}")),
        };
        let post_rotate_cb = if post_rotates.is_empty() {
            None
        } else {
            Some((cb.0.clone(), cb.1.clone()))
        };
        Ok(boxed(NmbEncoder {
            command_buffer_id: cb.2,
            kind: NmbEncoderKind::Render(encoder),
            post_rotate_cb,
            post_rotates,
            separated_depth_stencil,
        }))"""

    new_render_rot = """        let cb = get(command_buffer)?;
        let mut rot_slots: [Option<crate::rotation::PendingRotateSlot>; 8] =
            std::array::from_fn(|_| None);
        let mut has_rot_slot = false;
        for (idx, (slot, a)) in pass.color_attachments.iter_mut().zip(d.colors.iter()).enumerate() {
            let load = LoadAction::from_raw(a.load).map_err(e("load action"))?;
            let store = StoreAction::from_raw(a.store).map_err(e("store action"))?;
            let mut color_rot = None;
            let mut resolve_rot = None;
            if !a.texture.is_null() {
                let tex = get(a.texture)?.0.live()?;
                if let Some(rot) = tex.rotated_surface() {
                    if load == LoadAction::Load {
                        rot.encode_load(&cb.0, &cb.1, &*tex)?;
                    }
                    slot.texture = Some(rot.twin.clone());
                    color_rot = Some((Arc::clone(rot), (**tex).clone()));
                }
            }
            if !a.resolve_texture.is_null() {
                let rtex = get(a.resolve_texture)?.0.live()?;
                if let Some(rot) = rtex.rotated_surface() {
                    slot.resolve_texture = Some(rot.twin.clone());
                    resolve_rot = Some((Arc::clone(rot), (**rtex).clone()));
                }
            }
            if color_rot.is_some() || resolve_rot.is_some() {
                rot_slots[idx] = Some(crate::rotation::PendingRotateSlot {
                    color: color_rot,
                    resolve: resolve_rot,
                    store,
                });
                has_rot_slot = true;
            }
        }
        let mut separated_depth_stencil = None;
        let encoder = match cb.0.render_command_encoder(&pass) {
            Ok(encoder) => encoder,
            Err(metal2vulkan_runtime::Error::Unsupported(metal2vulkan_runtime::Gap::RenderPass {
                kind: metal2vulkan_runtime::RenderPassKind::DepthStencilViews,
            })) => {
                let emulation = crate::depth_stencil::Emulation::prepare(
                    &cb.6,
                    &cb.1,
                    &cb.0,
                    &mut pass,
                    get(d.depth.texture)?.0.live()?.backing_identity(),
                    get(d.stencil.texture)?.0.live()?.backing_identity(),
                )?;
                cb.3.lock().unwrap_or_else(|e| e.into_inner()).push(emulation.owner());
                let encoder = cb.0.render_command_encoder(&pass).map_err(e("packed depth/stencil encoder"))?;
                separated_depth_stencil = Some(emulation);
                encoder
            }
            Err(error) => return Err(format!("render encoder: {error:?}")),
        };
        let post_rotate_cb = if has_rot_slot {
            Some((cb.0.clone(), cb.1.clone()))
        } else {
            None
        };
        Ok(boxed(NmbEncoder {
            command_buffer_id: cb.2,
            kind: NmbEncoderKind::Render(encoder),
            post_rotate_cb,
            rot_slots,
            separated_depth_stencil,
        }))"""

    src = replace_once(src, old_render_rot, new_render_rot, "nmb_render_encoder_new")

    old_end = """        let NmbEncoder { kind, post_rotate_cb, post_rotates, separated_depth_stencil, .. } = *encoder;
        match kind {
            NmbEncoderKind::Compute(c) => c.end_encoding(),
            NmbEncoderKind::Render(r) => r.end_encoding(),
            NmbEncoderKind::Blit(b) => b.end_encoding(),
        };
        if let Some(separated) = separated_depth_stencil {
            separated.finish()?;
        }
        if let Some((cb, dev)) = post_rotate_cb {
            for pending in post_rotates {
                pending.surface.encode_store(&cb, &dev, &pending.twin)?;
            }
        }"""

    new_end = """        let NmbEncoder { kind, post_rotate_cb, rot_slots, separated_depth_stencil, .. } = *encoder;
        match kind {
            NmbEncoderKind::Compute(c) => c.end_encoding(),
            NmbEncoderKind::Render(r) => r.end_encoding(),
            NmbEncoderKind::Blit(b) => b.end_encoding(),
        };
        if let Some(separated) = separated_depth_stencil {
            separated.finish()?;
        }
        if let Some((cb, dev)) = post_rotate_cb {
            for slot in rot_slots.into_iter().flatten() {
                let store_color = slot.should_store_color();
                let store_resolve = slot.should_store_resolve();
                if store_color {
                    if let Some((rot, phys)) = slot.color {
                        rot.encode_store(&cb, &dev, &phys)?;
                    }
                }
                if store_resolve {
                    if let Some((rrot, rphys)) = slot.resolve {
                        rrot.encode_store(&cb, &dev, &rphys)?;
                    }
                }
            }
        }"""

    src = replace_once(src, old_end, new_end, "nmb_encoder_end")

    old_set_store = """#[unsafe(no_mangle)]
pub extern "C" fn nmb_render_set_color_store_action(encoder: *mut NmbEncoder, action: u64, index: u32) -> bool {
    guard(false, || {
        let action = StoreAction::from_raw(action).map_err(e("store action"))?;
        render(encoder)?
            .set_color_store_action(action, index as usize)
            .map_err(e("color store action"))?;
        Ok(true)
    })
}"""

    new_set_store = """#[unsafe(no_mangle)]
pub extern "C" fn nmb_render_set_color_store_action(encoder: *mut NmbEncoder, action: u64, index: u32) -> bool {
    guard(false, || {
        let action = StoreAction::from_raw(action).map_err(e("store action"))?;
        let enc = get_mut(encoder)?;
        match &mut enc.kind {
            NmbEncoderKind::Render(r) => r
                .set_color_store_action(action, index as usize)
                .map_err(e("color store action"))?,
            _ => return Err("not a render encoder".into()),
        }
        if let Some(slot) = enc.rot_slots.get_mut(index as usize).and_then(Option::as_mut) {
            slot.store = action;
        }
        Ok(true)
    })
}"""

    src = replace_once(src, old_set_store, new_set_store, "nmb_render_set_color_store_action")

    # Remove stale is_rotated_row_pitch_short() refusals on blits since self.raw is now the
    # physical stored IOSurface texture whose row pitch covers its full stored width.
    src = replace_once(
        src,
        """        let dst = get(destination)?.0.live()?;
        if src.is_rotated_row_pitch_short() || dst.is_rotated_row_pitch_short() {
            return Err("rotated texture direct blit refused".into());
        }
        blit(encoder)?.copy_from_texture(&*src,""",
        """        let dst = get(destination)?.0.live()?;
        blit(encoder)?.copy_from_texture(&*src,""",
        "nmb_blit_copy_texture",
    )
    src = replace_once(
        src,
        """        let dst = get(destination)?.0.live()?;
        if dst.is_rotated_row_pitch_short() {
            return Err("rotated texture direct buffer-to-texture blit refused".into());
        }
        blit(encoder)?.copy_from_buffer_with_options(&*get(source)?.0.live()?,""",
        """        let dst = get(destination)?.0.live()?;
        blit(encoder)?.copy_from_buffer_with_options(&*get(source)?.0.live()?,""",
        "nmb_blit_buffer_to_texture_options",
    )
    src = replace_once(
        src,
        """        let src = get(source)?.0.live()?;
        if src.is_rotated_row_pitch_short() {
            return Err("rotated texture direct texture-to-buffer blit refused".into());
        }
        src.refresh_ycbcr_for_use(use_tag)?;""",
        """        let src = get(source)?.0.live()?;
        src.refresh_ycbcr_for_use(use_tag)?;""",
        "nmb_blit_texture_to_buffer_options",
    )

    # Add single-sample resolve copy helper for rotated resolve targets.
    marker_after_blit = """        blit(encoder)?.copy_from_texture(&*src,
            metal2vulkan_runtime::TexturePlace { slice: narrow(source_slice)?, level: narrow(source_level)?, origin: origin(source_origin)? },
            size(extent)?, &*dst,
            metal2vulkan_runtime::TexturePlace { slice: narrow(destination_slice)?, level: narrow(destination_level)?, origin: origin(destination_origin)? })
            .map_err(e("texture copy"))?;
        Ok(true)
    })
}"""

    resolve_helper = marker_after_blit + """

/// G56: Single-sample MSAA resolve copy helper. When `destination` is a rotated IOSurface texture
/// and `source` is an unrotated logical-extent texture, copy into `dst.rot.twin` and turn into the
/// physical IOSurface in the same command buffer; otherwise perform a normal physical blit.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn nmb_single_sample_resolve_copy(
    command_buffer: *mut NmbCommandBuffer,
    source: *mut NmbTexture,
    source_slice: u64,
    source_level: u64,
    source_origin: *const u64,
    extent: *const u64,
    destination: *mut NmbTexture,
    destination_slice: u64,
    destination_level: u64,
    destination_origin: *const u64,
) -> bool {
    guard(false, || {
        let cb = get(command_buffer)?;
        let src = get(source)?.0.live()?;
        src.refresh_ycbcr_for_use(cb.2)?;
        let dst = get(destination)?.0.live()?;
        let src_place = metal2vulkan_runtime::TexturePlace {
            slice: narrow(source_slice)?,
            level: narrow(source_level)?,
            origin: origin(source_origin)?,
        };
        let dst_place = metal2vulkan_runtime::TexturePlace {
            slice: narrow(destination_slice)?,
            level: narrow(destination_level)?,
            origin: origin(destination_origin)?,
        };
        let copy_size = size(extent)?;
        if let Some(rot) = dst.rotated_surface() {
            let src_raw = src.rotated_surface().map(|r| &r.twin).unwrap_or(&*src);
            let mut blit = cb.0.blit_command_encoder().map_err(e("single-sample resolve blit"))?;
            blit.copy_from_texture(src_raw, src_place, copy_size, &rot.twin, dst_place)
                .map_err(e("single-sample rotated resolve copy"))?;
            blit.end_encoding();
            rot.encode_store(&cb.0, &cb.1, &*dst)?;
        } else {
            let mut blit = cb.0.blit_command_encoder().map_err(e("single-sample resolve blit"))?;
            blit.copy_from_texture(&*src, src_place, copy_size, &*dst, dst_place)
                .map_err(e("single-sample resolve copy"))?;
            blit.end_encoding();
        }
        Ok(true)
    })
}"""
    src = replace_once(src, marker_after_blit, resolve_helper, "add nmb_single_sample_resolve_copy")
    return src


def patch_objects_h(src: str) -> str:
    old = """bool nmb_blit_copy_texture(NmbEncoder *, NmbTexture *source, uint64_t source_slice, uint64_t source_level, const uint64_t source_origin[3],
                           const uint64_t size[3], NmbTexture *destination, uint64_t destination_slice, uint64_t destination_level,
                           const uint64_t destination_origin[3]);"""
    new = old + """
bool nmb_single_sample_resolve_copy(NmbCommandBuffer *command_buffer, NmbTexture *source, uint64_t source_slice,
                                    uint64_t source_level, const uint64_t source_origin[3], const uint64_t size[3],
                                    NmbTexture *destination, uint64_t destination_slice, uint64_t destination_level,
                                    const uint64_t destination_origin[3]);"""
    return replace_once(src, old, new, "NativeMetalObjects.h")


def patch_frontend_mm(src: str) -> str:
    old = """   if(anyActive) {
    NmbEncoder *blit=nmb_blit_encoder_new(enc->_commandBuffer.handle);
    if(!blit){[enc check:false what:"single-sample resolve"];delete enc->_resolveCopies;enc->_resolveCopies=nullptr;return;}
    for(const auto &c:*enc->_resolveCopies)
     if(c.active)
      encCheck(enc,nmb_blit_copy_texture(blit,c.source,c.sourceSlice,c.sourceLevel,c.sourceOrigin.data(),c.size.data(),
        c.destination,c.destinationSlice,c.destinationLevel,c.destinationOrigin.data()),"single-sample resolve");
    encCheck(enc,nmb_encoder_end(blit),"single-sample resolve end");
   }"""
    new = """   if(anyActive) {
    for(const auto &c:*enc->_resolveCopies)
     if(c.active)
      encCheck(enc,nmb_single_sample_resolve_copy(enc->_commandBuffer.handle,c.source,c.sourceSlice,c.sourceLevel,
        c.sourceOrigin.data(),c.size.data(),c.destination,c.destinationSlice,c.destinationLevel,
        c.destinationOrigin.data()),"single-sample resolve");
   }"""
    return replace_once(src, old, new, "NativeBridgeMetalFrontend.mm resolveCopies")


def patch_plugin_mm(src: str) -> str:
    src = replace_once(src, EXPECTED_G55_COMP, COMPONENT_ID, "plugin component ID")
    if "G55-v81" in src:
        src = src.replace("G55-v81", "G55-v81+G56-v82", 1)
    return src


def compute_runtime_id() -> str:
    h = hashlib.sha256()
    for p in sorted((AM_DIR / "bridge").glob("*.rs")) + [AM_DIR / "shaders/rotate_surface.ll"]:
        h.update(p.name.encode("utf-8"))
        h.update(p.read_bytes())
    return "g56-" + h.hexdigest()[:12]


def bridge_env(rid: str, *, for_ios: bool, jobs: int) -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    env["CARGO_BUILD_JOBS"] = str(jobs)
    env["NMB_RUNTIME_ID"] = rid
    env["NMB_COMPONENT_ID"] = COMPONENT_ID
    env["NMB_FIXTURE_AIR"] = str(BB_DIR / "runtime_examples.air")
    env["NMB_FC_AIR"] = str(BB_DIR / "function_constant.air")
    env["NMB_YCBCR_AIR"] = str(BB_DIR / "ycbcr_convert.air")
    env["NMB_SCANOUT_AIR"] = str(BB_DIR / "scanout_convert.air")
    env["NMB_ROTATE_AIR"] = str(BB_DIR / "rotate_surface.air")
    if for_ios:
        env["CC_arm64e_apple_ios_pauth"] = RO_IOS_CLANG
        env["AR_arm64e_apple_ios_pauth"] = "/opt/unixnu-linux/CommandLineTools/usr/bin/ar"
        env["CARGO_TARGET_ARM64E_APPLE_IOS_PAUTH_LINKER"] = RO_IOS_CLANG
        env["SDKROOT"] = str(RO_SDK)
    return env


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args()

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    for bp in sorted(OUT_BRIDGE.glob("libnative_metal_bridge_gpu*.a")):
        if bp.name != BRIDGE_A.name:
            preserved[f"bridge/{bp.name}"] = sha256_file(bp)
    assert "RedwoodMetal_gpu55" in preserved, "Missing RedwoodMetal_gpu55!"

    all_diffs: list[str] = []
    patches = [
        (AM_DIR / "shaders/rotate_surface.ll", "rotate_surface.ll", lambda _: ROTATE_SURFACE_LL_NEW),
        (AM_DIR / "bridge/NativeMetalRotation.rs", "NativeMetalRotation.rs", lambda _: NATIVE_METAL_ROTATION_RS_NEW),
        (AM_DIR / "bridge/NativeMetalTexture.rs", "NativeMetalTexture.rs", patch_texture_rs),
        (AM_DIR / "bridge/NativeMetalObjects.rs", "NativeMetalObjects.rs", patch_objects_rs),
        (AM_DIR / "bridge/NativeMetalObjects.h", "NativeMetalObjects.h", patch_objects_h),
        (AM_DIR / "NativeBridgeMetalFrontend.mm", "NativeBridgeMetalFrontend.mm", patch_frontend_mm),
        (WORK_ROOT / "g1-RedwoodMetalPlugin.mm", "g1-RedwoodMetalPlugin.mm", patch_plugin_mm),
    ]
    for path, key, fn in patches:
        old = snapshot_or_restore(path, key)
        new = fn(old)
        path.write_text(new, encoding="utf-8", newline="\n")
        all_diffs.extend(
            difflib.unified_diff(
                old.splitlines(keepends=True),
                new.splitlines(keepends=True),
                f"a/{key}",
                f"b/{key}",
                n=3,
            )
        )

    OUT_PATCH.write_text("".join(all_diffs), encoding="utf-8", newline="\n")
    print(f"Exported {OUT_PATCH} ({OUT_PATCH.stat().st_size:,} B)", flush=True)

    # Assemble updated rotate_surface.air with llvm-as-18 (backing up original once)
    orig_air_snap = PRE_DIR / "rotate_surface.air.orig"
    rotate_air = BB_DIR / "rotate_surface.air"
    if rotate_air.exists() and not orig_air_snap.exists():
        shutil.copy2(rotate_air, orig_air_snap)
    run([LLVM_AS, str(AM_DIR / "shaders/rotate_surface.ll"), "-o", str(rotate_air)], timeout=60)
    print(f"Assembled {rotate_air} ({rotate_air.stat().st_size:,} B)", flush=True)

    rid = compute_runtime_id()
    print(f"Computed deterministic Runtime ID = {rid}", flush=True)

    if not args.skip_tests:
        print("=== [TEST] AdrenoMetal bridge unit tests (including G56 M4 rotation + AIR->SPIR-V) ===", flush=True)
        env_host = bridge_env(rid, for_ios=False, jobs=4)
        run(
            [
                CARGO, "test", "-j4", "--offline",
                "--manifest-path", str(BB_DIR / "Cargo.toml"),
                "--lib",
                "--target-dir", str(HOST_TARGET_DIR),
            ],
            env=env_host,
            timeout=300,
        )

    print("=== [BUILD] arm64e PAC00 Rust Bridge + Objective-C++ Frontend + Bundle Link ===", flush=True)
    OUT_BRIDGE.mkdir(parents=True, exist_ok=True)
    env_ios = bridge_env(rid, for_ios=True, jobs=4)
    run(
        [
            CARGO, "+nightly", "build", "--release", "-j4", "--offline",
            "--manifest-path", str(BB_DIR / "Cargo.toml"),
            "--target", str(RO_PAUTH_JSON),
            "-Zjson-target-spec", "-Zbuild-std=std,panic_unwind",
            "--target-dir", str(TARGET_DIR),
            "--lib",
        ],
        env=env_ios,
        timeout=600,
    )
    src_a = TARGET_DIR / "arm64e-apple-ios-pauth/release/libnative_metal_bridge.a"
    shutil.copy2(src_a, BRIDGE_A)
    print(f"Built staticlib: {BRIDGE_A} ({BRIDGE_A.stat().st_size:,} B, sha256={sha256_file(BRIDGE_A)})", flush=True)

    BP_DIR.mkdir(parents=True, exist_ok=True)
    primelist_path = BP_DIR / "nx789j_ios26_g56.primelist"
    shutil.copy2(PRIMELIST_G53, primelist_path)

    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"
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
    run(common_flags + ["-c", str(fe_mm), "-o", str(fe_o)], timeout=180)
    run(common_flags + ["-c", str(plugin_mm), "-o", str(pl_o)], timeout=180)

    bundle_bin = BP_DIR / "RedwoodMetal"
    run(
        [
            CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(RO_SDK), f"--ld-path={LD64}",
            "-bundle", "-fstack-protector-strong",
            str(RO_PM4_O), str(fe_o), str(pl_o), str(BRIDGE_A),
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
    run([CODESIGN, "-s", "-", "-f", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-v", str(bundle_bin)], timeout=60)
    shutil.copy2(bundle_bin, OUT_BIN)

    raw = OUT_BIN.read_bytes()
    for m in [b"G56-v82", b"rotate_turn_fragment"]:
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu56"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for k, expected in preserved.items():
        p = OUT_BRIDGE / k.split("/", 1)[1] if k.startswith("bridge/") else OUT_DIR / k
        assert sha256_file(p) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"Runtime ID = {rid}", flush=True)
    print(f"SHA256 RedwoodMetal_gpu56 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)", flush=True)
    print("REDWOOD_METAL_GPU56_V82_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
