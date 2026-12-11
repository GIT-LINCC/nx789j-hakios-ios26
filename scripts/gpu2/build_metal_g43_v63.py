#!/usr/bin/env python3
"""Snapshot-backed incremental builder for RedwoodMetal G43/v63 (RedwoodMetal_gpu43).

Builds cleanly on top of RedwoodMetal G42/v59 (AdrenoMetal + metal2vulkan) with:
  1. UniXNU/AdrenoMetal PR #80 Part 3 (0092 + NativeMetalDepthStencil.rs):
     - Separate Depth32Float + Stencil8 attachment emulation via bounded per-queue D32S8 scratch
       and GPU plane copies (fixes AppleMetalGLRenderer GLES2/GLES3 D24S8 FBO black output and
       Unity/Genshin separate D32/S8 render passes without CPU mapping).
     - Runtime patch 0092 (metal2vulkan-runtime): per-aspect depth/stencil image copies in
       render_encoder.rs and single-sample depth/stencil attachment read shadows in texture.rs.
  2. iOS 26 Apple AIR `simd_vote::all()` / `simd_vote::any()` canonicalization
     (`metal2vulkan-air/src/canon/simd_vote.rs`):
     - Expands `air.simd_vote_all.i64`, `air.simd_vote_any.i64`, `air.quad_vote_all.i16`,
       `air.quad_vote_any.i16` before SCCP & lowering (`any` -> `v != 0`, `all` ->
       `(v & active_threads_mask()) == active_threads_mask()`), fixing `SystemCheck` `metal.simd2`
       with zero public API (`api_signatures.tsv`) changes.
  3. Plugin banner + component ID update to `g43-v63` (preserving all M42 GLES triangle-fan /
     line-loop lowering in NativeBridgeMetalFrontend.mm).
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
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")
RO_PAUTH_JSON = RO_T117_ROOT / "arm64e-apple-ios-pauth.json"
RO_IOS_CLANG = "/root/hakios-nx789j/clang-bin/ios-clang"
LLVM24_AS_SHIM = WORK_ROOT / "llvm24-as"

PRIMELIST_G42 = WORK_ROOT / "build-plugin-g42-v59/nx789j_ios26_g42.primelist"
SNAP_DIR = GPU_ROOT / ".g43_metal_pre"
BP_DIR = WORK_ROOT / "build-plugin-g43-v63"
OUT_DIR = GPU_ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu43"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu43.a"
OUT_M2V_PATCH = OUT_DIR / "g43-v63-m2v.patch"
OUT_AM_PATCH = OUT_DIR / "g43-v63-adrenometal.patch"
OUT_PL_PATCH = OUT_DIR / "g43-v63-plugin.patch"

CARGO = "/root/.cargo/bin/cargo"
CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

EXPECTED_G42_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g42-v59"
COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr80-pr84-pr86-pr88-pr89-nx789j-g43-v63"


SIMD_VOTE_RS = r'''//! Expand Apple AIR `simd_vote::all()` / `simd_vote::any()` (and quad equivalents).
//!
//! Newer iOS 26 Metal compilers emit:
//!   - `air.simd_vote_all.i64(i64) -> i1`
//!   - `air.simd_vote_any.i64(i64) -> i1`
//!   - `air.quad_vote_all.i16(i16) -> i1`
//!   - `air.quad_vote_any.i16(i16) -> i1`
//!
//! Lowering them here before SCCP keeps `metal2vulkan`'s public API surface untouched and reuses
//! the existing `air.{simd,quad}_active_threads_mask` handling across uniform, divergent, and
//! emulated-simdgroup tiers:
//!   - `*_vote_any(v)` -> `icmp ne v, 0`
//!   - `*_vote_all(v)` -> `act = *_active_threads_mask(); icmp eq (and v, act), act`

use crate::budget::Meter;
use crate::error::Error;
use crate::ir::{
    ArgIdx, BinOp, Body, CallConv, Callee, FnAttrs, FuncId, Function, InstId, InstKind,
    IntPredicate, Linkage, ModuleParts, Param, ParamAttrs, Type, TypeId, UnnamedAddr, Value,
    Visibility,
};

use super::inline;
use super::out::Out;
use super::rewrite::invariant;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum VoteOp {
    SimdAll,
    SimdAny,
    QuadAll,
    QuadAny,
}

impl VoteOp {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "air.simd_vote_all.i64" => Some(Self::SimdAll),
            "air.simd_vote_any.i64" => Some(Self::SimdAny),
            "air.quad_vote_all.i16" => Some(Self::QuadAll),
            "air.quad_vote_any.i16" => Some(Self::QuadAny),
            _ => None,
        }
    }

    fn bits(self) -> u8 {
        match self {
            Self::SimdAll | Self::SimdAny => 64,
            Self::QuadAll | Self::QuadAny => 16,
        }
    }

    fn active_mask_intrinsic(self) -> Option<&'static str> {
        match self {
            Self::SimdAll => Some("air.simd_active_threads_mask.i64"),
            Self::QuadAll => Some("air.quad_active_threads_mask"),
            Self::SimdAny | Self::QuadAny => None,
        }
    }
}

fn declares_sites(parts: &ModuleParts, m: &mut Meter) -> Result<bool, Error> {
    for f in parts.funcs.values() {
        m.tick(1)?;
        if f.body.is_some() {
            continue;
        }
        let found = parts
            .symbols
            .get(f.name)
            .and_then(|n| std::str::from_utf8(n).ok())
            .and_then(VoteOp::parse)
            .is_some();
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

fn matches_signature(parts: &ModuleParts, ty: TypeId, bits: u8) -> bool {
    let Some(Type::Function { ret, params, vararg: false }) = parts.types.get(ty) else {
        return false;
    };
    if params.len() != 1 {
        return false;
    }
    matches!(parts.types.get(*ret), Some(Type::Int(1)))
        && matches!(parts.types.get(params[0]), Some(Type::Int(b)) if *b == bits)
}

pub(super) fn expand(
    body: Body,
    parts: &mut ModuleParts,
    func: FuncId,
    m: &mut Meter,
) -> Result<Body, Error> {
    if !declares_sites(parts, m)? {
        return Ok(body);
    }
    let mut plans: Vec<(InstId, VoteOp, FuncId)> = Vec::new();
    for (id, inst) in body.insts.iter() {
        m.tick(1)?;
        let InstKind::Call(call) = &inst.kind else {
            continue;
        };
        let Callee::UnknownIntrinsic(decl) = call.callee else {
            continue;
        };
        let Some(f) = parts.funcs.get(decl) else {
            continue;
        };
        let Some(op) = parts
            .symbols
            .get(f.name)
            .and_then(|n| std::str::from_utf8(n).ok())
            .and_then(VoteOp::parse)
        else {
            continue;
        };
        if call.args.len() == 1 && matches_signature(parts, f.ty, op.bits()) {
            m.reserve(&mut plans, 1)?;
            plans.push((id, op, decl));
        }
    }
    if plans.is_empty() {
        m.release(plans.capacity() * std::mem::size_of::<(InstId, VoteOp, FuncId)>());
        return Ok(body);
    }

    let mut made: Vec<((VoteOp, FuncId), FuncId)> = Vec::new();
    let mut calls = Vec::new();
    m.reserve(&mut calls, plans.len())?;
    for &(id, op, decl) in &plans {
        let f = match made.iter().find(|(k, _)| *k == (op, decl)) {
            Some(&(_, f)) => f,
            None => {
                let f = build_helper(parts, op, decl, m)?;
                m.reserve(&mut made, 1)?;
                made.push(((op, decl), f));
                f
            }
        };
        calls.push((id, f));
    }
    m.release(made.capacity() * std::mem::size_of::<((VoteOp, FuncId), FuncId)>());
    drop(made);
    m.release(plans.capacity() * std::mem::size_of::<(InstId, VoteOp, FuncId)>());
    drop(plans);

    inline::inline_calls(
        body,
        parts,
        func,
        calls,
        "an expanded simd vote was not inlined",
        m,
    )
}

fn build_helper(
    parts: &mut ModuleParts,
    op: VoteOp,
    decl: FuncId,
    m: &mut Meter,
) -> Result<FuncId, Error> {
    let ty = parts
        .funcs
        .get(decl)
        .map(|f| f.ty)
        .ok_or_else(|| invariant("a simd vote declaration out of range"))?;
    let bits = op.bits();
    let mut out = Out::new(parts);
    out.open(None)?;
    let mask_ty = out.int_ty(bits, m)?;
    let v = Value::Arg(ArgIdx::new(0));
    let res = if let Some(active_name) = op.active_mask_intrinsic() {
        let act = out.intrinsic(active_name, mask_ty, &[], &[], m)?;
        let masked = out.bin(mask_ty, BinOp::And, v, act, m)?;
        out.icmp(IntPredicate::Eq, masked, act, m)?
    } else {
        let zero = out.int(bits, 0, m)?;
        out.icmp(IntPredicate::Ne, v, zero, m)?
    };
    out.ret(Some(res), m)?;
    let Out { body, parts, .. } = out;
    let name = format!("__m2v.simd_vote.{}", parts.funcs.len());
    let name = parts.symbols.intern(name.as_bytes(), m)?;
    let f = Function {
        name,
        ty,
        linkage: Linkage::Internal,
        visibility: Visibility::Default,
        unnamed_addr: UnnamedAddr::Significant,
        cconv: CallConv::C,
        attrs: FnAttrs::default(),
        ret_attrs: ParamAttrs::default(),
        params: Box::new([Param::default()]),
        body: Some(body),
        section: None,
        align: None,
    };
    parts.funcs.push(f, m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::Budget;
    use crate::ir::{Call, FastMath, TailKind};

    fn make_vote_module(intrinsic_name: &str, bits: u8) -> (ModuleParts, FuncId, Body) {
        let budget = Budget::default();
        let mut m = Meter::new(&budget);
        let mut parts = ModuleParts::default();
        let i1 = parts.types.intern(Type::Int(1), &mut m).unwrap();
        let it = parts.types.intern(Type::Int(bits), &mut m).unwrap();
        let fty = parts
            .types
            .intern(Type::Function { ret: i1, params: Box::new([it]), vararg: false }, &mut m)
            .unwrap();
        let decl_sym = parts.symbols.intern(intrinsic_name.as_bytes(), &mut m).unwrap();
        let decl = parts
            .funcs
            .push(
                Function {
                    name: decl_sym,
                    ty: fty,
                    linkage: Linkage::External,
                    visibility: Visibility::Default,
                    unnamed_addr: UnnamedAddr::Significant,
                    cconv: CallConv::C,
                    attrs: FnAttrs::default(),
                    ret_attrs: ParamAttrs::default(),
                    params: Box::new([Param::default()]),
                    body: None,
                    section: None,
                    align: None,
                },
                &mut m,
            )
            .unwrap();
        let entry_sym = parts.symbols.intern(b"entry", &mut m).unwrap();
        let body = {
            let mut out = Out::new(&mut parts);
            out.open(None).unwrap();
            let call_val = out
                .push(
                    i1,
                    InstKind::Call(Box::new(Call {
                        callee: Callee::UnknownIntrinsic(decl),
                        args: Box::new([Value::Arg(ArgIdx::new(0))]),
                        fmf: FastMath::default(),
                        tail: TailKind::default(),
                        attrs: None,
                        range: None,
                    })),
                    &mut m,
                )
                .unwrap();
            out.ret(Some(call_val), &mut m).unwrap();
            out.body
        };
        let entry = parts
            .funcs
            .push(
                Function {
                    name: entry_sym,
                    ty: fty,
                    linkage: Linkage::External,
                    visibility: Visibility::Default,
                    unnamed_addr: UnnamedAddr::Significant,
                    cconv: CallConv::C,
                    attrs: FnAttrs::default(),
                    ret_attrs: ParamAttrs::default(),
                    params: Box::new([Param::default()]),
                    body: Some(Body::default()),
                    section: None,
                    align: None,
                },
                &mut m,
            )
            .unwrap();
        (parts, entry, body)
    }

    #[test]
    fn simd_vote_all_and_any_expand_without_unknown_intrinsic() {
        let budget = Budget::default();
        for (name, bits, expects_active) in [
            ("air.simd_vote_all.i64", 64, true),
            ("air.simd_vote_any.i64", 64, false),
            ("air.quad_vote_all.i16", 16, true),
            ("air.quad_vote_any.i16", 16, false),
        ] {
            let mut m = Meter::new(&budget);
            let (mut parts, entry, body) = make_vote_module(name, bits);
            let expanded = expand(body, &mut parts, entry, &mut m).expect("expand ok");
            let mut saw_unknown = false;
            let mut saw_active = false;
            let mut saw_icmp = false;
            for (_, inst) in expanded.insts.iter() {
                match &inst.kind {
                    InstKind::Call(c) => match c.callee {
                        Callee::UnknownIntrinsic(_) => saw_unknown = true,
                        Callee::Air { .. } => saw_active = true,
                        _ => {}
                    },
                    InstKind::ICmp { .. } => saw_icmp = true,
                    _ => {}
                }
            }
            assert!(!saw_unknown, "{name}: UnknownIntrinsic survived");
            assert_eq!(saw_active, expects_active, "{name}: active mask mismatch");
            assert!(saw_icmp, "{name}: expected ICmp");
        }
    }
}
'''


DEPTH_STENCIL_RS = r'''// SPDX-License-Identifier: MIT
//! Separate Metal depth/stencil attachments over one Vulkan depth/stencil image.
//! GPU plane copies preserve the original textures; no CPU mapping or format reinterpretation.

use crate::resources::{Buffer, ResourceOptions};
use crate::texture::{Texture, TextureDescriptor};
use metal2vulkan::metal::{PixelFormat as P, TextureType, TextureUsage};
use metal2vulkan::pipeline::RenderPipelineDescriptor;
use metal2vulkan_runtime as rt;
use std::sync::{Arc, Mutex};

fn error(what: &'static str) -> impl FnOnce(rt::Error) -> String {
    move |e| format!("separate depth/stencil {what}: {e:?}")
}

fn pair(depth: P, stencil: P) -> bool {
    matches!(depth, P::Depth32Float | P::Depth32FloatStencil8)
        && matches!(stencil, P::Stencil8 | P::X32Stencil8 | P::Depth32FloatStencil8)
}

pub fn normalize_pipeline(d: &mut RenderPipelineDescriptor) {
    if matches!((d.depth_format, d.stencil_format), (Some(a), Some(b)) if a != b && pair(a, b)) {
        d.depth_format = Some(P::Depth32FloatStencil8);
        d.stencil_format = Some(P::Depth32FloatStencil8);
    }
}

#[derive(Default)]
pub struct Pool(Mutex<Vec<Arc<Scratch>>>);

struct Scratch {
    size: [u32; 2],
    packed: Texture,
    stencil_view: rt::Texture,
    _stencil_index: crate::ownership::Reservation,
    depth_bytes: Buffer,
    stencil_bytes: Buffer,
    depth_layout: rt::BufferLayout,
    stencil_layout: rt::BufferLayout,
}

impl Scratch {
    fn new(device: &rt::Device, size: [u32; 2]) -> Result<Self, String> {
        let mut d = TextureDescriptor::texture_2d(P::Depth32FloatStencil8, size[0] as u64, size[1] as u64, false);
        d.usage = TextureUsage::RENDER_TARGET | TextureUsage::SHADER_READ | TextureUsage::PIXEL_FORMAT_VIEW;
        d.resource_options = ResourceOptions::private();
        let packed = Texture::allocate(device, &d)?;
        let index = crate::ownership::reserve(device, rt::IndexClass::Texture)?;
        let stencil_view = (&*packed)
            .new_texture_view(P::X32Stencil8, TextureType::Type2D, 0..1, 0..1, Some(index.index()))
            .map_err(error("stencil view"))?;
        let layout = |bpp: u64| rt::BufferLayout {
            bytes_per_row: ((size[0] as u64 * bpp + 255) / 256) * 256,
            ..rt::BufferLayout::default()
        };
        let depth_layout = layout(4);
        let stencil_layout = layout(1);
        let depth_bytes = Buffer::allocate(device, depth_layout.bytes_per_row * size[1] as u64, ResourceOptions::private(), None)?;
        let stencil_bytes = Buffer::allocate(device, stencil_layout.bytes_per_row * size[1] as u64, ResourceOptions::private(), None)?;
        Ok(Self {
            size,
            packed,
            stencil_view,
            _stencil_index: index,
            depth_bytes,
            stencil_bytes,
            depth_layout,
            stencil_layout,
        })
    }
}

impl Pool {
    fn take(&self, device: &rt::Device, size: [u32; 2]) -> Result<Arc<Scratch>, String> {
        let mut cache = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(at) = cache.iter().position(|entry| entry.size == size) {
            let entry = cache.remove(at);
            cache.push(entry.clone());
            return Ok(entry);
        }
        let entry = Arc::new(Scratch::new(device, size)?);
        // A queue executes its command buffers in order. Reuse across its passes is safe;
        // every recording keeps its own Arc until completion, including cache eviction.
        if cache.len() == 2 {
            cache.remove(0);
        }
        cache.push(entry.clone());
        Ok(entry)
    }
}

pub struct Emulation {
    command: rt::CommandBuffer,
    scratch: Arc<Scratch>,
    depth: rt::Texture,
    stencil: rt::Texture,
    depth_place: rt::TexturePlace,
    stencil_place: rt::TexturePlace,
    depth_identity: usize,
    stencil_identity: usize,
    reach: [u32; 3],
}

impl Emulation {
    pub fn prepare(
        pool: &Pool,
        device: &rt::Device,
        command: &rt::CommandBuffer,
        pass: &mut rt::RenderPassDescriptor,
        depth_identity: usize,
        stencil_identity: usize,
    ) -> Result<Self, String> {
        let depth = pass.depth_attachment.texture.as_ref().ok_or("missing separate depth")?.clone();
        let stencil = pass.stencil_attachment.texture.as_ref().ok_or("missing separate stencil")?.clone();
        let (d, s) = (depth.descriptor(), stencil.descriptor());
        if !pair(d.pixel_format, s.pixel_format) {
            return Err(format!(
                "separate depth/stencil formats {:?}/{:?} are not implemented",
                d.pixel_format, s.pixel_format
            ));
        }
        if d.sample_count != 1
            || s.sample_count != 1
            || pass.render_target_array_length > 1
            || d.texture_type == TextureType::Type3D
            || s.texture_type == TextureType::Type3D
            || pass.depth_attachment.resolve_texture.is_some()
            || pass.stencil_attachment.resolve_texture.is_some()
        {
            return Err("separate depth/stencil requires single-sample, non-layered attachments without resolves".into());
        }
        let level_size = |t: &rt::Texture, level: u32| {
            let d = t.descriptor();
            [
                d.width.checked_shr(level).unwrap_or(0).max(1),
                d.height.checked_shr(level).unwrap_or(0).max(1),
            ]
        };
        let ds = level_size(&depth, pass.depth_attachment.level);
        let ss = level_size(&stencil, pass.stencil_attachment.level);
        let size = [ds[0].min(ss[0]), ds[1].min(ss[1])];
        let mut least = size;
        for color in &pass.color_attachments {
            if let Some(t) = &color.texture {
                let own = level_size(t, color.level);
                least = [least[0].min(own[0]), least[1].min(own[1])];
            }
        }
        let area = [
            if pass.render_target_width == 0 { least[0] } else { least[0].min(pass.render_target_width) },
            if pass.render_target_height == 0 { least[1] } else { least[1].min(pass.render_target_height) },
        ];
        // Match runtime Pass::reach: preserve all original texels outside the rounded render area.
        let reach = [
            ((area[0] + 31) / 32 * 32).min(least[0]),
            ((area[1] + 31) / 32 * 32).min(least[1]),
            1,
        ];
        let scratch = pool.take(device, size)?;
        let depth_place = rt::TexturePlace {
            level: pass.depth_attachment.level,
            slice: pass.depth_attachment.slice,
            ..Default::default()
        };
        let stencil_place = rt::TexturePlace {
            level: pass.stencil_attachment.level,
            slice: pass.stencil_attachment.slice,
            ..Default::default()
        };
        let this = Self {
            command: command.clone(),
            scratch,
            depth,
            stencil,
            depth_place,
            stencil_place,
            depth_identity,
            stencil_identity,
            reach,
        };
        // Copy complete source planes even for a Clear load: a shader may read outside the
        // render area through an attachment's texture, while only reach is cleared/stored.
        this.copy_planes(false, [size[0], size[1], 1])?;
        pass.depth_attachment.texture = Some((*this.scratch.packed).clone());
        pass.stencil_attachment.texture = Some((*this.scratch.packed).clone());
        pass.depth_attachment.level = 0;
        pass.depth_attachment.slice = 0;
        pass.stencil_attachment.level = 0;
        pass.stencil_attachment.slice = 0;
        Ok(this)
    }

    pub fn owner(&self) -> crate::ownership::Owner {
        self.scratch.clone()
    }

    pub fn redirected(&self, texture: &Texture) -> Result<Option<&rt::Texture>, String> {
        let identity = texture.backing_identity();
        if identity != self.depth_identity && identity != self.stencil_identity {
            return Ok(None);
        }
        if texture.texture_type() != TextureType::Type2D
            || texture.mipmap_level_count() != 1
            || texture.array_length() != 1
            || texture.width() != self.scratch.size[0] as u64
            || texture.height() != self.scratch.size[1] as u64
        {
            return Err("separate depth/stencil attachment feedback view range is not implemented".into());
        }
        Ok(Some(if matches!(texture.pixel_format(), P::Stencil8 | P::X32Stencil8) {
            &self.scratch.stencil_view
        } else {
            &self.scratch.packed
        }))
    }

    fn copy_planes(&self, back: bool, size: [u32; 3]) -> Result<(), String> {
        let mut blit = self.command.blit_command_encoder().map_err(error("blit"))?;
        for (original, place, bytes, layout, option) in [
            (&self.depth, self.depth_place, &self.scratch.depth_bytes, self.scratch.depth_layout, rt::BlitOption::DepthFromDepthStencil),
            (&self.stencil, self.stencil_place, &self.scratch.stencil_bytes, self.scratch.stencil_layout, rt::BlitOption::StencilFromDepthStencil),
        ] {
            let packed = &*self.scratch.packed;
            let zero = rt::TexturePlace::default();
            let (source, from, destination, to) = if back {
                (packed, zero, original, place)
            } else {
                (original, place, packed, zero)
            };
            blit.copy_from_texture_to_buffer_with_options(source, from, size, bytes, layout, option)
                .map_err(error("read plane"))?;
            blit.copy_from_buffer_with_options(bytes, layout, size, destination, to, option)
                .map_err(error("write plane"))?;
        }
        blit.end_encoding();
        Ok(())
    }

    pub fn finish(self) -> Result<(), String> {
        self.copy_planes(true, self.reach)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_compatible_depth_stencil_pairs_are_normalized() {
        assert!(pair(P::Depth32Float, P::Stencil8));
        assert!(pair(P::Depth32FloatStencil8, P::X32Stencil8));
        assert!(!pair(P::Depth16Unorm, P::Stencil8));
        assert!(!pair(P::RGBA8Unorm, P::Stencil8));
        let library = crate::library::Library::from_air(crate::FIXTURE_AIR).unwrap();
        let vertex = library.new_function_with_name("colored_vertex").unwrap();
        let mut d = RenderPipelineDescriptor::new(metal2vulkan::pipeline::StageSource::Function(vertex.function_descriptor()));
        d.depth_format = Some(P::Depth32Float);
        d.stencil_format = Some(P::Stencil8);
        normalize_pipeline(&mut d);
        assert_eq!((d.depth_format, d.stencil_format), (Some(P::Depth32FloatStencil8), Some(P::Depth32FloatStencil8)));
    }
}
'''


def run(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, capture: bool = False, timeout: int = 300) -> str:
    print(f"+ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, env=env, capture_output=capture, text=True, timeout=timeout)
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


def write_if_changed(path: Path, text: str) -> None:
    if path.is_file() and path.read_text(encoding="utf-8") == text:
        return
    path.write_text(text, encoding="utf-8", newline="\n")


def replace_once(src: str, old: str, new: str, label: str) -> str:
    cnt = src.count(old)
    assert cnt == 1, f"{label}: expected 1 match, got {cnt}"
    return src.replace(old, new, 1)


def emit_unified_diff(old_path: Path | None, new_path: Path, rel_name: str) -> str:
    a = old_path.read_text(encoding="utf-8").splitlines(keepends=True) if (old_path and old_path.is_file()) else []
    b = new_path.read_text(encoding="utf-8").splitlines(keepends=True)
    return "".join(difflib.unified_diff(a, b, fromfile=f"a/{rel_name}", tofile=f"b/{rel_name}"))


def snapshot_and_restore(files: list[tuple[Path, str]]) -> dict[str, Path]:
    SNAP_DIR.mkdir(parents=True, exist_ok=True)
    snaps: dict[str, Path] = {}
    for dst, rel in files:
        assert dst.is_file(), f"Missing target file: {dst}"
        snap = SNAP_DIR / rel.replace("/", "__")
        if not snap.is_file():
            shutil.copy2(dst, snap)
        else:
            dst.write_text(snap.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        snaps[rel] = snap
    return snaps


def patch_m2v_canon_mod_rs(src: str) -> str:
    src = replace_once(
        src,
        "mod erase;\n",
        "mod erase;\nmod simd_vote;\n",
        "canon/mod.rs: declare simd_vote",
    )
    src = replace_once(
        src,
        "    // OpenCL C's vector data loads and stores are their element accesses.\n"
        "    let body = vector_data::expand(body, &mut parts, ep.func, m)?;\n",
        "    // OpenCL C's vector data loads and stores are their element accesses.\n"
        "    let body = vector_data::expand(body, &mut parts, ep.func, m)?;\n"
        "    // G43/v63: expand iOS 26 air.{simd,quad}_vote_{all,any} before SCCP & lowering.\n"
        "    let body = simd_vote::expand(body, &mut parts, ep.func, m)?;\n",
        "canon/mod.rs: call simd_vote::expand",
    )
    return src


def patch_m2v_render_encoder_rs(src: str) -> str:
    return replace_once(
        src,
        "            let regions: Vec<vk::ImageCopy> = (copied.iter())\n"
        "                .map(|area| region(area, s.aspects))\n"
        "                .collect();\n",
        "            let regions: Vec<vk::ImageCopy> = (copied.iter())\n"
        "                .flat_map(|area| {\n"
        "                    [vk::ImageAspectFlags::COLOR, vk::ImageAspectFlags::DEPTH, vk::ImageAspectFlags::STENCIL]\n"
        "                        .into_iter()\n"
        "                        .filter(move |&aspect| s.aspects.contains(aspect))\n"
        "                        .map(move |aspect| region(area, aspect))\n"
        "                })\n"
        "                .collect();\n",
        "render_encoder.rs: 0092 per-aspect image copy regions",
    )


def patch_m2v_texture_rs(src: str) -> str:
    src = replace_once(
        src,
        "    fn reads_attachments(&self, core: &Core) -> bool {\n"
        "        core.attachment_reads\n"
        "            && self.sampled.is_some()\n"
        "            && self.usage.contains(vk::ImageUsageFlags::COLOR_ATTACHMENT)\n"
        "            && self.aspects == vk::ImageAspectFlags::COLOR\n"
        "    }\n",
        "    fn reads_attachments(&self, core: &Core) -> bool {\n"
        "        core.attachment_reads\n"
        "            && self.sampled.is_some()\n"
        "            && (self.usage.contains(vk::ImageUsageFlags::COLOR_ATTACHMENT)\n"
        "                || (self.usage.contains(vk::ImageUsageFlags::DEPTH_STENCIL_ATTACHMENT)\n"
        "                    && self.samples == vk::SampleCountFlags::TYPE_1))\n"
        "    }\n",
        "texture.rs: 0092 reads_attachments depth/stencil",
    )
    src = replace_once(
        src,
        "    let mut attachment_reads = plan.reads_attachments(core);\n"
        "    let mut looped = attachment_reads && core.feedback_loop;\n",
        "    let mut attachment_reads = plan.reads_attachments(core);\n"
        "    let mut looped = attachment_reads && core.feedback_loop && plan.aspects == vk::ImageAspectFlags::COLOR;\n",
        "texture.rs: 0092 shadow for depth/stencil attachment reads",
    )
    return src


def patch_am_bridge_rs(src: str) -> str:
    return replace_once(
        src,
        "#[path = \"NativeMetalPipelines.rs\"]\n"
        "pub mod pipelines;\n",
        "#[path = \"NativeMetalPipelines.rs\"]\n"
        "pub mod pipelines;\n\n"
        "#[path = \"NativeMetalDepthStencil.rs\"]\n"
        "pub mod depth_stencil;\n",
        "NativeMetalBridge.rs: add depth_stencil mod",
    )


def patch_am_texture_rs(src: str) -> str:
    return replace_once(
        src,
        "impl Texture {\n"
        "    pub(crate) fn device(&self) -> &rt::Device {\n",
        "impl Texture {\n"
        "    pub(crate) fn backing_identity(&self) -> usize {\n"
        "        Arc::as_ptr(&self.backing) as usize\n"
        "    }\n\n"
        "    pub(crate) fn device(&self) -> &rt::Device {\n",
        "NativeMetalTexture.rs: add backing_identity",
    )


def patch_am_objects_rs(src: str) -> str:
    src = replace_once(
        src,
        "        out.depth_format = optional_format(d.depth_format)?;\n"
        "        out.stencil_format = optional_format(d.stencil_format)?;\n",
        "        out.depth_format = optional_format(d.depth_format)?;\n"
        "        out.stencil_format = optional_format(d.stencil_format)?;\n"
        "        crate::depth_stencil::normalize_pipeline(&mut out);\n",
        "NativeMetalObjects.rs: normalize_pipeline",
    )
    src = replace_once(
        src,
        "pub struct NmbQueue(CommandQueue);\n"
        "pub struct NmbCommandBuffer(CommandBuffer, Device, u64, Arc<Mutex<Vec<Owner>>>, CommandQueue, Mutex<Option<Arc<crate::completion::Completion>>>);\n",
        "pub struct NmbQueue(CommandQueue, Arc<crate::depth_stencil::Pool>);\n"
        "pub struct NmbCommandBuffer(CommandBuffer, Device, u64, Arc<Mutex<Vec<Owner>>>, CommandQueue, Mutex<Option<Arc<crate::completion::Completion>>>, Arc<crate::depth_stencil::Pool>);\n",
        "NativeMetalObjects.rs: NmbQueue/NmbCommandBuffer depth_stencil Pool",
    )
    src = replace_once(
        src,
        "pub extern \"C\" fn nmb_queue_new(device: *mut NmbDevice) -> *mut NmbQueue {\n"
        "    guard(std::ptr::null_mut(), || Ok(boxed(NmbQueue(get(device)?.0.new_command_queue(64).map_err(e(\"queue\"))?))))\n"
        "}\n",
        "pub extern \"C\" fn nmb_queue_new(device: *mut NmbDevice) -> *mut NmbQueue {\n"
        "    guard(std::ptr::null_mut(), || Ok(boxed(NmbQueue(get(device)?.0.new_command_queue(64).map_err(e(\"queue\"))?, Arc::new(crate::depth_stencil::Pool::default())))))\n"
        "}\n",
        "NativeMetalObjects.rs: nmb_queue_new Pool",
    )
    src = replace_once(
        src,
        "pub extern \"C\" fn nmb_command_buffer_new(queue: *mut NmbQueue) -> *mut NmbCommandBuffer {\n"
        "    guard(std::ptr::null_mut(), || {\n"
        "        let queue = &get(queue)?.0;\n"
        "        let command = queue.command_buffer().map_err(e(\"command buffer\"))?;\n"
        "        let owners = Arc::new(Mutex::new(take_owner_vec()));\n"
        "        let held = owners.clone();\n"
        "        command.add_completed_handler(move |_| {\n"
        "            let taken = {\n"
        "                let mut guard = held.lock().unwrap_or_else(|e| e.into_inner());\n"
        "                std::mem::take(&mut *guard)\n"
        "            };\n"
        "            recycle_owner_vec(taken);\n"
        "        }).map_err(e(\"resource retirement\"))?;\n"
        "        Ok(boxed(NmbCommandBuffer(command, queue.device().clone(),\n"
        "            COMMAND_BUFFER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed), owners, queue.clone(), Mutex::new(None))))\n"
        "    })\n"
        "}\n",
        "pub extern \"C\" fn nmb_command_buffer_new(queue: *mut NmbQueue) -> *mut NmbCommandBuffer {\n"
        "    guard(std::ptr::null_mut(), || {\n"
        "        let id = COMMAND_BUFFER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);\n"
        "        let pool = get(queue)?.1.clone();\n"
        "        let queue = &get(queue)?.0;\n"
        "        let command = queue.command_buffer().map_err(e(\"command buffer\"))?;\n"
        "        let owners = Arc::new(Mutex::new(take_owner_vec()));\n"
        "        let held = owners.clone();\n"
        "        command.add_completed_handler(move |_| {\n"
        "            let taken = {\n"
        "                let mut guard = held.lock().unwrap_or_else(|e| e.into_inner());\n"
        "                std::mem::take(&mut *guard)\n"
        "            };\n"
        "            recycle_owner_vec(taken);\n"
        "        }).map_err(e(\"resource retirement\"))?;\n"
        "        Ok(boxed(NmbCommandBuffer(command, queue.device().clone(),\n"
        "            id, owners, queue.clone(), Mutex::new(None), pool)))\n"
        "    })\n"
        "}\n",
        "NativeMetalObjects.rs: nmb_command_buffer_new Pool",
    )
    src = replace_once(
        src,
        "pub struct NmbEncoder {\n"
        "    command_buffer_id: u64,\n"
        "    kind: NmbEncoderKind,\n"
        "    post_rotate_cb: Option<(CommandBuffer, Device)>,\n"
        "    post_rotates: Vec<crate::rotation::PendingRotate>,\n"
        "}\n",
        "pub struct NmbEncoder {\n"
        "    command_buffer_id: u64,\n"
        "    kind: NmbEncoderKind,\n"
        "    post_rotate_cb: Option<(CommandBuffer, Device)>,\n"
        "    post_rotates: Vec<crate::rotation::PendingRotate>,\n"
        "    separated_depth_stencil: Option<crate::depth_stencil::Emulation>,\n"
        "}\n",
        "NativeMetalObjects.rs: NmbEncoder separated_depth_stencil",
    )
    src = replace_once(
        src,
        "        Ok(boxed(NmbEncoder {\n"
        "            command_buffer_id: cb.2,\n"
        "            kind: NmbEncoderKind::Compute(cb.0.compute_command_encoder(dispatch).map_err(e(\"compute encoder\"))?),\n"
        "            post_rotate_cb: None,\n"
        "            post_rotates: Vec::new(),\n"
        "        }))\n",
        "        Ok(boxed(NmbEncoder {\n"
        "            command_buffer_id: cb.2,\n"
        "            kind: NmbEncoderKind::Compute(cb.0.compute_command_encoder(dispatch).map_err(e(\"compute encoder\"))?),\n"
        "            post_rotate_cb: None,\n"
        "            post_rotates: Vec::new(),\n"
        "            separated_depth_stencil: None,\n"
        "        }))\n",
        "NativeMetalObjects.rs: compute encoder separated_depth_stencil",
    )
    src = replace_once(
        src,
        "        Ok(boxed(NmbEncoder {\n"
        "            command_buffer_id: cb.2,\n"
        "            kind: NmbEncoderKind::Blit(cb.0.blit_command_encoder().map_err(e(\"blit encoder\"))?),\n"
        "            post_rotate_cb: None,\n"
        "            post_rotates: Vec::new(),\n"
        "        }))\n",
        "        Ok(boxed(NmbEncoder {\n"
        "            command_buffer_id: cb.2,\n"
        "            kind: NmbEncoderKind::Blit(cb.0.blit_command_encoder().map_err(e(\"blit encoder\"))?),\n"
        "            post_rotate_cb: None,\n"
        "            post_rotates: Vec::new(),\n"
        "            separated_depth_stencil: None,\n"
        "        }))\n",
        "NativeMetalObjects.rs: blit encoder separated_depth_stencil",
    )
    src = replace_once(
        src,
        "        let encoder = cb.0.render_command_encoder(&pass).map_err(e(\"render encoder\"))?;\n"
        "        let post_rotate_cb = if post_rotates.is_empty() {\n"
        "            None\n"
        "        } else {\n"
        "            Some((cb.0.clone(), cb.1.clone()))\n"
        "        };\n"
        "        Ok(boxed(NmbEncoder {\n"
        "            command_buffer_id: cb.2,\n"
        "            kind: NmbEncoderKind::Render(encoder),\n"
        "            post_rotate_cb,\n"
        "            post_rotates,\n"
        "        }))\n",
        "        let mut separated_depth_stencil = None;\n"
        "        let encoder = match cb.0.render_command_encoder(&pass) {\n"
        "            Ok(encoder) => encoder,\n"
        "            Err(metal2vulkan_runtime::Error::Unsupported(metal2vulkan_runtime::Gap::RenderPass {\n"
        "                kind: metal2vulkan_runtime::RenderPassKind::DepthStencilViews,\n"
        "            })) => {\n"
        "                let emulation = crate::depth_stencil::Emulation::prepare(\n"
        "                    &cb.6,\n"
        "                    &cb.1,\n"
        "                    &cb.0,\n"
        "                    &mut pass,\n"
        "                    get(d.depth.texture)?.0.live()?.backing_identity(),\n"
        "                    get(d.stencil.texture)?.0.live()?.backing_identity(),\n"
        "                )?;\n"
        "                cb.3.lock().unwrap_or_else(|e| e.into_inner()).push(emulation.owner());\n"
        "                let encoder = cb.0.render_command_encoder(&pass).map_err(e(\"packed depth/stencil encoder\"))?;\n"
        "                separated_depth_stencil = Some(emulation);\n"
        "                encoder\n"
        "            }\n"
        "            Err(error) => return Err(format!(\"render encoder: {error:?}\")),\n"
        "        };\n"
        "        let post_rotate_cb = if post_rotates.is_empty() {\n"
        "            None\n"
        "        } else {\n"
        "            Some((cb.0.clone(), cb.1.clone()))\n"
        "        };\n"
        "        Ok(boxed(NmbEncoder {\n"
        "            command_buffer_id: cb.2,\n"
        "            kind: NmbEncoderKind::Render(encoder),\n"
        "            post_rotate_cb,\n"
        "            post_rotates,\n"
        "            separated_depth_stencil,\n"
        "        }))\n",
        "NativeMetalObjects.rs: render encoder separated depth/stencil fallback",
    )
    src = replace_once(
        src,
        "        let NmbEncoder { kind, post_rotate_cb, post_rotates, .. } = *encoder;\n"
        "        match kind {\n"
        "            NmbEncoderKind::Compute(c) => c.end_encoding(),\n"
        "            NmbEncoderKind::Render(r) => r.end_encoding(),\n"
        "            NmbEncoderKind::Blit(b) => b.end_encoding(),\n"
        "        };\n",
        "        let NmbEncoder { kind, post_rotate_cb, post_rotates, separated_depth_stencil, .. } = *encoder;\n"
        "        match kind {\n"
        "            NmbEncoderKind::Compute(c) => c.end_encoding(),\n"
        "            NmbEncoderKind::Render(r) => r.end_encoding(),\n"
        "            NmbEncoderKind::Blit(b) => b.end_encoding(),\n"
        "        };\n"
        "        if let Some(separated) = separated_depth_stencil {\n"
        "            separated.finish()?;\n"
        "        }\n",
        "NativeMetalObjects.rs: nmb_encoder_end separated.finish",
    )
    src = replace_once(
        src,
        "        let texture = texture.as_deref().map(|texture| &**texture);\n"
        "        match (&mut enc.kind, stage) {\n",
        "        let redirected = match (enc.separated_depth_stencil.as_ref(), texture.as_deref()) {\n"
        "            (Some(separated), Some(texture)) => separated.redirected(texture)?,\n"
        "            _ => None,\n"
        "        };\n"
        "        let texture = redirected.or_else(|| texture.as_deref().map(|texture| &**texture));\n"
        "        match (&mut enc.kind, stage) {\n",
        "NativeMetalObjects.rs: nmb_encoder_set_texture redirected",
    )
    src = replace_once(
        src,
        "        let queue = get(device)?.0.new_command_queue(count).map_err(e(\"command queue\"))?;\n"
        "        Ok(Box::into_raw(Box::new(NmbQueue(queue))))\n",
        "        let queue = get(device)?.0.new_command_queue(count).map_err(e(\"command queue\"))?;\n"
        "        Ok(Box::into_raw(Box::new(NmbQueue(queue, Arc::new(crate::depth_stencil::Pool::default())))))\n",
        "NativeMetalObjects.rs: nmb_queue_new_with_max_command_buffer_count Pool",
    )
    return src


def patch_plugin(src: str) -> str:
    src = replace_once(src, EXPECTED_G42_COMP, COMPONENT_ID, "M43 component ID")
    src = replace_once(src, "+G41-v59+G42-v59", "+G41-v59+G42-v59+G43-v63", "M43 banner")
    return src


def compute_runtime_id() -> str:
    rev = subprocess.check_output(["git", "-C", str(M2V_DIR), "rev-parse", "HEAD"], text=True, timeout=30)
    diff = subprocess.check_output(["git", "-C", str(M2V_DIR), "diff", "HEAD"], text=True, timeout=30)
    extra = (M2V_DIR / "crates/metal2vulkan-air/src/canon/simd_vote.rs").read_text(encoding="utf-8")
    return hashlib.sha256((rev + diff + "\n" + extra).encode("utf-8")).hexdigest()[:32]


def bridge_env(rid: str, for_ios: bool, jobs: int = 4) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE", None)
    env.pop("METAL2VULKAN_FB_GMEM", None)
    env.pop("NATIVE_METAL_COMPUTE_BARRIER_TG_CAP", None)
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


def run_host_tests(rid: str) -> None:
    env_host = bridge_env(rid, for_ios=False, jobs=4)
    print("=== [TEST 1/3] metal2vulkan-air simd_vote + intrinsics + container tests ===", flush=True)
    for filt in ["canon::simd_vote", "intrinsics::", "container::"]:
        run(
            [
                CARGO, "test", "-j4", "--offline",
                "--manifest-path", str(M2V_DIR / "Cargo.toml"),
                "-p", "metal2vulkan-air", filt,
                "--target-dir", str(HOST_TARGET_DIR),
            ],
            env=env_host, timeout=300,
        )

    print("=== [TEST 2/3] metal2vulkan api_signatures & identity_contain ===", flush=True)
    for filt in ["api_signatures", "engine_identity_contain"]:
        run(
            [
                CARGO, "test", "-j4", "--offline",
                "--manifest-path", str(M2V_DIR / "Cargo.toml"),
                "-p", "metal2vulkan", filt,
                "--target-dir", str(HOST_TARGET_DIR),
            ],
            env=env_host, timeout=300,
        )

    print("=== [TEST 3/3] AdrenoMetal bridge unit tests (incl. depth_stencil) ===", flush=True)
    run(
        [
            CARGO, "test", "-j4", "--offline",
            "--manifest-path", str(BB_DIR / "Cargo.toml"),
            "--lib",
            "--target-dir", str(HOST_TARGET_DIR),
        ],
        env=env_host, timeout=300,
    )


def build_rust_ios_bridge(rid: str) -> Path:
    OUT_BRIDGE.mkdir(parents=True, exist_ok=True)
    env = bridge_env(rid, for_ios=True, jobs=4)
    run(
        [
            CARGO, "+nightly", "build", "--release", "-j4", "--offline",
            "--manifest-path", str(BB_DIR / "Cargo.toml"),
            "--target", str(RO_PAUTH_JSON),
            "-Zjson-target-spec", "-Zbuild-std=std,panic_unwind",
            "--target-dir", str(TARGET_DIR),
            "--lib",
        ],
        env=env, timeout=600,
    )
    src_a = TARGET_DIR / "arm64e-apple-ios-pauth/release/libnative_metal_bridge.a"
    assert src_a.is_file(), f"Missing built staticlib: {src_a}"
    shutil.copy2(src_a, BRIDGE_A)
    print(f"Built staticlib: {BRIDGE_A} ({BRIDGE_A.stat().st_size:,} B, sha256={sha256_file(BRIDGE_A)})", flush=True)
    return BRIDGE_A


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tests-only", action="store_true")
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args()

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    for bp in sorted(OUT_BRIDGE.glob("libnative_metal_bridge_gpu*.a")):
        if bp.name != BRIDGE_A.name:
            preserved[f"bridge/{bp.name}"] = sha256_file(bp)

    canon_mod = M2V_DIR / "crates/metal2vulkan-air/src/canon/mod.rs"
    simd_vote = M2V_DIR / "crates/metal2vulkan-air/src/canon/simd_vote.rs"
    re_rs = M2V_DIR / "crates/metal2vulkan-runtime/src/render_encoder.rs"
    tex_rs = M2V_DIR / "crates/metal2vulkan-runtime/src/texture.rs"
    am_bridge = AM_DIR / "bridge/NativeMetalBridge.rs"
    am_tex = AM_DIR / "bridge/NativeMetalTexture.rs"
    am_obj = AM_DIR / "bridge/NativeMetalObjects.rs"
    am_ds = AM_DIR / "bridge/NativeMetalDepthStencil.rs"
    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"

    fe_src = fe_mm.read_text(encoding="utf-8")
    assert "kM42PrimitiveTriangleFan" in fe_src, "NativeBridgeMetalFrontend.mm missing M42!"

    snaps = snapshot_and_restore([
        (canon_mod, "metal2vulkan/crates/metal2vulkan-air/src/canon/mod.rs"),
        (re_rs, "metal2vulkan/crates/metal2vulkan-runtime/src/render_encoder.rs"),
        (tex_rs, "metal2vulkan/crates/metal2vulkan-runtime/src/texture.rs"),
        (am_bridge, "AdrenoMetal/bridge/NativeMetalBridge.rs"),
        (am_tex, "AdrenoMetal/bridge/NativeMetalTexture.rs"),
        (am_obj, "AdrenoMetal/bridge/NativeMetalObjects.rs"),
        (plugin_mm, "g1-RedwoodMetalPlugin.mm"),
    ])

    write_if_changed(simd_vote, SIMD_VOTE_RS)
    write_if_changed(canon_mod, patch_m2v_canon_mod_rs(canon_mod.read_text(encoding="utf-8")))
    write_if_changed(re_rs, patch_m2v_render_encoder_rs(re_rs.read_text(encoding="utf-8")))
    write_if_changed(tex_rs, patch_m2v_texture_rs(tex_rs.read_text(encoding="utf-8")))

    write_if_changed(am_ds, DEPTH_STENCIL_RS)
    write_if_changed(am_bridge, patch_am_bridge_rs(am_bridge.read_text(encoding="utf-8")))
    write_if_changed(am_tex, patch_am_texture_rs(am_tex.read_text(encoding="utf-8")))
    write_if_changed(am_obj, patch_am_objects_rs(am_obj.read_text(encoding="utf-8")))
    write_if_changed(plugin_mm, patch_plugin(plugin_mm.read_text(encoding="utf-8")))

    m2v_patch = "".join([
        emit_unified_diff(None, simd_vote, "metal2vulkan/crates/metal2vulkan-air/src/canon/simd_vote.rs"),
        emit_unified_diff(snaps["metal2vulkan/crates/metal2vulkan-air/src/canon/mod.rs"], canon_mod, "metal2vulkan/crates/metal2vulkan-air/src/canon/mod.rs"),
        emit_unified_diff(snaps["metal2vulkan/crates/metal2vulkan-runtime/src/render_encoder.rs"], re_rs, "metal2vulkan/crates/metal2vulkan-runtime/src/render_encoder.rs"),
        emit_unified_diff(snaps["metal2vulkan/crates/metal2vulkan-runtime/src/texture.rs"], tex_rs, "metal2vulkan/crates/metal2vulkan-runtime/src/texture.rs"),
    ])
    am_patch = "".join([
        emit_unified_diff(None, am_ds, "AdrenoMetal/bridge/NativeMetalDepthStencil.rs"),
        emit_unified_diff(snaps["AdrenoMetal/bridge/NativeMetalBridge.rs"], am_bridge, "AdrenoMetal/bridge/NativeMetalBridge.rs"),
        emit_unified_diff(snaps["AdrenoMetal/bridge/NativeMetalTexture.rs"], am_tex, "AdrenoMetal/bridge/NativeMetalTexture.rs"),
        emit_unified_diff(snaps["AdrenoMetal/bridge/NativeMetalObjects.rs"], am_obj, "AdrenoMetal/bridge/NativeMetalObjects.rs"),
    ])
    pl_patch = emit_unified_diff(snaps["g1-RedwoodMetalPlugin.mm"], plugin_mm, "g1-RedwoodMetalPlugin.mm")
    OUT_M2V_PATCH.write_text(m2v_patch, encoding="utf-8", newline="\n")
    OUT_AM_PATCH.write_text(am_patch, encoding="utf-8", newline="\n")
    OUT_PL_PATCH.write_text(pl_patch, encoding="utf-8", newline="\n")
    print(f"Emitted patches: {OUT_M2V_PATCH.name} ({len(m2v_patch)} B), {OUT_AM_PATCH.name} ({len(am_patch)} B), {OUT_PL_PATCH.name} ({len(pl_patch)} B)", flush=True)

    rid = compute_runtime_id()
    print(f"Runtime ID (v63 G43): {rid}", flush=True)

    if not args.skip_tests:
        run_host_tests(rid)

    if args.tests_only:
        print("REDWOOD_METAL_GPU43_V63_TESTS_ONLY_OK")
        return 0

    print("=== [BUILD] arm64e PAC00 Rust Bridge + Objective-C++ Frontend + Bundle Link ===", flush=True)
    bridge_a = build_rust_ios_bridge(rid)

    BP_DIR.mkdir(parents=True, exist_ok=True)
    assert PRIMELIST_G42.is_file(), f"Missing G42 primelist: {PRIMELIST_G42}"
    primelist_path = BP_DIR / "nx789j_ios26_g43.primelist"
    shutil.copy2(PRIMELIST_G42, primelist_path)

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
            str(RO_PM4_O), str(fe_o), str(pl_o), str(bridge_a),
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
    sect = run([OTOOL, "-l", str(OUT_BIN)], capture=True, timeout=30)
    assert "__primelist" in sect
    nm_out = run([NM, "-gU", str(OUT_BIN)], capture=True, timeout=30)
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out

    raw = OUT_BIN.read_bytes()
    for m in (
        b"+G41-v59+G42-v59+G43-v63",
        rid.encode("ascii"),
        COMPONENT_ID.encode("ascii"),
        b"separate depth/stencil",
        b"an expanded simd vote was not inlined",
        b"drawPrimitives: failed to allocate triangle-fan index buffer",
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu43"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for k, expected in preserved.items():
        p = OUT_BRIDGE / k.split("/", 1)[1] if k.startswith("bridge/") else OUT_DIR / k
        assert sha256_file(p) == expected, f"Historical artifact {k} modified!"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)

    print(f"Runtime ID = {rid}")
    print(f"SHA256 RedwoodMetal_gpu43 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU43_V63_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
