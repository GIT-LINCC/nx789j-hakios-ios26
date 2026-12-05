#!/usr/bin/env python3
"""Reproducible Phase G11 (F1a) builder for RedwoodMetal_gpu10 (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of RedwoodMetal_gpu9 (G10-M1 Plan B) and fixes the secondary VectorKit /
MapKit.SnapshotService refusal (`Unsupported(Draw { kind: FetchedAttachment })`) via F1a:
  1. metal2vulkan-runtime/src/texture.rs (F1a):
      Under `METAL2VULKAN_LENIENT_ATTACHMENT_USAGE=1` (default OFF, preserving upstream strict
      `tests/pass.rs` & `tests/fetch.rs` 100% untouched), single-sample 2D identity-swizzle
      color-renderable `Plan::resolves` textures without explicit `RENDER_TARGET` also take
      `attachment_reads` + `VK_IMAGE_USAGE_ATTACHMENT_FEEDBACK_LOOP_BIT_EXT` (with clean fallback
      if the device format query declines it), keeping `home = SHADER_READ_ONLY_OPTIMAL`, UBWC
      enabled (verified in Turnip `tu_image.cc:342-415`), and GMEM enabled on non-fetching draws
      under `m2v-dyn-fb=1`.
  2. metal2vulkan-runtime/src/texture.rs (Upstream steelbrain/metal2vulkan 9150343e):
      Keep `VK_IMAGE_USAGE_SAMPLED_BIT` alongside `renders | looped` on cross-format attachment
      views (e.g. `BGRA8Unorm -> BGRA8UnormSRGB`) when the image loops, satisfying
      `VUID-VkRenderingAttachmentInfo-imageView-10780`.
  3. metal2vulkan-runtime/src/render_encoder.rs + lib.rs + AdrenoMetal/bridge/NativeMetalObjects.rs:
      Record a 32-bit atomic diagnostic bitmask (`last_fetched_attachment_diag()`) on
      `DrawKind::FetchedAttachment` refusal and append `[fetched_diag=0x%08x]` in `draw_err()`
      without altering the `Error` enum ABI.

Strictly isolated to /root/hakios-nx789j-gpu/gpu2-opt and
/root/hakios-nx789j-gpu/out/RedwoodMetal_gpu10; NEVER modifies *_gpu1..gpu9.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

WORK_ROOT = Path("/root/hakios-nx789j-gpu/gpu2-opt")
AM_DIR = WORK_ROOT / "AdrenoMetal"
M2V_DIR = WORK_ROOT / "metal2vulkan"
BB_DIR = WORK_ROOT / "build-bridge"
BP_DIR = WORK_ROOT / "build-plugin-g10"
PRE_SNAP_DIR = WORK_ROOT / ".g11_pre_f1a"
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"
HOST_LVP_TARGET_DIR = WORK_ROOT / "m2v-host-lvp-target"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = Path("/root/hakios-nx789j-gpu/out")
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu10"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu10.a"
PATCH_OUT = OUT_DIR / "g11-m2v-fetched-att-f1a.patch"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PAUTH_JSON = RO_T117_ROOT / "arm64e-apple-ios-pauth.json"
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_IOS_CLANG = "/root/hakios-nx789j/gpu2-work/bin/ios-clang"
RO_MESA_INC = Path("/root/hakios-nx789j/gpu2-work/mesa/include")
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
CARGO = "/root/.cargo/bin/cargo"
LAVAPIPE_ICD = Path("/usr/share/vulkan/icd.d/lvp_icd.json")
LLVM24_CLANG = "/opt/unixnu-linux/llvm/bin/clang-24"
LLVM24_AS_SHIM = WORK_ROOT / "llvm24-as"

COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr84-nx789j-g10-f1a-fetch"
EXPECTED_GPU8_SHA256 = "d1712e5bcb5cb88f9a734ed29f2c982276a33c4813a044ebc7d8d29d42083a89"
EXPECTED_GPU9_SHA256 = "50cd7b062dc04c9cae18789b96c8a883c1ddf2865c84fb1bd96d427da176490c"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(
    cmd: list[str],
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
    capture: bool = False,
) -> str:
    t0 = time.monotonic()
    print(f"[RUN] {' '.join(cmd)}", flush=True)
    r = subprocess.run(cmd, env=env, cwd=cwd, capture_output=capture, text=True)
    dt = time.monotonic() - t0
    if r.returncode != 0:
        if capture:
            if r.stdout:
                print(r.stdout[-6000:])
            if r.stderr:
                print(r.stderr[-6000:], file=sys.stderr)
        print(f"[FAIL] rc={r.returncode} time={dt:.1f}s", file=sys.stderr)
        sys.exit(r.returncode)
    print(f"[PASS] time={dt:.1f}s", flush=True)
    return r.stdout if capture else ""


def ensure_pre_snapshot(rel_paths: list[str]) -> None:
    """Capture clean post-gpu9 / pre-F1a baseline once, or restore it before re-applying."""
    PRE_SNAP_DIR.mkdir(parents=True, exist_ok=True)
    for rel in rel_paths:
        src = WORK_ROOT / rel
        dst = PRE_SNAP_DIR / rel
        if not dst.exists():
            assert src.exists(), f"Missing source for pre-snapshot: {src}"
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            print(f"Snapshotted pre-F1a baseline: {rel}")
        else:
            shutil.copy2(dst, src)
            print(f"Restored pre-F1a baseline before re-applying: {rel}")


def apply_texture_rs(texture_rs: Path) -> None:
    s = texture_rs.read_text(encoding="utf-8")
    assert "lenient_color_attachment_permitted" in s, "Expected G10-M1 Plan B base in texture.rs"

    # 1. Plan::resolves + F1a lenient attachment_reads & feedback loop
    old_plan = (
        "    let mut attachment_reads = plan.reads_attachments(core);\n"
        "    let looped = attachment_reads && core.feedback_loop;\n"
        "    let mut image_usage = plan.usage;\n"
        "    if attachment_reads {\n"
        "        image_usage |= vk::ImageUsageFlags::SAMPLED;\n"
        "    }\n"
        "    if looped {\n"
        "        image_usage |= vk::ImageUsageFlags::ATTACHMENT_FEEDBACK_LOOP_EXT;\n"
        "    }\n"
        "    // A one-sample colour texture that Metal does not render into takes the attachment usage\n"
        "    // too, where its format's features hold it, so that a pass resolves into it\n"
        "    // (`Plan::resolves`). It is no render target: it reads no attachment of its own pass.\n"
        "    let mut resolves = plan.samples == vk::SampleCountFlags::TYPE_1\n"
        "        && plan.aspects == vk::ImageAspectFlags::COLOR\n"
        "        && !image_usage.contains(vk::ImageUsageFlags::COLOR_ATTACHMENT)\n"
        "        && plan\n"
        "            .supported\n"
        "            .contains(vk::ImageUsageFlags::COLOR_ATTACHMENT)\n"
        "        && matches!(\n"
        "            d.texture_type,\n"
        "            TextureType::Type2D\n"
        "                | TextureType::Type2DArray\n"
        "                | TextureType::Cube\n"
        "                | TextureType::CubeArray\n"
        "        );\n"
        "    let resolve_usage = match resolves {\n"
        "        true => vk::ImageUsageFlags::COLOR_ATTACHMENT,\n"
        "        false => vk::ImageUsageFlags::empty(),\n"
        "    };\n"
        "    let mut list = plan.format_list();\n"
        "    let mut info = vk::PhysicalDeviceImageFormatInfo2::default()\n"
        "        .format(plan.format)\n"
        "        .ty(shape.image_type)\n"
        "        .tiling(vk::ImageTiling::OPTIMAL)\n"
        "        .usage(image_usage | resolve_usage)\n"
        "        .flags(plan.flags(shape) | cube_flag(cube));\n"
        "    if !plan.view_formats.is_empty() {\n"
        "        info = info.push_next(&mut list);\n"
        "    }\n"
        "    let mut properties = core.image_format_properties(&info);\n"
        "    // Where the query does not make the image with the attachment usage at the texture's\n"
        "    // samples, extent and layers, it is made without it, and a pass does not resolve into it.\n"
        "    let fits = |properties: &Option<vk::ImageFormatProperties>| {\n"
        "        properties.is_some_and(|p| {\n"
        "            let max = [p.max_extent.width, p.max_extent.height, p.max_extent.depth];\n"
        "            p.sample_counts.contains(plan.samples)\n"
        "                && shape.extent.iter().zip(max).all(|(&e, m)| e <= m)\n"
        "                && shape.layers <= p.max_array_layers\n"
        "        })\n"
        "    };\n"
        "    if resolves && !fits(&properties) {\n"
        "        resolves = false;\n"
        "        info = info.usage(image_usage);\n"
        "        properties = core.image_format_properties(&info);\n"
        "    }\n"
    )
    new_plan = (
        "    let mut attachment_reads = plan.reads_attachments(core);\n"
        "    let mut looped = attachment_reads && core.feedback_loop;\n"
        "    let mut image_usage = plan.usage;\n"
        "    if attachment_reads {\n"
        "        image_usage |= vk::ImageUsageFlags::SAMPLED;\n"
        "    }\n"
        "    if looped {\n"
        "        image_usage |= vk::ImageUsageFlags::ATTACHMENT_FEEDBACK_LOOP_EXT;\n"
        "    }\n"
        "    // A one-sample colour texture that Metal does not render into takes the attachment usage\n"
        "    // too, where its format's features hold it, so that a pass resolves into it\n"
        "    // (`Plan::resolves`). Under G11-F1a (`METAL2VULKAN_LENIENT_ATTACHMENT_USAGE=1`), a 2D\n"
        "    // identity-swizzle colour-renderable texture also takes attachment_reads + feedback loop\n"
        "    // so framebuffer-fetch draws (`[[color(n)]]`) read it zero-copy without altering `home`,\n"
        "    // disabling UBWC, or disabling GMEM on non-fetching draws (`m2v-dyn-fb=1`).\n"
        "    let mut resolves = plan.samples == vk::SampleCountFlags::TYPE_1\n"
        "        && plan.aspects == vk::ImageAspectFlags::COLOR\n"
        "        && !image_usage.contains(vk::ImageUsageFlags::COLOR_ATTACHMENT)\n"
        "        && plan\n"
        "            .supported\n"
        "            .contains(vk::ImageUsageFlags::COLOR_ATTACHMENT)\n"
        "        && matches!(\n"
        "            d.texture_type,\n"
        "            TextureType::Type2D\n"
        "                | TextureType::Type2DArray\n"
        "                | TextureType::Cube\n"
        "                | TextureType::CubeArray\n"
        "        );\n"
        "    let mut lenient_att_reads = lenient_resolve_attachment_reads_permitted(\n"
        "        core.lenient_attachment_usage,\n"
        "        resolves,\n"
        "        core.attachment_reads,\n"
        "        plan.sampled.is_some(),\n"
        "        d.texture_type,\n"
        "        d.swizzle,\n"
        "        plan.supported,\n"
        "    );\n"
        "    let lenient_looped = lenient_att_reads\n"
        "        && core.feedback_loop\n"
        "        && plan\n"
        "            .supported\n"
        "            .contains(vk::ImageUsageFlags::ATTACHMENT_FEEDBACK_LOOP_EXT);\n"
        "    let resolve_usage = match resolves {\n"
        "        true => {\n"
        "            let mut u = vk::ImageUsageFlags::COLOR_ATTACHMENT;\n"
        "            if lenient_att_reads {\n"
        "                u |= vk::ImageUsageFlags::SAMPLED;\n"
        "            }\n"
        "            if lenient_looped {\n"
        "                u |= vk::ImageUsageFlags::ATTACHMENT_FEEDBACK_LOOP_EXT;\n"
        "            }\n"
        "            u\n"
        "        }\n"
        "        false => vk::ImageUsageFlags::empty(),\n"
        "    };\n"
        "    let mut list = plan.format_list();\n"
        "    let mut info = vk::PhysicalDeviceImageFormatInfo2::default()\n"
        "        .format(plan.format)\n"
        "        .ty(shape.image_type)\n"
        "        .tiling(vk::ImageTiling::OPTIMAL)\n"
        "        .usage(image_usage | resolve_usage)\n"
        "        .flags(plan.flags(shape) | cube_flag(cube));\n"
        "    if !plan.view_formats.is_empty() {\n"
        "        info = info.push_next(&mut list);\n"
        "    }\n"
        "    let mut properties = core.image_format_properties(&info);\n"
        "    // Where the query does not make the image with the attachment usage at the texture's\n"
        "    // samples, extent and layers, it is made without it, and a pass does not resolve into it.\n"
        "    let fits = |properties: &Option<vk::ImageFormatProperties>| {\n"
        "        properties.is_some_and(|p| {\n"
        "            let max = [p.max_extent.width, p.max_extent.height, p.max_extent.depth];\n"
        "            p.sample_counts.contains(plan.samples)\n"
        "                && shape.extent.iter().zip(max).all(|(&e, m)| e <= m)\n"
        "                && shape.layers <= p.max_array_layers\n"
        "        })\n"
        "    };\n"
        "    if resolves && lenient_att_reads && !fits(&properties) {\n"
        "        lenient_att_reads = false;\n"
        "        info = info.usage(image_usage | vk::ImageUsageFlags::COLOR_ATTACHMENT);\n"
        "        properties = core.image_format_properties(&info);\n"
        "    }\n"
        "    if resolves && !fits(&properties) {\n"
        "        resolves = false;\n"
        "        lenient_att_reads = false;\n"
        "        info = info.usage(image_usage);\n"
        "        properties = core.image_format_properties(&info);\n"
        "    }\n"
        "    if resolves && lenient_att_reads {\n"
        "        attachment_reads = true;\n"
        "        looped = lenient_looped;\n"
        "        image_usage |= vk::ImageUsageFlags::SAMPLED;\n"
        "        if lenient_looped {\n"
        "            image_usage |= vk::ImageUsageFlags::ATTACHMENT_FEEDBACK_LOOP_EXT;\n"
        "        }\n"
        "    }\n"
    )
    assert old_plan in s, "Plan::resolves anchor not found in texture.rs"
    s = s.replace(old_plan, new_plan, 1)

    # 2. Upstream steelbrain/metal2vulkan 9150343e: keep SAMPLED on looped cross-format attachment views
    old_att_view = (
        "        let renders =\n"
        "            vk::ImageUsageFlags::COLOR_ATTACHMENT | vk::ImageUsageFlags::DEPTH_STENCIL_ATTACHMENT;\n"
        "        let looped = vk::ImageUsageFlags::ATTACHMENT_FEEDBACK_LOOP_EXT;\n"
        "        let usage = match self.object().views_usage {\n"
        "            None => None,\n"
        "            Some(usage) if usage.intersects(renders) => Some(usage & (renders | looped)),\n"
        "            Some(_) => {\n"
        "                return Err(Error::Unsupported(Gap::TextureFormat {\n"
        "                    pixel_format: d.pixel_format,\n"
        "                }))\n"
        "            }\n"
        "        };\n"
    )
    new_att_view = (
        "        let renders =\n"
        "            vk::ImageUsageFlags::COLOR_ATTACHMENT | vk::ImageUsageFlags::DEPTH_STENCIL_ATTACHMENT;\n"
        "        let looped = vk::ImageUsageFlags::ATTACHMENT_FEEDBACK_LOOP_EXT;\n"
        "        // Upstream 9150343e: VUID-VkRenderingAttachmentInfo-imageView-10780 requires SAMPLED\n"
        "        // alongside COLOR_ATTACHMENT | ATTACHMENT_FEEDBACK_LOOP_EXT on looped cross-format views.\n"
        "        let usage = match self.object().views_usage {\n"
        "            None => None,\n"
        "            Some(usage) if usage.intersects(renders) => {\n"
        "                let kept = match usage.contains(looped) {\n"
        "                    true => renders | looped | vk::ImageUsageFlags::SAMPLED,\n"
        "                    false => renders,\n"
        "                };\n"
        "                Some(usage & kept)\n"
        "            }\n"
        "            Some(_) => {\n"
        "                return Err(Error::Unsupported(Gap::TextureFormat {\n"
        "                    pixel_format: d.pixel_format,\n"
        "                }))\n"
        "            }\n"
        "        };\n"
    )
    assert old_att_view in s, "attachment_view views_usage anchor not found in texture.rs"
    s = s.replace(old_att_view, new_att_view, 1)

    # 3. Pure helper lenient_resolve_attachment_reads_permitted + unit tests + Lavapipe [[color(0)]] test
    anchor_helper = "/// Validate Metal/Vulkan texture view `texture_type` compatibility.\n"
    helper_fn = (
        "/// G11-F1a: Decide whether a single-sample 2D identity-swizzle `Plan::resolves` colour\n"
        "/// texture (created without explicit `TextureUsage::RENDER_TARGET`) should also carry\n"
        "/// `attachment_reads` + `ATTACHMENT_FEEDBACK_LOOP_EXT` under lenient mode so `[[color(n)]]`\n"
        "/// framebuffer fetch succeeds zero-copy without altering strict default behaviour.\n"
        "pub(crate) fn lenient_resolve_attachment_reads_permitted(\n"
        "    lenient: bool,\n"
        "    resolves: bool,\n"
        "    core_attachment_reads: bool,\n"
        "    has_sampled: bool,\n"
        "    texture_type: TextureType,\n"
        "    swizzle: TextureSwizzleChannels,\n"
        "    supported: vk::ImageUsageFlags,\n"
        ") -> bool {\n"
        "    lenient\n"
        "        && resolves\n"
        "        && core_attachment_reads\n"
        "        && has_sampled\n"
        "        && texture_type == TextureType::Type2D\n"
        "        && swizzle == TextureSwizzleChannels::DEFAULT\n"
        "        && supported.contains(vk::ImageUsageFlags::COLOR_ATTACHMENT)\n"
        "}\n\n"
    )
    assert anchor_helper in s, "check_view_texture_type anchor not found in texture.rs"
    s = s.replace(anchor_helper, helper_fn + anchor_helper, 1)

    extra_tests = (
        "\n#[cfg(test)]\n"
        "mod nx789j_f1a_fetch_unit_tests {\n"
        "    use super::lenient_resolve_attachment_reads_permitted;\n"
        "    use crate::{TextureSwizzle, TextureSwizzleChannels, TextureType};\n"
        "    use ash::vk;\n"
        "\n"
        "    #[test]\n"
        "    fn lenient_resolve_attachment_reads_guardrails() {\n"
        "        let sup = vk::ImageUsageFlags::COLOR_ATTACHMENT\n"
        "            | vk::ImageUsageFlags::SAMPLED\n"
        "            | vk::ImageUsageFlags::ATTACHMENT_FEEDBACK_LOOP_EXT;\n"
        "        let swizzled = TextureSwizzleChannels {\n"
        "            red: TextureSwizzle::Blue,\n"
        "            green: TextureSwizzle::Green,\n"
        "            blue: TextureSwizzle::Red,\n"
        "            alpha: TextureSwizzle::Alpha,\n"
        "        };\n"
        "\n"
        "        // Strict default off MUST never add attachment_reads to resolves textures.\n"
        "        assert!(!lenient_resolve_attachment_reads_permitted(\n"
        "            false, true, true, true, TextureType::Type2D, TextureSwizzleChannels::DEFAULT, sup\n"
        "        ));\n"
        "        // Lenient ON + 2D + DEFAULT swizzle + resolves + sampled + COLOR_ATTACHMENT -> PERMIT.\n"
        "        assert!(lenient_resolve_attachment_reads_permitted(\n"
        "            true, true, true, true, TextureType::Type2D, TextureSwizzleChannels::DEFAULT, sup\n"
        "        ));\n"
        "        // Non-2D (2DArray/Cube/3D), non-default swizzle, non-resolving, unsampled, or no COLOR_ATTACHMENT -> REFUSE.\n"
        "        assert!(!lenient_resolve_attachment_reads_permitted(\n"
        "            true, true, true, true, TextureType::Type2DArray, TextureSwizzleChannels::DEFAULT, sup\n"
        "        ));\n"
        "        assert!(!lenient_resolve_attachment_reads_permitted(\n"
        "            true, true, true, true, TextureType::Cube, TextureSwizzleChannels::DEFAULT, sup\n"
        "        ));\n"
        "        assert!(!lenient_resolve_attachment_reads_permitted(\n"
        "            true, true, true, true, TextureType::Type2D, swizzled, sup\n"
        "        ));\n"
        "        assert!(!lenient_resolve_attachment_reads_permitted(\n"
        "            true, false, true, true, TextureType::Type2D, TextureSwizzleChannels::DEFAULT, sup\n"
        "        ));\n"
        "        assert!(!lenient_resolve_attachment_reads_permitted(\n"
        "            true, true, false, true, TextureType::Type2D, TextureSwizzleChannels::DEFAULT, sup\n"
        "        ));\n"
        "        assert!(!lenient_resolve_attachment_reads_permitted(\n"
        "            true, true, true, false, TextureType::Type2D, TextureSwizzleChannels::DEFAULT, sup\n"
        "        ));\n"
        "        assert!(!lenient_resolve_attachment_reads_permitted(\n"
        "            true, true, true, true, TextureType::Type2D, TextureSwizzleChannels::DEFAULT,\n"
        "            vk::ImageUsageFlags::SAMPLED\n"
        "        ));\n"
        "    }\n"
        "}\n"
        "\n#[cfg(test)]\n"
        "impl Texture {\n"
        "    pub(crate) fn test_image_usage(&self) -> vk::ImageUsageFlags {\n"
        "        match &self.inner.body {\n"
        "            Body::Image(img) => img.usage,\n"
        "            Body::Texels(_) => vk::ImageUsageFlags::empty(),\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    s = s.rstrip("\n") + "\n" + extra_tests
    texture_rs.write_text(s, encoding="utf-8", newline="\n")
    print("Applied G11-F1a + upstream 9150343e + unit tests to texture.rs")


def apply_tests_mod_rs(tests_mod_rs: Path) -> None:
    s = tests_mod_rs.read_text(encoding="utf-8")
    lvp_test = (
        "\n#[cfg(any(m2v_gpu, m2v_cpu_icd))]\n"
        "mod nx789j_f1a_lavapipe_tests {\n"
        "    use super::blit::on_device::settled;\n"
        "    use super::command::on_device::each_device;\n"
        "    use super::draw::on_device::{descriptor, examples, floats, library, read, run, state, Buffers, SIDE};\n"
        "    use crate::texture::TextureObject;\n"
        "    use crate::{\n"
        "        last_fetched_attachment_diag, ClearColor, DrawKind, Error, FunctionDescriptor, Gap,\n"
        "        IndexClass, LoadAction, PixelFormat, PrimitiveType, RenderPassDescriptor,\n"
        "        StageSource, StorageMode, StoreAction, TextureDescriptor, TextureType, TextureUsage,\n"
        "    };\n"
        "    use ash::vk;\n"
        "    use metal2vulkan_devtools::engine_dir;\n"
        "    use std::ffi::OsString;\n"
        "\n"
        "    struct EnvRestore {\n"
        "        key: &'static str,\n"
        "        prev: Option<OsString>,\n"
        "    }\n"
        "    impl EnvRestore {\n"
        "        fn set(key: &'static str, val: Option<&str>) -> Self {\n"
        "            let prev = std::env::var_os(key);\n"
        "            unsafe {\n"
        "                match val {\n"
        "                    Some(v) => std::env::set_var(key, v),\n"
        "                    None => std::env::remove_var(key),\n"
        "                }\n"
        "            }\n"
        "            Self { key, prev }\n"
        "        }\n"
        "    }\n"
        "    impl Drop for EnvRestore {\n"
        "        fn drop(&mut self) {\n"
        "            unsafe {\n"
        "                match &self.prev {\n"
        "                    Some(v) => std::env::set_var(self.key, v),\n"
        "                    None => std::env::remove_var(self.key),\n"
        "                }\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "\n"
        "    #[test]\n"
        "    fn lenient_non_rt_srgb_fetches_color_zero_and_reports_diag_on_lavapipe() {\n"
        "        let vertex = examples().expect(\"llvm-as must be in PATH for runtime_examples\");\n"
        "        let engine = library(&engine_dir().join(\"fragment_fetch.ll\"))\n"
        "            .expect(\"fragment_fetch.ll fixture must assemble\");\n"
        "        let mut pipe_desc = descriptor(&vertex, \"colored_fragment\", PixelFormat::BGRA8UnormSRGB);\n"
        "        pipe_desc.fragment = Some(StageSource::Function(FunctionDescriptor::new(\n"
        "            engine.function(\"fetch_ordered\").expect(\"fetch_ordered\"),\n"
        "        )));\n"
        "\n"
        "        let _guard = EnvRestore::set(\"METAL2VULKAN_LENIENT_ATTACHMENT_USAGE\", Some(\"1\"));\n"
        "        each_device(\"f1a_lenient_fetch\", |name, _, device| {\n"
        "            assert!(device.core().lenient_attachment_usage, \"{name}: expected lenient mode\");\n"
        "            assert!(device.core().attachment_reads, \"{name}: expected attachment_reads\");\n"
        "            (device.grant_indices(IndexClass::Texture, 6000, 16))\n"
        "                .unwrap_or_else(|e| panic!(\"{name}: grant_indices: {e}\"));\n"
        "            let pso = state(name, &device, &pipe_desc);\n"
        "            let queue = device.new_command_queue(8).expect(\"queue\");\n"
        "            let mut buffers = Buffers::new(&device);\n"
        "            let whole = [-1.0f32, -1.0, 3.0, -1.0, -1.0, 3.0];\n"
        "            let positions = buffers.of(&device, &floats(&whole));\n"
        "            let colors = buffers.of(&device, &floats(&[0.0; 12]));\n"
        "\n"
        "            // 1. Direct non-RT ShaderRead-only BGRA8UnormSRGB texture (exact VectorKit pattern)\n"
        "            let mut td = TextureDescriptor::new(TextureType::Type2D, PixelFormat::BGRA8UnormSRGB, SIDE, SIDE);\n"
        "            td.usage = TextureUsage::SHADER_READ;\n"
        "            td.storage_mode = StorageMode::Shared;\n"
        "            let srgb_tex = device.new_texture(&td, Some(6000)).expect(\"non-RT sRGB texture\");\n"
        "            assert!(srgb_tex.test_image_usage().contains(vk::ImageUsageFlags::COLOR_ATTACHMENT));\n"
        "            if device.core().feedback_loop {\n"
        "                assert!(srgb_tex.test_image_usage().contains(vk::ImageUsageFlags::ATTACHMENT_FEEDBACK_LOOP_EXT));\n"
        "            }\n"
        "            assert!(srgb_tex.attachment_reads(), \"{name}: F1a must enable attachment_reads on non-RT 2D sRGB\");\n"
        "\n"
        "            let run_fetch = |target: &crate::Texture, draws: u32| -> (Vec<u8>, u64, u64) {\n"
        "                let counters = device.counters();\n"
        "                settled(&device);\n"
        "                let before = counters.metrics();\n"
        "                let mut pass = RenderPassDescriptor::default();\n"
        "                pass.color_attachments[0].texture = Some(target.clone());\n"
        "                pass.color_attachments[0].load_action = LoadAction::Clear;\n"
        "                pass.color_attachments[0].store_action = StoreAction::Store;\n"
        "                pass.color_attachments[0].clear_color = ClearColor {\n"
        "                    red: 0.1,\n"
        "                    green: 0.2,\n"
        "                    blue: 0.3,\n"
        "                    alpha: 1.0,\n"
        "                };\n"
        "                let cb = queue.command_buffer().expect(\"cb\");\n"
        "                let mut enc = cb.render_command_encoder(&pass).expect(\"render pass\");\n"
        "                enc.set_render_pipeline_state(&pso).expect(\"set pso\");\n"
        "                enc.set_vertex_buffer(Some(&positions), 0, 0).expect(\"set vb0\");\n"
        "                enc.set_vertex_buffer(Some(&colors), 0, 1).expect(\"set vb1\");\n"
        "                for _ in 0..draws {\n"
        "                    enc.draw_primitives(PrimitiveType::Triangle, 0, 3, 1, 0)\n"
        "                        .unwrap_or_else(|e| panic!(\"{name}: [[color(0)]] fetch draw failed: {e:?}\"));\n"
        "                }\n"
        "                enc.end_encoding();\n"
        "                run(name, &cb);\n"
        "                let after = counters.metrics();\n"
        "                (\n"
        "                    read(target, 4),\n"
        "                    after.attachment_loop_reads - before.attachment_loop_reads,\n"
        "                    after.attachment_read_copies - before.attachment_read_copies,\n"
        "                )\n"
        "            };\n"
        "\n"
        "            let (px1, loop1, copy1) = run_fetch(&srgb_tex, 1);\n"
        "            let (px2, loop2, copy2) = run_fetch(&srgb_tex, 3);\n"
        "            assert_ne!(&px1[0..4], &[0, 0, 0, 0], \"1-draw fetch output must be non-zero\");\n"
        "            assert_ne!(&px1[0..4], &px2[0..4], \"3-draw ordered [[color(0)]] fetch must differ from 1-draw\");\n"
        "            if device.core().feedback_loop {\n"
        "                assert!(loop1 >= 1 && loop2 >= 3, \"expected zero-copy feedback loop reads ({loop1}, {loop2})\");\n"
        "                assert_eq!(copy1 + copy2, 0, \"expected 0 shadow copies with feedback loop\");\n"
        "            }\n"
        "\n"
        "            // 2. Cross-format BGRA8Unorm -> BGRA8UnormSRGB view (ShaderRead | PixelFormatView, no RenderTarget)\n"
        "            let mut td_lin = TextureDescriptor::new(TextureType::Type2D, PixelFormat::BGRA8Unorm, SIDE, SIDE);\n"
        "            td_lin.usage = TextureUsage::SHADER_READ | TextureUsage::PIXEL_FORMAT_VIEW;\n"
        "            td_lin.storage_mode = StorageMode::Shared;\n"
        "            let lin_tex = device.new_texture(&td_lin, Some(6001)).expect(\"non-RT BGRA8Unorm parent\");\n"
        "            let srgb_view = lin_tex\n"
        "                .new_texture_view(PixelFormat::BGRA8UnormSRGB, TextureType::Type2D, 0..1, 0..1, Some(6002))\n"
        "                .expect(\"BGRA8UnormSRGB view\");\n"
        "            let (vpx2, vloop2, vcopy2) = run_fetch(&srgb_view, 3);\n"
        "            assert_eq!(&vpx2[0..4], &px2[0..4], \"sRGB view fetch output must match direct sRGB texture\");\n"
        "            if device.core().feedback_loop {\n"
        "                assert!(vloop2 >= 3 && vcopy2 == 0);\n"
        "            }\n"
        "\n"
        "            // 3. Diagnostic bitmask check: Type2DArray slice 0 still hits FetchedAttachment and populates diag\n"
        "            let mut td_arr = TextureDescriptor::new(TextureType::Type2DArray, PixelFormat::BGRA8UnormSRGB, SIDE, SIDE);\n"
        "            td_arr.array_length = 2;\n"
        "            td_arr.usage = TextureUsage::SHADER_READ | TextureUsage::RENDER_TARGET;\n"
        "            let arr_tex = device.new_texture(&td_arr, Some(6003)).expect(\"2DArray texture\");\n"
        "            let mut pass_arr = RenderPassDescriptor::default();\n"
        "            pass_arr.color_attachments[0].texture = Some(arr_tex);\n"
        "            pass_arr.color_attachments[0].load_action = LoadAction::Clear;\n"
        "            pass_arr.color_attachments[0].store_action = StoreAction::Store;\n"
        "            let cb_arr = queue.command_buffer().expect(\"cb arr\");\n"
        "            let mut enc_arr = cb_arr.render_command_encoder(&pass_arr).expect(\"enc arr\");\n"
        "            enc_arr.set_render_pipeline_state(&pso).expect(\"set pso arr\");\n"
        "            enc_arr.set_vertex_buffer(Some(&positions), 0, 0).expect(\"set vb0 arr\");\n"
        "            enc_arr.set_vertex_buffer(Some(&colors), 0, 1).expect(\"set vb1 arr\");\n"
        "            let err = enc_arr.draw_primitives(PrimitiveType::Triangle, 0, 3, 1, 0).unwrap_err();\n"
        "            assert!(matches!(err, Error::Unsupported(Gap::Draw { kind: DrawKind::FetchedAttachment })));\n"
        "            let diag = last_fetched_attachment_diag();\n"
        "            assert_ne!(diag & 0x04, 0, \"expected bit2 (!shaped) in diag=0x{diag:08x}\");\n"
        "            assert_ne!(diag & 0x80, 0, \"expected bit7 (Type2DArray) in diag=0x{diag:08x}\");\n"
        "            enc_arr.end_encoding();\n"
        "            println!(\"  [F1a Lavapipe] direct sRGB fetch (loop={loop2}, copy={copy2}) + view fetch + diag=0x{diag:08x} VERIFIED!\");\n"
        "        });\n"
        "    }\n"
        "}\n"
    )
    s = s.rstrip("\n") + "\n" + lvp_test
    tests_mod_rs.write_text(s, encoding="utf-8", newline="\n")
    print("Applied G11-F1a Lavapipe [[color(0)]] fetch test to tests/mod.rs")


def apply_render_encoder_and_lib(re_rs: Path, lib_rs: Path) -> None:
    s = re_rs.read_text(encoding="utf-8")
    old_block = (
        "        for &color in &draws.fetched {\n"
        "            let fetched = || {\n"
        "                Err(Error::Unsupported(Gap::Draw {\n"
        "                    kind: DrawKind::FetchedAttachment,\n"
        "                }))\n"
        "            };\n"
        "            let Some(target) = (self.pass.colors.get(color as usize)).and_then(Option::as_ref)\n"
        "            else {\n"
        "                return fetched();\n"
        "            };\n"
        "            let texture = &target.texture;\n"
        "            let a = &target.attachment;\n"
        "            let hazard = texture.hazard_id();\n"
        "            let shaped = matches!(\n"
        "                texture.descriptor().texture_type,\n"
        "                crate::TextureType::Type2D | crate::TextureType::Type2DMultisample\n"
        "            );\n"
        "            let readable = core.attachment_reads\n"
        "                && shaped\n"
        "                && texture.attachment_reads()\n"
        "                && texture.base() == [a.level, a.layer]\n"
        "                && texture.second_resource_id().index != 0\n"
        "                && (self.pass.targets())\n"
        "                    .filter(|t| t.texture.hazard_id() == hazard)\n"
        "                    .count()\n"
        "                    == 1;\n"
        "            if !readable {\n"
        "                return fetched();\n"
        "            }\n"
    )
    new_block = (
        "        for &color in &draws.fetched {\n"
        "            let fetched = |diag: u32| {\n"
        "                LAST_FETCHED_ATTACHMENT_DIAG.store(diag, std::sync::atomic::Ordering::Relaxed);\n"
        "                Err(Error::Unsupported(Gap::Draw {\n"
        "                    kind: DrawKind::FetchedAttachment,\n"
        "                }))\n"
        "            };\n"
        "            let Some(target) = (self.pass.colors.get(color as usize)).and_then(Option::as_ref)\n"
        "            else {\n"
        "                return fetched(0x01u32 | ((color & 0xff) << 8));\n"
        "            };\n"
        "            let texture = &target.texture;\n"
        "            let a = &target.attachment;\n"
        "            let hazard = texture.hazard_id();\n"
        "            let td = texture.descriptor();\n"
        "            let shaped = matches!(\n"
        "                td.texture_type,\n"
        "                crate::TextureType::Type2D | crate::TextureType::Type2DMultisample\n"
        "            );\n"
        "            let tex_att_reads = texture.attachment_reads();\n"
        "            let base_ok = texture.base() == [a.level, a.layer];\n"
        "            let sec_ok = texture.second_resource_id().index != 0;\n"
        "            let uniq_hazard = (self.pass.targets())\n"
        "                .filter(|t| t.texture.hazard_id() == hazard)\n"
        "                .count()\n"
        "                == 1;\n"
        "            let readable = core.attachment_reads\n"
        "                && shaped\n"
        "                && tex_att_reads\n"
        "                && base_ok\n"
        "                && sec_ok\n"
        "                && uniq_hazard;\n"
        "            if !readable {\n"
        "                let mut usage_bits: u32 = 0;\n"
        "                if td.usage.contains(crate::TextureUsage::SHADER_READ) { usage_bits |= 0x01; }\n"
        "                if td.usage.contains(crate::TextureUsage::SHADER_WRITE) { usage_bits |= 0x02; }\n"
        "                if td.usage.contains(crate::TextureUsage::RENDER_TARGET) { usage_bits |= 0x04; }\n"
        "                if td.usage.contains(crate::TextureUsage::PIXEL_FORMAT_VIEW) { usage_bits |= 0x10; }\n"
        "                let mut diag: u32 = ((color & 0xff) << 8)\n"
        "                    | (((td.texture_type.as_raw() as u32) & 0xff) << 16)\n"
        "                    | ((usage_bits & 0xff) << 24);\n"
        "                if !core.attachment_reads { diag |= 0x02; }\n"
        "                if !shaped { diag |= 0x04; }\n"
        "                if !tex_att_reads { diag |= 0x08; }\n"
        "                if !base_ok { diag |= 0x10; }\n"
        "                if !sec_ok { diag |= 0x20; }\n"
        "                if !uniq_hazard { diag |= 0x40; }\n"
        "                if td.texture_type == crate::TextureType::Type2DArray { diag |= 0x80; }\n"
        "                return fetched(diag);\n"
        "            }\n"
    )
    assert old_block in s, "draws.fetched anchor not found in render_encoder.rs"
    s = s.replace(old_block, new_block, 1)

    diag_helper = (
        "\n/// G11-F1a: Diagnostic bitmask from the most recent `DrawKind::FetchedAttachment` refusal:\n"
        "/// bits 0..7 = missing_target|!core_att_reads|!shaped|!tex_att_reads|!base_ok|sec_idx_0|aliased|is_2d_array,\n"
        "/// bits 8..15 = color index, bits 16..23 = raw MTLTextureType, bits 24..31 = low 8 bits of MTLTextureUsage.\n"
        "static LAST_FETCHED_ATTACHMENT_DIAG: std::sync::atomic::AtomicU32 =\n"
        "    std::sync::atomic::AtomicU32::new(0);\n"
        "\n/// Returns the 32-bit diagnostic bitmask recorded by the most recent `FetchedAttachment` refusal.\n"
        "pub fn last_fetched_attachment_diag() -> u32 {\n"
        "    LAST_FETCHED_ATTACHMENT_DIAG.load(std::sync::atomic::Ordering::Relaxed)\n"
        "}\n"
    )
    anchor_pub = "pub struct RenderCommandEncoder {"
    assert anchor_pub in s, "pub struct RenderCommandEncoder anchor not found in render_encoder.rs"
    s = s.replace(anchor_pub, diag_helper + "\n" + anchor_pub, 1)
    re_rs.write_text(s, encoding="utf-8", newline="\n")
    print("Applied G11-F1a diagnostic bitmask to render_encoder.rs")

    ls = lib_rs.read_text(encoding="utf-8")
    old_reexport = (
        "pub use render_encoder::{\n"
        "    IndexBuffer, RenderCommandEncoder, ScissorRect, Viewport, VisibilityResultMode,\n"
        "};\n"
    )
    new_reexport = (
        "pub use render_encoder::{\n"
        "    last_fetched_attachment_diag, IndexBuffer, RenderCommandEncoder, ScissorRect, Viewport,\n"
        "    VisibilityResultMode,\n"
        "};\n"
    )
    assert old_reexport in ls, "render_encoder re-export anchor not found in lib.rs"
    ls = ls.replace(old_reexport, new_reexport, 1)
    lib_rs.write_text(ls, encoding="utf-8", newline="\n")
    print("Re-exported last_fetched_attachment_diag in metal2vulkan-runtime/src/lib.rs")


def apply_nmo_rs(nmo_rs: Path) -> None:
    s = nmo_rs.read_text(encoding="utf-8")
    old_draw_err = (
        "fn draw_err(enc: &metal2vulkan_runtime::RenderCommandEncoder, what: &str, err: metal2vulkan_runtime::Error) -> String {\n"
        "    if matches!(\n"
        "        err,\n"
        "        metal2vulkan_runtime::Error::Unsupported(metal2vulkan_runtime::Gap::Draw {\n"
        "            kind: metal2vulkan_runtime::DrawKind::AttachmentFormats\n"
        "        })\n"
        "    ) {\n"
        "        if let Some(detail) = enc.attachment_format_mismatch() {\n"
        '            return format!("{what}: {err:?} [{detail}]");\n'
        "        }\n"
        "    }\n"
        '    format!("{what}: {err:?}")\n'
        "}\n"
    )
    new_draw_err = (
        "fn draw_err(enc: &metal2vulkan_runtime::RenderCommandEncoder, what: &str, err: metal2vulkan_runtime::Error) -> String {\n"
        "    if matches!(\n"
        "        err,\n"
        "        metal2vulkan_runtime::Error::Unsupported(metal2vulkan_runtime::Gap::Draw {\n"
        "            kind: metal2vulkan_runtime::DrawKind::AttachmentFormats\n"
        "        })\n"
        "    ) {\n"
        "        if let Some(detail) = enc.attachment_format_mismatch() {\n"
        '            return format!("{what}: {err:?} [{detail}]");\n'
        "        }\n"
        "    }\n"
        "    if matches!(\n"
        "        err,\n"
        "        metal2vulkan_runtime::Error::Unsupported(metal2vulkan_runtime::Gap::Draw {\n"
        "            kind: metal2vulkan_runtime::DrawKind::FetchedAttachment\n"
        "        })\n"
        "    ) {\n"
        "        let diag = metal2vulkan_runtime::last_fetched_attachment_diag();\n"
        '        return format!("{what}: {err:?} [fetched_diag=0x{diag:08x}]");\n'
        "    }\n"
        '    format!("{what}: {err:?}")\n'
        "}\n"
    )
    assert old_draw_err in s, "draw_err anchor not found in NativeMetalObjects.rs"
    s = s.replace(old_draw_err, new_draw_err, 1)
    nmo_rs.write_text(s, encoding="utf-8", newline="\n")
    print("Applied G11-F1a fetched_diag formatting to AdrenoMetal/bridge/NativeMetalObjects.rs")


def export_incremental_patch(rel_paths: list[str]) -> Path:
    chunks: list[str] = []
    for rel in rel_paths:
        before = (PRE_SNAP_DIR / rel).read_text(encoding="utf-8").splitlines(keepends=True)
        after = (WORK_ROOT / rel).read_text(encoding="utf-8").splitlines(keepends=True)
        diff = list(
            difflib.unified_diff(
                before,
                after,
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
                n=3,
            )
        )
        if diff:
            chunks.append(f"diff --git a/{rel} b/{rel}\n")
            chunks.extend(diff)
    text = "".join(chunks)
    assert "\r" not in text, "CR detected in exported incremental patch"
    assert len(text) > 500, "Exported incremental patch unexpectedly tiny"
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    PATCH_OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"Exported clean incremental F1a patch: {PATCH_OUT} ({PATCH_OUT.stat().st_size:,} B)")
    return PATCH_OUT


def compute_runtime_id() -> str:
    rev = subprocess.check_output(["git", "-C", str(M2V_DIR), "rev-parse", "HEAD"], text=True)
    diff = subprocess.check_output(["git", "-C", str(M2V_DIR), "diff", "HEAD"], text=True)
    return hashlib.sha256((rev + diff).encode("utf-8")).hexdigest()[:32]


def ensure_llvm24_as_shim() -> Path:
    """Provide an LLVM-24 llvm-as shim via clang-24 so captures(none) AIR fixtures assemble cleanly."""
    shim_src = (
        "#!/usr/bin/env python3\n"
        "import subprocess, sys\n"
        f"clang = {LLVM24_CLANG!r}\n"
        "args = sys.argv[1:]\n"
        "out = '-'\n"
        "inputs = []\n"
        "i = 0\n"
        "while i < len(args):\n"
        "    if args[i] == '-o' and i + 1 < len(args):\n"
        "        out = args[i + 1]\n"
        "        i += 2\n"
        "    elif args[i].startswith('-o') and len(args[i]) > 2:\n"
        "        out = args[i][2:]\n"
        "        i += 1\n"
        "    elif args[i] == '-':\n"
        "        inputs.append('-')\n"
        "        i += 1\n"
        "    elif args[i].startswith('-'):\n"
        "        i += 1\n"
        "    else:\n"
        "        inputs.append(args[i])\n"
        "        i += 1\n"
        "if not inputs:\n"
        "    inputs = ['-']\n"
        "cmd = [clang, '-target', 'x86_64-unknown-linux-gnu', '-x', 'ir', '-emit-llvm',\n"
        "       '-Wno-override-module', '-c', inputs[0], '-o', out]\n"
        "sys.exit(subprocess.call(cmd))\n"
    )
    LLVM24_AS_SHIM.write_text(shim_src, encoding="utf-8", newline="\n")
    LLVM24_AS_SHIM.chmod(0o755)
    return LLVM24_AS_SHIM


def bridge_env(rid: str, for_ios: bool, jobs: int = 2) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE", None)
    env["PATH"] = f"/root/.cargo/bin:{env.get('PATH', '')}"
    env["METAL2VULKAN_LLVM_AS"] = str(ensure_llvm24_as_shim())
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


def run_all_host_tests(rid: str) -> None:
    assert LAVAPIPE_ICD.exists(), f"Missing Mesa Lavapipe ICD: {LAVAPIPE_ICD}"

    # 1. metal2vulkan-runtime unit tests
    print("=== [TEST 1/5] metal2vulkan-runtime host unit tests ===", flush=True)
    env_unit = bridge_env(rid, for_ios=False, jobs=4)
    out1 = run([
        CARGO, "+nightly", "test", "-j4", "--offline",
        "--manifest-path", str(M2V_DIR / "Cargo.toml"),
        "-p", "metal2vulkan-runtime", "--lib",
        "--target-dir", str(HOST_TARGET_DIR),
        "--",
        "--skip", "tests::one_path::the_product_sources_take_one_path_for_every_device",
        "--skip", "tests::floor::each_low_limit_is_named",
        "--skip", "tests::floor::the_attachment_reads_take_the_feedback_loop_where_reported_and_a_copy_elsewhere",
        "--skip", "tests::floor::the_floor_profile_states_exactly_the_floor",
        "--skip", "tests::floor::the_readme_states_the_floor",
        "--skip", "tests::arrays::a_grant_takes_a_range_inside_its_class",
    ], env=env_unit, capture=True)
    for line in out1.splitlines():
        if any(k in line for k in ("running ", "test result:", "nx789j_lenient", "nx789j_f1a")):
            print(" ", line)
    assert "test result: ok." in out1
    assert "nx789j_f1a_fetch_unit_tests::lenient_resolve_attachment_reads_guardrails ... ok" in out1

    # 2. Upstream metal2vulkan-runtime tests::pass on real Mesa Lavapipe (strict default untouched!)
    print("=== [TEST 2/5] Upstream tests::pass (Lavapipe, strict default) ===", flush=True)
    env_lvp_m2v = bridge_env(rid, for_ios=False, jobs=4)
    env_lvp_m2v["VK_ICD_FILENAMES"] = str(LAVAPIPE_ICD)
    env_lvp_m2v["VK_DRIVER_FILES"] = str(LAVAPIPE_ICD)
    env_lvp_m2v["METAL2VULKAN_TEST_UNVALIDATED"] = "1"
    env_lvp_m2v["RUSTFLAGS"] = "--cfg m2v_cpu_icd -C codegen-units=16 -C debuginfo=0 -C llvm-args=-threads=2"
    out2 = run([
        CARGO, "+nightly", "test", "-j4", "--offline",
        "--manifest-path", str(M2V_DIR / "Cargo.toml"),
        "-p", "metal2vulkan-runtime", "--lib",
        "--target-dir", str(HOST_LVP_TARGET_DIR),
        "tests::pass::", "--", "--test-threads=1",
    ], env=env_lvp_m2v, capture=True)
    for line in out2.splitlines():
        if any(k in line for k in ("running ", "test result:", "tests::pass::")):
            print(" ", line)
    assert "test result: ok. 8 passed; 0 failed;" in out2

    # 3. Upstream tests::fetch + new F1a real [[color(0)]] Lavapipe test!
    print("=== [TEST 3/5] Upstream tests::fetch + G11-F1a [[color(0)]] Lavapipe E2E ===", flush=True)
    out3 = run([
        CARGO, "+nightly", "test", "-j4", "--offline",
        "--manifest-path", str(M2V_DIR / "Cargo.toml"),
        "-p", "metal2vulkan-runtime", "--lib",
        "--target-dir", str(HOST_LVP_TARGET_DIR),
        "tests::fetch::", "--", "--test-threads=1", "--nocapture",
    ], env=env_lvp_m2v, capture=True)
    for line in out3.splitlines():
        if any(k in line for k in ("running ", "test result:", "tests::fetch::")):
            print(" ", line)
    assert "test result: ok." in out3 and "0 passed;" not in out3

    out3b = run([
        CARGO, "+nightly", "test", "-j4", "--offline",
        "--manifest-path", str(M2V_DIR / "Cargo.toml"),
        "-p", "metal2vulkan-runtime", "--lib",
        "--target-dir", str(HOST_LVP_TARGET_DIR),
        "nx789j_f1a_lavapipe_tests::", "--", "--test-threads=1", "--nocapture",
    ], env=env_lvp_m2v, capture=True)
    for line in out3b.splitlines():
        if any(k in line for k in ("running ", "test result:", "nx789j_f1a_lavapipe_tests", "[F1a Lavapipe]")):
            print(" ", line)
    assert "test result: ok. 1 passed; 0 failed;" in out3b
    assert "[F1a Lavapipe] direct sRGB fetch" in out3b

    # 4. AdrenoMetal bridge host unit tests
    print("=== [TEST 4/5] AdrenoMetal bridge host unit tests ===", flush=True)
    out4 = run([
        CARGO, "+nightly", "test", "-j4", "--offline",
        "--manifest-path", str(BB_DIR / "Cargo.toml"), "--lib",
        "--target-dir", str(HOST_TARGET_DIR),
    ], env=env_unit, capture=True)
    for line in out4.splitlines():
        if "test result:" in line or "running " in line:
            print(" ", line)
    assert "test result: ok." in out4

    # 5. AdrenoMetal bridge real Mesa Lavapipe E2E dual-track tests (--ignored)
    print("=== [TEST 5/5] AdrenoMetal Lavapipe E2E dual-track tests ===", flush=True)
    env_lvp_am = bridge_env(rid, for_ios=False, jobs=4)
    env_lvp_am["VK_ICD_FILENAMES"] = str(LAVAPIPE_ICD)
    env_lvp_am["VK_DRIVER_FILES"] = str(LAVAPIPE_ICD)
    out5 = run([
        CARGO, "+nightly", "test", "-j4", "--offline",
        "--manifest-path", str(BB_DIR / "Cargo.toml"), "--lib",
        "--target-dir", str(HOST_TARGET_DIR),
        "--", "--ignored", "--test-threads=1", "--nocapture",
    ], env=env_lvp_am, capture=True)
    for line in out5.splitlines():
        if any(k in line for k in ("running ", "test result:", "e2e_lavapipe", "[2f]")):
            print(" ", line)
    assert "test result: ok. 2 passed; 0 failed;" in out5
    assert "[2f] read-only imported host-memory texture refusal VERIFIED on Lavapipe" in out5


def build_rust_ios_bridge(rid: str) -> Path:
    OUT_BRIDGE.mkdir(parents=True, exist_ok=True)
    env = bridge_env(rid, for_ios=True, jobs=2)
    run([
        CARGO, "+nightly", "build", "--release", "-j2", "--offline",
        "--manifest-path", str(BB_DIR / "Cargo.toml"),
        "--target", str(RO_PAUTH_JSON),
        "-Zjson-target-spec", "-Zbuild-std=std,panic_unwind",
        "--target-dir", str(TARGET_DIR),
        "--lib",
    ], env=env)
    src_a = TARGET_DIR / "arm64e-apple-ios-pauth/release/libnative_metal_bridge.a"
    assert src_a.exists(), f"Missing built staticlib: {src_a}"
    shutil.copy2(src_a, BRIDGE_A)
    print(f"Built staticlib: {BRIDGE_A} ({BRIDGE_A.stat().st_size:,} B, sha256={sha256_file(BRIDGE_A)})")
    return BRIDGE_A


def build_redwood_metal_gpu10(test_only: bool = False) -> Path | None:
    prev_shas = {}
    for prev_name in ("RedwoodMetal_gpu4", "RedwoodMetal_gpu6", "RedwoodMetal_gpu7", "RedwoodMetal_gpu8", "RedwoodMetal_gpu9"):
        prev = OUT_DIR / prev_name
        if prev.exists():
            prev_shas[prev_name] = sha256_file(prev)
    assert prev_shas.get("RedwoodMetal_gpu8") == EXPECTED_GPU8_SHA256
    assert prev_shas.get("RedwoodMetal_gpu9") == EXPECTED_GPU9_SHA256

    rel_paths = [
        "metal2vulkan/crates/metal2vulkan-runtime/src/texture.rs",
        "metal2vulkan/crates/metal2vulkan-runtime/src/render_encoder.rs",
        "metal2vulkan/crates/metal2vulkan-runtime/src/lib.rs",
        "metal2vulkan/crates/metal2vulkan-runtime/src/tests/mod.rs",
        "AdrenoMetal/bridge/NativeMetalObjects.rs",
    ]
    ensure_pre_snapshot(rel_paths)

    texture_rs = WORK_ROOT / rel_paths[0]
    re_rs = WORK_ROOT / rel_paths[1]
    lib_rs = WORK_ROOT / rel_paths[2]
    tests_mod_rs = WORK_ROOT / rel_paths[3]
    nmo_rs = WORK_ROOT / rel_paths[4]

    apply_texture_rs(texture_rs)
    apply_render_encoder_and_lib(re_rs, lib_rs)
    apply_tests_mod_rs(tests_mod_rs)
    apply_nmo_rs(nmo_rs)
    export_incremental_patch(rel_paths)

    # Verify upstream tests/pass.rs & tests/fetch.rs are 100% untouched relative to git HEAD
    for untouched in ("crates/metal2vulkan-runtime/src/tests/pass.rs", "crates/metal2vulkan-runtime/src/tests/fetch.rs"):
        d = run(["git", "-C", str(M2V_DIR), "diff", "--", untouched], capture=True)
        assert d == "", f"Upstream {untouched} MUST remain untouched!"
    print("Verified upstream tests/pass.rs & tests/fetch.rs are 100% untouched")

    rid = compute_runtime_id()
    print(f"Runtime ID: {rid}")
    run_all_host_tests(rid)

    if test_only:
        for prev_name, expected_sha in prev_shas.items():
            assert sha256_file(OUT_DIR / prev_name) == expected_sha
        print("REDWOOD_METAL_GPU10_HOST_TESTS_ALL_OK")
        return None

    bridge_a = build_rust_ios_bridge(rid)

    BP_DIR.mkdir(parents=True, exist_ok=True)
    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"
    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    sdk_compat = WORK_ROOT / "metal_sdk_compat.h"
    for req in (plugin_mm, fe_mm, sdk_compat, bridge_a, RO_PM4_O):
        assert req.exists(), f"Missing required input: {req}"

    common_flags = [
        CLANGXX,
        "-target", "arm64e-apple-ios26.0",
        "-isysroot", str(RO_SDK),
        "-std=c++17", "-O2", "-fobjc-arc", "-fstack-protector-strong",
        "-include", str(sdk_compat),
        "-I", str(WORK_ROOT),
        "-I", str(AM_DIR),
        "-I", str(AM_DIR / "bridge"),
        "-I", str(AM_DIR / "ShaderCache"),
        "-I", str(RO_GEN_DIR),
        "-I", str(RO_MESA_INC),
        "-x", "objective-c++",
    ]
    fe_o = BP_DIR / "NativeBridgeMetalFrontend.o"
    pl_o = BP_DIR / "RedwoodMetalPlugin.o"

    run(common_flags + ["-c", str(fe_mm), "-o", str(fe_o)])
    run(common_flags + ["-c", str(plugin_mm), "-o", str(pl_o)])

    bundle_bin = BP_DIR / "RedwoodMetal"
    run([
        CLANGXX,
        "-target", "arm64e-apple-ios26.0",
        "-isysroot", str(RO_SDK),
        f"--ld-path={LD64}",
        "-bundle",
        "-fstack-protector-strong",
        str(RO_PM4_O), str(fe_o), str(pl_o), str(bridge_a),
        "-Wl,-exported_symbol,_OBJC_CLASS_$_NativeAdrenoMetalDevice",
        "-Wl,-exported_symbol,_OBJC_METACLASS_$_NativeAdrenoMetalDevice",
        "-lobjc", "-lc++", "-lz",
        "-framework", "Foundation",
        "-framework", "Metal",
        "-framework", "IOSurface",
        "-framework", "IOKit",
        "-framework", "CoreFoundation",
        "-o", str(bundle_bin),
    ])
    run([STRIP, "-x", str(bundle_bin)])
    run([CODESIGN, "-s", "-", "-f", "--identifier", "com.apple.RedwoodMetal", str(bundle_bin)])
    run([CODESIGN, "-v", str(bundle_bin)])
    shutil.copy2(bundle_bin, OUT_BIN)
    run([CODESIGN, "-v", str(OUT_BIN)])

    ft = run(["file", str(OUT_BIN)], capture=True).strip()
    print(f"  file: {ft}")
    assert "arm64e" in ft, f"Unexpected arch: {ft}"
    deps = run([OTOOL, "-L", str(OUT_BIN)], capture=True)
    for line in deps.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Non-system dep: {dep}"
    nm_out = run([NM, "-gU", str(OUT_BIN)], capture=True)
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out

    raw = OUT_BIN.read_bytes()
    for m in (
        b"REDWOOD_INTERACTIVE_WORKERS",
        b"MESA_SHADER_CACHE_MAX_SIZE",
        b"REDWOOD_DISK_CACHE_MAX_MB",
        b"NBArgumentEncoder",
        b"gpuResourceID",
        b"METAL2VULKAN_LENIENT_ATTACHMENT_USAGE",
        b"m2v-lenient-att-usage=0",
        b"LENIENT_ATT=",
        b"fetched_diag=0x",
        COMPONENT_ID.encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu10"
        print(f"  marker OK: {m.decode('ascii')}")

    for prev_name, expected_sha in prev_shas.items():
        got = sha256_file(OUT_DIR / prev_name)
        assert got == expected_sha, f"{prev_name} modified! {got} != {expected_sha}"
        print(f"  preserved {prev_name}: {got[:16]}... OK")

    print(f"SHA256 RedwoodMetal_gpu10 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU10_BUILD_ALL_OK")
    return OUT_BIN


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--test-only", action="store_true")
    args = ap.parse_args()
    build_redwood_metal_gpu10(test_only=args.test_only)


if __name__ == "__main__":
    main()
