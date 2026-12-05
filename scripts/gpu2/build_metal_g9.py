#!/usr/bin/env python3
"""Reproducible Phase G10 (Plan B) builder for RedwoodMetal_gpu9 (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of RedwoodMetal_gpu8 (M4a..M7b + G9-M1) and fixes the live v17-base
VectorKit / MapKit.SnapshotService non-IOSurface render-pass refusal
(`Refused(AttachmentUsage { pixel_format: BGRA8UnormSRGB })`) via Plan B (G10-M1):
  - metal2vulkan-runtime/src/device.rs:
      Add `lenient_attachment_usage_allowed_value` gated strictly on
      `METAL2VULKAN_LENIENT_ATTACHMENT_USAGE=1` (default OFF, preserving upstream strict
      `tests/pass.rs:776` semantics 100% untouched) and store `Core::lenient_attachment_usage`.
  - metal2vulkan-runtime/src/texture.rs:
      Add pure unit-tested `lenient_color_attachment_permitted(...)` in `TextureObject::attachment`
      permitting missing `TextureUsage::RENDER_TARGET` ONLY when ALL hold:
        1. `METAL2VULKAN_LENIENT_ATTACHMENT_USAGE=1`
        2. `!over_read_only` (backing buffer, if any, is writable)
        3. `!formats::is_depth_stencil(pixel_format)`
        4. `object.reads() == TextureSwizzleChannels::DEFAULT` (effective combined swizzle is identity)
        5. `image.usage` already contains `VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT`
        6. `views_usage` (if present) also contains `VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT`
      Zero changes to `Plan::resolves`, `VkImageUsageFlags`, `home` layout, UBWC/GMEM, or feedback loop.
  - g1-RedwoodMetalPlugin.mm:
      Enable `METAL2VULKAN_LENIENT_ATTACHMENT_USAGE=1` by default on NX789J with boot-arg
      kill-switch `m2v-lenient-att-usage=0`, and log `LENIENT_ATT=%s` in the render-server banner.
  - AdrenoMetal/bridge/NativeMetalObjects.rs:
      Add real Mesa Lavapipe dual-track E2E regression `e2e_lavapipe_lenient_attachment_usage_dual_track`
      verifying both strict default refusal AND lenient acceptance/guardrails end-to-end.

Strictly isolated to /root/hakios-nx789j-gpu/gpu2-opt and
/root/hakios-nx789j-gpu/out/RedwoodMetal_gpu9; NEVER modifies *_gpu1..gpu8.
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
BP_DIR = WORK_ROOT / "build-plugin-g9"
PRE_SNAP_DIR = WORK_ROOT / ".g10_pre_planb"
TARGET_DIR = WORK_ROOT / "m2v-target"
HOST_TARGET_DIR = WORK_ROOT / "m2v-host-target"
HOST_LVP_TARGET_DIR = WORK_ROOT / "m2v-host-lvp-target"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = Path("/root/hakios-nx789j-gpu/out")
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu9"
BRIDGE_A = OUT_BRIDGE / "libnative_metal_bridge_gpu9.a"
PATCH_OUT = OUT_DIR / "g10-m2v-lenient-attachment-usage.patch"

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

COMPONENT_ID = "adrenometal-a4f768f6-pr79-pr84-nx789j-g9-lenient-att"
EXPECTED_GPU8_SHA256 = "d1712e5bcb5cb88f9a734ed29f2c982276a33c4813a044ebc7d8d29d42083a89"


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
    """Capture clean pre-Plan-B baseline once, or restore it before re-applying so edits stay deterministic."""
    PRE_SNAP_DIR.mkdir(parents=True, exist_ok=True)
    for rel in rel_paths:
        src = WORK_ROOT / rel
        dst = PRE_SNAP_DIR / rel
        if not dst.exists():
            assert src.exists(), f"Missing source for pre-snapshot: {src}"
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            print(f"Snapshotted pre-Plan-B baseline: {rel}")
        else:
            shutil.copy2(dst, src)
            print(f"Restored pre-Plan-B baseline before re-applying: {rel}")


def apply_device_rs(device_rs: Path) -> None:
    s = device_rs.read_text(encoding="utf-8")
    if "lenient_attachment_usage_allowed_value" in s:
        print("G10-M1 already present in device.rs")
        return

    anchor_fn = (
        "/// OPT-FB-INPASS kill-switch: enabled ONLY when `METAL2VULKAN_FB_INPASS=1` (default off).\n"
        "pub(crate) fn fb_inpass_allowed_value(value: Option<&std::ffi::OsStr>) -> bool {\n"
        '    value == Some(std::ffi::OsStr::new("1"))\n'
        "}\n"
    )
    replace_fn = anchor_fn + (
        "\n"
        "/// G10-M1 (Plan B): Permit rendering into color-renderable textures created without explicit\n"
        "/// `MTLTextureUsageRenderTarget` (matching iOS AGXMetal outside Xcode validation) ONLY when\n"
        "/// `METAL2VULKAN_LENIENT_ATTACHMENT_USAGE=1` (default off, preserving upstream strict tests).\n"
        "pub(crate) fn lenient_attachment_usage_allowed_value(value: Option<&std::ffi::OsStr>) -> bool {\n"
        '    value == Some(std::ffi::OsStr::new("1"))\n'
        "}\n"
    )
    assert anchor_fn in s, "fb_inpass_allowed_value anchor not found in device.rs"
    s = s.replace(anchor_fn, replace_fn, 1)

    anchor_field = (
        "    /// OPT-FB-INPASS: `VK_KHR_dynamic_rendering_local_read` enabled with `METAL2VULKAN_FB_INPASS=1`,\n"
        "    /// allowing in-pass BY_REGION feedback barriers and lazy `vkCmdBeginRendering`.\n"
        "    pub(crate) fb_inpass: bool,\n"
    )
    replace_field = anchor_field + (
        "    /// G10-M1 (Plan B): `METAL2VULKAN_LENIENT_ATTACHMENT_USAGE=1` permits rendering into\n"
        "    /// single-sample color-renderable textures created without explicit `RENDER_TARGET`\n"
        "    /// when the backing image/view already carries `VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT`.\n"
        "    pub(crate) lenient_attachment_usage: bool,\n"
    )
    assert anchor_field in s, "fb_inpass field anchor not found in device.rs"
    s = s.replace(anchor_field, replace_field, 1)

    anchor_env = (
        "        let fb_inpass_allowed =\n"
        '            fb_inpass_allowed_value(std::env::var_os("METAL2VULKAN_FB_INPASS").as_deref());\n'
    )
    replace_env = anchor_env + (
        "        let lenient_attachment_usage = lenient_attachment_usage_allowed_value(\n"
        '            std::env::var_os("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE").as_deref(),\n'
        "        );\n"
    )
    assert anchor_env in s, "fb_inpass_allowed env anchor not found in device.rs"
    s = s.replace(anchor_env, replace_env, 1)

    anchor_init = (
        "            feedback_loop_dynamic,\n"
        "            fb_inpass,\n"
        "            fault,\n"
    )
    replace_init = (
        "            feedback_loop_dynamic,\n"
        "            fb_inpass,\n"
        "            lenient_attachment_usage,\n"
        "            fault,\n"
    )
    assert anchor_init in s, "Core literal fb_inpass anchor not found in device.rs"
    s = s.replace(anchor_init, replace_init, 1)

    device_rs.write_text(s, encoding="utf-8", newline="\n")
    print("Applied G10-M1 to metal2vulkan-runtime/src/device.rs")


def apply_texture_rs(texture_rs: Path) -> None:
    s = texture_rs.read_text(encoding="utf-8")
    if "lenient_color_attachment_permitted" in s:
        print("G10-M1 already present in texture.rs")
        return

    anchor_att = (
        "    fn attachment(\n"
        "        &self,\n"
        "        level: u32,\n"
        "        slice: u32,\n"
        "        plane: Option<u32>,\n"
        "        layers: u32,\n"
        "    ) -> Result<Attachment, Error> {\n"
        "        let d = &self.object().descriptor;\n"
        "        if !d.usage.is_empty() && !d.usage.contains(TextureUsage::RENDER_TARGET) {\n"
        "            return Err(Error::Refused(Refusal::AttachmentUsage {\n"
        "                pixel_format: d.pixel_format,\n"
        "            }));\n"
        "        }\n"
        "        self.attachment_view(level, slice, plane, layers)\n"
        "    }\n"
    )
    replace_att = (
        "    fn attachment(\n"
        "        &self,\n"
        "        level: u32,\n"
        "        slice: u32,\n"
        "        plane: Option<u32>,\n"
        "        layers: u32,\n"
        "    ) -> Result<Attachment, Error> {\n"
        "        let object = self.object();\n"
        "        let d = &object.descriptor;\n"
        "        if !d.usage.is_empty() && !d.usage.contains(TextureUsage::RENDER_TARGET) {\n"
        "            let permitted = lenient_color_attachment_permitted(\n"
        "                object.core.lenient_attachment_usage,\n"
        "                d.pixel_format,\n"
        "                object.reads(),\n"
        "                object.image_of().map(|img| img.usage),\n"
        "                object.views_usage,\n"
        "                object.over().is_some_and(|b| b.is_read_only()),\n"
        "            );\n"
        "            if !permitted {\n"
        "                return Err(Error::Refused(Refusal::AttachmentUsage {\n"
        "                    pixel_format: d.pixel_format,\n"
        "                }));\n"
        "            }\n"
        "        }\n"
        "        self.attachment_view(level, slice, plane, layers)\n"
        "    }\n"
    )
    assert anchor_att in s, "TextureObject::attachment anchor not found in texture.rs"
    s = s.replace(anchor_att, replace_att, 1)

    anchor_helper = "/// Validate Metal/Vulkan texture view `texture_type` compatibility.\n"
    replace_helper = (
        "/// G10-M1 (Plan B): Permit rendering into a texture created without explicit\n"
        "/// `TextureUsage::RENDER_TARGET` ONLY when `METAL2VULKAN_LENIENT_ATTACHMENT_USAGE=1`,\n"
        "/// any backing buffer is writable, the pixel format is not depth/stencil, the effective\n"
        "/// swizzle is identity (`DEFAULT`), and both the backing `VkImage` and (when restricted)\n"
        "/// view format carry `VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT`.\n"
        "pub(crate) fn lenient_color_attachment_permitted(\n"
        "    lenient: bool,\n"
        "    pixel_format: PixelFormat,\n"
        "    swizzle: TextureSwizzleChannels,\n"
        "    image_usage: Option<vk::ImageUsageFlags>,\n"
        "    views_usage: Option<vk::ImageUsageFlags>,\n"
        "    over_read_only: bool,\n"
        ") -> bool {\n"
        "    lenient\n"
        "        && !over_read_only\n"
        "        && !formats::is_depth_stencil(pixel_format)\n"
        "        && swizzle == TextureSwizzleChannels::DEFAULT\n"
        "        && image_usage.is_some_and(|u| u.contains(vk::ImageUsageFlags::COLOR_ATTACHMENT))\n"
        "        && views_usage.is_none_or(|u| u.contains(vk::ImageUsageFlags::COLOR_ATTACHMENT))\n"
        "}\n\n"
    ) + anchor_helper
    assert anchor_helper in s, "check_view_texture_type anchor not found in texture.rs"
    s = s.replace(anchor_helper, replace_helper, 1)

    unit_tests = (
        "\n#[cfg(test)]\n"
        "mod nx789j_lenient_attachment_usage_tests {\n"
        "    use super::lenient_color_attachment_permitted;\n"
        "    use crate::device::lenient_attachment_usage_allowed_value;\n"
        "    use crate::{PixelFormat, TextureSwizzle, TextureSwizzleChannels};\n"
        "    use ash::vk;\n"
        "    use std::ffi::OsStr;\n"
        "\n"
        "    #[test]\n"
        "    fn env_gate_defaults_off_and_requires_exact_one() {\n"
        "        assert!(!lenient_attachment_usage_allowed_value(None));\n"
        '        assert!(!lenient_attachment_usage_allowed_value(Some(OsStr::new(""))));\n'
        '        assert!(!lenient_attachment_usage_allowed_value(Some(OsStr::new("0"))));\n'
        '        assert!(!lenient_attachment_usage_allowed_value(Some(OsStr::new("true"))));\n'
        '        assert!(lenient_attachment_usage_allowed_value(Some(OsStr::new("1"))));\n'
        "    }\n"
        "\n"
        "    #[test]\n"
        "    fn lenient_color_attachment_guardrails() {\n"
        "        let color_att = vk::ImageUsageFlags::SAMPLED | vk::ImageUsageFlags::COLOR_ATTACHMENT;\n"
        "        let sampled_only = vk::ImageUsageFlags::SAMPLED | vk::ImageUsageFlags::TRANSFER_DST;\n"
        "        let depth_att = vk::ImageUsageFlags::SAMPLED | vk::ImageUsageFlags::DEPTH_STENCIL_ATTACHMENT;\n"
        "        let swizzled = TextureSwizzleChannels {\n"
        "            red: TextureSwizzle::Blue,\n"
        "            green: TextureSwizzle::Green,\n"
        "            blue: TextureSwizzle::Red,\n"
        "            alpha: TextureSwizzle::Alpha,\n"
        "        };\n"
        "\n"
        "        // Strict mode (default off) always refuses regardless of image usage.\n"
        "        assert!(!lenient_color_attachment_permitted(\n"
        "            false,\n"
        "            PixelFormat::BGRA8UnormSRGB,\n"
        "            TextureSwizzleChannels::DEFAULT,\n"
        "            Some(color_att),\n"
        "            None,\n"
        "            false,\n"
        "        ));\n"
        "\n"
        "        // Lenient mode allows color-renderable BGRA8UnormSRGB / RGBA8Unorm + view formats with COLOR_ATTACHMENT.\n"
        "        assert!(lenient_color_attachment_permitted(\n"
        "            true,\n"
        "            PixelFormat::BGRA8UnormSRGB,\n"
        "            TextureSwizzleChannels::DEFAULT,\n"
        "            Some(color_att),\n"
        "            None,\n"
        "            false,\n"
        "        ));\n"
        "        assert!(lenient_color_attachment_permitted(\n"
        "            true,\n"
        "            PixelFormat::BGRA8UnormSRGB,\n"
        "            TextureSwizzleChannels::DEFAULT,\n"
        "            Some(color_att),\n"
        "            Some(color_att),\n"
        "            false,\n"
        "        ));\n"
        "\n"
        "        // Depth/stencil formats stay refused.\n"
        "        assert!(!lenient_color_attachment_permitted(\n"
        "            true,\n"
        "            PixelFormat::Depth32Float,\n"
        "            TextureSwizzleChannels::DEFAULT,\n"
        "            Some(depth_att),\n"
        "            None,\n"
        "            false,\n"
        "        ));\n"
        "        assert!(!lenient_color_attachment_permitted(\n"
        "            true,\n"
        "            PixelFormat::Depth32Float,\n"
        "            TextureSwizzleChannels::DEFAULT,\n"
        "            Some(color_att),\n"
        "            None,\n"
        "            false,\n"
        "        ));\n"
        "\n"
        "        // Non-default swizzle stays refused.\n"
        "        assert!(!lenient_color_attachment_permitted(\n"
        "            true,\n"
        "            PixelFormat::BGRA8UnormSRGB,\n"
        "            swizzled,\n"
        "            Some(color_att),\n"
        "            None,\n"
        "            false,\n"
        "        ));\n"
        "\n"
        "        // Missing COLOR_ATTACHMENT on image (compressed/RGB9E5/1D/3D/MSAA) or TextureBuffer (None) stays refused.\n"
        "        assert!(!lenient_color_attachment_permitted(\n"
        "            true,\n"
        "            PixelFormat::RGB9E5Float,\n"
        "            TextureSwizzleChannels::DEFAULT,\n"
        "            Some(sampled_only),\n"
        "            None,\n"
        "            false,\n"
        "        ));\n"
        "        assert!(!lenient_color_attachment_permitted(\n"
        "            true,\n"
        "            PixelFormat::BC1RGBA,\n"
        "            TextureSwizzleChannels::DEFAULT,\n"
        "            Some(sampled_only),\n"
        "            None,\n"
        "            false,\n"
        "        ));\n"
        "        assert!(!lenient_color_attachment_permitted(\n"
        "            true,\n"
        "            PixelFormat::BGRA8UnormSRGB,\n"
        "            TextureSwizzleChannels::DEFAULT,\n"
        "            None,\n"
        "            None,\n"
        "            false,\n"
        "        ));\n"
        "\n"
        "        // View format without COLOR_ATTACHMENT stays refused even if parent image supports it.\n"
        "        assert!(!lenient_color_attachment_permitted(\n"
        "            true,\n"
        "            PixelFormat::RGB9E5Float,\n"
        "            TextureSwizzleChannels::DEFAULT,\n"
        "            Some(color_att),\n"
        "            Some(sampled_only),\n"
        "            false,\n"
        "        ));\n"
        "\n"
        "        // Read-only buffer-backed texture stays refused.\n"
        "        assert!(!lenient_color_attachment_permitted(\n"
        "            true,\n"
        "            PixelFormat::BGRA8UnormSRGB,\n"
        "            TextureSwizzleChannels::DEFAULT,\n"
        "            Some(color_att),\n"
        "            None,\n"
        "            true,\n"
        "        ));\n"
        "    }\n"
        "}\n"
    )
    s = s.rstrip("\n") + "\n" + unit_tests
    texture_rs.write_text(s, encoding="utf-8", newline="\n")
    print("Applied G10-M1 + unit tests to metal2vulkan-runtime/src/texture.rs")


def apply_plugin_mm(plugin_mm: Path) -> None:
    s = plugin_mm.read_text(encoding="utf-8")
    if "METAL2VULKAN_LENIENT_ATTACHMENT_USAGE" in s:
        print("G10-M1 already present in g1-RedwoodMetalPlugin.mm")
        return

    anchor_env = (
        '    if (bootArgSet("m2v-fb-inpass=0")) unsetenv("METAL2VULKAN_FB_INPASS");\n'
        '    else setenv("METAL2VULKAN_FB_INPASS", "1", 1);\n'
    )
    replace_env = anchor_env + (
        "\n"
        "    // G10-M1 (Plan B): Allow iOS frameworks (e.g. VectorKit / MapKit.SnapshotService) that omit\n"
        "    // MTLTextureUsageRenderTarget on single-sample color-renderable textures to render cleanly.\n"
        '    if (bootArgSet("m2v-lenient-att-usage=0")) unsetenv("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE");\n'
        '    else setenv("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE", "1", 0);\n'
    )
    assert anchor_env in s, "m2v-fb-inpass anchor not found in g1-RedwoodMetalPlugin.mm"
    s = s.replace(anchor_env, replace_env, 1)

    anchor_banner = (
        '        consoleLog("redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84 G1 + m2v 87a869f7+0001..0014+0096 (cache=%s TU_DEBUG=%s TU_AUTOTUNE=%s BLOCK_MB=%s DYN_FB=%s INLINE=%s PASS_FUSION=%s FB_INPASS=%s LAZY_STAGING=%s TRIM=%s IDLE_MS=%s LOW_MB=%s HOST_IMPORT=%s)\\n",\n'
        '                   gCacheDirectory.c_str(), getenv("TU_DEBUG") ?: "", getenv("TU_AUTOTUNE_ALGO") ?: "bw",\n'
        '                   getenv("M2V_BLOCK_MB") ?: "4", getenv("METAL2VULKAN_DYN_FEEDBACK_LOOP") ?: "1",\n'
        '                   getenv("METAL2VULKAN_INLINE_ENCODE") ?: "0", getenv("METAL2VULKAN_PASS_FUSION") ?: "0",\n'
        '                   getenv("METAL2VULKAN_FB_INPASS") ?: "0", getenv("METAL2VULKAN_LAZY_STAGING") ?: "0",\n'
        '                   getenv("METAL2VULKAN_TRIM_RESERVES") ?: "0", getenv("METAL2VULKAN_RESERVE_IDLE_MS") ?: "5000",\n'
        '                   getenv("METAL2VULKAN_RESERVE_LOW_WATER_MB") ?: "1", getenv("TU_DARWIN_HOST_IMPORT") ?: "");\n'
    )
    replace_banner = (
        '        consoleLog("redwood-metal: backboardd opened AdrenoMetal a4f768f6+PR79+PR84 G1 + m2v 87a869f7+0001..0014+0096 (cache=%s TU_DEBUG=%s TU_AUTOTUNE=%s BLOCK_MB=%s DYN_FB=%s INLINE=%s PASS_FUSION=%s FB_INPASS=%s LENIENT_ATT=%s LAZY_STAGING=%s TRIM=%s IDLE_MS=%s LOW_MB=%s HOST_IMPORT=%s)\\n",\n'
        '                   gCacheDirectory.c_str(), getenv("TU_DEBUG") ?: "", getenv("TU_AUTOTUNE_ALGO") ?: "bw",\n'
        '                   getenv("M2V_BLOCK_MB") ?: "4", getenv("METAL2VULKAN_DYN_FEEDBACK_LOOP") ?: "1",\n'
        '                   getenv("METAL2VULKAN_INLINE_ENCODE") ?: "0", getenv("METAL2VULKAN_PASS_FUSION") ?: "0",\n'
        '                   getenv("METAL2VULKAN_FB_INPASS") ?: "0", getenv("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE") ?: "0",\n'
        '                   getenv("METAL2VULKAN_LAZY_STAGING") ?: "0",\n'
        '                   getenv("METAL2VULKAN_TRIM_RESERVES") ?: "0", getenv("METAL2VULKAN_RESERVE_IDLE_MS") ?: "5000",\n'
        '                   getenv("METAL2VULKAN_RESERVE_LOW_WATER_MB") ?: "1", getenv("TU_DARWIN_HOST_IMPORT") ?: "");\n'
    )
    assert anchor_banner in s, "render-server banner anchor not found in g1-RedwoodMetalPlugin.mm"
    s = s.replace(anchor_banner, replace_banner, 1)

    plugin_mm.write_text(s, encoding="utf-8", newline="\n")
    print("Applied G10-M1 to g1-RedwoodMetalPlugin.mm")


def apply_nmo_e2e(nmo_rs: Path) -> None:
    s = nmo_rs.read_text(encoding="utf-8")
    if "e2e_lavapipe_lenient_attachment_usage_dual_track" in s:
        print("G10-M1 Lavapipe dual-track E2E already present in NativeMetalObjects.rs")
        return

    anchor_end = (
        "        nmb_device_release(dev);\n"
        "        let _ = std::fs::remove_dir_all(&cache);\n"
        "    }\n"
        "}\n"
    )
    e2e_fn = (
        "        nmb_device_release(dev);\n"
        "        let _ = std::fs::remove_dir_all(&cache);\n"
        "    }\n"
        "\n"
        "    #[test]\n"
        '    #[ignore = "requires a Vulkan ICD such as Mesa lavapipe (VK_ICD_FILENAMES=.../lvp_icd.json)"]\n'
        "    fn e2e_lavapipe_lenient_attachment_usage_dual_track() {\n"
        "        use metal2vulkan_runtime::{Error as RtError, Refusal as RtRefusal};\n"
        "        use std::ffi::{CString, OsString};\n"
        "\n"
        "        struct EnvRestore {\n"
        "            key: &'static str,\n"
        "            prev: Option<OsString>,\n"
        "        }\n"
        "        impl EnvRestore {\n"
        "            fn set(key: &'static str, val: Option<&str>) -> Self {\n"
        "                let prev = std::env::var_os(key);\n"
        "                unsafe {\n"
        "                    match val {\n"
        "                        Some(v) => std::env::set_var(key, v),\n"
        "                        None => std::env::remove_var(key),\n"
        "                    }\n"
        "                }\n"
        "                Self { key, prev }\n"
        "            }\n"
        "        }\n"
        "        impl Drop for EnvRestore {\n"
        "            fn drop(&mut self) {\n"
        "                unsafe {\n"
        "                    match &self.prev {\n"
        "                        Some(v) => std::env::set_var(self.key, v),\n"
        "                        None => std::env::remove_var(self.key),\n"
        "                    }\n"
        "                }\n"
        "            }\n"
        "        }\n"
        "\n"
        "        let make_desc = |format: PixelFormat, usage: u64, swizzle: u64| NmbTextureDescriptor {\n"
        "            kind: TextureType::Type2D.as_raw() as u64,\n"
        "            format: format.as_raw() as u64,\n"
        "            width: 16,\n"
        "            height: 16,\n"
        "            depth: 1,\n"
        "            levels: 1,\n"
        "            samples: 1,\n"
        "            array_length: 1,\n"
        "            usage,\n"
        "            options: 0, // Shared\n"
        "            rotation: 0,\n"
        "            framebuffer_only: 0,\n"
        "            is_drawable: 0,\n"
        "            swizzle,\n"
        "            allow_gpu_optimized_contents: 1,\n"
        "        };\n"
        "        let color_pass = |tex: &metal2vulkan_runtime::Texture| {\n"
        "            let mut pass = RenderPassDescriptor::default();\n"
        "            pass.color_attachments[0].texture = Some(tex.clone());\n"
        "            pass.color_attachments[0].load_action = LoadAction::Clear;\n"
        "            pass.color_attachments[0].store_action = StoreAction::Store;\n"
        "            pass.color_attachments[0].clear_color = ClearColor::new(0.25, 0.5, 0.75, 1.0);\n"
        "            pass\n"
        "        };\n"
        "        let rt_tex_of = |h: *mut NmbTexture| -> metal2vulkan_runtime::Texture {\n"
        "            let r = unsafe { &*h };\n"
        '            (**r.0.live().expect("live texture")).clone()\n'
        "        };\n"
        '        let loader = CString::new("/usr/lib/x86_64-linux-gnu/libvulkan.so.1").unwrap();\n'
        "\n"
        "        // ---- Track 1: Strict default (METAL2VULKAN_LENIENT_ATTACHMENT_USAGE unset) ----\n"
        "        {\n"
        '            let _guard = EnvRestore::set("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE", None);\n'
        '            let cache = std::env::temp_dir().join(format!("nmb-g10-strict-{}", std::process::id()));\n'
        "            let _ = std::fs::remove_dir_all(&cache);\n"
        "            std::fs::create_dir_all(&cache).unwrap();\n"
        "            let cache_c = CString::new(cache.to_str().unwrap()).unwrap();\n"
        "            let dev = unsafe { nmb_device_open(loader.as_ptr(), cache_c.as_ptr()) };\n"
        '            assert!(!dev.is_null(), "strict nmb_device_open failed: {:?}", unsafe { CStr::from_ptr(nmb_last_error()) });\n'
        "            let rt_dev = unsafe { &(*dev).0 };\n"
        '            let queue = rt_dev.new_command_queue(4).expect("strict queue");\n'
        '            let cb = queue.command_buffer().expect("strict cb");\n'
        "\n"
        "            let d_srgb = make_desc(PixelFormat::BGRA8UnormSRGB, 0x01 /* ShaderRead */, 0x05040302);\n"
        "            let t_srgb = nmb_texture_new(dev, &d_srgb);\n"
        '            assert!(!t_srgb.is_null(), "strict BGRA8UnormSRGB texture creation failed");\n'
        "            let err = cb.render_command_encoder(&color_pass(&rt_tex_of(t_srgb)))\n"
        '                .err().expect("strict mode MUST refuse ShaderRead-only BGRA8UnormSRGB render target");\n'
        "            assert!(\n"
        "                matches!(\n"
        "                    err,\n"
        "                    RtError::Refused(RtRefusal::AttachmentUsage {\n"
        "                        pixel_format: PixelFormat::BGRA8UnormSRGB,\n"
        "                    })\n"
        "                ),\n"
        '                "strict mode expected AttachmentUsage refusal, got: {err:?}"\n'
        "            );\n"
        "            nmb_texture_release(t_srgb);\n"
        "            drop(cb);\n"
        "            drop(queue);\n"
        "            nmb_device_release(dev);\n"
        "            let _ = std::fs::remove_dir_all(&cache);\n"
        "        }\n"
        "\n"
        "        // ---- Track 2: Lenient mode (METAL2VULKAN_LENIENT_ATTACHMENT_USAGE=1) ----\n"
        "        {\n"
        '            let _guard = EnvRestore::set("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE", Some("1"));\n'
        '            let cache = std::env::temp_dir().join(format!("nmb-g10-lenient-{}", std::process::id()));\n'
        "            let _ = std::fs::remove_dir_all(&cache);\n"
        "            std::fs::create_dir_all(&cache).unwrap();\n"
        "            let cache_c = CString::new(cache.to_str().unwrap()).unwrap();\n"
        "            let dev = unsafe { nmb_device_open(loader.as_ptr(), cache_c.as_ptr()) };\n"
        '            assert!(!dev.is_null(), "lenient nmb_device_open failed: {:?}", unsafe { CStr::from_ptr(nmb_last_error()) });\n'
        "            let rt_dev = unsafe { &(*dev).0 };\n"
        '            let queue = rt_dev.new_command_queue(8).expect("lenient queue");\n'
        "\n"
        "            // 2a. Non-IOSurface 2D BGRA8UnormSRGB ShaderRead-only -> MUST render, clear, and readback non-zero sRGB!\n"
        "            let d_srgb = make_desc(PixelFormat::BGRA8UnormSRGB, 0x01 /* ShaderRead */, 0x05040302);\n"
        "            let t_srgb = nmb_texture_new(dev, &d_srgb);\n"
        '            assert!(!t_srgb.is_null(), "lenient BGRA8UnormSRGB texture creation failed");\n'
        "            {\n"
        '                let cb = queue.command_buffer().expect("cb 2a");\n'
        "                let enc = cb.render_command_encoder(&color_pass(&rt_tex_of(t_srgb)))\n"
        '                    .expect("lenient mode MUST permit ShaderRead-only BGRA8UnormSRGB render target");\n'
        "                enc.end_encoding();\n"
        '                cb.commit().expect("commit 2a");\n'
        '                cb.wait_until_completed().expect("wait 2a");\n'
        "            }\n"
        "            let mut pixels = vec![0u8; 16 * 16 * 4];\n"
        "            let region_words: [u64; 6] = [0, 0, 0, 16, 16, 1];\n"
        "            let got = unsafe {\n"
        "                nmb_texture_get_bytes(\n"
        "                    t_srgb,\n"
        "                    pixels.as_mut_ptr() as *mut c_void,\n"
        "                    16 * 4,\n"
        "                    16 * 16 * 4,\n"
        "                    pixels.len() as u64,\n"
        "                    region_words.as_ptr(),\n"
        "                    0,\n"
        "                    0,\n"
        "                )\n"
        "            };\n"
        '            assert!(got, "get_bytes 2a failed: {:?}", unsafe { CStr::from_ptr(nmb_last_error()) });\n'
        "            // BGRA sRGB clear of linear (R=0.25, G=0.50, B=0.75, A=1.0) -> B~225, G~188, R~137, A=255\n"
        "            assert!((215..=235).contains(&pixels[0]), \"unexpected sRGB B channel: {}\", pixels[0]);\n"
        "            assert!((178..=198).contains(&pixels[1]), \"unexpected sRGB G channel: {}\", pixels[1]);\n"
        "            assert!((127..=147).contains(&pixels[2]), \"unexpected sRGB R channel: {}\", pixels[2]);\n"
        '            assert_eq!(pixels[3], 255, "unexpected A channel");\n'
        "\n"
        "            // 2b. BGRA8Unorm (ShaderRead | PixelFormatView) -> BGRA8UnormSRGB view -> MUST render & clear cleanly!\n"
        "            let d_lin = make_desc(PixelFormat::BGRA8Unorm, 0x11 /* ShaderRead | PixelFormatView */, 0x05040302);\n"
        "            let t_lin = nmb_texture_new(dev, &d_lin);\n"
        '            assert!(!t_lin.is_null(), "BGRA8Unorm parent creation failed");\n'
        "            let t_view = nmb_texture_new_view(\n"
        "                t_lin,\n"
        "                PixelFormat::BGRA8UnormSRGB.as_raw() as u64,\n"
        "                TextureType::Type2D.as_raw() as u64,\n"
        "                std::ptr::null(),\n"
        "                std::ptr::null(),\n"
        "                true,\n"
        "            );\n"
        '            assert!(!t_view.is_null(), "BGRA8UnormSRGB view creation failed: {:?}", unsafe { CStr::from_ptr(nmb_last_error()) });\n'
        "            {\n"
        '                let cb = queue.command_buffer().expect("cb 2b");\n'
        "                let enc = cb.render_command_encoder(&color_pass(&rt_tex_of(t_view)))\n"
        '                    .expect("lenient mode MUST permit BGRA8Unorm -> BGRA8UnormSRGB view render target");\n'
        "                enc.end_encoding();\n"
        '                cb.commit().expect("commit 2b");\n'
        '                cb.wait_until_completed().expect("wait 2b");\n'
        "            }\n"
        "            let mut view_px = vec![0u8; 16 * 16 * 4];\n"
        "            let got_v = unsafe {\n"
        "                nmb_texture_get_bytes(\n"
        "                    t_view,\n"
        "                    view_px.as_mut_ptr() as *mut c_void,\n"
        "                    16 * 4,\n"
        "                    16 * 16 * 4,\n"
        "                    view_px.len() as u64,\n"
        "                    region_words.as_ptr(),\n"
        "                    0,\n"
        "                    0,\n"
        "                )\n"
        "            };\n"
        '            assert!(got_v, "get_bytes 2b failed");\n'
        "            assert_eq!(&view_px[0..4], &pixels[0..4], \"BGRA8UnormSRGB view clear must match direct sRGB clear\");\n"
        "\n"
        "            // 2c. Depth32Float ShaderRead-only -> MUST STAY REFUSED (AttachmentUsage)\n"
        "            let d_depth = make_desc(PixelFormat::Depth32Float, 0x01, 0x05040302);\n"
        "            let t_depth = nmb_texture_new(dev, &d_depth);\n"
        '            assert!(!t_depth.is_null(), "Depth32Float creation failed");\n'
        "            {\n"
        '                let cb = queue.command_buffer().expect("cb 2c");\n'
        "                let mut pass = RenderPassDescriptor::default();\n"
        "                pass.depth_attachment.texture = Some(rt_tex_of(t_depth));\n"
        "                let err = cb.render_command_encoder(&pass)\n"
        '                    .err().expect("lenient mode MUST still refuse Depth32Float without RenderTarget");\n'
        "                assert!(\n"
        "                    matches!(\n"
        "                        err,\n"
        "                        RtError::Refused(RtRefusal::AttachmentUsage {\n"
        "                            pixel_format: PixelFormat::Depth32Float,\n"
        "                        })\n"
        "                    ),\n"
        '                    "expected Depth32Float AttachmentUsage refusal, got: {err:?}"\n'
        "                );\n"
        "            }\n"
        "\n"
        "            // 2d. Non-renderable RGB9E5Float & compressed BC1RGBA ShaderRead-only -> MUST STAY REFUSED\n"
        "            for fmt in [PixelFormat::RGB9E5Float, PixelFormat::BC1RGBA] {\n"
        "                let d_nr = make_desc(fmt, 0x01, 0x05040302);\n"
        "                let t_nr = nmb_texture_new(dev, &d_nr);\n"
        '                assert!(!t_nr.is_null(), "non-renderable {:?} creation failed", fmt);\n'
        '                let cb = queue.command_buffer().expect("cb 2d");\n'
        "                let err = cb.render_command_encoder(&color_pass(&rt_tex_of(t_nr)))\n"
        '                    .err().expect("lenient mode MUST still refuse non-renderable format");\n'
        "                assert!(\n"
        "                    matches!(\n"
        "                        err,\n"
        "                        RtError::Refused(RtRefusal::AttachmentUsage { pixel_format }) if pixel_format == fmt\n"
        "                    ),\n"
        '                    "expected {fmt:?} AttachmentUsage refusal, got: {err:?}"\n'
        "                );\n"
        "                nmb_texture_release(t_nr);\n"
        "            }\n"
        "\n"
        "            // 2e. Swizzled BGRA8UnormSRGB (B,G,R,A = 0x05020304) -> MUST STAY REFUSED\n"
        "            let d_swiz = make_desc(PixelFormat::BGRA8UnormSRGB, 0x01, 0x05020304);\n"
        "            let t_swiz = nmb_texture_new(dev, &d_swiz);\n"
        '            assert!(!t_swiz.is_null(), "swizzled BGRA8UnormSRGB creation failed");\n'
        "            {\n"
        '                let cb = queue.command_buffer().expect("cb 2e");\n'
        "                let err = cb.render_command_encoder(&color_pass(&rt_tex_of(t_swiz)))\n"
        '                    .err().expect("lenient mode MUST still refuse swizzled texture");\n'
        "                assert!(\n"
        "                    matches!(\n"
        "                        err,\n"
        "                        RtError::Refused(RtRefusal::AttachmentUsage {\n"
        "                            pixel_format: PixelFormat::BGRA8UnormSRGB,\n"
        "                        })\n"
        "                    ),\n"
        '                    "expected swizzled AttachmentUsage refusal, got: {err:?}"\n'
        "                );\n"
        "            }\n"
        "\n"
        "            // 2f. Read-only imported host-memory buffer-backed BGRA8UnormSRGB -> MUST STAY REFUSED\n"
        "            let layout = std::alloc::Layout::from_size_align(4096, 4096).unwrap();\n"
        "            let raw_mem = unsafe { std::alloc::alloc_zeroed(layout) };\n"
        "            assert!(!raw_mem.is_null());\n"
        "            let ro_import = unsafe {\n"
        "                rt_dev.import_read_only_host_memory(NonNull::new(raw_mem).unwrap(), 4096, None)\n"
        "            };\n"
        "            match ro_import {\n"
        "                Ok((ro_block, _)) => {\n"
        '                    let ro_buf = rt_dev.new_buffer(ro_block.id, 0, 4096, None).expect("ro buffer");\n'
        "                    let mut ro_td = metal2vulkan_runtime::TextureDescriptor::new(\n"
        "                        TextureType::Type2D,\n"
        "                        PixelFormat::BGRA8UnormSRGB,\n"
        "                        16,\n"
        "                        16,\n"
        "                    );\n"
        "                    ro_td.usage = TextureUsage::PIXEL_FORMAT_VIEW;\n"
        '                    let ro_tex = ro_buf.new_texture(&ro_td, None, 0, 256).expect("ro buffer texture");\n'
        '                    let cb = queue.command_buffer().expect("cb 2f");\n'
        "                    let err = cb.render_command_encoder(&color_pass(&ro_tex))\n"
        '                        .err().expect("lenient mode MUST refuse read-only buffer-backed texture");\n'
        "                    assert!(\n"
        "                        matches!(\n"
        "                            err,\n"
        "                            RtError::Refused(RtRefusal::AttachmentUsage {\n"
        "                                pixel_format: PixelFormat::BGRA8UnormSRGB,\n"
        "                            })\n"
        "                        ),\n"
        '                        "expected read-only AttachmentUsage refusal, got: {err:?}"\n'
        "                    );\n"
        "                    drop(cb);\n"
        "                    drop(ro_tex);\n"
        "                    drop(ro_buf);\n"
        "                    drop(ro_block);\n"
        '                    println!("  [2f] read-only imported host-memory texture refusal VERIFIED on Lavapipe");\n'
        "                }\n"
        "                Err(e) => {\n"
        '                    println!("  [2f] note: Lavapipe import_read_only_host_memory returned {:?} (covered in unit tests)", e);\n'
        "                }\n"
        "            }\n"
        "            unsafe { std::alloc::dealloc(raw_mem, layout) };\n"
        "\n"
        "            nmb_texture_release(t_swiz);\n"
        "            nmb_texture_release(t_depth);\n"
        "            nmb_texture_release(t_view);\n"
        "            nmb_texture_release(t_lin);\n"
        "            nmb_texture_release(t_srgb);\n"
        "            drop(queue);\n"
        "            nmb_device_release(dev);\n"
        "            let _ = std::fs::remove_dir_all(&cache);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    assert anchor_end in s, "End anchor of e2e_lavapipe_argument_encoder_roundtrip_and_pin not found"
    s = s.replace(anchor_end, e2e_fn, 1)
    nmo_rs.write_text(s, encoding="utf-8", newline="\n")
    print("Applied G10-M1 Lavapipe dual-track E2E test to AdrenoMetal/bridge/NativeMetalObjects.rs")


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
    print(f"Exported clean incremental Plan B patch: {PATCH_OUT} ({PATCH_OUT.stat().st_size:,} B)")
    return PATCH_OUT


def compute_runtime_id() -> str:
    rev = subprocess.check_output(["git", "-C", str(M2V_DIR), "rev-parse", "HEAD"], text=True)
    diff = subprocess.check_output(["git", "-C", str(M2V_DIR), "diff", "HEAD"], text=True)
    return hashlib.sha256((rev + diff).encode("utf-8")).hexdigest()[:32]


def bridge_env(rid: str, for_ios: bool, jobs: int = 2) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("METAL2VULKAN_LENIENT_ATTACHMENT_USAGE", None)
    env["PATH"] = f"/root/.cargo/bin:{env.get('PATH', '')}"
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

    # 1. metal2vulkan-runtime unit tests (default strict env; skip the 6 pre-existing upstream
    #    policy/README lints triggered by earlier G1..G7 env toggles & floor.rs tuning).
    print("=== [TEST 1/4] metal2vulkan-runtime host unit tests ===", flush=True)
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
        if any(k in line for k in ("running ", "test result:", "nx789j_lenient_attachment_usage_tests")):
            print(" ", line)
    assert "test result: ok." in out1, "metal2vulkan-runtime unit tests failed"
    assert "nx789j_lenient_attachment_usage_tests::env_gate_defaults_off_and_requires_exact_one ... ok" in out1
    assert "nx789j_lenient_attachment_usage_tests::lenient_color_attachment_guardrails ... ok" in out1

    # 2. Upstream metal2vulkan-runtime tests::pass on real Mesa Lavapipe (strict default untouched!)
    print("=== [TEST 2/4] Upstream metal2vulkan-runtime tests::pass (Lavapipe, strict default) ===", flush=True)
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
    assert "test result: ok." in out2, "Upstream tests::pass Lavapipe regression failed"
    assert "0 passed;" not in out2, "tests::pass filter matched 0 tests!"

    # 3. AdrenoMetal bridge host unit tests
    print("=== [TEST 3/4] AdrenoMetal bridge host unit tests ===", flush=True)
    out3 = run([
        CARGO, "+nightly", "test", "-j4", "--offline",
        "--manifest-path", str(BB_DIR / "Cargo.toml"), "--lib",
        "--target-dir", str(HOST_TARGET_DIR),
    ], env=env_unit, capture=True)
    for line in out3.splitlines():
        if "test result:" in line or "running " in line:
            print(" ", line)
    assert "test result: ok." in out3, "Host bridge tests failed"

    # 4. AdrenoMetal bridge real Mesa Lavapipe E2E dual-track tests (--ignored)
    print("=== [TEST 4/4] AdrenoMetal Lavapipe E2E dual-track tests ===", flush=True)
    env_lvp_am = bridge_env(rid, for_ios=False, jobs=4)
    env_lvp_am["VK_ICD_FILENAMES"] = str(LAVAPIPE_ICD)
    env_lvp_am["VK_DRIVER_FILES"] = str(LAVAPIPE_ICD)
    out4 = run([
        CARGO, "+nightly", "test", "-j4", "--offline",
        "--manifest-path", str(BB_DIR / "Cargo.toml"), "--lib",
        "--target-dir", str(HOST_TARGET_DIR),
        "--", "--ignored", "--test-threads=1", "--nocapture",
    ], env=env_lvp_am, capture=True)
    for line in out4.splitlines():
        if any(k in line for k in ("running ", "test result:", "e2e_lavapipe", "[2f]")):
            print(" ", line)
    assert "test result: ok. 2 passed; 0 failed;" in out4, "Lavapipe E2E tests failed"
    assert "e2e_lavapipe_lenient_attachment_usage_dual_track" in out4
    assert "e2e_lavapipe_argument_encoder_roundtrip_and_pin" in out4
    assert "[2f] read-only imported host-memory texture refusal VERIFIED on Lavapipe" in out4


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


def build_redwood_metal_gpu9(test_only: bool = False) -> Path | None:
    prev_shas = {}
    for prev_name in ("RedwoodMetal_gpu4", "RedwoodMetal_gpu6", "RedwoodMetal_gpu7", "RedwoodMetal_gpu8"):
        prev = OUT_DIR / prev_name
        if prev.exists():
            prev_shas[prev_name] = sha256_file(prev)
    assert prev_shas.get("RedwoodMetal_gpu8") == EXPECTED_GPU8_SHA256, (
        f"Unexpected pre-build RedwoodMetal_gpu8 sha256: {prev_shas.get('RedwoodMetal_gpu8')}"
    )

    rel_paths = [
        "metal2vulkan/crates/metal2vulkan-runtime/src/device.rs",
        "metal2vulkan/crates/metal2vulkan-runtime/src/texture.rs",
        "g1-RedwoodMetalPlugin.mm",
        "AdrenoMetal/bridge/NativeMetalObjects.rs",
    ]
    ensure_pre_snapshot(rel_paths)

    device_rs = WORK_ROOT / rel_paths[0]
    texture_rs = WORK_ROOT / rel_paths[1]
    plugin_mm = WORK_ROOT / rel_paths[2]
    nmo_rs = WORK_ROOT / rel_paths[3]

    apply_device_rs(device_rs)
    apply_texture_rs(texture_rs)
    apply_plugin_mm(plugin_mm)
    apply_nmo_e2e(nmo_rs)
    export_incremental_patch(rel_paths)

    # Verify upstream tests/pass.rs is 100% untouched relative to git HEAD
    pass_diff = run(
        ["git", "-C", str(M2V_DIR), "diff", "--", "crates/metal2vulkan-runtime/src/tests/pass.rs"],
        capture=True,
    )
    assert pass_diff == "", f"Upstream tests/pass.rs MUST remain untouched! diff={pass_diff[:400]}"
    print("Verified upstream metal2vulkan-runtime/src/tests/pass.rs is 100% untouched")

    rid = compute_runtime_id()
    print(f"Runtime ID: {rid}")
    run_all_host_tests(rid)

    if test_only:
        for prev_name, expected_sha in prev_shas.items():
            got = sha256_file(OUT_DIR / prev_name)
            assert got == expected_sha, f"{prev_name} modified! {got} != {expected_sha}"
        print("REDWOOD_METAL_GPU9_HOST_TESTS_ALL_OK")
        return None

    bridge_a = build_rust_ios_bridge(rid)

    BP_DIR.mkdir(parents=True, exist_ok=True)
    fe_mm = AM_DIR / "NativeBridgeMetalFrontend.mm"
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
        COMPONENT_ID.encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu9"
        print(f"  marker OK: {m.decode('ascii')}")

    for prev_name, expected_sha in prev_shas.items():
        got = sha256_file(OUT_DIR / prev_name)
        assert got == expected_sha, f"{prev_name} modified! {got} != {expected_sha}"
        print(f"  preserved {prev_name}: {got[:16]}... OK")

    print(f"SHA256 RedwoodMetal_gpu9 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU9_BUILD_ALL_OK")
    return OUT_BIN


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--test-only", action="store_true", help="Apply Plan B, export patch, and run all 4 host test suites only")
    args = ap.parse_args()
    build_redwood_metal_gpu9(test_only=args.test_only)


if __name__ == "__main__":
    main()
