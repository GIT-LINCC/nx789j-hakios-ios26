#!/usr/bin/env python3
"""Snapshot-backed incremental builder for Turnip G27/v63 (libvulkan_freedreno_gpu27.dylib).

Builds cleanly on top of Turnip G26/v59 (mesa-gpu) with five verified upstream A830 fixes & wins:
  1. tu_descriptor_set.h (r32j): A8XX_TEX_MEMOBJ_6_TEX_LINE_OFFSET is in bits -> pass tex_line_offset * 8.
  2. tu_shader.cc + tu_clear_blit.cc (r35b / upstream Mesa): zero disabled SP_*_BASE on A8XX + r3d_common
     explicitly clears TESS_CTRL/TESS_EVAL/GEOMETRY stages so 3D blits never fetch stale bases.
  3. tu_cmd_buffer.cc + tu_knl_darwin.cc (darwin-gen8-submit-barriers): ARM64e `dsb sy` at EndCommandBuffer
     and before NativeAdrenoMethodSubmit on A8XX so write-combined CS stores complete before GPU fetch.
  4. tu_image.cc (r28): enable A830 UBWC 5.0 compression on standalone >=16bpp single-plane uncompressed
     mutable color targets (Metal MTLTextureUsagePixelFormatView) without format_list (TU_MUTABLE_UBWC=0 opt-out).
  5. tu_cmd_buffer.cc + tu_cmd_buffer.h + tu_clear_blit.cc + tu_query_pool.cc (r41-p4 cleaned):
     A830 non-FDM disjoint tile culling (`tile->visible_views == 0`) + conditional color0 GMEM load/final-store
     predication (`TU_PREDICATE_LOAD_STORE`), with TU_A830_P3_T1/T2/LOAD=0 runtime kill-switches.
     (No debug disassembler/backboardd probe bloat; r32k FP16 denorm downgrade explicitly omitted because
     our metal2vulkan `half_controls()` requires shaderDenormPreserveFloat16=true for native 16-bit math.)
"""
from __future__ import annotations

import difflib
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path("/root/hakios-nx789j-gpu")
MESA = ROOT / "mesa-gpu"
BUILD = ROOT / "build-turnip-gpu1"
OUT = ROOT / "out"
PRE = ROOT / ".g27_turnip_pre"

OUT_NAME = "libvulkan_freedreno_gpu27.dylib"
PATCH_NAME = "g27-v63-turnip-a830-errata-ubwc-tilecull.patch"

MESON = "/root/hakios-nx789j/mesa-venv/bin/meson"
CLT_BIN = "/opt/unixnu-linux/CommandLineTools/usr/bin"
INT = f"{CLT_BIN}/install_name_tool"
STRIP = f"{CLT_BIN}/strip"
NM = f"{CLT_BIN}/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

FILES = (
    "src/freedreno/vulkan/tu_descriptor_set.h",
    "src/freedreno/vulkan/tu_shader.cc",
    "src/freedreno/vulkan/tu_clear_blit.cc",
    "src/freedreno/vulkan/tu_image.cc",
    "src/freedreno/vulkan/tu_cmd_buffer.h",
    "src/freedreno/vulkan/tu_cmd_buffer.cc",
    "src/freedreno/vulkan/tu_query_pool.cc",
    "src/freedreno/vulkan/tu_knl_darwin.cc",
)


def run(cmd: list[str], cwd: Path | None = None, capture: bool = False, use_clt: bool = False, timeout: int = 300) -> str:
    env = os.environ.copy()
    if use_clt:
        env["PATH"] = f"{CLT_BIN}:/opt/unixnu-linux/llvm/bin:{env.get('PATH', '')}"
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


def patch_tu_descriptor_set_h(src: str) -> str:
    return replace_once(
        src,
        "   if (CHIP >= A8XX) {\n"
        "      desc[6] = pkt_field_set(A8XX_TEX_MEMOBJ_6_TEX_LINE_OFFSET, desc[6], tex_line_offset);\n"
        "   } else {",
        "   if (CHIP >= A8XX) {\n"
        "      /* G27 (r32j): A8XX_TEX_MEMOBJ_6_TEX_LINE_OFFSET is in bits (matches fd6_view.cc & fd6_gmem.cc),\n"
        "       * whereas all tu_desc_set_tex_line_offset callers pass byte pitch. */\n"
        "      desc[6] = pkt_field_set(A8XX_TEX_MEMOBJ_6_TEX_LINE_OFFSET, desc[6], tex_line_offset * 8);\n"
        "   } else {",
        "tu_descriptor_set.h: A8XX tex_line_offset * 8",
    )


def patch_tu_shader_cc(src: str) -> str:
    return replace_once(
        src,
        "   if (!xs) {\n"
        "      /* shader stage disabled */\n"
        "      return;\n"
        "   }\n",
        "   if (!xs) {\n"
        "      /* shader stage disabled; G27 (r35b): zero SP_*_BASE on A8XX so HW never fetches stale bases */\n"
        "      if (CHIP >= A8XX) {\n"
        "         switch (stage) {\n"
        "         case MESA_SHADER_VERTEX:\n"
        "            crb.add(A6XX_SP_VS_BASE());\n"
        "            break;\n"
        "         case MESA_SHADER_TESS_CTRL:\n"
        "            crb.add(A6XX_SP_HS_BASE());\n"
        "            break;\n"
        "         case MESA_SHADER_TESS_EVAL:\n"
        "            crb.add(A6XX_SP_DS_BASE());\n"
        "            break;\n"
        "         case MESA_SHADER_GEOMETRY:\n"
        "            crb.add(A6XX_SP_GS_BASE());\n"
        "            break;\n"
        "         case MESA_SHADER_FRAGMENT:\n"
        "            crb.add(A6XX_SP_PS_BASE());\n"
        "            break;\n"
        "         case MESA_SHADER_COMPUTE:\n"
        "            crb.add(A6XX_SP_CS_BASE());\n"
        "            break;\n"
        "         default:\n"
        "            break;\n"
        "         }\n"
        "      }\n"
        "      return;\n"
        "   }\n",
        "tu_shader.cc: A8XX null SP_*_BASE",
    )


def patch_tu_clear_blit_cc(src: str) -> str:
    src = replace_once(
        src,
        "   with_crb (cs, 2 * 5 + 2 * 12) {\n"
        "      tu6_emit_xs_config<CHIP>(crb, { .vs = vs, .fs = fs });\n"
        "      struct tu_pvtmem_config pvtmem = {};\n"
        "      tu6_emit_xs<CHIP>(crb, cs->device, MESA_SHADER_VERTEX, vs, &pvtmem, vs_iova);\n"
        "      tu6_emit_xs<CHIP>(crb, cs->device, MESA_SHADER_FRAGMENT, fs, &pvtmem, fs_iova);\n"
        "   }\n",
        "   with_crb (cs, 2 * 5 + 2 * 12 + 2 * 3) {\n"
        "      tu6_emit_xs_config<CHIP>(crb, { .vs = vs, .fs = fs });\n"
        "      struct tu_pvtmem_config pvtmem = {};\n"
        "      tu6_emit_xs<CHIP>(crb, cs->device, MESA_SHADER_VERTEX, vs, &pvtmem, vs_iova);\n"
        "      tu6_emit_xs<CHIP>(crb, cs->device, MESA_SHADER_TESS_CTRL, NULL, &pvtmem, 0);\n"
        "      tu6_emit_xs<CHIP>(crb, cs->device, MESA_SHADER_TESS_EVAL, NULL, &pvtmem, 0);\n"
        "      tu6_emit_xs<CHIP>(crb, cs->device, MESA_SHADER_GEOMETRY, NULL, &pvtmem, 0);\n"
        "      tu6_emit_xs<CHIP>(crb, cs->device, MESA_SHADER_FRAGMENT, fs, &pvtmem, fs_iova);\n"
        "   }\n",
        "tu_clear_blit.cc: r3d_common clear disabled stages",
    )
    src = replace_once(
        src,
        "tu_CmdClearAttachments(VkCommandBuffer commandBuffer,\n"
        "                       uint32_t attachmentCount,\n"
        "                       const VkClearAttachment *pAttachments,\n"
        "                       uint32_t rectCount,\n"
        "                       const VkClearRect *pRects)\n"
        "{\n"
        "   VK_FROM_HANDLE(tu_cmd_buffer, cmd, commandBuffer);\n",
        "tu_CmdClearAttachments(VkCommandBuffer commandBuffer,\n"
        "                       uint32_t attachmentCount,\n"
        "                       const VkClearAttachment *pAttachments,\n"
        "                       uint32_t rectCount,\n"
        "                       const VkClearRect *pRects)\n"
        "{\n"
        "   VK_FROM_HANDLE(tu_cmd_buffer, cmd, commandBuffer);\n"
        "   cmd->state.rp.clear_attachment_called = true;\n",
        "tu_clear_blit.cc: mark clear_attachment_called",
    )
    return src


def patch_tu_image_cc(src: str) -> str:
    return replace_once(
        src,
        "   /* If there is no format list, we may have to assume that a\n"
        "    * UBWC-incompatible format may be used.\n"
        "    * TODO: limit based on compatiblity class\n"
        "    */\n"
        "   if (!fmt_list || !fmt_list->viewFormatCount)\n"
        "      return false;\n",
        "   /* If there is no format list, we may have to assume that a\n"
        "    * UBWC-incompatible format may be used.\n"
        "    * G27 (r28): On A830+ (ubwc_all_formats_compatible), standalone (non-aliased,\n"
        "    * single-plane, >=16 bpp uncompressed) mutable color images such as Metal\n"
        "    * PixelFormatView render targets remain UBWC-compatible across standard view\n"
        "    * formats (opt-out via TU_MUTABLE_UBWC=0).\n"
        "    */\n"
        "   if (!fmt_list || !fmt_list->viewFormatCount) {\n"
        "      static const bool mutable_ubwc = []() {\n"
        "         const char *v = getenv(\"TU_MUTABLE_UBWC\");\n"
        "         return !v || strcmp(v, \"0\") != 0;\n"
        "      }();\n"
        "      if (mutable_ubwc &&\n"
        "          dev->physical_device->info->props.ubwc_all_formats_compatible &&\n"
        "          !(create_info->flags & (VK_IMAGE_CREATE_ALIAS_BIT |\n"
        "                                  VK_IMAGE_CREATE_BLOCK_TEXEL_VIEW_COMPATIBLE_BIT)) &&\n"
        "          !vk_format_is_compressed(create_info->format) &&\n"
        "          vk_format_get_plane_count(create_info->format) == 1 &&\n"
        "          vk_format_get_blocksizebits(create_info->format) >= 16 &&\n"
        "          create_info->format != VK_FORMAT_E5B9G9R9_UFLOAT_PACK32 &&\n"
        "          create_info->format != VK_FORMAT_R64_UINT &&\n"
        "          create_info->format != VK_FORMAT_R64_SINT &&\n"
        "          ubwc_possible(dev, create_info->format, create_info->imageType,\n"
        "                        create_info->flags, create_info->usage,\n"
        "                        create_info->usage, dev->physical_device->info,\n"
        "                        create_info->samples, create_info->mipLevels,\n"
        "                        dev->use_z24uint_s8uint))\n"
        "         return true;\n"
        "      return false;\n"
        "   }\n",
        "tu_image.cc: A830 TU_MUTABLE_UBWC",
    )


def patch_tu_cmd_buffer_h(src: str) -> str:
    return replace_once(
        src,
        "   /* Track whether conditional predicate for COND_REG_EXEC is changed in draw_cs */\n"
        "   bool draw_cs_writes_to_cond_pred;\n",
        "   /* Track whether conditional predicate for COND_REG_EXEC is changed in draw_cs */\n"
        "   bool draw_cs_writes_to_cond_pred;\n"
        "   /* G27 (r41-p4): sticky flags for A830 non-FDM tile culling and load/store predication. */\n"
        "   bool replay_sensitive;\n"
        "   bool clear_attachment_called;\n"
        "   bool a830_cond_load_emitted;\n",
        "tu_cmd_buffer.h: r41-p4 rp flags",
    )


def patch_tu_cmd_buffer_cc(src: str) -> str:
    src = replace_once(
        src,
        "template <chip CHIP>\n"
        "static void\n"
        "tu6_emit_bin_size_gmem(struct tu_cmd_buffer *cmd,\n",
        "static inline void\n"
        "tu7_test_tile_visibility(struct tu_cs *cs, uint32_t pipe, uint32_t slot)\n"
        "{\n"
        "   tu_cs_emit_pkt7(cs, CP_REG_TEST, 1);\n"
        "   tu_cs_emit(cs, A6XX_CP_REG_TEST_0_SCRATCH_MEM_OFFSET(pipe) |\n"
        "                  A6XX_CP_REG_TEST_0_SOURCE(SOURCE_SCRATCH_MEM) |\n"
        "                  A6XX_CP_REG_TEST_0_BIT(slot) |\n"
        "                  A6XX_CP_REG_TEST_0_PRED_BIT(TU_PREDICATE_LOAD_STORE) |\n"
        "                  A6XX_CP_REG_TEST_0_SKIP_WAIT_FOR_ME);\n"
        "}\n\n"
        "template <chip CHIP>\n"
        "static void\n"
        "tu6_emit_bin_size_gmem(struct tu_cmd_buffer *cmd,\n",
        "tu_cmd_buffer.cc: tu7_test_tile_visibility",
    )

    src = replace_once(
        src,
        "template <chip CHIP>\n"
        "static void\n"
        "tu6_emit_tile_store_cs(struct tu_cmd_buffer *cmd, struct tu_cs *cs)\n"
        "{\n"
        "   const struct tu_render_pass *pass = cmd->state.pass;\n"
        "   uint32_t subpass_idx = pass->subpass_count - 1;\n"
        "   const struct tu_subpass *subpass = &pass->subpasses[subpass_idx];\n"
        "\n"
        "   if (pass->has_fdm)\n"
        "      tu_cs_set_writeable(cs, true);\n"
        "\n"
        "   /* We believe setting the marker affects what state HW blocks save/restore\n"
        "    * during preemption.  So we only emit it before the stores at the end of the\n"
        "    * last subpass, not other resolves.\n"
        "    */\n"
        "   tu_set_render_mode<CHIP>(cs, { .mode = RM6_BIN_RESOLVE, .uses_gmem = true });\n"
        "\n"
        "   struct tu_resolve_group resolve_group = {};\n"
        "\n"
        "   tu6_emit_gmem_stores<CHIP>(cmd, cs, &resolve_group, subpass);\n"
        "\n"
        "   tu_emit_resolve_group<CHIP>(cmd, cs, &resolve_group);\n"
        "\n"
        "   if (pass->has_fdm)\n"
        "      tu_cs_set_writeable(cs, false);\n"
        "\n"
        "}\n",
        "template <chip CHIP>\n"
        "static void\n"
        "tu6_emit_tile_store_cs(struct tu_cmd_buffer *cmd, struct tu_cs *cs,\n"
        "                       bool predicate_final_store = false)\n"
        "{\n"
        "   const struct tu_render_pass *pass = cmd->state.pass;\n"
        "   uint32_t subpass_idx = pass->subpass_count - 1;\n"
        "   const struct tu_subpass *subpass = &pass->subpasses[subpass_idx];\n"
        "\n"
        "   if (pass->has_fdm)\n"
        "      tu_cs_set_writeable(cs, true);\n"
        "\n"
        "   /* We believe setting the marker affects what state HW blocks save/restore\n"
        "    * during preemption.  So we only emit it before the stores at the end of the\n"
        "    * last subpass, not other resolves.\n"
        "    */\n"
        "   tu_set_render_mode<CHIP>(cs, { .mode = RM6_BIN_RESOLVE, .uses_gmem = true });\n"
        "\n"
        "   struct tu_resolve_group resolve_group = {};\n"
        "   if (predicate_final_store) {\n"
        "      tu_cond_exec_start(cs, CP_COND_REG_EXEC_0_MODE(PRED_TEST) |\n"
        "                             CP_COND_REG_EXEC_0_PRED_BIT(TU_PREDICATE_LOAD_STORE));\n"
        "   }\n"
        "\n"
        "   tu6_emit_gmem_stores<CHIP>(cmd, cs, &resolve_group, subpass);\n"
        "\n"
        "   tu_emit_resolve_group<CHIP>(cmd, cs, &resolve_group);\n"
        "\n"
        "   if (predicate_final_store)\n"
        "      tu_cond_exec_end(cs);\n"
        "\n"
        "   if (pass->has_fdm)\n"
        "      tu_cs_set_writeable(cs, false);\n"
        "\n"
        "}\n",
        "tu_cmd_buffer.cc: tu6_emit_tile_store_cs predication",
    )

    src = replace_once(
        src,
        "   cmd->state.fdm_enabled = cmd->state.pass->has_fdm;\n\n"
        "   cmd->state.fdm_subsampled = false;\n",
        "   cmd->state.fdm_enabled = cmd->state.pass->has_fdm;\n"
        "   if (cmd->state.predication_active ||\n"
        "       cmd->state.occlusion_query_may_be_running ||\n"
        "       cmd->state.prim_counters_running != 0 ||\n"
        "       cmd->state.prim_generated_query_running_before_rp ||\n"
        "       cmd->state.vtx_stats_query_running_before_rp ||\n"
        "       cmd->state.xfb_query_running_before_rp) {\n"
        "      cmd->state.rp.replay_sensitive = true;\n"
        "   }\n\n"
        "   cmd->state.fdm_subsampled = false;\n",
        "tu_cmd_buffer.cc: begin_rp replay_sensitive",
    )

    src = replace_once(
        src,
        "template <chip CHIP>\n"
        "static void\n"
        "tu6_render_tile(struct tu_cmd_buffer *cmd, struct tu_cs *cs,\n"
        "                const struct tu_tile_config *tile,\n"
        "                const VkOffset2D *fdm_offsets,\n"
        "                tu_autotune::rp_ctx_t rp_ctx,\n"
        "                const struct tu_vsc_config *vsc)\n",
        "template <chip CHIP>\n"
        "static void\n"
        "tu6_render_tile(struct tu_cmd_buffer *cmd, struct tu_cs *cs,\n"
        "                const struct tu_tile_config *tile,\n"
        "                const VkOffset2D *fdm_offsets,\n"
        "                tu_autotune::rp_ctx_t rp_ctx,\n"
        "                const struct tu_vsc_config *vsc,\n"
        "                bool predicate_final_store = false,\n"
        "                bool predicate_final_load = false)\n",
        "tu_cmd_buffer.cc: tu6_render_tile sig",
    )

    src = replace_once(
        src,
        "   if (cmd->state.prim_generated_query_running_before_rp)\n"
        "      tu_emit_event_write<CHIP>(cmd, cs, FD_STOP_PRIMITIVE_CTRS);\n"
        "\n"
        "   tu_cs_emit_call(cs, &cmd->draw_cs);\n",
        "   if (cmd->state.prim_generated_query_running_before_rp)\n"
        "      tu_emit_event_write<CHIP>(cmd, cs, FD_STOP_PRIMITIVE_CTRS);\n"
        "\n"
        "   if constexpr (CHIP == A8XX) {\n"
        "      if (cmd->state.rp.a830_cond_load_emitted) {\n"
        "         if (predicate_final_load &&\n"
        "             util_is_power_of_two_nonzero(tile->slot_mask)) {\n"
        "            tu7_test_tile_visibility(cs, tile->pipe, ffs(tile->slot_mask) - 1);\n"
        "         } else {\n"
        "            tu7_set_pred_bit(cs, TU_PREDICATE_LOAD_STORE, true);\n"
        "         }\n"
        "      }\n"
        "   }\n"
        "\n"
        "   tu_cs_emit_call(cs, &cmd->draw_cs);\n",
        "tu_cmd_buffer.cc: tu6_render_tile cond load",
    )

    src = replace_once(
        src,
        "   if (cmd->state.pass->allow_ib2_skipping) {\n"
        "      /* Disable CP_INDIRECT_BUFFER/CP_DRAW skipping again at the end of the\n"
        "       * pass -- tile_store_cs is for stores that can't be skipped based on\n"
        "       * visibility.\n"
        "       */\n"
        "      tu_cs_emit_pkt7(cs, CP_SKIP_IB2_ENABLE_GLOBAL, 1);\n"
        "      tu_cs_emit(cs, 0x0);\n"
        "   }\n"
        "\n"
        "   tu_cs_emit_call(cs, &cmd->tile_store_cs);\n",
        "   if (cmd->state.pass->allow_ib2_skipping) {\n"
        "      /* Disable CP_INDIRECT_BUFFER/CP_DRAW skipping again at the end of the\n"
        "       * pass -- tile_store_cs is for stores that can't be skipped based on\n"
        "       * visibility.\n"
        "       */\n"
        "      tu_cs_emit_pkt7(cs, CP_SKIP_IB2_ENABLE_GLOBAL, 1);\n"
        "      tu_cs_emit(cs, 0x0);\n"
        "   }\n"
        "\n"
        "   if (CHIP >= A7XX && predicate_final_store) {\n"
        "      assert(util_is_power_of_two_nonzero(tile->slot_mask));\n"
        "      tu7_test_tile_visibility(cs, tile->pipe, ffs(tile->slot_mask) - 1);\n"
        "   }\n"
        "\n"
        "   tu_cs_emit_call(cs, &cmd->tile_store_cs);\n",
        "tu_cmd_buffer.cc: tu6_render_tile cond store",
    )

    helpers = """static bool
tu_a830_p3_t1_enabled(void)
{
   static int cached = -1;
   if (cached < 0) {
      const char *v = getenv("TU_A830_P3_T1");
      cached = (v && strcmp(v, "0") == 0) ? 0 : 1;
   }
   return cached != 0;
}

static bool
tu_a830_p3_t2_enabled(void)
{
   static int cached = -1;
   if (cached < 0) {
      const char *v = getenv("TU_A830_P3_T2");
      cached = (v && strcmp(v, "0") == 0) ? 0 : 1;
   }
   return cached != 0;
}

static bool
tu_a830_p3_load_enabled(void)
{
   static int cached = -1;
   if (cached < 0) {
      const char *v = getenv("TU_A830_P3_LOAD");
      cached = (v && strcmp(v, "0") == 0) ? 0 : 1;
   }
   return cached != 0;
}

template <chip CHIP>
static bool
tu_a830_ordinary_single_subpass_eligible(struct tu_cmd_buffer *cmd,
                                         bool has_fdm)
{
   if (CHIP != A8XX)
      return false;
   const auto &s = cmd->state;
   const auto &rp = s.rp;
   const auto *pass = s.pass;
   if (!pass || pass->subpass_count != 1)
      return false;
   const auto &sp = pass->subpasses[0];
   const auto &area = s.render_areas[0];
   return !has_fdm && !pass->has_fdm && !s.fdm_subsampled &&
          !s.per_layer_render_area && pass->num_views == 0 &&
          s.framebuffer && s.framebuffer->layers == 1 &&
          sp.samples == VK_SAMPLE_COUNT_1_BIT && !sp.custom_resolve &&
          sp.depth_stencil_attachment.attachment == VK_ATTACHMENT_UNUSED &&
          sp.resolve_count == 0 && sp.unresolve_count == 0 &&
          !s.suspending && !s.resuming && s.suspend_resume == SR_NONE &&
          !rp.xfb_used && !rp.has_tess && !rp.replay_sensitive &&
          !rp.has_prim_generated_query_in_rp && !rp.has_vtx_stats_query_in_rp &&
          !rp.has_zpass_done_sample_count_write_in_rp &&
          !s.prim_generated_query_running_before_rp &&
          !s.vtx_stats_query_running_before_rp &&
          !s.xfb_query_running_before_rp && s.prim_counters_running == 0 &&
          !s.occlusion_query_may_be_running && !s.predication_active &&
          !rp.draw_cs_writes_to_cond_pred &&
          area.extent.width != 0 && area.extent.height != 0 &&
          use_hw_binning(cmd);
}

static uint64_t
tu_a830_single_backed_lazy_aux_reject_mask(const struct tu_cmd_buffer *cmd,
                                           uint32_t *out_color0_att)
{
   const auto &s = cmd->state;
   const auto *pass = s.pass;
   const auto &sp = pass->subpasses[0];
   uint64_t rej = 0;
   if (pass->has_cond_load_store) rej |= 1ull << 1;
   if (s.gmem_layout != TU_GMEM_LAYOUT_FULL) rej |= 1ull << 2;
   if (sp.color_count == 0) rej |= 1ull << 3;
   if (rej)
      return rej;
   const uint32_t a0 = sp.color_attachments[0].attachment;
   if (a0 == VK_ATTACHMENT_UNUSED || a0 >= pass->attachment_count)
      return 1ull << 3;
   const struct tu_render_pass_attachment &att0 = pass->attachments[a0];
   const struct tu_image_view *iv0 = s.attachments ? s.attachments[a0] : NULL;
   if (!iv0 || !iv0->image ||
       (iv0->image->vk.create_flags & VK_IMAGE_CREATE_SPARSE_BINDING_BIT) ||
       !iv0->image->mem || iv0->image->mem->lazy)
      return 1ull << 3;
   if (iv0->image->layout[0].tile_mode == TILE6_LINEAR)
      return 1ull << 5;
   if (!att0.gmem || !att0.load || !att0.store || att0.clear_mask != 0 ||
       att0.load_stencil || att0.store_stencil || att0.will_be_resolved ||
       att0.samples != VK_SAMPLE_COUNT_1_BIT ||
       att0.first_subpass_idx != 0 || att0.last_subpass_idx != 0 ||
       vk_format_is_depth_or_stencil(att0.format))
      return 1ull << 6;
   for (uint32_t a = 0; a < pass->attachment_count; ++a) {
      if (a == a0)
         continue;
      const struct tu_render_pass_attachment &att = pass->attachments[a];
      if (att.store || att.store_stencil || att.will_be_resolved)
         return 1ull << 4;
      if (att.gmem) {
         const struct tu_image_view *iv = s.attachments ? s.attachments[a] : NULL;
         if (!iv || !iv->image ||
             (iv->image->vk.create_flags & VK_IMAGE_CREATE_SPARSE_BINDING_BIT) ||
             !iv->image->mem || !iv->image->mem->lazy ||
             att.load || att.load_stencil ||
             iv->image == iv0->image)
            return 1ull << 4;
      }
   }
   if (out_color0_att)
      *out_color0_att = a0;
   return 0;
}

template <chip CHIP>
static bool
tu_a830_cond_load_begin_eligible(const struct tu_cmd_buffer *cmd,
                                 const struct tu_vsc_config *vsc,
                                 uint32_t *out_color0_att)
{
   if (CHIP != A8XX || !tu_a830_p3_load_enabled() || !tu_a830_p3_t2_enabled())
      return false;
   if (TU_DEBUG(3D_LOAD) || cmd->vk.level != VK_COMMAND_BUFFER_LEVEL_PRIMARY)
      return false;
   if (!vsc || !vsc->binning_possible)
      return false;
   const auto &s = cmd->state;
   const auto *pass = s.pass;
   if (!pass || pass->subpass_count != 1)
      return false;
   const auto &sp = pass->subpasses[0];
   const auto &area = s.render_areas[0];
   if (pass->has_fdm || s.fdm_enabled || s.fdm_subsampled ||
       s.per_layer_render_area || pass->num_views != 0 ||
       !s.framebuffer || s.framebuffer->layers != 1 ||
       sp.samples != VK_SAMPLE_COUNT_1_BIT || sp.custom_resolve ||
       sp.depth_stencil_attachment.attachment != VK_ATTACHMENT_UNUSED ||
       sp.resolve_count != 0 || sp.unresolve_count != 0 ||
       s.suspending || s.resuming || s.suspend_resume != SR_NONE ||
       s.prim_generated_query_running_before_rp ||
       s.vtx_stats_query_running_before_rp ||
       s.xfb_query_running_before_rp || s.prim_counters_running != 0 ||
       s.occlusion_query_may_be_running || s.predication_active ||
       area.extent.width == 0 || area.extent.height == 0)
      return false;
   return tu_a830_single_backed_lazy_aux_reject_mask(cmd, out_color0_att) == 0;
}

template <chip CHIP>
static bool
tu_a830_predicate_final_store_eligible(const struct tu_cmd_buffer *cmd,
                                       bool ordinary_eligible)
{
   if (!ordinary_eligible || !tu_a830_p3_t2_enabled())
      return false;
   uint64_t rej = cmd->state.rp.clear_attachment_called ? (1ull << 0) : 0;
   rej |= tu_a830_single_backed_lazy_aux_reject_mask(cmd, NULL);
   return rej == 0;
}

"""
    src = replace_once(
        src,
        "template <chip CHIP>\n"
        "static void\n"
        "tu_cmd_render_tiles(struct tu_cmd_buffer *cmd,\n",
        helpers +
        "template <chip CHIP>\n"
        "static void\n"
        "tu_cmd_render_tiles(struct tu_cmd_buffer *cmd,\n",
        "tu_cmd_buffer.cc: insert a830 p3 helpers",
    )

    src = replace_once(
        src,
        "   if (has_fdm)\n"
        "      tiles = tu_calc_tile_config(cmd, vsc, fdm, fdm_offsets);\n"
        "\n"
        "   /* Create gmem stores now (at EndRenderPass time)) because they needed to\n"
        "    * know whether to allow their conditional execution, which was tied to a\n"
        "    * state that was known only at the end of the renderpass.  They will be\n"
        "    * called from tu6_render_tile().\n"
        "    */\n"
        "   tu_cs_begin(&cmd->tile_store_cs);\n"
        "   tu6_emit_tile_store_cs<CHIP>(cmd, &cmd->tile_store_cs);\n"
        "   tu_cs_end(&cmd->tile_store_cs);\n",
        "   if (has_fdm)\n"
        "      tiles = tu_calc_tile_config(cmd, vsc, fdm, fdm_offsets);\n"
        "\n"
        "   const bool ordinary_eligible =\n"
        "      tu_a830_ordinary_single_subpass_eligible<CHIP>(cmd, has_fdm);\n"
        "   const bool cull_disjoint_bins = ordinary_eligible && tu_a830_p3_t1_enabled();\n"
        "   const bool predicate_final_store =\n"
        "      tu_a830_predicate_final_store_eligible<CHIP>(cmd, ordinary_eligible);\n"
        "   const bool predicate_final_load =\n"
        "      cmd->state.rp.a830_cond_load_emitted && predicate_final_store;\n"
        "\n"
        "   /* Create gmem stores now (at EndRenderPass time)) because they needed to\n"
        "    * know whether to allow their conditional execution, which was tied to a\n"
        "    * state that was known only at the end of the renderpass.  They will be\n"
        "    * called from tu6_render_tile().\n"
        "    */\n"
        "   tu_cs_begin(&cmd->tile_store_cs);\n"
        "   tu6_emit_tile_store_cs<CHIP>(cmd, &cmd->tile_store_cs, predicate_final_store);\n"
        "   tu_cs_end(&cmd->tile_store_cs);\n",
        "tu_cmd_buffer.cc: tu_cmd_render_tiles flags",
    )

    src = replace_once(
        src,
        "               } else {\n"
        "                  tu_calc_bin_visibility(cmd, tile, fdm_offsets);\n"
        "                  tu_identity_frag_area(cmd, tile);\n"
        "               }\n"
        "\n"
        "               tu6_render_tile<CHIP>(cmd, &cmd->cs, tile, fdm_offsets, rp_ctx, vsc);\n",
        "               } else {\n"
        "                  tu_calc_bin_visibility(cmd, tile, fdm_offsets);\n"
        "                  if (cull_disjoint_bins && tile->visible_views == 0)\n"
        "                     continue;\n"
        "                  tu_identity_frag_area(cmd, tile);\n"
        "               }\n"
        "\n"
        "               tu6_render_tile<CHIP>(cmd, &cmd->cs, tile, fdm_offsets, rp_ctx, vsc,\n"
        "                                     predicate_final_store, predicate_final_load);\n",
        "tu_cmd_buffer.cc: tu_cmd_render_tiles cull & call",
    )

    src = replace_once(
        src,
        "   tu_cs_end(&cmd_buffer->cs);\n"
        "   tu_cs_end(&cmd_buffer->draw_cs);\n"
        "   tu_cs_end(&cmd_buffer->draw_epilogue_cs);\n"
        "\n"
        "   return vk_command_buffer_end(&cmd_buffer->vk);\n",
        "   tu_cs_end(&cmd_buffer->cs);\n"
        "   tu_cs_end(&cmd_buffer->draw_cs);\n"
        "   tu_cs_end(&cmd_buffer->draw_epilogue_cs);\n"
        "\n"
        "#if defined(__APPLE__) && defined(__aarch64__)\n"
        "   /* G27 (darwin-gen8-submit-barriers): finish write-combined CS stores on recording core. */\n"
        "   if (CHIP >= A8XX)\n"
        "      __asm__ volatile(\"dsb sy\" ::: \"memory\");\n"
        "#endif\n"
        "\n"
        "   return vk_command_buffer_end(&cmd_buffer->vk);\n",
        "tu_cmd_buffer.cc: EndCommandBuffer A8XX dsb sy",
    )

    src = replace_once(
        src,
        "   dst->draw_cs_writes_to_cond_pred |= src->draw_cs_writes_to_cond_pred;\n",
        "   dst->draw_cs_writes_to_cond_pred |= src->draw_cs_writes_to_cond_pred;\n"
        "   dst->replay_sensitive |= src->replay_sensitive;\n"
        "   dst->clear_attachment_called |= src->clear_attachment_called;\n"
        "   dst->a830_cond_load_emitted |= src->a830_cond_load_emitted;\n",
        "tu_cmd_buffer.cc: merge_rp sticky flags",
    )

    src = replace_once(
        src,
        "   /* Emit gmem loads that are first used in this subpass. */\n"
        "   bool emitted_scissor = false;\n"
        "   for (uint32_t i = 0; i < cmd->state.pass->attachment_count; ++i) {\n"
        "      struct tu_render_pass_attachment *att = &cmd->state.pass->attachments[i];\n"
        "      if ((att->load || att->load_stencil) && att->first_subpass_idx == subpass_idx) {\n"
        "         if (!emitted_scissor && !per_layer_render_area) {\n"
        "            tu6_emit_blit_scissor(cmd, cs, 0, true);\n"
        "            emitted_scissor = true;\n"
        "         }\n"
        "         tu_load_gmem_attachment<CHIP>(cmd, cs, resolve_group, i, i,\n"
        "                                       per_layer_render_area,\n"
        "                                       cond_load_allowed, false);\n"
        "      }\n"
        "   }\n",
        "   /* Emit gmem loads that are first used in this subpass. */\n"
        "   uint32_t cond_load_att = VK_ATTACHMENT_UNUSED;\n"
        "   const bool wrap_color0_load =\n"
        "      (subpass_idx == 0) &&\n"
        "      tu_a830_cond_load_begin_eligible<CHIP>(cmd, vsc, &cond_load_att);\n"
        "   bool emitted_scissor = false;\n"
        "   for (uint32_t i = 0; i < cmd->state.pass->attachment_count; ++i) {\n"
        "      struct tu_render_pass_attachment *att = &cmd->state.pass->attachments[i];\n"
        "      if ((att->load || att->load_stencil) && att->first_subpass_idx == subpass_idx) {\n"
        "         if (!emitted_scissor && !per_layer_render_area) {\n"
        "            tu6_emit_blit_scissor(cmd, cs, 0, true);\n"
        "            emitted_scissor = true;\n"
        "         }\n"
        "         if (wrap_color0_load && i == cond_load_att) {\n"
        "            struct tu_resolve_group load_group = {};\n"
        "            tu_cond_exec_start(cs, CP_COND_REG_EXEC_0_MODE(PRED_TEST) |\n"
        "                                   CP_COND_REG_EXEC_0_PRED_BIT(TU_PREDICATE_LOAD_STORE));\n"
        "            tu_load_gmem_attachment<CHIP>(cmd, cs, &load_group, i, i,\n"
        "                                          false, false, false);\n"
        "            tu_emit_resolve_group<CHIP>(cmd, cs, &load_group);\n"
        "            tu_cond_exec_end(cs);\n"
        "            cmd->state.rp.a830_cond_load_emitted = true;\n"
        "         } else {\n"
        "            tu_load_gmem_attachment<CHIP>(cmd, cs, resolve_group, i, i,\n"
        "                                          per_layer_render_area,\n"
        "                                          cond_load_allowed, false);\n"
        "         }\n"
        "      }\n"
        "   }\n",
        "tu_cmd_buffer.cc: wrap color0 cond load",
    )

    src = replace_once(
        src,
        "   cmd->state.predication_active = true;\n\n"
        "   struct tu_cs *cs = cmd->state.pass ? &cmd->draw_cs : &cmd->cs;\n",
        "   cmd->state.predication_active = true;\n"
        "   if (cmd->state.pass)\n"
        "      cmd->state.rp.replay_sensitive = true;\n\n"
        "   struct tu_cs *cs = cmd->state.pass ? &cmd->draw_cs : &cmd->cs;\n",
        "tu_cmd_buffer.cc: BeginConditionalRenderingEXT replay_sensitive",
    )
    return src


def patch_tu_query_pool_cc(src: str) -> str:
    src = replace_once(
        src,
        "tu_CmdBeginQueryIndexedEXT(VkCommandBuffer commandBuffer,\n"
        "                           VkQueryPool queryPool,\n"
        "                           uint32_t query,\n"
        "                           VkQueryControlFlags flags,\n"
        "                           uint32_t index)\n"
        "{\n"
        "   VK_FROM_HANDLE(tu_cmd_buffer, cmdbuf, commandBuffer);\n"
        "   VK_FROM_HANDLE(tu_query_pool, pool, queryPool);\n"
        "   assert(query < pool->size);\n",
        "tu_CmdBeginQueryIndexedEXT(VkCommandBuffer commandBuffer,\n"
        "                           VkQueryPool queryPool,\n"
        "                           uint32_t query,\n"
        "                           VkQueryControlFlags flags,\n"
        "                           uint32_t index)\n"
        "{\n"
        "   VK_FROM_HANDLE(tu_cmd_buffer, cmdbuf, commandBuffer);\n"
        "   VK_FROM_HANDLE(tu_query_pool, pool, queryPool);\n"
        "   assert(query < pool->size);\n"
        "   if (cmdbuf->state.pass)\n"
        "      cmdbuf->state.rp.replay_sensitive = true;\n",
        "tu_query_pool.cc: BeginQuery replay_sensitive",
    )
    src = replace_once(
        src,
        "tu_CmdEndQueryIndexedEXT(VkCommandBuffer commandBuffer,\n"
        "                         VkQueryPool queryPool,\n"
        "                         uint32_t query,\n"
        "                         uint32_t index)\n"
        "{\n"
        "   VK_FROM_HANDLE(tu_cmd_buffer, cmdbuf, commandBuffer);\n"
        "   VK_FROM_HANDLE(tu_query_pool, pool, queryPool);\n"
        "   assert(query < pool->size);\n",
        "tu_CmdEndQueryIndexedEXT(VkCommandBuffer commandBuffer,\n"
        "                         VkQueryPool queryPool,\n"
        "                         uint32_t query,\n"
        "                         uint32_t index)\n"
        "{\n"
        "   VK_FROM_HANDLE(tu_cmd_buffer, cmdbuf, commandBuffer);\n"
        "   VK_FROM_HANDLE(tu_query_pool, pool, queryPool);\n"
        "   assert(query < pool->size);\n"
        "   if (cmdbuf->state.pass)\n"
        "      cmdbuf->state.rp.replay_sensitive = true;\n",
        "tu_query_pool.cc: EndQuery replay_sensitive",
    )
    src = replace_once(
        src,
        "tu_CmdWriteTimestamp2(VkCommandBuffer commandBuffer,\n"
        "                      VkPipelineStageFlagBits2 pipelineStage,\n"
        "                      VkQueryPool queryPool,\n"
        "                      uint32_t query)\n"
        "{\n"
        "   VK_FROM_HANDLE(tu_cmd_buffer, cmd, commandBuffer);\n"
        "   VK_FROM_HANDLE(tu_query_pool, pool, queryPool);\n",
        "tu_CmdWriteTimestamp2(VkCommandBuffer commandBuffer,\n"
        "                      VkPipelineStageFlagBits2 pipelineStage,\n"
        "                      VkQueryPool queryPool,\n"
        "                      uint32_t query)\n"
        "{\n"
        "   VK_FROM_HANDLE(tu_cmd_buffer, cmd, commandBuffer);\n"
        "   VK_FROM_HANDLE(tu_query_pool, pool, queryPool);\n"
        "   if (cmd->state.pass)\n"
        "      cmd->state.rp.replay_sensitive = true;\n",
        "tu_query_pool.cc: WriteTimestamp2 replay_sensitive",
    )
    src = replace_once(
        src,
        "tu_CmdWriteAccelerationStructuresPropertiesKHR(VkCommandBuffer commandBuffer,\n"
        "                                               uint32_t accelerationStructureCount,\n"
        "                                               const VkAccelerationStructureKHR *pAccelerationStructures,\n"
        "                                               VkQueryType queryType,\n"
        "                                               VkQueryPool queryPool,\n"
        "                                               uint32_t firstQuery)\n"
        "{\n"
        "   VK_FROM_HANDLE(tu_cmd_buffer, cmd, commandBuffer);\n"
        "   VK_FROM_HANDLE(tu_query_pool, pool, queryPool);\n",
        "tu_CmdWriteAccelerationStructuresPropertiesKHR(VkCommandBuffer commandBuffer,\n"
        "                                               uint32_t accelerationStructureCount,\n"
        "                                               const VkAccelerationStructureKHR *pAccelerationStructures,\n"
        "                                               VkQueryType queryType,\n"
        "                                               VkQueryPool queryPool,\n"
        "                                               uint32_t firstQuery)\n"
        "{\n"
        "   VK_FROM_HANDLE(tu_cmd_buffer, cmd, commandBuffer);\n"
        "   VK_FROM_HANDLE(tu_query_pool, pool, queryPool);\n"
        "   if (cmd->state.pass)\n"
        "      cmd->state.rp.replay_sensitive = true;\n",
        "tu_query_pool.cc: WriteAccel replay_sensitive",
    )
    return src


def patch_tu_knl_darwin_cc(src: str) -> str:
    return replace_once(
        src,
        "   for (unsigned attempt = 0; attempt < 64; attempt++) {\n"
        "      NativeAdrenoAbiSubmitReply reply = {};\n"
        "      kern_return_t kr = dw_call(NativeAdrenoMethodSubmit, &req, sizeof(req), &reply, sizeof(reply));\n",
        "   for (unsigned attempt = 0; attempt < 64; attempt++) {\n"
        "      NativeAdrenoAbiSubmitReply reply = {};\n"
        "#if defined(__aarch64__)\n"
        "      /* G27 (darwin-gen8-submit-barriers): complete stores on submitting core before GPU fetch. */\n"
        "      if (dev->physical_device->info->chip >= A8XX)\n"
        "         __asm__ volatile(\"dsb sy\" ::: \"memory\");\n"
        "#endif\n"
        "      kern_return_t kr = dw_call(NativeAdrenoMethodSubmit, &req, sizeof(req), &reply, sizeof(reply));\n",
        "tu_knl_darwin.cc: A8XX dsb sy before submit",
    )


PATCHERS = {
    "src/freedreno/vulkan/tu_descriptor_set.h": patch_tu_descriptor_set_h,
    "src/freedreno/vulkan/tu_shader.cc": patch_tu_shader_cc,
    "src/freedreno/vulkan/tu_clear_blit.cc": patch_tu_clear_blit_cc,
    "src/freedreno/vulkan/tu_image.cc": patch_tu_image_cc,
    "src/freedreno/vulkan/tu_cmd_buffer.h": patch_tu_cmd_buffer_h,
    "src/freedreno/vulkan/tu_cmd_buffer.cc": patch_tu_cmd_buffer_cc,
    "src/freedreno/vulkan/tu_query_pool.cc": patch_tu_query_pool_cc,
    "src/freedreno/vulkan/tu_knl_darwin.cc": patch_tu_knl_darwin_cc,
}


def main() -> int:
    preserved: dict[str, str] = {}
    for p in sorted(OUT.glob("libvulkan_freedreno_gpu*.dylib")):
        if p.name != OUT_NAME:
            preserved[p.name] = sha256_file(p)
    for p in sorted(OUT.glob("RedwoodMetal_gpu*")):
        preserved[p.name] = sha256_file(p)
    assert "libvulkan_freedreno_gpu26.dylib" in preserved
    assert "RedwoodMetal_gpu42" in preserved

    PRE.mkdir(parents=True, exist_ok=True)
    diff_chunks: list[str] = []
    for rel in FILES:
        dst = MESA / rel
        snap = PRE / rel.replace("/", "__")
        if not snap.is_file():
            shutil.copy2(dst, snap)
        old_s = snap.read_text(encoding="utf-8")
        new_s = PATCHERS[rel](old_s)
        assert "\r" not in new_s
        write_if_changed(dst, new_s)
        diff_chunks.extend(difflib.unified_diff(
            old_s.splitlines(keepends=True), new_s.splitlines(keepends=True),
            fromfile=f"a/{rel}", tofile=f"b/{rel}", n=3,
        ))

    diff_txt = "".join(diff_chunks)
    assert diff_txt.strip() and "\r" not in diff_txt
    patch_out = OUT / PATCH_NAME
    patch_out.write_text(diff_txt, encoding="utf-8", newline="\n")
    print(f"Exported {patch_out} ({patch_out.stat().st_size:,} B)", flush=True)

    head = run(["git", "rev-parse", "HEAD"], cwd=MESA, capture=True).strip()
    full_diff = run(["git", "diff", "HEAD"], cwd=MESA, capture=True)
    build_id = hashlib.sha256((head + "\n" + full_diff).encode("utf-8")).hexdigest()[:40]
    print(f"Deterministic 40-hex tu-build-id: {build_id}", flush=True)

    run([MESON, "configure", str(BUILD), f"-Dtu-build-id={build_id}"], use_clt=True)
    run(["ninja", "-j8", "-C", str(BUILD), "src/freedreno/vulkan/libvulkan_freedreno.dylib"], use_clt=True)

    built = BUILD / "src/freedreno/vulkan/libvulkan_freedreno.dylib"
    assert built.is_file()
    out_dylib = OUT / OUT_NAME
    out_dylib.write_bytes(built.read_bytes())

    run([INT, "-id", "/usr/lib/libvulkan_freedreno.dylib", str(out_dylib)], use_clt=True)
    run([STRIP, "-x", str(out_dylib)], use_clt=True)
    run([CODESIGN, "-s", "-", "-f", str(out_dylib)], use_clt=False)
    run([CODESIGN, "-v", str(out_dylib)], use_clt=False)

    ft = run(["file", str(out_dylib)], capture=True).strip()
    print(f"  file: {ft}", flush=True)
    assert "arm64e" in ft and "PAC00" in ft

    nm_out = run([NM, "-gU", str(out_dylib)], capture=True, use_clt=True)
    for sym in ("_vk_icdGetInstanceProcAddr", "_tu_darwin_poll_stats", "_tu_pandora_render_stats"):
        assert sym in nm_out, f"Missing symbol {sym}"

    raw = out_dylib.read_bytes()
    for m in (
        b"TU_MUTABLE_UBWC",
        b"TU_A830_P3_T1",
        b"TU_A830_P3_T2",
        b"TU_A830_P3_LOAD",
        b"TU_IR3_A830_MAX_WAVES",
        b"TU_DARWIN_NO_CACHED_COHERENT",
        b"load_draw_id_offset_ir3",
    ):
        assert m in raw, f"Missing marker {m!r}"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for name, expected in preserved.items():
        got = sha256_file(OUT / name)
        assert got == expected, f"Preserved artifact modified: {name}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"SHA256 {OUT_NAME} = {sha256_file(out_dylib)} ({out_dylib.stat().st_size:,} B)", flush=True)
    print("TURNIP_GPU27_V63_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
