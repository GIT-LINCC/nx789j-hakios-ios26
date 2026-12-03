#!/usr/bin/env python3
"""Apply Phase G4 Turnip optimizations (T7a, T7c-T7g) on top of T1-T6 (gpu2)
and cross-build libvulkan_freedreno_gpu3.dylib on xiaoxin with deterministic tu-build-id.

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1 or *_gpu2).
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

MESA = Path("/root/hakios-nx789j-gpu/mesa-gpu")
BUILD = Path("/root/hakios-nx789j-gpu/build-turnip-gpu1")
OUT = Path("/root/hakios-nx789j-gpu/out")
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
MESON = "/root/hakios-nx789j/mesa-venv/bin/meson"
CLT_BIN = "/opt/unixnu-linux/CommandLineTools/usr/bin"
STRIP = f"{CLT_BIN}/strip"
OTOOL = f"{CLT_BIN}/otool"
INT = f"{CLT_BIN}/install_name_tool"
RANLIB = f"{CLT_BIN}/ranlib"


def clt_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"{CLT_BIN}:{env.get('PATH', '')}"
    return env


def run(cmd: list[str], cwd: Path | None = None, capture: bool = False) -> str:
    print(f"[RUN] {' '.join(cmd)}", flush=True)
    r = subprocess.run(cmd, cwd=cwd, env=clt_env(), capture_output=capture, text=True)
    if r.returncode != 0:
        if capture:
            print(r.stdout)
            print(r.stderr, file=sys.stderr)
        sys.exit(r.returncode)
    return r.stdout if capture else ""


def apply_t7(mesa: Path) -> None:
    # T7a: Darwin/iOS native _CS_DARWIN_USER_CACHE_DIR shader disk cache
    p = mesa / "src/util/disk_cache_os.c"
    s = p.read_text(encoding="utf-8")
    if "_CS_DARWIN_USER_CACHE_DIR" not in s:
        anchor_inc = "#include <fcntl.h>\n"
        assert anchor_inc in s
        s = s.replace(
            anchor_inc,
            anchor_inc + "#ifdef __APPLE__\n#include <limits.h>\n#include <unistd.h>\n#endif\n",
            1,
        )
        anchor_home = '   if (!path) {\n      const char *home = os_get_option("HOME");'
        assert anchor_home in s, "HOME anchor not found in disk_cache_os.c"
        darwin_block = (
            "#ifdef __APPLE__\n"
            "   if (!path) {\n"
            "      char darwin_cache[PATH_MAX];\n"
            "      size_t n = confstr(_CS_DARWIN_USER_CACHE_DIR, darwin_cache,\n"
            "                         sizeof(darwin_cache));\n"
            "      if (n > 0 && n < sizeof(darwin_cache) && darwin_cache[0] == '/') {\n"
            "         path = concatenate_and_mkdir(mem_ctx, darwin_cache, cache_dir_name,\n"
            "                                      mkdir);\n"
            "      }\n"
            "   }\n"
            "#endif\n\n"
        )
        s = s.replace(anchor_home, darwin_block + anchor_home, 1)

        anchor_pw_fail = (
            "         } else {\n"
            "            return NULL;\n"
            "         }\n"
            "      }\n\n"
            '      path = concatenate_and_mkdir(mem_ctx, pwd.pw_dir, ".cache", mkdir);\n'
            "      if (!path)\n"
            "         return NULL;\n\n"
            "      path = concatenate_and_mkdir(mem_ctx, path, cache_dir_name, mkdir);\n"
            "      if (!path)\n"
            "         return NULL;\n"
            "   }"
        )
        assert anchor_pw_fail in s, "pw_dir anchor not found in disk_cache_os.c"
        darwin_fallback = (
            "         } else {\n"
            "            result = NULL;\n"
            "            break;\n"
            "         }\n"
            "      }\n\n"
            "      if (result) {\n"
            '         path = concatenate_and_mkdir(mem_ctx, pwd.pw_dir, ".cache", mkdir);\n'
            "         if (path)\n"
            "            path = concatenate_and_mkdir(mem_ctx, path, cache_dir_name, mkdir);\n"
            "      }\n"
            "#ifdef __APPLE__\n"
            "      if (!path) {\n"
            '         const char *ios_shared = "/private/var/mobile/Library/Caches/com.redwood.turnip-cache";\n'
            "         path = concatenate_and_mkdir(mem_ctx, ios_shared, cache_dir_name, mkdir);\n"
            "      }\n"
            "#endif\n"
            "      if (!path)\n"
            "         return NULL;\n"
            "   }"
        )
        s = s.replace(anchor_pw_fail, darwin_fallback, 1)

        # Also on __APPLE__, if $HOME/.cache is unwritable (e.g. HOME=/), fall through instead of returning NULL
        anchor_home_fail = (
            '      if (home) {\n'
            '         path = concatenate_and_mkdir(mem_ctx, home, ".cache", mkdir);\n'
            '         if (!path)\n'
            '            return NULL;\n\n'
            '         path = concatenate_and_mkdir(mem_ctx, path, cache_dir_name, mkdir);\n'
            '         if (!path)\n'
            '            return NULL;\n'
            '      }'
        )
        assert anchor_home_fail in s, "home_fail anchor not found in disk_cache_os.c"
        darwin_home_fail = (
            '      if (home) {\n'
            '         path = concatenate_and_mkdir(mem_ctx, home, ".cache", mkdir);\n'
            '         if (path)\n'
            '            path = concatenate_and_mkdir(mem_ctx, path, cache_dir_name, mkdir);\n'
            '#ifndef __APPLE__\n'
            '         if (!path)\n'
            '            return NULL;\n'
            '#endif\n'
            '      }'
        )
        s = s.replace(anchor_home_fail, darwin_home_fail, 1)
        p.write_text(s, encoding="utf-8", newline="\n")
        print("Applied T7a (disk_cache_os.c Darwin _CS_DARWIN_USER_CACHE_DIR)")

    # T7c: Mesa 5de9701e - don't load dynamic descriptor offsets for empty FS
    p = mesa / "src/freedreno/vulkan/tu_shader.cc"
    s = p.read_text(encoding="utf-8")
    anchor_t7c = (
        "   shader->const_state.fdm_ubo.idx = -1;\n"
        "   shader->const_state.dynamic_offsets_ubo.idx = -1;\n"
        "   shader->const_state.inline_uniforms_ubo.idx = -1;"
    )
    if "shader->const_state.dynamic_offset_loc = UINT32_MAX;" not in s:
        assert anchor_t7c in s, "T7c anchor not found"
        s = s.replace(
            anchor_t7c,
            "   shader->const_state.fdm_ubo.idx = -1;\n"
            "   shader->const_state.dynamic_offsets_ubo.idx = -1;\n"
            "   shader->const_state.dynamic_offset_loc = UINT32_MAX;\n"
            "   shader->const_state.inline_uniforms_ubo.idx = -1;",
            1,
        )
        print("Applied T7c (tu_shader.cc empty-FS dynamic_offset_loc=UINT32_MAX)")

    # T7f part 1: tu_shader.cc - remove static SP_CS_WGE_CNTL (moved to tu_dispatch)
    anchor_t7f_shader = (
        "      unsigned tile_height = (v->local_size[1] % 8 == 0)   ? 3\n"
        "                             : (v->local_size[1] % 4 == 0) ? 5\n"
        "                             : (v->local_size[1] % 2 == 0) ? 9\n"
        "                                                           : 17;\n"
        "      crb.add(SP_CS_WGE_CNTL(CHIP, .linearlocalidregid = regid(63, 0),\n"
        "                             .threadsize = thrsz_cs,\n"
        "                             .workgrouprastorderzfirsten = true,\n"
        "                             .wgtilewidth = 4, .wgtileheight = tile_height));\n\n"
        "      crb.add(SP_PS_WAVE_CNTL(CHIP, .threadsize = THREAD64));"
    )
    if anchor_t7f_shader in s:
        s = s.replace(
            anchor_t7f_shader,
            "      crb.add(SP_PS_WAVE_CNTL(CHIP, .threadsize = THREAD64));",
            1,
        )
        print("Applied T7f part 1 (tu_shader.cc)")
    else:
        assert ".workgrouprastorderzfirsten = true" not in s, "Unexpected SP_CS_WGE_CNTL layout"
    p.write_text(s, encoding="utf-8", newline="\n")

    # T7d: Mesa a4a7807c - ir3/legalize keep (ss)/(sy) of jumps removed by opt_jump
    p = mesa / "src/freedreno/ir3/ir3_legalize.c"
    s = p.read_text(encoding="utf-8")
    anchor_t7d = (
        "         struct ir3_block *tblock = jumps[i]->cat0.target;\n"
        "         if (&tblock->node == block->node.next) {\n"
        "            list_delinit(&jumps[i]->node);\n"
        "            progress = true;\n"
        "            break;\n"
        "         }"
    )
    if "Move the jump's (ss)/(sy)" not in s:
        assert anchor_t7d in s, "T7d anchor not found"
        s = s.replace(
            anchor_t7d,
            "         struct ir3_block *tblock = jumps[i]->cat0.target;\n"
            "         if (&tblock->node == block->node.next) {\n"
            "            /* Move the jump's (ss)/(sy) to the other branch, or to a nop if\n"
            "             * there is none.\n"
            "             */\n"
            "            unsigned sync = jumps[i]->flags & (IR3_INSTR_SS | IR3_INSTR_SY);\n"
            "            struct ir3_instruction *other = jumps[1 - i];\n"
            "            if (other) {\n"
            "               other->flags |= sync;\n"
            "            } else if (sync) {\n"
            "               struct ir3_builder build =\n"
            "                  ir3_builder_at(ir3_before_instr(jumps[i]));\n"
            "               ir3_NOP(&build)->flags |= sync;\n"
            "            }\n"
            "            list_delinit(&jumps[i]->node);\n"
            "            progress = true;\n"
            "            break;\n"
            "         }",
            1,
        )
        p.write_text(s, encoding="utf-8", newline="\n")
        print("Applied T7d (ir3_legalize.c opt_jump sync flags)")

    # T7e: Mesa 7e40a350 - ir3/ra_predicates compare reloaded defs
    p = mesa / "src/freedreno/ir3/ir3_ra_predicates.c"
    s = p.read_text(encoding="utf-8")
    anchor_t7e = (
        "         } else if (cur_def->def != pred_def->def) {\n"
        "            /* Different predecessors have different live-out defs in reg so we\n"
        "             * cannot use it as live-in.\n"
        "             */"
    )
    if "cur_def->reloaded_def != pred_def->reloaded_def" not in s:
        assert anchor_t7e in s, "T7e anchor not found"
        s = s.replace(
            anchor_t7e,
            "         } else if (cur_def->def != pred_def->def ||\n"
            "                    cur_def->reloaded_def != pred_def->reloaded_def) {\n"
            "            /* Different predecessors have different live-out defs or reloaded\n"
            "             * defs in reg so we cannot use it as live-in.\n"
            "             */",
            1,
        )
        p.write_text(s, encoding="utf-8", newline="\n")
        print("Applied T7e (ir3_ra_predicates.c reloaded_def check)")

    # T7f part 2: ir3_shader.h (writes_3d_image + ir3_cs_z_column_order + ir3_cs_wg_tile_height)
    p = mesa / "src/freedreno/ir3/ir3_shader.h"
    s = p.read_text(encoding="utf-8")
    if "writes_3d_image" not in s:
        anchor_cs = (
            "         bool force_linear_dispatch;\n"
            "         bool round_robin_mode;\n"
            "         uint32_t local_invocation_id;"
        )
        assert anchor_cs in s, "T7f ir3_shader.h cs anchor not found"
        s = s.replace(
            anchor_cs,
            "         bool force_linear_dispatch;\n"
            "         bool round_robin_mode;\n"
            "         bool writes_3d_image;\n"
            "         uint32_t local_invocation_id;",
            1,
        )
        anchor_end = "   return align(MIN2(v->branchstack, v->compiler->max_branchstack), 2);\n}\n\nENDC;"
        assert anchor_end in s, "T7f ir3_shader.h end anchor not found"
        helpers = (
            "   return align(MIN2(v->branchstack, v->compiler->max_branchstack), 2);\n"
            "}\n\n"
            "/* Z column order (SP_CS_WGE_CNTL.WORKGROUPRASTORDERZFIRSTEN) launches all\n"
            " * workgroups along z of one (x, y) back to back, which keeps data shared by\n"
            " * neighbouring slices in the cache. When writing a 3D image, launching slice by\n"
            " * slice gives better cache locality if a workgroup spans several slices, or if\n"
            " * a slice is small. num_groups is NULL when it is not known.\n"
            " */\n"
            "static inline bool\n"
            "ir3_cs_z_column_order(const struct ir3_shader_variant *v,\n"
            "                      const uint16_t *local_size, const uint32_t *num_groups)\n"
            "{\n"
            "   if (!v->cs.writes_3d_image)\n"
            "      return true;\n"
            "   if (local_size[2] > 1)\n"
            "      return false;\n"
            "   if (!num_groups)\n"
            "      return true;\n\n"
            "   uint64_t slice_size =\n"
            "      (uint64_t)num_groups[0] * local_size[0] * num_groups[1] * local_size[1];\n"
            "   return slice_size > 16384;\n"
            "}\n\n"
            "/* The GPU launches workgroups in tiles of WGTILEWIDTH x WGTILEHEIGHT\n"
            " * workgroups. Without z column order, pick the smallest tile height that\n"
            " * makes a tile a multiple of 16 invocations tall, i.e. 16 / gcd(local_size_y, 16).\n"
            " * When invocations map to texels, tiles then line up with UBWC macrotiles,\n"
            " * which are 16 texels tall for most formats.\n"
            " */\n"
            "static inline unsigned\n"
            "ir3_cs_wg_tile_height(unsigned local_size_y, bool z_column_order)\n"
            "{\n"
            "   assert(local_size_y > 0);\n"
            "   if (z_column_order) {\n"
            "      return (local_size_y % 8 == 0)   ? 3\n"
            "             : (local_size_y % 4 == 0) ? 5\n"
            "             : (local_size_y % 2 == 0) ? 9\n"
            "                                       : 17;\n"
            "   }\n"
            "   return 16 >> MIN2(ffs(local_size_y) - 1, 4);\n"
            "}\n\n"
            "ENDC;"
        )
        s = s.replace(anchor_end, helpers, 1)
        p.write_text(s, encoding="utf-8", newline="\n")
        print("Applied T7f part 2 (ir3_shader.h)")

    # T7f part 3: ir3_compiler_nir.c (writes_3d_image)
    p = mesa / "src/freedreno/ir3/ir3_compiler_nir.c"
    s = p.read_text(encoding="utf-8")
    if "so->cs.writes_3d_image" not in s:
        anchor_fn = "\nint\nir3_compile_shader_nir("
        assert anchor_fn in s, "T7f ir3_compiler_nir.c fn anchor not found"
        helper_fn = (
            "\nstatic bool\n"
            "writes_3d_image(nir_shader *nir)\n"
            "{\n"
            "   nir_foreach_function_impl (impl, nir) {\n"
            "      nir_foreach_block (block, impl) {\n"
            "         nir_foreach_instr (instr, block) {\n"
            "            if (instr->type != nir_instr_type_intrinsic)\n"
            "               continue;\n\n"
            "            nir_intrinsic_instr *intr = nir_instr_as_intrinsic(instr);\n"
            "            switch (intr->intrinsic) {\n"
            "            case nir_intrinsic_image_store:\n"
            "            case nir_intrinsic_bindless_image_store:\n"
            "            case nir_intrinsic_image_atomic:\n"
            "            case nir_intrinsic_bindless_image_atomic:\n"
            "            case nir_intrinsic_image_atomic_swap:\n"
            "            case nir_intrinsic_bindless_image_atomic_swap:\n"
            "               if (nir_intrinsic_image_dim(intr) == GLSL_SAMPLER_DIM_3D ||\n"
            "                   nir_intrinsic_image_array(intr))\n"
            "                  return true;\n"
            "               break;\n"
            "            default:\n"
            "               break;\n"
            "            }\n"
            "         }\n"
            "      }\n"
            "   }\n\n"
            "   return false;\n"
            "}\n"
        )
        s = s.replace(anchor_fn, helper_fn + anchor_fn, 1)
        anchor_set = (
            "      so->cs.work_group_id =\n"
            "         ir3_find_sysval_regid(so, SYSTEM_VALUE_WORKGROUP_ID);"
        )
        assert anchor_set in s, "T7f ir3_compiler_nir.c set anchor not found"
        s = s.replace(
            anchor_set,
            anchor_set + "\n      so->cs.writes_3d_image = writes_3d_image(ctx->s);",
            1,
        )
        p.write_text(s, encoding="utf-8", newline="\n")
        print("Applied T7f part 3 (ir3_compiler_nir.c)")

    # T7f part 4: tu_cmd_buffer.cc (tu_cs_wge_cntl + emit in tu_dispatch)
    p = mesa / "src/freedreno/vulkan/tu_cmd_buffer.cc"
    s = p.read_text(encoding="utf-8")
    if "tu_cs_wge_cntl(" not in s:
        anchor_disp = "template <chip CHIP>\nstatic void\ntu_dispatch(struct tu_cmd_buffer *cmd,"
        assert anchor_disp in s, "T7f tu_cmd_buffer.cc tu_dispatch anchor not found"
        wge_fn = (
            "/* num_groups is NULL when it is not known. */\n"
            "template <chip CHIP>\n"
            "static struct tu_reg_value\n"
            "tu_cs_wge_cntl(const struct tu_device *dev, const struct ir3_shader_variant *v, const uint32_t *num_groups)\n"
            "{\n"
            "   enum a6xx_threadsize thrsz = v->info.double_threadsize ? THREAD128 : THREAD64;\n"
            "   enum a6xx_threadsize thrsz_cs = dev->physical_device->info->props.supports_double_threadsize ? thrsz : THREAD128;\n"
            "   bool z_column_order = ir3_cs_z_column_order(v, v->local_size, num_groups);\n"
            "   unsigned tile_height = ir3_cs_wg_tile_height(v->local_size[1], z_column_order);\n"
            "   return SP_CS_WGE_CNTL(CHIP, .linearlocalidregid = regid(63, 0), .threadsize = thrsz_cs,\n"
            "                         .workgrouprastorderzfirsten = z_column_order, .wgtilewidth = 4, .wgtileheight = tile_height);\n"
            "}\n\n"
        )
        s = s.replace(anchor_disp, wge_fn + anchor_disp, 1)
        anchor_emit = (
            "   const uint16_t *local_size = shader->variant->local_size;\n"
            "   const uint32_t *num_groups = info->blocks;\n\n"
            "   if (info->unaligned) {"
        )
        assert anchor_emit in s, "T7f tu_cmd_buffer.cc emit anchor not found"
        s = s.replace(
            anchor_emit,
            "   const uint16_t *local_size = shader->variant->local_size;\n"
            "   const uint32_t *num_groups = info->blocks;\n\n"
            "   if (CHIP >= A7XX) {\n"
            "      bool num_groups_known = !info->indirect && !info->unaligned;\n"
            "      tu_cs_emit_regs(cs, tu_cs_wge_cntl<CHIP>(cmd->device, shader->variant, num_groups_known ? num_groups : NULL));\n"
            "   }\n\n"
            "   if (info->unaligned) {",
            1,
        )
        p.write_text(s, encoding="utf-8", newline="\n")
        print("Applied T7f part 4 (tu_cmd_buffer.cc)")

    # T7g: Mesa 51b547df - avoid broken GMEM blit-event resolves for 4444/1555
    p = mesa / "src/freedreno/vulkan/tu_clear_blit.cc"
    s = p.read_text(encoding="utf-8")
    anchor_t7g = (
        "   case VK_FORMAT_R8G8_UNORM:\n"
        "   case VK_FORMAT_R8G8_UINT:\n"
        "   case VK_FORMAT_R8G8_SINT:\n"
        "   case VK_FORMAT_R8G8_SRGB:\n"
        "      return false;"
    )
    if "VK_FORMAT_R4G4B4A4_UNORM_PACK16" not in s:
        assert anchor_t7g in s, "T7g anchor not found"
        s = s.replace(
            anchor_t7g,
            "   case VK_FORMAT_R8G8_UNORM:\n"
            "   case VK_FORMAT_R8G8_UINT:\n"
            "   case VK_FORMAT_R8G8_SINT:\n"
            "   case VK_FORMAT_R8G8_SRGB:\n"
            "   /* For 4444 and 1555 blit event store doesn't seem to average samples */\n"
            "   case VK_FORMAT_R4G4B4A4_UNORM_PACK16:\n"
            "   case VK_FORMAT_B4G4R4A4_UNORM_PACK16:\n"
            "   case VK_FORMAT_A4R4G4B4_UNORM_PACK16:\n"
            "   case VK_FORMAT_A4B4G4R4_UNORM_PACK16:\n"
            "   case VK_FORMAT_R5G5B5A1_UNORM_PACK16:\n"
            "   case VK_FORMAT_B5G5R5A1_UNORM_PACK16:\n"
            "   case VK_FORMAT_A1R5G5B5_UNORM_PACK16:\n"
            "   case VK_FORMAT_A1B5G5R5_UNORM_PACK16:\n"
            "      return false;",
            1,
        )
        p.write_text(s, encoding="utf-8", newline="\n")
        print("Applied T7g (tu_clear_blit.cc 4444/1555 resolve fix)")


def main() -> int:
    # Commit T6 state cleanly so g3-turnip-a830-g4.patch is a pure delta on top of gpu2
    status = run(["git", "status", "--porcelain"], cwd=MESA, capture=True).strip()
    if status and "src/freedreno/ir3/ir3_nir_opt_preamble.c" in status:
        run(["git", "add", "-u"], cwd=MESA)
        run(["git", "commit", "-m", "gpu-g2: T6a QCTDD10982019 + T6b ir3 L1 descriptor prefetch caps"], cwd=MESA)

    apply_t7(MESA)

    diff = run(["git", "diff"], cwd=MESA, capture=True)
    assert diff.strip(), "Empty T7 diff!"
    patch_out = OUT / "g3-turnip-a830-g4.patch"
    patch_out.write_text(diff, encoding="utf-8", newline="\n")
    print(f"Exported {patch_out} ({patch_out.stat().st_size} B)")

    head = run(["git", "rev-parse", "HEAD"], cwd=MESA, capture=True).strip()
    build_id = hashlib.sha256((head + "\n" + diff).encode("utf-8")).hexdigest()[:40]
    print(f"Deterministic 40-hex tu-build-id: {build_id}")
    run([MESON, "configure", str(BUILD), f"-Dtu-build-id={build_id}"])
    # Clear any stale GNU-ranlib-touched .a archives so ninja recreates them with Apple ranlib in PATH
    for a_file in BUILD.rglob("*.a"):
        a_file.unlink()
    run(["ninja", "-C", str(BUILD), "src/freedreno/vulkan/libvulkan_freedreno.dylib"])

    lib = OUT / "libvulkan_freedreno_gpu3.dylib"
    src_lib = BUILD / "src/freedreno/vulkan/libvulkan_freedreno.dylib"
    lib.write_bytes(src_lib.read_bytes())
    run([INT, "-id", "/usr/lib/libvulkan_freedreno.dylib", str(lib)])
    run([STRIP, "-x", str(lib)])
    run([CODESIGN, "-s", "-", "-f", str(lib)])
    run([CODESIGN, "-v", str(lib)])
    print(run(["file", str(lib)], capture=True).strip())
    print(run([OTOOL, "-L", str(lib)], capture=True).strip())
    lib_sha = hashlib.sha256(lib.read_bytes()).hexdigest()
    patch_sha = hashlib.sha256(patch_out.read_bytes()).hexdigest()
    print(f"SHA256 libvulkan_freedreno_gpu3.dylib = {lib_sha} ({lib.stat().st_size} B)")
    print(f"SHA256 g3-turnip-a830-g4.patch        = {patch_sha}")
    print("TURNIP_GPU3_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
