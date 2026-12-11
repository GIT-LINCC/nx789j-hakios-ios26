#!/usr/bin/env python3
"""Snapshot-backed incremental builder for Turnip G25/v58 (libvulkan_freedreno_gpu25.dylib).

Builds cleanly on top of verified Turnip G24 (preserving T22-1 IB1 slicing, T23-1..T23-3 ir3
optimizations, and T24-1..T24-2 SM8750 hardware IO-coherency; NEVER modifies gpu1..gpu24 or
RedwoodMetal_gpu1..gpu37!) and fixes the 3x-4x Geekbench 5 / Metal compute scalar-parameter
bottleneck in ir3 preamble hoisting:

  - T25-1 (`src/compiler/nir/nir_opt_preamble.c`):
      * Adds `instr_needs_uniform_guard()` so any hoisted `nir_intrinsic_load_global_ir3`
        ALWAYS requires enclosing uniform `if`s (such as `metal2vulkan`'s missing-slot /
        execution-status guard) to be reconstructed in the preamble, even when marked
        `ACCESS_CAN_SPECULATE` to hoist across divergent ragged-grid / bounds checks.
      * Extends `analyze_speculation_for_cf_list()` to propagate uniform-guard requirements
        through non-uniform `if`s and `loop`s upward to enclosing uniform `if`s (without
        ever adding non-uniform `if`s or loops to `reconstructed_ifs`).
  - T25-2 (`src/freedreno/ir3/ir3_nir_opt_preamble.c`):
      * Recognizes `metal2vulkan` contained read-only (`ACCESS_NON_WRITEABLE |
        ACCESS_CAN_REORDER`) `load_global_ir3` patterns before `nir_opt_preamble()`:
          1) Static-slot `SLOT_ADDRESS_BIAS` (`0x80000000..0x80010000`) 64-bit carry-add
             against push-constant `SlotGuestBase` with constant offset `<= 65536`.
          2) Dynamic bounds-contained `bcsel(inb, addr, zero_sink)` where both 32-bit halves
             share the same condition and fall back to push-constant `ZeroAddress` with
             `src[1] == 0`.
      * Temporarily sets `ACCESS_CAN_SPECULATE` on matching loads ONLY when the shader has no
        pre-existing `ACCESS_CAN_SPECULATE` global loads (100% of `metal2vulkan` shaders) and
        kill-switch `TU_IR3_NO_BDA_PREAMBLE=1` is not set.
      * Forces `instr_cost()` to return `8` (never deferring to `ir3_nir_can_lower_to_ldg_k`)
        while BDA preamble speculation is active, and clears `ACCESS_CAN_SPECULATE` from all
        `load_global_ir3` immediately after `nir_opt_preamble()` returns so
        `ir3_nir_lower_const_global_loads` (`ldg.k`) can never hoist a load above an enclosing
        uniform guard.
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
PRE = ROOT / ".g25_turnip_pre"

OUT_NAME = "libvulkan_freedreno_gpu25.dylib"
PATCH_NAME = "g25-v58-turnip-bda-preamble.patch"

MESON = "/root/hakios-nx789j/mesa-venv/bin/meson"
CLT_BIN = "/opt/unixnu-linux/CommandLineTools/usr/bin"
INT = f"{CLT_BIN}/install_name_tool"
STRIP = f"{CLT_BIN}/strip"
NM = f"{CLT_BIN}/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

FILES = (
    "src/compiler/nir/nir_opt_preamble.c",
    "src/freedreno/ir3/ir3_nir_opt_preamble.c",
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


def patch_nir_opt_preamble_c(src: str) -> str:
    old = """static bool
analyze_speculation_for_cf_list(opt_preamble_ctx *ctx, struct exec_list *list)
{
   bool reconstruct_cf_list = false;

   foreach_list_typed(nir_cf_node, node, node, list) {
      switch (node->type) {
      case nir_cf_node_block: {
         nir_foreach_instr(instr, nir_cf_node_as_block(node)) {
            nir_def *def = nir_instr_def(instr);
            if (!def)
               continue;

            if (!BITSET_TEST(ctx->reconstructed_defs, def->index))
               continue;

            if (!instr_can_speculate(instr)) {
               reconstruct_cf_list = true;
               break;
            }
         }

         break;
      }

      case nir_cf_node_if: {
         nir_if *nif = nir_cf_node_as_if(node);

         /* If we can move the if, we might need to reconstruct */
         if (can_move_src(&nif->condition, ctx)) {
            bool any = false;
            any |= analyze_speculation_for_cf_list(ctx, &nif->then_list);
            any |= analyze_speculation_for_cf_list(ctx, &nif->else_list);

            if (any)
               _mesa_set_add(ctx->reconstructed_ifs, nif);

            reconstruct_cf_list |= any;
         }

         break;
      }

      /* We don't reconstruct loops */
      default:
         break;
      }
   }

   return reconstruct_cf_list;
}"""

    new = """static bool
instr_needs_uniform_guard(nir_instr *instr)
{
   if (!instr_can_speculate(instr))
      return true;

   /* Wave-54/gpu25: Preserve enclosing uniform guards (e.g. metal2vulkan
    * missing-slot / execution-status checks) when a contained load_global_ir3
    * is speculated across inner divergent grid or bounds checks.
    */
   if (instr->type == nir_instr_type_intrinsic &&
       nir_instr_as_intrinsic(instr)->intrinsic == nir_intrinsic_load_global_ir3)
      return true;

   return false;
}

static bool
analyze_speculation_for_cf_list(opt_preamble_ctx *ctx, struct exec_list *list)
{
   bool reconstruct_cf_list = false;

   foreach_list_typed(nir_cf_node, node, node, list) {
      switch (node->type) {
      case nir_cf_node_block: {
         nir_foreach_instr(instr, nir_cf_node_as_block(node)) {
            nir_def *def = nir_instr_def(instr);
            if (!def)
               continue;

            if (!BITSET_TEST(ctx->reconstructed_defs, def->index))
               continue;

            if (instr_needs_uniform_guard(instr)) {
               reconstruct_cf_list = true;
               break;
            }
         }

         break;
      }

      case nir_cf_node_if: {
         nir_if *nif = nir_cf_node_as_if(node);

         bool any = false;
         any |= analyze_speculation_for_cf_list(ctx, &nif->then_list);
         any |= analyze_speculation_for_cf_list(ctx, &nif->else_list);

         /* Only uniform if's can be reconstructed; non-uniform if's still
          * propagate uniform-guard requirements upward to enclosing uniform if's.
          */
         if (any && can_move_src(&nif->condition, ctx))
            _mesa_set_add(ctx->reconstructed_ifs, nif);

         reconstruct_cf_list |= any;
         break;
      }

      case nir_cf_node_loop: {
         /* We don't reconstruct loops, but propagate uniform-guard requirements
          * upward to any enclosing uniform if's.
          */
         nir_loop *loop = nir_cf_node_as_loop(node);
         reconstruct_cf_list |=
            analyze_speculation_for_cf_list(ctx, &loop->body);
         break;
      }

      default:
         break;
      }
   }

   return reconstruct_cf_list;
}"""
    return replace_once(src, old, new, "nir_opt_preamble.c: analyze_speculation_for_cf_list")


def patch_ir3_nir_opt_preamble_c(src: str) -> str:
    src = replace_once(
        src,
        '#include "ir3_compiler.h"\n#include "ir3_nir.h"\n#include "nir_instr_set.h"\n',
        '#include <stdlib.h>\n#include "ir3_compiler.h"\n#include "ir3_nir.h"\n#include "nir_instr_set.h"\n',
        "ir3_nir_opt_preamble.c: include stdlib.h",
    )

    src = replace_once(
        src,
        "static float\ninstr_cost(nir_instr *instr, const void *data)\n",
        "struct ir3_preamble_cb_data {\n"
        "   struct ir3_shader_variant *v;\n"
        "   bool bda_spec_active;\n"
        "};\n\n"
        "static float\ninstr_cost(nir_instr *instr, const void *data)\n",
        "ir3_nir_opt_preamble.c: ir3_preamble_cb_data",
    )

    src = replace_once(
        src,
        "      case nir_intrinsic_load_global_ir3: {\n"
        "         /* If we can lower this to ldg.k, that should be preferred as it can\n"
        "          * use shared sources. Otherwise hoist uniform NonWritable BDA loads\n"
        "          * (e.g. metal2vulkan constant Argument Buffers) into the preamble.\n"
        "          */\n"
        "         if (ir3_nir_can_lower_to_ldg_k(intrin))\n"
        "            return 0;\n"
        "         return 8;\n"
        "      }\n",
        "      case nir_intrinsic_load_global_ir3: {\n"
        "         const struct ir3_preamble_cb_data *cb = data;\n"
        "         /* If we can lower this to ldg.k, that should be preferred as it can\n"
        "          * use shared sources. When Wave-54/gpu25 BDA preamble speculation is\n"
        "          * active, always hoist via nir_opt_preamble (preserving enclosing\n"
        "          * uniform guards) rather than deferring to unconditional ldg.k.\n"
        "          */\n"
        "         if (!cb->bda_spec_active && ir3_nir_can_lower_to_ldg_k(intrin))\n"
        "            return 0;\n"
        "         return 8;\n"
        "      }\n",
        "ir3_nir_opt_preamble.c: instr_cost load_global_ir3",
    )

    src = replace_once(
        src,
        "static float\nrewrite_cost(nir_def *def, const void *data)\n{\n   const struct ir3_shader_variant *v = data;\n",
        "static float\nrewrite_cost(nir_def *def, const void *data)\n{\n   const struct ir3_shader_variant *v =\n      ((const struct ir3_preamble_cb_data *)data)->v;\n",
        "ir3_nir_opt_preamble.c: rewrite_cost cb_data",
    )

    old_spec = """static bool
set_speculate(nir_builder *b, nir_instr *instr, UNUSED void *_)
{
   if (instr->type == nir_instr_type_tex) {
      nir_instr_as_tex(instr)->can_speculate = true;
      return true;
   }

   if (instr->type != nir_instr_type_intrinsic)
      return false;

   nir_intrinsic_instr *intr = nir_instr_as_intrinsic(instr);

   switch (intr->intrinsic) {
   /* These instructions go through bounds-checked hardware descriptors so
    * should be safe to speculate.
    *
    * TODO: This isn't necessarily true in Vulkan, where descriptors don't need
    * to be filled out and bindless descriptor offsets aren't bounds checked.
    * We may need to plumb this information through from turnip for correctness
    * to avoid regressing freedreno codegen.
    */
   case nir_intrinsic_load_ubo:
   case nir_intrinsic_load_ubo_vec4:
   case nir_intrinsic_image_load:
   case nir_intrinsic_image_samples_identical:
   case nir_intrinsic_bindless_image_load:
   case nir_intrinsic_load_ssbo:
   case nir_intrinsic_load_ssbo_ir3:
      nir_intrinsic_set_access(intr, nir_intrinsic_access(intr) |
                                     ACCESS_CAN_SPECULATE);
      return true;

   default:
      return false;
   }
}

bool
ir3_nir_opt_preamble(nir_shader *nir, struct ir3_shader_variant *v)
{
   unsigned max_size;
   if (v->binning_pass) {
      const struct ir3_const_state *const_state = ir3_const_state(v);
      max_size =
         const_state->allocs.consts[IR3_CONST_ALLOC_PREAMBLE].size_vec4 * 4;
   } else {
      const struct ir3_const_state *const_state = ir3_const_state(v);
      max_size = ir3_const_state_get_free_space(
                    v, const_state, v->compiler->const_upload_unit) * 4;
   }

   if (max_size == 0)
      return false;

   bool progress = nir_shader_instructions_pass(nir, set_speculate,
                                                nir_metadata_control_flow, NULL);

   nir_opt_preamble_options options = {
      .drawid_uniform = true,
      .subgroup_size_uniform = true,
      .load_workgroup_size_allowed = true,
      .def_size = def_size,
      .preamble_storage_size[nir_preamble_class_general] = max_size,
      .instr_cost_cb = instr_cost,
      .avoid_instr_cb = avoid_instr,
      .rewrite_cost_cb = rewrite_cost,
      .cb_data = v,
   };

   unsigned size = 0;
   progress |= nir_opt_preamble(nir, &options, &size);"""

    new_spec = """static inline bool
ir3_bda_preamble_enabled(void)
{
   static int enabled = -1;
   if (unlikely(enabled < 0)) {
      const char *e = getenv("TU_IR3_NO_BDA_PREAMBLE");
      enabled = (e && *e == '1') ? 0 : 1;
   }
   return enabled != 0;
}

static bool
ir3_trace_scalar(nir_def **def_io, unsigned *comp_io)
{
   nir_def *def = *def_io;
   unsigned comp = *comp_io;
   for (unsigned depth = 0; depth < 8; depth++) {
      if (nir_def_instr_type(def) != nir_instr_type_alu)
         break;
      nir_alu_instr *alu = nir_def_as_alu(def);
      if (alu->op == nir_op_mov) {
         comp = alu->src[0].swizzle[comp];
         def = alu->src[0].src.ssa;
      } else if (alu->op == nir_op_vec2 || alu->op == nir_op_vec3 ||
                 alu->op == nir_op_vec4) {
         if (comp >= nir_op_infos[alu->op].num_inputs)
            return false;
         nir_alu_src *s = &alu->src[comp];
         comp = s->swizzle[0];
         def = s->src.ssa;
      } else {
         break;
      }
   }
   *def_io = def;
   *comp_io = comp;
   return true;
}

static bool
ir3_is_push_const_scalar(nir_def *def, unsigned comp)
{
   if (!ir3_trace_scalar(&def, &comp))
      return false;
   if (nir_def_instr_type(def) != nir_instr_type_intrinsic)
      return false;
   nir_intrinsic_instr *intr = nir_def_as_intrinsic(def);
   if (intr->intrinsic == nir_intrinsic_load_const_ir3 ||
       intr->intrinsic == nir_intrinsic_load_push_constant) {
      return nir_src_is_const(intr->src[0]);
   }
   return false;
}

static bool
ir3_is_const_u32(nir_def *def, unsigned comp, uint32_t *out)
{
   if (!ir3_trace_scalar(&def, &comp))
      return false;
   if (nir_def_instr_type(def) != nir_instr_type_load_const)
      return false;
   nir_load_const_instr *lc = nir_def_as_load_const(def);
   if (lc->def.bit_size != 32 || comp >= lc->def.num_components)
      return false;
   *out = lc->value[comp].u32;
   return true;
}

static bool
ir3_is_carry_for_add(nir_def *def, unsigned comp, nir_def *lo_def, unsigned lo_comp)
{
   if (!ir3_trace_scalar(&def, &comp))
      return false;
   if (nir_def_instr_type(def) != nir_instr_type_alu)
      return false;
   nir_alu_instr *alu = nir_def_as_alu(def);
   if (alu->op == nir_op_uadd_carry)
      return true;
   if (alu->op != nir_op_b2i32)
      return false;

   nir_def *bdef = alu->src[0].src.ssa;
   unsigned bcomp = alu->src[0].swizzle[comp];
   if (!ir3_trace_scalar(&bdef, &bcomp))
      return false;
   if (nir_def_instr_type(bdef) != nir_instr_type_alu)
      return false;
   nir_alu_instr *cmp = nir_def_as_alu(bdef);
   if (cmp->op != nir_op_ult)
      return false;

   nir_def *lhs = cmp->src[0].src.ssa;
   unsigned lhs_c = cmp->src[0].swizzle[bcomp];
   if (!ir3_trace_scalar(&lhs, &lhs_c))
      return false;
   return lhs == lo_def && lhs_c == lo_comp;
}

static bool
ir3_load_global_is_contained_bda(nir_intrinsic_instr *intr)
{
   if (intr->intrinsic != nir_intrinsic_load_global_ir3)
      return false;

   enum gl_access_qualifier access = nir_intrinsic_access(intr);
   if (!(access & ACCESS_NON_WRITEABLE) || !(access & ACCESS_CAN_REORDER))
      return false;

   if (!nir_src_is_const(intr->src[1]))
      return false;
   uint32_t off = nir_src_as_uint(intr->src[1]);

   nir_def *addr = intr->src[0].ssa;
   if (nir_def_instr_type(addr) != nir_instr_type_alu)
      return false;
   nir_alu_instr *pack = nir_def_as_alu(addr);
   nir_def *lo_def = NULL, *hi_def = NULL;
   unsigned lo_comp = 0, hi_comp = 0;

   if (pack->op == nir_op_pack_64_2x32_split) {
      lo_def = pack->src[0].src.ssa;
      lo_comp = pack->src[0].swizzle[0];
      hi_def = pack->src[1].src.ssa;
      hi_comp = pack->src[1].swizzle[0];
   } else if (pack->op == nir_op_pack_64_2x32) {
      lo_def = pack->src[0].src.ssa;
      lo_comp = pack->src[0].swizzle[0];
      hi_def = pack->src[0].src.ssa;
      hi_comp = pack->src[0].swizzle[1];
   } else {
      return false;
   }

   if (!ir3_trace_scalar(&lo_def, &lo_comp) ||
       !ir3_trace_scalar(&hi_def, &hi_comp))
      return false;

   if (nir_def_instr_type(lo_def) != nir_instr_type_alu ||
       nir_def_instr_type(hi_def) != nir_instr_type_alu)
      return false;

   nir_alu_instr *lo_alu = nir_def_as_alu(lo_def);
   nir_alu_instr *hi_alu = nir_def_as_alu(hi_def);

   /* Pattern 2: Dynamic bounds-contained bcsel(inb, addr, zero_sink), where
    * ZeroAddress is a 16-byte push-constant sink.
    */
   if (lo_alu->op == nir_op_bcsel && hi_alu->op == nir_op_bcsel && off == 0) {
      nir_def *c_lo = lo_alu->src[0].src.ssa;
      unsigned c_lo_c = lo_alu->src[0].swizzle[lo_comp];
      nir_def *c_hi = hi_alu->src[0].src.ssa;
      unsigned c_hi_c = hi_alu->src[0].swizzle[hi_comp];
      if (ir3_trace_scalar(&c_lo, &c_lo_c) &&
          ir3_trace_scalar(&c_hi, &c_hi_c) &&
          c_lo == c_hi && c_lo_c == c_hi_c &&
          ir3_is_push_const_scalar(lo_alu->src[2].src.ssa,
                                   lo_alu->src[2].swizzle[lo_comp]) &&
          ir3_is_push_const_scalar(hi_alu->src[2].src.ssa,
                                   hi_alu->src[2].swizzle[hi_comp])) {
         return true;
      }
   }

   /* Pattern 1: Static slot SLOT_ADDRESS_BIAS (0x80000000 + small constant
    * field offset <= 65536) added to push-constant SlotGuestBase with 64-bit
    * carry into hi_alu.
    */
   if (off <= 65536 &&
       (lo_alu->op == nir_op_iadd || lo_alu->op == nir_op_ixor) &&
       hi_alu->op == nir_op_iadd) {
      bool lo_ok = false;
      for (unsigned i = 0; i < 2; i++) {
         uint32_t bias = 0;
         if (ir3_is_push_const_scalar(lo_alu->src[i].src.ssa,
                                      lo_alu->src[i].swizzle[lo_comp]) &&
             ir3_is_const_u32(lo_alu->src[1 - i].src.ssa,
                              lo_alu->src[1 - i].swizzle[lo_comp], &bias)) {
            if ((lo_alu->op == nir_op_iadd &&
                 bias >= 0x80000000u && bias <= 0x80010000u) ||
                (lo_alu->op == nir_op_ixor && bias == 0x80000000u)) {
               lo_ok = true;
               break;
            }
         }
      }
      if (lo_ok) {
         for (unsigned i = 0; i < 2; i++) {
            if (ir3_is_push_const_scalar(hi_alu->src[i].src.ssa,
                                         hi_alu->src[i].swizzle[hi_comp]) &&
                ir3_is_carry_for_add(hi_alu->src[1 - i].src.ssa,
                                     hi_alu->src[1 - i].swizzle[hi_comp],
                                     lo_def, lo_comp)) {
               return true;
            }
         }
      }
   }

   return false;
}

struct ir3_speculate_state {
   bool enable_bda_spec;
   bool marked_bda_spec;
};

static bool
set_speculate(nir_builder *b, nir_instr *instr, void *data)
{
   struct ir3_speculate_state *st = data;

   if (instr->type == nir_instr_type_tex) {
      nir_instr_as_tex(instr)->can_speculate = true;
      return true;
   }

   if (instr->type != nir_instr_type_intrinsic)
      return false;

   nir_intrinsic_instr *intr = nir_instr_as_intrinsic(instr);

   switch (intr->intrinsic) {
   /* These instructions go through bounds-checked hardware descriptors so
    * should be safe to speculate.
    *
    * TODO: This isn't necessarily true in Vulkan, where descriptors don't need
    * to be filled out and bindless descriptor offsets aren't bounds checked.
    * We may need to plumb this information through from turnip for correctness
    * to avoid regressing freedreno codegen.
    */
   case nir_intrinsic_load_ubo:
   case nir_intrinsic_load_ubo_vec4:
   case nir_intrinsic_image_load:
   case nir_intrinsic_image_samples_identical:
   case nir_intrinsic_bindless_image_load:
   case nir_intrinsic_load_ssbo:
   case nir_intrinsic_load_ssbo_ir3:
      nir_intrinsic_set_access(intr, nir_intrinsic_access(intr) |
                                     ACCESS_CAN_SPECULATE);
      return true;

   case nir_intrinsic_load_global_ir3:
      if (st->enable_bda_spec && ir3_load_global_is_contained_bda(intr)) {
         nir_intrinsic_set_access(intr, nir_intrinsic_access(intr) |
                                        ACCESS_CAN_SPECULATE);
         st->marked_bda_spec = true;
         return true;
      }
      return false;

   default:
      return false;
   }
}

bool
ir3_nir_opt_preamble(nir_shader *nir, struct ir3_shader_variant *v)
{
   unsigned max_size;
   if (v->binning_pass) {
      const struct ir3_const_state *const_state = ir3_const_state(v);
      max_size =
         const_state->allocs.consts[IR3_CONST_ALLOC_PREAMBLE].size_vec4 * 4;
   } else {
      const struct ir3_const_state *const_state = ir3_const_state(v);
      max_size = ir3_const_state_get_free_space(
                    v, const_state, v->compiler->const_upload_unit) * 4;
   }

   if (max_size == 0)
      return false;

   bool preexisting_spec_global = false;
   nir_foreach_function_impl(impl, nir) {
      nir_foreach_block(block, impl) {
         nir_foreach_instr(instr, block) {
            if (instr->type != nir_instr_type_intrinsic)
               continue;
            nir_intrinsic_instr *intr = nir_instr_as_intrinsic(instr);
            if (intr->intrinsic == nir_intrinsic_load_global_ir3 &&
                (nir_intrinsic_access(intr) & ACCESS_CAN_SPECULATE)) {
               preexisting_spec_global = true;
               break;
            }
         }
         if (preexisting_spec_global)
            break;
      }
      if (preexisting_spec_global)
         break;
   }

   struct ir3_speculate_state spec_state = {
      .enable_bda_spec = !preexisting_spec_global && ir3_bda_preamble_enabled(),
      .marked_bda_spec = false,
   };

   bool progress = nir_shader_instructions_pass(nir, set_speculate,
                                                nir_metadata_control_flow,
                                                &spec_state);

   struct ir3_preamble_cb_data cb_data = {
      .v = v,
      .bda_spec_active = spec_state.marked_bda_spec,
   };

   nir_opt_preamble_options options = {
      .drawid_uniform = true,
      .subgroup_size_uniform = true,
      .load_workgroup_size_allowed = true,
      .def_size = def_size,
      .preamble_storage_size[nir_preamble_class_general] = max_size,
      .instr_cost_cb = instr_cost,
      .avoid_instr_cb = avoid_instr,
      .rewrite_cost_cb = rewrite_cost,
      .cb_data = &cb_data,
   };

   unsigned size = 0;
   progress |= nir_opt_preamble(nir, &options, &size);

   /* Clear temporary BDA ACCESS_CAN_SPECULATE flags so downstream
    * ir3_nir_lower_const_global_loads (ldg.k) cannot hoist remaining global
    * loads unconditionally above enclosing uniform guards.
    */
   if (spec_state.marked_bda_spec) {
      nir_foreach_function_impl(impl, nir) {
         nir_foreach_block(block, impl) {
            nir_foreach_instr(instr, block) {
               if (instr->type != nir_instr_type_intrinsic)
                  continue;
               nir_intrinsic_instr *intr = nir_instr_as_intrinsic(instr);
               if (intr->intrinsic == nir_intrinsic_load_global_ir3) {
                  nir_intrinsic_set_access(intr, nir_intrinsic_access(intr) &
                                                 ~ACCESS_CAN_SPECULATE);
               }
            }
         }
      }
   }"""
    return replace_once(src, old_spec, new_spec, "ir3_nir_opt_preamble.c: BDA preamble speculation")


PATCHERS = {
    "src/compiler/nir/nir_opt_preamble.c": patch_nir_opt_preamble_c,
    "src/freedreno/ir3/ir3_nir_opt_preamble.c": patch_ir3_nir_opt_preamble_c,
}


def main() -> int:
    preserved: dict[str, str] = {}
    for p in sorted(OUT.glob("libvulkan_freedreno_gpu*.dylib")):
        if p.name != OUT_NAME:
            preserved[p.name] = sha256_file(p)
    for p in sorted(OUT.glob("RedwoodMetal_gpu*")):
        preserved[p.name] = sha256_file(p)
    assert "libvulkan_freedreno_gpu24.dylib" in preserved
    assert "RedwoodMetal_gpu37" in preserved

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
    run(["ninja", "-j4", "-C", str(BUILD), "src/freedreno/vulkan/libvulkan_freedreno.dylib"], use_clt=True)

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
        b"TU_IR3_NO_BDA_PREAMBLE",
        b"TU_DARWIN_NO_CACHED_COHERENT",
        b"TU_DARWIN_CS_SLICE_BUDGET",
        b"TU_DARWIN_CS_SLICE_IB_SPLIT",
        b"TU_DARWIN_SYNC_OPT",
        b"load_draw_id_offset_ir3",
    ):
        assert m in raw, f"Missing marker {m!r}"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for name, expected in preserved.items():
        got = sha256_file(OUT / name)
        assert got == expected, f"Preserved artifact modified: {name}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"SHA256 {OUT_NAME} = {sha256_file(out_dylib)} ({out_dylib.stat().st_size:,} B)", flush=True)
    print("TURNIP_GPU25_V58_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
