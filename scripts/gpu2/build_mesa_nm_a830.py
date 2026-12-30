#!/usr/bin/env python3
"""Reproducible isolated Mesa 85fda3b36405 compiler static-archive builder for NativeMetal A830.

Clones pristine `/root/hakios-nx789j/mesa-t135` into `/root/hakios-nx789j-nm/mesa-nm`
(NEVER modifies `mesa-t135`, `build-turnip-t135`, or Turnip `mesa-gpu` / `build-turnip-gpu1`)
and layers ONLY verified, generic, upstream-aligned Adreno 830 compiler optimizations:

  1. Upstream `UniXNU/NativeMetal PR #154` (`patches/gpu2/pr154-mesa-85fda-ir3-opt.patch`):
     - `ir3_compiler_nir.c`, `ir3_context.h`: `ir3_use_salu()` restricts SALU to preambles
     - `ir3_nir.c`, `ir3_nir.h`: `ir3_nir_cap_icache_loop_unroll`
     - `ir3_postsched.c`: repeat-aware step decay, live-out delay seeding, disjoint CONST_W relaxation
     - `ir3_ra.c`: WAR hazard cooldown (`war_cooldown` / `shared_war_cooldown`)
     - `ir3_rpt.c`: `coalesce_adj_rpt` + `coalesce_adj_stc` (with inline-nop preservation)
     - `ir3_sched.c`: `ir3_sched_set_tight_sy_cap`
  2. Verified Upstream Mesa + A830 `ir3` / `nir` compiler fixes:
     - `T16-3` (`ir3.h`): local atomics produce `(ss)` instead of `(sy)`, non-ALU `ldc.u` no `(ss)`
     - `T16-4` + `T26-1` (`ir3.h`, `ir3.c`, `ir3_ra.c`): Adreno 830 true 32-wave occupancy + A8XX FS wave-pair
     - `T26-3` (`ir3_a6xx.c`): unsigned 32-bit const global offset (`16f569e2`)
     - `T8` (`ir3_compiler.c`, `ir3_compiler_nir.c`, `ir3_nir_analyze_ubo_ranges.c`, `ir3_nir_imul.py`): full `umad24` lowering & hardware `mad.u24` emission (upstream `4381ad6f`)
     - `G31/v69` (`ir3_compiler_nir.c`): A830 2-component 32-bit `isam.v (u32)(xy)` -> 2x `isam.v (u32)(x)` split (restores ~206 -> ~408 GB/s TPL1 throughput; kill-switch `NM_SPLIT_ISAM_V2=0`)
     - Upstream Mesa correctness fixes: `ir3_array_to_ssa.c` (`df84ca3e`), `ir3_cf.c`, `ir3_context.c`, `ir3_merge_regs.c`, `ir3_ra_predicates.c`, `ir3_legalize.c`, `ir3_sched.c` addr0/addr1 unblock
     - Mesa MR `!44144` (`nir_lower_subgroups.c`), MR `!44365` (`nir_lower_idiv.c`/`nir.h`), MR `!44724` (`.lower_quad_vote`)
  3. Verified Generic A830 Compute NIR passes (strictly excluding Turnip BDA hacks, `G35b` double-threadsize, `G38a`):
     - `G29/v66` + `G34/v78` + `G35a`: `ir3_nir_opt_runtime_unroll` (4x unroll + safe RO_SSBO / shared-tile guard flattening + strict FP rejection)
     - `G36a`: >4 KiB shared-memory offset 4 KiB anchor reassociation
     - `G39b`: paired `(idiv, irem)` / `(udiv, umod)` quotient reuse
     - `G41a`: provably non-wrapping narrow-integer loop IV unmasking (`ir3_nir_opt_masked_iv`)

Builds ONLY the 11 static compiler archives linked by `build_nativemetal_a830.py` into
`/root/hakios-nx789j-nm/build-mesa-nm`.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
PR154_PATCH = REPO_ROOT / "patches" / "gpu2" / "pr154-mesa-85fda-ir3-opt.patch"
EXPORTED_PATCH = REPO_ROOT / "patches" / "gpu2" / "nm-a830-mesa-85fda-opt.patch"

MESA_TARGETS = (
    "src/freedreno/ir3/libfreedreno_ir3.a",
    "src/freedreno/isa/libir3encode.a",
    "src/freedreno/isa/libir3decode.a",
    "src/freedreno/common/libfreedreno_common.a",
    "src/compiler/nir/libnir.a",
    "src/compiler/isaspec/libisaspec.a",
    "src/compiler/libcompiler.a",
    "src/util/libmesa_util.a",
    "src/c11/impl/libmesa_util_c11.a",
    "src/util/libmesa_util_simd.a",
    "src/util/blake3/libblake3.a",
)

REMOTE_PATCHER_PY = r'''
import pathlib
import subprocess
import sys

MESA_T135 = pathlib.Path("/root/hakios-nx789j/mesa-t135")
MESA_GPU = pathlib.Path("/root/hakios-nx789j-gpu/mesa-gpu")
MESA_NM = pathlib.Path("/root/hakios-nx789j-nm/mesa-nm")
PR154 = pathlib.Path("/root/hakios-nx789j-nm/pr154-mesa-85fda-ir3-opt.patch")

def replace_once(text: str, old: str, new: str, label: str) -> str:
    n = text.count(old)
    if n != 1:
        raise RuntimeError(f"{label}: expected 1 match, got {n}")
    return text.replace(old, new, 1)

def run(cmd, cwd=None):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, check=True)

# 1. Apply upstream PR #154 verbatim first
run(["git", "apply", "--whitespace=nowarn", str(PR154)], cwd=MESA_NM)

# 2. Copy self-contained clean upstream/A830 files verbatim from verified mesa-gpu
for rel in (
    "src/freedreno/ir3/ir3.h",
    "src/freedreno/ir3/ir3.c",
    "src/freedreno/ir3/ir3_a6xx.c",
    "src/freedreno/ir3/ir3_array_to_ssa.c",
    "src/freedreno/ir3/ir3_cf.c",
    "src/freedreno/ir3/ir3_compiler.c",
    "src/freedreno/ir3/ir3_context.c",
    "src/freedreno/ir3/ir3_legalize.c",
    "src/freedreno/ir3/ir3_merge_regs.c",
    "src/freedreno/ir3/ir3_nir_imul.py",
    "src/freedreno/ir3/ir3_ra_predicates.c",
    "src/compiler/nir/nir_lower_subgroups.c",
    "src/compiler/nir/nir_lower_idiv.c",
    "src/compiler/nir/nir.h",
):
    src_data = (MESA_GPU / rel).read_bytes()
    (MESA_NM / rel).write_bytes(src_data)
    print(f"[copy] {rel} ({len(src_data)} B)")

# 2a. Patch ir3_nir_analyze_ubo_ranges.c for T8 umad24 (keep instr_is_load_const static)
ubo_c = (MESA_NM / "src/freedreno/ir3/ir3_nir_analyze_ubo_ranges.c").read_text("utf-8")
ubo_c = replace_once(
    ubo_c,
    """   if (alu->op == nir_op_imad24_ir3) {
      /* This case is slightly more complicated as we need to
       * replace the imad24_ir3 with an imul24:
       */
      if (!nir_src_is_const(alu->src[2].src))
         return;

      *offp += nir_src_as_uint(alu->src[2].src);
      *srcp = nir_imul24(b, nir_ssa_for_alu_src(b, alu, 0),
                         nir_ssa_for_alu_src(b, alu, 1));

      return;
   }""",
    """   if (alu->op == nir_op_imad24_ir3 || alu->op == nir_op_umad24) {
      /* This case is slightly more complicated as we need to
       * replace the imad24_ir3/umad24 with an imul24/umul24:
       */
      if (!nir_src_is_const(alu->src[2].src))
         return;

      *offp += nir_src_as_uint(alu->src[2].src);
      if (alu->op == nir_op_imad24_ir3) {
         *srcp = nir_imul24(b, nir_ssa_for_alu_src(b, alu, 0),
                            nir_ssa_for_alu_src(b, alu, 1));
      } else {
         *srcp = nir_umul24(b, nir_ssa_for_alu_src(b, alu, 0),
                            nir_ssa_for_alu_src(b, alu, 1));
      }

      return;
   }""",
    "ir3_nir_analyze_ubo_ranges.c T8 umad24",
)
(MESA_NM / "src/freedreno/ir3/ir3_nir_analyze_ubo_ranges.c").write_text(ubo_c, "utf-8", newline="\n")

# 2c. Layer T8 umad24 + G31/v69 A830 2-comp isam.v (u32)(xy) split onto PR#154-patched ir3_compiler_nir.c
cnir = (MESA_NM / "src/freedreno/ir3/ir3_compiler_nir.c").read_text("utf-8")
cnir = replace_once(
    cnir,
    """      } else {
         dst = ir3_MAD_S24_rpt(b, dst_sz, src[0], 0, src[1], 0, src[2], 0);
      }
      break;
   case nir_op_imul:""",
    """      } else {
         dst = ir3_MAD_S24_rpt(b, dst_sz, src[0], 0, src[1], 0, src[2], 0);
      }
      break;
   case nir_op_umad24:
      if (use_shared) {
         dst = ir3_ADD_U_rpt(b, dst_sz,
                             ir3_MUL_U24_rpt(b, dst_sz, src[0], 0, src[1], 0),
                             0, src[2], 0);
      } else {
         dst = ir3_MAD_U24_rpt(b, dst_sz, src[0], 0, src[1], 0, src[2], 0);
      }
      break;
   case nir_op_imul:""",
    "ir3_compiler_nir.c T8 umad24",
)
cnir = replace_once(
    cnir,
    """static void
emit_readonly_load_uav(struct ir3_context *ctx,
                       nir_intrinsic_instr *intr,
                       nir_src *index,
                       struct ir3_instruction *coords,
                       unsigned imm_offset,
                       bool uav_load,
                       struct ir3_instruction **dst)
{
   struct ir3_builder *b = &ctx->build;
   struct tex_src_info info = get_image_ssbo_samp_tex_src(ctx, index, false);""",
    """/* G31/v69: Adreno 830 (gen >= 8) silicon quirk -- 2-component 32-bit
 * `isam.v (u32)(xy)` consumes the full 4-component TPL1 cycle budget
 * (~206 GB/s vs ~408 GB/s for `(x)` and `(xyzw)`). Splitting 2-component
 * 32-bit `isam.v` into two 1-component `isam.v (u32)(x)` loads at
 * `imm_offset` and `imm_offset + 1` restores full ~400 GB/s TPL1 throughput
 * with zero extra address ALU and preserves NIR 4x runtime unrolling.
 *
 * Kill-switch: NM_SPLIT_ISAM_V2=0 (or TU_SPLIT_ISAM_V2=0).
 */
static bool
ir3_split_isam_v2_enabled(void)
{
   static int cached = -1;
   int v = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
   if (v < 0) {
      const char *env = getenv("NM_SPLIT_ISAM_V2");
      if (!env || !*env) env = getenv("TU_SPLIT_ISAM_V2");
      v = (env && env[0] == '0' && env[1] == '\\0') ? 0 : 1;
      __atomic_store_n(&cached, v, __ATOMIC_RELEASE);
   }
   return v != 0;
}

static void
emit_readonly_load_uav(struct ir3_context *ctx,
                       nir_intrinsic_instr *intr,
                       nir_src *index,
                       struct ir3_instruction *coords,
                       unsigned imm_offset,
                       bool uav_load,
                       struct ir3_instruction **dst)
{
   struct ir3_builder *b = &ctx->build;
   unsigned num_components_early = intr->def.num_components;

   if (ctx->compiler->info->props.has_isam_v && !uav_load &&
       ctx->compiler->gen >= 8 &&
       intr->def.bit_size == 32 && num_components_early == 2 &&
       imm_offset < 255 &&
       ir3_split_isam_v2_enabled()) {
      for (unsigned c = 0; c < 2; c++) {
         struct tex_src_info info_c = get_image_ssbo_samp_tex_src(ctx, index, false);
         unsigned off_c = imm_offset + c;
         struct ir3_instruction *src1_c = create_immed(b, off_c);
         struct ir3_instruction *sam_c =
            emit_sam(ctx, OPC_ISAM, info_c, TYPE_U32, MASK(1), coords, src1_c);

         ir3_handle_nonuniform(sam_c, intr);

         sam_c->barrier_class = IR3_BARRIER_BUFFER_R;
         sam_c->barrier_conflict = IR3_BARRIER_BUFFER_W;
         sam_c->flags |= (IR3_INSTR_V | IR3_INSTR_INV_1D);
         if (off_c) {
            sam_c->flags |= IR3_INSTR_IMM_OFFSET;
         }
         ir3_split_dest(b, &dst[c], sam_c, 0, 1);
      }
      return;
   }

   struct tex_src_info info = get_image_ssbo_samp_tex_src(ctx, index, false);""",
    "ir3_compiler_nir.c G31/v69 split isam.v2",
)
(MESA_NM / "src/freedreno/ir3/ir3_compiler_nir.c").write_text(cnir, "utf-8", newline="\n")

# 2b. Allow NM_IR3_A830_MAX_WAVES as primary env override alongside TU_IR3_A830_MAX_WAVES in ir3.c
ir3_c = (MESA_NM / "src/freedreno/ir3/ir3.c").read_text("utf-8")
ir3_c = replace_once(
    ir3_c,
    '      const char *e = getenv("TU_IR3_A830_MAX_WAVES");',
    '      const char *e = getenv("NM_IR3_A830_MAX_WAVES");\n'
    '      if (!e || !*e) e = getenv("TU_IR3_A830_MAX_WAVES");',
    "ir3.c NM_IR3_A830_MAX_WAVES",
)
(MESA_NM / "src/freedreno/ir3/ir3.c").write_text(ir3_c, "utf-8", newline="\n")

# 3. Layer T16-4 + T26-1 onto PR#154-patched ir3_ra.c (non-overlapping regions)
ir3_ra = (MESA_NM / "src/freedreno/ir3/ir3_ra.c").read_text("utf-8")
ir3_ra = replace_once(
    ir3_ra,
    """   unsigned reg_dependent_max_waves = ir3_get_reg_dependent_max_waves(
      v->compiler, reg_count, double_threadsize);""",
    """   unsigned reg_dependent_max_waves = ir3_get_reg_dependent_max_waves(
      v->compiler, v->type, reg_count, double_threadsize);""",
    "ir3_ra.c stage param 1",
)
ir3_ra = replace_once(
    ir3_ra,
    """          ir3_get_reg_dependent_max_waves(v->compiler, target,
                                          double_threadsize) >= target_waves)""",
    """          ir3_get_reg_dependent_max_waves(v->compiler, v->type, target,
                                          double_threadsize) >= target_waves)""",
    "ir3_ra.c stage param 2",
)
ir3_ra = replace_once(
    ir3_ra,
    """   /* Account for the base register, which needs to be available everywhere. */
   limit->full += 2;

   ralloc_free(ctx);""",
    """   /* Account for the base register, which needs to be available everywhere. */
   limit->full += 2;

   /* Upstream Mesa 93cf589e / T16-4: round full register footprint to vec4 units. */
   limit->full = ALIGN_POT(limit->full, 2 * 4);

   ralloc_free(ctx);""",
    "ir3_ra.c T16-4 align",
)
ir3_ra = replace_once(
    ir3_ra,
    """   ctx->full.size = calc_target_full_pressure(v, max_pressure.full);
   assert(ctx->full.size <= RA_FULL_SIZE);
   d("full size: %u", ctx->full.size);""",
    """   ctx->full.size = calc_target_full_pressure(v, max_pressure.full);
   assert(ctx->full.size <= RA_FULL_SIZE);
   assert(ctx->full.size >= max_pressure.full);
   d("full size: %u", ctx->full.size);""",
    "ir3_ra.c T16-4 assert",
)
(MESA_NM / "src/freedreno/ir3/ir3_ra.c").write_text(ir3_ra, "utf-8", newline="\n")

# 4. Layer upstream ir3_sched.c addr0/addr1 unblock onto PR#154-patched ir3_sched.c
sched_gpu = (MESA_GPU / "src/freedreno/ir3/ir3_sched.c").read_text("utf-8")
sched_gpu = replace_once(
    sched_gpu,
    """#include "ir3.h"
#include "ir3_compiler.h"
""",
    """#include "ir3.h"
#include "ir3_compiler.h"

static _Thread_local int ir3_tight_sy_cap = 0;

void ir3_sched_set_tight_sy_cap(int cap);
void ir3_sched_set_tight_sy_cap(int cap)
{
   ir3_tight_sy_cap = (cap > 0) ? cap : 0;
}
""",
    "ir3_sched.c PR#154 tight_sy_cap decl",
)
sched_gpu = replace_once(
    sched_gpu,
    "   if (ctx->sy_index - ctx->first_outstanding_sy_index >= 8 && is_sy_producer(instr))",
    "   int sy_cap = (ir3_tight_sy_cap > 0) ? ir3_tight_sy_cap : 8;\n"
    "   if (ctx->sy_index - ctx->first_outstanding_sy_index >= sy_cap && is_sy_producer(instr))",
    "ir3_sched.c PR#154 tight_sy_cap use",
)
(MESA_NM / "src/freedreno/ir3/ir3_sched.c").write_text(sched_gpu, "utf-8", newline="\n")

# 5. Layer clean generic A830 Compute NIR passes (G36a, G41a, G39b, MR !44365, MR !44724,
#    G29/v66 + G34/v78 + G35a) onto PR#154-patched ir3_nir.c (EXCLUDING G35b, G38a, lower_draw_id!)
gpu_nir = (MESA_GPU / "src/freedreno/ir3/ir3_nir.c").read_text("utf-8")
nm_nir = (MESA_NM / "src/freedreno/ir3/ir3_nir.c").read_text("utf-8")

# Extract Block A: G36a/G41a/G39b helper functions from mesa-gpu
a_start = gpu_nir.index("/* G36a/v80: Reassociate >4 KiB compute shared-memory offsets")
a_end = gpu_nir.index("\nbool\nir3_optimize_loop(", a_start)
block_a = gpu_nir[a_start:a_end]
# Remove G39a ir3_cs_no_spec_sfu_enabled (unused since we keep expensive_alu_ok=true)
g39a_start = block_a.index("/* G39a: Opt-in compute-shader")
g39a_end = block_a.index("/* G39b: Reuse quotient")
block_a = block_a[:g39a_start] + block_a[g39a_end:]

# Extract Block B: G29/v66 + G34/v78 + G35a ir3_nir_opt_runtime_unroll from mesa-gpu (skip lower_draw_id!)
b_start = gpu_nir.index("/* G29/v66: Runtime 4x loop unrolling")
b_end = gpu_nir.index("\nvoid\nir3_nir_lower_variant(", b_start)
block_b = gpu_nir[b_start:b_end]
# Support NM_RUNTIME_UNROLL kill-switch alongside TU_RUNTIME_UNROLL
block_b = replace_once(
    block_b,
    '      const char *env = getenv("TU_RUNTIME_UNROLL");',
    '      const char *env = getenv("NM_RUNTIME_UNROLL");\n'
    '      if (!env || !*env) env = getenv("TU_RUNTIME_UNROLL");',
    "ir3_nir.c NM_RUNTIME_UNROLL",
)

# Batch 2b: Upgrade ir3_nir_opt_runtime_unroll (v2):
#   (1a) Support bounded runtime loop-invariant SSA stride (1 <= step <= 1024, guarded
#        in preheader by `ult(step - 1, 1024)`) -> unlocks 4x unrolling for GB7/GB5 particle!
#   (1b) Add SHAPE_BOT_LATCH (`[header_blk(body + exit_cmp), exit_if(break), back_blk(pure ALU step)]`)
#        supporting both `ieq` (step==1) and `ige/uge/ilt/ult` -> unlocks 4x unrolling for
#        GB5 convolve_1d_horizontal/vertical, stereo_compute_disparity, and GB7 convolve_horizontal/vertical!
#   (1c) Allow a single `shared_atomic` (without `load_shared`, skip_rem=false) in compact
#        SHAPE_BOT_STRAIGHT loops -> unlocks 4x unrolling for GB5 histogram!
block_b = replace_once(
    block_b,
    """static bool
ir3_ru_instr_allowed_in_unroll_body(const nir_instr *instr,
                                    unsigned *mem_load_count)
{
   switch (instr->type) {
   case nir_instr_type_alu:
   case nir_instr_type_load_const:
   case nir_instr_type_undef:
   case nir_instr_type_phi:
      return true;
   case nir_instr_type_tex:
      (*mem_load_count)++;
      return true;
   case nir_instr_type_intrinsic: {
      const nir_intrinsic_instr *intr = nir_instr_as_intrinsic(instr);
      switch (intr->intrinsic) {
      case nir_intrinsic_load_const_ir3:
      case nir_intrinsic_load_ubo:
      case nir_intrinsic_load_ubo_vec4:
      case nir_intrinsic_load_push_constant:
      case nir_intrinsic_load_shared:
      case nir_intrinsic_load_local_invocation_id:
      case nir_intrinsic_load_local_invocation_index:
      case nir_intrinsic_load_workgroup_id:
      case nir_intrinsic_load_num_workgroups:
      case nir_intrinsic_load_workgroup_size:
      case nir_intrinsic_load_global_invocation_id:
      case nir_intrinsic_load_subgroup_invocation:
      case nir_intrinsic_load_subgroup_size:
      case nir_intrinsic_load_kernel_input:
      case nir_intrinsic_bindless_resource_ir3:
         return true;
      case nir_intrinsic_load_global_ir3:
      case nir_intrinsic_load_global:
      case nir_intrinsic_load_global_constant:
      case nir_intrinsic_load_ssbo:
      case nir_intrinsic_load_ssbo_ir3:
      case nir_intrinsic_image_load:
      case nir_intrinsic_bindless_image_load:
         (*mem_load_count)++;
         return true;
      default:
         /* Reject stores, atomics, barriers, demotes, calls, etc. */
         return false;
      }
   }
   default:
      return false;
   }
}""",
    """static bool
ir3_ru_instr_allowed_in_unroll_body(const nir_instr *instr,
                                    unsigned *mem_load_count,
                                    unsigned *shared_atomic_count,
                                    bool *has_load_shared)
{
   switch (instr->type) {
   case nir_instr_type_alu:
   case nir_instr_type_load_const:
   case nir_instr_type_undef:
   case nir_instr_type_phi:
      return true;
   case nir_instr_type_tex:
      (*mem_load_count)++;
      return true;
   case nir_instr_type_intrinsic: {
      const nir_intrinsic_instr *intr = nir_instr_as_intrinsic(instr);
      switch (intr->intrinsic) {
      case nir_intrinsic_load_shared:
         if (has_load_shared)
            *has_load_shared = true;
         return true;
      case nir_intrinsic_load_const_ir3:
      case nir_intrinsic_load_ubo:
      case nir_intrinsic_load_ubo_vec4:
      case nir_intrinsic_load_push_constant:
      case nir_intrinsic_load_local_invocation_id:
      case nir_intrinsic_load_local_invocation_index:
      case nir_intrinsic_load_workgroup_id:
      case nir_intrinsic_load_num_workgroups:
      case nir_intrinsic_load_workgroup_size:
      case nir_intrinsic_load_global_invocation_id:
      case nir_intrinsic_load_subgroup_invocation:
      case nir_intrinsic_load_subgroup_size:
      case nir_intrinsic_load_kernel_input:
      case nir_intrinsic_bindless_resource_ir3:
         return true;
      case nir_intrinsic_load_global_ir3:
      case nir_intrinsic_load_global:
      case nir_intrinsic_load_global_constant:
      case nir_intrinsic_load_ssbo:
      case nir_intrinsic_load_ssbo_ir3:
      case nir_intrinsic_image_load:
      case nir_intrinsic_bindless_image_load:
         (*mem_load_count)++;
         return true;
      case nir_intrinsic_shared_atomic:
      case nir_intrinsic_shared_atomic_swap:
         if (shared_atomic_count) {
            (*shared_atomic_count)++;
            return true;
         }
         return false;
      default:
         /* Reject stores, global/ssbo atomics, barriers, demotes, calls, etc. */
         return false;
      }
   }
   default:
      return false;
   }
}

static bool
ir3_ru_block_is_pure_alu_latch(const nir_block *blk)
{
   bool any = false;
   nir_foreach_instr(instr, blk) {
      switch (instr->type) {
      case nir_instr_type_alu:
      case nir_instr_type_load_const:
      case nir_instr_type_undef:
         any = true;
         break;
      default:
         return false;
      }
   }
   return any;
}""",
    "ir3_nir.c batch2b unroll body + pure alu latch",
)

block_b = replace_once(
    block_b,
    "      if (!ir3_ru_instr_allowed_in_unroll_body(instr, &dummy_loads))",
    "      if (!ir3_ru_instr_allowed_in_unroll_body(instr, &dummy_loads, NULL, NULL))",
    "ir3_nir.c batch2b flatten dummy_loads call",
)

block_b = replace_once(
    block_b,
    """static bool
ir3_ru_match_iv_step_comp(const nir_def *back_val, const nir_def *iv_phi,
                          unsigned comp, uint32_t *out_step,
                          nir_def **out_iv_next_scalar)
{
   const nir_def *cand = back_val;
   if (iv_phi->num_components > 1) {
      if (nir_def_instr(back_val)->type != nir_instr_type_alu)
         return false;
      const nir_alu_instr *vec = nir_instr_as_alu(nir_def_instr(back_val));
      if (!nir_op_is_vec(vec->op) || comp >= nir_op_infos[vec->op].num_inputs)
         return false;
      if (vec->src[comp].swizzle[0] != 0)
         return false;
      cand = vec->src[comp].src.ssa;
   }
   if (nir_def_instr(cand)->type != nir_instr_type_alu)
      return false;
   const nir_alu_instr *alu = nir_instr_as_alu(nir_def_instr(cand));
   if (alu->op != nir_op_iadd || alu->def.bit_size != 32 || alu->def.num_components != 1)
      return false;
   nir_def *other = NULL;
   uint8_t other_swiz = 0;
   if (alu->src[0].src.ssa == iv_phi && alu->src[0].swizzle[0] == comp) {
      other = alu->src[1].src.ssa;
      other_swiz = alu->src[1].swizzle[0];
   } else if (alu->src[1].src.ssa == iv_phi && alu->src[1].swizzle[0] == comp) {
      other = alu->src[0].src.ssa;
      other_swiz = alu->src[0].swizzle[0];
   } else {
      return false;
   }
   if (nir_def_instr(other)->type != nir_instr_type_load_const)
      return false;
   uint32_t step = nir_instr_as_load_const(nir_def_instr(other))->value[other_swiz].u32;
   if (step == 0 || step > 1024)
      return false;
   *out_step = step;
   *out_iv_next_scalar = (nir_def *)cand;
   return true;
}""",
    """static bool
ir3_ru_match_iv_step_comp(const nir_def *back_val, const nir_def *iv_phi,
                          unsigned comp, const nir_loop *loop,
                          uint32_t *out_step, nir_def **out_step_def,
                          uint8_t *out_step_swiz,
                          nir_def **out_iv_next_scalar)
{
   const nir_def *cand = back_val;
   if (iv_phi->num_components > 1) {
      if (nir_def_instr(back_val)->type != nir_instr_type_alu)
         return false;
      const nir_alu_instr *vec = nir_instr_as_alu(nir_def_instr(back_val));
      if (!nir_op_is_vec(vec->op) || comp >= nir_op_infos[vec->op].num_inputs)
         return false;
      if (vec->src[comp].swizzle[0] != 0)
         return false;
      cand = vec->src[comp].src.ssa;
   }
   if (nir_def_instr(cand)->type != nir_instr_type_alu)
      return false;
   const nir_alu_instr *alu = nir_instr_as_alu(nir_def_instr(cand));
   if (alu->op != nir_op_iadd || alu->def.bit_size != 32 || alu->def.num_components != 1)
      return false;
   nir_def *other = NULL;
   uint8_t other_swiz = 0;
   if (alu->src[0].src.ssa == iv_phi && alu->src[0].swizzle[0] == comp) {
      other = alu->src[1].src.ssa;
      other_swiz = alu->src[1].swizzle[0];
   } else if (alu->src[1].src.ssa == iv_phi && alu->src[1].swizzle[0] == comp) {
      other = alu->src[0].src.ssa;
      other_swiz = alu->src[0].swizzle[0];
   } else {
      return false;
   }
   if (nir_def_instr(other)->type == nir_instr_type_load_const) {
      uint32_t step = nir_instr_as_load_const(nir_def_instr(other))->value[other_swiz].u32;
      if (step == 0 || step > 1024)
         return false;
      *out_step = step;
      *out_step_def = NULL;
      *out_step_swiz = 0;
      *out_iv_next_scalar = (nir_def *)cand;
      return true;
   }
   /* Runtime loop-invariant 32-bit stride (e.g. dispatch_threads_per_threadgroup
    * in GB5/GB7 particle physics); bounded to [1, 1024] in preheader before entering 4x loop. */
   if (other->bit_size != 32 || other_swiz >= other->num_components ||
       !ir3_ru_def_outside_loop(other, loop))
      return false;
   *out_step = 0;
   *out_step_def = other;
   *out_step_swiz = other_swiz;
   *out_iv_next_scalar = (nir_def *)cand;
   return true;
}""",
    "ir3_nir.c batch2b runtime step matcher",
)

block_b = replace_once(
    block_b,
    """static void
ir3_ru_build_limit4(nir_builder *b, const ir3_ru_cmp_info *ci,
                    nir_def *iv_init, uint32_t step, bool skip_rem,
                    nir_def **out_limit4, nir_def **out_enter)
{
   uint32_t s4 = 4u * step;
   nir_def *lim = ci->limit->num_components > 1
                     ? nir_channel(b, ci->limit, ci->limit_swizzle)
                     : ci->limit;
   if (ci->is_eq) {
      /* step == 1, bottom-tested ieq(i+1, lim): exact remaining iterations = (uint32_t)(lim - iv).
       * With skip_rem=true, enter 4x when rem >= 4 (so 4, 8, 12... skip scalar remainder completely!).
       * Without skip_rem, enter 4x when rem >= 5 so bottom-tested scalar remainder always runs >= 1 iter. */
      uint32_t min_rem = skip_rem ? 4u : 5u;
      nir_def *rem0 = nir_isub(b, lim, iv_init);
      *out_limit4 = lim;
      *out_enter = nir_iand(b, nir_uge_imm(b, rem0, min_rem),
                               nir_ult_imm(b, rem0, 0x80000000u));
      return;
   }
   if (!ci->is_signed) {
      nir_def *has4 = nir_uge_imm(b, lim, s4);
      nir_def *lim4 = nir_bcsel(b, has4, nir_iadd_imm(b, lim, -(int32_t)s4),
                                nir_imm_int(b, 0));
      *out_limit4 = lim4;
      if (!ci->is_inclusive)
         *out_enter = nir_ult(b, iv_init, lim4);
      else
         *out_enter = nir_iand(b, has4, nir_uge(b, lim4, iv_init));
   } else {
      int32_t min_ok = (int32_t)(0x80000000u + s4);
      nir_def *has4 = nir_ige_imm(b, lim, min_ok);
      nir_def *lim4 = nir_bcsel(b, has4, nir_iadd_imm(b, lim, -(int32_t)s4),
                                nir_imm_int(b, (int32_t)0x80000000u));
      *out_limit4 = lim4;
      if (!ci->is_inclusive)
         *out_enter = nir_ilt(b, iv_init, lim4);
      else
         *out_enter = nir_iand(b, has4, nir_ige(b, lim4, iv_init));
   }
}

static nir_def *
ir3_ru_build_exit4(nir_builder *b, const ir3_ru_cmp_info *ci,
                   nir_def *iv_next, nir_def *limit4, bool skip_rem)
{
   if (ci->is_eq) {
      uint32_t min_rem = skip_rem ? 4u : 5u;
      nir_def *rem = nir_isub(b, limit4, iv_next);
      return nir_ult_imm(b, rem, min_rem);
   }
   if (!ci->is_signed)
      return ci->is_inclusive ? nir_ult(b, limit4, iv_next) : nir_uge(b, iv_next, limit4);
   else
      return ci->is_inclusive ? nir_ilt(b, limit4, iv_next) : nir_ige(b, iv_next, limit4);
}""",
    """static void
ir3_ru_build_limit4(nir_builder *b, const ir3_ru_cmp_info *ci,
                    nir_def *iv_init, uint32_t step, nir_def *step_def,
                    bool skip_rem, bool is_bot_latch,
                    nir_def **out_limit4, nir_def **out_enter)
{
   nir_def *lim = ci->limit->num_components > 1
                     ? nir_channel(b, ci->limit, ci->limit_swizzle)
                     : ci->limit;
   if (ci->is_eq) {
      /* step == 1:
       * - SHAPE_BOT_STRAIGHT ieq(i+1, lim): exact remaining iterations = (uint32_t)(lim - iv).
       *   skip_rem=true -> enter when rem >= 4; skip_rem=false -> rem >= 5.
       * - SHAPE_BOT_LATCH ieq(i, lim): executes `i` then breaks when `i == lim`, so remaining
       *   iterations = (uint32_t)(lim - iv) + 1; rem >= 4 leaves >= 1 iter for scalar remainder! */
      uint32_t min_rem = (skip_rem || is_bot_latch) ? 4u : 5u;
      nir_def *rem0 = nir_isub(b, lim, iv_init);
      *out_limit4 = lim;
      *out_enter = nir_iand(b, nir_uge_imm(b, rem0, min_rem),
                               nir_ult_imm(b, rem0, 0x80000000u));
      return;
   }
   /* For SHAPE_BOT_LATCH, exit_if checks `iv_phi >= lim` (or `> lim`) AFTER executing the body,
    * so `iv <= lim - 4*step` guarantees all 4 iterations satisfy `iv_j < lim` (none break) and
    * leaves `cur_iv <= lim` (>= 1 iteration left for untouched scalar remainder). */
   bool eff_inclusive = ci->is_inclusive || is_bot_latch;
   if (step_def != NULL) {
      nir_def *step_ok = nir_ult_imm(b, nir_iadd_imm(b, step_def, -1), 1024u);
      nir_def *s4_def = nir_ishl_imm(b, step_def, 2);
      if (!ci->is_signed) {
         nir_def *has4 = nir_iand(b, step_ok, nir_uge(b, lim, s4_def));
         nir_def *lim4 = nir_bcsel(b, has4, nir_isub(b, lim, s4_def),
                                   nir_imm_int(b, 0));
         *out_limit4 = lim4;
         if (!eff_inclusive)
            *out_enter = nir_iand(b, has4, nir_ult(b, iv_init, lim4));
         else
            *out_enter = nir_iand(b, has4, nir_uge(b, lim4, iv_init));
      } else {
         nir_def *min_ok = nir_iadd_imm(b, s4_def, (int32_t)0x80000000u);
         nir_def *has4 = nir_iand(b, step_ok, nir_ige(b, lim, min_ok));
         nir_def *lim4 = nir_bcsel(b, has4, nir_isub(b, lim, s4_def),
                                   nir_imm_int(b, (int32_t)0x80000000u));
         *out_limit4 = lim4;
         if (!eff_inclusive)
            *out_enter = nir_iand(b, has4, nir_ilt(b, iv_init, lim4));
         else
            *out_enter = nir_iand(b, has4, nir_ige(b, lim4, iv_init));
      }
      return;
   }
   uint32_t s4 = 4u * step;
   if (!ci->is_signed) {
      nir_def *has4 = nir_uge_imm(b, lim, s4);
      nir_def *lim4 = nir_bcsel(b, has4, nir_iadd_imm(b, lim, -(int32_t)s4),
                                nir_imm_int(b, 0));
      *out_limit4 = lim4;
      if (!eff_inclusive)
         *out_enter = nir_ult(b, iv_init, lim4);
      else
         *out_enter = nir_iand(b, has4, nir_uge(b, lim4, iv_init));
   } else {
      int32_t min_ok = (int32_t)(0x80000000u + s4);
      nir_def *has4 = nir_ige_imm(b, lim, min_ok);
      nir_def *lim4 = nir_bcsel(b, has4, nir_iadd_imm(b, lim, -(int32_t)s4),
                                nir_imm_int(b, (int32_t)0x80000000u));
      *out_limit4 = lim4;
      if (!eff_inclusive)
         *out_enter = nir_ilt(b, iv_init, lim4);
      else
         *out_enter = nir_iand(b, has4, nir_ige(b, lim4, iv_init));
   }
}

static nir_def *
ir3_ru_build_exit4(nir_builder *b, const ir3_ru_cmp_info *ci,
                   nir_def *iv_next, nir_def *limit4, bool skip_rem,
                   bool is_bot_latch)
{
   if (ci->is_eq) {
      uint32_t min_rem = (skip_rem || is_bot_latch) ? 4u : 5u;
      nir_def *rem = nir_isub(b, limit4, iv_next);
      return nir_ult_imm(b, rem, min_rem);
   }
   bool eff_inclusive = ci->is_inclusive || is_bot_latch;
   if (!ci->is_signed)
      return eff_inclusive ? nir_ult(b, limit4, iv_next) : nir_uge(b, iv_next, limit4);
   else
      return eff_inclusive ? nir_ilt(b, limit4, iv_next) : nir_ige(b, iv_next, limit4);
}""",
    "ir3_nir.c batch2b limit4 + exit4",
)

block_b = replace_once(
    block_b,
    """   enum {
      SHAPE_BOT_STRAIGHT = 1,
      SHAPE_BOT_IF = 2,
      SHAPE_TOP_STRAIGHT = 3,
      SHAPE_TOP_IF = 4,
   };
   int shape = 0;
   nir_block *header_blk = NULL;
   nir_block *prefix_blk = NULL;
   nir_if *body_if = NULL;
   nir_block *body_then = NULL;
   nir_block *body_else = NULL;
   nir_block *latch_blk = NULL;
   nir_if *exit_if = NULL;
   nir_block *back_blk = NULL;
   bool break_in_then = false;

   if (nn == 3 &&
       nodes[0]->type == nir_cf_node_block &&
       nodes[1]->type == nir_cf_node_if &&
       nodes[2]->type == nir_cf_node_block) {
      header_blk = nir_cf_node_as_block(nodes[0]);
      exit_if = nir_cf_node_as_if(nodes[1]);
      back_blk = nir_cf_node_as_block(nodes[2]);
      if (!ir3_ru_is_break_if(exit_if, &break_in_then))
         return false;
      if (ir3_ru_block_is_empty(back_blk)) {
         shape = SHAPE_BOT_STRAIGHT;
         latch_blk = header_blk;
      } else {
         shape = SHAPE_TOP_STRAIGHT;
         latch_blk = back_blk;
      }
   }""",
    """   enum {
      SHAPE_BOT_STRAIGHT = 1,
      SHAPE_BOT_IF = 2,
      SHAPE_TOP_STRAIGHT = 3,
      SHAPE_TOP_IF = 4,
      SHAPE_BOT_LATCH = 5,
   };
   int shape = 0;
   nir_block *header_blk = NULL;
   nir_block *prefix_blk = NULL;
   nir_if *body_if = NULL;
   nir_block *body_then = NULL;
   nir_block *body_else = NULL;
   nir_block *latch_blk = NULL;
   nir_if *exit_if = NULL;
   nir_block *back_blk = NULL;
   bool break_in_then = false;

   if (nn == 3 &&
       nodes[0]->type == nir_cf_node_block &&
       nodes[1]->type == nir_cf_node_if &&
       nodes[2]->type == nir_cf_node_block) {
      header_blk = nir_cf_node_as_block(nodes[0]);
      exit_if = nir_cf_node_as_if(nodes[1]);
      back_blk = nir_cf_node_as_block(nodes[2]);
      if (!ir3_ru_is_break_if(exit_if, &break_in_then))
         return false;
      if (ir3_ru_block_is_empty(back_blk)) {
         shape = SHAPE_BOT_STRAIGHT;
         latch_blk = header_blk;
      } else if (ir3_ru_block_is_pure_alu_latch(back_blk)) {
         shape = SHAPE_BOT_LATCH;
         latch_blk = back_blk;
      } else {
         shape = SHAPE_TOP_STRAIGHT;
         latch_blk = back_blk;
      }
   }""",
    "ir3_nir.c batch2b SHAPE_BOT_LATCH detect",
)

block_b = replace_once(
    block_b,
    """   int iv_idx = -1;
   unsigned iv_comp = 0;
   uint32_t step = 0;
   nir_def *iv_next_scalar = NULL;
   ir3_ru_cmp_info cmp_info;
   memset(&cmp_info, 0, sizeof(cmp_info));

   bool top_break = (shape == SHAPE_TOP_STRAIGHT || shape == SHAPE_TOP_IF);
   bool allow_eq = (shape == SHAPE_BOT_STRAIGHT);
   for (unsigned k = 0; k < num_phis && iv_idx < 0; k++) {
      if (phis[k]->def.bit_size != 32)
         continue;
      unsigned ncomp = phis[k]->def.num_components;
      if (ncomp > 4)
         continue;
      if (ncomp > 1 && shape != SHAPE_BOT_STRAIGHT)
         continue;
      for (unsigned c = 0; c < ncomp; c++) {
         uint32_t st = 0;
         nir_def *ivn = NULL;
         if (!ir3_ru_match_iv_step_comp(back_vals[k], &phis[k]->def, c, &st, &ivn))
            continue;
         nir_def *iv_tested = top_break ? &phis[k]->def : ivn;
         ir3_ru_cmp_info ci;
         if (ir3_ru_parse_exit_cmp(exit_if->condition.ssa, iv_tested,
                                   break_in_then, loop, allow_eq && st == 1, &ci)) {
            iv_idx = (int)k;
            iv_comp = c;
            step = st;
            iv_next_scalar = ivn;
            cmp_info = ci;
            break;
         }
      }
   }
   if (iv_idx < 0)
      return false;

   nir_instr *iv_next_instr = nir_def_instr(iv_next_scalar);
   nir_instr *exit_cond_instr = nir_def_instr(exit_if->condition.ssa);
   nir_instr *exit_cond_inner = NULL;
   if (exit_cond_instr->type == nir_instr_type_alu &&
       nir_instr_as_alu(exit_cond_instr)->op == nir_op_inot) {
      exit_cond_inner = nir_def_instr(nir_instr_as_alu(exit_cond_instr)->src[0].src.ssa);
   }

   unsigned body_instrs = 0, mem_loads = 0;
   nir_foreach_instr(instr, header_blk) {
      if (!ir3_ru_instr_allowed_in_unroll_body(instr, &mem_loads))
         return false;
      if (instr->type != nir_instr_type_phi && instr->type != nir_instr_type_load_const)
         body_instrs++;
   }

   if (shape == SHAPE_TOP_STRAIGHT || shape == SHAPE_TOP_IF) {
      /* Verify header_blk has no memory loads and only phis / simple ALU / exit_cmp */
      if (mem_loads != 0)
         return false;
      nir_foreach_instr(instr, header_blk) {
         if (instr->type == nir_instr_type_phi || instr->type == nir_instr_type_load_const)
            continue;
         if (instr == exit_cond_instr || instr == exit_cond_inner)
            continue;
         /* Allow dead/helper ALU like vec2 %69 = vec2 %66, %67 only if unused or simple */
         if (instr->type != nir_instr_type_alu)
            return false;
      }
   }

   if (shape == SHAPE_BOT_IF || shape == SHAPE_TOP_IF) {
      if (shape == SHAPE_TOP_IF) {
         nir_foreach_instr(instr, prefix_blk) {
            if (!ir3_ru_instr_allowed_in_unroll_body(instr, &mem_loads))
               return false;
            if (instr->type != nir_instr_type_load_const)
               body_instrs++;
         }
      }
      nir_foreach_instr(instr, body_then) {
         if (!ir3_ru_instr_allowed_in_unroll_body(instr, &mem_loads))
            return false;
         if (instr->type != nir_instr_type_load_const)
            body_instrs++;
      }
      nir_foreach_instr(instr, latch_blk) {
         if (!ir3_ru_instr_allowed_in_unroll_body(instr, &mem_loads))
            return false;
         if (instr->type == nir_instr_type_phi || instr->type == nir_instr_type_load_const)
            continue;
         if (instr == iv_next_instr || instr == exit_cond_instr || instr == exit_cond_inner)
            continue;
         return false;
      }
      /* Check prefix_blk only depends on iv_phi & invariants (so all 4 prefixes hoist cleanly!) */
      ir3_ru_phi_use_ctx pctx = { phis, num_phis, (unsigned)iv_idx, false };
      nir_foreach_instr(instr, prefix_blk) {
         if (instr->type == nir_instr_type_phi)
            continue;
         nir_foreach_src(instr, ir3_ru_check_other_phi_cb, &pctx);
         if (pctx.uses_other_phi)
            return false;
      }
   } else if (shape == SHAPE_TOP_STRAIGHT) {
      nir_foreach_instr(instr, back_blk) {
         if (!ir3_ru_instr_allowed_in_unroll_body(instr, &mem_loads))
            return false;
         if (instr->type != nir_instr_type_phi && instr->type != nir_instr_type_load_const)
            body_instrs++;
      }
   }

   if (mem_loads == 0 || mem_loads > 3 || body_instrs > 84)
      return false;

   bool skip_rem = cmp_info.is_eq && shape == SHAPE_BOT_STRAIGHT &&
                   ir3_ru_can_skip_rem_loop(loop, header_blk, back_vals, num_phis);

   /* Build if (enter_4x) { main_loop_4x } else {} right before `loop`! */
   nir_builder b = nir_builder_at(nir_before_cf_node(&loop->cf_node));
   nir_def *init_iv_s = phis[iv_idx]->def.num_components > 1
                           ? nir_channel(&b, init_vals[iv_idx], iv_comp)
                           : init_vals[iv_idx];
   nir_def *limit4 = NULL, *enter4 = NULL;
   ir3_ru_build_limit4(&b, &cmp_info, init_iv_s, step, skip_rem, &limit4, &enter4);""",
    """   int iv_idx = -1;
   unsigned iv_comp = 0;
   uint32_t step = 0;
   nir_def *step_def_raw = NULL;
   uint8_t step_swiz = 0;
   nir_def *iv_next_scalar = NULL;
   ir3_ru_cmp_info cmp_info;
   memset(&cmp_info, 0, sizeof(cmp_info));

   bool tests_iv_phi = (shape == SHAPE_TOP_STRAIGHT || shape == SHAPE_TOP_IF ||
                        shape == SHAPE_BOT_LATCH);
   bool allow_eq = (shape == SHAPE_BOT_STRAIGHT || shape == SHAPE_BOT_LATCH);
   for (unsigned k = 0; k < num_phis && iv_idx < 0; k++) {
      if (phis[k]->def.bit_size != 32)
         continue;
      unsigned ncomp = phis[k]->def.num_components;
      if (ncomp > 4)
         continue;
      if (ncomp > 1 && shape != SHAPE_BOT_STRAIGHT)
         continue;
      for (unsigned c = 0; c < ncomp; c++) {
         uint32_t st = 0;
         nir_def *sdef = NULL;
         uint8_t sswiz = 0;
         nir_def *ivn = NULL;
         if (!ir3_ru_match_iv_step_comp(back_vals[k], &phis[k]->def, c, loop,
                                        &st, &sdef, &sswiz, &ivn))
            continue;
         nir_def *iv_tested = tests_iv_phi ? &phis[k]->def : ivn;
         ir3_ru_cmp_info ci;
         if (ir3_ru_parse_exit_cmp(exit_if->condition.ssa, iv_tested,
                                   break_in_then, loop, allow_eq && st == 1 && !sdef, &ci)) {
            iv_idx = (int)k;
            iv_comp = c;
            step = st;
            step_def_raw = sdef;
            step_swiz = sswiz;
            iv_next_scalar = ivn;
            cmp_info = ci;
            break;
         }
      }
   }
   if (iv_idx < 0)
      return false;

   nir_instr *iv_next_instr = nir_def_instr(iv_next_scalar);
   nir_instr *exit_cond_instr = nir_def_instr(exit_if->condition.ssa);
   nir_instr *exit_cond_inner = NULL;
   if (exit_cond_instr->type == nir_instr_type_alu &&
       nir_instr_as_alu(exit_cond_instr)->op == nir_op_inot) {
      exit_cond_inner = nir_def_instr(nir_instr_as_alu(exit_cond_instr)->src[0].src.ssa);
   }

   unsigned body_instrs = 0, mem_loads = 0, shared_atomics = 0;
   bool has_load_shared = false;
   unsigned *atomic_ptr = (shape == SHAPE_BOT_STRAIGHT) ? &shared_atomics : NULL;
   nir_foreach_instr(instr, header_blk) {
      if (!ir3_ru_instr_allowed_in_unroll_body(instr, &mem_loads, atomic_ptr, &has_load_shared))
         return false;
      if (instr->type != nir_instr_type_phi && instr->type != nir_instr_type_load_const)
         body_instrs++;
   }

   if (shape == SHAPE_TOP_STRAIGHT || shape == SHAPE_TOP_IF) {
      /* Verify header_blk has no memory loads and only phis / simple ALU / exit_cmp */
      if (mem_loads != 0)
         return false;
      nir_foreach_instr(instr, header_blk) {
         if (instr->type == nir_instr_type_phi || instr->type == nir_instr_type_load_const)
            continue;
         if (instr == exit_cond_instr || instr == exit_cond_inner)
            continue;
         /* Allow dead/helper ALU like vec2 %69 = vec2 %66, %67 only if unused or simple */
         if (instr->type != nir_instr_type_alu)
            return false;
      }
   }

   if (shape == SHAPE_BOT_IF || shape == SHAPE_TOP_IF) {
      if (shape == SHAPE_TOP_IF) {
         nir_foreach_instr(instr, prefix_blk) {
            if (!ir3_ru_instr_allowed_in_unroll_body(instr, &mem_loads, NULL, NULL))
               return false;
            if (instr->type != nir_instr_type_load_const)
               body_instrs++;
         }
      }
      nir_foreach_instr(instr, body_then) {
         if (!ir3_ru_instr_allowed_in_unroll_body(instr, &mem_loads, NULL, NULL))
            return false;
         if (instr->type != nir_instr_type_load_const)
            body_instrs++;
      }
      nir_foreach_instr(instr, latch_blk) {
         if (!ir3_ru_instr_allowed_in_unroll_body(instr, &mem_loads, NULL, NULL))
            return false;
         if (instr->type == nir_instr_type_phi || instr->type == nir_instr_type_load_const)
            continue;
         if (instr == iv_next_instr || instr == exit_cond_instr || instr == exit_cond_inner)
            continue;
         return false;
      }
      /* Check prefix_blk only depends on iv_phi & invariants (so all 4 prefixes hoist cleanly!) */
      ir3_ru_phi_use_ctx pctx = { phis, num_phis, (unsigned)iv_idx, false };
      nir_foreach_instr(instr, prefix_blk) {
         if (instr->type == nir_instr_type_phi)
            continue;
         nir_foreach_src(instr, ir3_ru_check_other_phi_cb, &pctx);
         if (pctx.uses_other_phi)
            return false;
      }
   } else if (shape == SHAPE_TOP_STRAIGHT) {
      nir_foreach_instr(instr, back_blk) {
         if (!ir3_ru_instr_allowed_in_unroll_body(instr, &mem_loads, NULL, NULL))
            return false;
         if (instr->type != nir_instr_type_phi && instr->type != nir_instr_type_load_const)
            body_instrs++;
      }
   } else if (shape == SHAPE_BOT_LATCH) {
      /* header_blk must carry the loop body's memory load(s); back_blk is pure ALU latch. */
      if (mem_loads == 0)
         return false;
      nir_foreach_instr(instr, back_blk) {
         if (instr->type != nir_instr_type_load_const)
            body_instrs++;
      }
   }

   if (shared_atomics > 0) {
      /* Allow 4x unrolling of compact histogram-style loops (mem_load -> shared_atomic)
       * so 4 global loads overlap before 1 (sy) stall; keep skip_rem=false for simplicity. */
      if (shared_atomics > 1 || has_load_shared || mem_loads == 0 || mem_loads > 2 || body_instrs > 48)
         return false;
   } else if (mem_loads == 0 || mem_loads > 3 || body_instrs > 84) {
      return false;
   }

   bool is_bot_latch = (shape == SHAPE_BOT_LATCH);
   bool skip_rem = cmp_info.is_eq && shape == SHAPE_BOT_STRAIGHT && shared_atomics == 0 &&
                   step_def_raw == NULL &&
                   ir3_ru_can_skip_rem_loop(loop, header_blk, back_vals, num_phis);

   /* Build if (enter_4x) { main_loop_4x } else {} right before `loop`! */
   nir_builder b = nir_builder_at(nir_before_cf_node(&loop->cf_node));
   nir_def *step_def = NULL;
   if (step_def_raw != NULL) {
      step_def = step_def_raw->num_components > 1
                    ? nir_channel(&b, step_def_raw, step_swiz)
                    : step_def_raw;
   }
   nir_def *init_iv_s = phis[iv_idx]->def.num_components > 1
                           ? nir_channel(&b, init_vals[iv_idx], iv_comp)
                           : init_vals[iv_idx];
   nir_def *limit4 = NULL, *enter4 = NULL;
   ir3_ru_build_limit4(&b, &cmp_info, init_iv_s, step, step_def, skip_rem, is_bot_latch,
                       &limit4, &enter4);""",
    "ir3_nir.c batch2b unroll analysis + setup",
)

block_b = replace_once(
    block_b,
    """   if (shape == SHAPE_BOT_STRAIGHT || shape == SHAPE_TOP_STRAIGHT) {
      nir_block *src_body = (shape == SHAPE_BOT_STRAIGHT) ? header_blk : back_blk;
      struct hash_table *remap = _mesa_pointer_hash_table_create(NULL);

      for (unsigned it = 0; it < 4; it++) {
         _mesa_hash_table_clear(remap, NULL);
         for (unsigned k = 0; k < num_phis; k++)
            _mesa_hash_table_insert(remap, &phis[k]->def, cur_val[k]);

         if (shape == SHAPE_TOP_STRAIGHT) {
            ir3_ru_clone_block_non_phis(s, header_blk, main_hdr, remap,
                                        exit_cond_instr, exit_cond_inner);
         }
         ir3_ru_clone_block_non_phis(s, src_body, main_hdr, remap,
                                     (shape == SHAPE_BOT_STRAIGHT) ? exit_cond_instr : NULL,
                                     (shape == SHAPE_BOT_STRAIGHT) ? exit_cond_inner : NULL);

         nir_def *next_val[MAX_LOOP_PHIS];
         for (unsigned k = 0; k < num_phis; k++)
            next_val[k] = ir3_ru_lookup(remap, back_vals[k]);
         for (unsigned k = 0; k < num_phis; k++)
            cur_val[k] = next_val[k];
      }
      _mesa_hash_table_destroy(remap, NULL);

      b.cursor = nir_after_block(main_hdr);
      nir_def *cur_iv_s = phis[iv_idx]->def.num_components > 1
                             ? nir_channel(&b, cur_val[iv_idx], iv_comp)
                             : cur_val[iv_idx];
      nir_def *exit4 = ir3_ru_build_exit4(&b, &cmp_info, cur_iv_s, limit4, skip_rem);""",
    """   if (shape == SHAPE_BOT_STRAIGHT || shape == SHAPE_TOP_STRAIGHT ||
       shape == SHAPE_BOT_LATCH) {
      /* Only skip exit_cond_instr/inner when they have no non-if uses inside the body/latch. */
      const nir_instr *skip_ec1 = exit_cond_instr;
      const nir_instr *skip_ec2 = exit_cond_inner;
      if (skip_ec1) {
         nir_def *d1 = nir_instr_def((nir_instr *)skip_ec1);
         bool has_instr_use = false;
         if (d1) {
            nir_foreach_use(u, d1) {
               (void)u;
               has_instr_use = true;
               break;
            }
         }
         if (has_instr_use)
            skip_ec1 = NULL;
      }
      if (skip_ec2) {
         nir_def *d2 = nir_instr_def((nir_instr *)skip_ec2);
         if (d2) {
            bool extra_use = false;
            nir_foreach_use(u, d2) {
               if (nir_src_use_instr(u) != exit_cond_instr) {
                  extra_use = true;
                  break;
               }
            }
            if (extra_use || !skip_ec1)
               skip_ec2 = NULL;
         }
      }
      struct hash_table *remap = _mesa_pointer_hash_table_create(NULL);

      for (unsigned it = 0; it < 4; it++) {
         _mesa_hash_table_clear(remap, NULL);
         for (unsigned k = 0; k < num_phis; k++)
            _mesa_hash_table_insert(remap, &phis[k]->def, cur_val[k]);

         if (shape == SHAPE_BOT_STRAIGHT) {
            ir3_ru_clone_block_non_phis(s, header_blk, main_hdr, remap, skip_ec1, skip_ec2);
         } else {
            /* SHAPE_TOP_STRAIGHT and SHAPE_BOT_LATCH both execute header_blk then back_blk */
            ir3_ru_clone_block_non_phis(s, header_blk, main_hdr, remap, skip_ec1, skip_ec2);
            ir3_ru_clone_block_non_phis(s, back_blk, main_hdr, remap, NULL, NULL);
         }

         nir_def *next_val[MAX_LOOP_PHIS];
         for (unsigned k = 0; k < num_phis; k++)
            next_val[k] = ir3_ru_lookup(remap, back_vals[k]);
         for (unsigned k = 0; k < num_phis; k++)
            cur_val[k] = next_val[k];
      }
      _mesa_hash_table_destroy(remap, NULL);

      b.cursor = nir_after_block(main_hdr);
      nir_def *cur_iv_s = phis[iv_idx]->def.num_components > 1
                             ? nir_channel(&b, cur_val[iv_idx], iv_comp)
                             : cur_val[iv_idx];
      nir_def *exit4 = ir3_ru_build_exit4(&b, &cmp_info, cur_iv_s, limit4,
                                          skip_rem, is_bot_latch);""",
    "ir3_nir.c batch2b straight + bot_latch clone",
)

block_b = replace_once(
    block_b,
    """      /* SHAPE_BOT_IF or SHAPE_TOP_IF with hoisted 4x prefix! */
      b.cursor = nir_after_block(main_hdr);
      nir_def *ivs[5];
      ivs[0] = &mph[iv_idx]->def;
      for (unsigned it = 1; it <= 4; it++)
         ivs[it] = nir_iadd_imm(&b, ivs[0], (int32_t)(it * step));""",
    """      /* SHAPE_BOT_IF or SHAPE_TOP_IF with hoisted 4x prefix! */
      b.cursor = nir_after_block(main_hdr);
      nir_def *ivs[5];
      ivs[0] = &mph[iv_idx]->def;
      for (unsigned it = 1; it <= 4; it++) {
         if (step_def != NULL)
            ivs[it] = nir_iadd(&b, ivs[it - 1], step_def);
         else
            ivs[it] = nir_iadd_imm(&b, ivs[0], (int32_t)(it * step));
      }""",
    "ir3_nir.c batch2b if-shape runtime step ivs",
)

block_b = replace_once(
    block_b,
    """      nir_def *exit4 = ir3_ru_build_exit4(&b, &cmp_info, cur_val[iv_idx], limit4, false);""",
    """      nir_def *exit4 = ir3_ru_build_exit4(&b, &cmp_info, cur_val[iv_idx], limit4, false, false);""",
    "ir3_nir.c batch2b if-shape exit4",
)

block_b = replace_once(
    block_b,
    """      fprintf(stderr, "[TU_RU] UNROLLED 4x shape=%d step=%u signed=%d incl=%d eq=%d skiprem=%d trip3=%d comp=%u body=%u loads=%u phis=%u\\n",
              shape, step, cmp_info.is_signed, cmp_info.is_inclusive,
              cmp_info.is_eq, skip_rem, do_trip3, iv_comp,
              body_instrs, mem_loads, num_phis);""",
    """      fprintf(stderr, "[TU_RU] UNROLLED 4x shape=%d step=%u dynstep=%d signed=%d incl=%d eq=%d skiprem=%d trip3=%d comp=%u body=%u loads=%u atom=%u phis=%u\\n",
              shape, step, step_def != NULL ? 1 : 0, cmp_info.is_signed, cmp_info.is_inclusive,
              cmp_info.is_eq, skip_rem, do_trip3, iv_comp,
              body_instrs, mem_loads, shared_atomics, num_phis);""",
    "ir3_nir.c batch2b debug print",
)

# Insert Block A right before ir3_optimize_loop (after PR#154's ir3_nir_cap_icache_loop_unroll)
nm_nir = replace_once(
    nm_nir,
    "\nbool\nir3_optimize_loop(",
    "\n" + block_a + "\nbool\nir3_optimize_loop(",
    "ir3_nir.c insert block_a",
)

# Wire G36a shared-offset reassociation inside ir3_optimize_loop
nm_nir = replace_once(
    nm_nir,
    """      /* Remove unused components from IO loads. */
      progress |= OPT(s, nir_opt_shrink_vectors, true);""",
    """      /* Remove unused components from IO loads. */
      progress |= OPT(s, nir_opt_shrink_vectors, true);

      if (mesa_shader_stage_is_compute(s->info.stage) &&
          s->info.shared_size > ((1u << 12) - 1u)) {
         progress |= OPT(s, ir3_nir_reassociate_shared_offsets);
      }""",
    "ir3_nir.c wire G36a",
)

# Wire G41a masked-IV right before PR#154's ir3_nir_cap_icache_loop_unroll
nm_nir = replace_once(
    nm_nir,
    """      OPT(s, ir3_nir_cap_icache_loop_unroll);
      progress |= OPT(s, nir_opt_loop_unroll);""",
    """      if (ir3_opt_masked_iv_enabled()) {
         if (OPT(s, ir3_nir_opt_masked_iv)) {
            progress |= true;
            OPT(s, nir_opt_copy_prop);
            OPT(s, nir_opt_dce);
         }
      }
      OPT(s, ir3_nir_cap_icache_loop_unroll);
      progress |= OPT(s, nir_opt_loop_unroll);""",
    "ir3_nir.c wire G41a",
)

# Wire MR !44365 fp32_udiv_correction + G39b div_rem_pair
nm_nir = replace_once(
    nm_nir,
    """   nir_lower_idiv_options idiv_options = {
      .allow_fp16 = true,
   };
   bool idiv_progress = OPT(s, nir_opt_idiv_const, 8);
   idiv_progress |= OPT(s, nir_lower_idiv, &idiv_options);""",
    """   nir_lower_idiv_options idiv_options = {
      .allow_fp16 = true,
      .fp32_udiv_correction = true,
   };
   bool idiv_progress = OPT(s, nir_opt_idiv_const, 8);
   if (OPT(s, ir3_nir_opt_div_rem_pair)) {
      OPT(s, nir_opt_dce);
      idiv_progress = true;
   }
   idiv_progress |= OPT(s, nir_lower_idiv, &idiv_options);""",
    "ir3_nir.c wire G39b + idiv1",
)
nm_nir = replace_once(
    nm_nir,
    """   const nir_lower_idiv_options lower_idiv_options = {
      .allow_fp16 = true,
   };""",
    """   const nir_lower_idiv_options lower_idiv_options = {
      .allow_fp16 = true,
      .fp32_udiv_correction = true,
   };""",
    "ir3_nir.c wire idiv2",
)

# Wire MR !44724 .lower_quad_vote = true
nm_nir = replace_once(
    nm_nir,
    """            .lower_inverse_ballot = true,
            .lower_reduce = true,""",
    """            .lower_inverse_ballot = true,
            .lower_quad_vote = true,
            .lower_reduce = true,""",
    "ir3_nir.c wire lower_quad_vote",
)

# Insert Block B (G29/G34/G35a) right before ir3_nir_lower_variant & wire call
nm_nir = replace_once(
    nm_nir,
    "\nvoid\nir3_nir_lower_variant(",
    "\n" + block_b + "\nvoid\nir3_nir_lower_variant(",
    "ir3_nir.c insert block_b",
)
nm_nir = replace_once(
    nm_nir,
    """   if (!so->binning_pass) {
      ir3_const_alloc_all_reserved_space(&ir3_const_state_mut(so)->allocs);
   }

   if (progress)""",
    """   if (!so->binning_pass) {
      ir3_const_alloc_all_reserved_space(&ir3_const_state_mut(so)->allocs);
   }

   progress |= OPT(s, ir3_nir_opt_runtime_unroll);

   if (progress)""",
    "ir3_nir.c wire G29 runtime_unroll",
)

(MESA_NM / "src/freedreno/ir3/ir3_nir.c").write_text(nm_nir, "utf-8", newline="\n")
print("PATCH_MESA_NM_OK")
'''


def run_xiaoxin_bash(script: str, *, check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
         "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- bash -s"],
        input=script.replace("\r\n", "\n").encode("utf-8"),
        capture_output=True,
    )
    out = res.stdout.decode("utf-8", "replace")
    err = res.stderr.decode("utf-8", "replace")
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    if check and res.returncode != 0:
        raise RuntimeError(f"xiaoxin bash failed ({res.returncode})")
    return subprocess.CompletedProcess(res.args, res.returncode, out, err)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build isolated Mesa 85fda A830 compiler archives for NativeMetal")
    ap.add_argument("--reclone", action="store_true", help="Wipe & re-clone mesa-nm from pristine mesa-t135")
    ap.add_argument("--export-patch", action="store_true", help="Export unified patch to patches/gpu2/")
    args = ap.parse_args()

    if not PR154_PATCH.is_file():
        raise FileNotFoundError(f"Missing {PR154_PATCH}")

    # Stream PR #154 patch and patcher script to xiaoxin (no single quotes in cmd.exe SSH arg!)
    subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
         "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- mkdir -p /root/hakios-nx789j-nm"],
        check=True,
    )
    subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
         "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- tee /root/hakios-nx789j-nm/pr154-mesa-85fda-ir3-opt.patch"],
        input=PR154_PATCH.read_bytes().replace(b"\r\n", b"\n"),
        stdout=subprocess.DEVNULL,
        check=True,
    )
    subprocess.run(
        ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
         "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- tee /root/hakios-nx789j-nm/apply_mesa_nm_patches.py"],
        input=REMOTE_PATCHER_PY.replace("\r\n", "\n").encode("utf-8"),
        stdout=subprocess.DEVNULL,
        check=True,
    )

    targets_str = " ".join(MESA_TARGETS)
    reclone_flag = "1" if args.reclone else "0"
    script = f"""set -euo pipefail
export PATH="/root/hakios-nx789j/mesa-venv/bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/usr/local/bin:/usr/bin:/bin"

MESA_T135=/root/hakios-nx789j/mesa-t135
MESA_NM=/root/hakios-nx789j-nm/mesa-nm
BLD_NM=/root/hakios-nx789j-nm/build-mesa-nm

if [ "{reclone_flag}" = "1" ] || [ ! -d "$MESA_NM/.git" ]; then
  echo "=== [1/4] Cloning pristine mesa-t135 -> $MESA_NM ==="
  rm -rf "$MESA_NM"
  cp -a "$MESA_T135" "$MESA_NM"
  echo "=== [2/4] Applying curated NativeMetal A830 Mesa patches ==="
  python3 /root/hakios-nx789j-nm/apply_mesa_nm_patches.py
fi

echo "=== [3/4] Configuring & building 11 static compiler archives in $BLD_NM ==="
xiaoxin-slot heavy --timeout 600 -- bash -lc "
  set -euo pipefail
  export PATH='/root/hakios-nx789j/mesa-venv/bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/usr/local/bin:/usr/bin:/bin'
  if [ ! -f '$BLD_NM/build.ninja' ]; then
    meson setup '$BLD_NM' '$MESA_NM' \\
      -Dbuildtype=release -Dwrap_mode=nodownload \\
      -Dgallium-drivers= -Dvulkan-drivers=freedreno -Dfreedreno-kmds=darwin \\
      -Dtu-darwin-abi-dir=/root/hakios-nx789j/gpu2-work/adreno740 \\
      -Dplatforms=macos -Dglx=disabled -Degl=disabled -Dgbm=disabled \\
      -Dopengl=false -Dgles1=disabled -Dgles2=disabled -Dllvm=disabled \\
      -Dshared-glapi=disabled -Dxmlconfig=disabled -Dshader-cache=enabled \\
      -Dtools= -Dbuild-tests=false -Dvideo-codecs= -Dvulkan-layers= \\
      -Dlibunwind=disabled -Dlmsensors=disabled -Dvalgrind=disabled \\
      -Dexpat=disabled -Dzstd=disabled -Db_ndebug=true \\
      -Dtu-builtin-source-id=dada -Dtu-builtin-pack-header= \\
      --cross-file=/root/hakios-nx789j/build-turnip-t130/ios.cross
  fi
  ninja -C '$BLD_NM' -j8 {targets_str}
"

echo "=== [4/4] Verifying archives & exporting diff ==="
ls -lh $(for t in {targets_str}; do echo "$BLD_NM/$t"; done)
diff -ruN --exclude=.git --exclude=__pycache__ "$MESA_T135/src/freedreno/ir3" "$MESA_NM/src/freedreno/ir3" > /root/hakios-nx789j-nm/nm-a830-mesa-85fda-opt.patch || true
diff -ruN --exclude=.git --exclude=__pycache__ "$MESA_T135/src/compiler/nir" "$MESA_NM/src/compiler/nir" >> /root/hakios-nx789j-nm/nm-a830-mesa-85fda-opt.patch || true
wc -l /root/hakios-nx789j-nm/nm-a830-mesa-85fda-opt.patch
echo "MESA_NM_BUILD_PASS"
"""
    run_xiaoxin_bash(script)

    if args.export_patch:
        p = subprocess.run(
            ["ssh", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
             "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- cat /root/hakios-nx789j-nm/nm-a830-mesa-85fda-opt.patch"],
            capture_output=True,
            check=True,
        )
        EXPORTED_PATCH.write_bytes(p.stdout.replace(b"\r\n", b"\n"))
        print(f"Exported {EXPORTED_PATCH} ({len(p.stdout)} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
