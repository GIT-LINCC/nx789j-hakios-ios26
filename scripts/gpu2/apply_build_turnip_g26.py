#!/usr/bin/env python3
"""Snapshot-backed incremental builder for Turnip G26/v59 (libvulkan_freedreno_gpu26.dylib).

Builds cleanly on top of verified Turnip G25 (preserving T22-1 IB1 slicing, T23-1..T23-3 ir3
optimizations, T24-1..T24-2 SM8750 hardware IO-coherency, and T25-1..T25-2 BDA preamble
hoisting; NEVER modifies gpu1..gpu25 or RedwoodMetal_gpu1..gpu37!) and lands four generic,
upstream-aligned Adreno 830 (SM8750 / gen8) compiler & hardware improvements:

  - T26-1 (`src/freedreno/ir3/ir3.h`, `ir3.c`, `ir3_ra.c`):
      * Upstream Mesa `ae269c12` + `4a8bf17d` for Adreno 830 (gen >= 8):
        - Uses A830's true 32-wave resident occupancy ceiling (`max_waves = 32`, matching
          `fibers_per_sp = 64 * 2 * 32` and live A830 silicon verification) inside ir3 RA /
          occupancy calculations while keeping `info->max_waves = 16` untouched so Vulkan
          workgroup API limits (`maxComputeWorkGroupInvocations = 1024`,
          `maxComputeWorkgroupSubgroups = 16`) remain 100% compliant.
        - Models A8XX dual wave-pair dispatch for Fragment Shaders (`stage == MESA_SHADER_FRAGMENT`:
          `if (pairs > 1) pairs = ROUND_DOWN_TO(pairs, 2)`), while Compute Shaders use full
          2-wave granularity up to 32 resident waves.
        - Stops `calc_target_full_pressure()` from lazily bloating 6-11-reg shaders to 12 full
          regs (16 waves), accelerating both compute and graphics shaders across the OS.
        - Runtime override/kill-switch: `TU_IR3_A830_MAX_WAVES=<N>` (default 32; 16 = pre-G26).
  - T26-2 (`src/freedreno/ir3/ir3_nir_lower_64b.c`, `ir3_nir.c`, `ir3_nir.h`):
      * On `compiler->gen >= 7`, splits direct 64-bit global addresses in
        `ir3_nir_lower_64b_global()` BEFORE `nir_lower_int64` emits software 64-bit carry-adds:
          1) Direct dynamic offset: `iadd_64(base_64, u2u64(off_<=32))` -> hardware `ldg.a` /
             `stg.a` with `IR3_REG_CONST` scalar base (`g[cX + rY + imm]`) for all buffer stores
             and direct global loads.
          2) Unsigned 32-bit constant offset: `iadd_64(base_64, const_u32)` -> `ldg`/`stg`
             (`< 4096`) or `ldg.a`/`stg.a` (`>= 4096`, e.g. `SLOT_ADDRESS_BIAS = 0x80000000`).
          3) Outer small immediate (`0 < k <= 255`): folded into `.base = k`.
      * Defaults to direct-only mode (`TU_IR3_LDG_A_MODE=1`, NOT splitting `bcsel`), because
        live Adreno 830 A/B profiling proved GPR-base `bcsel` `ldg.a` increases live register
        pressure and lowers LSU throughput (`sobel` -20.5%, `canny_blur` -15.3%, `nms` 2.4x
        faster in direct-only mode vs bcsel-split mode). Supports `TU_IR3_LDG_A_MODE=0|1|2` and
        `TU_IR3_NO_BDA_LDG_A=1` kill-switch.
  - T26-3 (`src/freedreno/ir3/ir3_a6xx.c`, `src/freedreno/ir3/ir3_nir_opt_preamble.c`):
      * Cherry-picks upstream Mesa `16f569e2` ("ir3: interpret const @load/store_global_offset
        offset as unsigned") so bit-31 constant offsets (`0x80000000..0xffffffff`) are never
        misinterpreted as negative 13-bit signed `ldg`/`stg` immediates.
      * Syncs T25-2 `ir3_load_global_is_contained_bda()` with G26-split static-slot push-const
        base + `[0x80000000..0x80010000]` constant offset (Pattern 1B) and optional `bcsel`
        offset matching (Pattern 2B) so `shps` preamble hoisting stays 100% active.
  - T26-4 (`src/freedreno/vulkan/tu_pipeline.cc`):
      * Cherry-picks upstream Mesa `e9532f4a` (`QCTDD11454083` Adreno 830 indexed-draw
        degenerate-primitives GPC fault workaround: emit `POLYMODE6_LINES` in `PC_DGEN_RAST_CNTL`
        for `CHIP == A8XX` when `polygon_mode == POLYMODE6_TRIANGLES`, since our Darwin kernel
        does not set `PC_CHICKEN_BITS_3` bit 20).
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
PRE = ROOT / ".g26_turnip_pre"

OUT_NAME = "libvulkan_freedreno_gpu26.dylib"
PATCH_NAME = "g26-v59-turnip-a830-waves32-ldga.patch"

MESON = "/root/hakios-nx789j/mesa-venv/bin/meson"
CLT_BIN = "/opt/unixnu-linux/CommandLineTools/usr/bin"
INT = f"{CLT_BIN}/install_name_tool"
STRIP = f"{CLT_BIN}/strip"
NM = f"{CLT_BIN}/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

FILES = (
    "src/freedreno/ir3/ir3.h",
    "src/freedreno/ir3/ir3.c",
    "src/freedreno/ir3/ir3_ra.c",
    "src/freedreno/ir3/ir3_nir.h",
    "src/freedreno/ir3/ir3_nir.c",
    "src/freedreno/ir3/ir3_nir_lower_64b.c",
    "src/freedreno/ir3/ir3_a6xx.c",
    "src/freedreno/ir3/ir3_nir_opt_preamble.c",
    "src/freedreno/vulkan/tu_pipeline.cc",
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


def patch_ir3_h(src: str) -> str:
    return replace_once(
        src,
        "unsigned ir3_get_reg_dependent_max_waves(const struct ir3_compiler *compiler,\n"
        "                                         unsigned reg_count,\n"
        "                                         bool double_threadsize);\n",
        "unsigned ir3_get_reg_dependent_max_waves(const struct ir3_compiler *compiler,\n"
        "                                         mesa_shader_stage stage,\n"
        "                                         unsigned reg_count,\n"
        "                                         bool double_threadsize);\n",
        "ir3.h: ir3_get_reg_dependent_max_waves stage param",
    )


def patch_ir3_c(src: str) -> str:
    src = replace_once(
        src,
        """unsigned
ir3_get_reg_independent_max_waves(struct ir3_shader_variant *v,
                                  bool double_threadsize)
{
   const struct ir3_compiler *compiler = v->compiler;
   unsigned max_waves = compiler->info->max_waves;""",
        """static inline unsigned
ir3_effective_max_waves(const struct ir3_compiler *compiler)
{
   static int ov = -1;
   if (unlikely(ov < 0)) {
      const char *e = getenv("TU_IR3_A830_MAX_WAVES");
      if (e && *e) {
         ov = atoi(e);
      } else {
         /* Upstream Mesa ae269c12: A8XX (Adreno 830/840) keeps up to 32 waves
          * of 64 fibers resident per RF (fibers_per_sp = 64 * 2 * 32), while
          * workgroup API limits stay at info->max_waves (16).
          */
         ov = 32;
      }
   }
   if (compiler->gen >= 8 && ov > 0 && ov <= 32)
      return (unsigned)ov;
   return compiler->info->max_waves;
}

unsigned
ir3_get_reg_independent_max_waves(struct ir3_shader_variant *v,
                                  bool double_threadsize)
{
   const struct ir3_compiler *compiler = v->compiler;
   unsigned max_waves = ir3_effective_max_waves(compiler);""",
        "ir3.c: ir3_effective_max_waves + reg_independent",
    )

    src = replace_once(
        src,
        """/* Get the maximum number of waves that could be launched limited by reg size.
 */
unsigned
ir3_get_reg_dependent_max_waves(const struct ir3_compiler *compiler,
                                unsigned reg_count, bool double_threadsize)
{
   return reg_count ? (compiler->reg_size_vec4 /
                       (reg_count * (double_threadsize ? 2 : 1)) *
                       compiler->info->wave_granularity)
                    : compiler->info->max_waves;
}""",
        """/* Get the maximum number of waves that could be launched limited by reg size.
 * Upstream Mesa 4a8bf17d: on A8XX with WAVE_PAIR_MODE=0, FS waves allocate
 * registers two pairs (4 waves) at a time unless only one pair fits. Compute
 * is not limited this way.
 */
unsigned
ir3_get_reg_dependent_max_waves(const struct ir3_compiler *compiler,
                                mesa_shader_stage stage,
                                unsigned reg_count, bool double_threadsize)
{
   if (!reg_count)
      return ir3_effective_max_waves(compiler);

   unsigned pairs = compiler->reg_size_vec4 /
                    (reg_count * (double_threadsize ? 2 : 1));

   if (stage == MESA_SHADER_FRAGMENT && compiler->gen >= 8 && pairs > 1)
      pairs = ROUND_DOWN_TO(pairs, 2);

   return pairs * compiler->info->wave_granularity;
}""",
        "ir3.c: ir3_get_reg_dependent_max_waves A8XX FS wave pair",
    )

    src = replace_once(
        src,
        """   unsigned reg_dependent_max_waves = ir3_get_reg_dependent_max_waves(
      compiler, regs_count, info->double_threadsize);
   info->max_waves = MIN2(reg_independent_max_waves, reg_dependent_max_waves);
   assert(info->max_waves <= v->compiler->info->max_waves);""",
        """   unsigned reg_dependent_max_waves = ir3_get_reg_dependent_max_waves(
      compiler, v->type, regs_count, info->double_threadsize);
   info->max_waves = MIN2(reg_independent_max_waves, reg_dependent_max_waves);
   assert(info->max_waves <= ir3_effective_max_waves(v->compiler));""",
        "ir3.c: ir3_collect_info stage + effective max_waves",
    )
    return src


def patch_ir3_ra_c(src: str) -> str:
    return replace_once(
        src,
        """   unsigned reg_dependent_max_waves = ir3_get_reg_dependent_max_waves(
      v->compiler, reg_count, double_threadsize);
   unsigned target_waves =
      MIN2(reg_independent_max_waves, reg_dependent_max_waves);

   while (target <= RA_FULL_SIZE / (2 * 4) &&
          ir3_should_double_threadsize(v, target) == double_threadsize &&
          ir3_get_reg_dependent_max_waves(v->compiler, target,
                                          double_threadsize) >= target_waves)""",
        """   unsigned reg_dependent_max_waves = ir3_get_reg_dependent_max_waves(
      v->compiler, v->type, reg_count, double_threadsize);
   unsigned target_waves =
      MIN2(reg_independent_max_waves, reg_dependent_max_waves);

   while (target <= RA_FULL_SIZE / (2 * 4) &&
          ir3_should_double_threadsize(v, target) == double_threadsize &&
          ir3_get_reg_dependent_max_waves(v->compiler, v->type, target,
                                          double_threadsize) >= target_waves)""",
        "ir3_ra.c: pass v->type to ir3_get_reg_dependent_max_waves",
    )


def patch_ir3_nir_h(src: str) -> str:
    return replace_once(
        src,
        "bool ir3_nir_lower_64b_global(nir_shader *shader);\n",
        "bool ir3_nir_lower_64b_global(nir_shader *shader, struct ir3_compiler *compiler);\n",
        "ir3_nir.h: ir3_nir_lower_64b_global signature",
    )


def patch_ir3_nir_c(src: str) -> str:
    return replace_once(
        src,
        "   progress |= OPT(s, ir3_nir_lower_64b_global);\n",
        "   progress |= OPT(s, ir3_nir_lower_64b_global, so->compiler);\n",
        "ir3_nir.c: pass so->compiler to ir3_nir_lower_64b_global",
    )


def patch_ir3_nir_lower_64b_c(src: str) -> str:
    src = replace_once(
        src,
        '#include "ir3_nir.h"\n',
        '#include <stdlib.h>\n#include "ir3_compiler.h"\n#include "ir3_nir.h"\n',
        "ir3_nir_lower_64b.c: includes",
    )

    old = """static nir_def *
lower_64b_global(nir_builder *b, nir_instr *instr, void *unused)
{
   (void)unused;

   nir_intrinsic_instr *intr = nir_instr_as_intrinsic(instr);
   if (intr->intrinsic != nir_intrinsic_store_global) {
      unsigned num_comp = nir_intrinsic_dest_components(intr);

      /* load_global_constant is redundant and should be removed, because we can
       * express the same thing with extra access flags, but for now translate
       * it to load_global_ir3 with those extra flags.
       */
      enum gl_access_qualifier access = nir_intrinsic_access(intr);
      if (intr->intrinsic == nir_intrinsic_load_global_constant)
         access |= ACCESS_NON_WRITEABLE | ACCESS_CAN_REORDER;

      return nir_load_global_ir3(b, num_comp, intr->def.bit_size,
                                 intr->src[0].ssa, nir_imm_int(b, 0),
                                 .access = access);
   } else {
      nir_store_global_ir3(b, intr->src[0].ssa, intr->src[1].ssa,
                           nir_imm_int(b, 0));
      return NIR_LOWER_INSTR_PROGRESS_REPLACE;
   }
}

bool
ir3_nir_lower_64b_global(nir_shader *shader)
{
   return nir_shader_lower_instructions(
         shader, lower_64b_global_filter,
         lower_64b_global, NULL);
}"""

    new = """static inline int
ir3_bda_ldg_a_mode(void)
{
   static int mode = -1;
   if (unlikely(mode < 0)) {
      const char *m = getenv("TU_IR3_LDG_A_MODE");
      if (m && *m) {
         mode = atoi(m);
      } else {
         const char *e = getenv("TU_IR3_NO_BDA_LDG_A");
         /* Default mode 1 (direct iadd only: stg.a / direct ldg.a with const
          * base). Mode 2 (bcsel-split GPR-base ldg.a) hurts A830 LSU/RA
          * occupancy and is opt-in only.
          */
         mode = (e && *e == '1') ? 0 : 1;
      }
   }
   return mode;
}

static nir_scalar
chase_scalar_movs(nir_def *def)
{
   nir_scalar s = nir_get_scalar(def, 0);
   return nir_scalar_chase_movs(s);
}

static nir_def *
extract_u32_offset_term(nir_builder *b, nir_scalar term)
{
   term = nir_scalar_chase_movs(term);

   if (nir_scalar_is_const(term)) {
      uint64_t val = nir_scalar_as_uint(term);
      if (val > 0 && val <= 0xffffffffull)
         return nir_imm_int(b, (uint32_t)val);
      return NULL;
   }

   if (nir_scalar_is_alu(term) && nir_scalar_alu_op(term) == nir_op_u2u64) {
      nir_scalar src = nir_scalar_chase_alu_src(term, 0);
      nir_def *src_def = nir_mov_scalar(b, src);
      if (src_def->bit_size == 32)
         return src_def;
      if (src_def->bit_size < 32)
         return nir_u2u32(b, src_def);
   }

   return NULL;
}

/* Split `addr = iadd_64(base_64, zext(off_32))` or `iadd_64(base_64, const_u32)`.
 * Returns true if split; `*base_out` is 64-bit, `*off_out` is 32-bit unsigned.
 */
static bool
try_split_direct_uadd32(nir_builder *b, nir_def *addr,
                        nir_def **base_out, nir_def **off_out)
{
   nir_scalar s = chase_scalar_movs(addr);
   if (!nir_scalar_is_alu(s) || nir_scalar_alu_op(s) != nir_op_iadd)
      return false;

   nir_scalar s0 = nir_scalar_chase_alu_src(s, 0);
   nir_scalar s1 = nir_scalar_chase_alu_src(s, 1);

   for (unsigned pass = 0; pass < 2; pass++) {
      for (unsigned i = 0; i < 2; i++) {
         nir_scalar cand = (i == 0) ? s0 : s1;
         nir_scalar other = (i == 0) ? s1 : s0;
         bool is_const = nir_scalar_is_const(nir_scalar_chase_movs(cand));
         if ((pass == 0) == is_const)
            continue;
         nir_def *off = extract_u32_offset_term(b, cand);
         if (off) {
            *base_out = nir_mov_scalar(b, other);
            *off_out = off;
            return true;
         }
      }
   }

   return false;
}

/* Split 64-bit global address into `(base_64, off_u32, imm_base_u8)` for a7xx+
 * byte-addressed `ldg.a` / `stg.a`.
 */
static void
split_global_addr_a7xx(nir_builder *b, nir_def *addr, bool allow_bcsel,
                       nir_def **base_out, nir_def **off_out,
                       uint32_t *imm_base_out)
{
   *base_out = addr;
   *off_out = nir_imm_int(b, 0);
   *imm_base_out = 0;

   /* Optional outer small constant byte offset (0..255), e.g. from
    * nir_lower_mem_access_bit_sizes splitting a 64-bit/vector access into
    * `addr` and `addr + 4`. Kept outside any bcsel so it applies uniformly.
    */
   nir_def *inner = addr;
   uint32_t outer_imm = 0;
   {
      nir_scalar s = chase_scalar_movs(addr);
      if (nir_scalar_is_alu(s) && nir_scalar_alu_op(s) == nir_op_iadd) {
         nir_scalar s0 = nir_scalar_chase_alu_src(s, 0);
         nir_scalar s1 = nir_scalar_chase_alu_src(s, 1);
         if (nir_scalar_is_const(s1)) {
            uint64_t k = nir_scalar_as_uint(s1);
            if (k > 0 && k <= 255) {
               inner = nir_mov_scalar(b, s0);
               outer_imm = (uint32_t)k;
            }
         } else if (nir_scalar_is_const(s0)) {
            uint64_t k = nir_scalar_as_uint(s0);
            if (k > 0 && k <= 255) {
               inner = nir_mov_scalar(b, s1);
               outer_imm = (uint32_t)k;
            }
         }
      }
   }

   /* Case 1: Direct `base_64 + u2u64(off_32)` or `base_64 + const_u32`. */
   nir_def *d_base = NULL, *d_off = NULL;
   if (try_split_direct_uadd32(b, inner, &d_base, &d_off)) {
      *base_out = d_base;
      *off_out = d_off;
      *imm_base_out = outer_imm;
      return;
   }

   /* Case 2 (opt-in mode >= 2): Bounds-contained `bcsel(cond, T, F)`. */
   nir_scalar s = chase_scalar_movs(inner);
   if (allow_bcsel && nir_scalar_is_alu(s) && nir_scalar_alu_op(s) == nir_op_bcsel) {
      nir_scalar cond_s = nir_scalar_chase_alu_src(s, 0);
      nir_def *t_def = nir_mov_scalar(b, nir_scalar_chase_alu_src(s, 1));
      nir_def *f_def = nir_mov_scalar(b, nir_scalar_chase_alu_src(s, 2));

      nir_def *bt = NULL, *ot = NULL;
      nir_def *bf = NULL, *of = NULL;
      bool split_t = try_split_direct_uadd32(b, t_def, &bt, &ot);
      bool split_f = try_split_direct_uadd32(b, f_def, &bf, &of);

      if (split_t || split_f) {
         nir_def *cond = nir_mov_scalar(b, cond_s);
         *base_out = nir_bcsel(b, cond, split_t ? bt : t_def, split_f ? bf : f_def);
         *off_out = nir_bcsel(b, cond,
                              split_t ? ot : nir_imm_int(b, 0),
                              split_f ? of : nir_imm_int(b, 0));
         *imm_base_out = outer_imm;
         return;
      }
   }

   /* Case 3: Plain `ptr_64 + small_imm` (0 < outer_imm <= 255) -> `ldg g[ptr + imm]`. */
   if (outer_imm > 0) {
      *base_out = inner;
      *off_out = nir_imm_int(b, 0);
      *imm_base_out = outer_imm;
   }
}

static nir_def *
lower_64b_global(nir_builder *b, nir_instr *instr, void *data)
{
   struct ir3_compiler *compiler = data;
   int ldg_mode = (compiler && compiler->gen >= 7) ? ir3_bda_ldg_a_mode() : 0;
   bool allow_split = ldg_mode > 0;
   bool allow_bcsel = ldg_mode >= 2;

   nir_intrinsic_instr *intr = nir_instr_as_intrinsic(instr);
   if (intr->intrinsic != nir_intrinsic_store_global) {
      unsigned num_comp = nir_intrinsic_dest_components(intr);

      /* load_global_constant is redundant and should be removed, because we can
       * express the same thing with extra access flags, but for now translate
       * it to load_global_ir3 with those extra flags.
       */
      enum gl_access_qualifier access = nir_intrinsic_access(intr);
      if (intr->intrinsic == nir_intrinsic_load_global_constant)
         access |= ACCESS_NON_WRITEABLE | ACCESS_CAN_REORDER;

      nir_def *base = intr->src[0].ssa;
      nir_def *off = nir_imm_int(b, 0);
      uint32_t imm_base = 0;
      if (allow_split)
         split_global_addr_a7xx(b, intr->src[0].ssa, allow_bcsel, &base, &off, &imm_base);

      return nir_load_global_ir3(b, num_comp, intr->def.bit_size,
                                 base, off,
                                 .access = access,
                                 .base = imm_base);
   } else {
      nir_def *base = intr->src[1].ssa;
      nir_def *off = nir_imm_int(b, 0);
      uint32_t imm_base = 0;
      if (allow_split)
         split_global_addr_a7xx(b, intr->src[1].ssa, allow_bcsel, &base, &off, &imm_base);

      nir_store_global_ir3(b, intr->src[0].ssa, base, off,
                           .access = nir_intrinsic_access(intr),
                           .base = imm_base);
      return NIR_LOWER_INSTR_PROGRESS_REPLACE;
   }
}

bool
ir3_nir_lower_64b_global(nir_shader *shader, struct ir3_compiler *compiler)
{
   return nir_shader_lower_instructions(
         shader, lower_64b_global_filter,
         lower_64b_global, compiler);
}"""
    return replace_once(src, old, new, "ir3_nir_lower_64b.c: split_global_addr_a7xx")


def patch_ir3_a6xx_c(src: str) -> str:
    """Upstream Mesa 16f569e2: interpret const @load/store_global_ir3 offset as unsigned."""
    old = """   struct ldg_stg_offset offset = {};
   nir_src *offset_src = nir_get_io_offset_src(intr);
   int32_t base = nir_intrinsic_base(intr);
   unsigned offset_shift = nir_intrinsic_offset_shift(intr);
   struct ir3_builder *b = &ctx->build;

   if (nir_src_is_const(*offset_src)) {
      int32_t full_imm_offset = base + nir_src_as_int(*offset_src);
      int32_t full_imm_offset_bytes = full_imm_offset << offset_shift;

      /* ldg/stg offset immediate is 13 bits. Note that ldg/stg use byte offsets
       * even on a6xx.
       */
      if (full_imm_offset_bytes < (1 << 12) &&
          full_imm_offset_bytes >= -(1 << 12)) {"""

    new = """   struct ldg_stg_offset offset = {};
   nir_src *offset_src = nir_get_io_offset_src(intr);
   uint32_t base = nir_intrinsic_base(intr);
   unsigned offset_shift = nir_intrinsic_offset_shift(intr);
   struct ir3_builder *b = &ctx->build;

   if (nir_src_is_const(*offset_src)) {
      uint32_t full_imm_offset = base + nir_src_as_uint(*offset_src);
      uint32_t full_imm_offset_bytes = full_imm_offset << offset_shift;

      /* ldg/stg offset immediate is 13 bits signed but we only get unsigned
       * offsets out of NIR so we can only use 12 of those bits. Note that
       * ldg/stg use byte offsets even on a6xx. (Upstream Mesa 16f569e2.)
       */
      if (full_imm_offset_bytes < (1 << 12)) {"""
    return replace_once(src, old, new, "ir3_a6xx.c: upstream 16f569e2 unsigned global const offset")


def patch_ir3_nir_opt_preamble_c(src: str) -> str:
    """Extend T25-2 BDA preamble containment matcher to also recognize G26-split load_global_ir3."""
    old = """   if (!nir_src_is_const(intr->src[1]))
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
   if (off <= 65536 &&"""

    new = """   bool off_is_const = nir_src_is_const(intr->src[1]);
   uint32_t off = off_is_const ? nir_src_as_uint(intr->src[1]) : 0;
   uint32_t imm_base = (uint32_t)nir_intrinsic_base(intr);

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

   /* Pattern 1B (G26-split): Push-constant SlotGuestBase directly in src[0]
    * with constant SLOT_ADDRESS_BIAS (0x80000000..0x80010000) in src[1]+base.
    */
   if (off_is_const) {
      uint64_t total_off = (uint64_t)off + (uint64_t)imm_base;
      if (total_off >= 0x80000000ull && total_off <= 0x80010000ull &&
          ir3_is_push_const_scalar(lo_def, lo_comp) &&
          ir3_is_push_const_scalar(hi_def, hi_comp)) {
         return true;
      }
   }

   if (nir_def_instr_type(lo_def) != nir_instr_type_alu ||
       nir_def_instr_type(hi_def) != nir_instr_type_alu)
      return false;

   nir_alu_instr *lo_alu = nir_def_as_alu(lo_def);
   nir_alu_instr *hi_alu = nir_def_as_alu(hi_def);

   /* Pattern 2 / 2B: Dynamic bounds-contained bcsel(inb, addr, zero_sink),
    * where ZeroAddress is a 16-byte push-constant sink. Accepts either
    * src[1] == 0 (unsplit) or src[1] == bcsel(inb, off, 0) (G26 mode 2) with
    * the exact same condition `inb` and imm_base == 0.
    */
   if (lo_alu->op == nir_op_bcsel && hi_alu->op == nir_op_bcsel &&
       imm_base == 0) {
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
         if (off_is_const && off == 0)
            return true;

         nir_def *off_def = intr->src[1].ssa;
         unsigned off_comp = 0;
         if (ir3_trace_scalar(&off_def, &off_comp) &&
             nir_def_instr_type(off_def) == nir_instr_type_alu) {
            nir_alu_instr *off_alu = nir_def_as_alu(off_def);
            if (off_alu->op == nir_op_bcsel) {
               nir_def *c_off = off_alu->src[0].src.ssa;
               unsigned c_off_c = off_alu->src[0].swizzle[off_comp];
               uint32_t fallback_off = 1;
               if (ir3_trace_scalar(&c_off, &c_off_c) &&
                   c_off == c_lo && c_off_c == c_lo_c &&
                   ir3_is_const_u32(off_alu->src[2].src.ssa,
                                    off_alu->src[2].swizzle[off_comp],
                                    &fallback_off) &&
                   fallback_off == 0) {
                  return true;
               }
            }
         }
      }
   }

   /* Pattern 1A: Unsplit static slot SLOT_ADDRESS_BIAS (0x80000000 + small
    * constant field offset <= 65536) added to push-constant SlotGuestBase with
    * 64-bit carry into hi_alu.
    */
   if (off_is_const && off <= 65536 && imm_base <= 65536 &&"""
    return replace_once(src, old, new, "ir3_nir_opt_preamble.c: sync BDA matcher with G26 ldg.a")


def patch_tu_pipeline_cc(src: str) -> str:
    """Upstream Mesa e9532f4a: QCTDD11454083 A830 degenerate indexed-draw GPC fault workaround."""
    old = """   tu_cs_emit_regs(cs, VPC_RAST_CNTL(CHIP, polygon_mode));

   tu_cs_emit_regs(cs,
                   PC_DGEN_RAST_CNTL(CHIP, polygon_mode));"""

    new = """   tu_cs_emit_regs(cs, VPC_RAST_CNTL(CHIP, polygon_mode));

   /* Upstream Mesa e9532f4a (QCTDD11454083): On A830 without PC_CHICKEN_BITS_3
    * bit 20, indexed draws with >=32768 degenerate triangles can GPC-fault when
    * PC_DGEN_RAST_CNTL is TRIANGLES. Passing them as LINES avoids the fault.
    */
   enum a6xx_polygon_mode pc_polygon_mode = polygon_mode;
   if (CHIP == A8XX && pc_polygon_mode == POLYMODE6_TRIANGLES)
      pc_polygon_mode = POLYMODE6_LINES;

   tu_cs_emit_regs(cs,
                   PC_DGEN_RAST_CNTL(CHIP, pc_polygon_mode));"""
    return replace_once(src, old, new, "tu_pipeline.cc: QCTDD11454083 A830 PC_DGEN_RAST_CNTL")


PATCHERS = {
    "src/freedreno/ir3/ir3.h": patch_ir3_h,
    "src/freedreno/ir3/ir3.c": patch_ir3_c,
    "src/freedreno/ir3/ir3_ra.c": patch_ir3_ra_c,
    "src/freedreno/ir3/ir3_nir.h": patch_ir3_nir_h,
    "src/freedreno/ir3/ir3_nir.c": patch_ir3_nir_c,
    "src/freedreno/ir3/ir3_nir_lower_64b.c": patch_ir3_nir_lower_64b_c,
    "src/freedreno/ir3/ir3_a6xx.c": patch_ir3_a6xx_c,
    "src/freedreno/ir3/ir3_nir_opt_preamble.c": patch_ir3_nir_opt_preamble_c,
    "src/freedreno/vulkan/tu_pipeline.cc": patch_tu_pipeline_cc,
}


def main() -> int:
    preserved: dict[str, str] = {}
    for p in sorted(OUT.glob("libvulkan_freedreno_gpu*.dylib")):
        if p.name != OUT_NAME:
            preserved[p.name] = sha256_file(p)
    for p in sorted(OUT.glob("RedwoodMetal_gpu*")):
        preserved[p.name] = sha256_file(p)
    assert "libvulkan_freedreno_gpu25.dylib" in preserved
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
        b"TU_IR3_A830_MAX_WAVES",
        b"TU_IR3_LDG_A_MODE",
        b"TU_IR3_NO_BDA_LDG_A",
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
    print("TURNIP_GPU26_V59_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
