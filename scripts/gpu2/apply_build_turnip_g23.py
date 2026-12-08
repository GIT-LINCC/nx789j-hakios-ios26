#!/usr/bin/env python3
"""Snapshot-backed incremental builder for Turnip G23/v58 (libvulkan_freedreno_gpu23.dylib).

Builds cleanly on top of verified Turnip G22 (`T22-1` IB1 preemptible compute dispatch slicing
remains 100% intact; NEVER modifies gpu1..gpu22 or RedwoodMetal_gpu1..gpu29!) and backports
three verified upstream Mesa Freedreno `ir3` improvements targeting Adreno 830 (`ImageIO`
`xdr::convert_gainmap_image_to_image_loop` + `metal2vulkan` BDA shaders):

  - T23-1 (Upstream Mesa `bd05ab63` / MR !37138 — `ir3_nir.h`, `ir3_nir_analyze_ubo_ranges.c`,
      `ir3_nir_opt_preamble.c`):
      * `metal2vulkan` emits all read-only `constant` (`addrspace(2)`) Argument Buffers as
        `NonWritable` `PhysicalStorageBuffer` (`nir_intrinsic_load_global_ir3` with
        `ACCESS_NON_WRITEABLE | ACCESS_CAN_REORDER`, without `ACCESS_CAN_SPECULATE`).
      * Previously `ir3_nir_opt_preamble.c:instr_cost()` had no case for
        `nir_intrinsic_load_global_ir3` and returned `0`, while `ir3_nir_lower_const_global_loads`
        required `ACCESS_CAN_SPECULATE`, so NEITHER pass hoisted uniform BDA argument-buffer loads
        into the once-per-workgroup shader preamble (`c[]` const regs) — every invocation executed
        redundant per-thread `ldg` global loads and burned per-thread GPRs (`ImageIO` HDR GainMap
        `convert_gainmap_image_to_image_loop` reads ~1.4 KB across 6 uniform constant buffers!).
      * Backports `ir3_nir_can_lower_to_ldg_k()` and returns cost `8` (instead of `0`) in
        `instr_cost()` for non-`ldg.k` `nir_intrinsic_load_global_ir3` loads, hoisting uniform
        top-level BDA loads into the shader preamble while preserving zero speculative SMMU fault
        risk (`set_speculate` untouched).
  - T23-2 (Upstream Mesa `71b1ea63` / MR !46919 — `ir3_cf.c`):
      * Fixes silent upper-8-bit data corruption in `ir3_cf` conversion folding by requiring all
        SSA uses of a folded source to convert to the same destination `type_size()` (preventing
        mixed `u16->u8` and `u16->u32` uses from being folded together).
  - T23-3 (Upstream Mesa `df4ac901` / MR !45928 — `ir3_merge_regs.c`):
      * Keeps separate dominance stacks (`a_dom` / `b_dom`) in `merge_sets_interfere()` and tests
        interference strictly against `other_dom`, accelerating `ir3_ra` compilation up to 20x on
        large multi-switch uber-shaders with bit-identical IR3 output.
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
PRE = ROOT / ".g23_turnip_pre"

OUT_NAME = "libvulkan_freedreno_gpu23.dylib"
PATCH_NAME = "g23-v58-turnip-bda-preamble-ir3.patch"

MESON = "/root/hakios-nx789j/mesa-venv/bin/meson"
CLT_BIN = "/opt/unixnu-linux/CommandLineTools/usr/bin"
INT = f"{CLT_BIN}/install_name_tool"
STRIP = f"{CLT_BIN}/strip"
NM = f"{CLT_BIN}/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

FILES = (
    "src/freedreno/ir3/ir3_nir.h",
    "src/freedreno/ir3/ir3_nir_analyze_ubo_ranges.c",
    "src/freedreno/ir3/ir3_nir_opt_preamble.c",
    "src/freedreno/ir3/ir3_cf.c",
    "src/freedreno/ir3/ir3_merge_regs.c",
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


def replace_once(text: str, old: str, new: str, label: str) -> str:
    c = text.count(old)
    assert c == 1, f"{label}: expected 1 match, got {c}"
    return text.replace(old, new, 1)


def write_if_changed(dst: Path, text: str) -> None:
    if dst.exists() and dst.read_text(encoding="utf-8") == text:
        return
    dst.write_text(text, encoding="utf-8", newline="\n")


def patch_ir3_nir_h(text: str) -> str:
    return replace_once(
        text,
        "bool ir3_nir_lower_const_global_loads(nir_shader *nir, struct ir3_shader_variant *v);\n"
        "bool ir3_nir_fixup_load_const_ir3(nir_shader *nir);",
        "bool ir3_nir_lower_const_global_loads(nir_shader *nir, struct ir3_shader_variant *v);\n"
        "bool ir3_nir_can_lower_to_ldg_k(nir_intrinsic_instr *intrin);\n"
        "bool ir3_nir_fixup_load_const_ir3(nir_shader *nir);",
        "ir3_nir.h:ir3_nir_can_lower_to_ldg_k",
    )


def patch_ir3_nir_analyze_ubo_ranges_c(text: str) -> str:
    return replace_once(
        text,
        """static bool
instr_is_load_const(nir_instr *instr)
{
   if (instr->type != nir_instr_type_intrinsic)
      return false;

   nir_intrinsic_instr *intrin = nir_instr_as_intrinsic(instr);
   nir_intrinsic_op op = intrin->intrinsic;

   if (op != nir_intrinsic_load_global_ir3)
      return false;

   /* TODO handle non-aligned accesses */
   if (nir_intrinsic_align_mul(intrin) < 16 ||
       nir_intrinsic_align_offset(intrin) % 16 != 0)
      return false;

   enum gl_access_qualifier access = nir_intrinsic_access(intrin);
   return (access & ACCESS_NON_WRITEABLE) && (access & ACCESS_CAN_SPECULATE);
}""",
        """bool
ir3_nir_can_lower_to_ldg_k(nir_intrinsic_instr *intrin)
{
   if (intrin->intrinsic != nir_intrinsic_load_global_ir3)
      return false;

   /* TODO handle non-aligned accesses */
   if (nir_intrinsic_align_mul(intrin) < 16 ||
       nir_intrinsic_align_offset(intrin) % 16 != 0)
      return false;

   enum gl_access_qualifier access = nir_intrinsic_access(intrin);
   return (access & ACCESS_NON_WRITEABLE) && (access & ACCESS_CAN_SPECULATE);
}

static bool
instr_is_load_const(nir_instr *instr)
{
   if (instr->type != nir_instr_type_intrinsic)
      return false;

   nir_intrinsic_instr *intrin = nir_instr_as_intrinsic(instr);
   return ir3_nir_can_lower_to_ldg_k(intrin);
}""",
        "ir3_nir_analyze_ubo_ranges.c:ir3_nir_can_lower_to_ldg_k",
    )


def patch_ir3_nir_opt_preamble_c(text: str) -> str:
    return replace_once(
        text,
        """         /* TODO: get actual numbers for ldc */
         return 8;
      }

      case nir_intrinsic_load_ssbo:""",
        """         /* TODO: get actual numbers for ldc */
         return 8;
      }

      case nir_intrinsic_load_global_ir3: {
         /* If we can lower this to ldg.k, that should be preferred as it can
          * use shared sources. Otherwise hoist uniform NonWritable BDA loads
          * (e.g. metal2vulkan constant Argument Buffers) into the preamble.
          */
         if (ir3_nir_can_lower_to_ldg_k(intrin))
            return 0;
         return 8;
      }

      case nir_intrinsic_load_ssbo:""",
        "ir3_nir_opt_preamble.c:load_global_ir3",
    )


def patch_ir3_cf_c(text: str) -> str:
    text = replace_once(
        text,
        """static bool
is_safe_conv(struct ir3_instruction *instr, type_t src_type, opc_t *src_opc,
             struct ir3_instruction *src_instr)
{
   if (instr->opc != OPC_MOV)
      return false;

   /* Only allow half->full or full->half without any type conversion (like
    * int to float).
    */
   if (type_size(instr->cat1.src_type) == type_size(instr->cat1.dst_type) ||
       full_type(instr->cat1.src_type) != full_type(instr->cat1.dst_type))
      return false;""",
        """static bool
is_safe_conv(struct ir3_instruction *instr, type_t src_type, type_t dst_type,
             opc_t *src_opc, struct ir3_instruction *src_instr)
{
   if (instr->opc != OPC_MOV)
      return false;

   /* Only allow half->full or full->half without any type conversion (like
    * int to float).
    */
   if (type_size(instr->cat1.src_type) == type_size(instr->cat1.dst_type) ||
       full_type(instr->cat1.src_type) != full_type(instr->cat1.dst_type))
      return false;

   /* All uses are retyped to dst_type, so they must convert to the same size
    * (u8 is a half type, so u16->u8 and u16->u32 can't both fold).
    */
   if (type_size(instr->cat1.dst_type) != type_size(dst_type))
      return false;""",
        "ir3_cf.c:is_safe_conv",
    )
    text = replace_once(
        text,
        """static bool
all_uses_safe_conv(struct ir3_instruction *conv_src, type_t src_type)
{
   opc_t opc = conv_src->opc;
   bool first = true;
   foreach_ssa_use (use, conv_src) {
      opc_t new_opc = conv_src->opc;
      if (!is_safe_conv(use, src_type, &new_opc, conv_src))
         return false;""",
        """static bool
all_uses_safe_conv(struct ir3_instruction *conv_src, type_t src_type,
                   type_t dst_type)
{
   opc_t opc = conv_src->opc;
   bool first = true;
   foreach_ssa_use (use, conv_src) {
      opc_t new_opc = conv_src->opc;
      if (!is_safe_conv(use, src_type, dst_type, &new_opc, conv_src))
         return false;""",
        "ir3_cf.c:all_uses_safe_conv",
    )
    text = replace_once(
        text,
        "   } else if (!all_uses_safe_conv(src, src_type)) {",
        "   } else if (!all_uses_safe_conv(src, src_type, conv->cat1.dst_type)) {",
        "ir3_cf.c:try_conversion_folding",
    )
    return text


def patch_ir3_merge_regs_c(text: str) -> str:
    return replace_once(
        text,
        """   struct merge_def dom[a->regs_count + b->regs_count];
   unsigned a_index = 0, b_index = 0;
   int dom_index = -1;

   /* Reject trying to merge the sets if the alignment doesn't work out */
   if ((a->alignment + b_offset) % b->alignment != 0)
      return true;

   while (a_index < a->regs_count || b_index < b->regs_count) {
      struct merge_def current;
      if (a_index == a->regs_count) {
         current.reg = b->regs[b_index];
         current.offset = current.reg->merge_set_offset + b_offset;
         b_index++;
      } else if (b_index == b->regs_count) {
         current.reg = a->regs[a_index];
         current.offset = current.reg->merge_set_offset;
         a_index++;
      } else {
         if (def_after(b->regs[b_index], a->regs[a_index])) {
            current.reg = a->regs[a_index];
            current.offset = current.reg->merge_set_offset;
            a_index++;
         } else {
            current.reg = b->regs[b_index];
            current.offset = current.reg->merge_set_offset + b_offset;
            b_index++;
         }
      }

      while (dom_index >= 0 &&
             !def_dominates(dom[dom_index].reg, current.reg)) {
         dom_index--;
      }

      /* TODO: in the original paper, just dom[dom_index] needs to be
       * checked for interference. We implement the value-chasing extension
       * as well as support for sub-registers, which complicates this
       * significantly because it's no longer the case that if a dominates b
       * dominates c and a and b don't interfere then we only need to check
       * interference between b and c to be sure a and c don't interfere --
       * this means we may have to check for interference against values
       * higher in the stack then dom[dom_index]. In the paper there's a
       * description of a way to do less interference tests with the
       * value-chasing extension, but we'd have to come up with something
       * ourselves for handling the similar problems that come up with
       * allowing values to contain subregisters. For now we just test
       * everything in the stack.
       */
      for (int i = 0; i <= dom_index; i++) {
         if (can_skip_interference(&current, &dom[i]))
            continue;

         /* Ok, now we actually have to check interference. Since we know
          * that dom[i] dominates current, this boils down to checking
          * whether dom[i] is live after current.
          */
         if (ir3_def_live_after(live, dom[i].reg, current.reg->instr))
            return true;
      }

      dom[++dom_index] = current;
   }""",
        """   struct merge_def a_dom[a->regs_count];
   struct merge_def b_dom[b->regs_count];
   unsigned a_index = 0, b_index = 0;
   int a_dom_index = -1, b_dom_index = -1;

   /* Reject trying to merge the sets if the alignment doesn't work out */
   if ((a->alignment + b_offset) % b->alignment != 0)
      return true;

   while (a_index < a->regs_count || b_index < b->regs_count) {
      struct merge_def current;
      bool current_in_b;
      if (a_index == a->regs_count) {
         current.reg = b->regs[b_index];
         current.offset = current.reg->merge_set_offset + b_offset;
         current_in_b = true;
         b_index++;
      } else if (b_index == b->regs_count) {
         current.reg = a->regs[a_index];
         current.offset = current.reg->merge_set_offset;
         current_in_b = false;
         a_index++;
      } else {
         if (def_after(b->regs[b_index], a->regs[a_index])) {
            current.reg = a->regs[a_index];
            current.offset = current.reg->merge_set_offset;
            current_in_b = false;
            a_index++;
         } else {
            current.reg = b->regs[b_index];
            current.offset = current.reg->merge_set_offset + b_offset;
            current_in_b = true;
            b_index++;
         }
      }

      while (a_dom_index >= 0 &&
             !def_dominates(a_dom[a_dom_index].reg, current.reg)) {
         a_dom_index--;
      }
      while (b_dom_index >= 0 &&
             !def_dominates(b_dom[b_dom_index].reg, current.reg)) {
         b_dom_index--;
      }

      /* TODO: in the original paper, just other_dom[other_dom_index] needs to be
       * checked for interference. We implement the value-chasing extension
       * as well as support for sub-registers, which complicates this
       * significantly because it's no longer the case that if a dominates b
       * dominates c and a and b don't interfere then we only need to check
       * interference between b and c to be sure a and c don't interfere --
       * this means we may have to check for interference against values
       * higher in the stack then other_dom[other_dom_index]. In the paper there's a
       * description of a way to do less interference tests with the
       * value-chasing extension, but we'd have to come up with something
       * ourselves for handling the similar problems that come up with
       * allowing values to contain subregisters. For now we just test
       * everything in the other merge set's stack.
       */
      struct merge_def *other_dom = current_in_b ? a_dom : b_dom;
      int other_dom_index = current_in_b ? a_dom_index : b_dom_index;
      for (int i = 0; i <= other_dom_index; i++) {
         if (can_skip_interference(&current, &other_dom[i]))
            continue;

         /* Ok, now we actually have to check interference. Since we know
          * that other_dom[i] dominates current, this boils down to checking
          * whether other_dom[i] is live after current.
          */
         if (ir3_def_live_after(live, other_dom[i].reg, current.reg->instr))
            return true;
      }

      if (current_in_b)
         b_dom[++b_dom_index] = current;
      else
         a_dom[++a_dom_index] = current;
   }""",
        "ir3_merge_regs.c:merge_sets_interfere",
    )


PATCHERS = {
    "src/freedreno/ir3/ir3_nir.h": patch_ir3_nir_h,
    "src/freedreno/ir3/ir3_nir_analyze_ubo_ranges.c": patch_ir3_nir_analyze_ubo_ranges_c,
    "src/freedreno/ir3/ir3_nir_opt_preamble.c": patch_ir3_nir_opt_preamble_c,
    "src/freedreno/ir3/ir3_cf.c": patch_ir3_cf_c,
    "src/freedreno/ir3/ir3_merge_regs.c": patch_ir3_merge_regs_c,
}


def main() -> int:
    preserved: dict[str, str] = {}
    for p in sorted(OUT.glob("libvulkan_freedreno_gpu*.dylib")):
        if p.name != OUT_NAME:
            preserved[p.name] = sha256_file(p)
    for p in sorted(OUT.glob("RedwoodMetal_gpu*")):
        preserved[p.name] = sha256_file(p)
    assert "libvulkan_freedreno_gpu22.dylib" in preserved
    assert "RedwoodMetal_gpu29" in preserved

    # Verify T22-1 IB1 slicing is still active in mesa-gpu before layering T23
    tu_cb = (MESA / "src/freedreno/vulkan/tu_cmd_buffer.cc").read_text(encoding="utf-8")
    assert "TU_DARWIN_CS_SLICE_IB_SPLIT" in tu_cb, "T22-1 missing from mesa-gpu/tu_cmd_buffer.cc"

    PRE.mkdir(parents=True, exist_ok=True)
    diff_chunks: list[str] = []
    for rel in FILES:
        dst = MESA / rel
        snap = PRE / Path(rel).name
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
    for m in (b"TU_DARWIN_CS_SLICE_BUDGET", b"TU_DARWIN_CS_SLICE_IB_SPLIT", b"TU_DARWIN_SYNC_OPT", b"load_draw_id_offset_ir3"):
        assert m in raw, f"Missing marker {m!r}"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)

    for name, expected in preserved.items():
        got = sha256_file(OUT / name)
        assert got == expected, f"Preserved artifact modified: {name}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK", flush=True)
    print(f"SHA256 {OUT_NAME} = {sha256_file(out_dylib)} ({out_dylib.stat().st_size:,} B)", flush=True)
    print("TURNIP_GPU23_V58_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
