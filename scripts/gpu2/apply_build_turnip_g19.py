#!/usr/bin/env python3
"""Snapshot-backed incremental builder for Turnip G19/v58 (libvulkan_freedreno_gpu19.dylib).

Builds cleanly on top of verified `libvulkan_freedreno_gpu18.dylib` (retaining gpu15
CLOCK_MONOTONIC_RAW + EXT_pipeline_robustness, gpu16 T16-1..T16-6, gpu17 T17-1..T17-3,
and gpu18 A8XX 32B LRZ pitch + slice-aware partial LRZ fast-clear) and backports 5
verified UNAPPLIED upstream Mesa `main` optimizations & correctness fixes:
  - T19-1 (Mesa MR !46398: fb383543 + f8f832ed + 9e285a37 — `ir3_sched.c`):
      Allow `a0.x`/`a1.x` writes to be scheduled early (`addr0_scheduled_uses >= 4`,
      `addr1_scheduled_uses >= 1`), drastically reducing register spills & preamble
      register pressure (upstream shader-db: STPs -99.60%, LDPs -99.60%,
      Early Preamble +15.46%, Preamble Instrs -4.06%, Full regs -1.55%, MaxWaves +0.93%).
  - T19-2 (Mesa MR !46495: 2860cb49 — `ir3_nir_opt_preamble.c`):
      Don't align preamble constant allocations to `const_upload_unit` (upstream
      shader-db across 70,483 shaders: Constlen -10.78%, Preamble Instrs -0.27%).
  - T19-3 (Mesa MR !46588: 3fb7bed4, `Cc: mesa-stable` — `ir3_context.c`):
      Run `nir_opt_algebraic_late` to a fixed point in `ir3_context_init()`, preventing
      `Unhandled ALU op: fmadz` compiler crashes after `ir3_nir_lower_imul`.
  - T19-4 (Mesa MR !46592: 245fb9d0 + MR !46779: 497c9e9e — `tu_shader.cc`, `tu_pipeline.cc`):
      Initialize `dynamic_descriptor_sizes[i] = -1` in `tu_shader_init()` (fixes A8xx/A7xx
      GPL independent-sets dynamic descriptor base corruption: 12 Fail -> 480/480 Pass)
      and bind `empty_fs`/`empty_fs_fdm` when linking complete GPL pipelines with static
      `rasterizerDiscardEnable` without an FS library.
  - T19-5 (Mesa MR !46194: 793bc53b — `tu_pass.cc`):
      Synchronize `subpass->input_attachments[i + 1]` and `[0]` when MSRTSS allocates
      internal multisampled GMEM attachments in `tu_setup_dynamic_render_pass()`.

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies libvulkan_freedreno_gpu1..gpu18.dylib).
"""
from __future__ import annotations

import difflib
import hashlib
import os
import subprocess
from pathlib import Path

ROOT = Path("/root/hakios-nx789j-gpu")
MESA = ROOT / "mesa-gpu"
BUILD = ROOT / "build-turnip-gpu1"
OUT = ROOT / "out"
PRE = ROOT / ".g19_turnip_pre"

OUT_NAME = "libvulkan_freedreno_gpu19.dylib"
PATCH_NAME = "g19-v58-turnip-ir3-sched-preamble.patch"

MESON = "/root/hakios-nx789j/mesa-venv/bin/meson"
CLT_BIN = "/opt/unixnu-linux/CommandLineTools/usr/bin"
INT = f"{CLT_BIN}/install_name_tool"
STRIP = f"{CLT_BIN}/strip"
OTOOL = f"{CLT_BIN}/otool"
NM = f"{CLT_BIN}/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

MODIFIED_FILES = [
    "src/freedreno/ir3/ir3_sched.c",
    "src/freedreno/ir3/ir3_nir_opt_preamble.c",
    "src/freedreno/ir3/ir3_context.c",
    "src/freedreno/vulkan/tu_shader.cc",
    "src/freedreno/vulkan/tu_pipeline.cc",
    "src/freedreno/vulkan/tu_pass.cc",
]


def clt_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"{CLT_BIN}:/opt/unixnu-linux/llvm/bin:/root/hakios-nx789j/mesa-venv/bin:" + env.get("PATH", "")
    return env


def run(cmd: list[str], cwd: Path | None = None, capture: bool = False, use_clt: bool = True) -> str:
    print(f"+ {' '.join(cmd)}", flush=True)
    res = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=clt_env() if use_clt else os.environ.copy(),
        capture_output=capture,
        text=True,
        check=True,
    )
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


def ensure_and_restore_snapshots() -> None:
    PRE.mkdir(parents=True, exist_ok=True)
    for rel in MODIFIED_FILES:
        snap = PRE / rel.replace("/", "__")
        dst = MESA / rel
        assert dst.is_file(), f"Missing mesa file: {dst}"
        if not snap.is_file():
            # Freeze pristine gpu18 state before any G19 edits.
            snap.write_bytes(dst.read_bytes())
        else:
            write_if_changed(dst, snap.read_text(encoding="utf-8"))


def patch_ir3_sched_c(text: str) -> str:
    # 1. struct ir3_sched_ctx: add ir + addr0_scheduled_uses + addr1_scheduled_uses (f8f832ed + 9e285a37)
    text = replace_once(
        text,
        """struct ir3_sched_ctx {
   struct ir3_compiler *compiler;
   struct ir3_block *block; /* the current block */
   struct dag *dag;

   struct list_head unscheduled_list; /* unscheduled instructions */
   struct ir3_instruction *scheduled; /* last scheduled instr */
   struct ir3_instruction *addr0;     /* current a0.x user, if any */
   struct ir3_instruction *addr1;     /* current a1.x user, if any */
   unsigned addr0_uses;               /* number of unscheduled uses of addr0 */
   unsigned addr1_uses;               /* number of unscheduled uses of addr1 */""",
        """struct ir3_sched_ctx {
   struct ir3 *ir;
   struct ir3_compiler *compiler;
   struct ir3_block *block; /* the current block */
   struct dag *dag;

   struct list_head unscheduled_list; /* unscheduled instructions */
   struct ir3_instruction *scheduled; /* last scheduled instr */
   struct ir3_instruction *addr0;     /* current a0.x user, if any */
   struct ir3_instruction *addr1;     /* current a1.x user, if any */
   unsigned addr0_uses;               /* number of unscheduled uses of addr0 */
   unsigned addr1_uses;               /* number of unscheduled uses of addr1 */
   unsigned addr0_scheduled_uses;     /* number of scheduled uses of addr0 */
   unsigned addr1_scheduled_uses;     /* number of scheduled uses of addr1 */""",
        "ir3_sched.c struct ir3_sched_ctx fields",
    )

    # 2. Forward declare split_addr() so schedule() can invoke it cleanly
    text = replace_once(
        text,
        """static void sched_node_add_dep(struct ir3_sched_ctx *ctx,
                               struct ir3_instruction *instr,
                               struct ir3_instruction *src, int i);""",
        """static void sched_node_add_dep(struct ir3_sched_ctx *ctx,
                               struct ir3_instruction *instr,
                               struct ir3_instruction *src, int i);
static struct ir3_instruction *split_addr(struct ir3_sched_ctx *ctx,
                                          struct ir3_instruction **addr,
                                          struct ir3_instruction **users,
                                          unsigned users_count);""",
        "ir3_sched.c forward-declare split_addr",
    )

    # 3. schedule(): allow splitting live addr0/addr1 & track scheduled_uses (9e285a37)
    text = replace_once(
        text,
        """   if (writes_addr0(instr)) {
      assert(ctx->addr0 == NULL);
      ctx->addr0 = instr;
      ctx->addr0_uses = instr->uses->entries;
   }

   if (writes_addr1(instr)) {
      assert(ctx->addr1 == NULL);
      ctx->addr1 = instr;
      ctx->addr1_uses = instr->uses->entries;
   }

   if (reads_addr0(instr)) {
      assert(instr->address->def->instr == ctx->addr0);
      assert(ctx->addr0_uses > 0);

      if (--ctx->addr0_uses == 0) {
         ctx->addr0 = NULL;
      }
   }

   if (reads_addr1(instr)) {
      assert(instr->address->def->instr == ctx->addr1);
      assert(ctx->addr1_uses > 0);

      if (--ctx->addr1_uses == 0) {
         ctx->addr1 = NULL;
      }
   }""",
        """   if (writes_addr0(instr)) {
      if (ctx->addr0) {
         split_addr(ctx, &ctx->addr0, ctx->ir->a0_users,
                    ctx->ir->a0_users_count);
      }

      ctx->addr0 = instr;
      ctx->addr0_uses = instr->uses->entries;
      ctx->addr0_scheduled_uses = 0;
   }

   if (writes_addr1(instr)) {
      if (ctx->addr1) {
         split_addr(ctx, &ctx->addr1, ctx->ir->a1_users,
                    ctx->ir->a1_users_count);
      }

      ctx->addr1 = instr;
      ctx->addr1_uses = instr->uses->entries;
      ctx->addr1_scheduled_uses = 0;
   }

   if (reads_addr0(instr)) {
      assert(instr->address->def->instr == ctx->addr0);
      assert(ctx->addr0_uses > 0);

      if (--ctx->addr0_uses == 0) {
         ctx->addr0 = NULL;
         ctx->addr0_scheduled_uses = 0;
      } else {
         ctx->addr0_scheduled_uses++;
      }
   }

   if (reads_addr1(instr)) {
      assert(instr->address->def->instr == ctx->addr1);
      assert(ctx->addr1_uses > 0);

      if (--ctx->addr1_uses == 0) {
         ctx->addr1 = NULL;
         ctx->addr1_scheduled_uses = 0;
      } else {
         ctx->addr1_scheduled_uses++;
      }
   }""",
        "ir3_sched.c schedule() addr split & scheduled_uses",
    )

    # 4. check_instr(): use ctx->ir + allow early a0.x (>=4 uses) and a1.x (>=1 use)
    text = replace_once(
        text,
        """   if (writes_addr0(instr)) {
      struct ir3 *ir = instr->block->shader;
      bool ready = false;
      for (unsigned i = 0; (i < ir->a0_users_count) && !ready; i++) {
         struct ir3_instruction *indirect = ir->a0_users[i];
         if (!indirect)
            continue;
         if (indirect->address->def != instr->dsts[0])
            continue;
         ready = could_sched(ctx, indirect, instr);
      }

      /* nothing could be scheduled, so keep looking: */
      if (!ready)
         return false;
   }

   if (writes_addr1(instr)) {
      struct ir3 *ir = instr->block->shader;
      bool ready = false;
      for (unsigned i = 0; (i < ir->a1_users_count) && !ready; i++) {
         struct ir3_instruction *indirect = ir->a1_users[i];
         if (!indirect)
            continue;
         if (indirect->address->def != instr->dsts[0])
            continue;
         ready = could_sched(ctx, indirect, instr);
      }

      /* nothing could be scheduled, so keep looking: */
      if (!ready)
         return false;
   }

   /* if this is a write to address/predicate register, and that
    * register is currently in use, we need to defer until it is
    * free:
    */
   if (writes_addr0(instr) && ctx->addr0) {
      assert(ctx->addr0 != instr);
      notes->addr0_conflict = true;
      return false;
   }

   if (writes_addr1(instr) && ctx->addr1) {
      assert(ctx->addr1 != instr);
      notes->addr1_conflict = true;
      return false;
   }""",
        """   if (writes_addr0(instr)) {
      struct ir3 *ir = ctx->ir;
      bool ready = false;
      for (unsigned i = 0; (i < ir->a0_users_count) && !ready; i++) {
         struct ir3_instruction *indirect = ir->a0_users[i];
         if (!indirect)
            continue;
         if (indirect->address->def != instr->dsts[0])
            continue;
         ready = could_sched(ctx, indirect, instr);
         if (ready)
            break;
      }

      /* nothing could be scheduled, so keep looking: */
      if (!ready)
         return false;
   }

   if (writes_addr1(instr)) {
      struct ir3 *ir = ctx->ir;
      bool ready = false;
      for (unsigned i = 0; (i < ir->a1_users_count) && !ready; i++) {
         struct ir3_instruction *indirect = ir->a1_users[i];
         if (!indirect)
            continue;
         if (indirect->address->def != instr->dsts[0])
            continue;
         ready = could_sched(ctx, indirect, instr);
         if (ready)
            break;
      }

      /* nothing could be scheduled, so keep looking: */
      if (!ready)
         return false;
   }

   /* if this is a write to address register, and that register is currently in
    * use, we need to defer until it is free. Don't defer it indefinitely,
    * though, as scheduling a new a0.x write might free up more instructions
    * that can lower register pressure.
    */
   if (writes_addr0(instr) && ctx->addr0 && ctx->addr0_scheduled_uses < 4) {
      assert(ctx->addr0 != instr);
      notes->addr0_conflict = true;
      return false;
   }

   /* Same as above but allow a1.x writes to be scheduled even earlier. */
   if (writes_addr1(instr) && ctx->addr1 && ctx->addr1_scheduled_uses < 1) {
      assert(ctx->addr1 != instr);
      notes->addr1_conflict = true;
      return false;
   }""",
        "ir3_sched.c check_instr() early a0/a1",
    )

    text = replace_once(
        text,
        """   if (is_kill_or_demote(instr)) {
      struct ir3 *ir = instr->block->shader;""",
        """   if (is_kill_or_demote(instr)) {
      struct ir3 *ir = ctx->ir;""",
        "ir3_sched.c check_instr() kill ctx->ir",
    )

    # 5. should_defer(): defer conflicting a0/a1 writes when other work is available
    text = replace_once(
        text,
        """   if (ctx->ss_index - ctx->first_outstanding_ss_index >= 8 && is_ss_producer(instr))
      return true;

   return false;
}""",
        """   if (ctx->ss_index - ctx->first_outstanding_ss_index >= 8 && is_ss_producer(instr))
      return true;

   if (writes_addr0(instr) && ctx->addr0)
      return true;
   if (writes_addr1(instr) && ctx->addr1)
      return true;

   return false;
}""",
        "ir3_sched.c should_defer() addr0/addr1",
    )

    # 6. split_addr() & sched_block() (fb383543) + ir3_sched() ctx->ir init (f8f832ed)
    text = replace_once(
        text,
        """   /* all remaining indirects remapped to new addr: */
   *addr = NULL;

   return new_addr;
}""",
        """   /* all remaining indirects remapped to new addr: */
   *addr = NULL;

   assert(new_addr);
   list_delinit(&new_addr->node);
   list_addtail(&new_addr->node, &ctx->unscheduled_list);

   /* If we produced a new instruction, do not schedule it next to
    * guarantee progress.
    */
   ctx->split = new_addr;

   return new_addr;
}""",
        "ir3_sched.c split_addr() queue & ctx->split",
    )

    text = replace_once(
        text,
        """      } else {
         struct ir3_instruction *new_instr = NULL;
         struct ir3 *ir = block->shader;

         /* nothing available to schedule.. if we are blocked on
          * address/predicate register conflict, then break the
          * deadlock by cloning the instruction that wrote that
          * reg:
          */
         if (notes.addr0_conflict) {
            new_instr =
               split_addr(ctx, &ctx->addr0, ir->a0_users, ir->a0_users_count);
         } else if (notes.addr1_conflict) {
            new_instr =
               split_addr(ctx, &ctx->addr1, ir->a1_users, ir->a1_users_count);
         } else {
            d("unscheduled_list:");
            foreach_instr (instr, &ctx->unscheduled_list)
               di(instr, "unscheduled: ");
            assert(0);
            ctx->error = true;
            return;
         }

         if (new_instr) {
            list_delinit(&new_instr->node);
            list_addtail(&new_instr->node, &ctx->unscheduled_list);
         }

         /* If we produced a new instruction, do not schedule it next to
          * guarantee progress.
          */
         ctx->split = new_instr;
      }""",
        """      } else {
         struct ir3 *ir = block->shader;

         /* nothing available to schedule.. if we are blocked on
          * address/predicate register conflict, then break the
          * deadlock by cloning the instruction that wrote that
          * reg:
          */
         if (notes.addr0_conflict) {
            split_addr(ctx, &ctx->addr0, ir->a0_users, ir->a0_users_count);
         } else if (notes.addr1_conflict) {
            split_addr(ctx, &ctx->addr1, ir->a1_users, ir->a1_users_count);
         } else {
            d("unscheduled_list:");
            foreach_instr (instr, &ctx->unscheduled_list)
               di(instr, "unscheduled: ");
            assert(0);
            ctx->error = true;
            return;
         }
      }""",
        "ir3_sched.c sched_block() split_addr cleanup",
    )

    text = replace_once(
        text,
        """int
ir3_sched(struct ir3 *ir)
{
   struct ir3_sched_ctx *ctx = rzalloc(NULL, struct ir3_sched_ctx);

   ctx->compiler = ir->compiler;""",
        """int
ir3_sched(struct ir3 *ir)
{
   struct ir3_sched_ctx *ctx = rzalloc(NULL, struct ir3_sched_ctx);

   ctx->ir = ir;
   ctx->compiler = ir->compiler;""",
        "ir3_sched.c ir3_sched() init ctx->ir",
    )
    return text


def patch_ir3_nir_opt_preamble_c(text: str) -> str:
    return replace_once(
        text,
        """   if (!v->binning_pass) {
      uint32_t preamble_size_vec4 =
         align(DIV_ROUND_UP(size, 4), v->compiler->const_upload_unit);
      ir3_const_alloc(&ir3_const_state_mut(v)->allocs, IR3_CONST_ALLOC_PREAMBLE,
                      preamble_size_vec4, v->compiler->const_upload_unit);
   }""",
        """   if (!v->binning_pass) {
      uint32_t preamble_size_vec4 = DIV_ROUND_UP(size, 4);
      ir3_const_alloc(&ir3_const_state_mut(v)->allocs, IR3_CONST_ALLOC_PREAMBLE,
                      preamble_size_vec4, v->compiler->const_upload_unit);
   }""",
        "ir3_nir_opt_preamble.c T19-2 preamble_size_vec4",
    )


def patch_ir3_context_c(text: str) -> str:
    return replace_once(
        text,
        """   /* nir_opt_algebraic() above would have unfused our ffmas, re-fuse them. */
   if (needs_late_alg) {
      NIR_PASS(progress, ctx->s, nir_opt_algebraic_late);
      NIR_PASS(progress, ctx->s, nir_opt_dce);
   }""",
        """   /* nir_opt_algebraic() above would have unfused our fmads, re-fuse them.
    * Loop, since it may also have re-formed fmulz that late fuses into fmadz.
    */
   if (needs_late_alg) {
      bool late_progress;
      do {
         late_progress = false;
         NIR_PASS(late_progress, ctx->s, nir_opt_algebraic_late);
      } while (late_progress);
      NIR_PASS(progress, ctx->s, nir_opt_dce);
   }""",
        "ir3_context.c T19-3 late algebraic fixed-point",
    )


def patch_tu_shader_cc(text: str) -> str:
    text = replace_once(
        text,
        """   shader->const_state.inline_uniforms_ubo.idx = -1;
   shader->const_state.bindless_base_addrs_ubo.idx = -1;

   return shader;
}""",
        """   shader->const_state.inline_uniforms_ubo.idx = -1;
   shader->const_state.bindless_base_addrs_ubo.idx = -1;

   for (unsigned i = 0; i < MAX_SETS; i++)
      shader->dynamic_descriptor_sizes[i] = -1;

   return shader;
}""",
        "tu_shader.cc T19-4 tu_shader_init dynamic_descriptor_sizes=-1",
    )

    text = replace_once(
        text,
        """   if (fragment_density_map && dev->physical_device->info->chip < 7)
      (*shader)->fs.lrz.status = TU_LRZ_FORCE_DISABLE_LRZ;

   for (unsigned i = 0; i < MAX_SETS; i++)
      (*shader)->dynamic_descriptor_sizes[i] = -1;

   struct ir3_shader_variant *cached =""",
        """   if (fragment_density_map && dev->physical_device->info->chip < 7)
      (*shader)->fs.lrz.status = TU_LRZ_FORCE_DISABLE_LRZ;

   struct ir3_shader_variant *cached =""",
        "tu_shader.cc T19-4 remove redundant tu_empty_fs_create loop",
    )
    return text


def patch_tu_pipeline_cc(text: str) -> str:
    return replace_once(
        text,
        """         if (!shaders[stage] && library->base.shaders[stage]) {
            shaders[stage] = library->base.shaders[stage];
            vk_pipeline_cache_object_ref(&shaders[stage]->base);
         }
      }
   }

   if (shaders[MESA_SHADER_VERTEX]) {""",
        """         if (!shaders[stage] && library->base.shaders[stage]) {
            shaders[stage] = library->base.shaders[stage];
            vk_pipeline_cache_object_ref(&shaders[stage]->base);
         }
      }
   }

   /* A complete pipeline may not have FS at all, which is allowed when rasterizer discard is statically enabled. */
   if (pipeline->type == TU_PIPELINE_GRAPHICS && !shaders[MESA_SHADER_FRAGMENT]) {
      assert(builder->graphics_state.rs && builder->graphics_state.rs->rasterizer_discard_enable &&
             !BITSET_TEST(builder->graphics_state.dynamic, MESA_VK_DYNAMIC_RS_RASTERIZER_DISCARD_ENABLE));
      shaders[MESA_SHADER_FRAGMENT] =
         builder->fragment_density_map ? builder->device->empty_fs_fdm : builder->device->empty_fs;
      vk_pipeline_cache_object_ref(&shaders[MESA_SHADER_FRAGMENT]->base);
   }

   if (shaders[MESA_SHADER_VERTEX]) {""",
        "tu_pipeline.cc T19-4 static rasterizer discard empty FS",
    )


def patch_tu_pass_cc(text: str) -> str:
    text = replace_once(
        text,
        """            subpass->color_attachments[i].attachment = att_idx;
            att->will_be_resolved =
               att_info->storeOp == VK_ATTACHMENT_STORE_OP_STORE;""",
        """            subpass->color_attachments[i].attachment = att_idx;
            subpass->input_attachments[i + 1].attachment = att_idx;
            att->will_be_resolved =
               att_info->storeOp == VK_ATTACHMENT_STORE_OP_STORE;""",
        "tu_pass.cc T19-5 MSRTSS color input attachment sync",
    )
    text = replace_once(
        text,
        """               att->user_att = subpass->depth_stencil_attachment.attachment;
               subpass->depth_stencil_attachment.attachment = att_idx;
               att->will_be_resolved =""",
        """               att->user_att = subpass->depth_stencil_attachment.attachment;
               subpass->depth_stencil_attachment.attachment = att_idx;
               subpass->input_attachments[0].attachment = att_idx;
               att->will_be_resolved =""",
        "tu_pass.cc T19-5 MSRTSS depth/stencil input attachment sync",
    )
    return text


def export_patch() -> Path:
    chunks: list[str] = []
    for rel in MODIFIED_FILES:
        snap = PRE / rel.replace("/", "__")
        cur = MESA / rel
        old_lines = snap.read_text(encoding="utf-8").splitlines(keepends=True)
        new_lines = cur.read_text(encoding="utf-8").splitlines(keepends=True)
        diff = list(difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{rel}", tofile=f"b/{rel}", n=3))
        assert diff, f"Empty diff for {rel}"
        chunks.extend(diff)
    out_patch = OUT / PATCH_NAME
    OUT.mkdir(parents=True, exist_ok=True)
    out_patch.write_text("".join(chunks), encoding="utf-8", newline="\n")
    raw = out_patch.read_bytes()
    assert b"\r" not in raw, "CR found in exported patch"
    print(f"Exported pure-LF patch {out_patch} ({len(raw)} B, sha256={sha256_file(out_patch)})", flush=True)
    return out_patch


def main() -> int:
    print("=== [1/6] Preparing/restoring frozen gpu18 snapshots ===", flush=True)
    ensure_and_restore_snapshots()

    print("=== [2/6] Applying verified upstream Mesa G19 chain (T19-1..T19-5) ===", flush=True)
    patches = (
        ("src/freedreno/ir3/ir3_sched.c", patch_ir3_sched_c),
        ("src/freedreno/ir3/ir3_nir_opt_preamble.c", patch_ir3_nir_opt_preamble_c),
        ("src/freedreno/ir3/ir3_context.c", patch_ir3_context_c),
        ("src/freedreno/vulkan/tu_shader.cc", patch_tu_shader_cc),
        ("src/freedreno/vulkan/tu_pipeline.cc", patch_tu_pipeline_cc),
        ("src/freedreno/vulkan/tu_pass.cc", patch_tu_pass_cc),
    )
    for rel, fn in patches:
        snap = PRE / rel.replace("/", "__")
        p = MESA / rel
        patched = fn(snap.read_text(encoding="utf-8"))
        assert "\r" not in patched, f"CR found in {rel}"
        write_if_changed(p, patched)
        print(f"  Patched {rel} OK", flush=True)

    # Confirm gpu15..gpu18 safety invariants remain intact
    rw_txt = (MESA / "src/freedreno/vulkan/tu_knl_darwin_redwood.h").read_text(encoding="utf-8")
    assert "TU_DARWIN_HOST_OMIT_CLEAN" not in rw_txt
    assert "CLOCK_MONOTONIC_RAW" in rw_txt
    dev_txt = (MESA / "src/freedreno/vulkan/tu_device.cc").read_text(encoding="utf-8")
    assert ".EXT_pipeline_robustness = true" in dev_txt

    print("=== [3/6] Exporting reproducible pure-LF patch ===", flush=True)
    export_patch()

    print("=== [4/6] Host ASan+UBSan regression suites (10/10) + deterministic Ninja compile ===", flush=True)
    assert (BUILD / "build.ninja").is_file(), f"Missing ninja build dir: {BUILD}"
    preserved: dict[str, str] = {}
    for hist_p in sorted(OUT.glob("libvulkan_freedreno_gpu*.dylib")):
        if hist_p.name != OUT_NAME:
            preserved[hist_p.name] = sha256_file(hist_p)
    assert "libvulkan_freedreno_gpu17.dylib" in preserved
    assert "libvulkan_freedreno_gpu18.dylib" in preserved

    for suite in (
        ["python3", str(ROOT / "scripts/test_turnip_redwood_g1_host.py")],
        ["python3", str(ROOT / "scripts/test_turnip_g11_sync_host.py")],
        ["python3", str(ROOT / "scripts/test_gpu_g12_v25_host.py")],
        ["python3", str(ROOT / "scripts/test_turnip_g13_v27_host.py")],
        ["python3", str(ROOT / "scripts/test_turnip_g14_v35_host.py"), "--check-source"],
        ["python3", str(ROOT / "scripts/test_turnip_g15r2_v36r2_host.py"), "--check-source"],
        ["python3", str(ROOT / "scripts/test_turnip_g16_v58_host.py"), "--check-source"],
        ["python3", str(ROOT / "scripts/test_turnip_g17_v58_host.py"), "--check-source"],
        ["python3", str(ROOT / "scripts/test_turnip_g18_v58_host.py"), "--check-source"],
        ["python3", str(ROOT / "scripts/test_turnip_g19_v58_host.py"), "--check-source"],
    ):
        run(suite, use_clt=False)

    full_diff = run(["git", "diff"], cwd=MESA, capture=True, use_clt=False)
    head = run(["git", "rev-parse", "HEAD"], cwd=MESA, capture=True, use_clt=False).strip()
    build_id = hashlib.sha256((head + "\n" + full_diff).encode("utf-8")).hexdigest()[:40]
    print(f"Deterministic 40-hex tu-build-id: {build_id}", flush=True)

    run([MESON, "configure", str(BUILD), f"-Dtu-build-id={build_id}"], use_clt=True)
    run(["ninja", "-j4", "-C", str(BUILD), "src/freedreno/vulkan/libvulkan_freedreno.dylib"], use_clt=True)

    built = BUILD / "src/freedreno/vulkan/libvulkan_freedreno.dylib"
    assert built.is_file(), f"Missing built dylib: {built}"
    out_dylib = OUT / OUT_NAME
    out_dylib.write_bytes(built.read_bytes())

    print("=== [5/6] install_name (/usr/lib), strip -x, ad-hoc arm64e codesign & verify ===", flush=True)
    run([INT, "-id", "/usr/lib/libvulkan_freedreno.dylib", str(out_dylib)], use_clt=True)
    run([STRIP, "-x", str(out_dylib)], use_clt=True)
    run([CODESIGN, "-s", "-", "-f", str(out_dylib)], use_clt=False)
    run([CODESIGN, "-v", str(out_dylib)], use_clt=False)

    print("=== [6/6] Binary ABI / symbol / marker / preservation gates ===", flush=True)
    ft = run(["file", str(out_dylib)], capture=True, use_clt=False).strip()
    print(f"  file: {ft}", flush=True)
    assert "arm64e" in ft and "PAC00" in ft, f"Expected arm64e PAC00 Mach-O: {ft}"

    otool_h = run([OTOOL, "-hv", str(out_dylib)], capture=True, use_clt=True)
    assert "ARM64" in otool_h and "DYLIB" in otool_h

    otool_l = run([OTOOL, "-L", str(out_dylib)], capture=True, use_clt=True).strip()
    deps_lines = otool_l.splitlines()
    assert "/usr/lib/libvulkan_freedreno.dylib" in deps_lines[1]
    for line in deps_lines[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Non-system dep: {dep}"

    nm_out = run([NM, "-gU", str(out_dylib)], capture=True, use_clt=True)
    for sym in (
        "_vk_icdGetInstanceProcAddr",
        "_tu_darwin_poll_stats",
        "_tu_pandora_render_stats",
        "_tu_render_mode_stats",
        "_tu_local_read_autotune_stats",
    ):
        assert sym in nm_out, f"Missing exported symbol: {sym}"
    assert "_tu_darwin_host_omit_stats" not in nm_out

    raw_bin = out_dylib.read_bytes()
    for m in (
        b"/private/var/mobile/Library/Caches/RedwoodMetal/mesa",
        b"TU_DARWIN_SYNC_OPT",
        b"TU_DARWIN_POLL_NEGCACHE_US",
        b"TU_DARWIN_NO_FENCE_CACHE",
        b"TU_AUTOTUNE_LOCAL_READ_GMEM",
        b"TU_DARWIN_CLOCK_UPTIME",
        b"VK_EXT_pipeline_robustness",
        b"load_draw_id_offset_ir3",
        b"Allocation size exceeds heap size",
        b"Out of heap memory",
        b"partial LRZ fast clear",
    ):
        assert m in raw_bin, f"Missing marker {m!r} in {OUT_NAME}"
        print(f"  marker OK: {m.decode('ascii')}", flush=True)
    for forbidden in (b"TU_DARWIN_HOST_OMIT_CLEAN", b"TU_DARWIN_WAIT_ANY_LEGACY_SLICE"):
        assert forbidden not in raw_bin, f"Forbidden marker in {OUT_NAME}: {forbidden!r}"

    for name, expected in preserved.items():
        got = sha256_file(OUT / name)
        assert got == expected, f"Historical artifact modified: {name}"
    print(f"  preserved {len(preserved)} historical Turnip artifacts intact OK", flush=True)

    print(f"SHA256 {OUT_NAME} = {sha256_file(out_dylib)} ({out_dylib.stat().st_size:,} B)", flush=True)
    print(f"tu-build-id = {build_id}", flush=True)
    print("TURNIP_GPU19_V58_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
