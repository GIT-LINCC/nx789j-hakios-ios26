#!/usr/bin/env python3
"""Snapshot-backed incremental builder for Turnip G16/v58 (libvulkan_freedreno_gpu16.dylib).

Builds cleanly on top of verified `libvulkan_freedreno_gpu15.dylib` (retaining T14-1r2
CLOCK_MONOTONIC_RAW + T14-4 EXT_pipeline_robustness, with zero T14-2/T14-3 residue) and
syncs 6 upstream-verified Mesa/Freedreno/Turnip/IR3 (2026-11..12) correctness & hot-path
performance wins applicable to SM8750 Adreno 830v2 (0x44050001):

  - T16-1 (Mesa 09a0d205 + cd38201d): tu_descriptor_set.{h,cc}
      Fix descriptor-set 64B hardware bindless alignment after vkResetDescriptorPool
      (TU_POOL_HEAP_START=0xc0ffee0000000000ull, TU_DESCRIPTOR_SET_ALIGNMENT=64), plus fix
      failed-alloc leak/UAF and accurate VK_ERROR_FRAGMENTED_POOL vs OUT_OF_POOL_MEMORY.
  - T16-2 (Mesa 2cf3bd78): tu_cmd_buffer.{h,cc}, tu_pipeline.cc
      Store `const struct tu_program_state *program` instead of copying the ~9 KB struct
      by value on every vkCmdBindPipeline(GRAPHICS).
  - T16-3 (Mesa 5d986098 + 923686d1 + 046f0aea): ir3.h
      Fix is_ss_producer() / is_sy_producer() HW sync classification:
        * Non-ALU uGPR writers (e.g. ldc.u) do not force spurious (ss);
        * OPC_RESINFO / OPC_RESBASE (without dummy dst) produce (ss);
        * Local/shared atomics (is_local_atomic) produce (ss), not (sy).
  - T16-4 (Mesa 93cf589e): ir3_ra.c
      Align calc_min_limit_pressure() full register footprint to vec4 (8 half-regs) and
      assert ctx->full.size >= max_pressure.full to prevent spillall crashes on complex shaders.
  - T16-5 (Mesa a21787b3 + 62c89fff + 98d11362): tu_common.h, tu_cmd_buffer.{h,cc}, tu_query_pool.cc
      Fix A7xx/A8xx occlusion-query async ZPASS_DONE / RB_DONE_TS ordering:
        * Write availability via RB_DONE_TS;
        * Wait on tu7_wait_for_rb_done(BR, clear=true) before resetting occlusion queries;
        * Flush TU_CMD_FLAG_WAIT_MEM_WRITES | TU_CMD_FLAG_WAIT_FOR_ME in copy_query_pool_results.
  - T16-6 (Mesa b1b55a64): tu_formats.cc
      Allow multisampling for VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT images when paired with
      VK_IMAGE_CREATE_MULTISAMPLED_RENDER_TO_SINGLE_SAMPLED_BIT_EXT (MSRTSS).

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies libvulkan_freedreno_gpu1..gpu15.dylib).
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
PRE = ROOT / ".g16_turnip_pre"

OUT_NAME = "libvulkan_freedreno_gpu16.dylib"
PATCH_NAME = "g16-v58-turnip-upstream-sync.patch"

MESON = "/root/hakios-nx789j/mesa-venv/bin/meson"
CLT_BIN = "/opt/unixnu-linux/CommandLineTools/usr/bin"
INT = f"{CLT_BIN}/install_name_tool"
STRIP = f"{CLT_BIN}/strip"
OTOOL = f"{CLT_BIN}/otool"
NM = f"{CLT_BIN}/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

MODIFIED_FILES = [
    "src/freedreno/vulkan/tu_descriptor_set.h",
    "src/freedreno/vulkan/tu_descriptor_set.cc",
    "src/freedreno/vulkan/tu_cmd_buffer.h",
    "src/freedreno/vulkan/tu_cmd_buffer.cc",
    "src/freedreno/vulkan/tu_pipeline.cc",
    "src/freedreno/vulkan/tu_common.h",
    "src/freedreno/vulkan/tu_query_pool.cc",
    "src/freedreno/vulkan/tu_formats.cc",
    "src/freedreno/ir3/ir3.h",
    "src/freedreno/ir3/ir3_ra.c",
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
            # Freeze pristine gpu15 state before any G16 edits.
            txt = dst.read_text(encoding="utf-8")
            assert "TU_POOL_HEAP_START" not in txt, f"{rel} already appears patched with G16!"
            assert "const struct tu_program_state *program;" not in txt, f"{rel} already has T16-2!"
            snap.write_text(txt, encoding="utf-8", newline="\n")
    print(f"Prepared frozen gpu15 baseline snapshots via {PRE}", flush=True)


def patch_tu_descriptor_set_h(text: str) -> str:
    old = """/* The vma heap reserves 0 to mean NULL; we have to offset by some amount to
 * ensure we can allocate the entire BO without hitting zero. The actual
 * amount doesn't matter.
 */
#define TU_POOL_HEAP_OFFSET 32"""
    new = """/* The bindless base address of a descriptor set must be 64-byte aligned.
 * Otherwise the hardware reads descriptors from the wrong place.
 * (Upstream Mesa cd38201d / T16-1)
 */
#define TU_DESCRIPTOR_SET_ALIGNMENT (4 * FDL6_TEX_CONST_DWORDS)"""
    return replace_once(text, old, new, "tu_descriptor_set.h TU_DESCRIPTOR_SET_ALIGNMENT")


def patch_tu_descriptor_set_cc(text: str) -> str:
    text = replace_once(
        text,
        """static inline uint8_t *
pool_base(struct tu_descriptor_pool *pool)
{
   return pool->host_bo ?: (uint8_t *) pool->bo->map;
}""",
        """static inline uint8_t *
pool_base(struct tu_descriptor_pool *pool)
{
   return pool->host_bo ?: (uint8_t *) pool->bo->map;
}

/* util_vma_heap uses 0 for a failed allocation, so heap offsets start at TU_POOL_HEAP_START instead of 0.
 * TU_POOL_HEAP_START is intentionally huge, to quickly detect any leaks of it, and it is a multiple of
 * TU_DESCRIPTOR_SET_ALIGNMENT, so an aligned heap offset is an aligned BO offset.
 * (Upstream Mesa 09a0d205 + cd38201d / T16-1)
 */
#define TU_POOL_HEAP_START 0xc0ffee0000000000ull

static void
tu_descriptor_pool_heap_init(struct tu_descriptor_pool *pool, uint64_t size)
{
   util_vma_heap_init(&pool->bo_heap, TU_POOL_HEAP_START, size);
   pool->bo_heap.alloc_high = false;
}

static VkResult
tu_descriptor_pool_heap_alloc(struct tu_descriptor_pool *pool, uint32_t size, uint32_t *offset)
{
   uint64_t addr = util_vma_heap_alloc(&pool->bo_heap, size, TU_DESCRIPTOR_SET_ALIGNMENT);
   if (!addr) {
      return pool->bo_heap.free_size >= size ? VK_ERROR_FRAGMENTED_POOL : VK_ERROR_OUT_OF_POOL_MEMORY;
   }

   assert(addr >= TU_POOL_HEAP_START && addr + size <= TU_POOL_HEAP_START + pool->size);
   *offset = addr - TU_POOL_HEAP_START;
   return VK_SUCCESS;
}

static void
tu_descriptor_pool_heap_free(struct tu_descriptor_pool *pool, uint32_t offset, uint32_t size)
{
   util_vma_heap_free(&pool->bo_heap, TU_POOL_HEAP_START + offset, size);
}""",
        "tu_descriptor_set.cc heap helpers",
    )

    text = replace_once(
        text,
        """      if (!pool->host_memory_base) {
         uint64_t pool_vma_offset =
            util_vma_heap_alloc(&pool->bo_heap, set->size, 1);
         if (!pool_vma_offset)
            return VK_ERROR_FRAGMENTED_POOL;

         assert(pool_vma_offset >= TU_POOL_HEAP_OFFSET &&
                pool_vma_offset <= pool->size + TU_POOL_HEAP_OFFSET);
         set->offset = pool_vma_offset - TU_POOL_HEAP_OFFSET;
         current_offset = set->offset;
      } else {
         if (current_offset + set->size > pool->size)
            return VK_ERROR_OUT_OF_POOL_MEMORY;

         pool->current_offset += set->size;
      }

      set->mapped_ptr = (uint32_t*)(pool_base(pool) + current_offset);""",
        """      if (!pool->host_memory_base) {
         VkResult result = tu_descriptor_pool_heap_alloc(pool, set->size, &set->offset);
         if (result != VK_SUCCESS) {
            vk_object_free(&device->vk, NULL, set);
            return result;
         }

         current_offset = set->offset;
      } else {
         if (current_offset + set->size > pool->size)
            return VK_ERROR_OUT_OF_POOL_MEMORY;

         pool->current_offset += set->size;
      }

      assert(current_offset % TU_DESCRIPTOR_SET_ALIGNMENT == 0);
      set->mapped_ptr = (uint32_t*)(pool_base(pool) + current_offset);""",
        "tu_descriptor_set.cc alloc",
    )

    text = replace_once(
        text,
        """   if (set->size) {
      util_vma_heap_free(&pool->bo_heap,
                         (uint64_t) set->offset + TU_POOL_HEAP_OFFSET,
                         set->size);
   }""",
        """   if (set->size)
      tu_descriptor_pool_heap_free(pool, set->offset, set->size);""",
        "tu_descriptor_set.cc free",
    )

    text = replace_once(
        text,
        """         util_vma_heap_init(&pool->bo_heap, TU_POOL_HEAP_OFFSET,
                            bo_size + TU_POOL_HEAP_OFFSET);
         pool->bo_heap.alloc_high = false;""",
        """         tu_descriptor_pool_heap_init(pool, bo_size);""",
        "tu_descriptor_set.cc CreateDescriptorPool heap init",
    )

    text = replace_once(
        text,
        """   if (!pool->host_memory_base && pool->size) {
      util_vma_heap_finish(&pool->bo_heap);
      util_vma_heap_init(&pool->bo_heap, TU_POOL_HEAP_OFFSET,
                         pool->size + TU_POOL_HEAP_OFFSET);
   }""",
        """   if (!pool->host_memory_base && pool->size) {
      util_vma_heap_finish(&pool->bo_heap);
      tu_descriptor_pool_heap_init(pool, pool->size);
   }""",
        "tu_descriptor_set.cc ResetDescriptorPool heap init",
    )
    return text


def patch_tu_common_h(text: str) -> str:
    return replace_once(
        text,
        """   TU_ONCHIP_BR_U_TRACE_BARRIER,
   TU_ONCHIP_BV_U_TRACE_BARRIER,""",
        """   TU_ONCHIP_BR_RB_DONE_BARRIER,
   TU_ONCHIP_BV_RB_DONE_BARRIER,""",
        "tu_common.h RB_DONE barrier onchip regs",
    )


def patch_tu_cmd_buffer_h(text: str) -> str:
    text = replace_once(
        text,
        """   struct tu_program_state program;""",
        """   /* Upstream Mesa 2cf3bd78 (T16-2): avoid ~9 KB memcpy per vkCmdBindPipeline. */
   const struct tu_program_state *program;""",
        "tu_cmd_buffer.h program ptr",
    )
    text = replace_once(
        text,
        """void
tu7_set_thread_both_patchpoint(struct tu_cmd_buffer *cmd,
                               struct tu_cs *cs);""",
        """void
tu7_set_thread_both_patchpoint(struct tu_cmd_buffer *cmd,
                               struct tu_cs *cs);

void
tu7_wait_for_rb_done(struct tu_cs *cs, enum cp_thread threads, bool clear);""",
        "tu_cmd_buffer.h tu7_wait_for_rb_done decl",
    )
    return text


def patch_tu_cmd_buffer_cc(text: str) -> str:
    # T16-5 (98d11362): generalize tu_wait_for_rb_done -> tu7_wait_for_rb_done
    text = replace_once(
        text,
        """static void
tu_wait_for_rb_done(struct tu_cs *cs, uint32_t onchip_addr, uint32_t seqno)
{
   tu_cs_emit_pkt7(cs, CP_EVENT_WRITE7, 4);
   tu_cs_emit(cs, CP_EVENT_WRITE7_0(
      .event = RB_DONE_TS,
      .write_src = EV_WRITE_USER_32B,
      .write_dst = EV_DST_ONCHIP,
      .write_enabled = true).value);
   tu_cs_emit_qw(cs, onchip_addr);
   tu_cs_emit(cs, seqno);

   tu_cs_emit_pkt7(cs, CP_WAIT_REG_MEM, 6);
   tu_cs_emit(cs, CP_WAIT_REG_MEM_0_FUNCTION(WRITE_EQ) | CP_WAIT_REG_MEM_0_POLL(POLL_ON_CHIP));
   tu_cs_emit_qw(cs, onchip_addr);
   tu_cs_emit(cs, CP_WAIT_REG_MEM_3_REF(seqno));
   tu_cs_emit(cs, CP_WAIT_REG_MEM_4_MASK(~0u));
   tu_cs_emit(cs, CP_WAIT_REG_MEM_5_DELAY_LOOP_CYCLES(2));
}

template <chip CHIP>
static void
tu_clone_trace_range(struct tu_cmd_buffer *cmd, struct tu_cs *cs,
                     struct u_trace *dst,
                     struct u_trace_iterator begin, struct u_trace_iterator end)
{
   if (u_trace_iterator_equal(begin, end))
      return;

   /* The only way to wait for tracepoint's RB_DONE_TS completion on A7XX+ is to wait
    * on a value it written, however neither we know the value tracepoint writes,
    * nor we can rely on previous value being zero. So we have to issue our own
    * RB_DONE_TS with known value and wait for it.
    */
    /* TODO: Maybe we can do this only when we copy from memory written by RB_DONE_TS? */
    if constexpr (CHIP >= A7XX) {
      static uint32_t seqno = 0;
      uint32_t value = p_atomic_add_return(&seqno, 1);

      /* BV can race BR so we cannot wait on the same addr in both since it can be overwritten. */
      tu_cond_exec_start(cs, CP_COND_REG_EXEC_0_MODE(THREAD_MODE) | CP_COND_REG_EXEC_0_BR);
      tu_wait_for_rb_done(cs, TU_ONCHIP_BR_U_TRACE_BARRIER, value);
      tu_cond_exec_end(cs);

      tu_cond_exec_start(cs, CP_COND_REG_EXEC_0_MODE(THREAD_MODE) | CP_COND_REG_EXEC_0_BV);
      tu_wait_for_rb_done(cs, TU_ONCHIP_BV_U_TRACE_BARRIER, value);
      tu_cond_exec_end(cs);
   }""",
        """static void
tu_emit_rb_done_ts(struct tu_cs *cs, uint32_t onchip_addr, uint32_t value)
{
   tu_cs_emit_pkt7(cs, CP_EVENT_WRITE7, 4);
   tu_cs_emit(cs, CP_EVENT_WRITE7_0(
      .event = RB_DONE_TS,
      .write_src = EV_WRITE_USER_32B,
      .write_dst = EV_DST_ONCHIP,
      .write_enabled = true).value);
   tu_cs_emit_qw(cs, onchip_addr);
   tu_cs_emit(cs, value);
}

static void
tu_wait_for_rb_done(struct tu_cs *cs, uint32_t onchip_addr, uint32_t seqno, bool clear)
{
   tu_emit_rb_done_ts(cs, onchip_addr, seqno);

   tu_cs_emit_pkt7(cs, CP_WAIT_REG_MEM, 6);
   tu_cs_emit(cs, CP_WAIT_REG_MEM_0_FUNCTION(WRITE_EQ) | CP_WAIT_REG_MEM_0_POLL(POLL_ON_CHIP));
   tu_cs_emit_qw(cs, onchip_addr);
   tu_cs_emit(cs, CP_WAIT_REG_MEM_3_REF(seqno));
   tu_cs_emit(cs, CP_WAIT_REG_MEM_4_MASK(~0u));
   tu_cs_emit(cs, CP_WAIT_REG_MEM_5_DELAY_LOOP_CYCLES(2));

   if (clear)
      tu_emit_rb_done_ts(cs, onchip_addr, 0);
}

/* Wait until the writes of all previously issued events that write through
 * RB_DONE_TS (e.g. RB_DONE_TS writes or ZPASS_DONE accumulation) have landed.
 * (Upstream Mesa 98d11362 / T16-5)
 */
void
tu7_wait_for_rb_done(struct tu_cs *cs, enum cp_thread threads, bool clear)
{
   static uint32_t seqno = 0;
   uint32_t value = p_atomic_add_return(&seqno, 1);
   /* 0 is the cleared value. */
   if (value == 0)
      value = p_atomic_add_return(&seqno, 1);

   if (threads & CP_SET_THREAD_BR) {
      tu_cond_exec_start(cs, CP_COND_REG_EXEC_0_MODE(THREAD_MODE) | CP_COND_REG_EXEC_0_BR);
      tu_wait_for_rb_done(cs, TU_ONCHIP_BR_RB_DONE_BARRIER, value, clear);
      tu_cond_exec_end(cs);
   }

   if (threads & CP_SET_THREAD_BV) {
      /* BV can race BR so we cannot wait on the same addr in both since it can be overwritten. */
      tu_cond_exec_start(cs, CP_COND_REG_EXEC_0_MODE(THREAD_MODE) | CP_COND_REG_EXEC_0_BV);
      tu_wait_for_rb_done(cs, TU_ONCHIP_BV_RB_DONE_BARRIER, value, clear);
      tu_cond_exec_end(cs);
   }
}

template <chip CHIP>
static void
tu_clone_trace_range(struct tu_cmd_buffer *cmd, struct tu_cs *cs,
                     struct u_trace *dst,
                     struct u_trace_iterator begin, struct u_trace_iterator end)
{
   if (u_trace_iterator_equal(begin, end))
      return;

   /* TODO: Maybe we can do this only when we copy from memory written by RB_DONE_TS? */
   if constexpr (CHIP >= A7XX)
      tu7_wait_for_rb_done(cs, CP_SET_THREAD_BOTH, false);""",
        "tu_cmd_buffer.cc tu7_wait_for_rb_done",
    )

    # T16-2 (2cf3bd78): cmd->state.program pointer
    text = replace_once(
        text,
        "   cmd->state.program = pipeline->program;",
        "   cmd->state.program = &pipeline->program;",
        "tu_cmd_buffer.cc bind pipeline program ptr",
    )
    text = replace_once(
        text,
        "      &cmd->state.program.shared_consts;",
        "      &cmd->state.program->shared_consts;",
        "tu_cmd_buffer.cc shared_consts ptr",
    )
    text = replace_once(
        text,
        "            &cmd->state.program.link[type];",
        "            &cmd->state.program->link[type];",
        "tu_cmd_buffer.cc link[type] ptr",
    )
    assert text.count("&cmd->state.program.link[MESA_SHADER_FRAGMENT];") == 2
    text = text.replace(
        "&cmd->state.program.link[MESA_SHADER_FRAGMENT];",
        "&cmd->state.program->link[MESA_SHADER_FRAGMENT];",
    )
    text = replace_once(
        text,
        """   const struct tu_program_state *program = &cmd->state.program;
   struct tu_render_pass_state *rp = &cmd->state.rp;

   trace_start_draw(
      &cmd->rp_trace, &cmd->draw_cs, cmd, draw_count,
      cmd->state.program.stage_blake3[MESA_SHADER_VERTEX],
      cmd->state.program.stage_blake3[MESA_SHADER_TESS_CTRL],
      cmd->state.program.stage_blake3[MESA_SHADER_TESS_EVAL],
      cmd->state.program.stage_blake3[MESA_SHADER_GEOMETRY],
      cmd->state.program.stage_blake3[MESA_SHADER_FRAGMENT]);""",
        """   const struct tu_program_state *program = cmd->state.program;
   struct tu_render_pass_state *rp = &cmd->state.rp;

   trace_start_draw(
      &cmd->rp_trace, &cmd->draw_cs, cmd, draw_count,
      const_cast<char *>(program->stage_blake3[MESA_SHADER_VERTEX]),
      const_cast<char *>(program->stage_blake3[MESA_SHADER_TESS_CTRL]),
      const_cast<char *>(program->stage_blake3[MESA_SHADER_TESS_EVAL]),
      const_cast<char *>(program->stage_blake3[MESA_SHADER_GEOMETRY]),
      const_cast<char *>(program->stage_blake3[MESA_SHADER_FRAGMENT]));""",
        "tu_cmd_buffer.cc draw_common program ptr",
    )
    text = replace_once(
        text,
        "       cmd->state.program.uses_ray_intersection) {",
        "       cmd->state.program->uses_ray_intersection) {",
        "tu_cmd_buffer.cc uses_ray_intersection ptr",
    )
    assert text.count("&cmd->state.program.link[MESA_SHADER_VERTEX];") == 2
    text = text.replace(
        "&cmd->state.program.link[MESA_SHADER_VERTEX];",
        "&cmd->state.program->link[MESA_SHADER_VERTEX];",
    )
    assert "state.program." not in text, "Unconverted state.program. left in tu_cmd_buffer.cc!"
    return text


def patch_tu_pipeline_cc(text: str) -> str:
    text = replace_once(
        text,
        "      !cmd->state.program.per_layer_viewport;",
        "      !cmd->state.program->per_layer_viewport;",
        "tu_pipeline.cc per_layer_viewport",
    )
    text = replace_once(
        text,
        """               cmd->state.program.writes_shading_rate,
               cmd->state.program.reads_shading_rate);""",
        """               cmd->state.program->writes_shading_rate,
               cmd->state.program->reads_shading_rate);""",
        "tu_pipeline.cc shading_rate",
    )
    text = replace_once(
        text,
        "                   &cmd->state.program,",
        "                   cmd->state.program,",
        "tu_pipeline.cc draw_state program ptr",
    )
    assert "state.program." not in text, "Unconverted state.program. left in tu_pipeline.cc!"
    return text


def patch_tu_query_pool_cc(text: str) -> str:
    # a21787b3: wait for mem writes + WAIT_FOR_ME before CP_COND_EXEC in emit_copy_query_pool_results
    text = replace_once(
        text,
        """   /* Flush cache for the buffer to copy to. */
   tu_emit_cache_flush<CHIP>(cmdbuf);

   /* From the Vulkan 1.1.130 spec:
    *
    *    vkCmdCopyQueryPoolResults is guaranteed to see the effect of previous
    *    uses of vkCmdResetQueryPool in the same queue, without any additional
    *    synchronization.
    *
    * To ensure that previous writes to the available bit are coherent, first
    * wait for all writes to complete.
    */
   tu_cs_emit_pkt7(cs, CP_WAIT_MEM_WRITES, 0);""",
        """   /* From the Vulkan 1.1.130 spec:
    *
    *    vkCmdCopyQueryPoolResults is guaranteed to see the effect of previous
    *    uses of vkCmdResetQueryPool in the same queue, without any additional
    *    synchronization.
    *
    * To ensure that previous writes to the available bit are coherent, first
    * wait for all writes to complete. (Upstream Mesa a21787b3 / T16-5)
    */
   cmdbuf->state.cache.flush_bits |= TU_CMD_FLAG_WAIT_MEM_WRITES |
                                     /* For CP_COND_EXEC */
                                     TU_CMD_FLAG_WAIT_FOR_ME;

   /* Flush cache for the buffer to copy to. */
   tu_emit_cache_flush<CHIP>(cmdbuf);""",
        "tu_query_pool.cc emit_copy_query_pool_results",
    )

    # 98d11362: wait for pending occlusion query writes before resetting
    text = replace_once(
        text,
        """   struct tu_cs *cs = &cmdbuf->cs;

   for (uint32_t i = 0; i < queryCount; i++) {""",
        """   struct tu_cs *cs = &cmdbuf->cs;

   /* The result and availability of a previous occlusion query are written
    * asynchronously by ZPASS_DONE and RB_DONE_TS, make sure they have landed.
    * (Upstream Mesa 98d11362 / T16-5)
    */
   if (pool->vk.query_type == VK_QUERY_TYPE_OCCLUSION &&
       cmdbuf->device->physical_device->info->props.has_event_write_sample_count) {
      tu7_wait_for_rb_done(cs, CP_SET_THREAD_BR, true);
   }

   for (uint32_t i = 0; i < queryCount; i++) {""",
        "tu_query_pool.cc emit_reset_query_pool",
    )

    # 62c89fff: write occlusion query availability via RB_DONE_TS after ZPASS_DONE
    text = replace_once(
        text,
        """   tu_cs_emit_pkt7(epilogue_cs, CP_MEM_WRITE, 4);
   tu_cs_emit_qw(epilogue_cs, available_iova);
   tu_cs_emit_qw(epilogue_cs, 0x1);

   cmdbuf->state.occlusion_query_may_be_running = false;""",
        """   if (cmdbuf->device->physical_device->info->props.has_event_write_sample_count) {
      /* ZPASS_DONE with write_accum_sample_count_diff accumulates the result asynchronously,
       * and WFI/WFM/WAIT_FOR_MEM_WRITES don't wait for that write to land.
       * Thus write availability through RB_DONE_TS which is guaranteed to be correctly ordered.
       * (Upstream Mesa 62c89fff / T16-5)
       */
      tu_cs_emit_pkt7(epilogue_cs, CP_EVENT_WRITE7, 4);
      tu_cs_emit(epilogue_cs, CP_EVENT_WRITE7_0(.event = RB_DONE_TS,
                                                .write_src = EV_WRITE_USER_32B,
                                                .write_dst = EV_DST_RAM,
                                                .write_enabled = true).value);
      tu_cs_emit_qw(epilogue_cs, available_iova);
      tu_cs_emit(epilogue_cs, 0x1);
   } else {
      tu_cs_emit_pkt7(epilogue_cs, CP_MEM_WRITE, 4);
      tu_cs_emit_qw(epilogue_cs, available_iova);
      tu_cs_emit_qw(epilogue_cs, 0x1);
   }

   cmdbuf->state.occlusion_query_may_be_running = false;""",
        "tu_query_pool.cc emit_end_occlusion_query RB_DONE_TS",
    )
    return text


def patch_tu_formats_cc(text: str) -> str:
    return replace_once(
        text,
        """       (format_feature_flags &
        (VK_FORMAT_FEATURE_2_COLOR_ATTACHMENT_BIT |
         VK_FORMAT_FEATURE_2_DEPTH_STENCIL_ATTACHMENT_BIT)) &&
       !(info->flags & VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT) &&""",
        """       (format_feature_flags &
        (VK_FORMAT_FEATURE_2_COLOR_ATTACHMENT_BIT |
         VK_FORMAT_FEATURE_2_DEPTH_STENCIL_ATTACHMENT_BIT)) &&
       (!(info->flags & VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT) ||
        (info->flags & VK_IMAGE_CREATE_MULTISAMPLED_RENDER_TO_SINGLE_SAMPLED_BIT_EXT)) &&""",
        "tu_formats.cc cube+MSRTSS (b1b55a64)",
    )


def patch_ir3_h(text: str) -> str:
    text = replace_once(
        text,
        """static inline bool
is_ss_producer(struct ir3_instruction *instr)
{
   foreach_dst (dst, instr) {
      if (dst->flags & (IR3_REG_SHARED | IR3_REG_UNIFORM))
         return true;
   }

   if (instr->block->in_early_preamble && writes_addr1(instr))
      return true;

   return is_sfu(instr) || is_local_mem_load(instr) || instr->opc == OPC_SHFL;
}""",
        """static inline bool
is_ss_producer(struct ir3_instruction *instr)
{
   /* Non-ALU instructions (e.g., ldc.u) may write to shared registers without
    * needing (ss). (Upstream Mesa 5d986098 + 923686d1 + 046f0aea / T16-3)
    */
   if (is_alu(instr)) {
      foreach_dst (dst, instr) {
         if (dst->flags & (IR3_REG_SHARED | IR3_REG_UNIFORM))
            return true;
      }
   }

   if (instr->block->in_early_preamble && writes_addr1(instr))
      return true;

   if ((instr->opc == OPC_RESINFO || instr->opc == OPC_RESBASE) &&
       !has_dummy_dst(instr)) {
      return true;
   }

   return is_sfu(instr) || is_local_mem_load(instr) ||
          is_local_atomic(instr->opc) || instr->opc == OPC_SHFL;
}""",
        "ir3.h is_ss_producer",
    )
    text = replace_once(
        text,
        """static inline bool
is_sy_producer(struct ir3_instruction *instr)
{
   return is_tex_or_prefetch(instr) ||
      (is_load(instr) && !is_local_mem_load(instr)) ||
      is_atomic(instr->opc);
}""",
        """static inline bool
is_sy_producer(struct ir3_instruction *instr)
{
   return is_tex_or_prefetch(instr) ||
      (is_load(instr) && !is_local_mem_load(instr)) ||
      (is_atomic(instr->opc) && !is_local_atomic(instr->opc));
}""",
        "ir3.h is_sy_producer",
    )
    return text


def patch_ir3_ra_c(text: str) -> str:
    text = replace_once(
        text,
        """   /* Account for the base register, which needs to be available everywhere. */
   limit->full += 2;

   ralloc_free(ctx);""",
        """   /* Account for the base register, which needs to be available everywhere. */
   limit->full += 2;

   /* The full register footprint is allocated in vec4 units, so round up to
    * that. Otherwise, without merged regs the file size chosen by
    * calc_target_full_pressure() rounds down below what we spilled to.
    * (Upstream Mesa 93cf589e / T16-4)
    */
   limit->full = ALIGN_POT(limit->full, 2 * 4);

   ralloc_free(ctx);""",
        "ir3_ra.c calc_min_limit_pressure vec4 align",
    )
    text = replace_once(
        text,
        """   ctx->full.size = calc_target_full_pressure(v, max_pressure.full);
   assert(ctx->full.size <= RA_FULL_SIZE);""",
        """   ctx->full.size = calc_target_full_pressure(v, max_pressure.full);
   assert(ctx->full.size <= RA_FULL_SIZE);
   assert(ctx->full.size >= max_pressure.full);""",
        "ir3_ra.c full.size >= max_pressure.full",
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
    print("=== [1/6] Preparing/restoring frozen gpu15 snapshots ===", flush=True)
    ensure_and_restore_snapshots()

    print("=== [2/6] Applying verified upstream Mesa T16-1..T16-6 ===", flush=True)
    patches = (
        ("src/freedreno/vulkan/tu_descriptor_set.h", patch_tu_descriptor_set_h),
        ("src/freedreno/vulkan/tu_descriptor_set.cc", patch_tu_descriptor_set_cc),
        ("src/freedreno/vulkan/tu_common.h", patch_tu_common_h),
        ("src/freedreno/vulkan/tu_cmd_buffer.h", patch_tu_cmd_buffer_h),
        ("src/freedreno/vulkan/tu_cmd_buffer.cc", patch_tu_cmd_buffer_cc),
        ("src/freedreno/vulkan/tu_pipeline.cc", patch_tu_pipeline_cc),
        ("src/freedreno/vulkan/tu_query_pool.cc", patch_tu_query_pool_cc),
        ("src/freedreno/vulkan/tu_formats.cc", patch_tu_formats_cc),
        ("src/freedreno/ir3/ir3.h", patch_ir3_h),
        ("src/freedreno/ir3/ir3_ra.c", patch_ir3_ra_c),
    )
    for rel, fn in patches:
        snap = PRE / rel.replace("/", "__")
        p = MESA / rel
        patched = fn(snap.read_text(encoding="utf-8"))
        assert "\r" not in patched, f"CR found in {rel}"
        write_if_changed(p, patched)
        print(f"  Patched {rel} OK", flush=True)

    # Confirm gpu15 safety invariants still intact
    rw_txt = (MESA / "src/freedreno/vulkan/tu_knl_darwin_redwood.h").read_text(encoding="utf-8")
    assert "TU_DARWIN_HOST_OMIT_CLEAN" not in rw_txt
    assert "CLOCK_MONOTONIC_RAW" in rw_txt
    dev_txt = (MESA / "src/freedreno/vulkan/tu_device.cc").read_text(encoding="utf-8")
    assert ".EXT_pipeline_robustness = true" in dev_txt

    print("=== [3/6] Exporting reproducible pure-LF patch ===", flush=True)
    export_patch()

    print("=== [4/6] Host ASan+UBSan regression suites + deterministic Ninja compile ===", flush=True)
    assert (BUILD / "build.ninja").is_file(), f"Missing ninja build dir: {BUILD}"
    preserved: dict[str, str] = {}
    for hist_p in sorted(OUT.glob("libvulkan_freedreno_gpu*.dylib")):
        if hist_p.name != OUT_NAME:
            preserved[hist_p.name] = sha256_file(hist_p)
    assert "libvulkan_freedreno_gpu13.dylib" in preserved
    assert "libvulkan_freedreno_gpu15.dylib" in preserved

    for suite in (
        ["python3", str(ROOT / "scripts/test_turnip_redwood_g1_host.py")],
        ["python3", str(ROOT / "scripts/test_turnip_g11_sync_host.py")],
        ["python3", str(ROOT / "scripts/test_gpu_g12_v25_host.py")],
        ["python3", str(ROOT / "scripts/test_turnip_g13_v27_host.py")],
        ["python3", str(ROOT / "scripts/test_turnip_g14_v35_host.py"), "--check-source"],
        ["python3", str(ROOT / "scripts/test_turnip_g15r2_v36r2_host.py"), "--check-source"],
        ["python3", str(ROOT / "scripts/test_turnip_g16_v58_host.py"), "--check-source"],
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
    print("TURNIP_GPU16_V58_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
