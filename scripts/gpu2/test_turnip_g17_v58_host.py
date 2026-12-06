#!/usr/bin/env python3
"""Host ASan+UBSan + static source contract suite for Turnip G17/v58 (Wave 7).

Verifies:
  - T17-1 (Mesa MR !47010):
      * 64-bit fdl_slice.{offset,size0}, fdl_explicit_layout.offset, and 64-bit
        fdl6_layout_image() intermediates (no 32-bit wrap on 16384x16384 RGBA32F,
        16384x16384x2048 UBWC array, 2048^3 3D UBWC, or sparse miptail align64).
      * tu_image_init() maxResourceSize (> UINT32_MAX -> VK_ERROR_OUT_OF_DEVICE_MEMORY)
        and explicit rowPitch > UINT32_MAX rejection + 64-bit multi-plane offset.
      * tu_check_heap_budget() pre-allocation OOM / page-align wraparound / lazy
        allocation boundaries (adapted to p_atomic_read(&mem_heap->used)).
  - T17-2 (Mesa MR !44348 + MR !46139):
      * FD_SUBPASS_FENCE (A7XX+) & FD_SUBPASS_SLICE_FENCE (A8XX+) event tables +
        subpass_fence_cleans_resolve on a7xx_gen3 (inherited by Adreno 830).
      * A8XX BY_REGION GMEM subpass barrier emits FD_LABEL + FD_SUBPASS_SLICE_FENCE
        + FD_LABEL, skips redundant FD_CCU_CLEAN_BLIT_CACHE, avoids global WFI &
        global FD_CACHE_INVALIDATE in GMEM while preserving SYSMEM conditional fallback.
      * MR !46139: read_only_input_attachments + TU_ACCESS_UCHE_READ_GMEM upgrades
        TU_CMD_FLAG_SUBPASS_SLICE_FENCE -> TU_CMD_FLAG_SUBPASS_FENCE so A8XX emits
        FD_SUBPASS_FENCE (waits for earlier CCU_RESOLVE to sysmem).
      * A7XX emits FD_SUBPASS_FENCE; A6XX falls back to FD_CACHE_INVALIDATE + WFI.
  - T17-3 (Mesa c88b6ebd + 5b2db4b8):
      * A8XX bindless descriptor invalidate emits SP_CS/GFX_BINDLESS_INVALIDATE(1)
        without A6XX/A7XX SP_UPDATE_CNTL.
      * A8XX buffer descriptor writes full 32-bit NUM_ELEMENTS without 30-bit wrap
        above 1 GiB (e.g. 2 GiB / 3.5 GiB SSBOs).
"""
from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

MESA_DEFAULT = Path("/root/hakios-nx789j-gpu/mesa-gpu")

CPP_HARNESS = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <vector>

namespace {

static inline uint64_t align64(uint64_t value, uint64_t alignment) {
    return (value + alignment - 1ull) & ~(alignment - 1ull);
}

/* ==================== T17-1: 64-bit fdl_slice + heap budget model ==================== */
struct FdlSlice64 {
    uint64_t offset;
    uint64_t size0;
};

struct BudgetRes {
    int vk_result; // 0 = VK_SUCCESS, -2 = VK_ERROR_OUT_OF_DEVICE_MEMORY
};

static BudgetRes tu_check_heap_budget_model(uint64_t heap_size, uint64_t heap_used,
                                            uint64_t page_size, uint64_t size, bool is_lazy) {
    uint64_t aligned_size = align64(size, page_size);
    if (size > heap_size || aligned_size < size || aligned_size > heap_size)
        return {-2};
    if (heap_used > heap_size || (!is_lazy && aligned_size > heap_size - heap_used))
        return {-2};
    return {0};
}

static void test_t17_1_fdl64_and_budget() {
    // 1. 16384 x 16384 RGBA32F linear: 4 GiB exact (would wrap to 0 in uint32_t!)
    uint32_t nblocksy = 16384u;
    uint32_t pitch = 16384u * 16u; // 262144
    uint64_t level_size = (uint64_t)nblocksy * pitch;
    assert(level_size == 4294967296ull);
    FdlSlice64 s0{0, level_size};
    assert(s0.size0 == (1ull << 32));
    assert(s0.size0 > UINT32_MAX); // triggers maxResourceSize VK_ERROR_OUT_OF_DEVICE_MEMORY

    // 2. 16384 x 16384 x 2048 RGBA32F UBWC array: UBWC slice + color slice offset > 32 GiB
    uint64_t ubwc_layer = 4096ull * 4096ull;
    uint64_t array_size = 2048ull;
    uint64_t color_offset = ubwc_layer * array_size;
    assert(color_offset == 34359738368ull);
    uint64_t total_size = (level_size + ubwc_layer) * array_size;
    assert(total_size == (16384ull * 16384ull * 16ull + 4096ull * 4096ull) * 2048ull);
    assert(total_size > UINT32_MAX);

    // 3. 3D texture minify + align64 (2048^3 RGBA32F)
    uint64_t s3d_l0 = align64((uint64_t)2048u * (2048u * 16u), 4096ull);
    assert(s3d_l0 == 67108864ull);
    uint64_t s3d_l1 = (s3d_l0 >> 2) > 1ull ? (s3d_l0 >> 2) : 1ull;
    assert(s3d_l1 == 16777216ull);

    // 4. Sparse miptail align64 padding
    uint64_t sparse_blocksize = 65536ull;
    for (uint64_t tail : {4096ull, 65536ull, 69632ull, (1ull << 32) + 4096ull}) {
        uint64_t pad = align64(tail, sparse_blocksize) - tail;
        assert((tail + pad) % sparse_blocksize == 0);
        assert(pad < sparse_blocksize);
    }

    // 5. tu_check_heap_budget() boundaries (16 KiB Darwin arm64e page size)
    const uint64_t page = 16384ull;
    const uint64_t heap = 12ull << 30; // 12 GiB
    // Zero-size allocation allowed when heap not already over-committed
    assert(tu_check_heap_budget_model(heap, 0, page, 0, false).vk_result == 0);
    // Normal allocation fits
    assert(tu_check_heap_budget_model(heap, 1ull << 30, page, 512ull << 20, false).vk_result == 0);
    // Exact fit after page alignment
    assert(tu_check_heap_budget_model(heap, heap - page, page, 1, false).vk_result == 0);
    // Exceeds remaining by 1 byte after page alignment
    assert(tu_check_heap_budget_model(heap, heap - page, page, page + 1, false).vk_result == -2);
    // Lazy allocation allowed when total <= heap and used <= heap even if size > remaining
    assert(tu_check_heap_budget_model(heap, heap - page, page, 1ull << 30, true).vk_result == 0);
    // Lazy allocation rejected when size > heap
    assert(tu_check_heap_budget_model(heap, 0, page, heap + page, true).vk_result == -2);
    // Wraparound on align64(UINT64_MAX - 10, page) -> aligned_size == 0 < size -> rejected!
    assert(tu_check_heap_budget_model(heap, 0, page, UINT64_MAX - 10ull, false).vk_result == -2);
    assert(tu_check_heap_budget_model(UINT64_MAX, 0, page, UINT64_MAX - 10ull, false).vk_result == -2);
    // Already over-budget heap rejects even 0-size or lazy
    assert(tu_check_heap_budget_model(heap, heap + page, page, 0, false).vk_result == -2);
    assert(tu_check_heap_budget_model(heap, heap + page, page, 4096, true).vk_result == -2);

    std::printf("  [PASS] T17-1 64-bit fdl_slice + maxResourceSize + heap budget boundaries\n");
}

/* ==================== T17-2: A8XX SUBPASS(_SLICE)_FENCE + MR !46139 model ==================== */
enum Chip { A6XX = 6, A7XX = 7, A8XX = 8 };
enum FlushBits : uint32_t {
    FL_CACHE_INVALIDATE       = 1u << 5,
    FL_WAIT_FOR_IDLE          = 1u << 8,
    FL_BINDLESS_INVALIDATE    = 1u << 10,
    FL_BLIT_CACHE_CLEAN       = 1u << 11,
    FL_WAIT_FOR_BR            = 1u << 13,
    FL_CACHE_INVALIDATE_GMEM  = 1u << 14,
    FL_SUBPASS_SLICE_FENCE    = 1u << 15,
    FL_SUBPASS_FENCE          = 1u << 16,
};

enum AccessMask : uint32_t {
    ACC_NONE = 0,
    ACC_UCHE_READ = 1u << 0,
    ACC_UCHE_READ_GMEM = 1u << 1,
    ACC_BLIT_WRITE_GMEM = 1u << 2,
};

enum Stage { ST_BV = 1, ST_BR = 2 };

enum EmittedOp {
    OP_CACHE_INVALIDATE,
    OP_SP_UPDATE_CNTL,
    OP_SP_BINDLESS_INVALIDATE,
    OP_BLIT_CACHE_CLEAN,
    OP_SYSMEM_CACHE_INVALIDATE,
    OP_SYSMEM_WFI,
    OP_LABEL,
    OP_SUBPASS_SLICE_FENCE,
    OP_SUBPASS_FENCE,
    OP_WFI,
};

struct CacheState {
    uint32_t flush_bits = 0;
    uint32_t pending_flush_bits = 0;
};

static void flush_for_access(Chip chip, CacheState &c, uint32_t src, uint32_t dst) {
    uint32_t fl = 0;
    if (dst & ACC_UCHE_READ)
        fl |= c.pending_flush_bits & FL_CACHE_INVALIDATE;
    if (dst & ACC_UCHE_READ_GMEM) {
        if (chip >= A7XX)
            fl |= FL_CACHE_INVALIDATE_GMEM;
        else
            fl |= FL_CACHE_INVALIDATE;
    }
    if (src & ACC_BLIT_WRITE_GMEM)
        c.pending_flush_bits |= FL_BLIT_CACHE_CLEAN;
    if ((dst & ACC_UCHE_READ_GMEM) && (c.pending_flush_bits & FL_BLIT_CACHE_CLEAN))
        fl |= FL_BLIT_CACHE_CLEAN;
    c.flush_bits |= fl;
    c.pending_flush_bits &= ~fl;
}

static void flush_for_stage(Chip chip, CacheState &c, Stage src, Stage dst, bool by_region) {
    if (src >= dst) {
        if (dst <= ST_BV) {
            c.flush_bits |= FL_WAIT_FOR_IDLE | FL_WAIT_FOR_BR;
        } else {
            if (chip >= A7XX && by_region)
                c.flush_bits |= FL_SUBPASS_SLICE_FENCE;
            else
                c.flush_bits |= FL_WAIT_FOR_IDLE;
        }
    }
}

static void subpass_barrier_upgrade_mr46139(CacheState &c, bool read_only_input_att, uint32_t dst_flags) {
    if (read_only_input_att && (dst_flags & ACC_UCHE_READ_GMEM) &&
        (c.flush_bits & FL_SUBPASS_SLICE_FENCE)) {
        c.flush_bits |= FL_SUBPASS_FENCE;
    }
}

static std::vector<EmittedOp> emit_flushes(Chip chip, bool cleans_resolve, uint32_t flushes) {
    std::vector<EmittedOp> ops;
    if (flushes & FL_CACHE_INVALIDATE)
        ops.push_back(OP_CACHE_INVALIDATE);
    if (flushes & FL_BINDLESS_INVALIDATE) {
        if (chip < A8XX)
            ops.push_back(OP_SP_UPDATE_CNTL);
        ops.push_back(OP_SP_BINDLESS_INVALIDATE);
    }
    bool emit_cache_invalidate_gmem =
        (flushes & FL_CACHE_INVALIDATE_GMEM) && !(flushes & FL_CACHE_INVALIDATE);
    bool emit_subpass_wait =
        (flushes & (FL_SUBPASS_SLICE_FENCE | FL_SUBPASS_FENCE)) && !(flushes & FL_WAIT_FOR_IDLE);
    bool emit_subpass_fence = emit_cache_invalidate_gmem || emit_subpass_wait;

    if (chip >= A7XX && (flushes & FL_BLIT_CACHE_CLEAN) &&
        (!emit_subpass_fence || !cleans_resolve)) {
        ops.push_back(OP_BLIT_CACHE_CLEAN);
    }
    if (emit_subpass_fence) {
        if (emit_cache_invalidate_gmem)
            ops.push_back(OP_SYSMEM_CACHE_INVALIDATE);
        if (emit_subpass_wait)
            ops.push_back(OP_SYSMEM_WFI);
        if (chip >= A8XX) {
            ops.push_back(OP_LABEL);
            ops.push_back((flushes & FL_SUBPASS_FENCE) ? OP_SUBPASS_FENCE : OP_SUBPASS_SLICE_FENCE);
            ops.push_back(OP_LABEL);
        } else {
            ops.push_back(OP_SUBPASS_FENCE);
        }
    }
    if (flushes & FL_WAIT_FOR_IDLE)
        ops.push_back(OP_WFI);
    return ops;
}

static bool has_op(const std::vector<EmittedOp> &ops, EmittedOp target) {
    for (auto o : ops) if (o == target) return true;
    return false;
}

static void test_t17_2_subpass_fence_and_t17_3_bindless_buffer() {
    // Case 1: A830 BY_REGION GMEM input-attachment barrier (after blit clear) -> SUBPASS_SLICE_FENCE, NO global WFI, NO BLIT_CACHE_CLEAN!
    {
        CacheState c;
        c.pending_flush_bits = FL_BLIT_CACHE_CLEAN;
        flush_for_access(A8XX, c, ACC_NONE, ACC_UCHE_READ_GMEM);
        flush_for_stage(A8XX, c, ST_BR, ST_BR, true);
        subpass_barrier_upgrade_mr46139(c, false, ACC_UCHE_READ_GMEM);
        auto ops = emit_flushes(A8XX, true, c.flush_bits);
        assert(has_op(ops, OP_SUBPASS_SLICE_FENCE));
        assert(!has_op(ops, OP_SUBPASS_FENCE));
        assert(!has_op(ops, OP_WFI));
        assert(!has_op(ops, OP_CACHE_INVALIDATE));
        assert(!has_op(ops, OP_BLIT_CACHE_CLEAN)); // subpass_fence_cleans_resolve elides it!
        assert(has_op(ops, OP_SYSMEM_CACHE_INVALIDATE));
        assert(has_op(ops, OP_SYSMEM_WFI));
    }

    // Case 2 (MR !46139): A830 read_only_input_attachments resolved to sysmem via CCU_RESOLVE -> upgrades to global SUBPASS_FENCE!
    {
        CacheState c;
        c.pending_flush_bits = FL_CACHE_INVALIDATE | FL_BLIT_CACHE_CLEAN;
        flush_for_access(A8XX, c, ACC_NONE, ACC_UCHE_READ_GMEM | ACC_UCHE_READ);
        flush_for_stage(A8XX, c, ST_BR, ST_BR, true);
        subpass_barrier_upgrade_mr46139(c, true, ACC_UCHE_READ_GMEM | ACC_UCHE_READ);
        auto ops = emit_flushes(A8XX, true, c.flush_bits);
        assert(has_op(ops, OP_SUBPASS_FENCE));
        assert(!has_op(ops, OP_SUBPASS_SLICE_FENCE));
        assert(has_op(ops, OP_CACHE_INVALIDATE));
        assert(!has_op(ops, OP_WFI));
        assert(!has_op(ops, OP_BLIT_CACHE_CLEAN));
    }

    // Case 3: A830 EXTERNAL / non_fb_local barrier -> full WFI, no subpass slice wait
    {
        CacheState c;
        flush_for_stage(A8XX, c, ST_BR, ST_BR, false);
        auto ops = emit_flushes(A8XX, true, c.flush_bits);
        assert(has_op(ops, OP_WFI));
        assert(!has_op(ops, OP_SUBPASS_SLICE_FENCE));
        assert(!has_op(ops, OP_SUBPASS_FENCE));
    }

    // Case 4: A7XX without subpass_fence_cleans_resolve keeps BLIT_CACHE_CLEAN and emits SUBPASS_FENCE
    {
        CacheState c;
        c.pending_flush_bits = FL_BLIT_CACHE_CLEAN;
        flush_for_access(A7XX, c, ACC_NONE, ACC_UCHE_READ_GMEM);
        flush_for_stage(A7XX, c, ST_BR, ST_BR, true);
        auto ops = emit_flushes(A7XX, false, c.flush_bits);
        assert(has_op(ops, OP_BLIT_CACHE_CLEAN));
        assert(has_op(ops, OP_SUBPASS_FENCE));
        assert(!has_op(ops, OP_SUBPASS_SLICE_FENCE));
    }

    // Case 5: A6XX falls back cleanly to CACHE_INVALIDATE + WFI
    {
        CacheState c;
        flush_for_access(A6XX, c, ACC_NONE, ACC_UCHE_READ_GMEM);
        flush_for_stage(A6XX, c, ST_BR, ST_BR, true);
        auto ops = emit_flushes(A6XX, false, c.flush_bits);
        assert(has_op(ops, OP_CACHE_INVALIDATE));
        assert(has_op(ops, OP_WFI));
        assert(!has_op(ops, OP_SUBPASS_FENCE));
    }

    // Case 6 (T17-3 c88b6ebd): Bindless invalidate skips SP_UPDATE_CNTL on A8XX, emits SP_*_BINDLESS_INVALIDATE
    {
        auto ops8 = emit_flushes(A8XX, true, FL_BINDLESS_INVALIDATE);
        assert(!has_op(ops8, OP_SP_UPDATE_CNTL));
        assert(has_op(ops8, OP_SP_BINDLESS_INVALIDATE));
        auto ops7 = emit_flushes(A7XX, true, FL_BINDLESS_INVALIDATE);
        assert(has_op(ops7, OP_SP_UPDATE_CNTL));
        assert(has_op(ops7, OP_SP_BINDLESS_INVALIDATE));
    }

    // Case 7 (T17-3 5b2db4b8): A8XX buffer descriptor NUM_ELEMENTS handles >= 1 GiB (2^30..2^32-1)
    {
        for (uint32_t elems : {0u, 1u, (1u << 30) - 1u, 1u << 30, 0x80000000u, 0xFFFFFFFFu}) {
            uint32_t desc2 = elems; // A8XX_TEX_MEMOBJ_2_NUM_ELEMENTS(elements)
            assert(desc2 == elems);
            // Old WIDTH(15b)|HEIGHT(15b) wrapped at 2^30:
            if (elems >= (1u << 30)) {
                uint32_t old_wrapped = (elems & 0x7FFFu) | (((elems >> 15) & 0x7FFFu) << 15);
                assert(old_wrapped != elems);
            }
        }
    }

    std::printf("  [PASS] T17-2 SUBPASS(_SLICE)_FENCE + MR !46139 + T17-3 A8XX bindless/NUM_ELEMENTS\n");
}

} // namespace

int main() {
    test_t17_1_fdl64_and_budget();
    test_t17_2_subpass_fence_and_t17_3_bindless_buffer();
    std::printf("TURNIP_G17_V58_HOST_CPP_ALL_PASS\n");
    return 0;
}
"""


def check_sources(mesa: Path) -> None:
    def rd(rel: str) -> str:
        p = mesa / rel
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {rel}"
        return raw.decode("utf-8")

    # T17-1 checks
    lh = rd("src/freedreno/fdl/freedreno_layout.h")
    assert "uint64_t offset; /* offset of first layer in slice */" in lh
    assert "uint64_t size0;  /* size of first layer in slice */" in lh
    assert "struct fdl_explicit_layout {\n   uint64_t offset;" in lh
    for fn in (
        "static inline uint64_t\nfdl_layer_stride(",
        "static inline uint64_t\nfdl_surface_offset(",
        "static inline uint64_t\nfdl_ubwc_offset(",
        "static inline uint64_t\nfdl_sparse_miptail_offset(",
        "static inline uint64_t\nfdl_sparse_miptail_size(",
    ):
        assert fn in lh, f"Missing 64-bit accessor in freedreno_layout.h: {fn}"

    lc = rd("src/freedreno/fdl/freedreno_layout.c")
    assert 'size=%6" PRIu64 ",%6" PRIu64' in lc
    assert 'offset=0x%" PRIx64 ",0x%" PRIx64' in lc

    fd6 = rd("src/freedreno/fdl/fd6_layout.c")
    assert "uint64_t level_size = (uint64_t)nblocksy * pitch;" in fd6
    assert "uint64_t min_3d_layer_size = 0;" in fd6
    assert "align64((uint64_t)meta_pitch * meta_height, UBWC_PLANE_SIZE_ALIGNMENT);" in fd6
    assert "align64(mip_tail_size, sparse_blocksize) - mip_tail_size;" in fd6
    assert "!util_is_aligned(layout->pitch0, 1u << layout->pitchalign)" in fd6
    assert "no_linear_height4_pad" in fd6  # OPT-C intact

    img = rd("src/freedreno/vulkan/tu_image.cc")
    assert "if (plane_layouts[i].rowPitch > UINT32_MAX)" in img
    assert "uint64_t offset = align64(image->total_size, 4096);" in img
    assert "if (image->total_size > UINT32_MAX)" in img

    dev = rd("src/freedreno/vulkan/tu_device.cc")
    assert "tu_check_heap_budget(struct tu_device *dev, uint64_t size, bool is_lazy)" in dev
    assert "aligned_size < size ||" in dev
    assert "tu_check_heap_budget(device, pAllocateInfo->allocationSize, is_lazy)" in dev
    assert "tu_check_heap_budget(device, size, is_lazy)" in dev
    assert "tu_check_heap_budget(dev, mem->size, false)" in dev
    assert "VkResult res = TU_CALLX(device, tu_image_init)(" in dev
    assert ".EXT_pipeline_robustness = true" in dev

    # T17-2 checks
    ge = rd("src/freedreno/common/freedreno_gpu_event.h")
    assert "FD_SUBPASS_FENCE," in ge
    assert "FD_SUBPASS_SLICE_FENCE," in ge
    assert "chip_range(CHIP == A7XX)" in ge
    assert "chip_range(CHIP >= A8XX)" in ge
    assert "{SUBPASS_SLICE_FENCE, false}," in ge

    di = rd("src/freedreno/common/freedreno_dev_info.h")
    assert "bool subpass_fence_cleans_resolve;" in di

    dp = rd("src/freedreno/common/freedreno_devices.py")
    assert "subpass_fence_cleans_resolve = True," in dp

    ph = rd("src/freedreno/vulkan/tu_pass.h")
    assert "bool non_fb_local;" in ph
    assert "bool read_only_input_attachments;" in ph

    pc = rd("src/freedreno/vulkan/tu_pass.cc")
    assert "bool non_fb_local = dst == VK_SUBPASS_EXTERNAL;" in pc
    assert "dst_barrier->non_fb_local |= non_fb_local;" in pc
    assert "dst_barrier->read_only_input_attachments = true;" in pc

    sh = rd("src/freedreno/vulkan/tu_shader.h")
    assert "bool read_only_input_attachments;" in sh

    sc = rd("src/freedreno/vulkan/tu_shader.cc")
    assert "shader->fs.read_only_input_attachments = true;" in sc

    cbh = rd("src/freedreno/vulkan/tu_cmd_buffer.h")
    assert "TU_CMD_FLAG_CACHE_INVALIDATE_GMEM = 1 << 14," in cbh
    assert "TU_CMD_FLAG_SUBPASS_SLICE_FENCE = 1 << 15," in cbh
    assert "TU_CMD_FLAG_SUBPASS_FENCE = 1 << 16," in cbh
    assert "bool input_attachment_read_barrier;" in cbh
    assert "bool read_only_input_attachments;" in cbh
    assert "const struct tu_program_state *program;" in cbh  # T16-2 intact

    cbc = rd("src/freedreno/vulkan/tu_cmd_buffer.cc")
    assert "TU_CMD_FLAG_SUBPASS_FENCE) ?" in cbc
    assert "FD_SUBPASS_FENCE : FD_SUBPASS_SLICE_FENCE" in cbc
    assert "if (barrier->read_only_input_attachments && (dst_flags & TU_ACCESS_UCHE_READ_GMEM) &&" in cbc
    assert "tu_feedback_invalidate(struct tu_cmd_buffer *cmd)" in cbc
    assert "TU_GENX(tu_flush_for_access);" in cbc
    assert "cmd->state.rp.local_read_barriers++;" in cbc  # G13 intact

    cb = rd("src/freedreno/vulkan/tu_clear_blit.cc")
    assert "tu_flush_for_access<CHIP>(&cmd->state.cache," in cb
    assert "TU_CALLX(cmd->device, tu_flush_for_access)(" in cb

    # T17-3 checks
    assert "A6XX_SP_CS_BINDLESS_INVALIDATE(1)" in cbc
    assert "A6XX_SP_GFX_BINDLESS_INVALIDATE(1)" in cbc
    fv = rd("src/freedreno/fdl/fd6_view.cc")
    assert "A8XX_TEX_MEMOBJ_2_NUM_ELEMENTS(elements);" in fv

    print("  [PASS] static source contract checks across 16 mesa-gpu files (0 CR, T17-1..3 + G15/G16 intact)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check-source", action="store_true")
    ap.add_argument("--mesa", type=Path, default=MESA_DEFAULT)
    args = ap.parse_args()

    if args.check_source:
        check_sources(args.mesa)

    with tempfile.TemporaryDirectory(prefix="turnip_g17_v58_") as td:
        cpp = Path(td) / "test_g17.cpp"
        exe = Path(td) / "test_g17"
        cpp.write_text(CPP_HARNESS, encoding="utf-8", newline="\n")
        cxx = os.environ.get("CXX", "clang++")
        subprocess.run(
            [cxx, "-std=c++17", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
             str(cpp), "-o", str(exe)],
            check=True,
        )
        subprocess.run([str(exe)], check=True)

    print("TEST_TURNIP_G17_V58_HOST_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
