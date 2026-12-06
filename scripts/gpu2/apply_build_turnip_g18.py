#!/usr/bin/env python3
"""Snapshot-backed incremental builder for Turnip G18/v58 (libvulkan_freedreno_gpu18.dylib).

Builds cleanly on top of verified `libvulkan_freedreno_gpu17.dylib` (retaining gpu15
CLOCK_MONOTONIC_RAW + EXT_pipeline_robustness, gpu16 T16-1..T16-6, and gpu17 T17-1..T17-3;
zero T14-2/3 residue) and backports the upstream Mesa Turnip A8XX LRZ fast-clear & 32-byte
pitch alignment chain:
  - Mesa MR !43756 (ed228f45, 92b3cca8, 77dbd3f4, e999786a):
      * Hardware-accurate LRZ fast-clear layout computation & `fdl6_lrz_fc_fully_covered()`
      * Partial LRZ fast-clear (`tu6_clear_lrz_partial<CHIP>()`) so oversized / MSAA /
        arrayed depth buffers keep fast-clear on the flag-RAM-covered prefix and blit only
        the uncovered tail, plus CB guard (`"partial LRZ fast clear"`).
  - Mesa MR !45918 (2ce86eed, e1852a33):
      * A8XX per-slice LRZ fast-clear layout (`lrz_fc_slice_pitch`, `lrz_fc_layer_pitch`,
        slice-boundary `fdl6_lrz_fc_first_uncovered_offset()`).
      * A8XX LRZ pitch alignment reduced from 64 to 32 (matching Adreno 830 proprietary
        driver, saving up to 25-50% LRZ buffer memory/bandwidth) with dynamic power-of-two
        `clear_block_bytes = MIN2(1u << (ffs(size_remaining) - 1), 0x4000u * 2)`.

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies libvulkan_freedreno_gpu1..gpu17.dylib).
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
PRE = ROOT / ".g18_turnip_pre"

OUT_NAME = "libvulkan_freedreno_gpu18.dylib"
PATCH_NAME = "g18-v58-turnip-a8xx-lrz-fc.patch"

MESON = "/root/hakios-nx789j/mesa-venv/bin/meson"
CLT_BIN = "/opt/unixnu-linux/CommandLineTools/usr/bin"
INT = f"{CLT_BIN}/install_name_tool"
STRIP = f"{CLT_BIN}/strip"
OTOOL = f"{CLT_BIN}/otool"
NM = f"{CLT_BIN}/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

MODIFIED_FILES = [
    "src/freedreno/fdl/freedreno_lrz_layout.h",
    "src/freedreno/vulkan/tu_clear_blit.h",
    "src/freedreno/vulkan/tu_clear_blit.cc",
    "src/freedreno/vulkan/tu_lrz.cc",
    "src/freedreno/vulkan/tu_cmd_buffer.cc",
]

UPSTREAM_FREEDRENO_LRZ_LAYOUT_H = r"""/*
 * Copyright © 2025 Igalia S.L.
 * SPDX-License-Identifier: MIT
 */

#ifndef FREEDRENO_LRZ_LAYOUT_H_
#define FREEDRENO_LRZ_LAYOUT_H_

#include <stdint.h>

#include "freedreno_layout.h"

BEGINC;

struct fdl_lrz_layout {
   uint32_t lrz_offset;
   uint32_t lrz_pitch;
   uint32_t lrz_slice_pitch;   /* gen8+ */
   uint32_t lrz_height;
   uint32_t lrz_layer_size;
   uint32_t lrz_buffer_size;
   uint32_t lrz_fc_offset;
   uint32_t lrz_fc_size;
   /* What the fast-clear buffer would need to cover the whole LRZ image. When
    * this exceeds the flag RAM, lrz_fc_size is the covered prefix and the
    * blocks past it have to be cleared by other means.
    */
   uint32_t lrz_fc_full_size;
   /* Per-layer fast-clear pitch. Needed to work out which LRZ tiles a
    * partially-covering flag RAM leaves behind.
    */
   uint32_t lrz_fc_layer_pitch;
   /* Per-slice fast-clear pitch (gen8+). */
   uint32_t lrz_fc_slice_pitch;
   uint32_t lrz_total_size;
};

/* Offset of the first value in the LRZ buffer that the fast-clear buffer does
 * not cover, or lrz_layer_size if fully covered.
 *
 * The flag buffer is addressed as a flat byte range and the hardware only reads
 * the first lrz_fc_size bytes of it, with each layer's bits starting at a
 * 64-byte aligned pitch. One fast-clear block covers 64 LRZ tiles (or 128
 * bytes in the LRZ image).
 */
static inline uint32_t
fdl6_lrz_fc_first_uncovered_offset(const struct fdl_lrz_layout *lrz, uint32_t layer)
{
   uint32_t layer_start = layer * lrz->lrz_fc_layer_pitch;

   if (layer_start >= lrz->lrz_fc_size)
      return 0; /* nothing of this layer is covered */

   uint32_t covered_bytes = lrz->lrz_fc_size - layer_start;

   /* On A8XX each LRZ slice has its own flags buffer, starting at
    * lrz_fc_slice_pitch within the layer, the hardware only fast-clears (and
    * checks) the slices whose flags fit in the flag RAM completely; a slice that
    * would only partly fit doesn't use the flags. So the covered part of a layer
    * ends on a slice boundary.
    */
   if (lrz->lrz_fc_slice_pitch) {
      uint32_t covered_slices = covered_bytes / lrz->lrz_fc_slice_pitch;
      return MIN2(covered_slices * lrz->lrz_slice_pitch, lrz->lrz_layer_size);
   }

   return MIN2(covered_bytes * 8 /* bits/byte */ *
      128 /* bytes/fast clear block */, lrz->lrz_layer_size);
}

void
fdl5_lrz_layout_init(struct fdl_lrz_layout *lrz_layout, uint32_t width,
                     uint32_t height, uint32_t nr_samples);
ENDC;

#ifdef __cplusplus
#include "common/freedreno_lrz.h"

static inline void
fdl6_lrz_get_super_sampled_size(uint32_t *width, uint32_t *height,
                                uint32_t nr_samples)
{
   switch (nr_samples) {
   case 8:
      *height *= 2;
      FALLTHROUGH;
   case 4:
      *width *= 2;
      FALLTHROUGH;
   case 2:
      *height *= 2;
      break;
   default:
      break;
   }
}

template <chip CHIP>
static inline uint32_t
fdl6_lrz_get_fc_slice_pitch(uint32_t lrz_slice_pitch)
{
   if constexpr (CHIP >= A8XX)
      /* 2 fast-clear bits per 8x16-tile LRZ block (256 bytes). */
      return align(lrz_slice_pitch * 2 / 256, 256) / 8;
   else
      return 0;
}

template <chip CHIP>
static inline uint32_t
fdl6_lrz_get_fc_layer_pitch(uint32_t lrz_layer_size, uint32_t lrz_slice_pitch,
                            uint32_t num_slices)
{
   if constexpr (CHIP >= A8XX) {
      /* Each slice padded to 256 bits, the layer to 64 bytes. */
      return align(fdl6_lrz_get_fc_slice_pitch<CHIP>(lrz_slice_pitch) *
                   num_slices, 64);
   } else {
      return align(lrz_layer_size >> 7, 512) / 8;
   }
}

/* Size the fast-clear buffer would need to cover the whole LRZ image, before
 * the flag-RAM limit is applied.
 */
template <chip CHIP>
static inline uint32_t
fdl6_lrz_get_full_fc_size(uint32_t lrz_layer_size, uint32_t lrz_slice_pitch,
                          uint32_t num_slices, uint32_t array_layers)
{
   return fdl6_lrz_get_fc_layer_pitch<CHIP>(lrz_layer_size, lrz_slice_pitch,
                                            num_slices) * array_layers;
}

template <chip CHIP>
static inline uint32_t
fdl6_lrz_get_fc_size(uint32_t lrz_layer_size, uint32_t lrz_slice_pitch,
                     uint32_t num_slices, uint32_t array_layers)
{
   uint32_t lrz_fc_size =
      fdl6_lrz_get_full_fc_size<CHIP>(lrz_layer_size, lrz_slice_pitch,
                                      num_slices, array_layers);

   /* The flag RAM holds at most 512 bytes on A6XX, 1024 on A7XX and 2048 on
    * A8XX. Past that only a prefix of the LRZ image can be fast-cleared; the
    * caller clears the rest (see fdl6_lrz_fc_first_uncovered_offset).
    */
   lrz_fc_size = MIN2(lrz_fc_size, (uint32_t) fd_lrzfc_layout<CHIP>::FC_SIZE);

   return lrz_fc_size;
}

/* Whether the flag RAM covers the whole LRZ image, i.e. no remainder has to be
 * cleared separately.
 */
static inline bool
fdl6_lrz_fc_fully_covered(const struct fdl_lrz_layout *lrz_layout)
{
   return lrz_layout->lrz_fc_size >= lrz_layout->lrz_fc_full_size;
}

template <chip CHIP>
static void
fdl6_lrz_layout_init(struct fdl_lrz_layout *lrz_layout,
                     struct fdl_layout *layout, uint32_t extra_width,
                     uint32_t extra_height,
                     const struct fd_dev_info *dev_info, uint32_t lrz_offset,
                     uint32_t array_layers)
{
   if (CHIP >= A8XX) {
      static const struct lrz_block {
         uint16_t width;
         uint16_t height;
      } lrz_block_sizes[4][4] = {
         [0] = {
            [MSAA_ONE]   = {  64, 128 },
            [MSAA_TWO]   = {  64,  64 },
            [MSAA_FOUR]  = {  32,  64 },
            [MSAA_EIGHT] = {  32,  32 },
         },
         [1] = {
            [MSAA_ONE]   = { 128, 128 },
            [MSAA_TWO]   = { 128,  64 },
            [MSAA_FOUR]  = {  64,  64 },
            [MSAA_EIGHT] = {  64,  32 },
         },
         [2] = {
            [MSAA_ONE]   = { 192, 128 },
            [MSAA_TWO]   = { 192,  64 },
            [MSAA_FOUR]  = {  96,  64 },
            [MSAA_EIGHT] = {  96,  32 },
         },
         [3] = {
            [MSAA_ONE]   = { 128, 256 },
            [MSAA_TWO]   = { 128, 128 },
            [MSAA_FOUR]  = {  64, 128 },
            [MSAA_EIGHT] = {  64,  64 },
         },
      };
      const struct lrz_block *lrz_block = &lrz_block_sizes[dev_info->num_slices - 1][ffs(layout->nr_samples) - 1];

      const unsigned per_slice_block_width_in_tiles = 8;
      const unsigned per_slice_block_height_in_tiles = 16;

      const unsigned surface_width_in_blocks =
         DIV_ROUND_UP(layout->width0 + extra_width, lrz_block->width);
      const unsigned surface_height_in_blocks =
         DIV_ROUND_UP(layout->height0 + extra_height, lrz_block->height);

      lrz_layout->lrz_pitch =
         align(surface_width_in_blocks * per_slice_block_width_in_tiles, 32);

      /* Construct a "fake" height to use for fallback lrz clear on
       * the blitter.  Since we use lrz_pitch as the width, this is
       * just lrz_layer_size / lrz_pitch
       */
      lrz_layout->lrz_height = dev_info->num_slices *
         surface_height_in_blocks * per_slice_block_height_in_tiles;

      lrz_layout->lrz_slice_pitch = surface_height_in_blocks *
         per_slice_block_height_in_tiles * lrz_layout->lrz_pitch * 2;

      lrz_layout->lrz_layer_size = lrz_layout->lrz_slice_pitch * dev_info->num_slices;
   } else {
      unsigned width = layout->width0 + extra_width;
      unsigned height = layout->height0 + extra_height;
      fdl6_lrz_get_super_sampled_size(&width, &height, layout->nr_samples);

      lrz_layout->lrz_pitch = align(DIV_ROUND_UP(width, 8), 32);
      lrz_layout->lrz_height = align(DIV_ROUND_UP(height, 8), 32);

      lrz_layout->lrz_layer_size =
         lrz_layout->lrz_pitch * lrz_layout->lrz_height * sizeof(uint16_t);
   }

   lrz_layout->lrz_offset = lrz_offset;
   lrz_layout->lrz_buffer_size = lrz_layout->lrz_layer_size * array_layers;

   /* Fast-clear buffer is 1bit/block */
   lrz_layout->lrz_fc_size = fdl6_lrz_get_fc_size<CHIP>(
      lrz_layout->lrz_layer_size, lrz_layout->lrz_slice_pitch,
      dev_info->num_slices, array_layers);
   lrz_layout->lrz_fc_full_size = fdl6_lrz_get_full_fc_size<CHIP>(
      lrz_layout->lrz_layer_size, lrz_layout->lrz_slice_pitch,
      dev_info->num_slices, array_layers);
   lrz_layout->lrz_fc_layer_pitch = fdl6_lrz_get_fc_layer_pitch<CHIP>(
      lrz_layout->lrz_layer_size, lrz_layout->lrz_slice_pitch,
      dev_info->num_slices);
   lrz_layout->lrz_fc_slice_pitch =
      fdl6_lrz_get_fc_slice_pitch<CHIP>(lrz_layout->lrz_slice_pitch);

   if (!dev_info->props.enable_lrz_fast_clear) {
      lrz_layout->lrz_fc_size = 0;
   }

   /* Allocate 2 LRZ buffers for double-buffering on a7xx. */
   uint32_t lrz_size = lrz_layout->lrz_buffer_size *
      (CHIP >= A7XX ? 2 : 1);

   if (dev_info->props.enable_lrz_fast_clear ||
       dev_info->props.has_lrz_dir_tracking) {
      lrz_layout->lrz_fc_offset =
         lrz_layout->lrz_offset + lrz_size;
      lrz_size += sizeof(fd_lrzfc_layout<CHIP>);
   }

   lrz_layout->lrz_total_size = lrz_size;

   uint32_t lrz_clear_height = lrz_layout->lrz_height * array_layers;
   if (((lrz_clear_height - 1) >> 14) > 0) {
      /* For simplicity bail out if LRZ cannot be cleared in one go. */
      lrz_layout->lrz_height = 0;
      lrz_layout->lrz_total_size = 0;
   }
}

struct fdl_lrz_fdm_extra_size {
   uint32_t extra_width;
   uint32_t extra_height;
};

/* Get maximum size of the extra tile for VK_QCOM_fragment_density_map_offset,
 * that keeps LRZ fast-clear enabled, if possible.
 */
template <chip CHIP>
static struct fdl_lrz_fdm_extra_size
fdl6_lrz_get_max_fdm_extra_size(const struct fd_dev_info *dev_info,
                                uint32_t width, uint32_t height,
                                uint32_t nr_samples, uint32_t array_layers)
{
   constexpr uint32_t MIN_TILE_SIZE_FOR_FDM_OFFSET = 192;

   struct fdl_layout layout = {
      .width0 = width,
      .height0 = height,
      .nr_samples = nr_samples,
   };
   struct fdl_lrz_layout lrz_layout;
   fdl6_lrz_layout_init<CHIP>(&lrz_layout, &layout, 0, 0, dev_info, 0,
                              array_layers);
   if (!fdl6_lrz_fc_fully_covered(&lrz_layout)) {
      return {dev_info->tile_max_w, dev_info->tile_max_h};
   }

   uint32_t max_extra_size = MIN2(dev_info->tile_max_w, dev_info->tile_max_h);
   uint32_t step = MIN2(dev_info->gmem_align_w, dev_info->gmem_align_h);
   uint32_t min_extra_size = MAX2(step, MIN_TILE_SIZE_FOR_FDM_OFFSET);

   while (max_extra_size > min_extra_size) {
      fdl6_lrz_layout_init<CHIP>(&lrz_layout, &layout, max_extra_size,
                                 max_extra_size, dev_info, 0, array_layers);
      if (fdl6_lrz_fc_fully_covered(&lrz_layout)) {
         return {util_round_down_npot(max_extra_size, dev_info->gmem_align_w),
                 util_round_down_npot(max_extra_size, dev_info->gmem_align_h)};
      }

      max_extra_size -= step;
   }

   return {dev_info->tile_max_w, dev_info->tile_max_h};
}
#endif

#endif
"""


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
            # Freeze pristine gpu17 state before any G18 edits.
            snap.write_bytes(dst.read_bytes())
        else:
            write_if_changed(dst, snap.read_text(encoding="utf-8"))


def patch_freedreno_lrz_layout_h(text: str) -> str:
    assert "align(surface_width_in_blocks * per_slice_block_width_in_tiles, 64);" in text
    assert "fdl6_lrz_fc_fully_covered" not in text
    return UPSTREAM_FREEDRENO_LRZ_LAYOUT_H


def patch_tu_clear_blit_h(text: str) -> str:
    return replace_once(
        text,
        """template <chip CHIP>
void
tu6_dirty_lrz_fc(struct tu_cmd_buffer *cmd, struct tu_cs *cs, struct tu_image* image);""",
        """template <chip CHIP>
void
tu6_dirty_lrz_fc(struct tu_cmd_buffer *cmd, struct tu_cs *cs, struct tu_image* image);

template <chip CHIP>
void
tu6_clear_lrz_partial(struct tu_cmd_buffer *cmd, struct tu_cs *cs,
                      struct tu_image *image, const VkClearValue *value);""",
        "tu_clear_blit.h declare tu6_clear_lrz_partial",
    )


def patch_tu_clear_blit_cc(text: str) -> str:
    return replace_once(
        text,
        """   trace_end_slow_clear_lrz(&cmd->trace, &cmd->cs);
}
TU_GENX(tu6_clear_lrz);""",
        """   trace_end_slow_clear_lrz(&cmd->trace, &cmd->cs);
}
TU_GENX(tu6_clear_lrz);

/* Clear only the LRZ rows that the fast-clear buffer does not cover.
 *
 * When the flag RAM is too small for the whole LRZ image we keep fast clear
 * enabled for the prefix it does cover and clear the rest here. Blocks with no
 * flag bit fall back to reading LRZ memory, so writing the depth clear value
 * into those rows is what makes the result correct -- and it is also correct if
 * the hardware instead reads a stale flag bit and takes it as "dirty", since
 * either path then lands on cleared LRZ.
 */
template <chip CHIP>
void
tu6_clear_lrz_partial(struct tu_cmd_buffer *cmd,
                      struct tu_cs *cs,
                      struct tu_image *image,
                      const VkClearValue *value)
{
   const struct blit_ops *ops = &r2d_ops<CHIP>;
   const struct fdl_lrz_layout *lrz = &image->lrz_layout;

   /* This runs after FD_LRZ_CLEAR, so unlike tu6_clear_lrz there is LRZ work
    * already in flight. The fast clear is processed by the LRZ block and its
    * cache is separate from the CCU these writes go through, so without an
    * explicit LRZ flush and an idle wait the two race and clobber each other at
    * cache-line granularity -- which shows up as scattered, run-to-run-varying
    * over-culling rather than a clean missing region.
    *
    * Emit into `cs`, the same stream as the blit below, so the ordering is
    * actually guaranteed.
    */
   tu_emit_event_write<CHIP>(cmd, cs, FD_LRZ_FLUSH);
   tu_emit_event_write<CHIP>(cmd, cs, FD_CACHE_CLEAN);
   cmd->state.cache.flush_bits |= TU_CMD_FLAG_WAIT_FOR_IDLE;
   tu_emit_cache_flush<CHIP>(cmd);

   const unsigned lrz_buffers = CHIP >= A7XX ? 2 : 1;
   bool any = false;

   for (unsigned i = 0; i < lrz_buffers; i++) {
      for (unsigned layer = 0; layer < image->vk.array_layers; layer++) {
         uint32_t first = fdl6_lrz_fc_first_uncovered_offset(lrz, layer);
         if (first >= lrz->lrz_layer_size)
            continue;

         if constexpr (CHIP < A8XX) {
            /* LRZ FC layer stride alignment is 64 bytes, or 512 bits. Each bit
             * is a FC block that covers 128 bytes.
             */
            assert(first % (512 * 128) == 0);
         }

         /* The LRZ FC layout is based on the LRZ layout. Each bit in the LRZ
          * fast-clear RAM corresponds to 1 fast-clear block of 128 bytes, or
          * 64 LRZ tiles. Therefore we just need to clear from the first
          * uncovered block to the end.
          */
         uint64_t iova = image->iova + lrz->lrz_offset +
                         static_cast<uint64_t>(i) * lrz->lrz_buffer_size +
                         static_cast<uint64_t>(layer) * lrz->lrz_layer_size +
                         static_cast<uint64_t>(first);
         uint32_t size_remaining = lrz->lrz_layer_size - first;
         /* Pick power-of-two divisor of size_remaining. */
         const uint32_t clear_block_bytes = MIN2(1u << (ffs(size_remaining) - 1), 0x4000u * 2);

         if (!any) {
            ops->setup(cmd, cs, PIPE_FORMAT_Z16_UNORM, PIPE_FORMAT_Z16_UNORM,
                       VK_IMAGE_ASPECT_DEPTH_BIT, 0, true, false,
                       VK_SAMPLE_COUNT_1_BIT, VK_SAMPLE_COUNT_1_BIT);
            ops->clear_value(cmd, cs, PIPE_FORMAT_Z16_UNORM, value);
            any = true;
         }

         while (size_remaining > 0) {
            uint32_t blocks = MIN2(size_remaining / clear_block_bytes,
                                   0x4000u);

            ops->dst_buffer(cs, PIPE_FORMAT_Z16_UNORM, iova,
                            clear_block_bytes, PIPE_FORMAT_Z16_UNORM);
            ops->coords(cmd, cs, (VkOffset2D) {}, blt_no_coord,
                        (VkExtent2D) { clear_block_bytes / 2, blocks });
            ops->run(cmd, cs);

            size_remaining -= blocks * clear_block_bytes;
            iova += static_cast<uint64_t>(blocks) * clear_block_bytes;
         }
      }
   }

   if (any)
      ops->teardown(cmd, cs);

   cmd->state.cache.flush_bits |=
      TU_CMD_FLAG_CCU_CLEAN_COLOR | TU_CMD_FLAG_CACHE_INVALIDATE |
      TU_CMD_FLAG_WAIT_FOR_IDLE;
}
TU_GENX(tu6_clear_lrz_partial);""",
        "tu_clear_blit.cc add tu6_clear_lrz_partial",
    )


def patch_tu_lrz_cc(text: str) -> str:
    # 1. tu_lrz_tiling_begin (also handles A830 sysmem via has_lrz_feedback)
    text = replace_once(
        text,
        """      if (CHIP >= A7XX)
         tu_cs_emit_regs(cs, GRAS_LRZ_DEPTH_CLEAR(CHIP, lrz->depth_clear_value.depthStencil.depth));
      tu_emit_event_write<CHIP>(cmd, cs, FD_LRZ_CLEAR);
   }

   if (!lrz->fast_clear) {""",
        """      if (CHIP >= A7XX)
         tu_cs_emit_regs(cs, GRAS_LRZ_DEPTH_CLEAR(CHIP, lrz->depth_clear_value.depthStencil.depth));
      tu_emit_event_write<CHIP>(cmd, cs, FD_LRZ_CLEAR);

      /* The flag RAM may not cover the whole LRZ image. FD_LRZ_CLEAR only
       * clears the part it does cover, so clear the rest explicitly.
       */
      if (lrz->fast_clear &&
          !fdl6_lrz_fc_fully_covered(&lrz->image_view->image->lrz_layout)) {
         tu6_clear_lrz_partial<CHIP>(cmd, cs, lrz->image_view->image,
                                     &lrz->depth_clear_value);
      }
   }

   if (!lrz->fast_clear) {""",
        "tu_lrz.cc tu_lrz_tiling_begin partial clear",
    )

    # 2. tu_lrz_sysmem_begin fallback (non-feedback path)
    text = replace_once(
        text,
        """         if (CHIP >= A7XX)
            tu_cs_emit_regs(cs, GRAS_LRZ_DEPTH_CLEAR(CHIP, lrz->depth_clear_value.depthStencil.depth));
         tu_emit_event_write<CHIP>(cmd, &cmd->cs, FD_LRZ_CLEAR);
         tu_emit_event_write<CHIP>(cmd, &cmd->cs, FD_LRZ_FLUSH);""",
        """         if (CHIP >= A7XX)
            tu_cs_emit_regs(cs, GRAS_LRZ_DEPTH_CLEAR(CHIP, lrz->depth_clear_value.depthStencil.depth));
         tu_emit_event_write<CHIP>(cmd, &cmd->cs, FD_LRZ_CLEAR);
         if (!fdl6_lrz_fc_fully_covered(&lrz->image_view->image->lrz_layout)) {
            tu6_clear_lrz_partial<CHIP>(cmd, &cmd->cs, lrz->image_view->image,
                                        &lrz->depth_clear_value);
         }
         tu_emit_event_write<CHIP>(cmd, &cmd->cs, FD_LRZ_FLUSH);""",
        "tu_lrz.cc tu_lrz_sysmem_begin partial clear",
    )

    # 3. tu_lrz_clear_depth_image (vkCmdClearDepthStencilImage)
    text = replace_once(
        text,
        """   if (!fast_clear) {
      tu6_clear_lrz<CHIP>(cmd, &cmd->cs, image, (const VkClearValue*) pDepthStencil);
   }
}
TU_GENX(tu_lrz_clear_depth_image);""",
        """   if (!fast_clear) {
      tu6_clear_lrz<CHIP>(cmd, &cmd->cs, image, (const VkClearValue*) pDepthStencil);
   } else if (!fdl6_lrz_fc_fully_covered(&image->lrz_layout)) {
      tu6_clear_lrz_partial<CHIP>(cmd, &cmd->cs, image, (const VkClearValue*) pDepthStencil);
   }
}
TU_GENX(tu_lrz_clear_depth_image);""",
        "tu_lrz.cc tu_lrz_clear_depth_image partial clear",
    )
    return text


def patch_tu_cmd_buffer_cc(text: str) -> str:
    return replace_once(
        text,
        """       tu7_cb_disable_reason(
          (!cmd->state.lrz.fast_clear && cmd->state.lrz.image_view), cmd,
          "LRZ fast clear disabled") ||
       tu7_cb_disable_reason(!cmd->device->instance->drirc.perf.allow_concurrent_binning, cmd,
                             "globally disabled")) {""",
        """       tu7_cb_disable_reason(
          (!cmd->state.lrz.fast_clear && cmd->state.lrz.image_view), cmd,
          "LRZ fast clear disabled") ||
       /* A partially covering flag RAM needs the uncovered blocks cleared by a
        * blit, which can only be emitted in BR. BV would then run against an
        * LRZ buffer whose tail still holds stale depths and over-cull.
        */
       tu7_cb_disable_reason(
          cmd->state.lrz.image_view &&
          !fdl6_lrz_fc_fully_covered(&cmd->state.lrz.image_view->image->lrz_layout),
          cmd, "partial LRZ fast clear") ||
       tu7_cb_disable_reason(!cmd->device->instance->drirc.perf.allow_concurrent_binning, cmd,
                             "globally disabled")) {""",
        "tu_cmd_buffer.cc tu7_emit_concurrent_binning_start partial LRZ FC guard",
    )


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
    print("=== [1/6] Preparing/restoring frozen gpu17 snapshots ===", flush=True)
    ensure_and_restore_snapshots()

    print("=== [2/6] Applying verified upstream Mesa A8XX LRZ chain (MR !43756 + MR !45918) ===", flush=True)
    patches = (
        ("src/freedreno/fdl/freedreno_lrz_layout.h", patch_freedreno_lrz_layout_h),
        ("src/freedreno/vulkan/tu_clear_blit.h", patch_tu_clear_blit_h),
        ("src/freedreno/vulkan/tu_clear_blit.cc", patch_tu_clear_blit_cc),
        ("src/freedreno/vulkan/tu_lrz.cc", patch_tu_lrz_cc),
        ("src/freedreno/vulkan/tu_cmd_buffer.cc", patch_tu_cmd_buffer_cc),
    )
    for rel, fn in patches:
        snap = PRE / rel.replace("/", "__")
        p = MESA / rel
        patched = fn(snap.read_text(encoding="utf-8"))
        assert "\r" not in patched, f"CR found in {rel}"
        write_if_changed(p, patched)
        print(f"  Patched {rel} OK", flush=True)

    # Confirm gpu15/gpu16/gpu17 safety invariants still intact
    rw_txt = (MESA / "src/freedreno/vulkan/tu_knl_darwin_redwood.h").read_text(encoding="utf-8")
    assert "TU_DARWIN_HOST_OMIT_CLEAN" not in rw_txt
    assert "CLOCK_MONOTONIC_RAW" in rw_txt
    dev_txt = (MESA / "src/freedreno/vulkan/tu_device.cc").read_text(encoding="utf-8")
    assert ".EXT_pipeline_robustness = true" in dev_txt

    print("=== [3/6] Exporting reproducible pure-LF patch ===", flush=True)
    export_patch()

    print("=== [4/6] Host ASan+UBSan regression suites (9/9) + deterministic Ninja compile ===", flush=True)
    assert (BUILD / "build.ninja").is_file(), f"Missing ninja build dir: {BUILD}"
    preserved: dict[str, str] = {}
    for hist_p in sorted(OUT.glob("libvulkan_freedreno_gpu*.dylib")):
        if hist_p.name != OUT_NAME:
            preserved[hist_p.name] = sha256_file(hist_p)
    assert "libvulkan_freedreno_gpu16.dylib" in preserved
    assert "libvulkan_freedreno_gpu17.dylib" in preserved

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
    print("TURNIP_GPU18_V58_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
