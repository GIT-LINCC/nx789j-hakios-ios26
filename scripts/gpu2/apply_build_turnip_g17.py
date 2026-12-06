#!/usr/bin/env python3
"""Snapshot-backed incremental builder for Turnip G17/v58 (libvulkan_freedreno_gpu17.dylib).

Builds cleanly on top of verified `libvulkan_freedreno_gpu16.dylib` (retaining gpu15
CLOCK_MONOTONIC_RAW + EXT_pipeline_robustness and gpu16 T16-1..T16-6, zero T14-2/3
residue) and integrates 3 high-ROI upstream Mesa/Turnip A830 workstreams:

  - T17-1 (Mesa MR !47010: 62cdc1f2 + 7b6bc078 + Darwin-aligned b13a9fb4):
      * 64-bit fdl_slice.{offset,size0}, fdl_explicit_layout.offset, fdl_* accessors,
        and 64-bit fdl6_layout_image() intermediates (eliminates 32-bit overflow on
        oversized 2D/3D/array textures).
      * tu_image_init() explicit modifier rowPitch > UINT32_MAX check, 64-bit multi-plane
        offset alignment, maxResourceSize (> UINT32_MAX -> VK_ERROR_OUT_OF_DEVICE_MEMORY),
        and tu_init_msrtss_attachments() error propagation.
      * tu_check_heap_budget() pre-allocation OOM check (using os_page_size and
        p_atomic_read(&mem_heap->used)) in tu_create_memory / tu_AllocateMemory /
        tu_allocate_lazy_memory.
  - T17-2 (Mesa MR !44348 [5efaa4a7, b280f888, 831f2cd8, 10b1ef46, cc1cf17c, 99200197]
           + Mesa MR !46139 [1551118c]):
      * Add FD_SUBPASS_FENCE (A7XX+) & FD_SUBPASS_SLICE_FENCE (A8XX+) GPU events and
        subpass_fence_cleans_resolve on a7xx_gen3 (inherited by Adreno 830 0x44050001).
      * Replace full WFI + global CACHE_INVALIDATE + redundant CCU_RESOLVE_CLEAN on
        BY_REGION GMEM subpass/input-attachment/feedback barriers with per-slice
        FD_SUBPASS_SLICE_FENCE (with SYSMEM conditional fallback).
      * MR !46139: upgrade to global FD_SUBPASS_FENCE when reading resolved sysmem
        read-only input attachments in GMEM so CCU_RESOLVE finishes cleanly.
  - T17-3 (Mesa c88b6ebd + 5b2db4b8):
      * Fix A8XX bindless descriptor invalidate sequence: emit
        SP_CS_BINDLESS_INVALIDATE(1) + SP_GFX_BINDLESS_INVALIDATE(1), skipping A6XX/A7XX
        SP_UPDATE_CNTL on A8XX.
      * Use 32-bit A8XX_TEX_MEMOBJ_2_NUM_ELEMENTS(elements) for A8XX buffer descriptors
        (fixes > 1 GiB SSBO/buffer wraparound).

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies libvulkan_freedreno_gpu1..gpu16.dylib).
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
PRE = ROOT / ".g17_turnip_pre"

OUT_NAME = "libvulkan_freedreno_gpu17.dylib"
PATCH_NAME = "g17-v58-turnip-a8xx-subpass-fdl64.patch"

MESON = "/root/hakios-nx789j/mesa-venv/bin/meson"
CLT_BIN = "/opt/unixnu-linux/CommandLineTools/usr/bin"
INT = f"{CLT_BIN}/install_name_tool"
STRIP = f"{CLT_BIN}/strip"
OTOOL = f"{CLT_BIN}/otool"
NM = f"{CLT_BIN}/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

MODIFIED_FILES = [
    "src/freedreno/fdl/freedreno_layout.h",
    "src/freedreno/fdl/freedreno_layout.c",
    "src/freedreno/fdl/fd6_layout.c",
    "src/freedreno/fdl/fd6_view.cc",
    "src/freedreno/common/freedreno_gpu_event.h",
    "src/freedreno/common/freedreno_dev_info.h",
    "src/freedreno/common/freedreno_devices.py",
    "src/freedreno/vulkan/tu_image.cc",
    "src/freedreno/vulkan/tu_device.cc",
    "src/freedreno/vulkan/tu_pass.h",
    "src/freedreno/vulkan/tu_pass.cc",
    "src/freedreno/vulkan/tu_shader.h",
    "src/freedreno/vulkan/tu_shader.cc",
    "src/freedreno/vulkan/tu_clear_blit.cc",
    "src/freedreno/vulkan/tu_cmd_buffer.h",
    "src/freedreno/vulkan/tu_cmd_buffer.cc",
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
            # Freeze pristine gpu16 state before any G17 edits.
            snap.write_bytes(dst.read_bytes())
        else:
            write_if_changed(dst, snap.read_text(encoding="utf-8"))


# ==================== T17-1: 64-bit fdl_slice + maxResourceSize + heap budget ====================

def patch_freedreno_layout_h(text: str) -> str:
    text = replace_once(
        text,
        """struct fdl_slice {
   uint32_t offset; /* offset of first layer in slice */
   uint32_t size0;  /* size of first layer in slice */
};

/* parameters for explicit (imported) layout */
struct fdl_explicit_layout {
   uint32_t offset;
   uint32_t pitch;
};""",
        """struct fdl_slice {
   uint64_t offset; /* offset of first layer in slice */
   uint64_t size0;  /* size of first layer in slice */
};

/* parameters for explicit (imported) layout */
struct fdl_explicit_layout {
   uint64_t offset;
   uint32_t pitch;
};""",
        "freedreno_layout.h fdl_slice 64-bit",
    )
    for fn in (
        "fdl_layer_stride(",
        "fdl_surface_offset(",
        "fdl_ubwc_offset(",
        "fdl_sparse_miptail_offset(",
        "fdl_sparse_miptail_size(",
    ):
        text = replace_once(
            text,
            f"static inline uint32_t\n{fn}",
            f"static inline uint64_t\n{fn}",
            f"freedreno_layout.h {fn}",
        )
    return text


def patch_freedreno_layout_c(text: str) -> str:
    return replace_once(
        text,
        """         "%s: %ux%ux%u@%ux%u:\\t%2u: stride=%4u, size=%6u,%6u, "
         "aligned_height=%3u, offset=0x%x,0x%x, layersz %5" PRIu64 ",%5" PRIu64 " %s %s\\n",""",
        """         "%s: %ux%ux%u@%ux%u:\\t%2u: stride=%4u, size=%6" PRIu64 ",%6" PRIu64 ", "
         "aligned_height=%3" PRIu64 ", offset=0x%" PRIx64 ",0x%" PRIx64 ", layersz %5" PRIu64 ",%5" PRIu64 " %s %s\\n",""",
        "freedreno_layout.c PRIu64/PRIx64",
    )


def patch_fd6_layout_c(text: str) -> str:
    text = replace_once(
        text,
        "   uint32_t offset = 0, heightalign;\n",
        "   uint64_t offset = 0;\n   uint32_t heightalign;\n",
        "fd6_layout.c offset64",
    )
    text = replace_once(
        text,
        "      if (align(layout->pitch0, 1 << layout->pitchalign) != layout->pitch0)\n",
        "      if (!util_is_aligned(layout->pitch0, 1u << layout->pitchalign))\n",
        "fd6_layout.c util_is_aligned",
    )
    text = replace_once(
        text,
        "   uint32_t min_3d_layer_size = 0;\n",
        "   uint64_t min_3d_layer_size = 0;\n",
        "fd6_layout.c min_3d_layer_size64",
    )
    text = replace_once(
        text,
        """      slice->offset = offset + layout->size;

      /* 1d array and 2d array textures must all have the same layer size for
       * each miplevel on a6xx.  For 3D, the layer size automatically reduces
       * until the value we specify in TEX_CONST_3_MIN_LAYERSZ, which is used to
       * make sure that we follow alignment requirements after minification.
       */
      if (params->is_3d) {
         if (level == 0) {
            slice->size0 = align(nblocksy * pitch, 4096);
         } else if (min_3d_layer_size) {
            slice->size0 = min_3d_layer_size;
         } else {
            /* Note: level * 2 for minifying in both X and Y. */
            slice->size0 = u_minify(layout->slices[0].size0, level * 2);

            /* If this level didn't reduce the pitch by half, then fix it up,
             * and this is the end of layer size reduction.
             */
            uint32_t pitch = fdl_pitch(layout, level);
            if (pitch != fdl_pitch(layout, level - 1) / 2)
               min_3d_layer_size = slice->size0 = nblocksy * pitch;

            /* If the height wouldn't be aligned, stay aligned instead */
            if (slice->size0 < nblocksy * pitch)
               min_3d_layer_size = slice->size0 = nblocksy * pitch;

            /* If the size would become un-page-aligned, stay aligned instead. */
            if (align(slice->size0, 4096) != slice->size0)
               min_3d_layer_size = slice->size0 = align(slice->size0, 4096);
         }
      } else {
         slice->size0 = nblocksy * pitch;
      }""",
        """      slice->offset = offset + layout->size;

      uint64_t level_size = (uint64_t)nblocksy * pitch;

      /* 1d array and 2d array textures must all have the same layer size for
       * each miplevel on a6xx.  For 3D, the layer size automatically reduces
       * until the value we specify in TEX_CONST_3_MIN_LAYERSZ, which is used to
       * make sure that we follow alignment requirements after minification.
       */
      if (params->is_3d) {
         if (level == 0) {
            slice->size0 = align64(level_size, 4096);
         } else if (min_3d_layer_size) {
            slice->size0 = min_3d_layer_size;
         } else {
            /* Note: level * 2 for minifying in both X and Y. */
            slice->size0 = MAX2(1ull, layout->slices[0].size0 >> (level * 2));

            /* If this level didn't reduce the pitch by half, then fix it up,
             * and this is the end of layer size reduction.
             */
            if (pitch != fdl_pitch(layout, level - 1) / 2)
               min_3d_layer_size = slice->size0 = level_size;

            /* If the height wouldn't be aligned, stay aligned instead */
            if (slice->size0 < level_size)
               min_3d_layer_size = slice->size0 = level_size;

            /* If the size would become un-page-aligned, stay aligned instead. */
            if (align64(slice->size0, 4096) != slice->size0)
               min_3d_layer_size = slice->size0 = align64(slice->size0, 4096);
         }
      } else {
         slice->size0 = level_size;
      }""",
        "fd6_layout.c 64-bit level_size",
    )
    text = replace_once(
        text,
        """         ubwc_slice->size0 =
            align(meta_pitch * meta_height, UBWC_PLANE_SIZE_ALIGNMENT);""",
        """         ubwc_slice->size0 =
            align64((uint64_t)meta_pitch * meta_height, UBWC_PLANE_SIZE_ALIGNMENT);""",
        "fd6_layout.c ubwc_slice size0 64-bit",
    )
    text = replace_once(
        text,
        "         uint32_t mip_tail_size = fdl_sparse_miptail_size(layout);\n",
        "         uint64_t mip_tail_size = fdl_sparse_miptail_size(layout);\n",
        "fd6_layout.c mip_tail_size64",
    )
    text = replace_once(
        text,
        """         layout->layer_size +=
            (sparse_blocksize - mip_tail_size) % sparse_blocksize;""",
        """         layout->layer_size +=
            align64(mip_tail_size, sparse_blocksize) - mip_tail_size;""",
        "fd6_layout.c sparse miptail align64",
    )
    return text


def patch_fd6_view_cc(text: str) -> str:
    # T17-3 (5b2db4b8): Use NUM_ELEMENTS for A8XX buffer descriptors
    return replace_once(
        text,
        """      descriptor[2] = A8XX_TEX_MEMOBJ_2_WIDTH(elements & ((1 << 15) - 1)) |
                      A8XX_TEX_MEMOBJ_2_HEIGHT(elements >> 15) |
                      A8XX_TEX_MEMOBJ_2_SAMPLES(MSAA_ONE);""",
        """      descriptor[2] = A8XX_TEX_MEMOBJ_2_NUM_ELEMENTS(elements);""",
        "fd6_view.cc A8XX NUM_ELEMENTS",
    )


def patch_tu_image_cc(text: str) -> str:
    text = replace_once(
        text,
        """         plane_layout.offset = plane_layouts[i].offset;
         plane_layout.pitch = plane_layouts[i].rowPitch;""",
        """         if (plane_layouts[i].rowPitch > UINT32_MAX)
            return vk_error(device, VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT);

         plane_layout.offset = plane_layouts[i].offset;
         plane_layout.pitch = plane_layouts[i].rowPitch;""",
        "tu_image.cc rowPitch > UINT32_MAX",
    )
    text = replace_once(
        text,
        """      if (!plane_layouts && i > 0) {
         uint32_t offset = ALIGN_POT(image->total_size, 4096);
         for (int i = 0; i < image->vk.mip_levels; i++) {
            layout->slices[i].offset += offset;
            layout->ubwc_slices[i].offset += offset;
         }
         layout->size += offset;
      }""",
        """      if (!plane_layouts && i > 0) {
         uint64_t offset = align64(image->total_size, 4096);
         for (int level = 0; level < image->vk.mip_levels; level++) {
            layout->slices[level].offset += offset;
            layout->ubwc_slices[level].offset += offset;
         }
         layout->size += offset;
      }""",
        "tu_image.cc 64-bit multi-plane offset",
    )
    text = replace_once(
        text,
        """   if (image->vk.create_flags & VK_IMAGE_CREATE_SUBSAMPLED_BIT_EXT) {
      image->subsampled_metadata_offset = align64(image->total_size, 16);
      image->total_size = image->subsampled_metadata_offset +
         image->vk.array_layers * sizeof(struct tu_subsampled_metadata);
   }

   return VK_SUCCESS;
}
TU_GENX(tu_image_init);""",
        """   if (image->vk.create_flags & VK_IMAGE_CREATE_SUBSAMPLED_BIT_EXT) {
      image->subsampled_metadata_offset = align64(image->total_size, 16);
      image->total_size = image->subsampled_metadata_offset +
         image->vk.array_layers * sizeof(struct tu_subsampled_metadata);
   }

   if (image->total_size > UINT32_MAX)
      return vk_error(device, VK_ERROR_OUT_OF_DEVICE_MEMORY);

   return VK_SUCCESS;
}
TU_GENX(tu_image_init);""",
        "tu_image.cc maxResourceSize check",
    )
    return text


def patch_tu_device_cc(text: str) -> str:
    # Add tu_check_heap_budget() right before tu_create_memory()
    text = replace_once(
        text,
        """static VkResult
tu_create_memory(struct tu_device *device,
                 struct tu_device_memory **mem_out,
                 VkMemoryPropertyFlags mem_property,
                 enum tu_bo_alloc_flags alloc_flags,
                 VkDeviceSize size,
                 const char *name)
{
   struct tu_device_memory *mem =
      (struct tu_device_memory *) vk_object_zalloc(
         &device->vk, NULL, sizeof(*mem), VK_OBJECT_TYPE_DEVICE_MEMORY);

   if (!mem)
      return VK_ERROR_OUT_OF_HOST_MEMORY;

   mem->vk.size = size;
   mem->size = size;
   mem->refcnt = 1;

   VkResult result = _tu_init_memory(device, mem, mem_property, alloc_flags,
                                     size, 0, name);""",
        """static VkResult
tu_check_heap_budget(struct tu_device *dev, uint64_t size, bool is_lazy)
{
   struct tu_memory_heap *mem_heap = &dev->physical_device->heap;
   uint64_t aligned_size = align64(size, os_page_size);
   if (size > mem_heap->size || aligned_size < size ||
       aligned_size > mem_heap->size)
      return vk_errorf(dev, VK_ERROR_OUT_OF_DEVICE_MEMORY,
                       "Allocation size exceeds heap size");

   uint64_t mem_heap_used = p_atomic_read(&mem_heap->used);
   if (mem_heap_used > mem_heap->size ||
       (!is_lazy && aligned_size > mem_heap->size - mem_heap_used))
      return vk_errorf(dev, VK_ERROR_OUT_OF_DEVICE_MEMORY,
                       "Out of heap memory");

   return VK_SUCCESS;
}

static VkResult
tu_create_memory(struct tu_device *device,
                 struct tu_device_memory **mem_out,
                 VkMemoryPropertyFlags mem_property,
                 enum tu_bo_alloc_flags alloc_flags,
                 VkDeviceSize size,
                 const char *name)
{
   bool is_lazy = mem_property & VK_MEMORY_PROPERTY_LAZILY_ALLOCATED_BIT;
   VkResult result = tu_check_heap_budget(device, size, is_lazy);
   if (result != VK_SUCCESS)
      return result;

   struct tu_device_memory *mem =
      (struct tu_device_memory *) vk_object_zalloc(
         &device->vk, NULL, sizeof(*mem), VK_OBJECT_TYPE_DEVICE_MEMORY);

   if (!mem)
      return VK_ERROR_OUT_OF_HOST_MEMORY;

   mem->vk.size = size;
   mem->size = size;
   mem->refcnt = 1;

   result = _tu_init_memory(device, mem, mem_property, alloc_flags,
                            size, 0, name);""",
        "tu_device.cc tu_check_heap_budget + tu_create_memory",
    )

    text = replace_once(
        text,
        """   assert(pAllocateInfo->sType == VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO);

   struct tu_memory_heap *mem_heap = &device->physical_device->heap;
   uint64_t mem_heap_used = p_atomic_read(&mem_heap->used);
   if (mem_heap_used > mem_heap->size)
      return vk_error(device, VK_ERROR_OUT_OF_DEVICE_MEMORY);""",
        """   assert(pAllocateInfo->sType == VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO);
   assert(pAllocateInfo->memoryTypeIndex <
          device->physical_device->memory.type_count);

   VkMemoryPropertyFlags mem_property =
      device->physical_device->memory.types[pAllocateInfo->memoryTypeIndex];
   bool is_lazy = mem_property & VK_MEMORY_PROPERTY_LAZILY_ALLOCATED_BIT;
   result = tu_check_heap_budget(device, pAllocateInfo->allocationSize, is_lazy);
   if (result != VK_SUCCESS) {
      tu_memory_emit_report(device, /* mem */ NULL, pAllocateInfo, result);
      return result;
   }""",
        "tu_device.cc tu_AllocateMemory budget precheck",
    )

    text = replace_once(
        text,
        """      char name[64] = "vkAllocateMemory()";
      if (device->bo_sizes)
         snprintf(name, ARRAY_SIZE(name), "vkAllocateMemory(%ldkb)",
                  (long)DIV_ROUND_UP(pAllocateInfo->allocationSize, 1024));
      VkMemoryPropertyFlags mem_property =
         device->physical_device->memory.types[pAllocateInfo->memoryTypeIndex];

      result = _tu_init_memory(device, mem, mem_property, alloc_flags,""",
        """      char name[64] = "vkAllocateMemory()";
      if (device->bo_sizes)
         snprintf(name, ARRAY_SIZE(name), "vkAllocateMemory(%ldkb)",
                  (long)DIV_ROUND_UP(pAllocateInfo->allocationSize, 1024));

      result = _tu_init_memory(device, mem, mem_property, alloc_flags,""",
        "tu_device.cc tu_AllocateMemory reuse mem_property",
    )

    text = replace_once(
        text,
        """   if (!mem->lazy_initialized) {
      char name[64] = "lazy vkAllocateMemory()";
      if (dev->bo_sizes)
         snprintf(name, ARRAY_SIZE(name), "lazy vkAllocateMemory(%ldkb)",
                  (long)DIV_ROUND_UP(mem->size, 1024));
      result =
         tu_bo_init_new_explicit_iova(dev, &mem->vk.base,
                                      &mem->bo, mem->size, 0, 0,
                                      TU_BO_ALLOC_NO_FLAGS,
                                      &mem->lazy_vma, name);
      mem->lazy_initialized = true;""",
        """   if (!mem->lazy_initialized) {
      result = tu_check_heap_budget(dev, mem->size, false);
      if (result == VK_SUCCESS) {
         char name[64] = "lazy vkAllocateMemory()";
         if (dev->bo_sizes)
            snprintf(name, ARRAY_SIZE(name), "lazy vkAllocateMemory(%ldkb)",
                     (long)DIV_ROUND_UP(mem->size, 1024));
         result =
            tu_bo_init_new_explicit_iova(dev, &mem->vk.base,
                                         &mem->bo, mem->size, 0, 0,
                                         TU_BO_ALLOC_NO_FLAGS,
                                         &mem->lazy_vma, name);
      }
      mem->lazy_initialized = true;""",
        "tu_device.cc tu_allocate_lazy_memory budget check",
    )

    text = replace_once(
        text,
        """      TU_CALLX(device, tu_image_init)(device, &images[i], &image_info, DRM_FORMAT_MOD_INVALID, NULL);""",
        """      VkResult res = TU_CALLX(device, tu_image_init)(device, &images[i], &image_info, DRM_FORMAT_MOD_INVALID, NULL);
      if (res != VK_SUCCESS)
         return res;""",
        "tu_device.cc tu_init_msrtss_attachments propagate error",
    )
    return text


# ==================== T17-2: A8XX SUBPASS(_SLICE)_FENCE (MR !44348 + MR !46139) ====================

def patch_freedreno_gpu_event_h(text: str) -> str:
    text = replace_once(
        text,
        """    FD_LABEL,
    FD_DUMMY_EVENT,

    FD_GPU_EVENT_MAX,""",
        """    FD_LABEL,
    FD_DUMMY_EVENT,
    FD_SUBPASS_FENCE,
    FD_SUBPASS_SLICE_FENCE,

    FD_GPU_EVENT_MAX,""",
        "freedreno_gpu_event.h enum entries",
    )
    text = replace_once(
        text,
        """template <chip CHIP>
constexpr inline struct fd_gpu_event_info fd_gpu_events<chip_range(CHIP >= A7XX)>[FD_GPU_EVENT_MAX] = {
    {WRITE_PRIMITIVE_COUNTS, false},  /* FD_WRITE_PRIMITIVE_COUNTS */
    {START_PRIMITIVE_CTRS, false},    /* FD_START_PRIMITIVE_CTRS */
    {STOP_PRIMITIVE_CTRS, false},     /* FD_STOP_PRIMITIVE_CTRS */
    {START_FRAGMENT_CTRS, false},     /* FD_START_FRAGMENT_CTRS */
    {STOP_FRAGMENT_CTRS, false},      /* FD_STOP_FRAGMENT_CTRS */
    {START_COMPUTE_CTRS, false},      /* FD_START_COMPUTE_CTRS */
    {STOP_COMPUTE_CTRS, false},       /* FD_STOP_COMPUTE_CTRS */
    {ZPASS_DONE, false},              /* FD_ZPASS_DONE */
    {RB_DONE_TS, true},               /* FD_RB_DONE */
    {FLUSH_SO_0, false},              /* FD_FLUSH_SO_0 */
    {FLUSH_SO_1, false},              /* FD_FLUSH_SO_1 */
    {FLUSH_SO_2, false},              /* FD_FLUSH_SO_2 */
    {FLUSH_SO_3, false},              /* FD_FLUSH_SO_3 */
    {CACHE_CLEAN, false},             /* FD_CACHE_CLEAN */
    {CACHE_INVALIDATE7, false},       /* FD_CACHE_INVALIDATE */
    {CCU_INVALIDATE_DEPTH, false},    /* FD_CCU_INVALIDATE_DEPTH */
    {CCU_INVALIDATE_COLOR, false},    /* FD_CCU_INVALIDATE_COLOR */
    {CCU_RESOLVE_CLEAN, false},       /* FD_CCU_CLEAN_BLIT_CACHE */
    {CCU_CLEAN_DEPTH, false},         /* FD_CCU_CLEAN_DEPTH */
    {CCU_CLEAN_COLOR, false},         /* FD_CCU_CLEAN_COLOR */
    {LRZ_CLEAR, false},               /* FD_LRZ_CLEAR */
    {LRZ_FLIP_BUFFER, false},         /* FD_LRZ_FLIP */
    {LRZ_CACHE_FLUSH, false},         /* FD_LRZ_FLUSH */
    {LRZ_CACHE_INVALIDATE, false},    /* FD_LRZ_INVALIDATE */
    {VSC_BINNING_START, false},       /* FD_VSC_BINNING_START */
    {VSC_BINNING_END, false},         /* FD_VSC_BINNING_END */
    {CCU_RESOLVE, false},             /* FD_CCU_RESOLVE */
    {DEBUG_LABEL, false},             /* FD_LABEL */
    {DUMMY_EVENT, false},             /* FD_DUMMY_EVENT */
};""",
        """template <chip CHIP>
constexpr inline struct fd_gpu_event_info fd_gpu_events<chip_range(CHIP == A7XX)>[FD_GPU_EVENT_MAX] = {
    {WRITE_PRIMITIVE_COUNTS, false},  /* FD_WRITE_PRIMITIVE_COUNTS */
    {START_PRIMITIVE_CTRS, false},    /* FD_START_PRIMITIVE_CTRS */
    {STOP_PRIMITIVE_CTRS, false},     /* FD_STOP_PRIMITIVE_CTRS */
    {START_FRAGMENT_CTRS, false},     /* FD_START_FRAGMENT_CTRS */
    {STOP_FRAGMENT_CTRS, false},      /* FD_STOP_FRAGMENT_CTRS */
    {START_COMPUTE_CTRS, false},      /* FD_START_COMPUTE_CTRS */
    {STOP_COMPUTE_CTRS, false},       /* FD_STOP_COMPUTE_CTRS */
    {ZPASS_DONE, false},              /* FD_ZPASS_DONE */
    {RB_DONE_TS, true},               /* FD_RB_DONE */
    {FLUSH_SO_0, false},              /* FD_FLUSH_SO_0 */
    {FLUSH_SO_1, false},              /* FD_FLUSH_SO_1 */
    {FLUSH_SO_2, false},              /* FD_FLUSH_SO_2 */
    {FLUSH_SO_3, false},              /* FD_FLUSH_SO_3 */
    {CACHE_CLEAN, false},             /* FD_CACHE_CLEAN */
    {CACHE_INVALIDATE7, false},       /* FD_CACHE_INVALIDATE */
    {CCU_INVALIDATE_DEPTH, false},    /* FD_CCU_INVALIDATE_DEPTH */
    {CCU_INVALIDATE_COLOR, false},    /* FD_CCU_INVALIDATE_COLOR */
    {CCU_RESOLVE_CLEAN, false},       /* FD_CCU_CLEAN_BLIT_CACHE */
    {CCU_CLEAN_DEPTH, false},         /* FD_CCU_CLEAN_DEPTH */
    {CCU_CLEAN_COLOR, false},         /* FD_CCU_CLEAN_COLOR */
    {LRZ_CLEAR, false},               /* FD_LRZ_CLEAR */
    {LRZ_FLIP_BUFFER, false},         /* FD_LRZ_FLIP */
    {LRZ_CACHE_FLUSH, false},         /* FD_LRZ_FLUSH */
    {LRZ_CACHE_INVALIDATE, false},    /* FD_LRZ_INVALIDATE */
    {VSC_BINNING_START, false},       /* FD_VSC_BINNING_START */
    {VSC_BINNING_END, false},         /* FD_VSC_BINNING_END */
    {CCU_RESOLVE, false},             /* FD_CCU_RESOLVE */
    {DEBUG_LABEL, false},             /* FD_LABEL */
    {DUMMY_EVENT, false},             /* FD_DUMMY_EVENT */
    {SUBPASS_FENCE, false},           /* FD_SUBPASS_FENCE */
};

template <chip CHIP>
constexpr inline struct fd_gpu_event_info fd_gpu_events<chip_range(CHIP >= A8XX)>[FD_GPU_EVENT_MAX] = {
    {WRITE_PRIMITIVE_COUNTS, false},  /* FD_WRITE_PRIMITIVE_COUNTS */
    {START_PRIMITIVE_CTRS, false},    /* FD_START_PRIMITIVE_CTRS */
    {STOP_PRIMITIVE_CTRS, false},     /* FD_STOP_PRIMITIVE_CTRS */
    {START_FRAGMENT_CTRS, false},     /* FD_START_FRAGMENT_CTRS */
    {STOP_FRAGMENT_CTRS, false},      /* FD_STOP_FRAGMENT_CTRS */
    {START_COMPUTE_CTRS, false},      /* FD_START_COMPUTE_CTRS */
    {STOP_COMPUTE_CTRS, false},       /* FD_STOP_COMPUTE_CTRS */
    {ZPASS_DONE, false},              /* FD_ZPASS_DONE */
    {RB_DONE_TS, true},               /* FD_RB_DONE */
    {FLUSH_SO_0, false},              /* FD_FLUSH_SO_0 */
    {FLUSH_SO_1, false},              /* FD_FLUSH_SO_1 */
    {FLUSH_SO_2, false},              /* FD_FLUSH_SO_2 */
    {FLUSH_SO_3, false},              /* FD_FLUSH_SO_3 */
    {CACHE_CLEAN, false},             /* FD_CACHE_CLEAN */
    {CACHE_INVALIDATE7, false},       /* FD_CACHE_INVALIDATE */
    {CCU_INVALIDATE_DEPTH, false},    /* FD_CCU_INVALIDATE_DEPTH */
    {CCU_INVALIDATE_COLOR, false},    /* FD_CCU_INVALIDATE_COLOR */
    {CCU_RESOLVE_CLEAN, false},       /* FD_CCU_CLEAN_BLIT_CACHE */
    {CCU_CLEAN_DEPTH, false},         /* FD_CCU_CLEAN_DEPTH */
    {CCU_CLEAN_COLOR, false},         /* FD_CCU_CLEAN_COLOR */
    {LRZ_CLEAR, false},               /* FD_LRZ_CLEAR */
    {LRZ_FLIP_BUFFER, false},         /* FD_LRZ_FLIP */
    {LRZ_CACHE_FLUSH, false},         /* FD_LRZ_FLUSH */
    {LRZ_CACHE_INVALIDATE, false},    /* FD_LRZ_INVALIDATE */
    {VSC_BINNING_START, false},       /* FD_VSC_BINNING_START */
    {VSC_BINNING_END, false},         /* FD_VSC_BINNING_END */
    {CCU_RESOLVE, false},             /* FD_CCU_RESOLVE */
    {DEBUG_LABEL, false},             /* FD_LABEL */
    {DUMMY_EVENT, false},             /* FD_DUMMY_EVENT */
    {SUBPASS_FENCE, false},           /* FD_SUBPASS_FENCE */
    {SUBPASS_SLICE_FENCE, false},     /* FD_SUBPASS_SLICE_FENCE */
};""",
        "freedreno_gpu_event.h A7XX/A8XX split",
    )
    return text


def patch_freedreno_dev_info_h(text: str) -> str:
    return replace_once(
        text,
        """      bool has_double_pvtmem_size_quirk;""",
        """      bool has_double_pvtmem_size_quirk;
      /* On a750+ SUBPASS_FENCE also implicitly does CCU_RESOLVE_CLEAN (Mesa 5efaa4a7) */
      bool subpass_fence_cleans_resolve;""",
        "freedreno_dev_info.h subpass_fence_cleans_resolve",
    )


def patch_freedreno_devices_py(text: str) -> str:
    return replace_once(
        text,
        """        has_rt_workaround = True,
        has_alias_rt = True,""",
        """        has_rt_workaround = True,
        has_alias_rt = True,
        subpass_fence_cleans_resolve = True,""",
        "freedreno_devices.py subpass_fence_cleans_resolve on a7xx_gen3 (inherited by a830)",
    )


def patch_tu_pass_h(text: str) -> str:
    return replace_once(
        text,
        """   bool incoherent_ccu_color, incoherent_ccu_depth;
};""",
        """   bool incoherent_ccu_color, incoherent_ccu_depth;
   bool non_fb_local;
   bool read_only_input_attachments;
};""",
        "tu_pass.h barrier flags",
    )


def patch_tu_pass_cc(text: str) -> str:
    text = replace_once(
        text,
        """   /* We can conceptually break down the process of rewriting a sysmem""",
        """   /* Dependencies with an EXTERNAL destination need a full WFI, but others
    * don't unless there's a non-framebuffer-local dependency.
    */
   bool non_fb_local = dst == VK_SUBPASS_EXTERNAL;

   /* We can conceptually break down the process of rewriting a sysmem""",
        "tu_pass.cc non_fb_local decl",
    )
    text = replace_once(
        text,
        """   if (!vk_subpass_dependency_is_fb_local(dep, src_stage_mask, dst_stage_mask)) {
      perf_debug((struct tu_device *)pass->base.device, "Disabling gmem rendering due to invalid subpass dependency");
      for (int i = 0; i < ARRAY_SIZE(pass->gmem_pixels); i++)
         pass->gmem_pixels[i] = 0;
   }

   struct tu_subpass_barrier *dst_barrier;
   if (dst == VK_SUBPASS_EXTERNAL) {
      dst_barrier = &pass->end_barrier;
   } else {
      dst_barrier = &pass->subpasses[dst].start_barrier;
   }

   dst_barrier->src_stage_mask |= src_stage_mask;
   dst_barrier->dst_stage_mask |= dst_stage_mask;
   dst_barrier->src_access_mask |= src_access_mask;
   dst_barrier->dst_access_mask |= dst_access_mask;
   dst_barrier->src_access_mask2 |= src_access_mask2;
   dst_barrier->dst_access_mask2 |= dst_access_mask2;""",
        """   if (!vk_subpass_dependency_is_fb_local(dep, src_stage_mask, dst_stage_mask)) {
      non_fb_local = false;
      perf_debug((struct tu_device *)pass->base.device, "Disabling gmem rendering due to invalid subpass dependency");
      for (int i = 0; i < ARRAY_SIZE(pass->gmem_pixels); i++)
         pass->gmem_pixels[i] = 0;
   }

   struct tu_subpass_barrier *dst_barrier;
   if (src == VK_SUBPASS_EXTERNAL) {
      dst_barrier = &pass->subpasses[0].start_barrier;
   } else if (dst == VK_SUBPASS_EXTERNAL) {
      dst_barrier = &pass->end_barrier;
   } else {
      dst_barrier = &pass->subpasses[dst].start_barrier;
   }

   dst_barrier->src_stage_mask |= src_stage_mask;
   dst_barrier->dst_stage_mask |= dst_stage_mask;
   dst_barrier->src_access_mask |= src_access_mask;
   dst_barrier->dst_access_mask |= dst_access_mask;
   dst_barrier->src_access_mask2 |= src_access_mask2;
   dst_barrier->dst_access_mask2 |= dst_access_mask2;
   dst_barrier->non_fb_local |= non_fb_local;

   /* Check if INPUT_ATTACHMENT_READ_BIT in the barrier could refer to a
    * read-only input attachment, i.e. an input attachment which does not come
    * from GMEM.
    */
   if (dst != VK_SUBPASS_EXTERNAL) {
      for (unsigned i = dst; i < pass->subpass_count; i++) {
         const struct tu_subpass *subpass = &pass->subpasses[i];
         for (unsigned j = 0; j < subpass->input_count; j++) {
            if (!subpass->input_attachments[j].patch_input_gmem) {
               dst_barrier->read_only_input_attachments = true;
               break;
            }
         }
      }
   } else {
      dst_barrier->read_only_input_attachments = true;
   }""",
        "tu_pass.cc EXTERNAL src + non_fb_local + read_only_input_attachments",
    )
    return text


def patch_tu_shader_h(text: str) -> str:
    return replace_once(
        text,
        """         uint8_t max_fdm_layers;
      } fs;""",
        """         uint8_t max_fdm_layers;

         /* Whether there are read-only input attachments, i.e. input
          * attachments that are not patched to read from GMEM. Only used for
          * dynamic rendering.
          */
         bool read_only_input_attachments;
      } fs;""",
        "tu_shader.h fs.read_only_input_attachments",
    )


def patch_tu_shader_cc(text: str) -> str:
    return replace_once(
        text,
        """   if (nir->info.stage == MESA_SHADER_FRAGMENT &&
       key->fdm_per_layer) {
      shader->fs.max_fdm_layers = key->max_fdm_layers;
   }""",
        """   if (nir->info.stage == MESA_SHADER_FRAGMENT &&
       key->fdm_per_layer) {
      shader->fs.max_fdm_layers = key->max_fdm_layers;
   }

   if (nir->info.stage == MESA_SHADER_FRAGMENT &&
       key->read_only_input_attachments)
      shader->fs.read_only_input_attachments = true;""",
        "tu_shader.cc read_only_input_attachments",
    )


def patch_tu_clear_blit_cc(text: str) -> str:
    text = replace_once(
        text,
        """      tu_flush_for_access(&cmd->state.cache, TU_ACCESS_NONE,
                          TU_ACCESS_CCU_COLOR_INCOHERENT_WRITE);""",
        """      tu_flush_for_access<CHIP>(&cmd->state.cache, TU_ACCESS_NONE,
                                TU_ACCESS_CCU_COLOR_INCOHERENT_WRITE);""",
        "tu_clear_blit.cc handle_buffer_unaligned_store",
    )
    text = replace_once(
        text,
        """      tu_flush_for_access(&cmd->state.cache,
                          TU_ACCESS_CCU_COLOR_INCOHERENT_WRITE,
                          TU_ACCESS_NONE);""",
        """      tu_flush_for_access<CHIP>(&cmd->state.cache,
                                TU_ACCESS_CCU_COLOR_INCOHERENT_WRITE,
                                TU_ACCESS_NONE);""",
        "tu_clear_blit.cc after_buffer_unaligned_buffer_store",
    )
    text = replace_once(
        text,
        """   tu_flush_for_access(&cmd->state.renderpass_cache, TU_ACCESS_BLIT_WRITE_GMEM, TU_ACCESS_NONE);""",
        """   tu_flush_for_access<CHIP>(&cmd->state.renderpass_cache,
                             TU_ACCESS_BLIT_WRITE_GMEM, TU_ACCESS_NONE);""",
        "tu_clear_blit.cc tu_emit_clear_gmem_attachment",
    )
    text = replace_once(
        text,
        """   tu_flush_for_access(&cmd->state.renderpass_cache,
                       TU_ACCESS_BLIT_WRITE_GMEM, TU_ACCESS_NONE);""",
        """   TU_CALLX(cmd->device, tu_flush_for_access)(
      &cmd->state.renderpass_cache, TU_ACCESS_BLIT_WRITE_GMEM, TU_ACCESS_NONE);""",
        "tu_clear_blit.cc tu7_generic_clear_attachment",
    )
    text = replace_once(
        text,
        """   tu_flush_for_access(&cmd->state.cache, TU_ACCESS_BLIT_WRITE_GMEM,
                       TU_ACCESS_NONE);""",
        """   tu_flush_for_access<CHIP>(&cmd->state.cache, TU_ACCESS_BLIT_WRITE_GMEM,
                             TU_ACCESS_NONE);""",
        "tu_clear_blit.cc tu_emit_blit",
    )
    return text


def patch_tu_cmd_buffer_h(text: str) -> str:
    text = replace_once(
        text,
        """   TU_CMD_FLAG_WAIT_FOR_BR = 1 << 13,

   TU_CMD_FLAG_ALL_CLEAN =""",
        """   TU_CMD_FLAG_WAIT_FOR_BR = 1 << 13,
   TU_CMD_FLAG_CACHE_INVALIDATE_GMEM = 1 << 14,
   TU_CMD_FLAG_SUBPASS_SLICE_FENCE = 1 << 15,
   TU_CMD_FLAG_SUBPASS_FENCE = 1 << 16,

   TU_CMD_FLAG_ALL_CLEAN =""",
        "tu_cmd_buffer.h flush bits",
    )
    text = replace_once(
        text,
        """      TU_CMD_FLAG_CACHE_INVALIDATE |
      TU_CMD_FLAG_BINDLESS_DESCRIPTOR_INVALIDATE |""",
        """      TU_CMD_FLAG_CACHE_INVALIDATE |
      TU_CMD_FLAG_CACHE_INVALIDATE_GMEM |
      TU_CMD_FLAG_BINDLESS_DESCRIPTOR_INVALIDATE |""",
        "tu_cmd_buffer.h ALL_INVALIDATE",
    )
    text = replace_once(
        text,
        """   /* Track whether conditional predicate for COND_REG_EXEC is changed in draw_cs */
   bool draw_cs_writes_to_cond_pred;""",
        """   /* Track whether conditional predicate for COND_REG_EXEC is changed in draw_cs */
   bool draw_cs_writes_to_cond_pred;

   /* Track whether there has been a pipeline barrier in the subpass with an
    * INPUT_ATTACHMENT_READ destination access.
    */
   bool input_attachment_read_barrier;

   /* Track whether any FS have used dynamic rendering with read-only input
    * attachments.
    */
   bool read_only_input_attachments;""",
        "tu_cmd_buffer.h rp state flags",
    )
    text = replace_once(
        text,
        """void
tu_flush_for_access(struct tu_cache_state *cache,
                    enum tu_cmd_access_mask src_mask,
                    enum tu_cmd_access_mask dst_mask);""",
        """template <chip CHIP>
void
tu_flush_for_access(struct tu_cache_state *cache,
                    enum tu_cmd_access_mask src_mask,
                    enum tu_cmd_access_mask dst_mask);""",
        "tu_cmd_buffer.h template tu_flush_for_access",
    )
    return text


def patch_tu_cmd_buffer_cc(text: str) -> str:
    # 1. tu6_emit_flushes: c88b6ebd (bindless invalidate) + MR !44348 + MR !46139 (SUBPASS(_SLICE)_FENCE)
    text = replace_once(
        text,
        """   if (flushes & TU_CMD_FLAG_BINDLESS_DESCRIPTOR_INVALIDATE) {
      tu_cs_emit_regs(cs, SP_UPDATE_CNTL(CHIP,
            .cs_bindless = CHIP == A6XX ? 0x1f : 0xff,
            .gfx_bindless = CHIP == A6XX ? 0x1f : 0xff,
      ));
   }
   if (CHIP >= A7XX && flushes & TU_CMD_FLAG_BLIT_CACHE_CLEAN)
      /* On A7XX, blit cache flushes are required to ensure blit writes are visible
       * via UCHE. This isn't necessary on A6XX, all writes should be visible implictly.
       */
      tu_emit_event_write<CHIP>(cmd_buffer, cs, FD_CCU_CLEAN_BLIT_CACHE);
   if (CHIP >= A7XX && (flushes & TU_CMD_FLAG_CCHE_INVALIDATE) &&
       /* Invalidating UCHE seems to also invalidate CCHE */
       !(flushes & TU_CMD_FLAG_CACHE_INVALIDATE)) {
      /* CP_CCHE_INVALIDATE is just a plain register write underneath, so
       * it needs WFI before it, in order to invalidate at the right point.
       */
      tu_cs_emit_wfi(cs);
      tu_cs_emit_pkt7(cs, CP_CCHE_INVALIDATE, 0);
   }
   if (CHIP == A7XX && (flushes & TU_CMD_FLAG_RTU_INVALIDATE) &&
       cmd_buffer->device->physical_device->info->props.has_rt_workaround)
      tu_emit_rt_workaround<CHIP>(cmd_buffer, cs);
   if (flushes & TU_CMD_FLAG_WAIT_MEM_WRITES)
      tu_cs_emit_pkt7(cs, CP_WAIT_MEM_WRITES, 0);
   if (flushes & TU_CMD_FLAG_WAIT_FOR_IDLE)""",
        """   if (flushes & TU_CMD_FLAG_BINDLESS_DESCRIPTOR_INVALIDATE) {
      if (CHIP < A8XX) {
         tu_cs_emit_regs(cs, SP_UPDATE_CNTL(CHIP,
               .cs_bindless = CHIP == A6XX ? 0x1f : 0xff,
               .gfx_bindless = CHIP == A6XX ? 0x1f : 0xff,
         ));
      }
      tu_cs_emit_regs(cs, A6XX_SP_CS_BINDLESS_INVALIDATE(1));
      tu_cs_emit_regs(cs, A6XX_SP_GFX_BINDLESS_INVALIDATE(1));
   }

   /* SUBPASS_SLICE_FENCE is a weaker version of:
    * - CACHE_INVALIDATE (only invalidate UCHE GMEM aperture)
    * - WAIT_FOR_IDLE (only make FS executions within a slice wait for RB done)
    * We split the functionality in two flags. For each flag, if we already
    * needed the stronger flush/wait, we can ignore it.
    */
   bool emit_cache_invalidate_gmem =
      (flushes & TU_CMD_FLAG_CACHE_INVALIDATE_GMEM) &&
      !(flushes & TU_CMD_FLAG_CACHE_INVALIDATE);
   bool emit_subpass_wait =
       (flushes & (TU_CMD_FLAG_SUBPASS_SLICE_FENCE |
                   TU_CMD_FLAG_SUBPASS_FENCE)) &&
        !(flushes & TU_CMD_FLAG_WAIT_FOR_IDLE);
   bool emit_subpass_fence = emit_cache_invalidate_gmem || emit_subpass_wait;

   if (CHIP >= A7XX && (flushes & TU_CMD_FLAG_BLIT_CACHE_CLEAN) &&
       /* On newer HW SUBPASS_FENCE implicitly waits for resolve events to
        * finish, so we don't need this if we're emitting it.
        */
       (!emit_subpass_fence ||
         !cmd_buffer->device->physical_device->info->props.subpass_fence_cleans_resolve))
      /* On A7XX, blit cache flushes are required to ensure blit writes are visible
       * via UCHE. This isn't necessary on A6XX, all writes should be visible implictly.
       */
      tu_emit_event_write<CHIP>(cmd_buffer, cs, FD_CCU_CLEAN_BLIT_CACHE);
   if (CHIP >= A7XX && (flushes & TU_CMD_FLAG_CCHE_INVALIDATE) &&
       /* Invalidating UCHE seems to also invalidate CCHE */
       !(flushes & TU_CMD_FLAG_CACHE_INVALIDATE)) {
      /* CP_CCHE_INVALIDATE is just a plain register write underneath, so
       * it needs WFI before it, in order to invalidate at the right point.
       */
      tu_cs_emit_wfi(cs);
      tu_cs_emit_pkt7(cs, CP_CCHE_INVALIDATE, 0);
   }
   if (CHIP == A7XX && (flushes & TU_CMD_FLAG_RTU_INVALIDATE) &&
       cmd_buffer->device->physical_device->info->props.has_rt_workaround)
      tu_emit_rt_workaround<CHIP>(cmd_buffer, cs);
   if (flushes & TU_CMD_FLAG_WAIT_MEM_WRITES)
      tu_cs_emit_pkt7(cs, CP_WAIT_MEM_WRITES, 0);
   if (emit_subpass_fence) {
      /* Emit the stronger flushes in sysmem mode. We need this from
       * experimentation.
       */
      tu_cond_exec_start(cs, CP_COND_REG_EXEC_0_MODE(RENDER_MODE) |
                             CP_COND_REG_EXEC_0_SYSMEM);
      if (emit_cache_invalidate_gmem)
         tu_emit_event_write<CHIP>(cmd_buffer, cs, FD_CACHE_INVALIDATE);
      if (emit_subpass_wait)
         tu_cs_emit_wfi(cs);
      tu_cond_exec_end(cs);

      if (CHIP >= A8XX) {
         tu_emit_event_write<CHIP>(cmd_buffer, cs, FD_LABEL);
         tu_emit_event_write<CHIP>(cmd_buffer, cs,
                                   (flushes & TU_CMD_FLAG_SUBPASS_FENCE) ?
                                   FD_SUBPASS_FENCE : FD_SUBPASS_SLICE_FENCE);
         tu_emit_event_write<CHIP>(cmd_buffer, cs, FD_LABEL);
      } else {
         tu_emit_event_write<CHIP>(cmd_buffer, cs, FD_SUBPASS_FENCE);
      }
   }
   if (flushes & TU_CMD_FLAG_WAIT_FOR_IDLE)""",
        "tu_cmd_buffer.cc tu6_emit_flushes bindless+SUBPASS_FENCE",
    )

    # 2. tu_cmd_render_tiles: dynamic rendering read_only_input_attachments pre-RP UCHE invalidate
    text = replace_once(
        text,
        """   const struct tu_vsc_config *vsc = tu_vsc_config(cmd, tiling);
   const struct tu_image_view *fdm = NULL;

   /* Preamble save/restore for BINs doesn't handle PC_TESS_BASE, so we""",
        """   const struct tu_vsc_config *vsc = tu_vsc_config(cmd, tiling);
   const struct tu_image_view *fdm = NULL;

   /* For dynamic rendering, if we have read-only input attachments that are
    * read at any point after an INPUT_ATTACHMENT_READ barrier, we may have to
    * emit a CACHE_INVALIDATE before the whole render pass. This is because
    * inside the render pass we will only emit a SUBPASS_FENCE, and unlike
    * with classic renderpasses, we don't know whether there are read-only
    * input attachments when emitting the barrier.
    */
   if (cmd->state.rp.read_only_input_attachments &&
       cmd->state.rp.input_attachment_read_barrier) {
      tu_flush_for_access<CHIP>(&cmd->state.cache, TU_ACCESS_NONE,
                                TU_ACCESS_UCHE_READ);
   }

   /* Preamble save/restore for BINs doesn't handle PC_TESS_BASE, so we""",
        "tu_cmd_buffer.cc tu_cmd_render_tiles dynamic read_only_input_attachments",
    )

    # 3. tu_flush_for_access -> template<chip CHIP> + TU_CMD_FLAG_CACHE_INVALIDATE_GMEM
    text = replace_once(
        text,
        """void
tu_flush_for_access(struct tu_cache_state *cache,
                    enum tu_cmd_access_mask src_mask,
                    enum tu_cmd_access_mask dst_mask)""",
        """template <chip CHIP>
void
tu_flush_for_access(struct tu_cache_state *cache,
                    enum tu_cmd_access_mask src_mask,
                    enum tu_cmd_access_mask dst_mask)""",
        "tu_cmd_buffer.cc template tu_flush_for_access",
    )
    text = replace_once(
        text,
        """   if (dst_mask & TU_ACCESS_CCHE_READ) {
      flush_bits |= TU_CMD_FLAG_CCHE_INVALIDATE;
   }

   /* The blit cache is a special case dependency between CP_EVENT_WRITE::BLIT""",
        """   if (dst_mask & TU_ACCESS_CCHE_READ) {
      flush_bits |= TU_CMD_FLAG_CCHE_INVALIDATE;
   }

   if (dst_mask & TU_ACCESS_UCHE_READ_GMEM) {
      /* On a7xx+, use SUBPASS_FENCE (SUBPASS_SLICE_FENCE on a8xx) which
       * guarantees accesses for GMEM accesses through UCHE instead of
       * invalidating all of UCHE.
       */
      if (CHIP >= A7XX) {
         flush_bits |= TU_CMD_FLAG_CACHE_INVALIDATE_GMEM;
      } else {
         flush_bits |= TU_CMD_FLAG_CACHE_INVALIDATE;
      }
   }

   /* The blit cache is a special case dependency between CP_EVENT_WRITE::BLIT""",
        "tu_cmd_buffer.cc tu_flush_for_access CACHE_INVALIDATE_GMEM",
    )
    text = replace_once(
        text,
        """   cache->flush_bits |= flush_bits;
   cache->pending_flush_bits &= ~flush_bits;
}

/* When translating Vulkan access flags to which cache is accessed""",
        """   cache->flush_bits |= flush_bits;
   cache->pending_flush_bits &= ~flush_bits;
}
TU_GENX(tu_flush_for_access);

/* When translating Vulkan access flags to which cache is accessed""",
        "tu_cmd_buffer.cc TU_GENX(tu_flush_for_access)",
    )

    # 4. vk2tu_access: separate INPUT_ATTACHMENT_READ_BIT into TU_ACCESS_UCHE_READ_GMEM only
    text = replace_once(
        text,
        """                       VK_ACCESS_2_UNIFORM_READ_BIT |
                       VK_ACCESS_2_INPUT_ATTACHMENT_READ_BIT |
                       VK_ACCESS_2_SHADER_READ_BIT |""",
        """                       VK_ACCESS_2_UNIFORM_READ_BIT |
                       VK_ACCESS_2_SHADER_READ_BIT |""",
        "tu_cmd_buffer.cc vk2tu_access remove INPUT_ATTACHMENT from UCHE_READ",
    )
    text = replace_once(
        text,
        """   if (gfx_read_access(flags, stages,
                       VK_ACCESS_2_INPUT_ATTACHMENT_READ_BIT,
                       SHADER_STAGES)) {
       mask |= TU_ACCESS_UCHE_READ_GMEM;
       if (sparse_aliasing)
          mask |= TU_ACCESS_UCHE_INCOHERENT_READ;
   }""",
        """   if (gfx_read_access(flags, stages,
                       VK_ACCESS_2_INPUT_ATTACHMENT_READ_BIT,
                       SHADER_STAGES)) {
       mask |= TU_ACCESS_UCHE_READ_GMEM;
   }""",
        "tu_cmd_buffer.cc vk2tu_access GMEM input attachment only",
    )

    # 5. tu_flush_for_stage: add bool by_region -> SUBPASS_SLICE_FENCE on A7XX+
    text = replace_once(
        text,
        """template <chip CHIP>
static void
tu_flush_for_stage(struct tu_cache_state *cache,
                   enum tu_stage src_stage, enum tu_stage dst_stage)
{
   /* Even if the source is the host or CP, the destination access could
    * generate invalidates that we have to wait to complete.
    */
   if (src_stage < TU_STAGE_BR &&
       (cache->flush_bits & TU_CMD_FLAG_ALL_INVALIDATE))
      src_stage = TU_STAGE_BR;

   if (src_stage >= dst_stage) {
      cache->flush_bits |= TU_CMD_FLAG_WAIT_FOR_IDLE;
      if (dst_stage <= TU_STAGE_BV) {
         cache->flush_bits |= TU_CMD_FLAG_WAIT_FOR_BR;

         /* Extending on the comment in vk2tu_single_stage(), up to a8xx,
          * indirect opcodes rely on an implicit wait before reading indirect
          * parameters, which can help avoid emitting CP_WAIT_FOR_ME. Exception
          * to this are devices with bugged firmware that enable indirect_draw_wfm_quirk.
          * a8xx removes this implicit wait, so CP_WAIT_FOR_ME should be emitted
          * without delay, which also matches proprietary driver.
          */
         if (dst_stage == TU_STAGE_BV_CP) {
            if (CHIP >= A8XX)
               cache->flush_bits |= TU_CMD_FLAG_WAIT_FOR_ME;
            else
               cache->pending_flush_bits |= TU_CMD_FLAG_WAIT_FOR_ME;
         }
      }
   }
}""",
        """template <chip CHIP>
static void
tu_flush_for_stage(struct tu_cache_state *cache,
                   enum tu_stage src_stage, enum tu_stage dst_stage,
                   bool by_region)
{
   /* Even if the source is the host or CP, the destination access could
    * generate invalidates that we have to wait to complete.
    */
   if (src_stage < TU_STAGE_BR &&
       (cache->flush_bits & TU_CMD_FLAG_ALL_INVALIDATE))
      src_stage = TU_STAGE_BR;

   if (src_stage >= dst_stage) {
      if (dst_stage <= TU_STAGE_BV) {
         cache->flush_bits |= TU_CMD_FLAG_WAIT_FOR_IDLE;
         cache->flush_bits |= TU_CMD_FLAG_WAIT_FOR_BR;

         /* Extending on the comment in vk2tu_single_stage(), up to a8xx,
          * indirect opcodes rely on an implicit wait before reading indirect
          * parameters, which can help avoid emitting CP_WAIT_FOR_ME. Exception
          * to this are devices with bugged firmware that enable indirect_draw_wfm_quirk.
          * a8xx removes this implicit wait, so CP_WAIT_FOR_ME should be emitted
          * without delay, which also matches proprietary driver.
          */
         if (dst_stage == TU_STAGE_BV_CP) {
            if (CHIP >= A8XX)
               cache->flush_bits |= TU_CMD_FLAG_WAIT_FOR_ME;
            else
               cache->pending_flush_bits |= TU_CMD_FLAG_WAIT_FOR_ME;
         }
      } else {
         if (CHIP >= A7XX && by_region)
            cache->flush_bits |= TU_CMD_FLAG_SUBPASS_SLICE_FENCE;
         else
            cache->flush_bits |= TU_CMD_FLAG_WAIT_FOR_IDLE;
      }
   }
}""",
        "tu_cmd_buffer.cc tu_flush_for_stage by_region",
    )

    # 6. tu_render_pass_state_merge: propagate new flags
    text = replace_once(
        text,
        """   dst->draw_cs_writes_to_cond_pred |= src->draw_cs_writes_to_cond_pred;
   dst->shared_viewport |= src->shared_viewport;""",
        """   dst->draw_cs_writes_to_cond_pred |= src->draw_cs_writes_to_cond_pred;
   dst->shared_viewport |= src->shared_viewport;
   dst->read_only_input_attachments |= src->read_only_input_attachments;
   dst->input_attachment_read_barrier |= src->input_attachment_read_barrier;""",
        "tu_cmd_buffer.cc tu_render_pass_state_merge",
    )

    # 7. tu_subpass_barrier: expand UCHE for read_only_input_attachments + MR !46139 SUBPASS_FENCE upgrade
    text = replace_once(
        text,
        """   tu_flush_for_access(cache, src_flags, dst_flags);

   enum tu_stage src_stage = vk2tu_src_stage(cmd_buffer->device, src_stage_vk);
   enum tu_stage dst_stage = vk2tu_dst_stage(cmd_buffer->device, dst_stage_vk);
   tu_flush_for_stage<CHIP>(cache, src_stage, dst_stage);
}""",
        """   /* If there may be accesses to input attachments not in GMEM, expand the
    * invalidate to all of UCHE.
    */
   if (barrier->read_only_input_attachments &&
       (dst_flags & TU_ACCESS_UCHE_READ_GMEM)) {
      if (cmd_buffer->device->vk.enabled_features.sparseResidencyAliased)
         dst_flags |= TU_ACCESS_UCHE_INCOHERENT_READ;
      else
         dst_flags |= TU_ACCESS_UCHE_READ;
   }

   tu_flush_for_access<CHIP>(cache, src_flags, dst_flags);

   enum tu_stage src_stage = vk2tu_src_stage(cmd_buffer->device, src_stage_vk);
   enum tu_stage dst_stage = vk2tu_dst_stage(cmd_buffer->device, dst_stage_vk);
   tu_flush_for_stage<CHIP>(cache, src_stage, dst_stage, !barrier->non_fb_local);

   /* An input attachment that is not in GMEM is read from sysmem, earlier subpass may have stored it with a CCU_RESOLVE
    * event. SUBPASS_SLICE_FENCE does not seem to wait for CCU_RESOLVE, but SUBPASS_FENCE does. (Mesa MR !46139)
    */
   if (barrier->read_only_input_attachments && (dst_flags & TU_ACCESS_UCHE_READ_GMEM) &&
       (cache->flush_bits & TU_CMD_FLAG_SUBPASS_SLICE_FENCE))
      cache->flush_bits |= TU_CMD_FLAG_SUBPASS_FENCE;
}""",
        "tu_cmd_buffer.cc tu_subpass_barrier + MR !46139",
    )

    # 8. tu_feedback_invalidate helper before tu_CmdBeginRenderPass2 + use in BeginRP, NextSubpass, dynamic input
    text = replace_once(
        text,
        """template <chip CHIP>
VKAPI_ATTR void VKAPI_CALL
tu_CmdBeginRenderPass2(VkCommandBuffer commandBuffer,""",
        """/* Sometimes, due to feedback loops, input attachments may read the result of
 * clears or resolve events without any intervening draw that would otherwise
 * require a pipeline barrier/dependency. When this happens we have to
 * invalidate ourselves.
 */
template <chip CHIP>
static void
tu_feedback_invalidate(struct tu_cmd_buffer *cmd)
{
   tu_flush_for_access<CHIP>(&cmd->state.renderpass_cache,
                             TU_ACCESS_BLIT_WRITE_GMEM,
                             TU_ACCESS_UCHE_READ_GMEM);
   tu_flush_for_stage<CHIP>(&cmd->state.renderpass_cache,
                            TU_STAGE_BR, TU_STAGE_BR, true);
}

template <chip CHIP>
VKAPI_ATTR void VKAPI_CALL
tu_CmdBeginRenderPass2(VkCommandBuffer commandBuffer,""",
        "tu_cmd_buffer.cc tu_feedback_invalidate decl",
    )
    text = replace_once(
        text,
        """   if (pass->subpasses[0].feedback_invalidate) {
      cmd->state.renderpass_cache.flush_bits |=
         TU_CMD_FLAG_CACHE_INVALIDATE | TU_CMD_FLAG_BLIT_CACHE_CLEAN |
         TU_CMD_FLAG_WAIT_FOR_IDLE;
   }""",
        """   if (pass->subpasses[0].feedback_invalidate) {
      tu_feedback_invalidate<CHIP>(cmd);
   }""",
        "tu_cmd_buffer.cc BeginRP feedback_invalidate",
    )
    text = replace_once(
        text,
        """   if (cmd->state.subpass->feedback_invalidate) {
      cmd->state.renderpass_cache.flush_bits |=
         TU_CMD_FLAG_CACHE_INVALIDATE | TU_CMD_FLAG_BLIT_CACHE_CLEAN |
         TU_CMD_FLAG_WAIT_FOR_IDLE;
   }""",
        """   if (cmd->state.subpass->feedback_invalidate) {
      tu_feedback_invalidate<CHIP>(cmd);
   }""",
        "tu_cmd_buffer.cc NextSubpass feedback_invalidate",
    )
    text = replace_once(
        text,
        """      tu_flush_for_access(cache, TU_ACCESS_CCU_COLOR_INCOHERENT_WRITE,
                          TU_ACCESS_CCU_COLOR_INCOHERENT_WRITE);""",
        """      tu_flush_for_access<CHIP>(cache, TU_ACCESS_CCU_COLOR_INCOHERENT_WRITE,
                                TU_ACCESS_CCU_COLOR_INCOHERENT_WRITE);""",
        "tu_cmd_buffer.cc tu_CmdSetRenderingAttachmentLocationsKHR",
    )
    text = replace_once(
        text,
        """static void
tu_flush_dynamic_input_attachments(struct tu_cmd_buffer *cmd)
{
   struct tu_shader *fs = cmd->state.shaders[MESA_SHADER_FRAGMENT];

   if (!fs->fs.dynamic_input_attachments_used)
      return;

   /* Input attachments may read data from a load op, so we have to invalidate
    * UCHE and force pending blits to complete unless we know it's already
    * been invalidated. This is the same as tu_subpass::feedback_invalidate
    * but for dynamic renderpasses.
    */
   if (!cmd->state.blit_cache_cleaned) {
      cmd->state.renderpass_cache.flush_bits |=
         TU_CMD_FLAG_CACHE_INVALIDATE | TU_CMD_FLAG_BLIT_CACHE_CLEAN |
         TU_CMD_FLAG_WAIT_FOR_IDLE;
   }
}""",
        """template <chip CHIP>
static void
tu_flush_dynamic_input_attachments(struct tu_cmd_buffer *cmd)
{
   struct tu_shader *fs = cmd->state.shaders[MESA_SHADER_FRAGMENT];

   if (fs->fs.read_only_input_attachments)
      cmd->state.rp.read_only_input_attachments = true;

   if (!fs->fs.dynamic_input_attachments_used)
      return;

   /* Input attachments may read data from a load op, so we have to invalidate
    * UCHE and force pending blits to complete unless we know it's already
    * been invalidated. This is the same as tu_subpass::feedback_invalidate
    * but for dynamic renderpasses.
    */
   if (!cmd->state.blit_cache_cleaned) {
      tu_feedback_invalidate<CHIP>(cmd);
   }
}""",
        "tu_cmd_buffer.cc tu_flush_dynamic_input_attachments",
    )
    text = replace_once(
        text,
        """   if (cmd->state.dirty & TU_CMD_DIRTY_FS)
      tu_flush_dynamic_input_attachments(cmd);""",
        """   if (cmd->state.dirty & TU_CMD_DIRTY_FS)
      tu_flush_dynamic_input_attachments<CHIP>(cmd);""",
        "tu_cmd_buffer.cc tu6_draw_common dynamic input",
    )

    # 9. tu_barrier: track by_region + read-only outside-RP expand + input_attachment_read_barrier (keep G13 local_read_barriers!)
    text = replace_once(
        text,
        """   if (cmd->state.pass) {
      const VkPipelineStageFlags framebuffer_space_stages =
         VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT |
         VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT |
         VK_PIPELINE_STAGE_LATE_FRAGMENT_TESTS_BIT |
         VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;

      /* We cannot have non-by-region "fb-space to fb-space" barriers.
       *
       * From the Vulkan 1.2.185 spec, section 7.6.1 "Subpass Self-dependency":
       *
       *    If the source and destination stage masks both include
       *    framebuffer-space stages, then dependencyFlags must include
       *    VK_DEPENDENCY_BY_REGION_BIT.
       *    [...]
       *    Each of the synchronization scopes and access scopes of a
       *    vkCmdPipelineBarrier2 or vkCmdPipelineBarrier command inside
       *    a render pass instance must be a subset of the scopes of one of
       *    the self-dependencies for the current subpass.
       *
       *    If the self-dependency has VK_DEPENDENCY_BY_REGION_BIT or
       *    VK_DEPENDENCY_VIEW_LOCAL_BIT set, then so must the pipeline barrier.
       *
       * By-region barriers are ok for gmem. All other barriers would involve
       * vtx stages which are NOT ok for gmem rendering.
       * See dep_invalid_for_gmem().
       */
      if ((srcStage & ~framebuffer_space_stages) ||
          (dstStage & ~framebuffer_space_stages)) {
         cmd->state.rp.disable_gmem = true;
         cmd->state.rp.gmem_disable_reason = "Non-framebuffer-space barrier";
      } else if (dst_flags & TU_ACCESS_UCHE_READ_GMEM) {
         /* G13/v27 (OPT-LOCAL-READ-GMEM): count GMEM-safe BY_REGION local-read barriers. */
         cmd->state.rp.local_read_barriers++;
      }
   }

   struct tu_cache_state *cache =
      cmd->state.pass  ? &cmd->state.renderpass_cache : &cmd->state.cache;""",
        """   bool by_region = false;
   if (cmd->state.pass) {
      const VkPipelineStageFlags framebuffer_space_stages =
         VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT |
         VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT |
         VK_PIPELINE_STAGE_LATE_FRAGMENT_TESTS_BIT |
         VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;

      /* We cannot have non-by-region "fb-space to fb-space" barriers.
       *
       * From the Vulkan 1.2.185 spec, section 7.6.1 "Subpass Self-dependency":
       *
       *    If the source and destination stage masks both include
       *    framebuffer-space stages, then dependencyFlags must include
       *    VK_DEPENDENCY_BY_REGION_BIT.
       *    [...]
       *    Each of the synchronization scopes and access scopes of a
       *    vkCmdPipelineBarrier2 or vkCmdPipelineBarrier command inside
       *    a render pass instance must be a subset of the scopes of one of
       *    the self-dependencies for the current subpass.
       *
       *    If the self-dependency has VK_DEPENDENCY_BY_REGION_BIT or
       *    VK_DEPENDENCY_VIEW_LOCAL_BIT set, then so must the pipeline barrier.
       *
       * By-region barriers are ok for gmem. All other barriers would involve
       * vtx stages which are NOT ok for gmem rendering.
       * See dep_invalid_for_gmem().
       */
      if ((srcStage & ~framebuffer_space_stages) ||
          (dstStage & ~framebuffer_space_stages)) {
         cmd->state.rp.disable_gmem = true;
         cmd->state.rp.gmem_disable_reason = "Non-framebuffer-space barrier";
         by_region = false;
      } else {
         by_region = true;
         if (dst_flags & TU_ACCESS_UCHE_READ_GMEM) {
            /* G13/v27 (OPT-LOCAL-READ-GMEM): count GMEM-safe BY_REGION local-read barriers. */
            cmd->state.rp.local_read_barriers++;
         }
      }
   }

   struct tu_cache_state *cache =
      cmd->state.pass ? &cmd->state.renderpass_cache : &cmd->state.cache;

   /* Assume that pipeline barriers outside of the renderpass that use
    * INPUT_ATTACHMENT_READ_BIT refer to read-only input attachments.
    */
   if (!cmd->state.pass && (dst_flags & TU_ACCESS_UCHE_READ_GMEM)) {
      if (cmd->device->vk.enabled_features.sparseResidencyAliased)
         dst_flags |= TU_ACCESS_UCHE_INCOHERENT_READ;
      else
         dst_flags |= TU_ACCESS_UCHE_READ;
   }""",
        "tu_cmd_buffer.cc tu_barrier by_region + outside-RP read_only",
    )
    text = replace_once(
        text,
        """   tu_flush_for_access(cache, src_flags, dst_flags);

   if (!no_sync) {
      enum tu_stage src_stage = vk2tu_src_stage(cmd->device, srcStage);
      enum tu_stage dst_stage = vk2tu_dst_stage(cmd->device, dstStage);
      TU_CALLX(cmd->device, tu_flush_for_stage)(cache, src_stage, dst_stage);
   }""",
        """   if (cmd->state.pass && (dst_flags & TU_ACCESS_UCHE_READ_GMEM))
      cmd->state.rp.input_attachment_read_barrier = true;

   TU_CALLX(cmd->device, tu_flush_for_access)(cache, src_flags, dst_flags);

   if (!no_sync) {
      enum tu_stage src_stage = vk2tu_src_stage(cmd->device, srcStage);
      enum tu_stage dst_stage = vk2tu_dst_stage(cmd->device, dstStage);
      TU_CALLX(cmd->device, tu_flush_for_stage)(cache, src_stage, dst_stage,
                                                by_region);
   }""",
        "tu_cmd_buffer.cc tu_barrier TU_CALLX flush_for_access/stage",
    )

    # 10. WriteBufferMarker2AMD + tu_flush_buffer_write_cp
    text = replace_once(
        text,
        """   tu_flush_for_access(cache, TU_ACCESS_NONE, TU_ACCESS_SYSMEM_WRITE);""",
        """   tu_flush_for_access<CHIP>(cache, TU_ACCESS_NONE, TU_ACCESS_SYSMEM_WRITE);""",
        "tu_cmd_buffer.cc WriteBufferMarker2AMD pre",
    )
    text = replace_once(
        text,
        """   tu_flush_for_access(cache, TU_ACCESS_CP_WRITE, TU_ACCESS_NONE);""",
        """   tu_flush_for_access<CHIP>(cache, TU_ACCESS_CP_WRITE, TU_ACCESS_NONE);""",
        "tu_cmd_buffer.cc WriteBufferMarker2AMD post",
    )
    text = replace_once(
        text,
        """   tu_flush_for_access(cache, TU_ACCESS_CP_WRITE, (enum tu_cmd_access_mask)0);""",
        """   TU_CALLX(cmd->device, tu_flush_for_access)(cache, TU_ACCESS_CP_WRITE,
                                              (enum tu_cmd_access_mask)0);""",
        "tu_cmd_buffer.cc tu_flush_buffer_write_cp",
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
    print("=== [1/6] Preparing/restoring frozen gpu16 snapshots ===", flush=True)
    ensure_and_restore_snapshots()

    print("=== [2/6] Applying verified upstream Mesa T17-1..T17-3 ===", flush=True)
    patches = (
        ("src/freedreno/fdl/freedreno_layout.h", patch_freedreno_layout_h),
        ("src/freedreno/fdl/freedreno_layout.c", patch_freedreno_layout_c),
        ("src/freedreno/fdl/fd6_layout.c", patch_fd6_layout_c),
        ("src/freedreno/fdl/fd6_view.cc", patch_fd6_view_cc),
        ("src/freedreno/common/freedreno_gpu_event.h", patch_freedreno_gpu_event_h),
        ("src/freedreno/common/freedreno_dev_info.h", patch_freedreno_dev_info_h),
        ("src/freedreno/common/freedreno_devices.py", patch_freedreno_devices_py),
        ("src/freedreno/vulkan/tu_image.cc", patch_tu_image_cc),
        ("src/freedreno/vulkan/tu_device.cc", patch_tu_device_cc),
        ("src/freedreno/vulkan/tu_pass.h", patch_tu_pass_h),
        ("src/freedreno/vulkan/tu_pass.cc", patch_tu_pass_cc),
        ("src/freedreno/vulkan/tu_shader.h", patch_tu_shader_h),
        ("src/freedreno/vulkan/tu_shader.cc", patch_tu_shader_cc),
        ("src/freedreno/vulkan/tu_clear_blit.cc", patch_tu_clear_blit_cc),
        ("src/freedreno/vulkan/tu_cmd_buffer.h", patch_tu_cmd_buffer_h),
        ("src/freedreno/vulkan/tu_cmd_buffer.cc", patch_tu_cmd_buffer_cc),
    )
    for rel, fn in patches:
        snap = PRE / rel.replace("/", "__")
        p = MESA / rel
        patched = fn(snap.read_text(encoding="utf-8"))
        assert "\r" not in patched, f"CR found in {rel}"
        write_if_changed(p, patched)
        print(f"  Patched {rel} OK", flush=True)

    # Confirm gpu15/gpu16 safety invariants still intact
    rw_txt = (MESA / "src/freedreno/vulkan/tu_knl_darwin_redwood.h").read_text(encoding="utf-8")
    assert "TU_DARWIN_HOST_OMIT_CLEAN" not in rw_txt
    assert "CLOCK_MONOTONIC_RAW" in rw_txt
    dev_txt = (MESA / "src/freedreno/vulkan/tu_device.cc").read_text(encoding="utf-8")
    assert ".EXT_pipeline_robustness = true" in dev_txt

    print("=== [3/6] Exporting reproducible pure-LF patch ===", flush=True)
    export_patch()

    print("=== [4/6] Host ASan+UBSan regression suites (8/8) + deterministic Ninja compile ===", flush=True)
    assert (BUILD / "build.ninja").is_file(), f"Missing ninja build dir: {BUILD}"
    preserved: dict[str, str] = {}
    for hist_p in sorted(OUT.glob("libvulkan_freedreno_gpu*.dylib")):
        if hist_p.name != OUT_NAME:
            preserved[hist_p.name] = sha256_file(hist_p)
    assert "libvulkan_freedreno_gpu15.dylib" in preserved
    assert "libvulkan_freedreno_gpu16.dylib" in preserved

    for suite in (
        ["python3", str(ROOT / "scripts/test_turnip_redwood_g1_host.py")],
        ["python3", str(ROOT / "scripts/test_turnip_g11_sync_host.py")],
        ["python3", str(ROOT / "scripts/test_gpu_g12_v25_host.py")],
        ["python3", str(ROOT / "scripts/test_turnip_g13_v27_host.py")],
        ["python3", str(ROOT / "scripts/test_turnip_g14_v35_host.py"), "--check-source"],
        ["python3", str(ROOT / "scripts/test_turnip_g15r2_v36r2_host.py"), "--check-source"],
        ["python3", str(ROOT / "scripts/test_turnip_g16_v58_host.py"), "--check-source"],
        ["python3", str(ROOT / "scripts/test_turnip_g17_v58_host.py"), "--check-source"],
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
    print("TURNIP_GPU17_V58_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
