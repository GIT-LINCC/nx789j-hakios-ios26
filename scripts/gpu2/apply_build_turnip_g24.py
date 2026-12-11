#!/usr/bin/env python3
"""Snapshot-backed incremental builder for Turnip G24/v58 (libvulkan_freedreno_gpu24.dylib).

Builds cleanly on top of verified Turnip G23 (preserving T22-1 IB1 slicing + T23-1..T23-3 ir3
optimizations; NEVER modifies gpu1..gpu23 or RedwoodMetal_gpu1..gpu37!) and adds Wave-54 SM8750
Adreno 830 hardware IO-coherent HOST_CACHED memory support:

  - T24-1 (`src/freedreno/vulkan/tu_knl_darwin_redwood.h`):
      * Queries kernel `MSM_PARAM_DADA_CACHED_COHERENT` (`0x18`), which returns `1` ONLY when
        `hakios_dada_gpu.c` passed its boot-time bidirectional CPU<->GPU hardware snoop self-test
        (gated by `dadagpu_iocoher=1` and userspace kill-switch `TU_DARWIN_NO_CACHED_COHERENT=1`).
      * Advertises `NativeAdrenoDeviceCachedCoherent` in `NativeAdrenoMethodGetDeviceInfo`, so
        Turnip exposes `VK_MEMORY_PROPERTY_DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT | HOST_CACHED`
        and frozen `metal2vulkan` automatically upgrades `MTLStorageModeShared` & `StagingRegion`
        from uncached Write-Combined (~837 MB/s seq / ~18 MB/s scalar readback) to full WB-RWA
        cached memory (~20+ GB/s seq / ~1.3 GB/s scalar readback) with zero `metal2vulkan` rebuild.
      * Adds `rw_bo_alloc_redwood(bytes, want_cached, reply)` requesting `MSM_BO_CACHED_COHERENT`
        (`0x00080000`) ONLY for `HOST_CACHED` allocations (Private/render targets remain `MSM_BO_WC`),
        with graceful `MSM_BO_WC` fallback if the kernel rejects `MSM_BO_CACHED_COHERENT`, and tracks
        per-BO `cached` state in `struct rw_bo` (`rw_bo_is_cached()`).
  - T24-2 (`src/freedreno/vulkan/tu_knl_darwin.cc`):
      * Routes Redwood `darwin_bo_init()` through `rw_bo_alloc_redwood()` with
        `want_cached = !!(mem_property & VK_MEMORY_PROPERTY_HOST_CACHED_BIT) && has_cached_coherent_memory`.
      * Updates `darwin_bo_map()` to map coherent BOs with `kIOMapDefaultCache` (matching SMMU
        `PTE_CORE_COHERENT` WB-RWA Inner Shareable), while keeping WC BOs on `kIOMapWriteCombineCache`.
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
PRE = ROOT / ".g24_turnip_pre"

OUT_NAME = "libvulkan_freedreno_gpu24.dylib"
PATCH_NAME = "g24-v58-turnip-iocoher-cached.patch"

MESON = "/root/hakios-nx789j/mesa-venv/bin/meson"
CLT_BIN = "/opt/unixnu-linux/CommandLineTools/usr/bin"
INT = f"{CLT_BIN}/install_name_tool"
STRIP = f"{CLT_BIN}/strip"
NM = f"{CLT_BIN}/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

FILES = (
    "src/freedreno/vulkan/tu_knl_darwin_redwood.h",
    "src/freedreno/vulkan/tu_knl_darwin.cc",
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


def patch_redwood_h(src: str) -> str:
    src = replace_once(
        src,
        "#define RW_SURFACE 0x7eu\n#define RW_HOST 0x7cu                       /* RedwoodGPU's import of the caller's own pages (kernels from 29 Oct on) */\n",
        "#define RW_SURFACE 0x7eu\n"
        "#define RW_HOST 0x7cu                       /* RedwoodGPU's import of the caller's own pages (kernels from 29 Oct on) */\n"
        "#define RW_PARAM_CACHED_COHERENT 0x18u      /* Wave-54: hakios_dada_gpu verified hardware IO-coherency */\n",
        "redwood.h: RW_PARAM_CACHED_COHERENT",
    )
    src = replace_once(
        src,
        "   bool surface;                            /* an IOSurface's import (selector 0x7e), not a GEM_NEW buffer */\n"
        "   bool host;                               /* the caller's own pages (RW_HOST): named in every submission, for the kernel's cache pushes */\n",
        "   bool surface;                            /* an IOSurface's import (selector 0x7e), not a GEM_NEW buffer */\n"
        "   bool host;                               /* the caller's own pages (RW_HOST): named in every submission, for the kernel's cache pushes */\n"
        "   bool cached;                             /* Wave-54: allocated with MSM_BO_CACHED_COHERENT (CPU kIOMapDefaultCache) */\n",
        "redwood.h: rw_bo.cached",
    )
    src = replace_once(
        src,
        "static uint64_t\nrw_bo_iova(uint64_t handle)\n{\n   pthread_mutex_lock(&rw.lock);\n   struct rw_bo *b = rw_bo_slot((uint32_t)handle, false);\n   uint64_t iova = b && b->handle ? b->iova : 0;\n   pthread_mutex_unlock(&rw.lock);\n   return iova;\n}\n",
        "static uint64_t\nrw_bo_iova(uint64_t handle)\n{\n   pthread_mutex_lock(&rw.lock);\n   struct rw_bo *b = rw_bo_slot((uint32_t)handle, false);\n   uint64_t iova = b && b->handle ? b->iova : 0;\n   pthread_mutex_unlock(&rw.lock);\n   return iova;\n}\n\n"
        "static bool\nrw_bo_is_cached(uint64_t handle)\n{\n   pthread_mutex_lock(&rw.lock);\n   struct rw_bo *b = rw_bo_slot((uint32_t)handle, false);\n   bool cached = b && b->handle && b->cached;\n   pthread_mutex_unlock(&rw.lock);\n   return cached;\n}\n\n"
        "static inline bool\nrw_cached_coherent_allowed(void)\n{\n   static int enabled = -1;\n   if (unlikely(enabled < 0)) {\n      const char *e = getenv(\"TU_DARWIN_NO_CACHED_COHERENT\");\n      enabled = (e && *e == '1') ? 0 : 1;\n   }\n   return enabled != 0;\n}\n",
        "redwood.h: rw_bo_is_cached & env gate",
    )
    src = replace_once(
        src,
        "      d->ubwc_version = 0;                  /* no UBWC until the kernel says what the display reads */\n"
        "      d->flags = 0;                         /* the kernel places buffers */\n"
        "      return KERN_SUCCESS;\n",
        "      d->ubwc_version = 0;                  /* no UBWC until the kernel says what the display reads */\n"
        "      d->flags = (rw_cached_coherent_allowed() && rw_param(RW_PARAM_CACHED_COHERENT, 0) != 0)\n"
        "                 ? NativeAdrenoDeviceCachedCoherent : 0;\n"
        "      return KERN_SUCCESS;\n",
        "redwood.h: advertise NativeAdrenoDeviceCachedCoherent",
    )
    src = replace_once(
        src,
        "   case NativeAdrenoMethodBoAlloc: {\n"
        "      const NativeAdrenoAbiBoAlloc *a = (const NativeAdrenoAbiBoAlloc *)in;\n"
        "      NativeAdrenoAbiBoAllocReply *r = (NativeAdrenoAbiBoAllocReply *)out;\n"
        "      struct drm_msm_gem_new req = {.size = a->bytes, .flags = MSM_BO_WC};\n"
        "      kern_return_t kr = rw_raw(RW_SEL(DRM_MSM_GEM_NEW), &req, sizeof(req));\n"
        "      if (kr != KERN_SUCCESS)\n"
        "         return kr;\n"
        "      if ((kr = rw_note_bo(req.handle, a->bytes)) != KERN_SUCCESS) {\n"
        "         struct drm_gem_close c = {.handle = req.handle};\n"
        "         rw_raw(RW_GEM_CLOSE, &c, sizeof(c));\n"
        "         return kr;\n"
        "      }\n"
        "      r->handle = req.handle;\n"
        "      return KERN_SUCCESS;\n"
        "   }\n",
        "   case NativeAdrenoMethodBoAlloc: {\n"
        "      const NativeAdrenoAbiBoAlloc *a = (const NativeAdrenoAbiBoAlloc *)in;\n"
        "      NativeAdrenoAbiBoAllocReply *r = (NativeAdrenoAbiBoAllocReply *)out;\n"
        "      /* Wave-54: contiguous bit 31 is Redwood-internal only (never sent over NativeAdreno wire ABI). */\n"
        "      const bool want_cached = (a->contiguous & 0x80000000u) != 0u;\n"
        "      bool got_cached = want_cached;\n"
        "      struct drm_msm_gem_new req = {.size = a->bytes, .flags = want_cached ? MSM_BO_CACHED_COHERENT : MSM_BO_WC};\n"
        "      kern_return_t kr = rw_raw(RW_SEL(DRM_MSM_GEM_NEW), &req, sizeof(req));\n"
        "      if (kr != KERN_SUCCESS && want_cached) {\n"
        "         got_cached = false;\n"
        "         req = (struct drm_msm_gem_new){.size = a->bytes, .flags = MSM_BO_WC};\n"
        "         kr = rw_raw(RW_SEL(DRM_MSM_GEM_NEW), &req, sizeof(req));\n"
        "      }\n"
        "      if (kr != KERN_SUCCESS)\n"
        "         return kr;\n"
        "      if ((kr = rw_note_bo(req.handle, a->bytes)) != KERN_SUCCESS) {\n"
        "         struct drm_gem_close c = {.handle = req.handle};\n"
        "         rw_raw(RW_GEM_CLOSE, &c, sizeof(c));\n"
        "         return kr;\n"
        "      }\n"
        "      if (got_cached) {\n"
        "         pthread_mutex_lock(&rw.lock);\n"
        "         struct rw_bo *b = rw_bo_slot(req.handle, false);\n"
        "         if (b && b->handle == req.handle)\n"
        "            b->cached = true;\n"
        "         pthread_mutex_unlock(&rw.lock);\n"
        "      }\n"
        "      r->handle = req.handle;\n"
        "      return KERN_SUCCESS;\n"
        "   }\n",
        "redwood.h: BoAlloc MSM_BO_CACHED_COHERENT",
    )
    return src


def patch_darwin_cc(src: str) -> str:
    src = replace_once(
        src,
        "   NativeAdrenoAbiBoAlloc alloc = {.bytes = size, .align_log2 = 12, .contiguous = 0};\n"
        "   NativeAdrenoAbiBoAllocReply reply = {};\n"
        "   kern_return_t kr = dw_call(NativeAdrenoMethodBoAlloc, &alloc, sizeof(alloc), &reply, sizeof(reply));\n",
        "   const bool rw_cached = dw.redwood &&\n"
        "                          !!(mem_property & VK_MEMORY_PROPERTY_HOST_CACHED_BIT) &&\n"
        "                          dev->physical_device->has_cached_coherent_memory;\n"
        "   NativeAdrenoAbiBoAlloc alloc = {\n"
        "      .bytes = size,\n"
        "      .align_log2 = 12,\n"
        "      .contiguous = rw_cached ? 0x80000000u : 0u,\n"
        "   };\n"
        "   NativeAdrenoAbiBoAllocReply reply = {};\n"
        "   kern_return_t kr = dw_call(NativeAdrenoMethodBoAlloc, &alloc, sizeof(alloc), &reply, sizeof(reply));\n",
        "tu_knl_darwin.cc: pass HOST_CACHED to Redwood BoAlloc",
    )
    src = replace_once(
        src,
        "   uint32_t options = (placed_addr ? 0 : kIOMapAnywhere) | kIOMapWriteCombineCache;\n"
        "   kr = IOConnectMapMemory64(dw.conn, reply.token, mach_task_self(), &address, &length, options);\n",
        "   const bool cached_cpu = dw.redwood ? rw_bo_is_cached(bo->darwin_handle)\n"
        "                                      : !!(dw.params.flags & NativeAdrenoParamsOwnedCoherent);\n"
        "   uint32_t options = (placed_addr ? 0 : kIOMapAnywhere) |\n"
        "                      (cached_cpu ? kIOMapDefaultCache : kIOMapWriteCombineCache);\n"
        "   kr = IOConnectMapMemory64(dw.conn, reply.token, mach_task_self(), &address, &length, options);\n",
        "tu_knl_darwin.cc: darwin_bo_map cache mode",
    )
    return src


PATCHERS = {
    "src/freedreno/vulkan/tu_knl_darwin_redwood.h": patch_redwood_h,
    "src/freedreno/vulkan/tu_knl_darwin.cc": patch_darwin_cc,
}


def main() -> int:
    preserved: dict[str, str] = {}
    for p in sorted(OUT.glob("libvulkan_freedreno_gpu*.dylib")):
        if p.name != OUT_NAME:
            preserved[p.name] = sha256_file(p)
    for p in sorted(OUT.glob("RedwoodMetal_gpu*")):
        preserved[p.name] = sha256_file(p)
    assert "libvulkan_freedreno_gpu23.dylib" in preserved
    assert "RedwoodMetal_gpu37" in preserved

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
    for m in (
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
    print("TURNIP_GPU24_V58_BUILD_ALL_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
