#!/usr/bin/env python3
"""Apply Phase G10 Turnip optimization (G10-T1: kernel blocking-slice WAIT_ANY)
on top of T8 (gpu4) and cross-build libvulkan_freedreno_gpu9.dylib on xiaoxin
with deterministic 40-hex tu-build-id.

Changes included in g10-turnip-sync-wait-nx789j.patch:
  - G10-T1a (src/vulkan/runtime/vk_sync.c):
      Replace G9's userland os_time_sleep(50..500 us) (usleep() -> XNU __semwait_signal
      timer-coalescing slack of +0.5..1.5 ms/frame) in __vk_sync_wait_many (VK_SYNC_WAIT_ANY)
      with a bounded blocking-slice wait directly on waits[0] (done.progress in metal2vulkan
      m2v-complete):
        attempts 0..3:   1050 us slice
        attempts 4..15:  2050 us slice
        attempts >= 16:  4050 us slice
      Auxiliary syncs (waits[1..n-1], e.g. done.wake) are polled non-blocking before each
      slice and once more if a finite deadline expires. waits[0] enters kernel RedwoodGPU
      gpuWaitLockFree() (delay_for_interval with leeway=0, zero userland timer coalescing),
      achieving ~50-75 us completion latency, ~0 over_before_began, and full backward
      compatibility with millisecond-truncating kernels (>= 1050 us -> >= 1 ms). Includes
      an anti-spin guard (<25 us return -> bounded 100 us sleep) for non-blocking backends.
  - G10-T1b (src/freedreno/vulkan/tu_knl_darwin.cc):
      Apply the same deduplicated blocking-slice WAIT_ANY pattern to vk_darwin_sync_wait_many().

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu8).
Uses ninja -j4 to respect shared xiaoxin RAM budget.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

MESA = Path("/root/hakios-nx789j-gpu/mesa-gpu")
BUILD = Path("/root/hakios-nx789j-gpu/build-turnip-gpu1")
OUT = Path("/root/hakios-nx789j-gpu/out")
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"
MESON = "/root/hakios-nx789j/mesa-venv/bin/meson"
CLT_BIN = "/opt/unixnu-linux/CommandLineTools/usr/bin"
STRIP = f"{CLT_BIN}/strip"
OTOOL = f"{CLT_BIN}/otool"
INT = f"{CLT_BIN}/install_name_tool"


def clt_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"{CLT_BIN}:{env.get('PATH', '')}"
    return env


def run(cmd: list[str], cwd: Path | None = None, capture: bool = False) -> str:
    print(f"[RUN] {' '.join(cmd)}", flush=True)
    r = subprocess.run(cmd, cwd=cwd, env=clt_env(), capture_output=capture, text=True)
    if r.returncode != 0:
        if capture:
            print(r.stdout)
            print(r.stderr, file=sys.stderr)
        sys.exit(r.returncode)
    return r.stdout if capture else ""


def apply_g10(mesa: Path) -> None:
    run(
        [
            "git",
            "checkout",
            "--",
            "src/vulkan/runtime/vk_sync.c",
            "src/freedreno/vulkan/tu_knl_darwin.cc",
        ],
        cwd=mesa,
    )

    p = mesa / "src/vulkan/runtime/vk_sync.c"
    s = p.read_text(encoding="utf-8")

    old_fn = (
        "static VkResult\n"
        "__vk_sync_wait_many(struct vk_device *device,"
    )
    helper = (
        "/* G10-T1a: Bounded blocking-slice duration (us) for WAIT_ANY multi-sync fallback\n"
        " * (e.g. metal2vulkan m2v-complete timeline semaphores [done.progress, ..., done.wake]).\n"
        " * Passing a >=1050 us slice directly to waits[0] enters kernel RedwoodGPU\n"
        " * gpuWaitLockFree() (delay_for_interval with leeway=0, zero userland timer coalescing),\n"
        " * eliminating both 76k+/s busy-spin storms and gpu8's +0.5..1.5 ms usleep() coalescing\n"
        " * overshoot while re-checking waits[1..n-1] every 1.05..4.05 ms and remaining 100%\n"
        " * backward-compatible with millisecond-truncating kernels.\n"
        " */\n"
        "static inline uint64_t\n"
        "vk_sync_wait_any_slice_us(uint32_t attempt)\n"
        "{\n"
        "   if (attempt < 4u)\n"
        "      return 1050u;\n"
        "   if (attempt < 16u)\n"
        "      return 2050u;\n"
        "   return 4050u;\n"
        "}\n\n"
    )
    assert old_fn in s, "__vk_sync_wait_many anchor not found in vk_sync.c"
    s = s.replace(old_fn, helper + old_fn, 1)

    old_loop = (
        "   } else if (wait_flags & VK_SYNC_WAIT_ANY) {\n"
        "      /* If we have multiple syncs and they don't support wait_any or they're\n"
        "       * not all the same type, there's nothing better we can do than spin.\n"
        "       */\n"
        "      do {\n"
        "         for (uint32_t i = 0; i < wait_count; i++) {\n"
        "            VkResult result = __vk_sync_wait(device, waits[i].sync,\n"
        "                                             waits[i].wait_value,\n"
        "                                             wait_flags & ~VK_SYNC_WAIT_ANY,\n"
        "                                             0 /* abs_timeout_ns */);\n"
        "            if (result != VK_TIMEOUT)\n"
        "               return result;\n"
        "         }\n"
        "      } while (os_time_get_nano() < abs_timeout_ns);\n"
        "\n"
        "      return VK_TIMEOUT;"
    )
    new_loop = (
        "   } else if (wait_flags & VK_SYNC_WAIT_ANY) {\n"
        "      /* G10-T1a: Multiple syncs without native wait_any (e.g. software timeline\n"
        "       * semaphores): poll auxiliary syncs non-blocking, then sleep inside\n"
        "       * waits[0]'s native wait (kernel delay_for_interval, leeway=0) for a\n"
        "       * bounded slice instead of userland usleep() timer-coalescing slack.\n"
        "       */\n"
        "      const enum vk_sync_wait_flags single_flags = wait_flags & ~VK_SYNC_WAIT_ANY;\n"
        "      uint32_t attempt = 0u;\n"
        "      for (;;) {\n"
        "         for (uint32_t i = 1; i < wait_count; i++) {\n"
        "            VkResult result = __vk_sync_wait(device, waits[i].sync,\n"
        "                                             waits[i].wait_value,\n"
        "                                             single_flags,\n"
        "                                             0 /* abs_timeout_ns */);\n"
        "            if (result != VK_TIMEOUT)\n"
        "               return result;\n"
        "         }\n"
        "         uint64_t now = (uint64_t)os_time_get_nano();\n"
        "         if (abs_timeout_ns == 0 || now >= abs_timeout_ns) {\n"
        "            return __vk_sync_wait(device, waits[0].sync,\n"
        "                                  waits[0].wait_value,\n"
        "                                  single_flags,\n"
        "                                  0 /* abs_timeout_ns */);\n"
        "         }\n"
        "         uint64_t slice_ns = vk_sync_wait_any_slice_us(attempt) * 1000ull;\n"
        "         if (attempt < 32u)\n"
        "            attempt++;\n"
        "         uint64_t slice_deadline = (abs_timeout_ns - now <= slice_ns)\n"
        "                                      ? abs_timeout_ns\n"
        "                                      : (now + slice_ns);\n"
        "         VkResult result = __vk_sync_wait(device, waits[0].sync,\n"
        "                                          waits[0].wait_value,\n"
        "                                          single_flags,\n"
        "                                          slice_deadline);\n"
        "         if (result != VK_TIMEOUT)\n"
        "            return result;\n"
        "         uint64_t after = (uint64_t)os_time_get_nano();\n"
        "         if (after >= abs_timeout_ns) {\n"
        "            for (uint32_t i = 1; i < wait_count; i++) {\n"
        "               VkResult r2 = __vk_sync_wait(device, waits[i].sync,\n"
        "                                            waits[i].wait_value,\n"
        "                                            single_flags,\n"
        "                                            0 /* abs_timeout_ns */);\n"
        "               if (r2 != VK_TIMEOUT)\n"
        "                  return r2;\n"
        "            }\n"
        "            return VK_TIMEOUT;\n"
        "         }\n"
        "         /* Anti-spin guard if waits[0]'s backend ignored slice_deadline. */\n"
        "         if (after <= now || (after - now) < 25000ull) {\n"
        "            uint64_t rem_us = (abs_timeout_ns - after) / 1000ull;\n"
        "            if (rem_us == 0u)\n"
        "               return VK_TIMEOUT;\n"
        "            uint64_t guard_us = rem_us < 100u ? rem_us : 100u;\n"
        "            os_time_sleep((int64_t)guard_us);\n"
        "         }\n"
        "      }"
    )
    assert old_loop in s, "VK_SYNC_WAIT_ANY loop anchor not found in vk_sync.c"
    s = s.replace(old_loop, new_loop, 1)
    p.write_text(s, encoding="utf-8", newline="\n")
    print("Applied G10-T1a (vk_sync.c blocking-slice WAIT_ANY)")

    p = mesa / "src/freedreno/vulkan/tu_knl_darwin.cc"
    s = p.read_text(encoding="utf-8")

    old_darwin_many = (
        "   if (wait_flags & VK_SYNC_WAIT_ANY) {\n"
        "      /* Poll every sync in turn until one is done or the deadline passes. */\n"
        "      for (;;) {\n"
        "         for (uint32_t i = 0; i < wait_count; i++) {\n"
        "            struct vk_darwin_sync *s = container_of(waits[i].sync, struct vk_darwin_sync, vk);\n"
        "            if (darwin_sync_wait(device, s, 0) == VK_SUCCESS ||\n"
        "                (s->state == DARWIN_SYNC_FENCE &&\n"
        "                 dw_wait_fence_locked_free(device, s->fence, 0) == VK_SUCCESS))\n"
        "               return VK_SUCCESS;\n"
        "         }\n"
        "         if (abs_timeout_ns != UINT64_MAX && os_time_get_nano() >= abs_timeout_ns)\n"
        "            return VK_TIMEOUT;\n"
        "         usleep(200);\n"
        "      }\n"
        "   }"
    )
    new_darwin_many = (
        "   if (wait_count == 0)\n"
        "      return VK_SUCCESS;\n"
        "   if (wait_count == 1) {\n"
        "      struct vk_darwin_sync *s0 = container_of(waits[0].sync, struct vk_darwin_sync, vk);\n"
        "      return darwin_sync_wait(device, s0, abs_timeout_ns);\n"
        "   }\n"
        "   if (wait_flags & VK_SYNC_WAIT_ANY) {\n"
        "      /* G10-T1b: Poll auxiliary syncs once (no duplicate dw_wait_fence call), then\n"
        "       * block on waits[0] via kernel delay_for_interval (leeway=0) for bounded slices\n"
        "       * of 1.05 -> 2.05 -> 4.05 ms instead of userland usleep() timer coalescing. */\n"
        "      struct vk_darwin_sync *s0 = container_of(waits[0].sync, struct vk_darwin_sync, vk);\n"
        "      uint32_t attempt = 0u;\n"
        "      for (;;) {\n"
        "         for (uint32_t i = 1; i < wait_count; i++) {\n"
        "            struct vk_darwin_sync *s = container_of(waits[i].sync, struct vk_darwin_sync, vk);\n"
        "            VkResult res = darwin_sync_wait(device, s, 0);\n"
        "            if (res != VK_TIMEOUT)\n"
        "               return res;\n"
        "         }\n"
        "         uint64_t now = (uint64_t)os_time_get_nano();\n"
        "         if (abs_timeout_ns == 0 || (abs_timeout_ns != UINT64_MAX && now >= abs_timeout_ns))\n"
        "            return darwin_sync_wait(device, s0, 0);\n"
        "         uint64_t slice_us = attempt < 4u ? 1050u : (attempt < 16u ? 2050u : 4050u);\n"
        "         if (attempt < 32u)\n"
        "            attempt++;\n"
        "         uint64_t slice_ns = slice_us * 1000ull;\n"
        "         uint64_t slice_deadline = (abs_timeout_ns != UINT64_MAX && abs_timeout_ns - now <= slice_ns)\n"
        "                                      ? abs_timeout_ns\n"
        "                                      : (now + slice_ns);\n"
        "         VkResult res = darwin_sync_wait(device, s0, slice_deadline);\n"
        "         if (res != VK_TIMEOUT)\n"
        "            return res;\n"
        "         uint64_t after = (uint64_t)os_time_get_nano();\n"
        "         if (abs_timeout_ns != UINT64_MAX && after >= abs_timeout_ns) {\n"
        "            for (uint32_t i = 1; i < wait_count; i++) {\n"
        "               struct vk_darwin_sync *s = container_of(waits[i].sync, struct vk_darwin_sync, vk);\n"
        "               VkResult r2 = darwin_sync_wait(device, s, 0);\n"
        "               if (r2 != VK_TIMEOUT)\n"
        "                  return r2;\n"
        "            }\n"
        "            return VK_TIMEOUT;\n"
        "         }\n"
        "         if (after <= now || (after - now) < 25000ull) {\n"
        "            uint64_t guard_us = 100u;\n"
        "            if (abs_timeout_ns != UINT64_MAX) {\n"
        "               uint64_t rem_us = (abs_timeout_ns - after) / 1000ull;\n"
        "               if (rem_us == 0u)\n"
        "                  return VK_TIMEOUT;\n"
        "               if (guard_us > rem_us)\n"
        "                  guard_us = rem_us;\n"
        "            }\n"
        "            usleep((useconds_t)guard_us);\n"
        "         }\n"
        "      }\n"
        "   }"
    )
    assert old_darwin_many in s, "vk_darwin_sync_wait_many anchor not found in tu_knl_darwin.cc"
    s = s.replace(old_darwin_many, new_darwin_many, 1)
    p.write_text(s, encoding="utf-8", newline="\n")
    print("Applied G10-T1b (tu_knl_darwin.cc blocking-slice WAIT_ANY)")


def main() -> int:
    preserved = {}
    for name in ("libvulkan_freedreno_gpu4.dylib", "libvulkan_freedreno_gpu8.dylib"):
        fp = OUT / name
        if fp.exists():
            preserved[name] = hashlib.sha256(fp.read_bytes()).hexdigest()

    apply_g10(MESA)

    diff = run(["git", "diff"], cwd=MESA, capture=True)
    assert diff.strip(), "Empty G10 Turnip diff!"
    patch_out = OUT / "g10-turnip-sync-wait-nx789j.patch"
    patch_out.write_text(diff, encoding="utf-8", newline="\n")
    print(f"Exported {patch_out} ({patch_out.stat().st_size} B)")

    head = run(["git", "rev-parse", "HEAD"], cwd=MESA, capture=True).strip()
    build_id = hashlib.sha256((head + "\n" + diff).encode("utf-8")).hexdigest()[:40]
    print(f"Deterministic 40-hex tu-build-id: {build_id}")
    run([MESON, "configure", str(BUILD), f"-Dtu-build-id={build_id}"])
    run(["ninja", "-j4", "-C", str(BUILD), "src/freedreno/vulkan/libvulkan_freedreno.dylib"])

    lib = OUT / "libvulkan_freedreno_gpu9.dylib"
    src_lib = BUILD / "src/freedreno/vulkan/libvulkan_freedreno.dylib"
    lib.write_bytes(src_lib.read_bytes())
    run([INT, "-id", "/usr/lib/libvulkan_freedreno.dylib", str(lib)])
    run([STRIP, "-x", str(lib)])
    run([CODESIGN, "-s", "-", "-f", str(lib)])
    run([CODESIGN, "-v", str(lib)])

    ft = run(["file", str(lib)], capture=True).strip()
    print(f"  file: {ft}")
    assert "arm64e" in ft, f"Unexpected arch: {ft}"
    deps = run([OTOOL, "-L", str(lib)], capture=True).strip()
    print(deps)
    for line in deps.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Non-system dep: {dep}"

    raw = lib.read_bytes()
    for m in (
        b"/private/var/mobile/Library/Caches/RedwoodMetal/mesa",
        b"tu_darwin_touch_host",
        b"tu_darwin_note_surface",
    ):
        assert m in raw, f"Missing marker {m!r} in libvulkan_freedreno_gpu9.dylib"
        print(f"  marker OK: {m.decode('ascii')}")

    for name, before_sha in preserved.items():
        after_sha = hashlib.sha256((OUT / name).read_bytes()).hexdigest()
        assert after_sha == before_sha, f"{name} was modified!"
        print(f"  preserved {name}: {after_sha[:16]}... OK")

    lib_sha = hashlib.sha256(raw).hexdigest()
    patch_sha = hashlib.sha256(patch_out.read_bytes()).hexdigest()
    print(f"SHA256 libvulkan_freedreno_gpu9.dylib     = {lib_sha} ({lib.stat().st_size:,} B)")
    print(f"SHA256 g10-turnip-sync-wait-nx789j.patch  = {patch_sha} ({patch_out.stat().st_size:,} B)")
    print("TURNIP_GPU9_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
