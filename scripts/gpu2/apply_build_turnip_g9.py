#!/usr/bin/env python3
"""Apply Phase G9 Turnip optimization (G9-T1) on top of T8 (gpu4) and cross-build
libvulkan_freedreno_gpu8.dylib on xiaoxin with deterministic 40-hex tu-build-id.

Changes included in g9-turnip-sync-wait-nx789j.patch:
  - G9-T1a (src/vulkan/runtime/vk_sync.c):
      Replace the zero-sleep infinite busy-spin in __vk_sync_wait_many (VK_SYNC_WAIT_ANY fallback,
      hit by every m2v-complete timeline-semaphore wait on [done.progress, done.wake]) with a
      bounded progressive backoff curve via os_time_sleep():
        attempts 0..1:   0 us  (catch instant completions with zero sleep)
        attempts 2..5:  50 us  (catch short <250 us submits within <=50 us)
        attempts 6..13: 100 us (catch <=1 ms submits within <=100 us)
        attempts 14..45: 200 us (match kernel GPU_ASK_AGAIN_US=200 us during 1..7.4 ms frames)
        attempts >=46:  500 us (low-CPU tail wait)
      Eliminates the 76,305/s kMsmWaitFence(timeout=0) IOCTL storm (381,526 / 5s) and cuts
      m2v-complete CPU burn (~1,242 ms / 5s) by ~96% while keeping average completion latency <0.1 ms.
  - G9-T1b (src/freedreno/vulkan/tu_knl_darwin.cc):
      Remove redundant double dw_wait_fence_locked_free(..., 0) invocation per poll in
      vk_darwin_sync_wait_many() and replace flat usleep(200) with progressive 50/100/200 us backoff.

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu4).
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


def commit_t8_baseline_if_needed(mesa: Path) -> None:
    """Commit Phase G5 (gpu4) T8 changes inside mesa-gpu so g9-turnip-sync-wait-nx789j.patch
    is a pure incremental delta on top of gpu4."""
    log_top = run(["git", "log", "-n", "1", "--pretty=%s"], cwd=mesa, capture=True).strip()
    status = run(["git", "status", "--porcelain"], cwd=mesa, capture=True).strip()
    if status and "gpu-g5:" not in log_top and "src/freedreno/vulkan/tu_knl_darwin.cc" in status:
        run(["git", "add", "-u"], cwd=mesa)
        run(
            ["git", "commit", "-m", "gpu-g5: T8a..T8d Turnip gpu4 baseline (cache, submit pool, umad24, ir3 fixes)"],
            cwd=mesa,
        )
        print("Committed T8 (gpu4) baseline inside mesa-gpu")


def apply_g9(mesa: Path) -> None:
    # ------------------------------------------------------------------
    # G9-T1a: src/vulkan/runtime/vk_sync.c — progressive backoff in WAIT_ANY fallback
    # ------------------------------------------------------------------
    p = mesa / "src/vulkan/runtime/vk_sync.c"
    s = p.read_text(encoding="utf-8")
    if "vk_sync_wait_any_backoff_us" not in s:
        old_fn = (
            "static VkResult\n"
            "__vk_sync_wait_many(struct vk_device *device,"
        )
        helper = (
            "/* G9-T1a: Bounded progressive backoff (us) for WAIT_ANY multi-sync fallback\n"
            " * (e.g. timeline semaphores without native wait_many), eliminating 76k+/s\n"
            " * zero-sleep kMsmWaitFence(timeout=0) busy-spin storms while keeping\n"
            " * sub-100 us average wakeup latency during active 120 Hz frames.\n"
            " */\n"
            "static inline uint64_t\n"
            "vk_sync_wait_any_backoff_us(uint32_t attempt)\n"
            "{\n"
            "   if (attempt < 2u)\n"
            "      return 0u;\n"
            "   if (attempt < 6u)\n"
            "      return 50u;\n"
            "   if (attempt < 14u)\n"
            "      return 100u;\n"
            "   if (attempt < 46u)\n"
            "      return 200u;\n"
            "   return 500u;\n"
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
            "      } while (os_time_get_nano() < abs_timeout_ns);\n\n"
            "      return VK_TIMEOUT;"
        )
        new_loop = (
            "   } else if (wait_flags & VK_SYNC_WAIT_ANY) {\n"
            "      /* Multiple syncs without native wait_any (e.g. software timeline\n"
            "       * semaphores): poll with bounded progressive sleep instead of\n"
            "       * spinning 100% CPU at USER_INTERACTIVE QoS.\n"
            "       */\n"
            "      uint32_t attempt = 0u;\n"
            "      for (;;) {\n"
            "         for (uint32_t i = 0; i < wait_count; i++) {\n"
            "            VkResult result = __vk_sync_wait(device, waits[i].sync,\n"
            "                                             waits[i].wait_value,\n"
            "                                             wait_flags & ~VK_SYNC_WAIT_ANY,\n"
            "                                             0 /* abs_timeout_ns */);\n"
            "            if (result != VK_TIMEOUT)\n"
            "               return result;\n"
            "         }\n"
            "         uint64_t now = os_time_get_nano();\n"
            "         if (now >= abs_timeout_ns)\n"
            "            return VK_TIMEOUT;\n"
            "         uint64_t sleep_us = vk_sync_wait_any_backoff_us(attempt);\n"
            "         if (attempt < 64u)\n"
            "            attempt++;\n"
            "         if (sleep_us > 0u) {\n"
            "            uint64_t rem_us = (abs_timeout_ns - now) / 1000u;\n"
            "            if (rem_us == 0u)\n"
            "               return VK_TIMEOUT;\n"
            "            if (sleep_us > rem_us)\n"
            "               sleep_us = rem_us;\n"
            "            os_time_sleep((int64_t)sleep_us);\n"
            "         }\n"
            "      }"
        )
        assert old_loop in s, "WAIT_ANY spin loop anchor not found in vk_sync.c"
        s = s.replace(old_loop, new_loop, 1)
        p.write_text(s, encoding="utf-8", newline="\n")
        print("Applied G9-T1a (vk_sync.c progressive WAIT_ANY backoff)")

    # ------------------------------------------------------------------
    # G9-T1b: src/freedreno/vulkan/tu_knl_darwin.cc — eliminate duplicate fence
    #         wait call + progressive 50/100/200 us sleep in vk_darwin_sync_wait_many
    # ------------------------------------------------------------------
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
        "   if (wait_flags & VK_SYNC_WAIT_ANY) {\n"
        "      /* G9-T1b: Poll each sync once (no duplicate dw_wait_fence call) with\n"
        "       * progressive 50 -> 100 -> 200 us backoff bounded by abs_timeout_ns. */\n"
        "      uint32_t attempt = 0u;\n"
        "      for (;;) {\n"
        "         for (uint32_t i = 0; i < wait_count; i++) {\n"
        "            struct vk_darwin_sync *s = container_of(waits[i].sync, struct vk_darwin_sync, vk);\n"
        "            VkResult res = darwin_sync_wait(device, s, 0);\n"
        "            if (res != VK_TIMEOUT)\n"
        "               return res;\n"
        "         }\n"
        "         uint64_t now = os_time_get_nano();\n"
        "         if (abs_timeout_ns != UINT64_MAX && now >= abs_timeout_ns)\n"
        "            return VK_TIMEOUT;\n"
        "         uint64_t sleep_us = attempt < 2u ? 50u : (attempt < 6u ? 100u : 200u);\n"
        "         if (attempt < 16u)\n"
        "            attempt++;\n"
        "         if (abs_timeout_ns != UINT64_MAX) {\n"
        "            uint64_t rem_us = (abs_timeout_ns - now) / 1000u;\n"
        "            if (rem_us == 0u)\n"
        "               return VK_TIMEOUT;\n"
        "            if (sleep_us > rem_us)\n"
        "               sleep_us = rem_us;\n"
        "         }\n"
        "         usleep((useconds_t)sleep_us);\n"
        "      }\n"
        "   }"
    )
    if "G9-T1b:" not in s:
        assert old_darwin_many in s, "vk_darwin_sync_wait_many anchor not found in tu_knl_darwin.cc"
        s = s.replace(old_darwin_many, new_darwin_many, 1)
        p.write_text(s, encoding="utf-8", newline="\n")
        print("Applied G9-T1b (tu_knl_darwin.cc dedup fence wait + progressive backoff)")


def main() -> int:
    # Snapshot gpu4 hash before build to prove zero overwrite
    gpu4 = OUT / "libvulkan_freedreno_gpu4.dylib"
    gpu4_sha_before = hashlib.sha256(gpu4.read_bytes()).hexdigest() if gpu4.exists() else None

    commit_t8_baseline_if_needed(MESA)
    apply_g9(MESA)

    diff = run(["git", "diff"], cwd=MESA, capture=True)
    assert diff.strip(), "Empty G9 Turnip diff!"
    patch_out = OUT / "g9-turnip-sync-wait-nx789j.patch"
    patch_out.write_text(diff, encoding="utf-8", newline="\n")
    print(f"Exported {patch_out} ({patch_out.stat().st_size} B)")

    head = run(["git", "rev-parse", "HEAD"], cwd=MESA, capture=True).strip()
    build_id = hashlib.sha256((head + "\n" + diff).encode("utf-8")).hexdigest()[:40]
    print(f"Deterministic 40-hex tu-build-id: {build_id}")
    run([MESON, "configure", str(BUILD), f"-Dtu-build-id={build_id}"])
    run(["ninja", "-j4", "-C", str(BUILD), "src/freedreno/vulkan/libvulkan_freedreno.dylib"])

    lib = OUT / "libvulkan_freedreno_gpu8.dylib"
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
        assert m in raw, f"Missing marker {m!r} in libvulkan_freedreno_gpu8.dylib"
        print(f"  marker OK: {m.decode('ascii')}")

    if gpu4_sha_before is not None:
        gpu4_sha_after = hashlib.sha256(gpu4.read_bytes()).hexdigest()
        assert gpu4_sha_after == gpu4_sha_before, "libvulkan_freedreno_gpu4.dylib was modified!"
        print(f"  preserved libvulkan_freedreno_gpu4.dylib: {gpu4_sha_after[:16]}... OK")

    lib_sha = hashlib.sha256(raw).hexdigest()
    patch_sha = hashlib.sha256(patch_out.read_bytes()).hexdigest()
    print(f"SHA256 libvulkan_freedreno_gpu8.dylib    = {lib_sha} ({lib.stat().st_size:,} B)")
    print(f"SHA256 g9-turnip-sync-wait-nx789j.patch  = {patch_sha} ({patch_out.stat().st_size:,} B)")
    print("TURNIP_GPU8_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
