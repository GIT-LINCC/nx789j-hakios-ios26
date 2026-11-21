# NX789J iOS 26 (`hakios` / `arm64e`) Port Checkpoint — `trial-56`

Private source & patch checkpoint for running **iOS 26 (`arm64e`, XNU `12377.121.6`)** with full hardware-accelerated **Adreno 830** GPU translation stack (**Mesa Turnip + `metal2vulkan 46e7cc96` + `UniXNU/AdrenoMetal cc0a4e8`**) on **nubia RedMagic 10 Pro (`NX789J`, SM8750)**.

> **Note**: This repository stores pure source code, patches, build/packing/host scripts, documentation, and SHA256 verification manifests only. Large disk images (`*.img`, `*.apfs`), compiled binaries, and proprietary Apple IPSW/SDK/metallib files are intentionally excluded.

## Current Verified Baseline: `trial-56`

- **Target Hardware**: RedMagic 10 Pro (`NX789J`, SM8750, Adreno 830 @ 1050 MHz, 1216×2688 @ 120 Hz, Goodix GT9916 touch).
- **Kernel**: XNU `12377.121.6` (`arm64e`, `mach.development.bcm2837`) with SM8750/Adreno 830 `dgpu` (dual-ring preemption), Goodix GT9916 touch (`hakios_nx789j_touch.c`), QCOM USB CDC ACM + `SXNU1` control/screenshot channel, APFS read/write driver, and `0329` sandbox extensions.
- **GPU Translation Stack**:
  - **Mesa Turnip (Freedreno Gen8)**: Upstream `85fda3b` + `dada` base + UniXNU November Turnip/IR3 fixes + `trial-55` GMEM linear mutable swap fix (`fd6_view.cc` + `tu_clear_blit.cc`) + `trial-56` `tu_darwin_note_surface` overlapping VA eviction & `±16 KB` BO import size validation (`tu_knl_darwin_redwood.h`).
  - **`steelbrain/metal2vulkan`**: Upstream `46e7cc96` (`0.2.0` / `R2507`) + `0063`/`0064` + iOS 26 `mach_vm_region`/`mach_vm_read_overwrite` copied-buffer safety checks + `M2V_BLOCK_MB=32` pool tuning + RenderBox lone linked function fallback.
  - **`UniXNU/AdrenoMetal`**: Upstream `cc0a4e8` + clean `RedwoodMetalPlugin.mm` (`RedwoodGPU` backend, 2 MiB stack helper thread for device init) + `trial-56` active `gSurfaceNote(0, ptr, len)` VA eviction on `releaseSurface`, `surfaceBuffer` failure, and `newBufferWithBytesNoCopy:`.
- **On-Device Verification (`trial-56`)**:
  - `VKTEST: PASS (0 failures)`
  - `SXNU1 PING/STATUS`: `OK` (`120.03 s` continuous USB CDC capture, `1.78 MB` log, zero errors)
  - Zero `SIGBUS`, zero GPU preemption faults (`0 faulted`), `SpringBoard` & `backboardd` stable, idle temperature `45.1 °C` (GPU `45 °C` @ `342 MHz`).
  - Color accuracy verified pixel-by-pixel (`R <-> B` GMEM swap fixed in `trial-55`).
  - Keyboard `32 KB` `Shmem` buffers cleanly rejected from stale widget IOSurface VA slots (`trial-56`).

## Repository Layout

| Path | Description |
| :--- | :--- |
| `docs/issue_tracker.md` | Full milestone history (`trial-41` → `trial-56`), upstream absorption matrix, and remaining checklist (Steps 2/3/4/6) |
| `docs/manifest-trial56.json` | Exact upstream commit pins, kernel boot-args, and SHA256 hashes of all verified `trial-56` build artifacts |
| `patches/xnu-12377/` | Full diff on top of `xnu-12377.121.6` (`ac9718f`) + all added kernel/driver C/C++/H sources (`hakios_*`, `redwood_*`, `apfs`, `miniamfi`, `MiniIOSurface`, `RedwoodGPU`, etc.) |
| `patches/uefi-nx789j/` | Diff on top of `UniXNU/uefi-sheng` (`66421cb`) + NX789J USB/XnuLoader sources |
| `patches/gpu2/` | Reproducible patches for `mesa`, `adrenometal`, and `metal2vulkan`, `unixnu-mesa-patches/`, `RedwoodMetalPlugin.mm`, Meson cross-file, and `arm64e` wrapper scripts |
| `usbcdc/` | QCOM XNU USB CDC ACM debug console, `SXNU1` control protocol, and framebuffer screenshot driver |
| `userland/` | `build_inject26_t53.py` (`libredwood26.dylib` source generator/builder) and `pandora_sink.c` |
| `scripts/` | WSL build scripts (`kernel/`, `uefi/`, `gpu2/`), image packers (`pack/`), and Windows host flashing/monitoring/screenshot utilities (`host/`) |

## Safety Notes

- Slot `_b` (`boot_b`, `vendor_boot_b`) is kept strictly untouched as the stock Android fallback.
- All experiments flash only slot `_a` with full readback SHA256 verification via `scripts/host/run_stage1_trial.py`.
- See `docs/issue_tracker.md` for next steps (App Switcher / Photos / GT9916 touch tuning / automated UI regression).
