# Project: nx789j-hakios-sysopt (Bare-Metal XNU 12377.121.6 + iOS 26.6.2 / 23G90)

> **Baseline**: `H:\nx789j-hakios-sysopt` | Branch: `opt/t155-full-platform` | Baseline `v57-all` (`5d736ef`) -> Active target `v58` + `DualBoot v9`
> **Verified Baseline Artifact**: `L:\hakios-artifacts\nx789j\perf\t155-full-platform-v57-all\manifest.json` (`RedwoodMetal_gpu19` + `Turnip gpu13`, `cmdline` `1010 / 1023 B`, `inject_conf` `2277 / 4000 B`)
> **Target Device**: NX789J (nubia RedMagic 10 Pro EEA, ADB `FY243261035B`, Qualcomm SM8750 / Adreno 830)
> **Build/Host-Test Host**: `xiaoxin` (`192.168.1.13`, Ubuntu-24.04 WSL2 — mandatory for all Linux/XNU/ARM64/UEFI builds & tests; never start local Windows WSL)

---

## 1. Architecture & System Constraints

### 1.1 Hard System Budgets & Safety Redlines
1. **`cmdline` Budget Critical**: Effective length is **`1010 / 1023 B` (only `13 B` remaining)** in `v57-all`. No new feature/fix may permanently add boot-args without first retiring or consolidating legacy boot-args; runtime toggles must prefer `sysctl`, rootfs/userland flags (`/private/var/hakios/*`), or ioctl.
2. **`etc/inject.conf` Budget**: Currently `2277 / 4000 B` (kernel hard limit `4096 B`; `pack_t155_full_platform.py` asserts `< 4000 B`).
3. **Kernel Float/SIMD Redline**: Kernel C/C++ objects (`-mgeneral-regs-only`) MUST pass `FP_ARITH=0` (including `MiniAppleKeyStore.cpo` and `MiniAppleCredentialManager.cpo`, plus `_apfs_fletcher64` `udiv=0`).
4. **Device Flashing & Hardware Redlines**:
   - Always flash iOS via **Slot A single-trial (`retry=1`)**: `scripts/host/run_stage1_trial.py --boot-b-sha eb3f58e1cef43ced6b940b7d205f6d05a2d80eb0338c4317ac15af1f5a768639`
   - Always test DualBoot changes first via **`dualboot/scripts/deploy_dualboot.py --mode slot-a`** (zero writes to `boot_b`).
   - **FORBIDDEN**: Slot B (`boot_b`/`vendor_boot_b`), LUN 5 (`sdf`), PMIC `0x1EE`/`s7i`, USB2 LPM, Android `/data/vendor/goodix/`, local Windows WSL, and unauthorized `git push`.

### 1.2 Subsystem Ownership & Conflict Boundaries

| Subsystem | Authoritative Paths (`H:\nx789j-hakios-sysopt` / `xiaoxin`) | Owner Role | Protected / Hands-Off Boundaries & Notes |
|---|---|---|---|
| **Kernel Core / Display / Idle / Storage** | `patches/xnu-12377/xnu-12377-nx789j.patch`, `patches/xnu-12377/added/iokit/Kernel/{MiniIOMobileFramebuffer.cpp,MiniM2Scaler.cpp}`, `hakios_cpu_idle.c`, `hakios_dada_cpu.c`, `hakios_dada_gpu.c`, `psci_smp.c`, `redwood_input.c` | `@sys-optimizer` | Maintain `FP_ARITH=0`, `udiv=0`, `cmdline <= 1023 B`, `MNT_UNION` `eofflag` (`AV1SW.metallib`), `548f40e` first-wake reliability |
| **Security / KeyStore / ACM / Bio UI** | `patches/xnu-12377/added/iokit/Kernel/{MiniAppleKeyStore.cpp,MiniAppleKeyStoreCore.h,MiniAppleCredentialManager.cpp,MiniAppleCredentialManagerCore.h}`, `userland/{inject_bio26.m,redwood_bio_ctl.c,redwood_bio_ui_geom.h}`, `scripts/kernel/test_{keystore,acm}_passcode_host.py`, `scripts/kernel/test_bio_face_host.py` | `@p1-bio-gnss` | `MiniAppleCredentialManager.cpp` wired into `iokit/conf/files`; keep `MiniDrivers.h`/`GenericARMPE.cpp` untouched |
| **NetworkExtension / VPN Auth** | `userland/inject_ne26.c`, `scripts/kernel/test_ne26_host.*`, `/private/var/hakios/ne_vpn_compat` | `@flutter-impeller-re` | Pairs with Stage 2 `ACM` for native `LAContext`; no `[NEUserNotification createLAContext]` selector calls |
| **App Store / Auth / Passd** | `userland/inject_store26.m`, `scripts/kernel/test_store26_host.py`, `scripts/pack/pack_t155_full_platform.py` (`com.apple.passd.plist`) | `@flutter-impeller-re` | Preserve `v56` zero CloudKit `4097` / APNs storm; strip `passd` cloud/aps/alloy/nf-events MachServices |
| **Iris VideoToolbox (VENC / VDEC)** | `userland/{iris_vt_encoder.c,iris_enc_test.c,iris_vt_decoder.c,iris_dec_test.c}`, `scripts/kernel/test_iris_venc_host.py` | `@p1-bt-audio` | Do NOT statically link `iris_vt_encoder.c` in `pack_t155_full_platform.py`; keep `iris_dec_test` & `AV1SW.metallib` intact |
| **Camera ISP / `cam3ad` / OFE** | `userland/cam3ad/{cam3ad_ofehwl.c,bionic_shims.c,...}`, `scripts/kernel/test_cam_m2_dynamic_cdm_host.py` | `@cam-native-arch` | Distinct from `CMCapture`/`VideoToolbox` (`inject_torch26.c`); keep `/redwood/fw/cam3a` read-only remapping intact |
| **Capture Graph / `cameracaptured` / Torch** | `userland/inject_torch26.c`, `userland/camera_device_stream.inc`, `userland/camera_formats_v53.inc` | `@cam-video-arch` | Owns `BWPixelTransferNode` / `VTPixelTransferSession` `420f->BGRA R:90` without touching `cam3ad` |
| **GPU (`RedwoodMetal` + `Turnip`)** | `patches/gpu/`, `patches/gpu2/`, `xiaoxin:/root/hakios-nx789j-gpu/gpu2-opt/AdrenoMetal/NativeBridgeMetalFrontend.mm` | `@gpu-tuner` | Baseline lock: `RedwoodMetal_gpu19` -> `gpu20` + `Turnip gpu13`; owns `ImageIO`/`RenderBox` `archive.metallib` handling |
| **SpringBoard / Backboardd / System UI** | `userland/inject26.c`, `userland/inject_sb.c`, `userland/inject_t112.c` (`libredwood26.dylib`, `libredwood26_t112.dylib`) | `@sys-optimizer` | Guard `UpdateCycle`/`DisplayLink`/`SBSystemApertureViewController`/power-button first wake (`548f40e`) |
| **DualBoot UEFI & BootShim** | `dualboot/bootshim/*`, `dualboot/uefi/BootManagerLib/*`, `dualboot/scripts/*`, `docs/dualboot.md` | `@dualboot-v9` | Zero-reboot direct Android 15 handoff with automatic `VIRT_WDT` fallback; Slot A trial first, never touch `boot_b` without confirmation |
| **Packaging / Host & Device Gates** | `scripts/kernel/build_kernel_perf1.sh`, `scripts/pack/pack_t155_full_platform.py`, `scripts/host/{run_stage1_trial.py,hot.py}`, `docs/` | Coordinator | Owns consolidated regression runner (`115` host suites across `scripts/kernel/` & `scripts/pack/`), hash lock, and release manifests |

---

## 2. Roadmap (`v58` -> `v59+`)

### Milestone M1–M3 (`v58` Active Batch)
1. **Merge & Wire Verified Ready Fixes**: `#880` (Iris VENC HLG `-12902`), `#885` (`cam3ad` OFE `CreateHWLOFEInterface rc=1`), `#881` (KeyStore Stage 1 + `MiniAppleCredentialManager` Stage 2 wired into `iokit/conf/files` & `FP_ARITH=0` + Bio/DI Stage 3), `#883` (App Store Gemini `hook_update_sf` + trimmed on-demand `com.apple.passd.plist`).
2. **Production Live Issue Fixes**:
   - **R3.2 (`nehelper` multi-popup / `SIGABRT`)**: fix `inject_ne26.c:283` (`dlopen(LocalAuthentication)` + `LAContext`) paired with Stage 2 `ACM`.
   - **R3.1b (`ImageIO` `HDRMetalContext` SIMD fallback)**: `AdrenoMetal` empty `NBBinaryArchive` for Apple system `agx_macho_no_unspecialized_mtlb` `archive.metallib` (preserving `MTLPipelineOptionFailOnBinaryArchiveMiss`).
   - **R3.1a (Hiddify QR slow preview & `BWPixelTransferNode` stop hang)**: fix `420f -> BGRA R:90` conversion/rotation throughput & teardown in `inject_torch26.c`.
   - **App Splash Freeze Until Tap (`CoolMarket 662` / `SpringBoard` `UpdateCycle` / `backboardd` 22.7Hz)**: isolate & fix system/app stall without touch.
3. **DualBoot v9 (Zero-Reboot Direct Android 15 Handoff)**: `BootShim.Dualboot.S` handoff block + `XnuLoader.c` clean SMMU/Display/Touch/Timer/GIC/MMU teardown + in-memory trampoline straight to `0xA8000000`, keeping `VIRT_WDT` fallback; verified on Slot A first.

### Milestone M4 (`v59` Infrastructure Hardening)
- Expand unified host regression runner across all `115` `test_*_host.*` suites (111 in `scripts/kernel/` + 4 in `scripts/pack/` + `scripts/gpu2/` + `scripts/userland/`).
- Lock GPU binary SHA-256 constants cleanly in `pack_t155_full_platform.py` and rebuild `camera_avtest` automatically during pack.
- Recover `cmdline` headroom below `950 / 1023 B` by retiring or consolidating legacy boot-args.

---

## 3. Reproducible 5-Gate Regression Policy

1. **Gate 1 — Static Hygiene**: Pure LF (`CRLF=0`), `cmdline <= 1023 B` (error if `>= 1015 B` without retiring an arg), `inject.conf < 4000 B`, payload `<= 95,900,000 B`, `apfsck -cw` clean, `iris_vt_encoder.c` not statically linked.
2. **Gate 2 — Kernel Build & Binary Safety (`xiaoxin`)**: `build_kernel_perf1.sh` passes `--fuzz=0`, `FP_ARITH=0` on all mandatory objects including `MiniAppleKeyStore.cpo` + `MiniAppleCredentialManager.cpo`, `_apfs_fletcher64` `udiv=0`, `RO_SENTINEL` unchanged, all link symbol groups verified.
3. **Gate 3 — Host ASan + UBSan + LSan Suites (`xiaoxin`)**: Zero leaks/UB/ASan across existing 49 suites + mandatory additions (`test_iris_venc_host.py`, `test_cam_m2_dynamic_cdm_host.py`, `test_keystore_passcode_host.py`, `test_acm_passcode_host.py`, `test_bio_face_host.py`, `test_store26_host.py`, `test_ne26_host`, `test_dualboot_v9_host`, etc.).
4. **Gate 4 — Code Review Gate**: Upstream-First + `git grep` deduplication + 3-point review (lifecycle/concurrency, ABI/env assumptions, side-effects/no-dup).
5. **Gate 5 — `NX789J` Slot A (`retry=1`) Real-Device Verification**: Zero regression on `v57-all` baseline (`AV1SW.metallib`, `iris_dec_test`, first-press power wake, 0 `.ips`, 0 CloudKit/APNs storm) + all new `v58` and `DualBoot v9` acceptance checks.
