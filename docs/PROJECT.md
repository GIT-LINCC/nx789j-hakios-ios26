# Project: nx789j-hakios-sysopt (Bare-Metal XNU 12377.121.6 + iOS 26.6.2 / 23G90)

> **Baseline**: `H:\nx789j-hakios-sysopt` | Branch: `opt/t155-full-platform` | Live Verified `v58-wave4+` (`9036dee` / `c479d42` `v58-wave5` / `6d9ebb1`) -> Active target `v58-wave6/7` + `DualBoot v10`
> **Verified Baseline Artifacts**: `v58-wave4` (`RedwoodMetal_gpu20r3` + `Turnip gpu13`, App Store `buyProduct 200 OK`, `dasd` 0-crash, `DualBoot v10`, Camera IQ M3/M4, `inject_conf < 4000 B`) | `cmdline` budget recovered from `1010 / 1023 B` (`13 B` left) to **`528 / 1023 B` (`495 B` headroom, `-482 B`)** across Wave 6 + Wave 7 Phase 2
> **Target Device**: NX789J (nubia RedMagic 10 Pro EEA, ADB `FY243261035B`, Qualcomm SM8750 / Adreno 830 / Hexagon HTP V79)
> **Build/Host-Test Host**: `xiaoxin` (`192.168.1.13`, Ubuntu-24.04 WSL2 — mandatory for all Linux/XNU/ARM64/UEFI builds & tests; isolate per-worker scratch in `/tmp/sw_<worker>/` and wrap heavy compiles/ASan in `flock /tmp/xiaoxin_heavy_build.lock`; never start local Windows WSL)

---

## 1. Architecture & System Constraints

### 1.1 Hard System Budgets & Safety Redlines
1. **`cmdline` Budget & Zero-New-Boot-Arg Discipline**: Recovered from **`1010 / 1023 B` (`13 B` left)** to **`528 / 1023 B` (`495 B` headroom, `-482 B`)** via Wave 6 + Wave 7 Phase 2 compiled-in NX789J defaults (30 tokens: 14 WCN7860 Wi-Fi + 3 DDR floors + `surf_keep_b3a8=1` + 7 Display/FB/DPU + Touch + Buttons + CPU stage + 2 Audio/Mic, all 100% overridable via `PE_parse_boot_argn()` / `TUNABLE`, backed by `PE_state.video` panel-geometry board detection in `hakios_soc.c`). No new feature/fix may permanently add boot-args; runtime toggles MUST use `sysctl`, rootfs/userland flags (`/private/var/hakios/*`), or ioctl.
2. **`etc/inject.conf` Budget**: Must stay strictly `< 4000 B` (kernel hard limit `4096 B`; enforced by `pack_t155_full_platform.py`).
3. **Kernel Float/SIMD Redline**: Kernel C/C++ objects (`-mgeneral-regs-only -Wall -Wextra -Werror`) MUST pass **`FP_ARITH=0`** and **`udiv=0`** across all mandatory objects (`hakios_dada_wifi.c`, `hakios_dada_cpu.c`, `MiniIOSurface.cpp`, `MiniIOMobileFramebuffer.cpp`, `MiniAppleKeyStore.cpo`, `MiniAppleCredentialManager.cpo`, `redwood_rm_fan.c`, `_apfs_fletcher64`, etc.).
4. **Device Flashing & Hardware Redlines**:
   - Always flash iOS via **Slot A single-trial (`retry=1`)**: `scripts/host/run_stage1_trial.py --boot-b-sha eb3f58e1cef43ced6b940b7d205f6d05a2d80eb0338c4317ac15af1f5a768639`
   - Always test DualBoot changes first via **`dualboot/scripts/deploy_dualboot.py --mode slot-a`** (zero writes to `boot_b`).
   - **FORBIDDEN**: Slot B (`boot_b`/`vendor_boot_b`), LUN 5 (`sdf`), PMIC `0x1EE`/`s7i`, USB2 LPM, Android `/data/vendor/goodix/`, local Windows WSL, and unauthorized `git push`.

### 1.2 Subsystem Ownership & Conflict Boundaries (16-Worker Swarm)

| Subsystem | Authoritative Paths (`H:\nx789j-hakios-sysopt` / `xiaoxin`) | Owner Role | Protected / Hands-Off Boundaries & Notes |
|---|---|---|---|
| **Kernel Core / Display / VSync / Defaults / Runner** | `patches/xnu-12377/xnu-12377-nx789j.patch`, `patches/xnu-12377/added/bsd/dev/{hakios_dada_wifi.c,hakios_dada_cpu.c}`, `patches/xnu-12377/added/iokit/Kernel/{MiniIOMobileFramebuffer.cpp,MiniIOSurface.cpp,MiniM2Scaler.cpp}`, `redwood_input.c`, `scripts/kernel/run_all_host_tests.py` | `@sys-optimizer` | Maintain `FP_ARITH=0`, `udiv=0`, `cmdline <= 890 B` (now `685 / 1023 B`), 120 Hz critical-leeway VSync, `MNT_UNION` `eofflag`, `548f40e` first-wake reliability, `dasd` 0-crash |
| **USB / NFC / Low-Level CPU Idle & SMP** | `patches/xnu-12377/added/bsd/dev/{psci_smp.c,hakios_cpu_idle.c}`, USB/NFC kernel & userland drivers | `@p1-usb-nfc` | Preserve zero USB2 LPM, dark-screen WFI/C-state stability, and `core0_idle=2` scheduling safety |
| **Security / KeyStore / ACM DRCS v2 / Bio UI / GNSS** | `patches/xnu-12377/added/iokit/Kernel/{MiniAppleKeyStore.cpp,MiniAppleKeyStoreCore.h,MiniAppleCredentialManager.cpp,MiniAppleCredentialManagerCore.h}`, `userland/{inject_bio26.m,redwood_bio_ctl.c,redwood_bio_ui_geom.h}`, `scripts/kernel/test_{keystore,acm}_passcode_host.py`, `scripts/kernel/test_bio_face_host.py` | `@p1-bio-gnss` | `MiniAppleCredentialManager.cpp` wired into `iokit/conf/files`; keep `MiniDrivers.h`/`GenericARMPE.cpp` untouched |
| **App Store / FairPlay / HFSX / VPN / Passd** | `userland/{inject_store26.m,inject_ne26.c,inject_fp26.c}`, `scripts/kernel/test_{store26,ne26,fp_persona}_host.*`, `pack_t155_full_platform.py` (`fp_entry` & `com.apple.passd.plist`) | `@flutter-impeller-re` | Preserves `buyProduct 200 OK`, zero CloudKit `4097` / APNs storm, `LAContext` VPN auth, FairPlay/HFSX `MIFileManager` compatibility |
| **Iris VideoToolbox (VENC / VDEC) / BT / Audio** | `userland/{iris_vt_encoder.c,iris_enc_test.c,iris_vt_decoder.c,iris_dec_test.c}`, `scripts/kernel/test_iris_venc_host.py`, BT/Audio drivers | `@p1-bt-audio` | Do NOT statically link `iris_vt_encoder.c` in `pack_t155_full_platform.py`; keep `iris_dec_test` & `AV1SW.metallib` intact |
| **Camera ISP / `cam3ad` / OFE / IQ** | `userland/cam3ad/{cam3ad_ofehwl.c,bionic_shims.c,...}`, `scripts/kernel/test_cam_m2_dynamic_cdm_host.py` | `@cam-native-arch` | Distinct from `CMCapture`/`VideoToolbox` (`inject_torch26.c`); keep `/redwood/fw/cam3a` read-only remapping intact |
| **Capture Graph / `cameracaptured` / Torch** | `userland/{inject_torch26.c,camera_device_stream.inc,camera_formats_v53.inc}` | `@cam-video-arch` | Owns `BWPixelTransferNode` NEON `420f->BGRA R:90` & teardown without touching `cam3ad` |
| **Camera Forensics / UDC / Vision (`mrcdetector`)** | Camera forensic scripts, stock UDC pipeline analysis, Vision barcode (`mrcdetector`) adaptation | `@cam-forensic` | Coordinates with `@cam-native-arch` & future Hexagon HTP V79 NPU track for stock UDC de-diffraction |
| **GPU (`RedwoodMetal` + `Turnip`)** | `patches/gpu/`, `patches/gpu2/`, `xiaoxin:/root/hakios-nx789j-gpu/gpu2-opt/AdrenoMetal/NativeBridgeMetalFrontend.mm` | `@gpu-tuner` | Baseline lock: `RedwoodMetal_gpu20r3` + `Turnip gpu13`; owns `ImageIO`/`RenderBox` `archive.metallib` handling |
| **Active Cooling Fan & CC Module** | `patches/xnu-12377/added/bsd/dev/redwood_rm_fan.c`, `RedwoodFanModule.bundle`, `rw-fanctl`, `scripts/kernel/test_cc_fan_host.py` | `@cc-fan-module` | Dual-sensor EMA/continuous curve, acoustic ramp, 0.1 Hz dark backoff, stall detection; zero `0x1ee`/`s7i` touches |
| **ADSP SSC/SEE Sensors / ARKit / CoreMotion** | `patches/xnu-12377/added/bsd/dev/redwood_sensors.c`, `libredwood26_sensors.dylib`, `libredwood26_location.dylib`, `MiniIOHIDResource.cpp` | `@sensor-arkit` | Enables `accel`/`gyro`/`als`/`prox`/`mag` cleanly while preserving `dark=1` full sensor suspend |
| **Baseband / SM8750 MPSS / IPA v55 / DSDS** | `patches/xnu-12377/added/bsd/dev/{hakios_nx789j_modem.c,hakios_ipa_v55.c,hakios_bb_qmux.c}`, `HakiosBaseband.cpp`, `scripts/kernel/test_mpss_*` | `@baseband-architect` / `@bb-mpss` / `@bb-re` | MPSS proxy voting, bounded SSR, IPA v55 datapath, QMUX/VoLTE DSDS `SUB 0`/`SUB 1` isolation |
| **DualBoot UEFI & BootShim** | `dualboot/bootshim/*`, `dualboot/uefi/BootManagerLib/*`, `dualboot/scripts/*`, `docs/dualboot.md` | `@dualboot-v9` | Zero-reboot direct Android 15 handoff with automatic `VIRT_WDT` fallback; Slot A trial first, never touch `boot_b` without confirmation |
| **Packaging / Integration / Live Device Gates** | `scripts/kernel/build_kernel_perf1.sh`, `scripts/pack/pack_t155_full_platform.py`, `scripts/host/{run_stage1_trial.py,hot.py}`, `docs/` | `Coordinator` | Mainline integration, `xiaoxin` pack/hash locks, `NX789J` Slot A verification, and release manifests |

---

## 2. Roadmap (`v58` -> `v59+` -> Long-Term Special Track)

### Landed in `v58-wave1`..`v58-wave5` (Verified on Mainline & Live `NX789J`)
1. **System & App Store Stability**:
   - `com.apple.dasd` `OS_REASON_LIBSYSTEM` crash-loop root-cause fix (`cb5e931` / `#896` — verified 0 crashes on `v58-wave4`).
   - App Store `buyProduct 200 OK` + `nehelper` `LAContext` VPN auth + trimmed on-demand `com.apple.passd.plist` (`efbd02b` / `aa26674` / `#901`) + FairPlay/HFSX `MIFileManager` fix (`c479d42` / `#916`).
2. **GPU, Media & Camera**:
   - `RedwoodMetal_gpu20r3` + `Turnip gpu13` (`8296a90` / `#890` / `#902` — `ImageIO`/`RenderBox` `archive.metallib` handling + GPU perf/stability).
   - Iris VENC HLG `-12902` (`#880`), `BWPixelTransferNode` NEON `420f -> BGRA R:90` (`#893`), Vision barcode `mrcdetector` (`8176f55`), and Camera IQ M3/M4 (`9036dee` / `#904` / `#911`).
3. **Security & DualBoot**:
   - `MiniAppleKeyStore` Stage 1 + `MiniAppleCredentialManager` Stage 2 DRCS v2 + Bio/FaceID Stage 3 (`#881` / `#900`).
   - `DualBoot v9` Zero-Reboot Direct Android 15 Handoff with `VIRT_WDT` fallback (`#894`).

### Active Batch (`v58-wave6/7`)
1. **P1 `cmdline` Diet Phase 1 + Phase 2 (`1010 -> 528 / 1023 B`, `-482 B`, `495 B` headroom)**:
   - **Wave 6 (Phase 1, `-325 B`)**: Promoted 18 always-on NX789J defaults (`14` WCN7860 Wi-Fi in `hakios_dada_wifi.c`, `3` DDR floors in `hakios_dada_cpu.c`, `surf_keep_b3a8=1` in `MiniIOSurface.cpp`).
   - **Wave 7 (Phase 2, `-157 B`)**: Promoted 12 additional hardware-fixed NX789J defaults (`fbwidth=1216`, `fbheight=2688`, `fb_hz=120`, `fb_threads=4`, `nx789j_panel_hz=120`, `nx789j_bl=900`, `dadascan=1`, `nx789jtouch=1`, `nx789jbuttons=1`, `dadacpu=3`, `dadaaudio=2`, `dadamic=3` across `hakios_soc.c`, `MiniIOMobileFramebuffer.cpp`, `hakios_dada_dpu.c`, `hakios_nx789j_touch.c`, `redwood_buttons.c`, `hakios_dada_cpu.c`, `hakios_dada_audio.c`), all 100% overridable via `PE_parse_boot_argn()` / `TUNABLE` and retired in `pack_t155_full_platform.py`.
2. **120 Hz VSync Zero-Coalescing & Background Stability (`MiniIOMobileFramebuffer.cpp`)**:
   - Switched active 120 Hz `armVSync()` (`!panelOff && period_ns <= base_ns`) and fast panel-wake first tick (`wakeVSyncOnPanelOn()`) to `thread_call_enter_delayed_with_leeway(..., 0, THREAD_CALL_DELAY_SYS_CRITICAL)` to eliminate XNU timer-coalescing frame jitter, while preserving default coalesced timers on dark standby (`0.5 Hz`) and bright-idle (`60/30 Hz`).
3. **Unified Host Regression Runner (`scripts/kernel/run_all_host_tests.py`)**:
   - Auto-discovers all `122+` `test_*.py` host suites across `scripts/kernel/`, `scripts/pack/`, `scripts/gpu2/`, `scripts/userland/`, `scripts/cam_eval/`, and `dualboot/tests/`, supporting `--fast`, `--tier core`, `--full`, `--subsystem`, `--filter`/`--exclude`, `--flock`, `--jobs`, and `--json` summary reports with clean host CC environment and per-suite temp isolation.
4. **Parallel Wave 6 Tracks**: Adaptive dual-sensor cooling fan curve + stall detection (`@cc-fan-module`), MPSS proxy/SSR & DSDS VoLTE (`@bb-mpss` / `@baseband-architect`), ADSP `gyro`/`mag` ARKit enablement (`@sensor-arkit`), post-install FairPlay/HFSX audit (`@flutter-impeller-re`), and USB/NFC hardening (`@p1-usb-nfc`).

### Milestone M4 (`v59` Infrastructure Hardening)
- Complete full 122-suite CI green-up via `scripts/kernel/run_all_host_tests.py --full --flock --json`.
- Lock GPU binary SHA-256 constants cleanly in `pack_t155_full_platform.py` and rebuild `camera_avtest` automatically during pack.
- Retire the next wave of legacy display/touch/USB boot-args (`< 600 / 1023 B` target) and verify sustained 120 Hz / bright-idle power telemetry on `NX789J`.

### Long-Term Special Track — SM8750 Hexagon HTP V79 NPU (Bare-Metal XNU FastRPC + QAIRT/QNN)
- **Objective**: Bring up the Qualcomm SM8750 **Hexagon HTP V79** CDSP/NPU on bare-metal XNU (`FastRPC` over CDSP PAS/GLINK + SMMU context bank + IOMMU DMA/shared-memory transport + userland `libcdsprpc` / QAIRT / QNN runtime bridge) to enable:
  1. **Stock UDC AI De-Diffraction**: Hardware-accelerated execution of RedMagic 10 Pro's under-display front camera restoration network (`udc_512_512_12Binary.bin`),
  2. **CoreML / Apple Vision Offload**: Native hardware backend path for CoreML/Vision workloads where Apple `ANE` is absent,
  3. **On-Device LLM & AI Inference**: Sustained INT8/INT4/FP16 NPU offload on SM8750 without saturating Oryon CPU or Adreno 830 GPU.
- **Reference Upstream Architecture**: [`https://github.com/MisaZhu/ewokos.hardwares`](https://github.com/MisaZhu/ewokos.hardwares) — specifically:
  - `qcom/8gen3/docs/npu-mainline.md` (CDSP boot, FastRPC transport, SMMU mapping, and QAIRT/QNN execution flow on Qualcomm mainline/non-Android platforms),
  - `system/libs/adrenonpu` (lightweight userland NPU runtime & FastRPC client library structure),
  - To be adapted from SM8650 (Hexagon V75) to SM8750 (**Hexagon HTP V79**) using bare-metal XNU IOKit/Mach memory, GLINK/QMP, and PAS primitives with `FP_ARITH=0` kernel hygiene.

---

## 3. Reproducible 5-Gate Regression Policy

1. **Gate 1 — Static Hygiene**: Pure LF (`CRLF=0`), `cmdline <= 1023 B` (target `<= 890 B`, Wave 6 at `685 / 1023 B`), `inject.conf < 4000 B`, payload `<= 95,900,000 B`, `apfsck -cw` clean, `iris_vt_encoder.c` not statically linked, zero forbidden tokens.
2. **Gate 2 — Kernel Build & Binary Safety (`xiaoxin`, inside `flock /tmp/xiaoxin_heavy_build.lock`)**: `build_kernel_perf1.sh` passes `--fuzz=0`, `FP_ARITH=0` and `udiv=0` on all mandatory objects (`hakios_dada_wifi.c`, `hakios_dada_cpu.c`, `MiniIOSurface.cpp`, `MiniIOMobileFramebuffer.cpp`, `MiniAppleKeyStore.cpo`, `MiniAppleCredentialManager.cpo`, `redwood_rm_fan.c`, `_apfs_fletcher64`), `RO_SENTINEL` unchanged, all link symbol groups verified.
3. **Gate 3 — Unified Host ASan + UBSan + LSan Regression (`xiaoxin`)**: Executed via `scripts/kernel/run_all_host_tests.py` (`122` discovered suites):
   - Fast smoke gate: `python3 scripts/kernel/run_all_host_tests.py --fast --flock --jobs 2 --json <report.json>`
   - Targeted subsystem gate: `--subsystem <name>` / `--filter <glob>` for all modified components
   - Full regression gate: `--full --flock --jobs 2 --json <report.json>`
4. **Gate 4 — Code Review Gate**: Upstream-First + `git grep` deduplication + 3-point review (lifecycle/concurrency, ABI/env assumptions, side-effects/no-dup).
5. **Gate 5 — `NX789J` Slot A (`retry=1`) Real-Device Verification**: Zero regression on `v58-wave4+` baseline (`AV1SW.metallib`, `iris_dec_test`, `buyProduct 200 OK`, `dasd` 0-crash, first-press power wake, 120 Hz smoothness, 0 dark wakeup regression, 0 `.ips`, 0 CloudKit/APNs storm) + all new `v58-wave6` and `DualBoot v9` acceptance checks.
