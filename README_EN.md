# NX789J iOS 26 (`hakios` / `arm64e`) Dual-Boot Port — `v58-wave40` Milestone (Non-SEP iCloud & Standalone APNs + Live Stock HDR/5F-MFSR & Thermal Fix + `RedwoodMetal_gpu35` + Native App Store Auto-Decrypt)

> **[English](README_EN.md) | [简体中文](README.md)** · **[GitHub Releases Boot & Font Images](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases)**

> **⚠️ AI-Authored Notice**: This README and several milestone/evaluation write-ups were authored or compiled with **AI assistance; some claimed achievements and headline metrics may be overstated** or apply only to constrained test conditions (for instance, while Wave 35–40 achieved paired live-capture verification on a high-contrast dark-room desk scene across 1x Auto / Stock HDR / 0.5x UW / 2x ISZ / Front UDC and substantially closed the visual gap vs. Stock Android, spatial `OFEExecuteIn.pLTMStats` LTMDC stats are not yet wired and **outdoor backlit, extreme night, and portrait skin-tone scenes have not yet been audited side-by-side**). Please treat actual on-device experience, not headline pass rates, as the ground truth.

Source code, kernel/UEFI/GPU/baseband/camera patches, build recipes, and cross-platform safety-hardened flashing toolchain for running native **iOS 26.6.2 (`23G90`, `iPhone18,1` / `V53AP`, XNU `12377.121.6`)** on the **nubia RedMagic 10 Pro (`NX789J`, Snapdragon 8 Elite / SM8750, Adreno 830)** in a lossless **Slot A (iOS 26) + Slot B (Stock Rooted Android 15 fallback)** dual-boot setup.

> **Disclaimer & Scope**: The Git source tree stores pure source code, patches, build/flashing scripts, and documentation only (no disk images or closed-source firmware). [GitHub Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases) hosts lightweight pre-built boot images (`boot.img` + `vendor_boot.img`) and the CJK font bundle (`hkfont01.bin`), and intentionally **does not** distribute the `7.72 GiB` Apple IPSW-derived APFS root filesystem (build it locally from your own IPSW). This project is strictly for technical research and educational use; complete the binary-verified Slot A/B backup below and strictly obey the `LUN 5` zero-touch redline.

---

## 1. Current Verified Milestone: `v58-wave40` (Non-SEP iCloud & Standalone APNs + Wave 40 Live Stock HDR/5F-MFSR & Thermal Fix + `RedwoodMetal_gpu35` + Native Apple ID & App Store Auto-Decrypt + MPL-2.0)

- **Latest Formal Release**: **[`v58-wave40`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave40)** (`2026-12-10` stable release, **510+ engineering commits** ahead of [`v24-all-r5-beta`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v24-all-r5-beta) building on [`v58-wave34`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave34); pre-built boot & font images published on GitHub Releases, or build directly from `main` per Section 6)
- **Key Architectural Breakthroughs (`v24-all-r5-beta → v58-wave40`)**:
  1. **Native Apple ID Sign-In + Synchronous On-Device App Store FairPlay Decryption (No Apple Silicon Mac or Jailbroken iPhone Needed)**:
     - Built-in pure-software loopback `redwood_anisetted` (`127.0.0.1:6969`) handles local Anisette provisioning and Apple ID sign-in; ships a sanitized, parameterized one-time personal `credential.bin` extraction kit ([scripts/fairplay/](scripts/fairplay/README.md)) using an Intel macOS VM `Music.app` pure 4-HWBP relay + `DrWhax/unfairplay` (once extracted, the VM can be shut down permanently);
     - `libredwood26_store.dylib` ([userland/inject_store26.m](userland/inject_store26.m)) rewrites downloads to Variant B and propagates the matching `.sinf` via bounded in-memory LRU + `0600` temp cache into `AppInstallInstallTask`, eliminating Variant A/B SINF mismatch;
     - **In-Kernel `apple_protect_pager` Transparent Per-Page FairPlay Decryption & Intact Stock App Store Signing (Wave 42 + Wave 43, on `main`)**:
       - Adds pure-integer (`FP_ARITH=0`, zero hot-path allocation) XNU-12377 pager driver [hakios_fairplay.c](patches/xnu-12377/added/bsd/dev/hakios_fairplay.c) / [HakiosFairPlayCore.h](patches/xnu-12377/added/bsd/dev/HakiosFairPlayCore.h) (root-only `/dev/hakios_fp`, read-only `hw.nx789j_fp_stats`, `text_crypter_create` hook, plus [vm-apple-protect-decrypt-err.patch](patches/xnu-12377/vm-apple-protect-decrypt-err.patch) preventing infinite `KERN_ABORTED` retry loops), paired with auto-detecting `/dev/hakios_fp` registration in [redwood_fpdec.c](userland/redwood_fpdec.c) — **eliminating offline Mach-O rewriting and `ldid` re-signing completely so 100% unmodified Apple ciphertext, `cryptid=1`, Apple CMS chain, `CodeDirectory`, and `TeamIdentifier` remain intact on disk** while XNU validates ciphertext page hashes and decrypts 4 KB pages transparently in RAM on page-in;
       - Paired with Wave 42 OS-side App Store fidelity (`CS_PLATFORM_BINARY=0`, `CS_VALIDATION_CATEGORY_APP_STORE (4)`, `CS_OPS_TEAMID`, and App Store `/var/jb` VFS isolation via `vfs-hide-jb-apps.patch`);
       - **Verified live on NX789J (fresh unmodified App Store WeChat + 27 encrypted Frameworks)**: `hw.nx789j_fp_stats` recorded `reg=28/512, pages=183,304 (5.59 MiB kernel metadata), hit=24, dec=42,412, err=0, idem=29` with **0 disk bytes modified**, surviving full login + SMS verification background switch cleanly;
     - `libredwood26_fp.dylib` ([userland/inject_fp26.c](userland/inject_fp26.c)) hooks `installd` `-[MIInstallableBundle finalizeInstallationWithError:]` (at 80% install progress, after signature verification and before `LaunchServices` registration) to synchronously invoke `/redwood/bin/redwood_fpdec` via loopback `/v1/fairplay/decrypt` and a 0 ms `kqueue` `.rw_fpdec_req_*` fallback for zero-disk-write `/dev/hakios_fp` kernel registration (retaining automatic offline `ldid` fallback on older kernels) — **apps launch immediately with zero crash** (verified live on fresh App Store WeChat, `TestFlight`, and `Google One`). See the full guide in **[docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md)**;
     - **Non-SEP Native iCloud Sync + Standalone Native APNs Push (Stage 1–3, Zero VM Relay)**: extends [userland/inject_store26.m](userland/inject_store26.m) with process-isolated `g_is_cdpd`, `g_is_icloud_kc_only` (`akpu->cku`), `g_is_cloudd` (dual-persona normalization + `icloud-content.com` HTTP/3 opt-out), and `g_is_apsd` (in-memory `SecPKCS12Import` loading `/private/var/hakios_sapd/apns_identity.p12` + non-SEP BAA opt-out), paired with the clean-room one-shot minter [scripts/apns/mint_macos_apns_identity.sh](scripts/apns/mint_macos_apns_identity.sh) (zero touch to macOS `apsd.keychain`; VM can be shut down permanently afterward). Verified live on NX789J: `ProtectedCloudStorage` 33 standard PCS identities, native **iCloud Notes end-to-end sync (`ZINCLOUD=1`)**, and standalone native `apsd` connecting directly to Apple production APNs `:5223` within 13 s of boot (base + Per-App tokens issued, 41 persistent topics, `0.0% CPU / 26.6 MiB RSS`, `0` crashes). See **[docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)** for architecture & cross-project porting steps.
  2. **Full-System `com6_forensics --strict-p1 PASS (P0=0 / P1=0)` & Cold-Boot Hardening**:
     - `15/15` subsystems online on cold boot with **`0` kernel panics, `0` crashes, `0` fatal `SIGSEGV`/`SIGABRT` exits**, and **`9/9` runtime anomaly/noise CI gates PASS**;
     - `vktest_w25` removes the unconditional `5.0 s` boot `sleep(5)` (`wait=0ms`, Parts 1–5 `0` failures, `56→2` lines); `MiniMAC` eliminates `mobileassetd: AppleImage4` (`332→0` lines) at the root via `mpo_system_check_sysctlbyname`; `UMD_INIT` `50→0`; `xpc-sink` cuts `launchd failed lookup` by `-69.7%`; double-barrier disable of redundant `appleidsetupd` wakeups while protecting `followupd`; `jb-boot` runs on a `2.2 ms` persistent-stamp fastpath.
  3. **Adreno 830 Full `1100 MHz` + `RedwoodMetal_gpu36` Native OpenGL ES 3.0 + `Turnip gpu23` + Unified Kernel SCM Lock + Single-Layer Anti-Tearing**:
     - Keeps full `1100 MHz` OPP & 3-slot zero-copy 120 Hz scanout with GPU `pre_wakes` at **`2.06%`**, `0` GPU faults, and **`verify_gpu_live 17/17 PASS`**; adds lockless 250 ms non-touch GPU-burst Prime lease & `short_sample` thermal cap guard;
     - **`RedwoodMetal_gpu36` (on `main`, extending `v58-wave40`'s `gpu35` with system-wide OpenGL ES 3.0)**: `MiniIOMobileFramebuffer` publishes `IOGLESMetalBundleName="AppleMetalGLRenderer"` on `IOAcceleratorES`; `RedwoodMetal_gpu36` invokes system DSC `libGLVMPlugin.dylib` + `libLLVM.dylib` in-process to compile GLSL/GLIR into normalized Metal AIR bitcode (normalizing `!air.language_version`, whitelisting `!air.compile_options` & module metadata while keeping `NMB_RUNTIME_ID` frozen) and implements `NBTexture swizzleKey` / private `writeSwizzleEnabled` handling. Verified live on NX789J: `EAGLContext(3)` reports `OpenGL ES 3.0 Metal - 104.1 (Adreno 830)`, eliminating WeChat's post-login `SIGABRT (root_ctx_ != nullptr)` and GLIR `SIGBUS` (`0` crashes / `0` Matrix reports across sustained live runs), and passing `10/12` checks in `gles3_smoke` (Depth FBO, shaders, blit, 4x MSAA green; note: 4 `NBDepthStencil` depth/stencil read/write SPI getters remain pending for the 2 remaining 3D depth-test assertions). Also fixed `redwood_fpdec` to preserve original `CodeDirectory.identifier` during re-signing, eliminating `*.fpdec.*.tmp` TCC pollution;
     - **Unified Kernel Qualcomm TrustZone SCM Coordinator (on `main`)**: aligned with upstream Linux `drivers/firmware/qcom/qcom_scm-smc.c` in [hakios_soc.h](patches/xnu-12377/added/bsd/dev/hakios_soc.h) / [hakios_soc.c](patches/xnu-12377/added/bsd/dev/hakios_soc.c), serializing all 9 kernel drivers through `hakios_scm_call_ex()` with a global `lck_mtx`, never-abandon `QCOM_SCM_INTERRUPTED (1)` resumption, `QCOM_SCM_WAITQ_SLEEP (2)`/`WAITQ_RESUME` and `QCOM_SCM_V2_EBUSY (-12)` backoff retry, lockless `atomic` panic/quiesce bypass, and read-only `hw.nx789j_scm_stats` telemetry — eliminating intermittent EL3 TZ session lockups that could knock out ADSP/battery, MPSS/cellular, Spectra/camera, and BT on heavy cold boots;
     - **`MiniIOMobileFramebuffer` Single-Layer Zero-Copy Scanout (Coolapk Tearing/Flicker Root-Cause Fix)**: accurately advertises `IOMFBNumLayers={MaxNumLayers=1}`, `IOMFBYUVSupportKey=0`, and `IOMFBRGBMultiPlaneSupportKey=0` so WindowServer composites multi-layer/video UI on GPU into a single fullscreen buffer for 120 Hz zero-copy DPU scanout (verified live during Coolapk browsing: **`5,121/5,121 zero-copy`, `fb_fallback=0`, `0` CPU copies**, completely eliminating scrolling tearing/flicker), while retaining incremental multi-layer retention and 4-thread BT.601/709/2020/P010 YUV compositing fallback.
  4. **SM8750 Iris VPU v3.5 Native VideoToolbox 4K / 10-bit P010 / HLG Hardware Codec (Wave 34 Live Photo Green-Screen / `-12911` / Encoder `HFI_CMD_STOP` Timeout Fixes)**:
     - Ships system-wide native `libredwood-vt.dylib` (`H8.videodecoder` / `HEVCH9.videoencoder`, zero `PrivateFrameworks` / zero `Metal`) for H.264 & HEVC 4K / 10-bit P010 / HLG with exact ITU-T H.273 VUI/CICP propagation, dynamic COMV tiers, and cross-PID DMA pool isolation;
     - **Wave 34 Root-Cause Fixes for Coolapk 10-bit P010 Live Photo Green Screen, Sync `-12911`, and Encoder Close Timeout**: `iris_dec_collect_output` resets `t0` after cold PSC activates `HFI_PORT_RAW` with a 60 ms Frame-0 `NEED_MORE` budget (preventing premature `NEED_MORE` on single-IDR Live Photos); `iris_vt_decoder` `FinishDelayedFrames()` drains in-flight frames via non-destructive `IRIS_FRAME_POLL` before falling back to DPB-wiping `HFI_CMD_DRAIN` (eliminating `0x2000` green error concealment on subsequent P/B frames) and aborts all pending frames on fatal errors to prevent `FigSemaphoreWaitRelative` deadlocks; kernel `HFI_CMD_STOP` reply matching exempts SM8750 encoder echoed `HFI_CMD_START` `packet_id`s, dropping encoder close timeouts from `38` to **`0`**;
     - Verified live across **66 consecutive hardware encode+decode sessions / 750 frames (522 10-bit P010)** (`iris_dec_test --vt` 5/5 PASS + 10x cold/warm Coolapk `baaf5d.mp4` + all 16 Coolapk cached MP4s + 10x sync & 10x async `iris_inproc_diag`): **`green_hits=0`, `SYNC=10/10`, `ASYNC=10/10`, `corrupt_frames=0`, `timeouts=0`, `faults=0`, `hangs=0`, `active=0`, `dma_live=0`, `dec_avg_us=3.07 ms/f`**.
  5. **Stock-First 4-Sensor Camera Pipeline (`USED_STOCK_SO=1`) + Wave 35–40 Live-Capture Parity & Thermal Reduction**:
     - **Stock Binary & ISP Bring-Up**: Added read-only companion ioctl `CAMIOC_G_EEPROM_LSC` (`1792 B`, `FP_ARITH=0`) forwarding the `OV50E40` factory EEPROM `17×13` LSC calibration mesh to `OFEExecuteIn +0x940/+0x948` (`lscgolden502_ofe_v2`); fixed 5 `Tintless232` ABI bugs & `SWTMC201` double-dark-boost; preserved the shared in-place-updated `DenoisingResource` (`var_scale ≈ 1/N`) across `libmfnr_network.so` phases, wired Stock `MfsrPostFilter0_IPE3_cam0` (`feature2=13`, `EdgeMode=2`, `CAC=2`), and fixed `MAP_SHARED` Jetsam budget accounting;
     - **Wave 35–40 Live-Capture Fixes & Paired Verification (on `main` source)**:
       - **Stock HDR (`libmfnr_network.so`, `USED_STOCK_SO=1`) Live Bring-Up**: Eliminated the `N=1` float-ABI `SIGSEGV @ +0x271974`, calibrated true `STAGE3_HDR` OpenCL SVM budget (`140/136 MiB`, fixing `tone_map_raw`'s 11th `svmAlloc` NULL black-frame bug while holding `svm=0KB`), enabled `MfsrPostFilter0` (`feature2=13`) for `1N+1S` HDR to restore crisp detail, and de-biased `preview_brightness` / `adrc_gain` with `post_drc <= 1.15f` to eliminate milky shadow lift;
       - **5F-MFSR Registration & Single-Stage ADRC**: Removed duplicate `1.65f` ADRC clamping so `cam3ad` applies a single soft-knee (`<= 2.00f`) matching stock brightness; upgraded `spg4_verify_ds4_warp_residual` to 2×2 Lucas-Kanade gradient-projected residual (immune to ISO-445 shot noise & display PWM flicker while preserving `zncc < 0.72` ghost rejection), restoring live Stock `libswregistrationalgo.so` 5F-MFSR bursts (`658–1170 ms`); fixed post-idle M4 SHM `SIGBUS` in `cameracaptured` (`0` crashes across idle auto-shutdown cycles);
       - **Paired Live High-Contrast Desk Verification (Display P3 ICC → sRGB, stock white watermark stripped)**:
         - **Stock RedMagic Android 1x (baseline)**: `Y=95.9, p50=94.6, R/G=0.975, B/G=1.064, dark_noise=0.75`;
         - **Wave 40 iOS 1x Auto (Titan 980 5F-MFSR)**: `Y=99.9–101.9, p50=97.3–99.5, R/G=0.970–0.977, B/G=1.045–1.060, dark_noise=0.14–0.25` (closely matched exposure, tone, and white balance with cleaner shadows);
         - **Wave 40 iOS 1x Stock HDR (`USED_STOCK_SO=1, svm=0KB`)**: `Y=100.4, p50=100.5, R/G=0.981, B/G=1.039, clip>=253=0.45%, dk5=1.09%, sharp=14.41` (`90.8%` highlight recovery, crisp 100%-crop white monitor text with zero ghosting or milky shadow washout);
         - **Multi-Lens Live Shots**: `0.5x` UltraWide (`OV50D40`, `USED_STOCK_SO=1, snr=+10.20 dB, sharp=16.90`), `2x ISZ` (`cam_id=30, mode 200, sharp=28.74`, resolving individual monitor subpixels), and Front UDC (`OV16A1Q` + Stock TFLite + `libdehaze_nvx.so 38.6 ms`) all verified live;
       - **Preview CPU & Thermal Fix**: Reduced `cameracaptured` 30fps preview CPU from **`323.9%` to `173–203%`** (`render=7.3–9.6 ms`) and peak SoC temperature during multi-lens capture from **`74.6°C` down to `57.6–64.6°C`** (GPU `56–57°C`);
       - **Offline Replay & Honest Remaining Gaps**: Single-scene offline same-RAW replay stays at `53.133 dB (1F) / 43.36 dB (5F)` with full 4-lens Display P3 + EXIF; **remaining gaps**: spatial `OFEExecuteIn.pLTMStats` (LTMDC) is still unwired, and outdoor backlit / extreme low-light / portrait skin-tone scenes have not yet undergone multi-scene paired live audits.
  6. **5G/LTE Baseband, Wi-Fi 7 (`WCN7860`), Bluetooth 5.4, Audio (`AMIC3`), USB-C & Power/Security Hardening**:
     - **Baseband**: `MPSS 587 ms` bringup, 5G ENDC/LTE/VoLTE/SMS, **`HakiosBaseband wms err = 0`**, `tftp real_err = 0`, `0` SSR, **`LUN 5 (sdf)` permanently read-only**;
     - **Wi-Fi (`WCN7860`)**: Fixed `ath12k dp.h` ring-size shadowing (`hp_peak_kib = 39.1 MiB`, `net:` `83→3` lines, `L1SS=1`, `tx_drop=0`) plus RSN 4-way M1 retransmit SNonce/PTK preservation & idempotent `install_key()` short-circuit;
     - **Bluetooth & Audio**: Quiet-line drain + Stage-2 HCI header resync stabilizes QCC2072 bringup at **`~1.05 s` (`0` `HCI_RESET` retries, `rx_lost=0`)**, `bluetool` switched to `posix_spawn` (`0` crashes); default voice mic upgraded to **`AMIC3` (`+20.8 dB`)** + 15-guard idle DSP bypass;
     - **CPU / UFS / Sensors / USB-C / Security**: `core0_idle=2` + Prime CL5 gate (`-89.3%` denials), `batt_dc` `0.0°C` delta, `~1.36 W` dark standby; stationary accel wakeups `-98%`, boot `orient=portrait`, FastRPC `rerr=0`; Dual-CDC USB-C 256 KB pulls 100% POSIX `cksum` bit-exact (`tx_err=0/rx_err=0`); `MiniAppleKeyStore` (`Argon2id` + `ACM`) clean.
- **Active Follow-Up Tracks**:
  - 📷 **[Top Priority] True Live-Capture Camera Stock Parity**: wire real spatial `pLTMStats` (LTMDC) into OFE/IPE, align live 3A / high-contrast HDR bracketing & multi-frame post-processing, and validate via true same-scene live Android vs iOS side-by-side captures across high-contrast monitor text, low-light, backlit, and all 4 lenses;
  - ⚡ **Continuous Whole-System Optimization** (remaining `MetalCheck` compatibility tests, Iris VPU automatic soft-recovery after mid-decode client `SIGKILL`, 4K60/HDR video steadiness, and standby/boot efficiency);
  - 📦 **Maintain stable `v58` series formal GitHub Release boot images**.

---

## 2. Hardware & Feature Support Matrix

| Subsystem | Status | Implementation & Verified Metrics |
| :--- | :---: | :--- |
| **Display & Animations** | ✅ Working | `1216×2688 @ 120 Hz` 3-slot zero-copy DPU scanout (`IOMFBNumLayers={MaxNumLayers=1}`, `IOMFBYUVSupportKey=0`, live Coolapk `5,121/5,121 zero-copy`, `fb_fallback=0` fixing tearing/flicker), incremental multi-layer retention & 4-thread YUV/RGB composite, true 0-nit OLED sleep/wake (`~181 ms`), B1-v2 `6.0 pt` corners |
| **GPU (Adreno 830)** | ✅ Working | Full **`1100 MHz`** + `RedwoodMetal_gpu36` (`main` adds system-wide `AppleMetalGLRenderer` OpenGL ES 3.0 via in-process DSC `libGLVMPlugin`+`libLLVM` AIR normalization, `NBTexture swizzleKey`, frozen `NMB_RUNTIME_ID`; WeChat `0` crashes, `gles3_smoke 10/12`, `NBDepthStencil` depth/stencil getters pending) + `Turnip gpu23` + `vktest_w25` (`0` failures/`wait=0ms`); `SystemCheck` **`Effects 17/17 = 120.0 fps (0% late)`**, **`Metal 90/98 PASS` (`0` crashes)**, `pre_wakes=2.06%`, `0 faults`, `verify_gpu_live 17/17 PASS` |
| **Hardware Video Codec (Iris VPU v3.5)** | ✅ Working | System-wide native `libredwood-vt.dylib` (H.264/HEVC 4K + 10-bit P010/HLG + exact H.273 VUI/CICP + dynamic COMV); Wave 34 fixes Coolapk 10-bit Live Photo green screen, sync `-12911`, and encoder `HFI_CMD_STOP` timeouts; 66-session / 750-frame live stress **`0` green, `SYNC/ASYNC 20/20`, `0` corrupt/timeout/fault/hang/leak, `dec_avg_us=3.07 ms/f`** |
| **5G/LTE Baseband & Calls** | ✅ Stable | `MPSS 587 ms` bringup, 5G ENDC/LTE dual-stack data, VoLTE/IMS, SMS MO/MT, dedicated earpiece `Receiver`, `AMIC3` voice mic (`+20.8 dB`), `wms err=0`, `0 SSR`; **`LUN 5` permanently read-only** |
| **Storage & Persistence** | ✅ Working | `7.720 GiB` 4-layer HW-RO APFS `/` + `5.5 GiB` native RW HFSX+Journal `/private/var` (with Files.app read-only APFS syncroot/purgeable compat) + `20 GiB` `HKFONT01` CJK fonts; UFS 4.0 `403↔201.5 MHz` + CX/MX SVS zero-EIO scaling & dark-idle leak guard |
| **Touch, Haptics & Fan** | ✅ Working | Goodix GT9916 dark power-off + parallel pre-wake (`touch_sleep=2`, `240 Hz`); AW86927 per-period first-difference linear haptics; physical mute slider HUD; active cooling fan PWM curve (`hw.nx789j_fan_auto=0/1/2`) |
| **Wi-Fi (WCN7860)** | ✅ Working | `ath12k` 80 MHz 2SS + RX A-MPDU, `dp.h` ring-size shadowing fixed (`hp_peak_kib=39.1 MiB`, `net: 3 lines`), RSN M1 retransmit & idempotent `install_key()` hardening, instant Settings scans, WPA2 persistence, PCIe ASPM `L1SS=1`, `tx_drop=0` |
| **Bluetooth 5.4 & Audio** | ✅ Working | QCC2072 `3.2 Mbps` batched rampatch + quiet-line drain & Stage-2 HCI resync (**`~1.05 s` bringup, `0` retries, `rx_lost=0`**), `bluetool` `posix_spawn` (`0` crashes); dual `AW88261` speakers + earpiece + `AMIC3` mic + 15-guard idle DSP bypass |
| **Multi-Camera & Video** | ✅ Live Verified (Tuning) | Stock-First 4-sensor stack (`USED_STOCK_SO=1`, `CAMIOC_G_EEPROM_LSC`, Titan 980 5F-MFSR + `libmfnr_network.so` HDR + `libdehaze_nvx.so` UDC, closed-loop OIS, Display P3 + EXIF); Wave 40 paired dark-room desk shots match stock exposure/WB closely (`1x Auto p50=97.3–99.5, R/G=0.977, dkn=0.14`; `Stock HDR p50=100.5, clip=0.45%, sharp=14.41` vs Stock `p50=94.6, R/G=0.975`) with 30fps preview CPU reduced to `173–203%` and SoC `57.6–64.6°C`; spatial `pLTMStats` & outdoor/night scenes still ongoing |
| **Sensors, GNSS & NFC** | ✅ Working | SM8750 ADSP SSC 5/5 sensors (`-98%` stationary wakeups, boot `orient=portrait`, FastRPC `rerr=0`); L1+L5 GNSS+EKF (`ro_diag` recovery); ST21NFC ISO-DEP/FeliCa bridge; `batt_dc` `0.0°C` delta |
| **Standby, Security & Gates** | ✅ Working | `core0_idle=2` + Prime CL5 gate (`-89.3%` denials) + `~1.36 W` dark draw; `MiniAppleKeyStore` (`Argon2id`+`ACM`) + `MiniMAC` zero `AppleImage4`; **`com6_forensics --strict-p1 PASS (P0=0 / P1=0)`** |
| **Apple ID & App Store (In-Kernel FairPlay Pager)** | ✅ Working | Pure-software loopback `redwood_anisetted` (`127.0.0.1:6969`) + one-time personal `credential.bin` ([scripts/fairplay/](scripts/fairplay/README.md)) + `inject_store26` Variant B SINF propagation; Wave 42/43 (`main`) upgrades to **XNU `apple_protect_pager` in-RAM per-page decryption (`/dev/hakios_fp`, `FP_ARITH=0`) + `/var/jb` VFS isolation + genuine `ValCat`/`TeamID`**, keeping 100% unmodified Apple CMS signatures and `cryptid=1` on disk with zero `ldid` re-signing (verified live on unmodified WeChat: 28 binaries / `42,412` pages decrypted `err=0`, SMS background switch passing; see [docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md)) |
| **Native iCloud Sync & Standalone APNs (Non-SEP)** | ✅ Working (non-ADP) | Native Settings sign-in + `SecureBackupDaemon (com.apple.sbd)` 33 standard PCS identities + `cloudd` dual-persona normalization & `icloud-content.com` HTTP/3 opt-out (**iCloud Notes `ZINCLOUD=1` E2E sync verified**); after one-shot `apns_identity.p12` minting via [scripts/apns/mint_macos_apns_identity.sh](scripts/apns/mint_macos_apns_identity.sh), native `apsd` connects directly to Apple production `:5223` without any VM relay (base + Per-App tokens issued, `0` crashes, `26.6 MiB RSS`; see [docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)) |
| **Apps & Rootless Jailbreak** | ✅ Working | Native Simplified Chinese + Pinyin; Files.app & third-party ShareSheet working; `/var/jb` rootless jailbreak (Procursus/Sileo/ElleKit/OpenSSH/TrollStore Lite, `2.2 ms` `jb-boot` fastpath) |
| **USB Debug & High-Speed Link** | ✅ Working | Dual-CDC: console (`SXNU1`) + `hotd` high-speed link (256 KB pulls 100% `cksum` match, `tx_err=0/rx_err=0/rx_ovf=0`, `0.2 s` screenshots, 16-stream TCP/SSH tunnel) + USB Host & read-only USB-PD telemetry |
| **Hardware / Platform Limits** | ⚠️ Limited | iCloud Advanced Data Protection (ADP) & Biometrics (Face ID / Touch ID require Apple SEP), iCloud Drive FPFS (HFSX lacks APFS ioctl `0x80044a48`), Apple Intelligence / ANE `.hwx` (no H18 ANE), RedMagic shoulder triggers/RGB (deferred to avoid blind writes) |

---

## 3. Repository Structure & Upstream Baselines

This port is **self-contained in this single repository** (including UEFI driver extraction and GPU cross-compile configs); externally, it pairs only with the standalone Recovery repo and upstream open-source projects:

| Repository | Role & Purpose |
| :--- | :--- |
| **[GIT-LINCC/nx789j-hakios-ios26](https://github.com/GIT-LINCC/nx789j-hakios-ios26)** (this repo, primary entry) | Complete iOS 26.6.2 port: UEFI Loader (14 GiB write lock), UEFI driver extractor (`scripts/uefi/extract-uefi-drivers.py`), XNU `12377` patches & drivers, Dual-CDC `usbcdc/`, GPU2 (`a4f768f6` / `87a869f7`) patches & cross-compile configs, portable host flashers & Release boot/font images |
| **[GIT-LINCC/skyward-nx789j](https://github.com/GIT-LINCC/skyward-nx789j)** (standalone Recovery) | Rust Android Recovery with RedMagic 10 Pro (`NX789J`) support for carving the `32 GiB unixnu` partition and recovery |
| Upstream Baselines | [UniXNU/uefi-sheng](https://github.com/UniXNU/uefi-sheng) (`66421cb`), [apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu) (`12377.121.6`), [apple-oss-distributions/hfs](https://github.com/apple-oss-distributions/hfs) (`715.120.4`), [UniXNU/AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) (`a4f768f6`), [UniXNU/metal2vulkan](https://github.com/UniXNU/metal2vulkan) (`87a869f7`), [Mesa Turnip](https://gitlab.freedesktop.org/mesa/mesa) (`85fda3b`), [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada), [iola1999/hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel) |

> Note: Proprietary vendor UEFI `.efi` binaries are never redistributed here. Flashing with Release boot images does not require rebuilding UEFI; developers rebuilding UEFI from source can extract the required drivers directly from their own device's stock firmware using the bundled [scripts/uefi/extract-uefi-drivers.py](scripts/uefi/extract-uefi-drivers.py) (see [patches/uefi-nx789j/excluded-binaries.txt](patches/uefi-nx789j/excluded-binaries.txt)).

---

## 4. `unixnu` (`sda13`, `32 GiB`) Layout & 4-Layer Hardware Write Lock

All iOS 26 disk storage is strictly confined to `LUN 0 /dev/block/sda13` (`unixnu`, exact size `32.0 GiB` = `34,359,738,368 B`, standard starting absolute 4K LBA `115,482,368`), **never touching Android `userdata`, Slot B, or `LUN 5 (sdf)`**:

| `unixnu` Region | Relative 4K LBA | LUN 0 Absolute 4K LBA | Hardware Access | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `[0, 13.80 GiB)` (actual `7.720 GiB`) | `[0, 3,617,587)` | `[115,482,368, 119,099,955)` | **4-Layer HW RO** | Near-unpruned stock iOS 26.6.2 `system-full-t119.apfs` |
| `[13.80 GiB, 14.00 GiB)` | `[3,617,587, 3,670,016)` | `[119,099,955, 119,152,384)` | **4-Layer HW RO** | Leading guard band (`6.280 GiB` actual margin) |
| **`[14.00 GiB, 19.50 GiB)` (`5.50 GiB`)** | **`[3,670,016, 5,111,808)`** | **`[119,152,384, 120,594,176)`** | **Sole RW Window** | Native HFSX+Journal `/private/var` (`/dev/ufs_var`) |
| `[19.50 GiB, 20.00 GiB)` | `[5,111,808, 5,242,880)` | `[120,594,176, 120,725,248)` | **4-Layer HW RO** | Trailing guard band (`512 MiB`) |
| `[20.00 GiB, 20.073 GiB)` | `[5,242,880, ...)` | `[120,725,248, ...)` | **4-Layer HW RO** | `HKFONT01` CJK font bundle (auto-loaded in `413 ms`) |

> **4-Layer Hardware Enforcement**: (1) UEFI `loader/loader.c` (`nx_ufshc_scsi_ex` CDB `WRITE(10)` 0x2A absolute LBA check); (2) XNU `redwood_ufs.c` (rejects any `< 14 GiB` write window at handshake; `/dev/ufs_unixnu` returns `EROFS`); (3) XNU `redwood_ufshc.{h,c}` (pre-doorbell UCD verification restricting writes strictly to LUN 0 `[119152384, 120594176)`); (4) XNU `apfs_vfsops.c` (construction-time read-only VFS with no `dev.write`).

---

## 5. Deployment & Flashing Guide for RedMagic 10 Pro (`NX789J`)

All flashing commands below are **single-line, cross-platform commands** (work identically on Windows PowerShell / CMD, macOS, and Linux — **no hardcoded drive letters or machine-specific hashes**). Every host script auto-detects the connected ADB device (pass `--serial <ID>` or set `ADB_SERIAL` if multiple devices are attached).

> **What Release Provides vs. What You Build**:
> - **[GitHub Formal Release (`v58-wave40`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave40)** is the latest stable pre-built Release (`boot.img`, `vendor_boot.img`, and `hkfont01.bin`), saving you from compiling UEFI, XNU, GPU2, camera, and baseband stacks from scratch (earlier releases: [`v58-wave34`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave34), [`v24-all-r5-beta`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v24-all-r5-beta), [`trial-121`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/trial-121));
> - The **`7.72 GiB` APFS root filesystem (`system-full-t119.apfs`) is NOT hosted on GitHub Releases** — build it locally in Linux/WSL2 from your own legally obtained **`iPhone18,1_26.6.2_23G90_Restore.ipsw`** (Section 6) and place it into `./release/`.
> - **Upgrading from `v58-wave34` / `v24-all-r5-beta` / `trial-120` / `trial-121`**: `boot.img`, `hkfont01.bin`, and `system-full-t119.apfs` are unchanged; just download and extract `v58-wave40-boot-images.zip` and run Step 5 (preserving all `/private/var` data, iCloud/APNs credentials, and jailbreak packages).

### Step 0: Prerequisites

1. **Device (nubia RedMagic 10 Pro / `NX789J`)**:
   - Unlocked bootloader, booted into **Android 15 on Slot B (`_b`)** with working root (`adb shell su -c id` returns `uid=0(root)`);
   - USB debugging authorized, battery `≥ 40%`, connected via a reliable USB data cable.
2. **Host Machine (Windows / macOS / Linux)**:
   - Python `3.10+`, Android Platform-Tools (`adb` / `fastboot`), plus `pyserial` and `Pillow`:
     ```bash
     git clone https://github.com/GIT-LINCC/nx789j-hakios-ios26.git
     cd nx789j-hakios-ios26
     pip install pyserial Pillow
     ```

---

### Step 1: Download Release Boot/Font Assets & Place `system-full-t119.apfs`

Download all assets from **[Releases (`v58-wave40`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave40)** into `./release/`:

| Asset | Size | Purpose |
| :--- | :---: | :--- |
| `v58-wave40-boot-images.zip` | `52.25 MiB` | Contains `boot.img` (UEFI, `8cef9672...`), `vendor_boot.img` (`v58-wave40` unified full-platform release: Non-SEP iCloud & Standalone APNs + Wave 40 Live Stock HDR/5F-MFSR & thermal fix + Native App Store Auto-Decrypt + `RedwoodMetal_gpu35`/Turnip23 + Coolapk tearing & Live Photo green-screen fixes + 5G/VoLTE, `de81a630...`), and `payload.json` / `manifest.json` / `vendor_boot.json` |
| `hkfont01.bin` + `hkfont01.bin.sha256` | `73.00 MiB` | `HKFONT01` CJK font bundle (flashed at `unixnu @ 20 GiB`, byte-identical to `v58-wave34`/`v24-all-r5-beta`/`trial-120/121`) |
| `SHA256SUMS.txt` | `< 1 KiB` | Complete SHA-256 manifest for the Release assets above |

Download via `gh` CLI (or browser) and unpack the boot images into `./release/v58-wave40/`:

```bash
mkdir release
gh release download v58-wave40 -R GIT-LINCC/nx789j-hakios-ios26 -D ./release
python -m zipfile -e ./release/v58-wave40-boot-images.zip ./release/v58-wave40
```

Then build `system-full-t119.apfs` + `system-full-t119.apfs.sha256` locally from your own **`iPhone18,1_26.6.2_23G90_Restore.ipsw`** (Section 6) and place them into `./release/`.

---

### Step 2: Binary-Safe Golden Backup of Stock Slot A & Slot B (Mandatory)

With the phone booted into **Android `_b`**, run the built-in cross-platform backup script (avoids Windows PowerShell stdout redirection UTF-16 corruption):

```bash
adb devices
adb shell "getprop ro.product.model; getprop ro.boot.slot_suffix; su -c id"
python scripts/host/backup_stock_slots.py --out ./work/backup
```

This pulls `boot_a.img`, `vendor_boot_a.img`, `boot_b.img`, and `vendor_boot_b.img` into `./work/backup/`, verifies every file byte-for-byte against on-device `sha256sum`, and writes `./work/backup/sha256sums.json` as the golden Slot B baseline for all subsequent steps.

> **Absolute Hardware Redlines**:
> - **NEVER** write to **`LUN 5` (`/dev/block/sdf`: `modemst1`/`modemst2`/`fsg`/`fsc`/`ztecfg`)** — protects IMEI and RF calibration;
> - **NEVER** modify **`boot_b` / `vendor_boot_b`** — guarantees instant fallback to stock Android.

---

### Step 3: Create the `32 GiB` `unixnu` (`sda13`) Partition

Carve a 4096-byte-aligned `32.0 GiB` (`34,359,738,368 B`) partition named **`unixnu`** on LUN 0 from the tail of `userdata` (using **[skyward-nx789j](https://github.com/GIT-LINCC/skyward-nx789j)** Recovery or `sgdisk`) and verify its node and exact size in Android `_b`:

```bash
adb shell "su -c 'readlink -f /dev/block/by-name/unixnu; blockdev --getsize64 /dev/block/by-name/unixnu'"
# Expected:
# /dev/block/sda13
# 34359738368
```

> **LBA Check**: Pre-built `trial-120` binaries enforce the 4-layer hardware write lock against standard `unixnu` starting 4K LBA **`115,482,368`**. Check your starting LBA via `adb shell "su -c 'sgdisk --info=13 /dev/block/sda'"`. If your device's `unixnu` starts at a different LBA, update `ABS_WRITE_FIRST`/`ABS_WRITE_END` (`start_4k_lba + 3670016` / `+ 5111808`) in `loader/loader.c` and `patches/xnu-12377/added/bsd/dev/redwood_ufshc.h` and rebuild the loader & kernel per Section 6.

---

### Step 4: Flash `HKFONT01` CJK Fonts & `system-full-t119.apfs` System Image

Keep the device in **Android `_b`** and run:

```bash
# 1. Flash 73 MiB CJK font bundle to unixnu @ 20 GiB (first install only; hardware RO afterward)
python scripts/host/flash_hkfont01.py --image ./release/hkfont01.bin --dry-run
python scripts/host/flash_hkfont01.py --image ./release/hkfont01.bin --backup-dir ./work/backup
# Expected: HKFONT01_FLASH_VERIFIED_OK ... hfs14G=INTACT slot_b=INTACT

# 2. Offline validation of your locally built 7.720 GiB APFS system image (NXSB, < 13.80 GiB, full SHA-256)
#    (If your image is split into *.part01..NN, you can pass --parts-dir ./release instead of --image)
python scripts/host/flash_system_full_t119.py --image ./release/system-full-t119.apfs --dry-run

# 3. Stream in verified 512 MiB chunks into unixnu[0..7.720 GiB)
#    - Fresh install ([14 GiB] blank): pass --allow-blank-hfs
#    - Upgrade preserving existing [14 GiB] HFSX /private/var data: omit --allow-blank-hfs
python scripts/host/flash_system_full_t119.py --image ./release/system-full-t119.apfs --backup-dir ./work/backup --allow-blank-hfs
# Expected: SYSTEM_FULL_T119_FLASH_VERIFIED_OK ... hfs14G=INTACT hkfont01=INTACT slot_b=INTACT
```

---

### Step 5: Flash Slot A Boot Images & Single-Trial Cold Boot into iOS 26

```bash
python scripts/host/run_stage1_trial.py --trial-dir ./release/v58-wave40 --backup-dir ./work/backup --run-dir ./work/run-v58-wave40
```
> If Slot A already contains an earlier test build of `vendor_boot_a`, append `--allow-any-prior-a` (Slot B golden stock verification remains strictly enforced).

The script verifies Slot B against `./work/backup/`, writes `boot_a` + `vendor_boot_a` with full 96 MiB readback SHA-256 verification (skipping identical partitions), validates all 6 LUN GPT CRCs, arms `boot_a` for single-trial boot (`retries=1` so any failure automatically falls back to untouched **Android `_b`**), and reboots into iOS 26.

**First-Boot Behavior**:
- Reaches the iOS 26 Home Screen in `~35–45 s`. On first boot, `init` automatically formats `[14, 19.5 GiB)` as `5.5 GiB` **HFSX+Journal** and mounts `/private/var`; every subsequent cold boot mounts `/private/var` directly, preserving Wi-Fi, Bluetooth pairings, Photos, Sileo, and installed tweaks across reboots and future system upgrades.

---

### Step 6: Daily Dual-Boot Usage, High-Speed USB Tooling & Recovery

1. **Dual-CDC `hotd` (`22 MiB/s`, Auto-Detected Port)**:
   `hot.py` automatically locates the `VID_1209&PID_316E&MI_02` high-speed data port (or pass `--port <PORT>`):
   ```bash
   python scripts/host/hot.py ping
   python scripts/host/hot.py sysctl hw.nx789j_bt_stats
   python scripts/host/hot.py sysctl hw.nx789j_usbc_stats

   # Zero-Wi-Fi 22 MiB/s USB TCP/SSH tunnel (maps device OpenSSH :22 -> localhost:2222)
   python scripts/host/hot.py tunnel 2222 127.0.0.1:22
   ```
2. **Switching Between OSes**:
   - **Default Lossless Flow (`boot_b` untouched)**:
     - **iOS 26 → Android `_b`**: Send `SXNU1 REBOOT` over the console CDC port for a clean HFSX journal flush & reboot back to Slot B, or power-off/reboot to trigger single-trial Slot B fallback.
     - **Android `_b` → iOS 26**: Re-run Step 5 (`run_stage1_trial.py` skips identical images and re-arms Slot A single-trial boot).
   - **(Optional) Standalone On-Device 120 Hz Touch Dual-Boot Menu (Build From Your Own `boot_b.img`)**:
     If you want to choose **Android 15 / iOS 26.6.2 / Power Off / Other Modes (Recovery, Fastboot, EDL 9008, Reboot)** directly on-device without a PC, use the optional [`dualboot/`](dualboot/) module. Build a custom dual-boot image locally from **your own backed-up `./work/backup/boot_b.img`** (stock or Magisk/KernelSU-rooted; automatically preserves kernel `image_size`, ramdisk, and `AVB0`/`AVBf`), test risk-free on Slot A single-trial first, and optionally install to `boot_b` (verified 120 Hz hardware double-buffered UI, 250 Hz Goodix GT9916 live touch, offline USB charging passthrough, and GKI v4 Recovery passthrough). See **[docs/dualboot.md](docs/dualboot.md)** for full build, trial, rollback, and EDL rescue instructions.
3. **Troubleshooting & Lossless Recovery**:
   - **Boot Failure / Hang**: Force-reboot with the power key — single-trial GPT `retries=1` automatically returns to stock **Android `_b`**.
   - **One-Command Restore of Stock Slot A** (from Android `_b`):
     ```bash
     python scripts/host/run_stage1_trial.py --trial-dir ./release/trial-120 --backup-dir ./work/backup --run-dir ./work/restore --collect-only --restore-a
     ```
   - **Jailbreak Tweak Boot Loop (Safe Mode)**: Run `python scripts/host/hot.py run /var/jb/bin/sh -c "touch /var/jb/.tweaks_disabled"` followed by `python scripts/host/hot.py respring` to disable all `/var/jb` tweaks and remove the offending package in Sileo.

---

## 6. Building `system-full-t119.apfs` & Full Source Builds (Linux / WSL2)

Use **Linux / WSL2 (Ubuntu 24.04, `≥ 16 GB` RAM, `≥ 60 GB` free disk)**:

1. **Prepare Toolchain & Source Workspace**:
   ```bash
   export REPO="$PWD"
   export WORKDIR="$HOME/hakios-work"
   mkdir -p "$WORKDIR"

   # Toolchain: clang-24 (/opt/unixnu-linux Apple CLT shim), clang-18 + lld-link (UEFI),
   # rustc nightly + cargo (arm64e-apple-ios-pauth from patches/gpu2/arm64e-apple-ios-pauth.json), meson/ninja.
   # Clone upstream trees into $WORKDIR:
   # - https://github.com/UniXNU/uefi-sheng @ 66421cb        (+ patches/uefi-nx789j/)
   # - https://github.com/apple-oss-distributions/xnu @ 12377.121.6 (+ apple-oss-distributions/hfs @ 715.120.4)
   # - https://github.com/UniXNU/AdrenoMetal @ a4f768f6 + UniXNU/metal2vulkan @ 87a869f7 + Mesa Turnip @ 85fda3b
   # - https://github.com/superboyyy/hakios-arm64e-dada      (SM8750 sibling baseline: mkapfs.py / apfs-tool / unzbm.c / xnu-clang / codesign / userland)
   # - https://github.com/linux-apfs/apfsprogs               (apfsck image verification tool)
   # - https://github.com/UniXNU/UniXNU                      (vendor_boot packer module; set UNIXNU_SCRIPTS=/path/to/UniXNU/scripts)
   # - https://github.com/apple-auth/apple-auth @ v0.1.3 + https://github.com/Mbed-TLS/mbedtls @ v3.6.2 (only when rebuilding redwood_anisetted from source)
   # - AEA rootfs decryptor (e.g. https://github.com/blacktop/ipsw `ipsw extract --dmg fs` or `aea_decrypt`)
   # - Legally obtained iPhone 17 Pro (iPhone18,1) iOS 26.6.2 (23G90) IPSW (iPhone18,1_26.6.2_23G90_Restore.ipsw) & iPhoneOS SDK
   ```
2. **Build `system-full-t119.apfs` Only (to Pair with Release Boot Images)**:
   - Point the path constants (`BASE` / `IPSW` / `OUT_DIR`) at the top of `scripts/userland/build_jb_t114.py` and `scripts/userland/build_system_full_t119.py` to your `$WORKDIR` and `iPhone18,1_26.6.2_23G90_Restore.ipsw`, then run:
     ```bash
     python3 scripts/userland/build_jb_t114.py
     python3 scripts/userland/build_system_full_t119.py --local --workers 6
     ```
   - Copy the resulting `system-full-t119.apfs` and `system-full-t119.apfs.sha256` (verified by both `apfsck -cw` and `apfs-tool`) into `./release/` and continue from Section 5.
3. **(Optional) Full From-Source Rebuild of UEFI / XNU / GPU2 / `vendor_boot.img` (Including Latest `trial-121 → trial-129` Source Features)**:
   - **UEFI & Loader (14 GiB write lock)**: Apply `patches/uefi-nx789j/` + extract your own stock `.efi` drivers via the bundled `scripts/uefi/extract-uefi-drivers.py`, update script paths, then run `scripts/uefi/build_uefi_nx789j.sh`, `scripts/uefi/build_loader_nx789j.sh`, and `scripts/kernel/test_system_full_t119_host.py` (6/6 host gates).
   - **USB Dual-CDC + Wi-Fi (`ath12k`) + XNU `12377.121.6`**: Build static archives with `scripts/kernel/build_usbcdc_12377.py` and `scripts/kernel/build_ath12k_nx789j.sh`, apply `patches/xnu-12377/`, and build `mach.development.bcm2837`; optionally run the host ASan+UBSan suites (`test_gpu_reclaim_t125_host.py`, `test_cam_t126_host.py`, `test_power_ufs_t127_host.py`, `test_haptic_t128_host.py`, `test_fan_t129_host.py`).
   - **Adreno 830 GPU2 (`AdrenoMetal a4f768f6` M5/M6 + G2 Selective Flush)**: Build `libvulkan_freedreno_t120.dylib` using `scripts/gpu2/build_turnip_ios.sh`, `patches/gpu2/arm64e-apple-ios-pauth.json`, and `patches/gpu2/t120-turnip-host-selective.patch`, then run `scripts/gpu2/build_gpu_t125.py` for `RedwoodMetal_t125`.
   - **Pack `vendor_boot.img`**: Pack your built kernel & stage2 ramdisk into `vendor_boot.img` and validate via `run_stage1_trial.py` single-trial boot.
4. **(Optional) Build the On-Device Graphical Dual-Boot Image From Your Own `boot_b.img`**:
   - No stock Android kernel binary is redistributed; pass your own Step-2 backup `./work/backup/boot_b.img` (stock or rooted) so `BootShim.Dualboot` automatically adapts to your exact kernel `image_size`, ramdisk, and AVB layout:
     ```bash
     python3 dualboot/scripts/build_dualboot_boot_img.py \
       --stock-boot ./work/backup/boot_b.img \
       --uefi-dir "$WORKDIR/uefi-nx789j" \
       --mu-dir "$WORKDIR/mu_basecore-8f10084c" \
       --save-fd ./out/SILICIUM_UEFI_DUALBOOT.fd \
       --out ./out/dualboot_boot.img
     ```
   - After future Android OTAs or Magisk/KernelSU updates, repack in ~2 seconds with `--uefi-fd ./out/SILICIUM_UEFI_DUALBOOT.fd`. See [docs/dualboot.md](docs/dualboot.md) for safe Slot A trial, `boot_b` installation, one-command rollback, and EDL rescue.

---

## 7. Repository Layout & Documentation Index

| Path | Description |
| :--- | :--- |
| [docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md) & [scripts/fairplay/](scripts/fairplay/README.md) | **Complete Native Apple ID & App Store Auto-Decrypt Guide** and sanitized one-time personal `credential.bin` cross-machine extraction toolkit (`prepare_arm64e_relay.py`, `vm_catch_swap.py`, `probe_export.go`, `probe_arm64e_main.go`) |
| [docs/icloud_apns_guide.md](docs/icloud_apns_guide.md) & [scripts/apns/](scripts/apns/README.md) | **Complete Non-SEP Native iCloud Sync & Standalone APNs Porting Guide** and sanitized one-shot macOS `apns_identity.p12` minting toolkit (`macos_apns_mint.m`, `mint_macos_apns_identity.sh`, `macos_nac_relay.m`, `apns_courier_bridge.py`) |
| [docs/issue_tracker.md](docs/issue_tracker.md) | Complete engineering log (`trial-41` → `v58`), upstream absorption matrix, and closed milestones |
| [docs/scanout_sync_t121.md](docs/scanout_sync_t121.md) | `trial-121` scanout sync hardening, `MiniIOSurfaceSetKernelUse`, and B1-v2 full-screen corner fix |
| [docs/gpu_g2_t120.md](docs/gpu_g2_t120.md) | `trial-120` GPU G2 3-layer selective `RW_HOST` flush architecture & live 120 Hz benchmarks |
| [docs/gpu_g1_t117.md](docs/gpu_g1_t117.md) | Runtime v2 (`AdrenoMetal + metal2vulkan`) P1–P6 & 5-scene verification |
| [docs/system_full_t119.md](docs/system_full_t119.md) | `[0, 14 GiB)` near-unpruned stock system expansion, blacklist, and 14 GiB 4-layer write lock |
| [docs/hfs_s2_t117.md](docs/hfs_s2_t117.md) | Static XNU integration of `hfs-715.120.4` for native RW `5.5 GiB` HFSX+Journal `/private/var` |
| [docs/jailbreak_t114.md](docs/jailbreak_t114.md) | `/var/jb` rootless jailbreak (Procursus / Sileo / ElleKit / OpenSSH) & pure `arm64` PAC fix |
| [docs/btaudio_t118.md](docs/btaudio_t118.md) / [docs/b1_sileo_anim_t118.md](docs/b1_sileo_anim_t118.md) | Bluetooth headset `BTAudioHALPlugin` audio & app-launch `1.0×` EDR / `6pt` corner fixes |
| [docs/baseband_upstream_notes.md](docs/baseband_upstream_notes.md) | Deferred Step 42 cellular baseband (`Mav25` / `QcomBaseband` / SM8750 IPA v5.5) upstream survey & redlines |
| [docs/dualboot.md](docs/dualboot.md) & `dualboot/` | (Optional) 120 Hz touch Dual-Boot menu (`v8r3`, MD3 + monochrome titanium Apple Dark Glass), parameterized `BootShim`, and build/deploy/EDL toolchain from your own `boot_b.img` |
| `loader/` & `patches/uefi-nx789j/` | NX789J UEFI Loader (14 GiB hardware write lock, `PSCI_SYSTEM_OFF`, ZTE Memorydump clear) |
| `patches/xnu-12377/` & `usbcdc/` | XNU `12377.121.6` patches, added drivers (`hakios_*`, `redwood_*`, `hfs`, `apfs`, `RedwoodGPU`), and Dual-CDC USB stack |
| `patches/gpu2/` | Reproducible pure-LF patches for `AdrenoMetal`, `metal2vulkan`, and `Mesa Turnip` + plugin source |
| `userland/` | `init.c`, `var_store.c`, `hotd.c`, `font_load.c`, `pandora_sink.c`, `camera_isp.c`, `redwood_anisetted.mm`, `redwood_fpdec.c`, `inject_store26.m`, `inject_fp26.c`, `inject_tweaks_nx789j.c`, etc. |
| `scripts/host/` | Cross-platform backup & flashing tools: `backup_stock_slots.py`, `flash_hkfont01.py`, `flash_system_full_t119.py`, `run_stage1_trial.py`, `slot_retry.py`, `hot.py` |

---

## 8. License & Multi-License Boundaries

- **Original source code, patches, scripts, and documentation authored in this repository** are licensed under the **[Mozilla Public License 2.0 (MPL-2.0)](LICENSE)** (see [LICENSE](LICENSE)). `MPL-2.0` is a file-level weak copyleft license: modifications to original MPL-2.0 files must be shared under MPL-2.0 when distributed, while cleanly allowing linking and coexistence with files under other licenses.
- **Third-party and upstream-derived components** retain their original licenses and copyright notices:
  - Apple XNU & HFS derivatives under `patches/xnu-12377/` (e.g., `added/bsd/hfs/`): **`APSL-2.0`** (Apple Public Source License 2.0);
  - UniXNU / EDK2 UEFI derivatives under `patches/uefi-nx789j/` & `loader/`: **`BSD-2-Clause-Patent`** (font primitives in `dualboot/` derived from `Visor-BootManager`: **`BSD-2-Clause`**);
  - `usbcdc/`, `patches/xnu-12377/added/bsd/miscfs/apfs/libdeflate/`, and imported files carrying `SPDX-License-Identifier: MIT`: **`MIT`**;
  - Upstream graphics stack patches under `patches/gpu2/` (`AdrenoMetal`, `metal2vulkan`, `Mesa Turnip`) and external dependencies remain governed by their respective upstream licenses.

---

## 9. Upstream Acknowledgments

This project builds directly upon the open-source Apple-on-Snapdragon ecosystem:
- [UniXNU](https://github.com/UniXNU/UniXNU) / [UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng) / [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) / [metal2vulkan](https://github.com/UniXNU/metal2vulkan)
- [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada) (SM8750 sibling baseline) and [iola1999/hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel) / [hackios-xnu-userland](https://github.com/iola1999/hackios-xnu-userland) (SM8750 power/UFS/haptics/GPU reclaim upstream references)
- [IO-ZetZor/Visor-BootManager](https://github.com/IO-ZetZor/Visor-BootManager) (`BSD-2-Clause`, sub-pixel font primitives & JetBrains Mono glyphs used in the optional dual-boot menu)
- [DrWhax/unfairplay](https://github.com/DrWhax/unfairplay) (offline FairPlay `SC Info.sidb` personal credential recovery reference paired with `scripts/fairplay/`)
- `Mesa Turnip (Freedreno Gen8)`, `apple-oss-distributions/hfs`, `Procursus`, `ElleKit`, `Sileo`, and community contributors.
