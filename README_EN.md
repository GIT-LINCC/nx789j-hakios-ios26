# NX789J iOS 26 (`hakios` / `arm64e`) Dual-Boot Port

> **[English](README_EN.md) | [简体中文](README.md)** · **[GitHub Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases)**

Source code, kernel/UEFI/GPU/baseband/camera patches, and cross-platform flashing tools for running native **iOS 26.6.2 (`23G90`, `iPhone18,1`, XNU `12377.121.6`)** on the **nubia RedMagic 10 Pro (`NX789J`, Snapdragon 8 Elite / SM8750, Adreno 830)** in a lossless **Slot A (iOS 26) + Slot B (Stock Rooted Android 15 fallback)** dual-boot layout.

> **AI-Authored Notice**: Parts of the documentation and changelogs in this repository were written or organized with AI assistance. Some descriptions or metrics may sound overly optimistic or reflect narrow test conditions (for example, camera HDR/MFSR has mainly been checked on dark-room high-contrast desk scenes; outdoor backlit, extreme low-light, and portrait scenes still differ noticeably from the stock RedMagic camera). Treat actual on-device behavior as ground truth.

> **Scope & Safety Notice**: This Git repository contains source code, patches, scripts, and docs only. [Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases) ship lightweight pre-built boot images (`boot.img`, `vendor_boot.img`) and the CJK font bundle (`hkfont01.bin`), and **do not** host the `7.72 GiB` Apple IPSW-derived APFS rootfs (build it locally from your own IPSW). Flashing carries risk: always back up Slot A/B first and never write to `LUN 5 (sdf)`.

---

## 1. Status & Main Branch Progress (`main` & Latest Release: `v78`)

The latest pre-built Release is **[`v78`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v78)** (`2026-12-27`). Latest `main` branch breakthroughs (post-`v78`, buildable from source) and `v78` highlights:

- **100% Zero-VM Native iMessage (PQ3/Tetra E2EE Sync) & Native FaceTime Audio/Video (`main`)**:
  - **Native iMessage (Apple ID Email, `com.apple.madrid`)**: Extended `userland/redwood_nacd.mm` with `op="ids-validation"` (on-device Unicorn ARM64 W^X IDS `validation-data` signing) and added software compact EC-P256 (`SecKeyP256Private`), `IDSValidationQueue` bridging, `Mac14,2` metadata alignment, full 5-class `wantsBAASigning` opt-out (`FTIDSMessage`, `IDSProfileValidateInvitationContext`, `IDSProfileGetDefaultInvitationContext`, `IDSAuthenticateMessage`, `IDSAuthenticateUsersMessage`), plus non-SEP PQ3/Tetra `SecKeyCreateWithData` and `MessageProtection.__TEXT`-scoped `toid` synthesis in `userland/inject_store26.m` (`g_is_identityservicesd`). Live-verified on NX789J: `PQ3_TETRA_UNSEAL_PASS`, `registeredNGM: YES (v13)`, `IDSIDQuery(com.apple.madrid) = 1`, **real-time cross-device iMessage send/receive & sync**, zero crashes across `apsd`/`imagent`/`MessagesBlastDoorService`/`IMDPersistenceAgent`;
  - **Native FaceTime Bidirectional Audio/Video, VPVX Acoustic Echo Cancellation & Call History (`com.apple.ess` / `com.apple.private.ac` / `multi`, Waves 88–93)**:
    - Added `arm-io/isp` `camera-front = 1` and `/product/audio` `acoustic-id = 8021` in `loader/loader.c` (enabling stock V53AP `VoiceProcessor` `AID8021/VPVX`), with Apple production activation returning **`RESP st=0`** and issuing all FaceTime/iMessage certs;
    - **Bidirectional 1080p30 H.264 Video & Incoming Ringing**: Added `userland/inject_avc26.c` (`libredwood26_avc.dylib`, strictly scoped to `avconferenced`, opt-out `REDWOOD_AVC_FIX=0`) forcing standard ITU-T H.264 `VCEncoderUsage=0` and stripping Apple-AVE-proprietary `RVRA1/VRAE/CH1` & TX tokens from `FLS2` while `userland/iris_vt_encoder.c` registers canonical `com.apple.videotoolbox.videoencoder.{h264,hevc}` encoder IDs — eliminating `0 FPS` outbound drops (`-12902`), inbound smearing/datamoshing, and silent incoming calls;
    - **Speakerphone AEC & Acoustic Isolation**: Union-mounted stock `AID8021/AU/weights` (CPU `MIL2BNNS`, zero ANE required) in `userland/init.c`; calibrated voice-mode WCD9395+TXM mic gain by **`-33 dB`** in `hakios_dada_audio.c` (matching VPVX `ulpg=+30.0 dB` with zero Camera/Voice Memos regression), kept linear `VOICE_SPEAKER` downlink, and enabled **opposite-end bottom-only mono speakerphone** by default (`voice_spk_mono_bot=1`: mutes top speaker `0x34` 5 mm from `AMIC3` and drives bottom speaker `0x35` 163 mm away for **`-18.5 dB`** physical acoustic isolation with zero near-end voice loss), paired with the silicon-bracketed causal VPVX sync sweet spot `LATENCY_SPK_DEV_NORMAL = 2640` (`time_delta = 43.0 ms`) in `userland/audio_plugin.c` — delivering **`31.93 dB`** full-volume VPIO ERLE and eliminating far-end/click echo in separated-room calls (close-proximity dual-device tuning tracked under `P3-8f`);
    - **Call History Persistence (Wave 93)**: Removed `com.apple.CallHistorySyncHelper` from `XPC_SINK_WAVE30_IMMEDIATE_SERVICES` (and locked it in `XPC_SINK_FORBIDDEN_EXACT`) and restored a sanitized on-demand 23G90 `com.apple.CallHistorySyncHelper.plist` (`RunAtLoad=False / KeepAlive=False`, `.aps`/`pairedsync`/`LaunchEvents` stripped, Jetsam `48/32 MiB`), automatically creating `/private/var/mobile/Library/CallHistoryDB/CallHistory.storedata` (`DatabaseVersionPerm = 43`, 8 SQLite tables, 0 crashes) for persistent FaceTime & Phone Recents;
  - **Third-Party Neural IME Stability Fix (Wave 94)**: Live kernel/RunningBoard logs proved WeType (`wxkb_plugin`) loads local TFLite neural models & dictionaries and spikes to `264–265 MB` within 2–3 s of typing, hitting `ActiveHard 256 MiB` Jetsam SIGKILL and the 32-thread watermark (causing spontaneous fallback to the stock keyboard); raised `Extension.Override["com.apple.keyboard-service"]` in `sysopt_rootfs_patch.py` to **`ActiveHard 512 / InactiveHard 384 / ThreadLimit 64`** (after ruling out NativeMetal `+1.90 MiB` and HFS `mmap` `+0.11 MiB` overhead);
  - **SIM Phone Number PNR (`P3-8c` pending)**: Defaults to stock Apple `Preflight` passthrough (zero background retry loops / zero unintended international SMS, opt-in debug override via `/private/var/hakios_sapd/ids_pnr_mode.txt`); China Unicom `46001` TS.43 `SMSLess` returns `6002 STATUS_DISALLOWED_ACTION`, `id-preflight` rejects `Mac14,2` with `st=6001`, and direct VoLTE IMS `+44` SMS receives `RP-ACK` with no `REG-RESP` return (tracked in **[docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)** & **[docs/stock_parity_roadmap.md](docs/stock_parity_roadmap.md)**).

- **Painless Multi-Region App Store Hot-Switcher (`RedwoodStoreSwitch.app` + CLI) & Native iOS `fast` Auth Root Fix (`main`)**:
  - Added a native on-device UIKit app `RedwoodStoreSwitch.app` ("商店分身", deployed via `/redwood/bin/redwood_store_switch install-app` into `/var/jb/Applications`) and companion CLI `/redwood/bin/redwood_store_switch` (`userland/store_switch/`, zero `PrivateFrameworks` static links), strictly scoped to production `com.apple.account.iTunesStore` accounts — **never touches primary iCloud (`AppleAccount`), AuthKit (`idms`), device ADI `profile.bin`, or `apns_identity.p12`**, with zero background polling or keepalive switching;
  - Paired with a fail-closed 10 s single-UUID safe-park guard in `accountsd` (`park_guard.json` + live PID `.hook_ready` check + `AMSAccountNotificationPlugin` / `AMSLogoutTask` hooks) that preserves inactive accounts' Keychain `secureToken` and isolated `AMSCookieDatabase` across switches and new-region sign-ins, keeping multiple regions (23 official Apple Storefront IDs including CN/US/TR/TW/HK/JP) simultaneously `auth=1 tok=1 ck=1` for passwordless 1-tap switching, with Home Screen Quick-Flip mode, SpringBoard long-press Quick Actions, and automatic foreground-resume refresh;
  - Upgraded both `appstored` and `redwood_anisetted` FairPlay auto-enrollment to **per-DSID gating** (replacing the global `.rw_fpdec_armed` gate with an 8-slot in-process `g_fp_enroll_done_dsids` latch plus authoritative per-DSID checks in `redwood_anisetted`) so multi-region apps coexist natively and every new region auto-enrolls its own `/private/var/hakios/fairplay/<user8>_<key8>.cred` for `/dev/hakios_fp` in-kernel page decryption;
  - **Restored default native iOS `/auth/v1/native/fast` (zero `dt:1`) & split `cb_skip` anti-storm guard**: eliminated the 3 cascading regressions introduced by macOS `mac-fast` / `(dt:1)` affecting both single-account and multi-region users (`appstored` `"Fairplay 故障"` Code=305, `accountsd` receiving `mz_at0_fr` instead of refreshing iOS `mz_at0-<pod>` causing `MZBuy failureType=2071` re-auth loops, and `,13 <-> ,29` storefront reloads); `dt:1` is now strictly limited to explicit opt-in `mac-fast` in `accountsd` only, interactive password entries bypass local silent-PET burst cooldowns while server `429 / Retry-After` cooldowns remain unconditionally enforced, and `-[ACAccount ams_setStorefront:forMediaType:]` (`rw_store_normalize_ios_storefront`) remains as a defensive safety net (full guide & architecture pitfall checklist in **[docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md)**).

- **Cold-Boot `AKUnderlyingADIErrors -45017 -> AKAnisetteError -8025/-8001 -> -7018` ("Update Apple Account Settings") Root Fix (`main`)**:
  - Set `RunAtLoad=true` in `userland/com.redwood.anisetted.plist` (preserving silent exit-0 opt-in when `/private/var/hakios_sapd/anisette_url.txt` is absent) so `redwood_anisetted` listens before `akd`/`accountsd`/`cloudd` start; raised `listen` backlog to `64` and offloaded `/v1/fairplay/{scan,decrypt,auto_enroll}` and `/reprovision` onto bounded worker threads (max 8) so long tasks never block Anisette or `/login_code`;
  - Added a direct POSIX loopback HTTP/1.1 client for `127.0.0.1:6969` in `userland/inject_store26.m` (bypassing CFNetwork/NWPath `-1009` and system proxies), tuned loopback retry/backoff with a 25 s last-good snapshot fallback, blocked all hardware `AKADIProxy` fallbacks whenever Anisette is configured (returning transient `NSURLErrorDomain -1004` instead of permanent `-45017`), and hooked all 6 remaining 23G90 `akd` internal `AKNativeAnisetteService` / `AKAnisetteProvisioningService` entry points; full cold-boot audit of **320,333 unified log records** on NX789J confirmed **`-45017 = 0`, `-8001/-8025 = 0`, `-7018 = 0`, `:6969 Connection refused = 0`**, with zero new `RenewCredentials` in `CoreFollowUp/items.db` (see **[docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)**).

- **First-in-Class Clean-Room Non-SEP Self-2FA Trusted Device (`main` / `f153b34`)**:
  - Solves the long-standing non-SEP limitation where Apple ID 2FA `ADIGenerateOTPCode` fails with `-45017 -> AKAnisetteError -8004` (forcing prior ports to silently drop `cmd=100` push alerts): implements the clean-room deterministic derivation `code = be64(SHA-1(otp16 || mid60)[0..7]) % 1_000_000` in `userland/redwood_anisetted.mm` using self-contained RFC 3174 SHA-1 (**zero Apple binaries, zero CPU emulation**), exposing loopback-only `GET 127.0.0.1:6969/login_code` (`POST` → `405`, `Cache-Control: no-store`, immediate stack wipe, zero code logging, `"login_code":true` in `/health`);
  - Hooks `akd`'s unified entrypoint `+[AKAppleIDCodeGenerator generateLoginCode:]` in `userland/inject_store26.m` and enables APNs `command == 100` (`AKPushMessageCommandShowLoginCode`) by default (emergency kill-switch: `/private/var/hakios_sapd/disable_self_2fa`), working identically across both Mac ADI and native iOS ADI;
  - **Live-verified against Apple's production `account.apple.com` web sign-in**: Settings → Two-Factor Authentication lists the device as a trusted device capable of receiving Apple Account verification codes, web sign-in triggers the native Allow/Don't Allow map alert with a 6-digit code, and **Apple's production servers accepted the generated code** (full algorithm, hook anchor & porting guide in **[docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)**).

- **`apple-auth v0.1.6` Native iOS ADI, Full Sync/CDP Daemon Identity Alignment & "iPhone is not Activated" Guard (`main` / `3f05fa1` + `0bebe78`)**:
  - Rebased `patches/apple-auth-store-v1-md.patch` onto **`apple-auth v0.1.6`** and added native **iOS soft ADI (`platform=3`, `<iPhone18,2> <iPhone OS;26.6.2;23G90>`, `X-Apple-I-Locale`, synthetic 10-char serial, Base64 `X-Apple-I-MD-LU`)** in `redwood_anisetted.mm`, with lossless auto-detection of existing persisted Mac `profile.bin` (`/private/var/hakios_sapd/adi_platform.txt` and `/reprovision?platform=iphone|mac` override);
  - Extended strict HTTPS `*.icloud.com` identity alignment and BAA opt-out across all 15 sync/CDP daemons (adding `bird`/`cloudphotod`/`syncdefaultsd`/`dataaccessd`/`calaccessd`/`ProtectedCloudKeySyncing`/`cdpd`/`icloudmailagent` with `dyld` late-image hook registration), tightened `CDPDFollowUpController -postFollowUpItem:error:` guard, and fixed `C2RequestOptions -copyAndDecorateRequest:` ARC `ns_returns_retained` ABI, eliminating spurious "Update Apple Account Settings" and intermittent re-auth popups;
  - Hooked `-[SBTelephonyManager _provisioningUpdateWithStatus:slot:]` in `libredwood26_t112.dylib` (`scripts/userland/build_inject26_t112.py`, opt-out `RW_SB_PROV_GUARD=0`) to cleanly suppress carrier OTA "iPhone is not Activated" (`SBActivationFailedAlertItem`) alerts with zero impact on SIM/5G/VoLTE/SMS.

- **`NativeMetal A830` Native GPU Driver Default-ON & Zero-Defect Visual Parity (`main` / `16adafe` + `1af2863`, P2-7h / P2-7i)**:
  - Built pure `AIR -> NIR -> IR3 -> PM4` `libNativeMetalA830.dylib` from upstream `UniXNU/NativeMetal` + Mesa (zero Vulkan / Turnip / LLVM / PrivateFrameworks links, zero kernel ABI changes) and switched `RedwoodMetal_gpu67` to **NativeMetal A830 default-ON** across all processes (retaining full zero-reflash `Turnip gpu42` fallback via `NX_GPU_BACKEND=m2v` / `nativemetal=0` / `nx_nativemetal.conf`);
  - Resolved Adreno 830 L1 preemption faults (`pre_flt=0`, `ring_flushes=0` across 1.55M commits), A8XX binning violations in `ib_writer.cpp` + erratum `QCTDD10982019`, implemented lock-free `wait_fence_redwood_raw` eliminating 20–140 ms P99 spikes, fixed RE4 A8XX VS dual-wave hair stretching, added generalized pure-GPU 2-plane YCbCr CSC (204/204 ASan/UBSan) + PR #146 linear sub-rect copies + XR10 carrier, and restored iOS 26.6.2 OpenGL ES `GLIR` (`/usr/lib/libLLVM.dylib` + `yInvert` + `swizzleKey`);
  - **Live-verified on NX789J surpassing the Turnip baseline**: `Redwood3DBench` reached **`339.5–347.0 FPS` (`p99` dropped from `140.2 ms` to `3.89–4.12 ms`, -97%)**, 120 Hz desktop `>18 ms` drops fell **-78.1%**; Wuthering Waves warm PSO warmup dropped to **`16.06 s`** (beating Turnip `18.39 s`) with **`2,332 MB`** footprint (**`-2.56 GB`** vs Turnip), **`86.6 FPS`** login / **`60–62 FPS`** open world; Resident Evil 4 runs **`31–34 FPS`** cleanly; across 12 apps & 3A games (Bilibili **`60–64 FPS`** full-color video & danmaku, Coolapk **`108 FPS`** video & HDR/6-photo grids, Apple Maps roads/glyphs, Camera **`32 FPS`** clean, XiaoHeiHe `114 FPS`, Subway Surfers `114–120 FPS`), texture failures dropped **`233 -> 0`** with zero black frames (`blk=0`; full details in [docs/stock_parity_roadmap.md](docs/stock_parity_roadmap.md)).

- **AAA 3D Game Thermal Pacing & Zero-Rollover Shader Cache, System Compositor Lightweight Cache Isolation, DWC3 USB Self-Heal Deadlock Fix, Dark-Wake Touch & UFS 4.0 Link Degradation Fixes (Wave-67 – Wave-74c, `v78`)**:
  - **Heavy 3D Game Thermal Pacing (Wave-73), Zero-Wipe/Zero-Rollover AAA Shader Cache & Legacy AIR Parity (Wave-74 / Wave-74c, `RedwoodMetal_gpu66`) & Latent Coupling Audit (P2-7d)**: Added full-band frame-headroom GPU pacing (30/60/90/120 FPS with 20 ms instant unlock), on-demand DDR peak back-off, and earlier smooth thermal stepping in `hakios_dada_cpu.c` (`hw.nx789j_game_pace`), dropping 60 FPS Wuthering Waves (`62.6 FPS`) battery peak from **`46.0°C` (cliff throttling) to `43.0°C` (steady `660 MHz` sweet spot)**; upgraded `RedwoodMetal_gpu66` (preserving `Runtime ID = g63-b7f25b7df24e`) with 3-scope `VkPipelineCache` isolation (`daemon 2.8M / app 207K / game 415M`), configurable HeavyGame `VkPipelineCache` cap raised to **`1024 MiB`**, uniform shared-dir `M2V_SHADER_CACHE_MB = 2048 MiB` (`1024 MiB/gen`, fitting WuWa's `685 MiB` working set in a single generation and eliminating the 2× self-wipe rollovers & `flock` promotion serialization seen at `768 MiB`), `3072 MiB` shared Disk-LRU floor skipping live `gN/`, and `MESA_SHADER_CACHE_MAX_SIZE = 1024M` — cutting Wuthering Waves 19,799-PSO startup warmup from **`95–140 s`** (and `51.46 s` in initial Wave-74) down to **`33.08 s`** (consolidation) and **`18.39 s`** (`1,077 PSO/s`, **0 rollovers, 0 B written**, steady total cache `1,462 MiB`); also ported 4 upstream legacy AIR 2.0–2.3 fixes (`083f9e71`/`8ce2552b`/`973816a1`/`dc321365`), fixed Wave-62 fast-charge `38°C` false bypass trigger, tuned `V53.plist` `InactiveSoft=384 MiB`, and expanded static Unity/UE HeavyGame detection;
  - **DWC3 USB Self-Heal Deadlock Root Fix (Wave-74b)**: Aligned `Dwc3.c` / `QcomXnuUsbDebug.c` with Synopsys DWC3 specs and mainline Linux to eliminate the `phase=6 / err=11 / cr=-3` silent disconnect deadlock (wake USB2/PIPE3 PHYs first, mask `ULSTCHNGREQ` on `DCTL` writes, drain `GEVNTCOUNT` while polling `DSTS.DEVCTRLHLT`, full `dwc3_stop` EP0 halt, `DWC3_INIT_FLAG_FORCE_RECOVER` `SETSTALL+CSFTRST` on recovery path, and cross-CPU atomic stats snapshot); live-verified 3 consecutive `hw.nx789j_usb_recover=1` stress cycles at **`rec=3/3/0`** (`131.5 ms`, auto-restoring all 5 Windows interfaces in `3.5–3.9 s` with zero Code 43);
  - **Daemon `VkPipelineCache` Isolation, Core-UI Primelist Slimming & Automatic Stale-Cache GC (Wave-72, `RedwoodMetal_gpu65`)**: Added `M2V_PIPELINE_CACHE_SCOPE=daemon` in `metal2vulkan-runtime/src/cache.rs` + `g1-RedwoodMetalPlugin.mm` (kill-switch `m2v-daemon-pcache=0`) so `backboardd`/`SpringBoard`/`redwood-metal-primer` use an isolated `840–921 KiB` `pipelines-daemon-*` blob instead of deserializing heavy 3D games' `70–109 MiB` `VkPipelineCache`, while preserving `Runtime ID = g63-b7f25b7df24e` unchanged (100% warm game shader caches, zero recompilation); slimmed embedded `__primelist` from 129 bloated libraries (Watch/Fitness+/75 MiB `MPSNDArray`, `1,387.9 s` / 23.1 min cold prime) down to 28 curated core UI libraries (22 live matches, `stat-failed=0`, `5 ms` warm sweep, `4.59 s` cold `VkPipeline` generation); added `reapStaleRuntimeCaches()` in `RedwoodDiskCacheLRU.h` (kill-switch `gpu-cache-gc=0`) to automatically reap orphaned historical `runtime-*` dirs, stale `pipelines-<pid>.log`, and compact append-only `prime-*` state files (`20.4 MiB → 1.22 MiB`). Live-verified on NX789J: automatically reclaimed **`~266 MiB`** of dead cache on boot and slashed **`backboardd` RSS from `339.8 MiB` to `90.1 MiB` (-249.7 MiB / -73.5%)**, staying at `~130 MiB` even during active Wuthering Waves gameplay (`109 MiB` game cache) with `0` crashes;
  - **UFS 4.0 Active-Link Clock-Scale Guard & Read-Only UniPro `DME_GET` Telemetry (Wave-71)**: Eliminated silent long-uptime UFS throughput collapses (down to `~608 kB/s` across both `ufs_native=1` and UEFI `ufs_native=0` after 1,400+ dark cycles) caused by toggling GCC UFS RCGs (`403↔201.5 MHz`) and `CX/MX` (`NOM↔SVS`) while the HS-G5 link stayed active (`ah8_en=0`, violating upstream Linux `ufs-qcom.c` Hibern8 + `DME_VS_CORE_CLK_CTRL=0x1930000` / `PA_VS_CORE_CLK_40NS=0x10` timer sync). Wave-71 sets `ufs_scale` default to `0` with a fail-closed Hibern8 gate (matching upstream `iola1999` while keeping `ufs_power=1` dynamic RPMh BCM bandwidth gating active), adds live hardware RCG readback + `slow_r` slow-read counters, and exposes read-only `hw.nx789j_ufs_link` (`DME_GET` with W1C `IS.UCCS` bit 10 only). Live-verified past the 60 s boot grace across dark-idle soak + 5 lock/wake cycles: link remains locked at **HS-G5 Series-B × 2 lanes** (`tx_g=5 rx_g=5 pwr=0x11`, `scale_dn=0`), raw reads restored to **611–654 MB/s** (**>1,000×** recovery), writes **799–906 MB/s**, `0` I/O errors;
  - **Edge-Touch-Across-Lock Wake Stall / Respring Root Fix & Shared Disk-LRU Floor (Wave-70, `RedwoodMetal_gpu64`)**: Added pre-lock active-contact clean release in `redwood_input.c` + `hakios_dada_dpu.c` (emitting `REDWOOD_TOUCH_UP` on bright Power press to clear `touch_hb_mask` before `performSleep`, with a `16 ms` drain guard for synthetic fast clicks and exemptions for screenshot combos, long-press Power `>550 ms`, and double-click cancel), a `650 ms` fade-out grace window, and dark-screen edge-palm (`<5%`/`>95%` width) rejection (`hw.nx789j_touch_guard` telemetry, `touch_lock_guard=0` rollback); stopped dark 125 Hz stationary keepalive and capped dark palm sleep deferral at `300 ms` in `hakios_nx789j_touch.c`; enforced a `1024 MiB (m2v) / 768M (mesa)` floor on the shared `/private/var/mobile/Library/Caches/RedwoodMetal` directory in `RedwoodMetal_gpu64` so `AppMedium` (`192M`) and `Daemon` (`384M`) processes never evict heavy 3D game PSO caches. Live-verified on NX789J: edge-finger-across-lock wake went from **0/1 deterministic wedge** to **10/10 consecutive instant wakes** (`TouchSuppression=0`, `backlight dim/off=0`, `dark_wake_wd recoveries=0`, GT9916 25/25 AVDD sleep / 64–66 ms wake, `AlipayWallet` kept 652 MiB shared `m2v` intact);
  - **`RedwoodMetal_gpu64` (incl. `gpu63`) + `Turnip gpu42` Pipeline Speedup & Memory Slimming (Wave-68r4 + Wave-69 + Wave-70)**: Implemented zero-copy read-only POSIX `mmap` + `MADV_DONTNEED` for `.metallib` loading across `NativeBridgeMetalFrontend.mm` and `metal2vulkan` (cutting Wuthering Waves `MALLOC_LARGE` from `4,001 MB` to `23 MB`) and ported upstream 5-operand `llvm.memset/memcpy/memmove` upgrades; added a bounded 4-thread async pipeline compiler pool (`NBAsyncPipelinePool`, 4 MiB pthread stack avoiding iOS GCD stack overflows, immediate `[d copy]` snapshots, per-job `@autoreleasepool`), O(log N) sorted `Library::function` lookup, immediate `vk::ShaderModule` SPIR-V pruning after `RenderCompiled::finish()`, and raised HeavyGame cache budgets (`m2v 768M / disk LRU 1024M / mesa 768M`). Live-verified on Wuthering Waves v4.0.1 (19,799 PSOs): precompile time dropped from **`655.71 s` to `111.33 s` (5.89× faster)**, compile-time FPS rose from **`2.9–5.0` to `17.9–18.6 FPS`**, post-compile `MALLOC_SMALL` fell from **`2,337 MB` to `1,065 MB` (-1.27 GB)**, total footprint dropped from **`3,484 MB` to `2,147 MB`**, and peak battery dropped from **`44.0°C` (tier-4 throttling) to `38.0°C` (zero throttling)**;
  - **Graphics Ledger Accounting, Full 8 GiB Compressor Pool & Anti-Respring OOM Guard (Wave-67 + Wave-68)**: Added `kIOMemoryPurgeable` + `kIOMemoryLedgerTagGraphics` per-process BO accounting and lock-safe reclaim in `RedwoodGPU`, removed the legacy `vm_compression_limit=262144` cap to restore the full 8 GiB compressor pool, aligned `DEVELOPMENT` `proc_memstat_skip()` with Apple `RELEASE` behavior, suppressed `>=1 GiB` corpses, and added Band 100→140 post-kill settle buffering to prevent OOM cascades into `SpringBoard`/`backboardd`;
  - **Two-Phase DWC3 USB Self-Heal (Wave-68)**: Added a 4 s enumeration stall watchdog and `hw.nx789j_usb_recover` two-phase soft-disconnect/reset recovery (`120 ms` quiet `DCTL.RUN_STOP=0` → `CSFTRST` preserving SMMU bypass → COM7/NCM/MTP wake, immune to wall chargers/OTG), eliminating Windows "Unknown USB Device (Code 43)" lockups;
  - **RE Engine Timebase Compatibility (`e28ebdd`)**: Added per-process `52/1` `mach_timebase_info` compatibility fixing 19.2 MHz 32-bit timer overflow cutscene stutter and freezes in Resident Evil 4.

- **Full-Platform Stock Parity Upgrades (Wave-60 – Wave-66, `v78`; see [docs/stock_parity_roadmap.md](docs/stock_parity_roadmap.md))**:
  - **Wi-Fi 7 Datapath Overhaul (Wave-60/60b)**: Ported upstream `UniXNU/Ath12kWifi` 4096/2048 RXDMA rings, 12288 `rx_desc`, 2048-slot O(1) `sk_buff` pool, and inline non-EAPOL fastpath with default RX+TX hardware checksum offload; 6 s LAN benchmark averages `23.60 MB/s` (peak `27.04 MB/s`) with `+0` OOO / `+0` retransmits / `+0` SW checksums, dropping download CPU from `95% @ 1.36 GHz / 86.4°C` to `0% @ 384 MHz / 37.0°C`;
  - **SM8750 UFSHCI 4.0 Native 31-Slot Concurrent I/O (Wave-61)**: Enabled native UFSHCI 4.0 concurrency with a 16-slot fair write cap (reserving `>=15` slots for UI/APFS reads while preserving the 4-layer `unixnu_var` write fence and LUN 4/5 RO lock), achieving **`1.4 GB/s`** 512 MiB `fsync`, **`2.89 GB/s`** 4-thread writes, and cutting write wait from `46.1 s` to `0.19 ms`; tuned `V53.plist` budgets (`gamepolicyd` crashes `102/day -> 0`);
  - **2S PD/PPS Thermal Curves, Charge Limit & RedMagic Bypass Charging (Wave-62)**: Aligned stock `qti_battery_charger.ko` 20-step thermal FCC curves, screen-on sync, charge health cap (`hw.nx789j_chg_limit_soc`), and auto gaming bypass charging (`hw.nx789j_chg_bypass=2`, with 20% floor hysteresis and unconditional shutdown restore, `wr_err=0`);
  - **Dual 1115K SmartPA Acoustic Parity & Adaptive Low-Latency Game Audio (Wave-63)**: Matched symmetric dual-speaker gain (`32768/32768`), 120 Hz protective HPF, `+9 dB` loudness recovery, landscape stereo flip, and auto `40–60 ms` low-latency game audio (zero underruns/clipping);
  - **AW86927 Haptics Boost, VBAT Compensation & CoreHaptics Sharpness (Wave-64)**: Aligned `f0 = 169.3 Hz`, short-tap Boost (`0xC8`) vs long-loop Bypass (`0x48`), idle 10-bit hardware VBAT ADC compensation, and 4-tier sharpness-aware waveforms;
  - **RM692H5 Dynamic Refresh Drop, Outdoor HBM & Smooth Dimming/ACL (Wave-65/65b)**: Flicker-free command-mode static refresh drop (`120 -> 60 -> 30 Hz`, `<1 us` touch snap back to 120 Hz, immune to `FPSMeter` overlays), DDIC smooth dimming `0x53=0x28`, low-light `DBV 4..96`, OLED ACL, outdoor `4064 DBV` HBM overdrive, and live `60/90/120 Hz` switching;
  - **6-Tier Smooth Gaming Thermal Slew & Background Prime Isolation (Wave-66 / Wave-69)**: Matched stock `thermal-engine.conf` 6-tier smooth steps with a 500 ms `±1 OPP` slew glider, dark-screen gaming cap, Smart Auto fan anti-thrash hold, and idle/desktop/dark `pri <= 20` Prime isolation (allowing `UT 11..20` during active bright GPU/compute bursts while keeping `BG <= 10` isolated).

- **100% Zero-VM Apple ID / App Store / iCloud / Standalone APNs Milestone (`v78`)**:
  - **Phase A (Zero-VM Pure-C++20 FairPlay Credential Enrollment)**: Embedded a clean-room C++20 machine-authorization & key-extraction engine inside `redwood_anisetted` (`userland/redwood_fp_enroll.{h,cpp}` + `userland/redwood_fp_enroll_assets.h`, only 3,377 B of constant tables + MbedTLS, zero Apple binaries, zero CPU emulation; algorithm/tables adapted from [hyperion-cs/appleseum](https://github.com/hyperion-cs/appleseum) Apache-2.0). On the first App Store download without a credential, `appstored` asynchronously triggers `POST /v1/fairplay/auto_enroll` to run `commerce/machine/authorize`, unwrap `keybag` / `SC Info.sidb`, write `/private/var/hakios/fairplay/<user8>_<key8>.cred` (`0600`, with 5-computer slot limit protection), and arm XNU `/dev/hakios_fp` on-demand page decryption (preserving stock `cryptid=1` ciphertext and Apple CMS signatures). Live-verified on NX789J: the zero-VM generated `.cred` matches the prior Intel macOS VM 4-HWBP extraction **100% byte-for-byte** (`reg=109` slices, `dec=5,756` pages, `err=0`).
  - **Phase B (Pure-`arm64` Zero-VM On-Device NAC Daemon + Clean Settings Sign-Out)**: Added standalone pure-`arm64` (non-PAC) `userland/redwood_nacd.mm` + `com.redwood.nacd.plist` (adapted from [tiann/iauth](https://github.com/tiann/iauth) GPL-3.0-or-later, linking [WindySha/iOSStore](https://github.com/WindySha/iOSStore) MIT + Unicorn 2.1.1 strict-W^X GPL-2.0-or-later, zero Apple binaries in repo/image). Extracts & SHA-256-verifies `AppleAccount_26A434` once on demand via Apple CDN HTTP Range, auto-manages `0644 root:wheel` `nac_signer.conf`, and tears down Unicorn's 32 MiB JIT buffer after 180 s idle. Paired with `AppleAccountUI`/`IDS` late-load hooks, clean Settings Sign-Out + narrow `accountsd` `ACDAccountNotifier` override (leaving `bird` FPFS untouched), and 5 s `IDSSignInController` guard in `inject_store26.m`, **live-verified zero-VM full Sign-Out (`ok=1`) → Sign-In (`signin/v2/login HTTP 200`, `nas=1`) → iCloud Storage/CloudKit sync end-to-end on NX789J**.
  - **Phase C (Zero-VM On-Device Standalone APNs Auto-Provisioning — Last macOS VM Dependency Eliminated)**: Added zero-touch on-device APNs certificate provisioning and automatic 30-day renewal inside `redwood_nacd` (`v1.1.0`) + pure-C++20 [`userland/rw_apns_crypto.h`](userland/rw_apns_crypto.h). When `apns_identity.p12` is missing or nearing expiry, `redwood_nacd` extracts & SHA-256-verifies `macOS 27.0.1 (26A434) apsd` once on demand via Apple CDN HTTP Range (`~17.6 MB`, zero Apple binaries in Git/image), invokes its embedded FairPlay signer in an ephemeral Unicorn ARM64 W^X instance to mint a fresh 1-year **`Apple iPhone Device CA`** Push certificate for a locally generated RSA-1024 keypair from `albert.apple.com`, encodes a `SecPKCS12Import`-verified RFC 7292 `PBE-SHA1-3DES + SHA-1 MAC` PKCS#12 in pure C++20, atomically installs it (`0600 mobile:mobile`), tears down Unicorn immediately, and restarts `apsd` (also exposes `GET /v1/apns/status`, `POST /v1/apns/mint`, and `--mint-apns` / `--apns-status`). **Live-verified on NX789J cold boot with no prior `.p12`**: auto-minted in **15 s** (`1,804 B`, `days=365`), native `apsd` completed full production TLS handshake **5.4 s** later (`ESTABLISHED`), receiving `SystemToken` + Per-App tokens and registering 43 production topics with 0 crashes and `0.0%` idle CPU.
  - Full guides, architecture diagrams, and cross-port checklists in **[docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md)** and **[docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)**; reproducible dependency build script in [`scripts/userland/build_nacd_deps.sh`](scripts/userland/build_nacd_deps.sh).

- **Route A+B Dynamic Partition Sizing, Lossless Expansion & Landscape Control/Notification Center Fix (`v78`)**:
  - **Route A+B Dynamic Partition Support (256 GB / 512 GB / 1 TB, Zero Rebuild, Zero Wasted Space)**: Removed the 512 GB / 32 GiB hardcoded LBA & unique-GUID lock across `loader/loader.c`, `redwood_ufs.c`, `redwood_ufshc.{h,c}`, and `userland/init.c` while keeping strict GPT CRC, `> userdata_last`, zero-overlap, `>= 4,350,760`, and LUN 5 isolation guards — **Route A (dual-partition)** supports `14 GiB` RO `unixnu` + custom `4–512 GiB` `unixnu_var` (100% compatible with legacy `32 GiB + N GiB`); **Route B (single-partition)** supports carving a single custom `18–526 GiB` `unixnu` (`[0, 14 GiB)` locked RO APFS, `[14 GiB, end)` automatically formatted as `/private/var`);
  - On mounting an existing smaller HFSX volume, `init` automatically invokes `HFSIOC_RESIZE_VOLUME` (`hfs_extendfs`) online (live-verified `18 GiB -> 96 GiB` in 232 ms with **31.4 GB written / 35 GiB used**, 0 errors, preserving all apps/photos/iCloud/jailbreak data); see **[docs/storage_expand_unixnu_var.md](docs/storage_expand_unixnu_var.md)** and [`scripts/host/nx789j_f2fs_resize.c`](scripts/host/nx789j_f2fs_resize.c);
  - **Landscape Control Center & Notification Center Black-Band / Liquid Glass Fix**: Restored `caenv=CA_DISABLE_FILTER_MERGING=1` and disabled default `m2v-dyn-fb=1` in [pack_t155_full_platform.py](scripts/pack/pack_t155_full_platform.py), eliminating 448 px Turnip GMEM bin-seam horizontal black bands and cyan/green Liquid Glass refraction glitches across rotated `CABackdropLayer` overlays (zero benchmark impact).

- **Stock iOS App Store Environment Parity (`v77`)**:
  - Improved kernel-level stock iOS sandbox and runtime environment parity strictly for App Store–signed third-party apps, resolving false-positive environment warnings on security-sensitive commercial and financial apps; live-verified on mainstream banking apps (e.g., ABC banking app) for normal launch and daily use (excluding hardware-SEP-only features like Apple Pay);
  - Strictly zero dylib injection and zero modification to third-party app binaries, leaving system services, SSH/Sileo, and GPU/camera hardware acceleration unaffected.

- **Instant Wi-Fi Toggle/Scan, Full System-Switch Hardening & Background CPUMON Thermal Guard (`v77`)**:
  - Fixed the iOS 26.6.2 (`23G90`) `SCAN_TYPE_CACHED` async scan path that deadlocked `wifid` for 30 s, along with single-channel/directed scan cache poisoning, stale BSS ghosts after `POWER=0`, and the 10–15 s post-DHCP scan blind window; tuned `ath12k` (`dwell_time_active=30`, 11D stall disabled, `MAX_BSS=96`) and added `1.5 s` Settings-idle anti-spin pacing. Verified on device across repeated Control Center (`~2.9 s`) and Settings (`1.1–2.7 s`) hard toggles with immediate full neighbor lists.
  - Hardened all remaining system switch paths (cellular IPA congestion reset + idempotent QMUX `STOP_NET` cleanup, GNSS demand-PID restart detection, torch/display/haptics guards, and atomic cooling-fan stall-latch reset + CC debounce) and live-verified all 8 switch families (Wi-Fi, Bluetooth, Airplane Mode, Cellular Data, Location, Torch, Cooling Fan, Brightness) after 7 hours of continuous uptime.
  - Added a 2-strike fatal CPUMON thermal guard in XNU (`kern_minimac.c` + `cpumon-bg-fatal-w56.patch`, tightened `PRIV_PROC_CPUMON_OVERRIDE` entitlement check, `75% / 60 s` threshold) that terminates runaway background third-party apps while exempting foreground apps, realtime audio, and system daemons.

- **SM8750 SE4 20 MHz GSI DMA + Stock Goodix GT9916 THP Stack & `gpu55-tu41` Thermal/Perf Upgrade (`v77`)**:
  - Upgraded `hakios_nx789j_touch.c` with SM8750 QUPv3 SE4 + `gpi_dma1` 20 MHz single-burst full-duplex GSI/GPI DMA (`~0.84 ms` per 1,990 B frame, `errs=0`), `/dev/nx789j-thp` 20-slot ring bridge, stock `zte_tpd.ko` 2-byte suspend/resume events (`66 ms` wake, `0.0% CPU` asleep), and 125 Hz zero-boost stationary-hold HID keepalive (`redwood_touch_post_stationary`) fixing game hold-still frame drops.
  - Added `redwood_thpd` (`arm64` + `custom-x18-abi`) hosting user-staged stock MR1 `libgdix_tsc.so`/`libgdix_tsa.so`/`libgdix_afeH018AM2900.so` natively via Bionic ELF loader (no proprietary binaries committed; exits cleanly to kernel coordinate mode when absent), sustaining `446–449 Hz` raw THP streaming on device.
  - Paired with `RedwoodMetal_gpu55` + `Turnip gpu41` and clean GPU thermal/LLCC scheduling: passive-cooled on-device **Geekbench 5 Compute `20,326`** (locked `1100 MHz`, `33°C` battery peak) and **Geekbench 7 GPU `18,977`** (**`98.7%`** of stock Android Vulkan `19,221`), with steady `vkQuake` frame pacing and notably cooler thermals.

- **Full Non-SEP iCloud / AuthKit / `cloudd` Identity Alignment (`fd5d0bb`–`9771b89`)**: Aligned GSA `GsService2` / 4-tuple headers and missing `23G90` Anisette daemon methods, stopped sync MID rotation, fixed 2FA `-8004` push and `redwood_anisetted` Jetsam limits, enabled the `accountsd` `AAAbsintheSigner` NAC bridge, and aligned downstream `*.icloud.com` + `cloudd` ADI/GSA tokens for standalone iCloud Storage, Notes sync, and APNs push without a macOS VM (see [docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)).
- **Native HFS+ FPFS / iCloud Drive & Full MTP Root (`v74–v76`)**:
  - Implemented 23G90 FileProvider / `bird` APFS `fsctl` compatibility (persistent sync-root table, dataless `decmpfs` placeholders, dir-stats/purgeable), `VOL_CAP_INT_CLONE`, and atomic `hfs_vnop_clonefile` (`VREG`/`VLNK`/`VDIR` + non-materializing dataless clones) in XNU HFS+; `bird` and `fileproviderd` activate `/private/var/mobile/Library/Mobile Documents/` cleanly and settle to `0.0% CPU` with zero crashes.
  - Opened the full `/private/var/mobile` root in `redwood_mtpd` (instead of only `DCIM`/`Downloads`) and added `com.apple.DocumentManager.Service` coverage to `inject_fp26` for "On My iPhone" / document-picker visibility.
- **Adreno 830 GPU Scaling, Iris HW Decode & Thermal Tuning (`v64–v73`, `RedwoodMetal_gpu53` + `Turnip gpu32`)**:
  - Continued `RedwoodMetal` / `Turnip` tuning and added out-of-process Metal shader cache priming (`redwood-metal-primer`), lifting Geekbench 5 Metal Compute from `~14915` to **`~19905`**; Geekbench 7 GPU scores `9931` vs `19221` on stock Android Vulkan (pure compute subtests such as Path Tracer / Face Tracking / Fluid Simulation reach `77%–80%` of stock, while 2D image/texture filtering sits at `32%–36%` and remains an active optimization target).
  - Expanded Iris hardware video decode (`nx789j_iris*` + `iris_vt_decoder.c`), tuned CPU/GPU power/thermal curves, and silenced the pre-Apple-logo boot beep (`hakios_dada_audio.c`).
- **OpenGL ES Video Playback, Stability & Unified Flasher (Wave 54–63)**: Enabled hardware IO-coherency, fixed lock-screen live wallpaper VSync, added OpenGL ES `GL_TRIANGLE_FAN`/`GL_LINE_LOOP` lowering and default-on `audiomxd` stub injection (fixing Bilibili black screens and video-exit hangs/crashes), and added [scripts/host/flash_trial.py](scripts/host/flash_trial.py) for one-command iOS/Android auto-detection and Slot A single-trial flashing.
- **Prior Baseline (Wave 41–53, `v58-wave53`)**:
  - In-kernel per-page FairPlay decryption (`/dev/hakios_fp` + `/var/jb` VFS isolation) preserving stock `cryptid=1` ciphertext and Apple signatures (WeChat login and SMS app-switching work normally);
  - Native OpenGL ES 3.0 and unified EL3 TrustZone SCM lock (`hakios_scm_call_ex()`);
  - CPU `FEAT_SSBS2`, ARMv8 Crypto, 64-bit `FEAT_CCIDX`, 16-bit ASID, Range TLBI, and per-domain thermal throttling (Geekbench 5 `profile=2` active fan: **2071 SC / 7375 MC**, 7 online cores);
  - WCN7860 Wi-Fi 7 PCIe L1+L1.1 default with instant 5G failover on RDDM, atomic HFS+ `VFS_RENAME_SWAP`, and Front UDC (`OV16A1Q`) low-light/orientation fixes.

---

## 2. Hardware & Feature Status

| Subsystem | Status | Notes |
| :--- | :---: | :--- |
| Display & Touch | Working | 1216×2688 @ 120 Hz single-layer zero-copy DPU scanout with flicker-free dynamic drop (`120/60/30 Hz`), live `60/90/120 Hz` switch, outdoor `4064 DBV` HBM, smooth dimming/ACL & true 0-nit sleep; GT9916 20 MHz SE4 GSI DMA + stock THP (`~449 Hz`) & 125 Hz stationary keepalive |
| GPU (Adreno 830) | Working | Up to 1100 MHz; `main` switched default-ON to pure native **`NativeMetal A830`** (`RedwoodMetal_gpu67` + `libNativeMetalA830.dylib`, `AIR -> NIR -> IR3 -> PM4`, zero-reflash `Turnip gpu42` fallback; WuWa warm PSO **`16.06 s`** / **`-2.56 GB`** footprint / **`60–62 FPS`** world, RE4 **`31–34 FPS`** clean, `Redwood3DBench` **`347 FPS` / P99 `3.9 ms`**, Bilibili `GLIR` **`60–64 FPS`**, 12 apps zero black frames; `v78` Turnip `RedwoodMetal_gpu66` warm PSO `18.39 s`; `v77` GB5 Compute **`20,326`**, GB7 GPU **`18,977`** = 98.7% of stock Android) |
| Hardware Video Codec | Working | System-wide Iris VPU v3.5 `libredwood-vt.dylib` (H.264/HEVC 4K and 10-bit P010/HLG) |
| CPU, Fan & Charging | Working | 3 Oryon profiles (`hw.nx789j_cpu_profile`) + 6-tier smooth thermal slew, Wave-73 game frame-headroom pacing (`hw.nx789j_game_pace`) & bg Prime isolation, Geekbench 5 2071 / 7375; PWM smart fan; 2S PD/PPS thermal FCC, charge cap & RedMagic gaming bypass charging |
| 5G/LTE Baseband & Calls | Working | 5G/LTE data, VoLTE calls, SMS, earpiece + `AMIC3` voice mic; `LUN 5` permanently read-only |
| Wi-Fi 7 & Bluetooth 5.4 | Working | WCN7860 80 MHz 2SS (L1.1 power saving, RX+TX HW csum offload, 0% CPU high throughput, instant toggle/scan & RDDM failover to 5G), QCC2072 BT & BT audio |
| Storage & Persistence | Working | SM8750 UFSHCI 4.0 native 31-slot concurrent I/O (`2.89 GB/s` 4-thread write); read-only APFS `/` (7.72 GiB) + writable HFSX+Journal `/private/var` (18.0 GiB default on `unixnu`, or custom `4–512 GiB` on dedicated `unixnu_var`, live-verified lossless 96 GiB expansion; FPFS `fsctl` & atomic `clonefile`) + full `/private/var/mobile` USB MTP + CJK font bundle |
| Audio, Haptics & Sensors | Working | Dual 1115K SmartPA stock acoustic parity & auto low-latency game audio, AW86927 Boost/VBAT-comp & CoreHaptics sharpness motor, ADSP sensors, L1+L5 GNSS, ST21NFC & mute slider HUD |
| Multi-Camera (4 Lenses) | Usable (Tuning) | Main / UW / 2x ISZ / Front UDC running stock MFNR/HDR libs; desk shots match stock closely, outdoor/night & `pLTMStats` still in progress |
| Apple ID, App Store, iCloud, APNs, 2FA, iMessage & FaceTime | Working (non-ADP, 100% zero-VM) | Local `redwood_anisetted` (`RunAtLoad=true` ahead of `akd` + `apple-auth v0.1.6` native iOS/Mac ADI + per-DSID zero-VM FairPlay auto-enroll + **first-in-class clean-room non-SEP Self-2FA `GET /login_code`**) + `redwood_nacd` (pure-`arm64` Unicorn W^X on-device NAC / `ids-validation` + **zero-VM automatic APNs cert minting/renewal**) + **native iMessage (Apple ID email, PQ3/Tetra E2EE bidirectional sync) & native FaceTime Audio/Video (bidirectional 1080p30 H.264 zero-smearing video, incoming ring alerts, VPVX `AID8021` + opposite-end bottom-mono AEC, persistent `CallHistorySyncHelper` Recents DB)** + **`RedwoodStoreSwitch.app` painless multi-region App Store hot-switcher** (zero iCloud/ADI/APNs touch, multi-region app & per-DSID FairPlay coexistence, default native iOS `fast` zero-`dt:1` auth & split `cb_skip` guard) + full sync/CDP daemon alignment, zero-`-45017` cold-boot `akd` hardening, clean Settings Sign-Out, self-2FA popup & SpringBoard activation guard + `512/384 MiB` 3rd-party neural keyboard stability + in-kernel `/dev/hakios_fp` page decryption + HFSX FPFS; **zero Mac / zero VM** end-to-end (SIM phone-number PNR tracked under `P3-8c`; close-proximity howling tuning under `P3-8f`) |
| Jailbreak & USB Debug | Working | `/var/jb` rootless jailbreak (Procursus / Sileo / OpenSSH), Dual-CDC console + `hotd` high-speed USB/SSH tunnel + DWC3 USB self-heal deadlock fix (Wave-74b, `rec=3/3/0` zero Code 43) |
| Known Limits | Limited | No Face ID / Touch ID or iCloud ADP (no Apple SEP), no Apple Intelligence (no ANE), shoulder triggers/RGB deferred |

### Verified Firmware Baseline, Variant Compatibility & Issue Reporting

> **Verified Baseline**: Pre-built Releases (`boot.img` / `vendor_boot.img`) and the status table above have been fully verified only on the development unit baseline below:
> - **Device & Hardware**: `NX789J` (RedMagic 10 Pro, board rev `NX789J_V1AMB`, `16 GB` RAM, global 7050 mAh architecture)
> - **Stock Android Base**: `RedMagicOS 10.0.10MR1_NX789J_EEA` (**Android 15**, security patch `2026-04-05`, A/B firmware slots aligned)

**Why can other `NX789J` units (10 Pro+, CN ROM, 12/24 GB RAM, or Android 16) hit touch / fan / Bluetooth issues?**
- While RedMagic 10 Pro and 10 Pro+ share the same core touch (Goodix GT9916), cooling fan, and Bluetooth/Wi-Fi hardware family, this dual-boot setup only replaces Slot A's `boot_a` and `vendor_boot_a`. The device's existing `xbl_a`/`tz_a`/`aop_a`/`devcfg_a`/`qupfw_a`/`bluetooth_a/b`/`modem` stay on the stock firmware, and the pre-built `boot.img` bundles vendor UEFI DXE drivers extracted from the Android 15 EEA unit above with a `16 GB` `MemoryMap`.
- Consequently, **RedMagic 10 Pro+ (especially 24 GB / 120W)**, **12 GB variants**, **different CN ROM builds**, **Android 16 (RedMagicOS 11)**, or units with out-of-sync A/B slots may hit touch, fan, or Bluetooth failures (or fail-closed SPMI safety locks) due to differences in SPMI channel ownership, `cmd-db`/`qupfw`, Bluetooth firmware naming, or DDR layout.
- **Safety Guidance (Do NOT wipe Android or cross-flash old firmware)**:
  - You do **not** need to wipe Android data or downgrade your stock OS to use dual-boot;
  - **NEVER** flash older `xbl_a`/`tz_a`/`aop_a` firmware partitions onto Slot A alone — Qualcomm Anti-Rollback (ARB) fuses can hard-brick the device into EDL 9008 or break Slot B Android TEE/Keymaster keys;
  - On another **Android 15 (RedMagicOS 10)** build (different region/minor OTA), you can first rebuild `boot.img` using vendor `.efi` drivers extracted from your own stock `uefi` partition via `scripts/uefi/extract-uefi-drivers.py` (Section 6).

**Help Us Add Dynamic Multi-Variant Support (Submit an Issue)**:
- Our goal is **dynamic code-level compatibility** (`12/16/24 GB` dynamic `MemoryMap`, adaptive SPMI / Bluetooth firmware / touch probing) so every `NX789J` firmware and RAM tier works without touching stock Android or user data. Just 1–2 complete boot logs from **10 Pro+ / CN / 12 GB or 24 GB / Android 16 (RedMagicOS 11)** units (showing where `nxtouch:`, `rm-fan:`, and `bt:` stop) are enough to implement targeted compatibility fixes.
- Please open an issue at **[GitHub Issues](https://github.com/GIT-LINCC/nx789j-hakios-ios26/issues)** using the format below (**redact IMEIs/serials and NEVER upload `LUN 5` / `modemst` dumps**):
  - **Title Format**: `[Compat] <Model & RAM> <Android/RedMagicOS Build> - <Affected Subsystems>`  
    Example: `[Compat] 10 Pro+ 24GB RedMagicOS11(Android 16) - Touch/Fan/Bluetooth broken`
  - **Required Information**:
    1. **Android Firmware & Hardware Info** (run in Android `_b` and paste full output):
       ```bash
       adb shell "getprop ro.product.model; getprop ro.product.name; getprop ro.build.display.id; getprop ro.build.version.release; getprop ro.boot.hardware.revision; getprop ro.boot.slot_suffix; head -n 1 /proc/meminfo"
       ```
    2. **Flashed Build & Symptoms**: Release tag (e.g. `v77`) or commit hash, whether you rebuilt `boot.img` from your own stock `uefi`, and a list of what works vs. what fails.
    3. **iOS Console CDC Boot Log (Most Important)**: Capture the full boot log over the console USB CDC serial port (the non-`hotd` CDC port, e.g. `COM6` on Windows, `115200 8N1`), keeping lines with `hakios:`, `nxtouch:`, `rm-fan:`, `bt:`, `wifi:`, and `mem`. If `hotd` connects, also include:
       ```bash
       python scripts/host/hot.py sysctl hw.nx789j_touch_power
       python scripts/host/hot.py sysctl hw.nx789j_fan_stats
       python scripts/host/hot.py sysctl hw.nx789j_bt_stats
       ```
    4. **(Optional, for DDR / Hardware Topology Checks)**: Redacted DDR regions from Android `/proc/iomem` or `sgdisk --info=13 /dev/block/sda`.

---

## 3. Repository Structure & Upstream Baselines

All build scripts, kernel patches, UEFI driver extraction tools, and host flashers live in this repository; externally it pairs only with the standalone Recovery repo and upstream open-source trees:

| Repository | Role |
| :--- | :--- |
| **[GIT-LINCC/nx789j-hakios-ios26](https://github.com/GIT-LINCC/nx789j-hakios-ios26)** (this repo) | iOS 26.6.2 port sources, UEFI Loader (14 GiB write lock), UEFI driver extractor, XNU `12377` patches & drivers, `usbcdc/`, GPU2 patches, host flashers, and Release boot/font images |
| **[GIT-LINCC/skyward-nx789j](https://github.com/GIT-LINCC/skyward-nx789j)** (Recovery) | Rust Android Recovery for RedMagic 10 Pro (`NX789J`), used for carving the `32 GiB unixnu` partition or rescue |
| Upstream Baselines | [UniXNU/uefi-sheng](https://github.com/UniXNU/uefi-sheng) (`66421cb`), [apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu) (`12377.121.6`), [apple-oss-distributions/hfs](https://github.com/apple-oss-distributions/hfs) (`715.120.4`), [UniXNU/NativeMetal](https://github.com/UniXNU/NativeMetal) (`100be55` + A830), [UniXNU/AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) (`a4f768f6`), [UniXNU/metal2vulkan](https://github.com/UniXNU/metal2vulkan) (`87a869f7`), [Mesa Turnip](https://gitlab.freedesktop.org/mesa/mesa) (`85fda3b`), [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada), [iola1999/hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel), [apple-auth/apple-auth](https://github.com/apple-auth/apple-auth) (`v0.1.6`, MIT), [hyperion-cs/appleseum](https://github.com/hyperion-cs/appleseum) (Apache-2.0), [tiann/iauth](https://github.com/tiann/iauth) (GPL-3.0-or-later), [WindySha/iOSStore](https://github.com/WindySha/iOSStore) (MIT), [Unicorn Engine](https://github.com/unicorn-engine/unicorn) (GPL-2.0-or-later) |

> Note: Proprietary vendor UEFI `.efi` binaries are not redistributed. Flashing Release boot images does not require rebuilding UEFI; if rebuilding UEFI from source, extract `.efi` drivers from your own stock firmware using [scripts/uefi/extract-uefi-drivers.py](scripts/uefi/extract-uefi-drivers.py) (list in [patches/uefi-nx789j/excluded-binaries.txt](patches/uefi-nx789j/excluded-binaries.txt)).

---

## 4. `unixnu` (`sda13`) / `unixnu_var` (`sda14`) Layout & 4-Layer Write Lock

All iOS 26 data stays isolated at the tail of LUN 0 without touching Android `userdata`, Slot B, or `LUN 5 (sdf)`, supporting two backward-compatible layouts:

1. **Legacy Single-Partition `unixnu` (`sda13`, `32.0 GiB` = `34,359,738,368 B`, standard start 4K LBA `115,482,368`)**:
   - When `unixnu_var` is absent, the trailing `18.0 GiB` (`[14, 32 GiB)`) serves as writable `/dev/ufs_var`;
2. **Recommended Dual-Partition Expansion: `unixnu` (`sda13`, 100% RO System) + `unixnu_var` (`sda14`, Custom `4 GiB – 512 GiB`)**:
   - Carve a dedicated Linux FS partition named `unixnu_var` between `userdata` and `115,482,368` at any user-chosen size (`64 / 96 / 128 / 256 GiB`, etc.). A single `unixnu_var`-enabled boot image auto-detects its GPT size with zero recompilation and formats or online-extends HFSX automatically, leaving `sda13` 100% read-only (keeping existing users' old 18 GiB volume as an offline backup). See **[docs/storage_expand_unixnu_var.md](docs/storage_expand_unixnu_var.md)**.

| Partition & Region | Relative 4K LBA | LUN 0 Absolute 4K LBA | Hardware Access | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `unixnu_var` (`sda14`, optional `4–512 GiB`) | `[0, N GiB)` | `∈ [4,350,760, 115,482,368)` & `> userdata` | **Priority Sole RW** | Dedicated HFSX+Journal `/private/var` (`sda13` locked 100% RO) |
| `unixnu` `[0, 13.80 GiB)` (actual `7.720 GiB`) | `[0, 3,617,587)` | `[115,482,368, 119,099,955)` | **4-Layer HW RO** | Stock iOS 26.6.2 `system-full-t119.apfs` |
| `unixnu` `[13.80 GiB, 14.00 GiB)` | `[3,617,587, 3,670,016)` | `[119,099,955, 119,152,384)` | **4-Layer HW RO** | Leading guard band (`6.280 GiB` margin) |
| `unixnu` **`[14.00 GiB, 32.00 GiB)` (`18.00 GiB`)** | **`[3,670,016, 8,388,608)`** | **`[119,152,384, 123,870,976)`** | **Fallback RW (no `sda14`)** | Default HFSX+Journal `/private/var` (locked RO as backup when `sda14` is active) |

> **4-Layer Disjoint Two-Envelope Write Lock**: (1) UEFI `loader/loader.c` validates zero GPT overlap & strict `userdata` separation and filters `WRITE(10)` absolute LBA; (2) XNU `redwood_ufs.c` enforces the single armed partition bounds and returns `EROFS` on `/dev/ufs_unixnu`; (3) XNU `redwood_ufshc.{h,c}` verifies UCD before ringing the doorbell against the compile-time disjoint LUN 0 fence (keeping `[115,482,368, 119,152,384)` RO APFS, `< 4,350,760` system partitions, backup GPT, and all non-LUN 0 units incl. LUN 5 mathematically unreachable); (4) XNU `apfs_vfsops.c` mounts read-only with no `dev.write`.

---

## 5. Deployment & Flashing Guide for RedMagic 10 Pro (`NX789J`)

All flashing commands below are **single-line, cross-platform commands** (work identically on Windows PowerShell / CMD, macOS, and Linux — **no hardcoded drive letters or machine-specific hashes**). Every host script auto-detects the connected ADB device (pass `--serial <ID>` or set `ADB_SERIAL` if multiple devices are attached).

> **What Release Provides vs. What You Build**:
> - **[GitHub Formal Release (`v78`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v78)** is the latest pre-built Release (`boot.img`, `vendor_boot.img`, and `hkfont01.bin`), saving you from compiling UEFI, XNU, GPU2, camera, and baseband stacks from scratch (earlier releases: [`v77`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v77), [`v76`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v76), [`v58-wave53`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave53), [`v58-wave40`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave40), [`v58-wave34`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave34), [`v24-all-r5-beta`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v24-all-r5-beta));
> - The **`7.72 GiB` APFS root filesystem (`system-full-t119.apfs`) is NOT hosted on GitHub Releases** — build it locally in Linux/WSL2 from your own legally obtained **`iPhone18,1_26.6.2_23G90_Restore.ipsw`** (Section 6) and place it into `./release/`.
> - **Upgrading from `v77` / `v76` / `v58-wave53` / `v58-wave40` / `v58-wave34` / `v24-all-r5-beta` / `trial-120` / `trial-121`**: `boot.img`, `hkfont01.bin`, and `system-full-t119.apfs` are unchanged; just download and extract `v78-boot-images.zip` and run Step 5 (preserving all `/private/var` data, iCloud/APNs credentials, and jailbreak packages).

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

Download all assets from **[Releases (`v78`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v78)** into `./release/`:

| Asset | Size | Purpose |
| :--- | :---: | :--- |
| `v78-boot-images.zip` | `52.66 MiB` | Contains `boot.img` (UEFI, `8cef9672...`), `vendor_boot.img` (`v78` boot image, `16959191...`), and `payload.json` / `manifest.json` / `vendor_boot.json` |
| `hkfont01.bin` + `hkfont01.bin.sha256` | `73.00 MiB` | `HKFONT01` CJK font bundle (flashed at `unixnu @ 20 GiB`, unchanged from previous releases) |
| `SHA256SUMS.txt` | `< 1 KiB` | Complete SHA-256 manifest for the Release assets above |

Download via `gh` CLI (or browser) and unpack the boot images into `./release/v78/`:

```bash
mkdir release
gh release download v78 -R GIT-LINCC/nx789j-hakios-ios26 -D ./release
python -m zipfile -e ./release/v78-boot-images.zip ./release/v78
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

> **Custom Partition Sizing (Zero Rebuild, Zero Wasted Space, 256 GB / 512 GB / 1 TB)**:
> - `v78` and later boot images support **Route A+B dynamic sizing**: fresh installers can either carve **one custom-sized `unixnu` (`≥ 18 GiB`, e.g., `128 GiB` -> 14 GiB RO system + 114 GiB data)** or **`14 GiB unixnu` + custom `4–512 GiB unixnu_var`** with zero wasted space and zero recompilation; existing `32 GiB` users can losslessly add `unixnu_var` and auto-extend online. See **[docs/storage_expand_unixnu_var.md](docs/storage_expand_unixnu_var.md)** (legacy `v77` and earlier pre-built images still expect the 512 GB `32 GiB` `unixnu` start LBA `115,482,368`).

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
python scripts/host/run_stage1_trial.py --trial-dir ./release/v78 --backup-dir ./work/backup --run-dir ./work/run-v78
```
> If Slot A already contains an earlier test build of `vendor_boot_a`, append `--allow-any-prior-a` (Slot B golden stock verification remains strictly enforced).

The script verifies Slot B against `./work/backup/`, writes `boot_a` + `vendor_boot_a` with full 96 MiB readback SHA-256 verification (skipping identical partitions), validates all 6 LUN GPT CRCs, arms `boot_a` for single-trial boot (`retries=1` so any failure automatically falls back to untouched **Android `_b`**), and reboots into iOS 26.

**First-Boot Behavior**:
- Reaches the iOS 26 Home Screen in `~35–45 s`. On first boot, `init` automatically formats the data volume as native **HFSX+Journal** (`18.0 GiB` on legacy `unixnu [14, 32 GiB)`, or full `4–512 GiB` capacity / automatic online extend on dedicated `unixnu_var`) and mounts `/private/var`; subsequent boots mount `/private/var` directly, preserving Wi-Fi, Bluetooth pairings, Photos, Sileo, and tweaks across reboots and upgrades.

---

### Step 6: Daily Dual-Boot Usage, High-Speed USB Tooling & Recovery

1. **Dual-CDC `hotd` (`22 MiB/s`, Auto-Detected Port)**:
   `hot.py` automatically locates the `VID_1209&PID_316E&MI_02` high-speed data port (or pass `--port <PORT>`):
   ```bash
   python scripts/host/hot.py ping
   python scripts/host/hot.py sysctl hw.nx789j_wifi_stats
   python scripts/host/hot.py sysctl hw.nx789j_cpu_stats

   # Zero-Wi-Fi 22 MiB/s USB TCP/SSH tunnel (maps device OpenSSH :22 -> localhost:2222)
   python scripts/host/hot.py tunnel 2222 127.0.0.1:22
   ```
2. **Switching Between OSes**:
   - **Default Lossless Flow (`boot_b` untouched)**:
     - **iOS 26 → Android `_b`**: Send `SXNU1 REBOOT` over the console CDC port for a clean HFSX journal flush & reboot back to Slot B, or power-off/reboot to trigger single-trial Slot B fallback.
     - **Android `_b` → iOS 26**: Re-run Step 5 (`run_stage1_trial.py` skips identical images and re-arms Slot A single-trial boot).
   - **(Optional) Standalone On-Device 120 Hz Touch Dual-Boot Menu (Build From Your Own `boot_b.img`)**:
     If you want to choose **Android 15 / iOS 26.6.2 / Power Off / Other Modes (Recovery, Fastboot, EDL 9008, Reboot)** directly on-device without a PC, use the optional [`dualboot/`](dualboot/) module. Build a custom dual-boot image locally from **your own backed-up `./work/backup/boot_b.img`** (stock or Magisk/KernelSU-rooted; automatically preserves kernel `image_size`, ramdisk, and `AVB0`/`AVBf`), test on Slot A single-trial first, and optionally install to `boot_b`. See **[docs/dualboot.md](docs/dualboot.md)** for full instructions.
3. **Troubleshooting & Lossless Recovery**:
   - **Boot Failure / Hang**: Force-reboot with the power key — single-trial GPT `retries=1` automatically returns to stock **Android `_b`**.
   - **One-Command Restore of Stock Slot A** (from Android `_b`):
     ```bash
     python scripts/host/run_stage1_trial.py --trial-dir ./release/v78 --backup-dir ./work/backup --run-dir ./work/restore --collect-only --restore-a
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
   # - https://github.com/apple-auth/apple-auth @ v0.1.6 + https://github.com/Mbed-TLS/mbedtls @ v3.6.2 (only when rebuilding redwood_anisetted from source)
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
3. **(Optional) Full From-Source Rebuild of UEFI / XNU / GPU2 / `vendor_boot.img`**:
   - **UEFI & Loader (14 GiB write lock)**: Apply `patches/uefi-nx789j/`, extract your stock `.efi` drivers with `scripts/uefi/extract-uefi-drivers.py`, then run `scripts/uefi/build_uefi_nx789j.sh` and `scripts/uefi/build_loader_nx789j.sh`.
   - **USB Dual-CDC + Wi-Fi (`ath12k`) + XNU `12377.121.6`**: Build static archives with `scripts/kernel/build_usbcdc_12377.py` and `scripts/kernel/build_ath12k_nx789j.sh`, then run `scripts/kernel/build_kernel_perf1.sh` to apply `patches/xnu-12377/`, run host ASan/UBSan suites, and build `mach.development.bcm2837`.
   - **Adreno 830 GPU2**: Build Turnip and `RedwoodMetal` using `scripts/gpu2/build_turnip_ios.sh`, `patches/gpu2/arm64e-apple-ios-pauth.json`, and `patches/gpu2/`.
   - **Pack `vendor_boot.img`**: Run `scripts/pack/pack_t155_full_platform.py` and test via `run_stage1_trial.py`.
4. **(Optional) Build the On-Device Graphical Dual-Boot Image From Your Own `boot_b.img`**:
   - Pass your own Step-2 backup `./work/backup/boot_b.img` (stock or rooted) so `BootShim.Dualboot` adapts to your exact kernel `image_size`, ramdisk, and AVB layout:
     ```bash
     python3 dualboot/scripts/build_dualboot_boot_img.py \
       --stock-boot ./work/backup/boot_b.img \
       --uefi-dir "$WORKDIR/uefi-nx789j" \
       --mu-dir "$WORKDIR/mu_basecore-8f10084c" \
       --save-fd ./out/SILICIUM_UEFI_DUALBOOT.fd \
       --out ./out/dualboot_boot.img
     ```
   - After future Android OTAs or Magisk/KernelSU updates, repack quickly with `--uefi-fd ./out/SILICIUM_UEFI_DUALBOOT.fd`. See [docs/dualboot.md](docs/dualboot.md) for details.

---

## 7. Directory & Documentation Index

| Path | Description |
| :--- | :--- |
| [docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md) & [scripts/fairplay/](scripts/fairplay/README.md) | Native Apple ID / App Store decryption guide and personal `credential.bin` extraction kit |
| [docs/icloud_apns_guide.md](docs/icloud_apns_guide.md) & [scripts/apns/](scripts/apns/README.md) | Non-SEP iCloud sync, zero-VM standalone APNs & **clean-room Self-2FA trusted device** guide and kit |
| [docs/dualboot.md](docs/dualboot.md) & `dualboot/` | Optional 120 Hz touch Dual-Boot menu build, trial, and rescue guide |
| [docs/stock_parity_roadmap.md](docs/stock_parity_roadmap.md) | Full-platform stock parity roadmap, Wave-60–74c & NativeMetal A830 (P2-7h/7i) benchmarks |
| [docs/storage_expand_unixnu_var.md](docs/storage_expand_unixnu_var.md) | Route A+B dynamic partition sizing and lossless expansion guide (256 GB / 512 GB / 1 TB) |
| [docs/issue_tracker.md](docs/issue_tracker.md) | Engineering log and issue tracker |
| `docs/{system_full_t119,hfs_s2_t117,jailbreak_t114,gpu_g1_t117,gpu_g2_t120,scanout_sync_t121,btaudio_t118}.md` | Subsystem notes (system image, HFSX, jailbreak, GPU, scanout sync, BT audio) |
| `loader/` & `patches/uefi-nx789j/` | NX789J UEFI Loader and UEFI patches |
| `patches/xnu-12377/` & `usbcdc/` | XNU `12377.121.6` patches, drivers, and Dual-CDC USB stack |
| `patches/gpu2/` | `AdrenoMetal`, `metal2vulkan`, and `Mesa Turnip` patches and plugin source |
| `userland/` | `init`, `hotd`, `cam3ad`, `redwood_anisetted`, `redwood_fpdec`, `inject_store26`, `inject_fp26`, etc. |
| `scripts/host/` | Cross-platform backup and flashing scripts (`backup_stock_slots.py`, `flash_hkfont01.py`, `flash_system_full_t119.py`, `run_stage1_trial.py`, `flash_trial.py`, `hot.py`) |

---

## 8. License & Attribution

Because this repository spans multiple open-source ecosystems (including Apple XNU/HFS `APSL-2.0`, which is incompatible with GPL), files are licensed on a **per-file `SPDX-License-Identifier` tiered basis** (see [NOTICE](NOTICE)):

- **Original userland components & FairPlay / APNs toolkits**: Licensed under **[GNU General Public License v3.0 or later (GPL-3.0-or-later)](LICENSE.GPL-3.0)**, covering original NX789J daemons, compatibility hooks, and utilities marked `SPDX-License-Identifier: GPL-3.0-or-later` under `userland/` (including `inject_store26`, `inject_fp26`, `redwood_anisetted`, `redwood_fpdec`, `hotd`, `cam3ad`, `redwood_thpd`, `cc_fan`, Iris VT, etc.) as well as `scripts/fairplay/` and `scripts/apns/`. *(Commits previously published under `MPL-2.0` remain available under their published terms.)*
- **Other original build/host scripts, non-APSL patches, and documentation**: Licensed under **[Mozilla Public License 2.0 (MPL-2.0)](LICENSE)**.
- **Third-party and upstream-derived components keep their original licenses**:
  - Apple XNU / HFS derivatives under `patches/xnu-12377/`: **`APSL-2.0`** *(strictly separate from GPL)*;
  - UniXNU / EDK2 UEFI derivatives under `patches/uefi-nx789j/` & `loader/`: **`BSD-2-Clause-Patent`** (`dualboot/` font primitives: **`BSD-2-Clause`**);
  - `usbcdc/`, `libdeflate/`, and files marked `SPDX-License-Identifier: MIT`: **`MIT`**;
  - Upstream graphics stack patches under `patches/gpu2/` follow their respective upstream licenses.
- **Reuse, porting & attribution (including AI-assisted ports)**: Ports and adaptations are welcome. Please keep per-file `SPDX-License-Identifier`, copyright, and upstream URL headers intact (per GPL-3.0 §4/§5/§7(b) and MPL-2.0 §3.1/§3.4) and credit [`GIT-LINCC/nx789j-hakios-ios26`](https://github.com/GIT-LINCC/nx789j-hakios-ios26) in your derivative project's `README.md` (copy-paste snippets are available in [NOTICE](NOTICE) and [AGENTS.md](AGENTS.md)).

---

## 9. Acknowledgments

Thanks to the upstream projects and contributors that made this port possible:
- [UniXNU](https://github.com/UniXNU/UniXNU) / [UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng) / [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) / [metal2vulkan](https://github.com/UniXNU/metal2vulkan)
- [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada) and [iola1999/hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel) / [hackios-xnu-userland](https://github.com/iola1999/hackios-xnu-userland)
- [IO-ZetZor/Visor-BootManager](https://github.com/IO-ZetZor/Visor-BootManager) (font primitives for the optional dual-boot menu)
- [DrWhax/unfairplay](https://github.com/DrWhax/unfairplay) (offline FairPlay personal credential recovery reference)
- `Mesa Turnip (Freedreno Gen8)`, `apple-oss-distributions/hfs`, `Procursus`, `ElleKit`, `Sileo`
