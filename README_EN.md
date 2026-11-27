# NX789J iOS 26 (`hakios` / `arm64e`) Dual-Boot Port — `trial-120` Milestone

> **[English](README_EN.md) | [简体中文](README.md)**

Source, kernel/UEFI/GPU patches, build recipes, and safety-hardened flashing toolchain for running native **iOS 26.0 (`23G90`, `iPhone18,1` / `V53AP`, XNU `12377.121.6`)** on the **nubia RedMagic 10 Pro (`NX789J`, Snapdragon 8 Elite / SM8750, Adreno 830)** in a lossless **Slot A (iOS 26) + Slot B (Stock Rooted Android 15 fallback)** dual-boot configuration.

> **Disclaimer & Scope**: This repository stores pure source code, patches, build/packing/host scripts, documentation, and verification manifests only. Large disk images (`*.img`, `*.apfs`), compiled binaries, and proprietary Apple IPSW / SDK / `.metallib` files are intentionally excluded. Flashing carries inherent risk — back up Slot B and your GPT tables thoroughly and strictly obey the `LUN 5` zero-touch redline below.

---

## 1. Current Sealed Milestone: `trial-120` (Step 28D Storage + GPU Full-Stack Closure)

- **Latest Milestone Tag**: `milestone-t120-gpu-g2-120hz-selective-host-flush` (building on `trial-119` `milestone-t119-full-system-7p7g-14g-lock-gpu-g1-fpsmeter`)
- **Key Architectural Breakthroughs**:
  1. **Native `5.5 GiB` HFSX+Journal Persistent `/private/var` (`var_fs=hfs`)**: Statically integrates Apple's open-source `hfs-715.120.4` into XNU `12377`, mounting `unixnu [14, 19.5 GiB)` (`/dev/ufs_var`) directly as read-write `/private/var`. **Reclaims `916 MiB` of Wired RAM** (`~1.32 GiB` steady Wired RAM, `>4.4 GiB` available RAM) and retires the legacy `ramfs` + shutdown archive slots.
  2. **4-Layer Hardware Write Lock Tightened to `[14, 19.5 GiB)` + `7.720 GiB` Near-Unpruned Stock System**: Retires legacy `[6, 14 GiB)` `var_store` slots and locks all writes across UEFI Loader, XNU `redwood_ufs`, XNU `redwood_ufshc`, and APFS VFS strictly to `[14, 19.5 GiB)` (keeping `[0, 14 GiB)` system & `[20 GiB]` fonts hardware read-only). Removes legacy over-pruning to produce a verified **`7.720 GiB`** near-unpruned stock iOS 26 image (`231,508` files, `apfsck -cw clean` + `278,310`-entry full readback PASS).
  3. **Next-Gen Adreno 830 Metal Runtime + G2 3-Layer Selective `RW_HOST` Flush (Full 120 Hz)**: Upgrades to **`UniXNU/AdrenoMetal 0b7094bf` + `UniXNU/metal2vulkan 87a869f7`** (Runtime v2 + P1–P6) paired with 3-layer selective host cache flushing across `RedwoodGPU.cpp`, Turnip (`tu_darwin_touch_host`), and `AdrenoMetal`. Cuts per-submit CPU `dc cvac` cost from **`6,039–17,600 µs` (`79.5 MB`) down to `8 µs` (`90 KB`, -99.89%)**, delivering **`84.4%` frame intervals `< 10 ms` (median `< 9 ms`)** on `MiniIOMobileFramebuffer` while shrinking `vendor_boot_a` payload by **`-7.84 MB` (`36.80 / 95.90 MB`)**.

---

## 2. Hardware & Feature Support Matrix

| Subsystem | Status | Implementation & Verified Metrics |
| :--- | :---: | :--- |
| **Display & Animations** | ✅ Working | BOE NT37801 `1216×2688 @ 120 Hz` hardware DPU scanout, true 0-nit OLED sleep/wake (`DCS 0x0A 0x98↔0x9C`), `6.0 pt` corner radius + `1.0×` EDR headroom lock (zero brightness pop or corner snap) |
| **GPU (Adreno 830)** | ✅ Working | `RedwoodMetal_t120` (`16.45 MB`) + `libvulkan_freedreno_t120.dylib` + dual-ring `RedwoodGPU`; G2 selective host flush (`8 µs/sub`), GPU Compute 90° rotation (P4), YCbCr camera AIR shaders, Liquid Glass live Gaussian blur |
| **Storage & Persistence** | ✅ Working | `7.720 GiB` RO near-unpruned APFS `/` + `5.5 GiB` native RW HFSX+Journal `/private/var` (survives cold boots & system upgrades) + `20 GiB` `HKFONT01` automatic CJK font VFS redirect |
| **Touch & Physical Controls** | ✅ Working | Goodix GT9916 SPI + SM8750 TLMM hardware falling-edge latch (`99.95%` capture, `240 Hz`); power/volume buttons; RedMagic physical mute slider native iOS 26 HUD; built-in cooling fan PM8550 9-bit PWM (`0%` silent at boot) |
| **Wi-Fi (QCC2072)** | ✅ Working | `ath12k` 80 MHz 2SS VHT, Settings manual join (`MCLBYTES` `kern_event`), WPA2 Keychain persistence, 802.11 STA PS + PCIe ASPM L1 |
| **Bluetooth 5.4 & Headset Audio** | ✅ Working | QCC2072 `3.2 Mbps` PERI UART + production RF NVM `gngbtnv20.b24` (`+52 dB` RSSI, `-33..-41 dBm`) + stock 23G90 `BTAudioHALPlugin.driver` A2DP output + `MiniIOHIDResource` |
| **Audio (Speakers & Mics)** | ✅ Working | Dual stereo speakers (`AW882xx`) + 4-mic ADSP capture pipeline (`dadamic=3`) |
| **Camera (OV50E40)** | ✅ Working | Stock `Camera.app` Photo / 1080p SDR Video / Panorama live preview & capture, on-demand power sequencing, native `Photos.app` library |
| **Sensors, Battery & Location** | ✅ Working | SM8750 ADSP FastRPC + SSC 5/5 sensors (accel/gyro/anti-crosstalk under-display ALS/`ak0991x` 3D Compass), `locationd` + Wi-Fi WPS, real battery capacity/cycles + USB-C telemetry, net-positive charging on 500 mA USB2 with Wi-Fi on |
| **Power & Shutdown** | ✅ Working | `<50 ms` irreversible OLED black screen on slide-to-power-off (zero status-bar ghosting), `~2–3 s` shutdown, `PSCI_SYSTEM_OFF` true hardware power-off |
| **Localization & Rootless Jailbreak** | ✅ Working | Full native Simplified Chinese + Pinyin predictive keyboard; `/var/jb` rootless jailbreak (Procursus 1800 / `dpkg` / `apt` / `Sileo 2.5.1` / `ElleKit 1.2` / `OpenSSH 9.7` / `PreferenceLoader`) + native `com.redwood.fpsmeter` real-time corner refresh-rate HUD |
| **USB Debug & High-Speed Link** | ✅ Working | Dual-CDC: `COM6` console + `SXNU1` control; `COM7` `hotd` `22 MiB/s` file transfer, live hot-swap, `0.2 s` fast screenshots, and 16-stream TCP/SSH tunnel |
| **Hardware / Platform Limits** | ⚠️ Limited | Apple ID / iCloud / App Store / Biometrics (Apple SEP required), Apple Intelligence / ANE `.hwx` (no H18 ANE), cellular voice/data (deferred; `LUN 5` permanently write-blocked) |

---

## 3. `unixnu` (`sda13`, `32 GiB`) Layout & 4-Layer Hardware Write Lock

All iOS 26 disk storage is strictly confined to `LUN 0 /dev/block/sda13` (`unixnu`, `32.0 GiB`, starting absolute 4K LBA `115,482,368`), **never touching Android `userdata`, Slot B, or `LUN 5 (sdf)`**:

| `unixnu` Region | Relative 4K LBA | LUN 0 Absolute 4K LBA | Hardware Access | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `[0, 13.80 GiB)` (actual `7.720 GiB`) | `[0, 3,617,587)` | `[115,482,368, 119,099,955)` | **4-Layer HW RO** | Near-unpruned stock iOS 26 `system-full-t119.apfs` |
| `[13.80 GiB, 14.00 GiB)` | `[3,617,587, 3,670,016)` | `[119,099,955, 119,152,384)` | **4-Layer HW RO** | Leading guard band (`6.280 GiB` actual margin) |
| **`[14.00 GiB, 19.50 GiB)` (`5.50 GiB`)** | **`[3,670,016, 5,111,808)`** | **`[119,152,384, 120,594,176)`** | **Sole RW Window** | Native HFSX+Journal `/private/var` (`/dev/ufs_var`) |
| `[19.50 GiB, 20.00 GiB)` | `[5,111,808, 5,242,880)` | `[120,594,176, 120,725,248)` | **4-Layer HW RO** | Trailing guard band (`512 MiB`) |
| `[20.00 GiB, 20.073 GiB)` | `[5,242,880, ...)` | `[120,725,248, ...)` | **4-Layer HW RO** | `HKFONT01` CJK font bundle (auto-loaded in `413 ms`) |

> **4-Layer Hardware Enforcement**: (1) UEFI `loader/loader.c` (`nx_ufshc_scsi_ex` CDB `WRITE(10)` 0x2A absolute LBA check); (2) XNU `redwood_ufs.c` (rejects any `< 14 GiB` write window at handshake; `/dev/ufs_unixnu` returns `EROFS`); (3) XNU `redwood_ufshc.{h,c}` (pre-doorbell UCD verification restricting writes strictly to LUN 0 `[119152384, 120594176)`); (4) XNU `apfs_vfsops.c` (construction-time read-only VFS with no `dev.write`).

---

## 4. Detailed Deployment & Installation Guide for RedMagic 10 Pro (`NX789J`)

### Step 0: Prerequisites

1. **Device (nubia RedMagic 10 Pro / `NX789J`)**:
   - Unlocked bootloader, booted into **Android 15 on Slot B (`_b`)** with working root (`adb shell su -c id` returns `uid=0(root)`);
   - USB debugging authorized, battery `≥ 40%`, connected via a reliable USB data cable.
2. **Host Machine (Windows 11 + WSL2 Ubuntu 24.04 recommended, `≥ 16 GB` RAM, `≥ 60 GB` free disk)**:
   - Windows: Python `3.11+`, Android Platform-Tools (`adb`/`fastboot`), `pyserial`, `Pillow`;
   - WSL2: Cross-compilation toolchain (`/opt/unixnu-linux` `clang-24` / Apple CLT shim, `clang-18` + `lld-link` for UEFI, `rustc nightly` + `cargo` for `arm64e-apple-ios-pauth`, `meson`/`ninja`);
   - Legally obtained **iPhone 17 Pro (`iPhone18,1`) iOS 26.0 (`23G90`) IPSW**, iPhoneOS SDK, and upstream source trees (`xnu-12377.121.6`, `UniXNU/AdrenoMetal`, `UniXNU/metal2vulkan`, `Mesa Turnip`, `superboyyy/hakios-arm64e-dada`).

---

### Step 1: Golden Backups & Safety Redlines (Mandatory)

With the phone booted into Android `_b`, back up both slots' boot images and record the golden Slot B SHA-256 hashes (verified automatically before every flash by `scripts/host/run_stage1_trial.py`):

```powershell
# 1. Confirm model, active slot _b, and root access
adb devices
adb shell "getprop ro.product.model; getprop ro.boot.slot_suffix; su -c id"

# 2. Back up stock boot/vendor_boot images from both slots
mkdir L:\hakios-artifacts\nx789j\backup -Force
adb exec-out "su -c 'dd if=/dev/block/by-name/boot_a bs=1048576 status=none'" > L:\hakios-artifacts\nx789j\backup\boot_a.img
adb exec-out "su -c 'dd if=/dev/block/by-name/vendor_boot_a bs=1048576 status=none'" > L:\hakios-artifacts\nx789j\backup\vendor_boot_a.img
adb exec-out "su -c 'dd if=/dev/block/by-name/boot_b bs=1048576 status=none'" > L:\hakios-artifacts\nx789j\backup\boot_b.img
adb exec-out "su -c 'dd if=/dev/block/by-name/vendor_boot_b bs=1048576 status=none'" > L:\hakios-artifacts\nx789j\backup\vendor_boot_b.img

# 3. Record golden Slot B hashes (NEVER write to _b afterward)
adb shell "su -c 'sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b'"
```

> **Absolute Hardware Redlines**:
> - **NEVER** write to **`LUN 5` (`/dev/block/sdf`: `modemst1`/`modemst2`/`fsg`/`fsc`/`ztecfg`)** — protects IMEI and RF calibration;
> - **NEVER** modify **`boot_b` / `vendor_boot_b`** — guarantees instant fallback to stock Android.

---

### Step 2: Create the `32 GiB` `unixnu` (`sda13`) Partition

Carve a 4096-byte-aligned `32.0 GiB` (`34,359,738,368 B`) partition named **`unixnu`** on LUN 0 (e.g., from the tail of `userdata` using `sgdisk` in Recovery / Skyward) and verify its device node and exact byte size in Android `_b`:

```powershell
adb shell "su -c 'readlink -f /dev/block/by-name/unixnu; blockdev --getsize64 /dev/block/by-name/unixnu'"
# Expected:
# /dev/block/sda13
# 34359738368
```

> If your `unixnu` starting absolute LBA differs from `115,482,368`, inspect `sgdisk --info=13 /dev/block/sda` and update the `ABS_WRITE_FIRST`/`ABS_WRITE_END` constants in `loader/loader.c` and `patches/xnu-12377/added/bsd/dev/redwood_ufshc.h` before building.

---

### Step 3: Build All Components in WSL2 (or Remote Linux Build Box)

Run inside WSL2 as `root` (all host regression tests validate safety invariants offline before touching hardware):

```bash
REPO=/mnt/h/nx789j-hakios-ios26
BASE=/root/hakios-nx789j

# 1. Build UEFI Loader (14 GiB write lock + ZTE Memorydump clear) & run 6/6 host gates
python3 "$REPO/scripts/kernel/test_system_full_t119_host.py"
cp -f "$BASE/tmp_test/loader-nx789j-t119.efi" "$BASE/out/loader-nx789j.efi"

# 2. Apply patches/xnu-12377/ and build XNU 12377.121.6 (HFSX+Journal, 14 GiB lock, RedwoodGPU G2)
make -C "$BASE/xnu-12377" -j4 \
  REDWOOD_OBJECTS="$BASE/build-ath12k-nx789j/out/ath12k.o -Wl,-force_load,$BASE/build-usbcdc/libNx789jUsbCdc.a" \
  SDKROOT="$BASE/sdk/iPhoneOS.xnu.sdk" SDKROOT_RESOLVED="$BASE/sdk/iPhoneOS.xnu.sdk" \
  ARCH_CONFIGS=ARM64 MACHINE_CONFIGS=BCM2837 KERNEL_CONFIGS=DEVELOPMENT \
  ARCH_STRING_FOR_CURRENT_MACHINE_CONFIG=arm64e RC_DARWIN_KERNEL_VERSION=12377.121.6 \
  TIGHTBEAMC=tightbeamc-not-supported BUILD_WERROR=0 BUILD_LTO=0 DO_CTFMERGE=0 BUILD_DSYM=0 \
  LD_KERNEL_LIBS="$BASE/sdk/iPhoneOS.xnu.sdk/usr/local/lib/kernel/libcc_kext.a"
cp -f "$BASE/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837" "$BASE/out/mach.development.bcm2837"

# 3. Build next-gen GPU stack (Turnip G2 + AdrenoMetal/metal2vulkan Runtime v2 + 5 Rust test suites)
#    3a) Apply patches/gpu2/t120-turnip-host-selective.patch to Mesa Turnip, ninja build & sign -> tmp_test/libvulkan_freedreno_t120.dylib
#    3b) Build & sign RedwoodMetal_t120 + run all host unit tests:
python3 -u "$REPO/scripts/gpu2/build_gpu_t117.py" --apply-patches
cp -f "$BASE/tmp_test/RedwoodMetal_t117" "$BASE/tmp_test/RedwoodMetal_t120"

# 4. Stage /var/jb rootless jailbreak (Procursus + Sileo + ElleKit + OpenSSH)
python3 "$REPO/scripts/userland/build_jb_t114.py"

# 5. Build & dual-verify the 7.720 GiB near-unpruned stock iOS 26 system image (apfsck -cw + apfs-tool)
#    Pass --local to build locally, or use a LAN Linux/WSL build server via --remote-xiaoxin:
python3 "$REPO/scripts/userland/build_system_full_t119.py" --local --workers 6

# 6. Pack trial-120 vendor_boot.img (36.80 MB payload, 897 B cmdline)
python3 "$REPO/scripts/pack/pack_trial120.py" --profile cam_live --skip-kernel --dadamemlat 0
```

---

### Step 4: Safe Chunked Flashing & First Cold Boot

With the phone in **Android `_b`**, run from Windows PowerShell:

```powershell
# 1. First install only: write the 73 MiB CJK font bundle (HKFONT01) at 20 GiB offset in unixnu
#    (dd seek=20480 bs=1048576 conv=notrunc,fsync; verify first 8 bytes == "HKFONT01")

# 2. Offline pre-flight check of the 7.720 GiB APFS system image (NXSB, < 13.80 GiB, SHA-256)
python H:\nx789j-hakios-ios26\scripts\host\flash_system_full_t119.py --dry-run

# 3. Stream system-full-t119.apfs in verified 512 MiB chunks into unixnu[0..7.720 GiB)
#    - Fresh install ([14 GiB] blank): pass --allow-blank-hfs
#    - Upgrade preserving existing [14 GiB] HFSX user data: omit --allow-blank-hfs
python H:\nx789j-hakios-ios26\scripts\host\flash_system_full_t119.py --allow-blank-hfs
#    Expected: SYSTEM_FULL_T119_FLASH_VERIFIED_OK ... hfs14G=INTACT hkfont01=INTACT slot_b=INTACT

# 4. Flash Slot A (boot_a + vendor_boot_a) with full readback verification & single-trial GPT fallback
#    (Add your freshly built vendor_boot_a hash to ALLOWED_PRIOR_A in run_stage1_trial.py if needed)
python H:\nx789j-hakios-ios26\scripts\host\run_stage1_trial.py `
  --trial-dir L:\hakios-artifacts\nx789j\stage2\trial-120-input `
  --run-dir   L:\hakios-artifacts\nx789j\stage2\trial-120
```

**First-Boot Behavior**:
- First boot reaches the iOS 26 Home Screen in `~35–45 s`. If `[14, 19.5 GiB)` is unformatted, `init` automatically formats `/dev/ufs_var` as `5.5 GiB` **HFSX+Journal** and mounts `/private/var`. Every subsequent cold boot mounts `/private/var` directly, preserving Wi-Fi, Bluetooth pairings, Photos, Sileo, and installed tweaks across reboots and future system image upgrades.

---

### Step 5: Daily Dual-Boot Usage, High-Speed USB Tooling & Optional FPS HUD

1. **Dual-CDC `COM6` / `COM7` (`22 MiB/s`) Tooling**:
   ```powershell
   # Ping hotd & inspect live hardware sysctls
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 ping
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 sysctl hw.nx789j_bt_stats
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 sysctl hw.nx789j_usbc_stats

   # Zero-Wi-Fi 22 MiB/s USB TCP/SSH tunnel (maps device OpenSSH :22 -> localhost:2222)
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 tunnel 2222 127.0.0.1:22
   ```
2. **(Optional) Install Native Real-Time Corner Refresh-Rate HUD (`com.redwood.fpsmeter`)**:
   ```powershell
   wsl -u root python3 /mnt/h/nx789j-hakios-ios26/scripts/userland/build_fpsmeter_deb.py
   wsl -u root cp -f /root/hakios-nx789j/tmp_test/fpsmeter/com.redwood.fpsmeter_1.0.0_iphoneos-arm64.deb /mnt/l/hakios-artifacts/nx789j/fpsmeter.deb
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 push L:\hakios-artifacts\nx789j\fpsmeter.deb /var/jb/tmp/fpsmeter.deb
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 run /var/jb/bin/sh -c "export PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin; dpkg -i /var/jb/tmp/fpsmeter.deb && rm -f /var/jb/tmp/fpsmeter.deb"
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 respring
   ```
   Configure live (toggle, 5 corner positions, `Hz` / `FPS` / numeric formats) under **Settings → 实时刷新率**, or uninstall anytime in **Sileo**.
3. **Switching Between OSes**:
   - **iOS 26 → Android `_b`**: Send `SXNU1 REBOOT` over `COM6` for a clean HFSX journal flush & reboot back to Slot B, or force-reboot to trigger the single-trial Slot B fallback.
   - **Android `_b` → iOS 26**: Re-run `run_stage1_trial.py` (automatically skips identical images and arms Slot A single-trial boot).

---

### Step 6: Troubleshooting & Recovery

- **Boot Failure / Hang**: Single-trial GPT `retries=1` ensures a hard power-key reboot automatically falls back to untouched **Android `_b`**.
- **One-Command Restore of Stock Slot A**: From Android `_b`:
  ```powershell
  python H:\nx789j-hakios-ios26\scripts\host\run_stage1_trial.py `
    --trial-dir L:\hakios-artifacts\nx789j\stage2\trial-120-input `
    --run-dir   L:\hakios-artifacts\nx789j\stage2\restore `
    --backup-dir L:\hakios-artifacts\nx789j\backup `
    --collect-only --restore-a
  ```
- **Jailbreak Tweak Boot Loop (Safe Mode)**: Run `hot.py --port COM7 run /var/jb/bin/sh -c "touch /var/jb/.tweaks_disabled"` followed by `hot.py --port COM7 respring` to disable all `/var/jb` tweaks and uninstall the offending package in Sileo.

---

## 5. Repository Layout & Documentation Index

| Path | Description |
| :--- | :--- |
| [docs/issue_tracker.md](docs/issue_tracker.md) | Complete engineering log (`trial-41` → `trial-120`), upstream absorption matrix, and closed milestones |
| [docs/gpu_g2_t120.md](docs/gpu_g2_t120.md) | `trial-120` GPU G2 3-layer selective `RW_HOST` flush architecture & live 120 Hz benchmarks |
| [docs/gpu_g1_t117.md](docs/gpu_g1_t117.md) | Runtime v2 (`AdrenoMetal 0b7094bf + metal2vulkan 87a869f7`) P1–P6 & 5-scene verification |
| [docs/system_full_t119.md](docs/system_full_t119.md) | `[0, 14 GiB)` near-unpruned stock system expansion, blacklist, and 14 GiB 4-layer write lock |
| [docs/hfs_s2_t117.md](docs/hfs_s2_t117.md) | Static XNU integration of `hfs-715.120.4` for native RW `5.5 GiB` HFSX+Journal `/private/var` |
| [docs/jailbreak_t114.md](docs/jailbreak_t114.md) | `/var/jb` rootless jailbreak (Procursus / Sileo / ElleKit / OpenSSH) & pure `arm64` PAC fix |
| [docs/btaudio_t118.md](docs/btaudio_t118.md) / [docs/b1_sileo_anim_t118.md](docs/b1_sileo_anim_t118.md) | Bluetooth headset `BTAudioHALPlugin` audio & app-launch `1.0×` EDR / `6pt` corner fixes |
| `loader/` & `patches/uefi-nx789j/` | NX789J UEFI Loader (14 GiB hardware write lock, `PSCI_SYSTEM_OFF`, ZTE Memorydump clear) |
| `patches/xnu-12377/` | XNU `12377.121.6` patches & added drivers (`hakios_*`, `redwood_*`, `hfs`, `apfs`, `RedwoodGPU`, etc.) |
| `patches/gpu2/` | Reproducible pure-LF patches for `AdrenoMetal`, `metal2vulkan`, and `Mesa Turnip` + plugin source |
| `userland/` | `init.c`, `var_store.c`, `hotd.c`, `pandora_sink.c`, `inject_tweaks_nx789j.c`, `tweak_fpsmeter.m`, etc. |
| `scripts/` | Build/test scripts (`kernel/`, `gpu2/`, `userland/`, `pack/`) and host flashing/debug utilities (`host/`) |

---

## 6. Upstream Acknowledgments

This project builds directly upon the open-source Apple-on-Snapdragon ecosystem:
- [UniXNU](https://github.com/UniXNU/UniXNU) / [UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng) / [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) / [metal2vulkan](https://github.com/UniXNU/metal2vulkan)
- [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada) (SM8750 sibling baseline)
- `Mesa Turnip (Freedreno Gen8)`, `apple-oss-distributions/hfs`, `Procursus`, `ElleKit`, `Sileo`, and community contributors.
