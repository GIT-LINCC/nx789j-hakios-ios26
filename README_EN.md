# NX789J iOS 26 (`hakios` / `arm64e`) Dual-Boot Port — `v24-all-r5-beta` Pre-release

> **[English](README_EN.md) | [简体中文](README.md)** · **[GitHub Releases Boot & Font Images](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases)**

Source code, kernel/UEFI/GPU/baseband/camera patches, build recipes, and cross-platform safety-hardened flashing toolchain for running native **iOS 26.6.2 (`23G90`, `iPhone18,1` / `V53AP`, XNU `12377.121.6`)** on the **nubia RedMagic 10 Pro (`NX789J`, Snapdragon 8 Elite / SM8750, Adreno 830)** in a lossless **Slot A (iOS 26) + Slot B (Stock Rooted Android 15 fallback)** dual-boot setup.

> **Disclaimer & Scope**: The Git source tree stores pure source code, patches, build/flashing scripts, and documentation only (no disk images or closed-source firmware). [GitHub Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases) hosts lightweight pre-built boot images (`boot.img` + `vendor_boot.img`) and the CJK font bundle (`hkfont01.bin`), and intentionally **does not** distribute the `7.72 GiB` Apple IPSW-derived APFS root filesystem (build it locally from your own IPSW). This project is strictly for technical research and educational use; complete the binary-verified Slot A/B backup below and strictly obey the `LUN 5` zero-touch redline.

---

## 1. Current Verified Milestone: `v24-all-r5-beta` (5G/VoLTE Baseband + 1100 MHz GPU & Zero-Copy 120 Hz + `1.36 W` Deep Standby + Files/Share/Wi-Fi Fixes)

- **Latest Pre-release**: [`v24-all-r5-beta`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v24-all-r5-beta) (204 commits ahead of `trial-121`; earlier logs in [docs/issue_tracker.md](docs/issue_tracker.md) & [docs/scanout_sync_t121.md](docs/scanout_sync_t121.md))
- **Key Architectural Breakthroughs (`trial-121 → v24-all-r5-beta`)**:
  1. **5G/LTE Dual-SIM Baseband, VoLTE/IMS & SMS (`LUN 5` Permanently Read-Only)**: Read-only EFS gate + virtual baseband bridge (`mpss_probe=6`, `bb_efs=1`, `bb=1`, `bb_ipa=1`) bringing up 5G/LTE dual-stack data, VoLTE/IMS registration, and SMS MO/MT; SM8750 IPA GSI `INTID 464` 3-state IRQ hardening cuts spurious interrupts from `8.8%` to `0.08%` with `0` SSR while enforcing **zero writes to `LUN 5 (sdf)`**.
  2. **Adreno 830 Full `1100 MHz` + GPU Wave 1 (`RedwoodMetal_gpu11` + `Turnip gpu10`) + 3-Slot Zero-Copy 120 Hz Scanout**:
     - Unlocks full Fuse `0xe8` 15-step OPP up to **`1100 MHz`** & `18.6 GB/s` DDR bus; adds two-bucket `zpool 2.0 (192 MiB)` async pre-zeroing pool, lock-free Normal-NC fence polling, and 3-slot async zero-copy DPU scanout (`FB driver_us = 377 µs`);
     - Enables low-QoS background shader priming (116 iOS 26.6.2 metallibs) + cross-process read-only system shader cache + Turnip sync-storm elimination, cutting active gesture `>18 ms` tail frames to `53.08/1k`; 6-min active-fan 3D PBR soak holds **`180.99 FPS`** avg / **`176.00 FPS` P1 Low** at `76°C`.
  3. **Deep Screen-Off Standby (`~1.36 W`) & UFS 4.0 Dynamic Scaling**:
     - Adds **Core 0 PSCI C4 retention** (`core0_idle=1`, dark heartbeat `0.2 Hz`), **Goodix GT9916 dark power-off + parallel pre-wake** (`touch_sleep=2`, `~181 ms` wake, `0` fallbacks), **UFS 4.0 `403 ↔ 201.5 MHz` + CX/MX SVS scaling** (lock-protected synchronous scale-up before every I/O, 30/30 dark cold reads zero EIO), plus DWC3 `XFER_NOT_READY` & `battmgr` wake filtering;
     - Slashes dark `psci_c4/s` by **-70.6% (`1,096.9 → 322.9/s`)**, lowers total dark draw to **`~1.36 W`**, and boosts 5V/500 mA PC USB net charging `2.8×` to **`+1,024 mW (+139 mA)`**.
  4. **Native iOS App Usability & Full-Platform Peripherals**:
     - **Files.app Open & Long-Press Share**: Implements the 6 read-only APFS sync-root & purgeable `ffsctl` queries in HFSX `hfs_vnop_ioctl()` returning semantically exact zeros (fixing `LocalStorageFileProvider` `Cocoa 256`);
     - **ShareSheet, Wi-Fi Picker & VoiceMemos**: Adds sanitized on-demand `sharingd` (11 local MachServices, 0 collisions) + 6 Jetsam raises + VoiceMemos spatial-capture bypass; active Wi-Fi Settings picker scans bypass the 180 s passive touch-coalesce timer;
     - **Peripherals**: Dedicated earpiece `Receiver` HAL route, 3-sensor 2PD-PDAF + V3 video/HDR10/HLG/Action EIS, L1+L5 GNSS+IMU/Baro EKF, ST21NFC ISO-DEP/FeliCa bridge, and USB Host/PD telemetry.
- **Known Beta Work-in-Progress Items**:
  - 🎙️ **Voice Microphone Channel Tuning**: Verified on hardware that switching default capture from `AMIC1` to `AMIC3` boosts voice pickup by `+20.8 dB`; fix is currently in integration;
  - 🎮 **GPU Wave 2 (GMEM Hit Rate) & `core0_idle=2` Dual-Cluster `CL5`**: Resolving `fb_dyn` SYSMEM fallback (to unlock full 12 MiB on-chip GMEM) and targeting `< 1.0 W` dark standby;
  - 📷 **Stock Android Camera Parity (M2 → M4)**: OFE hardware parity is at `699/701 (99.72%)`; IPE680 backend alignment is in progress.

---

## 2. Hardware & Feature Support Matrix

| Subsystem | Status | Implementation & Verified Metrics |
| :--- | :---: | :--- |
| **Display & Animations** | ✅ Working | `1216×2688 @ 120 Hz` 3-slot zero-copy DPU scanout (`FB driver_us = 377 µs`), true 0-nit OLED sleep/wake (`~181 ms`), VBlank-synced AR-preserving backlight, B1-v2 `6.0 pt` full-screen corners |
| **GPU (Adreno 830)** | ✅ Working | Full **`1100 MHz`** + `RedwoodMetal_gpu11` (background shader priming + RO shared system cache + Reserve tuning) + `Turnip gpu10` (sync-storm fix) + `zpool 2.0 (192 MiB)`; 3D PBR soak `180.99 FPS` (`P1 Low 176 FPS`) |
| **5G/LTE Baseband & Calls** | 🧪 Beta | 5G/LTE dual-stack data, VoLTE/IMS registration, SMS MO/MT, dedicated earpiece `Receiver` route, IPA GSI `INTID 464` 3-state hardening (`0.08%` spurious, 0 SSR); **`LUN 5` permanently read-only** (`AMIC3` voice mic tuning in progress) |
| **Storage & Persistence** | ✅ Working | `7.720 GiB` 4-layer HW-RO APFS `/` + `5.5 GiB` native RW HFSX+Journal `/private/var` (with Files.app read-only APFS syncroot/purgeable compat) + `20 GiB` `HKFONT01` CJK fonts; UFS 4.0 `403↔201.5 MHz` + CX/MX SVS zero-EIO scaling |
| **Touch, Haptics & Fan** | ✅ Working | Goodix GT9916 dark power-off + parallel pre-wake (`touch_sleep=2`, `240 Hz`); AW86927 per-period first-difference linear haptics; physical mute slider HUD; active cooling fan PWM curve (`hw.nx789j_fan_auto=0/1/2`, `20,500 RPM` holding `76°C` under soak) |
| **Wi-Fi (WCN7851 / QCC2072)** | ✅ Working | `ath12k` 80 MHz 2SS VHT + RX A-MPDU, instant Settings active Wi-Fi scans, WPA2 Keychain persistence, 802.11 STA PS + PCIe ASPM L1SS |
| **Bluetooth 5.4 & Audio** | 🧪 Tuning | QCC2072 `3.2 Mbps` UART + RF NVM `gngbtnv20.b24` + stock `BTAudioHALPlugin`; dual `AW88261` speakers + dedicated earpiece route + `19.2 MHz` clock; VoiceMemos working (`AMIC1→AMIC3` voice pickup fix in progress) |
| **Multi-Camera & Video** | ✅ Working | Wide `OV50E40` (2PD-PDAF + 60 fps + HDR10/HLG + Action EIS), under-display Front `OV16A1Q` (`1.0×` FOV), Ultra Wide `OV50D40` (4K); stock OFE/IPE680 parity pipeline in progress |
| **Sensors, GNSS & NFC** | ✅ Working | SM8750 ADSP SSC 5/5 sensors + 1 s dark idle; L1+L5 GNSS + IMU/Baro EKF; ST21NFC ISO-DEP/FeliCa R/W bridge; event-driven `pmic_glink` + read-only `PMIH010X` charger telemetry |
| **Standby Power & Charging** | ✅ Optimized | Core 0 PSCI C4 + touch power-off + UFS dynamic scaling + DWC3/battmgr wake cuts; `322.9/s` dark wakes, `~1.36 W` dark draw, **`+1,024 mW (+139 mA)`** 5V/500 mA USB net charge (`<50 ms` OLED off & `PSCI_SYSTEM_OFF`) |
| **Apps & Rootless Jailbreak** | ✅ Working | Native Simplified Chinese + Pinyin; Files.app open/Share & third-party ShareSheet (`sharingd` on-demand) working; `/var/jb` rootless jailbreak (Procursus / Sileo / ElleKit / OpenSSH / TrollStore Lite) |
| **USB Debug & High-Speed Link** | ✅ Working | Dual-CDC: console (`SXNU1`) + `hotd` `22 MiB/s` high-speed link (transfer, hot-swap, `0.2 s` screenshots, 16-stream TCP/SSH tunnel) + USB Host class drivers & read-only USB-PD telemetry |
| **Hardware / Platform Limits** | ⚠️ Limited | Apple ID / iCloud / App Store / Biometrics (Apple SEP required), Apple Intelligence / ANE `.hwx` (no H18 ANE), RedMagic shoulder triggers/RGB (deferred to avoid blind writes) |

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
> - **[GitHub Pre-release (`v24-all-r5-beta`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v24-all-r5-beta)** is the latest pre-built beta Release (`boot.img`, `vendor_boot.img`, and `hkfont01.bin`), saving you from compiling UEFI, XNU, GPU2, and the baseband stack from scratch (for the older stable baseline, see [`trial-121`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/trial-121));
> - The **`7.72 GiB` APFS root filesystem (`system-full-t119.apfs`) is NOT hosted on GitHub Releases** — build it locally in Linux/WSL2 from your own legally obtained **`iPhone18,1_26.6.2_23G90_Restore.ipsw`** (Section 6) and place it into `./release/`.
> - **Upgrading from `trial-120` / `trial-121`**: `boot.img`, `hkfont01.bin`, and `system-full-t119.apfs` are unchanged; just download and extract `v24-all-r5-beta-boot-images.zip` and run Step 5 (preserving all `/private/var` data and jailbreak packages).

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

Download all assets from **[Releases (`v24-all-r5-beta`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v24-all-r5-beta)** into `./release/`:

| Asset | Size | Purpose |
| :--- | :---: | :--- |
| `v24-all-r5-beta-boot-images.zip` | `50.78 MiB` | Contains `boot.img` (UEFI, `8cef9672...`), `vendor_boot.img` (`v24-all-r5` full-platform XNU + 5G/VoLTE + GPU11/Turnip10 + deep standby + Files/Share/Wi-Fi fixes, `574a5b10...`), and `payload.json` / `manifest.json` / `vendor_boot.json` |
| `hkfont01.bin` + `hkfont01.bin.sha256` | `73.00 MiB` | `HKFONT01` CJK font bundle (flashed at `unixnu @ 20 GiB`, byte-identical to `trial-120/121`) |
| `SHA256SUMS.txt` | `< 1 KiB` | Complete SHA-256 manifest for the Release assets above |

Download via `gh` CLI (or browser) and unpack the boot images into `./release/v24-all-r5-beta/`:

```bash
mkdir release
gh release download v24-all-r5-beta -R GIT-LINCC/nx789j-hakios-ios26 -D ./release
python -m zipfile -e ./release/v24-all-r5-beta-boot-images.zip ./release/v24-all-r5-beta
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
python scripts/host/run_stage1_trial.py --trial-dir ./release/v24-all-r5-beta --backup-dir ./work/backup --run-dir ./work/run-v24r5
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
   # - https://github.com/superboyyy/hakios-arm64e-dada      (SM8750 sibling baseline with mkapfs.py / apfs-tool / userland)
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
| [docs/issue_tracker.md](docs/issue_tracker.md) | Complete engineering log (`trial-41` → `trial-129`), upstream absorption matrix, and closed milestones |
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
| `userland/` | `init.c`, `var_store.c`, `hotd.c`, `font_load.c`, `pandora_sink.c`, `camera_isp.c`, `inject_tweaks_nx789j.c`, etc. |
| `scripts/host/` | Cross-platform backup & flashing tools: `backup_stock_slots.py`, `flash_hkfont01.py`, `flash_system_full_t119.py`, `run_stage1_trial.py`, `slot_retry.py`, `hot.py` |

---

## 8. Upstream Acknowledgments

This project builds directly upon the open-source Apple-on-Snapdragon ecosystem:
- [UniXNU](https://github.com/UniXNU/UniXNU) / [UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng) / [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) / [metal2vulkan](https://github.com/UniXNU/metal2vulkan)
- [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada) (SM8750 sibling baseline) and [iola1999/hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel) / [hackios-xnu-userland](https://github.com/iola1999/hackios-xnu-userland) (SM8750 power/UFS/haptics/GPU reclaim upstream references)
- [IO-ZetZor/Visor-BootManager](https://github.com/IO-ZetZor/Visor-BootManager) (`BSD-2-Clause`, sub-pixel font primitives & JetBrains Mono glyphs used in the optional dual-boot menu)
- `Mesa Turnip (Freedreno Gen8)`, `apple-oss-distributions/hfs`, `Procursus`, `ElleKit`, `Sileo`, and community contributors.
