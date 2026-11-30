# NX789J iOS 26 (`hakios` / `arm64e`) Dual-Boot Port — `trial-130` Milestone

> **[English](README_EN.md) | [简体中文](README.md)** · **[GitHub Releases Boot & Font Images](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases)**

Source code, kernel/UEFI/GPU patches, build recipes, and cross-platform safety-hardened flashing toolchain for running native **iOS 26.6.2 (`23G90`, `iPhone18,1` / `V53AP`, XNU `12377.121.6`)** on the **nubia RedMagic 10 Pro (`NX789J`, Snapdragon 8 Elite / SM8750, Adreno 830)** in a lossless **Slot A (iOS 26) + Slot B (Stock Rooted Android 15 fallback)** dual-boot setup.

> **Disclaimer & Scope**: The Git source tree stores pure source code, patches, build/flashing scripts, and documentation only (no disk images or closed-source firmware). [GitHub Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases) hosts lightweight pre-built boot images (`boot.img` + `vendor_boot.img`) and the CJK font bundle (`hkfont01.bin`), and intentionally **does not** distribute the `7.72 GiB` Apple IPSW-derived APFS root filesystem (build it locally from your own IPSW). This project is strictly for technical research and educational use; complete the binary-verified Slot A/B backup below and strictly obey the `LUN 5` zero-touch redline.

---

## 1. Current Verified Milestone: `trial-129` (GPU M5/M6 Sync + 3-Sensor AF Camera + Event-Driven Power/UFS Scaling + Linear Haptics + Fan Curve & Noise Silence)

- **Latest Source Milestone**: `trial-129` (full `trial-41 → trial-129` engineering log in [docs/issue_tracker.md](docs/issue_tracker.md); scanout sync analysis in [docs/scanout_sync_t121.md](docs/scanout_sync_t121.md); future cellular baseband survey in [docs/baseband_upstream_notes.md](docs/baseband_upstream_notes.md))
- **Key Architectural Breakthroughs (`trial-120 → trial-129`)**:
  1. **Native `5.5 GiB` HFSX+Journal `/private/var` + 4-Layer HW Write Lock + `7.720 GiB` Near-Unpruned Stock System**: Statically integrates Apple `hfs-715.120.4` into XNU `12377` for `unixnu [14, 19.5 GiB)` (`/dev/ufs_var`) while locking `[0, 14 GiB)` system & `[20 GiB]` CJK fonts hardware read-only across 4 layers; optional `DualBoot v8r3` 120 Hz touch menu achieves pristine pre-handoff cleanup (`128 MiB lowdma`, 12/12 peripheral parity).
  2. **Adreno 830 GPU Upstream Sync (`trial-125v2`) + Tearing-Free 120 Hz Display (`trial-121 / 122v2`)**: Upgrades to **`UniXNU/AdrenoMetal a4f768f6` (PR #78 `M5.0` + `M6.2–M6.5` + PR #74 16B alignment) + `UniXNU/metal2vulkan 87a869f7` (all 14 bridge patches)**, paired with G2 3-layer selective `RW_HOST` flushing (`8 µs`), `MiniIOSurface` / `MiniIOMobileFramebuffer` scanout sync hardening, kernel `RedwoodGPU` cross-client VA/wired memory reclaim (**`1.21 GiB`** Wired RAM, **`1.44 ms`** scanout, `fStatStale=0/0`), and VBlank-synced AR-preserving OLED backlight control (`119 FPS`, `err=0`).
  3. **3-Sensor Camera + DW9784 VCM Autofocus + ARM64 NEON ISP (`trial-126v2`)**: Deterministic stock-calibrated tables bring up `OV50E40` Wide (`1920×1080@30 fps` + `DW9784` VCM AF), under-display Front `OV16A1Q` (`2304×1728`), and Ultra Wide `OV50D40` (`4K 3840×2160`) with stock `Camera.app` **`.5 / 1x / 2`** zoom switching and zero idle DMA retention (`active=0 dma_held=0`).
  4. **Event-Driven Power, UFS 403 MHz Scaling & Linear Haptics (`trial-122v2 / 127v2 / 128 / 129`)**: Exact system-wide `24→19.2 MHz` audio/haptic clock calibration (`ratio=1.0000`); 32-slot per-client RPMh ARC/BCM aggregator, event-driven `pmic_glink` + read-only SM8750 SPMI `PMIH010X CHGR` (`PPID 0x726`), RedMagic thermal zone telemetry, and SM8750 UFS `403 MHz` CX/MX corner + `50 ms` idle one-shot dynamic BW scaling; AW86927 per-period first-difference linear haptics (4-waveform tiering, off-resonance tracking, event-driven zero-poll sleep, net **`+71..+72 mA`** idle USB2 charging); zero `audiomxd` / `cloudd` / `analyticsd` / `powerlog` / `kvsd` XPC lookup noise; and opt-in RedMagic active fan hysteresis thermal curve (`hw.nx789j_fan_auto`, silent `0%` at boot).

---

## 2. Hardware & Feature Support Matrix

| Subsystem | Status | Implementation & Verified Metrics |
| :--- | :---: | :--- |
| **Display & Animations** | ✅ Working | `1216×2688 @ 120 Hz` OLED hardware DPU scanout, true 0-nit OLED sleep/wake, VBlank-synced AR-preserving OLED backlight (`119 FPS`, `err=0`), B1-v2 scoped `6.0 pt` full-screen corners + `1.0×` EDR |
| **GPU (Adreno 830)** | ✅ Working | `AdrenoMetal a4f768f6` (`M5.0` / `M6.2–M6.5` / PR #74) + `metal2vulkan 87a869f7` (14 bridge patches) + dual-ring `RedwoodGPU` with cross-client VA/memory reclaim; `1.21 GiB` Wired RAM, `1.44 ms` scanout, G2 selective flush, Liquid Glass blur |
| **Storage & Persistence** | ✅ Working | `7.720 GiB` 4-layer HW-RO near-unpruned APFS `/` + `5.5 GiB` native RW HFSX+Journal `/private/var` + `20 GiB` `HKFONT01` CJK fonts; SM8750 UFS `403 MHz` CX/MX corner & `50 ms` idle dynamic BW scaling (`hw.nx789j_ufs_power`) |
| **Touch, Haptics & Controls** | ✅ Working | Goodix GT9916 SPI + SM8750 TLMM falling-edge latch (`99.95%` capture, `240 Hz`); AW86927 per-period first-difference linear haptics (4-wav tiering, `5.75×` dynamic range, zero-poll sleep); RedMagic physical mute slider iOS 26 HUD; active cooling fan PM8550 9-bit PWM + opt-in hysteresis curve (`hw.nx789j_fan_auto=0/1/2`, `0%` silent at boot, verified `10,400 RPM @ 50%`) |
| **Wi-Fi (QCC2072)** | ✅ Working | `ath12k` 80 MHz 2SS VHT, Settings manual join (`MCLBYTES` `kern_event`), WPA2 Keychain persistence, 802.11 STA PS + PCIe ASPM L1 |
| **Bluetooth 5.4 & Headset Audio** | ✅ Working | QCC2072 `3.2 Mbps` PERI UART + production RF NVM `gngbtnv20.b24` (`+52 dB` RSSI, `-33..-41 dBm`) + stock 23G90 `BTAudioHALPlugin.driver` + transparent H4 ACL/SCO/ISO (`HCI-SCO 0x0c2f` ready) + `MiniIOHIDResource` |
| **Audio (Speakers & Mics)** | ✅ Working | Dual stereo speakers (`AW882xx`) + 4-mic ADSP capture (`dadamic=3`) + exact `19.2 MHz` system clock (`ratio=1.0000`) + zero `audiomxd` log storm |
| **3-Sensor Camera & AF** | ✅ Working | Wide `OV50E40` 1080p + `DW9784` VCM AF, under-display Front `OV16A1Q` (`2304×1728`), Ultra Wide `OV50D40` (`4K`); stock `Camera.app` `.5 / 1x / 2` switcher + ARM64 NEON ISP + zero idle DMA retention |
| **Sensors, Battery & Location** | ✅ Working | SM8750 ADSP FastRPC + SSC 5/5 sensors (accel/gyro/anti-crosstalk under-display ALS/`ak0991x` 3D Compass), `locationd` + Wi-Fi WPS; event-driven `pmic_glink` + read-only `PMIH010X CHGR` + RedMagic thermal zones, net-positive 500 mA USB2 idle charging (verified up to `+71..+72 mA`) |
| **Power & Shutdown** | ✅ Working | `<50 ms` irreversible OLED black screen on slide-to-power-off (zero status-bar ghosting), `~2–3 s` shutdown, `PSCI_SYSTEM_OFF` true hardware power-off |
| **Localization & Rootless Jailbreak** | ✅ Working | Full native Simplified Chinese + Pinyin predictive keyboard; `/var/jb` rootless jailbreak (Procursus 1800 / `dpkg` / `apt` / `Sileo 2.5.1` / `ElleKit 1.2` / `OpenSSH 9.7` / `PreferenceLoader`); pruned-daemon XPC lookup noise silenced |
| **USB Debug & High-Speed Link** | ✅ Working | Dual-CDC: console (`SXNU1`) + `hotd` `22 MiB/s` high-speed link (auto-detected by VID/PID; file transfer, hot-swap, `0.2 s` screenshots, and 16-stream TCP/SSH tunnel) |
| **Hardware / Platform Limits** | ⚠️ Limited | Apple ID / iCloud / App Store / Biometrics (Apple SEP required), Apple Intelligence / ANE `.hwx` (no H18 ANE), RedMagic shoulder triggers/RGB (deferred to avoid blind register writes), cellular voice/data (deferred Step 42 survey; `LUN 5` permanently write-blocked) |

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
> - **[GitHub Release (`trial-120`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/trial-120)** is the latest published pre-built Release (`boot.img`, `vendor_boot.img`, and `hkfont01.bin`), saving you from compiling UEFI, XNU, and GPU2; to build the newest `trial-121 → trial-129` source features (GPU M5/M6, 3-sensor AF camera, event-driven power/UFS scaling, linear haptics, and fan thermal curve), follow Section 6;
> - The **`7.72 GiB` APFS root filesystem (`system-full-t119.apfs`) is NOT hosted on GitHub Releases** — build it locally in Linux/WSL2 from your own legally obtained **`iPhone18,1_26.6.2_23G90_Restore.ipsw`** (Section 6) and place it into `./release/`.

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

Download all assets from **[Releases (`trial-120`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/trial-120)** into `./release/`:

| Asset | Size | Purpose |
| :--- | :---: | :--- |
| `trial-120-boot-images.zip` | `34.63 MiB` | Contains `boot.img` (UEFI), `vendor_boot.img` (XNU + GPU G2), and `payload.json` / `manifest.json` / `vendor_boot.json` |
| `hkfont01.bin` + `hkfont01.bin.sha256` | `73.00 MiB` | `HKFONT01` CJK font bundle (flashed at `unixnu @ 20 GiB`) |
| `SHA256SUMS.txt` | `< 1 KiB` | Complete SHA-256 manifest for the Release assets above |

Download via `gh` CLI (or browser) and unpack the boot images into `./release/trial-120/`:

```bash
mkdir release
gh release download trial-120 -R GIT-LINCC/nx789j-hakios-ios26 -D ./release
python -m zipfile -e ./release/trial-120-boot-images.zip ./release/trial-120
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
python scripts/host/run_stage1_trial.py --trial-dir ./release/trial-120 --backup-dir ./work/backup --run-dir ./work/run-t120
```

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
