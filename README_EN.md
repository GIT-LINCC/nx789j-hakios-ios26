# NX789J iOS 26 (`hakios` / `arm64e`) Dual-Boot Port

> **[English](README_EN.md) | [简体中文](README.md)** · **[GitHub Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases)** · **[Full Roadmap & Benchmarks](docs/stock_parity_roadmap.md)**

Source code, kernel/UEFI/GPU/baseband/camera patches, and cross-platform flashing tools for running native **iOS 26.6.2 (`23G90`, `iPhone18,1`, XNU `12377.121.6`)** on the **nubia RedMagic 10 Pro (`NX789J`, SM8750 / Adreno 830)** in a lossless **Slot A (iOS 26) + Slot B (Stock Android 15 fallback)** dual-boot layout.

> **Scope & Safety Notice**:
> - This repository hosts source code, patches, scripts, and docs only. [Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases) provide boot images (`boot.img`, `vendor_boot.img`) and the CJK font bundle (`hkfont01.bin`), and **do not** redistribute the `7.72 GiB` Apple IPSW-derived rootfs (build it locally from your own IPSW).
> - Flashing carries risk: always back up Slot A/B first, and **NEVER write to `LUN 5 (sdf)`** (IMEI / RF calibration) or modify `boot_b` / `vendor_boot_b`.
> - Parts of the docs were organized with AI assistance; treat actual on-device behavior as ground truth.

---

## 1. Status & Highlights

Latest pre-built Release: **[`v79`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v79)** (`2027-01-02`), shipping **`12.69 GiB` usable RAM, NativeMetal A830 default-ON (with P3 XR10 & CoreImage extern shaders), on-demand full CPU headroom & non-SME family parity (fixing WeChat scan SIGILL), self-healing multitasking anti-flash GPU sync, zero-SSR 5G NR SA / VoNR cold-boot & physical SIM hot-swap recovery (with SIM phone number display & 2h+ stability), 100% zero-VM iMessage / FaceTime bidirectional A/V & Call History, multi-region App Store switcher (`RedwoodStoreSwitch`) & native squircle icons, non-SEP Self-2FA, smooth 120 Hz Settings & full features (Screen Time/Search/Wallet/Storage/Battery Health/iCloud Backup/Dictionaries), built-in Apple apps parity (Photos markup, Preview, Reminders, Home, Find My, Watch Gallery, Games/Podcasts/Books), ADSP 9-axis fused Compass, Wi-Fi firmware auto-recovery, landscape Liquid Glass fixes, and 3rd-party neural IME stability**. Full engineering logs live in [docs/stock_parity_roadmap.md](docs/stock_parity_roadmap.md).

| Subsystem | Status | Notes |
| :--- | :---: | :--- |
| Display & Touch | Working | 1216×2688 @ 120 Hz zero-copy DPU scanout, flicker-free `120/60/30 Hz` drop, outdoor HBM, smooth dimming & 0-nit sleep; GT9916 20 MHz GSI DMA + stock THP (~449 Hz); landscape Liquid Glass, rotation half-black & swipe-up multitasking flash fixes |
| GPU (Adreno 830) | Working | Up to 1100 MHz; defaults to pure native **[NativeMetal A830](https://github.com/GIT-LINCC/NativeMetal)** (zero-reflash Turnip fallback) with P3 XR10, CoreImage extern shaders, OpenGL ES video & per-ring GPU hang self-heal; Wuthering Waves 60 FPS / RE4 30+ FPS; GB5 Compute ~24,200 / GB7 GPU ~20,100 |
| Hardware Video Codec | Working | System-wide Iris VPU v3.5 (`libredwood-vt.dylib`), H.264/HEVC 4K & 10-bit P010/HLG |
| CPU, RAM & Charging | Working | **`12.69 GiB` usable RAM** (64 GiB dedicated kernel heap); 7-core Oryon on-demand full headroom (GB7 SC ~2,450 / MC ~8,250) + non-SME A17 Pro CPU family parity (fixes WeChat scan `SIGILL`) + 6-tier thermal slew & PWM fan; 2S PD/PPS thermal FCC, charge cap & bypass charging |
| 5G/LTE & Calls | Working | 5G NR SA / LTE data, VoNR / VoLTE calls, SMS, automatic SIM phone number display, earpiece + voice mic; zero-SSR physical SIM hot-swap with instant recovery, 2h+ stable camp; `LUN 5` permanently read-only |
| Wi-Fi 7 & Bluetooth 5.4 | Working | WCN7860 80 MHz 2SS (HW checksum offload, L1.1 power saving, instant toggle/scan, firmware RDDM hot-reset auto-recovery), QCC2072 BT & BT audio |
| Storage & Persistence | Working | Native 31-slot UFSHCI 4.0; RO APFS `/` + writable HFSX `/private/var` (dynamic single/dual partition & lossless online expansion, FPFS / `clonefile`, software Data Protection metadata unblocking `MobileAsset`) + full `/private/var/mobile` USB MTP |
| Audio, Haptics & Sensors | Working | Dual 1115K SmartPA acoustic parity & auto low-latency game audio, AW86927 haptics (CoreHaptics sharpness), ADSP sensors & native 9-axis fused Compass (`rotv`/`mag_cal`), L1+L5 GNSS, ST21NFC, mute slider |
| Apple Services & Built-in Apps | Working (non-ADP) | Zero Mac / zero VM: Apple ID sign-in (zero cold-boot re-auth prompt), App Store native squircle icons & in-kernel FairPlay page decryption, **`RedwoodStoreSwitch` multi-region switcher**, iCloud / Drive, standalone APNs, **Self-2FA**, **iMessage (email) & FaceTime bidirectional A/V + Recents**; smooth 120 Hz Settings with working Screen Time & widget, search bar, Wallet, Storage, Battery Health, instant iCloud Backup & Dictionary downloads, plus Photos markup, Preview create/scan, Watch Face Gallery, Find My (non-SEP), Reminders, Home, Games, Podcasts & Books ([App Store Guide](docs/fairplay_appstore_guide.md) · [iCloud/APNs/2FA Guide](docs/icloud_apns_guide.md)) |
| Jailbreak & USB Debug | Working | `/var/jb` rootless jailbreak (Procursus / Sileo / OpenSSH), Dual-CDC console + `hotd` high-speed tunnel (output-cap deadlock hardened) & DWC3 USB self-heal, 512 MiB budget for 3rd-party neural keyboards (e.g. WeType) |
| Multi-Camera (4 Lenses) | Usable (Tuning) | Main / UW / 2x ISZ / Front UDC running stock MFNR/HDR libs; outdoor backlit & extreme low-light still differ from stock Android |
| Limits & TODOs | Limited / Open | No Face ID / Touch ID, iCloud ADP (no SEP), or Apple Intelligence (no ANE); SIM phone-number iMessage PNR (`P3-8c`), shoulder triggers (`P3-8`), close-proximity dual-phone howling tuning (`P3-8f`), and full 8-core boot (`P3-8g`, long-term) remain open |

---

## 2. Verified Baseline & Variant Compatibility

- **Verified Baseline**: RedMagic 10 Pro (`NX789J`, rev `NX789J_V1AMB`, `16 GB` RAM, global 7050 mAh) running `RedMagicOS 10.0.10MR1_NX789J_EEA` (Android 15, A/B firmware slots aligned).
- **Other Variants**: Because the pre-built `boot.img` embeds UEFI drivers and a `16 GB` `MemoryMap` from the Android 15 unit above, **RedMagic 10 Pro+ (24 GB)**, **12 GB units**, **other CN ROMs**, or **Android 16 (RedMagicOS 11)** may encounter touch/fan/Bluetooth issues.
  - **Do NOT** wipe Android to downgrade, and **NEVER** cross-flash `xbl_a`/`tz_a`/`aop_a` onto Slot A (ARB fuses can brick into EDL 9008);
  - On other Android 15 builds, extract your own `.efi` drivers with `scripts/uefi/extract-uefi-drivers.py` and rebuild `boot.img`.

<details>
<summary><b>Hit peripheral issues on a non-baseline unit? Click for the compatibility issue checklist</b></summary>

Open an issue at **[GitHub Issues](https://github.com/GIT-LINCC/nx789j-hakios-ios26/issues)** titled `[Compat] <Model & RAM> <Android/RedMagicOS Version> - <Symptom>` (**never upload IMEI, serial numbers, or `LUN 5` dumps**) with:
1. Android `_b` device info:
   ```bash
   adb shell "getprop ro.product.model; getprop ro.product.name; getprop ro.build.display.id; getprop ro.build.version.release; getprop ro.boot.hardware.revision; getprop ro.boot.slot_suffix; head -n 1 /proc/meminfo"
   ```
2. Release tag / commit used and which peripherals work or fail.
3. Full iOS console CDC serial boot log (e.g. `COM6` on Windows, `115200 8N1`, keeping `hakios:`, `nxtouch:`, `rm-fan:`, `bt:`, `wifi:`); if `hotd` connects, also attach:
   ```bash
   python scripts/host/hot.py sysctl hw.nx789j_touch_power
   python scripts/host/hot.py sysctl hw.nx789j_fan_stats
   python scripts/host/hot.py sysctl hw.nx789j_bt_stats
   ```
4. (Optional) Redacted Android `/proc/iomem` or `sgdisk --info=13 /dev/block/sda`.

</details>

---

## 3. Deployment & Flashing Guide (Cross-Platform)

> **Upgrading from `v78` / `v77` / `v76` / `v58-*` / `v24-*`**: `boot.img`, `hkfont01.bin`, and `system-full-t119.apfs` are unchanged. Download and extract `v79-boot-images.zip` and jump straight to **Step 5** (preserves all `/private/var` data and jailbreak state).

### 1. Prerequisites & Assets

- **Phone**: Unlocked bootloader, running **Android 15 on Slot B (`_b`)** with root (`adb shell su -c id` returns `uid=0`), USB debugging authorized, battery `≥ 40%`.
- **Host (Windows / macOS / Linux)**: Python `3.10+` and `adb` / `fastboot` (pass `--serial <ID>` or set `ADB_SERIAL` if multiple devices are connected):
  ```bash
  git clone https://github.com/GIT-LINCC/nx789j-hakios-ios26.git
  cd nx789j-hakios-ios26
  pip install pyserial Pillow
  ```
- **Download Release & stage your rootfs**: Grab `v79-boot-images.zip` and `hkfont01.bin` (+ `.sha256`) from **[Releases (`v79`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v79)** into `./release/`:
  ```bash
  mkdir release
  gh release download v79 -R GIT-LINCC/nx789j-hakios-ios26 -D ./release
  python -m zipfile -e ./release/v79-boot-images.zip ./release/v79
  ```
  Build `system-full-t119.apfs` (+ `.sha256`) locally from your own `iPhone18,1_26.6.2_23G90_Restore.ipsw` (Section 4) and place them into `./release/`.

### 2. Golden Backup of Stock Slot A & Slot B (Mandatory)

From **Android `_b`** (binary-safe across platforms; avoids PowerShell redirection corruption):

```bash
python scripts/host/backup_stock_slots.py --out ./work/backup
```

Saves all 4 stock slot images and `sha256sums.json` into `./work/backup/` as the verified Slot B baseline.

### 3. Partition Layout (Tail of LUN 0, 4-Layer Hardware Write Lock)

Carve iOS storage from the tail of Android `userdata` using **[skyward-nx789j](https://github.com/GIT-LINCC/skyward-nx789j)** Recovery or `sgdisk`. `v78`+ supports **256 GB / 512 GB / 1 TB dynamic sizing** with zero rebuild and lossless online expansion (see **[docs/storage_expand_unixnu_var.md](docs/storage_expand_unixnu_var.md)**):

| Layout | Partitions | Hardware Access | Purpose |
| :--- | :--- | :--- | :--- |
| Single-Partition | `unixnu` (`sda13`, `32 GiB` default or custom `18–526 GiB`) | First `14 GiB` 4-layer RO; `[14 GiB, end)` sole RW | First `7.72 GiB` holds RO APFS rootfs; remainder auto-formats as HFSX `/private/var` |
| Dual-Partition (Recommended) | `unixnu` (`14 GiB` or legacy `32 GiB`) + `unixnu_var` (`sda14`, `4–512 GiB`) | `sda13` 100% RO; `unixnu_var` sole RW | Dedicated `/private/var`; lossless expansion keeping old 18 GiB volume as backup |

> Four layers (UEFI `loader.c`, XNU `redwood_ufs.c`, `redwood_ufshc` doorbell fence, and RO APFS mount) keep Android partitions, `userdata`, backup GPT, RO APFS, and `LUN 5 (sdf)` strictly non-writable.

For the default `32 GiB` single partition, verify in Android `_b`:

```bash
adb shell "su -c 'readlink -f /dev/block/by-name/unixnu; blockdev --getsize64 /dev/block/by-name/unixnu'"
# Expected: /dev/block/sda13 and 34359738368
```

### 4. Flash CJK Fonts & System Image

Keep the phone in **Android `_b`** (chunked SHA-256 + full readback + Slot B protection):

```bash
# 1. CJK font bundle (first install only)
python scripts/host/flash_hkfont01.py --image ./release/hkfont01.bin --dry-run
python scripts/host/flash_hkfont01.py --image ./release/hkfont01.bin --backup-dir ./work/backup

# 2. Validate & flash 7.72 GiB APFS rootfs (omit --allow-blank-hfs when upgrading existing data)
python scripts/host/flash_system_full_t119.py --image ./release/system-full-t119.apfs --dry-run
python scripts/host/flash_system_full_t119.py --image ./release/system-full-t119.apfs --backup-dir ./work/backup --allow-blank-hfs
```

### 5. Single-Trial Flash & Boot into iOS 26

```bash
python scripts/host/run_stage1_trial.py --trial-dir ./release/v79 --backup-dir ./work/backup --run-dir ./work/run-v79
```
> Append `--allow-any-prior-a` if Slot A already holds an earlier test `vendor_boot_a`.

Verifies Slot B against `./work/backup/`, flashes & verifies `boot_a`/`vendor_boot_a`, validates all 6 LUN GPT CRCs, arms **single-trial boot (`retries=1`)**, and reboots. First boot reaches Home Screen in `~35–45 s` and auto-formats persistent HFSX `/private/var`.

### 6. Daily Dual-Boot, High-Speed USB & Recovery

- **Return to Android `_b`**: Reboot/power-off from iOS (`retries=1` falls back to Slot B automatically), or send `SXNU1 REBOOT` on the console CDC port.
- **Boot back into iOS 26**: Re-run Step 5 from Android `_b` (skips identical partitions and re-arms Slot A); for dev trial images, `python scripts/host/flash_trial.py --trial-dir <dir> --wait-ios` handles reboot + flashing in one command.
- **Optional On-Device Dual-Boot Menu**: Build a 120 Hz touch boot menu locally from your own `./work/backup/boot_b.img` via [`dualboot/`](dualboot/) — see **[docs/dualboot.md](docs/dualboot.md)**.
- **High-Speed USB & Zero-Wi-Fi SSH Tunnel (`22 MiB/s`)**:
  ```bash
  python scripts/host/hot.py ping
  python scripts/host/hot.py tunnel 2222 127.0.0.1:22
  ```
- **One-Command Stock Slot A Restore** (from Android `_b`):
  ```bash
  python scripts/host/run_stage1_trial.py --trial-dir ./release/v79 --backup-dir ./work/backup --run-dir ./work/restore --collect-only --restore-a
  ```
- **Jailbreak Safe Mode**: Run `python scripts/host/hot.py run /var/jb/bin/sh -c "touch /var/jb/.tweaks_disabled"` then `python scripts/host/hot.py respring`.

---

## 4. Building From Source (Linux / WSL2)

Requires **Ubuntu 24.04 (Linux / WSL2)** with `≥ 16 GB` RAM and `≥ 60 GB` free disk.

1. **Build `system-full-t119.apfs` Only (to pair with Release boot images)**:
   - Prepare `iPhone18,1_26.6.2_23G90_Restore.ipsw`, iPhoneOS SDK, an AEA decryptor (e.g. `blacktop/ipsw`), [hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada) (`mkapfs.py`/`apfs-tool`/`xnu-clang`/`codesign`), and [apfsprogs](https://github.com/linux-apfs/apfsprogs) (`apfsck`).
   - Point the path constants at the top of `scripts/userland/build_jb_t114.py` and `scripts/userland/build_system_full_t119.py` to your workspace/IPSW, then run:
     ```bash
     python3 scripts/userland/build_jb_t114.py
     python3 scripts/userland/build_system_full_t119.py --local --workers 6
     ```
2. **(Optional) Full Rebuild of UEFI / XNU / GPU / `vendor_boot.img`**:
   - **Upstream & companion baselines**: [UniXNU/uefi-sheng](https://github.com/UniXNU/uefi-sheng) (`66421cb`), [xnu](https://github.com/apple-oss-distributions/xnu) (`12377.121.6`), [hfs](https://github.com/apple-oss-distributions/hfs) (`715.120.4`), [GIT-LINCC/NativeMetal](https://github.com/GIT-LINCC/NativeMetal) (`nx789j-a830-mainline` @ `dc1bba3`, forked from [UniXNU/NativeMetal](https://github.com/UniXNU/NativeMetal) `100be55` + PR #93/#108), [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) (`a4f768f6`), [metal2vulkan](https://github.com/UniXNU/metal2vulkan) (`87a869f7`), [Mesa Turnip](https://gitlab.freedesktop.org/mesa/mesa) (`85fda3b`), [apple-auth](https://github.com/apple-auth/apple-auth) (`v0.1.6`), [MbedTLS](https://github.com/Mbed-TLS/mbedtls) (`v3.6.2`).
   - **UEFI & Loader**: Extract your stock `.efi` drivers via `scripts/uefi/extract-uefi-drivers.py` (list in [patches/uefi-nx789j/excluded-binaries.txt](patches/uefi-nx789j/excluded-binaries.txt)), then run `scripts/uefi/build_uefi_nx789j.sh` and `scripts/uefi/build_loader_nx789j.sh`.
   - **Kernel**: Run `scripts/kernel/build_usbcdc_12377.py`, `scripts/kernel/build_ath12k_nx789j.sh`, and `scripts/kernel/build_kernel_perf1.sh`.
   - **GPU & Image Pack**: Clone [GIT-LINCC/NativeMetal](https://github.com/GIT-LINCC/NativeMetal) (default branch `nx789j-a830-mainline`), apply `patches/gpu2/nm-a830-mesa-85fda-opt.patch` on Mesa `85fda3b`, build `libNativeMetalA830.dylib` and `RedwoodMetal_gpu67` with `scripts/gpu2/build_mesa_nm_a830.py`, `scripts/gpu2/build_nativemetal_a830.py`, and `scripts/gpu2/build_metal_g67_w75_nm.py`, then run `scripts/pack/pack_t155_full_platform.py` (now defaults to NativeMetal A830 `gpu67-tu42-nm830` with Turnip fallback; pass `--no-nativemetal` for legacy Turnip-only) to pack `vendor_boot.img`.
   - **Optional Dual-Boot Menu**: Run `dualboot/scripts/build_dualboot_boot_img.py` per [docs/dualboot.md](docs/dualboot.md).

---

## 5. Documentation & Directory Index

| Path | Description |
| :--- | :--- |
| [docs/stock_parity_roadmap.md](docs/stock_parity_roadmap.md) | Full stock-parity roadmap, Waves 60–105 & NativeMetal A830 benchmarks |
| [docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md) | Zero-VM App Store FairPlay enrollment & `RedwoodStoreSwitch` multi-region switcher |
| [docs/icloud_apns_guide.md](docs/icloud_apns_guide.md) | Non-SEP iCloud, zero-VM standalone APNs, Self-2FA, iMessage & FaceTime guide |
| [docs/storage_expand_unixnu_var.md](docs/storage_expand_unixnu_var.md) | Dynamic partitioning & lossless expansion guide (256 GB / 512 GB / 1 TB) |
| [docs/dualboot.md](docs/dualboot.md) & `dualboot/` | Optional 120 Hz touch dual-boot menu build & rescue guide |
| `loader/` & `patches/uefi-nx789j/` | NX789J UEFI Loader (14 GiB write lock) & UEFI patches |
| `patches/xnu-12377/` & `usbcdc/` | XNU `12377.121.6` patches, peripheral drivers & Dual-CDC USB stack |
| `patches/gpu2/` & `scripts/gpu2/` | Adreno 830 [NativeMetal](https://github.com/GIT-LINCC/NativeMetal) / AdrenoMetal / Turnip patches & build scripts |
| `userland/` & `scripts/host/` | Userland daemons/hooks & cross-platform backup, flashing, and `hot.py` tools |

---

## 6. License & Acknowledgments

Because this repository includes Apple XNU/HFS derivatives (`APSL-2.0`, incompatible with GPL), licensing is applied **per file via `SPDX-License-Identifier`** (see [NOTICE](NOTICE)):

- **Original userland components & FairPlay / APNs toolkits** (marked files in `userland/`, `scripts/fairplay/`, `scripts/apns/`): **[GPL-3.0-or-later](LICENSE.GPL-3.0)** *(earlier MPL-2.0 commits remain available under their published terms)*;
- **Other original scripts, non-APSL patches & docs**: **[MPL-2.0](LICENSE)**;
- **Upstream derivatives retain their original licenses**: XNU/HFS patches (`APSL-2.0`), UEFI/`loader/` (`BSD-2-Clause-Patent`; `dualboot/` font `BSD-2-Clause`), `usbcdc/` & `libdeflate/` (`MIT`), and `patches/gpu2/` per upstream.
- **Reuse & Attribution (including AI-assisted ports)**: Keep per-file `SPDX-License-Identifier`, copyright, and upstream URL headers intact, and credit [`GIT-LINCC/nx789j-hakios-ios26`](https://github.com/GIT-LINCC/nx789j-hakios-ios26) in your derivative `README.md` (templates in [NOTICE](NOTICE)).

**Acknowledgments**: [UniXNU](https://github.com/UniXNU/UniXNU) / [NativeMetal](https://github.com/UniXNU/NativeMetal) / [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) / [metal2vulkan](https://github.com/UniXNU/metal2vulkan), [hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada), [hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel), [skyward-nx789j](https://github.com/GIT-LINCC/skyward-nx789j), [apple-auth](https://github.com/apple-auth/apple-auth), [appleseum](https://github.com/hyperion-cs/appleseum), [iauth](https://github.com/tiann/iauth), [iOSStore](https://github.com/WindySha/iOSStore), [Unicorn](https://github.com/unicorn-engine/unicorn), [Visor-BootManager](https://github.com/IO-ZetZor/Visor-BootManager), [unfairplay](https://github.com/DrWhax/unfairplay), Mesa Turnip, Procursus, ElleKit, and Sileo.
