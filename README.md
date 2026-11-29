# NX789J iOS 26 (`hakios` / `arm64e`) 双系统移植项目 — `trial-121` 里程碑

> **[简体中文](README.md) | [English](README_EN.md)** · **[GitHub Releases 刷机启动/字体镜像](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases)**

本项目为 **努比亚红魔 10 Pro（`NX789J`，Snapdragon 8 Elite / SM8750，Adreno 830）** 运行原生 **iOS 26.6.2（`23G90`，`iPhone18,1` / `V53AP`，XNU `12377.121.6`）** 的开源源码、内核/UEFI/GPU 补丁、构建与安全刷机工具链，采用 **Slot A（iOS 26）+ Slot B（原厂 Root Android 15，只读保底）** 无损双系统架构。

> **免责声明与仓库边界**：本 Git 仓库正文仅包含纯源码、补丁、构建/打包/刷机脚本与技术文档，不包含大体积镜像或闭源固件；[GitHub Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases) 仅提供轻量级的预编译启动镜像（`boot.img` + `vendor_boot.img`）与 CJK 字体包（`hkfont01.bin`），**不托管** `7.72 GiB` 的 Apple IPSW 衍生系统镜像（需使用自备原厂 IPSW 本地组装）。本项目仅供技术研究与学习交流，刷机存在风险，请务必按教程完成原厂 A/B 槽二进制校验备份，并严守 `LUN 5` 零触碰红线。

---

## 一、当前验证里程碑：`trial-121`（扫描同步双保险 + 上游 PR #74 + Step 28D 全栈闭环）

- **最新源码标签**：`trial-121` / `milestone-t121-scanout-sync-and-iosurface-usecount`（详细排障与遥测见 [docs/scanout_sync_t121.md](docs/scanout_sync_t121.md)）
- **核心架构突破**：
  1. **原生 `5.5 GiB` HFSX+Journal 持久数据卷（`var_fs=hfs`）**：在 XNU `12377` 中静态集成 Apple 开源 `hfs-715.120.4`，直接挂载 `unixnu [14, 19.5 GiB)`（`/dev/ufs_var`）作为原生可写 `/private/var`，**净释放 `916 MiB` Wired RAM**（稳态 Wired RAM 仅 `~1.32 GiB`，总可用内存 `>4.4 GiB`），彻底告别 `ramfs` + 关机全量打包。
  2. **四层硬件写锁收紧至 `[14, 19.5 GiB)` + `7.720 GiB` 近全量原厂系统**：退役 `[6, 14 GiB)` 旧 `var_store` 槽位，在 UEFI Loader、XNU `redwood_ufs`、XNU `redwood_ufshc` 与 APFS VFS 四层将写权限锁死在 `[14, 19.5 GiB)`（`[0, 14 GiB)` 系统区与 `[20 GiB]` 字体区硬件只读）；产出并双引擎验真 **`7.720 GiB`** 近全量原厂系统（`231,508` 文件，`apfsck -cw clean` + `278,310` 条目全回读 PASS）。
  3. **新一代 Adreno 830 GPU 运行时 + G2 三层按需 `RW_HOST` 冲刷 + `trial-121` 扫描同步双保险与 B1-v2 精准全屏圆角（满血 120 Hz 无撕裂）**：升级至 **`UniXNU/AdrenoMetal 0b7094bf` + `UniXNU/metal2vulkan 87a869f7`**（Runtime v2 + P1–P6 + 上游 PR #74 16 B `IOSurface` 行对齐修复 SF Symbols），叠加 G2 三层按需宿主缓存冲刷（`8 µs` / `90 KB`，-99.89%）；在 `trial-121` 中为 `backboardd` 写表面提交增加精准同步等待，在内核 `MiniIOSurface` / `MiniIOMobileFramebuffer` 中新增 `MiniIOSurfaceSetKernelUse` 及 `scanout()` 完成后再释放 `fSwapLock`（彻底根治锁屏唤醒/息屏/多任务黑带与 64 px 锯齿撕裂，连续 6 窗口 `fStatStale=0/0`、`fStatHeld=0`、驱动耗时 `1.59–2.64 ms`、中位帧间隔 `< 9–10 ms`），同时将 `SpringBoard` `6pt` 圆角收束至 6 个全屏终态 `SBSwitcherModifier`（100% 保留原生灵动岛圆角、多任务大圆角卡片与大圆角丝滑过渡至物理屏边缘，`vendor_boot_a` Payload `36.81 / 95.90 MB`）。

---

## 二、硬件与系统功能支持矩阵

| 子系统 | 状态 | 实现要点与实测指标 |
| :--- | :---: | :--- |
| **显示与动效** | ✅ 完整 | `1216×2688 @ 120 Hz` OLED 硬件 DPU 直扫、真 0-nit OLED 息屏与可靠唤醒（`DCS 0x0A 0x98↔0x9C`）、`6.0 pt` 物理圆角对齐 + `1.0×` EDR 消除展开动画亮度跳变与四角突现 |
| **GPU（Adreno 830）** | ✅ 完整 | `RedwoodMetal_t120`（`16.45 MB`）+ `libvulkan_freedreno_t120.dylib` + `RedwoodGPU` 双环抢占；G2 三层按需冲刷（`8 µs/sub`）、GPU Compute 90° 横屏旋转（P4）、YCbCr 相机着色器、Liquid Glass 实时高斯模糊 |
| **存储与持久化** | ✅ 完整 | `7.720 GiB` 只读近全量 APFS `/` + `5.5 GiB` 原生可写 HFSX+Journal `/private/var`（跨系统升级与冷启零丢失）+ `20 GiB` `HKFONT01` 自动 CJK 字体 VFS 重定向 |
| **触控与物理按键** | ✅ 完整 | Goodix GT9916 SPI + SM8750 TLMM 硬件下降沿锁存（`99.95%` 捕获、`240 Hz` 轨迹）；电源/音量键；红魔物理静音滑块原生 iOS 26 胶囊 HUD；内置主动散热风扇 PM8550 9-bit PWM（开机默认 `0%` 静默） |
| **Wi-Fi（QCC2072）** | ✅ 完整 | `ath12k` 80 MHz 2SS VHT 满速联网、Settings 手动连网零报错（`MCLBYTES` `kern_event`）、WPA2 钥匙串持久化、802.11 STA PS + PCIe ASPM L1 节能 |
| **蓝牙 5.4 与耳机音频** | ✅ 完整 | QCC2072 `3.2 Mbps` PERI UART + 生产射频配置 `gngbtnv20.b24`（`+52 dB` RSSI，`-33..-41 dBm`）+ 23G90 原厂 `BTAudioHALPlugin.driver` A2DP 耳机输出 + `MiniIOHIDResource` |
| **音频（扬声器与麦克风）** | ✅ 完整 | 双扬声器（AW882xx）+ 4 麦 ADSP 录音链路（`dadamic=3`） |
| **相机（OV50E40）** | ✅ 完整 | 原生 `Camera.app` 照片 / 1080p SDR 视频 / 全景实时取景与拍摄、自动按需上下电、直通 `Photos.app` 图库 |
| **传感器、电池与定位** | ✅ 完整 | SM8750 ADSP FastRPC + SSC 5/5 传感器（加速度/陀螺仪/光学屏下光感抗串扰/磁力计 `ak0991x` 3D 指南针）、`locationd` + Wi-Fi WPS 定位、电池真实容量/循环/USB-C 遥测、500 mA USB2 息屏 Wi-Fi 在线净正充电 |
| **电源与关机** | ✅ 完整 | 松手 `<50 ms` 不可逆 OLED 真黑屏（零状态栏残影）、`~2–3 s` 极速关机、`PSCI_SYSTEM_OFF` 硬件真断电 |
| **中文本地化与越狱生态** | ✅ 完整 | 全系统原生简体中文 + 拼音预测输入法；`/var/jb` 无根越狱（Procursus 1800 / `dpkg` / `apt` / `Sileo 2.5.1` / `ElleKit 1.2` / `OpenSSH 9.7` / `PreferenceLoader`） |
| **USB 调试与高速通道** | ✅ 完整 | Dual-CDC：控制台串口（`SXNU1`）+ `hotd` `22 MiB/s` 高速通道（自动按 VID/PID 探测，支持文件收发、热更新、0.2 秒抓屏与 16 路并发 TCP/SSH 隧道） |
| **硬件/板级受限项** | ⚠️ 受限 | Apple ID / iCloud / App Store / 生物识别（依赖 Apple SEP）、Apple Intelligence / ANE `.hwx`（无 H18 协处理器）、蜂窝基带数据/通话（暂缓，且 `LUN 5` 永久禁写） |

---

## 三、项目仓库结构与上游基线

本移植已实现**单仓自足**：所有刷机、内核、UEFI 驱动提取与 GPU 交叉编译辅助文件均已收编至本主仓；外部仅按需配合独立 Recovery 仓库与开源上游代码：

| 仓库 | 角色与用途 |
| :--- | :--- |
| **[GIT-LINCC/nx789j-hakios-ios26](https://github.com/GIT-LINCC/nx789j-hakios-ios26)**（本主仓，唯一必看） | iOS 26.6.2 全部现役源码、UEFI Loader（14 GiB 硬件写锁）、UEFI 驱动提取脚本（`scripts/uefi/extract-uefi-drivers.py`）、XNU `12377` 补丁与驱动、`usbcdc/` 双 CDC 栈、GPU2 G1/G2 补丁与交叉编译配置、跨平台刷机脚本及 Release 启动/字体镜像 |
| **[GIT-LINCC/skyward-nx789j](https://github.com/GIT-LINCC/skyward-nx789j)**（独立 Recovery） | Rust 编写的 Android Recovery（已适配红魔 10 Pro `NX789J`），用于在刷机前划出 `32 GiB unixnu` 分区或救砖维护 |
| 上游开源基线 | [UniXNU/uefi-sheng](https://github.com/UniXNU/uefi-sheng)（`66421cb`）、[apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu)（`12377.121.6`）、[apple-oss-distributions/hfs](https://github.com/apple-oss-distributions/hfs)（`715.120.4`）、[UniXNU/AdrenoMetal](https://github.com/UniXNU/AdrenoMetal)（`0b7094bf`）、[UniXNU/metal2vulkan](https://github.com/UniXNU/metal2vulkan)（`87a869f7`）、[Mesa Turnip](https://gitlab.freedesktop.org/mesa/mesa)（`85fda3b`）、[superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada) |

> 注：本仓库不分发厂商闭源 UEFI 驱动；使用 Release 启动镜像无需自编 UEFI，如需从源码重编 UEFI，请使用内置的 [scripts/uefi/extract-uefi-drivers.py](scripts/uefi/extract-uefi-drivers.py) 直接从你自己的设备原厂 `uefi` 固件提取所需 `.efi` 驱动（清单见 [patches/uefi-nx789j/excluded-binaries.txt](patches/uefi-nx789j/excluded-binaries.txt)）。

---

## 四、`unixnu` (`sda13`, `32 GiB`) 分区与四层硬件写锁布局

所有 iOS 26 磁盘数据全部隔离在 `LUN 0 /dev/block/sda13`（`unixnu`，精确容量 `32.0 GiB` = `34,359,738,368 B`，标准起始绝对 4K LBA `115,482,368`）内，**绝不触碰 Android `userdata`、Slot B 或 `LUN 5 (sdf)`**：

| `unixnu` 区间 | 相对 4K LBA | LUN 0 绝对 4K LBA | 硬件权限 | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| `[0, 13.80 GiB)`（当前 `7.720 GiB`） | `[0, 3,617,587)` | `[115,482,368, 119,099,955)` | **四层硬件只读** | 近全量原厂 iOS 26.6.2 系统卷 `system-full-t119.apfs` |
| `[13.80 GiB, 14.00 GiB)` | `[3,617,587, 3,670,016)` | `[119,099,955, 119,152,384)` | **四层硬件只读** | 前置安全保护带（当前余量 `6.280 GiB`） |
| **`[14.00 GiB, 19.50 GiB)`（`5.50 GiB`）** | **`[3,670,016, 5,111,808)`** | **`[119,152,384, 120,594,176)`** | **唯一可写窗口** | 原生 HFSX+Journal `/private/var`（`/dev/ufs_var`） |
| `[19.50 GiB, 20.00 GiB)` | `[5,111,808, 5,242,880)` | `[120,594,176, 120,725,248)` | **四层硬件只读** | 后置安全保护带（`512 MiB`） |
| `[20.00 GiB, 20.073 GiB)` | `[5,242,880, ...)` | `[120,725,248, ...)` | **四层硬件只读** | `HKFONT01` CJK 字体包（开机 413 ms 自动校验加载） |

> **四层硬件写锁**：① UEFI `loader/loader.c`（`nx_ufshc_scsi_ex` 拦截 CDB `WRITE(10)` 0x2A 绝对 LBA）；② XNU `redwood_ufs.c`（握手拒收 `< 14 GiB` 写窗，`/dev/ufs_unixnu` 全路径 `EROFS`）；③ XNU `redwood_ufshc.{h,c}`（门铃前回读 UCD 校验，仅允许 LUN 0 `[119152384, 120594176)`）；④ XNU `apfs_vfsops.c`（构造级不赋 `dev.write`）。

---

## 五、红魔 10 Pro (`NX789J`) 部署与刷机教程

本节所有刷机命令均为**单行跨平台命令**（Windows PowerShell / CMD、macOS 与 Linux 通用，**无任何本机盘符硬编码**），脚本自动探测唯一连接的 ADB 设备（多设备时附加 `--serial <设备序列号>` 或设置环境变量 `ADB_SERIAL`）。

> **开始前请知悉分工**：
> - **[GitHub Release (`trial-120`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/trial-120)** 已提供预编译的 `boot.img`（UEFI）、`vendor_boot.img`（XNU `12377` + Adreno 830 GPU G2）与 `hkfont01.bin`（CJK 字体包），**免去从头编译 UEFI、内核与 GPU 的繁琐过程**；
> - **`7.72 GiB` 的 APFS 系统卷 `system-full-t119.apfs` 不随 Release 分发**，需使用合法自备的 **`iPhone18,1_26.6.2_23G90_Restore.ipsw`** 在 Linux / WSL2 中按第六节组装生成（并放入 `./release/`），再通过本节脚本安全刷入。

### 第 0 步：准备软硬件环境

1. **手机端（nubia RedMagic 10 Pro / `NX789J`）**：
   - 已解锁 Bootloader，当前运行在 **Android 15（Slot B `_b`）** 且具备可用 Root（`adb shell su -c id` 返回 `uid=0(root)`）；
   - 开启 USB 调试并授权当前电脑；保持电量 `≥ 40%`，使用稳定高速数据线直连主板 USB 口。
2. **电脑端（Windows / macOS / Linux）**：
   - 安装 Python `3.10+`、Android Platform-Tools（`adb` / `fastboot`），拉取本仓库并安装依赖：
     ```bash
     git clone https://github.com/GIT-LINCC/nx789j-hakios-ios26.git
     cd nx789j-hakios-ios26
     pip install pyserial Pillow
     ```

---

### 第 1 步：下载 Release 启动/字体镜像，并准备 `system-full-t119.apfs`

前往 **[Releases (`trial-120`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/trial-120)**，下载以下全部文件到仓库根目录的 `./release/` 目录：

| Release 文件名 | 大小 | 用途 |
| :--- | :---: | :--- |
| `trial-120-boot-images.zip` | `34.63 MiB` | 内含 `boot.img`（UEFI）、`vendor_boot.img`（XNU + GPU G2）及 `payload.json` / `manifest.json` / `vendor_boot.json` |
| `hkfont01.bin` + `hkfont01.bin.sha256` | `73.00 MiB` | `HKFONT01` CJK 中日韩字体包（写入 `unixnu @ 20 GiB`） |
| `SHA256SUMS.txt` | `< 1 KiB` | 上述全部 Release 文件的 SHA-256 校验清单 |

使用 GitHub CLI 拉取并解压启动镜像到 `./release/trial-120/`（或浏览器手动下载并解压）：

```bash
mkdir release
gh release download trial-120 -R GIT-LINCC/nx789j-hakios-ios26 -D ./release
python -m zipfile -e ./release/trial-120-boot-images.zip ./release/trial-120
```

随后按第六节在 Linux / WSL2 中基于 **`iPhone18,1_26.6.2_23G90_Restore.ipsw`** 构建出 `system-full-t119.apfs` 与 `system-full-t119.apfs.sha256`，一并放入 `./release/` 目录。

---

### 第 2 步：黄金备份原厂 Slot A & Slot B（严禁跳过）

确保手机处于 **Android `_b`**，运行跨平台二进制安全备份脚本（**不要**在 Windows PowerShell 中用 `>` 重定向 `adb exec-out`，以免 UTF-16 编码损坏镜像）：

```bash
adb devices
adb shell "getprop ro.product.model; getprop ro.boot.slot_suffix; su -c id"
python scripts/host/backup_stock_slots.py --out ./work/backup
```

成功后会在 `./work/backup/` 生成 4 个原厂 `.img` 及 `sha256sums.json`，后续全部刷机脚本都会以这份备份作为 **Slot B 不可篡改黄金基线**。

> **物理安全红线**：
> - 绝不对 **`LUN 5`（`/dev/block/sdf`：`modemst1`/`modemst2`/`fsg`/`fsc`/`ztecfg`）** 执行任何写入操作，防止损坏 IMEI 与基带射频校准；
> - 绝不修改 **`boot_b` / `vendor_boot_b`**，确保任何异常都能通过 Slot B 秒回原厂 Android。

---

### 第 3 步：创建 `32 GiB` `unixnu` (`sda13`) 分区

iOS 26 系统卷、HFSX 数据卷与字体包全部安放在 LUN 0 上独立的 `32.0 GiB`（`34,359,738,368 B`，4096 B 对齐）分区 **`unixnu`**（`/dev/block/sda13`）。

可借助配套公开的 **[skyward-nx789j](https://github.com/GIT-LINCC/skyward-nx789j)** Recovery 或 `sgdisk` 从 `userdata` 尾部无损划出 `32 GiB` 并命名为 `unixnu`，随后在 Android `_b` 中校验节点与精确字节数：

```bash
adb shell "su -c 'readlink -f /dev/block/by-name/unixnu; blockdev --getsize64 /dev/block/by-name/unixnu'"
# 期望输出：
# /dev/block/sda13
# 34359738368
```

> **LBA 核对提醒**：预编译 `trial-120` 镜像中的四层硬件写锁针对标准 `unixnu` 起始绝对 4K LBA **`115,482,368`** 编译。请先运行 `adb shell "su -c 'sgdisk --info=13 /dev/block/sda'"` 核对你的 `unixnu` 起始 LBA：
> - 若起始 4K LBA 为 `115,482,368`，可直接使用本 Release 预编译启动镜像；
> - 若因地区固件或扩容方案不同导致起始 LBA 不一致，请按第六节将 `loader/loader.c` 与 `patches/xnu-12377/added/bsd/dev/redwood_ufshc.h` 中的 `ABS_WRITE_FIRST`/`ABS_WRITE_END` 改为 `起始4K_LBA + 3670016` / `+ 5111808` 后重编 `loader` 与 XNU 内核。

---

### 第 4 步：安全刷入 CJK 字体包 (`HKFONT01`) 与系统镜像 (`system-full-t119.apfs`)

保持手机处于 **Android `_b`**，依次执行（内置写入前校验、分块 SHA-256 校验、写入后全量回读及 Slot B 完整性保护）：

```bash
# 1. 刷入 73 MiB CJK 字体包到 unixnu @ 20 GiB（仅首次安装需要，之后永久硬件只读）
python scripts/host/flash_hkfont01.py --image ./release/hkfont01.bin --dry-run
python scripts/host/flash_hkfont01.py --image ./release/hkfont01.bin --backup-dir ./work/backup
# 成功标志：HKFONT01_FLASH_VERIFIED_OK ... hfs14G=INTACT slot_b=INTACT

# 2. 离线校验本地构建好的 7.720 GiB 系统镜像（验证 APFS NXSB、体积 < 13.80 GiB 与全量 SHA-256）
#    （如镜像按 *.part01..NN 拆分存放，也可将 --image 替换为 --parts-dir ./release 直接流式刷入）
python scripts/host/flash_system_full_t119.py --image ./release/system-full-t119.apfs --dry-run

# 3. 安全分块（512 MiB/块）刷入 unixnu[0..7.720 GiB)
#    - 首次全新安装（[14 GiB] 尚未格式化 HFSX）：附加 --allow-blank-hfs
#    - 已有数据升级重刷（强制保护现有 [14 GiB] HFSX 用户数据零触碰）：省略 --allow-blank-hfs
python scripts/host/flash_system_full_t119.py --image ./release/system-full-t119.apfs --backup-dir ./work/backup --allow-blank-hfs
# 成功标志：SYSTEM_FULL_T119_FLASH_VERIFIED_OK ... hfs14G=INTACT hkfont01=INTACT slot_b=INTACT
```

---

### 第 5 步：刷入 Slot A 启动镜像并单次试启进入 iOS 26

```bash
python scripts/host/run_stage1_trial.py --trial-dir ./release/trial-120 --backup-dir ./work/backup --run-dir ./work/run-t120
```

脚本会自动完成以下安全流程并重启进入 iOS 26：
1. 核验 `boot_b` / `vendor_boot_b` 与 `./work/backup/` 黄金备份 100% 一致；
2. 核验当前 `boot_a` / `vendor_boot_a` 为已知基线或 `./work/backup/` 中的原厂镜像，写入新镜像并执行 96 MiB 全量回读比对（若已相同则自动跳过写入）；
3. 校验全部 6 个 LUN 的 GPT CRC，将 `boot_a` 设为单次试启（`retries=1`，确保任意启动失败都能自动回退至完好无损的 **Android `_b`**）并重启进入 iOS 26。

**首次冷启说明**：
- 首次启动约 `35–45 秒` 亮屏进入 iOS 26 桌面；系统检测到 `[14, 19.5 GiB)` 为空时会自动将其格式化为 `5.5 GiB` 原生 **HFSX+Journal** 并挂载 `/private/var`，此后每次冷启直接秒挂持久数据卷（Wi-Fi、蓝牙配对、照片、Sileo 与越狱插件全部永久保存）。

---

### 第 6 步：日常双系统切换、USB 高速调试与无损恢复

1. **Dual-CDC 高速 USB 通道（`22 MiB/s`，自动识别端口）**：
   iOS 26 启动后连接电脑会枚举两个 USB CDC 串口（控制台串口 + `hotd` 高速通道）。`hot.py` 会按 `VID_1209&PID_316E&MI_02` 自动定位高速通道端口（也可手动传入 `--port <PORT>`）：
   ```bash
   python scripts/host/hot.py ping
   python scripts/host/hot.py sysctl hw.nx789j_bt_stats
   python scripts/host/hot.py sysctl hw.nx789j_usbc_stats

   # 免 Wi-Fi 经 USB 22 MiB/s 建立本地 SSH 隧道（映射手机 OpenSSH :22 -> 本机 127.0.0.1:2222）
   python scripts/host/hot.py tunnel 2222 127.0.0.1:22
   ```
2. **双系统切换**：
   - **默认无损方式（不修改 `boot_b`）**：
     - **iOS 26 → Android `_b`**：经控制台串口发送 `SXNU1 REBOOT` 平滑落盘卸载 HFSX 日志并回落 Slot B，或在 iOS 关机/长按重启后由单次试启机制自动回到 Android `_b`。
     - **Android `_b` → iOS 26**：再次运行第 5 步的 `run_stage1_trial.py`（镜像一致会自动跳过写入，仅重新武装单次 Slot A 引导）。
   - **（可选）脱机开机双系统引导菜单（120 Hz 触控，基于自备 `boot_b.img` 本地构建）**：
     如果你希望开机脱离电脑直接选择 **Android 15 / iOS 26.6.2 / Power Off / Other Modes（Recovery / Fastboot / EDL 9008 / Reboot）**，可使用仓库内置的 [`dualboot/`](dualboot/) 可选模块，直接基于**你自己备份的 `./work/backup/boot_b.img`**（原厂或已 Root 均可，自动保留 `ramdisk` 与 `AVB0`/`AVBf`）本地编译打包并先在 Slot A 单次试跑后再决定是否固化到 `boot_b`（已验证支持 120 Hz 硬件双缓冲、250 Hz 裸机触控、插线关机充电直通与 GKI v4 Recovery 直通）。详细构建、试跑与回滚/EDL 救砖教程见 **[docs/dualboot.md](docs/dualboot.md)**。
3. **故障排查与无损回退**：
   - **开机失败 / 卡死**：强制长按电源键重启即会自动回退至原厂 **Android `_b`**。
   - **一键恢复原厂 Slot A**（在 Android `_b` 中执行）：
     ```bash
     python scripts/host/run_stage1_trial.py --trial-dir ./release/trial-120 --backup-dir ./work/backup --run-dir ./work/restore --collect-only --restore-a
     ```
   - **越狱插件引发桌面循环崩溃（Safe Mode）**：执行 `python scripts/host/hot.py run /var/jb/bin/sh -c "touch /var/jb/.tweaks_disabled"` 后 `python scripts/host/hot.py respring`，即可禁用全部第三方插件进入安全模式并在 Sileo 中卸载问题插件。

---

## 六、系统镜像组装与从源码完整构建指南（Linux / WSL2）

请在 **Linux / WSL2（Ubuntu 24.04，内存 `≥ 16 GB`，可用磁盘 `≥ 60 GB`）** 环境中准备源码树与工具链：

1. **准备交叉编译环境与配套源码树**：
   ```bash
   export REPO="$PWD"                 # 本仓库克隆目录
   export WORKDIR="$HOME/hakios-work" # 独立编译工作区（任意空目录）
   mkdir -p "$WORKDIR"

   # 准备工具链：clang-24 (/opt/unixnu-linux Apple CLT 兼容层)、clang-18 + lld-link (UEFI)、
   # rustc nightly + cargo (arm64e-apple-ios-pauth，目标配置见 patches/gpu2/arm64e-apple-ios-pauth.json)、meson/ninja
   # 拉取上游开源基线源码树至 $WORKDIR：
   # - https://github.com/UniXNU/uefi-sheng @ 66421cb        (UEFI 基线 + patches/uefi-nx789j/)
   # - https://github.com/apple-oss-distributions/xnu @ 12377.121.6 (+ apple-oss-distributions/hfs @ 715.120.4)
   # - https://github.com/UniXNU/AdrenoMetal @ 0b7094bf + UniXNU/metal2vulkan @ 87a869f7 + Mesa Turnip @ 85fda3b
   # - https://github.com/superboyyy/hakios-arm64e-dada      (SM8750 同源底座，含 mkapfs.py / apfs-tool / userland)
   # - 合法自备的 iPhone 17 Pro (iPhone18,1) iOS 26.6.2 (23G90) IPSW (iPhone18,1_26.6.2_23G90_Restore.ipsw) 与 iPhoneOS SDK
   ```
2. **仅构建 `system-full-t119.apfs`（配合 Release 启动镜像使用）**：
   - 将 `scripts/userland/build_jb_t114.py` 与 `scripts/userland/build_system_full_t119.py` 头部的路径常量（`BASE` / `IPSW` / `OUT_DIR`）指向你的 `$WORKDIR` 与 `iPhone18,1_26.6.2_23G90_Restore.ipsw`，然后依次运行：
     ```bash
     python3 scripts/userland/build_jb_t114.py
     python3 scripts/userland/build_system_full_t119.py --local --workers 6
     ```
   - 构建完成后会产出经 `apfsck -cw` 与 `apfs-tool` 全量回读验真的 `system-full-t119.apfs` 及 `.sha256`，复制到 `./release/` 即可按第五节刷入。
3. **（可选）从源码全量重编 UEFI / XNU / GPU2 / `vendor_boot.img`**：
   - **UEFI 与 Loader（含 14 GiB 四层写锁）**：应用 `patches/uefi-nx789j/` + 使用内置 `scripts/uefi/extract-uefi-drivers.py` 提取你设备原厂 `.efi` 驱动，调整脚本路径后调用 `scripts/uefi/build_uefi_nx789j.sh`、`scripts/uefi/build_loader_nx789j.sh` 与 `scripts/kernel/test_system_full_t119_host.py`（6/6 宿主机边界单测）。
   - **USB Dual-CDC + Wi-Fi (`ath12k`) + XNU `12377.121.6`**：运行 `scripts/kernel/build_usbcdc_12377.py` 与 `scripts/kernel/build_ath12k_nx789j.sh` 生成静态库，合入 `patches/xnu-12377/` 并编译 `mach.development.bcm2837`。
   - **Adreno 830 GPU2（Runtime v2 + G2 三层按需冲刷）**：参考 `scripts/gpu2/build_turnip_ios.sh`、`patches/gpu2/arm64e-apple-ios-pauth.json` 与 `patches/gpu2/t120-turnip-host-selective.patch` 编译 `libvulkan_freedreno_t120.dylib`，运行 `scripts/gpu2/build_gpu_t117.py --apply-patches` 编测 `RedwoodMetal_t120`。
   - **打包 `vendor_boot.img`**：运行 `scripts/pack/pack_trial120.py --profile cam_live --skip-kernel --dadamemlat 0`。
4. **（可选）基于自备系统 `boot_b.img` 构建开机图形化双系统引导镜像**：
   - 无需分发或替换原厂 Android 内核；直接传入你在第 2 步备份好的 `./work/backup/boot_b.img`（兼容原厂及 Magisk/KernelSU）即可动态适配你的内核 `image_size` 与 AVB 结构：
     ```bash
     python3 dualboot/scripts/build_dualboot_boot_img.py \
       --stock-boot ./work/backup/boot_b.img \
       --uefi-dir "$WORKDIR/uefi-nx789j" \
       --mu-dir "$WORKDIR/mu_basecore-8f10084c" \
       --save-fd ./out/SILICIUM_UEFI_DUALBOOT.fd \
       --out ./out/dualboot_boot.img
     ```
   - 后续更新系统或重新 Root 后，传入 `--uefi-fd ./out/SILICIUM_UEFI_DUALBOOT.fd` 即可 2 秒重打包；完整试跑、固化与一键恢复步骤见 [docs/dualboot.md](docs/dualboot.md)。

---

## 七、仓库目录索引与专题文档

| 路径 | 说明 |
| :--- | :--- |
| [docs/issue_tracker.md](docs/issue_tracker.md) | 完整研发演进台账（`trial-41` → `trial-120`）、上游吸收矩阵与问题闭环记录 |
| [docs/gpu_g2_t120.md](docs/gpu_g2_t120.md) | `trial-120` GPU G2 三层按需 `RW_HOST` 冲刷架构与 120 Hz 实测对比 |
| [docs/gpu_g1_t117.md](docs/gpu_g1_t117.md) | Runtime v2 (`AdrenoMetal 0b7094bf + metal2vulkan 87a869f7`) P1–P6 与 5 场景验收 |
| [docs/system_full_t119.md](docs/system_full_t119.md) | `[0, 14 GiB)` 近全量原厂系统镜像扩容策略、黑名单与 14 GiB 四层写锁说明 |
| [docs/hfs_s2_t117.md](docs/hfs_s2_t117.md) | XNU 静态集成 `hfs-715.120.4` 实现原生可写 `5.5 GiB` HFSX+Journal `/private/var` |
| [docs/jailbreak_t114.md](docs/jailbreak_t114.md) | `/var/jb` 无根越狱（Procursus / Sileo / ElleKit / OpenSSH）与纯 `arm64` PAC 兼容 |
| [docs/btaudio_t118.md](docs/btaudio_t118.md) / [docs/b1_sileo_anim_t118.md](docs/b1_sileo_anim_t118.md) | 蓝牙耳机 `BTAudioHALPlugin` 音频输出与展开动画 `1.0×` EDR / `6pt` 圆角根治 |
| [docs/dualboot.md](docs/dualboot.md) & `dualboot/` | （可选）120 Hz 触控双系统引导菜单（MD3 + 钛银暗黑液态玻璃）、参数化 `BootShim` 与基于自备 `boot_b.img` 的构建/部署/救砖工具链 |
| `loader/` & `patches/uefi-nx789j/` | NX789J UEFI Loader（14 GiB 硬件写锁、`PSCI_SYSTEM_OFF`、ZTE Memorydump 清除） |
| `patches/xnu-12377/` & `usbcdc/` | XNU `12377.121.6` 全量补丁、新增驱动（`hakios_*`、`redwood_*`、`hfs`、`apfs`、`RedwoodGPU`）与 Dual-CDC USB 栈 |
| `patches/gpu2/` | `AdrenoMetal`、`metal2vulkan` 与 `Mesa Turnip` 可复现纯 LF 补丁及插件源码 |
| `userland/` | `init.c`、`var_store.c`、`hotd.c`、`font_load.c`、`pandora_sink.c`、`inject_tweaks_nx789j.c` 等 |
| `scripts/host/` | 跨平台便携备份与刷机工具：`backup_stock_slots.py`、`flash_hkfont01.py`、`flash_system_full_t119.py`、`run_stage1_trial.py`、`slot_retry.py`、`hot.py` |

---

## 八、上游社区致谢

本项目深度站在开源社区肩膀上推进，特此致谢：
- [UniXNU](https://github.com/UniXNU/UniXNU) / [UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng) / [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) / [metal2vulkan](https://github.com/UniXNU/metal2vulkan)
- [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada)（SM8750 同源底座）
- [IO-ZetZor/Visor-BootManager](https://github.com/IO-ZetZor/Visor-BootManager)（`BSD-2-Clause`，可选双系统菜单子像素字体原语与 JetBrains Mono 字库）
- `Mesa Turnip (Freedreno Gen8)`、`apple-oss-distributions/hfs`、`Procursus`、`ElleKit`、`Sileo` 及所有开源社区贡献者。
