# NX789J iOS 26 (`hakios` / `arm64e`) 双系统移植项目 — `v24-all-r5-beta` 测试版里程碑

> **[简体中文](README.md) | [English](README_EN.md)** · **[GitHub Releases 刷机启动/字体镜像](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases)**

本项目为 **努比亚红魔 10 Pro（`NX789J`，Snapdragon 8 Elite / SM8750，Adreno 830）** 运行原生 **iOS 26.6.2（`23G90`，`iPhone18,1` / `V53AP`，XNU `12377.121.6`）** 的开源源码、内核/UEFI/GPU/基带/相机补丁、构建与安全刷机工具链，采用 **Slot A（iOS 26）+ Slot B（原厂 Root Android 15，只读保底）** 无损双系统架构。

> **免责声明与仓库边界**：本 Git 仓库正文仅包含纯源码、补丁、构建/打包/刷机脚本与技术文档，不包含大体积镜像或闭源固件；[GitHub Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases) 仅提供轻量级的预编译启动镜像（`boot.img` + `vendor_boot.img`）与 CJK 字体包（`hkfont01.bin`），**不托管** `7.72 GiB` 的 Apple IPSW 衍生系统镜像（需使用自备原厂 IPSW 本地组装）。本项目仅供技术研究与学习交流，刷机存在风险，请务必按教程完成原厂 A/B 槽二进制校验备份，并严守 `LUN 5` 零触碰红线。

---

## 一、当前验证里程碑：`v24-all-r5-beta`（5G/VoLTE 基带 + 1100 MHz 满血 GPU/零拷贝 120 Hz + `1.36 W` 深度待机 + Files/共享/Wi-Fi 全链路打通）

- **当前测试版发布（Pre-release）**：[`v24-all-r5-beta`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v24-all-r5-beta)（相比 `trial-121` 跨越 204 个核心提交；早期演进见 [docs/issue_tracker.md](docs/issue_tracker.md) 与 [docs/scanout_sync_t121.md](docs/scanout_sync_t121.md)）
- **核心架构与重大突破（`trial-121 → v24-all-r5-beta`）**：
  1. **5G / LTE 双卡蜂窝基带、VoLTE/IMS 与短信（`LUN 5` 永久只读零写入）**：内置只读 EFS 门控与虚拟基带桥（`mpss_probe=6`, `bb_efs=1`, `bb=1`, `bb_ipa=1`），实机跑通 5G/LTE 双栈联网、VoLTE/IMS 通话注册与短信收发；新增 SM8750 IPA GSI `INTID 464` 三态防熔断机制（高负载伪中断率由 `8.8%` 降至 `0.08%`，零 SSR），全程严守 **`LUN 5 (sdf)` 零写入红线**。
  2. **Adreno 830 满血 `1100 MHz` + GPU Wave 1（`RedwoodMetal_gpu11` + `Turnip gpu10`）+ 三槽零拷贝 120 Hz 扫出**：
     - 解锁 Fuse `0xe8` 全 15 档至 **`1100 MHz`** 与 `18.6 GB/s` DDR 总线；落地 `zpool 2.0 (192 MiB)` 双桶异步清零显存池、无锁 Normal-NC 围栏轮询与三槽异步零拷贝 DPU 扫出（`FB driver_us = 377 µs`）；
     - 启用后台低优着色器预热（116 项 iOS 26.6.2 规范 metallib）+ 沙盒跨进程只读系统缓存层 + Turnip 栅栏去风暴，日常活跃手势 `>18 ms` 尾帧率降至 `53.08/1k`；6 分钟 3D PBR 主动风扇温控烤机实测均帧 **`180.99 FPS`**、**`P1 Low = 176.00 FPS`**、温度稳控 `76°C`。
  3. **灭屏深度省电、`1.36 W` 暗屏待机与 UFS 4.0 动态调频降压**：
     - 落地 **Core 0 PSCI C4 保留态**（`core0_idle=1`，灭屏心跳降至 `0.2 Hz`）、**Goodix GT9916 暗屏真断电与亮屏并行预唤醒**（`touch_sleep=2`，唤醒 `~181 ms`、回退 `0`）、**UFS 4.0 `403 ↔ 201.5 MHz` + CX/MX SVS 动态调频降压**（I/O 前加锁瞬时升频，灭屏冷读 30/30 零 EIO、`scale_err=0`），以及 DWC3 `XFER_NOT_READY` 与 `battmgr` 冗余唤醒过滤；
     - 灭屏 `psci_c4/s` 暴降 **-70.6%（`1,096.9 → 322.9/s`）**，整机暗屏功耗压低至 **`~1.36 W`**，5V/500 mA PC USB 灭屏净充电功率提升 `2.8×` 至 **`+1,024 mW (+139 mA)`**。
  4. **原生 iOS 日常应用与全外设打通**：
     - **「文件（Files）」点开预览与长按共享**：在 HFSX `hfs_vnop_ioctl()` 为 `LocalStorageFileProvider` 的 6 个只读 APFS syncroot/purgeable `ffsctl` 查询返回语义精确零值，彻底解决 `Cocoa 256` 阻断；
     - **系统分享弹窗、Wi-Fi 设置与语音备忘录**：集成清洗版按需 `sharingd`（11 个本地 MachServices、0 冲突）+ 6 项 Jetsam 提额 + 语音备忘录空间音频拦截，恢复三方 App 分享弹窗与录音；设置页 Wi-Fi 主动扫描绕过 180 秒后台省电合并实现秒扫；
     - **多摄录像、听筒与外设矩阵**：新增独立听筒 `Receiver` HAL 路由（顶功放 `0x34` 专用通话曲线）、三摄 2PD-PDAF 对焦与 V3 录像/HDR10/HLG/动作模式 EIS、L1+L5 GNSS+IMU/气压计 EKF 定位、ST21NFC ISO-DEP/FeliCa 读写桥接及 USB Host/PD 遥测。
- **当前测试版已知待完善项（Beta 持续优化中）**：
  - 🎙️ **人声录音/通话麦克风选麦调优**：已实机定位默认 `AMIC1` 人声偏细微、切至 `AMIC3` 人声可提升 `+20.8 dB`，修复补丁已在合并验证中；
  - 🎮 **GPU Wave 2（GMEM 命中率）与 `core0_idle=2` 双集群 `CL5` 深度休眠**：当前仍在推进 `fb_dyn` 解除 SYSMEM 回退（解锁 12 MiB 片上 GMEM）与冲刺 `< 1.0 W` 灭屏待机；
  - 📷 **相机原厂安卓逐像素对齐（M2 → M4）**：OFE 硬件管线已达 `699/701 (99.72%)` 对齐，后端 IPE680 对齐完成后将替换过渡 ISP 管线。

---

## 二、硬件与系统功能支持矩阵

| 子系统 | 状态 | 实现要点与实测指标 |
| :--- | :---: | :--- |
| **显示与动效** | ✅ 完整 | `1216×2688 @ 120 Hz` 三槽零拷贝硬件 DPU 直扫（`FB driver_us = 377 µs`）、真 0-nit OLED 息屏与 `<181 ms` 零残影唤醒、VBlank 同步保 AR 动态亮度、B1-v2 精准 `6.0 pt` 全屏圆角 |
| **GPU（Adreno 830）** | ✅ 完整 | 满血 **`1100 MHz`** + `RedwoodMetal_gpu11`（着色器后台预热 + 跨进程只读共享缓存 + Reserve 防抖）+ `Turnip gpu10`（同步去风暴）+ `zpool 2.0 (192 MiB)`；3D PBR 持续烤机 `180.99 FPS`（`P1 Low 176 FPS`） |
| **5G/LTE 基带与通话** | 🧪 测试可用 | 5G/LTE 双栈数据、VoLTE/IMS 注册、SMS 收发、独立听筒 `Receiver` 路由、IPA GSI `INTID 464` 三态防熔断（`0.08%` 伪中断、0 SSR）；**`LUN 5` 永久只读零写入**（人声麦位 `AMIC3` 调优中） |
| **存储与持久化** | ✅ 完整 | `7.720 GiB` 四层硬件只读 APFS `/` + `5.5 GiB` 原生可写 HFSX+Journal `/private/var`（含 `Files.app` 只读 APFS syncroot/purgeable 兼容）+ `20 GiB` `HKFONT01` CJK 字体；UFS 4.0 `403↔201.5 MHz` + CX/MX SVS 动态调频零 EIO |
| **触控、触感与温控风扇** | ✅ 完整 | Goodix GT9916 暗屏真断电 + 亮屏并行预唤醒（`touch_sleep=2`, `240 Hz`）；AW86927 每周期一阶差分线性振感；物理静音滑块原生 HUD；红魔主动风扇 PWM 迟滞温控（`hw.nx789j_fan_auto=0/1/2`，实测烤机 `20,500 RPM` 控温 `76°C`） |
| **Wi-Fi（WCN7851 / QCC2072）** | ✅ 完整 | `ath12k` 80 MHz 2SS VHT + RX A-MPDU 聚合、Settings 主动扫描秒刷、WPA2 钥匙串持久化、802.11 STA PS + PCIe ASPM L1SS 深度节能 |
| **蓝牙 5.4 与音频** | 🧪 持续调优 | QCC2072 `3.2 Mbps` UART + 射频 NVM `gngbtnv20.b24` + 原厂 `BTAudioHALPlugin`；双扬声器 `AW88261` + 独立听筒路由 + `19.2 MHz` 精确时基；语音备忘录已可正常录音（主麦 `AMIC1→AMIC3` 切麦优化中） |
| **多摄相机与录像** | ✅ 完整 | 主摄 `OV50E40`（2PD-PDAF + 60 fps + HDR10/HLG + 动作模式 EIS）、屏下前摄 `OV16A1Q`（`1.0×` FOV）、超广角 `OV50D40`（4K）；原厂安卓 OFE/IPE680 全栈逐像素对齐持续推进中 |
| **传感器、GNSS 与 NFC** | ✅ 完整 | SM8750 ADSP SSC 5/5 传感器 + 1 s 暗屏休眠；L1+L5 GNSS + IMU/气压计 EKF 定位；ST21NFC ISO-DEP/FeliCa 读写桥接；事件驱动 `pmic_glink` + 只读 `PMIH010X` 充电监测 |
| **待机功耗与充电** | ✅ 大幅优化 | Core 0 PSCI C4 保留态 + 触控断电 + UFS 动态降频 + DWC3/battmgr 唤醒过滤；灭屏唤醒降至 `322.9/s`、暗屏整机 `~1.36 W`、5V/500 mA USB 净充 **`+1,024 mW (+139 mA)`**（支持 `<50 ms` 真黑屏与 `PSCI_SYSTEM_OFF` 硬件关机） |
| **本地化、应用与越狱生态** | ✅ 完整 | 原生简体中文 + 拼音输入法；「文件」打开/共享、三方 App 分享弹窗（`sharingd` 按需服务）正常；`/var/jb` 无根越狱（Procursus / Sileo / ElleKit / OpenSSH / TrollStore Lite） |
| **USB 调试与高速通道** | ✅ 完整 | Dual-CDC：控制台串口（`SXNU1`）+ `hotd` `22 MiB/s` 高速通道（文件收发、热更新、0.2 秒抓屏、16 路并发 TCP/SSH 隧道）+ USB Host 类驱动与只读 USB-PD 遥测 |
| **硬件/平台受限项** | ⚠️ 受限 | Apple ID / iCloud / App Store / 生物识别（依赖 Apple SEP）、Apple Intelligence / ANE `.hwx`（无 H18 协处理器）、红魔电容肩键/RGB（遵循零盲写原则暂缓） |

---

## 三、项目仓库结构与上游基线

本移植已实现**单仓自足**：所有刷机、内核、UEFI 驱动提取与 GPU 交叉编译辅助文件均已收编至本主仓；外部仅按需配合独立 Recovery 仓库与开源上游代码：

| 仓库 | 角色与用途 |
| :--- | :--- |
| **[GIT-LINCC/nx789j-hakios-ios26](https://github.com/GIT-LINCC/nx789j-hakios-ios26)**（本主仓，唯一必看） | iOS 26.6.2 全部现役源码、UEFI Loader（14 GiB 硬件写锁）、UEFI 驱动提取脚本（`scripts/uefi/extract-uefi-drivers.py`）、XNU `12377` 补丁与驱动、`usbcdc/` 双 CDC 栈、GPU2（`a4f768f6` / `87a869f7`）补丁与交叉编译配置、跨平台刷机脚本及 Release 启动/字体镜像 |
| **[GIT-LINCC/skyward-nx789j](https://github.com/GIT-LINCC/skyward-nx789j)**（独立 Recovery） | Rust 编写的 Android Recovery（已适配红魔 10 Pro `NX789J`），用于在刷机前划出 `32 GiB unixnu` 分区或救砖维护 |
| 上游开源基线 | [UniXNU/uefi-sheng](https://github.com/UniXNU/uefi-sheng)（`66421cb`）、[apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu)（`12377.121.6`）、[apple-oss-distributions/hfs](https://github.com/apple-oss-distributions/hfs)（`715.120.4`）、[UniXNU/AdrenoMetal](https://github.com/UniXNU/AdrenoMetal)（`a4f768f6`）、[UniXNU/metal2vulkan](https://github.com/UniXNU/metal2vulkan)（`87a869f7`）、[Mesa Turnip](https://gitlab.freedesktop.org/mesa/mesa)（`85fda3b`）、[superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada)、[iola1999/hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel) |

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
> - **[GitHub Pre-release (`v24-all-r5-beta`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v24-all-r5-beta)** 为最新公开发布的测试版预编译镜像（含 `boot.img`、`vendor_boot.img` 与 `hkfont01.bin`），**免去从头编译 UEFI、XNU、GPU2 与基带栈的繁琐过程**；如需稳定旧版可选择 [`trial-121`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/trial-121)；
> - **`7.72 GiB` 的 APFS 系统卷 `system-full-t119.apfs` 不随 Release 分发**，需使用合法自备的 **`iPhone18,1_26.6.2_23G90_Restore.ipsw`** 在 Linux / WSL2 中按第六节组装生成（并放入 `./release/`），再通过本节脚本安全刷入。
> - **老用户增量升级（从 `trial-120` / `trial-121`）**：`boot.img`、`hkfont01.bin` 和 `system-full-t119.apfs` 均未变化，只需下载解压 `v24-all-r5-beta-boot-images.zip` 后直接运行第 5 步即可（保留全部 `/private/var` 数据与越狱环境）。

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

前往 **[Releases (`v24-all-r5-beta`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v24-all-r5-beta)**，下载以下全部文件到仓库根目录的 `./release/` 目录：

| Release 文件名 | 大小 | 用途 |
| :--- | :---: | :--- |
| `v24-all-r5-beta-boot-images.zip` | `50.78 MiB` | 内含 `boot.img`（UEFI，`8cef9672...`）、`vendor_boot.img`（`v24-all-r5` 全平台 XNU + 5G/VoLTE + GPU11/Turnip10 + 深度省电 + Files/分享/Wi-Fi 修复，`574a5b10...`）及 `payload.json` / `manifest.json` / `vendor_boot.json` |
| `hkfont01.bin` + `hkfont01.bin.sha256` | `73.00 MiB` | `HKFONT01` CJK 中日韩字体包（写入 `unixnu @ 20 GiB`，与 `trial-120/121` 比特一致） |
| `SHA256SUMS.txt` | `< 1 KiB` | 上述全部 Release 文件的 SHA-256 校验清单 |

使用 GitHub CLI 拉取并解压启动镜像到 `./release/v24-all-r5-beta/`（或浏览器手动下载并解压）：

```bash
mkdir release
gh release download v24-all-r5-beta -R GIT-LINCC/nx789j-hakios-ios26 -D ./release
python -m zipfile -e ./release/v24-all-r5-beta-boot-images.zip ./release/v24-all-r5-beta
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
python scripts/host/run_stage1_trial.py --trial-dir ./release/v24-all-r5-beta --backup-dir ./work/backup --run-dir ./work/run-v24r5
```
> 若之前在 Slot A 刷过其他测试版 `vendor_boot_a`，可追加 `--allow-any-prior-a`（仍会严格校验 Slot B 原厂黄金基线）。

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
   # - https://github.com/UniXNU/AdrenoMetal @ a4f768f6 + UniXNU/metal2vulkan @ 87a869f7 + Mesa Turnip @ 85fda3b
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
3. **（可选）从源码全量重编 UEFI / XNU / GPU2 / `vendor_boot.img`（含 `trial-121 → trial-129` 最新源码特性）**：
   - **UEFI 与 Loader（含 14 GiB 四层写锁）**：应用 `patches/uefi-nx789j/` + 使用内置 `scripts/uefi/extract-uefi-drivers.py` 提取你设备原厂 `.efi` 驱动，调整脚本路径后调用 `scripts/uefi/build_uefi_nx789j.sh`、`scripts/uefi/build_loader_nx789j.sh` 与 `scripts/kernel/test_system_full_t119_host.py`（6/6 宿主机边界单测）。
   - **USB Dual-CDC + Wi-Fi (`ath12k`) + XNU `12377.121.6`**：运行 `scripts/kernel/build_usbcdc_12377.py` 与 `scripts/kernel/build_ath12k_nx789j.sh` 生成静态库，合入 `patches/xnu-12377/` 并编译 `mach.development.bcm2837`；可按需运行宿主机 ASan+UBSan 单测（`test_gpu_reclaim_t125_host.py`、`test_cam_t126_host.py`、`test_power_ufs_t127_host.py`、`test_haptic_t128_host.py`、`test_fan_t129_host.py`）。
   - **Adreno 830 GPU2（`AdrenoMetal a4f768f6` M5/M6 + G2 三层按需冲刷）**：参考 `scripts/gpu2/build_turnip_ios.sh`、`patches/gpu2/arm64e-apple-ios-pauth.json` 与 `patches/gpu2/t120-turnip-host-selective.patch` 编译 `libvulkan_freedreno_t120.dylib`，运行 `scripts/gpu2/build_gpu_t125.py` 编测 `RedwoodMetal_t125`。
   - **打包 `vendor_boot.img`**：运行打包脚本生成 `vendor_boot.img` 并通过 `run_stage1_trial.py` 单次试启验证。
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
| [docs/issue_tracker.md](docs/issue_tracker.md) | 完整研发演进台账（`trial-41` → `trial-129`）、上游吸收矩阵与问题闭环记录 |
| [docs/scanout_sync_t121.md](docs/scanout_sync_t121.md) | `trial-121` 扫描同步双保险、`MiniIOSurfaceSetKernelUse` 与 B1-v2 全屏圆角说明 |
| [docs/gpu_g2_t120.md](docs/gpu_g2_t120.md) | `trial-120` GPU G2 三层按需 `RW_HOST` 冲刷架构与 120 Hz 实测对比 |
| [docs/gpu_g1_t117.md](docs/gpu_g1_t117.md) | Runtime v2 (`AdrenoMetal + metal2vulkan`) P1–P6 与 5 场景验收 |
| [docs/system_full_t119.md](docs/system_full_t119.md) | `[0, 14 GiB)` 近全量原厂系统镜像扩容策略、黑名单与 14 GiB 四层写锁说明 |
| [docs/hfs_s2_t117.md](docs/hfs_s2_t117.md) | XNU 静态集成 `hfs-715.120.4` 实现原生可写 `5.5 GiB` HFSX+Journal `/private/var` |
| [docs/jailbreak_t114.md](docs/jailbreak_t114.md) | `/var/jb` 无根越狱（Procursus / Sileo / ElleKit / OpenSSH）与纯 `arm64` PAC 兼容 |
| [docs/btaudio_t118.md](docs/btaudio_t118.md) / [docs/b1_sileo_anim_t118.md](docs/b1_sileo_anim_t118.md) | 蓝牙耳机 `BTAudioHALPlugin` 音频输出与展开动画 `1.0×` EDR / `6pt` 圆角根治 |
| [docs/baseband_upstream_notes.md](docs/baseband_upstream_notes.md) | Step 42 远期蜂窝基带（`Mav25` / `QcomBaseband` / SM8750 IPA v5.5）上游调研与安全红线归档 |
| [docs/dualboot.md](docs/dualboot.md) & `dualboot/` | （可选）120 Hz 触控双系统引导菜单（`v8r3`，MD3 + 钛银暗黑液态玻璃）、参数化 `BootShim` 与基于自备 `boot_b.img` 的构建/部署/救砖工具链 |
| `loader/` & `patches/uefi-nx789j/` | NX789J UEFI Loader（14 GiB 硬件写锁、`PSCI_SYSTEM_OFF`、ZTE Memorydump 清除） |
| `patches/xnu-12377/` & `usbcdc/` | XNU `12377.121.6` 全量补丁、新增驱动（`hakios_*`、`redwood_*`、`hfs`、`apfs`、`RedwoodGPU`）与 Dual-CDC USB 栈 |
| `patches/gpu2/` | `AdrenoMetal`、`metal2vulkan` 与 `Mesa Turnip` 可复现纯 LF 补丁及插件源码 |
| `userland/` | `init.c`、`var_store.c`、`hotd.c`、`font_load.c`、`pandora_sink.c`、`camera_isp.c`、`inject_tweaks_nx789j.c` 等 |
| `scripts/host/` | 跨平台便携备份与刷机工具：`backup_stock_slots.py`、`flash_hkfont01.py`、`flash_system_full_t119.py`、`run_stage1_trial.py`、`slot_retry.py`、`hot.py` |

---

## 八、上游社区致谢

本项目深度站在开源社区肩膀上推进，特此致谢：
- [UniXNU](https://github.com/UniXNU/UniXNU) / [UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng) / [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) / [metal2vulkan](https://github.com/UniXNU/metal2vulkan)
- [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada)（SM8750 同源底座）与 [iola1999/hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel) / [hackios-xnu-userland](https://github.com/iola1999/hackios-xnu-userland)（SM8750 电源/UFS/触感/GPU 回收上游设计参考）
- [IO-ZetZor/Visor-BootManager](https://github.com/IO-ZetZor/Visor-BootManager)（`BSD-2-Clause`，可选双系统菜单子像素字体原语与 JetBrains Mono 字库）
- `Mesa Turnip (Freedreno Gen8)`、`apple-oss-distributions/hfs`、`Procursus`、`ElleKit`、`Sileo` 及所有开源社区贡献者。
