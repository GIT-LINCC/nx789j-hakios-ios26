# NX789J iOS 26 (`hakios` / `arm64e`) 双系统移植

> **[简体中文](README.md) | [English](README_EN.md)** · **[GitHub Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases)** · **[详细路线图与实测台账](docs/stock_parity_roadmap.md)**

在 **努比亚红魔 10 Pro（`NX789J`，SM8750 / Adreno 830）** 上运行原生 **iOS 26.6.2（`23G90`，`iPhone18,1`，XNU `12377.121.6`）** 的移植源码、补丁与双系统刷机工具链。采用 **Slot A（iOS 26）+ Slot B（原厂 Android 15 保底）** 架构，不修改原厂 Android 系统与数据分区。

> **风险与范围说明**：
> - Git 仓库仅含源码、补丁、脚本与文档；[Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases) 仅分发启动镜像（`boot.img`、`vendor_boot.img`）与 CJK 字体包（`hkfont01.bin`），**不分发** Apple IPSW 生成的 `7.72 GiB` 系统卷（需自备 IPSW 本地构建）。
> - 刷机有变砖风险：操作前务必备份原厂 Slot A/B，**严禁写入 `LUN 5 (sdf)`**（IMEI / 射频校准）或篡改 `boot_b` / `vendor_boot_b`。
> - 部分专题文档含 AI 协助整理内容，性能与画质体验请以真机实测为准。

---

## 一、功能状态与近期进展

最新预编译 Release 为 **[`v79`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v79)**（`2027-01-02`），涵盖 **可用内存扩至 `12.69 GiB`、NativeMetal A830 默认启用（含 P3 XR10 与 CoreImage 着色器支持）、通用 CPU 按需满血与非 SME 家族对齐（修微信扫码闪退）、多任务防闪屏自愈、5G NR SA / VoNR 冷启与物理 SIM 热插拔零 SSR 秒恢复（附本机号码自动显示与 2 小时不断信号）、零虚拟机 iMessage / FaceTime 双向音视频与通话记录、多地区 App Store「商店分身」与原生圆角图标、免 SEP 自充 2FA、设置 120 Hz 丝滑滚动与全功能打通（屏幕使用时间/搜索/钱包/储存空间/电池健康/云备份/词典）、系统内置 App 全面可用（照片标记/预览/提醒/家庭/查找/Watch 表盘/游戏/播客/图书）、ADSP 9 轴融合指南针、Wi-Fi 固件异常自愈、横屏液态玻璃修复及第三方输入法防掉线** 等更新，完整技术细节见 [docs/stock_parity_roadmap.md](docs/stock_parity_roadmap.md)。

| 模块 | 状态 | 说明 |
| :--- | :---: | :--- |
| 显示与触控 | 正常 | 1216×2688 @ 120 Hz 单层直扫，支持 `120/60/30 Hz` 动态降刷、户外 HBM、护眼调光与 0-nit 息屏；GT9916 20 MHz GSI DMA + 原厂 THP（~449 Hz），已修横屏控制中心液态玻璃错位、横切竖半边黑屏与上滑多任务闪屏 |
| GPU（Adreno 830） | 正常 | 最高 1100 MHz；默认纯原生 **[NativeMetal A830](https://github.com/GIT-LINCC/NativeMetal)**（保留 Turnip 零重刷回退），支持 P3 广色域 XR10、CoreImage 外部着色器、OpenGL ES 视频与按环挂起自愈；《鸣潮》60 FPS / 《生化危机 4》30+ FPS，Geekbench 5 Compute ~24,200 / Geekbench 7 GPU ~20,100 |
| 视频硬编解码 | 正常 | Iris VPU v3.5 系统级 `libredwood-vt.dylib`，支持 H.264/HEVC 4K 与 10-bit P010/HLG |
| CPU、内存与充电 | 正常 | **`12.69 GiB` 可用内存**（64 GiB 独立内核堆）；7 核 Oryon 按需满血（Geekbench 7 单核 ~2,450 / 多核 ~8,250）+ 非 SME A17 Pro CPU 家族对齐（修复微信扫码 `SIGILL`）+ 6 档温控与 PWM 风扇；2S PD/PPS 温控、充电上限与旁路供电 |
| 5G/LTE 与通话 | 正常 | 5G NR SA / LTE 数据、VoNR / VoLTE 通话、短信、本机号码自动显示、听筒与主麦；物理 SIM 热插拔零基带重启秒恢复，长时驻网不断信号，`LUN 5` 永久只读 |
| Wi-Fi 7 与蓝牙 5.4 | 正常 | WCN7860 80 MHz 2SS（硬件校验卸载、L1.1 省电、秒级开关扫描、固件异常热复位自愈），QCC2072 蓝牙与蓝牙音频 |
| 存储与持久化 | 正常 | UFSHCI 4.0 原生 31 槽并发；只读 APFS 系统卷 + 可写 HFSX `/private/var`（动态单/双分区与无损在线扩容、FPFS / `clonefile` 与软件数据保护元数据支持 `MobileAsset`）+ 完整 `/private/var/mobile` USB MTP |
| 音频、马达与传感器 | 正常 | 双 1115K SmartPA 对称声学与游戏低延迟音频、AW86927 线性马达（CoreHaptics 锐度分化）、ADSP 传感器与原生 9 轴融合指南针（`rotv`/`mag_cal`）、L1+L5 GNSS、ST21NFC、静音滑块 |
| Apple 生态与内置 App | 正常（非 ADP） | 全程零 Mac/虚拟机：Apple ID 登录（无冷启反复验证弹窗）、App Store 原生圆角图标与按页透明 FairPlay 解密、**「商店分身」多区无痛热切**、iCloud / 云盘、独立 APNs、**自充 2FA**、**iMessage（邮箱）与 FaceTime 双向音视频/通话记录**；设置 120 Hz 流畅与全项可用（屏幕使用时间与小组件、搜索栏、钱包、储存空间、电池健康、iCloud 云备份、词典下载）及照片画笔标记、预览新建/扫描、Watch 表盘图库、查找（非 SEP）、提醒、家庭、游戏、播客、图书均已打通（[App Store 指南](docs/fairplay_appstore_guide.md) · [iCloud/APNs/2FA 指南](docs/icloud_apns_guide.md)） |
| 越狱与 USB 调试 | 正常 | `/var/jb` 无根越狱（Procursus / Sileo / OpenSSH）、Dual-CDC 串口 + `hotd` 高速通道（防输出上限死锁加固）与 USB 自愈、第三方神经网络输入法（如微信输入法）512 MiB 防掉线 |
| 相机（四摄） | 可用（调优中） | 主摄 / 超广角 / 2x ISZ / 前置 UDC 已接入原厂多帧与 HDR 库，户外逆光/极暗夜景与原厂仍有差距 |
| 受限与待办项 | 受限 / 待办 | 不支持 Face ID / Touch ID、iCloud 高级数据保护（缺 SEP）、Apple Intelligence（无 ANE）；SIM 手机号 iMessage 绑定（`P3-8c`）、游戏肩键（`P3-8`）、极近距双机免提防啸叫（`P3-8f`）、全 8 核启用（`P3-8g`，远期）仍在待办 |

---

## 二、已验证底包与机型兼容性

- **已验证基线**：红魔 10 Pro（`NX789J`，主板 `NX789J_V1AMB`，`16 GB` 内存，国际版 7050 mAh），原厂底包 `RedMagicOS 10.0.10MR1_NX789J_EEA`（Android 15，A/B 槽固件一致）。
- **其他版本说明**：由于预编译 `boot.img` 内嵌上述 Android 15 机型的 UEFI 驱动与 16 GB `MemoryMap`，在 **红魔 10 Pro+（24 GB）**、**12 GB 版本**、**国行其他底包** 或 **Android 16（RedMagicOS 11）** 上可能出现触控/风扇/蓝牙异常。
  - **切勿**清除安卓数据降级，更**严禁**单独向 Slot A 跨版本强刷 `xbl_a`/`tz_a`/`aop_a`（ARB 熔丝可能导致 9008 变砖）；
  - 同为 Android 15 时，可用 `scripts/uefi/extract-uefi-drivers.py` 从本机原厂 `uefi` 分区提取驱动重编 `boot.img`。

<details>
<summary><b>非基线机型遇到外设异常？点击展开适配 Issue 提交清单</b></summary>

欢迎在 **[GitHub Issues](https://github.com/GIT-LINCC/nx789j-hakios-ios26/issues)** 按标题 `[Compat] <机型与内存> <安卓/RedMagicOS 版本> - <异常现象>` 提交（**请勿上传 IMEI、序列号或 `LUN 5` 分区**），并附：
1. Android `_b` 基本信息：
   ```bash
   adb shell "getprop ro.product.model; getprop ro.product.name; getprop ro.build.display.id; getprop ro.build.version.release; getprop ro.boot.hardware.revision; getprop ro.boot.slot_suffix; head -n 1 /proc/meminfo"
   ```
2. 使用的 Release 版本 / commit 及异常外设清单。
3. iOS 控制台 CDC 串口（如 Windows `COM6`，`115200 8N1`）开机日志（含 `hakios:`、`nxtouch:`、`rm-fan:`、`bt:`、`wifi:`）；若 `hotd` 可连，附：
   ```bash
   python scripts/host/hot.py sysctl hw.nx789j_touch_power
   python scripts/host/hot.py sysctl hw.nx789j_fan_stats
   python scripts/host/hot.py sysctl hw.nx789j_bt_stats
   ```
4. （可选）脱敏后的 Android `/proc/iomem` 或 `sgdisk --info=13 /dev/block/sda`。

</details>

---

## 三、部署与刷机教程（跨平台通用）

> **老用户增量升级（从 `v78` / `v77` / `v76` / `v58-*` / `v24-*`）**：`boot.img`、`hkfont01.bin` 和 `system-full-t119.apfs` 均未变化，只需下载解压新版 `v79-boot-images.zip` 后直接跳到**第 5 步**（保留全部 `/private/var` 数据与越狱环境）。

### 1. 准备环境与镜像

- **手机端**：已解 Bootloader，运行在 **Android 15（Slot B `_b`）** 且有 Root（`adb shell su -c id` 为 `uid=0`），开启 USB 调试，电量 `≥ 40%`。
- **电脑端**：Python `3.10+`、`adb` / `fastboot`（多设备时加 `--serial <ID>` 或设 `ADB_SERIAL`）：
  ```bash
  git clone https://github.com/GIT-LINCC/nx789j-hakios-ios26.git
  cd nx789j-hakios-ios26
  pip install pyserial Pillow
  ```
- **下载 Release 并放入自建系统卷**：从 **[Releases (`v79`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v79)** 下载 `v79-boot-images.zip`、`hkfont01.bin`（含 `.sha256`）至 `./release/` 并解压启动镜像：
  ```bash
  mkdir release
  gh release download v79 -R GIT-LINCC/nx789j-hakios-ios26 -D ./release
  python -m zipfile -e ./release/v79-boot-images.zip ./release/v79
  ```
  再按第四节基于合法自备的 `iPhone18,1_26.6.2_23G90_Restore.ipsw` 构建 `system-full-t119.apfs`（与 `.sha256`）放入 `./release/`。

### 2. 备份原厂 Slot A & Slot B（必做）

手机处于 **Android `_b`** 时执行（避免 PowerShell `>` 重定向损坏二进制）：

```bash
python scripts/host/backup_stock_slots.py --out ./work/backup
```

脚本会在 `./work/backup/` 保存 4 个原厂分区镜像与 `sha256sums.json`，作为后续所有脚本校验 Slot B 完整性的黄金基线。

### 3. 划分分区（LUN 0 尾部，四层硬件写锁隔离）

使用配套 Recovery **[skyward-nx789j](https://github.com/GIT-LINCC/skyward-nx789j)** 或 `sgdisk` 从 Android `userdata` 尾部无损划出 iOS 分区。`v78` 及以上支持 **256 GB / 512 GB / 1 TB 全动态容量**（免重编、支持无损扩容，详见 **[docs/storage_expand_unixnu_var.md](docs/storage_expand_unixnu_var.md)**）：

| 布局 | 分区方案 | 硬件权限 | 说明 |
| :--- | :--- | :--- | :--- |
| 单分区 | `unixnu`（`sda13`，默认 `32 GiB`，或任意 `18–526 GiB`） | 前 `14 GiB` 四层只读；`[14 GiB, 末尾)` 唯一可写 | 前 `7.72 GiB` 放只读 APFS 系统卷，余下空间自动格式化为 HFSX `/private/var` |
| 双分区（推荐扩容） | `unixnu`（`14 GiB` 或既有 `32 GiB`）+ `unixnu_var`（`sda14`，`4–512 GiB`） | `sda13` 全盘只读；仅 `unixnu_var` 可写 | 独立 `/private/var`，老用户无损扩容并保留原 18 GiB 数据作备份 |

> UEFI Loader + XNU `redwood_ufs` + `redwood_ufshc` 门铃双包络 + APFS 只读挂载四层联动，确保 Android 系统分区、`userdata`、备份 GPT、APFS 系统区及 `LUN 5 (sdf)` 硬件级不可写入。

若采用标准 `32 GiB` 单分区，可在 Android `_b` 校验：

```bash
adb shell "su -c 'readlink -f /dev/block/by-name/unixnu; blockdev --getsize64 /dev/block/by-name/unixnu'"
# 期望：/dev/block/sda13 与 34359738368
```

### 4. 刷入字体包与系统卷

保持在 **Android `_b`** 依次执行（内置分块校验、全量回读与 Slot B 保护）：

```bash
# 1. 刷入 CJK 字体包（仅首次安装需要）
python scripts/host/flash_hkfont01.py --image ./release/hkfont01.bin --dry-run
python scripts/host/flash_hkfont01.py --image ./release/hkfont01.bin --backup-dir ./work/backup

# 2. 离线校验并刷入 7.72 GiB 系统卷（已有数据重刷时去掉 --allow-blank-hfs）
python scripts/host/flash_system_full_t119.py --image ./release/system-full-t119.apfs --dry-run
python scripts/host/flash_system_full_t119.py --image ./release/system-full-t119.apfs --backup-dir ./work/backup --allow-blank-hfs
```

### 5. 单次试启进入 iOS 26

```bash
python scripts/host/run_stage1_trial.py --trial-dir ./release/v79 --backup-dir ./work/backup --run-dir ./work/run-v79
```
> 若 Slot A 之前刷过测试版 `vendor_boot_a`，可追加 `--allow-any-prior-a`。

脚本会校验 Slot B 黄金基线、写入并全量回读 `boot_a` / `vendor_boot_a`、校验 6 个 LUN 的 GPT CRC，并将 Slot A 设为**单次试启（`retries=1`）**后重启。首次启动约 `35–45 秒` 进桌面并自动格式化挂载持久化 HFSX `/private/var`。

### 6. 日常切换、USB 调试与无损恢复

- **切回 Android `_b`**：在 iOS 关机/重启（单次试启自动回落 Slot B），或经控制台串口发 `SXNU1 REBOOT`。
- **再次进入 iOS 26**：在 Android `_b` 重新运行第 5 步命令（镜像一致会跳过写入，仅重新武装单次引导）；日常开发刷试跑镜像也可用一键脚本 `python scripts/host/flash_trial.py --trial-dir <目录> --wait-ios`。
- **可选脱机开机双系统菜单**：如需脱离电脑直接触控选择 Android 15 / iOS 26，可基于你自己的 `./work/backup/boot_b.img` 本地构建 [`dualboot/`](dualboot/)，详见 **[docs/dualboot.md](docs/dualboot.md)**。
- **高速 USB 调试与免 Wi-Fi SSH 隧道（`22 MiB/s`）**：
  ```bash
  python scripts/host/hot.py ping
  python scripts/host/hot.py tunnel 2222 127.0.0.1:22
  ```
- **一键恢复原厂 Slot A**（在 Android `_b` 执行）：
  ```bash
  python scripts/host/run_stage1_trial.py --trial-dir ./release/v79 --backup-dir ./work/backup --run-dir ./work/restore --collect-only --restore-a
  ```
- **越狱安全模式**：`python scripts/host/hot.py run /var/jb/bin/sh -c "touch /var/jb/.tweaks_disabled"` 后执行 `python scripts/host/hot.py respring`。

---

## 四、从源码构建（Linux / WSL2）

要求 **Ubuntu 24.04（Linux / WSL2）**，内存 `≥ 16 GB`，可用磁盘 `≥ 60 GB`。

1. **仅组装 `system-full-t119.apfs`（搭配 Release 启动镜像使用）**：
   - 准备 `iPhone18,1_26.6.2_23G90_Restore.ipsw`、iPhoneOS SDK、AEA 解密工具（如 `blacktop/ipsw`）、[hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada)（含 `mkapfs.py`/`apfs-tool`/`xnu-clang`/`codesign`）与 [apfsprogs](https://github.com/linux-apfs/apfsprogs)（`apfsck`）；
   - 将 `scripts/userland/build_jb_t114.py` 与 `scripts/userland/build_system_full_t119.py` 顶部路径指向你的工作区和 IPSW，执行：
     ```bash
     python3 scripts/userland/build_jb_t114.py
     python3 scripts/userland/build_system_full_t119.py --local --workers 6
     ```
2. **（可选）完整重编 UEFI / XNU / GPU / `vendor_boot.img`**：
   - **上游与关联基线**：[UniXNU/uefi-sheng](https://github.com/UniXNU/uefi-sheng)（`66421cb`）、[xnu](https://github.com/apple-oss-distributions/xnu)（`12377.121.6`）、[hfs](https://github.com/apple-oss-distributions/hfs)（`715.120.4`）、[GIT-LINCC/NativeMetal](https://github.com/GIT-LINCC/NativeMetal)（`nx789j-a830-mainline` @ `dc1bba3`，基于 [UniXNU/NativeMetal](https://github.com/UniXNU/NativeMetal) `100be55` + PR #93/#108）、[AdrenoMetal](https://github.com/UniXNU/AdrenoMetal)（`a4f768f6`）、[metal2vulkan](https://github.com/UniXNU/metal2vulkan)（`87a869f7`）、[Mesa Turnip](https://gitlab.freedesktop.org/mesa/mesa)（`85fda3b`）、[apple-auth](https://github.com/apple-auth/apple-auth)（`v0.1.6`）、[MbedTLS](https://github.com/Mbed-TLS/mbedtls)（`v3.6.2`）。
   - **UEFI & Loader**：用 `scripts/uefi/extract-uefi-drivers.py` 从本机原厂 `uefi` 提取 `.efi` 驱动（清单见 [patches/uefi-nx789j/excluded-binaries.txt](patches/uefi-nx789j/excluded-binaries.txt)），再运行 `scripts/uefi/build_uefi_nx789j.sh` 与 `scripts/uefi/build_loader_nx789j.sh`。
   - **内核**：运行 `scripts/kernel/build_usbcdc_12377.py`、`scripts/kernel/build_ath12k_nx789j.sh` 与 `scripts/kernel/build_kernel_perf1.sh`。
   - **GPU 与打包**：克隆 [GIT-LINCC/NativeMetal](https://github.com/GIT-LINCC/NativeMetal)（默认分支 `nx789j-a830-mainline`），配合 `patches/gpu2/nm-a830-mesa-85fda-opt.patch`（Mesa `85fda3b`）与 `scripts/gpu2/build_mesa_nm_a830.py`、`scripts/gpu2/build_nativemetal_a830.py`、`scripts/gpu2/build_metal_g67_w75_nm.py` 构建 `libNativeMetalA830.dylib` 与 `RedwoodMetal_gpu67`，再直接运行 `scripts/pack/pack_t155_full_platform.py`（已默认按 NativeMetal A830 `gpu67-tu42-nm830` 打包，含 Turnip 回退；加 `--no-nativemetal` 可切回旧版纯 Turnip）产出 `vendor_boot.img`。
   - **可选脱机双系统菜单**：参见 [docs/dualboot.md](docs/dualboot.md) 调用 `dualboot/scripts/build_dualboot_boot_img.py`。

---

## 五、目录与专题文档

| 路径 | 内容 |
| :--- | :--- |
| [docs/stock_parity_roadmap.md](docs/stock_parity_roadmap.md) | 全平台原厂对齐路线图、Waves 60–105 与 NativeMetal A830 实测记录 |
| [docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md) | App Store 零虚拟机 FairPlay 自动签发与「商店分身」多区热切指南 |
| [docs/icloud_apns_guide.md](docs/icloud_apns_guide.md) | 免 SEP iCloud、零虚拟机 APNs、自充 2FA、iMessage 与 FaceTime 指南 |
| [docs/storage_expand_unixnu_var.md](docs/storage_expand_unixnu_var.md) | 全动态分区与无损扩容教程（256 GB / 512 GB / 1 TB） |
| [docs/dualboot.md](docs/dualboot.md) & `dualboot/` | 可选 120 Hz 触控双系统引导菜单构建与救砖教程 |
| `loader/` & `patches/uefi-nx789j/` | NX789J UEFI Loader（14 GiB 写锁）与 UEFI 补丁 |
| `patches/xnu-12377/` & `usbcdc/` | XNU `12377.121.6` 补丁、外设驱动与 Dual-CDC USB 栈 |
| `patches/gpu2/` & `scripts/gpu2/` | Adreno 830 [NativeMetal](https://github.com/GIT-LINCC/NativeMetal) / AdrenoMetal / Turnip 补丁与构建脚本 |
| `userland/` & `scripts/host/` | 用户态守护进程/注入库与跨平台备份、刷机、`hot.py` 工具 |

---

## 六、开源协议与致谢

本仓库因包含与 GPL 不兼容的 Apple XNU/HFS（`APSL-2.0`），采用**按文件 `SPDX-License-Identifier` 分层许可**（详见 [NOTICE](NOTICE)）：

- **本仓原创用户态组件及 FairPlay / APNs 工具链**（`userland/` 标注文件、`scripts/fairplay/`、`scripts/apns/`）：**[GPL-3.0-or-later](LICENSE.GPL-3.0)** *(历史按 MPL-2.0 发布的旧提交仍按原协议有效)*；
- **其余原创脚本、非 APSL 补丁与文档**：**[MPL-2.0](LICENSE)**；
- **上游衍生部分保留各自原协议**：XNU/HFS 补丁为 `APSL-2.0`，UEFI/`loader/` 为 `BSD-2-Clause-Patent`（`dualboot/` 字体为 `BSD-2-Clause`），`usbcdc/` 与 `libdeflate/` 为 `MIT`，`patches/gpu2/` 遵循各上游协议。
- **移植与署名（含 AI 辅助移植）**：请保留文件顶部 `SPDX-License-Identifier`、版权与仓库链接，并在衍生项目 `README.md` 注明来源 [`GIT-LINCC/nx789j-hakios-ios26`](https://github.com/GIT-LINCC/nx789j-hakios-ios26)（模板见 [NOTICE](NOTICE)）。

**致谢**：[UniXNU](https://github.com/UniXNU/UniXNU) / [NativeMetal](https://github.com/UniXNU/NativeMetal) / [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) / [metal2vulkan](https://github.com/UniXNU/metal2vulkan)、[hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada)、[hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel)、[skyward-nx789j](https://github.com/GIT-LINCC/skyward-nx789j)、[apple-auth](https://github.com/apple-auth/apple-auth)、[appleseum](https://github.com/hyperion-cs/appleseum)、[iauth](https://github.com/tiann/iauth)、[iOSStore](https://github.com/WindySha/iOSStore)、[Unicorn](https://github.com/unicorn-engine/unicorn)、[Visor-BootManager](https://github.com/IO-ZetZor/Visor-BootManager)、[unfairplay](https://github.com/DrWhax/unfairplay)、Mesa Turnip、Procursus、ElleKit 与 Sileo。
