# NX789J iOS 26 (`hakios` / `arm64e`) 双系统移植项目 — `trial-120` 里程碑

> **[简体中文](README.md) | [English](README_EN.md)**

本项目为 **努比亚红魔 10 Pro（`NX789J`，Snapdragon 8 Elite / SM8750，Adreno 830）** 运行原生 **iOS 26.0（`23G90`，`iPhone18,1` / `V53AP`，XNU `12377.121.6`）** 的源码、内核/UEFI/GPU 补丁、构建与安全刷机工具链仓库，采用 **Slot A（iOS 26）+ Slot B（原厂 Root Android 15，只读保底）** 无损双系统架构。

> **免责声明与仓库边界**：本仓库仅保存纯源码、补丁、构建/打包/刷机脚本、文档与校验清单，**不包含**大体积镜像（`*.img` / `*.apfs`）、预编译闭源二进制或任何苹果专有 IPSW / SDK / `.metallib` 文件。刷机有风险，请严格按下方教程做好 Slot B 与 GPT 完整备份，并严守 `LUN 5` 零触碰红线。

---

## 一、当前封板里程碑：`trial-120`（Step 28D 存储 + GPU 全栈闭环）

- **最新里程碑 Tag**：`milestone-t120-gpu-g2-120hz-selective-host-flush`（承接 `trial-119` `milestone-t119-full-system-7p7g-14g-lock-gpu-g1-fpsmeter`）
- **核心架构突破**：
  1. **原生 `5.5 GiB` HFSX+Journal 持久数据卷（`var_fs=hfs`）**：在 XNU `12377` 中静态集成 Apple 开源 `hfs-715.120.4`，挂载 `unixnu [14, 19.5 GiB)`（`/dev/ufs_var`）作为原生可写 `/private/var`，**净释放 `916 MiB` Wired RAM**（稳态 Wired RAM 仅 `~1.32 GiB`，总可用内存 `>4.4 GiB`），彻底告别 `ramfs` + 关机全量打包归档。
  2. **四层硬件写锁收紧至 `[14, 19.5 GiB)` + `7.720 GiB` 近全量原厂系统**：退役 `[6, 14 GiB)` 旧 `var_store` 槽位，在 UEFI Loader、XNU `redwood_ufs`、XNU `redwood_ufshc` 与 APFS VFS 四层将可写范围锁死在 `[14, 19.5 GiB)`（`[0, 14 GiB)` 系统区与 `[20 GiB]` 字体区硬件只读）；全面解除历史过裁，产出并双引擎验真 **`7.720 GiB`** 近全量原厂系统（`231,508` 文件，`apfsck -cw clean` + `278,310` 条目全回读 PASS）。
  3. **新一代 Adreno 830 GPU 运行时 + G2 三层按需 `RW_HOST` 冲刷（满血 120 Hz）**：升级至 **`UniXNU/AdrenoMetal 0b7094bf` + `UniXNU/metal2vulkan 87a869f7`**（Runtime v2 + P1–P6），叠加 `RedwoodGPU.cpp` + Turnip (`tu_darwin_touch_host`) + `AdrenoMetal` 三层按需宿主缓存冲刷，使每提交 CPU `dc cvac` 耗时从 **`6,039–17,600 µs`（`79.5 MB`）骤降至 `8 µs`（`90 KB`，-99.89%）**，`MiniIOMobileFramebuffer` 达成 **`84.4%` 帧间隔 `< 10 ms`、中位 `< 9 ms`**，且 `vendor_boot_a` Payload 净瘦身 **`-7.84 MB`（`36.80 / 95.90 MB`）**。

---

## 二、硬件与系统功能支持矩阵

| 子系统 | 状态 | 实现要点与实测指标 |
| :--- | :---: | :--- |
| **显示与动效** | ✅ 完整 | BOE NT37801 `1216×2688 @ 120 Hz` 硬件 DPU 直扫、真 0-nit OLED 息屏与可靠唤醒（`DCS 0x0A 0x98↔0x9C`）、`6.0 pt` 物理圆角对齐 + `1.0×` EDR 消除展开动画亮度跳变与四角突现 |
| **GPU（Adreno 830）** | ✅ 完整 | `RedwoodMetal_t120`（`16.45 MB`）+ `libvulkan_freedreno_t120.dylib` + `RedwoodGPU` 双环抢占；G2 三层按需冲刷（`8 µs/sub`）、GPU Compute 90° 横屏旋转（P4）、YCbCr 相机着色器、Liquid Glass 实时高斯模糊 |
| **存储与持久化** | ✅ 完整 | `7.720 GiB` 只读近全量 APFS `/` + `5.5 GiB` 原生可写 HFSX+Journal `/private/var`（跨系统扩容与冷启零丢失）+ `20 GiB` `HKFONT01` 全自动 CJK 字体 VFS 重定向 |
| **触控与物理按键** | ✅ 完整 | Goodix GT9916 SPI + SM8750 TLMM 硬件下降沿锁存（`99.95%` 捕获、`240 Hz` 轨迹）；电源/音量键；红魔物理静音滑块原生 iOS 26 胶囊 HUD；内置主动散热风扇 PM8550 9-bit PWM（开机默认 `0%` 静默） |
| **Wi-Fi（QCC2072）** | ✅ 完整 | `ath12k` 80 MHz 2SS VHT 满速联网、Settings 手动连网零报错（`MCLBYTES` `kern_event`）、WPA2 钥匙串持久化、802.11 STA PS + PCIe ASPM L1 节能 |
| **蓝牙 5.4 与耳机音频** | ✅ 完整 | QCC2072 `3.2 Mbps` PERI UART + 生产射频配置 `gngbtnv20.b24`（`+52 dB` RSSI，`-33..-41 dBm`）+ 23G90 原厂 `BTAudioHALPlugin.driver` A2DP 耳机输出 + `MiniIOHIDResource` |
| **音频（扬声器与麦克风）** | ✅ 完整 | 双扬声器（AW882xx）+ 4 麦 ADSP 录音链路（`dadamic=3`） |
| **相机（OV50E40）** | ✅ 完整 | 原生 `Camera.app` 照片 / 1080p SDR 视频 / 全景实时取景与拍摄、自动按需上下电、直通 `Photos.app` 图库 |
| **传感器、电池与定位** | ✅ 完整 | SM8750 ADSP FastRPC + SSC 5/5 传感器（加速度/陀螺仪/光学屏下光感抗串扰/磁力计 `ak0991x` 3D 指南针）、`locationd` + Wi-Fi WPS 定位、电池真实容量/循环/USB-C 遥测、500 mA USB2 息屏 Wi-Fi 在线净正充电 |
| **电源与关机** | ✅ 完整 | 松手 `<50 ms` 不可逆 OLED 真黑屏（零状态栏残影）、`~2–3 s` 极速关机、`PSCI_SYSTEM_OFF` 硬件真断电 |
| **中文本地化与越狱生态** | ✅ 完整 | 全系统原生简体中文 + 拼音预测输入法；`/var/jb` 无根越狱（Procursus 1800 / `dpkg` / `apt` / `Sileo 2.5.1` / `ElleKit 1.2` / `OpenSSH 9.7` / `PreferenceLoader`）+ 原生 `com.redwood.fpsmeter` 实时刷新率角标插件 |
| **USB 调试与高速通道** | ✅ 完整 | Dual-CDC：`COM6` 串口日志 + `SXNU1` 控制协议；`COM7` `hotd` `22 MiB/s` 文件收发、热更新、0.2 秒高速抓屏与 16 路并发 TCP/SSH 隧道 |
| **硬件/板级受限项** | ⚠️ 受限 | Apple ID / iCloud / App Store / 生物识别（依赖 Apple SEP）、Apple Intelligence / ANE `.hwx`（无 H18 协处理器）、蜂窝基带数据/通话（暂缓，且 `LUN 5` 永久禁写） |

---

## 三、`unixnu` (`sda13`, `32 GiB`) 分区与四层硬件写锁布局

所有 iOS 26 磁盘数据全部隔离在 `LUN 0 /dev/block/sda13`（`unixnu`，容量 `32.0 GiB`，起始绝对 4K LBA `115,482,368`）内，**绝不触碰 Android `userdata`、Slot B 或 `LUN 5 (sdf)`**：

| `unixnu` 区间 | 相对 4K LBA | LUN 0 绝对 4K LBA | 硬件权限 | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| `[0, 13.80 GiB)`（当前 `7.720 GiB`） | `[0, 3,617,587)` | `[115,482,368, 119,099,955)` | **四层硬件只读** | 近全量原厂 iOS 26 系统卷 `system-full-t119.apfs` |
| `[13.80 GiB, 14.00 GiB)` | `[3,617,587, 3,670,016)` | `[119,099,955, 119,152,384)` | **四层硬件只读** | 前置安全保护带（当前余量 `6.280 GiB`） |
| **`[14.00 GiB, 19.50 GiB)`（`5.50 GiB`）** | **`[3,670,016, 5,111,808)`** | **`[119,152,384, 120,594,176)`** | **唯一可写窗口** | 原生 HFSX+Journal `/private/var`（`/dev/ufs_var`） |
| `[19.50 GiB, 20.00 GiB)` | `[5,111,808, 5,242,880)` | `[120,594,176, 120,725,248)` | **四层硬件只读** | 后置安全保护带（`512 MiB`） |
| `[20.00 GiB, 20.073 GiB)` | `[5,242,880, ...)` | `[120,725,248, ...)` | **四层硬件只读** | `HKFONT01` CJK 字体包（开机 413 ms 自动校验加载） |

> **四层硬件写锁**：① UEFI `loader/loader.c`（`nx_ufshc_scsi_ex` CDB `WRITE(10)` 0x2A 绝对 LBA 拦截）；② XNU `redwood_ufs.c`（握手拒收 `< 14 GiB` 写窗，`/dev/ufs_unixnu` 全路径 `EROFS`）；③ XNU `redwood_ufshc.{h,c}`（门铃前回读 UCD 校验，仅允许 LUN 0 `[119152384, 120594176)`）；④ XNU `apfs_vfsops.c`（构造级不赋 `dev.write`）。

---

## 四、红魔 10 Pro (`NX789J`) 部署与安装详细教程

### 第 0 步：软硬件前置条件

1. **手机端（nubia RedMagic 10 Pro / `NX789J`）**：
   - 已解锁 Bootloader，当前运行于 **Android 15（Slot B `_b`）** 且具备可用 Root 权限（`adb shell su -c id` 返回 `uid=0(root)`）；
   - 开启 USB 调试并授权当前主机；保持电量 `≥ 40%` 并使用稳定高速数据线直连主板 USB 口。
2. **主机端（推荐 Windows 11 + WSL2 Ubuntu 24.04，内存 `≥ 16 GB`，磁盘可用空间 `≥ 60 GB`）**：
   - Windows 侧安装 Python `3.11+`、`adb`/`fastboot`（Android Platform-Tools）、`pyserial`、`Pillow`；
   - WSL2 侧准备交叉编译工具链：`/opt/unixnu-linux`（`clang-24` / Apple CommandLineTools 兼容层）、`clang-18` + `lld-link`（UEFI）、`rustc nightly` + `cargo`（`arm64e-apple-ios-pauth`）、`meson`/`ninja`；
   - 自备合法获取的 **iPhone 17 Pro（`iPhone18,1`）iOS 26.0 (`23G90`) IPSW**、iPhoneOS SDK，以及同源上游源码树（`xnu-12377.121.6`、`UniXNU/AdrenoMetal`、`UniXNU/metal2vulkan`、`Mesa Turnip`、`superboyyy/hakios-arm64e-dada`）。

---

### 第 1 步：黄金备份与环境校验（严禁跳过）

确保手机位于 Android `_b`，先完整备份 A/B 两槽引导分区与 GPT 表，并记录 Slot B 黄金哈希（`scripts/host/run_stage1_trial.py` 会在每次刷入前自动强校验）：

```powershell
# 1. 确认设备型号、当前槽位为 _b 且 Root 正常
adb devices
adb shell "getprop ro.product.model; getprop ro.boot.slot_suffix; su -c id"

# 2. 在本机创建黄金备份目录并拉取原厂 boot/vendor_boot 分区
mkdir L:\hakios-artifacts\nx789j\backup -Force
adb exec-out "su -c 'dd if=/dev/block/by-name/boot_a bs=1048576 status=none'" > L:\hakios-artifacts\nx789j\backup\boot_a.img
adb exec-out "su -c 'dd if=/dev/block/by-name/vendor_boot_a bs=1048576 status=none'" > L:\hakios-artifacts\nx789j\backup\vendor_boot_a.img
adb exec-out "su -c 'dd if=/dev/block/by-name/boot_b bs=1048576 status=none'" > L:\hakios-artifacts\nx789j\backup\boot_b.img
adb exec-out "su -c 'dd if=/dev/block/by-name/vendor_boot_b bs=1048576 status=none'" > L:\hakios-artifacts\nx789j\backup\vendor_boot_b.img

# 3. 记录并核对 Slot B 黄金 SHA-256（之后严禁向 _b 写入任何字节）
adb shell "su -c 'sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b'"
```

> **物理安全红线**：
> - 绝不对 **`LUN 5`（`/dev/block/sdf`：`modemst1`/`modemst2`/`fsg`/`fsc`/`ztecfg`）** 执行任何写入操作；
> - 绝不修改 **`boot_b` / `vendor_boot_b`**，确保任何异常都能通过 Slot B 无损回到原厂 Android。

---

### 第 2 步：准备 `32 GiB` `unixnu` (`sda13`) 独立分区

iOS 26 系统卷、HFSX 数据卷与字体包全部安放在 LUN 0 上独立的 `32 GiB` 分区 **`unixnu`**（本机为 `/dev/block/sda13`，须 4096 B 对齐、大小精确 `34,359,738,368 B`）。

在 Android `_b` 或 Recovery 中通过 `sgdisk` / Skyward 分区工具从 `userdata` 尾部划出 `32 GiB` 并命名为 `unixnu` 后，校验分区路径与容量：

```powershell
adb shell "su -c 'readlink -f /dev/block/by-name/unixnu; blockdev --getsize64 /dev/block/by-name/unixnu'"
# 期望输出：
# /dev/block/sda13
# 34359738368
```

> 若你的设备 `unixnu` 起始绝对 LBA 与本机（`115,482,368`）不同，请先通过 `sgdisk --info=13 /dev/block/sda` 读取真实起始 LBA，并同步更新 `loader/loader.c` 与 `patches/xnu-12377/added/bsd/dev/redwood_ufshc.h` 中的 `ABS_WRITE_FIRST`/`ABS_WRITE_END` 常量后再编译！

---

### 第 3 步：在 WSL2（或远端 Linux 构建机）编译全套组件

在 WSL2 `root` 环境下按顺序完成构建（所有宿主回归单测均可在刷机前离线拦截缺陷）：

```bash
# 0. 进入工作目录（假设本仓库位于 /mnt/h/nx789j-hakios-ios26，编译根位于 /root/hakios-nx789j）
REPO=/mnt/h/nx789j-hakios-ios26
BASE=/root/hakios-nx789j

# 1. 编译 UEFI Loader（含 14 GiB 硬件写锁与 ZTE Memorydump 清除）并跑边界单测
python3 "$REPO/scripts/kernel/test_system_full_t119_host.py"
cp -f "$BASE/tmp_test/loader-nx789j-t119.efi" "$BASE/out/loader-nx789j.efi"

# 2. 同步补丁并编译 XNU 12377.121.6 内核（含 HFSX+Journal、14 GiB 写锁与 RedwoodGPU G2）
#    先按 patches/xnu-12377/ 合入补丁与 added/ 源码，再增量编译：
make -C "$BASE/xnu-12377" -j4 \
  REDWOOD_OBJECTS="$BASE/build-ath12k-nx789j/out/ath12k.o -Wl,-force_load,$BASE/build-usbcdc/libNx789jUsbCdc.a" \
  SDKROOT="$BASE/sdk/iPhoneOS.xnu.sdk" SDKROOT_RESOLVED="$BASE/sdk/iPhoneOS.xnu.sdk" \
  ARCH_CONFIGS=ARM64 MACHINE_CONFIGS=BCM2837 KERNEL_CONFIGS=DEVELOPMENT \
  ARCH_STRING_FOR_CURRENT_MACHINE_CONFIG=arm64e RC_DARWIN_KERNEL_VERSION=12377.121.6 \
  TIGHTBEAMC=tightbeamc-not-supported BUILD_WERROR=0 BUILD_LTO=0 DO_CTFMERGE=0 BUILD_DSYM=0 \
  LD_KERNEL_LIBS="$BASE/sdk/iPhoneOS.xnu.sdk/usr/local/lib/kernel/libcc_kext.a"
cp -f "$BASE/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837" "$BASE/out/mach.development.bcm2837"

# 3. 编译新一代 GPU 栈（Turnip G2 + AdrenoMetal/metal2vulkan Runtime v2 + 5 组 Rust 单测）
#    3a) 对 Mesa Turnip 应用 patches/gpu2/t120-turnip-host-selective.patch 并 ninja 编译签名 -> tmp_test/libvulkan_freedreno_t120.dylib
#    3b) 一键编译签名 RedwoodMetal_t120 并跑全套单测：
python3 -u "$REPO/scripts/gpu2/build_gpu_t117.py" --apply-patches
cp -f "$BASE/tmp_test/RedwoodMetal_t117" "$BASE/tmp_test/RedwoodMetal_t120"

# 4. 组装 /var/jb 无根越狱底座（Procursus + Sileo + ElleKit + OpenSSH）
python3 "$REPO/scripts/userland/build_jb_t114.py"

# 5. 构建 7.720 GiB 近全量原厂 iOS 26 系统镜像（apfsck -cw + apfs-tool 全量回读校验）
#    本机运行加 --local；如有局域网 Linux/WSL 编译机（如 ssh xiaoxin）默认自动远端 12 线程构建：
python3 "$REPO/scripts/userland/build_system_full_t119.py" --local --workers 6

# 6. 打包 trial-120 的 vendor_boot.img（36.80 MB Payload，897 B cmdline）
python3 "$REPO/scripts/pack/pack_trial120.py" --profile cam_live --skip-kernel --dadamemlat 0
```

---

### 第 4 步：安全分块刷入系统镜像、字体包与 `vendor_boot_a`

保持手机处于 **Android `_b`**，在 Windows PowerShell 中依次执行：

```powershell
# 1. 首次安装：写入 73 MiB CJK 字体包 HKFONT01 到 unixnu 20 GiB 偏移（仅首次需要，之后永久只读）
#    （请使用配套构建好的 hkfont01.bin，写入 seek=20480 bs=1048576 conv=notrunc,fsync 并校验前 8 字节为 HKFONT01）

# 2. 刷前离线校验 7.720 GiB 系统镜像（验证 NXSB、体积 < 13.80 GiB 与全量 SHA-256）
python H:\nx789j-hakios-ios26\scripts\host\flash_system_full_t119.py --dry-run

# 3. 安全分块刷入 system-full-t119.apfs 到 unixnu[0..7.720 GiB)
#    - 首次全新安装（[14 GiB] 尚未格式化 HFSX）：附加 --allow-blank-hfs
#    - 已有数据升级重刷（强制保护现有 [14 GiB] HFSX 用户数据零触碰）：省略该参数
python H:\nx789j-hakios-ios26\scripts\host\flash_system_full_t119.py --allow-blank-hfs
#    成功标志：SYSTEM_FULL_T119_FLASH_VERIFIED_OK ... hfs14G=INTACT hkfont01=INTACT slot_b=INTACT

# 4. 刷入 Slot A（boot_a + vendor_boot_a）并以「单次试启 + GPT 失败自动回退 Slot B」冷启进入 iOS 26
#    注意：首次运行前需把你自编的 vendor_boot_a / 当前 boot_a 哈希核对加入 run_stage1_trial.py 白名单
python H:\nx789j-hakios-ios26\scripts\host\run_stage1_trial.py `
  --trial-dir L:\hakios-artifacts\nx789j\stage2\trial-120-input `
  --run-dir   L:\hakios-artifacts\nx789j\stage2\trial-120
```

**首次启动说明**：
- 首次冷启约 `35–45 秒` 亮屏进入 iOS 26 桌面；系统检测到 `[14, 19.5 GiB)` 尚未建卷时会自动格式化为 `5.5 GiB` **HFSX+Journal** 并挂载 `/private/var`，随后所有冷启直接秒挂持久数据卷（Wi-Fi、蓝牙、照片、Sileo 与越狱插件全部永久保存）。

---

### 第 5 步：日常双系统切换、高速调试与可选插件安装

1. **验证双 CDC 通道与 `22 MiB/s` 高速工具链**：
   - iOS 26 启动后 PC 设备管理器会出现两个 USB 串口：`COM6`（控制台日志 + `SXNU1`）与 `COM7`（`hotd` 高速通道）。
   ```powershell
   # 检查连接与实时内核参数
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 ping
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 sysctl hw.nx789j_bt_stats
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 sysctl hw.nx789j_usbc_stats

   # 免 Wi-Fi 经 USB 22 MiB/s 建立本地 SSH 隧道（映射手机 OpenSSH :22 -> 本机 127.0.0.1:2222）
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 tunnel 2222 127.0.0.1:22
   ```
2. **（可选）安装屏幕角落实时刷新率插件 `com.redwood.fpsmeter`**：
   ```powershell
   # 在 WSL 编译通用 arm64+arm64e rootless .deb 并导出到 Windows 目录
   wsl -u root python3 /mnt/h/nx789j-hakios-ios26/scripts/userland/build_fpsmeter_deb.py
   wsl -u root cp -f /root/hakios-nx789j/tmp_test/fpsmeter/com.redwood.fpsmeter_1.0.0_iphoneos-arm64.deb /mnt/l/hakios-artifacts/nx789j/fpsmeter.deb
   # 经 COM7 推送并 dpkg 安装、注销桌面生效（可在「设置 -> 实时刷新率」调整开关/五角位/格式，或在 Sileo 一键卸载）
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 push L:\hakios-artifacts\nx789j\fpsmeter.deb /var/jb/tmp/fpsmeter.deb
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 run /var/jb/bin/sh -c "export PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin; dpkg -i /var/jb/tmp/fpsmeter.deb && rm -f /var/jb/tmp/fpsmeter.deb"
   python H:\nx789j-hakios-ios26\scripts\host\hot.py --port COM7 respring
   ```
3. **双系统切换**：
   - **iOS 26 → Android `_b`**：通过 `COM6` 发送 `SXNU1 REBOOT` 平滑重启（自动落盘卸载 HFSX 日志后回落 Slot B），或在 iOS 关机/长按重启后由单次试启机制自动回到 Android `_b`。
   - **Android `_b` → iOS 26**：执行 `run_stage1_trial.py`（若镜像未变会自动跳过写入仅切换单次引导槽位），或通过 Slot 切换工具切至 Slot A。

---

### 第 6 步：故障排查与无损回退

- **开机失败 / 卡死**：因采用 GPT 单次试启计数（`retries=1`），强制长按电源键重启即会自动回退至完好无损的原厂 **Android `_b`**。
- **一键恢复原厂 Slot A**：在 Android `_b` 下执行：
  ```powershell
  python H:\nx789j-hakios-ios26\scripts\host\run_stage1_trial.py `
    --trial-dir L:\hakios-artifacts\nx789j\stage2\trial-120-input `
    --run-dir   L:\hakios-artifacts\nx789j\stage2\restore `
    --backup-dir L:\hakios-artifacts\nx789j\backup `
    --collect-only --restore-a
  ```
- **越狱插件引发桌面循环崩溃（Safe Mode）**：经 `COM7` 执行 `hot.py --port COM7 run /var/jb/bin/sh -c "touch /var/jb/.tweaks_disabled"` 后 `respring`，即可跳过全部第三方插件进入安全模式并在 Sileo 中卸载问题插件。

---

## 五、仓库目录结构与关键文档

| 路径 | 说明 |
| :--- | :--- |
| [docs/issue_tracker.md](docs/issue_tracker.md) | 完整研发演进台账（`trial-41` → `trial-120`）、上游吸收矩阵与问题闭环记录 |
| [docs/gpu_g2_t120.md](docs/gpu_g2_t120.md) | `trial-120` GPU G2 三层按需 `RW_HOST` 冲刷架构与 120 Hz 实测对比 |
| [docs/gpu_g1_t117.md](docs/gpu_g1_t117.md) | Runtime v2 (`AdrenoMetal 0b7094bf + metal2vulkan 87a869f7`) P1–P6 与 5 场景验收 |
| [docs/system_full_t119.md](docs/system_full_t119.md) | `[0, 14 GiB)` 近全量原厂系统镜像扩容策略、黑名单与 14 GiB 四层写锁说明 |
| [docs/hfs_s2_t117.md](docs/hfs_s2_t117.md) | XNU 静态集成 `hfs-715.120.4` 实现原生可写 `5.5 GiB` HFSX+Journal `/private/var` |
| [docs/jailbreak_t114.md](docs/jailbreak_t114.md) | `/var/jb` 无根越狱（Procursus / Sileo / ElleKit / OpenSSH）与纯 `arm64` PAC 兼容 |
| [docs/btaudio_t118.md](docs/btaudio_t118.md) / [docs/b1_sileo_anim_t118.md](docs/b1_sileo_anim_t118.md) | 蓝牙耳机 `BTAudioHALPlugin` 音频输出与展开动画 `1.0×` EDR / `6pt` 圆角根治 |
| `loader/` & `patches/uefi-nx789j/` | NX789J UEFI Loader（14 GiB 硬件写锁、`PSCI_SYSTEM_OFF`、ZTE Memorydump 清除） |
| `patches/xnu-12377/` | XNU `12377.121.6` 全量补丁与新增驱动（`hakios_*`、`redwood_*`、`hfs`、`apfs`、`RedwoodGPU` 等） |
| `patches/gpu2/` | `AdrenoMetal`、`metal2vulkan` 与 `Mesa Turnip` 可复现纯 LF 补丁及插件源码 |
| `userland/` | `init.c`、`var_store.c`、`hotd.c`、`pandora_sink.c`、`inject_tweaks_nx789j.c`、`tweak_fpsmeter.m` 等 |
| `scripts/` | 内核/UEFI/GPU/系统镜像构建脚本（`kernel/`、`gpu2/`、`userland/`、`pack/`）与主机刷机工具（`host/`） |

---

## 六、上游社区致谢

本项目深度站在开源社区肩膀上推进，特此致谢：
- [UniXNU](https://github.com/UniXNU/UniXNU) / [UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng) / [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) / [metal2vulkan](https://github.com/UniXNU/metal2vulkan)
- [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada)（SM8750 同源底座）
- `Mesa Turnip (Freedreno Gen8)`、`apple-oss-distributions/hfs`、`Procursus`、`ElleKit`、`Sileo` 及开源社区贡献者。
