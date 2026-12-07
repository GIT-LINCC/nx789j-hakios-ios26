# NX789J 可选开机图形化双系统引导菜单（Route-1 Dual-Boot）

> **定位说明**：本模块（[`dualboot/`](../dualboot)）为 **完全可选（Optional）** 的开机双系统引导方案。
> - 如果你希望保持 `boot_b` 100% 原厂零修改、仅在需要进入 iOS 时通过电脑运行 `run_stage1_trial.py` 单次引导，**无需使用本模块**；
> - 如果你希望**脱离电脑、开机即选系统**（支持 120 Hz 触控/音量键选择 **Android 15 / iOS 26.6.2 / 关机 / Recovery / Fastboot / EDL**，同时保留原厂插线关机充电动画与 GKI v4 Recovery 直通），可使用本模块基于**你自己设备的系统 `boot_b.img`** 本地构建专属引导镜像。
>
> 本仓库**绝不分发**任何原厂 Android 内核或个人 `boot.img` 二进制，所有用户均基于自己备份的原厂/已 Root（如 Magisk / KernelSU）`boot_b.img` 动态打包，天然兼容不同红魔 OS 版本与自定义内核。

---

## 一、核心特性

1. **零 Magisk / KernelSU 依赖，同时兼容已 Root `boot.img`**
   - 将轻量化 `BootShim.Dualboot` + 交互式 UEFI 菜单与你自己的 Android GKI 内核整合进单个 `boot` 镜像；
   - 自动解析你自备 `boot_b.img` 的头版本（v3/v4）、内核解压格式（raw ARM64 `Image` / `gzip` / `lz4`）、精确 `image_size`（含 `.bss`）、`os_version`、`cmdline`、任意现有 `ramdisk`（保留 Magisk/KernelSU）以及原厂 `AVB0` / `AVBf` 尾部结构。
2. **真 120 Hz 硬件双缓冲 + 250 Hz 裸机触控**
   - 移植并复用 BOE NT37801 120 Hz DCS 序列与 SM8750 DPU 12.0 硬件双缓冲（`Display_Reserved` 内 `0xFD500000` / `0xFE200000` 重映射为 `EFI_MEMORY_WC`、`SSPP_SRC0_ADDR` + `CTL_FLUSH` 无撕裂翻页）；
   - 移植 Goodix GT9916 Berlin-D SPI 裸机驱动（RPMh `ldob4` 1.8V + `ldob14` 3.2V、GENI SPI + bitbang 回退、TLMM GPIO162 边沿锁存），支持 250 Hz 实时按下/滑动/抬起坐标流，同时保留音量键 + 电源键物理操控。
3. **双第一方原生设计语言（无壁纸、克制低调度）**
   - **`Android 15`（默认，8 秒倒计时自动启动）**：Google Material Design 3 Dark Tonal 哑光深绿（`#101412` / `#005136` / `#6DDBAB`），按下时在指尖落点渲染圆角裁剪的 120 Hz **MD3 Ink Ripple** 水波纹；
   - **`iOS 26.6.2`**：Apple 极简纯银白/钛灰单色暗黑系统风（无壁纸深黑曜石底 + 熏黑钛灰液态玻璃卡片 + 1px 方向性银白菲涅尔高光细边 + 苹果圆角矩形徽章），按下/滑动时呈现 iOS 26 `.interactive()` **指尖冷白柔光内照 + 1px 银白细边跟手点亮**；
   - **`Power Off`**：Google Material Design 3 Dark Error 哑光深红（`#161111` / `#7D161A` / `#FF6B62`），`PSCI_SYSTEM_OFF` 硬件断电；
   - **`Other Modes`（第二屏）**：独立高级维护页，提供 **Safe Android (Warm)**（显式跳过原地直启、强制走双 Cookie + `VIRT_WDT` 兜底）、**Recovery Mode**、**Fastboot / Bootloader**、**EDL Mode (9008)**、**Reboot System**、**Last Boot Log (RO)**（按需零写入 3 页 × 12 行 = 36 行只读日志翻页弹层）、**Back to Menu**，以及底部零写入、零堆分配的 **Direct-Android Handoff & Slot-A Preflight 实时状态卡**（现场核验 `0xA75FF800` 校验和、`fdt_pa`、`ARM\x64` 内核头与 LUN 4 GPT `boot_a`/`boot_b` tries 与 `vendor_boot_a` 存在性，一眼确认 `Direct-Android READY` 还是 `Fallback-WDT`；轻触状态卡可零持久堆分配打开 **3 页只读详览弹层（`Vol+`/`Vol-` 或 `< Prev`/`Next >` 翻页）**：第 1 页 `Preflight & GPT Detail (RO)` 逐行展示 `0xA75FF800` 物理地址、`Trampoline 0xA75FE000`、`Slot A/B` 原始 64 位 GPT 属性与 `vendor_boot_a` LBA 区间，第 2 页 `Memory Map & LowDMA (RO)` 现场只读汇总 `gBS->GetMemoryMap()` 描述符总数、`< 4 GiB` 最大连续常规内存 vs `loader.efi` `128 MiB lowdma` 余量、`>= 4 GiB` 离屏缓冲池、`Reserv`/`Runtime`/`MMIO` 计数、Kernel/Trampoline/FDT 零冲突判定及实时栈 `SP` 安全边界，第 3 页 `Hardware & Build Fingerprints (RO)` 现场只读审计 `CurrentEL`/`SCTLR_EL1`、DPU 120 Hz/WC、GT9916 触控、SMEM #81 电池与 SPMI `0x726` 充电态、GICv3 `GICD`/`GICR` 亲和性、SMMU SID `0x60` 复原态、RAMOOPS 状态与 `DualBoot-v10-W14` ABI 指纹）。
   - **v10 菜单 UX、实时遥测与安全恢复增强**：
     - **更快首帧与统一防抖**：首帧延迟烘焙 iOS 暗黑液态玻璃场景（~150 ms 更快点亮 OLED），160 ms 淡入 / 175 ms 切换动画；统一物理按键防抖（导航键 90 ms、确认键 250 ms + 180 ms 换页稳定保护）与触控防误触（120 ms 冷启静默、18–1200 ms 有效点击、多指掌压拦截、240 ms 换页防穿透冷却、180 ms 同卡双击确认防抖）；
     - **顶部实时状态药丸（100% 只读）**：开机零阻塞展示当前活动槽位（从 FDT `/chosen/bootargs` + `#BOOTCONFIG` 及带 CRC32 校验的 LUN 4 GPT 读取 `boot_a`/`boot_b` `tries_remaining`/`successful` 后**立即完整复原 UFSHCI + SMMU SID `0x60`**）、XBL SMEM item 81（`0x51`）实时电池电量 %，以及 1 Hz 只读 SPMI v7 观察者（`PMIH010X CHGR` PPID `0x726` reg `0x06`）实时充电状态（`CHG`/`FULL`）；
     - **零写入开机诊断摘要、崩溃徽章与按需 36 行翻页日志弹层（Zero-Write Pre-Boot Diag）**：在菜单首帧与任何日志输出前，对 `RAMOOPS`（`0xE4A00000..0xE4C00000` `DBGC` 环形缓冲）执行 **100% 只读零写入扫描**（按 `[DB_SHIM]`/`[BootShim]` 边界严格限定在紧邻上一次启动区间，并忽略自身 `[DualBoot-Diag]` 行彻底杜绝自回声循环）。当上次试跑出现 XNU Panic（`== PANIC:` / `== EARLY PANIC:` / `panic(cpu ` / `Debugger called:` / `Kernel data/instruction abort`）、DualBoot 交接错误，或 Slot A 试跑耗尽（`tries_remaining == 0 && !successful`）且未出现 iOS 正常关机/重启标记时，在顶部状态药丸下方自动呈现醒目的**绯红/琥珀诊断徽章**（如 `XNU PANIC (A TRY=0) · <摘要>` / `SLOT A TRIAL FAIL (TRY=0) · <最后轨迹>`），并同步在串口输出单行 `[DualBoot-Diag] ro=1 ...` 结构化摘要；正常启动则完全隐藏徽章。点击首页诊断徽章或在第二屏选择 **`Last Boot Log (RO)`**，可零堆分配、零写入弹出 **3 页 × 12 行 = 36 行等宽只读诊断日志弹层**（自动聚焦崩溃所在页并高亮锚点行，支持 `Vol+`/`Vol-` 或 `< Prev`/`Next >` 翻阅更早 24 行上下文，按电源键或中部按钮关闭）；
     - **多级安全恢复触发器（无触控亦可用）**：开机进入菜单时按住 **`Vol-` 1.5 秒** 可直达原厂 Recovery（松手即取消进菜单），按住 **`Vol+` 1.5 秒** 可强制走安全热重启兜底进 Android 15；菜单首页 3 秒内连按两次 **`Vol+ + Vol-` 组合键（`SCAN_ESC`）** 亦可两段确认直入 Recovery（第二屏按 `Vol+ + Vol-` 一键返回首页）。
4. **原厂硬件模式无缝直通（经 `abl_b` / `recovery_b` / `qcom-scm.ko` 实机核验）**
   - **插线关机充电**：`charger_probe.c` 兼容带/不带引号的 `#BOOTCONFIG` 与 `bootargs`（实测 NX789J `LinuxLoader.efi` 写入无引号 `androidboot.mode=charger`），命中后直接放行原厂 Android 内核（`act=C`），正常进入原厂关机充电界面；
   - **GKI v4 Recovery / Fastbootd 直通**：NX789J 原厂 `recovery_b` 为无内核纯 Ramdisk（`ks=0, rs=40.65 MiB`），进入 Recovery 时 ABL 借用 `boot_b` 内核并在 `#BOOTCONFIG` 省略 `androidboot.force_normal_boot`；`BootShim` 命中后直接放行（`act=R`），直接进入 Recovery / Fastbootd；
   - **硬件重启模式**：
     - `Recovery Mode` / `Fastboot`：经 SPMI v7 写 PMK8550 SDAM `0x71:0x48`（`bits <1 7>`：`0x01` = Recovery，`0x02` = Fastboot）并执行 `PSCI_SYSTEM_RESET`；
     - `EDL Mode (9008)`：禁 SDI（`0x0109`）并通过 `QCOM_SCM_IO_WRITEL`（`0x0502`）向设备树 `qcom,dload-mode` 指定的 `0x01FD9000`（`TCSR_BOOT_MISC_DETECT`）写入 `1`，执行 `PSCI_SYSTEM_RESET2` 热复位进 9008。

---

## 二、目录结构

```text
dualboot/
├── bootshim/
│   ├── BootShim.Dualboot.S          # 参数化双系统 BootShim（动态 ANDROID_KERNEL_BYTES / ANDROID_IMAGE_SIZE）
│   ├── BootShim.Dualboot.ld         # AArch64 链接脚本
│   └── charger_probe.c              # FDT / #BOOTCONFIG 关机充电与 Recovery/Fastbootd 直通检测
├── uefi/
│   └── BootManagerLib/              # 覆盖至 uefi-nx789j 的交互式双系统 UEFI 库
│       ├── BootManagerLib.inf
│       ├── DualBootHandoff.h        # v10 64B 交接契约、UEFI MemoryMap/DTB/Kernel 严格自校验、遥测与防抖（共享单测）
│       ├── DirectAndroidHandoff.S   # EL1 原地直启汇编（GICv3/Timer 静默、PoC+LoC 清刷、0xA75FE000 跳板）
│       ├── XnuLoader.c              # v10 双系统主循环、原地直启/安全恢复、SMEM 电量 & LUN 4 槽位遥测、延迟加载 XNUP
│       ├── VisorUi.h / VisorUi.c    # 120 Hz DPU 双缓冲渲染引擎（惰性首帧加速、顶部遥测药丸、MD3 + 钛银液态玻璃）
│       ├── NxTouch.h / NxTouch.c    # Goodix GT9916 SPI + RPMh 裸机 250 Hz 触控（多指防误触/防抖/零残留反初始化）
│       ├── VisorFontSans.c          # 子像素抗锯齿无衬线字库
│       ├── VisorFontMono.c          # JetBrains Mono 等宽字库（BSD-2-Clause，源自 Visor-BootManager）
│       └── VisorIcons.c             # 抗锯齿 Android / Apple / Power 图标
├── tests/
│   ├── test_dualboot_v9_host.py     # v9 交接协议、重叠搬运与汇编/FP_ARITH=0 回归测试
│   └── test_dualboot_v10_host.py    # v10 MemoryMap/FDT/Kernel 自校验、SMEM 电量、GPT CRC32、防抖与安全恢复全量单测
└── scripts/
    ├── build_dualboot_boot_img.py   # 通用构建器：基于你的 --stock-boot 动态编译/打包（Linux / WSL2）
    ├── deploy_dualboot.py           # 跨平台安全部署器：Slot A 单次试跑 / boot_b 固化 / 一键回滚
    ├── verify_v10_slot_a.py         # Slot A 自动化验收脚本（离线镜像/DBGC日志/GPT防线校验 + 可选 --live 真机编排）
    └── edl_restore_boot.py          # 高通 9008 EDL 硬件救砖脚本（严格限定 LUN 4）
```

---

## 三、工作原理简述

1. **启动 Android 15（v9/v10 免重启内存原地直启 `< 1 s`，更严格跳转自校验 + 热重启自动兜底）**：
   - `BootShim.Dualboot.S` 进入 `SILICIUM_UEFI.fd` 前，在 `UEFI_FD_Reserved` 保留地址 `0xA75FF800` 写入带魔数（`"NXDBHFV9"`）与 64-bit 雪崩校验和的 64 字节 `DUALBOOT_HANDOFF` 结构体（记录原厂 ABL `fdt_pa`、`shim_head_pa`、`android_offset`、`android_bytes`、`android_image_size`、`fdt_total_size`）并刷出 D-Cache；
   - 进入菜单后先展示首帧并仅对 LUN 4 Primary GPT 做只读 32 KiB CRC32 槽位遥测，随即**立即执行 `NxUfsRestore()` + `NxSmmuRestoreSid60()` + `NxUfsFreeDma()`**，保证直启 Android 15 零脏 UFS/SMMU 残留；
   - 选择 **Android 15**（或 8 秒倒计时到期）时，`DualBootToAndroidDirect()` 执行 v10 全链路跳转前自校验：校验 EL1 与 `SCTLR_EL1.EE==0`、交接块魔数/校验和、完整 FDT 二进制结构（40B 头、`version` 16..17、有界 `/memreserve/` 终结、`BEGIN_NODE`/`FDT_END` 首尾 token、`/chosen` 与 `memory` 节点）、完整 64B ARM64 Linux Image 头（非零 `code0`、`"ARM\x64"`、`text_offset==0`、小端 `flags`、`image_size` 与 2 MiB 对齐目标地址）、`initrd`/FDT/代码段无重叠、GICv3 Distributor/Redistributor 可达性，并在 `ExitBootServices()` 前后遍历实时 `GetMemoryMap()` 校验全部关键物理区间零空洞且零 `RuntimeServices`/`MMIO`/`Unusable` 冲突且活栈 `SP` 远离跳板 `0xA75FE000`；随后依次执行 `NxTouchDeinit()`、`VisorUiDeinit(Ui, TRUE)`、`NxSmmuRestoreSid60()` 与 `gBS->ExitBootServices()`；
   - `DirectAndroidHandoff.S` 严格遵循 Linux `Documentation/arch/arm64/booting.rst`：关 DAIF、停 `CNTP_CTL_EL0`/`CNTV_CTL_EL0`、静默 GICv3（`ICC_IGRPEN1_EL1=0`、仅在 `GICD_CTLR.DS==1` 时写 `ICC_IGRPEN0_EL1` 避免高通 TZ 下 NS-EL1 陷阱、清并去激活当前 CPU GICR PPI 与全部 GICD SPI）、将原厂 GKI 内核重叠安全搬运至 `0xA8000000` 并清零 `.bss`、执行 VA `dc civac`（PoC）+ 关 `C` 位后全级 `dc cisw`（LoC）清除 UEFI 残留脏行、关 `M`/`I` + `tlbi vmalle1` + `ic iallu`，经位于 `UEFI_FD_Reserved`（避开实时 `UEFI_Stack 0xA760D000..0xA764D000`）的 `0xA75FE000` 独立 PIC 跳板以 `x0=fdt_pa, x1=x2=x3=0` 直接跳转 `0xA8000000` 续启 Android 15；
   - 若上述任一预检或 `ExitBootServices()` 失败，自动无缝回落 `DualBootToAndroidFallback()`（`0xA75FF000`/`0xA7FFF000` 双 16 份汉明容错 Cookie + `VIRT_WDT` 动态等待 `WaitMs + 500 ms` 热重启兜底）。
2. **启动 iOS 26.6.2（零残留交接）**：
   - 双引导菜单的 5 块 UI 帧缓冲（约 51 MiB）优先从 **4 GiB 以上**常规内存分配，绝不挤占或碎片化 4 GiB 以下仅 171 MiB 的 `DXE_Heap`；
   - 菜单通过裸机只读 UFSHCI（`0x01D84000` + SMMU SID `0x60`）读取 `LUN 4 vendor_boot_a` 中的 `XNUP` 载荷到 `0xA8000000`（实时刷新进度条）后，立即完整复原 UFSHCI 寄存器（`UTRLBA/UTRLBAU/UTRLRSR/UTRIACR/AHIT/IE`）并释放 UFS DMA 缓冲；
   - 移交 `loader.efi` 前，`NxTouchDeinit()` 静默 QUP1 SE4 SPI 中断与 GPIO162 边沿锁存，`VisorUiDeinit(RevertPanel60Hz=TRUE)` 将面板恢复至 60 Hz 与原厂 `0xFC800000` SSPP 管道、把 `Display_Reserved` 离屏双缓冲清零并复原为原厂 `EFI_MEMORY_WT | EFI_MEMORY_XP` 属性、释放全部帧缓冲/字库/图标与字形缓存，最后执行 128 MiB `< 4 GiB` `lowdma` 实测自检，确保 `loader.efi` 与 XNU（Wi-Fi `ath12k`、音频 DSP、FastRPC 传感器、基带预检、120 Hz 显示、触控等）从与单槽启动完全一致的纯净状态接管。

---

## 四、基于你自己的系统 `boot.img` 构建与安全部署

> **前置条件**：
> 1. 已完成主 README 第 2 步的黄金备份，手头已有**你当前系统的** `./work/backup/boot_b.img` 与 `./work/backup/sha256sums.json`；
> 2. 已按主 README 第 3–5 步刷好 `unixnu`（`HKFONT01` + `system-full-t119.apfs`）以及 `vendor_boot_a` 中的 iOS 26 `XNUP` 镜像。

### 第 1 步：在 Linux / WSL2 上基于你的 `boot_b.img` 构建双系统镜像

需要 `python3` 与 `clang-18` / `ld.lld-18` / `llvm-objcopy-18`（若你的内核为 LZ4 压缩另需 `lz4`）。

#### 方式 A：首次从源码全量构建（同时编译 DualBoot `SILICIUM_UEFI.fd`）

假设已按主 README 第六节准备好打好补丁并提取了原厂 `.efi` 驱动的 `$WORKDIR/uefi-nx789j` 与 `$WORKDIR/mu_basecore-8f10084c`：

```bash
python3 dualboot/scripts/build_dualboot_boot_img.py \
  --stock-boot ./work/backup/boot_b.img \
  --uefi-dir "$WORKDIR/uefi-nx789j" \
  --mu-dir "$WORKDIR/mu_basecore-8f10084c" \
  --save-fd ./out/SILICIUM_UEFI_DUALBOOT.fd \
  --out ./out/dualboot_boot.img
```

> 脚本会自动备份并在构建结束后自动还原 `--uefi-dir` 中的原始 `BootManagerLib`，**不会污染**你原本用于单槽引导的 UEFI 源码树；同时会把编好的 `SILICIUM_UEFI_DUALBOOT.fd` 另存下来。

#### 方式 B：后续系统 OTA / 更新 Magisk 或 KernelSU 后 2 秒快速重打包

只要你保留了之前编好的 `SILICIUM_UEFI_DUALBOOT.fd`，每次更新 Android 系统或重打 Magisk/KernelSU 后，只需先导出新版 `boot_b.img`，再运行：

```bash
python3 dualboot/scripts/build_dualboot_boot_img.py \
  --stock-boot ./work/new_boot_b.img \
  --uefi-fd ./out/SILICIUM_UEFI_DUALBOOT.fd \
  --out ./out/dualboot_boot.img
```

构建成功会输出 `DUALBOOT_BUILD_OK` 及 `./out/dualboot_boot.img` + `.sha256`。

---

### 第 2 步：先在 Slot A 单次试跑验证（零风险，严禁跳过）

刷机前建议先执行零设备接触的**离线完整性与安全防线验收**：

```bash
python3 dualboot/scripts/verify_v10_slot_a.py \
  --offline \
  --image ./out/dualboot_boot.img \
  --uefi-fd ./out/SILICIUM_UEFI_DUALBOOT.fd \
  --stock-boot ./work/backup/boot_b.img \
  --vendor-boot-a ./out/vendor_boot.img \
  --json-out ./out/verify_v10_offline.json \
  --report-html ./out/verify_v10_offline.html \
  --report-md ./out/verify_v10_offline.md
```

> 输出严格对齐全仓统一契约 `schema="nx789j.dualboot.verify.v1"`（`readonly=true`，支持 `--json` 直出标准输出）；`--serial-log` 内置 COM6 ANSI/OSC/NUL/原始控制字节清洗器，既兼容真实混合 `DualBoot + XNU` 串口抓取，也在 `expect_outcome=any` 下以 `single-slot-xnu-passthrough` 兼容干净单槽 `v58-wave6`/`v58-wave7`/`v58-wave8`/`v58-wave9` XNU `COM6` 日志并继续严格拦截任何 XNU Panic / `Kernel SError`；支持 `--audit-bds-efi <BdsDxe.efi>` 离线验真 AArch64 PE/COFF、`DualBoot-v10-W14` ABI 与 3 页弹窗契约及零 `LUN 5` 违禁串；亦支持 `--offline-fixture <all|direct-android|ios|panic-badge|serial-all|diff-all|bundle-all|trend-all>` 无外部文件自检正/负夹具矩阵、`--preflight-bundle <目录或JSON清单>`（可叠加 `--require-complete-bundle`）一次性联合预检、`--compare-preflight` / `--compare BASE_JSON CAND_JSON` 跨版本构建回归对比门禁（契约 `nx789j.dualboot.diff.v1`，自动拦截 `BootShim > 4096 B`、`SILICIUM_UEFI.fd` 尾部余量骤降、`BdsDxe.efi` 膨胀/退化、GKI/AVB 漂移或安全红线破防，退化退出码 `2`）、多波次只读演进趋势引擎 `--trend WAVE1.json ... WAVEn.json` 与跨前缀波次号自然排序目录自动发现 `--trend-dir <DIR>`（支持同波次双源优先已签章包去重与 `--verify-signed-inputs` 前置 7 门防篡改验签，契约 `nx789j.dualboot.trend.v1`，输出纯 LF `--report-csv`/`--csv-out`、零外链内联 SVG 折线图 HTML 与 GFM Markdown，追踪 `BootShim`/`SILICIUM_UEFI.fd free_tail`/`BdsDxe.efi` 余量与安全不变量演进，空目录/篡改或退化退出码 `2`）；并支持离线只读**签名归档包导出与抗篡改校验**（`--export-bundle <DIR> [--wave-name <NAME>] [--prev-verdict <PREV_JSON>] [--trend-history <HIST_JSON...>]` 产出与 `fleet_dashboard.py --verify-bundle-tree` 100% 互通的纯 LF/零外链 `SHA256SUMS.txt` + `bundle_manifest.json` 契约 `nx789j.dualboot.bundle.v1`，`--verify-bundle <DIR> [--require-pass]` 执行 7 项抗篡改/零未追踪文件/纯 LF/零 `<script>` 与零外链/只读安全门禁审计，契约 `nx789j.dualboot.bundle_verify.v1`，失败退出码 `2`），同步支持零外链离线 HTML 报告（`--report-html`）与 GFM Markdown 摘要（`--report-md`）。宿主机单测 `test_dualboot_v10_host.py` 额外包含 **`clang-18` + `gcc` 双编译器 100,000 步**严格 `-fno-sanitize-recover=undefined` ASan+UBSan 零写入模糊测试、**8 线程 40,000 轮双编译器 ThreadSanitizer (`-fsanitize=thread`)** 零数据竞争压测与真实 C→Python 合约联测。

在手机处于 **Android `_b`** 时，以 **Slot A 单次试跑模式（`retries=1`）** 验证你刚编好的镜像能否正常点亮 120 Hz 菜单、响应触控并正常启动 Android 15 与 iOS 26.6.2（此时 `boot_b` 完好无损）：

```bash
python dualboot/scripts/deploy_dualboot.py \
  --mode slot-a \
  --image ./out/dualboot_boot.img \
  --backup-dir ./work/backup
```

也可直接通过 `verify_v10_slot_a.py --live --confirm-slot-a-live`（可选加 `--serial-port auto --capture-out ./out/cdc_raw.bin` 开启只读串口/USB-CDC 采集与全量结构化 `[DualBoot-Diag]` 模式验真；离线调试可用 `--offline --replay-stream <raw.bin>` 分片回放）串联「离线预检 -> `boot_b`/`vendor_boot_b` 刷前校验 -> `deploy_dualboot.py --mode slot-a` -> 回落 Android `_b` 后只读采集 `console-ramoops-0` 与 `boot_b` 刷后复核」全流程。

- 验证正常后，若想正式常驻，继续执行第 3 步；若出现任何异常，强制重启即可自动回落原厂 `boot_b`。

---

### 第 3 步：（可选）固化安装到 `boot_b`

确认第 2 步试跑完全满意、且 `./work/backup/boot_b.img` 已妥善保存在电脑后，方可写入 `boot_b`（脚本强制要求显式传入 `--confirm-boot-b` 并执行 100% SHA-256 回读校验）：

```bash
python dualboot/scripts/deploy_dualboot.py \
  --mode boot-b \
  --confirm-boot-b \
  --image ./out/dualboot_boot.img \
  --backup-dir ./work/backup
```

> 固化到 `boot_b` 后，才能完整体验**第二屏 `Recovery Mode`** 与**插线 `Power Off` 关机充电**（因为 ABL 在重启进 Recovery 或关机插线充电时会加载常驻槽位 `boot_b`）。

---

### 第 4 步：一键无损回滚与 EDL 9008 硬件救砖

1. **在 Android `_b` 中一键恢复纯原厂 `boot_b`**：
   ```bash
   python dualboot/scripts/deploy_dualboot.py \
     --mode restore-boot-b \
     --backup-dir ./work/backup
   ```
2. **极端情况 EDL (9008) 硬件救砖**（脚本硬编码拒绝 `--lun 5`，仅操作 `LUN 4 boot_b` 并强制回读校验）：
   ```bash
   python dualboot/scripts/edl_restore_boot.py \
     --backup ./work/backup/boot_b.img \
     --loader /path/to/firehose-nx789j.bin \
     --edl-dir /path/to/bkerler-edl
   ```

---

## 五、硬件安全红线与开源致谢

- **严禁触碰 `LUN 5`（`/dev/block/sdf`）**：所有部署与救砖脚本均只访问 `LUN 4` 的 `boot_a`/`boot_b`；
- **严禁跳过原厂 `boot_b.img` 备份**：务必保留 `backup_stock_slots.py` 生成的黄金备份与 `sha256sums.json`；
- **开源致谢**：字体子像素渲染原语与 JetBrains Mono 字库表改写自 [IO-ZetZor/Visor-BootManager](https://github.com/IO-ZetZor/Visor-BootManager)（`BSD-2-Clause`）；UEFI 底座来自 [UniXNU/uefi-sheng](https://github.com/UniXNU/uefi-sheng) 与本项目 `nx789j` 硬件驱动。
