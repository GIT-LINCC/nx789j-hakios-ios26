# 红魔 10 Pro (`NX789J`) 原生 iOS 26 + App Store 内核按页透明解密完整指南（GitHub 发布版方法论 & 脚本手册）

> 本文档面向 [GIT-LINCC/nx789j-hakios-ios26](https://github.com/GIT-LINCC/nx789j-hakios-ios26) 整理，涵盖**同机型用户的完整复现流程与全脚本用法**：从零刷入双系统 → 开启端侧 Anisette 与零虚拟机 NAC 守护进程登录 Apple ID → **纯机内全自动生成个人 `credential.bin`（`v59+` 阶段 A 免虚拟机，零 Mac / 零 VM）** → App Store 下载安装**保留 100% 原版密文与苹果官方签名**并通过 XNU 内核 `/dev/hakios_fp`（`apple_protect_pager`）按 4 KB 页实时透明解密秒开使用。
>
> 如需进一步配置完整免 SEP iCloud 同步与原生独立 APNs 推送，请继续参阅 [docs/icloud_apns_guide.md](icloud_apns_guide.md)。

> **v59+ 零虚拟机自动授权更新（推荐默认路径）**：
> - `redwood_anisetted` 内置纯 C++20 机器授权与密钥解包引擎（`userland/redwood_fp_enroll.{h,cpp}`，算法参考 [hyperion-cs/appleseum](https://github.com/hyperion-cs/appleseum)，Apache-2.0），仅使用 3,377 字节协议常量表与 MbedTLS（零苹果私有二进制、零 CPU 模拟）。
> - 当用户首次在 App Store 登录或点击下载任意应用时，若尚未生成凭证，`inject_store26` 会在后台自动向 `http://127.0.0.1:6969/v1/fairplay/auto_enroll` 发起一次机器授权请求，自动调用 `commerce/machine/authorize`、解包 `keybag` → `SC Info.sidb` → 写入 `/private/var/hakios/fairplay/<user8>_<key8>.cred`（`0600`）并立即触发 `redwood_fpdec` 注册到 `/dev/hakios_fp`；内置 5 台授权电脑上限保护（`failureType 2015/3005/5002`）与持久化 `store_guid`，**彻底告别 Intel macOS 虚拟机与 `Music.app` 4-HWBP 手动提取**（原 `scripts/fairplay/` VM 提取套件仍保留作为手工备份/调试工具）。

---

## 一、核心原理与全链路架构

在无 Apple SEP（安全隔区）的第三方硬件上，原版 App Store 流程会在三个环节受阻：
1. **下载端（Variant A / Variant B 错配 & 设备能力门禁）**：iOS 默认向苹果请求需硬件 FairPlay 密钥协商的 Variant A，且即使 `AppInstallDownloadTask` 在内存中改写了 Variant B IPA 与 SINF，`AppInstallInstallTask` 仍会从 `storeSystem.db` 读回 Variant A 的旧 SINF 交给 `installd`；此外，部分高规格大型游戏/应用（如需要光线追踪/高阶芯片的应用）会校验设备 `ChipID` 与硬件能力导致“此 App 与此设备不兼容”。
2. **安装与运行期（`cryptid=1` 加密二进制）**：App Store 下发的 IPA 内 `__TEXT` 页经过 Apple FairPlay 对称加密，需用户自己的 16 字节账号凭证 `credential.bin = modelKey XOR 0x30`（按 `user_id:key_id` 选择器索引）参与解密。
   - **早期离线模式（旧架构，现仅作兜底回退）**：在磁盘上解密明文并把 `cryptid` 改为 `0`，随后用 `ldid` 做 ad-hoc 重签；这种方式会破坏磁盘原始文件与苹果官方 CMS 证书链。
   - **当前默认架构（Wave 43+ / `v76+` 真原版内核按页透明解密）**：XNU 内核集成 `HakiosFairPlayCore` + `apple_protect_pager` 驱动（`/dev/hakios_fp`，纯整数 `FP_ARITH=0` 零分配热路径）。安装结束前由 `redwood_fpdec` 仅将密钥与 SUPF 页表经 `HAKIOS_FP_IOC_REGISTER` 注册到内核内存，**对磁盘零写入、零 `ldid` 重签**——磁盘上 100% 保留苹果原厂 `cryptid=1` 密文、CMS 证书链、`CodeDirectory`、`TeamIdentifier` 与 `entitlements`，App 运行缺页读入内存时由内核实时按 4 KB 页透明解密（与真 iPhone 机制一致）。
3. **运行期身份与风控隔离（Wave 42+）**：内核 MiniMAC 为 `/private/var/containers/Bundle/Application/` 下的 App Store 应用取消误标 `CS_PLATFORM_BINARY`（`miniamfi_app_no_platform=1`），正确赋予 `CS_VALIDATION_CATEGORY_APP_STORE (4)` 与 `CS_OPS_TEAMID`，并在 VFS `namei()` 层仅对 `APP_STORE` 类别应用隐身 `/var/jb` 与 `/private/var/jb`（`hakios_hide_jb_apps=1`，不影响 root/SSH/系统进程），配合完整苹果官方 CMS 签名可稳定通过微信登录与短信切后台验证等强校验场景。

本项目通过以下**全机内零虚拟机闭环架构**解决上述全部问题（从登录 Apple ID 到生成 `credential.bin` 再到安装运行真原版 App，全程无需 Mac 或虚拟机）：

```mermaid
flowchart TD
    A["1. 设备准备与系统刷入 (Android Slot B -> Slot A 单次试跑)"] --> B["2. 开启端侧 Anisette + 零虚拟机 NAC (127.0.0.1:6969 + :19836)"]
    B --> C["3. 手机设置/App Store 直接登录 Apple ID (零 Mac / 零 VM)"]
    C --> D["4. App Store 点击获取/下载 (可选 store-compat on 放行高规格游戏)"]
    D --> E["首次无凭证时: appstored 后台异步触发 POST /v1/fairplay/auto_enroll\nredwood_anisetted 纯 C++20 调 commerce/machine/authorize -> 解包 keybag/SIDB -> 写入 0600 .cred"]
    E --> F["inject_store26: AppInstallDownloadTask 改写 Variant B IPA + SINF 缓存 -> AppInstallInstallTask 同步注入 SINF"]
    F --> G["inject_fp26: installd finalizeInstallationWithError (80% 进度动画保持旋转)"]
    G --> H["redwood_anisetted + redwood_fpdec 自动探测 /dev/hakios_fp -> 注册密钥页表 (零改盘/零重签, 保留原版 cryptid=1 与 CMS 签名)"]
    H --> I["LaunchServices 注册完成 -> 安装动画结束 -> 秒开真原版 (内核 apple_protect_pager 缺页透明解密 + /var/jb VFS 隔离)"]
```

> **冷启动自动恢复**：内核 `/dev/hakios_fp` 注册表位于内存中（上限 512 切片 / 64 MiB 元数据）。每次重启进入 iOS 后，`launchd` 按 `PathState` 自动拉起 `redwood_anisetted`，其监控线程会在开机时自动执行一次 `redwood_fpdec --scan-installed`，在数百毫秒内将全部已安装的原版 `cryptid=1` 应用重新注册回内核，全程无感。只有在旧内核不存在 `/dev/hakios_fp`、引导参数设置 `hakios_fp_pager=0` 或手动指定 `--offline-decrypt` 时，`redwood_fpdec` 才会自动回退到“离线解密写盘 + `ldid` 保留 `CodeDirectory.identifier` / `TeamIdentifier` 重签”的兼容模式。

---

## 二、仓库核心脚本速查表

### 2.1 镜像构建与跨机 FairPlay 提取脚本（Linux / WSL2 / VM）

| 脚本路径 | 职责与适用对象 | 关键参数与用法 |
| :--- | :--- | :--- |
| [scripts/userland/build_jb_t114.py](../scripts/userland/build_jb_t114.py) | 普通用户构建 `/var/jb` 无根越狱树（Procursus + Sileo + ElleKit + OpenSSH + `ldid` + `libredwood-tweaks.dylib`）；当前默认内核按页解密不依赖 `ldid`，仅在 `--offline-decrypt` 兜底回退时使用 | `--cache-dir <dir>` `--stage-dir <dir>` `--offline` `--dylib-only` |
| [scripts/userland/build_system_full_t119.py](../scripts/userland/build_system_full_t119.py) | **所有新用户必跑**：基于自备 `iPhone18,1_26.6.2_23G90_Restore.ipsw` 本地组装 `7.72 GiB` 的只读系统卷 `system-full-t119.apfs` | 修改文件顶部 `BASE`/`IPSW`/`OUT_DIR` 后执行：`--local --workers 6`（或 `--dry-run` 仅离线核验清单） |
| [scripts/fairplay/](../scripts/fairplay/README.md) | **历史/备选跨机凭证提取套件**（`v59+` 日常已由机内全自动 `redwood_fp_enroll` 替代，仅作手工调试或无网备份参考） | 配合自备 Intel macOS Sequoia VM 与 `DrWhax/unfairplay` 手工恢复 16 字节 `credential.bin` |
| [scripts/kernel/test_fp_enroll_host.py](../scripts/kernel/test_fp_enroll_host.py) | **阶段 A 纯 C++20 零虚拟机授权引擎主机回归套件**（ASan+UBSan，7/7 黄金向量与端到端合成 `SIDB+keybag` 验证） | `python3 scripts/kernel/test_fp_enroll_host.py --mbedtls-dir <mbedtls_src>` |
| [scripts/uefi/extract-uefi-drivers.py](../scripts/uefi/extract-uefi-drivers.py) | 开发者重编 UEFI 时，从自己设备原厂固件提取闭源 `.efi` 驱动 | 参照 [scripts/uefi/build_uefi_nx789j.sh](../scripts/uefi/build_uefi_nx789j.sh) |
| [scripts/pack/pack_t155_full_platform.py](../scripts/pack/pack_t155_full_platform.py) | 开发者全平台离线打包 XNU、UEFI Loader、全部用户态 daemon/dylib（含 `inject_store26`/`inject_fp26`/`redwood_anisetted`/`redwood_fpdec`）与 `vendor_boot.img` | `--out-dir <DIR>` `--gpu-tier <TAG>` `--turnip-remote-path <PATH> --turnip-sha <SHA>` `--metal-remote-path <PATH> --metal-sha <SHA>` `--add-boot-arg <K=V>` `--drop-boot-arg <K=V>` `--reuse-remote-rootfs` |
| [dualboot/scripts/build_dualboot_boot_img.py](../dualboot/scripts/build_dualboot_boot_img.py) | **可选**：基于用户自己备份的 Android `boot_b.img` 编译/打包 120 Hz 触控开机双系统选择菜单 | `--stock-boot <boot_b.img>` `--uefi-dir <dir> --mu-dir <dir>`（或 `--uefi-fd <SILICIUM_UEFI_DUALBOOT.fd>`）`--save-fd <fd>` `--out <dualboot_boot.img>` |

### 2.2 跨平台安全刷机与日常 USB 调试脚本（Windows / macOS / Linux，均在 Android `_b` 执行）

| 脚本路径 | 职责 | 关键参数与用法 |
| :--- | :--- | :--- |
| [scripts/host/backup_stock_slots.py](../scripts/host/backup_stock_slots.py) | 黄金备份 `boot_{a,b}` 与 `vendor_boot_{a,b}`（防 PowerShell `>` UTF-16 破坏二进制），生成 `sha256sums.json` | `--out ./work/backup` `[--serial <ID>]` `[--force]` |
| [scripts/host/flash_hkfont01.py](../scripts/host/flash_hkfont01.py) | 校验并刷入 73 MiB CJK 中文字体包至 `unixnu @ 20 GiB`（首次安装需刷入，写入后全程硬件只读） | `--image ./release/hkfont01.bin` `--dry-run` / `--backup-dir ./work/backup` `[--serial <ID>]` |
| [scripts/host/flash_system_full_t119.py](../scripts/host/flash_system_full_t119.py) | 以 512 MiB 分块流式安全刷入 `system-full-t119.apfs` 到 `unixnu[0..13.8 GiB)`，写前写后强制回读保护 `Slot B`、`[14 GiB] HFSX` 与 `[20 GiB] HKFONT01` | `--image ./release/system-full-t119.apfs`（或 `--parts-dir`）`--dry-run` / `--backup-dir ./work/backup` `[--allow-blank-hfs]` `[--allow-blank-hkfont]` |
| [scripts/host/run_stage1_trial.py](../scripts/host/run_stage1_trial.py) | 核验 Slot B 黄金哈希与 6 LUN GPT CRC，刷入 `boot_a` + `vendor_boot_a` 并 96 MiB 回读比对，武装 Slot A `retries=1` 单次试启进入 iOS 26 | `--trial-dir <DIR>` `--backup-dir ./work/backup` `--run-dir ./work/run` `[--allow-any-prior-a]` `[--boot-b-sha <SHA>]` `[--collect-only --restore-a]` |
| [scripts/host/flash_trial.py](../scripts/host/flash_trial.py) | 一体化单次试跑包装脚本：若设备当前在 iOS 则先经 `COM7` 自动重启回 Android，再调用 `run_stage1_trial.py` 刷入 Slot A（`retry=1`） | `--trial-dir <DIR>` `--backup-dir ./work/backup` `[--com7 <COMx>]` `[--dry-run]` |
| [scripts/host/hot.py](../scripts/host/hot.py) | iOS 启动后走 Dual-CDC USB 高速通道（`VID_1209&PID_316E&MI_02`，`~22 MiB/s`）与设备交互 | `ping`、`push <local> <remote> [--mode 0755] [--respring]`、`pull <remote> <local>`、`run <cmd...>`、`tunnel <local_port> <host:port>`、`respring`、`sysctl <name> [val]`、`ps`、`stat` |
| [dualboot/scripts/deploy_dualboot.py](../dualboot/scripts/deploy_dualboot.py) | **可选**：安全试跑/固化/回滚开机双系统菜单 | `--mode slot-a\|boot-b\|restore-boot-b` `--image <img_path>` `--backup-dir ./work/backup` `[--confirm-boot-b]` `[--allow-custom-boot-b]` `[--boot-b-sha <SHA>]` |

### 2.3 iOS 设备端 App Store / FairPlay 内置组件与诊断 CLI

| 组件 / 二进制 | 安装位置 / 注入目标 | 关键命令与接口 |
| :--- | :--- | :--- |
| `redwood_bio_ctl`（[userland/redwood_bio_ctl.c](../userland/redwood_bio_ctl.c)） | 随镜像内置 `/redwood/bin/redwood_bio_ctl` | `anisette local`（写入 `/private/var/hakios_sapd/anisette_url.txt` 并拉起 `com.redwood.anisetted`）、`anisette`、`anisette off`、`test-anisette`、`store-compat <on\|off\|status>`（按需开关 App Store 高规格能力上报 `ChipID=0x8150`） |
| `redwood_anisetted`（[userland/redwood_anisetted.mm](../userland/redwood_anisetted.mm) + [userland/redwood_fp_enroll.cpp](../userland/redwood_fp_enroll.cpp)） | `/redwood/bin/redwood_anisetted`（`RunAtLoad=true` 先于 `akd` 拉起、无 `anisette_url.txt` 静默退出 0、监听严格绑定 `127.0.0.1:6969` `backlog=64`、有界后台工作线程上限 8 防阻塞、`EnablePressuredExit=false` / `JetsamPriority=100`；基于 `apple-auth v0.1.6` 支持原生 iOS ADI `platform=3` 与 Mac ADI `platform=1` 无损自动识别） | HTTP：`GET /health`、`GET /login_code`（纯开源免 SEP 自充 2FA 6 位验证码端点，`be64(SHA-1(otp16 \|\| mid60)[0..7]) % 1000000`）、`GET /reprovision?platform=iphone\|mac`、`GET /v1/fairplay/status`、`GET /v1/fairplay/enroll_status`、`POST /v1/fairplay/auto_enroll`（按 DSID 维度隔离的零虚拟机机器授权与 `.cred` 提取）、`POST /v1/fairplay/scan`、`POST /v1/fairplay/decrypt`；自动维护 `/private/var/containers/Bundle/Application/.rw_fpdec_armed`（`0644`），开机自动执行 `--scan-installed` 恢复 `/dev/hakios_fp` 注册 |
| `redwood_store_switch` & `RedwoodStoreSwitch.app`（[userland/store_switch/](../userland/store_switch/)） | `/redwood/bin/redwood_store_switch` 与桌面应用 `/var/jb/Applications/RedwoodStoreSwitch.app`（「商店分身」，零 `PrivateFrameworks` 静态链接） | 原生多地区 App Store 无痛热切引擎与桌面 App（仅操作生产 `com.apple.account.iTunesStore` 账号，零触碰主 iCloud/ADI/APNs）：`install-app`、`status [--json]`、`switch <idx\|uuid\|alias\|code\|storefront> [--open]`、`flip [--open]`、`park [--open]`、`alias <sel> <name>`、`quick-flip on\|off`；配合 `accountsd` 10 秒单 UUID `park_guard.json`（`AMSAccountNotificationPlugin` / `AMSLogoutTask` 保护）保留非活跃账号 Token 与 Cookie |
| `redwood_fpdec`（[userland/redwood_fpdec.c](../userland/redwood_fpdec.c)） | `/redwood/bin/redwood_fpdec`（纯 C FairPlay 引擎，默认 `RW_FPDEC_BACKEND_AUTO`：优先 `/dev/hakios_fp` 内核按页注册零改盘，无驱动时回退离线解密 + `ldid` 重签；默认凭据目录 `/private/var/hakios/fairplay`） | `--import <cred_or_fpsenr2> [--dir <dir>] [--selector <8hex_user:8hex_key>] [--json]`<br>`--inspect <bundle_or_macho> [--cred <file> \| --cred-dir <dir>] [--json]`<br>`--bundle <App.app> [--cred <file> \| --cred-dir <dir>] [--kernel-register \| --offline-decrypt] [--resign <ldid> \| --no-resign] [--dry-run] [--json]`<br>`--scan-installed [--apps-root <dir>] [--cred-dir <dir>] [--kernel-register \| --offline-decrypt] [--resign <ldid> \| --no-resign] [--dry-run] [--json]`<br>`--kernel-status [--json]`、`--kernel-flush [--json]`、`--stamp-teamid <teamid> <macho_file>` |
| `/dev/hakios_fp`（[HakiosFairPlayCore.h](../patches/xnu-12377/added/bsd/dev/HakiosFairPlayCore.h) / [hakios_fairplay.c](../patches/xnu-12377/added/bsd/dev/hakios_fairplay.c)） | XNU 内核 `apple_protect_pager` 透明解密器（Wave 43+，仅 root 可打开） | 控制面：`HAKIOS_FP_IOC_REGISTER` / `UNREGISTER` / `FLUSH_ALL` / `GET_STATS`；只读统计：`sysctl hw.nx789j_fp_stats`；引导参数 kill-switch：`hakios_fp_pager=0` |
| 内核 MiniMAC & VFS 隔离（[kern_minimac.c](../patches/xnu-12377/added/bsd/kern/kern_minimac.c) / [vfs-hide-jb-apps.patch](../patches/xnu-12377/vfs-hide-jb-apps.patch)） | XNU 内核代码签名与 VFS `namei()`（Wave 42+） | 为 App Store 应用设置 `CS_VALIDATION_CATEGORY_APP_STORE (4)`、取消 `CS_PLATFORM_BINARY`（`miniamfi_app_no_platform=1`）、支持 `CS_OPS_TEAMID` 回退，并仅对 `APP_STORE` 类别隐藏 `/var/jb` 与 `/private/var/jb`（`hakios_hide_jb_apps=1`） |
| `libredwood26_store.dylib`（[userland/inject_store26.m](../userland/inject_store26.m)） | `/etc/inject.conf` 注入 `AppStore`、`appstored`、`accountsd`、`akd`、`Preferences`、`installd`、`ind`、`familycircled`、`cloudd`、`bird`、`cloudphotod`、`syncdefaultsd`、`cdpd`、`icloudmailagent`、`apsd` 等 | 自动下载改写（`ClonedAppStoreBuy` / 5 级回退）、Variant B `sinf` 内存 LRU + `/private/var/tmp/rw_sinf_<itemId>.bin`（`0600`）传递给 `AppInstallInstallTask`、按 DSID 门控的零虚拟机 FairPlay 自动注册（`g_fp_enroll_done_dsids`）、可选 `store_compat_all` 高规格设备能力上报（`0x8150`）、原生 iOS `fast` 认证（默认全链路零 `dt:1`，确保刷新 `mz_at0-<pod>` 与 `,29` 后缀；仅显式 `mac-fast` 时才于 `accountsd` 启用 `dt:1`）+ 静默/交互/服务端分层 `cb_skip` 防风暴守卫、`accountsd` 多地区切号 `park_guard.json`（`AMSAccountNotificationPlugin` / `AMSLogoutTask`）保护、`-[ACAccount ams_setStorefront:forMediaType:]` `,13/,12 → ,29` 防御性后缀规范化、全同步/CDP 守护进程 iCloud/GSA 身份对齐、直连 POSIX 回环 Anisette 客户端与 `akd` 全部 23G90 入口零 `-45017` 拦截，以及 `+[AKAppleIDCodeGenerator generateLoginCode:]` 纯开源自充 2FA 验证码挂钩 |
| `libredwood26_fp.dylib`（[userland/inject_fp26.c](../userland/inject_fp26.c)） | `/etc/inject.conf` 注入 `installd`、`installcoordinationd`、`fileproviderd` 等 | `MIFileManager` HFSX `/private/var` 兼容、`MIExecutableBundle validateSinfWithError:` 放行、及 `-[MIInstallableBundle finalizeInstallationWithError:]`（80% 安装阶段同步触发 `redwood_fpdec` 完成内核注册或离线回退解密） |
| [scripts/kernel/verify_store_install_live.py](../scripts/kernel/verify_store_install_live.py) | 宿主机只读验收脚本 | `--com7 <COMx>`、`--offline-fixture all`、`--serial-log <log>`、`--report-md <out.md>` |
| [scripts/kernel/run_all_host_tests.py](../scripts/kernel/run_all_host_tests.py) | 开发者全量主机回归门禁 | `--tier fast\|core\|full`、`--subsystem store`、`--filter <glob>`、`--jobs <N>` |

### 2.4 外部脚本、工具链与源码重编依赖速查（避免“找不到外部脚本”）

| 外部依赖 | 用途与适用阶段 | 确切来源与用法 |
| :--- | :--- | :--- |
| `xnu-clang` + `codesign`（或 `ldid`） | **阶段 3.2** `prepare_arm64e_relay.py` 编译 `arm64e` 中继组件 | • **macOS 本机 / VM（推荐，免交叉链）**：安装 Xcode 后直接运行，脚本自动使用 `xcrun -sdk iphoneos clang` 与 `/usr/bin/codesign`；<br>• **Linux / WSL2**：来自 [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada) 的 `base/xnu-deps/host/bin/{xnu-clang,codesign}`（配合 `/opt/unixnu-linux` CLT 与自备 `iPhoneOS.sdk`），运行脚本时传 `--extra-path <bin_dir> --sdk <iPhoneOS.sdk>`（也可用 `--cc` / `--codesign` 单独覆盖） |
| [DrWhax/unfairplay](https://github.com/DrWhax/unfairplay) | **阶段 3.4** 离线恢复 16 字节 `credential.bin` | 需 `Go >= 1.26.0`；上游仓库本身不含 `cmd/probe_arm64e/`，须先执行 `mkdir -p unfairplay/cmd/probe_arm64e` 再复制本仓 `probe_export.go` 与 `probe_arm64e_main.go` |
| `mkapfs.py` / `apfs-tool.c` / `unzbm.c` / `apfsck` / AEA 解密 | **阶段 1.2** 本地组装 `system-full-t119.apfs` | • `mkapfs.py`、`apfs.py`、`check-image.sh`、`apfs-tool.c`、`unzbm.c`、`mk-jb.sh`、`jb-preinstall.py`：[superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada)；<br>• `apfsck`：[linux-apfs/apfsprogs](https://github.com/linux-apfs/apfsprogs)（不在 `hakios-arm64e-dada` 内）；<br>• `.dmg.aea` 解密：使用支持 AEA/FCS 密钥解包的工具（如 [blacktop/ipsw](https://github.com/blacktop/ipsw) `ipsw extract --dmg fs` 或自备 `aea_decrypt`；不在 `hakios-arm64e-dada` 内） |
| `apple-auth` + `MbedTLS` + `UniXNU/scripts` | **仅开发者从源码重编 `vendor_boot.img` / `redwood_anisetted` 时需要**（直接用 GitHub Release 启动镜像无需准备） | • [apple-auth/apple-auth](https://github.com/apple-auth/apple-auth)（`v0.1.6`，MIT，叠加 `patches/apple-auth-store-v1-md.patch`，同时支持原生 iOS `platform=3` 与 Mac `platform=1`）+ [Mbed-TLS/mbedtls](https://github.com/Mbed-TLS/mbedtls)（`v3.6.2` / `107ea89`）：交叉编译为 `$ANI_DEPS/arm64e/{libapple_auth_adi_arm64e.a,libmbedcrypto_arm64e.a}`（默认 `$SYSOPT/deps`）；<br>• [UniXNU/UniXNU](https://github.com/UniXNU/UniXNU)：克隆后设置 `UNIXNU_SCRIPTS=/path/to/UniXNU/scripts` 供 `pack_t155_full_platform.py` 导入 `unixnu.vendor_boot` |
| `sapd-ios`（`com.redwood.sapd.plist` / `127.0.0.1:8099`） | 历史可选 Mescal 签名回退服务 | **当前 App Store Path B + `redwood_anisetted` 全流程无需部署 `sapd-ios`**；`com.redwood.sapd.plist` 仅按 `PathState` 在二进制存在时才拉起，本仓不包含也不需要 `sapd-ios` |

---

## 三、给其他红魔 10 Pro (`NX789J`) 用户的完整分步操作流程

### 阶段 0：硬件与环境准备

1. **手机端（`NX789J`）**：已解锁 Bootloader，当前停留在已 Root 的 **Android 15（Slot `_b`）**，开启 USB 调试，电量 `>= 40%`。
2. **电脑端（刷机 + 日常操作）**：Python `3.10+`、`adb` / `fastboot`（Android Platform-Tools）、`pip install pyserial Pillow`，克隆仓库并创建目录：
   ```bash
   git clone https://github.com/GIT-LINCC/nx789j-hakios-ios26.git
   cd nx789j-hakios-ios26
   mkdir -p release work/backup
   ```
3. **一次性组装 `system-full-t119.apfs` 的 Linux / WSL2 环境**：Ubuntu 24.04（`>= 16 GB` 内存、`>= 60 GB` 可用空间），自备合法的 `iPhone18,1_26.6.2_23G90_Restore.ipsw`。
4. **无需任何 Mac 或 macOS 虚拟机！** 自 `main` 阶段 A+B+C 起，Apple ID/iCloud 登录的 NAC 签名与 1 年期独立 APNs 证书自动签发/续签均由机内 `redwood_nacd` 完成，App Store 的 16 字节个人 `credential.bin` 由机内 `redwood_anisetted`（`redwood_fp_enroll`）自动完成机器授权并解包生成（macOS 工具仅保留作离线手工回退或跨机对照，详见 [docs/icloud_apns_guide.md](icloud_apns_guide.md) 与下文附录）。

---

### 阶段 1：刷入 iOS 26 双系统（严守物理安全红线）

> **不可逾越的硬件红线**：
> - 绝不对 **`LUN 5`（`/dev/block/sdf`：`modemst1`/`modemst2`/`fsg`/`fsc`/`ztecfg`）** 执行任何写入；
> - 绝不修改 **`vendor_boot_b`**，也不要跳过 `boot_b` 黄金备份。
>
> **老用户快速通道**：若此前已安装过较早版本的 iOS 26（已刷好 `hkfont01.bin` 和 `system-full-t119.apfs`），只需下载新版 `vendor_boot.img` / `boot-images.zip` 直接执行本阶段第 6 步升级 `Slot A` 即可（保留全部 `/private/var` 数据与越狱环境）。

1. **下载预编译启动与字体包**（从项目 GitHub Releases 下载对应版本压缩包与 `hkfont01.bin`，放入 `./release/` 并解压启动包至 `./release/boot-images/`）：
   ```bash
   gh release download <RELEASE_TAG> -R GIT-LINCC/nx789j-hakios-ios26 -D ./release
   python -m zipfile -e ./release/<BOOT_IMAGES_ZIP> ./release/boot-images
   ```
2. **本地组装 `system-full-t119.apfs`（Linux / WSL2）**：
   按仓库 [README.md](../README.md) 第六节与上表 2.4 准备好 `$WORKDIR` 中的依赖工具：来自 [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada) 的 `mkapfs.py`/`apfs-tool`/`unzbm`、来自 [linux-apfs/apfsprogs](https://github.com/linux-apfs/apfsprogs) 的 `apfsck`、AEA 解密工具（如 `ipsw` / 自备 `aea_decrypt`），以及已完成初始 IPSW 解包的 `ios26pro/` 工作区与 `iPhone18,1_26.6.2_23G90_Restore.ipsw`。将 [build_jb_t114.py](../scripts/userland/build_jb_t114.py) 与 [build_system_full_t119.py](../scripts/userland/build_system_full_t119.py) 头部的 `BASE` / `IPSW` / `OUT_DIR` 指向你的路径后执行：
   ```bash
   python3 scripts/userland/build_jb_t114.py
   python3 scripts/userland/build_system_full_t119.py --local --workers 6
   ```
   > 说明：`build_system_full_t119.py` 默认复用先前 `ios26pro/{rootfs,cryptex,fcs-keys.json,rootfs.slt,system.manifest}` 与 `system-zh.manifest` 基线增量产出，将生成的 `system-full-t119.apfs` 与 `system-full-t119.apfs.sha256` 放入 `./release/`。
3. **黄金备份原厂 Slot A & Slot B（手机在 Android `_b`）**：
   ```bash
   adb devices
   python scripts/host/backup_stock_slots.py --out ./work/backup
   ```
4. **划分 `32.0 GiB` `unixnu` 分区（`/dev/block/sda13`）**：
   使用配套 Recovery [GIT-LINCC/skyward-nx789j](https://github.com/GIT-LINCC/skyward-nx789j) 或 `sgdisk` 从 `userdata` 尾部无损划分 `34,359,738,368 B`（4K 对齐）命名为 `unixnu`，回到 Android `_b` 核实：
   ```bash
   adb shell "su -c 'readlink -f /dev/block/by-name/unixnu; blockdev --getsize64 /dev/block/by-name/unixnu; sgdisk --info=13 /dev/block/sda'"
   ```
   > 确认 `/dev/block/sda13` 为精确 `34359738368` 字节；若起始 4K LBA 非标准 `115482368`，需按 README 第五节修改 `loader/loader.c` 与 XNU `redwood_ufshc.h` 的写窗 LBA 并重编。
5. **刷入字体包与系统卷（Android `_b`）**：
   ```bash
   python scripts/host/flash_hkfont01.py --image ./release/hkfont01.bin --dry-run
   python scripts/host/flash_hkfont01.py --image ./release/hkfont01.bin --backup-dir ./work/backup

   python scripts/host/flash_system_full_t119.py --image ./release/system-full-t119.apfs --dry-run
   # 首次全新安装（[14 GiB] HFSX 尚未格式化）加 --allow-blank-hfs；升级重刷必须省略该参数以保护 /private/var 数据
   python scripts/host/flash_system_full_t119.py --image ./release/system-full-t119.apfs --backup-dir ./work/backup --allow-blank-hfs
   ```
6. **刷入 Slot A 启动镜像并单次试启进入 iOS 26**：
   ```bash
   python scripts/host/run_stage1_trial.py --trial-dir ./release/boot-images --backup-dir ./work/backup --run-dir ./work/run-ios26
   # 注：若已刷过 DualBoot 菜单或从旧 Slot A 升级，请按需附加 --boot-b-sha <boot_b_SHA256> 与 --allow-any-prior-a
   ```
   等待 `~35–45 s` 首次启动进入 iOS 桌面（系统自动格式化 `5.5 GiB` HFSX+Journal `/private/var`），用高速通道验证上线：
   ```bash
   python scripts/host/hot.py ping
   ```
7. **（可选）构建脱离电脑的开机 120 Hz 双系统选择菜单**：
   参照 [docs/dualboot.md](dualboot.md)，基于自己的 `./work/backup/boot_b.img` 运行 `dualboot/scripts/build_dualboot_boot_img.py`，先用 `deploy_dualboot.py --mode slot-a` 单次试跑，确认无误再按需部署或保持原厂 `boot_b` 不动。

---

### 阶段 2：在 NX789J 端开启本地 Anisette + 零虚拟机 NAC 并登录个人 Apple ID

在电脑连接开启后的 NX789J（iOS 26 桌面），通过 `hot.py` 激活内置纯软件 Anisette 与零虚拟机 NAC 守护进程（两者共享 `/private/var/hakios_sapd/anisette_url.txt` `PathState` 门控；注意真机未预装 `curl`，请使用内置 `redwood_bio_ctl` 或通过 `hot.py tunnel` 在电脑端查询）：

```bash
# 1. 写入 /private/var/hakios_sapd/anisette_url.txt，触发 launchd 自动拉起 redwood_anisetted (:6969) 与 redwood_nacd (:19836)
python scripts/host/hot.py run /redwood/bin/redwood_bio_ctl anisette local

# 2. 验证 Anisette、Store AMD 与 kbsync 服务健康状态（首次请求会完成惰性配网）
python scripts/host/hot.py run /redwood/bin/redwood_bio_ctl test-anisette
```

随后直接在手机端 **设置 → 登录 Apple 账户**（或直接在 App Store）登录你的个人 Apple ID——全程由机内 `redwood_nacd` 自动完成 `X-MMe-Nas-Qualify` 签名，**无需任何 Mac 或虚拟机**。

---

### 阶段 3（默认，零虚拟机）：全自动机内生成个人 `credential.bin` 并秒开真原版 App

> **原理解析（为什么彻底告别了虚拟机和 4-HWBP 调试？）**
> 本项目基于 [hyperion-cs/appleseum](https://github.com/hyperion-cs/appleseum)（Apache-2.0，commit `9122070`）的协议研究，将完整算法以纯 C++20 重写并集成到 `redwood_anisetted`（[userland/redwood_fp_enroll.{h,cpp}](../userland/redwood_fp_enroll.cpp) + [userland/redwood_fp_enroll_assets.h](../userland/redwood_fp_enroll_assets.h)），**仅需 3,377 字节协议常量表与 MbedTLS（零苹果私有二进制、零 CoreFP、零 CPU 模拟）**：
> 1. 使用设备持久化的 6 字节 `store_guid` 与用户 DSID 生成 212 B type-2 Store 机器授权 `kbsync` 与 52 B 随机会话载荷；
> 2. 携带 `appstored` 实时的 `X-Token`、GSA `X-Apple-I-MD*` 与 Store `X-Apple-AMD*`，直接向苹果 `https://p<pod>-buy.itunes.apple.com/commerce/machine/authorize` 发起 1 次标准机器授权请求（`needDiv="1"`、`reason="refetchApps"`）；
> 3. 在内存中用 MbedTLS 解密并 HMAC-SHA1 验签返回的 `keybag`，得到 `0x0007000b SC Info.sidb` 容器，运行 167 轮外层状态机 + 节点树解析 + Galois `ClassKey` 解密，提取所有 `type=110` 的 `(user_id, key_id, model_key[16])`；
> 4. 按 NX789J `/dev/hakios_fp` 规范转换 `credential[i] = model_key[i] ^ 0x30`，以 `0600` 原子写入 `/private/var/hakios/fairplay/<user8>_<key8>.cred`，擦除全部内存敏感缓冲，并立即触发 `redwood_fpdec` 注册到 XNU 内核 `/dev/hakios_fp`！
> 5. **5 台授权电脑槽位硬保护**：复用持久化 `store_guid`（对同一 `guid` 重复授权不额外消耗槽位）；检测到已有有效 `.cred` 时默认直接返回 `already_enrolled` 零联网；若苹果返回 5 台上限错误码（`failureType` `2015`/`3005`/`5002`）则持久化记录 DSID 并立即停止重试。

#### 全自动操作流程（零手工命令）
1. 登录 Apple ID 后，直接打开手机 **App Store**，点击下载任意一个免费或已购应用；
2. `appstored` 捕获到有效 Store 令牌且当前账号 DSID 尚未在进程内 8 槽集合（`g_fp_enroll_done_dsids`）中完成注册时，自动在后台异步调用 `POST http://127.0.0.1:6969/v1/fairplay/auto_enroll`（不依赖全局 `.rw_fpdec_armed` 门控，由 `redwood_anisetted` 按 DSID 权威判重，因此多地区第 2/N 个账号首次下载同样自动签发独立 `.cred`）；
3. 数百毫秒内，`redwood_anisetted` 自动向苹果拿到 `keybag` → 解包生成 `/private/var/hakios/fairplay/<user8>_<key8>.cred` → 自动置位 `.rw_fpdec_armed` → 在安装动画 80% 阶段由 `redwood_fpdec` 完成 XNU `/dev/hakios_fp` 按页透明解密注册；
4. 安装动画结束即可直接点击秒开**保留 100% 苹果原版 `cryptid=1` 密文与官方 CMS 签名**的 App（后续重启开机自动秒级恢复注册，且同一账号无需再次授权）。

#### 实测核验命令（可选）
```bash
# 1. 检查机内是否已自动生成 16 字节 0600 凭证与 .rw_fpdec_armed 激活标记
python scripts/host/hot.py run /jb/bin/sh -c \
  "export PATH=/jb/usr/bin:/jb/bin; ls -la /private/var/hakios/fairplay/ /private/var/containers/Bundle/Application/.rw_fpdec_armed; cat /private/var/hakios_sapd/adi/fp_enroll_state.json"

# 2. 通过端口转发查看零虚拟机授权状态接口（GET /v1/fairplay/enroll_status）
# 终端 1：python scripts/host/hot.py tunnel 16969 127.0.0.1:6969
# 终端 2：curl -fsS http://127.0.0.1:16969/v1/fairplay/enroll_status

# 3. 核查 XNU /dev/hakios_fp 实时内核按页透明解密统计
python scripts/host/hot.py sysctl hw.nx789j_fp_stats
```

> **NX789J 真机零虚拟机实测基准（`t155-v59-zero-vm-ab`）**：
> - 清空 `/private/var/hakios/fairplay/` 后点击 App Store 下载免费应用，`appstored` 自动触发 `zero-VM fp auto_enroll (pod=p26 -> HTTP 200)`；
> - 纯机内生成的 16 字节 `<user8>_<key8>.cred` 与先前用 Intel macOS 15.8.3 虚拟机 + `Music.app` 4-HWBP 提取的原版凭证 **SHA-256 100% 逐字节完全一致**；
> - `hw.nx789j_fp_stats` 实测 `reg=109` 切片、`603,100` 页、运行期 `dec=5,756` 页按页透明解密、`miss=0`、`err=0`。

---

### 阶段 4：日常 App Store 下载、高规格能力开关与手动导入/补扫

> **提示**：完成阶段 3 全自动生成后，你**无需**手动导入凭证，可直接跳到下方第 2 步了解下载链路或第 3 步开启高规格游戏兼容开关；如果你之前已备份过自己的 `credential.bin` 想直接导入，可使用第 1 步。

1. **（可选）手动导入已备份的 `credential.bin`（`0600` 保护与自动激活）**：
   ```bash
   # 将个人 16 字节 credential.bin 推送至手机临时位置
   python scripts/host/hot.py push ./credential.bin /private/var/tmp/my_cred.bin --mode 0600

   # 调用内置 /redwood/bin/redwood_fpdec 导入并规范化存储到 /private/var/hakios/fairplay/<8hex_user>_<8hex_key>.cred (0600)
   python scripts/host/hot.py run /redwood/bin/redwood_fpdec --import /private/var/tmp/my_cred.bin --selector <8hex_user>:<8hex_key> --json

   # 立即删除临时明文；redwood_anisetted 通过 kqueue 监听到新凭据后会自动置位 .rw_fpdec_armed 并把已有加密应用注册进 /dev/hakios_fp
   python scripts/host/hot.py run /bin/rm -f /private/var/tmp/my_cred.bin
   ```
   > 若需手动确认守护进程与内核注册表状态：
   > ```bash
   > # 查看 /dev/hakios_fp 内核按页解密状态（可见已注册切片数 reg_count、总页数 total_pages 与实时解密页数 pages_decrypted）
   > python scripts/host/hot.py run /redwood/bin/redwood_fpdec --kernel-status --json
   > python scripts/host/hot.py sysctl hw.nx789j_fp_stats
   >
   > # 可选：通过 USB 端口转发查看 redwood_anisetted 的 FairPlay HTTP 状态
   > # 终端 1：python scripts/host/hot.py tunnel 16969 127.0.0.1:6969
   > # 终端 2：curl -fsS http://127.0.0.1:16969/v1/fairplay/status
   > ```
   > （如未自动生效，可再执行 `redwood_bio_ctl anisette off` 后 `redwood_bio_ctl anisette local` 手动拉起刷新。）

2. **日常 App Store 下载体验（保留真原版，安装动画同步完成内核注册，下载即用）**：
   - 现在直接在 NX789J **App Store** 中点击任意已购/免费应用下载：
   - 下载阶段由 `libredwood26_store.dylib`（[inject_store26.m](../userland/inject_store26.m)）切换至 Variant B 并透传配套 `.sinf` 到 `AppInstallInstallTask`；
   - 安装阶段当 `installd` 执行到 **`-[MIInstallableBundle finalizeInstallationWithError:]`（桌面转圈进度约 80%）** 时，[inject_fp26.c](../userland/inject_fp26.c) 检测到 `.rw_fpdec_armed` 后会**同步阻塞通知 `redwood_anisetted`** 调用 `redwood_fpdec --bundle <App.app>`；
   - 在默认 **`v58-wave43+` / `v76+` 内核**下，`redwood_fpdec` 自动检测到 `/dev/hakios_fp` 后走**内核按页透明解密注册路径**（**零磁盘修改、零 `ldid` 重签**，原样保留磁盘上 `cryptid=1` 密文与苹果官方 CMS 证书链、`CodeDirectory`、`TeamIdentifier`、`entitlements`）；
   - **只有全部主二进制与 App Extensions/Frameworks 完成内核页表注册（或旧内核回退完成离线解密）后**，`installd` 才会继续执行 `LaunchServices` 注册并结束桌面安装转圈动画。因此**安装动画刚一结束即可直接点击秒开真原版 App**，无需再额外等待！

3. **可选：开启高规格设备能力上报（解决“此 App 与此设备不兼容”无法下载大型游戏/应用）**：
   部分 3A 游戏（如《生化危机 4》）或高要求 App 会检查 `AppStore`/`appstored`/`installd` 上报的芯片与硬件能力。可在需要时按需开启 `store-compat`（仅作用于上述 3 个商店/安装进程，上报 `ChipID=0x8150` 及完整 Metal/光追/Mesh Shaders/MetalFX/传感器能力，**不修改全局设备树 `chip-id`**，不影响相机/ARKit 标定，3 秒内热生效）：
   ```bash
   # 开启高规格兼容上报
   python scripts/host/hot.py run /redwood/bin/redwood_bio_ctl store-compat on
   # 查看状态 / 关闭恢复默认
   python scripts/host/hot.py run /redwood/bin/redwood_bio_ctl store-compat status
   python scripts/host/hot.py run /redwood/bin/redwood_bio_ctl store-compat off
   ```

4. **App Store 多地区账号无痛热切与桌面「商店分身」（`RedwoodStoreSwitch.app`）**：
   - **架构与安全隔离**：原生保留单个 `AppStore.app`，通过 `RedwoodStoreSwitch.app` / `/redwood/bin/redwood_store_switch` 切换活跃的生产 `com.apple.account.iTunesStore` 账号，并仅重启无状态商店前端/缓存守护进程（`AppStore`/`appstored`/`amsaccountsd`/`itunesstored`/`amsengagementd`/`appstorecomponentsd`）；**绝不触碰主 iCloud（`AppleAccount`）、AuthKit（`idms`）、设备 ADI `profile.bin` 与 `apns_identity.p12`**，无后台轮询或定时保活。
   - **免密保活原理（`park_guard.json`）**：在 iOS 26（`23G90`）中，切号或停用当前活跃商店账号会触发 `accountsd` 内 `AMSAccountNotificationPlugin` 与 `AMSLogoutTask` 异步清掉旧账号的 Keychain `secureToken` 和 `AMSCookieDatabase`。本方案在停用/切号前严格校验 `accountsd` 实时 PID `.hook_ready`（Fail-Closed），写入 10 秒单 UUID 的 `/private/var/mobile/Library/Preferences/com.redwood.storeswitch/park_guard.json`，精准阻止对旧账号发起登出清理，使双区/多区账号同时保持 `auth=1 tok=1 ck=1`；各区已装 App 天然并存，新账号首次下载时 `redwood_anisetted` 按 DSID 维度自动签发对应的 `/private/var/hakios/fairplay/<user8>_<key8>.cred`。
   - **保持原生 iOS `fast` 认证（零 `dt:1`）与防御性 Storefront 后缀规范化**：默认情况下 `accountsd` 与 `appstored` 均保持原生 iOS 身份（不注入 macOS `dt:1`），苹果 `/auth/v1/native/fast` 会直接返回 iOS `,29` 后缀并刷新 `MZBuy` 所需的 `mz_at0-<pod>`（如 `mz_at0-23`）会话 Cookie，从根源避免早期 `mac-fast` / `(dt:1)` 引发的 `,13` 往返跳变、`"Fairplay 故障"`（Code=305）与 `ft=2071`（`BadPasswordToken_message`）购买循环；`inject_store26.m` 仍保留 `-[ACAccount ams_setStorefront:forMediaType:]`（`rw_store_normalize_ios_storefront`）钩子作为防御性兜底，若异常或调试模式（显式启用 `mac-fast`）返回 `,13`/`,12` 后缀时透明规整回 `,29`。
   - **常用命令**：
     ```bash
     # 1. 部署/更新桌面「商店分身」App（首次或升级镜像后执行一次）
     python scripts/host/hot.py run /redwood/bin/redwood_store_switch install-app

     # 2. 查看已保存的多地区账号、免密就绪状态与 FairPlay 凭证状态（默认全程脱敏）
     python scripts/host/hot.py run /redwood/bin/redwood_store_switch status

     # 3. 安全暂存当前账号并打开原生 App Store 登录新地区账号（亦可在「商店分身」App 点「＋ 添加新地区账号」）
     python scripts/host/hot.py run /redwood/bin/redwood_store_switch park --open

     # 4. 免密一键互切或指定地区/序号/备注切换并打开 App Store
     python scripts/host/hot.py run /redwood/bin/redwood_store_switch flip --open
     python scripts/host/hot.py run /redwood/bin/redwood_store_switch switch US --open
     ```
   - 在桌面「**商店分身**」App 中可直接点按任意地区秒切、点击右侧信息按钮设置备注、开启「**桌面图标一键秒切另一区**」或长按图标直达指定地区；从 App Store 切回分身时自动刷新最新状态。

5. **手动补扫与模式切换（导入凭证前的老应用 / 切换离线模式）**：
   ```bash
   # 1. 默认自动模式补扫所有已装应用（有 /dev/hakios_fp 则全部注册到内核，零改盘）
   python scripts/host/hot.py run /redwood/bin/redwood_fpdec --scan-installed --json

   # 2. 仅强制内核按页注册（不回退写盘）或清空内核注册表后重新注册
   python scripts/host/hot.py run /redwood/bin/redwood_fpdec --scan-installed --kernel-register --json
   python scripts/host/hot.py run /redwood/bin/redwood_fpdec --kernel-flush --json

   # 3. 仅用于旧内核或排查对比：显式强制离线解密写盘 + ldid 重签（会自动保留 CodeDirectory.identifier 与 TeamIdentifier）
   python scripts/host/hot.py run /redwood/bin/redwood_fpdec --bundle /private/var/containers/Bundle/Application/<UUID>/<App>.app --offline-decrypt --resign /var/jb/usr/bin/ldid --json
   ```
   > **从旧版离线砸壳升级到真原版**：若某些强风控 App（如微信）是在 Wave 43 之前用旧版离线模式解密重签过的，升级到 `v76+` 后建议直接在 App Store 卸载重装一次，即可自动切换为磁盘未改动、保留苹果原厂 CMS 签名的真原版。

---

## 四、端侧运行验收与排障速查

### 4.1 常规状态巡检命令

```bash
# 1. 一键只读体检（需当前仓库 verify_store_install_live.py 通过检查）
python scripts/kernel/verify_store_install_live.py --com7 <COM_PORT>

# 2. 检查内核 /dev/hakios_fp 按页透明解密实时计数器（reg_count / hit_attach / pages_decrypted / decrypt_errors）
python scripts/host/hot.py run /redwood/bin/redwood_fpdec --kernel-status
python scripts/host/hot.py sysctl hw.nx789j_fp_stats

# 3. 检查 FairPlay 凭据与激活标记
python scripts/host/hot.py run /var/jb/usr/bin/ls -la /private/var/containers/Bundle/Application/.rw_fpdec_armed /private/var/hakios/fairplay/

# 4. 查看最新下载改写与安装动画同步注册/解密日志（注意：切勿把含个人 token 的原始网络日志直接公开上传）
python scripts/host/hot.py run /var/jb/usr/bin/tail -n 50 /private/var/tmp/store_console.log
python scripts/host/hot.py run /var/jb/usr/bin/tail -n 30 /private/var/log/redwood_fpdec.log
```

### 4.2 常见异常与精确对应排查点

| 现象 / 错误 | 根因位置 | 排查与解决方法 |
| :--- | :--- | :--- |
| 下载后或重启后点击桌面图标立刻闪退（退出码 `137` / `SIGBUS`） | 未注册进 `/dev/hakios_fp`（`miss_attach` 递增）或凭据不匹配 | 1. 跑 `redwood_fpdec --kernel-status` 检查 `reg_count`、`miss_attach` 与 `decrypt_errors`；<br>2. 查 `/private/var/log/redwood_fpdec.log` 是否有 `trigger=installd_http`、`trigger=installd_req` 或开机扫描且 `errors=0`；<br>3. 用 `redwood_fpdec --inspect /private/var/containers/Bundle/Application/<UUID>/<App>.app --json` 检查 `encrypted_binaries` 与 `credential_match`（若 `key_mismatch`，说明 `.cred` 对应的 Apple ID 与下载该 App 的账号不一致）；<br>4. 手动补一次 `redwood_fpdec --scan-installed --json` 重新注册。 |
| 某些 App 仍被检测为越狱/重签（如微信风控） | 该 App 是在旧版离线模式下被重签过的，或 `/var/jb` 隐藏未生效 | 1. 用 `redwood_fpdec --inspect <App.app> --json` 确认主二进制仍为 `cryptid=1`（真原版未改盘）；若是早期 `cryptid=0` 离线砸壳包，卸载后在 App Store 重装一次即可恢复原版 CMS 签名；<br>2. 确认引导参数未禁用 `hakios_hide_jb_apps=1` 与 `miniamfi_app_no_platform=1`。 |
| App Store 提示“此 App 与此设备不兼容”或灰显无法下载 | 默认设备树能力上报不包含高阶芯片/光追特性 | 执行 `redwood_bio_ctl store-compat on`，等待 3 秒后杀掉重开 App Store 即可。 |
| 新装 App 日志未出现 `installd_http` / `installd_req` | `.rw_fpdec_armed` 未生成或镜像尚无该挂钩 | 1. 确认 `vendor_boot_a` 包含最新 `inject_fp26.c`（`wave30-fpinstall` 及之后版本）；<br>2. 确认 `/private/var/containers/Bundle/Application/.rw_fpdec_armed` 存在且 `/redwood/bin/redwood_anisetted` 存活。 |
| `PRE_DEC` 页面校验全 0 匹配或 `sig_binding_mismatch` | `AppInstallInstallTask` 读取了 Variant A 的旧 `.sinf` | 检查 `/private/var/tmp/store_console.log` 是否出现 `AppInstallInstallTask injected rewritten SINF (... src=mem_item|disk_tmp)`（需使用修复后的 `inject_store26.m` 版本）。 |
| 下载中途中断、重启或点击桌面 `☁` 失败图标报“无法安装” / `AMSErrorDomain Code=505` | `appstored` 冷重启缓存为空跳过 Stage 6，或 `/contentRestore` 合成请求触发 `Error 1004` | 升级至包含 `w58l` 修复的 `libredwood26_store.dylib`（支持 `BagService`/`AMSUserAgent` 冷自举与原生 `AMSURLRequestEncoder` `AMSEncodedBuy` 改写，详见 [docs/appstore_505_recovery_w58l.md](appstore_505_recovery_w58l.md)）；检查 `/private/var/tmp/store_console.log` 是否出现 `plaintext IPA rewrite OK (src=AMSEncodedBuy ...)`。 |
| `Anisette` 服务掉线或无法连接认证服务器 | `anisette_url.txt` 缺失、网络 DNS 异常或需刷新凭证 | 重新执行 `redwood_bio_ctl anisette local` 与 `redwood_bio_ctl test-anisette`；若为 iCloud 登录/储存空间相关异常请参照 [docs/icloud_apns_guide.md](icloud_apns_guide.md)。 |
| 零虚拟机 `auto_enroll` 未生成 `.cred` 或报 `limit_reached`（HTTP 409） | 账号已授权满 5 台电脑（`failureType 2015/3005/5002`）或当前 `X-Token` 已过期（HTTP 401） | 1. 检查 `/private/var/hakios_sapd/adi/fp_enroll_state.json` 或 `GET /v1/fairplay/enroll_status` 中的 `last_status` 与 `last_error`；<br>2. 若提示 `limit_reached`，请到 Mac/iTunes 账户设置取消一台旧电脑授权后清理 `fp_enroll_state.json` 重试；<br>3. 若 `session_expired`，在 App Store 重新登录一次账号再点任意免费应用下载即可自动重新触发。 |
| 点击获取/云朵下载报 `"Fairplay 故障"`（`AMSErrorDomain Code=305`），或输完密码转圈后立刻变回云朵/反复弹窗且 `store_auth_diag.log` 出现 `ua_mac=1` / `cb_skip` | `appstored` 或 `accountsd` 误注入了 macOS `(dt:1)` / 启用了 `mac-fast`（单账号与多区均受影响）：`appstored` 带 `dt:1` 直接报 `Code=305`；`accountsd` 带 `dt:1` 只下发 `mz_at0_fr` 而不刷新 iOS `mz_at0-<pod>`，导致 `MZBuy` 报 `failureType=2071` 并 3 次重登触发 `cb_skip` | 1. 升级至默认原生 iOS `fast`（零 `dt:1`）的最新版 `libredwood26_store.dylib`；<br>2. 检查并删除遗留覆盖文件 `/private/var/hakios_sapd/auth_native_mode.txt`（缺失即走默认原生 `fast`）；<br>3. 查看 `/private/var/tmp/store_auth_diag.log` 确认认证请求为 `mode=fast` 且 `ua_mac=0`。 |
| 商店登录/购买途中首页反复刷新、「15 分钟免密」弹窗突然消失或后续下载一直转圈 | 旧版 `mac-fast` / `(dt:1)` 认证返回 macOS 格式后缀（`,13`）与 iOS `,29` 往返跳变触发 `Storefront change detected, rerunning app bootstrap`，销毁进行中的 `AMSUIAlertDialogTask` 导致 `appstored` 队列死等 | 升级至默认原生 iOS `fast`（零 `dt:1`）且保留 `rw_store_normalize_ios_storefront` 防御兜底的最新版 `libredwood26_store.dylib`，切号或重开商店后即可彻底消除。 |
| 「商店分身」提示「保护模块未就绪」或切号后旧号掉登 | `accountsd` 尚未加载新版 `libredwood26_store.dylib`（`.hook_ready` PID 不匹配），触发 Fail-Closed 保护 | 刷入并重启至包含新版 `libredwood26_store.dylib` 的镜像，确认 `redwood_store_switch status` 输出 `park_guard_ready=1` 后再添加或切换账号。 |
| 开机失败或升级 `vendor_boot_a` 后卡死 | 单次试跑触发保护机制 | 强制长按电源键重启即自动回落至原厂无损 **Android Slot `_b`**；在 Android `_b` 执行 `run_stage1_trial.py ... --collect-only --restore-a` 即可恢复原厂 Slot A。 |

### 4.3 App Store 认证与购买链路关键架构注意事项（单账号与多区通用避坑清单）

> 以下踩坑结论均经 NX789J 真机对照实证，**无论是否使用「商店分身」，单账号同样会命中前两项**；后续维护或跨机型移植 `inject_store26.m` / `redwood_anisette_util.h` 时务必遵守：

1. **严禁在默认路径向 `appstored` 或 `accountsd` 注入 macOS `(dt:1)` / `mac-fast`**：
   - **对 `appstored` 的副作用**：原生 iOS `MZBuy.woa/wa/buyProduct` 携带 `iOS/26.6.2 model/iPhone18,1` 与 25 位 iOS UDID，若 `AMSUserAgent` / `SSDevice` 注入 `(dt:1)`，苹果服务端会直接以 `AMSErrorDomain Code=305`（`"Fairplay 故障"`）拒单。
   - **对 `accountsd` 的副作用（最隐蔽）**：即使把 `appstored` 的 `dt:1` 去掉，只要 `accountsd` 请求 `/auth/v1/native/fast` 时仍携带 `(dt:1)`（无论是 `mac-fast` 的 `MacAppStore` UA 还是 `hook_fp_devtype_accountsd` 拼入的 `dt:1`），苹果就会把会话识别为 Mac/FrontRow 客户端——一方面下发 macOS 后缀 `,13`（诱发商店反复重载），另一方面 `Set-Cookie` 只下发 `mz_at0_fr` 而**不会刷新** `AMSCookieDatabase` 中 iOS `MZBuy` 强校验的 `mz_at0-<pod>`（如 `mz_at0-23`）。一旦账号旧 `mz_at0-<pod>` 过期或新登录账号从未拿到过 `mz_at0-<pod>`，即使刚刚输入了正确密码，0.07 秒后发起的 `MZBuy` 仍会报 `failureType=2071`（`MZCommerce.ASN.Redownload.BadPasswordToken_message`），陷入「购买失败 → 重登拿 `mz_at0_fr` → 再次 2071」死循环。
   - **正确做法**：`rw_auth_native_read_mode_uid` 缺失配置时默认 `RW_AUTH_NATIVE_FAST`（原生 iOS UA，零 `dt:1`），`rw_store_fp_devtype_wants_dt1` 仅在 `accountsd` 且管理员显式配置 `auth_native_mode.txt = mac-fast` 时才返回 `true`，`appstored` 永远禁止注入 `dt:1`。实测无 `dt:1` 的原生 `fast` 单次静默 PET 认证即可拿到 `,29` 后缀与新鲜 `mz_at0-<pod>`，紧接 `MZBuy` 直接 `http=200 st=0 songs=1`。
2. **防风暴熔断（`cb_skip`）必须隔离静默重试、交互输密与服务端 `429 / Retry-After`**：
   - `rw_auth_native_guard_t` 将本地静默防风暴窗口（3 次/30 秒 → 30 秒冷却）与用户交互式输密（`credentialSource == 0` / 非静默，独立 3 次/30 秒 → 15 秒冷却）拆开，避免后台静默刷新连击把随后用户的真实输密误拦在本地；
   - 对苹果服务端返回的真实 `HTTP 429` 或 `Retry-After`（限幅 15–180 秒），`server_cooldown_until_ms` 对静默与交互路径一律强制生效，杜绝顶风控请求；触发冷却时同步清零对应窗口计数，防止冷却刚结束立刻二次误触发。
3. **多账号 FairPlay 自动注册禁止用全局 `.rw_fpdec_armed` 门控**：
   - `appstored` 运行在 `mobile (uid=501)`，无权读取 root 独占的 `/private/var/hakios/fairplay/`。早期以全局 `.rw_fpdec_armed` 文件是否存在作为门控时，第 1 个账号注册完后，第 2 个地区账号首次下载会被直接跳过而无法生成 `.cred`。必须改用进程内按 DSID 隔离的 8 槽缓存（`g_fp_enroll_done_dsids`），并交由 `redwood_anisetted` 按 DSID 权威查验是否已有 `.cred`。
4. **不要把「补丁兜底」当成「根因解决」**：
   - `rw_store_normalize_ios_storefront`（`,13/,12 → ,29`）仅作防御性兜底保留；在恢复默认无 `dt:1` 的原生 iOS `fast` 之后，苹果服务端本来就会直接返回 `,29`，不再需要靠客户端硬改 macOS 响应去擦屁股。

---

## 附录：历史方案（Intel macOS VM + NX789J 4-HWBP 跨机中继）

> **仅作历史归档与手工调试参考**：自 `v59` 起上述阶段 3 的纯 C++20 机内全自动 `redwood_fp_enroll` 已完全取代该方案。如果你需要在离线环境手动验证或研究 `CoreFP` `arm64e` 切片跨机中继，仓库内仍完整保留 [scripts/fairplay/README.md](../scripts/fairplay/README.md)（`prepare_arm64e_relay.py`、`vm_catch_swap.py`、`probe_export.go`、`probe_arm64e_main.go`），可按该目录说明配合自备 Intel macOS Sequoia VM 与 `DrWhax/unfairplay` 手工提取。
