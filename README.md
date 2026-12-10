# NX789J iOS 26 (`hakios` / `arm64e`) 双系统移植项目 — `v58-wave40` 阶段里程碑（免 SEP iCloud 与独立 APNs 推送 + 活体原厂 HDR/5F-MFSR 影像与降温 + `RedwoodMetal_gpu35` + 原生 App Store 自动解密）

> **[简体中文](README.md) | [English](README_EN.md)** · **[GitHub Releases 刷机启动/字体镜像](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases)**

> **⚠️ AI 撰写与成果口径声明**：本文档及历史提交/里程碑中的部分成果描述由 **AI 撰写或整理，部分成果表述与指标口径可能存在夸大**，或仅代表受限条件/特定测试场景结果（例如影像模块虽已在 Wave 35–40 完成了主摄 1x Auto / 原厂 HDR / 0.5x 超广角 / 2x ISZ / 前置 UDC 的同机位暗室桌面活体实拍对账并显著缩小了与原厂的观感差距，但受限于测试场景覆盖范围与 `OFEExecuteIn.pLTMStats` 空间局部映射尚未完全接通，**全场景逆光/极端夜景/人像肤色仍可能与原厂红魔安卓相机存在差异**）。请勿将文档中的测试通过率直接等同于全场景完美体验，一切效果请以真机实际体验为准。

本项目为 **努比亚红魔 10 Pro（`NX789J`，Snapdragon 8 Elite / SM8750，Adreno 830）** 运行原生 **iOS 26.6.2（`23G90`，`iPhone18,1` / `V53AP`，XNU `12377.121.6`）** 的开源源码、内核/UEFI/GPU/基带/相机补丁、构建与安全刷机工具链，采用 **Slot A（iOS 26）+ Slot B（原厂 Root Android 15，只读保底）** 无损双系统架构。

> **免责声明与仓库边界**：本 Git 仓库正文仅包含纯源码、补丁、构建/打包/刷机脚本与技术文档，不包含大体积镜像或闭源固件；[GitHub Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases) 仅提供轻量级的预编译启动镜像（`boot.img` + `vendor_boot.img`）与 CJK 字体包（`hkfont01.bin`），**不托管** `7.72 GiB` 的 Apple IPSW 衍生系统镜像（需使用自备原厂 IPSW 本地组装）。本项目仅供技术研究与学习交流，刷机存在风险，请务必按教程完成原厂 A/B 槽二进制校验备份，并严守 `LUN 5` 零触碰红线。

---

## 一、当前验证里程碑：`v58-wave40`（免 SEP 原生 iCloud 同步 & 独立 APNs 推送 + Wave 40 活体原厂 HDR/5F-MFSR 影像与温控 + `RedwoodMetal_gpu35` + 原生 Apple ID & App Store 同步自动解密 + MPL-2.0）

- **当前正式发布里程碑**：**[`v58-wave40`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave40)**（`2026-12-10` 正式版，在 [`v58-wave34`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave34) 与 [`v24-all-r5-beta`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v24-all-r5-beta) 基础上持续推进 **510+ 个工程提交**；已同步发布预编译启动/字体镜像包，亦可按第六节从 `main` 源码直接构建）
- **核心架构与重大突破（`v24-all-r5-beta → v58-wave40`）**：
  1. **原生 Apple ID 登录 + App Store 安装动画同步 FairPlay 自动解密（免 Apple Silicon Mac / 越狱 iPhone）**：
     - 内置纯软件本地回环 `redwood_anisetted`（`127.0.0.1:6969`）完成端侧 Anisette 认证与 Apple ID 登录；提供全脱敏跨机一次性个人 `credential.bin` 提取工具链（[scripts/fairplay/](scripts/fairplay/README.md)，借助自备 Intel macOS VM `Music.app` 纯 4-HWBP 中继与 `DrWhax/unfairplay` 离线恢复 16 字节个人凭证，提取后即可关闭 VM 永久离线复用）；
     - `libredwood26_store.dylib`（[userland/inject_store26.m](userland/inject_store26.m)）自动改写 Variant B IPA 并将配套 `.sinf` 经有界内存 LRU 与 `0600` 临时文件同步注入 `AppInstallInstallTask`，彻底消除 Variant A/B SINF 错配；
     - **`apple_protect_pager` 内核级透明按页 FairPlay 解密与 App Store 原厂签名完整性闭环（Wave 42 + Wave 43，`main` 最新）**：
       - 在 XNU-12377 内核新增纯整数（`FP_ARITH=0`、零热路径分配）驱动 [hakios_fairplay.c](patches/xnu-12377/added/bsd/dev/hakios_fairplay.c) / [HakiosFairPlayCore.h](patches/xnu-12377/added/bsd/dev/HakiosFairPlayCore.h)（暴露 root 独占 `/dev/hakios_fp` 与只读 `hw.nx789j_fp_stats`、挂钩 `text_crypter_create` 并配 [vm-apple-protect-decrypt-err.patch](patches/xnu-12377/vm-apple-protect-decrypt-err.patch) 防止错误页死循环），配合 [redwood_fpdec.c](userland/redwood_fpdec.c) 自动探测 `/dev/hakios_fp` 注册 `cryptid=1` 页表——**彻底告别离线改写 Mach-O 与 `ldid` 重签，磁盘完整保留 100% 原厂密文、`cryptid=1`、Apple 官方 CMS 证书链、`CodeDirectory` 与 `TeamIdentifier`**，由内核在校验密文签名后于内存按 4 KB 页透明解密执行；
       - 叠加 Wave 42 内核态 App Store 身份与隔离（非平台 App 精准 `CS_PLATFORM_BINARY=0`、`CS_VALIDATION_CATEGORY_APP_STORE (4)`、`CS_OPS_TEAMID` 与面向 App Store 应用的 `/var/jb` VFS 隐藏 `vfs-hide-jb-apps.patch`）；
       - **NX789J 真机实测（全新 App Store 原版微信 + 27 个加密 Framework）**：`hw.nx789j_fp_stats` 实测 `reg=28/512, pages=183,304 (5.59 MiB 内核元数据), hit=24, dec=42,412, err=0, idem=29`，**磁盘零写入**且登录跳转短信验证再切回前台全程保活通过；
     - `libredwood26_fp.dylib`（[userland/inject_fp26.c](userland/inject_fp26.c)）挂钩 `installd` `-[MIInstallableBundle finalizeInstallationWithError:]`（进度 80%，位于 Apple 签名校验与容器落位之后、`LaunchServices` 注册之前），经回环 `/v1/fairplay/decrypt` 与 0 ms `kqueue` `.rw_fpdec_req_*` 双通道同步调用 `/redwood/bin/redwood_fpdec` 完成内核 `/dev/hakios_fp` 零改盘注册（旧内核自动兼容回退 `ldid` 离线解密模式）——**安装转圈结束即可秒开零闪退**（真机实测全新原版微信、`TestFlight`、`Google One` 全通）。完整复现指南见 **[docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md)**；
     - **免 SEP 原生 iCloud 同步 + 脱离虚拟机的原生独立 APNs 推送（Stage 1–3）**：在 [userland/inject_store26.m](userland/inject_store26.m) 新增进程严格隔离的 `g_is_cdpd`、`g_is_icloud_kc_only`（`akpu->cku`）、`g_is_cloudd`（双 Persona 归一化 + `icloud-content.com` 禁 H3）与 `g_is_apsd`（内存 `SecPKCS12Import` 加载 `/private/var/hakios_sapd/apns_identity.p12` + 跳过无 SEP BAA），配合一次性隔离签发套件 [scripts/apns/mint_macos_apns_identity.sh](scripts/apns/mint_macos_apns_identity.sh)（零触碰 macOS 原 `apsd.keychain`，签完即永久关机）；真机实测 `ProtectedCloudStorage` 33 组标准 PCS 身份落地、原生 **iCloud 备忘录端到端云同步（`ZINCLOUD=1`）**、原生 `apsd` 开机 13 秒直连苹果生产 APNs `:5223`（获发主 Token + Per-App Token、41 个 Topic、`0.0% CPU / 26.6 MiB RSS`、零崩溃）。完整架构与跨项目移植清单见 **[docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)**。
  2. **全系统 `com6_forensics --strict-p1 PASS (P0=0 / P1=0)` 与冷启全面提速降噪**：
     - 真机冷启 `15/15` 子系统就绪、**`0` 内核 panic、`0` 进程崩溃、`0` `SIGSEGV`/`SIGABRT`**、`9/9` 运行期 CI 门禁全绿；
     - `vktest_w25` 消除开机 `5.0 s` 无条件盲等（`wait=0ms`，Part 1–5 0 失败，日志 `56→2` 行）；`MiniMAC` 通过 `mpo_system_check_sysctlbyname` 从源头清零 `mobileassetd: AppleImage4` `332→0` 行；`UMD_INIT` `50→0` 行；`xpc-sink` 扩展使 `launchd failed lookup` 骤降 `-69.7%`；双屏障禁用冗余 `appleidsetupd` 唤醒并保护 `followupd`；`jb-boot` 2.2 ms 持久戳快路径零冗余 fork。
  3. **Adreno 830 满血 `1100 MHz` + `RedwoodMetal_gpu36` 原生 OpenGL ES 3.0 + `Turnip gpu23` + 零拷贝单层合成与多图层防闪根治**：
     - 保持 `1100 MHz` 满血与三槽零拷贝 120 Hz 扫出，`GPU pre_wakes` 抢占唤醒率压降至 **`2.06%`**，`0` GPU 故障，`verify_gpu_live 17/17 PASS`；新增 250 ms 非触控 GPU 突发 Prime 提频租约与 `short_sample` 温控保护；
     - **`RedwoodMetal_gpu36`（`main` 最新，在 `v58-wave40` 的 `gpu35` 基础上新增系统级 OpenGL ES 3.0 支持）**：`MiniIOMobileFramebuffer` 为 `IOAcceleratorES` 自动发布 `IOGLESMetalBundleName="AppleMetalGLRenderer"`，`RedwoodMetal_gpu36` 进程内直接调用系统 DSC 原生 `libGLVMPlugin.dylib` + `libLLVM.dylib` 将 GLSL/GLIR 编译为规范化 Metal AIR bitcode（清理 `!air.language_version` / `!air.compile_options` / 非白名单元数据并保持 `NMB_RUNTIME_ID` 冻结），并实现 `NBTexture swizzleKey` / 私有 `writeSwizzleEnabled` 兼容；真机实测 `EAGLContext(3)` 返回 `OpenGL ES 3.0 Metal - 104.1 (Adreno 830)`，彻底修复微信登录后 `SIGABRT (root_ctx_ != nullptr)` 与 GLIR `SIGBUS`（微信前台稳定运行零崩溃、`Matrix reports=0`），`gles3_smoke` 实机通过 `10/12`（深度 FBO、着色器绘制、Blit、4x MSAA 像素全绿；注：`NBDepthStencil` 4 个 depth/stencil 读写布尔 getter 待补以通过剩余 2 项 3D 深度测试校验）；同步修复 `redwood_fpdec` 重签保留原 `CodeDirectory.identifier` 消除 `*.fpdec.*.tmp` TCC 权限污染；
     - **统一内核 Qualcomm TrustZone SCM 调度层（`main` 最新）**：按上游 Linux `drivers/firmware/qcom/qcom_scm-smc.c` 在 [hakios_soc.h](patches/xnu-12377/added/bsd/dev/hakios_soc.h) / [hakios_soc.c](patches/xnu-12377/added/bsd/dev/hakios_soc.c) 实现全局互斥锁串行化的 `hakios_scm_call_ex()`（永不截断 `QCOM_SCM_INTERRUPTED (1)` 续传、完整支持 `QCOM_SCM_WAITQ_SLEEP (2)`/`WAITQ_RESUME` 与 `QCOM_SCM_V2_EBUSY (-12)` 退避重试、panic/quiesce `atomic` 零锁直通、导出只读 `hw.nx789j_scm_stats`），将全部 9 个内核驱动收口，彻底根治高负载冷启 100 次抢占遗弃 EL3 会话引发的偶发电池/蜂窝/相机/蓝牙并发失效；
     - **`MiniIOMobileFramebuffer` 单层 DPU 零拷贝与酷安防撕裂根治**：准确向 `WindowServer` 声明 `IOMFBNumLayers={MaxNumLayers=1}`、`IOMFBYUVSupportKey=0`、`IOMFBRGBMultiPlaneSupportKey=0`，使视频/多图层统一由 GPU 合成至单全屏层再走 120 Hz 零拷贝 DPU 直扫（实机酷安浏览 **`5,121/5,121` 零拷贝、`fb_fallback=0`、`0` CPU 拷贝**，彻底根治滑动撕裂与闪屏），同时保留 `MiniFramebufferYuv` BT.601/709/2020/P010 增量多图层持久化与 4 线程加速合成能力。
  4. **SM8750 Iris VPU v3.5 原生 VideoToolbox 4K / 10-bit P010 / HLG 硬件编解码（Wave 34 实况绿屏 / `-12911` / 编码 `HFI_CMD_STOP` 超时根治）**：
     - 落地系统级原生 `libredwood-vt.dylib`（`H8.videodecoder` / `HEVCH9.videoencoder`，零 `PrivateFrameworks`/零 `Metal`），支持 H.264 / HEVC 4K 与 10-bit P010/HLG 硬解硬编、ITU-T H.273 精确 VUI/CICP 透传、动态 COMV 层级与跨 PID DMA 隔离；
     - **Wave 34 根治酷安 10-bit P010 实况偶发绿屏、同步解码 `-12911` 及编码关闭超时**：内核 `iris_dec_collect_output` 在冷启 PSC 激活 `HFI_PORT_RAW` 后重置 `t0` 并将首帧 `NEED_MORE` 阈值调至 60 ms（消除首帧唯一 IDR 被提前判 `NEED_MORE`）；`iris_vt_decoder` `FinishDelayedFrames` 先走无损 `IRIS_FRAME_POLL` 避免中途触发清空 DPB 的 `HFI_CMD_DRAIN`（防止后续 P/B 帧缺失参考帧报错绿屏 `0x2000`），终态错误统一回收 pending 帧杜绝 `FigSemaphoreWaitRelative` 死锁；内核豁免 SM8750 编码器 `HFI_CMD_STOP` 回显 `HFI_CMD_START` `packet_id` 行为，将编码关闭超时由 `38` 清零至 **`0`**；
     - 同 PID SMMU/DMA 复用池 + 位深感知 `OPEN` 批预分配使 `smmu_tlb_syncs` 骤降 `-94.1%`；真机 66 路连续编解码压测（`iris_dec_test --vt` 5/5 全通 + 酷安实况 10 轮冷热态 + 全量 16 缓存视频 + 同步/异步各 10 轮，累计 **750 帧 / 522 帧 10-bit P010**）达成 **`green_hits=0`、`SYNC=10/10`、`ASYNC=10/10`、`corrupt_frames=0`、`timeouts=0`、`faults=0`、`hangs=0`、`active=0`、`dma_live=0`、`dec_avg_us=3.07 ms/f`**。
  5. **4 摄原厂二进制优先（Stock-First `USED_STOCK_SO=1`）+ Wave 35–40 活体实拍对账与预览降温**：
     - **内核与 ISP 原厂二进制接入**：新增只读伴生 ioctl `CAMIOC_G_EEPROM_LSC`（`1792 B`，`FP_ARITH=0`）透传 `OV50E40` 工厂 EEPROM `17×13` LSC 校准表至 `OFEExecuteIn +0x940/+0x948` 与 `lscgolden502_ofe_v2`；修通 `Tintless232` 5 处 ABI 与 `SWTMC201` 暗部双倍增益；修复 `libmfnr_network.so` 两阶段共享 `DenoisingResource`（保留原地更新的 `var_scale ≈ 1/N`）与 `MfsrPostFilter0_IPE3_cam0`（`feature2=13`, `EdgeMode=2`, `CAC=2`），以及 `MAP_SHARED` Jetsam 预算稳控；
     - **Wave 35–40 活体实拍突破与根因修复（已于 `main` 源码验证）**：
       - **原厂 HDR（`libmfnr_network.so`, `USED_STOCK_SO=1`）活体实拍打通**：修复 `N=1` 误入浮点 ABI 导致的 `+0x271974` `SIGSEGV`、修正 `STAGE3_HDR` 真实 OpenCL SVM 预算（`140/136 MiB`，彻底消除第 11 次 `tone_map_raw` `svmAlloc` 饿死导致的全黑帧）、为 `1N+1S` 启用 `MfsrPostFilter0`（`feature2=13`）恢复清晰锐度，并对 `preview_brightness` / `adrc_gain` 去偏置与限制 `post_drc <= 1.15f`，彻底根治暗部发灰；
       - **5F-MFSR 硬件多帧对齐与单级 ADRC 对账**：移除 `sp_clamp_freerun_adrc` 重复限幅，交由 `cam3ad` 单级软拐点（`drc <= 2.00f`）精确对齐原厂亮度；将 `spg4_verify_ds4_warp_residual` 升级为 2×2 Lucas-Kanade 梯度投影残差（免疫高 ISO 散粒噪声与屏幕 PWM 闪烁，保留 `zncc < 0.72` 鬼影拦截），使原厂 `libswregistrationalgo.so` 5F-MFSR 活体连拍零误拒（`658–1170 ms`）；同时修复 `cam3ad` 10s 空闲释放 M4 SHM 后 `cameracaptured` `SIGBUS`（`0` 崩溃）；
       - **活体桌面高反差实拍对账（P3→sRGB 色彩转换后，剔除原厂底部白色水印条）**：
         - **原厂红魔安卓 1x（基线）**：`Y=95.9, p50=94.6, R/G=0.975, B/G=1.064, dark_noise=0.75`；
         - **Wave 40 iOS 1x Auto（Titan 980 5F-MFSR）**：`Y=99.9–101.9, p50=97.3–99.5, R/G=0.970–0.977, B/G=1.045–1.060, dark_noise=0.14–0.25`（色度与明暗和原厂肉眼高度接近，暗噪更低）；
         - **Wave 40 iOS 1x 原厂 HDR（`USED_STOCK_SO=1, svm=0KB`）**：`Y=100.4, p50=100.5, R/G=0.981, B/G=1.039, clip>=253=0.45%, dk5=1.09%, sharp=14.41`（高光恢复 `90.8%`，100% 裁切显示器中文白字笔画清晰无重影无发灰）；
         - **多镜头实拍**：`0.5x` 超广角（`OV50D40`, `USED_STOCK_SO=1, snr=+10.20 dB, sharp=16.90`）、`2x ISZ`（`cam_id=30, mode 200, sharp=28.74`，100% 裁切可分辨显示器子像素）、前置屏下 UDC（`OV16A1Q` + 原厂 TFLite + `libdehaze_nvx.so 38.6 ms`）均实拍通过；
       - **预览 CPU 与温控优化**：优化 `cameracaptured` 30fps 预览去噪热路径后，预览 CPU 占用由 **`323.9%` 降至 `173%–203%`**（单帧渲染 `7.3–9.6 ms`），整轮 6 连拍期间 SoC 最高温由 **`74.6°C` 压降至 `57.6–64.6°C`**（GPU `56–57°C`）；
       - **离线同 RAW 对账与剩余诚实差距**：单场景静态低反差离线回放保持 `53.133 dB (1F) / 43.36 dB (5F)`，4 镜头 Display P3 + EXIF 完整；**仍待补齐项**：`OFEExecuteIn.pLTMStats` 空间分块 LTMDC 硬件统计尚未接通，大光比户外逆光/极暗夜景/人像肤色尚未覆盖多场景双系统盲测。
  6. **5G/LTE 基带、Wi-Fi 7 (`WCN7860`)、蓝牙 5.4、音频 (`AMIC3`)、USB-C 与深度省电全面硬化**：
     - **基带**：`MPSS 587 ms` 就绪、5G ENDC/LTE/VoLTE/SMS 全通、**`HakiosBaseband wms err = 0`**、`tftp real_err = 0`、`0` SSR，严守 **`LUN 5 (sdf)` 永久只读零写入**；
     - **Wi-Fi (`WCN7860`)**：修复 `ath12k dp.h` 环形缓冲遮蔽，峰值内存 `hp_peak_kib` 压降至 **`39.1 MiB`**、`net:` 日志 `83→3` 行（`-96.4%`）、`L1SS=1`、`tx_drop=0`；补强 WPA2/RSN 4-way 握手 M1 重传 SNonce/PTK 保留与幂等 `install_key()` 短路；
     - **蓝牙 & 音频**：静默线排空 + Stage-2 HCI 帧头重同步将 QCC2072 拉起稳控 **`~1.05 s`（`0` `HCI_RESET` 重试、`rx_lost=0`）**，`bluetool` 改 `posix_spawn` 零崩溃；默认主麦切换至 **`AMIC3`（人声 `+20.8 dB`）** + 15 重静默 DSP 旁路省电；
     - **CPU / UFS / 传感器 / USB-C / 安全**：`core0_idle=2` + Prime CL5 门控拒绝率降 **`-89.3%`**、`batt_dc` 温差 `0.0°C`、`~1.36 W` 深度待机；传感器静止唤醒降 `-98%`、开机 `orient=portrait`、FastRPC `rerr=0`；Dual-CDC USB-C 256 KB 大包回传 POSIX `cksum` 100% 匹配零丢包；`MiniAppleKeyStore`（`Argon2id` + `ACM`）无报错。
- **持续推进中的后续方向**：
  - 📷 **【最高优先级】影像模块“实拍级”原厂完全一致专项攻关**：打通空间分块 `pLTMStats`（LTMDC）硬件/精确统计、对齐活体 3A 与高反差 HDR 包围/多帧融合管线，以真机同机位多场景（高反差亮屏白字、暗光、逆光、日常、多摄）双系统实拍成片对比为最终标准；
  - ⚡ **整机 GPU / 显示多图层 / 视频与异常自愈 / 待机功耗持续演进**（Metal 剩余兼容测试、客户端中途被 `SIGKILL` 强杀后 Iris VPU 软复位自愈、4K60/HDR 录像稳态与系统能效）；
  - 📦 **持续维护 `v58` 系列稳定正式版 Release 预编译启动镜像**。

---

## 二、硬件与系统功能支持矩阵

| 子系统 | 状态 | 实现要点与实测指标 |
| :--- | :---: | :--- |
| **显示与动效** | ✅ 完整 | `1216×2688 @ 120 Hz` 三槽零拷贝硬件 DPU 直扫（`IOMFBNumLayers={MaxNumLayers=1}`、`IOMFBYUVSupportKey=0`，实机酷安 `5,121/5,121` 零拷贝、`fb_fallback=0` 根治撕裂闪屏）、增量多图层持久化与 4 线程 YUV/RGB 合成、真 0-nit OLED 息屏与 `<181 ms` 零残影唤醒、B1-v2 `6.0 pt` 全屏圆角 |
| **GPU（Adreno 830）** | ✅ 完整 | 满血 **`1100 MHz`** + `RedwoodMetal_gpu36`（`main` 新增系统级 `AppleMetalGLRenderer` OpenGL ES 3.0：进程内 DSC `libGLVMPlugin`+`libLLVM` AIR 规范化、`NBTexture swizzleKey`、冻结 `NMB_RUNTIME_ID`；微信零崩溃、`gles3_smoke 10/12`，注：`NBDepthStencil` 深度读写 getter 待补）+ `Turnip gpu23` + `vktest_w25`（0 失败/`wait=0ms`）；`SystemCheck` **`Effects 17/17 = 120.0 fps (0% late)`**、**`Metal 90/98 PASS`（0 崩溃）**、`pre_wakes=2.06%`、`0 faults`、`verify_gpu_live 17/17 PASS` |
| **硬件视频编解码（Iris VPU v3.5）** | ✅ 完整 | 原生系统级 `libredwood-vt.dylib`（H.264/HEVC 4K + 10-bit P010/HLG + 精确 H.273 VUI/CICP + 动态 COMV）；Wave 34 根治酷安 10-bit 实况绿屏、同步 `-12911` 与编码 `HFI_CMD_STOP` 超时；66 路 / 750 帧真机压测 **`0` 绿帧、`SYNC/ASYNC 20/20`、`0` corrupt/timeout/fault/hang/leak、`dec_avg_us=3.07 ms/f`** |
| **5G/LTE 基带与通话** | ✅ 稳健 | `MPSS 587 ms` 就绪、5G ENDC/LTE 双栈数据、VoLTE/IMS、SMS 收发、独立听筒 `Receiver`、`AMIC3` 人声主麦（`+20.8 dB`）、`wms err=0`、`0 SSR`；**`LUN 5` 永久只读零写入** |
| **存储与持久化** | ✅ 完整 | `7.720 GiB` 四层硬件只读 APFS `/` + `5.5 GiB` 原生可写 HFSX+Journal `/private/var`（含 `Files.app` 只读 APFS syncroot/purgeable 兼容）+ `20 GiB` `HKFONT01` CJK 字体；UFS 4.0 `403↔201.5 MHz` + CX/MX SVS 动态调频与暗屏防泄漏零 EIO |
| **触控、触感与温控风扇** | ✅ 完整 | Goodix GT9916 暗屏真断电 + 亮屏并行预唤醒（`touch_sleep=2`, `240 Hz`）；AW86927 每周期一阶差分线性振感；物理静音滑块原生 HUD；红魔主动风扇 PWM 迟滞温控（`hw.nx789j_fan_auto=0/1/2`） |
| **Wi-Fi（WCN7860）** | ✅ 完整 | `ath12k` 80 MHz 2SS + RX A-MPDU、修复 `dp.h` 环形缓冲遮蔽（`hp_peak_kib=39.1 MiB`, `net: 3 行`）、RSN M1 重传与幂等 `install_key()` 加固、Settings 秒扫、WPA2 持久化、PCIe ASPM `L1SS=1`、`tx_drop=0` |
| **蓝牙 5.4 与音频** | ✅ 完整 | QCC2072 `3.2 Mbps` 批量 rampatch + 静默线排空与 Stage-2 HCI 重同步（**`~1.05 s` 拉起、`0` 重试、`rx_lost=0`**）、`bluetool` `posix_spawn` 零崩溃；双扬声器 `AW88261` + 听筒 + `AMIC3` 主麦 + 15 重静默 DSP 旁路 |
| **多摄相机与录像** | ✅ 实拍可用（持续调优） | 4 摄原厂二进制链路（`USED_STOCK_SO=1`、`CAMIOC_G_EEPROM_LSC`、Titan 980 5F-MFSR + `libmfnr_network.so` HDR + `libdehaze_nvx.so` UDC、OIS 闭环、Display P3 + EXIF）；Wave 40 活体桌面高反差实拍 1x Auto（`p50=97.3–99.5, R/G=0.977, dkn=0.14`）与原厂 HDR（`p50=100.5, clip=0.45%, sharp=14.41`）已和原厂安卓（`p50=94.6, R/G=0.975`）高度接近，30fps 预览 CPU 降至 `173–203%` / SoC `57.6–64.6°C`；户外极端逆光/夜景与空间 `pLTMStats` 仍在持续打磨 |
| **传感器、GNSS 与 NFC** | ✅ 完整 | SM8750 ADSP SSC 5/5 传感器（静止唤醒降 `-98%`、开机 `orient=portrait`、FastRPC `rerr=0`）；L1+L5 GNSS+EKF（`ro_diag` 自愈）；ST21NFC ISO-DEP/FeliCa 桥接；`batt_dc` 温差 `0.0°C` |
| **待机功耗、安全与门禁** | ✅ 完整 | `core0_idle=2` + Prime CL5 门控（拒绝率 `-89.3%`）+ 暗屏 `~1.36 W`；`MiniAppleKeyStore`（`Argon2id`+`ACM`）+ `MiniMAC` 源头清零 `AppleImage4`；**`com6_forensics --strict-p1` 全绿（`P0=0 / P1=0`）** |
| **Apple ID 与 App Store（内核透明 FairPlay 解密）** | ✅ 完整 | 纯软件回环 `redwood_anisetted`（`127.0.0.1:6969`）+ 一次性个人 `credential.bin`（[scripts/fairplay/](scripts/fairplay/README.md)）+ `inject_store26` Variant B SINF 透传；Wave 42/43（`main`）升级为 **XNU `apple_protect_pager` 内核内存按页透明解密（`/dev/hakios_fp`、`FP_ARITH=0`）+ `/var/jb` VFS 隔离 + 原厂 `ValCat`/`TeamID`**，零改盘零 `ldid` 重签完整保留官方 CMS 签名与 `cryptid=1`（实测原版微信 28 个二进制 / `42,412` 页实时解密 `err=0`，登录切短信返回保活通过；见 [docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md)） |
| **原生 iCloud 同步与独立 APNs 推送（免 SEP）** | ✅ 完整（非 ADP） | 原生设置登录全绿 + `SecureBackupDaemon (com.apple.sbd)` 33 组标准 PCS 身份落地 + `cloudd` 双 Persona 归一化与 `icloud-content.com` 禁 H3（实测**备忘录 `ZINCLOUD=1` 端到端云同步**）；配合 [scripts/apns/mint_macos_apns_identity.sh](scripts/apns/mint_macos_apns_identity.sh) 一次性签发 `apns_identity.p12` 后，原生 `apsd` 彻底脱离虚拟机直连苹果生产 `:5223` 获取主 Token 与 Per-App Token（零崩溃，`26.6 MiB RSS`，见 [docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)） |
| **本地化、应用与越狱生态** | ✅ 完整 | 原生简体中文 + 拼音；「文件」/系统分享弹窗正常；`/var/jb` 无根越狱（Procursus/Sileo/ElleKit/OpenSSH/TrollStore Lite，`jb-boot` 2.2 ms 快路径） |
| **USB 调试与高速通道** | ✅ 完整 | Dual-CDC：控制台串口（`SXNU1`）+ `hotd` 高速通道（256 KB 大包 `cksum` 100% 匹配、`tx_err=0/rx_err=0/rx_ovf=0`、0.2 秒抓屏、16 路并发 TCP/SSH 隧道）+ USB Host 与只读 USB-PD 遥测 |
| **硬件/平台受限项** | ⚠️ 受限 | iCloud 高级数据保护（ADP）与生物识别（Face ID / Touch ID 依赖 Apple SEP）、iCloud 云盘 FPFS（HFSX 缺少 APFS ioctl `0x80044a48`）、Apple Intelligence / ANE `.hwx`（无 H18 协处理器）、红魔电容肩键/RGB（遵循零盲写原则暂缓） |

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
> - **[GitHub 正式版 Release (`v58-wave40`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave40)** 为最新公开发布的正式版预编译镜像（含 `boot.img`、`vendor_boot.img` 与 `hkfont01.bin`），**免去从头编译 UEFI、XNU、GPU2、相机与基带栈的繁琐过程**；历史版本可见 [`v58-wave34`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave34) / [`v24-all-r5-beta`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v24-all-r5-beta) / [`trial-121`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/trial-121)；
> - **`7.72 GiB` 的 APFS 系统卷 `system-full-t119.apfs` 不随 Release 分发**，需使用合法自备的 **`iPhone18,1_26.6.2_23G90_Restore.ipsw`** 在 Linux / WSL2 中按第六节组装生成（并放入 `./release/`），再通过本节脚本安全刷入。
> - **老用户增量升级（从 `v58-wave34` / `v24-all-r5-beta` / `trial-120` / `trial-121`）**：`boot.img`、`hkfont01.bin` 和 `system-full-t119.apfs` 均未变化，只需下载解压 `v58-wave40-boot-images.zip` 后直接运行第 5 步即可（保留全部 `/private/var` 数据、iCloud/APNs 凭证与越狱环境）。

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

前往 **[Releases (`v58-wave40`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave40)**，下载以下全部文件到仓库根目录的 `./release/` 目录：

| Release 文件名 | 大小 | 用途 |
| :--- | :---: | :--- |
| `v58-wave40-boot-images.zip` | `52.25 MiB` | 内含 `boot.img`（UEFI，`8cef9672...`）、`vendor_boot.img`（`v58-wave40` 正式版全功能合一镜像：免 SEP iCloud 同步 & 独立 APNs 推送 + Wave 40 活体原厂 HDR/5F-MFSR 与预览降温 + 原生 App Store 自动解密 + `RedwoodMetal_gpu35`/Turnip23 + 酷安撕裂与实况绿屏双根治 + 5G/VoLTE，`de81a630...`）及 `payload.json` / `manifest.json` / `vendor_boot.json` |
| `hkfont01.bin` + `hkfont01.bin.sha256` | `73.00 MiB` | `HKFONT01` CJK 中日韩字体包（写入 `unixnu @ 20 GiB`，与 `v58-wave34`/`v24-all-r5-beta`/`trial-120/121` 比特一致） |
| `SHA256SUMS.txt` | `< 1 KiB` | 上述全部 Release 文件的 SHA-256 校验清单 |

使用 GitHub CLI 拉取并解压启动镜像到 `./release/v58-wave40/`（或浏览器手动下载并解压）：

```bash
mkdir release
gh release download v58-wave40 -R GIT-LINCC/nx789j-hakios-ios26 -D ./release
python -m zipfile -e ./release/v58-wave40-boot-images.zip ./release/v58-wave40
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
python scripts/host/run_stage1_trial.py --trial-dir ./release/v58-wave40 --backup-dir ./work/backup --run-dir ./work/run-v58-wave40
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
   # - https://github.com/superboyyy/hakios-arm64e-dada      (SM8750 同源底座，含 mkapfs.py / apfs-tool / unzbm.c / xnu-clang / codesign / userland)
   # - https://github.com/linux-apfs/apfsprogs               (apfsck 镜像校验工具)
   # - https://github.com/UniXNU/UniXNU                      (vendor_boot 打包模块，按需设 UNIXNU_SCRIPTS=/path/to/UniXNU/scripts)
   # - https://github.com/apple-auth/apple-auth @ v0.1.3 + https://github.com/Mbed-TLS/mbedtls @ v3.6.2 (仅从源码重编 redwood_anisetted 时需要)
   # - AEA 解密工具（如 https://github.com/blacktop/ipsw `ipsw extract --dmg fs` 或自备 `aea_decrypt`）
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
| [docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md) & [scripts/fairplay/](scripts/fairplay/README.md) | **原生 Apple ID & App Store 自动解密完整指南**与全脱敏一次性个人 `credential.bin` 跨机提取脚本套件（`prepare_arm64e_relay.py`、`vm_catch_swap.py`、`probe_export.go`、`probe_arm64e_main.go`） |
| [docs/icloud_apns_guide.md](docs/icloud_apns_guide.md) & [scripts/apns/](scripts/apns/README.md) | **免 SEP 原生 iCloud 同步与独立 APNs 推送完整移植指南**与全脱敏 macOS 一次性独立 `apns_identity.p12` 签发套件（`macos_apns_mint.m`、`mint_macos_apns_identity.sh`、`macos_nac_relay.m`、`apns_courier_bridge.py`） |
| [docs/issue_tracker.md](docs/issue_tracker.md) | 完整研发演进台账（`trial-41` → `v58`）、上游吸收矩阵与问题闭环记录 |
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
| `userland/` | `init.c`、`var_store.c`、`hotd.c`、`font_load.c`、`pandora_sink.c`、`camera_isp.c`、`redwood_anisetted.mm`、`redwood_fpdec.c`、`inject_store26.m`、`inject_fp26.c`、`inject_tweaks_nx789j.c` 等 |
| `scripts/host/` | 跨平台便携备份与刷机工具：`backup_stock_slots.py`、`flash_hkfont01.py`、`flash_system_full_t119.py`、`run_stage1_trial.py`、`slot_retry.py`、`hot.py` |

---

## 八、开源协议与多协议边界说明

- **本仓库原创代码、补丁、脚本与文档**采用 **[Mozilla Public License 2.0 (MPL-2.0)](LICENSE)** 开源（见根目录 [LICENSE](LICENSE)）。`MPL-2.0` 为文件级弱 Copyleft 协议：任何对本仓原创文件的修改在分发时均须开源对应文件的改动，同时允许与不同协议的文件合法编译链接。
- **第三方与上游衍生组件**继续遵循各自的原始开源协议（不改变其原有版权与协议声明）：
  - `patches/xnu-12377/` 中源自 Apple XNU / HFS（如 `added/bsd/hfs/`）的代码：**`APSL-2.0`**（Apple Public Source License 2.0）；
  - `patches/uefi-nx789j/`、`loader/` 及 UniXNU / EDK2 UEFI 衍生代码：**`BSD-2-Clause-Patent`**（`dualboot/` 中参考 `Visor-BootManager` 的字体原语为 **`BSD-2-Clause`**）；
  - `usbcdc/`、`patches/xnu-12377/added/bsd/miscfs/apfs/libdeflate/` 及标注 `SPDX-License-Identifier: MIT` 的引入文件：**`MIT`**；
  - `patches/gpu2/` 对应的上游图形栈补丁（`AdrenoMetal`、`metal2vulkan`、`Mesa Turnip`）及外部依赖工具：遵循各自上游仓库协议。

---

## 九、上游社区致谢

本项目深度站在开源社区肩膀上推进，特此致谢：
- [UniXNU](https://github.com/UniXNU/UniXNU) / [UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng) / [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) / [metal2vulkan](https://github.com/UniXNU/metal2vulkan)
- [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada)（SM8750 同源底座）与 [iola1999/hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel) / [hackios-xnu-userland](https://github.com/iola1999/hackios-xnu-userland)（SM8750 电源/UFS/触感/GPU 回收上游设计参考）
- [IO-ZetZor/Visor-BootManager](https://github.com/IO-ZetZor/Visor-BootManager)（`BSD-2-Clause`，可选双系统菜单子像素字体原语与 JetBrains Mono 字库）
- [DrWhax/unfairplay](https://github.com/DrWhax/unfairplay)（FairPlay `SC Info.sidb` 离线个人凭证恢复参考，配合 `scripts/fairplay/` 使用）
- `Mesa Turnip (Freedreno Gen8)`、`apple-oss-distributions/hfs`、`Procursus`、`ElleKit`、`Sileo` 及所有开源社区贡献者。
