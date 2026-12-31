# NX789J iOS 26 (`hakios` / `arm64e`) 双系统移植

> **[简体中文](README.md) | [English](README_EN.md)** · **[GitHub Releases 镜像下载](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases)**

在 **努比亚红魔 10 Pro（`NX789J`，Snapdragon 8 Elite / SM8750，Adreno 830）** 上运行原生 **iOS 26.6.2（`23G90`，`iPhone18,1`，XNU `12377.121.6`）** 的源码、补丁与刷机工具链。采用 **Slot A（iOS 26）+ Slot B（原厂 Root Android 15 保底）** 双系统方案，不修改 Android 系统与数据分区。

> **关于 AI 参与撰写与结果口径的说明**：本仓库的文档、更新记录与部分说明由 AI 协助撰写，部分表述可能偏乐观或仅对应特定测试条件（例如相机多帧/HDR 目前主要验证了暗室桌面高反差场景，户外逆光、极暗夜景与人像肤色仍可能与红魔原厂安卓相机存在明显差距）。文档内容仅供参考，请以真机实际体验为准。

> **仓库范围与风险提示**：Git 仓库仅存放源码、补丁、脚本与文档；[Releases](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases) 仅提供启动镜像（`boot.img`、`vendor_boot.img`）与 CJK 字体包（`hkfont01.bin`），**不分发**由 Apple IPSW 生成的 `7.72 GiB` 系统卷（需使用自备原厂 IPSW 本地组装）。刷机存在变砖风险，操作前请完整备份 Slot A/B，并严格禁止写入 `LUN 5 (sdf)`。

---

## 一、版本与主分支进展（`main` & 最新 Release: `v78`）

最新正式预编译 Release 为 **[`v78`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v78)**（`2026-12-27`）。`main` 分支最新突破（`v78` 之后，可从源码构建）与 `v78` 主要更新如下：

- **全栈零虚拟机原生 iMessage（PQ3/Tetra 双向加密同步）与原生 FaceTime 音视频全通（`main`）**：
  - **iMessage（Apple ID 邮箱，`com.apple.madrid`）**：扩展 `userland/redwood_nacd.mm` 支持 `op="ids-validation"`（在端侧 Unicorn ARM64 W^X 引擎中按需签发 IDS `validation-data`），在 `userland/inject_store26.m`（`g_is_identityservicesd`）补齐软件紧凑 EC-P256（`SecKeyP256Private`）、`IDSValidationQueue` 桥接、`Mac14,2` 元数据对齐、全量 5 类 `wantsBAASigning` 豁免（覆盖 `FTIDSMessage` / `IDSProfileValidateInvitationContext` / `IDSProfileGetDefaultInvitationContext` / `IDSAuthenticateMessage` / `IDSAuthenticateUsersMessage`），以及非 SEP PQ3/Tetra `SecKeyCreateWithData` 与严格限定于 `MessageProtection.__TEXT` 调用方的 `toid` 属性合成；实测 `PQ3_TETRA_UNSEAL_PASS`、`registeredNGM: YES (v13)`、`IDSIDQuery(com.apple.madrid) = 1`，**跨设备收发 iMessage 实时送达并双向同步**，`apsd`/`imagent`/`MessagesBlastDoorService`/`IMDPersistenceAgent` 零崩溃；
  - **原生 FaceTime 双向音视频通话、声学回声消除与通话记录闭环（`com.apple.ess` / `com.apple.private.ac` / `multi`，Waves 88–93）**：
    - 在 `loader/loader.c` 补齐 `arm-io/isp` `camera-front = 1` 与 `/product/audio` `acoustic-id = 8021`（激活 V53AP 原厂 `VoiceProcessor` `AID8021/VPVX`），经原生 `CNFRegController` 激活获 **`RESP st=0`** 签发全量证书；
    - **双向 1080p30 H.264 视频与正常来电响铃**：新增 `userland/inject_avc26.c`（`libredwood26_avc.dylib`，仅作用域 `avconferenced`，支持 `REDWOOD_AVC_FIX=0`）将 `VCEncoderUsage` 对齐至标准 ITU-T H.264 `usage=0` 并在 `FLS2` 剔除高通 Iris VPU v3.5 不支持的 Apple 私有 `RVRA1/VRAE/CH1` 与 TX 私有标记，配合 `userland/iris_vt_encoder.c` 规范化 `com.apple.videotoolbox.videoencoder.{h264,hevc}` 编码器 ID，根治发流 0 FPS（`-12902`）、收流抹布涂抹与对端不响铃问题，双方来电提醒与 1080p30 双向高清画面全通；
    - **免提回声消除（AEC）与物理隔离**：在 `userland/init.c` 与打包脚本联合挂载原厂 `AID8021/AU/weights`（CPU `MIL2BNNS`，零 ANE 依赖）；在 `hakios_dada_audio.c` 校准语音模式 WCD9395+TXM 麦克风增益 **`-33 dB`**（对齐 VPVX `ulpg=+30.0 dB`，相机/语音备忘录零回归）、关闭 `VOICE_SPEAKER` 非线性下行限幅，并默认启用**免提异端底扬单声道**（`voice_spk_mono_bot=1`，静音距顶麦 `AMIC3` 仅 `5 mm` 的顶扬 `0x34`，由 `163 mm` 远端底扬 `0x35` 混音发声，零近端人声损失获得 **`-18.5 dB`** 物理声学隔离），配合 `userland/audio_plugin.c` 实测锁定因果同步甜点 `LATENCY_SPK_DEV_NORMAL = 2640`（`time_delta = 43.0 ms`）；真机实测满音量 VPIO ERLE 达 **`31.93 dB`**、孤立空间异端通话完全消除对端回声与鼠标点击回声（近距贴机防啸叫进阶对齐与多麦探索记入 `P3-8f` 待办）；
    - **通话记录持久化（Wave 93）**：将 `com.apple.CallHistorySyncHelper` 永久移出 XPC 黑洞并从 23G90 按需净化恢复（`RunAtLoad=False / KeepAlive=False`，剥离 `.aps`/`pairedsync`/`LaunchEvents`，Jetsam 升至 `48/32 MiB`），冷启自动建库 `/private/var/mobile/Library/CallHistoryDB/CallHistory.storedata`（`DatabaseVersionPerm = 43`，8 表全齐、零崩溃），FaceTime 与电话最近通话正常持久化；
  - **第三方神经网络输入法稳定防掉线（Wave 94）**：真机日志证实微信输入法（`wxkb_plugin`）在加载本地 TFLite 神经网络模型与大词库敲键 2–3 秒内 `phys_footprint` 冲至 `264–265 MB` 撞穿 `ActiveHard 256 MiB` 硬限额并触发 32 线程告警导致切回系统键盘；已在 `sysopt_rootfs_patch.py` 将 `Extension.Override["com.apple.keyboard-service"]` 提升至 **`ActiveHard 512 / InactiveHard 384 / ThreadLimit 64`**（同时排除 Metal 初始化 `+1.90 MiB` 与 HFS `mmap` `+0.11 MiB` 记账异常）；
  - **SIM 手机号绑定（`P3-8c` 待办）**：`inject_store26.m` 默认回落原厂 `Preflight` 透传（零后台轮询、零误扣国际短信，支持 `/private/var/hakios_sapd/ids_pnr_mode.txt` 按需调试），当前中国联通 `46001` 免短信 TS.43 返回 `6002 STATUS_DISALLOWED_ACTION`、原厂 `id-preflight` 因 `Mac14,2` 头返回 `st=6001`、直发 `+44` 经 VoLTE IMS 获 `RP-ACK` 但未收到境外 `REG-RESP` 回传，故手机号注册保留作独立后续专题（详见 **[docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)** 与 **[docs/stock_parity_roadmap.md](docs/stock_parity_roadmap.md)**）。

- **App Store 多地区账号无痛热切（「商店分身」`RedwoodStoreSwitch.app` + CLI）与原生 iOS `fast` 认证链路根治（`main`）**：
  - 新增纯本地原生 UIKit 应用 `RedwoodStoreSwitch.app`（「商店分身」，通过 `/redwood/bin/redwood_store_switch install-app` 部署至 `/var/jb/Applications`）与同源 CLI `/redwood/bin/redwood_store_switch`（`userland/store_switch/`，零 `PrivateFrameworks` 静态链接），严格仅作用于生产 `com.apple.account.iTunesStore` 账号，**绝不触碰主 iCloud（`AppleAccount`）、AuthKit（`idms`）、设备 ADI `profile.bin` 与 `apns_identity.p12`**，无任何后台定时轮询或保活切号；
  - 配套 `accountsd` 10 秒单 UUID 安全驻留钩子（`park_guard.json` + `.hook_ready` 严格 PID 校验 + `AMSAccountNotificationPlugin` / `AMSLogoutTask` 保护），切号与「添加新地区账号」暂存期间完整保留非活跃账号的 Keychain `secureToken` 与隔离 `AMSCookieDatabase`，实现多区（支持 23 组官方 Apple Storefront ID，含国区/美区/土耳其/台区/港区/日区等）同时保持 `auth=1 tok=1 ck=1` 免密秒切；支持「桌面图标一键秒切另一区」模式、SpringBoard 长按快捷菜单直达与返回前台自动刷新；
  - 升级 `redwood_anisetted` 与 `appstored` FairPlay 自动签发至**按 DSID 维度独立门控**（移除旧全局 `.rw_fpdec_armed` 拦截，改用进程内 8 槽 `g_fp_enroll_done_dsids` + `redwood_anisetted` 按 DSID 权威判重），各区已装 App 天然并存、新地区账号首次下载自动签发独立 `/private/var/hakios/fairplay/<user8>_<key8>.cred` 并接入内核 `/dev/hakios_fp` 按页透明解密；
  - **恢复默认原生 iOS `/auth/v1/native/fast`（全链路零 `dt:1`）并拆分 `cb_skip` 防风暴守卫**：根治早期引入 macOS `mac-fast` / `(dt:1)` 引发的三连发回归（`appstored` 报 `"Fairplay 故障"` Code=305、`accountsd` 只拿 `mz_at0_fr` 不刷新 iOS `mz_at0-<pod>` 导致 `MZBuy failureType=2071` 死循环、以及 `,13 ↔ ,29` 商店重载；单账号同样受益），`dt:1` 收紧为仅显式配置 `mac-fast` 时才于 `accountsd` 启用；同步拆分本地静默防风暴与用户交互输密冷却（始终保留服务端 `429 / Retry-After` 硬冷却），并保留 `-[ACAccount ams_setStorefront:forMediaType:]`（`rw_store_normalize_ios_storefront`）作防御性后缀兜底（完整说明、命令与避坑清单见 **[docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md)**）。

- **彻底根治冷启 `AKUnderlyingADIErrors -45017 -> AKAnisetteError -8025/-8001 -> -7018`「更新 Apple 账户设置」弹窗（`main`）**：
  - 将 `userland/com.redwood.anisetted.plist` 设为 `RunAtLoad=true`（保留未配置 `/private/var/hakios_sapd/anisette_url.txt` 默认静默退出 0 门控），确保 `redwood_anisetted` 先于 `akd`/`accountsd`/`cloudd` 拉起并就绪；提升 `listen` 队列至 `64` 并将 `/v1/fairplay/{scan,decrypt,auto_enroll}` 与 `/reprovision` 卸载至有界后台工作线程（上限 8），避免长任务阻塞 Anisette / `/login_code` 响应；
  - 在 `userland/inject_store26.m` 为 `127.0.0.1:6969` 新增直连 POSIX 回环 HTTP/1.1 客户端（绕过 CFNetwork/NWPath `-1009` 与系统代理）、缩短回环退避/加入 25 秒末次有效快照兜底，配置 Anisette 时严格禁止回退至无 SEP 硬件 `AKADIProxy`（返回瞬态 `NSURLErrorDomain -1004` 而非永久 `-45017`），并补齐 23G90 `akd` 剩余 6 个 `AKNativeAnisetteService` / `AKAnisetteProvisioningService` 内部入口；NX789J 冷启全量审计 **320,333 条**统一日志实证 **`-45017 = 0`、`-8001/-8025 = 0`、`-7018 = 0`、`:6969 Connection refused = 0`**，`CoreFollowUp/items.db` 零新增 `RenewCredentials`（详见 **[docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)**）。

- **全网首发：纯开源免 SEP 自充 Apple ID 2FA 受信任设备（`main` / `f153b34`）**：
  - 彻底突破非 SEP 硬件无法充当 Apple ID 双因素认证（2FA）受信任设备的限制（传统方案均因原生 `ADIGenerateOTPCode` 报 `-45017 -> AKAnisetteError -8004` 而只能静默拦截 `cmd=100`）：基于 Clean-Room 推导的确定性公式 `code = be64(SHA-1(otp16 || mid60)[0..7]) % 1_000_000`，在 `userland/redwood_anisetted.mm` 中以零苹果二进制、零 CPU 模拟的纯 RFC 3174 SHA-1 实现严格回环端点 `GET 127.0.0.1:6969/login_code`（`POST` 返回 `405`、`Cache-Control: no-store`、栈缓冲即时擦除、日志零打印明文码，`/health` 输出 `"login_code":true`）；
  - 在 `userland/inject_store26.m` 挂钩 `akd` 唯一总入口 `+[AKAppleIDCodeGenerator generateLoginCode:]` 并默认放行 APNs `command == 100`（`AKPushMessageCommandShowLoginCode`，保留紧急回退开关 `/private/var/hakios_sapd/disable_self_2fa`）；兼容 Mac ADI 与原生 iOS ADI；
  - **NX789J 真机 + 苹果生产网页实测通过**：手机设置 → 双重认证设备页显示「此设备为受信任设备，可以接收 Apple 账户验证码」，网页登录 `account.apple.com` 时本机直接弹出原生「允许 / 不允许」地图弹窗并生成 6 位验证码，**苹果生产服务器直接验证通过完成登录**（完整算法、挂钩锚点与跨项目移植清单见 **[docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)**）。

- **`apple-auth v0.1.6` 原生 iOS ADI、全同步/CDP 守护进程身份对齐与「iPhone 尚未激活」弹窗治理（`main` / `3f05fa1` + `0bebe78`）**：
  - 将 `patches/apple-auth-store-v1-md.patch` 变基至 **`apple-auth v0.1.6`**，在 `redwood_anisetted.mm` 新增原生 **iOS 软 ADI（`platform=3`，`<iPhone18,2> <iPhone OS;26.6.2;23G90>`、`X-Apple-I-Locale`、10 位合成序列号、Base64 `X-Apple-I-MD-LU`）** 并自动无损识别既有 Mac `profile.bin`（支持 `/private/var/hakios_sapd/adi_platform.txt` 与 `/reprovision?platform=iphone|mac` 切换）；
  - 将 HTTPS `*.icloud.com` 身份对齐与 BAA 豁免扩展至全部 15 个同步/CDP 守护进程（新增 `bird`/`cloudphotod`/`syncdefaultsd`/`dataaccessd`/`calaccessd`/`ProtectedCloudKeySyncing`/`cdpd`/`icloudmailagent` 与 `dyld` 延迟镜像监听），收紧 `CDPDFollowUpController -postFollowUpItem:error:` 守卫并修复 `C2RequestOptions -copyAndDecorateRequest:` ARC `ns_returns_retained` ABI，大幅消除运行期反复弹出的「更新 Apple 账户设置」与偶发重新登录提示；
  - 在 `libredwood26_t112.dylib`（`scripts/userland/build_inject26_t112.py`）默认钩住 `-[SBTelephonyManager _provisioningUpdateWithStatus:slot:]`（回退开关 `RW_SB_PROV_GUARD=0`），优雅抑制运营商 OTA 触发的「iPhone 尚未激活」弹窗且零影响 SIM/5G/VoLTE/短信。

- **`NativeMetal A830` 原生 GPU 驱动视觉零缺陷闭环与默认全面切换（`main` / `16adafe` + `1af2863`，P2-7h / P2-7i）**：
  - 基于上游 `UniXNU/NativeMetal` + Mesa 完成纯 `AIR -> NIR -> IR3 -> PM4` 动态库 `libNativeMetalA830.dylib`（零 Vulkan / Turnip / LLVM / PrivateFrameworks 链接，零内核 ABI 变更），并在 `RedwoodMetal_gpu67` 中**默认全进程切换至 NativeMetal A830**（完整保留 `Turnip gpu42` 零重刷回退与 `NX_GPU_BACKEND=m2v` / `nativemetal=0` / `nx_nativemetal.conf` 逃生开关）；
  - 根治 Adreno 830 L1 抢占故障（`pre_flt=0`、`ring_flushes=0`，实机累计 155 万次提交零故障）、`ib_writer.cpp` A8XX 分箱违例与 `QCTDD10982019` 勘误，实现无锁直通 `wait_fence_redwood_raw` 消除 20–140 ms P99 尖刺，补齐 RE4 A8XX VS 双波再汇聚防发丝拉丝、广义纯 GPU 2-Plane YCbCr CSC（204/204 ASan/UBSan）、PR #146 线性纹理子矩形拷贝、XR10 载体与 iOS 26.6.2 OpenGL ES `GLIR`（`/usr/lib/libLLVM.dylib` + `yInvert` + `swizzleKey`）；
  - **NX789J 真机终验超越 Turnip 基线**：`Redwood3DBench` 跃升至 **`339.5–347.0 FPS`（`p99` 由 `140.2 ms` 降至 `3.89–4.12 ms`，-97%）**、120 Hz 桌面 `>18 ms` 掉帧 **-78.1%**；《鸣潮》暖启着色器编译压至 **`16.06 s`**（超越 Turnip `18.39 s`）、Footprint **`2,332 MB`**（较 Turnip 省 **`2.56 GB`**）、登录 **`86.6 FPS`** / 大世界 **`60–62 FPS`**；《生化危机 4》3D 森林 **`31–34 FPS`** 零拉丝零抽搐；全应用矩阵 12 款应用（B 站 **`60–64 FPS`** 全彩正向视频与弹幕、酷安 **`108 FPS`** 视频与 HDR/6 图、苹果地图路网字形、相机 **`32 FPS`** 零蓝线、小黑盒 `114 FPS`、地铁跑酷 `114–120 FPS` 等）纹理失败 **`233 -> 0`**、全程零黑帧（详见 [docs/stock_parity_roadmap.md](docs/stock_parity_roadmap.md)）。

- **大型 3A 游戏降温与缓存零翻代、系统合成器轻量特化、USB 自愈死锁根治、息屏唤醒与 UFS 4.0 链路防跌速根治（Wave-67 ～ Wave-74c，`v78`）**：
  - **重度 3D 游戏长跑降温（Wave-73）+ 3A 着色器缓存零清零/零翻代与旧版 AIR 兼容（Wave-74 / Wave-74c，`RedwoodMetal_gpu66`）+ 隐性排雷（P2-7d）**：在 `hakios_dada_cpu.c` 新增全档帧率余量调频（30/60/90/120 FPS，20 ms 复杂场景瞬时解锁）、DDR 峰值按需退峰与平滑热阶梯前移（`hw.nx789j_game_pace`），实测《鸣潮》60 FPS（`62.6 FPS`）GPU 稳落 `660 MHz` 甜点、电池由 **`46.0°C`（悬崖降频）降至 `43.0°C`（平稳运行）**；在 `RedwoodMetal_gpu66`（锁定 Runtime ID `g63-b7f25b7df24e` 零重编）实现 3 域 `VkPipelineCache` 隔离（`daemon 2.8M / app 207K / game 415M`）、3A `VkPipelineCache` 上限可配并抬至 **`1024 MiB`**、全局共享目录全进程 `M2V_SHADER_CACHE_MB` 对齐至 **`2048 MiB`**（单代 `1024 MiB` 完整容纳《鸣潮》`685 MiB` 工作集，彻底消除 `768 MiB` 下单代 `384 MiB` 触发的 2 次自我翻代清空与 `flock` 迁移锁串行化）、共享盘 LRU 保底 **`3072 MiB`** 并跳过活跃 `gN/`、`MESA` 抬至 `1024M`，实测《鸣潮》19,799 条启动 PSO 由旧版 **`95–140 s`**、初版 `51.46 s` 降至首轮归并 **`33.08 s`** 与次轮稳态单代热命中 **`18.39 s`**（`1,077 PSO/s`、**0 翻代、0 字节新增写入**、总缓存稳守 `1,462 MiB` 零膨胀）；同步合入 4 项上游旧版 AIR 2.0–2.3 兼容补丁（`083f9e71`/`8ce2552b`/`973816a1`/`dc321365`）、修复 Wave-62 纯快充 `38°C` 误停充、优化 `V53.plist` `InactiveSoft=384 MiB` 与通用静态引擎识别；
  - **DWC3 USB 自愈死锁根治（Wave-74b）**：对齐 Synopsys DWC3 规范与 Linux 主线，根治实机 `phase=6 / err=11 / cr=-3` 静默掉线死锁（先唤醒 USB2/PIPE3 PHY、写 `DCTL` 屏蔽 `ULSTCHNGREQ`、轮询 `DSTS.DEVCTRLHLT` 期间持续排空 `GEVNTCOUNT`、`dwc3_stop` 完整停机、自愈路径 `DWC3_INIT_FLAG_FORCE_RECOVER` 强制 `SETSTALL+CSFTRST` 破局、跨核原子快照消除假 `phase=0`）；真机连续 3 轮 `hw.nx789j_usb_recover=1` 压测 **`rec=3/3/0`**（131.5 ms，每轮 3.5–3.9 s 自动拉回 Windows 全 5 接口零 Code 43）；
  - **系统合成器独立轻量管线缓存、核心 UI 预热清单瘦身与过期缓存自动回收（Wave-72，`RedwoodMetal_gpu65`）**：在 `metal2vulkan-runtime/src/cache.rs` 与 `g1-RedwoodMetalPlugin.mm` 新增同驱动 `M2V_PIPELINE_CACHE_SCOPE=daemon` 隔离（熔断开关 `m2v-daemon-pcache=0`），将 `backboardd`/`SpringBoard`/`redwood-metal-primer` 隔离到仅 `840–921 KiB` 的独立 `pipelines-daemon-*`，彻底避免系统合成器加载重型 3D 游戏 `70–109 MiB` `VkPipelineCache` 导致 Turnip 反序列化膨胀（同时原样保留 `Runtime ID = g63-b7f25b7df24e`，游戏着色器 100% 保持热缓存、零重编）；将内置 `__primelist` 从 129 库（含 Watch/Fitness+/75 MiB `MPSNDArray`，冷预热 `1,387.9 s` / 23.1 分钟）精简为 28 行核心桌面/UI 清单（实命 22 库、`stat-failed=0`，热扫 `5 ms`、冷 `VkPipeline` 生成 `4.59 s`）；在 `RedwoodDiskCacheLRU.h` 新增 `reapStaleRuntimeCaches()`（熔断开关 `gpu-cache-gc=0`）开机自动回收废弃 `runtime-*` 死目录、`pipelines-<pid>.log` 并压缩追加型 `prime-*` 历史（`20.4 MiB → 1.22 MiB`）。NX789J 真机实测开机自动清理 **`~266 MiB`** 死缓存，**`backboardd` 常驻内存由 `339.8 MiB` 骤降至 `90.1 MiB`（-249.7 MiB / -73.5%）**，在《鸣潮》满负载运行（游戏缓存涨至 `109 MiB`）时仍稳定在 `~130 MiB`、`0` 崩溃；
  - **UFS 4.0 活跃链路防跌速根治 & 只读 UniPro `DME_GET` 遥测（Wave-71）**：根治长时间使用并经历上千次暗屏周期后存储读写无报错骤降至 `~608 kB/s` 的隐性卡顿问题——真机实测控制器 `DME_VS_CORE_CLK_CTRL (0xD002)=0x1930000`（`403` cycles/μs）与 `PA_VS_CORE_CLK_40NS (0x9007)=0x10`（`16` cycles/40ns）严格绑定 `403 MHz`，而原 `ufs_v24` 在 `ah8_en=0`（未进 Hibern8）下默认反复切换 RCG `403↔201.5 MHz` 与 `CX/MX NOM↔SVS`，违反上游 `ufs-qcom.c` 时序规范并诱发 M-PHY/UniPro 链路静默跌档。Wave-71 将 `ufs_scale` 默认值改为 `0` 并以 Hibern8 就绪强门控（对齐上游 `iola1999`，完整保留 `ufs_power=1` 动态 RPMh BCM 带宽回收），新增实时硬件 RCG 回读、`slow_r` 慢读计数与只读 `hw.nx789j_ufs_link`（仅 W1C `IS.UCCS` bit 10、绝不触碰读清错误寄存器）。真机过 60 s 宽限期息屏静置 + 5 轮亮灭屏联测确认链路恒定 **HS-G5 Series-B × 2 lanes**（`tx_g=5 rx_g=5 pwr=0x11`、`scale_dn=0`），裸盘读速恢复至 **611–654 MB/s**（提升 **>1,000×**）、写速 **799–906 MB/s**、`0` 读写报错；
  - **边缘触控跨锁屏唤醒失灵 / 黑屏转圈根治 & 共享缓存防驱逐（Wave-70，`RedwoodMetal_gpu64`）**：在 `redwood_input.c` + `hakios_dada_dpu.c` 实现锁屏前主动安全释放活动触点（亮屏按下电源键即清零 `touch_hb_mask`，短按合成补齐 `16 ms` 排空，并自动豁免截屏组合键、长按电源及双击取消锁屏）、`650 ms` 息屏淡出过渡抑制与暗屏 `<5%`/`>95%` 极边缘掌缘防误唤醒（提供 `hw.nx789j_touch_guard` 遥测与 `touch_lock_guard=0` 回滚）；在 `hakios_nx789j_touch.c` 关断暗屏 125 Hz 静止保活并将暗屏掌缘延迟休眠封顶 `300 ms`；在 `RedwoodMetal_gpu64`（`g1-RedwoodMetalPlugin.mm`）为全局共享 `/private/var/mobile/Library/Caches/RedwoodMetal` 强制设置 `1024 MiB (m2v) / 768M (mesa)` 磁盘 LRU 下限，避免 `AppMedium`（如支付宝/Spotlight 192M）或守护进程（384M）驱逐大型游戏 PSO 缓存。真机实测边缘握持跨锁屏→单按唤醒由修复前 **0/1 必现卡死** 提升至 **10/10 连续秒亮**（`TouchSuppression=0`、`backlight dim/off=0`、`dark_wake_wd recoveries=0`，GT9916 25/25 暗屏断电休眠/64–66 ms 唤醒，`AlipayWallet` 启动后共享 `m2v` 652 MiB 零驱逐）；
  - **`RedwoodMetal_gpu64`（含 `gpu63`）+ `Turnip gpu42` 图形栈提速与内存瘦身（Wave-68r4 + Wave-69 + Wave-70）**：在 `NativeBridgeMetalFrontend.mm` + `metal2vulkan` 实现 `.metallib` POSIX 只读 `mmap` 零拷贝与 `MADV_DONTNEED`（《鸣潮》`MALLOC_LARGE` 从 `4,001 MB` 降至 `23 MB`），移植上游 5 参数 `llvm.memset/memcpy/memmove` 升级；新增 4 线程限并发异步管线编译池（`NBAsyncPipelinePool`，每线程 4 MiB 栈防 iOS GCD 栈溢出、`[d copy]` 快照与 `@autoreleasepool` 隔离）、`Library::function` O(log N) 排序索引、`RenderCompiled::finish()` 编完即刻释放 Turnip `vk::ShaderModule` SPIR-V 副本以及 HeavyGame 大缓存配额（`m2v 768M / disk LRU 1024M / mesa 768M`）。真机实测《鸣潮》v4.0.1 19,799 条 PSO 编译从 **`655.71 s` 降至 `111.33 s`（提速 5.89×）**，编译期帧率由 **`2.9–5.0` 升至 `17.9–18.6 FPS`**，编完后 `MALLOC_SMALL` 从 **`2,337 MB` 降至 `1,065 MB`（-1.27 GB）**、总 Footprint 从 **`3,484 MB` 降至 `2,147 MB`**、峰值电池从 **`44.0°C`（四级限频）降至 `38.0°C`（零限频）**；
  - **显存记账、8 GiB 压缩池与防黑屏转圈（Wave-67 + Wave-68）**：`RedwoodGPU` 补齐 `kIOMemoryPurgeable` + `kIOMemoryLedgerTagGraphics` 逐进程显存记账与无死锁回收，移除遗留 `vm_compression_limit=262144` 恢复原生 8 GiB 压缩池；对齐苹果 `RELEASE` 内核禁用 `DEVELOPMENT` `proc_memstat_skip()` 免死金牌、抑制 `>=1 GiB` corpse 派生并增加 Band 100→140 击杀防级联缓冲，根治重型 3D 游戏 OOM 拖垮 `SpringBoard`/`backboardd`；
  - **DWC3 USB 两阶段自愈（Wave-68）**：新增 4 秒枚举卡死看门狗与 `hw.nx789j_usb_recover` 两阶段软拔插自愈（屏蔽中断静默 `DCTL.RUN_STOP=0` 120 ms → `CSFTRST` 保留 SMMU 旁路 → 唤醒 COM7/NCM/MTP，纯充电头/OTG 免疫），消除异常卡顿后的 Windows 侧“无法识别的 USB 设备（Code 43）”；
  - **RE Engine 时基兼容（`e28ebdd`）**：新增按进程 `52/1` `mach_timebase_info` 兼容分支，解决 19.2 MHz 32 位计数器溢出导致的《生化危机 4》过场抽搐与卡死。

- **全平台原厂体验对齐专项（Wave-60 ～ Wave-66，`v78`，详见 [docs/stock_parity_roadmap.md](docs/stock_parity_roadmap.md)）**：
  - **Wi-Fi 7 数据面重构（Wave-60/60b）**：合入上游 `UniXNU/Ath12kWifi` 4096/2048 RXDMA 环、12288 `rx_desc`、2048 槽 O(1) `sk_buff` 池与内联非 EAPOL 快路径，默认开启 RX+TX 双向硬件校验卸载；实测 6 秒 LAN 均速 `23.60 MB/s`（峰值 `27.04 MB/s`）、`+0` 乱序/`+0` 重传/`+0` 软校验，下载期间 CPU 从 `95% @ 1.36 GHz / 86.4°C` 降至 `0% @ 384 MHz / 37.0°C`；
  - **UFSHCI 4.0 原生 31 槽并发读写（Wave-61）**：打通 SM8750 UFSHCI 4.0 原生硬件并发驱动与 16 槽写公平上限（保留 `>=15` 槽给 UI/APFS 读，严守 96 GiB `unixnu_var` 四层写锁与 LUN 4/5 只读），实测 512 MiB `fsync` 达 **`1.4 GB/s`**、4 线程并发写达 **`2.89 GB/s`**、写盘阻塞由 `46.1 s` 降至 `0.19 ms`；同步完善 `V53.plist` 预算，`gamepolicyd` 崩溃由 `102x/day` 归零；
  - **2S 双电芯 PD/PPS 温控、充电上限与红魔充电分离（Wave-62）**：对齐原厂 `qti_battery_charger.ko` 20 档温控 FCC 曲线、亮屏同步、健康充电上限（`hw.nx789j_chg_limit_soc`）及游戏自动充电分离旁路供电（`hw.nx789j_chg_bypass=2`，带 20% 低电迟滞防呆与关机强制恢复，`wr_err=0`）；
  - **双 1115K SmartPA 声学与自适应低延迟游戏音频（Wave-63）**：对齐对称双扬增益（`32768/32768`）、120 Hz 防冲程低频回收与 `+9 dB` 响度，支持横屏声道翻转及游戏自动 `40–60 ms` 低延迟音频路径（零欠载、零削波）；
  - **AW86927 线性马达 Boost / VBAT 补偿与 CoreHaptics 锐度分化（Wave-64）**：对齐实测谐振频率 `f0 = 169.3 Hz`，实现短振 Boost（`0xC8`）/ 长振 Bypass（`0x48`）、空闲态 10-bit VBAT ADC 采样补偿与 4 档锐度波形分化；
  - **RM692H5 动态降刷、户外 HBM 激发与护眼调光/ACL（Wave-65/65b）**：命令模式无闪烁硬件静态降刷（`120 -> 60 -> 30 Hz`，触控 `<1 us` 回弹 120 Hz 且免疫 `FPSMeter` 悬浮窗）、硬件平滑调光 `0x53=0x28`、暗室低亮 `DBV 4..96`、OLED ACL、户外阳光 HBM `4064 DBV` 激发与 `60/90/120 Hz` 实时切刷；
  - **6 档平滑游戏温控与后台 Prime 核隔离（Wave-66 / Wave-69）**：对齐原厂 `thermal-engine.conf` 6 档平滑阶梯 + 500 ms `±1 OPP` 缓降滑翔器、暗屏游戏档自动封顶、Smart Auto 游戏柔风兜底，以及空闲/桌面/暗屏严格隔离 `pri <= 20` 后台出 Prime（亮屏活跃游戏突发期放行 `UT 11..20`、保持 `BG <= 10` 隔离）。

- **全栈 100% 零虚拟机 Apple ID / App Store / iCloud / 独立 APNs 里程碑（`v78`）**：
  - **阶段 A（纯机内零虚拟机 FairPlay 凭证自生成）**：在 `redwood_anisetted` 中内置纯 C++20 机器授权与密钥解包引擎（`userland/redwood_fp_enroll.{h,cpp}` + `userland/redwood_fp_enroll_assets.h`，仅 3,377 B 常量表 + MbedTLS，零苹果私有二进制、零 CPU 模拟；协议与常量参考 [hyperion-cs/appleseum](https://github.com/hyperion-cs/appleseum) Apache-2.0）。首次在 App Store 下载应用时，`appstored` 自动后台调用 `POST /v1/fairplay/auto_enroll` 向苹果完成 `commerce/machine/authorize` 并解包 `keybag` / `SC Info.sidb` 写入 `/private/var/hakios/fairplay/<user8>_<key8>.cred`（内置 5 台授权上限硬保护），随即自动注册至 XNU `/dev/hakios_fp` 按页透明解密（**零改盘、保留原版 `cryptid=1` 与苹果官方 CMS 签名**）；真机实测新生成凭证与原 Intel macOS 虚拟机 4-HWBP 提取件 **SHA-256 100% 逐字节一致**（`reg=109` 切片、`dec=5,756` 页、`err=0`）；
  - **阶段 B（纯 `arm64` 零虚拟机端侧 NAC 守护进程 + 设置页干净退登）**：新增独立 `arm64`（非 PAC）守护进程 `userland/redwood_nacd.mm` + `com.redwood.nacd.plist`（借鉴 [tiann/iauth](https://github.com/tiann/iauth) GPL-3.0-or-later，链接 [WindySha/iOSStore](https://github.com/WindySha/iOSStore) MIT 与 Unicorn 2.1.1 严格 W^X GPL-2.0-or-later，仓库零苹果二进制），按需通过 Apple 官方 CDN HTTP Range 抽取并 SHA-256 校验 `AppleAccount_26A434`（缓存一次永久复用），自动以 `0644 root:wheel` 托管 `nac_signer.conf`，空闲 180 秒自动释放 Unicorn 32 MiB JIT 内存；配合 `inject_store26.m` 补齐 `AppleAccountUI`/`IDS` 延迟加载白名单、设置页退登与 `accountsd` `ACDAccountNotifier` 插件放行（不触碰 `bird` FPFS 云盘），**真机零虚拟机完成「设置页退登 (`ok=1`) → 重新登录 (`signin/v2/login HTTP 200` / `nas=1`) → iCloud 存储空间/CloudKit 同步」全链路闭环**；
  - **阶段 C（纯机内零虚拟机独立 APNs 自动签发，彻底消除最后一道 macOS 虚拟机依赖）**：在 `redwood_nacd`（`v1.1.0`）+ 纯 C++20 加密打包模块 [`userland/rw_apns_crypto.h`](userland/rw_apns_crypto.h) 中集成端侧零干预 APNs 证书签发与 30 天到期自动续签——首次开机检测到缺失或临期 `apns_identity.p12` 时，按需通过 Apple 官方 CDN HTTP Range 抽取并 SHA-256 校验 `macOS 27.0.1 (26A434) apsd`（仅下载 `~17.6 MB` 一次，仓库与镜像零苹果二进制），以临时 Unicorn ARM64 W^X 引擎调用其内置 FairPlay 签名器向 `albert.apple.com` 为本机新生成的 RSA-1024 密钥签发真实 1 年期 **`Apple iPhone Device CA`** 推送证书，纯 C++20 打包为 RFC 7292 `PBE-SHA1-3DES + SHA-1 MAC` PKCS#12 并经 `SecPKCS12Import` 自检后原子落盘（`0600 mobile:mobile`）、自动释放 Unicorn 内存并重启 `apsd`；同时提供 `GET /v1/apns/status`、`POST /v1/apns/mint` 与 CLI `--mint-apns`/`--apns-status`。**NX789J 真机零 `.p12` 冷启实测**：开机 **15 秒**全自动完成签发（`1,804 B`，`days=365`），重启 `apsd` 后 **5.4 秒**完成全量 TLS 握手（生产环境 `ESTABLISHED`）、下发 `SystemToken` + Per-App Token 并注册 43 个系统/iCloud/应用主题，零崩溃、稳态 `0.0% CPU`；
  - 完整教程、架构图与跨项目避坑清单见 **[docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md)** 与 **[docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)**，可复现依赖构建脚本见 [`scripts/userland/build_nacd_deps.sh`](scripts/userland/build_nacd_deps.sh)。

- **A+B 全动态容量分区与无损扩容 + 横屏控制中心/通知中心黑带修复（`v78`）**：
  - **A+B 全动态分区支持（256 GB / 512 GB / 1 TB 免重编、零空间浪费）**：在 `loader/loader.c`、`redwood_ufs.c`、`redwood_ufshc.{h,c}` 与 `userland/init.c` 中解除 512 GB `32 GiB` 起止 LBA/GUID 硬编码——**路线 A（双分区）**支持 `14 GiB` `unixnu`（全盘只读系统）+ 任意 `4–512 GiB` 独立 `unixnu_var`（老用户 `32 GiB + N GiB` 100% 兼容）；**路线 B（单分区）**支持直接划 1 个 `18–526 GiB` `unixnu`（前 `14 GiB` 硬件只读，`[14 GiB, 末尾)` 全量自动做 `/private/var`）；
  - `init` 挂载已有较小 HFSX 卷后自动调用 `HFSIOC_RESIZE_VOLUME`（`hfs_extendfs`）在线扩展位图与备用卷头（真机实测 `18 GiB -> 96 GiB` 仅 232 ms，已实际写入 **31.4 GB / 占用 35 GiB** 零错误，原应用/照片/iCloud/越狱完整保留）；完整扩容与二次扩容教程见 **[docs/storage_expand_unixnu_var.md](docs/storage_expand_unixnu_var.md)**，零依赖在线缩容工具见 [`scripts/host/nx789j_f2fs_resize.c`](scripts/host/nx789j_f2fs_resize.c)；
  - **修复横屏控制中心 / 通知中心 448 px 水平黑带与液态玻璃花屏**：在 [pack_t155_full_platform.py](scripts/pack/pack_t155_full_platform.py) 默认恢复 `caenv=CA_DISABLE_FILTER_MERGING=1` 并关闭 `m2v-dyn-fb=1`，根治 `QuartzCore` 合并液态玻璃/背景模糊滤镜跨 Turnip GMEM `bin_h=448` 瓦片边界采样导致的黑带与青绿畸变（零跑分损耗）。

- **第三方 App Store 应用原厂运行环境对齐（`v77`）**：
  - 在内核层针对 App Store 签名第三方应用补齐原厂 iOS 沙盒与系统环境一致性，显著改善金融/商业等对运行环境敏感类应用的兼容性与误报抑制；已实测农行 App 等主流银行应用可正常启动与日常使用（不含 Apple Pay 等硬件 SEP 强依赖项）；
  - 全程零 dylib 注入、不修改任何第三方 App 本体，不影响系统服务、SSH/Sileo 越狱环境及 GPU/相机等硬件加速能力。

- **Wi-Fi 秒级开关/扫描、全量系统开关加固与后台异常功耗治理（`v77`）**：
  - 修复 iOS 26.6.2（`23G90`）`SCAN_TYPE_CACHED` 异步扫描路径导致 `wifid` 命令队列 30 s 死锁、单信道/定向扫描污染缓存、关 Wi-Fi 残留幽灵 BSS 与 DHCP 后 10–15 s 扫不到周边网络的问题；优化 `ath12k` 主动驻留（`dwell_time_active=30`）、移除 11D 阻塞并扩容 `MAX_BSS=96`，加入设置页空闲 `1.5 s` 防空转节流；真机实测控制中心（`~2.9 s`）与设置页（`1.1–2.7 s`）反复硬开关均可秒连且完整弹出周边网络列表；
  - 同步加固全量系统开关状态机（蜂窝 IPA 拥塞复位与 QMUX `STOP_NET` 幂等清理、定位 GNSS 进程重启探测、手电筒/显示背光/马达边界保护、散热风扇原子堵转锁存清除与 CC 并发防抖），连续运行 7 小时后真机逐项验证 Wi-Fi、蓝牙、飞行模式、蜂窝数据、定位、手电筒、散热风扇与亮度条全部正常响应；
  - 在 XNU 补齐后台失控第三方应用 2-strike CPUMON 熔断保护（收紧 `PRIV_PROC_CPUMON_OVERRIDE` 权限校验，后台超 `75% / 60 s` 触发终止并豁免前台应用、实时音频与系统守护进程），根治后台异常死循环导致的无故发热。

- **SM8750 SE4 20 MHz GSI DMA + 原厂 Goodix GT9916 THP 触控闭环与 `gpu55-tu41` 性能温控升级（`v77`）**：
  - 触控内核驱动（`hakios_nx789j_touch.c`）接通 SM8750 QUPv3 SE4 + `gpi_dma1` 20 MHz 单次突发全双工 GSI/GPI DMA（单帧 1,990 B 均值 `~0.84 ms`、`errs=0`），实现 `/dev/nx789j-thp` 20 槽环形桥接、原厂 `zte_tpd.ko` 挂起/唤醒两字节事件闭环（`last_wake_ms=66 ms`，息屏 `0.0% CPU`）与 125 Hz 静按零 boost 保活（`redwood_touch_post_stationary`），解决游戏静按掉帧问题；
  - 新增 `redwood_thpd`（`arm64` + `custom-x18-abi`）通过 Bionic ELF 加载器原生托管本机自备原厂 MR1 `libgdix_tsc.so`/`libgdix_tsa.so`/`libgdix_afeH018AM2900.so`（不入 Git，未部署时零报错自动回落内核协调模式），实测亮屏 `446–449 Hz` 稳态零错帧；
  - 搭配 `RedwoodMetal_gpu55` + `Turnip gpu41` 与干净 GPU 温控/LLCC 调度基线，真机无风扇实测 **Geekbench 5 Compute `20,326`**（全程 `1100 MHz`，电池峰值 `33°C`）、**Geekbench 7 GPU `18,977`**（达原厂安卓 Vulkan `19,221` 的 **`98.7%`**），`vkQuake` 稳帧且机身明显降温。

- **免 SEP iCloud / AuthKit / `cloudd` 全链路身份对齐（`fd5d0bb`–`9771b89`）**：补齐 GSA `GsService2` / 4-tuple 与 `23G90` Anisette daemon 方法、阻止同步 MID 轮转、修复 2FA `-8004` 推送与 `redwood_anisetted` Jetsam 内存上限、打通 `accountsd` `AAAbsintheSigner` NAC 桥并严格对齐 `*.icloud.com` 与 `cloudd` 下游 ADI/GSA 令牌，实现脱离虚拟机的 iCloud 存储空间、备忘录同步与独立 APNs 推送（详见 [docs/icloud_apns_guide.md](docs/icloud_apns_guide.md)）。
- **HFS+ 原生 FPFS / iCloud 云盘与全量 MTP 文件浏览（`v74–v76`）**：
  - 在 XNU HFS+ 内核补齐 23G90 FileProvider / `bird` 所需的 APFS `fsctl`（持久化 sync-root、dataless `decmpfs` 占位、dir-stats/purgeable）、`VOL_CAP_INT_CLONE` 能力声明与原子语义 `hfs_vnop_clonefile`（支持 `VREG`/`VLNK`/`VDIR` 克隆与 dataless 免物化克隆），`bird` 与 `fileproviderd` 在 HFSX `/private/var` 上完整激活 `Mobile Documents` 并稳态保持 `0.0% CPU`、零崩溃；
  - `redwood_mtpd` 开放完整 `/private/var/mobile` USB MTP 根目录浏览，`inject_fp26` 覆盖 `com.apple.DocumentManager.Service` 改善“我的 iPhone”/文件选择器目录可见性。
- **Adreno 830 GPU 提速、Iris 硬解与系统温控优化（`v64–v73`，`RedwoodMetal_gpu53` + `Turnip gpu32`）**：
  - 持续迭代 `RedwoodMetal` / `Turnip` 并引入进程外着色器缓存预热（`redwood-metal-primer`），Geekbench 5 Metal Compute 从 `~14915` 提升至 **`~19905`**；Geekbench 7 GPU 实测 `9931`（同机原厂安卓 Vulkan 基线 `19221`：纯算力子项如 Path Tracer / Face Tracking / Fluid Simulation 已达原生 `77%–80%`，2D 图像/纹理滤波子项约 `32%–36%`，仍在持续优化）；
  - 完善 Iris 硬件视频解码（`nx789j_iris*` + `iris_vt_decoder.c`）与 CPU/GPU 功耗温控策略，并关闭开机进入苹果 logo 前的提示音（`hakios_dada_audio.c`）。
- **OpenGL ES 视频渲染、B 站播放稳定性与一键试跑刷机（Wave 54–63）**：启用硬件 IO-Coherency、修复锁屏动态壁纸 VSync、补齐 OpenGL ES `GL_TRIANGLE_FAN`/`GL_LINE_LOOP` 降阶与 `audiomxd` 默认注入（解决 B 站视频黑屏与退出卡死/闪退），新增 [scripts/host/flash_trial.py](scripts/host/flash_trial.py) 自动完成 iOS/Android 识别与 Slot A 单次试跑刷入。
- **前期基线（Wave 41–53，`v58-wave53`）**：
  - 内核按页透明 FairPlay 解密（`/dev/hakios_fp` + `/var/jb` VFS 隔离），原版 App Store 应用（含微信登录与短信切后台验证）保留原厂密文与签名正常运行；
  - `RedwoodMetal` 原生 OpenGL ES 3.0 与统一 EL3 TrustZone SCM 锁；
  - CPU 启用 `FEAT_SSBS2` / ARMv8 Crypto / 64-bit `FEAT_CCIDX` / 16-bit ASID / Range TLBI 与分域温控，主动风扇 `profile=2` 实测 Geekbench 5 **单核 2071 / 多核 7375**（7 核在线）；
  - WCN7860 Wi-Fi 7 默认 PCIe L1+L1.1 与固件 RDDM 异常秒切 5G；HFS+ 原子 `VFS_RENAME_SWAP` 与前摄（OV16A1Q）暗光/方向修正。

---

## 二、硬件与功能状态

| 模块 | 状态 | 说明 |
| :--- | :---: | :--- |
| 显示与触控 | 正常 | 1216×2688 @ 120 Hz 单层零拷贝直扫，支持无闪烁动态降刷（`120/60/30 Hz`）、`60/90/120 Hz` 切刷、户外 HBM `4064 DBV`、平滑调光/ACL 与真 0-nit 息屏；GT9916 20 MHz SE4 GSI DMA + 原厂 THP 托管（`~449 Hz`）与 125 Hz 静按保活 |
| GPU（Adreno 830） | 正常 | 最高 1100 MHz，`main` 已默认切换纯原生 **`NativeMetal A830`**（`RedwoodMetal_gpu67` + `libNativeMetalA830.dylib`，纯 `AIR -> NIR -> IR3 -> PM4`，支持零重刷回落 `Turnip gpu42`；《鸣潮》暖启 **`16.06 s`** / 省 **`2.56 GB`** 内存 / 大世界 **`60–62 FPS`**、RE4 **`31–34 FPS`** 零拉丝、`Redwood3DBench` **`347 FPS` / P99 `3.9 ms`**、B 站 `GLIR` **`60–64 FPS`**、12 款应用零黑帧；`v78` Turnip `RedwoodMetal_gpu66` 热启 `18.39 s`，`v77` 实测 GB5 Compute **`20,326`**、GB7 GPU **`18,977`** 达原厂安卓 98.7%） |
| 硬件视频编解码 | 正常 | Iris VPU v3.5 系统级 `libredwood-vt.dylib`，支持 H.264/HEVC 4K 及 10-bit P010/HLG |
| CPU、温控风扇与充电 | 正常 | Oryon 3 档策略（`hw.nx789j_cpu_profile`）+ 原厂 6 档平滑温控、Wave-73 游戏帧率余量调频（`hw.nx789j_game_pace`）与后台 Prime 核隔离，Geekbench 5 实测 2071 / 7375；主动 PWM 风扇智能温控；2S PD/PPS 温控 FCC、健康充电上限与红魔游戏充电分离旁路供电 |
| 5G/LTE 基带与通话 | 正常 | 5G/LTE 数据、VoLTE 通话、短信、独立听筒与 `AMIC3` 主麦，`LUN 5` 永久只读 |
| Wi-Fi 7 与蓝牙 5.4 | 正常 | WCN7860 80 MHz 2SS（L1.1 省电、RX+TX 硬件校验卸载、0% CPU 高吞吐、秒级开关/扫描与固件异常自动切 5G），QCC2072 蓝牙与蓝牙音频 |
| 存储与持久化 | 正常 | SM8750 UFSHCI 4.0 原生 31 槽并发读写（4 线程写 `2.89 GB/s`）；只读 APFS 系统卷（7.72 GiB）+ 可写 HFSX+Journal `/private/var`（默认 `unixnu` 单分区 18.0 GiB，或可选 `unixnu_var` 独立分区 `4–512 GiB` 自定义，已实测无损扩至 96 GiB；支持 FPFS `fsctl` 与原子 `clonefile`）+ 完整 `/private/var/mobile` USB MTP + CJK 字体包 |
| 扬声器、马达与传感器 | 正常 | 双 1115K SmartPA 原厂对称声学与游戏自动低延迟音频、AW86927 Boost/VBAT 补偿与 CoreHaptics 锐度马达、ADSP 传感器、L1+L5 GNSS、ST21NFC 与物理静音滑块 |
| 相机（四摄） | 可用（持续调优） | 主摄 / 超广角 / 2x ISZ / 前置 UDC 接入原厂多帧与 HDR 库；暗室场景较接近原厂，户外逆光/夜景及 `pLTMStats` 仍在完善 |
| Apple ID、App Store、iCloud、APNs、2FA、iMessage 与 FaceTime | 正常（非 ADP，100% 零虚拟机） | 本地 `redwood_anisetted`（`RunAtLoad=true` 先于 `akd` 就绪 + `apple-auth v0.1.6` 原生 iOS/Mac ADI + 多账号按 DSID 零虚拟机 FairPlay 自动签发 + **全网首发纯开源免 SEP 自充 2FA `GET /login_code`**）+ `redwood_nacd`（纯 `arm64` Unicorn W^X 端侧 NAC / `ids-validation` 与**零虚拟机自动 APNs 证书签发/续签**）+ **原生 iMessage（Apple ID 邮箱，PQ3/Tetra 双向加密收发）与原生 FaceTime 双向音视频（双向 1080p30 H.264 零涂抹、正常来电响铃、VPVX `AID8021` + 异端底扬单声道 AEC 消回声、`CallHistorySyncHelper` 通话记录落盘）** + **「商店分身」`RedwoodStoreSwitch.app` 多地区 App Store 免密热切**（零触碰主 iCloud/ADI/APNs、多区 App 与按 DSID FairPlay 凭证天然并存、默认原生 iOS `fast` 零 `dt:1` 认证与分层 `cb_skip` 守卫）+ 全同步/CDP 守护进程身份对齐、`akd` 冷启零 `-45017` 全入口拦截、设置页干净退登、自充 2FA 弹窗与 SpringBoard 激活弹窗抑制 + 第三方神经网络输入法 `512/384 MiB` 防掉线 + 内核 `/dev/hakios_fp` 按页透明解密 + HFSX FPFS；**全程零 Mac / 零虚拟机**（SIM 手机号绑定留作 `P3-8c`、极近距免提防啸叫进阶对齐留作 `P3-8f` 待办） |
| 越狱与 USB 调试 | 正常 | `/var/jb` 无根越狱（Procursus / Sileo / OpenSSH），Dual-CDC 串口 + `hotd` 高速 USB/SSH 隧道 + DWC3 USB 自愈死锁根治（Wave-74b，`rec=3/3/0` 零 Code 43） |
| 受限项 | 受限 | 不支持 Face ID / Touch ID、iCloud 高级数据保护（缺 SEP）、Apple Intelligence（无 ANE）、肩键与 RGB 灯效 |

### 已验证底包基线、多版本兼容性与适配 Issue 提交指南

> **当前已验证基线**：本仓库预编译 Release（`boot.img` / `vendor_boot.img`）及上表全部外设状态仅在以下开发机基线上完成全量真机验证：
> - **机型与硬件**：`NX789J`（红魔 10 Pro，主板版本 `NX789J_V1AMB`，`16 GB` 内存，国际版 7050 mAh 架构）
> - **原厂安卓底包**：`RedMagicOS 10.0.10MR1_NX789J_EEA`（**Android 15**，安全补丁 `2026-04-05`，A/B 槽底层固件一致）

**为什么同为 `NX789J`（如红魔 10 Pro+、国行或其他系统版本）仍可能出现触摸 / 风扇 / 蓝牙异常？**
- 虽然红魔 10 Pro 与 10 Pro+ 的触控（GT9916）、散热风扇与蓝牙/Wi-Fi 硬件高度同源，但本双系统方案只替换 Slot A 的 `boot_a` 与 `vendor_boot_a`，手机原本的 `xbl_a`/`tz_a`/`aop_a`/`devcfg_a`/`qupfw_a`/`bluetooth_a/b`/`modem` 仍沿用原厂底包；同时预编译 `boot.img` 内嵌的是从上述 Android 15 EEA 开发机提取的原厂 UEFI DXE 驱动，UEFI `MemoryMap` 也按 `16 GB` 内存实测编写。
- 因此在 **红魔 10 Pro+（尤其是 24 GB / 120W）**、**12 GB 版本**、**国行不同版本底包**、**Android 16（RedMagicOS 11）** 或 **A/B 槽底层固件不同步** 的设备上，可能因 SPMI 通道归属权、`cmd-db`/`qupfw`、蓝牙固件命名或内存布局差异触发触控/风扇/蓝牙异常或驱动自锁保护。
- **重要避坑原则（切勿洗机或强刷旧底包）**：
  - 本方案主打无损双系统，**不要求也不建议**清除原厂安卓数据去降级/换区刷底包；
  - **严禁**仅向 Slot A 单独强刷旧版 `xbl_a`/`tz_a`/`aop_a` 等底层固件分区（高通防回滚熔丝 ARB 可能导致直接进 9008 变砖，或损坏 Slot B 安卓的 TEE/Keymaster 密钥）；
  - 若同为 **Android 15（RedMagicOS 10）** 仅地区/小版本不同，可按第六节用 `scripts/uefi/extract-uefi-drivers.py` 从本机原厂 `uefi` 分区提取驱动重编匹配本机的 `boot.img`。

**欢迎提交适配 Issue（协助实现多底包/多规格代码级动态兼容）**：
- 本项目的中期目标是**通过代码动态兼容实现“不碰原厂安卓和用户数据、各版本底包通吃”**：只要收集到 1–2 份 **10 Pro+ / 国行 / 12 GB 或 24 GB / Android 16（RedMagicOS 11）** 用户的完整日志（定位 `nxtouch:`、`rm-fan:`、`bt:` 具体卡在哪一步），即可针对性将硬编码改为动态探测与兼容分支（如 `12/16/24 GB` 动态 `MemoryMap`、不同底包的 SPMI/蓝牙固件/触控探测）。
- 如你在非基线版本上遇到上述问题，欢迎前往 **[GitHub Issues](https://github.com/GIT-LINCC/nx789j-hakios-ios26/issues)** 提交报告（请先脱敏，**切勿上传 IMEI、设备序列号或 `LUN 5` / `modemst` 分区**）：
  - **标题格式**：`[Compat] <机型与内存> <安卓/RedMagicOS 版本> - <异常现象>`  
    示例：`[Compat] 10 Pro+ 24GB RedMagicOS11(Android 16) - 触摸/风扇/蓝牙异常`
  - **必附内容**：
    1. **安卓侧底包与硬件信息**（在 Android `_b` 执行并粘贴完整输出）：
       ```bash
       adb shell "getprop ro.product.model; getprop ro.product.name; getprop ro.build.display.id; getprop ro.build.version.release; getprop ro.boot.hardware.revision; getprop ro.boot.slot_suffix; head -n 1 /proc/meminfo"
       ```
    2. **刷入信息与现象**：使用的 Release 版本（如 `v77`）或源码 commit、是否用本机 `uefi` 重编过 `boot.img`，以及逐项说明哪些外设正常、哪些异常。
    3. **iOS 侧控制台串口开机日志（最关键）**：开机连电脑后捕获控制台 CDC 串口（Windows 中除 `hotd` 外的另一路 CDC 串口，如 `COM6`，`115200 8N1`）的完整开机输出，重点保留包含 `hakios:`、`nxtouch:`、`rm-fan:`、`bt:`、`wifi:`、`mem` 的日志；若已能连上 `hotd`，请一并附上：
       ```bash
       python scripts/host/hot.py sysctl hw.nx789j_touch_power
       python scripts/host/hot.py sysctl hw.nx789j_fan_stats
       python scripts/host/hot.py sysctl hw.nx789j_bt_stats
       ```
    4. **（可选，用于内存与硬件拓扑差异排查）**：在 Android Root 下导出脱敏后的 `/proc/iomem`（DDR 内存段信息）或 `sgdisk --info=13 /dev/block/sda` 输出。

---

## 三、仓库结构与上游基线

本仓库包含全部构建、内核补丁、UEFI 驱动提取与刷机脚本；外部只需按需搭配 Recovery 仓库和开源上游源码：

| 仓库 | 用途 |
| :--- | :--- |
| **[GIT-LINCC/nx789j-hakios-ios26](https://github.com/GIT-LINCC/nx789j-hakios-ios26)**（本仓） | iOS 26.6.2 移植源码、UEFI Loader（14 GiB 硬件写锁）、UEFI 驱动提取脚本、XNU `12377` 补丁与驱动、`usbcdc/`、GPU2 补丁、刷机工具及 Release 启动/字体镜像 |
| **[GIT-LINCC/skyward-nx789j](https://github.com/GIT-LINCC/skyward-nx789j)**（Recovery） | 适配红魔 10 Pro（`NX789J`）的 Rust Android Recovery，用于划分 `32 GiB unixnu` 分区或救砖 |
| 上游开源基线 | [UniXNU/uefi-sheng](https://github.com/UniXNU/uefi-sheng)（`66421cb`）、[apple-oss-distributions/xnu](https://github.com/apple-oss-distributions/xnu)（`12377.121.6`）、[apple-oss-distributions/hfs](https://github.com/apple-oss-distributions/hfs)（`715.120.4`）、[UniXNU/NativeMetal](https://github.com/UniXNU/NativeMetal)（`100be55` + A830）、[UniXNU/AdrenoMetal](https://github.com/UniXNU/AdrenoMetal)（`a4f768f6`）、[UniXNU/metal2vulkan](https://github.com/UniXNU/metal2vulkan)（`87a869f7`）、[Mesa Turnip](https://gitlab.freedesktop.org/mesa/mesa)（`85fda3b`）、[superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada)、[iola1999/hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel)、[apple-auth/apple-auth](https://github.com/apple-auth/apple-auth)（`v0.1.6`，MIT）、[hyperion-cs/appleseum](https://github.com/hyperion-cs/appleseum)（Apache-2.0）、[tiann/iauth](https://github.com/tiann/iauth)（GPL-3.0-or-later）、[WindySha/iOSStore](https://github.com/WindySha/iOSStore)（MIT）、[Unicorn Engine](https://github.com/unicorn-engine/unicorn)（GPL-2.0-or-later） |

> 注：本仓不分发厂商闭源 UEFI 驱动；直接用 Release 启动镜像无需重编 UEFI。若从源码编译 UEFI，请用 [scripts/uefi/extract-uefi-drivers.py](scripts/uefi/extract-uefi-drivers.py) 从本机原厂 `uefi` 固件提取所需 `.efi` 文件（清单见 [patches/uefi-nx789j/excluded-binaries.txt](patches/uefi-nx789j/excluded-binaries.txt)）。

---

## 四、`unixnu` (`sda13`) / `unixnu_var` (`sda14`) 分区与四层硬件写锁布局

所有 iOS 26 数据隔离在 LUN 0 尾部，不触碰 Android `userdata`、Slot B 或 `LUN 5 (sdf)`，支持两种完全向后兼容的布局：

1. **标准单分区 `unixnu`（`sda13`，`32.0 GiB` = `34,359,738,368 B`，标准起始绝对 4K LBA `115,482,368`）**：
   - 未创建 `unixnu_var` 时，后 `18.0 GiB`（`[14, 32 GiB)`）为 `/dev/ufs_var` 可写数据卷；
2. **推荐双分区扩容布局：`unixnu`（`sda13`，全盘只读系统）+ `unixnu_var`（`sda14`，`4 GiB – 512 GiB` 用户自定义容量）**：
   - 从 Android `userdata` 尾部无损划出独立 Linux FS 分区 `unixnu_var`（置于 `userdata` 之后、`115,482,368` 之前，如 `64 GiB` / `96 GiB` / `128 GiB` / `256 GiB`）；同一份支持 `unixnu_var` 的启动镜像免重编自动识别实际容量并自动格式化/在线扩卷，此时 `sda13` 全盘保持硬件只读（老用户原 18 GiB 卷保留为离线备份）。详细步骤见 **[docs/storage_expand_unixnu_var.md](docs/storage_expand_unixnu_var.md)**。

| 分区与区间 | 相对 4K LBA | LUN 0 绝对 4K LBA | 硬件权限 | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| `unixnu_var` (`sda14`, 可选 `4–512 GiB`) | `[0, N GiB)` | `∈ [4,350,760, 115,482,368)` 且 `> userdata` | **优先唯一可写窗口** | 独立 HFSX+Journal `/private/var`（存在时 `sda13` 全盘只读） |
| `unixnu` `[0, 13.80 GiB)`（实占 `7.720 GiB`） | `[0, 3,617,587)` | `[115,482,368, 119,099,955)` | **四层硬件只读** | 原厂 iOS 26.6.2 系统卷 `system-full-t119.apfs` |
| `unixnu` `[13.80 GiB, 14.00 GiB)` | `[3,617,587, 3,670,016)` | `[119,099,955, 119,152,384)` | **四层硬件只读** | 前置保护带（余量 `6.280 GiB`） |
| `unixnu` **`[14.00 GiB, 32.00 GiB)`（`18.00 GiB`）** | **`[3,670,016, 8,388,608)`** | **`[119,152,384, 123,870,976)`** | **无 `sda14` 时唯一可写** | 默认 HFSX+Journal `/private/var`（启用 `sda14` 后自动锁定只读留作备份） |

> **四层双包络硬件写保护**：① UEFI `loader/loader.c` 校验 GPT 零重叠与 `userdata` 边界并拦截 `WRITE(10)` 绝对 LBA；② XNU `redwood_ufs.c` 核验唯一可写分区边界，`/dev/ufs_unixnu` 永久只读返回 `EROFS`；③ XNU `redwood_ufshc.{h,c}` 门铃前校验 UCD，编译期双包络互斥围栏确保 `[115,482,368, 119,152,384)` 只读 APFS、`< 4,350,760` 系统分区、备份 GPT 与非 LUN 0（含 LUN 5）数学上绝对不可达；④ XNU `apfs_vfsops.c` 挂载只读不赋 `dev.write`。

---

## 五、红魔 10 Pro (`NX789J`) 部署与刷机教程

本节所有刷机命令均为**单行跨平台命令**（Windows PowerShell / CMD、macOS 与 Linux 通用，**无任何本机盘符硬编码**），脚本自动探测唯一连接的 ADB 设备（多设备时附加 `--serial <设备序列号>` 或设置环境变量 `ADB_SERIAL`）。

> **开始前请知悉分工**：
> - **[GitHub 正式版 Release (`v78`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v78)** 为最新预编译启动/字体镜像（含 `boot.img`、`vendor_boot.img` 与 `hkfont01.bin`），免去从头编译 UEFI、XNU、GPU2、相机与基带栈的过程；历史版本可见 [`v77`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v77) / [`v76`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v76) / [`v58-wave53`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave53) / [`v58-wave40`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave40) / [`v58-wave34`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v58-wave34) / [`v24-all-r5-beta`](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v24-all-r5-beta)；
> - **`7.72 GiB` 的 APFS 系统卷 `system-full-t119.apfs` 不随 Release 分发**，需使用合法自备的 **`iPhone18,1_26.6.2_23G90_Restore.ipsw`** 在 Linux / WSL2 中按第六节组装生成（并放入 `./release/`），再通过本节脚本安全刷入。
> - **老用户增量升级（从 `v77` / `v76` / `v58-wave53` / `v58-wave40` / `v58-wave34` / `v24-all-r5-beta` / `trial-120` / `trial-121`）**：`boot.img`、`hkfont01.bin` 和 `system-full-t119.apfs` 均未变化，只需下载解压 `v78-boot-images.zip` 后直接运行第 5 步即可（保留全部 `/private/var` 数据、iCloud/APNs 凭证与越狱环境）。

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

前往 **[Releases (`v78`)](https://github.com/GIT-LINCC/nx789j-hakios-ios26/releases/tag/v78)**，下载以下全部文件到仓库根目录的 `./release/` 目录：

| Release 文件名 | 大小 | 用途 |
| :--- | :---: | :--- |
| `v78-boot-images.zip` | `52.66 MiB` | 内含 `boot.img`（UEFI，`8cef9672...`）、`vendor_boot.img`（`v78` 启动镜像，`16959191...`）及 `payload.json` / `manifest.json` / `vendor_boot.json` |
| `hkfont01.bin` + `hkfont01.bin.sha256` | `73.00 MiB` | `HKFONT01` CJK 中日韩字体包（写入 `unixnu @ 20 GiB`，与旧版一致，升级无需重刷） |
| `SHA256SUMS.txt` | `< 1 KiB` | 上述全部 Release 文件的 SHA-256 校验清单 |

使用 GitHub CLI 拉取并解压启动镜像到 `./release/v78/`（或浏览器手动下载并解压）：

```bash
mkdir release
gh release download v78 -R GIT-LINCC/nx789j-hakios-ios26 -D ./release
python -m zipfile -e ./release/v78-boot-images.zip ./release/v78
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

> **自由选择容量（免重编、零空间浪费，支持 256 GB / 512 GB / 1 TB）**：
> - `v78` 及以上新版镜像已全面支持 **A+B 全动态分区**：新用户既可直接建 **1 个自定义大小 `unixnu`（≥ 18 GiB，如 128 GiB → 自动前 14 GiB 系统 + 后 114 GiB 数据）**，也可建 **`14 GiB unixnu` + 任意大小 `unixnu_var`（4–512 GiB）**，均**零空间浪费、无需改代码重编**；老 32 GiB 用户也可无损增建 `unixnu_var` 自动在线扩卷。详见 **[docs/storage_expand_unixnu_var.md](docs/storage_expand_unixnu_var.md)**（若使用旧版 `v77` 及更早预编译镜像则仍需遵守 512 GB `32 GiB` 起点 `115,482,368`）。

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
python scripts/host/run_stage1_trial.py --trial-dir ./release/v78 --backup-dir ./work/backup --run-dir ./work/run-v78
```
> 若之前在 Slot A 刷过其他测试版 `vendor_boot_a`，可追加 `--allow-any-prior-a`（仍会严格校验 Slot B 原厂黄金基线）。

脚本会自动完成以下安全流程并重启进入 iOS 26：
1. 核验 `boot_b` / `vendor_boot_b` 与 `./work/backup/` 黄金备份 100% 一致；
2. 核验当前 `boot_a` / `vendor_boot_a` 为已知基线或 `./work/backup/` 中的原厂镜像，写入新镜像并执行 96 MiB 全量回读比对（若已相同则自动跳过写入）；
3. 校验全部 6 个 LUN 的 GPT CRC，将 `boot_a` 设为单次试启（`retries=1`，确保任意启动失败都能自动回退至完好无损的 **Android `_b`**）并重启进入 iOS 26。

**首次冷启说明**：
- 首次启动约 `35–45 秒` 亮屏进入 iOS 26 桌面；系统检测到数据卷为空时会自动将其格式化为原生 **HFSX+Journal**（默认 `unixnu [14, 32 GiB)` 为 `18.0 GiB`，若已建独立 `unixnu_var` 分区则按实际 `4–512 GiB` 容量格式化或自动在线扩卷）并挂载 `/private/var`，此后每次冷启直接挂载持久数据卷（Wi-Fi、蓝牙配对、照片、Sileo 与越狱插件均会保留）。

---

### 第 6 步：日常双系统切换、USB 高速调试与无损恢复

1. **Dual-CDC 高速 USB 通道（`22 MiB/s`，自动识别端口）**：
   iOS 26 启动后连接电脑会枚举两个 USB CDC 串口（控制台串口 + `hotd` 高速通道）。`hot.py` 会按 `VID_1209&PID_316E&MI_02` 自动定位高速通道端口（也可手动传入 `--port <PORT>`）：
   ```bash
   python scripts/host/hot.py ping
   python scripts/host/hot.py sysctl hw.nx789j_wifi_stats
   python scripts/host/hot.py sysctl hw.nx789j_cpu_stats

   # 免 Wi-Fi 经 USB 22 MiB/s 建立本地 SSH 隧道（映射手机 OpenSSH :22 -> 本机 127.0.0.1:2222）
   python scripts/host/hot.py tunnel 2222 127.0.0.1:22
   ```
2. **双系统切换**：
   - **默认无损方式（不修改 `boot_b`）**：
     - **iOS 26 → Android `_b`**：经控制台串口发送 `SXNU1 REBOOT` 平滑落盘卸载 HFSX 日志并回落 Slot B，或在 iOS 关机/长按重启后由单次试启机制自动回到 Android `_b`。
     - **Android `_b` → iOS 26**：再次运行第 5 步的 `run_stage1_trial.py`（镜像一致会自动跳过写入，仅重新武装单次 Slot A 引导）。
   - **（可选）脱机开机双系统引导菜单（120 Hz 触控，基于自备 `boot_b.img` 本地构建）**：
     如果你希望开机脱离电脑直接选择 **Android 15 / iOS 26.6.2 / Power Off / Other Modes（Recovery / Fastboot / EDL 9008 / Reboot）**，可使用仓库内置的 [`dualboot/`](dualboot/) 可选模块，直接基于**你自己备份的 `./work/backup/boot_b.img`**（原厂或已 Root 均可，自动保留 `ramdisk` 与 `AVB0`/`AVBf`）本地编译打包并先在 Slot A 单次试跑后再决定是否固化到 `boot_b`。详细构建、试跑与回滚/EDL 救砖教程见 **[docs/dualboot.md](docs/dualboot.md)**。
3. **故障排查与无损回退**：
   - **开机失败 / 卡死**：强制长按电源键重启即会自动回退至原厂 **Android `_b`**。
   - **一键恢复原厂 Slot A**（在 Android `_b` 中执行）：
     ```bash
     python scripts/host/run_stage1_trial.py --trial-dir ./release/v78 --backup-dir ./work/backup --run-dir ./work/restore --collect-only --restore-a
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
   # - https://github.com/apple-auth/apple-auth @ v0.1.6 + https://github.com/Mbed-TLS/mbedtls @ v3.6.2 (仅从源码重编 redwood_anisetted 时需要)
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
3. **（可选）从源码全量重编 UEFI / XNU / GPU2 / `vendor_boot.img`**：
   - **UEFI 与 Loader（14 GiB 写锁）**：应用 `patches/uefi-nx789j/` + 使用内置 `scripts/uefi/extract-uefi-drivers.py` 提取你设备原厂 `.efi` 驱动，调整脚本路径后调用 `scripts/uefi/build_uefi_nx789j.sh` 与 `scripts/uefi/build_loader_nx789j.sh`。
   - **USB Dual-CDC + Wi-Fi (`ath12k`) + XNU `12377.121.6`**：运行 `scripts/kernel/build_usbcdc_12377.py` 与 `scripts/kernel/build_ath12k_nx789j.sh` 生成静态库，再运行 `scripts/kernel/build_kernel_perf1.sh` 合入 `patches/xnu-12377/`、运行宿主机 ASan/UBSan 回归并编译 `mach.development.bcm2837`。
   - **Adreno 830 GPU2**：参考 `scripts/gpu2/build_turnip_ios.sh`、`patches/gpu2/arm64e-apple-ios-pauth.json` 与 `patches/gpu2/` 补丁编译 Turnip 与 `RedwoodMetal`。
   - **打包 `vendor_boot.img`**：运行 `scripts/pack/pack_t155_full_platform.py` 生成 `vendor_boot.img`，并通过 `run_stage1_trial.py` 单次试启验证。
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
   - 后续更新系统或重新 Root 后，传入 `--uefi-fd ./out/SILICIUM_UEFI_DUALBOOT.fd` 即可快速重打包；完整步骤见 [docs/dualboot.md](docs/dualboot.md)。

---

## 七、目录索引与专题文档

| 路径 | 说明 |
| :--- | :--- |
| [docs/fairplay_appstore_guide.md](docs/fairplay_appstore_guide.md) & [scripts/fairplay/](scripts/fairplay/README.md) | 原生 Apple ID / App Store 解密指南与个人 `credential.bin` 提取脚本 |
| [docs/icloud_apns_guide.md](docs/icloud_apns_guide.md) & [scripts/apns/](scripts/apns/README.md) | 免 SEP iCloud 同步、零虚拟机独立 APNs 推送与**纯开源自充 2FA 受信任设备**完整指南及脚本 |
| [docs/dualboot.md](docs/dualboot.md) & `dualboot/` | 可选 120 Hz 触控双系统引导菜单构建、试跑与救砖文档 |
| [docs/stock_parity_roadmap.md](docs/stock_parity_roadmap.md) | 全平台原厂体验对齐路线图、Wave-60–74c 与 NativeMetal A830（P2-7h/7i）实测台账 |
| [docs/storage_expand_unixnu_var.md](docs/storage_expand_unixnu_var.md) | A+B 全动态分区与无损扩容指南（256 GB / 512 GB / 1 TB） |
| [docs/issue_tracker.md](docs/issue_tracker.md) | 历史研发记录与问题跟踪台账 |
| `docs/{system_full_t119,hfs_s2_t117,jailbreak_t114,gpu_g1_t117,gpu_g2_t120,scanout_sync_t121,btaudio_t118}.md` | 系统卷、HFSX、越狱、GPU、扫描同步与蓝牙音频专题说明 |
| `loader/` & `patches/uefi-nx789j/` | NX789J UEFI Loader 与 UEFI 补丁 |
| `patches/xnu-12377/` & `usbcdc/` | XNU `12377.121.6` 补丁、新增驱动与 Dual-CDC USB 栈 |
| `patches/gpu2/` | `AdrenoMetal`、`metal2vulkan`、`Mesa Turnip` 补丁与插件源码 |
| `userland/` | `init`、`hotd`、`cam3ad`、`redwood_anisetted`、`redwood_fpdec`、`inject_store26`、`inject_fp26` 等用户态组件 |
| `scripts/host/` | 跨平台备份与刷机脚本（`backup_stock_slots.py`、`flash_hkfont01.py`、`flash_system_full_t119.py`、`run_stage1_trial.py`、`flash_trial.py`、`hot.py`） |

---

## 八、开源协议与移植署名规范

本仓库涉及多类上游开源生态（含与 GPL 不兼容的 Apple XNU `APSL-2.0`），因此采用**按文件 `SPDX-License-Identifier` 分层许可**（详见 [NOTICE](NOTICE)）：

- **本仓原创用户态组件及 FairPlay / APNs 工具链**：采用 **[GNU General Public License v3.0 or later (GPL-3.0-or-later)](LICENSE.GPL-3.0)**，覆盖 `userland/` 下标注 `SPDX-License-Identifier: GPL-3.0-or-later` 的自研守护进程、注入库与工具（含 `inject_store26`、`inject_fp26`、`redwood_anisetted`、`redwood_fpdec`、`hotd`、`cam3ad`、`redwood_thpd`、`cc_fan`、Iris VT 等）以及 `scripts/fairplay/`、`scripts/apns/`。*(历史已按 `MPL-2.0` 发布的旧提交仍按其发布时协议有效。)*
- **其余本仓原创脚本、非 APSL 补丁与文档**：继续采用 **[Mozilla Public License 2.0 (MPL-2.0)](LICENSE)**。
- **上游与第三方衍生部分保留各自原协议**：
  - `patches/xnu-12377/` 中源自 Apple XNU / HFS 的代码：**`APSL-2.0`**（严格不采用 GPL）；
  - `patches/uefi-nx789j/`、`loader/` 等 UniXNU / EDK2 衍生代码：**`BSD-2-Clause-Patent`**（`dualboot/` 字体原语为 **`BSD-2-Clause`**）；
  - `usbcdc/`、`libdeflate/` 及标注 `SPDX-License-Identifier: MIT` 的文件：**`MIT`**；
  - `patches/gpu2/` 对应图形栈补丁遵循各自上游仓库协议。
- **复用、移植与署名约定（含 AI 辅助移植）**：欢迎学习、跨机型移植与二次开发；请保留文件顶部 `SPDX-License-Identifier`、版权与原始仓库链接（遵循 GPL-3.0 §4/§5/§7(b) 及 MPL-2.0 §3.1/§3.4，请勿抹除原协议与原始出处），并在衍生仓库的 `README.md` 致谢段注明来源 [`GIT-LINCC/nx789j-hakios-ios26`](https://github.com/GIT-LINCC/nx789j-hakios-ios26)（可直接复用 [NOTICE](NOTICE) 与 [AGENTS.md](AGENTS.md) 中的致谢模板）。

---

## 九、致谢

感谢以下开源项目与社区贡献者：
- [UniXNU](https://github.com/UniXNU/UniXNU) / [UniXNU-sheng](https://github.com/UniXNU/UniXNU-sheng) / [AdrenoMetal](https://github.com/UniXNU/AdrenoMetal) / [metal2vulkan](https://github.com/UniXNU/metal2vulkan)
- [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada) 与 [iola1999/hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel) / [hackios-xnu-userland](https://github.com/iola1999/hackios-xnu-userland)
- [IO-ZetZor/Visor-BootManager](https://github.com/IO-ZetZor/Visor-BootManager)（双系统菜单字体原语）
- [DrWhax/unfairplay](https://github.com/DrWhax/unfairplay)（FairPlay 个人凭证离线恢复参考）
- `Mesa Turnip (Freedreno Gen8)`、`apple-oss-distributions/hfs`、`Procursus`、`ElleKit`、`Sileo`
