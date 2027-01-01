# 免 SEP 第三方硬件运行 iOS 26 原生 iCloud、独立 APNs 推送与自充 2FA 受信任设备完整指南（方法论、脚本手册与跨项目移植清单）

> 本文档与 [docs/fairplay_appstore_guide.md](fairplay_appstore_guide.md) 配套，完整记录红魔 10 Pro（`NX789J`，iOS 26.6.2 / `23G90`）在**无 Apple Secure Enclave（SEP）** 硬件上打通 **原生设置 iCloud 登录与全链路 token 续签（`apple-auth v0.1.6` 原生 iOS / Mac 软 ADI + GSA + 全同步/CDP 守护进程 `*.icloud.com` 身份一致 + SpringBoard 激活弹窗治理）→ iCloud 存储空间 / 账号信息加载 → PCS 密钥云同步 → CloudKit（备忘录端到端云同步）→ 彻底脱离虚拟机的原生独立 APNs 推送（`apsd` 直连 `courier.push.apple.com:5223`）→ 纯开源免 SEP 自充 Apple ID 2FA 受信任设备（Clean-Room `ADIGenerateOTPCode`，实测通过 `account.apple.com` 网页双因素验证）** 的全栈架构、反汇编锚点、脚本用法与跨项目移植适配清单，方便其他 UniXNU / hakios / 第三方硬件 iOS 移植项目直接复用。

---

## 一、核心原理与全链路架构

在无 Apple SEP 的第三方硬件上，原生 iCloud、独立 APNs 与 2FA 受信任设备并非单点受阻，而是由 **4 道彼此独立的卡点**构成。按序拆解后，每一道均可使用极小、进程严格隔离的用户态兼容层无损解决（**零虚拟机常驻转发、零苹果二进制入库、零硬编码秘密、零内核破坏性魔改**）：

1. **阶段 1（Apple 账户、软 ADI 平台支持、GSA 与全同步/CDP 守护进程 `*.icloud.com` 身份一致性卡点）**：
   - **纯软件 ADI 与 `apple-auth v0.1.6` 原生 iOS ADI（`platform=3`，提交 `0bebe78`）**：真 iPhone 的 `CoreADI` 注册依赖原厂 SEP 硬件密钥与 BAA 设备证书，无 SEP 运行原生 `adid` 会报 `-45017`，且真机 `adi.pb` 由该机 SEP UID 加密绑定无法跨机导出复用。`redwood_anisetted`（监听 `127.0.0.1:6969`）已升级至 clean-room **`apple-auth v0.1.6`**（叠加 `patches/apple-auth-store-v1-md.patch` 保留 Store V1 正数 DSID 签名），同时支持 **原生 iOS 软 ADI（`ProfilePlatform::iphone`，`platform=3`，`<iPhone18,2> <iPhone OS;26.6.2;23G90>`、`X-Apple-I-Locale`、10 位合成 `X-Apple-I-SRL-NO`、Base64 `device_id` `X-Apple-I-MD-LU`、208 B secondary）** 与 **macOS 软 ADI（`platform=1`）**——若设备已有持久化 Mac `profile.bin`，启动时通过 `profile->platform()` 自动无损沿用避免现有账号掉签；新注册默认支持 iOS 平台，亦可通过 `/private/var/hakios_sapd/adi_platform.txt`（`iphone` / `mac`）或 `GET /reprovision?platform=iphone|mac` 显式切换，并通过 `/health` 的 `adi_platform` 字段回显当前模式。
   - **GSA / IDMSA 四元组与 23G90 方法补齐（`akd` + `AuthKit`）**：
     - `AuthKit`（`akd`）与 `AppleAccount`（`Preferences`/`appleaccountd`/`accountsd`/`ind`/`familycircled` 等）默认探测硬件 BAA（`AKDevice` / `AKStrongDeviceIdentitySigner`），需豁免 BAA 并对 `gsa.apple.com` / `gsas.apple.com` / `idmsa.apple.com` 对齐四元组（`X-MMe-Client-Info`、`X-Mme-Device-Id`、`X-Apple-I-Provisioning-Device-Id`、`X-Apple-I-MD-LU`）与 `AIASSession` `Request.cpd`（解决 `ec=-22410` / `-80044` / `-7026` / `-14004`）；
     - 补齐 23G90 新增的 `AKAnisetteProvisioningDaemonProtocol` / `AKAnisetteProvisioningController` / `AKNativeAnisetteService` 4 个方法（`erase`、`resetDeviceIdentity`、`setTimeAdjustment`、`refreshBAA`），但**严禁在 `syncAnisetteWithSIMData:` 中触发 `/reprovision`**，避免登录中途轮换 MID；
     - 在 `akd` 的 `-[AKAppleIDPushHelperService _shouldProcessPushMessage:withAccount:]` 中，早期方案因无 SEP `ADIGenerateOTPCode` 报 `-45017 -> AKAnisetteError -8004` 只能屏蔽 `cmd=100`；自提交 `f153b34`（**阶段 4 纯开源自充 2FA**）起已**默认放行 `cmd=100`** 由本机直接弹出原生「允许 / 不允许 + 6 位验证码」地图弹窗（保留紧急回退开关 `/private/var/hakios_sapd/disable_self_2fa` 供随时恢复屏蔽）；
     - 无 SEP 时 `cdpd`（Cloud Data Protection / Octagon 恢复）会反复发布无法完成的硬件安全修复 FollowUp（「更新 Apple 账户设置」），需在 `CDPDClientHandler` / `CDPDStateMachine` 与 `CDPDFollowUpController -postFollowUpItem:error:`（提交 `3f05fa1`）上加非交互守卫（不拦截注销与 `clearFollowUpWithContext:completion:` 清理）。
   - **签发与消费双边一致 & 全同步/CDP 守护进程扩展（`76cb8bb` + `3f05fa1` 根治 `401` 续签风暴与反复弹窗）**：
     - 当 `accountsd` 通过 `loginDelegates`（`/setup/iosbuddy/loginDelegates`）或 `signin/v2/login`（`/setup/signin/v2/login`，含修复 `sharedSigningSession` 中 `__AAURLSessionAdditionalDeviceHeaders` 注入的 `X-Apple-Device-Id` 冲突）以 ADI/GSA 身份签发出全新 `mmeAuthToken`（140 B）与 `cloudKitToken`（144 B）后，**苹果服务端会将这批 token 与签发时的 `X-MMe-Client-Info` / `Device-Id` 绑定**；
     - 若只对齐签发端点而放任下游请求继续发原生 `<iPhone17,1>` + 原生 UDID，0.1 秒内 `setup.icloud.com/setup/get_account_settings`、`setup.icloud.com/setup/account/getPhoto`、`p158-quota.icloud.com`（iCloud 存储空间）、`p158-acsegateway.icloud.com` 以及 `cloudd`（`gateway.icloud.com`）会**全线返回 `HTTP 401 UNAUTHORIZED` / `INVALID_PASSWORD` / `CKHTTPStatus=401`**，触发无限续签风暴与设置页重新验证弹窗；
     - 通过在严格域控（`rw_url_is_icloud_host`，仅 HTTPS `*.icloud.com`）与全同步/CDP 守护进程白名单（`accountsd`/`appleaccountd`/`Preferences`/`ind`/`familycircled`/`cloudd`/`com.apple.sbd`/`bird`/`cloudphotod`/`syncdefaultsd`/`dataaccessd`/`calaccessd`/`ProtectedCloudKeySyncing`/`cdpd`/`icloudmailagent`，配合 `dyld` 延迟镜像监听，**绝对不触碰 `appstored`/`itunesstored`/`amsaccountsd`/`apsd`**）内统一对齐 `AARequest`、`AAURLSessionContext`、`NSMutableURLRequest(AppleAccount) aa_addDeviceIDHeader`、AuthKit 请求头和 `cloudd` `C2RequestOptions`（同步修复 `-copyAndDecorateRequest:` ARC copy-family `ns_returns_retained` ABI），**即使完全关闭虚拟机，日常 `loginDelegates` 续签、存储空间加载、头像/家庭资格查询与 CloudKit 同步均可 100% 独立稳定返回 `HTTP 200`**。
   - **SpringBoard 运营商 OTA「iPhone 尚未激活」弹窗治理（`0bebe78`）**：在 `libredwood26_t112.dylib`（`scripts/userland/build_inject26_t112.py`）中默认钩住 `-[SBTelephonyManager _provisioningUpdateWithStatus:slot:]` 拦截运营商 OTA 触发的 `SBActivationFailedAlertItem` 弹窗（回退开关 `RW_SB_PROV_GUARD=0`），对 SIM 识别、5G/LTE、VoLTE 通话、短信与 `SBLockdownManager` 零影响。
   - **v59+ 零虚拟机端侧 NAC 守护进程（`redwood_nacd`，默认集成）**：
     - 不再需要任何 macOS 虚拟机或外部 `macos_nac_relay` 即可在原生设置中完整登录与干净退出 Apple 账户！
     - `/redwood/bin/redwood_nacd`（[userland/redwood_nacd.mm](../userland/redwood_nacd.mm) + [com.redwood.nacd.plist](../userland/com.redwood.nacd.plist)，纯 `arm64` 非 PAC 进程，借鉴 [tiann/iauth](https://github.com/tiann/iauth) GPL-3.0-or-later，链接 [WindySha/iOSStore](https://github.com/WindySha/iOSStore) MIT 与 Unicorn 2.1.1 W^X GPL-2.0-or-later）与 `redwood_anisetted` 共享 `PathState` 开关（`/private/var/hakios_sapd/anisette_url.txt`）；
     - 仓库与镜像内零苹果二进制，首次启动自动按需从 Apple 官方 CDN 通过 HTTP Range 抽取并 SHA-256 校验 macOS 27.0.1 (`26A434`) `AppleAccount`（仅下载 ~55 MB 一次并永久缓存于 `/private/var/hakios_sapd/nac/`），自动托管 `/private/var/hakios_sapd/nac_signer.conf`（`# managed-by: redwood_nacd`，同时尊重用户手工配置），监听 `127.0.0.1:19836` 同时支持 `inject_store26` 原生 framed-JSON `nac-sign` 与 HTTP `/health`/`/absinthe-sign`，空闲 180 秒自动释放 Unicorn 32 MiB JIT 内存（待机 RSS <5 MB，CPU 0%）；
     - 配套 `inject_store26.m` 新增仅限 `Preferences`/`appleaccountd` 的设置页退登兼容钩子（`AASignOutFlowController` / `_completedRestoreFromiCloud:` / `AAUIDeviceLocatorService` / `AAFeatureFlags` / `AAUIFeatureFlags` / `AAUISignOutController._dataclassOptions`），避免无 `backupd`/SEP 硬件激活锁导致退登报 `AAError -11/-12` 或长时卡死。
2. **阶段 2（Keychain `akpu`、PCS MasterKey 与 CloudKit 双 Persona / HTTP/3 卡点）**：
   - 无硬件密码锁包裹密钥时，Keychain `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`（`akpu`）写入会失败，需在 iCloud 守护进程内透明映射为 `AfterFirstUnlockThisDeviceOnly`（`cku`）；
   - 非 ADP（标准数据保护）iCloud 同步（备忘录、照片元数据、通讯录/日历）依赖 `SecureBackupDaemon`（进程名 `com.apple.sbd`）完成 `ProtectedCloudStorage`（PCS）身份建库（33 组标准 PCS Identity）及 `ckdiscretionaryd` 调度；
   - `cloudd` 在无真实 `UserManagement` 迁移环境时，组 0 原生 App（如 `MobileNotes`）携带的遗留合成 Persona UUID（`11111111-1111-4111-8111-000000000501`）需归一化为真实个人 Persona（如 `FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5`）；
   - 在 PPPoE IPv6 1492 B PMTU 网络环境下，`C2RequestOptions` 对 `icloud-content.com` 发起的 HTTP/3 (QUIC `udp6`) 容易触发 `-1001` 超时，需对 `icloud-content.com` 精准回退 HTTP/2 TCP。
3. **阶段 3（原生独立 APNs 推送卡点——彻底告别虚拟机转发）**：
   - 23G90 原生 `apsd` 启动后，默认优先走 `APSIdentityUtilities` → `APSBAAClientIdentityProvider` / `APSMultiClientIdentityProvider` 向 SEP 请求硬件 BAA 证书；无 SEP 时无法认证，导致无法连接 `courier.push.apple.com:5223`、全机 `publicToken` 为空；
   - **关键发现**：23G90 `apsd` 仍完整保留了 `APSKeychainClientIdentityProvider` 传统路径，只要通过 `APSIdentityUtilities` 关闭 BAA/MultiProvider 并从内存 `SecPKCS12Import` 返回一张合法的 `SecIdentityRef`（`APPLE IPHONE DEVICE CA` 签发证书 + 匹配 RSA-1024 私钥），`apsd` 会直接使用软件 `SecKeyCreateSignature(..., kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA1, ...)` 完成 Courier 握手，**独立长连 `courier.push.apple.com:5223` 并由苹果下发主 Token 与 Per-App Token**；
   - **零虚拟机机内自动签发突破（Stage C，彻底消除最后一道 macOS 虚拟机依赖）**：自 2026 年 9 月起 `albert.apple.com` 已强制校验有效 `FairPlayCertChain` 与 `FairPlaySignature`。`redwood_nacd`（`v1.1.0`）+ 纯 C++20 模块 [`userland/rw_apns_crypto.h`](../userland/rw_apns_crypto.h) 直接复用苹果官方固定 CDN 恢复包（与 NAC 同源 `UniversalMac_27.0.1_26A434_Restore.ipsw`），通过认证 AEA/APFS HTTP Range 按需抽取并 SHA-256 校验 `macOS 27.0.1 apsd`（仅下载 `~17.6 MB` 一次，无需拆解 dyld shared cache，仓库与镜像零苹果二进制），在临时 Unicorn ARM64 W^X 实例中调用其静态内嵌的 FairPlay 激活签名函数（`0x1001287cc`，零 `CoreFP`/IOKit 外部依赖），配合本机 `SecKeyCreateRandomKey` 新生成的 RSA-1024 密钥与 PEM 格式 PKCS#10 CSR 向 `albert.apple.com/deviceservices/deviceActivation?device=MacOS` 实时签发真实 1 年期 **`Apple iPhone Device CA`** 推送证书，再用纯 C++20 打包为 RFC 7292 `PBE-SHA1-3DES + SHA-1 MAC` PKCS#12、经本机 `SecPKCS12Import` 自检后原子写入 `/private/var/hakios_sapd/apns_identity.p12` 与 `/private/var/mobile/Library/ApplePushService/apns_identity.p12`（`0600 mobile:mobile`），随即立刻销毁 Unicorn 内存并重启 `apsd`；
   - **全生命周期自动维护**：`com.redwood.nacd` 每次开机自动检查证书有效性，缺失或距离到期不足 **30 天** 时自动退避重试补签/续签；同时开放 `GET /v1/apns/status`、`POST /v1/apns/mint`（加 `?force=1` 强制重签）及 CLI `--mint-apns` / `--apns-status` 供运维查询与手工触发。早期的 macOS 15 虚拟机脚本（`mint_macos_apns_identity.sh`）保留作手工离线回退方案。
4. **阶段 4（全网首发：纯开源免 SEP 自充 Apple ID 2FA 受信任设备，提交 `f153b34`）**：
   - **背景与痛点**：在传统非 SEP 方案中，即便已经登录 Apple ID 并打通原生 APNs 推送，只要新设备或网页登录触发 `command == 100`（`AKPushMessageCommandShowLoginCode`）推送或在设置里点击「获取验证码」，`akd` 会调用 `+[AKAppleIDCodeGenerator generateLoginCode:]` → 原生 `CoreADI` `ADIGenerateOTPCode`，因无 SEP 立即返回 `-45017 -> AKAnisetteError -8004`。此前社区方案普遍只能直接拦截 `cmd=100`，导致手机无法充当 2FA 受信任设备接收或生成 6 位验证码。
   - **纯开源数学公式（零苹果二进制、零 Unicorn / CPU 模拟）**：
     - 对官方 `ADIGenerateOTPCode` 的输入输出进行 clean-room 逆向与多组黄金测试向量核验后确认，Apple 6 位双因素验证码**完全由当前 30 秒时间窗口内的 16 字节原始 ADI OTP（`otp16`）与 60 字节原始 Machine ID（`mid60`）通过单次 76 字节 SHA-1 确定性导出**，且与 ADI 平台无关（Mac ADI `platform=1` 与原生 iOS ADI `platform=3` 算法 100% 相同）：
       ```text
       code = be64(SHA-1(otp16 || mid60)[0..7]) % 1_000_000
       ```
     - `otp16` 与 `mid60` 本身早已由本机 `redwood_anisetted`（`apple-auth`）离线实时算出，因此计算 6 位登录验证码只需内置约 70 行零外部依赖的 RFC 3174 SHA-1，无需任何苹果闭源二进制或模拟器！
   - **极简架构与统一入口**：
     - **`redwood_anisetted.mm`**：新增 `rw_ani_derive_login_code()` 与 `rw_ani_login_code_ttl_sec()`，暴露严格绑定回环的 `GET 127.0.0.1:6969/login_code`（返回 `{"code":N,"ttl":T}`；拒绝 `POST` 返回 `405`；响应附 `Cache-Control: no-store`；算完即刻擦除栈缓冲，日志永不打印验证码数字；`/health` 增加 `"login_code":true`）；
     - **`inject_store26.m`**：在 iOS 26 `akd`（`23G90`）中，APNs `cmd=100` 原生地图允许弹窗（`-[AKAppleIDPushHelperService _generateLoginCodeForAccount:withIncomingMessage:]`）、设置页 `generateLoginCodeWithCompletion:` 与近场配对 `AKSecurePakeAcceptingEngine` **全部汇聚于单一类方法 `+[AKAppleIDCodeGenerator generateLoginCode:]`**。只需挂钩该单一入口，向 `GET /login_code` 取码并返回 `[NSNumber numberWithUnsignedInt:code]`，同时在 `-[AKAppleIDPushHelperService _shouldProcessPushMessage:withAccount:]` 默认放行 `cmd == 100`（紧急熔断开关：`touch /private/var/hakios_sapd/disable_self_2fa`），即可让本机完整具备原生 Apple ID 2FA 受信任设备能力。

```mermaid
flowchart TD
    subgraph DEV["目标非 SEP iOS 26 设备 (Apple ID / App Store / iCloud / 独立 APNs / 自充 2FA 100% 零虚拟机全链路闭环)"]
        S1["Stage 1/1B/1C: redwood_anisetted (:6969, apple-auth v0.1.6 iOS/Mac ADI + GET /login_code)\n+ redwood_nacd v1.1.0 (:19836, arm64 非 PAC Unicorn W^X)\n按需从 Apple CDN HTTP Range 抽取校验 AppleAccount_26A434 + apsd_26A434"]
        S1B["inject_store26: GSA 4-tuple + 全同步/CDP 守护进程 *.icloud.com 身份对齐\n+ cdpd FollowUp 守卫 + 设置页干净退登 + SpringBoard OTA 激活弹窗治理"]
        S2["Stage 2B/2C/2D: 按需恢复 cloudd / cloudphotod / sbd / ckdiscretionaryd\n+ akpu->cku Keychain 兼容 + cloudd Persona 归一化 + icloud-content.com 禁 H3"]
        S3["Stage 3 (100% 零虚拟机自动 APNs): redwood_nacd 开机自检/30天自动续签\n临时 Unicorn 调用 apsd_26A434 签名 -> albert.apple.com 签发 -> 纯 C++20 PKCS#12 落盘 0600\n+ inject_store26 (g_is_apsd): SecPKCS12Import 内存加载 + 跳过 BAA"]
        S4["Stage 4 (全网首发纯开源免 SEP 自充 2FA): be64(SHA-1(otp16 || mid60)[0..7]) % 1000000\nGET /login_code -> akd +[AKAppleIDCodeGenerator generateLoginCode:] + APNs cmd=100 默认放行"]
        S5["原生设置完整登录/退登 + iCloud 同步 + 独立生产 APNs + 本机原生弹窗生成 6 位 2FA 验证码"]
    end

    S1 --> S1B --> S2 --> S5
    S1 --> S3 --> S5
    S1 --> S4 --> S5
    S3 --> S4
```

---

## 二、仓库核心源码与脚本速查表

### 2.1 设备端核心实现（100% 硬件无关，可直接跨项目移植）

| 文件路径 | 负责阶段 | 核心实现与进程隔离范围 |
| :--- | :--- | :--- |
| [userland/inject_store26.m](../userland/inject_store26.m) | Stage 1 / 1B / 1C / 2B / 2C / 2D / 3 / 4 | 统一用户态兼容 dylib（零 PrivateFrameworks 静态链接，按 `getprogname()` 严格隔离 early-return）：<br>• `g_is_akd`：BAA 豁免、`AIASSession` 与 AuthKit GSA 四元组对齐、23G90 缺失 Anisette 守护方法补齐（`sync` 严禁重注册）、**`+[AKAppleIDCodeGenerator generateLoginCode:]` 纯开源自充 2FA 挂钩**及 `cmd=100` 默认放行（保留 `/private/var/hakios_sapd/disable_self_2fa` 紧急回退）；<br>• `rw_proc_wants_icloud_identity_align`（`accountsd`/`appleaccountd`/`Preferences`/`ind`/`familycircled`/`cloudd`/`com.apple.sbd`/`bird`/`cloudphotod`/`syncdefaultsd`/`dataaccessd`/`calaccessd`/`ProtectedCloudKeySyncing`/`cdpd`/`icloudmailagent`）：严格限定在 HTTPS `*.icloud.com` 内对齐 `AARequest`、`AALoginDelegatesRequest`、`AALoginAccountRequest`、`AAURLSessionContext`（含 `X-Apple-Device-Id`）、`aa_addDeviceIDHeader` 及 AuthKit 头（含 `dyld` 延迟镜像监听），短接无桥接本地 Absinthe，支持可选回环 `nac_signer.conf` 桥接与 `AAFollowUpController`/`ACDAccountStore` 诊断；<br>• `g_is_cdpd`：拦截 `CDPDClientHandler` / `CDPDStateMachine` 与 `CDPDFollowUpController -postFollowUpItem:error:` 硬件修复弹窗（绝不拦截注销与 FollowUp 清理）；<br>• `g_is_icloud_kc_only`：启用 `akpu->cku` Keychain 兼容（`cloudd` 同步启用双 Persona 归一化、`C2RequestOptions` 对齐与 ARC `ns_returns_retained` 修复、`icloud-content.com` 禁 HTTP/3）；<br>• **`g_is_apsd`（PART 4F）**：独立内存 `SecPKCS12Import` 加载 `apns_identity.p12` + `APSIdentityUtilities` 4 开关 + `APSKeychainClientIdentityProvider` 2 钩子 + `akpu->cku` Keychain 兼容。 |
| [userland/redwood_anisetted.mm](../userland/redwood_anisetted.mm) + [userland/com.redwood.anisetted.plist](../userland/com.redwood.anisetted.plist) | Stage 1 / 1C / 4 | 设备端纯软件 Anisette 回环服务（`RunAtLoad=true` 先于 `akd`/`accountsd`/`cloudd` 拉起、无 `anisette_url.txt` 默认静默退出 0、严格绑定 `127.0.0.1:6969` `backlog=64`、将 `/v1/fairplay/{scan,decrypt,auto_enroll}` 与 `/reprovision` 卸载至上限 8 的有界后台工作线程防阻塞），基于 **`apple-auth v0.1.6`** 同时支持原生 iOS ADI（`platform=3`）与 Mac ADI（`platform=1`，自动无损检测已有 Mac `profile.bin`，支持 `adi_platform.txt` 与 `/reprovision?platform=iphone\|mac`）；新增纯开源 RFC 3174 SHA-1 **`GET /login_code`** 2FA 验证码端点（`Cache-Control: no-store`、`POST` 405、`/health` 输出 `login_code:true` 与 `adi_platform`）；plist 配置 `EnablePressuredExit=false`、`JetsamPriority=100`、`ThrottleInterval=1` 防止运行期被 Jetsam SIGKILL。 |
| [userland/redwood_nacd.mm](../userland/redwood_nacd.mm) + [userland/rw_apns_crypto.h](../userland/rw_apns_crypto.h) + [userland/com.redwood.nacd.plist](../userland/com.redwood.nacd.plist) | Stage 1 & Stage 3（100% 零 VM NAC + APNs） | 纯 `arm64` 非 PAC 机内 Absinthe/NAC 与零虚拟机 APNs 统一守护进程（`127.0.0.1:19836`，Jetsam `192/128 MiB`）：按需从 Apple CDN 抽取校验 `AppleAccount_26A434` 与 `apsd_26A434`，Unicorn 严格 W^X 执行并自动托管 `nac_signer.conf`，开机零干预自动签发/30 天续签 `apns_identity.p12`（纯 C++20 RFC 7292 `PBE-SHA1-3DES` 打包 + `SecPKCS12Import` 自检）并重启 `apsd`，空闲/签完自动释放 JIT 内存。依赖可由 [scripts/userland/build_nacd_deps.sh](../scripts/userland/build_nacd_deps.sh) 复现编译。 |
| [scripts/userland/build_inject26_t112.py](../scripts/userland/build_inject26_t112.py) | Stage 1（SpringBoard 弹窗治理） | `libredwood26_t112.dylib`：默认钩住 `-[SBTelephonyManager _provisioningUpdateWithStatus:slot:]` 抑制运营商 OTA `SBActivationFailedAlertItem`（「iPhone 尚未激活」）弹窗（回退开关 `RW_SB_PROV_GUARD=0`），零影响 SIM/5G/VoLTE/短信。 |
| [userland/redwood_bio_ctl.c](../userland/redwood_bio_ctl.c) | Stage 1 / 3 | 机内控制 CLI：`/redwood/bin/redwood_bio_ctl anisette local|off`、`test-anisette`、`apns-token status|set|clear`。 |
| [scripts/pack/sysopt_rootfs_patch.py](../scripts/pack/sysopt_rootfs_patch.py) | Stage 2B / 2C / 3 | LaunchDaemons 按需恢复与防风暴裁剪（`cloudd`、`bird`、`cloudphotod`、`SecureBackupDaemon`、`ckdiscretionaryd`、自动从 `xpc-sink` 放行活跃服务、以及 `apsd`/`sbd`/`cloudd` Jetsam 内存上限抬升）。 |
| [scripts/pack/pack_t155_full_platform.py](../scripts/pack/pack_t155_full_platform.py) | 全阶段打包 | 编译签名 `libredwood26_store.dylib`（`arm64e PAC00`），写入 `/redwood/etc/inject.conf`（`store_entry_w38` 覆盖 `apsd`/`ind`/`familycircled`/`cloudd`/`accountsd`/`Preferences`/`syncdefaultsd`/`gamed`/`icloudmailagent` 等全套守护进程）。 |

### 2.2 宿主机与一次性 macOS 辅助工具（[scripts/apns/](../scripts/apns/README.md)）

| 文件路径 | 运行环境 | 职责与安全特性 |
| :--- | :--- | :--- |
| [scripts/apns/mint_macos_apns_identity.sh](../scripts/apns/mint_macos_apns_identity.sh) + [scripts/apns/macos_apns_mint.m](../scripts/apns/macos_apns_mint.m) | SIP 已关闭的 macOS 15 VM / 旧 Mac（一次性） | **Stage 3 推荐核心工具**：在 `/tmp` 隔离拷贝的独立 `apsd` 进程与全新随机密码临时钥匙串中触发 `APSCertificateProvisioner::generateClientIdentity`，仅给新生成 RSA-1024 私钥开启 `CSSM_KEYATTR_EXTRACTABLE`，向 `albert.apple.com` 签发专属 1 年期证书并打包为 `apns_identity.p12`（`0600`）；全程不触碰 `/Library/Keychains/apsd.keychain`，退出自动清理临时目录与中间 PEM。 |
| [scripts/apns/macos_nac_relay.m](../scripts/apns/macos_nac_relay.m) + [scripts/apns/build_macos_nac_relay.sh](../scripts/apns/build_macos_nac_relay.sh) | macOS VM / 旧 Mac（仅首次登录可选） | 仅在原生设置首次登录被 `setup.icloud.com` 要求 NAC 签名时使用，绑定 `127.0.0.1:19836` 动态调用 `AppleAccount.framework` `AAAbsintheSigner`，账号落盘 `accountsd` 后立即关闭并删除配置。 |
| [scripts/apns/apns_courier_bridge.py](../scripts/apns/apns_courier_bridge.py) | 任意宿主机 Python 3 | Clean-Room APNs v3 二进制帧客户端（强制 TLS 校验），可用于离线/宿主机核验 `identity.der` + `activation-private.der` 或单测回归。 |
| [scripts/apns/macos_apns_probe.py](../scripts/apns/macos_apns_probe.py) | macOS | 只读诊断 macOS `apsd`、`apsctl status` 与钥匙串状态（默认全脱敏）。 |
| [scripts/apns/albert_push_cert.py](../scripts/apns/albert_push_cert.py) | 任意宿主机 Python 3 | Clean-Room `albert.apple.com` RSA-1024 SHA-1 CSR 构造参考实现（记录 2026-09+ 强制 FairPlay 签名门禁）。 |
| [scripts/kernel/test_store26_host.py](../scripts/kernel/test_store26_host.py) & [scripts/apns/test_apns_courier_host.py](../scripts/apns/test_apns_courier_host.py) | Linux / WSL2 / 宿主机 | 全量离线门禁：静态安全/纯 LF/零秘密检查、ASan+UBSan、50,000 步 Fuzz、clang/gcc 双编译器 8 线程 TSan。 |

---

## 三、完整分步复现流程（NX789J 实机验证闭环）

### 阶段 1：启用端侧 Anisette + 零虚拟机 NAC 并完成原生设置 Apple 账户登录/退登

1. 确认设备已刷入包含最新 `libredwood26_store.dylib`、`redwood_anisetted` 与 `redwood_nacd` 的镜像，一键激活本地 Anisette 与零虚拟机 NAC 守护进程：
   ```bash
   python scripts/host/hot.py run /redwood/bin/redwood_bio_ctl anisette local
   python scripts/host/hot.py run /redwood/bin/redwood_bio_ctl test-anisette
   ```
   - 写入 `/private/var/hakios_sapd/anisette_url.txt` 后，`launchd` 会同时拉起 `com.redwood.anisetted`（`:6969`）与 `com.redwood.nacd`（`:19836`）；
   - `redwood_nacd` 首次运行会自动从 Apple 官方 CDN 通过 HTTP Range 抽取并 SHA-256 校验 `macOS 27.0.1 (26A434) AppleAccount`（下载约 `55 MB` 一次并永久缓存于 `/private/var/hakios_sapd/nac/AppleAccount_26A434`，`4.6 MB`），同时自动以 **`0644 root:wheel`** 权限写入 `/private/var/hakios_sapd/nac_signer.conf`（`# managed-by: redwood_nacd`），以便 `mobile`（UID `501`）运行的 `accountsd`/`Preferences`/`ind` 直接读取；
   - 空闲 180 秒无签名请求后，`redwood_nacd` 自动释放 Unicorn 32 MiB JIT 引擎（待机 RSS 约 `10 MB`、CPU `0%`），下次登录/续签时秒级自动冷唤醒。
2. **全程无需打开任何 macOS 虚拟机**，直接在手机 **设置 → 登录 Apple 账户** 输入个人账号密码登录（并支持随时在设置页底部点击「退出登录」干净退登与重新登录）：
   - `accountsd`、`Preferences`、`ind` 自动通过 `127.0.0.1:19836` 获取真实 Apple `X-MMe-Nas-Qualify` 签名（如 `setup.icloud.com/setup/signin/v2/login` 返回 `HTTP 200` / `30,105 B` 全量响应），不再出现 `HTTP 400` / `AAError -4411`；
   - `Preferences` 与 `accountsd` 内置设置页退登兼容钩子（`AAUISignOutFlowControllerDelegate` / `AAUIDeviceLocatorService` / `AAFeatureFlags` / `AAUIFeatureFlags` / `AAUISignOutController` / `ACDAccountNotifier`）与 `IDSSignInController` 5 秒防卡顿钩子，彻底解决无 `backupd`/SEP 导致的 `AAError -11/-12`、`ACErrorDeniedByPlugin(17)` 与重登 180 秒卡死。
3. 登录后确认标准 PCS、iCloud 存储空间与 CloudKit 云同步就绪：
   - 打开 **设置 → Apple 账户 → iCloud → 存储空间**，页面可正常加载（无持续转圈、无「更新 Apple 账户设置」红点，头像 `getPhoto` 与家庭资格 `checkEligibility` 均返回 `HTTP 200`）；
   - `com.apple.SecureBackupDaemon`（`com.apple.sbd`）自动按需启动完成 `ProtectedCloudStorage` `SetupIdentities complete: success`（33 组标准 PCS 身份落地）；
   - 打开原生 **备忘录** 即可实现端到端 iCloud 同步（`ZINCLOUD=1`）。

---

### 阶段 2：全自动零虚拟机 APNs 签发与验收（默认零手动操作，彻底无需 macOS 虚拟机）

> **Stage C 里程碑**：从 `t155-w70-zero-vm-apns-r1`（`redwood_nacd v1.1.0`）起，**Apple ID 登录/退登、App Store FairPlay、iCloud 同步与原生独立 APNs 推送均已 100% 脱离 macOS 虚拟机**。

1. **零干预自动签发（默认生效）**：
   - 只要已完成阶段 1（`redwood_bio_ctl anisette local` 激活 `com.redwood.nacd`）且手机连入互联网，`redwood_nacd` 开机约 8–15 秒后会自动检测 `/private/var/hakios_sapd/apns_identity.p12`：
     - 首次运行自动从 Apple 官方 CDN HTTP Range 拉取并校验 `apsd_26A434`（约 `17.6 MB`，缓存于 `/private/var/hakios_sapd/nac/apsd_26A434`），随后约 `1.6 s` 内完成 RSA-1024 密钥生成 → Unicorn FairPlay 签名 → `albert.apple.com` 签发 → 纯 C++20 PKCS#12 打包与 `SecPKCS12Import` 自检 → 原子写入主/备路径（`0600 mobile:mobile`）→ 自动清理旧 `apns_token.txt` 并重启 `apsd`；
     - 后续每次开机校验剩余有效期（默认距到期 `<= 30` 天自动无感续签，有效期内 9 ms 幂等跳过）。
2. **手动查看状态或强制重签（可选运维命令）**：
   ```bash
   # 查看当前 APNs 证书状态（脱敏 JSON：issuer / days_remaining / apsd_cached）
   python scripts/host/hot.py run /redwood/bin/redwood_nacd --apns-status

   # 手动触发签发（已有效则幂等跳过；加 --force 可强制轮换新证书）
   python scripts/host/hot.py run /redwood/bin/redwood_nacd --mint-apns
   # 或通过本机回环 HTTP API：GET http://127.0.0.1:19836/v1/apns/status / POST http://127.0.0.1:19836/v1/apns/mint
   ```
3. **验证原生 `apsd` 已加载零虚拟机证书并建连**：
   - 查看 `/tmp/redwood_nacd.log` 确认：
     `APNS   zero-VM identity minted OK (p12=1804 B issuer='Apple iPhone Device CA' days=365 apsd_restarted=1)`
   - 重启 `apsd` 后约 **5 秒内**自动完成生产环境 TLS + RSA-SHA1 全量握手（`APSLastFullHandshake` 更新，建立生产 APNs 长连接并下发 `SystemToken` 与 `PerAppToken`）。

---

### 阶段 3（历史回退方案）：在已关 SIP 的 macOS 15 虚拟机上离线手工签发 `apns_identity.p12`

> **提示**：日常使用请直接采用阶段 2 的机内全自动零虚拟机方案，**无需执行本节**。仅在目标设备无法直连 Apple CDN 或需要跨机对照排查时，才可使用本节脚本手工签发并导入 `.p12`。

1. **前提**：一台可联网的 Intel `x86_64` 或 Apple Silicon macOS 15 虚拟机或旧 Mac，已安装 Xcode Command Line Tools（`clang`、`openssl`）并临时关闭 SIP（`csrutil status` 为 `disabled`）。
2. 将仓库中的 `scripts/apns/macos_apns_mint.m` 与 `scripts/apns/mint_macos_apns_identity.sh` 拷贝到 macOS 仓库外目录执行一键隔离签发（零触碰 `/Library/Keychains/apsd.keychain`）：
   ```bash
   chmod +x ./mint_macos_apns_identity.sh
   ./mint_macos_apns_identity.sh --out-dir "$HOME/.local/share/nx789j-apns"
   ```
3. 将生成的 `apns_identity.p12` 推送到设备并设置严格 `0600 mobile:mobile` 权限（主路径 `/private/var/hakios_sapd/apns_identity.p12` + 沙箱回退路径 `/private/var/mobile/Library/ApplePushService/apns_identity.p12`），清理旧静态 `apns_token.txt` 后重启 `apsd`：
   ```bash
   python scripts/host/hot.py push "$APNS_DIR/apns_identity.p12" /private/var/hakios_sapd/apns_identity.p12
   python scripts/host/hot.py push "$APNS_DIR/apns_identity.p12" /private/var/mobile/Library/ApplePushService/apns_identity.p12
   python scripts/host/hot.py run /jb/bin/sh -c \
     "chown 501:501 /private/var/hakios_sapd/apns_identity.p12 /private/var/mobile/Library/ApplePushService/apns_identity.p12 && \
      chmod 0600 /private/var/hakios_sapd/apns_identity.p12 /private/var/mobile/Library/ApplePushService/apns_identity.p12"
   python scripts/host/hot.py run /redwood/bin/redwood_bio_ctl apns-token clear
   ```

---

## 四、移植到其他机型 / 其他非 SEP iOS 项目的精确适配清单

如果你正在为其他高通/第三方硬件（UniXNU / hakios / 其他 iOS 18–26 移植项目）适配本方案，可按以下清单**直接复用核心代码并逐项核对板卡/版本差异**：

### 4.1 100% 硬件无关、可直接照搬的模块

1. **独立 APNs 核心钩子（仅约 6 个 ObjC 方法）**——见 [userland/inject_store26.m](../userland/inject_store26.m) `PART 4F`：
   - 内存加载：`SecPKCS12Import` 提取 `kSecImportItemIdentity`（`SecIdentityRef`），校验 `SecIdentityCopyCertificate` 与 `SecIdentityCopyPrivateKey` 均返回 `errSecSuccess` 后全局缓存（带 `pthread_mutex_t` 与 5 秒冷重试节流，无 `.p12` 文件时 100% 透传）；
   - `APSIdentityUtilities`（4 个实例方法，仅在已加载 P12 时生效）：
     - `-baaPushIdentityEnabled` → `NO`
     - `-useMultiIdentityProvider` → `NO`
     - `-deviceIdentitySupported` → `NO`
     - `-albertIdentitySupported` → `YES`
   - `APSKeychainClientIdentityProvider`（2 个实例方法，仅在已加载 P12 时生效）：
     - `-_copyClientIdentityFromKeychain:(SecIdentityRef *)outIdentity` → 若 `outIdentity != NULL` 写入 `(SecIdentityRef)CFRetain(g_apsd_identity)` 并直接返回（`+1` 拥有权与原 `SecItemCopyMatching` 完全一致，零泄漏/零 UAF）；
     - `-hasUnderlyingIdentityChanged` → `NO`（防止与空的 `MAECopyLegacyDeviceIdentityWithError` 对比报错）。
   - `SecItemAdd` / `SecItemUpdate` / `SecItemCopyMatching` 的 `akpu -> cku` Keychain 保护类降级映射（确保 `apsd` 持久化 `setTokenForDomain` 与 `_saveSaltStoreKeychainData` 到 `keychain-2.db` 成功）。
2. **iCloud 登录、全链路身份对齐、`cdpd` / PCS / `cloudd` 钩子**：
   - `AKDevice.isStrongDeviceIdentitySupported` / `AKStrongDeviceIdentitySigner` BAA 豁免 + `AKAppleIDPushHelperService` 默认放行 `cmd=100` 配合自充 2FA 弹窗（通过 `/private/var/hakios_sapd/disable_self_2fa` 可一键回退至旧版屏蔽模式）；
   - `AIASSession` + `NSMutableURLRequest(AuthKit)` 四件套对齐 `gsa/gsas/idmsa`（`syncAnisetteWithSIMData:` 严禁重注册防 MID 轮换）；
   - **严格域控（HTTPS `*.icloud.com`）+ 全同步/CDP 守护进程白名单（`accountsd`/`appleaccountd`/`Preferences`/`ind`/`familycircled`/`cloudd`/`com.apple.sbd`/`bird`/`cloudphotod`/`syncdefaultsd`/`dataaccessd`/`calaccessd`/`ProtectedCloudKeySyncing`/`cdpd`/`icloudmailagent`，硬性排除 `appstored`/`itunesstored`/`amsaccountsd`/`apsd`）**：对齐 `AARequest`、`AALoginDelegatesRequest`、`AALoginAccountRequest`、`AAURLSessionContext`（含 `X-Apple-Device-Id`）、`aa_addDeviceIDHeader` 与 `cloudd` `C2RequestOptions`（`X-MMe-Client-Info` + `X-CloudKit-DeviceID`，注意 `-copyAndDecorateRequest:` 须标 `ns_returns_retained` 对齐 ARC copy-family ABI），保证签发与消费双边身份一致、消除 `401` 续签风暴；
   - `CDPDClientHandler` / `CDPDStateMachine` 与 `CDPDFollowUpController -postFollowUpItem:error:` 非交互守卫（保留 `clearFollowUpWithContext:completion:` 不拦截以保障正常退出登录）；
   - `cloudd` 的 `C2RequestOptions`（`sessionConfigurationWithName:` / `copyAndDecorateRequest:` / `decorateTask:`）对 `icloud-content.com` 禁用 HTTP/3。
3. **零虚拟机端侧 NAC 守护进程与设置页退登核心实现（`v59+` 实测避坑铁律）**：
   - `userland/redwood_nacd.mm`（纯 `arm64` 非 PAC 编译，依赖可由 [scripts/userland/build_nacd_deps.sh](../scripts/userland/build_nacd_deps.sh) 复现）：
     - **`nac_signer.conf` 权限必须为 `0644 root:wheel`**（严禁 `0600`）：`accountsd`/`Preferences`/`appleaccountd`/`ind` 均以 `uid=501 (mobile)` 运行，设为 `0600` 会导致 `open()` `EACCES` 静默退回 `nas=0`；`rw_nac_conf_validate_stat` 已强制校验 `uid==0` 且禁止 `g+w/o+w`。
     - **客户端接收超时须 `>= 45s`**：`rw_nac_bridge_sign()` 首次请求可能触发 Unicorn 冷加载 + `setup.icloud.com/setup/qualify/{cert,session}` 握手（`~1–2 s`，弱网更长），原 `8 s` 超时易误熔断。
     - **Jetsam 内存上限须 `>= 192 / 128 MiB`**：首次 HTTP Range 抽取解压 `AppleAccount_26A434` 峰值约 `88 MiB`，稳态签名 `~27 MiB`，180 秒空闲释放后回落至 `~10 MiB`。
   - 设置页退登与防登录卡顿钩子（`userland/inject_store26.m`，借鉴 [tiann/iauth](https://github.com/tiann/iauth) GPL-3.0-or-later）：
     - **`Preferences` 延迟加载 `dyld` 监听白名单必须包含 `AppleAccountUI` / `AppleAccountSettingsUI` / `AppleIDSSOAuthentication` / `CommunicationsSetupUI` / `IDS`**：`AppleAccountUI.framework` 在点击进入 Apple 账户页时才动态 `dlopen`，若白名单仅含 `AppleAccount`/`AuthKit` 或把退登钩子合用单个 `done` 标志位，所有 `AAUI*` 退登类都会被跳过。
     - **`accountsd` 窄作用域 `ACDAccountNotifier canRemoveAccount:inStore:error:`**：仅对 `com.apple.account.AppleAccount` 且错误为 `com.apple.accounts:17`（`ACErrorDeniedByPlugin`）覆写返回 `YES`（切勿禁用 `BRAccountNotificationPlugin`，保留 `bird` FPFS 云盘同步）。
     - **`Preferences` `IDSSignInController`**：将 `signInTimeout` 封顶为 `5.0 s` 并将 `waitUntilRegistered` 置为 `NO`，避免无 iMessage/FaceTime 注册时登录页卡死 180 秒。
4. **机内零虚拟机 APNs 签发实现（`redwood_nacd v1.1.0` + `rw_apns_crypto.h`）**：
   - `macOS 27.0.1 (26A434)` 恢复包 APFS 根目录中的 `/System/Library/PrivateFrameworks/ApplePushService.framework/apsd`（`4,684,624 B`，`sha256=31f8c66c15605045...`）直接以常规文件存在，无需拆解 dyld shared cache，仅 `~17.6 MB` HTTP Range 即可完整提取；
   - 其内部 `-[APSCertificateProvisioner generateClientIdentity]` 将 `ActivationInfoXML` 的 SHA-1 拼装为 35 字节 ASN.1 DigestInfo 传给静态混淆签名函数 `0x1001287cc`（零 `CoreFP`/IOKit/`MobileActivation` 外部依赖），直接返回 `128 B` `FairPlaySignature` 与 `2809 B` `FairPlayCertChain`；
   - **关键踩坑点**：`DeviceCertRequest` 字段必须送 **PEM 格式**（`-----BEGIN CERTIFICATE REQUEST-----`）而非裸 DER（裸 DER 会导致 `albert.apple.com` 返回 `HTTP 200` 但 `<DeviceCertificate xsi:nil="true"/>`）；打包 PKCS#12 时须采用 RFC 7292 `PBE-SHA1-3DES` + `SHA-1 HMAC`（含 `localKeyID = SHA1(cert_der)`），避免 iOS `SecPKCS12Import` 拒绝 OpenSSL 3 默认 AES/PBES2。
   - 如需手工离线签发对照，[scripts/apns/mint_macos_apns_identity.sh](../scripts/apns/mint_macos_apns_identity.sh) + [scripts/apns/macos_apns_mint.m](../scripts/apns/macos_apns_mint.m) 仍保留兼容。
5. **纯开源免 SEP 自充 2FA 受信任设备核心实现（`f153b34`，0 苹果二进制 / 0 模拟器，10 分钟跨项目可移植）**：
   - **推导算法**（见 [userland/redwood_anisetted.mm](../userland/redwood_anisetted.mm) `rw_ani_derive_login_code`）：将当前 30 秒窗口的 `otp16`（16 B，即 `X-Apple-I-MD` 解 Base64 后的原始字节）与 `mid60`（60 B，即 `X-Apple-I-MD-M` 解 Base64 后的原始字节）拼接为 76 字节缓冲，执行标准 RFC 3174 SHA-1，取摘要前 8 字节大端无符号 64 位整数对 `1,000,000` 取模（范围 `0..999999`，前端按 `%06u` 补零显示）；[scripts/kernel/test_store26_host.py](../scripts/kernel/test_store26_host.py) 内置 4 组官方 `adid` 黄金向量可用于任意移植项目的离线自检。
   - **单一挂钩锚点**（见 [userland/inject_store26.m](../userland/inject_store26.m)）：在 `akd` 挂钩类方法 `+[AKAppleIDCodeGenerator generateLoginCode:]`（签名 `@@:^@`，返回 `[NSNumber numberWithUnsignedInt:code]` 并清空 `*errorOut`），同时在 `-[AKAppleIDPushHelperService _shouldProcessPushMessage:withAccount:]` 放行 `command == 100`；设置页「获取验证码」、APNs 地图允许弹窗和近场配对将自动全部生效。
   - **安全约束**：`/login_code` 仅允许 `127.0.0.1` 回环 `GET`（`POST` 返回 `405`）、响应附 `Cache-Control: no-store`、计算后立即清零栈缓冲且永不将 6 位码写入系统日志；保留 `/private/var/hakios_sapd/disable_self_2fa` 熔断文件。

### 4.2 跨机型 / 跨 iOS Build 必查适配项（5 分钟核对）

| 适配点 | 核对方法与注意事项 |
| :--- | :--- |
| **1. 目标 iOS Build 的 `apsd` 符号校验** | 从目标 IPSW 提取 `/System/Library/PrivateFrameworks/ApplePushService.framework/apsd`，用 `llvm-nm` / `otool -ov` 核实是否存在 `APSIdentityUtilities`、`APSKeychainClientIdentityProvider`、`_copyClientIdentityFromKeychain:`、`hasUnderlyingIdentityChanged`。若较老 iOS（如 iOS 16/17）无 `APSIdentityUtilities`，`rw_hook_method` 会安全跳过缺失类，只需核对 `APSKeychainClientIdentityProvider` 对应方法名。 |
| **2. 注入入口配置** | 将 `apsd`、`cdpd`、`cloudd`、`ind`、`familycircled`、`bird`、`cloudphotod`、`com.apple.sbd`、`ProtectedCloudKeySyncing`、`syncdefaultsd`、`gamed`、`icloudmailagent` 以及 `akd`/`accountsd`/`appleaccountd`/`Preferences` 加入全局注入器配置（如 `/redwood/etc/inject.conf` 或 ElleKit/Substrate filter），确保注入 dylib 为目标架构（`arm64e PAC00` 或 `arm64`）且**零 `PrivateFrameworks` 静态依赖**。 |
| **3. LaunchDaemons 与 Jetsam 内存保护** | 1. 确保 `com.apple.apsd` 处于活跃状态（不要被 `xpc-sink` 吞掉），按需保留 `com.apple.cloudd`、`com.apple.cloudphotod`、`com.apple.SecureBackupDaemon`（须同时放行 `com.apple.SecureBackupDaemon.concurrent`）、`com.apple.ckdiscretionaryd`；<br>2. **第三方 VoIP / CallKit / LiveCommunicationKit（如微信锁屏语音来电）必补原厂完整 `com.apple.telephonyutilities.callservicesd.plist`**：切勿只启用 `apsd`，也切勿用 `mkjobs.py --rest` 剥离其 `LaunchEvents` / `KeepAlive`，须完整保留全部 34 个 MachServices（含 `com.apple.telephonyutilities.callservicesdaemon.voip.push`、`com.apple.telephonyutilities.callservicesdaemon.voip`、`com.apple.callkit.*`、`conversationprovidermanager`）并确认 `/Applications/InCallService.app` 及 `CallKit`/`LiveCommunicationKit`/`PushKit` 框架在位，同时配套本仓 `inject_audiomxd26.c` 与 `inject_fp26.c`（`runningboardd` Persona 映射）防止解锁切前台瞬间 `AVAudioSession` 录音被拒（`!rec`/`!pri`）；<br>3. 建议将 `com.apple.apsd`、`com.apple.SecureBackupDaemon`、`com.apple.ckdiscretionaryd` 的 Jetsam `ActiveSoft/InactiveHard` 抬升至 `48/32 MiB`（实测 `apsd` 稳态 RSS 约 `26.6 MiB`，原厂 `24 MiB` 易被误杀）；<br>4. `com.redwood.anisetted.plist` 须配置 **`RunAtLoad=true`**（无 `anisette_url.txt` 时进程自行静默退出 0）、`EnablePressuredExit=false`、`JetsamPriority=100`、`ThrottleInterval=1`，并在 `akd` 使用直连 POSIX 回环 HTTP/1.1 + 禁止回退硬件 `AKADIProxy` + 完整挂钩 23G90 `AKNativeAnisetteService`/`AKAnisetteProvisioningService` 全部入口，防止冷启竞态引发 `-45017 -> -8025/-8001 -> -7018` `RenewCredentials`。 |
| **4. `apsd` 沙箱与文件权限** | `apsd` 以 `mobile`（UID `501`）运行并带 `seatbelt-profiles: apsd`。若你的内核强制执行 Seatbelt 拦截自定义目录，把 `apns_identity.p12` 放在 `apsd` 沙箱白名单目录 `/private/var/mobile/Library/ApplePushService/apns_identity.p12`（`0600 mobile:mobile`）即可自动命中回退路径。 |
| **5. `cloudd` 个人 Persona UUID** | 若目标系统未跑过 `usermanagerd --init` 导致遗留合成 Persona，可从目标设备的 `usermanagerd` / `cloudd` 日志确认真实 Personal Persona UUID，核对 `RW_REAL_PERSONAL_PERSONA_FALLBACK`。 |

### 4.3 已知平台边界（非本方案缺陷，便于移植评估）

- **软 ADI 身份与平台切换（`apple-auth v0.1.6`）**：无 SEP 设备无法离线导出真 iPhone 硬件 SEP 绑定的 `adi.pb`，因此 `redwood_anisetted` 基于 clean-room `apple-auth v0.1.6` 生成纯软件 ADI，现已同时支持 **原生 iOS ADI（`platform=3`，新注册默认）** 与 **macOS 软 ADI（`platform=1`）**，并在启动时自动检测已有持久化 `profile.bin` 的平台类型（老用户无需退出重登即可无损保留既有 Mac 身份，亦可通过 `adi_platform.txt` 显式切换）。无论 `platform=1` 还是 `platform=3`，自充 2FA 验证码、App Store / APNs 与全部 iOS 功能均可正常工作。
- **无 SEP 下的 CDP 状态（`CDPStateError -5403`）与冷启竞态根治**：未设硬件锁屏密码/缺 SEP 时，CDP 端到端信任状态持续为 `-5403`（已被 `cdpd` 守卫静默隔离）；历史冷启期间 `akd`/`cloudd` 抢在 `redwood_anisetted` 监听前请求而回退硬件 `AKADIProxy` 触发 `-45017 -> -8025/-8001 -> -7018`（「更新 Apple 账户设置」`RenewCredentials`）的竞态已彻底根治（`RunAtLoad=true` 先于 `akd` 5 秒启动 + 有界异步工作线程 + POSIX 直连回环 HTTP/1.1 + 25 秒快照兜底 + 禁止回退硬件 `AKADIProxy` + 补齐 23G90 `akd` 剩余 6 个 Anisette 内部入口，NX789J 全量审计 320,333 条冷启统一日志实测 **`-45017 = 0`、`-8001/-8025 = 0`、`-7018 = 0`、`:6969 Connection refused = 0`**）。
- **iCloud 高级数据保护（ADP）**：强制依赖真 SEP 硬件密钥封装，仅支持标准数据保护（non-ADP）账户。
- **iCloud 云盘（`bird` / FileProvider FPFS）**：iOS 26 已彻底移除非 FPFS Legacy 引擎；若 `/private/var` 使用 HFSX 而非原生 APFS，HFS 内核对 `APFSIOC_SYNC_ROOT_SET_FLAG`（`0x80044a48`）会返回 `ENOTTY`，属于文件系统/内核独立专题。
- **iCloud 照片大文件上传（MMCS）**：若本地运营商存在 IPv6 PPPoE 1492 B PMTU 黑洞，`nsurlsessiond` 部分绕过 `C2RequestOptions` 的 MMCS `udp6` QUIC 路径仍可能触发超时（关闭路由器 IPv6 或在网络栈补齐 `NSURLRequest` 级 HTTP/3 禁用可解）。

---

## 五、真机验收、推送测试与排障速查

### 5.1 底层状态验收（关掉 macOS 虚拟机后执行）

```bash
# 1. 确认 apsd 长连苹果生产 APNs :5223（ESTABLISHED）且低负载零崩溃
python scripts/host/hot.py run /var/jb/usr/bin/sh -c \
  "export PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin:/usr/sbin:/sbin; \
   netstat -an -p tcp | grep '\.5223'; \
   ps aux | grep -w apsd | grep -v grep; \
   ls -la /private/var/mobile/Library/Logs/CrashReporter/ | grep -i apsd || echo NO_APSD_CRASH"
```

NX789J 实测参考基准（`t155-v59-zero-vm-ab-r3` + `t155-w70-zero-vm-apns-r1` 全栈 100% 零虚拟机闭环）：
- **零虚拟机 `redwood_nacd` 与完整退登重登**：
  - `redwood_nacd` 冷启自动以 `0644` 托管 `nac_signer.conf`，180 秒空闲自动释放 Unicorn 引擎（`IDLE released Unicorn ARM64 engine after 180s idle (teardowns=1)`），点击登录后秒级唤醒重建会话（`1,383 ms`），连续为 `Preferences`/`accountsd`/`ind` 签出真实 NAC 签名（`1093 B`、`933 B`、`2645 B`、`933 B`）；
  - 设置页退登命中 `AAUIDeviceLocatorService` / `_completedRestoreFromiCloud` / `ACDAccountNotifier` → `SignOut signOutAppleAccount:done ok=1 err=none:0`；
  - 免虚拟机重登全线 `HTTP 200`：`loginDelegates`（`HTTP 200`）、`signin/v2/login`（`nas=1`、`HTTP 200`、`30,105 B`）、`family/checkEligibility`（`HTTP 200`）、`cloudd` 同步切换新 `cloudKitToken`；
  - 资源占用：`redwood_anisetted` `3.8 MiB RSS`，`redwood_nacd` 活跃 `22.3–27.0 MiB RSS` / 空闲释放后回落至 `~10 MiB`（`0.0% CPU`）。
- **零虚拟机自动独立 APNs（Stage C，`t155-w70-zero-vm-apns-r1`）**：
  - 首次冷拉 `apsd_26A434`：`17.63 MB / 115 HTTP Range`，耗时 `13.56 s`（SHA-256 校验通过后永久缓存）；随后密钥生成 + Unicorn 签名 + `albert.apple.com` 签发 + 纯 C++20 PKCS#12 打包自检 + 重启 `apsd` 仅耗时 **`1.63 s`**；
  - 无 `.p12` 真机冷启零干预自动补签：开机 **15 秒**日志输出 `APNS zero-VM identity minted OK (p12=1804 B issuer='Apple iPhone Device CA' days=365 apsd_restarted=1)`，权限严格为 `0600 mobile:mobile`；
  - `apsd` 重启后 **5.4 秒**完成 `APSLastFullHandshake`，建立苹果生产环境长连接（`ESTABLISHED`），`APSTokenValidation` 落盘生产主 Token（`SystemToken`）与 Per-App Token，43 个系统/iCloud/App Topic 全部注册，`apsd` 稳态 `0.0% CPU`、`27.9 MiB RSS`、零崩溃；重跑 `--mint-apns` 9 ms 幂等跳过。

- **纯开源免 SEP 自充 2FA 受信任设备（Stage 4，`f153b34` / `t155-w80-self-2fa`）**：
  - `GET http://127.0.0.1:6969/health` 返回 `"login_code":true` 与 `adi_platform`，`GET /login_code` 返回有效 6 位码与剩余 `ttl`（附 `Cache-Control: no-store`，与同期 `GET /` 的 `X-Apple-I-MD` / `X-Apple-I-MD-M` 独立 SHA-1 交叉核验 100% 一致），`POST /login_code` 严格返回 `405`；
  - 手机 **设置 → Apple 账户 → 登录与安全性 → 双重认证 → 当前设备** 显示**「此设备为受信任设备，可以接收 Apple 账户验证码。」**；
  - **苹果生产网页实测通过**：使用浏览器登录 `account.apple.com`，本机弹出原生「允许 / 不允许」地图弹窗并生成 6 位验证码，在网页输入后**苹果生产服务器直接校验通过完成登录**，全程零崩溃、零日志泄露明文验证码。

- **零虚拟机原生 iMessage（PQ3/Tetra 双向加密同步）与原生 FaceTime 音视频（Stage 5，`t155-w86f-imessage-ft-final`）**：
  - **端侧 IDS `validation-data` 与 PQ3/Tetra 软密钥**：`redwood_nacd` 新增 `op="ids-validation"` 在本机 Unicorn ARM64 W^X 中签发 IDS `validation-data`；`inject_store26.m`（`g_is_identityservicesd`）补齐 `SecKeyP256Private` 紧凑软件 EC-P256 密钥、`IDSValidationQueue` 桥接、`Mac14,2` 元数据对齐、全量 5 类 `wantsBAASigning` 豁免（`FTIDSMessage` / `IDSProfileValidateInvitationContext` / `IDSProfileGetDefaultInvitationContext` / `IDSAuthenticateMessage` / `IDSAuthenticateUsersMessage`），以及非 SEP PQ3/Tetra `SecKeyCreateWithData` + 仅限 `MessageProtection.__TEXT` 调用方的 `toid` 属性合成；真机实测 `PQ3_TETRA_UNSEAL_PASS`、`registeredNGM: YES (v13)`、`IDSIDQuery(com.apple.madrid) = 1`，**跨设备收发 iMessage 实时同步送达**；
  - **原生 FaceTime 双向音视频、回声消除与通话记录闭环（Stage 5 + Waves 88–93）**：
    - `loader/loader.c` 在 `arm-io/isp` 补齐 `camera-front = 1` 并在 `/product/audio` 注入 `acoustic-id = 8021`（开启 V53AP `VoiceProcessor` `AID8021/VPVX`），经原生 `CNFRegController` 激活后 Apple 生产返回 `RESP st=0` 签发 `ess`/`ac`/`multi`/`madrid` 证书；
    - `userland/inject_avc26.c`（`libredwood26_avc.dylib`，限定 `avconferenced`）将 `VCEncoderUsage` 对齐至标准 ITU-T H.264 `usage=0` 并清理 `FLS2` 不支持的 `RVRA1/VRAE/CH1` 与 TX 私有标记，配合 `iris_vt_encoder.c` 规范化 `com.apple.videotoolbox.videoencoder.{h264,hevc}` 编码器 ID，实测双方正常来电响铃且双向 1080p30 画面清晰零涂抹（前置 OV16A1Q `28.2 FPS` 0 丢帧）；
    - `userland/init.c` 联合挂载原厂 `AID8021/AU/weights`（CPU `MIL2BNNS`），`hakios_dada_audio.c` 校准语音麦 `-33 dB` 并默认启用免提异端底扬单声道（`voice_spk_mono_bot=1`，`-18.5 dB` 物理声学隔离）+ `audio_plugin.c` 因果同步甜点 `LATENCY_SPK_DEV_NORMAL = 2640`（`time_delta = 43.0 ms`），满音量 VPIO ERLE 达 `31.93 dB`，独立空间异端通话完全消除对端回声与敲击回声；
    - `pack_t155_full_platform.py` + `sysopt_rootfs_patch.py` 按需净化恢复 `com.apple.CallHistorySyncHelper.plist`（移出 XPC 黑洞并加入永久禁入清单，Jetsam `48/32 MiB`），实机冷启自动建立 `/private/var/mobile/Library/CallHistoryDB/CallHistory.storedata`（`DatabaseVersionPerm = 43`，8 表含 `ZCALLRECORD`），FaceTime 最近通话记录正常持久化；
  - **SIM 手机号注册（`tel:` / `P:` 域，待办 `P3-8c`）**：默认保持原厂 `Preflight` 透传（`/private/var/hakios_sapd/ids_pnr_mode.txt` 为按需调试覆盖开关，绝无后台短信循环）；实测联通 `46001` TS.43 免短信服务端返回 `6002 STATUS_DISALLOWED_ACTION`、原厂 `id-preflight` 因 `Mac14,2` 机型头返回 `st=6001`、VoLTE IMS 直发 `+44` 激活短信虽获运营商 `RP-ACK` 但未收到境外 `REG-RESP` 回传，因此当前推荐以 Apple ID 邮箱使用 iMessage 与 FaceTime。

### 5.2 端到端实时推送与 2FA 实测方法

1. **最快肉眼验证（第三方 App 通知横幅）**：在 App Store 安装免费开源 **Bark** → 允许通知 → 生成专属推送链接即证明 App 拿到真实 APNs Device Token → 锁屏后用电脑访问 `https://api.day.app/<Key>/标题/内容`，1～2 秒内亮屏弹原生横幅。
2. **原生 iCloud 推送同步**：在电脑 `icloud.com` 修改一条备忘录，观察手机「备忘录」无需下拉即自动收到 CloudKit APNs 推送更新。
3. **原生 Apple ID 2FA 受信任设备全链路验收（`com.apple.ak.aps` + `account.apple.com`）**：
   - 先在手机 **设置 → Apple 账户 → 登录与安全性 → 双重认证** 中确认本机已列为受信任设备；
   - 在电脑无痕浏览器登录 `https://account.apple.com`，观察手机直接弹出原生「允许 / 不允许」地图弹窗，点击「允许」后手机自动由 `+[AKAppleIDCodeGenerator generateLoginCode:]` 弹出 6 位验证码，将其输入网页即可完成 Apple 生产服务器双因素认证。

### 5.3 常见异常排障表

| 现象 / 日志 | 根因定位 | 解决方法 |
| :--- | :--- | :--- |
| `COM6` 无 `redwood_store[apsd]` 日志 | `apsd` 未写入 `/redwood/etc/inject.conf` 或镜像未更新 | 检查 `/redwood/etc/inject.conf` 中 `libredwood26_store.dylib` 行是否包含 `apsd`（`store_entry_w38`）。 |
| `standalone P12 unreadable (errno=13)` | 文件权限过宽（如 `0644` 被安全门禁拒绝）或属主非 `mobile` | 执行 `chown 501:501` 与 `chmod 0600`，同时在 `/private/var/mobile/Library/ApplePushService/apns_identity.p12` 放一份避开沙箱限制。 |
| `SecPKCS12Import failed (status=-25293)` | `.p12` 密码不匹配或采用了不兼容的 OpenSSL 3 默认 AES/PBES2 封装 | 用 `mint_macos_apns_identity.sh` 默认参数（空密码 + `-certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1`）重新打包，或放齐匹配的 `apns_identity.pass`。 |
| `mint_macos_apns_identity.sh` 报 `DYLD_INSERT_LIBRARIES` 未生效 | macOS 虚拟机未关闭 SIP 或 `apsd_thin` 未重签 | 确认 `csrutil status` 为 `disabled` 且脚本内 `codesign -f -s -` 正常执行。 |
| 宿主机 `apns_courier_bridge.py derive` 报 `self-signed certificate in certificate chain` | Windows/Linux 默认 CA 束不含 `Apple Root CA` | 从 macOS 导出 `/System/Library/Keychains/SystemRootCertificates.keychain` PEM 并传 `--ca-file`（严禁关闭证书校验）。 |
| `akd` 仍打印 `publicAPSTokenString -> file` | 机内残留 Stage 1 静态 `/private/var/hakios_sapd/apns_token.txt` | 执行 `/redwood/bin/redwood_bio_ctl apns-token clear`，让 `akd` 直接使用原生 `apsd` 实时 Token。 |
| `GsService2` / `AKUserInfoController` 报 `ec=-22410` / `-80044` / `AKAuthenticationError -7026` / `AKDeviceListError -14004` | `gsa/gsas/idmsa` 请求头或 `Request.cpd` 与 `redwood_anisetted` 软 ADI 身份不一致，或 `syncAnisetteWithSIMData:` 误触发了 MID 轮换 | 确认使用 `fd5d0bb` + `76917dc` + `3c6603c` 之后的 `inject_store26.m` 与 `redwood_anisetted.mm`（对齐 GSA 四元组与 `cpd`，且仅 `erase`/`resetDeviceIdentity` 触发 `/reprovision`）。 |
| 运行期偶发 `AKAnisetteError -8025` / 2FA 弹窗报 `AKAnisetteError -8004` | `redwood_anisetted` 被 Jetsam SIGKILL；或版本低于 `f153b34` 尚未启用自充 2FA `GET /login_code` | 核对 `com.redwood.anisetted.plist` 已设 `EnablePressuredExit=false`、`JetsamPriority=100`，并升级至 `f153b34` 及以上版本启用自充 2FA（若临时需关闭 2FA 弹窗可 `touch /private/var/hakios_sapd/disable_self_2fa` 回退至 `cmd=100` 屏蔽模式）。 |
| 偶尔弹出「更新 Apple 账户设置」或偶发「iPhone 尚未激活」弹窗 | ① 旧版未覆盖 `bird`/`cloudphotod`/`syncdefaultsd`/`icloudmailagent` 等同步守护身份对齐或 `CDPDFollowUpController`；② 冷启竞态下 `akd` 抢在 `redwood_anisetted` 就绪前连接失败并回退无 SEP 硬件 `AKADIProxy`（`-45017 -> -8025/-8001 -> -7018`）写下 `RenewCredentials`；③ 未启用 `libredwood26_t112.dylib` 激活弹窗守卫 | 升级至包含 `com.redwood.anisetted.plist` `RunAtLoad=true`、POSIX 回环 Anisette 客户端、禁止回退 `AKADIProxy` 及 23G90 `akd` 全 6 个内部 Anisette 入口钩子的最新版本（同时包含全同步/CDP 守护对齐与 `SBTelephonyManager` 激活守卫）；若设置里残留历史 `RenewCredentials` 项，升级后点一次或清理后不会再复发。 |
| `setup.icloud.com/setup/signin/v2/login` 返回 0 字节 `HTTP 400` / `AAError -4411` | ① `sharedSigningSession` 中 `__AAURLSessionAdditionalDeviceHeaders` 注入了未对齐的 `X-Apple-Device-Id`；② `redwood_nacd` 未运行或 `nac_signer.conf` 权限为 `0600` 导致 `mobile` 进程读失败（`nas=0`） | 确认 `/redwood/bin/redwood_nacd` 存活、`/private/var/hakios_sapd/nac_signer.conf` 权限为 **`0644 root:wheel`**，查看 `/tmp/redwood_nacd.log` 与 `akd_gsa_diag.log` 是否出现 `AAAbsintheBridge` 与 `nas=1`。 |
| 设置页点击「退出登录」失败（`com.apple.accounts:17`）或无响应 | 缺少 `AppleAccountUI` 延迟加载白名单或 `accountsd` `ACDAccountNotifier` 插件放行 | 升级至 `v59`（`t155-v59-zero-vm-ab-r3` 及以上），确认 `akd_gsa_diag.log` 命中 `AAUIDeviceLocatorService`、`_completedRestoreFromiCloud` 与 `ACDAccountNotifier.canRemoveAccount override ... -> YES`。 |
| 频繁退登/重登或切换验证方式后提示账号锁定，且 `iforgot.apple.com` 报 `503 Service Temporarily Unavailable` | 短时密集操作触发苹果安全风控锁，且浏览器走本地代理出口 IP 被 Akamai WAF 拦 503 | 在代理软件里关闭系统代理或切 `DIRECT` 直连（或换手机 4G/5G 流量直连）打开 `https://iforgot.apple.com` 解锁，或在已登录同账号的真 iPhone 设置中直接改密解锁，随后再回本机登录即可。 |
| `loginDelegates`/`signin/v2/login` 返回 `200 OK` 但 `getPhoto`/`get_account_settings`/`p158-quota`/`gateway.icloud.com` 立刻报 `401`（存储空间转不出来） | 只对齐了 token 签发接口，下游使用 token 的 `*.icloud.com` 与 `cloudd` 仍发原生 `<iPhone17,1>` + 原生 UDID，被苹果判定与 token 绑定身份冲突 | 升级至 `76cb8bb` + `3f05fa1`（全链路对齐 `AARequest`、`AAURLSessionContext`、`aa_addDeviceIDHeader`、AuthKit 头与全部同步守护/`cloudd` `C2RequestOptions`），升级后无需虚拟机即可恢复 `HTTP 200`。 |

---

## 六、安全与合规红线

1. **零秘密入库**：严禁将 `apns_identity.p12`、`identity.der`、`activation-private.der`、`apns_identity.pass`、序列号、UDID 或完整 APNs Token 提交至 Git 或粘贴进公开日志；全部设备凭据须存放在仓库外 `0700` 目录（`0600` 文件权限）。
2. **零破坏原主机钥匙串**：`mint_macos_apns_identity.sh` 全程使用独立临时钥匙串并自动销毁，严禁导出或破坏 macOS `/Library/Keychains/apsd.keychain`。
3. **强制 TLS 与最小权限**：绝不关闭 TLS 服务端证书校验；设备端 `apns_identity.p12` 强制禁止 group-write 与 world-read/write，读取后立即安全擦除明文缓冲。
4. **仅限本人自有设备与账号**：签发的 APNs 证书与个人 Apple 账户仅供本人合法自有设备调试使用，操作完成后可随时恢复 macOS 虚拟机 SIP 并永久关闭虚拟机。
