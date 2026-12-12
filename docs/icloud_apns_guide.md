# 免 SEP 第三方硬件运行 iOS 26 原生 iCloud 与独立 APNs 推送完整指南（方法论、脚本手册与跨项目移植清单）

> 本文档与 [docs/fairplay_appstore_guide.md](fairplay_appstore_guide.md) 配套，完整记录红魔 10 Pro（`NX789J`，iOS 26.6.2 / `23G90`）在**无 Apple Secure Enclave（SEP）** 硬件上打通 **原生设置 iCloud 登录与全链路 token 续签（GSA + `*.icloud.com` + `cloudd` 身份一致）→ iCloud 存储空间 / 账号信息加载 → PCS 密钥云同步 → CloudKit（备忘录端到端云同步）→ 彻底脱离虚拟机的原生独立 APNs 推送（`apsd` 直连 `courier.push.apple.com:5223`）** 的全栈架构、反汇编锚点、脚本用法与跨项目移植适配清单，方便其他 UniXNU / hakios / 第三方硬件 iOS 移植项目直接复用。

---

## 一、核心原理与全链路架构

在无 Apple SEP 的第三方硬件上，原生 iCloud 与 APNs 并非单点受阻，而是由 **4 道彼此独立的卡点**构成。按序拆解后，每一道均可使用极小、进程严格隔离的用户态兼容层无损解决（**零虚拟机常驻转发、零硬编码秘密、零内核破坏性魔改**）：

1. **阶段 1（Apple 账户、GSA 与 `*.icloud.com` 全链路身份一致性卡点）**：
   - **为什么必须用软 ADI（macOS 身份）而非纯软件 iPhone 身份**：真 iPhone 的 `CoreADI` 注册依赖原厂 SEP 硬件密钥与 BAA 设备证书，无 SEP 运行原生 `adid` 会报 `-45017`，且真机 `adi.pb` 由该机 SEP UID 加密绑定无法跨机导出复用；仅 macOS 软 ADI（由 `redwood_anisetted` 基于 clean-room `apple-auth` 独立运行于 `127.0.0.1:6969`）允许无 SEP 纯软件注册并脱离任何电脑/虚拟机长期独立自给。
   - **GSA / IDMSA 四元组与 23G90 方法补齐（`akd` + `AuthKit`）**：
     - `AuthKit`（`akd`）与 `AppleAccount`（`Preferences`/`appleaccountd`/`accountsd`/`ind`/`familycircled`）默认探测硬件 BAA（`AKDevice` / `AKStrongDeviceIdentitySigner`），需豁免 BAA 并对 `gsa.apple.com` / `gsas.apple.com` / `idmsa.apple.com` 对齐四元组（`X-MMe-Client-Info`、`X-Mme-Device-Id`、`X-Apple-I-Provisioning-Device-Id`、`X-Apple-I-MD-LU`）与 `AIASSession` `Request.cpd`（解决 `ec=-22410` / `-80044` / `-7026` / `-14004`）；
     - 补齐 23G90 新增的 `AKAnisetteProvisioningDaemonProtocol` / `AKAnisetteProvisioningController` / `AKNativeAnisetteService` 4 个方法（`erase`、`resetDeviceIdentity`、`setTimeAdjustment`、`refreshBAA`），但**严禁在 `syncAnisetteWithSIMData:` 中触发 `/reprovision`**，避免登录中途轮换 MID；
     - 在 `akd` 的 `-[AKAppleIDPushHelperService _shouldProcessPushMessage:withAccount:]` 中仅屏蔽 `cmd=100`（`AKPushMessageCommandShowLoginCode`，避免无 SEP `ADIGenerateOTPCode` 报 `-45017 -> AKAnisetteError -8004` 异常弹窗），保留 FollowUp / PCS / 设备列表推送；
     - 无 SEP 时 `cdpd`（Cloud Data Protection / Octagon 恢复）会反复弹出无法完成的硬件安全修复引导，需加非交互守卫（不拦截注销与 FollowUp 清理）。
   - **签发与消费双边一致（`76cb8bb` 核心突破，根治 `401` 续签死循环）**：
     - 当 `accountsd` 通过 `loginDelegates`（`/setup/iosbuddy/loginDelegates`）或 `signin/v2/login`（`/setup/signin/v2/login`，含修复 `sharedSigningSession` 中 `__AAURLSessionAdditionalDeviceHeaders` 注入的 `X-Apple-Device-Id` 冲突）以 ADI/GSA 身份签发出全新 `mmeAuthToken`（140 B）与 `cloudKitToken`（144 B）后，**苹果服务端会将这批 token 与签发时的 `X-MMe-Client-Info` / `Device-Id` 绑定**；
     - 若只对齐签发端点而放任下游请求继续发原生 `<iPhone17,1>` + 原生 UDID，0.1 秒内 `setup.icloud.com/setup/get_account_settings`、`setup.icloud.com/setup/account/getPhoto`、`p158-quota.icloud.com`（iCloud 存储空间）、`p158-acsegateway.icloud.com` 以及 `cloudd`（`gateway.icloud.com`）会**全线返回 `HTTP 401 UNAUTHORIZED` / `INVALID_PASSWORD` / `CKHTTPStatus=401`**，触发无限续签风暴；
     - 通过在严格域控（`rw_url_is_icloud_host`，仅 HTTPS `*.icloud.com`）与进程白名单（`accountsd`/`appleaccountd`/`Preferences`/`ind`/`familycircled`/`cloudd`，**绝对不触碰 `appstored`/`itunesstored`/`amsaccountsd`/`apsd`**）内统一对齐 `AARequest`、`AAURLSessionContext`、`NSMutableURLRequest(AppleAccount) aa_addDeviceIDHeader`、AuthKit 请求头和 `cloudd` `C2RequestOptions`，**即使完全关闭虚拟机（无 `nac_signer.conf`），日常 `loginDelegates` 续签、存储空间加载、头像/家庭资格查询与 CloudKit 同步均可 100% 独立稳定返回 `HTTP 200`**。
   - **可选一次性 NAC 签名桥接**：仅当首次登录或特定流程命中 `setup.icloud.com/setup/signin/v2/login` 强校验 `X-MMe-Nas-Qualify`（无该头时网关直接返回 0 字节 `HTTP 400` / `AAError -4411`）时，临时拉起一次 `macos_nac_relay` 协助签发后即可立即删除 `/private/var/hakios_sapd/nac_signer.conf` 并关闭虚拟机。
2. **阶段 2（Keychain `akpu`、PCS MasterKey 与 CloudKit 双 Persona / HTTP/3 卡点）**：
   - 无硬件密码锁包裹密钥时，Keychain `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`（`akpu`）写入会失败，需在 iCloud 守护进程内透明映射为 `AfterFirstUnlockThisDeviceOnly`（`cku`）；
   - 非 ADP（标准数据保护）iCloud 同步（备忘录、照片元数据、通讯录/日历）依赖 `SecureBackupDaemon`（进程名 `com.apple.sbd`）完成 `ProtectedCloudStorage`（PCS）身份建库（33 组标准 PCS Identity）及 `ckdiscretionaryd` 调度；
   - `cloudd` 在无真实 `UserManagement` 迁移环境时，组 0 原生 App（如 `MobileNotes`）携带的遗留合成 Persona UUID（`11111111-1111-4111-8111-000000000501`）需归一化为真实个人 Persona（如 `FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5`）；
   - 在 PPPoE IPv6 1492 B PMTU 网络环境下，`C2RequestOptions` 对 `icloud-content.com` 发起的 HTTP/3 (QUIC `udp6`) 容易触发 `-1001` 超时，需对 `icloud-content.com` 精准回退 HTTP/2 TCP。
3. **阶段 3（原生独立 APNs 推送卡点——彻底告别虚拟机转发）**：
   - 23G90 原生 `apsd` 启动后，默认优先走 `APSIdentityUtilities` → `APSBAAClientIdentityProvider` / `APSMultiClientIdentityProvider` 向 SEP 请求硬件 BAA 证书；无 SEP 时无法认证，导致无法连接 `courier.push.apple.com:5223`、全机 `publicToken` 为空；
   - **关键发现**：23G90 `apsd` 仍完整保留了 `APSKeychainClientIdentityProvider` 传统路径，只要通过 `APSIdentityUtilities` 关闭 BAA/MultiProvider 并从内存 `SecPKCS12Import` 返回一张合法的 `SecIdentityRef`（`APPLE IPHONE DEVICE CA` 签发证书 + 匹配 RSA-1024 私钥），`apsd` 会直接使用软件 `SecKeyCreateSignature(..., kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA1, ...)` 完成 Courier 握手，**独立长连 `courier.push.apple.com:5223` 并由苹果下发主 Token 与 Per-App Token**；
   - **证书来源突破（一次性独立签发，零触碰宿主机钥匙串）**：自 2026 年 9 月起 `albert.apple.com` 已强制校验有效 `FairPlayCertChain` 与 `FairPlaySignature`；而在 SIP 已关闭的 macOS 15 虚拟机（或旧 Mac）中，原生 `apsd` 的 `APSCertificateProvisioner::generateClientIdentity` 完全在进程内自包含完成 `CC_SHA1` + 内置 FairPlay 签名 + `albert.apple.com` 请求，仅因 `SecKeyCreatePair` 传入属性 `0x20000009` 省略了 `CSSM_KEYATTR_EXTRACTABLE`（`0x20`）才导致无法导出。因此在 `/tmp` 隔离拷贝的独立进程与全新临时钥匙串中仅补上 `CSSM_KEYATTR_EXTRACTABLE`，即可**在不触碰虚拟机原 `/Library/Keychains/apsd.keychain` 的前提下**为目标设备新签一套 1 年期专属 `apns_identity.p12`——**签完即永久关闭虚拟机**。

```mermaid
flowchart TD
    subgraph VM["一次性 macOS 准备 (完成后永久关机)"]
        V1["可选: macos_nac_relay (仅首次登录 Apple ID 协助 NAC 签名)"]
        V2["mint_macos_apns_identity.sh + macos_apns_mint.m\n隔离拷贝 apsd + 临时钥匙串 + CSSM_KEYATTR_EXTRACTABLE\n-> albert.apple.com 新签专属 1 年期 apns_identity.p12"]
    end

    subgraph DEV["目标非 SEP iOS 26 设备 (脱离电脑/虚拟机独立运行)"]
        S1["Stage 1/1B/1C: redwood_anisetted (127.0.0.1:6969, Jetsam=100)\n+ inject_store26 (GSA 4-tuple + *.icloud.com/cloudd 身份一致 + cmd=100 抑制 + cdpd 守卫)"]
        S2["Stage 2B/2C/2D: 按需恢复 cloudd / cloudphotod / sbd / ckdiscretionaryd\n+ akpu->cku Keychain 兼容 + cloudd Persona 归一化 + icloud-content.com 禁 H3"]
        S3["Stage 3: 推送 /private/var/hakios_sapd/apns_identity.p12 (0600 mobile)\n+ inject_store26 (g_is_apsd): SecPKCS12Import 内存加载 + 跳过 BAA"]
        S4["原生 apsd 直连 courier.push.apple.com:5223 (TLS + RSA-SHA1)\n-> 获发主 Token + Per-App Token -> 全机推送、存储空间与 iCloud 实时同步"]
    end

    V1 -. "一次性登录" .-> S1
    V2 -- "推送 0600 apns_identity.p12" --> S3
    S1 --> S2 --> S3 --> S4
```

---

## 二、仓库核心源码与脚本速查表

### 2.1 设备端核心实现（100% 硬件无关，可直接跨项目移植）

| 文件路径 | 负责阶段 | 核心实现与进程隔离范围 |
| :--- | :--- | :--- |
| [userland/inject_store26.m](../userland/inject_store26.m) | Stage 1 / 1B / 1C / 2B / 2C / 2D / 3 | 统一用户态兼容 dylib（零 PrivateFrameworks 静态链接，按 `getprogname()` 严格隔离 early-return）：<br>• `g_is_akd`：BAA 豁免、`AIASSession` 与 AuthKit GSA 四元组对齐、23G90 缺失 Anisette 守护方法补齐（`sync` 严禁重注册）、精准抑制 `cmd=100` 2FA `-8004` 弹窗；<br>• `accountsd` / `appleaccountd` / `Preferences` / `ind` / `familycircled`：严格限定在 HTTPS `*.icloud.com` 内对齐 `AARequest`、`AALoginDelegatesRequest`、`AALoginAccountRequest`、`AAURLSessionContext`（含 `X-Apple-Device-Id`）、`aa_addDeviceIDHeader` 及 AuthKit 头，短接无桥接本地 Absinthe，并支持可选回环 `nac_signer.conf` 桥接与零隐私 FNV-24 诊断；<br>• `g_is_cdpd`：屏蔽交互式 CDP/Octagon 硬件修复弹窗（绝不拦截注销与 FollowUp 清理）；<br>• `g_is_icloud_kc_only`（`cloudd`/`bird`/`cloudphotod`/`photolibraryd`/`dataaccessd`/`calaccessd`/`com.apple.sbd`/`ProtectedCloudKeySyncing`）：仅启 `akpu->cku` Keychain 兼容；<br>• `g_is_cloudd`：双 Persona 归一化（`CKPersona` / `UMUserPersonaAttributes` / `CKDAccountStore`）、`C2RequestOptions` 对 `*.icloud.com` 对齐 `X-MMe-Client-Info` / `X-CloudKit-DeviceID` 与对 `icloud-content.com` 禁用 HTTP/3；<br>• **`g_is_apsd`（PART 4F）**：独立内存 `SecPKCS12Import` 加载 `apns_identity.p12` + `APSIdentityUtilities` 4 开关 + `APSKeychainClientIdentityProvider` 2 钩子 + `akpu->cku` Keychain 兼容。 |
| [userland/redwood_anisetted.mm](../userland/redwood_anisetted.mm) + [userland/com.redwood.anisetted.plist](../userland/com.redwood.anisetted.plist) | Stage 1 / 1C | 设备端纯软件 Anisette 回环服务（严格绑定 `127.0.0.1:6969`），提供 `X-Apple-I-MD*` 并通过内部字段 `X-Redwood-GSA-Client-Info` / `X-Redwood-GSA-Device-Id` 仅向 GSA/iCloud 对齐层暴露机器身份（不污染 App Store）；plist 配置 `EnablePressuredExit=false`、`JetsamPriority=100`、`ThrottleInterval=1` 防止运行期被 Jetsam SIGKILL。 |
| [userland/redwood_bio_ctl.c](../userland/redwood_bio_ctl.c) | Stage 1 / 3 | 机内控制 CLI：`/redwood/bin/redwood_bio_ctl anisette local|off`、`test-anisette`、`apns-token status|set|clear`。 |
| [scripts/pack/sysopt_rootfs_patch.py](../scripts/pack/sysopt_rootfs_patch.py) | Stage 2B / 2C / 3 | LaunchDaemons 按需恢复与防风暴裁剪（`cloudd`、`bird`、`cloudphotod`、`SecureBackupDaemon`、`ckdiscretionaryd`、自动从 `xpc-sink` 放行活跃服务、以及 `apsd`/`sbd`/`cloudd` Jetsam 内存上限抬升）。 |
| [scripts/pack/pack_t155_full_platform.py](../scripts/pack/pack_t155_full_platform.py) | 全阶段打包 | 编译签名 `libredwood26_store.dylib`（`arm64e PAC00`），写入 `/redwood/etc/inject.conf`（`store_entry_w35` 含 `apsd`/`ind`/`familycircled`/`cloudd`/`accountsd`/`Preferences` 等）。 |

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

### 阶段 1：启用端侧 Anisette 并完成原生设置 Apple 账户登录

1. 确认设备已刷入包含最新 `libredwood26_store.dylib`（含 `76cb8bb` GSA + `*.icloud.com` + `cloudd` 全链路身份对齐与 Stage 3 `apsd` 钩子）及 `inject.conf`（含 `cdpd`/`cloudd`/`ind`/`familycircled`/`com.apple.sbd`/`ProtectedCloudKeySyncing`/`apsd`）的镜像，启动本地 Anisette 服务：
   ```bash
   python scripts/host/hot.py run /redwood/bin/redwood_bio_ctl anisette local
   python scripts/host/hot.py run /redwood/bin/redwood_bio_ctl test-anisette
   ```
2. 在手机 **设置 → 登录 Apple 账户** 登录你的个人 Apple ID（如首次登录遇到 `setup.icloud.com/setup/signin/v2/login` 强校验 `X-MMe-Nas-Qualify`，可按 [scripts/apns/README.md](../scripts/apns/README.md) 4.2 节临时拉起一次 `macos_nac_relay` 并写入 `0644 root:wheel` 的 `/private/var/hakios_sapd/nac_signer.conf`，登录落盘后立即删除该文件并关闭虚拟机；后续日常 token 续签与 iCloud 存储空间/同步均走对齐后的 `loginDelegates` 与 `*.icloud.com` 链路，**无需再开虚拟机**）。
3. 登录后确认标准 PCS、iCloud 存储空间与 CloudKit 云同步就绪：
   - 打开 **设置 → Apple 账户 → iCloud → 存储空间**，页面可正常加载（无持续转圈、无「更新 Apple 账户设置」红点，头像 `getPhoto` 与家庭资格 `checkEligibility` 均返回 `HTTP 200`）；
   - `com.apple.SecureBackupDaemon`（`com.apple.sbd`）自动按需启动完成 `ProtectedCloudStorage` `SetupIdentities complete: success`（33 组标准 PCS 身份落地）；
   - 打开原生 **备忘录** 即可实现端到端 iCloud 同步（`ZINCLOUD=1`）。

---

### 阶段 2：在已关 SIP 的 macOS 15 虚拟机上一次性签发专属 `apns_identity.p12`

> **为什么可以彻底关掉虚拟机？**
> 本步骤向 `albert.apple.com` 为目标设备**单独新签一张专属 1 年期推送证书与匹配私钥**，既不占用也不会干扰 macOS 虚拟机自身的 `/Library/Keychains/apsd.keychain`（避免双机抢线）。生成 `apns_identity.p12` 后，虚拟机即可**永久关机**。

1. **前提**：一台可联网的 Intel `x86_64` 或 Apple Silicon macOS 15（如 Sequoia `15.8.3`）虚拟机或旧 Mac，已安装 Xcode Command Line Tools（`clang`、`openssl`），并已临时关闭 SIP（`csrutil status` 为 `disabled`；操作完成后可重新开启）。
2. 将仓库中的 `scripts/apns/macos_apns_mint.m` 与 `scripts/apns/mint_macos_apns_identity.sh` 拷贝到 macOS 仓库外目录，执行一键签发：
   ```bash
   chmod +x ./mint_macos_apns_identity.sh
   ./mint_macos_apns_identity.sh --out-dir "$HOME/.local/share/nx789j-apns"
   ```
3. 预期输出（全程脱敏，不回显私钥与序列号）：
   ```text
   [apns-mint] SecKeyCreatePair(alg=42 size=1024 extractable=1) -> st=0 pub=1 priv=1
   [apns-mint] Albert HTTP status=200
   [apns-mint] importCertificateData: len=969
   [apns-mint] SecItemExport(OpenSSL/PEM) -> st=0 len=887
   [apns-mint] PASS: modulus_match=YES mod_sha12=...
   [apns-mint] issuer= /C=US/O=Apple Inc./OU=Apple iPhone/CN=Apple iPhone Device CA
   [apns-mint] Saved (0600): .../apns_identity.p12 (~1693 B)
   ```
   - 默认以空密码采用 Apple `Security.framework` 兼容的 `PBE-SHA1-3DES` + `SHA-1 MAC` 打包；若希望给 `.p12` 设置单行密码，可传 `--p12-pass-file /secure/pass.txt`，并在手机端同目录放置 `0600 mobile:mobile` 的 `apns_identity.pass`。

---

### 阶段 3：导入 `apns_identity.p12` 并验收真机原生独立 APNs

1. **推送到设备并设置严格 `0600 mobile:mobile` 权限**（主路径 `/private/var/hakios_sapd/apns_identity.p12`，同时放一份到 `apsd` 沙箱自有目录 `/private/var/mobile/Library/ApplePushService/apns_identity.p12` 作为回退；`inject_store26.m` 硬性拒绝 `0644` 或组/全局可写文件）：
   ```bash
   python scripts/host/hot.py push "$APNS_DIR/apns_identity.p12" /private/var/hakios_sapd/apns_identity.p12
   python scripts/host/hot.py push "$APNS_DIR/apns_identity.p12" /private/var/mobile/Library/ApplePushService/apns_identity.p12
   python scripts/host/hot.py run /var/jb/usr/bin/sh -c \
     "chown 501:501 /private/var/hakios_sapd/apns_identity.p12 /private/var/mobile/Library/ApplePushService/apns_identity.p12 && \
      chmod 0600 /private/var/hakios_sapd/apns_identity.p12 /private/var/mobile/Library/ApplePushService/apns_identity.p12"
   ```
2. **清理旧的静态 Token 文件**（若 Stage 1 曾导入过虚拟机静态 `apns_token.txt`，务必清除，让 `akd` 也完全吃真机原生 `apsd` 实时签发的 Token）：
   ```bash
   python scripts/host/hot.py run /redwood/bin/redwood_bio_ctl apns-token clear
   ```
3. **重启 `apsd`（或重启设备）并关闭 macOS 虚拟机**：
   - `apsd` 启动后 5 秒内会在串口日志输出：
     `redwood_store[apsd]: loaded standalone P12 identity (path=/private/var/hakios_sapd/apns_identity.p12 p12_bytes=1693 cert_bytes=674)`
   - 开机约 13 秒内原生 `apsd` 自动完成 TLS + RSA-SHA1 握手，建立到苹果生产 APNs Courier 的长连接（`:5223 ESTABLISHED`）。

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
   - `AKDevice.isStrongDeviceIdentitySupported` / `AKStrongDeviceIdentitySigner` BAA 豁免 + `AKAppleIDPushHelperService` 精准抑制 `cmd=100`（消除 2FA `-8004` 弹窗）；
   - `AIASSession` + `NSMutableURLRequest(AuthKit)` 四件套对齐 `gsa/gsas/idmsa`（`syncAnisetteWithSIMData:` 严禁重注册防 MID 轮换）；
   - **严格域控（HTTPS `*.icloud.com`）+ 进程白名单（`accountsd`/`appleaccountd`/`Preferences`/`ind`/`familycircled`/`cloudd`，硬性排除 `appstored`/`itunesstored`/`amsaccountsd`/`apsd`）**：对齐 `AARequest`、`AALoginDelegatesRequest`、`AALoginAccountRequest`、`AAURLSessionContext`（含 `X-Apple-Device-Id`）、`aa_addDeviceIDHeader` 与 `cloudd` `C2RequestOptions`（`X-MMe-Client-Info` + `X-CloudKit-DeviceID`），保证签发与消费双边身份一致、消除 `401` 续签风暴；
   - `CDPDClientHandler` / `CDPDStateMachine` 非交互守卫（保留 `clearFollowUpWithContext:completion:` 不拦截以保障正常退出登录）；
   - `cloudd` 的 `C2RequestOptions`（`sessionConfigurationWithName:` / `copyAndDecorateRequest:` / `decorateTask:`）对 `icloud-content.com` 禁用 HTTP/3。
3. **一次性 macOS 签发工具**：[scripts/apns/mint_macos_apns_identity.sh](../scripts/apns/mint_macos_apns_identity.sh) + [scripts/apns/macos_apns_mint.m](../scripts/apns/macos_apns_mint.m) 无需修改任何硬件参数，换任意目标机型/苹果账号均可直接运行。

### 4.2 跨机型 / 跨 iOS Build 必查适配项（5 分钟核对）

| 适配点 | 核对方法与注意事项 |
| :--- | :--- |
| **1. 目标 iOS Build 的 `apsd` 符号校验** | 从目标 IPSW 提取 `/System/Library/PrivateFrameworks/ApplePushService.framework/apsd`，用 `llvm-nm` / `otool -ov` 核实是否存在 `APSIdentityUtilities`、`APSKeychainClientIdentityProvider`、`_copyClientIdentityFromKeychain:`、`hasUnderlyingIdentityChanged`。若较老 iOS（如 iOS 16/17）无 `APSIdentityUtilities`，`rw_hook_method` 会安全跳过缺失类，只需核对 `APSKeychainClientIdentityProvider` 对应方法名。 |
| **2. 注入入口配置** | 将 `apsd`、`cdpd`、`cloudd`、`ind`、`familycircled`、`bird`、`cloudphotod`、`com.apple.sbd`、`ProtectedCloudKeySyncing` 以及 `akd`/`accountsd`/`appleaccountd`/`Preferences` 加入全局注入器配置（如 `/redwood/etc/inject.conf` 或 ElleKit/Substrate filter），确保注入 dylib 为目标架构（`arm64e PAC00` 或 `arm64`）且**零 `PrivateFrameworks` 静态依赖**。 |
| **3. LaunchDaemons 与 Jetsam 内存保护** | 1. 确保 `com.apple.apsd` 处于活跃状态（不要被 `xpc-sink` 吞掉），按需保留 `com.apple.cloudd`、`com.apple.cloudphotod`、`com.apple.SecureBackupDaemon`（须同时放行 `com.apple.SecureBackupDaemon.concurrent`）、`com.apple.ckdiscretionaryd`；<br>2. 建议将 `com.apple.apsd`、`com.apple.SecureBackupDaemon`、`com.apple.ckdiscretionaryd` 的 Jetsam `ActiveSoft/InactiveHard` 抬升至 `48/32 MiB`（实测 `apsd` 稳态 RSS 约 `26.6 MiB`，原厂 `24 MiB` 易被误杀）；<br>3. `com.redwood.anisetted.plist` 须配置 `EnablePressuredExit=false`、`JetsamPriority=100`、`ThrottleInterval=1`，防止运行期被 Jetsam 误杀引发 `AKAnisetteError -8025`。 |
| **4. `apsd` 沙箱与文件权限** | `apsd` 以 `mobile`（UID `501`）运行并带 `seatbelt-profiles: apsd`。若你的内核强制执行 Seatbelt 拦截自定义目录，把 `apns_identity.p12` 放在 `apsd` 沙箱白名单目录 `/private/var/mobile/Library/ApplePushService/apns_identity.p12`（`0600 mobile:mobile`）即可自动命中回退路径。 |
| **5. `cloudd` 个人 Persona UUID** | 若目标系统未跑过 `usermanagerd --init` 导致遗留合成 Persona，可从目标设备的 `usermanagerd` / `cloudd` 日志确认真实 Personal Persona UUID，核对 `RW_REAL_PERSONAL_PERSONA_FALLBACK`。 |

### 4.3 已知平台边界（非本方案缺陷，便于移植评估）

- **软 ADI 身份与设备显示**：无 SEP 设备无法离线生成真 iPhone 硬件 ADI（真机 `adi.pb` 由该机 SEP UID 加密绑定，不可跨机导出），因此 `redwood_anisetted` 使用 macOS 软 ADI；本方案将对齐严格限制在 GSA 与 `*.icloud.com` 认证链路，App Store / APNs 与全部 iOS 功能均为原生 iOS（仅苹果账号设备记录里可能出现该软身份）。
- **无 SEP 下的 CDP 状态（`CDPStateError -5403`）与开机启动竞态**：未设硬件锁屏密码/缺 SEP 时，CDP 端到端信任状态持续为 `-5403`；若冷启瞬间 `cloudd`/`accountsd` 抢在 `redwood_anisetted` 监听 `127.0.0.1:6969` 前发出首包（表现为首条日志 `aligned=0`），数秒后会自动恢复为 `aligned=1`。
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

NX789J 实测参考基准（Stage 3 `d24b7a4` + 全链路身份对齐 `76cb8bb` / `v76-gsa-fix10`）：
- `COM6`：`redwood_store[apsd]: loaded standalone P12 identity (path=/private/var/hakios_sapd/apns_identity.p12 p12_bytes=1693 ...)`；
- `netstat`：`tcp4/tcp6 ... -> *.5223 ESTABLISHED`（关闭 macOS 虚拟机后持续稳态保持）；
- `ps`：`apsd` 稳态 `0.0% CPU`、`26.6 MiB RSS`、`redwood_anisetted` 常驻不掉线、零崩溃；
- `com.apple.apsd.plist`（脱敏校验）：开机 13 秒完成 `APSLastFullHandshake`，`APSTokenValidation` 落盘生产主 Token（`push.apple.com`: 1）与 Per-App Token（`push.apple.com,PerAppToken.v0`: 3），41 个系统/iCloud Topic 注册成功，`aps.db` 落地 5 条 channel；
- 脱敏诊断日志 `/private/var/tmp/akd_gsa_diag.log`（无虚拟机、无 `nac_signer.conf` 独立运行）：
  - `setup.icloud.com/setup/account/getPhoto` → `AAHttp200`（`67,815 B`），`setup.icloud.com/setup/family/checkEligibility` → `AAHttp200`（`296 B`）；
  - 设置 → Apple 账户 → iCloud 存储空间正常加载，全程 **`0` 条 `AAHttp401`**；
  - `cloudd` → `CKOutToken len=144 ... md=0 aligned=1 host=gateway.icloud.com`，无 401 续签循环。

### 5.2 端到端实时推送测试方法

1. **最快肉眼验证（第三方 App 通知横幅）**：在 App Store 安装免费开源 **Bark** → 允许通知 → 生成专属推送链接即证明 App 拿到真实 APNs Device Token → 锁屏后用电脑访问 `https://api.day.app/<Key>/标题/内容`，1～2 秒内亮屏弹原生横幅。
2. **原生 iCloud 推送同步**：在电脑 `icloud.com` 修改一条备忘录，观察手机「备忘录」无需下拉即自动收到 CloudKit APNs 推送更新。
3. **原生 Apple ID 2FA 弹窗（`com.apple.ak.aps`）**：在电脑无痕浏览器登录 `account.apple.com`，观察手机直接弹出原生「允许 / 不允许 + 6 位验证码」系统弹窗。

### 5.3 常见异常排障表

| 现象 / 日志 | 根因定位 | 解决方法 |
| :--- | :--- | :--- |
| `COM6` 无 `redwood_store[apsd]` 日志 | `apsd` 未写入 `/redwood/etc/inject.conf` 或镜像未更新 | 检查 `/redwood/etc/inject.conf` 中 `libredwood26_store.dylib` 行是否包含 `apsd`（`store_entry_w35`）。 |
| `standalone P12 unreadable (errno=13)` | 文件权限过宽（如 `0644` 被安全门禁拒绝）或属主非 `mobile` | 执行 `chown 501:501` 与 `chmod 0600`，同时在 `/private/var/mobile/Library/ApplePushService/apns_identity.p12` 放一份避开沙箱限制。 |
| `SecPKCS12Import failed (status=-25293)` | `.p12` 密码不匹配或采用了不兼容的 OpenSSL 3 默认 AES/PBES2 封装 | 用 `mint_macos_apns_identity.sh` 默认参数（空密码 + `-certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1`）重新打包，或放齐匹配的 `apns_identity.pass`。 |
| `mint_macos_apns_identity.sh` 报 `DYLD_INSERT_LIBRARIES` 未生效 | macOS 虚拟机未关闭 SIP 或 `apsd_thin` 未重签 | 确认 `csrutil status` 为 `disabled` 且脚本内 `codesign -f -s -` 正常执行。 |
| 宿主机 `apns_courier_bridge.py derive` 报 `self-signed certificate in certificate chain` | Windows/Linux 默认 CA 束不含 `Apple Root CA` | 从 macOS 导出 `/System/Library/Keychains/SystemRootCertificates.keychain` PEM 并传 `--ca-file`（严禁关闭证书校验）。 |
| `akd` 仍打印 `publicAPSTokenString -> file` | 机内残留 Stage 1 静态 `/private/var/hakios_sapd/apns_token.txt` | 执行 `/redwood/bin/redwood_bio_ctl apns-token clear`，让 `akd` 直接使用原生 `apsd` 实时 Token。 |
| `GsService2` / `AKUserInfoController` 报 `ec=-22410` / `-80044` / `AKAuthenticationError -7026` / `AKDeviceListError -14004` | `gsa/gsas/idmsa` 请求头或 `Request.cpd` 与 `redwood_anisetted` 软 ADI 身份不一致，或 `syncAnisetteWithSIMData:` 误触发了 MID 轮换 | 确认使用 `fd5d0bb` + `76917dc` + `3c6603c` 之后的 `inject_store26.m` 与 `redwood_anisetted.mm`（对齐 GSA 四元组与 `cpd`，且仅 `erase`/`resetDeviceIdentity` 触发 `/reprovision`）。 |
| 运行期偶发 `AKAnisetteError -8025` / 2FA 弹窗报 `AKAnisetteError -8004` | `redwood_anisetted` 被 Jetsam SIGKILL；或 `akd` 收到 `cmd=100` 推送调用无 SEP `ADIGenerateOTPCode`（`-45017`） | 核对 `com.redwood.anisetted.plist` 已设 `EnablePressuredExit=false`、`JetsamPriority=100`，且 `inject_store26.m` 已启用 `cmd=100` 精准抑制。 |
| `setup.icloud.com/setup/signin/v2/login` 返回 0 字节 `HTTP 400` / `AAError -4411` | ① `sharedSigningSession` 中 `__AAURLSessionAdditionalDeviceHeaders` 注入了未对齐的 `X-Apple-Device-Id`；② 未携带 `X-MMe-Nas-Qualify`（`nas=0`） | 升级至 `76cb8bb` 对齐 `X-Apple-Device-Id`；若首次登录确需走 `signin/v2/login`，按 4.2 节临时开启一次 `macos_nac_relay`（注意 `nac_signer.conf` 须为 `0644 root:wheel`，以便 `mobile` 身份运行的 `accountsd` 可读）。 |
| `loginDelegates`/`signin/v2/login` 返回 `200 OK` 但 `getPhoto`/`get_account_settings`/`p158-quota`/`gateway.icloud.com` 立刻报 `401`（存储空间转不出来） | 只对齐了 token 签发接口，下游使用 token 的 `*.icloud.com` 与 `cloudd` 仍发原生 `<iPhone17,1>` + 原生 UDID，被苹果判定与 token 绑定身份冲突 | 升级至 `76cb8bb`（全链路对齐 `AARequest`、`AAURLSessionContext`、`aa_addDeviceIDHeader`、AuthKit 头与 `cloudd` `C2RequestOptions`），升级后无需虚拟机即可恢复 `HTTP 200`。 |

---

## 六、安全与合规红线

1. **零秘密入库**：严禁将 `apns_identity.p12`、`identity.der`、`activation-private.der`、`apns_identity.pass`、序列号、UDID 或完整 APNs Token 提交至 Git 或粘贴进公开日志；全部设备凭据须存放在仓库外 `0700` 目录（`0600` 文件权限）。
2. **零破坏原主机钥匙串**：`mint_macos_apns_identity.sh` 全程使用独立临时钥匙串并自动销毁，严禁导出或破坏 macOS `/Library/Keychains/apsd.keychain`。
3. **强制 TLS 与最小权限**：绝不关闭 TLS 服务端证书校验；设备端 `apns_identity.p12` 强制禁止 group-write 与 world-read/write，读取后立即安全擦除明文缓冲。
4. **仅限本人自有设备与账号**：签发的 APNs 证书与个人 Apple 账户仅供本人合法自有设备调试使用，操作完成后可随时恢复 macOS 虚拟机 SIP 并永久关闭虚拟机。
