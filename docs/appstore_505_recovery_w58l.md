# App Store 下载中断与桌面占位符恢复 `AMSErrorDomain Code=505` 根因分析、修复与原会话误解纠偏（`w58l`）

> **关联代码**：`userland/inject_store26.m`、`scripts/kernel/test_store26_host.py`
> **试跑镜像**：`t155-w58l-store-recovery`（`libredwood26_store.dylib` `381,424 B`，`arm64e PAC00`，`vendor_boot.img` SHA-256 `eac2f693a2cfa29f23cc5a011b1d0831723aa2831a598e04fd4f84a97f1c2406`）
> **验证样本**：VLC media player（`org.videolan.vlc-ios`，`itemId=650377962`，56.05 MB）

---

## 一、背景与现象

在 NX789J（iOS 26.6.2 / `23G90`，无 Apple FairPlay 硬件硅）上，常规在 App Store 内点击下载大多能通过热路径完成安装；但一旦出现以下两类恢复场景（最早在下载大型游戏《鸣潮》`id6475033368` 时暴露，随后使用小应用 VLC `id650377962` 100% 稳定复现），系统会立刻报错并弹出「无法安装 "<App>" 请稍后再试。」，底层错误为 `AMSErrorDomain Code=505 "FairPlay context unavailable"`（`installType=7 failureReason=1`）：

1. **路径 A（下载中途 `appstored` 被杀 / Jetsam / 重启后的冷续传）**：应用已生成桌面占位图标、`storeSystem.db` 已写入包元数据，但下载未完成时 `appstored` 重启，拉起后直接恢复 `AppInstallDownloadTask`。
2. **路径 B（点击桌面失败/云朵占位图标 `☁ <App>` 触发恢复）**：前一次安装失败后桌面残留 `☁` 图标，用户点击该桌面图标触发 `ContentRestoreTask` → `POST https://downloaddispatch.itunes.apple.com/contentRestore`。

---

## 二、原会话（`299eb0a9` / `w58i`–`w58k`）的四个误解与验证盲区纠偏

审计原排查会话记录并与 `w58k` 实机日志及 `23G90` `appstored` 反汇编交叉核对后，确认原会话存在四处关键误解：

| 编号 | 原会话结论 / 做法 | 实证事实与纠偏 |
| :--- | :--- | :--- |
| **误解 1** | 将改写得到的包表述为“未加密通用 IPA / 明文 IPA” | **术语混淆了两层完全不同的加密**。<br>1. **外层下载传输加密（Variant A / `dpInfo` / `hi32`）**：对 IPA 压缩包分块加密，需 `DecryptDataConsumer` + 硬件 FairPlay 解密，无 SEP 设备无法处理。<br>2. **内层 Mach-O 二进制加密（FairPlay `cryptid=1` + `SC_Info/*.sinf`）**：`inject_store26.m` 改写拿到的 **Variant B** 只是**外层 ZIP 传输无 `dpInfo`**；包内 Mach-O 二进制依然是**苹果原版 FairPlay 密文（`cryptid=1`）**，安装后保留原版密文与 CMS 签名，由 XNU 内核 `/dev/hakios_fp`（`apple_protect_pager`）按 4 KB 页实时透明解密运行，并非“未加密明文包”。 |
| **误解 2** | 认为 `w58k` 已修复并验证通过恢复路径 | **验收时偷换了触发入口**。原会话在 `w58k` 验证时没有点击桌面失败占位图标（`/contentRestore`），而是切回 App Store 站内点云朵按钮；站内云朵走的是原本就能成功的 `AMSPurchaseRequestEncoder → MZBuy.woa/wa/buyProduct` 热路径（`winBuyBody != nil` → `ClonedAppStoreBuy`），导致**路径 A 与路径 B 在 `w58k` 上其实全部仍未修复**。 |
| **误解 3** | 怀疑 `/contentRestore` 的参数瘦身键遗漏或 `buyProduct` 已返回 `dp=0` | 对 `23G90` `appstored` 反汇编证实：<br>• `ContentRestoreTask::main`（`0x10037c664`）向 `items[0]` 写入的 `vid` 是 `UUIDString`（`vendorID`），**不是**瘦身 `variant-id`，绝不能剥离；<br>• `0x10035b410..0x10035b460` 解析 `dpInfo` 时遍历的是 **`songList[0].sinfs[i].dpInfo`**。旧版 `rw_dd_parse_asset_plist` 只检查顶层 `item[@"dpInfo"]`，导致原生 `buyProduct` 的诊断摘要误报 `dp=0`，掩盖了 `storeSystem.db` 仍被写入 `dp_info` 的真相。 |
| **误解 4** | 在 `w58k` 中手写 Stage 6a/6b 合成体（`kbsync=<data>` + Mac `serialNumber`），且仅在内存缓存命中时进入 Stage 6 | 1. 实机日志显示原生 iOS `MZBuy.woa/wa/buyProduct` 发送的 `kbsync` 是 **Base64 `<string>`（`kb_t=str`）**、`guid` 是 **25 字符 iOS UDID（`guid_raw=25`）**、且**不带** Mac Configurator 的 9 字节 `serialNumber`。`w58k` 的 `stage6a/6b` 改成了 `<data>` + Mac 9B `serialNumber`，`stage6c` 又切到了 `MZFinance?guid=<12hex>`，三条分支从未同时满足 iOS `MZBuy` 协议，在 `/contentRestore` 上全部报 `Error 1004`。<br>2. Stages 2/5 使用 `Configurator/2.21` UA 携带 iOS Cookie/Token，被苹果直接拒绝为 `2042 "Sign In to the iTunes Store"`。<br>3. `appstored` 冷重启时 `winBuyBody/winBuyUA/raw_ck` 全为空，`w58k` 直接跳过了整个 Stage 6，必败于 `Code=505`。 |

---

## 三、两条真实故障路径的精确根因

### 路径 A：下载中途 `appstored` 强杀/重启后的冷续传
1. 首次购买或重下载时，原生 `buyProduct` 响应在 `sinfs[0].dpInfo` 中携带 `dpInfo`，`appstored` 将其持久化写入 `storeSystem.db`。
2. `hook_app_install_dl_main` 只在内存中改写 `AppPackage->_propertyValues`；若在下载完成前 `appstored` 进程退出（被杀 / Jetsam / 重启），新进程拉起后从 `storeSystem.db` 恢复出的 `AppInstallDownloadTask` 仍带有 `dp_info`。
3. 此时进程内 `g_dd_win_buy_*` 缓存全空（`win_hdrs=none win_body=none raw_ck=0 bag=0`）：
   - `w58k` 跳过 Stage 6；
   - Stages 1–5 使用 `Configurator/2.21` UA 全部失败（`401` / `2042` / `403`）；
   - `AppInstallDownloadTask` 保持 `dp_info` 进入 `DecryptDataConsumer`，因无硬件 FairPlay 抛出 `AMSErrorDomain Code=505`。

### 路径 B：点击桌面失败占位符 `☁ <App>`（`/contentRestore`）
1. 点击桌面失败图标触发 `ContentRestoreTask::main` → `POST downloaddispatch.itunes.apple.com/contentRestore`。
2. 即使 `AMSURLRequestEncoder` 钩子已剥离 `X-Apple-TA-Device`（`thin_strip=1`），`/contentRestore` 接口依然返回带 `dp_info` 的资产，随后进入 `hook_app_install_dl_main`。
3. 由于此前未执行过 `buyProduct`，`winBuyBody == nil`（且 `/contentRestore` 响应头不含 `X-Token`、部分请求体键名还污染了诊断缓存）；`w58k` 走入合成体分支：
   - `stage6a`：`guid=12hex` + `kbsync=<data>` + Mac 9B `serialNumber` → `http=200 fail=1004`；
   - `stage6b`：`guid=25char` + `kbsync=<data>` + Mac 9B `serialNumber` → `http=200 fail=1004`；
   - `stage6c`：`MZFinance?guid=<12hex>` + `kbsync=<string>` + Mac 9B `serialNumber` → `http=200 fail=1004`；
   - Stages 1–5 同样因 `Configurator/2.21` UA 全部报 `401 / 2042 / 403`，最终 `Code=505`。

---

## 四、修复方案（`w58l`）

核心原则：**不持久化任何敏感 Token/Cookie 到磁盘**，而是直接利用 `appstored` 进程内本就存在的 `AppleMediaServices` / `BagService` 原生能力完成零缓存冷自举与合规编码。

### 1. 冷启动零缓存实时自举（解决路径 A）
反汇编 `23G90` `appstored` 确认了三个非阻塞原生入口，封装为辅助函数：
- **`rw_dd_resolve_live_bag`**：优先复用缓存 `bag`，否则调用 `[[BagService appstoredService] lastBagNoAsyncBlocking].amsBag`（`0x10039c940`），再兜底 `+[AMSBag bagForProfile:@"AppStore" profileVersion:@"1"]`。
- **`rw_dd_resolve_live_ios_ua`**：优先复用捕获的 iOS UA，否则调用 `[AMSUserAgent userAgentForProcessInfo:[AMSProcessInfo currentProcess]]`（`0x10042ae68`），再兜底内置 iOS `appstored` UA（绝不把 `Configurator/2.21` 发给 `MZBuy`）。
- **`rw_dd_resolve_live_device_guid`**：优先复用捕获的 25 字符 UDID，否则调用 `[AMSDevice deviceGUID]`。
- **放宽 Stage 6 入口条件**：引入纯 C 判定 `rw_dd_should_run_stage6(has_win_body, has_ios_ua, has_cookie, has_bag)`，只要任一上下文可用即进入 Stage 6，冷重启不再跳过。

### 2. 原生 `AMSURLRequestEncoder` 编码 + 修正 iOS `MZBuy` 合成体（同时解决路径 A 与路径 B）
- 新增 **`rw_dd_post_plist_via_ams_encoder`**：当 `winBuyBody == nil` 时，通过 ARC 安全的 `rw_objc_alloc_fn_t` / `rw_objc_init1_fn_t` 构造 `AMSURLRequestEncoder`（`initWithBag:`、`setAccount:`、`setClientInfo:currentProcess`、`setUrlKnownToBeTrusted:YES`、`setIncludeClientVersions:YES`、`setMescalType:1`），调用 `requestByEncodingRequest:parameters:nil`（4 秒信号量 + `g_sync_http_mu` 超时竞态保护），由系统原生补齐 `AMSCookieDatabase` Cookie、Keychain `X-Token`、Anisette（AMD/MD）、UA 与 `AMSMescal` 签名；编码完成后剥离任何 `X-Apple-TA-*` 瘦身头，若未附带 `X-Apple-ActionSignature` 则补签 `sha1_20`（`enc+sha1_20`）。
- 修正 **`rw_dd_build_cloned_body`**（仅当 `winBuyBody == nil` 时生效，**完全保留**原有 `winBuyBody != nil` 的热路径 `ClonedAppStoreBuy`）：
  - `kbsync` 强制使用 Base64 `<string>`（`rw_dd_ios_buy_kbsync_as_data(true) == false`）；
  - `guid` 使用 25 字符 iOS UDID；
  - 去掉 Mac Configurator 9 字节 `serialNumber`（`rw_dd_ios_buy_include_mac_serial(true) == false`）；
  - 补齐 iOS `MZBuy` 必需字段：`appAdamId`、`salableAdamId`、`price="0"`、`pg="default"`、`pricingParameters="STDRDL"`、`productType="C"`、`needDiv="0"`、`buyWithoutAuthorization="true"`、`hasDoneAgeCheck="true"`、`hasAskedToFulfillPreorder="true"`；
  - 分级尝试：`stage6a`（`STDRDL` 不带 `appExtVrsId`，避免旧占位符版本过期导致 1004）→ `stage6b`（带 `appExtVrsId`）→ `stage6b2(stdq)`（兜底极少数首购未落库即中断的场景）→ `stage6c`（`MZFinance` 兜底）。

### 3. `sinfs[].dpInfo` 检测与缓存卫生
- 在 `rw_dd_parse_asset_plist` 中新增 `rw_dd_combined_dp_len(top_dp_len, sinf_dp_len)`，同步扫描 `item[@"sinfs"][i][@"dpInfo"]` / `dp-info`，防止隐藏在 `sinfs[]` 内的 `dpInfo` 被误判为无加密传输包。
- 在 `rw_dd_capture_request_headers` 中仅当 `isBuyProduct || salableAdamId != nil` 时更新 `g_dd_win_buy_body_keys`，并通过 `rw_dd_should_overwrite_buy_cookie` 阻止 `downloaddispatch.itunes.apple.com` 覆盖已捕获的 `*-buy.itunes.apple.com` Cookie；在 `rw_dd_capture_purchase_bag` 中增加 `t_in_dd_fetch > 0` 保护防止内部编码污染全局缓存。

---

## 五、测试方法、复现防坑与真机验证记录

### 1. 小应用精准中断方法（避坑备忘）
测试 50 MB 级小应用（如 VLC）若直接靠宿主机轮询或等下载界面出现再强杀，应用往往几秒内就已经下完；另外实机上 `mobile_installation.log.0` 位于 `/private/var/installd/Library/Logs/MobileInstallation/`（非 `/var/mobile/`），且 `hotd` 单次 `run` 命令超时约 30 秒。可靠的中断方法为：
- 在设备端本地 shell 里以 `0.05–0.1s` 间隔（总窗口 `<10s`）监测 `/tmp/store_console.log` 新增行，一旦出现 `DownloadDispatch ctx item=<itemId>` 立刻执行 `killall -9 appstored`——此时 `buyProduct` 已把含 `dp_info` 的包写入 `storeSystem.db`、桌面已生成 200 B 占位符，而 1 字节 IPA 尚未下载，可 100% 稳定复现冷重启续传。

### 2. 宿主机门禁验证（`xiaoxin` 远端）
- `python3 scripts/kernel/test_store26_host.py` 全部通过（`TEST_STORE26_HOST_PASS`）：
  - 新增 `rw_dd_should_run_stage6`、`rw_dd_ios_buy_kbsync_as_data`、`rw_dd_ios_buy_include_mac_serial`、`rw_dd_combined_dp_len`、`rw_dd_should_overwrite_buy_cookie` 的 ASan+UBSan 单测与静态检查；
  - 50,000 步 Store 协议/重定向/Cookie/零 PII Fuzz（ASan+UBSan）通过；
  - `clang` & `gcc` 双编译器 Wave 15 8 线程 TSan 通过。
- `libredwood26_store.dylib` 交叉编译 `-Wall -Wextra -Werror` 零告警，`codesign -v`、`arm64e (caps: PAC00)`、`otool -L` 零 `PrivateFrameworks`、`apfsck -cw` 与 4 项 XNUP 回读全部通过。

### 3. NX789J 真机验证矩阵（VLC `id650377962`）

| 场景 | `w58k`（修复前基线） | `w58l`（修复后实测） |
| :--- | :--- | :--- |
| **路径 B：首购中断残留的桌面 `☁ VLC` 占位符重试（`/contentRestore`）** | `stage6a/6b/6c` 全报 `Error 1004`，Stages 1–5 报 `401/2042/403`，弹窗「无法安装 "VLC"」（`Code=505`） | `win_body=none` → `stage6a` 首次请求即命中 **`src=AMSEncodedBuy`**（`56,049,684 B`, `chunks=6`, `sinf=1072 B`）→ `AppInstallInstallTask injected rewritten SINF` → `songDownloadDone`；`redwood_fpdec` 注册 3 个原版 `cryptid=1` 二进制 / 11,128 页（`errors=0`）；VLC 正常启动进入欢迎页（`pid 506`） |
| **路径 A：下载中秒杀 `appstored` 后冷重启零缓存续传 + 暂停/恢复** | 新 `appstored` `raw_ck=0 win_hdrs=none win_body=none bag=0`，跳过 Stage 6，Stages 1–5 全败，报 `Code=505` | `KILLED_APPSTORED_AT_ITER=9` 冻结为 200 B 占位符；新 `appstored`（`pid 1735`）在 `raw_ck=0 win_hdrs=none win_body=none ua=ams_ua guid_raw=25` 下首次即命中 **`src=AMSEncodedBuy`** 自动续传；手动暂停后再次点击恢复完整安装并写入 `1072 B` SINF，`redwood_fpdec` `errors=0` |
| **热路径回归（App Store 站内云朵重下载）** | `src=ClonedAppStoreBuy` 成功 | `src=ClonedAppStoreBuy` 6 秒完成下载安装，无回退 |
| **说明（未单独补测项）** | — | 全新未拥有应用（无云朵、首次点「获取」）全程不中断直装走的是未改动的 `ClonedAppStoreBuy` 热路径，逻辑已覆盖；如后续需严格覆盖该分支，可另选一个账号未购免费小应用做一次完整首装抽检 |
