# NX789J (SM8750) iOS 26 (23G90) 基带 M5 / M6 / M7 就绪度预审报告

> **审计范围**：M5（短信 SMS）、M6（VoLTE / VoNR IMS 注册与 SIP/IPsec 信令）、M7（VoLTE / VoNR AP 侧全双工语音媒体与听筒路由）
> **基线快照**：`H:\nx789j-hakios-bb`（XNU-12377 + `mach.development.bcm2837`）、23G90 原厂根文件系统（`094-95416-090.dmg` + DSC）、`system-full-t119.apfs`、`stage2_trial153_root`、M3 `pack_bb_m3_root.py`
> **审计性质**：100% 静态/二进制只读取证（零代码改动、零刷机、零真实用户隐私字段）

---

## 0. 执行摘要与里程碑红绿灯总览

| 里程碑 | 总体结论 | 核心就绪面（已验证无需大改） | 必须提前落地的 P0 / P1 阻断与高风险修复 |
| --- | --- | --- | --- |
| **M5：短信（SMS over NAS）** | **🟢 接近直接可用（需补 1 项 P1 plist）** | 1. 23G90 `WMS (0x05)` 全量 20 个外发 Request Msg ID 与全部 TLV 均为标准 QMI，**0 个 `0x55xx` / `>=0x80` Apple 私有扩展**，`hakios_bb_qmux.c` 无需新增 WMS 拦截；<br>2. 四大中国运营商在 IMS 未注册时均允许 LTE/NR NAS 短信（CMCC/CUCC/CTCC/CBN 核验通过）；<br>3. `MobileSMS.app`、`imagent`、`IMDPersistenceAgent.xpc` 均已在位。 | - **P1**：`stage2_trial153_root` 裁掉了 **`com.apple.identityservicesd.plist`**（导致 `imagent`/`MobileSMS` 初始化长期超时或状态异常），建议连同 `com.apple.CommCenterMobileHelper.plist` / `com.apple.CommCenterRootHelper.plist` 一并恢复。<br>- **P2**：真机观察 `WMS 0x0047`（TLV `0x15..0x18`）与 `WMS 0x005f` 是否被 SM8750 MPSS 拒收（均为非致命）。 |
| **M6：VoLTE / VoNR（IMS 注册与呼叫控制）** | **🟡 条件就绪（存在 3 处 P0 级必改阻断）** | 1. XNU-12377 已完整编入 `ipsec` / `esp` / `ah` / `PF_KEY`，`ipsec_bypass=1` 会在首条 SA/SP 下发时自动清零；<br>2. `libIPTelephony.dylib` 通过 `NEIPSecDBCreateSession()` -> `_NEHelperGetPFKeySocket()` 委托 **root 权限的 `/usr/libexec/nehelper`** 打开 `PF_KEY`，**不存在 `_wireless` 无权建 `PF_KEY` 的硬障碍**；<br>3. `CommCenter` 已持有全部 IPsec/NEHelper entitlements（202 项 < `miniamfi` 256 项 DER 上限）；<br>4. `minicrypto` 已完整实现 `NULL`、`AES-CBC`、`HMAC-SHA1-96`、`HMAC-MD5-96`。 | - **P0-1（内核防 Panic）**：`osfmk/minicrypto/mc_provider.c` 将 **`3DES-CBC`**（`ccdes_key_is_weak_fn`、`cctdes_ecb_*`）及 `AES-GCM`/`ChaCha20` 留为 `NULL`，而 23G90 `libIPTelephony.dylib` 主动向 P-CSCF 通告并支持 `ealg=des-ede3-cbc`——一旦现网选中 `des-ede3-cbc`，`esp_cbc_mature()` 将**直接空指针解引用触发 Kernel Panic**！必须在 `esp_core.c` 加 `NULL` 保护拒收（或补最小 3DES-ECB 实现）。<br>- **P0-2（用户态拨号必补）**：`stage2_trial153_root` 裁掉了 **`com.apple.telephonyutilities.callservicesd.plist`**（34 个 MachServices），缺少它将导致 `MobilePhone.app` / `InCallService.app` / CallKit / 呼入呼出控制完全瘫痪。<br>- **P0-3（QMUX 跨服务补漏）**：`EurekaCallCommandDriver` 同时打开 `NAS (0x03)` 与 `VOICE (0x09)` 客户端，并在每通 VoLTE/VoNR 呼叫中通过 `NAS (0x03)` 发送 3 个未正确拦截的消息：**`NAS 0x00a1`**（`sendImsCallStatusToBaseband`）、**`NAS 0x00e2`**（`selectCallRat`）、**`NAS 0x5562`**（`updateWifiCallStatus`，当前 `hakios_bb_qmux.c:1367` 误放在 `VOICE 0x09` 下而在 `NAS 0x03` 下落入 `UNSUPP`）；另有 `VOICE 0x0020`（`VOICE_DIAL_CALL`）携带高编号可选 TLV **`0x60`/`0x61`**（低于 `0x80`，需按需剥离）。 |
| **M7：VoLTE / VoNR 全双工语音与听筒** | **🟠 硬件并发可行，HAL/DSP 需 4 项关键改造** | 1. 内核 ADSP AudioReach 放音图（`SG_PLAY`/`SG_SPEAKER`）与录音图（`SG_MIC`/`SG_CAPTURE`）DMA 共享内存严格隔离（`[0x0000..0x7800)` vs `[0x8000..0x9E00)`），GPR 异步事件与锁链路无死锁；<br>2. `avconferenced`、`audiomxd`、`mediaplaybackd` 与 `AVConference.framework` 均完整在位；<br>3. **重大利好**：NX789J 现存 `/fw/aw882xx_acf.bin` **原厂已内置 `profile=10`（硬件听筒模式 `RCV_MODE=1`、`-13.5 dB` 衰减）**，无需逆向或手写寄存器表即可在顶部功放 `0x34` 上安全实现真听筒！ | - **P0-1（声学回环延迟 + 回声消除风险）**：当前实测全双工缓冲达 **~160–220 ms**（`RING_PREFILL` 40 ms + `IN_FLIGHT` 80 ms + 录音缓冲 + HAL `TIMESTAMP_PERIOD` 341 ms），且 `audio_plugin.c` 上报 `Latency=0`/`SafetyOffset=0`、回采输入为全静音，将直接击穿 VPIO 软件 AEC 尾长导致严重回声/啸叫。<br>- **P0-2（听筒模式未接入）**：`redwood_speaker.c:601` 跳过了 `profile=10` 且双功放硬绑定齐开齐关，`audio_plugin.c` 缺少 `BuiltInReceiver` 路由切换。<br>- **P1-1（VPIO 能力与采样率协商）**：`MediaExperience` 查询 `'pvpr'` (`0x70767072`) 属性，且 `audio_plugin.c:895` 仅接受 48 kHz（`AVConference` EVS/AMR-WB 16 kHz / VPIO 24 kHz 需确认 HAL SRC 是否接管或插件支持多采样率）。<br>- **P1-2（DTX 断电切音 & fd 竞态）**：`nx_amp_watcher_thread` 3 s 静默关功放、`mic_ios_thread` 300 ms 拆麦克风会切掉 VoLTE DTX 首字；`audio_plugin.c` `stop_io()`/`codec_read()` 存在无锁 `mic` fd 竞态。 |

---

## 1. Q1 审计：XNU-12377 内核 IPsec / ESP / `PF_KEY` 与 `NEIPSecDB` 就绪度

### 1.1 内核 IPsec / ESP / `PF_KEY` 编译与运行期开关核实

对 `/root/hakios-nx789j-bb` 源码与已编译产物 `/root/hakios-nx789j-bb/build/out/mach.development.bcm2837` 的静态源码 + `llvm-nm-18` 符号审计结果如下：

1. **编译选项完全启用**：
   - `config/MASTER`（L166–167, L173）定义 `options IPSEC`、`options IPSEC_ESP`。
   - `config/MASTER.arm64.bcm2837`（L39）明确开启：`VPN = [ ipsec flow_divert necp content_filter ]`。
   - `bsd/conf/files`（L307, L406–415, L446–449）将 `bsd/netkey/{key.c,keysock.c,keydb.c,key_debug.c}` 与 `bsd/netinet6/{ipsec.c,ah_core.c,ah_input.c,ah_output.c,esp_core.c,esp_input.c,esp_output.c,esp_rijndael.c,esp_chachapoly.c,esp_gcm.c}` 全部编入内核。
2. **目标内核二进制实测符号**：
   `llvm-nm-18 /root/hakios-nx789j-bb/build/out/mach.development.bcm2837` 实测确认以下符号全部存在：
   - `PF_KEY` 协议域与管理：`_keydomain_s`（已在 `bsd/kern/uipc_domain.c:744` 挂载）、`_key_init`、`_key_parse`、`_key_add`、`_key_delete`、`_key_getspi`、`_key_update`、`_key_allocsa`、`_key_allocsa_policy`、`_key_sendup_mbuf`。
   - ESP/IPsec 转发与控制：`_esp4_input`、`_esp4_output`、`_esp6_input`、`_esp6_output`、`_esp_null_encrypt`、`_esp_null_decrypt`、`_esp_aes_cbc_encrypt_data`、`_esp_aes_cbc_decrypt_data`、`_ipsec4_set_policy`、`_ipsec6_set_policy`、`_ipsec_register_control`、`_ipsec_bypass`。
3. **`ipsec_bypass` 启动初始值与自动切换机制**：
   - `bsd/netinet6/ipsec.c:192` 默认初始化 `int ipsec_bypass = 1;`（无策略时的快速路径优化）。
   - **无需人工修改 sysctl**：一旦首条 SP/SA 通过 `PF_KEY`（`bsd/netkey/key.c:717` `key_start_timehandler()` / `key.c:2660` `key_spdadd()`）或 `setsockopt(IP_IPSEC_POLICY)`（`bsd/netinet6/ipsec.c:1677` `ipsec4_set_policy()`）下发，内核**自动执行 `ipsec_bypass = 0`**；仅当所有 SA/SP 全部失效清空后才在 `key.c:6354` 恢复为 `1`。

### 1.2 核心 P0 风险：`osfmk/minicrypto` 加密表缺失导致的 `3DES-CBC` 内核 Panic 陷阱

Hakios 在无闭源 `corecrypto.kext` 的环境下通过 `patches/xnu-12377/added/osfmk/minicrypto/{mc_provider.c,mc_aes.c,mc_digests.c}` 向 XNU 注册 `g_crypto_funcs`（启动自检见 `mc_provider.c:403–469`）。源码注释（`mc_provider.c:15–17`）明确写明：

> *"NOT provided (function pointers left NULL; using them will fault): AES-XTS, AES-GCM, DES/3DES, ChaCha20-Poly1305, RSA"*

经逐一比对 23G90 `libIPTelephony.dylib`（`IMSSecurityAssociation::fillDictionaryWithPermanentSAFields` VA `0x20db9b35c` 及字符串表 VA `0x20df40ed8..0x20df41010`）与 XNU `bsd/netinet6/{esp_core.c,esp_rijndael.c,ah_core.c}` + `libkern/crypto/corecrypto_{aes,des}.c` 的调用链，得到 3GPP TS 33.203 IMS AKA IPsec 全算法就绪矩阵：

| IMS SIP `Security-Client` / `Security-Server` 算法 | `PF_KEY` 常量 | `libIPTelephony` 是否支持/通告 | XNU 内核调用路径 | `minicrypto` 实现状态 | M6 判定 |
| --- | --- | --- | --- | --- | --- |
| `ealg=null` | `SADB_EALG_NULL` | ✅ 支持（`'null'`） | `esp_core.c:428–482` `esp_null_*`（无密码学调用） | 无需 crypto | **🟢 PASS** |
| `ealg=aes-cbc`（128/192/256-bit） | `SADB_X_EALG_RIJNDAELCBC` | ✅ 支持（`'aes-cbc'`） | `esp_rijndael.c:111–112` -> `corecrypto_aes.c:38,75` -> `g_crypto_funcs->ccaes_cbc_{encrypt,decrypt}` | ✅ `mc_aes.c` 已实现并过启动自检（纯 C 查表实现，对 SIP 信令吞吐完全充裕） | **🟢 PASS** |
| `alg=hmac-sha-1-96` | `SADB_AALG_SHA1HMAC` | ✅ 支持（`'hmac-sha-1-96'`） | `ah_core.c:149–163, 251–310` -> `g_crypto_funcs->ccsha1_di` + `cchmac_*` | ✅ `mc_digests.c` 已实现并自检 | **🟢 PASS** |
| `alg=hmac-md5-96` | `SADB_AALG_MD5HMAC` | ✅ 支持（`'hmac-md5-96'`） | `ah_core.c:149–163, 251–310` -> `g_crypto_funcs->ccmd5_di` + `cchmac_*` | ✅ `mc_digests.c` 已实现并自检 | **🟢 PASS** |
| **`ealg=des-ede3-cbc`** | **`SADB_EALG_3DESCBC`** | **⚠️ 主动通告并支持（`'des-ede3-cbc'`）** | `esp_core.c:628` `esp_cbc_mature()` -> `des_is_weak_key()` -> `corecrypto_des.c:102` **`g_crypto_funcs->ccdes_key_is_weak_fn(key, 8)`**；加密期调 **`g_crypto_funcs->cctdes_ecb_{encrypt,decrypt}`** | **❌ 全部为 `NULL`！** | **🔴 P0 KERNEL PANIC！** |
| `AES-GCM` / `ChaCha20-Poly1305` | `SADB_X_EALG_AES_GCM` / `CHACHAPOLY` | 非 3GPP IMS-AKA 必需（IKEv2/Wi-Fi Calling 可能触及） | `esp_gcm.c` / `esp_chachapoly.c` -> `g_crypto_funcs->ccaes_gcm_*` / `ccchacha20poly1305_*` | **❌ 全部为 `NULL`！** | **🟠 P1 潜在 Panic（需同批防呆）** |

**风险剖析**：
- 国内四大运营商现代 VoLTE/VoNR P-CSCF 通常优先协商 `ealg=null` 或 `ealg=aes-cbc` 配 `hmac-sha-1-96`/`hmac-md5-96`，**但部分省份老旧或兼容策略 P-CSCF 仍会在 `401 Unauthorized` 的 `Security-Server` 头中将 `des-ede3-cbc` 设为最高 `q=` 优先级**。
- 由于 `libIPTelephony.dylib` 在 `Security-Client` 中主动通告了 `des-ede3-cbc`，一旦服务器选中它，`CommCenter` 下发 `SADB_ADD(SADB_EALG_3DESCBC)` 时内核将瞬间因跳转到 `0x0` 发生不可恢复的 **Kernel Panic**。

**M6 最小修复方案（建议 A+B 并行，A 为 P0 必做）**：
- **修复 A（P0 安全底线，~15 行内核防御补丁）**：在 `bsd/netinet6/esp_core.c` 的 `esp_algorithm_lookup()` 或 `esp_cbc_mature()` / `esp_gcm_mature()` / `esp_chachapoly_mature()` 中检查 `g_crypto_funcs->cctdes_ecb_encrypt == NULL || g_crypto_funcs->ccdes_key_is_weak_fn == NULL`（以及 `ccaes_gcm_init == NULL`、`ccchacha20poly1305_init == NULL`），若为 `NULL` 则立即返回 `EINVAL` / 失败（绝不解引用空函数指针）。
- **修复 B（P1 现网兜底，可选但强烈推荐）**：在 `osfmk/minicrypto/` 中补齐轻量 clean-room 3DES-ECB + `ccdes_key_is_weak_fn`（约 180 行标准 FIPS 46-3 C 代码，无专利/许可风险），同时彻底兼容任何只接受 `des-ede3-cbc` 的省份 P-CSCF。

### 1.3 `_wireless` 非 root 进程如何创建 `PF_KEY`：`NEIPSecDB` -> `nehelper` 实证闭环

如果进程直接执行 `socket(PF_KEY, SOCK_RAW, PF_KEY_V2)`：
- `bsd/kern/uipc_socket.c:586` 仅当 `!suser(kauth_cred_get(), NULL)`（即 `euid == 0`）时置位 `SS_PRIV`；
- `bsd/net/raw_usrreq.c:199` 在 `(so->so_state & SS_PRIV) == 0` 时直接返回 `EPERM`。
因此若 `CommCenter`（以 `_wireless` 非 root 运行）直接 `socket(PF_KEY, ...)`，必然报错 `EPERM`。

但对 23G90 DSC 中 **`NetworkExtension.framework`** 的反汇编证实，苹果在用户态已采用特权代理模式，**`CommCenter` 根本不直接调用 `socket(PF_KEY, ...)`**：
- `libIPTelephony.dylib` 调用 `_NEIPSecDBCreateSession`（VA `0x1bd2c7bc4`）
  -> `_NEIPSecDBCreateSessionWithSocket`（VA `0x1bd2c7360`）
  -> `_NEPFKeyOpen`（VA `0x1bd308d48`）
  -> `bl 0x1bfc05a70`（**`_NEHelperGetPFKeySocket`**）
- `_NEHelperGetPFKeySocket` 通过 XPC 请求 **`/usr/libexec/nehelper`**（`com.apple.nehelper-embedded.plist`，以 **`root`** 运行），由 `nehelper` 在内核打开带 `SS_PRIV=1` 的 `PF_KEY` socket 并通过 Mach port/fd 传回给 `CommCenter`；此后 `CommCenter` 直接在该 fd 上发送 `SADB_REGISTER`/`SADB_GETSPI`/`SADB_ADD`/`SADB_UPDATE`/`SADB_X_SPDADD` 均合法放行。

**依赖与 Entitlement 实测核查（全部 PASS）**：
1. **`nehelper` 在位**：`stage2_trial153_root/LaunchDaemons/com.apple.nehelper-embedded.plist`（root）、`com.apple.nesessionmanager.plist`（root）、`com.apple.racoon.plist`（root）**全部已在 `t153` 根文件系统中保留**。
2. **`CommCenter` Entitlements 完备且未超上限**：`ldid -e` 实测 23G90 `CommCenter` 已完整持有：
   - `com.apple.private.SecureNetworking.ipsec_db = true`
   - `com.apple.private.SecureNetworking.ipsec_ike = true`
   - `com.apple.private.nehelper.privileged = true`
   - `com.apple.private.necp.policies = true`、`com.apple.private.necp.match = true`
   - `com.apple.private.network.socket-delegate = true`、`com.apple.private.network.interface-control = true`、`com.apple.private.neagent = true`
   - 顶层 Entitlement 字典共 **202 个 key**，安全低于 `miniamfi_entitlements.cpp:281` 的 `cnt <= 256` DER 合成上限（`mk_commcenter_bb.py` 重签完整保留）。
3. **M6 真机验证关注点**：`Sandbox.kext` 未加载且 `miniamfi` 放行 ad-hoc 重签；真机首次跑 IMS 注册时需确认 `nehelper` 正常拉起并接受重签版 `CommCenter` 的 XPC 鉴权（若 `nehelper` 对客户端做额外签名校验，可在 `COM6` / `nehelper` 日志第一时间定位）。

---

## 2. Q2 审计：23G90 `WMS (0x05)` 与 `VOICE (0x09)` 全量外发消息/TLV 及四大运营商策略

### 2.1 二进制归属核实

经扫描 23G90 全部通信相关动态库，确认高通 QMI 短信与语音命令驱动**100% 集中于 `libCommCenterMCommandDrivers.dylib`**（含 `QMISMSCommandDriver`、`EurekaCallCommandDriver`、`EurekaCallFormatter`、`EurekaGSMCallFormatter`、`EurekaC2KCallFormatter`、`QMISuppServicesCommandDriver`、`EurOTASPService`、`QMICDMASettingsCommandDriver` 等）；`libCommCenterKCommandDrivers.dylib` 仅为 Apple/Intel ARI（`IBI*`），`libBasebandCommandDriversQMI.dylib` 与 `libQMIParserDynamic.dylib` 中 `wms::`/`vs::` 符号数均为 0。

### 2.2 `WMS (0x05)` 全量外发 Request Msg ID 与 TLV 审计表（共 20 条）

通过反汇编 `libCommCenterMCommandDrivers.dylib` 中全部 324 个 WMS 函数及 `MutableMessageBase(uint16_t)` / `TlvWrapper<wms::tlv::*>` 构造点，穷举出 23G90 `CommCenter` 对 `WMS (0x05)` 发出的**全部 20 个 Request Msg ID 与全部外发 TLV**：

| Msg ID | 标准 QMI WMS 名称 | 23G90 实测外发 TLV Tag 与内部符号名 | 是否标准 / 风险评级 | `hakios_bb_qmux.c` 建议动作 |
| --- | --- | --- | --- | --- |
| `0x0001` | `QMI_WMS_SET_EVENT_REPORT` | `0x10` `ReportMTMessage`, `0x12` `ReportMwiMessage` | ✅ 标准 QMI | 透传 |
| `0x0020` | `QMI_WMS_RAW_SEND` | `0x01` `RawSend`, `0x10` `ForceDC`, `0x11` `FollowDC`, `0x12` `LinkTimer`, `0x13` `IMSControl`, `0x14` `RetryControl`, `0x15` `RetryID` | ✅ 标准高通 WMS v01（含 `sms_on_ims`/`retry_message`/`retry_message_id`） | 透传 |
| `0x0022` | `QMI_WMS_RAW_READ` | `0x01` `MemoryStorageIdentification`, `0x10` `Message_Mode` | ✅ 标准 QMI | 透传 |
| `0x0023` | `QMI_WMS_MODIFY_TAG` | `0x01` `MessageTag`, `0x10` `Message_Mode` | ✅ 标准 QMI | 透传 |
| `0x0031` | `QMI_WMS_LIST_MESSAGES` | `0x01` `MemoryStorage`, `0x10` `RequestedTag`, `0x11` `Message_Mode` | ✅ 匹配真实高通 MPSS IDL（注：旧版 `libqmi` 曾有 `0x11/0x12` 偏移 Bug，23G90 的 `0x10/0x11` 才是高通真值） | 透传 |
| `0x0032` | `QMI_WMS_SET_ROUTES` | `0x01` `Routes` | ✅ 标准 QMI | 透传 |
| `0x0034` | `QMI_WMS_GET_SMSC_ADDRESS` | 无请求 TLV | ✅ 标准 QMI | 透传 |
| `0x0035` | `QMI_WMS_SET_SMSC_ADDRESS` | `0x01` `SetAddress`, `0x10` `SetAddressType` | ✅ 标准 QMI | 透传 |
| `0x0037` | `QMI_WMS_SEND_ACK` | `0x01` `ACKInfo`, `0x10` `_3GPP2Info`, `0x11` `_3GPPInfo`, `0x12` `SmsOnIms` | ✅ 标准 QMI | 透传 |
| `0x0038` | `QMI_WMS_SET_RETRY_PERIOD` | `0x01` `RetryPeriod` | ✅ 标准 QMI | 透传 |
| `0x0039` | `QMI_WMS_SET_RETRY_INTERVAL` | `0x01` `RetryInterval` | ✅ 标准 QMI | 透传 |
| `0x003a` | `QMI_WMS_SET_DC_DISCONNECT_TIMER` | `0x01` `DcDisconnectTimer` | ✅ 标准 QMI | 透传 |
| `0x003c` | `QMI_WMS_SET_BROADCAST_ACTIVATION` | `0x01` `ActivationInfo`, `0x10` `FilteringInfo` | ✅ 标准 QMI | 透传 |
| `0x003d` | `QMI_WMS_SET_BROADCAST_CONFIG` | `0x01` `BroadcastConfigInfo`, `0x10` `3GPP_Req`, `0x11` `3GPP2_Req` | ✅ 标准 QMI | 透传 |
| `0x003e` | `QMI_WMS_GET_BROADCAST_CONFIG` | `0x01` `BroadcastConfigInfo` | ✅ 标准 QMI | 透传 |
| `0x0043` | `QMI_WMS_GET_MESSAGE_WAITING` | 无请求 TLV | ✅ 标准 QMI | 透传 |
| `0x0047` | `QMI_WMS_INDICATION_REGISTER` | `0x10` `RegTransportLayerInfo`, `0x11` `RegTransportNwInfo`, `0x12` `CallStatusInfo`, `0x13` `ServiceReady`, `0x14` `BroadcastConfig`, `0x15` `RegTransportLayerMwiInfo`, `0x16` `SimReadyInfo`, `0x17` `SmscAddrInfo`, `0x18` `MemFullInd` | ✅ 标准高通 WMS v01 扩展位；🟡 M5 真机关注 `0x15..0x18` 是否触发 `INVALID_TLV` | 默认透传；仅当 MPSS 拒收时按需剥离对应可选位 |
| `0x004c` | `QMI_WMS_BIND_SUBSCRIPTION` | `0x01` `SubscriptionType` | ✅ 标准 QMI | 透传 |
| `0x005c` | `QMI_WMS_GET_SERVICE_READY_STATUS` | 无请求 TLV | ✅ 标准 QMI | 透传 |
| `0x005f` | `QMI_WMS_SET_MSG_WAITING_INFO` (`storeMsgWaitingInfo`) | `0x01` `MsgWaitingInfo` | 🟡 高通扩展/OEM 命令，非致命 | 默认透传；若 MPSS 返回 `NOT_SUPPORTED` 可改为 `APPLE_MSG_REPLY_OK` |

**WMS 关键结论**：在全部 20 条外发请求中，**Apple `0x55xx` 私有 Msg ID 数量 = 0，Apple `>=0x80` 私有 TLV 数量 = 0**！M5 短信收发的 QMI 协议面极其干净。

### 2.3 `VOICE (0x09)` 全量外发 Request Msg ID + 跨 `NAS (0x03)` Apple 扩展审计表

#### (A) `VOICE (0x09)` 外发 Request（共 22 条）

| Msg ID | 标准 QMI VOICE 名称 | 23G90 实测外发 TLV | 风险与审计发现 | `hakios_bb_qmux.c` 建议动作 |
| --- | --- | --- | --- | --- |
| `0x0003` | `VOICE_INDICATION_REGISTER` | `0x13` `CallEventsNotify`, `0x14` `HandoverEventEnable` | ✅ 标准 QMI | 透传 |
| **`0x0020`** | **`VOICE_DIAL_CALL`** | `0x01` `CallingNumber`, `0x10` `CallType`, `0x11` `ClirType`, `0x14` `EmergencyCategory`, **`0x60` `TtyMode`**, **`0x61` `IsNormalSetupEmergencyCall`** | **⚠️ 重要预警：TLV `0x60` 与 `0x61` 为高编号 Apple/QCOM 扩展 TLV，且数值 `< 0x80`，现有 `should_strip_outbound_tlv()` 的 `tlv_type < 0x80` 短路逻辑不会过滤它们！** | 默认透传，M6 真机若见 `VOICE 0x0020` 返回 `QMI_ERR_INVALID_TLV` 立即按 `(SVC_VOICE, msg 0x0020)` 定向剥离 `0x60`/`0x61` |
| `0x0021` / `0x0022` | `VOICE_END_CALL` / `VOICE_ANSWER_CALL` | `0x01` `CallIdentifier` | ✅ 标准 QMI | 透传 |
| `0x0027` / `0x002c` | `VOICE_SEND_FLASH` / `SET_PREFERRED_PRIVACY` | `0x01`/`0x10`（仅 C2K） | ✅ 标准 QMI（国内纯 LTE/NR 不会触发） | 透传 |
| `0x0028` / `0x0029` / `0x002a` | `BURST_DTMF` / `START_CONT_DTMF` / `STOP_CONT_DTMF` | `0x01` | ✅ 标准 QMI | 透传 |
| `0x0031` | `VOICE_MANAGE_CALLS` | `0x01` `CallInfo`, `0x10` `CallIdentifier` | ✅ 标准 QMI | 透传 |
| `0x0033`–`0x0039` | `SET_SUPS_SERVICE` / `GET_{CW,CB,CLIP,CLIR,CF}` / `SET_CB_PWD` | `0x01`, `0x10`–`0x13` | ✅ 标准 QMI | 透传 |
| `0x003b` / `0x003c` / `0x0043` | `ANSWER_USSD` / `CANCEL_USSD` / `ORIG_USSD_NO_WAIT` | 标准 USSD TLV | ✅ 标准 QMI | 透传 |
| `0x0040` / `0x0044` | `VOICE_SET_CONFIG` (`0x10` `AutoAnswer`) / `VOICE_BIND_SUBSCRIPTION` (`0x01`) | 标准 TLV | ✅ 标准 QMI | 透传 |
| `0x004c` / `0x004d` | `VOICE_GET_COLR` / `VOICE_GET_CNAP` | 无请求 TLV | ✅ 标准 QMI | 透传 |
| `0x0064` | `VOICE_CONF_SRVCC_CALLS` | `0x01` `CallConfigList` | ✅ 高通 SRVCC 标准消息（无 2G/3G 回落时极少触发） | 透传 |

> 注：反汇编中见到的 `0x55f0`（`EurekaCallCommandDriver::registerForQMIIndications` `$_6`）仅是**入站 Indication 回调注册**，不会产生任何外发 QMI 请求；另外全量扫描证实 `VOICE (0x09)` 外发消息中同样有 **0 个 `>=0x80` TLV**。

#### (B) 重大 P0 发现：`EurekaCallCommandDriver` 跨 `NAS (0x03)` 发送的 3 个 Apple/扩展消息

反汇编 `EurekaCallCommandDriver::createQMIClients()` 证实其同时申请了 **`NAS (0x03)`**（VA `0x23e3220b0`, `w1=#3`）与 **`VOICE (0x09)`**（VA `0x23e3221b0`, `w1=#9`）两个 QMI 客户端，并在 VoLTE/VoNR 呼叫控制中向 **`NAS (0x03)`** 发送了以下 4 项需要关注的消息/TLV，其中 **3 项在当前 `hakios_bb_qmux.c` 中缺失或服务号放错**：

| 服务 & Msg ID | 函数与地址（`libCommCenterMCommandDrivers.dylib`） | 外发 TLV | `hakios_bb_qmux.c` 现状（L1319–1370） | M6 必须做的增量调整 |
| --- | --- | --- | --- | --- |
| **`NAS (0x03)` `0x00a1`** | `EurekaCallCommandDriver::sendImsCallStatusToBaseband` (VA `0x23e332b38`) | `0x01` `CallState`, `0x0a` `CallEndReason`, `0x10` `CallType`, `0x11` `ImsSystemMode`, `0x14` `CallTermination` | **未拦截（透传）** | **P0/P1**：每通 VoLTE/VoNR 呼叫起止都会发！若 SM8750 MPSS 返回 `INVALID_QMI_CMD`/`NOT_SUPPORTED`，在 `SVC_NAS` 增 `0x00A1 -> APPLE_MSG_REPLY_OK`（建议真机实测或直接防呆拦截） |
| **`NAS (0x03)` `0x00e2`** | `EurekaCallCommandDriver::selectCallRat` (VA `0x23e333640`) | `0x01` `CallModePreference`, `0x02` `PrefCallType` | **未拦截（`SVC_NAS` 仅拦了 `0x00e6/0x00eb/0x00ec/0x010b`）** | **P0**：明确为 Apple 私有 NAS 选网指令，在 `SVC_NAS` 增 **`0x00E2 -> APPLE_MSG_REPLY_OK`** |
| **`NAS (0x03)` `0x5562`** | `EurekaCallCommandDriver::updateWifiCallStatus` (VA `0x23e332538`) | `0x10` `nas::tlv::WiFiCallSupport`, `0x11` `nas::tlv::WiFiCallState` | **⚠️ 服务号放错！** `hakios_bb_qmux.c:1367` 把 `0x5562 -> REPLY_OK` 放到了 `SVC_VOICE`，而在实际发送的 `SVC_NAS` 里落入了 `0x5556..0x557c -> APPLE_MSG_REPLY_UNSUPP`！ | **P0**：在 `SVC_NAS` 的 `APPLE_MSG_REPLY_OK` 列表中加入 **`0x5562`**（可保留 `SVC_VOICE` 兜底或清理） |
| `NAS (0x03)` `0x0003` TLV `0x3f` | `EurekaCallCommandDriver::bindNASSubscription_sync` `$_0` | `0x3f` `nas::tlv::CallReadyInd` | 未剥离（`< 0x80`） | P2 观察：若 SM8750 MPSS 对 `NAS 0x0003` 返回 `INVALID_TLV`，再按 `(SVC_NAS, 0x0003)` 剥离 `0x3f` |

### 2.4 中国四大运营商 23G90 原厂 Carrier Bundle 对比（SMS over IMS vs NAS / VoLTE / VoNR）

以下字段全部直接解析自 23G90 原厂镜像 `094-95416-090.dmg` 的 `/System/Library/Carrier Bundles/iPhone/*.bundle/carrier.plist`：

| 运营商（Bundle / PLMN） | `IMSConfig.Signaling` | `IMSConfig.Voice` | `IMSConfig.SMS` & `SMSSettings` | M5 短信路径结论 | M6 语音与短信路径结论 |
| --- | --- | --- | --- | --- | --- |
| **中国移动 CMCC**<br>`CMCC_cn.bundle`<br>(`46000/02/07/08`) | `UseIPSec=True`<br>`DefaultAuthAlgorithm=AKAv1-MD5` | `EnableVolteByDefault=True`<br>`EnableVoNRByDefault=True`<br>`SupportsVoNR=True`<br>Codec 含 EVS WB 16 kHz 24.4k | `enableInNonVoLTEMode=False`<br>**`allowCSFBInVolteMode=True`**<br>`SupportedDomains={NR:True}`<br>`TR1MTimer=133s`, `IsFatalOnIMSSendFailure=True`<br>`TransportFallback=True` | **✅ M5 可直接收发**：未注册 IMS 时走 **SMS over NAS (`WMS 0x05`)**，且无 IMS 阻断 | IMS 注册后 NR SA 优先 **SMS over IMS (SIP MESSAGE)**；支持 `TransportFallback=True` 回落 NAS |
| **中国联通 CUCC**<br>`Unicom_cn.bundle`<br>(`46001/09`) | `UseIPSec=True`<br>`DefaultAuthAlgorithm=AKAv1-MD5`<br>`ussdEnabled=True` | `EnableVolteByDefault=True`<br>`EnableVoNRByDefault=True`<br>`SupportsVoNR=True` | `enableInNonVoLTEMode=False`<br>**`allowCSFBInVolteMode=True`**<br>`SupportedDomains={NR:True}`<br>**`TransportFallback=False`** | **✅ M5 可直接收发**：未注册 IMS 时走 **SMS over NAS (`WMS 0x05`)** | IMS 注册后 NR SA 走 **SMS over IMS**；因 `TransportFallback=False`，若 IMS 短信通道异常不会静默回落 NAS |
| **中国电信 CTCC**<br>`ChinaTelecom_USIM_cn.bundle`<br>(`46011` / `20404`) | `UseIPSec=True`<br>`DefaultAuthAlgorithm=AKAv1-MD5`<br>`ussdEnabled=True` | **`BlockCallsOverCS=True`**<br>`EnableVolteByDefault=True`<br>`EnableVoNRByDefault=True`<br>`SupportsVoNR=True` | `SupportedDomains={NR:True}`<br>**`allowCSFBInVolteMode=False`**<br>`TR1MTimer=133s`<br>**`TransportFallback=False`** | **✅ M5 可走 LTE/NR SMSoNAS**：未注册 IMS 时走 `WMS 0x05`（注：含自注册配置 `TerminalRegistration`） | **纯 VoLTE/VoNR 制式（禁用 CS 语音）**；IMS 注册后严格走 **SMS over IMS**，无 CSFB 回落 |
| **中国广电 CBN**<br>`CBN_cn.bundle`<br>(`46015`) | `UseIPSec=True`<br>`DefaultAuthAlgorithm=AKAv1-MD5` | **`BlockCallsOverCS=True`**<br>**`BlockSilentRedialOverCS=True`**<br>`EnableVolteByDefault=True`<br>`EnableVoNRByDefault=True`<br>`SupportsVoNR=True` | `enableInNonVoLTEMode=False`<br>**`allowCSFBInVolteMode=False`**<br>`SupportedDomains={NR:True}` | **✅ M5 可走 NAS**：未注册 IMS 时走 `WMS 0x05` | **纯 VoLTE/VoNR（无 2G/3G CS 网）**；IMS 注册后严格走 **SMS over IMS** |
| **默认回退**<br>`Default.bundle` | — | `IMSConfig.Media.VoiceOnAP`:<br>**`EnableAPOnlyMode=False`** | `enableInNonVoLTEMode=True`<br>`SupportedDomains={LTE:True}` | 通用回退策略 | **⚠️ 注意 M7**：默认 `EnableAPOnlyMode=False`，需确保 `bb_ap_media=1` / `UseAPMediaStack=true` 覆盖生效 |

**运营商策略核心要点**：
1. **M5 与 M6 天然解耦**：四大运营商在 IMS 尚未注册前，均可在 M5 阶段通过标准 `WMS (0x05)`（LTE SGs / NR SMSoNAS）完成真实短信收发；**无需等待 M6 IPsec/IMS 即可验收 M5**。
2. **M6 四大运营商 100% 强制 `UseIPSec=True` + `AKAv1-MD5`**：因此 Q1 中的 `minicrypto` 3DES 防 Panic 补丁与 `nehelper` `PF_KEY` 链路是四大运营商 VoLTE/VoNR 的共同前提；且电信/广电已全面设置 `BlockCallsOverCS=True`，**必须走通 VoLTE/VoNR IMS**（无法退回 CS 语音）。

---

## 3. Q3 审计：23G90 电信/短信/语音用户态镜像与 LaunchDaemon 完备性

对比 4 个层级：
1. **Stock 23G90 (`094-95416-090.dmg`)**：628 个 LaunchDaemons + 32 个 LaunchAngels；
2. **`system-full-t119.apfs`**（`scripts/userland/build_system_full_t119.py`）：`FORBIDDEN_CONFLICT_EXACT`（L108）**仅剔除了 `CommCenter` 二进制**，其余全部系统 App、Daemon 二进制与 Framework 均完整保留；`userland/init.c:558–586` 启动时自动通过 `synthetic_dir` 将 `/flash/private/var/staged_system_apps/*.app` 软链到 `/flash/Applications/`；
3. **`stage2_trial153_root`**：`init.c:528–555` 将其 `/LaunchDaemons`（468 个）与 `/LaunchAngels`（31 个）覆盖挂载到 `/flash/System/Library/*`；
4. **M3 `scripts/host/pack_bb_m3_root.py`**：已补回 `CommCenter` 二进制、`com.apple.CommCenter.plist` 与 `com.apple.abm-helper.plist`；
5. **`userland/com.redwood.xpc-sink.plist`**：仅接管 9 个遥测/云备份/功耗统计服务，**与电信/短信/语音/IPsec 服务零冲突**。

### 3.1 全量 21 项关键组件完备性核查矩阵

| # | 组件 / 服务 | 23G90 原厂位置 | `system-full-t119` 二进制 | `t153` / M3 `root-bbm3` Plist 状态 | 归属里程碑 & 缺口判定 |
| --- | --- | --- | --- | --- | --- |
| 1 | `MobilePhone.app` | `/Applications/MobilePhone.app` (`com.apple.mobilephone`, MinOS 26.6) | ✅ 在位 | 应用无需 Daemon plist | 🟢 READY（强依赖 `#4 callservicesd`） |
| 2 | `InCallService.app` | `/Applications/InCallService.app` (`com.apple.InCallService`) | ✅ 在位 | 应用无需 Daemon plist | 🟢 READY（承载来电/通话全屏界面，强依赖 `#4`） |
| 3 | `MobileSMS.app` | `/private/var/staged_system_apps/MobileSMS.app`（`init.c` 自动挂 `/Applications/`） | ✅ 在位 | 应用无需 Daemon plist | 🟢 READY（依赖 `#5 imagent` + `#6` + `#7`） |
| **4** | **`callservicesd`** | `/System/Library/PrivateFrameworks/TelephonyUtilities.framework/callservicesd` | ✅ 在位 | **❌ 在 `t153` 被裁掉！**（`com.apple.telephonyutilities.callservicesd.plist`, `User=mobile`, **34 个 MachServices** 含 `callstatecontroller`/`callcapabilities`/`callkit.*`） | **🔴 M6 P0 必补！缺它无法拉起通话状态机、CallKit 与拨号界面** |
| 5 | `imagent` | `/System/Library/PrivateFrameworks/IMCore.framework/imagent.app/imagent` | ✅ 在位 | ✅ `com.apple.imagent.plist` 已在 `t153`（`User=mobile`, 11 MachServices, `KeepAlive={SuccessfulExit:False}`）；`imtransferagent` 亦在位 | 🟢 M5 READY |
| 6 | `IMDPersistenceAgent` | **iOS 26 已非 LaunchDaemon**，改为框架内置 XPCService：`/System/Library/PrivateFrameworks/IMDPersistence.framework/XPCServices/IMDPersistenceAgent.xpc`（`ServiceType=System`, `_RoleAccount=mobile`） | ✅ 在位 | ✅ `launchd` 按需自动拉起（无需单独 LaunchDaemon plist；仅可选的 `imautomatichistorydeletionagent` 被裁） | 🟢 M5 READY |
| **7** | **`identityservicesd`** | `/System/Library/PrivateFrameworks/IDS.framework/identityservicesd.app/identityservicesd` | ✅ 在位 | **❌ 在 `t153` 被裁掉！**（`com.apple.identityservicesd.plist`, `User=mobile`, 8 MachServices；而其下游 `idscredentialsagent`/`idsremoteurlconnectionagent` 却留在 `t153` 形成孤立依赖） | **🟠 M5/M6 P1 必补！保障 `imagent`/`MobileSMS`/`callservicesd` 启动不卡死** |
| 8 | `avconferenced` | `/usr/libexec/avconferenced` | ✅ 在位 | ✅ `com.apple.avconferenced.plist` 已在 `t153`（`User=mobile`, 3 MachServices：`com.apple.videoconference.{avconference,camera,speechtranslation}`） | 🟢 M6/M7 READY |
| 9 | `mediaserverd` | **iOS 26 (23G90) 原厂已彻底移除/退休**（`/usr/sbin/mediaserverd` 与 `/usr/libexec/mediaserverd` 均不存在） | —（已拆分为 `#10`/`#11` + `cameracaptured`） | — | 🟢 正常架构演进，无需寻找 |
| 10 | `audiomxd` | `/usr/libexec/audiomxd` | ✅ 在位 | ✅ `com.apple.audiomxd.plist` 已在 `t153`（56 个 MachServices） | 🟢 M7 READY |
| 11 | `mediaplaybackd` | `/usr/libexec/mediaplaybackd` | ✅ 在位 | ✅ `com.apple.mediaplaybackd.plist` 已在 `t153`（29 个 MachServices） | 🟢 M7 READY |
| 12 | `CommCenter` | `/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter` | `t119` 剔除，M3 补回 | ✅ M3 `pack_bb_m3_root.py` 已补回 `com.apple.CommCenter.plist` 与重签二进制 | 🟢 M3/M5/M6 READY |
| 13 | `abm-helper` | `/usr/libexec/abm-helper` | ✅ 在位 | ✅ M3 `pack_bb_m3_root.py` 已补回 `com.apple.abm-helper.plist` | 🟢 M3/M5/M6 READY |
| **14** | **`CommCenterMobileHelper`** | `/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenterMobileHelper` | ✅ 在位 | **❌ 在 `t153` 被裁掉，且 M3 尚未补回！**（`com.apple.CommCenterMobileHelper.plist`, `User=mobile`, 4 MachServices 含 `commcenter.mobile-helper-xpc`, `abm.helper.mobile`） | **🟠 M5/M6 P1 建议补回！`CommCenter` 已持对应 entitlement，用于运营商配置与用户态偏好辅助** |
| **15** | **`CommCenterRootHelper`** | `/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenterRootHelper` | ✅ 在位 | **❌ 在 `t153` 被裁掉，且 M3 尚未补回！**（`com.apple.CommCenterRootHelper.plist`, `User=root`, 4 MachServices 含 `commcenter.root-helper-xpc`, `abm.helper.root`） | **🟠 M5/M6 P1 建议补回！承接 `_wireless` 需要 root 执行的辅助操作** |
| 16 | `TelephonyUtilities` / `AVConference` / `CallKit` | `/System/Library/{Private,}Frameworks/*.framework` + 23G90 DSC | ✅ 全部在位 | Framework | 🟢 M6/M7 READY |
| 17 | `nehelper` | `/usr/libexec/nehelper` | ✅ 在位 | ✅ `com.apple.nehelper-embedded.plist`（root）已在 `t153` | 🟢 M6 READY（核心 `PF_KEY` 代理） |
| 18 | `nesessionmanager` / `racoon` | `/usr/libexec/nesessionmanager`, `/usr/sbin/racoon` | ✅ 在位 | ✅ 两者 plist（root）均已在 `t153` | 🟢 M6 READY |
| 19 | `callhistoryd` | `/System/Library/PrivateFrameworks/CallHistory.framework/Support/CallHistoryPluginHelper` 等 | ✅ 在位 | ✅ `com.apple.callhistoryd.plist` 已在 `t153` | 🟢 M6 READY |
| 20 | `voicemail.vmd` | `/System/Library/PrivateFrameworks/VisualVoicemail.framework/vmd` | ✅ 在位 | ✅ `com.apple.voicemail.vmd.plist` 已在 `t153` | 🟢 M6 READY |
| 21 | `WirelessRadioManager` | `/usr/sbin/WirelessRadioManagerd` | ✅ 在位 | ✅ `com.apple.WirelessRadioManager.plist` 已在 `t153` | 🟢 M5/M6 READY |

> 被 `t153` 裁剪的可选辅助 Daemon（`CallHistorySyncHelper`、`callintelligenced`、`audioanalyticsd`、`usbaudiod`、`imautomatichistorydeletionagent`）均非通话/短信主链路必需，可保持裁剪状态。

### 3.2 M5 / M6 根文件系统打包增量（仅 4 个原厂 plist，零二进制新增）

只需在 `pack_bb_m3_root.py`（或新增 `pack_bb_m5_m6_root.py`）中从 23G90 原厂镜像提取以下 **4 个 LaunchDaemon plist** 注入 `LaunchDaemons/`：
1. **M5 必补（P1）**：`com.apple.identityservicesd.plist`
2. **M5/M6 同批补齐（P1）**：`com.apple.CommCenterMobileHelper.plist`、`com.apple.CommCenterRootHelper.plist`
3. **M6 必补（P0）**：`com.apple.telephonyutilities.callservicesd.plist`

---

## 4. Q4 审计：`AVConference` (`UseAPMediaStack=true`) 全双工语音与听筒链路

### 4.1 硬件 / ADSP / 内核 / HAL 全双工并发可行性（无死锁证明）

对 `patches/xnu-12377/added/bsd/dev/{hakios_dada_audio.c,redwood_speaker.c,redwood_adsp.c}` 与 `userland/audio_plugin.c`（`RedwoodAudio.driver`）的全路径并发审计结果如下：

1. **ADSP AudioReach 子图完全解耦**：
   - 放音路径：`SG_PLAY (0x4001)` + `SG_SPEAKER (0x4005)` -> Primary MI2S SD1（双 AW88261）。
   - 录音路径：`SG_MIC (0x4007)` + `SG_CAPTURE (0x4003)` -> WCD9395 TX_SWR AMIC（VA/TX Macro + SoundWire v2.0）。
2. **共享 DMA 缓冲严格分区无重叠**（`hakios_dada_audio.c:107–111`）：
   - 放音区：`[0x0000 .. 0x7800)`（8 slots × 3840 B = 30 KiB）
   - 录音区：`[0x8000 .. 0x9E00)`（`MIC_OFFSET=0x8000`, 4 slots × 1920 B = 7.5 KiB）
   - OOB 控制命令区：`[0xC000 .. 0x10000)`（`CMD_OFFSET=0xC000`）
3. **GPR 通道与锁层级无死锁**：
   - 放音完成回调 `OP_WRITE_DONE (0x05001004)` 唤醒 `&done_event`，录音完成回调 `0x05001005` 唤醒 `&mic_event`，彼此独立。
   - `hakios_adsp_gpr_raw()`（`redwood_adsp.c:3477`）仅在 `glink_send` 瞬间持有 `apr_lock`，等待回包轮询期间释放锁，因此 `mic_graphs_start/stop` 不会饿死或死锁 `feeder()` 的 20 ms 放音投递。
4. **HAL 设备引用计数独立**：
   - `userland/audio_plugin.c` 将 `OBJECT_SPEAKER`（`/dev/redwood-audio`）与 `OBJECT_CODEC`（`/dev/redwood-mic`）拆为独立 `struct device`，各自维护 `d->running` 引用计数，开/关一侧不会误停另一侧。

**结论**：底层硬件与内核驱动**原生支持放音 + 录音真全双工并发，无结构性死锁**。但面向 VoLTE/VoNR 实时双向语音通话，存在以下 **5 项必须解决的工程缺口与 1 处并发竞态 Bug**。

### 4.2 M7 必须处理的 5 大工程缺口 + 1 处用户态竞态

#### 缺口 1（P0）：未上报的高环回延迟（~160–220 ms）与静音回采参考 -> VPIO 软件 AEC 风险
- **实测缓冲账本**：
  - 放音环形预填充 `RING_PREFILL = 2 * PERIOD_FRAMES` = **40 ms**（`hakios_dada_audio.c:114`）；
  - 放音 DSP 在途队列 `IN_FLIGHT = 4` × 20 ms = **80 ms**（`hakios_dada_audio.c:112`）；
  - 录音侧缓冲 `MRING_KEEP` = **40 ms**；
  - HAL 时钟锚点周期 `TIMESTAMP_PERIOD = 16384 frames`（341 ms）；
  - 合计实测单向+环回声学延迟约 **160–220 ms**；
  - 更致命的是，`audio_plugin.c:620–623` 与 `698–700` 将 **`kAudioDevicePropertyLatency`、`kAudioDevicePropertySafetyOffset`、`kAudioStreamPropertyLatency` 全部硬编码为 `0`**，且 `OBJECT_SPEAKER_INPUT`（功放电流/电压回采参考通道，`audio_plugin.c:1134–1135`）始终填 0 静音。
- **后果**：iOS `VoiceProcessingIO`（VPIO）软件回声消除依赖准确的延迟估计与较低环回延迟（典型稳定窗口 40–120 ms）；>160 ms 未上报延迟会导致免提/听筒漏音时 AEC 收敛失败、远端听到强烈自身回声甚至正反馈啸叫。
- **M7 修复规格**：
  1. 在 `hakios_dada_audio.c` 增加低延迟通话模式（如 ioctl `REDWOOD_AUDIO_SET_VOICE_MODE` 或缩短常规周期），将通话期 `RING_PREFILL` 压至 10–20 ms、`IN_FLIGHT` 压至 2 槽（20–40 ms，或采用 10 ms period = 480 frames）、录音缓冲压至 20 ms，使总环回延迟落入 **40–60 ms** 舒适区间；
  2. 在 `audio_plugin.c` 中准确上报非零的 `kAudioDevicePropertyLatency`（按实际总帧数，例如 2400–2880 frames）与 `SafetyOffset`，并将 `TIMESTAMP_PERIOD` 缩小至 `480`–`1920 frames`（10–40 ms）。

#### 缺口 2（P0 — 重大利好！）：听筒（`Receiver`）模式缺失，但 `aw882xx_acf.bin` 原厂已自带安全听筒配置！
- **现状问题**：
  - `redwood_speaker.c:601` 在解析 `aw882xx_acf.bin` 时硬编码过滤 `if (profile != ACF_PROFILE_MUSIC) continue;`，丢弃了其他所有 profile；
  - `redwood_speaker_start()` / `redwood_speaker_volume()` / `redwood_speaker_stop()` 全程 `for (i = 0; i < 2; i++)` 同时驱动底部（`dev=0`, `0x35`, Left）与顶部（`dev=1`, `0x34`, Right，见 `hakios_dada_audio.c:19`）两颗 AW88261 功放；
  - `audio_plugin.c` 仅暴露了 `Speaker`（`BuiltInSpeaker`），没有 `Receiver`（听筒）设备/端口及路由切换 ioctl。若直接用 `Music` 模式贴耳通话，双扬声器满功率输出不仅毫无私密性，还可能造成听力损伤。
- **二进制实测重大利好**：对 `stage2_trial153_root/fw/aw882xx_acf.bin`（2016 B，共 6 条记录）的逐字节解码证实，**NX789J 原厂固件对 `dev=0` (`0x35`) 与 `dev=1` (`0x34`) 均已内置了完整的 `profile=10`（Awinic 硬件听筒模式）**：

| 对比寄存器 | `profile=0` (Music 外放) | **`profile=10` (Receiver 硬件听筒)** | 硬件物理意义 |
| --- | --- | --- | --- |
| `SYSCTRL (0x04)` | `0x3240` (`RCV_MODE=0`) | **`0x32c0`**（bit 7 `0x0080` = **`RCV_MODE=1`**） | 启用 AW88261 芯片内部硬件听筒保护模式 |
| `SYSCTRL2 (0x05)` | `0x0011` (`-2.125 dB`) | **`0x008c`**（**`-13.500 dB`**） | 相对外放硬件衰减 11.375 dB，满足贴耳声压安全标准 |
| 升压/限流寄存器 `0x06/0x09/0x0f/0x14/0x57/0x60` | 满功率外放参数 | 降低 Boost 电压与峰值电流上限 | 防止听筒振膜过冲与爆音 |

- **M7 干净修复方案**：
  1. 在 `redwood_speaker.c` 中同时解析并缓存 `ACF_PROFILE_MUSIC (0)` 与 `ACF_PROFILE_RECEIVER (10)` 两套寄存器表；
  2. 新增 `redwood_speaker_set_mode(REDWOOD_SPK_MODE_SPEAKER | REDWOOD_SPK_MODE_RECEIVER)`：切换至 `RECEIVER` 时**仅启动顶部听筒功放 `dev=1` (`0x34`) 并写入 `profile=10`（`RCV_MODE=1`, `-13.5 dB`）**，保持底部主扬声器 `dev=0` (`0x35`) 完全关闭（I2S 端若需单声道混音可将 `(L+R)/2` 写入右声道 slot 1）；
  3. 在 `audio_plugin.c` 中按 `VirtualAudio.plugin` 路由表要求暴露听筒输出路由/端口并通过 ioctl 触发内核模式切换（需与 `VirtualAudio` 路由键真机实测对齐）。

#### 缺口 3（P1）：`MediaExperience` VPIO 能力协商（`'pvpr'`）与 `supportsPSVoiceOnAP` 开关
- 反汇编 23G90 `MediaExperience` `_vaeIsVoiceProcessingSupportedOnVADPort`（VA `0x1b3ae586c`）证实，音频路由层通过 `AudioObjectGetPropertyData(port, {selector='pvpr' (0x70767072), scope='glob', element=0})` 读取 `uint32_t` 布尔值来决定 `RouteDetailedDescription_VoiceProcessingIsSupported`。
- `RedwoodAudio.driver` 是经典 `AudioServerPlugIn`，当前未实现 `'pvpr'`（幸运的是 `audio_plugin.c:729–750` 的 `unknown()` 函数会在首次查询时自动打印所有未知 FourCC，M7 真机日志可一眼看穿 `audiomxd` / `VirtualAudio` 到底索要了哪些新属性！）。
- 同时反汇编 `AVConference.framework` `-[VCHardwareSettingsEmbedded supportsPSVoiceOnAP]`（VA `0x1df3aaf2c`，日志含 `supportsPSVoiceOnAP=%d, radioVendor=%u`）与 `Default.bundle`（`IMSConfig.Media.VoiceOnAP.EnableAPOnlyMode=False`）提示：M6/M7 必须确认 `bb_ap_media=1` 的 `UseAPMediaStack=true` 注入同时让 `CommCenter` 与 `AVConference` 的 `supportsPSVoiceOnAP` 返回 `1`，避免退回到不存在的硬件基带 I2S 语音直连。

#### 缺口 4（P1）：48 kHz 单一采样率限制 vs `AVConference` 16 kHz / 24 kHz 语音栈
- `audio_plugin.c:665–668, 894–896` 将 `AvailableNominalSampleRates` 写死为仅 `48000 Hz`，对任何非 48000 Hz 的 `set_property_data(NominalSampleRate)` 返回 `kAudioDeviceUnsupportedFormatError` (`!dat`)。
- 而 23G90 `AVConference` 编码协商为 **16 kHz**（如 CMCC `EVS WB 16 kHz 24.4 kbps` / `AMR-WB 16 kHz`），VPIO 内部处理同时存在 **24 kHz** 与 **48 kHz** 模式（`isVoiceProcessingAt24KSupported`、`1x24000-flt.raw`、`2x48000-flt.raw`）。
- **验证与应对**：通常 CoreAudio `AURemoteIO` / `VirtualAudio` 会在用户态自动 SRC 重采样到硬件 48 kHz；若 M7 真机日志发现 `AVConference` 或 `VirtualAudio` 强制下发 `NominalSampleRate=24000` 或 `16000` 并因 `!dat` 失败，则需在 `audio_plugin.c` 放开 `16000/24000/48000` 并在插件读写边缘做轻量 3× / 2× 定点重采样适配底层 48 kHz DSP。

#### 缺口 5（P1）：VoLTE DTX 静音期的功放/麦克风自动断电切音
- `hakios_dada_audio.c:812` 的 `nx_amp_watcher_thread` 设定 `quiet_window = 3000 ms`：一旦通话远端静音（VoLTE DTX/SID 舒适噪声）超过 3 s，驱动会自动关闭 AW88261 功放；对方再开口时功放重新上电/锁 PLL（5–20 ms）会造成首字吞音或咔哒声。
- 同理 `mic_ios_thread` 在 `/dev/redwood-mic` 关闭 `300 ms` 后拆掉 WCD9395/SWR/PRM（`keep_warm=0`），若通话中听筒↔扬声器切换导致 HAL 短暂 `stop_io`/`start_io`，会触发数百毫秒冷启失音。
- **M7 修复**：为 `hakios_dada_audio.c` 增加通话保活标志（如 voice mode 开启期间将 `quiet_window` 放宽至通话结束、且 `mic` `keep_warm=1`）。

#### 缺口 6（P1 — 现存代码 Bug）：`audio_plugin.c` `stop_io()` 与 `codec_read()` 无锁 fd 竞态
- **实测定位**：`audio_plugin.c:1025–1035` 中 `stop_io()` 在持有 `lock` 时调用 `codec_close()` 执行 `close(mic); mic = -1;`；而实时 HAL IO 线程在 `do_io_operation()`（L1131–1132）-> `codec_read()`（L940–953）中**完全不持锁**直接检查 `mic >= 0` 并 `read(mic, ...)`。
- **风险**：通话中快速切换音频路由或来电抢占音频焦点时，可能发生 `read()` 命中已关闭或已被其他线程复用的 fd（产生 `EBADF` 甚至错读其他句柄）。
- **修复**：对 `mic` 采用原子快照 + 停止前同步屏障（或将 `/dev/redwood-mic` 与 `/dev/redwood-audio` 改为常驻 fd 配合 ioctl 启停，或通过原子引用计数保护 `close(mic)`）。

---

## 5. 分阶段 Pre-Flight 最小行动清单（可直接派工）

### 阶段 A：M5 短信收发（SMS over NAS）
| 优先级 | 任务项 | 归属文件 / 模块 | 验收标准 |
| --- | --- | --- | --- |
| **P1** | 打包补回 `com.apple.identityservicesd.plist`（建议同步补回 `CommCenterMobileHelper` / `CommCenterRootHelper` plist） | `scripts/host/pack_bb_m3_root.py`（或 M5 打包脚本） | 真机 `launchctl print system/com.apple.identityservicesd` 正常运行，`imagent` 与 `MobileSMS.app` 无 XPC 卡死 |
| **P2** | 确认 `WMS (0x05)` 全量透传表现（重点观测 `0x0047` TLV `0x15..0x18` 与 `0x005f` 是否被 SM8750 MPSS 拒收） | `hakios_bb_qmux.c` + 真机 `COM6` 日志 | 收发一条真实中文/英文短信（CMCC/CUCC/CTCC/CBN 任一），`MobileSMS.app` 与内核无 `QMUX FATAL` |

### 阶段 B：M6 VoLTE / VoNR（IMS 注册、IPsec 与呼叫控制）
| 优先级 | 任务项 | 归属文件 / 模块 | 验收标准 |
| --- | --- | --- | --- |
| **P0-1** | 内核 IPsec `minicrypto` 空指针防 Panic 补丁（`esp_core.c` / `esp_gcm.c` / `esp_chachapoly.c` 检查 `g_crypto_funcs->cctdes_ecb_encrypt`、`ccdes_key_is_weak_fn`、`ccaes_gcm_*`、`ccchacha20poly1305_*` 非空，否则返回 `EINVAL`；可选同步在 `osfmk/minicrypto/` 补轻量 3DES-ECB） | `bsd/netinet6/esp_core.c`（+ 可选 `osfmk/minicrypto/`） | 宿主机/内核单测注入 `SADB_EALG_3DESCBC` 不触发 Panic；实网 IMS `401 -> 200 OK` 注册建立 IPsec SA/SP 且 `ipsec_bypass` 自动转 `0` |
| **P0-2** | 打包补回 **`com.apple.telephonyutilities.callservicesd.plist`**（34 个 MachServices） | 根文件系统打包脚本 | `callservicesd` 拉起成功，`MobilePhone.app` 可正常输入号码并触发呼出、`InCallService.app` 弹出通话界面 |
| **P0-3** | `hakios_bb_qmux.c` 补齐 `EurekaCallCommandDriver` 跨 `NAS (0x03)` 拦截：`SVC_NAS` 增 `0x00E2 -> REPLY_OK`、将 `0x5562 -> REPLY_OK` 移入 `SVC_NAS`、视 MPSS 反馈对 `NAS 0x00A1` 增 `REPLY_OK`；同步预留 `VOICE 0x0020` 定向剥离 TLV `0x60`/`0x61` 的开关 | `patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c` + 宿主机单测 | 宿主机 QMUX 单测新增上述 4 组用例 PASS；真机拨打运营商客服热号完成 SIP `INVITE -> 180/183 -> 200 OK -> BYE` |
| **P1** | 实网验证 `nehelper` 向 ad-hoc 重签 `CommCenter` 下发 `PF_KEY` fd | 真机 `COM6` + `nehelper`/`CommCenter` 日志 | `NEIPSecDBCreateSession` 返回成功，无 `EPERM` / XPC 拒绝 |

### 阶段 C：M7 VoLTE / VoNR 全双工语音与听筒
| 优先级 | 任务项 | 归属文件 / 模块 | 验收标准 |
| --- | --- | --- | --- |
| **P0-1** | 实现通话低延迟模式（总声学环回延迟压至 `<= 60 ms`）并在 `audio_plugin.c` 上报真实非零 `Latency`/`SafetyOffset` + 紧缩 `TIMESTAMP_PERIOD` | `hakios_dada_audio.c` + `userland/audio_plugin.c` | 通话双向语音清晰、远端无明显回声/啸叫 |
| **P0-2** | 接入 `aw882xx_acf.bin` 原厂 `profile=10` 硬件听筒模式（单路启动顶部 `0x34` 功放、`RCV_MODE=1` `-13.5 dB`、关闭底部 `0x35`）并打通 `audio_plugin.c` `Receiver`/`Speaker` 路由切换 | `redwood_speaker.c` + `hakios_dada_audio.c` + `userland/audio_plugin.c` | 通话中可在“听筒”与“免提扬声器”间无缝切换，贴耳音量安全、底部扬声器完全静音 |
| **P1-1** | 检查真机 `audio_plugin.c` `unknown()` 打印（重点看 `'pvpr'` `0x70767072` 与 `NominalSampleRate` 请求）并核验 `AVConference` `supportsPSVoiceOnAP=1` | `userland/audio_plugin.c` + `CommCenter` 配置 | `AVConference` 成功打开全双工音频流，无 `!dat` 采样率失败或 VPIO 拒载 |
| **P1-2** | 通话期功放/麦克风保活（禁用 3 s 静默关功放与 300 ms 拆麦）+ 修复 `audio_plugin.c` `codec_close()`/`codec_read()` 无锁 fd 竞态 | `hakios_dada_audio.c` + `userland/audio_plugin.c` | 静默 10 s 后开口无吞字、连续 10 次听筒↔免提切换零崩溃/零失音 |
