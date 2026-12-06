# NX789J (SM8750) iOS 26.6.2 (23G90) CommCenter / Mav25 Wave 6 逆向与用户态适配规范

> **分析范围**：23G90 `CommCenter`、`libCommCenterMCommandDrivers.dylib`、`libCommCenterBase.dylib`、`libIPTelephony.dylib`、`libTelephonyCapabilities.dylib`、`libTelephonyUtilDynamic.dylib`、`libBasebandManager.dylib`、SM8750 MPSS QDB（`/tmp/nx789j_modem/qdb/main.bin`）及真机 `v22` 实测抓包（`0141.tracev3`）。
> **代码基线**：`opt/t155-full-platform` `HEAD = 9036dee`（用户态专属范围：`userland/inject_bb26.c`、`scripts/userland/test_mk_commcenter_bb_host.py`；零新 `kern.bootargs`、零新 `DYLD_INTERPOSE`、零 `PrivateFrameworks` 链接）。

---

## 0. 执行摘要与四大目标结论矩阵

| Wave 6 目标 | 23G90 核心调用链与实证结论 | 用户态改动（`inject_bb26.c`） | 内核 / 协同交接规格（`@baseband-architect` / `@bb-mpss`） |
| --- | --- | --- | --- |
| **1. 短信 / 彩信（SMS / MMS）可靠性** | `WMS (0x05)` 全量 20 条外发请求 **0 条 `0x55xx`、0 个 `>=0x80` TLV**；`v22` 联通 IMS SMS 已实测收发闭环；但 23G90 原厂 `Unicom_cn` / `ChinaTelecom_USIM_cn` / `CBN_cn` 运营商配置将 **`IMSConfig.SMS.TransportFallback`** 设为 `False`（或缺省），IMS 短信瞬时失败时不会回落至 3GPP NAS (`WMS 0x0020`)。 | 在 `rw_bb26_patch_ims_config_plist()` 中增加 `sms_fallback` 策略（默认 ON，`HAKIOS_BB_SMS_FALLBACK=0/1` 可控，严格受 `g_cb_verify_depth` 验签保护）：**仅当 plist 已含 `IMSConfig["SMS"]` 字典时**将 `TransportFallback` 置为 `true`，不污染非 SMS 覆盖表。 | `hakios_bb_qmux.c` 保持 `WMS (0x05)` 全部 20 条消息透传；真机仅观测 `WMS 0x0047` TLV `0x15..0x18` 与 `WMS 0x005F` 是否返回 `INVALID_TLV`/`NOT_SUPPORTED`；MMS 多 PDN 需保证 `pdp_ip*` 与 IPA v5.5 路由稳定。 |
| **2. 暗屏 VoLTE 来电唤醒** | 1) `ImsTcpSocket::initializeSocket`（`0x20dc7d8c8..0x20dc7d9c8`）实证 **直接打印 `"TCP Keepalive not supported"`**，不设 BSD `SO_KEEPALIVE`；<br>2) `QMIDataCommandDriver::sendOffloadKeepaliveRequest_sync`（`0x23e18efcc`）发 Apple 私有 **`WDS 0x5562`**（MPSS QDB 0 命中，`hakios_bb_qmux.c:2711` 返 `NOT_SUPPORTED`，回调 `0x23e22c3f4` 干净上报 `success=0`）；<br>3) `QMIDormancyCommandDriver` 读取 `getPacketFilteringVersion()`（Qualcomm 返 `3`），息屏/休眠时发 Apple 私有 **`WDS 0x5559`/`0x555C`/`0x5564`** 试图安装下行端口过滤；<br>4) `ImsDefaultPrefs` 设 `TCPIdlePingIntervalSeconds=0`、`CRLFMinimumPingIntervalSeconds=120`；**严禁**在用户态强开定时唤醒 ping 破坏息屏续航。 | 通过既有 13 指令 framed 32 位能力解码器，在 `CommCenter` 将 **`capabilities::radio::getPacketFilteringVersion()`**（`0x1cde144e4`）由 `3` 覆写为 **`0`**（`HAKIOS_BB_PKT_FILTER=1` 可恢复）。反汇编 `0x23e19000c` 证实 `0` 走原生干净空路径，彻底消除息屏 `WDS 0x5559/0x555C/0x5564` 噪音与误装下行过滤风险。 | 1) **绝不可**将 `WDS 0x5562` 伪造为 `OK`（须维持 `NOT_SUPPORTED`，避免 AP 误判基带已代发保活）；<br>2) 暗屏 VoLTE 来电真唤醒核心在 **`hakios_ipa_v55.c` GSI RX 中断与 GLINK/QRTR IRQ** 息屏常驻唤醒源，确保 `pdp_ip1`（IMS PDN）入站 ESP/SIP `INVITE` 立即唤醒 AP；<br>3) `v22` 实测 `WDS 0x5565`（`pushVoipAppInfo`）返 `NOT_SUPPORTED`，可按需改为 `APPLE_MSG_REPLY_OK` 降噪。 |
| **3. 5G SA vs NSA 信号格上报** | `Mav20SignalStrengthCommandDriver` 发 **`NAS 0x006C`**（带 `0x34/0x36/0x39` NR 增量 + `0xA0/0xA1/0xA2` Apple 扩展）；`hakios_bb_qmux.c:2758` 已剥离 `0xA0..0xA4`，`v22` 实测 `NAS 0x006C` 返回 `OK` 且 MPSS 持续上报 `NAS 0x0051` TLV `0x17`/`0x18`；`supportsEnhancedNRSignalStrength()`（`0x1cde31ca4`）仅在 Apple 自研基带（`Vendor==3`）返 `1`，Qualcomm Mav25 返 `0` -> `NewRadioSignalStrengthModel`（`0x101782e68`）采用标准 3GPP 范围 **`[-140, -44] dBm` / `[-23, +40] dB`**，精确匹配 SM8750 MPSS（并干净丢弃 `-32768` 哨兵）。 | **不覆写**（原厂 Mav25 参数与 SM8750 100% 匹配，强改 `supportsEnhancedNRSignalStrength=1` 反而与高通 RSRP 标定失配）。 | 保持 `hakios_bb_qmux.c` 剥离出站 `NAS 0xA0..0xA4` 且完整透传 `NAS 0x006C` TLV `0x34/0x36/0x39` 及入站 `NAS 0x004E`（`SYS_INFO` ENDC/NR5G）与 `NAS 0x0051`（`TLV 0x14/0x17/0x18`）。 |
| **4. DSDS 副卡无业务驻网抑制** | `QMIBasebandSettingsDriver::sendActiveSubs`（`0x23e20bd98`，vtable 槽位 `23 / +0xA8`）在 `NAS SUB1` 下发 **`NAS 0x004B`** + 8 字节 LE **`TLV 0x14` (`ActiveSubs`)**；SM8750 QDB 含 **120 处** `active_subs` / `dual_standby_pref` 原生处理；`v22` 中 `CommCenter` 未发 `0x004B`（因副卡物理槽在位启用）。`supportsSimultaneousNRStandaloneInDualSIMMode()`（`0x1cde305a4`）被 WRM DDS 切换仲裁（`0x1008f6c18`/`0x100907a00`）查询，V53 默认返 `1`。`supportsDualSIMSingleStackWithCrossMapping()` 为旧单栈机专属，**严禁**误翻。 | 扩展 `rw_bb26_decode_cap_framed_scalar_cache()` 支持 **`width=1` (`ldrb w0`)**，在 `CommCenter` 将 **`capabilities::ct::supportsSimultaneousNRStandaloneInDualSIMMode()`**（`0x1cde305a4`）由 `1` 覆写为 **`0`**（`HAKIOS_BB_DSDS_DUAL_SA=1` 可恢复），禁止 WRM 假定双卡并发 5G SA 抢网。 | 配合 `@bb-mpss`（`SUB 1` `IMSS svc=18` 静默）与 `@baseband-architect`（在 `SUB 0` 活跃通话/主卡驻网或副卡无业务时，由 `hakios_bb_qmux.c` 透传/协同 **`NAS 0x004B`** `TLV 0x14` `active_subs` 及 `priority_subs`/`tuneaway`）。 |

---

## 1. 目标一：SMS / MMS 可靠性深度逆向

### 1.1 `QMISMSCommandDriver` (`libCommCenterMCommandDrivers.dylib`) QMI 协议面

| 函数 | 23G90 VA | QMI Service / Msg ID | 外发 TLV 与协议细节 |
| --- | --- | --- | --- |
| `QMISMSCommandDriver::sendIndRegisterRequest_sync` | `0x23e1c2704` | `WMS (0x05)` `0x0047` | TLV `0x10..0x18`（全置 `1`：`RegTransportLayerInfo`, `RegTransportNwInfo`, `CallStatusInfo`, `ServiceReady`, `BroadcastConfig`, `RegTransportLayerMwiInfo`, `SimReadyInfo`, `SmscAddrInfo`, `MemFullInd`） |
| `QMISMSCommandDriver::setRoutes` | `0x23e1c4298` | `WMS (0x05)` `0x0032` | TLV `0x01`（Class `0..5`，`TransferAndAck=2` 或 `StoreAndNotify=0`） |
| `QMISMSCommandDriver::sendSegment` | `0x23e1c6304` | `WMS (0x05)` `0x0020` | TLV `0x01` (`RawSend`, format `6 = GW_PP`)，可选 `0x10` (CDMA)、`0x12` (LinkTimer)、`0x13` (`IMSControl=1` 当 `transport==2`) |
| `QMISMSCommandDriver::storeMsgWaitingInfo` | `0x23e1c5370` | `WMS (0x05)` `0x005F` | TLV `0x01` (`MsgWaitingInfo`) |

- **实证结论**：23G90 `WMS (0x05)` 全量 20 条外发请求无任何 `0x55xx` 或 `>=0x80` Apple 私有扩展；`v22` 真机 `0141.tracev3`（`v22_141_cc_timeline.txt:L3003-3372`）已实测中国联通 IMS 短信完整收发：`SIP MESSAGE`（`sip:as45.ipsmgw.ims.chinaunicom.cn`）-> `IMSSMSManager::handleIncomingMessage` -> UAC `NAS 0x1007`（`service sms not barred`）-> RP-ACK `IMSSMSManager::sendSMS` -> `BambiClient::sendMessage` -> `IMSSMSManager::handleMessageSendSuccess`。

### 1.2 四大运营商 `IMSConfig.SMS` 差异与 `TransportFallback` 策略

`CommCenter` 在 `__TEXT,__cstring` 明确读取 `TransportFallback`（`0x101d3cec2`）、`TransportFallbackForSTKSMS`（`0x101d3cdaf`）与 `allowCSFBInVolteMode`（`0x101d3ced4`），并在 `0x1002943a8` / `0x100f68a9c` 查询 `capabilities::ct::supportsSMSIMSStack()`（`0x1cde2f12c`）。对比 23G90 原厂四大运营商配置：

| 运营商 Bundle | `IMSConfig.SMS.TransportFallback` | `allowCSFBInVolteMode` | 风险与处理 |
| --- | --- | --- | --- |
| `CMCC_cn.bundle` (`46000/02/07/08`) | `True` | `True` | 已允许 IMS 失败回落 NAS |
| `Unicom_cn.bundle` (`46001/09`) | **`False`** | `True` | IMS 通道瞬时异常时上行短信直接报错不回落 |
| `ChinaTelecom_USIM_cn.bundle` (`46011/20404`) | **`False`** | `False` | 同上（LTE/NR SMSoNAS 可作为兜底通道） |
| `CBN_cn.bundle` (`46015`) | 缺省 (`False`) | `False` | 同上 |

**用户态落地（`userland/inject_bb26.c`）**：
- 在 `rw_bb26_patch_ims_config_plist()` 中，当 `g_sms_fallback_active == 1`（默认开启，`HAKIOS_BB_SMS_FALLBACK=0` 关闭，0 新 boot-arg）且线程不在 `VerifyCarrierBundleSignature` 验签作用域（`g_cb_verify_depth == 0`）时：**仅当 `IMSConfig` 字典内已存在 `SMS` 子字典**，克隆并将 `IMSConfig["SMS"]["TransportFallback"] = kCFBooleanTrue`；保持 `allowCSFBInVolteMode` 等其他字段原样不变，且绝不向不含 `SMS` 子字典的覆盖表（如 `overrides_V53_V54_V57.plist`）凭空注入 `SMS` 键。

### 1.3 MMS 数据上下文（`MMSDataContextControllerDelegate`）

- `libCommCenterBase.dylib` 中 `MMSDataContextControllerDelegate`（`0x23df1be60..0x23df1c290`：`create`、`dataContextActivationTimedOut`、`failAllMessages`、`failOperationWithDataContextWaitLessThan`、`retryAllOutgoingMessages`）为纯策略代理，通过 `kCTDataConnectionServiceTypeMMS`（`0x2791b1f10`）拉起独立 MMS PDN，并由 `CommCenter` 解析运营商 `MMSC`（`0x101d21331`）与 `kCTMMSConfiguredKey`（`0x101d31a09`）。
- `v22` 日志已证实 `kSmsIsMmsConfigured` 正常触发；确保 MMS 可靠的核心前提已在位（`g_cb_verify_depth` 保护运营商包 ECDSA 签名验证不被破坏），后续真机重点观察独立 MMS PDN 在 `pdp_ip*` + IPA v5.5 路由下的并发激活。

---

## 2. 目标二：暗屏 VoLTE 来电唤醒与保活链路逆向

### 2.1 完整用户态—协议—电源调用链

1. **SIP TCP Socket 层（`libIPTelephony.dylib`）**：
   - `ImsTcpSocket::initializeSocket`（`0x20dc7d4b0`）：在 `0x20dc7d8c8` 打印 `"Initializing TCP-KeepAlive on "` 后，于 `0x20dc7d9c4` **无条件打印 `"TCP Keepalive not supported"`** 并跳过所有 BSD `SO_KEEPALIVE`/`TCP_KEEPALIVE` 配置。
   - `ImsDefaultPrefs::addDefaultPrefs`（`0x20dc91ebc..0x20dc922a0`）配置默认保活间隔：
     - `IMSConfig.Signaling.TLSKeepAliveIntervalSeconds = 300`
     - `IMSConfig.Signaling.TLSIdlePingIntervalSeconds = 1800`
     - **`IMSConfig.Signaling.TCPIdlePingIntervalSeconds = 0`（默认关闭）**
     - `IMSConfig.Signaling.CRLFMinimumPingIntervalSeconds = 120`
     - `IMSConfig.Signaling.CRLFPingIntervalDeltaSeconds = 60`
   - `SipTcpConnection::crlfKeepAliveAllowed`（`0x20da33a34`）先查 `[this+0x218]`，再查 `SipTransport->vtable[+0xa0]()`，最后读配置偏移 `+0x864/+0x868`；仅当非零且满足连接标志 `[this+0x205]` 或 Lazuli 连接时才发 CRLF ping。
   - `IPTelephonyManager::handleDeviceEvents`（`0x20da31778`）响应 `flags & (1 << 12)`（`"KeepAlive wakeup received"`）-> `BambiClient::handleKeepAliveWake()`（`0x20da31960`）-> `BambiClient::acquireKeepAliveAssertion` -> `SipTcpTransport::handleKeepAliveWake` -> `SipTcpConnection::handleKeepAliveWake`（`0x20da333b4`）。
2. **系统休眠/唤醒回调（`libIPTelephony.dylib` + `libCommCenterMCommandDrivers.dylib` + `libBasebandManager.dylib`）**：
   - `ImsSleepWakeMonitor::_powerChanged`（`0x20da2e9b0`）按 `(msg + 0x1ffffd90) ror 4` 分发 `0=kIOMessageCanSystemSleep`（`IOAllowPowerChange`）、`1=SystemWillSleep`、`2=SystemHasPoweredOn`（-> `IPTelephonyManager::handleSystemWake @ 0x20da30758` -> `IMSNasDeviceClient::requestCurrentBarringInfo()`）、`9=SystemWillNotSleep`。
   - `QMIBasebandSettingsDriver::sendSleepStatus`（`0x23e18fbd0`）发送 **`BSP (0xE2) 0xE00F`** `TLV 0x11`（1B bool），`hakios_bb_qmux.c:2575` 返回 `OK`（`v22` 实测通过）。
   - `libBasebandManager::TransportModule::configureWakeEventPktDelay_sync`（`0x2a275a6f8`）置位 XNU sysctl `net.link.generic.system.port_used.wake_pkt_event_delay_if_families |= 0x8000`（`IFNET_FAMILY_CELLULAR`）。
   - `libBasebandManager::DataModule::configureDataPowerSave_sync`（`0x2a267d120`）读取 `capabilities::abs::dataPowerSaveEnabled()`（`0x1cde1c568`，7 指令无帧 bool 缓存）并通过 ABM 数据传输接口提交 `abm::data::DataPowerSave`。
3. **基带 Keepalive Offload（`WDS 0x5562`）与休眠下行过滤（`WDS 0x5559/0x555C/0x5564`）**：
   - `QMIDataCommandDriver::sendOffloadKeepaliveRequest_sync`（`0x23e18efcc`）从 `ApplePDPHelperInterface::getKeepaliveOffloadFrames`（`CommCenter:0x10020a610`，最多 3 帧 × 132B）取包并下发 Apple 私有 **`WDS 0x5562`**。SM8750 MPSS QDB 确认 **0 支持**；`hakios_bb_qmux.c:2711` 返回 `QMI_ERR_NOT_SUPPORTED`，触发回调 `0x23e22c3f4` 干净上报 `vtable[+0xc0](enable=1, success=0)` 并打日志 `"Baseband failed to set KeepaliveOffload"`。**绝不能为 `WDS 0x5562` 伪造 `OK`**。
   - `QMIDormancyCommandDriver::sendFilterUnsolicitedPacketsRequest_sync`（`0x23e19000c`）依据 `capabilities::radio::getPacketFilteringVersion()`（`0x1cde144e4`）分派：
     - `v1` -> `WDS 0x5559`（`FilteringPortsList1` @ `0x23e283410`）
     - `v2` -> `WDS 0x555C`（`FilteringPortsList2` @ `0x23e283a70`）
     - `v3` -> `WDS 0x5564`（`FilteringPortsList3` @ `0x23e2840e8`）
     - **`v0` (`None`)** -> `0x23e190074: cbz w8, 0x23e1900e8` 打印日志后干净返回 `0x23e190184`，**零 QMI 外发、零 `dispatch_group_session` 泄漏**！
   - 在 Qualcomm 平台上 `getPacketFilteringVersion()` 返回 **`3`**（`vendor - 1 < 4 ? 3 : 0`），导致每次进入/退出息屏休眠都会发送不被 SM8750 支持的 `WDS 0x5564`。

### 2.2 用户态落地与内核交接规格

- **用户态落地（`userland/inject_bb26.c`）**：在 `CommCenter` 启动时使用既有 13 指令 framed 32 位能力解码器将 **`capabilities::radio::getPacketFilteringVersion()`**（`0x1cde144e4`，guard `0x1ed0aba08`，u32 `0x1ed0ab988`）由 `3` 覆写为 **`0`**（默认开启，`HAKIOS_BB_PKT_FILTER=1` 可恢复），彻底消除休眠期 `WDS 0x5559/0x555C/0x5564` 噪音并避免下行过滤状态失配。同时**不在用户态注入周期性 `TCPIdlePingIntervalSeconds`**，严守暗屏低功耗红线。
- **内核交接给 `@baseband-architect`**：
  1. 暗屏 VoLTE 来电真唤醒的根因与落点在 **`hakios_ipa_v55.c` GSI RX 中断 + GLINK/QRTR IRQ**：暗屏期间必须保持 IPA 下行通道与 RX 中断处于唤醒使能状态，确保 `pdp_ip1`（IMS PDN）收到入站 IPsec ESP / `SIP INVITE` 后第一时间注入 XNU `ifnet` 唤醒 `CommCenter` -> `callservicesd` -> `CallKit` 亮屏响铃；
  2. `hakios_bb_qmux.c:2711` 保持 `WDS 0x5562` 与 `0x5559/0x555C/0x5564` 为 `APPLE_MSG_REPLY_UNSUPP`；可将 `v22` 中偶发报错的 `WDS 0x5565`（`pushVoipAppInfo`）评估改为 `APPLE_MSG_REPLY_OK` 降噪。

---

## 3. 目标三：5G SA vs NSA 信号格上报逆向

### 3.1 完整驱动、QMI 门限与显示映射链

1. **驱动选择**：`MCommandDriversFactory::createSignalStrengthCommandDriver`（`0x23e38b02c`）调用 `capabilities::ct::getSignalStrengthPersonality()`（`0x1cde2835c`），Qualcomm（`vendor=1`）返回 **`2`**，创建 **`Mav20SignalStrengthCommandDriver`**。
2. **门限配置（`NAS 0x006C`）**：
   - `Mav20SignalStrengthCommandDriver::setThresholds_sync`（`0x23e319448`）-> `prepareThresholds`（`0x23e34cb00`，填全量 `0xFFFF` 禁用位，含标准 NR TLV **`0x34` (`NrSnrDelta`)、`0x36` (`NrRsrpDelta`)、`0x39` (`NrRsrqDelta`)** 与 Apple/TD-SCDMA TLV `0xA1`/`0xA2`）-> `populateThresholds`（`0x23e34cc20`，按 `floor(max(v, 1.0)*10 + 0.5)` 写入有效门限）-> 追加 Apple `TLV 0xA0`（`LinkQualityIndicator=1`）。
   - `hakios_bb_qmux.c:2758-2766` 已精准剥离出站 `NAS` TLV `0xA0..0xA4`，保留 `0x34/0x36/0x39`。`v22`（`L86`/`L108`）实证 `NAS 0x006C` 返回 `OK`，SM8750 QDB 含 `qm_nas_clnt.c:process_config_sig_info2`。
3. **信号解析（`parseInputs` @ `0x23e190c34` / `0x23e34ce78`）**：
   - `TLV 0x14` (`LteSigInfo`, 6B)：Tech `2` (`LTE`)，`RSSI(s8)/RSRP(s16)/RSRQ(s8)/SNR(s16/10.0)`。
   - `TLV 0x17` (`NrSigInfo`, 4B)：Tech `4` (`NR`)，`RSRP(s16)`、`SNR(s16/10.0)`。
   - `TLV 0x18` (`NrSigInfoExt`, 2B)：Tech `4` (`NR`)，`RSRQ(s16)`。
   - Apple TLV `0xA0/0xA2/0xA3/0xA4`（链路质量）完全可选，缺失不影响信号格计算。
   - `v22` 实测数据：5G SA 下 `NAS 0x0051` 上报 `NR5G(rsrp=-81, snr=15.0dB) NR5G_rsrq=-11`（无 LTE TLV）；回落纯 LTE 时上报 `TLV 0x14` + `NR5G(rsrp=-32768, snr=-3276.8dB) NR5G_rsrq=-32768`（标准 `INT16_MIN` 无效哨兵）。
4. **模型校验与 4 格门限（`CommCenter`）**：
   - `capabilities::ct::signalStrengthDisplayMaxValue()`（`0x1cde27680`）固定返回 **`4`**。
   - `capabilities::ct::supportsEnhancedNRSignalStrength()`（`0x1cde31ca4`）检测 `TelephonyRadioVendor == 3`（仅 Apple 自研基带返 `1`，Qualcomm 返 **`0`**）。
   - `NewRadioSignalStrengthModel::acceptInput`（`0x101782e68`）：
     - `RSRP` 有效区间：`EnhancedNR==0` 时 **`[-140.0, -44.0] dBm`**（`0x1019b7f20 = -140.0`），`EnhancedNR==1` 时 `[-157.0, -31.0] dBm`（`0x101a05b48 = -157.0`）；`-32768` 哨兵被干净拒绝。
     - `SNR` 有效区间：**`[-23.0, +40.0] dB`**；`-3276.8` 哨兵被干净拒绝。
   - 精确 4 格映射表（`0x10027ad6c..0x10027aef0`，常量位于 `0x101837dc8..0x101837eb8`）：
     - 标准 NR RSRP：`[-115.0, -105.0, -95.0, -85.0] dBm`（滞回 `-80.0 / -81.0`，锚点 `-83.0`）；
     - 备选 NR RSRP（`UseLTEAlternateBarMapping`）：`[-115.0, -110.0, -105.0, -100.0] dBm`（滞回 `-95.0 / -96.0`，锚点 `-98.0`）；
     - NR SNR：`[-3.0, +1.0, +4.5, +13.0] dB`（滞回 `15.0 / 14.0`）。

### 3.2 结论与不覆写声明

- Mav25 原生信号驱动与 SM8750 MPSS 的 `NAS 0x006C` / `0x0051` 协议及 3GPP RSRP/SNR 标定 **100% 对齐**，无需也不应覆写 `supportsEnhancedNRSignalStrength()` 或 `getSignalStrengthPersonality()`。
- **5G NSA (`ENDC`) 核查要点**：NSA 模式下 `CommCenter` 依赖 `NAS 0x004E`（`SYS_INFO_IND` 的 `ENDC`/`NR5G` 状态 TLV）决定启用 LTE 还是 NR 信号模型，内核 `hakios_bb_qmux.c` 只需继续透传所有 `< 0x80` 标准 `NAS 0x004E`/`0x0051` TLV 即可。

---

## 4. 目标四：DSDS 副卡无业务驻网抑制逆向与协同规格

### 4.1 `QMIBasebandSettingsDriver::sendActiveSubs` 与 SM8750 MPSS 支持实证

- **函数位置**：`QMIBasebandSettingsDriver::sendActiveSubs(std::set<SimSlot> const&)`（`libCommCenterMCommandDrivers.dylib` VA `0x23e20bd98`，`__ZTV25QMIBasebandSettingsDriver @ 0x284ddc560` 槽位 `23 / +0xA8`）。
- **精确线格式**：在 `NAS` `SUB1` 客户端发送 **`NAS (0x03) 0x004B` (`QMI_NAS_SET_DUAL_STANDBY_PREF`)**，携带 **8 字节小端 `TLV 0x14` (`nas::tlv::ActiveSubs`)**，其中 `bit 0 = Slot 1`，`bit 1 = Slot 2`。
- **SM8750 MPSS 实证**：`/tmp/nx789j_modem/qdb/main.bin` 检出 **120 处** `active_subs`（含 `pan_cm_process_ph_event_dual_standby_pref default_data_subs %d, active_subs %d, priority_subs...`），证实 SM8750 MPSS 原生支持 `NAS 0x004B` `TLV 0x14`。
- **`v22` 行为分析**：`v22_141_qmi_decoded.txt` 中 `NAS 0x004B` 发送次数为 `0`，原因是 Slot 2 物理卡槽处于启用状态（用户未在「设置→蜂窝网络」关闭副卡号码），`CommCenter` 将 `{Slot1, Slot2}` 均视为活跃订阅集。

### 4.2 `libTelephonyCapabilities` DSDS 能力逐项审计

| 能力符号 | 23G90 VA | 序言类型 / 缓存地址 | `CommCenter` 调用点 | Wave 6 判定 |
| --- | --- | --- | --- | --- |
| `capabilities::ct::supportsSimultaneousNRStandaloneInDualSIMMode()` | `0x1cde305a4` | 13 指令 framed `ldrb w0`（guard `0x1ed0ab560`，u8 `0x1ed0aaf1d`） | 2 处（`0x1008f6c18`、`0x100907a00`：WRM 临时/永久 DDS 数据切换仲裁） | **覆写 `1 -> 0`**（默认 ON，`HAKIOS_BB_DSDS_DUAL_SA=1` 可恢复），避免 WRM 假定 SM8750 双卡并发 5G SA。 |
| `capabilities::ct::supportsDualSIMSingleStackWithCrossMapping()` | `0x1cde13ba8` | 13 指令 framed `ldrb w0`（guard `0x1ed0ab468`，u8 `0x1ed0aaf01`） | 12 处（含 `0x10076dad8` `MSIM: synchronizePreferredDataSIM`） | **严禁覆写**（旧单栈基带位掩码，双栈 DSDS 必须为 `0`）。 |
| `capabilities::ct::supportsCampOnlyMode()` | `0x1cde30d40` | 13 指令 framed `ldrb w0`（guard `0x1ed0ab5c0`，u8 `0x1ed0aaf29`） | 7 处（`0x1015a09c8` 切 `kCTRadioBasebandOperatingModeCampOnly = 3`） | **保持默认**（V53 已原生支持 `CampOnly` 操作模式）。 |
| `capabilities::ct::supportsCMASCampOnlyMode()` | `0x1cde2a958` | 13 指令 framed `ldrb w0`（guard `0x1ed0ab1c0`，u8 `0x1ed0aaebb`） | 紧急广播驻网模式 | **保持默认**。 |

### 4.3 跨模块协同边界（零冲突）

1. **用户态（`bb-re` / `userland/inject_bb26.c`）**：
   - 扩展 `rw_bb26_decode_cap_framed_scalar_cache()` 支持 `value_width == 1`（`ldrb w0, [x8, #imm12]`，精确掩码 `(insn & 0xFFC003FFu) == 0x39400100u`），不新增任何 `DYLD_INTERPOSE`。
   - 覆写 `supportsSimultaneousNRStandaloneInDualSIMMode() -> 0`（仅 `CommCenter` 进程生效）。
2. **MPSS 侧（`@bb-mpss` / `hakios_nx789j_modem.c`）**：
   - 将 Modem 内置 `IMSS (svc=18)` Quiesce 扩展至 `SUB 1 (SECONDARY)`，静默副卡内置 `ims_task`。
3. **QMUX / 架构侧（`@baseband-architect` / `hakios_bb_qmux.c` + `HakiosBaseband.cpp`）**：
   - 透传 `CommCenter` 发出的 `NAS 0x004B`（`TLV 0x14` 8B `active_subs`）；并在副卡持续无注册（`kEmergencyOnly` / `kSearching` 循环）或主卡 `SUB 0` VoLTE 活跃期间，可在内核态按需下发/协调 `NAS 0x004B`（`priority_subs=SUB0` / `tuneaway` / `active_subs=0x01`）实现真正的副卡 RF 驻网与搜索耗电抑制。

---

## 5. `inject_bb26.c` Wave 6 运行期策略与验证门禁

| 策略字段 | 默认值 | 环境变量覆写（**零新 boot-arg**） | 作用范围 |
| --- | --- | --- | --- |
| `sms_fallback` | `true` | `HAKIOS_BB_SMS_FALLBACK=0\|1` | 仅 `CommCenter`；仅修改已含 `IMSConfig["SMS"]` 的 plist（`g_cb_verify_depth == 0`） |
| `disable_pkt_filter` | `true` | `HAKIOS_BB_PKT_FILTER=0\|1`（`1` 恢复默认过滤版本 `3`） | 仅 `CommCenter`；framed `width=4` 覆写 `getPacketFilteringVersion -> 0` |
| `disable_dsds_dual_sa` | `true` | `HAKIOS_BB_DSDS_DUAL_SA=0\|1`（`1` 恢复默认双 SA 能力） | 仅 `CommCenter`；framed `width=1` 覆写 `supportsSimultaneousNRStandaloneInDualSIMMode -> 0` |

**离线验收门禁**：
- `scripts/userland/test_mk_commcenter_bb_host.py` 全量 5 套件（纯 LF `CR=0`、`0666` 禁用、23G90 `CommCenter` 实机补丁 + `codesign`/`ldid`、5 项 fail-closed 负例、真实 23G90 `libTelephonyCapabilities.dylib` 含 2 项新增 Wave 6 13-insn 序言字逐词比对、`inject_bb26.c` ASan+LSan+UBSan 全量单测、`arm64e PAC00` `libredwood26_bb.dylib` `codesign -v` / 0 `PrivateFrameworks` / 7 interpose 112B 校验）。
