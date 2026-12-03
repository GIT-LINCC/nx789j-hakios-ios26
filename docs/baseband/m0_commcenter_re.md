# iOS 26.6.2 (23G90) CommCenter / Mav25 基带栈静态逆向报告（M0）

> **目标平台**：红魔 10 Pro（`NX789J`，Qualcomm SM8750 / Pakala，内置 MPSS + IPA v5.5 + ADSP AudioReach）  
> **逆向基线**：iOS 26.6.2 `23G90`（`iPhone18,1` / `V53AP` / `Mav25`）真实解包镜像（`rootfs 094-95416-090.dmg`、`cryptex 094-97238-092.dmg`、带符号 `dyld_shared_cache_arm64e` 与同代内核缓存 `kc.macho`）  
> **架构定位**：方案 C（原生 `CommCenter` + 内核虚拟 `AppleBasebandPCI` / MHI 通道 + `QMUX ↔ QRTR` 协议桥 + 内核/用户态适配服务）  
> **归档范围**：纯只读静态逆向与工程决策文档；不含任何真实用户标识（IMEI / ICCID / IMSI / 手机号），不拷贝 Apple 二进制至代码仓。

---

## 执行摘要（核心工程结论速查）

| 专题 | 23G90 实证结论 | 对 NX789J M2–M8 方案 C 的直接决策影响 |
| :--- | :--- | :--- |
| **Q1 启动握手** | `BBUpdater` 二阶段（`stage=4`）在打开 `sahara`（`sel 0` + 2×`sel 7`）后、调用 `Waiting for Hello`（`sel 3 read`）**之前**，会先调用 `BBUUpdateSource::prepareRemoteData()` 校验 AP 侧 FDR/APTicket；且 `th::init` 设 `fAsync=0` 不预投 `sel 3`。若 `prepareRemoteData` 失败或 `sel 7` 完成回调 5s 超时，即直接 `sel 1 close` 退出。`capabilities::abs::shouldBoot()` 在 23G90 硬编码返回 `1`，**无法**仅靠 plist/`debugArguments` 跳过启动。 | **两条落地路径**：① 在内核虚拟 `AppleBasebandPCI` 正确发布 `bootstage=2 (AMSS)` 并按序发布 `pbl/sahara/qmi` 通道 + 完整 `BBU` 假固件包（含占位 FDR/Ticket 或修补 `prepareRemoteData`），且 `sahara` 回复 `mode=0/1`（完全跳过 Maverick `0x100` 校验）；② 或在 `libTelephonyCapabilities` 极简补丁 `shouldBoot()` 返回 `0` 走原生 `"#I Faking bootup"` → `"Wait for Ready on Fake Boot"` 直接上线 AMSS + QMI。 |
| **Q2 Ticket / 延期门禁** | 23G90 `CommCenter` 中阻塞 Internet PDP 的 postponement 守卫共 **2 处**（相比 21H461 的 1 处拆分为两个虚函数）：`0x10008c3d0`（补丁点 `0x8c444`）与 `0x10008f368`（补丁点 `0x8f4d0`），均在 `fActivationModel`（`[x0, #0xd8]`）未激活且需延期校验时写 `*outReason = -2` 返回 `1`。缺少 `bbticket` **不会**阻塞 SIM/UIM 读卡与 NAS 搜网/注网，但会阻断 Internet PDP 激活并影响 `Camp Only` / 激活态短信事件标记。 | 具备跨版本可复现 20 字节特征串（全 34 MiB 二进制仅命中此 2 处）；同时 `QMUX` 桥可选择性对 `BSP 0xb00c (ActivationRegister)` 返回合成已激活指示，双保险解锁 PDP 且免改 `mobileactivationd`。 |
| **Q3 私有 QMI 服务** | 完整提取 23G90 `qmi::ServiceType` 枚举全部 12 个苹果私有/扩展服务（`0xe1–0xed` + `0x52 MS`）。绝大多数（`CIQ/AWD/VINYL/ELQM/P2P/APPS/SFT/MAVL1`）在 `CTL GET_VERSION_INFO` 缺席或返回 `QMI_ERR_NOT_SUPPORTED (0x005e/0x001a)` 时安全降级；仅 `BSP (0xe2)` 的初始化查询、`AUDIO (0xe1)` 及（若用基带 RTP 时的）`MS (0x52)` 需桥接层做轻量本地模拟。 | M3 `QMUX ↔ QRTR` 桥必须按服务表分级拦截：`BSP` 最小集合本地应答、`AUDIO` 本地应答+转接、`CIQ/AWD/VINYL/ELQM/P2P/APPS/SFT/MAVL1` 一律拒注或回 `QMI_ERR_NOT_SUPPORTED`，绝不透传给高通 MPSS。 |
| **Q4 标准 QMI 厂商扩展** | 识别出标准服务上全部苹果私有消息 ID（`0x5550–0x557c`、`NAS 0x1002/0x1007/0x1008/0x00e6/0x00eb` 等）及 `>= 0x80` 厂商 TLV（`NAS` 16 个、`WDS` 14 个，含 `WDS 0xdd ApnType`、`WDS 0x90 Append`、`WDS 0x91 AttachProfileAction`、`NAS 0xa0..0xe0` Hints）以及低号苹果扩展 TLV（如 `UIM HardwareSlotTypes/VinylSupport`）。 | `QMUX ↔ QRTR` 桥必须实施**出站双向清洗**：① 拦截并本地返回 `QMI_ERR_NOT_SUPPORTED`（或轻量成功包）处理全部 `0x55xx` 等私有 Msg ID；② 剥离发往标准消息（如 `WDS_MODIFY_PROFILE` / `WDS_START_NETWORK_INTERFACE` / `NAS_SET_SYSTEM_SELECTION_PREFERENCE`）的未知苹果扩展 TLV，防止 SM8750 原厂 MPSS 整包报 `QMI_ERR_MALFORMED_MSG (0x0001)` 或 `QMI_ERR_INVALID_ARG (0x0030)`。 |
| **Q5 IMS 归属与国产运营商** | **重大架构发现**：iOS 26 的 SIP / IPsec / SDP **100% 运行在 AP 侧 `libIPTelephony.dylib`**；`MAVIMS (0xe6)` 仅是 `QMISipLogger` 事件上报，**不是**基带 IMS 协议栈。RTP 媒体面默认走基带 `QMIRTPStackController`（`MS 0x52` + `AUDIO 0xe1`），但 `IPTelephonyManager::_initialize`（`0x20dd914b4`）内置官方开关 **`ImsPrefs::UseAPMediaStack()`（键名 `"UseAPMediaStack"`）**：置 `true` 即强制切换到 **`kRTPStackTypeAVC`（`AVCRTPStackController` + `AVConference.framework` `AVCAudioStream`）**，全链路 AP 侧走 UDP/RTP，**完全零依赖 `MS 0x52`**！四大国产 Carrier Bundle（移动/联通/电信/广电 `46015`）在 23G90 `V53_V54_V57` 均默认开启 VoLTE + VoNR + 5G SA + AP `IMSConfig`。 | M7（VoLTE/VoNR）无需逆向实现高通 MPSS 缺失的苹果私有 `MS 0x52` RTP 卸载！只需在 Carrier Bundle / `IMSConfig` 覆盖注入 `UseAPMediaStack = true`（并对 `AUDIO 0x0038 NotifyIpVersion` 返回 OK），即可让 `AVConference` 直接通过 `pdp_ip` IMS 网卡收发 RTP 并复用 NX789J 现有 ADSP 音频 HAL。 |
| **Q6 Baseband Voice 音频** | `"Baseband Voice"` 存在两条内核/用户态路径：① 内核 `IOAudio2` 设备（`AppleBasebandVoiceAudio`，匹配 DT `audio-data,baseband-voice`，由 CoreAudio `HALS_IOEngine2` 托管）；② 用户态 AudioServerPlugIn `/System/Library/Audio/Plug-Ins/HAL/BasebandVoice.driver`（在 `audiomxd` 加载，打开 `IOAppleConvergedIPCBBUserClient` 走 PCIe 音频）。**致命陷阱**：若 `BasebandVoice.driver` 发布成功但启动 IO 后收不到硬件时间戳，其 `GroupErrorTimer` 超时会触发 **`AudioSession_ResetModem`** 复位基带！ | M3–M6（未启用 CS 语音前）须让 `BVCanPublishBasebandVoice` 返回 `NO`（或发布静默 I2S `IOAudio2` 占位使其走 `"NO (I2S device present)"`），彻底避免 `BasebandVoice.driver` 误触发基带复位；M7 若用 Q5 的 AP `AVCRTPStackController` 方案，VoLTE/VoNR 语音甚至无需 `Baseband Voice` PCIe 直通，直接走标准 CoreAudio 语音路由。 |
| **Q7 UIM 预配链路** | 完整反汇编 23G90 `libCommCenterMCommandDrivers.dylib` 全部 22 条 UIM 消息：**23G90 `CommCenter` 从不发送标准 `UIM_CHANGE_PROVISIONING_SESSION (0x0038)` 或 `UIM_SWITCH_SLOT (0x0046)`**！它仅在 `QMIDataSubscriptionCommandDriver::handleConfigureSubscription_sync` 发送 `UIM_MAP_PROVISIONING_SESSION_TO_SLOT (0x006e)`（多槽逻辑映射），其余只发 `0x002f GetCardStatus`、`0x0020/0x0022/0x0024` 读卡以及各服务 `BIND_SUBSCRIPTION`。 | 直接验证并指导 M2/M3：在 SM8750 原厂 MPSS 上，USIM 初始停留在 `DETECTED`（未预配）时，**不能指望 `CommCenter` 自动发 `0x0038` 把卡推到 `READY`**；必须由内核驱动（M2 `bb_uim_prov=1` 安全条件触发）或 `QMUX` 桥将 `0x006e` / 初始上线转换为标准 `UIM_CHANGE_PROVISIONING_SESSION (0x0038)` 激活 GW Primary 会话。 |
| **Q8 数据面 `ApplePDPHelper`** | 完整解码 `ApplePDPHelperInterface` 全部 **21 个 `AppleIPAppenderUserClient` 选择子（`0..20`）**，并逆向出 `ApplePDPHelperInterface::probeVariant()` 的 5 项 IORegistry 探测表（`0x2794f6eb0`）：只要 IORegistry 存在 `AppleBasebandPCIMAVPDPManager`（或表内任一名称），即选中 **`variant = 0`（旧版 `AppleIPAppender`）** 而绕过 `AppleCellularDataPlane`（ACDP/Skywalk）；且 `AppleIPAppender` 内核同时保留 `setIONetworkInterfaceGated` 与 `setSkywalkInterfaceGated`。 | **无需实现 Skywalk 内核网络栈！** 在 M4/M6 中，只需发布一个 `AppleBasebandPCIMAVPDPManager` 占位 IOService + 21 选择子 `AppleIPAppender` UserClient + 标准 BSD `ifnet` `pdp_ip0..3`（`IFT_CELLULAR`、`IFF_POINTOPOINT`/`IFF_UP`/`IFF_RUNNING`、支持 `SIOCSIFCONGESTEDLINK` 与 `SCDynamicStore`），即可 100% 满足 23G90 `CommCenter` 数据面全部控制与转发需求。 |

---

## Q1：Mav25 启动握手协议与 `iola` 失败根因

### 1.1 `AppleBasebandPCI` 内核服务、属性与事件通知

逆向 23G90 `kc.macho` 中 `AppleBasebandPCI` 与 `AppleBasebandPCIMAVControl` 内核扩展，以及用户态 `libTelephonyBasebandDynamic.dylib`、`libIOABP.dylib`、`libPCITransport.dylib`，确认以下精确定义：

1. **`execenv` 与 `"bootstage"` 数值映射**：
   - `abpMAVDeviceExecEnv`（`AppleBasebandPCIMAVControl` @ `0xfffffe00087926ac`）定义执行环境枚举：
     - `-1` = `Invalid`
     - `0` = `PBL`（Primary Boot Loader）
     - `1` = `SBL`（Secondary Boot Loader / Sahara 阶段）
     - `2` = `AMSS`（Advanced Mobile Subscriber Software / 正常业务与 QMI 阶段）
   - `AppleBasebandPCIControl`（`0xfffffe0008753e08`）将 `"bootstage"` 作为 **32-bit `SInt32`** 发布到 IORegistry，其值与 `execenv` 一一对应（`0=PBL, 1=SBL, 2=AMSS`）。
   - 用户态交叉验证：`libTelephonyBasebandDynamic.dylib` 中 `_TelephonyBasebandControllerIsBootStageDownABP`（VA `0x2a38312f0`）读取 `AppleBasebandPCIControl` 的 `"bootstage"` 属性后执行：
     ```asm
     0x2a3831388: cmp  w8, #0x2      ; 与 AMSS(2) 比较
     0x2a383138c: cset w8, lo        ; bootstage < 2 => isDown = true
     ```
     因此 `bootstage == 2` 是用户态判定基带已进入正常 AMSS 运行态的唯一硬标准。

2. **IOGeneralInterest 通知码与载荷布局**：
   - `AppleBasebandPCIControl` 发送 `0xe3ff8100`（`0xfffffe000874f348`），载荷为 24 字节结构体 `{ uint32_t abpErrorType; uint32_t pad; uint64_t arg1; uint64_t arg2; }`，由 `libIOABP.dylib` 的 `IOABPControlClass::registerEventNotification_nl`（VA `0x2a2f9f9e0`）接收。内部 PCI 控制消息包含 `0xe3ff8108`（`0xfffffe0008733c24`/`0xfffffe0008753d08`）、`0xe3ff8102`（`0xfffffe0008773f14`）及状态机消息 `0xe3ff8004..0xe3ff8019`（`0xfffffe0008752b30`）。
   - `AppleBasebandPCIInterface`（每个虚拟通道子节点）发送 `0xe3ff8101`（`0xfffffe00087861bc`/`0xfffffe000878f414`），同样为 24 字节 `{ uint32_t abpErrorType; uint32_t pad; uint64_t arg1; uint64_t arg2; }`，由 `libIOABP.dylib` 的 `IOABPClass::start_nl_block_invoke`（VA `0x2a2fa1440`）消费。

3. **精确 `IOExternalMethodDispatch` 分发表（stride = 24 字节）**：

   **`AppleBasebandPCIControlUserClient`**（表基址 `0xfffffe0007e4e2e8`，共 4 个选择子）：

   | Selector | 内核实现 VA | 标量入参 (`sIn`) | 结构入参 (`stIn`) | 标量出参 (`sOut`) | 结构出参 (`stOut`) | 语义 |
   | :---: | :--- | :---: | :---: | :---: | :---: | :--- |
   | `0` | `0xfffffe0008758170` | 1 | 0 | 0 | 0 | `open` |
   | `1` | `0xfffffe00087581d0` | 0 | 0 | 0 | 0 | `close` |
   | `2` | `0xfffffe0008758214` | 3 | 0 | 0 | `0xffffffff` | `readLogs` (async) |
   | `3` | `0xfffffe0008758224` | 4 | 0 | 0 | 0 | `loggerTune` |

   **`AppleBasebandPCIUserClient`**（表基址 `0xfffffe0007e4fcf8`，共 13 个选择子）：

   | Selector | 内核实现 VA | `sIn` | `stIn` | `sOut` | `stOut` | 语义与异步说明 |
   | :---: | :--- | :---: | :---: | :---: | :---: | :--- |
   | `0` | `0xfffffe000875d8e4` | 1 | 0 | 0 | 0 | `open(flags)` |
   | `1` | `0xfffffe000875d944` | 0 | 0 | 0 | 0 | `close()` |
   | `2` | `0xfffffe000875d988` | 2 | `0xffffffff` | 0 | 0 | `write`（或零拷贝写） |
   | `3` | `0xfffffe000875db6c` | 2 | 0 | 0 | `0xffffffff` | `read` |
   | `4` | `0xfffffe000875dd40` | 2 | `0xffffffff` | 2 | 0 | `sendImage`（PBL 阶段 BHI 传镜像） |
   | `5` | `0xfffffe000875def0` | 1 | 0 | 0 | `0xffffffff` | `readRegister` |
   | `6` | `0xfffffe000875df54` | 1 | 0 | 0 | 0 | `abortChannelAsync(dir)` |
   | `7` | `0xfffffe000875e084` | 1 | 0 | 0 | 0 | `startChannelAsync(dir)`；完成回调 `0xfffffe000876117c` 调用 `sendAsyncResult64(ref, result, NULL, 0)`（**`count=0`**） |
   | `8` | `0xfffffe000875e1b4` | 3 | 0 | 0 | 0 | `mapMemory` |
   | `9` | `0xfffffe000875e2cc` | 3 | 0 | 0 | 0 | `mapMemoryWithClientData` |
   | `10` | `0xfffffe000875e420` | 1 | 0 | 0 | 0 | `unmapMemory` |
   | `11` | `0xfffffe000875e570` | 1 | 0 | 0 | 0 | `registerTimeEvent` |
   | `12` | `0xfffffe000875e5c4` | 1 | 0 | 0 | 0 | `deregisterTimeEvent` |

### 1.2 `BBUpdater` Stage 1 → Stage 2 精确时序与 `iola` 根因定案

在 `libBBUpdaterDynamic.dylib` 中反汇编 `BBUpdaterController::pushImagesInternal`（VA `0x20e03887c`）及其全部下级函数，完整还原 Mav25 启动序列：

1. **Stage 1（`performFirstStageInternal`，VA `0x20e035e5c`）**：
   - `BBUEURInitializer::prepare(stage=2)` 复位/上电基带；
   - `BBUEUR13Communication::createTransport(stage=2)`（VA `0x20e0b9de0`）打开 `ABPInterfaceProtocol = "pbl"`（`interface=0, timeout=5000ms`）；
   - `BBUEUR25Loader::load`（VA `0x20e0b002c`）通过 `sel 4 (sendImage)` 发送 SBL 镜像，随后关闭 `pbl`。
2. **Stage 2 信息查询（`queryInfoSecondStageInternal`，VA `0x20e033c34`）**：
   - `BBUEURInitializer::prepare(stage=4)`（VA `0x20e12cdd4`）**直接返回 0（不等待 `bootstage` 变化，也不轮询 GPIO）**；
   - `BBUEUR13Communication::createTransport(stage=4)`（VA `0x20e0b9e14`）打开 `ABPInterfaceProtocol = "sahara"`（`interface=1, timeout=5000ms, fAsync=0`）；
   - `libPCITransport.dylib` 中 `th::init`（VA `0x2a35807cc`）匹配 `ABPInterfaceProtocol="sahara"`，调用 `sel 0 open(0)`，接着对 IN（`dir=0`）与 OUT（`dir=1`）各调用一次 `bh::open` → **`sel 7 (startChannelAsync)`**，并通过 `dispatch_group_wait(5000ms)` 等待两次异步回调（`bh::cmdCompletion`，VA `0x2a357bc08`）到达，注册 `th::notify()`（VA `0x2a3581c18`）；
   - **关键细节**：由于传入 `fAsync == 0`（`0x2a3580de4` 分支跳过），`th::init` **本身不会发起任何 `sel 3 (read)`**！紧随其后的 `programmer->connect()`（VA `0x20e11a1fc`）仅置位 `fConnected = 1`，而 `BBUEUR20Programmer::gatherPersonalizationParameters`（VA `0x20e0c7f4c`）在非恢复模式下打印 `"Not in restore mode - skipping..."`（`0x20e0c7f90`）直接返回——至此依然**零次 `sel 3 (read)`**。
3. **Stage 2 烧录前校验（`performSecondStageInternal`，VA `0x20e0364c4`）——`iola` 现象的真正断点**：
   - 在调用 `programmer->program()`（VA `0x20e0366a0` → `BBUEUR2Programmer::connectForImage_nl` VA `0x20e0fac38` `"Waiting for Hello"` → `ETLSAHCommandReceive` → **首次 `sel 3 read`**）**之前**，`performSecondStageInternal` 在 `0x20e036614` 先通过 `vtable[+0xa8]` 调用 **`BBUUpdateSource::prepareRemoteData`**（VA `0x20e132290`）；
   - `prepareRemoteData` 尝试在 AP 侧执行 FDR Calibration / Provisioning 数据剥离验证与 APTicket/BBTicket 加载（字符串 `"Stripping and verifying Cal FDR Data on AP"`、`"Stripping and verifying PROV FDR Data on AP"`、`"MSU based APTicket Raw Path"`）；
   - **一旦 `prepareRemoteData` 返回非零错误（`0x20e03661c: cbnz w0, 0x20e036900`），立刻跳转清理并调用 `sel 1 (close)` 关闭 `sahara` 通道，永远走不到 `"Waiting for Hello"` 和 `sel 3 (read)`！**
   - **双重排障核验点**：`iola` 观察到的“120.41s 内 16 次 `open -> 2×sel 7 -> close`（平均 7.5s/次）且零 `sel 3`”，恰好对应上述两种可能根因之一：① `prepareRemoteData` 因缺少有效 FDR/Ticket/Remote 数据报错返回（+ ABM 重试冷却）；② 若虚拟驱动未通过 `IONotificationPort` Mach 消息正确送达 2×`sel 7` 的 `sendAsyncResult64(ref, kIOReturnSuccess, NULL, 0)`，则 `th::init` 的 `dispatch_group_wait(5000ms)` 恰好在 5s 超时后直接 `sel 1 close`（5s 超时 + ~2.5s ABM 重启间隔 ≈ 7.5s/次）。实机验证时检查 `ABM` 日志中是否出现 `prepareRemoteData` 错误或 `th::init` 5s 超时即可一秒定位。

### 1.3 Sahara 协议模式、Maverick `0x100` 绕过与虚拟服务发布顺序

- **Sahara 模式与跳过 Maverick `0x100`**：
  - `BBUEUR2Programmer::connectForImage_nl`（VA `0x20e0fac38`）以 `40000 ms`（`0x9c40` @ `0x20e0fad78`）超时调用 `sel 3 (read)` 等待设备主动发来的 `Sahara Hello` 包，随即回复 `HelloResponse`；
  - 在 `BBUEUR20Programmer::handleSaharaMode_nl`（VA `0x20e0c8454`）中：
    - 若设备 `Hello` 声明 **`mode == 0` (`ETLSAHModeImageTxPending`)** 或 **`mode == 1` (`ETLSAHModeImageTxComplete`)**，函数在 `0x20e0c8498 -> 0x20e0c84b8` 直接进入 `sendImage_nl` / `sendImageInternal_nl`（VA `0x20e0fd61c`），**完全绕过 `mode == 0x100`（Maverick Nonce / Manifest / Config / Hash 校验协议）**；
    - 随后只要设备驱动端（虚拟 `sahara`）发送一次 `EndOfImageTransfer(image_id, status=0)`，AP 侧 `BBUpdater` 即回 `DONE`，设备再回 `DoneResponse(status=0)` 即可令 `program()` 成功结束。
- **虚拟服务发布顺序**：
  - 启动前 IORegistry 需先就绪：`AppleBasebandPCI` → `AppleBasebandPCIControl`（初始 `bootstage = 0/1`，AMSS 就绪后更新为 `bootstage = 2` 并广播 `0xe3ff8100`）→ 各 `AppleBasebandPCIInterface` 通道子节点（设置 `ABPInterfaceProtocol` 为 `"pbl"` / `"sahara"` / `"qmi"` / `"diag"` / `"coredump"` 等，并视方案发布 Q8 的 `AppleBasebandPCIMAVPDPManager` + `AppleIPAppender`）。

### 1.4 能否通过 Preferences / `debugArguments` 跳过 `BBUpdater`？

**结论：23G90 正式版无法通过 plist / NVRAM / `debugArguments` 跳过，仅支持极简二进制补丁或完整虚拟握手。**

- 反汇编 `libBasebandManager.dylib` 的 `BootModule::boot_sync`（VA `0x2a260132c`）：
  - 若 `capabilities::abs::shouldBoot()`（`libTelephonyCapabilities.dylib` VA `0x1cde1bfac`）返回 `0`，会跳转至 `0x2a26013f8 -> 0x2a2601430`，打印 **`"#I Faking bootup"`** → **`"Wait for Ready on Fake Boot"`**，**直接跳过全部 PBL / Sahara / `prepareRemoteData` 流程**，只等待 `AppleBasebandPCIControl` 的 `bootstage == 2 (AMSS)` 即拉起 QMI 控制面！
  - 但反汇编 `capabilities::abs::shouldBoot()`（VA `0x1cde1bfec..0x1cde1bff0`）证实其函数体在 23G90 发行版中**硬编码 `mov w8, #0x1; strb w8, [x0]`**，不读取任何 `CFPreferences`、NVRAM 或启动参数。
  - `BootControllerLegacy::bootModem`（VA `0x2a25dd8b8`）中的 `boot::debugArguments` 仅向 `BBUpdater` 附加调试命令行参数，不能关闭 bootup。
- **架构建议（给 M3）**：
  - **推荐路线 A（最干净、零 `prepareRemoteData` 隐患）**：在构建期对 DSC/overlay 中 `capabilities::abs::shouldBoot()` 或 `BootModule::boot_sync` 做 1 条指令补丁（返回 `0` 触发原生 `Fake Boot`），内核直接发布 `bootstage = 2` + `qmi` 通道；
  - **备选路线 B（零 DSC 补丁、纯内核虚拟握手）**：若需完全不改 `libTelephonyCapabilities`，则需在内核实现 `pbl`（`sel 4` 返回成功）+ `sahara`（完成 2×`sel 7` 异步通知、回 `Hello(mode=0)` → `EndOfImageTransfer(0)` → `DoneResponse(0)` 后切 `bootstage=2`）**同时**验证 `BBUUpdateSource::prepareRemoteData` 在提供离线 `Mav25` 固件目录时是否仍需要有效 FDR/APTicket（若需要则仍需补丁 `prepareRemoteData` 或构造本地 dummy FDR/Ticket）。

---

## Q2：23G90 `CommCenter` Postponement / Activation Ticket 守卫分析

### 2.1 23G90 双重 Internet PDP Postponement 守卫（对比 21H461）

相比 iPadOS 17 `21H461` 仅有 1 处守卫（`0x100fa5a54`，`fActivationModel = [x0, #0xe8]`，虚表 `+0x188` / `+0x1b8`），iOS 26.6.2 `23G90` `CommCenter`（34 MiB arm64e）将偏移调整为 **`fActivationModel = [x0, #0xd8]`**、虚表槽位 **`+0x190`**（PAC disc `0x4902`，`isActivated`）与 **`+0x1c0`**（PAC disc `0xd457`，`isPostponementRequired`），并将该逻辑**拆分到 2 个独立的虚函数**中（全文仅此 2 处匹配）：

#### 守卫 1：VA `0x10008c3d0`（文件偏移 `0x8c3d0`）
被 3 张 DataContext 虚表引用（文件偏移 `0x1ed5fe8`、`0x1ed6b18`、`0x1f24098`，邻近日志字符串 `#E %s: wrong context type: %s` / `isObserverValid`）：
```asm
10008c3e8: f9406c00  ldr   x0, [x0, #0xd8]         ; x0 = this->fActivationModel
10008c3ec: f9400010  ldr   x16, [x0]
10008c3f4: f2f7e0b1  movk  x17, #0xbf05, lsl #48
10008c3f8: dac11a30  autda x16, x17
10008c3fc: d2803211  mov   x17, #0x190             ; vtable[+0x190] isActivated()
...
10008c40c: d73f0910  blraa x8, x16                 ; PAC disc 0x4902
10008c410: 36000060  tbz   w0, #0x0, 0x10008c41c   ; 未激活 -> 继续检查 postponement
10008c414: 52800000  mov   w0, #0x0                ; 已激活 -> 返回 0（不阻塞）
10008c418: 1400000f  b     0x10008c454
10008c41c: f9406e80  ldr   x0, [x20, #0xd8]
...
10008c430: d2803811  mov   x17, #0x1c0             ; vtable[+0x1c0] requiresPostponement()
10008c440: d73f0910  blraa x8, x16                 ; PAC disc 0xd457
10008c444: 34000080  cbz   w0, 0x10008c454         ; <-- [补丁点 1] fileoff 0x8c444 (80 00 00 34)
10008c448: 12800028  mov   w8, #-0x2               ; *outReason = -2 (kDataActivationPostponed)
10008c44c: b9000268  str   w8, [x19]
10008c450: 52800020  mov   w0, #0x1                ; 返回 1（阻塞 PDP 激活）
10008c454: ...       retab
```

#### 守卫 2：VA `0x10008f368`（文件偏移 `0x8f368`，守卫核心位于 `0x10008f474..0x10008f4ec`）
被 10+ 张数据上下文子类虚表引用（文件偏移 `0x1e9fd98`、`0x1ea08a8`、`0x1eb0cc0`、`0x1ecf658` 等，邻近字符串 `Cellular is not the preferred context type`）：
- 函数开头先通过 `this->vtable[+0x98](0/1)` 查询上下文是否为豁免类型（`vtable[+0x3f8]` 返回 true 时跳转返回 `0`），否则落入与守卫 1 **逐指令完全一致**的 `vtable[+0x190]` + `vtable[+0x1c0]` 校验，最终在 **VA `0x10008f4d0`（文件偏移 `0x8f4d0`）** 执行：
  ```asm
  10008f4cc: d73f0910  blraa x8, x16
  10008f4d0: 34000080  cbz   w0, 0x10008f4e0       ; <-- [补丁点 2] fileoff 0x8f4d0 (80 00 00 34)
  10008f4d4: 12800028  mov   w8, #-0x2
  10008f4d8: b9000268  str   w8, [x19]
  10008f4dc: 52800020  mov   w0, #0x1
  ```

#### 跨版本可复现字节/指令特征与等效修改

| 项目 | 精确值（Little-Endian 机器码） |
| :--- | :--- |
| **唯一 20 字节特征串**（全 23G90 `CommCenter` 仅命中上述 2 处） | `10 09 3f d7  80 00 00 34  28 00 80 12  68 02 00 b9  20 00 80 52`<br>（`blraa x8, x16; cbz w0, +0x10; mov w8, #-2; str w8, [x19]; mov w0, #1`） |
| **精确偏移（23G90 `CommCenter`）** | 偏移 `+4` 处：`0x0008c444` 与 `0x0008f4d0`（原指令 `80 00 00 34` = `cbz w0, +0x10`） |
| **等效替换（供自建 UniXNU 镜像适配无苹果基带硬件）** | 将两处 `80 00 00 34` 改为 `04 00 00 14`（`b +0x10`，直接跳至返回 `w0=0`）；或将前置 `0x8c410`/`0x8f49c` 的 `60 00 00 36`（`tbz w0, #0, +0xc`）改为 `1f 20 03 d5`（`nop`） |

### 2.2 缺少 `BbActivationManifestKeyHash` / `bbticket` 是否阻塞 SIM、NAS 注网或短信？

通过全量交叉引用 23G90 `CommCenter` 中 `/cc/props/baseband_activated`（`0x101d38548`，共 8 处 xref）与 `/cc/props/is_postponement_ticket_available`（`0x101d2ae7e`，共 5 处 xref），以及 `libCommCenterMCommandDrivers.dylib` 中的 `QMIMav13ActivationCommandDriver`（VA `0x23e29b38c`），确认各子系统受影响边界如下：

1. **SIM / UIM 读卡**：**不阻塞**。`0x1013c0cd8` 与 `0x1006c8864` 仅在收到 SIM 卡信息或 `suppress_sim_alerts` 时更新 UI 提醒与锁定策略（`is_activation_policy_locked`），不阻断 `UIM_GET_CARD_STATUS` / `UIM_READ_TRANSPARENT` / IMSI/ICCID 读取。
2. **NAS 搜网与附着注册**：**不阻塞基本注册，但需关注 `Camp Only` 联动**。`0x1011b9e40`（订阅 `/cc/props/baseband_activated`，回调 `0x1011ba280`）位于注册状态模块（邻近 `#I Camp Only Result: %s`、`RegisteredNetworkInfo`）：仅当 `baseband_activated` 从 `0 → 1` 跃迁时触发一次注册模式重评估；`0x1007244d4` 订阅 `is_postponement_ticket_available` 与 `operating_mode_request`。若未激活且系统处于锁定/未激活态，仍可搜网驻留；若同时在 `QMUX` 桥中响应 `BSP 0xb00c (ActivationRegister)` 上报 `ActivationState = Activated`，则 `/cc/props/baseband_activated` 直接为 `true`，彻底消除 `Camp Only` 风险。
3. **SMS 短信**：**不阻塞常规收发，仅刷新延期状态位**。`sms::Controller::handlePostponementStatusChanged_sync`（VA `0x100b21aa0`）仅更新内部标志位（`[this+0x138]` / 队列状态）用于运营商激活短信/重试，不会拒绝常规已注网状态下的 `WMS` 收发。
4. **Internet PDP 数据**：**强阻塞**（由上述 2.1 双守卫直接返回 `-2`），必须通过 2.1 或伪造已激活 `ActivationModel` 解除。
5. **激活 QMI 驱动实况**：`QMIMav13ActivationCommandDriver::bootstrap`（VA `0x23e29b38c`）打开 `BSP (0xe2)` 客户端，注册并发送 **`BSP 0xb00c (ActivationRegister)`**，解析如下 TLV：
   - 必需/状态：`ActivationState`；
   - 不可变身份 TLV：`0x10 ActivationPublicKeyHash`、`0x11 ActivationFactoryKeyHash`、`0x12 ActivationImei`、`0x13 ActivationMeid`、`0x14 ActivationVersion`、`0x15 ActivationMode`、`0x16 ActivationFactoryDebug`、`0x55`；
   - 可变/策略 TLV：`0x40..0x4a`、`0x4c`、`0x4f`、`0x50..0x54`、`0x56..0x59`、`0x62..0x64`（含 `ActivationProvisioningStatus`、`ActivationRootManifestHash`、`ActivationImsi`/`Iccid`/`Gid1`/`Gid2` 等）。
   - 下发 ticket 时发送 `BSP 0xb00d (ActivationSetTicket)`；查询芯片序号发送 `BSP 0xb001 (GetChipIdSerialNumber)`；老版 `QMIActivationCommandDriver` 使用 `BSP 0xb002 (SendActivationManifest)` 与 `0xb003 (GetActivationState)`。

---

## Q3：苹果私有 QMI 服务全景表与桥接策略

### 3.1 23G90 `qmi::ServiceType` 完整服务 ID 映射

从 `libQMIParserDynamic.dylib`（跳转表 `0x2a3666a18` / `0x2a3666dd0`）完整解码 23G90 全部 QMI 服务枚举：

- **标准 / 高通服务**：`0x00 CTL`, `0x01 WDS`, `0x02 DMS`, `0x03 NAS`, `0x04 QOS`, `0x05 WMS`, `0x06 PDS`, `0x08 AT`, `0x09 VS (Voice)`, `0x0a CAT`, `0x0b UIM`, `0x0c PBM`, `0x1a WDA`, `0x22 COEX`, `0x24 PDC`, `0x28 787 (5WI 787)`, `0x2a DSD`, `0x2b SSCTL`, `0x2c MFSE`, `0x30 DFS`。
- **苹果媒体/私有服务**：`0x52 MS` 及 `0xe1..0xed` 共 12 项，逐项审计如下：

| Service ID | 名称（23G90） | 调用方 | 关键 Msg ID 与 TLV（全部取自 23G90 二进制） | 阻塞性 | 方案 C `QMUX ↔ QRTR` 桥处理策略 |
| :---: | :--- | :--- | :--- | :---: | :--- |
| **`0xe1`** | `AUDIO`<br>(`QMI Audio Service`) | `CommCenter` (`QMIAudioCommandDriver`, `QMIAudioRoutingCommandDriver`, `QMICallAudioDriver`), `libIPTelephony` (`QMIRTPCommandDriver`, `AVCRTPStackController`) | **控制/路由**：`0x000b` AudioIOStatePolicy、`0x0023` SetSourceGain (`VolumeInfo`)、`0x0027` SetTtyEnabled (`ttyStatus`)、`0x0029` BurstDTMF (`0x01 BurstDtmfInfo`)、`0x002a` StartTone (`0x11 CallProgressToneInfo`)、`0x002b` StopTone、`0x002c` AudioToneDone IND、`0x002d` AudioInterfaceStatus IND、`0x002e` BurstDtmfTone IND、`0x002f` GetVocoderType (`VocoderInfo`/`I2SClockRateInfo`/`EVSCodecInfo`)、`0x0030` VocoderTypeInfo IND、`0x0031` AudioRateSwitchComplete、`0x0033` SendCallEvent（VoLTE 语音事件）、`0x0034` CodecChangeCbRegister、`0x0035..0x0037` AudioStats/Distortion IND、`0x0038` **NotifyIpVersion**（`0x01 IpVersionInfo`, `0x10 VoiceSystemId`）、`0x0039` DisableAudioStats (`0x01 DisableStatus`)、`0x003a` DownlinkDtmf (`0x01 DownlinkDtmfIndEnable`)、`0x003b` SetVoiceMute (`MuteStatus`)、`0x0040` SetCtmMode、`0xb009` AudioLoggingEnabled。路径 TLV：`0x10 DownLinkPath`, `0x11 UpLinkPath`。 | **中**（M3–M6 非阻塞；M7 语音通话需应答） | **M3–M6**：本地虚拟服务（在 `CTL` 中可暴露或拦截），对 `0x0038`/`0x0033`/`0x0034`/`0x003b`/`0x0023`/`0x002f` 等统一返回 `Result=SUCCESS`（空 TLV 或默认 PCM/AMR-WB VocoderInfo）。<br>**M7**：若用 AP `AVCRTP`（Q5），仍只需对 `0x0038` 回 `SUCCESS`；CS 通话则将 `0x0023`/`0x003b`/`0x002a` 映射至 ADSP AudioReach 静音/增益/DTMF。 |
| **`0xe2`** | `BSP`<br>(`QMI Board Support Package Service`) | `CommCenter` (`QMIMav13ActivationCommandDriver`, `QMIActivationCommandDriver`, `QMIBasebandSettingsDriver`, `QMIAQMCommandDriver`), `ABM` (`libBasebandCommandDriversQMI`) | **激活与芯片身份**：`0xb000` GetNonce、`0xb001` GetChipIdSerialNumber、`0xb002` SendActivationManifest、`0xb003` GetActivationState、`0xb004` GetManifestStatus、`0xb005` GetManifest、`0xb008` GetPKHash、`0xb00c` ActivationRegister (Req/Resp/Ind，TLV `0x10..0x16, 0x40..0x64`)、`0xb00d` ActivationSetTicket。<br>**文件与设置**：`0xa000` SendFile (`0x01 FileTransferInfo`, `0x10 FileTransferSignature`)、`0xa001` FileTransferStatus IND、`0xe00d` EnableIMSISwitch / AllowMultiplePDNToSameAPN、`0xe00f` SendAPStatus (Sleep/Screen/Tethering)、`0xe011` SendTestCommand、`0xe014` GetBasebandStatus、`0xe009` GetRFCalibrationStatus、`0xe018` GetFactoryCalibrationStatus、`0xe01d` SendBreadMode、`0xe01e` SendVisitInfo、`0xe029` SendBatteryInfo。<br>**温控/功耗/天线/诊断**：`0x0007..0x001e` 天线/配件/FieldTest (`0x0010/0x0011/0x001a/0x001b/0x001c/0x001d`)、`0x0050/0x0051` AQM (`0x10 AQMEnableFlag`)、`0x6604..0x660d` DIAG、`0x8801/0x8802` ResetProperties/ReleaseResetDetect、`0xd008/0xd00b..0xd015` WakeReason/Logs/IPA Logs、`0xe000..0xe006/0xe010/0xe01a/0xe01b` TxPower/TransmitState、`0xe022..0xe027` Thermal/PowerBudget、`0xe02a/0xe02b` ResetSPMIEvent。 | **高（启动/激活关键）** | **必须本地轻模拟核心子集**：① `0xb001 GetChipIdSerialNumber` 返回固定虚拟 ChipID/SN；② `0xb00c ActivationRegister` 回 `SUCCESS` + 可选合成 `Activated` IND（供 Q2 辅助）；③ `0xe009`/`0xe014`/`0xe018`/`0x8801`/`0x8802`/`0xe00f`/`0xe00d`/`0xe029` 统一返回 `SUCCESS`；④ 温控/天线/DIAG/Log 类（`0x66xx`, `0xd0xx`, `0xe022..0xe027`, `0x0007..0x001e`）一律返回 `QMI_ERR_NOT_SUPPORTED (0x005e)`。 |
| **`0xe3`** | `CIQ`<br>(`Carrier IQ`) | 仅 `CommCenter` 残留极少字符串 | 23G90 `libCommCenterMCommandDrivers` 与 `ABM` 中**无任何**活动 QMI 消息构造函数。 | **无** | 直接返回 `QMI_ERR_NOT_SUPPORTED`（或在 `CTL` 不宣告该服务）。 |
| **`0xe4`** | `AWD`<br>(`Apple Wireless Diagnostics`) | `CommCenter`, `ABM` | `0x1000` SetConfig (`0x40 AddConfig`, `0x41 DeleteConfig`)、`0x1001` SetQueriableMetrics (`0x42/0x67`)、`0x1002` RegisterMetricIndication (`0x44/0x68`)、`0x1010..0x1014` MetricSubmission / SubmitTrigger / PIILocationUsed / BatchMetricSubmission IND、`0x1020` ConfigurationSuccess IND。 | **无（纯遥测）** | 返回 `QMI_ERR_NOT_SUPPORTED`（或 `CTL` 不宣告）。 |
| **`0xe5`** | `VINYL`<br>(`eUICC / eSIM`) | `CommCenter` (`VinylQMICommandDriver`, `QmiEosCommandDriver`) | `0x1000` Message、`0x1001` Info IND、`0x1002` TapeMessage、`0x1003` TapeInfo IND、`0x1004` TapeGetEidMessage、`0x1005` TapeGetDeviceCapabilitiesMessage、`0x1007` EnableVinylSlotTestMode、`0x1008/0x1009/0x100a` EosRegister/EosStatus、`0x100b/0x100c` VSimEnable。TLVs `0x01/0x02/0x10..0x13`。 | **无（仅 eSIM）** | NX789J 使用实体物理 SIM，直接回 `QMI_ERR_NOT_SUPPORTED`（`CTL` 不宣告，避免触发 eSIM 轮询）。 |
| **`0xe6`** | `MAVIMS`<br>(`QMI Mav 5WI Service`) | `libIPTelephony` (`QMISipLogger`) | **仅 1 条请求消息**：`0x0001` `SendSipPacketInfo`（TLV：`0x01 SipPacketInfo`、`0x10 OutgoingCallInfo`、`0x11 ConnectedCallInfo`、`0x12 IncomingCallInfo`、`0x13 RingingInfo`、`0x14 ReleasedCallInfo`、`PairedSub`）。用于 AP 侧 Bambi SIP 栈向基带通报通话事件（优化寻呼/射频）。 | **无（日志/提示性质）** | 本地直接回 `Result=SUCCESS`（或 `QMI_ERR_NOT_SUPPORTED` 亦安全，`QMISipLogger::handleResponse` 仅打日志不中断呼叫）。推荐回 `SUCCESS` 消除警告日志。 |
| **`0xe7`** | `ELQM`<br>(`Enhanced Link Quality Metric`) | `CommCenter` (`QMIEnhancedLQMCommandDriver`) | `0x0001` BBRegister、`0x0002` BBIndication IND、`0x0004` Query（TLV `0x12 TrafficClassReport`, `0x13 JobSizeReport`）。 | **无** | 返回 `QMI_ERR_NOT_SUPPORTED`。 |
| **`0xe8`** | `P2P`<br>(`Mav P2P Service`) | `CommCenter` (`QMIP2PCommandDriver`, Apple Watch 协同) | `0x0001` ProximityNotification、`0x0002` P2PMessage IND、`0x0003` P2PMessageDelivery（TLV `0x01 Timestamp`, `0x10..0x13` HW/SW/WatchInfo）。 | **无** | 返回 `QMI_ERR_NOT_SUPPORTED`。 |
| **`0xe9`** | `APPS`<br>(`BSP APPS Service`) | `ABM` (`QMIDebugCommandDriverM20`) | `0xd008` GetWakeReasonV2、`0xd009` ConfigMHILogPayload、`0xd00a` SetMHILogLevel、`0xd00b` SetPCIeLogLevel、`0xd00c` GetMHILogs、`0xd00d` GetPCIeLogs、`0xd00e` GetIPCInfo（TLV `0x01 length`）。 | **无（纯 MHI/PCIe 调试日志）** | 返回 `QMI_ERR_NOT_SUPPORTED`。 |
| **`0xea`** | `SFT`<br>(`Stewie` 卫星通信) | `CommCenter` (`QMIStewieCommandDriver`) | `0x1001..0x1006` Activation/Deactivation/Suspend/Resume、`0x1101..0x1103` SecurityConfig、`0x1201..0x1202` ServiceInfo、`0x1301..0x1305` Msg TX/RX/Ack/Cancel、`0x1401` S4ConfigSegment、`0x1501` Registration、`0x1601..0x1603` BroadcastInfo、`0x1702` FringeCoverage、`0x2001/0x2101/0x2202/0x2204/0x2205` Concurrency/GPS/Capabilities/Orientation、`0xa000/0xa001` SendFile。 | **无（卫星专用）** | 返回 `QMI_ERR_NOT_SUPPORTED`（`CTL` 不宣告）。 |
| **`0xed`** | `MAVL1`<br>(`Mav L1 Service`) | 23G90 全提取二进制中**零引用** | 仅存在于 `libQMIParserDynamic` 枚举表中（工厂/射频 L1 工具专用）。 | **无** | 不宣告 / 返回 `QMI_ERR_NOT_SUPPORTED`。 |
| **`0x52`** | `MS`<br>(`QMI Media Service Extension`) | `libIPTelephony` (`QMIRTPCommandDriver`, `QMIRTPStackController`) | `0x003e` ServiceBind、`0x003f` ServiceInitialize (Req/Resp/Ind)、`0x0040` ServiceUninitialize IND、`0x0041` SessionInitialize、`0x0042` SessionUninitialize、`0x0043` SessionConfigure（TLV `0x01 ProfileId`, `0x02 LocalTransportIpAddr`, `0x03 ApnInfo`, `0x10..0x16` Local/Remote IP & Port / RTCP / SessionParams / CodecParams / AMR / EVS）、`0x0044` SessionSetStreamDirection (`0x02 MediaServiceDirection`)、`0x0047` SessionConfigureRtcpReports、`0x0048` SessionConfigureLinkMonitor、`0x0049` ServiceSubscribeNotifications、`0x004a` ServiceError IND、`0x004b` ServiceRtcpReports IND、`0x004c` SessionSendDTMF (`0x04 DTMFDuration`)、`0x004f` ServiceUninitializeAllSessions。 | **依赖 Q5 开关**<br>（默认 VoLTE RTP 依赖；切 AP AVC 栈后**零依赖**！） | **强烈建议采用 Q5 `UseAPMediaStack = true` 绕过 `MS 0x52`**，并在 `QMUX` 桥中不宣告 `0x52` 或返回 `QMI_ERR_NOT_SUPPORTED`。 |

> **补充说明（`MFSE 0x2c` / `COEX 0x22` / `WDA 0x1a` / `PDC 0x24`）**：
> - `ABM` 会调用 `MFSE (0x2c)` 的 `0x0800 EnableSyncEvent/SyncEvent`、`COEX (0x22)` 的 `0x0020..0x0059`（Wi-Fi/蓝牙共存）、`WDA (0x1a)` 的 `0x0020 SetDataFormat` / `0x002b SetQMAPSettings` / `0x002c GetQMAPSettings` / `0x002d SetDataPowerSaveConfig` / `0x0030`。其中 `WDA` 与 SM8750 MPSS 的 QMAP/IPA 参数对齐密切相关（见交付物 2）；`MFSE`/`COEX` 桥接层应拦截或按需过滤。
> - `PDC (0x24)` 在 23G90 `libCommCenterMCommandDrivers` 中仅保留 **`0x0027` (`ActivateConfig`, 十进制 39)** 用于 Dynamic RRC 切换（TLV `ConfigurationType`/`IndicationToken`/`ActivationType`/`SlotId`/`SubscriptionId`），常规中国运营商建网不强依赖，绝不可让 `CommCenter` 随意改写 SM8750 MPSS 的 MBN 配置（建议桥接层拦截并返回 `QMI_ERR_NOT_SUPPORTED` 保护原厂 MBN）。

---

## Q4：标准 QMI 服务上的苹果厂商扩展（防 SM8750 MPSS 拒包清单）

对 `libCommCenterMCommandDrivers.dylib`、`libBasebandCommandDriversQMI.dylib`、`libIPTelephony.dylib` 与 `libQMIParserDynamic.dylib` 的全量 `TlvWrapper` 虚表内联构包与 `validateMsgId` 扫描表明，23G90 在标准高通 QMI 服务上叠加了大量**苹果专属消息 ID**与**苹果专属 TLV**。SM8750 原厂 MPSS 收到未知 Msg ID 通常回 `QMI_ERR_NOT_SUPPORTED`，但收到**标准消息内夹带的未知 TLV（尤其 `>= 0x80` 或扩展结构体）时可能直接整包报错 `QMI_ERR_MALFORMED_MSG (0x0001)` 或 `QMI_ERR_INVALID_ARG (0x0030)`**，从而导致拨号、注网或建 PDP 失败。

### 4.1 必须由桥接层拦截的苹果扩展 Msg ID（标准服务上）

| 标准服务 | 苹果私有/扩展 Msg ID | 23G90 类/方法名 | 桥接层处置建议 |
| :--- | :--- | :--- | :--- |
| **`NAS (0x03)`** | `0x5556` `GetCellInfo`、`0x5557` `StatusHint/RegHints`、`0x555b` `SetFreqReportMode`、`0x555c`/`0x555d` `SetProvisioningMode`、`0x555e` `GetProvisioningMode`、`0x555f`/`0x5560` CellMonitor/NetList、`0x5561` `TriggerClosedSubscriberGroup`、`0x5566`/`0x5567` `PreferredPlmnList/CRC`、`0x5569` `SmartDataMode`、`0x556a` `Update5GStandaloneInfo`、`0x5572`/`0x5573`、`0x5574` `SetSatelliteSystemConfig`、`0x5576` `InMetroStatus`、`0x5577` `TurboMode`、`0x5578` `SetGPSVisibility`、`0x5579`/`0x557a`/`0x557c` SatelliteFgApp、`0x00eb`/`0x00ec` `DisableIccid`、`0x00e6` `SetImsProcType`、`0x010b` `UpdateVoNRState`、`0x1002` `GetE911Sub`、`0x1005..0x1008` `Start/StopImsRegistrationUacCheck` | `QMINetworkRegistrationDriver`, `QMICellMonitorCommandDriver`, `Mav20QMIDesenseCommandDriver`, `QMIBasebandSettingsDriver`, `QMINasClient`, `QMISipLogger` | **全部拦截，不透传给 MPSS**；返回 `QMI_ERR_NOT_SUPPORTED (0x005e)`（对 `0x00e6`/`0x556a`/`0x010b`/`0x555b` 等状态通报类也可直接回 `SUCCESS` 以减少日志噪声）。 |
| **`WDS (0x01)`** | `0x5556`/`0x5557` `SetPacketNotificationFilter`、`0x5558` `DropIPPackets`、`0x5559`/`0x5564` `SendPortLists`、`0x555a` `CdmaNai`、`0x555e` `DropIMSPackets`、`0x5560` `SetQuality`、`0x5561` `DadComplete IND`、`0x5562` `OffloadKeepalive`、`0x5563` `FDBackoffTime IND`、`0x5565` `VoIPAppInfo`、`0x5566..0x556b` `CellularDataStatus/PhsClients/Switching/CurrentDataSIM/NRSlice/TransportFilters`、`0x5570` `NotifyDataService`、`0x5571` `Congestion IND`、`0x5572` `WakeUpAp IND`、`0x00e1` `SetCriticalActivity`、`0x00b1` `UpdateVoLTEDataCallType`、`0x00c7` `ResetAndModifyProfileSettings`、`0x00cd` `DeleteAllProfiles`、`0x00e5..0x00e8`/`0x0128..0x0129` `ANBR*` | `QMIDataCommandDriver`, `QMIDataContextIPBase`, `QMIDormancyCommandDriver` | **`0x5556..0x5572` 全部拦截**（对 `0x5566`/`0x5568`/`0x5569`/`0x5570` 等状态通知回 `SUCCESS`，其余回 `QMI_ERR_NOT_SUPPORTED`）。**特别注意 `0x00c7` (`ResetAndModifyProfileSettings`)**：若 SM8750 MPSS 不支持或报错，需在桥接层降级翻译为标准 `WDS_MODIFY_PROFILE_SETTINGS (0x0028)`！**特别注意 `0x00cd` (`DeleteAllProfiles`)**：建议拦截回 `SUCCESS`，避免清空 SM8750 原厂默认 APN profile。 |
| **`UIM (0x0b)`** | `0x5558` `CardDebounceStatus IND`、`0x5559` `GetUnmappedCardStatus`、`0x555a` `UnmappedCardStatus IND`、`0x555b` `UnmappedReadTransparent`、`0x555c` `UnmappedReadRecord`、`0x555d` `UnmappedPinVerify`、`0x555e` `UnmappedAuthenticate`、`0x555f` `ConfigPhysicalSimForUnmappedOps`、`0x006e` `MapProvisioningSessionToSlot` | `QmiPartialActiveCommandDriver`, `QMIDataSubscriptionCommandDriver` | `0x5558..0x555f` 拦截回 `QMI_ERR_NOT_SUPPORTED`；`0x006e` 按 Q7 策略特殊处理（本地确认槽映射并按需触发 `0x0038`）。 |
| **`DSD (0x2a)`** | `0x5550` `ThroughputEstimateInfo`、`0x5552` `DynamicRRCReleaseVersion IND`、`0x5553` `UplinkHealth IND` | `QMIDataSystemDeterminationManager` | 拦截回 `QMI_ERR_NOT_SUPPORTED`。 |
| **`VOICE/VS (0x09)`** | `0x5562` `UpdateWifiCallStatus`、`0x00e2`/`0x00e3` `SelectCallRat`、`0x0064` `SRVCCCallConfig` | `EurekaCallCommandDriver` | `0x5562` 拦截回 `SUCCESS` 或 `NOT_SUPPORTED`；`0x00e2` 视 MPSS 支持情况拦截。 |

### 4.2 必须由桥接层剥离/清洗的厂商 TLV（出站 `AP → MPSS`）

从 `libCommCenterMCommandDrivers.dylib` 与 `libQMIParserDynamic.dylib` 的 `TlvWrapper` / `getTLV` 提取出以下确定性的苹果扩展 TLV：

1. **`NAS (0x03)` 出站 `>= 0x80` 厂商 TLV（必须剥离，防止 `NAS_SET_SYSTEM_SELECTION_PREFERENCE 0x0033` / `NAS_INDICATION_REGISTER 0x0003` 被 MPSS 拒绝）**：
   - `0xa0`: `EnableLTEUpdateReason` / `LinkQualityIndicator`
   - `0xa1`: `TDSCDMARscpDelta`
   - `0xa2`: `EquivalentCountryCodeList` / `TDSCDMAEcioDelta`
   - `0xa3`: `C2K1XHints`
   - `0xa4`: `C2KEVDOHints` / `EnableNrUpdateReason`
   - `0xa6`: `NrRoamingConfig`
   - `0xaf`: `GSMHints`
   - `0xb0`: `UMTSHints` / `FrequencyRegistering` / `FrequencyReporting`
   - `0xb2`: `TDSHints`
   - `0xc0`: `NetworkTimeCachePeriod`
   - `0xd1`: `LTEHints_V3`
   - `0xe0`: `NRHints`
2. **`WDS (0x01)` 出站 `>= 0x80` 厂商 TLV（必须按白名单剥离，防止 `WDS_START_NETWORK_INTERFACE 0x0020` / `WDS_CREATE_PROFILE 0x0027` / `WDS_MODIFY_PROFILE 0x0028` / `WDS_SET_LTE_ATTACH_PDN_LIST 0x0093` 失败）**：
   - `0x90`: `Append`（LTE Attach APN 列表扩展标志）
   - `0x91`: `AttachProfileAction`
   - `0x9b`: `Profile3GPP2_UserName`、`0x9c`: `Profile3GPP2_Password`、`0xa1`: `Profile3GPP2_ApnName`、`0xa2`: `Profile3GPP2_PdpType`、`0xaa`: `Profile3GPP2_InactivityTimer`、`0xae`: `Profile3GPP2_PDNUserName`、`0xaf`: `Profile3GPP2_PDNPassword`、`0xbd`: `Profile3GPP2_OperatorReservedPcoId`（3GPP2 标准域外，中国卡不使用）
   - `0xc1`: `RequestedBitrateBps`
   - `0xd0`: `HandOverIPv6Prefix`
   - **`0xdd`**: `ApnType` / `ApnTypeMask`（高频出现在 Apple Profile 配置中，高通原厂 MPSS 常拒收 `0xdd`，**必剥离**！）
3. **标准服务上的苹果扩展低号 TLV（入站可忽略，出站需检查）**：
   - `UIM`: `HardwareSlotTypes`、`ExtendedCardInfoList`、`VinylSupport`、`VinylSupportLegacy`、`IsMomentaryPowerDown`、`PendingAuthorization`、`SupportedVoltageClassList`（均为入站可选解析 TLV，MPSS 响应中不带它们完全安全，`EURSimCommandDriver` 通过 `boost::optional` 优雅兼容）。
   - `WDS`: `AttachParams*`、`CarrierIPv6`、`SnssaiPdnInfo`、`TdApnTypeMask`（均为入站可选 TLV）。
   - `WDS BindMuxDataPort (0x00a2)` & `BindDataPort (0x0089)`：出站时须**重写** `ep_type = HSUSB/EMBEDDED (0x02 或 IPA 实际值)`、`iface_id`（SM8750 IPA 物理/嵌入式端点 ID）与 `mux_id`（`QMAP mux_id = 1..4` 对应 `pdp_ip0..3`），防止 CommCenter 发来苹果 MHI PCIe 的 `ep_type=PCIE (0x05)` 导致 MPSS 绑定到不存在的 PCIe 端口！

---

## Q5：IMS 归属判定与中国四大运营商 Carrier Bundle 实测配置

### 5.1 23G90 IMS 架构定案：AP 全控信令 + 可选 AP 全控 RTP 媒体

反汇编 `libIPTelephony.dylib`（Bambi IMS 引擎）得出决定性结论：

1. **控制面（SIP / IPsec / SDP / XCAP / AKA 鉴权）——100% 在 AP 侧**：
   - `libIPTelephony.dylib` 完整实现 `SipStack`、`SipTransportLayer`、IKE/IPsec ChildSA 集成（`CommCenter` 负责在 `pdp_ip` IMS 网卡上建立 IPsec 策略，日志 `#I %s: All Conditions met, install ChildSA Policies, and configure pdp_ip%d`）、`SDPModel`、`SDPSession`、`XcapClient` 与 `BambiCall`。
   - **`MAVIMS (0xe6)` 并非基带 IMS 协议栈**：整个 `libIPTelephony.dylib` 中只有 `QMISipLogger`（VA `0x20dc3f5d0`）使用 `MAVIMS 0xe6`，且仅调用一条 `0x0001 SendSipPacketInfo` 上报通话状态给基带。

2. **媒体面（RTP / RTCP / 编解码 / 语音流）——内置双栈切换开关**：
   - `RTPManager`（`0x20df03d8c`）内部管理 3 种 `RTPStackController` 子类：
     - `QMIRTPStackController`（`kRTPStackTypeBaseband = 2`，通过 `QMIRTPCommandDriver` 走 QMI **`MS 0x52`** + **`AUDIO 0xe1`** 将 RTP 卸载至 Mav25 基带）；
     - **`AVCRTPStackController`**（`kRTPStackTypeAVC = 1`，通过 `/System/Library/PrivateFrameworks/AVConference.framework/AVConference` 的 `AVCAudioStream` / `AVCTextStream` 在 **AP 侧完成全部 RTP/RTCP 收发与 AMR-WB/EVS 编解码**，并直连 iOS CoreAudio 音频管线）；
     - `IBIRTPStackController`（Intel/IBI 历史残留）。
   - 反汇编唯一决策点 **`IPTelephonyManager::_initialize`**（VA `0x20dd91484..0x20dd914dc`）：
     ```asm
     20dd91484: ldr  w8, [x23, #0x140]        ; StackConfig 标志：0 则直走 w8=1 (AVC)
     20dd91488: cbz  w8, 0x20dd914c4
     20dd9148c: adrp x1, 0x20df40e00          ; 字符串 "IEEE-802" (Wi-Fi Calling)
     20dd9149c: bl   std::string::find        ; 在 accessType 中查找 "IEEE-802"
     20dd914a4: mov  w8, #0x1
     20dd914a8: cinc w8, w8, eq               ; 蜂窝网(未命中) -> w8=2 (Baseband); Wi-Fi -> w8=1 (AVC)
     20dd914b0: b.ne 0x20dd914cc              ; 若已是 Wi-Fi (AVC) 跳过 Prefs 检查
     20dd914b4: bl   SipStack::prefs()
     20dd914bc: bl   ImsPrefs::UseAPMediaStack() ; 0x20db56af4 -> 读键名 "UseAPMediaStack"
     20dd914c0: cbz  w0, 0x20dd914cc          ; false -> 维持 w8=2 (QMIRTP / MS 0x52)
     20dd914c4: mov  w8, #0x1                 ; true  -> 强制切换 w8=1 (kRTPStackTypeAVC)!!
     ```
   - `ImsPrefs::UseAPMediaStack()`（VA `0x20db56af4`）通过 `ImsPrefs::boolValue("UseAPMediaStack")`（VA `0x20db488f0`）从当前运营商的 `IMSConfig` 字典（`ImsPrefsManager::getCorrectSectionDictionary` + `ImsPrefsManager::defaultBoolValue`）读取布尔值。同时导出符号 `_kIMSPreferredMediaStackKey` = `"kPreferredMediaStackKey"`、`_kIMSPreferredMediaStackBaseband` = `"kPreferredMediaStackBaseband"`、`_kIMSPreferredMediaStackAP` = `"kPreferredMediaStackAP"`。
   - 当 `RTPStackType == 1 (kRTPStackTypeAVC)` 时，反汇编 `AVCRTPStackController`（VA `0x20ddb0b94..0x20ddb4efc`）证实它**完全不调用任何 `MS (0x52)` 消息**，仅可选发送一条 `AUDIO (0xe1) 0x0038 NotifyIpVersion`（由桥接层直接回 `SUCCESS` 即可）。
   - **对 M7 的战略价值**：在 SM8750 移植中，无需逆向或桥接高通 MPSS 根本不支持的苹果私有 `MS 0x52` 基带 RTP 卸载，也无需把基带语音链路硬塞进 ADSP Voice-Modem 拓扑——**开启 `UseAPMediaStack = true` 即可在蜂窝网 VoLTE/VoNR 上直接复用 Apple 原生全功能 AP 侧 `AVConference` RTP + CoreAudio 音频栈！**

### 5.2 23G90 Rootfs 中国四大运营商 Carrier Bundle 实测配置

直接从 23G90 `rootfs`（`094-95416-090.dmg`）解包四大国产运营商 Bundle 及 `V53AP`（`iPhone18,1` / `Mav25`）专属覆盖文件 `overrides_V53_V54_V57.plist`：

| 维度 | 中国移动 `CMCC_cn.bundle` | 中国联通 `Unicom_cn.bundle` | 中国电信 `ChinaTelecom_USIM_cn.bundle` | 中国广电 `CBN_cn.bundle` |
| :--- | :--- | :--- | :--- | :--- |
| **PLMN / 匹配** | `46000 / 46002 / 46007 / 46008` | `46001 / 46009` | `46011`（及 `20404_ID-898611`） | `46015` |
| **VoLTE / IMS 能力** | `SupportsImsCapability = True`<br>`ShowVolteSwitch = False`（默认强开） | `SupportsImsCapability = True` | `SupportsImsCapability = True`<br>`V53` 覆盖 `_Exclude: ['3GPP2']`（纯 LTE/NR） | `SupportsImsCapability = True` |
| **VoNR / 5G SA** | `SupportsVoNR = True`<br>`ShowVoNRSwitch = False`<br>`Enable5GAutoByDefault = True`<br>`Enable5GStandaloneByDefault = True` | `SupportsVoNR = True`<br>`EnableVoNRByDefault = True` | `SupportsVoNR = True` | `SupportsVoNR = True`<br>`ShowVoNRSwitch = True`<br>`EnableVoNRByDefault = True`<br>`RedialOverLteIfEpsFallbackCallFailed = True` |
| **SMS 域** | IMS + NAS | `SMS.SupportedDomains.NR = True` + IMS | IMS + NAS | `SMS.SupportedDomains.NR = True` + IMS |
| **核心 APNs** | `cmnet`, `cmwap`, `ims` (`type-mask = 131072`) | `3gnet`, `3gwap`, `ims`（`WaitForBringUpComplete = True`, `AllowedProtocolMask = 2` IPv6） | `CTNET`, `CTWAP`, `ims`, `sos` | `cbnet`, `IMS` |
| **AP `IMSConfig` 关键参数** | `UseIPSec = True`, `InviteResponseTimeout = 6000`, `RequirePreconditionsWhenMandatory = False` | `UseIPSec = True`, `AllowedPdpTypeMask = 2`, `InactivityTimerRTPSeconds = 20` | `UseIPSec = True`, `DefaultAuthAlgorithm = 'AKAv1-MD5'`, `DefaultRemoteSipPort = 5060`, `ussdEnabled = True`, `UseFakeSAsForDeregistration = True` | `UseIPSec = True`, `PreferredAMRWBMode = '8'` |
| **默认媒体栈** | 未设 `UseAPMediaStack`（默认 `kRTPStackTypeBaseband`） | 未设（默认 Baseband） | 未设（默认 Baseband） | 未设（默认 Baseband） |

> **关键工程提示**：
> 1. 中国电信 `46011` 与广电 `46015` 在 23G90 下已完全无 2G/3G CS 回落（电信在 `V53_V54_V57` 显式排除了 `3GPP2`），**通话必须走 VoLTE/VoNR**；中国移动/联通在广域亦主要依赖 VoLTE/VoNR。
> 2. 联通 `ims` APN 声明 `AllowedProtocolMask = 2`（IPv6-only），要求 M4/M6 的 `pdp_ip` 数据面与 IPA v5.5 完整支持 IPv6（含 RA/SLAAC 或 WDS `GET_CURRENT_SETTINGS` IPv6 地址配置）。

---

## Q6：语音通话音频通道（`"Baseband Voice"`）机制与风险

逆向 23G90 `kc.macho`、`dyld_shared_cache_arm64e.31`（CoreAudio `HALS_IOEngine2.cpp`）、`rootfs` `/System/Library/Audio/Plug-Ins/HAL/BasebandVoice.driver`、`CommCenter` 及 `libCommCenterMCommandDrivers.dylib`，完整还原语音音频链路：

### 6.1 `"Baseband Voice"` 的双实现路径

1. **内核 I2S/PCM 路径（传统机型）**：
   - DeviceTree 节点 `audio-data,baseband-voice` 匹配内核驱动 `AppleBasebandVoiceAudio`（`kc.strings`: `<key>AppleBasebandVoice</key>` / `<string>AppleBasebandVoiceAudio</string>` / `<string>Baseband Voice</string>`），向 IOKit 注册 `IOAudio2` 设备，名称为 `"Baseband Voice"`；
   - CoreAudio 服务端（iOS 26 进程 `/usr/libexec/audiomxd`，原 `mediaserverd` 音频部分）的 `HALS_IOEngine2.cpp` 直接枚举该 `IOAudio2` 设备并将其纳入 HAL 音频图（与 `Speaker`/`Codec`/`AOP Audio-1` 并列）。
2. **用户态 PCIe AudioServerPlugIn 路径（Mav25 / iPhone 17 实机路径）**：
   - `/System/Library/Audio/Plug-Ins/HAL/BasebandVoice.driver`（Bundle ID `com.apple.WirelessIPC.audio.BasebandVoice`，工厂入口 `BV_Create` @ `0x14c8`）由 `audiomxd` 作为标准 CoreAudio HAL 插件加载；
   - 其 `Info.plist` 声明 `AudioServerPlugIn_IOKitUserClients = ["IOAppleConvergedIPCBBUserClient"]`，链接 `/usr/lib/libWirelessAudioIPC.dylib`（`waipc::PCIeAudioLink` + `waipc::timesync::BasebandService`）；
   - 初始化判定逻辑（`BasebandVoice` 二进制字符串实证）：
     - 先检查 `capabilities::pci::supportsPCIAudio()`（若不支持 → `"BVCanPublishBasebandVoice: NO (not supported)"`）；
     - 再通过 `IOServiceGetMatchingService(IOServiceNameMatching(...))` 检查内核是否已存在 I2S `"Baseband Voice"` 设备（若存在 → `"BVCanPublishBasebandVoice: NO (I2S device present)"`）；
     - 仅当支持 PCIe 音频且无内核 I2S 设备时才输出 `"BVCanPublishBasebandVoice: YES"` 并发布 HAL 设备 `"Baseband Voice"`。
3. **`CommCenter` 侧的音频角色**：
   - `CommCenter` **不直接打开 `"Baseband Voice"` 设备节点**；它包含 `AudioToolboxCallAudioService`（播本地提示音/DTMF）、`AVCBasebandAudioTap`（通话录音 tap），以及 `libCommCenterMCommandDrivers` 中的 `QMICallAudioDriver` / `QMIAudioCommandDriver` / `QMIAudioRoutingCommandDriver`（经 QMI `AUDIO 0xe1` 控制基带音量、静音、TTY、Vocoder 与 DTMF）。

### 6.2 缺失或静默代理是否阻塞通话？——重大避坑结论

- **若 `"Baseband Voice"` 完全不存在**：
  - 对 **M3–M6（数据、SIM、NAS、SMS）**：**完全不阻塞**；
  - 对 **VoLTE / VoNR 且启用 Q5 `UseAPMediaStack = true`（`AVCRTPStackController`）**：**不阻塞通话与语音！** 因为 `AVCAudioStream` 通过普通 AP CoreAudio 语音路由（`VoiceChat` 模式）直连系统麦克风/听筒/扬声器，不打开 `"Baseband Voice"`；
  - 对 **传统 CS 语音或基带 `QMIRTPStackController`**：`audiomxd` / `MediaExperience` 在路由切换至蜂窝语音场景时若找不到 `"Baseband Voice"` HAL 设备，会导致语音音频图建立失败（无声或异常挂断）。
- **致命陷阱（必须规避）**：
  - 如果系统保留了 `BasebandVoice.driver` 且 `supportsPCIAudio()` 为真，一旦有呼叫激活该 HAL 设备进入 `StartIO`，但内核没有真实的 `IOAppleConvergedIPCBBUserClient` PCIe 音频共享环与 `timesync` 锚点，插件会打印 **`"IO started but baseband audio seems inactive"`**，随后 `waipc::util::GroupErrorTimer` 超时触发 **`AudioSession_ErrorTimerExpiry` → `AudioSession_ResetModem`**，通过 `CTServerConnection` 强行复位基带导致掉网！
  - **对策**：① 在设备树或内核不暴露 `IOAppleConvergedIPCBBUserClient` 且禁用 `BasebandVoice.driver`（或发布一个静默虚拟 `IOAudio2` `"Baseband Voice"` 节点让插件打印 `NO (I2S device present)` 退出）；② M7 优先采用 Q5 的 `UseAPMediaStack = true` AP RTP 通路，绕开整个 PCIe/I2S 基带直通音频链路。

---

## Q7：UIM 预配（`DETECTED → READY`）与订阅绑定精确流程

### 7.1 23G90 `libCommCenterMCommandDrivers.dylib` 完整 UIM 消息清单

对 23G90 `libCommCenterMCommandDrivers.dylib` 所有 `qmi::Client` 回调与 `validateMsgId` 做穷举提取，共得 **22 条 UIM (`0x0b`) 消息**：

| 类型 | Msg ID | 名称 | 说明 |
| :--- | :---: | :--- | :--- |
| **标准读卡/鉴权** | `0x0020`, `0x0022`, `0x0024` | `ReadTransparent`, `WriteTransparent`, `GetFileAttributes` | SIM EF 文件读写与属性查询（注：`ReadRecord 0x0021` 由 `EURSimCommandDriver::readRecordInFile` 发出） |
| **PIN 管理** | `0x0025`, `0x0026`, `0x0027`, `0x0028` | `SetPinProtection`, `VerifyPin`, `UnblockPin`, `ChangePin` | PIN1/PUK 操作 |
| **卡状态与刷新** | `0x002f`, `0x0032`, `0x0033` | `GetCardStatus`, `CardStatusChange IND`, `Refresh IND` | 由 `subscriber::EURSimCommandDriver` 管理，兼容传统 `CardStatus` 与 `ExtendedCardStatus` |
| **鉴权与 APDU** | `0x0034`, `0x003b`, `0x003f` | `Authenticate`, `SendAPDU`, `LogicalChannel` | AKA / USIM 鉴权与逻辑通道 |
| **槽位/会话映射** | **`0x006e`** | **`MapProvisioningSessionToSlot`** | 仅由 `QMIDataSubscriptionCommandDriver::handleConfigureSubscription_sync`（VA `0x23e269140`）发出 |
| **苹果私有扩展** | `0x5558..0x555f` | `CardDebounceStatus`, `GetUnmappedCardStatus`, `Unmapped*`, `ConfigPhysicalSimForUnmappedOps` | 未映射物理卡预读优化，标准 MPSS 无此消息 |

### 7.2 关键实证：`CommCenter` **不会**主动发 `UIM 0x0038` 或 `0x0046`！

1. **零出现证明**：在整个 23G90 `libCommCenterMCommandDrivers.dylib`、`libBasebandCommandDriversQMI.dylib` 与 `libQMIParserDynamic.dylib` 中：
   - **`UIM_CHANGE_PROVISIONING_SESSION (0x0038)` 完全不存在**！（注：`QMIDataSubscriptionCommandDriver::handleDataSubscriptionRegistered_sync` @ `0x23e268a3c` 中构造的 `0x0038` 经反汇编核验实为 **`DSD 0x0038`** 注册回调 `dsd::CurrentDataSubscription`，而非 UIM `0x0038`。）
   - **`UIM_SWITCH_SLOT (0x0046)` 完全不存在**！
2. **苹果 Mav25 与高通原厂 SM8750 MPSS 的根本差异**：
   - 苹果 Mav25 固件在多卡管理中由 AP 发送 `UIM 0x006e (MapProvisioningSessionToSlot)` 建立逻辑槽位与预配会话映射，随后由基带固件内部完成 USIM 应用激活进入 `READY`；
   - 而高通 SM8750 原厂 MPSS（未经过 Android `qcrild` 下发指令时）开机后物理 SIM 应用默认停留在 **`APP_STATE = DETECTED (2)`** 且 `gw_primary_index = 0xFFFF`，若无人发送标准 **`UIM_CHANGE_PROVISIONING_SESSION (0x0038)`**（`session_type = 0 GW_PRIMARY`, `activate = 1`, `slot = 1`, `aid = USIM AID`），卡永远不会自动跳到 `READY (7)`，进而导致 `NAS` 永远无法驻网、`DMS` 无法取 IMSI。
3. **跨服务订阅绑定（`BIND_SUBSCRIPTION`）**：
   - 当 UIM 就绪后，23G90 `CommCenter` 各驱动会主动对单/双卡实例发送：
     - `NAS_BIND_SUBSCRIPTION (0x0045)`（`QMINetworkRegistrationDriver`, `QMICellMonitorCommandDriver`, `QMINetworkListCommandDriver`, `Mav20SignalStrengthCommandDriver`, `QMINasClient`）
     - `DMS_BIND_SUBSCRIPTION (0x0054)`（`QMIDMSCommandDriver`）
     - `VS_BIND_SUBSCRIPTION (0x0044)`（`EurekaCallCommandDriver`, `QMISuppServicesCommandDriver`）
     - `WMS_BIND_SUBSCRIPTION (0x004c)`（`QMISMSCommandDriver`）
     - `PBM_BIND_SUBSCRIPTION (0x001a)`（`QMIPhonebookCommandDriver`）
   - 这些均为高通标准 QMI 消息，SM8750 原厂 MPSS 原生支持，桥接层只需确保订阅类型值（`PRIMARY = 0x00`）正确透传。
4. **对 M2 / M3 的强制工程要求**：
   - 必须在内核 M2（受 `bb_uim_prov=1` 安全开关控制，且严格校验：USIM + `DETECTED` + 未分配预配索引 + 非 PIN 锁状态）或 M3 `QMUX` 桥中（拦截 `UIM 0x006e` 或在 MPSS `ONLINE` 且收到 `DETECTED` 卡状态时）**主动发送标准 `UIM_CHANGE_PROVISIONING_SESSION (0x0038)`**，绝不可等待 `CommCenter` 自行推进 `DETECTED → READY`。

---

## Q8：数据面 `ApplePDPHelper` / `AppleIPAppender` 21 选择子全表与 `ifnet` 判定

### 8.1 `ApplePDPHelperInterface::probeVariant()` —— 绕过 Skywalk/ACDP 的官方开关

反汇编 `ApplePDPHelper`（`/System/Library/PrivateFrameworks/ApplePDPHelper.framework/ApplePDPHelper`）中的 `ApplePDPHelperInterface::create()`（VA `0x247c5ad30`）与 `probeVariantEv_block_invoke`（VA `0x247c5bfd4`）：

- `probeVariant()` 读取 `0x2794f6eb0` 处的 **5 项 IOKit 服务名表**并依次调用 `isServicePresent(name)`：

  | 索引 | 字符串 VA | IORegistry 服务类名 | 映射 `variant` |
  | :---: | :--- | :--- | :---: |
  | `[0]` | `0x247c5da22` | `AppleBasebandPCIPDPManager` | `0`（Legacy `AppleIPAppender`） |
  | `[1]` | `0x247c5da3d` | `AppleConvergedIPCPDPManager` | `0`（Legacy `AppleIPAppender`） |
  | `[2]` | `0x247c5da59` | `AppleBasebandPCIMAVPDPManager` | `0`（Legacy `AppleIPAppender`） |
  | `[3]` | `0x247c5da77` | `AppleBasebandPCIICEPDPManager` | `0`（Legacy `AppleIPAppender`） |
  | `[4]` | `0x247c5da95` | `AirshipDaleBasebandDataPlane` | `0`（Legacy `AppleIPAppender`） |
  | *(均未命中)* | — | *(默认分支 `0x247c5c084: mov w8, #1`)* | `1`（新版 `AppleCellularDataPlane` / ACDP） |

- 在 `ApplePDPHelperInterface::create()`（`0x247c5ad5c`）：
  - 若 `variant == 1`：实例化 **`AppleCellularDataPlaneHelperInterface`**（376 B），依赖 `libIOACIPCBB.dylib`、`IOACIPCNetCfgClass`、Skywalk 内核/用户管道及复杂多队列 ring 管理；
  - 若 **`variant == 0`**：实例化 **`ApplePDPHelperInterface`**（136 B），调用 `init()`（VA `0x247c5aba0`）打开 **`IOServiceMatching("AppleIPAppender")`**（连接类型 `type = 0`）并注册 `IOGeneralInterest` 通知！且该基类的 `ipcContextConfig()`（`0x247c5bd14`）直接返回 `0`、`ipcConfigSet()`（`0x247c5bd1c`）直接返回 `1`、`ipcInterfaceConfig()`（`0x247c5bd24`）纯用户态内存计算 bearer/pipe ID 返回 `1`，**零 Skywalk/ACDP 依赖**！
- 同时在 `kc.macho` 中验证 `AppleIPAppender` 内核驱动同时存在 `setIONetworkInterfaceGated` 与 `setSkywalkInterfaceGated`（以及 `AppleIPAppender::%s: ifnet_set_link_quality returned: %d`、`pdp_ip%1u`），**确证传统 BSD `ifnet` `pdp_ip0..3` 完全足以支撑 23G90 `CommCenter` 上网**！

### 8.2 `AppleIPAppenderUserClient` 全部 21 个选择子（`0..20`）精确对照表

对照 `AppleIPAppender` kext 分发表（`0xfffffe0007f4f1e0`，`IOExternalMethodDispatch2022` 40B stride）与 23G90 `ApplePDPHelperInterface` 全部方法（`0x247c54a44` 及 `0x247c5b174..0x247c5bd10`）反汇编，得出 **100% 精确的一一映射**：

| Selector | `ApplePDPHelperInterface` 方法名 | 调用形态 | 入口 VA | M4/M6 最小实现语义 |
| :---: | :--- | :--- | :--- | :--- |
| **`0`** | `addFlow(AppleIPAppenderTrafficClass, uint32_t)` | Struct (`callStructMethod`) | `0x247c5b1e4` | 记录/忽略 QoS 流分类与流 ID，返回 `kIOReturnSuccess` |
| **`1`** | `removeFlow(AppleIPAppenderTrafficClass)` | Scalar (`callScalarMethod`) | `0x247c5b224` | 移除流映射，返回 `kIOReturnSuccess` |
| **`2`** | `getFlow(AppleIPAppenderTrafficClass, uint32_t*)` | Scalar (`callScalarMethod`) | `0x247c5b268` | 返回流 ID（默认 0）与 `kIOReturnSuccess` |
| **`3`** | `enable(bool, bool*)` | Scalar (`callScalarMethod`) | `0x247c5b174` | 开启/关闭 IPAppender 数据面，回写实际状态 `*outEnabled = enable` |
| **`4`** | `setDormancyInterval(uint32_t, uint32_t)` | Struct (`callStructMethod`) | `0x247c5b350` | 记录休眠检测间隔，返回 `kIOReturnSuccess` |
| **`5`** | `getDormancyTime(uint32_t*)` | Scalar (`callScalarMethod`) | `0x247c5b390` | 返回上次活动时间（0），返回 `kIOReturnSuccess` |
| **`6`** | `getTimeAdjustment(mach_timespec*)` | Struct (`callStructMethod`) | `0x247c5b3f0` | 返回 `{0, 0}` 时间偏移与 `kIOReturnSuccess` |
| **`7`** | `getStatus(AppleIPAppenderStatus_t*)` | Struct (`callStructMethod`) | `0x247c5b434` | 返回当前启用/休眠状态结构体（清零 + enabled 位）与 `kIOReturnSuccess` |
| **`8`** | `setLinkQualityMetric(int)` | Scalar (`callScalarMethod`) | `0x247c5b478` | 可选调用 `ifnet_set_link_quality()` 透传至 `pdp_ip*`，返回 `kIOReturnSuccess` |
| **`9`** | `restartDormancyCheck()` | Struct (`callStructMethod`, 0/0) | `0x247c54a44` | 重置休眠计时器，返回 `kIOReturnSuccess` |
| **`10`** | `copyWakeBuffer(uint8_t*, size_t, size_t*, uint64_t*)` | Mixed (`callMethod`) | `0x247c5b4e8` | 无唤醒包时返回长度 0 与 `kIOReturnSuccess` |
| **`11`** | `reportLinkThroughput(AppleIPAppenderThroughput_t*)` | Struct (`callStructMethod`) | `0x247c5b4bc` | 接受/忽略吞吐量上报，返回 `kIOReturnSuccess` |
| **`12`** | `getOpenPortsExt(uint32_t, uint32_t, uint16_t*, uint32_t, size_t*)` | Mixed (`callMethod`) | `0x247c5b5f8` | 返回 0 个活跃端口（防休眠过滤异常）与 `kIOReturnSuccess` |
| **`13`** | `enableLowPowerPDPThrottle(bool)` | Scalar (`callScalarMethod`) | `0x247c5b7bc` | 接受并忽略低功耗限流开关，返回 `kIOReturnSuccess` |
| **`14`** | `activateLowPowerPDPThrottle(bool)` | Scalar (`callScalarMethod`) | `0x247c5b800` | 接受并忽略限流激活，返回 `kIOReturnSuccess` |
| **`15`** | `getNumLowPowerPDPThrottleStats(AppleIPAppenderPDPThrottleStats_t*)` | Struct (`callStructMethod`) | `0x247c5b844` | 输出清零统计结构体，返回 `kIOReturnSuccess` |
| **`16`** | `blockPDPTraffic(uint32_t pdpIdx, bool block)` | Scalar (`callScalarMethod`) | `0x247c5b888` | 可按 `pdpIdx` 置位软件阻断标志（或在 TX/RX 丢包），返回 `kIOReturnSuccess` |
| **`17`** | `enableMetadataTrailer(bool, bool*)` | Scalar (`callScalarMethod`) | `0x247c5b2e0` | 回写 `*out = false`（关闭苹果私有元数据尾），返回 `kIOReturnSuccess` |
| **`18`** | `getKeepaliveOffloadFrames(uint32_t, AppleIPAppenderKeepaliveOffloadFrame_t*, uint32_t*)` | Mixed (`callMethod`) | `0x247c5b8fc` | 返回 0 帧与 `kIOReturnSuccess` |
| **`19`** | `notifyDedicatedBearer(AppleIPAppenderBearerEnablementInput_t*, Output_t*)` | Struct (`callStructMethod`) | `0x247c5bc30` | 清零输出结构并返回 `kIOReturnSuccess`（M7 VoLTE 专用承载再按需关联 QMAP） |
| **`20`** | `registerFilterRuleCallBack(...)` | Async Scalar (`callAsyncScalarMethod`) | `0x247c5ba10` | 保存/忽略异步通知引用，返回 `kIOReturnSuccess`（不主动推送规则即可） |

### 8.3 `pdp_ip0..3` `ifnet` 必需属性、标志与 ioctl 核对清单

结合 23G90 `CommCenter`、`ApplePDPHelper` 与 `AppleIPAppender` 逆向证据，内核注册 `pdp_ip0..3`（推荐至少预创建 `pdp_ip0` 主数据与 `pdp_ip1` IMS，最多 4 个 `pdp_ip0..3`）须满足：

1. **命名与接口类型**：
   - `if_name = "pdp_ip"`, `if_unit = 0..3`（`pdp_ip%u`）；
   - `if_type = IFT_CELLULAR (0xff)`，**`if_family = IFNET_FAMILY_CELLULAR`**（XNU `net/kpi_interface.h`），`if_hdrlen = 0`（Raw-IP，无以太网头，直接承载 IPv4/IPv6 包，与 IPA v5.5 QMAP Raw-IP 模式天然一致）；
   - 默认 MTU `1500`（并响应 `SIOCSIFMTU` 接受运营商下发值如 `1400`/`1428`/`1280`，见日志 `handleDataContextDidGetMTU[%s]: adjusted mtu=%u`）。
2. **必需 `if_flags` / `if_eflags`**：
   - `IFF_POINTOPOINT | IFF_MULTICAST | IFF_NOARP | IFF_UP | IFF_RUNNING`（`IFF_BROADCAST` 不置位）；
   - `IFEF_NOAUTOIPV6LL` 视情况处理，但 **必须支持 IPv6 协议栈挂接**（联通/移动/电信/广电 IMS 与 5G SA 广泛采用 IPv6 或 IPv4v6 双栈）；
   - 注册到 XNU `ifnet` 后自动通过 `configd` 同步进 `SCDynamicStore` 的 `kSCPropNetInterfaces`（`ApplePDPHelper` 亦订阅 `SCDynamicStoreKeyCreateNetworkInterface` 监听 `pdp_ip%u` 出现）。
3. **关键 `ioctl` 处理**：
   - 标准 `SIOCSIFFLAGS`、`SIOCSIFMTU`、`SIOCSIFADDR` / `SIOCAIFADDR_IN6` / `SIOCDIFADDR_IN6`、`SIOCADDMULTI` / `SIOCDELMULTI`；
   - **`SIOCSIFCONGESTEDLINK`**（`CommCenter` 显式调用，见日志 `#I congested: ioctl SIOCSIFCONGESTEDLINK succeeded` — 返回 `0` 即可）；
   - 若收到未识别的蜂窝私有 ioctl，返回 `EOPNOTSUPP` 而非致命错误，避免触发 `resetDataContext`。
4. **权限与 IORegistry 节点**：
   - 23G90 `CommCenter` 具备 entitlement `com.apple.driver.AppleIPAppender.user-access`；虚拟 `AppleIPAppenderUserClient` 不必强检额外私有 entitlement，仅需允许 `CommCenter`（root / mobile 权限）打开 `type = 0`；
   - **切记同时发布 `AppleBasebandPCIMAVPDPManager` 占位 IOService**，以确保 `ApplePDPHelperInterface::probeVariant()` 命中 `variant = 0` 进入 21 选择子 `AppleIPAppender` 模式而非 ACDP 模式！

---

## 附录：23G90 逆向产物索引（`xiaoxin` 只读路径）

- 工作目录：`/root/hakios-nx789j-bb/re/`（仅读存证，未污染 `/root/hakios-nx789j`）
- 核心提取二进制：`/root/hakios-nx789j-bb/re/extracted/{CommCenter,libCommCenterMCommandDrivers.dylib,libBasebandCommandDriversQMI.dylib,libIPTelephony.dylib,libBBUpdaterDynamic.dylib,libBasebandManager.dylib,libTelephonyCapabilities.dylib,libTelephonyBasebandDynamic.dylib,libPCITransport.dylib,libIOABP.dylib,libQMIParserDynamic.dylib,ApplePDPHelper,BasebandVoice_bin,BasebandVoice_Info.plist}`
- 参照内核缓存：`/root/bb-research/ios/{kc.macho,kc.strings,kexts/*}`
