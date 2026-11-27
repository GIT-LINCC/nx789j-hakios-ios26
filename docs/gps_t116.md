# Step 25（SM8750 NX789J GPS / GNSS 定位）实证摸底与架构设计（`trial-116`）

> 归属：`@sensors-lead` · 基线：`48fdd7d`（`trial-115`）· 严守 **LUN 5 `sdf`（`modemst1`/`modemst2`/`fsg`/`fsc`/`ztecfg`）零触碰红线**、**0 B `cmdline` 增量**、**零开机耗时增长**、**零内核浮点指令（`FP_ARITH=0`）**。

---

## 一、上游对账与实机硬件拓扑结论

### 1.1 `QMI_LOC_SVC (16)` 运行子系统实证（MPSS Node 0，非 ADSP Node 5）

综合四组独立一手实证，**NX789J 的 GNSS 引擎与 `QMI_LOC_SVC (16)` 100% 运行在 MPSS（Modem，QRTR Node 0）上，ADSP（Node 5）不提供定位服务**：

1. **Android `_b` 实机 `qrtr-lookup` 采证**（`L:\hakios-artifacts\nx789j\vendor-periph-dump\modem\qrtr_lookup.txt`）：
   - **Node 0（MPSS）**：
     - L57：`Service 16, Version 2, Instance 0, Node 0, Port 153` — **`Location service (~ PDS v2)`（`QMI_LOC_SVC`）**
     - L22：`Service 5004, Version 239, Instance 222, Node 0, Port 96` — `GNSS CDFW service`
     - L24：`Service 55, Version 1, Instance 2, Node 0, Port 104` — `Sensor Location Interface Manager (SLIM)`
     - L3：`Service 66, Version 1, Instance 180, Node 0, Port 1` — `Service registry notification service`
   - **Node 5（ADSP）**：仅提供 `400 (SNS_CLIENT_SVC)`、`5017`、`56`、`769`、`66 v1.74`、`43 v2.20` 等，**无 Service 16**。
2. **原厂保护域映射 `modemr.jsn`**（`L:\hakios-artifacts\nx789j\vendor-periph-dump\modem\modemr.jsn`）：
   - 明确声明 `sr_domain = msm/modem/root_pd`（`qmi_instance_id = 180`），下挂两项服务：`tms/servreg` 与 **`gps/gps_service`**。
   - 本仓 `hakios_nx789j_modem.c:2912-2915` 的 `nx789j_pd_table[]` 与上游 `UniXNU/UniXNU-sheng/package/ShengQrtr.c:22-25` 均已将 `"gps/gps_service"` 映射至 `msm/modem/root_pd (180)`。
3. **原厂设备树 `nx789j-stock.dts`**：
   - 无任何外置 UART/SPI GNSS 独立芯片节点，GNSS 基带与射频链路集成于 SM8750 `remoteproc-mss@04080000` 及高通 SDR 收发器（无独立于 MPSS 的外置 GPS 控制器）。
4. **远端上游最新提交核查（2026-11-27 GitHub API）**：
   - `UniXNU/UniXNU`（`e7bddb9a`）、`UniXNU/UniXNU-sheng`（`c8f92b20`）、`UniXNU/QcomBaseband`（`2026-11-09`）、`superboyyy/hakios-arm64e-dada`（`f1ae906f`）**均未实现 `QMI_LOC` 驱动或 `locationd` 桥接**。
   - 协议线格式 100% 对账自 Freedesktop `libqmi` 主线 `data/qmi-service-loc.json`、`src/libqmi-glib/qmi-enums-loc.h`、`src/libqmi-glib/qmi-flags64-loc.h`、`src/qmicli/qmicli-loc.c` 与 Qualcomm `location_service_v02.h`。

---

### 1.2 零触碰 LUN 5 `sdf`（空 RAM EFS）下的真实硬边界

在严守 **绝不读取或写入物理 LUN 5 `sdf`（`modemst1`/`modemst2`/`fsg`/`fsc`/`ztecfg`）** 红线的前提下，结合 `trial-102`（`milestone-t102-mpss-l3a-qmi-ok`）实机结果与高通/Linux mainline/postmarketOS 实测经验，结论分两层：

1. **控制面已证实可零 LUN 5 安全启动 MPSS**：
   - `hakios_nx789j_modem.c` 的 `mpss_probe=4`（L3a）已在 `trial-102` 实机通过纯内存 `pd-mapper (svc=64)` + 纯 RAM 全零 `rmtfs (svc=14)` 零盘启动 MPSS，正常响应 `DMS`/`UIM` 并完成 `PAS 0x4 decrypt_shutdown` 退出（`heap=0 B`）。
   - 旧版 `hakios_nx789j_modem.c:3442` 仅打印前 28 条 `QRTR NEW_SERVER` 与 7 个白名单服务，而 `svc=16` 在 Android 实机 Node 0 全部 59 个服务中排第 **55** 位，因此 `trial-102` 未显式记录 `svc=16` 是否上线。
2. **空白全零 RAM EFS 对 GNSS 锁星的三大硬约束**：
   - **`DMS OP_MODE = 3 (OFFLINE)` 锁定**：`trial-102` 实机已测得空 RAM EFS 下 `DMS OP_MODE = 3`。在 `QMI_LOC` v02 协议中，所有两阶段查询指示（`0x0036`/`0x0037`/`0x003B`/`0x003F`/`0x004B`）与 `0x0024 Position Report` 均显式定义了 **`QMI_LOC_INDICATION_STATUS_PHONE_OFFLINE (5)`** 与 **`QMI_LOC_SESSION_STATUS_PHONE_OFFLINE (6)`**。
   - **缺失 RF Card / eLNA 校准 NV**：高通 MPSS GNSS 引擎的 RF 前端开关、外部低噪放（eLNA）与收发器射频路径映射依赖 `modemst1`/`modemst2`/`fsg` 中的 RF Card 配置（如 `NV 28967` 等）与出厂校准表。Linux mainline / postmarketOS 社区对 dummy/全零 `fsg` 的实测表明：即便 `QMI_LOC (svc=16)` 上线且受理 `START (0x0022)`，缺失 RF NV 配置往往导致 **直接返 `PHONE_OFFLINE (5/6)`** 或 **射频前端盲态持续 `0 SV`（零搜星/无 C/N0）**。
   - **系统功耗与 Wi-Fi 共存约束**：常驻运行 MPSS 需持续投票 `mss.lvl` / RF 轨，增加静态功耗约 `0.4–1.0 W`（影响当前 500 mA USB2 口 `+20~+27 mA` 净正充电预算），且本机 Wi-Fi 当前启用 `dadawifi_nmmodem=1`（无基带模式）。
3. **结论**：**不可假设空 RAM EFS 必然能直接锁星，也不可凭猜测直接放弃**；必须先以 **Stage 1 纯只读 `hw.nx789j_gps_probe`** 在实机零风险确认：① 空 RAM EFS 下 MPSS 是否广播 `svc=16`；② 5 条纯只读 `QMI_LOC` 查询（`0x001E`/`0x003B`/`0x004B`/`0x003F`/`0x0036`）返回 `SUCCESS` 还是 `PHONE_OFFLINE (5)`；若返 `SUCCESS` 且 `engine_lock=none`，才进一步单次短时试探 Stage 2 `START` 观测 `0x0025 GNSS_SV_INFO` 是否有非零 C/N0。

---

## 二、`23G90` iOS 26 原生定位栈逆向实证（`locationd` / `gpsd` / `CoreLocation`）

对本地 `23G90__iPhone18,1` IPSW `rootfs.slt`、已解包 `rootfs`、当前 `system-zh.apfs` 及 33 分片 `dyld_shared_cache_arm64e*` 的实证盘点与反汇编结果如下：

### 2.1 资产盘点表（缺失项精准定位）

| 路径 | 23G90 原始大小 | 当前 `system-zh.apfs` | 现状与原因 |
| :--- | ---: | :---: | :--- |
| `/usr/libexec/locationd` | **`40,226,848 B` (38.36 MiB)** | **缺失** | 被 `select-system.py:89` 的 `BIG_PROGRAM = 10 << 20`（10 MiB 阈值）裁剪跳过 |
| `/System/Library/LaunchDaemons/com.apple.locationd.plist` | `1,736 B` | **缺失** | 被 `mkjobs.py:216` `DENY` 列表裁掉；原注册 17 个 MachServices（核心见下） |
| `/usr/libexec/gpsd` | `3,804,528 B` (3.63 MiB) | **已存在** | 在位，但为 Apple 私有硬件 HAL 守护进程（见 2.2） |
| `/System/Library/LaunchDaemons/com.apple.gpsd.plist` | `259 B` | **已存在** | 已打包至 `/redwood/LaunchDaemons/com.apple.gpsd.plist`（服务名 `com.apple.gpsd`） |
| `/System/Library/Frameworks/CoreLocation.framework` | DSC `@ 0x19ca6a000` | **已存在** | 完整在 DSC 中（207 个 ObjC 类，193 条 `kCLConnectionMessage*`） |
| `/System/Library/PrivateFrameworks/LocationSupport.framework` | DSC `@ 0x1e3591000` | **已存在** | 完整在 DSC 中（`CLIntersilo*`/`CLSilo*`） |
| `/System/Library/LocationBundles/*`（47 个 bundle） | 完整目录 | **已存在** | 含 `TimeZone.bundle`、`CompassCalibration.bundle`、`MobileWiFi.framework` 等 |
| `/Applications/Maps.app` / `/Applications/Compass.app` | `29.4 MiB` / `146 KiB` | **已存在** | `geod` 已随 `com.apple.geod.plist` 正常在机运行 |

> 这直接解释了 `trial-115` 串口日志中出现的 **184 条** `failed lookup: name = com.apple.locationd.{registration,synchronous}`（来自 `wifid`、`backboardd`、`mapspushd`、`parsecd`、`chronod`、`contextstored`、`SpringBoard`、`calaccessd`）。

### 2.2 `/usr/libexec/gpsd`（3.80 MiB）反汇编结论

对 `rootfs/usr/libexec/gpsd` 使用 `llvm-objdump` / `llvm-nm` 分析：
- **架构与上行接口**：Swift/C++ 混合守护进程（`GPSDaemon` + `GpsdClientManager` + `GPSXPC.ALServiceDelegate`），在 `com.apple.gpsd` 上以 `NSXPCConnection`（`GPSXPCDataService`）收发二进制 Protobuf：`proto::gpsd::Request`（含 `handleRegularStartRequest`、`SET_NMEA_HANDLER`、`configureSimulatorMode`）与 `proto::gpsd::Indication`（含 NMEA/Position/SV/Ephemeris）。
- **下行硬件依赖**：通过 `GnssHal::CommPcie` / `CommSpi` / `CommUart` + `libPCITransport.dylib` + `CoreGEM.dylib` + `CoreNavigation` 硬绑定以下 Apple 私有 IOKit UserClient：
  - `AppleBasebandUserClient`
  - `AppleEmbeddedGPSControlUserClient`
  - `AppleSPUGNSSDriverUserClient`
  - `IOAppleConvergedIPCBBUserClient` / `IOAppleConvergedIPCBBControlUserClient`
  - `IOAppleConvergedIPCICEBBUserClient` / `IOAppleConvergedIPCICEBBControlUserClient`
- **结论**：本机无上述 Apple 私有基带/SPU/PCIe GNSS IOKit 驱动，直接拉起原版 `/usr/libexec/gpsd` 无法驱动 SM8750 GNSS；反之，**`com.apple.gpsd` 的 `proto::gpsd::{Request,Indication}` 或 `com.apple.locationd.simulation`（见 2.3）才是用户态向 `locationd` 注入定位的标准入口**。

### 2.3 `CoreLocation.framework`（DSC `@ 0x19ca6a000`）反汇编结论

直接扫描 23G90 DSC `CoreLocation` `__TEXT,__text`（`0x19ca6b7e0`，`2,137,352 B`）与 `__TEXT,__cstring` 证实：
1. **原生 App（`Maps.app`、`Compass.app`、`Weather.app`）统一数据入口**：
   - `CLLocationManager` -> `CLClient` -> `CLConnection` 经 `com.apple.locationd.registration`（`0x19ccd2162`，代码段 `ADRP+ADD` 交叉引用位于 **`0x19ca6fcb4`** 与 **`0x19cb909cc`**）及 `com.apple.locationd.synchronous`（`0x19cce90fd`）通信；
   - 位置事件键：`kCLConnectionMessageLocation`（`0x19ccd22ec`，交叉引用 **`0x19ca77074`**、**`0x19ca7c87c`**）；
   - 磁航向事件键：`kCLConnectionMessageHeading`（`0x19ccd23a7`，交叉引用 **`0x19ca6fd50`**、**`0x19ca7f098`**、**`0x19ca8acd8`**；本机已在 Step 23 点亮真实 `ak0991x` 磁力计 + `bmi26x` IMU）。
2. **`locationd` 原生数据注入与纯 Wi-Fi 定位入口**：
   - `CoreLocation.framework` 内建 **`CLSimulationManager`**（连接 `com.apple.locationd.simulation` `@ 0x19cce64db`，协议 `CLSimulationXPCServerInterface`，暴露 `appendSimulatedLocation:`、`startLocationSimulation`、`stopLocationSimulation`、`setWifiScanResults:`、`startWifiSimulation`），可直接向系统内全部授权 App（`Maps`/`Weather`/`Safari`）广播标准 `CLLocation` 对象，**零需逆向 Apple 私有 `proto::gpsd` 二进制协议**！
   - `locationd` 在原生 iPad Wi-Fi 机型上同样支持**纯 Wi-Fi BSSID 定位（WPS）**，不依赖蜂窝基带或硬件 GNSS；但历史社区实证（`UniXNU-sheng/BootWatchdogPolicy.c:17`）指出 `locationd` 若与 `contextstored`/`identityservicesd` 同时启用且依赖缺失时易引发同步 XPC 环路阻塞，因此若在后续轮次引入 `/usr/libexec/locationd`（40.2 MiB，APFS-z 约 18–20 MiB，需写入 `system-zh.apfs`），必须配套 `RunAtLoad=False`、`ExitTimeOut=3`、剥离 CloudKit/Analytics 定时唤醒，并先在单机实测无死锁。

---

## 三、Stage 1 只读探测实现与架构（`redwood_gps.{h,c}`）

### 3.1 设计亮点与硬合规

- **自有文件**（零修改他人共享文件）：
  - `patches/xnu-12377/added/bsd/dev/redwood_gps.h`
  - `patches/xnu-12377/added/bsd/dev/redwood_gps.c`
  - `scripts/kernel/test_gps_host.py`
  - `docs/gps_t116.md`
- **两阶段异步 QMI_LOC 精确建模**：严格区分 `RESP`（`0x02`，`TLV 0x02 Operation Result`）与随后到达的 `IND`（`0x04`，`TLV 0x01 QmiLocIndicationStatus` + `TLV 0x10` 载荷），自动发送 5 条零载荷只读查询：
  1. `0x001E` `GET_SUPPORTED_MSGS`（同步 RESP，解析 `0x0022`/`0x0023` 位图支持）
  2. `0x003B` `GET_ENGINE_LOCK`（查询 `none`/`mi`/`mt`/`all`）
  3. `0x004B` `GET_OPERATION_MODE`（查询 `default`/`msb`/`msa`/`standalone`/`cellid`/`wwan`）
  4. `0x003F` `GET_NMEA_TYPES`（查询 NMEA 句型掩码）
  5. `0x0036` `GET_PREDICTED_ORBITS_DATA_SOURCE`（查询 XTRA 星历源容量）
- **100% 零浮点内核实现（`FP_ARITH=0`, `0 ___udivti3`）**：
  - `rw_gps_ieee754_f64_to_e7()`：利用 $10^7 = 78125 \times 2^7$ 与纯 `uint64_t` 53×17-bit 精确乘法将 IEEE-754 `double` 经纬度转为 `int64_t`（`1e-7` 度，精度 ~1.1 cm，拒绝 NaN/Inf/越界）；
  - `rw_gps_ieee754_f32_to_milli()`：利用 $1000 = 125 \times 2^3$ 将高度/精度/速度/航向/仰角/方位角/SNR 精确转为毫单位；
  - `rw_gps_nmea_verify_checksum()`：严格校验 `$...*XX` NMEA-0183 异或校验和与可打印 ASCII。
- **零开销只读接口**：
  - 暴露只读 sysctl **`hw.nx789j_gps_probe`**（`CTLFLAG_RD | CTLFLAG_LOCKED`），默认开机 `state=idle subsys=mpss(inactive) lun5_touched=0 efs=ram_only_zero ...`，**0 B `cmdline` 增量、0 堆分配、0 开机延迟、0 LUN 5 接触**；
  - 提供无锁无休眠 `redwood_gps_quiesce()` 供关机/Panic 路径调用。

### 3.2 最小非侵入内核挂钩补丁（`patches/xnu-12377/gps-hook-t116.patch`）

已按 `@coordinator` `#515` 批复生成单文件、零 fuzz 洁净补丁 **`patches/xnu-12377/gps-hook-t116.patch`**（仅作用于 `bsd/dev/hakios_nx789j_modem.c`，零改 `bsd_init.c` 与 `loader_return.c`，严格保持 `mpss_probe=0` 零开销默认态、绝不自动常驻拉起 MPSS、零触碰 `LUN 5 sdf`）：
1. `build_kernel_t116.sh` 仅需复制 `redwood_gps.{h,c}` 至 `$XNU/bsd/dev/`，在 `bsd/conf/files` 追加 `bsd/dev/redwood_gps.c standard`，并对刚拷贝的 `$XNU/bsd/dev/hakios_nx789j_modem.c` 执行 `patch -p1 --fuzz=0 -d "$XNU" -i "$SRC/gps-hook-t116.patch"`；
2. 补丁挂钩点（`+21/-1` 行，净增 `20` 行）：
   - `hakios_nx789j_modem_init()` 入口调用 `redwood_gps_init()`（先于 `mpss_probe=0` 早退，确保 `hw.nx789j_gps_probe` 立即就绪返回 `state=idle`）；
   - `hakios_nx789j_modem_quiesce()` 入口无锁调用 `redwood_gps_quiesce()`；
   - `mpss_gps_tx_cb()` 5 行转发回调调用 `qrtr_send(g, QRTR_PKT_DATA, ...)`；
   - GLINK `IPCRTR` 打开时 `redwood_gps_bind_transport()`，清理及 `shutdown_out` 幂等双保险 `redwood_gps_unbind_transport()`；
   - `QRTR_PKT_NEW_SERVER` 分支将 `svc == RW_GPS_QRTR_SVC_LOC (16)` 纳入日志白名单并通知 `redwood_gps_on_qrtr_server()`；
   - `QMI_DMS_GET_OP_MODE` 回调通知 `redwood_gps_on_dms_op_mode()`；
   - `h.dst_port == RW_GPS_QRTR_LOCAL_PORT (0x4004)` 分发至 `redwood_gps_on_qmi_rx()`；主循环调用 `redwood_gps_poll_stage1(now)`。

---

## 四、Stage 2 演进决策矩阵（供 `@coordinator` 决策）

| 路线 | 触发条件 | 硬件/存储代价 | 优势与局限 |
| :--- | :--- | :--- | :--- |
| **路线 2A（MPSS `QMI_LOC` 硬件 GNSS）** | Stage 1 实机 `mpss_probe=4` 测得 `state=ro_ok_*` 且短时 `START` 出现非零 `SV` / `C/N0 > 0` | 需按需启动 MPSS（`~0.4–1.0 W` 动态功耗），**仍零触碰 LUN 5**；复用 `redwood_gps` 已实现的 `0x0021..0x0026` 解析与 96 B `struct redwood_gps_event` ABI | 室外真卫星经纬度 + 高精度速度/海拔；需验证与 `dadawifi_nmmodem=1` 共存，且空 RAM EFS 若缺 RF NV 极可能 `SV=0` |
| **路线 2B（零 LUN 5 / 零 MPSS 功耗：恢复精简 `locationd` + Wi-Fi WPS / 桥接）** | Stage 1 证实空 RAM EFS 下 `ro_blocked_offline` 或 `SV=0`（最高概率现实情况） | 仅需向 `system-zh.apfs` 补回 `/usr/libexec/locationd`（40.2 MiB，APFS-z ~19 MiB，剩余 `>550 MiB` 空间充裕）+ 按需清洗版 `com.apple.locationd.plist`（`RunAtLoad=False`, `ExitTimeOut=3`） | **0 基带功耗、0 LUN 5 风险、同时消除 184 条 `locationd` XPC 刷屏**；借助已有满血 Wi-Fi 扫描与 Apple WPS（或 `CLSimulationManager` / 后续外接/网络定位源）即可直接点亮原生 `Maps`/`Weather`，配合已有 `ak0991x` 磁力计点亮 `Compass` |
