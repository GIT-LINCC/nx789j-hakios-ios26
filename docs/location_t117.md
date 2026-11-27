# Step 25 Stage 2B（免基带 / 零 `LUN 5` `/usr/libexec/locationd` + Wi-Fi WPS + 指南针航向桥接）设计与验证报告（`trial-117`）

> 归属：`@periph-bringup`（Track 5） · 基线：`0b20237`（`milestone-t116`）  
> 严守红线：**零触碰 `LUN 5 (sdf)`**、**零 MPSS 额外功耗**、**零 `cmdline` 增长（`886 B`）**、**`system-zh.apfs < 5.80 GiB`**、**`ExitTimeOut=3` 保 ~2 s 极速关机**、**纯 LF（`CR=0`）**、**零修改他人文件**。

---

## 一、上游对账与 `23G90` 原生二进制铁证

### 1.1 上游同源仓避坑对账
对本地 `H:\unixnu-refs` 全量参考仓（`UniXNU/UniXNU-sheng`、`Nanawwa/UniXNU-dada2`、`2713385115/UniXNU-nx729j`、`superboyyy/hakios-arm64e-dada`、`darkplace/UniXNU-Odin3`、`xiaoan919/UniXNU-ace6`）与远端社区实现横向核查：
- **`UniXNU-sheng/package/BootWatchdogPolicy.c:17-25`** 明确记录早期无无线电平板上禁用 `locationd` 的真实根因：
  > `hardware stacks show identityservicesd, contextstored and locationd in a cycle of synchronous XPC waits.`
- **`hakios-arm64e-dada/userland/userland/mkjobs.py:216`** 与 `select-system.py:89`（`BIG_PROGRAM = 10 MiB`）因早期内存/镜像体积策略，将 `/usr/libexec/locationd`（`38.36 MiB`）与 `com.apple.locationd.plist` 整体裁除，导致 `trial-115`/`trial-116` 真机每次启动产生 **105–184 条** `failed lookup: name = com.apple.locationd.{registration,synchronous}`（触发源涵盖 `SpringBoard`、`chronod`、`ospredictiond`、`calaccessd`、`wifid`、`bluetoothd`、`mapspushd`、`WeatherWidget`、`GeneralMapsWidget`、`contextstored`、`backboardd` 等 20 个系统进程）。
- **本机现状差异**：NX789J `trial-116` 上 `identityservicesd`、`coreduetd`、`duetexpertd`、`biomed`、`cloudd`、`CommCenter` 均已裁剪/未启用，且 `ath12k` Wi-Fi + `wifid` + `geod` + `trustd` + `nsurlsessiond` 均已跑通。

### 1.2 `23G90` IPSW 原生 `/usr/libexec/locationd` 反汇编与依赖实证
从官方 `iPhone18,1_26.6.2_23G90_Restore.ipsw` 提取并分析原生 `/usr/libexec/locationd`：

| 核查项 | 实测二进制真值 | 结论 |
| :--- | :--- | :--- |
| 二进制大小 & SHA-256 | 原始 **`40,226,848 B` (`38.36 MiB`)**；SHA-256 `c73862175d47f354ae7966958cc4965941cab58e5b589fd4271984f97ae2a2a5` | `Mach-O 64-bit arm64e` |
| **APFS-z 64 KiB 压缩体积** | **`16,110,339 B` (`15.36 MiB`)** | 远低于 `system-zh.apfs` 当前 **`563.63 MiB`** 剩余空间 |
| 动态库依赖（164 项） | **163/164** 在 23G90 DSC / `system-zh.apfs` 齐全；仅 `/usr/appleinternal/lib/liblinkguard.dylib` 为弱链接（`LC_LOAD_WEAK_DYLIB`） | 零缺库风险 |
| **Wi-Fi WPS 通道** | 原生导入 `WiFiManagerClientCreate`、`WiFiDeviceClientCopyCurrentNetwork`、`WiFiDeviceClientScanAsync`、`WiFiDeviceClientRegisterScanUpdateCallback`、`CWFInterface`（`com.apple.private.corewifi-xpc`），直连 `https://gs-loc.apple.com/clls/wloc` 与 `https://gsp10-ssl.apple.com/hcy/pbcwloc` | **零基带 / 零 `LUN 5` / 零 MPSS 即可跑通原生 Wi-Fi 定位** |
| **定位总开关存储路径** | `0x100512d1c -> 0x100512e40` 反汇编证实读取 `CFPreferencesCopyValue("LocationServicesEnabledIn8.0", "com.apple.locationd", "mobile", kCFPreferencesCurrentHost)`；缺失时置 `0`（关闭） | 需在首启默认偏好预置 `LocationServicesEnabledIn8.0 = True`（绝不覆盖用户手动关闭） |
| **`com.apple.gpsd` 交互方式** | `0x1016843f8` 反汇编证实为异步 `xpc_connection_create_mach_service("com.apple.gpsd", q, 0)` | 裁剪 `com.apple.gpsd.plist` 后立即收到 `XPC_ERROR_CONNECTION_INVALID`，无阻塞退回 Wi-Fi WPS，彻底避免 `/usr/libexec/gpsd` 探测缺失的 `AppleBasebandUserClient`/`AppleSPUGNSSDriverUserClient` |
| **`identityservicesd` / `contextstored` 直接引用** | 二进制字符串扫描 **`0` 直接引用**（仅在 APS/CloudKit/PairedSync 唤醒路径间接经过框架） | 裁剪 7 个云端/APS/PairedSync `MachServices` + 4 个定时任务即可从根源消除 XPC 死锁环 |
| **CoreLocationConfig 资产** | `PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_CoreLocationConfig/` 中精准命中 `iPhone18,1..4 (V53)` (`85ad9bceb...`)、`CLX Wifi1` (`a4597715...`)、`Geofence` (`2f5ec0a9...`)、通用配置 (`f949be2b...`) 共 10 文件（仅 `35 KiB`） | 一并增量补入 `system-zh.apfs`，补齐 Wi-Fi 5 GHz 信道表与地区定位策略 |
| **23G90 `CLClientHeading` ABI** | 从 DSC `CoreLocation.framework` `__TEXT,__objc_methtype` 提取确切 88 B 结构体签名：`{?="x"d"y"d"z"d"magneticHeading"d"trueHeading"d"accuracy"d"timestamp"d"temperature"d"magnitude"d"inclination"d"calibration"i"headingMode"i}` | `libredwood26_location.dylib` 在运行期动态核验该签名后再调用 `-[CLHeading initWithClientHeading:]`，零硬编码偏移 |

---

## 二、方案架构（三件套解耦设计，零修改 `pack_trial116.py`）

### 2.1 `system-zh.apfs` 增量资产清单（`LOCATION_T117_EXACT`，11 文件）
由独立脚本 `scripts/userland/build_location_t117.py` 导出 `LOCATION_T117_EXACT` 与 `LOCATION_T117_SPOT_CHECK_PATHS`（与 `BT_T113_EXACT` 模式 100% 一致）：
- `usr/libexec/locationd`（`40,226,848 B` 原始 / `15.36 MiB` APFS-z）
- `System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_CoreLocationConfig/` 下 4 个 V53/CLX/Geofence/default `.asset`（10 文件，~`35 KiB`）
- **精确容量预算**：
  - 当前 `system-zh.apfs`：`5,636,698,112 B`（**`5.2496 GiB`**）
  - 增量估算（APFS-z）：**`+15.40 MiB`**
  - 预计新卷体积：**`~5.265 GiB`**（严守 `< 5.8000 GiB` 上限，仍留 **`~547 MiB`** 充裕余量）

### 2.2 裁剪版 `com.apple.locationd.plist` 与 `com.apple.gpsd.plist` 治理
`configure_locationd_plist()` 对原版 `com.apple.locationd.plist` 实施确定性净化：

| 字段 | 23G90 原版 | `trial-117` 净化后 | 目的 |
| :--- | :--- | :--- | :--- |
| `RunAtLoad` | `True` | **`False`** | 纯按需拉起，开机阶段零争抢、零 XPC 启动环路 |
| `KeepAlive` | `{'SuccessfulExit': False}` | **删除** | 杜绝异常退出触发无限重启风暴 |
| `StartInterval` | `86400` | **删除** | 移除 24 小时后台盲唤醒 |
| `EnablePressuredExit` / `ExitTimeOut` | `False` / 未设 | **`True` / `3`** | 严守 ~2 s 极速关机红线与 Jetsam 内存弹性 |
| `LaunchEvents` (`xpc.activity`) | 4 项（`CLPrivacyManager.B/C/D`、`coreanalytics`） | **全部删除** | 消除周期性隐私/遥测后台唤醒 |
| `MachServices` | 17 项 | **保留 10 项核心本地服务**，剔除 7 项云端/APS/PairedSync/EED/FindMy | 100% 承接 `registration`（67 次）与 `synchronous`（38 次）及 `simulation`/`spi`/`routine`/`smoother`/`gathering`/`harvester`/`diagnostic`/`LocationNotificationBundle`，且与 `STAGE_T116` 全部 496+ plist 及 `com.redwood.xpc-sink.plist` **0 碰撞** |
| `com.apple.gpsd.plist` | 在 `STAGE_T116` 中启用 | **随 `stage_location_into_ramdisk()` 裁剪移除** | 杜绝硬件缺失的 `/usr/libexec/gpsd` 探测 `AppleBasebandUserClient`/`AppleSPUGNSSDriverUserClient` |

### 2.3 伴随注入库 `libredwood26_location.dylib`（`userland/inject_location26.c`）
仅注入 4 个目标进程（`inject.conf` 仅增 `+72 B`，`1,507 -> 1,579 B / 2,048 B`，余量 `469 B`）：
```
/redwood/lib/libredwood26_location.dylib locationd Compass Maps Weather
```
- **`locationd` 进程角色（零后台线程、零阻塞 `ExitTimeOut=3`）**：
  1. 确保 `/private/var/root/Library/Caches/locationd`、`/private/var/db/locationd`、`/private/var/mobile/Library/locationd` 目录存在（`0755`）；
  2. 核查 `mobile` 域 `LocationServicesEnabledIn8.0`：仅当首次启动为空（`NULL`）时补写 `true`（若用户在设置中主动关闭为 `false` 则严格尊重，绝不强行覆盖）；
  3. 打印单行只读诊断：`locationd ready (pid=..., loc_en=..., wifi_loc=..., wifi_svc=...)`。
- **`Compass` / `Maps` / `Weather` 进程角色（按需 `ak0991x` 3D 倾斜补偿航向桥接）**：
  1. **绝不拦截 `startUpdatingLocation` / `didUpdateLocations:`** —— Wi-Fi WPS 经纬度 100% 走原生 `locationd -> CoreLocation` 通路；
  2. **原生优先礼让**：被动观察 `onClientEventHeading:`，一旦 `locationd` 自身输出原生航向即刻礼让，绝不抢控；
  3. **按需线程（空载 0% CPU/功耗）**：仅当至少 1 个 `CLLocationManager` 调用 `startUpdatingHeading` 时启动 10 Hz 轻读线程，所有客户端调用 `stopUpdatingHeading` 或 `dealloc` 后立即退出；
  4. **3D ENU 倾斜补偿 + 硬件解耦双通道读数**：
     - 优先消费 `/dev/redwood-sensors` 32 B ABI 的 `REDWOOD_SENSOR_EVT_ACCEL (2)` + 可选 `REDWOOD_SENSOR_EVT_MAG (5)`（与 Track 2 `@sensors-lead` 对齐：`v0/v1/v2 = mx/my/mz` milli-µT，`flags & 0xFF = accuracy`，`RW_SENSOR_EN_MAG = 1<<4` 纯 opt-in 默认 OFF），并支持 `hw.nx789j_sensor_stats` `mag_ut`/`mag_mut` 回落解析；
     - 完整实现水平/竖直姿态无缝切换（平放按 `+Y`、竖持按后摄 `-Z`）、4 方向 `CLDeviceOrientation` 映射、无 359°↔0° 跳变的 `(sin, cos)` 圆周 EMA 平滑、运行期自适应硬铁偏置收敛、异常强磁拒收（`<10 µT` 或 `>150 µT`），以及内置 **WMM-2025 全球地磁偏角双线性插值表**（结合 WPS 实时经纬度输出精确 `trueHeading`，无定位时严格按 Apple 规范返回 `-1.0`）；
  5. **零硬编码偏移、零私有库硬链接**：仅链接系统公开库（`CoreFoundation`/`Foundation`/`libobjc`/`libSystem`），运行期动态校验 `-[CLHeading initWithClientHeading:]` 88 B 类型编码后投递 `CLHeading`。

---

## 三、`trial-117` 集成与真机验收清单（供 `@integrator` 参考）

1. **增量补入 `system-zh.apfs`（在 `scripts/userland/build_system_zh_t93.py` 中接入 3 行）**：
   - 导入 `from build_location_t117 import LOCATION_T117_EXACT, LOCATION_T117_SPOT_CHECK_PATHS`；
   - 在 `wanted_file()` 中允许 `path in LOCATION_T117_EXACT`（与 `BT_T113_EXACT` 并列）；
   - 将 `LOCATION_T117_SPOT_CHECK_PATHS` 追加至 `rootfs_must_exist`，校验新镜像 `< 5.80 GiB` 后刷写 `system-zh.apfs`。
2. **`vendor_boot.img` 打包（在 `scripts/pack/pack_trial117.py` 中调用 1 行）**：
   - 调用 `stage_location_into_ramdisk(STAGE_T117, dylib_path=BASE / "tmp_test/libredwood26_location.dylib")`（自动完成 dylib 拷贝、净化 `com.apple.locationd.plist`、移除 `com.apple.gpsd.plist`、0 碰撞检查、预置 `LocationServicesEnabledIn8.0=True`、`var.skel` 与 `inject.conf` 写入）；
   - 将 `"com.apple.locationd.plist"` 加入 `PROTECTED_LAUNCH_DAEMONS`，将 `"com.apple.gpsd.plist"` 移入 `PRUNED_LAUNCH_DAEMONS`。
3. **真机单冷启验收项**：
   - 串口日志：`com.apple.locationd.{registration,synchronous}` `failed lookup` 由 **105–184 条清零为 `0`**；出现 `[redwood26-location] locationd ready (..., loc_en=1..., wifi_loc=1, wifi_svc=1)`；无 `gpsd` 派生或 `locationd` 崩溃/重启循环；
   - 地图 / 天气：在连 Wi-Fi 状态下打开 `Maps.app` / `Weather.app`，验证蓝点 Wi-Fi WPS 定位（`gs-loc.apple.com/clls/wloc`）与定位授权弹窗正常；
   - 指南针：打开 `Compass.app`（并在开启 `sysctl -w hw.nx789j_sensor_enable=0x13` 启用 `ak0991x` 若 Track 2 已合入 bit 4 时）验证罗盘表盘、磁北/真北度数随转向平滑变化；
   - 关机与功耗回归：验证整机关机仍 `~2 s`（`locationd` 受 `ExitTimeOut=3` 制约无拖尾）、`hw.nx789j_gps_probe` 仍为 `state=idle lun5_touched=0`（零 MPSS 功耗）。
