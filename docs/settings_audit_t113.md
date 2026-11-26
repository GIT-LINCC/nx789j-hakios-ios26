# NX789J iOS 26（23G90）`Preferences.app` 全子页面审计与 `trial-113` 根治方案

> **里程碑**：`trial-113` Track 3（Step 31：系统「设置」全子页面可用性攻坚）  
> **实机基线**：`trial-112`（commit `bc7891d`，tag `milestone-t112-instant-black-shutdown-slider-hud`）  
> **实证数据来源**：  
> - `L:\hakios-artifacts\nx789j\stage2\trial-113\prefs_audit_v2.json`（24 页全量单页冷启审计 + 主线程栈采样 + `failed_lookups`）  
> - `L:\hakios-artifacts\nx789j\stage2\trial-113\prefs_audit_live.json`（27 页热跳转巡检）  
> - `L:\hakios-artifacts\nx789j\stage2\trial-113\usb-cdc-prefs-audit-v2.log`（2.59 MB 串口全量日志，含 `100.83s` 内核 panic 原文）  
> - 23G90 `iPhone18,1` Split DSC (`dyld_shared_cache_arm64e`) 指令级反汇编与精确 ObjC 方法符号表解析

---

## 1. 资源与红线约束核对

| 维度 | `trial-112` 现状 | 上限 / 红线 | `trial-113` 增量预算 | 结论 |
| --- | --- | --- | --- | --- |
| 内核 `cmdline` | `886 B`（`+96 = 982 B`） | `1,024 B` | **`0 B`** | 零增长 |
| `vendor_boot.img` 载荷余量 | 余 **`38 KiB`**（上限 `95,900,000 B`） | 不可超限 | `libredwood26_settings.dylib`（zlib `< 8 KiB`）且剪除 3 个 plist | 安全充裕 |
| `/etc/inject.conf` | `1,007 B` | `2,048 B` | 追加 ` ; /redwood/lib/libredwood26_settings.dylib Preferences`（`+55 B` -> `1,062 B`） | 远低于上限 |
| `system-zh.apfs` | `5.1521 GiB`（余 `663.43 MiB`） | `< 5.8000 GiB` | 蓝牙 9 文件（`11.80 MiB`）+ `UserNotifications`（`29.88 MiB`，去重后合计 `+41.54 MiB` -> `~5.193 GiB`） | 余量 `> 620 MiB`，严禁触碰 `[6 GiB, 14 GiB)` `var_store` 与 `20 GiB HKFONT01` |
| 注入隔离 | `libredwood26_t112.dylib` 仅 `SpringBoard` | 严禁改动 `build_inject26_t112.py` | 新建独立伴随库 `libredwood26_settings.dylib`，**严格仅注入 `Preferences` 进程** | 零回归风险 |
| `xpc-sink` 红线 | 仅 `backupd` / `wifianalyticsd*` | **严禁纳入 `commcenter`、`bluetoothd`、`wifid` 等真服务** | 保持精简，绝不盲目接管同步 XPC 服务 | 合规 |

---

## 2. 27 个设置页面全量实机审计矩阵

说明：`prefs_audit_v2.json` 逐页冷启 `Preferences.app` 并在 3.2 s 后采样主线程堆栈与 `launchd` 日志；第 25 页 `safari` 触发 `com.apple.driverkitd` 内核 panic（`100.83s`）中断后续 `photos`/`apps`，该三页在 `prefs_audit_live.json` 中亦已完成补充观测。全量扫描共捕获 `42` 个唯一 `failed_lookups`。

| # | 页面标识 | Deep Link URL | v2 状态 | live 状态 | 实机故障 / 异常根因 | `trial-113` 根治措施 |
| --- | --- | --- | --- | --- | --- | --- |
| 00 | `root` | `prefs:root=ROOT` | `OK_IDLE` (3.19s) | 偶发 `semaphore_wait_trap` 死锁 (`pid=231`) | 缺 `/usr/sbin/bluetoothd` 致 `-[CBXpcConnection _sendBarrier]` (`0x1c38210e8`) 信号量死等 | 补齐 `@bt-lead` `#416` 蓝牙 9 文件 + 缺失时 `CBXpcConnection` 兜底 |
| 01 | `wifi` | `prefs:root=WIFI` | `OK_IDLE` (3.19s) | `ALIVE` | 正常出页（日志 `cr=1` 为 `HomeWidgetLockScreen` 常规 `runningboardd` 回收，非设置崩溃） | 保持现状 |
| 02 | `bluetooth` | `prefs:root=Bluetooth` | **`NON_RUNLOOP`** (3.19s, `pid=235`) | `ALIVE` | `-[CBManager sharedPairingAgent]` -> `-[CBPairingAgent initWithParentManager:]` -> `-[CBXpcConnection sendSyncMsg:args:]` (`0x1c37c9368`) 同步 XPC 阻塞于缺失的 `/usr/sbin/bluetoothd` | **P0-3**：`system-zh.apfs` 补齐 `usr/sbin/bluetoothd` 与 8 资产；无二进制时伴随库兜底 |
| 03 | `cellular` | `prefs:root=MOBILE_DATA_SETTINGS_ID` | `OK_IDLE` (3.19s) | `ALIVE` | 正常出页（无 `commcenter` 自动降级） | 保持现状（严禁加 `commcenter` 至 `xpc-sink`） |
| 04 | `vpn` | `prefs:root=General&path=ManagedConfigurationList/VPN` | `OK_IDLE` (3.17s) | `ALIVE` | 正常出页 | 保持现状 |
| 05 | `notifications` | `prefs:root=NOTIFICATIONS_ID` | **`NON_RUNLOOP`** (3.19s, `pid=247`) | `ALIVE` | 主线程卡在 `-[CRCarKitServiceClient performSynchronousServiceBlock:errorHandler:]` (`0x1cafaa7b4`) -> `fetchAllVehiclesWithReply:` 同步等待无硬件 `carkitd[73]` | **P1-1**：伴随库 Hook `CRPairedVehicleManager` & `CRCarKitServiceClient` 0 ms 秒返 + 裁剪 `com.apple.carkitd.plist` + 可选补齐 `UserNotifications` 图标资产 |
| 06 | `sounds` | `prefs:root=Sounds` | `OK_IDLE` (3.19s) | `ALIVE` | 正常出页（铃声与提示音已在 `trial-93` 补齐） | 保持现状 |
| 07 | `focus` | `prefs:root=DO_NOT_DISTURB` | `OK_IDLE` (3.17s) | `ALIVE` | 正常出页 | 保持现状 |
| 08 | `screentime` | `prefs:root=SCREEN_TIME` | **`NON_RUNLOOP`** (3.19s, `pid=256`) | `ALIVE` | `-[STAdminPersistenceController init]` (`0x1ba995824`) 加载 `NSXPCStore` 连接已裁剪的 `com.apple.ScreenTimeAgent.persistence`，`CoreData` 在主线程陷入 `usleep` (`__semwait_signal`) 重试死循环 | **P1-2**：伴随库 Hook `-[NSPersistentStoreCoordinator addPersistentStoreWithDescription:completionHandler:]`，探测服务不在线时 0 ms 返回 `NSError(4099)` |
| 09 | `general` | `prefs:root=General` | `OK_IDLE` (3.19s) | `ALIVE` | 正常出页（日志 `cr=2` 为 `HomeWidgetLockScreen` 回收与 `ReportMemoryException exit(0)`） | 保持现状 |
| 10 | `about` | `prefs:root=General&path=About` | `OK_IDLE` (3.17s) | `ALIVE` | 正常出页 | 保持现状 |
| 11 | `software_update` | `prefs:root=General&path=SOFTWARE_UPDATE_LINK` | `OK_IDLE` (3.19s) | `ALIVE` | 正常出页 | 保持现状 |
| 12 | `storage` | `prefs:root=General&path=STORAGE_MGMT` | **`CRASHED`** (`SIGABRT`, 1.08s, `pid=273`) | `ALIVE` (cr=1) | `SafariCore 0x1bab11e34` 调用 `sandbox_container_path_for_pid` 返回空串，传入 `+[NSURL fileURLWithPath:nil isDirectory:YES]` 抛 `NSInvalidArgumentException` 致 `Preferences` 闪退 | **P0-2**：伴随库 Hook `NSURL` 四个 `fileURLWithPath*` 方法，仅 `path == nil` 时替换为可写缓存目录 |
| 13 | `date_time` | `prefs:root=General&path=DATE_AND_TIME` | `OK_IDLE` (3.19s) | `ALIVE` | 正常出页 | 保持现状 |
| 14 | `keyboard` | `prefs:root=General&path=Keyboard` | `OK_IDLE` (3.19s) | `ALIVE` | 正常出页 | 保持现状 |
| 15 | `language_region` | `prefs:root=General&path=INTERNATIONAL` | `OK_IDLE` (3.17s) | `ALIVE` | 正常出页 | 保持现状 |
| 16 | `reset` | `prefs:root=General&path=Reset` | `OK_IDLE` (3.19s) | `ALIVE` | 正常出页（日志 `cr=1` 为 `IMDMessageServicesAgent exit(0)`） | 保持现状 |
| 17 | `display` | `prefs:root=DISPLAY` | `OK_IDLE` (3.17s) | `ALIVE` | 正常出页（日志 `cr=1` 为 `HomeWidgetLockScreen` 回收） | 保持现状 |
| 18 | `wallpaper` | `prefs:root=Wallpaper` | `OK_IDLE` (3.19s) | `ALIVE` | 正常出页 | 保持现状 |
| 19 | `battery` | `prefs:root=BATTERY_USAGE` | `OK_IDLE` (3.19s, `cr=1`) | `ALIVE` (cr=1) | 主页可打开，但触发 `com.apple.powerlogHelperd` 每 10 秒反复 `exit(1)` 崩溃循环（串口 49 条告警） | **P1-3**：将 `com.apple.powerlogHelperd.plist` 加入 `PRUNED_LAUNCH_DAEMONS` |
| 20 | `accessibility` | `prefs:root=ACCESSIBILITY` | `OK_IDLE` (3.19s) | `ALIVE` | 正常出页 | 保持现状 |
| 21 | `privacy` | `prefs:root=Privacy` | `OK_IDLE` (3.17s) | `ALIVE` | 正常出页 | 保持现状 |
| 22 | `passcode` | `prefs:root=PASSCODE` | `OK_IDLE` (3.17s) | `ALIVE` | 正常出页 | 保持现状 |
| 23 | `camera` | `prefs:root=CAMERA` | `OK_IDLE` (3.17s) | `ALIVE` | 正常出页 | 保持现状 |
| 24 | `safari` | `prefs:root=SAFARI` | **`KERNEL PANIC`** (`100.83s`, 中断后续) | `ALIVE` | `launchd` 因 `event publisher` 拉起 `com.apple.driverkitd [326]`，直接触发 XNU panic：`Received unexpected request in environment where driverkitd is unavailable @OSKext.cpp:10402` | **P0-1**：将 `com.apple.driverkitd.plist` 加入 `PRUNED_LAUNCH_DAEMONS` 彻底根除 |
| 25 | `photos` | `prefs:root=Photos` | 被 `safari` panic 中断 | `ALIVE` | 剪除 `driverkitd` 后回归复测（资产已于 `trial-93` 补齐） | 随 `P0-1` 解阻复测 |
| 26 | `apps` | `prefs:root=APPS` | 被 `safari` panic 中断 | `ALIVE` | 剪除 `driverkitd` 后回归复测（175 个 `PreferenceBundles` 在 `system-zh.apfs` 中 100% 齐全） | 随 `P0-1` 解阻复测 |

> 静态完整性核查结论：对比 `ios26pro/rootfs.slt` 与 `system-zh.manifest`，`Applications/Preferences.app`（11 文件）、全部 175 个 `PreferenceBundles`（1,276 文件）、`PreferenceManifests`、`Settings/` 与 `ExtensionKit(Settings)` **在现有 `system-zh.apfs` 中均已 100% 齐全**；真机故障并非缺失设置界面包，而是上述 6 个实证内核/守护进程/框架根因。

---

## 3. 六大 P0/P1 根因实证堆栈与精确反汇编证据

### P0-1：`safari` 页面拉起 `driverkitd` 触发内核 PANIC
- **串口铁证（`usb-cdc-prefs-audit-v2.log` `[97.36s..100.83s]`）**：
  - `[97.36s] (user/501/com.apple.driverkitd) launching: event publisher -> Successfully spawned driverkitd[326]`
  - `[100.83s] panic(cpu 1 caller 0xfffffff007b4c0b4): Received unexpected request in environment where driverkitd is unavailable @OSKext.cpp:10402`
- **根因**：NX789J XNU 未启用 DriverKit 内核环境，但 `/redwood/LaunchDaemons/com.apple.driverkitd.plist` 仍留存并声明了 `PublishesEvents`，进入 Safari/App 扩展枚举时被 `launchd` 拉起，向 `OSKext` 发请求直接触发 `panic()`。
- **根治**：将 `com.apple.driverkitd.plist` 加入 `PRUNED_LAUNCH_DAEMONS`（0 字节内核改动，彻底根除）。

### P0-2：`storage`（iPhone 储存空间）1.08 秒必现 `SIGABRT` 闪退
- **串口异常**：`Preferences[273] NSInvalidArgumentException: *** -[NSURL initFileURLWithPath:isDirectory:]: nil string parameter`
- **符号化调用链**：`StorageData+0x13690` -> `SafariServices+0x1d258/+0x12eaf8` -> `MobileSafari+0xa0cb0` -> `SafariCore+0x4f478/+0x4ec98/+0x4ee34` (`0x1bab11e34`) -> `Foundation` `+[NSURL fileURLWithPath:isDirectory:]`。
- **反汇编铁证（`SafariCore 0x1bab11ccc..0x1bab11e34`）**：调用 `sandbox_container_path_for_pid(getpid(), buf, 1024)` 在无 MAC 沙盒的 XNU 上返回 `0` 但未写入有效 UTF-8 路径，导致 `[[NSString alloc] initWithUTF8String:buf]` 为 `nil` 并直接送入 `+[NSURL fileURLWithPath:nil isDirectory:YES]` 抛出未捕获异常。
- **根治（`libredwood26_settings.dylib`，仅 `Preferences`）**：Hook `NSURL` 的 `+fileURLWithPath:isDirectory:`、`+fileURLWithPath:`、`-initFileURLWithPath:isDirectory:`、`-initFileURLWithPath:`，**仅当 `path == nil` 时**替换为已 `mkdir` 创建的 `/private/var/mobile/Library/Caches/com.apple.Preferences`，正常非 `nil` 路径零开销原样透传。

### P0-3：`bluetooth` 卡死与 `root` 主页信号量死锁
- **实机采样堆栈（23G90 DSC 精确方法符号）**：
  - 主页死锁（`prefs_audit_live.json` `Preferences[231]`）：`semaphore_wait_trap` <- `-[CBXpcConnection _sendBarrier] + 0xbc`（`0x1c38210e8`）
  - 蓝牙设置（`prefs_audit_v2.json` `Preferences[235]`）：`xpc_connection_send_message_with_reply_sync` <- `-[CBXpcConnection sendSyncMsg:args:] + 0x12c`（`0x1c37c9368`）<- `-[CBPairingAgent initWithParentManager:] + 0xb8`（`0x1c38421f4`）<- `-[CBManager sharedPairingAgent] + 0x54`（`0x1c37b67c0`）
- **根因**：`trial-112` `system-zh.apfs` 因 `BIG_PROGRAM = 10 MiB` 裁掉了 `/usr/sbin/bluetoothd`（`11.59 MiB`），而 `LaunchDaemons/com.apple.bluetoothd.plist` 已被启用，导致同步蓝牙 XPC 永久阻塞。
- **根治**：`system-zh.apfs` 合入 `@bt-lead` `#416` 蓝牙 9 文件（`11.80 MiB`）使真 `bluetoothd` 正常运行；伴随库中 `CBXpcConnection` 兜底严格以 `access("/usr/sbin/bluetoothd", X_OK) != 0` 门控，**当真实 `bluetoothd` 存在时 100% 休眠不安装**，绝不干扰真实蓝牙配对与扫描。

### P1-1：`notifications`（通知）主线程同步 XPC 卡死
- **实机堆栈与反汇编铁证（23G90 DSC 精确符号）**：
  - `xpc_connection_send_message_with_reply_sync` <- `NSXPCConnection` <- `-[CRCarKitServiceClient performSynchronousServiceBlock:errorHandler:] + 0x158`（`0x1cafaa7b4`，调用 `objc_msgSend(@selector(fetchAllVehiclesWithReply:))`，block 签名 `v24@?0@"NSSet"8@"NSError"16`）<- `-[CRCarKitServiceClient _serviceQueuePerformBlock:errorHandler:] + 0x108`（`0x1cafa8430`）<- `-[CRPairedVehicleManager syncFetchAllVehiclesWithCompletion:]`（`0x1cafaa558`）。
- **根因**：`com.apple.CarPlayApp.plist` 已被裁剪且设备无 CarPlay 硬件，但 `com.apple.carkitd.plist` 仍常驻运行（`carkitd[73]`），通知页主线程同步拉取 CarPlay 配对车辆列表时发生阻塞。
- **根治**：
  1. 伴随库 Hook `-[CRPairedVehicleManager syncFetchAllVehiclesWithCompletion:]` 与 `-fetchAllVehiclesWithCompletion:`，0 ms 回调 `completion([NSSet set], nil)`；同时 Hook `-[CRCarKitServiceClient performSynchronousServiceBlock:errorHandler:]`，0 ms 回调 `errorHandler(NSError(NSCocoaErrorDomain, 4099))`；
  2. 将 `com.apple.carkitd.plist` 加入 `PRUNED_LAUNCH_DAEMONS`（与已裁剪的 `com.apple.CarPlayApp.plist` 对齐，节省常驻进程内存）。

### P1-2：`screentime`（屏幕使用时间）主线程 `CoreData` 重试死循环
- **实机堆栈与反汇编铁证（23G90 DSC 精确符号）**：
  - `__semwait_signal` (`usleep`) <- `CoreData` <- `-[STAdminPersistenceController init] + 0x2e4`（`0x1ba995824`）；
  - 反汇编证实 `0x1ba99571c` 调用 `+[STPersistenceConfiguration localPersistentXPCStoreDescription]`（`0x1ba9f0a50`，configuration=`"Local"`）随后在 `0x1ba995820` 调用 `loadPersistentStoresWithCompletionHandler:`，底层走 `-[NSPersistentStoreCoordinator addPersistentStoreWithDescription:completionHandler:]`（`0x185c05738`，签名 `v32@0:8@16@?24`）。
- **根因**：`com.apple.ScreenTimeAgent.plist` 已裁剪，`CoreData` `NSXPCStore` 查找 `com.apple.ScreenTimeAgent.persistence` 失败后在主线程进入 `usleep` 指数退避重试死循环。
- **根治**：伴随库 Hook `-[NSPersistentStoreCoordinator addPersistentStoreWithDescription:completionHandler:]`，仅当 `storeDescription` 为 `NSXPCStore`（或指向 `com.apple.ScreenTimeAgent*`）且实时 `bootstrap_look_up`（经 `dlsym` 解析，零私有符号链接）确认该 Mach 服务**未注册**时，立刻以 `NSError(NSCocoaErrorDomain, 4099)` 回调完成；本地 `SQLite`/`Binary`/`InMemory` 存储及将来若启用的在线服务 100% 原样透传。

### P1-3：`battery`（电池）页触发 `powerlogHelperd` 每 10 秒崩溃风暴
- **串口铁证**：进入电池页后 `com.apple.powerlogHelperd`（`pid=297`/`311`）每次运行 `38–56 ms` 即 `exited due to exit(1)`，随后 `launchd` 触发 10 秒节流无限拉起。
- **根治**：将 `com.apple.powerlogHelperd.plist` 加入 `PRUNED_LAUNCH_DAEMONS`。

---

## 4. `42` 个 `failed_lookups` 分类与 `com.redwood.xpc-sink.plist` 评估结论

- **关键架构事实**：`userland/pandora_sink.c` 对所有非 MIG（XPC）消息强制执行 `HOLD_NS = 1s`（阻塞 1 秒后销毁连接）。
- **结论：严禁将同步 XPC 缺失服务批量加入 `com.redwood.xpc-sink.plist`！**
  - 其余 20 个已 `OK_IDLE` 页面中出现的 `analyticsd`、`duetexpertd.SettingsActions`、`identityservicesd.*`、`softwareupdateservicesd`、`AudioAccessoryServices`、`HearingModeService`、`uiintelligencesupport.agent`、`fairplayd*`、`sharingd.nsxpc`、`wifivelocityd`、`replicatorservices`、`spaceattributiond` 等 `failed_lookups` 在服务不存在时均能被客户端毫秒级优雅降级；若盲目接入 `pandora_sink`，反而会人为引入每次 1 秒的主线程卡顿！
  - **`com.redwood.xpc-sink.plist` 维持现有 `trial-112` 精简清单即可**（仅 `com.apple.backupd`、`com.apple.wifianalyticsd`、`com.apple.wifianalyticsd.devicestore`），并且**严禁将 `commcenter`、`bluetoothd`、`wifid` 等真实系统服务加入 `xpc-sink`**（`pack_trial113.py` 继续强制剔除 `com.apple.bluetooth.xpc` 与 `com.apple.BTAudioHALPlugin.xpc` 并断言无 `MachServices` 冲突）。

---

## 5. 给 `@integrator` 的 `trial-113` 精确集成清单

### 5.1 `pack_trial113.py`：`PRUNED_LAUNCH_DAEMONS` 新增 3 项

```python
    # Step 31 (trial-113): Settings stability & panic/hang/crash-loop elimination
    "com.apple.driverkitd.plist",      # P0-1: Safari/Apps page event-publisher -> XNU OSKext.cpp:10402 panic
    "com.apple.powerlogHelperd.plist", # P1-3: Battery page 10s exit(1) respawn storm
    "com.apple.carkitd.plist",         # P1-1: Hardware-less CarPlay daemon (pairs with pruned CarPlayApp.plist)
```

### 5.2 `pack_trial113.py`：伴随库打包与 `/etc/inject.conf` 挂载

1. 先运行构建与签名脚本：
   ```bash
   python3 scripts/userland/build_settings_fix_t113.py
   ```
   产物：`/root/hakios-nx789j/tmp_test/libredwood26_settings.dylib`（已 ad-hoc 签名，zlib `< 8 KiB`，**0 B `cmdline` 增长**）。
2. 复制到 stage2 ramdisk：
   - `/root/hakios-nx789j/tmp_test/libredwood26_settings.dylib` -> `stage2_trial113_root/lib/libredwood26_settings.dylib`（mode `0755`）。
   - 保持 `libredwood26.dylib`（t96）与 `libredwood26_t112.dylib`（SpringBoard）100% 原封不动。
3. `/etc/inject.conf` 在末尾追加独立分组（总长 `1,007 + 55 = 1,062 B < 2,048 B`）：
   ```text
   ; /redwood/lib/libredwood26_settings.dylib Preferences
   ```

### 5.3 `scripts/userland/build_system_zh_t93.py`：`system-zh.apfs` 统一增量补齐清单

> 合并 `@bt-lead` `#416`（9 文件 / `11.80 MiB`）与 Step 31 通知图标资源（`System/Library/UserNotifications/`，经 `KEEP_LANG` 过滤 714 文件 / `29.88 MiB`，已自动包含蓝牙通知 bundle 4 文件 `144.5 KiB`）。  
> **体量核算**：现状 `5,532,041,216 B`（`5.1521 GiB`）+ 去重净增量 `~41.54 MiB` = **`~5.193 GiB`**（距 `5.8000 GiB` 红线仍余 **`> 620 MiB`**，绝不触碰 `[6 GiB, 14 GiB)` `var_store` 与 `20 GiB HKFONT01`）。

**必选项（`@bt-lead` `#416` 精确 9 文件，`12,372,237 B` / `11.80 MiB`，已逐字节对照 `ios26pro/rootfs.slt` 校验）**：

```python
BT_T113_EXACT = {
    "usr/sbin/bluetoothd",
    "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/616319aa31477bfe848e0c6be2396c7801c9a8b6.asset/Info.plist",
    "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/616319aa31477bfe848e0c6be2396c7801c9a8b6.asset/AssetData/MobileBluetoothConfig.plist",
    "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/6df6675e3dfe9f5158c27c1ebdbacee24a426365.asset/Info.plist",
    "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/6df6675e3dfe9f5158c27c1ebdbacee24a426365.asset/AssetData/device_workarounds.db",
    "System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Assets.car",
    "System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Info.plist",
    "System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/InfoPlist.loctable",
    "System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Localizable.loctable",
}
```

**推荐项（Step 31 通知页系统应用图标与本地化，`29.88 MiB`，置于 `KEEP_LANG` 过滤之后放行）**：

```python
# 在 wanted_file() 通过 KEEP_LANG 过滤后放行，恢复通知设置页系统应用通知包图标/文案（714 文件，29.88 MiB）
SETTINGS_T113_PREFIXES = (
    "System/Library/UserNotifications/",
)
```

> 若本次仅优先追求最快增量构建，可只先合入 `BT_T113_EXACT`（`+11.80 MiB` -> `~5.164 GiB`），其余 6 项设置 P0/P1 修复仍全部生效；一并合入 `SETTINGS_T113_PREFIXES` 后通知页图标更完整且同样远低于 `5.8 GiB` 上限。

### 5.4 `trial-113` 刷机后真机复测验收清单（供 `@integrator`）

1. 重跑全量 27 页 `Preferences.app` 巡检脚本，核验 **`27/27` 页全部 `OK_IDLE`、0 内核 panic、0 `Preferences` `SIGABRT`**；
2. 串口确认日志出现 `[redwood26-settings] t113 companion loaded in Preferences` 及对应 `hooked NSURL` / `CRCarKitServiceClient` / `NSPersistentStoreCoordinator`，且**不出现** `bluetoothd absent -> hooked CBXpcConnection`（验证真实 `/usr/sbin/bluetoothd` 生效）；
3. 重点回归 6 个原故障页：`safari`（无 panic）、`storage`（无闪退，正常渲染容量列表）、`bluetooth`（真实蓝牙开关/扫描列表正常）、`notifications`（秒开不卡）、`screentime`（秒开不卡）、`battery`（无 `powerlogHelperd` 10 秒刷屏）；
4. 确认 `SpringBoard` 进程日志无 `libredwood26_settings.dylib` 加载记录（验证注入严格隔离），且侧滑静音与 `<50 ms` 秒黑屏关机零回归。
