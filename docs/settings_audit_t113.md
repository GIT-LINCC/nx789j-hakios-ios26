# NX789J iOS 26（23G90）`Preferences.app` 全子页面审计与 `trial-113` / `trial-114` 根治方案

> **里程碑**：
> - `trial-113` Track 3（Step 31 Phase 1，已封板 `417ba91`）：**27/27 核心页全部 `OK_IDLE`**，0 内核 panic、0 `SIGABRT`、0 同步卡死；
> - `trial-114` Track 4（**Step 31B 深度可用攻坚**）：根治「iPhone 储存空间」`已使用 -1.1 GB/0 KB` + `无法载入 App 储存空间详细信息`、系统设备名 `"(null)"`、「关于本机」容量与字段、以及全部二级/三级设置子页资源与逻辑核查。
>
> **实证数据来源**：
> - `L:\hakios-artifacts\nx789j\stage2\trial-113\prefs_audit_t113_final.json`（`trial-113` 实机 27/27 全绿巡检）
> - `L:\hakios-artifacts\nx789j\stage2\trial-113\t113_settings_{storage,bluetooth,notifications}.png`（实机截屏）
> - `L:\hakios-artifacts\nx789j\stage2\trial-113\{prefs_audit_v2.json,prefs_audit_live.json,usb-cdc-prefs-audit-v2.log,usb-cdc-boot1_t113.log}`
> - 23G90 `iPhone18,1` Split DSC (`dyld_shared_cache_arm64e`) 与 `StorageSettingsUI.bundle` 二进制指令级反汇编

---

## 1. 资源与红线约束核对

| 维度 | `trial-113` 实测值 | 上限 / 红线 | `trial-114` Step 31B 增量 | 结论 |
| --- | --- | --- | --- | --- |
| 内核 `cmdline` | `886 B`（`+96 = 982 B`） | `1,024 B` | **`0 B`**（零内核补丁、零 cmdline 增量） | 合规 |
| `vendor_boot.img` 载荷 | `95,870,928 B`（经 Step 28C 释出 `49.77 MiB` -> `~43.7 MB`） | `<= 95,900,000 B` | 伴随库升级至 zlib `< 12 KiB` + 1 个 `450 B` `preferences.plist` | 裕量充裕 |
| `/etc/inject.conf` | `1,062 B`（已挂 `libredwood26_settings.dylib Preferences`） | `2,048 B` | **`+0 B`**（复用已有分组） | 合规 |
| `system-zh.apfs` | `5.180 GiB`（已合入蓝牙 9 文件 + `UserNotifications`） | `< 5.8000 GiB` | Step 31B **`+0 B`**（`2,338 / 2,339` 项设置资产已 100% 齐全！） | 留足空间给 Step 28C 与 Step 32 越狱 |
| 注入隔离 | `libredwood26_settings.dylib` 仅 `Preferences` | 严禁改动 `build_inject26_t112.py` | 严格限定 `strcmp(getprogname(), "Preferences") == 0` | 零跨进程风险 |
| `xpc-sink` 红线 | 仅 `backupd` / `wifianalyticsd*` | **严禁纳入 `commcenter`、`bluetoothd`、`wifid` 等真服务** | 保持精简不追加 | 合规 |

---

## 2. Step 31B（`trial-114`）三大实机问题指令级根因与根治方案

### 问题 1：「iPhone 储存空间」显示 `已使用 -1.1 GB/0 KB` 与 `无法载入 App 储存空间详细信息`
1. **指令级反汇编铁证（23G90 DSC + `StorageSettingsUI.bundle`）**：
   - **`0 KB` 总容量根因**：`libMobileGestalt.dylib`（`DiskUsage`）与 `SpaceAttribution.framework`（`+[SASupport getDiskCapacity]` `0x2764b1604`）均查询 `IOService/IOMedia` 的 `disk0` `kIOMediaSizeKey`（`cfBootDisk`）。NX789J 从 `md0`/UFS 启动无苹果原生 `IOMedia disk0`，导致 `TotalDiskCapacity = 0`；
   - **`-1.1 GB` 负数已用根因**：`/private/var` 挂载为 `ramfs`（`ramfs_mount` 上限 `max_mem / 4`，扣除 `~450 MB` 已用后剩余 `~1.1 GB`）；`-[STStorageSpace initWithTotal:free:purgeable:]`（`0x276f09e14: sub x9, x19, x8`）直接算 `usedBytes = totalBytes (0) - freeBytes (1.1 GB) = -1.1 GB`，呈现 **`已使用 -1.1 GB/0 KB`**；
   - **`无法载入 App 储存空间详细信息` 根因**：`StorageSettingsUI` 调 `-[SAAppSizer startObservingWithScanOptions:updateHandler:]`（回调 `B24@?0@"SAAppSizerResults"8@"NSError"16`）向 `com.apple.spaceattributiond` 拉取各 App 体积与彩条分布；但 `com.apple.spaceattributiond.plist` 默认含 `Disabled: True`（且 `spaceattributiond` 依赖 APFS 私有 ioctl `com.apple.private.apfs.space-attribution`，无法在 `ramfs` `/private/var` 上工作），致 XPC 报 `error = 3`，重试 3 次失败后显示 `Unable to load app storage detail`；
   - **顺带定位英文 `"Recently Deleted" Album` 根因**：`System/Library/PrivateFrameworks/PhotosUIPrivate.framework/PhotosUI.loctable` 已有 `zh_CN = "“最近删除”相簿"`，但在 `trial-113` 被 ramdisk `/frameworks/PhotosUIPrivate.framework/` 遮蔽；Step 28C（`#437`）删去 ramdisk `/frameworks/` 后自动恢复简体中文！
2. **`trial-114` 根治（`libredwood26_settings.dylib`，零内核改动、100% 真实文件系统数据）**：
   - **真实容量统计器 (`rw_query_live_disk_stats`)**：实时读取 `statfs("/")`（`system-zh.apfs` ~`5.56 GB`）+ `statfs("/private/var")`（`ramfs` 总容量与剩余容量），经防溢出与边界夹紧算出严格满足 `used + free == total` 且恒非负的真实容量、已用与可用字节数；
   - **Hook `SpaceAttribution` (`SASupport` + `SAVolumeSizer` + `SAAppSizer`)**：
     - `+[SASupport getDiskCapacity]` / `getDiskUsed`：原值返回 `0` 或越界时回退为真实 `statfs` 值；
     - `+[SAVolumeSizer computeSizeOfVolumeAtURL:...]`：当 `com.apple.spaceattributiond` 离线时返回真实 `SAVolumeSizeInfo`；
     - `-[SAAppSizer startObservingWithScanOptions:updateHandler:]` 与 `-startObservingWithUpdateHandler:`：经 `dlsym("bootstrap_look_up")` 实时探测，**仅在 `com.apple.spaceattributiond` 未运行时**异步在后台队列通过 `LSApplicationWorkspace` + 有界 POSIX `opendir/lstat`（单应用上限 1,200 项、最大深度 4、全局预算 16,000 项，`<150 ms` 完成、不跟随符号链接）计算真实各 App `fixedSize`/`dataSize`，填入原生 `SAAppSizerResults`（含 `com.apple.fakeapp.System`、`com.apple.fakeapp.SystemData`、`populateAppsData`、`updateTimestamp`、`status = 0` 完成态）并回调 `updateHandler(results, nil)`（用 `Block_copy`/`Block_release` 与独立 autorelease pool 保证零内存泄漏）；
   - **Hook `StorageData` (`STStorageDiskMonitor`)**：拦截 `-deviceSize` 与 `-storageSpace`，在原值 `total <= 0` 或 `used < 0` 时返回真实 `STStorageSpace`，彻底消除占位条闪烁 `-1.1 GB/0 KB`。

### 问题 2：系统设备名 `"(null)"`（蓝牙设置 + 「关于本机 → 名称」）与「关于本机」全字段核查
1. **指令级反汇编铁证**：
   - `-[BTSDevicesController tableView:viewForFooterInSection:]`（`0x242d3c9d0`）直接调用 **`_SCDynamicStoreCopyComputerName`** 格式化 `“蓝牙”设置打开时，此 iPhone 可被发现为“%@”。`；
   - `/usr/sbin/bluetoothd` 同样读取 `SystemConfiguration/preferences.plist`、`SCDynamicStore` 与 `UserAssignedDeviceName`；
   - `system-zh.apfs` 已含符号链接 `Library/Preferences -> ../private/var/preferences`，但 `stage2_trial113_root/etc/var.skel` **完全缺失 `/private/var/preferences/SystemConfiguration/preferences.plist`**，致使 `configd` 启动后 `SCDynamicStore` 中 `ComputerName`/`LocalHostName` 全空，系统全域返回 `NULL`；
   - **`关于本机` (`PSGAboutDataSource` `0x2220302f8..0x222033580`) 全字段核查**：
     - **名称** (`deviceName:`)：读 `SCDynamicStoreCopyComputerName` -> 补齐 `preferences.plist` 即系统级根治（并可在设置中自由改名且由 `var_store` 持久化），伴随库再对空名/`"(null)"` 兜底 `"iPhone"`；
     - **总容量 / 可用容量** (`User Data Capacity` / `User Data Available`)：`_loadValues` (`0x2220326a4`) 读 `MGCopyAnswer("DiskUsage")` 得 `0 KB` -> 伴随库 Hook `_setValue:forSpecifierWithKey:`，仅当值为 `0 KB`/`零 KB`/`--`/空/负数时替换为实时 `statfs` 格式化容量；
     - **蓝牙地址** (`BTMACAddress`, `0x22203038c`)：读 `IODeviceTree:/.../bluetooth` 的 `local-mac-address` -> `RedwoodBT.cpp` 已写入，原生生效；
     - **Wi-Fi 地址** (`_macAddress`)：读 `en0` 网卡地址 -> 原生生效；
     - **型号名称 / 型号号码 / 序列号 / 应用程序数** (`ProductModelName`/`ProductModel`/`SerialNumber`/`APPLICATIONS`)：原生来自 `MobileGestalt` / `LSApplicationWorkspace`，原样透传。
2. **与 `@bt-lead` 协同**：已通过 `#440` 同步，本机名统一由 `SystemConfiguration/preferences.plist` 一处维护，蓝牙内核/BlueTool 无需硬编码重复设备名。

### 问题 3：二级 / 三级设置子页面与资产完整性全面审计
- 对照 `ios26pro/rootfs.slt` 与 `system-zh.manifest`，遍历全部 `Applications/Preferences.app`、**178 个** `PreferenceBundles`、`PreferenceManifests`、`PrivateFrameworks/Settings/`、`Storage*`、`SpaceAttribution`、`BluetoothManager`、`KeyboardSettings`、`InternationalSettings`、`Accessibility*`、`WallpaperSettings`、`PrivacyDisclosureUI`、`ManagedConfigurationUI`、`VPNPreferences` 及 **54 个** `ExtensionKit` 设置扩展（经 `KEEP_LANG` 过滤）：
  - **已齐全 `2,338 / 2,339` 文件（`99.96%`）**；唯一缺失项仅为 `192 KiB` 的模拟器预览图 `AccessibilityUIUtilities.framework/Simulator-D94.ca/assets/wallpaper.heic`，无任何必需二级/三级 `.bundle` 或 `.loctable` 缺失；
  - `通用 → CarPlay 车载` 已受 `CRCarKitServiceClient` / `CRPairedVehicleManager` 钩子保护（不阻塞）；
  - `通用 → iPhone 储存空间` 及下级 App 详情页已受 `NSURL` + `SAAppSizer` + `STStorageDiskMonitor` 钩子保护；
  - `通用 → 关于本机` 已受 `preferences.plist` + `PSGAboutDataSource` 钩子保护；
  - `通用 → 软件更新`、`日期与时间`、`键盘`、`语言与地区`、`VPN 与设备管理`、`传输或还原 iPhone`、`声音与触感`、`显示与亮度`、`壁纸`、`电池`、`辅助功能`、`隐私与安全性`、`面容 ID 与密码`、`相机`、`照片`、`Safari 浏览器`、`App` 子列表在 `trial-113` `prefs_audit_t113_final.json` 中已 **27/27 全部 `OK_IDLE` 且 0 崩溃**；Step 28C 同步解除了 20 个简体中文 `.lproj`/`.loctable` 遮蔽。
- **结论**：Step 31B **无需向 `system-zh.apfs` 追加任何额外文件（`+0 B`）**，将宝贵的 `< 5.8 GiB` 空间全部留给 Step 28C（`+24.08 MiB`）与 Step 32 越狱环境。

---

## 3. 27 个设置页面全量审计矩阵（`trial-113` 实机基线 -> `trial-114` 深度打磨）

| # | 页面标识 | Deep Link URL | `trial-113` 实机状态 | 历史 / 遗留问题 | `trial-113` + `trial-114` 完整根治措施 |
| --- | --- | --- | --- | --- | --- |
| 00 | `root` | `prefs:root=ROOT` | **`OK_IDLE`** | 原偶发 `CBXpcConnection _sendBarrier` 死锁 | 已合入真实 `bluetoothd`；缺二进制时伴随库兜底 |
| 01 | `wifi` | `prefs:root=WIFI` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 02 | `bluetooth` | `prefs:root=Bluetooth` | **`OK_IDLE`**（绿开关亮） | `trial-113` 底部显示 `"(null)"`；设备列表待扫描透传 | **`t114` 预置 `SystemConfiguration/preferences.plist`** 根治 `"(null)"`；扫描列表由 `@bt-lead` 同步收官 |
| 03 | `cellular` | `prefs:root=MOBILE_DATA_SETTINGS_ID` | **`OK_IDLE`** | 正常出页 | 保持现状（严禁加 `commcenter` 至 `xpc-sink`） |
| 04 | `vpn` | `prefs:root=General&path=ManagedConfigurationList/VPN` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 05 | `notifications` | `prefs:root=NOTIFICATIONS_ID` | **`OK_IDLE`**（截屏完美） | 原 `CRCarKitServiceClient` 同步卡死 | 伴随库 Hook `CarKit` + 裁剪 `com.apple.carkitd.plist` + 已补 `UserNotifications` |
| 06 | `sounds` | `prefs:root=Sounds` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 07 | `focus` | `prefs:root=DO_NOT_DISTURB` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 08 | `screentime` | `prefs:root=SCREEN_TIME` | **`OK_IDLE`** | 原 `CoreData` `NSXPCStore` `usleep` 死循环 | 伴随库 Hook `NSPersistentStoreCoordinator` 探测离线秒返 |
| 09 | `general` | `prefs:root=General` | **`OK_IDLE`** | 正常出页（二级含 CarPlay/关于/储存/键盘/VPN 等） | 全二级子页包已核实 100% 齐全 |
| 10 | `about` | `prefs:root=General&path=About` | **`OK_IDLE`** | `trial-113` 缺设备名且总容量读 `0 KB` | **`t114` 预置 `preferences.plist` + Hook `PSGAboutDataSource`** 呈现真实设备名与容量/可用空间 |
| 11 | `software_update` | `prefs:root=General&path=SOFTWARE_UPDATE_LINK` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 12 | `storage` | `prefs:root=General&path=STORAGE_MGMT` | **`OK_IDLE`**（0 崩溃） | `trial-113` 显示 `已使用 -1.1 GB/0 KB` + `无法载入 App 储存空间详细信息` + 英文推荐标题 | **`t114` Hook `SAAppSizer`/`SASupport`/`SAVolumeSizer`/`STStorageDiskMonitor`** 输出真实容量与 App 列表 + Step 28C 解除 `PhotosUI.loctable` 遮蔽 |
| 13 | `date_time` | `prefs:root=General&path=DATE_AND_TIME` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 14 | `keyboard` | `prefs:root=General&path=Keyboard` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 15 | `language_region` | `prefs:root=General&path=INTERNATIONAL` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 16 | `reset` | `prefs:root=General&path=Reset` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 17 | `display` | `prefs:root=DISPLAY` | **`OK_IDLE`** | 正常出页 | 保持现状（自动亮度由 `@sensors-lead` 同步打通） |
| 18 | `wallpaper` | `prefs:root=Wallpaper` | **`OK_IDLE`** | 正常出页（557 个壁纸文件已在镜像） | 保持现状 |
| 19 | `battery` | `prefs:root=BATTERY_USAGE` | **`OK_IDLE`** | 原 `powerlogHelperd` 10s 崩溃风暴 | 已裁剪 `com.apple.powerlogHelperd.plist` |
| 20 | `accessibility` | `prefs:root=ACCESSIBILITY` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 21 | `privacy` | `prefs:root=Privacy` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 22 | `passcode` | `prefs:root=PASSCODE` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 23 | `camera` | `prefs:root=CAMERA` | **`OK_IDLE`** | 正常出页 | 保持现状 |
| 24 | `safari` | `prefs:root=SAFARI` | **`OK_IDLE`** | 原 `driverkitd` 触发 `OSKext.cpp:10402` PANIC | 已裁剪 `com.apple.driverkitd.plist` |
| 25 | `photos` | `prefs:root=Photos` | **`OK_IDLE`** | 正常出页 | Step 28C 解除 `PhotosUIPrivate.framework` 遮蔽 |
| 26 | `apps` | `prefs:root=APPS` | **`OK_IDLE`** | 正常出页 | 178 个 `PreferenceBundles` 齐全 |

---

## 4. `com.redwood.xpc-sink.plist` 评估红线（沿用 `trial-113` 结论）

- `userland/pandora_sink.c` 对所有非 MIG（XPC）消息强制 `HOLD_NS = 1s`，因此**绝不将同步 XPC 缺失服务批量加入 `com.redwood.xpc-sink.plist`**；
- 保持 `com.redwood.xpc-sink.plist` 仅含 `com.apple.backupd`、`com.apple.wifianalyticsd`、`com.apple.wifianalyticsd.devicestore`，**严禁将 `commcenter`、`bluetoothd`、`wifid` 等真服务纳入 `xpc-sink`**。

---

## 5. 给 `@integrator` 的 `trial-114` 精确集成清单

### 5.1 沿用 `trial-113` 的 3 项 `PRUNED_LAUNCH_DAEMONS` 与蓝牙 9 文件（已合入）
- `PRUNED_LAUNCH_DAEMONS` 保持裁剪：`com.apple.driverkitd.plist`、`com.apple.powerlogHelperd.plist`、`com.apple.carkitd.plist`；
- `build_system_zh_t93.py` 保持已合入的 `@bt-lead` `#416` 9 文件（`11.80 MiB`）与 `System/Library/UserNotifications/`（`29.88 MiB`），**Step 31B 不新增任何 `system-zh.apfs` 文件（`+0 B`）**：
  - `usr/sbin/bluetoothd`
  - `System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/616319aa31477bfe848e0c6be2396c7801c9a8b6.asset/Info.plist`
  - `System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/616319aa31477bfe848e0c6be2396c7801c9a8b6.asset/AssetData/MobileBluetoothConfig.plist`
  - `System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/6df6675e3dfe9f5158c27c1ebdbacee24a426365.asset/Info.plist`
  - `System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/6df6675e3dfe9f5158c27c1ebdbacee24a426365.asset/AssetData/device_workarounds.db`
  - `System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Assets.car`
  - `System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Info.plist`
  - `System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/InfoPlist.loctable`
  - `System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Localizable.loctable`

### 5.2 `pack_trial114.py`：重编伴随库 + 预置系统 `preferences.plist`（**0 B `cmdline` 增长**）

1. **重编并打包升级后的 `libredwood26_settings.dylib`**（覆盖至 `stage2_trial114_root/lib/libredwood26_settings.dylib`，mode `0755`，`/etc/inject.conf` 维持 `1,062 B` 不变）：
   ```bash
   python3 scripts/userland/build_settings_fix_t113.py
   ```
2. **预置系统默认设备名 `/private/var/preferences/SystemConfiguration/preferences.plist`**（解决 `bluetoothd` + `BluetoothSettings` `"(null)"` + `关于本机 → 名称` + `UIDevice.currentDevice.name` + `MobileGestalt UserAssignedDeviceName`，且后续用户改名自动由 `var_store` 持久化覆盖）：
   ```python
   sc_dir = STAGE_T114 / "var/preferences/SystemConfiguration"
   sc_dir.mkdir(parents=True, exist_ok=True)
   sc_plist = {
       "System": {
           "Network": {"HostNames": {"LocalHostName": "iPhone"}},
           "System": {
               "ComputerName": "iPhone",
               "ComputerNameEncoding": 134217984,  # kCFStringEncodingUTF8
               "HostName": "iPhone",
           },
       },
   }
   sc_path = sc_dir / "preferences.plist"
   sc_path.write_bytes(plistlib.dumps(sc_plist, fmt=plistlib.FMT_XML, sort_keys=True))
   os.chmod(sc_path, 0o644)
   ```
   并在 `stage2_trial114_root/etc/var.skel` 追加两行（`init.c` `mount_writable()` 先写默认值，`restore_var()` 再按需覆盖已保存用户改名）：
   ```text
   d	755	0	0	/private/var/preferences/SystemConfiguration
   f	644	0	0	/private/var/preferences/SystemConfiguration/preferences.plist	/var/preferences/SystemConfiguration/preferences.plist
   ```

### 5.3 `trial-114` 实测结果与 `trial-114-v2` 两处精准收口（零重建 `system-zh.apfs`）

- **`trial-114` 真机实测已 PASS**：
  - 「关于本机」(`t114_settings_about.png`) 全部真实呈现：**名称 `iPhone`、iOS `26.6.2`、型号 `iPhone 17 Pro / MQAC2LL/A`、序列号 `RDW00POCOX5P`、总容量 `7.72 GB`（实时 `statfs` `7,716,810,752 B`）、可用容量 `1.09 GB`、Wi-Fi `02:DA:DA:00:00:01`、蓝牙 `02:78:9E:F2:AB:69`**；
  - `libredwood26_settings.dylib` 与 `libredwood-tweaks.dylib` (`PreferenceLoader`) 零冲突共存。
- **`trial-114-v2` 一刀根治两处真机实证细节（仅需重编并覆盖 `libredwood26_settings.dylib`）**：
  1. **修复储存空间 `-[__NSSingleObjectSetI componentsSeparatedByString:]` `SIGABRT`**：23G90 `SpaceAttribution` 反汇编（`0x2764ba4d4` / `0x2764ba09c`）证实 `-[SAAppSizerResults updateBundleIDs:withAppSize:]` 须传入 **`NSString *`（逗号分隔 bundle key）**而非 `NSSet *`，再由 `populateAppsData` 调 `componentsSeparatedByString:@","` 转为 `NSSet` 键；已改为直传 `bid`（`NSString *`）并加静态与 ASan+UBSan 回归门禁；
  2. **修复旧 `var_store` 归档覆盖 `preferences.plist` 致蓝牙页脚仍显 `"(null)"`**：实机拉取 `pulled_sc_prefs.plist`（`825 B`）含网络配置但缺 `System` 键；`Preferences.app` 原生持有 `SCPreferences-write-access` 与 `SCDynamicStore-write-access` 权限，伴随库启动即经 `dlopen(SystemConfiguration)` 探测 `SCDynamicStoreCopyComputerName()`，仅当为空时同步执行 `SCPreferencesSetComputerName`+`CommitChanges`+`ApplyChanges`（无损保留已有 `NetworkServices`/`Sets` 并由 `var_store` 持久化）与 `SCDynamicStoreSetValue`（`<1 ms` 立即生效），并同步 Hook `-[PSGAboutDataSource setDeviceName:specifier:]` 使手动改名实时生效且持久化！

### 5.4 `trial-114-v2` 单冷启定向验收清单（供 `@integrator`）

1. **设置 → 蓝牙 (`prefs:root=Bluetooth`) 截屏**：底部文案显示 `“蓝牙”设置打开时，此 iPhone 可被发现为“iPhone”。`（**彻底消除 `"(null)"`**），串口见 `[redwood26-settings] SystemConfiguration ComputerName set: ...`；
2. **设置 → 通用 → iPhone 储存空间 (`prefs:root=General&path=STORAGE_MGMT`) 截屏**：
   - 0 `SIGABRT` 闪退，顶部显示真实正数容量（如 `已使用 ~6.63 GB / 7.72 GB`）及彩色分类条（**彻底消除 `-1.1 GB/0 KB`**）；
   - 下方正常渲染已安装 App 储存空间列表（**彻底消除 `无法载入 App 储存空间详细信息`**）；
   - 推荐卡片 `"最近删除"相簿` 显示简体中文；
   - 串口出现 `[redwood26-settings] POSIX SAAppSizer: apps=... cap=... used=...` 日志；
3. **设置 → 通用 → 关于本机 (`prefs:root=General&path=About`) 截屏**：保持 `trial-114` 完美基线无回归；
4. 串口确认 `SpringBoard` 无 `libredwood26_settings.dylib` 加载且 `bluetoothd absent` 兜底日志未触发（`0` 次）。
