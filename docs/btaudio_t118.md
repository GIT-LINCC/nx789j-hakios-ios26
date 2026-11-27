# Step 22 Track A (`trial-118`): 蓝牙耳机连接后无声/仍走扬声器根因与修复

## 1. 真机实证与双重根因定位（`trial-117v3` 现场抓取）

在 `trial-117v3` 真机（`fan_duty=0`、零外放、只读抓取 `COM6` 4.25 MB 日志 + `/var/jb/bin/sh` 快照）上，用户已配对并连接 Sony `INZONE H9 / INZONE H7` 蓝牙耳机，实测各层状态如下：

1. **蓝牙射频与 Classic ACL 链路 100% 正常**：
   - `hw.nx789j_bt_stats`: `state=ready`, `baud=3200000`, `nvm=gngbtnv20.b24/13113B/54s`, `rf=86:0301/222:1/267:96:440a`, `rssi(adv=-40/-102, inq=-33/-95)`。
   - 控制台 `L27694` 扫描到 `90:7a:58:da:1c:72 (cod=0x240404, rssi=-33, nm="INZONE H9 / INZONE H7")`，`L27716` 发起 `0x0405 Create_Connection`，`s3(h4=956/0, acl=75/74, sco=0/0, hwe=0, ref=0/0:0)` —— 零错误、零拒绝命令。
2. **真正的双重根因 — Audio HAL 缺失 + `/redwood/hal` 覆盖挂载**：
   - **根因 A（`system-zh.apfs` 剔除）**：`scripts/userland/build_system_zh_t93.py`（`SKIP_SYSTEM_LIBRARY` + 第 488 行硬断言）为了屏蔽 Apple 硬件声卡 HAL（`BuiltinAudioPlugin.driver` / `AppleAOPAudioPlugin.driver`），一并排除了 23G90 原版 `System/Library/Audio/Plug-Ins/HAL/BTAudioHALPlugin.driver`（4 个文件，原始 `789,851 B` / zlib `288,778 B` = `282.0 KiB`），导致 `system-zh.manifest` 中 `BTAudio` 命中数为 `0`。
   - **根因 B（`init.c:512` 覆盖挂载）**：`userland/init.c:512` 启动时执行 `bind_dir(in_image("/hal"), "/flash/System/Library/Audio/Plug-Ins/HAL")`，将 ramdisk 的 `/redwood/hal/` 只读覆盖到 `/System/Library/Audio/Plug-Ins/HAL/`，而 `STAGE_T117/hal/` 中只有 `RedwoodAudio.driver -> /redwood/lib/RedwoodAudio.driver` 一条软链。
3. **直接后果与全链路排除**：
   - `audiomxd[64]` 仅加载了 `RedwoodAudio.driver`，从未加载 `BTAudioHALPlugin.driver`，因此从未连接 `bluetoothd[259]` 已注册的 `com.apple.BTAudioHALPlugin.xpc`，也从未向 `VirtualAudio.plugin`（`Port_BluetoothA2DP_Aspen.cpp` / `AutoRouteToBluetoothA2DP`）注册 `...-btaudio` A2DP `AudioServerPlugIn` 设备。
   - `/redwood/bin/sound_test route` 只看到 1 个输出 `Speaker "扬声器" (Speaker)`，音频持续写入 `RedwoodAudio.driver` -> 双扬声器 `AW88261`。
   - 已排除的次级疑点：
     - `AudioConverterService` 在真机正常拉起并存活（PID 466/467，`L34147`）；
     - `com.apple.bluetoothaudiod`（`runs=0`）主要服务 LE Audio GATT/CIG/CIS（Classic A2DP 直接走 `BTAudioHALPlugin.driver` <-> `com.apple.BTAudioHALPlugin.xpc` <-> `bluetoothd` + `xpc_shmem` -> SBC/AAC -> AVDTP -> L2CAP -> HCI ACL `0x02`）；
     - `BTAudioHALPlugin`（arm64e `MH_BUNDLE`）24/24 动态库依赖全部在 23G90 `dyld_shared_cache_arm64e` 内，原版 Apple 代码签名完好（`codesign -dvvv` rc=0），使用 `mach_timebase_info`（原生兼容 SM8750 `19.2 MHz`，配合 `RedwoodAudio.driver` 的 `AudioGetHostClockFrequency` 19.2 MHz patch 无时钟漂移），零 IOKit 硬件依赖；
     - 与上游 `UniXNU` (`sheng` `board.toml`: `audio_system_plugins = ["BTAudioHALPlugin.driver"]`) 方案一致。

## 2. 23G90 `BTAudioHALPlugin.driver` 资产真值（4 文件，`789,851 B` raw / `282.0 KiB` zlib）

缓存路径：`/root/hakios-nx789j/tmp_test/btaudio_t118_cache/System/Library/Audio/Plug-Ins/HAL/BTAudioHALPlugin.driver`

| 文件 | 大小 (B) | 权限 | SHA-256 |
|---|---:|---:|---|
| `BTAudioHALPlugin` | 783,888 | `0755` | `bcc154f697dead3d17691b6cb0fc9a2cb0cc52afd32bcfb4dc732b6cd5cb6d6b` |
| `Info.plist` | 1,339 | `0644` | `f29d81e8a587fd6ef60eac3b0951bedbb4d5b9b73c58c190565078e576a63c21` |
| `SpatialAudio.loctable` | 2,157 | `0644` | `b14e35b52dc3fd6009ed4f1364c1a195bf501efc19d67ff0cec056cb812ba267` |
| `_CodeSignature/CodeResources` | 2,467 | `0644` | `3c727b0f043e463c0227db49cef54c5567715986d08a46c98923c9bb73585e5a` |

## 3. 架构与 `pack_trial118.py` 集成接线（零 `system-zh.apfs` / 零内核 / 零 `init.c` / 零 `cmdline` 改动）

由 [build_btaudio_t118.py](file:///H:/nx789j-hakios-ios26/scripts/userland/build_btaudio_t118.py) 将原版 Apple 签名的 `BTAudioHALPlugin.driver` 直接部署到 ramdisk `STAGE_T118/hal/BTAudioHALPlugin.driver`（紧邻 `RedwoodAudio.driver -> /redwood/lib/RedwoodAudio.driver`）。启动时 `init.c:512` 的现有 `bind_dir("/hal", "/flash/System/Library/Audio/Plug-Ins/HAL")` 自动同时暴露两个 HAL 插件：
- **不重编/不重刷 5.3 GiB `system-zh.apfs`**；
- **不改 `init.c`、不改 XNU 内核、0 B `cmdline` 增量**；
- **仅增 `+282.0 KiB` ramdisk 压缩载荷**（`trial-117v3` 剩余空间 `>51 MiB`）；
- **不占 `/redwood/lib` ramfs 内存**（驻留只读 APFS `root_device`）；
- **安全门控**：`stage_btaudio_into_ramdisk()` 强制断言仅允许 `RedwoodAudio.driver` + `BTAudioHALPlugin.driver`，严禁任何 Apple 硬件 HAL 进入 `/hal`，并校验 `bluetoothd`/`audiomxd`/`bluetoothaudiod`/`xpc-sink` 的 `MachServices` 无冲突。

`pack_trial118.py` 仅需在 `stage_location_into_ramdisk(...)` 之后追加 2 行接线：

```python
from build_btaudio_t118 import stage_btaudio_into_ramdisk  # noqa: E402
...
btaudio_rd = stage_btaudio_into_ramdisk(STAGE_T118)
print(f"Step 22 Track A BT Audio HAL ramdisk wired: {btaudio_rd}")
```

并建议在 `manifest.json` 写入：
- `"btaudio_hal_enabled": True`
- `"btaudio_hal_binary_sha256": btaudio_rd["binary_sha256"]`
- `"btaudio_hal_zlib_bytes": btaudio_rd["bundle_zlib_bytes"]`

## 4. 宿主验证与 `trial-118` 单次冷启真机验收清单

### 宿主验证命令
```bash
wsl python3 /mnt/h/nx789j-hakios-ios26/scripts/userland/build_btaudio_t118.py
wsl python3 /mnt/h/nx789j-hakios-ios26/scripts/kernel/test_btaudio_t118_host.py
```

### 真机冷启验收项
1. `ls -la /System/Library/Audio/Plug-Ins/HAL/` 同时列出 `RedwoodAudio.driver` 与 `BTAudioHALPlugin.driver`（无其他 Apple 硬件 HAL）。
2. 未连耳机时：`/redwood/bin/sound_test route` 正常显示 `Speaker "扬声器"`，零 crash、零 XPC 风暴、`fan_duty=0`。
3. 连接 Sony `INZONE H9 / INZONE H7` 后：
   - `/redwood/bin/sound_test route` 显示蓝牙耳机 A2DP 路由为活动输出（控制中心音轨图标切换为耳机）；
   - 播放媒体时音频从蓝牙耳机清晰输出且无卡顿/变速（手机扬声器 `AW88261` 保持静默关闭）；
   - `hw.nx789j_bt_stats` 显示 `baud=3200000`, `nvm=gngbtnv20.b24`, `s3(..., acl=<持续递增>/<持续递增>, hwe=0, ref=0/0:0)`, `shared_rails_touched=0`。
4. 断开耳机后：音频路由平滑切回 `Speaker`，~2s 关机与 `nx789j_bt=0` 逃生门零回归。
