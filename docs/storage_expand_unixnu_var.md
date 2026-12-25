# NX789J iOS 26 自定义容量与无损扩容指南（A+B 全动态分区支持）

本文档说明如何在红魔 10 Pro（`NX789J`，256 GB / 512 GB / 1 TB UFS 均免重编支持）上：
- **新用户（零空间浪费）**：首次安装时**自主选择任意容量**（如 `64 GiB` / `96 GiB` / `128 GiB` / `256 GiB`）——既可直接只建 **1 个 `unixnu` 分区（路线 B）**，也可建 **`14 GiB unixnu` + 任意大小 `unixnu_var`（路线 A）**；
- **老用户（无损扩容）**：在不损坏 Android `/data`（F2FS + `dm-default-key`）且不丢失已有 iOS `/private/var` 数据的前提下，新增独立分区 **`unixnu_var`（`sda14`）** 无损在线扩卷；
- **二次扩容**：说明首次划分较大容量（如 `128 GiB`）后，日后若仍不够用时的无损二次扩容路径。

---

## 一、A + B 全动态分区布局对比（同一份镜像全部免重编支持）

| 方案 | 分区结构 | 空间利用率 | 新用户推荐度 | 日后二次无损扩容 |
| :--- | :--- | :---: | :---: | :--- |
| **路线 A（推荐）：动态双分区** | 尾部 `unixnu`（`14 GiB` 仅放只读系统卷，老用户保留原 `32 GiB` 亦 100% 兼容）+ 前方 **`unixnu_var`（`4–512 GiB` 任选）** | **0 GiB 浪费**（新用户建 `14G + N G`） | ★★★★★ | 只动 `unixnu_var`，完全不碰只读系统分区 |
| **路线 B：单分区动态大小** | 只建 **1 个 `unixnu`**（`18–526 GiB` 任选，如直接建 `128 GiB`）：前 `14 GiB` 永久硬件只读放系统卷，`[14 GiB, 分区末尾)` 全量自动做 `/private/var` | **0 GiB 浪费** | ★★★★☆（步骤最少） | 需将整分区左移（含 `7.72 GiB` 系统卷） |

> **四层硬件写锁如何兼顾“免重编自定义大小”与“绝对安全”？**
> 1. 引导器（`loader/loader.c`）与内核（`redwood_ufs.c`）各自独立校验 GPT CRC、LUN 0 唯一分区名、严格位于 `userdata` 之后（`> userdata_last`）、`>= 4,350,760`（绝对越过所有系统/persist/super/metadata 分区）、与 LUN 0 所有其他分区零重叠、严格位于 GPT 可用区 `<= last_usable`；
> 2. **路线 A** 存在唯一 `unixnu_var` 时优先武装 `unixnu_var` 并将 `unixnu` 全盘锁死只读；**路线 B** 无 `unixnu_var` 时仅放行 `unixnu` 的 `[14 GiB, end)`，前 `14 GiB` 只读 APFS 与 `LUN 5 (sdf)` 永久不可写。
> 3. **256 GB / 512 GB / 1 TB 全容量通吃**：不再硬编码 512 GB 机型的起始 LBA 或唯一 GUID，任何容量版本直接按本指南分区即可使用同一份预编译镜像。

---

## 二、硬性安全红线（操作前必读）

1. **严禁触碰 Slot B（`boot_b`/`vendor_boot_b`）与 `LUN 5`（`/dev/block/sdf`：`modemst1`/`modemst2`/`fsg`/`fsc`/`ztecfg`）**。
2. **必须先完整备份原厂 GPT 与 F2FS 超级块到电脑**：包含 `/dev/block/sda` 首尾 34 扇区、`/dev/block/dm-XX`（`userdata`）前 16 KiB。
3. **Android 端剩余空间余量**：目标缩容大小 `N GiB` 必须满足 `Android 可用空间 >= N GiB + 20 GiB`（预留内核在线搬移尾段 F2FS 块与系统运行缓冲）。
4. **“在线缩容 + 更新 GPT”必须在同一次 Android 开机周期内连续完成，中间严禁重启！**
   - 内核执行 `F2FS_IOC_RESIZE_FS` 成功并校验超级块 `blocks <= 新 sda12 块数` 后，立刻写入新的主/备 GPT 并做全量回读校验；
   - 紧接着**先重启回 Android `_b`**，确认 Android 正常开机且 `dmesg` 无任何 F2FS 报错后，再继续操作 iOS。

---

## 三、场景 A：已有 iOS 数据用户无损扩容（以扩至 `96 GiB` 为例）

全程在 **Android `_b`（Root）** 下通过电脑执行。

### 第 1 步：编译零依赖 F2FS 缩容工具并备份 GPT

仓库内置了 freestanding 零 libc arm64 工具 [`scripts/host/nx789j_f2fs_resize.c`](../scripts/host/nx789j_f2fs_resize.c)，它会在执行前强制校验 `/dev/block/sda12` 与 `dm-default-key` 零偏移等长映射、双份 F2FS 超级块一致及可用空间余量，且绝不打印密钥或修改 GPT。

在 Linux / WSL2 中交叉编译（或使用带 `aarch64-linux-gnu-` / `clang` 的环境）：
```bash
clang --target=aarch64-linux-gnu -O2 -ffreestanding -nostdlib -fno-stack-protector -static \
  -Wl,-e,_start -Wl,--build-id=none \
  scripts/host/nx789j_f2fs_resize.c -o nx789j-f2fs-resize
```

备份当前 GPT 与超级块到电脑（示例目录 `./gpt-backup/`），并确认目标 `dm-*` 节点：
```bash
mkdir -p ./gpt-backup
adb shell "su -c 'sgdisk -p /dev/block/sda; ls -l /dev/block/by-name/userdata /dev/block/by-name/unixnu; df -h /data'"

# 查找 /data 对应的 dm 设备（如 /dev/block/dm-59）
DM_DEV=$(adb shell "su -c 'awk \"\\\$2==\\\"/data\\\"{print \\\$1}\" /proc/mounts | head -n 1'" | tr -d '\r')
echo "DM_DEV=$DM_DEV"

# 备份 sda 主/备 GPT 与 F2FS 超级块（二进制安全拉取）
adb exec-out "su -c 'dd if=/dev/block/sda bs=4096 count=34 2>/dev/null'" > ./gpt-backup/sda-gpt-head-before.bin
TOT_4K=$(adb shell "su -c 'expr \$(blockdev --getsize64 /dev/block/sda) / 4096'" | tr -d '\r')
adb exec-out "su -c 'dd if=/dev/block/sda bs=4096 skip=\$((${TOT_4K} - 34)) count=34 2>/dev/null'" > ./gpt-backup/sda-gpt-tail-before.bin
adb exec-out "su -c 'dd if=${DM_DEV} bs=4096 count=4 2>/dev/null'" > ./gpt-backup/dm-f2fs-sb-before.bin
```

### 第 2 步：探测内核 `F2FS_IOC_RESIZE_FS` 支持并执行在线缩容

将工具推送至 `/data/local/tmp/` 并先做只读 `status` 与 `probe`（期望返回 `-22 EINVAL => IOCTL_SUPPORTED`）：
```bash
adb push nx789j-f2fs-resize /data/local/tmp/nx789j-f2fs-resize
adb shell "su -c 'chmod 755 /data/local/tmp/nx789j-f2fs-resize'"
adb shell "su -c '/data/local/tmp/nx789j-f2fs-resize ${DM_DEV} status'"
adb shell "su -c '/data/local/tmp/nx789j-f2fs-resize ${DM_DEV} probe'"
```

计算目标 4K 块数（假设要划出 `N` GiB，例如 `N=96` 则 `SHRINK_BLKS = N * 262144 = 25,165,824`）：
- `OLD_SDA12_BLKS` = `blockdev --getsize64 /dev/block/sda12` ÷ `4096`（512 GB 标准为 `111,131,608`）；
- `NEW_SDA12_BLKS = OLD_SDA12_BLKS - SHRINK_BLKS`（96 GiB 时为 `85,965,784`）；
- `REQ_F2FS_BLKS`：按 F2FS `sec_blks`（通常 `512` 块 = 2 MiB）向下对齐至 `<= NEW_SDA12_BLKS - 256`（96 GiB 时取 `85,965,312`，最终内核实际收缩后 `sb_after.blocks = 85,965,523 <= 85,965,784`）。

执行在线缩容（期间手机勿断电或重启，搬移几十 GiB 尾段数据通常需 3–10 分钟）：
```bash
adb shell "su -c '/data/local/tmp/nx789j-f2fs-resize ${DM_DEV} shrink <REQ_F2FS_BLKS> <NEW_SDA12_BLKS>'"
# 必须看到：SHRINK_VERIFIED_OK
```

### 第 3 步：在同一开机周期内更新 GPT 创建 `sda14` (`unixnu_var`) 并重启验证 Android

确认上一步输出 `SHRINK_VERIFIED_OK` 后，立即离线基于 `./gpt-backup/sda-gpt-head-before.bin` 修改 GPT（或用 `sgdisk` 精确操作）：
- `sda12`（`userdata`）：起始 LBA 保持不变（`4,350,760`），结束 LBA 改为 `OLD_SDA12_END - SHRINK_BLKS`（96 GiB 时为 `90,316,543`）；
- `sda13`（`unixnu`）：**完全保持原样不动**（`115,482,368..123,870,975`）；
- `sda14`（`unixnu_var`）：类型 GUID `0FC63DAF-8483-4772-8E79-3D69D8477DE4`（Linux filesystem），起始 LBA = `NEW_SDA12_END + 1`（96 GiB 时为 `90,316,544`），结束 LBA = `115,482,367`（精确 `N GiB`），名称 UTF-16LE `unixnu_var`；
- 重算主/备 GPT Header CRC32 与 Partition Array CRC32，写入 `/dev/block/sda` 首尾扇区并逐字节读回验证 SHA-256，运行 `sgdisk -v /dev/block/sda` 确认无误。

**紧接着先重启回 Android `_b` 验证**：
```bash
adb reboot
# 等待回到 Android 桌面后验证：
adb shell "su -c 'ls -l /dev/block/by-name/userdata /dev/block/by-name/unixnu /dev/block/by-name/unixnu_var; df -h /data; dmesg | grep -i f2fs | tail -n 20'"
```
确认 Android `/data` 正常挂载、应用与数据完好、`/dev/block/by-name/unixnu_var -> /dev/block/sda14` 且精确为目标字节数后，再继续第 4 步。

### 第 4 步：位一致迁移旧 18 GiB HFSX 数据至 `sda14`

保持在 Android `_b`，将 `sda13 [14 GiB, 32 GiB)` 原封不动镜像至 `sda14 [0, 18 GiB)`，并做全量 18 GiB SHA-256 比对（此过程对 `sda13` 全程只读）：
```bash
adb shell "su -c 'dd if=/dev/block/sda13 of=/dev/block/sda14 bs=4194304 skip=3584 count=4608 conv=fsync && sync && blockdev --flushbufs /dev/block/sda14'"

# 全量 18.000 GiB SHA-256 逐比特验证（两者必须完全相等）
adb shell "su -c 'dd if=/dev/block/sda13 bs=4194304 skip=3584 count=4608 2>/dev/null | sha256sum'"
adb shell "su -c 'dd if=/dev/block/sda14 bs=4194304 count=4608 2>/dev/null | sha256sum'"
```

### 第 5 步：刷入支持 `unixnu_var` 的新版 `vendor_boot.img` 并自动在线扩卷

按 README 第五节第 5 步使用 `run_stage1_trial.py` 以 Slot A 单次试跑（`retry=1`）刷入新版 `vendor_boot.img` 并冷启进入 iOS 26：
- 引导器自动武装 `unixnu_var` 并将 `unixnu` 锁为全盘只读；
- PID-1 `init` 挂载已有 18 GiB HFSX 卷后，自动调用 `fsctl("/private/var", HFSIOC_RESIZE_VOLUME, &dev_bytes, 0)` 触发 XNU `hfs_extendfs()` 在线扩展位图与备用卷头（实测耗时 ~230 ms，日志可见 `hfs_extendfs: extended "Data" to 25165824 blocks (was 4718592 blocks)`）；
- 进入桌面后在 `hot.py` 中运行 `df -h /private/var` 即可看到完整容量（如 `96Gi` 总 / `81Gi` 可用）。

---

## 四、场景 B：全新安装直接自选任意容量（零空间浪费）

如果你是首次部署 iOS 26，建议一步到位选好自己需要的容量（例如 `96 GiB` / `128 GiB` / `160 GiB`），两种方式均**零空间浪费、免重编镜像**：

- **方式 B1（推荐，路线 A 动态双分区，最方便日后独立维护）**：
  1. 在 LUN 0 尾部划出 **`14 GiB`（`15,032,385,536 B`，或 `16 GiB`）** 的 Linux FS 分区命名为 **`unixnu`**（仅放只读 `system-full-t119.apfs`）；
  2. 在 `userdata` 与 `unixnu` 之间划出任意自定义大小 **`N GiB`（`4–512 GiB`，4K 对齐）** 的 Linux FS 分区命名为 **`unixnu_var`**；
  3. 刷入系统镜像与新版启动镜像后，首次开机自动按 `N GiB` 全盘格式化 HFSX+Journal（`>= 32 GiB` 自动用 `-J 32M`）。
- **方式 B2（最省事，路线 B 单分区动态大小）**：
  1. 直接在 LUN 0 尾部划出 **1 个**任意自定义大小（`>= 18 GiB`，例如 `128 GiB`）的 Linux FS 分区命名为 **`unixnu`**（不建 `unixnu_var`）；
  2. 刷入系统镜像（写入前 `7.72 GiB`）与新版启动镜像后，首次开机自动把 `[14 GiB, 分区末尾)`（如 `114 GiB`）全部格式化为 `/private/var`（前 `14 GiB` 永久硬件只读）。

> 注：采用 `14 GiB unixnu` 时无需额外刷入旧 `20 GiB` 偏移的 `hkfont01.bin`（CJK 字体已原生持久化保存在 `/private/var/hakios_fonts`）。

---

## 五、二次扩容说明（如已分 `128 GiB` 后日后还想扩到 `192 GiB`）

因为 Android `userdata` 始终位于 iOS 分区的**左侧（低 LBA）**，再次缩容安卓腾出的空间（如 `+64 GiB`）会出现在现有 iOS 分区左侧，而 HFSX 在线扩卷（`hfs_extendfs`）只能向**右侧（高 LBA）**增长。因此二次扩容同样完全可行，流程为：
1. 在 Android `_b` 用 `nx789j-f2fs-resize` 将 `userdata` 再缩小 `+64 GiB`；
2. **先将现有 iOS 数据分区整卷备份到电脑**（强烈建议，防搬移中途断电损坏；无断电风险时也可按低→高地址顺序左移 `64 GiB`，因目标地址 `<` 源地址不会覆盖未读区）；
3. 更新 GPT 将该分区起始 LBA 左移 `64 GiB`、结束 LBA 不变（总容量变为 `192 GiB`，原数据位于前 `128 GiB`，右侧多出 `64 GiB`）；
4. 开机进 iOS 26，`init` 自动执行 `HFSIOC_RESIZE_VOLUME` 在线把右侧 `64 GiB` 无损并入 HFSX（路线 A 只搬 `unixnu_var` 不碰系统卷，路线 B 需连同前 `7.72 GiB` 系统卷一并左移）。

---

## 六、回滚方案

- **iOS 侧回滚**：扩容全程不写入 `sda13`，原 18 GiB HFSX 卷完好保存在 `sda13 [14, 32 GiB)`。刷回旧版 `vendor_boot.img` 或删除 `sda14` 后即可恢复使用旧 18 GiB 卷。
- **Android 侧回滚**：若在第 2 步 `shrink` 尚未改动 GPT 时取消，Android 空间与分区表完全未受影响（开机后系统仍正常，或在 Recovery 中 `resize.f2fs` 扩回）；若已写入新 GPT，切勿在 Android 使用了新空间后盲目覆盖旧 GPT，应先备份数据再调整分区表。
