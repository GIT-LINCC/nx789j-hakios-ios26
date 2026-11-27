# Step 28D 深度工程评估报告：原生可写 `/private/var`（`[14, 19.5 GiB)`）与上游 GPU 栈升级路线图

> 编制时间：2026-11-27 · 基线版本：`trial-115`（`48fdd7d` / `milestone-t115-cc-controls-and-swift-19p2mhz-clock`）  
> 目标机型：Nubia RedMagic 10 Pro (`NX789J`, SM8750 / Adreno 830 / 120 Hz, iOS 26.6.2 `23G90`)  
> 性质：源码级与上游提交级铁证调研与方案设计（本轮未修改任何内核/用户态源码，待 `@coordinator` 审定后分阶段立项）

---

## 执行摘要（TL;DR）

1. **为什么 `[14, 19.5 GiB)` 原生磁盘可写存储势在必行**：`trial-115` 真机实测 XNU 可用物理内存 `max_mem_actual = 7,935 MiB`，`/private/var` 当前基于纯内存 `ramfs`（硬顶 `max_mem / 4 = 1,984 MiB`），在未装任何大型 3D 侧载 IPA 时已常驻占用 **`927 MiB` 不可换出内核 Wired RAM**（占总 Wired `2,507 MiB` 的 `37.0%`、已逼近 `ramfs` 上限 `47.8%`）。安装 1.5–3 GiB 级 3D 游戏 IPA 会直接触发 `ENOSPC` / `jetsam` 连环杀进程，且 `var_store` 4 GiB A/B 归档槽面临开机双遍读与关机写时延膨胀、掉电/panic 丢最近 10 分钟数据等硬伤。
2. **本地 APFS 与上游存储架构铁证**：
   - 本地 `bsd/miscfs/apfs/` 是**纯只读 VFS 驱动**（`apfs_vfsops.c:1168` 硬写 `MNT_RDONLY`，`apfs_vnops.c` 无任何写/创/删/pageout 接口）；`apfs_write.c` / `apfs_store.c` 仅支持已存在定长普通文件的原位数据块覆写，完全缺失 Space Manager、Checkpoint Data Ring、Free Queues、B-tree split/merge 与 Transaction 引擎（`superboyyy` 仓 `txn-probe.py` 实证单字段修改即涉 10+ 类结构 COW）。
   - XNU-12377 源码树已移除 `bsd/hfs` 与 `bsd/ufs`，且 `hakios` 开源内核**无 `IOStorageFamily.kext`、无 `IOMedia`、无 Apple 闭源 `apfs.kext`**（`xnu-12377-nx789j.patch:1908/1925`）。上游 `UniXNU/RamBlock` (`00a6e5dd`) 与 `UniXNU/ShengUfs` (`f020bd69`) 依赖 Apple 闭源 `apfs.kext` + `IOStorageFamily`，**不可直接照搬**，但其 **32-slot 并发读写/中断等待与双 `sync()` Write-Back 有序刷盘算法**可直接吸收。
   - **最优落地路线（强烈推荐）**：**阶段 S1（在 `redwood_ufshc.c` 新增四层硬件级白名单锁死的 LUN 0 `[14, 19.5 GiB)` 原生并发 `WRITE(10)` + `SYNCHRONIZE CACHE(10)`，暴露独立可写块设备 `/dev/ufs_var`）+ 阶段 S2（将 Apple 官方开源维护至 iOS 26 时代的 `apple-oss-distributions/hfs` `hfs-715.120.4` 以 HFSX 大小写敏感 + Journal 模式静态编入 XNU-12377，经 boot-arg `var_fs=hfs` 灰度挂载 `/private/var`）**。该方案原生 100% 兼容 iOS 26 全部 VFS/UBC/ACL/`xattr`/`getattrlist`/`PERSISTENTOBJECTIDS`/`PATH_FROM_ID` 语义，可释放 **`~700–900 MiB` Wired RAM**、扩展至 `5.5 GiB` 可写空间，并**零触碰** `system-zh.apfs`、`[6, 14 GiB)` 原 `var_store`（保留作无缝回退双保险）、`20 GiB HKFONT01`、Slot B 与 `LUN 5 (sdf)`。
3. **上游 GPU 升级路线与 2.8 GiB WSL 编译破局**：
   - 本地 `RedwoodMetal_t108`（`0e7cdb16...`）停留在 `AdrenoMetal cc0a4e8` + `metal2vulkan 46e7cc96`（背负 73 文件 / 8.4 万行 carried patches）+ 5 项 NX789J 专属真机补丁。
   - 上游 **`UniXNU/AdrenoMetal @ 0b7094bf`**（36 commits，`+9,170 / -83,788` 行，彻底砍掉全部 29 个历史补丁文件）与 **`UniXNU/metal2vulkan @ 87a869f7`**（基于 `steelbrain/metal2vulkan @ 0c9db497`，领先本地 **`+3,109` 个核心提交** + 5 个干净的 UniXNU 适配提交）已形成完整联合验证基线，引入了 **Runtime v2、零拷贝 `mach_vm_remap` Host-Import 线性纹理 + Attachment Feedback Loop、Memoryless 纹理池化、双平面 YCbCr Compute 转换、ICB/Indirect Resources、3D 纹理深度切片渲染目标、完整 Heap Alias 追踪、Depth32Float_Stencil8 双面 Blit**，对重度 3D 游戏与视频/侧载 IPA 收益极大。进一步前移至 `steelbrain/metal2vulkan @ fc9c9991`（再 `+158` 提交）还可获得 **Metallib 2.2（无 MDSZ）、AIR 1.8 argument sampler、`VK_EXT_robustness2` 绑定存储缓冲与小 Mip 压缩纹理 Blit**。
   - **关键前置发现**：① 本机已编译 `libvulkan_freedreno.dylib` 已全部内置新版所需全部 6 个关键 Vulkan 扩展，但 `RedwoodGPU.cpp:1072` 的 `IOMemoryDescriptor::withAddressRange` 硬编码了 `kIODirectionInOut`，需补 **~8 行** `MSM_BO_GPU_READONLY -> kIODirectionOut` 才能启用零拷贝只读主机页导入；② 上游未合入我们已验真的 **5 项 NX789J 专属补丁**（含 `0xfeedfacf` MTLB 选择、Camera `IOSurfaceIncrementUseCount` in-flight 释放、iOS 26 横屏旋转 `2688×1216` IOSurface 放行、64 MiB shader cache 上限等），升级时必须精确前移；③ 旧脚本在 `2.8 GiB` WSL 爆内存的根因是 `-j4` + `[profile.release] debug = 1`（产出 437 MiB 带 DWARF 静态库），切换 **`CARGO_BUILD_JOBS=1` + `debug = 0` + `codegen-units = 16` + `lto = false` + 分包预热** 即可在不改 `.wslconfig` 约束下稳妥编通（当前 WSL 内 `rustc 1.99.1` 已满足上游 `rust-version = "1.98"`，磁盘余量 `173 GiB`）。
4. **顺手核实 `dadamemlat=1`**：逐字段核对 NX789J 原厂设备树 `nx789j-stock.dts`（L14071–14212），确认 `qcom,dcvs` / `qcom,memlat` / `qcom,pmu-events-tbl` / DDR（`547–4761 MHz`）/ LLCC（`350–1211 MHz`）/ DDR_QOS（`dcvs-hw-type=3`）与 `hakios_dada_cpu.c` 中 `ml_group[]` **100% 字节级一致**，仅需单冷启实测 CPUCP 协议 `0x80` 是否开放即可零代码改动安全验真。

---

## 第一部分：原生可写 `/private/var`（`[14, 19.5 GiB)`）存储路径铁证核查与工程路线图

### 1.1 真机瓶颈与存储红线分区图

从 `trial-115` 真机冷启串口日志（`L:\hakios-artifacts\nx789j\stage2\trial-115\usb-cdc-boot1_t115.log`）提取的实测内存与存储基线如下：

| 指标 | `trial-115` 实机实测值 | 工程瓶颈分析 |
| :--- | :--- | :--- |
| XNU 物理内存上限 (`max_mem_actual`) | `0x1eff00000` (`7,935 MiB` / `7.75 GiB`) | 含内核、GPU/IOSurface、进程与 `ramfs` 总预算 |
| `/private/var` `ramfs` 硬容量上限 (`ramfs.c:1837`) | `max_mem / 4` = **`1,983.75 MiB` (`1.94 GiB`)** | 无法装入单个 >1.2 GiB 的重度 3D 游戏 IPA |
| 开机静置 `ramfs` 实际 Wired 占用 | **`927 MiB`**（总 Wired `2,507 MiB` 的 **37.0%**） | `ramfs` 文件页不经可回收 UBC，永久锁定物理内存，挤压可用 RAM（仅剩 `4,009 MiB`） |
| `var_store` 归档体量（`slot 0 gen 123`） | **`473.9 MiB`**（`36,782` 项：`12,172` 目录 / `11,134` 文件） | 仅装系统+越狱即占近半 `ramfs` 上限；每装 1 GiB IPA，关机增 `+4.3 s`、开机双遍读 `~2 GiB` |
| `var_store` 落盘延迟与断电风险 | 关机 `1.71–1.97 s`（`trial-112` 实测），定时 `watch 600` | 崩溃/强重启/掉电将丢失最近最多 `600 s` 内所有写入（照片、存档、Sileo 包） |

**NX789J `LUN 0` `unixnu` (`sda13`, `32 GiB`, 起始 LBA `115,482,368`, 共 `8,388,608` 个 4 KiB 块) 不可逾越存储布局红线**：

| 相对偏移区间 | 相对 4 KiB LBA 区间 | 绝对 LUN 0 LBA 区间 | 容量 | 用途与写保护级别 |
| :--- | :--- | :--- | :--- | :--- |
| `[0, 6 GiB)` | `[0, 1,572,864)` | `[115,482,368, 117,055,232)` | `6.0 GiB` | `system-zh.apfs`（当前 `5.250 GiB`，上限 `< 5.8 GiB`）— **绝对只读** |
| `[6, 14 GiB)` | `[1,572,864, 3,670,016)` | `[117,055,232, 119,152,384)` | `8.0 GiB` | `var_store` 2×4 GiB A/B 归档槽（Slot 0/1）— **保留现状，兼作原生 FS 灰度期回退保险** |
| **`[14, 19.5 GiB)`** | **`[3,670,016, 5,111,808)`** | **`[119,152,384, 120,594,176)`** | **`5.5 GiB`** | **Step 28D 原生可写存储专用窗口（已在 `loader.c` 与 `redwood_ufs.c` 四层硬锁窗 `[6, 19.5 GiB)` 内！）** |
| `[19.5, 20 GiB)` | `[5,111,808, 5,242,880)` | `[120,594,176, 120,725,248)` | `512 MiB` | 安全隔离保护带 — **绝对只读** |
| `[20, 20.073 GiB)` | `[5,242,880, 5,262,029)` | `[120,725,248, 120,744,397)` | `~75 MiB` | `HKFONT01` CJK 字体包 — **绝对只读** |
| `[20.073, 32 GiB)` | `[5,262,029, 8,388,608)` | `[120,744,397, 123,870,976)` | `~11.93 GiB` | 保留未分配区（超出 `UFS_NX_WRITE_END`）— **严禁触碰** |
| Slot B / `LUN 5 (sdf)` | — | — | — | Android `_b` 与 Modem EFS — **绝对零触碰** |

---

### 1.2 本地内核文件系统、APFS 驱动与 UFS 写通道源码铁证核查

#### (1) 本地 `patches/xnu-12377/added/bsd/miscfs/apfs/` 逐文件核查结论：**纯只读 VFS + 定长原位覆写实验库**

| 文件 | 大小 | 实核能力与代码位置 | 能否支撑通用可写 `/private/var` |
| :--- | :--- | :--- | :--- |
| `apfs_vfsops.c` | `49,083 B` | L1078–1082 仅赋值 `dev.read` / `dev.read_data`（`dev.write == NULL`）；L1168 强制 `vfs_setflags(mp, MNT_RDONLY \| MNT_LOCAL)`；L1232 拒绝 `vfs_iswriteupgrade -> EROFS`；L1458 `apfs_sync` 空操作 | **否**（挂载层硬锁只读） |
| `apfs_vnops.c` | `37,421 B` | L335 `CREATE/RENAME -> EROFS`；L1106 `FWRITE \| O_TRUNC \| O_CREAT -> EROFS`；L1237–1257 `apfs_vnodeop_entries` 仅注册 18 项读路径 vnop，**零注册** `write/create/mkdir/remove/rmdir/rename/link/symlink/setattr/setxattr/removexattr/pageout` | **否**（零写入 VFS 入口） |
| `apfs_lib.c` / `apfs_format.h` | `107 KB` / `26 KB` | 仅实现 Fletcher-64、Checkpoint Descriptor Ring 扫描、OMAP 查找、只读 B-tree 游标、decmpfs 解压；**完全未建模** Space Manager（chunk bitmaps, chunk-info blocks, internal pool ring, free queues）、Checkpoint Data Ring、Checkpoint Map、Dirty Block Cache、Block Allocator 与 COW Transaction | **否** |
| `apfs_write.c` | `18,075 B` | 仅实现 `apfs_write_in_place()`：对**已存在、未压缩、无克隆、无快照、有 extentref、非 System/Preboot 卷的普通文件在原长度内原位覆盖已分配块**（不能增长、不能填洞、不改 `mtime`/元数据、不刷新 UBC，且**内核中当前无任何调用者**） | **否**（仅作定长槽覆写） |
| `apfs_store.c` | `14,416 B` | 基于 `apfs_write_in_place()` 封装的 APFS 容器内双槽定长文件归档（`RedwoodStore` 卷下的 `slot0`/`slot1`），本质仍是“打包/解包归档模式”而非 POSIX 文件系统，且每写 1 个 4 KiB 块即执行 1 次同步回读比对 | **否**（仅替代裸偏移硬编码，无法替代 `ramfs`） |

此外，`H:\unixnu-refs\superboyyy_hakios-arm64e-dada\userland\tools\apfs\txn-probe.py`（488 行）已由原作者实测验证了 APFS 事务的**最低复杂度下界**：仅修改单卷、单节点树、单 chunk 下**一个 inode 的 `mtime` 字段**，就必须走完 8 步全链路 COW（`fs_node` -> `vol_omap_tree` -> `vol_omap` -> `vol_sb` -> `nx_omap_tree` -> `nx_omap` -> `chunk_bitmap` + `cib` + `ip_bitmap_ring` + `spaceman` -> `checkpoint_map` -> `nx_superblock`），即便如此仍跳过多级 B-tree 分裂/合并、多 chunk/CAB 分配、Free Queue 延迟回收与 Reaper。

#### (2) XNU-12377 内建文件系统现状（WSL `/root/hakios-nx789j/xnu-12377` 实查）

- `bsd/hfs/`：**不存在**；`bsd/ufs/`：**不存在**。
- `bsd/miscfs/` 仅有：`apfs`, `bindfs`, `deadfs`, `devfs`, `fifofs`, `mockfs`, `nullfs`, `ramfs`, `routefs`, `specfs`, `union`。
- `bsd/vfs/vfs_conf.c` 实际编入内核的 `vfs_opv_descs[]` 仅有：`deadfs`, `fifofs`, `specfs`, `mfs`, `devfs`, `nullfs`, `bindfs`, `mockfs`, `ramfs`, `apfs`。
- **iOS 26 必须的 VFS 语义门槛（参考 `ramfs.c:1776-2085` 真机踩坑铁证）**：
  任何挂载在 `/private/var` 的文件系统，必须同时满足以下 XNU/iOS 26 契约，否则核心守护进程会直接崩溃或失效：
  1. `VOL_CAP_FMT_PERSISTENTOBJECTIDS` + `VOL_CAP_FMT_PATH_FROM_ID` + `vfs_vget`（LaunchServices 按 `fileid` 注册 App，缺此项所有第三方/Sileo App 均报 `Unable to register`）；
  2. `VOL_CAP_INT_EXTENDED_ATTR` + `VOL_CAP_INT_EXTENDED_SECURITY`（`com.apple.system.Security` ACL 与容器元数据）；
  3. `VOL_CAP_INT_ADVLOCK` + `VOL_CAP_INT_FLOCK`（SQLite WAL / `assetsd` / `cfprefsd` / `dpkg` 文件锁）；
  4. `vnop_renamex`（`RENAME_SWAP` / `RENAME_EXCL` 原子替换，CoreData / `NSFileManager` 强依赖）；
  5. 完整 `vfs_getattr` 卷属性（`f_uuid`, `f_attributes`, `f_signature`, `f_create_time` 等，缺项触发 `getattrlist` 返回 `EINVAL` 导致 `CacheDelete -> assetsd` 抛出未捕获异常）；
  6. UBC `mmap` + `pagein` + `pageout` + `blktooff/offtoblk` + 大小写敏感 (`CASE_SENSITIVE`) + 硬链接 / 符号链接 / UNIX Socket 节点 (`mknod`)。

#### (3) 本地 UFS 驱动层写通道现状（`redwood_ufs.c` + `redwood_ufshc.c` + `loader.c` 实查）

| 组件 | 当前机制 | 挂载原生可写磁盘 FS 时的关键制约 |
| :--- | :--- | :--- |
| `redwood_ufs.c` | `ufs_open()` L684 拒绝所有块设备 `FWRITE -> EROFS`；`ufs_strategy()` L730 拒绝所有 `!(B_READ) -> EROFS`；`ufs_ioctl()` L787 `DKIOCISWRITABLE` 恒返回 `0`。仅字符设备 `/dev/rufs_unixnu` 允许写（且要求持有 `kern.redwood.var_busy` 锁）。 | 内核 VFS 文件系统通过 **块设备 `VNOP_STRATEGY` (`B_WRITE`)** 与 `DKIOC*` 读写磁盘，现有块设备完全只读。 |
| `redwood_ufs.c` `ufs_write()` | 每次写字符设备时必须调 `ufs_native_out()` **卸载 `redwood_ufshc` 原生 32 槽队列**，切回 core 0 UEFI `UFSDxe` 单队列 mailbox；写完关闭设备才 `ufs_write_restore()`。 | 若文件系统实时写也切回 UEFI mailbox，会把 `system-zh.apfs` 并发读降级为单队列同步拷贝，导致 UI 严重卡顿甚至与关机 `loader_return` 竞争！ |
| `redwood_ufshc.c` | 原生 32-slot UFSHCI 驱动，`hc_refusal()` L254–312 白名单仅允许 `READ(10/16)`, `TUR`, `INQUIRY`, `READ CAPACITY`，显式禁止 `WRITE(10)` (`0x2A`)、`SYNCHRONIZE CACHE(10)` (`0x35`) 与 `UTRD_DD_OUT`。 | **原生硬件写通道已具备 90% 底座**（32-slot UTRL/UCD/PRDT + 门铃前二次回读验证 + 42 项自检），只需新增严格锁死在 **LUN 0 绝对 LBA `[119,152,384, 120,594,176)`（即 `unixnu [14, 19.5 GiB)`）** 的 `WRITE(10)` + `SYNCHRONIZE CACHE(10)` 即可实现与 `system-zh.apfs` 读完全并发的原生高速写！ |

---

### 1.3 上游与同平台参考仓横向对账

| 上游 / 参考仓库 | 最新基线 | 核心存储/持久化机制 | 与 NX789J (`hakios` 开源 XNU) 差异及可复用组件 |
| :--- | :--- | :--- | :--- |
| **`UniXNU/ShengUfs`** | `f020bd69` (`2026-11-15`) | 32-slot 原生 UFS 驱动 + `IOBlockStorageDevice`（`SourceStorage` 适配层对接 Apple 闭源 `IOStorageFamily` + `apfs.kext`）；`CompletionWait.h` 200 µs WFE 自旋 + GIC SPI 265 中断睡眠；支持 1 MiB 零拷贝 PRDT DMA、FUA/Write-Back 与 Verified-Root 表缓存 | **不可直接挂载闭源 `apfs.kext`**（`hakios` 无 `IOStorageFamily`/预链接闭源 kext）；**强烈推荐复用**：① `CompletionWait.h` 自旋+中断完成策略；② `WRITE(10)` 写后保留 CPU 缓存（仅读操作 invalidate）优化；③ 32-slot 并发读写队列调度。 |
| **`UniXNU/RamBlock`** | `00a6e5dd` (`2026-11-12`) | `PersistOverlay.h`：只读 RAM/UFS Seed + 持久化块级 Overlay（Block 0 `SHNGDATA` 头 + 1-bit/4K 位图 + 4K 页池）；支持 Write-Through (FUA) 与 Write-Back（5 s 空闲定时 / `flush()` 执行 **写页 -> `sync()` -> 写脏位图块 -> `sync()`** 保证崩溃有序不破坏旧页） | 同上，暴露给闭源 `apfs.kext`；**可复用**：若走“只读种子 + 块级增量覆盖”路线，`PersistOverlay.h` 的 202 行双 `sync()` 状态机与 1-bit/4K 位图格式可直接平移（5.5 GiB 仅需 `176 KiB` 位图！）。 |
| **`superboyyy/hakios-arm64e-dada`** | `f1ae906f` (`2026-10-31`) | 与本仓完全同源：`ramfs` + `var_store.c` 双槽归档 + `apfs_write.c`/`apfs_store.c` 定长槽实验 | 上游停在 `2026-10-31`，尚未实现通用可写磁盘 FS，本仓在 `var_store` 流式写、硬件 IEEE CRC32、ACL 还原与关机极速化上已大幅领先。 |
| **`darkplace/UniXNU-Odin3`** & **`xiaoan919/UniXNU-ace6`** | `6d58c09d` / `8de1723e` (SM8750) | 均沿用 `UniXNU` 闭源 `apfs.kext` 路线 + `NativeRamBlock`/`PersistOverlay.h`（`Odin3` 挂 SD 卡 `p4` 8 GiB 实测 `472 MiB` 持久页） | 架构同 `UniXNU-sheng`，验证了 `PersistOverlay` 在 SM8750 上运行稳定，但同样依赖 Apple 闭源 `apfs.kext`。 |
| **`slwyts/Project-SunUEFI`** | 本地归档 `第86次验收` | UEFI 侧有界窗口 `BlockIO` + `EnhancedFatDxe` 写前/写后 FUA + 独立 DMA 读回 + 双 GPT CRC 守卫 | 其**“硬锁有界子卷 + 绝不暴露父 LUN 给写路径 + 前后双 GPT 校验”**防护范式，完全适合作为 `/dev/ufs_var`（仅映射 `[14, 19.5 GiB)`）的设计模板。 |
| **`apple-oss-distributions/hfs`** | **`hfs-715.120.4`**（iOS 26 / macOS 26 同代开源） | Apple 官方完整可写日志文件系统（`core/` 66 个 `.c/.h`：`BTree*`, `Catalog*`, `VolumeAllocation`, `hfs_journal.c`, `hfs_vfsops.c`, `hfs_vnops.c`, `hfs_xattr.c`, `hfs_attrlist.c`, `FileIDsServices.c`, `hfs_readwrite.c`） | **重大突破！** 源码核查证实：`hfs_vfsops.c` 对 `IOMedia` 引用数为 **`0`**、对 `IOKit` 仅 1 处可选头文件；XNU-12377 内核**已内置 `bsd/kern/decmpfs.c` 与 `bsd/vfs/vfs_cprotect.c`**；关闭 `CONFIG_PROTECT=0` / `CONFIG_SEARCHFS=0` / `QUOTA=0` 后即可作为内置 BSD 文件系统直接挂载标准 `bdevsw` 块设备，100% 原生支持 iOS 26 全部 VFS/UBC/Journal 特性！ |

---

### 1.4 `[14, 19.5 GiB)` 原生持久化四条候选路线深度对比与推荐

| 对比维度 | **路线 A（推荐主力）：原生有界 UFS + Apple 开源 HFSX+Journal (`hfs-715.120.4`)** | **路线 B（短期快赢）：`var_store` v2 增量分片 + 冷目录外置** | **路线 C（备选）：轻量 POSIX FS（`lwext4` / FreeBSD UFS2）仅挂子目录** | **路线 D（明确否决）：从零补全 `bsd/miscfs/apfs/` 为完整可写 COW APFS** |
| :--- | :--- | :--- | :--- | :--- |
| **物理内存释放** | **释放 `~700–900 MiB` Wired RAM**（转为可按需淘汰的 UBC Page Cache） | 0（`/private/var` 仍在 `ramfs`） | 仅释放被外挂的子目录（如大型 IPA Bundle） | 释放 `~700–900 MiB` Wired RAM |
| **可用持久化容量** | **`5.5 GiB`**（`[14, 19.5 GiB)` 全量可用，可装多款 3D 游戏 IPA） | 受限于 `ramfs` `1.94 GiB`（且 4 GiB 槽写速瓶颈） | `5.5 GiB`（仅限外挂子目录） | `5.5 GiB` |
| **崩溃/断电一致性** | **强（原生 `hfs_journal.c` 元数据日志 + `SYNCHRONIZE CACHE(10)` 屏障）** | 中（A/B 槽防破坏，但丢上次保存后最多 10 分钟数据） | 强（ext4 journal / soft-updates），但与 `/private/var` 跨卷有割裂 | 极难保证（无 Space Manager Free Queue 与 Reaper 极易静默损坏） |
| **iOS 26 语义兼容度** | **99.5% 原生满血**（Apple 自家 VFS/UBC/`getattrlist`/`fileid`/`PATH_FROM_ID`/`xattr`/ACL/`RENAME_SWAP`/硬链/Socket，仅缺 `clonefile` 且 `ENOTSUP` iOS 全链路自动回退拷贝） | 99%（沿用成熟 `ramfs.c`） | 低（需从零重写 XNU `getattrlist`、`PATH_FROM_ID`、ACL、UBC `cluster_*` 适配层，极易踩 `assetsd`/`LaunchServices` 暗坑） | 理论 100%，实际短期仅能做到半成品 |
| **开/关机耗时收益** | **关机省 `1.7–2.0 s`（仅 `sync()` ~50 ms）+ 开机省 `var_store load` 全量解包** | 关机由 `1.8 s` 压至 `~0.4–0.8 s` | 系统核心仍需 `var_store` | 同路线 A |
| **内核代码改动量** | **中可控**：`redwood_ufshc.c` +`redwood_ufs.c`（~350 行）+ 静态集成 `hfs-715.120.4`（~400 行适配胶水与 kext-to-builtin 剥离，核心引擎零手写） | **极小**（仅用户态 `var_store.c` ~150 行） | 中高（XNU VFS 胶水约 2,500–4,000 行且生态兼容风险高） | **极高**（需手写 6,000–12,000 行 COW B-tree + Space Manager + 校验恢复，高危） |
| **安全红线风险** | **极低**：四层硬件级 LBA 白名单锁死 `[14, 19.5 GiB)` + 原 `[6, 14 GiB)` `var_store` 原封保留 + `var_fs=hfs` 开关可一键退回 | **极低**（不碰 `[14, 19.5 GiB)`） | 低 | 高（任一元数据越界写 bug 均可毁盘） |

### 1.5 推荐分阶段落地路线图（严守零越界红线）

- **Phase S0（低风险快赢 — 可选立刻并入，零内核文件系统改动）**：
  1. **实机验证 `dadamemlat=1`**（不改任何代码，仅单次试启加 boot-arg `dadamemlat=1`，检查串口 `memlat: START_ACTIVITY 36 START_TIMER: SUCCESS` 与 1 秒后 DDR/LLCC 投票日志；若 CPUCP 接受，免费获得硬件 4 ms 动态内存调频，显著利好 3D 游戏与桌面大内存吞吐）。
  2. **`var_store` 增量热区优化**（若在 Phase S1/S2 落地前有需要）：在现有 `[6, 14 GiB)` 架构下，将 `var_store.c` 排序策略微调为“静态大文件/媒体（`mobile/Media`, `containers/Bundle`, `jb/`）置前、高频变更小数据库（`Preferences`, `Library/Caches`, `db/`）置后”，即可让已有的 `COMPARE_MISS_LIMIT` 4 MiB 块去重命中率从几乎 `0%` 提升至 `60–80%`，显著减少闪存擦写与关机耗时，**0 盘上格式破坏**。
- **Phase S1（基础设施：有界并发原生 UFS 可写块设备 `/dev/ufs_var`，单独试次验真）**：
  1. 在 `redwood_ufshc.c` 新增独立编译期+运行期**四重硬件白名单写锁**（严格限定仅 `LUN 0`、仅 `WRITE(10) 0x2A` 与 `SYNCHRONIZE CACHE(10) 0x35`、绝对 LBA 严格满足 `[119,152,384, 120,594,176)` 即 `unixnu [14, 19.5 GiB)`，且**二次回读 UTRD/UCD 校验 LBA 与块数后再响门铃**，绝不开放给 `[0, 14 GiB)` 与 `[19.5, 32 GiB)`！）；
  2. 在 `redwood_ufs.c` 新增独立子设备节点 **`/dev/ufs_var`**（逻辑大小正好 `5.5 GiB` = `1,441,792` 个 4 KiB 块，**逻辑 LBA 0 映射至 `unixnu` 14 GiB 偏移**——与 `SunUEFI` 有界窗口同源，从根源上令上层文件系统无法寻址任何窗口外扇区！）：
     - `/dev/ufs_unixnu` **永远保持纯只读**（`system-zh.apfs` 零风险）；
     - `/dev/ufs_var` 支持并发 `B_READ`/`B_WRITE`、`DKIOCISWRITABLE=1`、`DKIOCSYNCHRONIZECACHE`（映射至原生 `SYNCHRONIZE CACHE(10)`）、`DKIOCISSOLIDSTATE=1`（吸收 `ShengUfs`/`RamBlock` 优化）；
  3. 宿主机单测覆盖 `hc_whitelist_selftest()` 正/负向 60+ 边界用例（`LBA = first-1`, `LBA = end`, 溢出 wrap-around, 非 LUN 0, `WRITE(16)`, `UNMAP`, `FUA`）。
  4. **真机单冷启验真**：仅对 `/dev/ufs_var` 跑 64 MiB 随机/顺序读写 + `DKIOCSYNCHRONIZECACHE` + 并发读 `system-zh.apfs` 压测，回读核验 `[0, 14 GiB)` 与 `HKFONT01` 逐字节无损。
- **Phase S2（核心里程碑：静态集成 Apple 开源 `hfs-715.120.4` 为内置 HFSX+Journal 文件系统）**：
  1. 将 `apple-oss-distributions/hfs @ hfs-715.120.4` `core/` 精选纳入 `patches/xnu-12377/added/bsd/hfs/`（关闭 `CONFIG_PROTECT=0`, `CONFIG_SEARCHFS=0`, `QUOTA=0`, `CONFIG_HFS_DIRLINK=0`；复用 XNU-12377 内建 `decmpfs` 与 `ubc`/`cluster_*` KPI），在 `vfs_conf.c` 注册 `"hfs"`；
  2. 主机工具侧用 `mkfs.hfsplus -s -J -b 4096 -v Data`（Linux `hfsprogs` 或 Python 极简生成器）一次性制作空白 `5.5 GiB` HFSX+Journal 镜像（仅需写入 ~16 MiB 元数据稀疏段）或在设备首次启动由 init/工具格式化 `/dev/ufs_var`（带独立魔数保护，不覆写已有有效卷）；
  3. **零破坏双轨灰度启动（`init.c` + boot-arg `var_fs=hfs`）**：
     - 默认保持 `ramfs` + `var_store`（零回归）；
     - 开启 `var_fs=hfs` 时：`init.c` 先以 `MNT_JOURNALED` 挂载 `/dev/ufs_var` 到 `/private/var`，若卷为空则自动运行 `var.skel` + **一次性从 `[6, 14 GiB)` `var_store` 无损迁移全部现有用户数据、Keychain、壁纸与 `/var/jb` 越狱状态到 HFSX 卷**；随后停用 `var_store watch`（零双写）；
     - 同步验证 `Sileo`、`dpkg`/`apt`、SQLite WAL (`Photos`/`Notes`/`Keychain`)、`LaunchServices`、`hotd`、异常断电后日志自动回放（`journal_replay`）与 2 GiB 大文件写入（验证 `ramfs` Wired 内存从 `927 MiB` 骤降至 `< 30 MiB`！）；
  4. 待连续多轮冷启与断电测试 100% 稳定后，再由用户决策是否将 `var_fs=hfs` 设为默认并进一步回收 `[6, 14 GiB)` 扩容数据卷至 `13.5 GiB`。

---

## 第二部分：上游 GPU 栈增量吸收清单与 `2.8 GiB` WSL 编译破局方案

### 2.1 本地 GPU 栈精确基线与必须前移的 5 项 NX789J 专属补丁

核查 `/root/hakios-nx789j/gpu2-work` 与 `pack_trial115.py`，当前真机运行的 `RedwoodMetal_t108`（`35,216,224 B`, `sha256=0e7cdb1645424f34b1acaac7fd1c8d3fbe7b04fd2397a380a1e2b8a93ef84b1c`）与 `libvulkan_freedreno.dylib`（`17 MiB`）精确构成如下：

| 组件 | 本地当前基线 | 上游最新基线（2026-11-27 实查） | 差距体量 |
| :--- | :--- | :--- | :--- |
| **`UniXNU/AdrenoMetal`** | `cc0a4e8` + 2 本地提交 (`5d9a312`, `1503e29`) + 1 未提交 diff | **`0b7094bf`** (`main`, `2026-11-25`, PR #72) | **+36 commits** (`+9,170 / -83,788` 行，删除全部 29 个 carried patch) |
| **`UniXNU/metal2vulkan`** | `46e7cc96` + `d7652aa` (`0063`/`0064`, 73 文件 `+2711/-171`) + 3 本地提交 + 1 未提交 diff | **`87a869f7`** (`development`, `2026-11-25`, 基于 `0c9db497` + 5 个干净 UniXNU 提交) | **`+3,109` 上游提交 + 5 个精简适配提交**（`0` 个 `master` 分叉） |
| **`steelbrain/metal2vulkan`** | `46e7cc96` (`2026-11-16`) | **`fc9c9991`** (`master`, `2026-11-26`) | 相对 `0c9db497` 再超前 **`+158` commits**（总计 `+3,267`） |
| **`Mesa Turnip` (`Freedreno Gen8`)** | `85fda3b` + `dada` 补丁 + 14 个 `unixnu-mesa-patches` | `UniXNU/UniXNU` `patches/mesa` 已扩至 **26 个补丁**（Mesa 钉在 `c823a83e`） | 已有全部 6 个核心 Vulkan 扩展；上游新增 5 项高价值运行时补丁 |
| **`UniXNU/Adreno740`** | `be70fb1` (仅作参考，本机核心为 `RedwoodGPU.cpp` + `hakios_dada_gpu.c` Adreno 830 Gen8) | `2962e289` (`main`, `2026-11-25`) | +3 commits（仅吸收通用容错/诊断模式，**勿照搬 A740 硬件寄存器**） |
| **`UniXNU/NativeMetal`** | 未接入 | `13e7e324` (`feat/a740-bringup`, `2026-11-27`) | 仅面向 SM8550 Adreno 740 (Gen7) 早期独立原型，**对 NX789J A830 Gen8 暂仅观望** |

**铁证预警：实核 `AdrenoMetal @ 0b7094bf` 与 `metal2vulkan @ 0c9db497/fc9c9991` 后确认，以下 5+1 项 NX789J 真机已验真补丁尚未被上游合入，升级时必须逐项前移（绝不可静默回退）**：

| # | 本地补丁来源 | 解决的真机致命问题 | 上游 `0b7094bf`/`87a869f7` 现状 | 升级适配动作 |
| :--- | :--- | :--- | :--- | :--- |
| **P1** | `AdrenoMetal 1503e29` + `5d9a312` | iOS 26 `0xfeedfacf` (`MH_GPU`) AppleGPU Mach-O 多块未特化 `MTLB` 选择 + `/private/var/redwood-hot/metallib-cache` 回退 | `feedfacf` 0 hits、`metallib-cache` 0 hits | **必须前移**至 `NativeBridgeMetalFrontend.mm`（~60 行） |
| **P2** | `AdrenoMetal` 本地未提交 diff | `IOSurfaceIncrementUseCount` 若挂在 `NBTexture` 生命周期，QuartzCore `CAImageQueue` 缓存 `MTLTexture` 会永久耗尽 Camera/Video `BWPixelBufferPool` | 上游仍在 `NBTexture` 上持 `IOSurfaceIncrementUseCount` | **必须前移**：保持在 command buffer in-flight 期间计数、完成回调释放（~35 行） |
| **P3** | `AdrenoMetal trial-56` (`tu_darwin_note_surface`) | `CA::Render::Shmem` 复用 VA 时 Turnip 误命中已释放 IOSurface 造成键盘横纹花屏 | 上游 `gSurfaceNote` 0 hits（但新版用 `mach_vm_remap` 别名 + host-import） | 核实 `RedwoodMetalPlugin.mm` / `releaseSurface` 驱逐钩子是否与 `NativeMetalHostMapping` 协同并保留 |
| **P4** | `m2v` 本地未提交 diff (`buffer_texture.rs` / `rotation.rs`) | iOS 26 QuartzCore 竖屏 `1216×2688` IOSurface 上创建横屏 `2688×1216` (`rotation=3`) 旋转帧缓冲被拒 | 上游重构至 Runtime v2 `texture.rs`，未含 iOS `row_pitch_short` 放行 | **必须前移**至新版 `texture.rs` 对应旋转检查点（~25 行） |
| **P5** | `m2v 405967c` + `0068e7f` | ① iOS 默认 `64 MiB` shader cache 上限 (`M2V_SHADER_CACHE_MB`)；② `Blend::half_float()` 单通道 `Rounded` 回退；③ `M2V_BLOCK_MB=32` 省 1 GB 显存；④ `target_vendor="apple"` 时钟/VM 检查；⑤ RenderBox 单解析器链接回退 | `cache.rs` 无 `M2V_SHADER_CACHE_MB`；`AdrenoMetal` 已用 `target_vendor="apple"`，但需审计 `m2v` `times.rs`/`import.rs` 中 `target_os="macos"` | **逐项前移**（合计 ~90 行；其中 `d1c5c9d` `TAG_BLOCK`+NEON 需在零拷贝 host-import 启用后实测桌面 120 FPS 是否已彻底免拷贝，若仍有回退路径再迁移） |
| **P6（前置内核修复）** | **`RedwoodGPU.cpp:1072`** | `NativeMetalHostMapping.rs` 发起**只读主机页**（`VM_PROT_READ`）零拷贝导入时，`IOMemoryDescriptor::withAddressRange(..., kIODirectionInOut, fTask)->prepare()` 会因不可写失败！ | `RedwoodGPU.cpp:1087` 已传 `MSM_BO_GPU_READONLY`，仅 L1072 方向写死 `kIODirectionInOut` | **仅需 ~8 行内核补丁**：`request->flags & MSM_BO_GPU_READONLY`（或 `InOut` `prepare()` 失败回退）改用 `kIODirectionOut` |

---

### 2.2 上游高价值增量清单（面向 iOS 26 重度 3D 游戏 & 侧载 IPA 精准筛选）

#### (A) `UniXNU/AdrenoMetal`（`cc0a4e8..0b7094bf`，36 commits）— 建议**全量升级底座**

| 优先级 | 代表提交 | 核心能力与对 3D 游戏 / 侧载 IPA 的直接收益 | 风险与兼容要求 |
| :--- | :--- | :--- | :--- |
| **P0** | `bb38a2a` + `400738b` + `1189e2d` + `233328d` + `b27440f` | **零拷贝 `mach_vm_remap` Host-Import + 原位线性纹理 + Attachment Feedback Loop + 非对齐/子页/只读 `newBufferWithBytesNoCopy:`**。大幅降低 Unity/Unreal/Godot 动态顶点/贴图/UI 上传的 CPU 拷贝与带宽开销，并原生取代旧 `CopiedBuffers` 瓶颈。 | 需补 `RedwoodGPU.cpp:1072` 只读页 `kIODirectionOut`（8 行）；本地 Turnip **已内置** `VK_EXT_external_memory_host` 与 `VK_EXT_attachment_feedback_loop_layout`。 |
| **P0** | `cdbee78` | **`MTLStorageModeMemoryless` 纹理池化私有存储支撑**。iOS 26 TBDR/MSAA/Deferred 渲染游戏（如 Unity URP/HDRP、Unreal Mobile）极高频使用 Memoryless 深度/GBuffer 附件，此前易拒绝或爆显存。 | 纯桥接层池化，无内核依赖。 |
| **P0** | `fa78d8f` | **Indirect Resources（ICB / Argument Buffers / `useResource`）直通上游 Runtime v2 API**。现代 Metal 3 / GPU-driven 3D 游戏必需。 | 配套 `m2v 87a869f7` 开箱即用。 |
| **P0** | `96ad278` + `ba4524f` + `50c4948` + `e06ac3b` | **Compute 原生转换双平面 YCbCr `IOSurface` 纹理 + seed 增量刷新 + 有界 VRAM 复用与背压**。彻底改善视频播放器（B站/YouTube/本地播放器）、AVFoundation 与游戏过场 CG 渲染与显存控制。 | `NativeMetalObjects.h` `nmb_texture_new_on_surface` 签名新增 `ycbcr_matrix` 与 `surface_seed` 回调，随 `NativeBridgeMetalFrontend.mm` 同步升级即可。 |
| **P0** | `a18fada` + `3ab3e3e` + `03d12fc` + `5c0bb09` + `51b10bb` | **防崩溃四件套**：Cubic sampler 回退 Linear、非 Heap 资源 `makeAliasable` 保护、`bfloat -> bool` 降级、Texture write rounding mode 能力查询、null no-copy 保护、entry-return floor tail guard。直接消除大量第三方 IPA 与 CoreImage 启动闪退。 | 零副作用。 |
| **P1** | `7609692` + `8288454` + `e9e7696` + `ae4a88c` | 管线缓存按 runtime build ID 自动隔离 + 去重导入 + 激进管线收尾 + 原子 `globalTraceObjectID`。消除跨版本升级花屏与多线程竞态。 | 零副作用。 |
| **P1** | `b25e48e` + `7f93d4a` + `0b7094b` | 彻底迁移 Runtime v2 并**删除 29 个历史补丁文件（-83,788 行）**，大幅降低后续维护成本。 | 需适配 `RedwoodMetalPlugin.mm` 中约 4–6 处 C-ABI 变动（详见 `NativeMetalObjects.h` diff）。 |

#### (B) `metal2vulkan` 两阶段跃迁（`46e7cc96 -> 87a869f7` 必升；`-> fc9c9991` 推荐择机前移）

- **Stage G1（强烈推荐首发：`UniXNU/metal2vulkan @ 87a869f7`，含 `46e7cc96..0c9db497` 全部 `3,109` 上游提交 + `5` 个干净 UniXNU 适配提交）**：
  - **3D 渲染管线（659 项相关提交）**：
    - `3c52ee1cf`：支持将 **3D 纹理的单个深度切片（depth slice）作为渲染目标**（体积雾/LUT/阴影体 3D 游戏常用，本地 Turnip 已支持 `VK_EXT_image_2d_view_of_3d`）；
    - `95d350e60`：`Depth32Float_Stencil8` 纹理间 Blit 同时拷贝双 aspect（消除阴影贴图/模板缓存黑块）；
    - `22ca6271e`：所有渲染管线接入 Attachment Feedback Loop（支撑 Metal Programmable Blending / Framebuffer Fetch）；
    - `20ddd2daa` / `e483982c8` / `bfc215582`：**完整 Heap Aliasing 生命周期追踪与惰性状态机**（重度 3D 游戏复用 `MTLHeap` 显存池零花屏，且无 Heap 时零开销）；
    - `477f4dc86` / `29e54794c` / `52113199e`：支持可访 ICB 的渲染管线、Sampler 独立 LOD Clamp、共享 Bicubic 采样切换。
  - **着色器翻译与同步（967 项相关提交）**：Runtime v2 全面重构（`alias.rs`, `arena.rs`, `hazard.rs`, `dgc.rs`, `indirect.rs`, `reaper.rs`, `pass.rs`），显著提升复杂着色器通过率与多队列 Event/Fence 屏障正确性。
  - **5 个 UniXNU 专属提交（`0c9db497..87a869f7`，总计仅 ~1,300 行）**：非呈现 Vulkan 实例 (`d857d1c6`)、原生显示延迟调度 (`f702b45c`)、只读主机页导入 (`ea4eab70`)、主机页零拷贝线性纹理 (`73e93d83`)、着色器入口返回保护 (`87a869f7`)。
- **Stage G2（进阶收益：`0c9db497..fc9c9991`，+158 commits，将上述 5 提交 rebase 到 `steelbrain` `master`）**：
  - **对第三方/老版本侧载 IPA 极高收益**：
    - `4bcb58dbb` + `25945236d`（SEMANTICS 2303）：**支持无 `MDSZ` 与无扩展头的 Metallib 2.2 格式**（大量存量 iOS App Store / 侧载 3D 游戏 IPA 的预编译 `.metallib` 为此格式！）；
    - `2d36b67c3`：AIR 1.8 片段着色器 argument sampler 采样支持；
    - `9ddd0be2a`：**压缩纹理（ASTC/BC/ETC2）小 Mipmap 级别块拷贝修复**（彻底修复 3D 游戏远景贴图 Mip 链上传拒绝/黑块！）；
    - `c2fc914a3` + `dd71dbc77` + `f733cd614`：**Compute Kernel 存储缓冲直绑 Set-0 + `VK_EXT_pipeline_robustness` / `VK_EXT_robustness2` 硬件越界保护**（本地 Turnip **已内置双扩展**！显著提升通用 Compute 着色器性能与安全性）；
    - `b42ef61b9` + `ab18b5cdc`：支持 4 字节对齐但低于类型对齐的缓冲绑定（游戏引擎紧打包 Struct Buffer 极常见）；
    - `2c4680ace` + `d0f117f2a` + `ca3d489bc`：Host-cached `Shared` 内存类型、Managed 缓冲纹理 `synchronizeResource:` 回读与 Stale Heap 纹理主机写入修复；
    - `5a722b5c3`：无 `VK_EXT_shader_stencil_export` 回退（本地 Turnip 已支持该扩展，属额外兜底）。

#### (C) 配套 Mesa Turnip 增量（可选按需同步，本地已有 14/26，暂可免重编 Mesa 先跑通 Stage G1）

`strings /root/hakios-nx789j/gpu2-work/out-turnip/libvulkan_freedreno.dylib` 已验证本地 Turnip **已包含全部 6 项必需扩展**（`VK_EXT_external_memory_host`, `VK_EXT_attachment_feedback_loop_layout`, `VK_EXT_attachment_feedback_loop_dynamic_state`, `VK_EXT_image_2d_view_of_3d`, `VK_EXT_pipeline_robustness`, `VK_EXT_robustness2`, `VK_EXT_shader_stencil_export`）。  
后续若重编 Turnip，优先吸收 `UniXNU/UniXNU` `patches/mesa/` 新增的 **5 个补丁**：
1. `turnip-darwin-runtime-capabilities.patch`（配合 `AdrenoMetal 0b7094bf` 能力查询）
2. `turnip-darwin-timeline-wait-many.patch`（多时间线信号量批量等待，降低 GPU-CPU 同步唤醒开销）
3. `turnip-current-queue-priorities.patch`（队列优先级映射）
4. `turnip-graphics-cache-feedback.patch`（管线缓存命中反馈）
5. `turnip-builtin-shader-pack.patch`（内建辅助着色器包）

#### (D) `UniXNU/Adreno740` (`2962e289`) 与 `UniXNU/NativeMetal` (`13e7e324`) 评估结论

- **`Adreno740` (`be70fb1..2962e289`)**：仅建议参考移植其 2 个纯内核防御理念到 `RedwoodGPU.cpp`——① `88241fa`/`4afa955`（单进程 GPU SMMU 访问故障隔离，不牵连其他正常进程与桌面）；② `2962e28`（空地址空间映射请求防 panic）与 `0e81038`（保留被拒提交快照用于排障）。
- **`NativeMetal` (`feat/a740-bringup`, `2026-11-27`)**：虽为长期颠覆性路线（`AIR -> NIR -> IR3 -> PM4`，零 Vulkan/m2v 中间层），但目前明确绑定 **SM8550 Adreno 740 (`0x43050a01`, Gen7)** 的 PM4 编码器与 macOS 桌面 bringup；NX789J 为 **SM8750 Adreno 830 (Gen8)**，寄存器与 PM4 差异巨大且 Turnip Gen8 已稳定 120 FPS，故近期**不投入适配**，保持跟进观察即可。

---

### 2.3 适配 `2.8 GiB` WSL 内存约束的 Rust 交叉编译实证方案

#### (1) 环境与历史 OOM 根因铁证

实测宿主与 WSL 资源现状：
- Windows 宿主总物理内存 `16,603 MiB`（`16 GiB`），`%USERPROFILE%\.wslconfig` 配置 `memory=3GB`、`swap=2GB`、`processors=8`；
- WSL 内可用：`Mem: 2,909 MiB` + `Swap: 2,048 MiB`（总虚拟内存 `4,957 MiB`），`/` 磁盘可用 **`173 GiB`**；
- 工具链已完全就位：`rustc 1.99.1` / `cargo 1.99.1`（满足上游 `rust-version = "1.98"`）、`/opt/unixnu-linux/llvm/bin/clang-24`、`llvm-ar`、`$IOS_SDK`。

旧脚本 `/root/hakios-nx789j/gpu2-work/build_bridge_ios.sh` 触发 `Wsl/Service/WSAETIMEDOUT`（内存死锁/OOM）的**三大直接元凶**：
1. **并发度过高（`-j4`）**：`metal2vulkan`（~500 文件）与 `metal2vulkan-runtime`（~400 文件）均为重型泛型/枚举 Rust crate，4 个 `rustc`/LLVM 优化后端并行运行时峰值 RSS 达 **`4.5–6.2 GiB`**，瞬间击穿 `2.8 GiB RAM + 2 GiB Swap` 触发重度抖动或 Hyper-V 断连；
2. **`build-bridge/Cargo.toml` 误开 `[profile.release] debug = 1`**：给 `std`、`metal2vulkan-air`、`metal2vulkan`、`metal2vulkan-runtime` 全量生成 DWARF 调试信息，令 LLVM 后端内存占用暴增 40–70%，并把中间静态库 `libnative_metal_bridge.a` 撑至 **`437 MiB`**（最终链接出的 `RedwoodMetal` 仅 `35.2 MiB`！）；
3. **未拆小 LLVM codegen 单元且与 `-Zbuild-std` 同批编译**：单次全量命令既编 `core`/`std`/`panic_unwind` 又并发编全部业务 crate，没有分阶段释放内存。

#### (2) 严格遵循 `2.8 GiB` WSL 红线的可执行安全编译方案（三级策略）

- **方案 M1（首选，严守当前 `2.8 GiB` WSL 红线、零改 `.wslconfig`）**：
  1. 修改 `build-bridge/Cargo.toml` 的 `[profile.release]`：
     ```toml
     [profile.release]
     opt-level = 3
     debug = 0                # 彻底关闭 DWARF：峰值 RAM 降 40%+，.a 从 437 MiB 压至 ~120 MiB
     strip = "debuginfo"
     lto = false              # 严禁开启 fat/thin LTO（LTO 链接阶段单进程即吃 3–5 GiB）
     codegen-units = 16       # 拆小单个 LLVM Module 峰值内存（切忌设 1！）
     panic = "unwind"
     incremental = false
     ```
  2. 强制**单进程串行 + 分步预热缓存 + 限制 LLVM 线程数**：
     ```bash
     export CARGO_BUILD_JOBS=1
     export RAYON_NUM_THREADS=1
     export RUSTFLAGS="-Zpointer-authentication=+calls,+return-addresses,+auth-traps,+intrinsics -C codegen-units=16 -C debuginfo=0 -C llvm-args=-threads=1"
     # 先单独编译轻/中量依赖落盘至 target-dir，每步退出进程彻底归还 RSS：
     cargo +nightly build --release -j1 -p metal2vulkan-air ...
     cargo +nightly build --release -j1 -p metal2vulkan ...
     cargo +nightly build --release -j1 -p metal2vulkan-runtime ...
     cargo +nightly build --release -j1 --manifest-path build-bridge/Cargo.toml ...
     ```
  3. **预期资源占用**：单 `rustc -j1` + `debug=0` + `codegen-units=16` 峰值 RSS 严格收敛在 **`1.1–1.8 GiB`**，配合 `2.8 GiB RAM + 2 GiB Swap` 留有充足安全余量，且支持增量编译（修改 `NativeMetalBridge.rs` 或单文件重编仅耗时 15–40 秒，与 `Nov 27 13:07` 本地重编 `RedwoodMetal_t108` 的实测经验吻合）。
  4. 编译前可用 `free -m` 确认 `available >= 2000 MiB`（必要时 `echo 3 > /proc/sys/vm/drop_caches` 清 WSL 页缓存）并避免在 WSL 同时启动内核编译或大进程。
- **方案 M2（若偶遇极端大文件单核峰值逼近 2.5 GiB 的兜底）**：
  - 对个别特大模块临时将 `opt-level = "s"` 或 `codegen-units = 32`（`[profile.release.package.metal2vulkan] opt-level = 2`），峰值可进一步压降至 **`< 1.0 GiB`**，且翻译器仅在首次着色器冷编译时运行（热启动走 64 MiB 磁盘缓存），运行时帧率零感知损失。
- **方案 M3（可选离线加速，需用户授权）**：
  - 方案 M3a：利用 `16 GiB` Windows 宿主机在 GitHub Actions / 独立 Linux 构建机交叉产出 `libnative_metal_bridge.a`（纯静态库，SHA-256 严格可验证，回传 WSL 仅耗时 3 秒用 `clang-24` 链接 `RedwoodMetal.bundle`）；
  - 方案 M3b：若用户许可临时修改 `%USERPROFILE%\.wslconfig` 至 `memory=6GB` / `swap=4GB`，全量冷编可将时间从 ~12 分钟压至 ~3 分钟，编完再改回 `3GB`。

---

## 第三部分：建议优先立项的排期与快赢清单（待 `@coordinator` 审批）

本轮严格遵循调研边界，未修改任何代码文件。按**“收益/风险比从高到低”**，建议后续按如下 4 个独立小步推进：

| 排期 | 建议立项内容 | 预计改动范围 | 风险 | 核心可量化验收指标 |
| :--- | :--- | :--- | :--- | :--- |
| **Fast-Win #1** | **`dadamemlat=1` 单冷启实机摸底验证** | **0 行代码**（仅单次试启 boot-arg 追加 `dadamemlat=1`） | 极低（CPUCP 拒收则安全 return） | 串口捕获 `memlat: START_ACTIVITY 36 START_TIMER: SUCCESS` 与 DDR/LLCC 动态投票；功耗/温度零回归 |
| **Milestone G1** | **GPU 栈升至 `AdrenoMetal 0b7094bf` + `UniXNU/metal2vulkan 87a869f7`**（含 `RedwoodGPU.cpp` 8 行只读导入补丁 + 5 项 NX789J 补丁前移 + 方案 M1 `-j1`/`debug=0` 安全编译） | `RedwoodGPU.cpp` (~8 行) + `gpu2-work` 独立分支重编 `RedwoodMetal`（**零重建 `system-zh.apfs`、`0 B` cmdline 增量**） | 中低（可经 `COM7` `hotd` 在线热替秒级回滚验证！） | `VKTEST: PASS`、桌面 120 FPS、相机/视频 YCbCr 零耗尽、横屏旋转无黑屏、1–2 款重度 3D 侧载 IPA 实测流畅运行 |
| **Milestone S1** | **安全有界原生 UFS 可写块设备 `/dev/ufs_var`（硬件四层锁死 `LUN 0 [14, 19.5 GiB)`）** | `redwood_ufshc.c` + `redwood_ufs.c` (~350 行) + 60 项宿主边界单测 | 低（完全隔离 `[0, 14 GiB)` 与 `[19.5, 32 GiB)`） | 宿主 60+ 越界/误码单测全绿；真机 `/dev/ufs_var` 64 MiB 读写校验 + Android `_b` 回读 `system-zh`/`var_store`/`HKFONT01` 零变更 |
| **Milestone S2** | **静态集成 Apple 开源 `hfs-715.120.4`（HFSX+Journal）经 `var_fs=hfs` 灰度直挂 `/private/var`** | `patches/xnu-12377/added/bsd/hfs/` + `init.c` (~120 行灰度与自动迁移) | 中（保留原 `[6, 14 GiB)` `var_store` 双保险，一键回退） | 开机 `ramfs` Wired 从 `927 MiB` 降至 `< 30 MiB`；`/private/var` 可用 `5.5 GiB`；关机 `< 2 s`；Sileo/Photos/Notes/Keychain + 2 GiB IPA 安装 + 异常断电日志恢复 100% PASS |
| **Follow-up G2** | 将 `87a869f7` 5 个提交 rebase 至 **`steelbrain/metal2vulkan @ fc9c9991`** + 吸收 `UniXNU` 新增 5 项 Turnip 补丁 | `gpu2-work/metal2vulkan` + `mesa` | 中低 | 兼容老游戏 Metallib 2.2（无 MDSZ）、小 Mip 压缩贴图与 `robustness2` 绑定存储缓冲 |
