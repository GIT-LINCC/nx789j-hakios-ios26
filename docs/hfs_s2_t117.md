# Step 28D Milestone S2 (`trial-117` Track 3): 原生可写 HFSX+Journal `/private/var`（`var_fs=hfs`）与 `dadamemlat=1` 零代码就绪说明

## 1. 架构总览与核心原则

在 `trial-116` 完成 Milestone S1（`/dev/ufs_var` 有界可写块设备，独占 `LUN 0 unixnu` `[14 GiB, 19.5 GiB)` 共 `5.5 GiB`，`4 KiB` 扇区，原生 `ufshc_write` + `DKIOCSYNCHRONIZE -> ufshc_sync(0)`）的基础上，本里程碑将 Apple 官方开源 **`apple-oss-distributions/hfs @ hfs-715.120.4`**（Tag commit `124b970fd5390f1c2cd6f985478616a04f6eeb1f`，经远端 `git ls-remote` 确认为最新可用 Tag）静态裁剪编译进 XNU-12377 内核，并在 `userland/init.c` 提供**严格 opt-in（默认关闭、零回归）**的 `var_fs=hfs` 启动链路：

- **默认启动（未传 `var_fs=hfs`）**：100% 沿用现有 `ramfs` + `[6 GiB, 14 GiB)` `var_store` A/B 归档，零额外 syscall、零路径变化、零回归。
- **Opt-in 启动（`cmdline` 追加 `var_fs=hfs`）**：
  - 首次开机自动以 Apple 23G90 原生 `newfs_hfs -s -J 8M -b 4096 -v Data /dev/rufs_var` 格式化为 **Case-Sensitive HFSX + 8 MiB Journal**；
  - 挂载 `/dev/ufs_var` 至 `/private/var`（`MNT_NOATIME`），一次性将 `[6, 14 GiB)` 旧 `var_store` 以**严格只读（`O_RDONLY`）**方式无损迁移至 HFSX 卷并写入 `/private/var/.redwood_hfs_migrated`；
  - 在 `/redwood/bin` 可写热覆盖层将 `/redwood/bin/var_store` 软链指向 `/redwood/sbin/init` 的 HFS Standby 模式：**全程永不打开 `/dev/rufs_unixnu`、永不触碰 `[6, 14 GiB)` 旧归档**；正常关机收到 `SIGTERM` 时立即锁死 `hw.nx789j_shutdown_blank=1` + `sync()` 并在 `< 10 ms` 内退出，随后由 XNU `kern_shutdown.c -> vfs_unmountall() -> hfs_unmount() -> journal_close() -> DKIOCSYNCHRONIZE -> ufshc_sync(0)` 落盘卸载，关机同步由数十秒降至毫秒级；
  - 任意前置条件失败（`ufs_var_ready==0`、格式化/挂载/fsck 失败）自动无缝回退至 `ramfs` + `var_store`，保证永不砖机。
- **零体积膨胀**：23G90 `system-zh.apfs` 内置 `/System/Library/Filesystems/hfs.fs/{newfs_hfs,fsck_hfs,mount_hfs}` 且经 `otool -L` 确认仅依赖 DSC 系统框架，**无需改动 `system-zh.apfs` 也无需塞入 ramdisk**。

## 2. Apple `hfs-715.120.4` 静态裁剪与内置化清单

### 2.1 源码范围（`patches/xnu-12377/added/bsd/hfs/`）
- **保留**：35 个 `.c`（34 个上游核心 `.c` + 1 个纯 C `hfs_builtin.c`）+ 29 个 `.h`（28 个上游核心 `.h` + `hfs_builtin_config.h`）。
- **启用特性**：Case-Sensitive HFSX（`'HX'` v5）、`hfs_journal.c`（8 MiB 日志回放与屏障）、`HFS_COMPRESSION=1`（复用 XNU 内置 `bsd/kern/decmpfs.c`）、`FIFO=1`、`CONFIG_SECLUDED_RENAME=1`、Xattr B-tree（`NEW_XATTR=1`）。
- **静态裁剪关闭（由首行 `#include "hfs_builtin_config.h"` 强制覆盖 XNU 全局 BSD 宏）**：
  - `CONFIG_PROTECT=0`（剔除 `hfs_cprotect.c` 及 `<AppleKeyStore/AppleKeyStoreFSServices.h>` 依赖）
  - `QUOTA=0`（剔除 `hfs_quota.c`）
  - `CONFIG_SEARCHFS=0`（剔除 `hfs_search.c`）
  - `CONFIG_HFS_DIRLINK=0`
  - 剔除 kext C++ 壳 `hfs_iokit.cpp`，改由纯 C `hfs_builtin.c` 提供 `hfs_is_ejectable()` / `hfs_iterate_media_with_content()` / `hfs_get_platform_serial_number()` / `panic_on_assert` 最小桩（零 IOKit/IOMedia/AKS 依赖）。

### 2.2 Built-in XNU-12377 适配与关键 Arm64e 内核缺陷修复
1. **`HFS_BUILTIN_XNU=1` 生命周期与 sysctl 注册**：
   - `HFS_SYSCTL(...)` 直接展开为内置 `SYSCTL_##kind(...)`（写入 `__DATA,__sysctl_set`，避免 kext `__attribute__((__constructor__))`）；
   - `hfs_init()` 跳过重复调用 `decmpfs_init()`（XNU `bsd/vfs/vfs_init.c` 已在启动期初始化），改为调用 `hfs_init_zones()`（补齐 `hfs_zones[i].hz_elem_size`）并初始化 `_hfs_max_origins = _hfs_max_file_origins = 16`；
   - `hfs_journal.c` 以内核导出符号 `extern uint64_t max_mem;` 替代 kext-only `sysctlbyname("hw.memsize", ...)`；
   - `hfs_readwrite.c` 在 `XNU_KERNEL_PRIVATE` 下调用 `ubc_create_upl_kernel(..., VM_KERN_MEMORY_FILE)` 替代未声明宏 `ubc_create_upl`。
2. **修复 3 处真实 arm64e PAC 函数指针签名不匹配（`-fptrauth-function-pointer-type-discrimination`）**：
   - `hfs_journal.c`：`write_header_thread` / `finish_end_thread` 签名改为标准 `thread_continue_t`（`void (*)(void *, wait_result_t)`），移除强转；
   - `hfs.h` / `hfs_vfsops.c` / `hfs_vfsutils.c`：`hfs_scan_blocks` 签名改为 `void hfs_scan_blocks(void *arg, wait_result_t wr)`，移除强转；
   - `hfs_vnops.c`：以 `static int hfs_default_error(__unused void *ap) { return ENOTSUP; }` 替代 `(VOPFUNC)vn_default_error`（原函数签名为 `int (*)(void)`，在 arm64e 强转至 `int (*)(void *)` 调用默认 VNOP 会触发 PAC 认证崩溃）。
3. **清零内核浮点指令（`FP_ARITH=0`）**：
   - 上游 `hfs.h:151` 定义 `#define HFS_ROOTNEARLOWDISKTRIGGERFRACTION 10.5`（`double` 浮点字面量），导致 `_hfs_mountfs` 生成 `ucvtf`/`fmul`/`fcmp`；已改为纯 64 位整数 `HFS_ROOTNEARLOWDISKTRIGGERFRACTION_TENTHS (105ULL)` 与 `(... * 105ULL) / 10ULL`，全 36 个 `.o` 反汇编验证 `FP_ARITH=0`。
4. **对齐、`_FORTIFY_SOURCE=2` 跨字段安全拆分与严格告警清零（`-Wall -Wextra -Werror` 0 error / 0 warning）**：
   - `hfs_catalog.c` 6 处跨相邻结构体字段拷贝/清零（`catrec_update` 目录/文件 `userInfo+finderInfo`、`buildrecord` 目录/文件 `userInfo+finderInfo` 及 `dataFork+resourceFork`、`getcatattr` `userInfo+finderInfo`）全部拆分为逐字段 `bcopy`/`bzero`，彻底消除 XNU-12377 `_FORTIFY_SOURCE=2` 编译生成的 4 处无条件 `brk #0xbffe` 陷阱并完整保留边界检查；
   - `hfs_xattr.c:1301`（`_hfs_setxattr_internal` 内联 xattr 写入）因 `HFSPlusAttrData.attrData[2]` 为 C89 伪柔性数组导致 `_FORTIFY_SOURCE=2` 生成 `cmp x23, #0x3; b.hs brk #0xbffe`（`attrsize > 2` 必炸），改为按堆基址 `(u_int8_t *)recp + offsetof(HFSPlusAttrData, attrData)` 计算目标指针，按真实堆分配大小 `recp_size - 16` 校验；全 36 个 `.o` 反汇编 CFG 审计验证 **`uncond_brk_bffe=0` 且 `fake_flex=0`**；
   - `VolumeAllocation.c` 18 处 packed 成员取地址（`&extent->startBlock`/`&extent->blockCount`）改经对齐栈变量中转；
   - `hfs_attrlist.c` 两处 K&R 函数定义升级为 ANSI 原型；`hfs_readwrite.c` `iotypeflag` 补 `(uintptr_t)`；清理其余 `-Wmisleading-indentation` / `-Wunused-*` 告警。
5. **块设备 UPL 缓冲区映射修复（`patches/xnu-12377/added/bsd/dev/redwood_ufs.c`）**：
   - `ufs_strategy()` 此前直接将 `buf_dataptr(bp)` 传给 `ufs_var_read`/`ufs_var_write`/`ufs_read`，对 `buf_getblk()` 元数据缓冲区有效，但 HFSX 普通文件读写经 `cluster_io()` 下发的 `B_CLUSTER` UPL-backed `buf_t` 携带 `b_datap == 0` 导致空指针崩溃；
   - 新增 `ufs_strategy_io()` 在全部 `/dev/ufs_var` 读/写及只读 GPT 分区读路径统一成对调用 XNU 标准 `buf_map(bp, &io_addr)` / `buf_unmap(bp)`（对照 `bsd/vfs/vfs_bio.c` 与 `bsd/dev/memdev.c` 语义：非 `B_CLUSTER` 零开销返回 `b_datap`，UPL-backed 自动映射/卸载并加空指针防线），且无论传输成败均严格配对 `buf_unmap(bp)`。
6. **Journal Group-Commit vnode 钉死上限修复（`patches/xnu-12377/added/bsd/hfs/hfs_journal.c`）**：
   - `MASTER.arm64.bcm2837` 启动早期 `CONFIG_VNODES=1024`，而上游 `hfs_journal.c` 在 8 GiB RAM 下将 `tbuffer_size` 设为 `3 MiB` 且允许累积至 `tr->num_blhdrs < 3`（~`5.625 MiB` / ~`1,440` 个 4 KiB 块）；`graft_tree("/jb", "/private/var/jb")` 或 `dpkg`/`Sileo` 连续新建大量软链时，`journal_modify_block_end()` 对每个软链块调 `vnode_ref(vp)` 直到 `finish_end_transaction()` 刷盘才释放，直接打爆 `1024` vnode 表触发 `panic: vnode table is full`；
   - 在 `size_up_tbuffer()` 下按 `HFS_BUILTIN_XNU` 将 `jnl->tbuffer_size` 钳制至 `<= 512 KiB`（单 `blhdr` 最多 127 块，并节省 ~2.5 MiB wired RAM），并在 `end_transaction()` 引入 `journal_group_commit_allow()`：按 `min(128, desiredvnodes / 16)`（下限 `32`）限制单事务钉死块数且 `num_blhdrs >= 2` 立即刷盘，确保并发最多 2 个事务（1 个异步刷盘 + 1 个累积）总钉死 vnode 数严格 **`<= desiredvnodes / 8`**（启动期 `1024` 时 `<= 128`，永远保留 `> 896` 空闲 vnode；`configure_vnodes` 扩至 `32768` 后单事务保留 `128` 块 / `512 KiB` 批量刷盘性能）。
7. **VFS 注册补丁（`patches/xnu-12377/hfs-t117.patch`）**：
   - `bsd/vfs/vfs_conf.c`：注册 `FT_HFS = 0x68667370` (`"hfs"`, `MNT_LOCAL`, `VFC_VFSLOCALARGS | VFC_VFS64BITREADY | VFC_VFSNATIVEXATTR | VFC_VFSREADDIR_EXTENDED | VFC_VFSVNOP_PAGEINV2 | VFC_VFSVNOP_PAGEOUTV2 | VFC_VFSVNOP_SECLUDE_RENAME | VFC_VFSCANMOUNTROOT`) 及 3 张 vnodeop 表（`hfs_vnodeop_opv_desc`、`hfs_specop_opv_desc`、`hfs_fifoop_opv_desc`）；
   - `bsd/conf/files`：紧接 `bsd/miscfs/ramfs/ramfs.c` 登记 35 个 `bsd/hfs/*.c standard`（与其它 Track 的 `bsd/dev/` 补丁完全零上下文重叠）。

## 3. `userland/init.c` `var_fs=hfs` 状态机

| 阶段 | 默认（无 `var_fs=hfs`） | `var_fs=hfs` 首次启动（无 `'HX'` 头或无迁移标记） | `var_fs=hfs` 后续持久化重启（存在 `.redwood_hfs_migrated`） |
|---|---|---|---|
| 卷探测/格式化 | 跳过 | 读 `/dev/rufs_var` 块 0 offset `1024` 校验 `'HX'` v5 `4096 B` + `kHFSVolumeJournaledMask`；无效则 `newfs_hfs -s -J 8M -b 4096 -v Data /dev/rufs_var` 并复检 | 校验 `'HX'` v5 `4096 B` + Journal 通过，直接挂载 |
| 挂载与自愈 | `mount("ramfs", "/private/var", ...)` | `mount("hfs", "/private/var", MNT_NOATIME, &hfs_args)`（48 B ABI：`fspec="/dev/ufs_var"`, `uid/gid=0`, `mask=0755`） | 若挂载失败则自动执行一次 `fsck_hfs -fy /dev/rufs_var` 后重试；仍失败无缝回退 `ramfs` |
| 目录与迁移 | `var.skel` + `var_pack()` + `/jb` graft + `restore_var()` | `var.skel` + `var_pack()` + `/jb` graft + `pwd_mkdb` + 一次性 `/private/preboot/redwood/bin/var_store load`（**仅 `O_RDONLY` 读 `[6, 14 GiB)`**）+ `sync()` + 写 `.redwood_hfs_migrated` + `sync()` | 跳过 `var_pack()` / `var_store load`；仅清 `/private/var/{run,tmp}` 与 `/private/var/jb/{var/run,tmp}` 内容；按需补缺省空目录与 `pwd.db`，保留全部用户/越狱数据 |
| 关机路径 | `com.redwood.varstore` 打包回写 `[6, 14 GiB)` | `/redwood/bin/var_store -> /redwood/sbin/init` 进入 `var_store_hfs_standby()`：永不写 `[6, 14 GiB)`、`SIGTERM` 立即锁死 `hw.nx789j_shutdown_blank=1` + `sync()` `< 10 ms` 退出；拒绝 `save`/`erase` | 同左；内核 `vfs_unmountall() -> hfs_unmount() -> journal_close() -> ufshc_sync(0)` 干净落盘 |

## 4. 给 `@integrator` 的 `trial-117` 精确集成清单

### 4.1 `scripts/kernel/build_kernel_t117.sh`
1. **复制内置 HFS 源码目录**（需放在 `make` 之前）：
   ```bash
   rm -rf "$XNU/bsd/hfs"
   cp -r "$REPO_WIN/patches/xnu-12377/added/bsd/hfs" "$XNU/bsd/hfs"
   ```
2. **应用 VFS 注册补丁**（独立于其它 Track，零冲突）：
   ```bash
   patch -p1 --fuzz=0 -d "$XNU" -i "$REPO_WIN/patches/xnu-12377/hfs-t117.patch"
   ```
   > 注意：`bsd/conf/files` 新增 35 个 `.c`，若复用旧 `BUILD/obj` 请确保重新触发 `config`（或按既有 `build_kernel_t116.sh` 删除 `Makefile`/强制重跑 `bsd` 配置），使 `bsd/hfs/*.c` 自动编入 `mach.development.bcm2837`。
3. **重编并签名 `init_t117`**（替代 `init_t106`）：
   ```bash
   xnu-clang -arch arm64e -Os -static -nostdlib -ffreestanding \
     -fno-stack-protector -fno-builtin -Wall -Wextra -Werror \
     -I"$LIBMINI" -Wl,-e,_start -Wl,-pagezero_size,0x100000000 \
     -o "$BASE/tmp_test/init_t117" \
     "$REPO_WIN/userland/init.c" "$MINI_OBJ" "$START_OBJ"
   codesign -f -s - "$BASE/tmp_test/init_t117"
   codesign -v "$BASE/tmp_test/init_t117"
   chmod 755 "$BASE/tmp_test/init_t117"
   ```
4. **`REQUIRED_C_SYMS` 追加校验符号**：
   ```text
   hfs_vfsops
   hfs_vnodeop_opv_desc
   hfs_specop_opv_desc
   hfs_fifoop_opv_desc
   journal_open
   journal_close
   sysctl__vfs_generic_hfs
   sysctl__vfs_generic_hfs_jnl
   ```

### 4.2 `scripts/pack/pack_trial117.py`
1. `--init-bin` 切换至 `$BASE/tmp_test/init_t117`（默认 boot profile 的 `cmdline` **保持零字节增加**，不默认开启 `var_fs=hfs`）。
2. 为实机定向验证提供独立 profile（或在现网 `cmdline` 单次追加）：
   - **HFSX S2 实机验证**：在常规 `trial-117` cmdline 上追加 `var_fs=hfs`（保留 `ufs_write=1 var_store=1` 以触发首次从 `[6, 14 GiB)` 只读无损迁移）。
   - **回滚**：去掉 `var_fs=hfs` 立即无损回退至完全未被改写过的 `[6, 14 GiB)` `var_store` + `ramfs`！

## 5. `dadamemlat=1` 零代码单次真机验收清单

`patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c` 已完整合入上游 SM8750 CPUCP SCMI Vendor Protocol `0x80` (`memlat`) 驱动，**无需修改任何内核代码**即可通过 boot-arg `dadamemlat=1` 完成实机验收：

1. **推荐单次验收 cmdline 策略**：
   - **Phase 1（零风险协议握手验证）**：在现有 cmdline 末尾追加 `dadamemlat=1`（暂保留现有 `dadaddr=0x2000` 作为 BCM 兜底地板，验证 CPUCP 是否接受协议 `0x80`）。
   - **Phase 2（全范围动态降频实测）**：确认 Phase 1 成功启动 3/3 监控组后，去掉 `dadaddr=` 仅保留 `dadamemlat=1`（见 `hakios_dada_cpu.c:594-597`：`memlat_running` 时自动关闭静态 BCM 投票，同时 `L755` 自动让位 `ddr_dynamic`，由 CPUCP 硬件计数器按负载自主将 DDR/LLCC 压至空闲 `547 MHz` 地板）。
2. **串口（COM7）预期验收特征（开机约 15 s 后 `cpu_thread` 打印）**：
   - 成功路径：
     1. `memlat: vendor protocol 0x80 version 0x...`
     2. `memlat: PROTOCOL_MESSAGE_ATTRIBUTES: SET_PARAM SUCCESS, GET_PARAM SUCCESS, START_ACTIVITY SUCCESS, ...`
     3. `memlat: SET_PARAM 18 COMMON_EV_MAP ...: SUCCESS`
     4. `memlat: SET_PARAM 16 SET_MEM_GROUP {DDR, LLCC, DDR_QOS} ...: SUCCESS`（`DDR_QOS` 自动尝试 `hw_type=2` 并兼容回退 `3`）
     5. `memlat: START_ACTIVITY 36 START_TIMER: SUCCESS; 3 of 3 groups configured`
     6. `memlat: votes 1 s after the start, per monitor (MHz; DDR_QOS level): DDR ... LLCC ... DDR_QOS ...`
     7. 后续随 `governor_thread` 周期打印 `memlat: votes now, per monitor (MHz; DDR_QOS level): ...`（空闲回落、滑动/高载抬升）。
   - 安全降级路径（若 NX789J CPUCP 固件拒绝协议 `0x80`）：
     - 串口输出 `memlat not started`，`memlat_running` 保持 `false`，内核自动回退至静态 `dadaddr` + `ddr_dynamic` 调频，**零崩溃、零性能回退**。
     - （`trial-118a-v2` 实机实证：CPUCP 应答 `COMMON_EV_MAP: NOT_SUPPORTED` 后优雅退让；因此后续 `trial-118-v3` 移除 `dadamemlat=1` 省回 cmdline 空间。）

## 6. `trial-118` `dsu_unixnu=1` 用户态接线加固（`init_t118` + `var_store_t118`）

1. **`userland/init.c` (`init_t118`)**：
   - `fw_binds[]` 补齐 `{ "/hal", "/System/Library/Audio/Plug-Ins/HAL" }`，确保 `dsu_unixnu=1` 模式下 `/redwood/hal/{RedwoodAudio.driver,BTAudioHALPlugin.driver}` 对 `audiomxd` 双插件可见。
   - 首次无损迁移优先解析 `in_image("/bin/var_store")`（`dsu_unixnu=1` 下为 `/redwood/bin/var_store`），缺失时再回退 `/private/preboot/redwood/bin/var_store`。
   - 通过 `statfs64("/redwood/bin")` 识别只读 `/redwood`（`MNT_RDONLY`），不再尝试 `unlink/symlink /redwood/bin/var_store`（零 WARNING）。
2. **`userland/var_store.c` (`var_store_t118`)**：
   - 入口通过 `statfs64("/private/var")` 原生识别 `f_fstypename == "hfs"`（失败时回退 `boot_arg_is("var_fs", "hfs")`；若 `/private/var` 实际回退至 `ramfs` 则如实按 `ramfs` 放行）：
     - `watch`：直接进入 `watch_hfs_standby()`（零 `mmap`、零打开 `/dev/rufs_unixnu`、零注册 `kern.redwood.var_save`、0% 空闲 CPU；收 `SIGTERM` 立即锁存 `hw.nx789j_shutdown_blank=1` + `sync()` 毫秒级退出）。
     - `save` / `erase`：直接拒绝并返回 0，配合 `hfs_readonly_guard` 入口/打开/`device_write()` 三重锁，确保 `[6, 14 GiB)` 旧归档严格物理只读零写入。
     - `load` / `show`：放行 `O_RDONLY` 只读解包/查看，供首次无损迁移使用。
