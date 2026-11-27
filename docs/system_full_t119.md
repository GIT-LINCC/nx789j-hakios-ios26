# Step 28D Milestone S3（`trial-119`）：退役 `[6, 14 GiB)` 旧 `var_store` 并扩容近全量原厂 iOS 26 系统镜像

## 1. 背景与分区布局升级

自 `trial-118v3`（`b7b06bf`）起，NX789J 已稳定切入原生 `var_fs=hfs`（`/dev/ufs_var`，位于 `LUN 0 /dev/block/sda13` `unixnu` `[14 GiB, 19.5 GiB)` 的 `5.5 GiB` HFSX+Journal 持久数据卷），净释放 `916 MiB` Wired RAM，原 `[6 GiB, 14 GiB)` `var_store` A/B 归档区已完成历史使命。

`trial-119`（Milestone S3）将只读系统区扩展至 `[0, 14 GiB)`（硬上限 `< 13.80 GiB`），同时在 **UEFI Loader、XNU `redwood_ufs`、XNU `redwood_ufshc` 与 APFS 驱动** 四层把物理写窗下界收紧至 **`14 GiB`（相对 LBA `3,670,016` / 绝对 LBA `119,152,384`）**：

| `unixnu` (`sda13`, `32 GiB`, 起始绝对 LBA `115,482,368`) 区间 | 相对 4K LBA | LUN 0 绝对 4K LBA | 权限 | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| `[0, 13.80 GiB)`（实测 `7.720 GiB`） | `[0, 3,617,587)` | `[115,482,368, 119,099,955)` | **硬件绝对只读** | 近全量原厂 iOS 26 `system-full-t119.apfs` |
| `[13.80 GiB, 14.00 GiB)`（`204.8 MiB`） | `[3,617,587, 3,670,016)` | `[119,099,955, 119,152,384)` | **硬件绝对只读** | 前置安全保护带（实测余量 `6.280 GiB`） |
| `[14.00 GiB, 19.50 GiB)`（`5.50 GiB`） | `[3,670,016, 5,111,808)` | `[119,152,384, 120,594,176)` | **唯一允许可写窗口** | 现役 HFSX+Journal `/private/var`（`/dev/ufs_var`，含已迁移用户数据，刷盘零触碰） |
| `[19.50 GiB, 20.00 GiB)`（`512 MiB`） | `[5,111,808, 5,242,880)` | `[120,594,176, 120,725,248)` | **硬件绝对只读** | 后置安全保护带 |
| `[20.00 GiB, 20.073 GiB)` | `[5,242,880, ...)` | `[120,725,248, ...)` | **硬件绝对只读** | `HKFONT01` CJK 字体包（刷盘与运行时零触碰） |

> 物理红线保持不变：严禁触碰 `LUN 5 (sdf)`、Slot B（`boot_b`/`vendor_boot_b`）、`[14, 19.5 GiB)` 现役 HFSX 数据卷与 `[20 GiB]` `HKFONT01`。

---

## 2. 四层硬件写锁收紧详情

| 层级 | 文件 | 改动与硬锁机制 |
| :--- | :--- | :--- |
| **Layer 1: UEFI Loader** | `loader/loader.c` | `BLOCK_NX_WRITE_FIRST` 由 `1572864ULL`（6 GiB）收紧至 `3670016ULL`（14 GiB），`BLOCK_NX_ABS_WRITE_FIRST = 119152384ULL`、`BLOCK_NX_ABS_WRITE_END = 120594176ULL` 并加 `_Static_assert`；在底层 `nx_ufshc_scsi_ex()` 的 `direction == 1U` 分支新增 CDB `WRITE(10)` 0x2A 绝对 LBA/长度硬校验；`dsu_try_unixnu()` 只读映射上限收紧至 `14ULL << 30`（完全隔离 `[14, 19.5 GiB)` HFSX 与 `20 GiB HKFONT01`，`font_load` 仍通过只读 `/dev/rufs_unixnu` 读取 20 GiB）。 |
| **Layer 2: XNU Block/Char Driver** | `patches/xnu-12377/added/bsd/dev/redwood_ufs.c` | `UFS_NX_WRITE_FIRST` 由 `1572864ULL` 收紧至 `3670016ULL`，新增 `_Static_assert(UFS_NX_WRITE_FIRST == UFS_NX_VAR_FIRST && UFS_NX_WRITE_END == UFS_NX_VAR_END)`；内核在握手期即直接拒收旧 Loader 发布的任何 `l_first < 3670016` 写窗，且 `/dev/ufs_unixnu` 保持永久只读、`[0, 14 GiB)` 任何写请求返回 `EROFS`。 |
| **Layer 3: XNU Native UFSHCI** | `patches/xnu-12377/added/bsd/dev/redwood_ufshc.h` / `redwood_ufshc.c` | 编译期已硬锁 `UFSHC_NX_VAR_REL_FIRST = 3670016ULL`、`UFSHC_NX_VAR_ABS_FIRST = 119152384ULL`、`UFSHC_NX_VAR_ABS_END = 120594176ULL`（仅允许 LUN 0 `WRITE(10)`/`SYNC(10)`，UTR/UCD 敲门铃前回读校验）。 |
| **Layer 4: XNU APFS VFS** | `bsd/miscfs/apfs/apfs_vfsops.c` / `apfs_write.c` | 核验 `apfs_mount_common()` 全程不挂载 `dev.write`（构造级只读），`apfs_write_volume_ok()` 叠加拒绝 `APFS_VOL_ROLE_SYSTEM`/`PREBOOT`；`nx_size = bc * bs` 全程 64 位无 4/6 GiB 上限，原生兼容 `7.720 GiB`（至 `< 13.80 GiB`）系统卷。 |

---

## 3. 近全量原厂 iOS 26（`23G90`）策略与体积实测

脚本：`scripts/userland/build_system_full_t119.py`（支持 `--dry-run`、默认 `--remote-xiaoxin` 12 线程构建与 `--local` 本地回退）。

### 3.1 全面解除历史体积裁剪
彻底移除 `select-system.py` / `build_system_zh_t93.py` 中的 `BIG_PROGRAM=10 MiB`、`SMALL=4 MiB`、`MAX_ASSET_CATALOG=4 MiB`、`MAX_FONT=25 MiB`、`MAX_STRING_TABLE=16 MiB` 及 `SKIP_SYSTEM_LIBRARY` / `SKIP_EXT` 等过度裁剪，完整恢复原厂 `/usr/libexec/`、`/usr/sbin/`、`/usr/bin/`、`/usr/lib/`、`/usr/share/`、`/System/Library/Frameworks/`、`/System/Library/PrivateFrameworks/`、`/System/Library/CoreServices/`、`/System/Library/PreferenceBundles/`、`/Applications/`、铃声/音频调音、CoreImage LUT、Photos 资源与壁纸。

### 3.2 精准四类黑名单（共剔除 `3,959.81 MiB` / `3.867 GiB`）

| 类别 | 剔除内容 | 文件数 | 未压缩体积 | 说明 |
| :--- | :--- | ---: | ---: | :--- |
| **Cat 1** | 6 类 Apple 硬件 Audio HAL + 3 项硬冲突（`PingFangUI.ttc` / `AppleSDGothicNeo.ttc` / `CommCenter`） | `22` | `133.97 MiB` | 保留 `BTAudioHALPlugin.driver` 与 `RedwoodAudio.driver` 软链；`PingFangUI.ttc` 仍由 20 GiB `HKFONT01` VFS 重定向接管 |
| **Cat 2** | 非中英外语 `.lproj`（含 `zh_TW`/`zh_HK`/`zh-Hant`）、外语 `LinguisticData`、外语 `tokenizer`、`VoiceServices` | `17,353` | `1,354.46 MiB` | 完整保留 `zh_CN`/`zh-Hans`/`zh`/`en`/`Base`/`English` 与拼音/词库/分词器 |
| **Cat 3** | SM8750 不可用的 Apple Intelligence / ANE `.hwx`、`ImagingNetworks/`、`.mlmodelc`、`.espresso.*`、`.weights`/`.weight.bin` | `2,581` | `2,107.06 MiB` | 同步清理旧 `system.manifest` 遗留的 82 个 `*.H18.espresso.hwx`；其余旧基线文件 100% 严格超集保留 |
| **Cat 4** | 无用闭源外设固件（`usr/standalone/firmware/`、`usr/standalone/update/`、`usr/share/firmware/`） | `86` | `364.33 MiB` | 保留 `System/Library/Isp/afpp/v53/ispane.afpp`（V53 相机链路基线文件） |
| **合计** | — | **`20,042`** | **`3,959.81 MiB` (`3.867 GiB`)** | — |

### 3.3 既有定制项无损叠合
- **122 个迁移 `.metallib`**（含 6 个定制解包纯 `MTLB`）：严格覆盖于 IPSW 增量文件之上并逐个校验 SHA-256，同时保留其余 146 个原厂 `.metallib`；
- **`/jb` 越狱底座**（Procursus + `dpkg`/`apt` + `Sileo.app` + ElleKit + OpenSSH + `/bin/{chmod,cp,mkdir,mv,rm}` 链接）：经 `stage_jb_into_sysroot()` 无损注入；
- **系统引导叠层**：`stage0` → `/sbin/launchd`、原厂 `/sbin/launchd.ios`、`LaunchDaemons`、`RedwoodTriangle.app`、`RedwoodAudio.driver` + `RedwoodMetal.bundle` 软链、`System/Cryptexes/{OS,App}`、`ExclaveOS`、85 个 `dyld_shared_cache_arm64e*` 文件。

### 3.4 小新 16 线程（`--workers 12`）实测构建与校验结果
- **清单演进**：`85,344`（初始基线）/ `90,669`（`trial-114` `system-zh`）→ **`264,808`**（`+174,139` 条目，含 `160,564` 增量常规文件 + `2,705` 增量软链 + `16,950` 增量目录）
- **APFS 卷统计**（`mkapfs.py -z`，耗时 `556.6s`）：
  - `231,508` 文件、`42,922` 目录、`3,880` 软链、`2,023,861` 块 × `4096 B`（`256` free）
  - **最终镜像**：`L:\hakios-artifacts\nx789j\stage2\trial-119-input\system-full-t119.apfs`
  - **精确体积**：**`8,289,734,656 B`（`7.720 GiB`）**，距离 `13.800 GiB` 硬上限余 **`6.080 GiB`**，距离 `14.000 GiB` HFSX 数据卷余 **`6.280 GiB`**
  - **SHA-256**：`815942081d8107892a2d002d15bb8e58cf1a2a7511465e78d9cff54c3aea0cd9`
- **双引擎完整性校验**（耗时 `360.5s`）：
  - `apfsck -cw`：**`clean`**
  - `apfs-tool census`：**`278,310` 条目逐项精确匹配 `sysroot`**（0 缺失、0 多余、0 差异）
  - `apfs-tool stat` 抽检：**`86` 项必在 + `17` 项必缺 100% PASS**
  - 拉回本机 `L:\` 后端到端 SHA-256 100% 一致

---

## 4. 安全分块刷入脚本与验收指引

脚本：`scripts/host/flash_system_full_t119.py`（支持 `--dry-run` 离线校验）。

1. **刷前强校验**：核验 `size % 4096 == 0`、`size < 13.80 GiB`、`NXSB` 魔数与 `nx_block_size * nx_block_count == size`；设备侧核验 `NX789J`、`_b` 槽、`unixnu == /dev/block/sda13`（`32 GiB`）、Slot B `boot_b`/`vendor_boot_b` 黄金哈希、**`[14 GiB]` HFSX+Journal 卷头（`'HX'` v5 `4096 B` journaled）+ 头尾 1 MiB SHA-256**、**`[20 GiB]` `HKFONT01` 魔数与 1 MiB SHA-256**。
2. **分块写入**：以 `512 MiB`（`16` 块，均 `4096 B` 对齐）推送至 `/dev/nxlog-stage/chunk.bin`（`tmpfs`），每块核验 SHA-256 且硬断言 `offset + take < 13.80 GiB < 14 GiB` 后执行 `dd ... conv=notrunc,fsync`。
3. **刷后全量校验**：`sync` 后对 `unixnu[0..8,289,734,656)` 全盘回读 SHA-256 必须等于 `81594208...`；复检 `[14 GiB]` HFSX 头尾、`[20 GiB]` `HKFONT01` 与 Slot B 逐字节 100% 未变。

### 给 `@integrator` 的集成步骤（经 `@hw-verifier` 放行后）
1. **Loader 与内核单 `.o` 增量重编**：
   - 将 `loader/loader.c` 编译更新至 `/root/hakios-nx789j/out/loader-nx789j.efi`（或直接复用 `scripts/loader/build_loader_nx789j.sh`）；
   - 将 `patches/xnu-12377/added/bsd/dev/redwood_ufs.c` 与 `redwood_ufshc.h` 同步至 `$XNU/bsd/dev/`，增量重链 `mach.development.bcm2837`（仅 `redwood_ufs.o` 1 个对象变更）。
2. **Android Slot B 下执行分块刷入**：
   - 先运行 `python scripts/host/flash_system_full_t119.py --dry-run`；
   - 切入 Android Slot B 执行 `python scripts/host/flash_system_full_t119.py` 刷入 `system-full-t119.apfs`（自动验真 `[14 GiB]` HFSX 与 `[20 GiB]` `HKFONT01` 与 Slot B 无损）；
   - 同步刷入集成新 `loader-nx789j.efi` + 新内核的 `vendor_boot_a` 并执行双冷启验收。

---

## 5. 宿主回归验证汇总

执行 `python3 scripts/kernel/test_system_full_t119_host.py`（6/6 门控全绿）：
- **Gate 1**：全部自有文件纯 LF（`CR=0`），四层 `[14, 19.5 GiB)` 硬件写锁静态不变量（含 0 残留 `1572864`/`117055232`、0 `LUN 5`/`sdf`/`ml_io_unmap`）；
- **Gate 2**：ASan+UBSan C 边界单测（覆盖 `loader.c` `nx_write_range_ok` + CDB `WRITE(10)` 校验与 `redwood_ufs.c` 14 GiB 下界及旧 6 GiB Loader 拒收测试）；
- **Gate 3**：真实 `clang-18` UEFI `aarch64-unknown-windows -Wall -Wextra -Werror` + `lld-link` 编译产出 `/root/hakios-nx789j/tmp_test/loader-nx789j-t119.efi`（`114,688 B`）；
- **Gate 4**：真实 XNU-12377 `arm64e clang-24 -Wall -Wextra -Werror` 影子编译 + `test_ufs_var_host.py` 6/6 全绿（`114` 边界用例、`missing_syms=0`、`FP_ARITH=0`）；
- **Gate 5**：`build_system_full_t119.py` 黑名单单测 + 实时 `--dry-run` + `flash_system_full_t119.py` APFS/HFSX/分块边界单测 + 实盘 `system-full-t119.apfs` `--dry-run` 全量 SHA-256 核验；
- **Gate 6**：全量交付件体积与 SHA-256 清单。
