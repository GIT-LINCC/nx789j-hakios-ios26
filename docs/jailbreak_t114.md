# NX789J iOS 26 原生 `/var/jb` 无根越狱环境设计（Step 32 / `trial-114`）

> 面向基线：`H:\nx789j-hakios-ios26`（`integration/trial-59` / `trial-113` `417ba91` + Step 28C `.metallib` 迁回）
> 目标系统：iOS 26.6.2（`23G90__iPhone18,1`）on Nubia RedMagic 10 Pro（NX789J / SM8750）

---

## 1. 上游复用与核心架构决策

本方案优先复用同源上游 `superboyyy/hakios-arm64e-dada` 已经验证的无根越狱架构（`userland/tools/mk-jb.sh`、`jb-preinstall.py`、`src/inject_tweaks.c`、`src/inject_app.c`、`src/init.c`、`rc.jobs.{jb,jbreg,sileo,ssh,tweakinstall}`），并结合 NX789J iOS 26 实情完成 4 项关键升级：

1. **零内核补丁 & 零 `cmdline` 增长（`+0 B`）**：
   - 核实内核 `bsd/kern/kern_minimac.c`（`miniamfi_vnode_check_signature` 自动赋予 `CS_ADHOC` 二进制 `CS_PLATFORM_BINARY`、`miniamfi_policy_syscall` 对 `AMFI_SYSCALL_CHECK_DYLD_POLICY (0x5a)` 返回 `AMFI_DYLD_OUTPUT_ALLOW_ALL = 0x1ffULL`）、`libkern/amfi/miniamfi_entitlements.cpp`（DER entitlements）、`bsd/kern/kern_exec.c`（`exec_inject_conf[2048]` 支持 `;` 分组与同进程 `:` 多库拼接）及 `apfs_vfsops.c`/`ramfs_vfsops.c`（未硬设 `MNT_NOSUID`）均已完备。
   - **因此内核 0 补丁、`cmdline` 0 字节增长、现有 `init_t106` 0 改动**（`userland/init.c:1247-1320` 已自带 `/jb -> /private/var/jb` 嫁接、`own_tree(501)` 与 `pwd_mkdb` 完整逻辑）。

2. **大体积只读套件放 `system-zh.apfs`，ramdisk 仅增 `~13 KiB`**：
   - 整个 Procursus 1800 + Sileo 2.5.1 + ElleKit 1.2 + OpenSSH 9.7p1-1 + `ldid` + `PreferenceLoader` 放在 `system-zh.apfs` 的 `/jb`（并将 `Sileo.app` 同步放置于 `/Applications/Sileo.app`，同时创建 Sileo 必需的 `/bin/{chmod,cp,mkdir,mv,rm} -> /var/jb/usr/bin/*` 软链）。
   - `vendor_boot.img` ramdisk（`/redwood`）**仅新增**：
     - `/redwood/lib/libredwood-tweaks.dylib`（Fat `arm64 + arm64e USR00`：`135,568 B` raw / **`11,768 B` zlib**）
     - `/LaunchDaemons/com.redwood.jb.plist` + `/LaunchDaemons/com.redwood.sshd.plist`（合计 `< 1.2 KiB`）
     - `/etc/inject.conf` 追加 1 组（`+66 B`，总长 **`1,128 / 2,048 B`**）

3. **Universal Fat (`arm64` + `arm64e USR00`) 插件加载器 + 零冲突共存**：
   - `Sileo.app/Sileo` 与 Procursus 生态程序为纯 `arm64`，而 `SpringBoard` / `Preferences` 为 `arm64e (USR00 new ABI)`。
   - `userland/inject_tweaks_nx789j.c` 编译为 **Fat (`arm64` + `arm64e USR00`)**、双切片独立 ad-hoc 签名、仅链接 3 个公开系统库（`CoreFoundation` / `libobjc.A` / `libSystem.B`），作为独立 `exec_inject` 组注入 `SpringBoard`、`Preferences`、`Sileo`，**与既有 `libredwood26.dylib`、`libredwood26_t112.dylib`、`libredwood26_settings.dylib` 100% 零冲突共存**。
   - 修正了上游 `Filter.Mode` 判定语义以严格对齐 Cydia Substrate / ElleKit 标准（默认/`"All"` 为 AND，`"Any"` 为 OR），内置 Safe Mode 逃生开关（`/var/jb/.tweaks_disabled` 或 `RW_NO_TWEAKS=1`），并在仅限 `Sileo` 进程内启用 `kern.bootargs caenv=` 透传（Adreno 830 CoreAnimation 兼容）与 `ShowProvisional = NO`（关闭 Canister 离线/弱网请求风暴）。

4. **升级 ElleKit 至 `1.2`（iOS 26.5 SDK）**：
   - 联网核查 `ellekit.space/Packages` 与 `tealbathingsuit/ellekit` 仓库确认：`ellekit 1.2`（2026-07-31 发布，使用 iOS 26.5 SDK 构建）为最新正式版，其 `libellekit.dylib` 为 Fat `arm64 + arm64e (USR00)`，自带 `LC_RPATH = /usr/lib/swift` 并导出全套 `MSHookFunction` / `MSHookMessageEx` / `MSFindSymbol` / `LHHookFunctions` / `LHOpenImage`，同时 `Provides: mobilesubstrate (= 99), org.coolstar.libhooker (= 1.6.9)`。

---

## 2. 预装包清单与体积账本

由 [build_jb_t114.py](file:///H:/nx789j-hakios-ios26/scripts/userland/build_jb_t114.py) 构建并校验（**72 个包，0 unmet dependencies**）：

| 组件 | 版本 | 来源 | 说明 |
| :--- | :--- | :--- | :--- |
| **Procursus Bootstrap** | `1800` rootless | `apt.procurs.us/bootstraps/1800/bootstrap-iphoneos-arm64.tar.zst` | `dpkg 1.22.6`, `apt 2.9.4-1`, `bash 5.2.21`, `zsh`, `dash`, `coreutils`, `uikittools 2.1.7`, `libssl3`, `libmd0`, `libcrypt2`, `libpam2` 等 |
| **Sileo** | `2.5.1` | `apt.procurs.us/.../org.coolstar.sileo_2.5.1_iphoneos-arm64.deb` | 含 `giveMeRoot`（`04755` setuid root），已镜像至 `/Applications/Sileo.app` 开机原生桌面可见 |
| **ElleKit** | `1.2` | `ellekit.space/pool/ellekit_1.2_iphoneos-arm64.deb` | iOS 26.5 SDK 构建，Fat `arm64 + arm64e USR00`，`libsubstrate`/`libhooker`/`CydiaSubstrate` 软链指向 `libellekit.dylib` |
| **OpenSSH 套件** | `9.7p1-1` | Procursus `1800` (`openssh-server`, `openssh-client`, `openssh-sftp-server`) | 含 `sshd`, `ssh`, `scp`, `sftp`, `ssh-keygen`, `sftp-server` |
| **签名与开发工具** | `2.1.5-procursus7` | Procursus `1800` (`ldid`, `libplist3`) | 支持机上直接 `ldid` 签名与 plist 解析 |
| **PreferenceLoader** | `2.2.6-1` | Procursus `1800` (`preferenceloader`) | Fat `armv7/arm64/arm64e USR00`，自动重定向至 `/var/jb/usr/lib/TweakInject/` 并保持 `DynamicLibraries` 软链 |
| **升级基础包** | 最新 | Procursus `1800` (`debianutils 5.19`, `launchctl 1:1.2.0`) | 消除 bootstrap 旧快照升级提示 |
| **已移除冲突包** | — | `shshd`, `libkrw0`, `libdimentio0` | 无 `libkrw0-plugin` 会阻塞 `apt`，已连同 `dpkg/info` 与 `status` 彻底清理 |

### 空间预算实测（严守红线）

- **`/var/jb` 未压缩总计**：`114.13 MiB`（`5,288` 文件 / `513` 目录 / `1,160` 符号链接，最大路径 `118 B < 512 B`，最大深度 `9 < 32`）
- **`system-zh.apfs` 实测增量（`mkapfs -z` 含 `/jb` + `/Applications/Sileo.app` + `/bin/*`，`7,301` 项全量回读 `apfsck -cw: clean`）**：**`+50.11 MiB` (`52,539,392 B`)**
  - 基线 `system-zh.apfs`（`trial-113` `5.180 GiB` + Step 28C `.metallib` `+24.08 MiB`）= `5.204 GiB`
  - 预计合入后 `system-zh.apfs` ≈ **`5.253 GiB`**（**严格 `< 5.8 GiB`**，仍有 **`560.3 MiB`** 安全裕量，绝不触碰 `[6 GiB, 14 GiB)` `var_store` 与 `20 GiB HKFONT01`！）
- **`vendor_boot.img` ramdisk 增量**：`< 14 KiB`（`libredwood-tweaks.dylib` Fat `arm64+arm64e` `zlib = 11,768 B` + 2 个 plist `< 1.2 KiB`；远低于 `95,900,000 B` 上限；叠加 Step 28C 释放的 `49.77 MiB`，裕量近 `50 MiB`）
- **内核 `cmdline` 增量**：**`+0 B`**（维持 `886 B`，`+96 = 982 / 1024 B`）
- **`/etc/inject.conf` 增量**：**`+69 B`**（` ; /redwood/lib/libredwood-tweaks.dylib SpringBoard Preferences Sileo`；与 `@sensors-lead` 并发追加后总长仍 `~1,185 / 2,048 B`）

---

## 3. 开机挂载、注册与持久化链路

### 3.1 冷启时序

1. **PID 1 `/redwood/sbin/init` (`mount_writable`)**：
   - 在 `/private/var` 挂载可写 `ramfs` 并初始化 `var.skel`。
   - 自动检测只读根目录下的 `/jb`，执行 `graft_tree("/jb", "/private/var/jb")`：
     - `usr/`, `bin/`, `sbin/`, `Applications/`：在 `/private/var/jb` 创建可写目录并将基础文件创建为指向 `/jb/...` 的符号链接（近 0 内存占用，且允许 `dpkg`/`apt` 随时在同目录写入新文件或替换覆盖）。
     - `Library/`, `etc/`, `var/`, `tmp/`：真实拷贝为可写文件（初始总计仅 **`1.57 MiB`**）。
   - 将 `/private/var/jb/var/mobile` 与 `var/lib/apt/sileolists` 授权 `501:501`（`mobile`）。
   - 调用 `/var/jb/usr/sbin/pwd_mkdb -p /var/jb/etc/master.passwd` 生成 `libiosexec` 用户数据库 `/var/jb/etc/pwd.db` & `spwd.db`。
2. **PID 1 `/redwood/sbin/init` (`restore_var`)**：
   - 运行 `/redwood/bin/var_store load`，将上一次关机保存的 `/private/var` 增量覆盖恢复（保留用户安装的 `.deb`、插件、APT 源、设备唯一 SSH Host Key、用户公钥与密码改动）。
3. **PID 1 `/redwood/sbin/init` (`configure_inject`)**：
   - 将 `/redwood/etc/inject.conf` 写入 `kern.exec_inject`，挂载 `libredwood-tweaks.dylib` 至 `SpringBoard`、`Preferences`、`Sileo`。
4. **Apple `launchd` 启动**：
   - **LaunchServices** 自动扫描 `/Applications/Sileo.app`，开机直接呈现桌面 Sileo 图标（无需 `uicache` 竞态等待）。
   - **`com.redwood.jb.plist`**（一次性 `RunAtLoad=true, KeepAlive=false, ExitTimeOut=5`）执行 `/var/jb/prep.sh`：
     - 运行 `/var/jb/usr/libexec/firmware` 登记当前 iOS 26.6.2 虚拟 `firmware` 包；
     - 校验 `pwd.db`/`spwd.db`、运行 `debianutils/apt/dash/bash/zsh/vi` `postinst`；
     - 对用户后续安装在 `/var/jb/Applications/*.app` 且不在 `/Applications/` 的新越狱 App 后台调用 `uicache -p` 注册；
     - 写入 `/var/jb/var/run/.prep_done`。
   - **`com.redwood.sshd.plist`**（`RunAtLoad=true, KeepAlive={SuccessfulExit:false}, ExitTimeOut=3`）执行 `/var/jb/usr/libexec/nx789j-sshd-start`：
     - 首次启动现场生成设备唯一 `ed25519` 主机密钥 `/var/jb/etc/ssh/ssh_host_ed25519_key`（经 `var_store` 跨重启复用，绝不预埋通用私钥）；
     - `exec /var/jb/usr/sbin/sshd -D -e -f /var/jb/etc/ssh/sshd_config_nx789j` 替换 shell 进程，关机收到 `SIGTERM` 后 **`< 10 ms` 秒退**，绝不拖慢 `~2 s` 极速关机。

### 3.2 `/var/jb` 跨冷重启持久化与 `var_store` 关机耗时平衡

原版 `userland/var_store.c:93` 将 `"jb"` 整目录列入 `SKIP[]`，导致重启后 Sileo 安装的新包、源与插件全部丢失。如果直接放开整个 `jb`，则会把 `apt` 缓存和数千条指向只读 `/jb/` 的骨架软链反复序列化，既吹胖归档又拖慢关机。

**最优平衡方案（仅需在 `userland/var_store.c` 改动 ~20 行）**：
1. **精细跳过易失缓存子目录**：将 `SKIP[]` 中的 `"jb"` 替换为：
   `"jb/tmp"`, `"jb/var/tmp"`, `"jb/var/run"`, `"jb/var/log"`, `"jb/var/cache/apt"`, `"jb/var/lib/apt/lists/partial"`, `"jb/var/lib/apt/sileolists/partial"`, `"jb/var/mobile/Library/Caches"`。
2. **`pack_one()` 跳过只读基础骨架软链**：当路径以 `"jb/"` 开头且条目为 `S_IFLNK` 且目标以 `"/jb/"` 开头时直接跳过（开机 `init` 的 `graft_tree` 毫秒级自动重建）。而用户新装文件（`S_IFREG`）、升级替换后的新二进制（`S_IFREG`）、用户指向 `/var/jb/...` 的符号链接、`Library/dpkg/*`、`etc/apt/*`、`etc/ssh/*`、`usr/lib/TweakInject/*` 均 **100% 完整持久化**。
3. **`unpack_one()` 破链覆写防 `EROFS`**：在 `case ENT_FILE:` `open()` 之前，若目标路径是符号链接（刚由 `graft_tree` 链向只读 `/jb/...`），先 `unlink(path)` 再创建新文件，彻底防止用户 `apt upgrade` 覆盖基础文件后下次冷启还原报 `EROFS`。
4. **实测开销**：冷启初始增量仅 **`1.57 MiB`**（占当前 `443 MiB` `var_store` 的 `0.35%`，按 `230 MB/s` 折合仅 **`+7 ms`** 写盘），即使安装数十个插件后仍维持在 `2 s` 级极速关机，且严格处于 `[6 GiB, 14 GiB)` A/B 双槽内零越界。

---

## 4. OpenSSH 登录方式与安全默认策略

- **监听端口**：`22`（Wi-Fi `en0` 就绪后立即可达，同时支持 `sftp` 与 `scp`）。
- **默认安全策略**（`/var/jb/etc/ssh/sshd_config_nx789j`）：
  - `UsePAM no`、`UsePrivilegeSeparation no`、`UseDNS no`
  - `PubkeyAuthentication yes`
  - `PermitRootLogin prohibit-password`
  - `PasswordAuthentication no`、`KbdInteractiveAuthentication no`、`PermitEmptyPasswords no`
  - `AuthorizedKeysFile /var/root/.ssh/authorized_keys /var/jb/var/root/.ssh/authorized_keys .ssh/authorized_keys`
  - 仓库与系统镜像中**不包含任何私钥或预置主机密钥**；主机密钥于真机首次冷启现场生成并持久化。
- **方式一：公钥登录（推荐）**：
  - 打包期可在 `pack_trial114.py` 传入本机公钥文件 `--ssh-authorized-keys ~/.ssh/id_ed25519.pub`（`stage_jb_into_ramdisk` 内置私钥检测硬拦截，拒绝任何含 `PRIVATE KEY` 的输入）；
  - 或开机后通过 USB CDC `hot.py` 写入公钥到 `/private/var/root/.ssh/authorized_keys`（`chmod 600`），随后直接 `ssh root@<device-ip>`。
- **方式二：按需临时开启密码登录**：
  1. 先经 `hot.py` 或串口设置强密码：`/var/jb/usr/bin/passwd mobile`（或 `passwd root`）；
  2. 写入 `/var/jb/etc/ssh/sshd_nx789j_local.conf`：
     `PasswordAuthentication yes`
  3. 热重载配置：`kill -HUP $(cat /var/jb/var/run/sshd.pid)`。

---

## 5. 给 `@integrator` 的精确集成清单

### 5.1 前置产物构建（WSL 内运行一次）
```bash
python3 /mnt/h/nx789j-hakios-ios26/scripts/userland/build_jb_t114.py
python3 /mnt/h/nx789j-hakios-ios26/scripts/kernel/test_jb_t114_host.py
```
产出：
- `/root/hakios-nx789j/tmp_test/jb_t114_stage/root/var/jb`（完整 `/jb` 树）
- `/root/hakios-nx789j/tmp_test/libredwood-tweaks.dylib`（Fat `arm64 + arm64e USR00` 签名 dylib）

### 5.2 `scripts/userland/build_system_zh_t93.py` 集成（约 6 行）
1. 导入：
   ```python
   sys.path.insert(0, str(Path(__file__).resolve().parent))
   from build_jb_t114 import JB_SPOT_CHECK_PATHS, stage_jb_into_sysroot
   ```
2. 在 Step `[3/5]` `sysroot` 组装完成（Step 28C `stage_into_sysroot` 之后、Step `[4/5]` `mkapfs.py` 之前）调用：
   ```python
   jb_stage = stage_jb_into_sysroot(sysroot)
   print(f"  staged /jb + mirrored {jb_stage['mirrored_apps']} + /bin links {jb_stage['linked_bins']}", flush=True)
   ```
3. 在 Step `[5/5]` `must_exist = rootfs_must_exist + overlay_must_exist` 中追加 `list(JB_SPOT_CHECK_PATHS)`，让 `apfs-tool stat` 自动验收全部 28 项越狱关键路径与 `giveMeRoot`！

### 5.3 `scripts/pack/pack_trial114.py` 集成（约 8 行）
1. **重要提醒**：从 `UNUSED_LEGACY_DYLIBS` 元组中**移除** `"lib/libredwood-tweaks.dylib"`（避免删掉本轮新编的 Fat 插件加载器）！
2. 在 `PROTECTED_LAUNCH_DAEMONS` 中加入 `"com.redwood.jb.plist"` 与 `"com.redwood.sshd.plist"`。
3. 在完成 `STAGE_T114` 的 `etc/inject.conf`（已含 `libredwood26`、`torch26`、`t112`、`settings`）与 `etc/var.skel` 写入后，调用：
   ```python
   from build_jb_t114 import stage_jb_into_ramdisk
   jb_rd = stage_jb_into_ramdisk(
       STAGE_T114,
       tweaks_dylib=Path("/root/hakios-nx789j/tmp_test/libredwood-tweaks.dylib"),
       authorized_keys=args.ssh_authorized_keys,  # 可选：本机测试公钥路径，绝不提交进仓库
   )
   print(f"Step 32 /var/jb ramdisk wired: {jb_rd}")
   ```
4. 保持 `cmdline` **0 字节修改**、保持 `init_t106` 原样复用。

### 5.4 `userland/var_store.c` 增量持久化补丁（3 处共 ~20 行，重编 `var_store_t114`）
1. 第 93 行将 `"jb",` 替换为：
   ```c
	"jb/tmp",               /* jailbreak transient temp files */
	"jb/var/tmp",           /* jailbreak transient temp files */
	"jb/var/run",           /* jailbreak runtime pid/marker files (sshd.pid, .prep_done) */
	"jb/var/log",           /* jailbreak runtime logs */
	"jb/var/cache/apt",     /* apt .deb download & binary pkgcache (~30-100 MiB regenerable) */
	"jb/var/lib/apt/lists/partial",      /* partial apt index downloads */
	"jb/var/lib/apt/sileolists/partial", /* partial Sileo index downloads */
	"jb/var/mobile/Library/Caches",      /* Sileo transient caches */
   ```
2. 第 702 行 `case S_IFLNK:` `if (n <= 0) return 1;` 之后加入：
   ```c
		if (strncmp(relative, "jb/", 3) == 0 && n >= 4 && memcmp(target, "/jb/", 4) == 0) {
			return 1;       /* read-only /jb skeleton symlink: recreated by init graft_tree */
		}
   ```
3. 第 1106 行 `case ENT_FILE:` `open(...)` 之前加入：
   ```c
		case ENT_FILE: {
			struct stat lst;
			if (lstat(path, &lst) == 0 && (lst.st_mode & S_IFMT) == S_IFLNK) {
				(void)unlink(path); /* break graft_tree symlink to RO /jb before restoring upgraded file */
			}
			out_fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, (int)e.mode);
   ```
   （并补上对应闭合 `}`）。

---

## 6. `trial-114-v2` 内核补丁：根治纯 `arm64` 进程在 `HAS_STD_PAC` 下的 PAC 崩溃（`patches/xnu-12377/jb-t114.patch`）

### 6.1 `trial-114` 实机故障根因（指令级定性）
在 `trial-114` 首轮真机实测中，`/var/jb` 嫁接（`441 dirs, 6448 files`）、`system-zh.apfs`（`5.250 GiB < 5.800 GiB`）、`libredwood-tweaks.dylib` 注入 `Preferences` 加载 `PreferenceLoader.dylib`、`bash --version`、`sshd -V` 均已通过；但几乎全部**纯 `arm64`（`CPU_SUBTYPE_ARM64_ALL`，非 PAC）**二进制（含 Procursus `/var/jb/bin/sh` (`dash`)、`dpkg`、`apt-get`、`ldid`、`Sileo` 及 iOS 自带 `/usr/sbin/pwd_mkdb`）在运行期崩溃：
- `dash` / `dpkg` / `ldid` / `bash -c`：`FATAL exception: type=0x1 reason=0x1c code=0x105 subcode=0xd63f0a7f`（`OS_REASON_PAC_EXCEPTION=28`、`EXC_ARM_PAC_FAIL=0x105`，反汇编 `0xd63f0a7f` 为 **`blraaz x19`**）；
- `pwd_mkdb[2]`：`hakios: crash pwd_mkdb[2] signal 11 pc 41aef6d3b4 ... far 655aad41aef6d3b4 esr 82000004`（纯 `arm64` 代码经普通 `blr` 跳转到携带 PAC 签名高位 `0x655aad...` 的指针，触发 EL0 Instruction Abort）。

溯源 XNU-12377 `HAS_STD_PAC` 后端与上游 `redwood.patch` 证实为**两处耦合缺陷**：
1. **EL0 硬件 PAC 未按 `ARM_MACHINE_THREAD_DISABLE_USER_JOP` 关闭（`osfmk/arm64/locore.s`）**：
   - `exec_mach_imgact()` 为纯 `arm64` 可执行文件置 `IMGPF_NOJOP` → `pmap->disable_jop = true` 与 `thread->machine.arm_machine_flags |= ARM_MACHINE_THREAD_DISABLE_USER_JOP`；
   - 标准 ARMv8.3+/ARMv9（Oryon）由 `SCTLR_EL1.{EnIA,EnIB,EnDA,EnDB}`（`SCTLR_PAC_KEYS_ENABLED = 0xC8002000`）统一控制 EL0/EL1 签名指令。原 `HAS_STD_PAC` `Lexception_return_restore_registers` 仅切换 key 寄存器而始终保持 `EnIA/EnIB/EnDA/EnDB = 1`；当 `arm64e` `dyld` 或 `dyld_shared_cache_arm64e` 在纯 `arm64` 进程中对未签名 `arm64` 函数指针执行 `blraaz x19` 时立即触发硬件 FPAC `0x105`，且 `dyld`/`libSystem` 的 `pacia` 指令会给指针打上标签导致纯 `arm64` 代码 `blr` 报 `esr=0x82000004`。
2. **`launchd` 默认共享区与纯 `arm64` 共享区 `jop_key == 0` 语义冲突（`vm_shared_region.c` / `vm_shared_region_pager.c` / `vm_dyld_pager.c`）**：
   - 上游 `redwood.patch` 为解决 `launchd`（默认 `arm64e` 共享区 `jop_pid == 0`）签名问题移除了 `jop_key != 0` 与 `dyld_a_key == 0` 判据；
   - 导致 `vm_shared_region_auth_remap()` 对纯 `arm64`（`use_ptr_auth == FALSE`）传入 `0` 时与 `launchd` 的 `arm64e` pager（`srp_jop_key == 0`）碰撞复用，同时 `vm_shared_region_slide_page_v3/v5()` 与 `vm_dyld_pager.c:signPointer()` 在 `pmap->disable_jop == true` 下仍无条件调用 `pmap_sign_user_ptr()` 签名指针。

### 6.2 `patches/xnu-12377/jb-t114.patch` 修复方案与安全红线
补丁仅触及 6 个 `osfmk/` 文件（纯 LF、0 B `cmdline` 增量、零 `system-zh.apfs` 重建）：
1. **`osfmk/arm64/locore.s`**（`#if HAS_STD_PAC`）：
   - **返回 EL0（`Lexception_return_restore_registers`，位于 `AUTH_THREAD_STATE_IN_X0` 之后、恢复 GPR 之前、全程 `DAIF` 屏蔽）**：检查 `SS64_CPSR` EL 位与 `TH_ARM_MACHINE_FLAGS` 的 `ARM_MACHINE_THREAD_DISABLE_USER_JOP_SHIFT`（bit 0）；仅对纯 `arm64` 线程清除 `SCTLR_EL1` 中 `SCTLR_PAC_KEYS_ENABLED`（`0xC8002000` = `EnIA|EnIB|EnDA|EnDB`）并 `isb sy`。按 ARM DDI 0487，清除四位后 `arm64e` `dyld` / `dyld_shared_cache` 中的 `PAC*`/`AUT*`/`BLRAA*`/`RETAB` 在 EL0 中自动退化为架构级 NOP / 普通 `BLR`/`RET`。`arm64e` 线程与 EL1 返回零 `msr SCTLR_EL1` 写入、零 `isb` 开销。
   - **EL0→EL1 入口（`fleh_dispatch64`，紧接 `PAC_STD_LOAD_KEYS` 之后、复用既有 `isb sy`，且严格早于首条内核 `pacia x1, sp`）**：读 `SCTLR_EL1`，`arm64e` 热路径经 `tbnz x9, #SCTLR_PACIA_ENABLED_SHIFT, 8f` 直接跳过；仅当 `EnIA == 0` 时或入 `SCTLR_PAC_KEYS_ENABLED` 恢复四位并经 `isb sy` 同步。所有 4 条 EL0 向量（sync/irq/fiq/serror）统一汇聚 `fleh_dispatch64`，且前置 `SPILL_REGISTERS` → `ml_sign_thread_state` 仅使用不受 `EnIA/IB/DA/DB` 门控的 `pacga` 与普通 `ret`。
2. **`osfmk/vm/vm_shared_region_pager.c` / `vm_shared_region.c` / `vm_shared_region_internal.h` / `vm_protos_internal.h`**：
   - 在 `struct shared_region_pager` 增加显式 `bool srp_sign_ptrs`，透传 `bool sign_ptrs` 至 `shared_region_pager_match` / `setup` / `create` 与 `vm_shared_region_slide_page` / `_v3` / `_v5`；
   - `shared_region_pager_match` 同时匹配 `srp_sign_ptrs == sign_ptrs` 与 `srp_jop_key == jop_key`，彻底隔离 `launchd`（`sign_ptrs=true, jop_key=0`）与全部纯 `arm64` 进程共享的单一非签名 pager（`sign_ptrs=false, jop_key=0`）；
   - `vm_shared_region_slide_page_v3/v5` 改为 `if (sign_ptrs && si->si_ptrauth && !arm_user_jop_disabled())`。
3. **`osfmk/vm/vm_dyld_pager.c`**：
   - 在 `struct dyld_pager` 增加显式 `bool dyld_sign_ptrs`（`!task->map->pmap->disable_jop`），`signPointer()` 改为 `if (!pager->dyld_sign_ptrs || arm_user_jop_disabled())`。

### 6.3 供 `@integrator` 的 `trial-114-v2` 极速集成清单
- **无需重建 `system-zh.apfs`**（`trial-114` 已刷入的 `/jb` + `Sileo.app` + `/bin/*` 保持原样）；
- 在 `scripts/kernel/build_kernel_t114.sh` Step C 的补丁循环中幂等加入 `jb-t114.patch`（`patch -p1 --fuzz=0 -d "$XNU" -i "$SRC/jb-t114.patch"`，带 `patch -R --dry-run` 幂等判断）；
- 常规增量 `make -C "$XNU"` 即可自动重编 `locore.o`、`vm_shared_region.o`、`vm_shared_region_pager.o`、`vm_dyld_pager.o` 并链接新 `mach.development.bcm2837`；
- **`trial-114-v2` 实机验收结果（全部纯 `arm64` PAC 崩溃 100% 根治）**：
  - `pwd_mkdb[2]`、`dash`、`apt-get --version`（`apt 2.9.4`）、`ldid`（`2.1.5-procursus7`）、`sshd`（PID 16 监听 `:22` + 自动生成设备唯一 `ed25519` 主机密钥 `399 B`）、`/var/jb/var/run/.prep_done`、`/Applications/Sileo.app/giveMeRoot`（`04755`）、`libredwood-tweaks.dylib` 注入 `Preferences` 加载 `PreferenceLoader.dylib`（`1/1 tweaks opened`）全线通过，零 `0x105` 异常。

### 6.4 `trial-114-v3` 收尾修复（零重建 `system-zh.apfs`、零重建内核、零 `pack_trial114.py` 改动）
针对 `trial-114-v2` 实机遗留的 2 个用户态收尾项，通过更新 `scripts/userland/build_jb_t114.py` 并在 ramdisk 中新增极小入口脚本 `/redwood/bin/jb-boot.sh`（`8,480 B` raw / `2,503 B` zlib，由 `stage_jb_into_ramdisk()` 自动写入且 `com.redwood.jb.plist` 直接调用）完成**零重刷 `system-zh.apfs` 原地自愈**：
1. **`/var/jb/Library/dpkg/status` 粘连行根治 + 运行期幂等自愈**：
   - 根因：构建期 `strip_firmware_depends_text()` / `_update_dpkg_status_stanza()` 输出以单 `\n` 结尾（缺少尾部空行 `\n\n`），开机 `/var/jb/usr/libexec/firmware` 直接追加虚拟包 `Package: gsc.airplay-mirroring` 导致 1069–1070 行粘连在 `ldid` 记录内，`dpkg-query` 报“有多个值对应于字段 Package”。
   - 修复：构建期引入 `normalize_dpkg_status_text()` 强制 `\n\n` 结尾；运行期在 `/redwood/bin/jb-boot.sh` 实现**纯 POSIX `dash` 内建 `fix_dpkg_status()`**（零 `awk` 依赖，Procursus 1800 不含 `awk`），在 `/var/jb/usr/libexec/firmware` 执行**前后**各执行一次，自动拆分 `var_store` 中已粘连的 `Package:` 记录、补齐尾部空行、通过原子 `mv -f` 破除只读嫁接软链并保证 100% 幂等。
2. **`Sileo.app` LaunchServices 注册上屏与可写临时目录**：
   - 根因：`var_store` 恢复了 `trial-113` 旧 LaunchServices 缓存且旧 `prep.sh` 跳过已存在于 `/Applications/` 的目录，同时 `launchd` 在主进程退出时会回收非 `AbandonProcessGroup` 的后台子 shell，导致 `org.coolstar.SileoStore` 未注册。
   - 修复：`/redwood/bin/jb-boot.sh` 立即创建 `/private/var/mobile/tmp`（`0700 501:501`，避免 Sileo 下载包报 `ENOENT`）并写入 `.prep_done`，随后**同步**执行有界可中断重试（最多 24 × 3 s，可中断 `sleep` + `SIGTERM` trap 保证关机 `< 10 ms` 秒退）：调用 `/var/jb/usr/bin/uicache -p /Applications/Sileo.app` 注册（并经 `uicache -l` 二次确认 `org.coolstar.SileoStore`；若第 10/18 次仍未生效则调用 `/var/jb/usr/bin/uicache -a` 回退重扫 `/Applications`），注册成功后写入 `/var/jb/var/run/.sileo_registered`；冷启复用已注册缓存时毫秒级直通退出。
- **给 `@integrator` 的 `trial-114-v3` 集成说明**：`pack_trial114.py` 既有的 `stage_jb_into_ramdisk(STAGE_T114, ...)` 已自动写入 `/redwood/bin/jb-boot.sh` 并更新 `com.redwood.jb.plist` -> `["/var/jb/bin/sh", "/redwood/bin/jb-boot.sh"]`，**无需改动 `pack_trial114.py`、无需重建内核、无需重建 `system-zh.apfs`、`cmdline` +0 B**，直接重打 `vendor_boot.img` 即可生效。

---

## 7. 已知边界与故障恢复

1. **Safe Mode 一键禁用第三方插件**：若用户安装了不兼容 iOS 26 的第三方插件导致 `SpringBoard` 或 `Preferences` 异常，只需通过 SSH 或 USB CDC `hot.py` 创建空标记文件 `touch /var/jb/.tweaks_disabled`（或进程环境 `RW_NO_TWEAKS=1`）并重启进程，即可立即绕过所有 `TweakInject/*.dylib` 加载而保留 `Sileo` 与 `OpenSSH` 恢复能力。
2. **第三方 Tweak 架构要求**：运行于 `arm64e` 系统进程（`SpringBoard`、`Preferences`）的插件必须包含 `arm64e (USR00 new ABI)` 切片（现代 rootless Procursus/Havoc/Chariz 插件与 ElleKit 1.2 / PreferenceLoader 均已支持）；纯旧 `arm64` 插件仅能加载进 `arm64` 进程。
3. **移除只读基础骨架包**：`system-zh.apfs` 中的 `/jb` 为只读基础骨架，`dpkg -r` 卸载基础预装包后其 `dpkg/status` 记录会被持久化删除，但只读骨架文件会在重启时由 `graft_tree` 重新链出；日常新增/升级的第三方包均完全可安装、升级、卸载并跨冷启保留。
4. **未接入外部 `libkrw` 内核读写**：本平台运行自研开源 XNU 内核，已移除无意义的 `shshd` / `libkrw0` / `libdimentio0`。
5. **非目标触碰项**：严格零触碰 `LUN 5 (sdf)`、Slot B、A/B `[6 GiB, 14 GiB)` 外任何闪存区域与 `20 GiB HKFONT01`。
