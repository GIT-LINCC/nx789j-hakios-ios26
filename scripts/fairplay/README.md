# NX789J 跨机 FairPlay 个人凭证提取脚本集（`scripts/fairplay/`）

> **重要更新（`v59` 阶段 A 零虚拟机里程碑）**：从 `t155-v59-zero-vm-ab-r3` 起，NX789J 已在机内 `redwood_anisetted` 集成纯 C++20 `redwood_fp_enroll`（借鉴 [hyperion-cs/appleseum](https://github.com/hyperion-cs/appleseum)，Apache-2.0，零苹果专有二进制、零额外依赖）。**在 App Store 首次下载应用时会自动触发 `POST /v1/fairplay/auto_enroll` 并在约 0.5 s 内离线生成 16 字节 `.cred`（与本目录 VM 4-HWBP 方案实测 SHA-256 100% 字节一致），日常使用不再需要 Intel macOS 虚拟机、Music 授权中继或 `unfairplay`。** 请优先阅读新版主指南 **[docs/fairplay_appstore_guide.md](../../docs/fairplay_appstore_guide.md)**；本目录脚本仅作为历史对照验证与手动回退方案保留。

本目录包含用于在**用户自己的 NX789J + Intel x86_64 macOS 虚拟机**之间一次性完成 `arm64e SC Info.sidb` 恢复与 16 字节 `credential.bin` 解码的脱敏脚本。**本目录不含任何苹果专有二进制、私有账号信息或硬件序列号。**

## 脚本清单

| 文件 | 运行环境 | 职责 |
| :--- | :--- | :--- |
| `prepare_arm64e_relay.py` | macOS（Xcode）或 Linux / WSL2 | 将从用户自己 macOS VM 提取的 `arm64e` 切片封装为 `/tmp/fp_test/` 所需 iOS 动态库与 `e2e_arm64e_wait`（支持 `--sdk` / `--cc` / `--codesign` / `--extra-path`；所有硬件/账号标识均在真机通过环境变量传入，零硬编码） |
| `vm_catch_swap.py` | Intel macOS VM (`lldb`) | 4 个纯硬件断点中继 `Music.app` 授权流程：替换外发 `kbsync` 为手机端 `arm64e tx=2 kbsync`，捕获服务端返回的 `diversity-bag` 与 `keybag` 并跳过写盘 |
| `probe_export.go` + `probe_arm64e_main.go` | 任意宿主机 (`go`) | 配合开源 [DrWhax/unfairplay](https://github.com/DrWhax/unfairplay) 从 `arm64e SC Info.sidb` 离线解出并校验 16 字节 `credential.bin`（`0600`） |

---

## 完整执行步骤（每个 Apple ID 仅需一次）

### 1. 在 Intel macOS Sequoia (15.8.3) 虚拟机准备切片
在 VM 中确认主网卡 MAC（记为 `<VM_EN0_MAC>`，12 位小写十六进制无冒号），并用系统自带 `lipo` 提取以下 `arm64e` 切片：
```bash
mkdir -p /tmp/vm_slices
lipo -thin arm64e /System/Library/PrivateFrameworks/CoreFP.framework/Versions/A/CoreFP -output /tmp/vm_slices/CoreFP_arm64e.bin
lipo -thin arm64e /System/Library/PrivateFrameworks/CoreFP.framework/Versions/A/fairplayd -output /tmp/vm_slices/fairplayd_arm64e.bin
lipo -thin arm64e /System/Library/PrivateFrameworks/CommerceKit.framework/Versions/A/Resources/storedownloadd -output /tmp/vm_slices/storedownloadd_arm64e
lipo -thin arm64e /System/Library/PrivateFrameworks/AMPLibrary.framework/Versions/A/Support/AMPLibraryAgent -output /tmp/vm_slices/AMPLibraryAgent_arm64e
cp /System/Library/PrivateFrameworks/CoreFP.framework/Versions/A/Resources/CoreFP.icxs /tmp/vm_slices/CoreFP.icxs
```

### 2. 编译端侧中继组件并推送到 NX789J
- **方式 A（推荐，macOS + Xcode / iPhoneOS SDK，自动探测 `xcrun -sdk iphoneos clang` 与 `/usr/bin/codesign`）**：
  ```bash
  python3 scripts/fairplay/prepare_arm64e_relay.py --slices-dir /tmp/vm_slices --out-dir /tmp/fp_out
  ```
- **方式 B（Linux / WSL2 交叉编译）**：`xnu-clang` 与 `codesign` 包装脚本来自 [superboyyy/hakios-arm64e-dada](https://github.com/superboyyy/hakios-arm64e-dada) 的 `base/xnu-deps/host/bin/`（也可使用 `ldid` 替代 `codesign`），传入对应路径即可：
  ```bash
  python3 scripts/fairplay/prepare_arm64e_relay.py \
    --slices-dir /tmp/vm_slices \
    --out-dir /tmp/fp_out \
    --extra-path "$WORKDIR/hakios-arm64e-dada/base/xnu-deps/host/bin" \
    --sdk /path/to/iPhoneOS.sdk
  ```
通过 `scripts/host/hot.py` 将 `/tmp/fp_out/` 中的产物推送至手机 `/tmp/fp_test/`（同时把 `CoreFP_ios.dylib` 放至 `/tmp/fp_test/CoreFP.framework/Versions/A/CoreFP`、`CoreFP.icxs` 放至 `/tmp/fp_test/CoreFP.framework/Versions/A/Resources/CoreFP.icxs`）。

### 3. 双端握手：获取 `arm64e SC Info.sidb`
1. **在 NX789J 后台启动等待进程**（传入你自己的 64 位 Apple DSID 与 `<VM_EN0_MAC>`）：
   ```bash
   python scripts/host/hot.py run /var/jb/usr/bin/sh -c "export PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin; mkdir -p '/tmp/fp_test/arm64e_enroll/SC Info'; DYLD_INSERT_LIBRARIES=/tmp/fp_test/libinproc_fpd.dylib FP_FPSD_ROOT=/tmp/fp_test/arm64e_enroll FP_MAC_HEX=<VM_EN0_MAC> FP_DSID=<YOUR_DSID> /tmp/fp_test/e2e_arm64e_wait > /tmp/fp_test/wait.log 2>&1 &"
   ```
   待日志输出 `READY_FOR_KEYBAG` 后，拉取 `/tmp/fp_test/arm64e_enroll/kb_tx2.bin` 并传到 VM `/tmp/fpd_test/nx_kb_tx2.bin`。
2. **在 Intel macOS VM 挂载 4-HWBP 中继**（需先将本仓 `scripts/fairplay/vm_catch_swap.py` 拷至 VM 如 `/tmp/fpd_test/vm_catch_swap.py`，临时关闭 SIP，严禁使用软件断点）：
   ```bash
   sudo /usr/bin/python3 /tmp/fpd_test/vm_catch_swap.py $(pgrep -x Music | head -n 1) --kbsync /tmp/fpd_test/nx_kb_tx2.bin --out-dir /tmp/fpd_test/captured_swap
   ```
   在 `Music.app` 点击 **`帐户` → `授权` → `授权这台电脑...`**。捕获到 `swap_divbag_*.bin` 与 `swap_keybag_*.bin` 后即自动脱离。
3. **回灌 NX789J**：将捕获的两个包推送到手机 `/tmp/fp_test/arm64e_enroll/server_div.bin` 与 `server_kb.bin`，并写入触发文件 `/tmp/fp_test/arm64e_enroll/go.flag` 唤醒 `e2e_arm64e_wait`，即在 `/tmp/fp_test/arm64e_enroll/SC Info/SC Info.sidb` 生成 `864 B` 原生 `arm64e SC Info.sidb`。

### 4. 离线解码并导入手机
克隆 [DrWhax/unfairplay](https://github.com/DrWhax/unfairplay)（需 `Go >= 1.26.0`），手动创建 `unfairplay/cmd/probe_arm64e/` 并将本目录的 `probe_export.go` 与 `probe_arm64e_main.go` 复制进去后运行：
```bash
git clone https://github.com/DrWhax/unfairplay.git
mkdir -p unfairplay/cmd/probe_arm64e
cp scripts/fairplay/probe_export.go unfairplay/internal/recovery/probe_export.go
cp scripts/fairplay/probe_arm64e_main.go unfairplay/cmd/probe_arm64e/main.go
cd unfairplay
go run ./cmd/probe_arm64e --sinf <任意本账号App的.sinf> --sidb <SC Info.sidb> --mac <VM_EN0_MAC> --out credential.bin
```
验证输出 `PASS! selector=<8hex_user>:<8hex_key>` 后，按主指南 [docs/fairplay_appstore_guide.md](../../docs/fairplay_appstore_guide.md) 使用 `/redwood/bin/redwood_fpdec --import` 导入手机，并清理 `/tmp/fp_test/` 与 VM 临时目录、还原 VM SIP。

> 导入后在 `v58-wave43+` / `v76+` 内核上，`redwood_anisetted` 与 `redwood_fpdec` 默认通过 XNU 内核 `/dev/hakios_fp`（`apple_protect_pager`）按 4 KB 页透明解密运行 App Store 原版应用（零磁盘改写、零 `ldid` 重签，保留磁盘原厂 `cryptid=1` 与苹果官方 CMS 签名），可用 `redwood_fpdec --kernel-status` 或 `sysctl hw.nx789j_fp_stats` 随时核验状态。
