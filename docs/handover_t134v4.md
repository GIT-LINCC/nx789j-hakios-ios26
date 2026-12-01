# NX789J (红魔 10 Pro / SM8750) iOS 26 适配项目工作交接文档（基线：`trial-134v4` / `9ae34dd`）

- **交接日期**：2026-12-01
- **来源会话**：`conversation://34bd6f1f-2b8e-4e03-894c-00c5059df811`（2026-11-13 ～ 2026-12-01）
- **核心代码仓**：`H:\nx789j-hakios-ios26`（当前分支 **`integration/trial-59`**，HEAD **`9ae34dd`**；`main` / `origin/main` 停留在 `37fd8fd / trial-121`，**未执行 `git push`**）
- **宿主机工作区**：`H:\UniXNU`（含 `scripts/unixnu/vendor_boot.py` 等打包工具）
- **产物与基线目录**：
  - 最新刷机输入：`L:\hakios-artifacts\nx789j\stage2\trial-134-input\`（含 `vendor_boot.img`、`boot.img`、`manifest.json`）
  - 最新验收日志：`L:\hakios-artifacts\nx789j\stage2\trial-134v4-boot\verify\`
  - 原厂 `vendor_boot_a.img` 模板：`M:\unixnu-artifacts\nx789j-21H461\phase5-trials\device-backup-20261116\vendor_boot_a.img`
  - 原厂三摄 `.isp` 调校固件：`L:\hakios-artifacts\nx789j\stage2\trial-133-fw\camera-{ov50e40,ov16a1q,ov50d40}.isp`
  - 参考自动化脚本（保留于原会话 scratch 目录）：`C:\Users\lcc\.gemini\antigravity\brain\34bd6f1f-2b8e-4e03-894c-00c5059df811\scratch\`（`sync_test_build_t134.py`、`auto_flash_t134.py`、`verify_t134v4_final.py`、`verify_t134v4_slomo_front.py`、`video_player_test`）
  - 完整历史进度账本：`H:\nx789j-hakios-ios26\docs\issue_tracker.md`

---

## 一、目标设备与当前实机运行状态

- **设备**：红魔 10 Pro（NX789J，Qualcomm SM8750 / Snapdragon 8 Elite），双系统布局：
  - **Slot A (`_a`)**：iOS 26.6.2（`23G90` / `V53` / `iPhone18,1`），通过 `vendor_boot_a` 承载 `XNUP` payload（`loader.efi + mach.development.bcm2837 + root-*.apfs + cmdline`），`/var` 运行在 UFS DSU HFS+ 窗口 `[14.0, 19.5]` GiB。
  - **Slot B (`_b`)**：原生安卓恢复/刷机保底槽（`boot_b` SHA-256 强校验值：`eb3f58e1cef43ced6b940b7d205f6d05a2d80eb0338c4317ac15af1f5a768639`）。
- **当前真机状态**：已冷启并停留在 **`trial-134v4`**（`nxlog-id=t134v4`，`COM7` `hotd` 在线、`COM6` 串口在线，`active=0 dma_held=0 live_err=0 live_ovf=0`）。
- **最新构建检验值（`trial-134v4`）**：
  - `vboot_sha`：`d4e90fdd1038ce96bcdaff0921eb49df4d10820f1eac6113037ae8656b6a2406`（`100,663,296 B`）
  - `kernel_sha`：`dd56589dc721ef3114d21ffae0fe552a57ec1f54174e01d60fc0ec269932645c`（`22,219,024 B`，5 项核心内核对象全部 `FP_ARITH=0`）
  - `torch26_dylib_sha`：`679909247b4b799524bc191ffc0e65670e6885b24881e76fb8e175cce1818ed8`
  - `ramdisk_sha`：`bf027f93958b30b397bbbc1f9213629453c20d3590c2c9fd204f171ad239e53d`（`apfsck -cw: clean`）
  - `payload_bytes`：`37,063,968 B`（上限 `95,900,000 B`，余量 `58.8 MB`）；`cmdline` `897 B`（`+96 = 993 / 1024 B`）。

---

## 二、历史演进里程碑梳理（`trial-120` → `trial-134v4`）

| 里程碑 / 提交 | 关键交付与实机验证结论 |
|---|---|
| **`trial-120` (`7144057`) ～ `trial-121` (`37fd8fd`)** | GPU G2 三层选择性 `RW_HOST` 冲刷（`79.5 MB → 90 KB`）；消除 Runtime v2 扫描撕裂（`backboardd` 同步 + `MiniIOSurfaceSetKernelUse`）；`B1-v2` 仅全屏应用 6pt 圆角还原灵动岛与多任务卡片。 |
| **`trial-122v2` (`a55fe72`) ～ `trial-124` (`c7197ba`)** | VBlank 同步背光；全系统 `19.2 MHz` 音频/马达时钟校准；裁剪 `heard`/修复 `navd`/同步 `apple80211@af7b8847`；吸收上游 `bcopy_phys` 抢占修复根治 `locationd` `EFAULT`；`libredwood26_chrono.dylib` 根治 `chronod` `HEIC→PNG` 0 字节泄漏风暴；**全系统 `launchctl` 非零退出服务清零**。 |
| **`DualBoot v8r3` (`e4525ae`)** | 可选 120 Hz 触控双系统引导菜单（[dualboot.md](dualboot.md)），UI 帧缓冲 `>4 GiB` 隔离与交接前零残留清理，完整保持 `lowdma=128 MiB`。 |
| **`trial-125v2` (`d0a77be`)** | GPU 栈同步 `AdrenoMetal@a4f768f6`（`M5.0/M6.2–6.5`）+ `RedwoodGPU` 跨客户端 VA/有线显存回收（`Wired RAM 1.21 GiB`，直出 `1.44 ms`）；关闭 `METAL2VULKAN_DYN_FEEDBACK_LOOP` 消除圆角黑角。 |
| **`trial-126v2` (`3de58eb`)** | 内核 + 用户态打通全部三摄（`OV50E40 1080p` + `DW9784 AF`、`OV16A1Q` 前摄屏下、`OV50D40` 超广角）与 ARM64 NEON 软 ISP。 |
| **`trial-127v2` (`6946be3`)** | 按客户端 RPMh ARC/BCM 聚合器、事件驱动 `pmic_glink` 充电检测 + 红魔只读温区遥测、SM8750 UFS 403 MHz 角点与 50 ms 空闲动态带宽自动回收。 |
| **`trial-128` (`53308c1`)** | 线性马达 `AW86927` 每周期一阶差分线性振感映射 + 4 档原厂 RAM 波形分级 + 事件驱动零空转休眠。 |
| **`trial-129` (`7f3416e`)** | 残余 4 项后台 XPC 止噪（233→0）；红魔主动散热风扇 opt-in 迟滞温控（`hw.nx789j_fan_auto=0/1/2`）；蓝牙 HFP/A2DP 核检与中英 README 同步。 |
| **`trial-130` (`1d31406`)** | 根治桌面启动应用 120 Hz 掉帧：`backboardd` 独立启用 `M2V_BLOCK_MB=32` 显存池 + CPU 调频器亮屏高载首 tick 直跳 `gpu_boost`，`P95` 帧间隔 `42 ms → 16–17 ms`。 |
| **`trial-131v2` (`bed9c86`)** | 根治 SM8750 三摄 `CSID BIT(19)` 溢出卡顿（SVS 400/480 MHz、`MM0=0x1000`、EL3 TrustZone SCM `0x18/0x0A` 安全写入 CAMNOC RT1 QoS、流活跃期保持 DDR、VBI 有界 VCM 步进）与前摄 `SmartFraming` `SIGSEGV`。 |
| **`trial-132v4` (`75a7134`)** | 修复 `Dwc3.c` USB 双 CDC 断连与无符号下溢；开机预留常驻连续 DMA 池防碎片 `ENOMEM`；单寄存器 SCCB `2 µs` 提速；前摄默认 `90°` 正向竖屏；`VCPHEVC` 非标签 `CFSTR("config")` 加速且零绿紫花屏；端到端音视频录播闭环。 |
| **`trial-132v5` (`e72b988`)** | 根治相册/缩略图播放视频触发 `MiniM2Scaler` 异步 UAF / `backboardd` `0x1` PAC 软重启；新增 `MiniFramebufferYuv.inc` 8/10-bit YUV 多层硬件叠加合成。 |
| **`trial-133v2` (`58903e0`, Stage A)** | 三摄画质大跃升：后摄 `OV50E40 4096×3072@30 (mode1)` + 超广角 `OV50D40 4096×3072@30 (mode0)`（30 MiB 双槽 DMA 池）、DW9784 闭环主动 OIS、5×5 MHC 去马赛克 + ISO 自适应降噪/USM 锐化、三摄原厂 `RWCISP02` `.isp`、双阶段粗/精微距对焦、剥离 `FESCompanionFormats` 解锁真 **`12.2MP (4032×3024)`** `StillImage`。 |
| **`trial-134v4` (`9ae34dd`, Stage B)** | **后摄电影模式保留**（`_backCinematicModeSupported=1`）；**6 档原厂高帧率硬件动态切模**（`OV50E40 1080p60 / 4K60 mode4 / 1080p120`、`OV50D40 4K60 mode1`）；剥离 `FastSwitchingMainCaptureStreamFormat` + 真 **8-bit `HEVC_Main`** SDR 录像（实测 `1080p30` 50 帧、`1080p60` 198 帧=`57.4 fps`、`慢动作` 158 帧=`87.9 fps`，全部 `AVPlayer pixel_errors=0`）；过滤 `kCFNull` `PixelBufferHandler` **根治 `0x105` PAC 崩溃**（累计 `15,045` 帧 `live_err=0, live_ovf=0`）。 |

---

## 三、必须严格遵守的工程红线与工作流规范

1. **硬件安全红线（不可违背）**：
   - **严禁触碰 Slot B（原生安卓）与物理 `LUN 5`（`sdf`：基带 `modemst1/modemst2/fsg/fsc/ztecfg`）**。
   - 默认只以 `run_stage1_trial.py` 的 **Slot A 单次试跑模式（`retry=1`）** 刷入 `vendor_boot_a`，并始终传入 `--boot-b-sha eb3f58e1cef43ced6b940b7d205f6d05a2d80eb0338c4317ac15af1f5a768639`。
   - 严禁向未知板级寄存器（如电容肩键 SAR、RGB `aw22xxx`、小米 MCA 充电器、闪光灯 `PPID 0x1ee`）做未校验盲写。
2. **远端编译优先（`xiaoxin`）**：
   - **禁止在本机 Windows 启动重型本地 WSL**。所有 Linux 交叉编译（XNU、Rust/Cargo、arm64e dylib、ASan+UBSan 宿主单测、APFS 打包）一律通过 `xiaoxin`（`192.168.1.13`，`Ubuntu-24.04` WSL2，`/root/hakios-nx789j/`）执行。
   - 执行前遵守技能 `C:\Users\lcc\.gemini\config\skills\xiaoxin-remote-build\SKILL.md`：**必须用纯 LF UTF-8（无 BOM）stdin 管道传给 `wsl -d Ubuntu-24.04 -u root -- bash -s`**，禁止单行 `cmd.exe` 引号转义。如 `xiaoxin` 离线需先告知用户再决定。
   - **本机三套常驻 ASan+UBSan 单测**（每次改动均须全绿）：
     - `scripts/kernel/test_cam_t126_host.py`
     - `scripts/kernel/test_gpu_boost_t130_host.py`
     - `scripts/kernel/test_fb_m2_t132v5_host.py`
   - **内核编译铁律**：所有新增/修改内核对象（`hakios_dada_camera.o`、`redwood_audio.o`、`hakios_dada_cpu.o`、`MiniM2Scaler.cpo`、`MiniIOMobileFramebuffer.cpo` 等）必须通过 **`FP_ARITH=0`** 反汇编检查；所有产物与源码禁止遗留 `annibale` 字符串。
3. **自动真机测试与 Git 规范**：
   - 用户全局规则：当新版镜像通过宿主单测与打包校验后，**直接自动通过 `COM7` 重启回安卓并刷入 Slot A 试跑与采集验收**，无需反复询问确认。
   - **默认仅本地 `git commit`**，未经用户明确指示**禁止 `git push`**。
   - **上游优先与按风险轻量评审**：写补丁前必须先查本地参考仓与联网（GitHub / `search_web`）确认上游最新进展，横向比对同类实现，核心路径改动重点核对错误路径/生命周期、环境 ABI 差异与性能副作用。

---

## 四、关键技术踩坑备忘（新会话可直接避坑）

1. **`/redwood/etc/inject.conf` 格式**：必须是**单行分号（`;`）分隔**，不能按换行拼接，否则 `inject.conf` 解析失败导致全部 dylib 注入失效。当前相机段为：`/redwood/lib/libredwood-torch26.dylib cameracaptured deferredmediad Camera`。
2. **`V53` 缓存戳联动**：凡修改 `V53/AVCaptureSession.plist` 或相机资源表，必须同步递增 `userland/inject_torch26.c` 中的 `REDWOOD_CAM_VOLATILE_STAMP_VAL`（当前为 `"t134v4-v53-3cam-v5\n"`），否则 `cameracaptured` 会继续沿用旧的 `com.apple.cameracapture.volatile`。
3. **禁止在 `Camera.app` 屏蔽 `_HDR10BitVideoSupported`**：在 `V53`（`iPhone18,1`）上，若在 `CameraUI` 中关掉 `_HDR10BitVideoSupported`，iOS 26 会启用 8-bit 统一拍照/视频图把 `1080p30/60` 强行绑定到 `format 14 (4032×3024)` 拖垮编码。正确做法是保留 `CameraUI` 该标记 + 剥离 `FastSwitchingMainCaptureStreamFormat`，再由 `cameracaptured` 透明将 `'x420'→'420v'` 与 `HEVC_Main10→HEVC_Main_AutoLevel` 转为 8-bit SDR。
4. **`kCFNull` PAC 陷阱**：`CMCapture` 停用流回调时会传入 `PixelBufferHandler = kCFNull` 而非 `NULL`，必须显式过滤 `kCFNull` / `CFNullGetTypeID()`，切忌直接按 Block 指针调用。
5. **冷启安卓 `adb` 稳定等待**：iOS 重启回安卓到达 `sys.boot_completed=1` 后，USB gadget 会在约 5～10 秒内二次枚举，刷机脚本须在 `wait_adb` 后留足 `>=12s` 缓冲（或失败后重试一次 `resolve_serial`）。
6. **`iOS 26 Camera.app` 实测归一化触控坐标（`rwtouch`）**：
   - 底部模式栏（`y=0.935`）：缩略图 `(0.145, 0.935)`、视频 `(0.415, 0.935)`、照片 `(0.585, 0.935)`、前后摄切换 `(0.855, 0.935)`；从视频右滑 1 格 `swipe 0.360 0.935 0.590 0.935 280` 落到**电影效果**，再点 `(0.285, 0.935)` 即进**慢动作**。
   - 快门/录停键 `(0.500, 0.828)`；`0.5x` 超广角 `(0.405, 0.725)`、`1x` `(0.595, 0.725)`；左上角画质弹窗 `(0.180, 0.125)`（分辨率行 `y=0.132`：高清 `0.325` / 4K `0.485`；帧率行 `y=0.172`：`24=0.320`, `30=0.480`, `60=0.650`, `120=0.820`）。

---

## 五、后续可选开发方向（待用户指示启动）

1. **Stage C（相机硬件编码与 ISP 进阶 — `docs/issue_tracker.md` Step 41h）**：
   - **高通 SM8750 Iris VPU 硬件 H.265/H.264 编码器接入**：当前 `1080p60`（198 帧）与 `慢动作 1080p120`（158 帧）靠 CPU `VCPHEVC` 软编，停录后刷盘分别需 ~34s / ~50s；接入硬件 VPU 后可实现 4K60 / 1080p120 实时零排队秒存。
   - **GPU（Metal/Vulkan）ISP 加速**：将 12.5MP / 4K60 5×5 去马赛克与色彩/降噪管线下沉 Adreno GPU，降低 CPU 发热并释放 4K60 录像余量。
2. **Step 42（蜂窝基带远期专项）**：参考 [baseband_upstream_notes.md](baseband_upstream_notes.md)，严守 `LUN 5` 只读红线，分阶段推进 `Mav25 / CommCenter` 与 SM8750 IPA v5.5。
3. **分支整理与发布**：`integration/trial-59` 相比 `main`（`trial-121`）已领先 16 个经真机验证封版的提交（`trial-122v2` ～ `trial-134v4`），如用户需要可整理合入 `main` 并更新双语 README / Release 指南。
