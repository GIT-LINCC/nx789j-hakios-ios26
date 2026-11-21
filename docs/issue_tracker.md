# NX789J iOS 26 问题清单与上游吸收追踪表

> 更新时间：2026-11-22 · 对应当前活跃基线：`trial-56`（已刷入 `_a` 槽位验证启动通过，`VKTEST: PASS`，待机 `45.1°C`）

---

## 一、已解决基线项（保持零回归）

- [x] **USB CDC 裸命令稳定重启回 Android `_b`**（`trial-41` 起验证通过：`usb_cdc_terminal.py --port COM4 --command REBOOT`）
- [x] **桌面图标 8px 竖纹消除**（`IconRendering` 开启 `FORCE_SOFTWARE_RENDERER=1` + 扁平图标路径，`trial-43`/`44`/`45`/`46` 实机截图零竖纹）
- [x] **日历图标左右滑动变透明修复**（对透明角区域补绘不透明浅色/深色圆角底）
- [x] **设置所在第 1 页 `250–400 ms` 剧烈顿卡消除**（`trial-45` 修复 512 项 `SpringBoard` 内存 `UIImage` 缓存；第 1 页日历与时钟重复 miss 由 `9/7 -> 1/1` 次，主线程恢复耗时由 `113.8–311.1 ms -> 0.5–41.2 ms`）
- [x] **App Library / Spotlight 搜索键入引发 `SpringBoard` 黑屏转圈修复**（`trial-46`：`PRSModelManager loadCannedModelWithType:error:` 与 `SSCoreMLInterface initSpecificModel:error:` 保护生效，用户实测确认“黑屏转圈没了”）
- [x] **`backboardd` `128 MiB` Metal Heap 伪装与槽位安全**（`OutOfMemory(Heap)=0`、`made apart=0`、`cannot change=0`、GPU `1050 MHz`、`_b` 全量校验不变、`_a` 单次试启保护）
- [x] **已验证内置于当前预编译 GPU 插件的 `AdrenoMetal` 补丁**（核验 `/root/hakios-nx789j/gpu2-prebuilt/RedwoodMetal.bundle/RedwoodMetal`：`0202` returning refusing encoder 替代 `nil`、`0203` `first problem:` 首错标记、`userDictionary`、`globalTraceObjectID` 均已存在）

---

## 二、上游成果吸收盘点矩阵

| 上游仓库 | 本地基线现状 | 关键已有提交/补丁 | 尚未吸收的现成方案（优先评估复用） |
| :--- | :--- | :--- | :--- |
| **`yechenan/data-a-live`**（`ShueiTsuki/data-a-live` 延续仓） | 本地插件已带 `userDictionary` (`d9a894a`)、`globalTraceObjectID` (`6da3eb3`) | `askAnswer` 缓存、`0202`/`0203` 插件侧能力 | `0329` 宽松沙盒扩展签发与容器路径（**直接修 `Photos`/`assetsd` `TCCPhotosService` 闪退**）；`0330` + `pandora_sink`（防 `CommCenter` 等失效 daemon 空转/卡设置）；`ad05978` Turnip `tu_bo` finish 顺序修 GPU 卡死；`m2v 0011` 4 MiB 池 / `m2v 0012`+`0318` 描述符池复用；`m2v 0002/0004/0005/0007` 减每帧分配（`101 -> 113 fps`）；`0320` AMP Edge P-spill；`0332` 15 个 GPU 客户端 |
| **`UniXNU/AdrenoMetal`** | **已升级至 `cc0a4e8` + `trial-56` VA 驱逐补丁（`trial-53/54/56` 实机验证通过）** | `cc0a4e8` 全部能力（`arm64e` PAC、`R2507` 桥接、staged row copies、tiling costs、compute reuse、原生 `NativeMetalPurge`、`MTLCompiler` 动态加载、`b3a8Planes`、2 MiB 安全栈初始化）+ `releaseSurface` / `surfaceBuffer` 失败 / `newBufferWithBytesNoCopy:` 主动调用 `gSurfaceNote(0, ptr, len)` 驱逐失效 IOSurface VA | 后续跟进上游新提交 |
| **`UniXNU/UniXNU`** | 使用 `SM8750`/`NX789J` 自研移植补丁集 | SMMU/PM4 基础设施 + Turnip 11 月 6 项修复（`ir3-fragment-consts`、共享管线缓存、`bo-finish` 锁内清零、`unpadded` GMEM、设备重启保活） | `471976d`/`49310a8` 跨 GPU 构建桌面图标存储刷新；`897ea4f` 触控面板参考帧更新间隔与连续 3 帧短丢包保留/预测跟踪范式 |
| **`steelbrain/metal2vulkan`** | **已升级至 `46e7cc96`（`0.2.0` / `R2507`）+ `0063` + `0064` + iOS 26 精简适配（`trial-53/54/56` 实机验证通过）** | `R2507` + `0063` 主线优化 + `0064` 原生 `CopiedBuffers` 越界页检查（iOS `mach_vm_region`/`mach_vm_read_overwrite`）+ `M2V_BLOCK_MB` + RenderBox 单链接函数回退 | 可选测试卸载 `IconRendering` `FORCE_SOFTWARE_RENDERER=1`（验证新版 `R2507` + `tu_attachment_unpadded` 能否在 GPU 上零条纹绘制桌面图标） |
| **`Mesa` (`Turnip / Freedreno Gen8`)** | **已升级重编（`trial-52/53/54/55/56` 实机 `VKTEST: PASS`）** | `85fda3b` + `mesa-85fda3b-dada.patch` + UniXNU 11 月 Turnip/IR3 补丁（含 `turnip-gmem-mutable-swap` + `turnip-gmem-memory-side-swap` 线性附件 GMEM 红蓝通道交换修复）+ `trial-56` `tu_darwin_note_surface` 重叠区间驱逐与 `±16 KB` BO 导入尺寸校验 + `256 MiB` max BO / 128 buffers 对齐 `RedwoodGPU` | 后续如需要可评估 Mesa 更新主线与 `darwin_sparse_vma_init` |
| **`superboyyy/hakios-arm64e-dada`** | 本地 `repo` 同源底座（`f1ae906`） | CPU/PAC/UFS/Audio/GPU 底座 | 持续比对后续上游对 `xnu`、`userland` 与 daemons 补丁 |

---

## 三、待解决问题清单（按顺序推进，完成即打勾）

- [x] **Step 0**：防止重复造轮子方法论写入全局规则 + 完成上游社区成果与本地预编译缺口盘点
- [x] **Step 1（`trial-46` 已验证通过）**：修复 App Library / Spotlight 搜索按键盘引发 `SpringBoard` 黑屏转圈（`SpotlightServices` 在缺 `.mlmodelc` 时给 `[NSURL initFileURLWithPath:]` 传入 `nil` 触发 `NSInvalidArgumentException`；挂钩 `PRSModelManager loadCannedModelWithType:error:` 与 `SSCoreMLInterface initSpecificModel:error:` 后，实机 `prs=1 ml=1`、`SpringBoard[10]` 零崩溃，用户已确认“黑屏转圈没了”）
- [x] **Step 1b（`trial-47` 已验证通过）**：修复放大镜下方刮花花屏（`shot-2.png` 捕获取证：`No Results` `A8Unorm` `896 B/row` 图层读取了残留 `BGRA8` `1024 B/row` 清除按钮像素；`trial-47` 借鉴上游 `AdrenoMetal c9ebd2f / 0064` 方案，以 `NBBuffer` `setMirrorLength:` / `dealloc` + `NBCommandBuffer commit` 分区域 `vm_region_64` 与逐页安全同步修复；`shot-1.png` 及用户实测确认花屏消失）
- [x] **Step 1c（`trial-47` / `48` / `50` / `51` 已验证）**：修复长按退格键不连续删字/偶发松手删大串/长按反馈与触控起手延迟，并修正移动滑动被误注零速度点问题（`trial-47` 在 `DOWN` 加入 `DIGITIZER_POSITION` + `touch_hb_thread`；`trial-48` 续发间隔调优至 `32 ms` + 跨尺寸图标缓存复用；`trial-50/51` 在位移 `dx > 600 || dy > 600` 进入滑动后立即清除 `touch_hb_mask`，既保长按又防短滑速度归零回弹）
- [x] **Step 1d（`trial-49` / `51` 已验证）**：修复键盘按键（如 `'A'` 键 `32,768 B`）在 `CA::Render::Shmem` -> `NBBuffer` -> `NBTexture` 路径的残留 `IOSurface` 误判花屏（`trial-49` 在 `newTextureWithDescriptor:` / `didModifyRange:` 前同步 Mirror 并通过 `tu_darwin_note_surface(0xffffffffu, ptr, 0)` 驱逐失效地址缓存，`t49_tail.log` 实测捕获驱逐 `ptr=0x112a90000 len=32768`；`trial-51` 将全量 Mirror 钩子精准收敛至仅 `backboardd` 挂载，避免拖累 `Preferences`/`SpringBoard` 多任务切换帧率）
- [x] **Step 1e（`trial-50` / `51` 已验证）**：修复开机/负一屏/设置/多任务卡顿与桌面图标竖纹回归（移除 `WidgetRenderer` 的 `NB_MIN_COMMIT_MS=50` 强制休眠；在 `/LaunchDaemons` 清理所有 Apple 守护进程的 `OS_ACTIVITY_DT_MODE` 并将 `554` 个 Apple 守护进程 stdout/stderr 静音至 `/dev/null`，120s 日志量由 `301,127` 行降至 `33,981` 行；撤回 `pandora_sink` 对 `CommCenter` 的 1s `HOLD_NS` 阻塞，保留 `SpringBoard` 内 `SBTelephonyManager`/`AVHapticClient`/`_UIKBFeedbackGenerator` 抑制，开机进入桌面耗时从 `trial-50` 的 `105s` 缩回 **`31.5s`**、解锁动画达 **`93 FPS`**；恢复 `iconservicesagent` 的 `FORCE_SOFTWARE_RENDERER=1` 消除 8px 桌面图标条纹与 221MB GPU 抢占）
- [ ] **Step 2（`trial-48`~`51` 持续验证中）**：排查并修复桌面进入多任务管理（App Switcher）等场景的黑屏转圈（已修正 `big_pthread_create()` 对 `0 < stack < 4 MiB` 线程未扩容至 `24 MiB` 的判断反转缺陷，并将 `Photos`/`Spotlight`/`MobileCal`/`MobileSafari`/`Maps`/`MobileNotes` 纳入大栈保护，待进一步实测确认）
- [ ] **Step 3（`trial-48`~`51` 持续验证中）**：排查并修复照片（Photos / `com.apple.mobileslideshow`）等系统应用打开闪退（内核已合入 `yechenan/data-a-live` `0329` sandbox extensions issue/consume，`assetsd` 数据迁移已正常完成，待实机打开照片/日历/Safari 复测）
- [ ] **Step 4**：优化触控跟手感，消除“滑动偶尔短暂失灵、再滑一次恢复”现象（审计 [hakios_nx789j_touch.c](file:///root/hakios-nx789j/xnu-12377/bsd/dev/hakios_nx789j_touch.c) GT9916 GENI/bitbang 轮询、清中断时序、finger up/down 边界及虚拟 HID 上报管线，借鉴 `UniXNU` 触控状态保持与参考帧刷新策略）
- [x] **Step 5（`trial-52` / `53` / `54` / `55` / `56` 已完成并验证通过）**：全套升级 GPU 翻译与驱动栈拔高全局流畅度
  - **Stage 5A（`trial-52`）**：WSL 交叉编译 `arm64e` 升级版 **Mesa Turnip**（`85fda3b` + `mesa-85fda3b-dada.patch` + 6 项 UniXNU 11 月 Turnip/IR3 修复，含 `ir3-fragment-consts`、跨 cache 共享 shader、`tu_bo` 锁内清零防 UAF、`tu_attachment_unpadded`、`256 MiB` BO 上限与 128 buffer 提交对齐），`VKTEST: PASS (0 failures)`，启动单次 GPU 提交耗时由 `3.86 ms` 降至 `2.59–2.77 ms`。
  - **Stage 5B（`trial-53` -> `trial-54`）**：WSL 交叉编译 `arm64e` 原生 PAC 版 **`metal2vulkan 46e7cc96`（R2507 + `0063` + `0064` + iOS Mach VM `reachable_now`/`read_pages`）** + **`UniXNU/AdrenoMetal cc0a4e8`**（自研洁净 `RedwoodMetalPlugin.mm` 适配 `RedwoodGPU`）+ `libredwood26.dylib` 自动卸载旧版 `rw_mirror_*` 钩子改由原生 `CopiedBuffers+0064` 接管。
  - **根治 `trial-53` 暴露的 4 项问题并交付 `trial-54`**：① 设备初始化改在 2 MiB 栈辅助线程运行，彻底消除 `CollectionsPoster`/`chronod`/`MobileSlideShow` 在 512 KB GCD 线程加载 Turnip 的 `SIGBUS` 栈溢出循环与 93°C 发热（待机温度回落至 **`52.1°C`**、全核忙碌率 `3/1/0/0/0/0/0%`）；② 过滤 `BinaryArchiveMiss` 串口刷屏（`QCOM USB LOSS` 降至 10 次）；③ `backboardd`/`SpringBoard` 显存池块调优至 `M2V_BLOCK_MB=32`，`backboardd` 独占纹理分配由 `792 MiB -> 50 MiB`（-94%），Turnip 总显存由 `1498 MB -> 496 MB`（省 1 GB），可用内存达 **`3405 MB`**；④ 实测单次 GPU 提交耗时由 `trial-51` 的 `4.2–7.6 ms` 降至 **`1.9–3.0 ms`**，冷编译 160 条管线仅 **`2.06 s`**，动画峰值帧率达 **`68–105 FPS`**（半数帧间隔 `< 9 ms`），零 GPU Fault / 零重启 / 零 `SIGBUS`。
  - **Stage 5C（`trial-55` 根治红蓝通道互换色偏）**：排查 `trial-54` 壁纸及部分界面 `R <-> B` 精确反转（状态栏电池红条正常），定位为新版 `metal2vulkan 46e7cc96` 给线性 `BGRA8Unorm` 渲染目标添加 `R8G8B8A8_UNORM` 可变视图格式后，触发了 Mesa Turnip 上游缺陷——`fd6_view.cc` 将 `view->is_mutable` 误设为 `layout->is_mutable`（在线性 `TILE6_LINEAR` 下仍为 `true`），导致 GMEM 瓦片回写/加载（`store_cp_blit`、`r3d_src_gmem`、`r3d_src_gmem_load`、`r3d_dst_gmem`）对红蓝通道二次互换，而 sysmem 渲染路径正常。吸收上游 `UniXNU` `turnip-gmem-mutable-swap.patch` + `turnip-gmem-memory-side-swap.patch` 的 3 处净修复重编 `libvulkan_freedreno.dylib`（`sha256=96d7c20b...`），`trial-55` 实机 `VKTEST: PASS`、零 `SIGBUS` / 零 GPU Fault、待机 **`42.8–43.6°C`**、动画峰值 **`74–76 FPS`**，截屏 `t55_partial.png` 与 `t55_kbd.png` 逐像素核验壁纸与图标色彩完全恢复正常。
  - **Stage 5D（`trial-56` 根治新版 AdrenoMetal 下键盘 `G`/`L` 按键白色横纹色块）**：捕获全屏截图 `t55_kbd.png` 数学反推定位：`120×162` `A8Unorm`（`128 B/row`、`32,768 B` `Shmem`）按键遮罩每隔 16 行在 `dx=52..119` 出现 17 组 `[0,0,0,255]` 虚线（`15×128+52 = 1972 B = 493×4 B`），与桌面 `493 px` 宽天气小组件 IOSurface 行布局字节级吻合。根因为升级 `AdrenoMetal cc0a4e8` 后 `libredwood26` 自动跳过了旧 `rw_mirror_*` 驱逐钩子，而 `NativeBridgeMetalFrontend.mm` 仅在 `surfaceBuffer()` 登记 `gSurfaceNote` 从不在释放/`newBufferWithBytesNoCopy:` 时驱逐，且 `tu_knl_darwin_redwood.h` 仅检查 `a->bytes <= rw.surfaces[i].bytes + 4095`。在 Turnip 与 Metal 前端部署三层纵深防护（重叠 VA 区间驱逐、`releaseSurface`/`surfaceBuffer` 失败/`newBufferWithBytesNoCopy:` 主动驱逐、BO 导入 `±16 KB` 尺寸下界校验），`trial-56`（`vendor_boot.img` `sha256=124b1f78...`）实机验证 `VKTEST: PASS`、零 `SIGBUS`、抢占零故障、待机 `45.1°C`，串口日志实证 `backboardd` 所有 `16–64 KB` 非表面缓冲区均不再误命中已释放 IOSurface。
  - **可选后续子项**：在用户实测确认 `trial-56` 键盘、色彩与流畅度稳定后，可按顺序推进 Step 2/3（多任务/照片复测）、Step 4（触控优化）或做一次 A/B 测试尝试撤掉 `IconRendering` 的 `FORCE_SOFTWARE_RENDERER=1`。
- [ ] **Step 6**：建立 USB 模拟触摸自动化 UI 巡检与全进程崩溃自动符号化回归套件（翻页 / 多任务 / 控制中心 / 搜索输入 / 设置 / 照片自动回归，提前批量暴露隐性闪退）
