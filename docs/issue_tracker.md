# NX789J iOS 26 问题清单与上游吸收追踪表

> 更新时间：2026-11-22 · 对应当前活跃基线：`trial-56`（已刷入 `_a` 槽位验证启动通过，`VKTEST: PASS`，待机 `45.1°C`）；**`trial-57`（Dual-CDC + `hotd` + 离线崩溃修复）与 `trial-58`（多分支深度整合：`integration/trial-58`）已完成离线构建与 `apfsck -cw` 全量校验，待手机连接后实机刷入验收**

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
| **`yechenan/data-a-live`**（`ShueiTsuki/data-a-live` 延续仓） | **已在 `trial-58` 核对并吸收剩余高价值项** | `askAnswer` 缓存、`0202`/`0203`、`0329` sandbox、`46e7cc96` 已内置 `m2v 0001/0002/0004/0005/0007/0008/0011/0012`；`trial-58` 补齐 `64 MiB` iOS `ShaderCacheOptions` 上限与 `Blend::half_float()` `Rounded` 单通道回退 | `0330` + `pandora_sink`、`0320` AMP Edge P-spill、`0332` 15 个 GPU 客户端按需实机评估 |
| **`UniXNU/AdrenoMetal`** | **已在 `trial-58` 升级（`1503e29`）** | `cc0a4e8` + `trial-56` VA 驱逐 + `trial-57` `/private/var/redwood-hot/metallib-cache` 回退 + **`trial-58` `0xfeedfacf` (`MH_GPU`) AppleGPU Mach-O 多块未特化 `MTLB` 最优选择器（0 解析错误）** | 后续跟进上游新提交 |
| **`UniXNU/UniXNU`** | **已在 `trial-58` 吸收触控保持/图标刷新/跨环同步范式** | SMMU/PM4 + Turnip 11 月 6 项修复 + **`trial-58` `hakios_nx789j_touch.c` `897ea4f` 2 帧短丢包保持、校验前于 ACK、分段关中断、80ms 卡死自愈、16ms 优先级 92 轮询、`gpu-build.id` 跨版本 `IconServices` 自动清理、Ring 0 `IOSurface` 3ms 跨环读前写同步与 `16 KiB / 96` 小 BO 复用** | 待连接手机实机复测滑动/长按跟手性与帧率表现 |
| **`steelbrain/metal2vulkan`** | **已在 `trial-58` 补强编译与审计** | `46e7cc96` + `0063` + `0064` + **`trial-58` iOS `64 MiB` 默认着色器缓存上限（`M2V_SHADER_CACHE_MB` 可调）+ `Blend::half_float()` `Rounded` 精度回退 + 250 个系统 `.metallib`（28,006 个函数）离线 0 错误解析审计** | 实机稳帧后再评估 `IconRendering` GPU 实测 |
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
- [ ] **Step 2（`trial-48`~`51` 持续验证，`trial-58` 离线补强待实机验收）**：排查并修复桌面多任务管理及系统扩展黑屏闪退（`trial-58` 已修复 `ubc_subr.c` 空 `csb_entitlements` / `csb_csm_obj` 被 PAC 签名为 `0x0048ce0000000000` 引发的 178 次 `hakios: crash cs_blob`、`AdrenoMetal` 与 `pack_trial58.py` 补全 `0xfeedfacf` AppleGPU Mach-O 未特化 `MTLB` 提取、并将 `KaleidoscopePoster`/`AegirPoster`/`Unity2025Poster`/`UnityPoster`/`WeatherPoster`/`PridePosterExtension`/`MonogramPosterExtension` 纳入 `libredwood26` 与 `inject.conf`，离线 250 个 `.metallib` 全量审计 0 错误；待手机连接刷入 `trial-58` 实测）
- [ ] **Step 3（`trial-48`~`51` 持续验证，`trial-58` 离线增强待实机复测）**：排查并修复照片（Photos / `com.apple.mobileslideshow`）等系统应用打开闪退（已合入 `0329` sandbox extensions、`libredwood26` 大栈保护，以及 `trial-58` 的 `ubc_subr.c` PAC 空指针修复、`NUNICalliopeShadersCompanion`/`ShutterLiquid` Mach-O MTLB 修复，待实机打开照片/壁纸/Safari 复测）
- [x] **Step 4（`trial-58` 代码修复与宿主 5/5 单测验证通过，待实机复测）**：优化触控跟手感，消除“滑动偶尔短暂失灵、再滑一次恢复”现象（分支 `fix/touch-gt9916` 已修复 [hakios_nx789j_touch.c](file:///root/hakios-nx789j/xnu-12377/bsd/dev/hakios_nx789j_touch.c)：先校验再 ACK 与 3x 重试、bitbang 16 字节关中断分段、80ms 卡死及大跳变 `UP+DOWN` 自愈、`UniXNU 897ea4f` 2 帧短丢包保留、8 帧静默基线防护、`16 ms` / 优先级 `92` 轮询；宿主 5 项单测与 XNU 编译全过）
- [x] **Step 5E（`trial-58` 离线优化完成，待实机测帧率与显示同步）**：`perf/gpu-display-stability` 已在 `metal2vulkan` 启用 iOS 默认 `64 MiB` 着色器缓存上限与 `Blend::half_float()` `Rounded` 单通道精度回退（`13/13` 扩展精度单测通过），在 `RedwoodGPU.cpp` 加入 Ring 0 `IOSurface` 3ms 跨环读前写等待与 `16 KiB / 96` 小 BO 缓存扩容；`pack_trial58.py` 加入 `gpu-build.id` `IconServices` 缓存自动失效、同框架及 `/redwood/metallib-cache` SHA256 相对符号链接去重，`apfsck -cw` 洁净通过（`vendor_boot.img` `sha256=42fe8cb2...`）。
- [x] **Step 5（`trial-52` / `53` / `54` / `55` / `56` 已完成并验证通过）**：全套升级 GPU 翻译与驱动栈拔高全局流畅度
  - **Stage 5A（`trial-52`）**：WSL 交叉编译 `arm64e` 升级版 **Mesa Turnip**（`85fda3b` + `mesa-85fda3b-dada.patch` + 6 项 UniXNU 11 月 Turnip/IR3 修复，含 `ir3-fragment-consts`、跨 cache 共享 shader、`tu_bo` 锁内清零防 UAF、`tu_attachment_unpadded`、`256 MiB` BO 上限与 128 buffer 提交对齐），`VKTEST: PASS (0 failures)`，启动单次 GPU 提交耗时由 `3.86 ms` 降至 `2.59–2.77 ms`。
  - **Stage 5B（`trial-53` -> `trial-54`）**：WSL 交叉编译 `arm64e` 原生 PAC 版 **`metal2vulkan 46e7cc96`（R2507 + `0063` + `0064` + iOS Mach VM `reachable_now`/`read_pages`）** + **`UniXNU/AdrenoMetal cc0a4e8`**（自研洁净 `RedwoodMetalPlugin.mm` 适配 `RedwoodGPU`）+ `libredwood26.dylib` 自动卸载旧版 `rw_mirror_*` 钩子改由原生 `CopiedBuffers+0064` 接管。
  - **根治 `trial-53` 暴露的 4 项问题并交付 `trial-54`**：① 设备初始化改在 2 MiB 栈辅助线程运行，彻底消除 `CollectionsPoster`/`chronod`/`MobileSlideShow` 在 512 KB GCD 线程加载 Turnip 的 `SIGBUS` 栈溢出循环与 93°C 发热（待机温度回落至 **`52.1°C`**、全核忙碌率 `3/1/0/0/0/0/0%`）；② 过滤 `BinaryArchiveMiss` 串口刷屏（`QCOM USB LOSS` 降至 10 次）；③ `backboardd`/`SpringBoard` 显存池块调优至 `M2V_BLOCK_MB=32`，`backboardd` 独占纹理分配由 `792 MiB -> 50 MiB`（-94%），Turnip 总显存由 `1498 MB -> 496 MB`（省 1 GB），可用内存达 **`3405 MB`**；④ 实测单次 GPU 提交耗时由 `trial-51` 的 `4.2–7.6 ms` 降至 **`1.9–3.0 ms`**，冷编译 160 条管线仅 **`2.06 s`**，动画峰值帧率达 **`68–105 FPS`**（半数帧间隔 `< 9 ms`），零 GPU Fault / 零重启 / 零 `SIGBUS`。
  - **Stage 5C（`trial-55` 根治红蓝通道互换色偏）**：排查 `trial-54` 壁纸及部分界面 `R <-> B` 精确反转（状态栏电池红条正常），定位为新版 `metal2vulkan 46e7cc96` 给线性 `BGRA8Unorm` 渲染目标添加 `R8G8B8A8_UNORM` 可变视图格式后，触发了 Mesa Turnip 上游缺陷——`fd6_view.cc` 将 `view->is_mutable` 误设为 `layout->is_mutable`（在线性 `TILE6_LINEAR` 下仍为 `true`），导致 GMEM 瓦片回写/加载（`store_cp_blit`、`r3d_src_gmem`、`r3d_src_gmem_load`、`r3d_dst_gmem`）对红蓝通道二次互换，而 sysmem 渲染路径正常。吸收上游 `UniXNU` `turnip-gmem-mutable-swap.patch` + `turnip-gmem-memory-side-swap.patch` 的 3 处净修复重编 `libvulkan_freedreno.dylib`（`sha256=96d7c20b...`），`trial-55` 实机 `VKTEST: PASS`、零 `SIGBUS` / 零 GPU Fault、待机 **`42.8–43.6°C`**、动画峰值 **`74–76 FPS`**，截屏 `t55_partial.png` 与 `t55_kbd.png` 逐像素核验壁纸与图标色彩完全恢复正常。
  - **Stage 5D（`trial-56` 根治新版 AdrenoMetal 下键盘 `G`/`L` 按键白色横纹色块）**：捕获全屏截图 `t55_kbd.png` 数学反推定位：`120×162` `A8Unorm`（`128 B/row`、`32,768 B` `Shmem`）按键遮罩每隔 16 行在 `dx=52..119` 出现 17 组 `[0,0,0,255]` 虚线（`15×128+52 = 1972 B = 493×4 B`），与桌面 `493 px` 宽天气小组件 IOSurface 行布局字节级吻合。根因为升级 `AdrenoMetal cc0a4e8` 后 `libredwood26` 自动跳过了旧 `rw_mirror_*` 驱逐钩子，而 `NativeBridgeMetalFrontend.mm` 仅在 `surfaceBuffer()` 登记 `gSurfaceNote` 从不在释放/`newBufferWithBytesNoCopy:` 时驱逐，且 `tu_knl_darwin_redwood.h` 仅检查 `a->bytes <= rw.surfaces[i].bytes + 4095`。在 Turnip 与 Metal 前端部署三层纵深防护（重叠 VA 区间驱逐、`releaseSurface`/`surfaceBuffer` 失败/`newBufferWithBytesNoCopy:` 主动驱逐、BO 导入 `±16 KB` 尺寸下界校验），`trial-56`（`vendor_boot.img` `sha256=124b1f78...`）实机验证 `VKTEST: PASS`、零 `SIGBUS`、抢占零故障、待机 `45.1°C`，串口日志实证 `backboardd` 所有 `16–64 KB` 非表面缓冲区均不再误命中已释放 IOSurface。
  - **可选后续子项**：在用户实测确认 `trial-56` 键盘、色彩与流畅度稳定后，可按顺序推进 Step 2/3（多任务/照片复测）、Step 4（触控优化）或做一次 A/B 测试尝试撤掉 `IconRendering` 的 `FORCE_SOFTWARE_RENDERER=1`。
- [x] **Step 6（符号化与离线 `.metallib` 解析回归工具已在 `trial-58` 建成）**：已交付 `scripts/host/symbolicate_cdc_log.py`（全进程崩溃自动符号化定位）与 `scripts/gpu2/run_metallib_audit_t58.py`（250 个 `.metallib` / 28,006 个函数 0 错误回归）；待连接手机后补齐 USB 自动滑屏 UI 巡检联动。
