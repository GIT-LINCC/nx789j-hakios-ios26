# `trial-121`：根治 Runtime v2 锁屏/多任务黑带锯齿撕裂、吸收上游 PR #74 并完成内核 `scanout` 双保险加固

## 1. 现象与二分定位过程（在线热推 `hotd` 零刷机隔离）

在 `trial-120` 升级至 Runtime v2（`AdrenoMetal 0b7094bf + metal2vulkan 87a869f7`）后，锁屏唤醒、锁屏自动息屏及切入/切出多任务时偶发持续约 1 秒的横向黑带与 64 px 阶梯状锯齿撕裂（位于屏幕约 1/3 和 2/3 高度，旧 `trial-119` `RedwoodMetal_t108` 无此现象）。

通过在 `xiaoxin` 上构建带运行时开关的诊断版本并经 `COM7` `hotd` 在线热替换，经 4 轮二分彻底锁定根因：

| 实验组 | 隔离变量 | 真机现象 | 排除/确认结论 |
| :--- | :--- | :--- | :--- |
| Test 3A | `M2V_NO_FEEDBACK_LOOP=1` | 仍复现且恶化（桌面横滑也出现） | 排除 attachment feedback loop；切回 GMEM 仅改变时序 |
| Test 3B | `M2V_NO_INPLACE_HOST=1` | 仍复现 | 排除零拷贝原位线性宿主 `VkImage` |
| Test 3C | `TU_DEBUG=flushall,noubwc,sysmem,nocb` | 仍复现 | 排除 Turnip GMEM / UBWC / 批内 GPU 缓存屏障 |
| Test 3D / 3E / 3F | 关 FB read / memoryless / `TU_DARWIN_HOST_IMPORT=0` / 关 purge & block=16M | 仍复现 | 排除 `RW_HOST` 宿主导入与内存池碎片 |
| Test 4A | 全同步提交 + 禁 Heap + 禁 Pool + Over-discard | **100% 消失**（但卡顿） | 锁定为异步提交/同步时序竞态 |
| Test 4B–4D | 仅禁 Heap / Pool / Over-discard（不加同步） | 仍复现（仅改变概率） | 证实真正根治变量是同步提交，而非内存复用 |
| Test 5A | `nmb_command_buffer_native_presentation` + `wait_scheduled` | 仍复现 | 排除仅 `submit.rs` `GROUP` 延迟 |
| Test 5B | 仅客户端（非 `backboardd`）同步等待 | 仍复现且主屏卡顿 | 排除跨进程 Ring-1 -> Ring-0 竞态 |
| Test 5C | 仅 `backboardd` 同步等待 | **100% 消失且流畅** | 根因锁定在 `backboardd` 提交到显示链路 |
| Test 6A | `backboardd` 提交 N 前仅等 N-1 完成（N 异步返回） | 仍复现；`COM6` 抓到 `fStatStale=31–40 / Shown=17–23` | 证实竞态在帧 N 的 GPU 绘制与显示扫描输出之间 |
| **Test 6B** | **仅 `backboardd` 且 `self.nativePresentation == YES`（写 `IOSurface` 的 CB）同步等待** | **100% 消失且流畅，驱动更快（82 fps, 2.07 ms）** | **精准锁定最小根治集合** |

## 2. 根因机理

1. `MiniIOMobileFramebuffer.cpp` 使用双缓冲 `IOSurface`（`surface 3 / 4`），并在 `IOMobileFramebuffer::show()` 中调用 4 条 CPU `scanoutSlice()` 线程拷贝 13 MB 画面到 DPU 扫描缓冲（约 `2.9–3.6 ms`）。
2. Runtime v2 默认全异步 `-commit` 下，`backboardd` 往往在 GPU 尚未向 `RedwoodGPU` 提交或完成绘制前就调用 `IOMobileFramebufferSwapEnd`，触发 `fStatStale / fStatStaleShown`（等待 `SWAP_NEW_MS = 33 ms` 超时后直接拷贝半成品表面）。
3. 更深层地，内核 `IOMobileFramebuffer::show()` 原先在调用 `scanout()` **之前**（L1309–L1313）就提前推进 `fSwapFirst` 并唤醒 `fSwapLock`，且拷贝期间未持有 `MiniIOSurface` `useCount`（`IOSurfaceIsInUse()` 为 `false`）。当 `backboardd` 异步流水线化下一帧时，Adreno 830 会在 `scanoutSlice` 4 线程拷贝中途清屏/重绘同一块表面，直接形成 1/3、2/3 高度的横向切带与 64 px 瓦片阶梯撕裂。

## 3. 正式修复方案（用户态 + 内核双保险）

1. **`AdrenoMetal` 前端精准呈现同步**（`patches/gpu2/t117-adrenometal.patch` -> `NativeBridgeMetalFrontend.mm`）：
   - 在 `-[NBCommandBuffer commit]` `encodeFlush()` 后，仅对 `nativeIsRenderServer() && self.nativePresentation` 执行 `encodeDrain()` + `nmb_command_buffer_wait(_handle, 0)`；普通客户端 App 与 `backboardd` 非表面命令缓冲完全保持异步。
2. **吸收上游 `UniXNU/AdrenoMetal` PR #74（`e0d8c3c9`）**（`patches/gpu2/t117-adrenometal.patch` -> `NativeMetalCapabilities.rs` + `NativeBridgeMetalFrontend.mm`）：
   - 将 `iosurfaceTextureAlignmentBytes` 与 `iosurfaceReadOnlyTextureAlignmentBytes` 固定返回 `16` 字节（同时保留 `minimumLinearTextureAlignmentForPixelFormat:` 的 `[16, 64]` clamp），修复“设置”侧边栏/列表等 16/32 字节行对齐 SF Symbols 图标被 Core Image 拒收的问题；`native-metal-bridge` 全量 **30/30** 单元测试通过。
3. **XNU 内核 `scanout` 双保险加固**（`MiniIOSurface.{h,cpp}` + `MiniIOMobileFramebuffer.cpp`）：
   - 新增 `MiniIOSurfaceSetKernelUse(MiniIOSurface * s, int delta)`（`gSurfaceLock` 保护 + `__ATOMIC_RELEASE` 发布至 `shared()->useCount`），与客户端 `ref->use` 完全正交；
   - `IOMobileFramebuffer::present()` 入队时对各层表面 `+1`，`presenter()` 在 `show()`（含 4 线程 `scanoutSlice` 与 `drawLayer`）全部完成后对称 `-1` + `MiniIOSurfaceDrop()`，再锁 `fSwapLock` 推进 `fSwapFirst`、`fSwapsWaiting--` 并唤醒等待者（`show()` 中 `scanRes < 0` 判据同步更新为 `fSwapsWaiting > 1`）。
4. **B1-v2 精准全屏终态 `6pt` 圆角修复**（`scripts/userland/build_inject26_t112.py` -> `libredwood26_t112.dylib` `sha=4e61159f...`）：
   - 撤销旧版对 `UIScreen._displayCornerRadius`、`SBAppSwitcherPageView` 与 `SBFluidSwitcherItemContainer` 的全局拦截，改为仅 hook 6 个全屏终态 `SBSwitcherModifier` 的 `cornerRadiiForIndex:`，彻底消除灵动岛/多任务卡片被压成小圆角矩形的副作用，并恢复应用展开从大圆角丝滑过渡到 `6pt` 物理屏边缘（详见 [b1_sileo_anim_t118.md](file:///H:/nx789j-hakios-ios26/docs/b1_sileo_anim_t118.md)）。

## 4. 实机冷启验收数据（`trial-121`）

- 产物哈希：`kernel_sha=fc9301ae...`（对比 `t120` 符号表仅增 `MiniIOSurfaceSetKernelUse`，`+80 B`）、`RedwoodMetal_t121 sha=b61f27d7...`、`libredwood26_t112.dylib (B1-v2) sha=4e61159f...`、`root-trial121.apfs sha=259e5766...`（`apfsck -cw clean`）、`vendor_boot.img sha=c109afdd...`（`payload=36,814,928 B`，余量 `59.09 MB`，`cmdline=897 B`）。
- 实机冷启后连续 6 个交互统计窗口（含打开 `Preferences[241]`、877 次 GPU 提交/5s）：

| 指标 | `trial-120` 异步竞态（Test 6A） | `trial-121` 双保险正式版（冷启实测） |
| :--- | :--- | :--- |
| 锁屏唤醒 / 息屏 / 多任务黑带撕裂 | 稳定复现 | **完全消失（0%）** |
| `MiniIOMobileFramebuffer` 驱动耗时/帧 | `6,055 us` | **`1,588 – 2,635 us`** |
| `MiniIOMobileFramebuffer` 等 GPU 耗时 | `2,459 us` | **`0 – 3 us`**（低频过渡 `29 us`） |
| `fStatHeld`（队列阻塞数） | `76` | **`0`**（全 6 窗口零阻塞） |
| `fStatStale / fStatStaleShown` | `31–40 / 17–23` | **`0 / 0`**（全 6 窗口零过期） |
| 帧间隔分布（中位 / P95） | 抖动明显 | **中位 `< 9–10 ms`，95% `< 14–16 ms`**（连续交互 60–72 fps） |
| G2 选择性缓存刷写 | `rw_flushed=63–254 KB` | **`rw_flushed=33–254 KB` vs `track_skipped=17–27 MB`（>99% 跳过，零回归）** |
