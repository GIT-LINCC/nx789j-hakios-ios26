# trial-117 / trial-119 Milestone G1: GPU 栈升级 (`AdrenoMetal 0b7094bf` + `metal2vulkan 87a869f7`)

## 1. 升级背景与基线对照

本里程碑将 NX789J（SM8750 / Adreno 830 / iOS 26.0 `23G90`）的 Metal-over-Turnip 桥接与着色器翻译栈从旧 `trial-108` 基线升级至上游最新 **Runtime v2** 架构，承接 `trial-116` 已落地的 `RedwoodGPU.cpp` P6（只读主机页 `kIODirectionOut` 回退导入），并完成真机 **5 大全场景**（中文主屏桌面、Sileo、设置 Liquid Glass、Camera 实时流 562 帧、Safari 真 90° 横屏旋转）全绿验收。

| 组件 | 旧基线 (`trial-108` 只读保留) | 新基线 (`trial-117` G1 终版) | 关键架构演进 |
|---|---|---|---|
| `UniXNU/AdrenoMetal` | `cc0a4e8` | `0b7094bf` (`dfd86d2` 本地镜像) | C-ABI `NativeMetalObjects`、`HostMapping::alias` + `VK_EXT_external_memory_host` 零拷贝、YCbCr/Scanout 内建 AIR、CommandBuffer `keepForCommand`、P6 iOS 线性对齐/无内存目标能力校准 |
| `UniXNU/metal2vulkan` | `46e7cc96` | `87a869f7` (`1d20fb7` 本地镜像) | Runtime v2、零拷贝主机页导入、新版颜色写出架构（彻底根治旧 `Blend::half_float()` 单通道缺陷）、删除旧 `copied.rs` / `rotated.rs` |
| `RedwoodGPU.cpp` 内核驱动 | 无只读页回退 | `trial-116` P6 (`kIODirectionOut` 自动回退) | 支持常量表/只读主机页安全导入 |
| 本地 Turnip (`libvulkan_freedreno.dylib`) | 现有 `gpu2-work` 产物 | 沿用兼容（已逐项验明扩展门槛） | 见第 2 节与第 6 节 G2 性能发现 |

> **只读基线保护**：`/root/hakios-nx789j/gpu2-work`、`/root/hakios-nx789j/tmp_test/RedwoodMetal_t108`（`35,216,224 B`, `sha256=0e7cdb1645424f34b1acaac7fd1c8d3fbe7b04fd2397a380a1e2b8a93ef84b1c`）与旧 `patches/gpu2/RedwoodMetalPlugin.mm` 全程只读零改动。

---

## 2. 本地 Turnip 硬件门槛与时钟域审计结论

在编写任何补丁前，已逐项核查 `metal2vulkan-runtime/src/floor.rs` 与本地 Turnip 源码（`tu_knl_darwin_redwood.h`, `tu_device.cc`, `vk_physical_device.c`, `vk_device.c`）：

1. **强制扩展 (`DEVICE_EXTENSIONS`) 全部满足**：
   - `VK_EXT_robustness2`、`VK_EXT_calibrated_timestamps`、`VK_EXT_line_rasterization` 均已在本地 `libvulkan_freedreno.dylib` 启用。
2. **关键可选扩展全部满足**：
   - `VK_EXT_external_memory_host`（`minImportedHostPointerAlignment = 4096`、`memoryTypeBits = 1u`）、`VK_EXT_attachment_feedback_loop_layout`、`VK_EXT_border_color_swizzle`、`VK_EXT_shader_stencil_export`、`VK_EXT_image_2d_view_of_3d` 全部就绪。
3. **Darwin 校准时钟域全绿**：
   - `mesa/src/vulkan/runtime/vk_physical_device.c:295-300` 与 `vk_device.c:893-938` 在 Darwin 上同时暴露 `VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR` 与 `VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR`，无需裁剪 `times.rs` 时钟语义，仅需将 `target_os = "macos"` 放宽为 `target_vendor = "apple"`（P5d）。
4. **`TU_DARWIN_HOST_IMPORT=1` 与 `tu_darwin_note_surface` 协同机制**：
   - 本地 `tu_knl_darwin_redwood.h:356-418` 在主机指针导入时：
     - 先查 `rw.surfaces[]` 是否命中 `base == a->address`，命中走 `RW_SURFACE` (`0x7e`) 并登记 `rw.surfs[]`（用于 `MiniIOSurfaceDrawn` 垂直同步与防撕裂）；
     - 未命中时**仅当设置了环境变量 `TU_DARWIN_HOST_IMPORT=1`** 才走 `RW_HOST` (`0x7c`) -> `RedwoodGPU.cpp` P6（支持只读主机页自动回退）。
   - 由于 `AdrenoMetal 0b7094bf` 的 `NativeMetalResources.rs::Buffer::import` 会先经 `HostMapping::alias` (`mach_vm_remap`) 生成**新虚拟地址 `imported`** 再交给 Vulkan 导入，若仅在 ObjC 层对原地址调 `tu_darwin_note_surface` 会全部失配。因此 P3 将 `tu_darwin_note_surface` 下沉至 Rust `Buffer::import_with_surface` 对 `imported` 精确登记并在失败/对齐重试/`drop(mapping)` 前驱逐，同时在 `t117-RedwoodMetalPlugin.mm` 默认注入 `setenv("TU_DARWIN_HOST_IMPORT", "1", 0)`。

---

## 3. NX789J P1–P6 补丁逐项映射

所有增量补丁均拆分为可独立 `git apply --check` 的纯 LF 补丁与构建配方：

### 3.1 `patches/gpu2/t117-metal2vulkan.patch` (`8 files, +200/-18`, `18,388 B`, 纯 LF)

| 编号 | 上游目标文件 | 内容与理由 |
|---|---|---|
| **P5a** | `crates/metal2vulkan-runtime/src/{cache.rs,device.rs}` | 新增 `M2V_SHADER_CACHE_MB`（范围 `1..=16384` MiB，iOS 默认 `64 MiB`，其他 `128 MiB`）+ `nx789j_cache_cap_tests` 单测，防止 `backboardd` / `SpringBoard` 长期运行管线缓存暴涨 |
| **P5b** | *(新版已根治，无需补丁)* | 旧 `Blend::half_float()` 单通道回退已在 `87a869f7` 新版 `color_writes.rs` 重写后消除 |
| **P5c** | `crates/metal2vulkan-runtime/src/{memory.rs,places.rs}` | 新增 `M2V_BLOCK_MB`（范围 `1..=256` MiB，默认 `16 MiB`）+ `nx789j_block_len_tests` 单测，配合 `t117-RedwoodMetalPlugin.mm` 的按进程分层预算（`backboardd=32 MiB`, Poster/Extension=`8 MiB`） |
| **P5d** | `crates/metal2vulkan-runtime/src/times.rs` | 4 处 `#[cfg(target_os = "macos")]` -> `#[cfg(target_vendor = "apple")]`，打通 iOS 26 `CLOCK_MONOTONIC_RAW` / `mach_continuous_time` |
| **P5e** | `crates/metal2vulkan-air/src/canon/link.rs`, `crates/metal2vulkan/src/pipeline/compile.rs` | 前移 RenderBox 单解析器链接回退，避免多模块符号链接冲突导致核心 UI 着色器编译失败 |
| **P5f** | `crates/metal2vulkan-runtime/src/floor.rs` | **真机排雷实证补丁**：`RedwoodGPU.cpp` 默认 `gGPUCached=0`（`kIOMapWriteCombineCache`），本地 Turnip (`tu_knl_darwin_redwood.h:335`) 严格仅暴露 `types[0] = DEVICE_LOCAL \| HOST_VISIBLE \| HOST_COHERENT`（无 `HOST_CACHED`），上游 `floor.rs` 硬性要求 `HOST_CACHED` 会触发 `BelowFloor` 拒开设备。本补丁新增 `SHARED_MEMORY_FALLBACK` 与 `choose_with_fallback(memory, usable, allow_uncached_shared)`（iOS 默认 `true`，有 `HOST_CACHED` 时始终优先，无则回退写合并一致类型；非 iOS 保持上游严格契约）+ `nx789j_floor_memory_fallback_tests` 单测 |
| *(已淘汰)* | 旧 `copied.rs` (`tag_neon`) | Runtime v2 已全面改用 `VK_EXT_external_memory_host` 零拷贝，彻底移除旧拷贝路径 |

### 3.2 `patches/gpu2/t117-adrenometal.patch` (`12 files, +1058/-43`, `76,747 B`, 纯 LF)

| 编号 | 上游目标文件 | 内容与理由 |
|---|---|---|
| **P1** | `NativeBridgeMetalFrontend.mm` | 前移 `extractEmbeddedMtlbSlice`（支持 Mach-O `0xfeedfacf` / Fat `0xcafebabe` 内嵌 `MTLB` 切片提取）与 `resolveCachedMetallibPath`（优先 `/private/var/redwood-hot/metallib-cache` -> `/redwood/metallib-cache`），接入 `newLibraryWithData:` / `newLibraryWithFile:` / `newDefaultLibraryWithBundle:` |
| **P2** | `NativeBridgeMetalFrontend.mm` | 移除 `NBTexture` 的 `counted`/`countUse`，把 `IOSurfaceIncrementUseCount` / `DecrementUseCount` 迁移至 `NBCommandBuffer` in-flight `own:` / `disown`（与新版 `keepForCommand:` 协同），彻底避免 `Camera` / `CAImageQueue` 纹理缓存永久耗尽 `BWPixelBufferPool` |
| **P3** | `NativeBridgeMetalFrontend.{h,mm}`, `bridge/NativeMetalObjects.{h,rs}`, `bridge/NativeMetalResources.rs` | 新增 `nmb_set_surface_note` 与 `nmb_buffer_new_no_copy_surface`，在 `HostMapping::alias` 后对真实导入别名地址 `(imported, imported_len)` 精确调用 `tu_darwin_note_surface`，并在失败/重试/`drop(mapping)` 前驱逐 |
| **P4** | `shaders/rotate_surface.ll`, `bridge/NativeMetalRotation.rs`, `bridge/NativeMetal{Bridge,Archive,Texture,Objects}.rs` | Runtime v2 已移除 `metal2vulkan` 内部旋转实现且 `NativeMetalTexture.rs` 拒绝 `rotation != 0`。本补丁在消费侧新增独立 GPU Compute 旋转模块：`plan_rotated_surface` 边界与 `row_pitch_short` 校验 + 逻辑尺寸 Private Twin 纹理 + Render Pass 前 `LoadAction::Load` 反旋转与结束后 `StoreAction::Store`/`MultisampleResolve` 旋转写回 + `row_pitch_short` CPU/Blit 越界拦截 + `rotation::tests` 单测（含 `rotate_surface.air -> SPIR-V` 翻译验证） |
| **P6** | `bridge/NativeMetalCapabilities.rs`, `bridge/NativeMetalObjects.rs` | **彻底根治 `backboardd` 首帧零提交 (`c0/0`) 补丁**：① 新增 `IOS_MAX_LINEAR_ALIGNMENT = 64` 与 `clamp_linear_alignment(raw, is_ios)`，在 iOS 上将对外声明的线性纹理/IOSurface 行对齐（`minimumLinearTextureAlignmentForPixelFormat:`、5 项设备全局线性/IOSurface 对齐属性与 `nmb_device_linear_bytes_per_row`）从 Turnip 实测最大 `512 B`（来自 `RGBA16Float` 64px）封顶至 `64 B`，使 NX789J `1216×2688` `BGRA8Unorm` 屏幕 IOSurface（`bytesPerRow = 4864 B`，`4864 % 64 == 0`, `4864 % 256 == 0`, **`4864 % 512 == 256 != 0`**）不再被 `QuartzCore` 拒绑（Runtime v2 内部 `check_over` 仍按真实硬件对齐决策 `Form::InPlace` vs `Form::Copied`，`4864 B BGRA8Unorm` 仍走零拷贝 `InPlace`）；② 将 `supportsMemorylessRenderTargets` 设为 `1`（与 `NativeMetalTexture.rs:90-96` 已有 `Memoryless -> Private` 支持一致）；③ iOS 上 `isDepth24Stencil8PixelFormatSupported` 返回 `0`（与 Apple iOS GPU 能力表一致）；④ 新增 `capabilities::tests` 单测（3 项） |
| **iOS 26 兼容与辅助** | `NativeBridgeMetalFrontend.mm`, `NativeTurnipSmoke.h` | `MTLBarrierScopeRenderTargets` (`API_UNAVAILABLE(ios)`) 改为 `(MTLBarrierScope)(1ull<<2)`；补齐 `NBBuffer`/`NBTexture` `virtualAddress`/`bufferOffset` SPI；保留 `NB_MIN_COMMIT_MS` Poster 节流与 `libvulkan_freedreno.dylib` 回退路径 |

### 3.3 插件与构建脚本

- `patches/gpu2/t117-RedwoodMetalPlugin.mm`（`13,741 B`, 纯 LF）：保留 2 MiB `openDeviceSafeStack`、分进程 `M2V_BLOCK_MB`（`backboardd=32`, Poster/Extension=`8`）、`NB_MIN_COMMIT_MS=100`、`pandora_tu_debug`、`tu_darwin_note_surface`/`tu_darwin_lost_reason`；新增 `setenv("TU_DARWIN_HOST_IMPORT", "1", 0)` 与 `setenv("METAL2VULKAN_COMPILE_ON_ASKING_THREAD", "1", 0)`；修复 `openDeviceWorker` 中 `nmb_last_error()` TLS 悬空指针 UAF（改为 `OpenArgs::lastError[512]` 拷贝后返回），并将首次遥测窗口提前至 8s。
- `scripts/gpu2/build_gpu_t117.py`（`17,200 B`, 纯 LF）：一键复现补丁重置应用、5 个 AIR fixture 汇编（自动兼容 LLVM 18 `captures(none) -> nocapture`）、方案 M1（`-j1`, `debug=0`, `lto=false`, `codegen-units=16`, `llvm-args=-threads=1`，支持 `--m2` 降载）、ObjC++ 编译、Rust arm64e PAC 交叉编译、链接、`strip -x`、`codesign`、二进制验真及 **5 组（8 项）** 宿主机 Rust 单测。

---

## 4. `backboardd` 首帧零提交 (`c0/0`) 根因二分实证（P6）

此前首轮热测中，`SpringBoard` 可正常出帧（243 提交），但 `backboardd`（`isRenderServer == true`）卡在 `T0: c0/0, T function n=0, T pipeline n=0, s0/0, B4, x6`。通过在真机运行纯 ObjC 动态开关诊断探针（`/private/var/tmp/bb_fix_*`，零 Rust 重编），完成 5 组精确二分控制实验：

| 实验组 | 配置差异 | `bb_diag` 总记录 | `commits` | `rce` (RenderPass) | `iosurf` 绑定数 | `heaps` | `pipes` | 现象 |
|---|---|---|---|---|---|---|---|---|
| `[base]` | 上游默认（线性对齐 `512 B`, `ml=0`） | `55` | **`0`** | `0` | **`0`** | `0` | `0` | 仅做 4 次 blit 查找表初始化，跳过全部显示 IOSurface 绑定，黑屏 |
| `[ml_only]` | 仅 `supportsMemorylessRenderTargets=1` | `120` | `0` | `24` | `0` | `0` | `0` | 进入 `776×24` memoryless 探测，但仍拒绑 `1216×2688` 显示 IOSurface |
| `[align64_only]` | **仅将线性/IOSurface 对齐从 `512 B` 封顶为 `64 B`** | **`1032`** | **`154`** | **`157`** | **`2`** | `2` | `7` | **立刻解封 `QuartzCore` 显示合成并正常出图！** |
| `[ml_plus_align64]` | `ml=1` + 线性对齐封顶 `64 B` | `764` | `101` | `125` | `2` | `2` | `7` | 正常合成渲染 |
| `[allcaps]` | `align64 + ml=1 + d24s8=0` 全能力校准 | **`2517`** | **`208`** | **`533`** | **`3`** (`1216×2688` x2 + `927×270`) | `2` (128 MiB) | `57` | 全管线完整点亮，**0 运行期报错** |

**数学根因**：Runtime v2 用 `VK_IMAGE_TILING_LINEAR` 实测 Turnip 行对齐为 `64 px`（`BGRA8Unorm = 256 B`, `RGBA16Float = 512 B`），上游 `NativeMetalCapabilities.rs` 将 5 项全局线性/IOSurface 对齐均上报为 `max = 512 B`。NX789J `1216×2688` `BGRA8Unorm` 屏幕 IOSurface 行步长为 `1216 × 4 = 4864 B`（`4864 % 512 = 256 != 0`），触发 `QuartzCore` 跳过 `newTextureWithDescriptor:iosurface:plane:`。P6 将 iOS 对外线性对齐封顶至 `64 B` 后，`QuartzCore` 立即绑定显示 IOSurface，同时 Runtime v2 内部 `check_over` 仍按真实硬件对齐判断（`4864 % 256 == 0` 仍走零拷贝 `Form::InPlace`）。

---

## 5. 离线构建、签名验真与 5 组（8 项）宿主机 Rust 单测（全部 PASS）

| 检查项 | 状态 | 实测耗时 | 峰值 RSS | 产物/备注 |
|---|---|---|---|---|
| `git apply --check --reverse` (`t117-metal2vulkan.patch`) | PASS | <0.1s | — | `8 files, +200/-18` (`18,388 B`), `CR=0` 纯 LF |
| `git apply --check --reverse` (`t117-adrenometal.patch`) | PASS | <0.1s | — | `12 files, +1058/-43` (`76,747 B`), `CR=0` 纯 LF |
| AIR 汇编 (`5` 个 `.ll` -> `.air`) | PASS | <0.2s | — | `runtime_examples`, `function_constant`, `scanout_convert`, `ycbcr_convert`, `rotate_surface` |
| 增量交叉编译 + 链接 + `strip -x` + `codesign -v` + 8/8 markers | PASS | `16.0s` | `422.0 MiB` | **`RedwoodMetal_t117`**: **`16,451,552 B`**, **`sha256=4398624d6b0790ee2864f6f027513e2dac4934224aeb9672bcccc66135833abf`**, `arm64e PAC00/USR00 BUNDLE`, 8/8 纯系统库 |
| 宿主机单测 1: `cache::nx789j_cache_cap_tests` (1/1) | PASS | — | — | `shader_cache_cap_defaults_and_env_override` (P5a) |
| 宿主机单测 2: `memory::nx789j_block_len_tests` (1/1) | PASS | — | — | `block_len_defaults_and_env_override` (P5c) |
| 宿主机单测 3: `floor::nx789j_floor_memory_fallback_tests` (1/1) | PASS | — | — | `turnip_write_combine_shared_fallback_and_strict_contract` (P5f) |
| 宿主机单测 4: `rotation::tests` (2/2) | PASS | — | — | `ios_quartzcore_rotated_framebuffer_pitch_validated_against_stored_extent` + `rotate_surface_air_translates_to_valid_spirv` (P4) |
| 宿主机单测 5: `capabilities::tests` (3/3) | PASS | — | — | `ios_linear_alignment_clamps_turnip_512_for_quartzcore_display_surfaces` + `memoryless_render_targets_capability_matches_texture_support` + `ios_depth24_stencil8_unsupported` (P6) |
| 只读 `RedwoodMetal_t108` 基线核查 | PASS | — | — | `35,216,224 B`, `sha256=0e7cdb1645424f34b1acaac7fd1c8d3fbe7b04fd2397a380a1e2b8a93ef84b1c` 零变动 |

一键全量复现命令：

```bash
wsl -u root -- python3 -u /mnt/h/nx789j-hakios-ios26/scripts/gpu2/build_gpu_t117.py --apply-patches
```

---

## 6. 真机非侵入 COM7 热替 5 大全场景验收结果（全部 PASS，均经人工肉眼审图）

在现役 `trial-118v3` 真机上通过 `hot.py --port COM7 push` 非侵入热替 `/redwood/lib/RedwoodMetal.bundle/RedwoodMetal` 并重启 `backboardd` / `SpringBoard`（确认横幅：`redwood-metal: backboardd opened AdrenoMetal 0b7094bf + m2v 87a869f7 ... M2V_BLOCK_MB=32 HOST_IMPORT=1`），完成 5 大核心场景实拍（全部经 `COM6` 硬件帧缓冲直读 + CRC32 校验 + 人工肉眼审图）与 3 分钟连续稳跑：

| 场景 | 对应验证点 | 真机遥测与实拍结果 | 肉眼审图核验 |
|---|---|---|---|
| **1. 中文主屏桌面 (`01_home_real`)** | P1/P3/P5/P6 核心合成 + Liquid Glass + 120 Hz 帧间隔 | `1216×2688`, 非黑 `99.9%` (`507` 色桶); `T0 S c371/0 d371 p67 R2956 D9537`, `F tex x0 s4/0`; 稳态 GPU 渲染仅 **`75–95 us/帧`**; `MiniIOMobileFramebuffer` 实测 `81–82` 帧 `<10 ms` 间隔、`0 swaps came before GPU work` | PASS：全彩渐变壁纸无断层、Liquid Glass 底部 Dock/搜索胶囊/天气与日历小组件/中文字形/图标描边均锐利准确 |
| **2. Sileo (`02_sileo`)** | 第三方越狱 App + RenderBox UI | `1216×2688`, 非黑 `99.8%` (`22` 色桶), `0` 报错 | PASS：`精选` 标题、用户头像、顶部 `43⚡` 电池、底部 5 标签与红点旋转图标清晰无花屏 |
| **3. 设置 Preferences (`03_settings`)** | 多行列表 + Liquid Glass 高斯模糊浮层 | `1216×2688`, 非黑 `98.9%` (`58` 色桶), `0` 报错 | PASS：彩色系统图标、开关、中文字形与底部悬浮 `搜索` Liquid Glass 实时高斯模糊背景清晰自然 |
| **4. Camera.app 实时流 (`04_camera`)** | **P2** in-flight `IOSurfaceIncrementUseCount` + YCbCr AIR 转换 | `dcam: live: OV50E40 1280x720 BGGR` 连续稳跑 **`562` 帧**（`session_frames=562, active=0 dma_held=0`），`T2 YC conv 39`，**0 `BWPixelBufferPool` 耗尽**，0 表面拒绝 | PASS：顶部绿点相机隐私灯亮起、底部快门/`视频\|照片` 切换栏/前置翻转按钮及半透明 Liquid Glass 浮层后方实时取景正常 |
| **5. Safari 真 90° 横屏旋转 (`05_landscape_90`)** | **P4** GPU Compute `rotate_surface` + `WebKit.GPU` | 注入 `hw.nx789j_sensor_orient_test=3` (`land_left,test`) -> `MobileSafari` + `com.apple.WebKit.GPU`（`7 surface imports, 0 host imports`）以 `355 frames in 6045 ms (58 FPS)` 流畅完成 90° 横屏渲染并干净回正 `orient=1 -> 0` | PASS：整个 Safari 界面（地址栏、书签、分享/新建标签与中文提示语）严格 90° 横屏排布，零裁剪、零花屏、零偏移 |
| **静默与还原门禁 (`#262`)** | 全程零发声/零震动/零风扇 + 测后洁净还原 | `hw.nx789j_fan_duty == 0x00000000`; `hot.py revert` + `respring` 后验证 `stat`: `type=symlink mode=0755 link=/private/var/redwood-lib-orig/RedwoodMetal.bundle/RedwoodMetal` | PASS：真机 100% 回归洁净 `trial-118v3` |

---

## 7. 关键性能发现与下一阶段（G2）优化蓝图：`RW_HOST` 每次提交全量刷缓存热点

在 3 分钟连续稳跑遥测中，虽然 Runtime v2 自身的 GPU 硬件执行耗时从旧 `t108` 的 `~645 us/帧` 骤降至 **`75–95 us/帧`**（快约 **7–8 倍**！），但也精确定位到 1 个位于 **Turnip + `RedwoodGPU.cpp`（超出本阶段 `gpu2-t117` 只读边界）** 的主机缓存刷新瓶颈：

1. **量化现场**：
   - `t117` 按 Runtime v2 零拷贝契约启用 `TU_DARWIN_HOST_IMPORT=1` 后，`backboardd` 缓存的约 `160–183` 个 `newBufferWithBytesNoCopy:` 主机图元（共 **`78–79.6 MiB`**，含 `13,074,432 B` 全屏壁纸等）常驻于 Turnip 的 `rw.hosts[]`；
   - 现有 Turnip `tu_knl_darwin_redwood.h:2802-2813` 在**每一次** GPU 提交中无条件将全部 `rw.hosts[0..host_count-1]` 附入 `bos[]`；
   - 现有内核 `RedwoodGPU.cpp:1485-1492` 对每个 `GPU_BUFFER_HOST` 缓冲（**即使其已带 `MSM_BO_GPU_READONLY` 只读标志，CPU 页为 `PROT_READ` 永远不可再写！**）在每次提交前执行全量 `redwood_gpu_to_memory`（`dc cvac`）；
   - 导致 `RedwoodGPU` 每次提交在 CPU 端耗时 **`6–17.6 ms` 刷出 `79,584 KB`**（`gpu2-rwtime: m5 101/1774ms slow 101`），比 GPU 实际执行时间（`0.078 ms`）高出 **200 倍**，将稳态合成帧率限制在 ~20–58 FPS。
2. **G2 根治蓝图（仅需 2 处极简精准改动，彻底释放 120 Hz 满血性能）**：
   - **内核 `RedwoodGPU.cpp`（~5 行）**：在 `hostBuffer()` 导入 `readonly == true`（`MSM_BO_GPU_READONLY`）缓冲时执行一次初始 `redwood_gpu_to_memory`，并在 `submit()` 的第 1485 行跳过 `MSM_BO_GPU_READONLY` 主机页的重复 `dc cvac`（只读页不可被 CPU 改写，无需帧帧重刷）；
   - **Turnip `tu_knl_darwin_redwood.h`（~20 行）**：仅附带本次提交实际引用的 `RW_HOST` BO（或区分读写标志，避免将未使用的常驻主机缓冲挂入每帧提交列表）。
   - 预期收益：提交期 CPU dcache 刷新从 `17.6 ms / 79.6 MiB` 骤降至 `< 0.2 ms`，配合 Runtime v2 `75–95 us/帧` GPU 速度实现真正满血 120 Hz！

---

## 8. `@integrator` 打包接线建议与零风险回滚指引

1. **当前打包策略建议**：
   - `RedwoodMetal_t117`（`16,451,552 B`, `sha256=4398624d6b0790ee2864f6f027513e2dac4934224aeb9672bcccc66135833abf`）已完成 Milestone G1 功能与 5 场景真机全绿收官，随时可通过 `hot.py push` 零刷机热替体验；
   - 若 `trial-119` 追求极致 120 Hz 桌面流畅度，建议**保持 `trial-119` 默认打包基线为只读黄金版 `RedwoodMetal_t108`**，待 G2（`RedwoodGPU.cpp` + Turnip 跳过只读 `RW_HOST` 重复刷缓存）合入后再将默认基线一次性切为 `RedwoodMetal_t117`（亦可由 `@coordinator` 决定是否直接于 `trial-119` 切入）。
2. **随时秒级热测 / 回滚命令**：
   ```bash
   # 热推体验 G1 终版
   python3 scripts/host/hot.py --port COM7 push /root/hakios-nx789j/tmp_test/RedwoodMetal_t117 /redwood/lib/RedwoodMetal.bundle/RedwoodMetal
   python3 scripts/host/hot.py --port COM7 respring backboardd SpringBoard

   # 随时秒级回滚至 trial-108 黄金基线
   python3 scripts/host/hot.py --port COM7 revert /redwood/lib/RedwoodMetal.bundle/RedwoodMetal
   python3 scripts/host/hot.py --port COM7 respring backboardd SpringBoard
   ```
