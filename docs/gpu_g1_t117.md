# trial-117 Milestone G1: GPU 栈升级 (`AdrenoMetal 0b7094bf` + `metal2vulkan 87a869f7`)

## 1. 升级背景与基线对照

本里程碑将 NX789J (SM8750 / Adreno 830 / iOS 26.0 23G90) 的 Metal-over-Turnip 桥接与着色器翻译栈从旧 `trial-108` 基线升级至上游最新 Runtime v2 架构，直接承接 `trial-116` 已落地的 `RedwoodGPU.cpp` P6（只读主机页 `kIODirectionOut` 回退导入）。

| 组件 | 旧基线 (`trial-108` 只读保留) | 新基线 (`trial-117` G1) | 关键架构演进 |
|---|---|---|---|
| `UniXNU/AdrenoMetal` | `cc0a4e8` | `0b7094bf` (`dfd86d2` 本地镜像) | C-ABI `NativeMetalObjects`、`HostMapping::alias` + `VK_EXT_external_memory_host` 零拷贝、YCbCr/Scanout 内建 AIR、CommandBuffer `keepForCommand` |
| `UniXNU/metal2vulkan` | `46e7cc96` | `87a869f7` (`1d20fb7` 本地镜像) | Runtime v2、零拷贝主机页导入、新版颜色写出架构（彻底根治旧 `Blend::half_float()` 单通道缺陷）、删除旧 `copied.rs` / `rotated.rs` |
| `RedwoodGPU.cpp` 内核驱动 | 无只读页回退 | `trial-116` P6 (`kIODirectionOut` 自动回退) | 支持常量表/只读主机页安全导入 |
| 本地 Turnip (`libvulkan_freedreno.dylib`) | 现有 `gpu2-work` 产物 | 沿用兼容（已逐项验明扩展门槛） | 见第 2 节 |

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

## 3. NX789J P1–P5 补丁逐项前移映射

所有增量补丁均拆分为可独立 `git apply --check` 的纯 LF 补丁与构建配方：

### 3.1 `patches/gpu2/t117-metal2vulkan.patch` (`7 files, +129/-17`)

| 编号 | 上游目标文件 | 内容与理由 |
|---|---|---|
| **P5a** | `crates/metal2vulkan-runtime/src/{cache.rs,device.rs}` | 新增 `M2V_SHADER_CACHE_MB`（范围 `1..=16384` MiB，iOS 默认 `64 MiB`，其他 `128 MiB`）+ `nx789j_cache_cap_tests` 单测，防止 `backboardd` / `SpringBoard` 长期运行管线缓存暴涨 |
| **P5b** | *(新版已根治，无需补丁)* | 旧 `Blend::half_float()` 单通道回退已在 `87a869f7` 新版 `color_writes.rs` 重写后消除 |
| **P5c** | `crates/metal2vulkan-runtime/src/{memory.rs,places.rs}` | 新增 `M2V_BLOCK_MB`（范围 `1..=256` MiB，默认 `16 MiB`）+ `nx789j_block_len_tests` 单测，配合 `t117-RedwoodMetalPlugin.mm` 的按进程分层预算（`backboardd=32 MiB`, Poster/Extension=`8 MiB`） |
| **P5d** | `crates/metal2vulkan-runtime/src/times.rs` | 4 处 `#[cfg(target_os = "macos")]` -> `#[cfg(target_vendor = "apple")]`，打通 iOS 26 `CLOCK_MONOTONIC_RAW` / `mach_continuous_time` |
| **P5e** | `crates/metal2vulkan-air/src/canon/link.rs`, `crates/metal2vulkan/src/pipeline/compile.rs` | 前移 RenderBox 单解析器链接回退，避免多模块符号链接冲突导致核心 UI 着色器编译失败 |
| *(已淘汰)* | 旧 `copied.rs` (`tag_neon`) | Runtime v2 已全面改用 `VK_EXT_external_memory_host` 零拷贝，彻底移除旧拷贝路径 |

### 3.2 `patches/gpu2/t117-adrenometal.patch` (`11 files, +960/-27`)

| 编号 | 上游目标文件 | 内容与理由 |
|---|---|---|
| **P1** | `NativeBridgeMetalFrontend.mm` | 前移 `extractEmbeddedMtlbSlice`（支持 Mach-O `0xfeedfacf` / Fat `0xcafebabe` 内嵌 `MTLB` 切片提取）与 `resolveCachedMetallibPath`（优先 `/private/var/redwood-hot/metallib-cache` -> `/redwood/metallib-cache`），接入 `newLibraryWithData:` / `newLibraryWithFile:` / `newDefaultLibraryWithBundle:` |
| **P2** | `NativeBridgeMetalFrontend.mm` | 移除 `NBTexture` 的 `counted`/`countUse`，把 `IOSurfaceIncrementUseCount` / `DecrementUseCount` 迁移至 `NBCommandBuffer` in-flight `own:` / `disown`（与新版 `keepForCommand:` 协同），彻底避免 `Camera` / `CAImageQueue` 纹理缓存永久耗尽 `BWPixelBufferPool` |
| **P3** | `NativeBridgeMetalFrontend.{h,mm}`, `bridge/NativeMetalObjects.{h,rs}`, `bridge/NativeMetalResources.rs` | 新增 `nmb_set_surface_note` 与 `nmb_buffer_new_no_copy_surface`，在 `HostMapping::alias` 后对真实导入别名地址 `(imported, imported_len)` 精确调用 `tu_darwin_note_surface`，并在失败/重试/`drop(mapping)` 前驱逐 |
| **P4** | `shaders/rotate_surface.ll`, `bridge/NativeMetalRotation.rs`, `bridge/NativeMetal{Bridge,Archive,Texture,Objects}.rs` | Runtime v2 已移除 `metal2vulkan` 内部旋转实现且 `NativeMetalTexture.rs` 拒绝 `rotation != 0`。本补丁在消费侧新增独立 GPU Compute 旋转模块：`plan_rotated_surface` 边界与 `row_pitch_short` 校验 + 逻辑尺寸 Private Twin 纹理 + Render Pass 前 `LoadAction::Load` 反旋转与结束后 `StoreAction::Store`/`MultisampleResolve` 旋转写回 + `row_pitch_short` CPU/Blit 越界拦截 + `rotation::tests` 单测（含 `rotate_surface.air -> SPIR-V` 翻译验证） |
| **iOS 26 兼容与辅助** | `NativeBridgeMetalFrontend.mm`, `NativeTurnipSmoke.h` | `MTLBarrierScopeRenderTargets` (`API_UNAVAILABLE(ios)`) 改为 `(MTLBarrierScope)(1ull<<2)`；补齐 `NBBuffer`/`NBTexture` `virtualAddress`/`bufferOffset` SPI；保留 `NB_MIN_COMMIT_MS` Poster 节流与 `libvulkan_freedreno.dylib` 回退路径 |

### 3.3 插件与构建脚本

- `patches/gpu2/t117-RedwoodMetalPlugin.mm`：保留 2 MiB `openDeviceSafeStack`、分进程 `M2V_BLOCK_MB`（`backboardd=32`, Poster/Extension=`8`）、`NB_MIN_COMMIT_MS=100`、`pandora_tu_debug`、`tu_darwin_note_surface`/`tu_darwin_lost_reason`；新增 `setenv("TU_DARWIN_HOST_IMPORT", "1", 0)` 与 `setenv("METAL2VULKAN_COMPILE_ON_ASKING_THREAD", "1", 0)`。
- `scripts/gpu2/build_gpu_t117.py`：一键复现补丁重置应用、5 个 AIR fixture 汇编（自动兼容 LLVM 18 `captures(none) -> nocapture`）、方案 M1（`-j1`, `debug=0`, `lto=false`, `codegen-units=16`, `llvm-args=-threads=1`，支持 `--m2` 降载至 `opt-level=2, codegen-units=32`）、ObjC++ 编译、Rust arm64e PAC 交叉编译、链接、`strip -x`、`codesign`、二进制验真及 3 组宿主机 Rust 单测。

---

## 4. 阶段 A 预检实测记录（已完成）

| 检查项 | 状态 | 实测耗时 | 峰值 RSS | 产物/备注 |
|---|---|---|---|---|
| `git apply --check` (`t117-metal2vulkan.patch`) | PASS | <0.1s | — | `7 files, +129/-17`, 纯 LF |
| `git apply --check` (`t117-adrenometal.patch`) | PASS | <0.1s | — | `11 files, +960/-27`, 纯 LF |
| AIR 汇编 (`5` 个 `.ll` -> `.air`) | PASS | <0.2s | — | `runtime_examples` (9,136 B), `function_constant` (4,772 B), `scanout_convert` (4,208 B), `ycbcr_convert` (12,544 B), `rotate_surface` (3,920 B) |
| `cc-AdrenoPM4` (`arm64e-apple-ios26.0`) | PASS | `0.0s` | `79.8 MiB` | `AdrenoPM4.o` |
| `objc-Frontend` (`NativeBridgeMetalFrontend.mm`) | PASS | `9.5s` | `316.3 MiB` | `NativeBridgeMetalFrontend.o` |
| `objc-Plugin` (`t117-RedwoodMetalPlugin.mm`) | PASS | `1.1s` | `166.8 MiB` | `RedwoodMetalPlugin.o` |
| 宿主构建脚本 `PATH` 预检修复 | PASS | — | — | 已确保 `/usr/bin` 优先于 Darwin `CommandLineTools` 并显式设 `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/cc` |

---

## 5. 阶段 B（待错峰解锁后一键执行）

因宿主机 16 GB 内存余量限制，阶段 B（`cargo +nightly build` 交叉编译 + 链接签名 + 3 组宿主机单测）按 `#532 [hold-cargo]` 暂缓，待其他轻量路线释放内存并协调 `[wsl-heavy-lock]` 后执行以下命令即可完整产出 `/root/hakios-nx789j/tmp_test/RedwoodMetal_t117`：

```bash
# 1. 在看板发 [wsl-heavy-lock] 并清理 WSL 页面缓存，确认 available >= 2000 MiB
wsl -u root -- bash -c "sync && echo 3 > /proc/sys/vm/drop_caches && free -m"

# 2. 执行方案 M1 全量离线构建、签名、二进制验真与 3 组定向 Rust 单测
wsl -u root -- python3 -u /mnt/h/nx789j-hakios-ios26/scripts/gpu2/build_gpu_t117.py --apply-patches

# （若单 crate 峰值逼近 2.3 GiB，自动改用 --m2 降载模式）
# wsl -u root -- python3 -u /mnt/h/nx789j-hakios-ios26/scripts/gpu2/build_gpu_t117.py --m2
```

### 阶段 B 待回填指标占位
- `libnative_metal_bridge.a` 大小与各 crate 实测峰值 RSS：*待阶段 B 执行后回填*
- `/root/hakios-nx789j/tmp_test/RedwoodMetal_t117` 字节数、SHA-256、`otool -hv` / `otool -L`、`codesign -v`：*待阶段 B 执行后回填*
- 3 组定向单测（`nx789j_cache_cap_tests`、`nx789j_block_len_tests`、`rotation::tests`）：*待阶段 B 执行后回填*

---

## 6. 后续 `@integrator` 打包接线与无风险热测回滚指引

1. **阶段 B 产出的二进制路径**：`/root/hakios-nx789j/tmp_test/RedwoodMetal_t117`
2. **COM7 非侵入热测（无需刷机，随时一键回滚 `t108`）**：
   - `hot.py --port COM7 push /root/hakios-nx789j/tmp_test/RedwoodMetal_t117 /redwood/lib/RedwoodMetal.bundle/RedwoodMetal`
   - 重启 `backboardd` / `SpringBoard` 验证桌面、RenderBox、Camera 拍照/视频与横屏旋转；
   - 若有任何异常，立即 `hot.py --port COM7 revert /redwood/lib/RedwoodMetal.bundle/RedwoodMetal` 秒级回滚至 `trial-108` 黄金基线。
3. **封板合入**：确认热测通过后，仅需在打包配方中将 `RedwoodMetal.bundle/RedwoodMetal` 源路径从 `RedwoodMetal_t108` 切换为 `RedwoodMetal_t117`，无需改动内核或 Turnip dylib。
