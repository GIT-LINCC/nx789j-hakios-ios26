# Step 28D Milestone G2（`trial-120`）：三层按需 `RW_HOST` 缓存冲刷，切换新一代 GPU 运行时释放满血 120 Hz

## 1. 问题量化（G1 vs G2 实机对比）

在 `trial-119`（Milestone G1）验证 `RedwoodMetal_t117`（`AdrenoMetal 0b7094bf + metal2vulkan 87a869f7`）点亮 5 大场景后，虽然 GPU 硬件纯执行耗时已比旧 `t108` 快 7–8 倍，但 `TU_DARWIN_HOST_IMPORT=1` 下 `backboardd` 常驻的 `111–173` 个 `RW_HOST` 主机缓冲（`74–82 MB`）在每次提交都被无条件附入 `bos[]` 并由内核全量 `dc cvac`，将提交期 CPU 阻塞在 `6.0–17.6 ms`。

`trial-120`（Milestone G2）实施三层协同优化，并正式将 `vendor_boot_a` 默认 GPU 运行时由旧 `RedwoodMetal_t108`（`35.22 MB`）切换为新一代 **`RedwoodMetal_t120`（`16.45 MB`）+ `libvulkan_freedreno_t120.dylib`**：

| 指标 | G1 优化前 (`trial-119` 热测) | G2 优化后 (`trial-120` 冷启实测) | 提升幅度 |
| :--- | :--- | :--- | :--- |
| 每提交缓存冲刷量 / 耗时 | `79,472 KB` / `6,039 – 17,600 µs` | **`90 KB` / `8 µs`**（活跃期 `90–312 KB`, `8–29 µs`） | **冲刷量 -99.89%，耗时降 `755×–2,200×`** |
| `backboardd` `m5` 提交耗时 | `348/2,245 ms`（`6.45 ms/次`, 100% 慢提交） | **`301/17 ms`（`0.056 ms/次`, 0.6% 慢提交）** | **提速 `38×–115×`** |
| `MiniIOMobileFramebuffer` 帧间隔 | 中位 `17–26 ms`，`0–81` 帧 `<10 ms` | **`353/418`（84.4%）`< 10 ms`，中位 `< 9 ms`，P95 `< 18 ms`** | **真满血 120 Hz 节拍** |
| `RedwoodGPU` 跳过明细 | 无拆分 | `track_skipped = 71,397 KB`, `ro_skipped = 1–255 KB`, `rw_flushed = 90 KB` | 实证 99.8% 为空闲可写主机缓冲 |
| `vendor_boot_a` Payload | `44.65 MB` | **`36.80 MB`**（余量 `59.10 MB`） | **净瘦身 `-7.84 MB`** |
| 稳定性与静默门禁 | `0 faults` | **`PANIC_OR_PAC=0`, `GPU faults=0`, `fan_duty=0`** | 全绿无回归 |

---

## 2. 三层架构设计与双向兼容保障

1. **Layer 1 — 内核 `patches/xnu-12377/added/iokit/Kernel/RedwoodGPU.cpp`**（`KERNEL_T120 sha256=0fa7f4f0...`, `RedwoodGPU.cpo FP_ARITH=0`）：
   - `hostBuffer()` 在 `memory->map()` 之后、获取 `gGPULock` 之前执行一次初始 `redwood_gpu_to_memory()` + 屏障，确保所有导入页（无论只读/可写）首次可见；
   - `submit()` 对不可改写的 `GPU_BUFFER_HOST | MSM_BO_GPU_READONLY` 直接跳过重复 `dc cvac`，并保留 `GPU_SUBMIT_BO_TRACK (0x8000)` 的围栏追踪（`b->fence = request->fence`）以保障延迟释放安全；
   - 新增 5 秒整型遥测行 `RedwoodGPU: host-cache/sub: rw_flushed=... ro_skipped=... track_skipped=...`。
2. **Layer 2 — Turnip `patches/gpu2/t120-turnip-host-selective.patch`**（`libvulkan_freedreno_t120.dylib sha256=994efa53...`, `codesign -v` PASS，只读 `out-turnip` 零改动）：
   - `rw.hosts[512]` 扩展记录 `{handle, addr, bytes, dirty}`（导入时默认 `dirty = 1`，保证即使搭配旧内核也至少在首帧冲刷一次）；
   - 导出默认可见符号 `tu_darwin_touch_host(const void *ptr, uint64_t bytes)`（`ptr == NULL || bytes == 0` 保守全标脏）；
   - 仅当 `TU_DARWIN_HOST_SELECTIVE=1` 时，对 `dirty == 0` 的常驻空闲 `RW_HOST` 附带 `GPU_SUBMIT_BO_TRACK (0x8000)`，对 `dirty == 1` 的活跃可写缓冲清除 `0x8000` 并清零 `dirty`；旧客户端未设环境变量时 100% 保持原行为。
3. **Layer 3 — `AdrenoMetal` (`patches/gpu2/t117-adrenometal.patch` + `t117-RedwoodMetalPlugin.mm` -> `RedwoodMetal_t120`)**（`16,451,680 B`, `sha256=696f61bd...`, `codesign -v` PASS）：
   - `NativeMetalResources.rs` 仅为非表面、可写 `RW_HOST` 记录 `host_alias: Option<(usize, u64)>` 并导出 `nmb_buffer_host_alias()`；
   - `NativeBridgeMetalFrontend.mm` 在 `NBCommandBuffer -submit` 遍历 `_resourceOwners`（覆盖直接绑定 `NBBuffer` 与 `NBTexture.buffer`），精准通知 `gHostTouch(aliasPtr, aliasLen)`；
   - `t117-RedwoodMetalPlugin.mm` 动态 `dlsym(library, "tu_darwin_touch_host")` 成功时才注册回调并置 `TU_DARWIN_HOST_SELECTIVE=1`，与旧版 Turnip 100% 向下兼容。

---

## 3. 单测与真机验收清单

- **离线单测**：5 组（8 项）Rust 单测（`cache`/`memory`/`floor`/`rotation`×2/`capabilities`×3）全绿 + ASan/UBSan C 边界单测 `G2_HOST_SELECTIVE_ASAN_UBSAN_PASS` + `RedwoodGPU.cpo` 零浮点校验 PASS。
- **真机冷启验收（`vboot_sha=616eaaa4...`, `CMDLINE=897 B`, `PAYLOAD=36.80 MB`）**：
  - 全程 `PANIC_OR_PAC=0`、`GPU faults=0`、`fan_duty=0`、`/dev/ufs_dsu` `7.7 GiB` + `/dev/ufs_var` `5.5 GiB` HFSX 零异常；
  - 实拍核验主屏动态切换（右上角 `107 Hz` 真实瞬态）、相机 `OV50E40` 实时取景（47 帧洁净下电、`120 Hz`）、Liquid Glass 定位弹窗与 Safari 悬浮栏（`120 Hz`）全部清晰无花屏。
