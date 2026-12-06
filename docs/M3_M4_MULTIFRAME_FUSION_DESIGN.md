# M3 + M4 原厂多帧计算摄影融合架构与 Jetsam 零杀内存预算设计

> 适用仓库：独占开发工作区 `H:\nx789j-hakios-cam-m3`（分支 `cam/m3-mfnr-dehaze`），面向主线 `H:\nx789j-hakios-sysopt`（已合入 M4 Phase 2 `8fe45f7`/`4bebf50` 与 `8ee9dd7` 热回放）无冲突增量合入。
> 目标平台：RedMagic 10 Pro (`NX789J`, SM8750, 8 GiB RAM, OV50E40 12MP 4096×3072, iOS 26.6.2)。

---

## 1. 背景与融合目标

当前主线 `H:\nx789j-hakios-sysopt` 的 `cam3ad` 仅合入了 **M0 + M1(部分) + M4 单帧双 ICP (`CAM3AD_OP_RENDER_STILL=7` / `CAM3AD_OP_STILL_SHUTDOWN=8`)**：
- 单帧拍照走 20 MiB 懒分配 `CAM3AD_M4_SHM_PATH` (`/private/var/tmp/cam3ad_m4.shm`)，由 `cam3ad_m4_live_render_still()` 驱动原厂 `libcamxofehwl.so` (icp1) + `libcamxhwlipedriver.so` (icp0) 直出 12MP NV12（热帧 `~74 ms`，与 Slot B 逐字节 99.53% 一致）。
- **核心能力缺口**：主线尚未接入 M3 全部原厂多帧计算摄影能力——即原厂 `libmfnr_network.so`（`12.35 MiB`）、`libtensorflowlite_jni.so`（`3.43 MiB`）、`libtflite_model_denoised_528_528.so`（`4.00 MiB`）、`libdehaze_nvx.so`（`1.72 MiB`）与 32/32 原厂 OpenCL 内核（5 个弱光 MFNR 内核 + 27 个 RawHDR/DeghostHDR/ToneMap/Pyramid/BRISK 内核）。

本方案实现 **M3（Raw 域多帧计算摄影：弱光夜景 MFNR + 高动态范围 RawHDR/DeghostHDR + 单帧高 ISO AI 降噪）** 与 **M4（Titan 980 双 ICP OFE+IPE680 硬件 ISP）** 的无缝融合，并严格保证在 `com.redwood.cam3ad` 现有 Jetsam 配额（`ActiveSoft=384 MiB`, `InactiveHard=512 MiB`, `JetsamPriority=140`）下 **0 Jetsam SIGKILL**。

---

## 2. 二进制实证 Jetsam 内存预算模型（4096×3072 12MP）

### 2.1 静态 ELF 占用（`readelf -lW` 实证 `PT_LOAD MemSiz`）

| 组件 | 实测 `PT_LOAD MemSiz` | 说明 |
|---|---:|---|
| M0+M1 基础栈 (`cam3ad` + 3A/PDLib/TDM + 调参 bin) | `~42.0 MiB` | 常驻 RSS |
| `libmfnr_network.so` (`12,250,176 B`) | `12.35 MiB` | `0xb72e10 + 0x2b4f0 + 0xbc400` |
| `libtensorflowlite_jni.so` (`3.4 MiB`) | `3.43 MiB` | `0x34e180 + 0x6430 + 0x1ad30` |
| `libtflite_model_denoised_528_528.so` (`4.19 MiB`) | `4.00 MiB` | `528×528` RAW 神经降噪权重 |
| `libdehaze_nvx.so` (`1.77 MiB`) | `1.72 MiB` | 前摄屏下 UDC 去雾（按需加载） |
| **M3 全部 4 库静态合计** | **`21.50 MiB`** | 总静态 `M0+M1+M3 ≈ 63.5 MiB` |

### 2.2 动态峰值内存风险实证（为何“朴素并发叠加”必然触发 Jetsam SIGKILL）

12MP OV50E40 单帧规格：
- 打包 MIPI RAW10：`4096 × 3072 × 5 / 4 = 15,728,640 B = 15.0 MiB`
- 解包 10-bit RAW16 (`uint16_t`)：`4096 × 3072 × 2 = 25,165,824 B = 24.0 MiB`
- 输出 NV12 (`4096 × 3072 × 3 / 2`)：`18,874,368 B = 18.0 MiB`

经反汇编 `libmfnr_network.so`（`mfnr_denoising@0x25ad2c`、`AlignMergeAlgorithm@0x26cc04..0x26e8f0`、`mfnr_network_denoising_hdr_in_raw@0x25c3b4`、`tone_map_raw@0x2663fc`）证实：
- **Stage 2 弱光 MFNR (NF)**：输入 `N × 24 MiB` + 输出 `24 MiB` + OpenCL/Halide 中间态（`cal_mean_down` 1.5 MiB + FFT 对齐金字塔 ~18 MiB + `NetworkDenoise` 528×528×4 TFLite XNNPACK ~37 MiB + 临时块 ~18 MiB ≈ `75–95 MiB`）。
- **Stage 3 Bright/Night DeghostHDR (`4N + 2S`)**：输入 `6 × 24 = 144 MiB` + 输出 `24 MiB` + `hdr_merge_ocl` float32 `48 MiB` + `tone_map_raw` 预处理/金字塔/双边网格 `48 MiB` + TFLite `32 MiB` ≈ **`296 MiB` 瞬态峰值**。
- **M4 热双 ICP 会话 (`cam3ad_m4_live_runtime_t`)**：OFE+IPE680 HWL + 6 路 SMMU DMA 共享缓冲 + scratch ≈ **`~125 MiB`**。

若 M4 热会话常驻且多帧 SHM 未立即回收，**`63.5 + 125 (M4) + 90 (SHM) + 296 (M3 4N+2S) = 574.5 MiB > 512 MiB InactiveHard` → 必死 Jetsam SIGKILL！**

### 2.3 五重 Jetsam 零杀护栏（硬控峰值 `<= 368 MiB < 384 MiB ActiveSoft`）

| 护栏机制 | 实现位置 | 内存削峰收益 |
|---|---|---|
| **1. M3/M4 互斥生命周期（Warm-Park）** | `cam3ad_m3_m4_fusion.c` | M3 多帧计算前若 `cur_rss + m3_peak > 368 MiB` 且 M4 热会话在线，先同步调用 `park_m4_warm()` 释放 `~125 MiB`（`live_hw_bufs -> 0`，GDSC 安全），M3 跑完释放全部瞬态后再热拉起 M4 渲染单帧融合 RAW10，峰值由 `M3 + M4` 降为 **`max(M3, M4)`**！ |
| **2. 零双计懒分配多帧 SHM + 即时 `MADV_DONTNEED`** | `CAM3AD_M3_MF_SHM_PATH` (`/private/var/tmp/cam3ad_m3_mf.shm`) | 按该次拍摄实际帧数 `N × 15 MiB` 懒 `ftruncate()`，逐帧解包 RAW10→RAW16 完成后**立刻 `madvise(MADV_DONTNEED)` + `munmap` + `ftruncate(0)`**，杜绝打包 RAW10 与解包 RAW16 双重常驻物理页（立省 `60–120 MiB`）！ |
| **3. OpenCL SVM / Buffer 实时字节账本与硬上限** | `cam3ad_stock_opencl_shim.{h,c}` | 原子追踪 `svm_live_bytes / svm_peak_bytes / buf_live_bytes / buf_peak_bytes / svm_rejects_oom`，支持 `cam3ad_stock_opencl_set_mem_limit(max_bytes)` 硬顶拦截，单帧结束后断言 `svm_live_bytes == 0 && buf_live_bytes == 0`（0 泄漏）。 |
| **4. 动态帧数预算规划器 (`cam3ad_m3_plan_jetsam_budget`)** | `cam3ad_m3_m4_fusion.c` | 根据 `(width, height, normal_frames, short_frames, route, cur_rss_kb, m4_warm_active)` 精确预算峰值；高压场景自动降档帧数（如 `8F -> 6F -> 4F`、`4N+2S -> 4N+1S -> 3N+1S`），绝不触发 OOM/SIGKILL。 |
| **5. 单帧融合 RAW10 原位回灌 `cam3ad_m4.shm` (20 MiB)** | `cam3ad_m3_pack_mipi_raw10()` | M3 产出 10-bit RAW16 打包为 15.0 MiB MIPI RAW10 写入既有 `cam3ad_m4.shm`，**先释放全部 M3 RAW16 与 SVM 缓冲**，再交给 M4 `cam3ad_m4_live_render_still()` 输出 18.0 MiB NV12。 |

### 2.4 各模式实算峰值 RSS（启用五重护栏后）

| 拍摄场景 | M4 热会话状态 | 有效帧数 | 峰值阶段 | 预算峰值 RSS | 对 `384 MiB` Soft 余量 | 对 `512 MiB` Hard 余量 |
|---|---|---:|---|---:|---:|---:|
| 日光单帧 M4 | 保持 Warm | 1F | M4 双 ICP | `187 MiB` | `+197 MiB` | `+325 MiB` |
| 单帧高 ISO AI (Stage 1) | 保持 Warm | 1F | M3+M4 共存 | `279 MiB` | `+105 MiB` | `+233 MiB` |
| 暗光 4F MFNR (Stage 2) | 先 Park M4 | 4F | M3 Stage 2 | `259 MiB` | `+125 MiB` | `+253 MiB` |
| 夜景 6F MFNR (Stage 2) | 先 Park M4 | 6F | M3 Stage 2 | `317 MiB` | `+67 MiB` | `+195 MiB` |
| 极暗 8F MFNR (Stage 2) | 先 Park M4 | 8F (高压自动降 6F) | M3 Stage 2 | `375 MiB` (`317 MiB` @6F) | `+9..+67 MiB` | `+137..+195 MiB` |
| 高反差 Bright/Night DeghostHDR (Stage 3) | 先 Park M4 | `4N+2S` (`4N+1S` 高压) | M3 Stage 3 | `360 MiB` (`336 MiB`) | `+24..+48 MiB` | `+152..+176 MiB` |

---

## 3. 与主线 `H:\nx789j-hakios-sysopt` 的无冲突接口契约

### 3.1 非冲突 IPC Opcodes（严格递增于主线 `4f453e4` `cam3ad_ipc.h` `1..8` 之上，分两步增量合入）
- 主线已占用：`1=PING, 2=RESET, 3=STEP_3A, 4=STEP_PD, 5=SWREG, 6=EVAL_ISP, 7=RENDER_STILL (M4 1F), 8=STILL_SHUTDOWN`
- **Step 1（极速高 ROI 先导包，纯 CPU 零 OpenCL 依赖）**：
  - **`CAM3AD_OP_UDC_DEHAZE = 9u`**：前摄 OV16A1Q 原厂 `libdehaze_nvx.so` NV12/NV21 去雾（懒分配 `/private/var/tmp/cam3ad_udc.shm`，支持 `FULL (1.0/0.85/0.0)` / `FAST (1.0/1.0/0.0)` 预设与人脸 ROI，用完即 `MADV_DONTNEED + ftruncate(0)`，供 `@cam-multicam-arch` `cam3ad_client_udc_dehaze()` 直接调用，失败自动回退 NEON 去雾）。
- **Step 2（核心 M3+M4 多帧计算摄影融合包）**：
  - **`CAM3AD_OP_RENDER_STILL_MF = 10u`**：多帧 RAW10（`normal[0..N-1]` + 可选 `short[0..S-1]`）经 M3 原厂弱光 MFNR / BrightHDR / DeghostHDR 融合后直入 M4 OFE+IPE680 双 ICP 输出 NV12（懒分配 `/private/var/tmp/cam3ad_m3_mf.shm` + 解包后立即 `MADV_DONTNEED` 回收）。
  - **`CAM3AD_OP_M3_STATUS = 11u`**：查询 M3 4 库加载态、OpenCL 32/32 内核计数、实时/峰值 SVM 内存与 Jetsam 余量。

### 3.2 后 M3 → M4 3A/IQ 交接方程（防双重降噪 & 防双重色调映射）
- **弱光 MFNR (`N_eff` 等效融合帧数)**：
  - M3 已在 Raw 域压低散粒/读出噪声约 `sqrt(N_eff)` 倍，传给 M4 IPE680 ANR142/TF 的有效增益下调为：
    `m4_eff_gain = max(1.0f, gain / sqrtf(max(1.0f, eff_merge_frames)))`（单调受限于 `[gain * 0.35f, gain]`，防止过度锐化噪点或塑料涂抹）。
  - 保留 `m4_eff_drc_gain = drc_gain`（MFNR 不做色调压缩）。
- **RawHDR / DeghostHDR (`hdr_gain >= 2.0f`)**：
  - M3 Stage 3 `tone_map_raw` 已完成高光压缩与暗部提亮，传给 M4 OFE LTM203/GTM133 时将 `m4_eff_drc_gain` 收敛至 `1.0f..1.15f`（原 `drc_gain` 经衰减映射），彻底杜绝“双重 LTM 过曝发灰”；同时对 `normal` 帧多帧降噪部分按 `1 / sqrt(N_normal)` 调制 `m4_eff_gain`。

---

## 4. 主线合入清单（与 `@cam-video-arch` / `@cam-multicam-arch` 零文件冲突）

1. **新增纯独立 M3 文件（主线无此文件，0 冲突）**：
   - `userland/cam3ad/nx789j_stock_algo_c_abi.h`
   - `userland/cam3ad/cam3ad_stock_opencl_shim.{h,c}` + `cam3ad_stock_opencl_hdr_kernels.inc`
   - `userland/cam3ad/cam3ad_mfnr_network.{h,c}`
   - `userland/cam3ad/cam3ad_udc_dehaze.{h,c}`
   - `userland/cam3ad/cam3ad_m3_m4_fusion.{h,c}`
   - `userland/cam3ad/cam3ad.entitlements`（`com.apple.private.custom-x18-abi`，签发 `cam3ad` 必带！）
   - `scripts/kernel/test_cam_m3_stock_mfnr_dehaze_host.py` + `scripts/kernel/test_cam_m3_m4_fusion_host.py`
2. **最小增量合入点（合入主线 `sysopt` 时）**：
   - `userland/cam3ad/bionic_shims.{h,c}`：补齐 M3 新增 19 个 `__sF` FILE* 封装、`newlocale/setlocale`、`/data/vendor/camera/` 路径重定向与虚拟 `libOpenCL.so` 注册表；
   - `userland/cam3ad/cam3ad_main.c`：在主分发 switch 增加 `CAM3AD_OP_RENDER_STILL_MF (9)` / `CAM3AD_OP_M3_STATUS (10)` 与 `--m3-algo-selftest` / `--m3-real-exec-test` / `--m3-m4-fusion-selftest`；
   - `scripts/pack/pack_t155_full_platform.py`：`cam3ad` 编译增加 M3 5 个 `.c` TU、`-lm -lz -lpthread` 与 `--entitlements userland/cam3ad/cam3ad.entitlements`，并将 `/root/stock_cam_libs_extra/{libmfnr_network.so,libtensorflowlite_jni.so,libtflite_model_denoised_528_528.so,libdehaze_nvx.so}` 及 `mfnr_network_denoise_config*.xml` 打入 `/private/var/hakios/cam3a/`。
3. **零改动隔离红线**：不触碰 `cam3ad_ofehwl.*`、`cam3ad_ipehwl.*`、`cam3ad_csl_shim.*`、`cam3ad_m2_cdm.*`、`camera_isp.c`、`camera_device_stream.inc`。
