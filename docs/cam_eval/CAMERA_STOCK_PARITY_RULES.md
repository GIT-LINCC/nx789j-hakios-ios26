# NX789J 影像模块原厂一致硬规矩（Camera Stock-Parity Mandatory Rules）

> **生效范围**：`H:\nx789j-hakios-sysopt` 内所有涉及相机内核（`hakios_dada_camera.c` / `nx789j_spectra_hw.c`）、用户态 ISP / 3A / 多帧融合（`userland/camera_*.{c,h,inc}`、`userland/cam3ad/*`）与画质验收脚本（`scripts/cam_eval/*`）的改动。任何 Agent、子代理或开发者修改相机代码前**必须**遵守本规范。

---

## 铁律 1：原厂二进制与原厂链路绝对优先（Stock-First, Zero Custom Formula Drift）

1. **禁止绕过已部署的原厂高通/努比亚库**：
   - `/private/var/hakios/cam3a/` 已部署完整的原厂 NX789J 影像库，包括但不限于：
     - 多帧降噪 / RAW HDR / DeghostHDR：`libmfnr_network.so`、`libtensorflowlite_jni.so`、`libtflite_model_denoised_{528,608}.so`、`libmmcamera_mfnr.so`、`libmmcamera_mfnr_t4.so`、`libswregistrationalgo.so`、`com.qti.node.swregistration.so`、`com.qti.node.swhme.so`
     - 屏下前摄去雾：`libdehaze_nvx.so`
     - 硬件 ISP 与 3A：`libcamxofehwl.so`、`libcamxhwlipedriver.so`、`libhwliqinterface2.so`、`com.qti.stats.{aec,aecxcore,awb,af,haf,pdlib,asd}.so`、`com.zte.tuned.zte_*_aston.bin`
   - **默认执行路径必须优先调用原厂真实 `.so`（实机日志必见 `USED_STOCK_SO (0x08) = 1`）**，严禁通过 `return false` 或硬编码 `CAM3AD_M3_MF_F_OCL_KERNEL_ONLY` 在默认模式下静默跳过原厂库。
2. **禁止在自研 C 回退路径里反复发明/魔改算法公式**：
   - 任何自研 C 实现（例如 `cam3ad_m3_exec_stock_ocl_hdr_raw`、`Pass B` 手写有理色调映射 `raw_adrc / y_hi / k_sh`、自研仿射配准/去鬼影系数等）**仅允许作为原厂库故障时的最后兜底安全网**。
   - **绝不允许**因为原厂 `.so` 存在符号、ABI、OpenCL/TFLite shim 或内存水位问题，就把它关掉转而在自研 C 路径里手调曲线“凑画质”（这必然导致自研预处理与后段原厂 M4 OFE/IPE 的 `LTM/GTM/ASF` 互相打架，例如历史上 `y_hi=0.94 × m4_drc_post=1.35 = 1.27` 导致白字爆白坨）。
   - 遇到原厂 `.so` 运行障碍时，**唯一正确的解法是修通 `bionic_elf` / OpenCL shim / TFLite shim / Jetsam 内存调度 / 传参 ABI**，让原厂 `.so` 真正跑通。
3. **禁止静默降级**：
   - 任何回退到非原厂路径的行为，必须在 `cam3ad.log` 与 `cameracaptured.log` 中以明确的错误码与原因打印告警（如 `stock_so_init_rc=...`），并在验收门禁中标红，绝不允许无声回退。

---

## 铁律 2：传感器与硬件拓扑严格按原厂标定（Hardware & OIS Parity）

1. **曝光/增益生效延迟严按原厂模组二进制标定**：
   - 依据原厂 `com.zte.sensormodule.zte_*_aston.bin`：`OV50E40`（含 2x ISZ）、`OV50D40`、`OV16A1Q` 均使用 OmniVision 延迟组生效（**`N+2` = 2 帧**）；`OV02F10` 为立即提交（**`N+1` = 1 帧**）。不得随意改为假设值。
2. **主摄 OIS 光学防抖必须闭环，不得长期以 `ois_mode=0` 裸跑多帧**：
   - 室内 `1/30s` 手持多帧连拍若无 OIS 极易整帧发虚。OIS 驱动与固件使能是主摄对齐原厂的硬前提，实机巡检必须显式记录 `ois_mode` 状态。
3. **M4 Spectra Titan 980 硬件 ISP 优先对齐原厂拓扑与参数包**：
   - 尽量直接复用原厂 `OFEHWBinary` / `IPEHWLib` 的原厂 `usecase`、`feature_mask` 与硬件多帧拓扑（如 IPE Temporal Filter / ICA），避免把原厂多帧链路压扁成自研 CPU 预处理 + 单帧 ISP 拼接。

---

## 铁律 3：以“同 RAW 回放 + 5 级逐段 Diff + 客观硬指标”验证原厂一致（禁止只靠主观盲审调参）

**独立盲审只是最终人眼抽检维度，绝不能作为唯一或前置调参依据。** 确认成片与原厂安卓一致必须遵循以下 5 级逐段白盒对账与量化门槛：

1. **Golden RAW 同输入回放（消除手抖/光线/对焦干扰）**：
   - 从原厂红魔安卓（Slot B）采集典型场景（暗室深色屏白字、强逆光窗景、室内常规、暗光夜景、微距文字、2x 裁切）的**原厂原始 RAW 帧 + 原厂同瞬间成片 + 原厂 `camx` 3A/OFE/IPE 日志**；
   - 将**完全相同的原厂 RAW 帧**灌入 iOS `cam3ad` 产出成片，与原厂同瞬间成片做像素级对比。
2. **5 级逐段白盒 Diff**：
   - **Stage 1（采集与防抖）**：同机位比对 `ET / ISO / 模拟增益 / 帧曝光比 / OIS 状态 / 镜位 DAC`；
   - **Stage 2（原厂 3A）**：同 RAW 统计输入下比对 `R/B 增益 / CCT / CCM / ADRC`（目标误差 `< 1%`）；
   - **Stage 3（M3 多帧输出）**：确认 **`USED_STOCK_SO=1`**，比对送给 M4 前的直方图、高光截断率、`p99.9 / p99.99` 峰值；
   - **Stage 4（M4 OFE+IPE 参数包）**：逐字段 Diff 原厂安卓 `camx` 与 `cam3ad` 下发给硬件的 `LTM / GTM / Demosaic / ANR / ASF` 参数与 `usecase`；
   - **Stage 5（编码与色域）**：比对 Display P3 / BT.709 矩阵、EXIF 与 HEIC 编码质量。
3. **客观硬指标门槛（相对原厂同 RAW / 同机位参考成片）**：
   - 全图结构相似度 `SSIM >= 0.92`，中性灰/白墙/暗影色差 `ΔE00 < 2.5`（杜绝暗部品红/偏绿）；
   - 屏幕加粗白字 ROI 内 `>=253` 截断占比差 `< 0.5%`，汉字笔画峰谷对比度 `>= 原厂 90%`；
   - 纹理/键帽区锐度比处于原厂 `0.90x ~ 1.10x`，暗部噪点标准差 `<= 原厂 1.15x`；
   - `eval_iq.py --compare --exif-audit --require-p3 --fail-on-regression` 必须 0 退化。

---

## 铁律 4：相机改动合并前的强制核验清单

每次提交或合并相机补丁前，必须逐项确认：
- [ ] **已核查实机或真实库测试标志位**：`USED_STOCK_SO (0x08) == 1`（若为 `0`，必须阻断合并并查清为何未走原厂 `.so`）；
- [ ] **未在自研 C 回退路径新增手写色调曲线/经验滤镜**去绕开原厂链路问题；
- [ ] **内核与用户态红线完整**：内核对象 `FP_ARITH=0`、`0 ___udivti3`、`pmic_wr=0`、`dma_held=0`；`cam3ad` Jetsam 峰值 `< 368 MiB`（ActiveSoft `384 MiB` / InactiveHard `512 MiB`）、`0` SVM 泄漏、`0 PrivateFrameworks`；
- [ ] **记录了 5 级对账关键遥测**：`exp_delay`、`ois_mode`、`USED_STOCK_SO`、`snr`、`rss` 及客观量化对比结果。
