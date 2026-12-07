# cam3ad 影像模块开发硬规矩（Mandatory）

修改 `userland/cam3ad/` 下任何文件前，**必须**先阅读并严格遵守 [../../docs/cam_eval/CAMERA_STOCK_PARITY_RULES.md](../../docs/cam_eval/CAMERA_STOCK_PARITY_RULES.md)：

1. **原厂 `.so` 为唯一主路径（`USED_STOCK_SO=1`）**：
   - 必须默认加载并执行 `/private/var/hakios/cam3a/` 中的原厂 `libmfnr_network.so`、`libtensorflowlite_jni.so`、`libdehaze_nvx.so`、`libcamxofehwl.so`、`libcamxhwlipedriver.so` 及原厂 3A/PDLib。
   - **禁止**默认开启 `CAM3AD_M3_MF_F_OCL_KERNEL_ONLY` 跳过原厂 `libmfnr_network.so`，**禁止**静默降级而不输出明确失败码。
2. **禁止继续往自研 C 回退分支叠加手写画质公式**：
   - `cam3ad_m3_exec_stock_ocl_hdr_raw` / `Pass B` 等自研 C 路径仅作故障兜底安全网；若发现白字爆白、鬼影、色彩/噪点偏差，必须优先排查为何未走原厂 `.so`、原厂传参/ABI、原厂 OpenCL/TFLite shim 语义偏差，或 M4 OFE+IPE 参数包与原厂 `camx` 的逐字段差异，**严禁手写自研曲线掩盖问题**。
3. **强制核验与安全红线**：
   - 每次修改均需核验 `USED_STOCK_SO=1`、Jetsam 峰值 `< 368 MiB`（ActiveSoft `384 MiB` / InactiveHard `512 MiB`）、`0` SVM 泄漏、`0 PrivateFrameworks`、`arm64e (PAC00)` 与 `codesign -v` 通过；
   - 画质验收必须结合**同 RAW / 同机位原厂安卓参考的 5 级参数对账与客观指标门槛**，不得只看主观盲审。
