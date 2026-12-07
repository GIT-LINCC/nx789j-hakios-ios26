# NX789J HakIOS SysOpt Agent Guide

本仓库（`H:\nx789j-hakios-sysopt`）承载 NX789J（红魔 10 Pro / SM8750）iOS 26.6.2 (23G90) 全栈内核补丁、用户态守护进程/注入库、打包脚本与自动化验收套件。

## 硬件与刷机红线（严禁触碰）
- **严禁触碰**：`boot_b`（DualBoot v9）、`vendor_boot_b`、`LUN 5 (sdf)`、PMIC `0x1ee`/`s7i`（严格 `pmic_wr=0`）、USB2 `GUSB2PHYCFG.SUSPHY`/`ENBLSLPM`/`DCFG.LPM_CAP`、Android `userdata`、`/data/vendor/goodix/`。
- **严禁 `git push`**，默认仅在本地提交并通过 `run_stage1_trial.py` 单次试跑模式（`retry=1`）验证 Slot A。
- **内核红线**：修改或新增的内核对象必须保证 `FP_ARITH=0`、`0 ___udivti3`、`0` 警告（`-Werror`）。
- **用户态红线**：自研守护进程与注入库禁止静态链接 `PrivateFrameworks`（`otool -L` 校验通过），禁止空载轮询唤醒。

## 影像模块硬规矩（Mandatory — 修改任何相机代码前必读）
详细规范见 [docs/cam_eval/CAMERA_STOCK_PARITY_RULES.md](docs/cam_eval/CAMERA_STOCK_PARITY_RULES.md)，以下 4 条为不可违背的硬门禁：
1. **原厂二进制绝对优先（Stock-First）**：`/private/var/hakios/cam3a/` 已部署原厂 `libmfnr_network.so`、`libtensorflowlite_jni.so`、`libdehaze_nvx.so`、`libcamxofehwl.so`、`libcamxhwlipedriver.so` 及全套高通 3A/PDLib 库。**默认路径必须真正执行原厂 `.so`（`USED_STOCK_SO (0x08) = 1`）**，严禁默认写 `return false` 或强行置 `CAM3AD_M3_MF_F_OCL_KERNEL_ONLY` 绕过原厂库，严禁静默降级。
2. **禁止在自研 C 回退路径继续魔改手写算法**：遇到原厂 `.so` 的 ABI、OpenCL/TFLite shim、符号或 Jetsam 内存问题，必须直接修通原厂 `.so` 执行环境，**绝不允许**绕开原厂库而在自研 C 路径里手调色调映射（如 `Pass B / y_hi / k_sh`）或自研融合公式去“凑画质”。
3. **硬件对齐原厂**：按原厂 `sensormodule` 标定曝光延迟（OV50E40/OV50D40/OV16A1Q=`N+2`，OV02F10=`N+1`），推进并核验主摄 OIS 光学防抖闭环（不得长期停在 `ois_mode=0`），M4 OFE+IPE 对齐原厂 `usecase` 与硬件拓扑。
4. **以“同 RAW 回放 + 5 级逐段 Diff + 客观硬指标”确认原厂一致**：盲审仅作最终人眼兜底，禁止仅靠不同时刻手持盲审作为唯一调参依据；必须以原厂同 RAW/同机位参考执行 5 级参数对账与客观门槛校验（`SSIM >= 0.92`、`ΔE00 < 2.5`、高光截断差 `< 0.5%`、白字笔画对比度 `>= 原厂 90%`、`eval_iq.py --compare --exif-audit --require-p3 --fail-on-regression`）。
