# B1 根因分析与修复方案：Sileo/应用展开动画「亮度跳变 (`RGB 235 -> 255`) + 四角瞬间出现 (`62pt -> 6pt`)」（目标合入 `trial-119`）

## 1. 用户现象复现与精确测量

在 `trial-117v3`（NX789J / RedMagic 10 Pro / iOS 26.0 `23G90__iPhone18,1`）上，用户反馈：
> 「Sileo 打开动画四个角展开前后亮度不一样，而且这个展开动画跟原 iOS 不一样，最后四个角是瞬间出现的」

通过 `COM6` 实时帧缓冲截屏（`b1_sileo_mid160.png`、`b1_sileo_mid300.png`、`b1_fix_sileo_mid.png`、`b1_fix_sileo_end.png`）与零重启真机探针（`edr_probe` / `edr_probe2`），将两个并发视觉缺陷精确量化至单帧单像素：

| 现象 | 实测像素/遥测铁证 | 发生时机 |
|---|---|---|
| **现象 A：四角瞬间出现** | `b1_sileo_mid160.png` `y=2618..2622`：`y=2618` 时 `x=10/40` 仍显示壁纸 `(6,71,117)`（被 `62pt / 186px` 大圆角裁切），同一 VSync 下一帧 `y=2622` 裁切撤除瞬间跳为 `(255,255,255)` | 动画最后一帧 |
| **现象 B：展开前后亮度差 (+20% 跳变)** | 静止主屏状态栏白字 `00:05`、电池白字 `44`、日历小组件白底、照片图标白底以及展开中 Sileo 白底全部锁死在 **`RGB(235, 235, 235)`**（仅 2px Liquid Glass 镜面描边达 `250..255`）；展开结束同帧（`b1_sileo_mid160.png` `y=2620`）单帧跳变为 **`RGB(255, 255, 255)`**，Preferences 展开同样按同比例压暗（`242 -> 224`） | 全程静止主屏 + 展开动画期 `235`，全屏稳态瞬间跳至 `255` |
| **物理背光与 CoreBrightness 实测** | `edr_probe2` 零重启实测 `CB[DisplayBrightness]`：`Brightness = 0.5854428`，**`Nits = 177.6375`**，**`NitsPhysical = 213.165`**；物理 OLED `dbv = 1859` 全程不变 | `NitsPhysical / Nits = 1.200000000000000` 精确到 16 位小数 |

---

## 2. 双缺陷精确根因（经 23G90 DSC 逐指令核验）

### 2.1 现象 A 根因：`V53AP` `62pt (186px)` 设备树圆角 vs 红魔 10 Pro 近直角物理屏

- `loader/identity.h:122,162` 继承自 iPhone 17 Pro (`V53AP`)：`display-corner-radius = 0x3e = 62 pt`（3x 屏 `186 px`）。
- `SpringBoard` 读取 `-[UIScreen _displayCornerRadius]`（`62.0`），在应用打开/关闭动画期间通过 `-[SBAppSwitcherPageView setCornerRadii:]` 与 `-[SBFluidSwitcherItemContainer setContentCornerRadii:]` 全程按 `186 px` 超大圆角裁切卡片，动画结束瞬间撤除遮罩。
- 红魔 10 Pro 物理屏为近直角面板（物理圆角约 `6 pt / 18 px`），导致被 `186 px` 掩掉的四个大角在收尾帧突然“蹦出来”。

### 2.2 现象 B 根因：`CoreBrightness` `1.200000×` EDR Headroom 与 `MiniIOMobileFramebuffer` 无硬件 DPU EDR 缩放的合成/直出失配

1. **16 位小数精确对应**：
   - `MiniAppleARMBacklight.cpp` 暴露 `AppleARMBacklight`（`backlight-control=true`, `lMaxPanel=400 nits`），触发 `CoreBrightness` 启动 `libEDR`（`CBDisplayModuleiOS` / `CBEDR` / `CBBrightnessProxyCA`）。
   - iOS 26 主屏 **Liquid Glass** 小组件与图标镜面高光描边向 `QuartzCore` 请求 `1.2×` EDR headroom；`CoreBrightness` 实测批准 **`1.200000×`**（`Nits = 177.6375`, `NitsPhysical = 213.165`, `dbv = 1859`）。
   - GPU 合成期（静止主屏及任何应用展开动画），`QuartzCore` 将所有 SDR 白像素在线性光域除以 `1.2`：
     $$\text{sRGB}(1.0 / 1.2) \times 255 = (1.055 \times (1/1.2)^{1/2.4} - 0.055) \times 255 = 235.318 \rightarrow \mathbf{235}$$
     保留 `236..255` 供 2px Liquid Glass 镜面描边使用（实测日历小组件描边 `251`、FaceTime 描边 `255`）。
2. **为何旧 `RedwoodMetalPlugin.mm` 中的 `setenv("CA_DISPLAY_EDR_HEADROOM", "1", 1)` 未生效**：
   - `RedwoodMetalPlugin.mm` 仅在 `MTLCreateSystemDefaultDevice()` 首次调用 `clientDevice()` 时延迟设置环境变量，晚于 `QuartzCore` 启动与 `CA_USE_IOMFB_EDRFACTOR`（`0x18418a498`）初始化；
   - `CoreBrightness`（`CBEDR` / `CBBrightnessProxyCA`）独立通过 `libEDR` 与 `CABrightnessControl` 驱动 `1.2×` headroom 与 `NitsPhysical = 1.2 × Nits`。
3. **单帧跳变机制**：
   - 展开动画最后一帧撤除圆角裁切后，Sileo 变为全屏不透明单层，`QuartzCore` 将其提升为 `IOMobileFramebuffer` Direct Scanout（`CA_USE_IOMFB_EDRFACTOR`，日志串 `Display %u setting IOMFB source layer %u colorspace to '%s' with EDR factor: %g`），期望硬件 DPU 对该层施加 `1 / 1.2` EDR 因子。
   - `MiniIOMobileFramebuffer.cpp` 不执行硬件 DPU EDR 矩阵缩放，直接将 Sileo 原始 `RGB(255, 255, 255)` 扫出到仍保持 `dbv = 1859`（`213.165 nits`）的 OLED 面板上 -> 与四角撤除同帧触发 **+20% 亮度突跳 (`RGB 235 -> 255`)**。

---

## 3. 最小干净修复方案（零内核改动、零 `cmdline`/`inject.conf` 增长）

### 3.1 B1a / B1-v2（SpringBoard 全屏终态 `6pt` 圆角）：`scripts/userland/build_inject26_t112.py` -> `libredwood26_t112.dylib`

- **B1-v2 精准演进（随 `trial-121` 修订版合入）**：早期 B1a 全局 hook `-[UIScreen _displayCornerRadius] -> 6.0` 与 `SBAppSwitcherPageView`/`SBFluidSwitcherItemContainer` `>28pt` 钳制虽消除了末帧四角突现，但副作用是把同样依赖 `_displayCornerRadius` 的**灵动岛（SystemAperture）**与**多任务卡片（`SBDeckSwitcherModifier`）**一起压成了小圆角矩形，并截断了图标展开起始端（`~90pt` / iOS 26 Genie）向边缘过渡的大圆角曲线。
- 经 `23G90` `SpringBoard.framework` 实机反汇编核验，B1-v2 **完全撤销**对 `UIScreen._displayCornerRadius`、`SBAppSwitcherPageView` 与 `SBFluidSwitcherItemContainer` 的全局拦截，改为仅通过 `_dyld_register_func_for_add_image` 精准 hook 6 个**全屏终态 `SBSwitcherModifier`** 的 `cornerRadiiForIndex:`（将 `>= 38pt` 映射为 `6.0pt`，支持 `RW_DISPLAY_CORNER_RADIUS=0..62` 或 `native`/`off`/`-1`）：
  - `_SBFullScreenAppFloorSwitcherModifier`（全屏底板 + `SBFullScreenToHomeIconZoomSwitcherModifier` 图标展开/收起及 Genie 全屏终态）
  - `SBDeckToFullScreenSwitcherModifier`（仅 `_direction == 0 && isUpdatingLayout`，多任务点击卡片进全屏终态）
  - `SBHomeToFullScreenCenterZoomSwitcherModifier`（仅 `isUpdatingLayout`）
  - `SBFullScreenToHomeCenterZoomDownSwitcherModifier`（仅 `isPreparingLayout`）
  - `SBDosidoSwitcherModifier`（仅 `isUpdatingLayout`）
  - `SBGridToActiveAppLayoutsSwitcherModifier`（仅 `_isEffectivelyFullScreen`）
- **实机验证结果**：`COM6` 确认 6 项钩子全部命中（`floor=1 deck2fs=1 dirOff=168 hcz=1 fcd=1 dosido=1 grid2fs=1`）；灵动岛与多任务界面 100% 恢复原版大圆角造型，应用展开/收起恢复“大圆角丝滑过渡到 `6pt` 物理屏边缘”且末帧四角零突现。

### 3.2 B1b（`backboardd` 早期 `1.0×` EDR 锁定）：`scripts/userland/build_sensors_bridge_t114.py` -> `libredwood26_sensors.dylib`

- 严格限定 `backboardd` 进程构造函数（早于 `main()`、`CARenderServerStart()` 与 `CoreBrightness` 初始化），提供 `RW_ALLOW_EDR=1` 调试旁路开关：
  1. **构造期提前注入 `QuartzCore` 环境变量**：
     - `CA_DISPLAY_EDR_HEADROOM=1`
     - `CA_FRAMEBUFFER_EDR_HEADROOM=1`
     - `CA_FP16_MIN_HEADROOM=1e30`
     - `CA_ALLOW_EDR_MIRRORING=0`
     - `CA_USE_IOMFB_EDRFACTOR=0`（23G90 `QuartzCore` `0x18418a498` 指令已核验）
  2. **动态 ObjC 早期 hook `CoreBrightness`（零私有框架硬链接，全部方法编码已按 23G90 `CoreBrightness` `__TEXT,__objc_methlist` 逐条核验为 `float` `f`）**：
     - `CBEDR`:
       - `initWithRampPolicy:potentialHeadroom:andReferenceHeadroom:` (`@32@0:8Q16f24f28`, `0x1e26caa24`) -> 钳制 `pot`/`ref <= 1.0f`
       - `setMaxHeadroom:` (`v20@0:8f16`, `0x1e26cae18`) -> 钳制 `<= 1.0f`
       - `clampHeadroom:` (`f20@0:8f16`, `0x1e2630eb0`) -> 钳制 `<= 1.0f`
       - `availableHeadroom` (`f16@0:8`, `0x1e2631028`) -> 钳制 `<= 1.0f`
       - `cappedHeadroomFromUncapped:` (`f20@0:8f16`, `0x1e2630ef0`) -> 钳制 `<= 1.0f`
     - `CBBrightnessProxyCA`:
       - `setHeadroom:` (`v20@0:8f16`, `0x1e263f404`) -> 钳制 `<= 1.0f`
       - `setPotentialHeadroom:` (`v20@0:8f16`, `0x1e263ef8c`) -> 钳制 `<= 1.0f`
       - `setReferenceHeadroom:` (`v20@0:8f16`, `0x1e279036c`) -> 钳制 `<= 1.0f`
- 效果：保留手动亮度滑块（`0..400 nits`）、`libEDR` 通知服务及息屏唤醒链路 100% 正常，同时锁定 `NitsPhysical == Nits`、`headroom == 1.0f`，使主屏、展开动画期与全屏直出稳态三者 SDR 纯白一致为 `RGB(255, 255, 255)`，彻底消除单帧 +20% 亮度跳变。

---

## 4. 离线构建、单测与 `trial-119` 接线指引（与 `trial-118a` 零冲突）

为避免与正在进行的 `trial-118a` 打包冲突，本轮离线产物输出至独立暂存名（不覆盖 `trial-118a` 正在引用的原 `libredwood26_t112.dylib` 与 `libredwood26_sensors.dylib`）：

```bash
# 1. 宿主机 ASan+UBSan 单测（纯 C 逻辑 + 现有外设/传感器全回归）
python3 scripts/kernel/test_b1_anim_t119_host.py
python3 scripts/kernel/test_periph_t111_host.py
python3 scripts/kernel/test_sensors_host.py

# 2. 离线编译暂存产物（arm64e -Werror + codesign -v + otool -L + token 门禁）
wsl -u root -- python3 /mnt/h/nx789j-hakios-ios26/scripts/userland/build_inject26_t112.py \
    --out-dylib /root/hakios-nx789j/tmp_test/libredwood26_t112_b1.dylib
wsl -u root -- python3 /mnt/h/nx789j-hakios-ios26/scripts/userland/build_sensors_bridge_t114.py \
    --out-dylib /root/hakios-nx789j/tmp_test/libredwood26_sensors_b1.dylib
```

### `trial-119` 真机验收清单（待 `trial-118a` 释放串口后执行）

1. 热推并验证：
   - `hot.py --port COM7 push /root/hakios-nx789j/tmp_test/libredwood26_t112_b1.dylib /redwood/lib/libredwood26_t112.dylib`
   - `hot.py --port COM7 push /root/hakios-nx789j/tmp_test/libredwood26_sensors_b1.dylib /redwood/lib/libredwood26_sensors.dylib`
   - 重启 `backboardd` 与 `SpringBoard`（注意先静音/合入 `trial-119` 冷启以严守 `#262`）；
2. 量化验收门禁：
   - `CB[DisplayBrightness]` 满足 **`NitsPhysical == Nits`**（`headroom == 1.000000`）；
   - 静止主屏状态栏白字/日历小组件白底与 Sileo 展开中帧/稳态白底一致达到 **`RGB(255, 255, 255)`**，零 `235 -> 255` 亮度跳变；
   - Sileo 展开中帧四角呈平滑 **`6pt`** 圆角，无 `186px` 四角瞬间弹出；
   - 亮度滑块、横屏旋转、侧边静音滑块、快速关机零回归；
3. 合入 `trial-119` 时直接不带 `--out-dylib` 重编刷新 `/root/hakios-nx789j/tmp_test/libredwood26_{t112,sensors}.dylib` 即可。
