# NX789J iOS 26 全平台原厂体验对齐待办清单（Roadmap）

> 维护规则：按投入产出比与日常体感优先级依次推进；每完成一项须通过宿主机 ASan/UBSan/TSan 回归 + 真机量化 A/B 验收后再打勾，严守 Slot B 与 `LUN 5 (sdf)` 硬件红线。**相机影像专项按要求置于最后。**

## 优先级总表

- [x] **P0-1. Wi-Fi 数据面高吞吐、零乱序与低发热重构**（`hakios_dada_wifi.c` / `hakios_dada_wlan.c` / `redwood_net.c` / `build_ath12k_nx789j.sh`）
  - **现状问题**：实测 5 GHz 866 Mbps 下《鸣潮》下载 `3.62–15.85 MB/s` 剧烈波动，伴随 **26% 乱序包（262,671）**、**205,144 包丢包恢复**、`73` 次 mbuf 拒绝、`133万+126万` CPU 软算校验和、全核满载 `86.4°C`。
  - **实测达成（Wave-60 / Wave-60b，`t155-w60b-wifi-he`）**：
    - [x] 纯 LAN 6 秒基准与原厂安卓同机位对照（同路由器 `CMCC-9518-5G` `-64 dBm`：优化前 `18.3 MB/s` + `95%@1.36 GHz` + `86.4°C`；原厂安卓 `11ax` 实测 `35.02 MB/s`）
    - [x] 横向核查并合入上游 `UniXNU/Ath12kWifi`（`a42666a3` / `24e29df4`）：4096/2048 RXDMA 环、12288 `rx_desc`、NAPI weight 256、2048 槽 O(1) `sk_buff` 对象池、2048 槽池化 TX 队列、内联 802.3 非 EAPOL 快路径、`DP_EXT_IRQ` 选择性亚毫秒轮询 + 4 ms 工作片限幅、HE/VHT MCS 越界钳位、`dp.c` `bank_profiles` 空指针保护
    - [x] 默认启用 **RX+TX 双向硬件校验卸载**（`hw.nx789j_wifi_csum_offload=2`），补齐 `hw.nx789j_wifi_phy` 实时 PHY/MCS/NSS/BW/ADDBA 遥测与 `hw.nx789j_wifi_he` 运行时实验开关
    - [x] 评估 Wi-Fi 6 (11ax HE) 边界：确认 `ap_he=1` 可无 RDDM 协商，但完整 11ax 握手与 160 MHz 需对接上游完整 `mac80211`（`nw_mainline.c`），默认锁定稳态 `he_mode=0`（VHT80 2x2）留作后续升级项
    - [x] 8/8 宿主机 ASan/UBSan/TSan 套件全绿 + 真机 6 秒终验（`141.68 MB`，均速 `23.60 MB/s` / 峰值 `27.04 MB/s`，**`+0` 乱序、`+0` 重传、`+0` 丢包恢复、`+0` RX/TX 软算校验和、`0` 坏包、`0` RDDM**，CPU 降至 **`0% @ 384 MHz`、`37.0°C`**）

- [ ] **P0-2. 大文件下载写盘并发（UFS）与内存/Jetsam 防黑屏转圈治理**（`redwood_ufshc.c` / `redwood_ufs.c` / `kern_memorystatus.c` / 后台自启治理）
  - **现状问题**：`02:43` 鸣潮大文件下载解压期间 `files` 缓存飙至 `2964 MB`、`wired 2985 MB`、`free` 跌至 `26 MB`，叠加 `AlipayWallet` 后台常驻 `905 MB`，触发用户态大清理/黑屏转圈。
  - **目标方案**：
    - [ ] 查清 `02:43` 用户态重拉及 `AlipayWallet` 后台自动拉起占用 `905 MB` 的确切根因（小组件/推送/保活链路）
    - [ ] 审计 `redwood_ufshc.c` / `redwood_ufs.c` 大文件写入吞吐、单槽/多槽队列深度与 `HFSX` 脏页水位，防止大文件写盘挤爆空闲内存
    - [ ] 真机持续大文件写盘 + 并发网络压力测试，验证 0 转圈、0 Jetsam 误杀前台游戏

- [ ] **P1-3. 电池快充协议（PD / PPS）与游戏充电分离（旁路供电）**（`redwood_battery.c` / `redwood_usb_drd.c` / `hakios_dada_gauge.c`）
  - **目标**：对齐原厂安卓 PPS/高压快充协商与红魔标志性**充电分离（Bypass Charging）**，插电玩大型 3D 游戏时直接供主板、电池温升接近零。

- [ ] **P1-4. 扬声器 SmartPA 声学 DSP 与低延迟游戏音频**（`hakios_dada_amp.c` / `hakios_dada_audio.c` / `redwood_speaker.c`）
  - **目标**：对齐原厂功放校准参数、响度与低频饱满度、音腔保护以及更低延迟的游戏音频链路。

- [ ] **P1-5. AW86927 线性马达精细波形与 iOS CoreHaptics 触感对齐**（`redwood_haptic.c`）
  - **目标**：对齐原厂精细 RTP/RAM 波形库与瞬态脆感映射，改善打字、系统反馈与游戏振感。

- [ ] **P2-6. 显示动态刷新率、户外 HBM 高亮度与护眼调光/色准**（`hakios_dada_dpu.c` / `MiniIOMobileFramebuffer.cpp` / `MiniAppleARMBacklight.cpp`）
  - **目标**：补齐静态降刷省电、户外阳光激发亮度（HBM）、低亮调光曲线与 DCI-P3/原彩平滑过渡。

- [ ] **P2-7. 后台进程保活精细化与长时游戏温控平滑调度**（`hakios_dada_cpu.c` / `hakios_dada_gpu.c` / `sched_prim.c`）
  - **目标**：收敛高负载长时间游玩时的功耗墙波动与后台唤醒能耗。

- [ ] **P3-8. 红魔 520 Hz 触控游戏肩键适配（选做）**
  - **目标**：探测并接入双侧电容游戏肩键，支持游戏触控映射或手柄按键。

- [ ] **P4-9. 相机影像全链路对齐原厂（置底最后处理）**（`cam3ad` / `hakios_dada_camera.c` / `camera_*`）
  - **目标**：严格遵循 [CAMERA_STOCK_PARITY_RULES.md](cam_eval/CAMERA_STOCK_PARITY_RULES.md)，补齐主摄 OIS 光学防抖闭环、户外逆光/极暗夜景/人像及 M4 OFE+IPE 参数包对齐原厂（5 级同 RAW 对账 `SSIM >= 0.92`, `ΔE00 < 2.5`）。

---

## 进度与实测记录

- **2026-12-26**：建立清单；已完成前置基线提交 `66114a6`（扩容/横屏修复/Phase-3 风扇/Iris 解码序/GPU60/`fbcap`）与 `e28ebdd`（RE Engine `52/1` 时基兼容修复，RE4 100% 原厂 `RedwoodMetal` 零抽搐零卡死验收通过）。
- **2026-12-26（P0-1 Wave-60/60b 完成）**：`t155-w60b-wifi-he`（`kernel eb76eb59`, `vboot 2e18b090`）真机 6s LAN 终验：`AVG 23.60 MB/s / peak 27.04 MB/s`，`+0` 乱序、`+0` 重传、`+0` 丢包恢复、`+0` RX/TX 软算校验和、`0` RDDM，CPU 从 `95%@1.36GHz / 86.4°C` 降至 `0%@384MHz / 37.0°C`（>30x 效率提升）。正式转入 **P0-2**。
