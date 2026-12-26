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

- [x] **P0-2. 大文件下载写盘并发（UFS）与内存/Jetsam 防黑屏转圈治理**（`loader.c` / `redwood_ufshc.c` / `redwood_ufs.c` / `sysopt_rootfs_patch.py`）
  - **现状问题**：`02:43` 鸣潮大文件下载解压期间 `files` 缓存飙至 `2964 MB`、`wired 2985 MB`、`free` 跌至 `26 MB`，叠加 `AlipayWallet` 后台常驻 `905 MB`（`InactiveSoft=1024 MiB`）与前台 `ActiveHard=-1` 无上限，加上 `loader.c` 未向 NX789J 开放 `ufs_native=1` 导致全系统读写挤在单槽 Core-0 64 KiB 邮箱（仅 2 GB 写盘累计阻塞 `46.1 s`），触发 `2.82 GiB` 级 `298 JetsamEvent` 连环杀穿 `SpringBoard` 与 `backboardd`；另 `gamepolicyd` 缺省落入 `6 MiB` 上限日均崩溃 `102` 次。
  - **实测达成（Wave-61，`t155-w61-ufs-native-jetsam`）**：
    - [x] 查清 `02:43–02:45` 黑屏转圈与后台异常全链条（`general.log L500` 证实前景 `Client` 榨干内存杀穿至 `backboardd`；`AlipayWallet` 由 `runningboardd` 按 `_SBScenes`/推送预热拉起且受 `InactiveSoft=1024 MiB` 庇护；`gamepolicyd` 缺项触发 `102x/day` SIGKILL）
    - [x] 打通 SM8750 UFSHCI 4.0（`ver=0x400`）原生 **31 槽并发硬件读写**：`loader.c` 补齐 `hc_init()` MMIO 映射守卫、只读 `unit0`/`unit4`、`dsu_unixnu` LUN 0 映射及 `nx_ufs_dma` 原生交接；`redwood_ufshc.c` 放行 `ver<=0x410`、新增 `16` 槽写并发公平上限（保留 `>=15` 槽给 UI/APFS 读）、修复 `hc_take/hc_give` 暗屏降频 TOCTOU、新增 `hc_poller` 1 ms 退避；`redwood_ufs.c` 修复 `ufs_cread` 96 GiB 上限并开放 `1 MiB` 原生 UPL 簇宽度；严守 96 GiB `unixnu_var` 四层硬件写锁与 LUN 4/5 绝对只读
    - [x] `sysopt_rootfs_patch.py` 收敛 `App.Override.Global`（`ActiveSoft=3840 / ActiveHard=4608 / InactiveSoft=256 MiB`），补齐 `gamepolicyd`（48/32）、`iconservicesagent`（32/24）、`promotedcontentd`（24/16）、`MapKit.SnapshotService`（96/64）、`widgetkit-extension`（160/128）与 `keyboard-service`（256/192）预算
    - [x] 全部 UFS/Loader/Jetsam 宿主机双编译器 ASan+UBSan+TSan 与 UEFI PE/COFF 套件全绿 + 真机终验：**512 MiB 顺序写+`fsync` `1.4 GB/s`（`0.38 s`，提速 10–20 倍）**、**1.0 GiB 双路并发写+`fsync` `2.2 GB/s`（`0.48 s`）**、**4 线程并发写 `2.89 GB/s`**、**64 MiB 随机回读 `cmp` 0 字节差异**、峰值并发硬件槽深 `20`、`ufs_wait_us` 从 **`46.1 s -> 0.19 ms`（降 23 万倍）**、`0` 错/`0` 回退、`gamepolicyd` 从 `102x/day -> 0`、`SpringBoard`/`backboardd` 零重启

- [x] **P1-3. 电池快充协议（PD / PPS）与游戏充电分离（旁路供电）**（`redwood_adsp.c` / `redwood_battery.c` / `RedwoodBattery.cpp` / `hakios_dada_cpu.c` / `hakios_rpmh.h`）
  - **实测达成（Wave-62，`t155-w62-chg-bypass`）**：
    - [x] 反汇编本机原厂 Android `qti_battery_charger.ko`（`RedMagicOS10.0.10MR1_NX789J_EEA`）并在 Android 实机实证全部 PMIC GLINK 控制字：`BATTMGR_BATTERY_SET (0x31)` 写 `BATT_CHARGING_ENABLED (30) = 0` 即原厂充电分离（`fcc_lim -> 0` 且保持 `usb_suspend=0` 由 VBUS 直供主板 VSYS），写 `0xffffffff` 立即恢复；`BATT_CHG_CTRL_LIM (10)` + `BATT_SCREEN_IS_ON (37)` 同步原厂 `nx789j-stock.dts` 2S 双电芯（`battery_type=2`）20 档温控 FCC 曲线（息屏 `10A..0.3A` / 亮屏 `8A..0.3A`）；`opcode 0x48`（16 B 响应）+ `prop 24` 控制原厂电池健康充电上限
    - [x] 在 `redwood_adsp.c` 实现严格白名单写路径（`{10, 24, 30, 37}` + `0x48`，严守 `BATTMGR_USB_SET==2` / `battmgr_set(==2` / `pmic_wr=0` / 96 B ABI 不变）与红魔 3 档充电分离状态机（`hw.nx789j_chg_bypass`: `0=off / 1=manual / 2=auto_game` 默认 `2`，`hw.nx789j_chg_bypass_floor` 默认 `20%` 迟滞硬防呆、`hw.nx789j_chg_limit_soc`、`hw.nx789j_chg_thermal_ctrl`、`hw.nx789j_chg_ctrl_stats`），关机/重启 `battmgr_stop()` 无条件写回 `0xffffffff` 恢复充电；联动风扇 `redwood_battery_is_high_power_charging()` 旁路期间不误判快充，联动 `RedwoodBattery.cpp` 上报 `BypassCharging` 与准确 `IsCharging` 状态
    - [x] 8/8 电池/ADSP/USB/风扇宿主机套件全绿（含新增 `test_battery_bypass_w62_host.py` 双编译器 `clang+gcc` ASan+UBSan 20k fuzz + `clang` TSan）+ 真机 `t155-w62-chg-bypass` 闭环终验：`wr_ok=18 / wr_err=0`、`batt_type=2 / fcc_max_ma=10000`、`bypass=1` 立即切至 `fcc_live_ma=0 / usb_susp=0`、`vbus_mv` 回弹至 `4942 mV`、`curr_ma` 降至 `256 mA`（功耗降 47% 随主板负载弹性吐出、电芯恒温 `25.0°C`）、`floor=85` 自动 `low_soc_guard` 退出恢复 `6000 mA`、`limit_soc=80` 零报错生效、UFS 4.0 原生并发零回归

- [x] **P1-4. 扬声器 SmartPA 声学 DSP 与低延迟游戏音频**（`redwood_guard.c` / `hakios_dada_audio.c` / `redwood_audio.h` / `redwood_speaker.c`）
  - **实测达成（Wave-63，`t155-w63-audio-smartpa`）**：
    - [x] 全量比对原厂 `aw882xx_acf.bin`（SHA-256 `2a44c764...`）与安卓实机播放寄存器快照 `android_smartpa_playing_regs.txt` + `aw882xx_dlkm.ko`，确认 56/57 功放寄存器与 efuse `vcalb`（`0x213b`/`0x20f7`）逐位一致；同时定位 3 处声学与延迟根因：① 原厂 `0x34` 顶部吃 Left 槽、`0x35` 底部吃 Right 槽，旧版 `trim_l=30800 (-0.54 dB)` 误削顶部且未匹配对称双 1115K；② `redwood_guard.c` 200 Hz 高通直接抵消 `180 Hz` 低频增强，叠加 `nx_below=48 (-6 dB)`、`nx_gain=0` 与 `-12 dBFS` DRC 压低响度与低频；③ 非通话路径固定 `IN_FLIGHT=4 + prefill=1920`（120 ms）
    - [x] 在 `redwood_guard.c` 实现线程安全无竞态的 `120 Hz / 200 Hz` 精确 Q30 二阶巴特沃斯高通切换（150 Hz 回收 `+4.70 dB`、180 Hz 回收 `+3.26 dB`，40 Hz 仍保持 `-19.01 dB` 防冲程保护）与运行时 `pre_gain` / 非破坏性原子遥测快照 `redwood_guard_peek_report()`；VoLTE 通话自动回切 `0 dB / 200 Hz` 保持听筒零回归
    - [x] 在 `hakios_dada_audio.c` 实现对称双 1115K 增益（`32768/32768`）与 `-6.0 dBFS` DRC 动态余量、`hw.nx789j_audio_loudness`（默认 `1=stock_parity`：`nx_below=24 (-3 dB)` + `pre_gain=48 (+6 dB)` + `120 Hz HPF`，综合回收 `+9 dB` 响度并全程受 0.2s/3s/60s 热功与峰值保护）、横屏立体声 `hw.nx789j_audio_spin`（0=正常 / 1=左右交换），以及自适应低延迟游戏音频路径 `hw.nx789j_audio_lowlat`（默认 `2=auto`，由 `GAME` 预设或 `GPU >= 25%` 伴 5 秒迟滞自动切入 `IN_FLIGHT=2 / prefill=960` = **40–60 ms**，含 2 次欠载/5s 自动退避至 30 ms 并于 15s 洁净播放后自愈）
    - [x] 4/4 音频宿主机全套回归全绿（含新增 `test_audio_smartpa_lowlat_w63_host.py` 双编译器 `clang+gcc` ASan+UBSan 20k fuzz + `clang` TSan 3 线程 10k 零竞态 + `test_audio_adsp_idle` + `test_voice_audio_m7` + `test_audio_adv` 7/7）+ 真机 `t155-w63-audio-smartpa` 闭环终验：启动即 `trim=32768/32768`、`hpf_hz=120 / pre_gain=48 / nx_below=24`（实测 `g_pin=4728 -> g_pout=9693`，`+6.2 dB` 零削波），`GAME`/`GPU` 自动进入 `inflight=2 / prefill=960`（`0` 欠载、`0` 退避），`loud=1 <-> 0` 实时切回 AW88261 寄存器 `vol=233 <-> 257`（`faults=0 / broken=0 / refused=0`），停播 3 秒后双功放自动断电，Wave-62 旁路充电零回归

- [x] **P1-5. AW86927 线性马达精细波形与 iOS CoreHaptics 触感对齐**（`redwood_haptic.c` / `redwood_haptic_stream.inc`）
  - **实测达成（Wave-64，`t155-w64-haptic`）**：
    - [x] 反汇编本机原厂 `haptic.ko`（`aw8692x_play_mode` / `aw8692x_get_vbat` / `aw8692x_misc_para_init` / `vibrator_work_routine`）并与 `nx789j-stock.dts` 及安卓实机快照（`lra_f0=1693`, `vbat_monitor=3885 mV`, `ram_vbat_comp=1`）逐项对账，定位 3 处触感根因：① 原厂短振 `RAM_MODE` 开启 `PLAYCFG1` bit 7 Boost 升压（`0xC8`）以获得高瞬态加速度、长振 `RAM_LOOP` 切回 Bypass（`0x48`），而旧版全部锁死在 Bypass；② 缺失原厂硬件 VBAT ADC 采样与 Bypass `ram_vbat_comp`（`gain * 4500 / vbat_mv`）；③ 旧版仅按幅度选 `wav 1/2/3`，高锐度 CoreHaptics 点击被误映射到 15.3 ms `wav 1`
    - [x] 对齐实测谐振频率 `lra_f0 = 169.3 Hz`（`5907 us`）与原厂寄存器（`0x1e=0x26`, `0x20=0x14`, `0x21=0x00`, `0x4c=0x00`, 解锁态 `0x52=0x80`, `0x48=0xa0`）；实现短振原厂 Boost（`0xC8`）/ 长振强制 Bypass（`0x48`）并将 `AW_PLAYCFG1` 纳入回读校验缓存；实现零点击延迟的空闲态 10-bit 硬件 VBAT ADC 采样（`code * 6075 >> 10`）与 Bypass `ram_vbat_comp`（严守 `<= 0x80` 增益硬上限）；新增纯整数 `FP_ARITH=0` 瞬时锐度频率 `sharp_hz` 与锐度感知波形选择（`wav 3` 10.3 ms 脆点 / `wav 2` 11.4 ms 瞬启冲击 / `wav 1` 15.3 ms 温润长按），开放 `hw.nx789j_haptic_{boost,vbat_comp,sharpness,gain_scale}` 4 项运行时调优开关
    - [x] `test_haptic_t128_host.py` + 新增 `test_haptic_parity_w64_host.py`（双编译器 `clang+gcc` ASan+UBSan 20k fuzz + `clang` TSan + `redwood_haptic.o` 5832 insns `FP_ARITH=0`）全绿 + 真机 `t155-w64-haptic` 闭环终验：`chip=0x9270 / broken=0 / f0=169.3`、硬件 VBAT ADC 实测 `3903 -> 3856 mV`（对齐原厂 `3885 mV` 误差 0.4%）、开机充电长振自动补偿 `0x18 -> 0x1c`、5 组 CoreHaptics 波形精准分化（265 Hz 脆击 `wav 3 / 0xc8`、260 Hz 刚性冲击 `wav 2 / 0xc8`、161 Hz 温润长按 `wav 1 / 0xc8`、130 Hz 长振自动切回 Bypass `wav 4 / 0x48 / 0x4a`）、10 连快打 `10/10` 零丢振且寄存器缓存命中率 95%（`57/3`），Wave-63/Wave-62 零回归

- [x] **P2-6. 显示动态刷新率、户外 HBM 高亮度与护眼调光/色准**（`hakios_dada_dpu.c` / `MiniIOMobileFramebuffer.cpp` / `redwood_sensors.c`）
  - **实测达成（Wave-65 / Wave-65b，`t155-w65-display`）**：
    - [x] 核查真机 `nx789j-stock.dts` 实际面板节点 `BF237_RM692H5_6P8_DEV0_DSC_CMD` 与原厂 `msm_drm.ko`（`dsi_panel_dim_handle` / `zte_dsi_panel_update_backlight` / `zte_set_disp_parameter`），确认真实硬件能力：原厂原生 DCI-P3 色域（`Colorimetry=16`）、最低亮度 `min=1`、户外 HBM 激发命令 `fe 00 -> 53 20 -> 51 0f e0`（`DBV 4064`，高于旧 `0xdbb=3515` 549 档）、硬件 DDIC 平滑调光 `0x53=0x28`、OLED ACL `0x55=0x10/13/12/11` 以及完整 `60/90/120 Hz` 面板时序切换表
    - [x] 在 `hakios_dada_dpu.c` 实现**无闪烁命令模式 DPU 静态硬件降刷**（利用 RM692H5 内置 GRAM 调节 SM8750 `INTF_TEAR_AUTOREFRESH_CONFIG` 分频 `120 -> 60 (2s) -> 30 Hz (5s)`）及自驱动单次定时状态机（不依赖 `backboardd` VSync 注册，免疫 `FPSMeter` 等 `<22 Hz` 第三方悬浮窗，同时为 24/30 FPS 视频保持 60 Hz 零抖动、触控与 `>=40 FPS` 动画 `<1 us` 瞬时回弹 120 Hz，并在 `wait_latch` 按 `div * 12 ms` 自适应保护零撕裂）
    - [x] 补齐原厂硬件 DDIC 平滑调光（`hw.nx789j_panel_dim=1` -> `0x53=0x28`）、暗室护眼低亮下探（`hw.nx789j_panel_low_floor=1`：`DBV 16..96 -> 4..96` 单调平滑映射、`>=96` 1:1 恒等且保持 `MiniAppleARMBacklight.cpp` 与 `sensors-hook-t111.patch --fuzz=0` 完全兼容）、OLED ACL（`hw.nx789j_panel_acl` `0..3`）、户外阳光 HBM 激发引擎（`hw.nx789j_panel_hbm=2`：`15k/10k lux` 迟滞、`3516..4064 DBV` 比例激发、42°C 电池/65°C SoC 硬温控迟滞与 10 分钟防烧屏降档），以及原厂 `60/90/120 Hz` 实时切刷（`hw.nx789j_panel_hz`，带防卡死自动回退 60 Hz）
    - [x] 新增 `test_display_parity_w65_host.py`（双编译器 `clang+gcc` ASan+UBSan+20k Fuzz + `clang` TSan 三线程并发 + 全部既有 FB/W35/Sensors 回归与 `FP_ARITH=0 / 0 ___udivti3`）全绿 + 真机 `t155-w65-display`（`vboot 49fd0f52`）实测终验：开启 `FPSMeter` 悬浮窗下实测 `INTF1` 从 **`121.9 Hz -> 61.3 Hz (2s) -> 30.2 Hz (5s)`**（DPU DRAM/DSI 带宽降 75%，零频闪）、触控瞬时回弹 **`118.7 Hz`**；`DBV 16 -> phys 4`、`0x53=0x28/0x20`、`ACL 0x10/13/12/11`、HBM `4064 DBV` 自动切 `0x20` 退出恢复 `0x28`、`90/60/120 Hz` 实时切刷实测 `87.1 / 57.6 / 118.9 Hz`，全程 `err=0`，息屏唤醒 `mode0a=0x9c / v57v=1/0/0`，Wave-64/Wave-62 零回归

- [ ] **P2-7. 后台进程保活精细化与长时游戏温控平滑调度**（`hakios_dada_cpu.c` / `hakios_dada_gpu.c` / `sched_prim.c`）
  - **目标**：收敛高负载长时间游玩时的功耗墙波动与后台唤醒能耗。

- [ ] **P3-8. 红魔 520 Hz 触控游戏肩键适配（选做）**
  - **目标**：探测并接入双侧电容游戏肩键，支持游戏触控映射或手柄按键。

- [ ] **P4-9. 相机影像全链路对齐原厂（置底最后处理）**（`cam3ad` / `hakios_dada_camera.c` / `camera_*`）
  - **目标**：严格遵循 [CAMERA_STOCK_PARITY_RULES.md](cam_eval/CAMERA_STOCK_PARITY_RULES.md)，补齐主摄 OIS 光学防抖闭环、户外逆光/极暗夜景/人像及 M4 OFE+IPE 参数包对齐原厂（5 级同 RAW 对账 `SSIM >= 0.92`, `ΔE00 < 2.5`）。

---

## 进度与实测记录

- **2026-12-26**：建立清单；已完成前置基线提交 `66114a6`（扩容/横屏修复/Phase-3 风扇/Iris 解码序/GPU60/`fbcap`）与 `e28ebdd`（RE Engine `52/1` 时基兼容修复，RE4 100% 原厂 `RedwoodMetal` 零抽搐零卡死验收通过）。
- **2026-12-26（P0-1 Wave-60/60b 完成）**：`t155-w60b-wifi-he`（`kernel eb76eb59`, `vboot 2e18b090`）真机 6s LAN 终验：`AVG 23.60 MB/s / peak 27.04 MB/s`，`+0` 乱序、`+0` 重传、`+0` 丢包恢复、`+0` RX/TX 软算校验和、`0` RDDM，CPU 从 `95%@1.36GHz / 86.4°C` 降至 `0%@384MHz / 37.0°C`（>30x 效率提升）。
- **2026-12-26（P0-2 Wave-61 完成）**：`t155-w61-ufs-native-jetsam`（`kernel 33bcf419`, `loader 52d5bba0`, `vboot c10fc2bf`）真机终验：SM8750 UFSHCI 4.0 原生 31 槽并发全绿（`ufs_native=1`, `ufs_native_write_armed=1`, 峰值槽深 `20`, `0` 错/`0` 回退），512 MiB `fsync` 达 **`1.4 GB/s`**、1 GiB 双路并发达 **`2.2 GB/s`**、4 线程达 **`2.89 GB/s`**、64 MiB 随机逐字节 `cmp` 0 差、Core-0 邮箱阻塞从 `46.1 s` 降至 `0.19 ms`；`gamepolicyd` 崩溃从 `102x/day` 归零，`SpringBoard`/`backboardd` 零重启。
- **2026-12-26（P1-3 Wave-62 完成）**：`t155-w62-chg-bypass`（`kernel 8a171f1c`, `vboot 7664d6f2`）真机终验：对齐原厂 `qti_battery_charger.ko` 2S 双电芯（`battery_type=2`, `fcc_max_ma=10000`）20 档温控 FCC 曲线 + 亮屏同步 + 红魔充电分离（`BATT_CHARGING_ENABLED=30 -> 0 / 0xffffffff`）+ 80% 健康上限（`opcode 0x48`），全程 `wr_ok=18 / wr_err=0`、`bypass=1` 实测 `fcc_live_ma=0 / usb_susp=0 / vbus=4942 mV / curr=256 mA`（功耗降 47%，电芯恒温 `25.0°C`），`floor` 低电量防呆与关机恢复闭环全绿。
- **2026-12-26（P1-4 Wave-63 完成）**：`t155-w63-audio-smartpa`（`kernel d1a89111`, `vboot 43d5fee2`）真机终验：对称双 1115K 增益（`32768/32768`）+ 120 Hz 防冲程低频回收（`+3.26~+4.70 dB`）+ `pre_gain=+6 dB / nx_below=-3 dB`（实测 `g_pin=4728 -> g_pout=9693`，`vol=233 <-> 257` 动态同步，`0` 削波/`0` 功放故障）+ 横屏立体声 `spin` + `GAME`/`GPU` 自动 40–60 ms 低延迟游戏音频（`inflight=2 / prefill=960`，实播 `0` 欠载/`0` 退避），停播 3 秒自动断电。
- **2026-12-26（P1-5 Wave-64 完成）**：`t155-w64-haptic`（`kernel 87c65088`, `vboot 880f898a`）真机终验：对齐原厂 `haptic.ko` 与 `nx789j-stock.dts`（`f0=169.3 Hz`、`0x1e=0x26 / 0x20=0x14 / 0x21=0x00 / 0x4c=0x00 / 0x52=0x80 / 0x48=0xa0`），实现短振原厂 Boost（`0xC8`）/ 长振强制 Bypass（`0x48`）、空闲态 AW86927 10-bit 硬件 VBAT ADC 采样（实测 `3903->3856 mV`，误差 0.4%）+ Bypass `ram_vbat_comp`（`0x18->0x1c` / `0x3f->0x4a`）、以及纯整数 CoreHaptics 锐度波形分化（265 Hz 脆击 `wav 3` / 260 Hz 刚性冲击 `wav 2` / 161 Hz 温润长按 `wav 1` / 130 Hz 长振 `wav 4` Bypass），10 连快打 `10/10` 零丢振且寄存器缓存命中率 95%，`broken=0`。
- **2026-12-26（P2-6 Wave-65/65b 完成）**：`t155-w65-display`（`kernel 096f81c2`, `vboot 49fd0f52`）真机终验：基于 `BF237_RM692H5` 真机屏参实现无闪烁自驱动 DPU 命令模式静态降刷（开启 `FPSMeter` 悬浮窗实测 `121.9 Hz -> 61.3 Hz (2s) -> 30.2 Hz (5s)`、触控瞬时回弹 `118.7 Hz`，DPU DRAM/DSI 降耗 75%）、硬件平滑调光 `0x53=0x28`、暗室护眼 `DBV 4..96`、OLED ACL `0x55=0x10..0x13`、户外 HBM `4064 DBV` 激发与温控保护、以及实时 `60/90/120 Hz` 切刷（实测 `57.6 / 87.1 / 118.9 Hz`，`err=0`）。正式转入 **P2-7**。
