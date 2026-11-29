# NX789J 蜂窝基带（SM8750 + iOS 26 `Mav25`）上游情报与远期路线图

> 调研归档时间：2026-11-30  
> 适用目标：红魔 10 Pro（`NX789J`，SM8750 / Pakala，iOS 26.6.2 `23G90` / `iPhone18,1` / `V53AP`）  
> **物理安全红线**：永久严禁向物理 `LUN 5`（`/dev/block/sdf`：`modemst1` / `modemst2` / `fsg` / `fsc` / `ztecfg`）执行任何写入操作；未来任何射频校准读取方案必须将所有 `rmtfs` 写操作隔离重定向至内存或 `unixnu` 独立文件。

---

## 一、本地已达成基线（`trial-102` `milestone-t102-mpss-l3a-qmi-ok`）

- **L1 只读勘测**：256 KiB 流式读取 `/dev/rufs_modem_b`（`74.1 MB / 240 ms / heap=0 B`），`cmd_db`、SMEM/SMP2P、SMMU 裕量 5/5 全通。
- **L2 MPSS 加载与认证**：40 段流式加载 + TrustZone PAS `0x26`（`modem_dtb`）+ `0x4`（`modem`）认证拉起，`+721 ms READY HANDOVER`，`glink: IPCRTR` + `QRTR HELLO` 就绪。
- **L3a 纯内存控制面**：零盘 `pd-mapper (svc=64)` + 纯 RAM `rmtfs (svc=14)` 跑通 QMI `DMS`（读取 `MPSS.DE.7.0-02024.3-PAKALA`、`op=3` 空 EFS 离线）与 `UIM`（`0x0047` 探测双物理 SIM 槽），干净关机释放 `assign_mem`（`shut=0/0`）。

---

## 二、社区可吸收的 4 个核心上游项目（2026-11-30 核验）

| 项目仓库 | 硬件 / 系统 | 真实打通程度 | 可直接吸收的模块 | 局限与差异 |
| :--- | :--- | :--- | :--- | :--- |
| **[UniXNU/QcomBaseband](https://github.com/UniXNU/QcomBaseband)**<br>（源自 [chiba233/Trogdor-ipadOS](https://github.com/chiba233/Trogdor-ipadOS)） | 高通 SC7180 + iPadOS 17 (`21H461`) | **✅ 4G LTE 注网与上网打通**（关于本机 IMEI/ICCID/基带版本、状态栏运营商与信号格、Raw-IP PDP 蜂窝数据） | `baseband/`（QMUX/QRTR、QMI CTL、Sahara、`AppleBaseband` IOKit 服务、SIM 身份同步、Raw-IP `pdp_ip0` 网卡适配器、运营商配置与重连、`CommCenter` 兼容工具）；`ipa/`（IPA + GSI + QMAP 封包骨架，BSD-2-Clause） | 面向 iOS 17 (`Mav16`) 与 IPA v4.2；与 iOS 26 `Mav25` 及 SM8750 IPA v5.5 有代差 |
| **[kiwiiiii-eth/hakios-fajita](https://github.com/kiwiiiii-eth/hakios-fajita)**<br>（OnePlus 6T） | 高通 SDM845 + iOS 16.5 | **✅ 手机端原生 4G 移动数据打通**（`Settings → Cellular`、IPv4/IPv6、状态栏 4G、蜂窝网络自动授时） | 手机端 `Settings → Cellular` UI 联动、IPv4/IPv6 PDP 路由与蜂窝对时配置 | iOS 16.5 + 旧代 SDM845 IPA；**仅数据可用，VoLTE 通话与短信未通** |
| **[iola1999/hackios-redmi-k90-annibale](https://github.com/iola1999/hackios-redmi-k90-annibale)**<br>（[hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel) / [hackios-xnu-userland](https://github.com/iola1999/hackios-xnu-userland)） | **同款 SM8750**（REDMI K90）+ **同款 iOS 26 (`Mav25`)** | **🔄 密集攻坚中**（`ABM` 已越过 `Mav25` 固件目录检查、1 号进程前建 `/baseband` 节点、`CommCenter` 按设备树条件打包、MPSS 握手后撤回代理投票降空闲温 ~2°C、崩溃按原生顺序复位、`rmtfs`/`DMS` 走通；注网与数据仍在开发） | **零代差最优先参考**：`mkbbfw.py` + `BBUpdater/ABM` 路径 + `CommCenter` plist 打包；`/baseband` 初始化时序；SM8750 MPSS 撤票节能（`c116782f`、`38babf3c`、`1ea87ac1`）与崩溃恢复 | 尚未完成 SM8750 IPA v5.5 数据面与真实注网 |
| **Linux 主线 `drivers/net/ipa`**（`linux-arm-msm`） | Linux 主线（SM8750 / Pakala） | **🔄 持续补齐中**（已陆续提交 `IPA v5.1/v5.5` 版本定义与 `qcom,ipa.yaml` 设备树绑定） | SM8750 IPA v5.5 / GSI v5.5 寄存器偏移、通道定义与时钟/SMMU 依赖文档 | 需手工对照 `QcomBaseband/ipa/` 骨架移植至 XNU |

---

## 三、分阶段吸收与实施路线图（待上游成熟后启动）

1. **阶段 A（低风险、不碰数据面）— `Mav25 / CommCenter` 壳子 + SM8750 MPSS 生命周期加固**：
   - 吸收 `iola1999` 的 MPSS 握手后撤回 `mss`/`CE0` 代理投票与有限次崩溃重启逻辑至 `hakios_nx789j_modem.c`；
   - 吸收 `iola1999` 的 `mkbbfw.py`、`BBUpdater/ABM` 路径、`/baseband` 早期节点与 `CommCenter` 按需打包方案；
   - 对接 `UniXNU/QcomBaseband` 的 `AppleBaseband` / QMUX / QMI 桥接层，实现「关于本机」识别基带版本与 SIM 状态。
2. **阶段 B（只读射频校准隔离）— 零 `LUN 5` 写入风险的真卡搜网验证**：
   - 严守 `LUN 5` 硬件只读红线：将本机原厂 `modemst1` / `modemst2` / `fsg` 只读载入内存，拦截全部 `rmtfs` 写回至 RAM 或 `unixnu` 独立隔离文件，验证 `DMS` 切入 `ONLINE` 模式与 `NAS` 搜网/注网。
3. **阶段 C（中长期专项）— SM8750 IPA v5.5 + GSI v5.5 数据面**：
   - 以 `UniXNU/QcomBaseband/ipa/` 为框架，结合 Linux 主线 `drivers/net/ipa` v5.5 与红魔 10 Pro 原厂 DTS/内核模块，打通 4-SID SMMU + GSI v5.5 + QMAP + Raw-IP `pdp_ip0`（IPv4/IPv6 移动数据）。
4. **阶段 D（远期）— VoLTE 语音与短信**：
   - 依赖运营商 IMS 栈、ADSP 语音通路与 `CommCenter` 完整音频协商，待全社区出现参考实现后再评估。
