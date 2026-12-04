# Qualcomm SM8750 (Pakala / NX789J) IPA v5.5 与 GSI v5.5 净室硬件及协议规格书

> **文档性质**：严格净室（Clean-Room）硬件与协议事实规格书，供 `hakios-nx789j` M4/M5（BSD-2 / Apache / 原创 XNU 内核驱动实现）直接作为工程输入。  
> **合规声明**：本文档**不包含任何 GPL / 第三方驱动源代码**，仅整理 SM8750（Pakala）硬件寄存器地址、位域定义、片内 SRAM 分区、协议线缆字节布局、硬件初始化/关停状态机，以及本机红魔 10 Pro（`NX789J`）原厂设备树（DTS）、时钟、SMMU 与基带运行日志实证事实。  
> **目标硬件**：红魔 10 Pro（`NX789J`，Qualcomm SM8750 / Pakala，IPA 硬件版本 `0x18` = **IPA v5.5** / **GSI v5.5**，基带固件 `MPSS.DE.7.0-02024.3-PAKALA`）。  
> **安全与隐私红线**：本文档不包含任何真实 IMEI/ICCID/IMSI/手机号；所有 M4/M5 实现须严守永久禁写物理 `LUN 5`（`/dev/block/sdf`）与禁触 Slot B 红线。

---

## 目录

1. [硬件总览与 NX789J SM8750 资源映射](#1-硬件总览与-nx789j-sm8750-资源映射)
2. [IPA v5.5 与 GSI v5.5 完整寄存器偏移与位域表](#2-ipa-v55-与-gsi-v55-完整寄存器偏移与位域表)
3. [端点/通道映射、资源组限额与片内 SRAM 布局](#3-端点通道映射资源组限额与片内-sram-布局)
4. [硬件描述符、立即命令与 uC 共享协议](#4-硬件描述符立即命令与-uc-共享协议)
5. [IPA v5.5 相比 v5.0 / v4.2 的关键破坏性差异](#5-ipa-v55-相比-v50--v42-的关键破坏性差异)
6. [IPA v5.5 + GSI v5.5 初始化、运行态与关停状态机](#6-ipa-v55--gsi-v55-初始化运行态与关停状态机)
7. [QMI IPA (`svc = 49`) 双向线缆协议规范](#7-qmi-ipa-svc--49-双向线缆协议规范)
8. [QMAP v1 / v4 / v5 数据面封装与 WDA/WDS 绑定](#8-qmap-v1--v4--v5-数据面封装与-wdawds-绑定)
9. [SM8750 `apps-smmu` (SID `0x4a0`/`0x4a2`) 与 NX789J XNU 协同设计](#9-sm8750-apps-smmu-sid-0x4a00x4a2-与-nx789j-xnu-协同设计)
10. [M4/M5 最小可验证数据面分阶段验收清单](#10-m4m5-最小可验证数据面分阶段验收清单)

---

## 1. 硬件总览与 NX789J SM8750 资源映射

本节硬件事实全部核自本机原厂设备树（`nx789j-stock.dts`）、本机运行态导出（`vendor-periph-dump/modem/`）及 SM8750/SM8650 硬件绑定规范。

### 1.1 基本身份与执行环境（EE）

| 参数项 | NX789J 实测/DTS 值 | 说明 |
| :--- | :--- | :--- |
| `qcom,ipa-hw-ver` | `0x18` | 高通内部版本编码 **IPA v5.5**（对应 GSI v5.5） |
| `qcom,ipa-hw-mode` | `0` | 标准物理硬件模式 |
| `qcom,platform-type` | `1`（DTS）/ `3`（QMI `MSM_ANDROID`） | QMI `INIT_MODEM_DRIVER_REQ` 中 `platform_type` 须填 `3` |
| AP 执行环境 ID (`GSI_EE_AP`) | `0` | AP 侧所有 IPA/GSI 寄存器窗口按 `EE = 0` 计算 |
| Modem 执行环境 ID (`GSI_EE_MODEM`) | `3` | MPSS 侧通道由 Modem 自行维护，AP 仅在必要时发 Inter-EE 通用命令 |
| `qcom,entire-ipa-block-size` | `0x200000` (2 MiB) | IPA 整体物理窗口 `[0x03E00000, 0x04000000)` |
| `qcom,ipa-cfg-offset` | `0x140000` | IPA 配置寄存器组相对整体块基址偏移 |

### 1.2 物理 MMIO 寄存器窗口

在原厂高通驱动 DTS 中声明为 `reg = <0x3e00000 0x84000 0x3e04000 0xfc000>`（`ipa-base` 与 `gsi-base`），并配合 `qcom,ipa-cfg-offset = 0x140000` 定位 IPA 配置区与片内 SRAM。换算为三个正交物理 MMIO 映射区如下（与 SM8650/SM8750 标准划分完全一致）：

| 窗口名称 | 物理基址 (PA) | 映射大小 | 用途与访问约束 |
| :--- | :--- | :--- | :--- |
| **`gsi`** | `0x03E04000` | `0x0FC000` (1008 KiB) | GSI v5.5 通道/事件环上下文、门铃、命令与中断寄存器（Device-nGnRnE） |
| **`ipa-reg`** | `0x03F40000` | `0x010000` (64 KiB) | IPA v5.5 全局配置、资源组、端点配置与 AP EE 中断寄存器（Device-nGnRnE） |
| **`ipa-shared`** | `0x03F50000` | `0x005000` (20 KiB) | IPA 片内共享 SRAM（uC 通信区、过滤/路由表、Header/ProcCtx、统计与 Modem 区）；**实际有效偏移/容量须以运行时读取 `SHARED_MEM_SIZE` (`0x03F4005C`) 为准** |

> **关键提醒**：绝对禁止向未解码地址做试探性写入（会触发同步外部中止 SError/Data Abort）；访问所有 IPA/GSI 寄存器前必须确保核心时钟（`IP0`）与 CNOC 路径（`CN0`）已投票拉起。

### 1.3 中断线与 SMP2P 跨核信号（含 NX789J 专属差异）

| 名称 | 类型 / 编号 | 触发方式 | 语义与注意事项 |
| :--- | :--- | :--- | :--- |
| **`ipa-irq`** | **GIC SPI `655` (`0x28f`)** | Level-High (`4`) | **【NX789J SM8750 专属】**注意 SM8550/SM8650 为 SPI `654`，NX789J DTS 明确为 **`655` (`0x28f`)**！若填错 `654` 将永远收不到 uC 就绪与 TX Suspend 中断 |
| **`gsi-irq`** | **GIC SPI `432` (`0x1b0`)** | Level-High (`4`) | GSI 全局/通道控制/事件控制/IEOB 汇总中断 |
| **`ipa-smp2p-in`** | SMEM Item `435`（MPSS→AP），条目名 `"ipa"` | 边沿/位变化（经 IPCC Client 2 SMP2P） | **Bit 0** = `ipa-clock-query`（Modem 查询 AP 侧 IPA 时钟是否开启）<br>**Bit 1** = `ipa-setup-ready`（Modem 通知 IPA 侧初始化已就绪，允许启动 QMI 握手） |
| **`ipa-smp2p-out`** | SMEM Item `428`（AP→MPSS），条目名 `"ipa"` | 位写 + IPCC Send（Client 2, Sig SMP2P） | **Bit 0** = `ipa-clock-enabled-valid`（置 `1` 表示 Bit 1 有效）<br>**Bit 1** = `ipa-clock-enabled`（`1` = AP 已保证 IPA 时钟常开；`0` = 已关停） |

> **SMP2P 时钟应答时序**：MPSS 运行期随时可能翻转 `ipa-smp2p-in` Bit 0 (`ipa-clock-query`)。AP 收到该信号后必须确保 IPA 核心时钟与总线投票已持锁开启，先清除 `valid`（Bit 0=0）或直接写入 `ipa-clock-enabled`（Bit 1=1）并置位 `ipa-clock-enabled-valid`（Bit 0=1），随后触发 IPCC SMP2P 门铃通知 MPSS；在 M4 初始阶段（不做激进 runtime PM 休眠）保持 IPA 时钟常开并立刻回 `valid=1, enabled=1` 是最稳妥做法。

### 1.4 时钟、互联（Interconnect）与 RPMh CMD_DB 键名

本机 `clk_summary_modem.txt`、`nx789j-stock.dts` 与 SM8750 RPMh 驱动核实：

| 子系统 | DTS / 逻辑名称 | RPMh CMD_DB 键 | 典型值 / 说明 |
| :--- | :--- | :--- | :--- |
| **核心时钟** | `core_clk` (`<&rpmhcc 0xc>` = `RPMH_IPA_CLK`) | **`"IP0"`** | BCM 时钟投票；实机工作频率 **`120 MHz`**（`120,000,000 Hz`） |
| **数据面主存路径** | `ipa_to_llcc` (`aggre2_noc` M `0x2a` → `gem_noc` S `0x229`) + `llcc_to_ebi1` (`mc_virt` M `3` → S `0x201`) | **`"SH0"`** + **`"MC0"`** | 最低数据面带宽：Peak `1,900,000 KBps` (1.9 GB/s)，Avg `600,000 KBps` (600 MB/s)；NX789J DTS 档位：`svs` = `1.2 / 2.8 GB/s`，`nominal` = `2.4 / 5.5 GB/s`，`turbo` = `3.6 / 5.5 GB/s` |
| **寄存器配置路径** | `appss_to_ipa` (`gem_noc` M `2` → `cnoc_main` S `0x20f`) | **`"CN0"`** | 最低寄存器访问带宽：Peak `76,800 KBps` (76.8 MB/s)；NX789J DTS `svs` = `150,000 KBps`，`nominal` = `400,000 KBps` |

### 1.5 PAS 15 (`ipa_fws`) 固件加载与保留内存

| 属性 | NX789J 实测/DTS 值 | 说明 |
| :--- | :--- | :--- |
| **PAS ID** | **`15` (`0x0f`)** | TrustZone Peripheral Authentication Service（高通 SCM PAS 接口） |
| **固件路径** | `/vendor/firmware_mnt/image/ipa_fws.mdt` + `.b00`~`.b04` | 实机大小：`ipa_fws.mdt` (`4,204 B`)、`b00` (`212 B`)、`b01` (`18,456 B`)、`b02` (`128 B`)、`b03` (`1,000 B`)、`b04` (`3,992 B`)；目录另存有单文件 `fw_ipa_gsi_5.5_p.elf` (`36,760 B`) |
| **`ipa_fw_region`** | PA `0x9B080000`，大小 `0x10000` (64 KiB) | Reserved `no-map`（uC/IPA 固件区） |
| **`ipa_gsi_region`** | PA `0x9B090000`，大小 `0x0A000` (40 KiB) | Reserved `no-map`，DTS `qcom,ipa@3e00000` `memory-regions` 指向此区 |

**PAS 15 加载硬约束**：
1. 必须使用 `< 4 GiB` 低地址物理连续 staging buffer 传入 `SCM_PAS_INIT_IMAGE(15, metadata_pa)`（复用现有 `hakios_nx789j_modem.c` 的低 DMA 路径）。
2. **`0x9000` vs `0xA000` 尺寸陷阱**：DTS 中 `ipa_gsi_region` 预留了 `0xA000` (40 KiB)，但 `ipa_fws.mdt` 内所有可加载 ELF `PT_LOAD` 段（不含 hash 段）计算出的 `span = ALIGN_UP(max_end - min_start, 0x1000)` 可能为 `0x9000` (36 KiB)。调用 `SCM_PAS_MEM_SETUP(15, 0x9B090000, span)` 时须传解析出的 `span`（并断言 `span <= 0xA000`），将各段按 `p_paddr - min_start` 拷贝至 `0x9B090000` 并 `DC CVAC` + `DSB SY` 刷出缓存后，再调用 `SCM_PAS_AUTH_AND_RESET(15)`。
3. 固件内包含 GSI 固件（装载至 GSI IRAM）与 IPA uC 固件；认证完成后 GSI 会自行使能（可轮询 `GSI_STATUS.ENABLED == 1`），且 IPA uC 会通过 `IPA_IRQ_UC_0` 中断上报 `IPA_UC_RESPONSE_INIT_COMPLETED`。
4. 关停或 SSR 复位时，需先排空/停止通道，再按需调用 `SCM_PAS_SHUTDOWN(15)`（注意：MPSS SSR 期间通常不卸载 PAS 15，仅在全局卸载时关闭）。

---

## 2. IPA v5.5 与 GSI v5.5 完整寄存器偏移与位域表

所有寄存器宽度均为 32-bit 小端（`uint32_t`）。多实例寄存器地址公式为 `base + offset + stride * n`。

### 2.1 IPA v5.5 寄存器表（相对 `ipa-reg = 0x03F40000`）

#### A. 全局控制与硬件能力寄存器

| 寄存器名 | 偏移 | 步长 | 位域定义 (`[hi:lo]` 或 `bit`) |
| :--- | :--- | :--- | :--- |
| `FLAVOR_0` | `0x0000` | — | `[7:0]` `MAX_PIPES`；`[15:8]` `MAX_CONS_PIPES`；`[23:16]` `MAX_PROD_PIPES`；`[31:24]` `PROD_LOWEST` |
| `COMP_CFG` | `0x0048` | — | `b0` `RAM_ARB_PRI_CLIENT_SAMP_FIX_DIS`；`b1` `GSI_SNOC_BYPASS_DIS`；`b2` `GEN_QMB_0_SNOC_BYPASS_DIS`；`b3` `GEN_QMB_1_SNOC_BYPASS_DIS`；`b5` `IPA_QMB_SELECT_CONS_EN`；`b6` `IPA_QMB_SELECT_PROD_EN`；`b7` `GSI_MULTI_INORDER_RD_DIS`；`b8` `GSI_MULTI_INORDER_WR_DIS`；`b9` `GEN_QMB_0_MULTI_INORDER_RD_DIS`；`b10` `GEN_QMB_1_MULTI_INORDER_RD_DIS`；`b11` `GEN_QMB_0_MULTI_INORDER_WR_DIS`；`b12` `GEN_QMB_1_MULTI_INORDER_WR_DIS`；`b13` `GEN_QMB_0_SNOC_CNOC_LOOP_PROT_DIS`；`b14` `GSI_SNOC_CNOC_LOOP_PROT_DISABLE`；`b15` `GSI_MULTI_AXI_MASTERS_DIS`；`b16` `IPA_QMB_SELECT_GLOBAL_EN`；`b19` `QMB_RAM_RD_CACHE_DISABLE`；`b20` `GENQMB_AOOOWR`；`b21` `IF_OUT_OF_BUF_STOP_RESET_MASK_EN`；`[27:22]` `ATOMIC_FETCHER_ARB_LOCK_DIS`；`b30` `GEN_QMB_1_DYNAMIC_ASIZE`；`b31` `GEN_QMB_0_DYNAMIC_ASIZE` |
| `CLKON_CFG` | `0x0050` | — | `b0` `CLKON_RX`；`b1` `CLKON_PROC`；`b2` `TX_WRAPPER`；`b3` `CLKON_MISC`；`b4` `RAM_ARB`；`b5` `FTCH_HPS`；`b6` `FTCH_DPS`；`b7` `CLKON_HPS`；`b8` `CLKON_DPS`；`b9` `RX_HPS_CMDQS`；`b10` `HPS_DPS_CMDQS`；`b11` `DPS_TX_CMDQS`；`b12` `RSRC_MNGR`；`b13` `CTX_HANDLER`；`b14` `ACK_MNGR`；`b15` `D_DCPH`；`b16` `H_DCPH`；`b18` `NTF_TX_CMDQS`；`b19` `CLKON_TX_0`；`b20` `CLKON_TX_1`；`b21` `CLKON_FNR`；`b22` `QSB2AXI_CMDQ_L`；`b23` `AGGR_WRAPPER`；`b24` `RAM_SLAVEWAY`；`b25` `CLKON_QMB`；`b26` `WEIGHT_ARB`；`b27` `GSI_IF`；`b28` `CLKON_GLOBAL`；`b29` `GLOBAL_2X_CLK`；`b30` `DPL_FIFO`；`b31` `DRBIP`（初始化常配 `0` 启用全动态门控，或按需置 `GLOBAL_2X_CLK`） |
| `ROUTE` | `0x0054` | — | `[7:0]` `ROUTE_DEF_PIPE`；`[15:8]` `ROUTE_FRAG_DEF_PIPE`；`[25:16]` `ROUTE_DEF_HDR_OFST`；`b26` `ROUTE_DEF_HDR_TABLE`；`b27` `ROUTE_DEF_RETAIN_HDR`；`b28` `ROUTE_DIS` |
| `SHARED_MEM_SIZE` | `0x005C` | — | `[15:0]` `MEM_SIZE`（单位：8 字节字，字节数 = `val * 8`）；`[31:16]` `MEM_BADDR`（片内 SRAM 相对基址偏移，单位：8 字节字，字节偏移 = `val * 8`） |
| `QSB_MAX_WRITES` | `0x0070` | — | `[3:0]` `GEN_QMB_0_MAX_WRITES`（DDR）；`[7:4]` `GEN_QMB_1_MAX_WRITES`（PCIe） |
| `QSB_MAX_READS` | `0x0074` | — | `[3:0]` `GEN_QMB_0_MAX_READS`；`[7:4]` `GEN_QMB_1_MAX_READS`；`[23:16]` `GEN_QMB_0_MAX_READS_BEATS`；`[31:24]` `GEN_QMB_1_MAX_READS_BEATS` |
| `STATE_AGGR_ACTIVE` | `0x0120` | `0x04` | 第 `n = ep_id / 32` 组端点聚合激活位图（`bit (ep_id % 32)`） |
| `FILT_ROUT_CACHE_FLUSH` | `0x0404` | — | `b0` `ROUTER_CACHE`；`b4` `FILTER_CACHE`（写 `1` 刷新，随后写 `0`） |
| `LOCAL_PKT_PROC_CNTXT` | `0x0478` | — | `[17:0]` `IPA_BASE_ADDR`（写入片内 SRAM 的 `MODEM_PROC_CTX` 绝对偏移 = `mem_baddr + region_offset`，须 8B 对齐） |
| `IPA_TX_CFG` | `0x0488` | — | `[5:2]` `PREFETCH_ALMOST_EMPTY_SIZE_TX0`；`[9:6]` `DMAW_SCND_OUTSD_PRED_THRESHOLD`；`b10` `DMAW_SCND_OUTSD_PRED_EN`；`b11` `DMAW_MAX_BEATS_256_DIS`；`b12` `PA_MASK_EN`；`[16:13]` `PREFETCH_ALMOST_EMPTY_SIZE_TX1`；`b17` `DUAL_TX_ENABLE`；`b18` `SSPND_PA_NO_START_STATE`；`b20` `HOLB_STICKY_DROP_EN` |
| `IDLE_INDICATION_CFG` | `0x04A8` | — | `[15:0]` `ENTER_IDLE_DEBOUNCE_THRESH`；`b16` `CONST_NON_IDLE_ENABLE` |
| `QTIME_TIMESTAMP_CFG` | `0x04AC` | — | `[12:8]` `TAG_TIMESTAMP_LSB`（推荐 `14` → ~853 us/tick）；`[20:16]` `NAT_TIMESTAMP_LSB`（推荐 `24` → ~874 ms/tick）。**注意：v5.5 已移除 DPL 位域** |
| `TIMERS_XO_CLK_DIV_CFG` | `0x04B0` | — | `[8:0]` `DIV_VALUE`（实际分频 = `val + 1`，19.2 MHz XO 取 `191` 得 100 kHz）；`b31` `DIV_ENABLE` |
| `TIMERS_PULSE_GRAN_CFG` | `0x04B4` | — | `[2:0]` `PULSE_GRAN_0`；`[5:3]` `PULSE_GRAN_1`；`[8:6]` `PULSE_GRAN_2`；`[11:9]` `PULSE_GRAN_3`（编码：`0`=10us, `1`=20us, `2`=50us, `3`=100us, `4`=1ms, `5`=10ms, `6`=100ms, `7`=655.35ms；推荐 `0→3`, `1→4`, `2→5`, `3→5`） |
| `SRC_RSRC_GRP_01_RSRC_TYPE` | `0x0500` | `0x20` | 按资源类型 `t=0..4` 步进 `0x20`。`[5:0]` `X_MIN_LIM`（偶数组）；`[13:8]` `X_MAX_LIM`；`[21:16]` `Y_MIN_LIM`（奇数组）；`[29:24]` `Y_MAX_LIM` |
| `SRC_RSRC_GRP_23_RSRC_TYPE` | `0x0504` | `0x20` | 同上，配置源资源组 2 与 3 |
| `SRC_RSRC_GRP_45_RSRC_TYPE` | `0x0508` | `0x20` | 同上，配置源资源组 4 与 5 |
| `SRC_RSRC_GRP_67_RSRC_TYPE` | `0x050C` | `0x20` | 同上，配置源资源组 6 与 7 |
| `DST_RSRC_GRP_01_RSRC_TYPE` | `0x0600` | `0x20` | 按目标资源类型 `t=0..2` 步进 `0x20`，位域同上（配置目标组 0 与 1） |
| `DST_RSRC_GRP_23_RSRC_TYPE` | `0x0604` | `0x20` | 同上，配置目标组 2 与 3 |
| `DST_RSRC_GRP_45_RSRC_TYPE` | `0x0608` | `0x20` | 同上，配置目标组 4 与 5 |
| `DST_RSRC_GRP_67_RSRC_TYPE` | `0x060C` | `0x20` | 同上，配置目标组 6 与 7 |
| `AGGR_FORCE_CLOSE` | `0x06B0` | `0x04` | 第 `n = ep_id / 32` 组强制关闭聚合位图（写 `1 << (ep_id % 32)`） |

#### B. 端点配置寄存器（相对 `ipa-reg`，每端点步长 `0x80`，`n = endpoint_id`）

| 寄存器名 | 基址偏移 | 步长 | 位域定义 (`[hi:lo]` 或 `bit`) |
| :--- | :--- | :--- | :--- |
| `ENDP_INIT_CFG` | `0x1008` | `0x80` | `b0` `FRAG_OFFLOAD_EN`；`[2:1]` `CS_OFFLOAD_EN`（`0`=NONE, `1`=UL/INLINE, `2`=DL）；`[6:3]` `CS_METADATA_HDR_OFFSET`（以 4B 为单位）；`b8` `CS_GEN_QMB_MASTER_SEL`；`b9` `PIPE_REPLICATE_EN` |
| `ENDP_INIT_NAT` | `0x100C` | `0x80` | `[1:0]` `NAT_EN`（`0`=BYPASS, `1`=SRC_NAT, `2`=DST_NAT） |
| `ENDP_INIT_HDR` | `0x1010` | `0x80` | `[5:0]` `HDR_LEN`（低 6 位）；`b6` `HDR_OFST_METADATA_VALID`；`[12:7]` `HDR_OFST_METADATA`；`[18:13]` `HDR_ADDITIONAL_CONST_LEN`；`b19` `HDR_OFST_PKT_SIZE_VALID`；`[25:20]` `HDR_OFST_PKT_SIZE`；`b27` `HDR_LEN_INC_DEAGG_HDR`；`[29:28]` `HDR_LEN_MSB`；`[31:30]` `HDR_OFST_METADATA_MSB` |
| `ENDP_INIT_HDR_EXT` | `0x1014` | `0x80` | `b0` `HDR_ENDIANNESS`（`1`=大端，QMAP 必置 `1`）；`b1` `HDR_TOTAL_LEN_OR_PAD_VALID`；`b2` `HDR_TOTAL_LEN_OR_PAD`（`0`=总长，`1`=pad 字节数）；`b3` `HDR_PAYLOAD_LEN_INC_PADDING`；`[9:4]` `HDR_TOTAL_LEN_OR_PAD_OFFSET`；`[13:10]` `HDR_PAD_TO_ALIGNMENT`（`ilog2(align)`，如 4B 对齐填 `2`）；`[17:16]` `HDR_TOTAL_LEN_OR_PAD_OFFSET_MSB`；`[19:18]` `HDR_OFST_PKT_SIZE_MSB`；`[21:20]` `HDR_ADDITIONAL_CONST_LEN_MSB`；`b22` `HDR_BYTES_TO_REMOVE_VALID`；`[31:24]` `HDR_BYTES_TO_REMOVE` |
| `ENDP_INIT_HDR_METADATA_MASK` | `0x1018` | `0x80` | `[31:0]` 从包头提取 metadata 的 32-bit 掩码（QMAP TX 典型为 `0x00FF0000` 提取 `mux_id` 字节） |
| `ENDP_INIT_MODE` | `0x1020` | `0x80` | `[2:0]` `ENDP_MODE`（`0`=BASIC, `1`=HDLC_FRAMING, `2`=HDLC_DEFRAMING, `3`=DMA）；`b3` `DCPH_ENABLE`；`[11:4]` `DEST_PIPE_INDEX`（8-bit 目标端点 ID）；`[27:12]` `BYTE_THRESHOLD`；`b29` `PAD_EN`；`b30` `DRBIP_ACL_ENABLE` |
| `ENDP_INIT_AGGR` | `0x1024` | `0x80` | `[1:0]` `AGGR_EN`（`0`=BYPASS, `1`=AGGR, `2`=DEAGGR）；`[4:2]` `AGGR_TYPE`（`0`=MBIM16, `1`=HDLC, `2`=TLP, `3`=RNDIS, `4`=GENERIC, `5`=COALESCE, `6`=QCMAP）；`[10:5]` `BYTE_LIMIT`（单位 KiB）；`[16:12]` `TIME_LIMIT`（按 `AGGR_GRAN_SEL` 计数）；`[22:17]` `PKT_LIMIT`；`b23` `SW_EOF_ACTIVE`；`b24` `FORCE_CLOSE`；`b26` `HARD_BYTE_LIMIT_EN`；`b27` `AGGR_GRAN_SEL`（`0`=100us, `1`=1ms）；`b28` `AGGR_COAL_L2` |
| `ENDP_INIT_HOL_BLOCK_EN` | `0x102C` | `0x80` | `b0` `HOL_BLOCK_EN`（仅 RX 端可配置；开启后丢弃超期队头阻塞包防止 Modem 侧死锁） |
| `ENDP_INIT_HOL_BLOCK_TIMER` | `0x1030` | `0x80` | `[4:0]` `TIMER_LIMIT`；`[9:8]` `TIMER_GRAN_SEL`（对应 `PULSE_GRAN_0..3`，`0` 限值即立即丢弃） |
| `ENDP_INIT_DEAGGR` | `0x1034` | `0x80` | `[5:0]` `DEAGGR_HDR_LEN`；`b6` `SYSPIPE_ERR_DETECTION`；`b7` `PACKET_OFFSET_VALID`；`[13:8]` `PACKET_OFFSET_LOCATION`；`b14` `IGNORE_MIN_PKT_ERR`；`[31:16]` `MAX_PACKET_LEN` |
| `ENDP_INIT_RSRC_GRP` | `0x1038` | `0x80` | `[2:0]` `ENDP_RSRC_GRP`（源组或目标组编号 `0..7`） |
| `ENDP_INIT_SEQ` | `0x103C` | `0x80` | `[7:0]` `SEQ_TYPE`（`0x00`=DMA, `0x02`=1_PASS, `0x04`=2_PASS_SKIP_LAST_UC, `0x06`=1_PASS_SKIP_LAST_UC, `0x0a`=2_PASS, `0x0c`=3_PASS_SKIP_LAST_UC, `0x11`=DECIPHER） |
| `ENDP_STATUS` | `0x1040` | `0x80` | `b0` `STATUS_EN`；`[8:1]` `STATUS_ENDP`（8-bit 状态投递目标端点）；`b9` `STATUS_PKT_SUPPRESS` |
| `ENDP_FILTER_CACHE_CFG` | `0x105C` | `0x80` | `b0` `SRC_ID`；`b1` `SRC_IP`；`b2` `DST_IP`；`b3` `SRC_PORT`；`b4` `DST_PORT`；`b5` `PROTOCOL`；`b6` `METADATA`（全 0 关闭缓存） |
| `ENDP_ROUTER_CACHE_CFG` | `0x1060` | `0x80` | 同上（`b0..b6`） |

#### C. AP 执行环境中断寄存器（`0xC000 + 0x1000 * EE`，AP `EE = 0`）

| 寄存器名 | 偏移 (`EE=0`) | 步长 | 说明 |
| :--- | :--- | :--- | :--- |
| `IPA_IRQ_STTS` | `0xC008` | — | 当前挂起 IPA 中断位图（32-bit，位定义见下表） |
| `IPA_IRQ_EN` | `0xC00C` | — | IPA 中断使能位图 |
| `IPA_IRQ_CLR` | `0xC010` | — | 写 1 清除对应挂起中断位 |
| `IPA_IRQ_UC` | `0xC01C` | — | `b0` `UC_INTR`（AP 写 `1` 敲响 IPA uC 门铃通知有新命令） |
| `IRQ_SUSPEND_INFO` | `0xC030` | `0x04` | 第 `n = ep_id / 32` 组挂起端点状态位图 |
| `IRQ_SUSPEND_EN` | `0xC050` | `0x04` | 第 `n` 组端点挂起中断使能位图 |
| `IRQ_SUSPEND_CLR` | `0xC070` | `0x04` | 第 `n` 组写 1 清除端点挂起中断 |

**IPA IRQ 位编号 (`IPA_IRQ_STTS` / `EN` / `CLR`)**：
- `bit 0`: `BAD_SNOC_ACCESS`
- `bit 1`: `EOT_COAL`
- `bit 2..5`: `UC_0`（uC 响应/就绪）、`UC_1`（uC 事件/错误）、`UC_2`、`UC_3`
- `bit 9`: `RX_ERR`；`bit 10`: `DEAGGR_ERR`；`bit 11`: `TX_ERR`；`bit 13`: `PROC_ERR`
- **`bit 14`: `TX_SUSPEND`**（挂起端点有数据待发，需读 `IRQ_SUSPEND_INFO` 定位端点）
- `bit 15`: `TX_HOLB_DROP`；`bit 16`: `BAM_GSI_IDLE`
- `bit 21`: `UCP`；`bit 23`: `GSI_EE`；`bit 25`: `GSI_UC`
- `bit 30`: `ERROR_NON_FATAL`；`bit 31`: `ERROR_FATAL`

---

### 2.2 GSI v5.0 / v5.5 寄存器表（相对 `gsi = 0x03E04000`）

> **EE 步长警告**：GSI v5.0/v5.5 通道/事件/全局寄存器 EE 步长为 **`0x12000`**（Inter-EE 中断掩码步长为 `0x1000`）。由于 AP 固定为 `GSI_EE_AP = 0`，下表直接给出 `EE = 0` 精确偏移。

| 寄存器名 | 偏移 (`EE=0`) | 步长 | 位域定义 (`[hi:lo]` 或 `bit`) |
| :--- | :--- | :--- | :--- |
| `INTER_EE_SRC_CH_IRQ_MSK` | `0x0C01C` | — | 跨 EE 通道中断掩码（`0x0C01C + 0x1000 * EE`） |
| `INTER_EE_SRC_EV_CH_IRQ_MSK` | `0x0C028` | — | 跨 EE 事件环中断掩码（`0x0C028 + 0x1000 * EE`） |
| `CH_C_CNTXT_0` | `0x14000` | `0x80` | `[6:0]` `CHTYPE_PROTOCOL`（`2`=GPI）；`b7` `CHTYPE_DIR`（`0`=RX←IPA, `1`=TX→IPA）；`[11:8]` `CH_EE`；`[19:12]` `CHID`；`[23:20]` `CHSTATE`（只读态）；`[31:24]` `ELEMENT_SIZE`（固定 `16` = `0x10`） |
| `CH_C_CNTXT_1` | `0x14004` | `0x80` | `[23:0]` `CH_R_LENGTH`（环字节总长 = `tre_count * 16`，须为 2 的幂）；**`[31:24]` `CH_ERINDEX`（绑定的 Event Ring 索引，v5.0+ 从 CNTXT_0 迁至此！）** |
| `CH_C_CNTXT_2` | `0x14008` | `0x80` | `[31:0]` 通道 TRE 环 DMA 基址（IOVA）低 32 位 |
| `CH_C_CNTXT_3` | `0x1400C` | `0x80` | `[31:0]` 通道 TRE 环 DMA 基址（IOVA）高 32 位 |
| `CH_C_QOS` | `0x14048` | `0x80` | `[3:0]` `WRR_WEIGHT`（典型 `1`）；`b8` `MAX_PREFETCH`；`b9` `USE_DB_ENG`；`[13:10]` `PREFETCH_MODE`（`0`=USE_PREFETCH_BUFS, `1`=ESCAPE_BUF_ONLY, `2`=SMART_PREFETCH, `3`=FREE_PREFETCH）；`[23:16]` `EMPTY_LVL_THRSHOLD`；`b24` `DB_IN_BYTES`；`b25` `LOW_LATENCY_EN` |
| `CH_C_SCRATCH_0..3` | `0x1404C..58` | `0x80` | 通道固件私有字（`SCRATCH_0` 在 GPI/IPA 模式下按端点协议配置；IPA 标准通道通常写 `0` 或按 `tlv_count` 留空由 GSI FW 管理；具体见第 6.3 节） |
| `EV_CH_E_CNTXT_0` | `0x1C000` | `0x80` | `[6:0]` `EV_CHTYPE`（`2`=GPI）；`b7` `EV_INTYPE`（`1`=IRQ, `0`=MSI）；`[15:8]` `EV_EVCHID`；`[19:16]` `EV_EE`；`[23:20]` `EV_CHSTATE`；`[31:24]` `EV_ELEMENT_SIZE`（固定 `16` = `0x10`） |
| `EV_CH_E_CNTXT_1` | `0x1C004` | `0x80` | `[23:0]` `R_LENGTH`（事件环字节总长 = `event_count * 16`） |
| `EV_CH_E_CNTXT_2` | `0x1C008` | `0x80` | `[31:0]` 事件环 DMA 基址（IOVA）低 32 位 |
| `EV_CH_E_CNTXT_3` | `0x1C00C` | `0x80` | `[31:0]` 事件环 DMA 基址（IOVA）高 32 位 |
| `EV_CH_E_CNTXT_4` | `0x1C010` | `0x80` | 读指针/保留（初始化写 `0`） |
| `EV_CH_E_CNTXT_8` | `0x1C020` | `0x80` | `[15:0]` `EV_MODT`（中断聚合时间，32 kHz 周期，`32` = 1 ms）；`[23:16]` `EV_MODC`（中断聚合包数阈值）；`[31:24]` `EV_MOD_CNT`（重置为 `0`） |
| `EV_CH_E_CNTXT_9..13` | `0x1C024..34` | `0x80` | MSI 地址/数据/计数上下文（IRQ 模式下均写 `0`） |
| `EV_CH_E_SCRATCH_0..1` | `0x1C048..4C` | `0x80` | 事件环固件私有字（初始化写 `0`） |
| `CH_C_DOORBELL_0` | `0x24000` | `0x08` | 写入通道 TRE 环最新写指针（IOVA 低 32 位，字节粒度回绕）触发硬件拉取 |
| `EV_CH_E_DOORBELL_0` | `0x24800` | `0x08` | 写入事件环已消费位置（IOVA 低 32 位，推进硬件可写上限） |
| `GSI_STATUS` | `0x25000` | — | `b0` `ENABLED`（GSI FW 初始化完成置 `1`） |
| `CH_CMD` | `0x25008` | — | `[7:0]` `CH_CHID`；`[31:24]` `CH_OPCODE`（`0x0`=ALLOCATE, `0x1`=START, `0x2`=STOP, `0x9`=RESET, `0xa`=DE_ALLOC, `0xb`=DB_STOP） |
| `EV_CH_CMD` | `0x25010` | — | `[7:0]` `EV_CHID`；`[31:24]` `EV_OPCODE`（`0x0`=ALLOCATE, `0x9`=RESET, `0xa`=DE_ALLOC） |
| `GENERIC_CMD` | `0x25018` | — | `[4:0]` `GENERIC_OPCODE`（`1`=HALT_CHANNEL, `2`=ALLOCATE_CHANNEL, `3`=ENABLE_FLOW_CONTROL, `4`=DISABLE_FLOW_CONTROL, `5`=QUERY_FLOW_CONTROL）；`[12:5]` `GENERIC_CHID`；`[16:13]` `GENERIC_EE`；`[31:24]` `GENERIC_PARAMS` |
| `HW_PARAM_2` | `0x25040` | — | `[7:0]` `NUM_CH_PER_EE`；`[12:8]` `IRAM_SIZE`；`b13` `CH_PEND_TRANSLATE`；`b14` `CH_FULL_LOGIC`；`b15` `USE_SDMA`；`[18:16]` `SDMA_N_INT`；`[26:19]` `SDMA_MAX_BURST`；`[29:27]` `SDMA_N_IOVEC`；`b30` `USE_RD_WR_ENG`；`b31` `USE_INTER_EE` |
| `HW_PARAM_4` | `0x25050` | — | **`[7:0]` `EV_PER_EE`（v5.0+ 事件环上限在此读！）**；`[15:8]` `IRAM_PROTOCOL_COUNT` |
| `CNTXT_TYPE_IRQ` / `MSK` | `0x25080` / `88` | — | 顶层中断类型位图：`b0` `CH_CTRL`；`b1` `EV_CTRL`；`b2` `GLOB_EE`；`b3` `IEOB`；`b4` `INTER_EE_CH_CTRL`；`b5` `INTER_EE_EV_CTRL`；`b6` `GENERAL` |
| `CNTXT_SRC_CH_IRQ` / `MSK` / `CLR` | `0x25090` / `94` / `98` | — | 按通道号 `bit ch_id` 的通道命令完成/状态变化中断 |
| `CNTXT_SRC_EV_CH_IRQ` / `MSK` / `CLR` | `0x2509C` / `A0` / `A4` | — | 按事件环号 `bit ev_id` 的事件环命令完成中断 |
| `CNTXT_SRC_IEOB_IRQ` / `MSK` / `CLR` | `0x250A8` / `AC` / `B0` | — | 按事件环号 `bit ev_id` 的传输事件完成中断（数据面热路径中断！） |
| `CNTXT_GLOB_IRQ_STTS` / `EN` / `CLR` | `0x25200` / `04` / `08` | — | `b0` `ERROR_INT`；`b1` `GP_INT1`（`GENERIC_CMD` 完成）；`b2` `GP_INT2`；`b3` `GP_INT3` |
| `CNTXT_GSI_IRQ_STTS` / `EN` / `CLR` | `0x2520C` / `10` / `14` | — | `b0` `BREAK_POINT`；`b1` `BUS_ERROR`；`b2` `CMD_FIFO_OVRFLOW`；`b3` `MCS_STACK_OVRFLOW` |
| `CNTXT_INTSET` | `0x25220` | — | `b0` `INTYPE`（写 `1` 选择标准 GIC IRQ 中断线，而非 MSI） |
| `ERROR_LOG` / `CLR` | `0x25240` / `44` | — | `[3:0]` `ARG3`；`[7:4]` `ARG2`；`[11:8]` `ARG1`；`[15:12]` `ERR_CODE`；`[23:19]` `ERR_VIRT_IDX`；`[27:24]` `ERR_TYPE`（`1`=GLOB, `2`=CHAN, `3`=EVT）；`[31:28]` `ERR_EE` |
| `CNTXT_SCRATCH_0` | `0x25400` | — | `[2:0]` `INTER_EE_RESULT`；`[7:5]` `GENERIC_EE_RESULT`（`0`=失败/重试，`1`=成功） |

---

## 3. 端点/通道映射、资源组限额与片内 SRAM 布局

### 3.1 IPA v5.5 端点与 GSI 通道映射表

蜂窝数据面核心使用 **7 个端点**（AP 侧 4 个由 AP 初始化并运行，Modem 侧 3 个由 MPSS 自行配置；Modem 侧过滤支持位需纳入 AP 初始化的过滤表位图）：

| 逻辑端点 | EE | GSI Ch ID | IPA EP ID | 方向 | TRE 数 | EV 数 | TLV 数 | 资源组 | 关键配置参数 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`AP_COMMAND_TX`** | AP (0) | **`12`** | **`14`** | TX (→IPA) | 256 | 256 | 20 | `SRC_UL (0)` | `mode = DMA (3)`，目标端点 `AP_LAN_RX (16)`，`seq = IPA_SEQ_DMA (0x00)`；专发立即命令 |
| **`AP_LAN_RX`** | AP (0) | **`13`** | **`16`** | RX (←IPA) | 256 | 256 | 9 | `DST_UL (0)` | 默认异常/状态收包口；`aggr = ENABLE`，`buf = 8192 B`，`time_limit = 500 us`，`pad_align = 4 B (2)`，`status_enable = true` |
| **`AP_MODEM_TX`** | AP (0) | **`11`** | **`2`** | TX (→IPA) | 512 | 512 | 25 | `SRC_UL (0)` | **WAN 上行数据口**；`filter_support = true`，`qmap = true`，`checksum = UL (1)`，`status_enable = true`（`status_endp = MODEM_AP_RX (21)`），`seq = 2_PASS_SKIP_LAST_UC (0x04)` |
| **`AP_MODEM_RX`** | AP (0) | **`1`** | **`23`** | RX (←IPA) | 256 | 256 | 9 | `DST_DL (1)` | **WAN 下行数据口**；`qmap = true`，`checksum = DL (2)`，`aggr = ENABLE (QCMAP)`，`buf = 8192 B`（可选 16/32 KiB），`time_limit = 500 us`，`aggr_close_eof = true` |
| **`MODEM_AP_TX`** | MODEM (3) | **`0`** | **`12`** | TX (→IPA) | — | — | — | Modem 管 | Modem 下行进入 IPA；`filter_support = true` |
| **`MODEM_AP_RX`** | MODEM (3) | **`7`** | **`21`** | RX (←IPA) | — | — | — | Modem 管 | IPA 上行送往 Modem |
| **`MODEM_DL_NLO_TX`** | MODEM (3) | **`2`** | **`15`** | TX (→IPA) | — | — | — | Modem 管 | Modem NLO 下行进入 IPA；`filter_support = true` |

> **关键硬件常量**：
> - `modem_route_count = 11`（QMI `INIT_MODEM_DRIVER_REQ` 报告给 MPSS 的 Modem 专用路由表项数）。
> - 参与过滤表位图（`filtered` bitmask）的源端点：`bit 2 (AP_MODEM_TX)`、`bit 12 (MODEM_AP_TX)`、`bit 15 (MODEM_DL_NLO_TX)` → 位图 `0x00009004`（若 AP 还开启其它过滤端点则一并置位）。
> - **QSB 读写并发限制**：`GEN_QMB_0 (DDR)`：`max_writes = 0`（无限制）、`max_reads = 12`、`max_reads_beats = 0`；`GEN_QMB_1 (PCIe)`：`max_writes = 0`、`max_reads = 8`、`max_reads_beats = 0`。即写 `QSB_MAX_WRITES (0x0070) = 0x00000000`，`QSB_MAX_READS (0x0074) = 0x0000008C`。

### 3.2 IPA v5.5 资源组限额矩阵

**源资源组编号**：`0 = SRC_UL`，`1 = SRC_DL`，`2..3 = UNUSED`，`4 = SRC_URLLC`，`5 = SRC_U_RX_QC`（共 6 组有效，组 6/7 写 0）。  
**目标资源组编号**：`0 = DST_UL`，`1 = DST_DL`，`2..4 = UNUSED`，`5 = DST_UC`，`6 = DST_DRB_IP`（共 7 组有效，组 7 写 0）。

| 源资源类型 (`t`, 步长 `0x20`) | 组 0 (`SRC_UL`) `[min, max]` | 组 1 (`SRC_DL`) `[min, max]` | 组 4 (`SRC_URLLC`) `[min, max]` | 组 5 (`SRC_U_RX_QC`) `[min, max]` | 其余未用组 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `t=0`: `PKT_CONTEXTS` | `[3, 9]` | `[4, 10]` | `[1, 63]` | `[0, 63]` | `[0, 0]` |
| `t=1`: `DESCRIPTOR_LISTS` | `[9, 9]` | `[12, 12]` | `[10, 10]` | `[0, 0]` | `[0, 0]` |
| `t=2`: `DESCRIPTOR_BUFF` | `[9, 9]` | `[24, 24]` | `[20, 20]` | `[0, 0]` | `[0, 0]` |
| `t=3`: `HPS_DMARS` | `[0, 63]` | `[0, 63]` | `[1, 63]` | `[0, 63]` | `[0, 0]` |
| `t=4`: `ACK_ENTRIES` | `[22, 22]` | `[16, 16]` | `[16, 16]` | `[0, 0]` | `[0, 0]` |

| 目标资源类型 (`t`, 步长 `0x20`) | 组 0 (`DST_UL`) `[min, max]` | 组 1 (`DST_DL`) `[min, max]` | 组 6 (`DST_DRB_IP`) `[min, max]` | 其余未用组 (`2..5, 7`) |
| :--- | :---: | :---: | :---: | :---: |
| `t=0`: `DATA_SECTORS` | `[6, 6]` | `[5, 5]` | `[39, 39]` | `[0, 0]` |
| `t=1`: `DPS_DMARS` | `[0, 3]` | `[0, 3]` | `[0, 0]` | `[0, 0]` |
| `t=2`: `ULSO_SEGMENTS` | `[0, 63]` | `[0, 63]` | `[0, 0]` | `[0, 0]` |

### 3.3 IPA v5.5 片内共享 SRAM 分区表（`ipa-shared @ 0x03F50000`）

下表偏移量均相对于 `SHARED_MEM_SIZE.MEM_BADDR * 8`（硬件基址偏移，常规为 `0`，映射到 `0x03F50000 + baddr + offset`）。凡标注 `canary = 2` 的区域，须在区域起始前紧邻的 8 字节（2 个 32-bit 字）写入金丝雀魔数 `0xDEADBEEF`（由硬件或固件用于越界检测）：

| 区域 ID | 相对偏移 | 大小 (Bytes) | 前置 Canary (u32 数) | 用途与 QMI 上报归属 |
| :--- | :---: | :---: | :---: | :--- |
| `UC_EVENT_RING` | `0x0000` | `0x1000` | 0 | IPA uC 内部事件环 |
| `UC_SHARED` | `0x1000` | `0x0080` | 0 | AP ↔ uC 共享命令/响应/事件通信结构（见 4.3 节） |
| `UC_INFO` | `0x1080` | `0x0200` | 0 | uC 调试/版本信息区 |
| `V4_FILTER_HASHED` | `0x1288` | `0x0078` | 2 (`0x1280`) | IPv4 Hash 过滤表指针头 → QMI TLV `0x1d` |
| `V4_FILTER` | `0x1308` | `0x0078` | 2 (`0x1300`) | IPv4 非 Hash 过滤表指针头 → QMI TLV `0x14` |
| `V6_FILTER_HASHED` | `0x1388` | `0x0078` | 2 (`0x1380`) | IPv6 Hash 过滤表指针头 → QMI TLV `0x1e` |
| `V6_FILTER` | `0x1408` | `0x0078` | 2 (`0x1400`) | IPv6 非 Hash 过滤表指针头 → QMI TLV `0x15` |
| `V4_ROUTE_HASHED` | `0x1488` | `0x0098` | 2 (`0x1480`) | IPv4 Hash 路由表指针头（共 19 项，前 11 项归 Modem）→ QMI TLV `0x1b` |
| `V4_ROUTE` | `0x1528` | `0x0098` | 2 (`0x1520`) | IPv4 非 Hash 路由表指针头 → QMI TLV `0x12` |
| `V6_ROUTE_HASHED` | `0x15C8` | `0x0098` | 2 (`0x15C0`) | IPv6 Hash 路由表指针头 → QMI TLV `0x1c` |
| `V6_ROUTE` | `0x1668` | `0x0098` | 2 (`0x1660`) | IPv6 非 Hash 路由表指针头 → QMI TLV `0x13` |
| `MODEM_HEADER` | `0x1708` | `0x0240` | 2 (`0x1700`) | Modem 头部插入表 → QMI TLV `0x11` (`start..end`) |
| `AP_HEADER` | `0x1948` | `0x01E0` | 0 | AP 头部插入表（紧邻 `MODEM_HEADER`，初始化用 `HDR_INIT_LOCAL` 合并覆盖） |
| `MODEM_PROC_CTX` | `0x1B40` | `0x0B20` | 2 (`0x1B38`) | Modem 包处理上下文 → QMI TLV `0x19`；基址写入 `LOCAL_PKT_PROC_CNTXT (0x0478)` |
| `AP_PROC_CTX` | `0x2660` | `0x0200` | 0 | AP 包处理上下文 |
| `STATS_QUOTA_MODEM` | `0x2868` | `0x0060` | 2 (`0x2860`) | Modem 硬件配额统计 → QMI TLV `0x1f`/`0x20` |
| `STATS_QUOTA_AP` | `0x28C8` | `0x0048` | 0 | AP 硬件配额统计 |
| `STATS_TETHERING` | `0x2910` | `0x03C0` | 0 | 共享热点统计（v5.5 有效；注意与下文 `AP_V4_FILTER` 重叠时仅零化非重叠区或按需求启用，实机以不越界 `AP_V4_FILTER` 为准） |
| `AP_V4_FILTER` | `0x29B8` | `0x0188` | 2 (`0x29B0`) | IPA v5.0+ 新增：AP 侧专用 IPv4 过滤区 |
| `AP_V6_FILTER` | `0x2B40` | `0x0228` | 0 | IPA v5.0+ 新增：AP 侧专用 IPv6 过滤区 |
| `STATS_FILTER_ROUTE` | `0x2CD0` | `0x0BA0` | 2 (`0x2CC8`) | 过滤/路由命中统计 |
| `STATS_DROP` | `0x3870` | `0x0020` | 0 | 丢包统计 → QMI TLV `0x21`/`0x22` |
| `MODEM` | `0x3898` | `0x0D48` | 2 (`0x3890`) | Modem 私有 SRAM 工作区 → QMI TLV `0x16` (`start`, `size`) |
| `NAT_TABLE` | `0x45E0` | `0x0900` | 0 | 硬件 NAT 表 |
| `PDN_CONFIG` | `0x4EE8` | `0x0100` | 2 (`0x4EE0`) | PDN 配置表（末端 `0x4FE8 <= 0x5000`） |

> **关键核查点**：`STATS_TETHERING (0x2910 + 0x03C0 = 0x2CD0)` 覆盖了 `AP_V4_FILTER (0x29B8)` 和 `AP_V6_FILTER (0x2B40)` 的地址范围——上电清零 SRAM 时，须按有序先清零整个数据区（跳过 uC 区 `0x0000..0x127F`），再按表写入所有 canary (`0xDEADBEEF`)，防止后写覆盖先写的 canary！

---

## 4. 硬件描述符、立即命令与 uC 共享协议

### 4.1 GSI TRE（16 字节）与 Event Ring 元素（16 字节）

#### A. Transfer Ring Element (TRE, 16 Bytes, Little-Endian)

| 字节偏移 | 类型 | 字段名 | 位域与语义 |
| :---: | :---: | :--- | :--- |
| `+0x00` | `uint64_t` | `addr` | 数据缓冲或立即命令负载的 64-bit IOVA（经 SMMU SID `0x4a0` 转换） |
| `+0x08` | `uint16_t` | `len_opcode` | 当 `TYPE = 0x2 (XFER)` 时为传输字节长度；当 `TYPE = 0x3 (IMMD_CMD)` 时低 8 位为 `ipa_cmd_opcode`，高 8 位为命令选项（如 `REGISTER_WRITE` / `DMA_SHARED_MEM` 的 `b8 = SKIP_CLEAR`、`[10:9] = CLEAR_OPTION`） |
| `+0x0A` | `uint16_t` | `reserved` | 填 `0` |
| `+0x0C` | `uint32_t` | `flags` | `b0` `CHAIN`（与下一条 TRE 组成同一事务）；`b9` `IEOT`（传输结束触发中断）；`b10` `BEI`（块事件中断抑制）；`[23:16]` `TYPE`（**`0x2` = `GSI_RE_XFER`** 数据收发，**`0x3` = `GSI_RE_IMMD_CMD`** IPA 立即命令） |

#### B. Event Ring Element (16 Bytes, Little-Endian)

| 字节偏移 | 类型 | 字段名 | 语义 |
| :---: | :---: | :--- | :--- |
| `+0x00` | `uint64_t` | `xfer_ptr` | 已完成 TRE 的环内 IOVA 指针（据此推算完成到第几个 TRE） |
| `+0x08` | `uint16_t` | `len` | 实际完成传输字节数（RX 方向即收到的聚合/单包实际有效长度！） |
| `+0x0A` | `uint8_t` | `reserved1` | 保留 |
| `+0x0B` | `uint8_t` | `code` | 完成状态码（`0x1` = `EOT` 传输完成，`0x2` = `OVERFLOW`，`0x4` = `EOB` 块结束，`0x10` = `DB_MODE`） |
| `+0x0C` | `uint16_t` | `reserved2` | 保留 |
| `+0x0E` | `uint8_t` | `type` | 事件类型（`0x0` = 传输完成事件） |
| `+0x0F` | `uint8_t` | `chid` | 产生该事件的 GSI 通道 ID |

### 4.2 IPA 立即命令（经 `AP_COMMAND_TX` GSI Ch `12` / EP `14` 发送）

所有立即命令以 `TRE.TYPE = 0x3 (GSI_RE_IMMD_CMD)`、`TRE.addr = payload_iova` 发送；除另有说明外，命令结构位于 AP DMA 内存并由硬件通过 SMMU 读取。

| 操作码 (`opcode`) | 命令名 | 负载结构体（小端）与位域 |
| :---: | :--- | :--- |
| `0x03` | `IP_V4_FILTER_INIT` | `u64 hash_rules_addr`（零规则表 IOVA）；`u64 flags`（`[11:0]` hash 表字节大小，`[27:12]` hash 表 SRAM 偏移，`[39:28]` nhash 表大小，`[55:40]` nhash 表 SRAM 偏移）；`u64 nhash_rules_addr`（共 24B） |
| `0x04` | `IP_V6_FILTER_INIT` | 同 `0x03`（24B） |
| `0x07` | `IP_V4_ROUTING_INIT` | 同 `0x03`（24B） |
| `0x08` | `IP_V6_ROUTING_INIT` | 同 `0x03`（24B） |
| `0x09` | `HDR_INIT_LOCAL` | `u64 hdr_table_addr`（源零缓冲 IOVA）；`u32 flags`（`[11:0]` 字节大小，`[27:12]` SRAM 目标偏移）；`u32 reserved`（16B） |
| `0x0C` | `REGISTER_WRITE` | `u16 flags`（`[14:11]` 高位偏移，`b15` `SKIP_CLEAR`）；`u16 offset`（低 16 位寄存器偏移）；`u32 value`；`u32 value_mask`；`u32 clear_options`（v4.0+ 保留写 0，流水线清空选项放在 TRE `len_opcode` 的 `b8` 与 `[10:9]`：`0`=HPS, `1`=SRC_GRP, `2`=FULL）（16B） |
| `0x10` | `IP_PACKET_INIT` | `u8 dest_endpoint`（低位目标端点）；`u8 reserved[7]`（8B） |
| `0x13` | `DMA_SHARED_MEM` | `u16 clear_after_read`（`b15` 读后清零）；`u16 size`（字节数）；`u16 local_addr`（SRAM 偏移）；`u16 flags`（`b0` 方向：`0`=DMA→SRAM 写入，`1`=SRAM→DMA 读出）；`u64 system_addr`（系统内存 IOVA）（16B） |
| `0x14` | `IP_PACKET_TAG_STATUS` | `u64 tag`（`[63:16]` 48-bit 软件标签，随状态包返回用于流水线同步）（8B） |

### 4.3 IPA uC 共享内存区（`UC_SHARED` @ `ipa-shared + 0x1000`, 128 B）

| 字节偏移 | 类型 | 字段 | 编码定义 |
| :---: | :---: | :--- | :--- |
| `+0x00` | `uint8_t` | `command` | AP 写命令码后写 `IPA_IRQ_UC (0xC01C) = 1`：`0`=NO_OP, `1`=UPDATE_FLAGS, `3`=DEBUG_GET_INFO, `5`=CLK_GATE, `6`=CLK_UNGATE, `7`=MEMCPY, `8`=RESET_PIPE, `9`=REG_WRITE, `10`=GSI_CH_EMPTY |
| `+0x04` | `uint32_t` | `command_param` | 命令参数低 32 位 |
| `+0x08` | `uint32_t` | `command_param_hi` | 命令参数高 32 位 |
| `+0x0C` | `uint8_t` | `response` | uC 响应（经 `IPA_IRQ_UC_0` bit 2 通知）：`0`=NO_OP, **`1`=`INIT_COMPLETED`**（冷启就绪！）, `2`=`CMD_COMPLETED`, `3`=`DEBUG_GET_INFO` |
| `+0x10` | `uint32_t` | `response_param` | 响应参数 |
| `+0x14` | `uint8_t` | `event` | uC 异步事件（经 `IPA_IRQ_UC_1` bit 3 通知）：`0`=NO_OP, `1`=`ERROR`（致命错误，打印 `event_param` 与 `first_error_address`）, `2`=`LOG_INFO` |
| `+0x18` | `uint32_t` | `event_param` | 事件参数 |
| `+0x1C` | `uint32_t` | `first_error_address` | uC 首次异常地址 |
| `+0x20` | `uint8_t` | `hw_state` | uC 硬件状态字 |
| `+0x21` | `uint8_t` | `warning_counter` | 告警计数 |
| `+0x24` | `uint16_t` | `interface_version` | uC 协议版本号 |

### 4.4 IPA v5.0 / v5.5 状态包格式（32 字节 = 8 × `uint32_t`，`AP_LAN_RX` 接收）

当 `AP_LAN_RX` 收到带 `STATUS` 前缀的异常/控制包时，紧邻数据包前有 32 字节 `ipa_status` 结构（**v5.0+ 字段位置与 v4.2 不同**）：

| 字索引 | 位域 | 字段名 | 说明 |
| :---: | :---: | :--- | :--- |
| `word[0]` | `[7:0]` / `[15:8]` / `[31:16]` | `OPCODE` / `EXCEPTION` / `MASK` | `OPCODE`: `1`=PACKET, `2`=NEW_FRAG_RULE, `4`=DROPPED_PACKET；`EXCEPTION`: `0`=NONE, `0x05`=DEAGGR, `0x10`=IPTYPE, `0x20`=PACKET_LEN, `0x21`=PACKET_THRESH, `0x40`=FRAG_RULE_MISS, `0x41`=SW_FILT |
| `word[1]` | `[15:0]` | `LENGTH` | 紧随其后的载荷字节长度 |
| `word[1]` | **`[23:16]`** | **`SRC_ENDPOINT`** | **v5.0+ 扩为 8-bit**（v4.2 仅 `[20:16]`） |
| `word[1]` | **`b27` / `b28`** | **`ROUTER_LOCAL` / `ROUTER_HASH`** | **v5.0+ 从 `word[3]` 迁至此** |
| `word[2]` | `[31:0]` | `METADATA` | 提取自包头的 32-bit metadata |
| `word[3]` | `b0..b3`, `[13:4]` | `FILTER_LOCAL/HASH/GLOBAL/RETAIN`, `FILTER_RULE_INDEX` | `0x3FF` 表示未命中 (`RULE_MISS`) |
| `word[3]` | **`[21:14]`**, `[31:22]` | **`ROUTER_TABLE`**, `ROUTER_RULE_INDEX` | **v5.0+ `ROUTER_TABLE` 扩为 8-bit**；`RULE_INDEX = 0x3FF` 表示未命中 |
| `word[4]` | `b0`, `[13:1]`, `[15:14]`, `[31:16]` | `NAT_HIT`, `NAT_INDEX`, `NAT_TYPE`, `TAG[15:0]` | Tag 低 16 位 |
| `word[5]` | `[15:0]`, `[31:16]` | `TAG[31:16]`, `TAG[47:32]` | Tag 高 32 位 |
| `word[6]` | `[7:0]`, `[31:8]` | `SEQUENCE`, `TIME_OF_DAY` | 序号与 Qtime 时间戳 |
| `word[7]` | `b0`, `[10:1]`, `b11`, `[15:12]` | `HEADER_LOCAL`, `HEADER_OFFSET`, `FRAG_HIT`, `FRAG_RULE_INDEX` | — |
| `word[7]` | **`[23:16]`** | **`DST_ENDPOINT`** | **v5.0+ 从 `word[1]` 迁至此（8-bit）** |
| `word[7]` | **`b31`** | **`UCP`** | **v5.0+ 从 `word[3]` 迁至此** |

---

## 5. IPA v5.5 相比 v5.0 / v4.2 的关键破坏性差异

现有社区参考（如 `UniXNU/QcomBaseband/ipa/`）基于 SC7180 **IPA v4.2**。在 SM8750 **IPA v5.5** 上移植时，以下 **10 处硬件变化**若未同步适配将直接导致初始化挂死、表错位或数据不通：

| # | 子系统 | IPA v4.2 (SC7180) | IPA v5.5 (SM8750 / NX789J) | 未适配后果 |
| :---: | :--- | :--- | :--- | :--- |
| 1 | **GSI 寄存器基址与 EE 步长** | EE 步长 `0x1000`，`CH_CNTXT_0` 在 `0x0000` | EE 步长 **`0x12000`**；`CH_CNTXT_0` 在 **`0x14000`**，`EV_CNTXT_0` 在 **`0x1C000`**，`DOORBELL` 在 **`0x24000`/`0x24800`**，全局/命令在 **`0x25000+`** | 读全 0 或同步外部中止 panic |
| 2 | **GSI `CH_ERINDEX` 所在寄存器** | 位于 `CH_C_CNTXT_0` | **迁至 `CH_C_CNTXT_1` bits `[31:24]`**；`CHTYPE_PROTOCOL` 连续占 `CH_C_CNTXT_0[6:0]` | 通道绑定到错误的 Event Ring 0，永远收不到完成事件 |
| 3 | **GSI 事件环容量查询** | 读 `HW_PARAM_2` 的 `NUM_EV_PER_EE` | **改为读 `HW_PARAM_4 (0x25050)` bits `[7:0]` (`EV_PER_EE`)** | 误判事件环数量为 0 或越界 |
| 4 | **最大端点数扩至 256** | 上限 32（5-bit 端点号，单个 32-bit 位图寄存器） | 上限 **256**（8-bit 端点号：`FLAVOR_0`、`ROUTE`、`ENDP_INIT_MODE`、`ENDP_STATUS`；`STATE_AGGR_ACTIVE`/`AGGR_FORCE_CLOSE`/`IRQ_SUSPEND_*` 变为步长 `0x04` 的数组寄存器） | 端点号截断、状态路由错乱 |
| 5 | **过滤表首字端点位图** | 存在全局规则槽占 bit 0，首 64-bit 字需写 **`filtered << 1`** | **v5.0+ 移除全局过滤规则槽**，首 64-bit 字直接写 **`filtered`**（**禁止左移 1 位**！） | 全部过滤规则偏移 1 个端点，Modem 下行/上行全丢 |
| 6 | **Filter/Router Cache 寄存器** | 合并为 `FILT_ROUT_HASH_FLUSH` 与 `ENDP_FILTER_ROUTER_HSH_CFG` | 拆分为统一 **`FILT_ROUT_CACHE_FLUSH (0x0404)`**（`b0` Router, `b4` Filter）及独立 **`ENDP_FILTER_CACHE_CFG (0x105C)`** / **`ENDP_ROUTER_CACHE_CFG (0x1060)`** | 写错偏移无效或触发非法访问 |
| 7 | **v5.5 独有 `QTIME_TIMESTAMP_CFG`** | 含 `DPL_TIMESTAMP_LSB` / `DPL_TIMESTAMP_SEL`（v5.0 仍有） | **v5.5 移除 DPL 位域**，仅配置 `TAG_TIMESTAMP_LSB [12:8] = 14` 与 `NAT_TIMESTAMP_LSB [20:16] = 24` | 写入保留位产生不可预期行为 |
| 8 | **定时器脉冲粒度寄存器** | 3 路 `PULSE_GRAN_0..2` (`100us / 1ms / 1ms`) | 4 路 **`PULSE_GRAN_0..3`**（`100us / 1ms / 10ms / 10ms`）；HOLB 定时器使用 10ms 粒度 (`PULSE_GRAN_2`) | HOLB/聚合超时换算差 10 倍 |
| 9 | **IPA Status 32B 描述符** | `DST_EP` 在 `w1[28:24]`，`ROUTER_LOCAL/HASH/UCP` 在 `w3` | `SRC_EP` 扩为 `w1[23:16]`；**`DST_EP` 迁至 `w7[23:16]`**；`ROUTER_LOCAL/HASH` 迁至 `w1[27:28]`；`UCP` 迁至 `w7[31]`；`ROUTER_TABLE` 扩为 `w3[21:14]` | 异常包/状态包解析错乱 |
| 10 | **NX789J 板级差异（相对通用 v5.5/SM8650）** | `ipa-irq=654`，`imem=0x14688000`，`smem=0xb000` | **`ipa-irq = GIC SPI 655 (0x28f)`**；**`imem = 0x14683000 (8 KiB)`**；**`q6-smem = 0xd800 (54 KiB)`** | 无中断响应或 SMMU 缺页异常 (`TF`) |

---

## 6. IPA v5.5 + GSI v5.5 初始化、运行态与关停状态机

### 6.1 冷启动初始化时序（严格有序）

```text
[Phase 0: 硬件供电、SMMU 与固件认证]
  0.1 申请 RPMh 投票（独立客户端 HAKIOS_RPMH_CLIENT_IPA）：
      - "IP0"（核心时钟 120 MHz 投票）
      - "CN0"（CNOC >= 76.8 MB/s）
      - "SH0" + "MC0"（LLCC/DDR >= 600 MB/s avg, 1900 MB/s peak）
  0.2 配置 apps-smmu@0x15000000（全程持 redwood_smmu_lock）：
      - 为 SID 0x4a0 (ipa_smmu_ap) 分配独立 Stage-1 CB（36-bit IOVA，池 [0x20000000, 0x40000000)），
        额外建立 1:1 映射：IMEM 0x14683000 -> 0x14683000 (0x2000 B, Device/NC)；
      - 为 SID 0x4a2 (ipa_smmu_uc) 分配或绑定 Stage-1 CB（IOVA 池 [0x20000000, 0x40000000)）。
  0.3 映射 MMIO：gsi (0x03E04000, 0xFC000)、ipa-reg (0x03F40000, 0x10000)、ipa-shared (0x03F50000, 0x5000)。
  0.4 经 TrustZone PAS 15 加载并认证 ipa_fws.mdt/.b00..b04 至 0x9B090000（span <= 0xA000）。
  0.5 轮询 GSI_STATUS (gsi+0x25000) bit 0 == 1（超时 50 ms）；读 HW_PARAM_2 / HW_PARAM_4 校验通道数与事件环数。

[Phase 1: IPA 全局硬件配置]
  1.1 读 FLAVOR_0 (0x0000) 校验 max_pipes/prod/cons；读 SHARED_MEM_SIZE (0x005C) 提取 mem_baddr 与 mem_size。
  1.2 屏蔽并清空全部 IPA/GSI 中断：
      - IPA_IRQ_EN = 0, IPA_IRQ_CLR = ~0, IRQ_SUSPEND_EN[n] = 0, IRQ_SUSPEND_CLR[n] = ~0
      - GSI CNTXT_TYPE_IRQ_MSK = 0, SRC_CH/EV/IEOB_MSK = 0, GLOB/GSI_IRQ_EN = 0, 写全 1 到各 *_CLR 与 ERROR_LOG_CLR
      - 注册 GIC SPI 655 (ipa-irq) 与 GIC SPI 432 (gsi-irq) 处理函数
  1.3 配置 IPA 核心参数：
      - COMP_CFG (0x0048)：启用动态/多主优化位（保留固件默认值并按需配置 GSI_SNOC_BYPASS_DIS=0 等）
      - CLKON_CFG (0x0050)：写 0（允许硬件动态时钟门控）
      - QSB_MAX_WRITES (0x0070) = 0x00000000；QSB_MAX_READS (0x0074) = 0x0000008C
      - ROUTE (0x0054)：设置默认路由管道为 AP_LAN_RX (16)（ROUTE_DEF_PIPE = 16，ROUTE_FRAG_DEF_PIPE = 16）
      - QTIME_TIMESTAMP_CFG (0x04AC) = (14 << 8) | (24 << 16)   /* v5.5 无 DPL 位 */
      - TIMERS_PULSE_GRAN_CFG (0x04B4) = (3 << 0) | (4 << 3) | (5 << 6) | (5 << 9)
      - TIMERS_XO_CLK_DIV_CFG (0x04B0) = (191 << 0) | BIT(31)
      - IPA_TX_CFG (0x0488) / IDLE_INDICATION_CFG (0x04A8)：配置合理去抖阈值
      - 写全 8 组 SRC_RSRC_GRP_* (0x0500..0x058C) 与 DST_RSRC_GRP_* (0x0600..0x064C) 资源组限额矩阵（见 3.2 节）

[Phase 2: GSI 初始化与命令/异常通道拉起]
  2.1 写 GSI CNTXT_INTSET (0x25220) = 1（启用 IRQ 模式）；
      打开 GLOB_IRQ_EN (ERROR_INT | GP_INT1)、GSI_IRQ_EN (全部 4 位)、
      CNTXT_TYPE_IRQ_MSK (CH_CTRL | EV_CTRL | GLOB_EE | IEOB | GENERAL)。
  2.2 按序为 AP 侧 4 条通道准备 DMA 环（物理连续、按环大小自然对齐、映射到 SID 0x4a0 IOVA）：
      a) 分配 Event Ring（先写 EV_CH_CMD = (ALLOCATE << 24) | ev_id，等 SRC_EV_CH_IRQ；
         写 EV_CH_E_CNTXT_0..3/4/8..13 与 SCRATCH_0..1；按初始位置敲 EV_CH_E_DOORBELL_0）
      b) 分配 Channel（先写 CH_CMD = (ALLOCATE << 24) | ch_id，等 SRC_CH_IRQ；
         写 CH_C_CNTXT_0（PROTO=2, DIR, EL_SIZE=16）、
         CH_C_CNTXT_1（R_LENGTH | (ev_id << 24)）、
         CH_C_CNTXT_2/3（ring_iova）、CH_C_QOS（WRR=1, PREFETCH_MODE）；
         注意：**必须先 ALLOCATE 再写 CNTXT_0..3**，否则 ALLOCATE 会清空上下文！）
  2.3 配置 AP_COMMAND_TX (EP 14) 与 AP_LAN_RX (EP 16) 的 IPA 端点寄存器：
      - EP 14: ENDP_INIT_MODE = DMA(3) | (16 << 4), ENDP_INIT_RSRC_GRP = 0, ENDP_INIT_SEQ = 0
      - EP 16: ENDP_INIT_AGGR = ENABLE(1) | GENERIC(4) | ..., ENDP_STATUS = STATUS_EN(1), ENDP_INIT_RSRC_GRP = 0
  2.4 对 AP_LAN_RX 预先投递一批 8 KiB RX DMA 缓冲区并敲响 Ch 13 门铃，
      发送 CH_CMD START 给 Ch 13 (AP_LAN_RX) 与 Ch 12 (AP_COMMAND_TX)，确认 CHSTATE == STARTED (2)。

[Phase 3: 片内 SRAM 清零、Canary 写入与过滤/路由/头表初始化]
  3.1 分配 1 页清零 DMA 缓冲区（zero_iova），通过 AP_COMMAND_TX 发送 IPA_CMD_DMA_SHARED_MEM (0x13)
      清零各非 uC SRAM 分区（或直接 MMIO 写 0 + DSB SY，并向所有 canary=2 区域前置 8 字节写入 0xDEADBEEF, 0xDEADBEEF）。
  3.2 写 LOCAL_PKT_PROC_CNTXT (0x0478) = mem_baddr + 0x1B40 (MODEM_PROC_CTX 偏移)。
  3.3 通过 AP_COMMAND_TX 发送 IPA_CMD_HDR_INIT_LOCAL (0x09) 初始化 MODEM_HEADER + AP_HEADER。
  3.4 准备最小零过滤表与零路由表 DMA 缓冲：
      - 过滤表结构（IPA v5.5 无全局规则槽！）：
        [0] u64 endpoint_bitmap = filtered_mask (如 0x9004，严禁左移 1 位！)
        [1..N] 每个置位端点对应 1 个 u64 指向 8B 全零空规则的 DMA IOVA（128B 对齐）
      - 路由表结构：19 项（11 项 Modem + 8 项 AP）每项 u64 均指向 8B 全零空规则 IOVA
      - 发送 4 条初始化命令：IP_V4_FILTER_INIT (0x03)、IP_V6_FILTER_INIT (0x04)、
        IP_V4_ROUTING_INIT (0x07)、IP_V6_ROUTING_INIT (0x08)。
      - 清空各端点 ENDP_FILTER_CACHE_CFG (0x105C) = 0 与 ENDP_ROUTER_CACHE_CFG (0x1060) = 0，
        写 FILT_ROUT_CACHE_FLUSH (0x0404) = (BIT(0)|BIT(4)) 再写 0。

[Phase 4: uC 就绪与 SMP2P / QMI IPA 握手]
  4.1 使能 IPA_IRQ_EN 中的 UC_0 (bit 2)、UC_1 (bit 3)、TX_SUSPEND (bit 14)。
  4.2 检查 UC_SHARED.response == 1 (INIT_COMPLETED)（可能在 PAS 15 认证后已就绪，或由 UC_0 中断唤醒）。
  4.3 置位 SMP2P out ("ipa")：bit 1 (clock-enabled) = 1, bit 0 (clock-enabled-valid) = 1，触发 IPCC。
  4.4 注册 QRTR QMI IPA (svc=49, ver=1, inst=1) 本地服务端，等待 MPSS 侧 QMI IPA (svc=49, inst=2) 上线
      及 SMP2P in ("ipa") bit 1 (ipa-setup-ready) 置位。
  4.5 执行第 7 节 QMI IPA 四步握手：
      - 收 Modem INDICATION_REGISTER_REQ (0x0020) → 回 RSP (SUCCESS)
      - 发 AP INIT_MODEM_DRIVER_REQ (0x0021)（携带 3.3 节所有 SRAM 偏移表）→ 收 RSP (SUCCESS)
      - 收 Modem DRIVER_INIT_COMPLETE_REQ (0x0035) → 回 RSP (SUCCESS)
      - 拉起 AP_MODEM_TX (Ch 11 / EP 2) 与 AP_MODEM_RX (Ch 1 / EP 23)
      - 发 AP INIT_COMPLETE_IND (0x0022, status=SUCCESS) → 数据面完全就绪！
```

### 6.2 WAN 数据端点（`AP_MODEM_TX` / `AP_MODEM_RX`）寄存器配置配方

| 寄存器 | `AP_MODEM_TX` (EP `2`, Ch `11`) | `AP_MODEM_RX` (EP `23`, Ch `1`) |
| :--- | :--- | :--- |
| `ENDP_INIT_CFG (0x1008)` | `CS_OFFLOAD_EN = 1 (UL)`（若启用 QMAPv4/v5 校验和卸载；最小原型可先设 `0` 排障） | `CS_OFFLOAD_EN = 2 (DL)`（最小原型可先设 `0`） |
| `ENDP_INIT_HDR (0x1010)` | `HDR_LEN = 4`（QMAPv1）或 `8`（QMAPv4/v5 含 4B UL csum 头）；`HDR_OFST_METADATA_VALID = 1`，`HDR_OFST_METADATA = 0`（提取前 4B 中 `mux_id`）；`HDR_OFST_PKT_SIZE_VALID = 1`，`HDR_OFST_PKT_SIZE = 2`（指向 `__be16 pkt_len`） | `HDR_LEN = 4`（QMAPv1/v4）或 `8`（QMAPv5 含扩展头）；`HDR_OFST_PKT_SIZE_VALID = 1`，`HDR_OFST_PKT_SIZE = 2` |
| `ENDP_INIT_HDR_EXT (0x1014)` | `HDR_ENDIANNESS = 1`（大端）；`HDR_TOTAL_LEN_OR_PAD_VALID = 1`，`HDR_TOTAL_LEN_OR_PAD = 1`（pad 模式），`HDR_TOTAL_LEN_OR_PAD_OFFSET = 0`，`HDR_PAYLOAD_LEN_INC_PADDING = 1` | `HDR_ENDIANNESS = 1`；`HDR_TOTAL_LEN_OR_PAD_VALID = 1`，`HDR_TOTAL_LEN_OR_PAD = 1`，`HDR_PAD_TO_ALIGNMENT = 2`（4B 对齐） |
| `ENDP_INIT_HDR_METADATA_MASK (0x1018)` | `0x00FF0000`（提取 QMAP 首 32-bit 大端字的第 2 字节 `mux_id`） | `0x00000000` |
| `ENDP_INIT_MODE (0x1020)` | `ENDP_MODE = 0 (BASIC)` | `0`（RX 端不配置 `INIT_MODE`） |
| `ENDP_INIT_AGGR (0x1024)` | `AGGR_EN = 0 (BYPASS)`（如需上行拆聚合则设 `DEAGGR = 2`, `AGGR_TYPE = QCMAP(6)`） | `AGGR_EN = 1 (ENABLE)`，`AGGR_TYPE = 6 (QCMAP)`，`BYTE_LIMIT = 6`（约 6 KiB 软上限对应 8 KiB 缓冲，留足 1 个完整 MTU 余量），`TIME_LIMIT = 5`（5 × 100 us = 500 us，`AGGR_GRAN_SEL = 0`），`SW_EOF_ACTIVE = 1` |
| `ENDP_INIT_HOL_BLOCK_EN (0x102C)` | — | `HOL_BLOCK_EN = 1`（避免 AP 未及时回收时卡死 MPSS） |
| `ENDP_INIT_HOL_BLOCK_TIMER (0x1030)` | — | `TIMER_LIMIT = 0`（可选）或小值（`TIMER_GRAN_SEL = 2` 即 10ms 单位） |
| `ENDP_INIT_RSRC_GRP (0x1038)` | `0 (SRC_UL)` | `1 (DST_DL)` |
| `ENDP_INIT_SEQ (0x103C)` | `0x04 (IPA_SEQ_2_PASS_SKIP_LAST_UC)` | — |
| `ENDP_STATUS (0x1040)` | `STATUS_EN = 1`, `STATUS_ENDP = 21 (MODEM_AP_RX)` | `0` |

> **聚合缓冲大小提示**：实机 `klog_modem.txt` 显示原厂 Android `netmgrd` 使用 `8192 B` ~ `32768 B` RX 缓冲区；M4 首版推荐使用 **`8192 B` 物理连续页缓冲 + `BYTE_LIMIT = 6`（软上限 6 KiB）**，天然容纳多帧 QMAP 聚合包且避免单包跨页拷贝。

### 6.3 关停与 MPSS SSR 恢复序列

当 MPSS 发生 SSR（Sub-System Restart）或系统有序关停时，严禁直接卸载内存导致 SMMU 触发持续页错：
1. **先停流与停通道**：
   - 关闭上行发送队列，等待 `AP_MODEM_TX` 在途 TRE 完成；发 `CH_CMD STOP (0x2)` 给 `Ch 11 (AP_MODEM_TX)` 与 `Ch 1 (AP_MODEM_RX)`（轮询 `CHSTATE == STOPPED (3)`，若遇 `STOP_IN_PROC` 重试）。
   - 若 Modem 已崩溃，经 `GENERIC_CMD`（`GENERIC_EE = 3`）对 Modem 侧通道（`Ch 0, 7, 2`）发 `HALT_CHANNEL (0x1)` 并在 `CNTXT_SCRATCH_0.GENERIC_EE_RESULT` 确认完成，随后关闭流控 `DISABLE_FLOW_CONTROL (0x4)`。
2. **强制关闭残留聚合**：读 `STATE_AGGR_ACTIVE`，对活跃 RX 端点写 `AGGR_FORCE_CLOSE`，随后 `CH_CMD RESET (0x9)` 复位通道并回收全部在途 DMA 缓冲。
3. **重初始化准备**：清空过滤/路由/Modem SRAM 区并重写 canary；待 MPSS 重新拉起后，重新执行 Phase 4（SMP2P + QMI IPA 四步握手）并重新 `START` `AP_MODEM_TX`/`AP_MODEM_RX`。
4. **完全卸载顺序**：`STOP` → `RESET` → `DE_ALLOC` 全部 Channel → `DE_ALLOC` 全部 Event Ring → 屏蔽 IRQ → 置 SMP2P `clock-enabled = 0` → `SCM_PAS_SHUTDOWN(15)` → 撤回 `HAKIOS_RPMH_CLIENT_IPA` 的 `IP0`/`SH0`/`MC0`/`CN0` 投票 → 释放 SMMU CB。

---

## 7. QMI IPA (`svc = 49`) 双向线缆协议规范

### 7.1 QRTR 服务发现与双实例拓扑（NX789J `qrtr_lookup.txt` 实证）

| 角色 | QRTR Service | Version | Instance | NX789J 实测 `(node, port)` | 承担消息方向 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **MPSS 服务端** | `49` (`0x31`) | `1` | **`2`** | `node = 0, port = 37` | 接收 AP 发出的 `0x0021 INIT_MODEM_DRIVER_REQ`，回复 `0x0021 RSP` |
| **AP 服务端** | `49` (`0x31`) | `1` | **`1`** | `node = 1, port = 16403`（AP 任意绑定本地端口并用 `NEW_SERVER` 广播） | 接收 MPSS 发出的 `0x0020 INDICATION_REGISTER_REQ` 与 `0x0035 DRIVER_INIT_COMPLETE_REQ`，并向 MPSS 客户端发送 `0x0022 INIT_COMPLETE_IND` |

> **实机耗时基线**：NX789J `klog_modem.txt` 记录 `QMI_IPA_INIT_MODEM_DRIVER_REQ_V01` 从发出到收到 `RSP` 仅耗时 **`22 ms`**（`03:02:27.146 → 03:02:27.168`）。

### 7.2 全部 4 条消息的精确 TLV 线缆表

所有数值均为小端字节序；标准 `qmi_response_type_v01`（TLV `0x02`）固定 4 字节：`u16 result`（`0`=SUCCESS, `1`=FAILURE）+ `u16 error`（`0`=NONE）。

#### 1) `0x0020` `QMI_IPA_INDICATION_REGISTER`（Modem → AP）

| 方向 | TLV | 必选 | 长度 (B) | 类型 | 字段语义 |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **REQ** | `0x10` | 可选 | 1 | `u8` | `master_driver_init_complete`（`1` = 订阅 `0x0022` 指示） |
| **REQ** | `0x11` | 可选 | 1 | `u8` | `data_usage_quota_reached` |
| **REQ** | `0x12` | 可选 | 1 | `u8` | `ipa_mhi_ready_ind` |
| **REQ** | `0x13` | 可选 | 1 | `u8` | `endpoint_desc_ind` |
| **REQ** | `0x14` | 可选 | 1 | `u8` | `bw_change_ind` |
| **RSP** | `0x02` | **必选** | 4 | `qmi_rsp` | `{result = 0, error = 0}`（AP 须记录发起该请求的 Modem `(node, port)` 以便后续发送 `0x0022 IND`） |

#### 2) `0x0021` `QMI_IPA_INIT_MODEM_DRIVER`（AP → Modem，最大 REQ 162 B / RSP 25 B）

以下全部偏移量均为**相对 `SHARED_MEM_SIZE.MEM_BADDR` 后的绝对 SRAM 偏移**（即 `mem_baddr_bytes + region.offset`，常规 `mem_baddr = 0` 时即 3.3 节偏移值）：

| 方向 | TLV | 必选 | 长度 (B) | 结构 / 类型 | IPA v5.5 推荐填值（当 `mem_baddr = 0`） |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **REQ** | `0x10` | 可选 | 4 | `s32` (`platform_type`) | **`3`**（`MSM_ANDROID`） |
| **REQ** | `0x11` | 可选 | 8 | `{u32 start, u32 end}` (`hdr_tbl_info`) | `start = 0x1708`, `end = 0x1708 + 0x0240 - 1 = 0x1947` |
| **REQ** | `0x12` | 可选 | 8 | `{u32 start, u32 count}` (`v4_route_tbl_info`) | `start = 0x1528`, `count = 11`（`modem_route_count`） |
| **REQ** | `0x13` | 可选 | 8 | `{u32 start, u32 count}` (`v6_route_tbl_info`) | `start = 0x1668`, `count = 11` |
| **REQ** | `0x14` | 可选 | 4 | `u32` (`v4_filter_tbl_start`) | `0x1308` |
| **REQ** | `0x15` | 可选 | 4 | `u32` (`v6_filter_tbl_start`) | `0x1408` |
| **REQ** | `0x16` | 可选 | 8 | `{u32 start, u32 size}` (`modem_mem_info`) | `start = 0x3898`, `size = 0x0D48` |
| **REQ** | `0x17` | 可选 | 4 | `u32` (`ctrl_comm_dest_end_pt`) | `0`（不携带或填 0，由 Modem 返回） |
| **REQ** | `0x18` | 可选 | 1 | `u8` (`skip_uc_load`) | `0`（uC 已加载） |
| **REQ** | `0x19` | 可选 | 8 | `{u32 start, u32 end}` (`hdr_proc_ctx_tbl_info`) | `start = 0x1B40`, `end = 0x1B40 + 0x0B20 - 1 = 0x265F` |
| **REQ** | `0x1a` | 可选 | 8 | `{u32 start, u32 end}` (`zip_tbl_info`) | 省略（v5.5 无独立压缩表） |
| **REQ** | `0x1b` | 可选 | 8 | `{u32 start, u32 count}` (`v4_hash_route_tbl_info`) | `start = 0x1488`, `count = 11` |
| **REQ** | `0x1c` | 可选 | 8 | `{u32 start, u32 count}` (`v6_hash_route_tbl_info`) | `start = 0x15C8`, `count = 11` |
| **REQ** | `0x1d` | 可选 | 4 | `u32` (`v4_hash_filter_tbl_start`) | `0x1288` |
| **REQ** | `0x1e` | 可选 | 4 | `u32` (`v6_hash_filter_tbl_start`) | `0x1388` |
| **REQ** | `0x1f` | 可选 | 4 | `u32` (`hw_stats_quota_base_addr`) | `0x2868` |
| **REQ** | `0x20` | 可选 | 4 | `u32` (`hw_stats_quota_size`) | `0x0060` |
| **REQ** | `0x21` | 可选 | 4 | `u32` (`hw_stats_drop_base_addr`) | `0x3870` |
| **REQ** | `0x22` | 可选 | 4 | `u32` (`hw_stats_drop_size`) | `0x0020` |
| **RSP** | `0x02` | **必选** | 4 | `qmi_rsp` | 校验 `result == 0` |
| **RSP** | `0x10` | 可选 | 4 | `u32` (`ctrl_comm_dest_end_pt`) | Modem 控制通道目标端点 |
| **RSP** | `0x11` | 可选 | 4 | `u32` (`default_end_pt`) | Modem 默认目标端点 |
| **RSP** | `0x12` | 可选 | 1 | `u8` (`modem_driver_init_pending`) | 若为 `1`，AP 需等待 Modem 随后发 `0x0035 DRIVER_INIT_COMPLETE_REQ` 再发 `0x0022 IND`；若为 `0`，可立即发 `0x0022 IND` |

#### 3) `0x0035` `QMI_IPA_DRIVER_INIT_COMPLETE`（Modem → AP）

| 方向 | TLV | 必选 | 长度 (B) | 类型 | 说明 |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **REQ** | `0x01` | **必选** | 1 | `u8` (`status`) | Modem 侧驱动初始化完成状态（非 0 表示成功） |
| **RSP** | `0x02` | **必选** | 4 | `qmi_rsp` | AP 立即回 `{result = 0, error = 0}`，随后触发本地 WAN 端点启动与 `0x0022 IND` 发送 |

#### 4) `0x0022` `QMI_IPA_INIT_COMPLETE_IND`（AP → Modem）

| 方向 | TLV | 必选 | 长度 (B) | 类型 | 说明 |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **IND** | `0x02` | **必选** | 4 | `qmi_rsp` (`status`) | `{result = 0, error = 0}` 发往步骤 1 记录的 Modem `(node, port)` |

---

## 8. QMAP v1 / v4 / v5 数据面封装与 WDA/WDS 绑定

### 8.1 QMAP 帧格式（网络字节序 / 大端）

一个 GSI 传输缓冲（聚合包）内可以顺序拼接 **1 至 N 个 QMAP 帧**，每帧紧跟前帧结束位置（总长度受 GSI Event `len` 约束）：

#### A. 基础 QMAP 4 字节头（v1 / v4 / v5 通用）

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|C|N|  Pad Len  |    Mux ID     |        Packet Length          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| 字节 | 位域 | 名称 | 语义 |
| :---: | :---: | :--- | :--- |
| `+0` | `bit 7` | `CD` (`MAP_CMD_FLAG`) | `0` = Raw IPv4/IPv6 数据包；`1` = QMAP 控制命令包（见 8.2 节） |
| `+0` | `bit 6` | `NextHdr` (`MAP_NEXT_HEADER_FLAG`) | **QMAPv5 专用**：`1` 表示后面紧跟 4B QMAPv5 扩展头；v1/v4 置 `0` |
| `+0` | `[5:0]` | `PadLen` (`MAP_PAD_LEN_MASK`) | 尾部填充字节数（`0..63`）；**真实 IP 载荷长度 = `pkt_len - pad_len`**（注：若含 DL v4 校验和尾，先剔除 8B 尾或按格式扣除） |
| `+1` | `[7:0]` | `mux_id` | 多路复用 PDN 通道号（`1..254`，`0` 保留；对应 `pdp_ip0..3` 的 `WDS_BIND_MUX_DATA_PORT` 绑定号） |
| `+2..3` | `[15:0]` | `pkt_len` (`__be16`) | 紧跟 QMAP 头（及扩展头）之后的有效载荷 + Padding 总字节数 |

#### B. QMAPv4 校验和卸载扩展（可选）

- **上行（AP → MPSS）4 字节头**（紧跟在基础 4B 头之后、IP 包之前）：
  - `+0..1`: `__be16 csum_start_offset`（距 IP 头起始的字节偏移，即 IP 头长 `ihl*4`）
  - `+2..3`: `__be16 csum_info`：`bit 15` = `ENABLED`，`bit 14` = `UDP`（`1`=UDP, `0`=TCP），`[13:0]` = `csum_insert_offset`（UDP 为 `6`，TCP 为 `16`）
- **下行（MPSS → AP）8 字节尾**（紧跟在 IP 载荷 + Padding 之后）：
  - `+0`: `u8 reserved`；`+1`: `u8 flags`（`bit 0` = `MAP_CSUM_DL_VALID_FLAG`）；`+2..3`: `__be16 csum_start_offset`；`+4..5`: `__be16 csum_length`；`+6..7`: `__be16 csum_value`。

#### C. QMAPv5 校验和卸载扩展头（4 字节，紧跟基础 4B 头，当基础头 `NextHdr = 1` 时）

- `+0`: `u8 header_info`：`bit 0` = `NXT_HDR_FLAG`（后面是否还有扩展头），`[7:1]` = `HDR_TYPE`（**`2` = `CSUM_OFFLOAD`**）。
- `+1`: `u8 csum_info`：**`bit 7` = `VALID_FLAG`**（DL：硬件已验证 L4 校验和正确；UL：请求硬件计算并回填 L4 校验和）。
- `+2..3`: `__be16 reserved`（写 `0`）。

> **M4 工程建议**：M4 首版数据面优先选用 **QMAPv1（或 QMAPv5 `CSUM_OFFLOAD` 关/软校验和）**，此时每帧仅 **4 字节头 + Raw IPv4/IPv6 包 + 0..3 字节 4B 对齐 Padding**，最易于首轮打通 `ping` / DNS / HTTP；跑稳后再打开 `ENDP_INIT_CFG.CS_OFFLOAD_EN` 切换至 QMAPv5 硬件校验和卸载提升吞吐。

### 8.2 QMAP 控制命令包（当基础头 `CD = 1` 时）

紧跟 4B QMAP 头后为控制命令负载：
- `+0`: `u8 command_name`（`1` = `FLOW_DISABLE`, `2` = `FLOW_ENABLE`）
- `+1`: `[1:0]` `cmd_type`（`0`=REQUEST, `1`=ACK, `2`=UNSUPPORTED, `3`=INVALID），`[7:2]` reserved
- `+2..3`: `u16 reserved2`
- `+4..7`: `u32 transaction_id`
- `+8..15`: 流控参数（`u16 ip_family [1:0]`, `__be16 flow_control_seq_num`, `__be32 qos_id`）
- **最小处理规则**：若收到 Modem 下发 `CD=1, cmd_type=0 (REQUEST)` 控制帧，原样回显 `cmd_type=1 (ACK)` 或 `2 (UNSUPPORTED)` 即可，防止 Modem 阻塞。

### 8.3 WDA (`svc = 0x1a`) 与 WDS (`svc = 0x01`) 控制面协同（衔接 M3 `pdp_ip0..3`）

在拉起首条 PDP 数据呼叫前，必须与 MPSS 对齐聚合格式和端点绑定（并与 `m0_commcenter_re.md` Q4 的出站改写规则闭环）：

1. **`WDA_SET_DATA_FORMAT_REQ` (`svc = 0x1a, msg = 0x0020`)**（上电仅需发 1 次）：
   - TLV `0x10` (`qos_format`): `u8 = 0`（关闭额外 QoS 头）
   - TLV `0x11` (`link_layer_protocol`): `u32 = 2`（**Raw-IP**，严禁 Ethernet `1`）
   - TLV `0x12` (`ul_data_aggregation_protocol`): `u32 = 5`（**QMAP**）或 `9`（**QMAPv5**）
   - TLV `0x13` (`dl_data_aggregation_protocol`): `u32 = 5`（**QMAP**）或 `9`（**QMAPv5**）
   - TLV `0x15` (`dl_data_aggregation_max_datagrams`): `u32 = 32`
   - TLV `0x16` (`dl_data_aggregation_max_size`): `u32 = 8192`（须 `<=` AP 侧 `AP_MODEM_RX` 单缓冲大小！）
   - TLV `0x17` (`endpoint_info`): `{u32 ep_type = 2 (HSIC/EMBEDDED? 见下方注), u32 iface_id}` —— **关键核对项**：高通嵌入式 IPA 平台上 `ep_type = 2 (DATA_EP_TYPE_EMBEDDED)`，`iface_id = 1`（或 `0`，需以 `WDA_SET_DATA_FORMAT_RSP` 返回值及实机 `klog` 验证；在 `netmgrd` 中嵌入式平台标准为 `ep_type = 2, iface_id = 1`）。
   - TLV `0x18` (`dl_minimum_padding`): `u32 = 0`
   - TLV `0x19` (`flow_control`): `u8 = 0`（或 `1` 由软件/硬件处理）
2. **`WDS_BIND_MUX_DATA_PORT_REQ` (`svc = 0x01, msg = 0x00a2`)**（每个 WDS 客户端/每个 `pdp_ip<k>` 各绑定 1 次，M3 `hakios_bb_qmux.c` 将 CommCenter 出站的 Apple PCIe `ep_type=5` 自动改写为此处参数）：
   - TLV `0x10` (`ep_id`): `{u32 ep_type = 2 (EMBEDDED), u32 iface_id = 1}`
   - TLV `0x11` (`mux_id`): `u8 = 1 + k`（`pdp_ip0 → mux_id=1`，`pdp_ip1 → mux_id=2` 等）
   - TLV `0x13` (`client_type`): `u32 = 1 (TETHERED)` 或省略（默认嵌入式 AP 客户端）
3. **`WDS_START_NETWORK_INTERFACE_REQ` (`svc = 0x01, msg = 0x0020`)** → 获取 `pkt_data_handle` → **`WDS_GET_CURRENT_SETTINGS` (`0x002d`)** 提取 IPv4/IPv6 地址、子网掩码、网关、DNS → 配置到 BSD `ifnet` `pdp_ip<k>` → 开始按 `mux_id` 经 `AP_MODEM_TX` / `AP_MODEM_RX` 收发 Raw-IP 数据包！

---

## 9. SM8750 `apps-smmu` (SID `0x4a0`/`0x4a2`) 与 NX789J XNU 协同设计

### 9.1 NX789J `apps-smmu@0x15000000` 实机参数与 SID 分配

核自 `nx789j-stock.dts` 与 `hakios_nx789j_modem.c:1210` (`step5_check_apps_smmu`)：

| 项目 | 参数值 | 工程说明 |
| :--- | :--- | :--- |
| **SMMU 基址与架构** | `0x15000000` (`qcom,qsmmu-v500`, 3 级页表) | `anoc_2_qtb@171b000` 管辖 SID 区间 `[0x400, 0x800)`，**36-bit IOVA** |
| **`ipa_smmu_ap` SID** | **`0x4a0`**（`dma-coherent`） | **AP 数据面 + GSI 环 + 立即命令主 SID**；IOVA 池 `[0x20000000, 0x40000000)` (512 MiB) |
| **`ipa_smmu_uc` SID** | **`0x4a2`**（`dma-coherent`） | **IPA uC SID**；IOVA 池 `[0x20000000, 0x40000000)` (512 MiB) |
| `ipa_smmu_wlan` / `11ad` | `0x4a1` / `0x4a4` | 蜂窝数据面**无需配置** |
| **NX789J 必配 1:1 附加映射** | **`PA 0x14683000 → IOVA 0x14683000`，大小 `0x2000` (8 KiB)** | 来自 `nx789j-stock.dts` `ipa_smmu_ap` `qcom,additional-mapping`；对应片内 IMEM，须配 Device/Non-Cacheable 属性（**切勿抄主线通用值的 `0x14688000`**！） |
| **NX789J Q6 SMEM 尺寸** | **`0xD800` (54 KiB)** | 来自 `nx789j-stock.dts` `qcom,ipa-q6-smem-size`（不同于主线 `0xB000`） |
| **并发锁规范** | **`lck_mtx_lock(&redwood_smmu_lock)`** | 所有 GR0 (`SMR`/`S2CR`/`CBAR`/`CBA2R`) 与 CB 页表切换必须持 `redwood_smmu_lock`，严格与 `nx789j_iris_hw.c`、`hakios_dada_wifi.c` 及 `hakios_nx789j_modem.c` 互斥 |
| **SMR/CB 避让红线** | 扫描 `SMR[0..smr_cnt-1]` 动态找空位；保留固件既有 handoff SMR 与共享旁路 `last_cb = banks - 1` | 分配前检查 `0x4a0`/`0x4a2` 是否已有固件预设 SMR：若存在且为 bypass，可接管切换至专属 Stage-1 CB（或先在 M4-a 阶段验证直通可行性再切 Stage-1 页表）；严禁覆盖其他设备的 SMR/CB |

> **Stage-1 页表与 DMA 一致性**：`ipa_smmu_ap (0x4a0)` 与 `ipa_smmu_uc (0x4a2)` 在 DTS 均标有 `dma-coherent`（硬件 I/O 一致性），配置 Stage-1 4 KiB 3-level 描述符时设置 `Inner Shareable (SH=3)`、`Normal WBWA (MAIR idx)` 即可享受硬件缓存一致；但保险起见，在首轮调试阶段对 TRE/EV 环仍建议配合 `dsb(oshst)` / `dsb(osh)` 内存屏障确保写序严格先于门铃写入。

### 9.2 与 `hakios-nx789j` 现有内核模块的 4 个精确对接点

| 现有文件 / 模块 | 对接点 | M4/M5 最小改造建议 |
| :--- | :--- | :--- |
| `bsd/sys/hakios_rpmh.h` & `redwood_adsp.c` | `HAKIOS_RPMH_CLIENT_*` 聚合槽 | 新增 **`HAKIOS_RPMH_CLIENT_IPA = 5u`**（`HAKIOS_RPMH_CLIENTS = 6u`），统一经 `hakios_rpmh_bcm_request()` 投票 `"IP0"` / `"CN0"` / `"SH0"` / `"MC0"`，彻底隔离 `HAKIOS_RPMH_CLIENT_MODEM` 撤票影响 |
| `bsd/dev/hakios_nx789j_modem.c` | `mpss_smp2p_setup_out()` (L2144) & `smp2p_find_entry()` (L2192) | 在 SMEM item `428`（出站）将 `valid` 从 `1` 增至 `2`，追加 entry 1 = **`"ipa"`**；在入站 item `435` 轮询/回调中增加 `smp2p_find_entry(in_w, "ipa")` 监听 `clock-query` (bit 0) 与 `setup-ready` (bit 1) |
| `bsd/dev/hakios_nx789j_modem.c` | `mpss_pas_load_stream()` & `qrtr_send_try()` / `mpss_m1_qrtr_handle()` | 复用低 DMA staging + `SCM_PAS_*` 路径加载 **PAS 15 (`ipa_fws`)**；在 QRTR 分发层注册 `svc=49, ver=1, inst=1` 本地端口并把 `svc=49` 包路由给 IPA QMI 模块 |
| M3 `HakiosBaseband.cpp` / `hakios_bb_qmux.c` | `WDS BindMuxDataPort (0x00a2)` 改写钩子 + `AppleIPAppender` 21 选择子 + BSD `pdp_ip0..3` | M3 已预留 `WDS 0x00a2` 端点改写钩子与 `pdp_ip0..3`；M4 只需将 `pdp_ip<k>` 的 `if_output` 接入 QMAP 封装 → `AP_MODEM_TX` (Ch 11)，将 `AP_MODEM_RX` (Ch 1) 解包后的 Raw-IP 包按 `mux_id` 注入对应 `pdp_ip<k>` `ifnet_input` 即可闭环 |

---

## 10. M4/M5 最小可验证数据面分阶段验收清单

建议将 M4/M5 拆为 3 个可独立宿主机验证 + 单次真机验证的里程碑，逐层排雷：

| 阶段 | 验证目标 | 关键判据（零猜测、可观测） |
| :--- | :--- | :--- |
| **M4-a（硬件探活 + PAS 15 + GSI 环回自检）** | 仅启用 `IP0/CN0/SH0/MC0` + SMMU `0x4a0/0x4a2` + PAS 15 加载 + `AP_COMMAND_TX (Ch 12)` / `AP_LAN_RX (Ch 13)` | 1. `GSI_STATUS.ENABLED == 1`，`HW_PARAM_2`/`4` 读出非零通道/事件环数，零 SError；<br>2. `FLAVOR_0` 与 `SHARED_MEM_SIZE` 读出有效非零值；<br>3. `UC_SHARED.response == 1 (INIT_COMPLETED)` 且 `GIC SPI 655` / `432` 均有实测触发；<br>4. 通过 `AP_COMMAND_TX` 发送 1 条 `IPA_CMD_DMA_SHARED_MEM` 读写校验 SRAM 与 `IP_V4_FILTER_INIT` 返回 `EOT` 事件，`GSI ERROR_LOG == 0`。 |
| **M4-b（SMP2P + QMI IPA 握手 + 孤立 PDP Ping）** | 接入 `ipa` SMP2P + `QMI IPA (svc=49)` 双端握手 + `AP_MODEM_TX (Ch 11)` / `AP_MODEM_RX (Ch 1)` + 独立调试 `pdp_ip0`（先不依赖 CommCenter） | 1. 收到 Modem `0x0020` 与 `0x0035`，AP `0x0021` 收到 `RSP result=0`（预期 `<100 ms`），发出 `0x0022 IND`；<br>2. `WDA 0x0020` 设 Raw-IP + QMAPv1（或 v5）成功，`WDS 0x00a2` 绑定 `mux_id=1`，`WDS 0x0020` 拨号拿到公网/运营商内网 IPv4 或 IPv6；<br>3. `ping -c 4` 通过 `AP_MODEM_TX` → MPSS → 蜂窝网 → `AP_MODEM_RX` 收到真实 ICMP Echo Reply，且 `HOL_BLOCK`/丢包为 0。 |
| **M5（接入 M3 `CommCenter` 原生数据面）** | 将 `pdp_ip0..3` 与 M3 `AppleIPAppender` + `CommCenter` 对接，并视性能打开 QMAPv5 硬件校验和卸载 | 1. iOS 状态栏显示真实 4G/5G 信号与数据图标，`Settings → Cellular` 可见运营商 APN；<br>2. 原生 Safari / `curl` 走蜂窝网双向 HTTPS 传输正常；<br>3. 飞行模式开关、MPSS SSR 重建及重启回安卓均干净释放 SMMU/PAS 15/RPMh 投票，且 `LUN 5` 哈希始终 `CLEAN`。 |
