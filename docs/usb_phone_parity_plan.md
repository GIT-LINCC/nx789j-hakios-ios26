# NX789J (SM8750 / iOS 26.6.2) 手机级 USB-C 全功能对标蓝图与 Wave 17–19 路线图

> 目标：让红魔 10 Pro (NX789J, Snapdragon 8 Elite / SM8750, Synopsys DWC_usb32 + M31 eUSB2 + QMP v8 Combo PHY + PMIC GLink UCSI) 插上数据线后具备与标准旗舰手机（Android / iPhone）完全对齐的即插即用体验，同时 **100% 守护 `COM6`（内核控制台/SXNU1）与 `COM7`（`hotd` 高速通道）零回归**。

---

## 1. 六大手机级 USB-C 核心能力对标矩阵

| # | 能力模块 | 标准手机体验（iPhone / Android） | NX789J 当前状态（Wave 17） | 后续路线（Wave 18–19） | 关键技术与硬件锚点 |
| :-: | --- | --- | --- | --- | --- |
| **1** | **高速 USB 有线网卡 & 共享网络** | 插 Windows 10/11 / macOS / Linux 免驱出现高速网卡（480 Mbps HS / 5 Gbps SS），自动配 IP 双向互通 / USB 网络共享 | **已落地（Wave 17）**：DWC3 第 3 IAD 标准 USB-IF **CDC-NCM 1.0**（`0x02/0x0D/0x00`）+ 16 KiB NTB16 零中间拷贝聚合 + XNU BSD `ifnet` **`en1`**（`IFNET_SUBFAMILY_USB`）+ `KEV_DL_LINK_ON/OFF` + `hw.nx789j_usb_ncm_stats` | Wave 18：实机 Win11 `UsbNcm.sys` / macOS 吞吐实测（目标 HS 25–40+ MB/s）、NAT/tethering 路由一键开关 | `usbcdc/usb/UsbCdcNcm.h`, `Dwc3.{h,c}`, `QcomXnuUsbDebug.c`, `redwood_usb_ncm.h` |
| **2** | **即插即用文件与照片传输（MTP/PTP）** | 插 Windows 资源管理器 / 图像捕捉免驱弹出手机存储与相册，直接拖放文件与 DCIM 照片 | **已落地（Wave 18）**：DWC3 第 4 功能接口（IF 6, `06/01/01`, `EP14/15/17`, TX FIFO 7..8）+ Microsoft OS 1.0 String `0xEE` `"MSFT100"` & Extended Compat ID `"MTP"` + `/dev/redwood-mtp`（0 Hz 空闲唤醒、`hw.nx789j_usb_mtp_stats`）+ 零功耗纯 C `redwood_mtpd` 沙箱映射 `DCIM` 与 `Downloads` | Wave 19：实机 Windows 11 `WpdMtp.dll` / macOS Image Capture 大视频吞吐验收 + 可选缩略图加速与实时新增照片事件推送（`ObjectAdded 0x4002`） | `UsbMtp.h`, `Dwc3.{h,c}`, `QcomXnuUsbDebug.c`, `redwood_usb_mtp.h`, `userland/redwood_mtpd.c` |
| **3** | **Apple `usbmuxd` / `lockdownd` / Finder 桥接** | 插 Mac/PC 可被 Finder / iTunes / Xcode / `pymobiledevice3` 发现，支持配对、日志、装包与调试 | **方案定型 + 端点预留**：预留 `EP18/19`（`0x09/0x89`, TX FIFO 9）；短期可直接经 `en1`（CDC-NCM）建立零驱动 `usbmuxd`-over-TCP 隧道 | **Wave 18–19**：评估双路径——(A) 独立第 5 IAD `0xFF/0xFE/0x02` Bulk 桥接至 `usbmuxd`/`lockdownd`；(B) 对齐上游 `UniXNU/QcomDwc3`（`QcomDwc3Xdci` 继承 `AppleUSBXDCI`）实现完整原生 `IOUSBDeviceFamily` 栈 | `UniXNU/QcomDwc3` + Apple `0x05AC` PID 策略（仅在显式模式切换，避免破坏 COM6/COM7 VID `0x1209`） |
| **4** | **USB 3.x SuperSpeed 5 Gbps / 10 Gbps 提速** | 插 USB 3.x 线缆与主机握手 5 Gbps（实际 250–400+ MB/s），支持 NCM/MTP 大文件秒传 | **底层 PHY 唤醒已就绪**：`usbcdc/soc/QcomSm8750Phy.c` 已含 SM8750 M31 eUSB2 + QMP v8 Combo PHY 完整序列及 GPIO61 正反插（`QMP_OFF_TYPEC_CTRL`）；当前 Device 态固定 HS 并将空闲 QMP 置 P3 低功耗（`GUSB3PIPECTL.SUSPHY=1`） | **Wave 18–19**：在 `Dwc3.c` 补齐 USB 3.0 BOS 描述符 + SuperSpeed Endpoint Companion（`bMaxBurst=15`）+ `DCFG_SUPERSPEED` 动态协商，同步参考上游 `UniXNU/QcomDwc3` `QcomQmpUsb3.h`；USB2 仍严守 `dis_u2_susphy_quirk` 与 `usb2-gadget-lpm-disable` | `QcomSm8750Phy.c`, `nx789j-stock.dts` (`ssphy@88e8000`, `maximum-speed = "super-speed-plus"`) |
| **5** | **自动 DRP Host/OTG 角色切换** | 插电脑自动进入 Device（充电 + 网卡 + 传文件），插 U 盘 / 键鼠 / 手柄 / USB-C DAC 耳机自动切 Host 供电并挂载，拔出自动恢复 | **手动切换 + 类驱动框架已落地**：`redwood_usb_drd.c` + `redwood_xhci.c` + `UsbHostClass.c`（UAC2 / HID Gamepad / BOT-SCSI-4TB / MBR-GPT）已完整验证，默认锁定 `ROLE_DEVICE` 保护 COM6/COM7 | **Wave 18**：打通 `ROLE_AUTO` 智能状态机——基于 PMIC GLink UCSI（`0x13`）+ AltMode（`0x16`）识别对端角色：检测到 UFP/PC（Rd）锁定 Device；检测到 DFP 外设（U 盘/HID/DAC）自动挂起 Device（保留 SMMU SID `0x40` bypass 租约）启动 xHCI Host；拔出即刻 `qcom_usb_debug_resume_device()` 恢复 COM6/COM7/NCM | `redwood_usb_drd.{h,c}`, `redwood_xhci.{h,c}`, `UsbHostClass.{h,c}` |
| **6** | **USB-PD / PPS 快充协议协商与温控显示** | 识别 PD 3.0/3.1 PPS 快充档位、实时显示充电瓦数与多档温控保护，不干扰 ADSP 充电安全回路 | **严格只读遥测与 6 档温控观测已落地**：`hw.nx789j_usb_pd_stats`、`hw.nx789j_usb_pd_caps`、`hw.nx789j_chg_thermal` 全程 `pmic_wr=0`，精确对齐原厂 `nx789j-stock.dts` 6 档 FCC 限流表（`13000→6000→4000→2000→1000→300 mA`） | **Wave 19**：将只读 PD/PPS 瓦数与快充状态桥接至 iOS `BatteryUI` / 锁屏充电指示（严格保持 `pmic_wr=0`，绝不越权写 PMIC `0x1ee` / `s7i`） | `redwood_usb_drd.c`, `redwood_adsp.c`, `verify_usb_nfc_live.py` |

---

## 2. SM8750 DWC3 复合端点、TX FIFO 与 DMA 内存预算全景表

实机证据（`v58-wave14` COM6 启动日志）：
- `GHWPARAMS0 = 0x4020400a`：`AWIDTH = 64-bit`、`MDWIDTH = 64-bit (8 B/word)`、`MODE = DRD (2)`
- SMMU：SID `0x40`，`QUD_DMA_BYPASS_BANK = 1`（`bk=80`，64-bit 物理直通上下文库），`nx789j-stock.dts` 标注 `tx-fifo-resize`、`maximum-speed = "super-speed-plus"`
- SM8750 DWC_usb32 硬件端点容量：总计 32 个物理端点（16 OUT + 16 IN，16 个 TX FIFO）；本方案在仅 16 物理端点（8 OUT + 8 IN）的最小 DWC3 控制器上亦可完整运行，低于 14 端点时自动回退 2-IAD 保障 COM6/COM7。

### 2.1 端点与接口分配表

| IAD | 功能 | 接口号 | USB 类/子类/协议 | 物理 EP | USB 端点地址 | 类型 & MPS (HS/FS) | TX FIFO | 生命周期 / 状态 |
| :-: | --- | --- | --- | --- | --- | --- | :-: | --- |
| — | Control | EP0 | — | `EP0`, `EP1` | `0x00`, `0x80` | Control 64/64 | FIFO 0 | 常驻（零变更） |
| **0** | **COM6 控制台 / SXNU1** | IF 0, IF 1 | `02/02/01` + `0A/00/00` | `EP3`, `EP4`, `EP5` | `0x81`, `0x02`, `0x82` | Intr 16, Bulk 512/64 | FIFO 1, 2 | **100% 零变更保留** |
| **1** | **COM7 `hotd` 高速数据** | IF 2, IF 3 | `02/02/01` + `0A/00/00` | `EP7`, `EP8`, `EP9` | `0x83`, `0x04`, `0x84` | Intr 16, Bulk 512/64 | FIFO 3, 4 | **100% 零变更保留**（Wave 17 加固长流写唤醒） |
| **2** | **CDC-NCM 1.0 网卡 (`en1`)** | IF 4, IF 5 (Alt0/Alt1) | `02/0D/00` + `0A/00/01` | `EP11`, `EP12`, `EP13` | `0x85`, `0x06`, `0x86` | Intr 16, Bulk 512/64 | FIFO 5, 6 | **Wave 17 已落地**；`GTXFIFOSIZ(0..4)` 严禁触碰 |
| **3** | **USB Still Image / MTP 1.1** | IF 6 | `06/01/01` | `EP14`, `EP15`, `EP17` | `0x07`, `0x87`, `0x88` | Bulk 512, Intr 28 | FIFO 7, 8 | **Wave 18 已落地**；`GTXFIFOSIZ(0..6)` 严禁触碰；MS OS 1.0 `0xEE`+`wIndex=4` `"MTP"` |
| *4* | *(Wave 19 预留) `usbmuxd`* | IF 7 | `FF/FE/02` | `EP18`, `EP19` | `0x09`, `0x89` | Bulk 512 | FIFO 9 | 预留 100% 无冲突 |

### 2.2 256 KiB 连续 DMA 内存布局（`DWC3_DMA_BYTES = 262144 = 0x40000`，64×4 KiB 页）

| 偏移区间 | 大小 | 用途 | 备注 |
| --- | ---: | --- | --- |
| `0x00000 .. 0x00FFF` | 4 KiB | Event Buffer 0 | 零变更 |
| `0x01000 .. 0x01FFF` | 4 KiB | TRB 区（每 EP 64 B） | `EP0..EP17` 仅占 1152 B，余量支持至 64 EP |
| `0x02000 .. 0x09FFF` | 32 KiB | EP0/1 + COM6 (`EP3..5`) + COM7 (`EP7`) | 零变更 |
| `0x10000 .. 0x17FFF` | 32 KiB | COM7 Bulk OUT (`EP8`) | 零变更 |
| `0x18000 .. 0x1FFFF` | 32 KiB | COM7 Bulk IN (`EP9`) | 零变更 |
| `0x20000 .. 0x20FFF` | 4 KiB | CDC-NCM Intr IN (`EP11`) | `NETWORK_CONNECTION` / `CONNECTION_SPEED_CHANGE` |
| `0x24000 .. 0x27FFF` | 16 KiB | CDC-NCM Bulk OUT (`EP12`) | NTB16 接收直写 DMA（硬件 NAK 流控） |
| `0x28000 .. 0x2BFFF` | 16 KiB | CDC-NCM Bulk IN (`EP13`) | NTB16 发送零中间拷贝直拼 DMA |
| `0x2C000 .. 0x2CFFF` | 4 KiB | MTP Intr IN (`EP17`, 28 B) | Still Image/MTP 异步事件（Wave 18） |
| `0x30000 .. 0x37FFF` | 32 KiB | MTP Bulk OUT (`EP14`) | 32 KiB 高速接收直写 DMA（硬件 NAK 流控） |
| `0x38000 .. 0x3FFFF` | 32 KiB | MTP Bulk IN (`EP15`) | 32 KiB 高速发送直拼 DMA + 精确 ZLP（64 页 `<= 512` L3 上限） |

---

## 3. Windows 11 `UsbNcm.sys` 与 macOS `AppleUSBNCM` 互操作合规要点

1. **强制 IAD 与 AltSetting 双态**：IF 4（Comm `02/0D/00`）+ IF 5（Data `0A/00/01`）由标准 IAD 绑定；IF 5 必须提供 **AltSetting 0（0 个端点）** 与 **AltSetting 1（2 个 Bulk 端点 `0x06`/`0x86`）**。配置完成后仅使能 `EP_NCM_NOTIFY`，直到主机发送 `SET_INTERFACE(5, 1)` 才使能 Bulk 端点并拉起链路。
2. **Windows 11 `UsbNcm.sys` Code 10 避坑**：`GET_NTB_PARAMETERS`（28 字节）中 `wNdpInDivisor` 与 `wNdpOutDivisor` **必须 `>= 4` 且为 2 的幂**（本实现固定为 `4`，`wNdpInAlignment = wNdpOutAlignment = 4`，`Remainder = 0`）。
3. **双端唯一本地管理 MAC 地址**：Ethernet Functional Descriptor（`0x24/0x0F`）的 `iMACAddress = 4`（UTF-16LE `"02789A000001"`）分配给主机侧网卡，而 XNU `en1` 使用 `02:78:9A:00:00:02`，彻底避免同 MAC ARP 丢包。
4. **中断通知零风暴策略**：DWC3 非控制端点关闭 `XFER_NOT_READY_EN`；仅在 `SET_INTERFACE(5, 1)` 时顺序发一次 `NETWORK_CONNECTION(1)` + `CONNECTION_SPEED_CHANGE(480 Mbps / 12 Mbps)`，在 `alt=0` 发一次 `NETWORK_CONNECTION(0)`，其余闲置时段 **0 次总线轮询与 0 次内核线程唤醒**。
5. **NTB16 终止 ZLP 规范（CDC-NCM 1.0 §3.3.1）**：当 `wBlockLength < dwNtbInMaxSize` 且 `wBlockLength % wMaxPacketSize == 0` 时自动追加 0 字节短包（ZLP），确保 Windows/macOS 立即交付本帧而不等待超时；当 `wBlockLength == dwNtbInMaxSize` 时不发送冗余 ZLP。
6. **COM7 10–200 MB 长流加固**：
   - `redwood_usb_data.c` 拆分独立 `rwusb_rx_lock` / `rwusb_tx_lock` 并提升收发 bounce 至 64 KiB，消除全双工锁竞争及并发 `uiomove()` 竞态；
   - `rwusb_write()` 引入与 `rwusb_read()` 同源的 `rwusb_io_seq` + `assert_wait_deadline` + `clear_wait` 无丢唤醒守卫，彻底消除满环背压时偶发 10 ms 写停顿；
   - `Dwc3.c` 处理 `CLEAR_FEATURE(ENDPOINT_HALT)` 时先对活跃端点执行 `ENDTRANSFER` 再发 `CLEARSTALL`，杜绝异常恢复后 Bulk 端点永久挂死。

---

## 4. 硬件安全与零回归红线（永久强制）

- **COM6 / COM7 零回归**：默认启动角色永远为 `ROLE_DEVICE`，严禁抢占 `EP0..9` 与 TX FIFO `0..4`，`SET_INTERFACE(5, 0/1)` 仅以读改写方式操作 `EP_NCM_OUT/IN` 位。
- **SM8750 USB2 Quirks 红线**：严禁启用 `GUSB2PHYCFG.SUSPHY`、`ENBLSLPM` 或 `DCFG.LPM_CAP`（严格遵循原厂 `snps,dis_u2_susphy_quirk` 与 `snps,usb2-gadget-lpm-disable`）。
- **电源与快充红线**：零 PMIC `0x1ee` / `s7i` 写入，零 `pmic_writes`，零 `ml_io_unmap()`，零新增 boot-args，`FP_ARITH=0`，`0 ___udivti3`。
- **节能与唤醒红线**：`rwncm_rx_thread` 严格事件驱动（空闲 0 Hz 唤醒）；DWC3 继续保持 INTID 165 中断驱动（空闲 500 ms 守护）与 QMP P3 低功耗。
