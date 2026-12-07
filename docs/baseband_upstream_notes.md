# NX789J 蜂窝基带（SM8750 + iOS 26 `Mav25`）上游情报与架构演进记录

> 最后核验与更新：2026-12-07（`v58-wave17`）
> 适用目标：红魔 10 Pro（`NX789J`，SM8750 / Pakala，iOS 26.6.2 `23G90` / `iPhone18,1` / `V53AP`）  
> **硬件安全红线**：永久严禁向物理 `LUN 5`（`/dev/block/sdf`：`modemst1` / `modemst2` / `fsg` / `fsc` / `ztecfg`）及 `boot_b` / `vendor_boot_b` 执行任何写入操作；所有 `rmtfs` 写操作严格拦截隔离在 RAM / 非 `LUN 5` 独立缓冲中。

---

## 一、NX789J 当前端到端基带达成状态（2026-12-07）

- **L1/L2 MPSS 全生命周期**：256 KiB 流式加载 40 段 `modem.mdt` + TrustZone PAS `0x26`（`modem_dtb`）+ `0x4`（`modem`）认证拉起、`glink: IPCRTR` + `QRTR` 路由、只读 EFS 隔离与受限 SSR 重启自愈。
- **M3 `CommCenter` / `Mav25` IOKit 桥接（`HakiosBaseband.cpp` + `hakios_bb_qmux.c`）**：
  - 完整 18 通道 `AppleBasebandPCIInterface` + `AppleBasebandPCIMAVPDPManager` + 21 selector `AppleIPAppender` + `WDS 0x00C7 -> 0x0028` / `NAS 0x00A1`/`0x00E6` 透传 + Proxy-DAD `WDS 0x5561`。
  - **4G/5G 移动数据 + 原生短信（SMS）+ VoLTE 语音与 IMS PDN 均已打通**。
- **M4 SM8750 IPA v5.5 + GSI v5.5 数据面（`hakios_ipa_v55.c`）**：
  - Apps SMMU Stage-1 CB（SID `0x4A0`/`0x4A2`）、QMI IPA（`svc=49`）全量握手与 QCI-1 A/B ping-pong 上行滤波、QMAP v1/v4/v5 聚合与校验和卸载、Raw-IP `pdp_ip0..3` 双栈网卡。
  - GICv3 GSI SPI 432（`INTID 464`）3 态 `ARMED -> DISARMING -> DISARMED` 无锁中断顶半部、`IEOB`-only 掩码、`modt=0`、drain-before-clear、10s 冷却自愈（`3x`）与 SSR 复位。
- **Wave 6（`v58-wave6`）DSDS VoLTE 防切频架构 & IPA v5.5 数据面加固**：
  - **DSDS 防切频状态机（`HakiosBaseband.cpp` `bb_dsds_guard`）**：零 PII 被动解析多槽 QMI UIM（`0x0047`/`0x0048`/`0x002F`/`0x0032`）与分订阅 QMI NAS `SYS_INFO`（`0x004D`/`0x004E`），默认策略 `AUTO_SINGLE_SIM` 在确认单卡插入 + 空槽后、严格守卫 `active_call_depth == 0` 下自动下发 8 字节 LE `TLV 0x14` 的 `NAS 0x004B (SetDualStandbyPref)` 抑制空槽 5G NR SA 紧急驻留与跨 RAT RF tune-away；热插双卡自动恢复 `0x03`；新增运行期只写/读写控制 `sysctl hw.nx789j_bb_dsds_policy`（`0..4`，零新 boot-arg）。
  - **IPA v5.5 高吞吐与休眠/唤醒加固（`hakios_ipa_v55.c`）**：
    - `IPA_MODEM_TX_SLOTS` 提升至 `64`（`128 KiB` DMA 池），对齐 Linux `3cbfd627` 修复在 `ENOBUFS` 时主动触发 `ipa_notify_tx_wake_unlocked()` 彻底消除 TX 队列永久卡死；
    - `ipa_pdp_output()` 新增单拷贝直写 DMA 路径 `ipa_pdp_send_mbuf_locked()`（复用 `ipa_qmap_write_ul_hdr()`，消除 `tx_scratch` 弹性拷贝）；
    - GSI 事件排空引入 `IPA_POLL_EV_BUDGET=64` 有界 NAPI 预算 + `IPA_DB_BATCH_STRIDE=16` 批量门铃合批（减少 ~16x MMIO `EV_DOORBELL`/`CH_DOORBELL` 写入）；
    - 新增锁外预填充的 32 槽 2048 B 单簇 RX mbuf 缓存（`ipa_rx_mbuf_cache_*`，SSR 与关机时严格锁外释放，零泄漏）；
    - 新增 VoLTE 安全的自适应批量中断合并（`hw.nx789j_ipa_irq_coalesce`，连续 `pdp_ip0` 批量突发期间软件暂缓 SPI 464 重武装 `8 ms`，任意 `pdp_ip1` VoLTE RTP 在 `2000 ms` 窗口内即刻零延迟旁路，不改动硬件 `EV_CNTXT_8`）；
    - `hakios_ipa_quiesce()` 增加有界 `<= 5 ms` ISR 排空等待与 `smp2p_clock_query` 竞态保护，确保深睡/唤醒与 SSR 重启完全幂等无泄漏。
- **Wave 7（`v58-wave7`）`pdp_ip0` 批量 `ifnet_input_extended` + 暗屏 VoLTE 唤醒延迟观测 + QMAP 流控背压**：
  - **O(1) 链表单次批量上送（`hakios_ipa_v55.c`）**：`ipa_rx_batch_flush_unlocked()` 升级调用 XNU `ifnet_input_extended(ifp, head, tail, &st)` 直接移交头尾指针消除 DLIL 链表尾遍历；`IPA_RX_MBUF_CACHE_CAP` 扩至 `64`（`128 KiB` 仅 `DATA_READY` 期瞬态预分配）并引入低水位滞回补给（`IPA_RX_MBUF_CACHE_LOW_WM=48`），吸收多包聚合 QMAPv5 突发同时削减 ~16x 补给锁竞争。
  - **暗屏 VoLTE SIP `INVITE` / `pdp_ip1` 零 PII 唤醒延迟观测（`hakios_ipa_v55.c` + `HakiosBaseband.cpp`）**：SPI 464 无锁顶半部记录硬中断单调时间戳，当 `pdp_ip1` 静默 `>=500 ms` 后收到新帧时按纯 L3/L4 协议号与端口（ESP `50`、NAT-T `4500`、SIP `5060/5061`，零载荷/IP/PII）计量 IRQ→投递端到端延迟与静默唤醒次数，并在每轮轮询结束清理旧时间戳杜绝跨轮误归因；`HakiosBaseband.cpp` 同步增加 `bb_wake_obs` 零 PII 观测 `VOICE 0x002E` / `WMS 0x0001` 暗屏唤醒（`wk(...)`）。
  - **QMAP 流控背压与动态 VoLTE 上行槽位预留（`hakios_ipa_v55.c`）**：`ipa_handle_qmap_ctrl_replies()` 实装按 `mux_id` 隔离的 `QMAP_CMD_FLOW_DISABLE` / `FLOW_ENABLE` 拥塞门禁（附 `15 s` 防卡死自动解除看门狗，且 `FLOW_ENABLE` 在锁外即时触发 `tx_wake_cb`）；当 `pdp_ip1` VoLTE 活跃（`2 s` 窗口内有收/发）时自动对 `pdp_ip0` 启用 `56/64` 上行高水位背压（无通话时 `pdp_ip0` 独享全量 `64/64` 峰值吞吐），为 VoLTE RTP 与 QMAP 控制 ACK 永久保留 8 个专用 TX DMA 槽位。
- **Wave 8（`v58-wave8`）硬件安全 `pdp_ip0` 上行多 TRE 门铃合批 + 零写入只读基带验收 CLI**：
  - **SM8750 `EP 2` 硬件安全约束实证与上行门铃合批（`hakios_ipa_v55.c`）**：经核验 `AP_MODEM_TX`（`EP 2` / GSI `Ch 11`）在原厂 `ipam.ko` 与 Linux 主线均运行于 `ENDP_INIT_AGGR=BYPASS(0)`（每 TRE 严格承载 1 个 QMAPv5 帧，严禁单缓冲多帧拼接或设置 `BEI` 跳过完成事件）；Wave 8 在保持 1 帧/TRE 与 `IEOT` 精确回收不变的前提下，将 `ipa_pdp_output()` 升级为单次 `ipa_tx_lock()` 窗口内最多消费 `IPA_UL_BATCH_MAX_PKTS=8` 个 `mbuf_nextpkt` 链包，并将 `pdp_ip0`（`>=128 B`）连续大包合并至 **单次 GSI `CH_DOORBELL` MMIO**（峰值上传减少最多 8x 门铃与锁竞争），同时保证 `pdp_ip1` VoLTE RTP/SIP、QMAP 控制帧、`<128 B` 小包、`ENOBUFS` 及 `hakios_ipa_poll()` 均即时零延迟刷出；新增运行期开关 `hw.nx789j_ipa_ul_batch`（`0=off, 1=auto`）与 `w8(ub=...,vi=...)` 遥测。
  - **零写入只读基带自动化验收工具（`scripts/kernel/verify_baseband_live.py`）**：严格只读、零 `LUN 5` 触碰、零 PII 守卫，支持 `--offline-fixture all`（9 组离线正/负夹具）、`--stdin`（C 驱动真实遥测端到端管道校验）与 `--com7`（通过 `tools/hot.py` 仅执行只读 `sysctl` 采集），输出 `nx789j.baseband.verify.v1` 结构化 JSON 判决。
- **Wave 9（`v58-wave9`）只读多帧时序基带校验（`nx789j.baseband.series.v1`）+ 零外链离线 HTML/MD 清晨诊断看板**：
  - **多帧时序不变量引擎（`scripts/kernel/verify_baseband_live.py`）**：新增 `--series` / `--series-stdin` / `--com7-series <N> --interval-ms <ms>` 与 `assert_readonly_command()` 白名单守卫（拒绝一切写 `sysctl -w` / shell 元字符 / `LUN 5` / `boot_b` 路径），严格校验跨帧 IPA/QMI 计数单调性、VoLTE `pdp_ip1` 零新增 `>60 ms` 抖动、恒定 SIM 掩码下 DSDS `0x004B` 稳态防抖及零 GSI IRQ 风暴；离线夹具扩充至 **15 组**（9 单帧 + 6 多帧时序）。
  - **离线 HTML5/Markdown 诊断看板**：新增 `--report-html`（内联 SVG 吞吐/门铃合批/VoLTE 时序折线与 KPI 卡片，严格 `html.escape` XSS 防护、零外部 CDN/JS、纯 LF）与 `--report-md`，并在 `test_ipa_v55_host.py` 新增 **Suite T** 真实 4 阶段 C→Py 时序 E2E 闭环验证（同步记录 `#993` 用户态 `supportedPDPContextCount 10->4` 与 VoNR/EPS Fallback 全链路对齐结论）。
- **Wave 10（`v58-wave10`）COM6 启动/数据面只读串口审计（`nx789j.baseband.serial.v1`）+ 25,000 步 IPA 状态机 Fuzz（Suite U）**：
  - **COM6 串口回放审计（`scripts/kernel/verify_baseband_live.py`）**：新增 `--serial-log` / `--serial-log-stdin` / `--serial-profile` 与 `--offline-fixture serial-all`（自动对接 `fleet_dashboard.py --serial-log` 与 `--run-all-offline-ci`），逐字核验 `hakios_ipa_v55.c` Phase 0.1..3、SPI 464 挂载、`HW start OK`、QMI `0x0021`/`0x0022`/`DATA_READY`、`SSR` 恢复、VoLTE `QCI-1`/`pdp1 wake` 与 `HakiosBaseband` `nas_004b_tx` 18B 帧，fail-closed 拦截 `hw_start FAIL`、`gsi_irq storm`、`hw_err poll`、SMMU `fsr!=0`、DSDS `tx_4b` 丢弃、PII 泄露及 `LUN 5` 写入；支持内联 SVG 里程碑时间线 `--report-html` 与 `--report-md`（全离线夹具扩至 **23 组**：9 单帧 + 6 时序 + 8 串口）。
  - **Suite U 真实 C→Py 串口 E2E + 25,000 步状态机 Fuzz（`scripts/kernel/test_ipa_v55_host.py`）**：直接采集真实 C `ipa_log()` 冷启 + 暗屏 VoLTE 唤醒日志送入 `verify_baseband_live.py --serial-log` 闭环验真，并叠加 25,000 步确定性 ASan+LSan+UBSan 随机压测（含 4 轮中途 MPSS SSR、1–8 包 UL 合批、VoLTE 抢占、QMAP 流控 15s 看门狗与动态开关翻转，0 泄漏）。
- **Wave 11（`v58-wave11`）跨波次只读回归对比门禁 `--compare`（`nx789j.baseband.diff.v1`）+ 50,000 步 C++17 DSDS 状态机 Fuzz（Suite V）**：
  - **跨波次对比引擎（`scripts/kernel/verify_baseband_live.py`）**：新增 `--compare BASE_JSON CUR_JSON` 与 `--offline-fixture diff-all`（6 组正/负差异夹具，总离线夹具扩至 **29 组**：9 单帧 + 6 时序 + 8 串口 + 6 跨波次对比），覆盖单帧/时序/COM6 串口全三类基带契约，严格拦截 UL 门铃节省率退化、RX 缓存/合批率倒退、VoLTE 唤醒延迟/`>60ms` 抖动恶化、SMMU/SSR/GSI 风暴新增及 `LUN 5`/PII 破防（回归退出码 `2`），并支持内联 SVG 差异对照条 `--report-html` / `--report-md`（零外链、严格 `html.escape`、纯 LF）。
  - **Suite V 50,000 步 C++17 DSDS 压测（`scripts/kernel/test_ipa_v55_host.py`）**：对 `HakiosBaseband.cpp` `bb_dsds_guard` + `bb_wake_obs` 执行 50,000 步确定性 ASan+LSan+UBSan 压测，全程数学证明 `active_call_depth > 0` 期间零违规下发 `NAS 0x004B`（`#657 cmph_msim.c:L4963`）、双槽掩码零重叠、全部出站帧严格 18 B 8B-LE `TLV 0x14`。
- **Wave 12（`v58-wave12`）真实 `scripts/host/hot.py` 三级只读适配 + COM6 长数字时间戳零 PII 误报校准**：
  - **真实 `hot.py` 原始字节与 PATH 适配（`scripts/kernel/verify_baseband_live.py`）**：默认自动定位 `scripts/host/hot.py` 并新增 `--timeout` / 端口注入白名单校验（`assert_valid_com7_port`）；实现三级严格只读采集链——Tier 1 直调原生 `hot.py sysctl <key>` 原始字节流解码（剥离 `status=0:`、尾 `\x00` 与 ANSI CSI/OSC，原生解包 `SYSCTL_INT` 4B/8B 小端二进制整数并零写参数），Tier 2 自动回退 `hot.py run /var/jb/usr/bin/sh -c "export PATH=...; sysctl ..."`（剥离 `[exit=N]`），Tier 3 在缺 `/var/jb/usr/bin/sh` 时直调 `/usr/sbin/sysctl`。
  - **真机 COM6 长数字时间戳零 PII 误报校准与 31 组离线回归**：精准排除真实 COM6 19 位纳秒 epoch 时间戳、`UINT64_MAX`、小数秒、日期戳及显式内核时间/字节键（`mach_time=`/`uptime_ns=`/`ts=`/`bytes=`）的假阳性，同时保持对裸/带键 IMEI、IMSI、18–20 位 `89...` ICCID 及 USIM AID 十六进制的 100% 无条件 fail-closed 拦截；离线夹具扩至 **31 组**（含 `serial-real-com6-timestamps` 与 `serial-fail-bare-unlabeled-pii`），并在 `test_ipa_v55_host.py` 补齐 Tier 1/2/3 `mock_hot.py` 子进程协议闭环与 16 项 PII 正/负矩阵回归。
- **Wave 13（`v58-wave13`）`--com7-retries` 瞬态串口重试 + 非活跃态分级诊断（`st=5:QUIESCED` / `bb_ipa=0`）+ 100,000 步全特性耦合 IPA Fuzz**：
  - **真机非活跃态分级提示与重试（`scripts/kernel/verify_baseband_live.py`）**：呼应 `#1113` `v58-wave6` 真机 `hot.py` 洁净解析反馈，新增 `--com7-retries 0..3` 对齐 `fleet_dashboard.py` Wave 25 瞬态串口忙/超时重试（对非瞬态错如 `hot_py_not_found` 零重试）；在 `evaluate_snapshot()` 为 IPA `st=0..5` 标注状态名并输出结构化 `diagnostic_tier` + `remediation_hint`（`ACTIVE_HEALTHY` / `INACTIVE_MPSS_QUIESCED` / `INACTIVE_BB_IPA_DISABLED` / `BOOTING_HANDSHAKE_PENDING` / `HARDWARE_OR_SAFETY_FAULT`），默认 `any` 保持 fail-closed 拦截同时新增 `quiesced-safe` / `boot-idle` 显式校验档与 2 组实机模型夹具（离线夹具升至 **33/33**）。
  - **Suite U 升级至 100,000 步全特性耦合 IPA Fuzz（`scripts/kernel/test_ipa_v55_host.py`）**：联合压测 8 轮中途 MPSS SSR（显式校验中途 `HAKIOS_IPA_STATE_HW_UP` 与终态 `HAKIOS_IPA_STATE_QUIESCED` 及零内存/DMA 泄漏）、暗屏 VoLTE `pdp_ip1` SIP 唤醒脉冲、8x UL 合批、64 槽低水位 RX 缓存、QMAP 流控 15s 看门狗与动态开关翻转；叠加上游 Suite V 50,000 步 C++17 DSDS Fuzz，基带双轨确定性 ASan+LSan+UBSan 压测总计达 **150,000 步**。
- **Wave 14（`v58-wave14`）防篡改只读基带签名归档包（`nx789j.baseband.bundle.v1`）+ 7 门只读完整性审计（`nx789j.baseband.bundle_verify.v1`）**：
  - **一键自包含证据归档与 7 门防篡改审计（`scripts/kernel/verify_baseband_live.py`）**：新增 `--export-bundle DIR`、`--verify-bundle DIR`、`--require-pass` 与 `--wave-name NAME`，在单帧/时序/COM6 串口/跨波次 diff/离线夹具全模式下导出纯 LF 零外链归档目录（含 `baseband_{verdict,series,serial,diff}.json`、`baseband_report.html`、`baseband_report.md`、`bundle_manifest.json` 与 GNU `SHA256SUMS.txt`，无缝兼容 `fleet_dashboard.py --fleet-dir` / `--verify-bundle-tree` 自动发现且无 manifest 冲突）；7 门只读审计覆盖清单与核心文件校验、SHA-256 与清单双向集合绑定（拦截 `../` 路径穿越）、零未追踪文件、全文本纯 LF（`CR=0`）、HTML 零外部 CDN/零 `<script>`/内联 `<svg>`、全 JSON 只读/零 `LUN 5`/主判决一致性/全文本零 PII 守卫以及 `--require-pass` 判决门禁，并支持渲染内联 SVG 7 门审计 HTML/MD 报告。
  - **8 向量防篡改回归矩阵（`scripts/kernel/test_ipa_v55_host.py` Section 5f）**：在真实 C→Py `series.v1` / `serial.v1` / `diff-all` 导出闭环基础上，实测拦截 1 字节位翻转、未追踪恶意文件注入、重签后 CRLF 注入、重签后 `<script>`+CDN 外链注入、重签后裸 IMSI PII 注入、`../` 路径穿越、`--require-pass` 拦截 FAIL 快照及重签伪造 `bundle_manifest.overall_pass=true` 全部 8 类篡改。
- **Wave 15（`v58-wave15`）`v58-wave7` 实机中国联通 `DATA_READY` 基线固化 + `--offline-fixture bundle-all` 防篡改单命令 CI + 多波次趋势引擎（`nx789j.baseband.trend.v1`）**：
  - **真机 `v58-wave7`（`#1158`）脱敏实机基线与跨波次对比**：实机验证 `hw.nx789j_ipa_stats` 进入 `st=4 (DATA_READY)`（`ver=0x18`, `smmu=1(cb=81,pg=146)`, `tx=52/10749B d=0`, `rx=39/12944B d=0`, `pdp(v4=0x1,v6=0x2,mtu=1450/1450)`, `pdp1=22/18`, `w6 mc=39/0 [100%]`, `w7 b=30/8/3 p1w=5/2/1 [1ms 暗屏 VoLTE 唤醒]`, `w8 vi=22`），已固化脱敏夹具 `v58-wave7-live-unicom` 以及 `diff-v58w6-to-v58w7-live-recovery` / `diff-fail-v58w7-to-quiesced-regress`（离线主夹具升至 **36/36**：12 单帧 + 6 时序 + 10 串口 + 8 对比）。
  - **单命令防篡改离线 CI 与多波次演进账本**：新增 `--offline-fixture bundle-all`（零残留临时沙箱验证 4 类真实签章包 × 7 门 + 8 类独立篡改守卫全部 `CAUGHT` = **36/0 PASS**，自动直通 `fleet_dashboard.py --include-bundles` `normalize_bundle_audit()`）；新增 `--trend WAVE_PATH...` 与 `--offline-fixture trend-all`（`nx789j.baseband.trend.v1`，覆盖 `v58-w6 -> v58-w7 -> v58-w8` 恢复/提速/回归/安全越界追踪，配套零 CDN 内联 SVG 趋势曲线 HTML/MD 与签章归档导出）。
- **Wave 16（`v58-wave16`）`--trend-dir` 自然波次发现 + RFC-4180 纯 LF CSV 签章账本 + 严格 `-fno-sanitize-recover=undefined` 200,000 步基带双轨压测**：
  - **自然波次序目录发现与签章 CSV 账本（`scripts/kernel/verify_baseband_live.py`）**：新增 `--trend-dir DIR`（递归发现 `verify.v1`/`series.v1` 快照与签章包并按自然波次序 `v58-wave6 -> wave7 -> wave10` 排序）与 `--report-csv PATH`（纯 LF RFC-4180 CSV + 表格公式注入转义防护）；`TREND_SCHEMA`/`SERIES_SCHEMA` 签章归档自动导出并签章 `baseband_ledger.csv`（纳入 7 门 SHA-256 / 纯 LF / CSV 结构与零 PII 审计），`bundle-all` 扩至 **5 场景 + 8 项防篡改 = 43/0 PASS**。
  - **严格 UBSan 200,000 步耦合混沌压测（`scripts/kernel/test_ipa_v55_host.py` Suite W）**：全部 C/C++17 宿主机测试升级为严格 `-fsanitize=address,undefined -fno-sanitize-recover=undefined`，新增 Suite W 50,000 步耦合混沌 Fuzz（2 路并发只读 `hakios_ipa_format_stats()`/`get_stats()` 后台线程与主线程 6 轮 MPSS SSR、8 包 UL 合批、`ENOBUFS` 饱和唤醒、QMAP 流控 15s 看门狗、暗屏 VoLTE SIP 唤醒及动态开关翻转并行压测），叠加 Suite U 100k + Suite V 50k，基带双轨严格 ASan+LSan+UBSan 模糊压测总计突破 **200,000 步 0 故障 0 泄漏**。
- **Wave 17（`v58-wave17`）实机 `v58-wave9` COM6 `mpss-ipa:` 解析校准 + `--trend-dir` 双源去重验签 + `hakios_ipa_v55.c` C11/ARM64e SMP 零数据竞争加固（`clang-18` + `gcc 13` 双编译器 TSan 与严格 UBSan 逐字节一致）**：
  - **实机 `v58-wave9` 1.21 MB COM6 只读审计与解析校准（`scripts/kernel/verify_baseband_live.py`）**：只读回放真机 `com6_v58_wave9_20261207-094033.log` 定位并修复实机 XNU `mpss_ipa_log()` 输出 `mpss-ipa:  `（双空格）前缀未匹配的解析缺口，实机回放即刻转为 `7/7` 阶段全绿（`HW_START_OK`/`QMI_0021_OK`/`QMI_0022_OK`/`DATA_READY#1`/`QCI1_FLTR_OK`/`BB_MODEM_READY`/`4x pdp1_wake_0ms`、`zero_pii_ok=true`、`lun5_touched=false`）；固化 `v58-wave9-live-unicom`、`serial-v58-wave9-live-com6` 与 4 波次演进趋势 `trend-v58-4wave-live-silicon`（主离线夹具升至 **38/38**，`trend-all` **4/4**，`bundle-all` **43/0**），并新增 `--trend-dir` 同波次双源智能去重（已签章包恒优先于平铺 JSON）与 `--verify-signed-inputs` 7 门防篡改 fail-closed 拦截（篡改 1B 或删除 `SHA256SUMS.txt` 均拒退 `rc=2`）。
  - **TSan 实锤内核数据竞争根治与双编译器门禁（`hakios_ipa_v55.c` + `test_ipa_v55_host.py` Gate `[3d/5]`）**：通过真实 `clang-18 -fsanitize=thread` 捕获并根治两类真机级 SMP 竞态：(a) SSR 恢复期间 `hakios_ipa_poll()`/`hakios_ipa_handle_gsi_irq()`/`ipa_has_pending_events_rx_locked()` 未以 `wan_chans_up` 门控 WAN 通道且误扫同步 `IPA_CHAN_CMD_TX` 事件环导致与 `ipa_start_wan_channels()`/`ipa_submit_imm_cmd()` 并发冲突；(b) `state`/`wan_chans_up`/`tx_quiescing`/`uc_ready`/`rx_mbuf_cache_cnt`/`db_batched_saved`/`smmu_ready`/`smmu_mapped_pages`/`ul_flt_v4_cnt`/`ul_flt_v6_cnt`/`smp2p_ready`/`qmi_*`/`imm_cmds_*` 跨锁与无锁原子混用（同步消除 `hakios_ipa_get_stats()` 整结构体非原子拷贝）；门禁 `[3d/5]` 接入 **`clang-18` + `gcc 13` 双编译器 ThreadSanitizer**（Suite J 3T+3xSSR + Suite W 10k 耦合混沌+2T 只读 `sysctl` **0 data race / 0 deadlock**）及 **`gcc 13` + `g++ 13` 双编译器严格 UBSan 200,000 步压测**（与 `clang-18` 遥测输出逐字节完全一致，单轮全双编译器+TSan 消毒总步数达 **420,000+ 步**）。

---

## 二、社区与 Linux 主线上游核验（2026-12-07 实时核查）

| 上游仓库 | 最新核验提交（日期） | 关键技术结论 | 本项目吸收/处置 |
| :--- | :--- | :--- | :--- |
| **[torvalds/linux `drivers/net/ipa`](https://github.com/torvalds/linux/tree/master/drivers/net/ipa)** | `3cbfd627`（2026-08-20）`net: ipa: fix stalled modem TX queue after runtime resume`<br>`cb284914`（2026-10-31）`Fix double free of the interrupt structure on config error`<br>`1335b903`（`EV_PER_EE` v5.0+）、`de08f958`（`QTIME_TIMESTAMP_CFG`） | 明确指出 TX 队列满/挂起后若未保证唤醒事件排空将导致 Modem TX 永久卡死；中断资源在配置失败/重入析构路径易出现重复释放。 | **已吸收**：`ENOBUFS` 路径统一触发 `ipa_notify_tx_wake_unlocked()` + `tx_enobufs_wakes` 计数；`hakios_ipa_quiesce()` 幂等守卫 + ISR 在途等待 + RX mbuf 缓存锁外统一清零。 |
| **[iola1999/hackios-xnu-kernel](https://github.com/iola1999/hackios-xnu-kernel)** | `3a77e8eb`（2026-12-06）`baseband: add read-only NAS/PDC/RF probes and cellular settings entry` | 同款 SM8750 + iOS 26 平台；最新提交仍聚焦只读 NAS/PDC/RF 探测与蜂窝设置入口，尚未落地 SM8750 IPA v5.5 数据面或 VoLTE 通路。 | 持续跟踪其 `Mav25` / 设置页与低功耗提交；本项目在数据面、VoLTE、SMS 与 DSDS 防切频均已领先落地。 |
| **[UniXNU/QcomBaseband](https://github.com/UniXNU/QcomBaseband)** | `dd0199cf`（2026-11-04）`feat(coachz): add the CommCenter compatibility tool (#5)` | 面向 SC7180 / iPadOS 17 的 BSD-2-Clause 参考骨架，近 1 个月无新协议层变更。 | 早期已吸收 QMUX/QMI/IPA 干净室协议布局，不引入任何设备专属命名。 |
| **高通 SM8750 MPSS 逆向证据（`#655`/`#657`）** | `cmph_msim.c:L4963` + `NAS 0x004B` `TLV 0x14`（8B LE `uint64_t`） | 通话期间禁止下发 `NAS 0x004B`；单卡模式下空槽默认会触发 5G NR SA 紧急搜网并引发 VoLTE RTP 断流。 | **已落地**：`bb_dsds_guard` 在 `active_call_depth == 0` 门禁下自动编排 8B `TLV 0x14` `NAS 0x004B`，通话中推迟并在挂机后自动补发。 |

---

## 三、关键观测指标与后续方向

1. **运行期观测接口（零 PII）**：
   - `sysctl hw.nx789j_bb_qmi_stats`：含 `dsds(p=<policy>,sim=<pres>/<abs>,srv=<s0>/<s1>,tgt=<applied>,t=<4b_cnt>,d=<call_defer>,em=<sub1_emerg>)` 与 `wk(v=<voice_ind>,s=<wms_ind>,dv=<dark_voice_wakes>,g=<max_gap_ms>)`。
   - `sysctl hw.nx789j_ipa_stats`：含 `w6(db=<saved>,mc=<hit>/<miss>,csk=<coalesce_skips>,ew=<enobufs_wakes>)`、`w7(b=<submits>/<multi>/<max_pkts>,fc=<dis>/<en>/<drops>,wm=<volte_wm_throttles>,p1w=<wakes>/<sig>/<max_lat_ms>)` 与 `w8(ub=<ul_batches>/<db_saved>/<max_batch>,vi=<volte_imm>)`。
   - 运行期 A/B 调优开关（无需修改 `cmdline`）：`hw.nx789j_bb_dsds_policy`（`0..4`）、`hw.nx789j_ipa_irq_coalesce`（`0..1`）与 `hw.nx789j_ipa_ul_batch`（`0..1`）。
   - 一键零写只读验收：`python3 scripts/kernel/verify_baseband_live.py --offline-fixture all --json` / `--com7-series 6 --interval-ms 500 --expect-profile bulk-5g-upload --report-html baseband_report.html --report-md baseband_report.md --json`。
2. **后续演进候选**：
   - 结合 `v58-wave6`/`v58-wave7`/`v58-wave8` 实机回采的 `verify_baseband_live.py` 遥测快照，开展 5G 满载上传并发 VoLTE 通话压测、暗屏来电延迟统计与双卡弱网 `policy=1` vs `4` 功耗/抖动闭环调优。
