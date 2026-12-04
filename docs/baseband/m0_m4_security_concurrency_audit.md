# NX789J (SM8750) 基带 M0–M4 上机前独立红队安全、并发与架构审计报告

- **审计角色**：`bb-re`（独立只读红队审计 / `bb-verifier`）
- **审计范围**：`H:\nx789j-hakios-bb` 中 M0–M4 基带内核驱动、UEFI/UFS 写门控、用户态注入库、离线补丁脚本、宿主机刷机脚本，以及与 ADSP / Wi-Fi / Camera / Video / UFS `/var` 的跨子系统边界；并结合 `xiaoxin` 侧只读 23G90 (`iOS 26.6.2`) 真机二进制与 `dyld_shared_cache_arm64e` 及 XNU `dlil.c` 反汇编/源码实证核验。
- **审计目标**：在 M3 原生 `CommCenter` 与 M4 `IPA v5.5` 进入真机试跑前，彻底拦截硬件红线击穿、内核多核 UAF/死锁、畸形报文崩溃、用户态补丁静默失效、隐私泄露与跨子系统回归风险。
- **审计结论**：
  - **硬件安全红线（LUN 5 / Slot B / `modem_a` / `modem_b`）**：**核心 PASS**（三层独立硬拦截闭环，无实害击穿路径；2 项 `P2` 纵深防御收敛点）。
  - **隐私 / PII 泄露审查**：**PASS**（全仓 0 真实 PII、0 明文 IMEI/ICCID/IMSI/AID/手机号/EFS 原始字节日志或 sysctl 泄露）。
  - **真机上机硬阻断项**：共发现 **2 项 `P0`**（必须在 M3/M4 真机前修复）、**7 项 `P1`**（高风险，强烈建议上机前修复）与 **9 项 `P2`**（纵深防御与健壮性改进）。

---

## 一、总览与发现汇总表

### 1.1 六大维度判定总览

| 维度 | 审计主题 | 总体判定 | P0 | P1 | P2 | 核心摘要 |
| --- | --- | --- | ---: | ---: | ---: | --- |
| 1 | 硬件安全红线（LUN 5 / Slot B / `modem_a`/`b`） | **核心 PASS** | 0 | 0 | 2 | UFS 层 + UFSHC CDB 层 + UEFI Loader 三层独立拦截闭环；`ztecfg` 仅判重叠永不读取 |
| 2 | 并发、锁顺序与 UAF（XNU SMP / SSR / panic） | **FAIL (阻断)** | 1 | 3 | 2 | `hakios_ipa_v55.c` `g_ipa_tx_lock` 漏锁导致 SSR/quiesce 多核 UAF 与 `tx_scratch`/TX Ring 并发破坏 |
| 3 | 协议边界与畸形包加固（QMUX / QMAP / TFTP） | **CONDITIONAL** | 0 | 3 | 3 | 核心 TLV/QMAP/FAT16/路径边界安全；`WDS 0x00C7->0x0028` 响应未还原、GSI 异常 `xfer_ptr` 误回退槽 0 |
| 4 | M3 用户态补丁与注入安全（23G90 真机实证） | **FAIL (阻断)** | 1 | 0 | 1 | `b -0x30`、PAC、`shouldBoot` 慢路径、`miniamfi` 202 键 DER 合成全 PASS；但 `DYLD_INTERPOSE` 被 DSC 直跳桩岛 100% 旁路 |
| 5 | 隐私 / PII 日志与 sysctl 泄露审计 | **PASS** | 0 | 0 | 0 | 17 份核心代码/脚本全域扫描零真实 PII，且 `m2_stats` 主动清零 `aid[]` |
| 6 | 跨子系统非回归（ADSP / Wi-Fi / Camera / UFS） | **CONDITIONAL** | 0 | 1 | 1 | RPMh 6 槽聚合与 SMMU CB 隔离 PASS；`hakios_dada_wifi.c:smmu_pass()` 未持 `redwood_smmu_lock` 存在 SMR 并发覆写竞争 |

### 1.2 全量缺陷清单（按严重度排序）

| 编号 | 严重度 | 维度 | 精确位置 (`file:line`) | 一句话摘要 | 影响阶段 |
| --- | --- | --- | --- | --- | --- |
| **D2-1** | **P0** | 维度 2 | `patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c:361, 2018-2095, 2463-2467, 2651-2696, 2964-3023, 3108-3176` | `g_ipa_tx_lock` 仅覆盖 `ipa_pdp_output()`，遗漏 `hakios_ipa_quiesce()` 与 `ipa_handle_qmap_ctrl_replies()`，导致多核 UAF/MMIO unmap panic 及 `tx_scratch`/TX Ring 踩踏 | M4 上机前必修 |
| **D4-1** | **P0** | 维度 4 | `userland/inject_bb26.c:376-458`（实证：`libIPTelephony.dylib` + `dyld_shared_cache_arm64e.37` `0x2118047c0`/`0x211804b10`） | 23G90 `libIPTelephony` 通过只读 RX `adrp+add+br` 桩岛直跳 `CoreFoundation`（0 个 GOT 间接桩），`DYLD_INTERPOSE` 强制 `UseAPMediaStack=true` 在真机 100% 静默失效 | M3/M7 语音前必修 |
| **D2-2** | **P1** | 维度 2 | `patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp:1792-1799` | `hakios_bb_bridge_poll()` 忽略 `tx_fn` 返回的 GLINK `EAGAIN` 并无条件 `IOFreeData`，突发 QMI 静默丢包致 `CommCenter` 超时复位 | M3 必修 |
| **D2-3** | **P1** | 维度 2 | `patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp:848, 852, 899-913, 954, 995` | `handleRead()` 异步分支未限制 `max_len <= HAKIOS_BB_IO_FRAME_MAX` 即 `prepare()` 锁定任意大用户内存；多处先 `uint32_t` 截断后判上限 | M3 必修 |
| **D2-4** | **P1** | 维度 2 | `patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp:673-715` | `AppleBasebandPCIControlUserClient` 并发读写 `fLogsPending`/`fLogsRef` 无锁保护，存在双重异步回调与撕裂引用风险 | M3 建议修 |
| **D3-1** | **P1** | 维度 3 | `patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c:2139-2143, 2190-2252` | 上行改写 `WDS 0x00C7 -> 0x0028` 后未按 `(cid, txn)` 在下行回写还原 `0x0028 -> 0x00C7`，可能致 `CommCenter` 丢弃 Profile 修改响应 | M3/M4 必修 |
| **D3-2** | **P1** | 维度 3 | `patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c:2671-2674, 2706-2709` | 畸形 GSI Event 的 `xfer_ptr` 越出 `tre_ring` 时静默回退为 `tre_idx = 0`，误消费/重填 0 号缓冲槽 | M4 必修 |
| **D3-3** | **P1** | 维度 3 | `patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c:2062-2073` | `ipa_handle_qmap_ctrl_replies()` 缺少 QMAPv5 扩展头 `ext_guard` 循环上限及截断扩展头丢弃处理 | M4 必修 |
| **D6-1** | **P1** | 维度 6 | `patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c:961-1007, 4127` | `smmu_pass()` 未持 `redwood_smmu_lock` 且 `wifi_thread` 未检测 `mpss_probe>=5`，与 IPA/Spectra/Iris 并发分配 APPS SMMU SMR 槽位存在覆写竞争 | M4 必修 |
| **D1-1** | **P2** | 维度 1 | `patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c:784-787`；`loader/loader.c:2321-2324` | Rule 7 在未知 `lun=0xff && unit=0xffff` 且无 GUID/未命中黑名单时默认 fail-open（下游硬件层仍兜底，建议策略层收敛为 fail-closed） | 纵深加固 |
| **D1-2** | **P2** | 维度 1 | `patches/xnu-12377/added/bsd/dev/redwood_ufs.c:705-706`；`loader/loader.c:3436` | `ufs_write` 小于 4 KiB 长度传入 `count=0` 给门控日志；Loader `nx_ufshc_scsi_ex` 未将 `0x35 (SYNC CACHE)` 绑定 `block_write_requested` | 纵深加固 |
| **D2-5** | **P2** | 维度 2 | `patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp:222, 285` | 持有 `g_bb->lock` 期间调用 `IOMallocData` (`Z_WAITOK`)，高内存压力下可能拉长通道与 QRTR RX 阻塞时间 | 稳定性优化 |
| **D2-6** | **P2** | 维度 2 | `patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c:765-808, 3033-3061` | SSR 局部 quiesce 未回收单调递增的 `iova_cursor`（512 MiB 空间短期不会耗尽）；`hakios_ipa_handle_gsi_irq()` 若后续接硬中断需改工作线程 | M4 演进 |
| **D3-4** | **P2** | 维度 3 | `patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c:2415, 2554-2556` | `ipa_pdp_inject_rx()` 与 `ipa_pdp_proto_input()` 双重递增 `packets_in`/`bytes_in`，导致 RX 统计 2x 膨胀 | M4 观测准确 |
| **D3-5** | **P2** | 维度 3 | `patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp:1722-1727` | `hakios_bb_qmux_server_del()` 本地缓冲 `revoke_bufs[16]` 截断第 17..64 个失效客户端的 `CTL_REVOKE_CLIENT_ID` 通知 | M3 边缘场景 |
| **D3-6** | **P2** | 维度 3 | `patches/xnu-12377/added/bsd/dev/hakios_nx789j_tftp.c:704-715` | `pending_errs[8]` 满时静默丢弃后续 TFTP `ERROR` 回包 | 边缘场景 |
| **D4-2** | **P2** | 维度 4 | `userland/inject_bb26.c:364` | 打开 `/tmp/hakios_bb26.log` 缺少 `O_NOFOLLOW \| O_CLOEXEC` 且权限为 `0666` | 用户态卫生 |
| **D6-2** | **P2** | 维度 6 | `patches/xnu-12377/added/bsd/dev/redwood_adsp.c:676-678`；`hakios_nx789j_modem.c:8921, 9471-9475` | MPSS 多次 SSR 重启窗口或 30 ms 未调度完成即转入 `hakios_mpss_state=-1` 时，队首残留 client 2 门铃可能阻塞 ADSP `IPCC_LPASS` | 长期稳定性 |

---

## 二、逐维度深度红队审计明细

### 维度 1：硬件安全红线（LUN 5 / Slot B / `modem_a` / `modem_b`）

#### 已通过项 (`PASS` 证据)
1. **三层独立强制写入拦截（PASS）**：
   - **L1（XNU 块层门控）**：`patches/xnu-12377/added/bsd/dev/redwood_ufs.c:378-409` `ufs_efs_gate_part()` 先将 `volatile ufs_page->part[part]` 复制至栈局部结构以消除共享页 TOCTOU，再调用无锁纯函数 `hakios_bb_efs_gate_check()`。已全量挂载于 `ufs_request` (`L659`)、`ufs_write` (`L702`)、`ufs_var_write` (`L748`)、`ufs_var_write_mailbox` (`L790`)、`ufs_var_sync` (`L838`)、`ufs_open` (`L872`)、`ufs_copen` (`L914`) 与 `DKIOCUNMAP` (`L950`)。对 LUN 5 (`fsg/fsc/modemst1/modemst2/ztecfg`)、任意 `*_b`（Slot B）以及 LUN 4 `modem_a`/`modem_b` 任何写、写打开、TRIM/UNMAP 请求均硬性返回 `EROFS`/`EACCES`。
   - **L2（UFSHC UPIU/CDB 硬件层门控）**：`patches/xnu-12377/added/bsd/dev/redwood_ufshc.c:296-410` `hc_refusal_ext()` 独立于块层检查每一个原始 SCSI 命令：写操作严格要求 `write_armed == true`、`lun == 0`，仅放行 `0x2A (WRITE10)` 与 `0x35 (SYNCHRONIZE CACHE 10)`，并用无整数溢出减法 `hc_lba_span_in_window()` 同时验证编译期常量窗口 `[UFSHC_NX_VAR_ABS_FIRST, END)` 与运行期窗口 `[write_first, write_end)`。
   - **L3（UEFI / EL2 Loader 层门控）**：`loader/loader.c:2223-2330, 3412-3450, 4938-4952` 实现与内核一致的 `bb_efs_gate_eval`、`bb_efs_scsi_gate_eval` 与 `nx_ufshc_scsi_ex()` 硬锁，且在 `block_poll` (`L4938-4952`) 复用统一拒写路径。
2. **EFS 只读 RAM 影子与 `ztecfg` 隔离（PASS）**：
   - `patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c:900-1155` `hakios_bb_efs_load()` 逐字节校验 LUN 5 GPT 头及分区表项 CRC32、严格匹配 NX789J 分区 LBA/GUID；`ztecfg` 仅纳入区间不重叠检查，**零字节读取**；`hakios_bb_efs_write()` 仅修改内核 RAM 影子缓冲区，绝不触发任何 UFS 写入；锁顺序严格为 `g_efs_lock -> ufs_lock`，无锁环路。

#### 发现项

##### [P2] D1-1：策略层 Rule 7 对未知 LUN/Unit/无 GUID 请求默认 Fail-Open
- **位置**：`patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c:784-787`；`loader/loader.c:2321-2324`
- **触发路径**：当未来新增调用方构造 `req = { .lun = 0xffu, .unit = 0xffffu, .name = "custom_part", .guid = NULL }` 调用 `hakios_bb_efs_gate_check()` 时，因跳过 LUN 5 / Slot B / `modem_*` 规则，落入 Rule 7 返回 `HAKIOS_EFS_ALLOW`。虽然下游 `ufs_write_part` 与 `hc_refusal_ext()` 仍会按 LUN 0 + `/var` 窗口物理拦截（故不构成红线击穿，定级 `P2`），但策略函数本身违背 fail-closed 原则。
- **最小修复**：在 Rule 7 之前增加守卫：当 `req->lun == 0xffu && req->unit == 0xffffu` 时，若 `req->name` 不在明确允许写白名单（`userdata` / `var`）中则返回 `HAKIOS_EFS_DENY_UNKNOWN_TARGET`。

##### [P2] D1-2：`ufs_write` 小长度整数截断传入 `count=0`；Loader 未对 `0x35` 绑定 `block_write_requested`
- **位置**：`patches/xnu-12377/added/bsd/dev/redwood_ufs.c:705-706`；`loader/loader.c:3436`
- **触发路径**：
  1. `redwood_ufs.c:705-706` 在 `L718` 4 KiB 对齐检查之前以 `len / 4096ULL` 计算块数传入 `ufs_efs_gate_part()`；当 `0 < len < 4096` 时传入 `count = 0`（随后被 `L718` 拒为 `EINVAL`，但门控记录块数失真）。
  2. `loader/loader.c:3436` `nx_ufshc_scsi_ex()` 仅在 `direction == 1U` 时检验 `block_write_requested`，而 `SYNCHRONIZE CACHE(10)` (`0x35`) 为无数据阶段 (`direction == 0U`)，未被 `block_write_requested` 门控（仅刷缓存不落盘坏块，与 `redwood_ufshc.c:361` 存在口径差异）。
- **最小修复**：
  1. `redwood_ufs.c:705` 改为 `(len + 4095ULL) / 4096ULL`。
  2. `loader/loader.c:3436` 改为 `if (direction == 1U || cdb[0] == 0x35U)` 校验 `block_write_requested && lun == 0U`。

---

### 维度 2：并发、锁顺序与 UAF（XNU SMP + SSR + teardown/panic）

#### 已通过项 (`PASS` 证据)
1. **Panic / 关机 Quiesce 路径（PASS）**：`patches/xnu-12377/added/bsd/dev/hakios_nx789j_modem.c:1725-1746` `hakios_nx789j_modem_quiesce()` 严格无锁、无睡眠、无 UFS I/O，通过原子位掩码 `mpss_pas_active_mask` 关停 PAS `CORE`/`DTB`/`IPA`。
2. **IOKit 桥接回调锁顺序与无 UAF 设计（PASS）**：`patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp` 在调用 `IOMemoryDescriptor`、`sendAsyncResult64`、`messageClients`、`tx_fn`/`del_fn`、`uim_prov_cb` 前均正确释放 `g_bb->lock`；`m1_bb_uim_prov_cb` (`modem.c:7657`) 与 `m1_ipa_pdp_cb` (`modem.c:7669`) 仅对静态 BSS 原子变量执行释放语义写，绝不解引用堆 `ctx`，对 SSR/teardown UAF 及 AB-BA 死锁完全免疫。
3. **GLINK 与 TFTP 线程模型（PASS）**：`m1_bb_qrtr_tx` / `m1_bb_qrtr_del_client` (`modem.c:7625-7648`) 与 `hakios_tftp_*` 均仅在 MPSS 驻留单线程的 `mpss_m1_run()` 主循环（`modem.c:9121-9175`）及同线程清理路径（`modem.c:9453-9455`）调用，无跨线程 GLINK 环竞争；TFTP `file->refcnt` 保护活跃 session 不被 LRU 驱逐或 `unlink` 释放。

#### 发现项

##### [P0] D2-1：`hakios_ipa_v55.c` `g_ipa_tx_lock` 漏锁——多核 SSR/Quiesce UAF、MMIO Unmap Panic 与 TX Ring / `tx_scratch` 并发踩踏
- **位置**：`patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c:361, 2018-2095, 2463-2467, 2651-2696, 2964-3023, 3108-3176`
- **具体触发路径（3 条独立可复现的多核崩溃/损坏路径）**：
  1. **SSR / Teardown 多核 UAF 与 Data Abort Panic**：BSD 网络栈任意线程在 `ipa_pdp_output()` (`L2463-2467`) 持有 `g_ipa_tx_lock` 并进入 `hakios_ipa_data_send()` (`L2964-3023`) 写入 `g_ipa.modem_tx_pool.va`、`chans[IPA_CHAN_MODEM_TX].tre_ring.va` 及 GSI MMIO 门铃时，MPSS 驻留线程同时发生 SSR（`modem.c:9451` -> `hakios_ipa_quiesce(false)`）或关闭（`modem.c:9529` -> `hakios_ipa_quiesce(true)`）。`hakios_ipa_quiesce()` (`L3108-3176`) **完全未获取 `g_ipa_tx_lock`** 即停道并调用 `ipa_dma_free_mapped(&g_ipa.modem_tx_pool)` (`kmem_free`)、释放 `tre_ring` (`kmem_free`)，并在 `full_shutdown=true` 时调用 `xnu_unmap_mmio()` (`ml_io_unmap`)，且 `pdp_ip0..3` `ifnet` 仍挂接在内核协议栈中 -> 直接触发 **内核 UAF / 非法地址访问 Panic**。
  2. **QMAP 流控回包与数据面上行并发覆写 `g_ipa.tx_scratch` 与 TX Ring**：MPSS 轮询线程调用 `hakios_ipa_poll() -> ipa_drain_channel_events()` (`L2651-2696`) `-> ipa_handle_qmap_ctrl_replies()` (`L2053-2095`) `-> ipa_send_raw_qmap_frame()` (`L2018-2050`) 全程**未获取 `g_ipa_tx_lock`**：
     - 两条线程同时向同一个共享缓冲区 `g_ipa.tx_scratch` 写入数据（`L2464-2465` vs `L2083-2088`），直接破坏上行 IP 报文和 QMAP `FLOW_ENABLE/DISABLE` ACK 帧；
     - 两条线程同时修改 `g_ipa.tx_slot_busy[]`、`g_ipa.tx_slot_cursor`、`chans[IPA_CHAN_MODEM_TX].tre_wp/tre_rp` 并写 `CH_DOORBELL_0`，造成 DMA 槽位双重分配、TRE 写指针错乱与上行通道锁死。
  3. **跨线程状态撕裂**：`g_ipa.state`、`g_ipa.wan_chans_up`、`pdp->v4_up/v6_up/mtu` 在 `ipa_pdp_output`/`ipa_pdp_ioctl` 与 `hakios_ipa_quiesce`/`hakios_ipa_set_pdp_family_state` 间无锁亦无原子语义。
- **最小修复**：
  1. 在内核侧建立明确锁域：`g_ipa_tx_lock` 保护 `IPA_CHAN_MODEM_TX` 全部环/槽位状态、`wan_chans_up`、`state`（向 quiesce 迁移）及 `hakios_ipa_data_send()` / `ipa_send_raw_qmap_frame()` / `ipa_drain_channel_events(IPA_CHAN_MODEM_TX)`。
  2. 将 `ipa_handle_qmap_ctrl_replies()` 改为使用栈上局部缓冲 `uint8_t ctrl_ack[64]`（不再复用 `g_ipa.tx_scratch`），并在调用 `ipa_send_raw_qmap_frame()` 时加 `g_ipa_tx_lock`。
  3. `hakios_ipa_quiesce()` 入口先获取 `g_ipa_tx_lock`，将 `g_ipa.wan_chans_up = false` 及 `g_ipa.state = HAKIOS_IPA_STATE_QUIESCED` 置位后再停止通道并释放 `modem_tx_pool`/`tre_ring`，解锁后才执行其余清理；若 `full_shutdown == true`，先清除 `pdp_ip0..3` `IFF_UP|IFF_RUNNING`（或仅在确认 `ifnet` 不再被触发后才 `xnu_unmap_mmio`）。
  4. 对 `pdp->v4_up`/`v6_up`/`mtu` 使用 `__atomic_load_n(..., __ATOMIC_ACQUIRE)` / `__atomic_store_n(..., __ATOMIC_RELEASE)` 或统一受 `g_ipa_tx_lock` 保护。

##### [P1] D2-2：`hakios_bb_bridge_poll()` 忽略 GLINK `EAGAIN` 并无条件释放 QMI TX 帧
- **位置**：`patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp:1792-1799`
- **触发路径**：`hakios_bb_bridge_poll()` 一次从 `g_bb->txq` 弹出最多 16 帧并解锁，随后 `(void)tx_fn(...)` 丢弃错误码（当 GLINK TX FIFO 满或 Modem 侧 RX intent 暂缺时 `m1_bb_qrtr_tx()` 返回 `EAGAIN`），并无条件执行 `IOFreeData(batch[i].data, batch[i].len)`。在 `CommCenter` 冷启动瞬时并发数十条 `DMS`/`UIM`/`NAS`/`WDS` 请求时，极易触发 GLINK 背压静默丢包，引发 `CommCenter` QMI 请求 5–15 秒超时并触发 `ResetModem`。
- **最小修复**：检查 `int rc = tx_fn(...)`；当 `rc == EAGAIN` 时停止当前批发送，重新加 `g_bb->lock` 将未发出的 `batch[i..ntx-1]` 按原顺序插回 `g_bb->txq` 队首（保持 FIFO 顺序，等待下一 1 ms 轮询重试），仅在 `rc == 0` 或永久错误时释放 `batch[i].data`。

##### [P1] D2-3：`handleRead()` 异步分支未校验 `max_len` 上限 + 多处 64->32 位长度截断
- **位置**：`patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp:848, 852, 899-913, 954, 995`
- **触发路径**：
  1. `handleRead()` 异步分支 (`L899-913`) 将 `args->scalarInput[1]` 强转为 `uint32_t` 后**未校验 `<= HAKIOS_BB_IO_FRAME_MAX`**，在收到帧后直接调用 `IOMemoryDescriptor::withAddressRange(rd.user_addr, rd.max_len, kIODirectionIn, fTask)` + `prepare()`，允许用户态请求锁定高达 4 GiB 的虚拟内存页，导致物理内存耗尽或内核崩溃。
  2. `handleWrite()` (`L848`)、同步 `handleRead()` (`L906`) 等多处先将 64 位 `args->scalarInput[1]` 截断为 `uint32_t` 再与 `HAKIOS_BB_IO_FRAME_MAX` 比较（传入 `0x100000001ULL` 会截断成 `1` 绕过上限校验）。
- **最小修复**：统一先用 `uint64_t raw_len = args->scalarInput[1];` 校验 `raw_len == 0 || raw_len > HAKIOS_BB_IO_FRAME_MAX` 返回 `kIOReturnBadArgument`，再转为 `uint32_t`；异步 `handleRead()` 若允许大接收缓冲，上限同样硬限为 `HAKIOS_BB_IO_FRAME_MAX`（或按实际 `frame_len` 构造 `IOMemoryDescriptor`，仅 `prepare()` `MIN(frame_len, rd.max_len)`）。

##### [P1] D2-4：`AppleBasebandPCIControlUserClient` `fLogsPending`/`fLogsRef` 无锁竞态
- **位置**：`patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp:673-715`
- **触发路径**：用户态多线程并发调用 `externalMethod(1/2)` 与 `clientClose()` 时，无任何锁保护即读写 `fLogsPending` 与 `fLogsRef`（64 字节数组），可能导致 `sendAsyncResult64` 使用撕裂的 `OSAsyncReference64` 或对同一请求触发两次回调。
- **最小修复**：为 `AppleBasebandPCIControlUserClient` 增加私有 `IOLock *fLock`（或复用全局锁在拷贝 `OSAsyncReference64` 到栈局部副本后解锁再回调 `sendAsyncResult64`）。

##### [P2] D2-5：持有 `g_bb->lock` 期间调用可阻塞 `IOMallocData` (`Z_WAITOK`)
- **位置**：`patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp:222, 285`
- **触发路径**：`bb_ch_push_locked()` 与 `bb_queue_tx_locked()` 在持 `g_bb->lock`（互斥锁）期间调用可睡眠的 `IOMallocData(len)`。虽不会像自旋锁那样立即 panic，但在内存紧缺或 Jetsam 期间会级联阻塞所有 `CommCenter` 通道及 MPSS QRTR RX 回调线程。
- **最小修复**：先在锁外分配好节点和缓冲区，再加锁入队；若队满或通道失效则在解锁后释放。

##### [P2] D2-6：SSR 局部 Quiesce 未回收 `iova_cursor` & `hakios_ipa_handle_gsi_irq()` 若改硬中断不安全
- **位置**：`patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c:765-808, 3033-3061`
- **触发路径**：
  1. `ipa_iova_alloc()` 仅单调推进 `g_ipa.iova_cursor`；每次 SSR 局部 quiesce (`full_shutdown=false`) 重新分配 ~216 KiB WAN 池与环而未回退 `iova_cursor`。因总区间 `[0x20000000, 0x40000000)` 达 512 MiB 且 `mpss_ssr_max <= 10`，短期不会耗尽，但长期驻留应复用或重置 WAN 区间。
  2. `hakios_ipa_handle_gsi_irq()` 内部执行 `mbuf_allocpacket`、`ifnet_input` 及 QMAP 控制帧发送，目前仅由 MPSS 驻留线程轮询安全；若后续接入 GIC SPI 432 真硬中断上下文，将违反 XNU 中断上下文约束。
- **最小修复**：将 WAN DMA 池和环放在固定 IOVA 槽位复用，或在局部 quiesce unmap 对应区间并重置 WAN 子游标；若启用硬中断，IRQ handler 仅清除/屏蔽 GSI 中断并唤醒内核工作线程。

---

### 维度 3：协议边界与畸形包加固

#### 已通过项 (`PASS` 证据)
1. **QMUX TLV 清洗与长度重算（PASS）**：`patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c:1847-1933` `qmux_clean_outbound_sdu()`、`qmi_tlv_stream_valid()` 与 `qmi_tlv_find()` 每次追加 TLV（含 `WDS 0x00A2` 插入 `TLV 0x10`，`L1916-1926`）前严格检查 `out_room - w`，并在写回 16 位 SDU 长度前校验 `> 0xFFFFU` (`L1928`)，无栈/堆越界写入。
2. **QMAP 解封装与 `ifnet_input()` `mbuf` 所有权（PASS）**：
   - `patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c:1912-2015` `hakios_qmap_decap()` 完整防御 `pkt_len == 0`（防死循环）、`pkt_len > len - off`、QMAPv5 链式扩展头 `ext_guard >= 8u`、QMAPv4 8B trailer `frame_len <= 8u`、`pad >= frame_len` 及 IPv4/IPv6 版本/长度检查。
   - 经只读核验 `xiaoxin:/root/hakios-nx789j/xnu-12377/bsd/net/dlil.c:2072-2199` (`ifnet_input_common`)，XNU 在参数非法或接口卸载等失败路径均内部调用 `mbuf_freem_list(m_head)` 释放 `mbuf`；故 `hakios_ipa_v55.c:2556` 在 `ifnet_input()` 返回非 0 时不再调用 `mbuf_freem(m)` 符合 XNU KPI，**既无 `mbuf` 泄露亦无双重释放**。
3. **TFTP 路径穿越、整数溢出与 `unlink` 安全（PASS）**：
   - `patches/xnu-12377/added/bsd/dev/hakios_nx789j_tftp.c:830-863` `tftp_path_valid()` 拒绝 `..`、`\`、控制字符及超长名（`>= 192 B`）；`hakios_fat16_read_path()` (`L526`) 二次拦截 `..` 与 `depth > 16`，并用 Floyd 龟兔环检测防止恶意 FAT16 簇链死循环。
   - `RRQ`/`WRQ`/`DATA` 全部采用减法比较（`file->size - start`、`HAKIOS_TFTP_RAM_FILE_MAX - payload_len`），彻底杜绝 `seek + rsize` 或 `wr_offset + payload_len` 32 位整数回绕。
   - `unlink` 严格拒绝 `RRQ`、拒绝非 `/readwrite/` 路径，并检查 `file->refcnt > 0`，绝不触碰只读 FAT16 或 UFS。

#### 发现项

##### [P1] D3-1：`WDS 0x00C7 -> 0x0028` 上行改写缺少下行响应 `msg_id` 还原
- **位置**：`patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c:2139-2143`（上行改写）vs `2190-2252`（下行透传）
- **触发路径**：`CommCenter` 发送 Apple 私有 `WDS 0x00C7` (`ResetAndModifyProfileSettings`) 时，上行逻辑将 `msg_id` 改写为标准 `0x0028` (`WDS_MODIFY_PROFILE_SETTINGS`) 发给 Modem；Modem 返回 `msg_id = 0x0028` 的 `RESP`。但 `hakios_bb_qmux_from_modem()` 未维护在途 `(cid, txn)` 映射表将响应的 `msg_id` 改回 `0x00C7`。若 23G90 `libBasebandCommandDriversQMI` 同时校验 `(txn, msg_id)`，该响应会被丢弃，导致 APN/Profile 初始化超时卡死。
- **最小修复**：在 `hakios_bb_qmux_state` 中增加小容量在途表（如 16 槽 `(used, cid, txn, orig_msg_id=0x00C7, mapped_msg_id=0x0028)`），上行改写时登记，下行收到匹配 `(cid, txn, flag==RESP, msg_id==0x0028)` 时改回 `0x00C7` 并清除表项（客户端释放或 SSR 时清表）。

##### [P1] D3-2：畸形 GSI Event `xfer_ptr` 越界时静默回退到 `tre_idx = 0`
- **位置**：`patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c:2671-2674, 2706-2709`
- **触发路径**：
  ```c
  uint32_t tre_idx = (ev.xfer_ptr >= ch->tre_ring.iova &&
      ev.xfer_ptr < ch->tre_ring.iova + (uint64_t)ch->ring_elems * HAKIOS_GSI_RING_ELEM_SIZE)
      ? (uint32_t)((ev.xfer_ptr - ch->tre_ring.iova) / HAKIOS_GSI_RING_ELEM_SIZE)
      : 0u;
  ```
  一旦硬件异常或 SSR 瞬态产生 `ev.xfer_ptr` 越界（或未按 16 B 对齐）的 GSI Event，代码不丢弃该事件，反而强制映射到 `tre_idx = 0u`，错误递送/释放并重复投递 0 号 RX/TX 缓冲区，引发槽位错位与数据串包。
- **最小修复**：若 `ev.xfer_ptr` 不在 `[tre_ring.iova, tre_ring.iova + ring_bytes)` 或 `(ev.xfer_ptr - tre_ring.iova) % HAKIOS_GSI_RING_ELEM_SIZE != 0`，自增异常计数（`rx_drops`/`tx_drops`）并 `continue` 跳过该事件。

##### [P1] D3-3：`ipa_handle_qmap_ctrl_replies()` 缺少 QMAPv5 扩展头 `ext_guard` 上限与截断丢弃
- **位置**：`patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c:2062-2073`
- **触发路径**：在 `HAKIOS_QMAP_MODE_V5` 下，若 Modem 发来畸形 QMAP 控制帧（`HAKIOS_QMAP_FLAG_CMD | HAKIOS_QMAP_FLAG_NEXT_HDR`），且后续连续多组 8 字节扩展头均置 `HAKIOS_QMAP_V5_HDR_NEXT`，循环缺少类似 `hakios_qmap_decap()` 的 `ext_guard >= 8u` 上限保护；且当扩展头链在 `pos + 8 > pay_end` 处截断结束循环时，代码未标记非法而直接继续按控制命令头解析残留字节。
- **最小修复**：增加 `uint32_t ext_guard = 0;` 上限 `8u`，并在循环结束时验证 `more == false`（否则直接跳过该帧并增加 `rx_drops`）。

##### [P2] D3-4：`pdp_ip` 下行数据包与字节计数双重统计（2x 膨胀）
- **位置**：`patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c:2415, 2554-2556`
- **触发路径**：`ipa_pdp_inject_rx()` (`L2554-2556`) 向 `ifnet_input()` 传入 `st = { .packets_in = 1, .bytes_in = len }`（XNU `dlil` 按此计入 `ifi_ipackets`/`ifi_ibytes`），随后 DLIL 回调 `ipa_pdp_proto_input()` (`L2415`) 又显式调用 `ifnet_stat_increment_in(ifp, 1, mbuf_pkthdr_len(m), 0)`，导致所有 `pdp_ip` RX 流量统计翻倍。
- **最小修复**：删除 `ipa_pdp_proto_input()` 中重复的 `ifnet_stat_increment_in()`（保留 `ipa_pdp_inject_rx()` 传入 `ifnet_input()` 的 `st`）。

##### [P2] D3-5：`hakios_bb_qmux_server_del()` 撤销通知数组固定 16 槽位截断
- **位置**：`patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp:1722-1727`
- **触发路径**：`HAKIOS_BB_MAX_CLIENTS` 为 64，但 `hakios_bb_bridge_server_del()` 在栈上仅分配 `revoke_bufs[16]` 传给 `hakios_bb_qmux_server_del(..., 16)`；若某服务挂有 >16 个客户端同时下线，第 17+ 客户端内部被回收却未向 `CommCenter` 发送 `CTL_REVOKE_CLIENT_ID` IND。
- **最小修复**：循环分批回收（每次最多 16 条）直到返回 0，或在 `hakios_bb_qmux_server_del()` 中仅释放已生成撤销通知的客户端槽位。

##### [P2] D3-6：TFTP `pending_errs[8]` 满时静默丢弃 `ERROR` 回包
- **位置**：`patches/xnu-12377/added/bsd/dev/hakios_nx789j_tftp.c:704-715`
- **触发路径**：GLINK 背压期间连续收到超过 8 个需返回 `ERROR` 的非法请求时，`tftp_queue_error()` 无空槽即静默丢弃新 `ERROR` 包，同时仍递增 `err_tx_cnt` 外部统计（实际未发送）。
- **最小修复**：仅在成功发出或成功入队时递增 `err_tx_cnt`，满槽时单设 `err_drop_cnt` 计数以便排障。

---

### 维度 4：M3 用户态补丁与注入安全（23G90 真机实证）

#### 已通过项 (`PASS` 证据)
1. **`mk_commcenter_bb.py` `b -0x30` 双点指令补丁（23G90 真机 `CommCenter` 反汇编 PASS）**：
   - 在 `xiaoxin` 上使用 `llvm-objdump-18` 对 `/root/hakios-nx789j-bb/re/extracted/CommCenter` 完整反汇编两个函数：
     - **Site 1（`0x10008c3d0..0x10008c45c`，补丁点 `0x10008c444`，目标 `0x10008c414`）**：函数入口 `pacibsp; stp x20, x19, [sp, #-0x20]!; stp x29, x30, [sp, #0x10]`；原指令 `cbz w0, 0x10008c454` 改写为 `b 0x10008c414` 后执行 `mov w0, #0x0; b 0x10008c454`，精准汇入同一尾声 `ldp x29, x30, [sp, #0x10]; ldp x20, x19, [sp], #0x20; retab`。栈指针、被调用者保存寄存器及 PAC `pacibsp`/`retab` 完全守恒。
     - **Site 2（`...0x10008f4a0..0x10008f4f0`，补丁点 `0x10008f4d0`，目标 `0x10008f4a0`）**：`[sp, #0x18]` 上的 `std::shared_ptr` 引用已于 `0x10008f464..0x10008f46c` 释放完毕；补丁后跳至 `0x10008f4a0` 执行 `mov w0, #0x0; b 0x10008f4e0`，精准汇入同一尾声 `ldp x29..x21; add sp, sp, #0x50; retab`。零引用泄露、零寄存器污染、PAC 完全合规。
   - `mk_commcenter_bb.py` 的字节级 diff 校验严格限定除 `__LINKEDIT` 大小、`LC_CODE_SIGNATURE` 长度及 2×4 B 指令外全文件零变更。
2. **重签名 Entitlements 与 `miniamfi` DER 合成（PASS）**：
   - 核验已签名产物 `/root/hakios-nx789j-bb/userland-bb/out/CommCenter`：`host-bin/codesign` 输出槽位为 `[(0, 0xfade0c02), (5, 0xfade7171)]`（保留全部 18,030 B 原始 XML entitlements，不含原始 12,361 B slot 7 DER）。
   - 核验 `patches/xnu-12377/added/libkern/amfi/miniamfi_entitlements.cpp:203-418`：`miniamfi_copy_der_entitlements()` 对无 slot 7 的 ad-hoc 二进制实时合成 CoreEntitlements DER v1，限制为单字典键数 `<= 256`、嵌套深度 `<= 8`、输出 `<= 64 KiB`。实测 `commcenter_entitlements.plist` 顶层键数 `top_keys=202`、最大字典键数 `202 <= 256`、最大嵌套深度 `5 <= 8`，完全满足合成条件。
3. **`inject_bb26.c` PAC、`dlsym` 与 `libTelephonyCapabilities` 慢路径（23G90 真机反汇编 PASS）**：
   - `dlsym(RTLD_DEFAULT, ...)` 返回 `ptrauth_key_asia` 签名指针；`inject_bb26.c:469` 使用 `ptrauth_strip(sym, ptrauth_key_function_pointer)` 剥离 PAC 后再 `memcpy` 读指令，无地址认证异常。
   - 7 指令解码器（`ADRP`/`ADD`/`LDAPRB`/`TBZ`/`ADRP`/`LDRB`/`RET`）位域掩码与 21 位有符号页偏移解码全部精确。
   - 反汇编 23G90 `libTelephonyCapabilities.dylib` 证实 `shouldBoot` (`0x1cde1bfac`)、`shouldBlockResets` (`0x1cde1c004`) 与 `shouldPanicOnBasebandReset` (`0x1cde1c300`) 的未初始化慢路径**仅包含 `__cxa_guard_acquire` + 常量单字节写 + `__cxa_guard_release`**，无任何 MobileGestalt、IOKit 或 C++ 全局静态对象依赖，故在 `__attribute__((constructor))` 阶段先调 `fn()` 再原子覆盖 `__DATA_DIRTY` 标志字节 100% 安全。
   - `g_ap_media_key` 初始化与 `g_ap_media_active` 使用 release/acquire 原子序，`bb_log` 仅调 POSIX `vsnprintf`/`write` 且加 `pthread_mutex_t`，不存在 CF 重入死锁。

#### 发现项

##### [P0] D4-1：`DYLD_INTERPOSE` 无法拦截 23G90 `libIPTelephony.dylib` 的 `UseAPMediaStack`（DSC 只读直跳桩岛完全旁路 `__DATA,__interpose`）
- **位置**：`userland/inject_bb26.c:376-458`
- **23G90 真机实证证据**：
  1. 对 `/root/hakios-nx789j-bb/re/extracted/libIPTelephony.dylib` 执行 `llvm-objdump-18 --macho --indirect-symbols`，`CFString*` 与 `CFDictionary*` 间接符号命中数为 **`0`**（不存在可被 `dyld4` `DYLD_INTERPOSE` 改写的 `__auth_got` 槽位）。
  2. 反汇编 `ImsPrefs::UseAPMediaStack()` (`0x20db56af4`) -> `ImsPrefs::boolValue()` (`0x20db488f0`) -> `ims::CFString::set()` (`0x20da34d5c`) 与 `ims::CFDictionary::getValue()` (`0x20db5bc14`)：
     - `0x20da34db8`: `bl 0x211804b10`（`CFStringCreateWithCString`）
     - `0x20db5bc38`: `bl 0x2118047c0`（`CFDictionaryGetValue`）
  3. 直接提取 23G90 `dyld_shared_cache_arm64e.37` 中 `0x211804b10` 与 `0x2118047c0` 处的原始 ARM64e 指令：
     ```asm
     ; 0x2118047c0 (dyld_shared_cache_arm64e.37, foff=0x247c0)
     adrp x16, #-2385522688
     add  x16, x16, #1516
     br   x16
     brk  #0x1

     ; 0x211804b10 (dyld_shared_cache_arm64e.37, foff=0x24b10)
     adrp x16, #-2385526784
     add  x16, x16, #2480
     br   x16
     brk  #0x1
     ```
     两者均为**无任何 GOT 间接加载的只读 RX 直跳桩岛（direct branch island）**，`dyld4` 的 `__DATA,__interpose` 表无法改写跨 DSC 的此类直跳调用！
- **具体触发路径与影响**：在 iOS 26.6.2 (23G90) 真机上，`libIPTelephony.dylib` 调用 `CFStringCreateWithCString`、`CFDictionarySetValue`、`CFDictionaryGetValue` 时将 **100% 绕过 `libredwood26_bb.dylib` 的所有 5 个 `DYLD_INTERPOSE` 钩子**，`ImsPrefs::UseAPMediaStack()` 仍返回 `false`，导致 `IPTelephonyManager::_initialize()` 无法切至 `kRTPStackTypeAVC`（AP AVConference RTP），进而落入不可用的 Apple 私有 QMI MS `0x52` / 基带语音路径。
- **最小修复**：
  1. **首选（持久化偏好层，与 `mk_commcenter_bb.py:583` 设计对齐且零 DSC 依赖）**：查实 `ImsPrefsManager` 读取 `Internal` / `IMSConfig` 的偏好域路径（Carrier Bundle Overlay 或 `/private/var/wireless/Library/Preferences/` 下的 IMS plist），在 `root-*.apfs` 打包或 `inject_bb26.c` 构造器中写入 `UseAPMediaStack = true`（确保高于 `ImsDefaultPrefs` 默认值优先级），并在日志中通过读取 `ImsPrefs::UseAPMediaStack` 或观察 `kRTPStackTypeAVC` 确认生效。
  2. **备选（若需纯运行期生效）**：不再依赖 `DYLD_INTERPOSE` 拦截 `CoreFoundation`，改为定位 `ImsPrefs` / `ImsDefaultPrefs` 偏好读取回调或在可写用户态配置文件中预置覆盖项。

##### [P2] D4-2：`/tmp/hakios_bb26.log` 缺少 `O_NOFOLLOW | O_CLOEXEC` 且权限过宽 (`0666`)
- **位置**：`userland/inject_bb26.c:364`
- **触发路径**：`open("/tmp/hakios_bb26.log", O_WRONLY | O_CREAT | O_APPEND, 0666)` 在 `_wireless` 进程中创建全局可写文件，未加 `O_NOFOLLOW`（存在 `/tmp` 符号链接跟随风险）与 `O_CLOEXEC`（日志文件描述符可被子进程继承）。
- **最小修复**：改为 `open("/tmp/hakios_bb26.log", O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0644)`。

---

### 维度 5：隐私 / PII 日志与 sysctl 泄露审计

#### 判定：**PASS（全部审查对象均无明文隐私泄露）**

对全仓 17 个 M0–M4 内核驱动、用户态库、头文件与宿主机脚本（`hakios_bb_efs.c`、`hakios_bb_qmux.c`、`hakios_nx789j_modem.c`、`hakios_nx789j_tftp.c`、`hakios_ipa_v55.c`、`HakiosBaseband.cpp`、`inject_bb26.c`、`mk_commcenter_bb.py`、`scripts/host/*bb*.py`、`hakios_bb_bridge.h`、`hakios_bb_efs.h`）完成日志语句与长数字特征全域扫描，核查证据如下：
1. **零真实用户标识硬编码或日志输出**：未发现任何真实 15 位 IMEI、19–20 位 ICCID、15 位 IMSI、MSISDN 或 USIM AID；唯一命中的长数字仅为离线隐私卫兵单元测试使用的合成假号（`scripts/host/auto_flash_bb_m2.py:320,322`、`scripts/host/auto_flash_bb_m3.py:366`）。
2. **AID / PIN 主动脱敏**：`hakios_nx789j_modem.c:8498-8499` 在镜像至 `hw.nx789j_mpss_m2` sysctl 结构 `m2_stats` 前主动 `memset(..., 0)` 清空 `gw_pri_app.aid` 与 `slot0_first_usim.aid`；`L8076` 仅记录 `aid_len=%u`；`L8056` 仅记录 PIN 状态枚举名且硬性禁止发送 PIN。
3. **零原始报文 / EFS 字节转储**：`hakios_bb_efs.c`、`hakios_nx789j_tftp.c`、`hakios_bb_qmux.c`、`HakiosBaseband.cpp`、`hakios_ipa_v55.c` 均无十六进制转储 EFS 扇区、QMI SDU 或 IP 负载的日志路径（仅在 `modem.c:614, 903` 打印 ELF/cmd_db 4 字节魔数）；`modem.c:8206-8210` 输出的 `plmn` / `oper` 为网络侧 MCC-MNC 与运营商名，不属于用户级 PII。

---

### 维度 6：跨子系统非回归（ADSP / Wi-Fi / Camera / Video / UFS `/var`）

#### 已通过项 (`PASS` 证据)
1. **RPMh 6 槽位独立聚合（PASS）**：`patches/xnu-12377/added/bsd/sys/hakios_rpmh.h:23-29` 与 `redwood_adsp.c:1215-1337` 在 `rpmh_req_lock` 下按客户端独立维护 6 个聚合槽（`0=LEGACY(Wi-Fi/Audio)`、`1=MODEM`、`2=UFS`、`3=IRIS`、`4=SPECTRA`、`5=IPA`），ARC 取最大值、BCM 取 `sum(x)`/`max(y)`。`m1_ipa_rpmh_vote()` (`modem.c:7785-7825`) 仅撤回 `HAKIOS_RPMH_CLIENT_IPA (5)`，`mpss_m1_drop_proxy()` (`modem.c:7542-7554`) 仅撤回 `HAKIOS_RPMH_CLIENT_MODEM (1)`；且通过 `hakios_rpmh_regulator()` 投票的共享 RF/时钟 LDO（`modem.c:8806-8825`）明确永不撤票，绝不会拉垮 Wi-Fi、ADSP、GPU、Camera 或 UFS 电源/总线带宽。
2. **APPS SMMU Context Bank (CB) 与 SID 隔离（PASS）**：
   - Wi-Fi (`hakios_dada_wifi.c:975`, SID `0x1401`) 与 Audio 共享 bypass bank `banks - 1`。
   - `hakios_ipa_v55.c:970-996`（SID `0x04A0`/`0x04A2`）、`nx789j_spectra_hw.c:915-930`（Camera ICP）与 `nx789j_iris_hw.c:577-598`（Video SID `0x1940`/`0x1947`）均统一避开 `banks - 1`，从 `banks - 2` 向下扫描并跳过 `used_cbs[]`、Stage-2/TZ (`old_cbar == 0x30000`) 及已启用 (`sctlr & 1`) 的 CB，零 CB/SID 碰撞。
3. **SMEM 硬件锁协同（PASS）**：`modem.c:9479-9486` 仅在确认 `shut_core == 0`（MPSS 已完全下电）且持有与 `redwood_adsp.c:2147` 共用的 `redwood_smem_alloc_lock` 时，才清理崩溃 MPSS 残留的 TCSR hwspinlock #3，不会干扰 ADSP 或 Wi-Fi SMEM 分配。

#### 发现项

##### [P1] D6-1：`hakios_dada_wifi.c:smmu_pass()` 未持 `redwood_smmu_lock` 且未等待 `mpss_probe>=5`，存在 APPS SMMU SMR 槽位并发覆写竞争
- **位置**：`patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c:961-1007, 4127`
- **触发路径**：
  1. `hakios_dada_wifi.c:4127` 仅在 `dadampss != 0` 时等待 `hakios_mpss_state != 0`，而在 `mpss_probe=5/6`（含 `bb_ipa=1`）模式下直接跳过等待，仅固定睡眠 `20000 ms` (`L4121`) 后即调用 `smmu_pass(0x1401)`。
  2. `smmu_pass()` (`L961-1007`) **完全未获取 `redwood_smmu_lock`** 即遍历 `SMR[0..count-1]` 查找首个空闲槽 `slot` 并写入 `S2CR[slot]` + `SMR[slot]`。
  3. 若此时 `hakios_ipa_v55.c:ipa_smmu_setup()`（或 Camera `sp_smmu_setup()` / Video `iris_smmu_setup()`）并发进入 `redwood_smmu_lock` 临界区扫描 SMR 表，两侧极易选中**同一空闲槽位 `slot`** 并相互覆写，导致 Wi-Fi PCIe (`0x1401`) 或 IPA (`0x04A0`/`0x04A2`) 丧失 SMMU 映射并触发 SMMU Fault。
- **最小修复**：
  1. 在 `hakios_dada_wifi.c:smmu_pass()` 声明 `extern lck_mtx_t redwood_smmu_lock;`，在 `ml_io_map` 之后到 `smmu_pass` 返回前全程持锁（注意每个 `return` 分支解锁并考虑补全 `ml_io_unmap`）。
  2. 在 `hakios_dada_wifi.c:4127` 同步解析 `mpss_probe`，当 `mpss != 0 || mpss_probe >= 5` 时等待 `hakios_mpss_state != 0`，与 M1/M2/M4 基带启动错峰。

##### [P2] D6-2：MPSS SSR 重启窗口或终态 `hakios_mpss_state=-1` 下残留 IPCC client 2 门铃可能短暂阻塞 ADSP 门铃 FIFO
- **位置**：`patches/xnu-12377/added/bsd/dev/redwood_adsp.c:676-678`；`patches/xnu-12377/added/bsd/dev/hakios_nx789j_modem.c:8921, 9471-9475`
- **触发路径**：`redwood_adsp.c:676` 在 `hakios_mpss_state != 1` 时遇非 `IPCC_LPASS` 门铃直接 `break` 退出而不清除 `IPCC_RECEIVED`。正常停机时 `modem.c:9471-9475` 先 `IPCC_REG_DISABLE`、再置 `hakios_mpss_state = 1` + `sleep_ms(30)` 让 ADSP 排空，最后置 `-1`；但在极端调度延迟下若 30 ms 内 ADSP `doorbells()` 未运行即进入 `-1` 终态，或在连续 SSR 重启窗口（`L8921` 置 `0` 持续 1–3 s）有 MPSS 门铃占据 `IPCC_RECEIVED` 队首，排在其后的 `IPCC_LPASS` 音频门铃会被暂时挡住。
- **最小修复**：将 `redwood_adsp.c:676` 的保留条件收窄为 `if (!dada || hakios_mpss_state == 0)`（仅在 MPSS 正在冷启动/SSR 引导等待 READY 的 `0` 状态保留不清除；当 MPSS 已就绪 `1` 或已彻底下电/失败 `-1` 时均放行清理残留 client 2 门铃）。

---

## 三、上机前门禁建议（按优先级分批落地）

1. **M4 (`bb_ipa=1`) 上机前硬性门禁（2 项 P0 + 4 项 P1）**：
   - 修复 **D2-1 [P0]**（`hakios_ipa_v55.c` `g_ipa_tx_lock` 覆盖 `quiesce` + QMAP 控制回包独立缓冲 + 状态原子化）。
   - 修复 **D3-2 [P1]**（GSI `xfer_ptr` 越界跳过）、**D3-3 [P1]**（QMAPv5 控制帧 `ext_guard` 与截断检查）、**D6-1 [P1]**（`hakios_dada_wifi.c:smmu_pass()` 加 `redwood_smmu_lock` 与 `mpss_probe>=5` 等待）。
2. **M3 (`CommCenter` 原生对接) 上机前硬性门禁（1 项 P0 + 4 项 P1）**：
   - 修复 **D4-1 [P0]**（放弃依赖 `DYLD_INTERPOSE` 拦截 `libIPTelephony` intra-DSC `CoreFoundation` 调用，改为偏好 plist / Carrier Bundle Overlay 落地 `UseAPMediaStack=true` 并加运行期回读校验）。
   - 修复 **D2-2 [P1]**（`hakios_bb_bridge_poll` `EAGAIN` 重入队）、**D2-3 [P1]**（`handleRead` `max_len` 上限与 64 位先检后转）、**D2-4 [P1]**（`ControlUserClient` 加锁）、**D3-1 [P1]**（`WDS 0x00C7 <-> 0x0028` 双向映射还原）。
3. **后续纵深加固批次（9 项 P2）**：按上表顺序随常规迭代合入，优先处理 **D3-4**（RX 2x 统计）与 **D6-2**（ADSP `-1` 终态门铃清理）。
