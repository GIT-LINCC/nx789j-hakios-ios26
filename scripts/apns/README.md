# NX789J APNs Courier 桥接与机内 Token 工具链

本目录提供一套**Clean-Room 独立实现、零内置秘密、可审计**的 APNs 签发、Courier 客户端与 NX789J 机内 Token 工具链，完整免 SEP iCloud 与原生独立 APNs 架构及跨项目移植指南见 **[docs/icloud_apns_guide.md](../../docs/icloud_apns_guide.md)**。

## 合规与安全红线
2. **严禁提交任何秘密至 Git**：激活私钥、生成的 `base-token.bin`、`scoped-token.bin` 以及十六进制 APNs Token 均为敏感凭据，必须保存在仓库外受保护目录（如 `$HOME/.local/share/nx789j-apns/`），严禁提交或粘贴至公开日志。
3. **强制 TLS 校验**：客户端固定开启服务端证书与主机名校验（`courier.push.apple.com:5223`，ALPN `apns-security-v3`），不提供关闭证书校验的开关。
4. **默认不回显完整 Token**：无论是宿主机 `apns_courier_bridge.py` 还是机内 `redwood_bio_ctl apns-token`，标准输出与 `metadata.json` 均仅展示长度、前 4/后 4 位脱敏预览与 SHA-256 摘要。

---

## 机内接口约定（与 `icloud-auth-core` 对齐）

- **持久化路径**：`/private/var/hakios_sapd/apns_token.txt`
- **文件格式**：单行小写十六进制字符串（长度 `64..128` 且为偶数，常见 64 hex = 32 字节标准 APNs device token），权限 `0644`（属主 `501:501` 以便 `root` 与 `mobile` 进程读取）。
- **机内 CLI 控制命令**（`/redwood/bin/redwood_bio_ctl`）：
  - 查看状态（脱敏）：`redwood_bio_ctl apns-token status`
  - 原子写入校验：`redwood_bio_ctl apns-token set <64..128_even_hex>`
  - 清除配置：`redwood_bio_ctl apns-token clear`

---

## 三种运行模式

### 模式 A：自有激活证书直连 Courier 派生并一键注入

使用本人自有设备的激活 X.509 证书与匹配的 RSA 私钥（支持 DER 或 PEM，需安装 `cryptography` 或系统 `openssl` CLI）连接 `courier.push.apple.com:5223`，派生 `base-token` 与指定 topic（默认 `com.apple.apsd`，常用还包括 `com.apple.akd`、`com.apple.icloud.fmfd`）的 `scoped-token`，并一键安全推送至机内：

```bash
python3 scripts/apns/apns_courier_bridge.py derive \
  --cert /secure/path/identity.der \
  --key /secure/path/activation-private.der \
  --topic com.apple.apsd \
  --extra-topics com.apple.akd com.apple.icloud.fmfd \
  --state-dir /secure/path/apns-state \
  --inject
```

- 默认 `--inject` 通过受保护临时文件 + `scripts/host/hot.py push` 写入 `/private/var/hakios_sapd/apns_token.txt`，避免敏感 token 出现在宿主机或机内进程命令行参数中，随后自动调用 `redwood_bio_ctl apns-token status` 校验。
- 如本机系统信任库未包含 Apple Root CA，可通过 `--ca-file /secure/path/AppleRootCA.pem` 显式指定。

### 模式 B：手动导入自有设备合法 APNs Token

已有本人合法设备的 64..128 位十六进制 APNs Token 时，可直接校验并写入机内（推荐 `--token-file` 或 `--stdin` 避免 shell 历史留痕）：

```bash
python3 scripts/apns/apns_courier_bridge.py import-token \
  --token-file /secure/path/my_apns_token.txt
```

支持 `--dry-run` 仅离线验证格式与脱敏预览而不触碰设备。

### 模式 C：监听推送帧与二期转接雏形

连接 Courier，订阅指定 topic、发送保活、接收匹配推送帧并回发 Receipt (`0x0b`)，同时将脱敏元数据记录至 JSONL，并可通过 `--forward-cmd` 将原始载荷交给二期本地桥接程序（例如经 `hot.py tunnel` 转发至机内 `apsd` 代理）：

```bash
python3 scripts/apns/apns_courier_bridge.py listen \
  --cert /secure/path/identity.der \
  --key /secure/path/activation-private.der \
  --topic com.apple.apsd \
  --state-dir /secure/path/apns-state \
  --log-jsonl /secure/path/apns-events.jsonl \
  --timeout 120 \
  --max-events 0
```

---

## 四、虚拟机 macOS / 老 Intel Mac 实战步骤（历史手动回退与对照方案）

> **重要更新（Stage C 100% 零虚拟机里程碑已实机验收）**：从 `t155-w70-zero-vm-apns-r1`（`redwood_nacd v1.1.0`）起，**Apple ID 登录/退登、App Store FairPlay、iCloud 同步与原生独立 APNs 推送均已 100% 脱离 macOS 虚拟机**——机内 `com.redwood.nacd` 会在首次开机缺失或临期（`<= 30` 天）时，自动从 Apple 官方 CDN HTTP Range 抽取校验 `apsd_26A434`、调用 Unicorn W^X 签名并向 `albert.apple.com` 签发 1 年期 `apns_identity.p12`（支持 `--apns-status` / `--mint-apns` 及 `GET /v1/apns/status`、`POST /v1/apns/mint`）。本节的 macOS `mint_macos_apns_identity.sh` 与 `macos_nac_relay` 仅保留作离线手工回退或跨机对照调试方案（详见 [docs/icloud_apns_guide.md](../../docs/icloud_apns_guide.md)）。

如果您有一台已正常登录 iCloud 的虚拟机 macOS（VMware / QEMU / 黑苹果）或老款 Intel Mac，可利用它完成 **Stage 3 一次性 APNs 身份签发 / Token 探测**（以及在手动回退场景下充当 4.2 节 `AAAbsintheSigner` 中继；完成后即可永久关闭 macOS）。

### 4.1 探测并安全导出 macOS APNs 证书或活跃 Token

将 `scripts/apns/` 拷贝至 macOS（仓库外目录），使用 `sudo` 运行只读诊断（macOS 15+ 的推送设备证书位于 `/Library/Keychains/apsd.keychain`，颁发者 `APPLE IPHONE DEVICE CA`；`apsctl status` 需要 root 权限读取 `production` 段活跃 Token）：

```bash
sudo python3 macos_apns_probe.py
```

- **推荐路径（Stage 3 原生独立 APNs，签完即可永久关闭虚拟机）**：
  在已关闭 SIP（`csrutil status` 为 `disabled`）的 macOS 15 虚拟机或旧 Mac 上，将 `macos_apns_mint.m` 与 `mint_macos_apns_identity.sh` 拷贝至仓库外目录执行一键隔离签发（全程使用独立临时钥匙串，**零触碰 `/Library/Keychains/apsd.keychain`**，退出自动清理中间私钥）：
  ```bash
  chmod +x ./mint_macos_apns_identity.sh
  ./mint_macos_apns_identity.sh --out-dir "$HOME/.local/share/nx789j-apns"
  ```
  将生成的 `apns_identity.p12`（`0600 mobile:mobile`）推送至 NX789J `/private/var/hakios_sapd/apns_identity.p12`（同时放一份到 `/private/var/mobile/Library/ApplePushService/apns_identity.p12`）并执行 `redwood_bio_ctl apns-token clear`，NX789J 原生 `apsd` 即可脱离虚拟机独立直连 `courier.push.apple.com:5223`（详参 [docs/icloud_apns_guide.md](../../docs/icloud_apns_guide.md)）。
- **备用路径（模式 B，无需关 SIP，仅用于 Stage 1 `akd` 静态 Token）**：
  若无法关闭 macOS SIP，`/Library/Keychains/apsd.keychain` 私钥受不可导出/ACL 保护（`SecKeychainItemExport: The contents of this item cannot be retrieved`），但 `apsctl status` 的 `production` 段已直接提供 `com.apple.ak.aps`（topic `com.apple.idmsauth`）的合法 32 字节（64-hex）APNs Token：
  ```bash
  sudo python3 macos_apns_probe.py --port-name com.apple.ak.aps --write-token-file /tmp/my_apns_token.txt
  # 传回 Windows 宿主机后执行模式 B 导入 NX789J：
  python3 scripts/apns/apns_courier_bridge.py import-token --token-file my_apns_token.txt
  ```
- **脱离虚拟机直连 Courier（模式 A）**：
  如果使用的是具备 `kSecAttrIsExtractable=1` 可导出 RSA 私钥的自有设备激活身份（或软件钥匙串可导出），可通过 `--export-dir` 安全导出：
  ```bash
  sudo python3 macos_apns_probe.py --export-dir "$HOME/.local/share/nx789j-apns"
  ```
  成功导出 `identity.der` 与 `activation-private.der`（`0600`）后即可按上文模式 A 运行 `apns_courier_bridge.py derive --inject`。
- **二期实时推送转发（不导出 `apsd.keychain` 私钥）**：
  若后续需要持续接收实时推送，可在 macOS 侧运行轻量 `APSConnection` 客户端订阅目标 topic，经 `hot.py tunnel` 转发推送载荷至 NX789J，既遵守 macOS 钥匙串隔离边界又无需提取私钥。

### 4.2 编译并运行 macOS `AAAbsintheSigner` 签名中继（历史手动回退方案）

> **提示**：`v59+` 镜像已默认内置机内零虚拟机 `com.redwood.nacd` 守护进程，日常登录/续签无需执行本节。仅当您在旧版本或调试对照中需要人工外挂 macOS 签名中继时，才按以下步骤启动 `macos_nac_relay`（并记得先停用机内 `com.redwood.nacd` 以免覆盖 `nac_signer.conf`）。

1. **在 macOS 上编译并自检**（支持 `x86_64` 与 `arm64`，可选 `--universal`）：
   ```bash
   chmod +x build_macos_nac_relay.sh
   ./build_macos_nac_relay.sh
   ./macos_nac_relay --self-test
   # 预期输出：NAC_RELAY_SELF_TEST=PASS sig_bytes=... sha256_8=... elapsed_ms=...
   ```
2. **启动本地 loopback 中继**（默认绑定 `127.0.0.1:19836`，自动生成一次性随机 nonce）：
   ```bash
   ./macos_nac_relay --port 19836
   ```
   （也可通过 `RW_NAC_NONCE=<8..128安全ASCII> ./macos_nac_relay --port 19836` 指定固定会话 nonce。）
3. **建立从 NX789J `127.0.0.1:19836` 到 macOS `127.0.0.1:19836` 的反向转发**（经 Windows `hot.py tunnel 2222 127.0.0.1:22` + SSH 反向隧道）：
   ```bash
   # 在 macOS 上（通过 Windows 转发的 2222 端口连接 NX789J）：
   ssh -N -R 19836:127.0.0.1:19836 -p 2222 root@<Windows局域网IP>
   ```
4. **在 NX789J 机内写入 root 属主的 `/private/var/hakios_sapd/nac_signer.conf`（权限 `0644 root:wheel`，以便 `mobile` 身份运行的 `accountsd`/`Preferences` 可读且满足非组/全局可写安全门禁）**：
   ```ini
   endpoint=127.0.0.1:19836
   nonce=<与 macos_nac_relay 一致的 nonce>
   diag=1
   ```
5. 在 NX789J 上完成一次「设置 → 登录 Apple 账户」（或按需续签）；账号与 token 成功落盘后，删除 `/private/var/hakios_sapd/nac_signer.conf` 并关闭 `macos_nac_relay` 与虚拟机即可独立运行（日常续签、存储空间与 CloudKit 同步由 `76cb8bb` 全链路对齐独立维持，无需再开虚拟机）。

- **关于 `albert.apple.com` 自签 Push 证书（`albert_push_cert.py`）的 2026-09+ 服务端边界**：
  仓库提供 Clean-Room 实现的 `albert_push_cert.py`（本地生成 RSA 密钥对 + CSR 向 `albert.apple.com/deviceservices/deviceActivation` 请求签发，需外部 `--fairplay-cert-chain-file`，零内置证书链）。经实测与上游 `JJTech0130/pypush#108`（2026-11-20）核实：**自 2026 年 9 月起苹果 `albert.apple.com` 已强制校验有效 `FairPlayCertChain` 与 `FairPlaySignature`**（缺链返回 HTTP 200 空 `<dict/>`，旧链或无效签名返回 `SIGNATURE_VERIFICATION_FAILED`）。因此**纯无真实 FairPlay 签名私钥的新设备注册已失效**；脱离虚拟机直连 `courier.push.apple.com:5223`（模式 A）需使用自有合法物理设备上已签发且可导出的 `identity.der` + `activation-private.der`，否则推荐使用模式 B（`import-token`）或虚拟机本机 `APSConnection` 转发。

---

## 离线单元测试

无需网络、无需真实证书与真机即可验证帧编解码、hex 校验/脱敏、Mock Courier 握手/重连/订阅/回执、原子持久化、安全注入与零秘密/纯 LF 约束：

```bash
python3 -m unittest discover -s scripts/apns -p "test_*.py" -v
```
