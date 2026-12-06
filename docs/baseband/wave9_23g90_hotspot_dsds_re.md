# Wave 9 Offline RE Audit: iOS 26.6.2 (23G90) Personal Hotspot, SIM Hot-Swap & DSDS DDS Switch

## Executive Summary

- **Target baseline**: `iPhone18,1` (`V53AP`, `TelephonyProduct=0xA4`, `TelephonyRadio=0x12`, `TelephonyRadioVendor=3` Qualcomm, `Mav25` chip ID `0x001F30E1`) on iOS 26.6.2 (`23G90`) paired with SM8750 (Pakala) MPSS via `patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c` and Waves 1-8 userland overrides in `userland/inject_bb26.c`.
- **Userland patch decision**: **NO-OP on `userland/inject_bb26.c`** (`0` new `kern.bootargs`, `0` new `DYLD_INTERPOSE`, `0` new capability patches). Every baseband/QMI capability and wire protocol gate on BOTH **Personal Hotspot (tethering)** and **SIM hot-swap / DSDS DDS switch** is binary-verified clean on stock `V53AP` + Waves 1-8 + mainline `hakios_bb_qmux.c`.
- **Verifier & Diagnostics delivery**: Extended `scripts/userland/verify_bb_userland_live.py` with strictly read-only multi-sample stability verification (`--series`, `--series-stdin`, `--com7-series`, `--offline-fixture series-all`, `schema="nx789j.bb_userland.series.v1"`) and zero-CDN, zero-JS offline morning diagnostic reports (`--report-html` with inline SVG + strict `html.escape(..., quote=True)` XSS hardening, and `--report-md`), fully compatible with `scripts/cam_eval/fleet_dashboard.py` auto-discovery.

---

## 1. Personal Hotspot (Tethering) & Carrier Entitlements Audit (CN 4 Carriers)

### 1.1 CN 4-Carrier `apns` Tethering Sharing & `CarrierEntitlements` Matrix

Extracted directly from `23G90` rootfs DMG (`094-95416-090.dmg`) under `/System/Library/Carrier Bundles/iPhone/*.bundle/{carrier.plist,overrides_V53_V54_V57.plist}`:

| Carrier Bundle | PLMNs | Shared / Tethering APNs (`type-mask` bits `0x30`) | `DefaultProtocolMask` / `AllowedProtocolMask` | `UseTetheringAuthenticationOnCDMA` | `CarrierEntitlements.SupportedEntitlements` | Entitlement Auth / Endpoint |
| --- | --- | --- | --- | :---: | --- | --- |
| `CMCC_cn.bundle` | `46000/02/07/08` | `cmnet`: `0x108033` (shared Internet+Tether), `0x108032` (dedicated) | `3 / 3` (IPv4v6) | Absent (`false`) | `1024` (`0x0400`, bit 10 only; bit 0 unset) | Type 2 (`3gpp-gba`, BSF `8080`, `zdnlpz.yhdzd.chinamobile.com:8181`) |
| `Unicom_cn.bundle` | `46001/09` | `3gnet`: `0x108033` (shared), `0x100030` (dedicated) | `1 / 3` (roaming `1`) | Absent (`false`) | `3073` (`0x0C01`, bits `0,10,11`; `TetheringPhoneNumber="10010"`) | Type 1 (EAP-AKA, `es.10010.com`) |
| `ChinaTelecom_USIM_cn.bundle` | `46011` | `CTNET`: `0x108231` (shared), `0x108230` (dedicated) | `3 / 3` (IPv4v6, `_Exclude=["3GPP2"]`) | Absent (`false`) | `3121` (`0x0C31`, bits `0,4,5,10,11`) | Type 1 (EAP-AKA, `applecsb.crm.189.cn:8101`) |
| `CBN_cn.bundle` | `46015` | `cbnet`: `0x100031` (shared), `0x100030` (dedicated) | `3 / 3` (IPv4v6) | Absent (`false`) | Absent (no server gate) | None |

**PDP slot budget alignment (Wave 7 cross-check)**:
- All four CN carriers share the primary Internet APN (`cmnet`/`3gnet`/`CTNET`/`cbnet`) for Personal Hotspot via `type-mask` bits `0x30`, or open at most one dedicated tethering PDN context.
- Worst-case active concurrent PDNs (Default Internet + IMS + Tethering/MMS + Emergency/XCAP = 4) stay within Wave 7's `capabilities::ct::supportedPDPContextCount 10 -> 4` (`HAKIOS_BB_PDP_COUNT=4` == `HAKIOS_IPA_PDP_MAX = QMUX_WDS_PDP_MAX = 4`).
- `QMIBasebandSettingsDriver::allowMultiplePDNToSameAPN` (`BSP 0xE00D`) is already locally ACKed with `QMI_ERR_NONE` in `hakios_bb_qmux.c:2593`.

### 1.2 Baseband Tethering State Reporting & CDMA Auth Verification

1. **`capabilities::ct::supportsReportingTetheringStateToBaseband()`** (`libTelephonyCapabilities.dylib` `0x1cde285d4`):
   - Calls `getTelephonyRadioVendor()` (`0x1d3f8d080`) and checks `cmp w0, #0x1; cset w0, eq` (`supportsReportingTetheringStateToBasebandForVendor` @ `0x1cde28654`).
   - On `V53AP` (`TelephonyRadioVendor = 3`, Qualcomm), this natively returns **`0` (false)** — `CommCenter` does NOT report Personal Hotspot state to the baseband via `QMIBasebandSettingsDriver::sendTetheringStatus(bool)` (`0x23e20926c`).
   - **Defense-in-depth**: Even if invoked, `sendTetheringStatus(bool)` constructs **`BSP (0xE2) 0xE00F` (`SendAPStatus`)** with TLV `0x12` (`bsp::tlv::TetheringStatus`), which `hakios_bb_qmux.c:2592` already terminates locally with `QMI_ERR_NONE`.
2. **`shouldUseTetheringVerification()`** (`CommCenter` `0x100208520..0x100208714`):
   - Queries CarrierBundle key `CFString @ 0x101fe5ee0 -> "UseTetheringAuthenticationOnCDMA"` (`0x101ce760c`) via `Registry` + `ctu::cf::assign(bool&, CFBooleanRef)` (`0x1017ec720`), initializing the output byte to `0` (`strb wzr, [sp, #0x10]` at `0x100208658`).
   - None of the four CN bundles define `UseTetheringAuthenticationOnCDMA`, so legacy CDMA tethering auth is bypassed (`false`) across all CN carriers.
3. **Online Carrier Entitlements (`kCTCarrierEntitlementKeyTethering` / `CarrierEntitlements`)**:
   - `Unicom_cn` (`0x0C01`) and `ChinaTelecom_USIM_cn` (`0x0C31`) use standard HTTPS + USIM EAP-AKA (`EURSimCommandDriver::eapAkaAuth` over standard QMI UIM) over the active cellular data path.
   - Because there is zero Apple-private baseband/QMI blocker on this path, no userland bypass is added to `inject_bb26.c` (and carrier HTTPS entitlement checks remain untouched and policy-compliant).

---

## 2. SIM Hot-Swap & DSDS DDS Switch Gating Audit

### 2.1 `V53AP (0xA4)` Capability Evaluation Matrix

Verified from exact ARM64 disassembly and jump-table reads in `libTelephonyCapabilities.dylib`:

| Capability Symbol | Address | V53AP (`0xA4`, radio `0x12`, vendor `3`) Value | Impact & Verdict |
| --- | --- | :---: | --- |
| `capabilities::ct::supportsDataSubscriptionController()` | `0x1cde147b8` (`jtbl 0x1cde15a48[0x70]`) | **`1`** | Enables `DataSubscriptionController` + QMI DSD DDS switching (required for DSDS) |
| `capabilities::ct::supportsDualSIMSingleStackWithCrossMapping()` | `0x1cde13ba8` (`0xA4-0x52=0x52 >= 0x29`) | **`0`** | Confirms true Dual-Stack DSDS (no legacy single-stack cross-mapping hacks) |
| `capabilities::ct::supportsSIMMomentaryPowerDown()` | `0x1cde28660` (`vendor == 1`) | **`0`** | Disabled on Qualcomm (`vendor=3`); avoids Intel-only SIM power-cycle path |
| `capabilities::ct::supportsSimultaneousNRStandaloneInDualSIMMode()` | `0x1cde305a4` | `1 -> 0` **(Wave 6)** | Already overridden in `inject_bb26.c` to prevent DSDS dual-SA RF conflict |
| `capabilities::ct::getProvisioningProfileSupport()` / `supportedVinylSlotCount()` | `0x1cde294fc` | `1 -> 0` **(Wave 4)** | Already overridden in `inject_bb26.c`; keeps physical SIM hot-swap free of Vinyl/eSIM slot contention |
| `capabilities::ct::getRUIMDeprecationStrategy()` | `0x1cde2a638` (`jtbl 0x1cde163e8[0x68]`) | **`2`** | Deprecates legacy CDMA RUIM cleanly (matches CN USIM/ISIM only) |
| `capabilities::ct::supportsCapabilityAPN()` | `0x1cde2b814` (`jtbl 0x1cde1812c[0x52]`) | **`0`** | Standard APN profile model; no private capability-APN QMI path |

### 2.2 DSDS DDS Switch QMI Wire Protocol vs. SM8750 MPSS QDB & `hakios_bb_qmux.c`

Disassembly of `QMIDataSubscriptionCommandDriver` (`0x23e268020..0x23e26bc00`) and `QMIMav20DataSubscriptionCommandDriver` (`0x23e2018b4..0x23e203090`) in `libCommCenterMCommandDrivers.dylib`:

| QMI Service & Msg ID | Caller in `libCommCenterMCommandDrivers.dylib` | SM8750 MPSS QDB Evidence | `hakios_bb_qmux.c` Handling | Status |
| --- | --- | --- | --- | :---: |
| `DSD (0x2A) 0x0038` | `registerDataSubscriptionClient_sync` (`RegisterIndication`) | Standard Qualcomm `ds_qmi_dsd.c` | Passthrough | Clean |
| `DSD (0x2A) 0x004E` | `handleChangeDefaultDataSubscription_sync` (`0x23e269580`: `SwitchDDS` REQ + IND) | `ds_qmi_dsd.c::dsdi_switch_dds_cb`, `qmi_dsdi_generate_switch_dds_ind` | Passthrough | Clean |
| `DSD (0x2A) 0x004F` | `handleQueryCurrentDataSubscription_sync` (`0x23e268f5c`: `GetCurrentDDS` REQ) | `ds_qmi_dsd.c::dsdi_current_dds_cb` | Passthrough | Clean |
| `DSD (0x2A) 0x0050` | `registerDataSubscriptionClient_sync` (`0x23e26a084`: `CurrentDDS` IND) | `ds_qmi_dsd.c::qmi_dsdi_current_dds_ind` | Passthrough | Clean |
| `DSD (0x2A) 0x5550..0x5553` | Apple private DSD extensions | Absent on stock MPSS | Blocked (`NOT_SUPPORTED`, `hakios_bb_qmux.c:2746`) | Clean |
| `UIM (0x0B) 0x006E` | `handleConfigureSubscription_sync` (`0x23e2691d4`: `MapProvisioningSessionToSlot`) | Apple-extended UIM msg | Intercepted + M2 `0x0038` hook (`hakios_bb_qmux.c:2737,3268`) | Clean |
| `UIM (0x0B) 0x555F` | `handleConfigureUsableIccid_sync` (`0x23e2699f0`: `ConfigPhysicalSimForUnmappedOps`) | Absent on stock MPSS | Blocked (`NOT_SUPPORTED`, `hakios_bb_qmux.c:2740`) | Clean |
| `NAS (0x03) 0x0003` TLV `0x42` | `QMIMav20DataSubscriptionCommandDriver::handleSubscriptionConfigurationRegistered_sync` (`0x23e202154`) | Standard `<0x80` NAS ind reg TLV | Monotonic per-sub OR-merge (`hakios_bb_qmux.c:3487`) | Clean |
| `NAS (0x03) 0x00EB` / `0x00EC` | `QMIMav20DataSubscriptionCommandDriver::sendDisableIccidCommand_sync` (`0x23e202648`) | Absent on stock MPSS | Blocked (`NOT_SUPPORTED`, `hakios_bb_qmux.c:2706`) | Clean |

**Fail-safe proof on `NAS 0x00EB` (`DisableIccid`)**:
- Disassembly of `sendDisableIccidCommand_sync`'s completion block (`0x23e202f80..0x23e203090`) proves that any non-zero QMI error (`ldr w20, [x1, #0x4]; cbz w20, ...`) logs `"Disable ICCID request failed, error %d (%s)"` (`0x23e3e8db5`) and immediately invokes the stored `std::function<void(std::optional<std::string>)>` callback with `std::nullopt` (`strb wzr, [sp, #0x18]`) and clears the callback slot (`0x23e203018`). Zero hang, zero abort, zero crash.
- Furthermore, `hakios_bb_qmux.c` already implements `NAS 0x0045` (`BindSubscription`) 2-port shared pooling (`0x41BE`/`0x41BF`, lines `3351-3416`) and `NAS 0x004B` (`SetDualStandbyPref` 8-byte LE TLV `0x14`, lines `1798-1821`), preventing `QMI_ERR_CLIENT_IDS_EXHAUSTED` during dual-SIM DDS transitions.

### 2.3 SIM Hot-Swap QMI Wire Protocol (`EURSimCommandDriver`)

Disassembly of `subscriber::EURSimCommandDriver` (`0x23e2cc854..0x23e2d020c`):
- **`init_sync()` (`0x23e2cc854`)**:
  - Registers IND handlers for standard Qualcomm **`UIM 0x0032`** (`CardStatusChange::Indication`), **`UIM 0x0033`** (`Refresh::Indication`), and receive-only **`UIM 0x00F1`** (`CardDebounceStatus::Indication`, matching SM8750 MPSS QDB `uim_hotswap.c:uim_hotswap_slot_debounce_timer_expiry_cb`).
  - Sends Apple private **`UIM 0x5558`** (`0x23e2ccbcc`, Vinyl/HardwareSlot probe) -> cleanly terminated with `NOT_SUPPORTED` by `hakios_bb_qmux.c:2740`, falling back gracefully under Wave 4 `supportedVinylSlotCount -> 0`.
  - Sends standard Qualcomm **`UIM 0x002E`** (`EventReg`) and **`UIM 0x002F`** (`GetCardStatus` in `queryStatus()` @ `0x23e2cd928`) -> passed through cleanly to SM8750 MPSS (`uim.c` / `uim_hotswap.c` / `qmi_uim.c`).
- **ICCID/IMSI re-activation on hot-swap**:
  - When a replacement SIM is inserted, `hakios_bb_qmux.c:3016-3040` passively captures `UIM 0x0020` (`ReadTransparent` for `EF_ICCID 0x2FE2` / `EF_IMSI 0x6F07`) per slot (`slot 0` & `slot 1`), detects byte changes (`memcmp != 0`), and automatically re-emits `BSP 0xB00C` ActivationRegister IND (`hakios_bb_qmux.c:3957-3971`) with zero plaintext PII logging.
  - **Advisory note for live soak (no userland change needed)**: On physical SIM removal *without* re-insertion, `EURSimCommandDriver` tracks `CARD_STATE_ABSENT` directly from standard `UIM 0x0032` IND from MPSS; `hakios_bb_qmux.c` retains the cached `iccid_valid_mask` bit until re-insert or SSR. Worth verifying in live hot-swap soak tests that removing a SIM cleanly drops `CommCenter` service state without stale `BSP 0xB00C` state interfering.

---

## 3. Wave 9 Verifier Extension (`scripts/userland/verify_bb_userland_live.py`)

To support automated overnight stability soaking, COM6 boot-log replay, cross-wave regression gating, and morning review in `scripts/cam_eval/fleet_dashboard.py`:

1. **Multi-sample time-series verification (`schema="nx789j.bb_userland.series.v1"`)**:
   - CLI entrypoints: `--series PATH` (JSON array / NDJSON / `--- SAMPLE ---` delimited blocks), `--series-stdin`, `--com7 COM7 --com7-series N [--interval-ms 500]` (`2 <= N <= 60`, strictly limited to `ALLOWED_READONLY_COM7_CMDS`), and `--offline-fixture series-all` (2 healthy soak suites + 4 negative soak fault fixtures).
   - Enforces: `len(samples) >= 2`, 100% per-sample single-shot pass, zero PII (`zero_pii_ok=true`), zero silent `CommCenter` PID restarts (`pid` & `commcenter_init_count` invariant across all samples), zero new CrashReporter `.ips`/`.crash`, zero new fail-closed warnings, steady Wave 1-8 capability/policy flags, and monotonic non-decreasing `ims_patches.count` / `verify_guard_skips` with non-regressing Belt #2 `rtp_alias`.
2. **COM6 boot/serial log replay audit (`schema="nx789j.bb_userland.serial.v1"`)**:
   - CLI entrypoints: `--serial-log PATH` and `--offline-fixture serial-all` (2 healthy serial captures + 4 negative guards: `CommCenter` fatal crash/PAC fault, fail-closed prologue mismatch, forbidden Wave 6/7/8 boot-args, and PII leak).
   - Auto-discovered by `fleet_dashboard.py` in both `--run-all-offline-ci` (`:serial-all`) and `--serial-log` replay mode.
3. **Cross-wave regression comparison gate (`schema="nx789j.bb_userland.diff.v1"`)**:
   - CLI entrypoints: `--compare BASE_JSON CAND_JSON` and `--offline-fixture diff-all` (2 healthy steady/improved pairs + 5 negative regression traps: capability override lost, new crash, `CommCenter` silent restart, PII leak, and `CommCenter` hang/disappearance).
   - Returns exit code **`2`** on any detected regression (`verdict="REGRESSION"`, `regression=true`), `0` on `NO_REGRESSION` / `IMPROVED`.
4. **Offline zero-CDN, zero-JS morning diagnostic reports (`--report-html PATH`, `--report-md PATH`)**:
   - Renders self-contained HTML5 with inline `<svg>` charts (per-sample timeline chart for `series.v1`, side-by-side BASE vs CAND delta bars for `diff.v1`, KPI pass-ratio gauge for `verify.v1` / `serial.v1`) and pure-LF Markdown summaries while keeping stdout 100% pure JSON.
   - Zero `<script>`, zero `http://`/`https://` assets, pure LF (`CR=0`), and strict `html.escape(str(x), quote=True)` on every dynamic field to block HTML/XSS injection.
5. **Real `scripts/host/hot.py` COM7 transport & `fleet_dashboard.py` integration**:
   - Replaces legacy non-existent `hot.py exec` calls with strictly read-only native `scripts/host/hot.py` primitives verified against `userland/hotd.c`: `pull /tmp/hakios_bb26.log <tmp>` (primary, binary-clean CRC32 transfer with automatic `run /var/jb/usr/bin/sh -c` fallback), `ps` (`OP_PS` `PID\tPPID\tCOMM` fallback when `ps aux` is unavailable), `sysctl kern.bootargs` (strips trailing `\x00` and rejects `status!=0` errors with shell fallback), and `run /var/jb/usr/bin/sh -c "export PATH=/var/jb/usr/sbin:/var/jb/usr/bin:..."` (stripping `[exit=N]` trailers).
   - `--offline-fixture` uses `metavar="FIXTURE"` with 80-column wrap-safe `--help` text so `fleet_dashboard.py` (`--run-all-offline-ci [--include-diffs]`, `--run-live-com7`, `--serial-log`) reliably auto-discovers `:all`, `:series-all`, `:serial-all`, `:diff-all`, `:com7`, `:com7-series`, and `:serial-log`.
