# Wave 7 — iOS 26.6.2 (23G90) MMS Multi-PDP & VoNR / EPS Fallback Offline RE Report

> Target hardware: **NX789J (SM8750 / Pakala, MPSS.DE.7.0-02024.3-PAKALA_GEN_PACK-1.82720.97)** running iOS 26.6.2 (`23G90`) with `V53AP` (`iPhone18,1`) identity (`Mav25`, `HAKIOS_BB_MAV25_CHIP_ID = 0x001F30E1`).
> Audited read-only binaries on `xiaoxin`: `CommCenter`, `libCommCenterMCommandDrivers.dylib`, `libTelephonyCapabilities.dylib`, `libTelephonyUtilDynamic.dylib`, `libIPTelephony.dylib`, `094-95416-090.dmg` Chinese carrier bundles (`CMCC_cn`, `Unicom_cn`, `ChinaTelecom_USIM_cn`, `CBN_cn`), SM8750 MPSS QDB (`/tmp/nx789j_modem/qdb/main.bin`), and live Unicom VoLTE trace (`v22_141`).

---

## 1. Verified `V53AP` (`iPhone18,1`) / `Mav25` Identity & Capability Matrix

Binary evidence from `libTelephonyUtilDynamic.dylib` board table (`0x1aaf5d0a8`, `(uint32_t num, uint32_t letter)` pairs; `V53 = (0x35, 'V')` at `0x1aaf5d338`, index 82 -> `__TelephonyRadiosDetermineRadio @ 0x1aaf10144`) and `libTelephonyCapabilities.dylib` (`sChipID @ 0x1cde3d5b0`):

| Property / Capability | Symbol / Address | 23G90 Stock Value (`V53AP`) | Wave 7 Action |
| --- | --- | --- | --- |
| `TelephonyProduct` | `__TelephonyRadiosDetermineRadio` | **`0xA4` (`164`)** (`V54=0xA5`, `V57=0xA6`) | Read-only baseline |
| `TelephonyRadio` / Vendor | `__TelephonyRadiosDetermineRadio` | **`0x12` (`18`)** / **`3` (Qualcomm)** | Read-only baseline |
| `sChipID(0x12)` | `0x1cde3d5b0` | **`0x001F30E1` (`Mav25`)** | Matches `HAKIOS_BB_MAV25_CHIP_ID` |
| `supportedPDPContextCount()` | `0x1cde14468` (framed `u64`, guard `0x1ed0ab288`, val `0x1ed0ab280`) | **`10`** (`sSupportedPDPContextCount @ 0x1cde2b7dc`) | **Override `10 -> 4` in `CommCenter` (`HAKIOS_BB_PDP_COUNT`, default `4`, `0` disables)** |
| `shouldUseLastPDPsForHighPriorityMedia()` | `0x1cde142f4` | **`0` (FALSE)** (only `radio == 4 \|\| 0x10` Intel ICE) | Keep untouched (sequential front-allocation `pdp_ip0..N-1`) |
| `supportsVoNR()` | `0x1cde2fdd0` -> `sSupportsVoNR(0xA4) @ 0x1cde2fe4c` | **`1` (TRUE)** (`bit 50` of `0x08ff0678f03c040f`) | **Keep untouched (REQUIRED for NR VoPS/EMC & IMS VoNR)** |

---

## 2. Target A — Chinese Carrier MMS APN & Multi-PDP Activation Audit

### 2.1 Chinese Carrier Bundle APN & MMS Proxy Matrix (23G90 `094-95416-090.dmg`)

All three MMS-capable Chinese carriers require a **dedicated MMS APN (`type-mask = 4`)** routed through an IPv4 carrier HTTP proxy, separate from default Internet (`pdp_ip0`) and IMS (`pdp_ip1`):

| Carrier Bundle (`V53` merged) | Internet APN (`type-mask`, IP) | MMS APN (`type-mask=4`, IP) | IMS APN (`0x20000`, IP) | `MMS` Plist (`MMSC` / `Proxy` / `MaxMessageSize`) |
| --- | --- | --- | --- | --- |
| `CMCC_cn.bundle` | `cmnet` (`0x108033`, IPv4v6) | **`cmwap`** (`DefaultProtocolMask=3`, `AllowedProtocolMask=3`, IPv4v6) | `IMS` (IPv4v6) | `http://mmsc.monternet.com` / `10.0.0.172:80` / `307200` |
| `Unicom_cn.bundle` | `3gnet` (`0x108033`, Def IPv4 / Allow IPv4v6) | **`3gwap`** (Default IPv4) | `ims` (IPv6-only `AllowedProtocolMask=2`) | `http://mmsc.myuni.com.cn` / `10.0.0.172:80` / `307200` |
| `ChinaTelecom_USIM_cn.bundle` | `CTNET` (`0x108231`, IPv4v6) | **`CTWAP`** (`DefaultProtocolMask=3`, `AllowedProtocolMask=3`, IPv4v6) | `ims` (IPv4v6) | `http://mmsc.vnet.mobi` / `10.0.0.200:80` / `307200` |
| `CBN_cn.bundle` | `cbnet` (`0x108033`) | *(None — no `type-mask=4` APN)* | `IMS` | *(No `MMS` dictionary in bundle)* |

### 2.2 Finding A-1 (Surgical Userland Fix): PDP Context Slot Count Mismatch (`10` vs Kernel `4`)

1. **`mux_id` / `pdp_ip` Geometry**:
   - In `libCommCenterMCommandDrivers.dylib`, `QMIDataContextIPBase::bindDataPort_block_invoke.116 @ 0x23e2f62ac` maps every PDP context 1:1 to `mux_id = contextIndex + 1` (`pdp_ip0 -> mux_id 1`, ..., `pdp_ip9 -> mux_id 10`).
   - On NX789J, the kernel IPA / QMUX bridge hard-caps `HAKIOS_IPA_PDP_MAX = QMUX_WDS_PDP_MAX = 4` (`patches/xnu-12377/added/bsd/sys/hakios_ipa_v55.h:72`, `hakios_bb_qmux.c:726`), exposing exactly 4 BSD interfaces (`pdp_ip0..pdp_ip3 <-> mux_id 1..4`). In `hakios_bb_qmux.c:1162`, `qmux_wds_note_host_req()` silently ignores any `WDS 0x00A2 BindMuxDataPort` with `mux_id > 4`.
2. **Failure Mode Under Multi-PDP / DSDS + MMS**:
   - Because `V53AP` returns `capabilities::ct::supportedPDPContextCount() = 10` (`shouldUseLastPDPsForHighPriorityMedia() = false`), `CommCenter` spawns 10 `QMIDataContext` objects (6 dead slots / up to 12 unused WDS clients).
   - When 4 contexts are already active (e.g., `pdp_ip0` SIM1 Internet + `pdp_ip1` SIM1 IMS + `pdp_ip2` SIM2 IMS + `pdp_ip3` Hotspot/Ut/ePDG), requesting MMS (`cmwap`/`3gwap`/`CTWAP`) allocates **`pdp_ip4` (`mux_id = 5`)**, which has no kernel BSD `ifnet` and is silently dropped by `hakios_bb_qmux.c`, causing silent MMS send/receive timeouts.
3. **Complete Caller Safety Proof (`10 -> 4` 100% Safe)**:
   - `libTelephonyCapabilities.dylib!sSupportedPDPContextCount @ 0x1cde2b7ac` natively returns `2`, `5`, `6`, `8`, or `10` across Apple products.
   - Audited **all 21 call sites (12 functions)** in `CommCenter` (`0x100020368`, `0x1000948bc/c8`, `0x10016cd4c/58`, `0x10016dc88/94`, `0x1003cd9f4`, `0x1003d48f0/908`, `0x100919a68/70`, `0x100a2f918/24`, `0x100ac8bf4/c00`, `0x100b15780/8c`, `0x100b41398/a4`, `0x100f98044`) and **both call sites** in `libCommCenterMCommandDrivers.dylib` (`QMIDormancyCommandDriver::QMIDormancyCommandDriver @ 0x23e280eac/eb8`).
   - Every caller is strictly parameterized on `N = supportedPDPContextCount()` (only upper-bound checks `<= INT32_MAX` or `<= UINT32_MAX`, zero `>= 5` assertions).
   - With `N = 4`, `CommCenter`'s native PDP allocator (`0x1000903c4` + priority preemption `0x10009058c`) cleanly reuses/preempts within `pdp_ip0..pdp_ip3` (`mux_id 1..4`) so MMS/IMS/Internet never escape into nonexistent `pdp_ip4..9`.
4. **Surgical Implementation (`userland/inject_bb26.c`)**:
   - In `CommCenter` only, reuse `rw_bb26_override_capability_scalar()` (width `8`, framed 13-instruction prologue decoder, zero new `DYLD_INTERPOSE`, zero new `kern.bootargs`) to override `_ZN12capabilities2ct24supportedPDPContextCountEv` (`0x1cde14468`, guard `0x1ed0ab288`, value `0x1ed0ab280`) from `10 -> 4`.
   - Configurable strictly via env-only `HAKIOS_BB_PDP_COUNT`: default `4`; `0` disables override (keeps stock `10`); valid range `[1..10]` fail-closed (any malformed or out-of-range value falls back to default `4`).

### 2.3 Finding A-2: End-to-End WDS QMI Wire & Dual-Stack Audit (Clean — Zero Missing Strips)

Every outbound WDS message and TLV emitted by `libCommCenterMCommandDrivers.dylib` during MMS/secondary PDP creation, configuration, and activation was resolved via `__ZTS` typeinfo and cross-checked against `hakios_bb_qmux.c` and SM8750 MPSS QDB:

| WDS Msg | MCD Function | Outbound TLVs (Resolved `__ZTS`) | `hakios_bb_qmux.c` / SM8750 Verdict |
| --- | --- | --- | --- |
| `0x00AF` `BindSubscription` | `QMIDataContextIPBase::bindDataPort @ 0x23e3050a8` | `SubscriptionType` | Standard Qualcomm passthrough |
| `0x00A2` `BindMuxDataPort` | `bindDataPort_block_invoke.116 @ 0x23e2f62ac` | `0x10` EP (rewritten to IPA embedded EP), `0x11` `mux_id = idx+1` | Tracked for `mux_id 1..4`; now 100% aligned by `N=4` cap |
| `0x004D` `SetClientIPFamilyPref` | `QMIDataContextIPAggregator` | `0x01` IP family (`4` or `6`) | Dual-stack `cmwap`/`CTWAP` binds 2 WDS clients to 1 `mux_id`; `qmux_wds_reconcile()` (`hakios_bb_qmux.c:947-1005`) cleanly merges v4+v6 onto 1 `pdp_ipN` |
| `0x0027` `CreateProfile` | `createProfileIfNeeded_block2 @ 0x23e25d090` | `0x01` `ProfileType`, **`0x8F` `Persistence` (`0`)**, `0xDD` `ApnType` | **`0x8F` is standard Qualcomm `is_persistent=0`** (verified in SM8750 QDB `ds_qmi_wds_profile.c::Get Persistence`); **MUST NOT be stripped** because `0` keeps temporary profiles non-persistent (protects `LUN 5`/EFS). `0xDD` is already stripped (`hakios_bb_qmux.c:2773`). |
| `0x00C7 -> 0x0028` `ResetAndModifyProfileSettings` | `configureProfileIfNeeded` + `set3GPPParameters @ 0x23e25e7b4` | `0x11` `PdpType`, `0x14` `ApnName`, `0x1B` `UserName`, `0x1C` `Password`, `0x1D` `AuthPref`, `0x1F` `ProxyAddrUsingPco`, `0x29` `IMSRequestQoSWithSigInd`, `0x36` `SupportEmergencyCalls`, `0x37` `OperatorReservedPcoId`, `0x47` `PcoContainerIds`, `0x4E` `AlwaysOnPdu`, `0xDD` `ApnType` | Rewritten `0x00C7 -> 0x0028` (`APPLE_MSG_WDS_00C7`, `hakios_bb_qmux.c:2704`); all `<0x80` TLVs standard (`AlwaysOnPdu` verified in QDB `sm5g_utils.c`); `0xDD` already stripped. |
| `0x00C4` `Suppress PDN tear-down` | `activateDataContextIPAfterProfileConfiguration @ 0x23e2eb3e4` | `0x10` `Profile3GPP_ProfileIdentifier`, `0x11` `ProfileRatMask` (`0x8000000000000000`) | Conditional on vtable `+0xc8` (handover suppression only) and strictly non-blocking (falls directly through to `WDS 0x0020`). |
| `0x0020` `StartNetworkInterface` | `activateDataContextIPAfterProfileConfiguration @ 0x23e2eb658` | `0x31` `Profile3GPP`, `0x32` `Profile3GPP2`, `0x35` `CallType`, `0x36` `HandOverContext`, `0x3E` `ApnTypeMask`, `0x3F` `ExtendedHandoffContext`, `0xC2` `IDataCall` | All `<0x80` TLVs standard (`apn_type_mask` verified in QDB `qpDcm.c`); Apple `0xC2` already stripped (`hakios_bb_qmux.c:2772`). |

### 2.4 Kernel Handoff Note for `@baseband-architect` (Informational — No Blocking Kernel Bug)

- **PDP Capacity Alignment**: Kernel `HAKIOS_IPA_PDP_MAX = QMUX_WDS_PDP_MAX = 4` now matches userland `supportedPDPContextCount() = 4`. If future DSDS + Hotspot + Ut + MMS simultaneous concurrency requires 5+ active PDNs, expanding `HAKIOS_IPA_PDP_MAX`/`QMUX_WDS_PDP_MAX` to `6` pairs cleanly with `HAKIOS_BB_PDP_COUNT=6` (no ABI breakage).
- **Preserve `WDS 0x0027` TLV `0x8F`**: Confirmed `0x8F` is standard Qualcomm `wds::tlv::Persistence` (`is_persistent=0`), NOT an Apple proprietary TLV. Do **not** add `0x8F` to `should_strip_outbound_tlv()` in `hakios_bb_qmux.c`.

---

## 3. Target B — VoNR & EPS Fallback Signaling Audit (Proven Clean — Keep Untouched)

### 3.1 Chinese Carrier Bundle VoNR & EPS Fallback Configuration

| Carrier (`V53` merged) | `SupportsVoNR` | `EnableVoNRByDefault` | `Enable5GStandaloneByDefault` | `IMSConfig.SMS.SupportedDomains.NR` | `IMSConfig.Signaling.RedialOverLteIfEpsFallbackCallFailed` |
| --- | --- | --- | --- | --- | --- |
| `CMCC_cn` | `True` | `True` | `True` | `True` | *(omitted -> default `False`)* |
| `Unicom_cn` | `True` | `True` | `True` | `True` | *(omitted -> default `False`)* |
| `ChinaTelecom_USIM_cn` | `True` | `True` | `True` | `True` | *(omitted -> default `False`)* |
| `CBN_cn` | `True` | `True` | `True` | `True` | **`True`** |

### 3.2 Proof That `capabilities::ct::supportsVoNR()` Must Stay Untouched

- On `V53AP` (`product = 0xA4`), `capabilities::ct::supportsVoNR()` (`0x1cde2fdd0` -> `sSupportsVoNR(0xA4) @ 0x1cde2fe4c`) evaluates `bit (0xA4 - 0x72 = 50)` of `0x08ff0678f03c040f` -> **`1` (TRUE)**.
- Overriding `supportsVoNR()` to `0` would actively break VoNR bring-up:
  1. `QMINetworkRegistrationDriver::processSystemInfo_sync @ 0x23e18bbb0` ANDs `supportsVoNR()` with modem-reported `NR5GVoiceSupportInfo` before reporting NR VoPS/EMC to `CommCenter`.
  2. `CommCenter @ 0x1011b9830` and `0x10135b5bc` gate NR voice/emergency registration and `IMS feature VoNR enabled` on `supportsVoNR()`.
  3. Meanwhile `QMINetworkRegistrationDriver::updateIMSStatus` (`NAS 0x0072`, `IpDataMode = 0x08` LTE / `0x0C` NR5G) is gated on `supports5G()`, and `CommCenter @ 0x100f68e28` supports Dynamic VoNR (`#I Dynamic VoNR is enabled, suppress sending VoNR state to BB`).

### 3.3 QMI Control Plane & SM8750 MPSS QDB Alignment

1. **Outbound Apple-only VoNR / Call-RAT Messages**:
   - `NAS 0x010B` (`updateVoNRState`), `NAS 0x556A` (`update5GStandaloneInfo`), and `NAS 0x00E2` (`selectCallRat`) are **all three already intercepted with `APPLE_MSG_REPLY_OK`** in `hakios_bb_qmux.c:2682-2685`.
2. **Standard Qualcomm NAS Voice / IMS Signaling**:
   - `NAS 0x0033` (`SetSystemSelectionPreference` `NRDisableMode`), `NAS 0x0072` (`updateIMSStatus` with `IpDataMode = 0x08` LTE / `0x0C` NR5G), `NAS 0x00A1` / `0x00E6` (IMS registration state passthrough), and `NAS 0x0073` / `0x0074` (Fix-B restores Voice capability bit `0x01ULL` on **both** LTE `0x08` and NR5G `0x0C`) are already intact.
3. **Inbound NR5G VoPS / EMC TLVs Parsed by `libCommCenterMCommandDrivers.dylib`**:
   - `NAS 0x004D` (`GetSysInfo` Resp): `0x50` `NR5GTAC`, `0x51` `NR5GServiceAreaRestrictionInfo`, **`0x58` `NR5GVoiceSupportInfo` (1 B)**, **`0x5A` `NR5GEmergencyServiceInfo` (8 B)**, `0x5E` `NR5GCellID` (alongside LTE `0x39` / `0x3E`).
   - `NAS 0x004E` (`SysInfoInd` Ind): `0x53` `NR5GServiceAreaRestrictionInfo`, **`0x5A` `NR5GVoiceSupportInfo` (1 B)**, **`0x5C` `NR5GEmergencyServiceInfo` (8 B)**, `0x60` `NR5GCellID` (alongside LTE `0x3A` / `0x3F`).
   - All tags are `< 0x80` and pass untouched through `hakios_bb_qmux.c` (confirmed live on NR5G in `v22_141_qmi_decoded.txt` with `SYS_INFO_IND(0x004e)` / `kRatNR`).
4. **SM8750 MPSS QDB Native VoNR + EPS Fallback Proof (`/tmp/nx789j_modem/qdb/main.bin`)**:
   - `nr5g_rrc_capabilities.c` enables VoNR by default; `cmsds_nr5g.c` tracks `nr5g_vops`; `sd_si_update` tracks `emc/emf/ims_vops/iwk_n26`; `qmi_nas.c` reports `nr5g_voice_system_id`; `lte_rrc_irat_from_nr5g_mgr.c` implements `LTE_RRC_FROM_NR5G_EPS_FB_LIST_REDIR_TMRI` and `LTE_RRC_CTRL_EPS_FB_CONN_REL_WAIT_TMRI`; `qipcallh.c` implements `eps_fallback_timer_expiry_handler`.

### 3.4 `libIPTelephony.dylib` EPS Fallback State Machine & Why `IMSConfig.Signaling` Remains Untouched

- `BambiCall::startEPSWatchdogTimer @ 0x20dc3a8a8` enforces `ImsPrefs::EPSFallbackTimerSeconds` (`0x20db4bdfc`).
- `IMSCallInfo::continueCall @ 0x20dafc33c` and `IMSCallManager::sendCallEndRequest @ 0x20db06e90` coordinate `IMSCallManager::setEPSFallbackCall` (`0x20dafd2b4`).
- `IMSCallInfo::startCall @ 0x20daf9f0c` and `SipStack::handleRegistrationError @ 0x20ddedaa8` enforce `RequireRegistrationOnEPSFallback` (`0x20db4e28c`).
- `IMSCallInfo::handleSessionTerminationEvent @ 0x20db00690 / 0x20db0073c / 0x20db01690` checks `RedialOverLteIfEpsFallbackCallFailed` (`0x20db497f0`) and reports `kIMSCallDisconnectionReasonRequiresRedialOverLteOnly` to `CommCenter @ 0x100aaa60c` for silent LTE redial.
- **Decision**: Keep `IMSConfig.Signaling` completely unmodified (no forced `RedialOverLteIfEpsFallbackCallFailed` injection). Forcing LTE redial on carriers that explicitly rely on VoNR/network-driven EPS Fallback (`CMCC_cn`, `Unicom_cn`, `ChinaTelecom_USIM_cn`) risks turning normal VoNR call rejections into spurious LTE redial loops, whereas `CBN_cn` already carries `True` in its signed carrier bundle.

---

## 4. Verification Summary

- Real 23G90 `libTelephonyCapabilities.dylib!_ZN12capabilities2ct24supportedPDPContextCountEv` (`0x1cde14468`) 13-word framed `u64` prologue pinned and cross-checked in `scripts/userland/test_mk_commcenter_bb_host.py`:
  `0xD503237F, 0xA9BE4FF4, 0xA9017BFD, 0x910043FD, 0xF00F94A8, 0x910A2108, 0x38BFC108, 0x360000C8, 0xF00F94A8, 0xF9414100, 0xA9417BFD, 0xA8C24FF4, 0xD65F0FFF` -> `guard = 0x1ed0ab288`, `value = 0x1ed0ab280`, `width = 8`.
- Host ASan+LSan+UBSan Suite 13 in `userland/inject_bb26.c` validates `rw_bb26_resolve_wave7_env()` (`NULL -> 4`, `"0" -> disabled`, `"4" -> 4`, `"6" -> 6`, malformed/out-of-range fail-closed to `4`), ASLR slide invariance, single-instruction tamper rejection across all 13 prologue words, and atomic `uint64_t` `10 -> 4` override.
- Zero new `kern.bootargs` tokens, zero new `DYLD_INTERPOSE` entries (still 7 entries / 112 B), zero `PrivateFrameworks` links, pure LF (`CR = 0`).
