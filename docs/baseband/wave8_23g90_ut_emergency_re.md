# Wave 8 — iOS 26.6.2 (23G90) Ut/XCAP Supplementary Services, Emergency (`110/119/120`) & VoWiFi/ePDG Offline RE Report

> Target hardware: **NX789J (SM8750 / Pakala, MPSS.DE.7.0-02024.3-PAKALA_GEN_PACK-1.82720.97)** running iOS 26.6.2 (`23G90`) with `V53AP` (`iPhone18,1`, `product = 0xA4`, `radio = 0x12`, `vendor = 3` Qualcomm, `Mav25 = 0x001F30E1`).
> Audited read-only assets on `xiaoxin`: `CommCenter`, `libCommCenterMCommandDrivers.dylib`, `libTelephonyCapabilities.dylib`, `libIPTelephony.dylib`, `094-95416-090.dmg` Chinese carrier bundles (`Default`, `CMCC_cn`, `Unicom_cn`, `ChinaTelecom_USIM_cn`, `CBN_cn` merged with `overrides_V53_V54_V57.plist`), SM8750 MPSS QDB (`/tmp/nx789j_modem/qdb/main.bin`), and `hakios_bb_qmux.c`.

---

## 1. Ut / XCAP Supplementary Services Audit (Clean — Zero Userland Patch Needed)

### 1.1 Chinese Carrier `IMSConfig.XCAP` & Supplementary Services Matrix (23G90 `V53`)

| Carrier (`V53` merged) | `IMSConfig.XCAP.supported` | `NafHost:Port` / `BsfHost:Port` | `SupportsCW` / `SupportsCLIR` / `DisableCLIRModification` | APN / Transport Routing |
| --- | --- | --- | --- | --- |
| `CMCC_cn` | `True` | `xcap.ims.mnc000.mcc460.pub.3gppnetwork.org:80` / `:8080` | `False` / `False` / `True` | `AllowedServicesTypeMaskOnInternet = 0x8001` (Ut bit `0x8000` multiplexed on `pdp_ip0` `cmnet`) |
| `Unicom_cn` | `True` | `xcap.ims.mnc001.mcc460.pub.3gppnetwork.org:80` / `bsf.mnc001.mcc460.pub.3gppnetwork.org:8080` | `False` / `False` / `True` (`IgnoreCellularDataSwitch=True`) | `3gnet` APN `type-mask = 0x108033` (Ut bit `0x8000` multiplexed on `pdp_ip0` `3gnet`) |
| `ChinaTelecom_USIM_cn` | `True` | `xcap.ims.mnc011.mcc460.pub.3gppnetwork.org:80` / `bsf.mnc011.mcc460.pub.3gppnetwork.org:8080` | `False` / `False` / `True` (`imsFeatureDependency=False`) | `AllowedServicesTypeMaskOnInternet = 0x8001` + `SupportsSupplementaryServicesOver{3GPP,IMS,UtOnVoPSNetwork}=True` + CS codes `*68/*72/*74/*90/*92` |
| `CBN_cn` | `True` | `xcap.ims.mnc015.mcc460.pub.3gppnetwork.org:80` / `:8080` | `False` / `False` / `True` (`ShowCallForwardingSwitch=True`) | `cbnet` APN `type-mask = 0x108033` (Ut bit `0x8000` multiplexed on `pdp_ip0` `cbnet`) |

### 1.2 Hybrid Ut/XCAP + QMI VOICE Architecture Proof

1. **Zero PDP Slot Contention with Wave 7 (`supportedPDPContextCount = 4`)**: None of the 4 Chinese carriers allocate a separate 5th Ut/XCAP PDP; all 4 carry Ut (`0x8000`) over the existing default Internet PDP (`pdp_ip0`).
2. **Call Forwarding (Ut / XCAP)**: Handled entirely in userland by `libIPTelephony.dylib` (`XcapClient::initialize @ 0x20deaa3a4`, `XcapSession::fetchBsfHost @ 0x20dcabf44`, `XcapSession::fetchNafHost @ 0x20dcabf24`, `XcapSession::handleNafChallenge @ 0x20dcac160`, `XcapDocumentCommDiversion @ 0x20dc12854`, `ContentType = application/xcap-el+xml`), authenticating GBA against the SIM/ISIM via standard Qualcomm `UIM` passthrough.
3. **Call Waiting / CLIP / CLIR (3GPP QMI VOICE)**: Because all 4 Chinese bundles explicitly set `SupportsCW = False` and `SupportsCLIR = False`, Call Waiting and Caller-ID queries use standard Qualcomm QMI `VOICE` messages in `libCommCenterMCommandDrivers.dylib`:
   - `QMISuppServicesCommandDriver::setCallWaiting @ 0x23e3568d4` -> **`VOICE 0x0033`** (`vs::SetSupsService::Request`)
   - `QMISuppServicesCommandDriver::fetchCallWaiting @ 0x23e35650c` -> **`VOICE 0x0034`** (`GetCallWaiting`)
   - `QMISuppServicesCommandDriver::fetchCLIP @ 0x23e356f94` -> **`VOICE 0x0036`** (`GetClip`)
   - `QMISuppServicesCommandDriver::fetchCLIR @ 0x23e356c54` -> **`VOICE 0x0037`** (`GetClir`)
   - `QMISuppServicesCommandDriver::fetchCallForwarding @ 0x23e354254` -> **`VOICE 0x0038`** (`GetCallForwarding`)
   - All are standard Qualcomm `< 0x0040` commands passed untouched by `hakios_bb_qmux.c` and natively supported by SM8750 MPSS (`qmi_voice_cm_if.c::qmi_voice_cm_if_sups_set_sups_service_*`, `CM_IF_GET_CALL_FORWARDING`, `ds_mppm.c::ds_mppm_ds3g_xcap_cfg_event_cb`).
4. **Capability Check**: `capabilities::ct::supportsXcapForUncertifiedCarriers()` (`0x1cde2fba4` -> `sSupportsXcapForUncertifiedCarriers(0xA4) @ 0x1cde2fb38`) already returns **`1` (TRUE)** (`bit 0` of `0x20f`). **Verdict**: Keep untouched.

---

## 2. Emergency Call (`110 / 119 / 120 / 122`) Audit & Surgical Userland Fix

### 2.1 Chinese Carrier Emergency Configuration & Capability Table (`V53AP`)

- **Carrier `EmergencyCalling.EmergencyNumbers` & `IMSConfig.Signaling.EmergencyURNs`**:
  - `CMCC_cn`, `Unicom_cn`, `CBN_cn`: `110` (`urn:service:sos.police`), `119` (`urn:service:sos.fire`), `120` (`urn:service:sos.ambulance`), `122` (`urn:service:sos.marine`), with `SupportsEmergencySetup = False`. `CMCC_cn` additionally sets `IMSConfig.Voice.DialAsEmergencyOverIMSForUndetectedEmergency = True`.
  - `ChinaTelecom_USIM_cn`: `110`, `119`, `120`, `122`, `999` (`urn:service:sos.mountain`), `EnableEmergencyRegistration = True`, `IMSConfig.Voice.tLte911Timer = 34`, `endNonEmergencyCalls = True`.
- **Verified `V53AP` (`product = 0xA4`, `radio = 0x12`) Emergency Capabilities**:

| Capability | Symbol / Address | Stock `V53AP` | Wave 8 Verdict |
| --- | --- | --- | --- |
| `supportsEmergencySoSOverCell()` | `0x1cde2bf84` -> `0x1cde2c000` | `1` | Keep untouched |
| `supportsNormalEmergencySetup()` | `0x1cde2aec4` -> `0x1cde2af40` | `0` | Keep untouched |
| `getDefaultEmergencyNumberList()` | `0x1cde2a708` (`radio = 0x12`) | `0` (3GPP/Qualcomm) | Keep untouched |
| `supportsFallbackToBrickAfterEmergency()` | `0x1cde2b0dc` (`radio = 0x12`) | `0` (Intel ICE only) | Keep untouched |
| `shouldWaitForDeviceRegistrationWhenPlacingEmergencyCall()` | `0x1cde27b90` (`radio = 0x12`) | `1` | Keep untouched |
| `supportsEMFTypeForEmergencyTexts()` | `0x1cde2f81c` -> `0x1cde2f898` | `1` | Keep untouched |
| **`supportsEmergencyQMIExtensions()`** | **`0x1cde2f738`** (framed `u8`, guard `0x1ed0ab4c0`, val `0x1ed0aaf0a`) | **`1` (Apple Mav25 ext)** | **FIX: Override `1 -> 0` in `CommCenter` (`HAKIOS_BB_EMERG_QMI_EXT`)** |

### 2.2 Root Cause Finding (P0 Emergency E911 Entry Bug — 100% Assembly-Proven)

In `libCommCenterMCommandDrivers.dylib`, `QMINetworkRegistrationDriver::enterE911State(E911StateEnterParams const&) @ 0x23e3698d4` branches directly on `capabilities::ct::supportsEmergencyQMIExtensions()` (`0x23e369988: bl 0x240e2b580` -> `0x1cde2f738`):

1. **Broken Stock `V53AP` Path (`supportsEmergencyQMIExtensions() == 1`)**:
   - Calls `enterE911_lambda1 @ 0x23e36a3d4`, emitting **Apple-proprietary `NAS 0x1004`** (`#I Emergency RAT mask set to 0x%08llx`, 25 s timeout), OR at `0x23e369bac` emits **Apple-proprietary `NAS 0x1002`** (`GetPreferredE911Subscription`, 25 s timeout).
   - `hakios_bb_qmux.c:2690` classifies `NAS 0x1002..0x1006` as `APPLE_MSG_REPLY_UNSUPP` (`QMI_ERR_NOT_SUPPORTED`), because SM8750 MPSS does not implement Apple's `0x1002`/`0x1004` extension IDs.
   - Even inside `enterE911_lambda0 @ 0x23e369f64` (`NAS 0x007A`), `0x23e36a020` checks `supportsEmergencyQMIExtensions()` to attach Apple extension TLV `0x13` (`nas::QMIEmergencyType`).
2. **Clean Standard-Qualcomm Path (`supportsEmergencyQMIExtensions() == 0`)**:
   - `0x23e36998c: tbz w0, #0x0, 0x23e3699f0` **completely bypasses `NAS 0x1002` and `NAS 0x1004`** and invokes `enterE911_lambda0 @ 0x23e369f64`.
   - `enterE911_lambda0` constructs standard Qualcomm **`NAS 0x007A`** (`QMI_NAS_SET_E911_STATE_REQ`, `E911StateAction = 0` ENTER), skips Apple extension TLV `0x13` at `0x23e36a024: cbz w0, 0x23e36a1ac`, and dispatches `nas::SetE911State::Request` at `0x23e36a1c4` — matching `exitE911State @ 0x23e36aa14` (`NAS 0x007A`, `E911StateAction = 2` EXIT), `setEmergencyMode @ 0x23e364f18` (`NAS 0x0033`), and **SM8750 MPSS native `qmi_nas_ims_extn.c` (`=QMI=:E911_STATE: received QMI_NAS_SET_E911_STATE`)** 1:1.
3. **Caller Safety Proof (`CommCenter` + `MCD`)**:
   - Audited both `MCD` callers (`0x23e369988`, `0x23e36a020`) and all 5 `CommCenter` callers (`0x100aad080`, `0x100e67df0`, `0x100e699e0`, `0x100f0f3d4`, `0x100f11b50`). `0x100e67de8` already enables `/cc/events/e911_chosen_slot` for `vendor == 3` (Qualcomm) independently, and all other callers cleanly degrade to standard QMI E911 flow when `0`.
   - Meanwhile M6 `hakios_bb_qmux.c:2751` already strips Apple TLVs `0x60`/`0x61` on `VOICE 0x0020 DialCall` while preserving standard emergency `CallType = 9` / `ServiceCategory`, and SM8750 MPSS natively handles ECC lists (`pbm_ecc_lib.c`, `cmss_c.c::emerg_num_list_ind`).
4. **Surgical Implementation (`userland/inject_bb26.c`)**:
   - Override `_ZN12capabilities2ct30supportsEmergencyQMIExtensionsEv` (`0x1cde2f738`, 13-word framed `u8`, `guard = 0x1ed0ab4c0`, `value = 0x1ed0aaf0a`, `width = 1`) from `1 -> 0` in `CommCenter` only via existing `rw_bb26_override_capability_scalar()`.
   - Env-only escape hatch `HAKIOS_BB_EMERG_QMI_EXT` (default disabled -> `0`; set `HAKIOS_BB_EMERG_QMI_EXT=1` to restore stock `1`). **Zero new `kern.bootargs`, zero new `DYLD_INTERPOSE`.**

---

## 3. VoWiFi / ePDG / Thumper Gates Audit (Clean — Keep Untouched)

- **Mainland China Carrier Policy**: All 4 Chinese carrier bundles (`CMCC_cn`, `Unicom_cn`, `ChinaTelecom_USIM_cn`, `CBN_cn`) omit `ShowWiFiCallingSwitch`, `SupportsWiFiCalling`, `ePDG`, and `iWLAN` configuration (`Default.bundle` sets `ShowWiFiCallingWarningUnsupportedCarrier = True`).
- **`V53AP` (`0xA4`) Capabilities & QMI Wire**:
  - `capabilities::ct::supportsThumperService()` (`0x1cde14834` -> `sSupportsThumperService(0xA4) @ 0x1cde2c620`) returns **`0` (FALSE)** (`idx = 0xA4 - 0x52 = 82` -> `0x1cde2c670`).
  - `capabilities::ct::shouldSendWiFiCallStatus()` (`0x1cde2ea18` -> `0x1cde2e694`) returns **`1` (TRUE)** (`bit 22` of `0x3400000083c0478f`), gating `EurekaCallCommandDriver::updateWifiCallStatus @ 0x23e332538` which emits Apple **`VOICE 0x5562`** — already cleanly handled with `APPLE_MSG_REPLY_OK` in `hakios_bb_qmux.c:2735`.
  - SM8750 MPSS QDB confirms native iWLAN/S2b ePDG stack (`ds_iwlan_s2b_epdg_addr_hdlr.c`, `ds_iwlan_s2b_config.c`, `ds_epc_pdn_meta_sm.c`), so future international VoWiFi roaming bundles require no kernel or userland unblock.
- **Verdict**: Leave VoWiFi / ePDG / Thumper gates completely untouched.

---

## 4. Automated Zero-Write Live Verification (`scripts/userland/verify_bb_userland_live.py`)

Added strict read-only verifier (`schema = "nx789j.bb_userland.verify.v1"`, `readonly = true`) supporting `--offline-fixture`, `--stdin`, `--bundle-file`, per-stream files, and `--com7` (strict command whitelist + forbidden-token guard):
- Validates `/tmp/hakios_bb26.log` (latest `CommCenter` PID session), MobileGestalt (`HasBaseband=1`, `cellular-data=1`), Fake Boot / Reset-Panic / No-eSIM / Vinyl overrides, AP Media Belt #1 (`IMSConfig` patching & ECDSA VerifyGuard) + Belt #2 (`ipt rtp guard armed` & `RTPManager` alias), NoSkywalk (`PSVoiceOnApUseSkywalk -> 0`), Wave 6 (`getPacketFilteringVersion -> 0`, `supportsSimultaneousNRStandaloneInDualSIMMode -> 0`, `sms_fb`), Wave 7 (`supportedPDPContextCount -> 4`), Wave 8 (`supportsEmergencyQMIExtensions -> 0`), zero fail-closed prologue/layout mismatch warnings, `CommCenter` liveness + PID parity, zero CrashReporter `.ips`/`.crash` files, and zero forbidden new boot-args.
