#!/usr/bin/env python3
"""Host ASan+UBSan & static verification gate for v31 Store/Weather + exec_inject 4K."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PATCH = REPO / "patches/xnu-12377/exec-inject-4k-v31.patch"
STORE_M = REPO / "userland/inject_store26.m"
BUILD_SH = REPO / "scripts/kernel/build_kernel_perf1.sh"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"


def pick_cc() -> str:
    for cand in ("clang", "gcc", "cc"):
        p = shutil.which(cand)
        if p:
            return p
    raise RuntimeError("No host C compiler found")


def pick_ccs() -> list[str]:
    out: list[str] = []
    for cand in ("clang", "gcc"):
        p = shutil.which(cand)
        if p and p not in out:
            out.append(p)
    if not out:
        out.append(pick_cc())
    return out


def gate1_static_and_lf() -> None:
    print("[1/3] Checking pure LF, patch hygiene, ARC NSInteger fix, and pack wiring...")
    for p in (PATCH, STORE_M, BUILD_SH, PACK_PY):
        raw = p.read_bytes()
        assert b"\r\n" not in raw, f"CRLF found in {p}"
    for p in (PATCH, STORE_M):
        assert b"annibale" not in p.read_bytes().lower(), f"Forbidden string in {p}"

    ptxt = PATCH.read_text(encoding="utf-8")
    assert "-static char exec_inject_conf[2048];" in ptxt
    assert "+static char exec_inject_conf[4096];" in ptxt
    assert "bsd/kern/kern_exec.c" in ptxt

    mtxt = STORE_M.read_text(encoding="utf-8")
    assert "NSInteger type" in mtxt and "hook_fp_initType(__attribute__((ns_consumed)) id self, SEL _cmd, NSInteger type" in mtxt
    assert "ns_returns_retained" in mtxt
    assert "hook_fp_exchangeData" in mtxt
    assert "MTLFunctionConstantInternal" in mtxt
    assert "hook_fp_initType(id self, SEL _cmd, id type" not in mtxt
    assert "127.0.0.1:8099/sign" in mtxt
    assert "NSPPrivateAccessTokenFetcher" in mtxt
    # Wave-83: preserve native iOS 26 Placeholder.mill Liquid Glass squircle icons
    # (rewriting iconArtwork to sibling flat artwork.url caused opaque 90-deg square icons).
    assert "rw_fix_icons_walk" not in mtxt and "hook_result_data" not in mtxt
    assert '"Placeholder.mill"' not in mtxt and '@"Placeholder.mill"' not in mtxt
    assert "_addiTunesStoreAccountType" in mtxt
    assert "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly" in mtxt
    assert "AKNativeAnisetteService" in mtxt and "AKAnisetteProvisioningController" in mtxt
    assert "AMSAnisette" in mtxt and "RW_ANISETTE_URL_PATH" in mtxt
    assert "ak_addAnisetteHeaders" in mtxt and "hook_ak_add_anisette_hdrs" in mtxt
    assert "AKAnisetteProvisioningService" in mtxt and "hook_svc_fetch" in mtxt
    assert "should_hactivate" in mtxt and "MobileActivationDaemon" in mtxt and "mobileactivationd" in mtxt
    assert "g_needs_kc_compat" in mtxt and "g_is_appleaccountd" in mtxt and "!g_is_accountsd" in mtxt
    assert "ams_isLocalAccount" in mtxt and "rw_fetch_store_amd_headers" in mtxt
    assert "legacyAnisetteDataForDSID:withCompletion:" in mtxt and "_fetchAnisetteDataAndProvisionIfNecessary:error:" in mtxt
    assert "SSVFairPlaySAPSession" in mtxt and "AMSKeybag" in mtxt and "rw_fetch_local_kbsync" in mtxt
    assert "_headersForRequest:account:type:" in mtxt
    assert "AMSAnisetteProvisionTask" in mtxt
    assert "_startProvisioningWithOutputSessionID:error:" in mtxt
    assert "_processFinishProvisioningResult:sessionID:error:" in mtxt
    assert "_eraseProvisioningForType:account:" in mtxt
    assert "_handleActionName:actionData:account:type:bag:" in mtxt
    assert "hook_ams_anisette_hdrs" not in mtxt
    assert "rw_ams_md_http_decide" in mtxt and "rw_ams_rp_rate_allow" in mtxt and "rw_ams_prov_task_should_relay" in mtxt
    assert "_syncMachineWithActionData:type:account:bag:" in mtxt and "importKeybagWithData:error:" in mtxt
    assert "rw_build_ak_attestation_data" in mtxt and "attestationDataForRequestData:completion:" in mtxt
    assert "rw_build_ak_baa_attestation_data" in mtxt and "AKBAAAttestationData" in mtxt
    assert "updateFromAnisetteData:" in mtxt and "setClientOrHostExcludesBAA:" in mtxt
    assert "attestationDataForDevice:withRequest:completion:" in mtxt and "legacyAnisetteDataForDSID:device:completion:" in mtxt
    assert "RW_AUTH_NATIVE_MODE_PATH" in mtxt and "rw_rewrite_accountsd_auth_request" in mtxt
    assert "RW_AUTH_NATIVE_MAC_FAST" in mtxt and "RW_AUTH_NATIVE_MAC_UA_STR" in mtxt
    assert "hook_ams_logout_task_logout" in mtxt and "AMSLogoutTask" in mtxt
    assert "hook_fp_devtype_accountsd" in mtxt and "/auth/v1/native/fast" in mtxt
    assert 'out[@"X-Apple-AMD-RINFO"]' not in mtxt
    assert "AKAppleIDPushHelperService" in mtxt and "_publicAPSToken" in mtxt
    assert "hook_ak_public_aps_token" in mtxt and "_pushServiceQueue" in mtxt and "_apsConnection" in mtxt
    assert "class_getInstanceVariable" in mtxt and "ivar_getOffset" in mtxt and "object_getIvar" in mtxt
    assert "t_in_ak_aps_probe" in mtxt and "dispatch_queue_get_label" in mtxt
    assert "AADeviceProvisioningSession" in mtxt and "deviceProvisioningInfo" in mtxt and "hook_aa_dev_prov_info" in mtxt
    assert '@"mid_data": mid' in mtxt and '@"otp_data": otp' in mtxt and '"_dsid"' in mtxt
    assert "AAURLSessionContext" in mtxt and "_additionalAbsintheHeadersForData:withFlowID:completion:" in mtxt
    assert "hook_aa_absinthe_hdrs" in mtxt and "g_is_preferences" in mtxt and '!g_is_preferences' in mtxt
    assert 'strcmp(base, "AppleAccount") == 0' in mtxt
    assert "rw_ams_anisette_headers_for_type" in mtxt and "rw_ams_anisette_decide" in mtxt
    assert '@"X-Apple-MD": otp' in mtxt and '@"X-Apple-MD-M": mid' in mtxt
    assert "verifySignature:forData:error:" in mtxt and "verifyPrimeSignature:error:" in mtxt
    assert "hook_fp_verifySig" in mtxt and "hook_fp_verifyPrime" in mtxt and "rw_fp_should_accept_verify" in mtxt
    assert "SAPD_PRIME_URL" in mtxt and "SAPD_VERIFY_PRIME_URL" in mtxt and "SAPD_PRIME_SIGN_URL" in mtxt
    assert "rw_sapd_endpoint_for_op" in mtxt and "rw_sapd_input_len_valid" in mtxt
    assert "primeSignatureForData:bag:" in mtxt and "primeSignatureForData:bag:error:" in mtxt
    assert "verifyPrimeSignature:" in mtxt and "primingSignatureForData:error:" in mtxt
    assert "hook_mescal_session_primeSigBag" in mtxt and "hook_mescal_session_verifyPrime" in mtxt
    assert "hook_fp_primingSignData" in mtxt and "hook_mescal_session_initType" in mtxt
    assert "rw_kbsync_sanitize_hw_guid" in mtxt and '"AMSDevice"' in mtxt and '"deviceGUID"' in mtxt and "&hw=%s" in mtxt
    # v58 (#883): hook_update_sf returns AMSBinaryPromise promiseWithSuccess, hook_acct_for_media guards local != nil,
    # dead 23G90 hook_after_updating removed, and purchase diag hooks armed.
    assert "AMSBinaryPromise" in mtxt and "promiseWithSuccess" in mtxt
    assert "rw_store_acct_for_media_decide" in mtxt
    assert "hook_after_updating" not in mtxt and "_ams_localiTunesAccountAfterUpdatingStorefront:" not in mtxt
    assert "ASDPurchaseManager" in mtxt and "startPurchase:withResultHandler:" in mtxt
    assert "AMSPurchaseRequestEncoder" in mtxt and "encodeRequest" in mtxt
    assert 'strcmp(base, "AppStoreDaemon") == 0' in mtxt
    # v58-wave2 (#895): passd FinanceKit SIGTRAP + CloudStore 4097 guard (strictly g_is_passd only)
    assert "rw_proc_is_passd_only" in mtxt and "g_is_passd" in mtxt
    assert "FKPaymentTransactionProcessor" in mtxt and "makeTransactionProcessor" in mtxt
    assert "hook_passd_fk_tx_proc_init" in mtxt
    assert "PDMerchantTokenMetadataCache" in mtxt and "startRefreshingMetadata" in mtxt
    assert "deleteAllMetadataInFinanceWithError:" in mtxt and "deleteUsageMetadataInFinanceWithError:" in mtxt
    assert "PDFinanceSyncManager" in mtxt and "PDCloudStoreContainer" in mtxt
    assert "PDPassSyncCloudStoreContainer" in mtxt and "_queue_canInitializeContainer" in mtxt
    assert "PDPredictedTransactionNotificationCoordinator" in mtxt
    assert "FDWalletMessagingProvider" in mtxt and "FDAccountNotificationHandler" in mtxt
    assert "rw_passd_should_redirect_xpc_store" in mtxt
    assert "NSPersistentStoreCoordinator" in mtxt and "addPersistentStoreWithDescription:completionHandler:" in mtxt
    # v58-wave4: Reverse Push disable (APSR 35s fix) + synchronous NSBundle post-load rehook (dyld4 accountsd race fix)
    assert "RW_AMS_REVERSE_PUSH_DISABLED" in mtxt and "reversePushEnabled" in mtxt
    assert "shouldEnableReversePushForTask:" in mtxt and "hook_ams_should_enable_rp" in mtxt
    assert "AMSBoolean" in mtxt and "booleanWithBool:" in mtxt
    assert "install_bundle_rehook" in mtxt and "loadAndReturnError:" in mtxt and "principalClass" in mtxt
    assert "rw_bundle_load_needs_rehook" in mtxt and "rw_image_base_wants_rehook" in mtxt
    assert "AMSAccountAuthenticationPlugin" in mtxt and "AMSAccountNotificationPlugin" in mtxt
    # v58-wave6a + wave9: appstored 5-stage Path B plaintext IPA fallback (strictly g_is_appstored)
    assert "g_is_appstored" in mtxt and "AppInstallDownloadTask" in mtxt
    assert "mainWithCompletionHandler:" in mtxt and "hook_app_install_dl_main" in mtxt
    assert "downloaddispatch.itunes.apple.com/WebObjects/DownloadDispatch.woa/wa/ent/download" in mtxt
    assert "Configurator/2.21" in mtxt and "rw_dd_build_serial_bytes" in mtxt
    assert "RWDDNoRedirectDelegate" in mtxt and "volumeStoreDownloadProduct" in mtxt
    assert "/r/redownload" in mtxt and "/up/updateProduct" in mtxt and "MZBuy.woa/wa/buyProduct" in mtxt
    assert "ams_secureToken" in mtxt and "ams_secureTokenForAccount:" in mtxt and "rw_dd_resolve_secure_token" in mtxt
    assert "X-Apple-ActionSignature" in mtxt and "rw_sapd_sign" in mtxt
    assert "rw_dd_should_rewrite_package" in mtxt and "rw_dd_validate_asset" in mtxt
    assert "rw_dd_compute_disk_usage" in mtxt and "rw_dd_cookie_host_allowed" in mtxt
    assert "rw_dd_is_buy_host" in mtxt and "rw_kbsync_select_hw_mode" in mtxt
    assert "rw_dd_build_pod_buy_host" in mtxt and "rw_dd_extract_pod_tag" in mtxt
    assert "rw_dd_cookie_domain_matches_host" in mtxt and "rw_dd_redirect_url_allowed" in mtxt
    assert "rw_dd_is_mzat_cookie_name" in mtxt and "rw_dd_is_safe_diag_key" in mtxt and "rw_dd_sanitize_customer_msg" in mtxt
    assert "rw_fetch_local_kbsync_ex" in mtxt and "install_appstored_download_hooks" in mtxt
    assert "AppInstallInstallTask" in mtxt and "hook_app_install_inst_main" in mtxt
    assert "rw_dd_sinf_size_valid" in mtxt and "rw_dd_sinf_format_path" in mtxt and "rw_dd_sinf_file_fresh" in mtxt
    assert "rw_dd_sinf_cache_store" in mtxt and "rw_dd_sinf_cache_load" in mtxt and "rw_dd_sinf_persist_file" in mtxt
    # Wave 11 (#1198): session-bound GUID, winning buyProduct auth/cookie cloning, general ADI fallback, MZFinance buyProduct & ClonedAppStoreBuy
    assert "rw_dd_parse_hw_tail4_hex" in mtxt and "rw_dd_build_serial_bytes_tail4" in mtxt
    assert "rw_dd_is_buy_product_path" in mtxt and "rw_dd_is_cloneable_auth_header" in mtxt and "rw_dd_is_safe_req_body_key" in mtxt
    assert "rw_dd_set_header_ci" in mtxt and "rw_fetch_local_kbsync_for_hw" in mtxt
    assert "RW_DD_FINANCE_BUY_PRODUCT_PATH" in mtxt and "g_dd_win_buy_hdrs" in mtxt and "g_dd_win_buy_cookie_raw" in mtxt
    assert "g_dd_win_buy_ua" in mtxt and "g_dd_win_buy_url" in mtxt and "g_dd_win_buy_guid" in mtxt
    assert "ClonedAppStoreBuy" in mtxt and "X-Apple-GS-Token" in mtxt and "DownloadDispatch ctx" in mtxt
    # Wave 12 (#1293): Stage 6 fail=1004 deep-clone + AMSMescal bag/SHA1-20 signing + 23G90 X-Apple-TA-* thinning strip
    assert "rw_dd_is_thinning_header" in mtxt and "X-Apple-TA-Device" in mtxt and "X-Apple-TA-OS-Version" in mtxt
    assert "rw_dd_is_cloneable_buy_header" in mtxt and "rw_dd_sanitize_key_name" in mtxt
    assert "rw_dd_select_sign_mode" in mtxt and "rw_dd_sha1" in mtxt and "rw_dd_sign_request" in mtxt
    assert "signaturePromiseFromRequest:type:bag:" in mtxt and "rw_dd_build_cloned_body" in mtxt
    assert "g_dd_win_buy_body" in mtxt and "g_dd_win_buy_bag" in mtxt and "g_dd_win_buy_all_hdrs" in mtxt
    assert "stage6a(deep)" in mtxt and "stage6b(native)" in mtxt and "stage6c(fin)" in mtxt
    assert "rw_dd_should_run_stage6" in mtxt and "rw_dd_ios_buy_kbsync_as_data" in mtxt
    assert "rw_dd_ios_buy_include_mac_serial" in mtxt and "rw_dd_combined_dp_len" in mtxt
    assert "rw_dd_should_overwrite_buy_cookie" in mtxt and "rw_dd_post_plist_via_ams_encoder" in mtxt
    assert "lastBagNoAsyncBlocking" in mtxt and "userAgentForProcessInfo:" in mtxt
    assert "AMSPurchaseRequestEncoder stripped thinning headers" in mtxt
    # Wave 13 (#1305): appstored COM7 log tee (primary + sandbox cache fallback) & realistic 1.5x disk_usage estimator
    assert "rw_dd_compute_disk_usage_ex" in mtxt and "rw_store_log_should_tee" in mtxt
    assert "rw_store_log_should_reset_on_init" in mtxt and "rw_store_log_get_boot_sec" in mtxt
    assert "RW_STORE_CONSOLE_LOG_PRIMARY" in mtxt and "/private/var/tmp/store_console.log" in mtxt
    assert "RW_STORE_CONSOLE_LOG_FALLBACK" in mtxt and "/private/var/mobile/Library/Caches/com.apple.appstored/redwood_store.log" in mtxt
    assert "rw_store_log_reset_on_boot" in mtxt and "rw_log_tee_appstored" in mtxt
    assert "O_NOFOLLOW | O_CLOEXEC" in mtxt and "S_ISREG(st.st_mode)" in mtxt
    assert "uncompressedSize" in mtxt and "uncompressed-size" in mtxt and "old_disk=%llu uncomp=%llu" in mtxt
    # Wave 15+16 hardening invariants: bounded rolling log, sync HTTP timeout race guard, SecItem reentrancy guard, monotonic budget,
    # exponential backoff circuit breakers, fairplayd negative-cache storm suppression, main-thread timeout cap & ARC/memory hygiene
    assert "RW_STORE_LOG_TAIL_KEEP_BYTES" in mtxt and "rw_store_log_plan_write" in mtxt and "rw_store_log_tail_offset" in mtxt
    assert "g_store_log_mu" in mtxt and "rw_sync_http_request" in mtxt and "g_sync_http_mu" in mtxt
    assert "t_in_sapd_sign" in mtxt and "t_in_sec_item" in mtxt and "errSecUnimplemented" in mtxt
    assert "g_metal_vfx_mu" in mtxt and "rw_monotonic_ms" in mtxt
    assert "rw_backoff_is_open" in mtxt and "rw_backoff_record_failure" in mtxt and "rw_backoff_record_success" in mtxt
    assert "rw_sync_effective_timeout_sec" in mtxt and "pthread_main_np()" in mtxt
    assert "AMSFairPlayContext" in mtxt and "fairplayContextIDWithError:" in mtxt
    assert "SSDevice" in mtxt and "_fairPlayDeviceTypeString" in mtxt
    assert "SSVFairPlaySubscriptionController" in mtxt and "_enumerateSubscriptionInfoUsingBlock:" in mtxt
    assert "rw_fp_cb_record_fail" in mtxt and "pthread_cond_timedwait_relative_np" in mtxt
    # Wave 17: startup console spam coalescing, add_image replay/MH_BUNDLE gate, ARC init ABI & Metal VFX cache
    assert "rw_store_verbose_enabled" in mtxt and "rw_store_should_emit_routine_console" in mtxt
    assert "rw_store_add_image_decide" in mtxt and "RW_STORE_MH_BUNDLE" in mtxt
    assert "rw_store_boot_summary_init" in mtxt and "rw_store_boot_summary_record" in mtxt and "rw_store_boot_summary_format" in mtxt
    assert "g_in_add_image_register" in mtxt and "rw_register_add_image_cb" in mtxt
    assert "rw_mreq_init_fn_t" in mtxt and "hook_mreq_initURL(__attribute__((ns_consumed)) id self" in mtxt
    assert "kRwNbFuncConstsKey" in mtxt
    # Stage 1 non-SEP iCloud auth: BAA exclusion/fill, APNs token file injection & AAAbsintheSigner diag/loopback bridge
    assert "AKDevice" in mtxt and "isStrongDeviceIdentitySupported" in mtxt and "hook_ak_device_strong_id" in mtxt
    assert "AKStrongDeviceIdentitySigner" in mtxt and "_shouldExcludeBAAForProcessName:requestHostName:completion:" in mtxt
    assert "AKAppleIDSession" in mtxt and "hook_ak_sess_appleid_hdrs_sync" in mtxt and "hook_ak_sess_appleid_hdrs_async" in mtxt
    assert "URLSession:task:getAppleIDRequestOrHeadersForResponse:completionHandler:" in mtxt and "hook_ak_sess_appleid_req_or_hdrs_async" in mtxt
    assert "AKAppleIDServerResourceLoadDelegate" in mtxt and "hook_ak_rui_process_resp" in mtxt
    assert "LakituRequest" in mtxt and "hook_lakitu_url_req" in mtxt and 'g_is_sbd = (strcmp(g_proc, "com.apple.sbd") == 0);' in mtxt
    assert "AAFollowUpController" in mtxt and "hook_aa_fu_post_comp" in mtxt and "hook_aa_fu_post_err" in mtxt and "hook_aa_fu_post_acct_comp" in mtxt
    assert "postFollowUpWithIdentifier:forAccount:userInfo:completion:" in mtxt
    assert "rw_url_is_icloud_dav_host" in mtxt and "rw_url_is_icloud_host_for_proc" in mtxt
    assert 'X-Apple-Client-Info' in mtxt
    assert "ACDAccountStore" in mtxt and "renewCredentialsForAccount:options:completion:" in mtxt and "hook_acd_renew_creds" in mtxt
    assert "CDPDFollowUpController" in mtxt and "postFollowUpItemForContext:error:" in mtxt and "hook_cdpd_fu_post_item" in mtxt
    assert "rw_icloud_align_register_add_image_if_needed" in mtxt
    assert "fchown(fd, 501, 501)" in mtxt
    assert "_isProcessExemptedFromVMBAA" in mtxt and "hook_nat_vm_baa_exempt" in mtxt
    assert "hook_baa_update_from_anisette" in mtxt and "hook_baa_encode_with_coder" in mtxt and "hook_baa_all_headers" in mtxt
    assert "encodeWithCoder:" in mtxt and "allHeaders" in mtxt
    assert "rw_apns_parse_token_hex" in mtxt and "publicAPSTokenString" in mtxt and "/private/var/hakios_sapd/apns_token.txt" in mtxt
    assert "AAAbsintheSigner" in mtxt and "signatureForData:completion:" in mtxt
    assert "rw_nac_signer_parse_conf" in mtxt and "/private/var/hakios_sapd/nac_signer.conf" in mtxt
    assert "rw_aa_should_skip_absinthe_ex" in mtxt
    # Stage 1B cdpd non-SEP guard (strictly g_is_cdpd early-return, never hooks clearFollowUp/sign-out)
    assert 'g_is_cdpd = (strcmp(g_proc, "cdpd") == 0);' in mtxt
    assert "install_cdpd_hooks" in mtxt and "rw_cdpd_should_short_circuit" in mtxt
    assert "/private/var/hakios_sapd/cdpd_guard.txt" in mtxt and "rw_cdpd_guard_parse_flag" in mtxt
    assert "CDPDClientHandler" in mtxt and "handleCloudDataProtectionStateWithContext:uiProvider:completion:" in mtxt
    assert "repairCloudDataProtectionStateWithContext:uiProvider:completion:" in mtxt
    assert "repairPDPStateWithContext:uiProvider:completion:" in mtxt
    assert "shouldPerformRepairForContext:forceFetch:completion:" in mtxt
    assert "shouldPerformAuthenticatedRepairForContext:forceFetch:completion:" in mtxt
    assert "shouldPerformSilentEscrowRecordRepairWithContext:usingCache:completion:" in mtxt
    assert "postFollowUpWithContext:completion:" in mtxt
    assert "CDPDStateMachine" in mtxt and "shouldAllowCDPEnrollment" in mtxt
    assert 'rw_hook_method("CDPDClientHandler",\n\t\t    "clearFollowUpWithContext:completion:"' not in mtxt
    assert '"clearFollowUpWithContext:completion:"' not in mtxt
    # Stage 2B/2C Tier-1 non-ADP iCloud & PCS MasterKey daemons akpu->cku keychain-only early-return
    assert "rw_proc_is_icloud_kc_only" in mtxt and "g_is_icloud_kc_only" in mtxt
    assert "icloud_kc_only=1 kc=1" in mtxt
    assert '"com.apple.sbd"' in mtxt and '"ProtectedCloudKeySyncing"' in mtxt
    # Stage 2D cloudd-only dual-persona normalization & C2 HTTP/3 opt-out for icloud-content.com
    assert "rw_proc_is_cloudd_only" in mtxt and "g_is_cloudd" in mtxt
    assert "rw_cloudd_is_legacy_synth_persona" in mtxt and "rw_cloudd_normalize_persona_str" in mtxt
    assert "rw_cloudd_host_should_disable_http3" in mtxt and "rw_cloudd_c2_cfg_name_should_disable_http3" in mtxt
    assert "RW_LEGACY_SYNTH_PERSONA_UUID" in mtxt and "11111111-1111-4111-8111-000000000501" in mtxt
    assert "RW_REAL_PERSONAL_PERSONA_FALLBACK" in mtxt and "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5" in mtxt
    assert "install_cloudd_compat_hooks" in mtxt and "cloudd_compat=%d" in mtxt
    assert '"CKPersona"' in mtxt and '"personaWithIdentifier:error:"' in mtxt and '"initWithIdentifier:type:"' in mtxt
    assert "hook_ckp_init_id_type(__attribute__((ns_consumed)) id self" in mtxt
    assert '"UMUserPersonaAttributes"' in mtxt and '"personaAttributesForPersonaUniqueString:withError:"' in mtxt
    assert '"CKDAccountStore"' in mtxt and '"primaryAccountWithPersonaIdentifier:"' in mtxt
    assert '"C2RequestOptions"' in mtxt and '"sessionConfigurationWithName:"' in mtxt
    assert '"copyAndDecorateRequest:"' in mtxt and '"decorateTask:"' in mtxt
    assert 'sel_registerName("set_allowsHTTP3:")' in mtxt
    assert 'sel_registerName("set_allowsQUIC:")' in mtxt
    assert 'sel_registerName("set_assumesHTTP3Capable:")' in mtxt
    # Stage 3 native standalone apsd P12 client identity & BAA opt-out (strictly g_is_apsd)
    assert "rw_proc_is_apsd_only" in mtxt and "g_is_apsd" in mtxt
    assert "rw_apsd_p12_validate_stat" in mtxt and "rw_apsd_pass_validate_stat" in mtxt
    assert "rw_apsd_parse_passphrase" in mtxt and "rw_apsd_should_override_identity" in mtxt
    assert "/private/var/hakios_sapd/apns_identity.p12" in mtxt
    assert "/private/var/mobile/Library/ApplePushService/apns_identity.p12" in mtxt
    assert "SecPKCS12Import" in mtxt and "install_apsd_hooks" in mtxt and "apsd_standalone=1" in mtxt
    assert '"APSIdentityUtilities"' in mtxt and '"baaPushIdentityEnabled"' in mtxt
    assert '"useMultiIdentityProvider"' in mtxt and '"deviceIdentitySupported"' in mtxt
    assert '"albertIdentitySupported"' in mtxt
    assert '"APSKeychainClientIdentityProvider"' in mtxt
    assert '"_copyClientIdentityFromKeychain:"' in mtxt and '"hasUnderlyingIdentityChanged"' in mtxt
    assert "rw_apsd_secure_zero" in mtxt
    # P2-8: identityservicesd zero-VM iMessage compatibility (strictly g_is_identityservicesd)
    assert "rw_proc_is_identityservicesd_only" in mtxt and "g_is_identityservicesd" in mtxt
    assert "rw_ids_should_use_sw_p256" in mtxt and "rw_ids_should_disable_pisco_baa" in mtxt
    assert "rw_ids_p256_x963_is_sw_priv_blob" in mtxt and "rw_ids_p256_x963_is_compact" in mtxt
    assert "rw_ids_uuid_str_valid" in mtxt and "rw_ids_device_name_needs_align" in mtxt
    assert "rw_ids_uri_scheme_tag" in mtxt and "rw_ids_sanitize_diag_text" in mtxt
    assert "rw_ids_should_bridge_validation" in mtxt and "rw_ids_validation_len_valid" in mtxt
    assert "rw_ids_meta_field_safe" in mtxt and "rw_ids_format_user_agent_string" in mtxt
    assert "rw_ids_image_wants_rehook" in mtxt and "install_ids_hooks" in mtxt
    assert "rw_ids_is_setoken_id" in mtxt and "rw_ids_should_sw_import_seckey" in mtxt
    assert "rw_ids_addr_in_range" in mtxt and "rw_ids_should_synthesize_toid_attr" in mtxt
    assert "hook_ids_SecKeyCreateWithData" in mtxt and "hook_ids_SecKeyCopyAttributes" in mtxt
    assert "install_ids_seckey_hooks" in mtxt
    assert '"SecKeyP256Private"' in mtxt and '"compactPrivateKeyWithAccessControl:"' in mtxt
    assert '"getPrivateKeyRefWithError:"' in mtxt and '"IDSRegistrationMessage"' in mtxt
    assert '"handleResponseDictionary:"' in mtxt
    assert '"IDSValidationSession"' in mtxt and '"isSigningSupported"' in mtxt
    assert '"FTIDSMessage"' in mtxt and '"wantsBAASigning"' in mtxt
    assert '"IDSProfileValidateInvitationContext"' in mtxt and '"FTDeviceSupport"' in mtxt
    assert '"IDSValidationQueue"' in mtxt and '"queueBuildingValidationDataIfNecessaryForMessage:subsystem:withQueueCompletion:sendBlock:"' in mtxt
    assert '@"ids-validation"' in mtxt and "im_primary_queue" in mtxt
    assert '[mut removeObjectForKey:@"c"]' in mtxt and '[mut removeObjectForKey:@"ec"]' in mtxt
    assert "ids_imessage=1 kc=1" in mtxt
    # P2-8b: redwood_nacd on-demand zero-Apple-binary IOPower:/ 5x17B proofs + Mac14,2 J413AP parity
    nacd_txt = (REPO / "userland" / "redwood_nacd.mm").read_text(encoding="utf-8")
    for tok in (
        "kernelcache.release.mac14g",
        "0afedb88484e667f55f59d54596d001e644cd0a09b23ac463f488ea976d4cf27",
        "COMPRESSION_LZFSE",
        "iopower_enc.json",
        "Gq3489ugfi",
        "Fyp98tpgj",
        "kbjfrfpoJU",
        "oycqAZloTNDm",
        "abKPld1EcMni",
        "{0x28, 0x00, 0x00, 0x00}",
        "{0x3c, 0x06, 0x30",
        "ensure_engine_locked(true",
    ):
        assert tok in nacd_txt, f"missing expected P2-8b token in redwood_nacd.mm: {tok}"
    # GSA GsService2 identity alignment & missing AKAnisetteProvisioningDaemonProtocol hooks
    assert 'strcmp(base, "AppleIDAuthSupport") == 0' in mtxt
    assert "rw_url_is_gsa_host" in mtxt and "rw_url_is_gsa_grandslam" in mtxt and "rw_gsa_prov_headers_valid" in mtxt
    assert "rw_gsa_safe_op_name" in mtxt and "rw_gsa_format_safe_path" in mtxt
    assert "rw_hdr_is_redwood_internal" in mtxt and "rw_anisette_reprov_cooldown_allow" in mtxt
    assert "rw_fetch_anisette_headers_ex" in mtxt and "rw_trigger_anisette_reprovision" in mtxt
    assert "X-Redwood-GSA-Client-Info" in mtxt and "X-Redwood-GSA-Device-Id" in mtxt
    assert "X-Apple-I-Provisioning-Device-Id" in mtxt
    assert "gsas.apple.com" in mtxt and "idmsa.apple.com" in mtxt
    assert "ak_addAttestationDataHeaders" in mtxt and "hook_ak_add_attest_hdrs" in mtxt
    assert "ak_addClientInfoHeader" in mtxt and "hook_ak_add_client_info_hdr" in mtxt
    assert "ak_addDeviceUDIDHeader" in mtxt and "hook_ak_add_device_udid_hdr" in mtxt
    assert "ak_addProvisioningUDIDHeader" in mtxt and "hook_ak_add_prov_udid_hdr" in mtxt
    assert "_shouldProcessPushMessage:withAccount:" in mtxt and "hook_ak_should_process_push" in mtxt
    assert "rw_ak_push_should_suppress_cmd" in mtxt and "RW_AK_PUSH_CMD_LOGIN_CODE" in mtxt
    assert "rw_ak_push_should_suppress_cmd_ex" in mtxt and "RW_SELF_2FA_DISABLE_PATH" in mtxt
    assert "AKAppleIDCodeGenerator" in mtxt and "generateLoginCode:" in mtxt and "hook_ak_generate_login_code" in mtxt
    assert "rw_ak_login_code_url_build" in mtxt and "rw_ak_login_code_validate" in mtxt
    assert 'rw_apply_gsa_identity_to_mreq(mreq, nil, "ak_addDeviceUDID")' in mtxt
    assert "RW_AKD_GSA_DIAG_LOG_PATH" in mtxt and "rw_gsa_diag_append" in mtxt
    assert "rw_aa_login_safe_endpoint" in mtxt and "rw_aa_login_diag_append" in mtxt
    assert "AALoginAccountResponse" in mtxt and "_parseResponse:responseBody:" in mtxt and "hook_aa_login_acct_parse" in mtxt
    assert "rw_proc_wants_aa_login_delegates_align" in mtxt and "rw_url_is_aa_login_delegates" in mtxt
    assert "rw_url_is_aa_signin_login" in mtxt and "rw_url_is_aa_token_exchange" in mtxt
    assert "rw_aa_delegates_diag_append" in mtxt
    assert "AALoginDelegatesRequest" in mtxt and "hook_aa_login_delegates_url_req" in mtxt
    assert "AALoginAccountRequest" in mtxt and "hook_aa_login_acct_url_req" in mtxt
    assert "URLSession:task:getAppleIDHeadersForResponse:completionHandler:" in mtxt and "hook_aa_ctx_appleid_hdrs" in mtxt
    assert "initWithHTTPResponse:data:mediaType:" in mtxt and "hook_aa_resp_init_media" in mtxt
    assert "AIASSession" in mtxt and "hook_aias_request_with_url" in mtxt
    assert "eraseAnisetteWithCompletion:" in mtxt and "hook_nat_erase" in mtxt
    assert "eraseAnisetteForDevice:completion:" in mtxt and "hook_svc_erase_dev" in mtxt
    assert "resetDeviceIdentityWithCompletion:" in mtxt and "hook_svc_reset_id" in mtxt and "hook_apc_reset_id" in mtxt
    assert "setTimeAdjustmentWithServerTime:completion:" in mtxt and "hook_svc_set_time_adj" in mtxt and "hook_apc_set_time_adj" in mtxt
    assert "refreshBAADeviceTokenWithCompletion:" in mtxt and "hook_svc_refresh_baa" in mtxt and "hook_apc_refresh_baa" in mtxt
    assert "eraseWithCompletion:" in mtxt and "hook_apc_erase_comp" in mtxt
    # sync* MUST NOT wipe profile.bin / rotate MID mid-login (only erase*/resetDeviceIdentity reprovision)
    assert 'rw_trigger_anisette_reprovision("svc_sync")' not in mtxt
    assert 'rw_trigger_anisette_reprovision("nat_sync")' not in mtxt
    assert 'rw_trigger_anisette_reprovision("svc_sync_dev")' not in mtxt
    assert 'rw_trigger_anisette_reprovision("apc_sync")' not in mtxt
    settings_py = REPO / "scripts/userland/build_settings_fix_t113.py"
    assert settings_py.is_file() and b"\r\n" not in settings_py.read_bytes()
    st113 = settings_py.read_text(encoding="utf-8")
    assert "rw_settings_otclique_should_short_circuit_non_sep" in st113
    assert "rw_settings_otclique_should_short_circuit_non_sep(g_wifi_settings_fix_enabled)" in st113
    # Wave 9+11+12 regression guards: no bogus ipatool client header & no raw password fallback for X-Token in PART 4C
    assert "me.majd.ipatool" not in mtxt
    part4c_idx = mtxt.index("PART 4C")
    assert "ams_rawPassword" not in mtxt[part4c_idx:]
    # Security hygiene: never log raw Cookie, X-Token, GS-Token, DSID, GUID, ADSID, APNs/NAC secrets, or signed asset URLs
    for ln in mtxt.splitlines():
        if "rw_log(" in ln:
            for bad_tok in (
                "cookieHdr", "ddCookieHdr", "buyCookieHdr", "effBuyCookie", "effDdCookie",
                "winBuyCookieRaw", "winBuyHdrs", "winBuyAllHdrs", "winBuyBody", "winBuyBag",
                "winBuyGuid", "winBuyURL", "winBuyUA", "effGuid", "sigHdr", "sigB64", "sha20",
                "xtoken", "secToken", "gsToken", "assetURL", "adsid", "dsidStr", "guidStr",
                "nonceStr", "bodyEnc", "repSig", "nsTok", "pass_raw", "pass_clean", "p12Pass", "p12_buf",
                "loginCode", "codeObj", "repVal",
            ):
                assert bad_tok not in ln, f"Forbidden secret/URL logging ({bad_tok}) in {STORE_M}: {ln!r}"
    ani_h = REPO / "userland/redwood_anisette_util.h"
    assert ani_h.is_file() and b"\r\n" not in ani_h.read_bytes()
    anih_txt = ani_h.read_text(encoding="utf-8")
    assert "rw_auth_native_read_mode_uid" in anih_txt and "rw_auth_native_should_rewrite" in anih_txt

    sapd_plist = REPO / "userland/com.redwood.sapd.plist"
    assert sapd_plist.is_file() and b"\r\n" not in sapd_plist.read_bytes()
    stxt = sapd_plist.read_text(encoding="utf-8")
    assert "com.redwood.sapd" in stxt and "/private/var/hakios_sapd/sapd-home" in stxt

    ani_mm = REPO / "userland/redwood_anisetted.mm"
    ani_plist = REPO / "userland/com.redwood.anisetted.plist"
    assert ani_mm.is_file() and b"\r\n" not in ani_mm.read_bytes()
    assert ani_plist.is_file() and b"\r\n" not in ani_plist.read_bytes()
    amtxt = ani_mm.read_text(encoding="utf-8")
    assert "INADDR_LOOPBACK" in amtxt and "midFinishProvisioning" in amtxt and "apple_auth::ProfilePlatform::mac" in amtxt
    assert "apple_auth::ProfilePlatform::iphone" in amtxt and "RW_ANI_PLATFORM_PATH" in amtxt
    assert "X-Redwood-ADI-Platform" in amtxt and "X-Apple-I-Locale" in amtxt and "X-Apple-I-SRL-NO" in amtxt
    assert "apple_auth::ProfileKind::store" in amtxt and "X-Apple-AMD-M" in amtxt and "/store" in amtxt
    assert "apple_auth::generate_kbsync" in amtxt and "/kbsync" in amtxt
    assert "rw_ani_derive_login_code" in amtxt and "rw_ani_login_code_ttl_sec" in amtxt and '"/login_code"' in amtxt
    assert 'login_code\\":true' in amtxt
    # Scope dt:1 strictly to accountsd (never inject dt:1 into appstored native iOS buyProduct UA) + multi-region per-DSID FP auto-enroll
    assert "rw_store_fp_devtype_wants_dt1" in mtxt
    assert "rw_fp_dsid_set_contains" in mtxt and "rw_fp_dsid_set_add" in mtxt and "rw_fp_should_auto_enroll_per_dsid" in mtxt
    assert "g_fp_enroll_done_dsids" in mtxt
    assert 'access("/private/var/containers/Bundle/Application/.rw_fpdec_armed", F_OK)' not in mtxt
    assert "RW_V55_ANISETTE_HTTP_LOGIC" in amtxt and "recv_http_request" in amtxt
    assert '"/md"' in amtxt and '"/md/start"' in amtxt and '"/md/finish"' in amtxt and '"/md/erase"' in amtxt
    assert '"/store/start"' in amtxt and '"/store/finish"' in amtxt and '"/store/erase"' in amtxt
    assert "RW_ANI_MAX_BODY_BYTES" in amtxt and "RW_ANI_MAX_PROV_SESSIONS" in amtxt and "RW_ANI_PROV_SESSION_TTL_SEC" in amtxt
    assert "poll(&pfd, 1, -1)" in amtxt and "/shutdown" in amtxt
    assert "RW_V58_FPDEC_WATCH_LOGIC" in amtxt and "/v1/fairplay/status" in amtxt and "/v1/fairplay/scan" in amtxt
    assert "EVFILT_VNODE" in amtxt and "NOTE_WRITE" in amtxt
    assert "rw_ani_parse_http_status_line" in amtxt and "rw_ani_decode_chunked_bounds" in amtxt and "rw_ani_skip_dns_name" in amtxt
    assert "RW_FPDEC_MAX_DEBOUNCE_MS" in amtxt and "RW_FPDEC_COOLDOWN_MS" in amtxt and "RW_FPDEC_LOG_TAIL_KEEP_BYTES" in amtxt
    assert "rw_fpdec_debounce_next_timeout_ms" in amtxt and "rw_fpdec_log_tail_offset" in amtxt
    assert "rw_safe_nsstr" in amtxt and "rw_json_escape" in amtxt and "rw_set_socket_flags" in amtxt
    assert "rw_ani_backoff_is_open" in amtxt and "rw_ani_backoff_on_failure" in amtxt and "rw_ani_backoff_on_success" in amtxt
    assert "gsa_backoff" in amtxt and "store_backoff" in amtxt and "until_ms" in amtxt
    assert "X-Redwood-GSA-Client-Info" in amtxt and "X-Redwood-GSA-Device-Id" in amtxt
    assert "annibale" not in amtxt.lower()
    fpdec_h = REPO / "userland/redwood_fpdec.h"
    fpdec_c = REPO / "userland/redwood_fpdec.c"
    assert fpdec_h.is_file() and b"\r" not in fpdec_h.read_bytes()
    assert fpdec_c.is_file() and b"\r" not in fpdec_c.read_bytes()
    assert b"annibale" not in fpdec_c.read_bytes().lower()
    aa_patch = REPO / "patches/apple-auth-store-v1-md.patch"
    assert aa_patch.is_file() and b"\r\n" not in aa_patch.read_bytes()
    aa_ptxt = aa_patch.read_text(encoding="utf-8")
    assert "store_dsid" in aa_ptxt and "ProvisioningSession" in aa_ptxt and "ProfileKind::store" in aa_ptxt
    assert "annibale" not in aa_ptxt.lower()
    aptxt = ani_plist.read_text(encoding="utf-8")
    assert "com.redwood.anisetted" in aptxt and "/private/var/hakios_sapd/anisette_url.txt" in aptxt
    assert "<key>EnablePressuredExit</key>\n\t<false/>" in aptxt
    assert "<key>RunAtLoad</key>\n\t<true/>" in aptxt
    assert "<key>ProcessType</key>\n\t<string>Interactive</string>" in aptxt
    assert "<key>ThrottleInterval</key>\n\t<integer>1</integer>" in aptxt
    nac_plist = REPO / "userland/com.redwood.nacd.plist"
    assert nac_plist.is_file() and b"\r\n" not in nac_plist.read_bytes()
    nptxt = nac_plist.read_text(encoding="utf-8")
    assert "com.redwood.nacd" in nptxt and "<key>ProcessType</key>\n\t<string>Interactive</string>" in nptxt
    assert "listen(lfd, 64)" in amtxt and "g_async_workers" in amtxt and "rw_try_acquire_async_worker" in amtxt
    assert 'access("/private/var/hakios_sapd/anisette_url.txt", F_OK) != 0' in amtxt
    assert "rw_anisette_parse_loopback_url" in mtxt and "rw_http1_parse_response" in mtxt
    assert "rw_posix_loopback_http" in mtxt and "rw_anisette_http_request" in mtxt
    assert "rw_anisette_should_retry_connect_ex" in mtxt and "rw_anisette_should_fallback_to_orig" in mtxt
    assert "_attestationDataForRequestData:completion:" in mtxt and "hook_svc_iatt_req" in mtxt
    assert "_fetchAnisetteDataAndProvisionIfNecessary:device:completion:" in mtxt and "hook_svc_ifetch_dev" in mtxt
    assert "anisetteDataForDevice:provisionIfNecessary:" in mtxt and "hook_svc_sync_dev_data" in mtxt
    assert "_tq_anisetteDataWithRoutingInfoForLastKnownDSIDWithError:" in mtxt and "hook_nat_tq_last_dsid" in mtxt
    assert "_tq_anisetteDataForDSID:withError:" in mtxt and "hook_nat_tq_for_dsid" in mtxt
    assert "hook_nat_reset_id" in mtxt and "rw_anisette_unavailable_error" in mtxt
    cm_plist = REPO / "userland/com.redwood.clashmgr.plist"
    assert cm_plist.is_file() and b"\r\n" not in cm_plist.read_bytes()
    cmtxt = cm_plist.read_text(encoding="utf-8")
    assert "com.redwood.clashmgr" in cmtxt and "/private/var/hakios_clash/redwood_clashmgr" in cmtxt

    btxt = BUILD_SH.read_text(encoding="utf-8")
    assert btxt.count("exec-inject-4k-v31.patch") >= 2

    pack_txt = PACK_PY.read_text(encoding="utf-8")
    assert "libredwood26_store.dylib" in pack_txt
    assert "libredwood26_bio.dylib" in pack_txt
    assert "libredwood26_ne.dylib" in pack_txt
    assert "inject_ne26.c" in pack_txt
    assert "itunesstored" in pack_txt and "amsengagementd" in pack_txt and "storekitd" in pack_txt
    assert "com.redwood.sapd.plist" in pack_txt
    assert "com.apple.akd.plist" in pack_txt and "patch_akd_plist" in pack_txt
    assert "com.apple.passd.plist" in pack_txt and "sanitize_passd_plist" in pack_txt
    assert "com.apple.passd.in-app-payment" in pack_txt and "com.apple.passd.payment" in pack_txt and "com.apple.passd.library" in pack_txt and "com.apple.passd.assertions" in pack_txt
    assert "mobileactivationd" in pack_txt and "appleaccountd" in pack_txt
    assert 'store_entry = old_store_entry_v2 + " passd"' in pack_txt
    assert "len(ic_txt) < 4000" in pack_txt
    bio_m = REPO / "userland/inject_bio26.m"
    assert bio_m.is_file() and b"\r\n" not in bio_m.read_bytes()
    biotxt = bio_m.read_text(encoding="utf-8")
    assert "evaluatePolicy:options:error:" in biotxt
    assert "canEvaluateCorePolicy:error:" in biotxt
    assert "appstored" in biotxt and "amsaccountsd" in biotxt and "storekitd" in biotxt
    assert "LocalAuthentication.framework/LocalAuthentication" in biotxt
    ne_c = REPO / "userland/inject_ne26.c"
    assert ne_c.is_file() and b"\r\n" not in ne_c.read_bytes()
    netxt = ne_c.read_text(encoding="utf-8")
    assert "annibale" not in netxt.lower()
    assert "NEUserNotification" in netxt and "shouldPromptForLocalAuthentication" in netxt
    assert "RW_NE_FLAG_PATH_PRIMARY" in netxt and "fstat(fd, &st)" in netxt
    assert "O_NOFOLLOW | O_NONBLOCK" in netxt and "invalidate" in netxt
    assert "O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK" in netxt
    # v58 (R3.2): NEUserNotification must NEVER be sent unrecognized createLAContext selector
    assert "createLAContext" not in netxt
    assert "LocalAuthentication.framework/LocalAuthentication" in netxt
    assert "RTLD_LAZY | RTLD_GLOBAL" in netxt
    assert "rw_ne_alloc_init_la_context" in netxt
    assert 'sel_registerName("release")' in netxt
    assert "RW_LA_ERR_UNKNOWN" in netxt and "RW_LA_ERR_PASSCODE_NOT_SET" in netxt
    print("  PASS: static & LF hygiene verified")


def gate2_asan_token_extractor(cc: str) -> None:
    print("[2/3] Running ASan+UBSan host unit tests for apiToken extractor & Anisette URL/rinfo parser...")
    c_code = r"""
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "redwood_anisette_util.h"

static size_t extract_longest_quoted(const char *body, char *out, size_t out_cap) {
    size_t best_len = 0;
    if (!body || !out || out_cap == 0) return 0;
    out[0] = '\0';
    for (const char *p = body; *p != '\0'; p++) {
        if (*p == '"') {
            const char *end = strchr(p + 1, '"');
            if (!end) break;
            size_t len = (size_t)(end - p - 1);
            if (len > best_len && len < out_cap) {
                best_len = len;
                memcpy(out, p + 1, len);
                out[len] = '\0';
            }
            p = end;
        }
    }
    return best_len > 40 ? best_len : 0;
}

int main(void) {
    char out[256];
    const char *tok = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdG9yZWZyb250IjoiMTQzNDY1In0.sig1234567890";
    const char *json = "{\"status\":0,\"token\":\"eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdG9yZWZyb250IjoiMTQzNDY1In0.sig1234567890\"}";
    size_t n = extract_longest_quoted(json, out, sizeof(out));
    assert(n == strlen(tok));
    assert(strcmp(out, tok) == 0);

    /* Short JSON must be rejected */
    assert(extract_longest_quoted("{\"a\":\"short\"}", out, sizeof(out)) == 0);
    /* Malformed unclosed quote must not OOB */
    assert(extract_longest_quoted("{\"a\":\"unclosed_very_long_string_that_never_ends_12345678901234567890", out, sizeof(out)) == 0);
    /* Oversized string exceeding out_cap must not overflow */
    char tiny[32];
    assert(extract_longest_quoted(json, tiny, sizeof(tiny)) == 0);

    /* v40 Anisette URL sanitizer & routingInfo parser */
    char u[128];
    assert(rw_anisette_sanitize_url("  http://192.168.1.13:6969 \r\n", u, sizeof(u)) == true);
    assert(strcmp(u, "http://192.168.1.13:6969") == 0);
    assert(rw_anisette_sanitize_url("https://ani.local/v3/get_headers\n", u, sizeof(u)) == true);
    assert(strcmp(u, "https://ani.local/v3/get_headers") == 0);
    assert(rw_anisette_sanitize_url("off\n", u, sizeof(u)) == false);
    assert(rw_anisette_sanitize_url("OFF", u, sizeof(u)) == false);
    assert(rw_anisette_sanitize_url("# http://commented:6969", u, sizeof(u)) == false);
    assert(rw_anisette_sanitize_url("file:///etc/passwd", u, sizeof(u)) == false);
    assert(rw_anisette_sanitize_url("http://", u, sizeof(u)) == false);
    assert(rw_anisette_sanitize_url("http://bad host:6969", u, sizeof(u)) == false);
    assert(rw_anisette_sanitize_url("http://127.0.0.1:6969", u, 10) == false);

    assert(rw_anisette_parse_rinfo("17106176") == 17106176ULL);
    assert(rw_anisette_parse_rinfo(" 50660608 ") == 50660608ULL);
    assert(rw_anisette_parse_rinfo(NULL) == RW_ANISETTE_DEFAULT_RINFO);
    assert(rw_anisette_parse_rinfo("") == RW_ANISETTE_DEFAULT_RINFO);
    assert(rw_anisette_parse_rinfo("notanumber") == RW_ANISETTE_DEFAULT_RINFO);
    assert(rw_anisette_parse_rinfo("99999999999999999999999999999999") == RW_ANISETTE_DEFAULT_RINFO);

    /* v45 Anisette HTTP endpoint parser & JSON body validator */
    char host[64], path[64];
    uint16_t port = 0;
    assert(rw_anisette_parse_http_endpoint("http://192.168.1.13:6969", host, sizeof(host), &port, path, sizeof(path)) == true);
    assert(strcmp(host, "192.168.1.13") == 0 && port == 6969 && strcmp(path, "/") == 0);
    assert(rw_anisette_parse_http_endpoint("http://ani.lan/v3/get_headers", host, sizeof(host), &port, path, sizeof(path)) == true);
    assert(strcmp(host, "ani.lan") == 0 && port == 80 && strcmp(path, "/v3/get_headers") == 0);
    assert(rw_anisette_parse_http_endpoint("https://ani.lan:6969", host, sizeof(host), &port, path, sizeof(path)) == false);
    assert(rw_anisette_parse_http_endpoint("http://192.168.1.13:0", host, sizeof(host), &port, path, sizeof(path)) == false);
    assert(rw_anisette_parse_http_endpoint("http://192.168.1.13:70000", host, sizeof(host), &port, path, sizeof(path)) == false);
    assert(rw_anisette_parse_http_endpoint("http://user@192.168.1.13:6969", host, sizeof(host), &port, path, sizeof(path)) == false);

    const char *v3_json = "{\"X-Apple-I-MD\":\"OTP123==\",\"X-Apple-I-MD-M\":\"MID456==\",\"X-Apple-I-MD-RINFO\":\"50660608\",\"X-Apple-I-MD-LU\":\"ABCD\"}";
    bool mid = false, otp = false, lu = false;
    uint64_t rinfo = 0;
    assert(rw_anisette_check_json_body(v3_json, strlen(v3_json), &mid, &otp, &lu, &rinfo) == true);
    assert(mid && otp && lu && rinfo == 50660608ULL);

    const char *v3_num = "{\"X-Apple-I-MD-M\":\"M1\",\"X-Apple-I-MD\":\"O1\",\"X-Apple-I-MD-RINFO\":17106176}";
    assert(rw_anisette_check_json_body(v3_num, strlen(v3_num), &mid, &otp, &lu, &rinfo) == true);
    assert(mid && otp && !lu && rinfo == 17106176ULL);

    const char *v3_bad = "{\"X-Apple-I-MD-M\":\"M1\",\"X-Apple-I-MD\":\"\"}";
    assert(rw_anisette_check_json_body(v3_bad, strlen(v3_bad), &mid, &otp, &lu, &rinfo) == false);
    assert(mid && !otp);

    /* v49 loopback check, strict u64 dsid, Store AMD & kbsync JSON validators */
    assert(rw_anisette_is_loopback_url("http://127.0.0.1:6969") == true);
    assert(rw_anisette_is_loopback_url("http://localhost:6969") == true);
    assert(rw_anisette_is_loopback_url("http://192.168.1.13:6969") == false);
    assert(rw_anisette_is_loopback_url("https://127.0.0.1:6969") == false);

    uint64_t dsid = 0;
    assert(rw_anisette_parse_u64_strict("12345678901234", &dsid) == true && dsid == 12345678901234ULL);
    assert(rw_anisette_parse_u64_strict("0", &dsid) == false);
    assert(rw_anisette_parse_u64_strict("123abc", &dsid) == false);
    assert(rw_anisette_parse_u64_strict("999999999999999999999999", &dsid) == false);

    bool amdm = false, amd = false;
    const char *st_ok = "{\"X-Apple-AMD\":\"AAAABBBB\",\"X-Apple-AMD-M\":\"CCCCDDDD\"}";
    assert(rw_anisette_check_store_json_body(st_ok, strlen(st_ok), &amdm, &amd) == true && amdm && amd);
    const char *st_bad = "{\"X-Apple-AMD-M\":\"CCCCDDDD\"}";
    assert(rw_anisette_check_store_json_body(st_bad, strlen(st_bad), &amdm, &amd) == false && amdm && !amd);

    bool hkb = false;
    uint64_t kbytes = 0;
    const char *kb_ok = "{\"kbsync\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"bytes\":212,\"dsid\":\"1\"}";
    assert(rw_anisette_check_kbsync_json_body(kb_ok, strlen(kb_ok), &hkb, &kbytes) == true && hkb && kbytes == 212ULL);
    const char *kb_short = "{\"kbsync\":\"short\",\"bytes\":212}";
    assert(rw_anisette_check_kbsync_json_body(kb_short, strlen(kb_short), &hkb, &kbytes) == false && !hkb);

    /* v54/w84 accountsd /auth/v1/native compat mode parser & request matcher */
    assert(rw_auth_native_parse_mode("mac-fast\n", 9) == RW_AUTH_NATIVE_MAC_FAST);
    assert(rw_auth_native_parse_mode("  MAC-FAST \r\n", 13) == RW_AUTH_NATIVE_MAC_FAST);
    assert(rw_auth_native_parse_mode("fast\n", 5) == RW_AUTH_NATIVE_FAST);
    assert(rw_auth_native_parse_mode("  FAST \r\n", 9) == RW_AUTH_NATIVE_FAST);
    assert(rw_auth_native_parse_mode("itunes-ua\n", 10) == RW_AUTH_NATIVE_ITUNES_UA);
    assert(rw_auth_native_parse_mode("iTunes-UA", 9) == RW_AUTH_NATIVE_ITUNES_UA);
    assert(rw_auth_native_parse_mode("off\n", 4) == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_parse_mode("0", 1) == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_parse_mode("", 0) == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_parse_mode("# fast", 6) == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_parse_mode("garbage_mode", 12) == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_parse_mode("aaaaaaaaaaaaaaaaaaaaaaaaaaaa", 28) == RW_AUTH_NATIVE_OFF);

    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_MAC_FAST,
        "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_MAC_FAST);
    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_FAST,
        "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_FAST);
    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_ITUNES_UA,
        "post", "AUTH.ITUNES.APPLE.COM", "/auth/v1/native") == RW_AUTH_NATIVE_ITUNES_UA);
    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_OFF,
        "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_should_rewrite(false, true, RW_AUTH_NATIVE_MAC_FAST,
        "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_should_rewrite(true, false, RW_AUTH_NATIVE_MAC_FAST,
        "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_FAST,
        "GET", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_FAST,
        "POST", "buy.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_FAST,
        "POST", "auth.itunes.apple.com", "/auth/v1/otp/1.5/finish") == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_FAST,
        "POST", "auth.itunes.apple.com", "/auth/v1/native/fast") == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_FAST,
        "POST", "auth.itunes.apple.com", "/auth/v1/native/") == RW_AUTH_NATIVE_OFF);

    /* 429/503 fast/mac-fast -> /auth/v1/native bounded 1-shot fallback + anti-storm guard + cluster classifier */
    assert(rw_auth_native_should_fallback_on_429(RW_AUTH_NATIVE_MAC_FAST, 429L, false) == true);
    assert(rw_auth_native_should_fallback_on_429(RW_AUTH_NATIVE_MAC_FAST, 429L, true) == false);
    assert(rw_auth_native_should_fallback_on_429(RW_AUTH_NATIVE_FAST, 429L, false) == true);
    assert(rw_auth_native_should_fallback_on_429(RW_AUTH_NATIVE_FAST, 429L, true) == false);
    assert(rw_auth_native_should_fallback_on_429(RW_AUTH_NATIVE_FAST, 200L, false) == false);
    assert(rw_auth_native_should_fallback_on_429(RW_AUTH_NATIVE_FAST, 400L, false) == false);
    assert(rw_auth_native_should_fallback_on_429(RW_AUTH_NATIVE_ITUNES_UA, 429L, false) == false);
    assert(rw_auth_native_should_fallback_on_429(RW_AUTH_NATIVE_OFF, 429L, false) == false);
    assert(rw_auth_native_should_fallback_on_status(RW_AUTH_NATIVE_MAC_FAST, 503L, false, 0L) == true);
    assert(rw_auth_native_should_fallback_on_status(RW_AUTH_NATIVE_MAC_FAST, 429L, false, 0L) == true);
    assert(rw_auth_native_should_fallback_on_status(RW_AUTH_NATIVE_MAC_FAST, 429L, false, 120L) == false);
    assert(rw_auth_native_should_fallback_on_status(RW_AUTH_NATIVE_FAST, 503L, false, 0L) == false);
    {
        rw_auth_native_guard_t g = { 0 };
        assert(rw_auth_native_guard_allow(&g, 1000LL) == true);
        assert(rw_auth_native_guard_allow(&g, 2000LL) == true);
        assert(rw_auth_native_guard_allow(&g, 3000LL) == true);
        /* 4th rapid silent request within 30s triggers 30s local cooldown */
        assert(rw_auth_native_guard_allow(&g, 4000LL) == false);
        assert(rw_auth_native_guard_rem_ms(&g, 4000LL, false) == 30000LL);
        assert(rw_auth_native_guard_allow(&g, 33999LL) == false);
        /* Interactive password entry bypasses local silent burst cooldown (bounded 3/30s -> 15s) */
        assert(rw_auth_native_guard_allow_ex(&g, 5000LL, true) == true);
        assert(rw_auth_native_guard_allow_ex(&g, 6000LL, true) == true);
        assert(rw_auth_native_guard_allow_ex(&g, 7000LL, true) == true);
        assert(rw_auth_native_guard_allow_ex(&g, 8000LL, true) == false);
        assert(rw_auth_native_guard_rem_ms(&g, 8000LL, true) == 15000LL);
        assert(rw_auth_native_guard_allow_ex(&g, 23001LL, true) == true);
        assert(rw_auth_native_guard_allow(&g, 34001LL) == true);
        /* Server Retry-After on empty 200 clamps to 15..180s and blocks BOTH silent and interactive */
        rw_auth_native_guard_record(&g, 40000LL, 200L, 0UL, 1420L, false);
        assert(rw_auth_native_guard_allow(&g, 40000LL + 179999LL) == false);
        assert(rw_auth_native_guard_allow_ex(&g, 40000LL + 179999LL, true) == false);
        assert(rw_auth_native_guard_rem_ms(&g, 40000LL + 100000LL, true) == 80000LL);
        assert(rw_auth_native_guard_allow(&g, 40000LL + 180001LL) == true);
        assert(rw_auth_native_guard_allow_ex(&g, 40000LL + 180001LL, true) == true);
    }
    {
        char ctag[16];
        rw_auth_native_cluster_tag("daiquiri:111:mr46:7987:daiquiri-amp-commerce-sketchy-int-001", ctag, sizeof(ctag));
        assert(strcmp(ctag, "sketchy") == 0);
        rw_auth_native_cluster_tag("daiquiri:117:mr47:7987:daiquiri-amp-commerce-l7services-int-003", ctag, sizeof(ctag));
        assert(strcmp(ctag, "l7services") == 0);
        rw_auth_native_cluster_tag("daiquiri:123:other-pool", ctag, sizeof(ctag));
        assert(strcmp(ctag, "other") == 0);
        rw_auth_native_cluster_tag(NULL, ctag, sizeof(ctag));
        assert(strcmp(ctag, "none") == 0);
    }

#ifndef _WIN32
    /* C1 fstat validator + real FS tests for auth_native_mode.txt */
    assert(rw_auth_native_validate_stat(S_IFREG | 0644, 0, 5, 0));
    assert(!rw_auth_native_validate_stat(S_IFREG | 0644, 501, 5, 0));
    assert(!rw_auth_native_validate_stat(S_IFREG | 0664, 0, 5, 0));
    assert(!rw_auth_native_validate_stat(S_IFREG | 0646, 0, 5, 0));
    assert(!rw_auth_native_validate_stat(S_IFREG | 0644, 0, 65, 0));
    assert(!rw_auth_native_validate_stat(S_IFIFO | 0644, 0, 5, 0));

    char adir[] = "/tmp/rw_auth_mode_XXXXXX";
    assert(mkdtemp(adir) != NULL);
    uid_t auid = geteuid();
    uid_t awrong = (auid == 0) ? (uid_t)501 : (uid_t)0;
    char p_miss[256], p_mfast[256], p_fast[256], p_ua[256], p_off[256], p_grp[256], p_big[256], p_sym[256], p_fifo[256];
    snprintf(p_miss, sizeof(p_miss), "%s/missing.txt", adir);
    snprintf(p_mfast, sizeof(p_mfast), "%s/mfast.txt", adir);
    snprintf(p_fast, sizeof(p_fast), "%s/fast.txt", adir);
    snprintf(p_ua, sizeof(p_ua), "%s/ua.txt", adir);
    snprintf(p_off, sizeof(p_off), "%s/off.txt", adir);
    snprintf(p_grp, sizeof(p_grp), "%s/grp.txt", adir);
    snprintf(p_big, sizeof(p_big), "%s/big.txt", adir);
    snprintf(p_sym, sizeof(p_sym), "%s/sym.txt", adir);
    snprintf(p_fifo, sizeof(p_fifo), "%s/fifo.txt", adir);

    {
        int fd;
        fd = open(p_mfast, O_WRONLY | O_CREAT | O_TRUNC, 0600); assert(fd >= 0 && write(fd, "mac-fast\n", 9) == 9 && fchmod(fd, 0644) == 0); close(fd);
        fd = open(p_fast, O_WRONLY | O_CREAT | O_TRUNC, 0600); assert(fd >= 0 && write(fd, "fast\n", 5) == 5 && fchmod(fd, 0644) == 0); close(fd);
        fd = open(p_ua, O_WRONLY | O_CREAT | O_TRUNC, 0600); assert(fd >= 0 && write(fd, "itunes-ua\n", 10) == 10 && fchmod(fd, 0644) == 0); close(fd);
        fd = open(p_off, O_WRONLY | O_CREAT | O_TRUNC, 0600); assert(fd >= 0 && write(fd, "off\n", 4) == 4 && fchmod(fd, 0644) == 0); close(fd);
        fd = open(p_grp, O_WRONLY | O_CREAT | O_TRUNC, 0600); assert(fd >= 0 && write(fd, "fast\n", 5) == 5 && fchmod(fd, 0664) == 0); close(fd);
        char b80[80]; memset(b80, 'a', sizeof(b80)); memcpy(b80, "fast\n", 5);
        fd = open(p_big, O_WRONLY | O_CREAT | O_TRUNC, 0600); assert(fd >= 0 && write(fd, b80, sizeof(b80)) == (ssize_t)sizeof(b80) && fchmod(fd, 0644) == 0); close(fd);
        assert(symlink(p_fast, p_sym) == 0);
        assert(mkfifo(p_fifo, 0644) == 0);
    }

    assert(rw_auth_native_read_mode_uid(p_miss, auid) == RW_AUTH_NATIVE_FAST);      /* missing -> default native iOS fast */
    assert(rw_auth_native_read_mode_uid(p_mfast, auid) == RW_AUTH_NATIVE_MAC_FAST);
    assert(rw_auth_native_read_mode_uid(p_fast, auid) == RW_AUTH_NATIVE_FAST);
    assert(rw_auth_native_read_mode_uid(p_ua, auid) == RW_AUTH_NATIVE_ITUNES_UA);
    assert(rw_auth_native_read_mode_uid(p_off, auid) == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_read_mode_uid(p_fast, awrong) == RW_AUTH_NATIVE_OFF);     /* non-root rejected */
    assert(rw_auth_native_read_mode_uid(p_grp, auid) == RW_AUTH_NATIVE_OFF);        /* group-writable rejected */
    assert(rw_auth_native_read_mode_uid(p_big, auid) == RW_AUTH_NATIVE_OFF);        /* > 64 B rejected */
    assert(rw_auth_native_read_mode_uid(p_sym, auid) == RW_AUTH_NATIVE_OFF);        /* symlink rejected (ELOOP) */
    assert(rw_auth_native_read_mode_uid(p_fifo, auid) == RW_AUTH_NATIVE_OFF);       /* FIFO rejected */
    assert(rw_auth_native_read_mode_uid(adir, auid) == RW_AUTH_NATIVE_OFF);         /* dir rejected */

    unlink(p_mfast); unlink(p_fast); unlink(p_ua); unlink(p_off); unlink(p_grp); unlink(p_big);
    unlink(p_sym); unlink(p_fifo); rmdir(adir);
#endif
    puts("ASAN_TOKEN_EXTRACTOR_OK");
    return 0;
}
"""
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "t.c"
        exe = Path(td) / "t"
        src.write_text(c_code, encoding="utf-8")
        flags = ["-O1", "-g", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror", f"-I{REPO / 'userland'}"]
        if os.name != "nt":
            flags += ["-fsanitize=address,undefined"]
        subprocess.run([cc, *flags, str(src), "-o", str(exe)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        assert "ASAN_TOKEN_EXTRACTOR_OK" in r.stdout
    print("  PASS: ASan+UBSan apiToken + Anisette URL/rinfo parsers verified")


def gate2b_asan_ne26(cc: str) -> None:
    print("[2b/3] Running ASan+UBSan host unit tests for inject_ne26.c (decision matrix + C1 fstat/root/FIFO/symlink gate)...")
    c_code = r"""
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#define RW_NE_HOST_TEST 1
#include "inject_ne26.c"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

#ifndef _WIN32
static void write_flag_file(const char *path, const char *content, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    if (len > 0) {
        assert(write(fd, content, len) == (ssize_t)len);
    }
    assert(fchmod(fd, mode) == 0);
    close(fd);
}
#endif

int main(void) {
    /* 1. Process scoping: strictly nehelper only */
    assert(rw_ne_is_target_process("nehelper"));
    assert(!rw_ne_is_target_process("Preferences"));
    assert(!rw_ne_is_target_process("SpringBoard"));
    assert(!rw_ne_is_target_process("nesessionmanager"));
    assert(!rw_ne_is_target_process("neagent"));
    assert(!rw_ne_is_target_process(""));
    assert(!rw_ne_is_target_process(NULL));

    /* 2. Flag parser: opt-in only, whitespace tolerant, default OFF */
    assert(!rw_ne_parse_flag_text(NULL, 0));
    assert(!rw_ne_parse_flag_text("", 0));
    assert(!rw_ne_parse_flag_text("0\n", 2));
    assert(!rw_ne_parse_flag_text("off\n", 4));
    assert(!rw_ne_parse_flag_text("false", 5));
    assert(!rw_ne_parse_flag_text("no", 2));
    assert(!rw_ne_parse_flag_text("   \n\t", 5));
    assert(rw_ne_parse_flag_text("1", 1));
    assert(rw_ne_parse_flag_text("1\n", 2));
    assert(rw_ne_parse_flag_text("  1 \r\n", 6));
    assert(rw_ne_parse_flag_text("on\n", 3));
    assert(rw_ne_parse_flag_text("true\n", 5));
    assert(rw_ne_parse_flag_text("yes", 3));

    /* 3. Decision matrix: ONLY skip when flag=ON + orig=YES + MKB=3 + can=NO + LA/{-10,-1000,-5} */
    assert(rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "com.apple.LocalAuthentication", -10));
    assert(rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "com.apple.LocalAuthentication", -1000));
    assert(rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "com.apple.LocalAuthentication", -5));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        false, true, 3, false, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        false, true, 3, false, "com.apple.LocalAuthentication", -1000));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        false, true, 3, false, "com.apple.LocalAuthentication", -5));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, false, 3, false, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, false, 3, false, "com.apple.LocalAuthentication", -1000));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 0, false, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 0, false, "com.apple.LocalAuthentication", -1000));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 0, false, "com.apple.LocalAuthentication", -5));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 1, false, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 2, false, "com.apple.LocalAuthentication", -1000));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, -1, false, "com.apple.LocalAuthentication", -1000));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, true, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, true, "com.apple.LocalAuthentication", -1000));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, true, "com.apple.LocalAuthentication", -5));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "com.apple.LocalAuthentication", -8));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "com.apple.LocalAuthentication", -1));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "com.apple.LocalAuthentication", -2));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "com.apple.LocalAuthentication", -4));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "OtherDomain", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "OtherDomain", -1000));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, NULL, -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, NULL, -1000));

#ifndef _WIN32
    /* 4. C1 fstat validator unit tests */
    assert(rw_ne_validate_flag_stat(S_IFREG | 0644, 0, 2, 0));
    assert(rw_ne_validate_flag_stat(S_IFREG | 0600, 0, 256, 0));
    assert(!rw_ne_validate_flag_stat(S_IFREG | 0644, 501, 2, 0));      /* non-root rejected */
    assert(!rw_ne_validate_flag_stat(S_IFREG | 0664, 0, 2, 0));        /* group-writable rejected */
    assert(!rw_ne_validate_flag_stat(S_IFREG | 0646, 0, 2, 0));        /* world-writable rejected */
    assert(!rw_ne_validate_flag_stat(S_IFREG | 0644, 0, 0, 0));        /* empty rejected */
    assert(!rw_ne_validate_flag_stat(S_IFREG | 0644, 0, 257, 0));      /* oversized > 256 B rejected */
    assert(!rw_ne_validate_flag_stat(S_IFIFO | 0644, 0, 2, 0));        /* FIFO rejected */
    assert(!rw_ne_validate_flag_stat(S_IFDIR | 0755, 0, 64, 0));       /* directory rejected */

    /* 5. Real filesystem C1 tests (valid file, non-matching uid, group/world-writable, symlink, FIFO, oversized) */
    char dir[] = "/tmp/rw_ne26_test_XXXXXX";
    assert(mkdtemp(dir) != NULL);
    uid_t my_uid = geteuid();
    uid_t wrong_uid = (my_uid == 0) ? (uid_t)501 : (uid_t)0;

    char p_ok[256], p_off[256], p_grp[256], p_oth[256], p_big[256], p_sym[256], p_fifo[256];
    snprintf(p_ok, sizeof(p_ok), "%s/ok", dir);
    snprintf(p_off, sizeof(p_off), "%s/off", dir);
    snprintf(p_grp, sizeof(p_grp), "%s/grp", dir);
    snprintf(p_oth, sizeof(p_oth), "%s/oth", dir);
    snprintf(p_big, sizeof(p_big), "%s/big", dir);
    snprintf(p_sym, sizeof(p_sym), "%s/sym", dir);
    snprintf(p_fifo, sizeof(p_fifo), "%s/fifo", dir);

    write_flag_file(p_ok, "1\n", 2, 0644);
    write_flag_file(p_off, "0\n", 2, 0644);
    write_flag_file(p_grp, "1\n", 2, 0664);
    write_flag_file(p_oth, "1\n", 2, 0646);
    char big_buf[300];
    memset(big_buf, '1', sizeof(big_buf));
    big_buf[0] = '1'; big_buf[1] = '\n';
    write_flag_file(p_big, big_buf, sizeof(big_buf), 0644);
    assert(symlink(p_ok, p_sym) == 0);
    assert(mkfifo(p_fifo, 0644) == 0);

    assert(rw_ne_read_flag_file_uid(p_ok, my_uid) == true);
    assert(rw_ne_read_flag_file_uid(p_ok, wrong_uid) == false);    /* non-root / wrong uid rejected */
    assert(rw_ne_read_flag_file_uid(p_off, my_uid) == false);      /* explicit off rejected */
    assert(rw_ne_read_flag_file_uid(p_grp, my_uid) == false);      /* group-writable rejected */
    assert(rw_ne_read_flag_file_uid(p_oth, my_uid) == false);      /* world-writable rejected */
    assert(rw_ne_read_flag_file_uid(p_big, my_uid) == false);      /* > 256 B rejected */
    assert(rw_ne_read_flag_file_uid(p_sym, my_uid) == false);      /* symlink rejected via O_NOFOLLOW */
    assert(rw_ne_read_flag_file_uid(p_fifo, my_uid) == false);     /* FIFO non-blocking + !S_ISREG rejected */
    assert(rw_ne_read_flag_file_uid(dir, my_uid) == false);        /* directory rejected */
    assert(rw_ne_read_flag_file_uid(NULL, my_uid) == false);

    unlink(p_ok); unlink(p_off); unlink(p_grp); unlink(p_oth);
    unlink(p_big); unlink(p_sym); unlink(p_fifo); rmdir(dir);
#endif

    puts("ASAN_NE26_HOST_PASS");
    return 0;
}
"""
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "t_ne26.c"
        exe = Path(td) / "t_ne26"
        src.write_text(c_code, encoding="utf-8")
        flags = ["-O1", "-g", "-Wall", "-Wextra", "-Wformat=2", "-Werror", f"-I{REPO / 'userland'}"]
        if os.name != "nt":
            flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        subprocess.run([cc, *flags, str(src), "-o", str(exe)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        assert "ASAN_NE26_HOST_PASS" in r.stdout
    print("  PASS: ASan+UBSan inject_ne26.c decision matrix + C1 fstat/root/FIFO/symlink gate verified")


def gate2c_asan_auth_compat(cc: str) -> None:
    print("[2c/3] Running ASan+UBSan host unit tests for akd _publicAPSToken & AppleAccount/Preferences hooks...")
    mtxt = STORE_M.read_text(encoding="utf-8")
    start_tag = "/* BEGIN RW_V54_AUTH_LOGIC */"
    end_tag = "/* END RW_V54_AUTH_LOGIC */"
    i0 = mtxt.index(start_tag)
    i1 = mtxt.index(end_tag, i0) + len(end_tag)
    logic_c = mtxt[i0:i1]
    c_code = (
        "#include <assert.h>\n"
        "#include <stdbool.h>\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n\n"
        + logic_c
        + r"""

int main(void) {
    /* 1. akd -[AKAppleIDPushHelperService _publicAPSToken] decision matrix */
    /* Reentrant probe / missing ivars / nil queue must always passthrough to orig */
    assert(rw_akd_aps_token_decide(true, true, true, false, false) == RW_APS_ACTION_PASSTHROUGH);
    assert(rw_akd_aps_token_decide(false, false, true, false, false) == RW_APS_ACTION_PASSTHROUGH);
    assert(rw_akd_aps_token_decide(false, true, false, false, false) == RW_APS_ACTION_PASSTHROUGH);
    /* Non-nil connection AND non-nil token must 100% passthrough (zero regression if APNs works) */
    assert(rw_akd_aps_token_decide(false, true, true, true, true) == RW_APS_ACTION_PASSTHROUGH);
    /* Nil connection or nil token skips 30s APSTokenPopulate semaphore wait */
    assert(rw_akd_aps_token_decide(false, true, true, true, false) == RW_APS_ACTION_FAST_NIL);
    assert(rw_akd_aps_token_decide(false, true, true, false, false) == RW_APS_ACTION_FAST_NIL);
    assert(rw_akd_aps_token_decide(false, true, true, false, true) == RW_APS_ACTION_FAST_NIL);

    /* 2. AppleAccount -[AADeviceProvisioningSession deviceProvisioningInfo] decision matrix */
    /* Opt-out: strictly passthrough when anisette URL is not configured */
    assert(rw_aa_dev_prov_decide(false, true, true, 24, 24) == RW_AA_PROV_PASSTHROUGH);
    assert(rw_aa_dev_prov_decide(false, true, false, 24, 24) == RW_AA_PROV_PASSTHROUGH);
    /* Match 23G90 0x1b95341a8: nil _dsid returns nil immediately */
    assert(rw_aa_dev_prov_decide(true, true, false, 24, 24) == RW_AA_PROV_NIL_NO_DSID);
    /* Valid MID+OTP strings relay @{mid_data, otp_data}; incomplete/empty falls back to orig */
    assert(rw_aa_dev_prov_decide(true, true, true, 24, 24) == RW_AA_PROV_RELAY_DICT);
    assert(rw_aa_dev_prov_decide(true, false, false, 24, 24) == RW_AA_PROV_RELAY_DICT);
    assert(rw_aa_dev_prov_decide(true, true, true, 0, 24) == RW_AA_PROV_PASSTHROUGH);
    assert(rw_aa_dev_prov_decide(true, true, true, 24, 0) == RW_AA_PROV_PASSTHROUGH);
    assert(rw_aa_dev_prov_decide(true, true, true, 0, 0) == RW_AA_PROV_PASSTHROUGH);

    /* 3. AppleAccount -[AAURLSessionContext _additionalAbsintheHeadersForData:withFlowID:completion:] */
    assert(rw_aa_should_skip_absinthe(true, true) == true);
    assert(rw_aa_should_skip_absinthe(false, true) == false);
    assert(rw_aa_should_skip_absinthe(true, false) == false);
    assert(rw_aa_should_skip_absinthe(false, false) == false);

    /* 4. Process scoping: AppleAccount hooks & Preferences strict isolation */
    assert(rw_proc_wants_aa_hooks("Preferences") == true);
    assert(rw_proc_wants_aa_hooks("appleaccountd") == true);
    assert(rw_proc_wants_aa_hooks("accountsd") == true);
    assert(rw_proc_wants_aa_hooks("ind") == true);
    assert(rw_proc_wants_aa_hooks("familycircled") == true);
    assert(rw_proc_wants_aa_hooks("akd") == false);
    assert(rw_proc_wants_aa_hooks("AppStore") == false);
    assert(rw_proc_wants_aa_hooks("mobileactivationd") == false);
    assert(rw_proc_wants_aa_hooks("Weather") == false);
    assert(rw_proc_wants_aa_hooks("") == false);
    assert(rw_proc_wants_aa_hooks(NULL) == false);

    assert(rw_proc_is_preferences_only("Preferences") == true);
    assert(rw_proc_is_preferences_only("Preferencesd") == false);
    assert(rw_proc_is_preferences_only("appleaccountd") == false);
    assert(rw_proc_is_preferences_only("accountsd") == false);
    assert(rw_proc_is_preferences_only("akd") == false);
    assert(rw_proc_is_preferences_only("passd") == false);
    assert(rw_proc_is_preferences_only(NULL) == false);
    assert(rw_proc_wants_aa_hooks("passd") == false);

    assert(rw_proc_is_passd_only("passd") == true);
    assert(rw_proc_is_passd_only("passd2") == false);
    assert(rw_proc_is_passd_only("Passbook") == false);
    assert(rw_proc_is_passd_only("Preferences") == false);
    assert(rw_proc_is_passd_only("AppStore") == false);
    assert(rw_proc_is_passd_only("") == false);
    assert(rw_proc_is_passd_only(NULL) == false);

    /* 4b. passd CoreData financed NSXPCStore -> SQLite(/dev/null) redirect decision matrix */
    assert(rw_passd_should_redirect_xpc_store(true, "NSXPCStore", "com.apple.financed.service.coredatastore") == true);
    assert(rw_passd_should_redirect_xpc_store(true, "NSXPCStore", "com.apple.financed.service.store") == true);
    assert(rw_passd_should_redirect_xpc_store(false, "NSXPCStore", "com.apple.financed.service.coredatastore") == false);
    assert(rw_passd_should_redirect_xpc_store(true, "SQLite", "com.apple.financed.service.coredatastore") == false);
    assert(rw_passd_should_redirect_xpc_store(true, "InMemory", "com.apple.financed.service.coredatastore") == false);
    assert(rw_passd_should_redirect_xpc_store(true, "NSXPCStore", "com.apple.passd.store") == false);
    assert(rw_passd_should_redirect_xpc_store(true, "NSXPCStore", "com.apple.financed") == false);
    assert(rw_passd_should_redirect_xpc_store(true, "NSXPCStore", "") == false);
    assert(rw_passd_should_redirect_xpc_store(true, "NSXPCStore", NULL) == false);
    assert(rw_passd_should_redirect_xpc_store(true, NULL, "com.apple.financed.service.coredatastore") == false);
    assert(rw_passd_should_redirect_xpc_store(true, "", "com.apple.financed.service.coredatastore") == false);

    /* 5. AMSAnisette type==1 (X-Apple-MD/M) vs type==2 (X-Apple-AMD/M) vs passthrough */
    assert(rw_ams_anisette_decide(false, 1L) == RW_AMS_ANI_PASSTHROUGH);
    assert(rw_ams_anisette_decide(false, 2L) == RW_AMS_ANI_PASSTHROUGH);
    assert(rw_ams_anisette_decide(true, 0L) == RW_AMS_ANI_PASSTHROUGH);
    assert(rw_ams_anisette_decide(true, -1L) == RW_AMS_ANI_PASSTHROUGH);
    assert(rw_ams_anisette_decide(true, 3L) == RW_AMS_ANI_PASSTHROUGH);
    assert(rw_ams_anisette_decide(true, 1L) == RW_AMS_ANI_TYPE1_MD);
    assert(rw_ams_anisette_decide(true, 2L) == RW_AMS_ANI_TYPE2_AMD);

    /* 6. AMSMescalFairPlay verifySignature/verifyPrimeSignature stub-only guard & SAP-210 Prime helpers */
    assert(rw_fp_should_accept_verify(true) == true);
    assert(rw_fp_should_accept_verify(false) == false);
    assert(strcmp(rw_sapd_endpoint_for_op(RW_SAPD_OP_SIGN_200), "http://127.0.0.1:8099/sign") == 0);
    assert(strcmp(rw_sapd_endpoint_for_op(RW_SAPD_OP_PRIME_210), "http://127.0.0.1:8099/prime") == 0);
    assert(strcmp(rw_sapd_endpoint_for_op(RW_SAPD_OP_VERIFY_PRIME_210), "http://127.0.0.1:8099/verify-prime") == 0);
    assert(strcmp(rw_sapd_endpoint_for_op(RW_SAPD_OP_SIGN_210), "http://127.0.0.1:8099/prime-sign") == 0);
    assert(rw_sapd_input_len_valid(RW_SAPD_OP_PRIME_210, 0u) == true);
    assert(rw_sapd_input_len_valid(RW_SAPD_OP_PRIME_210, 4u * 1024u * 1024u) == true);
    assert(rw_sapd_input_len_valid(RW_SAPD_OP_PRIME_210, 4u * 1024u * 1024u + 1u) == false);
    assert(rw_sapd_input_len_valid(RW_SAPD_OP_VERIFY_PRIME_210, 0u) == false);
    assert(rw_sapd_input_len_valid(RW_SAPD_OP_VERIFY_PRIME_210, 139u) == true);
    assert(rw_sapd_input_len_valid(RW_SAPD_OP_VERIFY_PRIME_210, 65536u) == true);
    assert(rw_sapd_input_len_valid(RW_SAPD_OP_VERIFY_PRIME_210, 65537u) == false);
    assert(rw_sapd_input_len_valid(RW_SAPD_OP_SIGN_200, 0u) == false);
    assert(rw_sapd_input_len_valid(RW_SAPD_OP_SIGN_200, 20u) == true);
    assert(rw_sapd_input_len_valid(RW_SAPD_OP_SIGN_210, 0u) == false);
    assert(rw_sapd_input_len_valid(RW_SAPD_OP_SIGN_210, 20u) == true);

    /* 7. AMSKeybag kbsync hw= GUID strict hex sanitizer (12 or 40 hex only, zero injection) */
    char hw[41];
    assert(rw_kbsync_sanitize_hw_guid("AABBCCDDEEFF", hw, sizeof(hw)) == true);
    assert(strcmp(hw, "aabbccddeeff") == 0);
    assert(rw_kbsync_sanitize_hw_guid("AA:BB:CC:dd:ee:ff", hw, sizeof(hw)) == true);
    assert(strcmp(hw, "aabbccddeeff") == 0);
    assert(rw_kbsync_sanitize_hw_guid("01-23-45-67-89-AB", hw, sizeof(hw)) == true);
    assert(strcmp(hw, "0123456789ab") == 0);
    assert(rw_kbsync_sanitize_hw_guid("0123456789abcdef0123456789ABCDEF01234567", hw, sizeof(hw)) == true);
    assert(strcmp(hw, "0123456789abcdef0123456789abcdef01234567") == 0);
    assert(rw_kbsync_sanitize_hw_guid("01234567-89abcdef-01234567-89ABCDEF-01234567", hw, sizeof(hw)) == true);
    assert(strcmp(hw, "0123456789abcdef0123456789abcdef01234567") == 0);

    /* Invalid lengths, non-hex, query/header injection, oversized, NULL, small cap */
    assert(rw_kbsync_sanitize_hw_guid(NULL, hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("aabbccddeeff", NULL, sizeof(hw)) == false);
    assert(rw_kbsync_sanitize_hw_guid("aabbccddeeff", hw, 40) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("aabbccddeef", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("aabbccddeeff0", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("00008130-001A2B3C4D5E6F70", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("0123456789abcdef0123456789abcdef0123456", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("0123456789abcdef0123456789abcdef012345678", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("aabbccddeeff&dsid=999", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("aabbccddeeff?x=1", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("aabbccddeeff/..", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("aabbccddeeff\r\n", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("aabbccddeeGG", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid(" aabbccddeeff", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("----::::----", hw, sizeof(hw)) == false && hw[0] == '\0');
    assert(rw_kbsync_sanitize_hw_guid("----------------------------------------------------------------aabbccddeeff", hw, sizeof(hw)) == false && hw[0] == '\0');

    /* 8. AMSAnisette type==1 MD HTTP status decision (200->headers, 404->empty for SP, other->passthrough) */
    assert(rw_ams_md_http_decide(200L, true, true) == RW_AMS_MD_RETURN_HEADERS);
    assert(rw_ams_md_http_decide(200L, false, true) == RW_AMS_MD_PASSTHROUGH);
    assert(rw_ams_md_http_decide(200L, true, false) == RW_AMS_MD_PASSTHROUGH);
    assert(rw_ams_md_http_decide(404L, false, false) == RW_AMS_MD_RETURN_EMPTY);
    assert(rw_ams_md_http_decide(404L, true, true) == RW_AMS_MD_RETURN_EMPTY);
    assert(rw_ams_md_http_decide(500L, false, false) == RW_AMS_MD_PASSTHROUGH);
    assert(rw_ams_md_http_decide(0L, false, false) == RW_AMS_MD_PASSTHROUGH);

    /* 9. AMSAnisette RP/SM erase rate limiter (prevents 3/3 infinite retry storm) */
    assert(rw_ams_rp_rate_allow(0, 1000, 15) == true);
    assert(rw_ams_rp_rate_allow(1000, 1000, 15) == false);
    assert(rw_ams_rp_rate_allow(1000, 1014, 15) == false);
    assert(rw_ams_rp_rate_allow(1000, 1015, 15) == true);
    assert(rw_ams_rp_rate_allow(1000, 990, 15) == true);
    assert(rw_ams_rp_rate_allow(1000, 1001, 0) == true);

    /* 10. AMSAnisetteProvisionTask CoreADI leaf relay guard */
    assert(rw_ams_prov_task_should_relay(false, 1L, 123456ULL, 64u) == false);
    assert(rw_ams_prov_task_should_relay(false, 2L, 0ULL, 64u) == false);
    assert(rw_ams_prov_task_should_relay(true, 1L, 123456ULL, 0u) == false);
    assert(rw_ams_prov_task_should_relay(true, 2L, 0ULL, 0u) == false);
    assert(rw_ams_prov_task_should_relay(true, 2L, 0ULL, 32u) == true);
    assert(rw_ams_prov_task_should_relay(true, 1L, 123456ULL, 32u) == true);
    assert(rw_ams_prov_task_should_relay(true, 1L, 0ULL, 32u) == false);
    assert(rw_ams_prov_task_should_relay(true, 1L, UINT64_MAX, 32u) == false);
    assert(rw_ams_prov_task_should_relay(true, 1L, UINT64_MAX - 1ULL, 32u) == false);
    assert(rw_ams_prov_task_should_relay(true, 3L, 123456ULL, 32u) == false);

    /* 11. #883 hook_acct_for_media nil-local guard */
    assert(rw_store_acct_for_media_decide(true, true) == RW_LOCAL_ACCT_PROMISE_LOCAL);
    assert(rw_store_acct_for_media_decide(false, true) == RW_LOCAL_ACCT_PASSTHROUGH);
    assert(rw_store_acct_for_media_decide(true, false) == RW_LOCAL_ACCT_PASSTHROUGH);
    assert(rw_store_acct_for_media_decide(false, false) == RW_LOCAL_ACCT_PASSTHROUGH);

    /* 12. v58-wave4: Reverse Push disable + synchronous NSBundle post-load rehook matrix */
    assert(RW_AMS_REVERSE_PUSH_DISABLED == 2L);
    assert(rw_ams_should_disable_reverse_push(true) == true);
    assert(rw_ams_should_disable_reverse_push(false) == false);
    assert(rw_ams_reverse_push_override(true) == 2L);
    assert(rw_ams_reverse_push_override(false) == 0L);

    assert(rw_bundle_load_needs_rehook(true, 0u, 1u) == true);
    assert(rw_bundle_load_needs_rehook(true, 0xffffffffu, 0u) == true);
    assert(rw_bundle_load_needs_rehook(true, 5u, 5u) == false);
    assert(rw_bundle_load_needs_rehook(false, 0u, 1u) == false);
    assert(rw_bundle_load_needs_rehook(false, 0u, 0u) == false);

    assert(rw_image_base_wants_rehook(false, false, "AppleMediaServices") == true);
    assert(rw_image_base_wants_rehook(false, false, "AMSAccountAuthenticationPlugin") == true);
    assert(rw_image_base_wants_rehook(false, false, "AMSAccountNotificationPlugin") == true);
    assert(rw_image_base_wants_rehook(false, false, "AppStoreDaemon") == true);
    assert(rw_image_base_wants_rehook(false, false, "AuthKit") == true);
    assert(rw_image_base_wants_rehook(false, false, "FinanceDaemon") == false);
    assert(rw_image_base_wants_rehook(false, false, "UnrelatedKit") == false);
    assert(rw_image_base_wants_rehook(false, false, "") == false);
    assert(rw_image_base_wants_rehook(false, false, NULL) == false);
    assert(rw_image_base_wants_rehook(true, false, "FinanceDaemon") == true);
    assert(rw_image_base_wants_rehook(true, false, "CoreData") == true);
    assert(rw_image_base_wants_rehook(true, false, "AppleMediaServices") == false);
    assert(rw_image_base_wants_rehook(false, true, "AppleAccount") == true);
    assert(rw_image_base_wants_rehook(false, true, "AuthKit") == true);
    assert(rw_image_base_wants_rehook(false, true, "AppleMediaServices") == false);

    /* 13. v58-wave6a: appstored DownloadDispatch plaintext IPA helpers (Path B) */
    uint8_t hw6[6] = { 0 };
    char g12[13] = "";
    assert(rw_dd_parse_guid6_hex("7c0109e720e5", hw6, g12) == true);
    assert(strcmp(g12, "7C0109E720E5") == 0);
    assert(hw6[0] == 0x7cu && hw6[1] == 0x01u && hw6[2] == 0x09u &&
           hw6[3] == 0xe7u && hw6[4] == 0x20u && hw6[5] == 0xe5u);
    assert(rw_dd_parse_guid6_hex("7c:01:09:e7:20:e5", hw6, g12) == true);
    assert(strcmp(g12, "7C0109E720E5") == 0);
    assert(rw_dd_parse_guid6_hex("00008015-0000052445730001", hw6, g12) == false && g12[0] == '\0');
    assert(rw_dd_parse_guid6_hex("7c0109e720e", hw6, g12) == false && g12[0] == '\0');
    assert(rw_dd_parse_guid6_hex("7c0109e720e5ff", hw6, g12) == false && g12[0] == '\0');
    assert(rw_dd_parse_guid6_hex("7c0109e720GG", hw6, g12) == false && g12[0] == '\0');
    assert(rw_dd_parse_guid6_hex(NULL, hw6, g12) == false && g12[0] == '\0');

    uint8_t ser9[9] = { 0 };
    rw_dd_build_serial_bytes(hw6, ser9);
    assert(ser9[0] == 0x54u && ser9[1] == 0xc8u && ser9[2] == 0xb0u &&
           ser9[3] == 0xa9u && ser9[4] == 0x88u &&
           ser9[5] == 0x09u && ser9[6] == 0xe7u && ser9[7] == 0x20u && ser9[8] == 0xe5u);

    /* kbsync hw mode selector: force_store_guid always omits &hw=; A12+ 24-hex also omits &hw= */
    char hw_sel[41];
    assert(rw_kbsync_select_hw_mode("7C0109E720E5", true, hw_sel, sizeof(hw_sel)) == false && hw_sel[0] == '\0');
    assert(rw_kbsync_select_hw_mode("7C0109E720E5", false, hw_sel, sizeof(hw_sel)) == true);
    assert(strcmp(hw_sel, "7c0109e720e5") == 0);
    assert(rw_kbsync_select_hw_mode("00008015-0000052445730001", false, hw_sel, sizeof(hw_sel)) == false && hw_sel[0] == '\0');

    /* Rewrite gate: strictly appstored + loopback + non-empty dp_info + positive item_id */
    assert(rw_dd_should_rewrite_package(true, true, 88u, 6477489729ULL) == true);
    assert(rw_dd_should_rewrite_package(false, true, 88u, 6477489729ULL) == false);
    assert(rw_dd_should_rewrite_package(true, false, 88u, 6477489729ULL) == false);
    assert(rw_dd_should_rewrite_package(true, true, 0u, 6477489729ULL) == false);
    assert(rw_dd_should_rewrite_package(true, true, 88u, 0ULL) == false);

    /* Cookie & buyHost allowlists: strict Apple Store domain boundaries */
    assert(rw_dd_cookie_host_allowed("itunes.apple.com") == true);
    assert(rw_dd_cookie_host_allowed("p71-buy.itunes.apple.com") == true);
    assert(rw_dd_cookie_host_allowed("DOWNLOADDISPATCH.ITUNES.APPLE.COM") == true);
    assert(rw_dd_cookie_host_allowed("apps.apple.com") == true);
    assert(rw_dd_cookie_host_allowed("evil-itunes.apple.com") == false);
    assert(rw_dd_cookie_host_allowed("itunes.apple.com.evil.com") == false);
    assert(rw_dd_cookie_host_allowed("buy.itunes.apple.com:443") == false);
    assert(rw_dd_cookie_host_allowed("user@buy.itunes.apple.com") == false);
    assert(rw_dd_cookie_host_allowed("") == false);
    assert(rw_dd_cookie_host_allowed(NULL) == false);

    assert(rw_dd_is_buy_host("buy.itunes.apple.com") == true);
    assert(rw_dd_is_buy_host("p25-buy.itunes.apple.com") == true);
    assert(rw_dd_is_buy_host("p71-buy.itunes.apple.com") == true);
    assert(rw_dd_is_buy_host("downloaddispatch.itunes.apple.com") == false);
    assert(rw_dd_is_buy_host("bad.sub-buy.itunes.apple.com") == false);
    assert(rw_dd_is_buy_host("-buy.itunes.apple.com") == false);
    assert(rw_dd_is_buy_host(NULL) == false);

    /* Asset URL & dpInfo validator: requires https:// + Apple CDN host + dp_info_len == 0 */
    assert(rw_dd_validate_asset("https://iosapps.itunes.apple.com/itunes-assets/Purple221/app.ipa?accessKey=abc", 0u, 144068326ULL) == true);
    assert(rw_dd_validate_asset("https://iosapps.cdn-apple.com/assets/app.ipa", 0u, 0ULL) == true);
    assert(rw_dd_validate_asset("https://a1.mzstatic.com/app.ipa", 0u, 1024ULL) == true);
    assert(rw_dd_validate_asset("https://iosapps.itunes.apple.com/app.ipa", 88u, 144068326ULL) == false);
    assert(rw_dd_validate_asset("http://iosapps.itunes.apple.com/app.ipa", 0u, 1024ULL) == false);
    assert(rw_dd_validate_asset("https://evil.example.com/app.ipa", 0u, 1024ULL) == false);
    assert(rw_dd_validate_asset("https://evil.com@iosapps.itunes.apple.com/app.ipa", 0u, 1024ULL) == false);
    assert(rw_dd_validate_asset("https://iosapps.itunes.apple.com/app.ipa\r\nX-Inject: 1", 0u, 1024ULL) == false);
    assert(rw_dd_validate_asset("https://iosapps.itunes.apple.com/app.ipa#frag", 0u, 1024ULL) == false);
    assert(rw_dd_validate_asset("https://.apple.com/app.ipa", 0u, 1024ULL) == false);
    assert(rw_dd_validate_asset(NULL, 0u, 1024ULL) == false);

    /* Disk usage estimator (v58-wave13): max(existing, uncompressedSize, 1.5x file_size) with u64 overflow guard */
    assert(rw_dd_compute_disk_usage(403457024ULL, 100000000ULL) == 403457024ULL);
    assert(rw_dd_compute_disk_usage(100000000ULL, 200000000ULL) == 300000000ULL);
    assert(rw_dd_compute_disk_usage(0ULL, 274547894ULL) == 411821841ULL);
    assert(rw_dd_compute_disk_usage(0ULL, 0ULL) == 0ULL);
    assert(rw_dd_compute_disk_usage(0ULL, UINT64_MAX) == UINT64_MAX);
    assert(rw_dd_compute_disk_usage(10ULL, (UINT64_MAX / 3ULL) * 2ULL + 2ULL) == UINT64_MAX);
    assert(rw_dd_compute_disk_usage_ex(0ULL, 274547894ULL, 460000000ULL) == 460000000ULL);
    assert(rw_dd_compute_disk_usage_ex(500000000ULL, 274547894ULL, 460000000ULL) == 500000000ULL);
    assert(rw_dd_compute_disk_usage_ex(0ULL, 274547894ULL, 300000000ULL) == 411821841ULL);

    /* Wave 13: appstored COM7 log tee bounds & boot-aware reset gate */
    assert(rw_store_log_should_tee(true, 0u, 128u, RW_STORE_LOG_MAX_BYTES) == true);
    assert(rw_store_log_should_tee(true, RW_STORE_LOG_MAX_BYTES - 64u, 64u, RW_STORE_LOG_MAX_BYTES) == true);
    assert(rw_store_log_should_tee(true, RW_STORE_LOG_MAX_BYTES - 64u, 65u, RW_STORE_LOG_MAX_BYTES) == false);
    assert(rw_store_log_should_tee(true, RW_STORE_LOG_MAX_BYTES + 1u, 1u, RW_STORE_LOG_MAX_BYTES) == false);
    assert(rw_store_log_should_tee(true, 0u, SIZE_MAX, RW_STORE_LOG_MAX_BYTES) == false);
    assert(rw_store_log_should_tee(false, 0u, 64u, RW_STORE_LOG_MAX_BYTES) == false);
    assert(rw_store_log_should_tee(true, 0u, 0u, RW_STORE_LOG_MAX_BYTES) == false);
    assert(rw_store_log_should_tee(true, 0u, 1u, 0u) == false);

    assert(rw_store_log_should_reset_on_init(false, 900, 1000, 128u, RW_STORE_LOG_MAX_BYTES) == false);
    assert(rw_store_log_should_reset_on_init(true, 900, 1000, 128u, RW_STORE_LOG_MAX_BYTES) == true);
    assert(rw_store_log_should_reset_on_init(true, 1000, 1000, 128u, RW_STORE_LOG_MAX_BYTES) == false);
    assert(rw_store_log_should_reset_on_init(true, 1050, 1000, 128u, RW_STORE_LOG_MAX_BYTES) == false);
    assert(rw_store_log_should_reset_on_init(true, 1050, 1000, RW_STORE_LOG_MAX_BYTES, RW_STORE_LOG_MAX_BYTES) == true);
    assert(rw_store_log_should_reset_on_init(true, 1050, 0, 128u, RW_STORE_LOG_MAX_BYTES) == true);
    assert(rw_store_log_should_reset_on_init(true, 0, 1000, 128u, RW_STORE_LOG_MAX_BYTES) == true);

    /* Header safety check (rejects CRLF/control injection) */
    assert(rw_dd_header_value_safe("143465-19,29", 64u) == true);
    assert(rw_dd_header_value_safe("143465\r\nEvil: 1", 64u) == false);
    assert(rw_dd_header_value_safe("", 64u) == false);
    assert(rw_dd_header_value_safe(NULL, 64u) == false);

    /* 14. v58-wave9: pod buyHost, cookie domain match, redirect allowlist, mz_at, diag key & zero-PII sanitizer */
    char pbh[64];
    assert(rw_dd_build_pod_buy_host("26", pbh, sizeof(pbh)) == true);
    assert(strcmp(pbh, "p26-buy.itunes.apple.com") == 0);
    assert(rw_dd_build_pod_buy_host("p71", pbh, sizeof(pbh)) == true);
    assert(strcmp(pbh, "p71-buy.itunes.apple.com") == 0);
    assert(rw_dd_build_pod_buy_host("P1", pbh, sizeof(pbh)) == true);
    assert(strcmp(pbh, "p1-buy.itunes.apple.com") == 0);
    assert(rw_dd_build_pod_buy_host("  999 ", pbh, sizeof(pbh)) == true);
    assert(strcmp(pbh, "p999-buy.itunes.apple.com") == 0);
    assert(rw_dd_build_pod_buy_host("0", pbh, sizeof(pbh)) == false && pbh[0] == '\0');
    assert(rw_dd_build_pod_buy_host("10000", pbh, sizeof(pbh)) == false && pbh[0] == '\0');
    assert(rw_dd_build_pod_buy_host("p26-evil", pbh, sizeof(pbh)) == false && pbh[0] == '\0');
    assert(rw_dd_build_pod_buy_host("26/foo", pbh, sizeof(pbh)) == false && pbh[0] == '\0');
    assert(rw_dd_build_pod_buy_host("", pbh, sizeof(pbh)) == false && pbh[0] == '\0');
    assert(rw_dd_build_pod_buy_host(NULL, pbh, sizeof(pbh)) == false && pbh[0] == '\0');
    assert(rw_dd_build_pod_buy_host("26", pbh, 12u) == false && pbh[0] == '\0');

    char ptag[16];
    rw_dd_extract_pod_tag("p26-buy.itunes.apple.com", ptag, sizeof(ptag));
    assert(strcmp(ptag, "p26") == 0);
    rw_dd_extract_pod_tag("P71-BUY.ITUNES.APPLE.COM", ptag, sizeof(ptag));
    assert(strcmp(ptag, "p71") == 0);
    rw_dd_extract_pod_tag("buy.itunes.apple.com", ptag, sizeof(ptag));
    assert(strcmp(ptag, "buy") == 0);
    rw_dd_extract_pod_tag("evil.example.com", ptag, sizeof(ptag));
    assert(strcmp(ptag, "none") == 0);
    rw_dd_extract_pod_tag(NULL, ptag, sizeof(ptag));
    assert(strcmp(ptag, "none") == 0);

    assert(rw_dd_cookie_domain_matches_host(".itunes.apple.com", "p26-buy.itunes.apple.com") == true);
    assert(rw_dd_cookie_domain_matches_host("itunes.apple.com", "downloaddispatch.itunes.apple.com") == true);
    assert(rw_dd_cookie_domain_matches_host(".APPLE.COM", "p26-buy.itunes.apple.com") == true);
    assert(rw_dd_cookie_domain_matches_host("p26-buy.itunes.apple.com", "p26-buy.itunes.apple.com") == true);
    assert(rw_dd_cookie_domain_matches_host("p25-buy.itunes.apple.com", "p26-buy.itunes.apple.com") == false);
    assert(rw_dd_cookie_domain_matches_host("itunes.apple.com", "evil-itunes.apple.com") == false);
    assert(rw_dd_cookie_domain_matches_host(".itunes.apple.com", "itunes.apple.com.evil.com") == false);
    assert(rw_dd_cookie_domain_matches_host("", "p26-buy.itunes.apple.com") == false);
    assert(rw_dd_cookie_domain_matches_host(NULL, "p26-buy.itunes.apple.com") == false);

    char rhost[64];
    assert(rw_dd_redirect_url_allowed("https://p26-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct?guid=ABC", rhost, sizeof(rhost)) == true);
    assert(strcmp(rhost, "p26-buy.itunes.apple.com") == 0);
    assert(rw_dd_redirect_url_allowed("https://downloaddispatch.itunes.apple.com/r/redownload?guid=ABC", rhost, sizeof(rhost)) == true);
    assert(strcmp(rhost, "downloaddispatch.itunes.apple.com") == 0);
    assert(rw_dd_redirect_url_allowed("https://buy.itunes.apple.com/WebObjects/MZBuy.woa/wa/buyProduct", rhost, sizeof(rhost)) == true);
    assert(strcmp(rhost, "buy.itunes.apple.com") == 0);
    assert(rw_dd_redirect_url_allowed("http://p26-buy.itunes.apple.com/WebObjects/MZBuy.woa/wa/buyProduct", rhost, sizeof(rhost)) == false);
    assert(rw_dd_redirect_url_allowed("https://evil.example.com/steal", rhost, sizeof(rhost)) == false);
    assert(rw_dd_redirect_url_allowed("https://evil.com@p26-buy.itunes.apple.com/x", rhost, sizeof(rhost)) == false);
    assert(rw_dd_redirect_url_allowed("https://p26-buy.itunes.apple.com/x#frag", rhost, sizeof(rhost)) == false);
    assert(rw_dd_redirect_url_allowed("https://p26-buy.itunes.apple.com/x\r\nEvil: 1", rhost, sizeof(rhost)) == false);
    assert(rw_dd_redirect_url_allowed(NULL, rhost, sizeof(rhost)) == false);

    assert(rw_dd_is_mzat_cookie_name("mz_at0-1234567890") == true);
    assert(rw_dd_is_mzat_cookie_name("mz_at_ssl-987654") == true);
    assert(rw_dd_is_mzat_cookie_name("MZ_AT_SSL-1") == true);
    assert(rw_dd_is_mzat_cookie_name("itspod") == false);
    assert(rw_dd_is_mzat_cookie_name("mz_at0-") == false);
    assert(rw_dd_is_mzat_cookie_name("mz_at0-abc") == false);
    assert(rw_dd_is_mzat_cookie_name(NULL) == false);

    assert(rw_dd_is_safe_diag_key("failureType") == true);
    assert(rw_dd_is_safe_diag_key("customerMessage") == true);
    assert(rw_dd_is_safe_diag_key("status") == true);
    assert(rw_dd_is_safe_diag_key("songList") == true);
    assert(rw_dd_is_safe_diag_key("metrics") == true);
    assert(rw_dd_is_safe_diag_key("dialog") == true);
    assert(rw_dd_is_safe_diag_key("kbsync") == false);
    assert(rw_dd_is_safe_diag_key("passwordToken") == false);
    assert(rw_dd_is_safe_diag_key("X-Token") == false);
    assert(rw_dd_is_safe_diag_key("Cookie") == false);
    assert(rw_dd_is_safe_diag_key("URL") == false);
    assert(rw_dd_is_safe_diag_key("sinfs") == false);
    assert(rw_dd_is_safe_diag_key("dsid") == false);
    assert(rw_dd_is_safe_diag_key(NULL) == false);

    char smsg[64];
    rw_dd_sanitize_customer_msg("Sign in required", smsg, sizeof(smsg));
    assert(strcmp(smsg, "Sign in required") == 0);
    rw_dd_sanitize_customer_msg("Account alice@example.com locked", smsg, sizeof(smsg));
    assert(strstr(smsg, "@") == NULL && strstr(smsg, "alice") == NULL && strstr(smsg, "<R>") != NULL);
    rw_dd_sanitize_customer_msg("User 12345678901 failed", smsg, sizeof(smsg));
    assert(strstr(smsg, "12345678901") == NULL && strstr(smsg, "<R>") != NULL);
    rw_dd_sanitize_customer_msg("Bad tok AbCdEfGhIjKlMnOpQrStUvWx", smsg, sizeof(smsg));
    assert(strstr(smsg, "AbCdEfGhIjKl") == NULL && strstr(smsg, "<R>") != NULL);
    rw_dd_sanitize_customer_msg("See https://buy.itunes.apple.com?accessKey=secret123", smsg, sizeof(smsg));
    assert(strstr(smsg, "https") == NULL && strstr(smsg, "accessKey") == NULL && strstr(smsg, "<R>") != NULL);
    rw_dd_sanitize_customer_msg("k=v; \"quoted\"\r\nnext", smsg, sizeof(smsg));
    assert(strchr(smsg, '=') == NULL && strchr(smsg, ';') == NULL && strchr(smsg, '"') == NULL && strchr(smsg, '\n') == NULL);
    /* Pure UTF-8 non-ASCII (Chinese) must terminate cleanly without infinite loop and emit non_ascii */
    rw_dd_sanitize_customer_msg("\xe6\x97\xa0\xe6\xb3\x95\xe5\xae\x89\xe8\xa3\x85", smsg, sizeof(smsg));
    assert(strcmp(smsg, "non_ascii") == 0);
    rw_dd_sanitize_customer_msg("Error \xe9\x94\x99\xe8\xaf\xaf 2042", smsg, sizeof(smsg));
    assert(strcmp(smsg, "Error 2042") == 0);
    rw_dd_sanitize_customer_msg(NULL, smsg, sizeof(smsg));
    assert(strcmp(smsg, "none") == 0);
    rw_dd_sanitize_customer_msg("   \t\r\n", smsg, sizeof(smsg));
    assert(strcmp(smsg, "none") == 0);
    char tiny1[1] = { 'X' };
    rw_dd_sanitize_customer_msg("hello", tiny1, sizeof(tiny1));
    assert(tiny1[0] == '\0');
    char tiny4[4];
    rw_dd_sanitize_customer_msg("Sign in required", tiny4, sizeof(tiny4));
    assert(strlen(tiny4) < sizeof(tiny4));
    rw_dd_sanitize_customer_msg("x://y", smsg, sizeof(smsg));
    assert(strstr(smsg, "://") == NULL && strcmp(smsg, "<R>") == 0);

    /* v58-wave11: 12-hex & 40-hex session GUID + tail4 serial + buyProduct path + auth/body allowlists */
    uint8_t t4[4], ser_t4[9], hw6_cmp[6], ser_cmp[9];
    char cg[41];
    size_t hlen = 0u;
    assert(rw_dd_parse_hw_tail4_hex("7c:01:09:e7:20:e5", t4, cg, &hlen) == true);
    assert(hlen == 12u && strcmp(cg, "7C0109E720E5") == 0);
    assert(rw_dd_parse_guid6_hex("7c:01:09:e7:20:e5", hw6_cmp, NULL) == true);
    rw_dd_build_serial_bytes(hw6_cmp, ser_cmp);
    rw_dd_build_serial_bytes_tail4(t4, ser_t4);
    assert(memcmp(ser_t4, ser_cmp, 9u) == 0);
    assert(rw_dd_parse_hw_tail4_hex("00112233445566778899aabbccddeeffdeadbeef", t4, cg, &hlen) == true);
    assert(hlen == 40u && strcmp(cg, "00112233445566778899AABBCCDDEEFFDEADBEEF") == 0);
    assert(t4[0] == 0xdeu && t4[1] == 0xadu && t4[2] == 0xbeu && t4[3] == 0xefu);
    assert(rw_dd_parse_hw_tail4_hex("1234567890ab12", t4, cg, &hlen) == false && hlen == 0u);
    assert(rw_dd_parse_hw_tail4_hex("00112233445566778899aabbccddeeffdeadbeez", t4, cg, &hlen) == false);
    assert(rw_dd_parse_hw_tail4_hex(NULL, t4, cg, &hlen) == false);

    assert(rw_dd_is_buy_product_path("/WebObjects/MZBuy.woa/wa/buyProduct") == true);
    assert(rw_dd_is_buy_product_path("/WebObjects/MZFinance.woa/wa/buyProduct") == true);
    assert(rw_dd_is_buy_product_path("/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct") == false);
    assert(rw_dd_is_buy_product_path(NULL) == false);
    assert(rw_dd_is_download_capture_path("/WebObjects/MZBuy.woa/wa/buyProduct") == true);
    assert(rw_dd_is_download_capture_path("/WebObjects/MZFinance.woa/wa/redownloadProduct") == true);
    assert(rw_dd_is_download_capture_path("/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct") == true);
    assert(rw_dd_is_download_capture_path("/WebObjects/DownloadDispatch.woa/wa/ent/download") == true);
    assert(rw_dd_is_download_capture_path("/contentRestore") == true);
    assert(rw_dd_is_download_capture_path("/r/redownload") == true);
    assert(rw_dd_is_download_capture_path("/up/updateProduct") == true);
    assert(rw_dd_is_download_capture_path("/bag") == false);
    assert(rw_dd_is_download_capture_path(NULL) == false);

    char rhost_ent[128] = "";
    assert(rw_dd_redirect_url_allowed("https://downloaddispatch.itunes.apple.com/ent/download?guid=7C0109E720E5",
        rhost_ent, sizeof(rhost_ent)) == true);
    assert(strcmp(rhost_ent, "downloaddispatch.itunes.apple.com") == 0);

    assert(rw_dd_is_cloneable_auth_header("X-Apple-GS-Token") == true);
    assert(rw_dd_is_cloneable_auth_header("x-apple-gs-token-identifier") == true);
    assert(rw_dd_is_cloneable_auth_header("X-Token") == true);
    assert(rw_dd_is_cloneable_auth_header("X-DSID") == true);
    assert(rw_dd_is_cloneable_auth_header("iCloud-DSID") == true);
    assert(rw_dd_is_cloneable_auth_header("X-Apple-I-MD") == true);
    assert(rw_dd_is_cloneable_auth_header("X-MMe-Client-Info") == true);
    assert(rw_dd_is_cloneable_auth_header("Cookie") == false);
    assert(rw_dd_is_cloneable_auth_header("User-Agent") == false);
    assert(rw_dd_is_cloneable_auth_header("Host") == false);
    assert(rw_dd_is_cloneable_auth_header("X-Apple-ActionSignature") == false);
    assert(rw_dd_is_cloneable_auth_header("X-Apple-Thinning-Variant") == false);
    assert(rw_dd_is_cloneable_auth_header(NULL) == false);

    assert(rw_dd_is_safe_req_body_key("salableAdamId") == true);
    assert(rw_dd_is_safe_req_body_key("pricingParameters") == true);
    assert(rw_dd_is_safe_req_body_key("guid") == true);
    assert(rw_dd_is_safe_req_body_key("kbsync") == true);
    assert(rw_dd_is_safe_req_body_key("password") == false);
    assert(rw_dd_is_safe_req_body_key("appleId") == false);
    assert(rw_dd_is_safe_req_body_key("passwordToken") == false);
    assert(rw_dd_is_safe_req_body_key(NULL) == false);

    /* Wave 12 (#1293): 24-hex modern iPhone UDID & 32-hex UUID GUIDs, thinning strip, buy header filter, RFC 3174 SHA-1 */
    assert(rw_dd_parse_hw_tail4_hex("00008140-001C123456789012", t4, cg, &hlen) == true);
    assert(hlen == 24u && strcmp(cg, "00008140001C123456789012") == 0);
    assert(t4[0] == 0x56u && t4[1] == 0x78u && t4[2] == 0x90u && t4[3] == 0x12u);
    assert(rw_dd_parse_hw_tail4_hex("e4f1a2b3-c4d5-4e6f-8a9b-0c1d2e3f4a5b", t4, cg, &hlen) == true);
    assert(hlen == 32u && t4[0] == 0x2eu && t4[1] == 0x3fu && t4[2] == 0x4au && t4[3] == 0x5bu);
    assert(rw_dd_parse_hw_tail4_hex("00008140-001C123456789012AA", t4, cg, &hlen) == false);

    assert(rw_dd_is_thinning_header("X-Apple-TA-Device") == true);
    assert(rw_dd_is_thinning_header("x-apple-ta-os-version") == true);
    assert(rw_dd_is_thinning_header("X-Apple-TA-Custom") == true);
    assert(rw_dd_is_thinning_header("X-Apple-Thinning-Variant") == true);
    assert(rw_dd_is_thinning_header("X-Apple-Asset-Thinning") == true);
    assert(rw_dd_is_thinning_header("X-Apple-Store-Front") == false);
    assert(rw_dd_is_thinning_header("X-Token") == false);
    assert(rw_dd_is_thinning_header(NULL) == false);

    assert(rw_dd_is_thinning_param_key("variant-id") == true);
    assert(rw_dd_is_thinning_param_key("variantId") == true);
    assert(rw_dd_is_thinning_param_key("thinning-variant") == true);
    assert(rw_dd_is_thinning_param_key("device-variant") == true);
    assert(rw_dd_is_thinning_param_key("hasAppThinning") == true);
    assert(rw_dd_is_thinning_param_key("salableAdamId") == false);
    assert(rw_dd_is_thinning_param_key("kbsync") == false);
    assert(rw_dd_is_thinning_param_key(NULL) == false);

    assert(strcmp(rw_dd_choose_effective_guid("AABBCCDDEEFF", "00008140-001C123456789012", true), "AABBCCDDEEFF") == 0);
    assert(strcmp(rw_dd_choose_effective_guid("AABBCCDDEEFF", "00008140-001C123456789012", false), "00008140-001C123456789012") == 0);
    assert(strcmp(rw_dd_choose_effective_guid("", "00008140-001C123456789012", true), "00008140-001C123456789012") == 0);
    assert(strcmp(rw_dd_choose_effective_guid("AABBCCDDEEFF", NULL, false), "AABBCCDDEEFF") == 0);
    assert(strcmp(rw_dd_choose_effective_guid(NULL, NULL, true), "") == 0);

    assert(rw_dd_is_cloneable_buy_header("Accept-Language") == true);
    assert(rw_dd_is_cloneable_buy_header("X-Apple-Store-Front") == true);
    assert(rw_dd_is_cloneable_buy_header("X-Apple-Tz") == true);
    assert(rw_dd_is_cloneable_buy_header("X-Apple-Client-Versions") == true);
    assert(rw_dd_is_cloneable_buy_header("X-Apple-Jingle-Correlation-Key") == true);
    assert(rw_dd_is_cloneable_buy_header("X-Token") == true);
    assert(rw_dd_is_cloneable_buy_header("X-Apple-TA-Device") == false);
    assert(rw_dd_is_cloneable_buy_header("X-Apple-TA-OS-Version") == false);
    assert(rw_dd_is_cloneable_buy_header("Cookie") == false);
    assert(rw_dd_is_cloneable_buy_header("User-Agent") == false);
    assert(rw_dd_is_cloneable_buy_header("Host") == false);
    assert(rw_dd_is_cloneable_buy_header("Content-Length") == false);
    assert(rw_dd_is_cloneable_buy_header("X-Apple-ActionSignature") == false);
    assert(rw_dd_is_cloneable_buy_header("X-Apple-AMD") == false);
    assert(rw_dd_is_cloneable_buy_header("X-Apple-I-MD") == false);
    assert(rw_dd_is_cloneable_buy_header("Bad=Header") == false);

    char skn[64];
    assert(rw_dd_sanitize_key_name("X-Apple-Client-Application", skn, sizeof(skn)) == true);
    assert(strcmp(skn, "X-Apple-Client-Application") == 0);
    assert(rw_dd_sanitize_key_name("key=secret", skn, sizeof(skn)) == false && skn[0] == '\0');
    assert(rw_dd_sanitize_key_name("has space", skn, sizeof(skn)) == false);
    assert(rw_dd_sanitize_key_name("user@icloud.com", skn, sizeof(skn)) == false);

    assert(rw_dd_select_sign_mode(true, 0) == RW_DD_SIGN_AMS_BAG);
    assert(rw_dd_select_sign_mode(true, 1) == RW_DD_SIGN_SHA1_20);
    assert(rw_dd_select_sign_mode(true, 2) == RW_DD_SIGN_NONE);
    assert(rw_dd_select_sign_mode(false, 0) == RW_DD_SIGN_SHA1_20);
    assert(rw_dd_select_sign_mode(false, 1) == RW_DD_SIGN_NONE);

    /* w58l: Cold-restart & /contentRestore Stage 6 recovery invariants */
    assert(rw_dd_should_run_stage6(false, false, false, false) == false);
    assert(rw_dd_should_run_stage6(true, false, false, false) == true);
    assert(rw_dd_should_run_stage6(false, true, false, false) == true);
    assert(rw_dd_should_run_stage6(false, false, true, false) == true);
    assert(rw_dd_should_run_stage6(false, false, false, true) == true);
    assert(rw_dd_ios_buy_kbsync_as_data(true) == false);
    assert(rw_dd_ios_buy_kbsync_as_data(false) == true);
    assert(rw_dd_ios_buy_include_mac_serial(true) == false);
    assert(rw_dd_ios_buy_include_mac_serial(false) == true);
    assert(rw_dd_combined_dp_len(0u, 0u) == 0u);
    assert(rw_dd_combined_dp_len(0u, 112u) == 112u);
    assert(rw_dd_combined_dp_len(64u, 112u) == 64u);
    assert(rw_dd_validate_asset("https://iosapps.itunes.apple.com/a.ipa", rw_dd_combined_dp_len(0u, 112u), 1000ULL) == false);
    assert(rw_dd_validate_asset("https://iosapps.itunes.apple.com/a.ipa", rw_dd_combined_dp_len(0u, 0u), 1000ULL) == true);
    assert(rw_dd_should_overwrite_buy_cookie(true, true) == true);
    assert(rw_dd_should_overwrite_buy_cookie(true, false) == true);
    assert(rw_dd_should_overwrite_buy_cookie(false, false) == true);
    assert(rw_dd_should_overwrite_buy_cookie(false, true) == false);

    /* RFC 3174 NIST SHA-1 exact vectors */
    uint8_t sha[20];
    static const uint8_t k_sha_empty[20] = {
        0xda,0x39,0xa3,0xee,0x5e,0x6b,0x4b,0x0d,0x32,0x55,
        0xbf,0xef,0x95,0x60,0x18,0x90,0xaf,0xd8,0x07,0x09
    };
    static const uint8_t k_sha_abc[20] = {
        0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,
        0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d
    };
    static const uint8_t k_sha_56[20] = {
        0x84,0x98,0x3e,0x44,0x1c,0x3b,0xd2,0x6e,0xba,0xae,
        0x4a,0xa1,0xf9,0x51,0x29,0xe5,0xe5,0x46,0x70,0xf1
    };
    rw_dd_sha1((const uint8_t *)"", 0u, sha);
    assert(memcmp(sha, k_sha_empty, 20u) == 0);
    rw_dd_sha1((const uint8_t *)"abc", 3u, sha);
    assert(memcmp(sha, k_sha_abc, 20u) == 0);
    const char *v56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    rw_dd_sha1((const uint8_t *)v56, strlen(v56), sha);
    assert(memcmp(sha, k_sha_56, 20u) == 0);

    /* Wave 15: store_console.log rolling write planner & tail alignment */
    assert(rw_store_log_plan_write(true, 0u, 64u, RW_STORE_LOG_MAX_BYTES) == RW_STORE_LOG_APPEND);
    assert(rw_store_log_plan_write(true, RW_STORE_LOG_MAX_BYTES, 64u, RW_STORE_LOG_MAX_BYTES) == RW_STORE_LOG_ROTATE_KEEP_TAIL);
    assert(rw_store_log_plan_write(false, 0u, 64u, RW_STORE_LOG_MAX_BYTES) == RW_STORE_LOG_SKIP);
    assert(rw_store_log_tail_offset((const uint8_t *)"a\nb\nc\n", 6u, 3u) == 4u);

    /* Wave 31: store-compat high-tier capability mapping */
    assert(rw_store_compat_parse_flag("1\n", 2u) == true);
    assert(rw_store_compat_parse_flag("  ON \r\n", 7u) == true);
    assert(rw_store_compat_parse_flag("true", 4u) == true);
    assert(rw_store_compat_parse_flag("yes", 3u) == true);
    assert(rw_store_compat_parse_flag("0\n", 2u) == false);
    assert(rw_store_compat_parse_flag("", 0u) == false);
    assert(rw_store_compat_parse_flag(NULL, 0u) == false);

    bool compat_b = false;
    assert(rw_store_compat_bool_override("iphone-performance-gaming-tier", &compat_b) == true && compat_b == true);
    compat_b = false;
    assert(rw_store_compat_bool_override("iphone-ipad-minimum-performance-a12", &compat_b) == true && compat_b == true);
    compat_b = false;
    assert(rw_store_compat_bool_override("DeviceSupportsRaytracing", &compat_b) == true && compat_b == true);
    compat_b = false;
    assert(rw_store_compat_bool_override("front-facing-camera", &compat_b) == true && compat_b == true);
    assert(rw_store_compat_bool_override("UniqueDeviceID", &compat_b) == false);
    assert(rw_store_compat_bool_override("ProductType", &compat_b) == false);
    assert(rw_store_compat_bool_override(NULL, &compat_b) == false);

    int64_t compat_i64 = 0;
    assert(rw_store_compat_i64_override("ChipID", &compat_i64) == true && compat_i64 == 0x8150LL);
    assert(rw_store_compat_i64_override("ProductType", &compat_i64) == false);
    assert(rw_store_compat_i64_override(NULL, &compat_i64) == false);

    /* Wave 31b: ARM64 8-byte MGCopyAnswer thunk guard (must not overwrite MGGetBoolAnswer) */
    const uint32_t mg_copy_thunk[4] = {0xd2800001u, 0x17fffd55u, 0xd503237fu, 0xd10103ffu};
    uint64_t picked_pc = 0ULL;
    bool followed = false;
    assert(rw_arm64_safe_for_mshook(mg_copy_thunk, 4u) == false);
    assert(rw_mg_pick_hook_pc(0x1bc899ba8ULL, mg_copy_thunk, 4u, &picked_pc, &followed) == true);
    assert(followed == true && picked_pc == 0x1bc899100ULL);
    const uint32_t mg_long_fn[4] = {0xd503237fu, 0xd101c3ffu, 0xa9035ff8u, 0xa90457f6u};
    assert(rw_arm64_safe_for_mshook(mg_long_fn, 4u) == true);
    assert(rw_mg_pick_hook_pc(0x1bc899100ULL, mg_long_fn, 4u, &picked_pc, &followed) == true);
    assert(followed == false && picked_pc == 0x1bc899100ULL);

    /* Stage 1 non-SEP iCloud auth: BAA scoping/headers, APNs token hex validator & NAC conf parser */
    assert(rw_proc_wants_baa_hooks("akd") == true);
    assert(rw_proc_wants_baa_hooks("AppStore") == true);
    assert(rw_proc_wants_baa_hooks("Preferences") == true);
    assert(rw_proc_wants_baa_hooks("appleaccountd") == true);
    assert(rw_proc_wants_baa_hooks("accountsd") == true);
    assert(rw_proc_wants_baa_hooks("ind") == true);
    assert(rw_proc_wants_baa_hooks("familycircled") == true);
    assert(rw_proc_wants_baa_hooks("cloudd") == false);
    assert(rw_proc_wants_baa_hooks("installd") == false);
    assert(rw_proc_wants_baa_hooks("installcoordinationd") == false);
    assert(rw_proc_wants_baa_hooks("appstored") == false);
    assert(rw_proc_wants_baa_hooks("passd") == false);
    assert(rw_proc_wants_baa_hooks("") == false);
    assert(rw_proc_wants_baa_hooks(NULL) == false);

    assert(rw_proc_wants_nac_signer_hooks("Preferences") == true);
    assert(rw_proc_wants_nac_signer_hooks("appleaccountd") == true);
    assert(rw_proc_wants_nac_signer_hooks("accountsd") == true);
    assert(rw_proc_wants_nac_signer_hooks("ind") == true);
    assert(rw_proc_wants_nac_signer_hooks("familycircled") == false);
    assert(rw_proc_wants_nac_signer_hooks("akd") == false);
    assert(rw_proc_wants_nac_signer_hooks("appstored") == false);
    assert(rw_proc_wants_nac_signer_hooks(NULL) == false);

    assert(strcmp(rw_aa_login_safe_endpoint("https://setup.icloud.com/setup/signin/v2/login"), "signin_v2_login") == 0);
    assert(strcmp(rw_aa_login_safe_endpoint("https://SETUP.ICLOUD.COM/setup/signin/v2/login?x=1"), "signin_v2_login") == 0);
    assert(strcmp(rw_aa_login_safe_endpoint("https://setup.icloud.com/setup/iosbuddy/loginDelegates"), "loginDelegates") == 0);
    assert(strcmp(rw_aa_login_safe_endpoint("https://setup.icloud.com/setup/register/user@example.com/UDID123"), "register") == 0);
    assert(strcmp(rw_aa_login_safe_endpoint("https://setup.icloud.com/setup/signin/v2/login_evil"), "other") == 0);
    assert(strcmp(rw_aa_login_safe_endpoint("https://evil.example/setup/signin/v2/login"), "other") == 0);
    assert(strcmp(rw_aa_login_safe_endpoint(""), "none") == 0);
    assert(strcmp(rw_aa_login_safe_endpoint(NULL), "none") == 0);

    assert(rw_baa_should_exclude(true, true) == true);
    assert(rw_baa_should_exclude(true, false) == false);
    assert(rw_baa_should_exclude(false, true) == false);
    assert(rw_baa_should_exclude(false, false) == false);

    assert(rw_baa_all_headers_decide(false, false, false, false, false, true) == RW_BAA_HDRS_PASSTHROUGH);
    assert(rw_baa_all_headers_decide(true, false, false, false, false, false) == RW_BAA_HDRS_PASSTHROUGH);
    assert(rw_baa_all_headers_decide(true, false, false, false, false, true) == RW_BAA_HDRS_USE_SNAPSHOT);
    assert(rw_baa_all_headers_decide(true, true, false, true, true, true) == RW_BAA_HDRS_MERGE_SNAPSHOT);
    assert(rw_baa_all_headers_decide(true, true, true, false, true, true) == RW_BAA_HDRS_MERGE_SNAPSHOT);
    assert(rw_baa_all_headers_decide(true, true, true, true, false, true) == RW_BAA_HDRS_MERGE_SNAPSHOT);
    assert(rw_baa_all_headers_decide(true, true, true, true, true, true) == RW_BAA_HDRS_PASSTHROUGH);

    assert(rw_aa_should_skip_absinthe_ex(true, true, false) == true);
    assert(rw_aa_should_skip_absinthe_ex(true, true, true) == false);
    assert(rw_aa_should_skip_absinthe_ex(false, true, false) == false);
    assert(rw_aa_should_skip_absinthe_ex(true, false, false) == false);

    assert(rw_aa_absinthe_signer_should_skip_local("ind", true, true, false) == true);
    assert(rw_aa_absinthe_signer_should_skip_local("ind", true, true, true) == false);
    assert(rw_aa_absinthe_signer_should_skip_local("ind", false, true, false) == false);
    assert(rw_aa_absinthe_signer_should_skip_local("ind", true, false, false) == false);
    assert(rw_aa_absinthe_signer_should_skip_local("Preferences", true, true, false) == false);
    assert(rw_aa_absinthe_signer_should_skip_local("appleaccountd", true, true, false) == false);
    assert(rw_aa_absinthe_signer_should_skip_local(NULL, true, true, false) == false);

    assert(rw_anisette_should_retry_connect(true, 0L, 0) == true);
    assert(rw_anisette_should_retry_connect(true, 0L, 1) == true);
    assert(rw_anisette_should_retry_connect(true, 0L, 2) == false);
    assert(rw_anisette_should_retry_connect(true, 0L, -1) == false);
    assert(rw_anisette_should_retry_connect(true, 503L, 0) == false);
    assert(rw_anisette_should_retry_connect(true, 200L, 0) == false);
    assert(rw_anisette_should_retry_connect(false, 0L, 0) == false);

    assert(rw_cache_is_fresh(1000LL, 1000LL, 5000LL) == true);
    assert(rw_cache_is_fresh(1000LL, 5999LL, 5000LL) == true);
    assert(rw_cache_is_fresh(1000LL, 6000LL, 5000LL) == false);
    assert(rw_cache_is_fresh(1000LL, 999LL, 5000LL) == false);
    assert(rw_cache_is_fresh(0LL, 1000LL, 5000LL) == false);
    assert(rw_cache_is_fresh(1000LL, 1001LL, 0LL) == false);

    assert(rw_apns_token_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 64LL) == true);
    assert(rw_apns_token_validate_stat(RW_POSIX_MODE_IFREG | 0600u, 129LL) == true);
    assert(rw_apns_token_validate_stat(RW_POSIX_MODE_IFREG | 0664u, 64LL) == false);
    assert(rw_apns_token_validate_stat(RW_POSIX_MODE_IFREG | 0646u, 64LL) == false);
    assert(rw_apns_token_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 63LL) == false);
    assert(rw_apns_token_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 257LL) == false);
    assert(rw_apns_token_validate_stat(0010000u | 0644u, 64LL) == false); /* FIFO */

    char tok_out[129];
    const char *hex64_up = "0123456789ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef";
    const char *hex64_lo = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert(rw_apns_parse_token_hex(hex64_up, tok_out, sizeof(tok_out)) == true);
    assert(strcmp(tok_out, hex64_lo) == 0);

    char hex64_nl[80];
    snprintf(hex64_nl, sizeof(hex64_nl), "%s\n", hex64_up);
    assert(rw_apns_parse_token_hex(hex64_nl, tok_out, sizeof(tok_out)) == true);
    assert(strcmp(tok_out, hex64_lo) == 0);

    snprintf(hex64_nl, sizeof(hex64_nl), "%s\r\n", hex64_up);
    assert(rw_apns_parse_token_hex(hex64_nl, tok_out, sizeof(tok_out)) == true);
    assert(strcmp(tok_out, hex64_lo) == 0);

    char hex128[132];
    memset(hex128, 'A', 128u);
    hex128[128] = '\0';
    assert(rw_apns_parse_token_hex(hex128, tok_out, sizeof(tok_out)) == true);
    assert(strlen(tok_out) == 128u && tok_out[0] == 'a' && tok_out[127] == 'a');

    /* Reject odd length (65), too short (62), too long (130), whitespace, non-hex, multi-line, small cap */
    char hex65[66];
    memset(hex65, 'b', 65u);
    hex65[65] = '\0';
    assert(rw_apns_parse_token_hex(hex65, tok_out, sizeof(tok_out)) == false && tok_out[0] == '\0');
    char hex62[63];
    memset(hex62, 'c', 62u);
    hex62[62] = '\0';
    assert(rw_apns_parse_token_hex(hex62, tok_out, sizeof(tok_out)) == false);
    char hex130[131];
    memset(hex130, 'd', 130u);
    hex130[130] = '\0';
    assert(rw_apns_parse_token_hex(hex130, tok_out, sizeof(tok_out)) == false);
    char hex_ws[80];
    snprintf(hex_ws, sizeof(hex_ws), " %s", hex64_lo);
    assert(rw_apns_parse_token_hex(hex_ws, tok_out, sizeof(tok_out)) == false);
    snprintf(hex_ws, sizeof(hex_ws), "%s ", hex64_lo);
    assert(rw_apns_parse_token_hex(hex_ws, tok_out, sizeof(tok_out)) == false);
    snprintf(hex_ws, sizeof(hex_ws), "\t%s", hex64_lo);
    assert(rw_apns_parse_token_hex(hex_ws, tok_out, sizeof(tok_out)) == false);
    snprintf(hex_ws, sizeof(hex_ws), "%.32s %.32s", hex64_lo, hex64_lo);
    assert(rw_apns_parse_token_hex(hex_ws, tok_out, sizeof(tok_out)) == false);
    snprintf(hex_ws, sizeof(hex_ws), "%s\nextra", hex64_lo);
    assert(rw_apns_parse_token_hex(hex_ws, tok_out, sizeof(tok_out)) == false);
    snprintf(hex_ws, sizeof(hex_ws), "%s\r", hex64_lo);
    assert(rw_apns_parse_token_hex(hex_ws, tok_out, sizeof(tok_out)) == false);
    char hex_bad[65];
    memcpy(hex_bad, hex64_lo, 65u);
    hex_bad[10] = 'g';
    assert(rw_apns_parse_token_hex(hex_bad, tok_out, sizeof(tok_out)) == false);
    assert(rw_apns_parse_token_hex("", tok_out, sizeof(tok_out)) == false);
    assert(rw_apns_parse_token_hex(NULL, tok_out, sizeof(tok_out)) == false);
    assert(rw_apns_parse_token_hex(hex64_lo, tok_out, 64u) == false);

    /* NAC signer stat & config parser */
    assert(rw_nac_conf_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 0u, 48LL) == true);
    assert(rw_nac_conf_validate_stat(RW_POSIX_MODE_IFREG | 0600u, 0u, 512LL) == true);
    assert(rw_nac_conf_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 501u, 48LL) == false);
    assert(rw_nac_conf_validate_stat(RW_POSIX_MODE_IFREG | 0664u, 0u, 48LL) == false);
    assert(rw_nac_conf_validate_stat(RW_POSIX_MODE_IFREG | 0646u, 0u, 48LL) == false);
    assert(rw_nac_conf_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 0u, 0LL) == false);
    assert(rw_nac_conf_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 0u, 513LL) == false);
    assert(rw_nac_conf_validate_stat(0040000u | 0755u, 0u, 48LL) == false); /* dir */

    rw_nac_signer_conf_t nconf;
    const char *nac_kv = "# comment\nendpoint=127.0.0.1:19836\nnonce=AbCdEf0123456789_.-z\ndiag=1\n";
    assert(rw_nac_signer_parse_conf(nac_kv, strlen(nac_kv), &nconf) == true);
    assert(nconf.bridge_enabled == true && nconf.diag_enabled == true);
    assert(nconf.port == 19836u && strcmp(nconf.nonce, "AbCdEf0123456789_.-z") == 0);

    const char *nac_short = "127.0.0.1:18443 test_nonce_9988\r\n";
    assert(rw_nac_signer_parse_conf(nac_short, strlen(nac_short), &nconf) == true);
    assert(nconf.bridge_enabled == true && nconf.diag_enabled == false);
    assert(nconf.port == 18443u && strcmp(nconf.nonce, "test_nonce_9988") == 0);

    const char *nac_diag_only = "diag=true\n";
    assert(rw_nac_signer_parse_conf(nac_diag_only, strlen(nac_diag_only), &nconf) == true);
    assert(nconf.bridge_enabled == false && nconf.diag_enabled == true && nconf.port == 0u);

    const char *nac_disabled = "endpoint=127.0.0.1:19836\nnonce=valid_nonce_1234\nenabled=0\n";
    assert(rw_nac_signer_parse_conf(nac_disabled, strlen(nac_disabled), &nconf) == false);
    assert(nconf.bridge_enabled == false && nconf.port == 0u && nconf.nonce[0] == '\0');

    /* Reject non-loopback, invalid port, missing/bad nonce, embedded NUL */
    const char *nac_remote = "endpoint=192.168.1.13:19836\nnonce=valid_nonce_1234\n";
    assert(rw_nac_signer_parse_conf(nac_remote, strlen(nac_remote), &nconf) == false && !nconf.bridge_enabled);
    const char *nac_host = "endpoint=localhost:19836\nnonce=valid_nonce_1234\n";
    assert(rw_nac_signer_parse_conf(nac_host, strlen(nac_host), &nconf) == false && !nconf.bridge_enabled);
    const char *nac_port0 = "endpoint=127.0.0.1:0\nnonce=valid_nonce_1234\n";
    assert(rw_nac_signer_parse_conf(nac_port0, strlen(nac_port0), &nconf) == false && !nconf.bridge_enabled);
    const char *nac_port_hi = "endpoint=127.0.0.1:65536\nnonce=valid_nonce_1234\n";
    assert(rw_nac_signer_parse_conf(nac_port_hi, strlen(nac_port_hi), &nconf) == false && !nconf.bridge_enabled);
    const char *nac_no_nonce = "endpoint=127.0.0.1:19836\n";
    assert(rw_nac_signer_parse_conf(nac_no_nonce, strlen(nac_no_nonce), &nconf) == false && !nconf.bridge_enabled);
    const char *nac_short_nonce = "endpoint=127.0.0.1:19836\nnonce=short77\n";
    assert(rw_nac_signer_parse_conf(nac_short_nonce, strlen(nac_short_nonce), &nconf) == false && !nconf.bridge_enabled);
    const char *nac_bad_nonce = "endpoint=127.0.0.1:19836\nnonce=bad\"quote123\n";
    assert(rw_nac_signer_parse_conf(nac_bad_nonce, strlen(nac_bad_nonce), &nconf) == false && !nconf.bridge_enabled);
    const char nac_nul[] = "endpoint=127.0.0.1:19836\0nonce=valid_nonce_1234";
    assert(rw_nac_signer_parse_conf(nac_nul, sizeof(nac_nul) - 1u, &nconf) == false && !nconf.bridge_enabled);
    assert(rw_nac_signer_parse_conf("", 0u, &nconf) == false && !nconf.bridge_enabled);
    assert(rw_nac_signer_parse_conf(NULL, 10u, &nconf) == false && !nconf.bridge_enabled);

    /* Stage 1B cdpd non-SEP guard: process scoping, opt-out flag parser & op decision matrix */
    assert(rw_proc_is_cdpd_only("cdpd") == true);
    assert(rw_proc_is_cdpd_only("akd") == false);
    assert(rw_proc_is_cdpd_only("Preferences") == false);
    assert(rw_proc_is_cdpd_only("cloudd") == false);
    assert(rw_proc_is_cdpd_only("") == false);
    assert(rw_proc_is_cdpd_only(NULL) == false);

    assert(rw_cdpd_guard_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 2LL) == true);
    assert(rw_cdpd_guard_validate_stat(RW_POSIX_MODE_IFREG | 0600u, 0LL) == true);
    assert(rw_cdpd_guard_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 64LL) == true);
    assert(rw_cdpd_guard_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 65LL) == false);
    assert(rw_cdpd_guard_validate_stat(RW_POSIX_MODE_IFREG | 0664u, 2LL) == false);
    assert(rw_cdpd_guard_validate_stat(RW_POSIX_MODE_IFREG | 0646u, 2LL) == false);
    assert(rw_cdpd_guard_validate_stat(0010000u | 0644u, 2LL) == false); /* FIFO */

    /* Default ON when empty/NULL/comment/1/on/true/yes; OFF only on explicit 0/off/false/no */
    assert(rw_cdpd_guard_parse_flag(NULL, 0u) == true);
    assert(rw_cdpd_guard_parse_flag("", 0u) == true);
    assert(rw_cdpd_guard_parse_flag("# disabled?\n", 12u) == true);
    assert(rw_cdpd_guard_parse_flag("1\n", 2u) == true);
    assert(rw_cdpd_guard_parse_flag("  ON \r\n", 7u) == true);
    assert(rw_cdpd_guard_parse_flag("true", 4u) == true);
    assert(rw_cdpd_guard_parse_flag("yes", 3u) == true);
    assert(rw_cdpd_guard_parse_flag("garbage", 7u) == true);
    assert(rw_cdpd_guard_parse_flag("0\n", 2u) == false);
    assert(rw_cdpd_guard_parse_flag("  0 \r\n", 6u) == false);
    assert(rw_cdpd_guard_parse_flag("off\n", 4u) == false);
    assert(rw_cdpd_guard_parse_flag("FALSE", 5u) == false);
    assert(rw_cdpd_guard_parse_flag("no", 2u) == false);

    /* Decision matrix: interactive UI prompts short-circuited; non-interactive/sign-out/clearFollowUp NEVER blocked */
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_HANDLE_STATE, true) == true);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_HANDLE_STATE, false) == false);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_REPAIR_CDP, true) == true);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_REPAIR_CDP, false) == false);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_REPAIR_PDP, true) == true);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_REPAIR_PDP, false) == false);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_SHOULD_REPAIR, false) == true);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_SHOULD_AUTH_REPAIR, false) == true);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_SHOULD_SILENT_ESCROW, false) == true);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_POST_FOLLOWUP, false) == true);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_ALLOW_ENROLLMENT, false) == true);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_CLEAR_FOLLOWUP, true) == false);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_CLEAR_FOLLOWUP, false) == false);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_SIGN_OUT_CLEANUP, true) == false);
    assert(rw_cdpd_should_short_circuit(true, true, RW_CDPD_OP_SIGN_OUT_CLEANUP, false) == false);
    /* Guard disabled ("0") or non-cdpd process -> 100% passthrough */
    assert(rw_cdpd_should_short_circuit(true, false, RW_CDPD_OP_HANDLE_STATE, true) == false);
    assert(rw_cdpd_should_short_circuit(true, false, RW_CDPD_OP_SHOULD_REPAIR, false) == false);
    assert(rw_cdpd_should_short_circuit(false, true, RW_CDPD_OP_HANDLE_STATE, true) == false);
    assert(rw_cdpd_should_short_circuit(false, true, RW_CDPD_OP_ALLOW_ENROLLMENT, false) == false);

    /* Stage 2B Tier-1 non-ADP iCloud daemons akpu->cku keychain-only scoping */
    assert(rw_proc_is_icloud_kc_only("cloudd") == true);
    assert(rw_proc_is_icloud_kc_only("bird") == true);
    assert(rw_proc_is_icloud_kc_only("cloudphotod") == true);
    assert(rw_proc_is_icloud_kc_only("photolibraryd") == true);
    assert(rw_proc_is_icloud_kc_only("dataaccessd") == true);
    assert(rw_proc_is_icloud_kc_only("calaccessd") == true);
    assert(rw_proc_is_icloud_kc_only("com.apple.sbd") == true);
    assert(rw_proc_is_icloud_kc_only("ProtectedCloudKeySyncing") == true);
    assert(rw_proc_is_icloud_kc_only("sbd") == false);
    assert(rw_proc_is_icloud_kc_only("apsd") == false);
    assert(rw_proc_is_apsd_only("apsd") == true);
    assert(rw_proc_is_apsd_only("apsd2") == false);
    assert(rw_proc_is_apsd_only("cloudd") == false);
    assert(rw_proc_is_apsd_only("") == false);
    assert(rw_proc_is_apsd_only(NULL) == false);
    /* Stage 3 apsd P12/pass stat & passphrase parser checks */
    assert(rw_apsd_p12_validate_stat(0100600u, 2048LL) == true);
    assert(rw_apsd_p12_validate_stat(0100640u, 2048LL) == true);
    assert(rw_apsd_p12_validate_stat(0100400u, 128LL) == true);
    assert(rw_apsd_p12_validate_stat(0100600u, 65536LL) == true);
    assert(rw_apsd_p12_validate_stat(0100644u, 2048LL) == false); /* world-readable rejected */
    assert(rw_apsd_p12_validate_stat(0100660u, 2048LL) == false); /* group-writable rejected */
    assert(rw_apsd_p12_validate_stat(0100602u, 2048LL) == false); /* world-writable rejected */
    assert(rw_apsd_p12_validate_stat(0040600u, 2048LL) == false); /* directory rejected */
    assert(rw_apsd_p12_validate_stat(0100600u, 127LL) == false);  /* too small */
    assert(rw_apsd_p12_validate_stat(0100600u, 65537LL) == false);/* too large */
    assert(rw_apsd_pass_validate_stat(0100600u, 0LL) == true);
    assert(rw_apsd_pass_validate_stat(0100640u, 32LL) == true);
    assert(rw_apsd_pass_validate_stat(0100644u, 32LL) == false);
    assert(rw_apsd_pass_validate_stat(0100600u, 257LL) == false);
    char apsd_pass[64];
    assert(rw_apsd_parse_passphrase(NULL, 0u, apsd_pass, sizeof(apsd_pass)) == true && apsd_pass[0] == '\0');
    assert(rw_apsd_parse_passphrase("", 0u, apsd_pass, sizeof(apsd_pass)) == true && apsd_pass[0] == '\0');
    assert(rw_apsd_parse_passphrase("\n", 1u, apsd_pass, sizeof(apsd_pass)) == true && apsd_pass[0] == '\0');
    assert(rw_apsd_parse_passphrase("tok-pass-1\n", 11u, apsd_pass, sizeof(apsd_pass)) == true && strcmp(apsd_pass, "tok-pass-1") == 0);
    assert(rw_apsd_parse_passphrase("tok-pass-2\r\n", 12u, apsd_pass, sizeof(apsd_pass)) == true && strcmp(apsd_pass, "tok-pass-2") == 0);
    assert(rw_apsd_parse_passphrase("line1\nline2", 11u, apsd_pass, sizeof(apsd_pass)) == false && apsd_pass[0] == '\0');
    assert(rw_apsd_parse_passphrase("abc\0def", 7u, apsd_pass, sizeof(apsd_pass)) == false && apsd_pass[0] == '\0');
    assert(rw_apsd_parse_passphrase("12345678", 8u, apsd_pass, 8u) == false && apsd_pass[0] == '\0');
    assert(rw_apsd_should_override_identity(true, true) == true);
    assert(rw_apsd_should_override_identity(true, false) == false);
    assert(rw_apsd_should_override_identity(false, true) == false);
    assert(rw_apsd_should_override_identity(false, false) == false);
    assert(rw_proc_is_icloud_kc_only("akd") == false);
    assert(rw_proc_is_icloud_kc_only("cdpd") == false);
    assert(rw_proc_is_icloud_kc_only("passd") == false);
    assert(rw_proc_is_icloud_kc_only("Preferences") == false);
    assert(rw_proc_is_icloud_kc_only("appstored") == false);
    assert(rw_proc_is_icloud_kc_only("installd") == false);
    assert(rw_proc_is_icloud_kc_only("accountsd") == false);
    assert(rw_proc_is_icloud_kc_only("appleaccountd") == false);
    assert(rw_proc_is_icloud_kc_only("itunescloudd") == false);
    assert(rw_proc_is_icloud_kc_only("gamed") == false);
    assert(rw_proc_is_icloud_kc_only("Games") == false);
    assert(rw_proc_is_icloud_kc_only("Podcasts") == false);
    assert(rw_proc_is_icloud_kc_only("Books") == false);
    assert(rw_proc_is_icloud_kc_only("bookassetd") == false);
    assert(rw_proc_is_icloud_kc_only("remindd") == true);
    assert(rw_proc_is_icloud_kc_only("homed") == true);
    assert(rw_proc_is_icloud_kc_only("findmylocated") == true);
    assert(rw_proc_is_icloud_kc_only("findmydeviced") == true);
    assert(rw_proc_is_icloud_kc_only("fmflocatord") == true);
    assert(rw_proc_is_icloud_kc_only("FindMy") == true);
    assert(rw_proc_is_icloud_kc_only("searchpartyd") == true);
    assert(rw_proc_is_icloud_kc_only("") == false);
    assert(rw_proc_is_icloud_kc_only(NULL) == false);

    /* Wave 95 (P3-8i): shared AMS store/media proc classification */
    assert(rw_store_is_store_proc("AppStore") == true);
    assert(rw_store_is_store_proc("Games") == true);
    assert(rw_store_is_store_proc("gamed") == true);
    assert(rw_store_is_store_proc("Podcasts") == true);
    assert(rw_store_is_store_proc("Books") == true);
    assert(rw_store_is_store_proc("bookassetd") == true);
    assert(rw_store_is_store_proc("findmylocated") == false);
    assert(rw_store_is_store_proc("remindd") == false);
    assert(rw_store_is_store_proc(NULL) == false);
    assert(rw_store_needs_kc_compat("Games") == true);
    assert(rw_store_needs_kc_compat("gamed") == true);
    assert(rw_store_needs_kc_compat("Podcasts") == true);
    assert(rw_store_needs_kc_compat("Books") == true);
    assert(rw_store_needs_kc_compat("bookassetd") == true);
    assert(rw_store_needs_kc_compat("akd") == true);
    assert(rw_store_needs_kc_compat("SpringBoard") == false);

    /* Stage 2D: cloudd-only dual-persona normalization & C2 HTTP/3 opt-out */
    assert(rw_proc_is_cloudd_only("cloudd") == true);
    assert(rw_proc_is_cloudd_only("bird") == false);
    assert(rw_proc_is_cloudd_only("cloudphotod") == false);
    assert(rw_proc_is_cloudd_only("containermanagerd") == false);
    assert(rw_proc_is_cloudd_only("SpringBoard") == false);
    assert(rw_proc_is_cloudd_only("") == false);
    assert(rw_proc_is_cloudd_only(NULL) == false);

    assert(rw_cloudd_is_legacy_synth_persona("11111111-1111-4111-8111-000000000501") == true);
    assert(rw_cloudd_is_legacy_synth_persona("11111111-1111-4111-8111-000000000501") == true);
    assert(rw_cloudd_is_legacy_synth_persona("FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5") == false);
    assert(rw_cloudd_is_legacy_synth_persona("11111111-1111-4111-8111-000000000502") == false);
    assert(rw_cloudd_is_legacy_synth_persona("11111111-1111-4111-8111-000000000501 ") == false);
    assert(rw_cloudd_is_legacy_synth_persona("") == false);
    assert(rw_cloudd_is_legacy_synth_persona(NULL) == false);

    char pnorm[64];
    assert(rw_cloudd_normalize_persona_str(
        "11111111-1111-4111-8111-000000000501",
        "AAAAAAAA-BBBB-CCCC-DDDD-0000000001F5",
        pnorm, sizeof(pnorm)) == true);
    assert(strcmp(pnorm, "AAAAAAAA-BBBB-CCCC-DDDD-0000000001F5") == 0);
    /* Fallback to FEEDEEEE when dynamic real_personal is NULL, empty, or legacy itself */
    assert(rw_cloudd_normalize_persona_str(
        "11111111-1111-4111-8111-000000000501", NULL, pnorm, sizeof(pnorm)) == true);
    assert(strcmp(pnorm, "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5") == 0);
    assert(rw_cloudd_normalize_persona_str(
        "11111111-1111-4111-8111-000000000501", "", pnorm, sizeof(pnorm)) == true);
    assert(strcmp(pnorm, "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5") == 0);
    assert(rw_cloudd_normalize_persona_str(
        "11111111-1111-4111-8111-000000000501",
        "11111111-1111-4111-8111-000000000501", pnorm, sizeof(pnorm)) == true);
    assert(strcmp(pnorm, "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5") == 0);
    /* Non-legacy / enterprise / real persona must pass through untouched */
    assert(rw_cloudd_normalize_persona_str(
        "FEEDEEEE-DDDD-CCCC-BBBB-0000000001F5", NULL, pnorm, sizeof(pnorm)) == false);
    assert(rw_cloudd_normalize_persona_str(
        "99999999-AAAA-4BBB-8CCC-DDDDDDDDDDDD", NULL, pnorm, sizeof(pnorm)) == false);
    assert(rw_cloudd_normalize_persona_str(NULL, NULL, pnorm, sizeof(pnorm)) == false);
    /* Small cap safety */
    char small_pnorm[10];
    assert(rw_cloudd_normalize_persona_str(
        "11111111-1111-4111-8111-000000000501", NULL, small_pnorm, sizeof(small_pnorm)) == false);
    assert(small_pnorm[0] == '\0');

    /* Host matcher for icloud-content.com (MMCS HTTP/3 opt-out) */
    assert(rw_cloudd_host_should_disable_http3("icloud-content.com") == true);
    assert(rw_cloudd_host_should_disable_http3("edge-279.hkhkg2.icloud-content.com") == true);
    assert(rw_cloudd_host_should_disable_http3("EDGE-279.HKHKG2.ICLOUD-CONTENT.COM.") == true);
    assert(rw_cloudd_host_should_disable_http3("cvws.icloud-content.com") == true);
    assert(rw_cloudd_host_should_disable_http3("evil-icloud-content.com") == false);
    assert(rw_cloudd_host_should_disable_http3("icloud-content.com.evil.com") == false);
    assert(rw_cloudd_host_should_disable_http3(".icloud-content.com") == false);
    assert(rw_cloudd_host_should_disable_http3("a..icloud-content.com") == false);
    assert(rw_cloudd_host_should_disable_http3("edge.icloud-content.com:443") == false);
    assert(rw_cloudd_host_should_disable_http3("p123-ckdatabasews.icloud.com") == false);
    assert(rw_cloudd_host_should_disable_http3("gateway.icloud.com") == false);
    assert(rw_cloudd_host_should_disable_http3("") == false);
    assert(rw_cloudd_host_should_disable_http3(NULL) == false);

    /* C2RequestOptions sessionConfigurationName parser */
    assert(rw_cloudd_c2_cfg_name_should_disable_http3(
        "route=edge-279.hkhkg2.icloud-content.com:outOfProcess=T:powerNap=F:app=com.apple.mobileslideshow:disc=T:duet=withBudgeting:retry=F:pool=com.apple.cloudkit.BackgroundConnectionPool") == true);
    assert(rw_cloudd_c2_cfg_name_should_disable_http3(
        "outOfProcess=T:route=cvws.icloud-content.com") == true);
    assert(rw_cloudd_c2_cfg_name_should_disable_http3(
        "route=p123-ckdatabasews.icloud.com:outOfProcess=T:app=com.apple.mobileslideshow") == false);
    /* Must NOT match icloud-content.com inside non-route fields */
    assert(rw_cloudd_c2_cfg_name_should_disable_http3(
        "route=gateway.icloud.com:app=com.evil.icloud-content.com") == false);
    assert(rw_cloudd_c2_cfg_name_should_disable_http3(
        "route=evil-icloud-content.com:outOfProcess=T") == false);
    assert(rw_cloudd_c2_cfg_name_should_disable_http3("route=") == false);
    assert(rw_cloudd_c2_cfg_name_should_disable_http3("") == false);
    assert(rw_cloudd_c2_cfg_name_should_disable_http3(NULL) == false);

    assert(rw_cloudd_image_wants_rehook("CloudKit") == true);
    assert(rw_cloudd_image_wants_rehook("CloudKitDaemon") == true);
    assert(rw_cloudd_image_wants_rehook("C2") == true);
    assert(rw_cloudd_image_wants_rehook("UserManagement") == true);
    assert(rw_cloudd_image_wants_rehook("CFNetwork") == false);
    assert(rw_cloudd_image_wants_rehook("") == false);
    assert(rw_cloudd_image_wants_rehook(NULL) == false);

    /* GSA GsService2 URL scope, internal metadata filter, provisioning header & reprovision cooldown */
    assert(rw_image_base_wants_rehook(false, false, "AppleIDAuthSupport") == true);
    assert(rw_image_base_wants_rehook(true, false, "AppleIDAuthSupport") == false);
    assert(rw_image_base_wants_rehook(false, true, "AppleIDAuthSupport") == false);

    assert(rw_url_is_gsa_grandslam("https://gsa.apple.com/grandslam/GsService2") == true);
    assert(rw_url_is_gsa_grandslam("https://gsa.apple.com/grandslam/GsService2/validate") == true);
    assert(rw_url_is_gsa_grandslam("HTTPS://GSA.APPLE.COM:443/grandslam/GsService2?locale=zh_CN") == true);
    assert(rw_url_is_gsa_grandslam("https://gsa.apple.com/grandslam") == true);
    assert(rw_url_is_gsa_grandslam("https://gsa.apple.com/grandslam?x=1") == true);
    assert(rw_url_is_gsa_grandslam("https://gsa.apple.com/grandslam2/GsService2") == false);
    assert(rw_url_is_gsa_grandslam("http://gsa.apple.com/grandslam/GsService2") == false);
    assert(rw_url_is_gsa_grandslam("https://gsa.apple.com:8443/grandslam/GsService2") == false);
    assert(rw_url_is_gsa_grandslam("https://gsa.apple.com.evil.com/grandslam/GsService2") == false);
    assert(rw_url_is_gsa_grandslam("https://evil@gsa.apple.com/grandslam/GsService2") == false);
    assert(rw_url_is_gsa_grandslam("https://setup.icloud.com/setup/iosbuddy/loginDelegates") == false);
    assert(rw_url_is_gsa_grandslam("https://gsa.apple.com/grandslam/GsService2#frag") == false);
    assert(rw_url_is_gsa_grandslam("https://gsa.apple.com/grandslam/GsService2\r\nX-Inj: 1") == false);
    assert(rw_url_is_gsa_grandslam("https://gsa.apple.com/grandslam\\GsService2") == false);
    assert(rw_url_is_gsa_grandslam("") == false);
    assert(rw_url_is_gsa_grandslam(NULL) == false);

    assert(rw_url_is_gsa_host("https://gsa.apple.com/grandslam/GsService2") == true);
    assert(rw_url_is_gsa_host("https://gsa.apple.com/grandslam/GsService2/fetchUserInfo") == true);
    assert(rw_url_is_gsa_host("https://gsa.apple.com/appleid/settings/account/manage") == true);
    assert(rw_url_is_gsa_host("https://gsa.apple.com/auth/verify/trusteddevice") == true);
    assert(rw_url_is_gsa_host("https://gsas.apple.com/grandslam/GsService2/fetchconfigdata") == true);
    assert(rw_url_is_gsa_host("HTTPS://IDMSA.APPLE.COM:443/appleauth/auth/signin") == true);
    assert(rw_url_is_gsa_host("https://gsa.apple.com") == true);
    assert(rw_url_is_gsa_host("http://gsa.apple.com/appleid") == false);
    assert(rw_url_is_gsa_host("https://gsa.apple.com:8443/appleid") == false);
    assert(rw_url_is_gsa_host("https://gsa.apple.com.evil.com/appleid") == false);
    assert(rw_url_is_gsa_host("https://idmsa.apple.com.evil.com/auth") == false);
    assert(rw_url_is_gsa_host("https://setup.icloud.com/setup/iosbuddy/loginDelegates") == false);
    assert(rw_url_is_gsa_host("https://p26-buy.itunes.apple.com/WebObjects/MZBuy.woa/wa/buyProduct") == false);
    assert(rw_url_is_gsa_host("https://evil@gsa.apple.com/grandslam/GsService2") == false);
    assert(rw_url_is_gsa_host("") == false);
    assert(rw_url_is_gsa_host(NULL) == false);

    assert(strcmp(rw_gsa_safe_op_name("init"), "init") == 0);
    assert(strcmp(rw_gsa_safe_op_name("complete"), "complete") == 0);
    assert(strcmp(rw_gsa_safe_op_name("apptokens"), "apptokens") == 0);
    assert(strcmp(rw_gsa_safe_op_name("secret@email.com"), "other") == 0);
    assert(strcmp(rw_gsa_safe_op_name(NULL), "none") == 0);
    {
        char sp[104];
        rw_gsa_format_safe_path("https://gsa.apple.com/grandslam/GsService2/fetchUserInfo?token=SECRET#frag", sp, sizeof(sp));
        assert(strcmp(sp, "gsa.apple.com/grandslam/GsService2/fetchUserInfo") == 0);
        rw_gsa_format_safe_path("https://gsa.apple.com/grandslam/GsService2/lookup/v2/001281-08-SECRET-UUID?foo=1", sp, sizeof(sp));
        assert(strcmp(sp, "gsa.apple.com/grandslam/GsService2/lookup/v2") == 0);
        rw_gsa_format_safe_path("https://p158-acsegateway.icloud.com:443/v1/accounts/1234567890/devices/3DDC22BF-2F2D-4FED-BE9A-E044EA4444D1", sp, sizeof(sp));
        assert(strcmp(sp, "p158-acsegateway.icloud.com:443/v1/accounts/*/devices/*") == 0);
        rw_gsa_format_safe_path(NULL, sp, sizeof(sp));
        assert(sp[0] == '\0');
    }

    assert(rw_proc_wants_aa_login_delegates_align("accountsd") == true);
    assert(rw_proc_wants_aa_login_delegates_align("appleaccountd") == true);
    assert(rw_proc_wants_aa_login_delegates_align("Preferences") == true);
    assert(rw_proc_wants_aa_login_delegates_align("AppStore") == false);
    assert(rw_proc_wants_aa_login_delegates_align("appstored") == false);
    assert(rw_proc_wants_aa_login_delegates_align("cloudd") == false);
    assert(rw_proc_wants_aa_login_delegates_align("akd") == false);
    assert(rw_proc_wants_aa_login_delegates_align("") == false);
    assert(rw_proc_wants_aa_login_delegates_align(NULL) == false);

    assert(rw_url_is_aa_login_delegates("https://setup.icloud.com/setup/iosbuddy/loginDelegates") == true);
    assert(rw_url_is_aa_login_delegates("HTTPS://SETUP.ICLOUD.COM:443/setup/iosbuddy/loginDelegates?foo=1") == true);
    assert(rw_url_is_aa_login_delegates("https://setup.icloud.com/setup/iosbuddy/loginDelegates/") == true);
    assert(rw_url_is_aa_login_delegates("http://setup.icloud.com/setup/iosbuddy/loginDelegates") == false);
    assert(rw_url_is_aa_login_delegates("https://setup.icloud.com:8443/setup/iosbuddy/loginDelegates") == false);
    assert(rw_url_is_aa_login_delegates("https://setup.icloud.com.evil.com/setup/iosbuddy/loginDelegates") == false);
    assert(rw_url_is_aa_login_delegates("https://evil@setup.icloud.com/setup/iosbuddy/loginDelegates") == false);
    assert(rw_url_is_aa_login_delegates("https://setup.icloud.com/setup/iosbuddy/loginDelegatesExtra") == false);
    assert(rw_url_is_aa_login_delegates("https://setup.icloud.com/setup/account/getPhoto") == false);
    assert(rw_url_is_aa_login_delegates("https://setup.icloud.com/setup/familykit/getFamilyDetails") == false);
    assert(rw_url_is_aa_login_delegates("https://setup.icloud.com/setup/signin/v2/login") == false);
    assert(rw_url_is_aa_login_delegates("https://setup.icloud.com/setup/iosbuddy/loginDelegates#frag") == false);
    assert(rw_url_is_aa_login_delegates("") == false);
    assert(rw_url_is_aa_login_delegates(NULL) == false);

    assert(rw_url_is_aa_signin_login("https://setup.icloud.com/setup/signin/v2/login") == true);
    assert(rw_url_is_aa_signin_login("HTTPS://SETUP.ICLOUD.COM:443/setup/signin/v2/login?x=1") == true);
    assert(rw_url_is_aa_signin_login("http://setup.icloud.com/setup/signin/v2/login") == false);
    assert(rw_url_is_aa_signin_login("https://setup.icloud.com/setup/signin/v2/loginExtra") == false);
    assert(rw_url_is_aa_signin_login("https://setup.icloud.com/setup/account/getPhoto") == false);
    assert(rw_url_is_aa_signin_login("https://evil@setup.icloud.com/setup/signin/v2/login") == false);
    assert(rw_url_is_aa_login_or_create("https://setup.icloud.com/setup/login_or_create_account") == true);
    assert(rw_url_is_aa_login_or_create("HTTPS://SETUP.ICLOUD.COM:443/setup/login_or_create_account?x=1") == true);
    assert(rw_url_is_aa_login_or_create("https://setup.icloud.com/setup/login_or_create_accountExtra") == false);
    assert(rw_url_is_aa_login_or_create("http://setup.icloud.com/setup/login_or_create_account") == false);
    assert(rw_url_is_aa_token_exchange("https://setup.icloud.com/setup/iosbuddy/loginDelegates") == true);
    assert(rw_url_is_aa_token_exchange("https://setup.icloud.com/setup/signin/v2/login") == true);
    assert(rw_url_is_aa_token_exchange("https://setup.icloud.com/setup/login_or_create_account") == true);
    assert(rw_url_is_aa_token_exchange("https://setup.icloud.com/setup/account/getPhoto") == false);
    assert(rw_url_is_aa_token_exchange("https://setup.icloud.com/setup/register/device") == false);
    assert(rw_url_is_aa_token_exchange(NULL) == false);
    assert(strcmp(rw_aa_login_safe_endpoint("https://setup.icloud.com/setup/login_or_create_account"), "login_or_create") == 0);
    {
        char sbuf[112];
        const char *raw_pii = "Bad Request user@example.com dsid=123456789012 tok=AQAAABBBCCCDDDEEEFFFGGGHHH";
        rw_aa_sanitize_diag_text(raw_pii, strlen(raw_pii), sbuf, sizeof(sbuf));
        assert(strstr(sbuf, "Bad Request") != NULL);
        assert(strstr(sbuf, "@") == NULL);
        assert(strstr(sbuf, "123456789012") == NULL);
        assert(strstr(sbuf, "AQAAA") == NULL);
        rw_aa_sanitize_diag_text(NULL, 0, sbuf, sizeof(sbuf));
        assert(sbuf[0] == '\0');
        assert(rw_diag_fnv24(NULL, 0) == 0u);
        assert(rw_diag_fnv24("", 0) == 0u);
        uint32_t h1 = rw_diag_fnv24("token-alpha-1", 13);
        uint32_t h2 = rw_diag_fnv24("token-alpha-2", 13);
        assert(h1 != 0u && (h1 & 0xff000000u) == 0u);
        assert(h2 != 0u && (h2 & 0xff000000u) == 0u);
        assert(h1 != h2);
        assert(rw_diag_fnv24("token-alpha-1", 13) == h1);

        assert(rw_proc_wants_icloud_identity_align("accountsd") == true);
        assert(rw_proc_wants_icloud_identity_align("appleaccountd") == true);
        assert(rw_proc_wants_icloud_identity_align("Preferences") == true);
        assert(rw_proc_wants_icloud_identity_align("ind") == true);
        assert(rw_proc_wants_icloud_identity_align("familycircled") == true);
        assert(rw_proc_wants_icloud_identity_align("cloudd") == true);
        assert(rw_proc_wants_icloud_identity_align("com.apple.sbd") == true);
        assert(rw_proc_wants_icloud_identity_align("bird") == true);
        assert(rw_proc_wants_icloud_identity_align("cloudphotod") == true);
        assert(rw_proc_wants_icloud_identity_align("syncdefaultsd") == true);
        assert(rw_proc_wants_icloud_identity_align("dataaccessd") == true);
        assert(rw_proc_wants_icloud_identity_align("calaccessd") == true);
        assert(rw_proc_wants_icloud_identity_align("ProtectedCloudKeySyncing") == true);
        assert(rw_proc_wants_icloud_identity_align("cdpd") == true);
        assert(rw_proc_wants_icloud_identity_align("icloudmailagent") == true);
        assert(rw_proc_wants_icloud_identity_align("mstreamd") == true);
        assert(rw_proc_wants_icloud_identity_align("remindd") == true);
        assert(rw_proc_wants_icloud_identity_align("homed") == true);
        assert(rw_proc_wants_icloud_identity_align("findmylocated") == true);
        assert(rw_proc_wants_icloud_identity_align("findmydeviced") == true);
        assert(rw_proc_wants_icloud_identity_align("fmflocatord") == true);
        assert(rw_proc_wants_icloud_identity_align("FindMy") == true);
        assert(rw_proc_wants_icloud_identity_align("searchpartyd") == true);
        assert(rw_proc_wants_baa_hooks("com.apple.sbd") == true);
        assert(rw_proc_wants_baa_hooks("bird") == true);
        assert(rw_proc_wants_baa_hooks("cloudphotod") == true);
        assert(rw_proc_wants_baa_hooks("syncdefaultsd") == true);
        assert(rw_proc_wants_baa_hooks("dataaccessd") == true);
        assert(rw_proc_wants_baa_hooks("calaccessd") == true);
        assert(rw_proc_wants_baa_hooks("ProtectedCloudKeySyncing") == true);
        assert(rw_proc_wants_baa_hooks("cdpd") == true);
        assert(rw_proc_wants_baa_hooks("icloudmailagent") == true);
        assert(rw_proc_wants_baa_hooks("mstreamd") == true);
        assert(rw_proc_wants_baa_hooks("remindd") == true);
        assert(rw_proc_wants_baa_hooks("homed") == true);
        assert(rw_proc_wants_baa_hooks("findmylocated") == true);
        assert(rw_proc_wants_baa_hooks("findmydeviced") == true);
        assert(rw_proc_wants_baa_hooks("fmflocatord") == true);
        assert(rw_proc_wants_baa_hooks("FindMy") == true);
        assert(rw_proc_wants_baa_hooks("searchpartyd") == true);
        assert(rw_proc_is_icloud_kc_only("icloudmailagent") == true);
        assert(rw_proc_is_icloud_kc_only("mstreamd") == true);
        assert(rw_proc_is_dav_daemon("dataaccessd") == true);
        assert(rw_proc_is_dav_daemon("calaccessd") == true);
        assert(rw_proc_is_dav_daemon("accountsd") == false);
        assert(rw_proc_wants_icloud_identity_align("appstored") == false);
        assert(rw_proc_wants_icloud_identity_align("itunesstored") == false);
        assert(rw_proc_wants_icloud_identity_align("amsaccountsd") == false);
        assert(rw_proc_wants_icloud_identity_align("apsd") == false);
        assert(rw_proc_wants_icloud_identity_align(NULL) == false);

        assert(rw_url_is_icloud_host("https://setup.icloud.com/setup/get_account_settings") == true);
        assert(rw_url_is_icloud_host("https://p158-escrowproxy.icloud.com:443/1/api/get_records") == true);
        assert(rw_url_is_icloud_host("https://p158-quota.icloud.com:443/quotaservice/external/osx/1/subscriptionStatus") == true);
        assert(rw_url_is_icloud_host("https://gateway.icloud.com/ckdatabase/api/client/zone/save") == true);
        assert(rw_url_is_icloud_host("https://icloud.com/") == true);
        assert(rw_url_is_icloud_host("http://setup.icloud.com/setup/get_account_settings") == false);
        assert(rw_url_is_icloud_host("https://evilicloud.com/x") == false);
        assert(rw_url_is_icloud_host("https://buy.itunes.apple.com/WebObjects/MZBuy.woa") == false);
        assert(rw_url_is_icloud_host("https://setup.icloud.com:8443/x") == false);
        assert(rw_url_is_icloud_host("https://user@setup.icloud.com/x") == false);
        assert(rw_url_is_icloud_host("https://a..icloud.com/x") == false);
        assert(rw_url_is_icloud_host(NULL) == false);

        /* CoreDAV userinfo@ URLs (CDVURLWithUser:) strictly scoped to DAV daemons */
        assert(rw_url_is_icloud_dav_host("https://user%40example.com@p158-contacts.icloud.com:443/12345678/carddavhome/card/") == true);
        assert(rw_url_is_icloud_dav_host("https://user@p158-contacts.icloud.com/.well-known/carddav") == true);
        assert(rw_url_is_icloud_dav_host("https://p158-contacts.icloud.com:443/12345678/principal/") == true);
        assert(rw_url_is_icloud_dav_host("https://setup.icloud.com@evil.com/x") == false);
        assert(rw_url_is_icloud_dav_host("https://user:secret@p158-contacts.icloud.com/x") == false);
        assert(rw_url_is_icloud_dav_host("https://a@b@p158-contacts.icloud.com/x") == false);
        assert(rw_url_is_icloud_dav_host("https://@p158-contacts.icloud.com/x") == false);
        assert(rw_url_is_icloud_dav_host("http://user@p158-contacts.icloud.com/x") == false);
        assert(rw_url_is_icloud_dav_host("https://user@p158-contacts.icloud.com:8443/x") == false);
        assert(rw_url_is_icloud_host_for_proc("dataaccessd", "https://user%40example.com@p158-contacts.icloud.com:443/12345678/carddavhome/") == true);
        assert(rw_url_is_icloud_host_for_proc("calaccessd", "https://user%40example.com@p158-caldav.icloud.com:443/12345678/principal/") == true);
        assert(rw_url_is_icloud_host_for_proc("accountsd", "https://user%40example.com@p158-contacts.icloud.com:443/12345678/carddavhome/") == false);
        {
            char safe_dav[104];
            rw_gsa_format_safe_path("https://secretuser%40example.com@p158-contacts.icloud.com:443/12345678/carddavhome/card/", safe_dav, sizeof(safe_dav));
            assert(strstr(safe_dav, "secretuser") == NULL);
            assert(strchr(safe_dav, '@') == NULL);
            assert(strstr(safe_dav, "p158-contacts.icloud.com:443/*/carddavhome/") != NULL);
        }
    }

    assert(rw_gsa_prov_headers_valid(
        "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
        "3DDC22BF-2F2D-4FED-BE9A-E044EA4444D1") == true);
    assert(rw_gsa_prov_headers_valid(
        "<iPhone18,2> <iPhone OS;26.6.2;23G90> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
        "3DDC22BF-2F2D-4FED-BE9A-E044EA4444D1") == true);
    assert(rw_gsa_prov_headers_valid("<MacBookPro13,3> <macOS;15.6;24G84>", "3DDC22BF-2F2D-4FED-BE9A-E044EA4444D1") == false);
    assert(rw_gsa_prov_headers_valid("<MacBookPro13,3> <Mac OS X;26.6;25F84>", "BAD SPACE DID") == false);
    assert(rw_gsa_prov_headers_valid("<MacBookPro13,3>\r\nInject: 1", "3DDC22BF-2F2D-4FED-BE9A-E044EA4444D1") == false);
    assert(rw_gsa_prov_headers_valid("", "3DDC22BF-2F2D-4FED-BE9A-E044EA4444D1") == false);
    assert(rw_gsa_prov_headers_valid("<MacBookPro13,3> <Mac OS X;26.6;25F84>", "") == false);
    assert(rw_gsa_prov_headers_valid(NULL, "3DDC22BF-2F2D-4FED-BE9A-E044EA4444D1") == false);
    assert(rw_gsa_prov_headers_valid("<MacBookPro13,3> <Mac OS X;26.6;25F84>", NULL) == false);

    assert(rw_hdr_is_redwood_internal("X-Redwood-GSA-Client-Info") == true);
    assert(rw_hdr_is_redwood_internal("x-redwood-gsa-device-id") == true);
    assert(rw_hdr_is_redwood_internal("X-REDWOOD-Internal") == true);
    assert(rw_hdr_is_redwood_internal("X-Redwood") == false);
    assert(rw_hdr_is_redwood_internal("X-Apple-I-MD") == false);
    assert(rw_hdr_is_redwood_internal("X-MMe-Client-Info") == false);
    assert(rw_hdr_is_redwood_internal("") == false);
    assert(rw_hdr_is_redwood_internal(NULL) == false);

    assert(rw_anisette_reprov_cooldown_allow(1000LL, 0LL, 15000LL) == true);
    assert(rw_ak_push_should_suppress_cmd(true, 100ULL) == true);
    assert(rw_ak_push_should_suppress_cmd(false, 100ULL) == false);
    assert(rw_ak_push_should_suppress_cmd(true, 300ULL) == false);
    assert(rw_ak_push_should_suppress_cmd(true, 310ULL) == false);
    assert(rw_ak_push_should_suppress_cmd(true, 0ULL) == false);
    assert(rw_ak_push_should_suppress_cmd(true, 101ULL) == false);
    /* Self-2FA push gate + /login_code URL & range validation */
    assert(rw_ak_push_should_suppress_cmd_ex(true, true, 100ULL) == false);
    assert(rw_ak_push_should_suppress_cmd_ex(true, false, 100ULL) == true);
    assert(rw_ak_push_should_suppress_cmd_ex(false, false, 100ULL) == false);
    assert(rw_ak_push_should_suppress_cmd_ex(true, false, 300ULL) == false);
    char lcu[128];
    assert(rw_ak_login_code_url_build("http://127.0.0.1:6969/", lcu, sizeof(lcu)) == true);
    assert(strcmp(lcu, "http://127.0.0.1:6969/login_code") == 0);
    assert(rw_ak_login_code_url_build("http://127.0.0.1:6969", lcu, sizeof(lcu)) == true);
    assert(strcmp(lcu, "http://127.0.0.1:6969/login_code") == 0);
    assert(rw_ak_login_code_url_build("http://127.0.0.1:6969/v1/headers", lcu, sizeof(lcu)) == true);
    assert(strcmp(lcu, "http://127.0.0.1:6969/login_code") == 0);
    assert(rw_ak_login_code_url_build("https://example.com/", lcu, sizeof(lcu)) == false);
    assert(rw_ak_login_code_url_build("http://192.168.1.10:6969/", lcu, sizeof(lcu)) == false);
    assert(rw_ak_login_code_url_build(NULL, lcu, sizeof(lcu)) == false);
    uint32_t lcv = 777u;
    assert(rw_ak_login_code_validate(0LL, &lcv) == true && lcv == 0u);
    assert(rw_ak_login_code_validate(4217LL, &lcv) == true && lcv == 4217u);
    assert(rw_ak_login_code_validate(999999LL, &lcv) == true && lcv == 999999u);
    assert(rw_ak_login_code_validate(-1LL, &lcv) == false && lcv == 0u);
    assert(rw_ak_login_code_validate(1000000LL, &lcv) == false && lcv == 0u);
    assert(rw_anisette_reprov_cooldown_allow(15999LL, 1000LL, 15000LL) == false);
    assert(rw_anisette_reprov_cooldown_allow(16000LL, 1000LL, 15000LL) == true);
    assert(rw_anisette_reprov_cooldown_allow(500LL, 1000LL, 15000LL) == true);
    assert(rw_anisette_reprov_cooldown_allow(1001LL, 1000LL, 0LL) == true);

    /* Phase B: Settings Sign-Out hooks strictly scoped to Preferences / appleaccountd */
    assert(rw_proc_wants_signout_hooks("Preferences") == true);
    assert(rw_proc_wants_signout_hooks("appleaccountd") == true);
    assert(rw_proc_wants_signout_hooks("accountsd") == false);
    assert(rw_proc_wants_signout_hooks("appstored") == false);
    assert(rw_proc_wants_signout_hooks("akd") == false);
    assert(rw_proc_wants_signout_hooks("SpringBoard") == false);
    assert(rw_proc_wants_signout_hooks("") == false);
    assert(rw_proc_wants_signout_hooks(NULL) == false);
    assert(rw_image_base_wants_rehook(false, true, "AppleAccountUI") == true);
    assert(rw_image_base_wants_rehook(false, true, "IDS") == true);
    assert(rw_image_base_wants_rehook(false, false, "AppleAccountUI") == true);
    assert(rw_acd_should_allow_remove_override("com.apple.account.AppleAccount", "com.apple.accounts", 17L) == true);
    assert(rw_acd_should_allow_remove_override("com.apple.account.AppleAccount", "com.apple.accounts", 7L) == false);
    assert(rw_acd_should_allow_remove_override("com.apple.account.iTunesStore", "com.apple.accounts", 17L) == false);
    assert(rw_acd_should_allow_remove_override(NULL, "com.apple.accounts", 17L) == false);

    /* Phase A: Zero-VM FairPlay auto-enroll trigger gating (appstored + loopback + unarmed + 120s dedupe) */
    assert(rw_fp_should_auto_enroll(true, true, false, 12345ULL, true, 0ULL, 0ULL, 10000LL, 0LL) == true);
    assert(rw_fp_should_auto_enroll(false, true, false, 12345ULL, true, 0ULL, 0ULL, 10000LL, 0LL) == false);
    assert(rw_fp_should_auto_enroll(true, false, false, 12345ULL, true, 0ULL, 0ULL, 10000LL, 0LL) == false);
    assert(rw_fp_should_auto_enroll(true, true, true, 12345ULL, true, 0ULL, 0ULL, 10000LL, 0LL) == false);
    assert(rw_fp_should_auto_enroll(true, true, false, 0ULL, true, 0ULL, 0ULL, 10000LL, 0LL) == false);
    assert(rw_fp_should_auto_enroll(true, true, false, 12345ULL, false, 0ULL, 0ULL, 10000LL, 0LL) == false);
    assert(rw_fp_should_auto_enroll(true, true, false, 12345ULL, true, 12345ULL, 0ULL, 10000LL, 0LL) == false);
    assert(rw_fp_should_auto_enroll(true, true, false, 12345ULL, true, 99999ULL, 0ULL, 10000LL, 0LL) == true);
    assert(rw_fp_should_auto_enroll(true, true, false, 12345ULL, true, 0ULL, 12345ULL, 129999LL, 10000LL) == false);
    assert(rw_fp_should_auto_enroll(true, true, false, 12345ULL, true, 0ULL, 12345ULL, 130000LL, 10000LL) == true);
    assert(rw_fp_should_auto_enroll(true, true, false, 12345ULL, true, 0ULL, 99999ULL, 20000LL, 10000LL) == true);

    /* Store dt:1 accountsd+mac-fast-only gate & multi-region per-DSID FairPlay auto-enroll */
    {
        assert(rw_store_fp_devtype_wants_dt1(true, true, true) == true);
        assert(rw_store_fp_devtype_wants_dt1(true, true, false) == false);   /* default fast mode: no dt:1! */
        assert(rw_store_fp_devtype_wants_dt1(false, true, true) == false);   /* appstored: never dt:1 */
        assert(rw_store_fp_devtype_wants_dt1(false, true, false) == false);
        assert(rw_store_fp_devtype_wants_dt1(true, false, true) == false);
        assert(rw_store_fp_devtype_wants_dt1(false, false, false) == false);

        uint64_t done_dsids[4] = { 0ULL, 0ULL, 0ULL, 0ULL };
        assert(rw_fp_dsid_set_contains(done_dsids, 4u, 111ULL) == false);
        assert(rw_fp_dsid_set_contains(NULL, 4u, 111ULL) == false);
        assert(rw_fp_dsid_set_contains(done_dsids, 4u, 0ULL) == false);
        assert(rw_fp_dsid_set_add(done_dsids, 4u, 0ULL) == false);
        assert(rw_fp_dsid_set_add(done_dsids, 4u, 111ULL) == true);
        assert(rw_fp_dsid_set_add(done_dsids, 4u, 111ULL) == true); /* idempotent */
        assert(rw_fp_dsid_set_contains(done_dsids, 4u, 111ULL) == true);
        assert(rw_fp_dsid_set_contains(done_dsids, 4u, 222ULL) == false);
        /* Multi-region: 1st account (111) done does NOT block 2nd account (222) */
        assert(rw_fp_should_auto_enroll_per_dsid(true, true, 111ULL, true, done_dsids, 4u, 0ULL, 10000LL, 0LL) == false);
        assert(rw_fp_should_auto_enroll_per_dsid(true, true, 222ULL, true, done_dsids, 4u, 0ULL, 10000LL, 0LL) == true);
        assert(rw_fp_should_auto_enroll_per_dsid(false, true, 222ULL, true, done_dsids, 4u, 0ULL, 10000LL, 0LL) == false);
        assert(rw_fp_should_auto_enroll_per_dsid(true, false, 222ULL, true, done_dsids, 4u, 0ULL, 10000LL, 0LL) == false);
        assert(rw_fp_should_auto_enroll_per_dsid(true, true, 222ULL, false, done_dsids, 4u, 0ULL, 10000LL, 0LL) == false);
        assert(rw_fp_should_auto_enroll_per_dsid(true, true, 222ULL, true, done_dsids, 4u, 222ULL, 129999LL, 10000LL) == false);
        assert(rw_fp_should_auto_enroll_per_dsid(true, true, 222ULL, true, done_dsids, 4u, 222ULL, 130000LL, 10000LL) == true);
        /* FIFO eviction when full */
        assert(rw_fp_dsid_set_add(done_dsids, 4u, 222ULL) == true);
        assert(rw_fp_dsid_set_add(done_dsids, 4u, 333ULL) == true);
        assert(rw_fp_dsid_set_add(done_dsids, 4u, 444ULL) == true);
        assert(rw_fp_dsid_set_add(done_dsids, 4u, 555ULL) == true);
        assert(rw_fp_dsid_set_contains(done_dsids, 4u, 111ULL) == false);
        assert(rw_fp_dsid_set_contains(done_dsids, 4u, 222ULL) == true);
        assert(rw_fp_dsid_set_contains(done_dsids, 4u, 555ULL) == true);
    }

    /* P2-8: identityservicesd zero-VM iMessage decision, compact P-256 & zero-PII validation */
    assert(rw_proc_is_identityservicesd_only("identityservicesd") == true);
    assert(rw_proc_is_identityservicesd_only("apsd") == false);
    assert(rw_proc_is_identityservicesd_only("akd") == false);
    assert(rw_proc_is_identityservicesd_only("imagent") == false);
    assert(rw_proc_is_identityservicesd_only("") == false);
    assert(rw_proc_is_identityservicesd_only(NULL) == false);
    assert(rw_ids_should_use_sw_p256(true) == true);
    assert(rw_ids_should_use_sw_p256(false) == false);
    {
        uint8_t kblob[97];
        memset(kblob, 0, sizeof(kblob));
        kblob[0] = 0x04u;
        assert(rw_ids_p256_x963_is_sw_priv_blob(kblob, 97u) == true);
        assert(rw_ids_p256_x963_is_sw_priv_blob(kblob, 96u) == false);
        assert(rw_ids_p256_x963_is_sw_priv_blob(kblob, 98u) == false);
        assert(rw_ids_p256_x963_is_sw_priv_blob(NULL, 97u) == false);
        assert(rw_ids_p256_x963_is_compact(kblob, 97u) == true); /* Y = 0 <= (p-1)/2 */
        static const uint8_t half_p[32] = {
            0x7fu,0xffu,0xffu,0xffu, 0x80u,0x00u,0x00u,0x00u,
            0x80u,0x00u,0x00u,0x00u, 0x00u,0x00u,0x00u,0x00u,
            0x00u,0x00u,0x00u,0x00u, 0x7fu,0xffu,0xffu,0xffu,
            0xffu,0xffu,0xffu,0xffu, 0xffu,0xffu,0xffu,0xffu,
        };
        memcpy(kblob + 33u, half_p, 32u);
        assert(rw_ids_p256_x963_is_compact(kblob, 97u) == true); /* exact boundary Y == (p-1)/2 */
        /* Y = (p-1)/2 + 1 -> must reject */
        static const uint8_t half_p_plus1[32] = {
            0x7fu,0xffu,0xffu,0xffu, 0x80u,0x00u,0x00u,0x00u,
            0x80u,0x00u,0x00u,0x00u, 0x00u,0x00u,0x00u,0x00u,
            0x00u,0x00u,0x00u,0x00u, 0x80u,0x00u,0x00u,0x00u,
            0x00u,0x00u,0x00u,0x00u, 0x00u,0x00u,0x00u,0x00u,
        };
        memcpy(kblob + 33u, half_p_plus1, 32u);
        assert(rw_ids_p256_x963_is_compact(kblob, 97u) == false);
        kblob[0] = 0x03u;
        assert(rw_ids_p256_x963_is_sw_priv_blob(kblob, 97u) == false);
        assert(rw_ids_p256_x963_is_compact(kblob, 97u) == false);
    }
    assert(rw_ids_uuid_str_valid("A1B2C3D4-E5F6-4789-ABCD-EF0123456789") == true);
    assert(rw_ids_uuid_str_valid("a1b2c3d4-e5f6-4789-abcd-ef0123456789") == true);
    assert(rw_ids_uuid_str_valid("A1B2C3D4-E5F6-4789-ABCD-EF012345678") == false);
    assert(rw_ids_uuid_str_valid("A1B2C3D4-E5F6-4789-ABCD-EF01234567890") == false);
    assert(rw_ids_uuid_str_valid("G1B2C3D4-E5F6-4789-ABCD-EF0123456789") == false);
    assert(rw_ids_uuid_str_valid(NULL) == false);
    assert(rw_ids_device_name_needs_align("iPhone") == true);
    assert(rw_ids_device_name_needs_align("User's iPhone 16") == true);
    assert(rw_ids_device_name_needs_align("My iPad") == true);
    assert(rw_ids_device_name_needs_align("") == true);
    assert(rw_ids_device_name_needs_align(NULL) == true);
    assert(rw_ids_device_name_needs_align("MacBook Air") == false);
    assert(strcmp(rw_ids_uri_scheme_tag("mailto:a@b.com"), "mailto") == 0);
    assert(strcmp(rw_ids_uri_scheme_tag("tel:+15551234567"), "tel") == 0);
    assert(strcmp(rw_ids_uri_scheme_tag("foo:bar"), "other") == 0);
    assert(strcmp(rw_ids_uri_scheme_tag(NULL), "none") == 0);
    {
        char sc[96];
        rw_ids_sanitize_diag_text("Call Apple Support code 1234-5678-9012 for user@icloud.com at https://apple.co/IMFT-mac", sc, sizeof(sc));
        assert(strstr(sc, "1234") == NULL && strstr(sc, "5678") == NULL);
        assert(strstr(sc, "icloud") == NULL && strchr(sc, '@') == NULL);
        assert(strstr(sc, "https://") == NULL);
        assert(strstr(sc, "<NUM>") != NULL && strstr(sc, "<EMAIL>") != NULL && strstr(sc, "<URL>") != NULL);
    }
    assert(rw_ids_should_disable_pisco_baa(true, true) == true);
    assert(rw_ids_should_disable_pisco_baa(true, false) == false);
    assert(rw_ids_should_disable_pisco_baa(false, true) == false);
    assert(rw_ids_should_bridge_validation(true, true, false, true, true) == true);
    assert(rw_ids_should_bridge_validation(true, true, false, false, false) == true); /* pre-warm */
    assert(rw_ids_should_bridge_validation(true, true, false, true, false) == false); /* non-val msg */
    assert(rw_ids_should_bridge_validation(true, true, true, true, true) == false);   /* CB open */
    assert(rw_ids_should_bridge_validation(true, false, false, true, true) == false); /* bridge off */
    assert(rw_ids_should_bridge_validation(false, true, false, true, true) == false); /* non-ids */
    assert(rw_ids_validation_len_valid(0u) == false);
    assert(rw_ids_validation_len_valid(31u) == false);
    assert(rw_ids_validation_len_valid(32u) == true);
    assert(rw_ids_validation_len_valid(389u) == true);
    assert(rw_ids_validation_len_valid(8192u) == true);
    assert(rw_ids_validation_len_valid(8193u) == false);
    assert(rw_ids_meta_field_safe("Mac14,2", 32u) == true);
    assert(rw_ids_meta_field_safe("macOS,27.0.1,26A434", 64u) == true);
    assert(rw_ids_meta_field_safe("26A434", 32u) == true);
    assert(rw_ids_meta_field_safe("", 32u) == false);
    assert(rw_ids_meta_field_safe(NULL, 32u) == false);
    assert(rw_ids_meta_field_safe("Mac14,2\r\nX-Inject: 1", 32u) == false);
    assert(rw_ids_meta_field_safe("Mac[14,2]", 32u) == false);
    assert(rw_ids_meta_field_safe("user@icloud.com", 32u) == false);
    assert(rw_ids_meta_field_safe("abcdef", 5u) == false);
    {
        char ua_out[64];
        assert(rw_ids_format_user_agent_string("macOS,27.0.1,26A434", "Mac14,2", ua_out, sizeof(ua_out)) == true);
        assert(strcmp(ua_out, "[macOS,27.0.1,26A434,Mac14,2]") == 0);
        assert(rw_ids_format_user_agent_string("macOS,27.0.1,26A434", "Mac14,2", ua_out, 10u) == false);
        assert(ua_out[0] == '\0');
        assert(rw_ids_format_user_agent_string("bad\n", "Mac14,2", ua_out, sizeof(ua_out)) == false);
        assert(rw_ids_format_user_agent_string("macOS,27.0.1,26A434", "bad]", ua_out, sizeof(ua_out)) == false);
    }
    assert(rw_ids_image_wants_rehook("MessageProtection") == true);
    assert(rw_ids_image_wants_rehook("FTServices") == true);
    assert(rw_ids_image_wants_rehook("IDSFoundation") == true);
    assert(rw_ids_image_wants_rehook("CloudKit") == false);
    assert(rw_ids_image_wants_rehook(NULL) == false);

    /* P2-8c: PQ3 TetraECDHKey SecKeyCreateWithData / SecKeyCopyAttributes helpers */
    assert(rw_ids_is_setoken_id("com.apple.setoken") == true);
    assert(rw_ids_is_setoken_id("com.apple.setoken:aks") == true);
    assert(rw_ids_is_setoken_id("com.apple.setoken:sep") == true);
    assert(rw_ids_is_setoken_id("com.apple.setoken:") == false);
    assert(rw_ids_is_setoken_id("com.apple.setoken2") == false);
    assert(rw_ids_is_setoken_id("com.apple.keychain") == false);
    assert(rw_ids_is_setoken_id("") == false);
    assert(rw_ids_is_setoken_id(NULL) == false);
    {
        uint8_t sw97[97];
        uint8_t bad65[65];
        memset(sw97, 0x11, sizeof(sw97));
        sw97[0] = 0x04u;
        memset(bad65, 0x22, sizeof(bad65));
        bad65[0] = 0x04u;
        bool use_toid = true;
        /* keyData is 97B X9.63 -> sw-import via keyData */
        assert(rw_ids_should_sw_import_seckey(true, "com.apple.setoken:aks",
            sw97, sizeof(sw97), sw97, sizeof(sw97), &use_toid) == true && use_toid == false);
        /* keyData empty, toid holds 97B X9.63 -> sw-import via toid */
        assert(rw_ids_should_sw_import_seckey(true, "com.apple.setoken",
            NULL, 0u, sw97, sizeof(sw97), &use_toid) == true && use_toid == true);
        /* Non-ids process or non-setoken token -> never intercept */
        assert(rw_ids_should_sw_import_seckey(false, "com.apple.setoken:aks",
            sw97, sizeof(sw97), sw97, sizeof(sw97), &use_toid) == false);
        assert(rw_ids_should_sw_import_seckey(true, NULL,
            sw97, sizeof(sw97), sw97, sizeof(sw97), &use_toid) == false);
        assert(rw_ids_should_sw_import_seckey(true, "com.apple.ctk",
            sw97, sizeof(sw97), sw97, sizeof(sw97), &use_toid) == false);
        /* Public key (65B) or non-0x04 blob -> never intercept */
        assert(rw_ids_should_sw_import_seckey(true, "com.apple.setoken:aks",
            bad65, sizeof(bad65), bad65, sizeof(bad65), &use_toid) == false);
        sw97[0] = 0x03u;
        assert(rw_ids_should_sw_import_seckey(true, "com.apple.setoken:aks",
            sw97, sizeof(sw97), NULL, 0u, &use_toid) == false);
    }
    assert(rw_ids_addr_in_range((uintptr_t)0x23134482cULL, (uintptr_t)0x2312eb000ULL, (uintptr_t)0x23139a5a0ULL) == true);
    assert(rw_ids_addr_in_range((uintptr_t)0x2312eb000ULL, (uintptr_t)0x2312eb000ULL, (uintptr_t)0x23139a5a0ULL) == true);
    assert(rw_ids_addr_in_range((uintptr_t)0x23139a5a0ULL, (uintptr_t)0x2312eb000ULL, (uintptr_t)0x23139a5a0ULL) == false);
    assert(rw_ids_addr_in_range((uintptr_t)0x188ee1744ULL, (uintptr_t)0x2312eb000ULL, (uintptr_t)0x23139a5a0ULL) == false);
    assert(rw_ids_addr_in_range((uintptr_t)0x23134482cULL, (uintptr_t)0u, (uintptr_t)0x23139a5a0ULL) == false);
    assert(rw_ids_addr_in_range((uintptr_t)0x23134482cULL, (uintptr_t)0x23139a5a0ULL, (uintptr_t)0x2312eb000ULL) == false);
    /* toid synthesis strictly requires identityservicesd + MP return address + software P-256 private without toid/tkid */
    assert(rw_ids_should_synthesize_toid_attr(true, (uintptr_t)0x23134482cULL,
        (uintptr_t)0x2312eb000ULL, (uintptr_t)0x23139a5a0ULL, false, false, true) == true);
    assert(rw_ids_should_synthesize_toid_attr(false, (uintptr_t)0x23134482cULL,
        (uintptr_t)0x2312eb000ULL, (uintptr_t)0x23139a5a0ULL, false, false, true) == false);
    assert(rw_ids_should_synthesize_toid_attr(true, (uintptr_t)0x188f829c4ULL,
        (uintptr_t)0x2312eb000ULL, (uintptr_t)0x23139a5a0ULL, false, false, true) == false);
    assert(rw_ids_should_synthesize_toid_attr(true, (uintptr_t)0x23134482cULL,
        (uintptr_t)0x2312eb000ULL, (uintptr_t)0x23139a5a0ULL, true, false, true) == false);
    assert(rw_ids_should_synthesize_toid_attr(true, (uintptr_t)0x23134482cULL,
        (uintptr_t)0x2312eb000ULL, (uintptr_t)0x23139a5a0ULL, false, true, true) == false);
    assert(rw_ids_should_synthesize_toid_attr(true, (uintptr_t)0x23134482cULL,
        (uintptr_t)0x2312eb000ULL, (uintptr_t)0x23139a5a0ULL, false, false, false) == false);

    /* P2-8d: TS.43 HTTP Entitlement PNR (SMSLessMechanism) arbiter override helpers */
    assert(rw_ids_pnr_mode_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 0u, 0LL) == true);
    assert(rw_ids_pnr_mode_validate_stat(RW_POSIX_MODE_IFREG | 0600u, 0u, 64LL) == true);
    assert(rw_ids_pnr_mode_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 501u, 2LL) == false);
    assert(rw_ids_pnr_mode_validate_stat(RW_POSIX_MODE_IFREG | 0664u, 0u, 2LL) == false);
    assert(rw_ids_pnr_mode_validate_stat(RW_POSIX_MODE_IFREG | 0646u, 0u, 2LL) == false);
    assert(rw_ids_pnr_mode_validate_stat(0040000u | 0755u, 0u, 2LL) == false);
    assert(rw_ids_pnr_mode_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 0u, 65LL) == false);
    assert(rw_ids_pnr_mode_validate_stat(RW_POSIX_MODE_IFREG | 0644u, 0u, -1LL) == false);

    assert(rw_ids_pnr_mode_parse(NULL, 0u) == RW_IDS_PNR_MODE_PASSTHROUGH);
    assert(rw_ids_pnr_mode_parse("", 0u) == RW_IDS_PNR_MODE_PASSTHROUGH);
    assert(rw_ids_pnr_mode_parse("   \r\n", 5u) == RW_IDS_PNR_MODE_PASSTHROUGH);
    assert(rw_ids_pnr_mode_parse("# default passthrough\n", 22u) == RW_IDS_PNR_MODE_PASSTHROUGH);
    assert(rw_ids_pnr_mode_parse("4\n", 2u) == RW_IDS_PNR_MODE_SMSLESS);
    assert(rw_ids_pnr_mode_parse("  SMSLess \r\n", 12u) == RW_IDS_PNR_MODE_SMSLESS);
    assert(rw_ids_pnr_mode_parse("entitlement", 11u) == RW_IDS_PNR_MODE_SMSLESS);
    assert(rw_ids_pnr_mode_parse("ent", 3u) == RW_IDS_PNR_MODE_SMSLESS);
    assert(rw_ids_pnr_mode_parse("1\n", 2u) == RW_IDS_PNR_MODE_PREFLIGHT);
    assert(rw_ids_pnr_mode_parse("preflight", 9u) == RW_IDS_PNR_MODE_PREFLIGHT);
    assert(rw_ids_pnr_mode_parse("3", 1u) == 3L);
    assert(rw_ids_pnr_mode_parse("0\n", 2u) == RW_IDS_PNR_MODE_PASSTHROUGH);
    assert(rw_ids_pnr_mode_parse("off", 3u) == RW_IDS_PNR_MODE_PASSTHROUGH);
    assert(rw_ids_pnr_mode_parse("stock", 5u) == RW_IDS_PNR_MODE_PASSTHROUGH);
    assert(rw_ids_pnr_mode_parse("default", 7u) == RW_IDS_PNR_MODE_PASSTHROUGH);
    assert(rw_ids_pnr_mode_parse("passthrough", 11u) == RW_IDS_PNR_MODE_PASSTHROUGH);
    assert(rw_ids_pnr_mode_parse("2", 1u) == RW_IDS_PNR_MODE_PASSTHROUGH);
    assert(rw_ids_pnr_mode_parse("5", 1u) == RW_IDS_PNR_MODE_PASSTHROUGH);
    assert(rw_ids_pnr_mode_parse("invalid_mode", 12u) == RW_IDS_PNR_MODE_PASSTHROUGH);
    assert(rw_ids_pnr_mode_parse("4\0evil", 6u) == RW_IDS_PNR_MODE_PASSTHROUGH);

    assert(rw_ids_pnr_resolve_validation_mode(true, RW_IDS_PNR_MODE_SMSLESS, 1L) == 4L);
    assert(rw_ids_pnr_resolve_validation_mode(true, RW_IDS_PNR_MODE_PREFLIGHT, 4L) == 1L);
    assert(rw_ids_pnr_resolve_validation_mode(true, 3L, 1L) == 3L);
    assert(rw_ids_pnr_resolve_validation_mode(true, RW_IDS_PNR_MODE_PASSTHROUGH, 1L) == 1L);
    assert(rw_ids_pnr_resolve_validation_mode(true, 99L, 1L) == 1L);
    assert(rw_ids_pnr_resolve_validation_mode(false, RW_IDS_PNR_MODE_SMSLESS, 1L) == 1L);

    puts("ASAN_AUTH_COMPAT_OK");
    return 0;
}
"""
    )
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "t_auth.c"
        exe = Path(td) / "t_auth"
        src.write_text(c_code, encoding="utf-8")
        flags = ["-O1", "-g", "-Wall", "-Wextra", "-Werror"]
        if os.name != "nt":
            flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        subprocess.run([cc, *flags, str(src), "-o", str(exe)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        assert "ASAN_AUTH_COMPAT_OK" in r.stdout
    print("  PASS: ASan+UBSan akd _publicAPSToken + AppleAccount/Preferences + AMSAnisette V55 decision matrix verified")


def gate2c2_asan_store_50k_fuzz(cc: str) -> None:
    print("[2c2/3] Running 50,000-step strict ASan+UBSan fuzz on inject_store26.m protocol/redirect/cookie/zero-PII logic...")
    mtxt = STORE_M.read_text(encoding="utf-8")
    start_tag = "/* BEGIN RW_V54_AUTH_LOGIC */"
    end_tag = "/* END RW_V54_AUTH_LOGIC */"
    i0 = mtxt.index(start_tag)
    i1 = mtxt.index(end_tag, i0) + len(end_tag)
    logic_c = mtxt[i0:i1]
    c_code = (
        "#define _POSIX_C_SOURCE 200809L\n"
        "#define _DEFAULT_SOURCE 1\n"
        "#include <assert.h>\n"
        "#include <stdbool.h>\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "#include \"redwood_anisette_util.h\"\n\n"
        + logic_c
        + r"""

static uint64_t g_rng = 0x58cafe11a5a593f1ULL;

static uint64_t xorshift64s(void) {
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 2685821657736338717ULL;
}

static void check_sanitized_invariants(const char *out, size_t cap) {
    if (cap == 0u) return;
    size_t len = strnlen(out, cap);
    assert(len < cap);
    size_t consec_digits = 0u;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)out[i];
        assert(c >= 0x20u && c < 0x7fu);
        assert(c != '@' && c != '=' && c != ';' && c != '"' && c != '\'' && c != '\\');
        if (c >= '0' && c <= '9') {
            consec_digits++;
            assert(consec_digits < 8u);
        } else {
            consec_digits = 0u;
        }
    }
    assert(strstr(out, "://") == NULL);
}

int main(void) {
    static const char *const k_valid_hosts[] = {
        "p26-buy.itunes.apple.com",
        "p71-buy.itunes.apple.com",
        "buy.itunes.apple.com",
        "downloaddispatch.itunes.apple.com",
        "itunes.apple.com",
        "apps.apple.com",
    };
    static const char *const k_evil_hosts[] = {
        "evil-itunes.apple.com",
        "itunes.apple.com.evil.com",
        "evil.example.com",
        "p26-buy.itunes.apple.com:443",
        "user@p26-buy.itunes.apple.com",
        ".apple.com",
        "apps.apple.com.attacker.net",
        "bad host.itunes.apple.com",
    };
    static const char *const k_valid_paths[] = {
        "/WebObjects/DownloadDispatch.woa/wa/ent/download?guid=7C0109E720E5",
        "/ent/download?guid=7C0109E720E5",
        "/r/redownload?guid=7C0109E720E5",
        "/up/updateProduct?guid=7C0109E720E5",
        "/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct?guid=7C0109E720E5",
        "/WebObjects/MZFinance.woa/wa/redownloadProduct?guid=7C0109E720E5",
        "/WebObjects/MZFinance.woa/wa/buyProduct?guid=7C0109E720E5",
        "/WebObjects/MZBuy.woa/wa/buyProduct?guid=7C0109E720E5",
    };
    static const char *const k_evil_paths[] = {
        "/WebObjects/MZBuy.woa/wa/buyProduct#frag",
        "/WebObjects/MZBuy.woa/wa/buyProduct\r\nX-Inject: 1",
        "/%2e%2e/etc/passwd",
        "/steal/token",
        "/r/redownload\\evil",
        "",
    };
    static const char *const k_secret_keys[] = {
        "kbsync", "passwordToken", "X-Token", "Cookie", "URL",
        "sinfs", "dsid", "accessKey", "dpInfo", "X-Apple-AMD",
    };
    static const char *const k_pii_fragments[] = {
        "alice.test@icloud.com",
        "user+tag@example.org",
        "12345678901234",
        "98765432",
        "AbCdEfGh1234MnOpQrStUvWxYz",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "https://iosapps.itunes.apple.com/app.ipa?accessKey=secret1234567890",
        "mz_at0-123456=AQAAABSecretToken",
        "key=value; \"quoted\"",
        "\xe6\x97\xa0\xe6\xb3\x95\xe5\xae\x89\xe8\xa3\x85",
        "\xf0\x9f\x94\x92\xff\xfe\x80\x01\r\n",
        "Sign in required",
        "License not found",
        "Error 2042",
    };
    static const size_t k_caps[] = { 0u, 1u, 2u, 3u, 4u, 5u, 8u, 16u, 32u, 48u, 64u, 96u };

    uint64_t pod_ok = 0, redir_ok = 0, redir_blk = 0, asset_ok = 0, asset_blk = 0;
    uint64_t cookie_ok = 0, cookie_blk = 0, msg_redacted = 0, utf8_safe = 0, w13_checked = 0;

    for (uint32_t step = 0u; step < 50000u; step++) {
        uint64_t r = xorshift64s();
        uint32_t op = (uint32_t)(r & 7u);

        if (op == 0u) {
            /* Pod buyHost derivation + tag round-trip & invalid rejection */
            char pod_in[32], bh[64], tag[16];
            if ((r >> 3) & 1u) {
                unsigned pod_num = 1u + (unsigned)((r >> 8) % 9999u);
                const char *pfx = ((r >> 24) & 1u) ? "p" : (((r >> 25) & 1u) ? " P" : "");
                snprintf(pod_in, sizeof(pod_in), "%s%u", pfx, pod_num);
                size_t cap = ((r >> 28) & 7u) == 0u ? (size_t)((r >> 32) % 26u) : sizeof(bh);
                bool ok = rw_dd_build_pod_buy_host(pod_in, bh, cap);
                if (cap >= 28u) {
                    assert(ok == true);
                    assert(rw_dd_is_buy_host(bh) == true);
                    rw_dd_extract_pod_tag(bh, tag, sizeof(tag));
                    assert(tag[0] == 'p' && strcmp(tag, "none") != 0);
                    pod_ok++;
                } else if (ok) {
                    assert(rw_dd_is_buy_host(bh) == true);
                    pod_ok++;
                }
            } else {
                const char *bad_pods[] = { "", "0", "00", "p0", "10000", "p26/x", "26\r\n", "-1", "abc", NULL };
                const char *bp = bad_pods[(r >> 8) % (sizeof(bad_pods) / sizeof(bad_pods[0]))];
                assert(rw_dd_build_pod_buy_host(bp, bh, sizeof(bh)) == false);
                assert(bh[0] == '\0');
            }
        } else if (op == 1u) {
            /* Redirect allowlist fuzz: strict https + Apple Store host + host-scoped allowlisted path */
            char url[512], rhost[128];
            bool use_https = ((r >> 3) & 3u) != 0u;
            bool use_valid_h = ((r >> 5) & 1u) != 0u;
            bool use_valid_p = ((r >> 6) & 1u) != 0u;
            bool matched_pair = ((r >> 7) & 1u) != 0u;
            const char *h;
            const char *p;
            if (use_valid_h && use_valid_p && matched_pair) {
                if ((r >> 8) & 1u) {
                    h = k_valid_hosts[3]; /* downloaddispatch.itunes.apple.com */
                    p = k_valid_paths[(r >> 16) % 4u];
                } else {
                    h = k_valid_hosts[(r >> 9) % 3u]; /* buy hosts */
                    p = k_valid_paths[4u + ((r >> 16) % 4u)];
                }
            } else {
                h = use_valid_h
                    ? k_valid_hosts[(r >> 8) % (sizeof(k_valid_hosts) / sizeof(k_valid_hosts[0]))]
                    : k_evil_hosts[(r >> 8) % (sizeof(k_evil_hosts) / sizeof(k_evil_hosts[0]))];
                p = use_valid_p
                    ? k_valid_paths[(r >> 16) % (sizeof(k_valid_paths) / sizeof(k_valid_paths[0]))]
                    : k_evil_paths[(r >> 16) % (sizeof(k_evil_paths) / sizeof(k_evil_paths[0]))];
            }
            snprintf(url, sizeof(url), "%s://%s%s", use_https ? "https" : "http", h, p);
            bool ok = rw_dd_redirect_url_allowed(url, rhost, sizeof(rhost));
            if (ok) {
                assert(use_https && use_valid_h && use_valid_p);
                assert(rw_dd_cookie_host_allowed(rhost) == true);
                assert(strchr(url, '@') == NULL && strchr(url, '#') == NULL && strchr(url, '\r') == NULL);
                redir_ok++;
            } else {
                assert(!(use_https && use_valid_h && use_valid_p && matched_pair));
                redir_blk++;
            }
        } else if (op == 2u) {
            /* Cookie domain matching boundary fuzz: non-Apple target host must NEVER match */
            static const char *const k_doms[] = {
                ".itunes.apple.com", "itunes.apple.com", ".apple.com", "p26-buy.itunes.apple.com",
                "p25-buy.itunes.apple.com", ".evil.com", "evil-apple.com", "", NULL,
            };
            const char *dom = k_doms[(r >> 4) % (sizeof(k_doms) / sizeof(k_doms[0]))];
            bool valid_tgt = ((r >> 12) & 1u) != 0u;
            const char *tgt = valid_tgt
                ? k_valid_hosts[(r >> 16) % (sizeof(k_valid_hosts) / sizeof(k_valid_hosts[0]))]
                : k_evil_hosts[(r >> 16) % (sizeof(k_evil_hosts) / sizeof(k_evil_hosts[0]))];
            bool m = rw_dd_cookie_domain_matches_host(dom, tgt);
            if (!valid_tgt) {
                assert(m == false);
            }
            if (m) {
                assert(rw_dd_cookie_host_allowed(tgt) == true);
                cookie_ok++;
            } else {
                cookie_blk++;
            }
        } else if (op == 3u) {
            /* Asset URL & dpInfo validator fuzz: dp_len > 0 MUST always fail */
            static const char *const k_cdn[] = {
                "https://iosapps.itunes.apple.com/a.ipa?accessKey=xyz",
                "https://iosapps.cdn-apple.com/assets/b.ipa",
                "https://a1.mzstatic.com/c.ipa",
                "http://iosapps.itunes.apple.com/a.ipa",
                "https://evil.example.com/a.ipa",
                "https://evil.com@iosapps.itunes.apple.com/a.ipa",
                "https://iosapps.itunes.apple.com/a.ipa\r\nX: 1",
                "https://iosapps.itunes.apple.com/a.ipa#frag",
            };
            const char *u = k_cdn[(r >> 4) % (sizeof(k_cdn) / sizeof(k_cdn[0]))];
            size_t dp_len = ((r >> 12) & 1u) ? (size_t)(1u + ((r >> 16) % 256u)) : 0u;
            uint64_t fsz = (r >> 24);
            bool ok = rw_dd_validate_asset(u, dp_len, fsz);
            if (dp_len > 0u) {
                assert(ok == false);
            }
            if (ok) {
                assert(strncmp(u, "https://", 8u) == 0);
                asset_ok++;
            } else {
                asset_blk++;
            }
            /* Disk usage monotonic & overflow-safe (1.5x + uncompressedSize) + log tee/reset + package rewrite gate */
            uint64_t old_d = xorshift64s();
            uint64_t uncomp_sz = xorshift64s();
            uint64_t need = rw_dd_compute_disk_usage(old_d, fsz);
            assert(need >= old_d && need >= fsz);
            uint64_t need_ex = rw_dd_compute_disk_usage_ex(old_d, fsz, uncomp_sz);
            assert(need_ex >= old_d && need_ex >= fsz && need_ex >= uncomp_sz && need_ex >= need);
            if (fsz <= (UINT64_MAX / 3ULL) * 2ULL) {
                assert(need_ex >= (fsz + fsz / 2ULL));
            }
            bool is_as = ((r >> 13) & 1u) != 0u;
            bool is_lb = ((r >> 14) & 1u) != 0u;
            size_t cur_log_sz = (size_t)(xorshift64s() % (RW_STORE_LOG_MAX_BYTES + 1024u));
            size_t ln_sz = (size_t)(xorshift64s() % 1024u);
            bool tee_ok = rw_store_log_should_tee(is_as, cur_log_sz, ln_sz, RW_STORE_LOG_MAX_BYTES);
            if (!is_as || ln_sz == 0u || cur_log_sz > RW_STORE_LOG_MAX_BYTES) {
                assert(tee_ok == false);
            } else {
                assert(tee_ok == (cur_log_sz + ln_sz <= RW_STORE_LOG_MAX_BYTES));
            }
            int64_t f_mt = (int64_t)(xorshift64s() % 2000000000ULL);
            int64_t b_sec = (int64_t)(xorshift64s() % 2000000000ULL);
            bool rst_ok = rw_store_log_should_reset_on_init(is_as, f_mt, b_sec, cur_log_sz, RW_STORE_LOG_MAX_BYTES);
            if (!is_as) {
                assert(rst_ok == false);
            } else if (cur_log_sz >= RW_STORE_LOG_MAX_BYTES || f_mt <= 0 || b_sec <= 0) {
                assert(rst_ok == true);
            } else {
                assert(rst_ok == (f_mt < b_sec));
            }
            uint64_t iid = ((r >> 15) & 1u) ? (1ULL + (fsz & 0xfffffffULL)) : 0ULL;
            assert(rw_dd_should_rewrite_package(is_as, is_lb, dp_len, iid) ==
                (is_as && is_lb && dp_len > 0u && iid > 0ULL));
            w13_checked++;
        } else if (op == 4u || op == 5u) {
            /* Zero-PII customerMessage sanitizer fuzz (mixed ASCII, PII, UTF-8, raw random bytes 0x01..0xff) */
            char raw[160];
            if (op == 4u) {
                const char *f1 = k_pii_fragments[(r >> 4) % (sizeof(k_pii_fragments) / sizeof(k_pii_fragments[0]))];
                const char *f2 = k_pii_fragments[(r >> 12) % (sizeof(k_pii_fragments) / sizeof(k_pii_fragments[0]))];
                snprintf(raw, sizeof(raw), "%s %s", f1, f2);
            } else {
                size_t n = 1u + (size_t)((r >> 8) % 120u);
                for (size_t i = 0u; i < n; i++) {
                    unsigned char b = (unsigned char)(1u + (xorshift64s() % 255u));
                    raw[i] = (char)b;
                }
                raw[n] = '\0';
            }
            size_t cap = k_caps[(r >> 20) % (sizeof(k_caps) / sizeof(k_caps[0]))];
            char out[104];
            memset(out, 0x5a, sizeof(out));
            rw_dd_sanitize_customer_msg(raw, out, cap);
            check_sanitized_invariants(out, cap);
            if (cap == 0u) {
                assert((unsigned char)out[0] == 0x5au);
            } else {
                if (strstr(out, "<R>") != NULL) msg_redacted++;
                if (op == 5u) utf8_safe++;
            }
        } else if (op == 6u) {
            /* mz_at cookie name + diag key allowlist + GUID/serial + kbsync hw mode */
            const char *sk = k_secret_keys[(r >> 4) % (sizeof(k_secret_keys) / sizeof(k_secret_keys[0]))];
            assert(rw_dd_is_safe_diag_key(sk) == false);

            char ck[32];
            uint64_t d = 1ULL + ((r >> 12) % 9999999999ULL);
            if ((r >> 8) & 1u) {
                snprintf(ck, sizeof(ck), "%s-%llu", ((r >> 9) & 1u) ? "mz_at0" : "mz_at_ssl", (unsigned long long)d);
                assert(rw_dd_is_mzat_cookie_name(ck) == true);
            } else {
                snprintf(ck, sizeof(ck), "mz_at0-%llux", (unsigned long long)d);
                assert(rw_dd_is_mzat_cookie_name(ck) == false);
            }

            char g_in[48], g12[13], cg[41], hw[41];
            uint8_t hw6[6], t4[4], ser9[9], ser9_t4[9];
            size_t hlen = 0u;
            snprintf(g_in, sizeof(g_in), "%02x:%02x:%02x:%02x:%02x:%02x",
                (unsigned)(r & 0xffu), (unsigned)((r >> 8) & 0xffu), (unsigned)((r >> 16) & 0xffu),
                (unsigned)((r >> 24) & 0xffu), (unsigned)((r >> 32) & 0xffu), (unsigned)((r >> 40) & 0xffu));
            assert(rw_dd_parse_guid6_hex(g_in, hw6, g12) == true);
            rw_dd_build_serial_bytes(hw6, ser9);
            assert(rw_dd_parse_hw_tail4_hex(g_in, t4, cg, &hlen) == true && hlen == 12u && strcmp(cg, g12) == 0);
            rw_dd_build_serial_bytes_tail4(t4, ser9_t4);
            assert(memcmp(ser9, ser9_t4, 9u) == 0);
            assert(ser9[0] == 0x54u && ser9[5] == hw6[2] && ser9[8] == hw6[5]);
            assert(rw_kbsync_select_hw_mode(g12, true, hw, sizeof(hw)) == false && hw[0] == '\0');
            assert(rw_kbsync_select_hw_mode(g12, false, hw, sizeof(hw)) == true);
            assert(strlen(hw) == 12u);

            /* 40-hex iOS deviceGUID + Wave 11 auth header / body key allowlists */
            uint64_t r2 = xorshift64s();
            uint64_t r3 = xorshift64s();
            snprintf(g_in, sizeof(g_in), "%016llx%016llx%08x",
                (unsigned long long)r, (unsigned long long)r2, (unsigned)(r3 & 0xffffffffu));
            assert(rw_dd_parse_hw_tail4_hex(g_in, t4, cg, &hlen) == true && hlen == 40u);
            assert(t4[3] == (uint8_t)(r3 & 0xffu));
            assert(rw_dd_is_cloneable_auth_header("Cookie") == false);
            assert(rw_dd_is_cloneable_auth_header("User-Agent") == false);
            assert(rw_dd_is_cloneable_auth_header("X-Apple-GS-Token") == true);
            assert(rw_dd_is_safe_req_body_key("password") == false);
            assert(rw_dd_is_safe_req_body_key("salableAdamId") == true);
            assert(rw_dd_is_buy_product_path("/WebObjects/MZFinance.woa/wa/buyProduct") == true);
            /* Wave 12: 24-hex modern UDID, thinning strip, buy header filter, RFC 3174 SHA-1 fuzz */
            snprintf(g_in, sizeof(g_in), "%08x-%016llx", (unsigned)(r3 & 0xffffffffu), (unsigned long long)r2);
            assert(rw_dd_parse_hw_tail4_hex(g_in, t4, cg, &hlen) == true && hlen == 24u);
            assert(t4[3] == (uint8_t)(r2 & 0xffu));
            assert(rw_dd_is_thinning_header("X-Apple-TA-Device") == true);
            assert(rw_dd_is_cloneable_buy_header("X-Apple-TA-OS-Version") == false);
            assert(rw_dd_is_cloneable_buy_header("X-Apple-ActionSignature") == false);
            uint8_t sbuf[136], s1[20], s2[20];
            size_t slen = (size_t)((r >> 12) % 136u);
            for (size_t i = 0u; i < slen; i++) {
                sbuf[i] = (uint8_t)((r >> ((i & 7u) * 8u)) ^ (i * 37u));
            }
            rw_dd_sha1(sbuf, slen, s1);
            rw_dd_sha1(sbuf, slen, s2);
            assert(memcmp(s1, s2, 20u) == 0);
        } else {
            /* Anisette URL sanitizer / HTTP endpoint / strict u64 parser fuzz */
            char u_in[96], u_out[96], host[64], path[64];
            uint16_t port = 0u;
            uint64_t v = 0ULL;
            if ((r >> 4) & 1u) {
                unsigned p = 1u + (unsigned)((r >> 8) % 65535u);
                snprintf(u_in, sizeof(u_in), "http://127.0.0.1:%u/v3", p);
                assert(rw_anisette_sanitize_url(u_in, u_out, sizeof(u_out)) == true);
                assert(rw_anisette_is_loopback_url(u_out) == true);
                assert(rw_anisette_parse_http_endpoint(u_out, host, sizeof(host), &port, path, sizeof(path)) == true);
                assert(port == (uint16_t)p && strcmp(host, "127.0.0.1") == 0);
            } else {
                snprintf(u_in, sizeof(u_in), "http://127.0.0.1:%u", 65536u + (unsigned)((r >> 8) % 10000u));
                assert(rw_anisette_parse_http_endpoint(u_in, host, sizeof(host), &port, path, sizeof(path)) == false);
            }
            char num_s[32];
            uint64_t n = 1ULL + ((r >> 16) % 999999999999ULL);
            snprintf(num_s, sizeof(num_s), "%llu", (unsigned long long)n);
            assert(rw_anisette_parse_u64_strict(num_s, &v) == true && v == n);
        }
    }

    assert(pod_ok > 1500 && redir_ok > 500 && redir_blk > 2000 && asset_ok > 500 && asset_blk > 2000);
    assert(cookie_ok > 800 && cookie_blk > 2000 && msg_redacted > 2000 && utf8_safe > 4000 && w13_checked > 5000);
    printf("ASAN_STORE_50K_FUZZ_PASS: steps=50000 pod_ok=%llu redir_ok=%llu redir_blk=%llu asset_ok=%llu asset_blk=%llu cookie_ok=%llu cookie_blk=%llu msg_redacted=%llu utf8_safe=%llu w13_checked=%llu\n",
        (unsigned long long)pod_ok, (unsigned long long)redir_ok, (unsigned long long)redir_blk,
        (unsigned long long)asset_ok, (unsigned long long)asset_blk, (unsigned long long)cookie_ok,
        (unsigned long long)cookie_blk, (unsigned long long)msg_redacted, (unsigned long long)utf8_safe,
        (unsigned long long)w13_checked);
    return 0;
}
"""
    )
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "t_store_fuzz50k.c"
        exe = Path(td) / "t_store_fuzz50k"
        src.write_text(c_code, encoding="utf-8")
        flags = ["-O1", "-g", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror", f"-I{REPO / 'userland'}"]
        if os.name != "nt":
            flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer"]
        subprocess.run([cc, *flags, str(src), "-o", str(exe)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True)
        if r.returncode != 0:
            raise AssertionError(f"50k store fuzz failed rc={r.returncode}: {r.stderr.strip()}")
        assert "ASAN_STORE_50K_FUZZ_PASS:" in r.stdout
        print(f"  {r.stdout.strip()}")
    print("  PASS: 50,000-step strict ASan+UBSan Store protocol/redirect/cookie/zero-PII fuzz verified")


def gate2d_asan_anisetted_http(cc: str) -> None:
    print("[2d/3] Running ASan+UBSan host unit tests for redwood_anisetted HTTP framing, DSID validation, and session TTL/cap...")
    ani_mm = REPO / "userland/redwood_anisetted.mm"
    amtxt = ani_mm.read_text(encoding="utf-8")
    start_tag = "/* BEGIN RW_V55_ANISETTE_HTTP_LOGIC */"
    end_tag = "/* END RW_V55_ANISETTE_HTTP_LOGIC */"
    i0 = amtxt.index(start_tag)
    i1 = amtxt.index(end_tag, i0) + len(end_tag)
    logic_c = amtxt[i0:i1]
    fp_start = "/* BEGIN RW_V59_FP_ENROLL_LOGIC */"
    fp_end = "/* END RW_V59_FP_ENROLL_LOGIC */"
    fi0 = amtxt.index(fp_start)
    fi1 = amtxt.index(fp_end, fi0) + len(fp_end)
    fp_logic_c = amtxt[fi0:fi1]
    c_code = (
        "#include <assert.h>\n"
        "#include <stdbool.h>\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n\n"
        + logic_c
        + "\n\n"
        + fp_logic_c
        + r"""

int main(void) {
    /* 1. HTTP header end finder */
    size_t hdr_end = 999u;
    assert(rw_ani_find_hdr_end(NULL, 10u, &hdr_end) == false && hdr_end == 0u);
    assert(rw_ani_find_hdr_end("\r\n\r", 3u, &hdr_end) == false && hdr_end == 0u);
    assert(rw_ani_find_hdr_end("\r\n\r\n", 4u, &hdr_end) == true && hdr_end == 4u);
    const char *req1 = "POST /md/start?dsid=123 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\n\r\nabcd";
    assert(rw_ani_find_hdr_end(req1, strlen(req1), &hdr_end) == true);
    assert(hdr_end == strlen(req1) - 4u);
    assert(rw_ani_find_hdr_end(req1, hdr_end - 1u, &hdr_end) == false);

    /* 2. Content-Length parser: case-insensitive, OWS, cap 16384, duplicate & chunked rejection */
    size_t cl = 999u;
    int err = 0;
    const char *h_none = "GET /md?dsid=42 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    assert(rw_ani_parse_content_length(h_none, strlen(h_none), &cl, &err) == true && cl == 0u);

    const char *h_ok = "POST /md/finish HTTP/1.1\r\nHost: 127.0.0.1\r\ncOnTeNt-LeNgTh:\t 16384 \t\r\n\r\n";
    assert(rw_ani_parse_content_length(h_ok, strlen(h_ok), &cl, &err) == true && cl == 16384u);

    const char *h_dup_same = "POST /md/start HTTP/1.1\r\nContent-Length: 320\r\ncontent-length: 320\r\n\r\n";
    assert(rw_ani_parse_content_length(h_dup_same, strlen(h_dup_same), &cl, &err) == true && cl == 320u);

    const char *h_dup_diff = "POST /md/start HTTP/1.1\r\nContent-Length: 320\r\nContent-Length: 321\r\n\r\n";
    assert(rw_ani_parse_content_length(h_dup_diff, strlen(h_dup_diff), &cl, &err) == false && err == 400);

    const char *h_over = "POST /md/finish HTTP/1.1\r\nContent-Length: 16385\r\n\r\n";
    assert(rw_ani_parse_content_length(h_over, strlen(h_over), &cl, &err) == false && err == 413);

    const char *h_ovf = "POST /md/finish HTTP/1.1\r\nContent-Length: 999999999999999999999999\r\n\r\n";
    assert(rw_ani_parse_content_length(h_ovf, strlen(h_ovf), &cl, &err) == false && err == 413);

    const char *h_chunked = "POST /md/finish HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert(rw_ani_parse_content_length(h_chunked, strlen(h_chunked), &cl, &err) == false && err == 400);

    const char *h_bad1 = "POST /md/finish HTTP/1.1\r\nContent-Length: -1\r\n\r\n";
    assert(rw_ani_parse_content_length(h_bad1, strlen(h_bad1), &cl, &err) == false && err == 400);

    const char *h_bad2 = "POST /md/finish HTTP/1.1\r\nContent-Length: 12ab\r\n\r\n";
    assert(rw_ani_parse_content_length(h_bad2, strlen(h_bad2), &cl, &err) == false && err == 400);

    const char *h_empty_cl = "POST /md/finish HTTP/1.1\r\nContent-Length:   \r\n\r\n";
    assert(rw_ani_parse_content_length(h_empty_cl, strlen(h_empty_cl), &cl, &err) == false && err == 400);

    assert(rw_ani_parse_content_length(NULL, 0u, &cl, &err) == false && err == 400);
    assert(rw_ani_parse_content_length("BAD", 3u, &cl, &err) == false && err == 400);

    /* 3. Strict positive uint64 DSID validation (no 0, no -1/-2 sentinel, no traversal) */
    uint64_t dsid = 0ULL;
    assert(rw_ani_parse_positive_dsid("1", 1u, &dsid) == true && dsid == 1ULL);
    assert(rw_ani_parse_positive_dsid("1234567890123", 13u, &dsid) == true && dsid == 1234567890123ULL);
    assert(rw_ani_parse_positive_dsid("18446744073709551613", 20u, &dsid) == true && dsid == UINT64_MAX - 2ULL);
    assert(rw_ani_parse_positive_dsid("0", 1u, &dsid) == false && dsid == 0ULL);
    assert(rw_ani_parse_positive_dsid("0000", 4u, &dsid) == false);
    assert(rw_ani_parse_positive_dsid("18446744073709551614", 20u, &dsid) == false); /* UINT64_MAX - 1 (GSA -2) */
    assert(rw_ani_parse_positive_dsid("18446744073709551615", 20u, &dsid) == false); /* UINT64_MAX (Store AMD -1) */
    assert(rw_ani_parse_positive_dsid("18446744073709551616", 20u, &dsid) == false); /* uint64 overflow */
    assert(rw_ani_parse_positive_dsid("184467440737095516150", 21u, &dsid) == false);
    assert(rw_ani_parse_positive_dsid("-1", 2u, &dsid) == false);
    assert(rw_ani_parse_positive_dsid("../etc/passwd", 13u, &dsid) == false);
    assert(rw_ani_parse_positive_dsid("123/..", 6u, &dsid) == false);
    assert(rw_ani_parse_positive_dsid("123a", 4u, &dsid) == false);
    assert(rw_ani_parse_positive_dsid("", 0u, &dsid) == false);
    assert(rw_ani_parse_positive_dsid(NULL, 5u, &dsid) == false);

    /* 4. Nonzero session_id validation */
    uint32_t sid = 0u;
    assert(rw_ani_parse_u32_nonzero("1", 1u, &sid) == true && sid == 1u);
    assert(rw_ani_parse_u32_nonzero("2147483647", 10u, &sid) == true && sid == 2147483647u);
    assert(rw_ani_parse_u32_nonzero("0", 1u, &sid) == false && sid == 0u);
    assert(rw_ani_parse_u32_nonzero("2147483648", 10u, &sid) == false);
    assert(rw_ani_parse_u32_nonzero("-1", 2u, &sid) == false);
    assert(rw_ani_parse_u32_nonzero("12x", 3u, &sid) == false);
    assert(rw_ani_parse_u32_nonzero("", 0u, &sid) == false);
    assert(rw_ani_parse_u32_nonzero(NULL, 2u, &sid) == false);

    /* 5. Provisioning session table: 16-slot cap + 120s TTL + oldest eviction + lookup isolation */
    rw_prov_slot_meta_t slots[RW_ANI_MAX_PROV_SESSIONS];
    memset(slots, 0, sizeof(slots));
    uint32_t counter = 1u;

    /* Fill all 16 slots, with slot 5 having the earliest created_at timestamp */
    for (size_t i = 0u; i < RW_ANI_MAX_PROV_SESSIONS; i++) {
        size_t idx = rw_prov_pick_slot(slots, RW_ANI_MAX_PROV_SESSIONS, 1000LL);
        assert(idx == i);
        slots[idx].session_id = rw_prov_next_sid(&counter);
        slots[idx].dsid = 10000ULL + i;
        slots[idx].created_at = (i == 5u) ? 950LL : (980LL + (int64_t)i);
        slots[idx].is_store_amd = (i == 0u);
        slots[idx].active = true;
    }

    /* Slot 5 is at created_at=950; at now=1069 (age 119s) all 16 are alive, so pick_slot evicts oldest (slot 5) */
    assert(rw_prov_slot_is_expired(&slots[5], 1069LL) == false);
    assert(rw_prov_pick_slot(slots, RW_ANI_MAX_PROV_SESSIONS, 1069LL) == 5u);

    /* Lookup verifies exact sid, is_store_amd, and MD dsid isolation */
    assert(rw_prov_find_slot(slots, RW_ANI_MAX_PROV_SESSIONS, slots[0].session_id, 0ULL, true, 1069LL) == 0);
    assert(rw_prov_find_slot(slots, RW_ANI_MAX_PROV_SESSIONS, slots[0].session_id, 10000ULL, false, 1069LL) == -1);
    assert(rw_prov_find_slot(slots, RW_ANI_MAX_PROV_SESSIONS, slots[3].session_id, 10003ULL, false, 1069LL) == 3);
    assert(rw_prov_find_slot(slots, RW_ANI_MAX_PROV_SESSIONS, slots[3].session_id, 10004ULL, false, 1069LL) == -1);
    assert(rw_prov_find_slot(slots, RW_ANI_MAX_PROV_SESSIONS, slots[3].session_id, 10003ULL, true, 1069LL) == -1);
    assert(rw_prov_find_slot(slots, RW_ANI_MAX_PROV_SESSIONS, 0u, 10003ULL, false, 1069LL) == -1);

    /* At now=1070 (age 120s for slot 5), slot 5 expires; lookup fails and sweep frees it */
    assert(rw_prov_slot_is_expired(&slots[5], 1070LL) == true);
    assert(rw_prov_find_slot(slots, RW_ANI_MAX_PROV_SESSIONS, slots[5].session_id, 10005ULL, false, 1070LL) == -1);
    assert(rw_prov_sweep_expired(slots, RW_ANI_MAX_PROV_SESSIONS, 1070LL) == 1u);
    assert(slots[5].active == false);

    /* Clock rollback (now < created_at) expires active entries safely */
    assert(rw_prov_slot_is_expired(&slots[1], 900LL) == true);
    assert(rw_prov_sweep_expired(slots, RW_ANI_MAX_PROV_SESSIONS, 900LL) == 15u);

    /* Session ID counter wraparound stays nonzero and positive */
    uint32_t wrap = 0x7ffffffeu;
    assert(rw_prov_next_sid(&wrap) == 0x7ffffffeu);
    assert(rw_prov_next_sid(&wrap) == 1u);
    assert(rw_prov_next_sid(&wrap) == 2u);
    uint32_t zero_c = 0u;
    assert(rw_prov_next_sid(&zero_c) == 1u);

    /* Wave 15: status line, chunked bounds, and DNS name skipper sanity */
    long st_code = 0;
    assert(rw_ani_parse_http_status_line("HTTP/1.1 200 OK\r\n", 17u, &st_code) && st_code == 200);
    uint8_t dec_b[16];
    size_t dec_n = 0u;
    assert(rw_ani_decode_chunked_bounds((const uint8_t *)"2\r\nok\r\n0\r\n\r\n", 12u, dec_b, sizeof(dec_b), &dec_n) && dec_n == 2u);
    const uint8_t dn_ok[] = { 1, 'a', 0 };
    size_t dn_next = 0u;
    assert(rw_ani_skip_dns_name(dn_ok, sizeof(dn_ok), 0u, &dn_next) && dn_next == 3u);

    /* Phase A (v59): FairPlay auto-enroll 5-computer limit, auth-expired, pod URL & gate checks */
    assert(rw_fp_enroll_is_limit_failure("2015", NULL) == true);
    assert(rw_fp_enroll_is_limit_failure("3005", "") == true);
    assert(rw_fp_enroll_is_limit_failure("5002", "") == true);
    assert(rw_fp_enroll_is_limit_failure("", "You have authorized 5 computers") == true);
    assert(rw_fp_enroll_is_limit_failure(NULL, "Please deauthorize one machine") == true);
    assert(rw_fp_enroll_is_limit_failure("2042", "Sign in required") == false);

    assert(rw_fp_enroll_is_auth_expired(401L, "") == true);
    assert(rw_fp_enroll_is_auth_expired(403L, NULL) == true);
    assert(rw_fp_enroll_is_auth_expired(200L, "2002") == true);
    assert(rw_fp_enroll_is_auth_expired(200L, "2034") == true);
    assert(rw_fp_enroll_is_auth_expired(200L, "2042") == true);
    assert(rw_fp_enroll_is_auth_expired(200L, "5000") == true);
    assert(rw_fp_enroll_is_auth_expired(200L, "2015") == false);

    char pod_url[128] = "";
    assert(rw_fp_enroll_build_pod_url("39", pod_url, sizeof(pod_url)) == true);
    assert(strcmp(pod_url, "https://p39-buy.itunes.apple.com/commerce/machine/authorize") == 0);
    assert(rw_fp_enroll_build_pod_url("p71", pod_url, sizeof(pod_url)) == true);
    assert(strcmp(pod_url, "https://p71-buy.itunes.apple.com/commerce/machine/authorize") == 0);
    assert(rw_fp_enroll_build_pod_url("0", pod_url, sizeof(pod_url)) == false);
    assert(rw_fp_enroll_build_pod_url("1000", pod_url, sizeof(pod_url)) == false);
    assert(rw_fp_enroll_build_pod_url("39/evil", pod_url, sizeof(pod_url)) == false);

    assert(rw_fp_enroll_valid_apple_url("https://p39-buy.itunes.apple.com/commerce/machine/authorize") == true);
    assert(rw_fp_enroll_valid_apple_url("http://p39-buy.itunes.apple.com/commerce/machine/authorize") == false);
    assert(rw_fp_enroll_valid_apple_url("https://evilapple.com/commerce/machine/authorize") == false);
    assert(rw_fp_enroll_valid_apple_url("https://p39-buy.itunes.apple.com/bad\r\n") == false);

    char cfn[32] = "";
    assert(rw_fp_enroll_format_cred_name(0x12345678u, 0x000bdbb3u, cfn) == true);
    assert(strcmp(cfn, "12345678_000bdbb3.cred") == 0);
    assert(rw_fp_enroll_format_cred_name(0u, 1u, cfn) == false);
    assert(rw_fp_enroll_format_cred_name(1u, 0u, cfn) == false);

    assert(rw_fp_enroll_decide_gate(0u, false, true, false) == RW_FP_ENROLL_SKIP_LIMIT);
    assert(rw_fp_enroll_decide_gate(1u, false, false, false) == RW_FP_ENROLL_SKIP_EXISTS);
    assert(rw_fp_enroll_decide_gate(0u, false, false, true) == RW_FP_ENROLL_SKIP_BACKOFF);
    assert(rw_fp_enroll_decide_gate(0u, false, false, false) == RW_FP_ENROLL_RUN);
    assert(rw_fp_enroll_decide_gate(1u, true, true, true) == RW_FP_ENROLL_RUN);

    /* v79: apple-auth v0.1.6 native iOS ADI platform flag, client info & synthetic serial checks */
    assert(rw_ani_parse_platform_flag(NULL, 0u) == RW_ANI_PLAT_IPHONE);
    assert(rw_ani_parse_platform_flag("", 0u) == RW_ANI_PLAT_IPHONE);
    assert(rw_ani_parse_platform_flag("# comment\n", 10u) == RW_ANI_PLAT_IPHONE);
    assert(rw_ani_parse_platform_flag("iphone\n", 7u) == RW_ANI_PLAT_IPHONE);
    assert(rw_ani_parse_platform_flag("  IOS \r\n", 8u) == RW_ANI_PLAT_IPHONE);
    assert(rw_ani_parse_platform_flag("mac\n", 4u) == RW_ANI_PLAT_MAC);
    assert(rw_ani_parse_platform_flag("  macOS \r\n", 10u) == RW_ANI_PLAT_MAC);
    assert(rw_ani_parse_platform_flag("unknown\n", 8u) == RW_ANI_PLAT_IPHONE);

    assert(strcmp(rw_ani_platform_name(RW_ANI_PLAT_IPHONE), "iphone") == 0);
    assert(strcmp(rw_ani_platform_name(RW_ANI_PLAT_MAC), "mac") == 0);
    assert(strstr(rw_ani_client_info_for_platform(RW_ANI_PLAT_IPHONE), "<iPhone18,2> <iPhone OS;26.6.2;23G90>") != NULL);
    assert(strstr(rw_ani_client_info_for_platform(RW_ANI_PLAT_MAC), "<MacBookPro13,3> <Mac OS X;26.6;25F84>") != NULL);

    assert(rw_ani_serial_is_valid("C2F4H7J9KM", 10u) == true);
    assert(rw_ani_serial_is_valid("AB-12345678", 11u) == true);
    assert(rw_ani_serial_is_valid("SHORT77", 7u) == false);
    assert(rw_ani_serial_is_valid("BAD SERIAL!", 11u) == false);
    assert(rw_ani_serial_is_valid(NULL, 10u) == false);

    /* v80: ADIGenerateOTPCode clean-room SHA-1(otp16 || mid60) % 1000000 golden oracle vectors (macOS 27 26A434 adid) */
    {
        static const uint8_t mid60[60] = {
            0xa9,0xc3,0x06,0x15,0x12,0x1f,0xfe,0xb6,0xa0,0x76,0xb9,0xd4,0x09,0x1e,0xdc,0x1c,
            0x0d,0xff,0xe2,0x10,0xc0,0xcc,0xf8,0x2f,0xa5,0x8c,0xfd,0x0c,0x75,0x1d,0xc3,0x4d,
            0xed,0x49,0x7f,0x5a,0x35,0x02,0x4e,0xf0,0x77,0xe1,0x13,0x0c,0x14,0x53,0xf9,0x44,
            0x75,0x55,0x83,0x0b,0x7b,0x01,0x78,0xbf,0x02,0x67,0x6d,0x27
        };
        static const struct { uint8_t otp[16]; uint32_t expected; } vecs[4] = {
            /* high bit 0: 0x08e3148af7e7cbd5 % 1000000 = 948117 */
            { {0xc3,0x69,0xb8,0x22,0x82,0x71,0xbb,0x28,0x39,0x5a,0x8b,0x7c,0xca,0x72,0xa7,0xad}, 948117u },
            /* high bit 1: 0xc92e1597e4ee270e % 1000000 = 263118 */
            { {0x38,0x8f,0xcd,0xba,0x7d,0x98,0x49,0xcf,0x5b,0xd5,0x8d,0xe9,0x41,0x80,0x20,0xb6}, 263118u },
            /* high bit 1: 0x9c19f77896ae9696 % 1000000 = 684822 */
            { {0x10,0x67,0x4f,0x93,0x4e,0x06,0xba,0xe6,0x16,0x1f,0x41,0x14,0xfe,0x95,0xdc,0xa7}, 684822u },
            /* high bit 1: 0xdcfef65ca00680b9 % 1000000 = 857401 */
            { {0x94,0xd0,0xf6,0x56,0x75,0x7f,0x1d,0xc4,0x5e,0x9a,0x0f,0xee,0x60,0x85,0x2c,0xe6}, 857401u },
        };
        for (size_t i = 0u; i < 4u; i++) {
            uint32_t got = 0xffffffffu;
            assert(rw_ani_derive_login_code(vecs[i].otp, mid60, &got) == true);
            assert(got == vecs[i].expected);
        }
        uint32_t dummy = 0u;
        assert(rw_ani_derive_login_code(NULL, mid60, &dummy) == false);
        assert(rw_ani_derive_login_code(vecs[0].otp, NULL, &dummy) == false);
        assert(rw_ani_derive_login_code(vecs[0].otp, mid60, NULL) == false);
        assert(rw_ani_login_code_ttl_sec(0LL) == 30u);
        assert(rw_ani_login_code_ttl_sec(29LL) == 1u);
        assert(rw_ani_login_code_ttl_sec(30LL) == 30u);
        assert(rw_ani_login_code_ttl_sec(1766900000LL) == 10u);
        assert(rw_ani_login_code_ttl_sec(-5LL) == 30u);
    }

    puts("ASAN_ANISETTED_HTTP_OK");
    return 0;
}
"""
    )
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "t_ani_http.c"
        exe = Path(td) / "t_ani_http"
        src.write_text(c_code, encoding="utf-8")
        flags = ["-O1", "-g", "-Wall", "-Wextra", "-Werror"]
        if os.name != "nt":
            flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        subprocess.run([cc, *flags, str(src), "-o", str(exe)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        assert "ASAN_ANISETTED_HTTP_OK" in r.stdout
    print("  PASS: ASan+UBSan redwood_anisetted HTTP framing + Content-Length + DSID + 16-slot/120s TTL verified")


def gate2e_verify_store_install_live() -> None:
    print("[2e/3] Running offline CI, mock-COM7, secret-leak & XSS report unit tests for verify_store_install_live.py...")
    import json
    import sys

    vscript = REPO / "scripts/kernel/verify_store_install_live.py"
    assert vscript.is_file(), f"Missing {vscript}"
    raw = vscript.read_bytes()
    assert b"\r" not in raw, f"CR byte found in {vscript}"
    assert b"annibale" not in raw.lower()

    subprocess.run([sys.executable, "-m", "py_compile", str(vscript)], check=True)

    # 1. --offline-fixture all + HTML/MD export
    with tempfile.TemporaryDirectory(prefix="store_live_ci_") as td:
        tdp = Path(td)
        rep_html = tdp / "store_report.html"
        rep_md = tdp / "store_report.md"
        r_all = subprocess.run(
            [
                sys.executable,
                str(vscript),
                "--offline-fixture",
                "all",
                "--json",
                "--report-html",
                str(rep_html),
                "--report-md",
                str(rep_md),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        obj_all = json.loads(r_all.stdout)
        assert obj_all["schema"] == "nx789j.store.verify.v1"
        assert obj_all["readonly"] is True
        assert obj_all["verdict"] == "PASS"
        assert obj_all["zero_pii_ok"] is True
        assert obj_all["lun5_touched"] is False
        assert obj_all["boot_b_intact"] is True
        assert obj_all["checks_failed"] == 0 and obj_all["checks_passed"] >= 120
        assert obj_all["profiles"]["healthy_volume_store_stage2"] == "PASS"
        assert obj_all["profiles"]["healthy_redownload_stage3"] == "PASS"
        assert obj_all["profiles"]["healthy_cloned_appstore_stage6"] == "PASS"
        assert obj_all["profiles"]["healthy_v58_wave12_live_gemini"] == "PASS"
        assert obj_all["profiles"]["com7_mock_etc_fallback"] == "PASS"
        assert obj_all["profiles"]["com7_mock_cache_log_fallback"] == "PASS"
        assert len(obj_all["negative_guards"]) == 13
        assert obj_all["negative_guards"]["neg_wave6_stage1_401_stage2_2042"] == "CAUGHT"
        assert obj_all["negative_guards"]["neg_wave8_5stage_2042_md0"] == "CAUGHT"
        assert obj_all["negative_guards"]["neg_wave10_stage6_1004"] == "CAUGHT"
        assert obj_all["negative_guards"]["neg_gs_token_leak"] == "CAUGHT"
        assert all(v == "CAUGHT" for v in obj_all["negative_guards"].values())
        assert obj_all["readonly_guard_checks"] >= 38
        assert obj_all["readonly_guard_errors"] == []

        html_b = rep_html.read_bytes()
        md_b = rep_md.read_bytes()
        assert b"\r" not in html_b and b"\r" not in md_b
        html_s = html_b.decode("utf-8")
        assert "<svg " in html_s and "<script" not in html_s.lower()
        assert "http://" not in html_s and "https://" not in html_s
        assert "# NX789J App Store Download & Install Verification Report" in md_b.decode("utf-8")

        # 2. --offline-fixture serial-all
        r_ser = subprocess.run(
            [sys.executable, str(vscript), "--offline-fixture", "serial-all", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        obj_ser = json.loads(r_ser.stdout)
        assert obj_ser["schema"] == "nx789j.store.serial.v1"
        assert obj_ser["readonly"] is True and obj_ser["verdict"] == "PASS"
        assert obj_ser["scenarios"]["serial_v58_wave12_live_gemini"] == "PASS"
        assert all(v == "CAUGHT" for v in obj_ser["negative_guards"].values())

        # 2b. --offline-fixture series-all + HTML/MD inline SVG timeline report
        ser_html = tdp / "store_series.html"
        ser_md = tdp / "store_series.md"
        r_series = subprocess.run(
            [
                sys.executable,
                str(vscript),
                "--offline-fixture",
                "series-all",
                "--json",
                "--report-html",
                str(ser_html),
                "--report-md",
                str(ser_md),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        obj_series = json.loads(r_series.stdout)
        assert obj_series["schema"] == "nx789j.store.series.v1"
        assert obj_series["readonly"] is True and obj_series["verdict"] == "PASS"
        assert obj_series["zero_pii_ok"] is True and obj_series["sample_count"] >= 4
        assert len(obj_series["negative_guards"]) == 6
        assert all(v == "CAUGHT" for v in obj_series["negative_guards"].values())
        ser_html_b = ser_html.read_bytes()
        ser_md_b = ser_md.read_bytes()
        assert b"\r" not in ser_html_b and b"\r" not in ser_md_b
        ser_html_s = ser_html_b.decode("utf-8")
        assert "<polyline " in ser_html_s and "<script" not in ser_html_s.lower()
        assert "http://" not in ser_html_s and "https://" not in ser_html_s
        assert "## Multi-Sample Timeline" in ser_md_b.decode("utf-8")

        # 2c. --offline-fixture diff-all + live --compare CLI (rc=0 unchanged, rc=2 regression)
        r_diff_all = subprocess.run(
            [sys.executable, str(vscript), "--offline-fixture", "diff-all", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        obj_diff_all = json.loads(r_diff_all.stdout)
        assert obj_diff_all["schema"] == "nx789j.store.diff.v1"
        assert obj_diff_all["readonly"] is True and obj_diff_all["verdict"] == "PASS"
        assert len(obj_diff_all["negative_guards"]) == 6
        assert all(v == "CAUGHT" for v in obj_diff_all["negative_guards"].values())

        r_h = subprocess.run(
            [sys.executable, str(vscript), "--offline-fixture", "healthy", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        base_j = tdp / "base.json"
        cand_ok_j = tdp / "cand_ok.json"
        cand_bad_j = tdp / "cand_bad.json"
        base_j.write_text(r_h.stdout, encoding="utf-8")
        cand_ok_j.write_text(r_h.stdout, encoding="utf-8")
        bad_obj = json.loads(r_h.stdout)
        bad_obj["verdict"] = "FAIL"
        bad_obj["zero_pii_ok"] = False
        bad_obj["checks_failed"] = 1
        bad_obj["telemetry"]["secret_leaks"] = ["RAW_STORE_COOKIE_TOKEN"]
        bad_obj["telemetry"]["crashes"] = ["installd(pid=99,sig=11)"]
        cand_bad_j.write_text(json.dumps(bad_obj), encoding="utf-8")

        diff_html = tdp / "store_diff.html"
        diff_md = tdp / "store_diff.md"
        r_cmp_ok = subprocess.run(
            [sys.executable, str(vscript), "--compare", str(base_j), str(cand_ok_j), "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        assert json.loads(r_cmp_ok.stdout)["outcome"] == "UNCHANGED"

        r_cmp_reg = subprocess.run(
            [
                sys.executable,
                str(vscript),
                "--compare",
                str(base_j),
                str(cand_bad_j),
                "--json",
                "--report-html",
                str(diff_html),
                "--report-md",
                str(diff_md),
            ],
            capture_output=True,
            text=True,
        )
        assert r_cmp_reg.returncode == 2, f"Expected rc=2 on regression, got {r_cmp_reg.returncode}"
        reg_obj = json.loads(r_cmp_reg.stdout)
        assert reg_obj["schema"] == "nx789j.store.diff.v1" and reg_obj["regressed"] is True
        reg_codes = {r["code"] for r in reg_obj["regressions"]}
        assert {"VERDICT_REGRESSION", "NEW_SECRET_LEAK", "NEW_DAEMON_CRASH"}.issubset(reg_codes)
        diff_html_b = diff_html.read_bytes()
        diff_md_b = diff_md.read_bytes()
        assert b"\r" not in diff_html_b and b"\r" not in diff_md_b
        assert "<script" not in diff_html_b.decode("utf-8").lower()
        assert "## Cross-Wave Diff Summary" in diff_md_b.decode("utf-8")

        # 3. --stdin & --series-stdin round-trips + XSS escape guard on malicious input
        bundle_txt = (
            "=== ANISETTED_HEALTH ===\n"
            '{"status":"ok","provisioned":true,"store_provisioned":true,"md_v1":true,"kbsync":true,"rinfo":"17106176"}\n'
            "=== ANISETTE_URL ===\n"
            "http://127.0.0.1:6969\n"
            "=== INJECT_CONF ===\n"
            "/redwood/lib/libredwood26_fp.dylib installd com.apple.MobileInstallationHelperService installcoordinationd ; "
            "/redwood/lib/libredwood26_store.dylib AppStore appstored accountsd\n"
            "=== CONTAINERS ===\n"
            "UUID-1/Gemini.app\n"
            "=== LOGS ===\n"
            "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
            "redwood_store[appstored]: plaintext IPA rewrite OK "
            "(src=DownloadDispatch item=6477489729 bytes=1000000 disk=3000000 chunks=0 sinf=1072)\n"
            "StreamingUnzipService: complete com.google.gemini\n"
        )
        r_in = subprocess.run(
            [sys.executable, str(vscript), "--stdin", "--strict-app", "com.google.gemini"],
            input=bundle_txt,
            capture_output=True,
            text=True,
            check=True,
        )
        obj_in = json.loads(r_in.stdout)
        assert obj_in["verdict"] == "PASS" and obj_in["zero_pii_ok"] is True

        sample_stream = f"--- SAMPLE 0 ---\n{bundle_txt}\n--- SAMPLE 1 ---\n{bundle_txt}\n"
        r_ser_in = subprocess.run(
            [sys.executable, str(vscript), "--series-stdin", "--strict-app", "com.google.gemini"],
            input=sample_stream,
            capture_output=True,
            text=True,
            check=True,
        )
        obj_ser_in = json.loads(r_ser_in.stdout)
        assert obj_ser_in["schema"] == "nx789j.store.series.v1" and obj_ser_in["verdict"] == "PASS"
        assert obj_ser_in["sample_count"] == 2

        xss_html = tdp / "xss_report.html"
        xss_in = json.dumps({
            "anisette_url": "<script>alert(1)</script>",
            "anisetted_health": {"status": "<img src=x onerror=alert(1)>"},
            "logs": "AMSErrorDomain Code=505 <script>evil()</script>",
        })
        r_xss = subprocess.run(
            [sys.executable, str(vscript), "--stdin", "--report-html", str(xss_html)],
            input=xss_in,
            capture_output=True,
            text=True,
        )
        assert r_xss.returncode == 1
        xss_out = xss_html.read_text(encoding="utf-8")
        assert "<script" not in xss_out.lower()
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in xss_out
        assert "&lt;img src=x onerror=alert(1)&gt;" in xss_out

        # 3b. Wave 9: #1093 live failure replay parsing + real scripts/host/hot.py CLI & tunnel fallback test
        w6_fail_snap = json.dumps({
            "anisetted_health": {"status": "ok", "provisioned": True, "store_provisioned": True, "md_v1": True, "kbsync": True},
            "anisette_url": "http://127.0.0.1:6969",
            "inject_conf": (
                "/redwood/lib/libredwood26_fp.dylib installd com.apple.MobileInstallationHelperService installcoordinationd ; "
                "/redwood/lib/libredwood26_store.dylib AppStore appstored accountsd"
            ),
            "logs": (
                "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
                "redwood_store[appstored]: DownloadDispatch stage1 miss item=6477489729 pod=p26 http=401 fail=empty_body st=-1 songs=0 dp=0 xtok=buy_hdr amd=1 md=1 cookies=12 mzat=1 evid=1 keys=none msg=\"none\"\n"
                "redwood_store[appstored]: DownloadDispatch stage2(vol) miss item=6477489729 pod=p26 http=200 fail=2042 st=-1 songs=0 dp=0 xtok=sec_tok amd=1 md=1 cookies=12 mzat=1 keys=failureType,customerMessage msg=\"Sign in required\"\n"
                "appstored: AMSErrorDomain Code=505\n"
            ),
        })
        r_w6 = subprocess.run(
            [sys.executable, str(vscript), "--stdin"],
            input=w6_fail_snap,
            capture_output=True,
            text=True,
        )
        assert r_w6.returncode == 1
        obj_w6 = json.loads(r_w6.stdout)
        assert obj_w6["verdict"] == "FAIL" and obj_w6["zero_pii_ok"] is True
        assert obj_w6["telemetry"]["stage_miss_count"] == 2
        assert obj_w6["telemetry"]["stage1_misses"] == 1 and obj_w6["telemetry"]["stage2_misses"] == 1
        assert obj_w6["telemetry"]["stage_misses"][1]["pod"] == "p26"
        assert obj_w6["telemetry"]["stage_misses"][1]["msg"] == "Sign in required"

        # Real `scripts/host/hot.py` subprocess contract test (forbids `exec`, `python3`, `nc`; enforces `run /var/jb/usr/bin/sh -c`, `ps`, `pull`, & HotClient tunnel)
        hot_log = tdp / "hot_calls.jsonl"
        fake_hot = tdp / "fake_hot.py"
        fake_hot.write_text(
            "#!/usr/bin/env python3\n"
            "import json, struct, sys\n"
            "from pathlib import Path\n"
            f"LOG = Path({str(hot_log)!r})\n"
            "OP_TUN_OPEN, OP_TUN_CLOSE, OP_TUN_XFER = 14, 15, 16\n"
            "TUN_TX_FLAG_EOF = 1\n"
            "TUN_XFER_REP_HDR_FMT = '<4I16I'\n"
            "HEALTH = '{\"status\":\"ok\",\"provisioned\":true,\"store_provisioned\":true,\"md_v1\":true,\"kbsync\":true,\"rinfo\":\"17106176\"}'\n"
            "INJ = '/redwood/lib/libredwood26_fp.dylib installd com.apple.MobileInstallationHelperService installcoordinationd ; /redwood/lib/libredwood26_store.dylib AppStore appstored accountsd'\n"
            "LOGS = (\n"
            "    'redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\\n'\n"
            "    'redwood_store[appstored]: plaintext IPA rewrite OK (src=VolumeStore item=6477489729 bytes=182450176 disk=547350528 chunks=14 sinf=1072)\\n'\n"
            "    'StreamingUnzipService: complete com.google.gemini\\n'\n"
            ")\n"
            "class HotClient:\n"
            "    def __init__(self, port): self.port = port; self.sent = False\n"
            "    def __enter__(self): return self\n"
            "    def __exit__(self, *a): return None\n"
            "    def call(self, op, payload=b'', timeout_s=5.0):\n"
            "        with LOG.open('a', encoding='utf-8') as f:\n"
            "            f.write(json.dumps({'tunnel_op': op, 'len': len(payload)}) + '\\n')\n"
            "        if op == OP_TUN_OPEN:\n"
            "            port, _ = struct.unpack_from('<HH', payload, 0)\n"
            "            assert port == 6969 and payload[4:] == b'127.0.0.1\\x00'\n"
            "            return 0, struct.pack('<II', 3, 65536)\n"
            "        if op == OP_TUN_XFER:\n"
            "            if not self.sent:\n"
            "                assert b'GET /health HTTP/1.0' in payload\n"
            "                self.sent = True\n"
            "                body = ('HTTP/1.0 200 OK\\r\\nContent-Type: application/json\\r\\n\\r\\n' + HEALTH).encode('utf-8')\n"
            "                hdr = struct.pack(TUN_XFER_REP_HDR_FMT, 0, (1 << 3), 1, 0, *([65536]*16))\n"
            "                return 0, hdr + struct.pack('<II', 3, len(body)) + body\n"
            "            return 0, struct.pack(TUN_XFER_REP_HDR_FMT, 0, (1 << 3), 0, 0, *([65536]*16))\n"
            "        if op == OP_TUN_CLOSE:\n"
            "            return 0, b''\n"
            "        raise AssertionError(f'unexpected op {op}')\n"
            "def main():\n"
            "    argv = sys.argv[1:]\n"
            "    with LOG.open('a', encoding='utf-8') as f:\n"
            "        f.write(json.dumps({'argv': argv}) + '\\n')\n"
            "    assert argv[:2] == ['--port', 'COM7'], argv\n"
            "    sub = argv[2]\n"
            "    assert sub != 'exec', 'FORBIDDEN legacy exec subcommand'\n"
            "    if sub == 'ps':\n"
            "        print('  210 redwood_anisetted\\n  412 appstored\\n  438 installd')\n"
            "        return 0\n"
            "    if sub == 'pull':\n"
            "        rem, loc = argv[3], argv[4]\n"
            "        assert rem in ('/redwood/etc/inject.conf', '/etc/inject.conf', '/private/var/hakios_sapd/anisette_url.txt', '/private/var/hakios_sapd/storefront.txt', '/private/var/tmp/store_console.log', '/private/var/mobile/Library/Caches/com.apple.appstored/redwood_store.log')\n"
            "        if rem == '/redwood/etc/inject.conf':\n"
            "            Path(loc).write_text(INJ, encoding='utf-8')\n"
            "            return 0\n"
            "        return 1\n"
            "    assert sub == 'run' and argv[3:5] == ['/var/jb/usr/bin/sh', '-c'], argv\n"
            "    cmd = argv[5]\n"
            "    assert cmd.startswith('export PATH=/redwood/bin:/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin:/usr/sbin:/sbin; '), cmd\n"
            "    assert not cmd.startswith('env '), 'FORBIDDEN external env wrapper on iOS /var/jb/usr/bin/sh'\n"
            "    assert 'python3' not in cmd and ' nc ' not in cmd, cmd\n"
            "    if '/health' in cmd:\n"
            "        # Simulate iOS device without curl installed -> forces zero-binary HotClient tunnel fallback\n"
            "        print('[exit=127]')\n"
            "        return 1\n"
            "    if 'anisette_url.txt' in cmd:\n"
            "        print('http://127.0.0.1:6969\\n[exit=0]')\n"
            "        return 0\n"
            "    if 'storefront.txt' in cmd:\n"
            "        print('143465-19,29\\n[exit=0]')\n"
            "        return 0\n"
            "    if 'inject.conf' in cmd:\n"
            "        # Force allowlisted `hot.py pull /etc/inject.conf` fallback\n"
            "        print('[exit=1]')\n"
            "        return 1\n"
            "    if 'Bundle/Application' in cmd:\n"
            "        print('UUID-1/Gemini.app\\n[exit=0]')\n"
            "        return 0\n"
            "    if '/private/var/anisetted.log' in cmd:\n"
            "        print('redwood_anisetted: listening 127.0.0.1:6969\\n[exit=0]')\n"
            "        return 0\n"
            "    if 'store_console.log' in cmd:\n"
            "        print(LOGS + '[exit=0]')\n"
            "        return 0\n"
            "    print('[exit=0]')\n"
            "    return 0\n"
            "if __name__ == '__main__':\n"
            "    raise SystemExit(main())\n",
            encoding="utf-8",
        )
        r_hot = subprocess.run(
            [
                sys.executable,
                str(vscript),
                "--com7",
                "COM7",
                "--hot-py",
                str(fake_hot),
                "--strict-app",
                "com.google.gemini",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        obj_hot = json.loads(r_hot.stdout)
        assert obj_hot["verdict"] == "PASS" and obj_hot["zero_pii_ok"] is True
        assert obj_hot["telemetry"]["rewrites"][0]["src"] == "VolumeStore"
        calls = [json.loads(ln) for ln in hot_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert any(c.get("argv", [None, None, None])[2] == "ps" for c in calls), "Expected native `hot.py ps`"
        assert any(c.get("argv", [None, None, None])[2] == "pull" and c["argv"][3] == "/redwood/etc/inject.conf" for c in calls), "Expected `hot.py pull /redwood/etc/inject.conf`"
        assert any(c.get("tunnel_op") == 14 for c in calls), "Expected HotClient OP_TUN_OPEN fallback"
        assert any(c.get("tunnel_op") == 15 for c in calls), "Expected HotClient OP_TUN_CLOSE cleanup"

        # 3c. Wave 10: --offline-fixture bundle-all + CLI --export-bundle/--verify-bundle + flaky --com7-retries
        bnd_html = tdp / "store_bundle_all.html"
        bnd_md = tdp / "store_bundle_all.md"
        r_bnd = subprocess.run(
            [
                sys.executable,
                str(vscript),
                "--offline-fixture",
                "bundle-all",
                "--json",
                "--report-html",
                str(bnd_html),
                "--report-md",
                str(bnd_md),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        obj_bnd = json.loads(r_bnd.stdout)
        assert obj_bnd["schema"] == "nx789j.store.bundle_verify.v1"
        assert obj_bnd["readonly"] is True and obj_bnd["verdict"] == "PASS" and obj_bnd["zero_pii_ok"] is True
        assert obj_bnd["checks_failed"] == 0 and obj_bnd["checks_passed"] >= 27
        assert obj_bnd["scenarios"]["bundle_export_verify_trend"] == "PASS"
        assert len(obj_bnd["negative_guards"]) == 6
        assert all(v == "CAUGHT" for v in obj_bnd["negative_guards"].values())
        assert b"\r" not in bnd_html.read_bytes() and b"\r" not in bnd_md.read_bytes()
        bnd_html_s = bnd_html.read_text(encoding="utf-8")
        assert "<script" not in bnd_html_s.lower() and "http://" not in bnd_html_s and "https://" not in bnd_html_s

        # 3d. Wave 11: --offline-fixture trend-all + CLI --trend (recovery rc=0, regression rc=2, <2 waves rc=2)
        tr_html = tdp / "store_trend_all.html"
        tr_md = tdp / "store_trend_all.md"
        r_tr = subprocess.run(
            [
                sys.executable,
                str(vscript),
                "--offline-fixture",
                "trend-all",
                "--json",
                "--report-html",
                str(tr_html),
                "--report-md",
                str(tr_md),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        obj_tr = json.loads(r_tr.stdout)
        assert obj_tr["schema"] == "nx789j.store.trend.v1"
        assert obj_tr["readonly"] is True and obj_tr["verdict"] == "PASS" and obj_tr["zero_pii_ok"] is True
        assert obj_tr["scenarios"]["trend_v58w8_w10_w12_live_evolution"] == "PASS"
        assert obj_tr["checks_passed"] >= 12
        assert len(obj_tr["negative_guards"]) == 4
        assert all(v == "CAUGHT" for v in obj_tr["negative_guards"].values())
        assert b"\r" not in tr_html.read_bytes() and b"\r" not in tr_md.read_bytes()
        tr_html_s = tr_html.read_text(encoding="utf-8")
        assert "<polyline " in tr_html_s and "<script" not in tr_html_s.lower()
        assert "http://" not in tr_html_s and "https://" not in tr_html_s
        assert "## Multi-Wave Store Evolution Trend" in tr_md.read_text(encoding="utf-8")

        # CLI --trend: FAIL -> PASS -> PASS recovery (rc=0) vs PASS -> PASS -> FAIL regression (rc=2)
        w_fail = tdp / "w6_fail.json"
        w_fail.write_text(r_w6.stdout, encoding="utf-8")
        r_tr_ok = subprocess.run(
            [sys.executable, str(vscript), "--trend", f"v58-w6={w_fail}", f"v58-w8={base_j}", f"v58-w11={cand_ok_j}"],
            capture_output=True,
            text=True,
            check=True,
        )
        tr_ok_obj = json.loads(r_tr_ok.stdout)
        assert tr_ok_obj["verdict"] == "PASS" and tr_ok_obj["outcome"] == "IMPROVED" and tr_ok_obj["total_waves"] == 3
        r_tr_reg = subprocess.run(
            [sys.executable, str(vscript), "--trend", f"v58-w8={base_j}", f"v58-w11={cand_ok_j}", f"v58-bad={cand_bad_j}"],
            capture_output=True,
            text=True,
        )
        assert r_tr_reg.returncode == 2
        tr_reg_obj = json.loads(r_tr_reg.stdout)
        assert tr_reg_obj["regressed"] is True and tr_reg_obj["zero_pii_ok"] is False
        r_tr_1 = subprocess.run(
            [sys.executable, str(vscript), "--trend", str(base_j)],
            capture_output=True,
            text=True,
        )
        assert r_tr_1.returncode == 2

        # Export 3 signed bundles (healthy + all + trend-all) into a bundle tree & verify CLI --verify-bundle + tamper rc=2
        tree_root = tdp / "signed_tree"
        b_healthy_dir = tree_root / "store_healthy"
        b_all_dir = tree_root / "store_all"
        b_trend_dir = tree_root / "store_trend"
        subprocess.run(
            [
                sys.executable,
                str(vscript),
                "--offline-fixture",
                "trend-all",
                "--wave-name",
                "v58-wave11-trend",
                "--export-bundle",
                str(b_trend_dir),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [
                sys.executable,
                str(vscript),
                "--offline-fixture",
                "healthy",
                "--wave-name",
                "v58-wave10-healthy",
                "--export-bundle",
                str(b_healthy_dir),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [
                sys.executable,
                str(vscript),
                "--offline-fixture",
                "all",
                "--wave-name",
                "v58-wave10-all",
                "--export-bundle",
                str(b_all_dir),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        r_vb = subprocess.run(
            [sys.executable, str(vscript), "--verify-bundle", str(b_healthy_dir), "--require-pass"],
            capture_output=True,
            text=True,
            check=True,
        )
        obj_vb = json.loads(r_vb.stdout)
        assert obj_vb["verdict"] == "PASS" and obj_vb["checks_passed"] == 7 and obj_vb["checks_failed"] == 0

        # Flaky transient serial-port retry recovery (--com7-retries 2) + zero retries on real contract FAIL + OOB rc=2
        flaky_state = tdp / "flaky_state.json"
        flaky_state.write_text(json.dumps({"curl_fails": 0, "ps_fails": 0, "calls": 0}), encoding="utf-8")
        fake_hot_flaky = tdp / "fake_hot_flaky.py"
        fake_hot_flaky.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            f"ST = Path({str(flaky_state)!r})\n"
            "HEALTH = '{\"status\":\"ok\",\"provisioned\":true,\"store_provisioned\":true,\"md_v1\":true,\"kbsync\":true,\"rinfo\":\"17106176\"}'\n"
            "INJ = '/redwood/lib/libredwood26_fp.dylib installd com.apple.MobileInstallationHelperService installcoordinationd ; /redwood/lib/libredwood26_store.dylib AppStore appstored accountsd'\n"
            "LOGS = (\n"
            "    'redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\\n'\n"
            "    'redwood_store[appstored]: plaintext IPA rewrite OK (src=Redownload item=6477489729 bytes=182450176 disk=547350528 chunks=14 sinf=1072)\\n'\n"
            "    'StreamingUnzipService: complete com.google.gemini\\n'\n"
            ")\n"
            "d = json.loads(ST.read_text(encoding='utf-8'))\n"
            "d['calls'] += 1\n"
            "argv = sys.argv[1:]\n"
            "sub = argv[2]\n"
            "if sub == 'ps':\n"
            "    if d['ps_fails'] < 1:\n"
            "        d['ps_fails'] += 1\n"
            "        ST.write_text(json.dumps(d), encoding='utf-8')\n"
            "        sys.stderr.write('TimeoutError: Timed out waiting for HOTR reply magic\\n')\n"
            "        raise SystemExit(1)\n"
            "    ST.write_text(json.dumps(d), encoding='utf-8')\n"
            "    print('  210 redwood_anisetted\\n  412 appstored')\n"
            "    raise SystemExit(0)\n"
            "if sub == 'pull':\n"
            "    ST.write_text(json.dumps(d), encoding='utf-8')\n"
            "    raise SystemExit(1)\n"
            "cmd = argv[5]\n"
            "assert cmd.startswith('export PATH=/redwood/bin:/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin:/usr/sbin:/sbin; '), cmd\n"
            "assert not cmd.startswith('env '), 'FORBIDDEN external env wrapper on iOS /var/jb/usr/bin/sh'\n"
            "if '/health' in cmd and d['curl_fails'] < 2:\n"
            "    d['curl_fails'] += 1\n"
            "    ST.write_text(json.dumps(d), encoding='utf-8')\n"
            "    sys.stderr.write('SerialException: could not open port COM7: Access is denied\\n')\n"
            "    raise SystemExit(1)\n"
            "ST.write_text(json.dumps(d), encoding='utf-8')\n"
            "if '/health' in cmd:\n"
            "    print(HEALTH + '\\n[exit=0]')\n"
            "elif 'anisette_url.txt' in cmd:\n"
            "    print('http://127.0.0.1:6969\\n[exit=0]')\n"
            "elif 'storefront.txt' in cmd:\n"
            "    print('143465-19,29\\n[exit=0]')\n"
            "elif 'cat /redwood/etc/inject.conf' in cmd:\n"
            "    print(INJ + '\\n[exit=0]')\n"
            "elif 'Bundle/Application' in cmd:\n"
            "    print('UUID-1/Gemini.app\\n[exit=0]')\n"
            "elif '/private/var/anisetted.log' in cmd:\n"
            "    print('redwood_anisetted: listening 127.0.0.1:6969\\n[exit=0]')\n"
            "elif 'store_console.log' in cmd:\n"
            "    if d.get('inject_fail505'):\n"
            "        print('appstored: AMSErrorDomain Code=505\\n[exit=0]')\n"
            "    else:\n"
            "        print(LOGS + '[exit=0]')\n"
            "else:\n"
            "    print('[exit=0]')\n",
            encoding="utf-8",
        )
        r_flaky = subprocess.run(
            [
                sys.executable,
                str(vscript),
                "--com7",
                "COM7",
                "--hot-py",
                str(fake_hot_flaky),
                "--com7-retries",
                "2",
                "--com7-retry-delay-ms",
                "10",
                "--strict-app",
                "com.google.gemini",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        obj_flaky = json.loads(r_flaky.stdout)
        assert obj_flaky["verdict"] == "PASS" and obj_flaky["com7_retries_used"] == 3
        assert obj_flaky["com7_transport"]["retries_configured"] == 2
        assert obj_flaky["telemetry"]["rewrites"][0]["src"] == "Redownload"

        # Real contract FAIL must NEVER be retried (com7_retries_used == 0)
        flaky_state.write_text(json.dumps({"curl_fails": 2, "ps_fails": 1, "calls": 0, "inject_fail505": True}), encoding="utf-8")
        r_cfail = subprocess.run(
            [
                sys.executable,
                str(vscript),
                "--com7",
                "COM7",
                "--hot-py",
                str(fake_hot_flaky),
                "--com7-retries",
                "2",
                "--com7-retry-delay-ms",
                "10",
            ],
            capture_output=True,
            text=True,
        )
        assert r_cfail.returncode == 1
        obj_cfail = json.loads(r_cfail.stdout)
        assert obj_cfail["verdict"] == "FAIL" and obj_cfail["com7_retries_used"] == 0

        # Out-of-bounds --com7-retries 5 rejected with rc=2 and ZERO subprocess calls
        flaky_state.write_text(json.dumps({"curl_fails": 0, "ps_fails": 0, "calls": 0}), encoding="utf-8")
        r_oob = subprocess.run(
            [sys.executable, str(vscript), "--com7", "COM7", "--hot-py", str(fake_hot_flaky), "--com7-retries", "5"],
            capture_output=True,
            text=True,
        )
        assert r_oob.returncode == 2
        assert json.loads(flaky_state.read_text(encoding="utf-8"))["calls"] == 0

        # 4. fleet_dashboard.py contract normalization & W29 --verify-bundle-tree compatibility check
        fd_py = REPO / "scripts/cam_eval/fleet_dashboard.py"
        if fd_py.is_file():
            sys.path.insert(0, str(fd_py.parent))
            try:
                import fleet_dashboard as fd
            except ImportError:
                fd = None
            if fd is not None:
                n_all = fd.normalize_subsystem_verdict(obj_all, source="verify_store_install_live.py:all")
                n_ser = fd.normalize_subsystem_verdict(obj_ser, source="verify_store_install_live.py:serial-all")
                n_series = fd.normalize_subsystem_verdict(obj_series, source="verify_store_install_live.py:series-all")
                assert n_all is not None and n_all["status"] == "PASS" and n_all["safety_breaches"] == []
                assert n_ser is not None and n_ser["status"] == "PASS" and n_ser["safety_breaches"] == []
                assert n_series is not None and n_series["status"] == "PASS" and n_series["safety_breaches"] == []
                if hasattr(fd, "verify_bundle_tree"):
                    bt_ok = fd.verify_bundle_tree(tree_root, require_pass=True)
                    assert bt_ok["schema"] == "nx789j.fleet.bundle_tree.v1"
                    assert bt_ok["overall_pass"] is True and bt_ok["bundles_pass"] == 3 and bt_ok["checks_failed"] == 0
                    # Tamper 1 byte inside tree -> fleet_dashboard verify_bundle_tree + CLI --verify-bundle both catch it!
                    vp = b_healthy_dir / "store_verdict.json"
                    raw_b = bytearray(vp.read_bytes())
                    raw_b[-2] = ord(" ") if raw_b[-2] != ord(" ") else ord("\n")
                    vp.write_bytes(bytes(raw_b))
                    bt_bad = fd.verify_bundle_tree(tree_root, require_pass=True)
                    assert bt_bad["overall_pass"] is False and bt_bad["bundles_fail"] == 1
                    r_vb_bad = subprocess.run(
                        [sys.executable, str(vscript), "--verify-bundle", str(b_healthy_dir), "--require-pass"],
                        capture_output=True,
                        text=True,
                    )
                    assert r_vb_bad.returncode == 2

        # 5. Wave 17/18 compact boot-summary + PosterBoard/NE26 quiet serial & stdin E2E compatibility
        sys.path.insert(0, str(vscript.parent))
        import verify_store_install_live as vsil  # noqa: E402

        w18_serial_log = (
            "[redwood-poster26] PosterBoard v30 hooks installed (render=2, snapshot=1, role=1, mode=quiet)\n"
            "redwood_ne[nehelper]: armed opt-in NEUserNotification hook (flag=1)\n"
            "redwood_ne[nehelper]: no-passcode compat (MKB=3, LA=com.apple.LocalAuthentication/-1000) -> shouldPromptForLocalAuthentication=NO\n"
            "redwood_store[passd]: loaded (passd_finance_cloud_guard=1 hooks=passd_fin:5,passd_cd:2,passd_ck:1)\n"
            "redwood_store[Preferences]: loaded (aa_anisette_only=1 hooks=aa:5,ak_req:1)\n"
            "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
            "redwood_store[appstored]: loaded (store=1 appstore=0 akd=0 kc=1 sf=143465-19,29 "
            "hooks=pat:1,mescal:9,ssv:4,fp:3,rp:2,ams:15,asd:1,ak_apc:11,ak_req:1,ams_ani:6,ams_kb:5,kc:2,ipa:1)\n"
            "redwood_store[appstored]: plaintext IPA rewrite OK "
            "(src=DownloadDispatch item=6477489729 bytes=182450176 disk=547350528 chunks=14 sinf=1072)\n"
            "StreamingUnzipService: complete com.google.gemini\n"
        )
        res_w18_ser = vsil.verify_store_serial_log(w18_serial_log, mode="wave18-compact-e2e")
        assert res_w18_ser["verdict"] == "PASS" and res_w18_ser["overall_pass"] is True, res_w18_ser
        assert res_w18_ser["zero_pii_ok"] is True and res_w18_ser["checks_failed"] == 0, res_w18_ser
        assert res_w18_ser["checks_passed"] == 6 and res_w18_ser["secret_leaks"] == []
        chk_map = {c["name"]: c["pass"] for c in res_w18_ser["checks"]}
        assert chk_map["serial_appstored_dylib_loaded"] is True
        assert chk_map["serial_path_b_armed"] is True
        assert chk_map["serial_plaintext_ipa_rewrite"] is True
        assert chk_map["serial_zero_secret_leak"] is True
        assert chk_map["serial_zero_fatal_store_mi_errors"] is True
        assert chk_map["serial_zero_store_crashes"] is True

        # Negative E2E: missing loaded line and leaked token in compact log must both fail closed
        res_w18_missing = vsil.verify_store_serial_log(
            w18_serial_log.replace("redwood_store[appstored]: loaded", "redwood_store[appstored]: init"),
            mode="wave18-missing-loaded",
        )
        assert res_w18_missing["verdict"] == "FAIL"
        res_w18_leak = vsil.verify_store_serial_log(
            w18_serial_log + "redwood_store[appstored]: leak mz_at0-123456=AQAAABSecretTokenValue123456\n",
            mode="wave18-secret-leak",
        )
        assert res_w18_leak["verdict"] == "FAIL" and res_w18_leak["zero_pii_ok"] is False

        # Full --stdin snapshot E2E with Wave 17/18 compact store_console.log lines
        w18_bundle = (
            "=== ANISETTED_HEALTH ===\n"
            '{"status":"ok","provisioned":true,"store_provisioned":true,"md_v1":true,"kbsync":true,"rinfo":"17106176"}\n'
            "=== ANISETTE_URL ===\n"
            "http://127.0.0.1:6969\n"
            "=== INJECT_CONF ===\n"
            "/redwood/lib/libredwood26_fp.dylib installd com.apple.MobileInstallationHelperService installcoordinationd ; "
            "/redwood/lib/libredwood26_store.dylib AppStore appstored accountsd ; "
            "/redwood/lib/libredwood26_ne.dylib nehelper\n"
            "=== CONTAINERS ===\n"
            "UUID-1/Gemini.app\n"
            "=== LOGS ===\n"
            + w18_serial_log
        )
        r_w18_in = subprocess.run(
            [sys.executable, str(vscript), "--stdin", "--strict-app", "com.google.gemini"],
            input=w18_bundle,
            capture_output=True,
            text=True,
            check=True,
        )
        obj_w18_in = json.loads(r_w18_in.stdout)
        assert obj_w18_in["verdict"] == "PASS" and obj_w18_in["zero_pii_ok"] is True and obj_w18_in["checks_failed"] == 0

    print("  PASS: verify_store_install_live.py (all + series-all + serial-all + diff-all + bundle-all + Wave 17/18 compact E2E + --com7-retries + --verify-bundle + fleet_dashboard tree) verified")


def gate2f_wave15_hardening_dual_cc_and_tsan() -> None:
    print("[2f/3] Running Wave 15 dual-compiler ASan+strict-UBSan + 8-thread TSan hardening tests (rolling log, HTTP/chunked/DNS, kqueue debounce)...")
    mtxt = STORE_M.read_text(encoding="utf-8")
    s0 = mtxt.index("/* BEGIN RW_V54_AUTH_LOGIC */")
    s1 = mtxt.index("/* END RW_V54_AUTH_LOGIC */", s0) + len("/* END RW_V54_AUTH_LOGIC */")
    store_logic_c = mtxt[s0:s1]

    amtxt = (REPO / "userland/redwood_anisetted.mm").read_text(encoding="utf-8")
    h0 = amtxt.index("/* BEGIN RW_V55_ANISETTE_HTTP_LOGIC */")
    h1 = amtxt.index("/* END RW_V55_ANISETTE_HTTP_LOGIC */", h0) + len("/* END RW_V55_ANISETTE_HTTP_LOGIC */")
    http_logic_c = amtxt[h0:h1]
    w0 = amtxt.index("/* BEGIN RW_V58_FPDEC_WATCH_LOGIC */")
    w1 = amtxt.index("/* END RW_V58_FPDEC_WATCH_LOGIC */", w0) + len("/* END RW_V58_FPDEC_WATCH_LOGIC */")
    watch_logic_c = amtxt[w0:w1]

    common_hdr = (
        "#define _POSIX_C_SOURCE 200809L\n"
        "#define _DEFAULT_SOURCE 1\n"
        "#include <assert.h>\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <limits.h>\n"
        "#include <pthread.h>\n"
        "#include <stdbool.h>\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <sys/stat.h>\n"
        "#include <unistd.h>\n\n"
        + store_logic_c + "\n\n"
        + http_logic_c + "\n\n"
        + watch_logic_c + "\n\n"
    )

    asan_body = r"""
static void roll_append_file(const char *path, const char *line, size_t len) {
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0644);
    assert(fd >= 0);
    struct stat st;
    assert(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0);
    size_t cur = (size_t)st.st_size;
    rw_store_log_action_t act = rw_store_log_plan_write(true, cur, len, RW_STORE_LOG_MAX_BYTES);
    if (act == RW_STORE_LOG_APPEND) {
        assert(lseek(fd, 0, SEEK_END) >= 0);
        assert(write(fd, line, len) == (ssize_t)len);
    } else if (act == RW_STORE_LOG_ROTATE_KEEP_TAIL) {
        size_t keep_cap = (len < RW_STORE_LOG_TAIL_KEEP_BYTES) ? (RW_STORE_LOG_TAIL_KEEP_BYTES - len) : 0u;
        size_t read_sz = (cur <= RW_STORE_LOG_MAX_BYTES) ? cur : RW_STORE_LOG_MAX_BYTES;
        uint8_t *buf = (uint8_t *)malloc(read_sz);
        assert(buf != NULL);
        ssize_t got = pread(fd, buf, read_sz, (off_t)(cur - read_sz));
        assert(got > 0);
        size_t off = rw_store_log_tail_offset(buf, (size_t)got, keep_cap);
        size_t tail_len = (size_t)got - off;
        if (tail_len > 0u) {
            assert(pwrite(fd, buf + off, tail_len, 0) == (ssize_t)tail_len);
        }
        free(buf);
        assert(ftruncate(fd, (off_t)tail_len) == 0);
        assert(lseek(fd, (off_t)tail_len, SEEK_SET) == (off_t)tail_len);
        assert(write(fd, line, len) == (ssize_t)len);
    }
    assert(fstat(fd, &st) == 0 && (size_t)st.st_size <= RW_STORE_LOG_MAX_BYTES);
    close(fd);
}

int main(void) {
    /* 1. store_console.log bounded rolling write planner & tail alignment */
    assert(rw_store_log_plan_write(false, 0u, 10u, 65536u) == RW_STORE_LOG_SKIP);
    assert(rw_store_log_plan_write(true, 0u, 0u, 65536u) == RW_STORE_LOG_SKIP);
    assert(rw_store_log_plan_write(true, 0u, 10u, 0u) == RW_STORE_LOG_SKIP);
    assert(rw_store_log_plan_write(true, 0u, 65537u, 65536u) == RW_STORE_LOG_SKIP);
    assert(rw_store_log_plan_write(true, 0u, 65536u, 65536u) == RW_STORE_LOG_APPEND);
    assert(rw_store_log_plan_write(true, 65500u, 36u, 65536u) == RW_STORE_LOG_APPEND);
    assert(rw_store_log_plan_write(true, 65500u, 37u, 65536u) == RW_STORE_LOG_ROTATE_KEEP_TAIL);
    assert(rw_store_log_plan_write(true, SIZE_MAX, 32u, 65536u) == RW_STORE_LOG_ROTATE_KEEP_TAIL);

    const char *sample = "line1\nline2\nline3\n";
    assert(rw_store_log_tail_offset((const uint8_t *)sample, strlen(sample), 100u) == 0u);
    assert(rw_store_log_tail_offset((const uint8_t *)sample, strlen(sample), 10u) == 12u); /* keeps "line3\n" */
    assert(rw_store_log_tail_offset((const uint8_t *)"no_newline_data", 15u, 5u) == 10u);
    assert(rw_store_log_tail_offset(NULL, 10u, 5u) == 10u);
    assert(rw_fpdec_log_tail_offset((const uint8_t *)sample, strlen(sample), 10u) == 12u);

    /* Real FS 64KB->32KB bounded rolling test: 2000 lines (~160KB total), strictly <= 64KB, retains latest */
    char ldir[] = "/tmp/rw_roll_log_XXXXXX";
    assert(mkdtemp(ldir) != NULL);
    char lpath[256];
    snprintf(lpath, sizeof(lpath), "%s/store_console.log", ldir);
    for (int i = 0; i < 2000; i++) {
        char ln[128];
        int n = snprintf(ln, sizeof(ln), "redwood_store[appstored]: seq=%04d mescal signData:bag 20 -> 168 B\n", i);
        assert(n > 0);
        roll_append_file(lpath, ln, (size_t)n);
    }
    struct stat lst;
    assert(stat(lpath, &lst) == 0 && lst.st_size > 0 && (size_t)lst.st_size <= RW_STORE_LOG_MAX_BYTES);
    {
        char *all = (char *)malloc((size_t)lst.st_size + 1u);
        assert(all != NULL);
        int rfd = open(lpath, O_RDONLY);
        assert(rfd >= 0 && read(rfd, all, (size_t)lst.st_size) == lst.st_size);
        close(rfd);
        all[lst.st_size] = '\0';
        assert(strncmp(all, "redwood_store[appstored]: seq=", 30u) == 0);
        assert(strstr(all, "seq=1999 ") != NULL);
        assert(strstr(all, "seq=0000 ") == NULL);
        free(all);
    }
    unlink(lpath);
    rmdir(ldir);

    /* 2. redwood_anisetted HTTP status line parser */
    long stc = 0;
    assert(rw_ani_parse_http_status_line("HTTP/1.1 200 OK\r\nHost: a", 24u, &stc) && stc == 200);
    assert(rw_ani_parse_http_status_line("HTTP/1.0 503 Service Unavailable", 32u, &stc) && stc == 503);
    assert(rw_ani_parse_http_status_line("HTTP/1.1 404", 12u, &stc) && stc == 404);
    assert(!rw_ani_parse_http_status_line("HTTP/1.1 099 Bad", 16u, &stc));
    assert(!rw_ani_parse_http_status_line("HTTP/1.1 2000 Bad", 17u, &stc));
    assert(!rw_ani_parse_http_status_line("HTTP/2.0 200 OK", 15u, &stc));
    assert(!rw_ani_parse_http_status_line("HTTP/1.1 20a OK", 15u, &stc));
    assert(!rw_ani_parse_http_status_line("SHORT", 5u, &stc));
    assert(!rw_ani_parse_http_status_line(NULL, 12u, &stc));

    /* 3. Chunked decoder bounds & overflow safety */
    uint8_t out[64];
    size_t out_len = 0u;
    const char *c_ok = "5;ext=1\r\nHello\r\n6\r\n World\r\n0\r\n\r\n";
    assert(rw_ani_decode_chunked_bounds((const uint8_t *)c_ok, strlen(c_ok), out, sizeof(out), &out_len));
    assert(out_len == 11u && memcmp(out, "Hello World", 11u) == 0);
    const char *c_empty = "0\r\n\r\n";
    assert(rw_ani_decode_chunked_bounds((const uint8_t *)c_empty, strlen(c_empty), out, sizeof(out), &out_len) && out_len == 0u);
    const char *c_ovf = "ffffffffffffffff\r\nA\r\n0\r\n\r\n";
    assert(!rw_ani_decode_chunked_bounds((const uint8_t *)c_ovf, strlen(c_ovf), out, sizeof(out), &out_len));
    const char *c_trunc = "5\r\nHel";
    assert(!rw_ani_decode_chunked_bounds((const uint8_t *)c_trunc, strlen(c_trunc), out, sizeof(out), &out_len));
    const char *c_badcrlf = "2\r\nABXX0\r\n\r\n";
    assert(!rw_ani_decode_chunked_bounds((const uint8_t *)c_badcrlf, strlen(c_badcrlf), out, sizeof(out), &out_len));
    const char *c_nohex = "XYZ\r\n";
    assert(!rw_ani_decode_chunked_bounds((const uint8_t *)c_nohex, strlen(c_nohex), out, sizeof(out), &out_len));
    assert(!rw_ani_decode_chunked_bounds((const uint8_t *)c_ok, strlen(c_ok), out, 4u, &out_len));

    /* 4. DNS name skipper bounds & compression pointer checks */
    const uint8_t dns_ok[] = { 3, 'g', 's', 'a', 5, 'a', 'p', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
    size_t nxt = 0u;
    assert(rw_ani_skip_dns_name(dns_ok, sizeof(dns_ok), 0u, &nxt) && nxt == sizeof(dns_ok));
    const uint8_t dns_ptr[] = { 3, 'g', 's', 'a', 0xc0, 0x0c };
    assert(rw_ani_skip_dns_name(dns_ptr, sizeof(dns_ptr), 0u, &nxt) && nxt == sizeof(dns_ptr));
    const uint8_t dns_trunc_ptr[] = { 0xc0 };
    assert(!rw_ani_skip_dns_name(dns_trunc_ptr, sizeof(dns_trunc_ptr), 0u, &nxt));
    const uint8_t dns_bad_tag[] = { 0x40, 0x00 };
    assert(!rw_ani_skip_dns_name(dns_bad_tag, sizeof(dns_bad_tag), 0u, &nxt));
    const uint8_t dns_oob[] = { 10, 'a', 'b', 'c' };
    assert(!rw_ani_skip_dns_name(dns_oob, sizeof(dns_oob), 0u, &nxt));

    /* 5. FairPlay kqueue dual-window debounce + anti-starvation + cooldown + overflow immunity */
    {
        /* 4b. v7 POSIX loopback URL parser, HTTP/1.1 response parser, retry/backoff & no-orig-fallback */
        uint16_t lport = 0u;
        char lpath[128];
        assert(rw_anisette_parse_loopback_url("http://127.0.0.1:6969", &lport, lpath, sizeof(lpath)) && lport == 6969u && strcmp(lpath, "/") == 0);
        assert(rw_anisette_parse_loopback_url("HTTP://LocalHost:6969/store?x=1", &lport, lpath, sizeof(lpath)) && lport == 6969u && strcmp(lpath, "/store?x=1") == 0);
        assert(!rw_anisette_parse_loopback_url("https://127.0.0.1:6969/", &lport, lpath, sizeof(lpath)));
        assert(!rw_anisette_parse_loopback_url("http://192.168.1.2:6969/", &lport, lpath, sizeof(lpath)));
        assert(!rw_anisette_parse_loopback_url("http://127.0.0.1:0/", &lport, lpath, sizeof(lpath)));
        assert(!rw_anisette_parse_loopback_url("http://127.0.0.1:65536/", &lport, lpath, sizeof(lpath)));
        assert(!rw_anisette_parse_loopback_url("http://127.0.0.1:6969/a\r\nX: y", &lport, lpath, sizeof(lpath)));
        assert(!rw_anisette_parse_loopback_url("http://127.0.0.1:6969/a b", &lport, lpath, sizeof(lpath)));
        assert(!rw_anisette_parse_loopback_url("http://127.0.0.1:6969/foo", &lport, lpath, 3u));

        long rcode = 0L;
        size_t boff = 0u, blen = 0u;
        const char *r_ok = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}";
        assert(rw_http1_parse_response((const uint8_t *)r_ok, strlen(r_ok), &rcode, &boff, &blen));
        assert(rcode == 200L && blen == 15u && memcmp(r_ok + boff, "{\"status\":\"ok\"}", 15u) == 0);
        const char *r_eof = "HTTP/1.0 503 Service Unavailable\r\nConnection: close\r\n\r\n{}";
        assert(rw_http1_parse_response((const uint8_t *)r_eof, strlen(r_eof), &rcode, &boff, &blen));
        assert(rcode == 503L && blen == 2u && memcmp(r_eof + boff, "{}", 2u) == 0);
        const char *r_trunc = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort";
        assert(!rw_http1_parse_response((const uint8_t *)r_trunc, strlen(r_trunc), &rcode, &boff, &blen));
        const char *r_te = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert(!rw_http1_parse_response((const uint8_t *)r_te, strlen(r_te), &rcode, &boff, &blen));
        const char *r_bad = "HTTP/2.0 200 OK\r\n\r\n{}";
        assert(!rw_http1_parse_response((const uint8_t *)r_bad, strlen(r_bad), &rcode, &boff, &blen));

        assert(rw_anisette_should_retry_connect_ex(true, 0L, 0, false));
        assert(rw_anisette_should_retry_connect_ex(true, 0L, 24, false));
        assert(!rw_anisette_should_retry_connect_ex(true, 0L, 25, false));
        assert(rw_anisette_should_retry_connect_ex(true, 0L, 2, true));
        assert(!rw_anisette_should_retry_connect_ex(true, 0L, 3, true));
        assert(!rw_anisette_should_retry_connect_ex(true, 503L, 0, false));
        assert(!rw_anisette_should_retry_connect_ex(false, 0L, 0, false));

        int64_t b0 = 0, b1 = 0;
        rw_anisette_backoff_bounds(true, &b0, &b1);
        assert(b0 == 500LL && b1 == 2000LL);
        rw_anisette_backoff_bounds(false, &b0, &b1);
        assert(b0 == 2000LL && b1 == 16000LL);

        assert(!rw_anisette_should_fallback_to_orig(true));
        assert(rw_anisette_should_fallback_to_orig(false));

        assert(rw_anisette_fallback_cache_usable(1000LL, 25999LL, 25000LL));
        assert(!rw_anisette_fallback_cache_usable(1000LL, 26000LL, 25000LL));
        assert(!rw_anisette_fallback_cache_usable(0LL, 5000LL, 25000LL));
        assert(!rw_anisette_fallback_cache_usable(5000LL, 4000LL, 25000LL));
    }

    rw_fpdec_debounce_t deb;
    rw_fpdec_debounce_init(&deb);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 1000LL) == -1LL);
    rw_fpdec_debounce_on_event(&deb, 1000LL);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 1000LL) == 1500LL);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 2000LL) == 500LL);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 2500LL) == 0LL);
    /* Continuous burst: anti-starvation cap triggers at first_event_ms + 10000 = 11000 */
    for (int64_t t = 1500LL; t <= 10500LL; t += 500LL) {
        rw_fpdec_debounce_on_event(&deb, t);
    }
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 10500LL) == 500LL);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 11000LL) == 0LL);
    /* Post-scan cooldown enforces 3000ms spacing */
    rw_fpdec_debounce_on_scan_done(&deb, 11000LL);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 11000LL) == -1LL);
    rw_fpdec_debounce_on_event(&deb, 11100LL);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 11100LL) == 2900LL);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 13999LL) == 1LL);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 14000LL) == 0LL);
    /* Clock rollback & INT64_MAX boundary safety (zero signed overflow) */
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, 500LL) == 0LL);
    rw_fpdec_debounce_init(&deb);
    rw_fpdec_debounce_on_event(&deb, INT64_MAX - 10LL);
    assert(rw_fpdec_debounce_next_timeout_ms(&deb, INT64_MAX) == 1490LL);

    /* 6. Wave 16 monotonic exponential backoff & main-thread timeout cap */
    rw_backoff_state_t cb = { 0u, 0LL };
    assert(!rw_backoff_is_open(&cb, 1000LL));
    assert(rw_backoff_record_failure(&cb, 1000LL, 2000LL, 16000LL) == 2000LL);
    assert(rw_backoff_is_open(&cb, 2999LL));
    assert(!rw_backoff_is_open(&cb, 3000LL));
    assert(rw_backoff_record_failure(&cb, 3000LL, 2000LL, 16000LL) == 4000LL);
    assert(rw_backoff_record_failure(&cb, 7000LL, 2000LL, 16000LL) == 8000LL);
    assert(rw_backoff_record_failure(&cb, 15000LL, 2000LL, 16000LL) == 16000LL);
    assert(rw_backoff_record_failure(&cb, 31000LL, 2000LL, 16000LL) == 16000LL);
    /* INT64_MAX overflow immunity */
    assert(rw_backoff_record_failure(&cb, INT64_MAX - 10LL, 15000LL, 120000LL) == 120000LL);
    assert(cb.until_ms == INT64_MAX);
    rw_backoff_record_success(&cb);
    assert(cb.fail_streak == 0u && !rw_backoff_is_open(&cb, 0LL));
    assert(rw_backoff_record_failure(NULL, 1000LL, 2000LL, 16000LL) == 0LL);
    assert(rw_backoff_record_failure(&cb, 1000LL, 0LL, 16000LL) == 0LL);

    assert(rw_sync_effective_timeout_sec(18LL, false) == 18LL);
    assert(rw_sync_effective_timeout_sec(18LL, true) == 3LL);
    assert(rw_sync_effective_timeout_sec(2LL, true) == 2LL);
    assert(rw_sync_effective_timeout_sec(120LL, false) == 60LL);
    assert(rw_sync_effective_timeout_sec(0LL, false) == 0LL);
    assert(rw_sync_effective_timeout_sec(-5LL, true) == 0LL);

    rw_ani_backoff_t ab;
    rw_ani_backoff_init(&ab);
    assert(!rw_ani_backoff_is_open(&ab, 500LL));
    assert(rw_ani_backoff_on_failure(&ab, 500LL, 2000LL, 30000LL) == 2000LL);
    assert(rw_ani_backoff_is_open(&ab, 2499LL) && !rw_ani_backoff_is_open(&ab, 2500LL));
    assert(rw_ani_backoff_on_failure(&ab, 2500LL, 2000LL, 30000LL) == 4000LL);
    assert(rw_ani_backoff_on_failure(&ab, 6500LL, 2000LL, 30000LL) == 8000LL);
    assert(rw_ani_backoff_on_failure(&ab, 14500LL, 2000LL, 30000LL) == 16000LL);
    assert(rw_ani_backoff_on_failure(&ab, 30500LL, 2000LL, 30000LL) == 30000LL);
    assert(rw_ani_backoff_on_failure(&ab, INT64_MAX - 5LL, 2000LL, 30000LL) == 30000LL);
    assert(ab.until_ms == INT64_MAX);
    rw_ani_backoff_on_success(&ab);
    assert(!rw_ani_backoff_is_open(&ab, 0LL) && ab.fail_streak == 0u);

    /* 7. Wave 17 startup console coalescer, verbosity & add_image replay/MH_BUNDLE gate */
    assert(!rw_store_verbose_enabled(NULL));
    assert(!rw_store_verbose_enabled(""));
    assert(!rw_store_verbose_enabled("0"));
    assert(!rw_store_verbose_enabled("off"));
    assert(rw_store_verbose_enabled("1"));
    assert(rw_store_verbose_enabled("true"));
    assert(rw_store_verbose_enabled("YES"));
    assert(!rw_store_should_emit_routine_console(false, false));
    assert(rw_store_should_emit_routine_console(true, false));
    assert(rw_store_should_emit_routine_console(false, true));
    assert(rw_store_should_emit_routine_console(true, true));

    /* Suppress 100% of synchronous constructor replay callbacks */
    assert(rw_store_add_image_decide(true, false, false, false, RW_STORE_MH_BUNDLE, true, "AppleMediaServices") == RW_STORE_IMG_ACT_NONE);
    assert(rw_store_add_image_decide(true, true, false, false, 6u, true, "PassKitCore") == RW_STORE_IMG_ACT_NONE);
    /* Post-register: VFX probed ONLY on MH_BUNDLE when not hooked and not passd/Preferences */
    assert(rw_store_add_image_decide(false, false, false, false, RW_STORE_MH_BUNDLE, false, NULL) == RW_STORE_IMG_ACT_PROBE_VFX);
    assert(rw_store_add_image_decide(false, false, false, true, RW_STORE_MH_BUNDLE, false, NULL) == RW_STORE_IMG_ACT_NONE);
    assert(rw_store_add_image_decide(false, true, false, false, RW_STORE_MH_BUNDLE, false, NULL) == RW_STORE_IMG_ACT_NONE);
    assert(rw_store_add_image_decide(false, false, true, false, RW_STORE_MH_BUNDLE, false, NULL) == RW_STORE_IMG_ACT_NONE);
    assert(rw_store_add_image_decide(false, false, false, false, 6u /* MH_DYLIB */, true, "UIKitCore") == RW_STORE_IMG_ACT_NONE);
    assert(rw_store_add_image_decide(false, false, false, false, 6u /* MH_DYLIB */, true, "AppleMediaServices") == RW_STORE_IMG_ACT_REHOOK);
    assert(rw_store_add_image_decide(false, true, false, false, 6u /* MH_DYLIB */, true, "FinanceKit") == RW_STORE_IMG_ACT_REHOOK);
    assert(rw_store_add_image_decide(false, true, false, false, 6u /* MH_DYLIB */, true, "PassKitCore") == RW_STORE_IMG_ACT_NONE);
    assert(rw_store_add_image_decide(false, false, true, false, 6u /* MH_DYLIB */, true, "AppleAccount") == RW_STORE_IMG_ACT_REHOOK);
    assert(rw_store_add_image_decide(false, false, false, false, RW_STORE_MH_BUNDLE, true, "AppleMediaServices") ==
           (RW_STORE_IMG_ACT_PROBE_VFX | RW_STORE_IMG_ACT_REHOOK));

    rw_store_boot_summary_t bsum;
    char sbuf[128];
    rw_store_boot_summary_init(&bsum);
    assert(rw_store_boot_summary_format(&bsum, sbuf, sizeof(sbuf)) == 4u && strcmp(sbuf, "none") == 0);
    rw_store_boot_summary_record(&bsum, RW_GRP_PAT, 1);
    rw_store_boot_summary_record(&bsum, RW_GRP_MESCAL, 9);
    rw_store_boot_summary_record(&bsum, RW_GRP_AMS, 15);
    rw_store_boot_summary_record(&bsum, RW_GRP_IPA, 1);
    rw_store_boot_summary_record(&bsum, RW_GRP_COUNT, 5); /* out-of-range ignored */
    rw_store_boot_summary_record(&bsum, RW_GRP_PAT, -3);  /* negative ignored */
    assert(bsum.total_hooks == 26u);
    assert(rw_store_boot_summary_format(&bsum, sbuf, sizeof(sbuf)) > 0u);
    assert(strcmp(sbuf, "pat:1,mescal:9,ams:15,ipa:1") == 0);
    /* Tiny buffer truncation safety */
    char tiny[10];
    size_t tn = rw_store_boot_summary_format(&bsum, tiny, sizeof(tiny));
    assert(tn < sizeof(tiny) && tiny[tn] == '\0' && strcmp(tiny, "pat:1") == 0);
    assert(rw_store_boot_summary_format(&bsum, tiny, 0u) == 0u);

    /* FairPlay Route 3 SINF propagation helpers */
    assert(!rw_dd_sinf_size_valid(0u));
    assert(!rw_dd_sinf_size_valid(RW_DD_SINF_MIN_BYTES - 1u));
    assert(rw_dd_sinf_size_valid(RW_DD_SINF_MIN_BYTES));
    assert(rw_dd_sinf_size_valid(1072u));
    assert(rw_dd_sinf_size_valid(RW_DD_SINF_MAX_BYTES));
    assert(!rw_dd_sinf_size_valid(RW_DD_SINF_MAX_BYTES + 1u));

    char spath[128];
    assert(rw_dd_sinf_format_path(RW_DD_SINF_DIR_PRIMARY, 899247664ULL, spath, sizeof(spath)));
    assert(strcmp(spath, "/private/var/tmp/rw_sinf_899247664.bin") == 0);
    assert(rw_dd_sinf_format_path("/private/var/tmp///", 6477489729ULL, spath, sizeof(spath)));
    assert(strcmp(spath, "/private/var/tmp/rw_sinf_6477489729.bin") == 0);
    assert(!rw_dd_sinf_format_path(RW_DD_SINF_DIR_PRIMARY, 0ULL, spath, sizeof(spath)));
    assert(!rw_dd_sinf_format_path("relative/dir", 899247664ULL, spath, sizeof(spath)));
    assert(!rw_dd_sinf_format_path(RW_DD_SINF_DIR_PRIMARY, 899247664ULL, spath, 16u));

    assert(rw_dd_sinf_file_fresh(1000LL, 1000LL, RW_DD_SINF_FILE_MAX_AGE_SEC));
    assert(rw_dd_sinf_file_fresh(1000LL, 4600LL, RW_DD_SINF_FILE_MAX_AGE_SEC));
    assert(!rw_dd_sinf_file_fresh(1000LL, 4601LL, RW_DD_SINF_FILE_MAX_AGE_SEC));
    assert(rw_dd_sinf_file_fresh(1100LL, 1000LL, RW_DD_SINF_FILE_MAX_AGE_SEC));
    assert(!rw_dd_sinf_file_fresh(5000LL, 1000LL, RW_DD_SINF_FILE_MAX_AGE_SEC));
    assert(rw_dd_sinf_file_fresh(0LL, 1000LL, RW_DD_SINF_FILE_MAX_AGE_SEC));

    puts("WAVE15_STORE_ANI_ASAN_PASS");
    return 0;
}
"""

    tsan_body = r"""
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_prov_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_tsan_cb = { 0u, 0LL };
static rw_ani_backoff_t g_tsan_ab = { 0u, 0LL };
static rw_store_boot_summary_t g_tsan_bsum;
static rw_prov_slot_meta_t g_slots[RW_ANI_MAX_PROV_SESSIONS];
static uint32_t g_sid_ctr = 1u;
static char g_tsan_log[256];

static void *tsan_worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    rw_fpdec_debounce_t deb;
    rw_fpdec_debounce_init(&deb);
    for (int i = 0; i < 160; i++) {
        /* 1. Concurrent rolling store_console.log writes */
        char ln[96];
        int n = snprintf(ln, sizeof(ln), "redwood_store[appstored]: tid=%d iter=%03d mescal OK\n", tid, i);
        assert(n > 0);
        pthread_mutex_lock(&g_log_mu);
        int fd = open(g_tsan_log, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0644);
        assert(fd >= 0);
        struct stat st;
        assert(fstat(fd, &st) == 0 && S_ISREG(st.st_mode));
        size_t cur = (size_t)st.st_size;
        rw_store_log_action_t act = rw_store_log_plan_write(true, cur, (size_t)n, RW_STORE_LOG_MAX_BYTES);
        if (act == RW_STORE_LOG_APPEND) {
            assert(lseek(fd, 0, SEEK_END) >= 0);
            assert(write(fd, ln, (size_t)n) == (ssize_t)n);
        } else if (act == RW_STORE_LOG_ROTATE_KEEP_TAIL) {
            size_t keep_cap = RW_STORE_LOG_TAIL_KEEP_BYTES - (size_t)n;
            uint8_t *buf = (uint8_t *)malloc(cur);
            assert(buf != NULL);
            ssize_t got = pread(fd, buf, cur, 0);
            assert(got > 0);
            size_t off = rw_store_log_tail_offset(buf, (size_t)got, keep_cap);
            size_t tlen = (size_t)got - off;
            if (tlen > 0u) assert(pwrite(fd, buf + off, tlen, 0) == (ssize_t)tlen);
            free(buf);
            assert(ftruncate(fd, (off_t)tlen) == 0);
            assert(lseek(fd, (off_t)tlen, SEEK_SET) == (off_t)tlen);
            assert(write(fd, ln, (size_t)n) == (ssize_t)n);
        }
        assert(fstat(fd, &st) == 0 && (size_t)st.st_size <= RW_STORE_LOG_MAX_BYTES);
        close(fd);
        pthread_mutex_unlock(&g_log_mu);

        /* 2. Concurrent provisioning session slot churn */
        int64_t now = 1000LL + (int64_t)(i * 2);
        pthread_mutex_lock(&g_prov_mu);
        (void)rw_prov_sweep_expired(g_slots, RW_ANI_MAX_PROV_SESSIONS, now);
        size_t slot = rw_prov_pick_slot(g_slots, RW_ANI_MAX_PROV_SESSIONS, now);
        uint32_t sid = rw_prov_next_sid(&g_sid_ctr);
        uint64_t dsid = 50000ULL + (uint64_t)(tid * 1000 + i);
        g_slots[slot].session_id = sid;
        g_slots[slot].dsid = dsid;
        g_slots[slot].created_at = now;
        g_slots[slot].is_store_amd = false;
        g_slots[slot].active = true;
        int found = rw_prov_find_slot(g_slots, RW_ANI_MAX_PROV_SESSIONS, sid, dsid, false, now);
        assert(found == (int)slot);
        pthread_mutex_unlock(&g_prov_mu);

        /* 3. Per-thread debounce & chunked/DNS parsing */
        rw_fpdec_debounce_on_event(&deb, now * 1000LL);
        (void)rw_fpdec_debounce_next_timeout_ms(&deb, now * 1000LL + 100LL);
        uint8_t dec[32];
        size_t dlen = 0u;
        const char *chk = "4\r\ntest\r\n0\r\n\r\n";
        assert(rw_ani_decode_chunked_bounds((const uint8_t *)chk, strlen(chk), dec, sizeof(dec), &dlen) && dlen == 4u);
        /* 4. Concurrent circuit-breaker & anisetted backoff state transitions */
        pthread_mutex_lock(&g_cb_mu);
        int64_t tms = now * 1000LL + (int64_t)(tid * 37);
        if ((i + tid) % 5 == 0) {
            rw_backoff_record_success(&g_tsan_cb);
            rw_ani_backoff_on_success(&g_tsan_ab);
        } else if (!rw_backoff_is_open(&g_tsan_cb, tms)) {
            (void)rw_backoff_record_failure(&g_tsan_cb, tms, 2000LL, 16000LL);
            (void)rw_ani_backoff_on_failure(&g_tsan_ab, tms, 2000LL, 30000LL);
        }
        (void)rw_ani_backoff_is_open(&g_tsan_ab, tms + 100LL);
        rw_store_boot_summary_record(&g_tsan_bsum, (rw_store_hook_group_t)((i + tid) % RW_GRP_COUNT), 1);
        char fbuf[96];
        (void)rw_store_boot_summary_format(&g_tsan_bsum, fbuf, sizeof(fbuf));
        pthread_mutex_unlock(&g_cb_mu);
    }
    return NULL;
}

int main(void) {
    char dir[] = "/tmp/rw_store_tsan_XXXXXX";
    assert(mkdtemp(dir) != NULL);
    snprintf(g_tsan_log, sizeof(g_tsan_log), "%s/store_console.log", dir);
    memset(g_slots, 0, sizeof(g_slots));
    rw_store_boot_summary_init(&g_tsan_bsum);

    pthread_t th[8];
    for (int i = 0; i < 8; i++) {
        assert(pthread_create(&th[i], NULL, tsan_worker, (void *)(intptr_t)i) == 0);
    }
    for (int i = 0; i < 8; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    struct stat st;
    assert(stat(g_tsan_log, &st) == 0 && st.st_size > 0 && (size_t)st.st_size <= RW_STORE_LOG_MAX_BYTES);
    unlink(g_tsan_log);
    rmdir(dir);
    puts("WAVE15_STORE_ANI_TSAN_PASS");
    return 0;
}
"""

    for cc in pick_ccs():
        with tempfile.TemporaryDirectory() as td:
            src_a = Path(td) / "t_w15_asan.c"
            exe_a = Path(td) / "t_w15_asan"
            src_a.write_text(common_hdr + asan_body, encoding="utf-8")
            flags_a = ["-O1", "-g", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror"]
            if os.name != "nt":
                flags_a += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
            subprocess.run([cc, *flags_a, str(src_a), "-o", str(exe_a)], check=True)
            ra = subprocess.run([str(exe_a)], capture_output=True, text=True, check=True)
            assert "WAVE15_STORE_ANI_ASAN_PASS" in ra.stdout

            if os.name != "nt":
                src_t = Path(td) / "t_w15_tsan.c"
                exe_t = Path(td) / "t_w15_tsan"
                src_t.write_text(common_hdr + tsan_body, encoding="utf-8")
                flags_t = [
                    "-O1", "-g", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror",
                    "-pthread", "-fsanitize=thread", "-fno-omit-frame-pointer",
                ]
                subprocess.run([cc, *flags_t, str(src_t), "-o", str(exe_t)], check=True)
                tsan_cmd = ["setarch", platform.machine(), "-R", str(exe_t)] if shutil.which("setarch") else [str(exe_t)]
                rt = subprocess.run(tsan_cmd, capture_output=True, text=True)
                assert rt.returncode == 0, f"t_w15_tsan ({cc}) failed ({rt.returncode}):\n{rt.stdout}\n{rt.stderr}"
                assert "WAVE15_STORE_ANI_TSAN_PASS" in rt.stdout
        print(f"  PASS: Wave 15 ASan+strict-UBSan + 8-thread TSan ({Path(cc).name}) verified")


def gate3_pack_ast_check() -> None:
    print("[3/3] Checking pack_t155_full_platform.py AST & patch_akd_plist sanitizer...")
    import ast
    import plistlib
    import sys
    ast.parse(PACK_PY.read_text(encoding="utf-8"), filename=str(PACK_PY))
    sys.path.insert(0, str(REPO / "scripts/pack"))
    import sysopt_rootfs_patch as srp
    sample = plistlib.dumps({
        "Label": "com.apple.akd",
        "UserName": "mobile",
        "EnablePressuredExit": True,
        "ProgramArguments": ["/System/Library/PrivateFrameworks/AuthKit.framework/akd"],
        "LaunchEvents": {"com.apple.notifyd.matching": {"x": {}}, "com.apple.xpc.activity": {"y": {}}},
        "MachServices": {
            "com.apple.ak.auth.xpc": True,
            "com.apple.ak.anisette.xpc": True,
            "com.apple.ak.signinwithapple.xpc": True,
        },
    })
    out_b, rep = srp.patch_akd_plist(sample)
    out_d = plistlib.loads(out_b)
    assert out_d["RunAtLoad"] is False and out_d["EnablePressuredExit"] is True
    assert "LaunchEvents" not in out_d and "KeepAlive" not in out_d
    assert rep["mach_services_kept"] == 3 and "com.apple.ak.anisette.xpc" in rep["kept_services"]
    hm_b, hm_rep = srp.patch_homed_plist(plistlib.dumps({
        "Label": "com.apple.homed",
        "PublishesEvents": {"com.apple.HMModernMessaging.launch": {"RequireTrusted": True}},
        "MachServices": {"com.apple.homed.xpc": True, "com.apple.aps.homekit": True, "com.apple.homed.aps": True},
    }))
    hm_d = plistlib.loads(hm_b)
    assert hm_d["EnablePressuredExit"] is True and hm_rep["enable_pressured_exit"] is True
    assert "com.apple.homed.xpc" in hm_d["MachServices"]
    assert "com.apple.aps.homekit" not in hm_d["MachServices"]
    assert "com.apple.homed.aps" not in hm_d["MachServices"]
    assert "PublishesEvents" not in hm_d
    assert len(srp.NONCORE_APS_PRUNE_FILES) == 16
    fin_b, fin_rep = srp.patch_strip_noncore_aps_plist(plistlib.dumps({
        "Label": "com.apple.financed",
        "MachServices": {"com.apple.aps.financed": True, "com.apple.financed.service.store": True},
    }))
    fin_d = plistlib.loads(fin_b)
    assert fin_d["RunAtLoad"] is False and fin_d["EnablePressuredExit"] is True
    assert list(fin_d["MachServices"].keys()) == ["com.apple.financed.service.store"]
    assert fin_rep["removed_aps"] == ["com.apple.aps.financed"]
    assert "com.apple.MapKit.SnapshotService" in srp.JETSAM_SYSTEM_XPCSERVICE_UPDATES
    assert "com.apple.AMPIDService" in srp.JETSAM_SYSTEM_XPCSERVICE_UPDATES
    assert "com.apple.widgetkit-extension" in srp.JETSAM_EXTENSION_UPDATES
    assert "com.apple.akd" in srp.JETSAM_DAEMON_UPDATES
    assert "com.apple.mediaplaybackd" in srp.JETSAM_DAEMON_UPDATES
    assert "com.apple.cloudd" in srp.JETSAM_DAEMON_UPDATES
    assert "com.apple.bird" in srp.JETSAM_DAEMON_UPDATES
    assert "com.apple.SecureBackupDaemon" in srp.JETSAM_DAEMON_UPDATES
    assert "com.apple.protectedcloudstorage.protectedcloudkeysyncing" in srp.JETSAM_DAEMON_UPDATES
    assert "com.apple.ckdiscretionaryd" in srp.JETSAM_DAEMON_UPDATES
    assert "com.redwood.anisetted" in srp.JETSAM_DAEMON_UPDATES
    assert srp.JETSAM_DAEMON_UPDATES["com.redwood.anisetted"]["EnablePressuredExit"] is False
    assert srp.JETSAM_DAEMON_UPDATES["com.redwood.anisetted"]["JetsamPriority"] == 100
    assert "com.redwood.nacd" in srp.JETSAM_DAEMON_UPDATES
    assert srp.JETSAM_DAEMON_UPDATES["com.redwood.nacd"]["ActiveSoftMemoryLimit"] == 192
    assert srp.JETSAM_DAEMON_UPDATES["com.redwood.nacd"]["InactiveHardMemoryLimit"] == 128
    assert srp.JETSAM_DAEMON_UPDATES["com.redwood.nacd"]["EnablePressuredExit"] is False
    assert srp.JETSAM_DAEMON_UPDATES["com.apple.identityservicesd"]["ActiveSoftMemoryLimit"] == 96
    assert srp.JETSAM_DAEMON_UPDATES["com.apple.identityservicesd"]["InactiveHardMemoryLimit"] == 72
    assert srp.JETSAM_DAEMON_UPDATES["com.apple.imagent"]["ActiveSoftMemoryLimit"] == 80
    assert srp.JETSAM_DAEMON_UPDATES["com.apple.imagent"]["InactiveHardMemoryLimit"] == 64
    assert srp.JETSAM_DAEMON_UPDATES["com.apple.imcore.imtransferagent"]["ActiveSoftMemoryLimit"] == 64
    assert srp.JETSAM_DAEMON_UPDATES["com.apple.imcore.imtransferagent"]["InactiveHardMemoryLimit"] == 48
    assert "com.redwood.clashmgr" in srp.JETSAM_DAEMON_UPDATES
    sbd_raw = plistlib.dumps({
        "Label": "com.apple.SecureBackupDaemon",
        "EnablePressuredExit": True,
        "EnableTransactions": True,
        "POSIXSpawnType": "Adaptive",
        "ProgramArguments": ["/System/Library/PrivateFrameworks/CloudServices.framework/Helpers/com.apple.sbd"],
        "LaunchEvents": {"com.apple.notifyd.matching": {"com.apple.security.itembackup": {"Notification": "com.apple.security.itembackup"}}},
        "MachServices": {
            "com.apple.SecureBackupDaemon": True,
            "com.apple.SecureBackupDaemon.concurrent": True,
        },
    })
    sbd_b, sbd_rep = srp.patch_icloud_tier1_daemon_plist(sbd_raw)
    sbd_d = plistlib.loads(sbd_b)
    assert sbd_d["Disabled"] is False and sbd_d["RunAtLoad"] is False and sbd_d["ThrottleInterval"] == 60
    assert "LaunchEvents" not in sbd_d
    assert sorted(sbd_rep["kept_services"]) == ["com.apple.SecureBackupDaemon", "com.apple.SecureBackupDaemon.concurrent"]
    ckd_raw = plistlib.dumps({
        "Label": "com.apple.ckdiscretionaryd",
        "EnablePressuredExit": True,
        "ProgramArguments": ["/System/Library/PrivateFrameworks/CloudKitDaemon.framework/Support/ckdiscretionaryd"],
        "MachServices": {"com.apple.ckdiscretionaryd": True},
        "UserName": "mobile",
    })
    ckd_b, ckd_rep = srp.patch_icloud_tier1_daemon_plist(ckd_raw)
    ckd_d = plistlib.loads(ckd_b)
    assert ckd_d["Disabled"] is False and ckd_d["RunAtLoad"] is False and ckd_rep["kept_services"] == ["com.apple.ckdiscretionaryd"]
    # Verify inject.conf store_entry upgrade keeps single store dylib, includes Preferences + passd, and stays < 4000 B
    old_store_v1 = (
        "/redwood/lib/libredwood26_store.dylib Weather WeatherWidget weatherd "
        "AppStore appstored amsaccountsd amsengagementd storekitd itunesstored jetpackassetd accountsd appleaccountd akd mobileactivationd Maps"
    )
    old_store_v2 = old_store_v1 + " Preferences"
    new_store = old_store_v2 + " passd"
    base_ic = (
        "/redwood/lib/libredwood26_t112.dylib SpringBoard ; "
        "/redwood/lib/libredwood26_settings.dylib Preferences Passwords ; "
        "/redwood/lib/libredwood26_fp.dylib fileproviderd LocalStorageFileProvider runningboardd SharingUIService SharingViewService QuickLookUIExtension Preview VoiceMemos ; "
        "/redwood/lib/libredwood26_bb.dylib CommCenter abm-helper ; "
        "/redwood/lib/libredwood26_audiomxd.dylib audiomxd ; "
        + old_store_v1
        + " ; /redwood/lib/libredwood26_bio.dylib AppStore Passwords Preferences appstored amsaccountsd amsengagementd storekitd itunesstored ; "
        "/redwood/lib/libredwood26_ne.dylib nehelper"
    )
    upgraded = base_ic.replace(old_store_v1, new_store, 1)
    assert upgraded.count("/redwood/lib/libredwood26_store.dylib") == 1
    assert new_store in upgraded and len(upgraded) < 4000
    upgraded_from_v2 = base_ic.replace(old_store_v1, old_store_v2, 1).replace(old_store_v2, new_store, 1)
    assert upgraded_from_v2 == upgraded

    # v58 (#883): Verify sanitize_passd_plist strips all 20 non-payment services & background wakeups
    import pack_t155_full_platform as pfp
    stock_passd_sample = plistlib.dumps({
        "Label": "com.apple.passd",
        "UserName": "mobile",
        "EnableTransactions": True,
        "POSIXSpawnType": "Adaptive",
        "ProgramArguments": ["/System/Library/PrivateFrameworks/PassKitCore.framework/passd"],
        "PublishesEvents": ["com.apple.passd.matching"],
        "LaunchEvents": {
            "com.apple.notifyd.matching": {
                "com.apple.mobile.keybagd.first_unlock": {"Notification": "com.apple.mobile.keybagd.first_unlock"}
            }
        },
        "MachServices": {
            "com.apple.passd.in-app-payment": True,
            "com.apple.passd.payment": True,
            "com.apple.passd.library": True,
            "com.apple.passd.assertions": True,
            "com.apple.passd.cloud-store": True,
            "com.apple.passd.aps": True,
            "com.apple.private.alloy.applepay-idswake": True,
            "com.apple.private.alloy.applepay.sharing-idswake": True,
            "com.apple.passd.nf-events": True,
            "com.apple.passd.account": True,
            "com.apple.passd.peer-payment": True,
            "com.apple.usernotifications.delegate.com.apple.Passbook": True,
        },
    })
    passd_b, passd_rep = pfp.sanitize_passd_plist(stock_passd_sample)
    passd_d = plistlib.loads(passd_b)
    assert passd_d["Label"] == "com.apple.passd"
    assert passd_d["RunAtLoad"] is False and passd_d["KeepAlive"] is False and passd_d["EnablePressuredExit"] is True
    assert "LaunchEvents" not in passd_d and "PublishesEvents" not in passd_d and "Disabled" not in passd_d
    assert set(passd_d["MachServices"].keys()) == {
        "com.apple.passd.in-app-payment",
        "com.apple.passd.payment",
        "com.apple.passd.library",
        "com.apple.passd.assertions",
    }
    assert passd_rep["mach_services_kept"] == 4 and passd_rep["mach_services_dropped"] == 8
    try:
        pfp.sanitize_passd_plist(plistlib.dumps({
            "Label": "com.apple.passd",
            "MachServices": {"com.apple.passd.cloud-store": True},
        }))
        raise AssertionError("Expected ValueError for passd plist missing required MachServices")
    except ValueError:
        pass
    # Also AST-validate the embedded PYPASSD block in pack_t155_full_platform.py
    pack_src = PACK_PY.read_text(encoding="utf-8")
    p0 = pack_src.index("<<'PYPASSD'\n") + len("<<'PYPASSD'\n")
    p1 = pack_src.index("\nPYPASSD\n", p0)
    pypassd_src = pack_src[p0:p1].replace("{{", "{").replace("}}", "}")
    ast.parse(pypassd_src, filename="PYPASSD")
    print(f"  PASS: pack_t155_full_platform.py AST + patch_akd_plist + sanitize_passd_plist + Jetsam v47 + inject.conf ({len(upgraded)} B < 4000 B) valid")


def main() -> int:
    gate1_static_and_lf()
    cc = pick_cc()
    gate2_asan_token_extractor(cc)
    gate2b_asan_ne26(cc)
    gate2c_asan_auth_compat(cc)
    gate2c2_asan_store_50k_fuzz(cc)
    gate2d_asan_anisetted_http(cc)
    gate2e_verify_store_install_live()
    gate2f_wave15_hardening_dual_cc_and_tsan()
    gate3_pack_ast_check()
    print("TEST_STORE26_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
