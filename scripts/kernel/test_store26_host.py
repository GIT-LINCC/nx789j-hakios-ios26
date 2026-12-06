#!/usr/bin/env python3
"""Host ASan+UBSan & static verification gate for v31 Store/Weather + exec_inject 4K."""
from __future__ import annotations

import os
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
    assert "Placeholder.mill" in mtxt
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
    assert "_headersForRequest:account:type:" in mtxt and "_provisionMachineWithActionData:type:account:bag:" in mtxt
    assert "_syncMachineWithActionData:type:account:bag:" in mtxt and "importKeybagWithData:error:" in mtxt
    assert "rw_build_ak_attestation_data" in mtxt and "attestationDataForRequestData:completion:" in mtxt
    assert "rw_build_ak_baa_attestation_data" in mtxt and "AKBAAAttestationData" in mtxt
    assert "updateFromAnisetteData:" in mtxt and "setClientOrHostExcludesBAA:" in mtxt
    assert "attestationDataForDevice:withRequest:completion:" in mtxt and "legacyAnisetteDataForDSID:device:completion:" in mtxt
    assert "RW_AUTH_NATIVE_MODE_PATH" in mtxt and "rw_rewrite_accountsd_auth_request" in mtxt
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
    assert "rw_kbsync_sanitize_hw_guid" in mtxt and '"AMSDevice"' in mtxt and '"deviceGUID"' in mtxt and "&hw=%s" in mtxt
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
    assert "apple_auth::ProfileKind::store" in amtxt and "X-Apple-AMD-M" in amtxt and "/store" in amtxt
    assert "apple_auth::generate_kbsync" in amtxt and "/kbsync" in amtxt
    assert "poll(&pfd, 1, -1)" in amtxt and "/shutdown" in amtxt
    assert "annibale" not in amtxt.lower()
    aptxt = ani_plist.read_text(encoding="utf-8")
    assert "com.redwood.anisetted" in aptxt and "/private/var/hakios_sapd/anisette_url.txt" in aptxt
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
    assert "mobileactivationd" in pack_txt and "appleaccountd" in pack_txt
    assert 'store_entry = old_store_entry + " Preferences"' in pack_txt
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

    /* v54 accountsd /auth/v1/native compat mode parser & request matcher */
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

    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_FAST,
        "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_FAST);
    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_ITUNES_UA,
        "post", "AUTH.ITUNES.APPLE.COM", "/auth/v1/native") == RW_AUTH_NATIVE_ITUNES_UA);
    assert(rw_auth_native_should_rewrite(true, true, RW_AUTH_NATIVE_OFF,
        "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_should_rewrite(false, true, RW_AUTH_NATIVE_FAST,
        "POST", "auth.itunes.apple.com", "/auth/v1/native") == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_should_rewrite(true, false, RW_AUTH_NATIVE_FAST,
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
    char p_miss[256], p_fast[256], p_ua[256], p_off[256], p_grp[256], p_big[256], p_sym[256], p_fifo[256];
    snprintf(p_miss, sizeof(p_miss), "%s/missing.txt", adir);
    snprintf(p_fast, sizeof(p_fast), "%s/fast.txt", adir);
    snprintf(p_ua, sizeof(p_ua), "%s/ua.txt", adir);
    snprintf(p_off, sizeof(p_off), "%s/off.txt", adir);
    snprintf(p_grp, sizeof(p_grp), "%s/grp.txt", adir);
    snprintf(p_big, sizeof(p_big), "%s/big.txt", adir);
    snprintf(p_sym, sizeof(p_sym), "%s/sym.txt", adir);
    snprintf(p_fifo, sizeof(p_fifo), "%s/fifo.txt", adir);

    {
        int fd;
        fd = open(p_fast, O_WRONLY | O_CREAT | O_TRUNC, 0600); assert(fd >= 0 && write(fd, "fast\n", 5) == 5 && fchmod(fd, 0644) == 0); close(fd);
        fd = open(p_ua, O_WRONLY | O_CREAT | O_TRUNC, 0600); assert(fd >= 0 && write(fd, "itunes-ua\n", 10) == 10 && fchmod(fd, 0644) == 0); close(fd);
        fd = open(p_off, O_WRONLY | O_CREAT | O_TRUNC, 0600); assert(fd >= 0 && write(fd, "off\n", 4) == 4 && fchmod(fd, 0644) == 0); close(fd);
        fd = open(p_grp, O_WRONLY | O_CREAT | O_TRUNC, 0600); assert(fd >= 0 && write(fd, "fast\n", 5) == 5 && fchmod(fd, 0664) == 0); close(fd);
        char b80[80]; memset(b80, 'a', sizeof(b80)); memcpy(b80, "fast\n", 5);
        fd = open(p_big, O_WRONLY | O_CREAT | O_TRUNC, 0600); assert(fd >= 0 && write(fd, b80, sizeof(b80)) == (ssize_t)sizeof(b80) && fchmod(fd, 0644) == 0); close(fd);
        assert(symlink(p_fast, p_sym) == 0);
        assert(mkfifo(p_fifo, 0644) == 0);
    }

    assert(rw_auth_native_read_mode_uid(p_miss, auid) == RW_AUTH_NATIVE_FAST);      /* missing -> default fast */
    assert(rw_auth_native_read_mode_uid(p_fast, auid) == RW_AUTH_NATIVE_FAST);
    assert(rw_auth_native_read_mode_uid(p_ua, auid) == RW_AUTH_NATIVE_ITUNES_UA);
    assert(rw_auth_native_read_mode_uid(p_off, auid) == RW_AUTH_NATIVE_OFF);
    assert(rw_auth_native_read_mode_uid(p_fast, awrong) == RW_AUTH_NATIVE_OFF);     /* non-root rejected */
    assert(rw_auth_native_read_mode_uid(p_grp, auid) == RW_AUTH_NATIVE_OFF);        /* group-writable rejected */
    assert(rw_auth_native_read_mode_uid(p_big, auid) == RW_AUTH_NATIVE_OFF);        /* > 64 B rejected */
    assert(rw_auth_native_read_mode_uid(p_sym, auid) == RW_AUTH_NATIVE_OFF);        /* symlink rejected (ELOOP) */
    assert(rw_auth_native_read_mode_uid(p_fifo, auid) == RW_AUTH_NATIVE_OFF);       /* FIFO rejected */
    assert(rw_auth_native_read_mode_uid(adir, auid) == RW_AUTH_NATIVE_OFF);         /* dir rejected */

    unlink(p_fast); unlink(p_ua); unlink(p_off); unlink(p_grp); unlink(p_big);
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
        flags = ["-O1", "-g", "-Wall", "-Wextra", "-Werror", f"-I{REPO / 'userland'}"]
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

    /* 3. Decision matrix: ONLY skip when flag=ON + orig=YES + MKB=3 + can=NO + LA/-10 */
    assert(rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        false, true, 3, false, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, false, 3, false, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 0, false, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 1, false, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 2, false, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, -1, false, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, true, "com.apple.LocalAuthentication", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "com.apple.LocalAuthentication", -8));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "com.apple.LocalAuthentication", -1));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, "OtherDomain", -10));
    assert(!rw_ne_should_skip_local_auth_no_passcode(
        true, true, 3, false, NULL, -10));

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
    assert(rw_proc_is_preferences_only(NULL) == false);

    /* 5. AMSAnisette type==1 (X-Apple-MD/M) vs type==2 (X-Apple-AMD/M) vs passthrough */
    assert(rw_ams_anisette_decide(false, 1L) == RW_AMS_ANI_PASSTHROUGH);
    assert(rw_ams_anisette_decide(false, 2L) == RW_AMS_ANI_PASSTHROUGH);
    assert(rw_ams_anisette_decide(true, 0L) == RW_AMS_ANI_PASSTHROUGH);
    assert(rw_ams_anisette_decide(true, -1L) == RW_AMS_ANI_PASSTHROUGH);
    assert(rw_ams_anisette_decide(true, 3L) == RW_AMS_ANI_PASSTHROUGH);
    assert(rw_ams_anisette_decide(true, 1L) == RW_AMS_ANI_TYPE1_MD);
    assert(rw_ams_anisette_decide(true, 2L) == RW_AMS_ANI_TYPE2_AMD);

    /* 6. AMSMescalFairPlay verifySignature/verifyPrimeSignature stub-only guard */
    assert(rw_fp_should_accept_verify(true) == true);
    assert(rw_fp_should_accept_verify(false) == false);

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
    print("  PASS: ASan+UBSan akd _publicAPSToken + AppleAccount/Preferences decision matrix verified")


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
    assert "com.redwood.anisetted" in srp.JETSAM_DAEMON_UPDATES
    assert "com.redwood.clashmgr" in srp.JETSAM_DAEMON_UPDATES
    # Verify inject.conf store_entry upgrade keeps single store dylib, includes Preferences, and stays < 4000 B
    old_store = (
        "/redwood/lib/libredwood26_store.dylib Weather WeatherWidget weatherd "
        "AppStore appstored amsaccountsd amsengagementd storekitd itunesstored jetpackassetd accountsd appleaccountd akd mobileactivationd Maps"
    )
    new_store = old_store + " Preferences"
    base_ic = (
        "/redwood/lib/libredwood26_t112.dylib SpringBoard ; "
        "/redwood/lib/libredwood26_settings.dylib Preferences Passwords ; "
        "/redwood/lib/libredwood26_fp.dylib fileproviderd LocalStorageFileProvider runningboardd SharingUIService SharingViewService QuickLookUIExtension Preview VoiceMemos ; "
        "/redwood/lib/libredwood26_bb.dylib CommCenter abm-helper ; "
        "/redwood/lib/libredwood26_audiomxd.dylib audiomxd ; "
        + old_store
        + " ; /redwood/lib/libredwood26_bio.dylib AppStore Passwords Preferences appstored amsaccountsd amsengagementd storekitd itunesstored ; "
        "/redwood/lib/libredwood26_ne.dylib nehelper"
    )
    upgraded = base_ic.replace(old_store, new_store, 1)
    assert upgraded.count("/redwood/lib/libredwood26_store.dylib") == 1
    assert new_store in upgraded and len(upgraded) < 4000
    print(f"  PASS: pack_t155_full_platform.py AST + patch_akd_plist + patch_homed_plist + Jetsam v47 + inject.conf ({len(upgraded)} B < 4000 B) valid")


def main() -> int:
    gate1_static_and_lf()
    cc = pick_cc()
    gate2_asan_token_extractor(cc)
    gate2b_asan_ne26(cc)
    gate2c_asan_auth_compat(cc)
    gate3_pack_ast_check()
    print("TEST_STORE26_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
