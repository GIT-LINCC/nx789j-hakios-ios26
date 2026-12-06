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
    ani_h = REPO / "userland/redwood_anisette_util.h"
    assert ani_h.is_file() and b"\r\n" not in ani_h.read_bytes()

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
    assert "itunesstored" in pack_txt and "amsengagementd" in pack_txt and "storekitd" in pack_txt
    assert "com.redwood.sapd.plist" in pack_txt
    assert "com.apple.akd.plist" in pack_txt and "patch_akd_plist" in pack_txt
    assert "mobileactivationd" in pack_txt and "appleaccountd" in pack_txt
    assert "len(ic_txt) < 4000" in pack_txt
    bio_m = REPO / "userland/inject_bio26.m"
    assert bio_m.is_file() and b"\r\n" not in bio_m.read_bytes()
    biotxt = bio_m.read_text(encoding="utf-8")
    assert "evaluatePolicy:options:error:" in biotxt
    assert "canEvaluateCorePolicy:error:" in biotxt
    assert "appstored" in biotxt and "amsaccountsd" in biotxt and "storekitd" in biotxt
    assert "LocalAuthentication.framework/LocalAuthentication" in biotxt
    print("  PASS: static & LF hygiene verified")


def gate2_asan_token_extractor(cc: str) -> None:
    print("[2/3] Running ASan+UBSan host unit tests for apiToken extractor & Anisette URL/rinfo parser...")
    c_code = r"""
#include <assert.h>
#include <stdio.h>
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
    print("  PASS: pack_t155_full_platform.py AST + patch_akd_plist + patch_homed_plist + Jetsam v47 valid")


def main() -> int:
    gate1_static_and_lf()
    gate2_asan_token_extractor(pick_cc())
    gate3_pack_ast_check()
    print("TEST_STORE26_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
