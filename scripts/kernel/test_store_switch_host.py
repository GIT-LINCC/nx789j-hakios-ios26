#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 GIT-LINCC & contributors
# Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
"""Host ASan+UBSan regression suite for App Store Multi-Account Hot Switcher.

Tests:
  1. userland/store_switch/rw_store_switch_logic.h:
     - Strict iTunesStore-only account filter (rejects AppleAccount, idms, local, sandbox, NULL)
     - Storefront validation & prefix/region table lookup (CN/TW/US/HK/JP/SG/GB/KR + unknown fallback)
     - PII-safe username masking
     - Alias sanitization
     - Bounce process allowlist (permits ONLY 6 store procs; rejects accountsd/akd/apsd/SpringBoard/etc.)
     - Park guard JSON formatting + strict validation (UUID match, expiry, >30s TTL rejection, tamper rejection)
     - Selector resolution (1-based index, exact UUID, alias, region code, storefront prefix, unique UUID prefix, ambiguity)
     - Quick-flip target selection (prefers authenticated+token inactive account)
  2. Extracted pure-C helpers from userland/inject_store26.m:
     - rw_store_valid_storefront_str()
     - rw_store_switch_park_guard_matches()
  3. Extracted pure-C multi-DSID FairPlay auto-enroll helpers from userland/redwood_anisetted.mm:
     - rw_fp_enroll_user_id_from_dsid()
     - rw_fp_enroll_selector_matches_user()
     - rw_fp_enroll_decide_gate_for_dsid()
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOGIC_H = ROOT / "userland" / "store_switch" / "rw_store_switch_logic.h"
STORE26_M = ROOT / "userland" / "inject_store26.m"
ANISETTED_MM = ROOT / "userland" / "redwood_anisetted.mm"


def extract_block(path: Path, start_marker: str, end_marker: str) -> str:
    txt = path.read_text(encoding="utf-8")
    i0 = txt.find(start_marker)
    i1 = txt.find(end_marker)
    if i0 < 0 or i1 < 0 or i1 <= i0:
        raise RuntimeError(f"Failed to locate {start_marker}..{end_marker} in {path}")
    return txt[i0:i1]


def extract_c_function(path: Path, func_name: str) -> str:
    txt = path.read_text(encoding="utf-8")
    m = re.search(
        rf"static inline __attribute__\(\(unused\)\) [^\n]+\n{re.escape(func_name)}\([^)]*\)\n\{{.*?\n\}}",
        txt,
        re.DOTALL,
    )
    if not m:
        raise RuntimeError(f"Function {func_name} not found in {path}")
    return m.group(0)


TEST_C = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rw_store_switch_logic.h"
#include "extracted_store26.h"
#include "extracted_fpenroll.h"

static void test_account_filter(void) {
    assert(rw_sw_is_eligible_store_account("com.apple.account.iTunesStore", false, false));
    assert(!rw_sw_is_eligible_store_account("com.apple.account.iTunesStore", true, false));
    assert(!rw_sw_is_eligible_store_account("com.apple.account.iTunesStore", false, true));
    assert(!rw_sw_is_eligible_store_account("com.apple.account.iTunesStore.sandbox", false, false));
    assert(!rw_sw_is_eligible_store_account("com.apple.account.AppleAccount", false, false));
    assert(!rw_sw_is_eligible_store_account("com.apple.account.idms", false, false));
    assert(!rw_sw_is_eligible_store_account("com.apple.account.CardDAV", false, false));
    assert(!rw_sw_is_eligible_store_account(NULL, false, false));
}

static void test_storefront_and_regions(void) {
    assert(rw_sw_valid_storefront("143465-19,29"));
    assert(rw_sw_valid_storefront("143480-2,29"));
    assert(rw_sw_valid_storefront("143441-1,29"));
    assert(rw_sw_valid_storefront("143462"));
    assert(!rw_sw_valid_storefront(""));
    assert(!rw_sw_valid_storefront("12345"));
    assert(!rw_sw_valid_storefront("143465;rm -rf"));
    assert(!rw_sw_valid_storefront("-143465"));
    assert(!rw_sw_valid_storefront(NULL));

    /* inject_store26.m helper parity */
    assert(rw_store_valid_storefront_str("143480-2,29"));
    assert(rw_store_valid_storefront_str("143465-19,29"));
    assert(!rw_store_valid_storefront_str("bad-sf"));
    assert(!rw_store_valid_storefront_str("1434"));
    assert(!rw_store_valid_storefront_str(NULL));

    const rw_sw_region_t *cn = rw_sw_lookup_region("143465-19,29");
    assert(cn != NULL && strcmp(cn->code, "CN") == 0);
    const rw_sw_region_t *tr = rw_sw_lookup_region("143480-2,29");
    assert(tr != NULL && strcmp(tr->code, "TR") == 0);
    const rw_sw_region_t *tw = rw_sw_lookup_region("143470-19,29");
    assert(tw != NULL && strcmp(tw->code, "TW") == 0);
    const rw_sw_region_t *mo = rw_sw_lookup_region("143515-19,29");
    assert(mo != NULL && strcmp(mo->code, "MO") == 0);
    const rw_sw_region_t *id_reg = rw_sw_lookup_region("143476-1,29");
    assert(id_reg != NULL && strcmp(id_reg->code, "ID") == 0);
    const rw_sw_region_t *us = rw_sw_lookup_region("143441-1,29");
    assert(us != NULL && strcmp(us->code, "US") == 0);
    const rw_sw_region_t *jp = rw_sw_lookup_region("143462-9,29");
    assert(jp != NULL && strcmp(jp->code, "JP") == 0);
    assert(rw_sw_lookup_region("999999-1,29") == NULL);

    /* macOS storefront format suffix normalization (,13 / ,12 -> ,29 or existing iOS suffix) */
    char nbuf[64];
    assert(rw_store_normalize_ios_storefront("143480-2,13", "143480-2,29", nbuf, sizeof(nbuf)));
    assert(strcmp(nbuf, "143480-2,29") == 0);
    assert(rw_store_normalize_ios_storefront("143441-19,13", NULL, nbuf, sizeof(nbuf)));
    assert(strcmp(nbuf, "143441-19,29") == 0);
    assert(rw_store_normalize_ios_storefront("143465-19,12", "143480-2,32", nbuf, sizeof(nbuf)));
    assert(strcmp(nbuf, "143465-19,29") == 0);
    assert(rw_store_normalize_ios_storefront("143480-2,13", "143480-2,32", nbuf, sizeof(nbuf)));
    assert(strcmp(nbuf, "143480-2,32") == 0);
    assert(rw_store_normalize_ios_storefront("143480,13", NULL, nbuf, sizeof(nbuf)));
    assert(strcmp(nbuf, "143480,29") == 0);
    assert(rw_store_normalize_ios_storefront("143480-2,13 t:native", "143480-2,29", nbuf, sizeof(nbuf)));
    assert(strcmp(nbuf, "143480-2,29 t:native") == 0);
    /* Already iOS or invalid inputs must NOT be modified */
    assert(!rw_store_normalize_ios_storefront("143480-2,29", "143480-2,29", nbuf, sizeof(nbuf)));
    assert(!rw_store_normalize_ios_storefront("143441-19,32", NULL, nbuf, sizeof(nbuf)));
    assert(!rw_store_normalize_ios_storefront("143480", NULL, nbuf, sizeof(nbuf)));
    assert(!rw_store_normalize_ios_storefront("143480-2,130", NULL, nbuf, sizeof(nbuf)));
    assert(!rw_store_normalize_ios_storefront("14348-2,13", NULL, nbuf, sizeof(nbuf)));
    assert(!rw_store_normalize_ios_storefront("143480-,13", NULL, nbuf, sizeof(nbuf)));
    assert(!rw_store_normalize_ios_storefront(NULL, NULL, nbuf, sizeof(nbuf)));
    assert(!rw_store_normalize_ios_storefront("143480-2,13", NULL, nbuf, 8));
}

static void test_mask_and_alias(void) {
    char out[64];
    rw_sw_mask_username("alice@gmail.com", out, sizeof(out));
    assert(strcmp(out, "al***e@g***.com") == 0);
    rw_sw_mask_username("ab@icloud.com", out, sizeof(out));
    assert(strcmp(out, "a***@i***.com") == 0);
    rw_sw_mask_username("13800138000", out, sizeof(out));
    assert(strcmp(out, "1***0") == 0);
    rw_sw_mask_username(NULL, out, sizeof(out));
    assert(strcmp(out, "unknown") == 0);

    char alias[64];
    assert(rw_sw_sanitize_alias("  My \"US\" \\Store\n ", alias, sizeof(alias)));
    assert(strcmp(alias, "My US Store") == 0);
    assert(!rw_sw_sanitize_alias("   \"\\  ", alias, sizeof(alias)));
}

static void test_bounce_allowlist(void) {
    assert(rw_sw_is_bounceable_store_proc("AppStore"));
    assert(rw_sw_is_bounceable_store_proc("/Applications/AppStore.app/AppStore"));
    assert(rw_sw_is_bounceable_store_proc("appstored"));
    assert(rw_sw_is_bounceable_store_proc("amsaccountsd"));
    assert(rw_sw_is_bounceable_store_proc("itunesstored"));
    assert(rw_sw_is_bounceable_store_proc("amsengagementd"));
    assert(rw_sw_is_bounceable_store_proc("appstorecomponentsd"));

    /* Critical daemons MUST NEVER be bounced */
    assert(!rw_sw_is_bounceable_store_proc("accountsd"));
    assert(!rw_sw_is_bounceable_store_proc("akd"));
    assert(!rw_sw_is_bounceable_store_proc("apsd"));
    assert(!rw_sw_is_bounceable_store_proc("SpringBoard"));
    assert(!rw_sw_is_bounceable_store_proc("dataaccessd"));
    assert(!rw_sw_is_bounceable_store_proc("cloudd"));
    assert(!rw_sw_is_bounceable_store_proc("redwood_anisetted"));
    assert(!rw_sw_is_bounceable_store_proc("redwood_nacd"));
    assert(!rw_sw_is_bounceable_store_proc(NULL));
}

static void test_park_guard_roundtrip_and_security(void) {
    const char *uuid_a = "7F8E2FD5-48E3-48CD-BC12-B6AF9E17C8BF";
    const char *uuid_b = "1DF38002-8B02-41CA-8396-9065BCF65E12";
    char json[160];
    int64_t now = 1798500000LL;
    assert(rw_sw_format_park_guard(uuid_a, now + 15LL, json, sizeof(json)));

    /* Both logic header and inject_store26.m validator must accept valid guard */
    assert(rw_sw_validate_park_guard(json, strlen(json), uuid_a, now));
    assert(rw_store_switch_park_guard_matches(json, strlen(json), uuid_a, now));
    assert(rw_store_switch_park_guard_matches(json, strlen(json), uuid_a, now + 15LL));

    /* Wrong UUID rejected */
    assert(!rw_sw_validate_park_guard(json, strlen(json), uuid_b, now));
    assert(!rw_store_switch_park_guard_matches(json, strlen(json), uuid_b, now));

    /* Expired rejected */
    assert(!rw_sw_validate_park_guard(json, strlen(json), uuid_a, now + 16LL));
    assert(!rw_store_switch_park_guard_matches(json, strlen(json), uuid_a, now + 16LL));

    /* Excessive TTL (>30s) rejected to prevent stale permanent suppression */
    char long_ttl[160];
    assert(rw_sw_format_park_guard(uuid_a, now + 120LL, long_ttl, sizeof(long_ttl)));
    assert(!rw_sw_validate_park_guard(long_ttl, strlen(long_ttl), uuid_a, now));
    assert(!rw_store_switch_park_guard_matches(long_ttl, strlen(long_ttl), uuid_a, now));

    /* Bad UUID chars rejected */
    assert(!rw_sw_format_park_guard("bad/uuid/../x", now + 15LL, json, sizeof(json)));
    assert(!rw_store_switch_park_guard_matches("{\"id\":\"bad\",\"expires\":9999999999}", 33, "bad", now));
}

static void test_selectors_and_quick_flip(void) {
    rw_sw_slot_view_t slots[3] = {
        { "7F8E2FD5-48E3-48CD-BC12-B6AF9E17C8BF", "main-tr", "143480-2,29", "TR", true,  true,  true },
        { "1DF38002-8B02-41CA-8396-9065BCF65E12", "cn-alt",  "143465-19,29", "CN", false, true,  true },
        { "9999AAAA-1111-2222-3333-444455556666", "us-alt",  "143441-1,29", "US", false, true,  false },
    };
    assert(rw_sw_match_selector(slots, 3, "1") == 0);
    assert(rw_sw_match_selector(slots, 3, "2") == 1);
    assert(rw_sw_match_selector(slots, 3, "cn-alt") == 1);
    assert(rw_sw_match_selector(slots, 3, "CN") == 1);
    assert(rw_sw_match_selector(slots, 3, "tr") == 0);
    assert(rw_sw_match_selector(slots, 3, "143441") == 2);
    assert(rw_sw_match_selector(slots, 3, "1df38002") == 1);
    assert(rw_sw_match_selector(slots, 3, "7F8E2FD5-48E3-48CD-BC12-B6AF9E17C8BF") == 0);
    assert(rw_sw_match_selector(slots, 3, "JP") == -1);
    assert(rw_sw_match_selector(slots, 3, "99") == -1);

    /* Quick-flip from slot 0 -> slot 1 (authenticated + has_token) */
    assert(rw_sw_pick_quick_flip_target(slots, 3) == 1);
    /* If slot 1 is active, prefer slot 0 (authenticated + has_token) over slot 2 (no token) */
    slots[0].active = false;
    slots[1].active = true;
    assert(rw_sw_pick_quick_flip_target(slots, 3) == 0);
    /* Single account -> -1 */
    assert(rw_sw_pick_quick_flip_target(slots, 1) == -1);
}

static void test_multi_dsid_fp_enroll_gate(void) {
    uint64_t dsid_a = 0x00000003a1b2c3d4ULL;
    uint64_t dsid_b = 0x0000000512ab34cdULL;
    uint32_t uid_a = rw_fp_enroll_user_id_from_dsid(dsid_a);
    uint32_t uid_b = rw_fp_enroll_user_id_from_dsid(dsid_b);
    assert(uid_a == 0xa1b2c3d4u);
    assert(uid_b == 0x12ab34cdu);

    assert(rw_fp_enroll_selector_matches_user("a1b2c3d4:00000002", uid_a));
    assert(rw_fp_enroll_selector_matches_user("A1B2C3D4:00000002", uid_a));
    assert(rw_fp_enroll_selector_matches_user("a1b2c3d4_00000002", uid_a));
    assert(rw_fp_enroll_selector_matches_user("A1B2C3D4_00000002", uid_a));
    assert(!rw_fp_enroll_selector_matches_user("a1b2c3d4:00000002", uid_b));
    assert(!rw_fp_enroll_selector_matches_user("a1b2c3d4_00000002", uid_b));
    assert(!rw_fp_enroll_selector_matches_user("a1b2c3d4", uid_a));
    assert(!rw_fp_enroll_selector_matches_user(NULL, uid_a));

    /* Account A already has its cred -> skip; Account B does NOT -> RUN even though Account A exists! */
    assert(rw_fp_enroll_decide_gate_for_dsid(true, false, false, false) == RW_FP_ENROLL_SKIP_EXISTS);
    assert(rw_fp_enroll_decide_gate_for_dsid(false, false, false, false) == RW_FP_ENROLL_RUN);
    assert(rw_fp_enroll_decide_gate_for_dsid(false, false, true, false) == RW_FP_ENROLL_SKIP_LIMIT);
    assert(rw_fp_enroll_decide_gate_for_dsid(false, false, false, true) == RW_FP_ENROLL_SKIP_BACKOFF);
    assert(rw_fp_enroll_decide_gate_for_dsid(true, true, true, true) == RW_FP_ENROLL_RUN);
}

int main(void) {
    test_account_filter();
    test_storefront_and_regions();
    test_mask_and_alias();
    test_bounce_allowlist();
    test_park_guard_roundtrip_and_security();
    test_selectors_and_quick_flip();
    test_multi_dsid_fp_enroll_gate();
    printf("TEST_STORE_SWITCH_HOST_PASS\n");
    return 0;
}
"""


def check_engine_invariants() -> None:
    engine_txt = (ROOT / "userland" / "store_switch" / "rw_store_switch_engine.m").read_text(encoding="utf-8")
    assert "saveVerifiedAccount:withCompletionHandler:" in engine_txt, (
        "rw_store_switch_engine.m must prefer saveVerifiedAccount: (verify=0)"
    )
    sw_pos = engine_txt.find("- (BOOL)switchToIdentifier:")
    flip_pos = engine_txt.find("- (BOOL)flipAccountAndOpenApp:")
    assert sw_pos > 0 and flip_pos > sw_pos
    sw_body = engine_txt[sw_pos:flip_pos]
    assert "isParkGuardHookReady:" in sw_body and "RW_SW_PARK_GUARD_FILE" in sw_body, (
        "switchToIdentifier: must fail-closed arm park_guard.json for oldActiveAcct"
    )
    app_txt = (ROOT / "userland" / "store_switch" / "redwood_store_switch_app.m").read_text(encoding="utf-8")
    assert "UIApplicationWillEnterForegroundNotification" in app_txt, (
        "redwood_store_switch_app.m must reload accounts when returning to foreground"
    )
    assert "UIApplicationDidBecomeActiveNotification" in app_txt, (
        "redwood_store_switch_app.m must reload accounts when becoming active"
    )
    s26_txt = STORE26_M.read_text(encoding="utf-8")
    assert "hook_ams_set_storefront_media" in s26_txt and "ams_setStorefront:forMediaType:" in s26_txt, (
        "inject_store26.m must hook ams_setStorefront:forMediaType: to normalize macOS storefront suffix"
    )


def main() -> int:
    check_engine_invariants()
    with tempfile.TemporaryDirectory(prefix="test_store_switch_") as td:
        tdir = Path(td)
        # Extract pure-C functions from inject_store26.m
        s26_h = "\n\n".join([
            "#pragma once",
            "#include <stdbool.h>",
            "#include <stddef.h>",
            "#include <stdint.h>",
            "#include <stdlib.h>",
            "#include <string.h>",
            extract_c_function(STORE26_M, "rw_store_valid_storefront_str"),
            extract_c_function(STORE26_M, "rw_store_normalize_ios_storefront"),
            extract_c_function(STORE26_M, "rw_store_switch_park_guard_matches"),
        ]) + "\n"
        (tdir / "extracted_store26.h").write_text(s26_h, encoding="utf-8")

        # Extract RW_V59_FP_ENROLL_LOGIC block from redwood_anisetted.mm
        fp_block = extract_block(
            ANISETTED_MM,
            "typedef enum {\n\tRW_FP_ENROLL_RUN = 0,",
            "/* END RW_V59_FP_ENROLL_LOGIC */",
        )
        fp_h = "\n".join([
            "#pragma once",
            "#include <stdbool.h>",
            "#include <stddef.h>",
            "#include <stdint.h>",
            "#include <stdio.h>",
            fp_block,
        ]) + "\n"
        (tdir / "extracted_fpenroll.h").write_text(fp_h, encoding="utf-8")

        src = tdir / "test_store_switch.c"
        src.write_text(TEST_C, encoding="utf-8")
        exe = tdir / "test_store_switch"

        cc = os.environ.get("HOST_CC", "clang")
        cmd = [
            cc, "-std=gnu11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-I", str(LOGIC_H.parent),
            "-I", str(tdir),
            str(src), "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
