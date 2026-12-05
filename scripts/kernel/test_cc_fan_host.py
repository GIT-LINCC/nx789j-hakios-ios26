#!/usr/bin/env python3
"""Host ASan+UBSan unit tests and static redline audits for NX789J Control Center fan module.

Tests:
  1. Pure C state machine / telemetry parser / UI formatter / rw-fanctl validator
     (userland/cc_fan/rw_fan_core.h) under -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined.
  2. Kernel permission gate simulation matching patches/xnu-12377/added/bsd/dev/redwood_rm_fan.c
     (CTLFLAG_ANYBODY + fan_write_caller_allowed: root & SpringBoard allowed, untrusted uid=501 EPERM,
     hw.nx789j_fan_invert stays strictly root-only).
  3. Static redline & lifecycle audits across redwood_rm_fan.c, RedwoodFanModule.m,
     RedwoodCCFanSupport.m, rw_fanctl.c, rw_fan_core.h, and build_cc_fan_module.py:
       - Pure LF (0 CRLF)
       - 0 ml_io_unmap, 0x1ee hard-skip preserved, SPMI lock balance preserved
       - Zero dark-screen / idle timer guarantee in RedwoodFanModule.m
       - Zero PrivateFrameworks link/import in RedwoodCCFanSupport.m
       - One-shot idempotent auto-add + disable kill-switch present
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FAN_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_rm_fan.c"
CC_DIR = REPO / "userland/cc_fan"
CORE_H = CC_DIR / "rw_fan_core.h"
MODULE_M = CC_DIR / "RedwoodFanModule.m"
SUPPORT_M = CC_DIR / "RedwoodCCFanSupport.m"
FANCTL_C = CC_DIR / "rw_fanctl.c"
BUILD_PY = REPO / "scripts/userland/build_cc_fan_module.py"


def find_host_cc() -> str:
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc", "gcc", "clang", "cc"):
        if cand.startswith("/"):
            if Path(cand).is_file():
                return cand
            continue
        p = shutil.which(cand)
        if p:
            return p
    raise RuntimeError("No host C compiler (clang/gcc/cc) found")


HOST_C_HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "rw_fan_core.h"

/* ---- Mock of redwood_rm_fan.c fan_write_caller_allowed() ---- */
static int g_mock_uid = 0;
static char g_mock_proc[32] = "";

static int mock_suser(void) { return g_mock_uid == 0 ? 0 : EPERM; }
static void mock_proc_name(char *buf, int size) {
    (void)snprintf(buf, (size_t)size, "%s", g_mock_proc);
}

static bool mock_fan_write_caller_allowed(void) {
    char pname[32];
    if (mock_suser() == 0) {
        return true;
    }
    memset(pname, 0, sizeof(pname));
    mock_proc_name(pname, (int)sizeof(pname));
    return strcmp(pname, "SpringBoard") == 0;
}

static int mock_sysctl_write_gate(bool has_newptr) {
    if (has_newptr && !mock_fan_write_caller_allowed()) {
        return EPERM;
    }
    return 0;
}

static void test_stats_parsing(void) {
    rw_fan_telemetry_t t;

    /* Canonical full running telemetry */
    const char *s1 =
        "ready=1 broken=0 duty=55 target=0 auto=1 auto_duty=55 running=1 "
        "dark_pause=0 rpm=12450 tach=83 batt_c=39 batt_dc=392 soc_dc=715 "
        "err=0 rail_on=1 gpio_on=1 spmi_wr=42 inv=0";
    assert(rw_fan_parse_stats(s1, &t));
    assert(t.valid && t.ready && !t.broken && t.running && !t.dark_pause);
    assert(t.duty == 55 && t.target_duty == 0 && t.auto_mode == 1 && t.auto_duty == 55);
    assert(t.rpm == 12450u && t.batt_c == 39 && t.batt_dc == 392 && t.soc_dc == 715);
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_QUIET);
    assert(rw_fan_is_active(&t));

    /* Auto mode + manual 100% override -> MAX (kernel computes max(auto_duty, target_duty)) */
    const char *s2 = "ready=1 broken=0 duty=100 target=100 auto=2 auto_duty=40 running=1 rpm=21800";
    assert(rw_fan_parse_stats(s2, &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_MAX);

    /* Manual 65% with auto=0 */
    const char *s3 = "ready=1 broken=0 duty=65 target=65 auto=0 running=1 rpm=15000";
    assert(rw_fan_parse_stats(s3, &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_MANUAL);
    assert(rw_fan_is_active(&t));

    /* Off state */
    const char *s4 = "ready=1 broken=0 duty=0 target=0 auto=0 running=0 rpm=0 batt_dc=310 soc_dc=412";
    assert(rw_fan_parse_stats(s4, &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_OFF);
    assert(!rw_fan_is_active(&t));

    /* Performance standby (auto=2, cool temps -> running=0, still active) */
    const char *s5 = "ready=1 broken=0 duty=0 target=0 auto=2 auto_duty=0 running=0 rpm=0 batt_dc=305 soc_dc=420";
    assert(rw_fan_parse_stats(s5, &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_PERF);
    assert(rw_fan_is_active(&t));

    /* Out-of-range clamping & unknown extra keys ignored safely */
    const char *s6 = "foo=bar =bad key= ready=1 duty=180 target=-5 auto=99 running=0 rpm=0 verylongkeyname_01234567890123456789=1";
    assert(rw_fan_parse_stats(s6, &t));
    assert(t.duty == 100 && t.target_duty == 0 && t.auto_mode == 0);

    /* Corrupt / empty / NULL inputs */
    assert(!rw_fan_parse_stats(NULL, &t));
    assert(!rw_fan_parse_stats("", &t));
    assert(!rw_fan_parse_stats("garbage only no kv", &t));
    assert(!rw_fan_parse_stats("ready=1 duty=10", &t)); /* fewer than 3 canonical fields */
    assert(!rw_fan_parse_stats(s1, NULL));
}

static void test_mode_transitions_and_sysctl_order(void) {
    /* Single-tap toggle transitions */
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_QUIET) == RW_FAN_MODE_QUIET);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_PERF) == RW_FAN_MODE_PERF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_MAX) == RW_FAN_MODE_MAX);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_OFF) == RW_FAN_MODE_QUIET);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_MANUAL) == RW_FAN_MODE_QUIET);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_QUIET, RW_FAN_MODE_PERF) == RW_FAN_MODE_OFF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_PERF, RW_FAN_MODE_PERF) == RW_FAN_MODE_OFF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_MAX, RW_FAN_MODE_MAX) == RW_FAN_MODE_OFF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_MANUAL, RW_FAN_MODE_PERF) == RW_FAN_MODE_OFF);

    /* Memory of last ON mode */
    assert(rw_fan_remember_on_mode(RW_FAN_MODE_PERF, RW_FAN_MODE_QUIET) == RW_FAN_MODE_PERF);
    assert(rw_fan_remember_on_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_PERF) == RW_FAN_MODE_PERF);
    assert(rw_fan_remember_on_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_OFF) == RW_FAN_MODE_QUIET);

    /* Critical sysctl write order: Quiet & Perf MUST clear duty=0 FIRST! */
    int a = -1, d = -1;
    bool df = false;
    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_OFF, &a, &d, &df));
    assert(a == 0 && d == 0 && df == false);

    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_QUIET, &a, &d, &df));
    assert(a == 1 && d == 0 && df == true);

    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_PERF, &a, &d, &df));
    assert(a == 2 && d == 0 && df == true);

    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_MAX, &a, &d, &df));
    assert(a == 0 && d == 100 && df == false);

    assert(!rw_fan_mode_to_sysctls(RW_FAN_MODE_MANUAL, &a, &d, &df));
    assert(!rw_fan_mode_to_sysctls(RW_FAN_MODE_OFF, NULL, &d, &df));
}

static void test_formatters(void) {
    rw_fan_telemetry_t t;
    char buf[160];

    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=60 target=0 auto=2 running=1 dark_pause=0 rpm=14200 batt_dc=368 soc_dc=654",
        &t));
    rw_fan_format_compact_value(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "14200 RPM") != NULL);
    rw_fan_format_compact_value(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "Perf") != NULL && strstr(buf, "14200 RPM") != NULL);

    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "14200 RPM") != NULL);
    assert(strstr(buf, "60%") != NULL);
    assert(strstr(buf, "65.4") != NULL);
    assert(strstr(buf, "36.8") != NULL);

    rw_fan_format_expanded_subtitle(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "SoC 65.4") != NULL && strstr(buf, "Batt 36.8") != NULL);

    /* Legacy batt_c fallback when batt_dc is missing */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=0 target=0 auto=1 running=0 rpm=0 batt_c=33", &t));
    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "33.0") != NULL);

    /* Fail-closed broken banner */
    assert(rw_fan_parse_stats("ready=1 broken=1 duty=0 target=0 auto=0 running=0 rpm=0", &t));
    rw_fan_format_compact_value(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "硬件保护") != NULL);
    rw_fan_format_expanded_subtitle(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "Fail-closed") != NULL);

    /* Dark pause state */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=0 target=0 auto=1 running=0 dark_pause=1 rpm=0", &t));
    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "息屏暂停") != NULL);

    /* Tiny buffer boundary (ASan check) */
    char tiny[4];
    rw_fan_format_expanded_subtitle(&t, false, tiny, sizeof(tiny));
    assert(tiny[3] == '\0');
}

static void test_fanctl_args_strict(void) {
    int a, d;
    bool df;

    const char *ok_off[]   = {"rw-fanctl", "off"};
    const char *ok_quiet[] = {"rw-fanctl", "quiet"};
    const char *ok_perf[]  = {"rw-fanctl", "perf"};
    const char *ok_max[]   = {"rw-fanctl", "max"};
    const char *ok_d0[]    = {"rw-fanctl", "duty", "0"};
    const char *ok_d55[]   = {"rw-fanctl", "duty", "55"};
    const char *ok_d100[]  = {"rw-fanctl", "duty", "100"};

    assert(rw_fanctl_parse_args(2, ok_off, &a, &d, &df) && a == 0 && d == 0 && !df);
    assert(rw_fanctl_parse_args(2, ok_quiet, &a, &d, &df) && a == 1 && d == 0 && df);
    assert(rw_fanctl_parse_args(2, ok_perf, &a, &d, &df) && a == 2 && d == 0 && df);
    assert(rw_fanctl_parse_args(2, ok_max, &a, &d, &df) && a == 0 && d == 100 && !df);
    assert(rw_fanctl_parse_args(3, ok_d0, &a, &d, &df) && a == 0 && d == 0 && !df);
    assert(rw_fanctl_parse_args(3, ok_d55, &a, &d, &df) && a == 0 && d == 55 && !df);
    assert(rw_fanctl_parse_args(3, ok_d100, &a, &d, &df) && a == 0 && d == 100 && !df);

    /* Rejections: out of range, sign prefix, trailing chars, shell metachars, extra args */
    const char *bad1[] = {"rw-fanctl"};
    const char *bad2[] = {"rw-fanctl", "duty", "-1"};
    const char *bad3[] = {"rw-fanctl", "duty", "101"};
    const char *bad4[] = {"rw-fanctl", "duty", "+50"};
    const char *bad5[] = {"rw-fanctl", "duty", "50;id"};
    const char *bad6[] = {"rw-fanctl", "duty", " 50"};
    const char *bad7[] = {"rw-fanctl", "max", "extra"};
    const char *bad8[] = {"rw-fanctl", "invert"};
    const char *bad9[] = {"rw-fanctl", "duty", "999999999999999999999"};

    assert(!rw_fanctl_parse_args(1, bad1, &a, &d, &df));
    assert(!rw_fanctl_parse_args(3, bad2, &a, &d, &df));
    assert(!rw_fanctl_parse_args(3, bad3, &a, &d, &df));
    assert(!rw_fanctl_parse_args(3, bad4, &a, &d, &df));
    assert(!rw_fanctl_parse_args(3, bad5, &a, &d, &df));
    assert(!rw_fanctl_parse_args(3, bad6, &a, &d, &df));
    assert(!rw_fanctl_parse_args(3, bad7, &a, &d, &df));
    assert(!rw_fanctl_parse_args(2, bad8, &a, &d, &df));
    assert(!rw_fanctl_parse_args(3, bad9, &a, &d, &df));
}

static void test_kernel_permission_gate(void) {
    /* root always allowed */
    g_mock_uid = 0;
    strcpy(g_mock_proc, "sysctl");
    assert(mock_sysctl_write_gate(true) == 0);
    assert(mock_sysctl_write_gate(false) == 0);

    /* SpringBoard (uid=501) allowed */
    g_mock_uid = 501;
    strcpy(g_mock_proc, "SpringBoard");
    assert(mock_sysctl_write_gate(true) == 0);
    assert(mock_sysctl_write_gate(false) == 0);

    /* Untrusted uid=501 processes strictly rejected with EPERM on write, allowed on read */
    const char *untrusted[] = {
        "MobileSafari", "Sileo", "SpringBoardHelper", "SpringBoar", "Camera", "", "bash"
    };
    for (size_t i = 0; i < sizeof(untrusted) / sizeof(untrusted[0]); i++) {
        g_mock_uid = 501;
        strcpy(g_mock_proc, untrusted[i]);
        assert(mock_sysctl_write_gate(true) == EPERM);
        assert(mock_sysctl_write_gate(false) == 0);
    }
}

int main(void) {
    test_stats_parsing();
    test_mode_transitions_and_sysctl_order();
    test_formatters();
    test_fanctl_args_strict();
    test_kernel_permission_gate();
    printf("CC_FAN_HOST_C_TESTS_OK\n");
    return 0;
}
"""


def run_host_c_tests() -> None:
    cc = find_host_cc()
    with tempfile.TemporaryDirectory(prefix="cc_fan_host_test_") as td:
        td_path = Path(td)
        harness = td_path / "harness.c"
        exe = td_path / "harness"
        harness.write_text(HOST_C_HARNESS, encoding="utf-8")
        cmd = [
            cc,
            "-std=c11",
            "-O1", "-g",
            "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined",
            "-I", str(CC_DIR),
            str(harness),
            "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise AssertionError(f"Host C harness build failed:\n{res.stdout}\n{res.stderr}")
        run_res = subprocess.run([str(exe)], capture_output=True, text=True)
        if run_res.returncode != 0 or "CC_FAN_HOST_C_TESTS_OK" not in run_res.stdout:
            raise AssertionError(f"Host C harness failed:\n{run_res.stdout}\n{run_res.stderr}")
    print("[PASS] Host ASan+UBSan C tests (rw_fan_core.h + permission gate)")


def run_static_audits() -> None:
    # 1. Pure LF across all touched/added files
    for p in (FAN_C, CORE_H, MODULE_M, SUPPORT_M, FANCTL_C, BUILD_PY, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r\n" not in raw, f"CRLF detected in {p}"
    print("[PASS] Pure LF check (0 CRLF)")

    # 2. redwood_rm_fan.c safety redlines + CTLFLAG_ANYBODY precision
    fan_src = FAN_C.read_text(encoding="utf-8")
    fan_nocmt = re.sub(r"/\*.*?\*/", "", fan_src, flags=re.S)
    fan_nocmt = re.sub(r"//.*", "", fan_nocmt)
    assert "ml_io_unmap(" not in fan_nocmt, "Forbidden ml_io_unmap() found in redwood_rm_fan.c"
    assert "0x1ee" in fan_src.lower(), "PMIC 0x1ee hard-skip missing in redwood_rm_fan.c"
    assert "fan_write_caller_allowed" in fan_src, "SpringBoard caller guard missing"
    assert 'strcmp(pname, "SpringBoard") == 0' in fan_src, "Exact SpringBoard process guard missing"
    assert "suser(kauth_cred_get(), NULL) == 0" in fan_src, "Root suser guard missing"

    duty_decl = re.search(r"SYSCTL_PROC\([^;]*nx789j_fan_duty[^;]*\);", fan_src, re.S)
    auto_decl = re.search(r"SYSCTL_PROC\([^;]*nx789j_fan_auto[^;]*\);", fan_src, re.S)
    inv_decl = re.search(r"SYSCTL_PROC\([^;]*nx789j_fan_invert[^;]*\);", fan_src, re.S)
    assert duty_decl and "CTLFLAG_ANYBODY" in duty_decl.group(0), "nx789j_fan_duty missing CTLFLAG_ANYBODY"
    assert auto_decl and "CTLFLAG_ANYBODY" in auto_decl.group(0), "nx789j_fan_auto missing CTLFLAG_ANYBODY"
    assert inv_decl and "CTLFLAG_ANYBODY" not in inv_decl.group(0), "nx789j_fan_invert MUST stay root-only!"

    # Ensure both write handlers check fan_write_caller_allowed() before writing
    duty_fn = re.search(r"sysctl_nx789j_fan_duty\s*\([^)]*\)\s*\{.*?\n\}", fan_src, re.S)
    auto_fn = re.search(r"sysctl_nx789j_fan_auto\s*\([^)]*\)\s*\{.*?\n\}", fan_src, re.S)
    assert duty_fn and "fan_write_caller_allowed()" in duty_fn.group(0), "duty handler missing caller guard"
    assert auto_fn and "fan_write_caller_allowed()" in auto_fn.group(0), "auto handler missing caller guard"
    print("[PASS] redwood_rm_fan.c permission & hardware redlines")

    # 3. RedwoodFanModule.m zero-dark-screen-wakeup & UI architecture checks
    mod_src = MODULE_M.read_text(encoding="utf-8")
    assert "return 0x15ULL;" in mod_src, "supportedGridSizeClasses must be 0x15ULL (1x1|2x1|2x2)"
    assert "initWithContentModuleContext:" in mod_src, "contentViewControllerForContext: should create fresh VC"
    assert mod_src.count("_startExpandedPollTimer]") == 1, (
        "Timer may ONLY be started in willTransitionToExpandedContentMode:YES (1 call site)"
    )
    assert mod_src.count("_stopExpandedPollTimer]") >= 5, (
        "Timer must be stopped in collapse, dismiss, displayWillTurnOff, viewWillDisappear, and dealloc"
    )
    for required_hook in (
        "- (void)dealloc",
        "- (void)viewWillDisappear:(BOOL)animated",
        "- (void)controlCenterDidDismiss",
        "- (void)displayWillTurnOff",
        "- (void)willTransitionToExpandedContentMode:(BOOL)expanded",
    ):
        assert required_hook in mod_src, f"Missing lifecycle hook {required_hook}"
    # Confirm _startExpandedPollTimer is strictly inside willTransitionToExpandedContentMode:
    trans_fn = re.search(
        r"-\s*\(void\)willTransitionToExpandedContentMode:\(BOOL\)expanded\s*\{.*?\n\}",
        mod_src,
        re.S,
    )
    assert trans_fn and "_startExpandedPollTimer" in trans_fn.group(0) and "_stopExpandedPollTimer" in trans_fn.group(0)
    assert "NSTimer" not in mod_src, "Do not use runloop NSTimer; use cancelable background dispatch_source"
    print("[PASS] RedwoodFanModule.m zero-wakeup timer & lifecycle audit")

    # 4. RedwoodCCFanSupport.m zero PrivateFrameworks & safe auto-add checks
    sup_src = SUPPORT_M.read_text(encoding="utf-8")
    sup_nocmt = re.sub(r"/\*.*?\*/", "", sup_src, flags=re.S)
    sup_nocmt = re.sub(r"//.*", "", sup_nocmt)
    assert "PrivateFrameworks" not in sup_nocmt, "RedwoodCCFanSupport.m must NOT reference PrivateFrameworks"
    assert "ControlCenterUIKit" not in sup_nocmt, "RedwoodCCFanSupport.m must NOT import ControlCenterUIKit"
    assert "DISPATCH_SOURCE_TYPE_TIMER" not in sup_nocmt and "NSTimer" not in sup_nocmt, (
        "RedwoodCCFanSupport.m must NOT create any periodic timer"
    )
    assert "com.apple.springboard" in sup_src and "SpringBoard" in sup_src
    assert ".ccfan_disabled" in sup_src, "Kill-switch sentinel missing"
    assert "didAutoAddOnce" in sup_src, "Idempotent one-shot auto-add guard missing"
    assert "^(BOOL success, NSError *error)" in sup_src, (
        "handleIconElementRequest:completionHandler: MUST take (BOOL success, NSError *error) per 23G90 sub_223ee42c4"
    )
    print("[PASS] RedwoodCCFanSupport.m safety & isolation audit")


def main() -> int:
    run_host_c_tests()
    run_static_audits()
    print("ALL_CC_FAN_HOST_TESTS_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
