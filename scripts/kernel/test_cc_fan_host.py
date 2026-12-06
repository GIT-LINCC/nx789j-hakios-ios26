#!/usr/bin/env python3
"""Host ASan+UBSan unit tests and static redline audits for NX789J Control Center fan module & kernel policy.

Tests:
  1. Verbatim extracted kernel policy & dual thermal hysteresis helpers from
     patches/xnu-12377/added/bsd/dev/redwood_rm_fan.c under -O1 -g -Wall -Wextra -Werror
     -fsanitize=address,undefined:
       - Screen-off auto thermal mode follows battery + SoC dual curve & stops below hysteresis
       - Screen-off manual mode ignores thermal curve & screen state (constant 45/75/100/custom%)
       - Manual mode strictly overrides auto_mode even if both are non-zero
       - Idle poll cadence: OFF=10s, dark auto standby=5s, bright standby=1s
  2. Pure C state machine / telemetry parser / UI formatter / rw-fanctl validator
     (userland/cc_fan/rw_fan_core.h) covering 5-mode UI (Off / Smart Auto / Low 45% / Mid 75% / Max 100%)
     and custom manual duties.
  3. Kernel permission gate simulation (root & SpringBoard allowed, untrusted uid=501 EPERM,
     hw.nx789j_fan_invert stays strictly root-only).
  4. Static redline & lifecycle audits across redwood_rm_fan.c, RedwoodFanModule.m,
     RedwoodCCFanSupport.m, rw_fanctl.c, rw_fan_core.h, and build_cc_fan_module.py.
"""
from __future__ import annotations

import re
import shutil
import subprocess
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


def extract_between(text: str, start_marker: str, end_marker: str) -> str:
    i = text.index(start_marker)
    j = text.index(end_marker, i + len(start_marker))
    k = text.find("\n", j)
    return text[i : (len(text) if k < 0 else k + 1)]


HOST_C_HARNESS_TEMPLATE = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "rw_fan_core.h"

/* ---- Verbatim extracted kernel thermal curve + v54 policy helpers from redwood_rm_fan.c ---- */
__KERNEL_HELPERS__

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

static void test_v54_kernel_policy(void) {
    int bd = 0, sd = 0;

    /* 1. Manual constant speed ignores thermal curve AND screen on/off state */
    assert(fan_effective_duty_v54(45, 0, 0) == 45);
    assert(fan_effective_duty_v54(75, 0, 0) == 75);
    assert(fan_effective_duty_v54(100, 0, 0) == 100);
    assert(fan_effective_duty_v54(150, 0, 0) == 100);
    /* Even if auto_mode=2 & auto_duty=100 (hot), manual=45 stays strictly 45 (no thermal override!) */
    assert(fan_effective_duty_v54(45, 2, 100) == 45);
    /* Even if auto_mode=2 & auto_duty=0 (ice cold), manual=45 stays strictly 45 */
    assert(fan_effective_duty_v54(45, 2, 0) == 45);

    /* 2. Auto thermal mode (manual==0, auto_mode==2) follows dual curve & hysteresis regardless of screen */
    /* Cool start -> 0% */
    int d = fan_dual_thermal_curve_duty(2, 320, 480, &bd, &sd);
    assert(d == 0 && bd == 0 && sd == 0);
    assert(fan_effective_duty_v54(0, 2, d) == 0);

    /* Screen-off (or on) battery reaches 35.0 C -> starts at 50% */
    d = fan_dual_thermal_curve_duty(2, 350, 480, &bd, &sd);
    assert(d == 50 && bd == 50 && sd == 0);
    assert(fan_effective_duty_v54(0, 2, d) == 50);

    /* Battery cools to 34.0 C (within 2.0 C hysteresis > 33.0 C) -> keeps 50% */
    d = fan_dual_thermal_curve_duty(2, 340, 480, &bd, &sd);
    assert(d == 50);
    assert(fan_effective_duty_v54(0, 2, d) == 50);

    /* Battery cools to 33.0 C (<= 33.0 C) -> stops naturally to 0% */
    d = fan_dual_thermal_curve_duty(2, 330, 480, &bd, &sd);
    assert(d == 0 && bd == 0);
    assert(fan_effective_duty_v54(0, 2, d) == 0);

    /* SoC spike while battery cool (58 C -> 50%, 66 C -> 80%, 74 C -> 100%, hysteresis stop <= 54 C) */
    d = fan_dual_thermal_curve_duty(2, 300, 580, &bd, &sd);
    assert(d == 50 && fan_effective_duty_v54(0, 2, d) == 50);
    d = fan_dual_thermal_curve_duty(2, 300, 660, &bd, &sd);
    assert(d == 80 && fan_effective_duty_v54(0, 2, d) == 80);
    d = fan_dual_thermal_curve_duty(2, 300, 740, &bd, &sd);
    assert(d == 100 && fan_effective_duty_v54(0, 2, d) == 100);
    d = fan_dual_thermal_curve_duty(2, 300, 700, &bd, &sd); /* 4.0 C hysteresis keeps 100% */
    assert(d == 100);
    d = fan_dual_thermal_curve_duty(2, 300, 550, &bd, &sd); /* still > 54.0 C -> 50% */
    assert(d == 50);
    d = fan_dual_thermal_curve_duty(2, 300, 540, &bd, &sd); /* <= 54.0 C -> natural stop 0% */
    assert(d == 0 && fan_effective_duty_v54(0, 2, d) == 0);

    /* OFF mode always 0% even if auto_duty passed stale non-zero */
    assert(fan_effective_duty_v54(0, 0, 100) == 0);

    /* 3. Idle poll cadence (called when !g_running): OFF=10s, dark auto standby=5s, bright standby=1s */
    assert(fan_idle_wait_ms_v54(true,  0, 0) == 10000u);
    assert(fan_idle_wait_ms_v54(false, 0, 0) == 10000u);
    assert(fan_idle_wait_ms_v54(true,  1, 0) == 5000u);
    assert(fan_idle_wait_ms_v54(true,  2, 0) == 5000u);
    assert(fan_idle_wait_ms_v54(false, 1, 0) == 1000u);
    assert(fan_idle_wait_ms_v54(false, 2, 0) == 1000u);
}

static void test_stats_parsing(void) {
    rw_fan_telemetry_t t;

    /* Canonical Smart Auto running telemetry */
    const char *s1 =
        "ready=1 broken=0 duty=50 target=0 auto=2 auto_duty=50 running=1 "
        "dark_pause=0 rpm=12450 tach=83 batt_c=39 batt_dc=392 soc_dc=715 "
        "err=0 rail_on=1 gpio_on=1 spmi_wr=42 inv=1";
    assert(rw_fan_parse_stats(s1, &t));
    assert(t.valid && t.ready && !t.broken && t.running && !t.dark_pause);
    assert(t.duty == 50 && t.target_duty == 0 && t.auto_mode == 2 && t.auto_duty == 50);
    assert(t.rpm == 12450u && t.batt_c == 39 && t.batt_dc == 392 && t.soc_dc == 715);
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_PERF);
    assert(rw_fan_is_active(&t));
    assert(!rw_fan_is_manual_mode(rw_fan_classify_mode(&t)));

    /* Manual Low 45% / Mid 75% / Max 100% (even if auto_mode!=0, manual takes strict priority!) */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=45 target=45 auto=2 auto_duty=0 running=1 rpm=9800", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_LOW);
    assert(rw_fan_is_manual_mode(RW_FAN_MODE_LOW));

    assert(rw_fan_parse_stats("ready=1 broken=0 duty=75 target=75 auto=0 running=1 rpm=15800", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_MID);
    assert(rw_fan_is_manual_mode(RW_FAN_MODE_MID));

    assert(rw_fan_parse_stats("ready=1 broken=0 duty=100 target=100 auto=2 auto_duty=40 running=1 rpm=21800", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_MAX);
    assert(rw_fan_is_manual_mode(RW_FAN_MODE_MAX));

    /* Custom manual 65% */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=65 target=65 auto=0 running=1 rpm=14200", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_MANUAL);
    assert(rw_fan_is_active(&t) && rw_fan_is_manual_mode(RW_FAN_MODE_MANUAL));

    /* Legacy quiet auto=1 */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=40 target=0 auto=1 auto_duty=40 running=1 rpm=9200", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_QUIET);

    /* Off state */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=0 target=0 auto=0 running=0 rpm=0 batt_dc=310 soc_dc=412", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_OFF);
    assert(!rw_fan_is_active(&t));

    /* Out-of-range clamping & unknown extra keys ignored safely */
    const char *s6 = "foo=bar =bad key= ready=1 duty=180 target=-5 auto=99 running=0 rpm=0 verylongkeyname_01234567890123456789=1";
    assert(rw_fan_parse_stats(s6, &t));
    assert(t.duty == 100 && t.target_duty == 0 && t.auto_mode == 0);

    /* Corrupt / empty / NULL inputs */
    assert(!rw_fan_parse_stats(NULL, &t));
    assert(!rw_fan_parse_stats("", &t));
    assert(!rw_fan_parse_stats("garbage only no kv", &t));
    assert(!rw_fan_parse_stats("ready=1 duty=10", &t));
    assert(!rw_fan_parse_stats(s1, NULL));
}

static void test_mode_transitions_and_sysctl_order(void) {
    /* Single-tap toggle remembers Smart Auto OR any manual speed (Low/Mid/Max) */
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_PERF) == RW_FAN_MODE_PERF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_LOW)  == RW_FAN_MODE_LOW);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_MID)  == RW_FAN_MODE_MID);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_MAX)  == RW_FAN_MODE_MAX);
    /* Legacy QUIET or invalid saved mode upgrades cleanly to Smart Auto (PERF) */
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_QUIET)  == RW_FAN_MODE_PERF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_OFF)    == RW_FAN_MODE_PERF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_MANUAL) == RW_FAN_MODE_PERF);
    /* Any active mode toggles straight to OFF */
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_PERF, RW_FAN_MODE_PERF)   == RW_FAN_MODE_OFF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_LOW,  RW_FAN_MODE_LOW)    == RW_FAN_MODE_OFF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_MID,  RW_FAN_MODE_MID)    == RW_FAN_MODE_OFF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_MAX,  RW_FAN_MODE_MAX)    == RW_FAN_MODE_OFF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_MANUAL, RW_FAN_MODE_MID)  == RW_FAN_MODE_OFF);

    /* Memory of last ON mode */
    assert(rw_fan_remember_on_mode(RW_FAN_MODE_LOW, RW_FAN_MODE_PERF) == RW_FAN_MODE_LOW);
    assert(rw_fan_remember_on_mode(RW_FAN_MODE_MID, RW_FAN_MODE_LOW)  == RW_FAN_MODE_MID);
    assert(rw_fan_remember_on_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_MID)  == RW_FAN_MODE_MID);
    assert(rw_fan_remember_on_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_OFF)  == RW_FAN_MODE_PERF);

    /* Safe sysctl write ordering */
    int a = -1, d = -1;
    bool df = false;
    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_OFF,   &a, &d, &df) && a == 0 && d == 0   && df == false);
    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_QUIET, &a, &d, &df) && a == 1 && d == 0   && df == true);
    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_PERF,  &a, &d, &df) && a == 2 && d == 0   && df == true);
    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_LOW,   &a, &d, &df) && a == 0 && d == 45  && df == false);
    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_MID,   &a, &d, &df) && a == 0 && d == 75  && df == false);
    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_MAX,   &a, &d, &df) && a == 0 && d == 100 && df == false);
    assert(!rw_fan_mode_to_sysctls(RW_FAN_MODE_MANUAL, &a, &d, &df));
    assert(!rw_fan_mode_to_sysctls(RW_FAN_MODE_OFF, NULL, &d, &df));
}

static void test_formatters(void) {
    rw_fan_telemetry_t t;
    char buf[160];

    /* Smart Auto running */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=80 target=0 auto=2 running=1 dark_pause=0 rpm=16200 batt_dc=392 soc_dc=684",
        &t));
    rw_fan_format_compact_value(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "温控") != NULL && strstr(buf, "16200 RPM") != NULL);
    rw_fan_format_compact_value(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "Auto") != NULL && strstr(buf, "16200 RPM") != NULL);
    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "16200 RPM") != NULL && strstr(buf, "80% 温控") != NULL);
    assert(strstr(buf, "68.4") != NULL && strstr(buf, "39.2") != NULL);

    /* Manual Mid 75% constant */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=75 target=75 auto=0 running=1 dark_pause=0 rpm=15400 batt_dc=334 soc_dc=512",
        &t));
    rw_fan_format_compact_value(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "中速") != NULL && strstr(buf, "15400 RPM") != NULL);
    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "15400 RPM") != NULL && strstr(buf, "75% 恒速") != NULL);
    rw_fan_format_expanded_subtitle(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "75% Const") != NULL && strstr(buf, "SoC 51.2") != NULL && strstr(buf, "Batt 33.4") != NULL);

    /* Manual Low 45% */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=45 target=45 auto=0 running=1 rpm=9800", &t));
    rw_fan_format_compact_value(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "低速") != NULL && strstr(buf, "9800 RPM") != NULL);

    /* Legacy batt_c fallback */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=0 target=0 auto=2 running=0 rpm=0 batt_c=33", &t));
    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "温控待命") != NULL && strstr(buf, "33.0") != NULL);

    /* Fail-closed broken banner */
    assert(rw_fan_parse_stats("ready=1 broken=1 duty=0 target=0 auto=0 running=0 rpm=0", &t));
    rw_fan_format_compact_value(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "硬件保护") != NULL);
    rw_fan_format_expanded_subtitle(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "Fail-closed") != NULL);

    /* Tiny buffer boundary (ASan check) */
    char tiny[4];
    rw_fan_format_expanded_subtitle(&t, false, tiny, sizeof(tiny));
    assert(tiny[3] == '\0');
}

static void test_fanctl_args_strict(void) {
    int a, d;
    bool df;

    const char *ok_off[]   = {"rw-fanctl", "off"};
    const char *ok_auto[]  = {"rw-fanctl", "auto"};
    const char *ok_quiet[] = {"rw-fanctl", "quiet"};
    const char *ok_perf[]  = {"rw-fanctl", "perf"};
    const char *ok_low[]   = {"rw-fanctl", "low"};
    const char *ok_mid[]   = {"rw-fanctl", "mid"};
    const char *ok_max[]   = {"rw-fanctl", "max"};
    const char *ok_d0[]    = {"rw-fanctl", "duty", "0"};
    const char *ok_d55[]   = {"rw-fanctl", "duty", "55"};
    const char *ok_d100[]  = {"rw-fanctl", "duty", "100"};

    assert(rw_fanctl_parse_args(2, ok_off,   &a, &d, &df) && a == 0 && d == 0   && !df);
    assert(rw_fanctl_parse_args(2, ok_auto,  &a, &d, &df) && a == 2 && d == 0   &&  df);
    assert(rw_fanctl_parse_args(2, ok_quiet, &a, &d, &df) && a == 1 && d == 0   &&  df);
    assert(rw_fanctl_parse_args(2, ok_perf,  &a, &d, &df) && a == 2 && d == 0   &&  df);
    assert(rw_fanctl_parse_args(2, ok_low,   &a, &d, &df) && a == 0 && d == 45  && !df);
    assert(rw_fanctl_parse_args(2, ok_mid,   &a, &d, &df) && a == 0 && d == 75  && !df);
    assert(rw_fanctl_parse_args(2, ok_max,   &a, &d, &df) && a == 0 && d == 100 && !df);
    assert(rw_fanctl_parse_args(3, ok_d0,    &a, &d, &df) && a == 0 && d == 0   && !df);
    assert(rw_fanctl_parse_args(3, ok_d55,   &a, &d, &df) && a == 0 && d == 55  && !df);
    assert(rw_fanctl_parse_args(3, ok_d100,  &a, &d, &df) && a == 0 && d == 100 && !df);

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
    g_mock_uid = 0;
    strcpy(g_mock_proc, "sysctl");
    assert(mock_sysctl_write_gate(true) == 0);
    assert(mock_sysctl_write_gate(false) == 0);

    g_mock_uid = 501;
    strcpy(g_mock_proc, "SpringBoard");
    assert(mock_sysctl_write_gate(true) == 0);
    assert(mock_sysctl_write_gate(false) == 0);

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
    test_v54_kernel_policy();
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
    fan_src = FAN_C.read_text(encoding="utf-8")
    kernel_helpers = extract_between(
        fan_src,
        "static int\nfan_thermal_curve_duty(",
        "/* ---- End pure v54 fan policy ---- */",
    )
    harness_src = HOST_C_HARNESS_TEMPLATE.replace("__KERNEL_HELPERS__", kernel_helpers)

    with tempfile.TemporaryDirectory(prefix="cc_fan_host_test_") as td:
        td_path = Path(td)
        harness = td_path / "harness.c"
        exe = td_path / "harness"
        harness.write_text(harness_src, encoding="utf-8", newline="\n")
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
    print("[PASS] Host ASan+UBSan C tests (verbatim kernel v54 policy + rw_fan_core.h + permission gate)")


def run_static_audits() -> None:
    # 1. Pure LF across all touched/added files
    for p in (FAN_C, CORE_H, MODULE_M, SUPPORT_M, FANCTL_C, BUILD_PY, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r\n" not in raw, f"CRLF detected in {p}"
    print("[PASS] Pure LF check (0 CRLF)")

    # 2. redwood_rm_fan.c safety redlines + v54 policy + CTLFLAG_ANYBODY precision
    fan_src = FAN_C.read_text(encoding="utf-8")
    fan_nocmt = re.sub(r"/\*.*?\*/", "", fan_src, flags=re.S)
    fan_nocmt = re.sub(r"//.*", "", fan_nocmt)
    assert "ml_io_unmap(" not in fan_nocmt, "Forbidden ml_io_unmap() found in redwood_rm_fan.c"
    assert not re.search(r"\b(float|double)\b", fan_nocmt), "Forbidden FP type in redwood_rm_fan.c"
    assert "0x1ee" in fan_src.lower(), "PMIC 0x1ee hard-skip missing in redwood_rm_fan.c"
    assert "PPID_PM8550_FLASH" in fan_nocmt, "PPID_PM8550_FLASH hard-skip missing"
    assert "fan_fail_closed(" in fan_nocmt, "fail-closed handler missing"
    assert "void\nredwood_rm_fan_quiesce(void)" in fan_src, "quiesce hook missing"
    assert "void\nredwood_rm_fan_panel_wake(void)" in fan_src, "panel_wake hook missing"

    # v54: no unconditional dark-pause shutdown; preserve dark_pause=0 stats field for compat
    assert "g_paused_dark = true;" not in fan_nocmt, "Unconditional dark-screen fan stop MUST be removed in v54!"
    assert "dark_pause=%u" in fan_src, "dark_pause=%u telemetry field must stay for backward compatibility"
    assert "fan_effective_duty_v54(" in fan_nocmt, "fan_effective_duty_v54() missing from fan_thread"
    assert "fan_idle_wait_ms_v54(" in fan_nocmt, "fan_idle_wait_ms_v54() missing from fan_thread"

    assert "fan_write_caller_allowed" in fan_src, "SpringBoard caller guard missing"
    assert 'strcmp(pname, "SpringBoard") == 0' in fan_src, "Exact SpringBoard process guard missing"
    assert "suser(kauth_cred_get(), NULL) == 0" in fan_src, "Root suser guard missing"

    duty_decl = re.search(r"SYSCTL_PROC\([^;]*nx789j_fan_duty[^;]*\);", fan_src, re.S)
    auto_decl = re.search(r"SYSCTL_PROC\([^;]*nx789j_fan_auto[^;]*\);", fan_src, re.S)
    inv_decl = re.search(r"SYSCTL_PROC\([^;]*nx789j_fan_invert[^;]*\);", fan_src, re.S)
    assert duty_decl and "CTLFLAG_ANYBODY" in duty_decl.group(0), "nx789j_fan_duty missing CTLFLAG_ANYBODY"
    assert auto_decl and "CTLFLAG_ANYBODY" in auto_decl.group(0), "nx789j_fan_auto missing CTLFLAG_ANYBODY"
    assert inv_decl and "CTLFLAG_ANYBODY" not in inv_decl.group(0), "nx789j_fan_invert MUST stay root-only!"

    duty_fn = re.search(r"sysctl_nx789j_fan_duty\s*\([^)]*\)\s*\{.*?\n\}", fan_src, re.S)
    auto_fn = re.search(r"sysctl_nx789j_fan_auto\s*\([^)]*\)\s*\{.*?\n\}", fan_src, re.S)
    assert duty_fn and "fan_write_caller_allowed()" in duty_fn.group(0), "duty handler missing caller guard"
    assert auto_fn and "fan_write_caller_allowed()" in auto_fn.group(0), "auto handler missing caller guard"
    print("[PASS] redwood_rm_fan.c v54 policy, permission & hardware redlines")

    # 3. RedwoodFanModule.m 5-mode menu + zero-dark-screen-wakeup & UI architecture checks
    mod_src = MODULE_M.read_text(encoding="utf-8")
    assert "return 0x15ULL;" in mod_src, "supportedGridSizeClasses must be 0x15ULL (1x1|2x1|2x2)"
    assert "initWithContentModuleContext:" in mod_src, "contentViewControllerForContext: should create fresh VC"
    assert "self.minimumMenuItems = 5;" in mod_src and "self.visibleMenuItems = 5.0;" in mod_src, (
        "5-mode menu must set minimumMenuItems=5 & visibleMenuItems=5.0"
    )
    for item_id in ("rw.fan.off", "rw.fan.auto", "rw.fan.low", "rw.fan.mid", "rw.fan.max"):
        assert item_id in mod_src, f"Missing menu item {item_id}"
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
    trans_fn = re.search(
        r"-\s*\(void\)willTransitionToExpandedContentMode:\(BOOL\)expanded\s*\{.*?\n\}",
        mod_src,
        re.S,
    )
    assert trans_fn and "_startExpandedPollTimer" in trans_fn.group(0) and "_stopExpandedPollTimer" in trans_fn.group(0)
    assert "NSTimer" not in mod_src, "Do not use runloop NSTimer; use cancelable background dispatch_source"
    print("[PASS] RedwoodFanModule.m 5-mode menu & zero-wakeup timer audit")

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
