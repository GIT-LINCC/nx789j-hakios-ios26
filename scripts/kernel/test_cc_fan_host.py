#!/usr/bin/env python3
"""Host ASan+UBSan unit tests and static redline audits for NX789J Control Center fan module & Wave-6 kernel policy.

Tests:
  1. Verbatim extracted kernel thermal curves, v54 policy & Wave-6 adaptive high-load / acoustic
     smoothing helpers from patches/xnu-12377/added/bsd/dev/redwood_rm_fan.c under
     -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined:
       - EMA de-glitch filter (rejects 1 s transient SoC spikes, zero steady-state bias, emergency pass-through)
       - Continuous dual-sensor thermal curve (4K60 / 3D gaming / fast-charging feedforward / overheat 100%)
       - Acoustic slew-rate ramp (+8% up / -6% down / +20% urgent / 35% stiction floor / instant user OFF)
       - Dark-screen auto-stop & power-aware cadence (ramp 500ms, bright 1s, dark auto run 2s, dark manual 5s,
         warm dark standby 5s, cool dark auto backoff 10s, full OFF 10s)
       - Closed-loop multi-scenario dynamic simulation + 50,000-step randomized fuzz test
  2. Pure C state machine / telemetry parser (incl. want/ramp/chgr & RPM sanity clamp) / UI formatter /
     rw-fanctl validator (userland/cc_fan/rw_fan_core.h).
  3. Kernel permission gate simulation (root & SpringBoard allowed, untrusted uid=501 EPERM,
     hw.nx789j_fan_invert stays strictly root-only).
  4. Static redline & lifecycle audits across redwood_rm_fan.c, RedwoodFanModule.m,
     RedwoodCCFanSupport.m, rw_fanctl.c, rw_fan_core.h, and build_cc_fan_module.py.
"""
from __future__ import annotations

import json
import py_compile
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
VERIFY_LIVE_PY = CC_DIR / "verify_cc_fan_live.py"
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

/* ---- Verbatim extracted kernel thermal curves + v54 + Wave-6 helpers from redwood_rm_fan.c ---- */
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
    assert(fan_effective_duty_v54(45, 2, 100) == 45);
    assert(fan_effective_duty_v54(45, 2, 0) == 45);

    /* 2. Legacy dual discrete curve compatibility */
    int d = fan_dual_thermal_curve_duty(2, 320, 480, &bd, &sd);
    assert(d == 0 && bd == 0 && sd == 0 && fan_effective_duty_v54(0, 2, d) == 0);
    d = fan_dual_thermal_curve_duty(2, 350, 480, &bd, &sd);
    assert(d == 50 && bd == 50 && sd == 0 && fan_effective_duty_v54(0, 2, d) == 50);
    d = fan_dual_thermal_curve_duty(2, 340, 480, &bd, &sd);
    assert(d == 50 && fan_effective_duty_v54(0, 2, d) == 50);
    d = fan_dual_thermal_curve_duty(2, 330, 480, &bd, &sd);
    assert(d == 0 && bd == 0 && fan_effective_duty_v54(0, 2, d) == 0);
    assert(fan_effective_duty_v54(0, 0, 100) == 0);

    /* 3. v54 base idle poll cadence */
    assert(fan_idle_wait_ms_v54(true,  0, 0) == 10000u);
    assert(fan_idle_wait_ms_v54(false, 0, 0) == 10000u);
    assert(fan_idle_wait_ms_v54(true,  1, 0) == 5000u);
    assert(fan_idle_wait_ms_v54(true,  2, 0) == 5000u);
    assert(fan_idle_wait_ms_v54(false, 1, 0) == 1000u);
    assert(fan_idle_wait_ms_v54(false, 2, 0) == 1000u);
}

static void test_wave6_ema_and_adaptive_curve(void) {
    /* 1. Fast-charging classifier (PMIH010X CHGR_STATUS_1[2:0]) */
    assert(!fan_is_fast_charging_w6(-1));
    assert(!fan_is_fast_charging_w6(0));
    assert(!fan_is_fast_charging_w6(1));
    assert(!fan_is_fast_charging_w6(2));
    assert(fan_is_fast_charging_w6(3));
    assert(fan_is_fast_charging_w6(4));
    assert(fan_is_fast_charging_w6(5));
    assert(!fan_is_fast_charging_w6(6));
    assert(!fan_is_fast_charging_w6(7));

    /* 2. EMA de-glitch filter: ignores invalid, filters 1s +6C spike, converges cleanly, urgent bypass */
    int ema = -2730;
    ema = fan_temp_ema_step_w6(ema, -2730, -200, 1300, 860);
    assert(ema == -2730);
    ema = fan_temp_ema_step_w6(ema, 540, -200, 1300, 860);
    assert(ema == 540);
    /* 1-second transient SoC spike to 60.0 C -> EMA only lifts to 55.5 C (< 58 C start, zero false whine!) */
    int spiked = fan_temp_ema_step_w6(ema, 600, -200, 1300, 860);
    assert(spiked == 555);
    /* Corrupt reading ignored without disturbing filter */
    assert(fan_temp_ema_step_w6(spiked, 2500, -200, 1300, 860) == 555);
    /* Exact steady-state convergence without integer-truncation stall */
    int conv = 555;
    for (int i = 0; i < 32; i++) {
        conv = fan_temp_ema_step_w6(conv, 540, -200, 1300, 860);
    }
    assert(conv == 540);
    /* Emergency heat >= 86.0 C passes through immediately with zero lag */
    assert(fan_temp_ema_step_w6(540, 870, -200, 1300, 860) == 870);

    /* 3. Continuous Smart Auto (mode=2) curve: smooth monotonicity & no jarring +30% step jumps */
    bool ba = false, sa = false;
    assert(fan_adaptive_thermal_duty_w6(2, 310, 579, false, 1, &ba, &sa) == 0 && !ba && !sa);
    int prev = fan_adaptive_thermal_duty_w6(2, 310, 580, false, 1, &ba, &sa);
    assert(prev == 40 && !ba && sa);
    for (int soc = 585; soc <= 740; soc += 5) {
        int cur = fan_adaptive_thermal_duty_w6(2, 310, soc, false, 1, &ba, &sa);
        assert(cur >= prev && (cur - prev) <= 4); /* <=4% per 0.5 C: ultra-smooth! */
        prev = cur;
    }
    assert(prev == 100);
    /* Hysteresis hold down to 54.1 C -> 40%, clean natural stop at 54.0 C */
    assert(fan_adaptive_thermal_duty_w6(2, 310, 541, false, 1, &ba, &sa) == 40 && sa);
    assert(fan_adaptive_thermal_duty_w6(2, 310, 540, false, 1, &ba, &sa) == 0 && !sa);

    /* 4. Dual-sensor handoff: battery warm keeps fan running after SoC cools, then both stop cleanly */
    ba = false; sa = false;
    int d_both = fan_adaptive_thermal_duty_w6(2, 385, 660, false, 1, &ba, &sa);
    assert(ba && sa && d_both >= 70);
    /* SoC cools to 50 C (<=54 C -> releases SoC latch), battery still 38.5 C -> 70% held */
    int d_batt_only = fan_adaptive_thermal_duty_w6(2, 385, 500, false, 1, &ba, &sa);
    assert(ba && !sa && d_batt_only == 70);
    /* Battery cools to 33.5 C (hysteresis hold 40%), then 33.0 C -> clean 0% stop */
    assert(fan_adaptive_thermal_duty_w6(2, 335, 500, false, 1, &ba, &sa) == 40 && ba);
    assert(fan_adaptive_thermal_duty_w6(2, 330, 500, false, 1, &ba, &sa) == 0 && !ba);

    /* 5. Fast-charging feedforward & battery overheat safety */
    ba = false; sa = false;
    /* Cool battery (29 C) during fast charge stays silent 0% */
    assert(fan_adaptive_thermal_duty_w6(2, 290, 420, true, 1, &ba, &sa) == 0);
    /* At 34.0 C: normal mode is still 0%, fast-charge preemptively engages gentle 40% cooling */
    assert(fan_adaptive_thermal_duty_w6(2, 340, 420, false, 1, &ba, &sa) == 0);
    assert(fan_adaptive_thermal_duty_w6(2, 340, 420, true, 1, &ba, &sa) == 40 && ba);
    /* Unplug/cool to 32.0 C stops cleanly */
    assert(fan_adaptive_thermal_duty_w6(2, 320, 420, true, 1, &ba, &sa) == 0 && !ba);
    /* Battery overheat health flag forces 100% cooling immediately */
    assert(fan_adaptive_thermal_duty_w6(1, 410, 500, false, 2, &ba, &sa) == 100);
}

static void test_wave6_acoustic_ramp_and_cadence(void) {
    /* 1. Cold start 0% -> 100%: stiction kickstart 35%, then <= +8%/step until 100% */
    int duty = 0;
    int steps = 0;
    duty = fan_acoustic_ramp_step_w6(duty, 100, false, false);
    assert(duty == 35);
    while (duty < 100) {
        int next = fan_acoustic_ramp_step_w6(duty, 100, false, false);
        assert(next > duty && (next - duty) <= 8);
        duty = next;
        steps++;
        assert(steps <= 12);
    }
    assert(duty == 100 && steps == 9); /* 35->43->51->59->67->75->83->91->99->100 */

    /* 2. Ramp down 100% -> 45%: gentle -6%/step */
    steps = 0;
    while (duty > 45) {
        int next = fan_acoustic_ramp_step_w6(duty, 45, false, false);
        assert(next < duty && (duty - next) <= 6);
        duty = next;
        steps++;
        assert(steps <= 15);
    }
    assert(duty == 45);

    /* 3. Auto cooldown 80% -> 0%: glides down to 35% floor before clean shutoff */
    duty = 80;
    bool hit_floor = false;
    while (duty > 0) {
        int next = fan_acoustic_ramp_step_w6(duty, 0, false, false);
        if (next == 35) {
            hit_floor = true;
        }
        assert(next < duty);
        if (duty > 35) {
            assert((duty - next) <= 6 && next >= 35);
        } else {
            assert(next == 0);
        }
        duty = next;
    }
    assert(hit_floor && duty == 0);

    /* 4. Explicit user OFF (immediate_stop=true): instant 0% */
    assert(fan_acoustic_ramp_step_w6(100, 0, true, false) == 0);
    assert(fan_acoustic_ramp_step_w6(75, 0, true, false) == 0);

    /* 5. Emergency heat bypass: +20%/step rapid spin-up */
    assert(fan_acoustic_ramp_step_w6(35, 100, false, true) == 55);
    assert(fan_acoustic_ramp_step_w6(55, 100, false, true) == 75);
    assert(fan_acoustic_ramp_step_w6(75, 100, false, true) == 95);
    assert(fan_acoustic_ramp_step_w6(95, 100, false, true) == 100);

    /* 6. Low manual target (<35%) does not overshoot user request */
    assert(fan_acoustic_ramp_step_w6(0, 20, false, false) == 20);

    /* 7. Power-aware cadence */
    assert(fan_loop_wait_ms_w6(false, true,  true,  2, 0,  380, 650, false) == 500u);   /* ramping */
    assert(fan_loop_wait_ms_w6(true,  true,  true,  2, 0,  380, 650, false) == 500u);   /* dark ramping */
    assert(fan_loop_wait_ms_w6(false, true,  false, 2, 0,  380, 650, false) == 1000u);  /* bright run */
    assert(fan_loop_wait_ms_w6(true,  true,  false, 2, 0,  380, 650, false) == 2000u);  /* dark auto run (2x power save) */
    assert(fan_loop_wait_ms_w6(true,  true,  false, 0, 75, 320, 450, false) == 5000u);  /* dark manual constant (5x save) */
    assert(fan_loop_wait_ms_w6(true,  false, false, 2, 0,  330, 500, false) == 5000u);  /* dark warm auto standby */
    assert(fan_loop_wait_ms_w6(true,  false, false, 2, 0,  300, 400, false) == 10000u); /* dark cool auto backoff (0.1 Hz!) */
    assert(fan_loop_wait_ms_w6(true,  false, false, 2, 0,  300, 400, true)  == 5000u);  /* dark fast-charge stays alert 5s */
    assert(fan_loop_wait_ms_w6(true,  false, false, 0, 0,  380, 650, false) == 10000u); /* full OFF */
    assert(fan_loop_wait_ms_w6(false, false, false, 2, 0,  300, 400, false) == 1000u);  /* bright auto standby */
}

static void test_wave6_closed_loop_sim_and_fuzz(void) {
    /* Closed-loop scenario: 4K60/gaming load -> screen off -> cooldown -> auto stop -> 10s dark sleep */
    int batt_ema = -2730, soc_ema = -2730;
    bool ba = false, sa = false;
    int active = 0;
    int max_active_step = 0;
    bool reached_high_load = false;
    bool cooled_to_stop_dark = false;
    bool entered_10s_dark_sleep = false;

    for (int t = 0; t < 240; t++) {
        bool dark = (t >= 90);
        int raw_batt, raw_soc;
        if (t < 90) {
            /* Heavy 4K60 + gaming thermal ramp up */
            raw_batt = 320 + (t * 100) / 90; /* 32.0 -> 42.0 C */
            raw_soc  = 500 + (t * 260) / 90; /* 50.0 -> 76.0 C */
        } else {
            /* Screen off cooldown */
            int dt = t - 90;
            raw_batt = 420 - dt;             /* cools 12 C over 120 ticks -> 30.0 C */
            if (raw_batt < 290) raw_batt = 290;
            raw_soc = 760 - dt * 3;          /* cools quickly to 38.0 C */
            if (raw_soc < 380) raw_soc = 380;
        }
        batt_ema = fan_temp_ema_step_w6(batt_ema, raw_batt, -2000, 1200, 440);
        soc_ema  = fan_temp_ema_step_w6(soc_ema, raw_soc, -200, 1300, 860);
        int auto_d = fan_adaptive_thermal_duty_w6(2, batt_ema, soc_ema, false, 1, &ba, &sa);
        int want = fan_effective_duty_v54(0, 2, auto_d);
        int next = fan_acoustic_ramp_step_w6(active, want, false, false);
        if (active > 0 && next > 0) {
            int delta = (next > active) ? (next - active) : (active - next);
            if (delta > max_active_step) max_active_step = delta;
        }
        active = next;
        if (active >= 95) reached_high_load = true;
        uint32_t wait_ms = fan_loop_wait_ms_w6(dark, active > 0, active != want, 2, 0, batt_ema, soc_ema, false);
        if (dark && active == 0 && reached_high_load) {
            cooled_to_stop_dark = true;
            if (wait_ms == 10000u) entered_10s_dark_sleep = true;
        }
    }
    assert(reached_high_load && cooled_to_stop_dark && entered_10s_dark_sleep);
    assert(max_active_step <= 8);

    /* 50,000-step randomized fuzz invariant check under ASan+UBSan */
    uint32_t rng = 0xFA06C001u;
    int f_ema = -2730;
    int f_cur = 0;
    bool f_ba = false, f_sa = false;
    for (unsigned step = 0; step < 50000u; step++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        int mode = (int)(rng % 3u);
        int raw_b = (int)((rng >> 3) % 1600u) - 300;
        int raw_s = (int)((rng >> 14) % 1600u) - 300;
        bool fc = fan_is_fast_charging_w6((int)((rng >> 25) % 9u) - 1);
        int hlth = ((rng & 0x3ffu) == 0u) ? 2 : 1;
        bool dark = (rng & 1u) != 0u;
        bool imm = (mode == 0);
        bool urg = (raw_b >= 440 || raw_s >= 860 || hlth == 2);

        f_ema = fan_temp_ema_step_w6(f_ema, raw_s, -200, 1300, 860);
        int ad = fan_adaptive_thermal_duty_w6(mode, raw_b, f_ema, fc, hlth, &f_ba, &f_sa);
        assert(ad >= 0 && ad <= 100);
        int man = ((rng >> 28) == 0u) ? (int)((rng >> 8) % 101u) : 0;
        int want = fan_effective_duty_v54(man, mode, ad);
        assert(want >= 0 && want <= 100);
        int nxt = fan_acoustic_ramp_step_w6(f_cur, want, imm && man == 0, urg);
        assert(nxt >= 0 && nxt <= 100);
        if (f_cur > 0 && nxt > 0) {
            int diff = (nxt > f_cur) ? (nxt - f_cur) : (f_cur - nxt);
            assert(diff <= (urg ? 20 : 8));
        }
        uint32_t w = fan_loop_wait_ms_w6(dark, nxt > 0, nxt != want, mode, man, raw_b, f_ema, fc);
        assert(w >= 500u && w <= 10000u);
        f_cur = nxt;
    }
}

static void test_wave7_stall_detection_and_recovery(void) {
    struct fan_stall_fsm_w7 f;
    memset(&f, 0, sizeof(f));

    /* 0. NULL safety */
    assert(fan_stall_on_tach_w7(NULL, 100, 0u) == FAN_STALL_ACT_NONE);
    fan_stall_reset_w7(NULL, true);
    assert(fan_stall_tach_interval_ms_w7(NULL) == 10000u);
    assert(fan_stall_tach_interval_ms_w7(&f) == 10000u);

    /* 1. False-positive immunity: duty < 45% with repeated 0 RPM NEVER confirms, kicks, or trips */
    const int low_duties[] = {0, 10, 25, 35, 40, 44};
    for (size_t i = 0; i < sizeof(low_duties) / sizeof(low_duties[0]); i++) {
        for (int rep = 0; rep < 8; rep++) {
            assert(fan_stall_on_tach_w7(&f, low_duties[i], 0u) == FAN_STALL_ACT_NONE);
            assert(!f.stalled && !f.kicking && f.zero_streak == 0u && f.total_kicks == 0u);
            assert(fan_stall_tach_interval_ms_w7(&f) == 10000u);
        }
    }

    /* 2. Single transient 0-RPM glitch at >=45% -> CONFIRM (1.5s), then healthy RPM clears cleanly */
    assert(fan_stall_on_tach_w7(&f, 75, 0u) == FAN_STALL_ACT_CONFIRM);
    assert(f.zero_streak == 1u && !f.kicking && !f.stalled && f.total_kicks == 0u);
    assert(fan_stall_tach_interval_ms_w7(&f) == 1500u);
    assert(fan_stall_on_tach_w7(&f, 75, 14500u) == FAN_STALL_ACT_NONE);
    assert(f.zero_streak == 0u && !f.kicking && !f.stalled && f.total_kicks == 0u && f.total_recov == 0u);
    assert(fan_stall_tach_interval_ms_w7(&f) == 10000u);

    /* Duty dipping below 45% mid-confirm resets streak without false kick */
    assert(fan_stall_on_tach_w7(&f, 50, 0u) == FAN_STALL_ACT_CONFIRM);
    assert(f.zero_streak == 1u);
    assert(fan_stall_on_tach_w7(&f, 40, 0u) == FAN_STALL_ACT_NONE);
    assert(f.zero_streak == 0u && f.total_kicks == 0u && !f.stalled);

    /* 3. Sustained 0-RPM blockage at 45% -> Kick #1 -> Recovery */
    assert(fan_stall_on_tach_w7(&f, 45, 0u) == FAN_STALL_ACT_CONFIRM);
    assert(fan_stall_on_tach_w7(&f, 45, 0u) == FAN_STALL_ACT_KICK_RETRY);
    assert(f.kicking && f.kick_retries == 1u && f.total_kicks == 1u && f.zero_streak == 0u && !f.stalled);
    assert(fan_stall_tach_interval_ms_w7(&f) == 1500u);
    assert(fan_stall_on_tach_w7(&f, 100, 19200u) == FAN_STALL_ACT_NONE);
    assert(!f.kicking && f.kick_retries == 0u && f.total_recov == 1u && f.total_trips == 0u && !f.stalled);
    assert(fan_stall_tach_interval_ms_w7(&f) == 10000u);

    /* 4. Kick #1 fails -> Kick #2 -> Recovery on 2nd kick */
    assert(fan_stall_on_tach_w7(&f, 60, 0u) == FAN_STALL_ACT_CONFIRM);
    assert(fan_stall_on_tach_w7(&f, 60, 0u) == FAN_STALL_ACT_KICK_RETRY);
    assert(f.kicking && f.kick_retries == 1u && f.total_kicks == 2u);
    assert(fan_stall_on_tach_w7(&f, 100, 0u) == FAN_STALL_ACT_KICK_RETRY);
    assert(f.kicking && f.kick_retries == 2u && f.total_kicks == 3u && !f.stalled);
    assert(fan_stall_on_tach_w7(&f, 100, 20500u) == FAN_STALL_ACT_NONE);
    assert(!f.kicking && f.kick_retries == 0u && f.total_recov == 2u && !f.stalled);

    /* 5. Bounded retry exhaustion -> FAIL_CLOSED latch (no infinite retry loop!) */
    assert(fan_stall_on_tach_w7(&f, 100, 0u) == FAN_STALL_ACT_CONFIRM);
    assert(fan_stall_on_tach_w7(&f, 100, 0u) == FAN_STALL_ACT_KICK_RETRY);
    assert(f.kick_retries == 1u && f.total_kicks == 4u);
    assert(fan_stall_on_tach_w7(&f, 100, 0u) == FAN_STALL_ACT_KICK_RETRY);
    assert(f.kick_retries == 2u && f.total_kicks == 5u && !f.stalled);
    assert(fan_stall_on_tach_w7(&f, 100, 0u) == FAN_STALL_ACT_FAIL_CLOSED);
    assert(f.stalled && !f.kicking && f.total_kicks == 5u && f.total_trips == 1u);

    /* Stays strictly latched fail-closed without issuing further kicks */
    for (int i = 0; i < 5; i++) {
        assert(fan_stall_on_tach_w7(&f, 100, 0u) == FAN_STALL_ACT_FAIL_CLOSED);
        assert(f.stalled && f.total_kicks == 5u && f.total_trips == 1u);
    }

    /* Non-clearing reset (auto standby) MUST preserve stall latch */
    fan_stall_reset_w7(&f, false);
    assert(f.stalled);
    assert(fan_stall_on_tach_w7(&f, 75, 0u) == FAN_STALL_ACT_FAIL_CLOSED);

    /* Explicit user OFF reset clears stall latch while preserving lifetime telemetry counters */
    fan_stall_reset_w7(&f, true);
    assert(!f.stalled && !f.kicking && f.kick_retries == 0u && f.zero_streak == 0u);
    assert(f.total_kicks == 5u && f.total_recov == 2u && f.total_trips == 1u);
    assert(fan_stall_on_tach_w7(&f, 75, 15000u) == FAN_STALL_ACT_NONE);

    /* 6. 20,000-step randomized stall FSM fuzz under ASan+UBSan */
    struct fan_stall_fsm_w7 fz;
    memset(&fz, 0, sizeof(fz));
    uint32_t rng = 0x57A11007u;
    uint32_t prev_kicks = 0u;
    for (unsigned step = 0; step < 20000u; step++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        int duty = (int)(rng % 101u);
        uint32_t rpm = ((rng >> 8) % 3u == 0u) ? 0u : (5000u + ((rng >> 10) % 20000u));
        bool was_stalled = fz.stalled;
        enum fan_stall_action_w7 act = fan_stall_on_tach_w7(&fz, duty, rpm);
        assert(fz.kick_retries <= 2u);
        assert(fz.total_kicks >= prev_kicks);
        prev_kicks = fz.total_kicks;
        if (was_stalled) {
            assert(act == FAN_STALL_ACT_FAIL_CLOSED && fz.stalled);
        } else if (duty < 45) {
            assert(act == FAN_STALL_ACT_NONE && !fz.stalled);
        }
        uint32_t iv = fan_stall_tach_interval_ms_w7(&fz);
        assert(iv == 1500u || iv == 10000u);
        if (fz.stalled && ((rng >> 20) & 7u) == 0u) {
            fan_stall_reset_w7(&fz, true);
            assert(!fz.stalled);
        }
    }
}

static void test_wave8_degradation_wear_and_thrash(void) {
    struct fan_wear_w8 w;
    struct fan_thrash_w8 th;
    memset(&w, 0, sizeof(w));
    memset(&th, 0, sizeof(th));

    /* 0. Expected min RPM thresholds & NULL safety */
    assert(fan_expected_min_rpm_w8(0) == 0u);
    assert(fan_expected_min_rpm_w8(45) == 0u);
    assert(fan_expected_min_rpm_w8(69) == 0u);
    assert(fan_expected_min_rpm_w8(70) == 7000u);
    assert(fan_expected_min_rpm_w8(75) == 7500u);
    assert(fan_expected_min_rpm_w8(100) == 10000u);
    assert(fan_expected_min_rpm_w8(150) == 10000u);
    assert(!fan_wear_on_tach_w8(NULL, 100, 3000u, false, false));
    fan_wear_accum_spin_ns_w8(NULL, 1000000000ULL);
    assert(fan_wear_spin_minutes_w8(NULL) == 0u);
    assert(fan_thrash_check_start_w8(NULL, 1000ULL, false) == 0u);

    /* 1. False-positive immunity: duty < 70%, ramping, kicking, rpm=0, or <3 transient low samples */
    for (int i = 0; i < 6; i++) {
        assert(!fan_wear_on_tach_w8(&w, 65, 2500u, false, false));
        assert(!fan_wear_on_tach_w8(&w, 100, 2500u, true,  false));
        assert(!fan_wear_on_tach_w8(&w, 100, 2500u, false, true));
        assert(!fan_wear_on_tach_w8(&w, 100, 0u,    false, false));
        assert(!w.degraded && w.degraded_events == 0u);
    }
    assert(!fan_wear_on_tach_w8(&w, 75, 6200u, false, false) && w.low_rpm_streak == 1u);
    assert(!fan_wear_on_tach_w8(&w, 75, 6300u, false, false) && w.low_rpm_streak == 2u);
    assert(!fan_wear_on_tach_w8(&w, 75, 15500u, false, false) && w.low_rpm_streak == 0u && !w.degraded);

    /* 2. Sustained low-RPM intake-dust degradation (3 steady windows -> rising-edge true once) */
    assert(!fan_wear_on_tach_w8(&w, 75, 6200u, false, false));
    assert(!fan_wear_on_tach_w8(&w, 75, 6100u, false, false));
    assert(fan_wear_on_tach_w8(&w, 75, 6000u, false, false)); /* rising edge! */
    assert(w.degraded && w.degraded_events == 1u);
    assert(!fan_wear_on_tach_w8(&w, 75, 5900u, false, false)); /* no duplicate log edge */
    assert(w.degraded && w.degraded_events == 1u);

    /* 3. Hysteresis recovery: borderline 8000 RPM (< 7500+1000) stays degraded; 2x >=8500 auto-clears */
    assert(!fan_wear_on_tach_w8(&w, 75, 8000u, false, false) && w.degraded && w.healthy_streak == 0u);
    assert(!fan_wear_on_tach_w8(&w, 75, 15200u, false, false) && w.degraded && w.healthy_streak == 1u);
    assert(!fan_wear_on_tach_w8(&w, 75, 15400u, false, false) && !w.degraded && w.healthy_streak == 0u);

    /* 4. RAM-only spin wear accumulation, clock-jump clamp & overflow saturation */
    for (int i = 0; i < 40; i++) {
        fan_wear_accum_spin_ns_w8(&w, 1500000000ULL); /* 1.5 s * 40 = 60.0 s */
    }
    assert(w.spin_sec == 60u && w.spin_rem_ns == 0ULL && fan_wear_spin_minutes_w8(&w) == 1u);
    /* 1-hour suspend jump clamped to 60 s max per step */
    fan_wear_accum_spin_ns_w8(&w, 3600ULL * 1000000000ULL);
    assert(w.spin_sec == 120u && fan_wear_spin_minutes_w8(&w) == 2u);
    /* Saturation at UINT32_MAX without UB wrap */
    w.spin_sec = 0xffffffffu - 10u;
    fan_wear_accum_spin_ns_w8(&w, 30ULL * 1000000000ULL);
    assert(w.spin_sec == 0xffffffffu);

    /* 5. High-frequency toggle-thrash protection */
    assert(fan_thrash_check_start_w8(&th, 1000ULL, false) == 0u);
    fan_thrash_record_start_w8(&th, 1000ULL);
    fan_thrash_on_stop_w8(&th, 1200ULL);
    /* Immediate restart 150 ms after stop -> held for remaining 350 ms */
    assert(fan_thrash_check_start_w8(&th, 1350ULL, false) == 350u && th.suppressed == 1u);
    /* Emergency heat ALWAYS bypasses holdoff */
    assert(fan_thrash_check_start_w8(&th, 1350ULL, true) == 0u && th.suppressed == 1u);
    /* After 500 ms settle gap -> permitted cleanly */
    assert(fan_thrash_check_start_w8(&th, 1700ULL, false) == 0u);

    /* Burst escalation: 6 cold starts inside 30 s escalates min gap from 500 ms -> 3000 ms */
    memset(&th, 0, sizeof(th));
    uint64_t t_ms = 10000ULL;
    for (int k = 0; k < 6; k++) {
        assert(fan_thrash_check_start_w8(&th, t_ms, false) == 0u);
        fan_thrash_record_start_w8(&th, t_ms);
        fan_thrash_on_stop_w8(&th, t_ms + 200ULL);
        t_ms += 800ULL; /* 600 ms gap > 500 ms normal */
    }
    assert(th.win_starts == 6u && th.suppressed == 0u);
    /* 7th start 600 ms after last stop (last_stop = 14200, now = 14800) -> 3000 ms burst cooldown -> 2400 ms wait */
    assert(fan_thrash_check_start_w8(&th, t_ms, false) == 2400u && th.suppressed == 1u);
    /* Waiting full 3000 ms passes */
    assert(fan_thrash_check_start_w8(&th, t_ms + 2400ULL, false) == 0u);
    /* After 30 s window expires -> burst counter resets back to 500 ms normal settle */
    fan_thrash_on_stop_w8(&th, 50000ULL);
    assert(fan_thrash_check_start_w8(&th, 50600ULL, false) == 0u && th.win_starts == 0u);

    /* 6. 20,000-step randomized Wave-8 fuzz under ASan+UBSan */
    struct fan_wear_w8 fw;
    struct fan_thrash_w8 ft;
    memset(&fw, 0, sizeof(fw));
    memset(&ft, 0, sizeof(ft));
    uint32_t rng = 0xFA08D057u;
    uint32_t prev_sec = 0u, prev_sup = 0u;
    uint64_t sim_ms = 1000ULL;
    for (unsigned step = 0; step < 20000u; step++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        int duty = (int)(rng % 101u);
        uint32_t rpm = (rng >> 8) % 24000u;
        bool ramp = ((rng >> 22) & 3u) == 0u;
        bool kick = ((rng >> 24) & 7u) == 0u;
        bool edge = fan_wear_on_tach_w8(&fw, duty, rpm, ramp, kick);
        if (duty < 70 || ramp || kick || rpm == 0u) {
            assert(!edge);
        }
        fan_wear_accum_spin_ns_w8(&fw, (uint64_t)((rng % 90u) * 100000000ULL));
        assert(fw.spin_sec >= prev_sec);
        prev_sec = fw.spin_sec;

        sim_ms += (uint64_t)(rng % 1200u);
        bool urg = ((rng >> 28) & 7u) == 0u;
        uint32_t hold = fan_thrash_check_start_w8(&ft, sim_ms, urg);
        assert(hold <= 3000u);
        assert(ft.suppressed >= prev_sup);
        prev_sup = ft.suppressed;
        if (urg) {
            assert(hold == 0u);
        }
        if (hold == 0u) {
            fan_thrash_record_start_w8(&ft, sim_ms);
            fan_thrash_on_stop_w8(&ft, sim_ms + 50ULL);
        }
    }
}

static void test_wave9_low_battery_cap(void) {
    bool lb = false;

    /* 1. Unknown or normal SOC never caps */
    assert(fan_low_batt_cap_w9(85, -1,  false, false, &lb) == 85 && !lb);
    assert(fan_low_batt_cap_w9(85, 101, false, false, &lb) == 85 && !lb);
    assert(fan_low_batt_cap_w9(85, 50,  false, false, &lb) == 85 && !lb);
    assert(fan_low_batt_cap_w9(85, 16,  false, false, &lb) == 85 && !lb);

    /* 2. Unplugged SOC <= 15% engages 65% gentle cap on high auto duty, preserves <=65% */
    assert(fan_low_batt_cap_w9(85,  15, false, false, &lb) == 65 && lb);
    assert(fan_low_batt_cap_w9(100, 12, false, false, &lb) == 65 && lb);
    assert(fan_low_batt_cap_w9(50,  12, false, false, &lb) == 50 && lb);
    assert(fan_low_batt_cap_w9(0,   12, false, false, &lb) == 0  && lb);

    /* 3. Hysteresis holds at 16..17% (zero chatter), releases cleanly at >= 18% */
    assert(fan_low_batt_cap_w9(80, 16, false, false, &lb) == 65 && lb);
    assert(fan_low_batt_cap_w9(80, 17, false, false, &lb) == 65 && lb);
    assert(fan_low_batt_cap_w9(80, 18, false, false, &lb) == 80 && !lb);

    /* 4. Emergency overheat ALWAYS bypasses cap straight to 100% */
    assert(fan_low_batt_cap_w9(90,  10, false, false, &lb) == 65  && lb);
    assert(fan_low_batt_cap_w9(100, 10, false, true,  &lb) == 100 && lb);
    assert(fan_low_batt_cap_w9(90,  10, false, false, &lb) == 65  && lb);

    /* 5. Charger attach immediately releases low-battery cap */
    assert(fan_low_batt_cap_w9(95, 10, true, false, &lb) == 95 && !lb);

    /* 6. Manual user speed stays 100% respected regardless of low-battery auto cap */
    int capped = fan_low_batt_cap_w9(90, 10, false, false, &lb);
    assert(capped == 65 && lb);
    assert(fan_effective_duty_v54(100, 0, capped) == 100);
    assert(fan_effective_duty_v54(75,  0, capped) == 75);

    /* 7. 10,000-step randomized Wave-9 fuzz */
    bool flb = false;
    uint32_t rng = 0xBA770009u;
    for (unsigned step = 0; step < 10000u; step++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        int duty = (int)(rng % 101u);
        int soc = (int)((rng >> 7) % 110u) - 5;
        bool chg = ((rng >> 16) & 3u) == 0u;
        bool urg = ((rng >> 18) & 15u) == 0u;
        int out = fan_low_batt_cap_w9(duty, soc, chg, urg, &flb);
        assert(out >= 0 && out <= 100);
        if (chg || soc < 0 || soc > 100) {
            assert(!flb && out == duty);
        }
        if (urg) {
            assert(out == duty);
        } else if (flb) {
            assert(out <= 65);
        }
    }
}

static void test_wave11_mode_aware_acoustic_ramp(void) {
    /* 1. Quiet Auto (auto_mode=1): softer +5% up / -4% down */
    int d = fan_acoustic_ramp_step_w11(0, 55, 1, 0, false, false);
    assert(d == 35);
    assert(fan_acoustic_ramp_step_w11(35, 55, 1, 0, false, false) == 40);
    assert(fan_acoustic_ramp_step_w11(40, 55, 1, 0, false, false) == 45);
    assert(fan_acoustic_ramp_step_w11(45, 55, 1, 0, false, false) == 50);
    assert(fan_acoustic_ramp_step_w11(50, 55, 1, 0, false, false) == 55);
    /* Gentle -4% cooldown down to 35% floor, then clean 0% shutoff */
    assert(fan_acoustic_ramp_step_w11(55, 0, 1, 0, false, false) == 51);
    assert(fan_acoustic_ramp_step_w11(51, 0, 1, 0, false, false) == 47);
    assert(fan_acoustic_ramp_step_w11(38, 0, 1, 0, false, false) == 35);
    assert(fan_acoustic_ramp_step_w11(35, 0, 1, 0, false, false) == 0);

    /* 2. Smart Auto (auto_mode=2): +12% fast surge when target>=75 & gap>25, landing at +8% */
    d = fan_acoustic_ramp_step_w11(0, 100, 2, 0, false, false);
    assert(d == 35);
    d = fan_acoustic_ramp_step_w11(d, 100, 2, 0, false, false); assert(d == 47); /* +12 */
    d = fan_acoustic_ramp_step_w11(d, 100, 2, 0, false, false); assert(d == 59); /* +12 */
    d = fan_acoustic_ramp_step_w11(d, 100, 2, 0, false, false); assert(d == 71); /* +12 */
    d = fan_acoustic_ramp_step_w11(d, 100, 2, 0, false, false); assert(d == 83); /* +12 (gap=29>25) */
    d = fan_acoustic_ramp_step_w11(d, 100, 2, 0, false, false); assert(d == 91); /* +8  (gap=17<=25) */
    d = fan_acoustic_ramp_step_w11(d, 100, 2, 0, false, false); assert(d == 99); /* +8 */
    d = fan_acoustic_ramp_step_w11(d, 100, 2, 0, false, false); assert(d == 100);
    /* Moderate Smart Auto rise (+8%) and smooth cooldown (-6%) */
    assert(fan_acoustic_ramp_step_w11(40, 60, 2, 0, false, false) == 48);
    assert(fan_acoustic_ramp_step_w11(80, 40, 2, 0, false, false) == 74);

    /* 3. Manual constant (manual>0): responsive +10% / -8% */
    assert(fan_acoustic_ramp_step_w11(35, 100, 0, 100, false, false) == 45);
    assert(fan_acoustic_ramp_step_w11(100, 45, 0, 45, false, false) == 92);

    /* 4. Emergency overheat (+20%) & explicit user OFF (instant 0%) across all modes */
    assert(fan_acoustic_ramp_step_w11(35, 100, 1, 0, false, true) == 55);
    assert(fan_acoustic_ramp_step_w11(35, 100, 2, 0, false, true) == 55);
    assert(fan_acoustic_ramp_step_w11(100, 0, 1, 0, true, false) == 0);
    assert(fan_acoustic_ramp_step_w11(100, 0, 2, 0, true, false) == 0);

    /* 5. 20,000-step randomized Wave-11 slew invariant fuzz */
    uint32_t rng = 0xAC05110Bu;
    int cur = 0;
    for (unsigned step = 0; step < 20000u; step++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        int auto_m = (int)(rng % 3u);
        int man = ((rng >> 4) % 4u == 0u) ? (int)((rng >> 8) % 101u) : 0;
        int tgt = (int)((rng >> 16) % 101u);
        bool imm = (tgt == 0) && (((rng >> 24) & 1u) != 0u);
        bool emg = ((rng >> 25) & 7u) == 0u;
        int nxt = fan_acoustic_ramp_step_w11(cur, tgt, auto_m, man, imm, emg);
        assert(nxt >= 0 && nxt <= 100);
        if (cur > 0 && nxt > 0) {
            int max_up = emg ? 20 : (man > 0 ? 10 : (auto_m == 1 ? 5 : 12));
            int max_dn = man > 0 ? 8 : (auto_m == 1 ? 4 : 6);
            if (nxt > cur) assert((nxt - cur) <= max_up);
            if (nxt < cur) assert((cur - nxt) <= max_dn);
        }
        cur = nxt;
    }

    /* 6. Emit real C->Python NDJSON time-series driven by fan_acoustic_ramp_step_w11() */
    printf("SERIES_E2E_BEGIN\n");
    int s_duty = 0;
    int s_targets[] = {55, 55, 55, 55, 55, 55, 0, 0, 0, 0, 0, 0};
    for (size_t i = 0; i < sizeof(s_targets) / sizeof(s_targets[0]); i++) {
        s_duty = fan_acoustic_ramp_step_w11(s_duty, s_targets[i], 1, 0, false, false);
        char raw[256];
        char jbuf[1024];
        rw_fan_telemetry_t tm;
        (void)snprintf(raw, sizeof(raw),
            "ready=1 broken=0 duty=%d target=0 auto=1 auto_duty=%d running=%u dark_pause=0 "
            "rpm=%u starts=1 stops=%u batt_dc=360 soc_dc=620 err=0 want=%d ramp=%u chgr=0 "
            "stall=0 kicks=0 recov=0 degraded=0 spin_min=%u thrash=0 lowbatt=0 batt_soc=70",
            s_duty, s_targets[i], s_duty > 0 ? 1u : 0u,
            (unsigned)(s_duty * 210), (s_duty == 0 && i > 0) ? 1u : 0u,
            s_targets[i], (s_duty != s_targets[i]) ? 1u : 0u, (unsigned)(i / 4u));
        assert(rw_fan_parse_stats(raw, &tm));
        rw_fan_format_json_report(&tm, jbuf, sizeof(jbuf));
        fputs(jbuf, stdout);
    }
    printf("SERIES_E2E_END\n");
}

static void test_wave12_combined_alarms_multisize_and_lifecycle(void) {
    rw_fan_telemetry_t t;
    char compact[96];
    char expanded[160];

    /* 1. Combined alarm precedence: FAULT > STALLED > DEGRADED > OK (low_batt_cap non-fatal) */
    assert(rw_fan_parse_stats(
        "ready=1 broken=1 duty=0 target=75 auto=0 running=0 rpm=0 batt_dc=400 soc_dc=750 "
        "stall=1 kicks=2 degraded=1 lowbatt=1 batt_soc=12", &t));
    assert(strcmp(rw_fan_health_label(&t), "FAULT") == 0);
    rw_fan_format_compact_value(&t, true, compact, sizeof(compact));
    assert(strstr(compact, "硬件保护") != NULL && strlen(compact) < 40u);
    rw_fan_format_expanded_subtitle(&t, false, expanded, sizeof(expanded));
    assert(strstr(expanded, "Fail-closed") != NULL);

    /* STALLED + DEGRADED + LOW_BATT: STALLED wins cleanly, no suffix collision, live temps preserved */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=0 target=0 auto=2 running=0 rpm=0 batt_dc=395 soc_dc=720 "
        "stall=1 kicks=2 degraded=1 lowbatt=1 batt_soc=13", &t));
    assert(strcmp(rw_fan_health_label(&t), "STALLED") == 0);
    rw_fan_format_compact_value(&t, true, compact, sizeof(compact));
    assert(strstr(compact, "堵转保护") != NULL && strlen(compact) < 40u);
    rw_fan_format_expanded_subtitle(&t, true, expanded, sizeof(expanded));
    assert(strstr(expanded, "堵转断电") != NULL && strstr(expanded, "72.0") != NULL);
    assert(strstr(expanded, "建议清灰") == NULL && strstr(expanded, "低电限幅") == NULL);

    /* DEGRADED + LOW_BATT + OVERHEAT BYPASS (100% duty, soc_dc=880): keeps cooling & flags duct */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=100 want=100 target=0 auto=2 auto_duty=100 running=1 rpm=8900 "
        "batt_dc=430 soc_dc=880 stall=0 degraded=1 lowbatt=1 batt_soc=11", &t));
    assert(strcmp(rw_fan_health_label(&t), "DEGRADED") == 0);
    assert(strcmp(rw_fan_health_advice(&t), "low_rpm_at_high_duty_inspect_intake_dust") == 0);
    rw_fan_format_expanded_subtitle(&t, true, expanded, sizeof(expanded));
    assert(strstr(expanded, "8900 RPM") != NULL && strstr(expanded, "建议清灰") != NULL);
    assert(strstr(expanded, "低电限幅") == NULL && strstr(expanded, "88.0") != NULL);

    /* 2. Multi-size (1x1 / 2x1 / 2x2) compact & expanded buffer bounds across all modes (zh + en) */
    const char *all_mode_stats[] = {
        "ready=1 broken=0 duty=0 target=0 auto=0 running=0 rpm=0 batt_dc=310 soc_dc=420",
        "ready=1 broken=0 duty=45 target=0 auto=1 running=1 rpm=9600 batt_dc=385 soc_dc=690",
        "ready=1 broken=0 duty=65 want=65 target=0 auto=2 running=1 rpm=14200 batt_dc=395 soc_dc=720 lowbatt=1 batt_soc=14",
        "ready=1 broken=0 duty=45 target=45 auto=0 running=1 rpm=9800 batt_dc=330 soc_dc=510",
        "ready=1 broken=0 duty=75 target=75 auto=0 running=1 rpm=15800 batt_dc=350 soc_dc=580",
        "ready=1 broken=0 duty=100 target=100 auto=0 running=1 rpm=22500 batt_dc=410 soc_dc=780",
        "ready=1 broken=0 duty=60 target=60 auto=0 running=1 rpm=13100 batt_dc=340 soc_dc=540",
        "ready=0 broken=0 duty=0 target=0 auto=0 running=0 rpm=0",
    };
    for (size_t i = 0; i < sizeof(all_mode_stats) / sizeof(all_mode_stats[0]); i++) {
        assert(rw_fan_parse_stats(all_mode_stats[i], &t));
        for (int zh = 0; zh <= 1; zh++) {
            rw_fan_format_compact_value(&t, zh != 0, compact, sizeof(compact));
            rw_fan_format_expanded_subtitle(&t, zh != 0, expanded, sizeof(expanded));
            assert(compact[0] != '\0' && strlen(compact) < 64u);
            assert(expanded[0] != '\0' && strlen(expanded) < 140u);
            char tiny1[1] = {'x'};
            rw_fan_format_compact_value(&t, zh != 0, tiny1, sizeof(tiny1));
            assert(tiny1[0] == '\0');
        }
    }

    /* 3. Closed-loop lifecycle: dark 10s sleep -> wake -> +12% surge -> low-batt cap -> overheat bypass -> stall -> OFF reset */
    bool ba = false, sa = false, lb = false;
    struct fan_stall_fsm_w7 st;
    struct fan_wear_w8 wr;
    memset(&st, 0, sizeof(st));
    memset(&wr, 0, sizeof(wr));

    /* Stage A: dark screen cool auto standby -> 10s deep sleep */
    assert(fan_loop_wait_ms_w6(true, false, false, 2, 0, 300, 420, false) == 10000u);

    /* Stage B: wake + high-load 4K60 surge (SoC 74 C -> auto_duty 100%) -> +12% fast climb */
    int ad = fan_adaptive_thermal_duty_w6(2, 390, 740, false, 1, &ba, &sa);
    assert(ad == 100);
    int cur = fan_acoustic_ramp_step_w11(0, ad, 2, 0, false, false);
    assert(cur == 35);
    cur = fan_acoustic_ramp_step_w11(cur, ad, 2, 0, false, false); assert(cur == 47);
    cur = fan_acoustic_ramp_step_w11(cur, ad, 2, 0, false, false); assert(cur == 59);
    cur = fan_acoustic_ramp_step_w11(cur, ad, 2, 0, false, false); assert(cur == 71);
    cur = fan_acoustic_ramp_step_w11(cur, ad, 2, 0, false, false); assert(cur == 83);

    /* Stage C: battery drops to 14% unplugged -> gentle 65% cap & -6% glide down */
    int capped = fan_low_batt_cap_w9(ad, 14, false, false, &lb);
    assert(capped == 65 && lb);
    cur = fan_acoustic_ramp_step_w11(cur, capped, 2, 0, false, false); assert(cur == 77);
    cur = fan_acoustic_ramp_step_w11(cur, capped, 2, 0, false, false); assert(cur == 71);
    cur = fan_acoustic_ramp_step_w11(cur, capped, 2, 0, false, false); assert(cur == 65);

    /* Stage D: sudden SoC 88 C overheat bypass -> straight to 100% at +20%/tick despite 14% SOC */
    int ovh = fan_low_batt_cap_w9(100, 14, false, true, &lb);
    assert(ovh == 100 && lb);
    cur = fan_acoustic_ramp_step_w11(cur, ovh, 2, 0, false, true); assert(cur == 85);
    cur = fan_acoustic_ramp_step_w11(cur, ovh, 2, 0, false, true); assert(cur == 100);

    /* Stage E: sudden mechanical blockage (0 RPM) -> 2 bounded kicks -> fail-closed 0% */
    assert(fan_stall_on_tach_w7(&st, cur, 0u) == FAN_STALL_ACT_CONFIRM);
    assert(fan_stall_on_tach_w7(&st, cur, 0u) == FAN_STALL_ACT_KICK_RETRY);
    assert(fan_stall_on_tach_w7(&st, 100, 0u) == FAN_STALL_ACT_KICK_RETRY);
    assert(fan_stall_on_tach_w7(&st, 100, 0u) == FAN_STALL_ACT_FAIL_CLOSED);
    assert(st.stalled && st.total_kicks == 2u);
    cur = fan_acoustic_ramp_step_w11(cur, 0, 2, 0, true, false);
    assert(cur == 0);

    /* Stage F: explicit user OFF clears stall latch cleanly */
    fan_stall_reset_w7(&st, true);
    assert(!st.stalled);
}

static void test_stats_parsing(void) {
    rw_fan_telemetry_t t;

    /* Canonical Wave-6/7 Smart Auto running telemetry with want/ramp/chgr/stall/kicks/recov */
    const char *s1 =
        "ready=1 broken=0 duty=52 target=0 auto=2 auto_duty=74 running=1 "
        "dark_pause=0 rpm=12450 pulses=83 batt_c=39 batt_dc=392 soc_dc=715 "
        "err=0 want=74 ramp=1 chgr=1 stall=0 kicks=1 recov=1 inv=1";
    assert(rw_fan_parse_stats(s1, &t));
    assert(t.valid && t.ready && !t.broken && !t.stalled && t.running && !t.dark_pause);
    assert(t.duty == 52 && t.want_duty == 74 && t.ramping && t.fast_charging);
    assert(t.stall_kicks == 1u && t.stall_recov == 1u);
    assert(strcmp(rw_fan_health_label(&t), "OK") == 0);
    assert(t.target_duty == 0 && t.auto_mode == 2 && t.auto_duty == 74);
    assert(t.rpm == 12450u && t.batt_c == 39 && t.batt_dc == 392 && t.soc_dc == 715);
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_PERF);
    assert(rw_fan_is_active(&t));
    assert(!rw_fan_is_manual_mode(rw_fan_classify_mode(&t)));

    /* Wave-7 latched stall protection telemetry */
    const char *s_stall =
        "ready=1 broken=0 duty=0 target=75 auto=0 auto_duty=0 running=0 "
        "dark_pause=0 rpm=0 batt_dc=385 soc_dc=650 err=0 want=0 ramp=0 chgr=0 stall=1 kicks=2 recov=0";
    assert(rw_fan_parse_stats(s_stall, &t));
    assert(t.valid && t.ready && !t.broken && t.stalled && !t.running && !t.ramping);
    assert(t.stall_kicks == 2u && t.stall_recov == 0u);
    assert(strcmp(rw_fan_health_label(&t), "STALLED") == 0);

    /* Wave-8 degraded low-RPM + wear + thrash telemetry */
    const char *s_deg =
        "ready=1 broken=0 duty=75 target=75 auto=0 auto_duty=0 running=1 "
        "dark_pause=0 rpm=5800 starts=14 stops=13 batt_dc=385 soc_dc=650 err=0 "
        "want=75 ramp=0 chgr=0 stall=0 kicks=0 recov=0 degraded=1 spin_min=42 thrash=3";
    assert(rw_fan_parse_stats(s_deg, &t));
    assert(t.valid && t.ready && !t.broken && !t.stalled && t.degraded);
    assert(t.starts == 14u && t.stops == 13u && t.spin_minutes == 42u && t.thrash_suppressed == 3u);
    assert(strcmp(rw_fan_health_label(&t), "DEGRADED") == 0);
    assert(strcmp(rw_fan_health_advice(&t), "low_rpm_at_high_duty_inspect_intake_dust") == 0);

    /* Health labels for fault & unavailable */
    assert(rw_fan_parse_stats("ready=1 broken=1 duty=0 target=0 auto=0 running=0 rpm=0", &t));
    assert(strcmp(rw_fan_health_label(&t), "FAULT") == 0);
    assert(rw_fan_parse_stats("ready=0 broken=0 duty=0 target=0 auto=0 running=0 rpm=0", &t));
    assert(strcmp(rw_fan_health_label(&t), "UNAVAILABLE") == 0);
    assert(strcmp(rw_fan_health_label(NULL), "UNAVAILABLE") == 0);

    /* Backward compatibility: legacy stats without want/ramp/chgr/stall defaults cleanly */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=45 target=45 auto=0 running=1 rpm=9800", &t));
    assert(t.want_duty == 45 && !t.ramping && !t.fast_charging && !t.stalled && t.stall_kicks == 0u);
    assert(strcmp(rw_fan_health_label(&t), "OK") == 0);
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_LOW);

    /* Manual Low 45% / Mid 75% / Max 100% (manual takes strict priority even if auto!=0) */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=45 target=45 auto=2 auto_duty=0 running=1 rpm=9800", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_LOW && rw_fan_is_manual_mode(RW_FAN_MODE_LOW));

    assert(rw_fan_parse_stats("ready=1 broken=0 duty=75 target=75 auto=0 running=1 rpm=15800", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_MID && rw_fan_is_manual_mode(RW_FAN_MODE_MID));

    assert(rw_fan_parse_stats("ready=1 broken=0 duty=100 target=100 auto=2 auto_duty=40 running=1 rpm=21800", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_MAX && rw_fan_is_manual_mode(RW_FAN_MODE_MAX));

    /* Custom manual 65% */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=65 target=65 auto=0 running=1 rpm=14200", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_MANUAL && rw_fan_is_active(&t));

    /* Insane tach noise RPM clamped to RW_FAN_RPM_MAX_SANE (60000) */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=50 target=0 auto=2 running=1 rpm=999999", &t));
    assert(t.rpm == RW_FAN_RPM_MAX_SANE);

    /* Legacy quiet auto=1 */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=40 target=0 auto=1 auto_duty=40 running=1 rpm=9200", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_QUIET);

    /* Off state */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=0 target=0 auto=0 running=0 rpm=0 batt_dc=310 soc_dc=412", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_OFF && !rw_fan_is_active(&t));

    /* Out-of-range clamping & unknown extra keys ignored safely */
    const char *s6 = "foo=bar =bad key= ready=1 duty=180 target=-5 want=120 auto=99 running=0 rpm=0 verylongkeyname_01234567890123456789=1";
    assert(rw_fan_parse_stats(s6, &t));
    assert(t.duty == 100 && t.want_duty == 100 && t.target_duty == 0 && t.auto_mode == 0);

    /* Corrupt / empty / NULL inputs */
    assert(!rw_fan_parse_stats(NULL, &t));
    assert(!rw_fan_parse_stats("", &t));
    assert(!rw_fan_parse_stats("garbage only no kv", &t));
    assert(!rw_fan_parse_stats("ready=1 duty=10", &t));
    assert(!rw_fan_parse_stats(s1, NULL));
}

static void test_mode_transitions_and_sysctl_order(void) {
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_PERF) == RW_FAN_MODE_PERF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_LOW)  == RW_FAN_MODE_LOW);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_MID)  == RW_FAN_MODE_MID);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_MAX)  == RW_FAN_MODE_MAX);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_QUIET)  == RW_FAN_MODE_PERF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_OFF)    == RW_FAN_MODE_PERF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_MANUAL) == RW_FAN_MODE_PERF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_PERF, RW_FAN_MODE_PERF)   == RW_FAN_MODE_OFF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_LOW,  RW_FAN_MODE_LOW)    == RW_FAN_MODE_OFF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_MID,  RW_FAN_MODE_MID)    == RW_FAN_MODE_OFF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_MAX,  RW_FAN_MODE_MAX)    == RW_FAN_MODE_OFF);
    assert(rw_fan_next_toggle_mode(RW_FAN_MODE_MANUAL, RW_FAN_MODE_MID)  == RW_FAN_MODE_OFF);

    assert(rw_fan_remember_on_mode(RW_FAN_MODE_LOW, RW_FAN_MODE_PERF) == RW_FAN_MODE_LOW);
    assert(rw_fan_remember_on_mode(RW_FAN_MODE_MID, RW_FAN_MODE_LOW)  == RW_FAN_MODE_MID);
    assert(rw_fan_remember_on_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_MID)  == RW_FAN_MODE_MID);
    assert(rw_fan_remember_on_mode(RW_FAN_MODE_OFF, RW_FAN_MODE_OFF)  == RW_FAN_MODE_PERF);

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

    /* Smart Auto steady running */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=80 want=80 ramp=0 target=0 auto=2 running=1 dark_pause=0 rpm=16200 batt_dc=392 soc_dc=684",
        &t));
    rw_fan_format_compact_value(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "温控") != NULL && strstr(buf, "16200 RPM") != NULL);
    rw_fan_format_compact_value(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "Auto") != NULL && strstr(buf, "16200 RPM") != NULL);
    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "16200 RPM") != NULL && strstr(buf, "80% 温控") != NULL);
    assert(strstr(buf, "68.4") != NULL && strstr(buf, "39.2") != NULL);

    /* Acoustic ramp progress in expanded subtitle (52% -> 75% constant) */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=52 want=75 ramp=1 target=75 auto=0 running=1 rpm=11200 batt_dc=334 soc_dc=512",
        &t));
    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "11200 RPM") != NULL && strstr(buf, "52%→75% 恒速") != NULL);
    rw_fan_format_expanded_subtitle(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "52%→75% Const") != NULL && strstr(buf, "SoC 51.2") != NULL);

    /* Ramping before first tach sample (rpm=0) */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=35 want=100 ramp=1 target=100 auto=0 running=1 rpm=0",
        &t));
    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "调速中") != NULL && strstr(buf, "35%→100%") != NULL);
    rw_fan_format_expanded_subtitle(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "Ramping") != NULL && strstr(buf, "35%→100%") != NULL);

    /* Manual Low 45% */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=45 target=45 auto=0 running=1 rpm=9800", &t));
    rw_fan_format_compact_value(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "低速") != NULL && strstr(buf, "9800 RPM") != NULL);

    /* Legacy batt_c fallback */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=0 target=0 auto=2 running=0 rpm=0 batt_c=33", &t));
    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "温控待命") != NULL && strstr(buf, "33.0") != NULL);

    /* Wave-7 active stall protection banner (with live temps preserved in expanded subtitle) */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=0 target=75 auto=0 running=0 rpm=0 batt_dc=385 soc_dc=650 stall=1 kicks=2 recov=0",
        &t));
    rw_fan_format_compact_value(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "堵转保护") != NULL);
    rw_fan_format_compact_value(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "Stall Prot") != NULL);
    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "堵转断电") != NULL && strstr(buf, "65.0") != NULL && strstr(buf, "38.5") != NULL);
    rw_fan_format_expanded_subtitle(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "Stall cut") != NULL && strstr(buf, "SoC 65.0") != NULL);

    /* Wave-8 degraded hint in expanded subtitle + structured diag report */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=75 target=75 auto=0 running=1 rpm=5800 starts=14 stops=13 "
        "batt_dc=385 soc_dc=650 stall=0 kicks=0 recov=0 degraded=1 spin_min=42 thrash=3",
        &t));
    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "5800 RPM") != NULL && strstr(buf, "建议清灰") != NULL && strstr(buf, "65.0") != NULL);
    rw_fan_format_expanded_subtitle(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "Check duct") != NULL && strstr(buf, "SoC 65.0") != NULL);

    char diag_buf[768];
    rw_fan_format_diag_report(&t, diag_buf, sizeof(diag_buf));
    assert(strstr(diag_buf, "NX789J Cooling Fan Diagnostics") != NULL);
    assert(strstr(diag_buf, "status=DEGRADED mode=mid") != NULL);
    assert(strstr(diag_buf, "wear: starts=14 stops=13 spin_min=42 kicks=0 recov=0 thrash=3") != NULL);
    assert(strstr(diag_buf, "advice=low_rpm_at_high_duty_inspect_intake_dust") != NULL);

    /* Healthy diag report with thrash-guarded advice */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=50 target=0 auto=2 auto_duty=50 running=1 rpm=11500 "
        "starts=9 stops=8 batt_dc=360 soc_dc=600 stall=0 degraded=0 spin_min=15 thrash=2",
        &t));
    rw_fan_format_diag_report(&t, diag_buf, sizeof(diag_buf));
    assert(strstr(diag_buf, "status=OK mode=auto") != NULL);
    assert(strstr(diag_buf, "advice=healthy_toggle_thrash_guarded") != NULL);

    /* Wave-9 low-battery cap telemetry & expanded subtitle + strict RFC 8259 JSON report */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=65 want=65 ramp=0 target=0 auto=2 auto_duty=65 running=1 rpm=14200 "
        "starts=12 stops=11 batt_dc=395 soc_dc=720 stall=0 kicks=0 recov=0 degraded=0 spin_min=35 "
        "thrash=0 lowbatt=1 batt_soc=14",
        &t));
    assert(t.low_batt_cap && t.batt_soc == 14);
    rw_fan_format_expanded_subtitle(&t, true, buf, sizeof(buf));
    assert(strstr(buf, "低电限幅") != NULL && strstr(buf, "14200 RPM") != NULL);
    rw_fan_format_expanded_subtitle(&t, false, buf, sizeof(buf));
    assert(strstr(buf, "Low-batt cap") != NULL && strstr(buf, "SoC 72.0") != NULL);

    char json_buf[1024];
    rw_fan_format_json_report(&t, json_buf, sizeof(json_buf));
    printf("JSON_SAMPLE:%s", json_buf);

    /* Unavailable/null JSON report */
    rw_fan_format_json_report(NULL, json_buf, sizeof(json_buf));
    printf("JSON_SAMPLE:%s", json_buf);

    /* Missing sensors emit JSON null cleanly */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=0 target=0 auto=0 running=0 rpm=0", &t));
    assert(!t.low_batt_cap && t.batt_soc == -1);
    rw_fan_format_json_report(&t, json_buf, sizeof(json_buf));
    printf("JSON_SAMPLE:%s", json_buf);

    /* Wave-10 end-to-end C->Python verifier streams (boot-idle, low-batt-cap, degraded, stalled) */
    const struct {
        const char *profile;
        const char *raw;
    } e2e_cases[] = {
        {
            "boot-idle",
            "ready=1 broken=0 duty=0 target=0 auto=0 auto_duty=0 running=0 dark_pause=0 "
            "rpm=0 pulses=0 starts=0 stops=0 c210=0x100 g210=0/0 batt_dc=310 soc_dc=420 "
            "err=0 want=0 ramp=0 chgr=0 stall=0 kicks=0 recov=0 degraded=0 spin_min=0 "
            "thrash=0 lowbatt=0 batt_soc=82"
        },
        {
            "low-batt-cap",
            "ready=1 broken=0 duty=65 target=0 auto=2 auto_duty=65 running=1 dark_pause=0 "
            "rpm=14200 starts=12 stops=11 batt_dc=395 soc_dc=720 err=0 want=65 ramp=0 chgr=0 "
            "stall=0 kicks=0 recov=0 degraded=0 spin_min=35 thrash=0 lowbatt=1 batt_soc=14"
        },
        {
            "degraded",
            "ready=1 broken=0 duty=75 target=75 auto=0 auto_duty=0 running=1 dark_pause=0 "
            "rpm=5800 starts=14 stops=13 batt_dc=385 soc_dc=650 err=0 want=75 ramp=0 chgr=0 "
            "stall=0 kicks=0 recov=0 degraded=1 spin_min=42 thrash=0 lowbatt=0 batt_soc=55"
        },
        {
            "stalled",
            "ready=1 broken=0 duty=0 target=75 auto=0 auto_duty=0 running=0 dark_pause=0 "
            "rpm=0 starts=5 stops=5 batt_dc=385 soc_dc=650 err=0 want=0 ramp=0 chgr=0 "
            "stall=1 kicks=2 recov=0 degraded=0 spin_min=12 thrash=0 lowbatt=0 batt_soc=60"
        },
    };
    for (size_t i = 0; i < sizeof(e2e_cases) / sizeof(e2e_cases[0]); i++) {
        assert(rw_fan_parse_stats(e2e_cases[i].raw, &t));
        rw_fan_format_json_report(&t, json_buf, sizeof(json_buf));
        rw_fan_format_diag_report(&t, diag_buf, sizeof(diag_buf));
        printf("E2E_BEGIN:%s\n%s%s%s\nE2E_END\n",
            e2e_cases[i].profile, json_buf, diag_buf, e2e_cases[i].raw);
    }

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

    /* Wave-16: rw_fanctl_parse_burst_args() strict read-only bounds & write-path rejection */
    int bcnt = 0, biv = 0;
    const char *bok1[] = {"rw-fanctl", "json-burst", "2"};
    const char *bok2[] = {"rw-fanctl", "json-burst", "30", "20"};
    const char *bok3[] = {"rw-fanctl", "json-burst", "12", "5000"};
    const char *bok4[] = {"rw-fanctl", "json-burst", "6", "500"};
    assert(rw_fanctl_parse_burst_args(3, bok1, &bcnt, &biv) && bcnt == 2  && biv == 500);
    assert(rw_fanctl_parse_burst_args(4, bok2, &bcnt, &biv) && bcnt == 30 && biv == 20);
    assert(rw_fanctl_parse_burst_args(4, bok3, &bcnt, &biv) && bcnt == 12 && biv == 5000);
    assert(rw_fanctl_parse_burst_args(4, bok4, &bcnt, &biv) && bcnt == 6  && biv == 500);
    /* Must NEVER be accepted by the write-path parser */
    assert(!rw_fanctl_parse_args(3, bok1, &a, &d, &df));
    assert(!rw_fanctl_parse_args(4, bok4, &a, &d, &df));

    const char *bbad1[] = {"rw-fanctl", "json-burst"};
    const char *bbad2[] = {"rw-fanctl", "json-burst", "1"};
    const char *bbad3[] = {"rw-fanctl", "json-burst", "31"};
    const char *bbad4[] = {"rw-fanctl", "json-burst", "-5"};
    const char *bbad5[] = {"rw-fanctl", "json-burst", "5", "19"};
    const char *bbad6[] = {"rw-fanctl", "json-burst", "5", "5001"};
    const char *bbad7[] = {"rw-fanctl", "json-burst", "5", "+500"};
    const char *bbad8[] = {"rw-fanctl", "json-burst", "5;id", "500"};
    const char *bbad9[] = {"rw-fanctl", "json-burst", "5", "500", "extra"};
    const char *bbad10[] = {"rw-fanctl", "json", "5"};
    assert(!rw_fanctl_parse_burst_args(2, bbad1, &bcnt, &biv));
    assert(!rw_fanctl_parse_burst_args(3, bbad2, &bcnt, &biv));
    assert(!rw_fanctl_parse_burst_args(3, bbad3, &bcnt, &biv));
    assert(!rw_fanctl_parse_burst_args(3, bbad4, &bcnt, &biv));
    assert(!rw_fanctl_parse_burst_args(4, bbad5, &bcnt, &biv));
    assert(!rw_fanctl_parse_burst_args(4, bbad6, &bcnt, &biv));
    assert(!rw_fanctl_parse_burst_args(4, bbad7, &bcnt, &biv));
    assert(!rw_fanctl_parse_burst_args(4, bbad8, &bcnt, &biv));
    assert(!rw_fanctl_parse_burst_args(5, bbad9, &bcnt, &biv));
    assert(!rw_fanctl_parse_burst_args(3, bbad10, &bcnt, &biv));
    assert(!rw_fanctl_parse_burst_args(3, NULL, &bcnt, &biv));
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
    test_wave6_ema_and_adaptive_curve();
    test_wave6_acoustic_ramp_and_cadence();
    test_wave6_closed_loop_sim_and_fuzz();
    test_wave7_stall_detection_and_recovery();
    test_wave8_degradation_wear_and_thrash();
    test_wave9_low_battery_cap();
    test_wave11_mode_aware_acoustic_ramp();
    test_wave12_combined_alarms_multisize_and_lifecycle();
    test_stats_parsing();
    test_mode_transitions_and_sysctl_order();
    test_formatters();
    test_fanctl_args_strict();
    test_kernel_permission_gate();
    printf("CC_FAN_HOST_C_TESTS_OK\n");
    return 0;
}
"""


def run_host_c_tests() -> tuple[list[tuple[str, str]], str]:
    cc = find_host_cc()
    fan_src = FAN_C.read_text(encoding="utf-8")
    kernel_helpers = extract_between(
        fan_src,
        "static int\nfan_thermal_curve_duty(",
        "/* ---- End pure Wave-11 mode-aware acoustic slew-rate ramp ---- */",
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
        json_samples = [
            json.loads(line[len("JSON_SAMPLE:"):])
            for line in run_res.stdout.splitlines()
            if line.startswith("JSON_SAMPLE:")
        ]
        assert len(json_samples) == 3, f"Expected 3 JSON samples, got {len(json_samples)}"
        j_lb, j_null, j_off = json_samples
        assert j_lb["schema"] == "nx789j.fan.v1" and j_lb["valid"] is True
        assert j_lb["status"] == "OK" and j_lb["low_batt_cap"] is True and j_lb["batt_soc"] == 14
        assert j_lb["duty"] == 65 and j_lb["rpm"] == 14200 and j_lb["spin_min"] == 35
        assert j_null["schema"] == "nx789j.fan.v1" and j_null["valid"] is False and j_null["status"] == "UNAVAILABLE"
        assert j_off["valid"] is True and j_off["soc_dc"] is None and j_off["batt_dc"] is None and j_off["batt_soc"] is None
        e2e_blocks: list[tuple[str, str]] = []
        cur_prof: str | None = None
        cur_lines: list[str] = []
        for line in run_res.stdout.splitlines():
            if line.startswith("E2E_BEGIN:"):
                cur_prof = line[len("E2E_BEGIN:"):]
                cur_lines = []
            elif line == "E2E_END" and cur_prof is not None:
                e2e_blocks.append((cur_prof, "\n".join(cur_lines) + "\n"))
                cur_prof = None
            elif cur_prof is not None:
                cur_lines.append(line)
        assert len(e2e_blocks) == 4, f"Expected 4 C->Python E2E blocks, got {len(e2e_blocks)}"
        series_lines: list[str] = []
        in_series = False
        for line in run_res.stdout.splitlines():
            if line == "SERIES_E2E_BEGIN":
                in_series = True
            elif line == "SERIES_E2E_END":
                in_series = False
            elif in_series:
                series_lines.append(line)
        assert len(series_lines) == 12, f"Expected 12 C->Python NDJSON series lines, got {len(series_lines)}"
        series_ndjson = "\n".join(series_lines) + "\n"
    print("[PASS] Host ASan+UBSan C tests (Wave-6..12 + 120k fuzz + combined alarms/multi-size + RFC 8259 JSON + gate)")
    return e2e_blocks, series_ndjson


def run_verify_live_tests(e2e_blocks: list[tuple[str, str]], series_ndjson: str) -> None:
    assert VERIFY_LIVE_PY.is_file(), f"Missing {VERIFY_LIVE_PY}"
    py_compile.compile(str(VERIFY_LIVE_PY), doraise=True)

    # 1. Built-in offline fixture suite (7 profiles + 4 negative tamper guards)
    res_all = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "all"],
        capture_output=True, text=True,
    )
    assert res_all.returncode == 0, f"verify_cc_fan_live --offline-fixture all failed:\n{res_all.stdout}\n{res_all.stderr}"
    v_all = json.loads(res_all.stdout)
    assert v_all["schema"] == "nx789j.fan.verify.v1"
    assert v_all["verdict"] == "PASS" and v_all["readonly"] is True
    assert v_all["checks_failed"] == 0 and v_all["checks_passed"] >= 80
    assert all(st == "CAUGHT" for st in v_all["negative_guards"].values())

    # 2. End-to-end C rw_fan_core.h JSON + diag + raw stats piped into --stdin
    for prof, payload in e2e_blocks:
        r = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", prof],
            input=payload, capture_output=True, text=True,
        )
        assert r.returncode == 0, f"E2E --stdin failed for {prof}:\n{r.stdout}\n{r.stderr}"
        vd = json.loads(r.stdout)
        assert vd["verdict"] == "PASS" and vd["checks_failed"] == 0, f"Unexpected verdict for {prof}: {vd}"
        names = {c["name"]: c["ok"] for c in vd["checks"]}
        assert names.get("diag_json_parity") is True, f"diag_json_parity missing/failed for {prof}"
        if prof == "boot-idle":
            assert names.get("boot_idle_tlmm_g210_low") is True

    # 3. Overheat bypass at low battery (soc_dc=880 >= 86C, duty=100, low_batt_cap=true) MUST PASS
    overheat_lb = {
        "schema": "nx789j.fan.v1", "valid": True, "status": "OK", "advice": "healthy", "mode": "auto",
        "ready": True, "broken": False, "stalled": False, "degraded": False, "running": True,
        "dark_pause": False, "ramping": False, "fast_charging": False, "low_batt_cap": True,
        "duty": 100, "want_duty": 100, "target_duty": 0, "auto_mode": 2, "auto_duty": 100,
        "rpm": 22000, "soc_dc": 880, "batt_dc": 420, "batt_soc": 11,
        "starts": 3, "stops": 2, "spin_min": 5, "stall_kicks": 0, "stall_recov": 0,
        "thrash_suppressed": 0, "spmi_errors": 0,
    }
    r_ovh = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", "auto-running"],
        input=json.dumps(overheat_lb) + "\n", capture_output=True, text=True,
    )
    assert r_ovh.returncode == 0 and json.loads(r_ovh.stdout)["verdict"] == "PASS"

    # 4. Negative cases: dark_pause=true violation, malformed JSON, and --json-file + --json-out
    bad_dark = dict(overheat_lb, dark_pause=True)
    r_dark = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--stdin"],
        input=json.dumps(bad_dark) + "\n", capture_output=True, text=True,
    )
    assert r_dark.returncode == 1 and json.loads(r_dark.stdout)["verdict"] == "FAIL"

    r_badjson = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--stdin"],
        input="{not-valid-json}\n", capture_output=True, text=True,
    )
    assert r_badjson.returncode == 1 and json.loads(r_badjson.stdout)["verdict"] == "FAIL"

    with tempfile.TemporaryDirectory(prefix="cc_fan_verify_test_") as td:
        tdp = Path(td)
        jfile = tdp / "sample.json"
        jout = tdp / "verdict.json"
        jfile.write_text(json.dumps(overheat_lb) + "\n", encoding="utf-8")
        r_file = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--json-file", str(jfile), "--json-out", str(jout)],
            capture_output=True, text=True,
        )
        assert r_file.returncode == 0
        assert json.loads(jout.read_text(encoding="utf-8"))["verdict"] == "PASS"

        # Wave-11 --series file mode + --series-stdin on real C-generated Quiet Auto ramp NDJSON
        sfile = tdp / "series.ndjson"
        sfile.write_text(series_ndjson, encoding="utf-8")
        r_ser_f = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--series", str(sfile)],
            capture_output=True, text=True,
        )
        assert r_ser_f.returncode == 0, f"--series file failed:\n{r_ser_f.stdout}\n{r_ser_f.stderr}"
        vs = json.loads(r_ser_f.stdout)
        assert vs["schema"] == "nx789j.fan.series.v1" and vs["verdict"] == "PASS" and vs["sample_count"] == 12
        assert vs["summary"]["max_up_delta"] <= 5 and vs["summary"]["max_down_delta"] <= 4

        r_ser_in = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin", "--sample-interval-ms", "500"],
            input=series_ndjson, capture_output=True, text=True,
        )
        vs_in = json.loads(r_ser_in.stdout)
        assert r_ser_in.returncode == 0 and vs_in["schema"] == "nx789j.fan.series.v1" and vs_in["verdict"] == "PASS"

        # Wave-14/15 --offline-fixture series must emit nx789j.fan.series.v1 for fleet_dashboard.py auto-discovery
        r_off_ser = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "series"],
            capture_output=True, text=True,
        )
        v_off_ser = json.loads(r_off_ser.stdout)
        assert r_off_ser.returncode == 0 and v_off_ser["schema"] == "nx789j.fan.series.v1"
        assert v_off_ser["verdict"] == "PASS" and v_off_ser["sample_count"] == 27
        assert v_off_ser["negative_guards"].get("tamper_series_thermal_runaway_low_rpm") == "CAUGHT"

        # Wave-15 thermal-efficiency slope tests via --series-stdin (positive false-positive immunity + negative runaway)
        def _mk_frame(**kw: object) -> str:
            frame = dict(overheat_lb)
            frame.update(low_batt_cap=False, batt_soc=78, soc_dc=720, batt_dc=400, starts=6, stops=5, spin_min=20)
            frame.update(kw)
            return json.dumps(frame, separators=(",", ":"))

        # Positive FP-immune #1: high-duty healthy full-speed RPM (>=duty*150) while SoC is still warming up -> PASS
        ser_fp_healthy_rpm = "\n".join([
            _mk_frame(duty=95, want_duty=100, ramping=True, rpm=21000, soc_dc=720, batt_dc=400),
            _mk_frame(duty=100, want_duty=100, ramping=False, rpm=22100, soc_dc=745, batt_dc=408),
            _mk_frame(duty=100, want_duty=100, ramping=False, rpm=22200, soc_dc=770, batt_dc=416),
            _mk_frame(duty=100, want_duty=100, ramping=False, rpm=22150, soc_dc=795, batt_dc=424),
        ]) + "\n"
        r_fp1 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin"],
            input=ser_fp_healthy_rpm, capture_output=True, text=True,
        )
        v_fp1 = json.loads(r_fp1.stdout)
        assert r_fp1.returncode == 0 and v_fp1["verdict"] == "PASS"
        assert v_fp1["summary"]["high_duty_low_rpm_streak"] == 0 and v_fp1["summary"]["soc_delta_dc"] == 75

        # Positive FP-immune #2: high-duty low-RPM but temperature stabilizes/cools -> PASS
        ser_fp_cooling = "\n".join([
            _mk_frame(duty=95, want_duty=100, ramping=True, rpm=10500, soc_dc=740, batt_dc=400),
            _mk_frame(duty=100, want_duty=100, ramping=False, rpm=10400, soc_dc=740, batt_dc=400),
            _mk_frame(duty=100, want_duty=100, ramping=False, rpm=10300, soc_dc=735, batt_dc=398),
            _mk_frame(duty=100, want_duty=100, ramping=False, rpm=10200, soc_dc=730, batt_dc=395),
        ]) + "\n"
        r_fp2 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin"],
            input=ser_fp_cooling, capture_output=True, text=True,
        )
        v_fp2 = json.loads(r_fp2.stdout)
        assert r_fp2.returncode == 0 and v_fp2["verdict"] == "PASS"
        assert v_fp2["summary"]["high_duty_low_rpm_streak"] == 4 and v_fp2["summary"]["soc_delta_dc"] == -10

        # Negative #1: high-duty low-RPM + monotonic SoC runaway (+7.0C) -> FAIL solely on series_thermal_efficiency
        ser_neg_soc = "\n".join([
            _mk_frame(duty=95, want_duty=100, ramping=True, rpm=9600, soc_dc=720, batt_dc=400),
            _mk_frame(duty=100, want_duty=100, ramping=False, rpm=9400, soc_dc=740, batt_dc=404),
            _mk_frame(duty=100, want_duty=100, ramping=False, rpm=9300, soc_dc=765, batt_dc=408),
            _mk_frame(duty=100, want_duty=100, ramping=False, rpm=9200, soc_dc=790, batt_dc=412),
        ]) + "\n"
        r_nsoc = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin"],
            input=ser_neg_soc, capture_output=True, text=True,
        )
        v_nsoc = json.loads(r_nsoc.stdout)
        assert r_nsoc.returncode == 1 and v_nsoc["verdict"] == "FAIL"
        chk_soc = {c["name"]: c["ok"] for c in v_nsoc["checks"]}
        assert chk_soc.get("series_thermal_efficiency") is False
        assert all(ok for k, ok in chk_soc.items() if k != "series_thermal_efficiency")

        # Negative #2: high-duty low-RPM + monotonic battery thermal rise (+2.5C) -> FAIL on series_thermal_efficiency
        ser_neg_batt = "\n".join([
            _mk_frame(duty=95, want_duty=100, ramping=True, rpm=9500, soc_dc=700, batt_dc=390),
            _mk_frame(duty=100, want_duty=100, ramping=False, rpm=9400, soc_dc=700, batt_dc=398),
            _mk_frame(duty=100, want_duty=100, ramping=False, rpm=9300, soc_dc=700, batt_dc=406),
            _mk_frame(duty=100, want_duty=100, ramping=False, rpm=9200, soc_dc=700, batt_dc=415),
        ]) + "\n"
        r_nbatt = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin"],
            input=ser_neg_batt, capture_output=True, text=True,
        )
        v_nbatt = json.loads(r_nbatt.stdout)
        assert r_nbatt.returncode == 1 and v_nbatt["verdict"] == "FAIL"
        assert {c["name"]: c["ok"] for c in v_nbatt["checks"]}.get("series_thermal_efficiency") is False

        # Wave-15 --offline-fixture serial-all (plus backward-compatible alias serial) must emit nx789j.fan.serial.v1
        r_help = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--help"],
            capture_output=True, text=True,
        )
        assert r_help.returncode == 0 and "serial-all" in r_help.stdout and "--serial-log" in r_help.stdout

        for serial_fix in ("serial", "serial-all"):
            sf_html = tdp / f"{serial_fix}.html"
            sf_md = tdp / f"{serial_fix}.md"
            r_off_com6 = subprocess.run(
                [
                    sys.executable, str(VERIFY_LIVE_PY),
                    "--offline-fixture", serial_fix,
                    "--report-html", str(sf_html),
                    "--report-md", str(sf_md),
                ],
                capture_output=True, text=True,
            )
            v_off_com6 = json.loads(r_off_com6.stdout)
            assert r_off_com6.returncode == 0 and v_off_com6["schema"] == "nx789j.fan.serial.v1"
            assert v_off_com6["verdict"] == "PASS" and all(v == "CAUGHT" for v in v_off_com6["negative_guards"].values())
            sfh_b = sf_html.read_bytes()
            sfm_b = sf_md.read_bytes()
            assert b"\r" not in sfh_b and b"\r" not in sfm_b
            sfh = sfh_b.decode("utf-8")
            sfm = sfm_b.decode("utf-8")
            assert "COM6 Serial Boot Suites" in sfh and "<script" not in sfh.lower() and "http://" not in sfh and "https://" not in sfh
            assert "## COM6 Serial Boot Suites" in sfm and "nx789j.fan.serial.v1" in sfm

        clean_boot_log = (
            "[    1.100] kernel boot\n"
            "[    2.418] rm-fan: ready (OFF at boot, 0 hw writes; "
            "pwm190=a611/o0 lpg1eb=a616/o0/s0xb clk=1 div=1 m=0 max=511 period=40000ns; 0x1ee hard-skipped)\n"
            "[   30.000] --- orderly restart requested by iOS ---\n"
        )
        slog_file = tdp / "com6_boot.log"
        slog_html = tdp / "com6_boot.html"
        slog_md = tdp / "com6_boot.md"
        slog_file.write_text(clean_boot_log, encoding="utf-8", newline="\n")
        r_sl = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--serial-log", str(slog_file), "--expect-boot-silent",
                "--report-html", str(slog_html), "--report-md", str(slog_md),
            ],
            capture_output=True, text=True,
        )
        v_sl = json.loads(r_sl.stdout)
        assert r_sl.returncode == 0 and v_sl["schema"] == "nx789j.fan.serial.v1"
        assert v_sl["verdict"] == "PASS" and v_sl["serial_summary"]["orderly_shutdown"] is True
        slh_b = slog_html.read_bytes()
        slm_b = slog_md.read_bytes()
        assert b"\r" not in slh_b and b"\r" not in slm_b
        slh = slh_b.decode("utf-8")
        slm = slm_b.decode("utf-8")
        assert "COM6 Ready Banner" in slh and "VERIFIED (0x1ee skip)" in slh
        assert "<script" not in slh.lower() and "http://" not in slh and "https://" not in slh
        assert "## COM6 Serial Boot Summary" in slm and "VERIFIED" in slm

        # Negative serial cases: unsolicited start with --expect-boot-silent, SPMI status error, [cc-fan] error
        for bad_log in (
            clean_boot_log + "[    5.000] rm-fan: started duty=35% (pwm=179/511 inv=1 period=40000ns c210=0x100 g210=1/1 starts=1)\n",
            clean_boot_log + "[    6.000] rm-fan: PM8550@1 LPG3 reg 0x46 <- 0x80 status=0x4\n",
            clean_boot_log + "[    7.000] [cc-fan] direct sysctl EPERM and rw-fanctl fallback failed (err=1)\n",
        ):
            r_sbad = subprocess.run(
                [sys.executable, str(VERIFY_LIVE_PY), "--serial-stdin", "--expect-boot-silent"],
                input=bad_log, capture_output=True, text=True,
            )
            assert r_sbad.returncode == 1 and json.loads(r_sbad.stdout)["verdict"] == "FAIL"

        # Wave-12 combined degraded + overheat bypass (soc_dc=880, duty=100, low_batt_cap=True) MUST PASS
        deg_ovh = dict(
            overheat_lb,
            status="DEGRADED",
            advice="low_rpm_at_high_duty_inspect_intake_dust",
            degraded=True,
            rpm=8500,
        )
        r_do = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", "degraded"],
            input=json.dumps(deg_ovh) + "\n", capture_output=True, text=True,
        )
        assert r_do.returncode == 0 and json.loads(r_do.stdout)["verdict"] == "PASS"

        # Wave-12 mock --com7-series live collection CI test (strict read-only + waveform summary + NDJSON archive)
        mock_frames = [ln for ln in series_ndjson.splitlines() if ln.strip()][:5]
        frames_file = tdp / "mock_frames.ndjson"
        idx_file = tdp / "mock_idx.txt"
        cmd_log = tdp / "mock_cmds.log"
        mock_hot = tdp / "mock_hot.py"
        series_out = tdp / "captured.ndjson"
        verdict_out = tdp / "com7_series_verdict.json"
        frames_file.write_text("\n".join(mock_frames) + "\n", encoding="utf-8")
        idx_file.write_text("0", encoding="utf-8")
        mock_hot.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            f"frames = Path({str(frames_file)!r}).read_text(encoding='utf-8').splitlines()\n"
            f"idxp = Path({str(idx_file)!r})\n"
            f"logp = Path({str(cmd_log)!r})\n"
            "cmd = sys.argv[-1]\n"
            "with logp.open('a', encoding='utf-8') as f: f.write(cmd + '\\n')\n"
            "i = int(idxp.read_text(encoding='utf-8'))\n"
            "idxp.write_text(str(i + 1), encoding='utf-8')\n"
            "print(frames[min(i, len(frames) - 1)])\n",
            encoding="utf-8",
            newline="\n",
        )
        r_c7s = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7-series", "5", "--port", "COM7", "--interval-ms", "20",
                "--hot-py", str(mock_hot),
                "--series-out", str(series_out),
                "--json-out", str(verdict_out),
            ],
            capture_output=True, text=True,
        )
        assert r_c7s.returncode == 0, f"--com7-series mock failed:\n{r_c7s.stdout}\n{r_c7s.stderr}"
        vc7 = json.loads(r_c7s.stdout)
        assert vc7["schema"] == "nx789j.fan.series.v1" and vc7["verdict"] == "PASS" and vc7["mode"] == "com7-series" and vc7["readonly"] is True
        assert vc7["captured_samples"] == 5 and vc7["summary"]["duty_min"] == 35 and vc7["summary"]["duty_max"] == 55
        assert len([l for l in series_out.read_text(encoding="utf-8").splitlines() if l.strip()]) == 5
        logged_cmds = cmd_log.read_text(encoding="utf-8").splitlines()
        assert len(logged_cmds) == 5 and all("rw-fanctl json" in c for c in logged_cmds)

        # Negative mock --com7-series: regressed spin_min must FAIL cleanly
        bad_frames = [json.loads(x) for x in mock_frames[:3]]
        bad_frames[0]["spin_min"] = 5
        bad_frames[1]["spin_min"] = 5
        bad_frames[2]["spin_min"] = 4
        frames_file.write_text("\n".join(json.dumps(x) for x in bad_frames) + "\n", encoding="utf-8")
        idx_file.write_text("0", encoding="utf-8")
        r_c7bad = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7-series", "3", "--port", "COM7", "--interval-ms", "20",
                "--hot-py", str(mock_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_c7bad.returncode == 1 and json.loads(r_c7bad.stdout)["verdict"] == "FAIL"

        # Invalid --com7-series bounds rejected with exit code 2
        r_c7oob = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--com7-series", "1", "--hot-py", str(mock_hot)],
            capture_output=True, text=True,
        )
        assert r_c7oob.returncode == 2 and json.loads(r_c7oob.stdout)["verdict"] == "FAIL"

        # Wave-13 --report-html & --report-md across offline-all, --series, single-sample, and hostile XSS input
        all_html = tdp / "all.html"
        all_md = tdp / "all.md"
        r_all_rep = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "all",
                "--report-html", str(all_html),
                "--report-md", str(all_md),
            ],
            capture_output=True, text=True,
        )
        assert r_all_rep.returncode == 0
        ah_raw = all_html.read_bytes()
        am_raw = all_md.read_bytes()
        assert b"\r" not in ah_raw and b"\r" not in am_raw, "CR byte detected in generated HTML/MD report!"
        ah = ah_raw.decode("utf-8")
        am = am_raw.decode("utf-8")
        assert "<!DOCTYPE html>" in ah and "<svg " in ah and "<polyline " in ah and "</svg>" in ah
        assert "Duty (%)" in ah and "RPM" in ah and "Offline Profiles" in ah and "COM6 Serial Boot Suites" in ah and "Negative Tamper Guards" in ah
        assert "<script" not in ah.lower() and "http://" not in ah and "https://" not in ah
        assert "# NX789J Cooling Fan Verification Report (PASS)" in am and "## Telemetry Samples" in am
        assert "## Time-Series Suites" in am and "## COM6 Serial Boot Suites" in am

        ser_html = tdp / "series.html"
        ser_md = tdp / "series.md"
        r_ser_rep = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--series", str(sfile),
                "--report-html", str(ser_html),
                "--report-md", str(ser_md),
            ],
            capture_output=True, text=True,
        )
        assert r_ser_rep.returncode == 0
        sh = ser_html.read_text(encoding="utf-8")
        sm = ser_md.read_text(encoding="utf-8")
        assert "<polyline " in sh and "0% .. 55%" in sh and "<script" not in sh.lower()
        assert "## Waveform Summary" in sm and "0% .. 55%" in sm

        # Single-sample gauge SVG report
        sng_html = tdp / "single.html"
        sng_md = tdp / "single.md"
        r_sng = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--stdin", "--report-html", str(sng_html), "--report-md", str(sng_md),
            ],
            input=json.dumps(overheat_lb) + "\n", capture_output=True, text=True,
        )
        assert r_sng.returncode == 0
        snh = sng_html.read_text(encoding="utf-8")
        assert "Single-Snapshot Telemetry Gauge" in snh and "22000 RPM" in snh and "<script" not in snh.lower()

        # Hostile XSS injection in malformed stream must be escaped cleanly in --report-html
        xss_html = tdp / "xss.html"
        r_xss = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--report-html", str(xss_html)],
            input='{"schema":"<script>alert(1)</script>","valid":true}\n',
            capture_output=True, text=True,
        )
        assert r_xss.returncode in (1, 2)
        xh = xss_html.read_text(encoding="utf-8")
        assert "<script" not in xh.lower() and "&lt;script&gt;alert(1)&lt;/script&gt;" in xh

        # Wave-16 mock --com7-burst single-exec live capture CI test (zero COM7 exec jitter + drop detection)
        burst_frames = [ln for ln in series_ndjson.splitlines() if ln.strip()][:6]
        burst_payload = tdp / "burst_payload.txt"
        burst_cmd_log = tdp / "burst_cmds.log"
        mock_burst_hot = tdp / "mock_burst_hot.py"
        burst_series_out = tdp / "burst_captured.ndjson"
        burst_html = tdp / "burst.html"
        burst_md = tdp / "burst.md"
        burst_payload.write_text(
            "--- COM7 banner ---\n" + "\n".join(burst_frames) + "\n[exit 0]\n",
            encoding="utf-8",
            newline="\n",
        )
        mock_burst_hot.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            f"logp = Path({str(burst_cmd_log)!r})\n"
            f"payp = Path({str(burst_payload)!r})\n"
            "with logp.open('a', encoding='utf-8') as f: f.write(sys.argv[-1] + '\\n')\n"
            "sys.stdout.write(payp.read_text(encoding='utf-8'))\n",
            encoding="utf-8",
            newline="\n",
        )
        r_burst = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7-burst", "6", "--port", "COM7", "--interval-ms", "500",
                "--hot-py", str(mock_burst_hot),
                "--series-out", str(burst_series_out),
                "--report-html", str(burst_html),
                "--report-md", str(burst_md),
            ],
            capture_output=True, text=True,
        )
        assert r_burst.returncode == 0, f"--com7-burst mock failed:\n{r_burst.stdout}\n{r_burst.stderr}"
        vb = json.loads(r_burst.stdout)
        assert vb["schema"] == "nx789j.fan.series.v1" and vb["verdict"] == "PASS" and vb["readonly"] is True
        assert vb["mode"] == "com7-burst" and vb["single_exec_burst"] is True
        assert vb["requested_samples"] == 6 and vb["captured_samples"] == 6 and vb["interval_ms"] == 500
        burst_cmds = burst_cmd_log.read_text(encoding="utf-8").splitlines()
        assert len(burst_cmds) == 1 and "rw-fanctl json-burst 6 500" in burst_cmds[0]
        assert len([l for l in burst_series_out.read_text(encoding="utf-8").splitlines() if l.strip()]) == 6
        bh_b = burst_html.read_bytes()
        bm_b = burst_md.read_bytes()
        assert b"\r" not in bh_b and b"\r" not in bm_b
        bh = bh_b.decode("utf-8")
        assert "<polyline " in bh and "<script" not in bh.lower() and "http://" not in bh and "https://" not in bh

        # Negative mock --com7-burst #1: dropped frames (requested 6, received 4) -> FAIL on com7_burst_sample_count
        burst_payload.write_text("\n".join(burst_frames[:4]) + "\n", encoding="utf-8", newline="\n")
        r_bdrop = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7-burst", "6", "--port", "COM7", "--interval-ms", "500",
                "--hot-py", str(mock_burst_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_bdrop.returncode == 1
        vb_drop = json.loads(r_bdrop.stdout)
        assert vb_drop["verdict"] == "FAIL" and vb_drop["captured_samples"] == 4
        assert {c["name"]: c["ok"] for c in vb_drop["checks"]}.get("com7_burst_sample_count") is False

        # Negative mock --com7-burst #2: too few frames (<2) -> FAIL
        burst_payload.write_text(burst_frames[0] + "\n", encoding="utf-8", newline="\n")
        r_bshort = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7-burst", "4", "--port", "COM7", "--interval-ms", "500",
                "--hot-py", str(mock_burst_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_bshort.returncode == 1 and json.loads(r_bshort.stdout)["verdict"] == "FAIL"

        # Invalid --com7-burst count/interval bounds rejected BEFORE spawning hot.py (exit code 2)
        cmds_before_oob = len(burst_cmd_log.read_text(encoding="utf-8").splitlines())
        for bad_args in (
            ["--com7-burst", "1", "--interval-ms", "500"],
            ["--com7-burst", "31", "--interval-ms", "500"],
            ["--com7-burst", "5", "--interval-ms", "19"],
            ["--com7-burst", "5", "--interval-ms", "5001"],
        ):
            r_boob = subprocess.run(
                [sys.executable, str(VERIFY_LIVE_PY), *bad_args, "--hot-py", str(mock_burst_hot)],
                capture_output=True, text=True,
            )
            assert r_boob.returncode == 2 and json.loads(r_boob.stdout)["verdict"] == "FAIL"
        assert len(burst_cmd_log.read_text(encoding="utf-8").splitlines()) == cmds_before_oob

    # Direct allowlist security test on _run_readonly_com7_cmd & Wave-16 burst whitelist
    import importlib.util
    spec = importlib.util.spec_from_file_location("verify_cc_fan_live_mod", str(VERIFY_LIVE_PY))
    assert spec and spec.loader
    vmod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vmod)
    assert vmod._is_allowed_readonly_com7_cmd(vmod._build_readonly_burst_cmd(2, 20)) is True
    assert vmod._is_allowed_readonly_com7_cmd(vmod._build_readonly_burst_cmd(30, 5000)) is True
    for bad_cmd in (
        "sysctl -w hw.nx789j_fan_duty=100",
        "rw-fanctl off",
        "rw-fanctl max",
        "rw-fanctl duty 50",
        "echo 1 > /tmp/pwn",
        "rm -rf /tmp/x",
        "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl json-burst 1 500; else /var/jb/usr/libexec/rw-fanctl json-burst 1 500; fi",
        "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl json-burst 31 500; else /var/jb/usr/libexec/rw-fanctl json-burst 31 500; fi",
        "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl json-burst 5 19; else /var/jb/usr/libexec/rw-fanctl json-burst 5 19; fi",
        "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl json-burst 5 5001; else /var/jb/usr/libexec/rw-fanctl json-burst 5 5001; fi",
        "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl json-burst 05 500; else /var/jb/usr/libexec/rw-fanctl json-burst 05 500; fi",
        "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl json-burst 5 500; else /var/jb/usr/libexec/rw-fanctl json-burst 6 500; fi",
        "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl json-burst 5 500; else /var/jb/usr/libexec/rw-fanctl json-burst 5 500; fi; rw-fanctl max",
        "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl json-burst 5 500; else /var/jb/usr/libexec/rw-fanctl json-burst 5 500; fi\n",
    ):
        assert vmod._is_allowed_readonly_com7_cmd(bad_cmd) is False, f"Allowlist accepted {bad_cmd!r}"
        try:
            vmod._run_readonly_com7_cmd(VERIFY_LIVE_PY, "COM7", bad_cmd, 5)
            raise AssertionError(f"Expected readonly refusal for {bad_cmd!r}")
        except RuntimeError:
            pass

    # 5. Static read-only redline check on verify_cc_fan_live.py
    v_src = VERIFY_LIVE_PY.read_text(encoding="utf-8")
    assert "ALLOWED_READONLY_COM7_CMDS" in v_src and "--com7-series" in v_src and "run_com7_series_live(" in v_src
    assert "--com7-burst" in v_src and "READONLY_BURST_CMD_RE" in v_src and "run_com7_burst_live(" in v_src
    assert "--series" in v_src and "verify_series(" in v_src
    assert "--report-html" in v_src and "--report-md" in v_src and "html.escape" in v_src
    assert 'SERIES_SCHEMA = "nx789j.fan.series.v1"' in v_src and "--serial-log" in v_src and "verify_serial_log(" in v_src
    assert 'SERIAL_SCHEMA = "nx789j.fan.serial.v1"' in v_src and '"serial-all"' in v_src and "series_thermal_efficiency" in v_src
    assert "hw.nx789j_fan_duty=" not in v_src and "hw.nx789j_fan_auto=" not in v_src
    print("[PASS] verify_cc_fan_live.py offline suite (7 profiles + 4 series.v1 + 2 serial.v1 + 11 tamper + C->Py E2E + mock --com7-series/--com7-burst + thermal efficiency + HTML/MD SVG + XSS)")


def run_static_audits() -> None:
    # 1. Pure LF across all touched/added files
    for p in (FAN_C, CORE_H, MODULE_M, SUPPORT_M, FANCTL_C, VERIFY_LIVE_PY, BUILD_PY, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r\n" not in raw, f"CRLF detected in {p}"
    print("[PASS] Pure LF check (0 CRLF)")

    # 2. redwood_rm_fan.c safety redlines + v54 + Wave-6 invariants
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
    assert "int\nredwood_rm_fan_active_duty(void)" in fan_src, "active_duty hook missing"
    # Zero new boot-args (only original rm_fan allowed)
    boot_args = re.findall(r'PE_parse_boot_argn\("([^"]+)"', fan_nocmt)
    assert boot_args == ["rm_fan"], f"Unexpected boot-args in redwood_rm_fan.c: {boot_args}"

    # v54 + Wave-6 wiring checks
    assert "g_paused_dark = true;" not in fan_nocmt, "Unconditional dark-screen fan stop MUST remain removed!"
    assert "dark_pause=%u" in fan_src and "want=%d ramp=%u chgr=%d" in fan_src
    assert "fan_effective_duty_v54(" in fan_nocmt
    assert "fan_idle_wait_ms_v54(panel_off, auto_mode, manual)" in fan_nocmt
    assert "fan_adaptive_thermal_duty_w6(" in fan_nocmt
    assert "fan_acoustic_ramp_step_w6(" in fan_nocmt
    assert "fan_loop_wait_ms_w6(" in fan_nocmt
    assert "fan_temp_ema_step_w6(" in fan_nocmt
    # Wave-7 active stall detection & bounded kick-retry checks
    assert "fan_stall_on_tach_w7(" in fan_nocmt
    assert "fan_stall_tach_interval_ms_w7(" in fan_nocmt
    assert "fan_stall_reset_w7(" in fan_nocmt
    assert "FAN_STALL_MAX_KICKS" in fan_nocmt and "FAN_STALL_KICK_GAP_MS" in fan_nocmt
    assert "last_stall_check_ns" in fan_nocmt, "Dedicated stall timer anti-starvation missing"
    assert "stall=%u kicks=%u recov=%u" in fan_src
    quiesce_fn = re.search(r"void\nredwood_rm_fan_quiesce\(void\)\s*\{.*?\n\}", fan_src, re.S)
    assert quiesce_fn and "g_stall" not in quiesce_fn.group(0), (
        "redwood_rm_fan_quiesce() must not reference g_stall (keeps t111 tail-extraction isolated)"
    )
    assert "g_wear" not in quiesce_fn.group(0) and "g_thrash" not in quiesce_fn.group(0), (
        "redwood_rm_fan_quiesce() must not reference g_wear/g_thrash"
    )
    assert "g_low_batt_cap" not in quiesce_fn.group(0), (
        "redwood_rm_fan_quiesce() must not reference g_low_batt_cap"
    )
    # Wave-8 degradation, RAM-only wear & toggle-thrash guard checks (zero kernel disk I/O!)
    assert "fan_wear_on_tach_w8(" in fan_nocmt
    assert "fan_wear_accum_spin_ns_w8(" in fan_nocmt
    assert "fan_thrash_check_start_w8(" in fan_nocmt
    assert "fan_thrash_record_start_w8(" in fan_nocmt
    assert "fan_thrash_on_stop_w8(" in fan_nocmt
    assert "degraded=%u spin_min=%u thrash=%u" in fan_src
    assert "vnode_open" not in fan_nocmt and "vn_rdwr" not in fan_nocmt, (
        "Kernel fan driver MUST NOT perform disk I/O"
    )
    # Wave-9 low-battery cap checks
    assert "fan_low_batt_cap_w9(" in fan_nocmt
    assert "fan_read_batt_soc_w9(" in fan_nocmt
    assert "fan_read_batt_on_charger_w9(" in fan_nocmt
    assert "sysctl__kern_redwood_battery_soc" in fan_nocmt
    assert "lowbatt=%u batt_soc=%d" in fan_src
    # Wave-11 mode-aware acoustic ramp checks
    assert "fan_acoustic_ramp_step_w11(" in fan_nocmt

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
    print("[PASS] redwood_rm_fan.c Wave-6 policy, zero-bootarg, permission & hardware redlines")

    # 3. RedwoodFanModule.m 5-mode menu + telemetry hardening + zero-dark-screen-wakeup checks
    mod_src = MODULE_M.read_text(encoding="utf-8")
    assert "return 0x15ULL;" in mod_src, "supportedGridSizeClasses must be 0x15ULL (1x1|2x1|2x2)"
    assert "initWithContentModuleContext:" in mod_src, "contentViewControllerForContext: should create fresh VC"
    assert "self.minimumMenuItems = 5;" in mod_src and "self.visibleMenuItems = 5.0;" in mod_src
    for item_id in ("rw.fan.off", "rw.fan.auto", "rw.fan.low", "rw.fan.mid", "rw.fan.max"):
        assert item_id in mod_src, f"Missing menu item {item_id}"
    assert "_latestApplySeq" in mod_src, "Rapid-tap coalescing guard missing"
    assert "_handleTelemetryReadFailure" in mod_src, "Telemetry read failure guard missing"
    assert "_lastStalledNotified" in mod_src, "One-shot stall alert guard missing"
    assert "!_telemetry.stalled" in mod_src, "Stalled tile must render inactive"
    assert "_telemetry.stalled ? RW_FAN_MODE_OFF" in mod_src, "Tap on stalled tile must safely reset via OFF"
    assert "散热风扇堵转保护" in mod_src, "Localized stall protection banner missing"
    assert "_lastDegradedNotified" in mod_src, "One-shot degraded alert guard missing"
    assert "建议清理进风口" in mod_src, "Localized degraded duct banner missing"
    ctl_src = FANCTL_C.read_text(encoding="utf-8")
    assert '"health"' in ctl_src and "rw_fan_health_label(" in ctl_src, "rw-fanctl health subcommand missing"
    assert '"diag"' in ctl_src and "rw_fan_format_diag_report(" in ctl_src, "rw-fanctl diag subcommand missing"
    assert '"json"' in ctl_src and "rw_fan_format_json_report(" in ctl_src, "rw-fanctl json subcommand missing"
    assert '"json-burst"' in ctl_src and "rw_fanctl_parse_burst_args(" in ctl_src, "rw-fanctl json-burst subcommand missing"
    assert "CLOCK_MONOTONIC" in ctl_src and "nanosleep(" in ctl_src, "rw-fanctl json-burst monotonic cadence missing"
    assert ctl_src.index('"json-burst"') < ctl_src.index("setuid(0)"), (
        "rw-fanctl json-burst MUST execute strictly read-only before setuid(0)"
    )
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
    print("[PASS] RedwoodFanModule.m 5-mode menu, telemetry hardening & zero-wakeup timer audit")

    # 4. RedwoodCCFanSupport.m zero PrivateFrameworks & safe auto-add checks
    sup_src = SUPPORT_M.read_text(encoding="utf-8")
    sup_nocmt = re.sub(r"/\*.*?\*/", "", sup_src, flags=re.S)
    sup_nocmt = re.sub(r"//.*", "", sup_nocmt)
    assert "PrivateFrameworks" not in sup_nocmt, "RedwoodCCFanSupport.m must NOT reference PrivateFrameworks"
    assert "ControlCenterUIKit" not in sup_nocmt, "RedwoodCCFanSupport.m must NOT import ControlCenterUIKit"
    assert "DISPATCH_SOURCE_TYPE_TIMER" not in sup_nocmt and "NSTimer" not in sup_nocmt
    assert "com.apple.springboard" in sup_src and "SpringBoard" in sup_src
    assert ".ccfan_disabled" in sup_src, "Kill-switch sentinel missing"
    assert "didAutoAddOnce" in sup_src, "Idempotent one-shot auto-add guard missing"
    assert "^(BOOL success, NSError *error)" in sup_src
    print("[PASS] RedwoodCCFanSupport.m safety & isolation audit")


def main() -> int:
    e2e_blocks, series_ndjson = run_host_c_tests()
    run_verify_live_tests(e2e_blocks, series_ndjson)
    run_static_audits()
    print("ALL_CC_FAN_HOST_TESTS_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
