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
import os
import platform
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
    for cand in ("/usr/bin/clang-18", "/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc", "clang-18", "clang", "gcc", "cc"):
        if cand.startswith("/"):
            if Path(cand).is_file():
                return cand
            continue
        p = shutil.which(cand)
        if p:
            return p
    raise RuntimeError("No host C compiler (clang/gcc/cc) found")


def find_host_compilers() -> list[tuple[str, str]]:
    """Discover distinct host C compilers (preferring both clang-18/clang and gcc for dual-backend parity)."""
    found: list[tuple[str, str]] = []
    seen_real: set[str] = set()

    def _pick(family_cands: tuple[str, ...]) -> None:
        for cand in family_cands:
            resolved: str | None = None
            if cand.startswith("/"):
                if Path(cand).is_file():
                    resolved = cand
            else:
                resolved = shutil.which(cand)
            if not resolved:
                continue
            real = str(Path(resolved).resolve())
            if real in seen_real:
                return
            seen_real.add(real)
            label = Path(resolved).name
            found.append((label, resolved))
            return

    _pick(("/usr/bin/clang-18", "/usr/bin/clang", "clang-18", "clang"))
    _pick(("/usr/bin/gcc", "/usr/bin/gcc-13", "gcc"))
    if not found:
        cc = find_host_cc()
        found.append((Path(cc).name, cc))
    return found


def extract_between(text: str, start_marker: str, end_marker: str) -> str:
    i = text.index(start_marker)
    j = text.index(end_marker, i + len(start_marker))
    k = text.find("\n", j)
    return text[i : (len(text) if k < 0 else k + 1)]


HOST_C_HARNESS_TEMPLATE = r"""
#include <assert.h>
#include <errno.h>
#include <pthread.h>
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

static void test_wave17_six_state_coupled_fuzz(void) {
    /*
     * 50,000-step deterministic 6-state coupled ASan+UBSan closed-loop fuzz across:
     *   1) Wave-6 EMA filter + dual-sensor adaptive thermal curve + fast-charge feedforward
     *   2) Wave-9 low-battery 15%..18% hysteresis cap + overheat emergency bypass
     *   3) Wave-11 mode-aware acoustic slew ramp (Quiet +5/-4, Smart +8/+12/-6, Manual +10/-8)
     *   4) Wave-7 active 0-RPM stall detection + bounded 2x kick-retry + fail-closed + OFF reset
     *   5) Wave-8 non-fatal intake-dust low-RPM degradation + recovery + RAM-only wear counter
     *   6) Wave-8 toggle-thrash holdoff (500ms/3000ms) + emergency bypass
     */
    int ema_batt = 330;
    int ema_soc = 480;
    bool batt_act = false;
    bool soc_act = false;
    bool low_batt_cap = false;
    struct fan_stall_fsm_w7 st;
    struct fan_wear_w8 wr;
    struct fan_thrash_w8 th;
    memset(&st, 0, sizeof(st));
    memset(&wr, 0, sizeof(wr));
    memset(&th, 0, sizeof(th));

    int active_duty = 0;
    int auto_mode = 2;
    int manual = 0;
    int batt_soc = 45;
    bool chgr = false;
    bool panel_off = false;
    int raw_soc = 560;
    int raw_batt = 350;
    int phys_fault_mode = 0; /* 0=healthy, 1=blocked(0 RPM), 2=dusty(low RPM) */
    unsigned fault_hold = 0u;
    uint64_t sim_ms = 1000ULL;
    uint32_t rng = 0x17C0FFEEu;

    uint32_t prev_kicks = 0u;
    uint32_t prev_recov = 0u;
    uint32_t prev_spin_sec = 0u;
    uint32_t prev_spin_min = 0u;
    uint32_t prev_sup = 0u;

    unsigned n_stall_latched = 0u;
    unsigned n_stall_recov = 0u;
    unsigned n_stall_off_reset = 0u;
    unsigned n_degraded_trips = 0u;
    unsigned n_degraded_clears = 0u;
    unsigned n_lowbatt_caps = 0u;
    unsigned n_overheat_bypasses = 0u;
    unsigned n_thrash_blocks = 0u;
    unsigned n_mode_switches = 0u;

    for (unsigned step = 0u; step < 50000u; step++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        uint32_t r2 = rng * 2654435761u;

        /* Advance simulated monotonic clock (short steps right after stop exercise 500ms/3000ms thrash guard) */
        bool just_stopped = (active_duty == 0 && th.last_stop_ms > 0ULL && (sim_ms - th.last_stop_ms) < 400ULL);
        uint32_t dt_ms = just_stopped ? (80u + (r2 % 160u)) : 500u;
        sim_ms += (uint64_t)dt_ms;

        /* Periodic mode switches across OFF / Quiet / Smart / Low / Mid / Max / Manual */
        if ((rng % 29u) == 0u || (just_stopped && ((rng % 5u) == 0u))) {
            int prev_auto = auto_mode;
            int prev_man = manual;
            if (just_stopped && ((rng % 5u) == 0u) && auto_mode == 0 && manual == 0) {
                /* Rapid user double-tap right after OFF to stress Wave-8 toggle-thrash holdoff */
                manual = 75;
            } else {
                switch ((r2 >> 4) % 7u) {
                case 0u: auto_mode = 0; manual = 0;   break; /* OFF */
                case 1u: auto_mode = 1; manual = 0;   break; /* Quiet Auto */
                case 2u: auto_mode = 2; manual = 0;   break; /* Smart Auto */
                case 3u: auto_mode = 0; manual = 45;  break; /* Low */
                case 4u: auto_mode = 0; manual = 75;  break; /* Mid */
                case 5u: auto_mode = 0; manual = 100; break; /* Max */
                default: auto_mode = 0; manual = 60;  break; /* Custom manual */
                }
            }
            if (auto_mode != prev_auto || manual != prev_man) {
                n_mode_switches++;
            }
            if (auto_mode == 0 && manual == 0 && st.stalled) {
                fan_stall_reset_w7(&st, true);
                assert(!st.stalled);
                n_stall_off_reset++;
            }
        }
        /* Occasionally force explicit OFF recovery if latched stalled for a while */
        if (st.stalled && ((r2 >> 10) % 13u) == 0u) {
            auto_mode = 0;
            manual = 0;
            fan_stall_reset_w7(&st, true);
            assert(!st.stalled);
            n_stall_off_reset++;
        }

        /* Smoothly vary temps, battery SOC, fast-charge, and screen state */
        raw_soc += (int)((r2 >> 12) % 61u) - 30;
        if ((rng % 97u) == 0u) {
            raw_soc = 885; /* sudden emergency overheat spike */
        } else if ((rng % 89u) == 0u) {
            raw_soc = 440; /* cool down */
        }
        if (raw_soc < 320) raw_soc = 320;
        if (raw_soc > 920) raw_soc = 920;

        raw_batt += (int)((r2 >> 18) % 21u) - 10;
        if (raw_batt < 280) raw_batt = 280;
        if (raw_batt > 455) raw_batt = 455;

        if ((rng % 19u) == 0u) {
            batt_soc += (int)((r2 >> 22) % 11u) - 5;
            if (batt_soc < 8) batt_soc = 8;
            if (batt_soc > 95) batt_soc = 95;
        }
        if ((rng % 41u) == 0u) chgr = !chgr;
        if ((rng % 53u) == 0u) panel_off = !panel_off;

        /* Stage 1: EMA filter + adaptive dual thermal curve */
        ema_soc = fan_temp_ema_step_w6(ema_soc, raw_soc, -200, 1300, 860);
        ema_batt = fan_temp_ema_step_w6(ema_batt, raw_batt, -200, 900, 440);
        bool urgent = (ema_soc >= 860) || (ema_batt >= 440);
        int batt_health = (ema_batt >= 450) ? 2 : 1;

        int ad = (auto_mode > 0)
            ? fan_adaptive_thermal_duty_w6(auto_mode, ema_batt, ema_soc, chgr, batt_health, &batt_act, &soc_act)
            : 0;
        assert(ad >= 0 && ad <= 100);

        /* Stage 2: Wave-9 low-battery 15%..18% cap + overheat bypass */
        int ad_capped = (auto_mode > 0)
            ? fan_low_batt_cap_w9(ad, batt_soc, chgr, urgent, &low_batt_cap)
            : 0;
        assert(ad_capped >= 0 && ad_capped <= 100);
        if (auto_mode > 0) {
            if (chgr) {
                assert(!low_batt_cap && ad_capped == ad);
            }
            if (urgent) {
                assert(ad_capped == ad);
                if (low_batt_cap && ad > 65) n_overheat_bypasses++;
            } else if (low_batt_cap) {
                assert(ad_capped <= 65);
                if (ad > 65) n_lowbatt_caps++;
            }
        }

        /* Stage 3: Effective target duty + stall fail-closed + Wave-8 toggle-thrash guard */
        int want = fan_effective_duty_v54(manual, auto_mode, ad_capped);
        assert(want >= 0 && want <= 100);
        if (st.stalled) {
            want = 0;
            assert(active_duty == 0);
        }
        if (active_duty == 0 && want > 0) {
            uint32_t hold = fan_thrash_check_start_w8(&th, sim_ms, urgent);
            assert(hold <= 3000u);
            if (urgent) {
                assert(hold == 0u);
            }
            if (hold > 0u) {
                want = 0;
                n_thrash_blocks++;
            }
        }

        /* Stage 4: Wave-11 mode-aware acoustic slew ramp + exact per-mode slope assertions */
        bool imm_off = (manual == 0 && auto_mode == 0) || st.stalled;
        int next_duty = fan_acoustic_ramp_step_w11(active_duty, want, auto_mode, manual, imm_off, urgent);
        assert(next_duty >= 0 && next_duty <= 100);
        if (active_duty > 0 && next_duty > 0) {
            int max_up = urgent ? 20 : (manual > 0 ? 10 : (auto_mode == 1 ? 5 : 12));
            int max_dn = manual > 0 ? 8 : (auto_mode == 1 ? 4 : 6);
            if (next_duty > active_duty) assert((next_duty - active_duty) <= max_up);
            if (next_duty < active_duty) assert((active_duty - next_duty) <= max_dn);
        }
        if (active_duty == 0 && next_duty > 0) {
            fan_thrash_record_start_w8(&th, sim_ms);
        } else if (active_duty > 0 && next_duty == 0) {
            fan_thrash_on_stop_w8(&th, sim_ms);
        }
        active_duty = next_duty;

        /* Also sanity-check dark/light cadence helper never returns 0 */
        uint32_t wait_ms = fan_loop_wait_ms_w6(panel_off, active_duty > 0, active_duty != want,
            auto_mode, manual, ema_batt, ema_soc, chgr);
        assert(wait_ms >= 500u && wait_ms <= 10000u);

        /* Stage 5 & 6: Physical Hall tach simulation -> Wave-7 stall FSM + Wave-8 wear/degradation */
        if (fault_hold > 0u) {
            fault_hold--;
            if (fault_hold == 0u) phys_fault_mode = 0;
        } else if ((rng % 131u) == 0u) {
            phys_fault_mode = 1; /* rotor blockage */
            fault_hold = 2u + ((r2 >> 24) % 5u);
        } else if ((rng % 109u) == 0u) {
            phys_fault_mode = 2; /* intake dust low-RPM */
            fault_hold = 4u + ((r2 >> 24) % 4u);
        }

        if (active_duty > 0) {
            fan_wear_accum_spin_ns_w8(&wr, (uint64_t)dt_ms * 1000000ULL);
            uint32_t sim_rpm = (phys_fault_mode == 1) ? 0u
                : (phys_fault_mode == 2 ? (uint32_t)(active_duty * 72) : (uint32_t)(active_duty * 215));
            enum fan_stall_action_w7 act = fan_stall_on_tach_w7(&st, active_duty, sim_rpm);
            uint32_t tach_iv = fan_stall_tach_interval_ms_w7(&st);
            assert(tach_iv == 1500u || tach_iv == 10000u);
            assert(st.kick_retries <= 2u);

            if (act == FAN_STALL_ACT_KICK_RETRY && ((r2 >> 28) & 1u) != 0u) {
                /* Half of kick-retries free the rotor immediately */
                phys_fault_mode = 0;
                fault_hold = 0u;
            }
            if (act == FAN_STALL_ACT_FAIL_CLOSED) {
                assert(st.stalled && st.total_kicks >= 2u);
                active_duty = 0;
                fan_thrash_on_stop_w8(&th, sim_ms);
                n_stall_latched++;
            } else {
                if (st.total_recov > prev_recov) {
                    n_stall_recov += (st.total_recov - prev_recov);
                }
                bool prev_deg = wr.degraded;
                (void)fan_wear_on_tach_w8(&wr, active_duty, sim_rpm, active_duty != want,
                    act == FAN_STALL_ACT_KICK_RETRY);
                if (!prev_deg && wr.degraded) n_degraded_trips++;
                if (prev_deg && !wr.degraded) n_degraded_clears++;
            }
        }

        /* Monotonic counter & fail-closed safety invariants on every single step */
        assert(st.total_kicks >= prev_kicks);
        assert(st.total_recov >= prev_recov);
        assert(wr.spin_sec >= prev_spin_sec);
        assert(fan_wear_spin_minutes_w8(&wr) >= prev_spin_min);
        assert(th.suppressed >= prev_sup);
        if (st.stalled) {
            assert(active_duty == 0);
        }
        prev_kicks = st.total_kicks;
        prev_recov = st.total_recov;
        prev_spin_sec = wr.spin_sec;
        prev_spin_min = fan_wear_spin_minutes_w8(&wr);
        prev_sup = th.suppressed;
    }

    /* Guarantee all 6 coupled state machines achieved meaningful state coverage */
    assert(n_stall_latched >= 5u && n_stall_recov >= 5u && n_stall_off_reset >= 5u);
    assert(n_degraded_trips >= 5u && n_degraded_clears >= 5u);
    assert(n_lowbatt_caps >= 20u && n_overheat_bypasses >= 5u);
    assert(n_thrash_blocks >= 5u && n_mode_switches >= 500u);
    assert(wr.spin_sec > 0u);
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

    /* Off state + Wave-18 exact live NX789J v58-wave6 capture (#1081) */
    assert(rw_fan_parse_stats("ready=1 broken=0 duty=0 target=0 auto=0 running=0 rpm=0 batt_dc=310 soc_dc=412", &t));
    assert(rw_fan_classify_mode(&t) == RW_FAN_MODE_OFF && !rw_fan_is_active(&t));
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=0 target=0 auto=0 auto_duty=0 running=0 dark_pause=0 rpm=0 pulses=0 "
        "starts=0 stops=0 c210=0x100 g210=0/0 batt_c=35 batt_dc=400 soc_dc=515 err=0 want=0 ramp=0 "
        "chgr=0 stall=0 kicks=0 recov=0 degraded=0 spin_min=0 thrash=0 lowbatt=0 batt_soc=45", &t));
    assert(t.valid && t.ready && !t.broken && !t.low_batt_cap && t.batt_dc == 400 && t.soc_dc == 515 && t.batt_soc == 45);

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
    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_QUIET, &a, &d, &df) && a == 1 && d == 0   && df == false);
    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_PERF,  &a, &d, &df) && a == 2 && d == 0   && df == false);
    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_LOW,   &a, &d, &df) && a == 0 && d == 45  && df == true);
    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_MID,   &a, &d, &df) && a == 0 && d == 75  && df == true);
    assert(rw_fan_mode_to_sysctls(RW_FAN_MODE_MAX,   &a, &d, &df) && a == 0 && d == 100 && df == true);
    assert(!rw_fan_mode_to_sysctls(RW_FAN_MODE_MANUAL, &a, &d, &df));
    assert(!rw_fan_mode_to_sysctls(RW_FAN_MODE_OFF, NULL, &d, &df));

    /* Wave-56: switching between ANY two ON modes MUST NEVER pass through transient (auto=0, duty=0)! */
    {
        static const rw_fan_mode_t on_modes[5] = {
            RW_FAN_MODE_QUIET, RW_FAN_MODE_PERF, RW_FAN_MODE_LOW, RW_FAN_MODE_MID, RW_FAN_MODE_MAX
        };
        for (size_t i = 0; i < 5; i++) {
            int pa = 0, pd = 0;
            bool pdf = false;
            assert(rw_fan_mode_to_sysctls(on_modes[i], &pa, &pd, &pdf));
            for (size_t j = 0; j < 5; j++) {
                int na = 0, nd = 0;
                bool ndf = false;
                assert(rw_fan_mode_to_sysctls(on_modes[j], &na, &nd, &ndf));
                int cur_a = pa, cur_d = pd;
                if (ndf) {
                    cur_d = nd;
                    assert(!(cur_a == 0 && cur_d == 0));
                    cur_a = na;
                } else {
                    cur_a = na;
                    assert(!(cur_a == 0 && cur_d == 0));
                    cur_d = nd;
                }
                assert(cur_a == na && cur_d == nd && !(cur_a == 0 && cur_d == 0));
            }
        }
    }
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
            "v58-wave6-live",
            "ready=1 broken=0 duty=0 target=0 auto=0 auto_duty=0 running=0 dark_pause=0 "
            "rpm=0 pulses=0 starts=0 stops=0 c210=0x100 g210=0/0 batt_c=35 batt_dc=400 "
            "soc_dc=515 err=0 want=0 ramp=0 chgr=0 stall=0 kicks=0 recov=0 degraded=0 "
            "spin_min=0 thrash=0 lowbatt=0 batt_soc=45"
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
        char eff_buf[256];
        assert(rw_fan_parse_stats(e2e_cases[i].raw, &t));
        rw_fan_format_json_report(&t, json_buf, sizeof(json_buf));
        rw_fan_format_diag_report(&t, diag_buf, sizeof(diag_buf));
        rw_fan_format_efficiency_report(&t, eff_buf, sizeof(eff_buf));
        printf("E2E_BEGIN:%s\n%s%s%s%s\nE2E_END\n",
            e2e_cases[i].profile, json_buf, diag_buf, eff_buf, e2e_cases[i].raw);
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
    assert(rw_fanctl_parse_args(2, ok_auto,  &a, &d, &df) && a == 2 && d == 0   && !df);
    assert(rw_fanctl_parse_args(2, ok_quiet, &a, &d, &df) && a == 1 && d == 0   && !df);
    assert(rw_fanctl_parse_args(2, ok_perf,  &a, &d, &df) && a == 2 && d == 0   && !df);
    assert(rw_fanctl_parse_args(2, ok_low,   &a, &d, &df) && a == 0 && d == 45  &&  df);
    assert(rw_fanctl_parse_args(2, ok_mid,   &a, &d, &df) && a == 0 && d == 75  &&  df);
    assert(rw_fanctl_parse_args(2, ok_max,   &a, &d, &df) && a == 0 && d == 100 &&  df);
    assert(rw_fanctl_parse_args(3, ok_d0,    &a, &d, &df) && a == 0 && d == 0   && !df);
    assert(rw_fanctl_parse_args(3, ok_d55,   &a, &d, &df) && a == 0 && d == 55  &&  df);
    assert(rw_fanctl_parse_args(3, ok_d100,  &a, &d, &df) && a == 0 && d == 100 &&  df);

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

static void test_wave20_cc_ui_state_machine_fuzz(void) {
    /*
     * 20,000-step deterministic ASan+UBSan UI state-machine, bilingual formatter,
     * mode-memory toggle, sysctl write-order & hostile-buffer truncation fuzz.
     */
    uint32_t rng = 0xCC20FA11u;
    rw_fan_mode_t saved_on = RW_FAN_MODE_PERF;
    unsigned mode_hits[7] = {0};
    unsigned health_hits[5] = {0};
    unsigned corrupt_rejected = 0u;

    for (unsigned step = 0u; step < 20000u; step++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        uint32_t r2 = rng * 2654435761u;
        rw_fan_telemetry_t t;
        char raw[384];

        if ((rng % 37u) == 0u) {
            /* Corrupt / truncated / hostile inputs must reject safely without UB */
            const char *bad_inputs[] = {
                "", "not_kv", "ready=1 duty=50", "===bad===",
                "ready=abc broken=xyz duty=NaN rpm=-1",
                "verylongkey012345678901234567890123456789=1"
            };
            const char *b = bad_inputs[r2 % (sizeof(bad_inputs) / sizeof(bad_inputs[0]))];
            bool ok = rw_fan_parse_stats(b, &t);
            assert(!ok && !t.valid);
            assert(strcmp(rw_fan_health_label(&t), "UNAVAILABLE") == 0);
            corrupt_rejected++;
        } else {
            int ready = ((rng % 19u) == 0u) ? 0 : 1;
            int broken = ((rng % 23u) == 0u) ? 1 : 0;
            int stalled = (!broken && (rng % 17u) == 0u) ? 1 : 0;
            int degraded = (!broken && !stalled && (rng % 13u) == 0u) ? 1 : 0;
            int lowbatt = ((r2 & 7u) == 0u) ? 1 : 0;
            int thrash = ((r2 >> 3) % 5u == 0u) ? (int)((r2 >> 6) % 10u) : 0;

            int auto_m = 0;
            int target = 0;
            int duty = 0;
            switch ((r2 >> 10) % 7u) {
            case 0u: auto_m = 0; target = 0;   duty = 0;   break; /* OFF */
            case 1u: auto_m = 1; target = 0;   duty = 45;  break; /* QUIET */
            case 2u: auto_m = 2; target = 0;   duty = 65;  break; /* PERF */
            case 3u: auto_m = 0; target = 45;  duty = 45;  break; /* LOW */
            case 4u: auto_m = 0; target = 75;  duty = 75;  break; /* MID */
            case 5u: auto_m = 0; target = 100; duty = 100; break; /* MAX */
            default: auto_m = 0; target = 60;  duty = 60;  break; /* MANUAL */
            }
            if (broken || stalled || !ready) duty = 0;
            unsigned rpm = (duty > 0) ? (unsigned)(duty * 180 + (int)(r2 % 5000u)) : 0u;
            if ((rng % 59u) == 0u) rpm = 999999u; /* exercise RPM sanity clamp */
            int soc_dc = ((rng % 29u) == 0u) ? -2730 : (300 + (int)((r2 >> 14) % 650u));
            int batt_dc = ((rng % 31u) == 0u) ? -2730 : (260 + (int)((r2 >> 20) % 210u));
            int batt_soc = ((rng % 33u) == 0u) ? -1 : (int)((r2 >> 24) % 101u);

            (void)snprintf(raw, sizeof(raw),
                "ready=%d broken=%d duty=%d want=%d target=%d auto=%d auto_duty=%d running=%d "
                "dark_pause=0 rpm=%u starts=%u stops=%u batt_dc=%d soc_dc=%d err=%d ramp=%d "
                "chgr=%d stall=%d kicks=%d recov=%d degraded=%d spin_min=%u thrash=%d lowbatt=%d batt_soc=%d",
                ready, broken, duty, duty, target, auto_m, (auto_m > 0 ? duty : 0), duty > 0 ? 1 : 0,
                rpm, 5u + (step % 20u), 4u + (step % 20u), batt_dc, soc_dc, broken ? 2 : 0,
                ((r2 >> 16) & 1u) ? 1 : 0, ((r2 >> 17) & 1u) ? 1 : 0, stalled, stalled ? 2 : 0,
                0, degraded, step / 250u, thrash, lowbatt, batt_soc);
            assert(rw_fan_parse_stats(raw, &t) && t.valid);
            assert(t.rpm <= RW_FAN_RPM_MAX_SANE);

            rw_fan_mode_t m = rw_fan_classify_mode(&t);
            assert((unsigned)m < 7u);
            mode_hits[(unsigned)m]++;

            /* Mode-memory & toggle invariants */
            saved_on = rw_fan_remember_on_mode(m, saved_on);
            assert(saved_on == RW_FAN_MODE_PERF || saved_on == RW_FAN_MODE_LOW ||
                   saved_on == RW_FAN_MODE_MID  || saved_on == RW_FAN_MODE_MAX);
            rw_fan_mode_t toggled = rw_fan_next_toggle_mode(m, saved_on);
            if (m != RW_FAN_MODE_OFF) {
                assert(toggled == RW_FAN_MODE_OFF);
            } else {
                assert(toggled == saved_on);
            }
            if (m != RW_FAN_MODE_MANUAL) {
                int sa = -1, sd = -1;
                bool df = false;
                assert(rw_fan_mode_to_sysctls(m, &sa, &sd, &df));
                if (m == RW_FAN_MODE_QUIET || m == RW_FAN_MODE_PERF) {
                    assert(!df && sd == 0 && (sa == 1 || sa == 2));
                } else {
                    assert(df == (sd > 0) && sa == 0 && sd >= 0 && sd <= 100);
                }
            }

            /* Health precedence coverage */
            const char *hl = rw_fan_health_label(&t);
            if      (strcmp(hl, "UNAVAILABLE") == 0) health_hits[0]++;
            else if (strcmp(hl, "FAULT") == 0)       health_hits[1]++;
            else if (strcmp(hl, "STALLED") == 0)     health_hits[2]++;
            else if (strcmp(hl, "DEGRADED") == 0)    health_hits[3]++;
            else if (strcmp(hl, "OK") == 0)          health_hits[4]++;
            else assert(0);
        }

        /* Bilingual formatting across tiny(1), small(16), normal(64/160), diag(768), json(1024) buffers */
        for (int zh = 0; zh <= 1; zh++) {
            char tiny1[1] = {'Z'};
            char sm16[16];
            char cmp[64];
            char exp[160];
            rw_fan_format_compact_value(&t, zh != 0, tiny1, sizeof(tiny1));
            assert(tiny1[0] == '\0');
            rw_fan_format_compact_value(&t, zh != 0, sm16, sizeof(sm16));
            assert(sm16[sizeof(sm16) - 1] == '\0' || strlen(sm16) < sizeof(sm16));
            rw_fan_format_compact_value(&t, zh != 0, cmp, sizeof(cmp));
            rw_fan_format_expanded_subtitle(&t, zh != 0, exp, sizeof(exp));
            assert(cmp[0] != '\0' && exp[0] != '\0');
            if (t.valid && t.broken) {
                assert(strstr(cmp, zh ? "硬件保护" : "Fault") != NULL);
            } else if (t.valid && t.ready && t.stalled) {
                assert(strstr(cmp, zh ? "堵转保护" : "Stall Prot") != NULL);
            }
        }
        char diag[768];
        char jbuf[1024];
        rw_fan_format_diag_report(&t, diag, sizeof(diag));
        rw_fan_format_json_report(&t, jbuf, sizeof(jbuf));
        size_t jlen = strlen(jbuf);
        assert(strncmp(jbuf, "{\"schema\":\"nx789j.fan.v1\",", 26) == 0);
        assert(jlen > 30u && jbuf[jlen - 2] == '}' && jbuf[jlen - 1] == '\n');
    }

    assert(corrupt_rejected >= 300u);
    for (unsigned i = 0u; i < 7u; i++) assert(mode_hits[i] >= 500u);
    for (unsigned i = 0u; i < 5u; i++) assert(health_hits[i] >= 200u);
}

static void emit_soak24h_frame(
    int duty, int want, int manual, int auto_mode, int ad_capped,
    uint32_t rpm, int batt_dc, int soc_dc, int batt_soc,
    bool chgr, bool low_batt_cap, const struct fan_stall_fsm_w7 *st,
    const struct fan_wear_w8 *wr, const struct fan_thrash_w8 *th,
    uint32_t starts, uint32_t stops)
{
    char raw[384];
    char jbuf[1024];
    rw_fan_telemetry_t t;
    (void)snprintf(raw, sizeof(raw),
        "ready=1 broken=0 duty=%d want=%d target=%d auto=%d auto_duty=%d running=%d "
        "dark_pause=0 rpm=%u starts=%u stops=%u batt_dc=%d soc_dc=%d err=0 ramp=%d "
        "chgr=%d stall=%d kicks=%u recov=%u degraded=%d spin_min=%u thrash=%u lowbatt=%d batt_soc=%d",
        duty, want, manual, auto_mode, (auto_mode > 0 ? ad_capped : 0), duty > 0 ? 1 : 0,
        rpm, starts, stops, batt_dc, soc_dc, (duty != want && duty > 0) ? 1 : 0,
        chgr ? 1 : 0, st->stalled ? 1 : 0, st->total_kicks, st->total_recov,
        wr->degraded ? 1 : 0, fan_wear_spin_minutes_w8(wr), th->suppressed,
        low_batt_cap ? 1 : 0, batt_soc);
    assert(rw_fan_parse_stats(raw, &t) && t.valid);
    rw_fan_format_json_report(&t, jbuf, sizeof(jbuf));
    printf("%s", jbuf);
}

static void test_wave22_24h_long_soak_stress(void) {
    /*
     * 24-hour (86,400 s = 172,800 ticks @ 500 ms) continuous diurnal ASan+UBSan long-soak
     * coupling thermal fatigue, fast-charge, low-batt hysteresis + overheat bypass,
     * intake-dust degradation + cleaning recovery, transient & hard 0-RPM stall fail-closed
     * + OFF reset, toggle-thrash storms, and exact RAM-only uint64 nanosecond spin accounting.
     */
    const unsigned TOTAL_TICKS = 172800u; /* exact 24 hours @ 500 ms */
    int ema_batt = 290;
    int ema_soc = 330;
    bool batt_act = false;
    bool soc_act = false;
    bool low_batt_cap = false;
    struct fan_stall_fsm_w7 st;
    struct fan_wear_w8 wr;
    struct fan_thrash_w8 th;
    memset(&st, 0, sizeof(st));
    memset(&wr, 0, sizeof(wr));
    memset(&th, 0, sizeof(th));

    int active_duty = 0;
    uint32_t starts = 0u;
    uint32_t stops = 0u;
    uint64_t active_ms_oracle = 0ULL;
    uint64_t sim_ms = 1000ULL;

    uint32_t prev_kicks = 0u;
    uint32_t prev_recov = 0u;
    uint32_t prev_spin_sec = 0u;
    uint32_t prev_spin_min = 0u;
    uint32_t prev_sup = 0u;

    bool saw_lowbatt_cap = false;
    bool saw_overheat_bypass = false;
    bool saw_degraded_trip = false;
    bool saw_degraded_clear = false;
    bool saw_transient_stall_recov = false;
    bool saw_hard_stall_latch = false;
    bool saw_hard_stall_off_reset = false;
    bool transient_jam_active = false;
    bool transient_jam_done = false;
    bool hard_jam_active = false;
    bool hard_jam_done = false;
    unsigned emitted_frames = 0u;

    /* Exact milestone tick indices (12 snapshots across the 24h day) */
    const unsigned snap_ticks[12] = {
        7200u,   /* H01.0: night dark standby */
        50400u,  /* H07.0: morning fast-charge Quiet Auto */
        72000u,  /* H10.0: heavy gaming Perf Auto */
        86400u,  /* H12.0: midday pocket + thrash-guarded */
        97200u,  /* H13.5: low-battery 14% cap active */
        102600u, /* H14.25: 88.5C overheat emergency bypass */
        111600u, /* H15.5: intake dust low-RPM degradation */
        120960u, /* H16.8: duct cleaned & recovered */
        132480u, /* H18.4: hard stall fail-closed latched */
        134640u, /* H18.7: explicit OFF reset clears stall latch */
        151200u, /* H21.0: evening manual Max 100% */
        169200u, /* H23.5: night dark standby return */
    };

    printf("SOAK24H_E2E_BEGIN\n");
    for (unsigned tick = 0u; tick < TOTAL_TICKS; tick++) {
        sim_ms += 500ULL;
        unsigned sec = tick / 2u;

        bool panel_off = false;
        bool chgr = false;
        int auto_mode = 0;
        int manual = 0;
        int raw_soc = 330;
        int raw_batt = 290;
        int batt_soc = 80;
        int phys_fault = 0; /* 0=healthy, 1=0-RPM jam, 2=dusty low-RPM */

        if (sec < 21600u) {
            /* Phase 1 (H00..H06): Overnight dark standby -> 0 starts, 0 spin_min, 10s cadence */
            panel_off = true;
            auto_mode = 0;
            manual = 0;
            raw_soc = 330;
            raw_batt = 290;
            batt_soc = 88;
        } else if (sec < 28800u) {
            /* Phase 2 (H06..H08): Morning fast-charge + Quiet Auto */
            chgr = true;
            auto_mode = 1;
            raw_soc = 560 + (int)((sec % 300u) / 5u);
            raw_batt = 405 + (int)((sec % 200u) / 10u);
            batt_soc = 40 + (int)(((sec - 21600u) * 55u) / 7200u);
        } else if (sec < 39600u) {
            /* Phase 3 (H08..H11): Heavy gaming Perf Auto + thermal oscillation */
            auto_mode = 2;
            raw_soc = 670 + (int)((sec % 600u) / 4u); /* 67.0..82.0 C */
            raw_batt = 395 + (int)((sec % 400u) / 10u);
            batt_soc = 85 - (int)(((sec - 28800u) * 45u) / 10800u);
        } else if (sec < 46800u) {
            /* Phase 4 (H11..H13): Midday pocket idle + periodic rapid toggle-thrash bursts */
            unsigned sub = sec % 240u;
            if (sub < 30u) {
                auto_mode = 0; manual = 0;
            } else if (sub < 120u) {
                auto_mode = 2; manual = 0;
            } else {
                auto_mode = 0; manual = 0;
            }
            raw_soc = 640;
            raw_batt = 385;
            batt_soc = 40;
        } else if (sec < 54000u) {
            /* Phase 5 (H13..H15): Low-battery 14%..19% unplugged hysteresis + 10min 88.5C overheat bypass */
            auto_mode = 2;
            if (sec >= 51000u && sec < 51600u) {
                raw_soc = 885;
                raw_batt = 445;
                batt_soc = 15;
            } else if (sec < 50400u) {
                raw_soc = 790;
                raw_batt = 410;
                batt_soc = (sec < 49200u) ? 14 : 17; /* trips cap at 14%, stays latched at 17% */
            } else {
                raw_soc = 780;
                raw_batt = 405;
                batt_soc = (sec < 52800u) ? 16 : 19; /* releases cap cleanly at 19% */
            }
        } else if (sec < 61200u) {
            /* Phase 6 (H15..H17): Intake dust low-RPM degradation -> duct cleaned recovery */
            manual = 80;
            raw_soc = 680;
            raw_batt = 390;
            batt_soc = 55;
            phys_fault = (sec < 57600u) ? 2 : 0;
        } else if (sec < 68400u) {
            /* Phase 7 (H17..H19): Transient lint jam (recovers on kick) + hard jam (fail-closed -> OFF reset) */
            raw_soc = 660;
            raw_batt = 385;
            batt_soc = 52;
            if (sec >= 66600u && sec < 67200u) {
                auto_mode = 0; manual = 0; /* explicit user OFF reset window */
            } else {
                manual = 75;
            }
            if (sec >= 62000u && !transient_jam_done) {
                transient_jam_active = true;
            }
            if (sec >= 65400u && !hard_jam_done) {
                hard_jam_active = true;
            }
            if (transient_jam_active || hard_jam_active) {
                phys_fault = 1;
            }
        } else if (sec < 79200u) {
            /* Phase 8 (H19..H22): Evening mixed manual presets (Low -> Mid -> Max -> Quiet Auto) */
            batt_soc = 65;
            raw_soc = 650;
            raw_batt = 380;
            if (sec < 71100u) {
                manual = 45;
            } else if (sec < 73800u) {
                manual = 75;
            } else if (sec < 76500u) {
                manual = 100;
            } else {
                auto_mode = 1; manual = 0; raw_soc = 560;
            }
        } else {
            /* Phase 9 (H22..H24): Night cooldown & dark standby return */
            panel_off = (sec >= 79800u);
            auto_mode = 0;
            manual = 0;
            raw_soc = 350;
            raw_batt = 300;
            batt_soc = 70;
        }

        if (auto_mode == 0 && manual == 0 && st.stalled) {
            fan_stall_reset_w7(&st, true);
            assert(!st.stalled);
            saw_hard_stall_off_reset = true;
            hard_jam_active = false;
            hard_jam_done = true;
        }

        /* Stage 1: EMA + dual-sensor adaptive thermal curve */
        ema_soc = fan_temp_ema_step_w6(ema_soc, raw_soc, -200, 1300, 860);
        ema_batt = fan_temp_ema_step_w6(ema_batt, raw_batt, -200, 900, 440);
        bool urgent = (ema_soc >= 860) || (ema_batt >= 440);
        int batt_health = (ema_batt >= 450) ? 2 : 1;

        int ad = (auto_mode > 0)
            ? fan_adaptive_thermal_duty_w6(auto_mode, ema_batt, ema_soc, chgr, batt_health, &batt_act, &soc_act)
            : 0;
        assert(ad >= 0 && ad <= 100);

        /* Stage 2: Low-battery cap + overheat emergency bypass */
        int ad_capped = (auto_mode > 0)
            ? fan_low_batt_cap_w9(ad, batt_soc, chgr, urgent, &low_batt_cap)
            : 0;
        assert(ad_capped >= 0 && ad_capped <= 100);
        if (auto_mode > 0 && low_batt_cap) {
            if (urgent) {
                assert(ad_capped == ad);
                if (ad > 65) saw_overheat_bypass = true;
            } else {
                assert(ad_capped <= 65);
                if (ad > 65) saw_lowbatt_cap = true;
            }
        }

        /* Stage 3: Effective target + stall fail-closed + toggle-thrash holdoff */
        int want = fan_effective_duty_v54(manual, auto_mode, ad_capped);
        if (st.stalled) {
            want = 0;
            assert(active_duty == 0);
        }
        if (active_duty == 0 && want > 0) {
            uint32_t hold = fan_thrash_check_start_w8(&th, sim_ms, urgent);
            assert(hold <= 3000u);
            if (hold > 0u) want = 0;
        }

        /* Stage 4: Mode-aware acoustic ramp + strict per-tick slew bounds */
        bool imm_off = (manual == 0 && auto_mode == 0) || st.stalled;
        int next_duty = fan_acoustic_ramp_step_w11(active_duty, want, auto_mode, manual, imm_off, urgent);
        assert(next_duty >= 0 && next_duty <= 100);
        if (active_duty > 0 && next_duty > 0) {
            int max_up = urgent ? 20 : (manual > 0 ? 10 : (auto_mode == 1 ? 5 : 12));
            int max_dn = manual > 0 ? 8 : (auto_mode == 1 ? 4 : 6);
            if (next_duty > active_duty) assert((next_duty - active_duty) <= max_up);
            if (next_duty < active_duty) assert((active_duty - next_duty) <= max_dn);
        }
        if (active_duty == 0 && next_duty > 0) {
            starts++;
            fan_thrash_record_start_w8(&th, sim_ms);
        } else if (active_duty > 0 && next_duty == 0) {
            stops++;
            fan_thrash_on_stop_w8(&th, sim_ms);
            /* In Phase 4 midday pocket thrash window, probe rapid 200ms double-tap -> MUST be suppressed! */
            if (sec >= 39600u && sec < 46800u && !urgent) {
                uint32_t h_rapid = fan_thrash_check_start_w8(&th, sim_ms + 200ULL, false);
                assert(h_rapid > 0u && h_rapid <= 3000u);
            }
        }
        active_duty = next_duty;

        uint32_t wait_ms = fan_loop_wait_ms_w6(panel_off, active_duty > 0, active_duty != want,
            auto_mode, manual, ema_batt, ema_soc, chgr);
        assert(wait_ms >= 500u && wait_ms <= 10000u);
        if (sec < 21600u) {
            assert(active_duty == 0 && starts == 0u && wr.spin_sec == 0u && wait_ms == 10000u);
        }

        /* Stage 5 & 6: Wear accumulation + tach sampling every 10 ticks (5 s) */
        uint32_t sim_rpm = 0u;
        if (active_duty > 0) {
            active_ms_oracle += 500ULL;
            fan_wear_accum_spin_ns_w8(&wr, 500ULL * 1000000ULL);
            sim_rpm = (phys_fault == 1) ? 0u
                : (phys_fault == 2 ? (uint32_t)(active_duty * 72) : (uint32_t)(active_duty * 215));
            if ((tick % 10u) == 0u) {
                enum fan_stall_action_w7 act = fan_stall_on_tach_w7(&st, active_duty, sim_rpm);
                if (act == FAN_STALL_ACT_KICK_RETRY && transient_jam_active) {
                    /* First kick clears transient lint obstruction cleanly */
                    transient_jam_active = false;
                    transient_jam_done = true;
                }
                if (act == FAN_STALL_ACT_FAIL_CLOSED) {
                    assert(st.stalled && hard_jam_active);
                    active_duty = 0;
                    stops++;
                    fan_thrash_on_stop_w8(&th, sim_ms);
                    saw_hard_stall_latch = true;
                } else {
                    if (st.total_recov > prev_recov) saw_transient_stall_recov = true;
                    bool prev_deg = wr.degraded;
                    (void)fan_wear_on_tach_w8(&wr, active_duty, sim_rpm, active_duty != want,
                        act == FAN_STALL_ACT_KICK_RETRY);
                    if (!prev_deg && wr.degraded) saw_degraded_trip = true;
                    if (prev_deg && !wr.degraded) saw_degraded_clear = true;
                }
            }
        }

        /* Strict monotonic counter invariants across every single tick of the 24-hour day */
        assert(st.total_kicks >= prev_kicks);
        assert(st.total_recov >= prev_recov);
        assert(wr.spin_sec >= prev_spin_sec);
        assert(fan_wear_spin_minutes_w8(&wr) >= prev_spin_min);
        assert(th.suppressed >= prev_sup);
        if (st.stalled) assert(active_duty == 0);
        prev_kicks = st.total_kicks;
        prev_recov = st.total_recov;
        prev_spin_sec = wr.spin_sec;
        prev_spin_min = fan_wear_spin_minutes_w8(&wr);
        prev_sup = th.suppressed;

        if (emitted_frames < 12u && tick == snap_ticks[emitted_frames]) {
            uint32_t snap_rpm = (active_duty > 0) ? sim_rpm : 0u;
            emit_soak24h_frame(active_duty, want, manual, auto_mode, ad_capped,
                snap_rpm, ema_batt, ema_soc, batt_soc, chgr, low_batt_cap,
                &st, &wr, &th, starts, stops);
            emitted_frames++;
        }
    }
    printf("SOAK24H_E2E_END\n");

    /* Final 24-hour accuracy & coverage assertions */
    assert(emitted_frames == 12u);
    assert(saw_lowbatt_cap && saw_overheat_bypass);
    assert(saw_degraded_trip && saw_degraded_clear && !wr.degraded);
    assert(saw_transient_stall_recov && saw_hard_stall_latch && saw_hard_stall_off_reset && !st.stalled);
    assert(th.suppressed >= 20u);
    assert(active_duty == 0 && starts == stops && starts >= 25u);
    uint32_t expected_spin_min = (uint32_t)(active_ms_oracle / 60000ULL);
    uint32_t actual_spin_min = fan_wear_spin_minutes_w8(&wr);
    assert(actual_spin_min >= 700u);
    assert(actual_spin_min >= expected_spin_min - 1u && actual_spin_min <= expected_spin_min + 1u);
}

static void test_wave24_efficiency_and_rpm_per_pct(void) {
    rw_fan_telemetry_t t;
    char tiny1[1] = {'X'};
    char sm16[16];
    char eff_buf[256];
    char jbuf[1024];

    /* NULL / invalid / unavailable boundaries */
    assert(rw_fan_rpm_per_pct_x10(NULL) == -1);
    assert(strcmp(rw_fan_efficiency_grade(NULL), "UNAVAILABLE") == 0);
    rw_fan_format_efficiency_report(NULL, tiny1, sizeof(tiny1));
    assert(tiny1[0] == '\0');
    rw_fan_format_efficiency_report(NULL, eff_buf, sizeof(eff_buf));
    assert(strstr(eff_buf, "grade=UNAVAILABLE") != NULL && strstr(eff_buf, "rpm_per_pct=n/a") != NULL);

    /* IDLE (duty=0, ready=1) -> rpm_per_pct_x10=-1, JSON null */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=0 target=0 auto=0 auto_duty=0 running=0 dark_pause=0 "
        "rpm=0 starts=0 stops=0 batt_dc=430 soc_dc=580 err=0 batt_soc=36", &t));
    assert(rw_fan_rpm_per_pct_x10(&t) == -1);
    assert(strcmp(rw_fan_efficiency_grade(&t), "IDLE") == 0);
    rw_fan_format_efficiency_report(&t, eff_buf, sizeof(eff_buf));
    assert(strstr(eff_buf, "grade=IDLE") != NULL && strstr(eff_buf, "rpm_per_pct=n/a") != NULL);
    rw_fan_format_json_report(&t, jbuf, sizeof(jbuf));
    assert(strstr(jbuf, "\"rpm_per_pct\":null}") != NULL);

    /* OPTIMAL (duty=65, rpm=14200 -> 218.5 RPM/%) */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=65 target=0 auto=2 auto_duty=65 running=1 dark_pause=0 "
        "rpm=14200 starts=3 stops=2 batt_dc=402 soc_dc=730 err=0 spin_min=35", &t));
    assert(rw_fan_rpm_per_pct_x10(&t) == 2185);
    assert(strcmp(rw_fan_efficiency_grade(&t), "OPTIMAL") == 0);
    rw_fan_format_efficiency_report(&t, sm16, sizeof(sm16));
    assert(strlen(sm16) < sizeof(sm16));
    rw_fan_format_efficiency_report(&t, eff_buf, sizeof(eff_buf));
    assert(strstr(eff_buf, "grade=OPTIMAL") != NULL && strstr(eff_buf, "rpm_per_pct=218.5") != NULL);
    rw_fan_format_json_report(&t, jbuf, sizeof(jbuf));
    assert(strstr(jbuf, "\"rpm_per_pct\":218.5}") != NULL);

    /* Rounding & extreme sane boundary checks (duty=1, rpm=60000 -> 600000; duty=4, rpm=1 -> 3) */
    t.duty = 1; t.rpm = 60000u;
    assert(rw_fan_rpm_per_pct_x10(&t) == 600000);
    t.duty = 4; t.rpm = 1u;
    assert(rw_fan_rpm_per_pct_x10(&t) == 3);
    t.duty = 2; t.rpm = 1u;
    assert(rw_fan_rpm_per_pct_x10(&t) == 5);

    /* NOMINAL (duty=50, rpm=8500 -> 170.0 RPM/%) */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=50 target=50 auto=0 running=1 dark_pause=0 rpm=8500 err=0", &t));
    assert(rw_fan_rpm_per_pct_x10(&t) == 1700);
    assert(strcmp(rw_fan_efficiency_grade(&t), "NOMINAL") == 0);

    /* DEGRADED (duty=75, rpm=5800 -> 77.3 RPM/%, degraded=1) */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=75 target=75 auto=0 running=1 dark_pause=0 rpm=5800 degraded=1 err=0", &t));
    assert(rw_fan_rpm_per_pct_x10(&t) == 773);
    assert(strcmp(rw_fan_efficiency_grade(&t), "DEGRADED") == 0);

    /* ZERO_RPM (duty=60, running=1, rpm=0) */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=60 target=60 auto=0 running=1 dark_pause=0 rpm=0 err=0", &t));
    assert(rw_fan_rpm_per_pct_x10(&t) == 0);
    assert(strcmp(rw_fan_efficiency_grade(&t), "ZERO_RPM") == 0);

    /* STALLED & FAULT precedence */
    assert(rw_fan_parse_stats(
        "ready=1 broken=0 duty=0 target=75 auto=0 running=0 dark_pause=0 rpm=0 stall=1 kicks=2 err=0", &t));
    assert(strcmp(rw_fan_efficiency_grade(&t), "STALLED") == 0);
    assert(rw_fan_parse_stats(
        "ready=1 broken=1 duty=0 target=0 auto=0 running=0 dark_pause=0 rpm=0 err=4", &t));
    assert(strcmp(rw_fan_efficiency_grade(&t), "FAULT") == 0);
}

/* ---- Wave-26: 4-thread concurrent read-only telemetry & thermal control 50,000-op race stress ---- */
static pthread_mutex_t g_w26_mtx = PTHREAD_MUTEX_INITIALIZER;
static char g_w26_stats[384];
static int g_w26_req_auto = 2;
static int g_w26_req_manual = 0;
static bool g_w26_req_off_reset = false;
static uint32_t g_w26_ops[4];

static void *w26_writer_thread(void *arg) {
    (void)arg;
    int ema_batt = 340;
    int ema_soc = 520;
    bool batt_act = false;
    bool soc_act = false;
    bool low_batt_cap = false;
    struct fan_stall_fsm_w7 st;
    struct fan_wear_w8 wr;
    struct fan_thrash_w8 th;
    memset(&st, 0, sizeof(st));
    memset(&wr, 0, sizeof(wr));
    memset(&th, 0, sizeof(th));

    int active_duty = 0;
    uint32_t starts = 0u;
    uint32_t stops = 0u;
    uint64_t sim_ms = 2000ULL;
    uint32_t rng = 0x26C0FFEEu;

    for (unsigned step = 0u; step < 12500u; step++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        uint32_t r2 = rng * 2654435761u;
        sim_ms += 500ULL;

        int auto_mode, manual;
        bool req_reset;
        assert(pthread_mutex_lock(&g_w26_mtx) == 0);
        auto_mode = g_w26_req_auto;
        manual = g_w26_req_manual;
        req_reset = g_w26_req_off_reset;
        g_w26_req_off_reset = false;
        assert(pthread_mutex_unlock(&g_w26_mtx) == 0);

        if (req_reset && st.stalled) {
            fan_stall_reset_w7(&st, true);
        }
        int raw_soc = 420 + (int)(r2 % 480u);
        int raw_batt = 320 + (int)((r2 >> 8) % 130u);
        int batt_soc = 10 + (int)((r2 >> 16) % 86u);
        bool chgr = ((r2 >> 24) & 3u) == 0u;

        ema_soc = fan_temp_ema_step_w6(ema_soc, raw_soc, -200, 1300, 860);
        ema_batt = fan_temp_ema_step_w6(ema_batt, raw_batt, -200, 900, 440);
        bool urgent = (ema_soc >= 860) || (ema_batt >= 440);
        int ad = (auto_mode > 0)
            ? fan_adaptive_thermal_duty_w6(auto_mode, ema_batt, ema_soc, chgr, (ema_batt >= 450) ? 2 : 1, &batt_act, &soc_act)
            : 0;
        int ad_capped = (auto_mode > 0)
            ? fan_low_batt_cap_w9(ad, batt_soc, chgr, urgent, &low_batt_cap)
            : 0;
        int want = fan_effective_duty_v54(manual, auto_mode, ad_capped);
        if (st.stalled) want = 0;
        if (active_duty == 0 && want > 0) {
            if (fan_thrash_check_start_w8(&th, sim_ms, urgent) > 0u) want = 0;
        }
        bool imm_off = (manual == 0 && auto_mode == 0) || st.stalled;
        int next_duty = fan_acoustic_ramp_step_w11(active_duty, want, auto_mode, manual, imm_off, urgent);
        if (active_duty == 0 && next_duty > 0) {
            starts++;
            fan_thrash_record_start_w8(&th, sim_ms);
        } else if (active_duty > 0 && next_duty == 0) {
            stops++;
            fan_thrash_on_stop_w8(&th, sim_ms);
        }
        active_duty = next_duty;

        uint32_t rpm = 0u;
        if (active_duty > 0) {
            fan_wear_accum_spin_ns_w8(&wr, 500ULL * 1000000ULL);
            bool sim_jam = ((step % 503u) == 0u);
            bool sim_dust = (!sim_jam && (step % 97u) == 0u);
            rpm = sim_jam ? 0u : (sim_dust ? (uint32_t)(active_duty * 72) : (uint32_t)(active_duty * 215));
            enum fan_stall_action_w7 act = fan_stall_on_tach_w7(&st, active_duty, rpm);
            if (act == FAN_STALL_ACT_FAIL_CLOSED) {
                active_duty = 0;
                rpm = 0u;
                stops++;
                fan_thrash_on_stop_w8(&th, sim_ms);
            } else {
                (void)fan_wear_on_tach_w8(&wr, active_duty, rpm, active_duty != want, act == FAN_STALL_ACT_KICK_RETRY);
            }
        }

        char next_stats[384];
        (void)snprintf(next_stats, sizeof(next_stats),
            "ready=1 broken=0 duty=%d want=%d target=%d auto=%d auto_duty=%d running=%d "
            "dark_pause=0 rpm=%u starts=%u stops=%u batt_dc=%d soc_dc=%d err=0 ramp=%d "
            "chgr=%d stall=%d kicks=%u recov=%u degraded=%d spin_min=%u thrash=%u lowbatt=%d batt_soc=%d",
            active_duty, want, manual, auto_mode, (auto_mode > 0 ? ad_capped : 0), active_duty > 0 ? 1 : 0,
            rpm, starts, stops, ema_batt, ema_soc, (active_duty != want && active_duty > 0) ? 1 : 0,
            chgr ? 1 : 0, st.stalled ? 1 : 0, st.total_kicks, st.total_recov,
            wr.degraded ? 1 : 0, fan_wear_spin_minutes_w8(&wr), th.suppressed,
            low_batt_cap ? 1 : 0, batt_soc);

        assert(pthread_mutex_lock(&g_w26_mtx) == 0);
        memcpy(g_w26_stats, next_stats, sizeof(g_w26_stats));
        g_w26_ops[0]++;
        assert(pthread_mutex_unlock(&g_w26_mtx) == 0);
    }
    return NULL;
}

static void *w26_ui_reader_thread(void *arg) {
    (void)arg;
    rw_fan_mode_t saved = RW_FAN_MODE_PERF;
    uint32_t prev_starts = 0u;
    uint32_t prev_stops = 0u;
    uint32_t prev_spin = 0u;
    uint32_t prev_kicks = 0u;

    for (unsigned i = 0u; i < 12500u; i++) {
        char snap[384];
        assert(pthread_mutex_lock(&g_w26_mtx) == 0);
        memcpy(snap, g_w26_stats, sizeof(snap));
        assert(pthread_mutex_unlock(&g_w26_mtx) == 0);

        rw_fan_telemetry_t t;
        assert(rw_fan_parse_stats(snap, &t) && t.valid && t.ready && !t.dark_pause);
        assert(t.starts >= t.stops);
        assert(t.starts >= prev_starts && t.stops >= prev_stops);
        assert(t.spin_minutes >= prev_spin && t.stall_kicks >= prev_kicks);
        if (t.stalled) assert(t.duty == 0 && !t.running);
        prev_starts = t.starts;
        prev_stops = t.stops;
        prev_spin = t.spin_minutes;
        prev_kicks = t.stall_kicks;

        rw_fan_mode_t m = rw_fan_classify_mode(&t);
        saved = rw_fan_remember_on_mode(m, saved);
        (void)rw_fan_next_toggle_mode(m, saved);

        char cmp[64];
        char exp[160];
        rw_fan_format_compact_value(&t, (i & 1u) != 0u, cmp, sizeof(cmp));
        rw_fan_format_expanded_subtitle(&t, (i & 1u) != 0u, exp, sizeof(exp));
        assert(cmp[0] != '\0' && exp[0] != '\0');
    }
    assert(pthread_mutex_lock(&g_w26_mtx) == 0);
    g_w26_ops[1] = 12500u;
    assert(pthread_mutex_unlock(&g_w26_mtx) == 0);
    return NULL;
}

static void *w26_cli_reader_thread(void *arg) {
    (void)arg;
    uint32_t prev_starts = 0u;
    uint32_t prev_spin = 0u;

    for (unsigned i = 0u; i < 12500u; i++) {
        char snap[384];
        assert(pthread_mutex_lock(&g_w26_mtx) == 0);
        memcpy(snap, g_w26_stats, sizeof(snap));
        assert(pthread_mutex_unlock(&g_w26_mtx) == 0);

        rw_fan_telemetry_t t;
        assert(rw_fan_parse_stats(snap, &t) && t.valid && t.ready && !t.dark_pause);
        assert(t.starts >= t.stops && t.starts >= prev_starts && t.spin_minutes >= prev_spin);
        prev_starts = t.starts;
        prev_spin = t.spin_minutes;

        char jbuf[1024];
        char dbuf[768];
        char ebuf[256];
        rw_fan_format_json_report(&t, jbuf, sizeof(jbuf));
        rw_fan_format_diag_report(&t, dbuf, sizeof(dbuf));
        rw_fan_format_efficiency_report(&t, ebuf, sizeof(ebuf));
        size_t jlen = strlen(jbuf);
        assert(strncmp(jbuf, "{\"schema\":\"nx789j.fan.v1\",", 26) == 0);
        assert(jlen > 40u && jbuf[jlen - 2] == '}' && jbuf[jlen - 1] == '\n');
        assert(strstr(dbuf, "NX789J Cooling Fan Diagnostics") != NULL);
        assert(strncmp(ebuf, "grade=", 6) == 0 && strstr(ebuf, "rpm_per_pct=") != NULL);
        int x10 = rw_fan_rpm_per_pct_x10(&t);
        if (t.duty > 0) assert(x10 >= 0);
        else assert(x10 == -1);
    }
    assert(pthread_mutex_lock(&g_w26_mtx) == 0);
    g_w26_ops[2] = 12500u;
    assert(pthread_mutex_unlock(&g_w26_mtx) == 0);
    return NULL;
}

static void *w26_mode_switch_thread(void *arg) {
    (void)arg;
    static const rw_fan_mode_t modes[6] = {
        RW_FAN_MODE_OFF, RW_FAN_MODE_QUIET, RW_FAN_MODE_PERF,
        RW_FAN_MODE_LOW, RW_FAN_MODE_MID, RW_FAN_MODE_MAX,
    };
    uint32_t rng = 0x5EED2626u;
    for (unsigned i = 0u; i < 12500u; i++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        rw_fan_mode_t m = modes[rng % 6u];
        int sa = -1, sd = -1;
        bool df = false;
        assert(rw_fan_mode_to_sysctls(m, &sa, &sd, &df));
        const char *cli = rw_fan_mode_cli_name(m);
        assert(cli != NULL);
        const char *argv_m[2] = {"rw-fanctl", cli};
        int pa = -1, pd = -1;
        bool pdf = false;
        assert(rw_fanctl_parse_args(2, argv_m, &pa, &pd, &pdf));
        assert(pa == sa && pd == sd && pdf == df);

        assert(pthread_mutex_lock(&g_w26_mtx) == 0);
        g_w26_req_auto = sa;
        g_w26_req_manual = sd;
        if (m == RW_FAN_MODE_OFF) g_w26_req_off_reset = true;
        g_w26_ops[3]++;
        assert(pthread_mutex_unlock(&g_w26_mtx) == 0);
    }
    return NULL;
}

static void test_wave26_4thread_concurrent_telemetry_stress(void) {
    memset(g_w26_ops, 0, sizeof(g_w26_ops));
    g_w26_req_auto = 2;
    g_w26_req_manual = 0;
    g_w26_req_off_reset = false;
    (void)snprintf(g_w26_stats, sizeof(g_w26_stats),
        "ready=1 broken=0 duty=0 want=0 target=0 auto=0 auto_duty=0 running=0 "
        "dark_pause=0 rpm=0 starts=0 stops=0 batt_dc=415 soc_dc=545 err=0 ramp=0 "
        "chgr=0 stall=0 kicks=0 recov=0 degraded=0 spin_min=0 thrash=0 lowbatt=0 batt_soc=40");

    pthread_t tids[4];
    assert(pthread_create(&tids[0], NULL, w26_writer_thread, NULL) == 0);
    assert(pthread_create(&tids[1], NULL, w26_ui_reader_thread, NULL) == 0);
    assert(pthread_create(&tids[2], NULL, w26_cli_reader_thread, NULL) == 0);
    assert(pthread_create(&tids[3], NULL, w26_mode_switch_thread, NULL) == 0);
    for (int i = 0; i < 4; i++) {
        assert(pthread_join(tids[i], NULL) == 0);
    }
    assert(g_w26_ops[0] == 12500u && g_w26_ops[1] == 12500u &&
           g_w26_ops[2] == 12500u && g_w26_ops[3] == 12500u);
}

/* ---- Wave-27: 8-thread high-contention TSan + strict UBSan 50,000-op race stress ---- */
static pthread_mutex_t g_w27_mtx = PTHREAD_MUTEX_INITIALIZER;
static char g_w27_stats[384];
static int g_w27_req_auto = 2;
static int g_w27_req_manual = 0;
static bool g_w27_req_off_reset = false;
static uint32_t g_w27_seq = 0u;
static uint32_t g_w27_ops[8];

static void *w27_writer_thread(void *arg) {
    (void)arg;
    int ema_batt = 350;
    int ema_soc = 560;
    bool batt_act = false;
    bool soc_act = false;
    bool low_batt_cap = false;
    struct fan_stall_fsm_w7 st;
    struct fan_wear_w8 wr;
    struct fan_thrash_w8 th;
    memset(&st, 0, sizeof(st));
    memset(&wr, 0, sizeof(wr));
    memset(&th, 0, sizeof(th));

    int active_duty = 0;
    uint32_t starts = 0u;
    uint32_t stops = 0u;
    uint64_t sim_ms = 5000ULL;
    uint32_t rng = 0x27CAFE42u;

    for (unsigned step = 0u; step < 6250u; step++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        uint32_t r2 = rng * 2654435761u;
        sim_ms += 500ULL;

        int auto_mode, manual;
        bool req_reset;
        assert(pthread_mutex_lock(&g_w27_mtx) == 0);
        auto_mode = g_w27_req_auto;
        manual = g_w27_req_manual;
        req_reset = g_w27_req_off_reset;
        g_w27_req_off_reset = false;
        assert(pthread_mutex_unlock(&g_w27_mtx) == 0);

        if (req_reset && st.stalled) {
            fan_stall_reset_w7(&st, true);
        }
        int raw_soc = 400 + (int)(r2 % 510u);
        int raw_batt = 310 + (int)((r2 >> 8) % 145u);
        int batt_soc = 8 + (int)((r2 >> 16) % 90u);
        bool chgr = ((r2 >> 24) & 3u) == 0u;

        ema_soc = fan_temp_ema_step_w6(ema_soc, raw_soc, -200, 1300, 860);
        ema_batt = fan_temp_ema_step_w6(ema_batt, raw_batt, -200, 900, 440);
        bool urgent = (ema_soc >= 860) || (ema_batt >= 440);
        int ad = (auto_mode > 0)
            ? fan_adaptive_thermal_duty_w6(auto_mode, ema_batt, ema_soc, chgr, (ema_batt >= 450) ? 2 : 1, &batt_act, &soc_act)
            : 0;
        int ad_capped = (auto_mode > 0)
            ? fan_low_batt_cap_w9(ad, batt_soc, chgr, urgent, &low_batt_cap)
            : 0;
        int want = fan_effective_duty_v54(manual, auto_mode, ad_capped);
        if (st.stalled) want = 0;
        if (active_duty == 0 && want > 0) {
            if (fan_thrash_check_start_w8(&th, sim_ms, urgent) > 0u) want = 0;
        }
        bool imm_off = (manual == 0 && auto_mode == 0) || st.stalled;
        int next_duty = fan_acoustic_ramp_step_w11(active_duty, want, auto_mode, manual, imm_off, urgent);
        if (active_duty == 0 && next_duty > 0) {
            starts++;
            fan_thrash_record_start_w8(&th, sim_ms);
        } else if (active_duty > 0 && next_duty == 0) {
            stops++;
            fan_thrash_on_stop_w8(&th, sim_ms);
        }
        active_duty = next_duty;

        uint32_t rpm = 0u;
        if (active_duty > 0) {
            fan_wear_accum_spin_ns_w8(&wr, 500ULL * 1000000ULL);
            bool sim_jam = ((step % 419u) == 0u);
            bool sim_dust = (!sim_jam && (step % 83u) == 0u);
            rpm = sim_jam ? 0u : (sim_dust ? (uint32_t)(active_duty * 70) : (uint32_t)(active_duty * 218));
            enum fan_stall_action_w7 act = fan_stall_on_tach_w7(&st, active_duty, rpm);
            if (act == FAN_STALL_ACT_FAIL_CLOSED) {
                active_duty = 0;
                rpm = 0u;
                stops++;
                fan_thrash_on_stop_w8(&th, sim_ms);
            } else {
                (void)fan_wear_on_tach_w8(&wr, active_duty, rpm, active_duty != want, act == FAN_STALL_ACT_KICK_RETRY);
            }
        }

        char next_stats[384];
        (void)snprintf(next_stats, sizeof(next_stats),
            "ready=1 broken=0 duty=%d want=%d target=%d auto=%d auto_duty=%d running=%d "
            "dark_pause=0 rpm=%u starts=%u stops=%u batt_dc=%d soc_dc=%d err=0 ramp=%d "
            "chgr=%d stall=%d kicks=%u recov=%u degraded=%d spin_min=%u thrash=%u lowbatt=%d batt_soc=%d",
            active_duty, want, manual, auto_mode, (auto_mode > 0 ? ad_capped : 0), active_duty > 0 ? 1 : 0,
            rpm, starts, stops, ema_batt, ema_soc, (active_duty != want && active_duty > 0) ? 1 : 0,
            chgr ? 1 : 0, st.stalled ? 1 : 0, st.total_kicks, st.total_recov,
            wr.degraded ? 1 : 0, fan_wear_spin_minutes_w8(&wr), th.suppressed,
            low_batt_cap ? 1 : 0, batt_soc);

        assert(pthread_mutex_lock(&g_w27_mtx) == 0);
        memcpy(g_w27_stats, next_stats, sizeof(g_w27_stats));
        g_w27_seq++;
        g_w27_ops[0]++;
        assert(pthread_mutex_unlock(&g_w27_mtx) == 0);
    }
    return NULL;
}

static void *w27_ui_reader_thread(void *arg) {
    unsigned tid = *(const unsigned *)arg;
    rw_fan_mode_t saved = RW_FAN_MODE_PERF;
    uint32_t prev_seq = 0u;
    uint32_t prev_starts = 0u;
    uint32_t prev_stops = 0u;
    uint32_t prev_spin = 0u;

    for (unsigned i = 0u; i < 6250u; i++) {
        char snap[384];
        uint32_t seq;
        assert(pthread_mutex_lock(&g_w27_mtx) == 0);
        memcpy(snap, g_w27_stats, sizeof(snap));
        seq = g_w27_seq;
        assert(pthread_mutex_unlock(&g_w27_mtx) == 0);

        assert(seq >= prev_seq);
        prev_seq = seq;

        rw_fan_telemetry_t t;
        assert(rw_fan_parse_stats(snap, &t) && t.valid && t.ready && !t.dark_pause);
        assert(t.starts >= t.stops && t.starts >= prev_starts && t.stops >= prev_stops && t.spin_minutes >= prev_spin);
        if (t.stalled) assert(t.duty == 0 && !t.running);
        prev_starts = t.starts;
        prev_stops = t.stops;
        prev_spin = t.spin_minutes;

        rw_fan_mode_t m = rw_fan_classify_mode(&t);
        saved = rw_fan_remember_on_mode(m, saved);
        (void)rw_fan_next_toggle_mode(m, saved);
        char cmp[64];
        char exp[160];
        rw_fan_format_compact_value(&t, ((i + tid) & 1u) != 0u, cmp, sizeof(cmp));
        rw_fan_format_expanded_subtitle(&t, ((i + tid) & 1u) != 0u, exp, sizeof(exp));
        assert(cmp[0] != '\0' && exp[0] != '\0');
    }
    assert(pthread_mutex_lock(&g_w27_mtx) == 0);
    g_w27_ops[tid] = 6250u;
    assert(pthread_mutex_unlock(&g_w27_mtx) == 0);
    return NULL;
}

static void *w27_cli_reader_thread(void *arg) {
    unsigned tid = *(const unsigned *)arg;
    uint32_t prev_seq = 0u;
    for (unsigned i = 0u; i < 6250u; i++) {
        char snap[384];
        uint32_t seq;
        assert(pthread_mutex_lock(&g_w27_mtx) == 0);
        memcpy(snap, g_w27_stats, sizeof(snap));
        seq = g_w27_seq;
        assert(pthread_mutex_unlock(&g_w27_mtx) == 0);
        assert(seq >= prev_seq);
        prev_seq = seq;

        rw_fan_telemetry_t t;
        assert(rw_fan_parse_stats(snap, &t) && t.valid && t.ready && !t.dark_pause);
        char jbuf[1024];
        char dbuf[768];
        char ebuf[256];
        rw_fan_format_json_report(&t, jbuf, sizeof(jbuf));
        rw_fan_format_diag_report(&t, dbuf, sizeof(dbuf));
        rw_fan_format_efficiency_report(&t, ebuf, sizeof(ebuf));
        assert(strncmp(jbuf, "{\"schema\":\"nx789j.fan.v1\",", 26) == 0);
        assert(strstr(dbuf, "NX789J Cooling Fan Diagnostics") != NULL);
        const char *grade = rw_fan_efficiency_grade(&t);
        assert(grade != NULL && strstr(ebuf, grade) != NULL);
        int x10 = rw_fan_rpm_per_pct_x10(&t);
        assert((t.duty > 0 && x10 >= 0) || (t.duty == 0 && x10 == -1));
    }
    assert(pthread_mutex_lock(&g_w27_mtx) == 0);
    g_w27_ops[tid] = 6250u;
    assert(pthread_mutex_unlock(&g_w27_mtx) == 0);
    return NULL;
}

static void *w27_mode_switch_thread(void *arg) {
    unsigned tid = *(const unsigned *)arg;
    static const rw_fan_mode_t modes[6] = {
        RW_FAN_MODE_OFF, RW_FAN_MODE_QUIET, RW_FAN_MODE_PERF,
        RW_FAN_MODE_LOW, RW_FAN_MODE_MID, RW_FAN_MODE_MAX,
    };
    uint32_t rng = 0x27001100u ^ (tid * 0x9E3779B9u);
    for (unsigned i = 0u; i < 6250u; i++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        rw_fan_mode_t m = modes[rng % 6u];
        int sa = -1, sd = -1;
        bool df = false;
        assert(rw_fan_mode_to_sysctls(m, &sa, &sd, &df));
        const char *cli = rw_fan_mode_cli_name(m);
        const char *argv_m[2] = {"rw-fanctl", cli};
        int pa = -1, pd = -1;
        bool pdf = false;
        assert(rw_fanctl_parse_args(2, argv_m, &pa, &pd, &pdf));
        assert(pa == sa && pd == sd && pdf == df);

        assert(pthread_mutex_lock(&g_w27_mtx) == 0);
        g_w27_req_auto = sa;
        g_w27_req_manual = sd;
        if (m == RW_FAN_MODE_OFF) g_w27_req_off_reset = true;
        g_w27_ops[tid]++;
        assert(pthread_mutex_unlock(&g_w27_mtx) == 0);
    }
    return NULL;
}

static void *w27_burst_and_health_thread(void *arg) {
    unsigned tid = *(const unsigned *)arg;
    uint32_t rng = 0x27B05701u;
    for (unsigned i = 0u; i < 6250u; i++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        char cstr[16], istr[16];
        int req_c = 2 + (int)(rng % 29u);
        int req_i = 20 + (int)((rng >> 8) % 4981u);
        (void)snprintf(cstr, sizeof(cstr), "%d", req_c);
        (void)snprintf(istr, sizeof(istr), "%d", req_i);
        const char *argv_ok[4] = {"rw-fanctl", "json-burst", cstr, istr};
        int out_c = 0, out_i = 0;
        assert(rw_fanctl_parse_burst_args(4, argv_ok, &out_c, &out_i));
        assert(out_c == req_c && out_i == req_i);

        const char *argv_bad[4] = {"rw-fanctl", "json-burst", "31", "500"};
        assert(!rw_fanctl_parse_burst_args(4, argv_bad, &out_c, &out_i));

        char snap[384];
        assert(pthread_mutex_lock(&g_w27_mtx) == 0);
        memcpy(snap, g_w27_stats, sizeof(snap));
        assert(pthread_mutex_unlock(&g_w27_mtx) == 0);
        rw_fan_telemetry_t t;
        assert(rw_fan_parse_stats(snap, &t) && t.valid);
        assert(rw_fan_health_label(&t) != NULL && rw_fan_health_advice(&t) != NULL);
    }
    assert(pthread_mutex_lock(&g_w27_mtx) == 0);
    g_w27_ops[tid] = 6250u;
    assert(pthread_mutex_unlock(&g_w27_mtx) == 0);
    return NULL;
}

static void test_wave27_tsan_8thread_contention_stress(void) {
    memset(g_w27_ops, 0, sizeof(g_w27_ops));
    g_w27_req_auto = 2;
    g_w27_req_manual = 0;
    g_w27_req_off_reset = false;
    g_w27_seq = 0u;
    (void)snprintf(g_w27_stats, sizeof(g_w27_stats),
        "ready=1 broken=0 duty=0 want=0 target=0 auto=0 auto_duty=0 running=0 "
        "dark_pause=0 rpm=0 starts=0 stops=0 batt_dc=415 soc_dc=545 err=0 ramp=0 "
        "chgr=0 stall=0 kicks=0 recov=0 degraded=0 spin_min=0 thrash=0 lowbatt=0 batt_soc=40");

    static const unsigned ids[8] = {0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u};
    pthread_t tids[8];
    assert(pthread_create(&tids[0], NULL, w27_writer_thread, NULL) == 0);
    assert(pthread_create(&tids[1], NULL, w27_ui_reader_thread, (void *)&ids[1]) == 0);
    assert(pthread_create(&tids[2], NULL, w27_ui_reader_thread, (void *)&ids[2]) == 0);
    assert(pthread_create(&tids[3], NULL, w27_cli_reader_thread, (void *)&ids[3]) == 0);
    assert(pthread_create(&tids[4], NULL, w27_cli_reader_thread, (void *)&ids[4]) == 0);
    assert(pthread_create(&tids[5], NULL, w27_mode_switch_thread, (void *)&ids[5]) == 0);
    assert(pthread_create(&tids[6], NULL, w27_mode_switch_thread, (void *)&ids[6]) == 0);
    assert(pthread_create(&tids[7], NULL, w27_burst_and_health_thread, (void *)&ids[7]) == 0);
    for (int i = 0; i < 8; i++) {
        assert(pthread_join(tids[i], NULL) == 0);
    }
    for (int i = 0; i < 8; i++) {
        assert(g_w27_ops[i] == 6250u);
    }
    assert(g_w27_seq == 6250u);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--tsan-only") == 0) {
        test_wave26_4thread_concurrent_telemetry_stress();
        test_wave27_tsan_8thread_contention_stress();
        printf("CC_FAN_HOST_TSAN_TESTS_OK\n");
        return 0;
    }
    test_v54_kernel_policy();
    test_wave6_ema_and_adaptive_curve();
    test_wave6_acoustic_ramp_and_cadence();
    test_wave6_closed_loop_sim_and_fuzz();
    test_wave7_stall_detection_and_recovery();
    test_wave8_degradation_wear_and_thrash();
    test_wave9_low_battery_cap();
    test_wave11_mode_aware_acoustic_ramp();
    test_wave12_combined_alarms_multisize_and_lifecycle();
    test_wave17_six_state_coupled_fuzz();
    test_wave20_cc_ui_state_machine_fuzz();
    test_wave22_24h_long_soak_stress();
    test_wave24_efficiency_and_rpm_per_pct();
    test_wave26_4thread_concurrent_telemetry_stress();
    test_wave27_tsan_8thread_contention_stress();
    test_stats_parsing();
    test_mode_transitions_and_sysctl_order();
    test_formatters();
    test_fanctl_args_strict();
    test_kernel_permission_gate();
    printf("CC_FAN_HOST_C_TESTS_OK\n");
    return 0;
}
"""


def _parse_harness_outputs(stdout: str) -> tuple[list[dict[str, object]], list[tuple[str, str]], str, str]:
    json_samples = [
        json.loads(line[len("JSON_SAMPLE:"):])
        for line in stdout.splitlines()
        if line.startswith("JSON_SAMPLE:")
    ]
    assert len(json_samples) == 3, f"Expected 3 JSON samples, got {len(json_samples)}"
    j_lb, j_null, j_off = json_samples
    assert j_lb["schema"] == "nx789j.fan.v1" and j_lb["valid"] is True
    assert j_lb["status"] == "OK" and j_lb["low_batt_cap"] is True and j_lb["batt_soc"] == 14
    assert j_lb["duty"] == 65 and j_lb["rpm"] == 14200 and j_lb["spin_min"] == 35 and j_lb["rpm_per_pct"] == 218.5
    assert j_null["schema"] == "nx789j.fan.v1" and j_null["valid"] is False and j_null["status"] == "UNAVAILABLE"
    assert j_off["valid"] is True and j_off["soc_dc"] is None and j_off["batt_dc"] is None and j_off["batt_soc"] is None and j_off["rpm_per_pct"] is None

    e2e_blocks: list[tuple[str, str]] = []
    cur_prof: str | None = None
    cur_lines: list[str] = []
    for line in stdout.splitlines():
        if line.startswith("E2E_BEGIN:"):
            cur_prof = line[len("E2E_BEGIN:"):]
            cur_lines = []
        elif line == "E2E_END" and cur_prof is not None:
            e2e_blocks.append((cur_prof, "\n".join(cur_lines) + "\n"))
            cur_prof = None
        elif cur_prof is not None:
            cur_lines.append(line)
    assert len(e2e_blocks) == 5, f"Expected 5 C->Python E2E blocks, got {len(e2e_blocks)}"

    series_lines: list[str] = []
    in_series = False
    for line in stdout.splitlines():
        if line == "SERIES_E2E_BEGIN":
            in_series = True
        elif line == "SERIES_E2E_END":
            in_series = False
        elif in_series:
            series_lines.append(line)
    assert len(series_lines) == 12, f"Expected 12 C->Python NDJSON series lines, got {len(series_lines)}"
    series_ndjson = "\n".join(series_lines) + "\n"

    soak24h_lines: list[str] = []
    in_soak = False
    for line in stdout.splitlines():
        if line == "SOAK24H_E2E_BEGIN":
            in_soak = True
        elif line == "SOAK24H_E2E_END":
            in_soak = False
        elif in_soak:
            soak24h_lines.append(line)
    assert len(soak24h_lines) == 12, f"Expected 12 C->Python 24h long-soak NDJSON lines, got {len(soak24h_lines)}"
    soak24h_ndjson = "\n".join(soak24h_lines) + "\n"
    return json_samples, e2e_blocks, series_ndjson, soak24h_ndjson


def _run_tsan_binary(tsan_exe: Path, label: str) -> str:
    env = dict(os.environ)
    env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
    run_res = subprocess.run([str(tsan_exe), "--tsan-only"], capture_output=True, text=True, env=env)
    mode = "direct"
    # On Linux 6.6+/WSL2 with 32-bit ASLR entropy, gcc's libtsan shadow layout can hit
    # `FATAL: ThreadSanitizer: unexpected memory mapping` before main(); retry with per-process
    # `setarch -R` ONLY for that exact loader-mapping error (never for data races!).
    if (
        run_res.returncode != 0
        and "unexpected memory mapping" in run_res.stderr
        and "WARNING: ThreadSanitizer" not in run_res.stderr
        and shutil.which("setarch")
    ):
        run_res = subprocess.run(
            ["setarch", platform.machine(), "-R", str(tsan_exe), "--tsan-only"],
            capture_output=True, text=True, env=env,
        )
        mode = "setarch-R"
    if (
        run_res.returncode != 0
        or "CC_FAN_HOST_TSAN_TESTS_OK" not in run_res.stdout
        or "WARNING: ThreadSanitizer" in run_res.stderr
        or "SUMMARY: ThreadSanitizer" in run_res.stderr
    ):
        raise AssertionError(
            f"Host TSan ({label}/{mode}) failed (rc={run_res.returncode}):\n"
            f"STDOUT:\n{run_res.stdout}\nSTDERR:\n{run_res.stderr}"
        )
    return mode


def run_host_c_tests() -> tuple[list[tuple[str, str]], str, str]:
    compilers = find_host_compilers()
    fan_src = FAN_C.read_text(encoding="utf-8")
    kernel_helpers = extract_between(
        fan_src,
        "static int\nfan_thermal_curve_duty(",
        "/* ---- End pure Wave-11 mode-aware acoustic slew-rate ramp ---- */",
    )
    harness_src = HOST_C_HARNESS_TEMPLATE.replace("__KERNEL_HELPERS__", kernel_helpers)

    primary_out: tuple[list[dict[str, object]], list[tuple[str, str]], str, str] | None = None
    asan_passed: list[str] = []
    tsan_passed: list[str] = []

    with tempfile.TemporaryDirectory(prefix="cc_fan_host_test_") as td:
        td_path = Path(td)
        harness = td_path / "harness.c"
        harness.write_text(harness_src, encoding="utf-8", newline="\n")

        for idx, (label, cc) in enumerate(compilers):
            # 1. Strict ASan + non-recoverable UBSan full suite
            exe_asan = td_path / f"harness_asan_{idx}"
            cmd_asan = [
                cc,
                "-std=c11",
                "-O1", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                "-pthread",
                "-I", str(CC_DIR),
                str(harness),
                "-o", str(exe_asan),
            ]
            res = subprocess.run(cmd_asan, capture_output=True, text=True)
            if res.returncode != 0:
                raise AssertionError(f"Host C ASan+UBSan build failed ({label}):\n{res.stdout}\n{res.stderr}")
            run_res = subprocess.run([str(exe_asan)], capture_output=True, text=True)
            if run_res.returncode != 0 or "CC_FAN_HOST_C_TESTS_OK" not in run_res.stdout:
                raise AssertionError(f"Host C ASan+UBSan run failed ({label}):\n{run_res.stdout}\n{run_res.stderr}")
            parsed = _parse_harness_outputs(run_res.stdout)
            if primary_out is None:
                primary_out = parsed
            else:
                # Dual-compiler determinism: byte-exact parity across JSON/E2E/series/24h-soak streams!
                assert parsed == primary_out, f"Dual-compiler output drift between {compilers[0][0]} and {label}!"
            asan_passed.append(label)

            # 2. Strict ThreadSanitizer (-fsanitize=thread) 4-thread + 8-thread (100,000 concurrent ops) race audit
            exe_tsan = td_path / f"harness_tsan_{idx}"
            cmd_tsan = [
                cc,
                "-std=c11",
                "-O1", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=thread",
                "-fno-omit-frame-pointer",
                "-pthread",
                "-I", str(CC_DIR),
                str(harness),
                "-o", str(exe_tsan),
            ]
            res_t = subprocess.run(cmd_tsan, capture_output=True, text=True)
            if res_t.returncode != 0:
                raise AssertionError(f"Host C TSan build failed ({label}):\n{res_t.stdout}\n{res_t.stderr}")
            tmode = _run_tsan_binary(exe_tsan, label)
            tsan_passed.append(f"{label}({tmode})")

    assert primary_out is not None
    _, e2e_blocks, series_ndjson, soak24h_ndjson = primary_out
    print(
        f"[PASS] Dual-compiler strict ASan+UBSan ({', '.join(asan_passed)}) + "
        f"ThreadSanitizer 100k-op 4T+8T zero-race ({', '.join(tsan_passed)}) "
        f"(Wave-6..27 + 460k+ fuzz/24h soak/concurrent stress + RFC 8259 JSON + gate)"
    )
    return e2e_blocks, series_ndjson, soak24h_ndjson


def run_verify_live_tests(e2e_blocks: list[tuple[str, str]], series_ndjson: str, soak24h_ndjson: str) -> None:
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
        assert names.get("efficiency_json_parity") is True, f"efficiency_json_parity missing/failed for {prof}"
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

        # Wave-17 --compare BASE_JSON CUR_JSON cross-wave regression gate (`nx789j.fan.diff.v1`)
        base_all_j = tdp / "base_all.json"
        cur_all_j = tdp / "cur_all.json"
        diff_pass_html = tdp / "diff_pass.html"
        diff_pass_md = tdp / "diff_pass.md"
        base_all_j.write_text(json.dumps(v_all) + "\n", encoding="utf-8", newline="\n")
        cur_all_expanded = dict(v_all, checks_passed=v_all["checks_passed"] + 5)
        cur_all_j.write_text(json.dumps(cur_all_expanded) + "\n", encoding="utf-8", newline="\n")
        r_dp = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--compare", str(base_all_j), str(cur_all_j),
                "--report-html", str(diff_pass_html),
                "--report-md", str(diff_pass_md),
            ],
            capture_output=True, text=True,
        )
        assert r_dp.returncode == 0, f"--compare PASS failed:\n{r_dp.stdout}\n{r_dp.stderr}"
        vdp = json.loads(r_dp.stdout)
        assert vdp["schema"] == "nx789j.fan.diff.v1" and vdp["verdict"] == "PASS" and vdp["readonly"] is True
        assert vdp["regression_count"] == 0 and vdp["improvement_count"] >= 1
        dph_b = diff_pass_html.read_bytes()
        dpm_b = diff_pass_md.read_bytes()
        assert b"\r" not in dph_b and b"\r" not in dpm_b
        dph = dph_b.decode("utf-8")
        dpm = dpm_b.decode("utf-8")
        assert "Cross-Wave Metric Deltas" in dph and "Improvements" in dph
        assert "<script" not in dph.lower() and "http://" not in dph and "https://" not in dph
        assert "## Cross-Wave Diff Summary" in dpm and "## Improvements" in dpm

        # Regression A (verify.v1): SPMI errors + hardware fault + verdict PASS->FAIL -> RC=2
        base_sng = json.loads(r_ovh.stdout)
        cur_sng_bad = json.loads(r_ovh.stdout)
        cur_sng_bad["verdict"] = "FAIL"
        cur_sng_bad["checks_failed"] = 2
        cur_sng_bad["telemetry"]["spmi_errors"] = 3
        cur_sng_bad["telemetry"]["broken"] = True
        cur_sng_bad["telemetry"]["dark_pause"] = True
        bs_f = tdp / "base_sng.json"
        cs_f = tdp / "cur_sng.json"
        diff_reg_html = tdp / "diff_reg.html"
        diff_reg_md = tdp / "diff_reg.md"
        bs_f.write_text(json.dumps(base_sng) + "\n", encoding="utf-8", newline="\n")
        cs_f.write_text(json.dumps(cur_sng_bad) + "\n", encoding="utf-8", newline="\n")
        r_dreg = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--compare", str(bs_f), str(cs_f),
                "--report-html", str(diff_reg_html),
                "--report-md", str(diff_reg_md),
            ],
            capture_output=True, text=True,
        )
        assert r_dreg.returncode == 2
        vdreg = json.loads(r_dreg.stdout)
        reg_codes = {r["code"] for r in vdreg["regressions"]}
        assert vdreg["schema"] == "nx789j.fan.diff.v1" and vdreg["verdict"] == "REGRESSION"
        assert {"verdict_regressed", "spmi_errors_increased", "hardware_fault_new", "dark_pause_reintroduced"} <= reg_codes
        assert "Regressions Detected" in diff_reg_html.read_text(encoding="utf-8")
        assert "## Regressions Detected" in diff_reg_md.read_text(encoding="utf-8")

        # Regression B (series.v1): slew jump + thermal low-RPM streak + final_status OK->DEGRADED -> RC=2
        base_ser_j = tdp / "base_ser.json"
        cur_ser_j = tdp / "cur_ser.json"
        cur_ser_bad = json.loads(r_ser_f.stdout)
        cur_ser_bad["summary"]["max_up_delta"] = 18
        cur_ser_bad["summary"]["high_duty_low_rpm_streak"] = 4
        cur_ser_bad["summary"]["final_status"] = "DEGRADED"
        base_ser_j.write_text(r_ser_f.stdout, encoding="utf-8", newline="\n")
        cur_ser_j.write_text(json.dumps(cur_ser_bad) + "\n", encoding="utf-8", newline="\n")
        r_dsreg = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(base_ser_j), str(cur_ser_j)],
            capture_output=True, text=True,
        )
        assert r_dsreg.returncode == 2
        vds = json.loads(r_dsreg.stdout)
        sreg_codes = {r["code"] for r in vds["regressions"]}
        assert {"slew_up_regressed", "thermal_low_rpm_streak_worsened", "final_status_degraded"} <= sreg_codes

        # Regression C (serial.v1): COM6 ready banner lost + unsolicited start in boot-silent -> RC=2
        base_com6_j = tdp / "base_com6.json"
        cur_com6_j = tdp / "cur_com6.json"
        cur_com6_bad = json.loads(r_sl.stdout)
        cur_com6_bad["verdict"] = "FAIL"
        cur_com6_bad["serial_summary"]["ready_verified"] = False
        cur_com6_bad["serial_summary"]["starts_logged"] = 1
        base_com6_j.write_text(r_sl.stdout, encoding="utf-8", newline="\n")
        cur_com6_j.write_text(json.dumps(cur_com6_bad) + "\n", encoding="utf-8", newline="\n")
        r_dcom6 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(base_com6_j), str(cur_com6_j)],
            capture_output=True, text=True,
        )
        assert r_dcom6.returncode == 2
        com6_codes = {r["code"] for r in json.loads(r_dcom6.stdout)["regressions"]}
        assert {"serial_ready_lost", "serial_boot_silent_broken"} <= com6_codes

        # Regression D (schema mismatch: series.v1 vs serial.v1) + XSS escaping in diff HTML -> RC=2
        r_dmis = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(base_ser_j), str(base_com6_j)],
            capture_output=True, text=True,
        )
        assert r_dmis.returncode == 2
        assert "schema_mismatch" in {r["code"] for r in json.loads(r_dmis.stdout)["regressions"]}

        # Improvement recovery test (FAIL -> PASS with 0 regressions -> RC=0)
        r_dimp = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(cs_f), str(bs_f)],
            capture_output=True, text=True,
        )
        assert r_dimp.returncode == 0
        vimp = json.loads(r_dimp.stdout)
        assert vimp["verdict"] == "PASS" and vimp["regression_count"] == 0
        assert "verdict_recovered" in {i["code"] for i in vimp["improvements"]}

        # Wave-17 --offline-fixture diff-all self-contained diff suite + SVG HTML/MD report
        diff_all_html = tdp / "diff_all.html"
        diff_all_md = tdp / "diff_all.md"
        r_dall = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "diff-all",
                "--report-html", str(diff_all_html),
                "--report-md", str(diff_all_md),
            ],
            capture_output=True, text=True,
        )
        assert r_dall.returncode == 0, f"--offline-fixture diff-all failed:\n{r_dall.stdout}\n{r_dall.stderr}"
        vdall = json.loads(r_dall.stdout)
        assert vdall["schema"] == "nx789j.fan.diff.v1" and vdall["verdict"] == "PASS" and vdall["readonly"] is True
        assert vdall["checks_passed"] == 10 and vdall["checks_failed"] == 0
        assert vdall["diff_suites"]["diff_v58w6_to_v58w7_live_pass"]["verdict"] == "PASS"
        assert vdall["diff_suites"]["diff_v58w7_to_v58w8_live_pass"]["verdict"] == "PASS"
        assert len(vdall["negative_guards"]) == 5 and all(v == "CAUGHT" for v in vdall["negative_guards"].values())
        dah_b = diff_all_html.read_bytes()
        dam_b = diff_all_md.read_bytes()
        assert b"\r" not in dah_b and b"\r" not in dam_b
        dah = dah_b.decode("utf-8")
        assert "<svg " in dah and "Cross-Wave Diff Summary" in dah and "<script" not in dah.lower()
        assert "http://" not in dah and "https://" not in dah
        assert "## Cross-Wave Diff Summary" in dam_b.decode("utf-8")

        # Wave-18: #1081 real v58-wave6 hardware capture fixture + exact `scripts/host/hot.py` protocol mock
        r_w6live = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58-wave6-live"],
            capture_output=True, text=True,
        )
        assert r_w6live.returncode == 0, f"v58-wave6-live fixture failed:\n{r_w6live.stdout}\n{r_w6live.stderr}"
        vw6 = json.loads(r_w6live.stdout)
        assert vw6["verdict"] == "PASS" and vw6["telemetry"]["batt_dc"] == 400 and vw6["telemetry"]["soc_dc"] == 515
        assert vw6["telemetry"]["batt_soc"] == 45 and vw6["telemetry"]["low_batt_cap"] is False
        assert {c["name"]: c["ok"] for c in vw6["checks"]}.get("profile_v58_wave6_live_sensors") is True

        # Exact `scripts/host/hot.py` protocol mock:
        #   - `--port COM7 sysctl hw.nx789j_fan_stats` (strictly NO value arg!) -> raw bytes `status=0: ...\x00\n`
        #   - `--port COM7 run /var/jb/usr/bin/sh -c <cmd>` -> ANSI + NUL + CRLF + `[exit=0]\n`
        real_hot_log = tdp / "real_hot_calls.log"
        mock_real_hot = tdp / "mock_real_hot.py"
        w6_j, w6_d, w6_eff, w6_raw = (
            json.dumps(vw6["telemetry"], separators=(",", ":")),
            "NX789J Cooling Fan Diagnostics\n"
            "status=OK mode=off ready=1 broken=0 stalled=0 degraded=0 low_batt_cap=0\n"
            "pwm: active=0% want=0% target=0% auto=0 auto_duty=0% ramp=0 chgr_fast=0\n"
            "tach: rpm=0 running=0 dark_pause=0\n"
            "thermal: soc=51.5°C batt=40.0°C batt_soc=45\n"
            "wear: starts=0 stops=0 spin_min=0 kicks=0 recov=0 thrash=0 spmi_err=0\n"
            "advice=healthy\n",
            "grade=IDLE status=OK mode=off duty=0% rpm=0 rpm_per_pct=n/a spin_min=0 soc=51.5°C batt=40.0°C advice=healthy\n",
            "ready=1 broken=0 duty=0 target=0 auto=0 auto_duty=0 running=0 dark_pause=0 "
            "rpm=0 pulses=0 starts=0 stops=0 c210=0x100 g210=0/0 batt_c=35 batt_dc=400 "
            "soc_dc=515 err=0 want=0 ramp=0 chgr=0 stall=0 kicks=0 recov=0 degraded=0 "
            "spin_min=0 thrash=0 lowbatt=0 batt_soc=45",
        )
        mock_real_hot.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            f"logp = Path({str(real_hot_log)!r})\n"
            f"JLINE = {w6_j!r}\n"
            f"DIAG = {w6_d!r}\n"
            f"EFF = {w6_eff!r}\n"
            f"RAW = {w6_raw!r}\n"
            f"BURST = {burst_frames!r}\n"
            "argv = sys.argv[1:]\n"
            "assert argv[:2] == ['--port', 'COM7'], f'bad port argv: {argv}'\n"
            "sub = argv[2]\n"
            "with logp.open('a', encoding='utf-8') as f: f.write(' '.join(argv) + '\\n')\n"
            "if sub == 'sysctl':\n"
            "    assert len(argv) == 4, f'FORBIDDEN write sysctl args: {argv}'\n"
            "    assert argv[3] == 'hw.nx789j_fan_stats', f'unexpected sysctl: {argv[3]}'\n"
            "    sys.stdout.buffer.write(b'status=0: ' + RAW.encode('utf-8') + b'\\x00\\r\\n')\n"
            "elif sub == 'run':\n"
            "    assert argv[3:5] == ['/var/jb/usr/bin/sh', '-c'], f'bad run wrapper: {argv}'\n"
            "    cmd = argv[5]\n"
            "    if 'json-burst 6 500' in cmd:\n"
            "        body = '\\x1b[32m' + '\\r\\n'.join(BURST) + '\\x1b[0m\\x00\\r\\n[exit=0]\\r\\n'\n"
            "        sys.stdout.buffer.write(body.encode('utf-8'))\n"
            "    elif 'rw-fanctl json' in cmd:\n"
            "        sys.stdout.buffer.write(('\\x1b[36m' + JLINE + '\\x1b[0m\\x00\\r\\n[exit=0]\\r\\n').encode('utf-8'))\n"
            "    elif 'rw-fanctl diag' in cmd:\n"
            "        sys.stdout.buffer.write((DIAG.replace('\\n', '\\r\\n') + '\\x00[exit=0]\\r\\n').encode('utf-8'))\n"
            "    elif 'rw-fanctl efficiency' in cmd:\n"
            "        sys.stdout.buffer.write((EFF.replace('\\n', '\\r\\n') + '\\x00[exit=0]\\r\\n').encode('utf-8'))\n"
            "    else:\n"
            "        raise SystemExit(99)\n"
            "else:\n"
            "    raise SystemExit(98)\n",
            encoding="utf-8",
            newline="\n",
        )
        r_real_com7 = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7", "--expect-profile", "v58-wave6-live",
                "--hot-py", str(mock_real_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_real_com7.returncode == 0, f"real hot.py --com7 failed:\n{r_real_com7.stdout}\n{r_real_com7.stderr}"
        vrc7 = json.loads(r_real_com7.stdout)
        rc7_chks = {c["name"]: c["ok"] for c in vrc7["checks"]}
        assert vrc7["verdict"] == "PASS" and vrc7["capture_source"] == "com7-rw-fanctl+efficiency+sysctl"
        assert rc7_chks.get("diag_json_parity") is True and rc7_chks.get("efficiency_json_parity") is True
        assert rc7_chks.get("boot_idle_tlmm_g210_low") is True and rc7_chks.get("profile_v58_wave6_live_sensors") is True

        r_real_burst = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7-burst", "6", "--port", "COM7", "--interval-ms", "500",
                "--hot-py", str(mock_real_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_real_burst.returncode == 0, f"real hot.py --com7-burst failed:\n{r_real_burst.stdout}\n{r_real_burst.stderr}"
        vrb = json.loads(r_real_burst.stdout)
        assert vrb["schema"] == "nx789j.fan.series.v1" and vrb["verdict"] == "PASS" and vrb["captured_samples"] == 6

        real_calls = real_hot_log.read_text(encoding="utf-8").splitlines()
        assert len(real_calls) == 5, f"Expected 4 (--com7 3-source+sysctl) + 1 (--com7-burst) calls, got {real_calls}"
        assert sum(1 for c in real_calls if " sysctl hw.nx789j_fan_stats" in c) == 1
        assert sum(1 for c in real_calls if " run /var/jb/usr/bin/sh -c " in c) == 4

        # ANSI + NUL + CRLF real COM6 serial log sanitization test
        ansi_com6 = tdp / "com6_ansi_nul.log"
        ansi_com6.write_bytes(
            b"\x00\x1b[1;32m[    2.418] rm-fan: ready (OFF at boot, 0 hw writes; "
            b"pwm190=a611/o0 lpg1eb=a616/o0/s0xb clk=1 div=1 m=0 max=511 period=40000ns; 0x1ee hard-skipped)\x1b[0m\r\n"
            b"\x00[   30.000] --- orderly restart requested by iOS ---\r\n"
        )
        r_ansi_s = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--serial-log", str(ansi_com6), "--expect-boot-silent"],
            capture_output=True, text=True,
        )
        assert r_ansi_s.returncode == 0 and json.loads(r_ansi_s.stdout)["verdict"] == "PASS"

        # Wave-19: exact #1101 real v58-wave6 legacy rw-fanctl (`usage:` without `json`) seamless OP_SYSCTL fallback
        # + zero-shell `--com7-sysctl-only` mode + `--stdin` raw-stats-only mode
        leg_hot_log = tdp / "legacy_hot_calls.log"
        mock_leg_hot = tdp / "mock_legacy_hot.py"
        mock_leg_hot.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            f"logp = Path({str(leg_hot_log)!r})\n"
            f"RAW = {w6_raw!r}\n"
            "argv = sys.argv[1:]\n"
            "assert argv[:2] == ['--port', 'COM7'], f'bad port argv: {argv}'\n"
            "sub = argv[2]\n"
            "with logp.open('a', encoding='utf-8') as f: f.write(' '.join(argv) + '\\n')\n"
            "if sub == 'sysctl':\n"
            "    assert len(argv) == 4 and argv[3] == 'hw.nx789j_fan_stats', f'forbidden sysctl: {argv}'\n"
            "    sys.stdout.buffer.write(b'status=0: ' + RAW.encode('utf-8') + b'\\x00\\r\\n')\n"
            "elif sub == 'run':\n"
            "    sys.stdout.buffer.write(b'usage: rw-fanctl {off|auto|quiet|perf|low|mid|max|duty <0..100>|stats}\\r\\n[exit=2]\\r\\n')\n"
            "    raise SystemExit(1)\n"
            "else:\n"
            "    raise SystemExit(98)\n",
            encoding="utf-8",
            newline="\n",
        )
        # 1) Default `--com7 COM7` auto-falls back cleanly to `hot.py sysctl hw.nx789j_fan_stats` -> PASS!
        r_leg_fb = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7", "--expect-profile", "v58-wave6-live",
                "--hot-py", str(mock_leg_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_leg_fb.returncode == 0, f"legacy rw-fanctl fallback failed:\n{r_leg_fb.stdout}\n{r_leg_fb.stderr}"
        vlfb = json.loads(r_leg_fb.stdout)
        assert vlfb["verdict"] == "PASS" and vlfb["capture_source"] == "com7-sysctl-fallback"
        assert vlfb["fallback_reason"] == "legacy_rw_fanctl_no_json"
        lfb_chks = {c["name"]: c["ok"] for c in vlfb["checks"]}
        assert lfb_chks.get("boot_idle_tlmm_g210_low") is True and lfb_chks.get("profile_v58_wave6_live_sensors") is True

        # 2) `--com7 COM7 --com7-sysctl-only` -> 1 single OP_SYSCTL call, ZERO `run` calls!
        calls_before_so = len(leg_hot_log.read_text(encoding="utf-8").splitlines())
        r_so1 = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7", "--com7-sysctl-only", "--expect-profile", "v58-wave6-live",
                "--hot-py", str(mock_leg_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_so1.returncode == 0
        vso1 = json.loads(r_so1.stdout)
        assert vso1["verdict"] == "PASS" and vso1["capture_source"] == "com7-sysctl-only"
        new_calls = leg_hot_log.read_text(encoding="utf-8").splitlines()[calls_before_so:]
        assert len(new_calls) == 1 and " sysctl hw.nx789j_fan_stats" in new_calls[0]

        # 3) Standalone `--com7-sysctl-only --port COM7` -> PASS with 1 OP_SYSCTL call
        r_so2 = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7-sysctl-only", "--port", "COM7", "--expect-profile", "v58-wave6-live",
                "--hot-py", str(mock_leg_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_so2.returncode == 0 and json.loads(r_so2.stdout)["capture_source"] == "com7-sysctl-only"

        # 4) `--com7-series 4` against legacy rw-fanctl auto-falls back to OP_SYSCTL -> PASS!
        r_lser = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7-series", "4", "--port", "COM7", "--interval-ms", "20",
                "--hot-py", str(mock_leg_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_lser.returncode == 0, f"legacy --com7-series fallback failed:\n{r_lser.stdout}\n{r_lser.stderr}"
        vlser = json.loads(r_lser.stdout)
        assert vlser["schema"] == "nx789j.fan.series.v1" and vlser["verdict"] == "PASS"
        assert vlser["capture_source"] == "com7-sysctl-fallback" and vlser["captured_samples"] == 4

        # 5) `--stdin` accepts direct `hot.py sysctl hw.nx789j_fan_stats` raw line without JSON
        r_raw_in = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", "v58-wave6-live"],
            input=f"status=0: {w6_raw}\x00\r\n",
            capture_output=True, text=True,
        )
        assert r_raw_in.returncode == 0 and json.loads(r_raw_in.stdout)["verdict"] == "PASS"

        # Wave-20: strictly allowlisted read-only `hot.py stat` asset deployment probe (`--check-install`)
        stat_state_file = tdp / "mock_stat_state.json"
        mock_stat_hot = tdp / "mock_stat_hot.py"
        stat_html = tdp / "install_probe.html"
        stat_md = tdp / "install_probe.md"
        stat_state_file.write_text(
            json.dumps({
                "/var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/RedwoodFanModule": "status=0: type=file mode=0755 size=209888 link=",
                "/var/jb/usr/lib/TweakInject/RedwoodCCFanSupport.dylib": "status=0: type=file mode=0755 size=168928 link=",
                "/redwood/bin/rw-fanctl": "status=0: type=file mode=0755 size=133456 link=",
            }),
            encoding="utf-8",
            newline="\n",
        )
        mock_stat_hot.write_text(
            "import json, sys\n"
            "from pathlib import Path\n"
            f"STF = Path({str(stat_state_file)!r})\n"
            f"RAW = {w6_raw!r}\n"
            "argv = sys.argv[1:]\n"
            "assert argv[:2] == ['--port', 'COM7'], f'bad port: {argv}'\n"
            "sub = argv[2]\n"
            "if sub == 'sysctl':\n"
            "    assert len(argv) == 4 and argv[3] == 'hw.nx789j_fan_stats'\n"
            "    sys.stdout.buffer.write(b'status=0: ' + RAW.encode('utf-8') + b'\\x00\\r\\n')\n"
            "elif sub == 'stat':\n"
            "    assert len(argv) == 4\n"
            "    p = argv[3]\n"
            "    db = json.loads(STF.read_text(encoding='utf-8'))\n"
            "    if p in db:\n"
            "        sys.stdout.buffer.write((db[p] + '\\r\\n').encode('utf-8'))\n"
            "    else:\n"
            "        sys.stdout.buffer.write((f'status=2: lstat {p}: No such file or directory\\r\\n').encode('utf-8'))\n"
            "        raise SystemExit(1)\n"
            "else:\n"
            "    raise SystemExit(97)\n",
            encoding="utf-8",
            newline="\n",
        )
        r_inst_ok = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7", "--com7-sysctl-only", "--check-install",
                "--expect-profile", "v58-wave6-live",
                "--hot-py", str(mock_stat_hot),
                "--report-html", str(stat_html),
                "--report-md", str(stat_md),
            ],
            capture_output=True, text=True,
        )
        assert r_inst_ok.returncode == 0, f"--check-install PASS failed:\n{r_inst_ok.stdout}\n{r_inst_ok.stderr}"
        viok = json.loads(r_inst_ok.stdout)
        assert viok["verdict"] == "PASS" and viok["install_probe"]["all_present"] is True
        assert viok["install_probe"]["bundle"]["size"] == 209888 and viok["install_probe"]["kill_switch_active"] is False
        ih_b = stat_html.read_bytes()
        im_b = stat_md.read_bytes()
        assert b"\r" not in ih_b and b"\r" not in im_b
        ih = ih_b.decode("utf-8")
        assert "Userland Install Probe (RO stat)" in ih and "<script" not in ih.lower()
        assert "http://" not in ih and "https://" not in ih
        assert "## Userland Install Probe (RO stat)" in im_b.decode("utf-8")

        # Negative #1: missing RedwoodCCFanSupport.dylib -> FAIL on install_support_dylib_present
        stat_state_file.write_text(
            json.dumps({
                "/var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/RedwoodFanModule": "status=0: type=file mode=0755 size=209888 link=",
                "/redwood/bin/rw-fanctl": "status=0: type=file mode=0755 size=133456 link=",
            }),
            encoding="utf-8",
            newline="\n",
        )
        r_inst_miss = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7-sysctl-only", "--port", "COM7", "--check-install",
                "--hot-py", str(mock_stat_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_inst_miss.returncode == 1
        vim = json.loads(r_inst_miss.stdout)
        assert vim["verdict"] == "FAIL" and vim["install_probe"]["all_present"] is False
        assert {c["name"]: c["ok"] for c in vim["checks"]}.get("install_support_dylib_present") is False

        # Negative #2: active kill-switch `.ccfan_disabled` -> FAIL on install_kill_switch_clear
        stat_state_file.write_text(
            json.dumps({
                "/var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/RedwoodFanModule": "status=0: type=file mode=0755 size=209888 link=",
                "/var/jb/usr/lib/TweakInject/RedwoodCCFanSupport.dylib": "status=0: type=file mode=0755 size=168928 link=",
                "/redwood/bin/rw-fanctl": "status=0: type=file mode=0755 size=133456 link=",
                "/var/mobile/Library/Preferences/.ccfan_disabled": "status=0: type=file mode=0644 size=0 link=",
            }),
            encoding="utf-8",
            newline="\n",
        )
        r_inst_ks = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7-sysctl-only", "--port", "COM7", "--check-install",
                "--hot-py", str(mock_stat_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_inst_ks.returncode == 1
        viks = json.loads(r_inst_ks.stdout)
        assert viks["verdict"] == "FAIL" and viks["install_probe"]["kill_switch_active"] is True
        assert {c["name"]: c["ok"] for c in viks["checks"]}.get("install_kill_switch_clear") is False

        # Wave-21: deterministic COM7 transient retry recovery / zero-retry on contract FAIL / OOB rejection
        import hashlib as _hashlib
        import shutil as _shutil

        retry_state_file = tdp / "mock_retry_state.json"
        mock_retry_hot = tdp / "mock_retry_hot.py"
        mock_retry_hot.write_text(
            "import json, sys\n"
            "from pathlib import Path\n"
            f"STF = Path({str(retry_state_file)!r})\n"
            "st = json.loads(STF.read_text(encoding='utf-8'))\n"
            "st['calls'] = int(st.get('calls', 0)) + 1\n"
            "c = st['calls']\n"
            "STF.write_text(json.dumps(st), encoding='utf-8', newline='\\n')\n"
            "if c <= int(st.get('fail_first', 0)):\n"
            "    sys.stderr.buffer.write(st.get('err_msg', 'SerialException: Access is denied\\r\\n').encode('utf-8'))\n"
            "    raise SystemExit(1)\n"
            "sys.stdout.buffer.write(b'status=0: ' + st['raw'].encode('utf-8') + b'\\x00\\r\\n')\n",
            encoding="utf-8",
            newline="\n",
        )
        # 1) Transient recovery: fail x2 with SerialException -> succeed on 3rd attempt (retries=2, calls=3 -> PASS)
        retry_state_file.write_text(
            json.dumps({"calls": 0, "fail_first": 2, "raw": w6_raw}),
            encoding="utf-8",
            newline="\n",
        )
        retry_html = tdp / "retry_ok.html"
        retry_md = tdp / "retry_ok.md"
        r_ret_ok = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7", "--com7-sysctl-only", "--expect-profile", "v58-wave6-live",
                "--com7-retries", "2", "--com7-retry-delay-ms", "10",
                "--hot-py", str(mock_retry_hot),
                "--report-html", str(retry_html),
                "--report-md", str(retry_md),
            ],
            capture_output=True, text=True,
        )
        assert r_ret_ok.returncode == 0, f"--com7-retries recovery failed:\n{r_ret_ok.stdout}\n{r_ret_ok.stderr}"
        vrok = json.loads(r_ret_ok.stdout)
        assert vrok["verdict"] == "PASS" and vrok["com7_transport"] == {
            "retries_configured": 2, "retry_delay_ms": 10, "transient_retries_used": 2, "calls": 3,
        }
        assert "COM7 Transport" in retry_html.read_text(encoding="utf-8")
        assert "**COM7 Transport**" in retry_md.read_text(encoding="utf-8")

        # 2) Exhausted retries: fail x2 with --com7-retries 1 -> RC=2 FAIL, exact calls=2, retries=1
        retry_state_file.write_text(
            json.dumps({"calls": 0, "fail_first": 2, "raw": w6_raw}),
            encoding="utf-8",
            newline="\n",
        )
        r_ret_ex = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7", "--com7-sysctl-only",
                "--com7-retries", "1", "--com7-retry-delay-ms", "10",
                "--hot-py", str(mock_retry_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_ret_ex.returncode == 2
        vrex = json.loads(r_ret_ex.stdout)
        assert vrex["verdict"] == "FAIL" and vrex["readonly"] is True and "error" in vrex
        assert vrex["com7_transport"] == {
            "retries_configured": 1, "retry_delay_ms": 10, "transient_retries_used": 1, "calls": 2,
        }

        # 3) NEVER retry real contract FAIL (dark_pause=1 in valid sysctl output) -> RC=1 FAIL, calls=1, retries=0!
        bad_contract_raw = w6_raw.replace("dark_pause=0", "dark_pause=1")
        retry_state_file.write_text(
            json.dumps({"calls": 0, "fail_first": 0, "raw": bad_contract_raw}),
            encoding="utf-8",
            newline="\n",
        )
        r_ret_cfail = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7", "--com7-sysctl-only",
                "--com7-retries", "3", "--com7-retry-delay-ms", "10",
                "--hot-py", str(mock_retry_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_ret_cfail.returncode == 1
        vrcf = json.loads(r_ret_cfail.stdout)
        assert vrcf["verdict"] == "FAIL" and vrcf["com7_transport"]["transient_retries_used"] == 0
        assert vrcf["com7_transport"]["calls"] == 1
        assert json.loads(retry_state_file.read_text(encoding="utf-8"))["calls"] == 1

        # 4) NEVER retry legacy rw-fanctl `usage:` fallback -> RC=0 PASS, calls=2, retries=0!
        r_leg_ret = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7", "--expect-profile", "v58-wave6-live",
                "--com7-retries", "3", "--com7-retry-delay-ms", "10",
                "--hot-py", str(mock_leg_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_leg_ret.returncode == 0
        vlret = json.loads(r_leg_ret.stdout)
        assert vlret["capture_source"] == "com7-sysctl-fallback"
        assert vlret["com7_transport"]["transient_retries_used"] == 0 and vlret["com7_transport"]["calls"] == 2

        # 5) OOB --com7-retries / --com7-retry-delay-ms rejected BEFORE spawning hot.py (RC=2, calls=0)
        retry_state_file.write_text(
            json.dumps({"calls": 0, "fail_first": 0, "raw": w6_raw}),
            encoding="utf-8",
            newline="\n",
        )
        for bad_retry_args in (
            ["--com7-retries", "-1"],
            ["--com7-retries", "4"],
            ["--com7-retries", "1", "--com7-retry-delay-ms", "5"],
            ["--com7-retries", "1", "--com7-retry-delay-ms", "5001"],
        ):
            r_roob = subprocess.run(
                [
                    sys.executable, str(VERIFY_LIVE_PY),
                    "--com7", "COM7", "--com7-sysctl-only", *bad_retry_args,
                    "--hot-py", str(mock_retry_hot),
                ],
                capture_output=True, text=True,
            )
            assert r_roob.returncode == 2 and json.loads(r_roob.stdout)["verdict"] == "FAIL"
        assert json.loads(retry_state_file.read_text(encoding="utf-8"))["calls"] == 0

        # Wave-21: self-contained signed archive bundle (--export-bundle) & 7-check read-only tamper audit (--verify-bundle)
        def _resign_bundle(bdir: Path) -> None:
            man_p = bdir / "bundle_manifest.json"
            man = json.loads(man_p.read_text(encoding="utf-8"))
            for art in man["artifacts"]:
                raw_b = (bdir / art["path"]).read_bytes()
                art["bytes"] = len(raw_b)
                art["sha256"] = _hashlib.sha256(raw_b).hexdigest()
            man_p.write_text(json.dumps(man, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
            slines = []
            for fname in ("bundle_manifest.json", "report.html", "report.md", "verdict.json"):
                slines.append(f"{_hashlib.sha256((bdir / fname).read_bytes()).hexdigest()}  {fname}")
            (bdir / "SHA256SUMS.txt").write_text("\n".join(slines) + "\n", encoding="utf-8", newline="\n")

        bdir_ok = tdp / "bundle_pass"
        r_exp_ok = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "all", "--export-bundle", str(bdir_ok)],
            capture_output=True, text=True,
        )
        assert r_exp_ok.returncode == 0, f"--export-bundle failed:\n{r_exp_ok.stdout}\n{r_exp_ok.stderr}"
        assert sorted(p.name for p in bdir_ok.iterdir()) == [
            "SHA256SUMS.txt", "bundle_manifest.json", "report.html", "report.md", "verdict.json",
        ]
        for bf in bdir_ok.iterdir():
            assert b"\r" not in bf.read_bytes(), f"CR byte found in exported bundle file {bf.name}"

        bv_html = tdp / "bundle_audit.html"
        bv_md = tdp / "bundle_audit.md"
        r_vb_ok = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--verify-bundle", str(bdir_ok), "--require-pass",
                "--report-html", str(bv_html), "--report-md", str(bv_md),
            ],
            capture_output=True, text=True,
        )
        assert r_vb_ok.returncode == 0, f"--verify-bundle PASS failed:\n{r_vb_ok.stdout}\n{r_vb_ok.stderr}"
        vb_ok = json.loads(r_vb_ok.stdout)
        assert vb_ok["schema"] == "nx789j.fan.bundle_verify.v1" and vb_ok["verdict"] == "PASS" and vb_ok["readonly"] is True
        assert vb_ok["checks_passed"] == 7 and vb_ok["checks_failed"] == 0
        bvh_b = bv_html.read_bytes()
        bvm_b = bv_md.read_bytes()
        assert b"\r" not in bvh_b and b"\r" not in bvm_b
        bvh = bvh_b.decode("utf-8")
        assert "<script" not in bvh.lower() and "http://" not in bvh and "https://" not in bvh
        assert "**Bundle Audit**" in bvm_b.decode("utf-8")

        # Tamper #1: 1-byte tamper in verdict.json -> RC=2 FAIL (bundle_sha256sums_verified=False)
        b_t1 = tdp / "bundle_tamper_byte"
        _shutil.copytree(bdir_ok, b_t1)
        vp1 = b_t1 / "verdict.json"
        vp1.write_bytes(vp1.read_bytes() + b" ")
        r_t1 = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_t1)], capture_output=True, text=True)
        assert r_t1.returncode == 2
        vt1 = json.loads(r_t1.stdout)
        assert vt1["schema"] == "nx789j.fan.bundle_verify.v1" and vt1["verdict"] == "FAIL"
        assert {c["name"]: c["ok"] for c in vt1["checks"]}["bundle_sha256sums_verified"] is False

        # Tamper #2: untracked injected file -> RC=2 FAIL (bundle_zero_untracked_files=False)
        b_t2 = tdp / "bundle_tamper_untracked"
        _shutil.copytree(bdir_ok, b_t2)
        (b_t2 / "injected.txt").write_text("rogue\n", encoding="utf-8", newline="\n")
        r_t2 = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_t2)], capture_output=True, text=True)
        assert r_t2.returncode == 2
        assert {c["name"]: c["ok"] for c in json.loads(r_t2.stdout)["checks"]}["bundle_zero_untracked_files"] is False

        # Tamper #3: CRLF injection in report.md (even after re-signing!) -> RC=2 FAIL (bundle_pure_lf=False)
        b_t3 = tdp / "bundle_tamper_crlf"
        _shutil.copytree(bdir_ok, b_t3)
        mp3 = b_t3 / "report.md"
        mp3.write_bytes(mp3.read_bytes().replace(b"\n", b"\r\n"))
        _resign_bundle(b_t3)
        r_t3 = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_t3)], capture_output=True, text=True)
        assert r_t3.returncode == 2
        c_t3 = {c["name"]: c["ok"] for c in json.loads(r_t3.stdout)["checks"]}
        assert c_t3["bundle_sha256sums_verified"] is True and c_t3["bundle_pure_lf"] is False

        # Tamper #4: <script> injection in report.html (even after re-signing!) -> RC=2 FAIL (bundle_html_zero_cdn_xss=False)
        b_t4 = tdp / "bundle_tamper_xss"
        _shutil.copytree(bdir_ok, b_t4)
        hp4 = b_t4 / "report.html"
        hp4.write_text(hp4.read_text(encoding="utf-8") + "<script>alert(1)</script>\n", encoding="utf-8", newline="\n")
        _resign_bundle(b_t4)
        r_t4 = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_t4)], capture_output=True, text=True)
        assert r_t4.returncode == 2
        c_t4 = {c["name"]: c["ok"] for c in json.loads(r_t4.stdout)["checks"]}
        assert c_t4["bundle_sha256sums_verified"] is True and c_t4["bundle_html_zero_cdn_xss"] is False

        # Tamper #5: valid FAIL verdict bundle passes integrity without --require-pass, fails with --require-pass (RC=2)
        b_fail = tdp / "bundle_fail_verdict"
        bad_boot_s = dict(vw6["telemetry"], starts=1)
        r_exp_fail = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", "boot-idle", "--export-bundle", str(b_fail)],
            input=json.dumps(bad_boot_s) + "\n",
            capture_output=True, text=True,
        )
        assert r_exp_fail.returncode == 1 and json.loads(r_exp_fail.stdout)["verdict"] == "FAIL"
        r_vb_fail_np = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_fail)], capture_output=True, text=True)
        assert r_vb_fail_np.returncode == 0 and json.loads(r_vb_fail_np.stdout)["verdict"] == "PASS"
        r_vb_fail_rp = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_fail), "--require-pass"],
            capture_output=True, text=True,
        )
        assert r_vb_fail_rp.returncode == 2
        c_t5 = {c["name"]: c["ok"] for c in json.loads(r_vb_fail_rp.stdout)["checks"]}
        assert c_t5["bundle_safety_invariants_ok"] is False and c_t5["bundle_sha256sums_verified"] is True

        # Missing bundle dir & read-only --verify-bundle + --export-bundle conflict -> RC=2
        r_vb_miss = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(tdp / "nonexistent_dir")], capture_output=True, text=True)
        assert r_vb_miss.returncode == 2 and json.loads(r_vb_miss.stdout)["verdict"] == "FAIL"
        r_vb_conf = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(bdir_ok), "--export-bundle", str(tdp / "bad_out")],
            capture_output=True, text=True,
        )
        assert r_vb_conf.returncode == 2 and json.loads(r_vb_conf.stdout)["verdict"] == "FAIL"

        # Wave-22: single-command offline signed-bundle anti-tamper CI suite (`--offline-fixture bundle-all`)
        ball_html = tdp / "bundle_all.html"
        ball_md = tdp / "bundle_all.md"
        r_ball = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "bundle-all",
                "--report-html", str(ball_html),
                "--report-md", str(ball_md),
            ],
            capture_output=True, text=True,
        )
        assert r_ball.returncode == 0, f"--offline-fixture bundle-all failed:\n{r_ball.stdout}\n{r_ball.stderr}"
        vball = json.loads(r_ball.stdout)
        assert vball["schema"] == "nx789j.fan.bundle_verify.v1" and vball["verdict"] == "PASS" and vball["readonly"] is True
        assert vball["checks_passed"] == 50 and vball["checks_failed"] == 0
        assert len(vball["bundles"]) == 6 and all(b["verdict"] == "PASS" for b in vball["bundles"].values())
        assert vball["bundles"]["trend_bundle"]["verdict"] == "PASS"
        assert vball["bundles"]["trend_bundle"]["artifact_count"] == 4
        assert len(vball["negative_guards"]) == 8 and all(g == "CAUGHT" for g in vball["negative_guards"].values())
        assert vball["negative_guards"]["tamper_bundle_trend_csv_1byte"] == "CAUGHT"
        assert vball["negative_guards"]["tamper_bundle_trend_csv_row_drift_resigned"] == "CAUGHT"
        bah_b = ball_html.read_bytes()
        bam_b = ball_md.read_bytes()
        assert b"\r" not in bah_b and b"\r" not in bam_b
        bah = bah_b.decode("utf-8")
        assert "Signed Bundle Audits" in bah and "Negative Tamper Guards" in bah
        assert "<script" not in bah.lower() and "http://" not in bah and "https://" not in bah
        assert "## Signed Bundle Audits" in bam_b.decode("utf-8")

        # Wave-23: #1158 real v58-wave7 live silicon fixture + multi-wave 3-way trend evolution (`--trend` & `--offline-fixture trend-all`)
        r_w7live = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58-wave7-live"],
            capture_output=True, text=True,
        )
        assert r_w7live.returncode == 0, f"v58-wave7-live fixture failed:\n{r_w7live.stdout}\n{r_w7live.stderr}"
        vw7 = json.loads(r_w7live.stdout)
        assert vw7["verdict"] == "PASS" and vw7["telemetry"]["batt_dc"] == 430 and vw7["telemetry"]["soc_dc"] == 580
        assert vw7["telemetry"]["batt_soc"] == 36 and vw7["telemetry"]["spmi_errors"] == 0 and vw7["telemetry"]["dark_pause"] is False
        w7_chks = {c["name"]: c["ok"] for c in vw7["checks"]}
        assert w7_chks.get("profile_v58_wave7_live_sensors") is True and w7_chks.get("boot_idle_tlmm_g210_low") is True
        assert w7_chks.get("diag_json_parity") is True

        # Offline trend-all suite + inline SVG HTML/MD report
        tall_html = tdp / "trend_all.html"
        tall_md = tdp / "trend_all.md"
        r_tall = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "trend-all",
                "--report-html", str(tall_html),
                "--report-md", str(tall_md),
            ],
            capture_output=True, text=True,
        )
        assert r_tall.returncode == 0, f"--offline-fixture trend-all failed:\n{r_tall.stdout}\n{r_tall.stderr}"
        vtall = json.loads(r_tall.stdout)
        assert vtall["schema"] == "nx789j.fan.trend.v1" and vtall["verdict"] == "PASS" and vtall["readonly"] is True
        assert vtall["checks_passed"] == 5 and vtall["checks_failed"] == 0
        assert len(vtall["trend_suites"]) == 2 and all(s["verdict"] == "PASS" for s in vtall["trend_suites"].values())
        assert len(vtall["negative_guards"]) == 3 and all(g == "CAUGHT" for g in vtall["negative_guards"].values())
        tah_b = tall_html.read_bytes()
        tam_b = tall_md.read_bytes()
        assert b"\r" not in tah_b and b"\r" not in tam_b
        tah = tah_b.decode("utf-8")
        assert "<svg " in tah and "Multi-Wave Evolution Trend" in tah and "Trend Evolution Suites" in tah
        assert "<script" not in tah.lower() and "http://" not in tah and "https://" not in tah
        assert "## Multi-Wave Evolution Trend" in tam_b.decode("utf-8")

        # CLI `--trend` across 3 waves (v58-wave6-live -> v58-wave7-live -> active load) + signed bundle round-trip
        tw6_f = tdp / "v58_wave6.json"
        tw7_f = tdp / "v58_wave7.json"
        tact_f = tdp / "v58_wave7_load.json"
        tw6_f.write_text(json.dumps(vw6) + "\n", encoding="utf-8", newline="\n")
        tw7_f.write_text(json.dumps(vw7) + "\n", encoding="utf-8", newline="\n")
        v_load = json.loads(r_ovh.stdout)
        v_load["telemetry"]["duty"] = 75
        v_load["telemetry"]["rpm"] = 16500
        v_load["telemetry"]["spin_min"] = 42
        tact_f.write_text(json.dumps(v_load) + "\n", encoding="utf-8", newline="\n")
        b_trend = tdp / "bundle_trend"
        tr_html = tdp / "trend_cli.html"
        tr_md = tdp / "trend_cli.md"
        r_tcli = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--trend", str(tw6_f), str(tw7_f), str(tact_f),
                "--export-bundle", str(b_trend),
                "--report-html", str(tr_html),
                "--report-md", str(tr_md),
            ],
            capture_output=True, text=True,
        )
        assert r_tcli.returncode == 0, f"--trend CLI PASS failed:\n{r_tcli.stdout}\n{r_tcli.stderr}"
        vtcli = json.loads(r_tcli.stdout)
        assert vtcli["schema"] == "nx789j.fan.trend.v1" and vtcli["verdict"] == "PASS" and vtcli["wave_count"] == 3
        assert vtcli["trend_summary"]["max_spin_min"] == 42 and vtcli["trend_summary"]["rpm_efficiency_latest"] == 220.0
        assert vtcli["trend_summary"]["spmi_errors_max"] == 0
        r_tcli_aud = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_trend), "--require-pass"],
            capture_output=True, text=True,
        )
        assert r_tcli_aud.returncode == 0 and json.loads(r_tcli_aud.stdout)["checks_passed"] == 7

        # Negative CLI `--trend`: RPM efficiency collapse + SPMI error injection -> RC=2 REGRESSION
        tdust_f = tdp / "v58_wave7_dusty.json"
        v_dust = json.loads(json.dumps(v_load))
        v_dust["telemetry"]["duty"] = 80
        v_dust["telemetry"]["rpm"] = 6800  # 85.0 RPM/% vs 220.0 RPM/% -> collapse!
        v_dust["telemetry"]["spmi_errors"] = 1
        tdust_f.write_text(json.dumps(v_dust) + "\n", encoding="utf-8", newline="\n")
        r_treg = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend", str(tact_f), str(tdust_f)],
            capture_output=True, text=True,
        )
        assert r_treg.returncode == 2
        vtreg = json.loads(r_treg.stdout)
        treg_codes = {r["code"] for r in vtreg["regressions"]}
        assert vtreg["verdict"] == "REGRESSION"
        assert {"trend_spmi_errors_increased", "trend_rpm_efficiency_collapsed"} <= treg_codes

        # CLI `--trend` with <2 files rejected with RC=2
        r_t1 = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--trend", str(tw6_f)], capture_output=True, text=True)
        assert r_t1.returncode == 2 and json.loads(r_t1.stdout)["verdict"] == "FAIL"

        # Wave-24: zero-breaking backward compatibility (30-field legacy JSON without rpm_per_pct PASSES) + rpm_per_pct tamper rejection
        legacy_30 = dict(overheat_lb)
        legacy_30.pop("rpm_per_pct", None)
        r_leg30 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", "auto-running"],
            input=json.dumps(legacy_30) + "\n", capture_output=True, text=True,
        )
        assert r_leg30.returncode == 0 and json.loads(r_leg30.stdout)["verdict"] == "PASS"

        valid_31 = dict(legacy_30, rpm_per_pct=220.0)
        r_v31 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", "auto-running"],
            input=json.dumps(valid_31) + "\n", capture_output=True, text=True,
        )
        v31_obj = json.loads(r_v31.stdout)
        assert r_v31.returncode == 0 and {c["name"]: c["ok"] for c in v31_obj["checks"]}.get("rpm_per_pct_parity") is True

        for bad_rpp_payload in (
            dict(legacy_30, rpm_per_pct=999.9),
            dict(legacy_30, rpm_per_pct=True),
            dict(legacy_30, rpm_per_pct="220.0"),
            dict(vw7["telemetry"], rpm_per_pct=200.0),  # duty=0 MUST have rpm_per_pct=null
        ):
            r_brpp = subprocess.run(
                [sys.executable, str(VERIFY_LIVE_PY), "--stdin"],
                input=json.dumps(bad_rpp_payload) + "\n", capture_output=True, text=True,
            )
            assert r_brpp.returncode == 1
            brpp_obj = json.loads(r_brpp.stdout)
            assert brpp_obj["verdict"] == "FAIL"
            assert {c["name"]: c["ok"] for c in brpp_obj["checks"]}.get("rpm_per_pct_parity") is False

        # Wave-25: v58-wave8-live fixture + 3-wave live silicon trend + --efficiency-file + graceful legacy rw-fanctl (no efficiency)
        r_w8live = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58-wave8-live"],
            capture_output=True, text=True,
        )
        assert r_w8live.returncode == 0, f"v58-wave8-live fixture failed:\n{r_w8live.stdout}\n{r_w8live.stderr}"
        vw8 = json.loads(r_w8live.stdout)
        w8_chks = {c["name"]: c["ok"] for c in vw8["checks"]}
        assert vw8["verdict"] == "PASS" and vw8["telemetry"]["soc_dc"] == 545 and vw8["telemetry"]["batt_dc"] == 415
        assert vw8["telemetry"]["batt_soc"] == 40 and w8_chks.get("profile_v58_wave8_live_sensors") is True
        assert w8_chks.get("diag_json_parity") is True and w8_chks.get("efficiency_json_parity") is True
        assert w8_chks.get("boot_idle_tlmm_g210_low") is True
        assert vtall["trend_suites"]["trend_v58_3wave_live_silicon"]["wave_count"] == 3

        # --efficiency-file 3-source positive & tampered mismatch
        eff_ok_f = tdp / "eff_ok.txt"
        eff_bad_f = tdp / "eff_bad.txt"
        eff_ok_f.write_text(
            "grade=OPTIMAL status=OK mode=auto duty=100% rpm=22000 rpm_per_pct=220.0 spin_min=5 soc=88.0°C batt=42.0°C advice=healthy\n",
            encoding="utf-8", newline="\n",
        )
        eff_bad_f.write_text(
            "grade=DEGRADED status=OK mode=auto duty=100% rpm=22000 rpm_per_pct=99.9 spin_min=5 soc=88.0°C batt=42.0°C advice=healthy\n",
            encoding="utf-8", newline="\n",
        )
        r_efok = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--json-file", str(jfile), "--efficiency-file", str(eff_ok_f)],
            capture_output=True, text=True,
        )
        assert r_efok.returncode == 0 and {c["name"]: c["ok"] for c in json.loads(r_efok.stdout)["checks"]}.get("efficiency_json_parity") is True
        r_efbad = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--json-file", str(jfile), "--efficiency-file", str(eff_bad_f)],
            capture_output=True, text=True,
        )
        assert r_efbad.returncode == 1 and {c["name"]: c["ok"] for c in json.loads(r_efbad.stdout)["checks"]}.get("efficiency_json_parity") is False

        # Graceful skip on Wave 23 rw-fanctl (has json+diag, returns `usage:` on efficiency) with --com7-retries 3 -> 0 retries, PASS!
        mock_w23_hot = tdp / "mock_w23_no_eff_hot.py"
        mock_w23_hot.write_text(
            "import sys\n"
            f"JLINE = {w6_j!r}\n"
            f"DIAG = {w6_d!r}\n"
            f"RAW = {w6_raw!r}\n"
            "argv = sys.argv[1:]\n"
            "sub = argv[2]\n"
            "if sub == 'sysctl':\n"
            "    sys.stdout.buffer.write(b'status=0: ' + RAW.encode('utf-8') + b'\\x00\\r\\n')\n"
            "elif sub == 'run':\n"
            "    cmd = argv[5]\n"
            "    if 'rw-fanctl json' in cmd:\n"
            "        sys.stdout.buffer.write((JLINE + '\\r\\n[exit=0]\\r\\n').encode('utf-8'))\n"
            "    elif 'rw-fanctl diag' in cmd:\n"
            "        sys.stdout.buffer.write((DIAG + '[exit=0]\\r\\n').encode('utf-8'))\n"
            "    elif 'rw-fanctl efficiency' in cmd:\n"
            "        sys.stdout.buffer.write(b'usage: rw-fanctl {off|auto|stats|health|diag|json}\\r\\n[exit=2]\\r\\n')\n"
            "        raise SystemExit(1)\n"
            "    else:\n"
            "        raise SystemExit(99)\n",
            encoding="utf-8", newline="\n",
        )
        r_w23g = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7", "--expect-profile", "v58-wave6-live",
                "--com7-retries", "3", "--com7-retry-delay-ms", "10",
                "--hot-py", str(mock_w23_hot),
            ],
            capture_output=True, text=True,
        )
        assert r_w23g.returncode == 0, f"graceful no-efficiency fallback failed:\n{r_w23g.stdout}\n{r_w23g.stderr}"
        vw23g = json.loads(r_w23g.stdout)
        w23_chks = {c["name"]: c["ok"] for c in vw23g["checks"]}
        assert vw23g["verdict"] == "PASS" and vw23g["capture_source"] == "com7-rw-fanctl+sysctl"
        assert w23_chks.get("diag_json_parity") is True and "efficiency_json_parity" not in w23_chks
        assert vw23g["com7_transport"]["transient_retries_used"] == 0

        # Wave-26: --trend-dir natural wave order discovery + pure-LF RFC-4180 --csv-out ledger
        tdir = tdp / "trend_waves_dir"
        tdir.mkdir()
        (tdir / "v58-wave10.json").write_text(json.dumps(vw8) + "\n", encoding="utf-8", newline="\n")
        (tdir / "v58-wave6.json").write_text(json.dumps(vw6) + "\n", encoding="utf-8", newline="\n")
        (tdir / "v58-wave7.json").write_text(json.dumps(vw7) + "\n", encoding="utf-8", newline="\n")
        # Non-verdict files in trend_dir MUST be skipped cleanly!
        (tdir / "bundle_manifest.json").write_text('{"schema":"nx789j.fan.bundle_manifest.v1"}\n', encoding="utf-8", newline="\n")
        (tdir / "notes.json").write_text('{"schema":"nx789j.fan.trend.v1"}\n', encoding="utf-8", newline="\n")
        tdir_csv = tdp / "trend_dir.csv"
        tdir_bundle = tdp / "bundle_trend_dir"
        r_tdir = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--trend-dir", str(tdir),
                "--csv-out", str(tdir_csv),
                "--export-bundle", str(tdir_bundle),
            ],
            capture_output=True, text=True,
        )
        assert r_tdir.returncode == 0, f"--trend-dir failed:\n{r_tdir.stdout}\n{r_tdir.stderr}"
        vtdir = json.loads(r_tdir.stdout)
        assert vtdir["schema"] == "nx789j.fan.trend.v1" and vtdir["verdict"] == "PASS" and vtdir["mode"] == "trend-dir"
        assert [r["wave"] for r in vtdir["rows"]] == ["v58-wave6", "v58-wave7", "v58-wave10"]
        csv_raw = tdir_csv.read_bytes()
        assert b"\r" not in csv_raw, "CR byte detected in --csv-out!"
        csv_lines = csv_raw.decode("utf-8").splitlines()
        assert len(csv_lines) == 4 and csv_lines[0].startswith("wave,schema,verdict,checks_passed,")
        assert csv_lines[1].startswith("v58-wave6,") and csv_lines[2].startswith("v58-wave7,") and csv_lines[3].startswith("v58-wave10,")
        r_tdir_aud = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(tdir_bundle), "--require-pass"],
            capture_output=True, text=True,
        )
        vtdir_aud = json.loads(r_tdir_aud.stdout)
        assert r_tdir_aud.returncode == 0 and vtdir_aud["checks_passed"] == 7 and vtdir_aud["artifact_count"] == 4
        # Wave-27: embedded signed trend.csv inside --trend-dir bundle matches --csv-out byte-for-byte + pure LF!
        emb_csv_raw = (tdir_bundle / "trend.csv").read_bytes()
        assert b"\r" not in emb_csv_raw and emb_csv_raw == csv_raw
        emb_sums = (tdir_bundle / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
        assert len(emb_sums) == 5 and any(ln.endswith("  trend.csv") for ln in emb_sums)
        emb_man = json.loads((tdir_bundle / "bundle_manifest.json").read_text(encoding="utf-8"))
        assert emb_man["artifact_count"] == 4 and any(a["path"] == "trend.csv" for a in emb_man["artifacts"])
        # Tampering embedded trend.csv (delete or 1-byte edit) MUST fail --verify-bundle with RC=2
        tdir_bad = tdp / "bundle_trend_dir_bad_csv"
        shutil.copytree(tdir_bundle, tdir_bad)
        (tdir_bad / "trend.csv").unlink()
        r_tbad = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(tdir_bad), "--require-pass"],
            capture_output=True, text=True,
        )
        assert r_tbad.returncode == 2 and json.loads(r_tbad.stdout)["verdict"] == "FAIL"

        # --offline-fixture trend-all --csv-out produces exact pure-LF CSV ledger
        tall_csv = tdp / "trend_all.csv"
        r_tacsv = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "trend-all", "--csv-out", str(tall_csv)],
            capture_output=True, text=True,
        )
        assert r_tacsv.returncode == 0
        ta_csv_raw = tall_csv.read_bytes()
        assert b"\r" not in ta_csv_raw and len(ta_csv_raw.decode("utf-8").splitlines()) == 4

        # --trend-dir with <2 valid JSONs or nonexistent dir rejected cleanly with RC=2
        empty_tdir = tdp / "trend_empty_dir"
        empty_tdir.mkdir()
        (empty_tdir / "v58-wave6.json").write_text(json.dumps(vw6) + "\n", encoding="utf-8", newline="\n")
        for bad_td in (empty_tdir, tdp / "trend_missing_dir"):
            r_btd = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--trend-dir", str(bad_td)], capture_output=True, text=True)
            assert r_btd.returncode == 2 and json.loads(r_btd.stdout)["verdict"] == "FAIL"

        # Wave-22: C-generated 24-hour (172,800-tick) diurnal long-soak milestone NDJSON -> verify_series + signed bundle round-trip
        b_soak = tdp / "bundle_soak24h"
        r_soak = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--series-stdin", "--sample-interval-ms", "10000",
                "--export-bundle", str(b_soak),
            ],
            input=soak24h_ndjson, capture_output=True, text=True,
        )
        assert r_soak.returncode == 0, f"24h long-soak E2E series failed:\n{r_soak.stdout}\n{r_soak.stderr}"
        vsoak = json.loads(r_soak.stdout)
        assert vsoak["schema"] == "nx789j.fan.series.v1" and vsoak["verdict"] == "PASS"
        assert vsoak["sample_count"] == 12 and vsoak["summary"]["final_spin_min"] >= 700
        r_soak_aud = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_soak), "--require-pass"],
            capture_output=True, text=True,
        )
        assert r_soak_aud.returncode == 0 and json.loads(r_soak_aud.stdout)["checks_passed"] == 7

    # Direct allowlist security test + Wave-19 100% C rw_fan_core.h <-> Python parse_raw_stats_to_telemetry() zero-drift parity
    import importlib.util
    spec = importlib.util.spec_from_file_location("verify_cc_fan_live_mod", str(VERIFY_LIVE_PY))
    assert spec and spec.loader
    vmod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vmod)

    # Zero-drift exact 30/30 field equality against every real C harness E2E stream!
    for prof, payload in e2e_blocks:
        c_jline, _, raw_ln = vmod.extract_json_and_diag_from_stream(payload)
        assert raw_ln is not None, f"Missing raw stats line in E2E block {prof}"
        c_obj = json.loads(c_jline)
        py_obj = vmod.parse_raw_stats_to_telemetry(raw_ln)
        assert py_obj == c_obj, f"C vs Python parser drift on {prof}:\nC ={c_obj}\nPy={py_obj}"
    # Edge cases: batt_c-only fallback, invalid/corrupt raw string
    py_bc = vmod.parse_raw_stats_to_telemetry("ready=1 broken=0 duty=45 target=45 auto=0 running=1 rpm=9800 batt_c=38")
    assert py_bc["valid"] is True and py_bc["batt_dc"] == 380 and py_bc["mode"] == "low"
    py_bad = vmod.parse_raw_stats_to_telemetry("garbage no kv pairs")
    assert py_bad["valid"] is False and py_bad["status"] == "UNAVAILABLE" and py_bad["advice"] == "driver_not_ready"
    assert vmod._is_allowed_readonly_com7_cmd(vmod.READONLY_EFFICIENCY_CMD) is True
    assert vmod._is_allowed_readonly_com7_cmd(vmod._build_readonly_burst_cmd(2, 20)) is True
    assert vmod._is_allowed_readonly_com7_cmd(vmod._build_readonly_burst_cmd(30, 5000)) is True
    for bad_sysctl in (
        "hw.nx789j_fan_duty",
        "hw.nx789j_fan_auto",
        "hw.nx789j_fan_invert",
        "hw.nx789j_fan_stats=1",
        "hw.nx789j_fan_duty=100",
        "kern.bootargs",
    ):
        try:
            vmod._run_readonly_com7_sysctl(VERIFY_LIVE_PY, "COM7", bad_sysctl, 5)
            raise AssertionError(f"Expected readonly sysctl refusal for {bad_sysctl!r}")
        except RuntimeError:
            pass
    for bad_stat_path in (
        "/etc/passwd",
        "/var/mobile/Library/Preferences/com.apple.springboard.plist",
        "/dev/block/sdf",
        "/var/jb/../etc/shadow",
        "/tmp/pwn",
        "",
    ):
        try:
            vmod._run_readonly_com7_stat(VERIFY_LIVE_PY, "COM7", bad_stat_path, 5)
            raise AssertionError(f"Expected readonly stat refusal for {bad_stat_path!r}")
        except RuntimeError:
            pass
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
    assert 'DIFF_SCHEMA = "nx789j.fan.diff.v1"' in v_src and '"--compare"' in v_src and '"diff-all"' in v_src and "compare_reports(" in v_src
    assert 'HOT_RUN_SH = "/var/jb/usr/bin/sh"' in v_src and "ALLOWED_READONLY_SYSCTLS" in v_src
    assert "_run_readonly_com7_sysctl(" in v_src and "_sanitize_serial_bytes(" in v_src and '"v58-wave6-live"' in v_src
    assert "parse_raw_stats_to_telemetry(" in v_src and "--com7-sysctl-only" in v_src and "com7-sysctl-fallback" in v_src
    assert "ALLOWED_READONLY_STAT_PATHS" in v_src and "_run_readonly_com7_stat(" in v_src and "probe_install_assets_com7(" in v_src and "--check-install" in v_src
    assert 'BUNDLE_MANIFEST_SCHEMA = "nx789j.fan.bundle_manifest.v1"' in v_src and 'BUNDLE_VERIFY_SCHEMA = "nx789j.fan.bundle_verify.v1"' in v_src
    assert "--com7-retries" in v_src and "--com7-retry-delay-ms" in v_src and "_is_transient_com7_error(" in v_src
    assert "--export-bundle" in v_src and "--verify-bundle" in v_src and "--require-pass" in v_src
    assert "export_verification_bundle(" in v_src and "verify_verification_bundle(" in v_src
    assert "run_offline_bundle_suite(" in v_src and '"bundle-all"' in v_src
    assert 'TREND_SCHEMA = "nx789j.fan.trend.v1"' in v_src and '"v58-wave7-live"' in v_src and '"v58-wave8-live"' in v_src
    assert '"trend-all"' in v_src and '"--trend"' in v_src and "compute_wave_trend(" in v_src
    assert "expected_efficiency_grade(" in v_src and "parse_efficiency_text(" in v_src and "efficiency_json_parity" in v_src
    assert '"--efficiency-file"' in v_src and "trend_v58_3wave_live_silicon" in v_src
    assert '"--trend-dir"' in v_src and '"--csv-out"' in v_src and "_natural_wave_sort_key(" in v_src
    assert "load_trend_dir_entries(" in v_src and "render_trend_csv(" in v_src
    assert "BUNDLE_TREND_CONTENT_FILES" in v_src and "_bundle_file_sets(" in v_src
    assert "tamper_bundle_trend_csv_row_drift_resigned" in v_src
    assert '"scripts" / "host" / "hot.py"' in v_src
    assert "hw.nx789j_fan_duty=" not in v_src and "hw.nx789j_fan_auto=" not in v_src
    print("[PASS] verify_cc_fan_live.py offline suite (10 profiles incl. v58-w6/w7/w8 live + 3-source json/diag/efficiency parity + graceful legacy skip + C<->Py parser zero-drift + --com7-sysctl-only + --check-install RO stat + --com7-retries + signed --export/--verify-bundle + bundle-all + --trend/trend-all + 24h long-soak E2E + 4 series.v1 + 2 serial.v1 + diff-all + SVG/XSS)")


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
    assert '"efficiency"' in ctl_src and "rw_fan_format_efficiency_report(" in ctl_src, "rw-fanctl efficiency subcommand missing"
    assert '"json"' in ctl_src and "rw_fan_format_json_report(" in ctl_src, "rw-fanctl json subcommand missing"
    assert '"json-burst"' in ctl_src and "rw_fanctl_parse_burst_args(" in ctl_src, "rw-fanctl json-burst subcommand missing"
    assert "CLOCK_MONOTONIC" in ctl_src and "nanosleep(" in ctl_src, "rw-fanctl json-burst monotonic cadence missing"
    assert ctl_src.index('"efficiency"') < ctl_src.index("setuid(0)"), (
        "rw-fanctl efficiency MUST execute strictly read-only before setuid(0)"
    )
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
    assert "rw_ccfan_restore_persisted_mode" in sup_src, "Persisted fan mode startup restore missing"
    assert "rw_fan_save_active_mode" in mod_src, "activeMode persistence missing in RedwoodFanModule.m"
    assert "^(BOOL success, NSError *error)" in sup_src
    print("[PASS] RedwoodCCFanSupport.m safety & isolation audit")


def main() -> int:
    e2e_blocks, series_ndjson, soak24h_ndjson = run_host_c_tests()
    run_verify_live_tests(e2e_blocks, series_ndjson, soak24h_ndjson)
    run_static_audits()
    print("ALL_CC_FAN_HOST_TESTS_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
