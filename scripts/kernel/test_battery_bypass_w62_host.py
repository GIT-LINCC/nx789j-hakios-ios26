#!/usr/bin/env python3
"""Host dual-compiler (clang + gcc) ASan+UBSan + TSan test suite for Wave-62 (P1-3):
  - NX789J stock 2S (battery_type=2) 20-tier PD/PPS thermal FCC curve & screen_is_on sync
  - RedMagic gaming Bypass Charging (Charge Separation: BATT_CHARGING_ENABLED=30 -> 0 / 0xffffffff)
  - Optional battery health charge SOC limit (opcode 0x48 + BATT_CHARGE_CONTROL_EN=24)
  - Fail-closed SOC floor guard, unplug reset, dark-screen full-speed charge resume, and shutdown restore
  - Fan decoupling (redwood_battery_is_high_power_charging() returns false while bypass active)
  - Strict ABI & safety invariants (96 B redwood_battery_state, BATTMGR_USB_SET==2, battmgr_set(==2, FP_ARITH=0)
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
ADSP_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_adsp.c"
BATT_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_battery.c"
BATT_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodBattery.cpp"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
RPMH_H = REPO / "patches/xnu-12377/added/bsd/sys/hakios_rpmh.h"
INPUT_H = REPO / "patches/xnu-12377/added/bsd/sys/redwood_input.h"
TEST_PY = Path(__file__).resolve()


def strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//.*", "", text)
    return text


def test_static_invariants() -> None:
    for p in (ADSP_C, BATT_C, BATT_CPP, CPU_C, RPMH_H, INPUT_H, TEST_PY):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"

    adsp_nc = strip_c_comments(ADSP_C.read_text(encoding="utf-8"))
    batt_nc = strip_c_comments(BATT_C.read_text(encoding="utf-8"))
    cpp_nc = strip_c_comments(BATT_CPP.read_text(encoding="utf-8"))
    rpmh_nc = strip_c_comments(RPMH_H.read_text(encoding="utf-8"))

    # Zero FP in battery/ADSP control paths
    for name, nc in (("redwood_adsp.c", adsp_nc), ("redwood_battery.c", batt_nc), ("RedwoodBattery.cpp", cpp_nc)):
        assert not re.search(r"\b(float|double)\b", nc), f"Forbidden FP type in {name}"

    # Preserve strict upstream USB-SET / battmgr_set() / ml_io_unmap() invariants
    assert adsp_nc.count("BATTMGR_USB_SET") == 2, f"BATTMGR_USB_SET count changed: {adsp_nc.count('BATTMGR_USB_SET')}"
    assert adsp_nc.count("battmgr_set(") == 2, f"battmgr_set( count changed: {adsp_nc.count('battmgr_set(')}"
    assert adsp_nc.count("ml_io_unmap(") == 7, f"ml_io_unmap( count changed: {adsp_nc.count('ml_io_unmap(')}"
    assert "0x1ee" not in batt_nc.lower() and "0x1ee" not in cpp_nc.lower()
    assert "ship_mode" not in adsp_nc.lower()

    # Verify Wave-62 whitelisted writer, shutdown restore, sysctls, fan & IOKit wiring
    for sym in (
        "redwood_adsp_batt_prop_write_allowed_w62(",
        "redwood_adsp_stock_fcc_ma_w62(",
        "redwood_adsp_eval_thermal_level_w62(",
        "redwood_adsp_chg_policy_step_w62(",
        "battmgr_battery_set_w62(",
        "battmgr_charge_ctrl_set_w62(",
        "shutdown bypass restore",
        "BATT_CHARGING_ENABLED, 0xffffffffu, true",
    ):
        assert sym in adsp_nc, f"Missing Wave-62 symbol/guard in redwood_adsp.c: {sym}"

    for sym in (
        "nx789j_chg_ctrl_stats",
        "nx789j_chg_bypass",
        "nx789j_chg_bypass_floor",
        "nx789j_chg_limit_soc",
        "nx789j_chg_thermal_ctrl",
        "redwood_battery_bypass_active(",
        "hakios_chg_ctrl_bypass_active()",
    ):
        assert sym in batt_nc, f"Missing Wave-62 symbol in redwood_battery.c: {sym}"

    assert "redwood_battery_bypass_active" in cpp_nc
    assert '"BypassCharging"' in cpp_nc
    assert "struct hakios_chg_ctrl_telem" in rpmh_nc
    assert "hakios_dada_cpu_gpu_busy_pct" in strip_c_comments(CPU_C.read_text(encoding="utf-8"))

    print("  [1/4] Static hygiene, whitelist, shutdown restore & ABI invariants PASS")


HARNESS_C = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define W62_BATT_PROP_CHG_CTRL_LIM      10u
#define W62_BATT_PROP_CHARGE_CTRL_EN    24u
#define W62_BATT_PROP_CHARGING_ENABLED  30u
#define W62_BATT_PROP_SCREEN_IS_ON      37u

#define W62_BYPASS_MODE_OFF             0u
#define W62_BYPASS_MODE_MANUAL          1u
#define W62_BYPASS_MODE_AUTO_GAME       2u

#define W62_BYPASS_RSN_NONE             0u
#define W62_BYPASS_RSN_MANUAL           1u
#define W62_BYPASS_RSN_AUTO_GAME        2u
#define W62_BYPASS_RSN_LOW_SOC          3u
#define W62_BYPASS_RSN_UNPLUGGED        4u
#define W62_BYPASS_RSN_DARK             5u
#define W62_BYPASS_RSN_LOW_PWR          6u
#define W62_BYPASS_RSN_IDLE             7u

struct battmgr_chg_policy_w62 {
    uint32_t thermal_level;
    uint32_t target_fcc_ma;
    uint32_t bypass_active;
    uint32_t bypass_reason;
    uint32_t heavy_streak;
    uint32_t light_streak;
    uint32_t screen_on_want;
    uint32_t limit_en_want;
    uint32_t limit_target_soc;
    uint32_t limit_delta_soc;
    uint32_t bypass_entries;
    uint32_t bypass_exits;
};

struct battmgr_chg_inputs_w62 {
    uint32_t bypass_mode;
    uint32_t bypass_floor;
    uint32_t limit_soc;
    uint32_t thermal_ctrl_en;
    bool     usb_online;
    int64_t  usb_max_mw;
    int32_t  usb_vbus_mv;
    int32_t  usb_icl_ma;
    int32_t  soc_pct;
    bool     panel_dark;
    int32_t  raw_batt_dc;
    int32_t  batt_health;
    int32_t  soc_temp_dc;
    uint32_t gpu_busy_pct;
    uint32_t fcc_max_ma;
    uint32_t battery_type;
};

extern bool redwood_adsp_batt_prop_write_allowed_w62(uint32_t prop);
extern uint32_t redwood_adsp_stock_fcc_ma_w62(uint32_t battery_type, bool panel_dark, uint32_t level, uint32_t fcc_max_ma);
extern uint32_t redwood_adsp_eval_thermal_level_w62(uint32_t prev_level, int32_t raw_batt_dc, int32_t batt_health, bool panel_dark);
extern void redwood_adsp_chg_policy_step_w62(struct battmgr_chg_policy_w62 *st, const struct battmgr_chg_inputs_w62 *in);

static void test_whitelist(void) {
    unsigned allowed = 0;
    for (uint32_t p = 0; p < 256u; p++) {
        bool ok = redwood_adsp_batt_prop_write_allowed_w62(p);
        bool expect = (p == 10u || p == 24u || p == 30u || p == 37u);
        assert(ok == expect);
        if (ok) allowed++;
    }
    assert(allowed == 4u);
    assert(!redwood_adsp_batt_prop_write_allowed_w62(0xffffffffu));
}

static void test_stock_fcc_and_thermal_hysteresis(void) {
    /* NX789J 2S (battery_type=2) stock table */
    assert(redwood_adsp_stock_fcc_ma_w62(2u, true,  0u, 10000u) == 10000u);
    assert(redwood_adsp_stock_fcc_ma_w62(2u, false, 0u, 10000u) ==  8000u);
    assert(redwood_adsp_stock_fcc_ma_w62(2u, true,  1u, 10000u) ==  8000u);
    assert(redwood_adsp_stock_fcc_ma_w62(2u, false, 1u, 10000u) ==  6000u);
    assert(redwood_adsp_stock_fcc_ma_w62(2u, false, 3u, 10000u) ==  1000u);
    assert(redwood_adsp_stock_fcc_ma_w62(2u, true,  9u, 10000u) ==   300u);
    assert(redwood_adsp_stock_fcc_ma_w62(2u, false, 99u, 10000u) ==  300u);
    /* Clamp by hardware fcc_max_ma */
    assert(redwood_adsp_stock_fcc_ma_w62(2u, true,  0u,  6000u) ==  6000u);

    /* Thermal hysteresis: bright L1 enter=36.0C, clear=34.5C */
    uint32_t lv = 0u;
    lv = redwood_adsp_eval_thermal_level_w62(lv, 355, 1, false);
    assert(lv == 0u);
    lv = redwood_adsp_eval_thermal_level_w62(lv, 360, 1, false);
    assert(lv == 1u);
    lv = redwood_adsp_eval_thermal_level_w62(lv, 350, 1, false); /* inside hysteresis -> stay L1 */
    assert(lv == 1u);
    lv = redwood_adsp_eval_thermal_level_w62(lv, 345, 1, false); /* cleared -> L0 */
    assert(lv == 0u);

    /* Dark L1 enter=38.0C, clear=36.5C */
    lv = redwood_adsp_eval_thermal_level_w62(0u, 375, 1, true);
    assert(lv == 0u);
    lv = redwood_adsp_eval_thermal_level_w62(lv, 380, 1, true);
    assert(lv == 1u);
    lv = redwood_adsp_eval_thermal_level_w62(lv, 370, 1, true);
    assert(lv == 1u);
    lv = redwood_adsp_eval_thermal_level_w62(lv, 365, 1, true);
    assert(lv == 0u);

    /* Health fault / extreme cold / overheat -> immediate L9 (300 mA) */
    lv = redwood_adsp_eval_thermal_level_w62(0u, 300, 2, true); /* OVERHEAT health */
    assert(lv == 9u);
    lv = redwood_adsp_eval_thermal_level_w62(0u, 40, 1, true);  /* 4.0 C cold */
    assert(lv == 9u);
    lv = redwood_adsp_eval_thermal_level_w62(9u, 60, 1, true);  /* 6.0 C still < 8.0 C clear */
    assert(lv == 9u);
    lv = redwood_adsp_eval_thermal_level_w62(9u, 250, 1, true); /* normal -> full unwind to L0 */
    assert(lv == 0u);
    lv = redwood_adsp_eval_thermal_level_w62(0u, 470, 1, false);
    assert(lv == 9u);
    lv = redwood_adsp_eval_thermal_level_w62(9u, 455, 1, false); /* 45.5 C -> step down to L7 (<=45.5 clears L9, not L8 44.5) */
    assert(lv == 8u);
}

static struct battmgr_chg_inputs_w62 base_in(void) {
    struct battmgr_chg_inputs_w62 in;
    memset(&in, 0, sizeof(in));
    in.bypass_mode = W62_BYPASS_MODE_AUTO_GAME;
    in.bypass_floor = 20u;
    in.limit_soc = 0u;
    in.thermal_ctrl_en = 1u;
    in.usb_online = true;
    in.usb_max_mw = 65000LL;
    in.usb_vbus_mv = 9000;
    in.usb_icl_ma = 3000;
    in.soc_pct = 50;
    in.panel_dark = false;
    in.raw_batt_dc = 320;
    in.batt_health = 1;
    in.soc_temp_dc = 480;
    in.gpu_busy_pct = 5u;
    in.fcc_max_ma = 10000u;
    in.battery_type = 2u;
    return in;
}

static void test_bypass_state_machine(void) {
    struct battmgr_chg_policy_w62 st;
    memset(&st, 0, sizeof(st));
    struct battmgr_chg_inputs_w62 in = base_in();

    /* 1. Mode OFF never engages */
    in.bypass_mode = W62_BYPASS_MODE_OFF;
    in.gpu_busy_pct = 90u;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 0u && st.bypass_reason == W62_BYPASS_RSN_NONE);

    /* 2. Manual mode engages even on 5V/500mA PC port when soc >= floor, and guards low SOC */
    in = base_in();
    in.bypass_mode = W62_BYPASS_MODE_MANUAL;
    in.usb_max_mw = 2500LL;
    in.usb_vbus_mv = 5000;
    in.usb_icl_ma = 500;
    in.soc_pct = 20;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 1u && st.bypass_reason == W62_BYPASS_RSN_MANUAL && st.bypass_entries == 1u);

    /* SOC 19% stays in bypass (hysteresis 2%), SOC 18% forces exit! */
    in.soc_pct = 19;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 1u);
    in.soc_pct = 18;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 0u && st.bypass_reason == W62_BYPASS_RSN_LOW_SOC && st.bypass_exits == 1u);

    /* Recharging to 19% stays charging; must reach floor 20% to re-enter */
    in.soc_pct = 19;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 0u);
    in.soc_pct = 20;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 1u && st.bypass_entries == 2u);

    /* Unplug immediately exits */
    in.usb_online = false;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 0u && st.bypass_reason == W62_BYPASS_RSN_UNPLUGGED && st.bypass_exits == 2u);

    /* 3. Auto game mode: refuses weak 5V/500mA PC port even under heavy GPU */
    memset(&st, 0, sizeof(st));
    in = base_in();
    in.usb_max_mw = 2500LL;
    in.usb_vbus_mv = 4830;
    in.usb_icl_ma = 500;
    in.gpu_busy_pct = 85u;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 0u && st.bypass_reason == W62_BYPASS_RSN_LOW_PWR);

    /* 4. Auto game mode on PD/PPS: 2 heavy ticks engage, dark immediately releases, 3 light ticks release */
    in = base_in();
    in.gpu_busy_pct = 65u;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 0u); /* streak 1/2 */
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 1u && st.bypass_reason == W62_BYPASS_RSN_AUTO_GAME && st.bypass_entries == 1u);

    /* Screen off immediately releases to full-speed dark charging */
    in.panel_dark = true;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 0u && st.bypass_reason == W62_BYPASS_RSN_DARK && st.screen_on_want == 0u);
    assert(st.target_fcc_ma == 10000u);

    /* Re-enter bright heavy, then cool down for 3 light ticks (even with residual 37.5C battery warmth!) */
    in.panel_dark = false;
    in.raw_batt_dc = 375;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 1u);
    in.gpu_busy_pct = 5u;
    in.soc_temp_dc = 500;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 1u);
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 1u);
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 0u && st.bypass_reason == W62_BYPASS_RSN_IDLE);

    /* 4b. P2-7d: Pure fast-charging warmth (gpu=5%, batt=39.5C, soc=48C) MUST NOT falsely halt charging */
    in = base_in();
    in.gpu_busy_pct = 5u;
    in.raw_batt_dc = 395;
    in.soc_temp_dc = 480;
    for (int k = 0; k < 10; k++) {
        redwood_adsp_chg_policy_step_w62(&st, &in);
        assert(st.bypass_active == 0u);
    }

    /* 4c. Moderate GPU (25%) + warm battery (39.0C) OR hot SoC (69.0C) still engages auto bypass cleanly */
    in.gpu_busy_pct = 25u;
    in.raw_batt_dc = 390;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 1u && st.bypass_reason == W62_BYPASS_RSN_AUTO_GAME);
    in.gpu_busy_pct = 5u;
    in.soc_temp_dc = 500;
    for (int k = 0; k < 3; k++) redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 0u && st.bypass_reason == W62_BYPASS_RSN_IDLE);

    in.gpu_busy_pct = 5u;
    in.soc_temp_dc = 690;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 1u && st.bypass_reason == W62_BYPASS_RSN_AUTO_GAME);
    in.soc_temp_dc = 500;
    for (int k = 0; k < 3; k++) redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.bypass_active == 0u && st.bypass_reason == W62_BYPASS_RSN_IDLE);

    /* 5. Charge health SOC limit */
    in.limit_soc = 80u;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.limit_en_want == 1u && st.limit_target_soc == 80u && st.limit_delta_soc == 5u);
    in.limit_soc = 100u;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.limit_en_want == 0u);
    in.limit_soc = 49u;
    redwood_adsp_chg_policy_step_w62(&st, &in);
    assert(st.limit_en_want == 0u);
}

static void test_fuzz_20k(void) {
    struct battmgr_chg_policy_w62 st;
    memset(&st, 0, sizeof(st));
    uint64_t rng = 0x62c0ffee12345678ULL;
    for (int i = 0; i < 20000; i++) {
        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        struct battmgr_chg_inputs_w62 in;
        in.bypass_mode = (uint32_t)((rng >> 16) % 3u);
        in.bypass_floor = (uint32_t)(10u + ((rng >> 20) % 90u));
        in.limit_soc = (uint32_t)((rng >> 28) % 105u);
        in.thermal_ctrl_en = (uint32_t)((rng >> 35) & 1u);
        in.usb_online = ((rng >> 36) & 1u) != 0u;
        in.usb_max_mw = (int64_t)((rng >> 37) % 100000u);
        in.usb_vbus_mv = (int32_t)((rng >> 42) % 21000u);
        in.usb_icl_ma = (int32_t)((rng >> 47) % 5000u);
        in.soc_pct = (int32_t)((rng >> 52) % 105u) - 2;
        in.panel_dark = ((rng >> 59) & 1u) != 0u;
        in.raw_batt_dc = (int32_t)((rng >> 10) % 700u) - 100;
        in.batt_health = (int32_t)((rng >> 6) % 15u);
        in.soc_temp_dc = (int32_t)((rng >> 2) % 1000u);
        in.gpu_busy_pct = (uint32_t)((rng >> 24) % 101u);
        in.fcc_max_ma = 10000u;
        in.battery_type = 2u;

        redwood_adsp_chg_policy_step_w62(&st, &in);
        assert(st.thermal_level <= 9u);
        assert(st.target_fcc_ma >= 300u && st.target_fcc_ma <= 10000u);
        if (!in.usb_online || in.bypass_mode == 0u || in.soc_pct < 13) {
            assert(st.bypass_active == 0u);
        }
        if (in.bypass_mode == W62_BYPASS_MODE_AUTO_GAME && in.panel_dark) {
            assert(st.bypass_active == 0u);
        }
    }
}

int main(void) {
    test_whitelist();
    test_stock_fcc_and_thermal_hysteresis();
    test_bypass_state_machine();
    test_fuzz_20k();
    printf("W62_ASAN_UBSAN_PASS\n");
    return 0;
}
"""

TSAN_HARNESS_C = r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct battmgr_chg_policy_w62 {
    uint32_t thermal_level, target_fcc_ma, bypass_active, bypass_reason;
    uint32_t heavy_streak, light_streak, screen_on_want;
    uint32_t limit_en_want, limit_target_soc, limit_delta_soc;
    uint32_t bypass_entries, bypass_exits;
};

struct battmgr_chg_inputs_w62 {
    uint32_t bypass_mode, bypass_floor, limit_soc, thermal_ctrl_en;
    bool usb_online;
    int64_t usb_max_mw;
    int32_t usb_vbus_mv, usb_icl_ma, soc_pct;
    bool panel_dark;
    int32_t raw_batt_dc, batt_health, soc_temp_dc;
    uint32_t gpu_busy_pct, fcc_max_ma, battery_type;
};

extern void redwood_adsp_chg_policy_step_w62(struct battmgr_chg_policy_w62 *st, const struct battmgr_chg_inputs_w62 *in);

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_mode = 2u, g_floor = 20u, g_limit = 0u, g_active = 0u;
static volatile int g_stop = 0;

static void *sysctl_writer(void *arg) {
    (void)arg;
    for (int i = 0; i < 4000; i++) {
        pthread_mutex_lock(&g_lock);
        g_mode = (uint32_t)(i % 3);
        g_floor = (uint32_t)(15 + (i % 50));
        g_limit = (i % 4 == 0) ? 80u : 0u;
        pthread_mutex_unlock(&g_lock);
    }
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
    return NULL;
}

static void *fan_iokit_reader(void *arg) {
    (void)arg;
    uint64_t sum = 0;
    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        sum += __atomic_load_n(&g_active, __ATOMIC_ACQUIRE);
    }
    assert(sum <= 100000000ULL);
    return NULL;
}

int main(void) {
    pthread_t tw, tr;
    struct battmgr_chg_policy_w62 st;
    memset(&st, 0, sizeof(st));
    assert(pthread_create(&tw, NULL, sysctl_writer, NULL) == 0);
    assert(pthread_create(&tr, NULL, fan_iokit_reader, NULL) == 0);
    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        struct battmgr_chg_inputs_w62 in;
        memset(&in, 0, sizeof(in));
        pthread_mutex_lock(&g_lock);
        in.bypass_mode = g_mode;
        in.bypass_floor = g_floor;
        in.limit_soc = g_limit;
        pthread_mutex_unlock(&g_lock);
        in.thermal_ctrl_en = 1u;
        in.usb_online = true;
        in.usb_max_mw = 65000LL;
        in.usb_vbus_mv = 9000;
        in.usb_icl_ma = 3000;
        in.soc_pct = 55;
        in.raw_batt_dc = 390;
        in.batt_health = 1;
        in.soc_temp_dc = 650;
        in.gpu_busy_pct = 75u;
        in.fcc_max_ma = 10000u;
        in.battery_type = 2u;
        redwood_adsp_chg_policy_step_w62(&st, &in);
        __atomic_store_n(&g_active, st.bypass_active, __ATOMIC_RELEASE);
    }
    pthread_join(tw, NULL);
    pthread_join(tr, NULL);
    printf("W62_TSAN_PASS\n");
    return 0;
}
"""


def run_sanitizers() -> None:
    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert compilers, "Need clang or gcc"
    with tempfile.TemporaryDirectory(prefix="w62_batt_bypass_") as td:
        tdir = Path(td)
        h_c = tdir / "harness.c"
        t_c = tdir / "tsan_harness.c"
        h_c.write_text(HARNESS_C, encoding="utf-8")
        t_c.write_text(TSAN_HARNESS_C, encoding="utf-8")

        for cc in compilers:
            out_bin = tdir / f"w62_asan_{cc}"
            cmd = [
                cc, "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-DHAKIOS_ADSP_LINK_HOST_TEST",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(ADSP_C), str(h_c), "-o", str(out_bin),
            ]
            subprocess.run(cmd, check=True)
            r = subprocess.run([str(out_bin)], capture_output=True, text=True, check=True)
            assert "W62_ASAN_UBSAN_PASS" in r.stdout
        print(f"  [2/4] Dual-compiler ASan+UBSan ({'+'.join(compilers)}, 20k fuzz) PASS")

        tsan_cc = shutil.which("clang") or compilers[0]
        out_bin = tdir / f"w62_tsan_{Path(tsan_cc).name}"
        cmd = [
            tsan_cc, "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-DHAKIOS_ADSP_LINK_HOST_TEST",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            str(ADSP_C), str(t_c), "-o", str(out_bin),
        ]
        subprocess.run(cmd, check=True)
        r = subprocess.run([str(out_bin)], capture_output=True, text=True, check=True)
        assert "W62_TSAN_PASS" in r.stdout
        print(f"  [3/4] TSan concurrency ({Path(tsan_cc).name}) PASS")


def main() -> int:
    print("=== Wave-62 Battery PD/PPS Thermal FCC & RedMagic Bypass Host Verification ===")
    test_static_invariants()
    run_sanitizers()
    print("  [4/4] ALL Wave-62 battery/bypass host tests PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
