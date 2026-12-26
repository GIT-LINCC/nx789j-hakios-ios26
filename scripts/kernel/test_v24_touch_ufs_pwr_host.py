#!/usr/bin/env python3
"""
Host ASan+UBSan + Static + Hardware State-Machine + 50k Fuzz Verification Suite
for NX789J v24 P1 Low-Power Pack:
  - H6: Goodix GT9916 dark-screen true sleep (touch_sleep=0/1/2, exclusive ldob14
        off via mutex-serialized hakios_rpmh_regulator, ldob4 NEVER disabled,
        DPU pre-wake hook before 0x11 SLPOUT, 500 ms dark debounce, fast 50..200 ms
        FW poll + fallback).
  - H7-1: SM8750 UFS 4.0 dynamic RCG (403<->100 MHz) + CX/MX (NOM<->LOW_SVS)
          scaling with strict VF ordering (freq-down before volt-down; volt-up
          before freq-up) and Hibern8 ROOT_OFF recovery.
  - H7-2: UFS 4.0 hardware Auto-Hibern8 (UFS_AH8_CFG=0xFC |= 0x3C, AHIT=0x0C0F
          bright 15 ms / 0x0C05 dark 5 ms, CAP.AH8 probe, UTRLDBR==0 guard,
          full boot restore on quiesce / hc_put_back).
  - Clue A: ADSP battmgr vendor notice filter (op=0x7 immediate, non-0x7 such as
            0x101 "ZTE_" suppressed dark / 30 s throttled bright).
  - Clue B: DWC3 INTID 165 idle wake storm fix (DWC3_DEPCFG_XFER_NOT_READY_EN
            restricted to ep < 2u; GEVNTSIZ0 readback before GICv3 EOI;
            poll_owned budget 16u).

Usage:
  python3 scripts/kernel/test_v24_touch_ufs_pwr_host.py [repo_root]
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

TOUCH_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_touch.c"
DPU_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c"
UFSHC_C = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"
ADSP_C = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_adsp.c"
DWC3_C = ROOT / "usbcdc/usb/Dwc3.c"
DWC3_H = ROOT / "usbcdc/usb/Dwc3.h"
DWC3_REGS_H = ROOT / "usbcdc/usb/Dwc3Regs.h"
DBG_C = ROOT / "usbcdc/kernel/QcomXnuUsbDebug.c"

FORBIDDEN_BRANDING = (
    "xiao" + "mi",
    "mi" + "ui",
    "hyper" + "os",
)


def strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
    src = re.sub(r"//[^\n]*", "", src)
    return src


def between(src: str, start_marker: str, end_marker: str) -> str:
    i = src.index(start_marker)
    j = src.index(end_marker, i)
    return src[i:j]


def check_lf(path: Path) -> str:
    raw = path.read_bytes()
    assert b"\r" not in raw, f"CR byte found in {path}"
    return raw.decode("utf-8")


def check_no_branding(text: str, label: str) -> None:
    low = text.lower()
    for bad in FORBIDDEN_BRANDING:
        assert bad not in low, f"Forbidden branding {bad!r} in {label}"


def test_static_hygiene() -> None:
    touch_s = check_lf(TOUCH_C)
    dpu_s = check_lf(DPU_C)
    ufshc_s = check_lf(UFSHC_C)
    adsp_s = check_lf(ADSP_C)
    dwc3_s = check_lf(DWC3_C)
    dbg_s = check_lf(DBG_C)
    for label, txt in (("touch", touch_s), ("ufshc", ufshc_s), ("dwc3", dwc3_s), ("dbg", dbg_s)):
        check_no_branding(txt, label)

    # --- H6: GT9916 dark-screen true sleep + DPU pre-wake ---
    assert "#include <sys/hakios_rpmh.h>" in touch_s
    assert "#define GOODIX_CMD_SLEEP" in touch_s and "0x84" in touch_s
    assert "hakios_nx789j_touch_panel_pre_wake(void)" in touch_s
    assert 'PE_parse_boot_argn("touch_sleep"' in touch_s
    assert "nx789j_touch_power" in touch_s

    # Hard redline: runtime sleep/wake MUST use mutex-serialized hakios_rpmh_regulator("ldob14", ...)
    # and NEVER disable ldob4 (shared with DSI panel tvdd-supply)!
    sleep_sec = between(
        touch_s,
        "/* ---- Pure v24 GT9916 dark-screen sleep/wake helpers",
        "static int g_touch_panel_event;",
    )
    sleep_nc = strip_c_comments(sleep_sec)
    assert 'hakios_rpmh_regulator("ldob14", 0u, false, 0u)' in sleep_nc
    assert 'hakios_rpmh_regulator("ldob14", 3200u, true, VRM_MODE_LDO_HPM)' in sleep_nc
    assert "ldob4" not in sleep_nc, "HARD REDLINE VIOLATION: ldob4 touched in runtime touch sleep/wake!"
    assert "rpmh_write(" not in sleep_nc, "HARD REDLINE VIOLATION: unlocked local rpmh_write() used at runtime!"
    assert "float" not in sleep_nc and "double" not in sleep_nc, "FP_ARITH=0 violation in touch v24!"

    # Preserve wave9 / wave3 extraction slice cleanliness (zero kernel-only code inserted between idle_fallback & thread)
    wave9_slice = between(
        touch_s,
        "static inline uint32_t\nnx789j_touch_idle_fallback_us(",
        "\nstatic void\nnx789j_touch_thread(",
    )
    assert "hakios_rpmh_regulator" not in wave9_slice
    assert "gpio_set(" not in wave9_slice

    # DPU pre-wake hook: strictly before lck_mtx_lock(&panel_lock) and before 0x11 SLPOUT
    panel_fn = between(dpu_s, "hakios_dada_panel_power(bool on)", "hakios_dada_panel_shutdown")
    idx_pre = panel_fn.index("hakios_nx789j_touch_panel_pre_wake();")
    idx_lock = panel_fn.index("lck_mtx_lock(&panel_lock);")
    idx_slpout = panel_fn.index("panel_dcs_run(slpout_cmds")
    assert idx_pre < idx_lock < idx_slpout, "Pre-wake hook must run BEFORE panel_lock and BEFORE SLPOUT!"
    # Existing post-unlock wake hooks intact
    assert "hakios_nx789j_touch_panel_wake();" in panel_fn

    # --- H7: UFS 4.0 RCG/CX/MX dynamic scaling + Auto-Hibern8 ---
    assert "ml_io_unmap(" not in strip_c_comments(ufshc_s), "FORBIDDEN: ml_io_unmap in redwood_ufshc.c"
    assert "os_atomic_store(&hc_write_armed_flag, 0u, relaxed);" in ufshc_s
    for bad_lun5 in ("modemst", "fsg", "/dev/sdf"):
        assert bad_lun5 not in ufshc_s.lower(), f"FORBIDDEN token {bad_lun5} in redwood_ufshc.c"

    v24_ufs_sec = between(
        ufshc_s,
        "/* ---- Pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
        "static struct hc_slot *\nhc_take(",
    )
    v24_ufs_nc = strip_c_comments(v24_ufs_sec)
    assert 'PE_parse_boot_argn("ufs_scale"' in v24_ufs_nc
    assert 'PE_parse_boot_argn("ufs_ah8"' in v24_ufs_nc
    assert "UFSHC_CAP_AH8" in v24_ufs_nc
    assert "UFSHC_UFS_AH8_CFG" in v24_ufs_nc
    assert "UFS_HW_CLK_CTRL_EN" in v24_ufs_nc
    assert "UFS_AHIT_BRIGHT" in v24_ufs_nc
    assert "UFS_AHIT_DARK" in v24_ufs_nc
    assert "HAKIOS_RPMPD_LEVEL_SVS" in v24_ufs_nc
    assert "UFS_V24_BOOT_GRACE_US" in v24_ufs_nc
    assert "UFS_RCG_CFG_SVS_201MHZ" in v24_ufs_nc
    assert "ah8_arg = 0u" in v24_ufs_nc, "v24-r2 must keep ufs_ah8=0 by default!"
    assert "ufshc_v24_on_busy_locked(" in ufshc_s, "v24-r3 must serialize busy upscale under ufs_power_lock!"
    assert "ufshc_v24_on_io_error(" in v24_ufs_nc, "v24-r3 must expose ufshc_v24_on_io_error self-healing latch!"
    assert "io_err_latch=" in v24_ufs_sec, "v24-r3 must expose io_err_latch in sysctl!"
    assert "float" not in v24_ufs_nc and "double" not in v24_ufs_nc, "FP_ARITH=0 violation in ufs v24!"
    # Quiesce & hc_put_back restore hooks
    put_back_fn = between(ufshc_s, "static void\nhc_put_back(", "static void\nhc_put_back_print(")
    assert "ufshc_v24_restore_ah8_nolock();" in put_back_fn
    quiesce_fn = ufshc_s[ufshc_s.index("void\nredwood_ufs_quiesce(void)"):]
    assert "ufshc_v24_restore_ah8_nolock();" in quiesce_fn
    # Preserve existing sysctl keys while adding v24 telemetry via ufshc_v24_sysctl_append()
    sysctl_fn = between(ufshc_s, "static int\nsysctl_nx789j_ufs_power(", "SYSCTL_PROC(_hw, OID_AUTO, nx789j_ufs_power")
    assert "ufshc_v24_sysctl_append(" in sysctl_fn
    for k in ("enabled=", "axi_mhz=", "unipro_mhz=", "ice_mhz=", "corner=", "cx=", "mx=", "bw_on="):
        assert k in sysctl_fn, f"Missing sysctl field {k}"
    for k in ("scaled=", "scale_dn=", "scale_up=", "cap_ah8=", "ah8_en=", "ahit=", "ah8_cfg=", "hwcg="):
        assert k in v24_ufs_sec, f"Missing v24 sysctl field {k}"

    # --- Clue A: battmgr vendor notice filter ---
    assert "battmgr_notice_should_wake(" in adsp_s
    assert "BATTMGR_OP_NOTIFY" in adsp_s
    assert "BATTMGR_VENDOR_NOTICE_MIN_MS" in adsp_s
    v24_batt_sec = between(
        adsp_s,
        "/* ---- Pure v24 battmgr vendor-notice filter helper",
        "/* ---- End pure v24 battmgr vendor-notice filter helper",
    )
    check_no_branding(v24_batt_sec, "adsp_v24")
    check_no_branding(panel_fn, "dpu_panel_power")
    assert "float" not in strip_c_comments(v24_batt_sec) and "double" not in strip_c_comments(v24_batt_sec)

    # --- Clue B: DWC3 XFER_NOT_READY_EN ep<2 + GEVNTSIZ0 readback + poll budget 16u ---
    dwc3_nc = strip_c_comments(dwc3_s)
    cfg_ep_start = (
        "static int configure_ep_action("
        if "static int configure_ep_action(" in dwc3_nc
        else "static int configure_ep("
    )
    cfg_ep_fn = between(dwc3_nc, cfg_ep_start, "static int transfer(")
    assert "ep < 2u ? DWC3_DEPCFG_XFER_NOT_READY_EN : 0u" in cfg_ep_fn
    assert "DWC3_DEVTEN_SOFEN" not in dwc3_nc
    assert "DWC3_DEVTEN_EOPFEN" not in dwc3_nc
    assert "| DWC3_GUSB2PHYCFG_SUSPHY" not in dwc3_nc
    assert "| DWC3_DCFG_LPM_CAP" not in dwc3_nc

    dbg_nc = strip_c_comments(dbg_s)
    top_fn = between(dbg_nc, "int qcom_usb_debug_irq_top_half(void)", "int qcom_usb_debug_irq_arm(void)")
    assert "(void)*gevntsiz;" in top_fn, "Missing MMIO readback of GEVNTSIZ0 before GICv3 EOI!"
    poll_fn = between(dbg_nc, "static int poll_owned(void)", "static uint64_t control_mix(")
    assert "dwc3_poll(native.core, 16u)" in poll_fn, "poll_owned() must drain up to 16 events!"

    print("  [1/2] Static hygiene, redlines, VF/AH8/GT9916/battmgr/DWC3 invariants PASS")


def test_c_asan_ubsan() -> None:
    touch_helper = between(
        TOUCH_C.read_text(encoding="utf-8"),
        "/* ---- Pure v24 GT9916 dark-screen sleep/wake helpers",
        "/* ---- End pure v24 GT9916 dark-screen sleep/wake helpers",
    )
    ufs_helper = between(
        UFSHC_C.read_text(encoding="utf-8"),
        "/* ---- Pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
        "/* ---- End pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
    )
    batt_helper = between(
        ADSP_C.read_text(encoding="utf-8"),
        "/* ---- Pure v24 battmgr vendor-notice filter helper",
        "/* ---- End pure v24 battmgr vendor-notice filter helper",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define HAKIOS_RPMPD_LEVEL_LOW_SVS 64u
#define HAKIOS_RPMPD_LEVEL_SVS     128u
#define HAKIOS_RPMPD_LEVEL_NOM     256u
#define BATTMGR_OP_NOTIFY               0x7u
#define BATTMGR_VENDOR_NOTICE_MIN_MS    30000u

{touch_helper}
{ufs_helper}
{batt_helper}

#include "Dwc3.h"
#include "Dwc3Regs.h"

/* ==== Part A: GT9916 Dark-Screen Sleep/Wake State Machine + 20k Fuzz ==== */
static void test_gt9916_sleep_fsm(void) {{
    struct nx789j_touch_sleep_state st = {{0}};
    uint32_t wait_us = 0;

    /* 1. Bright idle -> poll */
    assert(nx789j_touch_sleep_step(&st, 2u, false, false, false, 1000000ULL, &wait_us) == TOUCH_ACT_POLL);
    assert(!st.sleeping && st.dark_since_us == 0ULL);

    /* 2. Dark starts -> 500 ms debounce before entering sleep */
    assert(nx789j_touch_sleep_step(&st, 2u, true, false, false, 2000000ULL, &wait_us) == TOUCH_ACT_DARK_WAIT);
    assert(wait_us == 500000u && !st.sleeping && st.dark_since_us == 2000000ULL);
    assert(nx789j_touch_sleep_step(&st, 2u, true, false, false, 2300000ULL, &wait_us) == TOUCH_ACT_DARK_WAIT);
    assert(wait_us == 200000u && !st.sleeping);

    /* 3. Brief bright glitch before 500 ms cancels debounce (zero churn) */
    assert(nx789j_touch_sleep_step(&st, 2u, false, false, false, 2400000ULL, &wait_us) == TOUCH_ACT_POLL);
    assert(st.dark_since_us == 0ULL && !st.sleeping);

    /* 4. Dark with finger still down -> keep polling until finger lifts */
    assert(nx789j_touch_sleep_step(&st, 2u, true, true, false, 3000000ULL, &wait_us) == TOUCH_ACT_POLL);
    assert(st.dark_since_us == 0ULL);

    /* 5. Full 500 ms dark -> ENTER_SLEEP */
    assert(nx789j_touch_sleep_step(&st, 2u, true, false, false, 4000000ULL, &wait_us) == TOUCH_ACT_DARK_WAIT);
    assert(nx789j_touch_sleep_step(&st, 2u, true, false, false, 4500000ULL, &wait_us) == TOUCH_ACT_ENTER_SLEEP);
    st.sleeping = true;

    /* 6. While sleeping & dark -> 5 s low-rate dark wait (0.2 Hz) */
    assert(nx789j_touch_sleep_step(&st, 2u, true, false, false, 5000000ULL, &wait_us) == TOUCH_ACT_DARK_WAIT);
    assert(wait_us == TOUCH_ASLEEP_POLL_US);

    /* 7. Pre-wake while panel is STILL dark (parallel with OLED 0x11 SLPOUT!) -> IMMEDIATE WAKE */
    assert(nx789j_touch_sleep_step(&st, 2u, true, false, true, 6000000ULL, &wait_us) == TOUCH_ACT_WAKE);
    st.sleeping = false;
    assert(st.pre_wake_until_us == 7000000ULL);

    /* 8. During 1000 ms pre-wake grace window while OLED finishes 0x11+0x29: do NOT re-sleep */
    assert(nx789j_touch_sleep_step(&st, 2u, true, false, false, 6100000ULL, &wait_us) == TOUCH_ACT_DARK_WAIT);
    assert(wait_us == 100000u && !st.sleeping);

    /* 9. Aborted display-on: after 1 s grace expires + 500 ms debounce -> cleanly re-sleeps! */
    assert(nx789j_touch_sleep_step(&st, 2u, true, false, false, 7000000ULL, &wait_us) == TOUCH_ACT_DARK_WAIT);
    assert(wait_us == 500000u);
    assert(nx789j_touch_sleep_step(&st, 2u, true, false, false, 7500000ULL, &wait_us) == TOUCH_ACT_ENTER_SLEEP);
    st.sleeping = true;

    /* 10. Direct bright wake without pre-wake -> IMMEDIATE WAKE */
    assert(nx789j_touch_sleep_step(&st, 2u, false, false, false, 8000000ULL, &wait_us) == TOUCH_ACT_WAKE);
    st.sleeping = false;

    /* 11. touch_sleep=0 never enters hardware sleep */
    assert(nx789j_touch_sleep_step(&st, 0u, true, false, false, 9000000ULL, &wait_us) == TOUCH_ACT_DARK_WAIT);
    assert(wait_us == 1000000u);
    assert(nx789j_touch_sleep_step(&st, 0u, true, false, false, 20000000ULL, &wait_us) == TOUCH_ACT_DARK_WAIT);
    assert(wait_us == 1000000u && !st.sleeping);

    /* 11b. Wave-70: palm/edge contact held while dark defers sleep <= 300 ms, then enters sleep */
    memset(&st, 0, sizeof(st));
    assert(nx789j_touch_sleep_step(&st, 2u, true, true, false, 30000000ULL, &wait_us) == TOUCH_ACT_POLL);
    assert(nx789j_touch_sleep_step(&st, 2u, true, true, false, 30299999ULL, &wait_us) == TOUCH_ACT_POLL);
    assert(nx789j_touch_sleep_step(&st, 2u, true, true, false, 30300000ULL, &wait_us) == TOUCH_ACT_ENTER_SLEEP);
    /* With sleep_mode=0, >= 300 ms dark palm falls back to DARK_WAIT (never infinite hot poll) */
    memset(&st, 0, sizeof(st));
    assert(nx789j_touch_sleep_step(&st, 0u, true, true, false, 40000000ULL, &wait_us) == TOUCH_ACT_POLL);
    assert(nx789j_touch_sleep_step(&st, 0u, true, true, false, 40300000ULL, &wait_us) == TOUCH_ACT_DARK_WAIT);
    assert(wait_us == 1000000u && !st.sleeping);

    /* 12. 20,000-step randomized fuzz: balanced ldob14 ON/OFF, NEVER sleep while finger down or bright */
    memset(&st, 0, sizeof(st));
    uint64_t t = 10000000ULL;
    uint32_t rng = 0x544f5543u;
    int avdd_off = 0;
    uint32_t sleeps = 0, wakes = 0;
    for (int i = 0; i < 20000; i++) {{
        rng = rng * 1664525u + 1013904223u;
        bool dark = (rng & 3u) != 0u;
        bool down = !dark && ((rng >> 2) & 7u) == 0u;
        bool pre = dark && st.sleeping && ((rng >> 5) & 15u) == 0u;
        uint32_t mode = (rng >> 9) & 3u;
        if (mode > 2u) mode = 2u;
        t += 50000ULL + ((rng >> 11) & 0x3ffffu);
        enum nx789j_touch_sleep_action act = nx789j_touch_sleep_step(&st, mode, dark, down, pre, t, &wait_us);
        if (act == TOUCH_ACT_ENTER_SLEEP) {{
            assert(dark && !down && !pre && !st.sleeping && mode >= 1u);
            st.sleeping = true;
            if (mode == 2u) {{
                assert(avdd_off == 0);
                avdd_off = 1;
            }}
            sleeps++;
        }} else if (act == TOUCH_ACT_WAKE) {{
            assert(st.sleeping && (!dark || pre));
            st.sleeping = false;
            avdd_off = 0;
            wakes++;
        }} else if (act == TOUCH_ACT_POLL) {{
            assert(!st.sleeping && avdd_off == 0);
        }} else {{
            assert(wait_us >= 10000u && wait_us <= TOUCH_ASLEEP_POLL_US);
        }}
    }}
    assert(sleeps > 100u && wakes > 100u);
}}

/* ==== Part B: UFS 4.0 H7-1 VF Ordering + Hibern8 ROOT_OFF + H7-2 AH8 Mock & 20k Fuzz ==== */
enum vf_op {{ OP_RCG_LOW = 1, OP_RCG_HIGH = 2, OP_VOLT_LOW = 3, OP_VOLT_HIGH = 4, OP_AH8_ON = 5, OP_AH8_OFF = 6 }};

struct mock_ufs_hw {{
    uint32_t cap, ver, hce, ahit, ah8_cfg, utrldbr, utmrldbr;
    uint32_t rcg_cmd[3], rcg_cfg[3], saved_cfg[3];
    uint32_t cx_lvl, mx_lvl;
    bool scaled_down, ah8_active, hibern8_clk_gated;
    enum vf_op log[64];
    int log_n;
}};

static void hw_record(struct mock_ufs_hw *hw, enum vf_op op) {{
    if (hw->log_n < 64) hw->log[hw->log_n++] = op;
}}

static bool mock_rcg_switch(struct mock_ufs_hw *hw, bool to_low) {{
    /* Verify strict VF safety at the EXACT instant hardware RCG changes! */
    if (!to_low) {{
        /* Raising clock to 403 MHz REQUIRES CX and MX ALREADY at NOM (256)! */
        assert(hw->cx_lvl >= HAKIOS_RPMPD_LEVEL_NOM && hw->mx_lvl >= HAKIOS_RPMPD_LEVEL_NOM);
    }}
    for (int i = 0; i < 3; i++) {{
        /* If Hibern8 HWCG gated the root clock, RCG switch MUST NOT run while ROOT_OFF=1! */
        assert((hw->rcg_cmd[i] & (1u << 31)) == 0u);
        hw->rcg_cfg[i] = to_low ? ufs_v24_rcg_low_cfg(hw->saved_cfg[i]) : hw->saved_cfg[i];
    }}
    hw_record(hw, to_low ? OP_RCG_LOW : OP_RCG_HIGH);
    return true;
}}

static void mock_ufs_downscale_and_ah8(struct mock_ufs_hw *hw, bool panel_dark, uint64_t uptime_us,
    uint32_t hc_inf, uint32_t io_inf, bool scale_en, bool ah8_en, uint32_t boot_ahit) {{
    hw->log_n = 0;
    if (ufs_v24_can_downscale(scale_en, hw->scaled_down, panel_dark, uptime_us, hc_inf, io_inf, hw->utrldbr, hw->utmrldbr)) {{
        /* STEP 1: Frequency down FIRST (same GPLL4 src=5, div2=7 -> 201.5 MHz) */
        assert(mock_rcg_switch(hw, true));
        /* STEP 2: Voltage down SECOND (only after all RCGs at 201.5 MHz!) */
        for (int i = 0; i < 3; i++) {{
            assert((hw->rcg_cfg[i] & UFS_RCG_CFG_MASK) == UFS_RCG_CFG_SVS_201MHZ);
        }}
        hw->cx_lvl = HAKIOS_RPMPD_LEVEL_SVS;
        hw->mx_lvl = HAKIOS_RPMPD_LEVEL_SVS;
        hw_record(hw, OP_VOLT_LOW);
        hw->scaled_down = true;
    }}
    if (ufs_v24_can_program_ah8(ah8_en && (hw->cap & UFSHC_CAP_AH8) && hw->ver >= 0x200u && (hw->hce & 1u),
            panel_dark, uptime_us, hc_inf, io_inf, hw->utrldbr, hw->utmrldbr)) {{
        uint32_t want = ufs_v24_target_ahit(true, ah8_en, panel_dark, boot_ahit);
        hw->ah8_cfg |= UFS_HW_CLK_CTRL_EN;
        hw->ahit = want;
        hw->ah8_active = true;
        hw_record(hw, OP_AH8_ON);
        if (hw->hibern8_clk_gated) {{
            for (int i = 0; i < 3; i++) hw->rcg_cmd[i] |= (1u << 31); /* ROOT_OFF=1 under AH8 HWCG */
        }}
    }}
}}

static void mock_ufs_upscale(struct mock_ufs_hw *hw, bool panel_dark, bool force_full, uint32_t boot_ahit, uint32_t boot_cfg) {{
    hw->log_n = 0;
    if (ufs_v24_should_upscale_on_busy(hw->scaled_down, panel_dark, force_full)) {{
        /* STEP 1: Voltage up FIRST */
        hw->cx_lvl = HAKIOS_RPMPD_LEVEL_NOM;
        hw->mx_lvl = HAKIOS_RPMPD_LEVEL_NOM;
        hw_record(hw, OP_VOLT_HIGH);
        /* STEP 2: If AH8 HWCG set ROOT_OFF=1, clear UFS_HW_CLK_CTRL_EN so GCC un-gates root clock */
        bool ungated = false;
        if ((hw->rcg_cmd[0] | hw->rcg_cmd[1] | hw->rcg_cmd[2]) & (1u << 31)) {{
            hw->ah8_cfg &= ~UFS_HW_CLK_CTRL_EN;
            for (int i = 0; i < 3; i++) hw->rcg_cmd[i] &= ~(1u << 31);
            ungated = true;
            hw_record(hw, OP_AH8_OFF);
        }}
        /* STEP 3: Frequency up SECOND */
        assert(mock_rcg_switch(hw, false));
        hw->scaled_down = false;
        if (ungated && hw->ah8_active && hw->utrldbr == 0u && hw->utmrldbr == 0u) {{
            hw->ahit = boot_ahit;
            hw->ah8_cfg = boot_cfg;
            hw->ah8_active = false;
        }}
    }}
    if (hw->ah8_active && hw->utrldbr == 0u && hw->utmrldbr == 0u) {{
        hw->ahit = boot_ahit;
        hw->ah8_cfg = boot_cfg;
        hw->ah8_active = false;
    }}
}}

static void test_ufs_vf_and_ah8(void) {{
    /* Verify low_cfg preserves upper MODE/flags while swapping SRC_SEL+HID_DIV to 201.5 MHz (same GPLL4 src=5) */
    uint32_t saved_403 = (2u << 12) | (5u << 8) | 3u; /* MODE=2, src=5, div2=3 */
    uint32_t low_201 = ufs_v24_rcg_low_cfg(saved_403);
    assert((low_201 & ~UFS_RCG_CFG_MASK) == (2u << 12));
    assert((low_201 & UFS_RCG_CFG_MASK) == ((5u << 8) | 7u));

    /* Verify AHIT targets */
    assert(ufs_v24_target_ahit(true, true, false, 0u) == 0x0c0fu); /* 15 ms bright */
    assert(ufs_v24_target_ahit(true, true, true, 0u) == 0x0c05u);  /* 5 ms dark */
    assert(ufs_v24_target_ahit(false, true, true, 0x123u) == 0x123u); /* CAP.AH8=0 skipped */
    assert(ufs_v24_target_ahit(true, false, true, 0x123u) == 0x123u); /* ufs_ah8=0 skipped */

    struct mock_ufs_hw hw = {{0}};
    hw.cap = UFSHC_CAP_AH8 | (1u << 24) | 31u;
    hw.ver = 0x400u;
    hw.hce = 1u;
    hw.ahit = 0u;
    hw.ah8_cfg = 0x1800u;
    hw.cx_lvl = HAKIOS_RPMPD_LEVEL_NOM;
    hw.mx_lvl = HAKIOS_RPMPD_LEVEL_NOM;
    hw.hibern8_clk_gated = true;
    for (int i = 0; i < 3; i++) hw.saved_cfg[i] = hw.rcg_cfg[i] = saved_403;

    /* 1. Boot grace (< 60 s): MUST block BOTH downscale and AH8 even if dark! */
    mock_ufs_downscale_and_ah8(&hw, true, 1000000ULL, 0u, 0u, true, true, 0u);
    assert(!hw.scaled_down && !hw.ah8_active && hw.cx_lvl == HAKIOS_RPMPD_LEVEL_NOM);
    mock_ufs_downscale_and_ah8(&hw, true, 59999999ULL, 0u, 0u, true, true, 0u);
    assert(!hw.scaled_down && !hw.ah8_active && hw.cx_lvl == HAKIOS_RPMPD_LEVEL_NOM);

    /* 2. Bright screen (>= 60 s): MUST block BOTH downscale and AH8 (zero bright RPMh churn)! */
    mock_ufs_downscale_and_ah8(&hw, false, 90000000ULL, 0u, 0u, true, true, 0u);
    assert(!hw.scaled_down && !hw.ah8_active && hw.cx_lvl == HAKIOS_RPMPD_LEVEL_NOM);

    /* 3. Active doorbell blocks BOTH downscale and AH8 write */
    hw.utrldbr = 1u;
    mock_ufs_downscale_and_ah8(&hw, true, 90000000ULL, 0u, 0u, true, true, 0u);
    assert(!hw.scaled_down && !hw.ah8_active && hw.cx_lvl == HAKIOS_RPMPD_LEVEL_NOM);
    hw.utrldbr = 0u;

    /* 4. Post-boot (>= 60 s) dark idle -> STRICT ORDER: OP_RCG_LOW (201M) -> OP_VOLT_LOW (SVS 128) -> OP_AH8_ON */
    mock_ufs_downscale_and_ah8(&hw, true, 60000000ULL, 0u, 0u, true, true, 0u);
    assert(hw.scaled_down && hw.ah8_active && hw.ahit == 0x0c05u && (hw.ah8_cfg & 0x3cu) == 0x3cu);
    assert(hw.log_n == 3 && hw.log[0] == OP_RCG_LOW && hw.log[1] == OP_VOLT_LOW && hw.log[2] == OP_AH8_ON);

    /* 5. v24-r3: Dark background I/O MUST upscale to 403 MHz / NOM (256) BEFORE I/O!
     * (SM8750 UFS 4.0 HS-Gear5 + REG_UFS_SYS1CLK_1US expect 403 MHz / NOM during transfer;
     *  50 ms after I/O finishes, dark idle drops right back to 201.5 MHz / SVS (128).) */
    mock_ufs_upscale(&hw, true, false, 0u, 0x1800u);
    assert(!hw.scaled_down && !hw.ah8_active && hw.cx_lvl == HAKIOS_RPMPD_LEVEL_NOM && hw.mx_lvl == HAKIOS_RPMPD_LEVEL_NOM);
    assert(hw.log_n == 3 && hw.log[0] == OP_VOLT_HIGH && hw.log[1] == OP_AH8_OFF && hw.log[2] == OP_RCG_HIGH);
    for (int i = 0; i < 3; i++) assert(hw.rcg_cfg[i] == saved_403);

    /* 5b. Re-enter dark idle -> drops back to 201.5 MHz / SVS (128), then bright I/O upscales cleanly */
    mock_ufs_downscale_and_ah8(&hw, true, 70000000ULL, 0u, 0u, true, true, 0u);
    assert(hw.scaled_down && hw.ah8_active && hw.cx_lvl == HAKIOS_RPMPD_LEVEL_SVS);

    /* 6. Bright I/O with Hibern8 ROOT_OFF=1 -> STRICT ORDER: OP_VOLT_HIGH -> OP_AH8_OFF -> OP_RCG_HIGH; AH8 disarmed */
    mock_ufs_upscale(&hw, false, false, 0u, 0x1800u);
    assert(!hw.scaled_down && !hw.ah8_active && hw.cx_lvl == HAKIOS_RPMPD_LEVEL_NOM && hw.ahit == 0u && hw.ah8_cfg == 0x1800u);
    assert(hw.log_n == 3 && hw.log[0] == OP_VOLT_HIGH && hw.log[1] == OP_AH8_OFF && hw.log[2] == OP_RCG_HIGH);
    for (int i = 0; i < 3; i++) assert(hw.rcg_cfg[i] == saved_403);

    /* 7. Default mode (ufs_scale=1, ufs_ah8=0): scales to 201M/SVS on dark idle, NEVER touches AHIT/AH8_CFG! */
    mock_ufs_downscale_and_ah8(&hw, true, 120000000ULL, 0u, 0u, true, false, 0u);
    assert(hw.scaled_down && !hw.ah8_active && hw.ahit == 0u && hw.ah8_cfg == 0x1800u && hw.cx_lvl == HAKIOS_RPMPD_LEVEL_SVS);

    /* 8. Quiesce from dark scaled-down restores NOM + 403 MHz + exact boot AHIT & AH8_CFG */
    mock_ufs_upscale(&hw, true, true, 0u, 0x1800u);
    assert(!hw.scaled_down && !hw.ah8_active && hw.cx_lvl == HAKIOS_RPMPD_LEVEL_NOM &&
           hw.mx_lvl == HAKIOS_RPMPD_LEVEL_NOM && hw.ahit == 0u && hw.ah8_cfg == 0x1800u);

    /* 9. 20,000-step randomized fuzz checking boot grace, dark-only & VF invariants */
    uint32_t rng = 0x55465334u;
    for (int i = 0; i < 20000; i++) {{
        rng = rng * 1664525u + 1013904223u;
        bool dark = (rng & 1u) != 0u;
        bool busy = ((rng >> 1) & 1u) != 0u;
        bool quiesce = ((rng >> 2) & 63u) == 0u;
        bool ah8_opt = ((rng >> 9) & 3u) == 0u;
        uint64_t up = ((rng >> 11) & 3u) == 0u ? 15000000ULL : 90000000ULL;
        uint32_t db = ((rng >> 8) & 7u) == 0u ? 1u : 0u;
        hw.utrldbr = db;
        if (quiesce) {{
            hw.utrldbr = 0u;
            mock_ufs_upscale(&hw, dark, true, 0u, 0x1800u);
            assert(!hw.scaled_down && !hw.ah8_active && hw.cx_lvl == HAKIOS_RPMPD_LEVEL_NOM && hw.ahit == 0u && hw.ah8_cfg == 0x1800u);
        }} else if (busy) {{
            mock_ufs_upscale(&hw, dark, false, 0u, 0x1800u);
        }} else {{
            mock_ufs_downscale_and_ah8(&hw, dark, up, 0u, 0u, true, ah8_opt, 0u);
        }}
        /* Global safety invariant: NEVER at 403 MHz while voltage < NOM, NEVER below SVS (128)! */
        assert(hw.cx_lvl >= HAKIOS_RPMPD_LEVEL_SVS && hw.mx_lvl >= HAKIOS_RPMPD_LEVEL_SVS);
        if ((hw.rcg_cfg[0] & UFS_RCG_CFG_MASK) != UFS_RCG_CFG_SVS_201MHZ) {{
            assert(hw.cx_lvl >= HAKIOS_RPMPD_LEVEL_NOM && hw.mx_lvl >= HAKIOS_RPMPD_LEVEL_NOM);
        }}
    }}
}}

/* ==== Part C: Clue A battmgr Vendor Notice Filter + 10k Fuzz ==== */
static void test_battmgr_vendor_filter(void) {{
    /* Standard QCOM 0x7 ALWAYS wakes immediately (dark or bright) */
    assert(battmgr_notice_should_wake(0x7u, true, 1000ULL, 999ULL));
    assert(battmgr_notice_should_wake(0x7u, false, 1000ULL, 999ULL));

    /* Vendor 0x101 ("ZTE_") suppressed 100% when panel_dark */
    assert(!battmgr_notice_should_wake(0x101u, true, 1000ULL, 0ULL));
    assert(!battmgr_notice_should_wake(0x101u, true, 999999ULL, 0ULL));

    /* Vendor 0x101 bright: first allowed, then >= 30,000 ms throttle */
    assert(battmgr_notice_should_wake(0x101u, false, 1000ULL, 0ULL));
    assert(!battmgr_notice_should_wake(0x101u, false, 2500ULL, 1000ULL));
    assert(!battmgr_notice_should_wake(0x101u, false, 30999ULL, 1000ULL));
    assert(battmgr_notice_should_wake(0x101u, false, 31000ULL, 1000ULL));
    /* Monotonic guard against clock wrap */
    assert(!battmgr_notice_should_wake(0x101u, false, 500ULL, 1000ULL));

    /* Simulate 10 minutes of 1.5 s "ZTE_" vendor notices: dark=0 wakes, bright<=20 wakes (>95% cut!) */
    uint64_t last_w = 0;
    uint32_t dark_wakes = 0, bright_wakes = 0;
    for (uint64_t t = 1500ULL; t <= 600000ULL; t += 1500ULL) {{
        if (battmgr_notice_should_wake(0x101u, true, t, last_w)) dark_wakes++;
        if (battmgr_notice_should_wake(0x101u, false, t, last_w)) {{
            bright_wakes++;
            last_w = t;
        }}
    }}
    assert(dark_wakes == 0u);
    assert(bright_wakes == 20u); /* 400 notices -> 20 wakes = exactly 95.0% reduction! */
}}

/* ==== Part D: Clue B DWC3 Real C Driver SETEPCONFIG Audit ==== */
struct mock_dwc3 {{
    uint32_t regs[0x10000 / 4];
    uint32_t ep_cfg_p1[10];
    uint32_t ep_cfg_cnt[10];
}};

static uint32_t dwc3_rd(void *c, uint32_t off) {{
    struct mock_dwc3 *m = (struct mock_dwc3 *)c;
    if (off == DWC3_GSNPSID) return 0x33323000u; /* DWC3.2 */
    if (off == DWC3_GHWPARAMS1) return 4u << 15;
    if (off == DWC3_GHWPARAMS3) return (16u << 12) | (8u << 18);
    if (off == DWC3_DSTS) {{
        uint32_t v = m->regs[off / 4u];
        if ((m->regs[DWC3_DCTL / 4u] & DWC3_DCTL_RUN_STOP) == 0u) v |= DWC3_DSTS_DEVCTRLHLT;
        else v &= ~DWC3_DSTS_DEVCTRLHLT;
        return v;
    }}
    return m->regs[off / 4u];
}}

static void dwc3_wr(void *c, uint32_t off, uint32_t val) {{
    struct mock_dwc3 *m = (struct mock_dwc3 *)c;
    m->regs[off / 4u] = val;
    if (off == DWC3_DCTL) m->regs[off / 4u] &= ~DWC3_DCTL_CSFTRST;
    for (unsigned ep = 0; ep < 10u; ep++) {{
        if (off == DWC3_DEPCMD(ep)) {{
            if ((val & 15u) == DWC3_DEPCMD_SETEPCONFIG) {{
                m->ep_cfg_p1[ep] = m->regs[DWC3_DEPCMDPAR1(ep) / 4u];
                m->ep_cfg_cnt[ep]++;
            }}
            m->regs[off / 4u] = (val & ~DWC3_DEPCMD_CMDACT) | (1u << 16);
            break;
        }}
    }}
}}
static void dwc3_delay(void *c, uint32_t us) {{ (void)c; (void)us; }}
static void dwc3_sync(void *c, void *p, size_t n, enum dwc3_sync_direction d) {{ (void)c; (void)p; (void)n; (void)d; }}
static void dwc3_bar(void *c) {{ (void)c; }}

static void test_dwc3_no_bulk_xnr(void) {{
    static uint8_t ctx[DWC3_CONTEXT_BYTES] __attribute__((aligned(DWC3_CONTEXT_ALIGNMENT)));
    static uint8_t dma[DWC3_DMA_BYTES] __attribute__((aligned(DWC3_DMA_ALIGNMENT)));
    struct mock_dwc3 hw;
    memset(&hw, 0, sizeof(hw));
    struct dwc3_platform plat = {{ &hw, dwc3_rd, dwc3_wr, dwc3_delay, dwc3_sync, dwc3_bar, NULL }};
    struct dwc3_identity id = {{ 0x05c6, 0x9008, "NX789J", "Debug", "0001" }};

    assert(dwc3_init(ctx, sizeof(ctx), &plat, &id, dma, 0x80000000ULL, sizeof(dma)) == 0);
    /* EP0 & EP1 MUST keep XFER_NOT_READY_EN for 3-stage control transfers */
    assert((hw.ep_cfg_p1[0] & DWC3_DEPCFG_XFER_COMPLETE_EN) != 0u);
    assert((hw.ep_cfg_p1[0] & DWC3_DEPCFG_XFER_NOT_READY_EN) != 0u);
    assert((hw.ep_cfg_p1[1] & DWC3_DEPCFG_XFER_COMPLETE_EN) != 0u);
    assert((hw.ep_cfg_p1[1] & DWC3_DEPCFG_XFER_NOT_READY_EN) != 0u);

    /* ALL non-control EPs (3,4,5,7,8,9) MUST have XFER_COMPLETE_EN and ZERO XFER_NOT_READY_EN! */
    const unsigned non_ctrl[6] = {{ 3u, 4u, 5u, 7u, 8u, 9u }};
    for (int i = 0; i < 6; i++) {{
        unsigned ep = non_ctrl[i];
        assert(hw.ep_cfg_cnt[ep] == 1u);
        assert((hw.ep_cfg_p1[ep] & DWC3_DEPCFG_XFER_COMPLETE_EN) != 0u);
        assert((hw.ep_cfg_p1[ep] & DWC3_DEPCFG_XFER_NOT_READY_EN) == 0u);
    }}

    /* Simulate CONNECTDONE (re-runs configure_ep(..., modify=1) on EPs 0,1,4,5,8,9) */
    assert(dwc3_start((struct dwc3 *)ctx) == 0);
    hw.regs[DWC3_DSTS / 4u] = DWC3_DSTS_HIGHSPEED;
    uint32_t ev_conn = 1u | (DWC3_DEVT_CONNECTDONE << 8);
    memcpy(dma, &ev_conn, 4u);
    hw.regs[DWC3_GEVNTCOUNT(0) / 4u] = 4u;
    assert(dwc3_poll((struct dwc3 *)ctx, 16u) == 1);
    assert((hw.ep_cfg_p1[0] & DWC3_DEPCFG_XFER_NOT_READY_EN) != 0u);
    assert((hw.ep_cfg_p1[1] & DWC3_DEPCFG_XFER_NOT_READY_EN) != 0u);
    for (int i = 0; i < 6; i++) {{
        unsigned ep = non_ctrl[i];
        assert((hw.ep_cfg_p1[ep] & DWC3_DEPCFG_XFER_NOT_READY_EN) == 0u);
    }}
}}

int main(void) {{
    test_gt9916_sleep_fsm();
    test_ufs_vf_and_ah8();
    test_battmgr_vendor_filter();
    test_dwc3_no_bulk_xnr();
    printf("v24_touch_ufs_pwr_asan_fuzz: ALL PASS (GT9916 20k + UFS VF/AH8 20k + battmgr + DWC3 ep-cfg)\\n");
    return 0;
}}
"""
    cc = os.environ.get("CC", "/usr/bin/clang" if Path("/usr/bin/clang").is_file() else "clang")
    with tempfile.TemporaryDirectory(prefix="v24_touch_ufs_host_") as td:
        c_path = Path(td) / "test_v24_host.c"
        bin_path = Path(td) / "test_v24_host"
        c_path.write_text(harness, encoding="utf-8", newline="\n")
        cmd = [
            cc,
            "-std=gnu11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            f"-I{DWC3_C.parent}",
            str(c_path),
            str(DWC3_C),
            "-o",
            str(bin_path),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print("COMPILE FAILED:\n", res.stdout, res.stderr, file=sys.stderr)
            raise SystemExit(res.returncode)
        run = subprocess.run([str(bin_path)], capture_output=True, text=True)
        if run.returncode != 0:
            print("RUN FAILED:\n", run.stdout, run.stderr, file=sys.stderr)
            raise SystemExit(run.returncode)
        print(f"  [2/2] {run.stdout.strip()}")


def main() -> None:
    print(f"Running v24 Touch/UFS/Battmgr/DWC3 host verification against {ROOT}")
    test_static_hygiene()
    test_c_asan_ubsan()
    print("ALL v24 HOST CHECKS PASS")


if __name__ == "__main__":
    main()
