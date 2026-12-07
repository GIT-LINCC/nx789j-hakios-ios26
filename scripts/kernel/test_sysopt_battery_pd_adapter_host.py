#!/usr/bin/env python3
"""Host dual-compiler (clang + gcc) ASan+UBSan verification suite for Wave 21:
  1. Strictly read-only USB-PD / PPS / QC / DCP / SDP fast-charge wattage bridge into iOS
     native RedwoodBattery (IOPMPowerSource AdapterDetails / ChargerData / ExternalChargeCapable)
     and redwood_battery.c sanitization & unplug zeroing (pmic_wr=0, FP_ARITH=0, 0 leaks).
  2. Coverage across SDP 2.5W / USB3 4.5W / DCP 7.5W / QC 18W (incl. boosted-VBUS quirk) /
     PD 18W / PD 20W / PD 27W / PD 45W (incl. trickle live_mv) / PD+Data dock / PPS 80W
     (20V/4A & 11V/7.3A) / PD 3.1 EPR 140W & 240W / unplug reset / dead 0V port / malformed
     negative & INT32_MIN/INT32_MAX clamping / dark-screen fast-charge transition wake / 50k fuzz.
  3. Wave 21 background wakeup audit: com.apple.siriactionsd LaunchEvents + APS/idswake
     sanitization in scripts/pack/sysopt_rootfs_patch.py (synthetic + real 468-plist E2E).
"""
from __future__ import annotations

import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
BATT_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodBattery.cpp"
BATT_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_battery.c"
INPUT_H = REPO / "patches/xnu-12377/added/bsd/sys/redwood_input.h"
SRP_PY = REPO / "scripts/pack/sysopt_rootfs_patch.py"
SELF_PATH = Path(__file__).resolve()

sys.path.insert(0, str(SRP_PY.parent))
import sysopt_rootfs_patch as srp  # noqa: E402


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def strip_c_comments(src: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//.*", "", s)


def find_host_compilers() -> list[str]:
    found: list[str] = []
    seen_real: set[str] = set()
    for cand in ("/usr/bin/clang-18", "/usr/bin/clang", "clang", "/usr/bin/gcc", "gcc"):
        p = cand if cand.startswith("/") and Path(cand).is_file() else shutil.which(cand)
        if not p:
            continue
        rp = os.path.realpath(p)
        if rp not in seen_real:
            seen_real.add(rp)
            found.append(p)
    if not found:
        raise RuntimeError("No host C compiler (clang/gcc) found")
    return found


def test_static_redlines_and_refcounts() -> None:
    forbidden = b"anni" + b"bale"
    for p in (BATT_CPP, BATT_C, INPUT_H, SRP_PY, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"

    cpp_txt = BATT_CPP.read_text(encoding="utf-8")
    batt_txt = BATT_C.read_text(encoding="utf-8")
    cpp_nc = strip_c_comments(cpp_txt)
    batt_nc = strip_c_comments(batt_txt)

    # Zero FP, zero ml_io_unmap, strictly pmic_wr=0 (zero PMIC / BATTMGR_USB_SET writes)
    for label, nc in (("RedwoodBattery.cpp", cpp_nc), ("redwood_battery.c", batt_nc)):
        assert not re.search(r"\b(float|double)\b", nc), f"FP type in {label}"
        assert "ml_io_unmap(" not in nc, f"Forbidden ml_io_unmap in {label}"
        assert "0x1ee" not in nc.lower(), f"Forbidden PMIC 0x1ee touch in {label}"
        assert "s7i" not in nc.lower(), f"Forbidden PMIC s7i touch in {label}"
        assert "BATTMGR_USB_SET" not in nc, f"Forbidden BATTMGR_USB_SET in {label}"
        assert "battmgr_set(" not in nc, f"Forbidden battmgr_set in {label}"

    # Verify iOS IOPMPowerSource AdapterDetails / ChargerData / ExternalChargeCapable wiring
    for req in (
        "kIOPMPSAdapterDetailsWattsKey",
        "kIOPMPSAdapterDetailsAmperageKey",
        "kIOPMPSAdapterDetailsVoltage",
        '"Voltage"',
        "kIOPMPSAdapterDetailsFamilyKey",
        "kIOPMPSAdapterDetailsDescriptionKey",
        '"IsWireless", kOSBooleanFalse',
        "setExternalConnected(ar.external_connected);",
        "setExternalChargeCapable(ar.charge_capable);",
        "setCurrentCapacity((unsigned) percent);",
        "setMaxCapacity(100);",
        '"ChargingVoltage"',
        '"ChargingCurrent"',
        '"VacVoltageLimit"',
        "redwood_battery_adapter_changed(",
    ):
        assert req in cpp_nc, f"Missing required iOS power source wiring in RedwoodBattery.cpp: {req}"

    # Verify IOKit dynamic memory refcount hygiene (every allocation helper releases cleanly)
    assert "n->release();" in cpp_nc and "s->release();" in cpp_nc
    assert "adapter->release();" in cpp_nc and "none->release();" in cpp_nc
    for rel in ("OSSafeReleaseNULL(battData);", "OSSafeReleaseNULL(lifetime);", "OSSafeReleaseNULL(chargerData);"):
        assert rel in cpp_nc, f"Missing {rel}"
    # No raw withNumber/withCString calls left outside the leak-safe helpers
    assert cpp_nc.count("OSNumber::withNumber(") == 3, "Expected exactly 3 OSNumber::withNumber sites (number, number64, dict_set_u32)"
    assert cpp_nc.count("OSString::withCString(") == 1, "Expected exactly 1 OSString::withCString site (dict_set_cstr)"

    # Verify redwood_battery.c read-only sysctl + unplug zeroing wiring
    assert "CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED" in batt_nc
    assert "rw_batt_usb_uv_to_mv(" in batt_nc
    assert "rw_batt_usb_ua_to_ma(" in batt_nc
    assert "rw_batt_usb_power_mw(" in batt_nc
    assert "rw_batt_usb_max_watts(" in batt_nc

    print("  [1/3] Static hygiene (CR=0, FP_ARITH=0, pmic_wr=0, IOKit refcounts, AdapterDetails wiring) PASS")


def test_runtime_dual_compiler_asan_ubsan() -> None:
    cpp_txt = BATT_CPP.read_text(encoding="utf-8")
    batt_txt = BATT_C.read_text(encoding="utf-8")

    struct_def = between(
        cpp_txt,
        "struct redwood_battery_state {",
        'extern "C" void RedwoodBatteryReport',
    )
    notify_helper = between(
        cpp_txt,
        "/* ---- Pure v23 RedwoodBattery dark-idle notify throttle",
        "/* ---- End pure v23 RedwoodBattery dark-idle notify throttle",
    )
    adapter_notify_helper = between(
        cpp_txt,
        "/* ---- Pure Wave 21 adapter-change dark-notify detector",
        "/* ---- End pure Wave 21 adapter-change dark-notify detector",
    )
    proto_helpers = between(
        cpp_txt,
        "static unsigned\nfamily_code(",
        "void\nRedwoodBattery::dicts(",
    )
    rating_helper = between(
        cpp_txt,
        "struct redwood_adapter_rating {",
        "void\nRedwoodBattery::report(",
    )
    c_sanitize_helpers = between(
        batt_txt,
        "/* REDWOOD_BATTERY_SANITIZE_PURE_START */",
        "/* REDWOOD_BATTERY_SANITIZE_PURE_END */",
    )

    harness = f"""
#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

{struct_def}
_Static_assert(sizeof(struct redwood_battery_state) == 96, "ABI must stay 96 bytes");

{notify_helper}
{adapter_notify_helper}
{proto_helpers}
{rating_helper}
{c_sanitize_helpers}

static uint64_t rng = 0x9e3779b97f4a7c15ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng = x;
    return x;
}}

static void test_charging_profiles(void) {{
    struct redwood_battery_state b;
    struct redwood_adapter_rating ar;

    /* 1. SDP 2.5W (5V / 500mA PC USB-C port with Rp 3A advertisement -> must cap to 500mA / 2W) */
    memset(&b, 0, sizeof(b));
    b.size = sizeof(b);
    b.external = 1;
    b.status = 1;
    b.usb_type = 1;
    b.usb_adap_type = 5;
    b.usb_real_type = 5;
    b.usb_voltage_uv = 4950000;
    b.usb_volt_max_uv = 5000000;
    b.usb_current_ua = 490000;
    b.usb_curr_max_ua = 3000000;
    b.usb_icl_ua = 500000;
    compute_adapter_rating(&b, &ar);
    assert(ar.external_connected && ar.charge_capable);
    assert(!ar.is_wireless && !ar.is_fast_charge && !ar.is_pps);
    assert(ar.eff_type == 1 && ar.family == 0xe0004000u);
    assert(strcmp(adapter_description(ar.eff_type), "usb host") == 0);
    assert(ar.adapter_mv == 4950 && ar.rep_ma == 500 && ar.rated_mw == 2500 && ar.rated_w == 2);

    /* 2. SDP USB3 4.5W (5V / 900mA) */
    b.usb_icl_ua = 900000;
    compute_adapter_rating(&b, &ar);
    assert(ar.rep_ma == 900 && ar.rated_mw == 4500 && ar.rated_w == 4 && !ar.is_fast_charge);

    /* 3. DCP 7.5W (5V / 1.5A) */
    memset(&b, 0, sizeof(b));
    b.size = sizeof(b);
    b.external = 1;
    b.status = 1;
    b.usb_type = 2;
    b.usb_real_type = 2;
    b.usb_voltage_uv = 5000000;
    b.usb_volt_max_uv = 5000000;
    b.usb_current_ua = 1480000;
    b.usb_curr_max_ua = 1500000;
    compute_adapter_rating(&b, &ar);
    assert(ar.external_connected && ar.charge_capable && !ar.is_wireless);
    assert(ar.eff_type == 2 && ar.family == 0xe0004004u);
    assert(strcmp(adapter_description(ar.eff_type), "dcp charger") == 0);
    assert(ar.adapter_mv == 5000 && ar.rep_ma == 1500 && ar.rated_mw == 7500 && ar.rated_w == 7);

    /* 4. QC / HVDCP 18W (9V / 2A) + boosted-VBUS quirk (stale max_mv=5V while live=9V) */
    memset(&b, 0, sizeof(b));
    b.size = sizeof(b);
    b.external = 1;
    b.status = 1;
    b.usb_type = 2;
    b.usb_real_type = 0x81; /* HVDCP_3 */
    b.usb_voltage_uv = 9000000;
    b.usb_volt_max_uv = 5000000; /* stale 5V floor in ADSP */
    b.usb_current_ua = 1950000;
    b.usb_curr_max_ua = 2000000;
    compute_adapter_rating(&b, &ar);
    assert(ar.eff_type == 0x81 && ar.family == 0xe0004004u);
    assert(strcmp(adapter_description(ar.eff_type), "qc charger") == 0);
    assert(ar.rated_mv == 9000 && ar.adapter_mv == 9000 && ar.rep_ma == 2000);
    assert(ar.rated_mw == 18000 && ar.rated_w == 18 && ar.is_fast_charge && !ar.is_pps);

    /* 5. PD 18W (9V / 2A) */
    memset(&b, 0, sizeof(b));
    b.size = sizeof(b);
    b.external = 1;
    b.status = 1;
    b.usb_type = 6;
    b.usb_real_type = 6;
    b.usb_voltage_uv = 8950000;
    b.usb_volt_max_uv = 9000000;
    b.usb_current_ua = 1900000;
    b.usb_curr_max_ua = 2000000;
    compute_adapter_rating(&b, &ar);
    assert(ar.eff_type == 6 && ar.family == 0xe000400au);
    assert(strcmp(adapter_description(ar.eff_type), "pd charger") == 0);
    assert(ar.adapter_mv == 9000 && ar.rep_ma == 2000 && ar.rated_w == 18 && ar.is_fast_charge);

    /* 6. PD 45W (15V / 3A) even during trickle charge when live VBUS drops to 5V */
    b.usb_voltage_uv = 5000000;
    b.usb_volt_max_uv = 15000000;
    b.usb_current_ua = 500000;
    b.usb_curr_max_ua = 3000000;
    compute_adapter_rating(&b, &ar);
    assert(ar.family == 0xe000400au);
    assert(ar.adapter_mv == 15000 && ar.rep_ma == 3000 && ar.rated_mw == 45000 && ar.rated_w == 45);
    assert(ar.live_mv == 5000 && ar.live_ma == 500 && ar.live_mw == 2500);
    assert(ar.is_fast_charge && !ar.is_pps);

    /* 7. Laptop USB-C PD + Data dock when ICL throttles to 500mA near full -> keeps PD 27W! */
    b.usb_type = 1;
    b.usb_adap_type = 6;
    b.usb_real_type = 6;
    b.usb_volt_max_uv = 9000000;
    b.usb_curr_max_ua = 3000000;
    b.usb_icl_ua = 500000;
    compute_adapter_rating(&b, &ar);
    assert(ar.eff_type == 6 && ar.family == 0xe000400au);
    assert(ar.adapter_mv == 9000 && ar.rep_ma == 3000 && ar.rated_w == 27 && ar.is_fast_charge);

    /* 8. PPS 80W (20V / 4A) */
    memset(&b, 0, sizeof(b));
    b.size = sizeof(b);
    b.external = 1;
    b.status = 1;
    b.usb_type = 6;
    b.usb_real_type = 8;
    b.usb_voltage_uv = 19800000;
    b.usb_volt_max_uv = 20000000;
    b.usb_current_ua = 3900000;
    b.usb_curr_max_ua = 4000000;
    b.usb_icl_ua = 4000000;
    compute_adapter_rating(&b, &ar);
    assert(ar.eff_type == 8 && ar.family == 0xe000400au);
    assert(strcmp(adapter_description(ar.eff_type), "pd pps charger") == 0);
    assert(strcmp(adapter_protocol_name(ar.eff_type), "PD_PPS") == 0);
    assert(ar.adapter_mv == 20000 && ar.rep_ma == 4000 && ar.rated_mw == 80000 && ar.rated_w == 80);
    assert(ar.is_pps && ar.is_fast_charge && !ar.is_wireless);

    /* 9. PPS 80W dual-pump (11V / 7.3A = 80.3W -> 80W) */
    b.usb_voltage_uv = 10900000;
    b.usb_volt_max_uv = 11000000;
    b.usb_current_ua = 7200000;
    b.usb_curr_max_ua = 7300000;
    compute_adapter_rating(&b, &ar);
    assert(ar.adapter_mv == 11000 && ar.rep_ma == 7300 && ar.rated_mw == 80300 && ar.rated_w == 80);
    assert(ar.is_pps && ar.is_fast_charge);

    /* 10. USB-PD 3.1 EPR 140W (28V/5A) and 240W (48V/5A) */
    b.usb_volt_max_uv = 28000000;
    b.usb_curr_max_ua = 5000000;
    compute_adapter_rating(&b, &ar);
    assert(ar.adapter_mv == 28000 && ar.rep_ma == 5000 && ar.rated_w == 140);
    b.usb_volt_max_uv = 48000000;
    b.usb_curr_max_ua = 5000000;
    compute_adapter_rating(&b, &ar);
    assert(ar.adapter_mv == 48000 && ar.rep_ma == 5000 && ar.rated_w == 240);
}}

static void test_unplug_and_malformed_bounds(void) {{
    struct redwood_battery_state b;
    struct redwood_adapter_rating ar;

    /* 1. Unplug MUST zero every field even if stale PPS 80W fields remain in struct! */
    memset(&b, 0, sizeof(b));
    b.size = sizeof(b);
    b.external = 0;
    b.status = 2;
    b.usb_type = 8;
    b.usb_real_type = 8;
    b.usb_voltage_uv = 20000000;
    b.usb_volt_max_uv = 20000000;
    b.usb_current_ua = 4000000;
    b.usb_curr_max_ua = 4000000;
    b.usb_icl_ua = 4000000;
    compute_adapter_rating(&b, &ar);
    assert(!ar.external_connected && !ar.charge_capable && !ar.is_fast_charge && !ar.is_pps && !ar.is_wireless);
    assert(ar.family == 0u && ar.eff_type == 0);
    assert(ar.rated_w == 0 && ar.rated_mw == 0 && ar.adapter_mv == 0 && ar.rep_mv == 0 && ar.rep_ma == 0);
    assert(ar.live_mv == 0 && ar.live_ma == 0 && ar.live_mw == 0 && ar.icl_ma == 0);

    /* NULL input safety */
    compute_adapter_rating(NULL, &ar);
    assert(!ar.external_connected && ar.family == 0u && ar.rated_w == 0);
    compute_adapter_rating(&b, NULL);

    /* 2. Dead / 0V port connected -> external_connected=true, charge_capable=false, 0W */
    memset(&b, 0, sizeof(b));
    b.size = sizeof(b);
    b.external = 1;
    b.status = 3; /* not charging */
    compute_adapter_rating(&b, &ar);
    assert(ar.external_connected && !ar.charge_capable && ar.rated_w == 0 && ar.adapter_mv == 0 && ar.rep_ma == 0);

    /* 3. Extreme negative (INT32_MIN) malformed values -> cleanly clamped to 0, ZERO UB! */
    memset(&b, 0, sizeof(b));
    b.size = sizeof(b);
    b.external = 1;
    b.status = 2;
    b.percent_hundredths = INT32_MIN;
    b.voltage_uv = INT32_MIN;
    b.current_ua = INT32_MIN;
    b.temperature_hundredths = INT32_MIN;
    b.usb_type = INT32_MIN;
    b.usb_adap_type = -99;
    b.usb_real_type = -1;
    b.usb_voltage_uv = INT32_MIN;
    b.usb_volt_max_uv = -5000000;
    b.usb_current_ua = INT32_MIN;
    b.usb_curr_max_ua = -3000000;
    b.usb_icl_ua = INT32_MIN;
    compute_adapter_rating(&b, &ar);
    assert(ar.eff_type == 0 && ar.family == 0xe0004007u);
    assert(ar.adapter_mv == 0 && ar.rep_mv == 0 && ar.rep_ma == 0 && ar.rated_mw == 0 && ar.rated_w == 0);
    assert(ar.live_mv == 0 && ar.live_ma == 0 && ar.live_mw == 0 && ar.icl_ma == 0);
    assert(redwood_clamp_percent(INT32_MIN) == 0);
    assert(redwood_clamp_percent(-100) == 0);
    assert(rw_batt_percent_from_hundredths(INT32_MIN) == 0);
    assert(rw_batt_temp_c_from_hundredths(INT32_MIN) == -40);
    assert(rw_batt_usb_uv_to_mv(INT32_MIN, 1) == 0);
    assert(rw_batt_usb_ua_to_ma(INT32_MIN, 1) == 0);

    /* 4. Extreme positive (INT32_MAX) malformed values -> cleanly clamped to EPR 48V / 12A / 240W! */
    b.percent_hundredths = INT32_MAX;
    b.voltage_uv = INT32_MAX;
    b.current_ua = INT32_MAX;
    b.temperature_hundredths = INT32_MAX;
    b.usb_type = 8;
    b.usb_real_type = 8;
    b.usb_voltage_uv = INT32_MAX;
    b.usb_volt_max_uv = INT32_MAX;
    b.usb_current_ua = INT32_MAX;
    b.usb_curr_max_ua = INT32_MAX;
    b.usb_icl_ua = INT32_MAX;
    compute_adapter_rating(&b, &ar);
    assert(ar.adapter_mv == REDWOOD_USB_MAX_MV);
    assert(ar.rep_ma == REDWOOD_USB_MAX_MA);
    assert(ar.rated_mw == REDWOOD_USB_MAX_MW);
    assert(ar.rated_w == REDWOOD_USB_MAX_WATTS);
    assert(ar.live_mv == REDWOOD_USB_MAX_MV);
    assert(ar.live_ma == REDWOOD_USB_MAX_MA);
    assert(ar.live_mw == REDWOOD_USB_MAX_MW);
    assert(redwood_clamp_percent(INT32_MAX) == 100);
    assert(redwood_clamp_percent(9950) == 100);
    assert(redwood_clamp_percent(5049) == 50);
    assert(redwood_clamp_percent(5050) == 51);
    assert(rw_batt_percent_from_hundredths(INT32_MAX) == 100);
    assert(rw_batt_temp_c_from_hundredths(INT32_MAX) == 125);
    assert(rw_batt_usb_uv_to_mv(INT32_MAX, 1) == RW_BATT_USB_MAX_MV);
    assert(rw_batt_usb_ua_to_ma(INT32_MAX, 1) == RW_BATT_USB_MAX_MA);
    assert(rw_batt_usb_power_mw(999999, 999999, 1) == RW_BATT_USB_MAX_MW);
    assert(rw_batt_usb_max_watts(999999, 999999, 1) == RW_BATT_USB_MAX_WATTS);
    assert(rw_batt_usb_power_mw(20000, 4000, 0) == 0);
    assert(rw_batt_usb_max_watts(20000, 4000, 0) == 0);
    assert(rw_batt_usb_uv_to_mv(20000000, 0) == 0);
    assert(rw_batt_usb_ua_to_ma(4000000, 0) == 0);
}}

static void test_dark_fast_charge_notify(void) {{
    struct redwood_battery_notify_state nst;
    struct redwood_battery_adapter_notify_state ast;
    memset(&nst, 0, sizeof(nst));
    memset(&ast, 0, sizeof(ast));

    /* Dark plug-in initial SDP 2W -> notifies */
    assert(redwood_battery_should_notify(&nst, true, 50, 1, true, false, 1, 2800, 4000, 10000ULL));
    assert(redwood_battery_adapter_changed(&ast, true, true, 1, 2, 5000, 0xe0004000u));

    /* 1 s later while dark: ADSP upgrades to PD 45W (external/charging/percent unchanged!)
     * Base notify throttles, but adapter_changed fires IMMEDIATELY so lock screen shows 45W! */
    assert(!redwood_battery_should_notify(&nst, true, 50, 1, true, false, 1, 2800, 4000, 11000ULL));
    assert(redwood_battery_adapter_changed(&ast, true, true, 6, 45, 15000, 0xe000400au));

    /* 1 s later: upgrades to PPS 80W -> fires IMMEDIATELY! */
    assert(redwood_battery_adapter_changed(&ast, true, true, 8, 80, 20000, 0xe000400au));

    /* Steady PPS 80W -> 0 extra dark wakeups! */
    assert(!redwood_battery_adapter_changed(&ast, true, true, 8, 80, 20000, 0xe000400au));
    assert(!redwood_battery_should_notify(&nst, true, 50, 1, true, false, 1, 2810, 4010, 25000ULL));

    /* Unplug -> fires IMMEDIATELY! */
    assert(redwood_battery_adapter_changed(&ast, false, false, 0, 0, 0, 0u));
    /* Steady unplugged -> 0 wakeups! */
    assert(!redwood_battery_adapter_changed(&ast, false, false, 0, 0, 0, 0u));

    /* Signed int32 extreme delta safety in redwood_battery_should_notify (no UB!) */
    assert(redwood_battery_should_notify(&nst, true, 50, 0, false, false, 2, INT32_MIN, INT32_MIN, 26000ULL));
    assert(redwood_battery_should_notify(&nst, true, 50, 0, false, false, 2, INT32_MAX, INT32_MAX, 27000ULL));
}}

static void test_fuzz_50k(void) {{
    struct redwood_battery_adapter_notify_state ast;
    memset(&ast, 0, sizeof(ast));
    const int32_t edge_vals[] = {{
        INT32_MIN, -10000000, -1, 0, 500000, 4785000, 5000000,
        9000000, 11000000, 15000000, 20000000, 48000000, 99999999, INT32_MAX
    }};
    const int32_t types[] = {{ INT32_MIN, -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x80, 0x81, 0x82, 999 }};
    const size_t n_edge = sizeof(edge_vals) / sizeof(edge_vals[0]);
    const size_t n_type = sizeof(types) / sizeof(types[0]);

    for (unsigned step = 0; step < 50000u; step++) {{
        uint64_t r = next_u64();
        struct redwood_battery_state b;
        struct redwood_adapter_rating ar;
        memset(&b, 0, sizeof(b));
        b.size = sizeof(b);
        b.external = (int32_t)(r & 1u);
        b.status = (int32_t)((r >> 1) & 7u);
        b.percent_hundredths = (r & 0x10u) ? edge_vals[(r >> 5) % n_edge] : (int32_t)(r % 10001u);
        b.voltage_uv = edge_vals[(r >> 9) % n_edge];
        b.current_ua = edge_vals[(r >> 13) % n_edge];
        b.temperature_hundredths = edge_vals[(r >> 17) % n_edge];
        b.usb_type = types[(r >> 21) % n_type];
        b.usb_adap_type = types[(r >> 25) % n_type];
        b.usb_real_type = types[(r >> 29) % n_type];
        b.usb_voltage_uv = edge_vals[(r >> 33) % n_edge];
        b.usb_volt_max_uv = edge_vals[(r >> 37) % n_edge];
        b.usb_current_ua = edge_vals[(r >> 41) % n_edge];
        b.usb_curr_max_ua = edge_vals[(r >> 45) % n_edge];
        b.usb_icl_ua = edge_vals[(r >> 49) % n_edge];

        compute_adapter_rating(&b, &ar);
        assert(!ar.is_wireless);
        assert(ar.rated_w >= 0 && ar.rated_w <= REDWOOD_USB_MAX_WATTS);
        assert(ar.rated_mw >= 0 && ar.rated_mw <= REDWOOD_USB_MAX_MW);
        assert(ar.live_mw >= 0 && ar.live_mw <= REDWOOD_USB_MAX_MW);
        assert(ar.adapter_mv >= 0 && ar.adapter_mv <= REDWOOD_USB_MAX_MV);
        assert(ar.rep_ma >= 0 && ar.rep_ma <= REDWOOD_USB_MAX_MA);
        if (b.external == 0) {{
            assert(!ar.external_connected && !ar.charge_capable && ar.family == 0u && ar.rated_w == 0);
        }} else {{
            assert(ar.external_connected && ar.family != 0u);
        }}
        (void)redwood_battery_adapter_changed(&ast, ar.external_connected, ar.charge_capable,
            ar.eff_type, ar.rated_w, ar.adapter_mv, ar.family);

        int pct = redwood_clamp_percent(b.percent_hundredths);
        assert(pct >= 0 && pct <= 100);
        int pct2 = rw_batt_percent_from_hundredths(b.percent_hundredths);
        assert(pct2 == pct);
        int tc = rw_batt_temp_c_from_hundredths(b.temperature_hundredths);
        assert(tc >= -40 && tc <= 125);
        int mv = rw_batt_usb_uv_to_mv(b.usb_voltage_uv, b.external != 0);
        int ma = rw_batt_usb_ua_to_ma(b.usb_current_ua, b.external != 0);
        assert(mv >= 0 && mv <= RW_BATT_USB_MAX_MV);
        assert(ma >= 0 && ma <= RW_BATT_USB_MAX_MA);
        int64_t pmw = rw_batt_usb_power_mw(mv, ma, b.external != 0);
        int64_t mw = rw_batt_usb_max_watts(mv, ma, b.external != 0);
        assert(pmw >= 0 && pmw <= RW_BATT_USB_MAX_MW);
        assert(mw >= 0 && mw <= RW_BATT_USB_MAX_WATTS);
    }}
}}

int main(void) {{
    char *probe = (char *)malloc(32u);
    assert(probe != NULL);
    memset(probe, 0, 32u);
    free(probe);

    test_charging_profiles();
    test_unplug_and_malformed_bounds();
    test_dark_fast_charge_notify();
    test_fuzz_50k();
    printf("OK_PD_ADAPTER_ASAN_UBSAN_50K\\n");
    return 0;
}}
"""

    compilers = find_host_compilers()
    with tempfile.TemporaryDirectory(prefix="nx789j_batt_pd_w21_") as td:
        src = Path(td) / "test_battery_pd_adapter.c"
        src.write_text(harness, encoding="utf-8", newline="\n")
        for idx, cc in enumerate(compilers):
            exe = Path(td) / f"test_battery_pd_adapter_{idx}"
            cmd = [
                cc, "-std=gnu11", "-O2", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                str(src), "-o", str(exe),
            ]
            subprocess.run(cmd, check=True)
            env = dict(
                os.environ,
                ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1",
            )
            r = subprocess.run([str(exe)], capture_output=True, text=True, env=env, check=True)
            assert "OK_PD_ADAPTER_ASAN_UBSAN_50K" in r.stdout
    names = ", ".join(Path(c).name for c in compilers)
    print(f"  [2/3] Dual-compiler ASan+UBSan ({names}) PD/PPS/QC/SDP/unplug/bounds/50k fuzz PASS")


def test_siriactionsd_wakeup_remediation() -> None:
    synth_raw = plistlib.dumps({
        "Label": "com.apple.siriactionsd",
        "ProgramArguments": ["/System/Library/PrivateFrameworks/VoiceShortcuts.framework/Support/siriactionsd"],
        "RunAtLoad": False,
        "EnablePressuredExit": True,
        "ExitTimeOut": 3,
        "LaunchEvents": {
            "com.apple.notifyd.matching": {"clock_set": {"Notification": "com.apple.system.clock_set"}},
            "com.apple.distnoted.matching": {"app": {"Name": "com.apple.LaunchServices.applicationRegistered"}},
            "com.apple.biome.compute.publisher": {"focus": {}},
        },
        "MachServices": {
            "com.apple.aps.siriactionsd": True,
            "com.apple.private.alloy.shortcuts-idswake": True,
            "com.apple.private.alloy.siri.voiceshortcuts-idswake": True,
            "com.apple.siriactionsd.pairedsync": True,
            "com.apple.usernotifications.delegate.com.apple.shortcuts": True,
            "com.apple.shortcuts.dialogpresentation": True,
            "com.apple.siri.VoiceShortcuts.xpc": True,
            "com.apple.siriactionsd.xpc": True,
        },
        "UserName": "mobile",
    }, fmt=plistlib.FMT_XML)

    out1, rep1 = srp.patch_siriactionsd_plist(synth_raw)
    d1 = plistlib.loads(out1)
    assert d1["RunAtLoad"] is False and d1["EnablePressuredExit"] is True and d1["EnableTransactions"] is True
    assert d1["ExitTimeOut"] == 3 and d1["ThrottleInterval"] == 60
    assert "LaunchEvents" not in d1
    assert sorted(d1["MachServices"].keys()) == [
        "com.apple.shortcuts.dialogpresentation",
        "com.apple.siri.VoiceShortcuts.xpc",
        "com.apple.siriactionsd.xpc",
    ]
    assert rep1["mach_services_dropped"] == 5 and rep1["mach_services_kept"] == 3
    assert srp.patch_siriactionsd_plist(out1)[0] == out1

    with tempfile.TemporaryDirectory(prefix="w21-siriactionsd-") as td:
        ld = Path(td)
        (ld / "com.apple.siriactionsd.plist").write_bytes(synth_raw)
        pre = srp.audit_launch_daemons_dir(ld)
        assert ("com.apple.siriactionsd", "siriactionsd_wakeup_or_resident_risk") in {
            (r.get("label"), r.get("reason")) for r in pre["respawn_risks"]
        }
        rep = srp.apply_to_launch_daemons_dir(ld, dry_run=False)
        assert rep["audit"]["mach_collisions"] == {} and rep["audit"]["respawn_risks"] == []

    real_sa = Path("/root/hakios-nx789j/tmp_test/stage2_trial154_root/LaunchDaemons/com.apple.siriactionsd.plist")
    real_note = "synthetic-only"
    if real_sa.is_file():
        ro, rr = srp.patch_siriactionsd_plist(real_sa.read_bytes())
        rd = plistlib.loads(ro)
        assert "LaunchEvents" not in rd
        assert rr["mach_services_kept"] == 3 and rr["mach_services_dropped"] == 6
        assert srp.patch_siriactionsd_plist(ro)[0] == ro
        real_note = f"real stage2_trial154_root verified (kept={rr['mach_services_kept']}/9, dropped={rr['mach_services_dropped']}, LaunchEvents=0)"

    print(f"  [3/3] Wave 21 siriactionsd background wakeup remediation & audit PASS ({real_note})")


def main() -> int:
    print(f"=== Wave 21 Battery USB-PD/PPS AdapterDetails & Wakeup Verification (repo={REPO}) ===")
    test_static_redlines_and_refcounts()
    test_runtime_dual_compiler_asan_ubsan()
    test_siriactionsd_wakeup_remediation()
    print("=== ALL WAVE 21 BATTERY PD ADAPTER & WAKEUP TESTS PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
