#!/usr/bin/env python3
"""Host ASan+LSan+UBSan unit tests for NX789J battery & ADSP battmgr telemetry fixes:
  1. Static & hardware safety invariants (CR=0, zero PMIC/charger writes, zero extra ml_io_unmap,
     zero FP types, 96 B struct redwood_battery_state ABI parity, 64-bit OSNumber signedness).
  2. Signed 64-bit OSNumber semantics for Amperage / InstantAmperage / Temperature (fixes
     32-bit truncation of -124 mA -> +4,294,967,172 mA on arm64e).
  3. Production RedwoodBattery.cpp compute_adapter_rating() across PC USB-C SDP 500 mA (~2.5 W -> 2 W),
     SDP 900 mA, PD 15W/20W/27W, PD_PPS 80W, PD+Data laptop host, and DCP 5V/3A.
  4. Production redwood_battery.c usbc_normalize_usb_temp() (USB_TEMP <= 0 -> -2730/"na", never
     0.0/"cold"), format_deci_c(), usbc_thermal_zone_name(), and batt_health_name() (BATT_HEALTH=1).
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BATT_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodBattery.cpp"
BATT_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_battery.c"
ADSP_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_adsp.c"
RPMH_H = REPO / "patches/xnu-12377/added/bsd/sys/hakios_rpmh.h"
INPUT_H = REPO / "patches/xnu-12377/added/bsd/sys/redwood_input.h"
TEST_PY = Path(__file__).resolve()


def pick_host_cc() -> str:
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc", "clang", "gcc", "cc"):
        if cand.startswith("/"):
            if Path(cand).is_file():
                return cand
            continue
        r = subprocess.run(["which", cand], capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout.strip()
    raise RuntimeError("No host C compiler found")


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def strip_comments(src: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//.*", "", s)


def test_static_safety_and_wiring() -> None:
    for p in (BATT_CPP, BATT_C, ADSP_C, RPMH_H, INPUT_H, TEST_PY):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {p}"

    cpp_txt = BATT_CPP.read_text(encoding="utf-8")
    batt_txt = BATT_C.read_text(encoding="utf-8")
    adsp_txt = ADSP_C.read_text(encoding="utf-8")
    rpmh_txt = RPMH_H.read_text(encoding="utf-8")

    cpp_nc = strip_comments(cpp_txt)
    batt_nc = strip_comments(batt_txt)
    adsp_nc = strip_comments(adsp_txt)

    # Zero FP types in battery telemetry kernel units
    for name, nc in (("RedwoodBattery.cpp", cpp_nc), ("redwood_battery.c", batt_nc)):
        assert not re.search(r"\b(float|double)\b", nc), f"Forbidden FP type in {name}"
        assert "ml_io_unmap(" not in nc, f"Forbidden ml_io_unmap in {name}"

    # Hardware safety redline: zero extra BATTMGR_USB_SET / battmgr_set() writes & zero new ml_io_unmap
    assert adsp_nc.count("BATTMGR_USB_SET") == 2, "Unexpected extra BATTMGR_USB_SET in redwood_adsp.c"
    assert adsp_nc.count("battmgr_set(") == 2, "Unexpected extra battmgr_set() in redwood_adsp.c"
    assert adsp_nc.count("ml_io_unmap(") == 7, "Unexpected ml_io_unmap() count in redwood_adsp.c"

    # Verify 64-bit OSNumber signedness wiring in RedwoodBattery.cpp
    assert "OSNumber::withNumber((unsigned long long) value, 64)" in cpp_nc
    assert 'number64(kIOPMPSAmperageKey, current_ma);' in cpp_nc
    assert 'number64("InstantAmperage", current_ma);' in cpp_nc
    assert 'number64("Temperature", (long long) b->temperature_hundredths);' in cpp_nc
    assert "compute_adapter_rating(b, &ar);" in cpp_nc

    # Verify read-only BATT_HEALTH poll & USB_TEMP > 0 guard in redwood_adsp.c + hakios_rpmh.h
    assert "int32_t  batt_health;" in rpmh_txt
    assert "battmgr_get(BATTMGR_BATTERY_GET, BATT_HEALTH, &opt_val)" in adsp_nc
    assert "battmgr.batt_health = batt_health;" in adsp_nc
    assert "out->batt_health = battmgr.batt_health;" in adsp_nc
    assert "battmgr_get(BATTMGR_USB_GET, USB_TEMP, &opt_val) && (int32_t)opt_val > 0" in adsp_nc

    # Verify read-only battery_health sysctl & USB_TEMP normalization in redwood_battery.c
    assert "SYSCTL_INT(_kern_redwood, OID_AUTO, battery_health, CTLFLAG_RD | CTLFLAG_LOCKED," in batt_nc
    assert "usbc_normalize_usb_temp(" in batt_nc
    assert "batt_health_name(telem.batt_health)" in batt_nc

    print("[PASS] Static safety, CR=0, zero charger writes, 64-bit OSNumber & BATT_HEALTH wiring")


def test_runtime_asan_ubsan(cc: str) -> None:
    cpp_txt = BATT_CPP.read_text(encoding="utf-8")
    batt_txt = BATT_C.read_text(encoding="utf-8")

    # Extract exact production struct & helpers from RedwoodBattery.cpp
    struct_def = between(
        cpp_txt,
        "struct redwood_battery_state {",
        "extern \"C\" void RedwoodBatteryReport",
    )
    cpp_proto_helpers = between(
        cpp_txt,
        "static unsigned\nfamily_code(",
        "void\nRedwoodBattery::dicts(",
    )
    cpp_rating_helper = between(
        cpp_txt,
        "struct redwood_adapter_rating {",
        "void\nRedwoodBattery::report(",
    )

    # Extract exact production helpers from redwood_battery.c
    c_norm_health = between(
        batt_txt,
        "static int\nusbc_normalize_usb_temp(",
        "/*\n * Official NX789J stock qti_battery_charger.ko",
    )
    c_tzone_fmt = between(
        batt_txt,
        "static const char *\nusbc_thermal_zone_name(",
        "static int\nsysctl_nx789j_usbc_stats(",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

{struct_def}
_Static_assert(sizeof(struct redwood_battery_state) == 96, "struct redwood_battery_state ABI must stay 96 B");

{cpp_proto_helpers}
{cpp_rating_helper}
{c_norm_health}
{c_tzone_fmt}

/* Faithful model of XNU libkern/c++/OSNumber.cpp init(inValue, newNumberOfBits) */
static uint64_t
xnu_osnumber_mask(long long value, unsigned int bits)
{{
    uint64_t size_mask = (bits >= 64u) ? ~0ULL : ((1ULL << bits) - 1ULL);
    return ((uint64_t)value) & size_mask;
}}

static void
test_osnumber_64bit_signed_current(void)
{{
    /* Old 32-bit OSNumber bug: -124 mA zero-extended to +4,294,967,172 mA on arm64e */
    uint64_t bugged_32 = xnu_osnumber_mask(-124LL, 32u);
    assert(bugged_32 == 0x00000000ffffff84ULL);
    assert((int64_t)bugged_32 == 4294967172LL);

    /* Fixed 64-bit OSNumber: exact signed 64-bit value preserved AND 32-bit cast preserved */
    const long long samples[] = {{ -124LL, -1LL, -4500LL, 0LL, 494LL, 1500LL, -500LL, 3500LL }};
    for (size_t i = 0; i < sizeof(samples) / sizeof(samples[0]); i++) {{
        uint64_t raw64 = xnu_osnumber_mask(samples[i], 64u);
        assert((int64_t)raw64 == samples[i]);
        assert((int32_t)(uint32_t)raw64 == (int32_t)samples[i]);
    }}

    /* Verify integer division of live uA reading (-124000 uA -> -124 mA) */
    int32_t live_ua = -124000;
    long long current_ma = (long long)(live_ua / 1000);
    assert(current_ma == -124LL);
    assert((int64_t)xnu_osnumber_mask(current_ma, 64u) == -124LL);
}}

static void
test_adapter_rating_sdp_vs_pd(void)
{{
    struct redwood_battery_state b;
    struct redwood_adapter_rating ar;

    /* 1. Exact live v15-all PC USB-C SDP reading (com6_boot_v15.log:L7972) */
    memset(&b, 0, sizeof(b));
    b.size = sizeof(b);
    b.external = 1;
    b.usb_type = 1;               /* SDP (PC host port) */
    b.usb_adap_type = 5;          /* USB-C */
    b.usb_real_type = 5;          /* USB-C Rp 3A advertisement */
    b.usb_voltage_uv = 4785000;
    b.usb_volt_max_uv = 5000000;
    b.usb_current_ua = 494000;
    b.usb_curr_max_ua = 3000000;  /* Rp 3A must NOT cause phantom 15 W */
    b.usb_icl_ua = 500000;        /* Real USB 2.0 SDP 500 mA limit */
    compute_adapter_rating(&b, &ar);
    assert(ar.eff_type == 1);
    assert(family_code(ar.eff_type) == 0xe0004000u);
    assert(strcmp(adapter_description(ar.eff_type), "usb host") == 0);
    assert(strcmp(adapter_protocol_name(ar.eff_type), "SDP") == 0);
    assert(ar.rep_mv == 4785);
    assert(ar.rep_ma == 500);
    assert(ar.rated_mw == 2500);
    assert(ar.rated_w == 2);
    assert(ar.live_mw == 2363);
    assert(ar.icl_ma == 500);

    /* 2. PC USB3 SDP with 900 mA ICL -> 4.5 W -> 4 W / 900 mA */
    b.usb_icl_ua = 900000;
    compute_adapter_rating(&b, &ar);
    assert(ar.eff_type == 1);
    assert(ar.rep_ma == 900);
    assert(ar.rated_mw == 4500);
    assert(ar.rated_w == 4);

    /* 3. PC SDP when ICL not yet reported (0) -> conservative 500 mA cap */
    b.usb_icl_ua = 0;
    compute_adapter_rating(&b, &ar);
    assert(ar.eff_type == 1);
    assert(ar.rep_ma == 500);
    assert(ar.rated_w == 2);

    /* 4. PD 5V/3A (15 W) wall charger -> untouched full 3000 mA / 15 W */
    memset(&b, 0, sizeof(b));
    b.size = sizeof(b);
    b.external = 1;
    b.usb_type = 6;
    b.usb_adap_type = 6;
    b.usb_real_type = 6;
    b.usb_voltage_uv = 5020000;
    b.usb_volt_max_uv = 5000000;
    b.usb_current_ua = 2900000;
    b.usb_curr_max_ua = 3000000;
    b.usb_icl_ua = 3000000;
    compute_adapter_rating(&b, &ar);
    assert(ar.eff_type == 6);
    assert(family_code(ar.eff_type) == 0xe000400au);
    assert(ar.rep_ma == 3000);
    assert(ar.rated_mw == 15000);
    assert(ar.rated_w == 15);

    /* 5. PD 9V/2.22A (20 W) wall charger -> exact 20 W */
    b.usb_volt_max_uv = 9000000;
    b.usb_curr_max_ua = 2220000;
    compute_adapter_rating(&b, &ar);
    assert(ar.rated_mw == 19980);
    assert(ar.rated_w == 20);

    /* 6. PD 9V/3A (27 W) wall charger -> exact 27 W */
    b.usb_curr_max_ua = 3000000;
    compute_adapter_rating(&b, &ar);
    assert(ar.rated_mw == 27000);
    assert(ar.rated_w == 27);

    /* 7. PD_PPS 20V/4A (80 W) fast charger -> exact 80 W */
    b.usb_type = 8;
    b.usb_real_type = 8;
    b.usb_volt_max_uv = 20000000;
    b.usb_curr_max_ua = 4000000;
    b.usb_icl_ua = 3000000;
    compute_adapter_rating(&b, &ar);
    assert(ar.eff_type == 8);
    assert(strcmp(adapter_description(ar.eff_type), "pd pps charger") == 0);
    assert(ar.rep_ma == 4000);
    assert(ar.rated_w == 80);

    /* 8. Laptop USB-C PD + Data (usb_type=1 SDP + real_type=6 PD + icl=3000 mA) -> keeps PD 27 W */
    b.usb_type = 1;
    b.usb_adap_type = 6;
    b.usb_real_type = 6;
    b.usb_volt_max_uv = 9000000;
    b.usb_curr_max_ua = 3000000;
    b.usb_icl_ua = 3000000;
    compute_adapter_rating(&b, &ar);
    assert(ar.eff_type == 6);
    assert(ar.rep_ma == 3000);
    assert(ar.rated_w == 27);

    /* 9. Dedicated non-PD USB-C 5V/3A wall brick (usb_type=2 DCP, real=5) -> 15 W */
    b.usb_type = 2;
    b.usb_adap_type = 5;
    b.usb_real_type = 5;
    b.usb_volt_max_uv = 5000000;
    b.usb_curr_max_ua = 3000000;
    b.usb_icl_ua = 3000000;
    compute_adapter_rating(&b, &ar);
    assert(ar.eff_type == 5);
    assert(ar.rep_ma == 3000);
    assert(ar.rated_w == 15);
}}

static void
test_usb_temp_and_batt_health(void)
{{
    char buf[16];

    /* Live NX789J USB_TEMP=0 (unpopulated thermistor) must map to -2730 / "na", NEVER "cold" or "0.0" */
    int norm0 = usbc_normalize_usb_temp(0);
    assert(norm0 == -2730);
    format_deci_c(buf, sizeof(buf), norm0);
    assert(strcmp(buf, "na") == 0);
    assert(strcmp(usbc_thermal_zone_name(norm0), "na") == 0);

    /* Negative or absurd USB_TEMP values also normalize to -2730 / "na" */
    assert(usbc_normalize_usb_temp(-10) == -2730);
    assert(usbc_normalize_usb_temp(-2730) == -2730);
    assert(usbc_normalize_usb_temp(2000) == -2730);

    /* Populated USB_TEMP sensor readings pass through cleanly */
    int norm325 = usbc_normalize_usb_temp(325);
    assert(norm325 == 325);
    format_deci_c(buf, sizeof(buf), norm325);
    assert(strcmp(buf, "32.5") == 0);
    assert(strcmp(usbc_thermal_zone_name(norm325), "normal") == 0);

    /* Real battery temperature formatting & thermal zones stay intact */
    format_deci_c(buf, sizeof(buf), -53);
    assert(strcmp(buf, "-5.3") == 0);
    assert(strcmp(usbc_thermal_zone_name(-53), "cold") == 0);
    format_deci_c(buf, sizeof(buf), 400);
    assert(strcmp(buf, "40.0") == 0);
    assert(strcmp(usbc_thermal_zone_name(400), "normal") == 0);
    assert(strcmp(usbc_thermal_zone_name(435), "warm") == 0);
    assert(strcmp(usbc_thermal_zone_name(460), "hot") == 0);

    /* Linux POWER_SUPPLY_HEALTH_* name mapping */
    assert(strcmp(batt_health_name(0), "unknown") == 0);
    assert(strcmp(batt_health_name(1), "good") == 0);
    assert(strcmp(batt_health_name(2), "overheat") == 0);
    assert(strcmp(batt_health_name(3), "dead") == 0);
    assert(strcmp(batt_health_name(4), "overvolt") == 0);
    assert(strcmp(batt_health_name(6), "cold") == 0);
    assert(strcmp(batt_health_name(11), "warm") == 0);
    assert(strcmp(batt_health_name(12), "cool") == 0);
    assert(strcmp(batt_health_name(13), "hot") == 0);
    assert(strcmp(batt_health_name(-1), "unknown") == 0);
    assert(strcmp(batt_health_name(99), "unknown") == 0);
}}

int main(void)
{{
    /* Exercise heap allocation under ASan+LSan to verify leak detector is active and clean */
    char *probe = (char *)malloc(64u);
    assert(probe != NULL);
    memset(probe, 0, 64u);
    free(probe);

    test_osnumber_64bit_signed_current();
    test_adapter_rating_sdp_vs_pd();
    test_usb_temp_and_batt_health();
    printf("ALL_BATTERY_TELEMETRY_HOST_TESTS_PASS\\n");
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="nx789j_batt_telem_") as td:
        src = Path(td) / "test_battery_telemetry.c"
        exe = Path(td) / "test_battery_telemetry"
        src.write_text(harness, encoding="utf-8")
        cmd = [
            cc, "-std=gnu11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer",
            str(src), "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        env = dict(
            os.environ,
            ASAN_OPTIONS="detect_leaks=1:abort_on_error=1",
            UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1",
        )
        r = subprocess.run([str(exe)], capture_output=True, text=True, env=env, check=True)
        print(r.stdout.strip())


def main() -> int:
    cc = pick_host_cc()
    test_static_safety_and_wiring()
    test_runtime_asan_ubsan(cc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
