#!/usr/bin/env python3
"""Host ASan+UBSan & static verification suite for NX789J v23 USB IRQ + battmgr + QMP SS PHY P3:

  1. Static hygiene, pure LF (CR=0), zero forbidden branding, FP_ARITH=0, and hardware redlines across:
       - patches/xnu-12377/added/bsd/dev/redwood_adsp.c       (P0-1: event-driven battmgr_get/set, spinlock-legal SPMI, 30s/15s dark + 7-RPC slim poll)
       - patches/xnu-12377/added/iokit/Kernel/RedwoodBattery.cpp (P0-1: dark updateStatus() change-filter + 60s refresh)
       - patches/xnu-12377/added/bsd/dev/redwood_usb_data.c   (P0-2: rwusb_read fallback 500 ms -> 5000 ms)
       - patches/xnu-12377/xnu-12377-nx789j.patch             (P0-2: DWC3 GICv3 SPI INTID 165 + storm guard + passive-TX backoff fix + 50 ms dark poll)
       - patches/xnu-12377/added/pexpert/pexpert/qcom_usb_debug.h & usbcdc/include/QcomXnuUsbDebug.h (header parity)
       - usbcdc/kernel/QcomXnuUsbDebug.c                      (P0-2: lockless top-half INTMASK, arm/disarm, DRD quiesce, no RX event theft in putc)
       - usbcdc/usb/Dwc3.h & usbcdc/usb/Dwc3.c                (P0-2: GEVNTSIZ(0) mask/count + bMaxPower=250; P1-1: GUSB3PIPECTL.SUSPHY P3 low power)
     Hard hardware redlines enforced:
       - ZERO USB2 GUSB2PHYCFG.SUSPHY / ENBLSLPM enabling (snps,dis_u2_susphy_quirk)
       - ZERO DWC3_DCFG_LPM_CAP enabling (snps,usb2-gadget-lpm-disable)
       - ZERO sleep_us() inside redwood_spmi_lock() in battmgr_chgr_read_status_ro()
       - ZERO PMIC 0x1ee / s7i touches; exact battmgr_set( count preserved
  2. Host C ASan+UBSan (-std=gnu11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined):
       - Extracts all v23 pure helpers verbatim from production sources and runs exhaustive unit,
         edge-case, mock-DWC3 register/IRQ top-half anti-storm, QMP SS PHY P3 / bMaxPower=250,
         RedwoodBattery dark notify throttle, and 50,000-step randomized fuzz tests.
"""
from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

ADSP_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_adsp.c"
BATT_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodBattery.cpp"
USB_DATA_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_usb_data.c"
PEXP_USB_H = REPO / "patches/xnu-12377/added/pexpert/pexpert/qcom_usb_debug.h"
XNU_PATCH = REPO / "patches/xnu-12377/xnu-12377-nx789j.patch"
USB_DBG_H = REPO / "usbcdc/include/QcomXnuUsbDebug.h"
USB_DBG_C = REPO / "usbcdc/kernel/QcomXnuUsbDebug.c"
DWC3_H = REPO / "usbcdc/usb/Dwc3.h"
DWC3_C = REPO / "usbcdc/usb/Dwc3.c"
SELF_PATH = Path(__file__).resolve()


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def strip_c_comments(src: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//.*", "", s)


def strip_patch_plus(block: str) -> str:
    out = []
    for ln in block.splitlines():
        if ln.startswith("+"):
            out.append(ln[1:])
        elif ln.startswith(" "):
            out.append(ln[1:])
        elif ln.startswith("-"):
            continue
        else:
            out.append(ln)
    return "\n".join(out) + "\n"


def find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "clang", "clang.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("host clang not found in PATH")


def test_static_invariants() -> None:
    forbidden = b"anni" + b"bale"
    all_files = (
        ADSP_C, BATT_CPP, USB_DATA_C, PEXP_USB_H, XNU_PATCH,
        USB_DBG_H, USB_DBG_C, DWC3_H, DWC3_C, SELF_PATH,
    )
    for p in all_files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    adsp_s = ADSP_C.read_text(encoding="utf-8")
    adsp_nc = strip_c_comments(adsp_s)
    batt_s = BATT_CPP.read_text(encoding="utf-8")
    batt_nc = strip_c_comments(batt_s)
    usb_data_s = USB_DATA_C.read_text(encoding="utf-8")
    pexp_h_s = PEXP_USB_H.read_text(encoding="utf-8")
    patch_s = XNU_PATCH.read_text(encoding="utf-8")
    dbg_h_s = USB_DBG_H.read_text(encoding="utf-8")
    dbg_c_s = USB_DBG_C.read_text(encoding="utf-8")
    dwc3_h_s = DWC3_H.read_text(encoding="utf-8")
    dwc3_c_s = DWC3_C.read_text(encoding="utf-8")
    dwc3_nc = strip_c_comments(dwc3_c_s)

    # Zero FP types in all modified kernel C/C++ sources
    for label, txt in (
        ("redwood_adsp.c", adsp_nc),
        ("RedwoodBattery.cpp", batt_nc),
        ("redwood_usb_data.c", strip_c_comments(usb_data_s)),
        ("QcomXnuUsbDebug.c", strip_c_comments(dbg_c_s)),
        ("Dwc3.c", dwc3_nc),
    ):
        assert not re.search(r"\b(float|double)\b", txt), f"FP type found in {label}"

    # --- P0-1: battmgr + RedwoodBattery invariants ---
    assert "#define BATTMGR_DARK_IDLE_MS    30000u" in adsp_s
    assert "#define BATTMGR_DARK_CHGR_MS    15000u" in adsp_s
    assert "battmgr_poll_interval_ms(" in adsp_s
    assert "battmgr_chgr_slice_ms(" in adsp_s
    assert "battmgr_should_full_poll(" in adsp_s
    assert "thread_wakeup((event_t)&battmgr.answers);" in adsp_s
    assert "(event_t)&battmgr.answers, THREAD_UNINT," in adsp_s

    # Preserve strict upstream test_battery_telemetry_host.py invariants
    assert adsp_nc.count("BATTMGR_USB_SET") == 2, f"BATTMGR_USB_SET count changed: {adsp_nc.count('BATTMGR_USB_SET')}"
    assert adsp_nc.count("battmgr_set(") == 2, f"battmgr_set( count changed: {adsp_nc.count('battmgr_set(')}"
    assert adsp_nc.count("ml_io_unmap(") == 7, f"ml_io_unmap( count changed: {adsp_nc.count('ml_io_unmap(')}"

    # Verify zero sleep_us() inside battmgr_chgr_read_status_ro() (spinlock-legal!)
    spmi_fn = between(adsp_s, "battmgr_chgr_read_status_ro(", "static bool\nbattmgr_wait(")
    assert "redwood_spmi_lock();" in spmi_fn
    assert "sleep_us(" not in strip_c_comments(spmi_fn), "Illegal sleep_us() inside spinlock!"
    assert "sleep_ms(" not in strip_c_comments(spmi_fn), "Illegal sleep_ms() inside spinlock!"
    assert "yield" in spmi_fn

    # Verify battmgr_wait() eliminated 10x sleep_ms(25u) polling loop
    wait_fn = between(adsp_s, "static bool\nbattmgr_wait(", "static void\nbattmgr_input(")
    assert "sleep_ms(25u)" not in strip_c_comments(wait_fn)
    assert "battmgr_chgr_slice_ms(" in wait_fn

    # Verify battmgr_get() & battmgr_set() eliminated 1000 Hz sleep_ms(1) loop
    get_fn = between(adsp_s, "static bool\nbattmgr_get(", "static void\nbattmgr_input_limit(")
    assert "sleep_ms(1)" not in strip_c_comments(get_fn), "1000 Hz sleep_ms(1) still present in battmgr_get/set!"
    assert "lck_mtx_sleep_deadline(&battmgr_lock," in get_fn

    # RedwoodBattery.cpp dark-idle notify throttle
    assert "redwood_battery_should_notify(" in batt_s
    assert "REDWOOD_BATT_DARK_NOTIFY_MIN_MS" in batt_s
    assert "hakios_dada_panel_is_off" in batt_s

    # --- P0-2: USB DWC3 INTID 165 IRQ + backoff fix + rwusb_read 5000 ms + bMaxPower=250 ---
    assert "#define RWUSB_READ_IDLE_TIMEOUT_MS  5000u" in usb_data_s

    # Header parity between usbcdc/include/QcomXnuUsbDebug.h and pexpert/qcom_usb_debug.h
    for proto in (
        "typedef void (*qcom_usb_irq_quiesce_cb)(int quiesce);",
        "void qcom_usb_debug_set_irq_quiesce_cb(qcom_usb_irq_quiesce_cb cb);",
        "int qcom_usb_debug_irq_top_half(void);",
        "int qcom_usb_debug_irq_arm(void);",
        "void qcom_usb_debug_irq_disarm(void);",
    ):
        assert proto in dbg_h_s, f"Missing in QcomXnuUsbDebug.h: {proto}"
        assert proto in pexp_h_s, f"Missing in pexpert/qcom_usb_debug.h: {proto}"

    # QcomXnuUsbDebug.c IRQ helpers + DRD quiesce + panic mask + putc anti-steal guard
    assert "qcom_usb_debug_irq_top_half(void)" in dbg_c_s
    assert "qcom_usb_debug_irq_arm(void)" in dbg_c_s
    assert "qcom_usb_debug_irq_disarm(void)" in dbg_c_s
    assert "qcom_usb_debug_set_irq_quiesce_cb(" in dbg_c_s
    assert "usb_irq_armed" in dbg_c_s
    assert "qcom_usb_putc_should_poll(" in dbg_c_s  # Wave-4 invariant preserved
    suspend_fn = between(dbg_c_s, "int qcom_usb_debug_suspend_for_host(void)", "int qcom_usb_debug_resume_device(void)")
    assert "dwc3_irq_set_mask(native.core, 1)" in suspend_fn
    assert "qcb(1)" in suspend_fn
    resume_fn = dbg_c_s[dbg_c_s.index("int qcom_usb_debug_resume_device(void)"):]
    assert "qcb(0)" in resume_fn

    # bsd_init.c patch hunk: INTID 165 attach + usb_irq=0 fallback + storm guard + 500ms IRQ / 50ms dark
    assert "+#define QCOM_USB_SM8750_DWC3_INTID      165u" in patch_s
    assert "+#define QCOM_USB_IRQ_IDLE_POLL_US       500000u" in patch_s
    assert "+#define QCOM_USB_DARK_IDLE_POLL_US      50000u" in patch_s
    assert "+#define QCOM_USB_IRQ_SPURIOUS_LIMIT     8u" in patch_s
    assert 'PE_parse_boot_argn("usb_irq"' in patch_s
    assert "gic_v3_spi_attach(QCOM_USB_SM8750_DWC3_INTID, false," in patch_s
    assert "gic_v3_spi_detach(QCOM_USB_SM8750_DWC3_INTID);" in patch_s
    assert "qcom_usb_worker_v23_had_activity(" in patch_s
    assert "qcom_usb_worker_v23_sleep_us(" in patch_s
    assert "qcom_usb_debug_irq_top_half()" in patch_s
    assert "qcom_usb_debug_irq_arm()" in patch_s
    assert "qcom_usb_debug_irq_disarm()" in patch_s

    # --- P1-1: Dwc3.h / Dwc3.c QMP SS PHY P3 + bMaxPower=250 + HARD USB2 REDLINES ---
    assert "void dwc3_irq_set_mask(struct dwc3 *dev, int mask);" in dwc3_h_s
    assert "uint32_t dwc3_event_pending_bytes(struct dwc3 *dev);" in dwc3_h_s
    assert "9, dtype, 141, 0, 4, 1, 0, 0x80, 250," in dwc3_c_s
    assert "rd(d, DWC3_GUSB3PIPECTL(0)) | DWC3_GUSB3PIPECTL_SUSPHY" in dwc3_nc
    assert "DWC3_DEVTEN_SOFEN" not in dwc3_nc
    assert "DWC3_DEVTEN_EOPFEN" not in dwc3_nc
    # Hard redlines: NEVER enable USB2 SUSPHY / ENBLSLPM or DCFG.LPM_CAP
    assert "| DWC3_GUSB2PHYCFG_SUSPHY" not in dwc3_nc, "FORBIDDEN: USB2 SUSPHY enabled!"
    assert "ENBLSLPM" not in dwc3_nc, "FORBIDDEN: USB2 ENBLSLPM enabled!"
    assert "| DWC3_DCFG_LPM_CAP" not in dwc3_nc, "FORBIDDEN: USB2 DCFG LPM_CAP enabled!"
    # Hard redline: zero PMIC 0x1ee or s7i touches in battmgr section
    battmgr_sec = between(adsp_s, "#define BATTMGR_IDLE_MS", "static void\nbattmgr_stop(")
    assert "0x1ee" not in battmgr_sec.lower(), "FORBIDDEN: PMIC 0x1ee referenced in battmgr!"
    assert "s7i" not in battmgr_sec.lower(), "FORBIDDEN: s7i referenced in battmgr!"

    print("  [1/2] Static LF=clean, branding, FP_ARITH=0, header parity & v23 redlines PASS")


def test_v23_c_asan() -> None:
    adsp_helper = between(
        ADSP_C.read_text(encoding="utf-8"),
        "/* ---- Pure v23 battmgr dark-idle cadence helpers",
        "/* ---- End pure v23 battmgr dark-idle cadence helpers",
    )
    batt_helper = between(
        BATT_CPP.read_text(encoding="utf-8"),
        "/* ---- Pure v23 RedwoodBattery dark-idle notify throttle",
        "/* ---- End pure v23 RedwoodBattery dark-idle notify throttle",
    )
    usb_data_helper = between(
        USB_DATA_C.read_text(encoding="utf-8"),
        "/* ---- Pure v22 /dev/redwood-usb read fallback cadence",
        "/* ---- End pure v22 /dev/redwood-usb read fallback cadence",
    )
    patch_txt = XNU_PATCH.read_text(encoding="utf-8")
    worker_v22_helper = strip_patch_plus(
        between(
            patch_txt,
            "+/* ---- Pure v22 USB worker dark-idle cadence helper",
            "+/* ---- End pure v22 USB worker dark-idle cadence helper",
        )
    )
    worker_v23_helper = strip_patch_plus(
        between(
            patch_txt,
            "+/* ---- Pure v23 USB worker IRQ + polling cadence helper",
            "+/* ---- End pure v23 USB worker IRQ + polling cadence helper",
        )
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define BATTMGR_IDLE_MS         5000u
#define BATTMGR_SOON_MS         1000u
#define BATTMGR_GAP_MS          250u
#define BATTMGR_CHGR_MS         500u
#define BATTMGR_DARK_IDLE_MS    30000u
#define BATTMGR_DARK_CHGR_MS    15000u

#define QCOM_USB_SM8750_DWC3_INTID      165u
#define QCOM_USB_IRQ_IDLE_POLL_US       500000u
#define QCOM_USB_IRQ_SPURIOUS_LIMIT     8u

{adsp_helper}
{batt_helper}
{usb_data_helper}
{worker_v22_helper}
{worker_v23_helper}

/* Real production Dwc3.c compiled against a mock MMIO/DMA platform! */
#include "Dwc3.h"
#include "Dwc3Regs.h"

static uint64_t rng = 0xd1b54a32d192ed03ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng = x;
    return x;
}}

static void test_battmgr_helpers(void) {{
    /* Bright steady idle = 5000 ms, dark steady idle = 30000 ms, early/soon = 1000 ms */
    assert(battmgr_poll_interval_ms(true, false, false, false) == 5000u);
    assert(battmgr_poll_interval_ms(true, false, false, true) == 30000u);
    assert(battmgr_poll_interval_ms(true, true, false, true) == 1000u);
    assert(battmgr_poll_interval_ms(true, false, true, true) == 1000u);
    assert(battmgr_poll_interval_ms(false, true, true, true) == 30000u);
    assert(battmgr_poll_interval_ms(false, true, true, false) == 5000u);

    /* SPMI RO CHGR slice: 500 ms bright, 15000 ms dark */
    assert(battmgr_chgr_slice_ms(false) == 500u);
    assert(battmgr_chgr_slice_ms(true) == 15000u);

    /* Full vs slim RPC poll */
    assert(battmgr_should_full_poll(0u, true, false, false));   /* boot round 0 always full */
    assert(battmgr_should_full_poll(5u, false, false, false));  /* bright always full */
    assert(battmgr_should_full_poll(5u, true, true, false));    /* notice wake always full */
    assert(battmgr_should_full_poll(5u, true, false, true));    /* transition always full */
    assert(!battmgr_should_full_poll(5u, true, false, false));  /* steady dark -> slim 7 RPCs */
}}

static void test_redwood_battery_notify(void) {{
    struct redwood_battery_notify_state st;
    memset(&st, 0, sizeof(st));

    /* First sample always notifies even if dark */
    assert(redwood_battery_should_notify(&st, true, 85, 0, false, false, 2, 2850, 4120, 1000ULL));
    /* Identical sample 30 s later while dark -> suppressed (no powerd/SpringBoard storm!) */
    assert(!redwood_battery_should_notify(&st, true, 85, 0, false, false, 2, 2850, 4120, 31000ULL));
    /* Tiny temp drift (+0.99 C) and tiny volt drift (-49 mV) -> still suppressed */
    assert(!redwood_battery_should_notify(&st, true, 85, 0, false, false, 2, 2949, 4071, 59999ULL));
    /* 60 s elapsed while dark -> periodic refresh fires */
    assert(redwood_battery_should_notify(&st, true, 85, 0, false, false, 2, 2900, 4100, 61000ULL));
    /* Temp delta >= 1.00 C (100 hundredths) -> immediate notify */
    assert(redwood_battery_should_notify(&st, true, 85, 0, false, false, 2, 3000, 4100, 65000ULL));
    /* Voltage delta >= 50 mV -> immediate notify */
    assert(redwood_battery_should_notify(&st, true, 85, 0, false, false, 2, 3000, 4050, 66000ULL));
    /* Percent change -> immediate notify */
    assert(redwood_battery_should_notify(&st, true, 84, 0, false, false, 2, 3000, 4050, 67000ULL));
    /* Charger plug-in (external/charging/status change) -> immediate notify */
    assert(redwood_battery_should_notify(&st, true, 84, 1, true, false, 1, 3000, 4050, 68000ULL));
    /* Fully charged flip -> immediate notify */
    assert(redwood_battery_should_notify(&st, true, 84, 1, true, true, 1, 3000, 4050, 69000ULL));
    /* Bright screen always notifies immediately */
    assert(redwood_battery_should_notify(&st, false, 84, 1, true, true, 1, 3000, 4050, 69100ULL));
    assert(redwood_battery_should_notify(&st, false, 84, 1, true, true, 1, 3000, 4050, 69200ULL));
    /* NULL state safety */
    assert(redwood_battery_should_notify(NULL, true, 84, 0, false, false, 2, 3000, 4050, 70000ULL));
    /* Wraparound / backwards clock safety */
    assert(redwood_battery_should_notify(&st, true, 84, 1, true, true, 1, 3000, 4050, 100ULL));
}}

static void test_usb_v23_worker_and_rwusb(void) {{
    uint32_t idle_ms = 0u;

    /* P0-2 rwusb_read fallback widened to 5000 ms (0.2 Hz) */
    assert(RWUSB_READ_IDLE_TIMEOUT_MS == 5000u);
    assert(!rwusb_should_skip_wait(1u, 1u, 0u, 1));
    assert(rwusb_should_skip_wait(2u, 1u, 0u, 1));
    assert(rwusb_should_skip_wait(1u, 1u, 64u, 1));
    assert(rwusb_should_skip_wait(1u, 1u, 0u, 0));

    /* P0-2 passive COM6 TX drain (buffer_replayed delta + its EP_IN completion) does NOT trigger had_activity */
    assert(!qcom_usb_worker_v23_had_activity(0u, 1u, 0u, 1024ULL, 512ULL, 5ULL, 5ULL, 0u, 7u, 7u));
    /* Real non-TX DWC3 event (e.g. USBRST / CONNECTDONE / EP0 setup where buffer_replayed unchanged) DOES */
    assert(qcom_usb_worker_v23_had_activity(0u, 1u, 0u, 1024ULL, 1024ULL, 5ULL, 5ULL, 0u, 7u, 7u));
    /* RX pending / control reply / data RX / wake_seq / burst ALL trigger had_activity */
    assert(qcom_usb_worker_v23_had_activity(1u, 0u, 0u, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0u));
    assert(qcom_usb_worker_v23_had_activity(0u, 0u, 1u, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0u));
    assert(qcom_usb_worker_v23_had_activity(0u, 0u, 0u, 0ULL, 0ULL, 6ULL, 5ULL, 0u, 0u, 0u));
    assert(qcom_usb_worker_v23_had_activity(0u, 0u, 0u, 0ULL, 0ULL, 0ULL, 0ULL, 16u, 0u, 0u));
    assert(qcom_usb_worker_v23_had_activity(0u, 0u, 0u, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 8u, 7u));

    /* IRQ armed + idle -> 500 ms (2 Hz) watchdog on BOTH bright and dark screen */
    assert(qcom_usb_worker_v23_sleep_us(0u, false, false, true, false, &idle_ms) == 500000u);
    assert(qcom_usb_worker_v23_sleep_us(0u, true, false, true, false, &idle_ms) == 500000u);
    /* Host-suspended DRD -> 500 ms */
    assert(qcom_usb_worker_v23_sleep_us(2u, false, true, false, true, &idle_ms) == 500000u);
    /* Active COM7 burst -> 100 us immediately even if irq_armed flag were stale */
    idle_ms = 2000u;
    assert(qcom_usb_worker_v23_sleep_us(2u, true, true, true, false, &idle_ms) == 100u);
    assert(idle_ms == 0u);
    /* Active COM6 control -> 1000 us immediately */
    idle_ms = 2000u;
    assert(qcom_usb_worker_v23_sleep_us(1u, true, true, true, false, &idle_ms) == 1000u);
    assert(idle_ms == 0u);
    /* Polling fallback (usb_irq=0): quiet dark advances to 50 ms (20 Hz) after 2000 ms */
    idle_ms = 0u;
    for (unsigned i = 0; i < 400u; i++) {{
        uint32_t us = qcom_usb_worker_v23_sleep_us(0u, true, false, false, false, &idle_ms);
        assert(us == 5000u);
        qcom_usb_worker_idle_advance(&idle_ms, us, true, false, false);
    }}
    assert(idle_ms == 2000u);
    assert(qcom_usb_worker_v23_sleep_us(0u, true, false, false, false, &idle_ms) == 50000u);
    /* Bright polling fallback snaps back to 5 ms */
    assert(qcom_usb_worker_v23_sleep_us(0u, false, false, false, false, &idle_ms) == 5000u);
    assert(idle_ms == 0u);
}}

/* ---- Mock DWC3 hardware test of real production Dwc3.c ---- */
struct mock_dwc3_hw {{
    uint32_t regs[0x10000 / 4];
    uint32_t susphy3_at_csftrst;
}};

static uint32_t mock_rd(void *cookie, uint32_t off) {{
    struct mock_dwc3_hw *hw = (struct mock_dwc3_hw *)cookie;
    assert(off < sizeof(hw->regs) && (off & 3u) == 0u);
    return hw->regs[off / 4u];
}}

static void mock_wr(void *cookie, uint32_t off, uint32_t val) {{
    struct mock_dwc3_hw *hw = (struct mock_dwc3_hw *)cookie;
    assert(off < sizeof(hw->regs) && (off & 3u) == 0u);
    if (off == DWC3_DCTL) {{
        if (val & DWC3_DCTL_CSFTRST) {{
            hw->susphy3_at_csftrst = hw->regs[DWC3_GUSB3PIPECTL(0) / 4u] & DWC3_GUSB3PIPECTL_SUSPHY;
            val &= ~DWC3_DCTL_CSFTRST;
        }}
        if (val & DWC3_DCTL_RUN_STOP) {{
            hw->regs[DWC3_DSTS / 4u] &= ~DWC3_DSTS_DEVCTRLHLT;
        }} else {{
            hw->regs[DWC3_DSTS / 4u] |= DWC3_DSTS_DEVCTRLHLT;
        }}
    }} else if (off >= DWC3_DEPCMD(0) && off <= DWC3_DEPCMD(15) && ((off - DWC3_DEPCMD(0)) & 0xfu) == 0u) {{
        val &= ~DWC3_DEPCMD_CMDACT;
    }} else if (off == DWC3_GEVNTCOUNT(0)) {{
        uint32_t cur = hw->regs[off / 4u] & DWC3_GEVNTCOUNT_MASK;
        uint32_t sub = val & DWC3_GEVNTCOUNT_MASK;
        hw->regs[off / 4u] = cur > sub ? (cur - sub) : 0u;
        return;
    }}
    hw->regs[off / 4u] = val;
}}

static void mock_delay(void *cookie, uint32_t us) {{ (void)cookie; (void)us; }}
static void mock_sync(void *cookie, void *cpu, size_t bytes, enum dwc3_sync_direction dir) {{
    (void)cookie; (void)cpu; (void)bytes; (void)dir;
}}
static void mock_barrier(void *cookie) {{ (void)cookie; }}

static void test_real_dwc3_v23_hw(void) {{
    static uint8_t ctx[DWC3_CONTEXT_BYTES] __attribute__((aligned(8)));
    static uint8_t dma[DWC3_DMA_BYTES] __attribute__((aligned(4096)));
    struct mock_dwc3_hw hw;
    memset(&hw, 0, sizeof(hw));
    hw.regs[DWC3_GSNPSID / 4u] = 0x3332020au;      /* USB 3.2 core like SM8750 */
    hw.regs[DWC3_GHWPARAMS3 / 4u] = (16u << 12) | (8u << 18);
    hw.regs[DWC3_GHWPARAMS1 / 4u] = (4u << 15);
    hw.regs[DWC3_DSTS / 4u] = DWC3_DSTS_DEVCTRLHLT | DWC3_DSTS_HIGHSPEED;
    hw.regs[DWC3_GUSB2PHYCFG(0) / 4u] = DWC3_GUSB2PHYCFG_SUSPHY | (1u << 8);
    hw.regs[DWC3_GUSB3PIPECTL(0) / 4u] = DWC3_GUSB3PIPECTL_SUSPHY;

    struct dwc3_platform plat = {{
        .cookie = &hw, .read32 = mock_rd, .write32 = mock_wr,
        .delay_us = mock_delay, .dma_sync = mock_sync, .barrier = mock_barrier,
    }};
    struct dwc3_identity id = {{ 0x1209u, 0x316eu, "UniXNU", "Qualcomm XNU Debug", "QcomXnuUsbDebug" }};

    assert(dwc3_init(ctx, sizeof(ctx), &plat, &id, dma, 0x90000000ULL, sizeof(dma)) == 0);
    struct dwc3 *d = (struct dwc3 *)(void *)ctx;

    /* 1. During CSFTRST, GUSB3PIPECTL_SUSPHY MUST have been cleared! */
    assert(hw.susphy3_at_csftrst == 0u);
    /* 2. After HS init completes, GUSB3PIPECTL(0).SUSPHY (bit 17) MUST be set (P3 low power!) */
    assert((hw.regs[DWC3_GUSB3PIPECTL(0) / 4u] & DWC3_GUSB3PIPECTL_SUSPHY) != 0u);
    /* 3. USB2 GUSB2PHYCFG.SUSPHY and DCFG.LPM_CAP MUST remain CLEARED (SM8750 quirks!) */
    assert((hw.regs[DWC3_GUSB2PHYCFG(0) / 4u] & DWC3_GUSB2PHYCFG_SUSPHY) == 0u);
    assert((hw.regs[DWC3_DCFG / 4u] & DWC3_DCFG_LPM_CAP) == 0u);
    /* 4. DEVTEN has ZERO SOF/EOPF noise */
    assert((hw.regs[DWC3_DEVTEN / 4u] & (DWC3_DEVTEN_SOFEN | DWC3_DEVTEN_EOPFEN)) == 0u);
    /* 5. GEVNTSIZ(0) starts masked (bit 31 = 1) */
    assert(hw.regs[DWC3_GEVNTSIZ(0) / 4u] == (4096u | (1u << 31)));

    /* 6. bMaxPower in HS and FS config descriptors MUST be 250 (500 mA) */
    size_t len = 0;
    const uint8_t *cfg_hs = (const uint8_t *)dwc3_descriptor(d, 2u, 0u, 0, &len);
    assert(cfg_hs != NULL && len == 141u && cfg_hs[8] == 250u);
    const uint8_t *cfg_fs = (const uint8_t *)dwc3_descriptor(d, 2u, 0u, 1, &len);
    assert(cfg_fs != NULL && len == 141u && cfg_fs[8] == 250u);

    /* 7. Start core & verify dwc3_irq_set_mask / dwc3_event_pending_bytes */
    assert(dwc3_start(d) == 0);
    assert(dwc3_event_pending_bytes(d) == 0u);
    dwc3_irq_set_mask(d, 0);
    assert(hw.regs[DWC3_GEVNTSIZ(0) / 4u] == 4096u);
    hw.regs[DWC3_GEVNTCOUNT(0) / 4u] = 4u;
    assert(dwc3_event_pending_bytes(d) == 4u);
    dwc3_irq_set_mask(d, 1);
    assert(hw.regs[DWC3_GEVNTSIZ(0) / 4u] == (4096u | (1u << 31)));

    /* 8. CONNECTDONE preserves GUSB3PIPECTL_SUSPHY even if cleared temporarily */
    hw.regs[DWC3_GUSB3PIPECTL(0) / 4u] &= ~DWC3_GUSB3PIPECTL_SUSPHY;
    uint32_t evt = 1u | (DWC3_DEVT_CONNECTDONE << 8);
    dma[0] = (uint8_t)(evt & 0xffu);
    dma[1] = (uint8_t)((evt >> 8) & 0xffu);
    dma[2] = (uint8_t)((evt >> 16) & 0xffu);
    dma[3] = (uint8_t)((evt >> 24) & 0xffu);
    hw.regs[DWC3_GEVNTCOUNT(0) / 4u] = 4u;
    assert(dwc3_poll(d, 4u) == 1);
    assert((hw.regs[DWC3_GUSB3PIPECTL(0) / 4u] & DWC3_GUSB3PIPECTL_SUSPHY) != 0u);
    assert((hw.regs[DWC3_GUSB2PHYCFG(0) / 4u] & DWC3_GUSB2PHYCFG_SUSPHY) == 0u);

    /* 9. dwc3_stop() masks GEVNTSIZ(0) and clears GUSB3PIPECTL_SUSPHY cleanly for DRD Host handoff */
    assert(dwc3_stop(d) == 0);
    assert(hw.regs[DWC3_GEVNTSIZ(0) / 4u] == (4096u | (1u << 31)));
    assert((hw.regs[DWC3_GUSB3PIPECTL(0) / 4u] & DWC3_GUSB3PIPECTL_SUSPHY) == 0u);
}}

static void test_fuzz_50k(void) {{
    uint32_t idle_ms = 0u;
    struct redwood_battery_notify_state bst;
    memset(&bst, 0, sizeof(bst));
    uint64_t now_ms = 1000ULL;

    for (unsigned step = 0; step < 50000u; step++) {{
        uint64_t r = next_u64();
        unsigned int burst = (r & 0x1fu) == 0u ? 2u : ((r & 0x3fu) == 1u ? 1u : 0u);
        bool dark = ((r >> 8) & 0x3u) != 0u;
        bool irq_armed = ((r >> 10) & 0x1u) != 0u;
        bool susp = ((r >> 11) & 0x3fu) == 0u;
        uint32_t last_evts = ((r >> 18) & 0x7u) == 0u ? 1u : 0u;
        uint64_t prev_rep = (r >> 24) & 0xffffu;
        uint64_t cur_rep = prev_rep + (((r >> 21) & 0x3u) == 0u ? 64u : 0u);
        bool act = qcom_usb_worker_v23_had_activity(burst, last_evts, 0u, cur_rep, prev_rep,
            0ULL, 0ULL, 0u, 0u, 0u);
        bool early = ((r >> 40) & 0x3fu) == 0u;

        uint32_t us = qcom_usb_worker_v23_sleep_us(burst, dark, act, irq_armed, susp, &idle_ms);
        assert(us == 100u || us == 1000u || us == 5000u || us == 50000u || us == 500000u);
        if (susp) assert(us == 500000u);
        else if (burst >= 2u) assert(us == 100u && idle_ms == 0u);
        else if (burst == 1u) assert(us == 1000u && idle_ms == 0u);
        else if (irq_armed && !act) assert(us == 500000u);

        qcom_usb_worker_idle_advance(&idle_ms, us, dark, act, early);
        assert(idle_ms <= QCOM_USB_DARK_IDLE_AFTER_MS);

        /* battmgr + RedwoodBattery fuzz */
        uint32_t bm_ms = battmgr_poll_interval_ms((r & 1u) != 0u, ((r >> 1) & 7u) == 0u,
            ((r >> 4) & 7u) == 0u, dark);
        assert(bm_ms == 1000u || bm_ms == 5000u || bm_ms == 30000u);
        uint32_t cs_ms = battmgr_chgr_slice_ms(dark);
        assert(cs_ms == (dark ? 15000u : 500u));

        now_ms += (r & 0x3fffu);
        (void)redwood_battery_should_notify(&bst, dark, (int)(r % 101u), (int)((r >> 7) & 1u),
            ((r >> 8) & 1u) != 0u, ((r >> 9) & 1u) != 0u, (int32_t)((r >> 10) & 3u),
            (int32_t)(2500 + (r & 0x1ffu)), (int32_t)(3800 + ((r >> 12) & 0x1ffu)), now_ms);
    }}
}}

int main(void) {{
    test_battmgr_helpers();
    test_redwood_battery_notify();
    test_usb_v23_worker_and_rwusb();
    test_real_dwc3_v23_hw();
    test_fuzz_50k();
    printf("  [2/2] Host C ASan+UBSan v23 USB IRQ + battmgr + QMP P3 + real Dwc3.c tests PASS (50k fuzz)\\n");
    return 0;
}}
"""
    clang = find_host_clang()
    dwc3_dir = REPO / "usbcdc/usb"
    with tempfile.TemporaryDirectory(prefix="v23_usb_battmgr_test_") as td:
        c_path = Path(td) / "test_v23_usb_battmgr.c"
        bin_path = Path(td) / "test_v23_usb_battmgr"
        c_path.write_text(harness, encoding="utf-8", newline="\n")
        cmd = [
            clang, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-I", str(dwc3_dir),
            str(c_path), str(DWC3_C),
            "-o", str(bin_path),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(bin_path)], check=True)


def main() -> None:
    print(f"=== v23 USB IRQ + battmgr + QMP SS PHY P3 Verification (repo={REPO}) ===")
    test_static_invariants()
    test_v23_c_asan()
    print("=== ALL v23 USB IRQ + battmgr + QMP P3 TESTS PASS ===")


if __name__ == "__main__":
    main()
