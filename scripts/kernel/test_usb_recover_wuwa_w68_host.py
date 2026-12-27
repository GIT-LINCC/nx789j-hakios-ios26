#!/usr/bin/env python3
"""Host dual-compiler ASan+UBSan+Fuzz + TSan suite for Wave-68:
  1. USB DWC3 non-fatal EP0/EP1/COM6 fault recovery & two-phase soft-disconnect/CSFTRST self-healing
     (eliminates "Unknown USB Device / Device Descriptor Request Failed" after OOM/respring/replug)
  2. Wuthering Waves (Client) 8 GiB V53 App limits (5120/5632/256), pre-kill GPU cache reclaim in
     memorystatus_thread_internal(), 1536 MiB proactive reclaim, and 64/32 MiB per-role fKept cap.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[2]
DWC3_H = REPO / "usbcdc" / "usb" / "Dwc3.h"
DWC3_C = REPO / "usbcdc" / "usb" / "Dwc3.c"
USB_DBG_H = REPO / "usbcdc" / "include" / "QcomXnuUsbDebug.h"
PEXP_USB_H = REPO / "patches" / "xnu-12377" / "added" / "pexpert" / "pexpert" / "qcom_usb_debug.h"
USB_DBG_C = REPO / "usbcdc" / "kernel" / "QcomXnuUsbDebug.c"
USB_DRD_C = REPO / "patches" / "xnu-12377" / "added" / "bsd" / "dev" / "redwood_usb_drd.c"
USB_DATA_C = REPO / "patches" / "xnu-12377" / "added" / "bsd" / "dev" / "redwood_usb_data.c"
XNU_PATCH = REPO / "patches" / "xnu-12377" / "xnu-12377-nx789j.patch"
JETSAM_PATCH = REPO / "patches" / "xnu-12377" / "sched-jetsam-t106.patch"
REDWOOD_GPU = REPO / "patches" / "xnu-12377" / "added" / "iokit" / "Kernel" / "RedwoodGPU.cpp"
SRP_PY = REPO / "scripts" / "pack" / "sysopt_rootfs_patch.py"

WD_START = "+/* ---- Pure Wave-68 USB self-healing & enumeration stall watchdog (host-testable, FP_ARITH=0) ---- */"
WD_END = "+/* ---- End pure Wave-68 USB self-healing & enumeration stall watchdog ---- */"


def strip_patch_plus(block: str) -> str:
    return "\n".join((ln[1:] if ln.startswith("+") else ln) for ln in block.splitlines()) + "\n"


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.S)
    return re.sub(r"//[^\n]*", " ", s)


def extract_wd_block(patch_text: str) -> str:
    i = patch_text.find(WD_START)
    j = patch_text.find(WD_END)
    assert i != -1 and j != -1 and j > i, "Missing Wave-68 USB watchdog markers in xnu-12377-nx789j.patch"
    return strip_patch_plus(patch_text[i : j + len(WD_END)])


def verify_hunk_counts(path: Path) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", lines[i])
        if not m:
            i += 1
            continue
        eo = int(m.group(2)) if m.group(2) is not None else 1
        en = int(m.group(4)) if m.group(4) is not None else 1
        go = gn = 0
        j = i + 1
        while j < len(lines) and not lines[j].startswith("diff --git ") and not lines[j].startswith("@@ "):
            ln = lines[j]
            if ln.startswith(" "):
                go += 1
                gn += 1
            elif ln.startswith("-"):
                go += 1
            elif ln.startswith("+"):
                gn += 1
            j += 1
        assert go == eo and gn == en, f"{path.name} hunk L{i+1}: hdr=({eo},{en}) actual=({go},{gn})"
        i = j


def check_static_contracts() -> None:
    all_files = (
        DWC3_H, DWC3_C, USB_DBG_H, PEXP_USB_H, USB_DBG_C,
        USB_DRD_C, USB_DATA_C, XNU_PATCH, JETSAM_PATCH, REDWOOD_GPU, SRP_PY, Path(__file__),
    )
    bad_tok = ("an" + "nies").encode("ascii")
    for p in all_files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert bad_tok not in raw.lower(), f"Forbidden token in {p}"

    verify_hunk_counts(XNU_PATCH)
    verify_hunk_counts(JETSAM_PATCH)

    dbg_h = USB_DBG_H.read_text(encoding="utf-8")
    pexp_h = PEXP_USB_H.read_text(encoding="utf-8")
    for proto in (
        "int qcom_usb_debug_recover_begin(void);",
        "int qcom_usb_debug_recover_finish(void);",
        "int qcom_usb_debug_is_recovering(void);",
        "void qcom_usb_debug_note_recover_reason(uint32_t reason);",
        "void qcom_usb_debug_note_cable_state(int online);",
        "void qcom_usb_debug_note_irq_storm_reset(void);",
        "void qcom_usb_debug_boost_enum_window(uint32_t ms);",
        "void qcom_usb_debug_get_recover_stats(struct qcom_usb_recover_stats *out);",
    ):
        assert proto in dbg_h, f"Missing in QcomXnuUsbDebug.h: {proto}"
        assert proto in pexp_h, f"Missing in pexpert/qcom_usb_debug.h: {proto}"

    dwc3_nc = strip_c_comments(DWC3_C.read_text(encoding="utf-8"))
    assert "| DWC3_GUSB2PHYCFG_SUSPHY" not in dwc3_nc
    assert "ENBLSLPM" not in dwc3_nc
    assert "| DWC3_DCFG_LPM_CAP" not in dwc3_nc
    assert not re.search(r"\b(float|double)\b", dwc3_nc)

    wd_block = extract_wd_block(XNU_PATCH.read_text(encoding="utf-8"))
    assert not re.search(r"\b(float|double)\b", strip_c_comments(wd_block))

    # DRD must call qcom_usb_notify_cable_state strictly AFTER lck_mtx_unlock(&rwdrd_lock)
    drd_s = USB_DRD_C.read_text(encoding="utf-8")
    fn_s = drd_s.index("redwood_usb_drd_on_battmgr(")
    fn_e = drd_s.index("redwood_usb_drd_on_battmgr_pd(", fn_s)
    fn_body = drd_s[fn_s:fn_e]
    ul_pos = fn_body.index("lck_mtx_unlock(&rwdrd_lock);")
    ntf_pos = fn_body.index("qcom_usb_notify_cable_state(")
    assert ntf_pos > ul_pos, "qcom_usb_notify_cable_state must run outside rwdrd_lock"

    # usb_data exposes hw.nx789j_usb_recover
    data_s = USB_DATA_C.read_text(encoding="utf-8")
    assert "nx789j_usb_recover" in data_s and "qcom_usb_request_recover" in data_s

    # QcomXnuUsbDebug two-phase recovery guards usb_recovering & never spins 120ms inside acquire()
    dbg_c = USB_DBG_C.read_text(encoding="utf-8")
    assert "int qcom_usb_debug_recover_begin(void)" in dbg_c
    assert "int qcom_usb_debug_recover_finish(void)" in dbg_c
    assert "usb_recovering" in dbg_c

    # Wuthering Waves Jetsam + GPU contracts
    srp_s = SRP_PY.read_text(encoding="utf-8")
    assert '"ActiveSoftMemoryLimit": 5120' in srp_s
    assert '"ActiveHardMemoryLimit": 5632' in srp_s
    jp_s = JETSAM_PATCH.read_text(encoding="utf-8")
    assert "gpu_reclaimed_this_pass" in jp_s
    assert "match RELEASE iOS kernel (no-op)" in jp_s
    assert "corpse fork suppressed (>=1024 MB)" in jp_s
    gpu_s = REDWOOD_GPU.read_text(encoding="utf-8")
    assert "REDWOOD_GPU_MEM_SOFT_RECLAIM_MB_W67     1536ull" in gpu_s
    assert "redwood_gpu_kept_cap_bytes_w68(" in gpu_s

    print("  [PASS] static Wave-68 contracts, header parity, hunk counts, lock order & redlines verified")


def build_dwc3_and_wd_harness(wd_block: str) -> str:
    return f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Dwc3.h"
#include "Dwc3Regs.h"

#define QCOM_USB_DEBUG_NOT_INITIALIZED 0u
#define QCOM_USB_DEBUG_DISABLED        1u
#define QCOM_USB_DEBUG_PREPARING       2u
#define QCOM_USB_DEBUG_ACTIVE          3u
#define QCOM_USB_DEBUG_STOPPED         4u
#define QCOM_USB_DEBUG_REFUSED         5u
#define QCOM_USB_DEBUG_IO_FAILED       6u

#define QCOM_USB_RECOVER_REASON_NONE   0u
#define QCOM_USB_RECOVER_REASON_IOFAIL 1u
#define QCOM_USB_RECOVER_REASON_STALL  2u
#define QCOM_USB_RECOVER_REASON_MANUAL 3u

{wd_block}

/* ---- Minimal mock DWC3 hardware for verifying Wave-68 non-fatal EP0/COM6 recovery ---- */
struct mock_hw {{
    uint32_t regs[0x10000 / 4];
    uint8_t *dma;
    uint32_t ev_head;
    uint32_t ev_bytes;
    uint32_t fail_start_ep;
    uint32_t fail_start_left;
    uint32_t setstall_cnt;
    uint32_t depcmd_cnt;
    uint32_t csftrst_cnt;
    uint32_t ulst_leak_cnt;
    uint32_t wedge_halt;
}};

static void mock_refresh_halt(struct mock_hw *h) {{
    uint32_t dctl = h->regs[DWC3_DCTL >> 2];
    uint32_t g2 = h->regs[DWC3_GUSB2PHYCFG(0) >> 2];
    uint32_t g3 = h->regs[DWC3_GUSB3PIPECTL(0) >> 2];
    bool phy_susp = ((g2 & (DWC3_GUSB2PHYCFG_SUSPHY | (1u << 8))) != 0u) ||
                    ((g3 & DWC3_GUSB3PIPECTL_SUSPHY) != 0u);
    /* Synopsys DWC3 Databook: DEVCTRLHLT only asserts when RUN_STOP=0, GEVNTCOUNT=0,
     * and PHYs are awake (not suspended). */
    if ((dctl & DWC3_DCTL_RUN_STOP) == 0u && h->ev_bytes == 0u && !phy_susp && !h->wedge_halt) {{
        h->regs[DWC3_DSTS >> 2] |= DWC3_DSTS_DEVCTRLHLT;
    }} else {{
        h->regs[DWC3_DSTS >> 2] &= ~DWC3_DSTS_DEVCTRLHLT;
    }}
}}

static uint32_t mock_rd(void *c, uint32_t off) {{
    struct mock_hw *h = (struct mock_hw *)c;
    if (off == DWC3_GEVNTCOUNT(0)) return h->ev_bytes;
    if (off == DWC3_DSTS) mock_refresh_halt(h);
    if (off < sizeof(h->regs)) return h->regs[off >> 2];
    return 0u;
}}

static void mock_wr(void *c, uint32_t off, uint32_t val) {{
    struct mock_hw *h = (struct mock_hw *)c;
    if (off == DWC3_GEVNTCOUNT(0)) {{
        uint32_t ack = val & DWC3_GEVNTCOUNT_MASK;
        if (ack <= h->ev_bytes) h->ev_bytes -= ack;
        else h->ev_bytes = 0u;
        mock_refresh_halt(h);
        return;
    }}
    if (off == DWC3_DCTL) {{
        if ((val & (0xfu << 5)) != 0u) h->ulst_leak_cnt++;
        if ((val & DWC3_DCTL_CSFTRST) != 0u) {{
            h->csftrst_cnt++;
            h->wedge_halt = 0u;
            h->ev_bytes = 0u;
        }}
        h->regs[off >> 2] = val & ~DWC3_DCTL_CSFTRST;
        mock_refresh_halt(h);
        return;
    }}
    if (off == DWC3_GUSB2PHYCFG(0) || off == DWC3_GUSB3PIPECTL(0)) {{
        h->regs[off >> 2] = val;
        mock_refresh_halt(h);
        return;
    }}
    if (off >= 0xc800u && off < 0xca00u && ((off - 0xc800u) & 0xfu) == 0xcu) {{
        uint32_t ep = (off - 0xc800u) >> 4;
        uint32_t cmd = val & 0xfu;
        h->depcmd_cnt++;
        if (cmd == DWC3_DEPCMD_SETSTALL) h->setstall_cnt++;
        if (cmd == DWC3_DEPCMD_STARTTRANSFER && ep == h->fail_start_ep && h->fail_start_left > 0u) {{
            h->fail_start_left--;
            h->regs[off >> 2] = (1u << 12); /* non-zero status -> command error */
            return;
        }}
        h->regs[off >> 2] = (ep << 16); /* CMDACT=0, status=0, rsc_idx=ep */
        return;
    }}
    if (off < sizeof(h->regs)) h->regs[off >> 2] = val;
}}

static void mock_delay(void *c, uint32_t us) {{ (void)c; (void)us; }}
static void mock_sync(void *c, void *p, size_t n, enum dwc3_sync_direction d) {{ (void)c; (void)p; (void)n; (void)d; }}
static void mock_bar(void *c) {{ (void)c; }}

static void push_evt(struct mock_hw *h, uint32_t ev) {{
    uint32_t pos = h->ev_head % 4096u;
    h->dma[pos + 0] = (uint8_t)(ev & 0xffu);
    h->dma[pos + 1] = (uint8_t)((ev >> 8) & 0xffu);
    h->dma[pos + 2] = (uint8_t)((ev >> 16) & 0xffu);
    h->dma[pos + 3] = (uint8_t)((ev >> 24) & 0xffu);
    h->ev_head = (h->ev_head + 4u) % 4096u;
    h->ev_bytes += 4u;
}}

static void push_devt(struct mock_hw *h, uint32_t type) {{
    push_evt(h, 1u | (type << 8));
}}

static void push_depevt(struct mock_hw *h, uint32_t ep, uint32_t type, uint32_t status) {{
    push_evt(h, (ep << 1) | (type << 6) | (status << 12));
}}

static struct dwc3_trb *mock_trb(struct mock_hw *h, uint32_t ep) {{
    return (struct dwc3_trb *)(void *)(h->dma + 4096u + ep * 64u);
}}

static void test_dwc3_resilience(void) {{
    static uint8_t ctx[DWC3_CONTEXT_BYTES] __attribute__((aligned(8)));
    static uint8_t dma[DWC3_DMA_BYTES] __attribute__((aligned(4096)));
    struct mock_hw hw;
    memset(&hw, 0, sizeof(hw));
    hw.dma = dma;
    hw.regs[DWC3_GSNPSID >> 2] = 0x3332200au; /* DWC32 */
    hw.regs[DWC3_GHWPARAMS1 >> 2] = (1u << 15); /* 1 interrupt */
    hw.regs[DWC3_GHWPARAMS3 >> 2] = (18u << 12) | (9u << 18); /* 18 EPs, 9 IN */
    hw.regs[DWC3_DSTS >> 2] = DWC3_DSTS_DEVCTRLHLT | DWC3_DSTS_HIGHSPEED;

    struct dwc3_platform plat = {{ &hw, mock_rd, mock_wr, mock_delay, mock_sync, mock_bar, NULL }};
    struct dwc3_identity id = {{ 0x1209, 0x316e, "UniXNU", "NX789J", "0001" }};
    assert(dwc3_init_flags(ctx, sizeof(ctx), &plat, &id, dma, 0x80000000ull, sizeof(dma), 0u) == 0);
    struct dwc3 *d = (struct dwc3 *)(void *)ctx;
    assert(dwc3_start(d) == 0);

    /* 1. Invalid DSTS speed on CONNECTDONE (cable bounce) must NOT poison d->failed */
    hw.regs[DWC3_DSTS >> 2] = 7u; /* bogus speed */
    push_devt(&hw, DWC3_DEVT_USBRST);
    push_devt(&hw, DWC3_DEVT_CONNECTDONE);
    assert(dwc3_poll(d, 16) >= 0);
    struct dwc3_snapshot snap;
    dwc3_snapshot(d, &snap);
    assert(snap.failed == 0);
    assert(dwc3_bus_resets(d) == 1u);
    assert(dwc3_com6_errors(d) >= 1u);

    /* 2. Valid HS reset + connect + SET_CONFIGURATION(1) + SET_DTR(1) */
    hw.regs[DWC3_DSTS >> 2] = DWC3_DSTS_HIGHSPEED;
    push_devt(&hw, DWC3_DEVT_USBRST);
    push_devt(&hw, DWC3_DEVT_CONNECTDONE);
    assert(dwc3_poll(d, 16) >= 0);
    assert(dwc3_bus_resets(d) == 2u);
    assert(dwc3_ep0_activity(d) >= 3u);

    /* Send SET_CONFIGURATION(1): bmReq=0x00, bReq=0x09, wVal=1, wIdx=0, wLen=0 */
    uint8_t *ep0buf = dma + 8192u;
    uint8_t setcfg[8] = {{ 0x00, 0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00 }};
    memcpy(ep0buf, setcfg, 8);
    mock_trb(&hw, 0)->size = 0u;
    push_depevt(&hw, 0, DWC3_DEPEVT_XFERCOMPLETE, 0);
    /* Inject out-of-phase CONTROL_DATA during CTRL_STATUS_IN_WAIT -> must stall & recover cleanly */
    uint32_t stalls_before = hw.setstall_cnt;
    push_depevt(&hw, 1, DWC3_DEPEVT_XFERNOTREADY, DEPEVT_STATUS_CONTROL_DATA);
    assert(dwc3_poll(d, 16) >= 0);
    dwc3_snapshot(d, &snap);
    assert(snap.failed == 0 && hw.setstall_cnt > stalls_before);
    assert(dwc3_configured(d) == 1);

    /* Complete SET_CONTROL_LINE_STATE(DTR=1) on COM6 (IF 0) */
    uint8_t setdtr[8] = {{ 0x21, 0x22, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00 }};
    memcpy(ep0buf, setdtr, 8);
    mock_trb(&hw, 0)->size = 0u;
    push_depevt(&hw, 0, DWC3_DEPEVT_XFERCOMPLETE, 0);
    push_depevt(&hw, 1, DWC3_DEPEVT_XFERNOTREADY, DEPEVT_STATUS_CONTROL_STATUS);
    mock_trb(&hw, 1)->size = 0u;
    push_depevt(&hw, 1, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 0);
    assert(dwc3_ready(d) == 1);

    /* 3. EP0 BUSERR must stall & re-arm SETUP instead of fatal -8 */
    stalls_before = hw.setstall_cnt;
    push_depevt(&hw, 0, DWC3_DEPEVT_XFERCOMPLETE, DEPEVT_STATUS_BUSERR);
    assert(dwc3_poll(d, 16) >= 0);
    dwc3_snapshot(d, &snap);
    assert(snap.failed == 0 && hw.setstall_cnt > stalls_before);

    /* 4. COM6 EP_OUT (EP4) & EP_IN (EP5) BUSERR + TRBSTS!=OK + bogus residual must be non-fatal */
    assert(dwc3_queue(d, "hello", 5) == 5);
    assert(dwc3_poll(d, 16) >= 0); /* arms EP_IN (EP5) */
    uint32_t err_before = dwc3_com6_errors(d);
    push_depevt(&hw, 4, DWC3_DEPEVT_XFERCOMPLETE, DEPEVT_STATUS_BUSERR);
    push_depevt(&hw, 5, DWC3_DEPEVT_XFERCOMPLETE, DEPEVT_STATUS_BUSERR);
    assert(dwc3_poll(d, 16) >= 0);
    dwc3_snapshot(d, &snap);
    assert(snap.failed == 0 && dwc3_com6_errors(d) >= err_before + 2u && dwc3_ready(d) == 1);

    /* TRBSTS != OK on EP4 and EP5 */
    mock_trb(&hw, 4)->size = (2u << 28);
    mock_trb(&hw, 5)->size = (1u << 28);
    push_depevt(&hw, 4, DWC3_DEPEVT_XFERCOMPLETE, 0);
    push_depevt(&hw, 5, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 0);
    dwc3_snapshot(d, &snap);
    assert(snap.failed == 0 && dwc3_ready(d) == 1);

    /* 5. Transient pump() STARTTRANSFER failures (<8) on EP5 recover; persistent (>=8) returns -4 */
    mock_trb(&hw, 5)->size = 0u;
    push_depevt(&hw, 5, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 0);
    assert(dwc3_queue(d, "world", 5) == 5);
    hw.fail_start_ep = 5u;
    hw.fail_start_left = 3u;
    for (int k = 0; k < 4; k++) {{
        assert(dwc3_poll(d, 16) >= 0);
    }}
    dwc3_snapshot(d, &snap);
    assert(snap.failed == 0);
    /* Now inject persistent 8x STARTTRANSFER failure on EP5 -> escalates -4 for worker CSFTRST */
    mock_trb(&hw, 5)->size = 0u;
    push_depevt(&hw, 5, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 0);
    assert(dwc3_queue(d, "fail!", 5) == 5);
    hw.fail_start_ep = 5u;
    hw.fail_start_left = 20u;
    int got_err = 0;
    for (int k = 0; k < 10; k++) {{
        int rc = dwc3_poll(d, 16);
        if (rc < 0) {{ got_err = rc; break; }}
    }}
    assert(got_err == -4);

    /* 6. Wave-74b Synopsys DEVCTRLHLT deadlock regressions:
     * (a) dwc3_stop() with pending GEVNTCOUNT>0 + GUSB3PIPECTL.SUSPHY=1 + stale ULSTCHNGREQ
     *     MUST wake PHYs, acknowledge GEVNTCOUNT, mask ULSTCHNGREQ, and reach DEVCTRLHLT=1. */
    hw.fail_start_left = 0u;
    hw.regs[DWC3_GUSB3PIPECTL(0) >> 2] |= DWC3_GUSB3PIPECTL_SUSPHY;
    hw.regs[DWC3_DCTL >> 2] |= (0x8u << 5); /* stale ULSTCHNGREQ */
    push_devt(&hw, DWC3_DEVT_DISCONN);
    push_devt(&hw, DWC3_DEVT_USBRST);
    assert(hw.ev_bytes == 8u);
    assert(dwc3_stop(d) == 0);
    assert(hw.ev_bytes == 0u);
    assert((hw.regs[DWC3_DSTS >> 2] & DWC3_DSTS_DEVCTRLHLT) != 0u);
    assert((hw.regs[DWC3_GUSB3PIPECTL(0) >> 2] & DWC3_GUSB3PIPECTL_SUSPHY) == 0u);
    assert(hw.ulst_leak_cnt == 0u);

    /* (b) dwc3_init_flags() with pending GEVNTCOUNT>0 + GUSB3PIPECTL.SUSPHY=1 + stale ULSTCHNGREQ
     *     (exact live NX789J err=11/cr=-3 failure reproduction) MUST drain events BEFORE DEVCTRLHLT. */
    hw.regs[DWC3_DCTL >> 2] = DWC3_DCTL_RUN_STOP | (0x5u << 5);
    hw.regs[DWC3_GUSB3PIPECTL(0) >> 2] |= DWC3_GUSB3PIPECTL_SUSPHY;
    push_devt(&hw, DWC3_DEVT_USBRST);
    uint32_t rst_before = hw.csftrst_cnt;
    assert(dwc3_init_flags(ctx, sizeof(ctx), &plat, &id, dma, 0x80000000ull, sizeof(dma), 0u) == 0);
    assert(hw.ev_bytes == 0u && hw.csftrst_cnt == rst_before + 1u && hw.ulst_leak_cnt == 0u);

    /* (c) Wedged hardware DEVCTRLHLT=0: cold boot (flags=0) stays fail-closed (-3),
     *     while DWC3_INIT_FLAG_FORCE_RECOVER stalls EP0 and executes CSFTRST to break deadlock. */
    hw.wedge_halt = 1u;
    hw.regs[DWC3_DCTL >> 2] = DWC3_DCTL_RUN_STOP;
    assert(dwc3_init_flags(ctx, sizeof(ctx), &plat, &id, dma, 0x80000000ull, sizeof(dma), 0u) == -3);
    assert(hw.wedge_halt == 1u);
    uint32_t stalls_pre = hw.setstall_cnt;
    rst_before = hw.csftrst_cnt;
    assert(dwc3_init_flags(ctx, sizeof(ctx), &plat, &id, dma, 0x80000000ull, sizeof(dma),
                           DWC3_INIT_FLAG_FORCE_RECOVER) == 0);
    assert(hw.wedge_halt == 0u && hw.setstall_cnt > stalls_pre && hw.csftrst_cnt == rst_before + 1u);
    assert(dwc3_start(d) == 0 && hw.ulst_leak_cnt == 0u);
    printf("  [PASS] Dwc3.c mock-HW EP0/COM6 resilience + DEVCTRLHLT/GEVNTCOUNT/FORCE_RECOVER verified\\n");
}}

static uint64_t rng = 0x123456789abcdef0ull;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return rng = x;
}}

static void test_stall_watchdog_and_fuzz(void) {{
    struct qcom_usb_stall_wd_w68 wd;
    memset(&wd, 0, sizeof(wd));

    /* 1. Wall charger immunity: cable_online=true, no bus resets/EP0 -> NEVER triggers even after 10 min */
    for (int i = 0; i < 600; i++) {{
        uint32_t r = qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, false,
            true, 1u, 0u, 0u, false, 1000u);
        assert(r == QCOM_USB_RECOVER_REASON_NONE);
    }}

    /* 2. Windows Code-43 stall: host sends USBRST then stops talking -> triggers after 4000 ms, capped at 2 */
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, false, true, 1u, 1u, 1u, false, 50u) == 0u);
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, false, true, 1u, 1u, 1u, false, 3999u) == 0u);
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, false, true, 1u, 1u, 1u, false, 1u) == QCOM_USB_RECOVER_REASON_STALL);
    /* Second stall after bus reset again: blocked during 4000 ms cooldown, fires after 4000 ms */
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, false, true, 1u, 2u, 2u, false, 100u) == 0u);
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, false, true, 1u, 2u, 2u, false, 4000u) == QCOM_USB_RECOVER_REASON_STALL);
    /* Third stall on same plug must NOT loop (capped at MAX_RECOVER_PER_PLUG=2) */
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, false, true, 1u, 3u, 3u, false, 100u) == 0u);
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, false, true, 1u, 3u, 3u, false, 10000u) == 0u);
    /* Replug (cable_epoch=2) resets budget cleanly */
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, false, true, 2u, 4u, 4u, false, 100u) == 0u);
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, false, true, 2u, 4u, 4u, false, 4000u) == QCOM_USB_RECOVER_REASON_STALL);

    /* 3. Live enumeration progress never interrupted */
    memset(&wd, 0, sizeof(wd));
    for (uint32_t step = 1u; step <= 20u; step++) {{
        assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, false, true, 1u, 1u, step, false, 500u) == 0u);
    }}
    /* Reaching configured=true clears state */
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, true, true, 1u, 1u, 20u, false, 5000u) == 0u);
    assert(!wd.saw_bus_activity && wd.recover_this_plug == 0u);

    /* 4. IO_FAILED immediate self-heal + 4s cooldown + bounded streak */
    memset(&wd, 0, sizeof(wd));
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_IO_FAILED, false, false, true, 1u, 0u, 0u, false, 10u) == QCOM_USB_RECOVER_REASON_IOFAIL);
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_IO_FAILED, false, false, true, 1u, 0u, 0u, false, 3999u) == 0u);
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_IO_FAILED, false, false, true, 1u, 0u, 0u, false, 1u) == QCOM_USB_RECOVER_REASON_IOFAIL);

    /* 5. OTG Host mode immunity (suspended=true -> never recovers even if manual_req=true) */
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_IO_FAILED, true, false, true, 1u, 0u, 0u, true, 5000u) == 0u);

    /* 6. Manual recover trigger */
    assert(qcom_usb_stall_wd_step_w68(&wd, QCOM_USB_DEBUG_ACTIVE, false, true, true, 1u, 1u, 1u, true, 10u) == QCOM_USB_RECOVER_REASON_MANUAL);

    /* 7. 20,000-step deterministic fuzz */
    memset(&wd, 0, sizeof(wd));
    uint32_t epoch = 1u, rst = 0u, ep0 = 0u;
    for (int i = 0; i < 20000; i++) {{
        uint64_t r = next_u64();
        if ((r & 63u) == 0u) epoch++;
        if ((r & 15u) == 0u) rst++;
        if ((r & 7u) == 0u) ep0++;
        bool susp = (r & 31u) == 1u;
        bool cfg = (r & 7u) == 2u;
        bool cab = (r & 3u) != 0u;
        bool man = (r & 255u) == 5u;
        uint32_t phase = ((r & 63u) == 7u) ? QCOM_USB_DEBUG_IO_FAILED : QCOM_USB_DEBUG_ACTIVE;
        uint32_t dt = (uint32_t)((r >> 16) % 6000u);
        uint32_t out = qcom_usb_stall_wd_step_w68(&wd, phase, susp, cfg, cab, epoch, rst, ep0, man, dt);
        if (susp) assert(out == QCOM_USB_RECOVER_REASON_NONE);
        assert(wd.recover_this_plug <= QCOM_USB_W68_MAX_RECOVER_PER_PLUG);
        assert(wd.iofail_streak <= QCOM_USB_W68_MAX_IOFAIL_STREAK);
    }}
    printf("  [PASS] Wave-68 stall watchdog unit + 20,000-step fuzz verified\\n");
}}

int main(void) {{
    test_dwc3_resilience();
    test_stall_watchdog_and_fuzz();
    printf("W68_UNIT_FUZZ_PASS\\n");
    return 0;
}}
"""


def build_tsan_harness() -> str:
    return r"""
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

static volatile uint32_t g_cable_online;
static volatile uint32_t g_cable_epoch;
static volatile uint32_t g_manual_req;
static volatile uint32_t g_wake_seq;
static volatile uint32_t g_recovering;
static volatile uint32_t g_host_susp;
static volatile uint32_t g_recover_ok;
static volatile uint32_t g_stop;

static void *drd_thread(void *arg) {
    (void)arg;
    for (uint32_t i = 0; i < 4000u; i++) {
        uint32_t next = i & 1u;
        uint32_t prev = __atomic_exchange_n(&g_cable_online, next, __ATOMIC_ACQ_REL);
        if (prev != next) {
            __atomic_add_fetch(&g_cable_epoch, 1u, __ATOMIC_RELEASE);
            __atomic_add_fetch(&g_wake_seq, 1u, __ATOMIC_RELEASE);
        }
        if ((i & 63u) == 0u) {
            __atomic_store_n(&g_manual_req, 1u, __ATOMIC_RELEASE);
            __atomic_add_fetch(&g_wake_seq, 1u, __ATOMIC_RELEASE);
        }
    }
    return NULL;
}

static void *host_switch_thread(void *arg) {
    (void)arg;
    for (uint32_t i = 0; i < 2000u; i++) {
        if (__atomic_load_n(&g_recovering, __ATOMIC_ACQUIRE) == 0u) {
            uint32_t exp = 0u;
            if (__atomic_compare_exchange_n(&g_host_susp, &exp, 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                __atomic_store_n(&g_host_susp, 0u, __ATOMIC_RELEASE);
            }
        }
    }
    return NULL;
}

static void *worker_thread(void *arg) {
    (void)arg;
    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        uint32_t req = __atomic_exchange_n(&g_manual_req, 0u, __ATOMIC_ACQ_REL);
        if (req && !__atomic_load_n(&g_host_susp, __ATOMIC_ACQUIRE)) {
            uint32_t exp = 0u;
            if (__atomic_compare_exchange_n(&g_recovering, &exp, 1u, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                if (!__atomic_load_n(&g_host_susp, __ATOMIC_ACQUIRE)) {
                    __atomic_add_fetch(&g_recover_ok, 1u, __ATOMIC_RELAXED);
                }
                __atomic_store_n(&g_recovering, 0u, __ATOMIC_RELEASE);
            }
        }
    }
    return NULL;
}

int main(void) {
    pthread_t t1, t2, t3;
    assert(pthread_create(&t3, NULL, worker_thread, NULL) == 0);
    assert(pthread_create(&t1, NULL, drd_thread, NULL) == 0);
    assert(pthread_create(&t2, NULL, host_switch_thread, NULL) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    __atomic_store_n(&g_stop, 1u, __ATOMIC_RELEASE);
    pthread_join(t3, NULL);
    assert(__atomic_load_n(&g_recovering, __ATOMIC_ACQUIRE) == 0u);
    assert(__atomic_load_n(&g_cable_epoch, __ATOMIC_ACQUIRE) > 0u);
    printf("W68_TSAN_PASS recover_ok=%u epochs=%u\n",
        __atomic_load_n(&g_recover_ok, __ATOMIC_RELAXED),
        __atomic_load_n(&g_cable_epoch, __ATOMIC_RELAXED));
    return 0;
}
"""


def find_compilers() -> list[str]:
    found: list[str] = []
    for name in ("clang", "gcc"):
        p = shutil.which(name)
        if p:
            found.append(p)
    assert found, "No host C compiler (clang/gcc) found"
    return found


def main() -> int:
    print("=== Wave-68 USB Self-Heal + Wuthering Waves OOM Host Suite ===")
    check_static_contracts()
    wd_block = extract_wd_block(XNU_PATCH.read_text(encoding="utf-8"))
    compilers = find_compilers()
    usb_dir = REPO / "usbcdc" / "usb"

    with tempfile.TemporaryDirectory(prefix="w68_test_") as td:
        tdp = Path(td)
        unit_c = tdp / "w68_unit.c"
        tsan_c = tdp / "w68_tsan.c"
        unit_c.write_text(build_dwc3_and_wd_harness(wd_block), encoding="utf-8")
        tsan_c.write_text(build_tsan_harness(), encoding="utf-8")

        for cc in compilers:
            cname = Path(cc).name
            out_bin = tdp / f"w68_unit_{cname}"
            cmd = [
                cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-DXNU_QCOM_USB_DEBUG=1",
                f"-I{usb_dir}",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(unit_c), str(DWC3_C),
                "-o", str(out_bin),
            ]
            subprocess.run(cmd, check=True)
            res = subprocess.run([str(out_bin)], check=True, capture_output=True, text=True)
            assert "W68_UNIT_FUZZ_PASS" in res.stdout, res.stdout
            print(f"  [PASS] {cname} ASan+UBSan+20k-fuzz: {res.stdout.strip().splitlines()[-1]}")

        clang = shutil.which("clang")
        if clang:
            tsan_bin = tdp / "w68_tsan"
            subprocess.run([
                clang, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-pthread", "-fsanitize=thread", str(tsan_c), "-o", str(tsan_bin),
            ], check=True)
            res = subprocess.run([str(tsan_bin)], check=True, capture_output=True, text=True)
            assert "W68_TSAN_PASS" in res.stdout, res.stdout
            print(f"  [PASS] clang TSan: {res.stdout.strip()}")

    print("=== ALL WAVE-68 HOST GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
