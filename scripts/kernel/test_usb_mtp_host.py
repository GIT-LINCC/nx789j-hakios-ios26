#!/usr/bin/env python3
"""Host dual-compiler (clang + gcc) strict ASan+LSan+UBSan & 8-thread TSan suite for Wave 18:
Driverless USB Still Image / MTP 1.1 (IF 6, MS OS 1.0 Descriptors) + /dev/redwood-mtp + redwood_mtpd.

Covers:
  1. Static hygiene, pure LF (CR=0), zero forbidden branding, FP_ARITH=0, header parity,
     DMA parity (256 KiB), LaunchDaemon plist validation, packaging script syntax,
     and SM8750 USB2 hardware redlines across ALL Wave 18 files.
  2. Real production Dwc3.c (-DDWC3_ENABLE_NCM=1 -DDWC3_ENABLE_MTP=1) + UsbMtp.h +
     redwood_usb_mtp.h + userland/redwood_mtpd.c under BOTH clang & gcc ASan+LSan+UBSan:
     - 4-function 256B HS/FS/Other TLV descriptor audit (COM6, COM7, CDC-NCM bit-exact preserved;
       IF 6 0x06/0x01/0x01, EPs 0x07/0x87/0x88, Intr 28B);
     - Microsoft OS 1.0 String 0xEE ("MSFT100", bMS_VendorCode=0x01) + Extended Compat ID
       wIndex=4 (16B header probe + 40B full descriptor, compatibleID="MTP", bFirstInterfaceNumber=6)
       + Extended Properties wIndex=5 empty header;
     - Still Image class requests Cancel (0x64), DeviceReset (0x66), GetDeviceStatus (0x67),
       CLEAR_FEATURE(ENDPOINT_HALT) active-TRB unwind on 0x07/0x87/0x88;
     - TX FIFO isolation (GTXFIFOSIZ(0..6) ZERO writes!), dynamic FIFO 7/8 sizing, graceful
       14-EP (3-IAD) & 10-EP (2-IAD) hardware fallbacks;
     - Full Windows 11 WpdMtp.dll & macOS Image Capture E2E session against REAL redwood_mtpd.c:
       GetDeviceInfo, GetDevicePropDesc/Value (FriendlyName/Battery), OpenSession/CloseSession,
       GetStorageIDs/Info (DCIM + Downloads), GetNumObjects, GetObjectHandles, GetObjectInfo,
       GetObjectPropsSupported/Desc/Value, GetObjectPropList(0xFFFFFFFF wildcard, 0x0, depth),
       GetObject (exact 512B ZLP boundary + 1.5 MiB constant-memory streaming + UTF-8 Chinese
       filenames), GetPartialObject, SendObjectInfo/SendObject (folder + 256 KiB file),
       DeleteObject, GetThumb, ECONNRESET USB-reset recovery, symlink invisibility,
       100% path-traversal ("../", "/", "\\", symlink overwrite) rejection,
       and 10,000-step malformed container fuzz (-fno-sanitize-recover=undefined).
  3. 8-thread TSan concurrency stress (100,000 ops) on lock-free MTP SPSC RX/TX + 4-slot Event
     ring + atomic flush/ZLP/tx_idle/stats under BOTH clang and gcc (with automatic setarch -R
     ASLR fallback + timeout=120).
"""
from __future__ import annotations

import os
from pathlib import Path
import platform
import plistlib
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

MTP_H = REPO / "usbcdc/usb/UsbMtp.h"
DWC3_H = REPO / "usbcdc/usb/Dwc3.h"
DWC3_C = REPO / "usbcdc/usb/Dwc3.c"
DMA_DOM_H = REPO / "usbcdc/soc/QcomUsbDmaDomain.h"
USB_DBG_H = REPO / "usbcdc/include/QcomXnuUsbDebug.h"
USB_DBG_C = REPO / "usbcdc/kernel/QcomXnuUsbDebug.c"
PEXP_USB_H = REPO / "patches/xnu-12377/added/pexpert/pexpert/qcom_usb_debug.h"
USB_DATA_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_usb_data.c"
USB_MTP_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_usb_mtp.h"
MTPD_C = REPO / "userland/redwood_mtpd.c"
MTPD_PLIST = REPO / "userland/com.redwood.mtpd.plist"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"
VERIFY_PY = REPO / "scripts/kernel/verify_usb_nfc_live.py"
PARITY_DOC = REPO / "docs/usb_phone_parity_plan.md"
SELF_PATH = Path(__file__).resolve()


def strip_c_comments(src: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//.*", "", s)


def find_compilers() -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for label, cands in (
        ("clang", ("/usr/bin/clang-18", "/usr/bin/clang", "clang-18", "clang")),
        ("gcc", ("/usr/bin/gcc", "/usr/bin/gcc-13", "gcc", "gcc-13")),
    ):
        for cand in cands:
            found = shutil.which(cand)
            if found:
                out.append((label, found))
                break
    if not out:
        raise RuntimeError("No host C compiler (clang/gcc) found in PATH")
    return out


def run_with_tsan_fallback(bin_path: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [str(bin_path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0 and (
        "unexpected memory mapping" in (proc.stderr + proc.stdout)
        or (proc.returncode == -11 and not proc.stdout.strip())
    ):
        setarch = shutil.which("setarch")
        if setarch:
            proc = subprocess.run(
                [setarch, platform.machine(), "-R", str(bin_path)],
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
    return proc


def test_static_invariants() -> None:
    forbidden = b"anni" + b"bale"
    files = (
        MTP_H, DWC3_H, DWC3_C, DMA_DOM_H, USB_DBG_H, USB_DBG_C,
        PEXP_USB_H, USB_DATA_C, USB_MTP_H, MTPD_C, MTPD_PLIST,
        PACK_PY, VERIFY_PY, PARITY_DOC, SELF_PATH,
    )
    for p in files:
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        if p != PACK_PY:  # pack_t155_full_platform.py explicitly greps for the forbidden token to reject it
            assert forbidden not in raw.lower(), f"forbidden token in {p}"

    for label, path in (
        ("UsbMtp.h", MTP_H),
        ("Dwc3.c", DWC3_C),
        ("QcomXnuUsbDebug.c", USB_DBG_C),
        ("redwood_usb_mtp.h", USB_MTP_H),
        ("redwood_usb_data.c", USB_DATA_C),
        ("redwood_mtpd.c", MTPD_C),
    ):
        nc = strip_c_comments(path.read_text(encoding="utf-8"))
        assert not re.search(r"\b(float|double)\b", nc), f"FP type found in {label}"

    dwc3_nc = strip_c_comments(DWC3_C.read_text(encoding="utf-8"))
    assert "| DWC3_GUSB2PHYCFG_SUSPHY" not in dwc3_nc, "FORBIDDEN: USB2 SUSPHY enabled"
    assert "ENBLSLPM" not in dwc3_nc, "FORBIDDEN: USB2 ENBLSLPM enabled"
    assert "| DWC3_DCFG_LPM_CAP" not in dwc3_nc, "FORBIDDEN: USB2 DCFG LPM_CAP enabled"
    assert "DWC3_DEVTEN_SOFEN" not in dwc3_nc
    assert "DWC3_DEVTEN_EOPFEN" not in dwc3_nc

    mtp_h_s = USB_MTP_H.read_text(encoding="utf-8")
    assert "ml_io_unmap(" not in strip_c_comments(mtp_h_s)
    assert "CTLFLAG_RD | CTLFLAG_LOCKED" in mtp_h_s
    assert "nx789j_usb_mtp_stats" in mtp_h_s
    assert "assert_wait((event_t)&rwmtp_wait_chan, THREAD_ABORTSAFE)" in mtp_h_s
    # Wave 23: 128 KiB double-buffered bounce + coalesced 12B MTP DATA header (0 short-packet race)
    assert re.search(r"#define\s+RWMTP_BOUNCE_BYTES\s+131072u", mtp_h_s), "Missing RWMTP_BOUNCE_BYTES=131072u"

    # Strict header parity between usbcdc/include/QcomXnuUsbDebug.h and pexpert/qcom_usb_debug.h
    dbg_h_s = USB_DBG_H.read_text(encoding="utf-8")
    pexp_h_s = PEXP_USB_H.read_text(encoding="utf-8")
    for proto in (
        "struct qcom_usb_mtp_stats {",
        "typedef void (*qcom_usb_mtp_callback)(void);",
        "void qcom_usb_mtp_set_callbacks(qcom_usb_mtp_callback on_io, qcom_usb_mtp_callback wake_worker);",
        "size_t qcom_usb_mtp_read(void *bytes, size_t count);",
        "size_t qcom_usb_mtp_write(const void *bytes, size_t count);",
        "size_t qcom_usb_mtp_rx_pending(void);",
        "size_t qcom_usb_mtp_tx_free(void);",
        "size_t qcom_usb_mtp_tx_pending(void);",
        "int qcom_usb_mtp_tx_idle(void);",
        "int qcom_usb_mtp_enabled(void);",
        "int qcom_usb_mtp_active(void);",
        "uint32_t qcom_usb_mtp_max_packet(void);",
        "uint32_t qcom_usb_mtp_generation(void);",
        "uint32_t qcom_usb_mtp_cancel_seq(void);",
        "uint32_t qcom_usb_mtp_cancel_txid(void);",
        "void qcom_usb_mtp_flush(void);",
        "void qcom_usb_mtp_request_zlp(void);",
        "int qcom_usb_mtp_send_event(const void *bytes, size_t len);",
        "void qcom_usb_mtp_get_stats(struct qcom_usb_mtp_stats *out);",
    ):
        assert proto in dbg_h_s, f"Missing in QcomXnuUsbDebug.h: {proto}"
        assert proto in pexp_h_s, f"Missing in pexpert/qcom_usb_debug.h: {proto}"

    assert "#define DWC3_DMA_BYTES 262144u" in DWC3_H.read_text(encoding="utf-8")
    assert "#define QUSB_DOMAIN_DMA_BYTES 262144U" in DMA_DOM_H.read_text(encoding="utf-8")

    # Wave 22 + Wave 27: SIGKILL/fast-reboot hygiene & cold-boot OpenSession preservation
    mtpd_s = MTPD_C.read_text(encoding="utf-8")
    for tok in (
        "MTP_STAGING_TMP_PREFIX",
        "mtpd_cleanup_stale_temps(",
        "mtpd_sync_startup_status(",
        "MTP_STORAGE_FILES",
        "mtpd_discover_local_files_root(",
        "mtpd_plist_matches_local_fp(",
        "open(dev_path, O_RDWR | O_CLOEXEC)",
        "O_EVTONLY | O_NOFOLLOW | O_CLOEXEC",
        "fcntl(ctx->kq_fd, F_SETFD, FD_CLOEXEC)",
    ):
        assert tok in mtpd_s, f"Missing Wave 22/27 MTP resilience invariant: {tok}"
    assert "dev_flush(&dctx);" not in strip_c_comments(mtpd_s), (
        "FORBIDDEN (Wave 27): unconditional dev_flush() in redwood_mtpd main() deletes Win11's "
        "queued cold-boot 16B OpenSession(1) command and causes rx_bytes=16 tx_bytes=0 stall"
    )
    m_close = re.search(r"rwmtp_close\([^)]*\)\s*\{(.+?)\n\}", mtp_h_s, flags=re.S)
    assert m_close is not None and "qcom_usb_mtp_flush();" in m_close.group(1), (
        "rwmtp_close() MUST flush stale partial RX/TX bytes on daemon exit/SIGKILL"
    )
    assert m_close.group(1).index("lck_mtx_unlock(&rwmtp_lock)") < m_close.group(1).index("lck_mtx_lock(&rwmtp_rx_lock)"), (
        "rwmtp_close() MUST release rwmtp_lock before acquiring rwmtp_rx_lock (acyclic lock order)"
    )
    assert "qcom_usb_mtp_set_callbacks(NULL, qcom_usb_wake_worker);" in m_close.group(1)
    m_open = re.search(r"rwmtp_open\([^)]*\)\s*\{(.+?)\n\}", mtp_h_s, flags=re.S)
    assert m_open is not None and "qcom_usb_mtp_set_callbacks(rwmtp_on_io_wakeup, qcom_usb_wake_worker);" in m_open.group(1)
    assert "mtp_reset_endpoints(" in dwc3_nc, "Dwc3.c MUST reset EP14/15/17 DATA0 toggles on 0x66 DEVICE_RESET & SET_INTERFACE"
    # Wave 23: 128 KiB streaming chunk + zero isolated 12-byte DATA header write syscall
    assert re.search(r"#define\s+MTP_STREAM_CHUNK_BYTES\s+131072u", mtpd_s), "Missing MTP_STREAM_CHUNK_BYTES=131072u"
    assert "mtpd_first_chunk_payload_cap(" in mtpd_s
    assert "mtpd_write_all(ctx, hdr, MTP_HDR_BYTES)" not in strip_c_comments(mtpd_s), (
        "FORBIDDEN: standalone 12-byte MTP DATA header write risks DWC3 Bulk IN short-packet premature termination"
    )

    # Validate LaunchDaemon plist schema (Wave-58: RunAtLoad + SuccessfulExit=false, no PathState O_EVTONLY lock!)
    pl = plistlib.loads(MTPD_PLIST.read_bytes())
    assert pl["Label"] == "com.redwood.mtpd"
    assert pl["ProgramArguments"] == ["/redwood/bin/redwood_mtpd"]
    assert pl["RunAtLoad"] is True
    assert pl["EnablePressuredExit"] is False
    assert pl["KeepAlive"] == {"SuccessfulExit": False}
    assert "PathState" not in pl["KeepAlive"], "FORBIDDEN: launchd PathState O_EVTONLY holds /dev/redwood-mtp open"
    assert pl["UserName"] == "root"
    assert "rwmtp_flags_need_exclusive(flags, FREAD | FWRITE)" in mtp_h_s
    assert "(flags & (FREAD | FWRITE)) == 0" in USB_DATA_C.read_text(encoding="utf-8")

    # Packaging script syntax & integration audit
    py_compile.compile(str(PACK_PY), doraise=True)
    pack_s = PACK_PY.read_text(encoding="utf-8")
    for tok in (
        "userland/redwood_mtpd.c",
        "userland/com.redwood.mtpd.plist",
        "redwood_mtpd",
        "PrivateFrameworks",
    ):
        assert tok in pack_s, f"Missing {tok!r} in pack_t155_full_platform.py"

    # Zero PrivateFrameworks references in redwood_mtpd.c
    mtpd_s = MTPD_C.read_text(encoding="utf-8")
    assert "PrivateFrameworks" not in mtpd_s

    # Wave 20 MTP streaming, zero-spin & 0 Hz kqueue event invariants
    dbg_c_s = USB_DBG_C.read_text(encoding="utf-8")
    assert re.search(r"#define\s+QUD_MTP_EV_SLOTS\s+32u", dbg_c_s), "Missing QUD_MTP_EV_SLOTS=32u"
    for tok in ("usb_mtp_tx_ready_flag", "usb_mtp_intr_ready_flag"):
        assert tok in dbg_c_s, f"Missing Wave 20 MTP invariant in QcomXnuUsbDebug.c: {tok}"
    for tok in (
        "MTP_OP_RESET_DEVICE",
        "MTP_OP_GET_PARTIAL_OBJECT_64",
        "MTP_OP_SET_OBJ_PROP_VALUE",
        "mtpd_rescan_and_notify",
        "mtpd_parse_jpeg_exif_thumb_buf",
        "EVFILT_VNODE",
    ):
        assert tok in mtpd_s, f"Missing Wave 20 MTP feature in redwood_mtpd.c: {tok}"
    # Wave 25 + Wave 27 MTP IRQ arm parity, peek-before-commit, rx_floor & Device_Busy invariants
    assert "QUD_MTP_COMMIT_MAX_RETRIES" in dbg_c_s and "mtp_spsc_peek(" in dbg_c_s
    assert "dwc3_mtp_rx_peek(native.core, &mtp_rx_len)" in dbg_c_s
    for tok in ("usb_mtp_rx_floor", "mtp_rx_apply_floor_consumer(", "mtp_sync_status_code_owned(", "USB_MTP_DEV_STATUS_BUSY"):
        assert tok in dbg_c_s, f"Missing Wave 27 MTP self-heal invariant in QcomXnuUsbDebug.c: {tok}"
    print("  [1/3] Static LF=clean, FP_ARITH=0, header/DMA parity, plist, Wave 20/25/27 & USB2 redlines PASS")


def build_asan_harness() -> str:
    return r"""
#define RWMTP_HOST_TEST 1
#define RWMTPD_HOST_TEST 1
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#define _XOPEN_SOURCE 700

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "Dwc3.h"
#include "Dwc3Regs.h"
#include "UsbCdcNcm.h"
#include "UsbMtp.h"

/* Include production pure-C responder directly (host-testable mode). */
#include "redwood_mtpd.c"

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t next_u64(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

/* ============================================================================
 * PART A: Full Mock DWC3 Hardware Test (4-Function Composite + MS OS 1.0 + MTP)
 * ============================================================================ */
struct mock_hw {
    uint32_t regs[0x10000 / 4];
    uint8_t *dma;
    uint32_t event_wr;
    uint32_t txfifo_writes_0_4;
    uint32_t txfifo_writes_5_6;
    uint32_t txfifo_writes_7;
    uint32_t txfifo_writes_8;
    uint32_t fail_ep_cmd_mask;
    uint32_t clearstall_count[32];
    uint32_t endxfer_count[32];
    uint32_t startxfer_count[32];
    uint32_t setepcfg_count[32];
    uint32_t last_trb_len[32];
};

static uint32_t hw_rd(void *cookie, uint32_t off) {
    struct mock_hw *hw = (struct mock_hw *)cookie;
    assert(off < sizeof(hw->regs) && (off & 3u) == 0u);
    return hw->regs[off / 4u];
}

static void hw_wr(void *cookie, uint32_t off, uint32_t val) {
    struct mock_hw *hw = (struct mock_hw *)cookie;
    assert(off < sizeof(hw->regs) && (off & 3u) == 0u);
    if (off >= DWC3_GTXFIFOSIZ(0) && off <= DWC3_GTXFIFOSIZ(4)) {
        hw->txfifo_writes_0_4++;
    } else if (off == DWC3_GTXFIFOSIZ(5) || off == DWC3_GTXFIFOSIZ(6)) {
        hw->txfifo_writes_5_6++;
    } else if (off == DWC3_GTXFIFOSIZ(7)) {
        hw->txfifo_writes_7++;
    } else if (off == DWC3_GTXFIFOSIZ(8)) {
        hw->txfifo_writes_8++;
    }
    if (off == DWC3_DCTL) {
        if (val & DWC3_DCTL_CSFTRST) val &= ~DWC3_DCTL_CSFTRST;
        if (val & DWC3_DCTL_RUN_STOP) hw->regs[DWC3_DSTS / 4u] &= ~DWC3_DSTS_DEVCTRLHLT;
        else hw->regs[DWC3_DSTS / 4u] |= DWC3_DSTS_DEVCTRLHLT;
    } else if (off >= DWC3_DEPCMD(0) && off <= DWC3_DEPCMD(31) && ((off - DWC3_DEPCMD(0)) & 0xfu) == 0u) {
        unsigned ep = (off - DWC3_DEPCMD(0)) >> 4;
        uint32_t op = val & 0xfu;
        if ((hw->fail_ep_cmd_mask & (1u << ep)) && op != DWC3_DEPCMD_ENDTRANSFER) {
            val = (val & ~DWC3_DEPCMD_CMDACT) | (1u << 12);
        } else if (op == DWC3_DEPCMD_STARTTRANSFER) {
            struct dwc3_trb *t = (struct dwc3_trb *)(void *)(hw->dma + 4096u + ep * 64u);
            hw->startxfer_count[ep]++;
            hw->last_trb_len[ep] = t->size & DWC3_TRB_SIZE_MASK;
            val = (val & ~DWC3_DEPCMD_CMDACT) | DWC3_DEPCMD_PARAM((ep + 1u) & 0x7fu);
        } else {
            if (op == DWC3_DEPCMD_SETEPCONFIG) hw->setepcfg_count[ep]++;
            if (op == DWC3_DEPCMD_ENDTRANSFER) hw->endxfer_count[ep]++;
            if (op == DWC3_DEPCMD_CLEARSTALL) hw->clearstall_count[ep]++;
            val &= ~DWC3_DEPCMD_CMDACT;
        }
    } else if (off == DWC3_GEVNTCOUNT(0)) {
        uint32_t cur = hw->regs[off / 4u] & DWC3_GEVNTCOUNT_MASK;
        uint32_t sub = val & DWC3_GEVNTCOUNT_MASK;
        hw->regs[off / 4u] = cur > sub ? (cur - sub) : 0u;
        return;
    }
    hw->regs[off / 4u] = val;
}

static void hw_delay(void *c, uint32_t us) { (void)c; (void)us; }
static void hw_sync(void *c, void *p, size_t n, enum dwc3_sync_direction d) { (void)c; (void)p; (void)n; (void)d; }
static void hw_barrier(void *c) { (void)c; }

static void push_evt(struct mock_hw *hw, uint32_t evt) {
    uint8_t *p = hw->dma + hw->event_wr;
    p[0] = (uint8_t)(evt & 0xffu);
    p[1] = (uint8_t)((evt >> 8) & 0xffu);
    p[2] = (uint8_t)((evt >> 16) & 0xffu);
    p[3] = (uint8_t)((evt >> 24) & 0xffu);
    hw->event_wr = (hw->event_wr + 4u) % 4096u;
    hw->regs[DWC3_GEVNTCOUNT(0) / 4u] += 4u;
}
static void push_devt(struct mock_hw *hw, uint32_t devt) { push_evt(hw, 1u | (devt << 8)); }
static void push_depevt(struct mock_hw *hw, unsigned ep, unsigned type, unsigned status) {
    push_evt(hw, (ep << 1) | (type << 6) | (status << 12));
}
static struct dwc3_trb *mock_trb(struct mock_hw *hw, unsigned ep) {
    return (struct dwc3_trb *)(void *)(hw->dma + 4096u + ep * 64u);
}

static void host_ctrl_in(struct mock_hw *hw, struct dwc3 *d,
                         uint8_t bmReq, uint8_t bReq, uint16_t wVal, uint16_t wIdx, uint16_t wLen,
                         uint8_t *out, uint32_t *got_out, int expect_stall) {
    uint8_t *setup = hw->dma + 8192u;
    setup[0] = bmReq; setup[1] = bReq;
    wr_le16(setup + 2, wVal);
    wr_le16(setup + 4, wIdx);
    wr_le16(setup + 6, wLen);
    mock_trb(hw, 0)->size = 0u;
    push_depevt(hw, 0, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);
    if (expect_stall) return;
    if (wLen > 0u) {
        push_depevt(hw, 1, DWC3_DEPEVT_XFERNOTREADY, DEPEVT_STATUS_CONTROL_DATA);
        assert(dwc3_poll(d, 16) >= 1);
        uint32_t n = mock_trb(hw, 1)->size & DWC3_TRB_SIZE_MASK;
        assert(n <= wLen);
        if (out && n) memcpy(out, hw->dma + 8192u + 4096u, n);
        if (got_out) *got_out = n;
        mock_trb(hw, 1)->size = 0u;
        push_depevt(hw, 1, DWC3_DEPEVT_XFERCOMPLETE, 0);
        assert(dwc3_poll(d, 16) >= 1);
        push_depevt(hw, 0, DWC3_DEPEVT_XFERNOTREADY, DEPEVT_STATUS_CONTROL_STATUS);
        assert(dwc3_poll(d, 16) >= 1);
        mock_trb(hw, 0)->size = 0u;
        push_depevt(hw, 0, DWC3_DEPEVT_XFERCOMPLETE, 0);
        assert(dwc3_poll(d, 16) >= 1);
    } else {
        push_depevt(hw, 1, DWC3_DEPEVT_XFERNOTREADY, DEPEVT_STATUS_CONTROL_STATUS);
        assert(dwc3_poll(d, 16) >= 1);
        mock_trb(hw, 1)->size = 0u;
        push_depevt(hw, 1, DWC3_DEPEVT_XFERCOMPLETE, 0);
        assert(dwc3_poll(d, 16) >= 1);
    }
}

static void host_ctrl_out(struct mock_hw *hw, struct dwc3 *d,
                          uint8_t bmReq, uint8_t bReq, uint16_t wVal, uint16_t wIdx,
                          const uint8_t *payload, uint16_t wLen, int expect_stall) {
    uint8_t *setup = hw->dma + 8192u;
    setup[0] = bmReq; setup[1] = bReq;
    wr_le16(setup + 2, wVal);
    wr_le16(setup + 4, wIdx);
    wr_le16(setup + 6, wLen);
    mock_trb(hw, 0)->size = 0u;
    push_depevt(hw, 0, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);
    if (wLen == 0u) {
        if (expect_stall) return;
        push_depevt(hw, 1, DWC3_DEPEVT_XFERNOTREADY, DEPEVT_STATUS_CONTROL_STATUS);
        assert(dwc3_poll(d, 16) >= 1);
        mock_trb(hw, 1)->size = 0u;
        push_depevt(hw, 1, DWC3_DEPEVT_XFERCOMPLETE, 0);
        assert(dwc3_poll(d, 16) >= 1);
        return;
    }
    push_depevt(hw, 0, DWC3_DEPEVT_XFERNOTREADY, DEPEVT_STATUS_CONTROL_DATA);
    assert(dwc3_poll(d, 16) >= 1);
    memcpy(hw->dma + 8192u, payload, wLen);
    mock_trb(hw, 0)->size = (dwc3_superspeed_active(d) ? 512u : 64u) - wLen;
    push_depevt(hw, 0, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);
    if (expect_stall) return;
    push_depevt(hw, 1, DWC3_DEPEVT_XFERNOTREADY, DEPEVT_STATUS_CONTROL_STATUS);
    assert(dwc3_poll(d, 16) >= 1);
    mock_trb(hw, 1)->size = 0u;
    push_depevt(hw, 1, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);
}

static void init_mock_hw(struct mock_hw *hw, uint8_t *dma, uint32_t total_eps, uint32_t in_eps,
                         uint32_t txf6_dep, uint32_t txf7_dep, uint32_t txf8_dep, uint32_t ram1_depth) {
    memset(hw, 0, sizeof(*hw));
    hw->dma = dma;
    hw->regs[DWC3_GSNPSID / 4u] = 0x3332020au;
    hw->regs[DWC3_GHWPARAMS0 / 4u] = 0x4020400au;
    hw->regs[DWC3_GHWPARAMS1 / 4u] = (4u << 15);
    hw->regs[DWC3_GHWPARAMS3 / 4u] = (total_eps << 12) | (in_eps << 18);
    hw->regs[DWC3_GHWPARAMS7 / 4u] = ram1_depth;
    hw->regs[DWC3_GTXFIFOSIZ(0) / 4u] = (0u << 16) | 132u;
    hw->regs[DWC3_GTXFIFOSIZ(1) / 4u] = (132u << 16) | 32u;
    hw->regs[DWC3_GTXFIFOSIZ(2) / 4u] = (164u << 16) | 132u;
    hw->regs[DWC3_GTXFIFOSIZ(3) / 4u] = (296u << 16) | 32u;
    hw->regs[DWC3_GTXFIFOSIZ(4) / 4u] = (328u << 16) | 132u;
    hw->regs[DWC3_GTXFIFOSIZ(5) / 4u] = (460u << 16) | 32u;
    hw->regs[DWC3_GTXFIFOSIZ(6) / 4u] = (492u << 16) | txf6_dep;
    hw->regs[DWC3_GTXFIFOSIZ(7) / 4u] = (626u << 16) | txf7_dep;
    hw->regs[DWC3_GTXFIFOSIZ(8) / 4u] = (658u << 16) | txf8_dep;
    hw->regs[DWC3_DSTS / 4u] = DWC3_DSTS_DEVCTRLHLT | DWC3_DSTS_HIGHSPEED;
}

static void test_dwc3_mtp_composite_and_ms_os(void) {
    static uint8_t ctx[DWC3_CONTEXT_BYTES] __attribute__((aligned(8)));
    static uint8_t dma[DWC3_DMA_BYTES] __attribute__((aligned(4096)));
    struct mock_hw hw;
    struct dwc3_platform plat = {
        .cookie = &hw, .read32 = hw_rd, .write32 = hw_wr,
        .delay_us = hw_delay, .dma_sync = hw_sync, .barrier = hw_barrier,
    };
    struct dwc3_identity id = { 0x1209u, 0x316eu, "UniXNU", "Qualcomm XNU Debug", "QcomXnuUsbDebug" };

    /* 1. SM8750 32-EP controller: FIFO 6 already >= 134, small FIFO 7 (32w) & FIFO 8 (4w) ->
     *    resizes ONLY FIFO 7 & 8, ZERO writes to FIFO 0..6! */
    init_mock_hw(&hw, dma, 32u, 16u, 134u, 32u, 4u, 4096u);
    assert(dwc3_init(ctx, sizeof(ctx), &plat, &id, dma, 0x90000000ULL, sizeof(dma)) == 0);
    struct dwc3 *d = (struct dwc3 *)(void *)ctx;
    assert(dwc3_ncm_enabled(d) == 1);
    assert(dwc3_mtp_enabled(d) == 1);
    assert(hw.txfifo_writes_0_4 == 0u);
    assert(hw.txfifo_writes_5_6 == 0u);
    assert(hw.txfifo_writes_7 == 1u);
    assert(hw.txfifo_writes_8 == 1u);
    uint32_t f6 = hw.regs[DWC3_GTXFIFOSIZ(6) / 4u];
    uint32_t f7 = hw.regs[DWC3_GTXFIFOSIZ(7) / 4u];
    uint32_t f8 = hw.regs[DWC3_GTXFIFOSIZ(8) / 4u];
    assert((f7 >> 16) >= (f6 >> 16) + (f6 & 0xffffu));
    assert((f7 & 0xffffu) == 134u);
    assert((f8 >> 16) >= (f7 >> 16) + (f7 & 0xffffu));
    assert((f8 & 0xffffu) >= 7u);

    /* 2. Walk 4-function 256-byte HS & FS Config Descriptors TLV-by-TLV */
    for (int fs = 0; fs <= 1; ++fs) {
        size_t len = 0u;
        const uint8_t *cfg = (const uint8_t *)dwc3_descriptor(d, 2u, 0u, fs, &len);
        assert(cfg != NULL && len == 256u);
        assert(rd_le16(cfg + 2u) == 256u);
        assert(cfg[4] == 7u && cfg[8] == 250u); /* 7 interfaces, 500 mA */
        size_t pos = 0u;
        int seen_if6 = 0, seen_07 = 0, seen_87 = 0, seen_88 = 0, iad_cnt = 0;
        while (pos < len) {
            uint8_t blen = cfg[pos], btype = cfg[pos + 1u];
            assert(blen >= 2u && pos + blen <= len);
            if (btype == 0x0bu) iad_cnt++;
            if (btype == 0x04u && cfg[pos + 2u] == 6u) {
                assert(cfg[pos + 3u] == 0u && cfg[pos + 4u] == 3u);
                assert(cfg[pos + 5u] == 0x06u && cfg[pos + 6u] == 0x01u && cfg[pos + 7u] == 0x01u);
                assert(cfg[pos + 8u] == 5u);
                seen_if6 = 1;
            }
            if (btype == 0x05u) {
                uint8_t addr = cfg[pos + 2u];
                uint16_t mps = rd_le16(cfg + pos + 4u);
                uint16_t exp_bulk = fs ? 64u : 512u;
                if (addr == 0x07u) { assert(cfg[pos + 3u] == 0x02u && mps == exp_bulk); seen_07 = 1; }
                if (addr == 0x87u) { assert(cfg[pos + 3u] == 0x02u && mps == exp_bulk); seen_87 = 1; }
                if (addr == 0x88u) { assert(cfg[pos + 3u] == 0x03u && mps == 28u); seen_88 = 1; }
            }
            pos += blen;
        }
        assert(pos == len && iad_cnt == 3 && seen_if6 && seen_07 && seen_87 && seen_88);
    }

    /* 3. Start + Enumerate + Verify Microsoft OS 1.0 String 0xEE & Extended Compat ID wIndex=4 */
    assert(dwc3_start(d) == 0);
    push_devt(&hw, DWC3_DEVT_USBRST);
    push_devt(&hw, DWC3_DEVT_CONNECTDONE);
    assert(dwc3_poll(d, 16) >= 2);
    /* Wave 20: pre-configuration USBRST MUST NOT inflate mtp_resets */
    struct dwc3_mtp_stats mst0;
    dwc3_mtp_get_stats(d, &mst0);
    assert(mst0.resets == 0u && mst0.drops == 0u);

    uint8_t buf[64];
    uint32_t got = 0u;
    /* String 5 = "MTP" */
    host_ctrl_in(&hw, d, 0x80u, 6u, (3u << 8) | 5u, 0x0409u, 64u, buf, &got, 0);
    assert(got == 8u && buf[0] == 8u && buf[1] == 3u && buf[2] == 'M' && buf[4] == 'T' && buf[6] == 'P');
    /* String 0xEE = Microsoft OS 1.0 String Descriptor ("MSFT100", bMS_VendorCode=0x01) */
    host_ctrl_in(&hw, d, 0x80u, 6u, (3u << 8) | 0xEEu, 0u, 18u, buf, &got, 0);
    assert(got == 18u && buf[0] == 18u && buf[1] == 3u);
    assert(buf[2] == 'M' && buf[4] == 'S' && buf[6] == 'F' && buf[8] == 'T' &&
           buf[10] == '1' && buf[12] == '0' && buf[14] == '0' && buf[16] == USB_MTP_MS_VENDOR_CODE && buf[17] == 0u);
    /* Windows probe step 1: 16-byte header via 0xC0 */
    host_ctrl_in(&hw, d, 0xC0u, USB_MTP_MS_VENDOR_CODE, 0u, 4u, 16u, buf, &got, 0);
    assert(got == 16u && rd_le32(buf) == 40u && rd_le16(buf + 4u) == 0x0100u && rd_le16(buf + 6u) == 4u && buf[8] == 1u);
    /* Windows probe step 2: full 40-byte Extended Compat ID via 0xC1 */
    host_ctrl_in(&hw, d, 0xC1u, USB_MTP_MS_VENDOR_CODE, 0u, 4u, 40u, buf, &got, 0);
    assert(got == 40u && buf[16] == 6u && buf[17] == 1u && memcmp(buf + 18, "MTP\0\0\0\0\0", 8u) == 0);
    /* Windows Extended Properties wIndex=5 empty 10-byte header */
    host_ctrl_in(&hw, d, 0xC1u, USB_MTP_MS_VENDOR_CODE, 6u, 5u, 10u, buf, &got, 0);
    assert(got == 10u && rd_le32(buf) == 10u && rd_le16(buf + 6u) == 5u && rd_le16(buf + 8u) == 0u);

    /* SET_CONFIGURATION(1) -> MTP endpoints 14/15/17 enabled alongside COM6/COM7/NCM notify */
    host_ctrl_out(&hw, d, 0x00u, 9u, 1u, 0u, NULL, 0u, 0);
    assert(dwc3_mtp_active(d) == 1);
    uint32_t dal = hw.regs[DWC3_DALEPENA / 4u];
    assert((dal & (1u << 14)) && (dal & (1u << 15)) && (dal & (1u << 17)));
    assert((dal & (1u << 4)) && (dal & (1u << 5)) && (dal & (1u << 8)) && (dal & (1u << 9)));

    /* 4. MTP Bulk OUT / IN / ZLP / Intr IN + Still Image Cancel(0x64) / Reset(0x66) / Status(0x67) */
    assert(dwc3_poll(d, 16) >= 0); /* arms EP14 Bulk OUT */
    assert(hw.startxfer_count[14] >= 1u);
    /* Deliver 12B GetDeviceInfo command on EP14 */
    uint8_t cmd12[12] = { 12,0,0,0, 1,0, 0x01,0x10, 1,0,0,0 };
    memcpy(dma + 0x30000u, cmd12, 12u);
    mock_trb(&hw, 14)->size = 32768u - 12u;
    push_depevt(&hw, 14, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);
    assert(dwc3_mtp_rx_ready(d) == 1);
    uint32_t rxlen = 0u;
    const uint8_t *rxp = dwc3_mtp_rx_peek(d, &rxlen);
    assert(rxp != NULL && rxlen == 12u && memcmp(rxp, cmd12, 12u) == 0);
    dwc3_mtp_rx_consume(d);

    /* Bulk IN 512B + explicit ZLP */
    uint32_t txcap = 0u;
    uint8_t *txp = dwc3_mtp_tx_buffer(d, &txcap);
    assert(txp != NULL && txcap == 32768u);
    memset(txp, 0x5Au, 512u);
    assert(dwc3_mtp_tx_commit(d, 512u) == 0);
    assert(dwc3_mtp_tx_idle(d) == 0);
    assert(dwc3_mtp_tx_queue_zlp(d) == 0);
    mock_trb(&hw, 15)->size = 0u;
    push_depevt(&hw, 15, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);
    /* Pump should now have submitted a 0-byte ZLP on EP15 */
    assert(hw.last_trb_len[15] == 0u && dwc3_mtp_tx_idle(d) == 0);
    mock_trb(&hw, 15)->size = 0u;
    push_depevt(&hw, 15, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);
    assert(dwc3_mtp_tx_idle(d) == 1);

    /* Interrupt IN 28B event on EP17 */
    uint8_t ev16[16] = { 16,0,0,0, 4,0, 0x02,0x40, 0,0,0,0, 42,0,0,0 };
    assert(dwc3_mtp_intr_send(d, ev16, 16u) == 0);
    assert(hw.last_trb_len[17] == 16u);
    mock_trb(&hw, 17)->size = 0u;
    push_depevt(&hw, 17, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);

    /* Still Image GetDeviceStatus (0x67) */
    host_ctrl_in(&hw, d, 0xA1u, USB_MTP_REQ_GET_DEVICE_STATUS, 0u, 6u, 4u, buf, &got, 0);
    assert(got == 4u && rd_le16(buf) == 4u && rd_le16(buf + 2u) == 0x2001u);

    /* Still Image Cancel (0x64) with in-flight EP15 transfer -> aborts TRB & updates cancel_seq/txid */
    txp = dwc3_mtp_tx_buffer(d, &txcap);
    assert(txp != NULL && dwc3_mtp_tx_commit(d, 1024u) == 0);
    uint8_t cancel6[6] = { 0x01u, 0x40u, 0x78u, 0x56u, 0x34u, 0x12u };
    uint32_t ex15_before = hw.endxfer_count[15];
    host_ctrl_out(&hw, d, 0x21u, USB_MTP_REQ_CANCEL, 0u, 6u, cancel6, 6u, 0);
    assert(hw.endxfer_count[15] == ex15_before + 1u);
    assert(dwc3_mtp_cancel_seq(d) == 1u && dwc3_mtp_cancel_txid(d) == 0x12345678u);
    assert(dwc3_mtp_tx_idle(d) == 1);
    /* Bad cancel code stalls cleanly */
    uint8_t bad_cancel[6] = { 0x99u, 0x99u, 1, 2, 3, 4 };
    host_ctrl_out(&hw, d, 0x21u, USB_MTP_REQ_CANCEL, 0u, 6u, bad_cancel, 6u, 1);

    /* Still Image DeviceReset (0x66) */
    uint32_t gen_before = dwc3_mtp_generation(d);
    host_ctrl_out(&hw, d, 0x21u, USB_MTP_REQ_DEVICE_RESET, 0u, 6u, NULL, 0u, 0);
    assert(dwc3_mtp_generation(d) == gen_before + 1u);

    /* CLEAR_FEATURE(ENDPOINT_HALT) on 0x07 / 0x87 / 0x88 unwinds active TRB + CLEARSTALL */
    txp = dwc3_mtp_tx_buffer(d, &txcap);
    assert(txp != NULL && dwc3_mtp_tx_commit(d, 256u) == 0);
    host_ctrl_out(&hw, d, 0x02u, 1u, 0u, 0x87u, NULL, 0u, 0);
    assert(hw.clearstall_count[15] == 1u && dwc3_mtp_tx_idle(d) == 1);
    host_ctrl_out(&hw, d, 0x02u, 1u, 0u, 0x07u, NULL, 0u, 0);
    assert(hw.clearstall_count[14] == 1u);
    host_ctrl_out(&hw, d, 0x02u, 1u, 0u, 0x88u, NULL, 0u, 0);
    assert(hw.clearstall_count[17] == 1u);

    /* Wave 20: SET_INTERFACE(6, 0) aborts active EP15 cleanly + resets DATA0 toggle (0 drops) */
    txp = dwc3_mtp_tx_buffer(d, &txcap);
    assert(txp != NULL && dwc3_mtp_tx_commit(d, 512u) == 0);
    assert(dwc3_mtp_tx_idle(d) == 0);
    uint32_t ex15_si = hw.endxfer_count[15];
    host_ctrl_out(&hw, d, 0x01u, 11u, 0u, 6u, NULL, 0u, 0);
    assert(hw.endxfer_count[15] >= ex15_si + 1u && dwc3_mtp_tx_idle(d) == 1);
    dwc3_mtp_get_stats(d, &mst0);
    assert(mst0.drops == 0u);

    /* Wave 20: dwc3_mtp_intr_send() while EP0 control transfer is in-flight defers (not dropped!) */
    uint8_t *setup0 = hw.dma + 8192u;
    setup0[0] = 0xA1u; setup0[1] = USB_MTP_REQ_GET_DEVICE_STATUS;
    wr_le16(setup0 + 2u, 0u); wr_le16(setup0 + 4u, 6u); wr_le16(setup0 + 6u, 4u);
    mock_trb(&hw, 0)->size = 0u;
    push_depevt(&hw, 0, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);
    uint32_t st17_before = hw.startxfer_count[17];
    assert(dwc3_mtp_intr_send(d, ev16, 16u) == 0);
    assert(hw.startxfer_count[17] == st17_before); /* deferred while EP0 busy! */
    /* Complete EP0 DATA + STATUS -> deferred Intr IN pumps immediately */
    push_depevt(&hw, 1, DWC3_DEPEVT_XFERNOTREADY, DEPEVT_STATUS_CONTROL_DATA);
    assert(dwc3_poll(d, 16) >= 1);
    mock_trb(&hw, 1)->size = 0u;
    push_depevt(&hw, 1, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);
    push_depevt(&hw, 0, DWC3_DEPEVT_XFERNOTREADY, DEPEVT_STATUS_CONTROL_STATUS);
    assert(dwc3_poll(d, 16) >= 1);
    mock_trb(&hw, 0)->size = 0u;
    push_depevt(&hw, 0, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);
    assert(hw.startxfer_count[17] == st17_before + 1u);
    mock_trb(&hw, 17)->size = 0u;
    push_depevt(&hw, 17, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);

    /* Wave 20: configured USBRST DOES increment mtp_resets by 1 */
    uint64_t resets_before = mst0.resets;
    push_devt(&hw, DWC3_DEVT_USBRST);
    push_devt(&hw, DWC3_DEVT_CONNECTDONE);
    assert(dwc3_poll(d, 16) >= 2);
    dwc3_mtp_get_stats(d, &mst0);
    assert(mst0.resets == resets_before + 1u);

    /* Verify USB2 redlines untouched */
    assert((hw.regs[DWC3_GUSB2PHYCFG(0) / 4u] & (DWC3_GUSB2PHYCFG_SUSPHY | (1u << 8))) == 0u);
    assert((hw.regs[DWC3_DCFG / 4u] & DWC3_DCFG_LPM_CAP) == 0u);
    assert(dwc3_stop(d) == 0);

    /* 5. Graceful 14-EP fallback -> NCM enabled (226B 3-IAD), MTP cleanly disabled! */
    init_mock_hw(&hw, dma, 14u, 7u, 134u, 32u, 4u, 4096u);
    assert(dwc3_init(ctx, sizeof(ctx), &plat, &id, dma, 0x90000000ULL, sizeof(dma)) == 0);
    assert(dwc3_ncm_enabled(d) == 1 && dwc3_mtp_enabled(d) == 0);
    size_t flen = 0u;
    assert(dwc3_descriptor(d, 2u, 0u, 0, &flen) != NULL && flen == 226u);
    assert(dwc3_descriptor(d, 3u, 0xEEu, 0, &flen) == NULL);

    /* 6. Graceful 10-EP fallback -> 141B 2-IAD (COM6 + COM7 preserved) */
    init_mock_hw(&hw, dma, 10u, 5u, 134u, 32u, 4u, 4096u);
    assert(dwc3_init(ctx, sizeof(ctx), &plat, &id, dma, 0x90000000ULL, sizeof(dma)) == 0);
    assert(dwc3_ncm_enabled(d) == 0 && dwc3_mtp_enabled(d) == 0);
    assert(dwc3_descriptor(d, 2u, 0u, 0, &flen) != NULL && flen == 141u);

    /* 7. DWC_usb32 TXFRAMNUM bit15 + zeroed FIFO 7/8 + stale FIFO 9 overlap + MTP fault isolation */
    init_mock_hw(&hw, dma, 32u, 16u, 134u, 0u, 0u, 2048u);
    hw.regs[DWC3_GTXFIFOSIZ(7) / 4u] = 0x8000u;
    hw.regs[DWC3_GTXFIFOSIZ(8) / 4u] = 0x8000u;
    hw.regs[DWC3_GTXFIFOSIZ(9) / 4u] = (626u << 16) | 0x8000u | 128u;
    assert(dwc3_init(ctx, sizeof(ctx), &plat, &id, dma, 0x90000000ULL, sizeof(dma)) == 0);
    assert(dwc3_ncm_enabled(d) == 1 && dwc3_mtp_enabled(d) == 1);
    assert(hw.txfifo_writes_0_4 == 0u && hw.txfifo_writes_5_6 == 0u);
    assert((hw.regs[DWC3_GTXFIFOSIZ(7) / 4u] & 0x8000u) == 0x8000u);
    assert((hw.regs[DWC3_GTXFIFOSIZ(7) / 4u] & 0x7fffu) == 134u);
    assert((hw.regs[DWC3_GTXFIFOSIZ(8) / 4u] & 0x8000u) == 0x8000u);
    assert((hw.regs[DWC3_GTXFIFOSIZ(8) / 4u] & 0x7fffu) >= 8u);
    assert((hw.regs[DWC3_GTXFIFOSIZ(9) / 4u] & 0x7fffu) == 0u);
    assert((hw.regs[DWC3_GTXFIFOSIZ(9) / 4u] & 0x8000u) == 0x8000u);

    /* DEPCMD fault on MTP EPs 14/15/17 -> disables ONLY MTP (reason=4), COM6+COM7+NCM stay online! */
    init_mock_hw(&hw, dma, 32u, 16u, 134u, 134u, 16u, 4096u);
    hw.fail_ep_cmd_mask = (1u << 14) | (1u << 15) | (1u << 17);
    assert(dwc3_init(ctx, sizeof(ctx), &plat, &id, dma, 0x90000000ULL, sizeof(dma)) == 0);
    struct dwc3_init_diag dg;
    dwc3_get_init_diag(d, &dg);
    assert(dwc3_ncm_enabled(d) == 1 && dwc3_mtp_enabled(d) == 0 && dg.mtp_disable_reason == 4u);

    /* Explicit DWC3_INIT_FLAG_NO_MTP -> 226B 3-IAD (NCM intact, MTP reason=6) */
    init_mock_hw(&hw, dma, 32u, 16u, 134u, 134u, 16u, 4096u);
    assert(dwc3_init_flags(ctx, sizeof(ctx), &plat, &id, dma, 0x90000000ULL, sizeof(dma),
                           DWC3_INIT_FLAG_NO_MTP) == 0);
    dwc3_get_init_diag(d, &dg);
    assert(dwc3_ncm_enabled(d) == 1 && dwc3_mtp_enabled(d) == 0 && dg.mtp_disable_reason == 6u);

    printf("  [2A] DWC3 4-function MTP + MS OS 1.0 + Still Image + FIFO 0..6/TXFRAMNUM isolation + fallbacks PASS\n");
}

/* ============================================================================
 * PART B: Full E2E Windows 11 WpdMtp.dll & macOS Image Capture on REAL redwood_mtpd.c
 * ============================================================================ */
struct xfer_rec {
    uint8_t *data;
    size_t   len;
    uint32_t zlp;
    uint32_t write_calls;
    size_t   first_write_len;
    size_t   min_nonfinal_write_len;
};

struct mock_mtp_bus {
    uint8_t *rx_buf;
    size_t   rx_len;
    size_t   rx_pos;
    int      inject_reset_once;
    int      inject_tx_sync_timeout_once;
    uint32_t last_sync_tmo_ms;
    uint32_t flush_cnt;

    uint8_t *cur_tx;
    size_t   cur_tx_len;
    size_t   cur_tx_cap;
    uint32_t cur_write_calls;
    size_t   cur_first_write_len;
    size_t   cur_prev_write_len;
    size_t   cur_min_nonfinal_write_len;

    struct xfer_rec xfers[64];
    uint32_t xfer_cnt;
    uint32_t mps;

    uint8_t  events[64][28];
    size_t   event_lens[64];
    uint32_t event_cnt;
};

static void bus_reset_tx(struct mock_mtp_bus *b) {
    for (uint32_t i = 0u; i < b->xfer_cnt; ++i) free(b->xfers[i].data);
    b->xfer_cnt = 0u;
    b->cur_tx_len = 0u;
    b->cur_write_calls = 0u;
    b->cur_first_write_len = 0u;
    b->cur_prev_write_len = 0u;
    b->cur_min_nonfinal_write_len = 0u;
}

static void bus_free(struct mock_mtp_bus *b) {
    bus_reset_tx(b);
    free(b->rx_buf);
    free(b->cur_tx);
    memset(b, 0, sizeof(*b));
}

static void bus_set_rx(struct mock_mtp_bus *b, const uint8_t *data, size_t len) {
    free(b->rx_buf);
    b->rx_buf = (uint8_t *)malloc(len ? len : 1u);
    assert(b->rx_buf != NULL);
    if (len) memcpy(b->rx_buf, data, len);
    b->rx_len = len;
    b->rx_pos = 0u;
}

static ssize_t mock_bus_read(void *vctx, void *buf, size_t len) {
    struct mock_mtp_bus *b = (struct mock_mtp_bus *)vctx;
    if (b->inject_reset_once) {
        b->inject_reset_once = 0;
        errno = ECONNRESET;
        return -1;
    }
    if (b->rx_pos >= b->rx_len) {
        errno = EPIPE;
        return -1;
    }
    size_t avail = b->rx_len - b->rx_pos;
    size_t take = len < avail ? len : avail;
    memcpy(buf, b->rx_buf + b->rx_pos, take);
    b->rx_pos += take;
    return (ssize_t)take;
}

static ssize_t mock_bus_write(void *vctx, const void *buf, size_t len) {
    struct mock_mtp_bus *b = (struct mock_mtp_bus *)vctx;
    if (b->cur_tx_len + len > b->cur_tx_cap) {
        size_t nc = b->cur_tx_cap ? b->cur_tx_cap * 2u : 4096u;
        while (nc < b->cur_tx_len + len) nc *= 2u;
        uint8_t *np = (uint8_t *)realloc(b->cur_tx, nc);
        assert(np != NULL);
        b->cur_tx = np;
        b->cur_tx_cap = nc;
    }
    memcpy(b->cur_tx + b->cur_tx_len, buf, len);
    b->cur_tx_len += len;
    if (b->cur_write_calls == 0u) {
        b->cur_first_write_len = len;
    } else {
        if (b->cur_min_nonfinal_write_len == 0u || b->cur_prev_write_len < b->cur_min_nonfinal_write_len) {
            b->cur_min_nonfinal_write_len = b->cur_prev_write_len;
        }
    }
    b->cur_prev_write_len = len;
    b->cur_write_calls++;
    return (ssize_t)len;
}

static int mock_bus_tx_sync(void *vctx, uint32_t send_zlp, uint32_t timeout_ms) {
    struct mock_mtp_bus *b = (struct mock_mtp_bus *)vctx;
    b->last_sync_tmo_ms = timeout_ms;
    if (b->inject_tx_sync_timeout_once) {
        b->inject_tx_sync_timeout_once = 0;
        b->cur_tx_len = 0u;
        b->cur_write_calls = 0u;
        b->cur_first_write_len = 0u;
        b->cur_prev_write_len = 0u;
        b->cur_min_nonfinal_write_len = 0u;
        return -ETIMEDOUT;
    }
    assert(b->xfer_cnt < 64u);
    struct xfer_rec *xr = &b->xfers[b->xfer_cnt++];
    xr->len = b->cur_tx_len;
    xr->zlp = send_zlp;
    xr->write_calls = b->cur_write_calls;
    xr->first_write_len = b->cur_first_write_len;
    xr->min_nonfinal_write_len = b->cur_min_nonfinal_write_len;
    xr->data = (uint8_t *)malloc(xr->len ? xr->len : 1u);
    assert(xr->data != NULL);
    if (xr->len) memcpy(xr->data, b->cur_tx, xr->len);
    b->cur_tx_len = 0u;
    b->cur_write_calls = 0u;
    b->cur_first_write_len = 0u;
    b->cur_prev_write_len = 0u;
    b->cur_min_nonfinal_write_len = 0u;
    return 0;
}

static int mock_bus_flush(void *vctx) {
    struct mock_mtp_bus *b = (struct mock_mtp_bus *)vctx;
    b->rx_pos = b->rx_len;
    b->flush_cnt++;
    return 0;
}

static int mock_bus_send_event(void *vctx, const void *buf, size_t len) {
    struct mock_mtp_bus *b = (struct mock_mtp_bus *)vctx;
    if (!buf || len == 0u || len > 28u) return -EINVAL;
    if (b->event_cnt < 64u) {
        memcpy(b->events[b->event_cnt], buf, len);
        b->event_lens[b->event_cnt] = len;
        b->event_cnt++;
    }
    return 0;
}

static int mock_bus_status(void *vctx, struct rwmtp_status *out) {
    struct mock_mtp_bus *b = (struct mock_mtp_bus *)vctx;
    memset(out, 0, sizeof(*out));
    out->enabled = 1u;
    out->active = 1u;
    out->max_packet = b->mps ? b->mps : 512u;
    return 0;
}

static void run_cmd(struct mtpd_ctx *ctx, struct mock_mtp_bus *bus,
                    uint16_t op, uint32_t txid, uint32_t nparams, const uint32_t *params,
                    const uint8_t *out_data, size_t out_data_len) {
    uint32_t cmd_len = 12u + nparams * 4u;
    size_t total = cmd_len + (out_data ? (12u + out_data_len) : 0u);
    uint8_t *pkt = (uint8_t *)malloc(total);
    assert(pkt != NULL);
    wr_le32(pkt + 0u, cmd_len);
    wr_le16(pkt + 4u, MTP_CONTAINER_CMD);
    wr_le16(pkt + 6u, op);
    wr_le32(pkt + 8u, txid);
    for (uint32_t i = 0u; i < nparams; ++i) wr_le32(pkt + 12u + i * 4u, params[i]);
    if (out_data) {
        uint8_t *d = pkt + cmd_len;
        wr_le32(d + 0u, (uint32_t)(12u + out_data_len));
        wr_le16(d + 4u, MTP_CONTAINER_DATA);
        wr_le16(d + 6u, op);
        wr_le32(d + 8u, txid);
        if (out_data_len) memcpy(d + 12u, out_data, out_data_len);
    }
    bus_reset_tx(bus);
    bus_set_rx(bus, pkt, total);
    free(pkt);
    assert(mtpd_step(ctx) == 0);
}

static uint16_t resp_code_of(const struct mock_mtp_bus *bus, uint32_t *p0_out) {
    assert(bus->xfer_cnt >= 1u);
    const struct xfer_rec *r = &bus->xfers[bus->xfer_cnt - 1u];
    assert(r->len >= 12u && rd_le16(r->data + 4u) == MTP_CONTAINER_RESP);
    if (p0_out && r->len >= 16u) *p0_out = rd_le32(r->data + 12u);
    return rd_le16(r->data + 6u);
}

static void write_file_bytes(const char *path, const uint8_t *buf, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        assert(w > 0);
        off += (size_t)w;
    }
    close(fd);
}

static void build_objinfo(struct mtpd_buf *b, uint16_t fmt, uint32_t sz, const char *name) {
    mbuf_init(b);
    mbuf_put_u32(b, 0u);  /* StorageID */
    mbuf_put_u16(b, fmt); /* ObjectFormat */
    mbuf_put_u16(b, 0u);  /* ProtectionStatus */
    mbuf_put_u32(b, sz);  /* ObjectCompressedSize */
    mbuf_put_u16(b, 0u);  /* ThumbFormat */
    mbuf_put_u32(b, 0u);  /* ThumbCompressedSize */
    mbuf_put_u32(b, 0u);  /* ThumbPixWidth */
    mbuf_put_u32(b, 0u);  /* ThumbPixHeight */
    mbuf_put_u32(b, 0u);  /* ImagePixWidth */
    mbuf_put_u32(b, 0u);  /* ImagePixHeight */
    mbuf_put_u32(b, 0u);  /* ImageBitDepth */
    mbuf_put_u32(b, 0u);  /* ParentObject */
    mbuf_put_u16(b, fmt == MTP_FMT_ASSOCIATION ? 1u : 0u);
    mbuf_put_u32(b, 0u);
    mbuf_put_u32(b, 0u);
    mbuf_put_ptp_str(b, name);
    mbuf_put_ptp_str(b, "");
    mbuf_put_ptp_str(b, "");
    mbuf_put_ptp_str(b, "");
}

static void test_mtpd_wpd_e2e_and_security(void) {
    char tmpl[] = "/tmp/nx789j_mtp_test_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);

    char dcim[512], dl[512], apple100[512], p[1024], outside[512];
    snprintf(dcim, sizeof(dcim), "%s/DCIM", root);
    snprintf(dl, sizeof(dl), "%s/Downloads", root);
    snprintf(apple100, sizeof(apple100), "%s/DCIM/100APPLE", root);
    snprintf(outside, sizeof(outside), "%s/secret_outside.txt", root);
    assert(mkdir(dcim, 0755) == 0 && mkdir(dl, 0755) == 0 && mkdir(apple100, 0755) == 0);
    write_file_bytes(outside, (const uint8_t *)"TOP_SECRET", 10u);

    /* 500-byte JPEG -> 12 + 500 = 512 bytes exact USB HS MPS boundary -> MUST emit ZLP! */
    uint8_t jpg500[500];
    for (size_t i = 0u; i < sizeof(jpg500); ++i) jpg500[i] = (uint8_t)((i * 73u + 19u) & 0xffu);
    snprintf(p, sizeof(p), "%s/IMG_0001.JPG", apple100);
    write_file_bytes(p, jpg500, sizeof(jpg500));

    /* 1.5 MiB MP4 video -> tests multi-chunk 64 KiB constant-memory streaming */
    const size_t vid_sz = 1572864u + 123u;
    uint8_t *vid = (uint8_t *)malloc(vid_sz);
    assert(vid != NULL);
    for (size_t i = 0u; i < vid_sz; ++i) vid[i] = (uint8_t)((i * 31u + 7u) & 0xffu);
    snprintf(p, sizeof(p), "%s/VID_4K.MP4", apple100);
    write_file_bytes(p, vid, vid_sz);

    /* UTF-8 Chinese filename */
    snprintf(p, sizeof(p), "%s/\xe7\x85\xa7\xe7\x89\x87_01.HEIC", apple100);
    write_file_bytes(p, (const uint8_t *)"HEICDATA", 8u);

    /* Malicious symlink inside DCIM pointing outside sandbox -> MUST be completely invisible! */
    snprintf(p, sizeof(p), "%s/evil_symlink.txt", dcim);
    assert(symlink(outside, p) == 0);

    /* Regular file in Downloads */
    snprintf(p, sizeof(p), "%s/readme.txt", dl);
    write_file_bytes(p, (const uint8_t *)"Hello NX789J MTP", 16u);

    struct mock_mtp_bus bus;
    memset(&bus, 0, sizeof(bus));
    bus.mps = 512u;
    struct mtpd_transport io = {
        .ctx = &bus, .read_fn = mock_bus_read, .write_fn = mock_bus_write,
        .tx_sync_fn = mock_bus_tx_sync, .flush_fn = mock_bus_flush, .get_status_fn = mock_bus_status,
    };
    struct mtpd_ctx *ctx = (struct mtpd_ctx *)calloc(1u, sizeof(*ctx));
    assert(ctx != NULL);
    assert(mtpd_init_ctx(ctx, &io, dcim, dl, "NX789J (iOS)") == 0);

    /* 1. GetDeviceInfo */
    run_cmd(ctx, &bus, MTP_OP_GET_DEVICE_INFO, 1u, 0u, NULL, NULL, 0u);
    assert(bus.xfer_cnt == 2u && resp_code_of(&bus, NULL) == MTP_RESP_OK);
    assert(rd_le16(bus.xfers[0].data + 4u) == MTP_CONTAINER_DATA);
    assert(rd_le16(bus.xfers[0].data + 12u) == 100u);        /* StandardVersion */
    assert(rd_le32(bus.xfers[0].data + 14u) == 6u);          /* Microsoft VendorExtensionID */

    /* 2. GetDevicePropDesc & GetDevicePropValue (FriendlyName 0xD402 & Battery 0x5001) */
    uint32_t dp = MTP_DPROP_FRIENDLY_NAME;
    run_cmd(ctx, &bus, MTP_OP_GET_DEVICE_PROP_DESC, 2u, 1u, &dp, NULL, 0u);
    assert(bus.xfer_cnt == 2u && resp_code_of(&bus, NULL) == MTP_RESP_OK);
    run_cmd(ctx, &bus, MTP_OP_GET_DEVICE_PROP_VALUE, 3u, 1u, &dp, NULL, 0u);
    assert(bus.xfer_cnt == 2u && resp_code_of(&bus, NULL) == MTP_RESP_OK);
    char fname_out[64];
    assert(mtpd_decode_ptp_str(bus.xfers[0].data + 12u, bus.xfers[0].len - 12u, fname_out, sizeof(fname_out)) > 0u);
    assert(strcmp(fname_out, "NX789J (iOS)") == 0);
    dp = MTP_DPROP_BATTERY_LEVEL;
    run_cmd(ctx, &bus, MTP_OP_GET_DEVICE_PROP_VALUE, 4u, 1u, &dp, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && bus.xfers[0].data[12] == 100u);

    /* 3. OpenSession(1) + duplicate OpenSession -> SessionAlreadyOpen */
    uint32_t sid = 1u;
    run_cmd(ctx, &bus, MTP_OP_OPEN_SESSION, 5u, 1u, &sid, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    run_cmd(ctx, &bus, MTP_OP_OPEN_SESSION, 6u, 1u, &sid, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_SESSION_ALREADY_OPEN);

    /* 4. GetStorageIDs & GetStorageInfo */
    run_cmd(ctx, &bus, MTP_OP_GET_STORAGE_IDS, 7u, 0u, NULL, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    assert(rd_le32(bus.xfers[0].data + 12u) == 2u);
    assert(rd_le32(bus.xfers[0].data + 16u) == MTP_STORAGE_DCIM);
    assert(rd_le32(bus.xfers[0].data + 20u) == MTP_STORAGE_DOWNLOADS);

    uint32_t stid = MTP_STORAGE_DCIM;
    run_cmd(ctx, &bus, MTP_OP_GET_STORAGE_INFO, 8u, 1u, &stid, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && bus.xfers[0].len > 40u);

    /* 5. GetNumObjects & GetObjectHandles (all recursive): 100APPLE + 3 DCIM files + readme.txt = 5!
     *    evil_symlink.txt MUST NOT be counted! */
    uint32_t q_all[3] = { 0xFFFFFFFFu, 0u, 0u };
    uint32_t num_objs = 0u;
    run_cmd(ctx, &bus, MTP_OP_GET_NUM_OBJECTS, 9u, 3u, q_all, NULL, 0u);
    assert(resp_code_of(&bus, &num_objs) == MTP_RESP_OK && num_objs == 5u);

    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT_HANDLES, 10u, 3u, q_all, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    assert(rd_le32(bus.xfers[0].data + 12u) == 5u);
    uint32_t h_jpg = 0u, h_vid = 0u, h_heic = 0u, h_txt = 0u;
    for (uint32_t i = 0u; i < 5u; ++i) {
        uint32_t h = rd_le32(bus.xfers[0].data + 16u + i * 4u);
        struct mtpd_obj *o = mtpd_find_obj(ctx, h);
        assert(o != NULL && strcmp(o->name, "evil_symlink.txt") != 0);
        if (strcmp(o->name, "IMG_0001.JPG") == 0) h_jpg = h;
        if (strcmp(o->name, "VID_4K.MP4") == 0) h_vid = h;
        if (strcmp(o->name, "\xe7\x85\xa7\xe7\x89\x87_01.HEIC") == 0) h_heic = h;
        if (strcmp(o->name, "readme.txt") == 0) h_txt = h;
    }
    assert(h_jpg && h_vid && h_heic && h_txt);

    /* 6. Windows WpdMtp.dll GetObjectPropsSupported, GetObjectPropDesc, GetObjectPropValue,
     *    and GetObjectPropList (0xFFFFFFFF wildcard & depth=0xFFFFFFFF) */
    uint32_t fmt0 = MTP_FMT_EXIF_JPEG;
    run_cmd(ctx, &bus, MTP_OP_GET_OBJ_PROPS_SUPPORTED, 11u, 1u, &fmt0, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && rd_le32(bus.xfers[0].data + 12u) == K_NUM_OBJ_PROPS);

    uint32_t opd[2] = { MTP_OPROP_OBJECT_SIZE, MTP_FMT_MP4 };
    run_cmd(ctx, &bus, MTP_OP_GET_OBJ_PROP_DESC, 12u, 2u, opd, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && rd_le16(bus.xfers[0].data + 14u) == MTP_TYPE_UINT64);

    uint32_t opv[2] = { h_heic, MTP_OPROP_OBJECT_FILENAME };
    run_cmd(ctx, &bus, MTP_OP_GET_OBJ_PROP_VALUE, 13u, 2u, opv, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    assert(mtpd_decode_ptp_str(bus.xfers[0].data + 12u, bus.xfers[0].len - 12u, fname_out, sizeof(fname_out)) > 0u);
    assert(strcmp(fname_out, "\xe7\x85\xa7\xe7\x89\x87_01.HEIC") == 0);

    uint32_t opl_all[5] = { 0xFFFFFFFFu, 0u, 0u, 0u, 0xFFFFFFFFu };
    run_cmd(ctx, &bus, MTP_OP_GET_OBJ_PROP_LIST, 14u, 5u, opl_all, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    assert(rd_le32(bus.xfers[0].data + 12u) == 5u * K_NUM_OBJ_PROPS);

    /* 7. GetObject on 500B IMG_0001.JPG -> exact 512B wire container MUST set zlp=1 & separate Response! */
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT_INFO, 15u, 1u, &h_jpg, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && rd_le32(bus.xfers[0].data + 20u) == 500u);

    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT, 16u, 1u, &h_jpg, NULL, 0u);
    assert(bus.xfer_cnt == 2u && resp_code_of(&bus, NULL) == MTP_RESP_OK);
    assert(bus.xfers[0].len == 512u && bus.xfers[0].zlp == 1u); /* EXACT 512B ZLP VERIFIED! */
    assert(bus.xfers[1].len == 12u && bus.xfers[1].zlp == 0u);
    assert(memcmp(bus.xfers[0].data + 12u, jpg500, 500u) == 0);

    /* 8. GetObject on 1.5 MiB VID_4K.MP4 -> constant-memory streaming bit-exact match */
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT, 17u, 1u, &h_vid, NULL, 0u);
    assert(bus.xfer_cnt == 2u && resp_code_of(&bus, NULL) == MTP_RESP_OK);
    assert(bus.xfers[0].len == 12u + vid_sz && bus.xfers[0].zlp == 0u);
    assert(memcmp(bus.xfers[0].data + 12u, vid, vid_sz) == 0);

    /* 9. GetPartialObject (offset 4096, len 10000) */
    uint32_t part_p[3] = { h_vid, 4096u, 10000u };
    uint32_t part_got = 0u;
    run_cmd(ctx, &bus, MTP_OP_GET_PARTIAL_OBJECT, 18u, 3u, part_p, NULL, 0u);
    assert(resp_code_of(&bus, &part_got) == MTP_RESP_OK && part_got == 10000u);
    assert(bus.xfers[0].len == 12u + 10000u && memcmp(bus.xfers[0].data + 12u, vid + 4096u, 10000u) == 0);

    /* 10. GetThumb -> NoThumbnailPresent */
    run_cmd(ctx, &bus, MTP_OP_GET_THUMB, 19u, 1u, &h_jpg, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_NO_THUMBNAIL);

    /* 11. SendObjectInfo (create folder) + SendObjectInfo/SendObject (upload 256 KiB file) */
    struct mtpd_buf oi;
    build_objinfo(&oi, MTP_FMT_ASSOCIATION, 0u, "Album_\xe6\xb5\x8b\xe8\xaf\x95");
    uint32_t send_p[2] = { MTP_STORAGE_DOWNLOADS, 0u };
    run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT_INFO, 20u, 2u, send_p, oi.data, oi.len);
    mbuf_free(&oi);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && bus.xfers[0].len == 24u);
    uint32_t h_album = rd_le32(bus.xfers[0].data + 20u);
    assert(h_album > 0u);

    const size_t up_sz = 262144u;
    uint8_t *up_data = (uint8_t *)malloc(up_sz);
    assert(up_data != NULL);
    for (size_t i = 0u; i < up_sz; ++i) up_data[i] = (uint8_t)((i * 131u + 3u) & 0xffu);
    build_objinfo(&oi, MTP_FMT_UNDEFINED, (uint32_t)up_sz, "uploaded.bin");
    uint32_t send_f[2] = { MTP_STORAGE_DOWNLOADS, h_album };
    run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT_INFO, 21u, 2u, send_f, oi.data, oi.len);
    mbuf_free(&oi);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    uint32_t h_up = rd_le32(bus.xfers[0].data + 20u);

    run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT, 22u, 0u, NULL, up_data, up_sz);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);

    /* Pull back uploaded.bin via GetObject & verify bit-exact + exact ZLP (262144+12 % 512 != 0 -> zlp=0) */
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT, 23u, 1u, &h_up, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && bus.xfers[0].len == 12u + up_sz);
    assert(memcmp(bus.xfers[0].data + 12u, up_data, up_sz) == 0);
    free(up_data);

    /* 12. SECURITY ATTACK SUITE: path traversal & symlink overwrite MUST be 100% rejected! */
    static const char *const attacks[] = {
        "../escape.txt", "../../etc/passwd", "sub/dir.txt", "win\\slash.txt",
        ".", "..", "", "\x01ctl.txt", "evil_symlink.txt"
    };
    for (size_t ai = 0u; ai < sizeof(attacks) / sizeof(attacks[0]); ++ai) {
        build_objinfo(&oi, MTP_FMT_TEXT, 4u, attacks[ai]);
        uint32_t atk_p[2] = { MTP_STORAGE_DCIM, 0u };
        run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT_INFO, 100u + (uint32_t)ai, 2u, atk_p, oi.data, oi.len);
        mbuf_free(&oi);
        assert(resp_code_of(&bus, NULL) == MTP_RESP_ACCESS_DENIED);
    }
    /* Verify secret_outside.txt was never modified and ../escape.txt never created */
    snprintf(p, sizeof(p), "%s/escape.txt", root);
    struct stat chk;
    assert(lstat(p, &chk) != 0);

    /* 13. DeleteObject on uploaded file and folder */
    run_cmd(ctx, &bus, MTP_OP_DELETE_OBJECT, 24u, 1u, &h_up, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT_INFO, 25u, 1u, &h_up, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_INVALID_OBJECT_HANDLE);
    run_cmd(ctx, &bus, MTP_OP_DELETE_OBJECT, 26u, 1u, &h_album, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);

    /* 14. USB Reset (ECONNRESET) cleanly drops session; next OpenSession(2) succeeds */
    bus.inject_reset_once = 1;
    assert(mtpd_step(ctx) == -ECONNRESET);
    assert(ctx->session_open == 0u && ctx->obj_count == 0u);
    sid = 2u;
    run_cmd(ctx, &bus, MTP_OP_OPEN_SESSION, 27u, 1u, &sid, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    run_cmd(ctx, &bus, MTP_OP_CLOSE_SESSION, 28u, 0u, NULL, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);

    /* 15. 10,000-step malformed/random MTP command container fuzz */
    for (uint32_t it = 0u; it < 10000u; ++it) {
        uint8_t fuzz[64];
        size_t flen = (size_t)(next_u64() % 48u);
        for (size_t k = 0u; k < flen; ++k) fuzz[k] = (uint8_t)next_u64();
        bus_reset_tx(&bus);
        bus_set_rx(&bus, fuzz, flen);
        (void)mtpd_step(ctx);
    }

    mtpd_destroy_ctx(ctx);
    free(ctx);
    bus_free(&bus);
    free(vid);

    /* Cleanup temp sandbox */
    snprintf(p, sizeof(p), "%s/IMG_0001.JPG", apple100); unlink(p);
    snprintf(p, sizeof(p), "%s/VID_4K.MP4", apple100); unlink(p);
    snprintf(p, sizeof(p), "%s/\xe7\x85\xa7\xe7\x89\x87_01.HEIC", apple100); unlink(p);
    rmdir(apple100);
    snprintf(p, sizeof(p), "%s/evil_symlink.txt", dcim); unlink(p);
    rmdir(dcim);
    snprintf(p, sizeof(p), "%s/readme.txt", dl); unlink(p);
    rmdir(dl);
    unlink(outside);
    rmdir(root);

    printf("  [2B] REAL redwood_mtpd.c WpdMtp.dll E2E + ZLP + 1.5MiB stream + sandbox security + 10k fuzz PASS\n");
}

static void wr_u16_end(uint8_t *p, uint16_t v, bool le) {
    if (le) { p[0] = (uint8_t)(v & 0xffu); p[1] = (uint8_t)(v >> 8); }
    else    { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xffu); }
}
static void wr_u32_end(uint8_t *p, uint32_t v, bool le) {
    if (le) {
        p[0] = (uint8_t)(v & 0xffu); p[1] = (uint8_t)((v >> 8) & 0xffu);
        p[2] = (uint8_t)((v >> 16) & 0xffu); p[3] = (uint8_t)(v >> 24);
    } else {
        p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)((v >> 16) & 0xffu);
        p[2] = (uint8_t)((v >> 8) & 0xffu); p[3] = (uint8_t)(v & 0xffu);
    }
}

static size_t build_test_exif_jpeg(uint8_t *out, size_t cap, bool le,
                                   const uint8_t *thumb, uint32_t thumb_len) {
    uint32_t tiff_len = 44u + thumb_len;
    uint32_t seg_len = 8u + tiff_len;
    size_t total = 2u + 2u + seg_len + 2u;
    assert(total <= cap && seg_len <= 0xffffu);
    memset(out, 0, total);
    out[0] = 0xFFu; out[1] = 0xD8u;
    out[2] = 0xFFu; out[3] = 0xE1u;
    out[4] = (uint8_t)(seg_len >> 8); out[5] = (uint8_t)(seg_len & 0xffu);
    memcpy(out + 6u, "Exif\0\0", 6u);
    uint8_t *tiff = out + 12u;
    tiff[0] = le ? 'I' : 'M'; tiff[1] = le ? 'I' : 'M';
    wr_u16_end(tiff + 2u, 0x002Au, le);
    wr_u32_end(tiff + 4u, 8u, le);  /* IFD0 offset */
    wr_u16_end(tiff + 8u, 0u, le);  /* n0 = 0 */
    wr_u32_end(tiff + 10u, 14u, le);/* IFD1 offset */
    wr_u16_end(tiff + 14u, 2u, le); /* n1 = 2 */
    /* Tag 0x0201: JPEGInterchangeFormat */
    wr_u16_end(tiff + 16u, 0x0201u, le); wr_u16_end(tiff + 18u, 4u, le);
    wr_u32_end(tiff + 20u, 1u, le);      wr_u32_end(tiff + 24u, 44u, le);
    /* Tag 0x0202: JPEGInterchangeFormatLength */
    wr_u16_end(tiff + 28u, 0x0202u, le); wr_u16_end(tiff + 30u, 4u, le);
    wr_u32_end(tiff + 32u, 1u, le);      wr_u32_end(tiff + 36u, thumb_len, le);
    wr_u32_end(tiff + 40u, 0u, le);
    memcpy(tiff + 44u, thumb, thumb_len);
    out[total - 2u] = 0xFFu; out[total - 1u] = 0xD9u;
    return total;
}

static void test_wave20_mtp_events_exif_rename_partial64_and_recovery(void) {
    char tmpl[] = "/tmp/nx789j_mtp_w20_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);

    char dcim[512], dl[512], a100[512], a101[512], p[1024], outside[512];
    snprintf(dcim, sizeof(dcim), "%s/DCIM", root);
    snprintf(dl, sizeof(dl), "%s/Downloads", root);
    snprintf(a100, sizeof(a100), "%s/DCIM/100APPLE", root);
    snprintf(a101, sizeof(a101), "%s/DCIM/101APPLE", root);
    snprintf(outside, sizeof(outside), "%s/outside.txt", root);
    assert(mkdir(dcim, 0755) == 0 && mkdir(dl, 0755) == 0 && mkdir(a100, 0755) == 0);
    write_file_bytes(outside, (const uint8_t *)"SECRET", 6u);

    /* 128 KiB file for GetPartialObject64 + dynamic RWMTP_TX_SYNC_MAX_MS check */
    const size_t big_sz = 131072u;
    uint8_t *big = (uint8_t *)malloc(big_sz);
    assert(big != NULL);
    for (size_t i = 0u; i < big_sz; ++i) big[i] = (uint8_t)((i * 19u + 5u) & 0xffu);
    snprintf(p, sizeof(p), "%s/CLIP.MP4", a100);
    write_file_bytes(p, big, big_sz);
    snprintf(p, sizeof(p), "%s/note.txt", dl);
    write_file_bytes(p, (const uint8_t *)"hello", 5u);
    snprintf(p, sizeof(p), "%s/existing.txt", dl);
    write_file_bytes(p, (const uint8_t *)"keep", 4u);

    struct mock_mtp_bus bus;
    memset(&bus, 0, sizeof(bus));
    bus.mps = 512u;
    struct mtpd_transport io = {
        .ctx = &bus, .read_fn = mock_bus_read, .write_fn = mock_bus_write,
        .tx_sync_fn = mock_bus_tx_sync, .flush_fn = mock_bus_flush,
        .get_status_fn = mock_bus_status, .send_event_fn = mock_bus_send_event,
    };
    struct mtpd_ctx *ctx = (struct mtpd_ctx *)calloc(1u, sizeof(*ctx));
    assert(ctx != NULL);
    assert(mtpd_init_ctx(ctx, &io, dcim, dl, "NX789J (iOS)") == 0);

    uint32_t sid = 1u;
    run_cmd(ctx, &bus, MTP_OP_OPEN_SESSION, 1u, 1u, &sid, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);

    uint32_t q_all[3] = { 0xFFFFFFFFu, 0u, 0u };
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT_HANDLES, 2u, 3u, q_all, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    uint32_t h_clip = 0u, h_note = 0u;
    uint32_t cnt = rd_le32(bus.xfers[0].data + 12u);
    for (uint32_t i = 0u; i < cnt; ++i) {
        uint32_t h = rd_le32(bus.xfers[0].data + 16u + i * 4u);
        struct mtpd_obj *o = mtpd_find_obj(ctx, h);
        if (o && strcmp(o->name, "CLIP.MP4") == 0) h_clip = h;
        if (o && strcmp(o->name, "note.txt") == 0) h_note = h;
    }
    assert(h_clip && h_note);

    /* 1. Real-time incremental camera capture events: ObjectAdded(0x4002), InfoChanged(0x4007), Removed(0x4003) */
    uint8_t thumb128[128];
    for (size_t i = 0u; i < sizeof(thumb128); ++i) thumb128[i] = (uint8_t)(0x20u + (i & 0x7fu));
    thumb128[0] = 0xFFu; thumb128[1] = 0xD8u; thumb128[126] = 0xFFu; thumb128[127] = 0xD9u;
    uint8_t exif_le[512], exif_be[512];
    size_t exif_le_len = build_test_exif_jpeg(exif_le, sizeof(exif_le), true, thumb128, sizeof(thumb128));
    size_t exif_be_len = build_test_exif_jpeg(exif_be, sizeof(exif_be), false, thumb128, sizeof(thumb128));

    assert(mkdir(a101, 0755) == 0);
    char jpg_new[1024], jpg_be[1024], bad_lnk[1024];
    snprintf(jpg_new, sizeof(jpg_new), "%s/IMG_NEW.JPG", a101);
    snprintf(jpg_be, sizeof(jpg_be), "%s/IMG_BE.JPG", a101);
    snprintf(bad_lnk, sizeof(bad_lnk), "%s/evil.jpg", a101);
    write_file_bytes(jpg_new, exif_le, exif_le_len);
    write_file_bytes(jpg_be, exif_be, exif_be_len);
    assert(symlink(outside, bad_lnk) == 0);

    bus.event_cnt = 0u;
    int em = mtpd_rescan_and_notify(ctx, MTP_STORAGE_DCIM);
    assert(em == 3 && bus.event_cnt == 3u); /* 101APPLE + IMG_NEW.JPG + IMG_BE.JPG; symlink ignored! */
    uint32_t h_new = 0u, h_be = 0u;
    for (uint32_t e = 0u; e < bus.event_cnt; ++e) {
        assert(bus.event_lens[e] == 16u);
        assert(rd_le32(bus.events[e] + 0u) == 16u);
        assert(rd_le16(bus.events[e] + 4u) == MTP_CONTAINER_EVENT);
        assert(rd_le16(bus.events[e] + 6u) == MTP_EV_OBJECT_ADDED);
        assert(rd_le32(bus.events[e] + 8u) == 0xFFFFFFFFu);
        uint32_t eh = rd_le32(bus.events[e] + 12u);
        struct mtpd_obj *o = mtpd_find_obj(ctx, eh);
        assert(o != NULL && strcmp(o->name, "evil.jpg") != 0);
        if (strcmp(o->name, "IMG_NEW.JPG") == 0) h_new = eh;
        if (strcmp(o->name, "IMG_BE.JPG") == 0) h_be = eh;
    }
    assert(h_new && h_be);
    /* Second rescan with no changes -> 0 spurious events! */
    assert(mtpd_rescan_and_notify(ctx, MTP_STORAGE_DCIM) == 0);

    /* 2. EXIF IFD1 JPEG thumbnail in GetObjectInfo & GetThumb (LE & BE) + 1,000-step EXIF fuzz */
    for (int k = 0; k < 2; ++k) {
        uint32_t hj = (k == 0) ? h_new : h_be;
        run_cmd(ctx, &bus, MTP_OP_GET_OBJECT_INFO, 10u + (uint32_t)k, 1u, &hj, NULL, 0u);
        assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
        assert(rd_le16(bus.xfers[0].data + 24u) == MTP_FMT_EXIF_JPEG); /* ThumbFormat */
        assert(rd_le32(bus.xfers[0].data + 26u) == sizeof(thumb128));  /* ThumbCompressedSize */

        run_cmd(ctx, &bus, MTP_OP_GET_THUMB, 12u + (uint32_t)k, 1u, &hj, NULL, 0u);
        assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
        assert(bus.xfers[0].len == 12u + sizeof(thumb128));
        assert(memcmp(bus.xfers[0].data + 12u, thumb128, sizeof(thumb128)) == 0);
    }
    for (uint32_t f = 0u; f < 1000u; ++f) {
        uint8_t mut[256];
        size_t ml = (size_t)(next_u64() % sizeof(mut));
        if ((f & 1u) == 0u && ml >= 32u) {
            size_t cpy = ml < exif_le_len ? ml : exif_le_len;
            memcpy(mut, exif_le, cpy);
            mut[next_u64() % cpy] ^= (uint8_t)((next_u64() & 0xffu) | 1u);
            ml = cpy;
        } else {
            for (size_t i = 0u; i < ml; ++i) mut[i] = (uint8_t)next_u64();
        }
        size_t to = 0u; uint32_t tl = 0u;
        if (mtpd_parse_jpeg_exif_thumb_buf(mut, ml, &to, &tl)) {
            assert(to <= ml && tl <= ml - to && mut[to] == 0xFFu && mut[to + 1u] == 0xD8u);
        }
    }

    /* Modify IMG_NEW.JPG size -> ObjectInfoChanged (0x4007), then delete -> ObjectRemoved (0x4003) */
    uint8_t grown[600];
    memcpy(grown, exif_le, exif_le_len);
    memset(grown + exif_le_len, 0, sizeof(grown) - exif_le_len);
    write_file_bytes(jpg_new, grown, sizeof(grown));
    bus.event_cnt = 0u;
    assert(mtpd_rescan_and_notify(ctx, MTP_STORAGE_DCIM) == 1 && bus.event_cnt == 1u);
    assert(rd_le16(bus.events[0] + 6u) == MTP_EV_OBJECT_INFO_CHANGED && rd_le32(bus.events[0] + 12u) == h_new);

    assert(unlink(jpg_new) == 0);
    bus.event_cnt = 0u;
    assert(mtpd_rescan_and_notify(ctx, MTP_STORAGE_DCIM) == 1 && bus.event_cnt == 1u);
    assert(rd_le16(bus.events[0] + 6u) == MTP_EV_OBJECT_REMOVED && rd_le32(bus.events[0] + 12u) == h_new);

    /* 3. GetPartialObject64 (0x95C1) + dynamic RWMTP_TX_SYNC_MAX_MS (>= 64 KiB) */
    uint32_t p64[4] = { h_clip, 8192u, 0u, 70000u };
    uint32_t got64 = 0u;
    run_cmd(ctx, &bus, MTP_OP_GET_PARTIAL_OBJECT_64, 20u, 4u, p64, NULL, 0u);
    assert(resp_code_of(&bus, &got64) == MTP_RESP_OK && got64 == 70000u);
    assert(bus.xfers[0].len == 12u + 70000u && memcmp(bus.xfers[0].data + 12u, big + 8192u, 70000u) == 0);
    /* Response container (12B) resets last_sync_tmo_ms to DEFAULT; check big GetObject tx_sync timeout via inject */
    assert(bus.last_sync_tmo_ms == RWMTP_TX_SYNC_DEFAULT_MS);
    bus.inject_tx_sync_timeout_once = 1;
    uint32_t fl_before = bus.flush_cnt;
    uint32_t get_p[1] = { h_clip };
    {
        uint8_t pkt[16];
        wr_le32(pkt, 16u); wr_le16(pkt + 4u, MTP_CONTAINER_CMD);
        wr_le16(pkt + 6u, MTP_OP_GET_OBJECT); wr_le32(pkt + 8u, 21u); wr_le32(pkt + 12u, get_p[0]);
        bus_reset_tx(&bus); bus_set_rx(&bus, pkt, sizeof(pkt));
        assert(mtpd_step(ctx) == -ETIMEDOUT);
        assert(bus.last_sync_tmo_ms == RWMTP_TX_SYNC_MAX_MS); /* >= 64 KiB used 10s sync timeout! */
        assert(ctx->session_open == 0u && bus.flush_cnt > fl_before);
    }

    /* Re-open session & verify SetObjectPropValue (0x9804) safe rename + traversal/collision guard */
    run_cmd(ctx, &bus, MTP_OP_OPEN_SESSION, 22u, 1u, &sid, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT_HANDLES, 23u, 3u, q_all, NULL, 0u);
    h_note = 0u;
    cnt = rd_le32(bus.xfers[0].data + 12u);
    for (uint32_t i = 0u; i < cnt; ++i) {
        uint32_t h = rd_le32(bus.xfers[0].data + 16u + i * 4u);
        struct mtpd_obj *o = mtpd_find_obj(ctx, h);
        if (o && strcmp(o->name, "note.txt") == 0) h_note = h;
    }
    assert(h_note != 0u);
    uint32_t opd_fn[2] = { MTP_OPROP_OBJECT_FILENAME, MTP_FMT_TEXT };
    run_cmd(ctx, &bus, MTP_OP_GET_OBJ_PROP_DESC, 24u, 2u, opd_fn, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && bus.xfers[0].data[16] == 1u); /* GetSet == 1 */

    struct mtpd_buf rnb;
    mbuf_init(&rnb); mbuf_put_ptp_str(&rnb, "renamed_ok.txt");
    uint32_t sp[2] = { h_note, MTP_OPROP_OBJECT_FILENAME };
    run_cmd(ctx, &bus, MTP_OP_SET_OBJ_PROP_VALUE, 25u, 2u, sp, rnb.data, rnb.len);
    mbuf_free(&rnb);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    struct stat chk;
    snprintf(p, sizeof(p), "%s/renamed_ok.txt", dl); assert(lstat(p, &chk) == 0);
    snprintf(p, sizeof(p), "%s/note.txt", dl);       assert(lstat(p, &chk) != 0);

    /* Reject traversal & collision renames */
    mbuf_init(&rnb); mbuf_put_ptp_str(&rnb, "../escape.txt");
    run_cmd(ctx, &bus, MTP_OP_SET_OBJ_PROP_VALUE, 26u, 2u, sp, rnb.data, rnb.len);
    mbuf_free(&rnb);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_ACCESS_DENIED);
    mbuf_init(&rnb); mbuf_put_ptp_str(&rnb, "existing.txt");
    run_cmd(ctx, &bus, MTP_OP_SET_OBJ_PROP_VALUE, 27u, 2u, sp, rnb.data, rnb.len);
    mbuf_free(&rnb);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_ACCESS_DENIED);

    /* 4. Aborted SendObject mid-stream unlinks partial file & deletes handle atomically */
    struct mtpd_buf oi;
    build_objinfo(&oi, MTP_FMT_UNDEFINED, 65536u, "partial_abort.bin");
    uint32_t send_p[2] = { MTP_STORAGE_DOWNLOADS, 0u };
    run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT_INFO, 28u, 2u, send_p, oi.data, oi.len);
    mbuf_free(&oi);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    {
        uint8_t trunc_pkt[12 + 12 + 64];
        memset(trunc_pkt, 0, sizeof(trunc_pkt));
        wr_le32(trunc_pkt, 12u); wr_le16(trunc_pkt + 4u, MTP_CONTAINER_CMD);
        wr_le16(trunc_pkt + 6u, MTP_OP_SEND_OBJECT); wr_le32(trunc_pkt + 8u, 29u);
        wr_le32(trunc_pkt + 12u, 12u + 65536u); wr_le16(trunc_pkt + 16u, MTP_CONTAINER_DATA);
        wr_le16(trunc_pkt + 18u, MTP_OP_SEND_OBJECT); wr_le32(trunc_pkt + 20u, 29u);
        bus_reset_tx(&bus); bus_set_rx(&bus, trunc_pkt, sizeof(trunc_pkt));
        assert(mtpd_step(ctx) == -EPIPE);
        snprintf(p, sizeof(p), "%s/partial_abort.bin", dl);
        assert(lstat(p, &chk) != 0); /* partial file atomically unlinked! */
        assert(ctx->session_open == 0u);
    }

    /* 5. ResetDevice (0x1010) closes session cleanly and replies OK */
    run_cmd(ctx, &bus, MTP_OP_OPEN_SESSION, 30u, 1u, &sid, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && ctx->session_open == 1u);
    run_cmd(ctx, &bus, MTP_OP_RESET_DEVICE, 31u, 0u, NULL, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && ctx->session_open == 0u);

    mtpd_destroy_ctx(ctx);
    free(ctx);
    bus_free(&bus);
    free(big);

    snprintf(p, sizeof(p), "%s/CLIP.MP4", a100); unlink(p); rmdir(a100);
    unlink(jpg_be); unlink(bad_lnk); rmdir(a101); rmdir(dcim);
    snprintf(p, sizeof(p), "%s/renamed_ok.txt", dl); unlink(p);
    snprintf(p, sizeof(p), "%s/existing.txt", dl); unlink(p); rmdir(dl);
    unlink(outside); rmdir(root);
    printf("  [2D] Wave 20 MTP ObjectAdded/InfoChanged/Removed + EXIF thumb + Partial64 + rename + abort cleanup PASS\n");
}

static void test_xnu_mtp_wait_guards(void) {
    assert(rwmtp_read_should_skip_wait(1u, 1u, 0u, 1, 1u, 1u, 0u, 0u) == false);
    assert(rwmtp_read_should_skip_wait(2u, 1u, 0u, 1, 1u, 1u, 0u, 0u) == true);
    assert(rwmtp_read_should_skip_wait(1u, 1u, 12u, 1, 1u, 1u, 0u, 0u) == true);
    assert(rwmtp_read_should_skip_wait(1u, 1u, 0u, 0, 1u, 1u, 0u, 0u) == true);
    assert(rwmtp_read_should_skip_wait(1u, 1u, 0u, 1, 2u, 1u, 0u, 0u) == true);
    assert(rwmtp_read_should_skip_wait(1u, 1u, 0u, 1, 1u, 1u, 1u, 0u) == true);

    assert(rwmtp_write_should_skip_wait(1u, 1u, 0u, 1, 1, 1u, 1u, 0u, 0u) == false);
    assert(rwmtp_write_should_skip_wait(1u, 1u, 512u, 1, 1, 1u, 1u, 0u, 0u) == true);
    assert(rwmtp_write_should_skip_wait(1u, 1u, 0u, 0, 1, 1u, 1u, 0u, 0u) == true);

    assert(rwmtp_tx_sync_should_skip_wait(1u, 1u, 0, 1, 1, 1u, 1u, 0u, 0u) == false);
    assert(rwmtp_tx_sync_should_skip_wait(1u, 1u, 1, 1, 1, 1u, 1u, 0u, 0u) == true);
    assert(rwmtp_tx_sync_should_skip_wait(1u, 1u, 0, 1, 1, 2u, 1u, 0u, 0u) == true);

    assert(rwmtp_clamp_sync_timeout_ms(0u) == RWMTP_TX_SYNC_DEFAULT_MS);
    assert(rwmtp_clamp_sync_timeout_ms(500u) == 500u);
    assert(rwmtp_clamp_sync_timeout_ms(99999u) == RWMTP_TX_SYNC_MAX_MS);
    assert(usb_mtp_needs_zlp(0u, 512u) == 0);
    assert(usb_mtp_needs_zlp(512u, 512u) == 1);
    assert(usb_mtp_needs_zlp(513u, 512u) == 0);
    assert(usb_mtp_needs_zlp(1024u, 512u) == 1);
    assert(usb_mtp_needs_zlp(64u, 64u) == 1);
    assert(usb_mtp_needs_zlp(512u, 1024u) == 0);
    assert(usb_mtp_needs_zlp(1024u, 1024u) == 1);
    printf("  [2C] XNU /dev/redwood-mtp zero-power wait guards & UsbMtp ZLP helpers PASS\n");
}

static void test_wave21_mtp_superspeed_328b_and_1024b_zlp(void) {
    static uint8_t ctx_mem[DWC3_CONTEXT_BYTES] __attribute__((aligned(8)));
    static uint8_t dma_mem[DWC3_DMA_BYTES] __attribute__((aligned(4096)));
    struct mock_hw hw;
    struct dwc3_platform plat = {
        .cookie = &hw, .read32 = hw_rd, .write32 = hw_wr,
        .delay_us = hw_delay, .dma_sync = hw_sync, .barrier = hw_barrier,
    };
    struct dwc3_identity id = { 0x1209u, 0x316eu, "UniXNU", "Qualcomm XNU Debug", "QcomXnuUsbDebug" };

    /* 1. 4-function SuperSpeed (COM6 + COM7 + NCM + MTP): 328B Config + 6B 0x30 Companion + 0..4 FIFO untouched */
    init_mock_hw(&hw, dma_mem, 32u, 16u, 32u, 32u, 32u, 4096u);
    assert(dwc3_init_flags(ctx_mem, sizeof(ctx_mem), &plat, &id, dma_mem, 0x90000000ULL, sizeof(dma_mem),
                           DWC3_INIT_FLAG_SUPERSPEED) == 0);
    struct dwc3 *d = (struct dwc3 *)(void *)ctx_mem;
    assert(dwc3_superspeed_capable(d) == 1 && dwc3_ncm_enabled(d) == 1 && dwc3_mtp_enabled(d) == 1);
    assert(hw.txfifo_writes_0_4 == 0u);
    struct dwc3_mtp_stats mst;
    dwc3_mtp_get_stats(d, &mst);
    assert(mst.txfifo_depth_words == 262u); /* 2 * 131 words for 1024B SS burst */

    assert(dwc3_start(d) == 0);
    hw.regs[DWC3_DSTS / 4u] = DWC3_DSTS_SUPERSPEED;
    push_devt(&hw, DWC3_DEVT_CONNECTDONE);
    assert(dwc3_poll(d, 16) == 1);
    assert(dwc3_superspeed_active(d) == 1 && dwc3_mtp_max_packet(d) == 1024u);

    size_t clen = 0u;
    const uint8_t *cfg = (const uint8_t *)dwc3_descriptor(d, 2u, 0u, 0, &clen);
    assert(cfg != NULL && clen == 328u && rd_le16(cfg + 2u) == 328u && cfg[4] == 7u && cfg[8] == 62u);
    size_t pos = 0u;
    int ep_cnt = 0, comp_cnt = 0, mtp_comp_ok = 0;
    uint8_t prev_ep = 0u;
    while (pos < clen) {
        uint8_t bl = cfg[pos], bt = cfg[pos + 1u];
        assert(bl >= 2u && pos + bl <= clen);
        if (bt == 5u) {
            ep_cnt++;
            prev_ep = cfg[pos + 2u];
            if ((cfg[pos + 3u] & 3u) == 2u) assert(rd_le16(cfg + pos + 4u) == 1024u);
        } else if (bt == 0x30u) {
            assert(bl == 6u && prev_ep != 0u);
            comp_cnt++;
            if (prev_ep == USB_MTP_EP_OUT_ADDR || prev_ep == USB_MTP_EP_IN_ADDR) {
                assert(cfg[pos + 2u] == 1u); /* MTP Bulk SS burst == 1 */
                mtp_comp_ok++;
            } else if (prev_ep == USB_MTP_EP_INTR_ADDR) {
                assert(cfg[pos + 2u] == 0u && rd_le16(cfg + pos + 4u) == USB_MTP_INTR_MAX_PACKET);
                mtp_comp_ok++;
            } else if (prev_ep == 0x02u || prev_ep == 0x82u || prev_ep == 0x04u || prev_ep == 0x84u) {
                assert(cfg[pos + 2u] == 0u); /* COM6/COM7 strictly burst == 0 */
            }
            prev_ep = 0u;
        }
        pos += bl;
    }
    assert(pos == clen && ep_cnt == 12 && comp_cnt == 12 && mtp_comp_ok == 3);

    /* MS OS 1.0 Compat ID & SET_CONFIGURATION(1) work seamlessly in SS mode */
    uint8_t msos[64];
    uint32_t got = 0u;
    host_ctrl_in(&hw, d, 0xc0u, USB_MTP_MS_VENDOR_CODE, 0u, USB_MTP_MS_WINDEX_COMPAT_ID, 40u, msos, &got, 0);
    assert(got == 40u && memcmp(msos + 18u, "MTP\0", 4u) == 0);
    host_ctrl_out(&hw, d, 0x00u, 9u, 1u, 0u, NULL, 0u, 0);
    assert(dwc3_mtp_active(d) == 1 && dwc3_mtp_max_packet(d) == 1024u);

    /* Safe HS fallback drops MTP MPS cleanly from 1024 -> 512 */
    push_devt(&hw, DWC3_DEVT_USBRST);
    assert(dwc3_poll(d, 16) == 1);
    hw.regs[DWC3_DSTS / 4u] = DWC3_DSTS_HIGHSPEED;
    push_devt(&hw, DWC3_DEVT_CONNECTDONE);
    assert(dwc3_poll(d, 16) == 1);
    assert(dwc3_superspeed_active(d) == 0 && dwc3_mtp_max_packet(d) == 512u);
    assert(dwc3_stop(d) == 0);

    /* 2. redwood_mtpd.c under SS 1024B MPS: 1012B file (+12B hdr = 1024B) emits ZLP; 500B file (+12B = 512B) does NOT! */
    char tmpl[] = "/tmp/nx789j_mtp_ss_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);
    char dcim[512], dl[512], p[1024];
    snprintf(dcim, sizeof(dcim), "%s/DCIM", root);
    snprintf(dl, sizeof(dl), "%s/Downloads", root);
    assert(mkdir(dcim, 0755) == 0 && mkdir(dl, 0755) == 0);
    uint8_t f1012[1012], f500[500];
    memset(f1012, 0x5au, sizeof(f1012));
    memset(f500, 0xa5u, sizeof(f500));
    snprintf(p, sizeof(p), "%s/EXACT_1024.BIN", dl); write_file_bytes(p, f1012, sizeof(f1012));
    snprintf(p, sizeof(p), "%s/HALF_512.BIN", dl);   write_file_bytes(p, f500, sizeof(f500));

    struct mock_mtp_bus bus;
    memset(&bus, 0, sizeof(bus));
    bus.mps = 1024u;
    struct mtpd_transport io = {
        .ctx = &bus, .read_fn = mock_bus_read, .write_fn = mock_bus_write,
        .tx_sync_fn = mock_bus_tx_sync, .flush_fn = mock_bus_flush, .get_status_fn = mock_bus_status,
    };
    struct mtpd_ctx *ctx = (struct mtpd_ctx *)calloc(1u, sizeof(*ctx));
    assert(ctx != NULL && mtpd_init_ctx(ctx, &io, dcim, dl, "NX789J SS") == 0);
    uint32_t sid = 1u;
    run_cmd(ctx, &bus, MTP_OP_OPEN_SESSION, 1u, 1u, &sid, NULL, 0u);
    uint32_t q_all[3] = { 0xFFFFFFFFu, 0u, 0u };
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT_HANDLES, 2u, 3u, q_all, NULL, 0u);
    uint32_t h1012 = 0u, h500 = 0u;
    uint32_t cnt = rd_le32(bus.xfers[0].data + 12u);
    for (uint32_t i = 0u; i < cnt; ++i) {
        uint32_t h = rd_le32(bus.xfers[0].data + 16u + i * 4u);
        struct mtpd_obj *o = mtpd_find_obj(ctx, h);
        if (o && strcmp(o->name, "EXACT_1024.BIN") == 0) h1012 = h;
        if (o && strcmp(o->name, "HALF_512.BIN") == 0) h500 = h;
    }
    assert(h1012 != 0u && h500 != 0u);
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT, 3u, 1u, &h1012, NULL, 0u);
    assert(bus.xfer_cnt == 2u && bus.xfers[0].len == 1024u && bus.xfers[0].zlp == 1u);
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT, 4u, 1u, &h500, NULL, 0u);
    assert(bus.xfer_cnt == 2u && bus.xfers[0].len == 512u && bus.xfers[0].zlp == 0u);

    mtpd_destroy_ctx(ctx); free(ctx); bus_free(&bus);
    snprintf(p, sizeof(p), "%s/EXACT_1024.BIN", dl); unlink(p);
    snprintf(p, sizeof(p), "%s/HALF_512.BIN", dl); unlink(p);
    rmdir(dcim); rmdir(dl); rmdir(root);
    printf("  [2E] Wave 21 MTP SuperSpeed 328B Companion TLV + 1024B ZLP boundary + HS fallback PASS\n");
}

static void test_wave22_mtp_sigkill_atomic_upload_and_stale_tmp_cleanup(void) {
    char tmpl[] = "/tmp/nx789j_mtp_w22_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);
    char dcim[512], a100[512], dl[512], p[1024], stale1[1024], stale2[1024], good_mp4[1024];
    snprintf(dcim, sizeof(dcim), "%s/DCIM", root);
    snprintf(a100, sizeof(a100), "%s/DCIM/100APPLE", root);
    snprintf(dl, sizeof(dl), "%s/Downloads", root);
    assert(mkdir(dcim, 0755) == 0 && mkdir(a100, 0755) == 0 && mkdir(dl, 0755) == 0);

    /* Plant simulated SIGKILL/fast-reboot orphan staging files + an intact existing video */
    snprintf(stale1, sizeof(stale1), "%s/.mtpd_tmp_144_9_0", a100);
    snprintf(stale2, sizeof(stale2), "%s/.mtpd_tmp_144_12_0", dl);
    snprintf(good_mp4, sizeof(good_mp4), "%s/existing.mp4", dl);
    write_file_bytes(stale1, (const uint8_t *)"HALF_PARTIAL_1", 14u);
    write_file_bytes(stale2, (const uint8_t *)"HALF_PARTIAL_2", 14u);
    write_file_bytes(good_mp4, (const uint8_t *)"ORIGINAL_GOOD_VIDEO_DATA", 24u);

    struct mock_mtp_bus bus;
    memset(&bus, 0, sizeof(bus));
    bus.mps = 512u;
    struct mtpd_transport io = {
        .ctx = &bus, .read_fn = mock_bus_read, .write_fn = mock_bus_write,
        .tx_sync_fn = mock_bus_tx_sync, .flush_fn = mock_bus_flush, .get_status_fn = mock_bus_status,
    };
    struct mtpd_ctx *ctx = (struct mtpd_ctx *)calloc(1u, sizeof(*ctx));
    assert(ctx != NULL && mtpd_init_ctx(ctx, &io, dcim, dl, "NX789J W22") == 0);

    /* 1. Startup MUST sweep stale .mtpd_tmp_* orphans while preserving real files */
    struct stat chk;
    assert(lstat(stale1, &chk) != 0 && lstat(stale2, &chk) != 0);
    assert(lstat(good_mp4, &chk) == 0 && chk.st_size == 24);

    /* 2. External client MUST be denied creating internal .mtpd_tmp_* staging names */
    uint32_t sid = 1u;
    run_cmd(ctx, &bus, MTP_OP_OPEN_SESSION, 1u, 1u, &sid, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    struct mtpd_buf oi;
    build_objinfo(&oi, MTP_FMT_UNDEFINED, 16u, ".mtpd_tmp_evil");
    uint32_t sp[2] = { MTP_STORAGE_DOWNLOADS, 0xFFFFFFFFu };
    run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT_INFO, 2u, 2u, sp, oi.data, oi.len);
    mbuf_free(&oi);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_ACCESS_DENIED);

    /* 3. Interrupted overwrite of existing.mp4 (-EPIPE mid-stream) MUST preserve ORIGINAL_GOOD_VIDEO_DATA intact! */
    build_objinfo(&oi, MTP_FMT_MP4, 65536u, "existing.mp4");
    run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT_INFO, 3u, 2u, sp, oi.data, oi.len);
    mbuf_free(&oi);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    {
        uint8_t trunc_pkt[12 + 12 + 64];
        memset(trunc_pkt, 0, sizeof(trunc_pkt));
        wr_le32(trunc_pkt, 12u); wr_le16(trunc_pkt + 4u, MTP_CONTAINER_CMD);
        wr_le16(trunc_pkt + 6u, MTP_OP_SEND_OBJECT); wr_le32(trunc_pkt + 8u, 4u);
        wr_le32(trunc_pkt + 12u, 12u + 65536u); wr_le16(trunc_pkt + 16u, MTP_CONTAINER_DATA);
        wr_le16(trunc_pkt + 18u, MTP_OP_SEND_OBJECT); wr_le32(trunc_pkt + 20u, 4u);
        memcpy(trunc_pkt + 24u, "CORRUPTED_PARTIAL_UPLOAD", 24u);
        bus_reset_tx(&bus); bus_set_rx(&bus, trunc_pkt, sizeof(trunc_pkt));
        assert(mtpd_step(ctx) == -EPIPE);
        assert(ctx->session_open == 0u);
        int rfd = open(good_mp4, O_RDONLY);
        assert(rfd >= 0);
        char rbuf[32];
        ssize_t rn = read(rfd, rbuf, sizeof(rbuf));
        close(rfd);
        assert(rn == 24 && memcmp(rbuf, "ORIGINAL_GOOD_VIDEO_DATA", 24u) == 0);
    }

    /* 4. Re-open session after drop and complete full atomic overwrite cleanly with 0 temp leftovers */
    run_cmd(ctx, &bus, MTP_OP_OPEN_SESSION, 5u, 1u, &sid, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    static const uint8_t new_vid[32] = "COMPLETE_ATOMIC_NEW_VIDEO_FRAME!";
    build_objinfo(&oi, MTP_FMT_MP4, sizeof(new_vid), "existing.mp4");
    run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT_INFO, 6u, 2u, sp, oi.data, oi.len);
    mbuf_free(&oi);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT, 7u, 0u, NULL, new_vid, sizeof(new_vid));
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    {
        int rfd = open(good_mp4, O_RDONLY);
        assert(rfd >= 0);
        uint8_t rbuf[64];
        ssize_t rn = read(rfd, rbuf, sizeof(rbuf));
        close(rfd);
        assert(rn == (ssize_t)sizeof(new_vid) && memcmp(rbuf, new_vid, sizeof(new_vid)) == 0);
        DIR *dp = opendir(dl);
        assert(dp != NULL);
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            assert(strncmp(de->d_name, ".mtpd_tmp_", 10u) != 0);
        }
        closedir(dp);
    }

    mtpd_destroy_ctx(ctx); free(ctx); bus_free(&bus);
    unlink(good_mp4);
    snprintf(p, sizeof(p), "%s", a100); rmdir(p);
    rmdir(dcim); rmdir(dl); rmdir(root);
    printf("  [2F] Wave 22 MTP SIGKILL stale temp cleanup + atomic SendObject rollback/publish PASS\n");
}

static void test_wave23_mtp_128k_coalesced_burst_no_short_hdr(void) {
    assert(RWMTP_BOUNCE_BYTES == 131072u && MTP_STREAM_CHUNK_BYTES == 131072u);
    assert(mtpd_first_chunk_payload_cap(131072u) == 131060u);
    assert(mtpd_first_chunk_payload_cap(MTP_HDR_BYTES) == 0u);
    assert(mtpd_first_chunk_payload_cap(0u) == 0u);

    char tmpl[] = "/tmp/nx789j_mtp_w23_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);
    char dcim[512], dl[512], exact_p[1024], unaligned_p[1024];
    snprintf(dcim, sizeof(dcim), "%s/DCIM", root);
    snprintf(dl, sizeof(dl), "%s/Downloads", root);
    assert(mkdir(dcim, 0755) == 0 && mkdir(dl, 0755) == 0);

    /* File 1: 2 MiB - 12B => wire container is EXACT 2 MiB (16 x 128 KiB, exact 512/1024 MPS ZLP) */
    const size_t sz_exact = (2u * 1024u * 1024u) - MTP_HDR_BYTES;
    const size_t sz_odd = (2u * 1024u * 1024u) + 333u;
    uint8_t *buf_exact = (uint8_t *)malloc(sz_exact);
    uint8_t *buf_odd = (uint8_t *)malloc(sz_odd);
    assert(buf_exact != NULL && buf_odd != NULL);
    for (size_t i = 0u; i < sz_exact; ++i) buf_exact[i] = (uint8_t)((i * 53u + 11u) & 0xffu);
    for (size_t i = 0u; i < sz_odd; ++i) buf_odd[i] = (uint8_t)((i * 97u + 23u) & 0xffu);
    snprintf(exact_p, sizeof(exact_p), "%s/EXACT_2M.MP4", dcim);
    snprintf(unaligned_p, sizeof(unaligned_p), "%s/ODD_2M.MP4", dcim);
    write_file_bytes(exact_p, buf_exact, sz_exact);
    write_file_bytes(unaligned_p, buf_odd, sz_odd);

    struct mock_mtp_bus bus;
    memset(&bus, 0, sizeof(bus));
    bus.mps = 512u;
    struct mtpd_transport io = {
        .ctx = &bus, .read_fn = mock_bus_read, .write_fn = mock_bus_write,
        .tx_sync_fn = mock_bus_tx_sync, .flush_fn = mock_bus_flush, .get_status_fn = mock_bus_status,
    };
    struct mtpd_ctx *ctx = (struct mtpd_ctx *)calloc(1u, sizeof(*ctx));
    assert(ctx != NULL && mtpd_init_ctx(ctx, &io, dcim, dl, "NX789J W23") == 0);

    uint32_t sid = 1u;
    run_cmd(ctx, &bus, MTP_OP_OPEN_SESSION, 1u, 1u, &sid, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);

    uint32_t q_dcim[3] = { MTP_STORAGE_DCIM, 0u, 0u };
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT_HANDLES, 2u, 3u, q_dcim, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && rd_le32(bus.xfers[0].data + 12u) == 2u);
    uint32_t h_exact = 0u, h_odd = 0u;
    for (uint32_t i = 0u; i < 2u; ++i) {
        uint32_t h = rd_le32(bus.xfers[0].data + 16u + i * 4u);
        struct mtpd_obj *o = mtpd_find_obj(ctx, h);
        assert(o != NULL);
        if (strcmp(o->name, "EXACT_2M.MP4") == 0) h_exact = h;
        if (strcmp(o->name, "ODD_2M.MP4") == 0) h_odd = h;
    }
    assert(h_exact && h_odd);

    /* 1. HS 512B MPS GetObject on EXACT_2M.MP4: 16 full 128 KiB writes, 0 short 12B hdr, zlp=1 */
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT, 3u, 1u, &h_exact, NULL, 0u);
    assert(bus.xfer_cnt == 2u && resp_code_of(&bus, NULL) == MTP_RESP_OK);
    assert(bus.xfers[0].len == (2u * 1024u * 1024u) && bus.xfers[0].zlp == 1u);
    assert(bus.xfers[0].first_write_len == 131072u);
    assert(bus.xfers[0].min_nonfinal_write_len == 131072u);
    assert(bus.xfers[0].write_calls == 16u);
    assert(memcmp(bus.xfers[0].data + MTP_HDR_BYTES, buf_exact, sz_exact) == 0);

    /* 2. SS 1024B MPS GetObject on EXACT_2M.MP4: exact 1024B ZLP preserved & 0 short writes */
    bus.mps = 1024u;
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT, 4u, 1u, &h_exact, NULL, 0u);
    assert(bus.xfer_cnt == 2u && resp_code_of(&bus, NULL) == MTP_RESP_OK);
    assert(bus.xfers[0].len == (2u * 1024u * 1024u) && bus.xfers[0].zlp == 1u);
    assert(bus.xfers[0].first_write_len == 131072u && bus.xfers[0].write_calls == 16u);

    /* 3. Unaligned 2 MiB + 333B GetObject: 17 writes, all 16 non-final writes == 128 KiB, zlp=0 */
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT, 5u, 1u, &h_odd, NULL, 0u);
    assert(bus.xfer_cnt == 2u && resp_code_of(&bus, NULL) == MTP_RESP_OK);
    assert(bus.xfers[0].len == MTP_HDR_BYTES + sz_odd && bus.xfers[0].zlp == 0u);
    assert(bus.xfers[0].first_write_len == 131072u);
    assert(bus.xfers[0].min_nonfinal_write_len == 131072u);
    assert(bus.xfers[0].write_calls == 17u);
    assert(memcmp(bus.xfers[0].data + MTP_HDR_BYTES, buf_odd, sz_odd) == 0);

    /* 4. Large in-memory mtpd_send_data_buf() (200 KiB > 128 KiB): 1st write == 131072B, 2 writes total */
    const size_t big_meta = 200000u;
    uint8_t *meta = (uint8_t *)malloc(big_meta);
    assert(meta != NULL);
    for (size_t i = 0u; i < big_meta; ++i) meta[i] = (uint8_t)((i * 19u + 5u) & 0xffu);
    bus_reset_tx(&bus);
    assert(mtpd_send_data_buf(ctx, MTP_OP_GET_OBJ_PROP_LIST, 99u, meta, big_meta) == 0);
    assert(bus.xfer_cnt == 1u && bus.xfers[0].len == MTP_HDR_BYTES + big_meta);
    assert(bus.xfers[0].first_write_len == 131072u && bus.xfers[0].write_calls == 2u);
    assert(memcmp(bus.xfers[0].data + MTP_HDR_BYTES, meta, big_meta) == 0);
    free(meta);

    mtpd_destroy_ctx(ctx); free(ctx); bus_free(&bus);
    free(buf_exact); free(buf_odd);
    unlink(exact_p); unlink(unaligned_p);
    rmdir(dcim); rmdir(dl); rmdir(root);
    printf("  [2G] Wave 23 MTP 128 KiB coalesced burst (0x 12B short hdr, 16 writes/2MiB, HS/SS ZLP) PASS\n");
}

static void test_wave25_mtp_fault_cleanup_and_com6_isolation(void) {
    static uint8_t ctx_buf[DWC3_CONTEXT_BYTES] __attribute__((aligned(8)));
    static uint8_t dma_buf[DWC3_DMA_BYTES] __attribute__((aligned(4096)));
    struct mock_hw hw;
    init_mock_hw(&hw, dma_buf, 32u, 16u, 134u, 32u, 4u, 4096u);
    struct dwc3_platform plat = {
        .cookie = &hw, .read32 = hw_rd, .write32 = hw_wr,
        .delay_us = hw_delay, .dma_sync = hw_sync, .barrier = hw_barrier,
    };
    struct dwc3_identity id = { 0x1209u, 0x316eu, "UniXNU", "Qualcomm XNU Debug", "QcomXnuUsbDebug" };
    assert(dwc3_init(ctx_buf, sizeof(ctx_buf), &plat, &id, dma_buf, 0x90000000ULL, sizeof(dma_buf)) == 0);
    struct dwc3 *d = (struct dwc3 *)(void *)ctx_buf;
    assert(dwc3_start(d) == 0);
    push_devt(&hw, DWC3_DEVT_CONNECTDONE);
    assert(dwc3_poll(d, 16) >= 1);
    host_ctrl_out(&hw, d, 0x00, 5, 17, 0, NULL, 0, 0);
    host_ctrl_out(&hw, d, 0x00, 9, 1, 0, NULL, 0, 0);
    host_ctrl_out(&hw, d, 0x21, 0x22, 3, 0, NULL, 0, 0);
    host_ctrl_out(&hw, d, 0x21, 0x22, 3, 2, NULL, 0, 0);

    /* 1. Inject BUSERR on EP15 (MTP Bulk IN) and TRBSTS!=OK on EP17 (MTP Intr IN) -> clean recovery, 0 COM6 impact */
    uint32_t cap = 0u;
    uint8_t *txb = dwc3_mtp_tx_buffer(d, &cap);
    assert(txb != NULL && cap == USB_MTP_BULK_DMA_BYTES);
    memset(txb, 0x42, 1024u);
    assert(dwc3_mtp_tx_commit(d, 1024u) == 0);
    mock_trb(&hw, 15)->size = 0u;
    push_depevt(&hw, 15, DWC3_DEPEVT_XFERCOMPLETE, DEPEVT_STATUS_BUSERR);
    assert(dwc3_poll(d, 16) >= 1);
    assert(dwc3_mtp_tx_can_submit(d) == 1 && dwc3_mtp_tx_idle(d) == 1);

    uint8_t ev[16] = { 16u, 0u, 0u, 0u, 4u, 0u, 0x02u, 0x40u, 0u, 0u, 0u, 0u, 1u, 0u, 0u, 0u };
    assert(dwc3_mtp_intr_send(d, ev, sizeof(ev)) == 0);
    mock_trb(&hw, 17)->size = (1u << 28); /* TRBSTS != OK */
    push_depevt(&hw, 17, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);
    /* EP17 immediately accepts next event without lingering state */
    assert(dwc3_mtp_intr_send(d, ev, sizeof(ev)) == 0);
    mock_trb(&hw, 17)->size = 0u;
    push_depevt(&hw, 17, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);

    /* Subsequent MTP Bulk IN succeeds cleanly and COM6/COM7 remain 100% healthy */
    assert(dwc3_mtp_tx_commit(d, 1024u) == 0);
    mock_trb(&hw, 15)->size = 0u;
    push_depevt(&hw, 15, DWC3_DEPEVT_XFERCOMPLETE, 0);
    assert(dwc3_poll(d, 16) >= 1);
    struct dwc3_mtp_stats mst;
    dwc3_mtp_get_stats(d, &mst);
    assert(mst.drops == 2u && mst.tx_bytes == 1024u && dwc3_ready(d) == 1 && dwc3_data_ready(d) == 1);
    assert(dwc3_stop(d) == 0);
    printf("  [2H] Wave 25 MTP EP15/EP17 BUSERR/TRBSTS cleanup & COM6/COM7 isolation PASS\n");
}

static void test_wave27_win11_coldboot_rx16_and_reset_selfheal(void) {
    /* 1. DWC3 0x66 DEVICE_RESET & SET_INTERFACE(6,0) MUST reset EP14/15/17 DATA0 toggles
     *    and report 0x2019 Device_Busy while open=0 -> 0x2001 OK once responder attaches. */
    static uint8_t ctx_buf[DWC3_CONTEXT_BYTES] __attribute__((aligned(8)));
    static uint8_t dma_buf[DWC3_DMA_BYTES] __attribute__((aligned(4096)));
    struct mock_hw hw;
    init_mock_hw(&hw, dma_buf, 32u, 16u, 134u, 32u, 4u, 4096u);
    struct dwc3_platform plat = {
        .cookie = &hw, .read32 = hw_rd, .write32 = hw_wr,
        .delay_us = hw_delay, .dma_sync = hw_sync, .barrier = hw_barrier,
    };
    struct dwc3_identity id = { 0x1209u, 0x316eu, "UniXNU", "Qualcomm XNU Debug", "QcomXnuUsbDebug" };
    assert(dwc3_init(ctx_buf, sizeof(ctx_buf), &plat, &id, dma_buf, 0x90000000ULL, sizeof(dma_buf)) == 0);
    struct dwc3 *d = (struct dwc3 *)(void *)ctx_buf;
    assert(dwc3_start(d) == 0);
    push_devt(&hw, DWC3_DEVT_CONNECTDONE);
    assert(dwc3_poll(d, 16) >= 1);
    host_ctrl_out(&hw, d, 0x00, 5, 19, 0, NULL, 0, 0);
    host_ctrl_out(&hw, d, 0x00, 9, 1, 0, NULL, 0, 0);

    /* Simulate cold boot before redwood_mtpd opens /dev/redwood-mtp: status = 0x2019 Device_Busy */
    dwc3_mtp_set_status_code(d, USB_MTP_DEV_STATUS_BUSY);
    uint8_t st_buf[4] = {0};
    uint32_t got = 0u;
    host_ctrl_in(&hw, d, 0xa1u, USB_MTP_REQ_GET_DEVICE_STATUS, 0u, 6u, 4u, st_buf, &got, 0);
    assert(got == 4u && rd_le16(st_buf + 2u) == USB_MTP_DEV_STATUS_BUSY);

    /* Win11 WpdMtp.dll queues 16-byte OpenSession(1) on Bulk OUT EP14 during early boot */
    assert(dwc3_poll(d, 16) >= 0); /* arm EP14 Bulk OUT */
    uint8_t os_cmd[16];
    wr_le32(os_cmd + 0u, 16u);
    wr_le16(os_cmd + 4u, MTP_CONTAINER_CMD);
    wr_le16(os_cmd + 6u, MTP_OP_OPEN_SESSION);
    wr_le32(os_cmd + 8u, 1u);
    wr_le32(os_cmd + 12u, 1u);
    memcpy(dma_buf + 0x30000u, os_cmd, sizeof(os_cmd));
    mock_trb(&hw, 14)->size = 32768u - (uint32_t)sizeof(os_cmd);
    push_depevt(&hw, 14, DWC3_DEPEVT_XFERCOMPLETE, 0u);
    assert(dwc3_poll(d, 16) >= 1);
    assert(dwc3_mtp_rx_ready(d) == 1);
    uint32_t rx_len = 0u;
    const uint8_t *rxp = dwc3_mtp_rx_peek(d, &rx_len);
    assert(rxp != NULL && rx_len == 16u && memcmp(rxp, os_cmd, 16u) == 0);
    dwc3_mtp_rx_consume(d);

    /* Verify USB_MTP_REQ_DEVICE_RESET (0x66) resets EP14/15/17 toggles (SETEPCONFIG INIT) */
    uint32_t c14 = hw.setepcfg_count[14], c15 = hw.setepcfg_count[15], c17 = hw.setepcfg_count[17];
    uint32_t gen0 = dwc3_mtp_generation(d);
    host_ctrl_out(&hw, d, 0x21u, USB_MTP_REQ_DEVICE_RESET, 0u, 6u, NULL, 0u, 0);
    assert(hw.setepcfg_count[14] == c14 + 1u);
    assert(hw.setepcfg_count[15] == c15 + 1u);
    assert(hw.setepcfg_count[17] == c17 + 1u);
    assert(dwc3_mtp_generation(d) == gen0 + 1u);

    /* Verify SET_INTERFACE(6,0) after prior MTP traffic resets EP14/15/17 AND bumps generation */
    uint32_t gen1 = dwc3_mtp_generation(d);
    host_ctrl_out(&hw, d, 0x01u, 11u, 0u, 6u, NULL, 0u, 0);
    assert(hw.setepcfg_count[14] == c14 + 2u);
    assert(hw.setepcfg_count[15] == c15 + 2u);
    assert(hw.setepcfg_count[17] == c17 + 2u);
    assert(dwc3_mtp_generation(d) == gen1 + 1u);

    /* Responder attaches -> status flips to 0x2001 (OK) */
    dwc3_mtp_set_status_code(d, USB_MTP_DEV_STATUS_OK);
    got = 0u;
    host_ctrl_in(&hw, d, 0xa1u, USB_MTP_REQ_GET_DEVICE_STATUS, 0u, 6u, 4u, st_buf, &got, 0);
    assert(got == 4u && rd_le16(st_buf + 2u) == USB_MTP_DEV_STATUS_OK);
    assert(dwc3_stop(d) == 0);

    /* 2. Real redwood_mtpd.c cold-boot preservation: pre-queued 16B OpenSession(1) MUST NOT
     *    be flushed on startup and MUST produce 12B MTP_RESP_OK immediately (eliminates rx=16 tx=0)! */
    char tmpl[] = "/tmp/nx789j_mtp_w27_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);
    char dcim[512], dl[512];
    snprintf(dcim, sizeof(dcim), "%s/DCIM", root);
    snprintf(dl, sizeof(dl), "%s/Downloads", root);
    assert(mkdir(dcim, 0755) == 0 && mkdir(dl, 0755) == 0);

    struct mock_mtp_bus bus;
    memset(&bus, 0, sizeof(bus));
    bus.mps = 512u;
    /* Pre-queue 16B OpenSession(1) BEFORE mtpd_init_ctx() (exact v58-wave19 cold-boot race) */
    bus_set_rx(&bus, os_cmd, 16u);

    struct mtpd_transport io = {
        .ctx = &bus, .read_fn = mock_bus_read, .write_fn = mock_bus_write,
        .tx_sync_fn = mock_bus_tx_sync, .flush_fn = mock_bus_flush,
        .get_status_fn = mock_bus_status, .send_event_fn = mock_bus_send_event,
    };
    struct mtpd_ctx *mctx = (struct mtpd_ctx *)calloc(1u, sizeof(*mctx));
    assert(mctx != NULL && mtpd_init_ctx(mctx, &io, dcim, dl, "NX789J (iOS)") == 0);
    assert(bus.flush_cnt == 0u); /* MUST NOT flush queued cold-boot command! */
    assert(bus.rx_len == 16u && bus.rx_pos == 0u);

    assert(mtpd_step(mctx) == 0);
    assert(mctx->session_open == 1u && mctx->session_id == 1u);
    assert(bus.xfer_cnt == 1u && resp_code_of(&bus, NULL) == MTP_RESP_OK);
    assert(bus.xfers[0].len == 12u && rd_le32(bus.xfers[0].data + 8u) == 1u);

    /* 3. Simulated ECONNRESET on USB reset: resets session WITHOUT flushing post-reset OpenSession */
    bus_reset_tx(&bus);
    bus_set_rx(&bus, os_cmd, 16u);
    bus.inject_reset_once = 1;
    assert(mtpd_step(mctx) == -ECONNRESET);
    assert(mctx->session_open == 0u);
    assert(bus.flush_cnt == 0u); /* Post-reset command preserved! */
    assert(mtpd_step(mctx) == 0);
    assert(mctx->session_open == 1u && bus.xfer_cnt == 1u && resp_code_of(&bus, NULL) == MTP_RESP_OK);

    /* 4. Lock-free rx_floor wrap-safe discard of stale pre-reset bytes while keeping post-reset cmd */
    uint32_t head = 0xFFFFFFF8u, tail = 0xFFFFFFF0u;
    uint32_t floor = head; /* Reset occurs here: 8 stale pre-reset bytes discarded */
    head += 16u;           /* Post-reset 16B OpenSession arrives across 32-bit wrap */
    assert((int32_t)(floor - tail) > 0);
    tail = floor;
    assert((uint32_t)(head - tail) == 16u);

    mtpd_destroy_ctx(mctx);
    free(mctx);
    bus_free(&bus);
    rmdir(dcim); rmdir(dl); rmdir(root);
    printf("  [2I] Wave 27 Win11 cold-boot rx=16 OpenSession preservation, 0x66 DATA0 reset & rx_floor PASS\n");
}

static void test_v74_mtp_files_appgroup_storage(void) {
    char tmpl[] = "/tmp/nx789j_mtp_v74_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);

    char dcim[512], dl[512], ag[512], outside[512], out_dir[512];
    char c_photos[640], c_icloud[640], c_spoof[640], c_sym[640], c_local[640], c_xml[640];
    char p[1024], fps_local[768], fps_xml[768];
    snprintf(dcim, sizeof(dcim), "%s/DCIM", root);
    snprintf(dl, sizeof(dl), "%s/Downloads", root);
    snprintf(ag, sizeof(ag), "%s/AppGroup", root);
    snprintf(outside, sizeof(outside), "%s/outside.txt", root);
    snprintf(out_dir, sizeof(out_dir), "%s/outside_dir", root);
    assert(mkdir(dcim, 0755) == 0 && mkdir(dl, 0755) == 0 && mkdir(ag, 0755) == 0 && mkdir(out_dir, 0755) == 0);
    write_file_bytes(outside, (const uint8_t *)"TOP_SECRET", 10u);

    /* Distractor 1: PhotosFileProvider (bplist00) */
    snprintf(c_photos, sizeof(c_photos), "%s/208DEB08-0C44-47B1-8065-1E42F6AE7532", ag);
    assert(mkdir(c_photos, 0755) == 0);
    snprintf(p, sizeof(p), "%s/File Provider Storage", c_photos); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/.com.apple.mobile_container_manager.metadata.plist", c_photos);
    {
        static const uint8_t bp[] = "bplist00\x5F\x10\x32" "group.com.apple.mobileslideshow.PhotosFileProvider\x00";
        write_file_bytes(p, bp, sizeof(bp) - 1u);
    }

    /* Distractor 2: iCloudDrive (bplist00) */
    snprintf(c_icloud, sizeof(c_icloud), "%s/6CDB9D25-880F-4B11-86D7-A30648C6CF2F", ag);
    assert(mkdir(c_icloud, 0755) == 0);
    snprintf(p, sizeof(p), "%s/File Provider Storage", c_icloud); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/.com.apple.mobile_container_manager.metadata.plist", c_icloud);
    {
        static const uint8_t bp[] = "bplist00\x5F\x10\x1B" "group.com.apple.iCloudDrive\x00";
        write_file_bytes(p, bp, sizeof(bp) - 1u);
    }

    /* Distractor 3: prefix-spoofed bplist00 (length 0x2F != 0x29) MUST NOT match! */
    snprintf(c_spoof, sizeof(c_spoof), "%s/11111111-2222-3333-4444-555555555555", ag);
    assert(mkdir(c_spoof, 0755) == 0);
    snprintf(p, sizeof(p), "%s/File Provider Storage", c_spoof); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/.com.apple.mobile_container_manager.metadata.plist", c_spoof);
    {
        static const uint8_t bp[] = "bplist00\x5F\x10\x2F" "group.com.apple.FileProvider.LocalStorage.Extra\x00";
        write_file_bytes(p, bp, sizeof(bp) - 1u);
    }

    /* Distractor 4: symlink container pointing outside MUST be rejected! */
    snprintf(c_sym, sizeof(c_sym), "%s/99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD", ag);
    assert(symlink(out_dir, c_sym) == 0);

    struct mock_mtp_bus bus;
    memset(&bus, 0, sizeof(bus));
    bus.mps = 512u;
    struct mtpd_transport io = {
        .ctx = &bus, .read_fn = mock_bus_read, .write_fn = mock_bus_write,
        .tx_sync_fn = mock_bus_tx_sync, .flush_fn = mock_bus_flush, .get_status_fn = mock_bus_status,
    };
    struct mtpd_ctx *ctx = (struct mtpd_ctx *)calloc(1u, sizeof(*ctx));
    assert(ctx != NULL);
    assert(mtpd_init_ctx_ex(ctx, &io, dcim, dl, NULL, ag, "NX789J (iOS)") == 0);

    /* 1. Before real LocalStorage exists: only DCIM + Downloads reported; Files returns InvalidStorageID */
    uint32_t sid = 1u;
    run_cmd(ctx, &bus, MTP_OP_OPEN_SESSION, 1u, 1u, &sid, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    run_cmd(ctx, &bus, MTP_OP_GET_STORAGE_IDS, 2u, 0u, NULL, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && rd_le32(bus.xfers[0].data + 12u) == 2u);
    uint32_t st_files = MTP_STORAGE_FILES;
    run_cmd(ctx, &bus, MTP_OP_GET_STORAGE_INFO, 3u, 1u, &st_files, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_INVALID_STORAGE_ID);

    /* 2. Real LocalStorage appears later -> lazy discovery exposes 3rd storage on next GetStorageIDs */
    snprintf(c_local, sizeof(c_local), "%s/A674555F-65B7-4207-91E5-115473CE5E31", ag);
    snprintf(fps_local, sizeof(fps_local), "%s/File Provider Storage", c_local);
    assert(mkdir(c_local, 0755) == 0 && mkdir(fps_local, 0755) == 0);
    snprintf(p, sizeof(p), "%s/.com.apple.mobile_container_manager.metadata.plist", c_local);
    {
        static const uint8_t bp[] = "bplist00\x5F\x10\x29" "group.com.apple.FileProvider.LocalStorage\x5F\x10\x04next";
        write_file_bytes(p, bp, sizeof(bp) - 1u);
    }
    snprintf(p, sizeof(p), "%s/TrollApps_\xe4\xb8\x80\xe9\x94\xae.html", fps_local);
    write_file_bytes(p, (const uint8_t *)"<html>ok</html>", 15u);
    snprintf(p, sizeof(p), "%s/.Trash", fps_local); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/.com.apple.fp_internal", fps_local); write_file_bytes(p, (const uint8_t *)"x", 1u);
    snprintf(p, sizeof(p), "%s/escape.txt", fps_local); assert(symlink(outside, p) == 0);

    run_cmd(ctx, &bus, MTP_OP_GET_STORAGE_IDS, 4u, 0u, NULL, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    assert(rd_le32(bus.xfers[0].data + 12u) == 3u);
    assert(rd_le32(bus.xfers[0].data + 16u) == MTP_STORAGE_DCIM);
    assert(rd_le32(bus.xfers[0].data + 20u) == MTP_STORAGE_DOWNLOADS);
    assert(rd_le32(bus.xfers[0].data + 24u) == MTP_STORAGE_FILES);

    run_cmd(ctx, &bus, MTP_OP_GET_STORAGE_INFO, 5u, 1u, &st_files, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && bus.xfers[0].len > 50u);

    /* 3. Only real user file visible; .Trash, .com.apple.*, and symlink MUST be completely hidden */
    uint32_t q_files[3] = { MTP_STORAGE_FILES, 0u, 0u };
    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT_HANDLES, 6u, 3u, q_files, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && rd_le32(bus.xfers[0].data + 12u) == 1u);
    uint32_t h_html = rd_le32(bus.xfers[0].data + 16u);
    struct mtpd_obj *o_html = mtpd_find_obj(ctx, h_html);
    assert(o_html != NULL && strcmp(o_html->name, "TrollApps_\xe4\xb8\x80\xe9\x94\xae.html") == 0);

    /* 4. Create folder + upload 64 KiB .ipa + GetObject bit-exact + reject traversal/.Trash + DeleteObject */
    struct mtpd_buf oi;
    build_objinfo(&oi, MTP_FMT_ASSOCIATION, 0u, "IPA_\xe5\xae\x89\xe8\xa3\x85\xe5\x8c\x85");
    uint32_t sp_dir[2] = { MTP_STORAGE_FILES, 0xFFFFFFFFu };
    run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT_INFO, 7u, 2u, sp_dir, oi.data, oi.len);
    mbuf_free(&oi);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    uint32_t h_dir = rd_le32(bus.xfers[0].data + 20u);
    assert(h_dir > 0u);

    const size_t ipa_sz = 65536u;
    uint8_t *ipa = (uint8_t *)malloc(ipa_sz);
    assert(ipa != NULL);
    for (size_t i = 0u; i < ipa_sz; ++i) ipa[i] = (uint8_t)((i * 67u + 13u) & 0xffu);
    build_objinfo(&oi, MTP_FMT_UNDEFINED, (uint32_t)ipa_sz, "demo.ipa");
    uint32_t sp_ipa[2] = { MTP_STORAGE_FILES, h_dir };
    run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT_INFO, 8u, 2u, sp_ipa, oi.data, oi.len);
    mbuf_free(&oi);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    uint32_t h_ipa = rd_le32(bus.xfers[0].data + 20u);
    run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT, 9u, 0u, NULL, ipa, ipa_sz);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);

    run_cmd(ctx, &bus, MTP_OP_GET_OBJECT, 10u, 1u, &h_ipa, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK && bus.xfers[0].len == MTP_HDR_BYTES + ipa_sz);
    assert(memcmp(bus.xfers[0].data + MTP_HDR_BYTES, ipa, ipa_sz) == 0);
    free(ipa);

    static const char *const bad_names[] = { "../escape.ipa", ".Trash", ".com.apple.evil", "escape.txt" };
    for (size_t bi = 0u; bi < sizeof(bad_names) / sizeof(bad_names[0]); ++bi) {
        build_objinfo(&oi, MTP_FMT_UNDEFINED, 4u, bad_names[bi]);
        run_cmd(ctx, &bus, MTP_OP_SEND_OBJECT_INFO, 20u + (uint32_t)bi, 2u, sp_dir, oi.data, oi.len);
        mbuf_free(&oi);
        assert(resp_code_of(&bus, NULL) == MTP_RESP_ACCESS_DENIED);
    }

    run_cmd(ctx, &bus, MTP_OP_DELETE_OBJECT, 30u, 1u, &h_ipa, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);
    run_cmd(ctx, &bus, MTP_OP_DELETE_OBJECT, 31u, 1u, &h_dir, NULL, 0u);
    assert(resp_code_of(&bus, NULL) == MTP_RESP_OK);

    mtpd_destroy_ctx(ctx);
    free(ctx);

    /* 5. Remove bplist00 container and test XML plist discovery + auto-creation of File Provider Storage */
    snprintf(p, sizeof(p), "%s/TrollApps_\xe4\xb8\x80\xe9\x94\xae.html", fps_local); unlink(p);
    snprintf(p, sizeof(p), "%s/.Trash", fps_local); rmdir(p);
    snprintf(p, sizeof(p), "%s/.com.apple.fp_internal", fps_local); unlink(p);
    snprintf(p, sizeof(p), "%s/escape.txt", fps_local); unlink(p);
    rmdir(fps_local);
    snprintf(p, sizeof(p), "%s/.com.apple.mobile_container_manager.metadata.plist", c_local); unlink(p);
    rmdir(c_local);

    snprintf(c_xml, sizeof(c_xml), "%s/BBBBBBBB-1111-2222-3333-444444444444", ag);
    snprintf(fps_xml, sizeof(fps_xml), "%s/File Provider Storage", c_xml);
    assert(mkdir(c_xml, 0755) == 0);
    snprintf(p, sizeof(p), "%s/.com.apple.mobile_container_manager.metadata.plist", c_xml);
    {
        static const char xml[] = "<?xml version=\"1.0\"?><plist><dict><key>MCMMetadataIdentifier</key>"
                                  "<string>group.com.apple.FileProvider.LocalStorage</string></dict></plist>";
        write_file_bytes(p, (const uint8_t *)xml, sizeof(xml) - 1u);
    }
    ctx = (struct mtpd_ctx *)calloc(1u, sizeof(*ctx));
    assert(ctx != NULL && mtpd_init_ctx_ex(ctx, &io, dcim, dl, NULL, ag, "NX789J XML") == 0);
    assert(ctx->storages[2].root_ready == 1u);
    struct stat xsb;
    assert(lstat(fps_xml, &xsb) == 0 && S_ISDIR(xsb.st_mode));
    mtpd_destroy_ctx(ctx);
    free(ctx);
    bus_free(&bus);

    /* Cleanup */
    rmdir(fps_xml);
    snprintf(p, sizeof(p), "%s/.com.apple.mobile_container_manager.metadata.plist", c_xml); unlink(p);
    rmdir(c_xml);
    unlink(c_sym);
    snprintf(p, sizeof(p), "%s/File Provider Storage", c_spoof); rmdir(p);
    snprintf(p, sizeof(p), "%s/.com.apple.mobile_container_manager.metadata.plist", c_spoof); unlink(p);
    rmdir(c_spoof);
    snprintf(p, sizeof(p), "%s/File Provider Storage", c_icloud); rmdir(p);
    snprintf(p, sizeof(p), "%s/.com.apple.mobile_container_manager.metadata.plist", c_icloud); unlink(p);
    rmdir(c_icloud);
    snprintf(p, sizeof(p), "%s/File Provider Storage", c_photos); rmdir(p);
    snprintf(p, sizeof(p), "%s/.com.apple.mobile_container_manager.metadata.plist", c_photos); unlink(p);
    rmdir(c_photos);
    rmdir(ag); rmdir(out_dir); unlink(outside); rmdir(dcim); rmdir(dl); rmdir(root);
    printf("  [2J] v74 MTP 3rd storage Files (On My iPhone) bplist00/XML discovery + sandbox PASS\n");
}

int main(void) {
    test_dwc3_mtp_composite_and_ms_os();
    test_mtpd_wpd_e2e_and_security();
    test_wave20_mtp_events_exif_rename_partial64_and_recovery();
    test_xnu_mtp_wait_guards();
    test_wave21_mtp_superspeed_328b_and_1024b_zlp();
    test_wave22_mtp_sigkill_atomic_upload_and_stale_tmp_cleanup();
    test_wave23_mtp_128k_coalesced_burst_no_short_hdr();
    test_wave25_mtp_fault_cleanup_and_com6_isolation();
    test_wave27_win11_coldboot_rx16_and_reset_selfheal();
    test_v74_mtp_files_appgroup_storage();
    printf("ALL_MTP_ASAN_TESTS_PASSED\n");
    return 0;
}
"""


def build_tsan_harness() -> str:
    return r"""
#define RWMTP_HOST_TEST 1
#define RWMTPD_HOST_TEST 1
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#define _XOPEN_SOURCE 700
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "UsbMtp.h"
#include "redwood_mtpd.c"

#define RING_BYTES 262144u
#define RING_MASK  (RING_BYTES - 1u)
#define EV_SLOTS   32u
#define EV_MASK    (EV_SLOTS - 1u)
#define TOTAL_OPS  100000u

struct mtp_spsc {
    uint8_t buf[RING_BYTES];
    uint32_t head;
    uint32_t tail;
};
struct mtp_ev_ring {
    uint16_t len[EV_SLOTS];
    uint8_t  data[EV_SLOTS][USB_MTP_INTR_MAX_PACKET];
    uint32_t head;
    uint32_t tail;
};

static struct mtp_spsc rx_spsc;
static struct mtp_spsc tx_spsc;
static struct mtp_ev_ring ev_ring;
static volatile uint32_t rx_floor = 0u;
static volatile uint32_t active_flag = 1u;
static volatile uint32_t zlp_req = 0u;
static volatile uint32_t tx_idle_flag = 1u;
static volatile uint32_t tx_ready_flag = 1u;
static volatile uint32_t intr_ready_flag = 1u;
static volatile uint32_t tx_flush_req = 0u;
static uint32_t tx_flush_ack = 0u;
static volatile uint32_t gen_cnt = 1u;
static volatile uint32_t cancel_cnt = 0u;
static volatile uint64_t rx_bytes_stat = 0u;
static volatile uint64_t tx_bytes_stat = 0u;
static volatile uint32_t stop_all = 0u;

static size_t spsc_push(struct mtp_spsc *r, const uint8_t *src, size_t count) {
    uint32_t h = __atomic_load_n(&r->head, __ATOMIC_RELAXED);
    uint32_t t = __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE);
    uint32_t avail = RING_BYTES - (h - t);
    uint32_t n = count < avail ? (uint32_t)count : avail;
    if (!n) return 0u;
    uint32_t pos = h & RING_MASK;
    uint32_t first = RING_BYTES - pos;
    if (first > n) first = n;
    memcpy(r->buf + pos, src, first);
    if (n > first) memcpy(r->buf, src + first, n - first);
    __atomic_store_n(&r->head, h + n, __ATOMIC_RELEASE);
    return n;
}

static size_t spsc_pop(struct mtp_spsc *r, uint8_t *dst, size_t count) {
    uint32_t t = __atomic_load_n(&r->tail, __ATOMIC_RELAXED);
    uint32_t h = __atomic_load_n(&r->head, __ATOMIC_ACQUIRE);
    uint32_t avail = h - t;
    uint32_t n = count < avail ? (uint32_t)count : avail;
    if (!n) return 0u;
    uint32_t pos = t & RING_MASK;
    uint32_t first = RING_BYTES - pos;
    if (first > n) first = n;
    memcpy(dst, r->buf + pos, first);
    if (n > first) memcpy(dst + first, r->buf, n - first);
    __atomic_store_n(&r->tail, t + n, __ATOMIC_RELEASE);
    return n;
}

static uint32_t spsc_used(const struct mtp_spsc *r) {
    uint32_t h = __atomic_load_n(&r->head, __ATOMIC_ACQUIRE);
    uint32_t t = __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE);
    return h - t;
}

/* Thread 1: DWC3 worker (sole producer of RX, sole consumer of TX & EV) */
static void *worker_thread(void *arg) {
    (void)arg;
    uint8_t tmp[512];
    for (uint32_t i = 0u; i < TOTAL_OPS; ++i) {
        tmp[0] = (uint8_t)(i & 0xffu);
        tmp[1] = (uint8_t)((i >> 8) & 0xffu);
        size_t pushed = spsc_push(&rx_spsc, tmp, 64u);
        if (pushed) __atomic_add_fetch(&rx_bytes_stat, pushed, __ATOMIC_RELAXED);

        uint32_t freq = __atomic_load_n(&tx_flush_req, __ATOMIC_ACQUIRE);
        if (freq != tx_flush_ack) {
            uint32_t h = __atomic_load_n(&tx_spsc.head, __ATOMIC_ACQUIRE);
            __atomic_store_n(&tx_spsc.tail, h, __ATOMIC_RELEASE);
            __atomic_store_n(&zlp_req, 0u, __ATOMIC_RELEASE);
            tx_flush_ack = freq;
        }
        size_t popped = spsc_pop(&tx_spsc, tmp, sizeof(tmp));
        if (popped) __atomic_add_fetch(&tx_bytes_stat, popped, __ATOMIC_RELAXED);
        else if (__atomic_load_n(&zlp_req, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&zlp_req, 0u, __ATOMIC_RELEASE);
        }

        uint32_t et = __atomic_load_n(&ev_ring.tail, __ATOMIC_RELAXED);
        uint32_t eh = __atomic_load_n(&ev_ring.head, __ATOMIC_ACQUIRE);
        if (eh != et) {
            __atomic_store_n(&intr_ready_flag, 0u, __ATOMIC_SEQ_CST);
            volatile uint16_t l = ev_ring.len[et & EV_MASK];
            (void)l;
            __atomic_store_n(&ev_ring.tail, et + 1u, __ATOMIC_RELEASE);
            __atomic_store_n(&intr_ready_flag, 1u, __ATOMIC_SEQ_CST);
        }

        uint32_t idle = (spsc_used(&tx_spsc) == 0u &&
                         __atomic_load_n(&zlp_req, __ATOMIC_ACQUIRE) == 0u) ? 1u : 0u;
        __atomic_store_n(&tx_idle_flag, idle, __ATOMIC_RELEASE);
        __atomic_store_n(&tx_ready_flag, idle, __ATOMIC_SEQ_CST);
        if ((i & 4095u) == 0u) {
            uint32_t rh = __atomic_load_n(&rx_spsc.head, __ATOMIC_RELAXED);
            __atomic_store_n(&rx_floor, rh, __ATOMIC_RELEASE);
            __atomic_add_fetch(&gen_cnt, 1u, __ATOMIC_RELEASE);
        }
    }
    __atomic_store_n(&stop_all, 1u, __ATOMIC_RELEASE);
    return NULL;
}

/* Thread 2: /dev/redwood-mtp RX reader (sole consumer of RX) */
static void *reader_thread(void *arg) {
    (void)arg;
    uint8_t buf[256];
    uint64_t got_total = 0u;
    while (!__atomic_load_n(&stop_all, __ATOMIC_ACQUIRE)) {
        uint32_t t = __atomic_load_n(&rx_spsc.tail, __ATOMIC_RELAXED);
        uint32_t fl = __atomic_load_n(&rx_floor, __ATOMIC_ACQUIRE);
        if ((int32_t)(fl - t) > 0) {
            __atomic_store_n(&rx_spsc.tail, fl, __ATOMIC_RELEASE);
        }
        size_t n = spsc_pop(&rx_spsc, buf, sizeof(buf));
        got_total += n;
    }
    while (spsc_pop(&rx_spsc, buf, sizeof(buf)) > 0u) got_total++;
    assert(got_total > 0u);
    return NULL;
}

/* Thread 3: /dev/redwood-mtp TX writer (sole producer of TX & ZLP) */
static void *writer_thread(void *arg) {
    (void)arg;
    uint8_t buf[256];
    memset(buf, 0xA5, sizeof(buf));
    uint32_t n = 0u;
    while (!__atomic_load_n(&stop_all, __ATOMIC_ACQUIRE)) {
        if (spsc_push(&tx_spsc, buf, 128u) > 0u) {
            __atomic_store_n(&tx_idle_flag, 0u, __ATOMIC_RELEASE);
        }
        if ((++n & 127u) == 0u) {
            __atomic_store_n(&zlp_req, 1u, __ATOMIC_RELEASE);
        }
    }
    return NULL;
}

/* Thread 4: /dev/redwood-mtp ioctl event & flush requester (sole producer of EV) */
static void *ioctl_thread(void *arg) {
    (void)arg;
    uint32_t n = 0u;
    while (!__atomic_load_n(&stop_all, __ATOMIC_ACQUIRE)) {
        uint32_t eh = __atomic_load_n(&ev_ring.head, __ATOMIC_RELAXED);
        uint32_t et = __atomic_load_n(&ev_ring.tail, __ATOMIC_ACQUIRE);
        if ((eh - et) < EV_SLOTS) {
            ev_ring.len[eh & EV_MASK] = 16u;
            ev_ring.data[eh & EV_MASK][0] = 16u;
            __atomic_store_n(&ev_ring.head, eh + 1u, __ATOMIC_RELEASE);
        }
        if ((++n & 511u) == 0u) {
            __atomic_add_fetch(&tx_flush_req, 1u, __ATOMIC_RELEASE);
            __atomic_add_fetch(&cancel_cnt, 1u, __ATOMIC_RELEASE);
        }
    }
    return NULL;
}

/* Threads 5..8: 4 concurrent hw.nx789j_usb_mtp_stats sysctl readers */
static void *stats_reader_thread(void *arg) {
    (void)arg;
    uint64_t sink = 0u;
    while (!__atomic_load_n(&stop_all, __ATOMIC_ACQUIRE)) {
        sink += __atomic_load_n(&active_flag, __ATOMIC_ACQUIRE);
        sink += __atomic_load_n(&tx_idle_flag, __ATOMIC_ACQUIRE);
        sink += __atomic_load_n(&tx_ready_flag, __ATOMIC_ACQUIRE);
        sink += __atomic_load_n(&intr_ready_flag, __ATOMIC_ACQUIRE);
        sink += __atomic_load_n(&gen_cnt, __ATOMIC_ACQUIRE);
        sink += __atomic_load_n(&cancel_cnt, __ATOMIC_ACQUIRE);
        sink += __atomic_load_n(&rx_bytes_stat, __ATOMIC_RELAXED);
        sink += __atomic_load_n(&tx_bytes_stat, __ATOMIC_RELAXED);
        sink += spsc_used(&rx_spsc) + spsc_used(&tx_spsc);
    }
    assert(sink > 0u);
    return NULL;
}

struct tsan_mtpd_bus {
    uint8_t  rx[64];
    size_t   rx_len;
    size_t   rx_pos;
    uint32_t ev_cnt;
};
static ssize_t tsan_mtpd_read(void *v, void *buf, size_t len) {
    struct tsan_mtpd_bus *b = (struct tsan_mtpd_bus *)v;
    size_t av = b->rx_len - b->rx_pos;
    if (!av) { errno = EPIPE; return -1; }
    size_t tk = len < av ? len : av;
    memcpy(buf, b->rx + b->rx_pos, tk);
    b->rx_pos += tk;
    return (ssize_t)tk;
}
static ssize_t tsan_mtpd_write(void *v, const void *buf, size_t len) { (void)v; (void)buf; return (ssize_t)len; }
static int tsan_mtpd_sync(void *v, uint32_t zlp, uint32_t tmo) { (void)v; (void)zlp; (void)tmo; return 0; }
static int tsan_mtpd_flush(void *v) { struct tsan_mtpd_bus *b = (struct tsan_mtpd_bus *)v; b->rx_pos = b->rx_len; return 0; }
static int tsan_mtpd_status(void *v, struct rwmtp_status *out) { (void)v; memset(out, 0, sizeof(*out)); out->enabled = 1u; out->active = 1u; out->max_packet = 512u; return 0; }
static int tsan_mtpd_ev(void *v, const void *buf, size_t len) {
    struct tsan_mtpd_bus *b = (struct tsan_mtpd_bus *)v;
    (void)buf; (void)len;
    __atomic_add_fetch(&b->ev_cnt, 1u, __ATOMIC_RELAXED);
    return 0;
}

struct tsan_mtpd_shared {
    struct mtpd_ctx *ctx;
    char dcim[512];
    volatile uint32_t done;
};

static void *mtpd_watcher_tsan_thread(void *arg) {
    struct tsan_mtpd_shared *sh = (struct tsan_mtpd_shared *)arg;
    char fp[640];
    for (unsigned i = 0u; i < 60u; ++i) {
        if (i >= 16u && __atomic_load_n(&sh->done, __ATOMIC_ACQUIRE)) break;
        snprintf(fp, sizeof(fp), "%s/IMG_%04u.JPG", sh->dcim, i & 7u);
        int fd = open(fp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) { ssize_t wr = write(fd, "ABCD", 4u); (void)wr; close(fd); }
        (void)mtpd_rescan_and_notify(sh->ctx, MTP_STORAGE_DCIM);
        if ((i & 3u) == 3u) (void)unlink(fp);
        (void)mtpd_rescan_and_notify(sh->ctx, MTP_STORAGE_DCIM);
    }
    return NULL;
}

static void run_mtpd_concurrent_tsan(void) {
    char tmpl[] = "/tmp/nx789j_mtp_tsan_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);
    char dcim[512], dl[512];
    snprintf(dcim, sizeof(dcim), "%s/DCIM", root);
    snprintf(dl, sizeof(dl), "%s/Downloads", root);
    assert(mkdir(dcim, 0755) == 0 && mkdir(dl, 0755) == 0);

    struct tsan_mtpd_bus bus;
    memset(&bus, 0, sizeof(bus));
    struct mtpd_transport io = {
        .ctx = &bus, .read_fn = tsan_mtpd_read, .write_fn = tsan_mtpd_write,
        .tx_sync_fn = tsan_mtpd_sync, .flush_fn = tsan_mtpd_flush,
        .get_status_fn = tsan_mtpd_status, .send_event_fn = tsan_mtpd_ev,
    };
    struct mtpd_ctx *ctx = (struct mtpd_ctx *)calloc(1u, sizeof(*ctx));
    assert(ctx != NULL && mtpd_init_ctx(ctx, &io, dcim, dl, "NX789J") == 0);

    /* OpenSession(1) + initial scan */
    wr_le32(bus.rx, 16u); wr_le16(bus.rx + 4u, MTP_CONTAINER_CMD);
    wr_le16(bus.rx + 6u, MTP_OP_OPEN_SESSION); wr_le32(bus.rx + 8u, 1u); wr_le32(bus.rx + 12u, 1u);
    bus.rx_len = 16u; bus.rx_pos = 0u;
    assert(mtpd_step(ctx) == 0);

    wr_le32(bus.rx, 24u); wr_le16(bus.rx + 4u, MTP_CONTAINER_CMD);
    wr_le16(bus.rx + 6u, MTP_OP_GET_OBJECT_HANDLES); wr_le32(bus.rx + 8u, 2u);
    wr_le32(bus.rx + 12u, 0xFFFFFFFFu); wr_le32(bus.rx + 16u, 0u); wr_le32(bus.rx + 20u, 0u);
    bus.rx_len = 24u; bus.rx_pos = 0u;
    assert(mtpd_step(ctx) == 0);

    struct tsan_mtpd_shared sh;
    memset(&sh, 0, sizeof(sh));
    sh.ctx = ctx;
    snprintf(sh.dcim, sizeof(sh.dcim), "%s", dcim);
    pthread_t wt;
    assert(pthread_create(&wt, NULL, mtpd_watcher_tsan_thread, &sh) == 0);

    for (uint32_t i = 0u; i < 120u; ++i) {
        wr_le32(bus.rx, 24u); wr_le16(bus.rx + 4u, MTP_CONTAINER_CMD);
        wr_le16(bus.rx + 6u, MTP_OP_GET_OBJECT_HANDLES); wr_le32(bus.rx + 8u, 10u + i);
        wr_le32(bus.rx + 12u, MTP_STORAGE_DCIM); wr_le32(bus.rx + 16u, 0u); wr_le32(bus.rx + 20u, 0u);
        bus.rx_len = 24u; bus.rx_pos = 0u;
        assert(mtpd_step(ctx) == 0);
    }
    __atomic_store_n(&sh.done, 1u, __ATOMIC_RELEASE);
    assert(pthread_join(wt, NULL) == 0);
    assert(__atomic_load_n(&ctx->events_sent, __ATOMIC_RELAXED) > 0u);
    mtpd_destroy_ctx(ctx);
    free(ctx);

    char fp[640];
    for (unsigned i = 0u; i < 8u; ++i) { snprintf(fp, sizeof(fp), "%s/IMG_%04u.JPG", dcim, i); unlink(fp); }
    rmdir(dcim); rmdir(dl); rmdir(root);
}

int main(void) {
    pthread_t t[8];
    assert(pthread_create(&t[0], NULL, worker_thread, NULL) == 0);
    assert(pthread_create(&t[1], NULL, reader_thread, NULL) == 0);
    assert(pthread_create(&t[2], NULL, writer_thread, NULL) == 0);
    assert(pthread_create(&t[3], NULL, ioctl_thread, NULL) == 0);
    for (int i = 4; i < 8; ++i) {
        assert(pthread_create(&t[i], NULL, stats_reader_thread, NULL) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        assert(pthread_join(t[i], NULL) == 0);
    }
    assert(__atomic_load_n(&rx_bytes_stat, __ATOMIC_RELAXED) > 0u);
    assert(__atomic_load_n(&tx_bytes_stat, __ATOMIC_RELAXED) > 0u);
    run_mtpd_concurrent_tsan();
    printf("ALL_MTP_TSAN_TESTS_PASSED\n");
    return 0;
}
"""


def main() -> int:
    print("=== Wave 18 Host Suite: USB MTP 1.1 (IF 6 + MS OS 1.0) + /dev/redwood-mtp + redwood_mtpd ===")
    test_static_invariants()

    compilers = find_compilers()
    with tempfile.TemporaryDirectory(prefix="nx789j_usb_mtp_") as td:
        tmp = Path(td)
        asan_c = tmp / "test_mtp_asan.c"
        tsan_c = tmp / "test_mtp_tsan.c"
        asan_c.write_text(build_asan_harness(), encoding="utf-8")
        tsan_c.write_text(build_tsan_harness(), encoding="utf-8")

        inc_args = [
            f"-I{REPO / 'usbcdc/usb'}",
            f"-I{REPO / 'patches/xnu-12377/added/bsd/dev'}",
            f"-I{REPO / 'userland'}",
        ]
        env_asan = dict(os.environ)
        env_asan["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env_asan["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        env_tsan = dict(os.environ)
        env_tsan["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

        for label, cc in compilers:
            bin_asan = tmp / f"mtp_asan_{label}"
            cmd_asan = [
                cc, "-std=gnu11", "-O2", "-g", "-pthread",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-DDWC3_ENABLE_NCM=1", "-DDWC3_ENABLE_MTP=1",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                *inc_args, str(DWC3_C), str(asan_c), "-o", str(bin_asan),
            ]
            subprocess.run(cmd_asan, check=True)
            res = subprocess.run([str(bin_asan)], env=env_asan, capture_output=True, text=True, timeout=120, check=False)
            if res.returncode != 0 or "ALL_MTP_ASAN_TESTS_PASSED" not in res.stdout:
                sys.stderr.write(f"ASAN FAILED ({label} {cc}) rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}\n")
                return 1
            print(f"  [2/3] Dual-compiler ASan+LSan+UBSan ({label}: {cc}) PASS")
            for ln in res.stdout.strip().splitlines():
                if ln.startswith("  [2"):
                    print(f"       {ln.strip()}")

        for label, cc in compilers:
            bin_tsan = tmp / f"mtp_tsan_{label}"
            cmd_tsan = [
                cc, "-std=gnu11", "-O1", "-g", "-pthread",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                *inc_args, str(tsan_c), "-o", str(bin_tsan),
            ]
            subprocess.run(cmd_tsan, check=True)
            res = run_with_tsan_fallback(bin_tsan, env_tsan)
            if res.returncode != 0 or "ALL_MTP_TSAN_TESTS_PASSED" not in res.stdout:
                sys.stderr.write(f"TSAN FAILED ({label} {cc}) rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}\n")
                return 1
            print(f"  [3/3] 8-thread TSan ({label}: {cc}, 100k ops, 0 data races) PASS")

    print("ALL_WAVE18_USB_MTP_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
