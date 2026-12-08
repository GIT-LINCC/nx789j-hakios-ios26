#!/usr/bin/env python3
"""Host ASan+LSan+UBSan unit tests for Phase U1 USB-C DRD + xHCI + Class Drivers (NX789J SM8750).

Covers:
  1. Static redlines: pure LF (CR=0), zero ml_io_unmap(), zero floating-point types in kernel code,
     hard-forbidden SPMI PPID 0x1ee guard, COM6/COM7 zero-regression default DEVICE policy.
  2. Real production C compilation of redwood_xhci.c & redwood_usb_drd.c under
     -Wall -Wextra -Werror -fsanitize=address,undefined with leak detection:
     - SM8750 XHCI_WRITE_64_HI_LO strict HI->LO register ordering audit
     - xHCI init, HCRST, DCBAA/Scratchpad/ERST, No-Op Command self-test + 72-cmd ring wrap
     - Root Hub port scan/reset, Enable Slot, Address Device, EP0 Control, Config Descriptor parser
     - USB Mass Storage BOT/SCSI: INQUIRY, TUR, READ CAPACITY(10), READ(10), default WRITE -EROFS guard
     - USB HID Boot Keyboard (press/release/rollover) & Boot Mouse signed delta decoder
     - USB Audio Class 2.0 (UAC2) descriptor & Isochronous endpoint parser
     - PMIC GLink UCSI (32779) v1/v2 & AltMode/PAN (32780) DP/HPD/orientation codecs
     - DRD DEVICE -> HOST -> DEVICE transitions, SPMI 0x7FD whitelist & RO degradation,
       and atomic fail-closed rollback restoring COM6/COM7 on host failure.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
XHCI_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_xhci.h"
XHCI_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_xhci.c"
DRD_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_usb_drd.h"
DRD_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_usb_drd.c"
USB_DATA_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_usb_data.c"
USB_DBG_C = REPO / "usbcdc/kernel/QcomXnuUsbDebug.c"
USB_DBG_H = REPO / "usbcdc/include/QcomXnuUsbDebug.h"
USB_HC_H = REPO / "usbcdc/include/UsbHostClass.h"
USB_HC_C = REPO / "usbcdc/usb/UsbHostClass.c"
PEXP_USB_H = REPO / "patches/xnu-12377/added/pexpert/pexpert/qcom_usb_debug.h"
HOOKS_PATCH = REPO / "patches/xnu-12377/p1-usb-nfc-hooks.patch"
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


def test_static_redlines():
    verify_py = REPO / "scripts/kernel/verify_usb_nfc_live.py"
    for p in (XHCI_H, XHCI_C, DRD_H, DRD_C, USB_DATA_C, USB_DBG_C, USB_DBG_H, USB_HC_H, USB_HC_C, PEXP_USB_H, HOOKS_PATCH, TEST_PY, verify_py):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"

    for p in (XHCI_H, XHCI_C, DRD_H, DRD_C, USB_HC_H, USB_HC_C):
        txt = p.read_text(encoding="utf-8")
        nocmt = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
        nocmt = re.sub(r"//.*", "", nocmt)
        assert "ml_io_unmap(" not in nocmt, f"Forbidden ml_io_unmap in {p.name}"
        assert not re.search(r"\b(float|double)\b", nocmt), f"FP type found in {p.name}"

    # Verify Flash LED 0x1ee hard-skip, GSNPSID/USB2-LPM guards & strictly RO sysctls
    drd_txt = DRD_C.read_text(encoding="utf-8")
    assert "RWDRD_PPID_FLASH_FORBIDDEN" in drd_txt
    assert "RWDRD_ROLE_DEVICE" in drd_txt
    assert "RWDRD_DWC3_GSNPSID" in drd_txt
    assert "dwc3_ensure_no_usb2_lpm" in drd_txt
    assert "rwdrd_read_usb2_lpm(" in drd_txt and "usb2_lpm=%u" in drd_txt
    assert "RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM" in drd_txt
    assert "drd_ucsi_ro_synced" in drd_txt
    m_batt = re.search(r"redwood_usb_drd_on_battmgr\([^)]*\)\s*\{(.+?)\n\}", drd_txt, flags=re.S)
    assert m_batt is not None
    assert m_batt.group(1).index("lck_mtx_unlock(&rwdrd_lock)") < m_batt.group(1).index("if (do_ucsi_ro_sync)"), (
        "One-shot RO UCSI read MUST execute outside rwdrd_lock"
    )
    # Wave 21: UCSI GLink RX evaluates ROLE_AUTO & sysctl/ioctl RO UCSI sync runs outside rwdrd_lock
    m_grx = re.search(r"drd_on_pmic_glink_rx\([^)]*\)\s*\{(.+?)\n\}", drd_txt, flags=re.S)
    assert m_grx is not None and "rwdrd_eval_auto_role(&rwdrd_kern)" in m_grx.group(1), (
        "drd_on_pmic_glink_rx() MUST evaluate ROLE_AUTO on UCSI READ_BUF updates"
    )
    m_role = re.search(r"sysctl_nx789j_usb_role\([^)]*\)\s*\{(.+?)\n\}", drd_txt, flags=re.S)
    assert m_role is not None
    assert m_role.group(1).index("lck_mtx_unlock(&rwdrd_lock)") < m_role.group(1).index("if (do_ucsi_ro_sync)"), (
        "sysctl_nx789j_usb_role() RO UCSI read MUST execute outside rwdrd_lock"
    )
    assert "partner_type == 4u" in drd_txt, "Missing UCSI Cable+UFP (partner_type=4) support"
    assert "return rc < 0 ? -rc : rc;" in drd_txt
    for node in ("nx789j_usb_pd_stats", "nx789j_usb_pd_caps", "nx789j_usb_pd_sink_caps", "nx789j_usb_pd_mv",
                 "nx789j_usb_pd_ma", "nx789j_usb_pd_mw", "nx789j_usb_pd_pps_active",
                 "nx789j_chg_thermal", "nx789j_usb_xhci_stats"):
        m = re.search(rf"SYSCTL_PROC\(_hw,\s*OID_AUTO,\s*{node},\s*([^,]+),", drd_txt)
        assert m is not None, f"Missing sysctl hw.{node}"
        assert "CTLFLAG_RD" in m.group(1) and "CTLFLAG_RW" not in m.group(1), (
            f"hw.{node} MUST be strictly read-only (CTLFLAG_RD): {m.group(1)}"
        )

    # Verify rusb_strategy() and rusb_open() take rxhci_lock BEFORE dereferencing rxhci_kern,
    # and enforce strict acyclic lock hierarchy: rwdrd_lock -> rxhci_lock (redwood_xhci.c NEVER touches rwdrd_lock)
    xhci_txt = XHCI_C.read_text(encoding="utf-8")
    assert "rwdrd_lock" not in xhci_txt, "AB-BA risk: redwood_xhci.c MUST NEVER acquire rwdrd_lock"
    m_open = re.search(r"rusb_open\([^)]*\)\s*\{(.+?)\n\}", xhci_txt, flags=re.S)
    assert m_open is not None, "Missing rusb_open() in redwood_xhci.c"
    assert m_open.group(1).index("lck_mtx_lock(&rxhci_lock)") < m_open.group(1).index("rxhci_kern.running"), (
        "rusb_open() MUST lock rxhci_lock before reading rxhci_kern.running"
    )
    m_strat = re.search(r"rusb_strategy\(struct buf \*bp\)\s*\{(.+?)\n\}", xhci_txt, flags=re.S)
    assert m_strat is not None, "Missing rusb_strategy() in redwood_xhci.c"
    body = m_strat.group(1)
    assert body.index("lck_mtx_lock(&rxhci_lock)") < body.index("rxhci_kern.devs["), (
        "rusb_strategy() MUST lock rxhci_lock before accessing rxhci_kern.devs[]"
    )
    for fn in ("sysctl_nx789j_usb_drd_stats", "sysctl_nx789j_usb_xhci_stats"):
        m_fn = re.search(rf"{fn}\([^)]*\)\s*\{{(.+?)\n\}}", drd_txt, flags=re.S)
        assert m_fn is not None, f"Missing {fn}() in redwood_usb_drd.c"
        fb = m_fn.group(1)
        assert fb.index("lck_mtx_lock(&rwdrd_lock)") < fb.index("redwood_xhci_kernel_lock()") < fb.index("redwood_xhci_kernel_unlock()") < fb.index("lck_mtx_unlock(&rwdrd_lock)"), (
            f"{fn}() MUST obey strict lock hierarchy rwdrd_lock -> rxhci_lock"
        )
    # Wave 23: read-only USB-PD temperature fusion (0 PMIC writes, unlocked fallback)
    assert "rwpd_select_temp_dc(" in DRD_H.read_text(encoding="utf-8")
    assert "rwpd_select_temp_dc(" in drd_txt
    m_pd_sys = re.search(r"sysctl_nx789j_usb_pd_stats\([^)]*\)\s*\{(.+?)\n\}", drd_txt, flags=re.S)
    assert m_pd_sys is not None and "rwpd_fill_missing_temp_ro(&snap)" in m_pd_sys.group(1)
    assert m_pd_sys.group(1).index("lck_mtx_unlock(&rwdrd_lock)") < m_pd_sys.group(1).index("rwpd_fill_missing_temp_ro(&snap)"), (
        "rwpd_fill_missing_temp_ro() MUST run after releasing rwdrd_lock"
    )
    # Wave 26: ESD / cable detach-attach recovery & xHCI/DRD boundary hardening invariants
    assert "rxhci_quiesce_hw_state(" in xhci_txt, "Missing rxhci_quiesce_hw_state() zombie-IRQ cleanup in redwood_xhci.c"
    assert "rxhci_release_slot(" in XHCI_H.read_text(encoding="utf-8") and "rxhci_release_slot(" in xhci_txt
    assert "RXHCI_TRB_DISABLE_SLOT" in xhci_txt, "Missing DISABLE_SLOT cleanup in redwood_xhci.c"
    assert "RXHCI_STS_HSE | RXHCI_STS_HCH" in xhci_txt, "Missing wait_event() HSE/HCH fail-fast guard"
    m_kstart = re.search(r"redwood_xhci_kernel_start\([^)]*\)\s*\{(.+?)\n\}", xhci_txt, flags=re.S)
    assert m_kstart is not None and "rxhci_halt(&rxhci_kern)" in m_kstart.group(1), (
        "redwood_xhci_kernel_start() MUST halt xHCI if noop selftest fails"
    )
    assert "resume_device_with_retry(" in drd_txt, "Missing resume_device_with_retry() in redwood_usb_drd.c"
    assert "!(target == RWDRD_ROLE_DEVICE && ctx->device_suspended)" in drd_txt, (
        "rwdrd_switch_role() MUST allow retrying COM6/COM7 recovery when device_suspended=true"
    )
    assert "ctx->current_role == RWDRD_ROLE_HOST || ctx->device_suspended" in drd_txt, (
        "rwdrd_eval_auto_role() MUST retry COM6/COM7 recovery when device_suspended=true"
    )
    assert "orient != RWDRD_ORIENT_CC1 && orient != RWDRD_ORIENT_CC2" in drd_txt, (
        "rwdrd_apply_qmp_orientation() MUST ignore RWDRD_ORIENT_OPEN"
    )
    assert "memset(ctx->pd.src_pdos, 0, sizeof(ctx->pd.src_pdos));" in drd_txt, (
        "UCSI cable detach MUST clear stale src_pdos[]"
    )
    # Wave 27: USB-PD 3.1/3.2 SPR AVS, multi-page PDO & SinkCap read-only telemetry invariants
    assert "RWPD_APDO_TYPE_SPR_AVS" in DRD_H.read_text(encoding="utf-8")
    assert "rwpd_ingest_ucsi_pdos_at(" in drd_txt and "rwpd_format_sink_caps(" in drd_txt
    assert "memset(ctx->pd.sink_pdos, 0, sizeof(ctx->pd.sink_pdos));" in drd_txt
    print("[PASS] Static redlines: CR=0, zero ml_io_unmap, zero FP, 0x1ee/GSNPSID/LPM/acyclic-lock/Wave23-27 guards, 9x RO sysctls")


HARNESS_C = r"""
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_xhci.h"
#include "redwood_usb_drd.h"
#include "UsbHostClass.h"

/* ======================== Mock SM8750 xHCI Controller ======================== */

struct mock_xhci {
	uint32_t regs[RXHCI_MMIO_SIZE / 4u];
	uint8_t *dma_cpu;
	uint64_t dma_addr;

	/* Record HI-LO 64-bit write verification */
	uint32_t last_wr_off;
	uint32_t hilo_checks;
	uint32_t hilo_violations;

	/* Fake Command/Event Ring HW state */
	uint64_t dcbaap;
	uint64_t crcr;
	uint64_t erstba;
	uint64_t erdp;
	uint32_t cmd_deq;
	uint8_t  cmd_ccs;
	uint32_t evt_enq;
	uint8_t  evt_pcs;
	uint32_t ep0_deq[RXHCI_MAX_DEV_SLOTS];
	uint8_t  ep0_ccs[RXHCI_MAX_DEV_SLOTS];
	uint32_t bin_deq[RXHCI_MAX_DEV_SLOTS];
	uint8_t  bin_ccs[RXHCI_MAX_DEV_SLOTS];
	uint32_t bout_deq[RXHCI_MAX_DEV_SLOTS];
	uint8_t  bout_ccs[RXHCI_MAX_DEV_SLOTS];

	/* Wave 6 mock overrides & protocol audit counters */
	const uint8_t *custom_dev_desc;
	uint32_t       custom_dev_desc_len;
	const uint8_t *custom_cfg_desc;
	uint32_t       custom_cfg_desc_len;
	uint8_t        port1_reset_speed; /* 0 -> default HIGH */
	uint32_t       wpr_count;
	uint32_t       eval_ctx_count;
	uint32_t       config_ep_add_flags;
	uint32_t       set_iface_count;
	uint16_t       last_set_iface_alt;
	uint32_t       bomsr_count;
	uint32_t       clear_halt_count;

	/* Fake MSC Flash Drive on Port 1 (Slot 1) */
	uint8_t  msc_disk[1024u * 512u];
	uint8_t  msc_pending_cdb[16];
	uint32_t msc_pending_tag;
	uint32_t msc_pending_len;
	uint8_t  msc_pending_dir;
	uint8_t  msc_stage; /* 0=idle/cbw, 1=data, 2=csw */
	uint32_t msc_write_cmds;
	bool     msc_4tb_mode;
	bool     msc_tur_ua_once;
	uint64_t msc_last_read16_lba;

	bool     fail_halt;
	/* Wave 26 ESD / detach fault injection & resource audit */
	bool     slot_used[RXHCI_MAX_DEV_SLOTS];
	uint32_t disable_slot_count;
	uint32_t delay_calls;
	bool     fail_addr_dev;
	bool     fail_get_dev_desc;
	bool     inject_hse_on_cmd;
	bool     fail_start_rs;
};

static uint8_t *
dma_ptr(struct mock_xhci *m, uint64_t dma)
{
	assert(dma >= m->dma_addr && dma < m->dma_addr + RXHCI_DMA_BYTES);
	return m->dma_cpu + (size_t)(dma - m->dma_addr);
}

static void
mock_push_evt(struct mock_xhci *m, uint64_t param, uint32_t status, uint32_t ctrl)
{
	struct rxhci_erst_entry *erst = (struct rxhci_erst_entry *)(void *)dma_ptr(m, m->erstba);
	struct rxhci_trb *er = (struct rxhci_trb *)(void *)dma_ptr(m, erst[0].ring_base);
	struct rxhci_trb *e = &er[m->evt_enq];
	e->param = param;
	e->status = status;
	e->control = (ctrl & ~RXHCI_TRB_C) | (uint32_t)m->evt_pcs;
	m->evt_enq++;
	if (m->evt_enq >= erst[0].ring_size) {
		m->evt_enq = 0u;
		m->evt_pcs ^= 1u;
	}
}

static const uint8_t fake_msc_dev_desc[18] = {
	18, 1, 0x00, 0x02, 0x00, 0x00, 0x00, 64,
	0x81, 0x07, 0x67, 0x55, 0x00, 0x01, 1, 2, 3, 1
};

static const uint8_t fake_msc_cfg_desc[] = {
	9, 2, 32, 0, 1, 1, 0, 0x80, 100,
	9, 4, 0, 0, 2, 0x08, 0x06, 0x50, 0,
	7, 5, 0x81, 2, 0x00, 0x02, 0,
	7, 5, 0x02, 2, 0x00, 0x02, 0,
};

static void
mock_process_cmd_ring(struct mock_xhci *m)
{
	struct rxhci_trb *cr = (struct rxhci_trb *)(void *)dma_ptr(m, m->crcr & ~0x3fULL);
	for (;;) {
		struct rxhci_trb *t = &cr[m->cmd_deq];
		if ((t->control & RXHCI_TRB_C) != (uint32_t)m->cmd_ccs) {
			break;
		}
		uint64_t tdma = (m->crcr & ~0x3fULL) + (uint64_t)m->cmd_deq * sizeof(struct rxhci_trb);
		uint32_t type = RXHCI_TRB_GET_TYPE(t->control);
		if (type == RXHCI_TRB_LINK) {
			m->cmd_deq = 0u;
			if ((t->control & RXHCI_TRB_TC) != 0u) {
				m->cmd_ccs ^= 1u;
			}
			continue;
		}
		m->cmd_deq++;
		uint8_t slot_out = RXHCI_TRB_GET_SLOT(t->control);
		uint32_t cc = RXHCI_CC_SUCCESS;
		if (m->inject_hse_on_cmd) {
			uint32_t cap = m->regs[0] & 0xffu;
			m->regs[(cap + RXHCI_OP_USBSTS) / 4u] |= RXHCI_STS_HSE;
			/* Hardware halts / stops producing command completions on Host System Error */
			return;
		}
		if (type == RXHCI_TRB_ENABLE_SLOT) {
			slot_out = 0u;
			for (uint8_t s = 0u; s < RXHCI_MAX_DEV_SLOTS; s++) {
				if (!m->slot_used[s]) {
					m->slot_used[s] = true;
					slot_out = (uint8_t)(s + 1u);
					break;
				}
			}
			if (slot_out == 0u) {
				cc = 9u; /* No Slots Available Error */
			}
		} else if (type == RXHCI_TRB_DISABLE_SLOT) {
			m->disable_slot_count++;
			if (slot_out >= 1u && slot_out <= RXHCI_MAX_DEV_SLOTS) {
				m->slot_used[slot_out - 1u] = false;
				m->ep0_deq[slot_out - 1u] = 0u;
				m->ep0_ccs[slot_out - 1u] = 1u;
				m->bin_deq[slot_out - 1u] = 0u;
				m->bin_ccs[slot_out - 1u] = 1u;
				m->bout_deq[slot_out - 1u] = 0u;
				m->bout_ccs[slot_out - 1u] = 1u;
			}
		} else if (type == RXHCI_TRB_ADDRESS_DEV && m->fail_addr_dev) {
			cc = 4u; /* xHCI Table 6-90: USB Transaction Error */
		} else if (type == RXHCI_TRB_EVAL_CTX) {
			m->eval_ctx_count++;
		} else if (type == RXHCI_TRB_CONFIG_EP && t->param != 0ULL) {
			const uint32_t *icc = (const uint32_t *)(const void *)dma_ptr(m, t->param);
			m->config_ep_add_flags = icc[1];
		}
		mock_push_evt(m, tdma, (cc << 24),
		    RXHCI_TRB_TYPE(RXHCI_TRB_CMD_COMP_EVT) | RXHCI_TRB_SLOT(slot_out));
	}
}

static void
mock_process_ep0(struct mock_xhci *m, uint8_t slot)
{
	/* EP0 ring sits at DMA_OFF_EP0_RING_BASE (0x8000) + (slot-1)*4096 */
	uint64_t rbase = m->dma_addr + 0x8000u + (uint64_t)(slot - 1u) * 4096ULL;
	struct rxhci_trb *ring = (struct rxhci_trb *)(void *)dma_ptr(m, rbase);

	uint64_t setup = 0ULL;
	uint64_t data_dma = 0ULL;
	uint32_t data_len = 0u;
	uint32_t *deq = &m->ep0_deq[slot - 1u];
	uint8_t *ccs = &m->ep0_ccs[slot - 1u];

	for (;;) {
		struct rxhci_trb *t = &ring[*deq];
		if ((t->control & RXHCI_TRB_C) != (uint32_t)*ccs) {
			break;
		}
		uint64_t tdma = rbase + (uint64_t)(*deq) * sizeof(struct rxhci_trb);
		uint32_t type = RXHCI_TRB_GET_TYPE(t->control);
		if (type == RXHCI_TRB_LINK) {
			*deq = 0u;
			if ((t->control & RXHCI_TRB_TC) != 0u) {
				*ccs ^= 1u;
			}
			continue;
		}
		(*deq)++;
		if (type == RXHCI_TRB_SETUP) {
			setup = t->param;
		} else if (type == RXHCI_TRB_DATA) {
			data_dma = t->param;
			data_len = t->status & 0x1ffffu;
		} else if (type == RXHCI_TRB_STATUS) {
			uint8_t bm = (uint8_t)(setup & 0xffu);
			uint8_t req = (uint8_t)((setup >> 8) & 0xffu);
			uint16_t val = (uint16_t)((setup >> 16) & 0xffffu);
			uint32_t resid = 0u;
			if (req == 0x06u && (val >> 8) == 1u && m->fail_get_dev_desc) {
				mock_push_evt(m, tdma, (4u << 24) | data_len,
				    RXHCI_TRB_TYPE(RXHCI_TRB_TRANSFER_EVT) | RXHCI_TRB_SLOT(slot) | (1u << 16));
				continue;
			}
			if (req == 0x06u && data_dma != 0ULL) {
				const uint8_t *src = NULL;
				uint32_t slen = 0u;
				if ((val >> 8) == 1u) {
					src = m->custom_dev_desc ? m->custom_dev_desc : fake_msc_dev_desc;
					slen = m->custom_dev_desc ? m->custom_dev_desc_len : (uint32_t)sizeof(fake_msc_dev_desc);
				} else if ((val >> 8) == 2u) {
					src = m->custom_cfg_desc ? m->custom_cfg_desc : fake_msc_cfg_desc;
					slen = m->custom_cfg_desc ? m->custom_cfg_desc_len : (uint32_t)sizeof(fake_msc_cfg_desc);
				}
				if (src != NULL) {
					uint32_t cpy = data_len < slen ? data_len : slen;
					memcpy(dma_ptr(m, data_dma), src, cpy);
					resid = data_len - cpy;
				}
			} else if (bm == 0x01u && req == 0x0bu) {
				/* SET_INTERFACE (e.g. UAC2 streaming alt select / mute alt 0) */
				m->set_iface_count++;
				m->last_set_iface_alt = val;
			} else if (bm == 0x21u && req == 0xffu) {
				/* MSC Bulk-Only Mass Storage Reset */
				m->bomsr_count++;
				m->msc_stage = 0u;
			} else if (bm == 0x02u && req == 0x01u && val == 0u) {
				/* CLEAR_FEATURE(ENDPOINT_HALT) */
				m->clear_halt_count++;
			}
			mock_push_evt(m, tdma, (RXHCI_CC_SUCCESS << 24) | resid,
			    RXHCI_TRB_TYPE(RXHCI_TRB_TRANSFER_EVT) | RXHCI_TRB_SLOT(slot) | (1u << 16));
		}
	}
}

static void
mock_process_bulk(struct mock_xhci *m, uint8_t slot, uint32_t dci)
{
	bool is_in = (dci & 1u) != 0u;
	uint64_t rbase = m->dma_addr + (is_in ? 0xc000u : 0x10000u) + (uint64_t)(slot - 1u) * 4096ULL;
	struct rxhci_trb *ring = (struct rxhci_trb *)(void *)dma_ptr(m, rbase);
	uint32_t *deq = is_in ? &m->bin_deq[slot - 1u] : &m->bout_deq[slot - 1u];
	uint8_t *ccs = is_in ? &m->bin_ccs[slot - 1u] : &m->bout_ccs[slot - 1u];

	for (;;) {
		struct rxhci_trb *t = &ring[*deq];
		if ((t->control & RXHCI_TRB_C) != (uint32_t)*ccs) {
			break;
		}
		uint64_t tdma = rbase + (uint64_t)(*deq) * sizeof(struct rxhci_trb);
		uint32_t type = RXHCI_TRB_GET_TYPE(t->control);
		if (type == RXHCI_TRB_LINK) {
			*deq = 0u;
			if ((t->control & RXHCI_TRB_TC) != 0u) {
				*ccs ^= 1u;
			}
			continue;
		}
		(*deq)++;
		uint8_t *buf = dma_ptr(m, t->param);
		uint32_t len = t->status & 0x1ffffu;
		if (!is_in && m->msc_stage == 0u && len == 31u) {
			m->msc_pending_tag = (uint32_t)buf[4] | ((uint32_t)buf[5] << 8) |
			                     ((uint32_t)buf[6] << 16) | ((uint32_t)buf[7] << 24);
			m->msc_pending_len = (uint32_t)buf[8] | ((uint32_t)buf[9] << 8) |
			                     ((uint32_t)buf[10] << 16) | ((uint32_t)buf[11] << 24);
			m->msc_pending_dir = buf[12];
			memcpy(m->msc_pending_cdb, buf + 15, 16u);
			m->msc_stage = (m->msc_pending_len > 0u) ? 1u : 2u;
		} else if (!is_in && m->msc_stage == 1u) {
			if (m->msc_pending_cdb[0] == 0x2au) {
				uint32_t lba = ((uint32_t)m->msc_pending_cdb[2] << 24) |
				               ((uint32_t)m->msc_pending_cdb[3] << 16) |
				               ((uint32_t)m->msc_pending_cdb[4] << 8) |
				               (uint32_t)m->msc_pending_cdb[5];
				memcpy(m->msc_disk + lba * 512u, buf, len);
				m->msc_write_cmds++;
			}
			m->msc_stage = 2u;
		} else if (is_in && m->msc_stage == 1u) {
			uint8_t op = m->msc_pending_cdb[0];
			if (op == 0x12u && len >= 36u) {
				memset(buf, 0, len);
				memcpy(buf + 8, "SanDisk ", 8u);
				memcpy(buf + 16, "Ultra Fit       ", 16u);
			} else if (op == 0x03u && len >= 18u) {
				/* REQUEST SENSE: Unit Attention (SK=0x06, ASC=0x28) */
				memset(buf, 0, len);
				buf[0] = 0x70u; buf[2] = 0x06u; buf[12] = 0x28u;
			} else if (op == 0x25u && len >= 8u) {
				if (m->msc_4tb_mode) {
					buf[0] = 0xffu; buf[1] = 0xffu; buf[2] = 0xffu; buf[3] = 0xffu;
				} else {
					/* last LBA = 1023, blk_size = 512 */
					buf[0] = 0; buf[1] = 0; buf[2] = 0x03; buf[3] = 0xff;
				}
				buf[4] = 0; buf[5] = 0; buf[6] = 0x02; buf[7] = 0x00;
			} else if (op == 0x9eu && len >= 32u) {
				/* READ CAPACITY(16): 4 TiB (last_lba = 0x1FFFFFFFF -> 0x200000000 blocks) */
				memset(buf, 0, len);
				buf[3] = 0x01u; buf[4] = 0xffu; buf[5] = 0xffu; buf[6] = 0xffu; buf[7] = 0xffu;
				buf[10] = 0x02u; buf[11] = 0x00u; /* 512 B */
			} else if (op == 0x28u) {
				uint32_t lba = ((uint32_t)m->msc_pending_cdb[2] << 24) |
				               ((uint32_t)m->msc_pending_cdb[3] << 16) |
				               ((uint32_t)m->msc_pending_cdb[4] << 8) |
				               (uint32_t)m->msc_pending_cdb[5];
				memcpy(buf, m->msc_disk + lba * 512u, len);
			} else if (op == 0x88u) {
				/* READ(16) */
				uint64_t lba = 0ULL;
				for (int i = 0; i < 8; i++) {
					lba = (lba << 8) | m->msc_pending_cdb[2 + i];
				}
				m->msc_last_read16_lba = lba;
				memcpy(buf, m->msc_disk + (lba & 0x3ffULL) * 512u, len);
			}
			m->msc_stage = 2u;
		} else if (is_in && m->msc_stage == 2u && len == 13u) {
			buf[0] = 0x55; buf[1] = 0x53; buf[2] = 0x42; buf[3] = 0x53;
			buf[4] = (uint8_t)(m->msc_pending_tag & 0xffu);
			buf[5] = (uint8_t)((m->msc_pending_tag >> 8) & 0xffu);
			buf[6] = (uint8_t)((m->msc_pending_tag >> 16) & 0xffu);
			buf[7] = (uint8_t)((m->msc_pending_tag >> 24) & 0xffu);
			buf[8] = buf[9] = buf[10] = buf[11] = 0u;
			if (m->msc_pending_cdb[0] == 0x00u && m->msc_tur_ua_once) {
				m->msc_tur_ua_once = false;
				buf[12] = 1u; /* Check Condition / Unit Attention */
			} else {
				buf[12] = 0u; /* Command Passed */
			}
			m->msc_stage = 0u;
		}
		mock_push_evt(m, tdma, (RXHCI_CC_SUCCESS << 24),
		    RXHCI_TRB_TYPE(RXHCI_TRB_TRANSFER_EVT) | RXHCI_TRB_SLOT(slot) | (dci << 16));
	}
}

static uint32_t
mx_rd32(void *c, uint32_t off)
{
	struct mock_xhci *m = (struct mock_xhci *)c;
	return m->regs[off / 4u];
}

static void
mx_wr32(void *c, uint32_t off, uint32_t val)
{
	struct mock_xhci *m = (struct mock_xhci *)c;
	uint32_t cap = m->regs[0] & 0xffu;
	uint32_t rt  = m->regs[RXHCI_CAP_RTSOFF / 4u] & ~0x1fu;
	uint32_t db  = m->regs[RXHCI_CAP_DBOFF / 4u] & ~0x3u;

	/* Audit mandatory SM8750 XHCI_WRITE_64_HI_LO on CRCR, DCBAAP, ERSTBA, ERDP */
	uint32_t lo64[] = {
		cap + RXHCI_OP_CRCR,
		cap + RXHCI_OP_DCBAAP,
		rt + RXHCI_RT_ERSTBA(0),
		rt + RXHCI_RT_ERDP(0),
	};
	for (unsigned i = 0u; i < 4u; i++) {
		if (off == lo64[i]) {
			m->hilo_checks++;
			if (m->last_wr_off != lo64[i] + 4u) {
				m->hilo_violations++;
			}
		}
	}
	m->last_wr_off = off;
	uint32_t prev = m->regs[off / 4u];
	if (off == cap + RXHCI_OP_USBSTS) {
		uint32_t ro = prev & (RXHCI_STS_HCH | RXHCI_STS_CNR);
		m->regs[off / 4u] = ro | ((prev & ~(RXHCI_STS_HCH | RXHCI_STS_CNR)) & ~val);
		return;
	}
	if (off == rt + RXHCI_RT_IMAN(0)) {
		uint32_t ip = (prev & RXHCI_IMAN_IP) & ~(val & RXHCI_IMAN_IP);
		m->regs[off / 4u] = (val & ~RXHCI_IMAN_IP) | ip;
		return;
	}
	m->regs[off / 4u] = val;

	if (off == cap + RXHCI_OP_USBCMD) {
		if ((val & RXHCI_CMD_HCRST) != 0u) {
			m->regs[off / 4u] &= ~RXHCI_CMD_HCRST;
			m->regs[(cap + RXHCI_OP_USBSTS) / 4u] = RXHCI_STS_HCH;
			m->cmd_deq = 0u;
			m->cmd_ccs = 1u;
			m->evt_enq = 0u;
			m->evt_pcs = 1u;
			for (unsigned s = 0u; s < RXHCI_MAX_DEV_SLOTS; s++) {
				m->slot_used[s] = false;
				m->ep0_deq[s] = 0u; m->ep0_ccs[s] = 1u;
				m->bin_deq[s] = 0u; m->bin_ccs[s] = 1u;
				m->bout_deq[s] = 0u; m->bout_ccs[s] = 1u;
			}
		} else if ((val & RXHCI_CMD_RS) != 0u) {
			if (!m->fail_start_rs) {
				m->regs[(cap + RXHCI_OP_USBSTS) / 4u] &= ~RXHCI_STS_HCH;
			}
		} else if (!m->fail_halt) {
			m->regs[(cap + RXHCI_OP_USBSTS) / 4u] |= RXHCI_STS_HCH;
		}
	} else if (off == cap + RXHCI_OP_DCBAAP) {
		m->dcbaap = ((uint64_t)m->regs[(off + 4u) / 4u] << 32) | val;
	} else if (off == cap + RXHCI_OP_CRCR) {
		m->crcr = ((uint64_t)m->regs[(off + 4u) / 4u] << 32) | val;
	} else if (off == rt + RXHCI_RT_ERSTBA(0)) {
		m->erstba = ((uint64_t)m->regs[(off + 4u) / 4u] << 32) | val;
	} else if (off == rt + RXHCI_RT_ERDP(0)) {
		m->erdp = ((uint64_t)m->regs[(off + 4u) / 4u] << 32) | val;
	} else if (off >= cap + RXHCI_OP_PORTSC(1) && off <= cap + RXHCI_OP_PORTSC(4) &&
	           ((off - (cap + RXHCI_OP_PORTSC(1))) % 0x10u) == 0u) {
		uint8_t spd = m->port1_reset_speed ? m->port1_reset_speed : RXHCI_SPEED_HIGH;
		if ((val & RXHCI_PORTSC_WPR) != 0u) {
			m->wpr_count++;
			m->regs[off / 4u] = (val & ~(RXHCI_PORTSC_WPR | RXHCI_PORTSC_PR |
			    RXHCI_PORTSC_PLS_MASK | RXHCI_PORTSC_W1C_MASK)) |
			    RXHCI_PORTSC_CCS | RXHCI_PORTSC_PED | RXHCI_PORTSC_PP |
			    ((uint32_t)spd << RXHCI_PORTSC_SPEED_SHIFT) | RXHCI_PORTSC_WRC | RXHCI_PORTSC_PRC;
		} else if ((val & RXHCI_PORTSC_PR) != 0u) {
			m->regs[off / 4u] = (val & ~(RXHCI_PORTSC_PR | RXHCI_PORTSC_PLS_MASK | RXHCI_PORTSC_W1C_MASK)) |
			    RXHCI_PORTSC_CCS | RXHCI_PORTSC_PED | RXHCI_PORTSC_PP |
			    ((uint32_t)spd << RXHCI_PORTSC_SPEED_SHIFT) | RXHCI_PORTSC_PRC;
		} else {
			/* Accurate xHCI 5.4.8 W1C semantics: preserve RO CCS/speed, clear W1C bits written as 1 */
			uint32_t next_w1c = (prev & RXHCI_PORTSC_W1C_MASK) & ~(val & RXHCI_PORTSC_W1C_MASK);
			uint32_t keep_ro = prev & (RXHCI_PORTSC_CCS | RXHCI_PORTSC_SPEED_MASK);
			uint32_t next_ped = (prev & RXHCI_PORTSC_PED) & ~(val & RXHCI_PORTSC_PED);
			m->regs[off / 4u] = (val & ~(RXHCI_PORTSC_CCS | RXHCI_PORTSC_SPEED_MASK |
			    RXHCI_PORTSC_PED | RXHCI_PORTSC_W1C_MASK)) | keep_ro | next_ped | next_w1c;
		}
	} else if (off >= db && off < db + 0x40u) {
		uint8_t slot = (uint8_t)((off - db) / 4u);
		if (slot == 0u) {
			mock_process_cmd_ring(m);
		} else if (val == 1u) {
			mock_process_ep0(m, slot);
		} else {
			mock_process_bulk(m, slot, val);
		}
	}
}

static void mx_delay(void *c, uint32_t us) { (void)us; struct mock_xhci *m = (struct mock_xhci *)c; if (m != NULL) m->delay_calls++; }
static void mx_barrier(void *c) { (void)c; }
static void mx_sync(void *c, void *cpu, size_t b, enum rxhci_sync_dir d) { (void)c; (void)cpu; (void)b; (void)d; }

static void
test_xhci_full_stack(void)
{
	struct mock_xhci m;
	memset(&m, 0, sizeof(m));
	/* Setup SM8750-like xHC capability registers: caplen=0x20, hci=0x0110, 32 slots, 2 ports, 4 scratchpads, CSZ=64 */
	m.regs[RXHCI_CAP_CAPLENGTH / 4u] = (0x0110u << 16) | 0x20u;
	m.regs[RXHCI_CAP_HCSPARAMS1 / 4u] = (2u << 24) | (3u << 8) | 32u;
	m.regs[RXHCI_CAP_HCSPARAMS2 / 4u] = (4u << 27);
	m.regs[RXHCI_CAP_HCCPARAMS1 / 4u] = (1u << 0) | (1u << 2);
	m.regs[RXHCI_CAP_DBOFF / 4u] = 0x0480u;
	m.regs[RXHCI_CAP_RTSOFF / 4u] = 0x0440u;
	m.regs[(0x20u + RXHCI_OP_USBSTS) / 4u] = RXHCI_STS_HCH;
	m.regs[(0x20u + RXHCI_OP_PAGESIZE) / 4u] = 1u; /* 4 KiB */
	/* Port 1 has USB2 High-Speed Mass Storage connected */
	m.regs[(0x20u + RXHCI_OP_PORTSC(1)) / 4u] = RXHCI_PORTSC_CCS | RXHCI_PORTSC_PP;

	/* Seed LBA 0 with known MBR signature 55 AA + test pattern */
	for (size_t i = 0u; i < 512u; i++) {
		m.msc_disk[i] = (uint8_t)((i * 37u) & 0xffu);
	}
	m.msc_disk[510] = 0x55u;
	m.msc_disk[511] = 0xaau;

	uint8_t *arena = NULL;
	assert(posix_memalign((void **)&arena, 4096u, RXHCI_DMA_BYTES) == 0);
	m.dma_cpu = arena;
	m.dma_addr = 0x90000000ULL;

	struct rxhci_ops ops = {
		.cookie = &m, .read32 = mx_rd32, .write32 = mx_wr32,
		.delay_us = mx_delay, .barrier = mx_barrier, .dma_sync = mx_sync,
	};
	struct rxhci_state hc;
	assert(rxhci_init(&hc, &ops, arena, m.dma_addr, RXHCI_DMA_BYTES) == 0);
	assert(hc.running && hc.ctx_size == 64u && hc.max_ports == 2u && hc.max_scratchpads == 4u);
	assert(m.hilo_checks >= 4u && m.hilo_violations == 0u);

	/* Run 72 No-Op commands to prove Link TRB wraparound + cycle bit flip */
	for (int i = 0; i < 72; i++) {
		assert(rxhci_noop_selftest(&hc) == 0);
	}
	assert(hc.noop_passed == 72u);

	/* Scan & enumerate Port 1 */
	uint32_t conn = 0u;
	assert(rxhci_scan_ports(&hc, &conn) == 0);
	assert(conn == 0x1u);

	uint8_t slot = 0u;
	assert(rxhci_enumerate_port(&hc, 1u, &slot) == 0);
	assert(slot == 1u);
	assert(hc.devs[0].vid == 0x0781u && hc.devs[0].pid == 0x5567u);
	assert(hc.devs[0].has_msc && hc.devs[0].msc_ep_in == 0x81u && hc.devs[0].msc_ep_out == 0x02u);

	/* BOT/SCSI INQUIRY, TUR, READ CAPACITY(10), READ(10), WRITE(10) safety */
	assert(rxhci_msc_inquiry(&hc, slot) == 0);
	assert(strcmp(hc.devs[0].msc_vendor, "SanDisk ") == 0);
	assert(rxhci_msc_test_unit_ready(&hc, slot) == 0);
	uint32_t blks = 0u, bsz = 0u;
	assert(rxhci_msc_read_capacity10(&hc, slot, &blks, &bsz) == 0);
	assert(blks == 1024u && bsz == 512u);

	uint8_t sec[512];
	assert(rxhci_msc_read10(&hc, slot, 0u, 1u, sec, sizeof(sec)) == 0);
	assert(sec[510] == 0x55u && sec[511] == 0xaau);
	assert(memcmp(sec, m.msc_disk, 512u) == 0);

	/* Hard read-only default MUST block WRITE(10) with -EROFS and zero disk mutations */
	assert(rxhci_msc_write10(&hc, slot, 1u, 1u, sec, sizeof(sec)) == -EROFS);
	assert(m.msc_write_cmds == 0u);

	/* Explicit unlock allows verified WRITE(10) -> READ(10) round-trip */
	hc.msc_readonly = false;
	assert(rxhci_msc_write10(&hc, slot, 1u, 1u, sec, sizeof(sec)) == 0);
	assert(m.msc_write_cmds == 1u);
	uint8_t sec2[512];
	assert(rxhci_msc_read10(&hc, slot, 1u, 1u, sec2, sizeof(sec2)) == 0);
	assert(memcmp(sec, sec2, 512u) == 0);

	/* Verify HI-LO violations remained strictly 0 across entire run */
	assert(m.hilo_violations == 0u);
	assert(rxhci_halt(&hc) == 0);
	assert(hc.halted_clean && !hc.running);
	free(arena);
	printf("[PASS] xHCI HI-LO, 72x No-Op ring wrap, enumeration & BOT/SCSI MSC verified\n");
}

static void
test_hid_and_uac2_parsers(void)
{
	/* Boot Keyboard press/release & rollover guard */
	uint8_t r0[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
	uint8_t r1[8] = { 0x02, 0, 0x04, 0x05, 0, 0, 0, 0 }; /* LShift + A + B */
	uint8_t r2[8] = { 0x02, 0, 0x04, 0, 0, 0, 0, 0 };    /* Release B */
	uint8_t phantom[8] = { 0, 0, 1, 1, 1, 1, 1, 1 };
	struct rxhci_hid_event ev[8];

	uint32_t n = rxhci_hid_decode_boot_kbd(r0, r1, ev, 8u);
	assert(n == 2u && ev[0].type == RXHCI_HID_EVT_KEY_DOWN && ev[0].usage == 0x04u);
	assert(ev[1].type == RXHCI_HID_EVT_KEY_DOWN && ev[1].usage == 0x05u);
	n = rxhci_hid_decode_boot_kbd(r1, r2, ev, 8u);
	assert(n == 1u && ev[0].type == RXHCI_HID_EVT_KEY_UP && ev[0].usage == 0x05u);
	assert(rxhci_hid_decode_boot_kbd(r2, phantom, ev, 8u) == 0u);

	/* Boot Mouse signed negative deltas + wheel */
	uint8_t mrep[4] = { 0x01u, (uint8_t)(int8_t)-12, (uint8_t)(int8_t)24, (uint8_t)(int8_t)-1 };
	n = rxhci_hid_decode_boot_mouse(mrep, sizeof(mrep), ev, 4u);
	assert(n == 2u && ev[0].dx == -12 && ev[0].dy == 24 && ev[0].wheel == -1 && ev[1].usage == 1u);

	/* UAC2 USB-C DAC descriptor parsing */
	static const uint8_t uac2_cfg[] = {
		9, 2, 74, 0, 2, 1, 0, 0x80, 50,
		9, 4, 0, 0, 0, 0x01, 0x01, 0x20, 0, /* AC Interface (UAC2) */
		9, 4, 1, 1, 2, 0x01, 0x02, 0x20, 0, /* AS Interface alt 1 */
		16, 0x24, 0x01, 1, 0, 1, 1, 0, 0, 0, 2, 3, 0, 0, 0, 0, /* AS_GENERAL: 2 ch */
		6, 0x24, 0x02, 1, 3, 24,            /* FORMAT_TYPE I: 3B subslot, 24-bit */
		7, 5, 0x01, 0x05, 0x20, 0x01, 1,    /* Isoch OUT EP 0x01 MPS=288 */
		7, 5, 0x82, 0x05, 0xc0, 0x00, 1,    /* Isoch IN  EP 0x82 MPS=192 */
		11, 4, 2, 0, 1, 0x03, 0x01, 0x01, 0, 0, 0, /* Extra HID interface */
	};
	struct rxhci_usb_dev_info info;
	memset(&info, 0, sizeof(info));
	rxhci_parse_config_descriptors(uac2_cfg, sizeof(uac2_cfg), &info);
	assert(info.has_uac2 && info.uac2_channels == 2u && info.uac2_bit_res == 24u && info.uac2_subslot_bytes == 3u);
	assert(info.uac2_ep_out == 0x01u && info.uac2_mps_out == 288u);
	assert(info.uac2_ep_in == 0x82u && info.uac2_mps_in == 192u);
	assert(info.has_hid && info.hid_proto == 1u);
	printf("[PASS] USB HID Boot Keyboard/Mouse & UAC2 USB-C DAC descriptor parsers verified\n");
}

/* ======================== Mock SM8750 DRD + PMIC GLink ======================= */

struct mock_drd {
	uint32_t dwc3_gsnpsid;
	uint32_t dwc3_gctl;
	uint32_t dwc3_gusb2;
	uint32_t dwc3_gusb3;
	uint32_t qscratch_hs;
	uint32_t qmp_typec;
	uint32_t gpio61;
	uint8_t  rptr_regs[256];
	bool     rptr_ro;
	bool     dev_suspended;
	bool     host_running;
	bool     fail_start_host;
	int      suspend_calls;
	int      resume_calls;
	int      stop_calls;
	int      resume_fail_budget;
	bool     corrupt_u2_lpm_on_resume_fail;
	uint32_t dwc3_wr_cnt;
	uint32_t qs_wr_cnt;
	uint32_t qmp_wr_cnt;
	uint32_t spmi_wr_cnt;
	uint32_t glink_send_count;
	uint32_t glink_last_opcode;
};

static uint32_t md_dwc3_rd(void *c, uint32_t o) {
	struct mock_drd *d = (struct mock_drd *)c;
	if (o == RWDRD_DWC3_GSNPSID) return d->dwc3_gsnpsid;
	if (o == RWDRD_DWC3_GCTL) return d->dwc3_gctl;
	if (o == RWDRD_DWC3_GUSB2PHYCFG0) return d->dwc3_gusb2;
	if (o == RWDRD_DWC3_GUSB3PIPECTL0) return d->dwc3_gusb3;
	return 0u;
}
static int md_glink_send(void *c, const void *buf, uint32_t len) {
	struct mock_drd *d = (struct mock_drd *)c;
	const uint8_t *p = (const uint8_t *)buf;
	d->glink_send_count++;
	if (len >= 12u) {
		d->glink_last_opcode = (uint32_t)p[8] | ((uint32_t)p[9] << 8) |
		                       ((uint32_t)p[10] << 16) | ((uint32_t)p[11] << 24);
	}
	return 0;
}
static void md_dwc3_wr(void *c, uint32_t o, uint32_t v) {
	struct mock_drd *d = (struct mock_drd *)c;
	d->dwc3_wr_cnt++;
	if (o == RWDRD_DWC3_GCTL) d->dwc3_gctl = v;
	else if (o == RWDRD_DWC3_GUSB2PHYCFG0) d->dwc3_gusb2 = v;
	else if (o == RWDRD_DWC3_GUSB3PIPECTL0) d->dwc3_gusb3 = v;
}
static uint32_t md_qs_rd(void *c, uint32_t o) { (void)o; return ((struct mock_drd *)c)->qscratch_hs; }
static void md_qs_wr(void *c, uint32_t o, uint32_t v) { (void)o; struct mock_drd *d = (struct mock_drd *)c; d->qs_wr_cnt++; d->qscratch_hs = v; }
static uint32_t md_qmp_rd(void *c, uint32_t o) { (void)o; return ((struct mock_drd *)c)->qmp_typec; }
static void md_qmp_wr(void *c, uint32_t o, uint32_t v) { (void)o; struct mock_drd *d = (struct mock_drd *)c; d->qmp_wr_cnt++; d->qmp_typec = v; }
static uint32_t md_g61(void *c) { return ((struct mock_drd *)c)->gpio61; }
static int md_spmi_rd(void *c, uint16_t ppid, uint8_t reg, uint8_t *out) {
	struct mock_drd *d = (struct mock_drd *)c;
	assert(ppid == RWDRD_PPID_EUSB2_REPEATER);
	*out = d->rptr_regs[reg];
	return 0;
}
static int md_spmi_wr(void *c, uint16_t ppid, uint8_t reg, uint8_t val) {
	struct mock_drd *d = (struct mock_drd *)c;
	assert(ppid == RWDRD_PPID_EUSB2_REPEATER);
	d->spmi_wr_cnt++;
	if (d->rptr_ro) return -EPERM;
	d->rptr_regs[reg] = val;
	return 0;
}
static int md_susp(void *c) { struct mock_drd *d = (struct mock_drd *)c; d->dev_suspended = true; d->suspend_calls++; return 1; }
static int md_res(void *c)  {
	struct mock_drd *d = (struct mock_drd *)c;
	d->resume_calls++;
	if (d->resume_fail_budget > 0) {
		d->resume_fail_budget--;
		if (d->corrupt_u2_lpm_on_resume_fail) {
			d->dwc3_gusb2 |= RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM;
		}
		return 0;
	}
	d->dev_suspended = false;
	return 1;
}
static int md_sh(void *c)   { struct mock_drd *d = (struct mock_drd *)c; if (d->fail_start_host) return -ETIMEDOUT; d->host_running = true; return 0; }
static int md_th(void *c)   { struct mock_drd *d = (struct mock_drd *)c; d->stop_calls++; d->host_running = false; return 0; }

static void
test_drd_glink_and_rollback(void)
{
	/* 1. Strict SPMI whitelist audit */
	assert(!rwdrd_spmi_reg_allowed(0x1eeu, 0x46u)); /* PM8550 Flash LED HARD-FORBIDDEN */
	assert(!rwdrd_spmi_reg_allowed(0x726u, 0xe8u)); /* Charger PPID forbidden */
	assert(!rwdrd_spmi_reg_allowed(0x7fdu, 0x40u)); /* Unlisted reg forbidden */
	assert(rwdrd_spmi_reg_allowed(0x7fdu, 0xe8u));
	assert(rwdrd_spmi_reg_allowed(0x7fdu, 0xedu));

	struct mock_drd md;
	memset(&md, 0, sizeof(md));
	md.dwc3_gsnpsid = 0x33313930u; /* DWC31 1.90a */
	md.dwc3_gctl = RWDRD_GCTL_PRTCAP_DEVICE;
	md.dwc3_gusb2 = RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM;
	md.dwc3_gusb3 = RWDRD_GUSB3_SUSPHY;
	md.qscratch_hs = RWDRD_QSCRATCH_VBUS_VALID | 0x00000109u;
	md.gpio61 = 1u; /* CC2 reversed */

	struct rwdrd_ops ops = {
		.cookie = &md,
		.dwc3_rd32 = md_dwc3_rd, .dwc3_wr32 = md_dwc3_wr,
		.qscratch_rd32 = md_qs_rd, .qscratch_wr32 = md_qs_wr,
		.qmp_rd32 = md_qmp_rd, .qmp_wr32 = md_qmp_wr,
		.gpio61_rd = md_g61,
		.spmi_rptr_rd = md_spmi_rd, .spmi_rptr_wr = md_spmi_wr,
		.suspend_device = md_susp, .resume_device = md_res,
		.start_host = md_sh, .stop_host = md_th,
	};
	struct rwdrd_ctx ctx;
	rwdrd_ctx_init(&ctx, &ops);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE);

	/* 2. PMIC GLink UCSI (32779) + AltMode/PAN (32780) wire decoding */
	uint8_t ureq[16];
	assert(rwdrd_build_ucsi_read_req(ureq, sizeof(ureq)) == 12u);
	uint8_t uresp[12u + 48u + 4u];
	memset(uresp, 0, sizeof(uresp));
	uresp[0] = (uint8_t)(32779u & 0xffu); uresp[1] = (uint8_t)(32779u >> 8);
	uresp[4] = 1u; uresp[8] = RWDRD_UCSI_READ_BUF_REQ;
	uresp[12] = 0x20u; uresp[13] = 0x01u; /* UCSI v1.20 */
	uresp[12 + 5] = 9u;                   /* CCI length = 9 */
	/* UCSI 1.2/2.0 Table 4-48 status_flags:
	 *   [2:0]=PowerOpMode(3=PD), [3]=Connected(1), [4]=PowerDir(1=Src), [15:13]=PartnerType(2=UFP)
	 *   => (2<<13)|(1<<4)|(1<<3)|3 = 0x401B */
	uresp[12 + 16 + 2] = 0x1bu; uresp[12 + 16 + 3] = 0x40u;
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(ctx.ucsi.version == 0x0120u && ctx.ucsi.connected == 1u &&
	       ctx.ucsi.power_dir == 1u && ctx.ucsi.partner_type == 2u);

	uint8_t alt_ntf[24];
	memset(alt_ntf, 0, sizeof(alt_ntf));
	alt_ntf[0] = (uint8_t)(32780u & 0xffu); alt_ntf[1] = (uint8_t)(32780u >> 8);
	alt_ntf[4] = 2u; alt_ntf[8] = RWDRD_ALTMODE_NOTIFY_IND;
	alt_ntf[12] = 0u;    /* port 0 */
	alt_ntf[13] = 2u;    /* CC2 */
	alt_ntf[14] = 3u;    /* USB+DP */
	alt_ntf[15] = 0x08u; /* Pin Assignment D */
	alt_ntf[16] = 0x01u; alt_ntf[17] = 0xffu; /* SVID 0xFF01 DP */
	alt_ntf[18] = 0x01u; /* HPD high */
	rwdrd_pmic_glink_rx(&ctx, alt_ntf, sizeof(alt_ntf));
	assert(ctx.altmode.svid == 0xff01u && ctx.altmode.dp_pin_assign == 0x08u && ctx.altmode.hpd_state == 1u);

	/* 3. DEVICE -> HOST switch */
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_HOST) == 0);
	assert(ctx.current_role == RWDRD_ROLE_HOST && md.dev_suspended && md.host_running);
	assert((md.dwc3_gctl & RWDRD_GCTL_PRTCAP_MASK) == RWDRD_GCTL_PRTCAP_HOST);
	assert((md.qscratch_hs & RWDRD_QSCRATCH_VBUS_VALID) == 0u);
	assert(md.rptr_regs[RWDRD_EUSB2_FORCE_EN_5] == RWDRD_EUSB2_CLK_19P2M_EN);
	assert(md.rptr_regs[RWDRD_EUSB2_FORCE_VAL_5] == RWDRD_EUSB2_CLK_19P2M_EN);
	assert((md.qmp_typec & 3u) == 3u); /* CC2 + SW_MUX_EN */

	/* 4. HOST -> DEVICE switch (restores COM6/COM7 cleanly!) */
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_DEVICE) == 0);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && !md.dev_suspended && !md.host_running);
	assert((md.dwc3_gctl & RWDRD_GCTL_PRTCAP_MASK) == RWDRD_GCTL_PRTCAP_DEVICE);
	assert((md.qscratch_hs & RWDRD_QSCRATCH_VBUS_VALID) == RWDRD_QSCRATCH_VBUS_VALID);
	assert(md.rptr_regs[RWDRD_EUSB2_FORCE_EN_5] == 0u && md.rptr_regs[RWDRD_EUSB2_FORCE_VAL_5] == 0u);

	/* 5. Fail-closed rollback when xHCI start fails: COM6/COM7 MUST recover automatically */
	md.fail_start_host = true;
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_HOST) == -ETIMEDOUT);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && ctx.rollbacks == 1u);
	assert(!md.dev_suspended && !md.host_running);
	assert((md.dwc3_gctl & RWDRD_GCTL_PRTCAP_MASK) == RWDRD_GCTL_PRTCAP_DEVICE);
	assert((md.qscratch_hs & RWDRD_QSCRATCH_VBUS_VALID) == RWDRD_QSCRATCH_VBUS_VALID);
	assert(md.rptr_regs[RWDRD_EUSB2_FORCE_EN_5] == 0u);

	/* 6. Graceful RO SPMI degradation when ADSP owns PPID 0x7FD */
	md.fail_start_host = false;
	md.rptr_ro = true;
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_HOST) == 0);
	assert(ctx.eusb2_rptr_mode == 2u && ctx.current_role == RWDRD_ROLE_HOST);
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_DEVICE) == 0);

	struct rwdrd_status st;
	rwdrd_snapshot_status(&ctx, &st);
	assert(st.switches_to_host == 2u && st.switches_to_dev == 2u && st.rollbacks == 1u);
	printf("[PASS] DRD DEVICE<->HOST, UCSI/AltMode, SPMI 0x7FD guard & COM6/COM7 rollback verified\n");
}

/* ============ Wave-2: Standalone libNx789jUsbCdc.a USB Host Class Tests ============ */

struct mock_hc_bus {
	uint32_t set_rate_hz;
	bool     muted;
	int16_t  vol_q8_8;
	bool     set_idle_ok;
	bool     set_proto_ok;
	uint32_t bomsr_count;
	uint32_t clear_halt_count;

	/* Mock >2TiB SCSI BOT SSD */
	uint32_t last_cbw_tag;
	uint8_t  last_scsi_op;
	uint32_t tur_calls;
	bool     inject_phase_err_once;
	uint8_t  sector_data[512];
	bool     wrote_sector;
};

static int
mhc_ctrl(void *cookie, uint8_t slot, uint8_t bmReqType, uint8_t bReq,
         uint16_t wValue, uint16_t wIndex, uint16_t wLength, void *data, uint32_t *actual_out)
{
	(void)slot; (void)wIndex;
	struct mock_hc_bus *m = (struct mock_hc_bus *)cookie;
	if (bmReqType == 0x21u && bReq == QUSB_UAC2_REQ_CUR && (wValue >> 8) == QUSB_UAC2_CS_SAM_FREQ_CTRL && wLength == 4u) {
		const uint8_t *p = (const uint8_t *)data;
		m->set_rate_hz = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
		if (actual_out) *actual_out = 4u;
		return 0;
	}
	if (bmReqType == 0xa1u && bReq == QUSB_UAC2_REQ_RANGE && (wValue >> 8) == QUSB_UAC2_CS_SAM_FREQ_CTRL) {
		/* Return 3 discrete UAC2 sample rates: 44100, 48000, 96000 */
		uint8_t *p = (uint8_t *)data;
		uint32_t rates[3] = { 44100u, 48000u, 96000u };
		p[0] = 3u; p[1] = 0u;
		for (int i = 0; i < 3; i++) {
			uint32_t r = rates[i];
			uint8_t *q = p + 2 + i * 12;
			q[0] = (uint8_t)r; q[1] = (uint8_t)(r >> 8); q[2] = (uint8_t)(r >> 16); q[3] = (uint8_t)(r >> 24);
			memcpy(q + 4, q, 4);
			memset(q + 8, 0, 4);
		}
		if (actual_out) *actual_out = 2u + 36u;
		return 0;
	}
	if (bmReqType == 0x21u && bReq == QUSB_UAC2_REQ_CUR && (wValue >> 8) == QUSB_UAC2_FU_MUTE_CTRL) {
		m->muted = ((const uint8_t *)data)[0] != 0u;
		if (actual_out) *actual_out = 1u;
		return 0;
	}
	if (bmReqType == 0x21u && bReq == QUSB_UAC2_REQ_CUR && (wValue >> 8) == QUSB_UAC2_FU_VOLUME_CTRL) {
		const uint8_t *p = (const uint8_t *)data;
		m->vol_q8_8 = (int16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
		if (actual_out) *actual_out = 2u;
		return 0;
	}
	if (bmReqType == 0x21u && bReq == QUSB_HID_REQ_SET_IDLE) {
		m->set_idle_ok = true;
		if (actual_out) *actual_out = 0u;
		return 0;
	}
	if (bmReqType == 0x21u && bReq == QUSB_HID_REQ_SET_PROTOCOL) {
		m->set_proto_ok = true;
		if (actual_out) *actual_out = 0u;
		return 0;
	}
	if (bmReqType == 0xa1u && bReq == QUSB_MSC_REQ_GET_MAX_LUN) {
		((uint8_t *)data)[0] = 0u;
		if (actual_out) *actual_out = 1u;
		return 0;
	}
	if (bmReqType == 0x21u && bReq == QUSB_MSC_REQ_BOMSR) {
		m->bomsr_count++;
		if (actual_out) *actual_out = 0u;
		return 0;
	}
	return -EINVAL;
}

static int
mhc_bulk(void *cookie, uint8_t slot, uint8_t ep_addr, bool dir_in, void *data, uint32_t len, uint32_t *actual_out)
{
	(void)slot; (void)ep_addr;
	struct mock_hc_bus *m = (struct mock_hc_bus *)cookie;
	uint8_t *p = (uint8_t *)data;

	if (!dir_in && len == 31u && p[0] == 'U' && p[1] == 'S' && p[2] == 'B' && p[3] == 'C') {
		m->last_cbw_tag = (uint32_t)p[4] | ((uint32_t)p[5] << 8) | ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 24);
		m->last_scsi_op = p[15];
		if (actual_out) *actual_out = 31u;
		return 0;
	}
	if (dir_in && len == 13u) {
		/* CSW */
		memset(p, 0, 13u);
		p[0] = 'U'; p[1] = 'S'; p[2] = 'B'; p[3] = 'S';
		p[4] = (uint8_t)m->last_cbw_tag; p[5] = (uint8_t)(m->last_cbw_tag >> 8);
		p[6] = (uint8_t)(m->last_cbw_tag >> 16); p[7] = (uint8_t)(m->last_cbw_tag >> 24);
		if (m->last_scsi_op == QUSB_SCSI_TEST_UNIT_READY && m->tur_calls == 0u) {
			m->tur_calls++;
			p[12] = QUSB_MSC_CSW_FAIL; /* First TUR returns Unit Attention */
		} else if (m->inject_phase_err_once) {
			m->inject_phase_err_once = false;
			p[12] = QUSB_MSC_CSW_PHASE_ERR;
		} else {
			p[12] = QUSB_MSC_CSW_PASS;
		}
		if (actual_out) *actual_out = 13u;
		return 0;
	}
	if (dir_in) {
		memset(p, 0, len);
		if (m->last_scsi_op == QUSB_SCSI_INQUIRY && len >= 36u) {
			memcpy(p + 8, "REDMAGIC", 8);
			memcpy(p + 16, "NVME_USB4_SSD   ", 16);
			memcpy(p + 32, "2600", 4);
		} else if (m->last_scsi_op == QUSB_SCSI_REQUEST_SENSE && len >= 18u) {
			p[0] = 0x70u; p[2] = 0x06u; p[12] = 0x28u; p[13] = 0x00u; /* Unit Attention */
		} else if (m->last_scsi_op == QUSB_SCSI_READ_CAPACITY_10 && len >= 8u) {
			/* >2TiB indicator 0xFFFFFFFF -> forces READ CAPACITY(16)! */
			p[0] = 0xffu; p[1] = 0xffu; p[2] = 0xffu; p[3] = 0xffu;
			p[6] = 0x02u; p[7] = 0x00u; /* 512 B */
		} else if (m->last_scsi_op == QUSB_SCSI_SERVICE_ACTION_IN_16 && len >= 32u) {
			/* 4 TiB SSD = 0x00000001_FFFFFFFF last LBA (8,589,934,592 blocks) */
			p[3] = 0x01u; p[4] = 0xffu; p[5] = 0xffu; p[6] = 0xffu; p[7] = 0xffu;
			p[10] = 0x02u; p[11] = 0x00u; /* 512 B */
		} else if ((m->last_scsi_op == QUSB_SCSI_READ_10 || m->last_scsi_op == QUSB_SCSI_READ_16) && len == 512u) {
			memcpy(p, m->sector_data, 512u);
		}
		if (actual_out) *actual_out = len;
		return 0;
	}
	if (!dir_in && m->last_scsi_op == QUSB_SCSI_WRITE_10 && len == 512u) {
		memcpy(m->sector_data, p, 512u);
		m->wrote_sector = true;
		if (actual_out) *actual_out = 512u;
		return 0;
	}
	return -EIO;
}

static int
mhc_clear_halt(void *cookie, uint8_t slot, uint8_t ep)
{
	(void)slot; (void)ep;
	((struct mock_hc_bus *)cookie)->clear_halt_count++;
	return 0;
}

static void
test_usb_host_class_framework(void)
{
	struct mock_hc_bus mb;
	memset(&mb, 0, sizeof(mb));
	memcpy(mb.sector_data, "NX789J-4TB-SSD-SECTOR-OK", 24u);

	struct qusb_hc_transport xp = {
		.cookie = &mb, .control_xfer = mhc_ctrl, .bulk_xfer = mhc_bulk, .clear_halt = mhc_clear_halt,
	};
	struct qusb_hc_ctx hc;
	qusb_hc_init(&hc, &xp);

	/* Composite USB-C Dock: UAC2 (if0+if1) + HID Boot Kbd (if2) + MSC BOT (if3) */
	static const uint8_t comp_cfg[] = {
		9u, 2u, 118u, 0u, 4u, 1u, 0u, 0x80u, 100u,
		/* UAC2 AC iface 0 */
		9u, 4u, 0u, 0u, 0u, 1u, 1u, 0x20u, 0u,
		8u, 0x24u, 0x0au, 0x09u, 0x01u, 0x03u, 0u, 0u,             /* Clock Source ID=9 */
		10u, 0x24u, 0x06u, 0x05u, 0x01u, 0x0fu, 0u, 0u, 0u, 0u,    /* Feature Unit ID=5 */
		12u, 0x24u, 0x03u, 0x03u, 0x02u, 0x03u, 0u, 0x05u, 0x09u, 0u, 0u, 0u, /* Headphones 0x0302 */
		/* UAC2 AS iface 1 alt 1 */
		9u, 4u, 1u, 1u, 2u, 1u, 2u, 0x20u, 0u,
		16u, 0x24u, 0x01u, 0x01u, 0u, 1u, 1u, 0u, 0u, 0u, 2u, 0u, 0u, 0u, 0u, 0u, /* 2ch */
		6u, 0x24u, 0x02u, 1u, 4u, 24u,                             /* 24-bit in 4B subslot */
		7u, 5u, 0x01u, 0x05u, 0x00u, 0x01u, 1u,                    /* Isoc OUT Async EP 0x01 */
		7u, 5u, 0x81u, 0x11u, 0x04u, 0x00u, 4u,                    /* Async Feedback IN EP 0x81 */
		/* HID Boot Keyboard iface 2 */
		9u, 4u, 2u, 0u, 1u, 3u, 1u, 1u, 0u,
		7u, 5u, 0x82u, 0x03u, 8u, 0u, 8u,
		/* MSC BOT iface 3 */
		9u, 4u, 3u, 0u, 2u, 8u, 6u, 0x50u, 0u,
		7u, 5u, 0x83u, 0x02u, 0x00u, 0x02u, 0u,
		7u, 5u, 0x04u, 0x02u, 0x00u, 0x02u, 0u,
	};

	/* 1. Strict COM6/COM7 DEVICE guard: usb_role == 0 MUST reject Host operations with -EPERM */
	assert(hc.usb_role == 0u);
	assert(qusb_hc_bind_config(&hc, 1u, 0x1234u, 0x5678u, comp_cfg, sizeof(comp_cfg)) == -EPERM);
	assert(hc.rejected_in_dev_mode == 1u && hc.bound_mask == 0u);

	/* 2. Switch to HOST role -> bind all 3 classes simultaneously */
	qusb_hc_set_role(&hc, 1u);
	assert(qusb_hc_bind_config(&hc, 1u, 0x1234u, 0x5678u, comp_cfg, sizeof(comp_cfg)) == 0);
	assert(hc.bound_mask == (QUSB_HC_BOUND_UAC2 | QUSB_HC_BOUND_HID | QUSB_HC_BOUND_MSC));

	/* 3. UAC2 control & zero-FP exact integer microframe pacing (44.1 kHz & 192 kHz) */
	assert(hc.uac2.clock_source_id == 9u && hc.uac2.feature_unit_id == 5u);
	assert(hc.uac2.out_terminal_type == QUSB_UAC_TERM_HEADPHONES);
	assert(hc.uac2.alts[0].fb_ep == 0x81u && hc.uac2.alts[0].bit_resolution == 24u);
	assert(qusb_uac2_query_rate_ranges(&hc) == 0 && hc.uac2.supported_rate_count == 3u);
	assert(qusb_uac2_set_sample_rate(&hc, 96000u) == 0 && mb.set_rate_hz == 96000u);
	assert(qusb_uac2_set_mute(&hc, true) == 0 && mb.muted);
	assert(qusb_uac2_set_volume_q8_8(&hc, -2560) == 0 && mb.vol_q8_8 == -2560); /* -10.0 dB */

	struct qusb_uac2_pacer pacer;
	qusb_uac2_pacer_init(&pacer, 44100u, true);
	uint32_t sum44 = 0u;
	for (uint32_t u = 0u; u < 8000u; u++) sum44 += qusb_uac2_pacer_next_samples(&pacer);
	assert(sum44 == 44100u); /* Zero drift over 1 second without FP! */
	uint8_t fb_q16[4] = { 0x00u, 0x80u, 0x05u, 0x00u }; /* 5.5 samples/uframe = 44000 Hz */
	qusb_uac2_pacer_update_feedback(&pacer, fb_q16, sizeof(fb_q16));
	uint32_t sum_fb = 0u;
	for (uint32_t u = 0u; u < 8000u; u++) sum_fb += qusb_uac2_pacer_next_samples(&pacer);
	assert(sum_fb == 44000u);

	/* 4. HID setup, Boot Kbd/Mouse, DualSense, Xbox & Dynamic Report Descriptor Gamepad */
	assert(qusb_hid_setup_device(&hc, true) == 0 && mb.set_idle_ok && mb.set_proto_ok);
	uint8_t krep1[8] = { 0x02u, 0u, 0x04u, 0x05u, 0u, 0u, 0u, 0u };
	struct qusb_hid_kbd_event kev[8];
	assert(qusb_hid_decode_kbd(&hc.hid, krep1, 8u, kev, 8u) == 2u && kev[0].pressed && kev[0].keycode == 0x04u);
	uint8_t krep2[8] = { 0x00u, 0u, 0x04u, 0u, 0u, 0u, 0u, 0u };
	assert(qusb_hid_decode_kbd(&hc.hid, krep2, 8u, kev, 8u) == 1u && !kev[0].pressed && kev[0].keycode == 0x05u);

	struct qusb_hid_mouse_state mst;
	uint8_t mrep[4] = { 0x01u, (uint8_t)(int8_t)-15, 22u, (uint8_t)(int8_t)-1 };
	assert(qusb_hid_decode_mouse(&hc.hid, mrep, 4u, &mst) && mst.dx == -15 && mst.dy == 22 && mst.wheel == -1);

	/* Sony DualSense */
	struct qusb_hid_dev ds;
	memset(&ds, 0, sizeof(ds));
	ds.gp_profile = QUSB_GP_PROFILE_DUALSENSE; ds.gp_deadzone = 2048;
	uint8_t ds_rep[12] = { 0x01u, 130u, 255u, 0u, 128u, 200u, 100u, 0u, 0x22u, 0x21u, 0x01u, 0u };
	struct qusb_gamepad_state gp;
	assert(qusb_hid_decode_gamepad(&ds, ds_rep, sizeof(ds_rep), &gp));
	assert(gp.lx == 0); /* 130 -> +512 inside 2048 deadzone -> clamped to 0 */
	assert(gp.ly > 30000 && gp.rx == -32768);
	assert((gp.buttons & QUSB_GP_BTN_A) && (gp.buttons & QUSB_GP_BTN_DPAD_RIGHT) &&
	       (gp.buttons & QUSB_GP_BTN_L1) && (gp.buttons & QUSB_GP_BTN_START) && (gp.buttons & QUSB_GP_BTN_HOME));

	/* Xbox XInput */
	struct qusb_hid_dev xb;
	memset(&xb, 0, sizeof(xb));
	xb.gp_profile = QUSB_GP_PROFILE_XBOX; xb.gp_deadzone = 2048;
	uint8_t xb_rep[20] = { 0x00u, 0x14u, 0x11u, 0x12u, 0xffu, 0x80u, 0x00u, 0x40u, 0u, 0u, 0u, 0u, 0u, 0u };
	assert(qusb_hid_decode_gamepad(&xb, xb_rep, sizeof(xb_rep), &gp));
	assert((gp.buttons & QUSB_GP_BTN_DPAD_UP) && (gp.buttons & QUSB_GP_BTN_START) &&
	       (gp.buttons & QUSB_GP_BTN_A) && (gp.buttons & QUSB_GP_BTN_R1) && gp.lx == 0x4000 && gp.l2 == 65535u);

	/* Dynamic HID Report Descriptor Parser (Generic Desktop Gamepad: X, Y, 8 buttons) */
	static const uint8_t dyn_rdesc[] = {
		0x05u, 0x01u,       /* Usage Page (Generic Desktop) */
		0x09u, 0x05u,       /* Usage (Game Pad) */
		0xa1u, 0x01u,       /* Collection (Application) */
		0x09u, 0x30u,       /* Usage (X) */
		0x09u, 0x31u,       /* Usage (Y) */
		0x15u, 0x00u,       /* Logical Min (0) */
		0x26u, 0xffu, 0x00u,/* Logical Max (255) */
		0x75u, 0x08u,       /* Report Size (8) */
		0x95u, 0x02u,       /* Report Count (2) */
		0x81u, 0x02u,       /* Input (Data,Var,Abs) */
		0x05u, 0x09u,       /* Usage Page (Button) */
		0x19u, 0x01u,       /* Usage Min (1) */
		0x29u, 0x08u,       /* Usage Max (8) */
		0x75u, 0x01u,       /* Report Size (1) */
		0x95u, 0x08u,       /* Report Count (8) */
		0x81u, 0x02u,       /* Input (Data,Var,Abs) */
		0xc0u               /* End Collection */
	};
	struct qusb_hid_dev dyn;
	memset(&dyn, 0, sizeof(dyn));
	dyn.gp_profile = QUSB_GP_PROFILE_GENERIC; dyn.gp_deadzone = 1024;
	assert(qusb_hid_parse_report_desc(&dyn, dyn_rdesc, sizeof(dyn_rdesc)) == 0);
	assert(dyn.kind == QUSB_HID_KIND_GAMEPAD && dyn.field_count == 10u);
	uint8_t dyn_rep[6] = { 255u, 0u, 0x05u, 0u, 0u, 0u };
	assert(qusb_hid_decode_gamepad(&dyn, dyn_rep, sizeof(dyn_rep), &gp));
	assert(gp.lx > 30000 && gp.ly == -32768 && (gp.buttons & QUSB_GP_BTN_A) && (gp.buttons & QUSB_GP_BTN_X));

	/* 5. MSC BOT/SCSI: Unit Attention retry, >2TiB READ CAPACITY(16), READ(16), RO guard, Phase Err recovery */
	assert(qusb_msc_probe(&hc) == 0);
	assert(strcmp(hc.msc.vendor, "REDMAGIC") == 0 && strcmp(hc.msc.product, "NVME_USB4_SSD") == 0);
	assert(hc.msc.use_16byte_cmds && hc.msc.total_blocks == 0x200000000ULL && hc.msc.block_size == 512u);
	assert(hc.msc.last_sense.sense_key == 0x06u); /* Unit Attention handled cleanly! */

	uint8_t sec[512];
	assert(qusb_msc_read_blocks(&hc, 0x100000005ULL, 1u, sec, sizeof(sec)) == 0);
	assert(memcmp(sec, "NX789J-4TB-SSD-SECTOR-OK", 24u) == 0);
	assert(qusb_msc_write_blocks(&hc, 10u, 1u, sec, sizeof(sec)) == -EROFS); /* Default RO safety! */
	mb.inject_phase_err_once = true;
	assert(qusb_msc_read_blocks(&hc, 0u, 1u, sec, sizeof(sec)) == -EIO);
	assert(mb.bomsr_count == 1u && mb.clear_halt_count == 2u); /* BOT Reset Recovery verified */

	/* 6. MBR & GPT partition table parsers */
	uint8_t mbr[512];
	memset(mbr, 0, sizeof(mbr));
	mbr[510] = 0x55u; mbr[511] = 0xaau;
	mbr[446 + 4] = 0x0cu; mbr[446 + 8] = 0x00u; mbr[446 + 9] = 0x08u; /* FAT32 LBA 2048 */
	mbr[446 + 12] = 0x00u; mbr[446 + 13] = 0x40u;                     /* 16384 blocks */
	struct qusb_msc_partition parts[4];
	uint8_t pcnt = 0u;
	assert(qusb_msc_parse_mbr(mbr, sizeof(mbr), parts, 4u, &pcnt) == 0);
	assert(pcnt == 1u && parts[0].type_code == 0x0cu && parts[0].first_lba == 2048ULL);

	uint8_t gpt_hdr[512], gpt_ents[256];
	memset(gpt_hdr, 0, sizeof(gpt_hdr)); memset(gpt_ents, 0, sizeof(gpt_ents));
	memcpy(gpt_hdr, "EFI PART", 8u);
	gpt_hdr[80] = 2u; gpt_hdr[84] = 128u;
	gpt_ents[0] = 0xa2u; /* Basic Data GUID low byte */
	gpt_ents[32] = 0x00u; gpt_ents[33] = 0x08u; /* first_lba = 2048 */
	gpt_ents[40] = 0xffu; gpt_ents[41] = 0x0fu; /* last_lba  = 4095 */
	assert(qusb_msc_parse_gpt(gpt_hdr, sizeof(gpt_hdr), gpt_ents, sizeof(gpt_ents), parts, 4u, &pcnt) == 0);
	assert(pcnt == 1u && parts[0].is_gpt && parts[0].first_lba == 2048ULL && parts[0].num_lbas == 2048ULL);

	/* Return to DEVICE role -> auto-unbinds host classes */
	qusb_hc_set_role(&hc, 0u);
	assert(hc.bound_mask == 0u);
	printf("[PASS] libNx789jUsbCdc.a USB Host Class Framework (UAC2/HID-Gamepad/BOT-SCSI-4TB/MBR-GPT) verified\n");
}

/* ============ Wave-2: Read-Only USB-PD 3.0/3.1 PPS Telemetry Tests ============ */

static void
test_usb_pd_pps_readonly_telemetry(void)
{
	struct rwdrd_ctx ctx;
	rwdrd_ctx_init(&ctx, NULL);

	/* 1. Verify read-only UCSI GET_PDOS command builder */
	uint8_t cmd8[8];
	assert(rwpd_build_ucsi_get_pdos_cmd(cmd8, 1u, true, 0u, 4u, true) == 8u);
	assert(cmd8[0] == RWPD_UCSI_CMD_GET_PDOS && cmd8[2] == 0x81u && cmd8[4] == 0x07u);

	/* 2. Decode real RedMagic 80W/100W PD 3.0 PPS + PD 3.1 EPR AVS PDOs:
	 *    PDO1: Fixed 5V / 3A  -> (100<<10) | 300 = 0x0001912C
	 *    PDO2: Fixed 9V / 3A  -> (180<<10) | 300 = 0x0002D12C
	 *    PDO3: Fixed 20V / 5A -> (400<<10) | 500 = 0x000641F4
	 *    PDO4: SPR PPS APDO 3.3V-21.0V / 5.0A -> (3<<30)|(0<<28)|(210<<17)|(33<<8)|100 = 0xC1A42164
	 *    PDO5: EPR AVS APDO 15.0V-28.0V / 140W -> (3<<30)|(1<<28)|(280<<17)|(150<<8)|140 = 0xD230968C */
	uint32_t raw_pdos[5] = {
		(100u << 10) | 300u,
		(180u << 10) | 300u,
		(400u << 10) | 500u,
		(3u << 30) | (0u << 28) | (210u << 17) | (33u << 8) | 100u,
		(3u << 30) | (1u << 28) | (280u << 17) | (150u << 8) | 140u,
	};
	rwpd_ingest_ucsi_pdos(&ctx, raw_pdos, 5u, true);
	assert(ctx.pd.src_pdo_count == 5u && ctx.pd.pps_pdo_count == 2u && ctx.pd.epr_active == 1u);
	assert(ctx.pd.src_pdos[0].max_mv == 5000u && ctx.pd.src_pdos[0].max_ma == 3000u);
	assert(ctx.pd.src_pdos[3].type == RWPD_PDO_TYPE_APDO && ctx.pd.src_pdos[3].apdo_type == RWPD_APDO_TYPE_PPS);
	assert(ctx.pd.src_pdos[3].min_mv == 3300u && ctx.pd.src_pdos[3].max_mv == 21000u && ctx.pd.src_pdos[3].max_ma == 5000u);
	assert(ctx.pd.src_pdos[4].min_mv == 15000u && ctx.pd.src_pdos[4].max_mv == 28000u && ctx.pd.src_pdos[4].max_mw == 140000u);

	/* 3. UCSI GET_CONNECTOR_STATUS with active PPS RDO selecting PDO4 @ 18.2V (910*20mV) / 4.4A (88*50mA) */
	uint32_t pps_rdo = (4u << 28) | (910u << 9) | 88u;
	uint8_t con_msg[9];
	memset(con_msg, 0, sizeof(con_msg));
	con_msg[2] = 0x0bu; con_msg[3] = 0x20u; /* opmode=3(PD), connected=1, dir=0(Sink), partner=1(DFP) */
	con_msg[4] = (uint8_t)pps_rdo; con_msg[5] = (uint8_t)(pps_rdo >> 8);
	con_msg[6] = (uint8_t)(pps_rdo >> 16); con_msg[7] = (uint8_t)(pps_rdo >> 24);
	rwpd_ingest_ucsi_con_status(&ctx, con_msg, sizeof(con_msg));
	assert(ctx.pd.pps_active == 1u && ctx.pd.rdo.valid == 1u && ctx.pd.rdo.is_pps == 1u);
	assert(ctx.pd.rdo.obj_pos == 4u && ctx.pd.rdo.req_mv == 18200u && ctx.pd.rdo.req_ma == 4400u);
	assert(ctx.pd.rdo.req_mw == 80080u);

	/* 4. Fuse live battmgr 80W PD_PPS telemetry & format stats/caps (ZERO PMIC writes!) */
	rwpd_ingest_battmgr(&ctx, 1, 8, 6, 5, 18120, 4350, 21000, 5000, 4400, 315, 2, 1);
	assert(ctx.pd.live_mw == 78822LL && ctx.pd.max_w == 105LL && ctx.pd.pmic_writes == 0u);

	char stats[384], caps[384];
	assert(rwpd_format_stats(&ctx.pd, stats, sizeof(stats)) > 0);
	assert(strstr(stats, "pps=1") != NULL && strstr(stats, "neg_mv=18200") != NULL &&
	       strstr(stats, "live_mw=78822") != NULL && strstr(stats, "pmic_wr=0") != NULL);
	assert(rwpd_format_caps(&ctx.pd, caps, sizeof(caps)) > 0);
	assert(strstr(caps, "PDO4:PPS 3300-21000mV 5000mA") != NULL &&
	       strstr(caps, "PDO5:AVS 15000-28000mV 140W") != NULL);

	/* Unplug clears live PPS active cleanly */
	rwpd_ingest_battmgr(&ctx, 0, 0, 0, 0, 0, 0, 0, 0, 0, -2730, 0, -1);
	assert(ctx.pd.online == 0 && ctx.pd.pps_active == 0u && ctx.pd.pmic_writes == 0u);
	printf("[PASS] Read-only USB-PD 3.0/3.1 PPS & EPR AVS telemetry (0 PMIC writes) verified\n");
}

/* ====== Wave-6: GSNPSID / Opt-In DRP AUTO / UCSI Auto-Read / USB2 LPM ====== */

static void
test_drd_wave6_gsnpsid_auto_drp_and_ucsi_pdo(void)
{
	/* 1. GSNPSID qualification helper (DWC3 / DWC31 / DWC32) */
	assert(rwdrd_gsnpsid_valid(0x5533330au));
	assert(rwdrd_gsnpsid_valid(0x33313930u));
	assert(rwdrd_gsnpsid_valid(0x33323030u));
	assert(!rwdrd_gsnpsid_valid(0x00000000u));
	assert(!rwdrd_gsnpsid_valid(0xffffffffu));
	assert(!rwdrd_gsnpsid_valid(0xdeadbeefu));

	struct mock_drd md;
	memset(&md, 0, sizeof(md));
	md.dwc3_gsnpsid = 0xffffffffu; /* Unclocked / dead MMIO window */
	md.dwc3_gctl = RWDRD_GCTL_PRTCAP_DEVICE;
	md.dwc3_gusb2 = RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM;
	md.qscratch_hs = RWDRD_QSCRATCH_VBUS_VALID;

	struct rwdrd_ops ops = {
		.cookie = &md,
		.dwc3_rd32 = md_dwc3_rd, .dwc3_wr32 = md_dwc3_wr,
		.qscratch_rd32 = md_qs_rd, .qscratch_wr32 = md_qs_wr,
		.qmp_rd32 = md_qmp_rd, .qmp_wr32 = md_qmp_wr,
		.gpio61_rd = md_g61,
		.spmi_rptr_rd = md_spmi_rd, .spmi_rptr_wr = md_spmi_wr,
		.glink_send = md_glink_send,
		.suspend_device = md_susp, .resume_device = md_res,
		.start_host = md_sh, .stop_host = md_th,
	};
	struct rwdrd_ctx ctx;
	rwdrd_ctx_init(&ctx, &ops);

	/* 2. Bad GSNPSID MUST fail BEFORE suspend_device() -> COM6/COM7 100% untouched! */
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_HOST) == -ENODEV);
	assert(md.suspend_calls == 0 && !md.dev_suspended && ctx.current_role == RWDRD_ROLE_DEVICE);

	/* 3. Opt-in DRP AUTO role arbiter: default policy_mode == DEVICE ignores OTG signals */
	md.dwc3_gsnpsid = 0x33313930u;
	ctx.battmgr_scope = 2; /* Source / OTG */
	ctx.battmgr_online = 0;
	assert(rwdrd_eval_auto_role(&ctx) == 0);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && ctx.drp_host_streak == 0u);

	/* Enable AUTO policy: requires 2 consecutive OTG observations before entering HOST */
	assert(rwdrd_set_policy(&ctx, RWDRD_ROLE_AUTO) == 0);
	assert(ctx.policy_mode == RWDRD_ROLE_AUTO && ctx.current_role == RWDRD_ROLE_DEVICE &&
	       ctx.drp_host_streak == 1u);
	assert(rwdrd_eval_auto_role(&ctx) == 0);
	assert(ctx.current_role == RWDRD_ROLE_HOST && ctx.drp_auto_host_switches == 1u);
	assert((md.dwc3_gusb2 & RWDRD_GUSB2_ENBLSLPM) == 0u); /* USB2 LPM hard-disabled */

	/* Simulate rogue ENBLSLPM bit set before return to DEVICE: must be cleared on return! */
	md.dwc3_gusb2 |= RWDRD_GUSB2_ENBLSLPM;
	/* Unplug or Sink/PC attach -> IMMEDIATE 1-step fail-safe back to DEVICE (COM6/COM7) */
	ctx.battmgr_scope = 1;
	ctx.battmgr_online = 1;
	assert(rwdrd_eval_auto_role(&ctx) == 0);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && ctx.drp_auto_dev_switches == 1u &&
	       ctx.drp_host_streak == 0u && !md.dev_suspended);
	assert((md.dwc3_gusb2 & RWDRD_GUSB2_ENBLSLPM) == 0u);

	/* 4. UCSI_NOTIFY_IND auto-issues strictly read-only UCSI_READ_BUF_REQ */
	uint8_t ntf[12];
	memset(ntf, 0, sizeof(ntf));
	ntf[0] = (uint8_t)(32779u & 0xffu); ntf[1] = (uint8_t)(32779u >> 8);
	ntf[4] = 2u; ntf[8] = RWDRD_UCSI_NOTIFY_IND;
	rwdrd_pmic_glink_rx(&ctx, ntf, sizeof(ntf));
	assert(ctx.ucsi.notify_count == 1u && ctx.ucsi_auto_reads == 1u);
	assert(md.glink_send_count == 1u && md.glink_last_opcode == RWDRD_UCSI_READ_BUF_REQ);

	/* 5. UCSI GET_PDOS response auto-decoding inside rwdrd_pmic_glink_rx() */
	ctx.ucsi_pending_cmd = RWPD_UCSI_CMD_GET_PDOS;
	uint8_t presp[12u + 48u + 4u];
	memset(presp, 0, sizeof(presp));
	presp[0] = (uint8_t)(32779u & 0xffu); presp[1] = (uint8_t)(32779u >> 8);
	presp[4] = 1u; presp[8] = RWDRD_UCSI_READ_BUF_REQ;
	presp[12] = 0x20u; presp[13] = 0x01u;
	presp[12 + 5] = 12u; /* 3 PDOs = 12 bytes */
	uint32_t pdos[3] = {
		(100u << 10) | 300u, /* 5V 3A */
		(180u << 10) | 300u, /* 9V 3A */
		(3u << 30) | (0u << 28) | (210u << 17) | (33u << 8) | 100u, /* PPS 3.3-21V 5A */
	};
	for (int i = 0; i < 3; i++) {
		uint8_t *q = presp + 12u + 16u + i * 4;
		q[0] = (uint8_t)pdos[i]; q[1] = (uint8_t)(pdos[i] >> 8);
		q[2] = (uint8_t)(pdos[i] >> 16); q[3] = (uint8_t)(pdos[i] >> 24);
	}
	rwdrd_pmic_glink_rx(&ctx, presp, sizeof(presp));
	assert(ctx.ucsi_pending_cmd == 0u && ctx.pd.src_pdo_count == 3u && ctx.pd.pps_pdo_count == 1u);
	assert(ctx.pd.src_pdos[2].max_mv == 21000u && ctx.pd.src_pdos[2].max_ma == 5000u);
	printf("[PASS] Wave-6 DRD GSNPSID guard, opt-in DRP AUTO, USB2 LPM=0 & UCSI auto-PDO verified\n");
}

/* == Wave-6: xHCI >2TiB SSD, BOT Recovery, SuperSpeed WPR & Composite UAC2+HID == */

static void
test_xhci_wave6_4tb_composite_dac_and_recovery(void)
{
	/* Part A: SuperSpeed Warm Port Reset + 4 TiB NVMe USB-C SSD (READ CAPACITY 16 + READ 16 + UA + BOT reset) */
	struct mock_xhci m;
	memset(&m, 0, sizeof(m));
	m.regs[RXHCI_CAP_CAPLENGTH / 4u] = (0x0110u << 16) | 0x20u;
	m.regs[RXHCI_CAP_HCSPARAMS1 / 4u] = (2u << 24) | (3u << 8) | 32u;
	m.regs[RXHCI_CAP_HCSPARAMS2 / 4u] = (4u << 27);
	m.regs[RXHCI_CAP_HCCPARAMS1 / 4u] = (1u << 0) | (1u << 2);
	m.regs[RXHCI_CAP_DBOFF / 4u] = 0x0480u;
	m.regs[RXHCI_CAP_RTSOFF / 4u] = 0x0440u;
	m.regs[(0x20u + RXHCI_OP_USBSTS) / 4u] = RXHCI_STS_HCH;
	m.regs[(0x20u + RXHCI_OP_PAGESIZE) / 4u] = 1u;
	/* Port 1 stuck in USB3 SuperSpeed Polling (PLS=7) -> requires Warm Port Reset (WPR)! */
	m.regs[(0x20u + RXHCI_OP_PORTSC(1)) / 4u] =
	    RXHCI_PORTSC_CCS | RXHCI_PORTSC_PP | (7u << 5) | (RXHCI_SPEED_SUPER << RXHCI_PORTSC_SPEED_SHIFT);
	m.port1_reset_speed = RXHCI_SPEED_SUPER;
	m.msc_4tb_mode = true;
	m.msc_tur_ua_once = true;
	memcpy(m.msc_disk + 5u * 512u, "NX789J-WAVE6-4TB-NVME-OK", 24u);

	uint8_t *arena = NULL;
	assert(posix_memalign((void **)&arena, 4096u, RXHCI_DMA_BYTES) == 0);
	m.dma_cpu = arena;
	m.dma_addr = 0x91000000ULL;

	struct rxhci_ops ops = {
		.cookie = &m, .read32 = mx_rd32, .write32 = mx_wr32,
		.delay_us = mx_delay, .barrier = mx_barrier, .dma_sync = mx_sync,
	};
	struct rxhci_state hc;
	assert(rxhci_init(&hc, &ops, arena, m.dma_addr, RXHCI_DMA_BYTES) == 0);

	uint8_t slot = 0u;
	assert(rxhci_enumerate_port(&hc, 1u, &slot) == 0);
	assert(slot == 1u && m.wpr_count == 1u && hc.devs[0].speed == RXHCI_SPEED_SUPER);

	/* Unit Attention on first TUR -> ready_wait issues REQUEST SENSE + retries TUR cleanly */
	assert(rxhci_msc_ready_wait(&hc, slot, 3u) == 0);
	assert(!m.msc_tur_ua_once);

	/* READ CAPACITY(10) returns 0xFFFFFFFF -> auto-chains READ CAPACITY(16) -> 4 TiB! */
	uint32_t blks32 = 0u, bsz = 0u;
	assert(rxhci_msc_read_capacity10(&hc, slot, &blks32, &bsz) == 0);
	assert(blks32 == 0xffffffffu && bsz == 512u);
	assert(hc.devs[0].msc_use_16 && hc.devs[0].msc_blocks == 0x200000000ULL);

	/* READ(16) above 2 TiB boundary (LBA 0x100000005ULL) */
	uint8_t sec[512];
	assert(rxhci_msc_read16(&hc, slot, 0x100000005ULL, 1u, sec, sizeof(sec)) == 0);
	assert(m.msc_last_read16_lba == 0x100000005ULL);
	assert(memcmp(sec, "NX789J-WAVE6-4TB-NVME-OK", 24u) == 0);

	/* BOT Bulk-Only Reset Recovery (BOMSR + CLEAR_HALT on both bulk EPs) */
	assert(rxhci_msc_bot_reset(&hc, slot) == 0);
	assert(m.bomsr_count == 1u && m.clear_halt_count == 2u);
	assert(rxhci_halt(&hc) == 0);

	/* Part B: Full-Speed Composite USB-C UAC2 DAC (multi-alt) + HID Volume Keys */
	static const uint8_t fs_dac_dev[18] = {
		18, 1, 0x00, 0x02, 0xef, 0x02, 0x01, 64, /* bMaxPacketSize0=64 on Full-Speed -> EVAL_CTX! */
		0xac, 0x05, 0x0a, 0x11, 0x00, 0x01, 1, 2, 3, 1
	};
	static const uint8_t comp_dac_cfg[] = {
		9, 2, 101, 0, 3, 1, 0, 0x80, 50,
		9, 4, 0, 0, 0, 0x01, 0x01, 0x20, 0, /* AC iface 0 */
		9, 4, 1, 1, 2, 0x01, 0x02, 0x20, 0, /* AS iface 1 alt 1: 2ch 24-bit PCM */
		16, 0x24, 0x01, 1, 0, 1, 1, 0, 0, 0, 2, 3, 0, 0, 0, 0,
		6, 0x24, 0x02, 1, 3, 24,
		7, 5, 0x01, 0x05, 0x20, 0x01, 1,    /* Isoch OUT EP 0x01 MPS=288 */
		7, 5, 0x82, 0x05, 0xc0, 0x00, 1,    /* Isoch IN  EP 0x82 MPS=192 */
		9, 4, 1, 2, 1, 0x01, 0x02, 0x20, 0, /* AS iface 1 alt 2: 32-bit DSD (must NOT clobber alt 1!) */
		6, 0x24, 0x02, 1, 4, 32,
		7, 5, 0x01, 0x05, 0x00, 0x02, 1,
		9, 4, 2, 0, 1, 0x03, 0x00, 0x00, 0, /* HID Consumer Control iface 2 */
		7, 5, 0x83, 0x03, 8, 0, 8,          /* Intr IN EP 0x83 (DCI 7) */
	};
	memset(&m, 0, sizeof(m));
	m.regs[RXHCI_CAP_CAPLENGTH / 4u] = (0x0110u << 16) | 0x20u;
	m.regs[RXHCI_CAP_HCSPARAMS1 / 4u] = (2u << 24) | (3u << 8) | 32u;
	m.regs[RXHCI_CAP_HCSPARAMS2 / 4u] = (4u << 27);
	m.regs[RXHCI_CAP_HCCPARAMS1 / 4u] = (1u << 0) | (1u << 2);
	m.regs[RXHCI_CAP_DBOFF / 4u] = 0x0480u;
	m.regs[RXHCI_CAP_RTSOFF / 4u] = 0x0440u;
	m.regs[(0x20u + RXHCI_OP_USBSTS) / 4u] = RXHCI_STS_HCH;
	m.regs[(0x20u + RXHCI_OP_PAGESIZE) / 4u] = 1u;
	m.regs[(0x20u + RXHCI_OP_PORTSC(1)) / 4u] = RXHCI_PORTSC_CCS | RXHCI_PORTSC_PP;
	m.port1_reset_speed = RXHCI_SPEED_FULL;
	m.custom_dev_desc = fs_dac_dev;
	m.custom_dev_desc_len = sizeof(fs_dac_dev);
	m.custom_cfg_desc = comp_dac_cfg;
	m.custom_cfg_desc_len = sizeof(comp_dac_cfg);
	m.dma_cpu = arena;
	m.dma_addr = 0x91000000ULL;

	assert(rxhci_init(&hc, &ops, arena, m.dma_addr, RXHCI_DMA_BYTES) == 0);
	assert(rxhci_enumerate_port(&hc, 1u, &slot) == 0);
	assert(m.eval_ctx_count == 1u); /* Full-Speed EP0 MPS 8->64 EVALUATE_CONTEXT verified! */
	assert(hc.devs[0].has_uac2 && hc.devs[0].has_hid);
	assert(hc.devs[0].uac2_as_alt == 1u && hc.devs[0].uac2_bit_res == 24u && hc.devs[0].uac2_mps_out == 288u);
	/* CONFIG_EP must configure Slot(0) + Isoch OUT EP1(DCI 2) + Isoch IN EP2(DCI 5) + HID Intr IN EP3(DCI 7)! */
	assert((m.config_ep_add_flags & ((1u << 0) | (1u << 2) | (1u << 5) | (1u << 7))) ==
	       ((1u << 0) | (1u << 2) | (1u << 5) | (1u << 7)));
	assert(rxhci_uac2_select_streaming(&hc, slot, true) == 0 && m.last_set_iface_alt == 1u);
	assert(rxhci_uac2_select_streaming(&hc, slot, false) == 0 && m.last_set_iface_alt == 0u);
	assert(m.set_iface_count == 2u && m.hilo_violations == 0u);
	assert(rxhci_halt(&hc) == 0);
	free(arena);
	printf("[PASS] Wave-6 xHCI 4TiB READ(16), UA/BOT recovery, SS WPR, FS EVAL_CTX & Composite UAC2+HID verified\n");
}

/* ===== Wave-6: Read-Only Fast-Charge Thermal-Throttling Policy (Stock DT) ===== */

static void
test_fast_charge_thermal_policy_hysteresis(void)
{
	struct rwpd_thermal_policy tp;
	memset(&tp, 0, sizeof(tp));

	/* 1. Bright vs dark screen L1 derating: 36.5 C triggers MILD (6000mA) bright, stays NORMAL dark */
	rwpd_eval_thermal_policy(&tp, 365, 1, true, true, 5000, 5000, 4400);
	assert(tp.level == RWPD_THERM_NORMAL && tp.target_fcc_ma == 13000u && tp.pmic_writes == 0u);
	rwpd_eval_thermal_policy(&tp, 365, 1, false, true, 5000, 5000, 4400);
	assert(tp.level == RWPD_THERM_MILD && tp.target_fcc_ma == 6000u && tp.transitions == 1u);

	/* 2. Hysteresis hold: 35.0 C bright stays L1 MILD (does NOT flap until <= 34.0 C) */
	rwpd_eval_thermal_policy(&tp, 350, 1, false, true, 5000, 5000, 4000);
	assert(tp.level == RWPD_THERM_MILD && tp.transitions == 1u);

	/* 3. Step up across all 6 stock DT mitigation tiers + over_budget & ADSP throttle flags */
	rwpd_eval_thermal_policy(&tp, 400, 1, false, true, 5000, 4000, 4400);
	assert(tp.level == RWPD_THERM_WARM && tp.target_fcc_ma == 4000u &&
	       tp.adsp_throttling == 1u && tp.over_budget_ma == 400u);
	rwpd_eval_thermal_policy(&tp, 425, 1, false, true, 5000, 2000, 3500);
	assert(tp.level == RWPD_THERM_HOT && tp.target_fcc_ma == 2000u && tp.over_budget_ma == 1500u);
	rwpd_eval_thermal_policy(&tp, 445, 1, false, true, 5000, 1000, 1000);
	assert(tp.level == RWPD_THERM_SEVERE && tp.target_fcc_ma == 1000u && tp.over_budget_ma == 0u);
	rwpd_eval_thermal_policy(&tp, 470, 1, false, true, 5000, 500, 500);
	assert(tp.level == RWPD_THERM_CRITICAL && tp.target_fcc_ma == 300u && tp.over_budget_ma == 200u);

	/* 4. Step down strictly respects exit hysteresis margins */
	rwpd_eval_thermal_policy(&tp, 450, 1, false, true, 5000, 500, 300);
	assert(tp.level == RWPD_THERM_CRITICAL); /* Still above 44.5 C clear threshold */
	rwpd_eval_thermal_policy(&tp, 445, 1, false, true, 5000, 1000, 900);
	assert(tp.level == RWPD_THERM_SEVERE && tp.target_fcc_ma == 1000u);
	rwpd_eval_thermal_policy(&tp, 425, 1, false, true, 5000, 2000, 1800);
	assert(tp.level == RWPD_THERM_HOT && tp.target_fcc_ma == 2000u);
	rwpd_eval_thermal_policy(&tp, 405, 1, false, true, 5000, 3000, 2500);
	assert(tp.level == RWPD_THERM_WARM && tp.target_fcc_ma == 4000u);
	rwpd_eval_thermal_policy(&tp, 385, 1, false, true, 5000, 4500, 4000);
	assert(tp.level == RWPD_THERM_MILD && tp.target_fcc_ma == 6000u);
	rwpd_eval_thermal_policy(&tp, 340, 1, false, true, 5000, 5000, 4400);
	assert(tp.level == RWPD_THERM_NORMAL && tp.target_fcc_ma == 13000u);

	/* 5. JEITA cold (< 5.0 C) locks CRITICAL until >= 10.0 C; health=2 OVERHEAT forces CRITICAL */
	rwpd_eval_thermal_policy(&tp, 40, 1, true, true, 5000, 500, 300);
	assert(tp.level == RWPD_THERM_CRITICAL && tp.target_fcc_ma == 300u);
	rwpd_eval_thermal_policy(&tp, 80, 1, true, true, 5000, 500, 300);
	assert(tp.level == RWPD_THERM_CRITICAL); /* Must wait until >= 10.0 C */
	rwpd_eval_thermal_policy(&tp, 120, 1, true, true, 5000, 5000, 3000);
	assert(tp.level == RWPD_THERM_NORMAL);
	rwpd_eval_thermal_policy(&tp, 300, 2, true, true, 5000, 500, 300); /* OVERHEAT health fault */
	assert(tp.level == RWPD_THERM_CRITICAL && tp.target_fcc_ma == 300u);

	char fmt[256];
	assert(rwpd_format_thermal_policy(&tp, fmt, sizeof(fmt)) > 0);
	assert(strstr(fmt, "level=5(critical)") != NULL && strstr(fmt, "cap_ma=300") != NULL &&
	       strstr(fmt, "pmic_wr=0") != NULL);
	assert(tp.pmic_writes == 0u);
	printf("[PASS] Wave-6 Fast-Charge Thermal-Throttling Policy (stock DT 6-tier hysteresis, 0 PMIC wr) verified\n");
}

/* ===== Wave-7: usb2_lpm Read-Only Audit & Real C -> Python E2E Contract ===== */

static void
test_wave7_usb2_lpm_telemetry_and_c_to_py_contract(void)
{
	struct mock_drd md;
	memset(&md, 0, sizeof(md));
	md.dwc3_gsnpsid = 0xffffffffu; /* Dead MMIO must safely report 0 */
	md.dwc3_gusb2 = RWDRD_GUSB2_ENBLSLPM;
	struct rwdrd_ops ops = {
		.cookie = &md,
		.dwc3_rd32 = md_dwc3_rd, .dwc3_wr32 = md_dwc3_wr,
		.qscratch_rd32 = md_qs_rd, .qscratch_wr32 = md_qs_wr,
		.qmp_rd32 = md_qmp_rd, .qmp_wr32 = md_qmp_wr,
		.gpio61_rd = md_g61,
		.spmi_rptr_rd = md_spmi_rd, .spmi_rptr_wr = md_spmi_wr,
		.suspend_device = md_susp, .resume_device = md_res,
		.start_host = md_sh, .stop_host = md_th,
	};
	struct rwdrd_ctx ctx;
	rwdrd_ctx_init(&ctx, &ops);
	assert(rwdrd_read_usb2_lpm(&ctx) == 0u);

	/* Valid GSNPSID with rogue ENBLSLPM=1 -> reported as 1; clean register -> 0 */
	md.dwc3_gsnpsid = 0x33313930u;
	assert(rwdrd_read_usb2_lpm(&ctx) == 1u);
	md.dwc3_gusb2 = RWDRD_GUSB2_SUSPHY;
	assert(rwdrd_read_usb2_lpm(&ctx) == 0u);

	/* Populate realistic 80W PD_PPS + L0 thermal snapshot & emit verbatim sysctl lines for Python E2E */
	rwpd_ingest_battmgr(&ctx, 1, 8, 6, 5, 18120, 4350, 21000, 5000, 4400, 315, 2, 1);
	rwpd_eval_thermal_policy(&ctx.thermal, 315, 1, false, true, 5000, 4400, 4350);

	struct rwdrd_status st;
	rwdrd_snapshot_status(&ctx, &st);
	char drd_buf[384], pd_buf[384], th_buf[256];
	assert(rwdrd_format_drd_stats(&st, rwdrd_read_usb2_lpm(&ctx), 0u, 0u, drd_buf, sizeof(drd_buf)) > 0);
	assert(strstr(drd_buf, "role=device") != NULL && strstr(drd_buf, "usb2_lpm=0") != NULL);
	assert(rwpd_format_stats(&ctx.pd, pd_buf, sizeof(pd_buf)) > 0);
	assert(rwpd_format_thermal_policy(&ctx.thermal, th_buf, sizeof(th_buf)) > 0);

	printf("C_E2E_BUNDLE_BEGIN\n");
	printf("hw.nx789j_usb_drd_stats: %s\n", drd_buf);
	printf("hw.nx789j_usb_pd_stats: %s\n", pd_buf);
	printf("hw.nx789j_chg_thermal: %s\n", th_buf);
	printf("C_E2E_BUNDLE_END\n");

	/* Wave-8: Emit real 6-step thermal hysteresis soak trajectory for Python series + HTML/MD E2E */
	struct { int32_t temp_dc; int32_t mv; int32_t ma; int32_t icl; } steps[6] = {
		{ 315, 18120, 4350, 4400 }, /* L0 normal */
		{ 365, 15000, 3000, 4000 }, /* L1 mild */
		{ 402, 12000, 2800, 3000 }, /* L2 warm */
		{ 428,  9000, 1950, 2000 }, /* L3 hot */
		{ 404, 10000, 2700, 3000 }, /* L2 warm (cooled past 40.5 C) */
		{ 382, 12000, 3000, 4000 }, /* L1 mild (cooled past 38.5 C) */
	};
	memset(&ctx.thermal, 0, sizeof(ctx.thermal));
	printf("C_E2E_SERIES_BEGIN\n");
	for (int s = 0; s < 6; s++) {
		rwpd_ingest_battmgr(&ctx, 1, 8, 6, 5, steps[s].mv, steps[s].ma, 21000, 5000, steps[s].icl,
		    steps[s].temp_dc, 2, 1);
		rwpd_eval_thermal_policy(&ctx.thermal, steps[s].temp_dc, 1, false, true, 5000, steps[s].icl, steps[s].ma);
		rwdrd_snapshot_status(&ctx, &st);
		assert(rwdrd_format_drd_stats(&st, rwdrd_read_usb2_lpm(&ctx), 0u, 0u, drd_buf, sizeof(drd_buf)) > 0);
		assert(rwpd_format_stats(&ctx.pd, pd_buf, sizeof(pd_buf)) > 0);
		assert(rwpd_format_thermal_policy(&ctx.thermal, th_buf, sizeof(th_buf)) > 0);
		printf("--- SAMPLE %d ---\n", s);
		printf("hw.nx789j_nfc_probe: sda=1 scl=1 ven=0 clkreq=0 irq=0 egpio=0x1f sn300_ack=0 st21_ack=0 hint=none i2c_wr=0\n");
		printf("hw.nx789j_usb_drd_stats: %s\n", drd_buf);
		printf("hw.nx789j_usb_pd_stats: %s\n", pd_buf);
		printf("hw.nx789j_chg_thermal: %s\n", th_buf);
	}
	printf("C_E2E_SERIES_END\n");
	printf("[PASS] Wave-7/8 usb2_lpm telemetry & verbatim 6-step C->Python sysctl contract verified\n");
}

/* ==== Wave-10: 50,000-Step Deterministic DRD / xHCI / Thermal ASan+UBSan Fuzz ==== */

static uint64_t
fuzz_next_u64(uint64_t *st)
{
	uint64_t x = *st;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	*st = x;
	return x;
}

static void
test_wave10_50k_drd_xhci_thermal_fuzz(void)
{
	uint64_t rng = 0x584e3738394a5730ULL;

	/* Part A: 20,000 steps DRP (DEVICE<->HOST<->AUTO) + UCSI/AltMode + LPM=0 + COM6/COM7 invariants */
	struct mock_drd md;
	memset(&md, 0, sizeof(md));
	md.dwc3_gsnpsid = 0x33313930u;
	md.dwc3_gctl = RWDRD_GCTL_PRTCAP_DEVICE;
	md.dwc3_gusb2 = RWDRD_GUSB2_SUSPHY;
	md.qscratch_hs = RWDRD_QSCRATCH_VBUS_VALID;
	struct rwdrd_ops dops = {
		.cookie = &md,
		.dwc3_rd32 = md_dwc3_rd, .dwc3_wr32 = md_dwc3_wr,
		.qscratch_rd32 = md_qs_rd, .qscratch_wr32 = md_qs_wr,
		.qmp_rd32 = md_qmp_rd, .qmp_wr32 = md_qmp_wr,
		.gpio61_rd = md_g61,
		.spmi_rptr_rd = md_spmi_rd, .spmi_rptr_wr = md_spmi_wr,
		.glink_send = md_glink_send,
		.suspend_device = md_susp, .resume_device = md_res,
		.start_host = md_sh, .stop_host = md_th,
	};
	struct rwdrd_ctx dctx;
	rwdrd_ctx_init(&dctx, &dops);
	uint32_t drp_switches = 0u, drp_rollbacks = 0u, ucsi_pkts = 0u;
	for (uint32_t step = 0u; step < 20000u; step++) {
		uint64_t r = fuzz_next_u64(&rng);
		uint32_t act = (uint32_t)(r % 7u);
		if (act == 0u) {
			/* Randomly toggle policy between DEVICE / HOST / AUTO with rogue ENBLSLPM & start_host faults */
			enum rwdrd_role pol = (enum rwdrd_role)((r >> 8) % 3u);
			md.fail_start_host = ((r >> 16) & 7u) == 0u;
			md.dwc3_gsnpsid = (((r >> 20) & 31u) == 0u) ? 0xffffffffu : 0x33313930u;
			if (((r >> 25) & 3u) == 0u) md.dwc3_gusb2 |= RWDRD_GUSB2_ENBLSLPM;
			enum rwdrd_role prev_role = dctx.current_role;
			uint32_t prev_rb = dctx.rollbacks;
			(void)rwdrd_set_policy(&dctx, pol);
			if (dctx.current_role != prev_role || dctx.rollbacks > prev_rb) {
				if (dctx.current_role != prev_role) drp_switches++;
				assert((md.dwc3_gusb2 & RWDRD_GUSB2_ENBLSLPM) == 0u);
			}
			if (dctx.rollbacks > prev_rb) drp_rollbacks++;
			md.fail_start_host = false;
			md.dwc3_gsnpsid = 0x33313930u;
			md.dwc3_gusb2 &= ~RWDRD_GUSB2_ENBLSLPM;
		} else if (act == 1u) {
			dctx.battmgr_scope = (int)((r >> 8) % 3u);
			dctx.battmgr_online = (int)((r >> 12) & 1u);
			md.gpio61 = (uint32_t)((r >> 13) & 1u);
			enum rwdrd_role prev_role = dctx.current_role;
			(void)rwdrd_eval_auto_role(&dctx);
			if (dctx.current_role != prev_role) {
				drp_switches++;
				assert((md.dwc3_gusb2 & RWDRD_GUSB2_ENBLSLPM) == 0u);
			}
		} else if (act == 2u) {
			/* Feed random UCSI / AltMode PMIC-GLink frames (including truncated lengths) */
			uint8_t pkt[72];
			uint32_t plen = (uint32_t)((r >> 8) % sizeof(pkt));
			for (uint32_t j = 0u; j < plen; j++) pkt[j] = (uint8_t)(fuzz_next_u64(&rng) & 0xffu);
			if (plen >= 12u) {
				uint16_t owner = ((r >> 16) & 1u) ? 32779u : 32782u;
				pkt[0] = (uint8_t)(owner & 0xffu); pkt[1] = (uint8_t)(owner >> 8);
				pkt[4] = (uint8_t)(((r >> 18) & 1u) ? 1u : 2u);
				pkt[8] = (owner == 32779u)
				    ? (uint8_t)(((r >> 20) & 1u) ? RWDRD_UCSI_NOTIFY_IND : RWDRD_UCSI_READ_BUF_REQ)
				    : 0x10u;
			}
			rwdrd_pmic_glink_rx(&dctx, pkt, plen);
			ucsi_pkts++;
		} else if (act == 3u) {
			/* Strictly read-only battmgr PD telemetry update (0 PMIC writes) */
			int32_t on = (int32_t)((r >> 8) & 1u);
			int32_t mv = on ? (5000 + (int32_t)((r >> 10) % 16000u)) : 0;
			int32_t ma = on ? (500 + (int32_t)((r >> 24) % 4500u)) : 0;
			rwpd_ingest_battmgr(&dctx, on, on ? 8 : 0, on ? 6 : 0, on ? 5 : 0,
			    mv, ma, 21000, 5000, 4400, 300 + (int32_t)((r >> 36) % 150u), 2, 1);
		} else if (act == 4u) {
			/* Always verify SPMI forbidden PPIDs remain hard-denied */
			uint16_t bad_ppid = ((r >> 8) & 1u) ? 0x1eeu : 0x726u;
			assert(!rwdrd_spmi_reg_allowed(bad_ppid, (uint8_t)(r >> 16)));
		} else if (act == 5u) {
			/* Return to safe DEVICE role & verify COM6/COM7 + USB2 LPM=0 */
			assert(rwdrd_switch_role(&dctx, RWDRD_ROLE_DEVICE) == 0);
			assert((md.dwc3_gusb2 & RWDRD_GUSB2_ENBLSLPM) == 0u);
		} else {
			/* Format telemetry strings under churn */
			struct rwdrd_status st;
			rwdrd_snapshot_status(&dctx, &st);
			char buf[384];
			assert(rwdrd_format_drd_stats(&st, rwdrd_read_usb2_lpm(&dctx), 0u, 0u, buf, sizeof(buf)) > 0);
			assert(rwpd_format_stats(&dctx.pd, buf, sizeof(buf)) > 0);
		}
		/* Hard invariants on EVERY step */
		assert(dctx.pd.pmic_writes == 0u);
		if (dctx.current_role == RWDRD_ROLE_DEVICE) {
			assert(!md.dev_suspended && !md.host_running);
		} else {
			assert(dctx.current_role == RWDRD_ROLE_HOST && md.dev_suspended && md.host_running);
		}
	}
	assert(rwdrd_switch_role(&dctx, RWDRD_ROLE_DEVICE) == 0);
	assert(drp_switches > 500u && drp_rollbacks > 50u && ucsi_pkts > 2000u);

	/* Part B: 15,000 steps xHCI TRB ring wrap + random HID/UAC2/MBR/GPT parser fuzz */
	struct mock_xhci mx;
	memset(&mx, 0, sizeof(mx));
	mx.regs[RXHCI_CAP_CAPLENGTH / 4u] = (0x0110u << 16) | 0x20u;
	mx.regs[RXHCI_CAP_HCSPARAMS1 / 4u] = (2u << 24) | (3u << 8) | 32u;
	mx.regs[RXHCI_CAP_HCSPARAMS2 / 4u] = (4u << 27);
	mx.regs[RXHCI_CAP_HCCPARAMS1 / 4u] = (1u << 0) | (1u << 2);
	mx.regs[RXHCI_CAP_DBOFF / 4u] = 0x0480u;
	mx.regs[RXHCI_CAP_RTSOFF / 4u] = 0x0440u;
	mx.regs[(0x20u + RXHCI_OP_USBSTS) / 4u] = RXHCI_STS_HCH;
	mx.regs[(0x20u + RXHCI_OP_PAGESIZE) / 4u] = 1u;
	uint8_t *arena = NULL;
	assert(posix_memalign((void **)&arena, 4096u, RXHCI_DMA_BYTES) == 0);
	mx.dma_cpu = arena;
	mx.dma_addr = 0x92000000ULL;
	struct rxhci_ops xops = {
		.cookie = &mx, .read32 = mx_rd32, .write32 = mx_wr32,
		.delay_us = mx_delay, .barrier = mx_barrier, .dma_sync = mx_sync,
	};
	struct rxhci_state xhc;
	assert(rxhci_init(&xhc, &xops, arena, mx.dma_addr, RXHCI_DMA_BYTES) == 0);
	uint32_t noop_ok = 0u;
	for (uint32_t step = 0u; step < 15000u; step++) {
		uint64_t r = fuzz_next_u64(&rng);
		uint32_t kind = (uint32_t)(r % 4u);
		if (kind == 0u) {
			/* >3,700 consecutive No-Op TRBs -> >58 full Link TRB ring wraps & cycle flips! */
			assert(rxhci_noop_selftest(&xhc) == 0);
			noop_ok++;
		} else if (kind == 1u) {
			uint8_t rbuf[96];
			uint32_t rlen = (uint32_t)((r >> 8) % sizeof(rbuf));
			for (uint32_t j = 0u; j < rlen; j++) rbuf[j] = (uint8_t)(fuzz_next_u64(&rng) & 0xffu);
			struct rxhci_usb_dev_info info;
			memset(&info, 0, sizeof(info));
			rxhci_parse_config_descriptors(rbuf, rlen, &info);
		} else if (kind == 2u) {
			uint8_t hbuf[64];
			uint32_t hlen = (uint32_t)((r >> 8) % sizeof(hbuf));
			for (uint32_t j = 0u; j < hlen; j++) hbuf[j] = (uint8_t)(fuzz_next_u64(&rng) & 0xffu);
			struct qusb_hid_dev hd;
			memset(&hd, 0, sizeof(hd));
			(void)qusb_hid_parse_report_desc(&hd, hbuf, hlen);
			struct qusb_gamepad_state gp;
			(void)qusb_hid_decode_gamepad(&hd, hbuf, hlen, &gp);
		} else {
			uint8_t sbuf[512];
			memset(sbuf, 0, sizeof(sbuf));
			uint32_t fill = (uint32_t)((r >> 8) % 64u);
			for (uint32_t j = 0u; j < fill; j++) sbuf[j] = (uint8_t)(fuzz_next_u64(&rng) & 0xffu);
			if ((r >> 16) & 1u) { sbuf[510] = 0x55u; sbuf[511] = 0xaau; }
			struct qusb_msc_partition parts[4];
			uint8_t pcnt = 0u;
			(void)qusb_msc_parse_mbr(sbuf, sizeof(sbuf), parts, 4u, &pcnt);
			assert(pcnt <= 4u);
		}
		assert(mx.hilo_violations == 0u);
	}
	assert(noop_ok > 3000u && xhc.noop_passed == noop_ok);
	assert(rxhci_halt(&xhc) == 0);
	free(arena);

	/* Part C: 15,000 steps 6-tier Fast-Charge Thermal Policy hysteresis fuzz (0 PMIC writes!) */
	static const uint32_t stock_caps[6] = { 13000u, 6000u, 4000u, 2000u, 1000u, 300u };
	struct rwpd_thermal_policy tp;
	memset(&tp, 0, sizeof(tp));
	uint32_t prev_trans = 0u;
	for (uint32_t step = 0u; step < 15000u; step++) {
		uint64_t r = fuzz_next_u64(&rng);
		int32_t temp_dc = -50 + (int32_t)(r % 600u); /* -5.0 C .. +54.9 C */
		int32_t health = (((r >> 12) % 32u) == 0u) ? 2 : 1;
		bool dark = ((r >> 18) & 1u) != 0u;
		bool chg = ((r >> 19) & 1u) != 0u;
		int32_t icl = 500 + (int32_t)((r >> 20) % 5000u);
		int32_t live = (int32_t)((r >> 34) % 5500u);
		rwpd_eval_thermal_policy(&tp, temp_dc, health, dark, chg, 5000, icl, live);
		assert(tp.pmic_writes == 0u);
		assert(tp.level <= RWPD_THERM_CRITICAL);
		assert(tp.target_fcc_ma == stock_caps[tp.level]);
		assert(tp.transitions >= prev_trans);
		prev_trans = tp.transitions;
		if (health == 2 || temp_dc < 50) {
			assert(tp.level == RWPD_THERM_CRITICAL && tp.target_fcc_ma == 300u);
		}
		if ((step & 255u) == 0u) {
			char tbuf[256];
			assert(rwpd_format_thermal_policy(&tp, tbuf, sizeof(tbuf)) > 0);
			assert(strstr(tbuf, "pmic_wr=0") != NULL);
		}
	}
	printf("[PASS] Wave-10 50,000-step deterministic fuzz (20k DRP/UCSI [%u sw/%u rb] + 15k xHCI [%u noop] + 15k thermal) ASan+UBSan clean\n",
	    drp_switches, drp_rollbacks, noop_ok);
}

/* ==== Wave-11: Read-Only OTG Preflight, hw.nx789j_usb_xhci_stats & PD Caps E2E ==== */

static void
test_wave11_otg_preflight_xhci_stats_and_pd_caps(void)
{
	struct mock_drd md;
	memset(&md, 0, sizeof(md));
	md.dwc3_gsnpsid = 0xffffffffu; /* Dead MMIO -> blocked */
	md.dwc3_gctl = RWDRD_GCTL_PRTCAP_DEVICE;
	md.dwc3_gusb2 = RWDRD_GUSB2_SUSPHY;
	struct rwdrd_ops ops = {
		.cookie = &md,
		.dwc3_rd32 = md_dwc3_rd, .dwc3_wr32 = md_dwc3_wr,
		.qscratch_rd32 = md_qs_rd, .qscratch_wr32 = md_qs_wr,
		.qmp_rd32 = md_qmp_rd, .qmp_wr32 = md_qmp_wr,
		.gpio61_rd = md_g61,
		.spmi_rptr_rd = md_spmi_rd, .spmi_rptr_wr = md_spmi_wr,
		.suspend_device = md_susp, .resume_device = md_res,
		.start_host = md_sh, .stop_host = md_th,
	};
	struct rwdrd_ctx ctx;
	rwdrd_ctx_init(&ctx, &ops);

	struct rxhci_otg_preflight pf;
	char xbuf[384], cbuf[384], pbuf[384], dbuf[384], tbuf[256];

	/* 1. Dead GSNPSID -> otg_preflight=blocked, zero writes/suspends */
	rwdrd_eval_otg_preflight_ro(&ctx, NULL, true, true, &pf);
	assert(pf.gsnpsid_ok == 0u && pf.ready_for_otg == 0u && pf.pmic_writes == 0u && md.suspend_calls == 0);
	assert(rxhci_format_stats(NULL, &pf, xbuf, sizeof(xbuf)) > 0);
	assert(strstr(xbuf, "otg_preflight=blocked") != NULL && strstr(xbuf, "pmic_wr=0") != NULL);

	/* 2. Rogue USB2 LPM=1 -> otg_preflight=blocked */
	md.dwc3_gsnpsid = 0x33313930u;
	md.dwc3_gusb2 = RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM;
	rwdrd_eval_otg_preflight_ro(&ctx, NULL, true, true, &pf);
	assert(pf.gsnpsid_ok == 1u && pf.usb2_lpm == 1u && pf.ready_for_otg == 0u);
	assert(rxhci_format_stats(NULL, &pf, xbuf, sizeof(xbuf)) > 0);
	assert(strstr(xbuf, "otg_preflight=blocked") != NULL && strstr(xbuf, "usb2_lpm=1") != NULL);

	/* 3. Non-contiguous DMA -> otg_preflight=blocked */
	md.dwc3_gusb2 = RWDRD_GUSB2_SUSPHY;
	rwdrd_eval_otg_preflight_ro(&ctx, NULL, false, true, &pf);
	assert(pf.dma_contig == 0u && pf.ready_for_otg == 0u);
	assert(rxhci_format_stats(NULL, &pf, xbuf, sizeof(xbuf)) > 0);
	assert(strstr(xbuf, "dma_contig=0") != NULL && strstr(xbuf, "otg_preflight=blocked") != NULL);

	/* 4. Clean DEVICE standby preflight -> ready, running=0, halted=1, msc_ro=1, 0 writes */
	rwdrd_eval_otg_preflight_ro(&ctx, NULL, true, true, &pf);
	assert(pf.ready_for_otg == 1u && pf.dma_contig == 1u && pf.gsnpsid_ok == 1u &&
	       pf.usb2_lpm == 0u && pf.msc_readonly == 1u && pf.pmic_writes == 0u && md.suspend_calls == 0);
	assert(rxhci_format_stats(NULL, &pf, xbuf, sizeof(xbuf)) > 0);
	assert(strstr(xbuf, "running=0 halted=1 dma_contig=1 gsnpsid_ok=1 otg_preflight=ready") != NULL &&
	       strstr(xbuf, "msc_ro=1") != NULL && strstr(xbuf, "usb2_lpm=0 pmic_wr=0 err=0") != NULL);

	/* 5. Active OTG HOST state with composite MSC(RO) + UAC2 DAC + HID Gamepad */
	struct rxhci_state hc;
	memset(&hc, 0, sizeof(hc));
	hc.initialized = true; hc.running = true; hc.halted_clean = false; hc.msc_readonly = true;
	hc.max_ports = 2u; hc.noop_passed = 16u;
	hc.devs[0].present = true; hc.devs[0].has_msc = true; hc.devs[0].has_hid = true; hc.devs[0].has_uac2 = true;
	char host_buf[384];
	assert(rxhci_format_stats(&hc, &pf, host_buf, sizeof(host_buf)) > 0);
	assert(strstr(host_buf, "running=1 halted=0") != NULL &&
	       strstr(host_buf, "active_slots=1 noop=16 msc=1 msc_ro=1 hid=1 uac2=1") != NULL);

	/* 6. Emit real C Wave-11 bundle with 5-PDO PD 3.1 EPR AVS (140W) + PPS + xHCI OTG preflight */
	uint32_t raw_pdos[5] = {
		(100u << 10) | 300u,
		(180u << 10) | 300u,
		(400u << 10) | 500u,
		(3u << 30) | (0u << 28) | (210u << 17) | (33u << 8) | 100u,
		(3u << 30) | (1u << 28) | (280u << 17) | (150u << 8) | 140u,
	};
	rwpd_ingest_ucsi_pdos(&ctx, raw_pdos, 5u, true);
	rwpd_ingest_battmgr(&ctx, 1, 8, 6, 5, 18120, 4350, 28000, 5000, 4400, 315, 2, 1);
	rwpd_eval_thermal_policy(&ctx.thermal, 315, 1, false, true, 5000, 4400, 4350);
	struct rwdrd_status st;
	rwdrd_snapshot_status(&ctx, &st);
	assert(rwdrd_format_drd_stats(&st, rwdrd_read_usb2_lpm(&ctx), 0u, 2u, dbuf, sizeof(dbuf)) > 0);
	assert(rwpd_format_stats(&ctx.pd, pbuf, sizeof(pbuf)) > 0);
	assert(rwpd_format_caps(&ctx.pd, cbuf, sizeof(cbuf)) > 0);
	assert(rwpd_format_thermal_policy(&ctx.thermal, tbuf, sizeof(tbuf)) > 0);

	printf("C_E2E_WAVE11_BEGIN\n");
	printf("hw.nx789j_nfc_probe: sda=0 scl=0 ven=0 clkreq=0 irq=0 egpio=0xf sn300_ack=0 st21_ack=0 hint=none i2c_wr=0\n");
	printf("hw.nx789j_usb_drd_stats: %s\n", dbuf);
	printf("hw.nx789j_usb_pd_stats: %s\n", pbuf);
	printf("hw.nx789j_usb_pd_caps: %s\n", cbuf);
	printf("hw.nx789j_usb_xhci_stats: %s\n", xbuf);
	printf("hw.nx789j_chg_thermal: %s\n", tbuf);
	printf("C_E2E_WAVE11_END\n");
	printf("[PASS] Wave-11 read-only OTG preflight, hw.nx789j_usb_xhci_stats & 140W PD caps C->Py verified\n");
}

/* ==== Wave-12: 50,000-step strict UBSan/ASan Fuzz (PD caps PDO/RDO + xHCI OTG preflight) ==== */

static inline uint32_t
fuzz_u32(uint64_t *s)
{
	return (uint32_t)fuzz_next_u64(s);
}

static void
test_wave12_50k_pd_caps_xhci_preflight_fuzz(void)
{
	struct mock_drd md;
	memset(&md, 0, sizeof(md));
	md.dwc3_gsnpsid = 0x5533330au;
	md.dwc3_gctl = RWDRD_GCTL_PRTCAP_DEVICE;
	md.dwc3_gusb2 = RWDRD_GUSB2_SUSPHY;
	struct rwdrd_ops ops = {
		.cookie = &md,
		.dwc3_rd32 = md_dwc3_rd, .dwc3_wr32 = md_dwc3_wr,
		.qscratch_rd32 = md_qs_rd, .qscratch_wr32 = md_qs_wr,
		.qmp_rd32 = md_qmp_rd, .qmp_wr32 = md_qmp_wr,
		.gpio61_rd = md_g61,
		.spmi_rptr_rd = md_spmi_rd, .spmi_rptr_wr = md_spmi_wr,
		.glink_send = md_glink_send,
		.suspend_device = md_susp, .resume_device = md_res,
		.start_host = md_sh, .stop_host = md_th,
	};
	struct rwdrd_ctx ctx;
	rwdrd_ctx_init(&ctx, &ops);

	/* Regression checks for Wave-12 kernel hardening */
	struct rwpd_pdo_info pi;
	/* EPR AVS with max_mv=0, min_mv=0, pdp=100W MUST be rejected */
	assert(!rwpd_decode_pdo((3u << 30) | (1u << 28) | 100u, &pi));
	/* Valid EPR AVS sets epr_active=1; swapping to non-EPR SPR PDO clears stale epr_active=0 */
	uint32_t epr_pdo[2] = { (100u << 10) | 300u, (3u << 30) | (1u << 28) | (280u << 17) | (150u << 8) | 140u };
	rwpd_ingest_ucsi_pdos(&ctx, epr_pdo, 2u, true);
	assert(ctx.pd.epr_active == 1u);
	uint32_t spr_pdo[1] = { (100u << 10) | 300u };
	rwpd_ingest_ucsi_pdos(&ctx, spr_pdo, 1u, true);
	assert(ctx.pd.epr_active == 0u);
	/* Defensive upper-bound clamp in rwpd_format_caps even if src_pdo_count > RWPD_MAX_PDOS */
	struct rwpd_telem corrupt = ctx.pd;
	corrupt.src_pdo_count = 250u;
	char cbuf[512];
	assert(rwpd_format_caps(&corrupt, cbuf, sizeof(cbuf)) > 0);
	assert(rwpd_format_caps(&ctx.pd, cbuf, 16u) == -EINVAL);
	assert(rxhci_format_stats(NULL, NULL, cbuf, 32u) == -EINVAL);

	uint64_t rng = 0x789a5c3d11223344ULL;
	uint32_t pd_valid_sets = 0u, preflight_ready = 0u, preflight_blocked = 0u, preflight_standby = 0u;
	char sbuf[512], xbuf[384];

	/* 25,000 steps: PD PDO/RDO/caps exotic/truncated/boundary fuzz */
	for (uint32_t step = 0u; step < 25000u; step++) {
		uint32_t raw_pdos[16];
		uint8_t cnt = (uint8_t)(fuzz_u32(&rng) % 17u);
		for (uint8_t i = 0u; i < cnt; i++) {
			uint32_t mode = fuzz_u32(&rng) & 7u;
			if (mode == 0u) {
				raw_pdos[i] = fuzz_u32(&rng); /* Fully arbitrary 32-bit word */
			} else if (mode == 1u) {
				raw_pdos[i] = (((fuzz_u32(&rng) % 600u) + 10u) << 10) | (fuzz_u32(&rng) % 501u); /* FIX */
			} else if (mode == 2u) {
				uint32_t lo = 50u + (fuzz_u32(&rng) % 150u);
				uint32_t hi = lo + (fuzz_u32(&rng) % 250u);
				raw_pdos[i] = (1u << 30) | (hi << 20) | (lo << 10) | (10u + (fuzz_u32(&rng) % 400u)); /* BAT */
			} else if (mode == 3u) {
				uint32_t lo = 50u + (fuzz_u32(&rng) % 150u);
				uint32_t hi = lo + (fuzz_u32(&rng) % 250u);
				raw_pdos[i] = (2u << 30) | (hi << 20) | (lo << 10) | (50u + (fuzz_u32(&rng) % 500u)); /* VAR */
			} else if (mode == 4u) {
				uint32_t lo = 33u + (fuzz_u32(&rng) % 60u);
				uint32_t hi = lo + (fuzz_u32(&rng) % 120u);
				raw_pdos[i] = (3u << 30) | (0u << 28) | ((hi & 0xffu) << 17) | ((lo & 0xffu) << 8) | (10u + (fuzz_u32(&rng) % 100u)); /* PPS */
			} else if (mode == 5u) {
				uint32_t lo = 150u + (fuzz_u32(&rng) % 50u);
				uint32_t hi = lo + (fuzz_u32(&rng) % 280u);
				raw_pdos[i] = (3u << 30) | (1u << 28) | ((hi & 0x1ffu) << 17) | ((lo & 0xffu) << 8) | (15u + (fuzz_u32(&rng) % 225u)); /* EPR AVS */
			} else {
				/* Deliberately malformed: 0, 0xFFFFFFFF, inverted range, or zero-mV EPR */
				static const uint32_t bads[4] = { 0u, 0xffffffffu, (3u << 30) | (1u << 28) | 140u, (3u << 30) | (50u << 17) | (200u << 8) | 50u };
				raw_pdos[i] = bads[fuzz_u32(&rng) & 3u];
			}
		}
		rwpd_ingest_ucsi_pdos(&ctx, raw_pdos, cnt, true);
		assert(ctx.pd.src_pdo_count <= RWPD_MAX_PDOS);
		assert(ctx.pd.pps_pdo_count <= ctx.pd.src_pdo_count);
		assert(ctx.pd.pmic_writes == 0u);
		if (ctx.pd.src_pdo_count > 0u) {
			pd_valid_sets++;
		}
		uint32_t raw_rdo = fuzz_u32(&rng);
		struct rwpd_rdo_info rdo;
		(void)rwpd_decode_rdo(raw_rdo, ctx.pd.src_pdos, ctx.pd.src_pdo_count, &rdo);
		size_t cap_c = 32u + (fuzz_u32(&rng) % (sizeof(cbuf) - 32u));
		int nc = rwpd_format_caps(&ctx.pd, cbuf, cap_c);
		assert(nc > 0 && cbuf[cap_c - 1u] == '\0' ? true : (size_t)nc < cap_c);
		assert(strlen(cbuf) < cap_c);
		size_t cap_s = 64u + (fuzz_u32(&rng) % (sizeof(sbuf) - 64u));
		int ns = rwpd_format_stats(&ctx.pd, sbuf, cap_s);
		assert(ns > 0 && strlen(sbuf) < cap_s);
	}

	/* 25,000 steps: strictly read-only OTG preflight & xHCI stats formatter fuzz (0 MMIO/SPMI writes!) */
	struct rxhci_state hc;
	for (uint32_t step = 0u; step < 25000u; step++) {
		uint32_t r = fuzz_u32(&rng);
		bool drd_ready = (r & 1u) != 0u;
		bool dma_ok = (r & 2u) != 0u;
		bool lpm_on = (r & 4u) != 0u;
		bool valid_id = (r & 8u) != 0u;
		bool use_hc = (r & 16u) != 0u;

		md.dwc3_gsnpsid = valid_id ? ((r & 32u) ? 0x5533330au : 0x33313930u) : ((r & 32u) ? 0xffffffffu : 0u);
		md.dwc3_gusb2 = RWDRD_GUSB2_SUSPHY | (lpm_on ? RWDRD_GUSB2_ENBLSLPM : 0u);

		memset(&hc, 0, sizeof(hc));
		if (use_hc) {
			hc.initialized = (r & 64u) != 0u;
			hc.running = hc.initialized && ((r & 128u) != 0u);
			hc.halted_clean = !hc.running;
			hc.msc_readonly = (r & 256u) != 0u;
			hc.max_ports = (uint8_t)(r % 5u);
			hc.noop_passed = fuzz_u32(&rng) & 0xffu;
			hc.last_err = (r & 512u) ? -EIO : 0;
			for (uint32_t s = 0u; s < RXHCI_MAX_DEV_SLOTS; s++) {
				uint32_t sr = fuzz_u32(&rng);
				hc.devs[s].present = (sr & 1u) != 0u;
				hc.devs[s].has_msc = (sr & 2u) != 0u;
				hc.devs[s].has_hid = (sr & 4u) != 0u;
				hc.devs[s].has_uac2 = (sr & 8u) != 0u;
			}
		}

		uint32_t w0 = md.dwc3_wr_cnt, q0 = md.qs_wr_cnt, m0 = md.qmp_wr_cnt, p0 = md.spmi_wr_cnt, g0 = md.glink_send_count;
		int s0 = md.suspend_calls;
		struct rxhci_otg_preflight pf;
		rwdrd_eval_otg_preflight_ro(&ctx, use_hc ? &hc : NULL, dma_ok, drd_ready, &pf);
		/* HARD REDLINE: zero writes & zero COM6/COM7 suspensions! */
		assert(md.dwc3_wr_cnt == w0 && md.qs_wr_cnt == q0 && md.qmp_wr_cnt == m0 &&
		       md.spmi_wr_cnt == p0 && md.glink_send_count == g0 && md.suspend_calls == s0);
		assert(pf.pmic_writes == 0u);

		size_t xcap = 64u + (fuzz_u32(&rng) % (sizeof(xbuf) - 64u));
		int nx = rxhci_format_stats(use_hc ? &hc : NULL, &pf, xbuf, xcap);
		assert(nx > 0 && strlen(xbuf) < xcap);
		if (pf.ready_for_otg) {
			preflight_ready++;
			if (xcap >= 180u) assert(strstr(xbuf, "otg_preflight=ready") != NULL);
		} else if (!pf.dma_contig || !pf.gsnpsid_ok || pf.usb2_lpm != 0u || !pf.msc_readonly) {
			preflight_blocked++;
			if (xcap >= 180u) assert(strstr(xbuf, "otg_preflight=blocked") != NULL);
		} else {
			preflight_standby++;
			if (xcap >= 180u) assert(strstr(xbuf, "otg_preflight=standby") != NULL);
		}
	}

	/* Emit all 4 PDO capability variants verbatim for direct C -> Python parse_usb_pd_caps() E2E */
	printf("C_E2E_WAVE12_CAPS_BEGIN\n");
	rwpd_ingest_ucsi_pdos(&ctx, spr_pdo, 0u, true);
	assert(rwpd_format_caps(&ctx.pd, cbuf, sizeof(cbuf)) > 0);
	printf("CAPS_NONE: %s\n", cbuf);

	uint32_t mix_fvb[3] = {
		(100u << 10) | 300u,
		(2u << 30) | (240u << 20) | (100u << 10) | 300u, /* VAR 5000-12000mV 3000mA */
		(1u << 30) | (200u << 20) | (100u << 10) | 180u, /* BAT 5000-10000mV 45000mW */
	};
	rwpd_ingest_ucsi_pdos(&ctx, mix_fvb, 3u, true);
	assert(rwpd_format_caps(&ctx.pd, cbuf, sizeof(cbuf)) > 0);
	printf("CAPS_FVB: %s\n", cbuf);

	uint32_t mix_pps[2] = {
		(100u << 10) | 300u,
		(3u << 30) | (0u << 28) | (110u << 17) | (33u << 8) | 100u, /* PPS 3300-11000mV 5000mA */
	};
	rwpd_ingest_ucsi_pdos(&ctx, mix_pps, 2u, true);
	assert(rwpd_format_caps(&ctx.pd, cbuf, sizeof(cbuf)) > 0);
	printf("CAPS_PPS: %s\n", cbuf);

	rwpd_ingest_ucsi_pdos(&ctx, epr_pdo, 2u, true);
	assert(rwpd_format_caps(&ctx.pd, cbuf, sizeof(cbuf)) > 0);
	printf("CAPS_EPR: %s\n", cbuf);
	printf("C_E2E_WAVE12_CAPS_END\n");

	assert(pd_valid_sets > 15000u && preflight_ready > 1000u && preflight_blocked > 10000u && preflight_standby > 1000u);
	printf("[PASS] Wave-12 50,000-step strict UBSan/ASan fuzz (25k PD caps/RDO [%u sets] + 25k RO OTG preflight [r=%u s=%u b=%u, 0 wr]) clean\n",
	    pd_valid_sets, preflight_ready, preflight_standby, preflight_blocked);
}

/* ==== Wave-14: 50,000-step strict UBSan/ASan Fuzz for UsbHostClass.c (UAC2/HID/BOT-SCSI/MBR-GPT) ==== */

struct mock_w14_msc_bus {
	bool return_u64_max_cap16;
	uint32_t bulk_calls;
	uint32_t last_tag;
	uint8_t  last_cdb[16];
	uint32_t last_dlen;
	bool     expect_data;
	bool     expect_csw;
};

static int
w14_ctrl(void *cookie, uint8_t slot, uint8_t bm, uint8_t req, uint16_t val, uint16_t idx,
         uint16_t len, void *data, uint32_t *act)
{
	(void)cookie; (void)slot; (void)bm; (void)val; (void)idx;
	if (req == QUSB_MSC_REQ_GET_MAX_LUN && data != NULL && len >= 1u) {
		((uint8_t *)data)[0] = 0u;
		if (act) *act = 1u;
		return 0;
	}
	if (act) *act = len;
	return 0;
}

static int
w14_bulk(void *cookie, uint8_t slot, uint8_t ep, bool dir_in, void *data, uint32_t len, uint32_t *act)
{
	(void)slot; (void)ep;
	struct mock_w14_msc_bus *b = (struct mock_w14_msc_bus *)cookie;
	b->bulk_calls++;
	uint8_t *p = (uint8_t *)data;
	if (!dir_in && len == 31u && !b->expect_data) {
		b->last_tag = (uint32_t)p[4] | ((uint32_t)p[5] << 8) | ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 24);
		b->last_dlen = (uint32_t)p[8] | ((uint32_t)p[9] << 8) | ((uint32_t)p[10] << 16) | ((uint32_t)p[11] << 24);
		memcpy(b->last_cdb, p + 15u, 16u);
		b->expect_data = (b->last_dlen > 0u);
		b->expect_csw = !b->expect_data;
		if (act) *act = 31u;
		return 0;
	}
	if (b->expect_data) {
		b->expect_data = false;
		b->expect_csw = true;
		if (dir_in && p != NULL) {
			memset(p, 0, len);
			if (b->last_cdb[0] == QUSB_SCSI_INQUIRY && len >= 36u) {
				memcpy(p + 8u, "NX789J  ", 8u);
				memcpy(p + 16u, "SSD-4TB         ", 16u);
				memcpy(p + 32u, "0001", 4u);
			} else if (b->last_cdb[0] == QUSB_SCSI_READ_CAPACITY_10 && len >= 8u) {
				p[0] = 0xffu; p[1] = 0xffu; p[2] = 0xffu; p[3] = 0xffu; /* Escalate to RC16 */
				p[6] = 0x02u; /* 512B */
			} else if (b->last_cdb[0] == QUSB_SCSI_SERVICE_ACTION_IN_16 && len >= 12u) {
				if (b->return_u64_max_cap16) {
					memset(p, 0xff, 8u);
				} else {
					p[3] = 0x02u; /* ~8.5B blocks (~4TiB) */
				}
				p[10] = 0x02u; /* 512B */
			}
		}
		if (act) *act = len;
		return 0;
	}
	if (b->expect_csw && dir_in && len == 13u) {
		b->expect_csw = false;
		memset(p, 0, 13u);
		p[0] = 'U'; p[1] = 'S'; p[2] = 'B'; p[3] = 'S';
		p[4] = (uint8_t)(b->last_tag & 0xffu); p[5] = (uint8_t)((b->last_tag >> 8) & 0xffu);
		p[6] = (uint8_t)((b->last_tag >> 16) & 0xffu); p[7] = (uint8_t)((b->last_tag >> 24) & 0xffu);
		p[12] = QUSB_MSC_CSW_PASS;
		if (act) *act = 13u;
		return 0;
	}
	return -EIO;
}

static void
test_wave14_50k_usb_host_class_strict_fuzz(void)
{
	/* 1. Explicit regression checks for all 6 Wave-14 UsbHostClass.c hardenings */
	struct qusb_hid_dev hdev;
	memset(&hdev, 0, sizeof(hdev));
	/* 1a. HID Long Item near end & massive report_count=0xFFFFFFFF -> zero hang, zero OOB */
	static const uint8_t evil_hid_rdesc[] = {
		0x05u, 0x01u,                                     /* Usage Page (Generic Desktop) */
		0x09u, 0x05u,                                     /* Usage (Game Pad) */
		0xa1u, 0x01u,                                     /* Collection (Application) */
		0x75u, 0x08u,                                     /* Report Size (8) */
		0x97u, 0xffu, 0xffu, 0xffu, 0xffu,                /* Report Count (0xFFFFFFFF!) */
		0x81u, 0x02u,                                     /* Input (Data,Var,Abs) */
		0xfeu, 0xffu, 0x01u,                              /* Truncated Long Item (dsz=255) */
	};
	assert(qusb_hid_parse_report_desc(&hdev, evil_hid_rdesc, (uint16_t)sizeof(evil_hid_rdesc)) == 0);
	assert(hdev.field_count == QUSB_HID_MAX_FIELDS);

	/* 1b. MSC READ CAPACITY(16) last_lba=UINT64_MAX -> -EIO (never wraps total_blocks to 0!) */
	struct mock_w14_msc_bus mbus;
	memset(&mbus, 0, sizeof(mbus));
	mbus.return_u64_max_cap16 = true;
	struct qusb_hc_transport xp = { .cookie = &mbus, .control_xfer = w14_ctrl, .bulk_xfer = w14_bulk };
	struct qusb_hc_ctx hc;
	qusb_hc_init(&hc, &xp);
	qusb_hc_set_role(&hc, 1u);
	static const uint8_t msc_cfg[] = {
		9, 2, 32, 0, 1, 1, 0, 0x80, 50,
		9, 4, 0, 0, 2, QUSB_CLASS_MSC, QUSB_MSC_SUBCLASS_SCSI, QUSB_MSC_PROTO_BOT, 0,
		7, 5, 0x81, 0x02, 0x00, 0x02, 0,
		7, 5, 0x02, 0x02, 0x00, 0x02, 0,
	};
	assert(qusb_hc_bind_config(&hc, 1u, 0x1234u, 0x5678u, msc_cfg, (uint16_t)sizeof(msc_cfg)) == 0);
	assert(qusb_msc_probe(&hc) == -EIO);

	/* 1c. MSC 64-bit LBA wraparound (lba=UINT64_MAX, count=1) -> -EINVAL! + RO write -> -EROFS! */
	mbus.return_u64_max_cap16 = false;
	assert(qusb_msc_probe(&hc) == 0 && hc.msc.use_16byte_cmds && hc.msc.total_blocks > 0x100000000ULL);
	uint8_t sec[512];
	memset(sec, 0, sizeof(sec));
	assert(qusb_msc_read_blocks(&hc, UINT64_MAX, 1u, sec, sizeof(sec)) == -EINVAL);
	assert(qusb_msc_write_blocks(&hc, 0ULL, 1u, sec, sizeof(sec)) == -EROFS);
	hc.msc.allow_write = true;
	assert(qusb_msc_write_blocks(&hc, UINT64_MAX, 1u, sec, sizeof(sec)) == -EINVAL);
	hc.msc.allow_write = false;

	/* 1d. GPT huge num_entries=0x02000001 + (first=0, last=UINT64_MAX) wrap guard */
	uint8_t gpt_hdr[92], gpt_ents[256];
	memset(gpt_hdr, 0, sizeof(gpt_hdr)); memset(gpt_ents, 0, sizeof(gpt_ents));
	memcpy(gpt_hdr, "EFI PART", 8u);
	gpt_hdr[80] = 0x01u; gpt_hdr[83] = 0x02u; /* num_entries = 0x02000001 */
	gpt_hdr[84] = 128u;                       /* entry_sz = 128 */
	gpt_ents[0] = 0xabu;                      /* non-zero Type GUID */
	memset(gpt_ents + 32u, 0x00, 8u);         /* first_lba = 0 */
	memset(gpt_ents + 40u, 0xff, 8u);         /* last_lba = UINT64_MAX -> must be skipped! */
	struct qusb_msc_partition parts[QUSB_MSC_MAX_PARTS];
	uint8_t pcnt = 99u;
	assert(qusb_msc_parse_gpt(gpt_hdr, sizeof(gpt_hdr), gpt_ents, sizeof(gpt_ents), parts, QUSB_MSC_MAX_PARTS, &pcnt) == 0);
	assert(pcnt == 0u);

	/* 1e. UAC2 extreme 0xFFFFFFFF 16.16 feedback ignored without uint32 wrap */
	struct qusb_uac2_pacer pacer;
	qusb_uac2_pacer_init(&pacer, 48000u, true);
	uint8_t fb_max[4] = { 0xffu, 0xffu, 0xffu, 0xffu };
	qusb_uac2_pacer_update_feedback(&pacer, fb_max, 4u);
	assert(pacer.feedback_q16_16 == 0u);

	/* 2. 50,000-step deterministic strict UBSan/ASan fuzz across all UsbHostClass parsers & engines */
	uint64_t rng = 0x5553424843573134ULL;
	uint32_t cfg_binds = 0u, dev_blocks = 0u, gp_decodes = 0u, gpt_ok = 0u, mbr_ok = 0u, pacer_ticks = 0u;
	uint8_t buf[512];
	uint8_t ents[1024];

	for (uint32_t step = 0u; step < 50000u; step++) {
		uint32_t r = fuzz_u32(&rng);
		uint32_t act = r % 6u;
		if (act == 0u) {
			/* Fuzz config descriptor binding + DEVICE role gate (role=0 MUST reject!) */
			uint16_t clen = (uint16_t)(fuzz_u32(&rng) % 256u);
			for (uint16_t i = 0u; i < clen; i++) buf[i] = (uint8_t)(fuzz_u32(&rng) & 0xffu);
			uint32_t role = (r >> 8) & 1u;
			qusb_hc_set_role(&hc, role);
			int rc = qusb_hc_bind_config(&hc, 1u, (uint16_t)(r >> 16), (uint16_t)step, buf, clen);
			if (role == 0u) {
				assert(rc == -EPERM && hc.bound_mask == 0u);
				dev_blocks++;
			} else if (rc == 0) {
				cfg_binds++;
			}
		} else if (act == 1u) {
			/* Fuzz HID Report Descriptor parser (including Long Items & random opcodes) */
			uint16_t rlen = (uint16_t)(fuzz_u32(&rng) % 192u);
			for (uint16_t i = 0u; i < rlen; i++) buf[i] = (uint8_t)(fuzz_u32(&rng) & 0xffu);
			(void)qusb_hid_parse_report_desc(&hdev, buf, rlen);
			assert(hdev.field_count <= QUSB_HID_MAX_FIELDS);
		} else if (act == 2u) {
			/* Fuzz Gamepad (Generic/Xbox/DualSense/Dynamic), Kbd & Mouse report decoders */
			uint32_t rlen = fuzz_u32(&rng) % 64u;
			for (uint32_t i = 0u; i < rlen; i++) buf[i] = (uint8_t)(fuzz_u32(&rng) & 0xffu);
			hdev.gp_profile = (enum qusb_gamepad_profile)((r >> 8) & 3u);
			hdev.gp_deadzone = (int16_t)((r >> 12) & 0x1fffu);
			struct qusb_gamepad_state gp;
			if (qusb_hid_decode_gamepad(&hdev, buf, rlen, &gp)) gp_decodes++;
			struct qusb_hid_kbd_event kev[8];
			(void)qusb_hid_decode_kbd(&hdev, buf, rlen, kev, 8u);
			struct qusb_hid_mouse_state ms;
			(void)qusb_hid_decode_mouse(&hdev, buf, rlen, &ms);
		} else if (act == 3u) {
			/* Fuzz UAC2 Bresenham + 16.16/10.14 Async Feedback pacer */
			static const uint32_t rates[6] = { 8000u, 44100u, 48000u, 96000u, 192000u, 384000u };
			qusb_uac2_pacer_init(&pacer, rates[(r >> 8) % 6u], ((r >> 12) & 1u) != 0u);
			uint8_t fb[4];
			for (int i = 0; i < 4; i++) fb[i] = (uint8_t)(fuzz_u32(&rng) & 0xffu);
			qusb_uac2_pacer_update_feedback(&pacer, fb, (r >> 14) % 5u);
			uint32_t ns = qusb_uac2_pacer_next_samples(&pacer);
			assert(ns <= 1024u);
			pacer_ticks++;
		} else if (act == 4u) {
			/* Fuzz MBR & GPT partition table parsers */
			for (uint32_t i = 0u; i < 512u; i++) buf[i] = (uint8_t)(fuzz_u32(&rng) & 0xffu);
			if ((r >> 8) & 1u) { buf[510] = 0x55u; buf[511] = 0xaau; }
			if (qusb_msc_parse_mbr(buf, 512u, parts, QUSB_MSC_MAX_PARTS, &pcnt) == 0) {
				assert(pcnt <= QUSB_MSC_MAX_PARTS);
				mbr_ok++;
			}
			for (uint32_t i = 0u; i < 92u; i++) gpt_hdr[i] = (uint8_t)(fuzz_u32(&rng) & 0xffu);
			if ((r >> 9) & 1u) {
				memcpy(gpt_hdr, "EFI PART", 8u);
				gpt_hdr[80] = (uint8_t)(1u + ((r >> 12) & 31u)); gpt_hdr[81] = 0u; gpt_hdr[82] = 0u; gpt_hdr[83] = 0u;
				gpt_hdr[84] = 128u; gpt_hdr[85] = 0u; gpt_hdr[86] = 0u; gpt_hdr[87] = 0u;
			}
			uint32_t elen = fuzz_u32(&rng) % sizeof(ents);
			for (uint32_t i = 0u; i < elen; i++) ents[i] = (uint8_t)(fuzz_u32(&rng) & 0xffu);
			if (qusb_msc_parse_gpt(gpt_hdr, 92u, ents, elen, parts, QUSB_MSC_MAX_PARTS, &pcnt) == 0) {
				assert(pcnt <= QUSB_MSC_MAX_PARTS);
				for (uint8_t j = 0u; j < pcnt; j++) assert(parts[j].num_lbas >= 1ULL);
				gpt_ok++;
			}
		} else {
			/* Fuzz MSC 4TiB READ(16)/READ(10) LBA boundary & RO write-refusal gate */
			qusb_hc_set_role(&hc, 1u);
			assert(qusb_hc_bind_config(&hc, 1u, 0x1234u, 0x5678u, msc_cfg, (uint16_t)sizeof(msc_cfg)) == 0);
			assert(qusb_msc_probe(&hc) == 0);
			uint64_t lba = ((uint64_t)fuzz_u32(&rng) << 32) | (uint64_t)fuzz_u32(&rng);
			uint16_t cnt = (uint16_t)(fuzz_u32(&rng) & 3u);
			(void)qusb_msc_read_blocks(&hc, lba, cnt, sec, sizeof(sec));
			assert(qusb_msc_write_blocks(&hc, 0ULL, 1u, sec, sizeof(sec)) == -EROFS);
		}
	}
	qusb_hc_set_role(&hc, 0u);
	assert(hc.bound_mask == 0u && dev_blocks > 3000u && gp_decodes > 5000u && mbr_ok > 3000u && gpt_ok > 3000u && pacer_ticks > 7000u);
	printf("[PASS] Wave-14 50,000-step strict UBSan/ASan UsbHostClass fuzz (dev_blk=%u, binds=%u, gp=%u, mbr=%u, gpt=%u, uac2=%u) clean\n",
	    dev_blocks, cfg_binds, gp_decodes, mbr_ok, gpt_ok, pacer_ticks);
}

/* ==== Wave-15: 4-Thread 50,000-Step Concurrent RO Sysctl + DRD/PD/Thermal Race Stress ==== */

struct w15_shared {
	pthread_mutex_t drd_lock;   /* Mirrors XNU rwdrd_lock */
	pthread_mutex_t xhci_lock;  /* Mirrors XNU rxhci_lock (strict DAG: drd_lock -> xhci_lock) */
	struct mock_drd md;
	struct rwdrd_ctx ctx;
	struct rxhci_state hc;
	uint32_t t0_ops;
	uint32_t t1_ops;
	uint32_t t2_ops;
	uint32_t t3_ops;
	uint32_t drp_transitions;
	uint32_t pd_swaps;
	uint32_t ro_xhci_snaps;
	uint32_t ro_pd_snaps;
};

static void *
w15_thread_drd_hotplug(void *arg)
{
	struct w15_shared *sh = (struct w15_shared *)arg;
	uint64_t rng = 0x5731355430445244ULL;
	for (uint32_t i = 0u; i < 12500u; i++) {
		uint32_t r = fuzz_u32(&rng);
		pthread_mutex_lock(&sh->drd_lock);
		uint32_t act = r % 5u;
		if (act == 0u) {
			enum rwdrd_role pol = (enum rwdrd_role)((r >> 4) % 3u);
			sh->md.fail_start_host = ((r >> 8) & 15u) == 0u;
			sh->md.dwc3_gsnpsid = (((r >> 12) & 31u) == 0u) ? 0xffffffffu : 0x5533330au;
			if (((r >> 18) & 7u) == 0u) sh->md.dwc3_gusb2 |= RWDRD_GUSB2_ENBLSLPM;
			enum rwdrd_role prev = sh->ctx.current_role;
			(void)rwdrd_set_policy(&sh->ctx, pol);
			if (sh->ctx.current_role != prev) {
				sh->drp_transitions++;
				assert((sh->md.dwc3_gusb2 & RWDRD_GUSB2_ENBLSLPM) == 0u);
			}
			sh->md.fail_start_host = false;
			sh->md.dwc3_gsnpsid = 0x5533330au;
			sh->md.dwc3_gusb2 &= ~RWDRD_GUSB2_ENBLSLPM;
			/* Mirror k_start_host/k_stop_host strict nested lock order: drd_lock -> xhci_lock */
			pthread_mutex_lock(&sh->xhci_lock);
			sh->hc.initialized = true;
			sh->hc.running = (sh->ctx.current_role == RWDRD_ROLE_HOST);
			sh->hc.halted_clean = !sh->hc.running;
			sh->hc.msc_readonly = true;
			sh->hc.max_ports = 2u;
			sh->hc.devs[0].present = sh->hc.running;
			sh->hc.devs[0].has_msc = sh->hc.running;
			sh->hc.devs[0].has_hid = sh->hc.running && ((r & 1u) != 0u);
			sh->hc.devs[0].has_uac2 = sh->hc.running && ((r & 2u) != 0u);
			pthread_mutex_unlock(&sh->xhci_lock);
		} else if (act == 1u) {
			sh->ctx.battmgr_scope = (int)((r >> 4) % 3u);
			sh->ctx.battmgr_online = (int)((r >> 8) & 1u);
			sh->md.gpio61 = (uint32_t)((r >> 9) & 1u);
			enum rwdrd_role prev = sh->ctx.current_role;
			(void)rwdrd_eval_auto_role(&sh->ctx);
			if (sh->ctx.current_role != prev) {
				sh->drp_transitions++;
				assert((sh->md.dwc3_gusb2 & RWDRD_GUSB2_ENBLSLPM) == 0u);
			}
		} else if (act == 2u) {
			uint8_t pkt[48];
			uint32_t plen = (uint32_t)((r >> 4) % sizeof(pkt));
			for (uint32_t j = 0u; j < plen; j++) pkt[j] = (uint8_t)(fuzz_u32(&rng) & 0xffu);
			if (plen >= 12u) {
				uint16_t own = ((r >> 12) & 1u) ? 32779u : 32782u;
				pkt[0] = (uint8_t)(own & 0xffu); pkt[1] = (uint8_t)(own >> 8);
				pkt[4] = 1u;
				pkt[8] = (own == 32779u) ? RWDRD_UCSI_NOTIFY_IND : 0x10u;
			}
			rwdrd_pmic_glink_rx(&sh->ctx, pkt, plen);
		} else if (act == 3u) {
			assert(!rwdrd_spmi_reg_allowed(0x1eeu, (uint8_t)(r >> 4)));
			assert(rwdrd_switch_role(&sh->ctx, RWDRD_ROLE_DEVICE) == 0);
			assert((sh->md.dwc3_gusb2 & RWDRD_GUSB2_ENBLSLPM) == 0u);
		} else {
			assert((sh->md.dwc3_gusb2 & RWDRD_GUSB2_ENBLSLPM) == 0u);
		}
		assert(sh->ctx.pd.pmic_writes == 0u);
		if (sh->ctx.current_role == RWDRD_ROLE_DEVICE) {
			assert(!sh->md.dev_suspended && !sh->md.host_running);
		} else {
			assert(sh->ctx.current_role == RWDRD_ROLE_HOST && sh->md.dev_suspended && sh->md.host_running);
		}
		sh->t0_ops++;
		pthread_mutex_unlock(&sh->drd_lock);
	}
	return NULL;
}

static void *
w15_thread_pd_thermal_churn(void *arg)
{
	struct w15_shared *sh = (struct w15_shared *)arg;
	uint64_t rng = 0x5731355431504454ULL;
	static const uint32_t epr_5pdo[5] = {
		(100u << 10) | 300u,
		(180u << 10) | 300u,
		(400u << 10) | 500u,
		(3u << 30) | (0u << 28) | (210u << 17) | (33u << 8) | 100u,
		(3u << 30) | (1u << 28) | (280u << 17) | (150u << 8) | 140u,
	};
	static const uint32_t sdp_1pdo[1] = { (100u << 10) | 50u };
	static const uint32_t stock_caps[6] = { 13000u, 6000u, 4000u, 2000u, 1000u, 300u };

	for (uint32_t i = 0u; i < 12500u; i++) {
		uint32_t r = fuzz_u32(&rng);
		pthread_mutex_lock(&sh->drd_lock);
		if ((r & 3u) == 0u) {
			rwpd_ingest_battmgr(&sh->ctx, 1, 8, 6, 5, 28000, 5000, 28000, 5000, 4400, 340, 2, 1);
			rwpd_ingest_ucsi_pdos(&sh->ctx, epr_5pdo, 5u, true);
			assert(sh->ctx.pd.epr_active == 1u && sh->ctx.pd.pps_pdo_count == 2u);
			sh->pd_swaps++;
		} else if ((r & 3u) == 1u) {
			rwpd_ingest_battmgr(&sh->ctx, 1, 1, 1, 1, 5000, 500, 5000, 500, 500, 310, 2, 1);
			rwpd_ingest_ucsi_pdos(&sh->ctx, sdp_1pdo, 1u, true);
			assert(sh->ctx.pd.epr_active == 0u && sh->ctx.pd.src_pdo_count == 1u);
			sh->pd_swaps++;
		} else if ((r & 3u) == 2u) {
			/* Swap to 5V SPR and inject malformed zero-mV EPR AVS -> must be safely dropped */
			rwpd_ingest_battmgr(&sh->ctx, 1, 6, 6, 5, 5000, 3000, 5000, 3000, 3000, 315, 1, 1);
			uint32_t bad[2] = { (3u << 30) | (1u << 28) | 140u, (100u << 10) | 300u };
			rwpd_ingest_ucsi_pdos(&sh->ctx, bad, 2u, true);
			assert(sh->ctx.pd.src_pdo_count == 1u && sh->ctx.pd.epr_active == 0u);
		} else {
			int32_t on = (int32_t)((r >> 4) & 1u);
			int32_t mv = on ? (5000 + (int32_t)((r >> 6) % 16000u)) : 0;
			int32_t ma = on ? (500 + (int32_t)((r >> 18) % 4500u)) : 0;
			int32_t tdc = -50 + (int32_t)((r >> 22) % 600u);
			int32_t hlth = (((r >> 12) & 31u) == 0u) ? 2 : 1;
			rwpd_ingest_battmgr(&sh->ctx, on, on ? 8 : 0, on ? 6 : 0, on ? 5 : 0,
			    mv, ma, 28000, 5000, 4400, tdc, 2, 1);
			rwpd_eval_thermal_policy(&sh->ctx.thermal, tdc, hlth, ((r >> 10) & 1u) != 0u,
			    on != 0, 5000, 4400, ma);
		}
		assert(sh->ctx.pd.pmic_writes == 0u && sh->ctx.thermal.pmic_writes == 0u);
		assert(sh->ctx.pd.src_pdo_count <= RWPD_MAX_PDOS);
		assert(sh->ctx.pd.pps_pdo_count <= sh->ctx.pd.src_pdo_count);
		assert(sh->ctx.thermal.level <= RWPD_THERM_CRITICAL);
		assert(sh->ctx.thermal.target_fcc_ma == stock_caps[sh->ctx.thermal.level] ||
		       sh->ctx.thermal.target_fcc_ma == 0u);
		sh->t1_ops++;
		pthread_mutex_unlock(&sh->drd_lock);
	}
	return NULL;
}

static void *
w15_thread_ro_sysctl_drd_xhci(void *arg)
{
	struct w15_shared *sh = (struct w15_shared *)arg;
	char dbuf[384], xbuf[384];
	for (uint32_t i = 0u; i < 12500u; i++) {
		struct rwdrd_status st;
		struct rxhci_otg_preflight pf;
		pthread_mutex_lock(&sh->drd_lock);
		uint32_t w0 = sh->md.dwc3_wr_cnt, q0 = sh->md.qs_wr_cnt, m0 = sh->md.qmp_wr_cnt;
		uint32_t p0 = sh->md.spmi_wr_cnt, g0 = sh->md.glink_send_count;
		int s0 = sh->md.suspend_calls;

		rwdrd_snapshot_status(&sh->ctx, &st);
		uint32_t lpm = rwdrd_read_usb2_lpm(&sh->ctx);

		/* Exact kernel sysctl_nx789j_usb_{drd,xhci}_stats lock order: drd_lock -> xhci_lock */
		pthread_mutex_lock(&sh->xhci_lock);
		uint32_t xnoop = sh->hc.noop_passed;
		uint32_t xports = sh->hc.max_ports;
		rwdrd_eval_otg_preflight_ro(&sh->ctx, &sh->hc, true, true, &pf);
		int nx = rxhci_format_stats(&sh->hc, &pf, xbuf, sizeof(xbuf));
		pthread_mutex_unlock(&sh->xhci_lock);

		/* HARD REDLINE: strictly zero MMIO/SPMI/GLink writes during RO sysctl snapshot! */
		assert(sh->md.dwc3_wr_cnt == w0 && sh->md.qs_wr_cnt == q0 && sh->md.qmp_wr_cnt == m0 &&
		       sh->md.spmi_wr_cnt == p0 && sh->md.glink_send_count == g0 && sh->md.suspend_calls == s0);
		assert(pf.pmic_writes == 0u && lpm == 0u);
		sh->ro_xhci_snaps++;
		sh->t2_ops++;
		pthread_mutex_unlock(&sh->drd_lock);

		int nd = rwdrd_format_drd_stats(&st, lpm, xnoop, xports, dbuf, sizeof(dbuf));
		assert(nd > 0 && strlen(dbuf) < sizeof(dbuf) && strstr(dbuf, "usb2_lpm=0") != NULL);
		assert(nx > 0 && strlen(xbuf) < sizeof(xbuf) && strstr(xbuf, "pmic_wr=0") != NULL);
	}
	return NULL;
}

static void *
w15_thread_ro_sysctl_pd_and_rusb(void *arg)
{
	struct w15_shared *sh = (struct w15_shared *)arg;
	char pbuf[384], cbuf[384], tbuf[256];
	for (uint32_t i = 0u; i < 12500u; i++) {
		/* Part 1: Mirror sysctl_nx789j_usb_pd_{stats,caps} & sysctl_nx789j_chg_thermal (lock -> copy -> unlock -> format) */
		struct rwpd_telem pd_snap;
		struct rwpd_thermal_policy th_snap;
		pthread_mutex_lock(&sh->drd_lock);
		pd_snap = sh->ctx.pd;
		th_snap = sh->ctx.thermal;
		sh->ro_pd_snaps++;
		sh->t3_ops++;
		pthread_mutex_unlock(&sh->drd_lock);

		assert(pd_snap.pmic_writes == 0u && th_snap.pmic_writes == 0u);
		int np = rwpd_format_stats(&pd_snap, pbuf, sizeof(pbuf));
		int nc = rwpd_format_caps(&pd_snap, cbuf, sizeof(cbuf));
		int nt = rwpd_format_thermal_policy(&th_snap, tbuf, sizeof(tbuf));
		assert(np > 0 && strstr(pbuf, "pmic_wr=0") != NULL);
		assert(nc > 0 && strlen(cbuf) < sizeof(cbuf));
		assert(nt > 0 && strstr(tbuf, "pmic_wr=0") != NULL);

		/* Part 2: Mirror /dev/rusb0 rusb_open/rusb_strategy acquiring ONLY xhci_lock (NEVER drd_lock!) */
		pthread_mutex_lock(&sh->xhci_lock);
		if (sh->hc.initialized) {
			assert(sh->hc.msc_readonly);
			if (sh->hc.running) {
				sh->hc.noop_passed++;
			}
		}
		pthread_mutex_unlock(&sh->xhci_lock);
	}
	return NULL;
}

static void
test_wave15_50k_4thread_concurrent_sysctl_hotplug_stress(void)
{
	struct w15_shared sh;
	memset(&sh, 0, sizeof(sh));
	assert(pthread_mutex_init(&sh.drd_lock, NULL) == 0);
	assert(pthread_mutex_init(&sh.xhci_lock, NULL) == 0);

	sh.md.dwc3_gsnpsid = 0x5533330au;
	sh.md.dwc3_gctl = RWDRD_GCTL_PRTCAP_DEVICE;
	sh.md.dwc3_gusb2 = RWDRD_GUSB2_SUSPHY;
	sh.md.qscratch_hs = RWDRD_QSCRATCH_VBUS_VALID;
	struct rwdrd_ops ops = {
		.cookie = &sh.md,
		.dwc3_rd32 = md_dwc3_rd, .dwc3_wr32 = md_dwc3_wr,
		.qscratch_rd32 = md_qs_rd, .qscratch_wr32 = md_qs_wr,
		.qmp_rd32 = md_qmp_rd, .qmp_wr32 = md_qmp_wr,
		.gpio61_rd = md_g61,
		.spmi_rptr_rd = md_spmi_rd, .spmi_rptr_wr = md_spmi_wr,
		.glink_send = md_glink_send,
		.suspend_device = md_susp, .resume_device = md_res,
		.start_host = md_sh, .stop_host = md_th,
	};
	rwdrd_ctx_init(&sh.ctx, &ops);
	sh.hc.initialized = true;
	sh.hc.running = false;
	sh.hc.halted_clean = true;
	sh.hc.msc_readonly = true;
	sh.hc.max_ports = 2u;

	pthread_t th[4];
	assert(pthread_create(&th[0], NULL, w15_thread_drd_hotplug, &sh) == 0);
	assert(pthread_create(&th[1], NULL, w15_thread_pd_thermal_churn, &sh) == 0);
	assert(pthread_create(&th[2], NULL, w15_thread_ro_sysctl_drd_xhci, &sh) == 0);
	assert(pthread_create(&th[3], NULL, w15_thread_ro_sysctl_pd_and_rusb, &sh) == 0);
	for (int k = 0; k < 4; k++) {
		assert(pthread_join(th[k], NULL) == 0);
	}

	assert(rwdrd_switch_role(&sh.ctx, RWDRD_ROLE_DEVICE) == 0);
	assert((sh.md.dwc3_gusb2 & RWDRD_GUSB2_ENBLSLPM) == 0u);
	assert(sh.t0_ops == 12500u && sh.t1_ops == 12500u && sh.t2_ops == 12500u && sh.t3_ops == 12500u);
	assert(sh.drp_transitions > 500u && sh.pd_swaps > 2000u && sh.ro_xhci_snaps == 12500u && sh.ro_pd_snaps == 12500u);
	assert(sh.ctx.pd.pmic_writes == 0u && sh.ctx.thermal.pmic_writes == 0u);
	assert(pthread_mutex_destroy(&sh.xhci_lock) == 0);
	assert(pthread_mutex_destroy(&sh.drd_lock) == 0);
	printf("[PASS] Wave-15 50,000-step 4-thread concurrent RO sysctl + DRD/PD/thermal/rusb stress (drp=%u, pd_sw=%u, ro_snaps=%u, 0 deadlock/UB) clean\n",
	    sh.drp_transitions, sh.pd_swaps, sh.ro_xhci_snaps + sh.ro_pd_snaps);
}

static void
test_wave20_drd_ucsi_cci_error_and_susphy_clear(void)
{
	struct mock_drd md;
	memset(&md, 0, sizeof(md));
	md.dwc3_gsnpsid = 0x3332020au;
	md.dwc3_gctl = RWDRD_GCTL_PRTCAP_DEVICE;
	md.dwc3_gusb2 = RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM;
	md.qscratch_hs = RWDRD_QSCRATCH_VBUS_VALID;

	struct rwdrd_ops ops = {
		.cookie = &md,
		.dwc3_rd32 = md_dwc3_rd, .dwc3_wr32 = md_dwc3_wr,
		.qscratch_rd32 = md_qs_rd, .qscratch_wr32 = md_qs_wr,
		.qmp_rd32 = md_qmp_rd, .qmp_wr32 = md_qmp_wr,
		.gpio61_rd = md_g61,
		.spmi_rptr_rd = md_spmi_rd, .spmi_rptr_wr = md_spmi_wr,
		.glink_send = md_glink_send,
		.suspend_device = md_susp, .resume_device = md_res,
		.start_host = md_sh, .stop_host = md_th,
	};
	struct rwdrd_ctx ctx;
	rwdrd_ctx_init(&ctx, &ops);

	/* 1. UCSI non-zero ret_code clears pending command and refuses corrupted MESSAGE_IN */
	uint8_t uresp[12u + 48u + 4u];
	memset(uresp, 0, sizeof(uresp));
	uresp[0] = (uint8_t)(32779u & 0xffu); uresp[1] = (uint8_t)(32779u >> 8);
	uresp[4] = 1u; uresp[8] = RWDRD_UCSI_READ_BUF_REQ;
	uresp[12] = 0x20u; uresp[13] = 0x01u;
	uresp[12 + 5] = 8u; /* 2 bogus PDOs */
	uresp[12 + 16] = 0x32u; uresp[12 + 17] = 0x90u; uresp[12 + 18] = 0x01u;
	uresp[12 + 48] = 1u; /* ret_code = 1 (error) */
	ctx.ucsi_pending_cmd = RWPD_UCSI_CMD_GET_PDOS;
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(ctx.ucsi_pending_cmd == 0u && ctx.ucsi.version == 0u && ctx.pd.src_pdo_count == 0u);

	/* 2. UCSI CCI Busy (bit 28) & Error (bit 30) clear pending command and skip MESSAGE_IN */
	uresp[12 + 48] = 0u; /* ret_code = 0 */
	uresp[12 + 7] = 0x10u; /* CCI bit 28 = Busy */
	ctx.ucsi_pending_cmd = RWPD_UCSI_CMD_GET_PDOS;
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(ctx.ucsi_pending_cmd == 0u && ctx.ucsi.version == 0x0120u && ctx.pd.src_pdo_count == 0u);

	uresp[12 + 7] = 0x40u; /* CCI bit 30 = Error */
	ctx.ucsi_pending_cmd = RWPD_UCSI_CMD_GET_PDOS;
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(ctx.ucsi_pending_cmd == 0u && ctx.pd.src_pdo_count == 0u);

	/* 3. HOST -> DEVICE and fail-closed rollback clear BOTH SUSPHY (bit 6) and ENBLSLPM (bit 8) */
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_HOST) == 0);
	assert((md.dwc3_gusb2 & (RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM)) == 0u);
	md.dwc3_gusb2 |= RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM;
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_DEVICE) == 0);
	assert((md.dwc3_gusb2 & (RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM)) == 0u);

	md.fail_start_host = true;
	md.dwc3_gusb2 |= RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM;
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_HOST) == -ETIMEDOUT);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE);
	assert((md.dwc3_gusb2 & (RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM)) == 0u);
	assert(ctx.pd.pmic_writes == 0u);
	printf("[PASS] Wave-20 DRD UCSI CCI error/busy guard & dual SUSPHY|ENBLSLPM clear verified\n");
}

static void
build_ucsi_constat_resp(uint8_t *out, uint8_t connected, uint8_t power_dir, uint8_t partner_type)
{
	memset(out, 0, 12u + 48u + 4u);
	out[0] = (uint8_t)(32779u & 0xffu); out[1] = (uint8_t)(32779u >> 8);
	out[4] = 1u; out[8] = RWDRD_UCSI_READ_BUF_REQ;
	out[12] = 0x20u; out[13] = 0x01u; /* UCSI v1.20 */
	out[12 + 5] = 9u;                 /* CCI length = 9 */
	uint16_t flags = (uint16_t)(3u | ((connected & 1u) << 3) | ((power_dir & 1u) << 4) |
	                            ((partner_type & 7u) << 13));
	out[12 + 16 + 2] = (uint8_t)(flags & 0xffu);
	out[12 + 16 + 3] = (uint8_t)(flags >> 8);
}

static void
test_wave21_drd_role_auto_ucsi_and_unplug_recovery(void)
{
	struct mock_drd md;
	memset(&md, 0, sizeof(md));
	md.dwc3_gsnpsid = 0x3332020au;
	md.dwc3_gctl = RWDRD_GCTL_PRTCAP_DEVICE;
	md.dwc3_gusb2 = RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM;
	md.qscratch_hs = RWDRD_QSCRATCH_VBUS_VALID;
	md.gpio61 = 0u; /* CC1 */

	struct rwdrd_ops ops = {
		.cookie = &md,
		.dwc3_rd32 = md_dwc3_rd, .dwc3_wr32 = md_dwc3_wr,
		.qscratch_rd32 = md_qs_rd, .qscratch_wr32 = md_qs_wr,
		.qmp_rd32 = md_qmp_rd, .qmp_wr32 = md_qmp_wr,
		.gpio61_rd = md_g61,
		.spmi_rptr_rd = md_spmi_rd, .spmi_rptr_wr = md_spmi_wr,
		.glink_send = md_glink_send,
		.suspend_device = md_susp, .resume_device = md_res,
		.start_host = md_sh, .stop_host = md_th,
	};
	struct rwdrd_ctx ctx;
	rwdrd_ctx_init(&ctx, &ops);

	uint8_t uresp[12u + 48u + 4u];

	/* 1. Default policy is strictly DEVICE: UCSI Cable+UFP (partner_type=4) MUST NOT switch roles! */
	assert(ctx.policy_mode == RWDRD_ROLE_DEVICE && ctx.current_role == RWDRD_ROLE_DEVICE);
	build_ucsi_constat_resp(uresp, 1u, 1u, 4u);
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(rwdrd_eval_auto_role(&ctx) == 0 && rwdrd_eval_auto_role(&ctx) == 0);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && md.suspend_calls == 0);

	/* 2. Switch to ROLE_AUTO: Powered cable ONLY (partner_type=3) MUST stay DEVICE (no false switch) */
	build_ucsi_constat_resp(uresp, 1u, 1u, 3u);
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	ctx.battmgr_scope = 2; /* Even if battmgr hints source, empty cable keeps DEVICE! */
	assert(rwdrd_set_policy(&ctx, RWDRD_ROLE_AUTO) == 0);
	assert(rwdrd_eval_auto_role(&ctx) == 0);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && ctx.drp_host_streak == 0u);

	/* 3. Active USB-C hub/dock (partner_type=4 Cable+UFP, power_dir=1): 2 observations -> HOST */
	build_ucsi_constat_resp(uresp, 1u, 1u, 4u);
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(rwdrd_eval_auto_role(&ctx) == 0 && ctx.current_role == RWDRD_ROLE_DEVICE && ctx.drp_host_streak == 1u);
	assert(rwdrd_eval_auto_role(&ctx) == 0 && ctx.current_role == RWDRD_ROLE_HOST && ctx.drp_auto_host_switches == 1u);
	assert(md.dev_suspended && md.host_running && (md.qmp_typec & 3u) == 2u); /* CC1 + SW_MUX_EN */

	/* 4. Live AltMode CC2 orientation update while in HOST updates QMP v8 mux immediately */
	uint8_t alt_ntf[24];
	memset(alt_ntf, 0, sizeof(alt_ntf));
	alt_ntf[0] = (uint8_t)(32780u & 0xffu); alt_ntf[1] = (uint8_t)(32780u >> 8);
	alt_ntf[4] = 2u; alt_ntf[8] = RWDRD_ALTMODE_NOTIFY_IND;
	alt_ntf[13] = 2u; alt_ntf[14] = 1u; /* CC2, USB */
	rwdrd_pmic_glink_rx(&ctx, alt_ntf, sizeof(alt_ntf));
	assert((md.qmp_typec & 3u) == 3u); /* CC2 + SW_MUX_EN */

	/* 5. UCSI unplug (connected=0) with STALE battmgr_scope=2 -> IMMEDIATE 1-step recovery to DEVICE! */
	md.dwc3_gusb2 |= RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM;
	build_ucsi_constat_resp(uresp, 0u, 0u, 0u);
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(rwdrd_eval_auto_role(&ctx) == 0);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && ctx.drp_auto_dev_switches == 1u);
	assert(!md.dev_suspended && !md.host_running && md.resume_calls == 1);
	assert((md.dwc3_gusb2 & (RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM)) == 0u);
	assert((md.qscratch_hs & RWDRD_QSCRATCH_VBUS_VALID) == RWDRD_QSCRATCH_VBUS_VALID);

	/* 6. UCSI DFP/Host PC with PD Power Role Swap (partner_type=1, power_dir=1) -> IMMEDIATE DEVICE! */
	build_ucsi_constat_resp(uresp, 1u, 1u, 2u); /* UFP attach -> HOST */
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(rwdrd_eval_auto_role(&ctx) == 0 && rwdrd_eval_auto_role(&ctx) == 0);
	assert(ctx.current_role == RWDRD_ROLE_HOST);
	build_ucsi_constat_resp(uresp, 1u, 1u, 1u); /* PC DFP even while phone sources power! */
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(rwdrd_eval_auto_role(&ctx) == 0);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && !md.dev_suspended && md.resume_calls == 2);

	/* 7. Failed HOST switch inside ROLE_AUTO rolls back AND clears drp_host_streak=0 (anti-thrash!) */
	md.fail_start_host = true;
	build_ucsi_constat_resp(uresp, 1u, 1u, 2u);
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(rwdrd_eval_auto_role(&ctx) == 0 && ctx.drp_host_streak == 1u);
	assert(rwdrd_eval_auto_role(&ctx) == -ETIMEDOUT);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && ctx.drp_host_streak == 0u && !md.dev_suspended);
	/* Next single eval only bumps streak to 1 (no immediate thrash) */
	assert(rwdrd_eval_auto_role(&ctx) == 0 && ctx.drp_host_streak == 1u && ctx.current_role == RWDRD_ROLE_DEVICE);
	assert(ctx.pd.pmic_writes == 0u);
	printf("[PASS] Wave-21 DRD ROLE_AUTO UCSI DFP/UFP/Cable+UFP, stale-scope unplug & anti-thrash recovery verified\n");
}

extern bool rwdrd_should_sync_ucsi_ro(bool ro_synced, int prev_online, int usb_online,
                                      int prev_scope, int usb_scope, uint32_t read_count);
extern void rwdrd_quiesce_ctx(struct rwdrd_ctx *ctx);

static void
test_wave22_fast_reboot_quiesce_and_hotplug_ucsi(void)
{
	/* 1. Verify hotplug-edge read-only UCSI sync decision (0 redundant polls in steady state!) */
	assert(rwdrd_should_sync_ucsi_ro(false, 0, 1, 0, 1, 0u) == true);  /* initial boot sync */
	assert(rwdrd_should_sync_ucsi_ro(true,  1, 1, 1, 1, 1u) == false); /* steady state: 0 wakeups */
	assert(rwdrd_should_sync_ucsi_ro(true,  1, 0, 1, 0, 1u) == true);  /* cable unplug edge */
	assert(rwdrd_should_sync_ucsi_ro(true,  0, 1, 0, 1, 2u) == true);  /* cable replug edge even after read_count>0 */
	assert(rwdrd_should_sync_ucsi_ro(true,  0, 0, 0, 2, 3u) == true);  /* OTG source scope edge */

	/* 2. Fast-reboot quiesce while in HOST mode MUST restore QSCRATCH VBUS_VALID + clear USB2 LPM + return DEVICE */
	struct mock_drd md;
	memset(&md, 0, sizeof(md));
	md.dwc3_gsnpsid = 0x3332020au;
	md.dwc3_gctl = RWDRD_GCTL_PRTCAP_DEVICE;
	md.dwc3_gusb2 = 0u;
	md.qscratch_hs = RWDRD_QSCRATCH_VBUS_VALID | 0x0010u; /* preserve unrelated bits too */
	struct rwdrd_ops ops = {
		.cookie = &md,
		.dwc3_rd32 = md_dwc3_rd, .dwc3_wr32 = md_dwc3_wr,
		.qscratch_rd32 = md_qs_rd, .qscratch_wr32 = md_qs_wr,
		.qmp_rd32 = md_qmp_rd, .qmp_wr32 = md_qmp_wr,
		.gpio61_rd = md_g61,
		.spmi_rptr_rd = md_spmi_rd, .spmi_rptr_wr = md_spmi_wr,
		.glink_send = md_glink_send,
		.suspend_device = md_susp, .resume_device = md_res,
		.start_host = md_sh, .stop_host = md_th,
	};
	struct rwdrd_ctx ctx;
	rwdrd_ctx_init(&ctx, &ops);
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_HOST) == 0);
	assert(ctx.current_role == RWDRD_ROLE_HOST && ctx.qscratch_vbus_saved);
	assert((md.qscratch_hs & RWDRD_QSCRATCH_VBUS_VALID) == 0u);
	/* Simulate rogue USB2 LPM bits & pending UCSI/DRP state right before abrupt crash/reboot */
	md.dwc3_gusb2 |= RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM;
	ctx.drp_host_streak = 2u;
	ctx.drp_reserved[0] = 1u;
	ctx.ucsi_pending_cmd = RWPD_UCSI_CMD_GET_PDOS;

	rwdrd_quiesce_ctx(&ctx);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && ctx.policy_mode == RWDRD_ROLE_DEVICE);
	assert(!ctx.host_active && !ctx.device_suspended && !ctx.qscratch_vbus_saved);
	assert(ctx.drp_host_streak == 0u && ctx.drp_reserved[0] == 0u && ctx.ucsi_pending_cmd == 0u);
	assert((md.dwc3_gctl & RWDRD_GCTL_PRTCAP_MASK) == RWDRD_GCTL_PRTCAP_DEVICE);
	assert((md.dwc3_gusb2 & (RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM)) == 0u);
	assert(md.qscratch_hs == (RWDRD_QSCRATCH_VBUS_VALID | 0x0010u));
	assert(ctx.pd.pmic_writes == 0u);
	printf("[PASS] Wave-22 DRD fast-reboot quiesce VBUS_VALID restore & hotplug UCSI RO sync verified\n");
}

static void
test_wave23_usb_pd_temp_readonly_fusion(void)
{
	/* 1. Pure rwpd_select_temp_dc() selection & bounds matrix */
	assert(rwpd_select_temp_dc(-2730, 340) == 340);     /* NX789J unpopulated USB NTC -> live ADSP batt 34.0 C */
	assert(rwpd_select_temp_dc(385, 340) == 385);       /* Populated connector NTC preferred over batt */
	assert(rwpd_select_temp_dc(-105, 340) == -105);     /* Sub-zero winter -10.5 C valid */
	assert(rwpd_select_temp_dc(-2730, -2730) == -2730); /* Cold-boot both unpopulated -> sentinel */
	assert(rwpd_select_temp_dc(9999, 315) == 315);      /* Out-of-range high USB garbage rejected */
	assert(rwpd_select_temp_dc(-3000, 315) == 315);     /* Out-of-range low USB garbage rejected */
	assert(rwpd_select_temp_dc(-2730, 1500) == -2730);  /* Exact upper bound excluded */
	assert(rwpd_select_temp_dc(-2730, -2000) == -2730); /* Exact lower bound excluded */
	assert(rwpd_select_temp_dc(-2730, 1499) == 1499);
	assert(rwpd_select_temp_dc(-2730, -1999) == -1999);

	/* 2. End-to-end ingest + rwpd_format_stats() outputs live temp_dc=340 with pmic_wr=0 */
	struct rwdrd_ctx ctx;
	rwdrd_ctx_init(&ctx, NULL);
	assert(ctx.pd.temp_deci_c == -2730);
	int eff = (int)rwpd_select_temp_dc(-2730, 340);
	rwpd_ingest_battmgr(&ctx, 1, 1, 1, 1, 5027, 480, 5000, 500, 500, eff, 2, 1);
	assert(ctx.pd.temp_deci_c == 340 && ctx.pd.pmic_writes == 0u);
	char buf[384];
	int len = rwpd_format_stats(&ctx.pd, buf, sizeof(buf));
	assert(len > 0 && strstr(buf, "temp_dc=340") != NULL && strstr(buf, "pmic_wr=0") != NULL);
	printf("[PASS] Wave-23 USB-PD read-only temperature fusion (-2730 -> 340, pmic_wr=0) verified\n");
}

static void
init_wave26_mock_xhci(struct mock_xhci *m, uint8_t *arena, uint64_t dma_addr)
{
	memset(m, 0, sizeof(*m));
	m->regs[RXHCI_CAP_CAPLENGTH / 4u] = (0x0110u << 16) | 0x20u;
	m->regs[RXHCI_CAP_HCSPARAMS1 / 4u] = (2u << 24) | (3u << 8) | 32u;
	m->regs[RXHCI_CAP_HCSPARAMS2 / 4u] = (4u << 27);
	m->regs[RXHCI_CAP_HCCPARAMS1 / 4u] = (1u << 0) | (1u << 2);
	m->regs[RXHCI_CAP_DBOFF / 4u] = 0x0480u;
	m->regs[RXHCI_CAP_RTSOFF / 4u] = 0x0440u;
	m->regs[(0x20u + RXHCI_OP_USBSTS) / 4u] = RXHCI_STS_HCH;
	m->regs[(0x20u + RXHCI_OP_PAGESIZE) / 4u] = 1u;
	m->regs[(0x20u + RXHCI_OP_PORTSC(1)) / 4u] = RXHCI_PORTSC_CCS | RXHCI_PORTSC_PP;
	m->dma_cpu = arena;
	m->dma_addr = dma_addr;
}

static void
test_wave26_xhci_zombie_irq_slot_leak_and_esd_hse(void)
{
	uint8_t *arena = NULL;
	assert(posix_memalign((void **)&arena, 4096u, RXHCI_DMA_BYTES) == 0);
	struct mock_xhci m;
	init_wave26_mock_xhci(&m, arena, 0x92000000ULL);
	struct rxhci_ops ops = {
		.cookie = &m, .read32 = mx_rd32, .write32 = mx_wr32,
		.delay_us = mx_delay, .barrier = mx_barrier, .dma_sync = mx_sync,
	};
	struct rxhci_state hc;
	assert(rxhci_init(&hc, &ops, arena, m.dma_addr, RXHCI_DMA_BYTES) == 0);

	/* 1. 10 consecutive mid-enumeration detach/ESD faults MUST release every slot (0 leak!) */
	for (int i = 0; i < 10; i++) {
		uint8_t slot = 0u;
		m.fail_addr_dev = (i < 5);
		m.fail_get_dev_desc = (i >= 5);
		assert(rxhci_enumerate_port(&hc, 1u, &slot) == -EIO);
		uint64_t *dcbaa = (uint64_t *)(void *)(arena + 0x0000u);
		for (uint8_t s = 1u; s <= RXHCI_MAX_DEV_SLOTS; s++) {
			assert(dcbaa[s] == 0ULL);
			assert(!hc.devs[s - 1u].present);
			assert(!m.slot_used[s - 1u]);
		}
	}
	assert(m.disable_slot_count == 10u);

	/* 11th attach after 10 faults enumerates slot 1 cleanly with zero stale EP0 ring state! */
	m.fail_addr_dev = false;
	m.fail_get_dev_desc = false;
	uint8_t slot = 0u;
	assert(rxhci_enumerate_port(&hc, 1u, &slot) == 0 && slot == 1u);
	assert(hc.devs[0].present && hc.devs[0].vid == 0x0781u && hc.devs[0].has_msc);

	/* 2. rxhci_halt() MUST wipe IMAN.IE/IP, USBSTS W1C, PORTSC W1C, ERSTSZ=0, CONFIG=0, DCBAA, devs[] */
	m.regs[(0x0440u + RXHCI_RT_IMAN(0)) / 4u] |= RXHCI_IMAN_IE | RXHCI_IMAN_IP;
	m.regs[(0x20u + RXHCI_OP_USBSTS) / 4u] |= RXHCI_STS_EINT | RXHCI_STS_PCD | RXHCI_STS_HSE;
	m.regs[(0x20u + RXHCI_OP_PORTSC(1)) / 4u] |= RXHCI_PORTSC_CSC | RXHCI_PORTSC_PRC;
	assert(rxhci_halt(&hc) == 0);
	assert(hc.halted_clean && !hc.running);
	assert((m.regs[(0x0440u + RXHCI_RT_IMAN(0)) / 4u] & (RXHCI_IMAN_IE | RXHCI_IMAN_IP)) == 0u);
	assert((m.regs[(0x20u + RXHCI_OP_USBSTS) / 4u] & (RXHCI_STS_EINT | RXHCI_STS_PCD | RXHCI_STS_HSE)) == 0u);
	assert((m.regs[(0x20u + RXHCI_OP_USBSTS) / 4u] & RXHCI_STS_HCH) != 0u);
	assert(m.regs[(0x0440u + RXHCI_RT_ERSTSZ(0)) / 4u] == 0u);
	assert(m.regs[(0x20u + RXHCI_OP_CONFIG) / 4u] == 0u);
	assert((m.regs[(0x20u + RXHCI_OP_PORTSC(1)) / 4u] & RXHCI_PORTSC_W1C_MASK) == 0u);
	assert(!hc.devs[0].present && !hc.devs[0].has_msc);
	assert(((uint64_t *)(void *)arena)[1] == 0ULL);
	assert(m.hilo_violations == 0u);

	/* 3. ESD Host System Error (USBSTS.HSE) during command wait MUST fail fast (< 4 polls) with -EIO */
	init_wave26_mock_xhci(&m, arena, 0x92000000ULL);
	assert(rxhci_init(&hc, &ops, arena, m.dma_addr, RXHCI_DMA_BYTES) == 0);
	m.inject_hse_on_cmd = true;
	m.delay_calls = 0u;
	assert(rxhci_noop_selftest(&hc) == -EIO);
	assert(!hc.running && m.delay_calls < 4u);
	assert(rxhci_halt(&hc) == 0);
	assert((m.regs[(0x20u + RXHCI_OP_USBSTS) / 4u] & RXHCI_STS_HSE) == 0u);
	assert((m.regs[(0x0440u + RXHCI_RT_IMAN(0)) / 4u] & (RXHCI_IMAN_IE | RXHCI_IMAN_IP)) == 0u);

	/* 4. rxhci_init() start timeout (HCH stays 1) MUST clear USBCMD & IMAN.IE (0 zombie IRQ) */
	init_wave26_mock_xhci(&m, arena, 0x92000000ULL);
	m.fail_start_rs = true;
	assert(rxhci_init(&hc, &ops, arena, m.dma_addr, RXHCI_DMA_BYTES) == -ETIMEDOUT);
	assert(!hc.running);
	assert(m.regs[(0x20u + RXHCI_OP_USBCMD) / 4u] == 0u);
	assert((m.regs[(0x0440u + RXHCI_RT_IMAN(0)) / 4u] & (RXHCI_IMAN_IE | RXHCI_IMAN_IP)) == 0u);
	assert(m.hilo_violations == 0u);

	free(arena);
	printf("[PASS] Wave-26 xHCI zero zombie-IRQ, 10x mid-enum DISABLE_SLOT zero-leak & ESD HSE fail-fast verified\n");
}

static void
test_wave26_drd_esd_detach_resume_retry_and_role_churn(void)
{
	struct mock_drd md;
	memset(&md, 0, sizeof(md));
	md.dwc3_gsnpsid = 0x3332020au;
	md.dwc3_gctl = RWDRD_GCTL_PRTCAP_DEVICE;
	md.dwc3_gusb2 = 0u;
	md.qscratch_hs = RWDRD_QSCRATCH_VBUS_VALID | 0x0010u;
	md.gpio61 = 0u;

	struct rwdrd_ops ops = {
		.cookie = &md,
		.dwc3_rd32 = md_dwc3_rd, .dwc3_wr32 = md_dwc3_wr,
		.qscratch_rd32 = md_qs_rd, .qscratch_wr32 = md_qs_wr,
		.qmp_rd32 = md_qmp_rd, .qmp_wr32 = md_qmp_wr,
		.gpio61_rd = md_g61,
		.spmi_rptr_rd = md_spmi_rd, .spmi_rptr_wr = md_spmi_wr,
		.glink_send = md_glink_send,
		.suspend_device = md_susp, .resume_device = md_res,
		.start_host = md_sh, .stop_host = md_th,
	};
	struct rwdrd_ctx ctx;
	rwdrd_ctx_init(&ctx, &ops);

	/* 1. RWDRD_ORIENT_OPEN MUST NOT touch QMP_TYPEC_CTRL */
	uint32_t qmp_before = md.qmp_wr_cnt;
	assert(rwdrd_apply_qmp_orientation(&ctx, RWDRD_ORIENT_OPEN) == 0);
	assert(md.qmp_wr_cnt == qmp_before);

	/* 2. Start-host failure rollback MUST invoke stop_host() (guards partial xHCI init) & recover COM6/COM7 */
	md.fail_start_host = true;
	int stops_before = md.stop_calls;
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_HOST) == -ETIMEDOUT);
	assert(md.stop_calls == stops_before + 1);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && !ctx.device_suspended && !md.dev_suspended);
	md.fail_start_host = false;

	/* 3. Transient 1st resume_device() failure + ESD USB2 LPM glitch -> 2nd retry recovers COM6/COM7 + wipes LPM */
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_HOST) == 0);
	md.resume_fail_budget = 1;
	md.corrupt_u2_lpm_on_resume_fail = true;
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_DEVICE) == 0);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && !ctx.device_suspended && !md.dev_suspended);
	assert((md.dwc3_gusb2 & (RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM)) == 0u);

	/* 4. Double resume_device() failure returns -EIO with device_suspended=true, and next ROLE_DEVICE retries & heals! */
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_HOST) == 0);
	md.resume_fail_budget = 2;
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_DEVICE) == -EIO);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && ctx.device_suspended && md.dev_suspended);
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_DEVICE) == 0);
	assert(!ctx.device_suspended && !md.dev_suspended);

	/* 5. Same self-healing inside ROLE_AUTO when rollback leaves device_suspended=true */
	assert(rwdrd_set_policy(&ctx, RWDRD_ROLE_AUTO) == 0);
	uint8_t uresp[12u + 48u + 4u];
	build_ucsi_constat_resp(uresp, 1u, 1u, 2u); /* UFP */
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	md.fail_start_host = true;
	md.resume_fail_budget = 2;
	assert(rwdrd_eval_auto_role(&ctx) == 0);
	assert(rwdrd_eval_auto_role(&ctx) == -ETIMEDOUT);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && ctx.device_suspended);
	/* Cable detach arrives -> rwdrd_eval_auto_role() MUST retry COM6/COM7 recovery automatically! */
	md.fail_start_host = false;
	build_ucsi_constat_resp(uresp, 0u, 0u, 0u);
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(rwdrd_eval_auto_role(&ctx) == 0);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && !ctx.device_suspended && !md.dev_suspended);

	/* 6. UCSI cable detach clears stale PDOs/PPS/RDO/pending_cmd; AltMode detach clears stale SVID/DP/HPD */
	uint32_t pdos[2] = { 0x0801912cu, 0xc8dc3264u }; /* 5V/3A Fixed + 3.3-11V PPS */
	rwpd_ingest_ucsi_pdos(&ctx, pdos, 2u, true);
	ctx.pd.epr_active = 1u;
	ctx.pd.pps_active = 1u;
	ctx.ucsi_pending_cmd = RWPD_UCSI_CMD_GET_PDOS;
	assert(ctx.pd.src_pdo_count == 2u && ctx.pd.pps_pdo_count == 1u);
	build_ucsi_constat_resp(uresp, 0u, 0u, 0u);
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(ctx.pd.src_pdo_count == 0u && ctx.pd.pps_pdo_count == 0u);
	assert(ctx.pd.src_pdos[0].raw == 0u && ctx.pd.pps_active == 0u && ctx.pd.epr_active == 0u);
	assert(ctx.ucsi_pending_cmd == 0u);

	uint8_t alt_ntf[24];
	memset(alt_ntf, 0, sizeof(alt_ntf));
	alt_ntf[0] = (uint8_t)(32780u & 0xffu); alt_ntf[1] = (uint8_t)(32780u >> 8);
	alt_ntf[4] = 2u; alt_ntf[8] = RWDRD_ALTMODE_NOTIFY_IND;
	alt_ntf[13] = 2u; alt_ntf[14] = 3u; alt_ntf[15] = 0x08u; alt_ntf[16] = 0x01u; alt_ntf[17] = 0xffu; alt_ntf[18] = 0x03u;
	rwdrd_pmic_glink_rx(&ctx, alt_ntf, sizeof(alt_ntf));
	assert(ctx.altmode.svid == 0xff01u && ctx.altmode.dp_pin_assign == 0x08u && ctx.altmode.hpd_state == 1u);
	/* Detach notification via ALTMODE_NOTIFY_IND (orient=0, mux=0) */
	alt_ntf[13] = 0u; alt_ntf[14] = 0u;
	rwdrd_pmic_glink_rx(&ctx, alt_ntf, sizeof(alt_ntf));
	assert(ctx.altmode.svid == 0u && ctx.altmode.dp_pin_assign == 0u &&
	       ctx.altmode.hpd_state == 0u && ctx.altmode.hpd_irq == 0u);
	/* Re-populate and detach via SC8180X_IND (word=0) */
	alt_ntf[13] = 1u; alt_ntf[14] = 3u;
	rwdrd_pmic_glink_rx(&ctx, alt_ntf, sizeof(alt_ntf));
	assert(ctx.altmode.svid == 0xff01u);
	uint8_t sc_detach[16];
	memset(sc_detach, 0, sizeof(sc_detach));
	sc_detach[0] = (uint8_t)(32780u & 0xffu); sc_detach[1] = (uint8_t)(32780u >> 8);
	sc_detach[4] = 2u; sc_detach[8] = RWDRD_ALTMODE_SC8180X_IND;
	rwdrd_pmic_glink_rx(&ctx, sc_detach, sizeof(sc_detach));
	assert(ctx.altmode.svid == 0u && ctx.altmode.dp_pin_assign == 0u &&
	       ctx.altmode.hpd_state == 0u && ctx.altmode.hpd_irq == 0u);

	/* 7. 100 rapid cable detach/attach + CC flip + DEVICE<->HOST churn cycles + HOST quiesce repeater cleanup */
	assert(rwdrd_set_policy(&ctx, RWDRD_ROLE_DEVICE) == 0);
	for (int i = 0; i < 100; i++) {
		md.gpio61 = (uint32_t)(i & 1);
		if ((i % 10) == 0) {
			md.resume_fail_budget = 1;
		}
		assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_HOST) == 0);
		assert(ctx.current_role == RWDRD_ROLE_HOST && md.host_running && md.dev_suspended);
		assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_DEVICE) == 0);
		assert(ctx.current_role == RWDRD_ROLE_DEVICE && !md.host_running && !md.dev_suspended);
		assert((md.dwc3_gusb2 & (RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM)) == 0u);
		assert((md.qscratch_hs & RWDRD_QSCRATCH_VBUS_VALID) == RWDRD_QSCRATCH_VBUS_VALID);
	}
	assert(rwdrd_switch_role(&ctx, RWDRD_ROLE_HOST) == 0);
	assert(md.rptr_regs[RWDRD_EUSB2_FORCE_EN_5] == RWDRD_EUSB2_CLK_19P2M_EN);
	rwdrd_quiesce_ctx(&ctx);
	assert(ctx.current_role == RWDRD_ROLE_DEVICE && !ctx.host_active);
	assert(md.rptr_regs[RWDRD_EUSB2_FORCE_EN_5] == 0u && md.rptr_regs[RWDRD_EUSB2_FORCE_VAL_5] == 0u);
	assert(ctx.pd.pmic_writes == 0u);
	printf("[PASS] Wave-26 DRD 100x detach/attach churn, COM6/COM7 resume retry/self-heal & UCSI/AltMode cleanup verified\n");
}

struct w26_tsan_env {
	pthread_mutex_t drd_mtx;
	pthread_mutex_t xhci_mtx;
	struct mock_drd md;
	struct rwdrd_ctx drd;
	struct mock_xhci mx;
	struct rxhci_state hc;
	uint8_t *arena;
	volatile int stop;
};

static void *w26_tsan_role_churn(void *arg)
{
	struct w26_tsan_env *e = (struct w26_tsan_env *)arg;
	for (int i = 0; i < 400; i++) {
		pthread_mutex_lock(&e->drd_mtx);
		e->md.gpio61 = (uint32_t)(i & 1);
		if ((i % 7) == 0) {
			e->md.resume_fail_budget = 1;
		}
		(void)rwdrd_switch_role(&e->drd, RWDRD_ROLE_HOST);
		pthread_mutex_lock(&e->xhci_mtx);
		uint8_t slot = 0u;
		e->mx.fail_get_dev_desc = ((i & 3) == 0);
		(void)rxhci_enumerate_port(&e->hc, 1u, &slot);
		if (slot != 0u) {
			(void)rxhci_release_slot(&e->hc, slot);
		}
		(void)rxhci_halt(&e->hc);
		struct rxhci_ops xops = {
			.cookie = &e->mx, .read32 = mx_rd32, .write32 = mx_wr32,
			.delay_us = mx_delay, .barrier = mx_barrier, .dma_sync = mx_sync,
		};
		(void)rxhci_init(&e->hc, &xops, e->arena, e->mx.dma_addr, RXHCI_DMA_BYTES);
		pthread_mutex_unlock(&e->xhci_mtx);
		(void)rwdrd_switch_role(&e->drd, RWDRD_ROLE_DEVICE);
		pthread_mutex_unlock(&e->drd_mtx);
	}
	__atomic_store_n(&e->stop, 1, __ATOMIC_RELEASE);
	return NULL;
}

static void *w26_tsan_ucsi_altmode_injector(void *arg)
{
	struct w26_tsan_env *e = (struct w26_tsan_env *)arg;
	uint8_t uresp[12u + 48u + 4u];
	uint8_t alt[24];
	memset(alt, 0, sizeof(alt));
	alt[0] = (uint8_t)(32780u & 0xffu); alt[1] = (uint8_t)(32780u >> 8);
	alt[4] = 2u; alt[8] = RWDRD_ALTMODE_NOTIFY_IND;
	int iter = 0;
	while (!__atomic_load_n(&e->stop, __ATOMIC_ACQUIRE)) {
		bool conn = ((iter & 1) == 0);
		build_ucsi_constat_resp(uresp, conn ? 1u : 0u, conn ? 1u : 0u, conn ? 2u : 0u);
		alt[13] = conn ? (uint8_t)(1u + (iter & 1)) : 0u;
		alt[14] = conn ? 3u : 0u;
		alt[16] = conn ? 0x01u : 0u;
		alt[17] = conn ? 0xffu : 0u;
		pthread_mutex_lock(&e->drd_mtx);
		rwdrd_pmic_glink_rx(&e->drd, uresp, sizeof(uresp));
		rwdrd_pmic_glink_rx(&e->drd, alt, sizeof(alt));
		pthread_mutex_unlock(&e->drd_mtx);
		iter++;
	}
	return NULL;
}

static void *w26_tsan_sysctl_reader(void *arg)
{
	struct w26_tsan_env *e = (struct w26_tsan_env *)arg;
	char buf[256];
	while (!__atomic_load_n(&e->stop, __ATOMIC_ACQUIRE)) {
		/* Strictly follow acyclic lock order rwdrd_lock -> rxhci_lock */
		pthread_mutex_lock(&e->drd_mtx);
		struct rwdrd_status st;
		rwdrd_snapshot_status(&e->drd, &st);
		(void)rwpd_format_stats(&e->drd.pd, buf, sizeof(buf));
		pthread_mutex_lock(&e->xhci_mtx);
		uint32_t active_slots = 0u;
		for (uint8_t s = 0u; s < RXHCI_MAX_DEV_SLOTS; s++) {
			if (e->hc.devs[s].present) active_slots++;
		}
		assert(active_slots <= RXHCI_MAX_DEV_SLOTS);
		pthread_mutex_unlock(&e->xhci_mtx);
		pthread_mutex_unlock(&e->drd_mtx);
	}
	return NULL;
}

static void
test_wave26_tsan_concurrent_esd_role_churn(void)
{
	struct w26_tsan_env *e = (struct w26_tsan_env *)calloc(1u, sizeof(*e));
	assert(e != NULL);
	assert(posix_memalign((void **)&e->arena, 4096u, RXHCI_DMA_BYTES) == 0);
	pthread_mutex_init(&e->drd_mtx, NULL);
	pthread_mutex_init(&e->xhci_mtx, NULL);

	e->md.dwc3_gsnpsid = 0x3332020au;
	e->md.dwc3_gctl = RWDRD_GCTL_PRTCAP_DEVICE;
	e->md.qscratch_hs = RWDRD_QSCRATCH_VBUS_VALID;
	e->md.corrupt_u2_lpm_on_resume_fail = true;
	struct rwdrd_ops dops = {
		.cookie = &e->md,
		.dwc3_rd32 = md_dwc3_rd, .dwc3_wr32 = md_dwc3_wr,
		.qscratch_rd32 = md_qs_rd, .qscratch_wr32 = md_qs_wr,
		.qmp_rd32 = md_qmp_rd, .qmp_wr32 = md_qmp_wr,
		.gpio61_rd = md_g61,
		.spmi_rptr_rd = md_spmi_rd, .spmi_rptr_wr = md_spmi_wr,
		.glink_send = md_glink_send,
		.suspend_device = md_susp, .resume_device = md_res,
		.start_host = md_sh, .stop_host = md_th,
	};
	rwdrd_ctx_init(&e->drd, &dops);
	init_wave26_mock_xhci(&e->mx, e->arena, 0x93000000ULL);
	struct rxhci_ops xops = {
		.cookie = &e->mx, .read32 = mx_rd32, .write32 = mx_wr32,
		.delay_us = mx_delay, .barrier = mx_barrier, .dma_sync = mx_sync,
	};
	assert(rxhci_init(&e->hc, &xops, e->arena, e->mx.dma_addr, RXHCI_DMA_BYTES) == 0);

	pthread_t t[4];
	assert(pthread_create(&t[0], NULL, w26_tsan_role_churn, e) == 0);
	assert(pthread_create(&t[1], NULL, w26_tsan_ucsi_altmode_injector, e) == 0);
	assert(pthread_create(&t[2], NULL, w26_tsan_sysctl_reader, e) == 0);
	assert(pthread_create(&t[3], NULL, w26_tsan_sysctl_reader, e) == 0);
	for (int i = 0; i < 4; i++) {
		assert(pthread_join(t[i], NULL) == 0);
	}
	assert(e->drd.current_role == RWDRD_ROLE_DEVICE && !e->drd.device_suspended && !e->md.dev_suspended);
	assert(e->mx.hilo_violations == 0u && e->drd.pd.pmic_writes == 0u);
	assert((e->md.dwc3_gusb2 & (RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM)) == 0u);
	assert(rxhci_halt(&e->hc) == 0);
	pthread_mutex_destroy(&e->xhci_mtx);
	pthread_mutex_destroy(&e->drd_mtx);
	free(e->arena);
	free(e);
	printf("[PASS] Wave-26 4-thread concurrent DRD/xHCI ESD churn + detach/attach TSan stress verified\n");
}

static void
test_wave27_usb_pd_pps_spr_avs_and_sinkcap_telemetry(void)
{
	struct rwdrd_ctx ctx;
	rwdrd_ctx_init(&ctx, NULL);

	/* 1. Multi-page SourceCap ingestion (7 PDOs across offset=0 + offset=4: 5 Fixed + 1 PPS + 1 SPR AVS) */
	uint32_t src_p0[4] = {
		(0u << 30) | ((5000u / 50u) << 10) | (3000u / 10u),   /* PDO1: 5V 3A */
		(0u << 30) | ((9000u / 50u) << 10) | (3000u / 10u),   /* PDO2: 9V 3A */
		(0u << 30) | ((12000u / 50u) << 10) | (3000u / 10u),  /* PDO3: 12V 3A */
		(0u << 30) | ((15000u / 50u) << 10) | (3000u / 10u),  /* PDO4: 15V 3A */
	};
	uint32_t src_p1[3] = {
		(0u << 30) | ((20000u / 50u) << 10) | (5000u / 10u),                     /* PDO5: 20V 5A */
		(3u << 30) | (0u << 28) | ((21000u / 100u) << 17) | ((3300u / 100u) << 8) | (5000u / 50u), /* PDO6: PPS 3.3-21V 5A */
		(3u << 30) | (2u << 28) | ((3000u / 10u) << 10) | (5000u / 10u),         /* PDO7: SPR AVS 9-20V 5A (100W) */
	};
	rwpd_ingest_ucsi_pdos_at(&ctx, src_p0, 4u, 0u, true);
	rwpd_ingest_ucsi_pdos_at(&ctx, src_p1, 3u, 4u, true);
	assert(ctx.pd.src_pdo_count == 7u && ctx.pd.pps_pdo_count == 2u && ctx.pd.epr_active == 0u);
	assert(ctx.pd.src_pdos[6].type == RWPD_PDO_TYPE_APDO &&
	       ctx.pd.src_pdos[6].apdo_type == RWPD_APDO_TYPE_SPR_AVS &&
	       ctx.pd.src_pdos[6].min_mv == 9000u && ctx.pd.src_pdos[6].max_mv == 20000u &&
	       ctx.pd.src_pdos[6].max_ma == 5000u && ctx.pd.src_pdos[6].max_mw == 100000u);

	char caps[384];
	assert(rwpd_format_caps(&ctx.pd, caps, sizeof(caps)) > 0);
	assert(strstr(caps, "PDO1:FIX 5000mV 3000mA") != NULL);
	assert(strstr(caps, "PDO6:PPS 3300-21000mV 5000mA") != NULL);
	assert(strstr(caps, "PDO7:AVS 9000-20000mV 100W") != NULL);

	/* 2. SinkCap PDO ingestion (4 Sink PDOs including 1 PPS APDO) via UCSI GLink READ_BUF */
	uint8_t sink_resp[12u + 48u + 4u];
	memset(sink_resp, 0, sizeof(sink_resp));
	sink_resp[0] = (uint8_t)(32779u & 0xffu); sink_resp[1] = (uint8_t)(32779u >> 8);
	sink_resp[4] = 1u; sink_resp[8] = RWDRD_UCSI_READ_BUF_REQ;
	sink_resp[12] = 0x20u; sink_resp[13] = 0x01u;
	sink_resp[12 + 5] = 16u; /* CCI len = 16 (4 PDOs) */
	uint32_t sink_raw[4] = {
		(0u << 30) | ((5000u / 50u) << 10) | (3000u / 10u),
		(0u << 30) | ((9000u / 50u) << 10) | (3000u / 10u),
		(0u << 30) | ((15000u / 50u) << 10) | (3000u / 10u),
		(3u << 30) | (0u << 28) | ((21000u / 100u) << 17) | ((3300u / 100u) << 8) | (5000u / 50u),
	};
	for (uint8_t i = 0u; i < 4u; i++) {
		sink_resp[12u + 16u + i * 4u + 0u] = (uint8_t)(sink_raw[i] & 0xffu);
		sink_resp[12u + 16u + i * 4u + 1u] = (uint8_t)((sink_raw[i] >> 8) & 0xffu);
		sink_resp[12u + 16u + i * 4u + 2u] = (uint8_t)((sink_raw[i] >> 16) & 0xffu);
		sink_resp[12u + 16u + i * 4u + 3u] = (uint8_t)((sink_raw[i] >> 24) & 0xffu);
	}
	ctx.ucsi_pending_cmd = RWPD_UCSI_CMD_GET_PDOS;
	ctx.ucsi_pdo_offset = 0u;
	ctx.ucsi_pdo_is_source = 0x80u; /* SinkCap */
	rwdrd_pmic_glink_rx(&ctx, sink_resp, sizeof(sink_resp));
	assert(ctx.pd.sink_pdo_count == 4u && ctx.pd.sink_pps_pdo_count == 1u);
	assert(ctx.ucsi_pending_cmd == 0u && ctx.ucsi_pdo_is_source == 0u);

	char scaps[384], sbuf[384];
	assert(rwpd_format_sink_caps(&ctx.pd, scaps, sizeof(scaps)) > 0);
	assert(strstr(scaps, "PDO1:FIX 5000mV 3000mA") != NULL);
	assert(strstr(scaps, "PDO4:PPS 3300-21000mV 5000mA") != NULL);
	assert(rwpd_format_stats(&ctx.pd, sbuf, sizeof(sbuf)) > 0);
	assert(strstr(sbuf, "sink_pdos=4 sink_pps=1") != NULL && strstr(sbuf, "pmic_wr=0") != NULL);

	/* 3. Cable detach clears BOTH src_pdos[] AND sink_pdos[] (0 stale charger ghosts) */
	uint8_t uresp[12u + 48u + 4u];
	build_ucsi_constat_resp(uresp, 0u, 0u, 0u);
	rwdrd_pmic_glink_rx(&ctx, uresp, sizeof(uresp));
	assert(ctx.pd.src_pdo_count == 0u && ctx.pd.sink_pdo_count == 0u && ctx.pd.sink_pps_pdo_count == 0u);
	assert(rwpd_format_sink_caps(&ctx.pd, scaps, sizeof(scaps)) > 0);
	assert(strcmp(scaps, "none (sink_pdos=0 pmic_wr=0)") == 0);

	/* 4. Out-of-order PPS RDO arriving BEFORE GET_PDOS + BATTMGR PD_PPS(real_type=8) refines neg_mv/ma! */
	uint8_t msg[9];
	memset(msg, 0, sizeof(msg));
	/* flags: opmode=3(PD), connected=1, pwr_dir=0(sink), partner=1(DFP) => 0x200B */
	msg[2] = 0x0bu; msg[3] = 0x20u;
	/* PPS RDO: pos=6, 18000mV (900 * 20mV), 4500mA (90 * 50mA) */
	uint32_t pps_rdo = (6u << 28) | ((18000u / 20u) << 9) | (4500u / 50u);
	msg[4] = (uint8_t)(pps_rdo & 0xffu);
	msg[5] = (uint8_t)((pps_rdo >> 8) & 0xffu);
	msg[6] = (uint8_t)((pps_rdo >> 16) & 0xffu);
	msg[7] = (uint8_t)((pps_rdo >> 24) & 0xffu);
	rwpd_ingest_ucsi_con_status(&ctx, msg, sizeof(msg));
	/* BATTMGR reports real_type=8 (PD_PPS) -> automatically refines cached RDO to 18000mV/4500mA/81000mW! */
	rwpd_ingest_battmgr(&ctx, 1, 8, 8, 5, 18000, 4500, 21000, 5000, 4500, 335, 2, 1);
	assert(ctx.pd.pps_active == 1u && ctx.pd.rdo.is_pps == 1u);
	assert(ctx.pd.rdo.req_mv == 18000u && ctx.pd.rdo.req_ma == 4500u && ctx.pd.rdo.req_mw == 81000u);
	assert(ctx.pd.pmic_writes == 0u);
	printf("[PASS] Wave-27 USB-PD multi-page 7-PDO, SPR AVS, SinkCap RO telemetry & pre-PDO PPS RDO verified\n");
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "--tsan-only") == 0) {
		test_wave15_50k_4thread_concurrent_sysctl_hotplug_stress();
		test_wave26_tsan_concurrent_esd_role_churn();
		printf("ALL_USB_DRD_XHCI_TSAN_TESTS_PASSED\n");
		return 0;
	}
	test_xhci_full_stack();
	test_hid_and_uac2_parsers();
	test_drd_glink_and_rollback();
	test_usb_host_class_framework();
	test_usb_pd_pps_readonly_telemetry();
	test_drd_wave6_gsnpsid_auto_drp_and_ucsi_pdo();
	test_xhci_wave6_4tb_composite_dac_and_recovery();
	test_fast_charge_thermal_policy_hysteresis();
	test_wave7_usb2_lpm_telemetry_and_c_to_py_contract();
	test_wave10_50k_drd_xhci_thermal_fuzz();
	test_wave11_otg_preflight_xhci_stats_and_pd_caps();
	test_wave12_50k_pd_caps_xhci_preflight_fuzz();
	test_wave14_50k_usb_host_class_strict_fuzz();
	test_wave15_50k_4thread_concurrent_sysctl_hotplug_stress();
	test_wave20_drd_ucsi_cci_error_and_susphy_clear();
	test_wave21_drd_role_auto_ucsi_and_unplug_recovery();
	test_wave22_fast_reboot_quiesce_and_hotplug_ucsi();
	test_wave23_usb_pd_temp_readonly_fusion();
	test_wave26_xhci_zombie_irq_slot_leak_and_esd_hse();
	test_wave26_drd_esd_detach_resume_retry_and_role_churn();
	test_wave26_tsan_concurrent_esd_role_churn();
	test_wave27_usb_pd_pps_spr_avs_and_sinkcap_telemetry();
	printf("ALL_USB_DRD_XHCI_HOST_TESTS_PASSED\n");
	return 0;
}
"""


def test_verify_usb_nfc_live_e2e(c_stdout: str, tmpdir: Path) -> None:
    verify_py = REPO / "scripts/kernel/verify_usb_nfc_live.py"
    # 1. Single-shot offline fixtures (21/21 incl. Wave-17 CDC-NCM en1 + live NX789J v58w6..w8 + Wave-11 pd_caps/xhci + RO guards)
    r_fix = subprocess.run(
        [sys.executable, str(verify_py), "--offline-fixture", "all"],
        capture_output=True, text=True, check=True,
    )
    j_fix = json.loads(r_fix.stdout)
    assert j_fix["schema"] == "nx789j.usbnfc.verify.v1" and j_fix["readonly"] is True
    assert j_fix["verdict"] == "PASS" and j_fix["fixtures_passed"] == j_fix["fixtures_total"] == 34

    # 2. Multi-sample series offline fixtures (8/8 + 17 readonly-guard checks)
    r_sfix = subprocess.run(
        [sys.executable, str(verify_py), "--offline-fixture", "series-all"],
        capture_output=True, text=True, check=True,
    )
    j_sfix = json.loads(r_sfix.stdout)
    assert j_sfix["schema"] == "nx789j.usbnfc.series.v1" and j_sfix["readonly"] is True
    assert j_sfix["verdict"] == "PASS" and j_sfix["fixtures_passed"] == j_sfix["fixtures_total"] == 8

    # 3. Single-shot real C -> Python E2E + tamper check
    m = re.search(r"C_E2E_BUNDLE_BEGIN\n(.*?)C_E2E_BUNDLE_END", c_stdout, flags=re.S)
    assert m is not None, "Missing C_E2E_BUNDLE output from harness"
    bundle = (
        "hw.nx789j_nfc_probe: sda=1 scl=1 ven=0 clkreq=0 irq=0 egpio=0x1f "
        "sn300_ack=0 st21_ack=0 hint=none i2c_wr=0\n"
        + m.group(1)
    )
    r_ok = subprocess.run(
        [sys.executable, str(verify_py), "--stdin"],
        input=bundle, capture_output=True, text=True, check=True,
    )
    j_ok = json.loads(r_ok.stdout)
    assert j_ok["verdict"] == "PASS" and j_ok["readonly"] is True
    assert j_ok["parsed"]["hw.nx789j_usb_drd_stats"]["usb2_lpm"] == 0
    assert j_ok["parsed"]["hw.nx789j_usb_pd_stats"]["pmic_wr"] == 0
    assert j_ok["parsed"]["hw.nx789j_chg_thermal"]["pmic_wr"] == 0

    bad_bundle = bundle.replace("usb2_lpm=0", "usb2_lpm=1")
    r_bad = subprocess.run(
        [sys.executable, str(verify_py), "--stdin"],
        input=bad_bundle, capture_output=True, text=True, check=False,
    )
    assert r_bad.returncode == 1
    j_bad = json.loads(r_bad.stdout)
    assert j_bad["verdict"] == "FAIL" and "DRD_USB2_LPM_ENABLED" in j_bad["failed_codes"]

    # 4. Wave-8: Real 6-step C thermal soak -> --series-file -> --report-html & --report-md + XSS/zero-CDN check
    ms = re.search(r"C_E2E_SERIES_BEGIN\n(.*?)C_E2E_SERIES_END", c_stdout, flags=re.S)
    assert ms is not None, "Missing C_E2E_SERIES output from harness"
    sfile = tmpdir / "c_soak_series.txt"
    html_out = tmpdir / "usbnfc_dashboard.html"
    md_out = tmpdir / "usbnfc_report.md"
    sfile.write_text(ms.group(1), encoding="utf-8")
    r_ser = subprocess.run(
        [sys.executable, str(verify_py), "--series-file", str(sfile),
         "--report-html", str(html_out), "--report-md", str(md_out)],
        capture_output=True, text=True, check=True,
    )
    j_ser = json.loads(r_ser.stdout)
    assert j_ser["schema"] == "nx789j.usbnfc.series.v1" and j_ser["readonly"] is True
    assert j_ser["verdict"] == "PASS" and j_ser["summary"]["samples"] == 6
    assert j_ser["summary"]["thermal_level_max"] == 3 and j_ser["summary"]["com6_com7_intact"] is True
    assert j_ser["summary"]["max_usb2_lpm"] == 0 and j_ser["summary"]["max_pmic_wr"] == 0

    html_raw = html_out.read_bytes()
    md_raw = md_out.read_bytes()
    assert b"\r" not in html_raw and b"\r" not in md_raw
    html_txt = html_raw.decode("utf-8")
    md_txt = md_raw.decode("utf-8")
    assert "<svg " in html_txt and "<polyline " in html_txt and "nx789j.usbnfc.series.v1" in html_txt
    assert "http://" not in html_txt and "https://" not in html_txt
    assert "## Soak Summary" in md_txt and "## Sample Timeline" in md_txt

    # Verify strict html.escape XSS immunity via direct render_report_html check
    r_xss = subprocess.run(
        [sys.executable, "-c",
         f"import sys; sys.path.insert(0, {str(verify_py.parent)!r}); "
         "import verify_usb_nfc_live as v; "
         "h = v.render_report_html({'schema':'s','readonly':True,'verdict':'PASS','source':'<script>alert(1)</script>','checks':[]}); "
         "assert '<script>' not in h and '&lt;script&gt;alert(1)&lt;/script&gt;' in h"],
        check=True,
    )
    assert r_xss.returncode == 0

    # 5. Mock hot.py --com7-series 3 --interval-ms 10 --series-out NDJSON archive & range guard
    mock_hot = tmpdir / "mock_hot.py"
    cmd_log = tmpdir / "mock_hot_cmds.txt"
    ndjson_out = tmpdir / "com7_archive.ndjson"
    mock_hot.write_text(
        "import sys\n"
        "assert len(sys.argv) == 5 and sys.argv[1] == '--port' and sys.argv[3] == 'sysctl', sys.argv\n"
        "key = sys.argv[4]\n"
        "assert '=' not in key and key.startswith('hw.nx789j_'), key\n"
        f"with open({str(cmd_log)!r}, 'a', encoding='utf-8') as f: f.write('sysctl ' + key + '\\n')\n"
        "M = {\n"
        "  'hw.nx789j_nfc_probe': 'sda=0 scl=0 ven=0 clkreq=0 irq=0 egpio=0xf sn300_ack=0 st21_ack=0 hint=none i2c_wr=0',\n"
        "  'hw.nx789j_usb_drd_stats': 'role=device policy=0 cc=2 gpio61=1 scope=1 dev_susp=0 host=0 rptr=0 sw_host=0 sw_dev=0 rollbacks=0 ucsi_ntf=0 alt_ntf=0 svid=0x0 dp_pin=0x0 hpd=0 xhci_noop=0 xhci_ports=0 usb2_lpm=0 err=0',\n"
        "  'hw.nx789j_usb_pd_stats': 'online=1 proto=SDP pps=0 epr=0 live_mv=5000 live_ma=494 live_mw=2470 neg_mv=5000 neg_ma=500 neg_mw=2500 max_mv=5000 max_ma=500 max_w=3 icl_ma=500 pdo_pos=1 src_pdos=1 pps_pdos=0 cc=CC2 temp_dc=400 rdo=0x0 pmic_wr=0',\n"
        "  'hw.nx789j_chg_thermal': 'level=2(warm) batt_c=40.0 health=1 dark=1 chg=1 cap_ma=4000 icl_ma=500 live_ma=494 adsp_throt=1 over_ma=0 trans=2 pmic_wr=0',\n"
        "  'hw.nx789j_nfc_stats': 'chip=none addr=0x0 pwr=0 nci=0 poll=0 ver=0x0 mfr=0x0 max_ctrl=0 irq=0 clkreq=0 feat=0x0 tx=0 rx=0 i2c_err=0 tags=0 err=0',\n"
        "  'hw.nx789j_usb_pd_caps': 'PDO1:FIX 5000mV 500mA',\n"
        "  'hw.nx789j_usb_xhci_stats': 'running=0 halted=1 dma_contig=1 gsnpsid_ok=1 otg_preflight=ready ports=2 active_slots=0 noop=0 msc=0 msc_ro=1 hid=0 uac2=0 usb2_lpm=0 pmic_wr=0 err=0',\n"
        "  'hw.nx789j_usb_ncm_stats': 'if=en1 en=1 link=1 alt=1 speed_mbps=480 ntb_max=16384 filt=0xc txf=134 gen=1 rx_ntb=4 rx_pkt=16 rx_bytes=24000 rx_drop=0 tx_ntb=4 tx_pkt=16 tx_bytes=24000 tx_drop=0 link_ev=1 mac=02:78:9a:00:00:02',\n"
        "  'hw.nx789j_usb_mtp_stats': 'en=1 open=1 active=1 mps=512 gen=1 cancel=0 fifo=134 rx_bytes=4096 tx_bytes=65536 resets=0 drops=0',\n"
        "  'hw.nx789j_usb_stats': 'phase=3 speed_mbps=480 mps=512 trb_max=4096 com6_tx=8192 com6_drop=0 com6_rx=0 com7_rdy=1 open=1 gen=1 rx_bytes=4096 tx_bytes=203426 tx_chunks=50 tx_zlp=0 rx_pend=0 tx_pend=0 tx_spsc=0 tx_free=524288 ep9_act=0 zlp_pend=0 tx_err=0 rx_err=0 rx_ovf=0 irq_armed=1 susp=0 ncm_up=1 mtp_act=1',\n"
        "}\n"
        "print('status=0: ' + M[key] + '\\x00')\n",
        encoding="utf-8",
    )
    r_c7 = subprocess.run(
        [sys.executable, str(verify_py), "--com7", "COM7", "--hot-py", str(mock_hot),
         "--com7-series", "3", "--interval-ms", "10", "--series-out", str(ndjson_out)],
        capture_output=True, text=True, check=True,
    )
    j_c7 = json.loads(r_c7.stdout)
    assert j_c7["schema"] == "nx789j.usbnfc.series.v1" and j_c7["verdict"] == "PASS" and j_c7["summary"]["samples"] == 3
    ran_cmds = cmd_log.read_text(encoding="utf-8").splitlines()
    assert len(ran_cmds) == 30 and all(c.startswith("sysctl hw.nx789j_") and "=" not in c for c in ran_cmds)
    nd_lines = ndjson_out.read_text(encoding="utf-8").splitlines()
    assert len(nd_lines) == 3 and b"\r" not in ndjson_out.read_bytes()
    # Replay archived NDJSON via --series-file
    r_rep = subprocess.run(
        [sys.executable, str(verify_py), "--series-file", str(ndjson_out)],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(r_rep.stdout)["verdict"] == "PASS"
    # Invalid --com7-series range rejected with rc=2
    r_rng = subprocess.run(
        [sys.executable, str(verify_py), "--com7", "COM7", "--com7-series", "1"],
        capture_output=True, text=True, check=False,
    )
    assert r_rng.returncode == 2

    # 6. Wave-9: COM6 boot-log replay audit (--offline-fixture serial-all, --serial-log, --allow-boot-probe, HTML/MD, fleet discovery)
    r_hlp = subprocess.run(
        [sys.executable, str(verify_py), "--help"],
        capture_output=True, text=True, check=True,
    )
    assert "--serial-log" in r_hlp.stdout and "serial-all" in r_hlp.stdout

    r_lfix = subprocess.run(
        [sys.executable, str(verify_py), "--offline-fixture", "serial-all"],
        capture_output=True, text=True, check=True,
    )
    j_lfix = json.loads(r_lfix.stdout)
    assert j_lfix["schema"] == "nx789j.usbnfc.serial.v1" and j_lfix["readonly"] is True
    assert j_lfix["verdict"] == "PASS" and j_lfix["fixtures_passed"] == j_lfix["fixtures_total"] == 10

    com6_clean = tmpdir / "com6_cold_boot.log"
    com6_html = tmpdir / "com6_audit.html"
    com6_md = tmpdir / "com6_audit.md"
    com6_clean.write_text(
        "[0.100] QcomUsbDebug: DWC3 active (SMMU SID 0x40 bypass, COM6/COM7 online)\n"
        "[0.415] \x1b[32mredwood-usb: /dev/redwood-usb ready (high-speed Port 1 data pipe)\x1b[0m\n"
        "[0.422] redwood-usb-drd: /dev/redwood-usb-drd ready (default DEVICE, COM6/COM7 preserved)\n"
        "[0.438] redwood-nfc: /dev/redwood-nfc ready (standby, SN300 0x28 / ST21NFC 0x08 auto-probe)\n"
        "[2.010] redwood-xhci: registered read-only USB Mass Storage block device /dev/rusb0\n",
        encoding="utf-8",
    )
    r_serlog = subprocess.run(
        [sys.executable, str(verify_py), "--serial-log", str(com6_clean),
         "--report-html", str(com6_html), "--report-md", str(com6_md)],
        capture_output=True, text=True, check=True,
    )
    j_serlog = json.loads(r_serlog.stdout)
    assert j_serlog["schema"] == "nx789j.usbnfc.serial.v1" and j_serlog["readonly"] is True
    assert j_serlog["verdict"] == "PASS" and j_serlog["checks_failed"] == 0
    assert j_serlog["summary"]["milestones_present"] == 3 and j_serlog["summary"]["com6_com7_preserved"] is True
    assert j_serlog["summary"]["nfc_standby_clean"] is True and j_serlog["summary"]["fault_count"] == 0
    ch_raw, cm_raw = com6_html.read_bytes(), com6_md.read_bytes()
    assert b"\r" not in ch_raw and b"\r" not in cm_raw
    ch_txt, cm_txt = ch_raw.decode("utf-8"), cm_raw.decode("utf-8")
    assert "nx789j.usbnfc.serial.v1" in ch_txt and "PRESERVED" in ch_txt
    assert "http://" not in ch_txt and "https://" not in ch_txt
    assert "## COM6 Boot-Log Audit Summary" in cm_txt

    # Faulty COM6 log with boot probe -> FAIL unless --allow-boot-probe is explicitly passed
    com6_probe = tmpdir / "com6_boot_probe.log"
    com6_probe.write_text(
        com6_clean.read_text(encoding="utf-8")
        + "[0.440] redwood-nfc: boot probe rc=-19 chip=none addr=0x0 ver=0x0 mfr=0x0\n",
        encoding="utf-8",
    )
    r_pfail = subprocess.run(
        [sys.executable, str(verify_py), "--serial-log", str(com6_probe)],
        capture_output=True, text=True, check=False,
    )
    assert r_pfail.returncode == 1
    j_pfail = json.loads(r_pfail.stdout)
    assert j_pfail["verdict"] == "FAIL" and "SERIAL_NFC_STANDBY_CLEAN" in j_pfail["failed_codes"]
    assert "SERIAL_NFC_STANDBY_CLEAN" in j_pfail["failures"]
    r_pok = subprocess.run(
        [sys.executable, str(verify_py), "--serial-log", str(com6_probe), "--allow-boot-probe"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(r_pok.stdout)["verdict"] == "PASS"

    # Faulty COM6 log with forbidden PMIC 0x1ee + USB2 LPM -> FAIL with both redline codes
    com6_redline = tmpdir / "com6_redline.log"
    com6_redline.write_text(
        com6_clean.read_text(encoding="utf-8")
        + "[1.111] dwc3: usb2_lpm=1 ENBLSLPM enabled\n"
        + "[1.222] spmi write ppid=0x1ee reg=0x46 val=0x01\n",
        encoding="utf-8",
    )
    r_rf = subprocess.run(
        [sys.executable, str(verify_py), "--serial-log", str(com6_redline)],
        capture_output=True, text=True, check=False,
    )
    assert r_rf.returncode == 1
    j_rf = json.loads(r_rf.stdout)
    assert "SERIAL_ZERO_USB2_LPM" in j_rf["failed_codes"] and "SERIAL_ZERO_FORBIDDEN_PMIC" in j_rf["failed_codes"]

    # 7. Wave-10/11: Cross-wave readonly --compare BASE CUR & --offline-fixture diff-all (6/6)
    r_dfix = subprocess.run(
        [sys.executable, str(verify_py), "--offline-fixture", "diff-all"],
        capture_output=True, text=True, check=True,
    )
    j_dfix = json.loads(r_dfix.stdout)
    assert j_dfix["schema"] == "nx789j.usbnfc.diff.v1" and j_dfix["readonly"] is True
    assert j_dfix["verdict"] == "PASS" and j_dfix["fixtures_passed"] == j_dfix["fixtures_total"] == 6

    # 7.1 Wave-11: Verbatim C -> Python E2E for hw.nx789j_usb_pd_caps (140W EPR/PPS) & hw.nx789j_usb_xhci_stats
    m11 = re.search(r"C_E2E_WAVE11_BEGIN\n(.*?)C_E2E_WAVE11_END", c_stdout, flags=re.S)
    assert m11 is not None, "Missing C_E2E_WAVE11 output from harness"
    r_w11 = subprocess.run(
        [sys.executable, str(verify_py), "--stdin"],
        input=m11.group(1), capture_output=True, text=True, check=True,
    )
    j_w11 = json.loads(r_w11.stdout)
    assert j_w11["verdict"] == "PASS" and j_w11["readonly"] is True
    assert j_w11["parsed"]["hw.nx789j_usb_pd_caps"]["pdo_count"] == 5
    assert j_w11["parsed"]["hw.nx789j_usb_pd_caps"]["pps_count"] == 2
    assert j_w11["parsed"]["hw.nx789j_usb_pd_caps"]["epr_avs_count"] == 1
    assert j_w11["parsed"]["hw.nx789j_usb_pd_caps"]["max_w"] == 140
    assert j_w11["parsed"]["hw.nx789j_usb_xhci_stats"]["otg_preflight"] == "ready"
    assert j_w11["parsed"]["hw.nx789j_usb_xhci_stats"]["dma_contig"] == 1

    # Power-tier drop (140W EPR/PPS -> 27W FIX) caught with rc=2 by --compare
    w11_base_p = tmpdir / "w11_pd_base.json"
    w11_drop_p = tmpdir / "w11_pd_drop.json"
    w11_base_p.write_text(json.dumps(j_w11, indent=2), encoding="utf-8")
    j_w11_drop = json.loads(json.dumps(j_w11))
    j_w11_drop["parsed"]["hw.nx789j_usb_pd_caps"]["max_w"] = 27
    j_w11_drop["parsed"]["hw.nx789j_usb_pd_caps"]["pps_count"] = 0
    j_w11_drop["parsed"]["hw.nx789j_usb_pd_caps"]["epr_avs_count"] = 0
    w11_drop_p.write_text(json.dumps(j_w11_drop, indent=2), encoding="utf-8")
    r_pw = subprocess.run(
        [sys.executable, str(verify_py), "--compare", str(w11_base_p), str(w11_drop_p)],
        capture_output=True, text=True, check=False,
    )
    assert r_pw.returncode == 2
    j_pw = json.loads(r_pw.stdout)
    for code in ("PD_POWER_TIER_REGRESSION", "PD_PPS_CAPS_LOST", "PD_EPR_AVS_LOST"):
        assert code in j_pw["failed_codes"], f"Missing {code} in {j_pw['failed_codes']}"

    base_j = tmpdir / "base_series.json"
    cur_same_j = tmpdir / "cur_same_series.json"
    cur_imp_j = tmpdir / "cur_imp_series.json"
    cur_reg_j = tmpdir / "cur_reg_series.json"
    diff_html = tmpdir / "diff_report.html"
    diff_md = tmpdir / "diff_report.md"
    base_j.write_text(json.dumps(j_ser, indent=2), encoding="utf-8")
    cur_same_j.write_text(json.dumps(j_ser, indent=2), encoding="utf-8")

    # 7a. Unchanged -> rc=0, status=UNCHANGED
    r_cmp0 = subprocess.run(
        [sys.executable, str(verify_py), "--compare", str(base_j), str(cur_same_j)],
        capture_output=True, text=True, check=True,
    )
    j_cmp0 = json.loads(r_cmp0.stdout)
    assert j_cmp0["schema"] == "nx789j.usbnfc.diff.v1" and j_cmp0["readonly"] is True
    assert j_cmp0["status"] == "UNCHANGED" and j_cmp0["verdict"] == "PASS" and j_cmp0["regression_count"] == 0

    # 7b. Improved thermal headroom (max level 3->2, min cap 2000->4000) -> rc=0, status=IMPROVED
    j_imp = json.loads(json.dumps(j_ser))
    j_imp["summary"]["thermal_level_max"] = 2
    j_imp["summary"]["cap_ma_min"] = 4000
    cur_imp_j.write_text(json.dumps(j_imp, indent=2), encoding="utf-8")
    r_cmp_imp = subprocess.run(
        [sys.executable, str(verify_py), "--compare", str(base_j), str(cur_imp_j)],
        capture_output=True, text=True, check=True,
    )
    j_cmp_imp = json.loads(r_cmp_imp.stdout)
    assert j_cmp_imp["status"] == "IMPROVED" and j_cmp_imp["verdict"] == "PASS" and j_cmp_imp["improvement_count"] >= 2

    # 7c. Regressed (usb2_lpm=1, pmic_wr=1, com6 drop, thermal L4, +4C rise) -> rc=2, status=REGRESSED + HTML/MD
    j_reg = json.loads(json.dumps(j_ser))
    j_reg["verdict"] = "FAIL"
    j_reg["failed_codes"] = ["SERIES_SUSTAINED_USB2_LPM_ZERO"]
    j_reg["summary"]["max_usb2_lpm"] = 1
    j_reg["summary"]["max_pmic_wr"] = 1
    j_reg["summary"]["com6_com7_intact"] = False
    j_reg["summary"]["thermal_level_max"] = 4
    j_reg["summary"]["cap_ma_min"] = 1000
    j_reg["summary"]["batt_c_max"] = float(j_ser["summary"]["batt_c_max"]) + 4.5
    cur_reg_j.write_text(json.dumps(j_reg, indent=2), encoding="utf-8")
    r_cmp_reg = subprocess.run(
        [sys.executable, str(verify_py), "--compare", str(base_j), str(cur_reg_j),
         "--report-html", str(diff_html), "--report-md", str(diff_md)],
        capture_output=True, text=True, check=False,
    )
    assert r_cmp_reg.returncode == 2
    j_cmp_reg = json.loads(r_cmp_reg.stdout)
    assert j_cmp_reg["status"] == "REGRESSED" and j_cmp_reg["verdict"] == "FAIL"
    for req_code in ("VERDICT_REGRESSION", "USB2_LPM_REGRESSION", "PMIC_WRITE_REGRESSION",
                     "COM6_COM7_DROP_REGRESSION", "THERMAL_TIER_REGRESSION",
                     "THERMAL_CAP_REGRESSION", "BATT_TEMP_RISE_REGRESSION"):
        assert req_code in j_cmp_reg["failed_codes"], f"Missing diff regression {req_code}: {j_cmp_reg['failed_codes']}"
    dh_raw, dm_raw = diff_html.read_bytes(), diff_md.read_bytes()
    assert b"\r" not in dh_raw and b"\r" not in dm_raw
    dh_txt, dm_txt = dh_raw.decode("utf-8"), dm_raw.decode("utf-8")
    assert "nx789j.usbnfc.diff.v1" in dh_txt and "Cross-Wave Metric Comparison" in dh_txt and "USB2_LPM_REGRESSION" in dh_txt
    assert "http://" not in dh_txt and "https://" not in dh_txt
    assert "## Cross-Wave Regression Diff Summary" in dm_txt and "## Regressions" in dm_txt

    # 8. Wave-12: C->Py all-PDO variant parsing, --com7-retries (transient vs fatal), & 7-point --export-bundle/--verify-bundle tamper tests
    m12 = re.search(r"C_E2E_WAVE12_CAPS_BEGIN\n(.*?)C_E2E_WAVE12_CAPS_END", c_stdout, flags=re.S)
    assert m12 is not None, "Missing C_E2E_WAVE12_CAPS output from harness"
    caps_map = {}
    for ln in m12.group(1).splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            caps_map[k.strip()] = v.strip()
    assert set(caps_map.keys()) == {"CAPS_NONE", "CAPS_FVB", "CAPS_PPS", "CAPS_EPR"}
    r_cparse = subprocess.run(
        [sys.executable, "-c",
         f"import sys, json; sys.path.insert(0, {str(verify_py.parent)!r}); "
         f"import verify_usb_nfc_live as v; m = {caps_map!r}; "
         "a = v.parse_usb_pd_caps(m['CAPS_NONE']); assert a['pdo_count'] == 0 and a['pmic_wr'] == 0; "
         "b = v.parse_usb_pd_caps(m['CAPS_FVB']); assert b['pdo_count'] == 3 and b['max_mv'] == 12000 and b['max_w'] == 45; "
         "c = v.parse_usb_pd_caps(m['CAPS_PPS']); assert c['pdo_count'] == 2 and c['pps_count'] == 1 and c['max_mv'] == 11000; "
         "d = v.parse_usb_pd_caps(m['CAPS_EPR']); assert d['pdo_count'] == 2 and d['epr_avs_count'] == 1 and d['max_w'] == 140"],
        check=True,
    )
    assert r_cparse.returncode == 0

    # 8a. --com7-retries transient busy recovery (recovers on retry 1, com7_retries_used == 1)
    flaky_hot = tmpdir / "flaky_hot.py"
    flaky_state = tmpdir / "flaky_state.txt"
    flaky_hot.write_text(
        "import sys, pathlib\n"
        f"sf = pathlib.Path({str(flaky_state)!r})\n"
        "n = int(sf.read_text()) if sf.is_file() else 0\n"
        "sf.write_text(str(n + 1))\n"
        "key = sys.argv[4]\n"
        "if n == 0 and key == 'hw.nx789j_nfc_probe':\n"
        "    sys.stderr.write('SerialException: could not open port COM7: Access is denied (busy)\\n')\n"
        "    raise SystemExit(1)\n"
        "M = {\n"
        "  'hw.nx789j_nfc_probe': 'sda=0 scl=0 ven=0 clkreq=0 irq=0 egpio=0xf sn300_ack=0 st21_ack=0 hint=none i2c_wr=0',\n"
        "  'hw.nx789j_usb_drd_stats': 'role=device policy=0 cc=2 gpio61=1 scope=1 dev_susp=0 host=0 rptr=0 sw_host=0 sw_dev=0 rollbacks=0 ucsi_ntf=0 alt_ntf=0 svid=0x0 dp_pin=0x0 hpd=0 xhci_noop=0 xhci_ports=0 usb2_lpm=0 err=0',\n"
        "  'hw.nx789j_usb_pd_stats': 'online=1 proto=SDP pps=0 epr=0 live_mv=5000 live_ma=494 live_mw=2470 neg_mv=5000 neg_ma=500 neg_mw=2500 max_mv=5000 max_ma=500 max_w=3 icl_ma=500 pdo_pos=1 src_pdos=1 pps_pdos=0 cc=CC2 temp_dc=365 rdo=0x0 pmic_wr=0',\n"
        "  'hw.nx789j_chg_thermal': 'level=1(mild) batt_c=36.5 health=1 dark=0 chg=1 cap_ma=6000 icl_ma=500 live_ma=494 adsp_throt=1 over_ma=0 trans=1 pmic_wr=0',\n"
        "  'hw.nx789j_nfc_stats': 'chip=none addr=0x0 pwr=0 nci=0 poll=0 ver=0x0 mfr=0x0 max_ctrl=0 irq=0 clkreq=0 feat=0x0 tx=0 rx=0 i2c_err=0 tags=0 err=0',\n"
        "  'hw.nx789j_usb_pd_caps': 'PDO1:FIX 5000mV 500mA',\n"
        "  'hw.nx789j_usb_xhci_stats': 'running=0 halted=1 dma_contig=1 gsnpsid_ok=1 otg_preflight=ready ports=0 active_slots=0 noop=0 msc=0 msc_ro=1 hid=0 uac2=0 usb2_lpm=0 pmic_wr=0 err=0',\n"
        "  'hw.nx789j_usb_ncm_stats': 'if=en1 en=1 link=0 alt=0 speed_mbps=0 ntb_max=16384 filt=0x0 txf=134 gen=0 rx_ntb=0 rx_pkt=0 rx_bytes=0 rx_drop=0 tx_ntb=0 tx_pkt=0 tx_bytes=0 tx_drop=0 link_ev=0 mac=02:78:9a:00:00:02',\n"
        "  'hw.nx789j_usb_mtp_stats': 'en=1 open=1 active=0 mps=512 gen=0 cancel=0 fifo=134 rx_bytes=0 tx_bytes=0 resets=0 drops=0',\n"
        "  'hw.nx789j_usb_stats': 'phase=3 speed_mbps=480 mps=512 trb_max=4096 com6_tx=4096 com6_drop=0 com6_rx=0 com7_rdy=1 open=1 gen=1 rx_bytes=0 tx_bytes=0 tx_chunks=0 tx_zlp=0 rx_pend=0 tx_pend=0 tx_spsc=0 tx_free=524288 ep9_act=0 zlp_pend=0 tx_err=0 rx_err=0 rx_ovf=0 irq_armed=1 susp=0 ncm_up=0 mtp_act=0',\n"
        "}\n"
        "print('status=0: ' + M[key] + '\\x00')\n",
        encoding="utf-8",
    )
    r_ret = subprocess.run(
        [sys.executable, str(verify_py), "--com7", "COM7", "--hot-py", str(flaky_hot),
         "--com7-retries", "2", "--com7-retry-delay-ms", "10"],
        capture_output=True, text=True, check=True,
    )
    j_ret = json.loads(r_ret.stdout)
    assert j_ret["verdict"] == "PASS" and j_ret["readonly"] is True and j_ret["com7_retries_used"] == 1

    # 8b. Non-transient error MUST NOT retry (attempts == 1, structured JSON COM7_QUERY_ERROR, zero traceback)
    fatal_hot = tmpdir / "fatal_hot.py"
    fatal_cnt = tmpdir / "fatal_cnt.txt"
    fatal_hot.write_text(
        "import sys, pathlib\n"
        f"sf = pathlib.Path({str(fatal_cnt)!r})\n"
        "n = int(sf.read_text()) if sf.is_file() else 0\n"
        "sf.write_text(str(n + 1))\n"
        "sys.stderr.write('unknown sysctl key fatal fault\\n')\n"
        "raise SystemExit(1)\n",
        encoding="utf-8",
    )
    r_fat = subprocess.run(
        [sys.executable, str(verify_py), "--com7", "COM7", "--hot-py", str(fatal_hot),
         "--com7-retries", "2", "--com7-retry-delay-ms", "10"],
        capture_output=True, text=True, check=False,
    )
    assert r_fat.returncode == 1 and "Traceback" not in r_fat.stderr
    j_fat = json.loads(r_fat.stdout)
    assert j_fat["verdict"] == "FAIL" and j_fat["readonly"] is True
    assert j_fat["com7_retries_used"] == 0 and "COM7_QUERY_ERROR" in j_fat["failed_codes"]
    assert int(fatal_cnt.read_text()) == 1

    # Out-of-range --com7-retries 4 rejected with rc=2
    r_badret = subprocess.run(
        [sys.executable, str(verify_py), "--offline-fixture", "all", "--com7-retries", "4"],
        capture_output=True, text=True, check=False,
    )
    assert r_badret.returncode == 2

    # 8c. Signed tamper-evident --export-bundle & 7-point --verify-bundle (+ all 7 tamper checks)
    bdir = tmpdir / "w12_bundle"
    r_exp = subprocess.run(
        [sys.executable, str(verify_py), "--offline-fixture", "live-nx789j-v58w7-6sysctl",
         "--wave-name", "v58-wave12", "--export-bundle", str(bdir)],
        capture_output=True, text=True, check=True,
    )
    j_exp = json.loads(r_exp.stdout)
    assert j_exp["verdict"] == "PASS" and j_exp["bundle_export"]["self_verify_verdict"] == "PASS"
    assert j_exp["bundle_export"]["self_verify_checks"] == "7/7" and j_exp["bundle_export"]["artifact_count"] == 4

    b_html = tmpdir / "bundle_verify.html"
    b_md = tmpdir / "bundle_verify.md"
    r_vok = subprocess.run(
        [sys.executable, str(verify_py), "--verify-bundle", str(bdir), "--require-pass",
         "--report-html", str(b_html), "--report-md", str(b_md)],
        capture_output=True, text=True, check=True,
    )
    j_vok = json.loads(r_vok.stdout)
    assert j_vok["schema"] == "nx789j.usbnfc.bundle_verify.v1" and j_vok["readonly"] is True
    assert j_vok["verdict"] == "PASS" and j_vok["checks_passed"] == 7 and j_vok["checks_failed"] == 0
    assert b"\r" not in b_html.read_bytes() and b"\r" not in b_md.read_bytes()
    assert "http://" not in b_html.read_text(encoding="utf-8") and "https://" not in b_html.read_text(encoding="utf-8")

    def _clone_and_resign(dst: Path, mutate_fn) -> None:
        import hashlib, shutil
        shutil.copytree(bdir, dst)
        resign = mutate_fn(dst)
        if resign:
            man_p = dst / "bundle_manifest.json"
            man = json.loads(man_p.read_text(encoding="utf-8"))
            arts = []
            for a in man["artifacts"]:
                raw = (dst / a["path"]).read_bytes()
                arts.append({"path": a["path"], "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
            man["artifacts"] = arts
            mb = (json.dumps(man, indent=2) + "\n").encode("utf-8")
            man_p.write_bytes(mb)
            entries = sorted([(a["path"], a["sha256"]) for a in arts] + [("bundle_manifest.json", hashlib.sha256(mb).hexdigest())])
            (dst / "SHA256SUMS.txt").write_bytes("".join(f"{h}  {p}\n" for p, h in entries).encode("utf-8"))

    tamper_cases = [
        ("t1_hash", lambda d: ((d / "usbnfc_report.md").write_bytes((d / "usbnfc_report.md").read_bytes() + b"x"), False)[1],
         "sha256sums_and_manifest_verified", False),
        ("t2_rogue", lambda d: ((d / "rogue.txt").write_bytes(b"stray\n"), False)[1],
         "no_untracked_files_in_bundle", False),
        ("t3_crlf", lambda d: ((d / "usbnfc_report.md").write_bytes((d / "usbnfc_report.md").read_bytes().replace(b"\n", b"\r\n")), True)[1],
         "pure_lf_all_text_artifacts", False),
        ("t4_url", lambda d: ((d / "usbnfc_report.html").write_bytes((d / "usbnfc_report.html").read_bytes().replace(b"</body>", b"<!-- https://cdn.example --></body>")), True)[1],
         "html_zero_external_urls_and_scripts", False),
        ("t5_xss", lambda d: ((d / "usbnfc_report.html").write_bytes((d / "usbnfc_report.html").read_bytes().replace(b"</body>", b"<script>x()</script></body>")), True)[1],
         "html_zero_external_urls_and_scripts", False),
        ("t6_ro", lambda d: ((d / "usbnfc_verdict.json").write_bytes((d / "usbnfc_verdict.json").read_bytes().replace(b'"readonly": true', b'"readonly": false')), True)[1],
         "json_contracts_parseable_and_readonly", False),
        ("t7_pass", lambda d: ((d / "bundle_manifest.json").write_bytes((d / "bundle_manifest.json").read_bytes().replace(b'"overall_pass": true', b'"overall_pass": false')), True)[1],
         "manifest_safety_and_verdict_gate", True),
    ]
    for tname, mfn, exp_chk, req_p in tamper_cases:
        tdst = tmpdir / f"bundle_{tname}"
        _clone_and_resign(tdst, mfn)
        cmd = [sys.executable, str(verify_py), "--verify-bundle", str(tdst)] + (["--require-pass"] if req_p else [])
        r_t = subprocess.run(cmd, capture_output=True, text=True, check=False)
        assert r_t.returncode == 1, f"Tamper {tname} was not rejected!"
        j_t = json.loads(r_t.stdout)
        assert j_t["verdict"] == "FAIL" and exp_chk in j_t["failed_codes"], f"Tamper {tname}: {j_t['failed_codes']}"

    # 8d. Wave-13/14/15: Offline signed bundle (14/14) & multi-wave evolution trend (7/7 + CLI --trend/--trend-dir/--csv-out + rc=2 + bundle)
    r_bfix = subprocess.run(
        [sys.executable, str(verify_py), "--offline-fixture", "bundle-all"],
        capture_output=True, text=True, check=True,
    )
    j_bfix = json.loads(r_bfix.stdout)
    assert j_bfix["schema"] == "nx789j.usbnfc.bundle_verify.v1" and j_bfix["readonly"] is True
    assert j_bfix["verdict"] == "PASS" and j_bfix["fixtures_passed"] == j_bfix["fixtures_total"] == 14

    r_tfix = subprocess.run(
        [sys.executable, str(verify_py), "--offline-fixture", "trend-all"],
        capture_output=True, text=True, check=True,
    )
    j_tfix = json.loads(r_tfix.stdout)
    assert j_tfix["schema"] == "nx789j.usbnfc.trend.v1" and j_tfix["readonly"] is True
    assert j_tfix["verdict"] == "PASS" and j_tfix["fixtures_passed"] == j_tfix["fixtures_total"] == 8

    # CLI --trend across 3 waves (v58-w6 -> v58-w7 -> v58-w8) + zero-CDN HTML/MD + pure-LF CSV + 7/7 signed bundle (5 artifacts incl. usbnfc_trend.csv)
    tw6 = tmpdir / "v58_wave6.json"
    tw7 = tmpdir / "v58_wave7.json"
    tw8 = tmpdir / "v58_wave8.json"
    for fx, dst in (("live-nx789j-v58w6-boot", tw6), ("live-nx789j-v58w7-6sysctl", tw7), ("live-nx789j-v58w8-otg-ready", tw8)):
        rx = subprocess.run([sys.executable, str(verify_py), "--offline-fixture", fx], capture_output=True, text=True, check=True)
        dst.write_text(rx.stdout, encoding="utf-8")
    tr_html, tr_md, tr_csv, tr_bdir = tmpdir / "trend.html", tmpdir / "trend.md", tmpdir / "trend.csv", tmpdir / "trend_bundle"
    r_tr = subprocess.run(
        [sys.executable, str(verify_py), "--trend", str(tw6), str(tw7), str(tw8),
         "--csv-out", str(tr_csv), "--report-html", str(tr_html), "--report-md", str(tr_md),
         "--wave-name", "v58-wave15", "--export-bundle", str(tr_bdir)],
        capture_output=True, text=True, check=True,
    )
    j_tr = json.loads(r_tr.stdout)
    assert j_tr["schema"] == "nx789j.usbnfc.trend.v1" and j_tr["verdict"] == "PASS" and j_tr["status"] == "IMPROVED"
    assert j_tr["waves_total"] == 3 and j_tr["bundle_export"]["self_verify_checks"] == "7/7"
    assert j_tr["bundle_export"]["artifact_count"] == 5 and (tr_bdir / "usbnfc_trend.csv").is_file()
    assert b"\r" not in tr_html.read_bytes() and b"\r" not in tr_md.read_bytes() and b"\r" not in tr_csv.read_bytes()
    tr_htxt = tr_html.read_text(encoding="utf-8")
    assert "<svg " in tr_htxt and "Multi-Wave Evolution Chart" in tr_htxt and "http://" not in tr_htxt and "https://" not in tr_htxt
    r_tr_v = subprocess.run(
        [sys.executable, str(verify_py), "--verify-bundle", str(tr_bdir), "--require-pass"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(r_tr_v.stdout)["checks_passed"] == 7

    # 8e. Wave-15: --trend-dir natural wave-order discovery (flat + subdir bundles) + --csv-out RFC-4180 + tamper check + rc=2 regression
    import csv as _csv, io as _io, shutil as _shutil
    tdir = tmpdir / "trend_dir_flat"
    tdir.mkdir()
    _shutil.copyfile(tw8, tdir / "v58_wave10.json")
    _shutil.copyfile(tw6, tdir / "v58_wave6.json")
    _shutil.copyfile(tw7, tdir / "v58_wave7.json")
    _shutil.copyfile(tw8, tdir / "v58_wave8.json")
    (tdir / "bundle_manifest.json").write_bytes(b'{"schema":"nx789j.usbnfc.bundle.v1","readonly":true}\n')
    (tdir / "corrupt.json").write_bytes(b'{bad json\n')
    (tdir / "not_ro.json").write_bytes(b'{"schema":"nx789j.usbnfc.verify.v1","readonly":false}\n')
    td_csv = tmpdir / "trend_dir.csv"
    td_bdir = tmpdir / "trend_dir_bundle"
    r_tdir = subprocess.run(
        [sys.executable, str(verify_py), "--trend-dir", str(tdir), "--csv-out", str(td_csv),
         "--wave-name", "v58-w15-dir", "--export-bundle", str(td_bdir)],
        capture_output=True, text=True, check=True,
    )
    j_tdir = json.loads(r_tdir.stdout)
    assert j_tdir["schema"] == "nx789j.usbnfc.trend.v1" and j_tdir["verdict"] == "PASS" and j_tdir["status"] == "IMPROVED"
    assert [r["wave"] for r in j_tdir["rows"]] == ["v58_wave6", "v58_wave7", "v58_wave8", "v58_wave10"]
    assert j_tdir["bundle_export"]["artifact_count"] == 5 and (td_bdir / "usbnfc_trend.csv").is_file()
    td_csv_raw = td_csv.read_bytes()
    assert b"\r" not in td_csv_raw
    td_csv_rows = list(_csv.DictReader(_io.StringIO(td_csv_raw.decode("utf-8"))))
    assert len(td_csv_rows) == 4 and [r["wave"] for r in td_csv_rows] == ["v58_wave6", "v58_wave7", "v58_wave8", "v58_wave10"]
    assert td_csv_rows[-1]["xhci_otg_preflight"] == "ready" and td_csv_rows[-1]["pmic_wr"] == "0"
    assert (td_bdir / "usbnfc_trend.csv").read_bytes() == td_csv_raw

    # Tampering signed usbnfc_trend.csv MUST fail --verify-bundle!
    td_tamper = tmpdir / "trend_dir_bundle_tamper"
    _shutil.copytree(td_bdir, td_tamper)
    (td_tamper / "usbnfc_trend.csv").write_bytes((td_tamper / "usbnfc_trend.csv").read_bytes() + b"fake,row\n")
    r_tdt = subprocess.run(
        [sys.executable, str(verify_py), "--verify-bundle", str(td_tamper), "--require-pass"],
        capture_output=True, text=True, check=False,
    )
    assert r_tdt.returncode == 1
    assert "sha256sums_and_manifest_verified" in json.loads(r_tdt.stdout)["failed_codes"]

    # Subdir bundle auto-discovery (<dir>/<wave>/usbnfc_verdict.json)
    tdir_sub = tmpdir / "trend_dir_bundles"
    for wname, src in (("v58_w6", tw6), ("v58_w7", tw7), ("v58_w10", tw8)):
        sub = tdir_sub / wname
        sub.mkdir(parents=True)
        _shutil.copyfile(src, sub / "usbnfc_verdict.json")
    r_tsub = subprocess.run(
        [sys.executable, str(verify_py), "--trend-dir", str(tdir_sub)],
        capture_output=True, text=True, check=True,
    )
    j_tsub = json.loads(r_tsub.stdout)
    assert j_tsub["verdict"] == "PASS" and [r["wave"] for r in j_tsub["rows"]] == ["v58_w6", "v58_w7", "v58_w10"]

    # Regressed --trend-dir (wave11 drops back to w7 power tier) MUST exit rc=2
    _shutil.copyfile(tw7, tdir / "v58_wave11.json")
    r_tdir_reg = subprocess.run(
        [sys.executable, str(verify_py), "--trend-dir", str(tdir)],
        capture_output=True, text=True, check=False,
    )
    assert r_tdir_reg.returncode == 2
    j_tdir_reg = json.loads(r_tdir_reg.stdout)
    assert j_tdir_reg["status"] == "REGRESSED" and "PD_POWER_TIER_REGRESSION" in j_tdir_reg["failed_codes"]

    # 8f. Wave-16: --trend-dir dual-source dedup (prefer signed bundle over flat JSON) & reject tampered signed bundle
    tdir_dedup = tmpdir / "trend_dir_dedup"
    tdir_dedup.mkdir()
    _shutil.copyfile(tw6, tdir_dedup / "v58_wave6.json")
    _shutil.copyfile(tw7, tdir_dedup / "v58_wave7.json")
    # Stale flat copy for wave 8 (w7 payload) alongside intact signed bundle v58-wave8 (w8 OTG-ready payload)
    _shutil.copyfile(tw7, tdir_dedup / "v58_wave8.json")
    subprocess.run(
        [sys.executable, str(verify_py), "--offline-fixture", "live-nx789j-v58w8-otg-ready",
         "--wave-name", "v58-wave8", "--export-bundle", str(tdir_dedup / "v58-wave8")],
        capture_output=True, text=True, check=True,
    )
    # Tampered signed bundle v58-wave9 -> MUST be fail-closed rejected
    subprocess.run(
        [sys.executable, str(verify_py), "--offline-fixture", "live-nx789j-v58w8-otg-ready",
         "--wave-name", "v58-wave9", "--export-bundle", str(tdir_dedup / "v58-wave9")],
        capture_output=True, text=True, check=True,
    )
    (tdir_dedup / "v58-wave9" / "usbnfc_verdict.json").write_bytes(
        (tdir_dedup / "v58-wave9" / "usbnfc_verdict.json").read_bytes() + b"\n"
    )
    r_tded = subprocess.run(
        [sys.executable, str(verify_py), "--trend-dir", str(tdir_dedup)],
        capture_output=True, text=True, check=True,
    )
    j_tded = json.loads(r_tded.stdout)
    assert j_tded["verdict"] == "PASS" and j_tded["status"] == "IMPROVED" and j_tded["waves_total"] == 3
    assert [r["wave"] for r in j_tded["rows"]] == ["v58_wave6", "v58_wave7", "v58-wave8"]
    assert j_tded["rows"][-1]["xhci_otg_preflight"] == "ready"

    # Regressed --trend (w8 -> w7 power drop) MUST exit rc=2
    r_tr_reg = subprocess.run(
        [sys.executable, str(verify_py), "--trend", str(tw7), str(tw8), str(tw7)],
        capture_output=True, text=True, check=False,
    )
    assert r_tr_reg.returncode == 2
    j_tr_reg = json.loads(r_tr_reg.stdout)
    assert j_tr_reg["status"] == "REGRESSED" and "PD_POWER_TIER_REGRESSION" in j_tr_reg["failed_codes"]

    print(
        f"[PASS] verify_usb_nfc_live.py Wave-16 E2E: 19/19 single ({j_fix['assertions_total']}) + "
        f"8/8 series ({j_sfix['assertions_total']}) + 10/10 serial ({j_lfix['assertions_total']}) + "
        f"6/6 diff ({j_dfix['assertions_total']}) + 14/14 bundle ({j_bfix['assertions_total']}) + "
        f"8/8 trend ({j_tfix['assertions_total']}) + --trend-dir dual-source dedup & 7/7 bundle PASS"
    )


def _find_compiler(names: tuple[str, ...]) -> str | None:
    for cand in names:
        if cand.startswith("/"):
            if Path(cand).is_file():
                return cand
            continue
        r = subprocess.run(["which", cand], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    return None


def _run_c_binary(exe: Path, args: list[str], env: dict[str, str], *, allow_setarch_fallback: bool = False) -> tuple[str, str]:
    cmd = [str(exe), *args]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False, timeout=120)
    mode = "direct"
    if (
        allow_setarch_fallback
        and res.returncode != 0
        and (
            "unexpected memory mapping" in (res.stderr or "")
            or (res.returncode == -11 and not (res.stdout or "").strip())
        )
    ):
        import platform as _plat, shutil as _shutil
        sa = _shutil.which("setarch")
        if sa:
            res = subprocess.run([sa, _plat.machine(), "-R", *cmd], env=env, capture_output=True, text=True, check=False, timeout=120)
            mode = "setarch-R"
    if res.returncode != 0:
        sys.stdout.write(res.stdout)
        sys.stderr.write(res.stderr)
        raise subprocess.CalledProcessError(res.returncode, res.args, res.stdout, res.stderr)
    return res.stdout, mode


def main() -> int:
    test_static_redlines()
    cc = pick_host_cc()
    clang_cc = _find_compiler(("/usr/bin/clang-18", "/usr/bin/clang", "clang-18", "clang"))
    gcc_cc = _find_compiler(("/usr/bin/gcc", "gcc"))
    with tempfile.TemporaryDirectory(prefix="nx789j_usb_drd_") as td:
        tmp = Path(td)
        harness = tmp / "harness.c"
        harness.write_text(HARNESS_C, encoding="utf-8")
        common_inc = ["-I", str(XHCI_H.parent), "-I", str(USB_HC_H.parent)]
        srcs = [str(XHCI_C), str(DRD_C), str(USB_HC_C), str(harness)]

        # Track 1: Primary compiler (clang) strict ASan+LSan+UBSan (-fno-sanitize-recover=undefined)
        exe = tmp / "test_usb_drd_xhci"
        cmd = [
            cc, "-std=gnu11", "-O1", "-g", "-pthread",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
            *common_inc, *srcs, "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        asan_env = os.environ.copy()
        asan_env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
        asan_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        c_stdout, _ = _run_c_binary(exe, [], asan_env)
        sys.stdout.write(c_stdout)

        # Track 2: Dual-compiler strict ASan+LSan+UBSan verification under GCC (when available)
        if gcc_cc and Path(gcc_cc).resolve() != Path(cc).resolve():
            exe_gcc = tmp / "test_usb_drd_xhci_gcc"
            cmd_gcc = [
                gcc_cc, "-std=gnu11", "-O1", "-g", "-pthread",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-type-limits",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                *common_inc, *srcs, "-o", str(exe_gcc),
            ]
            subprocess.run(cmd_gcc, check=True)
            gcc_out, _ = _run_c_binary(exe_gcc, [], asan_env)
            assert "ALL_USB_DRD_XHCI_HOST_TESTS_PASSED" in gcc_out
            print(f"[PASS] Dual-compiler strict ASan+LSan+UBSan verified under {gcc_cc} (0 warnings, 0 UB, 0 leaks)")

        # Track 3: 4-thread 50,000-step ThreadSanitizer (-fsanitize=thread) zero data-race / zero lock-inversion proof
        tsan_env = os.environ.copy()
        tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        tsan_compilers: list[tuple[str, str]] = []
        if clang_cc:
            tsan_compilers.append(("clang", clang_cc))
        if gcc_cc:
            tsan_compilers.append(("gcc", gcc_cc))
        for tag, tcc in tsan_compilers:
            exe_tsan = tmp / f"test_usb_drd_xhci_tsan_{tag}"
            extra_w = ["-Wno-type-limits"] if tag == "gcc" else []
            cmd_tsan = [
                tcc, "-std=gnu11", "-O1", "-g", "-pthread",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", *extra_w,
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                *common_inc, *srcs, "-o", str(exe_tsan),
            ]
            subprocess.run(cmd_tsan, check=True)
            tsan_out, tmode = _run_c_binary(exe_tsan, ["--tsan-only"], tsan_env, allow_setarch_fallback=True)
            assert "ALL_USB_DRD_XHCI_TSAN_TESTS_PASSED" in tsan_out
            print(f"[PASS] Wave-16 4-thread 50k ThreadSanitizer ({tag}/{tmode}: {tcc}) 0 data-race / 0 lock-order-inversion clean")

        test_verify_usb_nfc_live_e2e(c_stdout, tmp)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
