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
import os
import re
import subprocess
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
    for p in (XHCI_H, XHCI_C, DRD_H, DRD_C, USB_DATA_C, USB_DBG_C, USB_DBG_H, USB_HC_H, USB_HC_C, PEXP_USB_H, HOOKS_PATCH, TEST_PY):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"

    for p in (XHCI_H, XHCI_C, DRD_H, DRD_C, USB_HC_H, USB_HC_C):
        txt = p.read_text(encoding="utf-8")
        nocmt = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
        nocmt = re.sub(r"//.*", "", nocmt)
        assert "ml_io_unmap(" not in nocmt, f"Forbidden ml_io_unmap in {p.name}"
        assert not re.search(r"\b(float|double)\b", nocmt), f"FP type found in {p.name}"

    # Verify Flash LED 0x1ee hard-skip & strictly read-only hw.nx789j_usb_pd_* sysctls
    drd_txt = DRD_C.read_text(encoding="utf-8")
    assert "RWDRD_PPID_FLASH_FORBIDDEN" in drd_txt
    assert "RWDRD_ROLE_DEVICE" in drd_txt
    for node in ("nx789j_usb_pd_stats", "nx789j_usb_pd_caps", "nx789j_usb_pd_mv",
                 "nx789j_usb_pd_ma", "nx789j_usb_pd_mw", "nx789j_usb_pd_pps_active"):
        m = re.search(rf"SYSCTL_PROC\(_hw,\s*OID_AUTO,\s*{node},\s*([^,]+),", drd_txt)
        assert m is not None, f"Missing sysctl hw.{node}"
        assert "CTLFLAG_RD" in m.group(1) and "CTLFLAG_RW" not in m.group(1), (
            f"hw.{node} MUST be strictly read-only (CTLFLAG_RD): {m.group(1)}"
        )
    print("[PASS] Static redlines: CR=0, zero ml_io_unmap, zero FP, 0x1ee guard, 6x RO hw.nx789j_usb_pd_*")


HARNESS_C = r"""
#include <assert.h>
#include <errno.h>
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

	/* Fake MSC Flash Drive on Port 1 (Slot 1) */
	uint8_t  msc_disk[1024u * 512u];
	uint8_t  msc_pending_cdb[16];
	uint32_t msc_pending_tag;
	uint32_t msc_pending_len;
	uint8_t  msc_pending_dir;
	uint8_t  msc_stage; /* 0=idle/cbw, 1=data, 2=csw */
	uint32_t msc_write_cmds;

	bool     fail_halt;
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
		if (type == RXHCI_TRB_ENABLE_SLOT) {
			slot_out = 1u;
		}
		mock_push_evt(m, tdma, (RXHCI_CC_SUCCESS << 24),
		    RXHCI_TRB_TYPE(RXHCI_TRB_CMD_COMP_EVT) | RXHCI_TRB_SLOT(slot_out));
	}
}

static void
mock_process_ep0(struct mock_xhci *m, uint8_t slot)
{
	/* EP0 ring sits at DMA_OFF_EP0_RING_BASE (0x8000) + (slot-1)*4096 */
	static uint32_t ep0_deq[RXHCI_MAX_DEV_SLOTS];
	static uint8_t ep0_ccs[RXHCI_MAX_DEV_SLOTS] = { 1, 1, 1, 1 };
	uint64_t rbase = m->dma_addr + 0x8000u + (uint64_t)(slot - 1u) * 4096ULL;
	struct rxhci_trb *ring = (struct rxhci_trb *)(void *)dma_ptr(m, rbase);

	uint64_t setup = 0ULL;
	uint64_t data_dma = 0ULL;
	uint32_t data_len = 0u;
	uint32_t *deq = &ep0_deq[slot - 1u];
	uint8_t *ccs = &ep0_ccs[slot - 1u];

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
			uint8_t req = (uint8_t)((setup >> 8) & 0xffu);
			uint16_t val = (uint16_t)((setup >> 16) & 0xffffu);
			uint32_t resid = 0u;
			if (req == 0x06u && data_dma != 0ULL) {
				const uint8_t *src = NULL;
				uint32_t slen = 0u;
				if ((val >> 8) == 1u) {
					src = fake_msc_dev_desc;
					slen = sizeof(fake_msc_dev_desc);
				} else if ((val >> 8) == 2u) {
					src = fake_msc_cfg_desc;
					slen = sizeof(fake_msc_cfg_desc);
				}
				if (src != NULL) {
					uint32_t cpy = data_len < slen ? data_len : slen;
					memcpy(dma_ptr(m, data_dma), src, cpy);
					resid = data_len - cpy;
				}
			}
			mock_push_evt(m, tdma, (RXHCI_CC_SUCCESS << 24) | resid,
			    RXHCI_TRB_TYPE(RXHCI_TRB_TRANSFER_EVT) | RXHCI_TRB_SLOT(slot) | (1u << 16));
		}
	}
}

static void
mock_process_bulk(struct mock_xhci *m, uint8_t slot, uint32_t dci)
{
	static uint32_t bin_deq[RXHCI_MAX_DEV_SLOTS], bout_deq[RXHCI_MAX_DEV_SLOTS];
	static uint8_t bin_ccs[RXHCI_MAX_DEV_SLOTS] = { 1, 1, 1, 1 };
	static uint8_t bout_ccs[RXHCI_MAX_DEV_SLOTS] = { 1, 1, 1, 1 };
	bool is_in = (dci & 1u) != 0u;
	uint64_t rbase = m->dma_addr + (is_in ? 0xc000u : 0x10000u) + (uint64_t)(slot - 1u) * 4096ULL;
	struct rxhci_trb *ring = (struct rxhci_trb *)(void *)dma_ptr(m, rbase);
	uint32_t *deq = is_in ? &bin_deq[slot - 1u] : &bout_deq[slot - 1u];
	uint8_t *ccs = is_in ? &bin_ccs[slot - 1u] : &bout_ccs[slot - 1u];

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
			} else if (op == 0x25u && len >= 8u) {
				/* last LBA = 1023, blk_size = 512 */
				buf[0] = 0; buf[1] = 0; buf[2] = 0x03; buf[3] = 0xff;
				buf[4] = 0; buf[5] = 0; buf[6] = 0x02; buf[7] = 0x00;
			} else if (op == 0x28u) {
				uint32_t lba = ((uint32_t)m->msc_pending_cdb[2] << 24) |
				               ((uint32_t)m->msc_pending_cdb[3] << 16) |
				               ((uint32_t)m->msc_pending_cdb[4] << 8) |
				               (uint32_t)m->msc_pending_cdb[5];
				memcpy(buf, m->msc_disk + lba * 512u, len);
			}
			m->msc_stage = 2u;
		} else if (is_in && m->msc_stage == 2u && len == 13u) {
			buf[0] = 0x55; buf[1] = 0x53; buf[2] = 0x42; buf[3] = 0x53;
			buf[4] = (uint8_t)(m->msc_pending_tag & 0xffu);
			buf[5] = (uint8_t)((m->msc_pending_tag >> 8) & 0xffu);
			buf[6] = (uint8_t)((m->msc_pending_tag >> 16) & 0xffu);
			buf[7] = (uint8_t)((m->msc_pending_tag >> 24) & 0xffu);
			buf[8] = buf[9] = buf[10] = buf[11] = 0u;
			buf[12] = 0u; /* Command Passed */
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
	m->regs[off / 4u] = val;

	if (off == cap + RXHCI_OP_USBCMD) {
		if ((val & RXHCI_CMD_HCRST) != 0u) {
			m->regs[off / 4u] &= ~RXHCI_CMD_HCRST;
			m->regs[(cap + RXHCI_OP_USBSTS) / 4u] = RXHCI_STS_HCH;
			m->cmd_deq = 0u;
			m->cmd_ccs = 1u;
			m->evt_enq = 0u;
			m->evt_pcs = 1u;
		} else if ((val & RXHCI_CMD_RS) != 0u) {
			m->regs[(cap + RXHCI_OP_USBSTS) / 4u] &= ~RXHCI_STS_HCH;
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
	} else if (off == cap + RXHCI_OP_PORTSC(1)) {
		if ((val & RXHCI_PORTSC_PR) != 0u) {
			m->regs[off / 4u] = (val & ~(RXHCI_PORTSC_PR | RXHCI_PORTSC_W1C_MASK)) |
			    RXHCI_PORTSC_CCS | RXHCI_PORTSC_PED | RXHCI_PORTSC_PP |
			    (RXHCI_SPEED_HIGH << RXHCI_PORTSC_SPEED_SHIFT) | RXHCI_PORTSC_PRC;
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

static void mx_delay(void *c, uint32_t us) { (void)c; (void)us; }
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
};

static uint32_t md_dwc3_rd(void *c, uint32_t o) {
	struct mock_drd *d = (struct mock_drd *)c;
	if (o == RWDRD_DWC3_GCTL) return d->dwc3_gctl;
	if (o == RWDRD_DWC3_GUSB2PHYCFG0) return d->dwc3_gusb2;
	if (o == RWDRD_DWC3_GUSB3PIPECTL0) return d->dwc3_gusb3;
	return 0u;
}
static void md_dwc3_wr(void *c, uint32_t o, uint32_t v) {
	struct mock_drd *d = (struct mock_drd *)c;
	if (o == RWDRD_DWC3_GCTL) d->dwc3_gctl = v;
	else if (o == RWDRD_DWC3_GUSB2PHYCFG0) d->dwc3_gusb2 = v;
	else if (o == RWDRD_DWC3_GUSB3PIPECTL0) d->dwc3_gusb3 = v;
}
static uint32_t md_qs_rd(void *c, uint32_t o) { (void)o; return ((struct mock_drd *)c)->qscratch_hs; }
static void md_qs_wr(void *c, uint32_t o, uint32_t v) { (void)o; ((struct mock_drd *)c)->qscratch_hs = v; }
static uint32_t md_qmp_rd(void *c, uint32_t o) { (void)o; return ((struct mock_drd *)c)->qmp_typec; }
static void md_qmp_wr(void *c, uint32_t o, uint32_t v) { (void)o; ((struct mock_drd *)c)->qmp_typec = v; }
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
	if (d->rptr_ro) return -EPERM;
	d->rptr_regs[reg] = val;
	return 0;
}
static int md_susp(void *c) { struct mock_drd *d = (struct mock_drd *)c; d->dev_suspended = true; d->suspend_calls++; return 1; }
static int md_res(void *c)  { struct mock_drd *d = (struct mock_drd *)c; d->dev_suspended = false; d->resume_calls++; return 1; }
static int md_sh(void *c)   { struct mock_drd *d = (struct mock_drd *)c; if (d->fail_start_host) return -ETIMEDOUT; d->host_running = true; return 0; }
static int md_th(void *c)   { struct mock_drd *d = (struct mock_drd *)c; d->host_running = false; return 0; }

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

int main(void)
{
	test_xhci_full_stack();
	test_hid_and_uac2_parsers();
	test_drd_glink_and_rollback();
	test_usb_host_class_framework();
	test_usb_pd_pps_readonly_telemetry();
	printf("ALL_USB_DRD_XHCI_HOST_TESTS_PASSED\n");
	return 0;
}
"""


def main() -> int:
    test_static_redlines()
    cc = pick_host_cc()
    with tempfile.TemporaryDirectory(prefix="nx789j_usb_drd_") as td:
        tmp = Path(td)
        harness = tmp / "harness.c"
        exe = tmp / "test_usb_drd_xhci"
        harness.write_text(HARNESS_C, encoding="utf-8")
        cmd = [
            cc, "-std=gnu11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-I", str(XHCI_H.parent),
            "-I", str(USB_HC_H.parent),
            str(XHCI_C), str(DRD_C), str(USB_HC_C), str(harness),
            "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        subprocess.run([str(exe)], env=env, check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
