/* SPDX-License-Identifier: MIT */
/*
 * redwood_xhci.c -- Clean-room SM8750 DWC3 xHCI 1.10/1.20 Host Controller + USB Class Engine.
 *
 * Implements:
 *   - Strict SM8750 XHCI_WRITE_64_HI_LO 64-bit pointer programming (DCBAAP, CRCR, ERSTBA, ERDP)
 *   - Explicit cache sync (ARM64 dc cvac/ivac + dsb sy) on every ring, context, and bounce buffer
 *   - Command Ring + Event Ring + Link TRB wrapping + Cycle Bit state machine
 *   - No-Op Command (TRB 23 -> Event 33 CC=1) engine & DMA qualification self-test
 *   - Root Hub port scan, USB2/USB3 port reset, Enable Slot, Address Device, EP0 Control,
 *     Configure Endpoint, and Bulk/Interrupt transfers
 *   - Built-in USB Mass Storage (BOT/SCSI, default read-only safe) + USB HID (Boot Keyboard/Mouse)
 *     + USB Audio Class 2.0 (UAC2) descriptor & endpoint binding
 */
#include "redwood_xhci.h"

#ifdef KERNEL
#include <kern/clock.h>
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <machine/machine_routines.h>
#include <miscfs/devfs/devfs.h>
#include <sys/buf.h>
#include <sys/conf.h>
#include <sys/disk.h>
#include <sys/errno.h>
#include <sys/redwood_input.h>
#include <sys/systm.h>
#include <vm/pmap.h>
#else
#include <errno.h>
#include <stdio.h>
#include <string.h>
#endif

#ifndef EINVAL
#define EINVAL 22
#endif
#ifndef EIO
#define EIO 5
#endif
#ifndef ETIMEDOUT
#define ETIMEDOUT 60
#endif
#ifndef ENODEV
#define ENODEV 19
#endif
#ifndef ENOMEM
#define ENOMEM 12
#endif
#ifndef EROFS
#define EROFS 30
#endif
#ifndef ENOTSUP
#define ENOTSUP 45
#endif
#ifndef EBUSY
#define EBUSY 16
#endif

_Static_assert(sizeof(struct rxhci_trb) == 16u, "xHCI TRB must be 16 bytes");
_Static_assert(sizeof(struct rxhci_erst_entry) == 16u, "xHCI ERST entry must be 16 bytes");

/* Static 4 KiB-aligned DMA arena map inside RXHCI_DMA_BYTES (256 KiB) */
#define DMA_OFF_DCBAA           0x00000u    /* 2048 B (up to 256 slots) */
#define DMA_OFF_SCRATCH_ARR     0x00800u    /* 256 B (up to 32 pointers) */
#define DMA_OFF_ERST            0x00c00u    /* 16 B (1 segment) */
#define DMA_OFF_CMD_RING        0x01000u    /* 64 TRBs = 1024 B */
#define DMA_OFF_EVT_RING        0x02000u    /* 64 TRBs = 1024 B */
#define DMA_OFF_INPUT_CTX       0x03000u    /* up to 33 * 64 B = 2112 B */
#define DMA_OFF_DEV_CTX_BASE    0x04000u    /* 4 KiB * 4 slots */
#define DMA_OFF_EP0_RING_BASE   0x08000u    /* 4 KiB * 4 slots */
#define DMA_OFF_BIN_RING_BASE   0x0c000u    /* 4 KiB * 4 slots */
#define DMA_OFF_BOUT_RING_BASE  0x10000u    /* 4 KiB * 4 slots */
#define DMA_OFF_BOUNCE          0x14000u    /* 64 KiB bounce buffer */
#define DMA_OFF_SCRATCH_PAGES   0x24000u    /* 16 * 4 KiB = 64 KiB */
#define DMA_OFF_INTR_RING_BASE  0x34000u    /* 4 KiB * 4 slots (HID / UAC2) */
#define DMA_OFF_END             0x38000u    /* 224 KiB <= 256 KiB */

_Static_assert(DMA_OFF_END <= RXHCI_DMA_BYTES, "DMA layout exceeds RXHCI_DMA_BYTES");

/* USB standard request codes */
#define USB_REQ_CLEAR_FEATURE   0x01u
#define USB_REQ_GET_DESCRIPTOR  0x06u
#define USB_REQ_SET_CONFIG      0x09u
#define USB_REQ_SET_INTERFACE   0x0bu
#define USB_DESC_DEVICE         0x01u
#define USB_DESC_CONFIG         0x02u
#define USB_DESC_INTERFACE      0x04u
#define USB_DESC_ENDPOINT       0x05u
#define USB_DESC_CS_INTERFACE   0x24u

/* USB Mass Storage BOT signatures */
#define MSC_CBW_SIG             0x43425355u /* "USBC" */
#define MSC_CSW_SIG             0x53425355u /* "USBS" */
#define MSC_CBW_FLAG_IN         0x80u
#define MSC_CBW_FLAG_OUT        0x00u

/* Helpers */
static inline uint32_t
hc_rd32(struct rxhci_state *hc, uint32_t off)
{
	if (off >= RXHCI_MMIO_SIZE || (off & 3u) != 0u) {
		return 0xffffffffu;
	}
	return hc->ops.read32(hc->ops.cookie, off);
}

static inline void
hc_wr32(struct rxhci_state *hc, uint32_t off, uint32_t val)
{
	if (off >= RXHCI_MMIO_SIZE || (off & 3u) != 0u) {
		return;
	}
	hc->ops.write32(hc->ops.cookie, off, val);
}

static inline void
hc_barrier(struct rxhci_state *hc)
{
	if (hc->ops.barrier != NULL) {
		hc->ops.barrier(hc->ops.cookie);
	}
}

static inline void
hc_delay(struct rxhci_state *hc, uint32_t us)
{
	if (hc->ops.delay_us != NULL) {
		hc->ops.delay_us(hc->ops.cookie, us);
	}
}

static inline void
hc_sync(struct rxhci_state *hc, void *cpu, size_t bytes, enum rxhci_sync_dir dir)
{
	if (hc->ops.dma_sync != NULL && bytes > 0u) {
		hc->ops.dma_sync(hc->ops.cookie, cpu, bytes, dir);
	}
	hc_barrier(hc);
}

/*
 * SM8750 XHCI_WRITE_64_HI_LO quirk:
 * Always write upper 32 bits (+4) BEFORE lower 32 bits (+0) with a barrier in between.
 */
void
rxhci_write64_hilo(struct rxhci_state *hc, uint32_t offset, uint64_t value)
{
	if (hc == NULL || hc->ops.write32 == NULL || offset + 4u >= RXHCI_MMIO_SIZE || (offset & 7u) != 0u) {
		return;
	}
	hc_wr32(hc, offset + 4u, (uint32_t)(value >> 32));
	hc_barrier(hc);
	hc_wr32(hc, offset, (uint32_t)(value & 0xffffffffu));
	hc_barrier(hc);
}

static inline uint32_t
op_rd32(struct rxhci_state *hc, uint32_t op_off)
{
	return hc_rd32(hc, (uint32_t)hc->cap_length + op_off);
}

static inline void
op_wr32(struct rxhci_state *hc, uint32_t op_off, uint32_t val)
{
	hc_wr32(hc, (uint32_t)hc->cap_length + op_off, val);
}

static inline uint32_t
rt_rd32(struct rxhci_state *hc, uint32_t rt_off)
{
	return hc_rd32(hc, hc->rtsoff + rt_off);
}

static inline void
rt_wr32(struct rxhci_state *hc, uint32_t rt_off, uint32_t val)
{
	hc_wr32(hc, hc->rtsoff + rt_off, val);
}

static inline void
db_ring(struct rxhci_state *hc, uint8_t slot, uint32_t target)
{
	hc_barrier(hc);
	hc_wr32(hc, hc->dboff + 4u * (uint32_t)slot, target);
	hc_barrier(hc);
}

static void
ring_init(struct rxhci_ring *r, uint8_t *base_cpu, uint64_t base_dma, uint32_t offset)
{
	r->cpu = (struct rxhci_trb *)(void *)(base_cpu + offset);
	r->dma = base_dma + offset;
	r->enq = 0u;
	r->deq = 0u;
	r->size = RXHCI_RING_TRBS;
	r->cycle = 1u;
	memset(r->cpu, 0, sizeof(struct rxhci_trb) * RXHCI_RING_TRBS);
}

/* Enqueue one TRB onto a producer ring (handles Link TRB wrap + cycle bit inversion). */
static uint64_t
ring_push(struct rxhci_state *hc, struct rxhci_ring *r,
          uint64_t param, uint32_t status, uint32_t control)
{
	if (r->enq >= r->size - 1u) {
		/* Write Link TRB pointing back to ring start and toggle cycle bit */
		struct rxhci_trb *link = &r->cpu[r->size - 1u];
		link->param = r->dma;
		link->status = 0u;
		link->control = RXHCI_TRB_TYPE(RXHCI_TRB_LINK) | RXHCI_TRB_TC | (uint32_t)r->cycle;
		hc_sync(hc, link, sizeof(*link), RXHCI_SYNC_TO_DEV);
		r->enq = 0u;
		r->cycle ^= 1u;
	}
	uint32_t idx = r->enq++;
	struct rxhci_trb *t = &r->cpu[idx];
	t->param = param;
	t->status = status;
	t->control = (control & ~RXHCI_TRB_C) | (uint32_t)r->cycle;
	hc_sync(hc, t, sizeof(*t), RXHCI_SYNC_TO_DEV);
	return r->dma + (uint64_t)idx * sizeof(struct rxhci_trb);
}

static bool
evt_pop(struct rxhci_state *hc, struct rxhci_trb *out)
{
	struct rxhci_ring *er = &hc->evt_ring;
	struct rxhci_trb *t = &er->cpu[er->deq];

	hc_sync(hc, t, sizeof(*t), RXHCI_SYNC_FROM_DEV);
	if ((t->control & RXHCI_TRB_C) != (uint32_t)er->cycle) {
		return false;
	}
	*out = *t;
	hc->evt_count++;

	er->deq++;
	if (er->deq >= er->size) {
		er->deq = 0u;
		er->cycle ^= 1u;
	}
	/* Advance ERDP and clear EHB (Event Handler Busy) using HI-LO write */
	uint64_t next_erdp = er->dma + (uint64_t)er->deq * sizeof(struct rxhci_trb);
	rxhci_write64_hilo(hc, hc->rtsoff + RXHCI_RT_ERDP(0), next_erdp | RXHCI_ERDP_EHB);
	/* Acknowledge interrupter pending if set */
	uint32_t iman = rt_rd32(hc, RXHCI_RT_IMAN(0));
	if ((iman & RXHCI_IMAN_IP) != 0u) {
		rt_wr32(hc, RXHCI_RT_IMAN(0), iman);
	}
	return true;
}

static int
wait_event(struct rxhci_state *hc, uint32_t want_type, uint64_t match_trb_dma,
           uint8_t match_slot, struct rxhci_trb *evt_out, uint32_t timeout_polls)
{
	for (uint32_t i = 0u; i < timeout_polls; i++) {
		struct rxhci_trb ev;
		while (evt_pop(hc, &ev)) {
			uint32_t etype = RXHCI_TRB_GET_TYPE(ev.control);
			if (etype != want_type) {
				continue;
			}
			if (match_trb_dma != 0ULL && ev.param != match_trb_dma) {
				continue;
			}
			if (match_slot != 0u && RXHCI_TRB_GET_SLOT(ev.control) != match_slot) {
				continue;
			}
			hc->last_cc = RXHCI_TRB_GET_CC(ev.status);
			if (evt_out != NULL) {
				*evt_out = ev;
			}
			return 0;
		}
		/* Fail fast on Host System Error (ESD / DMA fault) or unexpected controller halt. */
		uint32_t sts = op_rd32(hc, RXHCI_OP_USBSTS);
		if ((sts & (RXHCI_STS_HSE | RXHCI_STS_HCH)) != 0u) {
			hc->running = false;
			hc->last_err = -EIO;
			return -EIO;
		}
		hc_delay(hc, 50u);
	}
	hc->last_err = -ETIMEDOUT;
	return -ETIMEDOUT;
}

static int
submit_cmd(struct rxhci_state *hc, uint64_t param, uint32_t status, uint32_t control,
           struct rxhci_trb *evt_out)
{
	uint64_t trb_dma = ring_push(hc, &hc->cmd_ring, param, status, control);
	hc->cmd_count++;
	db_ring(hc, 0u, 0u);
	int rc = wait_event(hc, RXHCI_TRB_CMD_COMP_EVT, trb_dma, 0u, evt_out, 4000u);
	if (rc != 0) {
		return rc;
	}
	if (hc->last_cc != RXHCI_CC_SUCCESS) {
		hc->last_err = -EIO;
		return -EIO;
	}
	return 0;
}

static void
rxhci_quiesce_hw_state(struct rxhci_state *hc)
{
	/* Disable Interrupter 0 (IE=0) and W1C-clear IP so zero zombie IRQs leak into DEVICE mode. */
	if (hc->rtsoff >= hc->cap_length && hc->rtsoff < RXHCI_MMIO_SIZE - 0x40u) {
		rt_wr32(hc, RXHCI_RT_IMAN(0), RXHCI_IMAN_IP);
		rxhci_write64_hilo(hc, hc->rtsoff + RXHCI_RT_ERDP(0),
		    hc->evt_ring.dma | RXHCI_ERDP_EHB);
		rt_wr32(hc, RXHCI_RT_ERSTSZ(0), 0u);
	}
	/* W1C-clear operational status bits (EINT/PCD/HSE) and disable device slots. */
	op_wr32(hc, RXHCI_OP_USBSTS, RXHCI_STS_EINT | RXHCI_STS_PCD | RXHCI_STS_HSE);
	op_wr32(hc, RXHCI_OP_CONFIG, 0u);
	/* W1C-clear any pending root-hub PORTSC change bits without touching PED/PR/WPR. */
	for (uint8_t p = 1u; p <= hc->max_ports && p <= 32u; p++) {
		uint32_t sc = op_rd32(hc, RXHCI_OP_PORTSC(p));
		uint32_t chg = sc & RXHCI_PORTSC_W1C_MASK;
		if (chg != 0u) {
			uint32_t preserve = sc & ~(RXHCI_PORTSC_PED | RXHCI_PORTSC_PR |
			    RXHCI_PORTSC_WPR | RXHCI_PORTSC_W1C_MASK);
			op_wr32(hc, RXHCI_OP_PORTSC(p), preserve | chg);
		}
	}
	/* Clear slot DCBAA entries and software device table to prevent ghost slots after stop. */
	if (hc->dma_cpu != NULL && hc->dma_bytes >= RXHCI_DMA_BYTES) {
		uint64_t *dcbaa = (uint64_t *)(void *)(hc->dma_cpu + DMA_OFF_DCBAA);
		for (uint8_t s = 1u; s <= RXHCI_MAX_DEV_SLOTS; s++) {
			dcbaa[s] = 0ULL;
		}
		hc_sync(hc, &dcbaa[1], (size_t)RXHCI_MAX_DEV_SLOTS * sizeof(uint64_t), RXHCI_SYNC_TO_DEV);
	}
	memset(hc->devs, 0, sizeof(hc->devs));
}

int
rxhci_halt(struct rxhci_state *hc)
{
	if (hc == NULL || hc->ops.read32 == NULL || hc->ops.write32 == NULL) {
		return -EINVAL;
	}
	if (hc->cap_length == 0u) {
		return -EINVAL;
	}
	uint32_t cmd = op_rd32(hc, RXHCI_OP_USBCMD);
	op_wr32(hc, RXHCI_OP_USBCMD, cmd & ~(RXHCI_CMD_RS | RXHCI_CMD_INTE));
	for (uint32_t i = 0u; i < 2000u; i++) {
		if ((op_rd32(hc, RXHCI_OP_USBSTS) & RXHCI_STS_HCH) != 0u) {
			hc->running = false;
			rxhci_quiesce_hw_state(hc);
			hc->halted_clean = true;
			return 0;
		}
		hc_delay(hc, 50u);
	}
	hc->running = false;
	rxhci_quiesce_hw_state(hc);
	hc->halted_clean = false;
	hc->last_err = -ETIMEDOUT;
	return -ETIMEDOUT;
}

int
rxhci_init(struct rxhci_state *hc, const struct rxhci_ops *ops,
           void *dma_cpu, uint64_t dma_addr, size_t dma_bytes)
{
	if (hc == NULL || ops == NULL || ops->read32 == NULL || ops->write32 == NULL ||
	    dma_cpu == NULL || dma_bytes < RXHCI_DMA_BYTES ||
	    (((uintptr_t)dma_cpu) & 4095u) != 0u || (dma_addr & 4095ULL) != 0ULL) {
		return -EINVAL;
	}

	memset(hc, 0, sizeof(*hc));
	hc->ops = *ops;
	hc->dma_cpu = (uint8_t *)dma_cpu;
	hc->dma_addr = dma_addr;
	hc->dma_bytes = dma_bytes;
	hc->msc_readonly = true; /* Default read-only safety for OTG flash drives */

	uint32_t cap0 = hc_rd32(hc, RXHCI_CAP_CAPLENGTH);
	hc->cap_length = (uint8_t)(cap0 & 0xffu);
	hc->hci_version = (uint16_t)((cap0 >> 16) & 0xffffu);
	if (hc->cap_length < 0x20u ||
	    hc->hci_version < 0x0096u || hc->hci_version > 0x0130u) {
		hc->last_err = -ENODEV;
		return -ENODEV;
	}

	uint32_t hcs1 = hc_rd32(hc, RXHCI_CAP_HCSPARAMS1);
	uint32_t hcs2 = hc_rd32(hc, RXHCI_CAP_HCSPARAMS2);
	uint32_t hcc1 = hc_rd32(hc, RXHCI_CAP_HCCPARAMS1);
	hc->max_slots = (uint8_t)(hcs1 & 0xffu);
	hc->max_intrs = (uint16_t)((hcs1 >> 8) & 0x7ffu);
	hc->max_ports = (uint8_t)((hcs1 >> 24) & 0xffu);
	hc->max_scratchpads = (uint16_t)((((hcs2 >> 21) & 0x1fu) << 5) | ((hcs2 >> 27) & 0x1fu));
	hc->ctx_size = ((hcc1 & (1u << 2)) != 0u) ? 64u : 32u;
	hc->dboff = hc_rd32(hc, RXHCI_CAP_DBOFF) & ~0x3u;
	hc->rtsoff = hc_rd32(hc, RXHCI_CAP_RTSOFF) & ~0x1fu;

	if (hc->max_slots == 0u || hc->max_ports == 0u || hc->max_intrs == 0u ||
	    hc->dboff < hc->cap_length || hc->dboff >= RXHCI_MMIO_SIZE - 0x40u ||
	    hc->rtsoff < hc->cap_length || hc->rtsoff >= RXHCI_MMIO_SIZE - 0x40u ||
	    hc->max_scratchpads > RXHCI_MAX_SCRATCHPADS) {
		hc->last_err = -ENOTSUP;
		return -ENOTSUP;
	}

	/* 1. Wait for Controller Not Ready (CNR) to clear before touching operational regs */
	for (uint32_t i = 0u; i < 2000u; i++) {
		if ((op_rd32(hc, RXHCI_OP_USBSTS) & RXHCI_STS_CNR) == 0u) {
			break;
		}
		hc_delay(hc, 50u);
	}
	if ((op_rd32(hc, RXHCI_OP_USBSTS) & RXHCI_STS_CNR) != 0u) {
		hc->last_err = -ETIMEDOUT;
		return -ETIMEDOUT;
	}

	/* 2. Halt controller before reset */
	int rc = rxhci_halt(hc);
	if (rc != 0) {
		return rc;
	}

	/* 3. Host Controller Reset (HCRST) */
	op_wr32(hc, RXHCI_OP_USBCMD, RXHCI_CMD_HCRST);
	for (uint32_t i = 0u; i < 4000u; i++) {
		uint32_t cmd = op_rd32(hc, RXHCI_OP_USBCMD);
		uint32_t sts = op_rd32(hc, RXHCI_OP_USBSTS);
		if ((cmd & RXHCI_CMD_HCRST) == 0u && (sts & RXHCI_STS_CNR) == 0u) {
			break;
		}
		hc_delay(hc, 50u);
	}
	if ((op_rd32(hc, RXHCI_OP_USBCMD) & RXHCI_CMD_HCRST) != 0u ||
	    (op_rd32(hc, RXHCI_OP_USBSTS) & RXHCI_STS_CNR) != 0u) {
		hc->last_err = -ETIMEDOUT;
		return -ETIMEDOUT;
	}

	uint32_t pg = op_rd32(hc, RXHCI_OP_PAGESIZE) & 0xffffu;
	hc->pagesize = (pg != 0u) ? (pg << 12) : 4096u;
	if (hc->pagesize != 4096u) {
		hc->last_err = -ENOTSUP;
		return -ENOTSUP;
	}

	/* 4. Zero entire DMA arena and build DCBAA, Scratchpad Array, Rings, ERST */
	memset(hc->dma_cpu, 0, DMA_OFF_END);
	uint8_t enable_slots = hc->max_slots < RXHCI_MAX_DEV_SLOTS ? hc->max_slots : RXHCI_MAX_DEV_SLOTS;
	op_wr32(hc, RXHCI_OP_CONFIG, (uint32_t)enable_slots);

	uint64_t *dcbaa = (uint64_t *)(void *)(hc->dma_cpu + DMA_OFF_DCBAA);
	if (hc->max_scratchpads > 0u) {
		uint64_t *sp_arr = (uint64_t *)(void *)(hc->dma_cpu + DMA_OFF_SCRATCH_ARR);
		for (uint16_t s = 0u; s < hc->max_scratchpads; s++) {
			sp_arr[s] = hc->dma_addr + DMA_OFF_SCRATCH_PAGES + (uint64_t)s * 4096ULL;
		}
		dcbaa[0] = hc->dma_addr + DMA_OFF_SCRATCH_ARR;
	}
	ring_init(&hc->cmd_ring, hc->dma_cpu, hc->dma_addr, DMA_OFF_CMD_RING);
	ring_init(&hc->evt_ring, hc->dma_cpu, hc->dma_addr, DMA_OFF_EVT_RING);
	for (uint32_t s = 0u; s < RXHCI_MAX_DEV_SLOTS; s++) {
		ring_init(&hc->ep0_ring[s], hc->dma_cpu, hc->dma_addr, DMA_OFF_EP0_RING_BASE + s * 4096u);
		ring_init(&hc->bulk_in_ring[s], hc->dma_cpu, hc->dma_addr, DMA_OFF_BIN_RING_BASE + s * 4096u);
		ring_init(&hc->bulk_out_ring[s], hc->dma_cpu, hc->dma_addr, DMA_OFF_BOUT_RING_BASE + s * 4096u);
		ring_init(&hc->intr_in_ring[s], hc->dma_cpu, hc->dma_addr, DMA_OFF_INTR_RING_BASE + s * 4096u);
	}

	struct rxhci_erst_entry *erst = (struct rxhci_erst_entry *)(void *)(hc->dma_cpu + DMA_OFF_ERST);
	erst[0].ring_base = hc->evt_ring.dma;
	erst[0].ring_size = hc->evt_ring.size;
	erst[0].reserved = 0u;

	hc_sync(hc, hc->dma_cpu, DMA_OFF_END, RXHCI_SYNC_TO_DEV);

	/* 5. Program 64-bit registers using mandatory SM8750 HI-LO order */
	rxhci_write64_hilo(hc, (uint32_t)hc->cap_length + RXHCI_OP_DCBAAP, hc->dma_addr + DMA_OFF_DCBAA);
	rxhci_write64_hilo(hc, (uint32_t)hc->cap_length + RXHCI_OP_CRCR, hc->cmd_ring.dma | RXHCI_CRCR_RCS);

	rt_wr32(hc, RXHCI_RT_ERSTSZ(0), 1u);
	rxhci_write64_hilo(hc, hc->rtsoff + RXHCI_RT_ERDP(0), hc->evt_ring.dma | RXHCI_ERDP_EHB);
	rxhci_write64_hilo(hc, hc->rtsoff + RXHCI_RT_ERSTBA(0), hc->dma_addr + DMA_OFF_ERST);
	rt_wr32(hc, RXHCI_RT_IMOD(0), 0u);
	rt_wr32(hc, RXHCI_RT_IMAN(0), RXHCI_IMAN_IE | RXHCI_IMAN_IP);

	/* 6. Start xHCI controller (Run/Stop = 1) */
	op_wr32(hc, RXHCI_OP_USBCMD, RXHCI_CMD_RS | RXHCI_CMD_INTE);
	for (uint32_t i = 0u; i < 2000u; i++) {
		if ((op_rd32(hc, RXHCI_OP_USBSTS) & RXHCI_STS_HCH) == 0u) {
			hc->initialized = true;
			hc->running = true;
			hc->halted_clean = false;
			return 0;
		}
		hc_delay(hc, 50u);
	}
	op_wr32(hc, RXHCI_OP_USBCMD, 0u);
	rt_wr32(hc, RXHCI_RT_IMAN(0), RXHCI_IMAN_IP);
	hc->running = false;
	hc->last_err = -ETIMEDOUT;
	return -ETIMEDOUT;
}

int
rxhci_noop_selftest(struct rxhci_state *hc)
{
	if (hc == NULL || !hc->running) {
		return -EINVAL;
	}
	struct rxhci_trb ev;
	memset(&ev, 0, sizeof(ev));
	int rc = submit_cmd(hc, 0ULL, 0u, RXHCI_TRB_TYPE(RXHCI_TRB_NOOP_CMD), &ev);
	if (rc == 0) {
		hc->noop_passed++;
	}
	return rc;
}

int
rxhci_scan_ports(struct rxhci_state *hc, uint32_t *connected_mask_out)
{
	if (hc == NULL || !hc->running) {
		return -EINVAL;
	}
	uint32_t mask = 0u;
	for (uint8_t p = 1u; p <= hc->max_ports && p <= 32u; p++) {
		uint32_t sc = op_rd32(hc, RXHCI_OP_PORTSC(p));
		if ((sc & RXHCI_PORTSC_PP) == 0u) {
			/* Power on root hub port while preserving W1C bits as 0 */
			op_wr32(hc, RXHCI_OP_PORTSC(p), (sc & ~RXHCI_PORTSC_W1C_MASK) | RXHCI_PORTSC_PP);
			hc_delay(hc, 1000u);
			sc = op_rd32(hc, RXHCI_OP_PORTSC(p));
		}
		if ((sc & RXHCI_PORTSC_CCS) != 0u) {
			mask |= (1u << (p - 1u));
		}
	}
	if (connected_mask_out != NULL) {
		*connected_mask_out = mask;
	}
	return 0;
}

int
rxhci_port_reset(struct rxhci_state *hc, uint8_t port1, uint8_t *speed_out)
{
	if (hc == NULL || !hc->running || port1 == 0u || port1 > hc->max_ports) {
		return -EINVAL;
	}
	uint32_t sc = op_rd32(hc, RXHCI_OP_PORTSC(port1));
	if ((sc & RXHCI_PORTSC_CCS) == 0u) {
		return -ENODEV;
	}
	uint8_t spd = (uint8_t)((sc & RXHCI_PORTSC_SPEED_MASK) >> RXHCI_PORTSC_SPEED_SHIFT);
	if ((sc & RXHCI_PORTSC_PED) == 0u) {
		uint32_t pls = (sc & RXHCI_PORTSC_PLS_MASK) >> 5;
		bool warm = (spd >= RXHCI_SPEED_SUPER) && (pls == 6u || pls == 7u || pls == 10u);
		uint32_t rst_bit = warm ? RXHCI_PORTSC_WPR : RXHCI_PORTSC_PR;
		/* Issue Port Reset (USB2) or Warm Port Reset (USB3 error/inactive PLS) */
		uint32_t w = (sc & ~RXHCI_PORTSC_W1C_MASK) | RXHCI_PORTSC_PP | rst_bit;
		op_wr32(hc, RXHCI_OP_PORTSC(port1), w);
		for (uint32_t i = 0u; i < 2000u; i++) {
			sc = op_rd32(hc, RXHCI_OP_PORTSC(port1));
			if ((sc & (RXHCI_PORTSC_PR | RXHCI_PORTSC_WPR)) == 0u && (sc & RXHCI_PORTSC_PED) != 0u) {
				break;
			}
			hc_delay(hc, 100u);
		}
		if ((sc & RXHCI_PORTSC_PED) == 0u) {
			hc->last_err = -ETIMEDOUT;
			return -ETIMEDOUT;
		}
		/* Clear WRC / PRC / CSC status bits */
		op_wr32(hc, RXHCI_OP_PORTSC(port1),
		    (sc & ~RXHCI_PORTSC_W1C_MASK) | RXHCI_PORTSC_WRC | RXHCI_PORTSC_PRC | RXHCI_PORTSC_CSC);
		spd = (uint8_t)((sc & RXHCI_PORTSC_SPEED_MASK) >> RXHCI_PORTSC_SPEED_SHIFT);
	}
	if (speed_out != NULL) {
		*speed_out = spd;
	}
	return 0;
}

static uint16_t
default_ep0_mps(uint8_t speed)
{
	switch (speed) {
	case RXHCI_SPEED_LOW:        return 8u;
	case RXHCI_SPEED_FULL:       return 8u;
	case RXHCI_SPEED_HIGH:       return 64u;
	case RXHCI_SPEED_SUPER:
	case RXHCI_SPEED_SUPER_PLUS: return 512u;
	default:                     return 64u;
	}
}

static uint8_t *
input_ctx_entry(struct rxhci_state *hc, uint32_t index)
{
	/* Input Control Context = index 0; Slot Context = 1; EP0 = 2; EP n = n + 1 */
	return hc->dma_cpu + DMA_OFF_INPUT_CTX + (size_t)index * (size_t)hc->ctx_size;
}

static uint8_t
ep_addr_to_dci(uint8_t ep_addr)
{
	uint8_t num = ep_addr & 0x0fu;
	uint8_t dir_in = (ep_addr & 0x80u) != 0u ? 1u : 0u;
	return (uint8_t)(num * 2u + dir_in);
}

int
rxhci_control_xfer(struct rxhci_state *hc, uint8_t slot,
                   uint8_t bmReqType, uint8_t bReq, uint16_t wValue,
                   uint16_t wIndex, uint16_t wLength,
                   void *data, uint32_t *actual_out)
{
	if (hc == NULL || !hc->running || slot == 0u || slot > RXHCI_MAX_DEV_SLOTS) {
		return -EINVAL;
	}
	if ((uint32_t)wLength > RXHCI_BOUNCE_BYTES || (wLength > 0u && data == NULL)) {
		return -EINVAL;
	}
	struct rxhci_ring *ring = &hc->ep0_ring[slot - 1u];
	bool dir_in = (bmReqType & 0x80u) != 0u;

	uint64_t setup_pkt = (uint64_t)bmReqType |
	    ((uint64_t)bReq << 8) |
	    ((uint64_t)wValue << 16) |
	    ((uint64_t)wIndex << 32) |
	    ((uint64_t)wLength << 48);

	uint32_t trt = (wLength == 0u) ? RXHCI_TRB_TRT_NODATA :
	    (dir_in ? RXHCI_TRB_TRT_IN : RXHCI_TRB_TRT_OUT);

	/* 1. Setup Stage TRB (Immediate Data) */
	(void)ring_push(hc, ring, setup_pkt, 8u,
	    RXHCI_TRB_TYPE(RXHCI_TRB_SETUP) | RXHCI_TRB_IDT | trt);

	/* 2. Optional Data Stage TRB */
	uint8_t *bounce = hc->dma_cpu + DMA_OFF_BOUNCE;
	uint64_t bounce_dma = hc->dma_addr + DMA_OFF_BOUNCE;
	if (wLength > 0u) {
		if (!dir_in) {
			memcpy(bounce, data, wLength);
			hc_sync(hc, bounce, wLength, RXHCI_SYNC_TO_DEV);
		} else {
			memset(bounce, 0, wLength);
			hc_sync(hc, bounce, wLength, RXHCI_SYNC_TO_DEV);
		}
		(void)ring_push(hc, ring, bounce_dma, (uint32_t)wLength,
		    RXHCI_TRB_TYPE(RXHCI_TRB_DATA) | (dir_in ? RXHCI_TRB_DIR_IN : 0u));
	}

	/* 3. Status Stage TRB (direction opposite to data, or IN for no-data) */
	uint32_t status_dir = (wLength == 0u || !dir_in) ? RXHCI_TRB_DIR_IN : 0u;
	uint64_t status_dma = ring_push(hc, ring, 0ULL, 0u,
	    RXHCI_TRB_TYPE(RXHCI_TRB_STATUS) | status_dir | RXHCI_TRB_IOC);

	/* Ring Slot Doorbell for DCI 1 (EP0) */
	db_ring(hc, slot, 1u);

	struct rxhci_trb ev;
	memset(&ev, 0, sizeof(ev));
	int rc = wait_event(hc, RXHCI_TRB_TRANSFER_EVT, status_dma, slot, &ev, 4000u);
	if (rc != 0) {
		return rc;
	}
	uint32_t cc = RXHCI_TRB_GET_CC(ev.status);
	if (cc != RXHCI_CC_SUCCESS && cc != RXHCI_CC_SHORT_PACKET) {
		hc->last_err = -EIO;
		return -EIO;
	}
	uint32_t resid = RXHCI_TRB_GET_LEN(ev.status);
	uint32_t moved = (wLength >= resid) ? ((uint32_t)wLength - resid) : 0u;
	if (wLength > 0u && dir_in) {
		hc_sync(hc, bounce, wLength, RXHCI_SYNC_FROM_DEV);
		memcpy(data, bounce, moved);
	}
	if (actual_out != NULL) {
		*actual_out = moved;
	}
	return 0;
}

int
rxhci_bulk_xfer(struct rxhci_state *hc, uint8_t slot, uint8_t ep_addr,
                void *buf, uint32_t len, uint32_t *actual_out)
{
	if (hc == NULL || !hc->running || slot == 0u || slot > RXHCI_MAX_DEV_SLOTS ||
	    ep_addr == 0u || len > RXHCI_BOUNCE_BYTES || (len > 0u && buf == NULL)) {
		return -EINVAL;
	}
	bool dir_in = (ep_addr & 0x80u) != 0u;
	uint8_t dci = ep_addr_to_dci(ep_addr);
	struct rxhci_ring *ring = dir_in ? &hc->bulk_in_ring[slot - 1u] : &hc->bulk_out_ring[slot - 1u];

	uint8_t *bounce = hc->dma_cpu + DMA_OFF_BOUNCE;
	uint64_t bounce_dma = hc->dma_addr + DMA_OFF_BOUNCE;
	if (len > 0u) {
		if (!dir_in) {
			memcpy(bounce, buf, len);
		} else {
			memset(bounce, 0, len);
		}
		hc_sync(hc, bounce, len, RXHCI_SYNC_TO_DEV);
	}

	uint64_t trb_dma = ring_push(hc, ring, bounce_dma, len,
	    RXHCI_TRB_TYPE(RXHCI_TRB_NORMAL) | RXHCI_TRB_IOC | (dir_in ? RXHCI_TRB_ISP : 0u));
	db_ring(hc, slot, (uint32_t)dci);

	struct rxhci_trb ev;
	memset(&ev, 0, sizeof(ev));
	int rc = wait_event(hc, RXHCI_TRB_TRANSFER_EVT, trb_dma, slot, &ev, 6000u);
	if (rc != 0) {
		return rc;
	}
	uint32_t cc = RXHCI_TRB_GET_CC(ev.status);
	if (cc != RXHCI_CC_SUCCESS && cc != RXHCI_CC_SHORT_PACKET) {
		hc->last_err = -EIO;
		return -EIO;
	}
	uint32_t resid = RXHCI_TRB_GET_LEN(ev.status);
	uint32_t moved = (len >= resid) ? (len - resid) : 0u;
	if (dir_in && moved > 0u) {
		hc_sync(hc, bounce, len, RXHCI_SYNC_FROM_DEV);
		memcpy(buf, bounce, moved);
	}
	if (actual_out != NULL) {
		*actual_out = moved;
	}
	return 0;
}

/*
 * Pure USB Configuration Descriptor parser:
 * Discovers Mass Storage (BOT/SCSI), HID (Keyboard/Mouse/Gamepad), and UAC2 Audio endpoints.
 */
void
rxhci_parse_config_descriptors(const uint8_t *cfg, size_t cfg_len,
                               struct rxhci_usb_dev_info *info)
{
	if (cfg == NULL || info == NULL || cfg_len < 9u) {
		return;
	}
	if (cfg[1] == USB_DESC_CONFIG) {
		info->config_val = cfg[5];
	}

	uint8_t cur_if = 0u;
	uint8_t cur_alt = 0u;
	uint8_t cur_cls = 0u;
	uint8_t cur_sub = 0u;
	uint8_t cur_proto = 0u;

	size_t pos = 0u;
	while (pos + 2u <= cfg_len) {
		uint8_t dlen = cfg[pos];
		uint8_t dtype = cfg[pos + 1u];
		if (dlen < 2u || pos + dlen > cfg_len) {
			break;
		}
		if (dtype == USB_DESC_INTERFACE && dlen >= 9u) {
			cur_if = cfg[pos + 2u];
			cur_alt = cfg[pos + 3u];
			cur_cls = cfg[pos + 5u];
			cur_sub = cfg[pos + 6u];
			cur_proto = cfg[pos + 7u];

			if (cur_cls == RXHCI_CLASS_MSC && cur_sub == 0x06u && cur_proto == 0x50u) {
				info->has_msc = true;
				info->msc_ifnum = cur_if;
			} else if (cur_cls == RXHCI_CLASS_HID) {
				info->has_hid = true;
				info->hid_ifnum = cur_if;
				info->hid_subclass = cur_sub;
				info->hid_proto = cur_proto;
			} else if (cur_cls == RXHCI_CLASS_AUDIO && cur_proto == 0x20u) {
				info->has_uac2 = true;
				if (cur_sub == 0x01u) {
					info->uac2_ac_ifnum = cur_if;
				} else if (cur_sub == 0x02u && cur_alt > 0u) {
					/* Preserve first valid stereo/mono PCM streaming alt when higher alts follow */
					if (info->uac2_as_alt == 0u || info->uac2_ep_out == 0u) {
						info->uac2_as_ifnum = cur_if;
						info->uac2_as_alt = cur_alt;
					}
				}
			}
		} else if (dtype == USB_DESC_CS_INTERFACE && cur_cls == RXHCI_CLASS_AUDIO &&
		           cur_sub == 0x02u && cur_alt > 0u && dlen >= 6u) {
			bool match_alt = (cur_if == info->uac2_as_ifnum && cur_alt == info->uac2_as_alt);
			uint8_t sub_type = cfg[pos + 2u];
			if (match_alt && sub_type == 0x01u && dlen >= 16u) {
				/* UAC2 AS_GENERAL: bNrChannels at offset 10 */
				info->uac2_channels = cfg[pos + 10u];
			} else if (match_alt && sub_type == 0x02u && dlen >= 6u) {
				/* UAC2 FORMAT_TYPE I: bSubslotSize at +4, bBitResolution at +5 */
				info->uac2_subslot_bytes = cfg[pos + 4u];
				info->uac2_bit_res = cfg[pos + 5u];
			}
		} else if (dtype == USB_DESC_ENDPOINT && dlen >= 7u) {
			uint8_t ep_addr = cfg[pos + 2u];
			uint8_t bm_attr = cfg[pos + 3u] & 0x03u;
			uint16_t mps = (uint16_t)cfg[pos + 4u] | ((uint16_t)(cfg[pos + 5u] & 0x07u) << 8);
			uint8_t interval = cfg[pos + 6u];

			if (cur_cls == RXHCI_CLASS_MSC && bm_attr == 2u) {
				if ((ep_addr & 0x80u) != 0u) {
					info->msc_ep_in = ep_addr;
					info->msc_mps_in = mps;
				} else {
					info->msc_ep_out = ep_addr;
					info->msc_mps_out = mps;
				}
			} else if (cur_cls == RXHCI_CLASS_HID && bm_attr == 3u && (ep_addr & 0x80u) != 0u) {
				info->hid_ep_in = ep_addr;
				info->hid_mps_in = mps;
				info->hid_interval = interval;
			} else if (cur_cls == RXHCI_CLASS_AUDIO && cur_sub == 0x02u && cur_alt > 0u && bm_attr == 1u) {
				if ((ep_addr & 0x80u) != 0u) {
					if (info->uac2_ep_in == 0u) {
						info->uac2_ep_in = ep_addr;
						info->uac2_mps_in = mps;
					}
				} else if (cur_if == info->uac2_as_ifnum && cur_alt == info->uac2_as_alt) {
					info->uac2_ep_out = ep_addr;
					info->uac2_mps_out = mps;
				}
			}
		}
		pos += dlen;
	}
}

static int
configure_bulk_intr_eps(struct rxhci_state *hc, struct rxhci_usb_dev_info *dev)
{
	uint8_t slot = dev->slot_id;
	uint32_t add_flags = (1u << 0); /* Slot context */
	uint8_t max_dci = 1u;

	memset(hc->dma_cpu + DMA_OFF_INPUT_CTX, 0, 4096u);

	/* Helper tuples: (ep_addr, ep_type, mps, interval, ring_dma)
	 * xHCI EP types: 1=IsochOut, 2=BulkOut, 5=IsochIn, 6=BulkIn, 7=IntrIn.
	 * Supports composite devices (e.g. UAC2 DAC + HID volume keys, or MSC + HID). */
	struct {
		uint8_t  addr;
		uint8_t  type;
		uint16_t mps;
		uint8_t  interval;
		uint64_t ring_dma;
	} eps[4];
	uint32_t n_eps = 0u;

	if (dev->has_msc && dev->msc_ep_in != 0u && dev->msc_ep_out != 0u && n_eps + 2u <= 4u) {
		eps[n_eps].addr = dev->msc_ep_in;
		eps[n_eps].type = 6u; /* Bulk IN */
		eps[n_eps].mps = dev->msc_mps_in ? dev->msc_mps_in : 512u;
		eps[n_eps].interval = 0u;
		eps[n_eps].ring_dma = hc->bulk_in_ring[slot - 1u].dma;
		n_eps++;

		eps[n_eps].addr = dev->msc_ep_out;
		eps[n_eps].type = 2u; /* Bulk OUT */
		eps[n_eps].mps = dev->msc_mps_out ? dev->msc_mps_out : 512u;
		eps[n_eps].interval = 0u;
		eps[n_eps].ring_dma = hc->bulk_out_ring[slot - 1u].dma;
		n_eps++;
	}
	if (dev->has_hid && dev->hid_ep_in != 0u && n_eps < 4u) {
		eps[n_eps].addr = dev->hid_ep_in;
		eps[n_eps].type = 7u; /* Interrupt IN */
		eps[n_eps].mps = dev->hid_mps_in ? dev->hid_mps_in : 8u;
		eps[n_eps].interval = dev->hid_interval ? dev->hid_interval : 4u;
		eps[n_eps].ring_dma = hc->intr_in_ring[slot - 1u].dma;
		n_eps++;
	}
	if (dev->has_uac2 && !dev->has_msc) {
		if (dev->uac2_ep_out != 0u && n_eps < 4u) {
			eps[n_eps].addr = dev->uac2_ep_out;
			eps[n_eps].type = 1u; /* Isochronous OUT */
			eps[n_eps].mps = dev->uac2_mps_out ? dev->uac2_mps_out : 192u;
			eps[n_eps].interval = 1u;
			eps[n_eps].ring_dma = hc->bulk_out_ring[slot - 1u].dma;
			n_eps++;
		}
		if (dev->uac2_ep_in != 0u && n_eps < 4u) {
			eps[n_eps].addr = dev->uac2_ep_in;
			eps[n_eps].type = 5u; /* Isochronous IN */
			eps[n_eps].mps = dev->uac2_mps_in ? dev->uac2_mps_in : 192u;
			eps[n_eps].interval = 1u;
			eps[n_eps].ring_dma = hc->bulk_in_ring[slot - 1u].dma;
			n_eps++;
		}
	}
	if (n_eps == 0u) {
		return 0;
	}

	for (uint32_t i = 0u; i < n_eps; i++) {
		uint8_t dci = ep_addr_to_dci(eps[i].addr);
		if (dci < 2u || dci > 31u || (add_flags & (1u << dci)) != 0u) {
			continue;
		}
		add_flags |= (1u << dci);
		if (dci > max_dci) {
			max_dci = dci;
		}
		uint32_t cerr = (eps[i].type == 1u || eps[i].type == 5u) ? 0u : 3u;
		uint32_t *epc = (uint32_t *)(void *)input_ctx_entry(hc, (uint32_t)dci + 1u);
		epc[0] = ((uint32_t)eps[i].interval << 16);
		epc[1] = (cerr << 1) | ((uint32_t)eps[i].type << 3) | ((uint32_t)eps[i].mps << 16);
		epc[2] = (uint32_t)(eps[i].ring_dma & 0xffffffffu) | 1u; /* DCS=1 */
		epc[3] = (uint32_t)(eps[i].ring_dma >> 32);
		epc[4] = eps[i].mps | ((eps[i].type == 1u || eps[i].type == 5u) ? ((uint32_t)eps[i].mps << 16) : 0u);
	}

	uint32_t *icc = (uint32_t *)(void *)input_ctx_entry(hc, 0u);
	icc[1] = add_flags;

	uint32_t *sc = (uint32_t *)(void *)input_ctx_entry(hc, 1u);
	sc[0] = ((uint32_t)dev->speed << 20) | ((uint32_t)max_dci << 27);
	sc[1] = ((uint32_t)dev->port_id << 16);

	hc_sync(hc, hc->dma_cpu + DMA_OFF_INPUT_CTX, 4096u, RXHCI_SYNC_TO_DEV);
	return submit_cmd(hc, hc->dma_addr + DMA_OFF_INPUT_CTX, 0u,
	    RXHCI_TRB_TYPE(RXHCI_TRB_CONFIG_EP) | RXHCI_TRB_SLOT(slot), NULL);
}

int
rxhci_release_slot(struct rxhci_state *hc, uint8_t slot)
{
	if (hc == NULL || slot == 0u || slot > RXHCI_MAX_DEV_SLOTS) {
		return -EINVAL;
	}
	int rc = 0;
	if (hc->running) {
		rc = submit_cmd(hc, 0ULL, 0u,
		    RXHCI_TRB_TYPE(RXHCI_TRB_DISABLE_SLOT) | RXHCI_TRB_SLOT(slot), NULL);
	}
	uint32_t s = (uint32_t)(slot - 1u);
	if (hc->dma_cpu != NULL && hc->dma_bytes >= RXHCI_DMA_BYTES) {
		uint64_t *dcbaa = (uint64_t *)(void *)(hc->dma_cpu + DMA_OFF_DCBAA);
		dcbaa[slot] = 0ULL;
		hc_sync(hc, &dcbaa[slot], sizeof(uint64_t), RXHCI_SYNC_TO_DEV);

		memset(hc->dma_cpu + DMA_OFF_DEV_CTX_BASE + (size_t)s * 4096u, 0, 4096u);
		hc_sync(hc, hc->dma_cpu + DMA_OFF_DEV_CTX_BASE + (size_t)s * 4096u, 4096u, RXHCI_SYNC_TO_DEV);

		memset(hc->dma_cpu + DMA_OFF_EP0_RING_BASE + (size_t)s * 4096u, 0, 4096u);
		memset(hc->dma_cpu + DMA_OFF_BIN_RING_BASE + (size_t)s * 4096u, 0, 4096u);
		memset(hc->dma_cpu + DMA_OFF_BOUT_RING_BASE + (size_t)s * 4096u, 0, 4096u);
		memset(hc->dma_cpu + DMA_OFF_INTR_RING_BASE + (size_t)s * 4096u, 0, 4096u);
		ring_init(&hc->ep0_ring[s], hc->dma_cpu, hc->dma_addr, DMA_OFF_EP0_RING_BASE + s * 4096u);
		ring_init(&hc->bulk_in_ring[s], hc->dma_cpu, hc->dma_addr, DMA_OFF_BIN_RING_BASE + s * 4096u);
		ring_init(&hc->bulk_out_ring[s], hc->dma_cpu, hc->dma_addr, DMA_OFF_BOUT_RING_BASE + s * 4096u);
		ring_init(&hc->intr_in_ring[s], hc->dma_cpu, hc->dma_addr, DMA_OFF_INTR_RING_BASE + s * 4096u);
		hc_sync(hc, hc->dma_cpu + DMA_OFF_EP0_RING_BASE + (size_t)s * 4096u, 4096u, RXHCI_SYNC_TO_DEV);
		hc_sync(hc, hc->dma_cpu + DMA_OFF_BIN_RING_BASE + (size_t)s * 4096u, 4096u, RXHCI_SYNC_TO_DEV);
		hc_sync(hc, hc->dma_cpu + DMA_OFF_BOUT_RING_BASE + (size_t)s * 4096u, 4096u, RXHCI_SYNC_TO_DEV);
		hc_sync(hc, hc->dma_cpu + DMA_OFF_INTR_RING_BASE + (size_t)s * 4096u, 4096u, RXHCI_SYNC_TO_DEV);
	}
	memset(&hc->devs[s], 0, sizeof(hc->devs[s]));
	return rc;
}

int
rxhci_enumerate_port(struct rxhci_state *hc, uint8_t port1, uint8_t *slot_out)
{
	if (hc == NULL || !hc->running || port1 == 0u || port1 > hc->max_ports) {
		return -EINVAL;
	}
	uint8_t speed = 0u;
	int rc = rxhci_port_reset(hc, port1, &speed);
	if (rc != 0) {
		return rc;
	}

	/* 1. Enable Slot Command */
	struct rxhci_trb ev;
	memset(&ev, 0, sizeof(ev));
	rc = submit_cmd(hc, 0ULL, 0u, RXHCI_TRB_TYPE(RXHCI_TRB_ENABLE_SLOT), &ev);
	if (rc != 0) {
		return rc;
	}
	uint8_t slot = (uint8_t)RXHCI_TRB_GET_SLOT(ev.control);
	if (slot == 0u || slot > RXHCI_MAX_DEV_SLOTS) {
		return -ENOMEM;
	}

	/* 2. Bind Output Device Context in DCBAA[slot] */
	uint64_t dev_ctx_dma = hc->dma_addr + DMA_OFF_DEV_CTX_BASE + (uint64_t)(slot - 1u) * 4096ULL;
	uint64_t *dcbaa = (uint64_t *)(void *)(hc->dma_cpu + DMA_OFF_DCBAA);
	dcbaa[slot] = dev_ctx_dma;
	hc_sync(hc, &dcbaa[slot], sizeof(uint64_t), RXHCI_SYNC_TO_DEV);

	/* 3. Build Input Context (Slot + EP0) and issue Address Device */
	memset(hc->dma_cpu + DMA_OFF_INPUT_CTX, 0, 4096u);
	uint32_t *icc = (uint32_t *)(void *)input_ctx_entry(hc, 0u);
	icc[1] = (1u << 0) | (1u << 1); /* A0 (Slot) + A1 (EP0) */

	uint32_t *sc = (uint32_t *)(void *)input_ctx_entry(hc, 1u);
	sc[0] = ((uint32_t)speed << 20) | (1u << 27); /* Context Entries = 1 */
	sc[1] = ((uint32_t)port1 << 16);

	uint16_t mps0 = default_ep0_mps(speed);
	uint32_t *ep0 = (uint32_t *)(void *)input_ctx_entry(hc, 2u);
	ep0[1] = (3u << 1) | (4u << 3) | ((uint32_t)mps0 << 16); /* CErr=3, Control Bidirectional */
	ep0[2] = (uint32_t)(hc->ep0_ring[slot - 1u].dma & 0xffffffffu) | 1u; /* DCS=1 */
	ep0[3] = (uint32_t)(hc->ep0_ring[slot - 1u].dma >> 32);
	ep0[4] = 8u; /* Average TRB Length = 8 */

	hc_sync(hc, hc->dma_cpu + DMA_OFF_INPUT_CTX, 4096u, RXHCI_SYNC_TO_DEV);
	rc = submit_cmd(hc, hc->dma_addr + DMA_OFF_INPUT_CTX, 0u,
	    RXHCI_TRB_TYPE(RXHCI_TRB_ADDRESS_DEV) | RXHCI_TRB_SLOT(slot), NULL);
	if (rc != 0) {
		(void)rxhci_release_slot(hc, slot);
		return rc;
	}

	struct rxhci_usb_dev_info *dev = &hc->devs[slot - 1u];
	memset(dev, 0, sizeof(*dev));
	dev->present = true;
	dev->slot_id = slot;
	dev->port_id = port1;
	dev->speed = speed;
	dev->ep0_mps = (uint8_t)(mps0 > 255u ? 255u : mps0);

	/* 4. GET_DESCRIPTOR (Device, 18 bytes) */
	uint8_t dev_desc[18];
	uint32_t got = 0u;
	memset(dev_desc, 0, sizeof(dev_desc));
	rc = rxhci_control_xfer(hc, slot, 0x80u, USB_REQ_GET_DESCRIPTOR,
	    (uint16_t)(USB_DESC_DEVICE << 8), 0u, sizeof(dev_desc), dev_desc, &got);
	if (rc != 0 || got < 18u) {
		int err = (rc != 0) ? rc : -EIO;
		(void)rxhci_release_slot(hc, slot);
		return err;
	}
	dev->dev_class = dev_desc[4];
	dev->dev_subclass = dev_desc[5];
	dev->dev_proto = dev_desc[6];
	dev->ep0_mps = dev_desc[7];
	dev->vid = (uint16_t)dev_desc[8] | ((uint16_t)dev_desc[9] << 8);
	dev->pid = (uint16_t)dev_desc[10] | ((uint16_t)dev_desc[11] << 8);

	/* 4b. Full-Speed devices that advertise bMaxPacketSize0 != 8 require Evaluate Context */
	if (speed == RXHCI_SPEED_FULL && dev->ep0_mps != 0u && dev->ep0_mps != mps0 && dev->ep0_mps <= 64u) {
		memset(hc->dma_cpu + DMA_OFF_INPUT_CTX, 0, 4096u);
		uint32_t *eicc = (uint32_t *)(void *)input_ctx_entry(hc, 0u);
		eicc[1] = (1u << 1); /* A1 = EP0 only */
		uint32_t *eep0 = (uint32_t *)(void *)input_ctx_entry(hc, 2u);
		eep0[1] = (3u << 1) | (4u << 3) | ((uint32_t)dev->ep0_mps << 16);
		hc_sync(hc, hc->dma_cpu + DMA_OFF_INPUT_CTX, 4096u, RXHCI_SYNC_TO_DEV);
		(void)submit_cmd(hc, hc->dma_addr + DMA_OFF_INPUT_CTX, 0u,
		    RXHCI_TRB_TYPE(RXHCI_TRB_EVAL_CTX) | RXHCI_TRB_SLOT(slot), NULL);
	}

	/* 5. GET_DESCRIPTOR (Configuration header 9 B -> full configuration <= 512 B) */
	uint8_t cfg_buf[512];
	memset(cfg_buf, 0, sizeof(cfg_buf));
	rc = rxhci_control_xfer(hc, slot, 0x80u, USB_REQ_GET_DESCRIPTOR,
	    (uint16_t)(USB_DESC_CONFIG << 8), 0u, 9u, cfg_buf, &got);
	if (rc == 0 && got >= 9u) {
		uint16_t total_len = (uint16_t)cfg_buf[2] | ((uint16_t)cfg_buf[3] << 8);
		if (total_len > sizeof(cfg_buf)) {
			total_len = (uint16_t)sizeof(cfg_buf);
		}
		if (total_len > 9u) {
			rc = rxhci_control_xfer(hc, slot, 0x80u, USB_REQ_GET_DESCRIPTOR,
			    (uint16_t)(USB_DESC_CONFIG << 8), 0u, total_len, cfg_buf, &got);
		}
		if (rc == 0 && got >= 9u) {
			rxhci_parse_config_descriptors(cfg_buf, got, dev);
		}
	}

	/* 6. Configure discovered endpoints + SET_CONFIGURATION */
	if (dev->config_val != 0u) {
		(void)configure_bulk_intr_eps(hc, dev);
		(void)rxhci_control_xfer(hc, slot, 0x00u, USB_REQ_SET_CONFIG,
		    dev->config_val, 0u, 0u, NULL, NULL);
	}

	if (slot_out != NULL) {
		*slot_out = slot;
	}
	return 0;
}

/* ========================================================================== */
/* USB Mass Storage BOT (Bulk-Only Transport) + SCSI Commands                 */
/* ========================================================================== */

static void
put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t
get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t
get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t
get_be64(const uint8_t *p)
{
	return ((uint64_t)get_be32(p) << 32) | (uint64_t)get_be32(p + 4u);
}

static int
msc_bot_cmd(struct rxhci_state *hc, uint8_t slot,
            const uint8_t *cdb, uint8_t cdb_len,
            bool data_in, void *data, uint32_t data_len)
{
	if (hc == NULL || slot == 0u || slot > RXHCI_MAX_DEV_SLOTS ||
	    cdb == NULL || cdb_len == 0u || cdb_len > 16u) {
		return -EINVAL;
	}
	struct rxhci_usb_dev_info *dev = &hc->devs[slot - 1u];
	if (!dev->present || !dev->has_msc || dev->msc_ep_in == 0u || dev->msc_ep_out == 0u) {
		return -ENODEV;
	}

	uint8_t cbw[31];
	memset(cbw, 0, sizeof(cbw));
	uint32_t tag = ++hc->cbw_tag;
	put_le32(cbw + 0, MSC_CBW_SIG);
	put_le32(cbw + 4, tag);
	put_le32(cbw + 8, data_len);
	cbw[12] = data_in ? MSC_CBW_FLAG_IN : MSC_CBW_FLAG_OUT;
	cbw[13] = 0u; /* LUN 0 */
	cbw[14] = cdb_len;
	memcpy(cbw + 15, cdb, cdb_len);

	uint32_t got = 0u;
	int rc = rxhci_bulk_xfer(hc, slot, dev->msc_ep_out, cbw, sizeof(cbw), &got);
	if (rc != 0 || got != sizeof(cbw)) {
		return rc != 0 ? rc : -EIO;
	}

	if (data_len > 0u) {
		uint8_t ep = data_in ? dev->msc_ep_in : dev->msc_ep_out;
		rc = rxhci_bulk_xfer(hc, slot, ep, data, data_len, &got);
		if (rc != 0) {
			return rc;
		}
	}

	uint8_t csw[13];
	memset(csw, 0, sizeof(csw));
	rc = rxhci_bulk_xfer(hc, slot, dev->msc_ep_in, csw, sizeof(csw), &got);
	if (rc != 0 || got != sizeof(csw)) {
		return rc != 0 ? rc : -EIO;
	}
	if (get_le32(csw + 0) != MSC_CSW_SIG || get_le32(csw + 4) != tag || csw[12] != 0u) {
		return -EIO;
	}
	return 0;
}

int
rxhci_msc_inquiry(struct rxhci_state *hc, uint8_t slot)
{
	uint8_t cdb[6] = { 0x12u, 0u, 0u, 0u, 36u, 0u };
	uint8_t resp[36];
	memset(resp, 0, sizeof(resp));
	int rc = msc_bot_cmd(hc, slot, cdb, sizeof(cdb), true, resp, sizeof(resp));
	if (rc != 0) {
		return rc;
	}
	struct rxhci_usb_dev_info *dev = &hc->devs[slot - 1u];
	memcpy(dev->msc_vendor, resp + 8, 8u);
	dev->msc_vendor[8] = '\0';
	memcpy(dev->msc_product, resp + 16, 16u);
	dev->msc_product[16] = '\0';
	return 0;
}

int
rxhci_msc_test_unit_ready(struct rxhci_state *hc, uint8_t slot)
{
	uint8_t cdb[6] = { 0x00u, 0u, 0u, 0u, 0u, 0u };
	return msc_bot_cmd(hc, slot, cdb, sizeof(cdb), false, NULL, 0u);
}

int
rxhci_msc_request_sense(struct rxhci_state *hc, uint8_t slot,
                        uint8_t *sense_key_out, uint8_t *asc_out)
{
	uint8_t cdb[6] = { 0x03u, 0u, 0u, 0u, 18u, 0u };
	uint8_t resp[18];
	memset(resp, 0, sizeof(resp));
	int rc = msc_bot_cmd(hc, slot, cdb, sizeof(cdb), true, resp, sizeof(resp));
	if (rc != 0) {
		return rc;
	}
	if (sense_key_out != NULL) {
		*sense_key_out = resp[2] & 0x0fu;
	}
	if (asc_out != NULL) {
		*asc_out = resp[12];
	}
	return 0;
}

int
rxhci_msc_bot_reset(struct rxhci_state *hc, uint8_t slot)
{
	if (hc == NULL || slot == 0u || slot > RXHCI_MAX_DEV_SLOTS) {
		return -EINVAL;
	}
	struct rxhci_usb_dev_info *dev = &hc->devs[slot - 1u];
	if (!dev->present || !dev->has_msc) {
		return -ENODEV;
	}
	/* Bulk-Only Mass Storage Reset (BOMSR) + CLEAR_FEATURE(ENDPOINT_HALT) on IN & OUT */
	int rc = rxhci_control_xfer(hc, slot, 0x21u, 0xffu, 0u, dev->msc_ifnum, 0u, NULL, NULL);
	if (rc != 0) {
		return rc;
	}
	if (dev->msc_ep_in != 0u) {
		(void)rxhci_control_xfer(hc, slot, 0x02u, USB_REQ_CLEAR_FEATURE, 0u, dev->msc_ep_in, 0u, NULL, NULL);
	}
	if (dev->msc_ep_out != 0u) {
		(void)rxhci_control_xfer(hc, slot, 0x02u, USB_REQ_CLEAR_FEATURE, 0u, dev->msc_ep_out, 0u, NULL, NULL);
	}
	return 0;
}

int
rxhci_msc_ready_wait(struct rxhci_state *hc, uint8_t slot, uint32_t max_retries)
{
	uint32_t tries = (max_retries == 0u) ? 1u : (max_retries > 8u ? 8u : max_retries);
	for (uint32_t i = 0u; i < tries; i++) {
		int rc = rxhci_msc_test_unit_ready(hc, slot);
		if (rc == 0) {
			return 0;
		}
		uint8_t sk = 0u, asc = 0u;
		if (rxhci_msc_request_sense(hc, slot, &sk, &asc) == 0 && (sk == 0x06u || sk == 0x02u)) {
			/* Unit Attention (0x06) or Becoming Ready (0x02): retry after brief settle */
			hc_delay(hc, 2000u);
			continue;
		}
		return rc;
	}
	return -EBUSY;
}

int
rxhci_msc_read_capacity16(struct rxhci_state *hc, uint8_t slot,
                          uint64_t *blocks_out, uint32_t *blk_size_out)
{
	/* SCSI Service Action In(16): 0x9E / SA 0x10 = READ CAPACITY(16), alloc 32 bytes */
	uint8_t cdb[16];
	memset(cdb, 0, sizeof(cdb));
	cdb[0] = 0x9eu;
	cdb[1] = 0x10u;
	cdb[13] = 32u;
	uint8_t resp[32];
	memset(resp, 0, sizeof(resp));
	int rc = msc_bot_cmd(hc, slot, cdb, sizeof(cdb), true, resp, sizeof(resp));
	if (rc != 0) {
		return rc;
	}
	uint64_t last_lba = get_be64(resp + 0);
	uint32_t blk_sz = get_be32(resp + 8);
	if (blk_sz == 0u || (blk_sz & 511u) != 0u || blk_sz > 4096u || last_lba == UINT64_MAX) {
		return -EIO;
	}
	struct rxhci_usb_dev_info *dev = &hc->devs[slot - 1u];
	dev->msc_blocks = last_lba + 1ULL;
	dev->msc_block_size = blk_sz;
	dev->msc_use_16 = true;
	if (blocks_out != NULL) {
		*blocks_out = dev->msc_blocks;
	}
	if (blk_size_out != NULL) {
		*blk_size_out = blk_sz;
	}
	return 0;
}

int
rxhci_msc_read_capacity10(struct rxhci_state *hc, uint8_t slot,
                          uint32_t *blocks_out, uint32_t *blk_size_out)
{
	uint8_t cdb[10] = { 0x25u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u };
	uint8_t resp[8];
	memset(resp, 0, sizeof(resp));
	int rc = msc_bot_cmd(hc, slot, cdb, sizeof(cdb), true, resp, sizeof(resp));
	if (rc != 0) {
		return rc;
	}
	uint32_t last_lba = get_be32(resp + 0);
	uint32_t blk_sz = get_be32(resp + 4);
	if (last_lba == 0xffffffffu) {
		/* SBC-3 >2 TiB drive: auto-upgrade to READ CAPACITY(16) without 32-bit overflow! */
		uint64_t blks64 = 0ULL;
		uint32_t bsz16 = 0u;
		rc = rxhci_msc_read_capacity16(hc, slot, &blks64, &bsz16);
		if (rc != 0) {
			return rc;
		}
		if (blocks_out != NULL) {
			*blocks_out = (blks64 > 0xffffffffULL) ? 0xffffffffu : (uint32_t)blks64;
		}
		if (blk_size_out != NULL) {
			*blk_size_out = bsz16;
		}
		return 0;
	}
	if (blk_sz == 0u || (blk_sz & 511u) != 0u || blk_sz > 4096u) {
		return -EIO;
	}
	struct rxhci_usb_dev_info *dev = &hc->devs[slot - 1u];
	dev->msc_blocks = (uint64_t)last_lba + 1ULL;
	dev->msc_block_size = blk_sz;
	dev->msc_use_16 = false;
	if (blocks_out != NULL) {
		*blocks_out = (uint32_t)dev->msc_blocks;
	}
	if (blk_size_out != NULL) {
		*blk_size_out = blk_sz;
	}
	return 0;
}

int
rxhci_msc_read10(struct rxhci_state *hc, uint8_t slot,
                 uint32_t lba, uint16_t blocks, void *buf, size_t buf_cap)
{
	if (hc == NULL || slot == 0u || slot > RXHCI_MAX_DEV_SLOTS || blocks == 0u || buf == NULL) {
		return -EINVAL;
	}
	struct rxhci_usb_dev_info *dev = &hc->devs[slot - 1u];
	uint32_t blk_sz = dev->msc_block_size ? dev->msc_block_size : 512u;
	uint64_t total = (uint64_t)blocks * (uint64_t)blk_sz;
	if (total > buf_cap || total > RXHCI_BOUNCE_BYTES) {
		return -EINVAL;
	}
	if (dev->msc_blocks != 0ULL && ((uint64_t)lba + (uint64_t)blocks > dev->msc_blocks)) {
		return -EINVAL;
	}
	uint8_t cdb[10];
	memset(cdb, 0, sizeof(cdb));
	cdb[0] = 0x28u; /* READ(10) */
	cdb[2] = (uint8_t)(lba >> 24);
	cdb[3] = (uint8_t)(lba >> 16);
	cdb[4] = (uint8_t)(lba >> 8);
	cdb[5] = (uint8_t)(lba & 0xffu);
	cdb[7] = (uint8_t)(blocks >> 8);
	cdb[8] = (uint8_t)(blocks & 0xffu);
	return msc_bot_cmd(hc, slot, cdb, sizeof(cdb), true, buf, (uint32_t)total);
}

int
rxhci_msc_read16(struct rxhci_state *hc, uint8_t slot,
                 uint64_t lba, uint16_t blocks, void *buf, size_t buf_cap)
{
	if (hc == NULL || slot == 0u || slot > RXHCI_MAX_DEV_SLOTS || blocks == 0u || buf == NULL) {
		return -EINVAL;
	}
	struct rxhci_usb_dev_info *dev = &hc->devs[slot - 1u];
	uint32_t blk_sz = dev->msc_block_size ? dev->msc_block_size : 512u;
	uint64_t total = (uint64_t)blocks * (uint64_t)blk_sz;
	if (total > buf_cap || total > RXHCI_BOUNCE_BYTES) {
		return -EINVAL;
	}
	if (dev->msc_blocks != 0ULL && (lba > dev->msc_blocks || (uint64_t)blocks > dev->msc_blocks - lba)) {
		return -EINVAL;
	}
	uint8_t cdb[16];
	memset(cdb, 0, sizeof(cdb));
	cdb[0] = 0x88u; /* READ(16) */
	cdb[2] = (uint8_t)(lba >> 56);
	cdb[3] = (uint8_t)(lba >> 48);
	cdb[4] = (uint8_t)(lba >> 40);
	cdb[5] = (uint8_t)(lba >> 32);
	cdb[6] = (uint8_t)(lba >> 24);
	cdb[7] = (uint8_t)(lba >> 16);
	cdb[8] = (uint8_t)(lba >> 8);
	cdb[9] = (uint8_t)(lba & 0xffu);
	cdb[12] = (uint8_t)(blocks >> 8);
	cdb[13] = (uint8_t)(blocks & 0xffu);
	return msc_bot_cmd(hc, slot, cdb, sizeof(cdb), true, buf, (uint32_t)total);
}

int
rxhci_uac2_select_streaming(struct rxhci_state *hc, uint8_t slot, bool enable)
{
	if (hc == NULL || !hc->running || slot == 0u || slot > RXHCI_MAX_DEV_SLOTS) {
		return -EINVAL;
	}
	struct rxhci_usb_dev_info *dev = &hc->devs[slot - 1u];
	if (!dev->present || !dev->has_uac2 || dev->uac2_as_alt == 0u) {
		return -ENODEV;
	}
	uint16_t alt = enable ? (uint16_t)dev->uac2_as_alt : 0u;
	return rxhci_control_xfer(hc, slot, 0x01u, USB_REQ_SET_INTERFACE,
	                          alt, dev->uac2_as_ifnum, 0u, NULL, NULL);
}

int
rxhci_msc_write10(struct rxhci_state *hc, uint8_t slot,
                  uint32_t lba, uint16_t blocks, const void *buf, size_t buf_len)
{
	if (hc == NULL || slot == 0u || slot > RXHCI_MAX_DEV_SLOTS || blocks == 0u || buf == NULL) {
		return -EINVAL;
	}
	/* Safety redline: hard write-protect when msc_readonly is set (default true) */
	if (hc->msc_readonly) {
		return -EROFS;
	}
	struct rxhci_usb_dev_info *dev = &hc->devs[slot - 1u];
	uint32_t blk_sz = dev->msc_block_size ? dev->msc_block_size : 512u;
	uint64_t total = (uint64_t)blocks * (uint64_t)blk_sz;
	if (total > buf_len || total > RXHCI_BOUNCE_BYTES) {
		return -EINVAL;
	}
	if (dev->msc_blocks != 0u && ((uint64_t)lba + (uint64_t)blocks > (uint64_t)dev->msc_blocks)) {
		return -EINVAL;
	}
	uint8_t cdb[10];
	memset(cdb, 0, sizeof(cdb));
	cdb[0] = 0x2au; /* WRITE(10) */
	cdb[2] = (uint8_t)(lba >> 24);
	cdb[3] = (uint8_t)(lba >> 16);
	cdb[4] = (uint8_t)(lba >> 8);
	cdb[5] = (uint8_t)(lba & 0xffu);
	cdb[7] = (uint8_t)(blocks >> 8);
	cdb[8] = (uint8_t)(blocks & 0xffu);
	return msc_bot_cmd(hc, slot, cdb, sizeof(cdb), false, (void *)(uintptr_t)buf, (uint32_t)total);
}

/* ========================================================================== */
/* USB HID Boot Keyboard & Boot Mouse Report Decoders                         */
/* ========================================================================== */

static bool
hid_key_in_report(const uint8_t rep[8], uint8_t key)
{
	for (uint32_t i = 2u; i < 8u; i++) {
		if (rep[i] == key) {
			return true;
		}
	}
	return false;
}

uint32_t
rxhci_hid_decode_boot_kbd(const uint8_t prev[8], const uint8_t cur[8],
                          struct rxhci_hid_event *out, uint32_t max_out)
{
	if (prev == NULL || cur == NULL || out == NULL || max_out == 0u) {
		return 0u;
	}
	/* Rollover / phantom state check (all 6 keys == 0x01 ErrorRollOver) */
	if (cur[2] == 0x01u && cur[3] == 0x01u) {
		return 0u;
	}
	uint32_t n = 0u;
	/* Released keys */
	for (uint32_t i = 2u; i < 8u && n < max_out; i++) {
		uint8_t k = prev[i];
		if (k >= 0x04u && !hid_key_in_report(cur, k)) {
			memset(&out[n], 0, sizeof(out[n]));
			out[n].type = RXHCI_HID_EVT_KEY_UP;
			out[n].usage = k;
			out[n].modifiers = cur[0];
			n++;
		}
	}
	/* Newly pressed keys */
	for (uint32_t i = 2u; i < 8u && n < max_out; i++) {
		uint8_t k = cur[i];
		if (k >= 0x04u && !hid_key_in_report(prev, k)) {
			memset(&out[n], 0, sizeof(out[n]));
			out[n].type = RXHCI_HID_EVT_KEY_DOWN;
			out[n].usage = k;
			out[n].modifiers = cur[0];
			n++;
		}
	}
	return n;
}

uint32_t
rxhci_hid_decode_boot_mouse(const uint8_t *rep, size_t len,
                            struct rxhci_hid_event *out, uint32_t max_out)
{
	if (rep == NULL || len < 3u || out == NULL || max_out == 0u) {
		return 0u;
	}
	uint32_t n = 0u;
	int8_t dx = (int8_t)rep[1];
	int8_t dy = (int8_t)rep[2];
	int8_t wh = (len >= 4u) ? (int8_t)rep[3] : 0;
	if ((dx != 0 || dy != 0 || wh != 0) && n < max_out) {
		memset(&out[n], 0, sizeof(out[n]));
		out[n].type = RXHCI_HID_EVT_MOUSE_MOVE;
		out[n].usage = rep[0];
		out[n].dx = dx;
		out[n].dy = dy;
		out[n].wheel = wh;
		n++;
	}
	if (n < max_out) {
		memset(&out[n], 0, sizeof(out[n]));
		out[n].type = RXHCI_HID_EVT_MOUSE_BTN;
		out[n].usage = rep[0];
		n++;
	}
	return n;
}

/* ========================================================================== */
int
rxhci_format_stats(const struct rxhci_state *hc, const struct rxhci_otg_preflight *pf,
                   char *dst, size_t cap)
{
	if (dst == NULL || cap < 64u) {
		return -EINVAL;
	}
	uint32_t running = (hc != NULL && hc->running) ? 1u : 0u;
	uint32_t halted = (hc != NULL && hc->initialized) ? (hc->halted_clean ? 1u : 0u) : 1u;
	uint32_t ports = (hc != NULL) ? (uint32_t)hc->max_ports : 0u;
	uint32_t noop = (hc != NULL) ? hc->noop_passed : 0u;
	uint32_t msc_ro = (hc != NULL && hc->initialized) ? (hc->msc_readonly ? 1u : 0u) :
	                  ((pf != NULL) ? (pf->msc_readonly ? 1u : 0u) : 1u);
	int32_t last_err = (hc != NULL) ? hc->last_err : 0;
	uint32_t active_slots = 0u, msc = 0u, hid = 0u, uac2 = 0u;
	if (hc != NULL && hc->initialized) {
		for (uint32_t i = 0u; i < RXHCI_MAX_DEV_SLOTS; i++) {
			if (!hc->devs[i].present) {
				continue;
			}
			active_slots++;
			if (hc->devs[i].has_msc) {
				msc++;
			}
			if (hc->devs[i].has_hid) {
				hid++;
			}
			if (hc->devs[i].has_uac2) {
				uac2++;
			}
		}
	}
	uint32_t dma_contig = (pf != NULL) ? (pf->dma_contig ? 1u : 0u) : 0u;
	uint32_t gsnpsid_ok = (pf != NULL) ? (pf->gsnpsid_ok ? 1u : 0u) : 0u;
	uint32_t usb2_lpm = (pf != NULL) ? (pf->usb2_lpm ? 1u : 0u) : 0u;
	uint32_t pmic_wr = (pf != NULL) ? pf->pmic_writes : 0u;
	const char *pf_str = "standby";
	if (pf != NULL) {
		if (pf->ready_for_otg) {
			pf_str = "ready";
		} else if (!pf->dma_contig || !pf->gsnpsid_ok || pf->usb2_lpm != 0u || !pf->msc_readonly) {
			pf_str = "blocked";
		}
	}
	return snprintf(dst, cap,
	    "running=%u halted=%u dma_contig=%u gsnpsid_ok=%u otg_preflight=%s "
	    "ports=%u active_slots=%u noop=%u msc=%u msc_ro=%u hid=%u uac2=%u "
	    "usb2_lpm=%u pmic_wr=%u err=%d",
	    running, halted, dma_contig, gsnpsid_ok, pf_str,
	    ports, active_slots, noop, msc, msc_ro, hid, uac2,
	    usb2_lpm, pmic_wr, last_err);
}

/* ========================================================================== */
/* XNU Kernel Glue (MMIO / Cache Sync / Static DMA / Read-Only /dev/rusb0)    */
/* ========================================================================== */

#ifdef KERNEL
static uint8_t rxhci_kern_dma[RXHCI_DMA_BYTES] __attribute__((aligned(4096)));
static struct rxhci_state rxhci_kern;
static LCK_GRP_DECLARE(rxhci_lck_grp, "redwood-xhci");
static LCK_MTX_DECLARE(rxhci_lock, &rxhci_lck_grp);
static bool rxhci_bdev_registered;
static uint8_t rxhci_msc_slot;

static uint32_t
kern_rd32(void *cookie, uint32_t off)
{
	vm_offset_t base = (vm_offset_t)(uintptr_t)cookie;
	uint32_t v = *(volatile uint32_t *)(base + off);
	__asm__ volatile ("dsb sy" ::: "memory");
	return v;
}

static void
kern_wr32(void *cookie, uint32_t off, uint32_t val)
{
	vm_offset_t base = (vm_offset_t)(uintptr_t)cookie;
	__asm__ volatile ("dsb sy" ::: "memory");
	*(volatile uint32_t *)(base + off) = val;
	__asm__ volatile ("dsb sy" ::: "memory");
}

static void
kern_delay_us(void *cookie, uint32_t us)
{
	(void)cookie;
	if (ml_get_interrupts_enabled()) {
		delay_for_interval(us, NSEC_PER_USEC);
	} else {
		uint64_t until;
		nanoseconds_to_absolutetime((uint64_t)us * NSEC_PER_USEC, &until);
		until += mach_absolute_time();
		while (mach_absolute_time() < until) {
			__asm__ volatile ("yield" ::: "memory");
		}
	}
}

static void
kern_barrier(void *cookie)
{
	(void)cookie;
	__asm__ volatile ("dsb sy" ::: "memory");
}

static void
kern_dma_sync(void *cookie, void *cpu, size_t bytes, enum rxhci_sync_dir dir)
{
	(void)cookie;
	uintptr_t start = ((uintptr_t)cpu) & ~(uintptr_t)63u;
	uintptr_t end = (((uintptr_t)cpu) + bytes + 63u) & ~(uintptr_t)63u;
	for (uintptr_t p = start; p < end; p += 64u) {
		if (dir == RXHCI_SYNC_TO_DEV) {
			__asm__ volatile ("dc cvac, %0" :: "r"(p) : "memory");
		} else {
			__asm__ volatile ("dc ivac, %0" :: "r"(p) : "memory");
		}
	}
	__asm__ volatile ("dsb sy" ::: "memory");
}

static bool
verify_static_dma_contig(uint64_t *pa_out)
{
	uint64_t base = (uint64_t)ml_static_vtop((vm_offset_t)(uintptr_t)rxhci_kern_dma);
	if ((base & 4095ULL) != 0ULL) {
		return false;
	}
	for (size_t off = 0u; off < sizeof(rxhci_kern_dma); off += 4096u) {
		uint64_t pa = (uint64_t)ml_static_vtop((vm_offset_t)(uintptr_t)(rxhci_kern_dma + off));
		if (pa != base + off) {
			return false;
		}
	}
	*pa_out = base;
	return true;
}

static int
rusb_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	lck_mtx_lock(&rxhci_lock);
	bool ready = (rxhci_msc_slot != 0u && rxhci_kern.running);
	lck_mtx_unlock(&rxhci_lock);
	return ready ? 0 : ENXIO;
}

static int
rusb_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return 0;
}

static void
rusb_strategy(struct buf *bp)
{
	if (!(buf_flags(bp) & B_READ)) {
		buf_seterror(bp, EROFS);
		buf_biodone(bp);
		return;
	}
	uint32_t count = buf_count(bp);
	daddr64_t blkno = buf_blkno(bp);
	if (count == 0u || count > RXHCI_BOUNCE_BYTES || blkno < 0) {
		buf_seterror(bp, EINVAL);
		buf_biodone(bp);
		return;
	}
	caddr_t data = NULL;
	if (buf_map(bp, &data) != 0 || data == NULL) {
		buf_seterror(bp, EIO);
		buf_biodone(bp);
		return;
	}
	lck_mtx_lock(&rxhci_lock);
	uint8_t slot = rxhci_msc_slot;
	int rc;
	if (slot == 0u || slot > RXHCI_MAX_DEV_SLOTS || !rxhci_kern.running) {
		rc = -ENXIO;
	} else {
		struct rxhci_usb_dev_info *di = &rxhci_kern.devs[slot - 1u];
		uint32_t bsz = di->msc_block_size ? di->msc_block_size : 512u;
		if ((count % bsz) != 0u) {
			rc = -EINVAL;
		} else if (di->msc_use_16 || (uint64_t)blkno >= 0x100000000ULL) {
			rc = rxhci_msc_read16(&rxhci_kern, slot, (uint64_t)blkno,
			    (uint16_t)(count / bsz), data, count);
		} else {
			rc = rxhci_msc_read10(&rxhci_kern, slot, (uint32_t)blkno,
			    (uint16_t)(count / bsz), data, count);
		}
	}
	lck_mtx_unlock(&rxhci_lock);
	buf_unmap(bp);
	if (rc != 0) {
		buf_seterror(bp, -rc);
	} else {
		buf_setresid(bp, 0);
	}
	buf_biodone(bp);
}

static int
rusb_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, __unused int fflag, __unused struct proc *p)
{
	int err = 0;
	lck_mtx_lock(&rxhci_lock);
	uint8_t slot = rxhci_msc_slot;
	if (slot == 0u || slot > RXHCI_MAX_DEV_SLOTS || !rxhci_kern.running) {
		lck_mtx_unlock(&rxhci_lock);
		return ENXIO;
	}
	struct rxhci_usb_dev_info *di = &rxhci_kern.devs[slot - 1u];
	uint32_t bsz = di->msc_block_size ? di->msc_block_size : 512u;
	switch (cmd) {
	case DKIOCGETBLOCKSIZE:
		*(uint32_t *)(void *)data = bsz;
		break;
	case DKIOCGETBLOCKCOUNT:
		*(uint64_t *)(void *)data = di->msc_blocks;
		break;
	case DKIOCISWRITABLE:
		*(uint32_t *)(void *)data = rxhci_kern.msc_readonly ? 0u : 1u;
		break;
	default:
		err = ENOTTY;
		break;
	}
	lck_mtx_unlock(&rxhci_lock);
	return err;
}

static int
rusb_psize(__unused dev_t dev)
{
	int ret = -1;
	lck_mtx_lock(&rxhci_lock);
	if (rxhci_msc_slot != 0u && rxhci_msc_slot <= RXHCI_MAX_DEV_SLOTS && rxhci_kern.running) {
		uint32_t bsz = rxhci_kern.devs[rxhci_msc_slot - 1u].msc_block_size;
		ret = (int)(bsz ? bsz : 512u);
	}
	lck_mtx_unlock(&rxhci_lock);
	return ret;
}

static const struct bdevsw rusb_bdevsw = {
	.d_open     = rusb_open,
	.d_close    = rusb_close,
	.d_strategy = rusb_strategy,
	.d_ioctl    = rusb_ioctl,
	.d_dump     = eno_dump,
	.d_psize    = rusb_psize,
	.d_type     = D_DISK,
};

static void
register_msc_bdev_once(void)
{
	if (rxhci_bdev_registered) {
		return;
	}
	int maj = bdevsw_add(-1, &rusb_bdevsw);
	if (maj >= 0 && devfs_make_node(makedev(maj, 0), DEVFS_BLOCK, UID_ROOT, GID_WHEEL, 0600, "rusb0") != NULL) {
		rxhci_bdev_registered = true;
		printf("redwood-xhci: registered read-only USB Mass Storage block device /dev/rusb0\n");
	}
}

int
redwood_xhci_kernel_start(void *mmio_va)
{
	if (mmio_va == NULL) {
		return -EINVAL;
	}
	uint64_t dma_pa = 0ULL;
	if (!verify_static_dma_contig(&dma_pa)) {
		printf("redwood-xhci: static DMA arena is not physically contiguous\n");
		return -ENOMEM;
	}
	lck_mtx_lock(&rxhci_lock);
	struct rxhci_ops ops = {
		.cookie   = mmio_va,
		.read32   = kern_rd32,
		.write32  = kern_wr32,
		.delay_us = kern_delay_us,
		.barrier  = kern_barrier,
		.dma_sync = kern_dma_sync,
	};
	int rc = rxhci_init(&rxhci_kern, &ops, rxhci_kern_dma, dma_pa, sizeof(rxhci_kern_dma));
	if (rc == 0) {
		rc = rxhci_noop_selftest(&rxhci_kern);
		if (rc != 0) {
			/* Never leave a live xHCI controller running if self-test fails. */
			rxhci_msc_slot = 0u;
			(void)rxhci_halt(&rxhci_kern);
		}
	}
	if (rc == 0) {
		uint32_t conn = 0u;
		(void)rxhci_scan_ports(&rxhci_kern, &conn);
		for (uint8_t p = 1u; p <= rxhci_kern.max_ports && p <= 32u; p++) {
			if ((conn & (1u << (p - 1u))) == 0u) {
				continue;
			}
			uint8_t slot = 0u;
			if (rxhci_enumerate_port(&rxhci_kern, p, &slot) == 0 && slot >= 1u && slot <= RXHCI_MAX_DEV_SLOTS) {
				struct rxhci_usb_dev_info *di = &rxhci_kern.devs[slot - 1u];
				printf("redwood-xhci: port %u -> slot %u vid=%04x pid=%04x speed=%u msc=%d hid=%d uac2=%d\n",
				    p, slot, di->vid, di->pid, di->speed, di->has_msc, di->has_hid, di->has_uac2);
				if (di->has_msc && rxhci_msc_slot == 0u) {
					if (rxhci_msc_inquiry(&rxhci_kern, slot) == 0 &&
					    rxhci_msc_ready_wait(&rxhci_kern, slot, 3u) == 0 &&
					    rxhci_msc_read_capacity10(&rxhci_kern, slot, NULL, NULL) == 0) {
						rxhci_msc_slot = slot;
						register_msc_bdev_once();
					}
				}
			}
		}
	}
	lck_mtx_unlock(&rxhci_lock);
	return rc;
}

int
redwood_xhci_kernel_stop(void)
{
	lck_mtx_lock(&rxhci_lock);
	if (rxhci_kern.initialized && rxhci_kern.running) {
		for (uint8_t s = 1u; s <= RXHCI_MAX_DEV_SLOTS; s++) {
			if (rxhci_kern.devs[s - 1u].present && rxhci_kern.devs[s - 1u].has_uac2) {
				(void)rxhci_uac2_select_streaming(&rxhci_kern, s, false);
			}
		}
	}
	rxhci_msc_slot = 0u;
	int rc = rxhci_kern.initialized ? rxhci_halt(&rxhci_kern) : 0;
	lck_mtx_unlock(&rxhci_lock);
	return rc;
}

void
redwood_xhci_kernel_quiesce(void)
{
	rxhci_msc_slot = 0u;
	if (rxhci_kern.initialized && rxhci_kern.running) {
		(void)rxhci_halt(&rxhci_kern);
	}
}

void
redwood_xhci_kernel_lock(void)
{
	lck_mtx_lock(&rxhci_lock);
}

void
redwood_xhci_kernel_unlock(void)
{
	lck_mtx_unlock(&rxhci_lock);
}

const struct rxhci_state *
redwood_xhci_kernel_state(void)
{
	return &rxhci_kern;
}

bool
redwood_xhci_kernel_dma_contig(void)
{
	uint64_t pa = 0ULL;
	return verify_static_dma_contig(&pa);
}
#endif /* KERNEL */
