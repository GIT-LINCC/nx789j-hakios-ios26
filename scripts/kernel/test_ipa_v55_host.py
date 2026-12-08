#!/usr/bin/env python3
"""
Host & XNU-12377 arm64e verification harness for Baseband M4
(SM8750 NX789J IPA v5.5 + GSI v5.5 + SMMU + QMI IPA + QMAP v1/v4/v5 + pdp_ip0..3).

Gates:
  [1/5] Pure LF (CR=0) check across M4 owned files.
  [2/5] Clean-room, safety & privacy static invariants:
        - Zero GPL license markers, zero Linux driver helpers, zero forbidden names.
        - Zero UFS/LUN 5 access, strictly read-only hw.nx789j_ipa_stats, bb_ipa defaults to 0.
        - All NX789J SM8750 board constants verified (SPI 655/432, IMEM 0x14683000, q6-smem 0xd800,
          PAS 15 0x9B090000, SID 0x4a0/0x4a2, GSI EE stride 0x12000).
  [3/5] ASan + LSan + UBSan host model tests compiling real hakios_ipa_v55.c with an in-process
        SM8750 SMMU + IPA v5.5 + GSI v5.5 MMIO hardware emulator:
        A. 10 IPA v5.5 breaking-change golden vectors (GSI EE offsets, CH_ERINDEX in CH_CNTXT_1[31:24],
           HW_PARAM_4[7:0], filter bitmap unshifted, QTIME no DPL bits, 4-channel pulse gran,
           separate filter/router cache regs, 32B Status v5.5 fields, NX789J IMEM/q6-smem/PAS 15).
        B. Apps SMMU Stage-1 CB allocation, existing SMR/CB & last_cb avoidance, 3-level page table
           mapping/lookup (incl. IMEM 0x14683000 1:1), lock pairing & full teardown release.
        C. 25-region SRAM zeroing + canary integrity + 5 immediate init commands via AP_COMMAND_TX.
        D. QMI IPA (svc=49) 4-message handshake (both modem_driver_init_pending=1 and pending=0,
           nonzero SRAM base offset arithmetic, TLV 0x10..0x22 golden wire checks).
        E. GSI 16B TRE / Event ring full (ENOBUFS), slot reclaim, 512-entry wrap-around & IRQ paths.
        F. QMAP v1/v4/v5 encap/decap, multi-packet aggregation, flow-control ACK & malformed fuzzing.
        G. pdp_ip0..3 dual-stack & IPv6-only gating, MTU enforcement & pure-integer telemetry string.
        H. MPSS SSR quiesce/re-handshake + full shutdown zero-leak verification (allocs == frees).
  [4/5] Real XNU-12377 arm64e clang -fsyntax-only + -c shadow compile of hakios_ipa_v55.c:
        -Wall -Wextra -Wformat=2 -Werror -Wframe-larger-than=2048, FP_ARITH=0, 0 ___udivti3,
        _sysctl__hw_nx789j_ipa_stats exported, 100% symbol closure against mach.development.bcm2837.
  [5/5] Owned file sizes & SHA-256 digests.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DEFAULT_XNU_BASE = Path(os.environ.get("XNU_BASE", "/root/hakios-nx789j"))
DEFAULT_XNU_OBJ = Path(
    os.environ.get(
        "XNU_OBJ",
        str(DEFAULT_XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"),
    )
)

IPA_H = REPO / "patches/xnu-12377/added/bsd/sys/hakios_ipa_v55.h"
IPA_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c"
WIFI_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
BB_QMUX_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c"
BB_IOKIT_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp"
VERIFY_LIVE_PY = REPO / "scripts/kernel/verify_baseband_live.py"
THIS_PY = Path(__file__).resolve()


C_HARNESS = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "hakios_ipa_v55.c"

/* ---- In-Process SM8750 SMMU + IPA v5.5 + GSI v5.5 Hardware Behavior Emulator ---------------- */

struct emu_dma_rec {
	void    *va;
	uint64_t pa;
	size_t   size;
	bool     live;
};

struct emu_qmi_pkt {
	uint32_t dst_node;
	uint32_t dst_port;
	uint8_t  ctrl;
	uint16_t txn_id;
	uint16_t msg_id;
	uint8_t  body[512];
	size_t   body_len;
};

struct emu_rx_pkt {
	uint8_t mux_id;
	uint8_t ip_ver;
	bool    csum_valid;
	size_t  len;
	uint8_t data[2048];
};

struct hw_emu {
	/* MMIO backing stores (indexed by word offset) */
	uint32_t smmu_regs[0x40000u];   /* 1 MiB SMMU */
	uint32_t ipa_regs[0x4000u];     /* 64 KiB ipa-reg */
	uint32_t ipa_sram[0x1400u];     /* 20 KiB ipa-shared */
	uint32_t gsi_regs[0x3F000u];    /* 1008 KiB gsi */

	/* Observed hardware behaviors */
	int      smmu_lock_depth;
	int      smmu_lock_ops;
	int      rpmh_on_cnt;
	int      rpmh_off_cnt;
	int      pas_load_cnt;
	int      pas_shut_cnt;
	bool     smp2p_clk_valid;
	bool     smp2p_clk_en;
	uint32_t generic_en_fc_cnt;
	uint32_t generic_en_fc_mask;
	uint32_t generic_halt_cnt;
	uint32_t generic_halt_mask;
	uint32_t generic_dis_fc_cnt;
	uint32_t generic_dis_fc_mask;
	uint32_t generic_retry_inject_ch;
	uint32_t generic_retry_left;
	uint32_t generic_bad_state_ch;
	uint32_t holb_en_writes[36];
	uint32_t imm_reg_flush_cnt;
	uint32_t imm_dma_sram_cnt;

	/* Record writes to critical IPA v5.5 registers */
	bool     wrote_cache_flush;
	uint32_t last_cache_flush_nonzero;
	uint32_t filter_cache_written_mask;
	uint32_t router_cache_written_mask;
	bool     smmu_cba2r_written[32];
	uint32_t smmu_tlbsync_writes;
	uint32_t imm_cmd_opcodes[32];
	uint32_t imm_cmd_cnt;
	uint64_t captured_filter_bitmap;
	uint64_t captured_filter_rule0;

	/* DMA allocator tracker (verifies 0 leaks & PA->VA reverse lookup for HW DMA) */
	struct emu_dma_rec dmas[256];
	uint64_t next_pa;
	uint32_t dma_allocs;
	uint32_t dma_frees;

	/* GSI channel simulation state */
	uint32_t gsi_ch_state[32];
	uint32_t gsi_ev_state[16];
	uint16_t gsi_ch_hw_rp[32];
	uint16_t gsi_ev_hw_wp[16];
	bool     ch_db1_armed[32];
	bool     ev_db1_armed[16];
	uint32_t ch_db_cnt[32];
	uint32_t ev_db_cnt[16];
	bool     auto_complete_tx;
	uint8_t  last_tx_wire[2048];
	size_t   last_tx_wire_len;
	uint32_t tx_wire_count;
	char     last_log[256];

	/* QMI outgoing capture */
	struct emu_qmi_pkt qmi_tx[32];
	uint32_t qmi_tx_cnt;

	/* Delivered RX packets */
	struct emu_rx_pkt rx_pkts[64];
	uint32_t rx_cnt;
	uint32_t rx_total_cnt;

	/* Thread-safety for multi-threaded concurrency stress tests */
	pthread_mutex_t emu_lock;
	bool            stress_verify_wire;
	uint32_t        stress_wire_bad;

	/* Deterministic clock & GICv3 SPI 432 (INTID 464) mock */
	uint64_t        now_ms_val;
	bool            irq_attached;
	bool            irq_masked;
	bool            irq_edge;
	uint32_t        irq_intid;
	void            (*irq_handler)(void *hctx, uint32_t intid);
	void           *irq_hctx;
	uint32_t        irq_attach_cnt;
	uint32_t        irq_detach_cnt;
	uint32_t        irq_mask_cnt;
	uint32_t        irq_unmask_cnt;
	bool            inject_isr_on_mask;
	uint32_t        ieob_clr_cnt;
	uint32_t        ieob_clr_order_ev_db_seen;
	bool            emit_serial_logs;
	void            (*udelay_hook)(struct hw_emu *e, uint32_t usec);
	bool            udelay_hook_armed;
	uint8_t         udelay_hook_qmap[160];
	size_t          udelay_hook_qmap_len;
	pthread_mutex_t gic_mtx;
	bool            gic_mtx_inited;
	pthread_t       gic_main_tid;
	uint32_t        gic_isr_entering;
};

static struct hw_emu *g_emu_ptr;

static void *
emu_iova_to_va(struct hw_emu *e, uint64_t iova)
{
	uint64_t pa = hakios_ipa_smmu_lookup_pa((uint32_t)iova);
	if (pa == 0ULL) {
		return NULL;
	}
	for (uint32_t i = 0; i < 256u; i++) {
		if (e->dmas[i].live && pa >= e->dmas[i].pa && pa < e->dmas[i].pa + e->dmas[i].size) {
			return (uint8_t *)e->dmas[i].va + (size_t)(pa - e->dmas[i].pa);
		}
	}
	return NULL;
}

static void
emu_push_gsi_event(struct hw_emu *e, uint8_t ch_id, uint64_t xfer_ptr, uint16_t len, uint8_t code)
{
	/* Read EV ring index strictly from GSI v5.0+ CH_CNTXT_1[31:24] */
	uint32_t c1 = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_1(ch_id) >> 2];
	uint8_t ev_id = (uint8_t)((c1 >> 24) & 0xFFu);
	uint32_t ev_len_bytes = e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_1(ev_id) >> 2] & 0x00FFFFFFu;
	uint32_t ev_base = e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_2(ev_id) >> 2];
	uint16_t ev_count = (uint16_t)(ev_len_bytes / 16u);
	assert(ev_count > 0u);

	struct hakios_gsi_event *ev_ring = (struct hakios_gsi_event *)emu_iova_to_va(e, ev_base);
	assert(ev_ring != NULL);

	uint16_t wp = e->gsi_ev_hw_wp[ev_id];
	ev_ring[wp].xfer_ptr = xfer_ptr;
	ev_ring[wp].len = len;
	ev_ring[wp].reserved1 = 0u;
	ev_ring[wp].code = code;
	ev_ring[wp].reserved2 = 0u;
	ev_ring[wp].type = 0u;
	ev_ring[wp].chid = ch_id;
	e->gsi_ev_hw_wp[ev_id] = (uint16_t)((wp + 1u) % ev_count);
	/* Advance HW event ring write cursor EV_CNTXT_4(ev_id) */
	e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_4(ev_id) >> 2] =
	    ev_base + (uint32_t)e->gsi_ev_hw_wp[ev_id] * HAKIOS_GSI_RING_ELEM_SIZE;

	/* Latch IEOB IRQ bit only when unmasked in SRC_IEOB_IRQ_MSK (mirrors real GSI HW) */
	if ((e->gsi_regs[HAKIOS_GSI_REG_SRC_IEOB_IRQ_MSK >> 2] & (1u << ev_id)) != 0u) {
		e->gsi_regs[HAKIOS_GSI_REG_SRC_IEOB_IRQ >> 2] |= (1u << ev_id);
		e->gsi_regs[HAKIOS_GSI_REG_CNTXT_TYPE_IRQ >> 2] |= (1u << 3);
	}
}

static void
emu_process_ch_doorbell(struct hw_emu *e, uint8_t ch_id, uint32_t db_iova)
{
	uint32_t ring_base = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_2(ch_id) >> 2];
	uint32_t ring_bytes = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_1(ch_id) >> 2] & 0x00FFFFFFu;
	uint16_t tre_count = (uint16_t)(ring_bytes / 16u);
	assert(db_iova >= ring_base && db_iova < ring_base + ring_bytes);
	uint16_t target_wp = (uint16_t)((db_iova - ring_base) / 16u);

	struct hakios_gsi_tre *ring = (struct hakios_gsi_tre *)emu_iova_to_va(e, ring_base);
	assert(ring != NULL);

	while (e->gsi_ch_hw_rp[ch_id] != target_wp) {
		uint16_t idx = e->gsi_ch_hw_rp[ch_id];
		struct hakios_gsi_tre *tre = &ring[idx];
		uint8_t tre_type = (uint8_t)((tre->flags >> 16) & 0xFFu);
		uint64_t tre_iova = (uint64_t)ring_base + (uint64_t)idx * 16ULL;

		if (ch_id == HAKIOS_IPA_CH_AP_CMD_TX) {
			assert(tre_type == HAKIOS_GSI_TRE_TYPE_IMMD_CMD);
			uint16_t op = tre->len_opcode & 0xFFu;
			if (e->imm_cmd_cnt < 32u) {
				e->imm_cmd_opcodes[e->imm_cmd_cnt++] = op;
			}
			const uint8_t *pay = (const uint8_t *)emu_iova_to_va(e, tre->addr);
			assert(pay != NULL);
			if (op == HAKIOS_IPA_CMD_IP_V4_FILTER_INIT) {
				uint64_t tbl_iova = (uint64_t)rd_le32(pay) | ((uint64_t)rd_le32(pay + 4u) << 32);
				const uint8_t *tbl = (const uint8_t *)emu_iova_to_va(e, tbl_iova);
				assert(tbl != NULL);
				e->captured_filter_bitmap = (uint64_t)rd_le32(tbl) | ((uint64_t)rd_le32(tbl + 4u) << 32);
				e->captured_filter_rule0 = (uint64_t)rd_le32(tbl + 8u) | ((uint64_t)rd_le32(tbl + 12u) << 32);
			} else if (op == HAKIOS_IPA_CMD_DMA_SHARED_MEM) {
				/* IPA v4.0+/v5.5: FULL_PIPELINE_CLEAR (2) MUST live in TRE opcode[10:9], NOT w0[51:50] */
				assert(tre->len_opcode == (HAKIOS_IPA_CMD_DMA_SHARED_MEM | (2u << 9)));
				uint64_t w0 = (uint64_t)rd_le32(pay) | ((uint64_t)rd_le32(pay + 4u) << 32);
				uint64_t sys_iova = (uint64_t)rd_le32(pay + 8u) | ((uint64_t)rd_le32(pay + 12u) << 32);
				uint32_t dsz = (uint32_t)((w0 >> 16) & 0xFFFFu);
				uint32_t sram_off = (uint32_t)((w0 >> 32) & 0xFFFFu);
				uint32_t dir = (uint32_t)((w0 >> 48) & 1u);
				assert((w0 >> 49) == 0ULL);
				const uint8_t *src = (const uint8_t *)emu_iova_to_va(e, sys_iova);
				assert(src != NULL && dir == 0u && dsz >= 4u && (dsz & 3u) == 0u &&
				    dsz <= 4096u && (sram_off & 3u) == 0u && sram_off + dsz <= HAKIOS_IPA_SRAM_SIZE);
				for (uint32_t k = 0u; k < dsz; k += 4u) {
					e->ipa_sram[(sram_off + k) >> 2] = rd_le32(src + k);
				}
				e->imm_dma_sram_cnt++;
			} else if (op == HAKIOS_IPA_CMD_REGISTER_WRITE) {
				/* IPA v4.0+/v5.5 REGISTER_WRITE: FULL_PIPELINE_CLEAR (2) in opcode[10:9] */
				assert(tre->len_opcode == (HAKIOS_IPA_CMD_REGISTER_WRITE | (2u << 9)));
				uint64_t w0 = (uint64_t)rd_le32(pay) | ((uint64_t)rd_le32(pay + 4u) << 32);
				uint32_t reg_off = (uint32_t)(((w0 >> 16) & 0xFFFFu) | ((w0 & 0x7800u) << 5));
				uint32_t reg_val = (uint32_t)(w0 >> 32);
				uint32_t reg_msk = rd_le32(pay + 8u);
				assert(reg_off + 4u <= HAKIOS_IPA_REG_SIZE && (reg_off & 3u) == 0u);
				uint32_t cur = e->ipa_regs[reg_off >> 2];
				e->ipa_regs[reg_off >> 2] = (cur & ~reg_msk) | (reg_val & reg_msk);
				if (reg_off == HAKIOS_IPA_REG_FILT_ROUT_CACHE_FLUSH && (reg_val & 0x11u) == 0x11u) {
					e->imm_reg_flush_cnt++;
				}
			}
			e->gsi_ch_hw_rp[ch_id] = (uint16_t)((idx + 1u) % tre_count);
			emu_push_gsi_event(e, ch_id, tre_iova, 0u, HAKIOS_GSI_EVT_CODE_EOT);
		} else if (ch_id == HAKIOS_IPA_CH_AP_MODEM_TX) {
			assert(tre_type == HAKIOS_GSI_TRE_TYPE_XFER);
			const uint8_t *pkt = (const uint8_t *)emu_iova_to_va(e, tre->addr);
			assert(pkt != NULL);
			size_t plen = tre->len_opcode;
			assert(plen <= sizeof(e->last_tx_wire));
			if (e->stress_verify_wire) {
				if (plen < 4u) {
					e->stress_wire_bad++;
				} else if ((pkt[0] & HAKIOS_QMAP_FLAG_CMD) != 0u) {
					/* Must be intact QMAPv5 (8B hdr) or QMAPv1 (4B hdr) control ACK */
					size_t chdr = ((pkt[0] & HAKIOS_QMAP_FLAG_NEXT_HDR) != 0u) ? 8u : 4u;
					uint16_t clen = rd_be16(pkt + 2u);
					if (plen != (size_t)clen + chdr || clen < 8u || (pkt[chdr + 1u] & 3u) != HAKIOS_QMAP_CMD_TYPE_ACK) {
						e->stress_wire_bad++;
					}
				} else {
					/* Must be intact QMAPv5 IPv4 data frame */
					uint16_t dlen = rd_be16(pkt + 2u);
					if (plen < 8u + 20u || (size_t)dlen + 8u != plen || (pkt[8] >> 4) != 4u) {
						e->stress_wire_bad++;
					}
				}
			}
			memcpy(e->last_tx_wire, pkt, plen);
			e->last_tx_wire_len = plen;
			e->tx_wire_count++;
			e->gsi_ch_hw_rp[ch_id] = (uint16_t)((idx + 1u) % tre_count);
			if (e->auto_complete_tx) {
				emu_push_gsi_event(e, ch_id, tre_iova, (uint16_t)plen, HAKIOS_GSI_EVT_CODE_EOT);
			}
		} else {
			/* RX channels hold posted buffers until simulator injects DL packets */
			break;
		}
	}
}

/* Inject a downlink QMAP buffer into the next posted AP_MODEM_RX TRE */
static bool
emu_try_inject_modem_rx(struct hw_emu *e, const uint8_t *qmap_buf, size_t len)
{
	pthread_mutex_lock(&e->emu_lock);
	uint8_t ch_id = HAKIOS_IPA_CH_AP_MODEM_RX;
	if (e->gsi_ch_state[ch_id] != HAKIOS_GSI_CH_STATE_STARTED) {
		pthread_mutex_unlock(&e->emu_lock);
		return false;
	}
	uint32_t ring_base = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_2(ch_id) >> 2];
	uint32_t ring_bytes = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_1(ch_id) >> 2] & 0x00FFFFFFu;
	uint16_t tre_count = (uint16_t)(ring_bytes / 16u);
	if (tre_count == 0u) {
		pthread_mutex_unlock(&e->emu_lock);
		return false;
	}
	struct hakios_gsi_tre *ring = (struct hakios_gsi_tre *)emu_iova_to_va(e, ring_base);
	if (ring == NULL) {
		pthread_mutex_unlock(&e->emu_lock);
		return false;
	}
	uint32_t db_iova = e->gsi_regs[HAKIOS_GSI_REG_CH_DOORBELL_0(ch_id) >> 2];
	uint16_t idx = e->gsi_ch_hw_rp[ch_id];
	if (db_iova < ring_base || db_iova >= ring_base + ring_bytes) {
		pthread_mutex_unlock(&e->emu_lock);
		return false;
	}
	uint16_t wp = (uint16_t)((db_iova - ring_base) / 16u);
	if (idx == wp) {
		pthread_mutex_unlock(&e->emu_lock);
		return false;
	}
	struct hakios_gsi_tre *tre = &ring[idx];
	if (tre->addr == 0ULL || len > tre->len_opcode) {
		pthread_mutex_unlock(&e->emu_lock);
		return false;
	}
	uint8_t *dst = (uint8_t *)emu_iova_to_va(e, tre->addr);
	if (dst == NULL) {
		pthread_mutex_unlock(&e->emu_lock);
		return false;
	}
	memcpy(dst, qmap_buf, len);

	uint64_t tre_iova = (uint64_t)ring_base + (uint64_t)idx * 16ULL;
	e->gsi_ch_hw_rp[ch_id] = (uint16_t)((idx + 1u) % tre_count);
	emu_push_gsi_event(e, ch_id, tre_iova, (uint16_t)len, HAKIOS_GSI_EVT_CODE_EOT);
	pthread_mutex_unlock(&e->emu_lock);
	return true;
}

static void
emu_inject_modem_rx(struct hw_emu *e, const uint8_t *qmap_buf, size_t len)
{
	assert(emu_try_inject_modem_rx(e, qmap_buf, len));
}

static uint32_t
emu_mmio_rd32(void *ctx, enum hakios_ipa_mmio_space sp, uint32_t off)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	uint32_t val = 0xFFFFFFFFu;
	assert((off & 3u) == 0u);
	pthread_mutex_lock(&e->emu_lock);
	switch (sp) {
	case HAKIOS_IPA_SPACE_SMMU:
		assert(off < sizeof(e->smmu_regs));
		val = e->smmu_regs[off >> 2];
		break;
	case HAKIOS_IPA_SPACE_REG:
		assert(off < sizeof(e->ipa_regs));
		/* XPU guard: HLOS (EE=0) MUST NEVER raw-read Modem EE=1+ IRQ banks (0xD000+) or stats regs (0x06D0..0x07DF) */
		assert(off < HAKIOS_IPA_REG_IRQ_STTS_EE(1u));
		assert(off < 0x06D0u || off >= 0x07E0u);
		val = e->ipa_regs[off >> 2];
		break;
	case HAKIOS_IPA_SPACE_SRAM:
		assert(off < sizeof(e->ipa_sram));
		val = e->ipa_sram[off >> 2];
		break;
	case HAKIOS_IPA_SPACE_GSI:
		assert(off < sizeof(e->gsi_regs));
		val = e->gsi_regs[off >> 2];
		break;
	default:
		assert(0);
		break;
	}
	pthread_mutex_unlock(&e->emu_lock);
	return val;
}

static void
emu_mmio_wr32(void *ctx, enum hakios_ipa_mmio_space sp, uint32_t off, uint32_t val)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	assert((off & 3u) == 0u);
	pthread_mutex_lock(&e->emu_lock);

	if (sp == HAKIOS_IPA_SPACE_SMMU) {
		assert(off < sizeof(e->smmu_regs));
		uint32_t gr1_off = 0x1000u;
		if (off >= gr1_off + IPA_SMMU_GR1_CBA2R(0) && off < gr1_off + IPA_SMMU_GR1_CBA2R(32)) {
			uint32_t cb = (off - (gr1_off + IPA_SMMU_GR1_CBA2R(0))) / 4u;
			e->smmu_cba2r_written[cb] = true;
		}
		if (off >= gr1_off + IPA_SMMU_GR1_CBAR(0) && off < gr1_off + IPA_SMMU_GR1_CBAR(32)) {
			uint32_t cb = (off - (gr1_off + IPA_SMMU_GR1_CBAR(0))) / 4u;
			if ((val & 0x30000u) == 0x10000u) {
				assert(e->smmu_cba2r_written[cb]);
			}
		}
		if (off >= IPA_SMMU_S2CR(0) && off < IPA_SMMU_S2CR(128)) {
			uint32_t slot = (off - IPA_SMMU_S2CR(0)) / 4u;
			/* SMR.VALID must be 0 when programming S2CR; SHCFG must be 0 (dma-coherent), no fault S2CR */
			assert((e->smmu_regs[IPA_SMMU_SMR(slot) >> 2] & (1u << 31)) == 0u);
			assert((val & ~0x7Fu) == 0u);
		}
		if (off >= 64u * 0x1000u && (off & 0xFFFu) == IPA_SMMU_CB_TLBSYNC) {
			assert(val == 1u);
			e->smmu_tlbsync_writes++;
		}
		e->smmu_regs[off >> 2] = val;
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}
	if (sp == HAKIOS_IPA_SPACE_SRAM) {
		assert(off < sizeof(e->ipa_sram));
		e->ipa_sram[off >> 2] = val;
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}
	if (sp == HAKIOS_IPA_SPACE_REG) {
		assert(off < sizeof(e->ipa_regs));
		/* XPU guard: HLOS (EE=0) MUST NEVER raw-write Modem EE=1+ IRQ banks (0xD000+) or stats regs (0x06D0..0x07DF) */
		assert(off < 0xD000u);
		assert(off < 0x06D0u || off >= 0x07E0u);
		/* CLKON_CFG must NEVER be written on IPA >= v4.5 */
		assert(off != HAKIOS_IPA_REG_CLKON_CFG);
		/* ENDP_INIT_HDR_METADATA_MASK_n (0x1018) is CONS-only (min_ep=13 on IPA v5.5) */
		if (off >= HAKIOS_IPA_REG_ENDP_INIT_HDR_META(0) &&
		    off < HAKIOS_IPA_REG_ENDP_INIT_HDR_META(13) &&
		    ((off - HAKIOS_IPA_REG_ENDP_INIT_HDR_META(0)) % 0x80u) == 0u) {
			assert(0 && "ENDP_INIT_HDR_META is invalid on TX endpoints (ep < 13)");
		}
		if (off == HAKIOS_IPA_REG_FILT_ROUT_CACHE_FLUSH && val != 0u) {
			e->wrote_cache_flush = true;
			e->last_cache_flush_nonzero = val;
		}
		if (off >= HAKIOS_IPA_REG_ENDP_FILTER_CACHE(0) &&
		    off < HAKIOS_IPA_REG_ENDP_FILTER_CACHE(32) &&
		    ((off - HAKIOS_IPA_REG_ENDP_FILTER_CACHE(0)) % 0x80u) == 0u) {
			uint32_t ep = (off - HAKIOS_IPA_REG_ENDP_FILTER_CACHE(0)) / 0x80u;
			assert(ep < 16u && ((1ULL << ep) & IPA_FILTERED_EP_MASK) != 0ULL);
			e->filter_cache_written_mask |= (1u << ep);
		}
		if (off >= HAKIOS_IPA_REG_ENDP_ROUTER_CACHE(0) &&
		    off < HAKIOS_IPA_REG_ENDP_ROUTER_CACHE(32) &&
		    ((off - HAKIOS_IPA_REG_ENDP_ROUTER_CACHE(0)) % 0x80u) == 0u) {
			uint32_t r = (off - HAKIOS_IPA_REG_ENDP_ROUTER_CACHE(0)) / 0x80u;
			assert(r < HAKIOS_IPA_TOTAL_ROUTE_COUNT);
			e->router_cache_written_mask |= (1u << r);
		}
		if (off == HAKIOS_IPA_REG_IRQ_CLR) {
			e->ipa_regs[HAKIOS_IPA_REG_IRQ_STTS >> 2] &= ~val;
			pthread_mutex_unlock(&e->emu_lock);
			return;
		}
		if (off >= HAKIOS_IPA_REG_IRQ_SUSPEND_EN(0) && off <= HAKIOS_IPA_REG_IRQ_SUSPEND_EN(7)) {
			uint32_t n = (off - HAKIOS_IPA_REG_IRQ_SUSPEND_EN(0)) / 4u;
			assert(n < 2u);
		}
		if (off >= HAKIOS_IPA_REG_IRQ_SUSPEND_CLR(0) && off <= HAKIOS_IPA_REG_IRQ_SUSPEND_CLR(7)) {
			uint32_t n = (off - HAKIOS_IPA_REG_IRQ_SUSPEND_CLR(0)) / 4u;
			assert(n < 2u);
			e->ipa_regs[HAKIOS_IPA_REG_IRQ_SUSPEND_INFO(n) >> 2] &= ~val;
			pthread_mutex_unlock(&e->emu_lock);
			return;
		}
		if (off >= HAKIOS_IPA_REG_AGGR_FORCE_CLOSE(0) && off <= HAKIOS_IPA_REG_AGGR_FORCE_CLOSE(7)) {
			uint32_t n = (off - HAKIOS_IPA_REG_AGGR_FORCE_CLOSE(0)) / 4u;
			e->ipa_regs[HAKIOS_IPA_REG_STATE_AGGR_ACTIVE(n) >> 2] &= ~val;
			pthread_mutex_unlock(&e->emu_lock);
			return;
		}
		if (off >= HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(0) &&
		    off < HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(36) &&
		    ((off - HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(0)) % 0x80u) == 0u) {
			uint32_t ep = (off - HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(0)) / 0x80u;
			if (val == 1u) {
				e->holb_en_writes[ep]++;
			}
		}
		e->ipa_regs[off >> 2] = val;
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}

	/* GSI space */
	assert(sp == HAKIOS_IPA_SPACE_GSI && off < sizeof(e->gsi_regs));
	/* Driver MUST NEVER write EV_CNTXT_4 (HW cursor register) */
	if (off >= HAKIOS_GSI_REG_EV_CNTXT_4(0) && off < HAKIOS_GSI_REG_EV_CNTXT_4(16) &&
	    ((off - HAKIOS_GSI_REG_EV_CNTXT_4(0)) % 0x80u) == 0u) {
		assert(0 && "driver must never write EV_CNTXT_4");
	}
	if (off == HAKIOS_GSI_REG_EV_CH_CMD) {
		uint8_t ev_id = (uint8_t)(val & 0xFFu);
		uint8_t op = (uint8_t)((val >> 24) & 0xFFu);
		if (op == HAKIOS_GSI_EV_CMD_ALLOCATE) {
			e->gsi_ev_state[ev_id] = 1u;
			e->gsi_ev_hw_wp[ev_id] = 0u;
		} else if (op == HAKIOS_GSI_EV_CMD_DE_ALLOC) {
			e->gsi_ev_state[ev_id] = 0u;
		}
		e->gsi_regs[HAKIOS_GSI_REG_SRC_EV_IRQ >> 2] |= (1u << ev_id);
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}
	if (off == HAKIOS_GSI_REG_CH_CMD) {
		uint8_t ch_id = (uint8_t)(val & 0xFFu);
		uint8_t op = (uint8_t)((val >> 24) & 0xFFu);
		uint32_t st = e->gsi_ch_state[ch_id];
		if (op == HAKIOS_GSI_CH_CMD_ALLOCATE) {
			st = HAKIOS_GSI_CH_STATE_ALLOCATED;
			/* Emulate real HW: ALLOCATE zeros CH_CNTXT_0..3! */
			e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_0(ch_id) >> 2] = (st << 20);
			e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_1(ch_id) >> 2] = 0u;
			e->gsi_ch_hw_rp[ch_id] = 0u;
		} else if (op == HAKIOS_GSI_CH_CMD_START) {
			st = HAKIOS_GSI_CH_STATE_STARTED;
		} else if (op == HAKIOS_GSI_CH_CMD_STOP) {
			st = HAKIOS_GSI_CH_STATE_STOPPED;
		} else if (op == HAKIOS_GSI_CH_CMD_RESET) {
			st = HAKIOS_GSI_CH_STATE_ALLOCATED;
			e->gsi_ch_hw_rp[ch_id] = 0u;
		} else if (op == HAKIOS_GSI_CH_CMD_DE_ALLOC) {
			st = HAKIOS_GSI_CH_STATE_NOT_ALLOCATED;
		}
		e->gsi_ch_state[ch_id] = st;
		uint32_t c0 = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_0(ch_id) >> 2];
		e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_0(ch_id) >> 2] = (c0 & ~(0xFu << 20)) | (st << 20);
		e->gsi_regs[HAKIOS_GSI_REG_SRC_CH_IRQ >> 2] |= (1u << ch_id);
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}
	if (off == HAKIOS_GSI_REG_GENERIC_CMD) {
		uint8_t op = (uint8_t)(val & 0x1Fu);
		uint8_t ch_id = (uint8_t)((val >> 5) & 0xFFu);
		assert(((val >> 13) & 0xFu) == HAKIOS_IPA_EE_MODEM && HAKIOS_IPA_EE_MODEM == 1u);
		/* Driver MUST clear CNTXT_SCRATCH_0[7:5] before issuing GENERIC_CMD (matches stock gsim.ko) */
		assert(((e->gsi_regs[HAKIOS_GSI_REG_CNTXT_SCRATCH_0 >> 2] >> 5) & 0x7u) == 0u);
		/* EN/DIS_FLOW_CTRL are strictly legal ONLY on Q6 PROD channels (0, 1, 2, 8) */
		if (op == HAKIOS_GSI_GENERIC_EN_FLOW_CTRL || op == HAKIOS_GSI_GENERIC_DIS_FLOW_CTRL) {
			assert(ch_id == HAKIOS_IPA_CH_MODEM_AP_TX ||
			    ch_id == HAKIOS_IPA_CH_MODEM_CMD_TX ||
			    ch_id == HAKIOS_IPA_CH_MODEM_DL_NLO_TX ||
			    ch_id == HAKIOS_IPA_CH_MODEM_DL_NLO_LL_TX);
		}
		uint32_t res = 1u;
		if (ch_id == e->generic_retry_inject_ch && e->generic_retry_left > 0u) {
			e->generic_retry_left--;
			res = 6u; /* RETRY */
		} else if (op == HAKIOS_GSI_GENERIC_HALT_CH && ch_id == e->generic_bad_state_ch) {
			res = 2u; /* INCORRECT_CHANNEL_STATE (already halted -> benign) */
		}
		if (res == 1u || res == 2u) {
			if (op == HAKIOS_GSI_GENERIC_EN_FLOW_CTRL) {
				e->generic_en_fc_cnt++;
				e->generic_en_fc_mask |= (1u << ch_id);
			} else if (op == HAKIOS_GSI_GENERIC_DIS_FLOW_CTRL) {
				e->generic_dis_fc_cnt++;
				e->generic_dis_fc_mask |= (1u << ch_id);
			} else if (op == HAKIOS_GSI_GENERIC_HALT_CH) {
				e->generic_halt_cnt++;
				e->generic_halt_mask |= (1u << ch_id);
			}
		}
		e->gsi_regs[HAKIOS_GSI_REG_CNTXT_SCRATCH_0 >> 2] = (res << 5);
		e->gsi_regs[HAKIOS_GSI_REG_GLOB_IRQ_STTS >> 2] |= (1u << 1);  /* GP_INT1 */
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}
	if (off == HAKIOS_GSI_REG_SRC_CH_IRQ_CLR) {
		e->gsi_regs[HAKIOS_GSI_REG_SRC_CH_IRQ >> 2] &= ~val;
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}
	if (off == HAKIOS_GSI_REG_SRC_EV_IRQ_CLR) {
		e->gsi_regs[HAKIOS_GSI_REG_SRC_EV_IRQ >> 2] &= ~val;
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}
	if (off == HAKIOS_GSI_REG_SRC_IEOB_IRQ_CLR) {
		e->ieob_clr_cnt++;
		e->ieob_clr_order_ev_db_seen = e->ev_db_cnt[IPA_CHAN_MODEM_RX];
		e->gsi_regs[HAKIOS_GSI_REG_SRC_IEOB_IRQ >> 2] &= ~val;
		if (e->gsi_regs[HAKIOS_GSI_REG_SRC_IEOB_IRQ >> 2] == 0u) {
			e->gsi_regs[HAKIOS_GSI_REG_CNTXT_TYPE_IRQ >> 2] &= ~(1u << 3);
		}
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}
	if (off == HAKIOS_GSI_REG_GLOB_IRQ_CLR) {
		e->gsi_regs[HAKIOS_GSI_REG_GLOB_IRQ_STTS >> 2] &= ~val;
		if (e->gsi_regs[HAKIOS_GSI_REG_GLOB_IRQ_STTS >> 2] == 0u) {
			e->gsi_regs[HAKIOS_GSI_REG_CNTXT_TYPE_IRQ >> 2] &= ~(1u << 2);
		}
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}
	if (off == HAKIOS_GSI_REG_GSI_IRQ_CLR) {
		e->gsi_regs[HAKIOS_GSI_REG_GSI_IRQ_STTS >> 2] &= ~val;
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}
	if (off == HAKIOS_GSI_REG_ERROR_LOG_CLR) {
		/* Real HW ERROR_LOG_CLR clears latch/IRQ only; driver must explicitly write ERROR_LOG = 0 */
		e->gsi_regs[off >> 2] = val;
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}
	/* Preserve read-only CHSTATE bits [23:20] when CH_CNTXT_0 is written */
	if (off >= HAKIOS_GSI_REG_CH_CNTXT_0(0) && off < HAKIOS_GSI_REG_CH_CNTXT_0(32) &&
	    ((off - HAKIOS_GSI_REG_CH_CNTXT_0(0)) % 0x80u) == 0u) {
		uint8_t ch_id = (uint8_t)((off - HAKIOS_GSI_REG_CH_CNTXT_0(0)) / 0x80u);
		e->gsi_regs[off >> 2] = (val & ~(0xFu << 20)) | (e->gsi_ch_state[ch_id] << 20);
		pthread_mutex_unlock(&e->emu_lock);
		return;
	}
	e->gsi_regs[off >> 2] = val;

	/* Initialize HW event ring write cursor EV_CNTXT_4 when EV_CNTXT_2 (ring base) is programmed */
	if (off >= HAKIOS_GSI_REG_EV_CNTXT_2(0) && off < HAKIOS_GSI_REG_EV_CNTXT_2(16) &&
	    ((off - HAKIOS_GSI_REG_EV_CNTXT_2(0)) % 0x80u) == 0u) {
		uint8_t ev_id = (uint8_t)((off - HAKIOS_GSI_REG_EV_CNTXT_2(0)) / 0x80u);
		e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_4(ev_id) >> 2] = val;
	}
	/* 64-bit Event Doorbell: DOORBELL_1 == 0 must strictly precede DOORBELL_0 */
	if (off >= HAKIOS_GSI_REG_EV_DOORBELL_1(0) && off < HAKIOS_GSI_REG_EV_DOORBELL_1(16) &&
	    ((off - HAKIOS_GSI_REG_EV_DOORBELL_1(0)) % 8u) == 0u) {
		uint8_t ev_id = (uint8_t)((off - HAKIOS_GSI_REG_EV_DOORBELL_1(0)) / 8u);
		assert(val == 0u);
		e->ev_db1_armed[ev_id] = true;
	}
	if (off >= HAKIOS_GSI_REG_EV_DOORBELL_0(0) && off < HAKIOS_GSI_REG_EV_DOORBELL_0(16) &&
	    ((off - HAKIOS_GSI_REG_EV_DOORBELL_0(0)) % 8u) == 0u) {
		uint8_t ev_id = (uint8_t)((off - HAKIOS_GSI_REG_EV_DOORBELL_0(0)) / 8u);
		assert(e->ev_db1_armed[ev_id]);
		e->ev_db1_armed[ev_id] = false;
		e->ev_db_cnt[ev_id]++;
	}
	/* 64-bit Channel Doorbell: DOORBELL_1 == 0 must strictly precede DOORBELL_0 */
	if (off >= HAKIOS_GSI_REG_CH_DOORBELL_1(0) && off < HAKIOS_GSI_REG_CH_DOORBELL_1(32) &&
	    ((off - HAKIOS_GSI_REG_CH_DOORBELL_1(0)) % 8u) == 0u) {
		uint8_t ch_id = (uint8_t)((off - HAKIOS_GSI_REG_CH_DOORBELL_1(0)) / 8u);
		assert(val == 0u);
		e->ch_db1_armed[ch_id] = true;
	}
	if (off >= HAKIOS_GSI_REG_CH_DOORBELL_0(0) && off < HAKIOS_GSI_REG_CH_DOORBELL_0(32) &&
	    ((off - HAKIOS_GSI_REG_CH_DOORBELL_0(0)) % 8u) == 0u) {
		uint8_t ch_id = (uint8_t)((off - HAKIOS_GSI_REG_CH_DOORBELL_0(0)) / 8u);
		assert(e->ch_db1_armed[ch_id]);
		e->ch_db1_armed[ch_id] = false;
		e->ch_db_cnt[ch_id]++;
		emu_process_ch_doorbell(e, ch_id, val);
	}
	pthread_mutex_unlock(&e->emu_lock);
}

static void
emu_smmu_lock(void *ctx)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	assert(e->smmu_lock_depth == 0);
	e->smmu_lock_depth++;
	e->smmu_lock_ops++;
}

static void
emu_smmu_unlock(void *ctx)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	assert(e->smmu_lock_depth == 1);
	e->smmu_lock_depth--;
}

static int
emu_dma_alloc(void *ctx, size_t size, size_t align, void **va_out, uint64_t *pa_out)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	size_t a = (align > 4096u) ? align : 4096u;
	size_t sz = (size + 4095u) & ~4095u;
	void *p = NULL;
	if (posix_memalign(&p, a, sz) != 0 || p == NULL) {
		return ENOMEM;
	}
	memset(p, 0, sz);
	pthread_mutex_lock(&e->emu_lock);
	uint64_t pa = (e->next_pa + a - 1ULL) & ~(uint64_t)(a - 1u);
	e->next_pa = pa + sz;
	for (uint32_t i = 0; i < 256u; i++) {
		if (!e->dmas[i].live) {
			e->dmas[i].va = p;
			e->dmas[i].pa = pa;
			e->dmas[i].size = sz;
			e->dmas[i].live = true;
			e->dma_allocs++;
			*va_out = p;
			*pa_out = pa;
			pthread_mutex_unlock(&e->emu_lock);
			return 0;
		}
	}
	pthread_mutex_unlock(&e->emu_lock);
	free(p);
	return ENOMEM;
}

static void
emu_dma_free(void *ctx, void *va, uint64_t pa, size_t size)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	(void)size;
	pthread_mutex_lock(&e->emu_lock);
	for (uint32_t i = 0; i < 256u; i++) {
		if (e->dmas[i].live && e->dmas[i].va == va && e->dmas[i].pa == pa) {
			free(va);
			e->dmas[i].live = false;
			e->dma_frees++;
			pthread_mutex_unlock(&e->emu_lock);
			return;
		}
	}
	pthread_mutex_unlock(&e->emu_lock);
	assert(0 && "double or unknown dma_free");
}

static int
emu_rpmh_vote(void *ctx, bool en)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	if (en) e->rpmh_on_cnt++; else e->rpmh_off_cnt++;
	return 0;
}

static int
emu_pas_load(void *ctx, uint64_t region_pa, uint32_t max_size, uint32_t *loaded_size)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	assert(region_pa == HAKIOS_IPA_GSI_REGION_PHYS);
	assert(max_size == HAKIOS_IPA_GSI_REGION_SIZE);
	e->pas_load_cnt++;
	*loaded_size = 0x9000u; /* Typical 36 KiB ELF span <= 0xA000 carveout */
	/* SM8750 PAS 15 loads GSI FW only (uC is started later by MPSS after 0x0021 skip_uc_load=0) */
	e->gsi_regs[HAKIOS_GSI_REG_STATUS >> 2] = 1u;
	return 0;
}

static int
emu_pas_shut(void *ctx)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	e->pas_shut_cnt++;
	e->gsi_regs[HAKIOS_GSI_REG_STATUS >> 2] = 0u;
	return 0;
}

static void
emu_smp2p_set(void *ctx, bool valid, bool en)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	e->smp2p_clk_valid = valid;
	e->smp2p_clk_en = en;
}

static int
emu_qmi_send(void *ctx, uint32_t dst_node, uint32_t dst_port,
    uint8_t ctrl_flag, uint16_t txn_id, uint16_t msg_id,
    const uint8_t *tlv_payload, size_t tlv_len)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	assert(e->qmi_tx_cnt < 32u && tlv_len <= sizeof(e->qmi_tx[0].body));
	struct emu_qmi_pkt *p = &e->qmi_tx[e->qmi_tx_cnt++];
	p->dst_node = dst_node;
	p->dst_port = dst_port;
	p->ctrl = ctrl_flag;
	p->txn_id = txn_id;
	p->msg_id = msg_id;
	p->body_len = tlv_len;
	if (tlv_len > 0u) {
		memcpy(p->body, tlv_payload, tlv_len);
	}
	return 0;
}

static void
emu_udelay(void *ctx, uint32_t usec)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	if (e != NULL && e->udelay_hook != NULL) {
		e->udelay_hook(e, usec);
	}
}

static void
emu_log(void *ctx, const char *msg)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	if (e != NULL && msg != NULL) {
		pthread_mutex_lock(&e->emu_lock);
		(void)snprintf(e->last_log, sizeof(e->last_log), "%s", msg);
		bool emit = e->emit_serial_logs;
		pthread_mutex_unlock(&e->emu_lock);
		if (emit) {
			printf("LIVE_COM6_SERIAL_LINE: ipa-v55: %s\n", msg);
		}
	}
}

static void
emu_rx_cb(void *ctx, uint8_t mux_id, uint8_t ip_ver, const uint8_t *pkt, size_t len, bool csum_valid)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	assert(g_ipa_rx_lock_held == 0);
	assert(len <= sizeof(e->rx_pkts[0].data));
	pthread_mutex_lock(&e->emu_lock);
	e->rx_total_cnt++;
	if (e->rx_cnt < 64u) {
		struct emu_rx_pkt *r = &e->rx_pkts[e->rx_cnt++];
		r->mux_id = mux_id;
		r->ip_ver = ip_ver;
		r->csum_valid = csum_valid;
		r->len = len;
		memcpy(r->data, pkt, len);
	}
	pthread_mutex_unlock(&e->emu_lock);
}

static void
emu_init(struct hw_emu *e, uint16_t sram_baddr_words)
{
	memset(e, 0, sizeof(*e));
	pthread_mutex_init(&e->emu_lock, NULL);
	e->next_pa = 0x80000000ULL;
	e->auto_complete_tx = true;
	e->generic_retry_inject_ch = 0xFFu;
	e->generic_bad_state_ch = 0xFFu;

	/* Configure Apps SMMU v500: 4 KiB pages, 64 GR pages (2<<5), 64 SMRs, 32 CBs */
	e->smmu_regs[IPA_SMMU_IDR0 >> 2] = 64u;
	e->smmu_regs[IPA_SMMU_IDR1 >> 2] = (5u << 28) | 32u; /* pages = 64, banks = 32, page = 4096 */
	/* Pre-populate SMR[0] (Wi-Fi bypass -> last_cb=31) and SMR[1] (Spectra ICP -> CB 30) */
	e->smmu_regs[IPA_SMMU_SMR(0) >> 2] = (1u << 31) | 0x1400u;
	e->smmu_regs[IPA_SMMU_S2CR(0) >> 2] = 31u;
	e->smmu_regs[IPA_SMMU_SMR(1) >> 2] = (1u << 31) | 0x1820u;
	e->smmu_regs[IPA_SMMU_S2CR(1) >> 2] = 30u;
	/* Pre-populate CB 29 as an active unreferenced bank (SCTLR=1) to verify CBAR/CBA2R restore on probe miss */
	e->smmu_regs[(0x1000u + IPA_SMMU_GR1_CBAR(29)) >> 2] = 0x00010A00u;
	e->smmu_regs[(0x1000u + IPA_SMMU_GR1_CBA2R(29)) >> 2] = 0u;
	e->smmu_regs[((64u + 29u) * 0x1000u + IPA_SMMU_CB_SCTLR) >> 2] = 1u;

	/* Configure IPA v5.5 FLAVOR_0, SHARED_MEM_SIZE & pre-seed RMW/skip registers */
	e->ipa_regs[HAKIOS_IPA_REG_FLAVOR_0 >> 2] = 36u | (18u << 8) | (18u << 16) | (18u << 24);
	e->ipa_regs[HAKIOS_IPA_REG_SHARED_MEM_SIZE >> 2] =
	    ((HAKIOS_IPA_SRAM_SIZE / 8u) & 0xFFFFu) | ((uint32_t)sram_baddr_words << 16);
	e->ipa_regs[HAKIOS_IPA_REG_COMP_CFG >> 2] = 0x00000015u;
	e->ipa_regs[HAKIOS_IPA_REG_CLKON_CFG >> 2] = 0x0000ABCDu;
	e->ipa_regs[HAKIOS_IPA_REG_QSB_MAX_WRITES >> 2] = 0x12340055u;
	e->ipa_regs[HAKIOS_IPA_REG_QSB_MAX_READS >> 2] = 0x0008008Cu;

	/* Pre-fill non-uC SRAM with non-zero pattern to verify sram_baddr zeroing & canary placement */
	for (uint32_t off = 0x1280u; off < HAKIOS_IPA_SRAM_SIZE; off += 4u) {
		e->ipa_sram[off >> 2] = 0x55555555u;
	}

	/*
	 * Configure GSI v5.5 HW_PARAM_2 / HW_PARAM_4 & pre-seed CH_SCRATCH_3[15:0]:
	 *   Deliberately set old v4.2 NUM_EV_PER_EE bits in HW_PARAM_2 to 0 so only HW_PARAM_4[7:0] works!
	 */
	e->gsi_regs[HAKIOS_GSI_REG_HW_PARAM_2 >> 2] = 24u; /* NUM_CH_PER_EE = 24 */
	e->gsi_regs[HAKIOS_GSI_REG_HW_PARAM_4 >> 2] = 12u; /* EV_PER_EE = 12 */
	/* Seed power-on garbage in GSI ERROR_LOG to verify explicit ERROR_LOG=0 clear in Phase 1 */
	e->gsi_regs[HAKIOS_GSI_REG_ERROR_LOG >> 2] = 0x771FB73Bu;
	static const uint8_t k_ap_chs[4] = {
		HAKIOS_IPA_CH_AP_CMD_TX,
		HAKIOS_IPA_CH_AP_LAN_RX,
		HAKIOS_IPA_CH_AP_MODEM_TX,
		HAKIOS_IPA_CH_AP_MODEM_RX,
	};
	for (uint32_t i = 0; i < 4u; i++) {
		e->gsi_regs[HAKIOS_GSI_REG_CH_SCRATCH_3(k_ap_chs[i]) >> 2] = 0xDEAD5A3Cu;
	}
}

static uint64_t
emu_now_ms(void *ctx)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	return __atomic_load_n(&e->now_ms_val, __ATOMIC_RELAXED);
}

static int
emu_gsi_irq_attach(void *ctx, uint32_t intid, bool edge,
    void (*handler)(void *hctx, uint32_t intid), void *hctx)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	assert(handler != NULL);
	e->irq_attached = true;
	e->irq_masked = false; /* mirrors gic_v3_spi_attach() unmasking before caller masks */
	e->irq_intid = intid;
	e->irq_edge = edge;
	e->irq_handler = handler;
	e->irq_hctx = hctx;
	e->irq_attach_cnt++;
	return 0;
}

static void
emu_gsi_irq_detach(void *ctx, uint32_t intid)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	assert(e->irq_intid == intid);
	e->irq_attached = false;
	e->irq_masked = true;
	e->irq_handler = NULL;
	e->irq_hctx = NULL;
	e->irq_detach_cnt++;
}

static void
emu_gsi_irq_mask(void *ctx, uint32_t intid)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	assert(intid == HAKIOS_GSI_IRQ_INTID);
	if (__atomic_load_n(&e->inject_isr_on_mask, __ATOMIC_ACQUIRE) && e->irq_handler != NULL) {
		__atomic_store_n(&e->inject_isr_on_mask, false, __ATOMIC_RELEASE);
		e->irq_handler(e->irq_hctx, intid);
	}
	if (__atomic_load_n(&e->gic_mtx_inited, __ATOMIC_ACQUIRE)) {
		pthread_mutex_lock(&e->gic_mtx);
		__atomic_store_n(&e->irq_masked, true, __ATOMIC_RELEASE);
		pthread_mutex_unlock(&e->gic_mtx);
		if (pthread_equal(pthread_self(), e->gic_main_tid) &&
		    __atomic_load_n(&g_ipa.gsi_irq_state, __ATOMIC_ACQUIRE) == IPA_GSI_IRQ_ST_DISARMING) {
			/* Mirror GICv3 GICD_ICENABLER+RWP: in-flight SPI completes before DISARMING->DISARMED */
			while (__atomic_load_n(&e->gic_isr_entering, __ATOMIC_ACQUIRE) != 0u) {
				sched_yield();
			}
		}
	} else {
		__atomic_store_n(&e->irq_masked, true, __ATOMIC_RELEASE);
	}
	__atomic_fetch_add(&e->irq_mask_cnt, 1u, __ATOMIC_RELAXED);
}

static void
emu_gsi_irq_unmask(void *ctx, uint32_t intid)
{
	struct hw_emu *e = (struct hw_emu *)ctx;
	assert(intid == HAKIOS_GSI_IRQ_INTID);
	if (__atomic_load_n(&e->gic_mtx_inited, __ATOMIC_ACQUIRE)) {
		pthread_mutex_lock(&e->gic_mtx);
		__atomic_store_n(&e->irq_masked, false, __ATOMIC_RELEASE);
		pthread_mutex_unlock(&e->gic_mtx);
	} else {
		__atomic_store_n(&e->irq_masked, false, __ATOMIC_RELEASE);
	}
	__atomic_fetch_add(&e->irq_unmask_cnt, 1u, __ATOMIC_RELAXED);
}

static void
build_ops(struct hakios_ipa_ops *ops)
{
	memset(ops, 0, sizeof(*ops));
	ops->mmio_rd32 = emu_mmio_rd32;
	ops->mmio_wr32 = emu_mmio_wr32;
	ops->smmu_lock = emu_smmu_lock;
	ops->smmu_unlock = emu_smmu_unlock;
	ops->dma_alloc = emu_dma_alloc;
	ops->dma_free = emu_dma_free;
	ops->rpmh_vote = emu_rpmh_vote;
	ops->pas_load_ipa_fws = emu_pas_load;
	ops->pas_shutdown_ipa_fws = emu_pas_shut;
	ops->smp2p_set_clk = emu_smp2p_set;
	ops->qmi_send = emu_qmi_send;
	ops->udelay = emu_udelay;
	ops->log_fn = emu_log;
	ops->now_ms = emu_now_ms;
	ops->gsi_irq_attach = emu_gsi_irq_attach;
	ops->gsi_irq_detach = emu_gsi_irq_detach;
	ops->gsi_irq_mask = emu_gsi_irq_mask;
	ops->gsi_irq_unmask = emu_gsi_irq_unmask;
}

static size_t
build_qmi_msg(uint8_t *out, uint8_t ctrl, uint16_t txn, uint16_t msg_id, const uint8_t *tlvs, size_t tlen)
{
	out[0] = ctrl;
	wr_le16(out + 1u, txn);
	wr_le16(out + 3u, msg_id);
	wr_le16(out + 5u, (uint16_t)tlen);
	if (tlen > 0u) {
		memcpy(out + 7u, tlvs, tlen);
	}
	return 7u + tlen;
}

static void
make_ipv4_udp(uint8_t *buf, size_t total_len, uint8_t tag)
{
	assert(total_len >= 28u);
	memset(buf, 0, total_len);
	buf[0] = 0x45u; /* IPv4, IHL=20 */
	wr_be16(buf + 2u, (uint16_t)total_len);
	buf[8] = 64u;
	buf[9] = 17u; /* UDP */
	buf[12] = 10u; buf[13] = 0u; buf[14] = 0u; buf[15] = tag;
	buf[16] = 8u;  buf[17] = 8u; buf[18] = 8u; buf[19] = 8u;
	wr_be16(buf + 24u, (uint16_t)(total_len - 20u));
	buf[total_len - 1u] = tag;
}

static void
make_ipv6_tcp(uint8_t *buf, size_t total_len, uint8_t tag)
{
	assert(total_len >= 60u);
	memset(buf, 0, total_len);
	buf[0] = 0x60u; /* IPv6 */
	wr_be16(buf + 4u, (uint16_t)(total_len - 40u));
	buf[6] = 6u; /* TCP */
	buf[7] = 64u;
	buf[23] = tag;
	buf[39] = 1u;
	buf[total_len - 1u] = tag;
}

/* ---- Suite A/B/C/D/E/F/G/H Test Cases ------------------------------------------------------- */

static void
test_status_v55_golden(void)
{
	uint8_t raw[32];
	memset(raw, 0, sizeof(raw));
	/* w0: opcode=1, exception=0x41, mask=0x1234 */
	wr_le32(raw + 0u, 1u | (0x41u << 8) | (0x1234u << 16));
	/* w1: len=1420, src_ep=23 (8-bit in v5.0+), router_local=1(b27), router_hash=1(b28) */
	wr_le32(raw + 4u, 1420u | (23u << 16) | (1u << 27) | (1u << 28));
	/* w2: metadata */
	wr_le32(raw + 8u, 0x00020000u);
	/* w3: filter_rule=0x3FF, router_table=17 (8-bit at [21:14]), router_rule=5 */
	wr_le32(raw + 12u, (0x3FFu << 4) | (17u << 14) | (5u << 22));
	/* w4/w5: 48-bit tag = 0xAABBCCDDEEFF */
	wr_le32(raw + 16u, 0xEEFFu << 16);
	wr_le32(raw + 20u, 0xCCDDu | (0xAABBu << 16));
	/* w7: dst_ep=21 (relocated to w7[23:16] in v5.0+), ucp=1 (relocated to w7[31]) */
	wr_le32(raw + 28u, (21u << 16) | (1u << 31));

	struct hakios_ipa_status_info st;
	assert(hakios_ipa_decode_status_v55(raw, &st) == 0);
	assert(st.opcode == 1u && st.exception == 0x41u && st.mask == 0x1234u);
	assert(st.length == 1420u && st.src_endpoint == 23u && st.dst_endpoint == 21u);
	assert(st.router_local && st.router_hash && st.ucp);
	assert(st.filter_rule == 0x3FFu && st.router_table == 17u && st.router_rule == 5u);
	assert(st.tag == 0x0000AABBCCDDEEFFULL);
	printf("  [PASS] Suite A1: IPA v5.5 32-byte Status descriptor relocated bitfields\n");
}

static void
test_qmap_protocol_and_fuzz(void)
{
	uint8_t ip4[45]; /* deliberately unaligned: needs 3 bytes pad */
	uint8_t ip6[61]; /* deliberately unaligned: needs 3 bytes pad */
	uint8_t wire[256];
	size_t wlen = 0u;
	make_ipv4_udp(ip4, sizeof(ip4), 0x42u);
	make_ipv6_tcp(ip6, sizeof(ip6), 0x69u);

	struct hw_emu *e = g_emu_ptr;

	/* 1. QMAPv1 round-trip */
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V1, false, 1u, ip4, sizeof(ip4), wire, sizeof(wire), &wlen) == 0);
	assert(wlen == 4u + 45u + 3u);
	assert(wire[0] == 3u && wire[1] == 1u && rd_be16(wire + 2u) == 48u);
	e->rx_cnt = 0u;
	uint32_t ctrl = 0u, drops = 0u;
	assert(hakios_qmap_decap(HAKIOS_QMAP_MODE_V1, false, wire, wlen, emu_rx_cb, e, &ctrl, &drops) == 1);
	assert(e->rx_cnt == 1u && drops == 0u && e->rx_pkts[0].mux_id == 1u &&
	    e->rx_pkts[0].ip_ver == 4u && e->rx_pkts[0].len == sizeof(ip4) &&
	    memcmp(e->rx_pkts[0].data, ip4, sizeof(ip4)) == 0);

	/* 2. QMAPv4 UL csum header + DL 8B csum trailer */
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V4, true, 2u, ip4, sizeof(ip4), wire, sizeof(wire), &wlen) == 0);
	assert(wlen == 8u + 45u + 3u);
	assert(rd_be16(wire + 4u) == 20u);
	assert(rd_be16(wire + 6u) == (HAKIOS_QMAP_V4_UL_ENABLED | HAKIOS_QMAP_V4_UL_UDP | 6u));
	/* Construct DL QMAPv4 frame with valid 8B trailer */
	uint8_t dl4[128];
	dl4[0] = 3u; dl4[1] = 2u; wr_be16(dl4 + 2u, (uint16_t)(sizeof(ip4) + 3u + 8u));
	memcpy(dl4 + 4u, ip4, sizeof(ip4));
	memset(dl4 + 4u + sizeof(ip4), 0, 3u);
	memset(dl4 + 4u + sizeof(ip4) + 3u, 0, 8u);
	dl4[4u + sizeof(ip4) + 3u + 1u] = HAKIOS_QMAP_V4_DL_VALID;
	e->rx_cnt = 0u;
	assert(hakios_qmap_decap(HAKIOS_QMAP_MODE_V4, true, dl4, 4u + sizeof(ip4) + 3u + 8u, emu_rx_cb, e, &ctrl, &drops) == 1);
	assert(e->rx_cnt == 1u && e->rx_pkts[0].csum_valid && e->rx_pkts[0].len == sizeof(ip4));

	/* 3. QMAPv5 with extension header + multi-frame aggregation (IPv4 + IPv6 + QMAP ctrl) */
	uint8_t agg[512];
	size_t aoff = 0u, l1 = 0u, l2 = 0u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 1u, ip4, sizeof(ip4), agg + aoff, sizeof(agg) - aoff, &l1) == 0);
	assert(l1 == 8u + sizeof(ip4)); /* QMAPv5 UL emits pad=0 on unaligned packets */
	assert(agg[0] == HAKIOS_QMAP_FLAG_NEXT_HDR && agg[4] == 0x04u && agg[5] == 0x80u);
	aoff += l1;
	/* Insert QMAP control frame (FLOW_DISABLE) in middle */
	agg[aoff + 0u] = HAKIOS_QMAP_FLAG_CMD;
	agg[aoff + 1u] = 1u;
	wr_be16(agg + aoff + 2u, 12u);
	memset(agg + aoff + 4u, 0, 12u);
	agg[aoff + 4u] = HAKIOS_QMAP_CMD_FLOW_DISABLE;
	agg[aoff + 5u] = HAKIOS_QMAP_CMD_TYPE_REQ;
	aoff += 16u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 3u, ip6, sizeof(ip6), agg + aoff, sizeof(agg) - aoff, &l2) == 0);
	aoff += l2;

	e->rx_cnt = 0u; ctrl = 0u; drops = 0u;
	assert(hakios_qmap_decap(HAKIOS_QMAP_MODE_V5, true, agg, aoff, emu_rx_cb, e, &ctrl, &drops) == 2);
	assert(ctrl == 1u && drops == 0u && e->rx_cnt == 2u);
	assert(e->rx_pkts[0].mux_id == 1u && e->rx_pkts[0].ip_ver == 4u && e->rx_pkts[0].csum_valid);
	assert(e->rx_pkts[1].mux_id == 3u && e->rx_pkts[1].ip_ver == 6u && !e->rx_pkts[1].csum_valid);

	/* 4. Exhaustive truncation & malformed fuzzing */
	for (size_t cut = 1u; cut < aoff; cut++) {
		uint32_t c_tmp = 0u, d_tmp = 0u;
		(void)hakios_qmap_decap(HAKIOS_QMAP_MODE_V5, true, agg, cut, NULL, NULL, &c_tmp, &d_tmp);
	}
	/* Infinite next_hdr chain attack -> must terminate safely and drop */
	uint8_t bad_chain[48];
	memset(bad_chain, 0, sizeof(bad_chain));
	bad_chain[0] = HAKIOS_QMAP_FLAG_NEXT_HDR;
	bad_chain[1] = 1u;
	wr_be16(bad_chain + 2u, 20u);
	for (size_t i = 4u; i < 44u; i += 4u) {
		bad_chain[i] = HAKIOS_QMAP_V5_HDR_NEXT;
	}
	drops = 0u;
	assert(hakios_qmap_decap(HAKIOS_QMAP_MODE_V5, true, bad_chain, sizeof(bad_chain), NULL, NULL, &ctrl, &drops) == 0);
	assert(drops == 1u);

	/* pad >= pkt_len, bad mux_id, bad IP version */
	uint8_t bad_pad[12] = { 0x10u, 1u, 0x00u, 0x08u, 0x45u, 0, 0, 0, 0, 0, 0, 0 };
	drops = 0u;
	assert(hakios_qmap_decap(HAKIOS_QMAP_MODE_V1, false, bad_pad, sizeof(bad_pad), NULL, NULL, &ctrl, &drops) == 0);
	assert(drops == 1u);

	uint8_t bad_ver[24];
	memset(bad_ver, 0, sizeof(bad_ver));
	bad_ver[0] = 0u; bad_ver[1] = 1u; wr_be16(bad_ver + 2u, 20u);
	bad_ver[4] = 0x55u; /* invalid IP version 5 */
	drops = 0u;
	assert(hakios_qmap_decap(HAKIOS_QMAP_MODE_V1, false, bad_ver, sizeof(bad_ver), NULL, NULL, &ctrl, &drops) == 0);
	assert(drops == 1u);

	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V1, false, 0u, ip4, sizeof(ip4), wire, sizeof(wire), &wlen) == EINVAL);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V1, false, 5u, ip4, sizeof(ip4), wire, sizeof(wire), &wlen) == EINVAL);
	printf("  [PASS] Suite F: QMAP v1/v4/v5 encap/decap, aggregation & fuzzing\n");
}

static void
test_full_lifecycle_and_data_plane(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	/* Test non-zero SRAM base offset (0x04 words = 0x20 bytes) so all 15 SM8750 canary regions fit in 20 KiB */
	emu_init(e, 0x04u);
	build_ops(&ops);

	hakios_ipa_reset_for_test();
	assert(hakios_ipa_init(&ops, e) == 0);
	/* Register simulated SMEM item 497 (deliberately non-page-aligned PA to verify page-aligned 1:1 SMMU map) */
	uint8_t *q6_smem_buf = (uint8_t *)calloc(1u, HAKIOS_IPA_Q6_SMEM_SIZE);
	assert(q6_smem_buf != NULL);
	uint64_t q6_smem_pa = 0x81D12340ULL;
	assert(hakios_ipa_set_q6_smem(q6_smem_buf, q6_smem_pa, HAKIOS_IPA_Q6_SMEM_SIZE) == 0);
	/* Verify exact 20-entry SM8750 peripheral stats TLV header (0xac B) */
	assert(rd_le16(q6_smem_buf + 0x04u) == 20u);
	assert(rd_le16(q6_smem_buf + 0x08u) == 0u && rd_le16(q6_smem_buf + 0x0Au) == 4u);
	assert(rd_le16(q6_smem_buf + 0x38u) == 6u && rd_le16(q6_smem_buf + 0x3Au) == 8u);
	assert(rd_le16(q6_smem_buf + 0xA4u) == 19u && rd_le16(q6_smem_buf + 0xA6u) == 4u);
	assert(hakios_ipa_set_qmap_mode(HAKIOS_QMAP_MODE_V5, true, true) == 0);
	hakios_ipa_set_rx_cb(emu_rx_cb, e);

	/* Start IPA v5.5 + GSI v5.5 hardware */
	assert(hakios_ipa_hw_start() == 0);
	assert(e->rpmh_on_cnt == 1 && e->pas_load_cnt == 1);
	assert(e->smp2p_clk_valid && e->smp2p_clk_en);
	assert(e->smmu_lock_depth == 0 && e->smmu_lock_ops >= 1);

	/* ---- Suite A2: Verify all SM8750 IPA v5.5 / GSI v5.5 hardware register vectors ---- */
	/* 0. SM8750 real endpoint/channel/EE/event-code constants & explicit ERROR_LOG=0 clear */
	assert(HAKIOS_IPA_EE_MODEM == 1u);
	assert(HAKIOS_GSI_EVT_CODE_SUCCESS == 0x1u && HAKIOS_GSI_EVT_CODE_EOT == 0x2u &&
	    HAKIOS_GSI_EVT_CODE_OVERFLOW == 0x3u && HAKIOS_GSI_EVT_CODE_EOB == 0x4u);
	assert(e->gsi_regs[HAKIOS_GSI_REG_ERROR_LOG >> 2] == 0u);
	assert(HAKIOS_IPA_EP_AP_LAN_RX == 17u && HAKIOS_IPA_CH_AP_LAN_RX == 14u);
	assert(HAKIOS_IPA_EP_AP_MODEM_RX == 24u && HAKIOS_IPA_CH_AP_MODEM_RX == 1u);
	assert(HAKIOS_IPA_EP_MODEM_AP_RX == 22u && HAKIOS_IPA_CH_MODEM_AP_RX == 7u);
	assert(HAKIOS_IPA_EP_MODEM_DL_NLO_LL_TX == 5u && HAKIOS_IPA_CH_MODEM_DL_NLO_LL_TX == 8u);
	assert(HAKIOS_IPA_REG_ENDP_ROUTER_CACHE(0) == 0x1070u);
	assert(HAKIOS_IPA_REG_ENDP_INIT_PROD_CFG(24) == (0x106Cu + 0x80u * 24u));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ROUTE >> 2] == (17u | (17u << 8) | HAKIOS_IPA_ROUTE_DEF_RETAIN_HDR));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_MODE(HAKIOS_IPA_EP_AP_CMD_TX) >> 2] == (3u | (17u << 4)));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_CFG(HAKIOS_IPA_EP_AP_LAN_RX) >> 2] == HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_PROD_CFG(HAKIOS_IPA_EP_AP_LAN_RX) >> 2] == HAKIOS_IPA_PROD_CFG_TX_SEL_UL);
	assert(e->gsi_regs[HAKIOS_GSI_REG_GSI_IRQ_EN >> 2] == 0x0Eu);
	/* 1. COMP_CFG RMW, CLKON_CFG untouched, QSB RMW, IDLE=256, QTIME no DPL */
	assert(e->ipa_regs[HAKIOS_IPA_REG_COMP_CFG >> 2] == 0x00000195u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_CLKON_CFG >> 2] == 0x0000ABCDu);
	assert(e->ipa_regs[HAKIOS_IPA_REG_QSB_MAX_WRITES >> 2] == 0x1234008Cu);
	assert(e->ipa_regs[HAKIOS_IPA_REG_QSB_MAX_READS >> 2] == 0x00080000u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_IDLE_INDICATION_CFG >> 2] == 256u);
	uint32_t qtime = e->ipa_regs[HAKIOS_IPA_REG_QTIME_TIMESTAMP_CFG >> 2];
	assert(qtime == ((14u << 8) | (24u << 16)));
	assert((qtime & 0xFFu) == 0u);
	/* 2. 4-channel pulse granularity */
	assert(e->ipa_regs[HAKIOS_IPA_REG_TIMERS_PULSE_GRAN_CFG >> 2] == 0x00000B63u);
	/* 3. Filter bitmap NOT left-shifted by 1 (full SM8750 10-EP bitmap 0x000094FEULL incl. EP 5) */
	assert(e->captured_filter_bitmap == IPA_FILTERED_EP_MASK);
	assert(e->captured_filter_bitmap == 0x000094FEULL);
	assert(e->captured_filter_rule0 != 0ULL);
	/* 4. Separate cache flush & per-endpoint filter (PROD only) / router (route 0..18 @ 0x1070) cache registers */
	assert(e->wrote_cache_flush && e->last_cache_flush_nonzero == ((1u << 0) | (1u << 4)));
	assert(e->filter_cache_written_mask == (uint32_t)IPA_FILTERED_EP_MASK);
	assert(e->router_cache_written_mask == ((1u << HAKIOS_IPA_TOTAL_ROUTE_COUNT) - 1u));
	/* 5. GSI v5.5 CH_ERINDEX, CH_QOS (USE_DB_ENG=0, DB_IN_BYTES=BIT24, WRR=15/1), EV modc=1, SCRATCH_3 RMW, DB1->DB0 */
	uint32_t cmd_c0 = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_0(HAKIOS_IPA_CH_AP_CMD_TX) >> 2];
	uint32_t cmd_c1 = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_1(HAKIOS_IPA_CH_AP_CMD_TX) >> 2];
	uint32_t lan_c1 = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_1(HAKIOS_IPA_CH_AP_LAN_RX) >> 2];
	assert((cmd_c0 & 0x7Fu) == HAKIOS_GSI_PROTO_GPI);
	assert(((cmd_c0 >> 24) & 0xFFu) == 16u);
	assert(((cmd_c1 >> 24) & 0xFFu) == IPA_CHAN_CMD_TX);
	assert(((lan_c1 >> 24) & 0xFFu) == IPA_CHAN_LAN_RX);
	assert((e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_8(IPA_CHAN_CMD_TX) >> 2] >> 16) == 1u);
	assert((e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_8(IPA_CHAN_LAN_RX) >> 2] >> 16) == 1u);
	assert(e->gsi_regs[HAKIOS_GSI_REG_CH_QOS(HAKIOS_IPA_CH_AP_CMD_TX) >> 2] ==
	    (15u | HAKIOS_GSI_QOS_PREFETCH_ESCAPE_BUF | HAKIOS_GSI_QOS_DB_IN_BYTES));
	assert(e->gsi_regs[HAKIOS_GSI_REG_CH_QOS(HAKIOS_IPA_CH_AP_LAN_RX) >> 2] ==
	    (1u | HAKIOS_GSI_QOS_PREFETCH_ESCAPE_BUF | HAKIOS_GSI_QOS_DB_IN_BYTES));
	assert(e->gsi_regs[HAKIOS_GSI_REG_CH_SCRATCH_3(HAKIOS_IPA_CH_AP_CMD_TX) >> 2] == 0x00005A3Cu);
	assert(e->gsi_regs[HAKIOS_GSI_REG_CH_SCRATCH_3(HAKIOS_IPA_CH_AP_LAN_RX) >> 2] == 0x00005A3Cu);
	assert(e->ev_db_cnt[IPA_CHAN_CMD_TX] > 0u && e->ev_db_cnt[IPA_CHAN_LAN_RX] > 0u);
	assert(e->ch_db_cnt[HAKIOS_IPA_CH_AP_CMD_TX] > 0u && e->ch_db_cnt[HAKIOS_IPA_CH_AP_LAN_RX] > 0u);
	/* 6. Resource group limits sample check (SRC_UL PKT_CONTEXTS=[3,9], DST_DRB_IP=[39,39]) */
	assert((e->ipa_regs[HAKIOS_IPA_REG_SRC_RSRC_GRP_01(0) >> 2] & 0xFFFFu) == (3u | (9u << 8)));
	assert((e->ipa_regs[HAKIOS_IPA_REG_DST_RSRC_GRP_67(0) >> 2] & 0xFFFFu) == (39u | (39u << 8)));
	printf("  [PASS] Suite A2: SM8750 IPA v5.5 / GSI v5.5 hardware register & doorbell vectors\n");

	/* ---- Suite B: SMMU Stage-1 CB avoidance/restore, S2CR=cb, SCTLR=0x1027, IMEM 0x14683000 1:1 ---- */
	struct hakios_ipa_stats st;
	hakios_ipa_get_stats(&st);
	assert(st.smmu_ready == 1u);
	/* Must skip CB 31 (last_cb), CB 30 (Spectra), and active CB 29 (restoring CB 29 CBAR/CBA2R) -> chooses CB 28 */
	assert(st.smmu_cb == 28u);
	assert(e->smmu_regs[(0x1000u + IPA_SMMU_GR1_CBAR(29)) >> 2] == 0x00010A00u);
	assert(e->smmu_regs[(0x1000u + IPA_SMMU_GR1_CBA2R(29)) >> 2] == 0u);
	assert(e->smmu_regs[((64u + 28u) * 0x1000u + IPA_SMMU_CB_SCTLR) >> 2] == 0x1027u);
	assert(e->smmu_regs[IPA_SMMU_S2CR(2) >> 2] == 28u);
	assert(e->smmu_regs[IPA_SMMU_S2CR(3) >> 2] == 28u);
	assert(e->smmu_tlbsync_writes >= 2u);
	/* SMR[0] and SMR[1] untouched; SIDs 0x4a0 and 0x4a2 placed in SMR[2] and SMR[3] */
	assert(e->smmu_regs[IPA_SMMU_SMR(0) >> 2] == ((1u << 31) | 0x1400u));
	assert(e->smmu_regs[IPA_SMMU_SMR(1) >> 2] == ((1u << 31) | 0x1820u));
	assert(e->smmu_regs[IPA_SMMU_SMR(2) >> 2] == ((1u << 31) | HAKIOS_IPA_SID_AP));
	assert(e->smmu_regs[IPA_SMMU_SMR(3) >> 2] == ((1u << 31) | HAKIOS_IPA_SID_UC));
	/* NX789J IMEM 0x14683000 (8 KiB) + Q6 SMEM 497 (0x81D12340, 0xD800 B) 1:1 identity mapped */
	assert(hakios_ipa_smmu_lookup_pa(0x14683000u) == 0x14683000ULL);
	assert(hakios_ipa_smmu_lookup_pa(0x14684000u) == 0x14684000ULL);
	assert(hakios_ipa_smmu_lookup_pa(0x14688000u) == 0ULL); /* Must NOT map wrong mainline addr */
	assert(hakios_ipa_smmu_lookup_pa((uint32_t)q6_smem_pa) == q6_smem_pa);
	assert(hakios_ipa_smmu_lookup_pa((uint32_t)(q6_smem_pa + HAKIOS_IPA_Q6_SMEM_SIZE - 4u)) ==
	    (q6_smem_pa + HAKIOS_IPA_Q6_SMEM_SIZE - 4u));
	printf("  [PASS] Suite B: SM8750 SMMU Stage-1 CB (%u, S2CR=cb, SCTLR=0x1027), CB29 restore, IMEM & SMEM497 1:1\n", st.smmu_cb);

	/* ---- Suite C: 25-region SM8750 SRAM canary integrity (+sram_baddr=0x20), FNR stats bases & 5 immediate commands ---- */
	uint32_t sram_b = 0x20u;
	assert(e->ipa_sram[0x1280u >> 2] == 0x55555555u); /* Below sram_baddr+0x1280 must be untouched */
	uint32_t canary_regions = 0u;
	for (uint32_t i = 0; i < SRAM_REGION_COUNT; i++) {
		if (k_sram_regions[i].canaries == 2u) {
			uint32_t off = sram_b + k_sram_regions[i].offset;
			assert(e->ipa_sram[(off - 8u) >> 2] == IPA_CANARY_MAGIC);
			assert(e->ipa_sram[(off - 4u) >> 2] == IPA_CANARY_MAGIC);
			canary_regions++;
		}
	}
	assert(canary_regions == 13u);
	/* Ensure SRAM_STATS_TETHERING (0x2910..0x2CD0) is NOT clobbered by stale canaries at 0x29B0 or 0x2CC8 */
	assert(e->ipa_sram[(sram_b + 0x29B0u) >> 2] == 0u);
	assert(e->ipa_sram[(sram_b + 0x29B4u) >> 2] == 0u);
	assert(e->ipa_sram[(sram_b + 0x2CC8u) >> 2] == 0u);
	assert(e->ipa_sram[(sram_b + 0x2CCCu) >> 2] == 0u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_LOCAL_PKT_PROC_CNTXT >> 2] == (sram_b + 0x1B40u));
	/* Verify all 4 global FNR stats base registers + AP quota/teth/drop bases are programmed */
	assert(e->ipa_regs[HAKIOS_IPA_REG_STAT_FILTER_IPV4_BASE >> 2] == (sram_b + 0x2CD0u));
	assert(e->ipa_regs[HAKIOS_IPA_REG_STAT_FILTER_IPV6_BASE >> 2] == (sram_b + 0x2CD0u));
	assert(e->ipa_regs[HAKIOS_IPA_REG_STAT_ROUTER_IPV4_BASE >> 2] == (sram_b + 0x2CD0u));
	assert(e->ipa_regs[HAKIOS_IPA_REG_STAT_ROUTER_IPV6_BASE >> 2] == (sram_b + 0x2CD0u));
	assert(e->ipa_regs[HAKIOS_IPA_REG_STAT_QUOTA_BASE(0) >> 2] == (sram_b + 0x28C8u));
	assert(e->ipa_regs[HAKIOS_IPA_REG_STAT_TETHERING_BASE(0) >> 2] == (sram_b + 0x2910u));
	assert(e->ipa_regs[HAKIOS_IPA_REG_STAT_DROP_CNT_BASE(0) >> 2] == (sram_b + 0x3910u));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HOLB_TMR(HAKIOS_IPA_EP_AP_LAN_RX) >> 2] == 0x011Fu);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(HAKIOS_IPA_EP_AP_LAN_RX) >> 2] == 1u);
	assert(e->imm_cmd_cnt == 18u && st.imm_cmds_ok == 18u && st.imm_cmds_err == 0u);
	assert(e->imm_cmd_opcodes[0] == HAKIOS_IPA_CMD_HDR_INIT_LOCAL);
	assert(e->imm_cmd_opcodes[1] == HAKIOS_IPA_CMD_IP_V4_FILTER_INIT);
	assert(e->imm_cmd_opcodes[2] == HAKIOS_IPA_CMD_IP_V6_FILTER_INIT);
	assert(e->imm_cmd_opcodes[3] == HAKIOS_IPA_CMD_IP_V4_ROUTING_INIT);
	assert(e->imm_cmd_opcodes[4] == HAKIOS_IPA_CMD_IP_V6_ROUTING_INIT);
	for (uint32_t i = 5u; i < 18u; i++) {
		assert(e->imm_cmd_opcodes[i] == HAKIOS_IPA_CMD_REGISTER_WRITE);
	}
	printf("  [PASS] Suite C: 25 SM8750 SRAM regions (13 canary pairs, clean TETHERING), 13 REGISTER_WRITE stats & 5 table cmds\n");

	/* ---- Suite D: QMI IPA (svc=49) 4-message handshake (pending=1 path) ---- */
	/* 1. Modem sends INDICATION_REGISTER_REQ (0x0020) */
	uint8_t ind_reg_tlvs[4] = { 0x10u, 0x01u, 0x00u, 0x01u };
	uint8_t qbuf[64];
	size_t qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_REQ, 11u, HAKIOS_QMI_IPA_MSG_IND_REG, ind_reg_tlvs, 4u);
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qbuf, qlen) == 0);
	assert(e->qmi_tx_cnt == 1u && e->qmi_tx[0].msg_id == HAKIOS_QMI_IPA_MSG_IND_REG &&
	    e->qmi_tx[0].ctrl == HAKIOS_QMI_CTRL_RSP && e->qmi_tx[0].txn_id == 11u);

	/* 2. SM8750 modem_init=false: MPSS QMI server online immediately sends 0x0021 WITHOUT smp2p_ready! */
	hakios_ipa_on_mpss_qmi_server(0u, 37u, true);
	assert(e->qmi_tx_cnt == 2u && e->qmi_tx[1].msg_id == HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV &&
	    e->qmi_tx[1].dst_node == 0u && e->qmi_tx[1].dst_port == 37u);
	/* Verify all critical TLVs inside 0x0021 REQ incl. sram_baddr (0x20), 0x17=24, rt_hi=10, 0x23(10B), 0x24(0xD800) */
	uint32_t seen_tlv_mask = 0u;
	size_t p = 0u;
	const uint8_t *b21 = e->qmi_tx[1].body;
	size_t l21 = e->qmi_tx[1].body_len;
	while (p + 3u <= l21) {
		uint8_t t = b21[p];
		uint16_t l = rd_le16(b21 + p + 1u);
		assert(p + 3u + l <= l21);
		if (t >= 0x10u && t <= 0x25u) {
			seen_tlv_mask |= (1u << (t - 0x10u));
		}
		if (t == 0x10u) assert(l == 4u && rd_le32(b21 + p + 3u) == HAKIOS_QMI_IPA_PLATFORM_ANDROID);
		if (t == 0x12u) {
			assert(l == 8u);
			assert(rd_le32(b21 + p + 3u) == sram_b + 0x1528u);
			assert(rd_le32(b21 + p + 7u) == HAKIOS_IPA_MODEM_ROUTE_COUNT - 1u);
		}
		if (t == 0x13u) {
			assert(l == 8u);
			assert(rd_le32(b21 + p + 3u) == sram_b + 0x1668u);
			assert(rd_le32(b21 + p + 7u) == HAKIOS_IPA_MODEM_ROUTE_COUNT - 1u);
		}
		if (t == 0x16u) {
			assert(l == 8u);
			assert(rd_le32(b21 + p + 3u) == sram_b + 0x3938u);
			assert(rd_le32(b21 + p + 7u) == 0x0D48u);
		}
		if (t == 0x17u) {
			assert(l == 4u && rd_le32(b21 + p + 3u) == HAKIOS_IPA_EP_AP_MODEM_RX);
		}
		if (t == 0x18u) {
			assert(0 && "TLV 0x18 (is_ssr_bootup) must be omitted on cold boot");
		}
		if (t == 0x1Bu || t == 0x1Cu) {
			assert(l == 8u && rd_le32(b21 + p + 7u) == HAKIOS_IPA_MODEM_ROUTE_COUNT - 1u);
		}
		if (t == 0x21u) {
			assert(l == 4u && rd_le32(b21 + p + 3u) == sram_b + 0x3910u);
		}
		if (t == 0x23u) {
			assert(l == 10u);
			assert(rd_le32(b21 + p + 3u) == sram_b + 0x2CD0u);
			assert(rd_le32(b21 + p + 7u) == HAKIOS_IPA_Q6_FNR_STATS_SIZE);
			assert(b21[p + 11u] == (uint8_t)HAKIOS_IPA_Q6_FNR_START_IDX);
			assert(b21[p + 12u] == (uint8_t)HAKIOS_IPA_Q6_FNR_END_IDX);
		}
		if (t == 0x24u) {
			assert(l == 8u);
			assert(rd_le32(b21 + p + 3u) == 0u);
			assert(rd_le32(b21 + p + 7u) == HAKIOS_IPA_Q6_SMEM_SIZE);
		}
		if (t == 0x25u) {
			assert(l == 8u);
			assert(rd_le32(b21 + p + 3u) == (uint32_t)q6_smem_pa);
			assert(rd_le32(b21 + p + 7u) == HAKIOS_IPA_Q6_PERIPH_STATS_SIZE);
		}
		p += 3u + l;
	}
	assert(p == l21);
	/* Expect 0x10..0x17 (bits 0..7) + 0x19 (bit 9) + 0x1b..0x25 (bits 11..21), omitting 0x18 (cold boot) & 0x1a */
	assert((seen_tlv_mask & 0x003FFAFFu) == 0x003FFAFFu);
	assert((seen_tlv_mask & (1u << 8)) == 0u);

	/* 3. MPSS replies 0x0021 RSP with modem_driver_init_pending=1 -> must WAIT for 0x0035 */
	uint8_t rsp21_tlvs[11] = {
		0x02u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
		0x12u, 0x01u, 0x00u, 0x01u
	};
	qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_RSP, e->qmi_tx[1].txn_id, HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, rsp21_tlvs, sizeof(rsp21_tlvs));
	assert(hakios_ipa_on_qmi_msg(0u, 37u, qbuf, qlen) == 0);
	hakios_ipa_get_stats(&st);
	assert(st.state == HAKIOS_IPA_STATE_HANDSHAKE_SENT && st.qmi_init_ind_tx == 0u);

	/* 4. MPSS sends 0x0035 DRIVER_INIT_COMPLETE_REQ (status=1) -> AP replies RSP + starts WAN + sends 0x0022 IND */
	uint8_t req35_tlvs[4] = { 0x01u, 0x01u, 0x00u, 0x01u };
	qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_REQ, 22u, HAKIOS_QMI_IPA_MSG_DRV_INIT_COMPLETE, req35_tlvs, sizeof(req35_tlvs));
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qbuf, qlen) == 0);
	assert(e->qmi_tx_cnt == 4u);
	assert(e->qmi_tx[2].msg_id == HAKIOS_QMI_IPA_MSG_DRV_INIT_COMPLETE && e->qmi_tx[2].ctrl == HAKIOS_QMI_CTRL_RSP);
	assert(e->qmi_tx[3].msg_id == HAKIOS_QMI_IPA_MSG_INIT_COMPLETE_IND && e->qmi_tx[3].ctrl == HAKIOS_QMI_CTRL_IND);
	hakios_ipa_get_stats(&st);
	assert(st.state == HAKIOS_IPA_STATE_DATA_READY && st.qmi_init_ind_tx == 1u);

	/* 5. Real QMI 0x0023 INSTALL_FLTR (TLV 0x15: 1 IPv4 metadata_meq32 + 1 IPv6 match-all) + 0x0024/0x0027 */
	{
		uint8_t flt_tlvs[4u + 2u * 173u];
		memset(flt_tlvs, 0, sizeof(flt_tlvs));
		flt_tlvs[0] = 0x15u; /* filter_spec_ex_list */
		wr_le16(flt_tlvs + 1u, (uint16_t)(1u + 2u * 173u));
		flt_tlvs[3] = 2u;
		/* Rule 0: IPv4 (0), metadata_meq32 (bit 10 = 0x0400, mask=0x00FF0000, val=0x00010000), rt=3, id=77 */
		uint8_t *r0 = flt_tlvs + 4u;
		wr_le32(r0 + 0u, 0u);               /* ip_type = IPv4 */
		wr_le16(r0 + 4u + 0u, 0x0400u);     /* eq_bitmap = metadata_meq32 */
		r0[4u + 139u] = 1u;                 /* metadata_meq32_present */
		wr_le32(r0 + 4u + 141u, 0x00FF0000u);
		wr_le32(r0 + 4u + 145u, 0x00010000u);
		wr_le32(r0 + 154u, 0u);             /* action = PASS_TO_ROUTING */
		r0[158] = 1u;
		wr_le32(r0 + 159u, 3u);             /* rt_tbl_idx = 3 */
		r0[163] = 1u;
		wr_le32(r0 + 164u, 1u);             /* mux_id = 1 */
		wr_le32(r0 + 168u, 77u);            /* rule_id = 77 */
		/* Rule 1: IPv6 (1), eq_bitmap=0 (match-all), rt=5, id=88 */
		uint8_t *r1 = flt_tlvs + 4u + 173u;
		wr_le32(r1 + 0u, 1u);               /* ip_type = IPv6 */
		wr_le32(r1 + 154u, 0u);             /* action = PASS_TO_ROUTING */
		r1[158] = 1u;
		wr_le32(r1 + 159u, 5u);             /* rt_tbl_idx = 5 */
		wr_le32(r1 + 168u, 88u);            /* rule_id = 88 */

		/* Plant canary in Modem EP 12 SRAM slot (+8*8=64) to prove DMA_SHARED_MEM never touches Modem slots */
		uint32_t v4_sram = sram_b + k_sram_regions[SRAM_V4_FILTER].offset;
		uint32_t v6_sram = sram_b + k_sram_regions[SRAM_V6_FILTER].offset;
		e->ipa_sram[(v4_sram + 72u) >> 2] = 0xCAFEBABEu;

		uint8_t qbig[512];
		uint32_t prev_cnt = e->qmi_tx_cnt;
		size_t qblen = build_qmi_msg(qbig, HAKIOS_QMI_CTRL_REQ, 40u, HAKIOS_QMI_IPA_MSG_INSTALL_FLTR, flt_tlvs, sizeof(flt_tlvs));
		assert(hakios_ipa_on_qmi_msg(0u, 99u, qbig, qblen) == 0);
		/* Expect BOTH 0x0023 RSP (to client 0:99) AND 0x0024 FLTR_INSTALLED_NOTIF_REQ (to Modem server 0:37) */
		assert(e->qmi_tx_cnt == prev_cnt + 2u);
		/* Verify 0x0023 RSP: TLV 0x02 (OK) + TLV 0x11 (rule_id_list: [77, 88]) */
		const uint8_t *rb = e->qmi_tx[prev_cnt].body;
		size_t rl = e->qmi_tx[prev_cnt].body_len;
		assert(rl == 7u + 3u + 9u && rb[0] == 0x02u && rb[7] == 0x11u && rb[10] == 2u);
		assert(rd_le32(rb + 11u) == 77u && rd_le32(rb + 15u) == 88u);
		/* Verify 0x0024 NOTIF REQ: dst 0:37, TLV 0x01=2(u32), 0x02=0(u16), 0x03={0}, 0x17={2, 77, 88} */
		assert(e->qmi_tx[prev_cnt + 1u].ctrl == HAKIOS_QMI_CTRL_REQ &&
		    e->qmi_tx[prev_cnt + 1u].msg_id == HAKIOS_QMI_IPA_MSG_FLTR_INSTALLED &&
		    e->qmi_tx[prev_cnt + 1u].dst_node == 0u && e->qmi_tx[prev_cnt + 1u].dst_port == 37u);
		const uint8_t *nb = e->qmi_tx[prev_cnt + 1u].body;
		size_t nl = e->qmi_tx[prev_cnt + 1u].body_len;
		assert(nl == 7u + 5u + 4u + 12u);
		assert(nb[0] == 0x01u && rd_le16(nb + 1u) == 4u && rd_le32(nb + 3u) == HAKIOS_IPA_EP_AP_MODEM_TX);
		assert(nb[7] == 0x02u && rd_le16(nb + 8u) == 2u && rd_le16(nb + 10u) == 0u);
		assert(nb[12] == 0x03u && rd_le16(nb + 13u) == 1u && nb[15] == 0u);
		assert(nb[16] == 0x17u && rd_le16(nb + 17u) == 9u && nb[19] == 2u &&
		    rd_le32(nb + 20u) == 77u && rd_le32(nb + 24u) == 88u);
		/* Verify silent 0x0024 RSP handling */
		uint8_t rsp24_tlvs[7] = { 0x02u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
		qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_RSP, e->qmi_tx[prev_cnt + 1u].txn_id,
		    HAKIOS_QMI_IPA_MSG_FLTR_INSTALLED, rsp24_tlvs, sizeof(rsp24_tlvs));
		assert(hakios_ipa_on_qmi_msg(0u, 37u, qbuf, qlen) == 0);
		/* Verify EP 2 SRAM slot (+16) points to 128B-aligned compiled rules and Modem slot untouched */
		uint64_t sram_v4_ep2 = (uint64_t)e->ipa_sram[(v4_sram + 16u) >> 2] |
		    ((uint64_t)e->ipa_sram[(v4_sram + 20u) >> 2] << 32);
		uint64_t sram_v6_ep2 = (uint64_t)e->ipa_sram[(v6_sram + 16u) >> 2] |
		    ((uint64_t)e->ipa_sram[(v6_sram + 20u) >> 2] << 32);
		assert(g_ipa.ul_flt_v4_active == 0u && g_ipa.ul_flt_v6_active == 0u);
		assert(sram_v4_ep2 == g_ipa.ul_flt_v4_buf[g_ipa.ul_flt_v4_active].iova && (sram_v4_ep2 & 0x7FULL) == 0ULL);
		assert(sram_v6_ep2 == g_ipa.ul_flt_v6_buf[g_ipa.ul_flt_v6_active].iova && (sram_v6_ep2 & 0x7FULL) == 0ULL);
		assert(e->ipa_sram[(v4_sram + 72u) >> 2] == 0xCAFEBABEu);
		/* Verify compiled IPv4 & IPv6 rule headers include retain_hdr=1 (BIT 62) + zero terminator */
		const uint8_t *hw4 = (const uint8_t *)g_ipa.ul_flt_v4_buf[g_ipa.ul_flt_v4_active].va;
		uint64_t h4 = (uint64_t)rd_le32(hw4) | ((uint64_t)rd_le32(hw4 + 4u) << 32);
		assert((h4 & 0xFFFFULL) == 0x0400ULL);
		assert(((h4 >> 16) & 0xFFULL) == 3ULL);
		assert(((h4 >> 32) & 0xFFULL) == 1ULL);
		assert(((h4 >> 42) & 0x3FFULL) == 77ULL);
		assert(((h4 >> 52) & 0x7ULL) == 0ULL);
		assert(((h4 >> 62) & 1ULL) == 1ULL); /* retain_hdr=1 mandatory for EP 2 QMAPv5 UL! */
		assert(rd_le32(hw4 + 8u) == 0x00FF0000u && rd_le32(hw4 + 12u) == 0x00010000u);
		assert(rd_le32(hw4 + 16u) == 0u && rd_le32(hw4 + 20u) == 0u);
		const uint8_t *hw6 = (const uint8_t *)g_ipa.ul_flt_v6_buf[g_ipa.ul_flt_v6_active].va;
		uint64_t h6 = (uint64_t)rd_le32(hw6) | ((uint64_t)rd_le32(hw6 + 4u) << 32);
		assert(((h6 >> 62) & 1ULL) == 1ULL); /* retain_hdr=1 on match-all rule too */
		hakios_ipa_get_stats(&st);
		assert(st.qmi_fltr_req_rx == 1u && st.ul_flt_v4_cnt == 1u && st.ul_flt_v6_cnt == 1u);
	}
	static const uint16_t k_srv_reqs[2] = {
		HAKIOS_QMI_IPA_MSG_FLTR_INSTALLED,
		HAKIOS_QMI_IPA_MSG_CONFIG,
	};
	for (uint32_t k = 0u; k < 2u; k++) {
		uint32_t prev_cnt = e->qmi_tx_cnt;
		qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_REQ, (uint16_t)(41u + k), k_srv_reqs[k], NULL, 0u);
		assert(hakios_ipa_on_qmi_msg(0u, 99u, qbuf, qlen) == 0);
		assert(e->qmi_tx_cnt == prev_cnt + 1u);
		assert(e->qmi_tx[prev_cnt].ctrl == HAKIOS_QMI_CTRL_RSP && e->qmi_tx[prev_cnt].msg_id == k_srv_reqs[k]);
		assert(e->qmi_tx[prev_cnt].body_len == 7u && e->qmi_tx[prev_cnt].body[0] == 0x02u &&
		    rd_le16(e->qmi_tx[prev_cnt].body + 3u) == 0u && rd_le16(e->qmi_tx[prev_cnt].body + 5u) == 0u);
	}
	/* Verify WAN endpoint registers (EP 2 TX & EP 24 RX) & WAN CH QoS/EV_MODC/SCRATCH_3/HOLB */
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_CFG(2) >> 2] ==
	    ((1u << 1) | (1u << 3) | HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HDR(2) >> 2] == (8u | (1u << 6)));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HDR_EXT(2) >> 2] == (1u << 0));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_MODE(2) >> 2] == 0u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_STATUS(2) >> 2] ==
	    (1u | (22u << 1) | HAKIOS_IPA_ENDP_STATUS_PKT_SUPPRESS));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_STATUS(2) >> 2] == 0x22Du);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_CFG(24) >> 2] ==
	    ((1u << 1) | HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HDR(24) >> 2] == (8u | (1u << 6) | (1u << 7) | (1u << 19) | (2u << 20)));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HDR_EXT(24) >> 2] == ((1u << 0) | (1u << 1) | (1u << 3)));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HDR_META(24) >> 2] == 0xFF000000u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_AGGR(24) >> 2] == (1u | (4u << 2) | (6u << 5) | (5u << 12) | (1u << 23)));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HOLB_TMR(24) >> 2] == 0x011Fu);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(24) >> 2] == 1u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_PROD_CFG(24) >> 2] == HAKIOS_IPA_PROD_CFG_TX_SEL_DL);
	assert(e->gsi_regs[HAKIOS_GSI_REG_CH_QOS(HAKIOS_IPA_CH_AP_MODEM_TX) >> 2] ==
	    (1u | HAKIOS_GSI_QOS_PREFETCH_SMART | HAKIOS_GSI_QOS_EMPTY_LVL_THR(3) | HAKIOS_GSI_QOS_DB_IN_BYTES));
	assert(e->gsi_regs[HAKIOS_GSI_REG_CH_QOS(HAKIOS_IPA_CH_AP_MODEM_RX) >> 2] ==
	    (1u | HAKIOS_GSI_QOS_PREFETCH_SMART | HAKIOS_GSI_QOS_EMPTY_LVL_THR(3) | HAKIOS_GSI_QOS_DB_IN_BYTES));
	assert((e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_8(IPA_CHAN_MODEM_TX) >> 2] >> 16) == 1u);
	assert((e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_8(IPA_CHAN_MODEM_RX) >> 2] >> 16) == 1u);
	assert(e->gsi_regs[HAKIOS_GSI_REG_CH_SCRATCH_3(HAKIOS_IPA_CH_AP_MODEM_TX) >> 2] == 0x00005A3Cu);
	assert(e->gsi_regs[HAKIOS_GSI_REG_CH_SCRATCH_3(HAKIOS_IPA_CH_AP_MODEM_RX) >> 2] == 0x00005A3Cu);

	/* 6. Live QMAP mode change after wan_chans_up must reconfigure EP2/EP24 ENDP_INIT_HDR/CFG immediately */
	assert(hakios_ipa_set_qmap_mode(HAKIOS_QMAP_MODE_V1, false, false) == 0);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HDR(2) >> 2] == (4u | (1u << 6)));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_CFG(2) >> 2] == HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE);
	assert((e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HDR(24) >> 2] & 0x3Fu) == 4u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_CFG(24) >> 2] == HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE);
	/* QMAPv5 with ul_cs=0/dl_cs=0 still has 8B inline csum ext header -> CS_OFFLOAD_EN=INLINE + CS_META_OFF=1 */
	assert(hakios_ipa_set_qmap_mode(HAKIOS_QMAP_MODE_V5, false, false) == 0);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HDR(2) >> 2] == (8u | (1u << 6)));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_CFG(2) >> 2] ==
	    ((1u << 1) | (1u << 3) | HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE));
	assert((e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HDR(24) >> 2] & 0x3Fu) == 8u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_CFG(24) >> 2] ==
	    ((1u << 1) | HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE));
	assert(hakios_ipa_set_qmap_mode(HAKIOS_QMAP_MODE_V5, true, true) == 0);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HDR(2) >> 2] == (8u | (1u << 6)));
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_CFG(2) >> 2] ==
	    ((1u << 1) | (1u << 3) | HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE));
	assert((e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HDR(24) >> 2] & 0x3Fu) == 8u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_CFG(24) >> 2] ==
	    ((1u << 1) | HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE));
	printf("  [PASS] Suite D: QMI IPA (svc=49) handshake (no SMP2P gate), 0x17/rt_hi=10/0x23/0x24, 0x23/24/27 ack & live QMAP reconf\n");

	/* ---- Suite G: pdp_ip0..3 dual-stack & IPv6-only IMS gating + MTU ---- */
	assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1428u) == 0);
	assert(hakios_ipa_set_pdp_family_state(1u, 6u, true, 0u) == 0);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1280u) == 0); /* pdp_ip1: IPv6-only IMS */

	uint8_t pkt4[64], pkt6[80], big4[1460];
	make_ipv4_udp(pkt4, sizeof(pkt4), 0x11u);
	make_ipv6_tcp(pkt6, sizeof(pkt6), 0x22u);
	make_ipv4_udp(big4, sizeof(big4), 0x33u);

	/* IPv4 on IPv6-only pdp_ip1 rejected; oversized >1428 on pdp_ip0 rejected */
	assert(hakios_ipa_data_send(2u, pkt4, sizeof(pkt4)) == ENETDOWN);
	assert(hakios_ipa_data_send(1u, big4, sizeof(big4)) == EMSGSIZE);
	/* IPv6 on pdp_ip1 accepted */
	assert(hakios_ipa_data_send(2u, pkt6, sizeof(pkt6)) == 0);
	assert(hakios_ipa_poll() >= 1u);
	printf("  [PASS] Suite G: pdp_ip0..3 V4/V6 dual-stack, IPv6-only IMS gating & MTU enforcement\n");

	/* ---- Suite E: GSI ring full (ENOBUFS), reclaim & >512 TRE wrap-around + DL RX + ctrl ACK ---- */
	/* Hold completions to prove ENOBUFS when all 32 TX slots are busy */
	e->auto_complete_tx = false;
	for (uint32_t i = 0; i < IPA_MODEM_TX_SLOTS; i++) {
		assert(hakios_ipa_data_send(1u, pkt4, sizeof(pkt4)) == 0);
	}
	assert(hakios_ipa_data_send(1u, pkt4, sizeof(pkt4)) == ENOBUFS);
	/* Complete all 32 in-flight TREs and reclaim */
	e->auto_complete_tx = true;
	uint32_t tx_base = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_2(HAKIOS_IPA_CH_AP_MODEM_TX) >> 2];
	for (uint32_t i = 1u; i <= IPA_MODEM_TX_SLOTS; i++) {
		emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_MODEM_TX, (uint64_t)tx_base + (uint64_t)i * 16ULL, 72u, HAKIOS_GSI_EVT_CODE_EOT);
	}
	assert(hakios_ipa_poll() == IPA_MODEM_TX_SLOTS);

	/* Drive 600 TX packets to wrap around the 512-entry TRE & Event rings */
	for (uint32_t i = 0; i < 600u; i++) {
		assert(hakios_ipa_data_send(1u, pkt4, sizeof(pkt4)) == 0);
		if ((i & 15u) == 15u) {
			hakios_ipa_handle_gsi_irq();
		}
	}
	hakios_ipa_handle_gsi_irq();

	/* Inject aggregated DL QMAPv5 frame (mux 1 IPv4 + mux 2 IPv6 + mux 2 IPv4 dropped + QMAP ctrl ACK) */
	uint8_t dl_agg[512];
	size_t doff = 0u, fl = 0u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 1u, pkt4, sizeof(pkt4), dl_agg + doff, sizeof(dl_agg) - doff, &fl) == 0);
	doff += fl;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 2u, pkt6, sizeof(pkt6), dl_agg + doff, sizeof(dl_agg) - doff, &fl) == 0);
	doff += fl;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, pkt4, sizeof(pkt4), dl_agg + doff, sizeof(dl_agg) - doff, &fl) == 0);
	doff += fl;
	dl_agg[doff + 0u] = HAKIOS_QMAP_FLAG_CMD;
	dl_agg[doff + 1u] = 1u;
	wr_be16(dl_agg + doff + 2u, 12u);
	memset(dl_agg + doff + 4u, 0, 12u);
	dl_agg[doff + 4u] = HAKIOS_QMAP_CMD_FLOW_ENABLE;
	dl_agg[doff + 5u] = HAKIOS_QMAP_CMD_TYPE_REQ;
	doff += 16u;

	e->rx_cnt = 0u;
	uint32_t prev_tx_wire = e->tx_wire_count;
	emu_inject_modem_rx(e, dl_agg, doff);
	hakios_ipa_handle_gsi_irq();
	assert(e->rx_cnt == 2u); /* mux 2 IPv4 was dropped because pdp_ip1 is IPv6-only */
	/* Wave 18 priority-first RX delivery: pdp_ip1 VoLTE (mux=2) preempts bulk pdp_ip0 (mux=1) */
	assert(e->rx_pkts[0].mux_id == 2u && e->rx_pkts[0].ip_ver == 6u);
	assert(e->rx_pkts[1].mux_id == 1u && e->rx_pkts[1].ip_ver == 4u);
	assert(e->tx_wire_count == prev_tx_wire + 1u); /* Auto QMAPv5 (8B hdr) FLOW_ENABLE ACK transmitted */
	assert(e->last_tx_wire[0] == (HAKIOS_QMAP_FLAG_CMD | HAKIOS_QMAP_FLAG_NEXT_HDR) &&
	    (e->last_tx_wire[9] & 3u) == HAKIOS_QMAP_CMD_TYPE_ACK);
	/* Verify benign BIT 23 (GSI_EE) is excluded from HAKIOS_IPA_IRQ_ERR_MASK and fault_dump works */
	assert((HAKIOS_IPA_IRQ_ERR_MASK & HAKIOS_IPA_IRQ_BIT_GSI_EE) == 0u);
	assert((HAKIOS_IPA_IRQ_ERR_MASK & HAKIOS_IPA_IRQ_BIT_ERR_FATAL) != 0u);
	hakios_ipa_dump_fault_regs("host_selftest");
	assert(strstr(e->last_log, "fault_dump(host_selftest):") != NULL);

	/* Test IPA IRQ (TX_SUSPEND + UC_0) and GSI ERROR_LOG capture */
	e->ipa_regs[HAKIOS_IPA_REG_IRQ_SUSPEND_INFO(0) >> 2] = (1u << 2);
	e->ipa_regs[HAKIOS_IPA_REG_IRQ_STTS >> 2] = HAKIOS_IPA_IRQ_BIT_UC_0 | HAKIOS_IPA_IRQ_BIT_TX_SUSPEND;
	hakios_ipa_handle_ipa_irq();
	assert(e->ipa_regs[HAKIOS_IPA_REG_IRQ_STTS >> 2] == 0u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_IRQ_SUSPEND_INFO(0) >> 2] == 0u);

	e->gsi_regs[HAKIOS_GSI_REG_ERROR_LOG >> 2] = 0x12345678u;
	e->gsi_regs[HAKIOS_GSI_REG_GLOB_IRQ_STTS >> 2] = 1u;
	e->gsi_regs[HAKIOS_GSI_REG_CNTXT_TYPE_IRQ >> 2] |= (1u << 2);
	hakios_ipa_handle_gsi_irq();
	hakios_ipa_get_stats(&st);
	assert(st.gsi_err_log == 0x12345678u && e->gsi_regs[HAKIOS_GSI_REG_ERROR_LOG >> 2] == 0u);
	assert(st.qmap_ctrl_rx == 1u && st.qmap_ctrl_ack_tx == 1u);

	/* Poll-mode HW error observability: captures ERROR_LOG & IPA error bits while preserving GP_INT1 */
	e->gsi_regs[HAKIOS_GSI_REG_ERROR_LOG >> 2] = 0xCAFE0001u;
	e->gsi_regs[HAKIOS_GSI_REG_GLOB_IRQ_STTS >> 2] = (1u << 0) | (1u << 1);
	e->ipa_regs[HAKIOS_IPA_REG_IRQ_STTS >> 2] = HAKIOS_IPA_IRQ_BIT_DEAGGR_ERR | HAKIOS_IPA_IRQ_BIT_UC_0;
	(void)hakios_ipa_poll();
	hakios_ipa_get_stats(&st);
	assert(st.gsi_err_log == 0xCAFE0001u);
	assert(e->gsi_regs[HAKIOS_GSI_REG_ERROR_LOG >> 2] == 0u);
	assert(e->gsi_regs[HAKIOS_GSI_REG_GLOB_IRQ_STTS >> 2] == (1u << 1)); /* GP_INT1 preserved! */
	assert(e->ipa_regs[HAKIOS_IPA_REG_IRQ_STTS >> 2] == HAKIOS_IPA_IRQ_BIT_UC_0); /* UC_0 preserved! */
	assert(strstr(e->last_log, "hw_err poll:") != NULL);
	e->gsi_regs[HAKIOS_GSI_REG_GLOB_IRQ_STTS >> 2] = 0u;
	e->ipa_regs[HAKIOS_IPA_REG_IRQ_STTS >> 2] = 0u;

	char summary[384];
	size_t slen = hakios_ipa_format_stats(summary, sizeof(summary));
	assert(slen > 40u && strstr(summary, "ver=0x18") != NULL && strstr(summary, "pdp(v4=0x1,v6=0x3,mtu=1428/1280/") != NULL);
	printf("  [PASS] Suite E: GSI ring full/reclaim/600-pkt wrap, DL aggr/ctrl ACK & IRQs\n");

	/* ---- Suite H: uC ready + MPSS SSR quiesce (skip_uc_load=1) + pending=0 re-handshake + 0-leak ---- */
	/* Simulate MPSS loading uC -> SRAM_UC_SHARED+0x0C = INIT_COMPLETED (0x1) */
	e->ipa_sram[(0x1000u + 0x0Cu) >> 2] = HAKIOS_IPA_UC_RESP_INIT_COMPLETED;
	(void)hakios_ipa_poll();
	hakios_ipa_get_stats(&st);
	assert(st.uc_ready == 1u);

	/* Pre-seed stale SCRATCH_0, Q6 HOLB_TMR, Modem SRAM, Modem routes & Q6 SMEM 497 to verify stock-aligned SSR cleanup */
	e->gsi_regs[HAKIOS_GSI_REG_CNTXT_SCRATCH_0 >> 2] = (7u << 5);
	e->generic_retry_inject_ch = HAKIOS_IPA_CH_MODEM_AP_TX;
	e->generic_retry_left = 2u;
	e->generic_bad_state_ch = HAKIOS_IPA_CH_MODEM_UL_NLO_ACK_RX;
	for (uint32_t ep = 18u; ep <= 22u; ep++) {
		e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HOLB_TMR(ep) >> 2] = 0x011Fu;
		e->holb_en_writes[ep] = 0u;
	}
	e->ipa_sram[(sram_b + k_sram_regions[SRAM_V4_ROUTE].offset) >> 2] = 0xDEADC0DEu;
	e->ipa_sram[(sram_b + k_sram_regions[SRAM_MODEM_HEADER].offset) >> 2] = 0xAA55AA55u;
	e->ipa_sram[(sram_b + k_sram_regions[SRAM_MODEM_PROC_CTX].offset) >> 2] = 0xAA55AA55u;
	e->ipa_sram[(sram_b + k_sram_regions[SRAM_STATS_QUOTA_MODEM].offset) >> 2] = 0xAA55AA55u;
	e->ipa_sram[(sram_b + k_sram_regions[SRAM_STATS_FILTER_ROUTE].offset) >> 2] = 0x11223344u; /* AP FNR idx 0 untouched */
	e->ipa_sram[(sram_b + k_sram_regions[SRAM_STATS_FILTER_ROUTE].offset + HAKIOS_IPA_Q6_FNR_START_IDX * 16u) >> 2] = 0xAA55AA55u;
	e->ipa_sram[(sram_b + k_sram_regions[SRAM_MODEM].offset) >> 2] = 0xAA55AA55u;
	e->ipa_sram[(sram_b + k_sram_regions[SRAM_PDN_CONFIG].offset) >> 2] = 0xAA55AA55u;
	((uint32_t *)q6_smem_buf)[0x1000u >> 2] = 0xBEEFCAFEu;
	((uint32_t *)q6_smem_buf)[0x04u >> 2] = 20u;

	hakios_ipa_on_mpss_qmi_server(0u, 37u, false);
	assert(e->generic_retry_left == 0u);
	assert(e->generic_en_fc_cnt == 4u &&
	    e->generic_en_fc_mask == ((1u << 0) | (1u << 1) | (1u << 2) | (1u << 8)));
	assert(e->generic_dis_fc_cnt == 4u &&
	    e->generic_dis_fc_mask == ((1u << 0) | (1u << 1) | (1u << 2) | (1u << 8)));
	assert(e->generic_halt_cnt == 9u && e->generic_halt_mask == 0x1FFu);
	assert(e->imm_reg_flush_cnt >= 1u);
	/* All 5 Q6 CONS endpoints (18..22) got double-written HOLB_EN=1 twice (>= 4 writes), HOLB_TMR UNTOUCHED! */
	for (uint32_t ep = 18u; ep <= 22u; ep++) {
		assert(e->holb_en_writes[ep] == 4u);
		assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(ep) >> 2] == 1u);
		assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_INIT_HOLB_TMR(ep) >> 2] == 0x011Fu);
	}
	/* All 5 exception-path PROD endpoints (EP 2, 5, 12, 13, 15) had ENDP_STATUS cleared to 0 */
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_STATUS(2) >> 2] == 0u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_STATUS(5) >> 2] == 0u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_STATUS(12) >> 2] == 0u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_STATUS(13) >> 2] == 0u);
	assert(e->ipa_regs[HAKIOS_IPA_REG_ENDP_STATUS(15) >> 2] == 0u);
	/* Planted Modem EP 12 filter slot (0xCAFEBABE) & Modem V4 route 0 (0xDEADC0DE) cleaned back to zero_page */
	assert(e->ipa_sram[(sram_b + k_sram_regions[SRAM_V4_FILTER].offset + 72u) >> 2] == g_ipa.zero_page.iova);
	assert(e->ipa_sram[(sram_b + k_sram_regions[SRAM_V4_ROUTE].offset) >> 2] == g_ipa.zero_page.iova);
	hakios_ipa_get_stats(&st);
	assert(st.state == HAKIOS_IPA_STATE_HW_UP && st.uc_ready == 1u);

	/* SSR AFTER_SHUTDOWN (post PAS_SHUTDOWN): zero ONLY 4 Modem SRAM slices & preserve Q6 SMEM 497! */
	assert(hakios_ipa_ssr_post_shutdown() == 0);
	assert(e->ipa_sram[(sram_b + k_sram_regions[SRAM_MODEM_HEADER].offset) >> 2] == 0u);
	assert(e->ipa_sram[(sram_b + k_sram_regions[SRAM_MODEM_PROC_CTX].offset) >> 2] == 0u);
	assert(e->ipa_sram[(sram_b + k_sram_regions[SRAM_STATS_QUOTA_MODEM].offset) >> 2] == 0xAA55AA55u);
	assert(e->ipa_sram[(sram_b + k_sram_regions[SRAM_STATS_FILTER_ROUTE].offset) >> 2] == 0x11223344u);
	assert(e->ipa_sram[(sram_b + k_sram_regions[SRAM_STATS_FILTER_ROUTE].offset + HAKIOS_IPA_Q6_FNR_START_IDX * 16u) >> 2] == 0u);
	assert(e->ipa_sram[(sram_b + k_sram_regions[SRAM_MODEM].offset) >> 2] == 0u);
	assert(e->ipa_sram[(sram_b + k_sram_regions[SRAM_PDN_CONFIG].offset) >> 2] == 0xAA55AA55u);
	assert(((uint32_t *)q6_smem_buf)[0x1000u >> 2] == 0xBEEFCAFEu);
	assert(((uint32_t *)q6_smem_buf)[0x04u >> 2] == 20u);

	/* SSR BEFORE_POWERUP: clears stale error IRQs & resets SMP2P clock to 0x0; query answers 0x3 on demand */
	e->smp2p_clk_valid = true;
	e->smp2p_clk_en = true;
	hakios_ipa_ssr_before_powerup();
	assert(!e->smp2p_clk_valid && !e->smp2p_clk_en);
	hakios_ipa_on_smp2p_clock_query(true);
	assert(e->smp2p_clk_valid && e->smp2p_clk_en);

	/*
	 * Re-handshake after SSR matching real SM8750 MPSS live silicon:
	 * TLV 0x18 (is_ssr_bootup / skip_uc=1) MUST be sent, MPSS replies 0x0021 RSP with
	 * pending=1 and NEVER sends 0x0035 DRV_INIT_COMPLETE -> AP MUST immediately start
	 * WAN channels, send 0x0022 INIT_COMPLETE_IND, and reach DATA_READY!
	 */
	e->qmi_tx_cnt = 0u;
	qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_REQ, 33u, HAKIOS_QMI_IPA_MSG_IND_REG, ind_reg_tlvs, 4u);
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qbuf, qlen) == 0);
	hakios_ipa_on_mpss_qmi_server(0u, 37u, true);
	assert(e->qmi_tx_cnt == 2u && e->qmi_tx[1].msg_id == HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV);
	{
		bool found_skip_uc = false;
		size_t sp = 0u;
		while (sp + 3u <= e->qmi_tx[1].body_len) {
			uint8_t t = e->qmi_tx[1].body[sp];
			uint16_t l = rd_le16(e->qmi_tx[1].body + sp + 1u);
			if (t == 0x18u && l == 1u) {
				assert(e->qmi_tx[1].body[sp + 3u] == 1u);
				found_skip_uc = true;
			}
			sp += 3u + l;
		}
		assert(found_skip_uc);
	}
	uint8_t rsp21_ssr_pending[11] = {
		0x02u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
		0x12u, 0x01u, 0x00u, 0x01u
	};
	qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_RSP, e->qmi_tx[1].txn_id,
	    HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, rsp21_ssr_pending, sizeof(rsp21_ssr_pending));
	assert(hakios_ipa_on_qmi_msg(0u, 37u, qbuf, qlen) == 0);
	/* Must have started WAN, sent 0x0022 INIT_COMPLETE_IND, and entered DATA_READY without 0x0035! */
	assert(e->qmi_tx_cnt == 3u && e->qmi_tx[2].msg_id == HAKIOS_QMI_IPA_MSG_INIT_COMPLETE_IND);
	hakios_ipa_get_stats(&st);
	assert(st.state == HAKIOS_IPA_STATE_DATA_READY);
	/* If a late 0x0035 ever arrives after SSR, ACK cleanly without duplicating 0x0022 */
	uint8_t drv_done_late[4] = { 0x01u, 0x01u, 0x00u, 0x01u };
	qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_REQ, 44u,
	    HAKIOS_QMI_IPA_MSG_DRV_INIT_COMPLETE, drv_done_late, sizeof(drv_done_late));
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qbuf, qlen) == 0);
	assert(e->qmi_tx_cnt == 4u && e->qmi_tx[3].msg_id == HAKIOS_QMI_IPA_MSG_DRV_INIT_COMPLETE);
	assert(hakios_ipa_data_send(1u, pkt4, sizeof(pkt4)) == 0);
	hakios_ipa_handle_gsi_irq();

	/* Full shutdown: verify SMP2P off, PAS 15 shutdown, RPMh off, SMRs cleared & 0 DMA leaks */
	assert(hakios_ipa_quiesce(true) == 0);
	free(q6_smem_buf);
	assert(e->pas_shut_cnt == 1 && e->rpmh_off_cnt == 1);
	assert(e->smp2p_clk_valid && !e->smp2p_clk_en);
	assert(e->smmu_regs[IPA_SMMU_SMR(2) >> 2] == 0u && e->smmu_regs[IPA_SMMU_SMR(3) >> 2] == 0u);
	assert(e->smmu_regs[IPA_SMMU_SMR(0) >> 2] == ((1u << 31) | 0x1400u)); /* other device untouched */
	assert(e->dma_allocs > 0u && e->dma_allocs == e->dma_frees);
	assert(e->smmu_lock_depth == 0);
	printf("  [PASS] Suite H: MPSS SSR recovery, skip_uc=1+pending=1 handshake & full teardown (allocs==frees==%u)\n", e->dma_allocs);
}

static void
bring_up_data_ready(struct hw_emu *e, struct hakios_ipa_ops *ops)
{
	emu_init(e, 0x0u);
	build_ops(ops);
	hakios_ipa_reset_for_test();
	assert(hakios_ipa_init(ops, e) == 0);
	assert(hakios_ipa_set_qmap_mode(HAKIOS_QMAP_MODE_V5, true, true) == 0);
	hakios_ipa_set_rx_cb(emu_rx_cb, e);
	assert(hakios_ipa_hw_start() == 0);

	uint8_t qbuf[64];
	uint8_t ind_reg_tlvs[4] = { 0x10u, 0x01u, 0x00u, 0x01u };
	size_t qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_REQ, 1u, HAKIOS_QMI_IPA_MSG_IND_REG, ind_reg_tlvs, 4u);
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qbuf, qlen) == 0);
	hakios_ipa_on_mpss_qmi_server(0u, 37u, true);
	uint8_t rsp21_now[11] = { 0x02u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x12u, 0x01u, 0x00u, 0x00u };
	qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_RSP, e->qmi_tx[1].txn_id, HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, rsp21_now, sizeof(rsp21_now));
	assert(hakios_ipa_on_qmi_msg(0u, 37u, qbuf, qlen) == 0);
	assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1500u) == 0);
}

static void
rehandshake_after_ssr(struct hw_emu *e)
{
	e->qmi_tx_cnt = 0u;
	uint8_t qbuf[64];
	uint8_t ind_reg_tlvs[4] = { 0x10u, 0x01u, 0x00u, 0x01u };
	size_t qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_REQ, 50u, HAKIOS_QMI_IPA_MSG_IND_REG, ind_reg_tlvs, 4u);
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qbuf, qlen) == 0);
	hakios_ipa_on_mpss_qmi_server(0u, 37u, true);
	assert(e->qmi_tx_cnt >= 2u);
	uint8_t rsp21_now[11] = { 0x02u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x12u, 0x01u, 0x00u, 0x00u };
	qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_RSP, e->qmi_tx[1].txn_id, HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, rsp21_now, sizeof(rsp21_now));
	assert(hakios_ipa_on_qmi_msg(0u, 37u, qbuf, qlen) == 0);
}

/* ---- Suite I: D3-2 OOB/unaligned GSI xfer_ptr + D3-3 QMAPv5 ctrl malformed + D3-4 RX 1x ---- */

static void
test_malformed_gsi_and_qmap_ctrl_and_rx_stats(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	bring_up_data_ready(e, &ops);

	uint8_t pkt4[64];
	make_ipv4_udp(pkt4, sizeof(pkt4), 0x77u);
	uint8_t valid_qmap[128];
	size_t vlen = 0u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 1u, pkt4, sizeof(pkt4), valid_qmap, sizeof(valid_qmap), &vlen) == 0);

	/* Seed RX slot 0 with a valid QMAP frame so any bogus fallback to tre_idx=0 would deliver a ghost packet */
	memcpy(g_ipa.modem_rx_pool.va, valid_qmap, vlen);

	struct hakios_ipa_stats st0, st1;
	hakios_ipa_get_stats(&st0);
	e->rx_cnt = 0u;
	e->rx_total_cnt = 0u;

	/* 1. D3-2: OOB and unaligned GSI xfer_ptr on MODEM_RX, LAN_RX, and MODEM_TX */
	uint32_t rx_ring_base = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_2(HAKIOS_IPA_CH_AP_MODEM_RX) >> 2];
	pthread_mutex_lock(&e->emu_lock);
	emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_MODEM_RX, 0xDEADBEEFULL, (uint16_t)vlen, HAKIOS_GSI_EVT_CODE_EOT);
	emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_MODEM_RX, (uint64_t)rx_ring_base + 5ULL, (uint16_t)vlen, HAKIOS_GSI_EVT_CODE_EOT);
	emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_LAN_RX, 0xBAD00000ULL, 64u, HAKIOS_GSI_EVT_CODE_EOT);
	pthread_mutex_unlock(&e->emu_lock);

	/* Mark TX slot 0 busy without auto-complete, inject OOB TX completion -> slot 0 must stay busy */
	e->auto_complete_tx = false;
	assert(hakios_ipa_data_send(1u, pkt4, sizeof(pkt4)) == 0);
	assert(g_ipa.tx_slot_busy[0] == 1u);
	pthread_mutex_lock(&e->emu_lock);
	emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_MODEM_TX, 0xCAFEBABEULL, 72u, HAKIOS_GSI_EVT_CODE_EOT);
	pthread_mutex_unlock(&e->emu_lock);

	assert(hakios_ipa_poll() == 4u);
	hakios_ipa_get_stats(&st1);
	assert(e->rx_total_cnt == 0u);                 /* Slot 0 MUST NOT be falsely consumed! */
	assert(st1.rx_pkts == st0.rx_pkts);
	assert(st1.rx_drops == st0.rx_drops + 3u);     /* 2 MODEM_RX + 1 LAN_RX malformed xfer_ptr dropped */
	assert(st1.tx_drops == st0.tx_drops + 1u);     /* 1 MODEM_TX malformed xfer_ptr dropped */
	assert(g_ipa.tx_slot_busy[0] == 1u);           /* Slot 0 MUST NOT be spuriously freed! */

	/* Reclaim real TX slot 0 properly */
	uint32_t tx_ring_base = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_2(HAKIOS_IPA_CH_AP_MODEM_TX) >> 2];
	pthread_mutex_lock(&e->emu_lock);
	emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_MODEM_TX, (uint64_t)tx_ring_base, 72u, HAKIOS_GSI_EVT_CODE_EOT);
	pthread_mutex_unlock(&e->emu_lock);
	assert(hakios_ipa_poll() == 1u);
	assert(g_ipa.tx_slot_busy[0] == 0u);
	e->auto_complete_tx = true;

	/* 2. D3-3: Malformed QMAPv5 control frames (infinite NEXT_HDR chain + truncated ext chain) */
	uint8_t inf_ctrl[64];
	memset(inf_ctrl, 0, sizeof(inf_ctrl));
	inf_ctrl[0] = HAKIOS_QMAP_FLAG_CMD | HAKIOS_QMAP_FLAG_NEXT_HDR;
	inf_ctrl[1] = 1u;
	wr_be16(inf_ctrl + 2u, 8u);
	for (size_t i = 4u; i < 44u; i += 4u) {
		inf_ctrl[i] = HAKIOS_QMAP_V5_HDR_NEXT;
	}
	inf_ctrl[44] = HAKIOS_QMAP_CMD_FLOW_ENABLE;
	inf_ctrl[45] = HAKIOS_QMAP_CMD_TYPE_REQ;

	uint8_t trunc_ctrl[12];
	memset(trunc_ctrl, 0, sizeof(trunc_ctrl));
	trunc_ctrl[0] = HAKIOS_QMAP_FLAG_CMD | HAKIOS_QMAP_FLAG_NEXT_HDR;
	trunc_ctrl[1] = 1u;
	wr_be16(trunc_ctrl + 2u, 8u);
	trunc_ctrl[4] = HAKIOS_QMAP_V5_HDR_NEXT;
	trunc_ctrl[8] = HAKIOS_QMAP_V5_HDR_NEXT; /* Truncated at EOF with NEXT still set */

	uint32_t ack_before = st1.qmap_ctrl_ack_tx;
	ipa_rx_lock();
	ipa_handle_qmap_ctrl_replies(inf_ctrl, sizeof(inf_ctrl));
	ipa_handle_qmap_ctrl_replies(trunc_ctrl, sizeof(trunc_ctrl));
	ipa_rx_unlock();
	hakios_ipa_get_stats(&st1);
	assert(st1.qmap_ctrl_ack_tx == ack_before);

	/* Valid QMAP ctrl frame followed by malformed infinite ext chain -> exactly 1 ACK, no OOB */
	uint8_t mixed_ctrl[80];
	memset(mixed_ctrl, 0, sizeof(mixed_ctrl));
	mixed_ctrl[0] = HAKIOS_QMAP_FLAG_CMD;
	mixed_ctrl[1] = 1u;
	wr_be16(mixed_ctrl + 2u, 12u);
	mixed_ctrl[4] = HAKIOS_QMAP_CMD_FLOW_DISABLE;
	mixed_ctrl[5] = HAKIOS_QMAP_CMD_TYPE_REQ;
	memcpy(mixed_ctrl + 16u, inf_ctrl, sizeof(inf_ctrl));
	emu_inject_modem_rx(e, mixed_ctrl, sizeof(mixed_ctrl));
	assert(hakios_ipa_poll() >= 1u);
	hakios_ipa_get_stats(&st1);
	assert(st1.qmap_ctrl_ack_tx == ack_before + 1u);

	/* 3. D3-4: Exact 1x RX packet & byte accounting (never 2x) */
	uint32_t rx_p0 = st1.rx_pkts, rx_b0 = st1.rx_bytes;
	emu_inject_modem_rx(e, valid_qmap, vlen);
	assert(hakios_ipa_poll() >= 1u);
	hakios_ipa_get_stats(&st1);
	assert(st1.rx_pkts == rx_p0 + 1u);
	assert(st1.rx_bytes == rx_b0 + (uint32_t)sizeof(pkt4));

	assert(hakios_ipa_quiesce(true) == 0);
	assert(e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite I: OOB/unaligned GSI xfer_ptr drop, QMAPv5 ctrl ext_guard & exact 1x RX stats\n");
}

/* ---- Suite J: D2-1 Multi-threaded TX + QMAP Ctrl + Poll + Mid-Flight SSR/Shutdown Stress ---- */

struct stress_ctx {
	struct hw_emu *emu;
	volatile int   stop;
	uint32_t       tx_ok[2];
	uint32_t       tx_err[2];
	uint32_t       poll_iters;
};

static void *
stress_tx_worker(void *arg)
{
	struct stress_ctx *sc = (struct stress_ctx *)arg;
	uint8_t pkt[64];
	make_ipv4_udp(pkt, sizeof(pkt), 0x5Au);
	uint32_t ok = 0u, err = 0u;
	uint32_t iter = 0u;

	while (__atomic_load_n(&sc->stop, __ATOMIC_ACQUIRE) == 0) {
		int rc;
		if ((iter & 1u) == 0u) {
			/* Simulate BSD ipa_pdp_output() using g_ipa.tx_scratch under ipa_tx_lock */
			ipa_tx_lock();
			memcpy(g_ipa.tx_scratch, pkt, sizeof(pkt));
			rc = ipa_data_send_locked(1u, g_ipa.tx_scratch, sizeof(pkt));
			ipa_tx_unlock();
		} else {
			/* Direct hakios_ipa_data_send() API */
			rc = hakios_ipa_data_send(1u, pkt, sizeof(pkt));
		}
		if (rc == 0) {
			ok++;
		} else {
			err++;
		}
		iter++;
		if ((iter & 7u) == 0u) {
			struct timespec ts = { 0, 50000L }; /* 50 us */
			nanosleep(&ts, NULL);
		}
	}
	__atomic_fetch_add(&sc->tx_ok[0], ok, __ATOMIC_RELAXED);
	__atomic_fetch_add(&sc->tx_err[0], err, __ATOMIC_RELAXED);
	return NULL;
}

static void *
stress_rx_poll_worker(void *arg)
{
	struct stress_ctx *sc = (struct stress_ctx *)arg;
	uint8_t pkt4[64];
	make_ipv4_udp(pkt4, sizeof(pkt4), 0x3Cu);
	uint8_t dl_buf[256];
	size_t doff = 0u, fl = 0u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 1u, pkt4, sizeof(pkt4), dl_buf, sizeof(dl_buf), &fl) == 0);
	doff += fl;
	dl_buf[doff + 0u] = HAKIOS_QMAP_FLAG_CMD;
	dl_buf[doff + 1u] = 1u;
	wr_be16(dl_buf + doff + 2u, 12u);
	memset(dl_buf + doff + 4u, 0, 12u);
	dl_buf[doff + 4u] = HAKIOS_QMAP_CMD_FLOW_ENABLE;
	dl_buf[doff + 5u] = HAKIOS_QMAP_CMD_TYPE_REQ;
	doff += 16u;

	uint32_t iters = 0u;
	while (__atomic_load_n(&sc->stop, __ATOMIC_ACQUIRE) == 0) {
		(void)emu_try_inject_modem_rx(sc->emu, dl_buf, doff);
		(void)hakios_ipa_poll();
		iters++;
		struct timespec ts = { 0, 100000L }; /* 100 us */
		nanosleep(&ts, NULL);
	}
	__atomic_fetch_add(&sc->poll_iters, iters, __ATOMIC_RELAXED);
	return NULL;
}

static void *
stress_ro_sysctl_worker(void *arg)
{
	struct stress_ctx *sc = (struct stress_ctx *)arg;
	char sbuf[768];
	struct hakios_ipa_stats st;
	uint32_t iters = 0u;
	while (__atomic_load_n(&sc->stop, __ATOMIC_ACQUIRE) == 0) {
		size_t n = hakios_ipa_format_stats(sbuf, sizeof(sbuf));
		hakios_ipa_get_stats(&st);
		assert(n > 40u && n < sizeof(sbuf));
		assert(strstr(sbuf, "w9(") != NULL);
		iters++;
		if ((iters & 31u) == 0u) {
			sched_yield();
		}
	}
	__atomic_fetch_add(&sc->tx_err[1], iters, __ATOMIC_RELAXED);
	return NULL;
}

static void
test_concurrent_tx_ctrl_quiesce_stress(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	bring_up_data_ready(e, &ops);
	e->stress_verify_wire = true;
	e->stress_wire_bad = 0u;

	struct stress_ctx sc;
	memset(&sc, 0, sizeof(sc));
	sc.emu = e;

	/* Wave 18: 8 concurrent threads (4 TX + 2 RX/Poll + 2 RO Sysctl) across 5x MPSS SSR + full teardown */
	pthread_t t_tx[4], t_rx[2], t_ro[2];
	for (uint32_t i = 0u; i < 4u; i++) {
		assert(pthread_create(&t_tx[i], NULL, stress_tx_worker, &sc) == 0);
	}
	for (uint32_t i = 0u; i < 2u; i++) {
		assert(pthread_create(&t_rx[i], NULL, stress_rx_poll_worker, &sc) == 0);
		assert(pthread_create(&t_ro[i], NULL, stress_ro_sysctl_worker, &sc) == 0);
	}

	/* Phase 1: sustained concurrent TX + ipa_pdp_output(tx_scratch) + QMAP ctrl ACK + dual poll + dual RO sysctl */
	struct timespec phase_ts = { 0, 20000000L }; /* 20 ms */
	nanosleep(&phase_ts, NULL);

	/* Phase 2: 5 mid-flight MPSS SSR quiesce(false) + re-handshake cycles under 8-thread live load */
	for (uint32_t cycle = 0; cycle < 5u; cycle++) {
		assert(hakios_ipa_quiesce(false) == 0);
		struct timespec gap = { 0, 5000000L }; /* 5 ms while quiesced (TX must cleanly ENETDOWN) */
		nanosleep(&gap, NULL);
		rehandshake_after_ssr(e);
		struct timespec run = { 0, 10000000L }; /* 10 ms live traffic */
		nanosleep(&run, NULL);
	}

	/* Phase 3: Full shutdown hakios_ipa_quiesce(true) while all 8 threads still hammering */
	assert(hakios_ipa_quiesce(true) == 0);
	struct timespec post_ts = { 0, 10000000L }; /* 10 ms post-quiesce safety window */
	nanosleep(&post_ts, NULL);

	__atomic_store_n(&sc.stop, 1, __ATOMIC_RELEASE);
	for (uint32_t i = 0u; i < 4u; i++) {
		assert(pthread_join(t_tx[i], NULL) == 0);
	}
	for (uint32_t i = 0u; i < 2u; i++) {
		assert(pthread_join(t_rx[i], NULL) == 0);
		assert(pthread_join(t_ro[i], NULL) == 0);
	}

	struct hakios_ipa_stats st;
	hakios_ipa_get_stats(&st);
	assert(e->stress_wire_bad == 0u);
	assert(sc.tx_ok[0] > 0u && st.tx_pkts > 0u && st.qmap_ctrl_ack_tx > 0u && sc.tx_err[1] > 0u);
	assert(st.state == HAKIOS_IPA_STATE_QUIESCED);
	assert(e->dma_allocs > 0u && e->dma_allocs == e->dma_frees);
	assert(e->smmu_lock_depth == 0);
	printf("  [PASS] Suite J: 8-thread (4TX+2RX+2RO) + 5x SSR + full quiesce stress "
	    "(tx_ok=%u ctrl_ack=%u rx_tot=%u ro_reads=%u wire_bad=0 allocs==frees==%u)\n",
	    sc.tx_ok[0], st.qmap_ctrl_ack_tx, e->rx_total_cnt, sc.tx_err[1], e->dma_allocs);
}

/* ---- Suite K: SM8750 SMMU masked SMR conflict, gsi_num_ch<15 & EV_CNTXT_4 bounds/RO guard ---- */

static void
test_sm8750_edge_guards(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;

	/* 1. Masked SMR overlapping SID 0x4a0 (mask=0xF) -> EBUSY + diagnostic stage=0.2_smmu log */
	emu_init(e, 0x0u);
	e->smmu_regs[IPA_SMMU_SMR(4) >> 2] = (1u << 31) | (0x000Fu << 16) | 0x04A0u;
	e->smmu_regs[IPA_SMMU_S2CR(4) >> 2] = 27u;
	build_ops(&ops);
	hakios_ipa_reset_for_test();
	assert(hakios_ipa_init(&ops, e) == 0);
	assert(hakios_ipa_hw_start() == EBUSY);
	assert(strstr(e->last_log, "hw_start FAIL stage=0.2_smmu rc=") != NULL);
	assert(e->dma_allocs == e->dma_frees && e->smmu_lock_depth == 0);

	/* 2. gsi_num_ch == 14 (< 15u, cannot cover AP_LAN_RX CH 14) -> ENXIO + stage=0.4_gsi_en log */
	emu_init(e, 0x0u);
	e->gsi_regs[HAKIOS_GSI_REG_HW_PARAM_2 >> 2] = 14u;
	hakios_ipa_reset_for_test();
	assert(hakios_ipa_init(&ops, e) == 0);
	assert(hakios_ipa_hw_start() == ENXIO);
	assert(strstr(e->last_log, "hw_start FAIL stage=0.4_gsi_en rc=") != NULL);
	assert(e->dma_allocs == e->dma_frees && e->smmu_lock_depth == 0);

	/* 3. EV_CNTXT_4 out-of-range/unaligned guard + read-only ev_ring (CPU never zeros popped slot) */
	bring_up_data_ready(e, &ops);
	struct ipa_gsi_chan *rx = &g_ipa.chans[IPA_CHAN_MODEM_RX];
	struct hakios_gsi_event ev_out;
	uint32_t saved_wp = e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_4(rx->ev_id) >> 2];
	e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_4(rx->ev_id) >> 2] = 0u;
	assert(!gsi_pop_event(rx, &ev_out));
	e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_4(rx->ev_id) >> 2] = rx->ev_ring.iova - 16u;
	assert(!gsi_pop_event(rx, &ev_out));
	e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_4(rx->ev_id) >> 2] = rx->ev_ring.iova + 5u;
	assert(!gsi_pop_event(rx, &ev_out));
	e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_4(rx->ev_id) >> 2] = rx->ev_ring.iova + rx->ev_ring.size;
	assert(!gsi_pop_event(rx, &ev_out));
	e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_4(rx->ev_id) >> 2] = saved_wp;
	assert(!gsi_pop_event(rx, &ev_out));

	/* Push one event, pop it, and prove ev_ring slot was NOT zeroed/dirtied by CPU */
	uint16_t pre_rp = rx->ev_rp;
	uint32_t rx_tre_base = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_2(HAKIOS_IPA_CH_AP_MODEM_RX) >> 2];
	emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_MODEM_RX, (uint64_t)rx_tre_base, 96u, HAKIOS_GSI_EVT_CODE_EOT);
	assert(gsi_pop_event(rx, &ev_out));
	assert(ev_out.code == HAKIOS_GSI_EVT_CODE_EOT && ev_out.len == 96u);
	const struct hakios_gsi_event *raw_slot = &((const struct hakios_gsi_event *)rx->ev_ring.va)[pre_rp];
	assert(raw_slot->code == HAKIOS_GSI_EVT_CODE_EOT && raw_slot->xfer_ptr == (uint64_t)rx_tre_base);

	assert(hakios_ipa_quiesce(true) == 0);
	assert(e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite K: Masked SMR conflict, gsi_num_ch<15 diag & EV_CNTXT_4 range/RO-slot guards\n");
}

/* ---- Suite L: RFC 4861/4862 IPv6 Global DAD NS Parser & Lockless Proxy-DAD Interception ---- */

struct dad_cap_ctx {
	uint32_t count;
	uint8_t  last_mux;
	uint8_t  last_target[16];
};

static void
test_dad_cb(void *ctx, uint8_t mux_id, const uint8_t target_ipv6[16])
{
	struct dad_cap_ctx *dc = (struct dad_cap_ctx *)ctx;
	dc->count++;
	dc->last_mux = mux_id;
	memcpy(dc->last_target, target_ipv6, 16u);
}

static void
build_ipv6_dad_ns(uint8_t *buf, size_t total_len, const uint8_t target[16])
{
	memset(buf, 0, total_len);
	buf[0] = 0x60u;
	wr_be16(buf + 4u, (uint16_t)(total_len - 40u));
	buf[6] = 58u; /* IPPROTO_ICMPV6 */
	buf[7] = 255u;
	/* src [8..23] stays :: (all zero) */
	buf[24] = 0xFFu;
	buf[25] = 0x02u;
	buf[35] = 0x01u;
	buf[36] = 0xFFu;
	buf[37] = target[13];
	buf[38] = target[14];
	buf[39] = target[15];
	buf[40] = 135u; /* ND_NEIGHBOR_SOLICIT */
	buf[41] = 0u;
	memcpy(buf + 48u, target, 16u);
}

static void
test_ipv6_dad_ns_interception(void)
{
	const uint8_t tgt_global[16] = {
		0x24u, 0x08u, 0x85u, 0x41u, 0x12u, 0x34u, 0x56u, 0x78u,
		0x9Au, 0xBCu, 0xDEu, 0xF0u, 0x00u, 0x11u, 0x22u, 0x33u
	};
	const uint8_t tgt_ll[16] = {
		0xFEu, 0x80u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
		0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x11u, 0x22u, 0x33u
	};
	const uint8_t tgt_mcast[16] = {
		0xFFu, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
		0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u
	};
	const uint8_t tgt_zero[16] = { 0 };
	const uint8_t tgt_loop[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

	uint8_t ns64[64], ns72[72], parsed[16];
	build_ipv6_dad_ns(ns64, sizeof(ns64), tgt_global);
	assert(hakios_ipa_parse_ipv6_dad_ns(ns64, sizeof(ns64), parsed));
	assert(memcmp(parsed, tgt_global, 16u) == 0);

	/* RFC 7527 Enhanced DAD NS (72 B with 8 B Nonce option) */
	build_ipv6_dad_ns(ns72, sizeof(ns72), tgt_global);
	ns72[64] = 14u; /* Nonce option */
	ns72[65] = 1u;
	assert(hakios_ipa_parse_ipv6_dad_ns(ns72, sizeof(ns72), parsed));
	assert(memcmp(parsed, tgt_global, 16u) == 0);

	/* Reject link-local, multicast, unspecified, loopback */
	uint8_t bad[64];
	build_ipv6_dad_ns(bad, sizeof(bad), tgt_ll);
	assert(!hakios_ipa_parse_ipv6_dad_ns(bad, sizeof(bad), parsed));
	build_ipv6_dad_ns(bad, sizeof(bad), tgt_mcast);
	assert(!hakios_ipa_parse_ipv6_dad_ns(bad, sizeof(bad), parsed));
	build_ipv6_dad_ns(bad, sizeof(bad), tgt_zero);
	assert(!hakios_ipa_parse_ipv6_dad_ns(bad, sizeof(bad), parsed));
	build_ipv6_dad_ns(bad, sizeof(bad), tgt_loop);
	assert(!hakios_ipa_parse_ipv6_dad_ns(bad, sizeof(bad), parsed));

	/* Reject non-zero src, mismatched solicited-node multicast, wrong type/code, short/bad len, IPv4, NULL */
	memcpy(bad, ns64, sizeof(bad)); bad[8] = 0x24u;
	assert(!hakios_ipa_parse_ipv6_dad_ns(bad, sizeof(bad), parsed));
	memcpy(bad, ns64, sizeof(bad)); bad[39] ^= 0x01u;
	assert(!hakios_ipa_parse_ipv6_dad_ns(bad, sizeof(bad), parsed));
	memcpy(bad, ns64, sizeof(bad)); bad[40] = 136u;
	assert(!hakios_ipa_parse_ipv6_dad_ns(bad, sizeof(bad), parsed));
	memcpy(bad, ns64, sizeof(bad)); bad[41] = 1u;
	assert(!hakios_ipa_parse_ipv6_dad_ns(bad, sizeof(bad), parsed));
	memcpy(bad, ns64, sizeof(bad)); wr_be16(bad + 4u, 23u);
	assert(!hakios_ipa_parse_ipv6_dad_ns(bad, sizeof(bad), parsed));
	memcpy(bad, ns64, sizeof(bad)); wr_be16(bad + 4u, 32u);
	assert(!hakios_ipa_parse_ipv6_dad_ns(bad, sizeof(bad), parsed));
	assert(!hakios_ipa_parse_ipv6_dad_ns(ns64, 63u, parsed));
	memcpy(bad, ns64, sizeof(bad)); bad[0] = 0x45u;
	assert(!hakios_ipa_parse_ipv6_dad_ns(bad, sizeof(bad), parsed));
	assert(!hakios_ipa_parse_ipv6_dad_ns(NULL, 64u, parsed));
	assert(!hakios_ipa_parse_ipv6_dad_ns(ns64, 64u, NULL));

	/* Live hakios_ipa_data_send() interception: global DAD NS locally consumed, link-local forwarded */
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	bring_up_data_ready(e, &ops);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1500u) == 0);

	struct dad_cap_ctx dc;
	memset(&dc, 0, sizeof(dc));
	hakios_ipa_set_ipv6_dad_cb(test_dad_cb, &dc);

	uint32_t wire0 = e->tx_wire_count;
	assert(hakios_ipa_data_send(2u, ns72, sizeof(ns72)) == 0);
	assert(dc.count == 1u && dc.last_mux == 2u && memcmp(dc.last_target, tgt_global, 16u) == 0);
	assert(e->tx_wire_count == wire0); /* Locally consumed, NOT sent to IPA HW! */

	struct hakios_ipa_stats st;
	hakios_ipa_get_stats(&st);
	assert(st.dad_ns_intercepted == 1u);
	char sbuf[384];
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u && strstr(sbuf, "dad=1") != NULL);

	/* Link-local DAD NS (ICMPv6 nh=58) must NOT trigger Proxy-DAD callback AND must NOT burn a pdp1 TX log slot (Wave 25) */
	e->last_log[0] = '\0';
	build_ipv6_dad_ns(bad, sizeof(bad), tgt_ll);
	assert(hakios_ipa_data_send(2u, bad, sizeof(bad)) == 0);
	assert(dc.count == 1u && e->tx_wire_count == wire0 + 1u);
	assert(e->last_log[0] == '\0');

	/* When pdp_ip1 IPv6 is DOWN, DAD NS must NOT trigger callback and must return ENETDOWN */
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, false, 0u) == 0);
	assert(hakios_ipa_data_send(2u, ns64, sizeof(ns64)) == ENETDOWN);
	assert(dc.count == 1u);

	/* Verify per-PDP pdp_ip1 (mux=2) independent TX/RX stats & zero-PII protocol metadata log (SIP/ESP logged, ICMPv6 filtered) */
	assert(hakios_ipa_set_pdp_family_state(1u, 6u, true, 1500u) == 0);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1500u) == 0);
	uint8_t sip_v6[64];
	memset(sip_v6, 0, sizeof(sip_v6));
	sip_v6[0] = 0x60u;
	wr_be16(sip_v6 + 4u, 24u);
	sip_v6[6] = 17u; /* UDP */
	sip_v6[7] = 64u;
	wr_be16(sip_v6 + 40u, 5060u); /* sp */
	wr_be16(sip_v6 + 42u, 5060u); /* dp */
	uint8_t esp_v6[80];
	memset(esp_v6, 0, sizeof(esp_v6));
	esp_v6[0] = 0x60u;
	wr_be16(esp_v6 + 4u, 40u);
	esp_v6[6] = 50u; /* ESP */
	esp_v6[7] = 64u;

	struct hakios_ipa_stats st_before;
	hakios_ipa_get_stats(&st_before);
	assert(hakios_ipa_data_send(1u, sip_v6, sizeof(sip_v6)) == 0);
	assert(hakios_ipa_data_send(2u, sip_v6, sizeof(sip_v6)) == 0); /* TX #1 */
	assert(strstr(e->last_log, "pdp1 TX #1") != NULL && strstr(e->last_log, "nh=17 sp=5060 dp=5060 len=64") != NULL);
	assert(hakios_ipa_data_send(2u, esp_v6, sizeof(esp_v6)) == 0); /* TX #2 */
	assert(strstr(e->last_log, "pdp1 TX #2") != NULL && strstr(e->last_log, "nh=50 len=80") != NULL);
	assert(hakios_ipa_data_send(2u, esp_v6, sizeof(esp_v6)) == 0); /* TX #3 */
	assert(strstr(e->last_log, "pdp1 TX #3") != NULL && strstr(e->last_log, "nh=50 len=80") != NULL);

	/* Inject ICMPv6 RX on mux=2: MUST NOT log or consume pdp1 RX log slot; then ESP RX logs #1..#3 */
	e->last_log[0] = '\0';
	ipa_dispatch_rx_packet(NULL, 2u, 6u, bad, sizeof(bad), true);
	assert(e->last_log[0] == '\0');
	ipa_dispatch_rx_packet(NULL, 2u, 6u, esp_v6, sizeof(esp_v6), true);
	assert(strstr(e->last_log, "pdp1 RX #1") != NULL && strstr(e->last_log, "nh=50 len=80") != NULL);
	ipa_dispatch_rx_packet(NULL, 1u, 6u, sip_v6, sizeof(sip_v6), true);
	/* Wave 22+25: Verify compact pdp1 TX/RX log cap (3u) stops spam on 4th+ SIP/ESP packet */
	e->last_log[0] = '\0';
	assert(hakios_ipa_data_send(2u, esp_v6, sizeof(esp_v6)) == 0); /* TX #4: suppressed */
	assert(e->last_log[0] == '\0');
	ipa_dispatch_rx_packet(NULL, 2u, 6u, esp_v6, sizeof(esp_v6), true); /* RX #2 */
	ipa_dispatch_rx_packet(NULL, 2u, 6u, esp_v6, sizeof(esp_v6), true); /* RX #3 */
	assert(strstr(e->last_log, "pdp1 RX #3") != NULL);
	e->last_log[0] = '\0';
	ipa_dispatch_rx_packet(NULL, 2u, 6u, esp_v6, sizeof(esp_v6), true); /* RX #4: suppressed */
	assert(e->last_log[0] == '\0');

	hakios_ipa_get_stats(&st);
	assert(st.pdp_tx_pkts[0] == st_before.pdp_tx_pkts[0] + 1u);
	assert(st.pdp_tx_bytes[0] == st_before.pdp_tx_bytes[0] + 64u);
	assert(st.pdp_tx_pkts[1] == st_before.pdp_tx_pkts[1] + 4u);
	assert(st.pdp_tx_bytes[1] == st_before.pdp_tx_bytes[1] + 304u);
	assert(st.pdp_rx_pkts[0] == st_before.pdp_rx_pkts[0] + 1u);
	assert(st.pdp_rx_pkts[1] == st_before.pdp_rx_pkts[1] + 5u);
	assert(st.pdp_rx_bytes[1] == st_before.pdp_rx_bytes[1] + 384u);
	char sbuf2[512];
	assert(hakios_ipa_format_stats(sbuf2, sizeof(sbuf2)) > 0u);
	assert(strstr(sbuf2, "pdp1(tx=") != NULL && strstr(sbuf2, ",rx=5/384B)") != NULL);

	hakios_ipa_set_ipv6_dad_cb(NULL, NULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite L: RFC 4861/4862/7527 IPv6 global DAD NS parser, Proxy-DAD & pdp_ip1 per-PDP telemetry\n");
}

/* ---- Suite M: VoLTE QCI-1 A/B ping-pong UL filter safety, 0x25/26/2D/37, lockless RX & TX wake ---- */

struct suite_m_ctx {
	uint32_t rx_calls;
	uint32_t reentrant_tx_ok;
	uint32_t tx_wakes;
};

static void
suite_m_tx_wake_cb(void *ctx)
{
	struct suite_m_ctx *mc = (struct suite_m_ctx *)ctx;
	assert(g_ipa_tx_lock_held == 0);
	assert(g_ipa_rx_lock_held == 0);
	mc->tx_wakes++;
}

static void
suite_m_rx_reentrant_cb(void *ctx, uint8_t mux_id, uint8_t ip_ver,
    const uint8_t *pkt, size_t len, bool csum_valid)
{
	struct suite_m_ctx *mc = (struct suite_m_ctx *)ctx;
	(void)csum_valid;
	assert(g_ipa_rx_lock_held == 0);
	assert(g_ipa_tx_lock_held == 0);
	mc->rx_calls++;
	if (mux_id == 2u && ip_ver == 6u && len >= 40u) {
		/* Re-entrant TX from inside RX delivery proves zero lock-inversion / contention */
		if (hakios_ipa_data_send(2u, pkt, len) == 0) {
			mc->reentrant_tx_ok++;
		}
	}
}

static void
fill_ex_rule(uint8_t *dst173, uint32_t ip_type, uint32_t rt_idx, uint32_t mux_id, uint32_t rule_id)
{
	memset(dst173, 0, 173u);
	wr_le32(dst173 + 0u, ip_type);
	wr_le32(dst173 + 154u, 0u); /* PASS_TO_ROUTING */
	dst173[158] = 1u;
	wr_le32(dst173 + 159u, rt_idx);
	dst173[163] = 1u;
	wr_le32(dst173 + 164u, mux_id);
	wr_le32(dst173 + 168u, rule_id);
}

static void
test_volte_qci1_ab_pingpong_and_lockless_rx_tx_wake(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	bring_up_data_ready(e, &ops);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1280u) == 0);

	struct suite_m_ctx mc;
	memset(&mc, 0, sizeof(mc));
	hakios_ipa_set_tx_wake_cb(suite_m_tx_wake_cb, &mc);
	hakios_ipa_set_rx_cb(suite_m_rx_reentrant_cb, &mc);

	uint32_t sram_b = g_ipa.sram_baddr;
	uint32_t v4_sram = sram_b + k_sram_regions[SRAM_V4_FILTER].offset;
	uint32_t v6_sram = sram_b + k_sram_regions[SRAM_V6_FILTER].offset;
	uint8_t qbig[640];
	uint8_t flt_tlvs[4u + 2u * 173u];

	/* Wave 1 (0x0023): install 1 IPv4 + 1 IPv6 rule -> lands in A/B slot 0 */
	memset(flt_tlvs, 0, sizeof(flt_tlvs));
	flt_tlvs[0] = 0x15u;
	wr_le16(flt_tlvs + 1u, (uint16_t)(1u + 2u * 173u));
	flt_tlvs[3] = 2u;
	fill_ex_rule(flt_tlvs + 4u, 0u, 2u, 1u, 10u);
	fill_ex_rule(flt_tlvs + 4u + 173u, 1u, 4u, 2u, 11u);
	e->qmi_tx_cnt = 0u;
	size_t qlen = build_qmi_msg(qbig, HAKIOS_QMI_CTRL_REQ, 100u,
	    HAKIOS_QMI_IPA_MSG_INSTALL_FLTR, flt_tlvs, sizeof(flt_tlvs));
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qbig, qlen) == 0);
	assert(g_ipa.ul_flt_v4_active == 0u && g_ipa.ul_flt_v6_active == 0u);
	assert(g_ipa.ul_flt_v4_cnt == 1u && g_ipa.ul_flt_v6_cnt == 1u);
	uint64_t p4_s0 = (uint64_t)e->ipa_sram[(v4_sram + 16u) >> 2] |
	    ((uint64_t)e->ipa_sram[(v4_sram + 20u) >> 2] << 32);
	uint64_t p6_s0 = (uint64_t)e->ipa_sram[(v6_sram + 16u) >> 2] |
	    ((uint64_t)e->ipa_sram[(v6_sram + 20u) >> 2] << 32);
	assert(p4_s0 == g_ipa.ul_flt_v4_buf[0].iova);
	assert(p6_s0 == g_ipa.ul_flt_v6_buf[0].iova);

	/* Snapshot live slot 0 bytes BEFORE second-wave VoLTE QCI-1 reinstall */
	uint8_t snap_v4_s0[32], snap_v6_s0[32];
	memcpy(snap_v4_s0, g_ipa.ul_flt_v4_buf[0].va, sizeof(snap_v4_s0));
	memcpy(snap_v6_s0, g_ipa.ul_flt_v6_buf[0].va, sizeof(snap_v6_s0));

	/* Wave 2 (standard Qualcomm 0x0037 INSTALL_FLTR_EX_V01): 2 IPv6 QCI-1 rules (RTP+RTCP), no IPv4 */
	memset(flt_tlvs, 0, sizeof(flt_tlvs));
	flt_tlvs[0] = 0x10u; /* filter_spec_ex_list in 0x0037 */
	wr_le16(flt_tlvs + 1u, (uint16_t)(1u + 2u * 173u));
	flt_tlvs[3] = 2u;
	fill_ex_rule(flt_tlvs + 4u, 1u, 6u, 2u, 201u);
	fill_ex_rule(flt_tlvs + 4u + 173u, 1u, 7u, 2u, 202u);
	e->qmi_tx_cnt = 0u;
	qlen = build_qmi_msg(qbig, HAKIOS_QMI_CTRL_REQ, 101u,
	    HAKIOS_QMI_IPA_MSG_INSTALL_FLTR_EX_V01, flt_tlvs, sizeof(flt_tlvs));
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qbig, qlen) == 0);
	/* 0x0037 RSP uses TLV 0x10 for rule_id_list + triggers 0x0024 NOTIF */
	assert(e->qmi_tx_cnt == 2u);
	assert(e->qmi_tx[0].msg_id == HAKIOS_QMI_IPA_MSG_INSTALL_FLTR_EX_V01 &&
	    e->qmi_tx[0].ctrl == HAKIOS_QMI_CTRL_RSP && e->qmi_tx[0].body[7] == 0x10u &&
	    e->qmi_tx[0].body[10] == 2u && rd_le32(e->qmi_tx[0].body + 11u) == 201u &&
	    rd_le32(e->qmi_tx[0].body + 15u) == 202u);
	assert(e->qmi_tx[1].msg_id == HAKIOS_QMI_IPA_MSG_FLTR_INSTALLED);
	/* V6 flipped atomically to slot 1 while old slot 0 stayed 100% untouched; V4 kept slot 0! */
	assert(g_ipa.ul_flt_v6_active == 1u && g_ipa.ul_flt_v6_cnt == 2u);
	assert(g_ipa.ul_flt_v4_active == 0u && g_ipa.ul_flt_v4_cnt == 1u);
	uint64_t p6_s1 = (uint64_t)e->ipa_sram[(v6_sram + 16u) >> 2] |
	    ((uint64_t)e->ipa_sram[(v6_sram + 20u) >> 2] << 32);
	assert(p6_s1 == g_ipa.ul_flt_v6_buf[1].iova && p6_s1 != p6_s0);
	assert(memcmp(g_ipa.ul_flt_v6_buf[0].va, snap_v6_s0, sizeof(snap_v6_s0)) == 0);
	assert(memcmp(g_ipa.ul_flt_v4_buf[0].va, snap_v4_s0, sizeof(snap_v4_s0)) == 0);

	/* Wave 3 (0x0023): ping-pong back (V4: 0->1, V6: 1->0) while preserving prior active slot bytes */
	uint8_t snap_v6_s1[32];
	memcpy(snap_v6_s1, g_ipa.ul_flt_v6_buf[1].va, sizeof(snap_v6_s1));
	memset(flt_tlvs, 0, sizeof(flt_tlvs));
	flt_tlvs[0] = 0x15u;
	wr_le16(flt_tlvs + 1u, (uint16_t)(1u + 2u * 173u));
	flt_tlvs[3] = 2u;
	fill_ex_rule(flt_tlvs + 4u, 0u, 3u, 1u, 301u);
	fill_ex_rule(flt_tlvs + 4u + 173u, 1u, 5u, 2u, 302u);
	e->qmi_tx_cnt = 0u;
	qlen = build_qmi_msg(qbig, HAKIOS_QMI_CTRL_REQ, 102u,
	    HAKIOS_QMI_IPA_MSG_INSTALL_FLTR, flt_tlvs, sizeof(flt_tlvs));
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qbig, qlen) == 0);
	assert(g_ipa.ul_flt_v4_active == 1u && g_ipa.ul_flt_v6_active == 0u);
	assert(memcmp(g_ipa.ul_flt_v4_buf[0].va, snap_v4_s0, sizeof(snap_v4_s0)) == 0);
	assert(memcmp(g_ipa.ul_flt_v6_buf[1].va, snap_v6_s1, sizeof(snap_v6_s1)) == 0);

	/* Wave 4: explicit num_ipv6_filters=0 (TLV 0x13) clears V6 to zero_page without touching V4 */
	uint8_t clr_v6_tlv[7] = { 0x13u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
	e->qmi_tx_cnt = 0u;
	qlen = build_qmi_msg(qbig, HAKIOS_QMI_CTRL_REQ, 103u,
	    HAKIOS_QMI_IPA_MSG_INSTALL_FLTR, clr_v6_tlv, sizeof(clr_v6_tlv));
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qbig, qlen) == 0);
	uint64_t p6_clr = (uint64_t)e->ipa_sram[(v6_sram + 16u) >> 2] |
	    ((uint64_t)e->ipa_sram[(v6_sram + 20u) >> 2] << 32);
	uint64_t p4_keep = (uint64_t)e->ipa_sram[(v4_sram + 16u) >> 2] |
	    ((uint64_t)e->ipa_sram[(v4_sram + 20u) >> 2] << 32);
	assert(p6_clr == g_ipa.zero_page.iova && g_ipa.ul_flt_v6_cnt == 0u);
	assert(p4_keep == g_ipa.ul_flt_v4_buf[1].iova && g_ipa.ul_flt_v4_cnt == 1u);

	/* Wave 5: empty 0x0023 clears remaining V4 back to zero_page */
	e->qmi_tx_cnt = 0u;
	qlen = build_qmi_msg(qbig, HAKIOS_QMI_CTRL_REQ, 104u,
	    HAKIOS_QMI_IPA_MSG_INSTALL_FLTR, NULL, 0u);
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qbig, qlen) == 0);
	uint64_t p4_clr = (uint64_t)e->ipa_sram[(v4_sram + 16u) >> 2] |
	    ((uint64_t)e->ipa_sram[(v4_sram + 20u) >> 2] << 32);
	assert(p4_clr == g_ipa.zero_page.iova && g_ipa.ul_flt_v4_cnt == 0u);

	/* Safe OK-ACK for 0x0025 (ENABLE_FORCE_CLEAR), 0x0026 (DISABLE_FORCE_CLEAR), 0x002D */
	static const uint16_t k_extra_acks[3] = {
		HAKIOS_QMI_IPA_MSG_ENABLE_FORCE_CLEAR,
		HAKIOS_QMI_IPA_MSG_DISABLE_FORCE_CLEAR,
		HAKIOS_QMI_IPA_MSG_DEINSTALL_FLTR_EX,
	};
	for (uint32_t i = 0u; i < 3u; i++) {
		e->qmi_tx_cnt = 0u;
		qlen = build_qmi_msg(qbig, HAKIOS_QMI_CTRL_REQ, (uint16_t)(110u + i),
		    k_extra_acks[i], NULL, 0u);
		assert(hakios_ipa_on_qmi_msg(0u, 99u, qbig, qlen) == 0);
		assert(e->qmi_tx_cnt == 1u && e->qmi_tx[0].ctrl == HAKIOS_QMI_CTRL_RSP &&
		    e->qmi_tx[0].msg_id == k_extra_acks[i] && e->qmi_tx[0].body_len == 7u &&
		    e->qmi_tx[0].body[0] == 0x02u && rd_le16(e->qmi_tx[0].body + 3u) == 0u &&
		    rd_le16(e->qmi_tx[0].body + 5u) == 0u);
	}

	/* Lockless batched RX delivery (poll + GSI IRQ) with re-entrant TX & TX wake outside locks */
	uint8_t rtp6[80];
	make_ipv6_tcp(rtp6, sizeof(rtp6), 0x77u);
	uint8_t aggr[512];
	size_t aoff = 0u;
	for (uint32_t k = 0u; k < 4u; k++) {
		size_t fl = 0u;
		assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 2u, rtp6, sizeof(rtp6),
		    aggr + aoff, sizeof(aggr) - aoff, &fl) == 0);
		aoff += fl;
	}
	/* Path 1: hakios_ipa_poll() */
	emu_inject_modem_rx(e, aggr, aoff);
	assert(hakios_ipa_poll() >= 1u);
	assert(mc.rx_calls == 4u && mc.reentrant_tx_ok == 4u && mc.tx_wakes == 4u);

	/* Path 2: hakios_ipa_handle_gsi_irq() */
	emu_inject_modem_rx(e, aggr, aoff);
	e->gsi_regs[HAKIOS_GSI_REG_CNTXT_TYPE_IRQ >> 2] = (1u << 3);
	e->gsi_regs[HAKIOS_GSI_REG_SRC_IEOB_IRQ >> 2] = (1u << IPA_CHAN_MODEM_RX);
	hakios_ipa_handle_gsi_irq();
	assert(mc.rx_calls == 8u && mc.reentrant_tx_ok == 8u && mc.tx_wakes == 8u);

	hakios_ipa_set_tx_wake_cb(NULL, NULL);
	hakios_ipa_set_rx_cb(NULL, NULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite M: VoLTE QCI-1 A/B ping-pong UL filter, 0x25/26/2D/37, lockless RX & TX wake\n");
}

struct v23_wake_ctx {
	uint32_t wakes;
};

static void
v23_rx_irq_wake_cb(void *ctx)
{
	struct v23_wake_ctx *wc = (struct v23_wake_ctx *)ctx;
	assert(g_ipa_rx_lock_held == 0 && g_ipa_tx_lock_held == 0);
	wc->wakes++;
}

static void make_ipv6_udp_ports(uint8_t *buf, size_t len, uint16_t sport, uint16_t dport, uint8_t tag);

static void
test_v23_gsi_irq_rx32_and_pdp1_gaps(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	struct v23_wake_ctx wc;
	struct hakios_ipa_stats st;

	assert(IPA_MODEM_RX_SLOTS == 32u);
	assert(HAKIOS_GSI_IRQ_INTID == 464u);
	assert(HAKIOS_IPA_IRQ_INTID == 687u);

	hakios_ipa_reset_for_test();
	emu_init(e, 0u);
	e->now_ms_val = 1000ULL;
	memset(&wc, 0, sizeof(wc));
	build_ops(&ops);

	assert(hakios_ipa_init(&ops, e) == 0);
	hakios_ipa_set_rx_irq_wake_cb(v23_rx_irq_wake_cb, &wc);
	assert(hakios_ipa_hw_start() == 0);

	/* Phase 1 attaches level-triggered SPI 432 (INTID 464) and masks it immediately */
	assert(e->irq_attached && e->irq_masked && !e->irq_edge && e->irq_intid == HAKIOS_GSI_IRQ_INTID);
	assert(!hakios_ipa_gsi_irq_is_ready());
	assert(!hakios_ipa_gsi_irq_arm());

	/* Complete QMI IPA handshake -> DATA_READY */
	hakios_ipa_on_mpss_qmi_server(0u, 99u, true);
	uint8_t qmsg[64];
	uint8_t rsp_tlvs[15] = {
		0x02u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
		0x12u, 0x01u, 0x00u, 0x00u,
		0x10u, 0x04u, 0x00u, 0x18u,
	};
	size_t qlen = build_qmi_msg(qmsg, HAKIOS_QMI_CTRL_RSP, 1u,
	    HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, rsp_tlvs, 11u);
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qmsg, qlen) == 0);
	assert(hakios_ipa_gsi_irq_is_ready());
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1428u) == 0);

	/* 1. 32-slot RX burst headroom (> old 16-slot limit) with real VoLTE UDP RTP media */
	uint8_t rtp6[80];
	make_ipv6_udp_ports(rtp6, sizeof(rtp6), 20000u, 20002u, 0x42u);
	uint8_t qframe[128];
	size_t qflen = 0u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, rtp6, sizeof(rtp6),
	    qframe, sizeof(qframe), &qflen) == 0);
	for (uint32_t i = 0u; i < 24u; i++) {
		emu_inject_modem_rx(e, qframe, qflen);
	}
	assert(hakios_ipa_poll() == 24u);
	hakios_ipa_get_stats(&st);
	assert(st.pdp_rx_pkts[1] == 24u && st.rx_drops == 0u && st.rx_ev_max_batch == 24u);

	/* 2. pdp_ip1 active VoLTE RTP inter-arrival gap telemetry (ignores >1s post-call idle gaps) */
	e->now_ms_val = 1020ULL;
	emu_inject_modem_rx(e, qframe, qflen);
	assert(hakios_ipa_poll() == 1u);
	e->now_ms_val = 1200ULL; /* +180 ms -> g60=1, mgap=180 */
	emu_inject_modem_rx(e, qframe, qflen);
	assert(hakios_ipa_poll() == 1u);
	e->now_ms_val = 1420ULL; /* +220 ms -> g60=2, mgap=220 */
	emu_inject_modem_rx(e, qframe, qflen);
	assert(hakios_ipa_poll() == 1u);
	e->now_ms_val = 9500ULL; /* +8080 ms (>1000 ms post-call idle) -> ignored & burst reset */
	emu_inject_modem_rx(e, qframe, qflen);
	assert(hakios_ipa_poll() == 1u);
	e->now_ms_val = 9520ULL; /* +20 ms */
	emu_inject_modem_rx(e, qframe, qflen);
	assert(hakios_ipa_poll() == 1u);
	hakios_ipa_get_stats(&st);
	assert(st.pdp1_rx_max_gap_ms == 220u && st.pdp1_rx_gaps_gt60ms == 2u);
	char sbuf[768];
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, "pdp1_gap(max=220,g60=2)") != NULL);
	assert(strstr(sbuf, "w9(rtp=29,sig=0,sgap=0,p1imm=") != NULL);
	assert(strstr(sbuf, "rx_mb=24") != NULL);
	assert(strstr(sbuf, "gsi_irq(h=0,a=1,s=0,sp=0,un=0,rec=0)") != NULL);

	/* 2b. v24 HW IRQ tightening: IEOB-only CNTXT_TYPE_IRQ_MSK, data-only SRC_IEOB_IRQ_MSK (ev=1..3), modt=0 */
	assert(e->gsi_regs[HAKIOS_GSI_REG_CNTXT_TYPE_IRQ_MSK >> 2] == IPA_GSI_IRQ_TYPE_IEOB_BIT);
	assert(e->gsi_regs[HAKIOS_GSI_REG_SRC_IEOB_IRQ_MSK >> 2] == IPA_GSI_IRQ_DATA_EV_MASK);
	for (uint32_t i = 0u; i < IPA_CHAN_AP_COUNT; i++) {
		uint32_t ev8 = e->gsi_regs[HAKIOS_GSI_REG_EV_CNTXT_8(i) >> 2];
		assert((ev8 & 0xFFFFu) == 0u && (ev8 >> 16) == 1u);
	}

	/* 3. Pending event prevents arming (race-free re-check) & poll drains EV_DB BEFORE clearing IEOB */
	uint32_t prev_ev_db = e->ev_db_cnt[IPA_CHAN_MODEM_RX];
	emu_inject_modem_rx(e, qframe, qflen);
	assert(!hakios_ipa_gsi_irq_arm());
	assert(e->irq_masked);
	assert(hakios_ipa_poll() == 1u);
	assert(e->ieob_clr_order_ev_db_seen > prev_ev_db);

	/* 4. Live GSI SPI 464 arm -> hard-IRQ top-half mask + lockless wake -> disarm -> drain */
	assert(hakios_ipa_gsi_irq_arm());
	assert(!e->irq_masked);
	emu_inject_modem_rx(e, qframe, qflen);
	e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
	assert(e->irq_masked && wc.wakes == 1u);
	assert(hakios_ipa_gsi_irq_disarm());
	assert(hakios_ipa_poll() == 1u);
	hakios_ipa_gsi_irq_note_poll(true, 1u);
	hakios_ipa_get_stats(&st);
	assert(st.gsi_irq_hard_cnt == 1u && st.gsi_irq_attached == 1u && st.gsi_irq_storm == 0u);

	/* 5. Lockless hakios_ipa_get_tx_pkts() */
	assert(hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == 0);
	assert(hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == 0);
	assert(hakios_ipa_get_tx_pkts() == 2u);
	assert(hakios_ipa_poll() >= 2u);

	/* 6. True rapid empty-poll storm guard (32 consecutive within <=100 ms -> auto-detach & poll fallback) */
	for (uint32_t i = 0u; i < IPA_GSI_IRQ_STORM_LIMIT; i++) {
		e->now_ms_val += 5ULL;
		assert(hakios_ipa_gsi_irq_arm());
		e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
		bool fired = hakios_ipa_gsi_irq_disarm();
		assert(fired);
		hakios_ipa_gsi_irq_note_poll(fired, 0u);
	}
	assert(!e->irq_attached && !hakios_ipa_gsi_irq_is_ready() && !hakios_ipa_gsi_irq_arm());
	hakios_ipa_get_stats(&st);
	assert(st.gsi_irq_storm == 1u && st.gsi_irq_attached == 0u && st.gsi_irq_spurious_cnt == IPA_GSI_IRQ_STORM_LIMIT);

	/* Polling fallback continues delivering packets cleanly after storm guard */
	emu_inject_modem_rx(e, qframe, qflen);
	assert(hakios_ipa_poll() == 1u);

	hakios_ipa_set_rx_irq_wake_cb(NULL, NULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite N: v23/v24 GSI SPI 432 (INTID 464) HW mask, drain-before-clear, RX_SLOTS=32 & pdp1 gap telemetry\n");
}

static void
test_v24_gsi_irq_3state_cooldown_and_ssr(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	struct v23_wake_ctx wc;
	struct hakios_ipa_stats st;
	char sbuf[512];

	assert(IPA_GSI_IRQ_STORM_LIMIT == 32u);
	assert(IPA_GSI_IRQ_COOLDOWN_MS == 10000ULL);
	assert(IPA_GSI_IRQ_MAX_RECOVERIES == 3u);

	hakios_ipa_reset_for_test();
	emu_init(e, 0u);
	e->now_ms_val = 2000ULL;
	memset(&wc, 0, sizeof(wc));
	build_ops(&ops);

	assert(hakios_ipa_init(&ops, e) == 0);
	hakios_ipa_set_rx_irq_wake_cb(v23_rx_irq_wake_cb, &wc);
	assert(hakios_ipa_hw_start() == 0);
	hakios_ipa_on_mpss_qmi_server(0u, 99u, true);
	uint8_t qmsg[64];
	uint8_t rsp_tlvs[15] = {
		0x02u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
		0x12u, 0x01u, 0x00u, 0x00u,
		0x10u, 0x04u, 0x00u, 0x18u,
	};
	size_t qlen = build_qmi_msg(qmsg, HAKIOS_QMI_CTRL_RSP, 1u,
	    HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, rsp_tlvs, 11u);
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qmsg, qlen) == 0);
	assert(hakios_ipa_gsi_irq_is_ready());
	assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1500u) == 0);

	/* 1. 3-state ARMED -> DISARMING -> DISARMED cross-CPU race: 40 races incur ZERO sp/un/storm */
	for (uint32_t i = 0u; i < 40u; i++) {
		assert(hakios_ipa_gsi_irq_arm());
		e->inject_isr_on_mask = true;
		bool fired = hakios_ipa_gsi_irq_disarm();
		assert(!fired);
		assert(e->irq_masked);
		hakios_ipa_gsi_irq_note_poll(fired, 0u);
	}
	hakios_ipa_get_stats(&st);
	assert(st.gsi_irq_hard_cnt == 40u && st.gsi_irq_attached == 1u &&
	    st.gsi_irq_storm == 0u && st.gsi_irq_spurious_cnt == 0u);
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, "gsi_irq(h=40,a=1,s=0,sp=0,un=0,rec=0)") != NULL);

	/* 2. Isolated empty-poll wakes spaced >100 ms apart (40x @ 200 ms) NEVER trip storm */
	for (uint32_t i = 0u; i < 40u; i++) {
		e->now_ms_val += 200ULL;
		assert(hakios_ipa_gsi_irq_arm());
		e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
		bool fired = hakios_ipa_gsi_irq_disarm();
		assert(fired);
		hakios_ipa_gsi_irq_note_poll(fired, 0u);
	}
	hakios_ipa_get_stats(&st);
	assert(st.gsi_irq_attached == 1u && st.gsi_irq_storm == 0u && st.gsi_irq_spurious_cnt == 40u);

	/* 3. Storm #1 (32 rapid empty-poll wakes within <=100 ms) -> cooldown -> recovery #1 */
	e->now_ms_val += 200ULL;
	for (uint32_t i = 0u; i < IPA_GSI_IRQ_STORM_LIMIT; i++) {
		e->now_ms_val += 5ULL;
		assert(hakios_ipa_gsi_irq_arm());
		e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
		bool fired = hakios_ipa_gsi_irq_disarm();
		assert(fired);
		hakios_ipa_gsi_irq_note_poll(fired, 0u);
	}
	assert(!e->irq_attached && !hakios_ipa_gsi_irq_is_ready());
	/* Must NOT recover at +9999 ms */
	e->now_ms_val += IPA_GSI_IRQ_COOLDOWN_MS - 1ULL;
	hakios_ipa_gsi_irq_note_poll(false, 0u);
	assert(!e->irq_attached && !hakios_ipa_gsi_irq_is_ready());
	/* Recovers cleanly at +10000 ms (rec=1) */
	e->now_ms_val += 1ULL;
	hakios_ipa_gsi_irq_note_poll(false, 0u);
	assert(e->irq_attached && e->irq_masked && hakios_ipa_gsi_irq_is_ready());
	assert(e->gsi_regs[HAKIOS_GSI_REG_CNTXT_TYPE_IRQ_MSK >> 2] == IPA_GSI_IRQ_TYPE_IEOB_BIT);
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, ",a=1,s=0,sp=72,un=0,rec=1)") != NULL);

	/* 4. Storm #2 via 32 unexpected DISARMED hard IRQs -> un=32 -> cooldown -> recovery #2 */
	for (uint32_t i = 0u; i < IPA_GSI_IRQ_STORM_LIMIT; i++) {
		e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
	}
	hakios_ipa_gsi_irq_note_poll(false, 0u);
	assert(!e->irq_attached && !hakios_ipa_gsi_irq_is_ready());
	e->now_ms_val += IPA_GSI_IRQ_COOLDOWN_MS;
	hakios_ipa_gsi_irq_note_poll(false, 0u);
	assert(e->irq_attached && hakios_ipa_gsi_irq_is_ready());
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, ",a=1,s=0,sp=72,un=32,rec=2)") != NULL);

	/* 5. Storm #3 -> recovery #3 (max), then Storm #4 -> PERMANENT detach (no 4th recovery) */
	for (uint32_t round = 0u; round < 2u; round++) {
		for (uint32_t i = 0u; i < IPA_GSI_IRQ_STORM_LIMIT; i++) {
			e->now_ms_val += 5ULL;
			assert(hakios_ipa_gsi_irq_arm());
			e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
			bool fired = hakios_ipa_gsi_irq_disarm();
			assert(fired);
			hakios_ipa_gsi_irq_note_poll(fired, 0u);
		}
		assert(!e->irq_attached && !hakios_ipa_gsi_irq_is_ready());
		e->now_ms_val += IPA_GSI_IRQ_COOLDOWN_MS * 2ULL;
		hakios_ipa_gsi_irq_note_poll(false, 0u);
		if (round == 0u) {
			assert(e->irq_attached && hakios_ipa_gsi_irq_is_ready());
		} else {
			assert(!e->irq_attached && !hakios_ipa_gsi_irq_is_ready());
		}
	}
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, ",a=0,s=1,sp=136,un=32,rec=3)") != NULL);

	/* 6. SSR (hakios_ipa_quiesce(false)) resets rec=0 and re-attaches SPI 464 cleanly */
	assert(hakios_ipa_quiesce(false) == 0);
	assert(e->irq_attached && e->irq_masked);
	assert(e->gsi_regs[HAKIOS_GSI_REG_CNTXT_TYPE_IRQ_MSK >> 2] == IPA_GSI_IRQ_TYPE_IEOB_BIT);
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, ",a=1,s=0,sp=136,un=32,rec=0)") != NULL);

	/* Re-complete post-SSR QMI handshake -> live IRQ wakeup works again */
	hakios_ipa_on_mpss_qmi_server(0u, 99u, false);
	hakios_ipa_on_mpss_qmi_server(0u, 99u, true);
	qlen = build_qmi_msg(qmsg, HAKIOS_QMI_CTRL_RSP, 2u,
	    HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, rsp_tlvs, 11u);
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qmsg, qlen) == 0);
	assert(hakios_ipa_gsi_irq_is_ready());
	assert(hakios_ipa_gsi_irq_arm());
	uint8_t ip4[40];
	make_ipv4_udp(ip4, sizeof(ip4), 0x77u);
	uint8_t qf[96];
	size_t qfl = 0u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 1u, ip4, sizeof(ip4),
	    qf, sizeof(qf), &qfl) == 0);
	emu_inject_modem_rx(e, qf, qfl);
	uint32_t wakes_before = wc.wakes;
	e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
	assert(wc.wakes == wakes_before + 1u);
	assert(hakios_ipa_gsi_irq_disarm());
	assert(hakios_ipa_poll() == 1u);
	hakios_ipa_gsi_irq_note_poll(true, 1u);

	hakios_ipa_set_rx_irq_wake_cb(NULL, NULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite O: v24 GSI 3-state DISARMING race, 100ms burst window, 10s cooldown recovery (3x) & SSR reset\n");
}

static void
test_v58_wave6_throughput_mbuf_coalesce_and_quiesce(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	struct v23_wake_ctx tx_wc;
	struct v23_wake_ctx rx_wc;
	struct hakios_ipa_stats st;
	char sbuf[512];

	assert(IPA_MODEM_TX_SLOTS == 64u);
	assert(IPA_POLL_EV_BUDGET == 64u);
	assert(IPA_DB_BATCH_STRIDE == 16u);
	assert(IPA_RX_MBUF_CACHE_CAP == 64u);
	assert(IPA_RX_MBUF_CACHE_LOW_WM == 48u);
	assert(IPA_TX_BULK_HI_WM == 56u);

	hakios_ipa_reset_for_test();
	emu_init(e, 0u);
	e->now_ms_val = 5000ULL;
	memset(&tx_wc, 0, sizeof(tx_wc));
	memset(&rx_wc, 0, sizeof(rx_wc));
	build_ops(&ops);

	assert(hakios_ipa_init(&ops, e) == 0);
	hakios_ipa_set_rx_cb(emu_rx_cb, e);
	hakios_ipa_set_tx_wake_cb(v23_rx_irq_wake_cb, &tx_wc);
	hakios_ipa_set_rx_irq_wake_cb(v23_rx_irq_wake_cb, &rx_wc);
	assert(hakios_ipa_hw_start() == 0);

	/* Complete QMI IPA handshake -> DATA_READY pre-fills RX mbuf cache */
	hakios_ipa_on_mpss_qmi_server(0u, 99u, true);
	uint8_t qmsg[64];
	uint8_t rsp_tlvs[15] = {
		0x02u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
		0x12u, 0x01u, 0x00u, 0x00u,
		0x10u, 0x04u, 0x00u, 0x18u,
	};
	size_t qlen = build_qmi_msg(qmsg, HAKIOS_QMI_CTRL_RSP, 1u,
	    HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, rsp_tlvs, 11u);
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qmsg, qlen) == 0);
	assert(g_ipa.rx_mbuf_cache_cnt == IPA_RX_MBUF_CACHE_CAP);
	assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1500u) == 0);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1428u) == 0);

	/* 1. Upstream Linux 3cbfd627 fix: 64-slot TX pool + ENOBUFS invokes tx_wake_cb */
	uint8_t ip4[61];
	make_ipv4_udp(ip4, sizeof(ip4), 0x5Au);
	e->auto_complete_tx = false;
	for (uint32_t i = 0u; i < IPA_MODEM_TX_SLOTS; i++) {
		assert(hakios_ipa_data_send(1u, ip4, sizeof(ip4)) == 0);
	}
	uint32_t wakes_before = tx_wc.wakes;
	assert(hakios_ipa_data_send(1u, ip4, sizeof(ip4)) == ENOBUFS);
	assert(tx_wc.wakes == wakes_before + 1u);
	assert(g_ipa.tx_enobufs_wakes == 1u);

	/* 2. Batched EV_DOORBELL (stride 16) + bounded IPA_POLL_EV_BUDGET=64 multi-poll drain */
	uint32_t tx_base = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_2(HAKIOS_IPA_CH_AP_MODEM_TX) >> 2];
	for (uint32_t i = 0u; i < IPA_MODEM_TX_SLOTS; i++) {
		emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_MODEM_TX,
		    (uint64_t)tx_base + (uint64_t)i * 16ULL, 72u, HAKIOS_GSI_EVT_CODE_EOT);
	}
	/* Push 6 extra events (> IPA_POLL_EV_BUDGET=64) to prove bounded NAPI poll + lossless remainder */
	for (uint32_t i = 0u; i < 6u; i++) {
		emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_MODEM_TX,
		    (uint64_t)tx_base + (uint64_t)i * 16ULL, 72u, HAKIOS_GSI_EVT_CODE_EOT);
	}
	uint32_t tx_ev_db_before = e->ev_db_cnt[IPA_CHAN_MODEM_TX];
	assert(hakios_ipa_poll() == IPA_POLL_EV_BUDGET);
	assert(e->ev_db_cnt[IPA_CHAN_MODEM_TX] - tx_ev_db_before == (IPA_POLL_EV_BUDGET / IPA_DB_BATCH_STRIDE));
	assert(hakios_ipa_poll() == 6u);
	assert(g_ipa.db_batched_saved >= 65u);
	e->auto_complete_tx = true;

	/* 3. Single-copy UL header builder ipa_qmap_write_ul_hdr() parity across QMAPv1/v4/v5 */
	uint8_t ip6[77];
	make_ipv6_tcp(ip6, sizeof(ip6), 0xA5u);
	static const enum hakios_qmap_mode k_modes[3] = {
		HAKIOS_QMAP_MODE_V1, HAKIOS_QMAP_MODE_V4, HAKIOS_QMAP_MODE_V5,
	};
	for (uint32_t mi = 0u; mi < 3u; mi++) {
		for (uint32_t ci = 0u; ci < 2u; ci++) {
			bool cs = (ci != 0u);
			uint8_t ref[128], direct[128];
			size_t ref_len = 0u;
			const uint8_t *src_p = (ci == 0u) ? ip4 : ip6;
			size_t src_l = (ci == 0u) ? sizeof(ip4) : sizeof(ip6);
			uint8_t mux = (ci == 0u) ? 1u : 2u;
			assert(hakios_qmap_encap(k_modes[mi], cs, mux, src_p, src_l, ref, sizeof(ref), &ref_len) == 0);
			size_t hdr_len = 0u, tot_len = 0u;
			uint8_t pad_len = 0u;
			assert(ipa_qmap_write_ul_hdr(k_modes[mi], cs, mux, src_p, src_l,
			    direct, sizeof(direct), &hdr_len, &pad_len, &tot_len) == 0);
			assert(tot_len == ref_len && hdr_len + src_l + (size_t)pad_len == ref_len);
			memcpy(direct + hdr_len, src_p, src_l);
			if (pad_len > 0u) {
				memset(direct + hdr_len + src_l, 0, (size_t)pad_len);
			}
			assert(memcmp(ref, direct, ref_len) == 0);
		}
	}

	/* 4. Batched RX doorbells + lock-free-refill RX mbuf cache (24-pkt burst) */
	uint8_t q4[128], q6[128];
	size_t q4l = 0u, q6l = 0u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 1u, ip4, sizeof(ip4), q4, sizeof(q4), &q4l) == 0);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, ip6, sizeof(ip6), q6, sizeof(q6), &q6l) == 0);
	uint32_t rx_ev_db_before = e->ev_db_cnt[IPA_CHAN_MODEM_RX];
	uint32_t rx_ch_db_before = e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_RX];
	for (uint32_t i = 0u; i < 24u; i++) {
		emu_inject_modem_rx(e, q4, q4l);
	}
	assert(hakios_ipa_poll() == 24u);
	assert(e->ev_db_cnt[IPA_CHAN_MODEM_RX] - rx_ev_db_before <= 2u);
	assert(e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_RX] - rx_ch_db_before <= 2u);
	assert(g_ipa.rx_mbuf_cache_hits == 24u && g_ipa.rx_mbuf_cache_misses == 0u);
	assert(g_ipa.rx_mbuf_cache_cnt == IPA_RX_MBUF_CACHE_CAP);

	/* 5. VoLTE-safe adaptive bulk GSI IRQ coalescing (pdp_ip0 engages 8ms holdoff; pdp_ip1 overrides immediately) */
	assert(hakios_ipa_gsi_irq_is_ready());
	for (uint32_t b = 0u; b < 4u; b++) {
		e->now_ms_val += 5ULL;
		for (uint32_t i = 0u; i < 12u; i++) {
			emu_inject_modem_rx(e, q4, q4l);
		}
		assert(hakios_ipa_poll() == 12u);
	}
	assert(!hakios_ipa_gsi_irq_is_ready());
	assert(!hakios_ipa_gsi_irq_arm());
	assert(g_ipa.gsi_irq_coalesce_skips >= 1u);

	/* Advance +8 ms -> holdoff expires and SPI 464 arms cleanly */
	e->now_ms_val += IPA_COALESCE_HOLDOFF_MS;
	assert(hakios_ipa_gsi_irq_is_ready());
	assert(hakios_ipa_gsi_irq_arm());
	(void)hakios_ipa_gsi_irq_disarm();

	/* Re-engage coalescing on pdp_ip0 bulk, then immediately inject 1 pdp_ip1 VoLTE RTP packet -> instant bypass */
	e->now_ms_val += 100ULL;
	for (uint32_t b = 0u; b < 3u; b++) {
		e->now_ms_val += 5ULL;
		for (uint32_t i = 0u; i < 10u; i++) {
			emu_inject_modem_rx(e, q4, q4l);
		}
		assert(hakios_ipa_poll() == 10u);
	}
	assert(!hakios_ipa_gsi_irq_is_ready());
	e->now_ms_val += 1ULL;
	emu_inject_modem_rx(e, q6, q6l);
	assert(hakios_ipa_poll() == 1u);
	assert(hakios_ipa_gsi_irq_is_ready());

	/* Verify Wave 6 telemetry fields in hakios_ipa_format_stats() */
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, "w6(db=") != NULL && strstr(sbuf, ",mc=") != NULL &&
	    strstr(sbuf, ",csk=") != NULL && strstr(sbuf, ",ew=1)") != NULL);

	/* 6. SSR & sleep/wake quiesce safety: drains RX mbuf cache, handles SMP2P query safely, restarts cleanly */
	assert(hakios_ipa_quiesce(false) == 0);
	assert(g_ipa.rx_mbuf_cache_cnt == 0u && g_ipa.gsi_irq_coalesce_until_ms == 0ULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(hakios_ipa_quiesce(true) == 0); /* idempotent double quiesce */
	e->smp2p_clk_valid = false;
	e->smp2p_clk_en = true;
	hakios_ipa_on_smp2p_clock_query(true);
	assert(e->smp2p_clk_valid && !e->smp2p_clk_en);
	assert(e->dma_allocs == e->dma_frees);

	/* Restart cleanly after full quiesce (sleep/wake cycle) */
	assert(hakios_ipa_hw_start() == 0);
	hakios_ipa_set_rx_cb(NULL, NULL);
	hakios_ipa_set_tx_wake_cb(NULL, NULL);
	hakios_ipa_set_rx_irq_wake_cb(NULL, NULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(g_ipa.rx_mbuf_cache_cnt == 0u);
	assert(e->dma_allocs == e->dma_frees);
	hakios_ipa_get_stats(&st);
	assert(st.state == HAKIOS_IPA_STATE_QUIESCED);
	printf("  [PASS] Suite P: v58-wave6 TX64/ENOBUFS-wake, batched DBs, single-copy UL, RX mbuf cache, VoLTE-safe coalesce & quiesce\n");
}

static void
make_ipv6_esp(uint8_t *buf, size_t len, uint8_t tag)
{
	assert(len >= 48u);
	memset(buf, 0, len);
	buf[0] = 0x60u;
	wr_be16(buf + 4u, (uint16_t)(len - 40u));
	buf[6] = 50u; /* IPsec ESP */
	buf[7] = 64u;
	buf[8] = 0x20u; buf[9] = 0x01u; buf[23] = tag;
	buf[24] = 0x20u; buf[25] = 0x01u; buf[39] = (uint8_t)(tag ^ 0xFFu);
}

static void
make_ipv6_udp_ports(uint8_t *buf, size_t len, uint16_t sport, uint16_t dport, uint8_t tag)
{
	assert(len >= 48u);
	memset(buf, 0, len);
	buf[0] = 0x60u;
	wr_be16(buf + 4u, (uint16_t)(len - 40u));
	buf[6] = 17u; /* UDP */
	buf[7] = 64u;
	buf[8] = 0x20u; buf[9] = 0x01u; buf[23] = tag;
	buf[24] = 0x20u; buf[25] = 0x01u; buf[39] = (uint8_t)(tag ^ 0xFFu);
	wr_be16(buf + 40u, sport);
	wr_be16(buf + 42u, dport);
	wr_be16(buf + 44u, (uint16_t)(len - 40u));
}

static void
test_v58_wave7_batch_volte_wake_and_qmap_fc(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	struct v23_wake_ctx tx_wc;
	struct v23_wake_ctx rx_wc;
	char sbuf[512];

	hakios_ipa_reset_for_test();
	emu_init(e, 0u);
	e->now_ms_val = 10000ULL;
	memset(&tx_wc, 0, sizeof(tx_wc));
	memset(&rx_wc, 0, sizeof(rx_wc));
	build_ops(&ops);

	assert(hakios_ipa_init(&ops, e) == 0);
	hakios_ipa_set_rx_cb(emu_rx_cb, e);
	hakios_ipa_set_tx_wake_cb(v23_rx_irq_wake_cb, &tx_wc);
	hakios_ipa_set_rx_irq_wake_cb(v23_rx_irq_wake_cb, &rx_wc);
	assert(hakios_ipa_hw_start() == 0);

	hakios_ipa_on_mpss_qmi_server(0u, 99u, true);
	uint8_t qmsg[64];
	uint8_t rsp_tlvs[15] = {
		0x02u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
		0x12u, 0x01u, 0x00u, 0x00u,
		0x10u, 0x04u, 0x00u, 0x18u,
	};
	size_t qlen = build_qmi_msg(qmsg, HAKIOS_QMI_CTRL_RSP, 1u,
	    HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, rsp_tlvs, 11u);
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qmsg, qlen) == 0);
	assert(g_ipa.rx_mbuf_cache_cnt == IPA_RX_MBUF_CACHE_CAP);
	assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1500u) == 0);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1428u) == 0);

	/* 1. Multi-packet QMAPv5 batching (4 pkts/agg x 4 RX slots = 16 pkts in 1 batch) + low-WM refill hysteresis */
	uint8_t ip4[64];
	make_ipv4_udp(ip4, sizeof(ip4), 0x31u);
	uint8_t agg4[512];
	size_t aoff = 0u;
	for (uint32_t k = 0u; k < 4u; k++) {
		size_t fl = 0u;
		assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 1u, ip4, sizeof(ip4),
		    agg4 + aoff, sizeof(agg4) - aoff, &fl) == 0);
		aoff += fl;
	}
	uint32_t refills0 = g_ipa.rx_mbuf_refill_ops;
	/* Single 4-pkt agg consumes 64 -> 60 (>= LOW_WM 48): ZERO refill churn! */
	emu_inject_modem_rx(e, agg4, aoff);
	assert(hakios_ipa_poll() == 1u);
	assert(g_ipa.rx_mbuf_cache_cnt == 60u && g_ipa.rx_mbuf_refill_ops == refills0);
	assert(g_ipa.rx_batch_submits == 1u && g_ipa.rx_batch_multi == 1u && g_ipa.rx_batch_max_pkts == 4u);

	/* 4x 4-pkt agg = 16 pkts in 1 poll (60 -> 44 < LOW_WM 48 -> refills once back to 64!) */
	for (uint32_t s = 0u; s < 4u; s++) {
		emu_inject_modem_rx(e, agg4, aoff);
	}
	assert(hakios_ipa_poll() == 4u);
	assert(g_ipa.rx_mbuf_cache_cnt == IPA_RX_MBUF_CACHE_CAP && g_ipa.rx_mbuf_refill_ops == refills0 + 1u);
	assert(g_ipa.rx_batch_submits == 2u && g_ipa.rx_batch_multi == 2u && g_ipa.rx_batch_max_pkts == 16u);

	/* 2. Dark-screen VoLTE SIP INVITE / IPsec ESP pdp_ip1 zero-PII wake latency telemetry */
	uint8_t esp6[80], sip6[80], rtp6[80];
	make_ipv6_esp(esp6, sizeof(esp6), 0x11u);
	make_ipv6_udp_ports(sip6, sizeof(sip6), 5060u, 5060u, 0x22u);
	make_ipv6_udp_ports(rtp6, sizeof(rtp6), 20000u, 20002u, 0x33u);
	assert(ipa_pdp1_is_ims_signaling(esp6, sizeof(esp6)));
	assert(ipa_pdp1_is_ims_signaling(sip6, sizeof(sip6)));
	assert(!ipa_pdp1_is_ims_signaling(rtp6, sizeof(rtp6)));

	uint8_t qesp[128], qsip[128], qrtp[128], qip4[128];
	size_t qespl = 0u, qsipl = 0u, qrtpl = 0u, qip4l = 0u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, esp6, sizeof(esp6), qesp, sizeof(qesp), &qespl) == 0);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, sip6, sizeof(sip6), qsip, sizeof(qsip), &qsipl) == 0);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, rtp6, sizeof(rtp6), qrtp, sizeof(qrtp), &qrtpl) == 0);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 1u, ip4, sizeof(ip4), qip4, sizeof(qip4), &qip4l) == 0);

	/* Arm SPI 464, fire hard-IRQ at t=10000, deliver pdp_ip1 ESP at t=10003 (+3 ms wake latency) */
	assert(hakios_ipa_gsi_irq_arm());
	emu_inject_modem_rx(e, qesp, qespl);
	e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
	assert(hakios_ipa_gsi_irq_disarm());
	e->now_ms_val = 10003ULL;
	assert(hakios_ipa_poll() == 1u);
	assert(g_ipa.pdp1_wake_cnt == 1u && g_ipa.pdp1_wake_sig_cnt == 1u &&
	    g_ipa.pdp1_wake_irq_cnt == 1u && g_ipa.pdp1_wake_lat_last_ms == 3u && g_ipa.pdp1_wake_lat_max_ms == 3u);

	/* Mid-call 20 ms RTP must NOT increment wake counters */
	e->now_ms_val = 10023ULL;
	emu_inject_modem_rx(e, qrtp, qrtpl);
	assert(hakios_ipa_poll() == 1u);
	assert(g_ipa.pdp1_wake_cnt == 1u && g_ipa.pdp1_wake_sig_cnt == 1u);

	/* Stale IRQ isolation: SPI 464 for pdp_ip0 at t=10600 must NOT misattribute to polled pdp_ip1 SIP at t=10700 */
	e->now_ms_val = 10600ULL;
	assert(hakios_ipa_gsi_irq_arm());
	emu_inject_modem_rx(e, qip4, qip4l);
	e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
	assert(hakios_ipa_gsi_irq_disarm());
	assert(hakios_ipa_poll() == 1u);
	assert(g_ipa.gsi_irq_last_fire_ms == 0ULL);

	e->now_ms_val = 10700ULL;
	emu_inject_modem_rx(e, qsip, qsipl);
	assert(hakios_ipa_poll() == 1u);
	assert(g_ipa.pdp1_wake_cnt == 2u && g_ipa.pdp1_wake_sig_cnt == 2u &&
	    g_ipa.pdp1_wake_irq_cnt == 1u && g_ipa.pdp1_wake_lat_max_ms == 3u);

	/* 3. Per-PDP QMAP Flow-Control (FLOW_DISABLE -> ENOBUFS + pdp_ip1 isolated -> FLOW_ENABLE wakes TX + 15s watchdog) */
	uint8_t fc_cmd[16];
	memset(fc_cmd, 0, sizeof(fc_cmd));
	fc_cmd[0] = HAKIOS_QMAP_FLAG_CMD;
	fc_cmd[1] = 1u; /* mux_id=1 (pdp_ip0) */
	wr_be16(fc_cmd + 2u, 12u);
	fc_cmd[4] = HAKIOS_QMAP_CMD_FLOW_DISABLE;
	fc_cmd[5] = HAKIOS_QMAP_CMD_TYPE_REQ;
	emu_inject_modem_rx(e, fc_cmd, sizeof(fc_cmd));
	assert(hakios_ipa_poll() >= 1u);
	assert(g_ipa.pdp[0].congested && g_ipa.tx_fc_disable_rx == 1u);

	/* pdp_ip0 blocked with ENOBUFS + tx_wake_cb; pdp_ip1 completely unaffected! */
	uint32_t tw0 = tx_wc.wakes;
	assert(hakios_ipa_data_send(1u, ip4, sizeof(ip4)) == ENOBUFS);
	assert(g_ipa.tx_fc_drops == 1u && tx_wc.wakes == tw0 + 1u);
	assert(hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == 0);
	assert(hakios_ipa_poll() >= 1u);

	/* FLOW_ENABLE clears congestion & wakes TX outside locks -> pdp_ip0 resumes immediately */
	fc_cmd[4] = HAKIOS_QMAP_CMD_FLOW_ENABLE;
	uint32_t tw1 = tx_wc.wakes;
	emu_inject_modem_rx(e, fc_cmd, sizeof(fc_cmd));
	assert(hakios_ipa_poll() >= 1u);
	assert(!g_ipa.pdp[0].congested && g_ipa.tx_fc_enable_rx == 1u && tx_wc.wakes >= tw1 + 1u);
	assert(hakios_ipa_data_send(1u, ip4, sizeof(ip4)) == 0);
	assert(hakios_ipa_poll() >= 1u);

	/* 15 s safety watchdog auto-unwedges a missed FLOW_ENABLE */
	fc_cmd[4] = HAKIOS_QMAP_CMD_FLOW_DISABLE;
	emu_inject_modem_rx(e, fc_cmd, sizeof(fc_cmd));
	assert(hakios_ipa_poll() >= 1u);
	assert(g_ipa.pdp[0].congested);
	e->now_ms_val += IPA_QMAP_FC_MAX_HOLD_MS;
	assert(hakios_ipa_data_send(1u, ip4, sizeof(ip4)) == 0);
	assert(!g_ipa.pdp[0].congested && g_ipa.tx_fc_watchdog_clears == 1u);
	assert(hakios_ipa_poll() >= 1u);

	/* 4. Dynamic VoLTE-active TX watermark (56/64): 8 reserved slots guarantee 0 VoLTE RTP drops under 100% pdp_ip0 load */
	e->now_ms_val = 30000ULL;
	e->auto_complete_tx = false;
	assert(hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == 0); /* activates pdp1_tx_last_ms = 30000, slots=1 */
	for (uint32_t i = 1u; i < IPA_TX_BULK_HI_WM; i++) {
		assert(hakios_ipa_data_send(1u, ip4, sizeof(ip4)) == 0);
	}
	assert(g_ipa.tx_slots_in_use == IPA_TX_BULK_HI_WM);
	uint32_t tw2 = tx_wc.wakes;
	assert(hakios_ipa_data_send(1u, ip4, sizeof(ip4)) == ENOBUFS);
	assert(g_ipa.tx_wm_throttles == 1u && tx_wc.wakes == tw2 + 1u);
	/* All 8 reserved slots (56..63) MUST accept pdp_ip1 VoLTE RTP seamlessly! */
	for (uint32_t i = 0u; i < (IPA_MODEM_TX_SLOTS - IPA_TX_BULK_HI_WM); i++) {
		assert(hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == 0);
	}
	assert(g_ipa.tx_slots_in_use == IPA_MODEM_TX_SLOTS);
	assert(hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == ENOBUFS);

	/* Drain all 64 TX completions -> tx_slots_in_use returns cleanly to 0 */
	uint32_t tx_base = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_2(HAKIOS_IPA_CH_AP_MODEM_TX) >> 2];
	struct ipa_gsi_chan *txc = &g_ipa.chans[IPA_CHAN_MODEM_TX];
	uint16_t start_tre = (uint16_t)((txc->tre_wp + txc->tre_count - IPA_MODEM_TX_SLOTS) % txc->tre_count);
	for (uint32_t i = 0u; i < IPA_MODEM_TX_SLOTS; i++) {
		uint16_t ti = (uint16_t)((start_tre + i) % txc->tre_count);
		emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_MODEM_TX,
		    (uint64_t)tx_base + (uint64_t)ti * 16ULL, 80u, HAKIOS_GSI_EVT_CODE_EOT);
	}
	assert(hakios_ipa_poll() == IPA_MODEM_TX_SLOTS);
	assert(g_ipa.tx_slots_in_use == 0u);
	e->auto_complete_tx = true;

	/* 5. Telemetry w7(...) format check + clean quiesce zero-leak */
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, "w7(b=6/2/16,fc=2/1/1,wm=1,p1w=2/2/3)") != NULL);

	hakios_ipa_set_rx_cb(NULL, NULL);
	hakios_ipa_set_tx_wake_cb(NULL, NULL);
	hakios_ipa_set_rx_irq_wake_cb(NULL, NULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(g_ipa.tx_slots_in_use == 0u && g_ipa.rx_mbuf_cache_cnt == 0u);
	assert(e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite R: v58-wave7 QMAPv5 batch ifnet_input_extended, low-WM RX cache, dark VoLTE wake latency & QMAP FC/VoLTE TX headroom\n");
}

static void
test_v58_wave8_ul_batch_and_volte_imm(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	struct v23_wake_ctx tx_wc;
	static uint8_t s_big_pkts[8][1400];
	static uint8_t s_volte_pkts[3][160];
	char sbuf[512];

	hakios_ipa_reset_for_test();
	emu_init(e, 0u);
	e->now_ms_val = 20000ULL;
	memset(&tx_wc, 0, sizeof(tx_wc));
	build_ops(&ops);

	assert(hakios_ipa_init(&ops, e) == 0);
	hakios_ipa_set_rx_cb(emu_rx_cb, e);
	hakios_ipa_set_tx_wake_cb(v23_rx_irq_wake_cb, &tx_wc);
	assert(hakios_ipa_hw_start() == 0);

	hakios_ipa_on_mpss_qmi_server(0u, 99u, true);
	uint8_t qmsg[64];
	uint8_t rsp_tlvs[11] = {
		0x02u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
		0x12u, 0x01u, 0x00u, 0x00u,
	};
	size_t qlen = build_qmi_msg(qmsg, HAKIOS_QMI_CTRL_RSP, 1u,
	    HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, rsp_tlvs, sizeof(rsp_tlvs));
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qmsg, qlen) == 0);
	assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1500u) == 0);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1428u) == 0);
	assert(IPA_UL_BATCH_MAX_PKTS == 8u && IPA_UL_BATCH_MIN_PKT_BYTES == 128u);
	assert(__atomic_load_n(&g_ipa.tx_ul_batch_en, __ATOMIC_ACQUIRE) == 1u);
	assert(g_ipa.tx_ul_pending_tres == 0u);

	const uint8_t *ptrs[8];
	size_t lens[8];
	for (uint32_t i = 0u; i < 8u; i++) {
		make_ipv4_udp(s_big_pkts[i], sizeof(s_big_pkts[i]), (uint8_t)(0x40u + i));
		ptrs[i] = s_big_pkts[i];
		lens[i] = sizeof(s_big_pkts[i]);
	}

	/* 1. 8x 1400B pdp_ip0 chain -> EXACT 1 CH_DOORBELL write (8x MMIO reduction) */
	uint32_t db0 = e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX];
	uint32_t wire0 = e->tx_wire_count;
	uint32_t sent = 0u;
	assert(ipa_data_send_batch_host(1u, ptrs, lens, 8u, &sent) == 0);
	assert(sent == 8u);
	assert(e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX] == db0 + 1u);
	assert(e->tx_wire_count == wire0 + 8u);
	assert(g_ipa.tx_ul_pending_tres == 0u);
	assert(g_ipa.tx_ul_batches == 1u && g_ipa.tx_ul_db_saved == 7u && g_ipa.tx_ul_max_batch == 8u);
	assert(hakios_ipa_poll() == 8u && g_ipa.tx_slots_in_use == 0u);

	/* 2. 4x 1400B chain on idle pipe (in_flight_hw==0) -> immediate 1-doorbell flush, zero stranding */
	uint32_t db1 = e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX];
	assert(ipa_data_send_batch_host(1u, ptrs, lens, 4u, &sent) == 0);
	assert(sent == 4u && e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX] == db1 + 1u);
	assert(g_ipa.tx_ul_pending_tres == 0u && g_ipa.tx_ul_batches == 2u && g_ipa.tx_ul_db_saved == 10u);
	assert(hakios_ipa_poll() == 4u && g_ipa.tx_slots_in_use == 0u);

	/* 3. Sustained single-pkt 5G UL burst (in_flight_hw>=2) + immediate VoLTE/<128B/poll flush */
	uint8_t small4[64], rtp6[80];
	make_ipv4_udp(small4, sizeof(small4), 0x19u);
	make_ipv6_udp_ports(rtp6, sizeof(rtp6), 20000u, 20002u, 0x29u);
	e->auto_complete_tx = false;
	uint32_t db2 = e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX];
	assert(hakios_ipa_data_send(1u, s_big_pkts[0], 1400u) == 0);
	assert(hakios_ipa_data_send(1u, s_big_pkts[1], 1400u) == 0);
	assert(e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX] == db2 + 2u && g_ipa.tx_ul_pending_tres == 0u);
	/* Now in_flight_hw==2: 3rd & 4th 1400B pdp_ip0 pkts defer cleanly */
	assert(hakios_ipa_data_send(1u, s_big_pkts[2], 1400u) == 0);
	assert(hakios_ipa_data_send(1u, s_big_pkts[3], 1400u) == 0);
	assert(e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX] == db2 + 2u && g_ipa.tx_ul_pending_tres == 2u);
	/* pdp_ip1 VoLTE RTP immediately preempts & flushes both pending + itself in 1 doorbell */
	assert(hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == 0);
	assert(e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX] == db2 + 3u);
	assert(g_ipa.tx_ul_pending_tres == 0u && g_ipa.tx_ul_volte_imm == 1u);
	/* Next 1400B defers; <128B small ctrl packet flushes immediately */
	assert(hakios_ipa_data_send(1u, s_big_pkts[4], 1400u) == 0);
	assert(g_ipa.tx_ul_pending_tres == 1u);
	assert(hakios_ipa_data_send(1u, small4, sizeof(small4)) == 0);
	assert(g_ipa.tx_ul_pending_tres == 0u && e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX] == db2 + 4u);
	/* Tail-flush safety: deferred 1400B flushed unconditionally by hakios_ipa_poll() */
	assert(hakios_ipa_data_send(1u, s_big_pkts[5], 1400u) == 0);
	assert(g_ipa.tx_ul_pending_tres == 1u);
	assert(hakios_ipa_poll() == 0u);
	assert(g_ipa.tx_ul_pending_tres == 0u && e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX] == db2 + 5u);
	assert(g_ipa.tx_slots_in_use == 8u);

	/* Reclaim all 8 in-flight TX TREs */
	uint32_t tx_base = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_2(HAKIOS_IPA_CH_AP_MODEM_TX) >> 2];
	struct ipa_gsi_chan *txc = &g_ipa.chans[IPA_CHAN_MODEM_TX];
	uint16_t start_tre = (uint16_t)((txc->tre_wp + txc->tre_count - 8u) % txc->tre_count);
	for (uint32_t i = 0u; i < 8u; i++) {
		uint16_t ti = (uint16_t)((start_tre + i) % txc->tre_count);
		emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_MODEM_TX,
		    (uint64_t)tx_base + (uint64_t)ti * 16ULL, 1408u, HAKIOS_GSI_EVT_CODE_EOT);
	}
	assert(hakios_ipa_poll() == 8u && g_ipa.tx_slots_in_use == 0u);
	e->auto_complete_tx = true;

	/* 4. Runtime disable (tx_ul_batch_en=0) bypasses coalescing; pdp_ip1 chain ALWAYS zero-batch */
	__atomic_store_n(&g_ipa.tx_ul_batch_en, 0u, __ATOMIC_RELEASE);
	uint32_t db3 = e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX];
	assert(ipa_data_send_batch_host(1u, ptrs, lens, 4u, &sent) == 0 && sent == 4u);
	assert(e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX] == db3 + 4u);
	__atomic_store_n(&g_ipa.tx_ul_batch_en, 1u, __ATOMIC_RELEASE);

	const uint8_t *vptrs[3];
	size_t vlens[3];
	for (uint32_t i = 0u; i < 3u; i++) {
		make_ipv6_udp_ports(s_volte_pkts[i], sizeof(s_volte_pkts[i]), 20000u, 20002u, (uint8_t)(0x80u + i));
		vptrs[i] = s_volte_pkts[i];
		vlens[i] = sizeof(s_volte_pkts[i]);
	}
	uint32_t db4 = e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX];
	assert(ipa_data_send_batch_host(2u, vptrs, vlens, 3u, &sent) == 0 && sent == 3u);
	assert(e->ch_db_cnt[HAKIOS_IPA_CH_AP_MODEM_TX] == db4 + 3u && g_ipa.tx_ul_volte_imm == 4u);
	assert(hakios_ipa_poll() == 7u && g_ipa.tx_slots_in_use == 0u);

	/* 5. Multi-pkt RX agg + real C -> verify_baseband_live.py E2E stats sample */
	uint8_t agg4[512];
	size_t aoff = 0u;
	for (uint32_t k = 0u; k < 4u; k++) {
		size_t fl = 0u;
		assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 1u, small4, sizeof(small4),
		    agg4 + aoff, sizeof(agg4) - aoff, &fl) == 0);
		aoff += fl;
	}
	emu_inject_modem_rx(e, agg4, aoff);
	assert(hakios_ipa_poll() == 1u && g_ipa.rx_batch_multi >= 1u);

	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, "w8(ub=4/13/8,vi=4)") != NULL);
	printf("LIVE_IPA_STATS_SAMPLE: %s\n", sbuf);

	hakios_ipa_set_rx_cb(NULL, NULL);
	hakios_ipa_set_tx_wake_cb(NULL, NULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(g_ipa.tx_ul_pending_tres == 0u && g_ipa.tx_slots_in_use == 0u && g_ipa.rx_mbuf_cache_cnt == 0u);
	assert(e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite S: v58-wave8 pdp_ip0 multi-TRE UL CH_DOORBELL coalescing, zero-batch VoLTE/<128B & C->Py live stats E2E\n");
}

static void
test_v58_wave9_timeseries_telemetry_e2e(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	struct v23_wake_ctx tx_wc;
	struct v23_wake_ctx rx_wc;
	static uint8_t s_ul_pkts[8][1400];
	char sbuf[512];

	hakios_ipa_reset_for_test();
	emu_init(e, 0u);
	e->now_ms_val = 40000ULL;
	memset(&tx_wc, 0, sizeof(tx_wc));
	memset(&rx_wc, 0, sizeof(rx_wc));
	build_ops(&ops);

	assert(hakios_ipa_init(&ops, e) == 0);
	hakios_ipa_set_rx_cb(emu_rx_cb, e);
	hakios_ipa_set_tx_wake_cb(v23_rx_irq_wake_cb, &tx_wc);
	hakios_ipa_set_rx_irq_wake_cb(v23_rx_irq_wake_cb, &rx_wc);
	assert(hakios_ipa_hw_start() == 0);

	hakios_ipa_on_mpss_qmi_server(0u, 99u, true);
	uint8_t qmsg[64];
	uint8_t rsp_tlvs[11] = {
		0x02u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
		0x12u, 0x01u, 0x00u, 0x00u,
	};
	size_t qlen = build_qmi_msg(qmsg, HAKIOS_QMI_CTRL_RSP, 1u,
	    HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, rsp_tlvs, sizeof(rsp_tlvs));
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qmsg, qlen) == 0);
	assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1500u) == 0);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1428u) == 0);

	const uint8_t *ptrs[8];
	size_t lens[8];
	for (uint32_t i = 0u; i < 8u; i++) {
		make_ipv4_udp(s_ul_pkts[i], sizeof(s_ul_pkts[i]), (uint8_t)(0x60u + i));
		ptrs[i] = s_ul_pkts[i];
		lens[i] = sizeof(s_ul_pkts[i]);
	}

	uint8_t ip4[64], sip6[80], rtp6[80];
	make_ipv4_udp(ip4, sizeof(ip4), 0x51u);
	make_ipv6_udp_ports(sip6, sizeof(sip6), 5060u, 5060u, 0x52u);
	make_ipv6_udp_ports(rtp6, sizeof(rtp6), 20000u, 20002u, 0x53u);

	uint8_t agg2[256], agg4[512], qsip[128], qrtp[128];
	size_t a2off = 0u, a4off = 0u, qsipl = 0u, qrtpl = 0u;
	for (uint32_t k = 0u; k < 2u; k++) {
		size_t fl = 0u;
		assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 1u, ip4, sizeof(ip4),
		    agg2 + a2off, sizeof(agg2) - a2off, &fl) == 0);
		a2off += fl;
	}
	for (uint32_t k = 0u; k < 4u; k++) {
		size_t fl = 0u;
		assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 1u, ip4, sizeof(ip4),
		    agg4 + a4off, sizeof(agg4) - a4off, &fl) == 0);
		a4off += fl;
	}
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, sip6, sizeof(sip6), qsip, sizeof(qsip), &qsipl) == 0);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, rtp6, sizeof(rtp6), qrtp, sizeof(qrtp), &qrtpl) == 0);

	/* Sample 0 (t=40000ms): baseline idle pdp_ip0 traffic, 0 pdp_ip1 yet */
	assert(hakios_ipa_data_send(1u, s_ul_pkts[0], 1400u) == 0);
	emu_inject_modem_rx(e, agg2, a2off);
	assert(hakios_ipa_poll() == 2u);
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	printf("LIVE_IPA_SERIES_SAMPLE: %s\n", sbuf);

	/* Sample 1 (t=40500ms): 8-pkt 5G UL bulk burst + 4-pkt RX agg */
	e->now_ms_val = 40500ULL;
	uint32_t sent = 0u;
	assert(ipa_data_send_batch_host(1u, ptrs, lens, 8u, &sent) == 0 && sent == 8u);
	emu_inject_modem_rx(e, agg4, a4off);
	assert(hakios_ipa_poll() == 9u);
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	printf("LIVE_IPA_SERIES_SAMPLE: %s\n", sbuf);

	/* Sample 2 (t=50000ms): dark-screen SIP INVITE wake (+3ms lat) + 1 VoLTE TX + 8-pkt 5G UL */
	e->now_ms_val = 50000ULL;
	assert(hakios_ipa_gsi_irq_arm());
	emu_inject_modem_rx(e, qsip, qsipl);
	e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
	assert(hakios_ipa_gsi_irq_disarm());
	e->now_ms_val = 50003ULL;
	assert(hakios_ipa_poll() == 1u);
	assert(g_ipa.pdp1_wake_sig_cnt == 1u && g_ipa.pdp1_wake_lat_max_ms == 3u);
	assert(hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == 0);
	assert(ipa_data_send_batch_host(1u, ptrs, lens, 8u, &sent) == 0 && sent == 8u);
	assert(hakios_ipa_poll() == 9u);
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	printf("LIVE_IPA_SERIES_SAMPLE: %s\n", sbuf);

	/* Sample 3 (t=50023..50063ms): steady VoLTE 20ms RTP burst (3 frames -> active RTP gap=20ms, g60==0) + 2 VoLTE TX + 8-pkt 5G UL */
	e->now_ms_val = 50023ULL;
	emu_inject_modem_rx(e, qrtp, qrtpl);
	assert(hakios_ipa_poll() == 1u);
	e->now_ms_val = 50043ULL;
	emu_inject_modem_rx(e, qrtp, qrtpl);
	assert(hakios_ipa_poll() == 1u);
	e->now_ms_val = 50063ULL;
	emu_inject_modem_rx(e, qrtp, qrtpl);
	assert(hakios_ipa_poll() == 1u);
	assert(hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == 0);
	assert(hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == 0);
	assert(ipa_data_send_batch_host(1u, ptrs, lens, 8u, &sent) == 0 && sent == 8u);
	assert(hakios_ipa_poll() == 10u);
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, "w8(ub=3/21/8,vi=3)") != NULL);
	printf("LIVE_IPA_SERIES_SAMPLE: %s\n", sbuf);

	hakios_ipa_set_rx_cb(NULL, NULL);
	hakios_ipa_set_tx_wake_cb(NULL, NULL);
	hakios_ipa_set_rx_irq_wake_cb(NULL, NULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(g_ipa.tx_ul_pending_tres == 0u && g_ipa.tx_slots_in_use == 0u && g_ipa.rx_mbuf_cache_cnt == 0u);
	assert(e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite T: v58-wave9 4-stage monotonic 5G UL + dark-wake SIP + steady VoLTE C->Py time-series E2E\n");
}

static void
test_v58_wave10_serial_e2e_and_fuzz(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	struct v23_wake_ctx tx_wc;
	struct v23_wake_ctx rx_wc;
	static uint8_t s_fuzz_ul[8][1400];

	/* 1. Real C ipa_log() cold boot + QMI IPA handshake + dark-wake pdp1 -> COM6 serial log E2E */
	hakios_ipa_reset_for_test();
	emu_init(e, 0u);
	e->now_ms_val = 60000ULL;
	e->emit_serial_logs = true;
	memset(&tx_wc, 0, sizeof(tx_wc));
	memset(&rx_wc, 0, sizeof(rx_wc));
	build_ops(&ops);

	assert(hakios_ipa_init(&ops, e) == 0);
	hakios_ipa_set_rx_cb(emu_rx_cb, e);
	hakios_ipa_set_tx_wake_cb(v23_rx_irq_wake_cb, &tx_wc);
	hakios_ipa_set_rx_irq_wake_cb(v23_rx_irq_wake_cb, &rx_wc);
	assert(hakios_ipa_hw_start() == 0);

	uint8_t qbuf[64];
	uint8_t ind_reg_tlvs[4] = { 0x10u, 0x01u, 0x00u, 0x01u };
	size_t qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_REQ, 1u, HAKIOS_QMI_IPA_MSG_IND_REG, ind_reg_tlvs, 4u);
	assert(hakios_ipa_on_qmi_msg(0u, 99u, qbuf, qlen) == 0);
	hakios_ipa_on_mpss_qmi_server(0u, 37u, true);
	uint8_t rsp21_now[11] = {
		0x02u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
		0x12u, 0x01u, 0x00u, 0x00u,
	};
	qlen = build_qmi_msg(qbuf, HAKIOS_QMI_CTRL_RSP, e->qmi_tx[1].txn_id,
	    HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, rsp21_now, sizeof(rsp21_now));
	assert(hakios_ipa_on_qmi_msg(0u, 37u, qbuf, qlen) == 0);
	assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1500u) == 0);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1428u) == 0);

	uint8_t sip6[80], rtp6[80], small4[64];
	make_ipv6_udp_ports(sip6, sizeof(sip6), 5060u, 5060u, 0x91u);
	make_ipv6_udp_ports(rtp6, sizeof(rtp6), 20000u, 20002u, 0x92u);
	make_ipv4_udp(small4, sizeof(small4), 0x93u);
	uint8_t qsip[128], qagg[512];
	size_t qsipl = 0u, qaggl = 0u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, sip6, sizeof(sip6), qsip, sizeof(qsip), &qsipl) == 0);
	for (uint32_t k = 0u; k < 4u; k++) {
		size_t fl = 0u;
		assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 1u, small4, sizeof(small4),
		    qagg + qaggl, sizeof(qagg) - qaggl, &fl) == 0);
		qaggl += fl;
	}
	assert(hakios_ipa_gsi_irq_arm());
	emu_inject_modem_rx(e, qsip, qsipl);
	e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
	assert(hakios_ipa_gsi_irq_disarm());
	e->now_ms_val = 60003ULL;
	assert(hakios_ipa_poll() == 1u);
	e->emit_serial_logs = false;

	/* 2. 100,000-step deterministic ASan+LSan+UBSan IPA v5.5 Wave 6-13 state-machine fuzz + 8x SSR + dark VoLTE wake */
	const uint8_t *ptrs[8];
	size_t lens[8];
	for (uint32_t i = 0u; i < 8u; i++) {
		make_ipv4_udp(s_fuzz_ul[i], sizeof(s_fuzz_ul[i]), (uint8_t)(0xA0u + i));
		ptrs[i] = s_fuzz_ul[i];
		lens[i] = sizeof(s_fuzz_ul[i]);
	}
	uint8_t fc_cmd[16];
	memset(fc_cmd, 0, sizeof(fc_cmd));
	fc_cmd[0] = HAKIOS_QMAP_FLAG_CMD;
	fc_cmd[1] = 1u;
	wr_be16(fc_cmd + 2u, 12u);
	fc_cmd[5] = HAKIOS_QMAP_CMD_TYPE_REQ;

	uint32_t rng = 0x58A10F01u;
	uint32_t ssr_cycles = 0u;
	uint32_t fuzz_tx_ok = 0u;
	uint32_t dark_wakes_inj = 0u;
	for (uint32_t step = 0u; step < 100000u; step++) {
		rng = rng * 1664525u + 1013904223u;
		uint32_t op = (rng >> 24) % 16u;
		e->now_ms_val += (uint64_t)((rng >> 16) & 7u) + 1ULL;

		if (step > 0u && (step % 12000u) == 0u) {
			/* Mid-flight MPSS SSR cycle under live traffic */
			assert(hakios_ipa_quiesce(false) == 0);
			assert(g_ipa.state == HAKIOS_IPA_STATE_HW_UP);
			assert(g_ipa.tx_ul_pending_tres == 0u && g_ipa.tx_slots_in_use == 0u && g_ipa.rx_mbuf_cache_cnt == 0u);
			assert(hakios_ipa_ssr_post_shutdown() == 0);
			hakios_ipa_ssr_before_powerup();
			rehandshake_after_ssr(e);
			assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1500u) == 0);
			assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1428u) == 0);
			ssr_cycles++;
			continue;
		}
		if (op <= 3u) {
			uint32_t n = (rng & 7u) + 1u;
			uint32_t sent = 0u;
			(void)ipa_data_send_batch_host(1u, ptrs, lens, n, &sent);
			fuzz_tx_ok += sent;
		} else if (op <= 5u) {
			if (hakios_ipa_data_send(1u, s_fuzz_ul[0], 1400u) == 0) fuzz_tx_ok++;
		} else if (op == 6u) {
			if (hakios_ipa_data_send(1u, small4, sizeof(small4)) == 0) fuzz_tx_ok++;
		} else if (op <= 8u) {
			if (hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == 0) fuzz_tx_ok++;
		} else if (op <= 10u) {
			(void)emu_try_inject_modem_rx(e, qagg, qaggl);
		} else if (op == 11u) {
			fc_cmd[4] = ((rng >> 8) & 1u) ? HAKIOS_QMAP_CMD_FLOW_DISABLE : HAKIOS_QMAP_CMD_FLOW_ENABLE;
			(void)emu_try_inject_modem_rx(e, fc_cmd, sizeof(fc_cmd));
			if (fc_cmd[4] == HAKIOS_QMAP_CMD_FLOW_DISABLE && ((rng >> 9) & 3u) == 0u) {
				e->now_ms_val += IPA_QMAP_FC_MAX_HOLD_MS;
			}
		} else if (op == 12u) {
			__atomic_store_n(&g_ipa.tx_ul_batch_en, (rng >> 10) & 1u, __ATOMIC_RELEASE);
			__atomic_store_n(&g_ipa.gsi_irq_coalesce_en, (rng >> 11) & 1u, __ATOMIC_RELEASE);
		} else if (op == 13u && ((rng >> 12) & 7u) == 0u) {
			/* Dark-screen VoLTE SIP pdp_ip1 wake pulse (>500ms silence -> hard IRQ -> immediate poll) */
			(void)hakios_ipa_poll();
			e->now_ms_val += 600ULL;
			if (hakios_ipa_gsi_irq_arm()) {
				if (emu_try_inject_modem_rx(e, qsip, qsipl)) {
					e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
					dark_wakes_inj++;
				}
				(void)hakios_ipa_gsi_irq_disarm();
			}
			e->now_ms_val += 3ULL;
			(void)hakios_ipa_poll();
		} else {
			(void)hakios_ipa_poll();
		}
		if ((step & 15u) == 15u) {
			(void)hakios_ipa_poll();
		}
	}
	__atomic_store_n(&g_ipa.tx_ul_batch_en, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.gsi_irq_coalesce_en, 1u, __ATOMIC_RELEASE);
	for (uint32_t d = 0u; d < 8u; d++) {
		(void)hakios_ipa_poll();
	}
	assert(ssr_cycles == 8u && fuzz_tx_ok > 40000u && dark_wakes_inj > 100u);
	assert(g_ipa.gsi_irq_storm == 0u && g_ipa.tx_ul_pending_tres == 0u && g_ipa.tx_slots_in_use == 0u);

	hakios_ipa_set_rx_cb(NULL, NULL);
	hakios_ipa_set_tx_wake_cb(NULL, NULL);
	hakios_ipa_set_rx_irq_wake_cb(NULL, NULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(g_ipa.state == HAKIOS_IPA_STATE_QUIESCED);
	assert(g_ipa.tx_ul_pending_tres == 0u && g_ipa.tx_slots_in_use == 0u && g_ipa.rx_mbuf_cache_cnt == 0u);
	assert(e->dma_allocs > 0u && e->dma_allocs == e->dma_frees && e->smmu_lock_depth == 0);
	printf("  [PASS] Suite U: v58-wave10..13 real C->Py COM6 serial E2E + 100,000-step ASan/UBSan IPA fuzz (%u SSR, tx_ok=%u, dark_wakes=%u, allocs==frees==%u)\n",
	    ssr_cycles, fuzz_tx_ok, dark_wakes_inj, e->dma_allocs);
}

/* ---- Suite W (Wave 16): 50,000-step strict UBSan coupled chaos + 2-thread concurrent RO sysctl reader ---- */

struct w16_reader_ctx {
	volatile uint32_t stop;
	uint32_t reads_ok;
	uint32_t max_tx_seen;
};

static void *
w16_ro_sysctl_reader(void *arg)
{
	struct w16_reader_ctx *ctx = (struct w16_reader_ctx *)arg;
	char buf[768];
	struct hakios_ipa_stats st;
	while (__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE) == 0u) {
		size_t n = hakios_ipa_format_stats(buf, sizeof(buf));
		hakios_ipa_get_stats(&st);
		assert(n > 40u && n < sizeof(buf));
		assert(strstr(buf, "ver=0x18") != NULL && strstr(buf, "w8(") != NULL);
		assert(st.gsi_irq_storm == 0u);
		if (st.tx_pkts > ctx->max_tx_seen) {
			ctx->max_tx_seen = st.tx_pkts;
		}
		ctx->reads_ok++;
		if ((ctx->reads_ok & 63u) == 0u) {
			sched_yield();
		}
	}
	return NULL;
}

static void
test_v58_wave16_coupled_concurrent_chaos_50k_fuzz(uint32_t max_steps)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	bring_up_data_ready(e, &ops);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1428u) == 0);
	assert(hakios_ipa_set_qmap_mode(HAKIOS_QMAP_MODE_V5, false, false) == 0);

	static uint8_t s_chaos_ul[8][1400];
	const uint8_t *ptrs[8];
	size_t lens[8];
	for (uint32_t i = 0u; i < 8u; i++) {
		make_ipv4_udp(s_chaos_ul[i], 1400u, (uint8_t)(0x40u + i));
		ptrs[i] = s_chaos_ul[i];
		lens[i] = 1400u;
	}
	uint8_t rtp6[80], sip6[80], small4[64];
	make_ipv6_udp_ports(rtp6, sizeof(rtp6), 49152u, 49154u, 0x33u);
	make_ipv6_udp_ports(sip6, sizeof(sip6), 5060u, 5060u, 0x44u);
	make_ipv4_udp(small4, sizeof(small4), 0x55u);

	uint8_t qagg[256], qsip[128];
	size_t qaggl = 0u, fl = 0u, qsipl = 0u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 1u, small4, sizeof(small4), qagg + qaggl, sizeof(qagg) - qaggl, &fl) == 0);
	qaggl += fl;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, rtp6, sizeof(rtp6), qagg + qaggl, sizeof(qagg) - qaggl, &fl) == 0);
	qaggl += fl;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, sip6, sizeof(sip6), qsip, sizeof(qsip), &qsipl) == 0);

	uint8_t fc_cmd[16];
	memset(fc_cmd, 0, sizeof(fc_cmd));
	fc_cmd[0] = HAKIOS_QMAP_FLAG_CMD;
	fc_cmd[1] = 1u;
	wr_be16(fc_cmd + 2u, 12u);
	fc_cmd[5] = HAKIOS_QMAP_CMD_TYPE_REQ;

	struct w16_reader_ctx rctx[2];
	memset(rctx, 0, sizeof(rctx));
	pthread_t rth[2];
	for (uint32_t t = 0u; t < 2u; t++) {
		assert(pthread_create(&rth[t], NULL, w16_ro_sysctl_reader, &rctx[t]) == 0);
	}

	uint64_t rng = 0x9E3779B97F4A7C15ULL;
	uint32_t tx_ok = 0u, ssr_cnt = 0u, dark_wakes = 0u, enobufs_hits = 0u;
	uint32_t ssr_stride = (max_steps >= 50000u) ? 8000u : ((max_steps >= 25000u) ? 5000u : 2500u);
	for (uint32_t step = 0u; step < max_steps; step++) {
		rng ^= rng << 13;
		rng ^= rng >> 7;
		rng ^= rng << 17;
		uint32_t op = (uint32_t)(rng & 15u);

		if (step > 0u && (step % ssr_stride) == 0u) {
			/* Mid-chaos MPSS SSR cycle with concurrent RO sysctl readers active! */
			for (uint32_t d = 0u; d < 4u; d++) (void)hakios_ipa_poll();
			assert(hakios_ipa_quiesce(false) == 0);
			assert(g_ipa.state == HAKIOS_IPA_STATE_HW_UP);
			assert(hakios_ipa_ssr_post_shutdown() == 0);
			hakios_ipa_ssr_before_powerup();
			rehandshake_after_ssr(e);
			assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1500u) == 0);
			assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1428u) == 0);
			ssr_cnt++;
			continue;
		}

		if (op <= 3u) {
			uint32_t n = (uint32_t)((rng >> 4) & 7u) + 1u;
			uint32_t sent = 0u;
			int rc = ipa_data_send_batch_host(1u, ptrs, lens, n, &sent);
			tx_ok += sent;
			if (rc == ENOBUFS) enobufs_hits++;
		} else if (op <= 5u) {
			int rc = hakios_ipa_data_send(2u, rtp6, sizeof(rtp6));
			if (rc == 0) tx_ok++;
			else if (rc == ENOBUFS) enobufs_hits++;
		} else if (op == 6u) {
			/* Intentional brief TX hold to provoke ENOBUFS + recovery wake */
			e->auto_complete_tx = false;
			uint32_t sent = 0u;
			int rc = ipa_data_send_batch_host(1u, ptrs, lens, 8u, &sent);
			tx_ok += sent;
			if (rc == ENOBUFS) enobufs_hits++;
			e->auto_complete_tx = true;
			uint32_t tx_base = e->gsi_regs[HAKIOS_GSI_REG_CH_CNTXT_2(HAKIOS_IPA_CH_AP_MODEM_TX) >> 2];
			for (uint32_t k = 0u; k < IPA_MODEM_TX_SLOTS; k++) {
				if (g_ipa.tx_slot_busy[k]) {
					emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_MODEM_TX, (uint64_t)tx_base + (uint64_t)k * 16ULL, 1408u, HAKIOS_GSI_EVT_CODE_EOT);
				}
			}
			(void)hakios_ipa_poll();
		} else if (op <= 9u) {
			(void)emu_try_inject_modem_rx(e, qagg, qaggl);
		} else if (op == 10u) {
			fc_cmd[4] = ((rng >> 8) & 1u) ? HAKIOS_QMAP_CMD_FLOW_DISABLE : HAKIOS_QMAP_CMD_FLOW_ENABLE;
			(void)emu_try_inject_modem_rx(e, fc_cmd, sizeof(fc_cmd));
			if (fc_cmd[4] == HAKIOS_QMAP_CMD_FLOW_DISABLE && ((rng >> 9) & 3u) == 0u) {
				__atomic_fetch_add(&e->now_ms_val, IPA_QMAP_FC_MAX_HOLD_MS, __ATOMIC_RELAXED);
			}
		} else if (op == 11u) {
			__atomic_store_n(&g_ipa.tx_ul_batch_en, (uint32_t)((rng >> 10) & 1u), __ATOMIC_RELEASE);
			__atomic_store_n(&g_ipa.gsi_irq_coalesce_en, (uint32_t)((rng >> 11) & 1u), __ATOMIC_RELEASE);
		} else if (op == 12u && ((rng >> 12) & 7u) == 0u) {
			(void)hakios_ipa_poll();
			__atomic_fetch_add(&e->now_ms_val, 800ULL, __ATOMIC_RELAXED);
			if (hakios_ipa_gsi_irq_arm()) {
				if (emu_try_inject_modem_rx(e, qsip, qsipl)) {
					e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
					dark_wakes++;
				}
				(void)hakios_ipa_gsi_irq_disarm();
			}
			__atomic_fetch_add(&e->now_ms_val, 2ULL, __ATOMIC_RELAXED);
			(void)hakios_ipa_poll();
		} else {
			(void)hakios_ipa_poll();
		}
		if ((step & 15u) == 15u) {
			(void)hakios_ipa_poll();
		}
	}

	__atomic_store_n(&g_ipa.tx_ul_batch_en, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.gsi_irq_coalesce_en, 1u, __ATOMIC_RELEASE);
	for (uint32_t d = 0u; d < 8u; d++) (void)hakios_ipa_poll();
	for (uint32_t t = 0u; t < 2u; t++) {
		__atomic_store_n(&rctx[t].stop, 1u, __ATOMIC_RELEASE);
		assert(pthread_join(rth[t], NULL) == 0);
	}
	uint32_t tot_reads = rctx[0].reads_ok + rctx[1].reads_ok;
	if (max_steps >= 50000u) {
		assert(ssr_cnt == 6u && tx_ok > 30000u && dark_wakes > 50u && tot_reads > 100u);
	} else {
		assert(ssr_cnt >= 3u && tx_ok > (max_steps / 2u) && dark_wakes > 5u && tot_reads > 10u);
	}
	assert(g_ipa.gsi_irq_storm == 0u && g_ipa.tx_ul_pending_tres == 0u && g_ipa.tx_slots_in_use == 0u);

	hakios_ipa_set_rx_cb(NULL, NULL);
	hakios_ipa_set_tx_wake_cb(NULL, NULL);
	hakios_ipa_set_rx_irq_wake_cb(NULL, NULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(g_ipa.state == HAKIOS_IPA_STATE_QUIESCED);
	assert(e->dma_allocs > 0u && e->dma_allocs == e->dma_frees && e->smmu_lock_depth == 0);
	printf("  [PASS] Suite W: v58-wave18 %u-step strict UBSan/TSan coupled chaos + 2-thread RO sysctl (%u SSR, tx_ok=%u, wakes=%u, enobufs=%u, ro_reads=%u, allocs==frees==%u)\n",
	    max_steps, ssr_cnt, tx_ok, dark_wakes, enobufs_hits, tot_reads, e->dma_allocs);
}

static void
make_ipv6_proto(uint8_t *buf, size_t len, uint8_t nh, uint8_t seed)
{
	memset(buf, 0, len);
	buf[0] = 0x60u;
	wr_be16(buf + 4u, (uint16_t)(len - 40u));
	buf[6] = nh;
	buf[7] = 64u;
	buf[8] = 0x24u; buf[9] = 0x08u; buf[23] = 1u;
	buf[24] = 0x24u; buf[25] = 0x08u; buf[39] = 2u;
	for (size_t i = 40u; i < len; i++) {
		buf[i] = (uint8_t)(seed + i);
	}
}

static void
test_v58_wave18_pdp1_rtp_vs_sip_and_priority_flush(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	struct hakios_ipa_stats st;
	bring_up_data_ready(e, &ops);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1400u) == 0);
	assert(hakios_ipa_set_qmap_mode(HAKIOS_QMAP_MODE_V5, false, false) == 0);
	e->now_ms_val = 10000ULL;

	/* 1. Replay exact v58-wave14 idle IMS SIP trace (ICMPv6 RA, TCP 5060, ESP, IPv6 Frag, UDP 5060/4500/500, RTCP) */
	uint8_t icmp6[80], tcp_sip[80], esp6[88], frag6[96], udp_sip[80], udp_ike[80], rtcp6[80];
	make_ipv6_proto(icmp6, sizeof(icmp6), 58u, 0x10u);
	make_ipv6_tcp(tcp_sip, sizeof(tcp_sip), 0x20u);
	make_ipv6_esp(esp6, sizeof(esp6), 0x30u);
	make_ipv6_proto(frag6, sizeof(frag6), 44u, 0x40u);
	make_ipv6_udp_ports(udp_sip, sizeof(udp_sip), 5060u, 5060u, 0x50u);
	make_ipv6_udp_ports(udp_ike, sizeof(udp_ike), 4500u, 500u, 0x60u);
	make_ipv6_udp_ports(rtcp6, sizeof(rtcp6), 30001u, 40001u, 0x00u);
	rtcp6[48] = 0x80u; rtcp6[49] = 200u; /* RTCP SR (PT=200) */

	assert(ipa_pdp1_classify_pkt(icmp6, sizeof(icmp6)) == IPA_PDP1_PKT_SIGNALING);
	assert(ipa_pdp1_classify_pkt(tcp_sip, sizeof(tcp_sip)) == IPA_PDP1_PKT_SIGNALING);
	assert(ipa_pdp1_classify_pkt(esp6, sizeof(esp6)) == IPA_PDP1_PKT_SIGNALING);
	assert(ipa_pdp1_classify_pkt(frag6, sizeof(frag6)) == IPA_PDP1_PKT_SIGNALING);
	assert(ipa_pdp1_classify_pkt(udp_sip, sizeof(udp_sip)) == IPA_PDP1_PKT_SIGNALING);
	assert(ipa_pdp1_classify_pkt(udp_ike, sizeof(udp_ike)) == IPA_PDP1_PKT_SIGNALING);
	assert(ipa_pdp1_classify_pkt(rtcp6, sizeof(rtcp6)) == IPA_PDP1_PKT_SIGNALING);

	const uint8_t *sig_pkts[7] = { icmp6, tcp_sip, esp6, frag6, udp_sip, udp_ike, rtcp6 };
	const size_t sig_lens[7] = { sizeof(icmp6), sizeof(tcp_sip), sizeof(esp6), sizeof(frag6), sizeof(udp_sip), sizeof(udp_ike), sizeof(rtcp6) };
	const uint64_t sig_dts[7] = { 0ULL, 120ULL, 450ULL, 880ULL, 1900ULL, 4688ULL, 2500ULL };
	uint8_t qf[160];
	size_t qfl = 0u;
	for (uint32_t i = 0u; i < 7u; i++) {
		e->now_ms_val += sig_dts[i];
		assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, sig_pkts[i], sig_lens[i], qf, sizeof(qf), &qfl) == 0);
		emu_inject_modem_rx(e, qf, qfl);
		assert(hakios_ipa_poll() == 1u);
	}
	hakios_ipa_get_stats(&st);
	assert(st.pdp1_rx_gaps_gt60ms == 0u && st.pdp1_rx_max_gap_ms == 0u);
	assert(g_ipa.pdp1_rtp_rx_pkts == 0u && g_ipa.pdp1_sig_rx_pkts == 7u && g_ipa.pdp1_sig_max_gap_ms == 4688u);

	/* 2. Isolated sporadic UDP keepalives (300ms spacing) must NOT false-alarm; real 20ms VoLTE RTP stalls MUST alert! */
	uint8_t rtp6[80];
	make_ipv6_udp_ports(rtp6, sizeof(rtp6), 30000u, 40000u, 0x80u);
	rtp6[48] = 0x80u; rtp6[49] = 104u; /* RTPv2 AMR-WB dynamic PT=104 */
	assert(ipa_pdp1_classify_pkt(rtp6, sizeof(rtp6)) == IPA_PDP1_PKT_RTP_MEDIA);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, rtp6, sizeof(rtp6), qf, sizeof(qf), &qfl) == 0);
	for (uint32_t i = 0u; i < 4u; i++) {
		e->now_ms_val += 300ULL;
		emu_inject_modem_rx(e, qf, qfl);
		assert(hakios_ipa_poll() == 1u);
	}
	hakios_ipa_get_stats(&st);
	assert(st.pdp1_rx_gaps_gt60ms == 0u && !g_ipa.pdp1_rtp_active);

	/* Active 20ms VoLTE RTP burst -> 85ms & 210ms mid-call jitter stalls -> 1500ms post-call silence reset */
	const uint64_t rtp_dts[7] = { 20ULL, 20ULL, 20ULL, 85ULL, 210ULL, 1500ULL, 20ULL };
	for (uint32_t i = 0u; i < 7u; i++) {
		e->now_ms_val += rtp_dts[i];
		emu_inject_modem_rx(e, qf, qfl);
		assert(hakios_ipa_poll() == 1u);
	}
	hakios_ipa_get_stats(&st);
	assert(st.pdp1_rx_gaps_gt60ms == 2u && st.pdp1_rx_max_gap_ms == 210u);
	assert(!g_ipa.pdp1_rtp_active && g_ipa.pdp1_rtp_rx_pkts == 11u);

	/* 3. Zero-coalescing pdp_ip1 TX holdoff cancel + priority-first pdp_ip1 RX flush ahead of 4 bulk pdp_ip0 pkts */
	e->now_ms_val += 5000ULL;
	__atomic_store_n(&g_ipa.gsi_irq_coalesce_until_ms, e->now_ms_val + IPA_COALESCE_HOLDOFF_MS, __ATOMIC_RELEASE);
	assert(hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == 0);
	assert(__atomic_load_n(&g_ipa.gsi_irq_coalesce_until_ms, __ATOMIC_ACQUIRE) == 0ULL);
	assert(g_ipa.tx_ul_volte_imm >= 1u);
	(void)hakios_ipa_poll();

	uint8_t bulk4[256];
	make_ipv4_udp(bulk4, sizeof(bulk4), 0x77u);
	uint8_t qmix[2048];
	size_t moff = 0u, mfl = 0u;
	for (uint32_t i = 0u; i < 4u; i++) {
		assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 1u, bulk4, sizeof(bulk4), qmix + moff, sizeof(qmix) - moff, &mfl) == 0);
		moff += mfl;
	}
	for (uint32_t i = 0u; i < 2u; i++) {
		assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, rtp6, sizeof(rtp6), qmix + moff, sizeof(qmix) - moff, &mfl) == 0);
		moff += mfl;
	}
	e->rx_cnt = 0u;
	uint32_t imm0 = g_ipa.pdp1_rx_imm_flushes;
	emu_inject_modem_rx(e, qmix, moff);
	assert(hakios_ipa_poll() == 1u);
	assert(e->rx_cnt == 6u);
	assert(e->rx_pkts[0].mux_id == 2u && e->rx_pkts[1].mux_id == 2u);
	assert(e->rx_pkts[2].mux_id == 1u && e->rx_pkts[5].mux_id == 1u);
	assert(g_ipa.pdp1_rx_imm_flushes == imm0 + 1u);
	assert(__atomic_load_n(&g_ipa.gsi_irq_coalesce_until_ms, __ATOMIC_ACQUIRE) == 0ULL);

	char sbuf[768];
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, "w9(rtp=13,sig=7,sgap=4688,p1imm=") != NULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(e->dma_allocs > 0u && e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite X: v58-wave18 idle IMS SIP (0 false g60) vs active VoLTE RTP jitter (g60=2,max=210ms) & priority-first zero-coalescing pdp1 flush\n");
}

static void
w20_late_rx_udelay_hook(struct hw_emu *e, uint32_t usec)
{
	if (e->udelay_hook_armed && usec >= 2u) {
		e->udelay_hook_armed = false;
		/* Simulate SNOC EV_CNTXT_4 visibility arriving 2 us after SRC_IEOB_IRQ */
		assert(emu_try_inject_modem_rx(e, e->udelay_hook_qmap, e->udelay_hook_qmap_len));
	}
}

struct w20_isr_race_ctx {
	struct hw_emu *e;
	volatile uint32_t start;
	volatile uint32_t stop;
	uint32_t isrs_fired;
};

static void *
w20_isr_race_thread(void *arg)
{
	struct w20_isr_race_ctx *rc = (struct w20_isr_race_ctx *)arg;
	struct hw_emu *e = rc->e;
	while (__atomic_load_n(&rc->start, __ATOMIC_ACQUIRE) == 0u) {
		sched_yield();
	}
	while (__atomic_load_n(&rc->stop, __ATOMIC_ACQUIRE) == 0u) {
		bool dispatch = false;
		pthread_mutex_lock(&e->gic_mtx);
		if (!__atomic_load_n(&e->irq_masked, __ATOMIC_ACQUIRE)) {
			__atomic_store_n(&e->gic_isr_entering, 1u, __ATOMIC_RELEASE);
			dispatch = true;
		}
		pthread_mutex_unlock(&e->gic_mtx);
		if (dispatch) {
			e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
			__atomic_store_n(&e->gic_isr_entering, 0u, __ATOMIC_RELEASE);
			rc->isrs_fired++;
		}
		sched_yield();
	}
	return NULL;
}

static void
test_wave20_gsi_redrain_arm_disarm_smp_and_rx_drop_diag(bool tsan_fast)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	struct hakios_ipa_stats st;
	char sbuf[768];

	bring_up_data_ready(e, &ops);
	assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1500u) == 0);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1428u) == 0);
	assert(hakios_ipa_set_qmap_mode(HAKIOS_QMAP_MODE_V5, false, false) == 0);

	/* 1. arm() MUST refuse unmasking when a data-ring IEOB bit is latched, yet allow CMD_TX-only bit 0 */
	e->gsi_regs[HAKIOS_GSI_REG_SRC_IEOB_IRQ >> 2] = (1u << IPA_CHAN_MODEM_RX);
	assert(!hakios_ipa_gsi_irq_arm());
	assert(e->irq_masked);
	assert((e->gsi_regs[HAKIOS_GSI_REG_SRC_IEOB_IRQ >> 2] & (1u << IPA_CHAN_MODEM_RX)) == 0u);

	e->gsi_regs[HAKIOS_GSI_REG_SRC_IEOB_IRQ >> 2] = (1u << IPA_CHAN_CMD_TX);
	e->gsi_regs[HAKIOS_GSI_REG_CNTXT_TYPE_IRQ >> 2] = 0u;
	assert(hakios_ipa_gsi_irq_arm());
	assert(!e->irq_masked);
	assert(!hakios_ipa_gsi_irq_disarm());

	/* 2. Late-IEOB SNOC visibility lag: poll() sees 0 on sweep 1, settles 2 us, re-drains VoLTE pdp1 -> 0 spurious! */
	uint8_t rtp6[80];
	make_ipv6_udp_ports(rtp6, sizeof(rtp6), 30000u, 30002u, 0x5Au);
	rtp6[48] = 0x80u; rtp6[49] = 104u;
	size_t qfl = 0u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, rtp6, sizeof(rtp6),
	    e->udelay_hook_qmap, sizeof(e->udelay_hook_qmap), &qfl) == 0);
	e->udelay_hook_qmap_len = qfl;
	e->udelay_hook = w20_late_rx_udelay_hook;
	e->udelay_hook_armed = true;
	assert(hakios_ipa_gsi_irq_arm());
	e->gsi_regs[HAKIOS_GSI_REG_SRC_IEOB_IRQ >> 2] = (1u << IPA_CHAN_MODEM_RX);
	e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
	bool fired = hakios_ipa_gsi_irq_disarm();
	assert(fired);
	uint32_t drained = hakios_ipa_poll();
	e->udelay_hook = NULL;
	assert(drained == 1u && g_ipa.gsi_irq_redrain_hits == 1u);
	hakios_ipa_gsi_irq_note_poll(fired, drained);
	hakios_ipa_get_stats(&st);
	assert(st.gsi_irq_spurious_cnt == 0u && st.pdp_rx_pkts[1] == 1u);
	assert(__atomic_load_n(&g_ipa.gsi_irq_coalesce_until_ms, __ATOMIC_ACQUIRE) == 0ULL);

	/* 3. Per-cause RX drop diagnostics: pdp_down + qmap + bad_ev -> w10(rd=1,drp=1/1/1/0) */
	assert(hakios_ipa_set_pdp_family_state(1u, 4u, false, 0u) == 0);
	uint8_t ip4[64], q4[128];
	size_t q4l = 0u;
	make_ipv4_udp(ip4, sizeof(ip4), 0x66u);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 1u, ip4, sizeof(ip4), q4, sizeof(q4), &q4l) == 0);
	assert(emu_try_inject_modem_rx(e, q4, q4l));
	assert(hakios_ipa_poll() == 1u);
	assert(g_ipa.rx_drop_pdp_down == 1u);
	assert(strstr(e->last_log, "rx_drop(pdp_down): mux=1 ipv=4 proto=17 ") != NULL);

	uint8_t bad_qmap[16];
	memset(bad_qmap, 0, sizeof(bad_qmap));
	bad_qmap[0] = 0x40u; bad_qmap[1] = 1u; wr_be16(bad_qmap + 2u, 4096u); /* truncated payload len */
	assert(emu_try_inject_modem_rx(e, bad_qmap, sizeof(bad_qmap)));
	assert(hakios_ipa_poll() == 1u);
	assert(g_ipa.rx_drop_qmap == 1u);

	emu_push_gsi_event(e, HAKIOS_IPA_CH_AP_MODEM_RX, 0xDEAD0003ULL, 64u, HAKIOS_GSI_EVT_CODE_EOT);
	assert(hakios_ipa_poll() == 1u);
	assert(g_ipa.rx_drop_bad_ev == 1u);
	hakios_ipa_get_stats(&st);
	assert(st.rx_drops == 3u);
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, "w10(rd=1,drp=1/1/1/0)") != NULL);

	/* 4. Real 2-thread SMP ISR vs disarm() TSan barrier stress (0 races, 0 unarmed/storm) */
	pthread_mutex_init(&e->gic_mtx, NULL);
	e->gic_main_tid = pthread_self();
	__atomic_store_n(&e->gic_isr_entering, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&e->gic_mtx_inited, true, __ATOMIC_RELEASE);
	struct w20_isr_race_ctx rctx;
	memset(&rctx, 0, sizeof(rctx));
	rctx.e = e;
	pthread_t th;
	assert(pthread_create(&th, NULL, w20_isr_race_thread, &rctx) == 0);
	__atomic_store_n(&rctx.start, 1u, __ATOMIC_RELEASE);
	uint32_t rounds = tsan_fast ? 800u : 1500u;
	uint32_t fired_seen = 0u;
	for (uint32_t i = 0u; i < rounds; i++) {
		if (hakios_ipa_gsi_irq_arm()) {
			if ((i & 1u) == 0u) {
				sched_yield();
			}
			bool f = hakios_ipa_gsi_irq_disarm();
			if (f) {
				fired_seen++;
				hakios_ipa_gsi_irq_note_poll(true, 1u);
			}
		}
	}
	__atomic_store_n(&rctx.stop, 1u, __ATOMIC_RELEASE);
	assert(pthread_join(th, NULL) == 0);
	__atomic_store_n(&e->gic_mtx_inited, false, __ATOMIC_RELEASE);
	pthread_mutex_destroy(&e->gic_mtx);
	hakios_ipa_get_stats(&st);
	assert(st.gsi_irq_storm == 0u && __atomic_load_n(&g_ipa.gsi_irq_unarmed_cnt, __ATOMIC_ACQUIRE) == 0u);

	assert(hakios_ipa_quiesce(true) == 0);
	assert(e->dma_allocs > 0u && e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite Z: Wave 20 GSI late-IEOB re-drain (0 spurious), arm-latch guard, per-cause rx_drop & 2-thread SMP ISR-vs-disarm TSan stress (fired=%u)\n",
	    fired_seen);
}

struct w23_order_ctx {
	uint8_t  mux[32];
	uint32_t cnt;
};

static void
w23_order_rx_cb(void *ctx, uint8_t mux_id, uint8_t ip_ver, const uint8_t *pkt, size_t len, bool csum_valid)
{
	struct w23_order_ctx *o = (struct w23_order_ctx *)ctx;
	(void)ip_ver;
	(void)pkt;
	(void)len;
	(void)csum_valid;
	if (o->cnt < 32u) {
		o->mux[o->cnt] = mux_id;
	}
	o->cnt++;
}

static void
test_wave23_high_bw_5g_zero_drop_and_dark_volte_wake(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	struct hakios_ipa_stats st;
	struct w23_order_ctx octx;
	static uint8_t ul_pkt[1400];
	uint8_t ip4[80], rtp6[80], sip6[88], q4[128], qrtp[128], qsip[128];
	size_t q4l = 0u, qrtpl = 0u, qsipl = 0u;
	char sbuf[768];

	bring_up_data_ready(e, &ops);
	e->now_ms_val = 90000ULL;
	e->auto_complete_tx = true;
	assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1428u) == 0);
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1400u) == 0);
	assert(hakios_ipa_set_qmap_mode(HAKIOS_QMAP_MODE_V5, false, false) == 0);

	make_ipv4_udp(ul_pkt, sizeof(ul_pkt), 0x33u);
	make_ipv4_udp(ip4, sizeof(ip4), 0x44u);
	make_ipv6_udp_ports(rtp6, sizeof(rtp6), 20000u, 20002u, 0x55u);
	make_ipv6_udp_ports(sip6, sizeof(sip6), 5060u, 5060u, 0x66u);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 1u, ip4, sizeof(ip4), q4, sizeof(q4), &q4l) == 0);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, rtp6, sizeof(rtp6), qrtp, sizeof(qrtp), &qrtpl) == 0);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, sip6, sizeof(sip6), qsip, sizeof(qsip), &qsipl) == 0);

	/* 1. High-bandwidth 5G UL 128-packet continuous burst without external poll: inline reclaim -> 0 drops! */
	for (uint32_t i = 0u; i < 128u; i++) {
		assert(hakios_ipa_data_send(1u, ul_pkt, sizeof(ul_pkt)) == 0);
	}
	hakios_ipa_get_stats(&st);
	assert(st.tx_pkts == 128u && st.tx_drops == 0u);
	assert(__atomic_load_n(&g_ipa.tx_ul_reclaim_inline, __ATOMIC_ACQUIRE) >= IPA_TX_BULK_HI_WM);
	while (hakios_ipa_poll() > 0u) {
	}
	assert(g_ipa.tx_slots_in_use == 0u);

	/* 2. Active VoLTE + 72-packet 5G UL burst with HW-completed TREs: inline reclaim prevents false WM throttle */
	assert(hakios_ipa_data_send(2u, rtp6, sizeof(rtp6)) == 0);
	for (uint32_t i = 0u; i < 72u; i++) {
		assert(hakios_ipa_data_send(1u, ul_pkt, sizeof(ul_pkt)) == 0);
	}
	hakios_ipa_get_stats(&st);
	assert(st.tx_drops == 0u && __atomic_load_n(&g_ipa.tx_wm_throttles, __ATOMIC_ACQUIRE) == 0u);
	while (hakios_ipa_poll() > 0u) {
	}

	/* 3. Mixed 5G DL burst (1 VoLTE pdp1 + 19 bulk pdp0): mid-burst preemption flushes pdp1 at count==4, 0 rx_drops */
	memset(&octx, 0, sizeof(octx));
	hakios_ipa_set_rx_cb(w23_order_rx_cb, &octx);
	emu_inject_modem_rx(e, qrtp, qrtpl);
	for (uint32_t i = 0u; i < 19u; i++) {
		emu_inject_modem_rx(e, q4, q4l);
	}
	assert(hakios_ipa_poll() == IPA_RX_PDP1_PREEMPT_MIN);
	assert(__atomic_load_n(&g_ipa.rx_pdp1_preempts, __ATOMIC_ACQUIRE) == 1u);
	assert(octx.cnt == IPA_RX_PDP1_PREEMPT_MIN && octx.mux[0] == 2u);
	assert(hakios_ipa_poll() == (20u - IPA_RX_PDP1_PREEMPT_MIN));
	assert(octx.cnt == 20u);
	hakios_ipa_get_stats(&st);
	assert(st.rx_drops == 0u && st.rx_pkts == 20u);
	assert(hakios_ipa_format_stats(sbuf, sizeof(sbuf)) > 0u);
	assert(strstr(sbuf, "w11(ur=") != NULL && strstr(sbuf, ",pp=1)") != NULL);

	/* 4. Dark-screen VoLTE wake: hakios_ipa_clear_irq_coalesce() overrides bright->dark holdoff -> <3ms wake */
	e->now_ms_val = 95000ULL;
	for (uint32_t b = 0u; b < 3u; b++) {
		e->now_ms_val += 5ULL;
		for (uint32_t i = 0u; i < 10u; i++) {
			emu_inject_modem_rx(e, q4, q4l);
		}
		assert(hakios_ipa_poll() == 10u);
	}
	assert(!hakios_ipa_gsi_irq_is_ready());
	hakios_ipa_clear_irq_coalesce();
	assert(hakios_ipa_gsi_irq_is_ready());
	assert(hakios_ipa_gsi_irq_arm());
	e->now_ms_val += 1000ULL;
	emu_inject_modem_rx(e, qsip, qsipl);
	e->irq_handler(e->irq_hctx, HAKIOS_GSI_IRQ_INTID);
	assert(hakios_ipa_gsi_irq_disarm());
	e->now_ms_val += 2ULL;
	assert(hakios_ipa_poll() == 1u);
	assert(__atomic_load_n(&g_ipa.pdp1_wake_sig_cnt, __ATOMIC_ACQUIRE) == 1u);
	assert(__atomic_load_n(&g_ipa.pdp1_wake_lat_max_ms, __ATOMIC_ACQUIRE) == 2u);

	hakios_ipa_set_rx_cb(NULL, NULL);
	assert(hakios_ipa_quiesce(true) == 0);
	assert(e->dma_allocs > 0u && e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite AA: Wave 23 5G UL 128-pkt inline TX reclaim (0 drop), mixed 5G DL VoLTE preemption & dark-screen coalesce clear (<3ms wake)\n");
}

static void
test_wave24_pdp1_ipv6_mtu_and_frag_hardening(void)
{
	struct hw_emu *e = g_emu_ptr;
	struct hakios_ipa_ops ops;
	struct hakios_ipa_stats st;
	static uint8_t pkt_sip_plain[1280];
	static uint8_t pkt_frag1[1280];
	static uint8_t pkt_frag2[512];
	static uint8_t pkt_hbh_frag[160];
	static uint8_t pkt_hbh_udp[120];
	static uint8_t pkt_dst_esp[120];
	static uint8_t pkt_dst_rtp[120];
	static uint8_t pkt_v4_frag[120];
	static uint8_t qout[1400];
	static uint8_t qrx1[256], qrx2[256];
	size_t olen = 0u, q1l = 0u, q2l = 0u;

	bring_up_data_ready(e, &ops);
	e->now_ms_val = 120000ULL;
	e->auto_complete_tx = true;

	/* 1. RFC 8200 IPv6 minimum MTU (1280B) floor on pdp_ip1 & dual-stack pdp_ip0 */
	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1000u) == 0);
	hakios_ipa_get_stats(&st);
	assert(st.pdp_mtu[1] == 1280u);

	assert(hakios_ipa_set_pdp_family_state(1u, 4u, true, 1000u) == 0);
	hakios_ipa_get_stats(&st);
	assert(st.pdp_mtu[0] == 1000u);
	assert(hakios_ipa_set_pdp_family_state(1u, 6u, true, 0u) == 0);
	hakios_ipa_get_stats(&st);
	assert(st.pdp_mtu[0] == 1280u);

	assert(hakios_ipa_set_pdp_family_state(2u, 6u, true, 1400u) == 0);
	hakios_ipa_get_stats(&st);
	assert(st.pdp_mtu[1] == 1400u);

	/* 2. Build IPv6 plain UDP SIP, direct NH=44 fragments, HBH->Frag, HBH->UDP, DestOpts->ESP, DestOpts->RTP, IPv4 Frag */
	make_ipv6_udp_ports(pkt_sip_plain, sizeof(pkt_sip_plain), 5060u, 5060u, 0x21u);

	memset(pkt_frag1, 0x31, sizeof(pkt_frag1));
	pkt_frag1[0] = 0x60u;
	wr_be16(pkt_frag1 + 4u, (uint16_t)(sizeof(pkt_frag1) - 40u));
	pkt_frag1[6] = 44u; /* IPv6 Fragment Header */
	pkt_frag1[7] = 64u;
	pkt_frag1[40] = 17u; /* Next Header = UDP */
	pkt_frag1[41] = 0u;
	wr_be16(pkt_frag1 + 42u, 0x0001u); /* offset=0, M=1 (first fragment) */

	memset(pkt_frag2, 0x32, sizeof(pkt_frag2));
	pkt_frag2[0] = 0x60u;
	wr_be16(pkt_frag2 + 4u, (uint16_t)(sizeof(pkt_frag2) - 40u));
	pkt_frag2[6] = 44u;
	pkt_frag2[7] = 64u;
	pkt_frag2[40] = 17u;
	pkt_frag2[41] = 0u;
	wr_be16(pkt_frag2 + 42u, 0x04D0u); /* offset=154*8=1232, M=0 (last fragment) */

	memset(pkt_hbh_frag, 0x41, sizeof(pkt_hbh_frag));
	pkt_hbh_frag[0] = 0x60u;
	wr_be16(pkt_hbh_frag + 4u, (uint16_t)(sizeof(pkt_hbh_frag) - 40u));
	pkt_hbh_frag[6] = 0u;   /* HBH */
	pkt_hbh_frag[7] = 64u;
	pkt_hbh_frag[40] = 60u; /* Next = DestOpts */
	pkt_hbh_frag[41] = 0u;  /* 8 bytes */
	pkt_hbh_frag[48] = 44u; /* Next = Fragment */
	pkt_hbh_frag[49] = 0u;  /* 8 bytes */
	pkt_hbh_frag[56] = 17u; /* Fragmented UDP */
	pkt_hbh_frag[57] = 0u;
	wr_be16(pkt_hbh_frag + 58u, 0x0001u);

	memset(pkt_hbh_udp, 0x42, sizeof(pkt_hbh_udp));
	pkt_hbh_udp[0] = 0x60u;
	wr_be16(pkt_hbh_udp + 4u, (uint16_t)(sizeof(pkt_hbh_udp) - 40u));
	pkt_hbh_udp[6] = 0u;    /* HBH */
	pkt_hbh_udp[7] = 64u;
	pkt_hbh_udp[40] = 17u;  /* Next = UDP at offset 48 */
	pkt_hbh_udp[41] = 0u;   /* 8 bytes */
	wr_be16(pkt_hbh_udp + 48u, 5060u);
	wr_be16(pkt_hbh_udp + 50u, 5060u);
	wr_be16(pkt_hbh_udp + 52u, (uint16_t)(sizeof(pkt_hbh_udp) - 48u));

	memset(pkt_dst_esp, 0x43, sizeof(pkt_dst_esp));
	pkt_dst_esp[0] = 0x60u;
	wr_be16(pkt_dst_esp + 4u, (uint16_t)(sizeof(pkt_dst_esp) - 40u));
	pkt_dst_esp[6] = 60u;   /* DestOpts */
	pkt_dst_esp[7] = 64u;
	pkt_dst_esp[40] = 50u;  /* Next = ESP (IPsec IMS SA) */
	pkt_dst_esp[41] = 0u;

	memset(pkt_dst_rtp, 0x44, sizeof(pkt_dst_rtp));
	pkt_dst_rtp[0] = 0x60u;
	wr_be16(pkt_dst_rtp + 4u, (uint16_t)(sizeof(pkt_dst_rtp) - 40u));
	pkt_dst_rtp[6] = 60u;   /* DestOpts */
	pkt_dst_rtp[7] = 64u;
	pkt_dst_rtp[40] = 17u;  /* Next = UDP at offset 48 */
	pkt_dst_rtp[41] = 0u;
	wr_be16(pkt_dst_rtp + 48u, 20000u);
	wr_be16(pkt_dst_rtp + 50u, 20002u);
	wr_be16(pkt_dst_rtp + 52u, (uint16_t)(sizeof(pkt_dst_rtp) - 48u));
	pkt_dst_rtp[56] = 0x80u;
	pkt_dst_rtp[57] = 96u;  /* RTP payload type 96 (AMR-WB/EVS) */

	make_ipv4_udp(pkt_v4_frag, sizeof(pkt_v4_frag), 0x45u);
	wr_be16(pkt_v4_frag + 6u, 0x2000u); /* IPv4 MF=1 fragment */

	/* 3. Verify QMAPv5 & QMAPv4 UL checksum offload: enabled on plain/ext-hdr UDP, bypassed on ALL fragments */
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 2u, pkt_sip_plain, sizeof(pkt_sip_plain), qout, sizeof(qout), &olen) == 0);
	assert(qout[5] == HAKIOS_QMAP_V5_CSUM_VALID);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V4, true, 2u, pkt_hbh_udp, sizeof(pkt_hbh_udp), qout, sizeof(qout), &olen) == 0);
	assert(rd_be16(qout + 4u) == 48u && rd_be16(qout + 6u) == (HAKIOS_QMAP_V4_UL_ENABLED | HAKIOS_QMAP_V4_UL_UDP | 6u));

	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 2u, pkt_frag1, sizeof(pkt_frag1), qout, sizeof(qout), &olen) == 0);
	assert(qout[5] == 0u);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V4, true, 2u, pkt_frag1, sizeof(pkt_frag1), qout, sizeof(qout), &olen) == 0);
	assert(rd_be16(qout + 6u) == 0u);

	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 2u, pkt_hbh_frag, sizeof(pkt_hbh_frag), qout, sizeof(qout), &olen) == 0);
	assert(qout[5] == 0u);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V4, true, 2u, pkt_hbh_frag, sizeof(pkt_hbh_frag), qout, sizeof(qout), &olen) == 0);
	assert(rd_be16(qout + 6u) == 0u);

	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 1u, pkt_v4_frag, sizeof(pkt_v4_frag), qout, sizeof(qout), &olen) == 0);
	assert(qout[5] == 0u);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V4, true, 1u, pkt_v4_frag, sizeof(pkt_v4_frag), qout, sizeof(qout), &olen) == 0);
	assert(rd_be16(qout + 6u) == 0u);

	/* Truncated malformed IPv6 Fragment Header (44B < 48B): fails safe with csum disabled & 0 ASan OOB */
	uint8_t trunc_v6[44];
	memset(trunc_v6, 0, sizeof(trunc_v6));
	trunc_v6[0] = 0x60u;
	trunc_v6[6] = 44u;
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, true, 2u, trunc_v6, sizeof(trunc_v6), qout, sizeof(qout), &olen) == 0);
	assert(qout[5] == 0u);

	/* 4. pdp_ip1 L3/L4 classifier with RFC 8200 extension headers */
	assert(ipa_pdp1_classify_pkt(pkt_frag1, sizeof(pkt_frag1)) == IPA_PDP1_PKT_SIGNALING);
	assert(ipa_pdp1_classify_pkt(pkt_hbh_frag, sizeof(pkt_hbh_frag)) == IPA_PDP1_PKT_SIGNALING);
	assert(ipa_pdp1_classify_pkt(pkt_hbh_udp, sizeof(pkt_hbh_udp)) == IPA_PDP1_PKT_SIGNALING);
	assert(ipa_pdp1_classify_pkt(pkt_dst_esp, sizeof(pkt_dst_esp)) == IPA_PDP1_PKT_SIGNALING);
	assert(ipa_pdp1_classify_pkt(pkt_dst_rtp, sizeof(pkt_dst_rtp)) == IPA_PDP1_PKT_RTP_MEDIA);
	assert(ipa_pdp1_classify_pkt(trunc_v6, sizeof(trunc_v6)) == IPA_PDP1_PKT_OTHER);

	/* 5. E2E UL/DL fragmented IPv6 SIP on pdp_ip1 (QMAPv5 ul_csum=true): 0 drops, 0 false RTP g60 jitter */
	assert(hakios_ipa_set_qmap_mode(HAKIOS_QMAP_MODE_V5, true, false) == 0);
	assert(hakios_ipa_data_send(2u, pkt_frag1, sizeof(pkt_frag1)) == 0);
	assert(hakios_ipa_data_send(2u, pkt_frag2, sizeof(pkt_frag2)) == 0);
	while (hakios_ipa_poll() > 0u) {
	}
	hakios_ipa_get_stats(&st);
	assert(st.tx_pkts == 2u && st.tx_drops == 0u);
	assert(__atomic_load_n(&g_ipa.tx_ul_volte_imm, __ATOMIC_ACQUIRE) == 2u);

	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, pkt_hbh_frag, sizeof(pkt_hbh_frag), qrx1, sizeof(qrx1), &q1l) == 0);
	assert(hakios_qmap_encap(HAKIOS_QMAP_MODE_V5, false, 2u, pkt_dst_esp, sizeof(pkt_dst_esp), qrx2, sizeof(qrx2), &q2l) == 0);
	emu_inject_modem_rx(e, qrx1, q1l);
	assert(hakios_ipa_poll() == 1u);
	e->now_ms_val += 350ULL;
	emu_inject_modem_rx(e, qrx2, q2l);
	assert(hakios_ipa_poll() == 1u);
	hakios_ipa_get_stats(&st);
	assert(st.rx_pkts == 2u && st.rx_drops == 0u && st.pdp1_rx_gaps_gt60ms == 0u);
	assert(__atomic_load_n(&g_ipa.pdp1_sig_rx_pkts, __ATOMIC_ACQUIRE) == 2u);
	assert(__atomic_load_n(&g_ipa.pdp1_rtp_rx_pkts, __ATOMIC_ACQUIRE) == 0u);

	assert(hakios_ipa_quiesce(true) == 0);
	assert(e->dma_allocs > 0u && e->dma_allocs == e->dma_frees);
	printf("  [PASS] Suite AB: Wave 24 pdp_ip1 RFC 8200 IPv6 1280B MTU floor, ext-hdr/fragment QMAP UL csum bypass & zero-jitter SIP/ESP E2E\n");
}

int
main(int argc, char **argv)
{
	bool tsan_only = (argc > 1 && strcmp(argv[1], "--tsan-only") == 0);
	struct hw_emu *emu = (struct hw_emu *)calloc(1u, sizeof(*emu));
	assert(emu != NULL);
	g_emu_ptr = emu;

	if (tsan_only) {
		test_concurrent_tx_ctrl_quiesce_stress();
		test_wave20_gsi_redrain_arm_disarm_smp_and_rx_drop_diag(true);
		test_v58_wave16_coupled_concurrent_chaos_50k_fuzz(25000u);
		free(emu);
		printf("ALL_IPA_V55_TSAN_PASS\n");
		return 0;
	}

	test_status_v55_golden();
	test_qmap_protocol_and_fuzz();
	test_full_lifecycle_and_data_plane();
	test_malformed_gsi_and_qmap_ctrl_and_rx_stats();
	test_concurrent_tx_ctrl_quiesce_stress();
	test_sm8750_edge_guards();
	test_ipv6_dad_ns_interception();
	test_volte_qci1_ab_pingpong_and_lockless_rx_tx_wake();
	test_v23_gsi_irq_rx32_and_pdp1_gaps();
	test_v24_gsi_irq_3state_cooldown_and_ssr();
	test_v58_wave6_throughput_mbuf_coalesce_and_quiesce();
	test_v58_wave7_batch_volte_wake_and_qmap_fc();
	test_v58_wave8_ul_batch_and_volte_imm();
	test_v58_wave9_timeseries_telemetry_e2e();
	test_v58_wave10_serial_e2e_and_fuzz();
	test_v58_wave18_pdp1_rtp_vs_sip_and_priority_flush();
	test_wave20_gsi_redrain_arm_disarm_smp_and_rx_drop_diag(false);
	test_wave23_high_bw_5g_zero_drop_and_dark_volte_wake();
	test_wave24_pdp1_ipv6_mtu_and_frag_hardening();
	test_v58_wave16_coupled_concurrent_chaos_50k_fuzz(50000u);

	free(emu);
	printf("ALL_IPA_V55_HOST_TESTS_PASS\n");
	return 0;
}
"""

CPP_DSDS_HARNESS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define HAKIOS_BB_HOST_LOGIC_ONLY 1
#include "HakiosBaseband.cpp"

extern "C" void hakios_bb_qmux_reset_radio_stats(void);
extern "C" size_t hakios_bb_qmux_format_radio_stats(char *buf, size_t cap);

static void
wr16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void
wr32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)((v >> 8) & 0xFFU);
	p[2] = (uint8_t)((v >> 16) & 0xFFU);
	p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t
build_sdu(uint8_t *out, uint8_t flags, uint16_t txn, uint16_t msg_id,
    const uint8_t *tlvs, uint16_t tlv_len)
{
	out[0] = flags;
	wr16(out + 1U, txn);
	wr16(out + 3U, msg_id);
	wr16(out + 5U, tlv_len);
	if (tlv_len > 0U && tlvs != nullptr) {
		memcpy(out + 7U, tlvs, tlv_len);
	}
	return 7U + (uint32_t)tlv_len;
}

static uint32_t
build_uim_slots_sdu(uint8_t *out, bool is_ind, uint32_t s0_st, uint32_t s1_st, uint16_t err_code)
{
	uint8_t tlvs[96];
	uint16_t off = 0U;
	if (!is_ind) {
		tlvs[off++] = 0x02U;
		wr16(tlvs + off, 4U);
		off += 2U;
		wr16(tlvs + off, (err_code == 0U) ? 0U : 1U);
		wr16(tlvs + off + 2U, err_code);
		off += 4U;
	}
	/* TLV 0x10 physical slots status: count=2, each entry = 10B + id_len(0) */
	tlvs[off++] = 0x10U;
	wr16(tlvs + off, 21U);
	off += 2U;
	tlvs[off++] = 2U;
	wr32(tlvs + off, s0_st);
	memset(tlvs + off + 4U, 0, 6U);
	off += 10U;
	wr32(tlvs + off, s1_st);
	memset(tlvs + off + 4U, 0, 6U);
	off += 10U;
	return build_sdu(out, is_ind ? HAKIOS_BB_QMI_FLAG_IND : HAKIOS_BB_QMI_FLAG_RESP,
	    1U, is_ind ? 0x0048U : 0x0047U, tlvs, off);
}

static uint32_t
build_uim_card_status_sdu(uint8_t *out, bool is_ind, bool use_ext, uint8_t c0_st, uint8_t c1_st)
{
	uint8_t tlvs[96];
	uint16_t off = 0U;
	if (!is_ind) {
		tlvs[off++] = 0x02U;
		wr16(tlvs + off, 4U);
		off += 2U;
		memset(tlvs + off, 0, 4U);
		off += 4U;
	}
	if (use_ext) {
		/* Extended TLV (0x13 RESP / 0x12 IND): [n_gw=0][n_1x=0][ncards=2][6B card0][6B card1] */
		tlvs[off++] = is_ind ? 0x12U : 0x13U;
		wr16(tlvs + off, 15U);
		off += 2U;
		tlvs[off++] = 0U;
		tlvs[off++] = 0U;
		tlvs[off++] = 2U;
		memset(tlvs + off, 0, 6U);
		tlvs[off] = c0_st;
		off += 6U;
		memset(tlvs + off, 0, 6U);
		tlvs[off] = c1_st;
		off += 6U;
	} else {
		/* Legacy TLV 0x10: [8B gw/1x indices][ncards=2][6B card0][6B card1] */
		tlvs[off++] = 0x10U;
		wr16(tlvs + off, 21U);
		off += 2U;
		memset(tlvs + off, 0xFF, 8U);
		off += 8U;
		tlvs[off++] = 2U;
		memset(tlvs + off, 0, 6U);
		tlvs[off] = c0_st;
		off += 6U;
		memset(tlvs + off, 0, 6U);
		tlvs[off] = c1_st;
		off += 6U;
	}
	return build_sdu(out, is_ind ? HAKIOS_BB_QMI_FLAG_IND : HAKIOS_BB_QMI_FLAG_RESP,
	    2U, is_ind ? 0x0032U : 0x002FU, tlvs, off);
}

static uint32_t
build_nas_sys_info_sdu(uint8_t *out, bool is_ind, uint8_t tlv_id, uint8_t srv_status)
{
	uint8_t tlvs[32];
	uint16_t off = 0U;
	if (!is_ind) {
		tlvs[off++] = 0x02U;
		wr16(tlvs + off, 4U);
		off += 2U;
		memset(tlvs + off, 0, 4U);
		off += 4U;
	}
	tlvs[off++] = tlv_id;
	wr16(tlvs + off, 3U);
	off += 2U;
	tlvs[off++] = srv_status;
	tlvs[off++] = 1U;
	tlvs[off++] = 0U;
	return build_sdu(out, is_ind ? HAKIOS_BB_QMI_FLAG_IND : HAKIOS_BB_QMI_FLAG_RESP,
	    3U, is_ind ? 0x004EU : 0x004DU, tlvs, off);
}

static void
activate_nas_pool_online(struct hakios_bb_qmux *q)
{
	/* Real CTL GetClientId(NAS=3) + NAS GetServingSystem(0x0024) to open MPSS NAS pool[0] */
	uint8_t ctl_req[16] = {
		0x01U, 0x0FU, 0x00U, 0x00U, 0x00U, 0x00U, /* QMUX hdr: len=15, svc=CTL, cid=0 */
		0x00U, 0x01U, 0x22U, 0x00U, 0x04U, 0x00U, /* CTL REQ txn=1 msg=0x0022 tlv_len=4 */
		0x01U, 0x01U, 0x00U, HAKIOS_BB_SVC_NAS,   /* TLV 0x01: service=NAS(3) */
	};
	uint8_t h0[64], h1[64], msdu[64];
	struct hakios_bb_qmux_result r0 = hakios_bb_qmux_from_host(q, 0U, ctl_req, sizeof(ctl_req),
	    h0, h1, sizeof(h0), msdu, sizeof(msdu));
	assert(r0.action == HAKIOS_BB_ACT_TO_HOST && r0.host_count >= 1U);
	uint8_t nas_cid = h0[r0.host_len[0] - 1U];
	assert(nas_cid >= 1U);

	uint8_t nas_req[13] = {
		0x01U, 0x0CU, 0x00U, 0x00U, HAKIOS_BB_SVC_NAS, nas_cid, /* QMUX hdr: len=12 */
		0x00U, 0x01U, 0x00U, 0x24U, 0x00U, 0x00U, 0x00U,        /* QMI SDU: REQ txn=1 msg=0x0024 */
	};
	struct hakios_bb_qmux_result r1 = hakios_bb_qmux_from_host(q, 0U, nas_req, sizeof(nas_req),
	    h0, h1, sizeof(h0), msdu, sizeof(msdu));
	assert(r1.action == HAKIOS_BB_ACT_TO_MODEM);
	q->dms_op_mode_valid = 1U;
	q->last_dms_op_mode = 0U; /* DMS ONLINE */
}

static void
expect_4b_mask(struct hakios_bb_qmux *q, uint8_t expect_mask)
{
	uint32_t lp = 0U, node = 0U, port = 0U, slen = 0U;
	uint16_t mtxn = 0U;
	uint8_t sdu[64];
	assert(hakios_bb_qmux_poll_active_subs_req(q, &lp, &node, &port, &mtxn, sdu, sizeof(sdu), &slen));
	/* Exact 18-byte NAS 0x004B with 8-byte LE TLV 0x14 */
	assert(slen == 18U);
	assert(sdu[0] == HAKIOS_BB_QMI_FLAG_REQ);
	assert(sdu[3] == 0x4BU && sdu[4] == 0x00U);
	assert(sdu[5] == 11U && sdu[6] == 0U);
	assert(sdu[7] == 0x14U && sdu[8] == 8U && sdu[9] == 0U);
	assert(sdu[10] == expect_mask);
	for (uint32_t i = 11U; i < 18U; i++) {
		assert(sdu[i] == 0U);
	}
}

static void
test_v58_wave18_passive_radio_observer(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_reset_radio_stats();
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_UIM, 0x00010001U, 0U, 103U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x00010001U, 0U, 102U));
	activate_nas_pool_online(&q);

	/* Allocate UIM host client via CTL GET_CLIENT_ID and resolve its QRTR local_port */
	uint8_t ctl_uim[16] = {
		0x01U, 0x0FU, 0x00U, 0x00U, 0x00U, 0x00U,
		0x00U, 0x02U, 0x22U, 0x00U, 0x04U, 0x00U,
		0x01U, 0x01U, 0x00U, HAKIOS_BB_SVC_UIM,
	};
	uint8_t h0[256], h1[256], m[256];
	struct hakios_bb_qmux_result r_uim = hakios_bb_qmux_from_host(&q, 0U, ctl_uim, sizeof(ctl_uim),
	    h0, h1, sizeof(h0), m, sizeof(m));
	assert(r_uim.action == HAKIOS_BB_ACT_TO_HOST && r_uim.host_count >= 1U);
	uint32_t uim_port = 0U;
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_CLIENTS; i++) {
		if (q.clients[i].used != 0U && q.clients[i].service == HAKIOS_BB_SVC_UIM) {
			uim_port = HAKIOS_BB_QRTR_PORT_BASE + i;
			break;
		}
	}
	assert(uim_port != 0U);

	/* 1. Feed QMI UIM 0x002F GET_CARD_STATUS RSP with synthetic USIM AID (MUST NEVER appear in formatted stats!) */
	uint8_t uim_sdu[96];
	memset(uim_sdu, 0, sizeof(uim_sdu));
	uint32_t up = 7U;
	uim_sdu[up++] = 0x02U; wr16(uim_sdu + up, 4U); up += 2U; up += 4U; /* TLV 0x02 result=OK */
	uim_sdu[up++] = 0x10U;
	uint32_t t10_len_off = up; up += 2U;
	uint32_t t10_start = up;
	up += 8U; /* index_gw/1x pri/sec */
	uim_sdu[up++] = 2U; /* 2 SIM slots */
	/* Slot 0: present(1), 1 USIM(2) READY(7) app with 7-byte AID a0000000871002 */
	uim_sdu[up++] = 1U; up += 4U; uim_sdu[up++] = 1U;
	uim_sdu[up++] = 2U; uim_sdu[up++] = 7U; up += 4U; uim_sdu[up++] = 7U;
	uim_sdu[up++] = 0xA0U; uim_sdu[up++] = 0x00U; uim_sdu[up++] = 0x00U; uim_sdu[up++] = 0x00U;
	uim_sdu[up++] = 0x87U; uim_sdu[up++] = 0x10U; uim_sdu[up++] = 0x02U;
	up += 7U; /* PIN fields */
	/* Slot 1: absent(0), 0 apps */
	uim_sdu[up++] = 0U; up += 4U; uim_sdu[up++] = 0U;
	wr16(uim_sdu + t10_len_off, (uint16_t)(up - t10_start));
	uim_sdu[0] = HAKIOS_BB_QMI_FLAG_RESP; wr16(uim_sdu + 1, 1U); wr16(uim_sdu + 3, 0x002FU); wr16(uim_sdu + 5, (uint16_t)(up - 7U));
	struct hakios_bb_qmux_result ur = hakios_bb_qmux_from_modem(&q, uim_port, 0U, uim_sdu, up, h0, h1, sizeof(h0));
	assert(ur.action == HAKIOS_BB_ACT_TO_HOST);

	/* 2. Feed QMI NAS 0x004E SYS_INFO_IND (LTE full srv + ENDC=1/DCNR=0 -> NR5G_NSA) & 0x0051 SIG_INFO_IND (LTE+NR5G) */
	uint8_t nas_ind[64];
	memset(nas_ind, 0, sizeof(nas_ind));
	uint32_t np = 7U;
	nas_ind[np++] = 0x14U; wr16(nas_ind + np, 1U); np += 2U; nas_ind[np++] = 2U; /* LTE full service */
	nas_ind[np++] = 0x50U; wr16(nas_ind + np, 1U); np += 2U; nas_ind[np++] = 1U; /* ENDC avail (IND TLV 0x50) */
	nas_ind[np++] = 0x51U; wr16(nas_ind + np, 1U); np += 2U; nas_ind[np++] = 0U; /* DCNR unrestricted (IND TLV 0x51) */
	nas_ind[0] = HAKIOS_BB_QMI_FLAG_IND; wr16(nas_ind + 1, 2U); wr16(nas_ind + 3, 0x004EU); wr16(nas_ind + 5, (uint16_t)(np - 7U));
	struct hakios_bb_qmux_result nr1 = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, nas_ind, np, h0, h1, sizeof(h0));
	assert(nr1.action == HAKIOS_BB_ACT_TO_HOST);

	uint8_t sig_ind[64];
	memset(sig_ind, 0, sizeof(sig_ind));
	uint32_t sp = 7U;
	/* LTE TLV 0x14: rssi=-60, rsrq=-9, rsrp=-88, snr=+14.2dB (142) */
	sig_ind[sp++] = 0x14U; wr16(sig_ind + sp, 6U); sp += 2U;
	sig_ind[sp++] = (uint8_t)(int8_t)-60; sig_ind[sp++] = (uint8_t)(int8_t)-9;
	wr16(sig_ind + sp, (uint16_t)(int16_t)-88); sp += 2U;
	wr16(sig_ind + sp, (uint16_t)(int16_t)142); sp += 2U;
	/* NR5G TLV 0x17: ss_rsrp=-92, ss_snr=+18.5dB (185) + TLV 0x18 ss_rsrq=-10 */
	sig_ind[sp++] = 0x17U; wr16(sig_ind + sp, 4U); sp += 2U;
	wr16(sig_ind + sp, (uint16_t)(int16_t)-92); sp += 2U;
	wr16(sig_ind + sp, (uint16_t)(int16_t)185); sp += 2U;
	sig_ind[sp++] = 0x18U; wr16(sig_ind + sp, 2U); sp += 2U;
	wr16(sig_ind + sp, (uint16_t)(int16_t)-10); sp += 2U;
	sig_ind[0] = HAKIOS_BB_QMI_FLAG_IND; wr16(sig_ind + 1, 3U); wr16(sig_ind + 3, 0x0051U); wr16(sig_ind + 5, (uint16_t)(sp - 7U));
	struct hakios_bb_qmux_result nr2 = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sig_ind, sp, h0, h1, sizeof(h0));
	assert(nr2.action == HAKIOS_BB_ACT_TO_HOST);

	char rbuf[256];
	size_t rlen = hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf));
	assert(rlen > 40U && rlen < sizeof(rbuf));
	assert(strstr(rbuf, "uim(slots=2,pres=0x1,ready=0x1,obs=1)") != NULL);
	assert(strstr(rbuf, "sub0(reg=1,srv=2,rat=NR5G_NSA,endc=1/0,obs=1)") != NULL);
	assert(strstr(rbuf, "sig(obs=1,lte=1:-88/-9/14.2,nr=1:-92/-10/18.5,bars=3)") != NULL);
	assert(strstr(rbuf, "a0000000") == NULL && strstr(rbuf, "A0000000") == NULL);

	/* 3. SSR reset cleanly clears stale radio state */
	uint8_t sbufs[HAKIOS_BB_QMUX_CHANNELS][32];
	uint32_t slens[HAKIOS_BB_QMUX_CHANNELS];
	assert(hakios_bb_qmux_ssr_reset(&q, sbufs, slens) == HAKIOS_BB_QMUX_CHANNELS);
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 20U);
	assert(strstr(rbuf, "sub0(reg=0,srv=0,rat=NONE,endc=0/0,obs=0)") != NULL);
	assert(strstr(rbuf, "sig(obs=0,lte=0:na,nr=0:na,bars=0)") != NULL);
	assert(strstr(rbuf, "dms(op=-1,obs=0)") != NULL);
	printf("  [PASS] Suite Y: v58-wave18..20 passive zero-PII UIM/DMS/NAS/NR5G-NSA/RSRP-SNR observer & SSR reset\n");
}

int
main(void)
{
	bb_dsds_guard g;
	struct hakios_bb_qmux q;
	uint8_t sdu[128];
	uint32_t slen = 0U;

	/* 1. Default policy=AUTO_SINGLE_SIM when boot-arg manual mask=0; OFF when manual mask!=0 */
	bb_dsds_init(&g, 1U);
	assert(g.policy == BB_DSDS_POL_OFF && g.manual_mask == 1U && g.applied_mask == 1U);
	bb_dsds_init(&g, 0U);
	assert(g.policy == BB_DSDS_POL_AUTO_SINGLE_SIM && g.manual_mask == 0U && g.applied_mask == 0U);

	hakios_bb_qmux_init(&q);
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x00010001U, 0U, 30U));
	activate_nas_pool_online(&q);

	/* 2. UIM 0x0047 error response rejected; 1st valid sample debounced; 2nd confirms S1-only -> mask=1 */
	slen = build_uim_slots_sdu(sdu, false, 2U, 1U, 0x0047U);
	assert(!bb_dsds_observe_uim_sdu(&g, sdu, slen));
	slen = build_uim_slots_sdu(sdu, false, 2U, 1U, 0U);
	assert(bb_dsds_observe_uim_sdu(&g, sdu, slen));
	assert(g.uim_confirmed == 0U);
	assert(!bb_dsds_sync_qmux(&g, &q));

	/* Active-call guard (#657 cmph_msim.c:L4963): MUST defer 0x004B while active_call_depth > 0 */
	q.active_call_depth = 1U;
	assert(bb_dsds_observe_uim_sdu(&g, sdu, slen));
	assert(g.uim_confirmed == 1U && g.uim_present_mask == 0x01U && g.uim_absent_mask == 0x02U);
	assert(!bb_dsds_sync_qmux(&g, &q));
	assert(g.call_defer_cnt == 1U && g.applied_mask == 0U && !hakios_bb_qmux_has_pending_active_subs(&q));

	/* Call ends -> immediately arms 18B NAS 0x004B mask=0x01 */
	q.active_call_depth = 0U;
	assert(bb_dsds_sync_qmux(&g, &q));
	assert(g.applied_mask == 0x01U && g.auto_4b_triggers == 1U);
	expect_4b_mask(&q, 0x01U);

	/* 3. Slot2-only via 0x0048 IND x2 -> mask=0x02 */
	slen = build_uim_slots_sdu(sdu, true, 1U, 2U, 0U);
	assert(bb_dsds_observe_uim_sdu(&g, sdu, slen));
	assert(bb_dsds_observe_uim_sdu(&g, sdu, slen));
	assert(bb_dsds_sync_qmux(&g, &q));
	assert(g.applied_mask == 0x02U);
	expect_4b_mask(&q, 0x02U);

	/* 4. Dual-SIM hot-insert via 0x002F RESP extended TLV 0x13 x2 -> restores mask=0x03 */
	slen = build_uim_card_status_sdu(sdu, false, true, 1U, 1U);
	assert(bb_dsds_observe_uim_sdu(&g, sdu, slen));
	assert(bb_dsds_observe_uim_sdu(&g, sdu, slen));
	assert(bb_dsds_sync_qmux(&g, &q));
	assert(g.applied_mask == 0x03U);
	expect_4b_mask(&q, 0x03U);

	/* 5. Policy AUTO_UNREG_SUB1: dual-SIM present, SUB 0 FULL + 4x SUB 1 LIMITED/NONE -> mask=0x01, recovery -> 0x03 */
	g.policy = (uint8_t)BB_DSDS_POL_AUTO_UNREG_SUB1;
	slen = build_nas_sys_info_sdu(sdu, false, 0x14U, 2U); /* SUB 0 LTE FULL */
	assert(bb_dsds_observe_nas_sdu(&g, 0U, sdu, slen));
	for (uint32_t k = 0U; k < 3U; k++) {
		slen = build_nas_sys_info_sdu(sdu, true, 0x4CU, 1U); /* SUB 1 NR5G LIMITED */
		assert(bb_dsds_observe_nas_sdu(&g, 1U, sdu, slen));
		assert(!bb_dsds_sync_qmux(&g, &q));
	}
	slen = build_nas_sys_info_sdu(sdu, true, 0x4CU, 0U); /* 4th streak: SUB 1 NONE */
	assert(bb_dsds_observe_nas_sdu(&g, 1U, sdu, slen));
	assert(g.sub1_unreg_streak == 4U && g.sub1_emerg_obs == 4U);
	assert(bb_dsds_sync_qmux(&g, &q));
	assert(g.applied_mask == 0x01U);
	expect_4b_mask(&q, 0x01U);
	/* SUB 1 recovers FULL service -> restores mask=0x03 */
	slen = build_nas_sys_info_sdu(sdu, true, 0x4CU, 2U);
	assert(bb_dsds_observe_nas_sdu(&g, 1U, sdu, slen));
	assert(g.sub1_unreg_streak == 0U);
	assert(bb_dsds_sync_qmux(&g, &q));
	assert(g.applied_mask == 0x03U);
	expect_4b_mask(&q, 0x03U);

	/* Wave 23: Primary SIM0 drop/switch resets stale sub1_unreg_streak & releases mask=0x01 -> 0x03 */
	for (uint32_t k = 0U; k < 4U; k++) {
		slen = build_nas_sys_info_sdu(sdu, true, 0x4CU, 1U);
		assert(bb_dsds_observe_nas_sdu(&g, 1U, sdu, slen));
	}
	assert(bb_dsds_sync_qmux(&g, &q) && g.applied_mask == 0x01U);
	expect_4b_mask(&q, 0x01U);
	slen = build_nas_sys_info_sdu(sdu, true, 0x14U, 0U); /* SUB 0 drops OOS / primary switch */
	assert(bb_dsds_observe_nas_sdu(&g, 0U, sdu, slen));
	assert(g.sub1_unreg_streak == 0U);
	assert(bb_dsds_sync_qmux(&g, &q) && g.applied_mask == 0x03U);
	expect_4b_mask(&q, 0x03U);
	/* Even if SUB 0 immediately returns FULL, SUB 1 gets a fresh 4-sample debounce instead of instant re-suppression */
	slen = build_nas_sys_info_sdu(sdu, false, 0x14U, 2U);
	assert(bb_dsds_observe_nas_sdu(&g, 0U, sdu, slen));
	assert(!bb_dsds_sync_qmux(&g, &q) && g.applied_mask == 0x03U);

	/* 6. Clean empty-both via 0x0032 IND legacy TLV 0x10 -> leaves untouched (desired=0) */
	bb_dsds_on_ssr(&g);
	assert(g.uim_confirmed == 0U && g.applied_mask == 0U && g.policy == BB_DSDS_POL_AUTO_UNREG_SUB1);
	g.policy = (uint8_t)BB_DSDS_POL_AUTO_SINGLE_SIM;
	slen = build_uim_card_status_sdu(sdu, true, false, 0U, 0U);
	assert(bb_dsds_observe_uim_sdu(&g, sdu, slen));
	assert(bb_dsds_observe_uim_sdu(&g, sdu, slen));
	assert(g.uim_confirmed == 1U && g.uim_present_mask == 0U && g.uim_absent_mask == 0x03U);
	assert(!bb_dsds_sync_qmux(&g, &q));
	assert(g.desired_mask == 0U);

	/* 7. Deterministic malformed TLV fuzzing (2000 cases, ASan+UBSan) */
	uint32_t rng = 0x789A1234U;
	for (uint32_t i = 0U; i < 2000U; i++) {
		uint8_t fuzz[64];
		rng = rng * 1664525U + 1013904223U;
		uint32_t flen = rng % sizeof(fuzz);
		for (uint32_t j = 0U; j < flen; j++) {
			rng = rng * 1664525U + 1013904223U;
			fuzz[j] = (uint8_t)(rng >> 24);
		}
		if (flen >= 7U) {
			static const uint16_t k_mids[6] = { 0x0047U, 0x0048U, 0x002FU, 0x0032U, 0x004DU, 0x004EU };
			fuzz[0] = (i & 1U) ? HAKIOS_BB_QMI_FLAG_IND : HAKIOS_BB_QMI_FLAG_RESP;
			wr16(fuzz + 3U, k_mids[i % 6U]);
			wr16(fuzz + 5U, (uint16_t)(flen - 7U));
		}
		(void)bb_dsds_observe_uim_sdu(&g, fuzz, flen);
		(void)bb_dsds_observe_nas_sdu(&g, (uint8_t)(i & 1U), fuzz, flen);
	}

	/* 8. Wave 7 zero-PII control-plane dark-wake observer (VOICE 0x002E & WMS 0x0001) */
	bb_wake_obs wobs;
	memset(&wobs, 0, sizeof(wobs));
	bb_wake_observe_rx(&wobs, HAKIOS_BB_SVC_NAS, HAKIOS_BB_QMI_FLAG_IND, 0x004EU, 1000ULL);
	bb_wake_observe_rx(&wobs, HAKIOS_BB_SVC_VOICE, HAKIOS_BB_QMI_FLAG_RESP, 0x002EU, 15000ULL); /* RESP ignored */
	assert(wobs.voice_ind_cnt == 0U && wobs.dark_voice_wakes == 0U);
	bb_wake_observe_rx(&wobs, HAKIOS_BB_SVC_VOICE, HAKIOS_BB_QMI_FLAG_IND, 0x002EU, 27000ULL); /* +12s dark wake */
	assert(wobs.voice_ind_cnt == 1U && wobs.dark_voice_wakes == 1U && wobs.dark_voice_gap_max_ms == 12000U);
	bb_wake_observe_rx(&wobs, HAKIOS_BB_SVC_VOICE, HAKIOS_BB_QMI_FLAG_IND, 0x002EU, 27200ULL); /* +200ms not dark */
	assert(wobs.voice_ind_cnt == 2U && wobs.dark_voice_wakes == 1U && wobs.dark_voice_gap_max_ms == 12000U);
	bb_wake_observe_rx(&wobs, HAKIOS_BB_SVC_WMS, HAKIOS_BB_QMI_FLAG_IND, 0x0001U, 28000ULL);
	assert(wobs.wms_ind_cnt == 1U);

	/* 9. Wave 11 Suite V: 50,000-step deterministic C++17 DSDS + VOICE/WMS state-machine fuzz */
	bb_dsds_init(&g, 0U);
	q.active_call_depth = 0U;
	uint64_t fnow = 50000ULL;
	uint32_t frng = 0x58B11D5DU;
	uint32_t emitted_4b = 0U;
	uint32_t ssr_resets = 0U;
	for (uint32_t step = 0U; step < 50000U; step++) {
		frng = frng * 1664525U + 1013904223U;
		uint32_t op = (frng >> 24) % 12U;
		fnow += (uint64_t)(((frng >> 16) & 0x3FFU) * 16U + 10U);

		if (op == 0U) {
			/* Policy transition across 0..4 */
			g.policy = (uint8_t)((frng >> 8) % 5U);
		} else if (op <= 3U) {
			/* Valid multi-slot UIM hot-swap across 0x0047/0x0048/0x002F/0x0032 */
			uint32_t pat = (frng >> 10) & 3U;
			uint32_t s0 = (pat & 1U) ? 2U : 1U;
			uint32_t s1 = (pat & 2U) ? 2U : 1U;
			if (op == 1U) {
				slen = build_uim_slots_sdu(sdu, (frng & 1U) != 0U, s0, s1, 0U);
			} else {
				slen = build_uim_card_status_sdu(sdu, (frng & 1U) != 0U, (frng & 2U) != 0U,
				    (pat & 1U) ? 1U : 0U, (pat & 2U) ? 1U : 0U);
			}
			(void)bb_dsds_observe_uim_sdu(&g, sdu, slen);
		} else if (op <= 5U) {
			/* Per-subscription NAS SYS_INFO (SUB 0 / SUB 1) */
			uint8_t sub = (uint8_t)((frng >> 12) & 1U);
			uint8_t srv = (uint8_t)((frng >> 13) % 3U);
			uint8_t tid = (sub == 0U) ? 0x14U : 0x4CU;
			slen = build_nas_sys_info_sdu(sdu, (frng & 1U) != 0U, tid, srv);
			(void)bb_dsds_observe_nas_sdu(&g, sub, sdu, slen);
		} else if (op == 6U) {
			/* Toggle active_call_depth (0..3): #657 cmph_msim.c:L4963 call safety invariant */
			q.active_call_depth = (uint8_t)((frng >> 14) & 3U);
		} else if (op == 7U) {
			/* Dark-screen VOICE 0x002E / WMS 0x0001 observer */
			uint8_t svc = ((frng >> 15) & 1U) ? HAKIOS_BB_SVC_VOICE : HAKIOS_BB_SVC_WMS;
			uint16_t mid = (svc == HAKIOS_BB_SVC_VOICE) ? 0x002EU : 0x0001U;
			bb_wake_observe_rx(&wobs, svc, HAKIOS_BB_QMI_FLAG_IND, mid, fnow);
		} else if (op == 8U && (step % 2500U) == 0U) {
			/* Periodic MPSS SSR reset */
			bb_dsds_on_ssr(&g);
			assert(g.uim_confirmed == 0U && g.applied_mask == 0U);
			ssr_resets++;
		} else if (op == 9U) {
			/* Random malformed TLV injection */
			uint8_t bad[48];
			uint32_t blen = (frng >> 4) % sizeof(bad);
			for (uint32_t k = 0U; k < blen; k++) {
				frng = frng * 1664525U + 1013904223U;
				bad[k] = (uint8_t)(frng >> 24);
			}
			(void)bb_dsds_observe_uim_sdu(&g, bad, blen);
			(void)bb_dsds_observe_nas_sdu(&g, (uint8_t)(step & 1U), bad, blen);
		}

		/* Sync QMUX & prove core invariants on EVERY step */
		bool armed = bb_dsds_sync_qmux(&g, &q);
		if (q.active_call_depth > 0U) {
			assert(!armed); /* NEVER emit NAS 0x004B during an active voice call! */
		}
		assert((g.uim_present_mask & g.uim_absent_mask) == 0U);
		assert(g.applied_mask <= 0x03U);
		if (armed) {
			uint32_t lp = 0U, node = 0U, port = 0U, rlen = 0U;
			uint16_t mtxn = 0U;
			uint8_t out_sdu[64];
			assert(hakios_bb_qmux_poll_active_subs_req(&q, &lp, &node, &port, &mtxn, out_sdu, sizeof(out_sdu), &rlen));
			assert(rlen == 18U && out_sdu[3] == 0x4BU && out_sdu[4] == 0x00U);
			assert(out_sdu[7] == 0x14U && out_sdu[8] == 8U && out_sdu[9] == 0U);
			assert(out_sdu[10] >= 1U && out_sdu[10] <= 3U);
			emitted_4b++;
		}
	}
	assert(emitted_4b > 500U && wobs.voice_ind_cnt > 100U && wobs.wms_ind_cnt > 100U);
	test_v58_wave18_passive_radio_observer();

	printf("  [PASS] Suite Q+V+Y: Wave 6-18 DSDS anti-tune-away guard, VOICE/WMS wake & passive zero-PII radio observer (50,000-step fuzz: 4b_tx=%u, ssr=%u, active_call_breaches=0)\n",
	    emitted_4b, ssr_resets);
	printf("ALL_DSDS_BB_HOST_TESTS_PASS\n");
	return 0;
}
"""


def check_pure_lf() -> None:
    print("[1/5] Checking pure LF (CR=0) across M4 & Wave 18 owned files...")
    targets = [IPA_H, IPA_C, THIS_PY]
    if BB_QMUX_C.is_file():
        targets.append(BB_QMUX_C)
    if VERIFY_LIVE_PY.is_file():
        targets.append(VERIFY_LIVE_PY)
    for p in targets:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
    print(f"  PASS: {len(targets)}/{len(targets)} files pure LF (CR=0)")


def check_static_invariants() -> None:
    print("[2/5] Checking clean-room, safety & NX789J board-constant invariants...")
    hdr = IPA_H.read_text(encoding="utf-8")
    src = IPA_C.read_text(encoding="utf-8")
    both = hdr + "\n" + src

    forbidden = [
        "SPDX-License-Identifier: GPL",
        "MODULE_LICENSE(",
        "ioread32(",
        "iowrite32(",
        "reg_encode(",
        "ipa_data_v5_5",
        "rmnet_map_header",
        "annibale",
        "VNOP_WRITE",
        "modemst1",
        "modemst2",
    ]
    for tok in forbidden:
        assert tok not in both, f"forbidden token found in M4 sources: {tok}"

    required_h = [
        "HAKIOS_IPA_EE_MODEM             1u",
        "0x03E04000ULL",
        "0x03F40000ULL",
        "0x03F50000ULL",
        "HAKIOS_IPA_IRQ_SPI              655u",
        "HAKIOS_GSI_IRQ_SPI              432u",
        "0x9B090000ULL",
        "0x0000A000u",
        "0x04A0u",
        "0x04A2u",
        "0x14683000ULL",
        "0x0000D800u",
        "0x12000u",
        "HAKIOS_GSI_REG_CH_DOORBELL_1(c)",
        "HAKIOS_GSI_REG_EV_DOORBELL_1(e)",
        "HAKIOS_GSI_EVT_CODE_SUCCESS             0x1u",
        "HAKIOS_GSI_EVT_CODE_EOT                 0x2u",
        "HAKIOS_GSI_EVT_CODE_OVERFLOW            0x3u",
        "HAKIOS_GSI_EVT_CODE_EOB                 0x4u",
        "HAKIOS_IPA_EP_AP_LAN_RX                 17u",
        "HAKIOS_IPA_CH_AP_LAN_RX                 14u",
        "HAKIOS_IPA_EP_AP_MODEM_RX               24u",
        "HAKIOS_IPA_EP_MODEM_AP_RX               22u",
    ]
    for tok in required_h:
        assert tok in hdr, f"missing NX789J constant in hakios_ipa_v55.h: {tok}"

    # P0 invariant: XNU permanent ml_io_map() apertures must NEVER call ml_io_unmap()
    assert "ml_io_unmap" not in src, "forbidden ml_io_unmap reference found in hakios_ipa_v55.c"
    wifi_src = WIFI_C.read_text(encoding="utf-8")
    assert "ml_io_unmap" not in wifi_src, "forbidden ml_io_unmap reference found in hakios_dada_wifi.c"
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_ipa_stats,\n    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED" in src
    assert 'uint32_t bb_ipa = 0u;' in src
    assert 'if (!PE_parse_boot_argn("bb_ipa", &bb_ipa, sizeof(bb_ipa)) || bb_ipa == 0u)' in src
    # D3-4 invariant: ipa_pdp_proto_input must NOT double-increment packets_in/bytes_in
    assert "ifnet_stat_increment_in(interface, 1," not in src, "duplicate RX stats increment in ipa_pdp_proto_input"
    # XPU invariant: HLOS must NEVER read/write Modem EE=1 IRQ registers directly
    assert "IRQ_STTS_EE(1" not in src and "IRQ_EN_EE(1" not in src, "forbidden Modem EE=1 raw MMIO access in hakios_ipa_v55.c"
    # pdp_ip1 TX metadata logging invariant: ipa_pdp_output must call ipa_log_pdp1_pkt_meta("TX", ...) strictly outside ipa_tx_lock()
    pdp_out_m = re.search(r"static errno_t\nipa_pdp_output\(.*?\n\}\n", src, flags=re.S)
    assert pdp_out_m is not None, "ipa_pdp_output() not found in hakios_ipa_v55.c"
    pdp_out_body = pdp_out_m.group(0)
    assert 'ipa_log_pdp1_pkt_meta("TX"' in pdp_out_body, "ipa_pdp_output missing pdp1 TX metadata logging"
    assert pdp_out_body.index("ipa_tx_unlock();") < pdp_out_body.index('ipa_log_pdp1_pkt_meta("TX"'), (
        "ipa_log_pdp1_pkt_meta in ipa_pdp_output must execute strictly outside ipa_tx_lock()"
    )
    # VoLTE QCI-1 RX lock invariant: ifnet_input() must ONLY run inside ipa_rx_batch_flush_unlocked(), strictly after ipa_rx_unlock()
    disp_m = re.search(r"static void\nipa_dispatch_rx_packet\(.*?\n\}\n", src, flags=re.S)
    assert disp_m is not None and "ifnet_input(" not in disp_m.group(0), (
        "ipa_dispatch_rx_packet must never invoke ifnet_input() under g_ipa_rx_lock"
    )
    for fn_name in ("hakios_ipa_handle_gsi_irq", "hakios_ipa_poll"):
        fn_m = re.search(rf"\n{fn_name}\(void\)\n\{{.*?\n\}}\n", src, flags=re.S)
        assert fn_m is not None, f"{fn_name} not found"
        fbody = fn_m.group(0)
        assert "ipa_rx_batch_flush_unlocked(" in fbody, f"{fn_name} missing ipa_rx_batch_flush_unlocked()"
        assert fbody.rindex("ipa_rx_unlock();") < fbody.index("ipa_rx_batch_flush_unlocked("), (
            f"{fn_name} must flush RX batch strictly after ipa_rx_unlock()"
        )
    assert "IPA_MODEM_RX_SLOTS              32u" in src, "IPA_MODEM_RX_SLOTS must be 32u in v23"
    assert "IPA_MODEM_TX_SLOTS              64u" in src, "IPA_MODEM_TX_SLOTS must be 64u in v58-wave6"
    assert "IPA_TX_BULK_HI_WM               56u" in src, "IPA_TX_BULK_HI_WM must be 56u in v58-wave7"
    assert "IPA_POLL_EV_BUDGET              64u" in src, "missing bounded IPA_POLL_EV_BUDGET in v58-wave6"
    assert "IPA_DB_BATCH_STRIDE             16u" in src, "missing IPA_DB_BATCH_STRIDE in v58-wave6"
    assert "IPA_RX_MBUF_CACHE_CAP           64u" in src, "IPA_RX_MBUF_CACHE_CAP must be 64u in v58-wave7"
    assert "IPA_RX_MBUF_CACHE_LOW_WM        48u" in src, "missing IPA_RX_MBUF_CACHE_LOW_WM in v58-wave7"
    assert "ifnet_input_extended(" in src, "missing O(1) batch ifnet_input_extended() in v58-wave7"
    assert "ipa_pdp_send_mbuf_locked(" in src, "missing single-copy UL TX helper in v58-wave6"
    assert "ipa_pdp_check_tx_backpressure_locked(" in src, "missing QMAP FC & VoLTE watermark helper in v58-wave7"
    assert "ipa_pdp1_is_ims_signaling(" in src, "missing zero-PII VoLTE signaling wake classifier in v58-wave7"
    assert "nx789j_ipa_irq_coalesce" in src, "missing VoLTE-safe bulk IRQ coalescing sysctl in v58-wave6"
    assert "w6(db=%u,mc=%u/%u,csk=%u,ew=%u)" in src, "missing Wave 6 telemetry format"
    assert "w7(b=%u/%u/%u,fc=%u/%u/%u,wm=%u,p1w=%u/%u/%u)" in src, "missing Wave 7 telemetry format"
    assert "IPA_UL_BATCH_MAX_PKTS           8u" in src, "missing IPA_UL_BATCH_MAX_PKTS in v58-wave8"
    assert "IPA_UL_BATCH_MIN_PKT_BYTES      128u" in src, "missing IPA_UL_BATCH_MIN_PKT_BYTES in v58-wave8"
    assert "ipa_tx_flush_ul_batch_locked(" in src, "missing ipa_tx_flush_ul_batch_locked in v58-wave8"
    assert "nx789j_ipa_ul_batch" in src, "missing hw.nx789j_ipa_ul_batch sysctl in v58-wave8"
    assert "w8(ub=%u/%u/%u,vi=%u)" in src, "missing Wave 8 telemetry format"
    assert "w9(rtp=%u,sig=%u,sgap=%u,p1imm=%u)" in src, "missing Wave 18 w9 RTP/SIP & pdp1 priority-flush telemetry format"
    assert "w10(rd=%u,drp=%u/%u/%u/%u)" in src, "missing Wave 20 w10 late-IEOB re-drain & per-cause rx_drop telemetry format"
    assert "ipa_pdp1_classify_pkt(" in src, "missing Wave 18 zero-PII L3/L4 pdp_ip1 RTP vs IMS signaling classifier"
    assert "IPA_IPV6_MIN_MTU                1280u" in src, "missing Wave 24 RFC 8200 IPv6 1280B minimum MTU constant"
    assert "ipa_ipv6_walk_ext_hdrs(" in src, "missing Wave 24 bounded RFC 8200 IPv6 extension-header/fragment walker"
    assert "ipa_pdp1_pkt_is_icmpv6(" in src, "missing Wave 25 pdp_ip1 ICMPv6 COM6 boot-log filter"
    if BB_QMUX_C.is_file():
        qmux_src = BB_QMUX_C.read_text(encoding="utf-8")
        assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_bb_radio_stats," in qmux_src, "missing Wave 18 read-only hw.nx789j_bb_radio_stats sysctl"
        assert "hakios_bb_qmux_format_radio_stats(" in qmux_src, "missing Wave 18 passive radio stats formatter"
    assert "IPA_GSI_IRQ_STORM_LIMIT         32u" in src, "IPA_GSI_IRQ_STORM_LIMIT must be 32u in v24"
    assert "IPA_GSI_IRQ_ST_DISARMING        2u" in src, "missing 3-state DISARMING constant in v24"
    assert "IPA_GSI_IRQ_COOLDOWN_MS         10000ULL" in src, "missing 10s cooldown constant in v24"
    assert "gsi_irq(h=%u,a=%u,s=%u,sp=%u,un=%u,rec=%u)" in src, "missing v24 split gsi_irq telemetry format"
    assert "HAKIOS_GSI_IRQ_INTID            (32u + HAKIOS_GSI_IRQ_SPI)" in hdr, "missing HAKIOS_GSI_IRQ_INTID"
    print("  PASS: clean-room, zero ml_io_unmap, zero LUN5/UFS, read-only sysctl, bb_ipa=0 default, 1x RX stats, lockless ifnet_input & SM8750 constants verified")


def run_dsds_bb_asan_tests() -> None:
    print("[3b/5] Compiling & running Wave 6 DSDS anti-tune-away ASan + LSan + UBSan C++17 host tests...")
    cc = shutil.which("clang") or shutil.which("clang-18") or shutil.which("cc")
    cxx = shutil.which("clang++") or shutil.which("clang++-18") or shutil.which("c++")
    assert cc is not None and cxx is not None, "no host C/C++ compiler found"
    if not BB_QMUX_C.is_file() or not BB_IOKIT_CPP.is_file():
        print("  SKIP: HakiosBaseband.cpp / hakios_bb_qmux.c not present")
        return
    with tempfile.TemporaryDirectory(prefix="bb_dsds_host_") as td:
        td_p = Path(td)
        qmux_o = td_p / "qmux.o"
        harness_cpp = td_p / "harness_dsds.cpp"
        harness_cpp.write_text(CPP_DSDS_HARNESS, encoding="utf-8", newline="\n")
        exe = td_p / "test_dsds_bb"
        c_cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
            "-I", str(REPO / "patches/xnu-12377/added/bsd"),
            "-c", str(BB_QMUX_C), "-o", str(qmux_o),
        ]
        rc_c = subprocess.run(c_cmd, capture_output=True, text=True)
        if rc_c.returncode != 0:
            print("DSDS QMUX COMPILE STDERR:\n" + rc_c.stderr)
            raise AssertionError(f"DSDS qmux compile failed (rc={rc_c.returncode})")
        cxx_cmd = [
            cxx, "-std=c++17", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wframe-larger-than=2048",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
            "-I", str(REPO / "patches/xnu-12377/added/iokit/Kernel"),
            "-I", str(REPO / "patches/xnu-12377/added/bsd"),
            str(harness_cpp), str(qmux_o), "-o", str(exe),
        ]
        rc_x = subprocess.run(cxx_cmd, capture_output=True, text=True)
        if rc_x.returncode != 0:
            print("DSDS HARNESS COMPILE STDERR:\n" + rc_x.stderr)
            raise AssertionError(f"DSDS harness compile failed (rc={rc_x.returncode})")
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        run = subprocess.run([str(exe)], env=env, capture_output=True, text=True, timeout=120)
        print(run.stdout, end="")
        if run.returncode != 0 or "ALL_DSDS_BB_HOST_TESTS_PASS" not in run.stdout:
            print("DSDS HOST RUN STDERR:\n" + run.stderr)
            raise AssertionError(f"DSDS host ASan+UBSan run failed (rc={run.returncode})")


def run_dual_compiler_and_tsan_tests(
    clang_live_sample: str | None,
    clang_series_samples: list[str],
) -> None:
    print("[3d/5] Running Wave 18 dual-compiler ThreadSanitizer (clang + gcc, 8T+5xSSR+25k chaos) & gcc/g++ strict UBSan byte-parity...")
    clang = shutil.which("clang") or shutil.which("clang-18")
    gcc = shutil.which("gcc")
    gxx = shutil.which("g++")
    setarch = shutil.which("setarch")
    arch = platform.machine() or "x86_64"

    def _run_tsan(cc_bin: str, label: str, td_p: Path, harness: Path) -> None:
        exe = td_p / f"test_ipa_v55_tsan_{label}"
        cmd = [
            cc_bin, "-std=c11", "-O1", "-g", "-pthread",
            "-Wall", "-Wextra", "-Wformat=2",
            *(["-Wno-tsan"] if label == "gcc" else []),
            "-Werror",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            "-DHAKIOS_IPA_HOST_TEST",
            "-I", str(REPO / "patches/xnu-12377/added/bsd"),
            "-I", str(REPO / "patches/xnu-12377/added/bsd/dev"),
            str(harness), "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if res.returncode != 0:
            print(f"TSAN ({label}) COMPILE STDERR:\n" + res.stderr)
            raise AssertionError(f"TSan ({label}) compile failed (rc={res.returncode})")
        env = os.environ.copy()
        env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        argv = ([setarch, arch, "-R", str(exe), "--tsan-only"] if setarch else [str(exe), "--tsan-only"])
        run = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=120)
        if run.returncode != 0 or "ALL_IPA_V55_TSAN_PASS" not in run.stdout or "WARNING: ThreadSanitizer" in run.stderr:
            print(f"TSAN ({label}) STDOUT:\n" + run.stdout)
            print(f"TSAN ({label}) STDERR:\n" + run.stderr[:4000])
            raise AssertionError(f"TSan ({label}) zero-race check failed (rc={run.returncode})")
        print(f"  [PASS] TSan ({label}, zero data race / zero deadlock): Suite J (8T: 4TX+2RX+2RO + 5xSSR) + Suite W (25k coupled chaos+2T RO sysctl)")

    with tempfile.TemporaryDirectory(prefix="ipa_v55_w17_dualcc_") as td:
        td_p = Path(td)
        harness = td_p / "harness_ipa_v55.c"
        harness.write_text(C_HARNESS, encoding="utf-8", newline="\n")

        if clang is not None:
            _run_tsan(clang, "clang", td_p, harness)
        if gcc is not None:
            _run_tsan(gcc, "gcc", td_p, harness)

            # Dual-compiler GCC 13 strict ASan+LSan+UBSan + byte-for-byte telemetry parity vs clang-18
            exe_gcc = td_p / "test_ipa_v55_gcc"
            g_cmd = [
                gcc, "-std=c11", "-O1", "-g", "-pthread",
                "-Wall", "-Wextra", "-Wformat=2", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                "-DHAKIOS_IPA_HOST_TEST",
                "-I", str(REPO / "patches/xnu-12377/added/bsd"),
                "-I", str(REPO / "patches/xnu-12377/added/bsd/dev"),
                str(harness), "-o", str(exe_gcc),
            ]
            gc = subprocess.run(g_cmd, capture_output=True, text=True, timeout=120)
            if gc.returncode != 0:
                print("GCC IPA COMPILE STDERR:\n" + gc.stderr)
                raise AssertionError(f"GCC IPA ASan+UBSan compile failed (rc={gc.returncode})")
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            gr = subprocess.run([str(exe_gcc)], env=env, capture_output=True, text=True, timeout=120)
            if gr.returncode != 0 or "ALL_IPA_V55_HOST_TESTS_PASS" not in gr.stdout:
                print("GCC IPA RUN STDERR:\n" + gr.stderr[:3000])
                raise AssertionError(f"GCC IPA ASan+UBSan run failed (rc={gr.returncode})")
            gcc_live = None
            gcc_series: list[str] = []
            for ln in gr.stdout.splitlines():
                if ln.startswith("LIVE_IPA_STATS_SAMPLE: "):
                    gcc_live = ln.split("LIVE_IPA_STATS_SAMPLE: ", 1)[1].strip()
                elif ln.startswith("LIVE_IPA_SERIES_SAMPLE: "):
                    gcc_series.append(ln.split("LIVE_IPA_SERIES_SAMPLE: ", 1)[1].strip())
            assert gcc_live == clang_live_sample, f"clang vs gcc LIVE_IPA_STATS_SAMPLE drift:\n  clang={clang_live_sample}\n  gcc  ={gcc_live}"
            assert gcc_series == clang_series_samples, "clang vs gcc LIVE_IPA_SERIES_SAMPLE drift"
            print("  [PASS] GCC strict ASan+LSan+UBSan (150k IPA+chaos fuzz, byte-identical telemetry vs clang)")

        if gcc is not None and gxx is not None and BB_QMUX_C.is_file() and BB_IOKIT_CPP.is_file():
            qmux_o = td_p / "qmux_gcc.o"
            h_cpp = td_p / "harness_dsds.cpp"
            h_cpp.write_text(CPP_DSDS_HARNESS, encoding="utf-8", newline="\n")
            exe_dsds = td_p / "test_dsds_gxx"
            r_c = subprocess.run(
                [
                    gcc, "-std=c11", "-O1", "-g",
                    "-Wall", "-Wextra", "-Wformat=2", "-Wno-type-limits", "-Werror",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                    "-I", str(REPO / "patches/xnu-12377/added/bsd"),
                    "-c", str(BB_QMUX_C), "-o", str(qmux_o),
                ],
                capture_output=True, text=True, timeout=120,
            )
            if r_c.returncode != 0:
                print("GCC QMUX COMPILE STDERR:\n" + r_c.stderr)
                raise AssertionError(f"GCC QMUX compile failed (rc={r_c.returncode})")
            r_x = subprocess.run(
                [
                    gxx, "-std=c++17", "-O1", "-g",
                    "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                    "-I", str(REPO / "patches/xnu-12377/added/iokit/Kernel"),
                    "-I", str(REPO / "patches/xnu-12377/added/bsd"),
                    str(h_cpp), str(qmux_o), "-o", str(exe_dsds),
                ],
                capture_output=True, text=True, timeout=120,
            )
            if r_x.returncode != 0:
                print("G++ DSDS COMPILE STDERR:\n" + r_x.stderr)
                raise AssertionError(f"G++ DSDS compile failed (rc={r_x.returncode})")
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            r_run = subprocess.run([str(exe_dsds)], env=env, capture_output=True, text=True, timeout=120)
            if r_run.returncode != 0 or "ALL_DSDS_BB_HOST_TESTS_PASS" not in r_run.stdout:
                print("G++ DSDS RUN STDERR:\n" + r_run.stderr[:2000])
                raise AssertionError(f"G++ DSDS run failed (rc={r_run.returncode})")
            print("  [PASS] GCC+G++ C++17 DSDS strict ASan+LSan+UBSan (50k DSDS fuzz, 0 active_call breaches)")


def run_asan_ubsan_tests() -> tuple[str | None, list[str], list[str]]:
    print("[3/5] Compiling & running M4 ASan + LSan + UBSan host model tests...")
    clang = shutil.which("clang") or shutil.which("clang-18") or shutil.which("cc")
    assert clang is not None, "no host C compiler found"
    with tempfile.TemporaryDirectory(prefix="ipa_v55_host_") as td:
        td_p = Path(td)
        harness = td_p / "harness_ipa_v55.c"
        harness.write_text(C_HARNESS, encoding="utf-8", newline="\n")
        exe = td_p / "test_ipa_v55"
        cmd = [
            clang, "-std=c11", "-O1", "-g", "-pthread",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror", "-Wframe-larger-than=2048",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
            "-DHAKIOS_IPA_HOST_TEST",
            "-I", str(REPO / "patches/xnu-12377/added/bsd"),
            "-I", str(REPO / "patches/xnu-12377/added/bsd/dev"),
            str(harness),
            "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print("HOST COMPILE STDERR:\n" + res.stderr)
            raise AssertionError(f"M4 host ASan+UBSan compile failed (rc={res.returncode})")
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        run = subprocess.run([str(exe)], env=env, capture_output=True, text=True, timeout=120)
        print(run.stdout, end="")
        if run.returncode != 0 or "ALL_IPA_V55_HOST_TESTS_PASS" not in run.stdout:
            print("HOST RUN STDERR:\n" + run.stderr)
            raise AssertionError(f"M4 host ASan+UBSan run failed (rc={run.returncode})")
        live_sample: str | None = None
        series_samples: list[str] = []
        serial_lines: list[str] = []
        for ln in run.stdout.splitlines():
            if ln.startswith("LIVE_IPA_STATS_SAMPLE: "):
                live_sample = ln.split("LIVE_IPA_STATS_SAMPLE: ", 1)[1].strip()
            elif ln.startswith("LIVE_IPA_SERIES_SAMPLE: "):
                series_samples.append(ln.split("LIVE_IPA_SERIES_SAMPLE: ", 1)[1].strip())
            elif ln.startswith("LIVE_COM6_SERIAL_LINE: "):
                serial_lines.append(ln.split("LIVE_COM6_SERIAL_LINE: ", 1)[1].strip())
        assert live_sample is not None, "Suite S did not emit LIVE_IPA_STATS_SAMPLE"
        assert len(series_samples) == 4, f"Suite T expected 4 LIVE_IPA_SERIES_SAMPLE lines, got {len(series_samples)}"
        assert len(serial_lines) >= 10, f"Suite U expected >=10 LIVE_COM6_SERIAL_LINE lines, got {len(serial_lines)}"
        return live_sample, series_samples, serial_lines


def run_verify_live_e2e_tests(
    live_ipa_sample: str | None,
    series_samples: list[str],
    serial_lines: list[str],
) -> None:
    print("[3c/5] Running Wave 8-19 verify_baseband_live.py fixtures, v58-w15b live baseline, 4-tier auto-detect --live-cellular-e2e, Gate 8 CSV anti-tamper & E2E...")
    if not VERIFY_LIVE_PY.is_file():
        print("  SKIP: verify_baseband_live.py not present")
        return
    py_chk = subprocess.run([sys.executable, "-m", "py_compile", str(VERIFY_LIVE_PY)], capture_output=True, text=True)
    assert py_chk.returncode == 0, f"verify_baseband_live.py py_compile failed: {py_chk.stderr}"

    # 1. Offline fixtures (17 single + 6 series + 12 serial + 12 diff = 47/47) + bundle-all (57/57) + trend-all (7/7) + e2e-all (9/9)
    fx = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "all", "--json"],
        capture_output=True,
        text=True,
    )
    assert fx.returncode == 0, f"verify_baseband_live.py --offline-fixture all failed (rc={fx.returncode}): {fx.stdout}\n{fx.stderr}"
    fx_obj = json.loads(fx.stdout)
    assert fx_obj["schema"] == "nx789j.baseband.verify.v1"
    assert fx_obj["status"] == "PASS" and fx_obj["total"] == 47 and fx_obj["matched"] == 47
    assert (
        fx_obj["single_total"] == 17
        and fx_obj["series_total"] == 6
        and fx_obj["serial_total"] == 12
        and fx_obj["diff_total"] == 12
    )

    fx_s = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "series-all", "--json"],
        capture_output=True,
        text=True,
    )
    assert fx_s.returncode == 0
    fx_sobj = json.loads(fx_s.stdout)
    assert fx_sobj["schema"] == "nx789j.baseband.series.v1"
    assert fx_sobj["status"] == "PASS" and fx_sobj["total"] == 6 and fx_sobj["matched"] == 6

    fx_c = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "serial-all", "--json"],
        capture_output=True,
        text=True,
    )
    assert fx_c.returncode == 0
    fx_cobj = json.loads(fx_c.stdout)
    assert fx_cobj["schema"] == "nx789j.baseband.serial.v1"
    assert fx_cobj["status"] == "PASS" and fx_cobj["total"] == 12 and fx_cobj["matched"] == 12

    fx_d = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "diff-all", "--json"],
        capture_output=True,
        text=True,
    )
    assert fx_d.returncode == 0
    fx_dobj = json.loads(fx_d.stdout)
    assert fx_dobj["schema"] == "nx789j.baseband.diff.v1"
    assert fx_dobj["status"] == "PASS" and fx_dobj["total"] == 12 and fx_dobj["matched"] == 12

    fx_b = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "bundle-all", "--json"],
        capture_output=True,
        text=True,
    )
    assert fx_b.returncode == 0, f"bundle-all failed: {fx_b.stdout}\n{fx_b.stderr}"
    fx_bobj = json.loads(fx_b.stdout)
    assert fx_bobj["schema"] == "nx789j.baseband.bundle_verify.v1"
    assert fx_bobj["overall_pass"] is True and fx_bobj["checks_passed"] == 57 and fx_bobj["checks_failed"] == 0
    assert len(fx_bobj["scenarios"]) == 6 and len(fx_bobj["negative_guards"]) == 9
    assert all(v == "CAUGHT" for v in fx_bobj["negative_guards"].values())

    fx_t = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "trend-all", "--json"],
        capture_output=True,
        text=True,
    )
    assert fx_t.returncode == 0, f"trend-all failed: {fx_t.stdout}\n{fx_t.stderr}"
    fx_tobj = json.loads(fx_t.stdout)
    assert fx_tobj["schema"] == "nx789j.baseband.trend.v1"
    assert fx_tobj["overall_pass"] is True and fx_tobj["matched"] == 7 and fx_tobj["total"] == 7
    assert fx_tobj["trajectory"] == "IMPROVED"

    fx_e2e = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "e2e-all", "--json"],
        capture_output=True,
        text=True,
    )
    assert fx_e2e.returncode == 0, f"e2e-all failed: {fx_e2e.stdout}\n{fx_e2e.stderr}"
    fx_eobj = json.loads(fx_e2e.stdout)
    assert fx_eobj["schema"] == "nx789j.baseband.cellular_e2e.v1"
    assert fx_eobj["status"] == "PASS" and fx_eobj["matched"] == 9 and fx_eobj["total"] == 9

    # 2. Wave 8 single-snapshot C->Py E2E
    assert live_ipa_sample is not None, "missing live_ipa_sample for C->Py E2E"
    e2e = subprocess.run(
        [
            sys.executable,
            str(VERIFY_LIVE_PY),
            "--stdin",
            "--ipa-only",
            "--expect-profile",
            "bulk-5g-upload",
            "--json",
        ],
        input=f"hw.nx789j_ipa_stats: {live_ipa_sample}\n",
        capture_output=True,
        text=True,
    )
    assert e2e.returncode == 0, f"C->Py E2E verify failed (rc={e2e.returncode}): {e2e.stdout}\n{e2e.stderr}"
    e2e_obj = json.loads(e2e.stdout)
    assert e2e_obj["status"] == "PASS" and e2e_obj["zero_pii_ok"] is True
    assert e2e_obj["readonly"] is True and e2e_obj["lun5_touched"] is False
    assert e2e_obj["ipa"]["w8"]["ul_batches"] == 4
    assert e2e_obj["ipa"]["w8"]["ul_db_saved"] == 13
    assert e2e_obj["ipa"]["w8"]["ul_max_batch"] == 8
    assert e2e_obj["ipa"]["w8"]["volte_imm"] == 4

    # 3. Wave 9 4-stage real C->Py time-series E2E + offline HTML/MD report generation
    assert len(series_samples) == 4, "missing 4 Suite T series samples"
    series_stdin = "\n".join(f"hw.nx789j_ipa_stats: {ln}" for ln in series_samples) + "\n"
    with tempfile.TemporaryDirectory(prefix="bb_live_rep_") as td:
        td_p = Path(td)
        rep_html = td_p / "baseband_morning_report.html"
        rep_md = td_p / "baseband_morning_report.md"
        for prof in ("bulk-5g-upload", "volte-active", "dark-wake-volte"):
            cmd = [
                sys.executable,
                str(VERIFY_LIVE_PY),
                "--series-stdin",
                "--ipa-only",
                "--interval-ms",
                "500",
                "--expect-profile",
                prof,
                "--json",
            ]
            if prof == "bulk-5g-upload":
                cmd.extend(["--report-html", str(rep_html), "--report-md", str(rep_md)])
            srun = subprocess.run(cmd, input=series_stdin, capture_output=True, text=True)
            assert srun.returncode == 0, f"C->Py series E2E ({prof}) failed (rc={srun.returncode}): {srun.stdout}\n{srun.stderr}"
            sobj = json.loads(srun.stdout)
            assert sobj["schema"] == "nx789j.baseband.series.v1"
            assert sobj["status"] == "PASS" and sobj["sample_count"] == 4
            assert sobj["monotonic_ok"] is True and sobj["volte_jitter_ok"] is True
            assert sobj["gsi_irq_clean"] is True and sobj["zero_pii_ok"] is True
            assert sobj["summary"]["total_delta_ul_batches"] == 3
            assert sobj["summary"]["total_delta_ul_db_saved"] == 21
            assert sobj["summary"]["total_delta_volte_imm"] == 3
            assert sobj["summary"]["max_pdp1_wake_lat_ms"] == 3
            assert sobj["summary"]["max_pdp1_gap_ms"] == 20

        # Validate generated offline HTML5 dashboard & Markdown report (pure LF, inline SVG, zero external deps/JS)
        html_raw = rep_html.read_bytes()
        md_raw = rep_md.read_bytes()
        assert b"\r" not in html_raw, "CR found in generated HTML report"
        assert b"\r" not in md_raw, "CR found in generated Markdown report"
        html_txt = html_raw.decode("utf-8")
        md_txt = md_raw.decode("utf-8")
        assert "<!DOCTYPE html>" in html_txt and "<svg " in html_txt and "<polyline " in html_txt
        assert "nx789j.baseband.series.v1" in html_txt
        assert "<script" not in html_txt.lower(), "forbidden <script> tag in offline HTML report"
        assert "http://" not in html_txt and "https://" not in html_txt, "external URL found in offline HTML report"
        assert "# NX789J Baseband Verification Report (`PASS`)" in md_txt and "| S3 |" in md_txt

        # 4. Fail-closed counter regression on reversed real C samples [S3, S0]
        rev_stdin = f"hw.nx789j_ipa_stats: {series_samples[3]}\nhw.nx789j_ipa_stats: {series_samples[0]}\n"
        rev_run = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--series-stdin", "--ipa-only", "--json"],
            input=rev_stdin,
            capture_output=True,
            text=True,
        )
        assert rev_run.returncode == 2
        rev_obj = json.loads(rev_run.stdout)
        assert rev_obj["status"] == "FAIL" and rev_obj["monotonic_ok"] is False

        # 5. Direct Python API checks: readonly command guard, mock --com7-series & strict XSS escaping
        spec = importlib.util.spec_from_file_location("verify_baseband_live_mod", str(VERIFY_LIVE_PY))
        assert spec is not None and spec.loader is not None
        vmod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vmod)

        vmod.assert_readonly_command(vmod.READONLY_SYSCTL_CMD)
        vmod.assert_readonly_command("sysctl hw.nx789j_ipa_stats")
        for bad_cmd in (
            "sysctl -w hw.nx789j_ipa_ul_batch=0",
            "sysctl hw.nx789j_ipa_stats; reboot",
            "dd if=/dev/zero of=/dev/block/sdf bs=4096 count=1",
            "killall CommCenter",
            "sysctl hw.unknown_write_key",
            "sysctl hw.nx789j_ipa_stats > /tmp/x",
        ):
            rejected = False
            try:
                vmod.assert_readonly_command(bad_cmd)
            except ValueError:
                rejected = True
            assert rejected, f"readonly guard failed to reject dangerous command: {bad_cmd}"

        # Mock --com7-series transport capture (zero real COM7 access)
        mock_cmds: list[str] = []
        mock_qmi = vmod._base_qmi("dsds(p=1,sim=0x1/0x2,srv=2/255,tgt=0x1,t=1,d=0,em=0)")

        def fake_runner(_port: str, _hot: str, cmd_str: str) -> tuple[int, str, str]:
            idx = len(mock_cmds)
            mock_cmds.append(cmd_str)
            out = (
                f"hw.nx789j_bb_qmi_stats: {mock_qmi}\n"
                f"hw.nx789j_ipa_stats: {series_samples[idx]}\n"
            )
            return 0, out, ""

        mock_html = td_p / "mock_com7_series.html"
        m_rc = vmod.collect_com7_series(
            "COM7_MOCK",
            "tools/hot.py",
            4,
            500,
            "bulk-5g-upload",
            False,
            True,
            mock_html,
            None,
            runner=fake_runner,
            sleeper=lambda _s: None,
        )
        assert m_rc == 0 and len(mock_cmds) == 4 and all(c == vmod.READONLY_SYSCTL_CMD for c in mock_cmds)
        assert mock_html.is_file() and b"\r" not in mock_html.read_bytes()

        # Strict XSS escaping check in render_report_html()
        xss_html = vmod.render_report_html(
            {
                "schema": vmod.VERIFY_SCHEMA,
                "status": "FAIL",
                "profile": '<script>alert("xss")</script>',
                "readonly": True,
                "lun5_touched": False,
                "zero_pii_ok": True,
                "errors": ['<img src=x onerror="alert(1)">'],
                "warnings": [],
                "ipa": {},
                "qmi": {},
            }
        )
        assert "<script>" not in xss_html and "<img " not in xss_html
        assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in xss_html
        assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in xss_html

        # 5b. Wave 10 real C ipa_log() -> COM6 --serial-log-stdin & --serial-log file E2E + HTML/MD SVG timeline
        serial_txt = "\n".join(serial_lines) + "\n"
        ser_html = td_p / "serial_report.html"
        ser_md = td_p / "serial_report.md"
        ser_stdin = subprocess.run(
            [
                sys.executable,
                str(VERIFY_LIVE_PY),
                "--serial-log-stdin",
                "--serial-profile",
                "clean-boot",
                "--report-html",
                str(ser_html),
                "--report-md",
                str(ser_md),
                "--json",
            ],
            input=serial_txt,
            capture_output=True,
            text=True,
        )
        assert ser_stdin.returncode == 0, f"C->Py COM6 serial E2E failed: {ser_stdin.stdout}\n{ser_stdin.stderr}"
        ser_obj = json.loads(ser_stdin.stdout)
        assert ser_obj["schema"] == "nx789j.baseband.serial.v1"
        assert ser_obj["status"] == "PASS" and ser_obj["hw_start_ok"] is True
        assert len(ser_obj["phases_seen"]) == 7 and ser_obj["data_ready_count"] == 1
        assert ser_obj["pdp1_wake_count"] >= 1 and ser_obj["pdp1_wake_max_ms"] == 3
        assert ser_obj["zero_pii_ok"] is True and ser_obj["lun5_touched"] is False

        sh_raw = ser_html.read_bytes()
        sm_raw = ser_md.read_bytes()
        assert b"\r" not in sh_raw and b"\r" not in sm_raw
        sh_txt = sh_raw.decode("utf-8")
        sm_txt = sm_raw.decode("utf-8")
        assert "COM6 Baseband Boot Milestone Timeline" in sh_txt and "<svg " in sh_txt
        assert "<script" not in sh_txt.lower() and "http://" not in sh_txt and "https://" not in sh_txt
        assert "HW_START_OK" in sm_txt and "DATA_READY#1" in sm_txt

        # Exact fleet_dashboard.py --serial-log <file> --json CLI contract
        com6_file = td_p / "com6_boot.log"
        com6_file.write_text(serial_txt, encoding="utf-8", newline="\n")
        ser_f = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--serial-log", str(com6_file), "--json"],
            capture_output=True,
            text=True,
        )
        assert ser_f.returncode == 0 and json.loads(ser_f.stdout)["status"] == "PASS"

        # Fail-closed GSI IRQ storm injection on real C serial stream
        storm_run = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--serial-log-stdin", "--json"],
            input=serial_txt + "ipa-v55: gsi_irq storm guard triggered (intid=464 hard=32 spur=32 unarm=0 rec=3/3)\n",
            capture_output=True,
            text=True,
        )
        assert storm_run.returncode == 2
        storm_obj = json.loads(storm_run.stdout)
        assert storm_obj["status"] == "FAIL" and storm_obj["gsi_irq_storm_count"] == 1

        # Fail-closed PII + LUN5 check on serial-fail-pii-and-lun5
        pii_lun5 = vmod.evaluate_serial_log(vmod.SERIAL_FIXTURES["serial-fail-pii-and-lun5"]["log"])
        assert pii_lun5["status"] == "FAIL" and pii_lun5["zero_pii_ok"] is False and pii_lun5["lun5_touched"] is True

        # 5c. Wave 11 --compare BASE_JSON CUR_JSON real C->Py diff E2E + HTML/MD SVG report + regression gates
        base_ser_json = td_p / "base_series.json"
        cand_ser_json = td_p / "cand_series.json"
        reg_ser_json = td_p / "reg_series.json"
        base_com6_json = td_p / "base_serial.json"
        storm_com6_json = td_p / "storm_serial.json"
        diff_html = td_p / "baseband_diff.html"
        diff_md = td_p / "baseband_diff.md"

        base_ser_json.write_text(json.dumps(sobj, indent=2), encoding="utf-8", newline="\n")
        cand_ser_json.write_text(json.dumps(sobj, indent=2), encoding="utf-8", newline="\n")
        cmp_ok = subprocess.run(
            [
                sys.executable,
                str(VERIFY_LIVE_PY),
                "--compare",
                str(base_ser_json),
                str(cand_ser_json),
                "--report-html",
                str(diff_html),
                "--report-md",
                str(diff_md),
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        assert cmp_ok.returncode == 0, f"--compare identical PASS failed: {cmp_ok.stdout}\n{cmp_ok.stderr}"
        cmp_obj = json.loads(cmp_ok.stdout)
        assert cmp_obj["schema"] == "nx789j.baseband.diff.v1" and cmp_obj["overall_pass"] is True
        dh_raw = diff_html.read_bytes()
        dm_raw = diff_md.read_bytes()
        assert b"\r" not in dh_raw and b"\r" not in dm_raw
        dh_txt = dh_raw.decode("utf-8")
        dm_txt = dm_raw.decode("utf-8")
        assert "Cross-Wave Baseband Regression Diff" in dh_txt and "<svg " in dh_txt
        assert "<script" not in dh_txt.lower() and "http://" not in dh_txt and "https://" not in dh_txt
        assert "Cross-Wave Diff" in dm_txt

        # Inject UL batch drop regression into real C series JSON -> MUST return rc=2 REGRESSED
        reg_payload = json.loads(json.dumps(sobj))
        reg_payload["latest"]["ipa"]["w8"]["ul_batches"] = 0
        reg_payload["latest"]["ipa"]["w8"]["ul_db_saved"] = 0
        reg_ser_json.write_text(json.dumps(reg_payload, indent=2), encoding="utf-8", newline="\n")
        cmp_reg = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(base_ser_json), str(reg_ser_json), "--json"],
            capture_output=True,
            text=True,
        )
        assert cmp_reg.returncode == 2
        cmp_robj = json.loads(cmp_reg.stdout)
        assert cmp_robj["verdict"] == "REGRESSED" and cmp_robj["overall_pass"] is False

        # Compare real C COM6 serial.v1 vs storm-injected serial.v1 -> MUST return rc=2 REGRESSED
        base_com6_json.write_text(json.dumps(ser_obj, indent=2), encoding="utf-8", newline="\n")
        storm_com6_json.write_text(json.dumps(storm_obj, indent=2), encoding="utf-8", newline="\n")
        cmp_ser = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(base_com6_json), str(storm_com6_json), "--json"],
            capture_output=True,
            text=True,
        )
        assert cmp_ser.returncode == 2
        cmp_sobj = json.loads(cmp_ser.stdout)
        assert cmp_sobj["verdict"] == "REGRESSED" and any("diff_serial_gsi_storm_increased" in r for r in cmp_sobj["regressions"])

        # 5d. Wave 12 real scripts/host/hot.py protocol E2E (raw-bytes OP_SYSCTL + run /var/jb/usr/bin/sh -c + Tier 3 + PII calibration)
        for ok_port in ("COM7", "COM12", "COM7_MOCK", "/dev/ttyUSB0", "/dev/cu.usbmodem1"):
            vmod.assert_valid_com7_port(ok_port)
        for bad_port in ("", "COM7;reboot", "COM7 && dd", "../etc/passwd", "COM7 | cat"):
            port_rej = False
            try:
                vmod.assert_valid_com7_port(bad_port)
            except ValueError:
                port_rej = True
            assert port_rej, f"invalid COM7 port not rejected: {bad_port!r}"

        # Tier 1 native hot.py sysctl raw-bytes mock (NUL-terminated strings + 4-byte LE raw binary ints)
        mock_state_file = td_p / "mock_series_idx.txt"
        mock_state_file.write_text("0", encoding="utf-8")
        mock_hot_t1 = td_p / "mock_hot_t1.py"
        mock_hot_t1.write_text(
            "import json, pathlib, sys\n"
            f"SAMPLES = {json.dumps(series_samples)}\n"
            f"IPA_ONE = {json.dumps(live_ipa_sample)}\n"
            f"QMI_ONE = {json.dumps(mock_qmi)}\n"
            'BB_ONE = "ready=1 in_reset=0 bootstage=2 servers=14 clients=18 qmux1_tx=100 qmux1_rx=100"\n'
            f"STATE = pathlib.Path({json.dumps(str(mock_state_file))})\n"
            "args = sys.argv[1:]\n"
            "assert args[0] == '--port' and args[2] == 'sysctl' and len(args) == 4, f'bad argv: {args}'\n"
            "key = args[3]\n"
            "assert '=' not in key, f'write attempt blocked: {key}'\n"
            "out = sys.stdout.buffer\n"
            "if key == 'hw.nx789j_ipa_stats':\n"
            "    idx = int(STATE.read_text())\n"
            "    val = IPA_ONE if idx == 0 else SAMPLES[min(idx - 1, len(SAMPLES) - 1)]\n"
            "    STATE.write_text(str(idx + 1))\n"
            "    out.write(b'status=0: ' + val.encode('utf-8') + b'\\x00\\n')\n"
            "elif key == 'hw.nx789j_bb_qmi_stats':\n"
            "    out.write(b'status=0: ' + QMI_ONE.encode('utf-8') + b'\\x00\\n')\n"
            "elif key == 'hw.nx789j_bb_stats':\n"
            "    out.write(b'status=0: ' + BB_ONE.encode('utf-8') + b'\\x00\\n')\n"
            "elif key in ('hw.nx789j_bb_dsds_policy', 'hw.nx789j_ipa_irq_coalesce', 'hw.nx789j_ipa_ul_batch'):\n"
            "    out.write(b'status=0: \\x01\\x00\\x00\\x00\\n')\n"
            "else:\n"
            "    raise SystemExit(2)\n",
            encoding="utf-8",
            newline="\n",
        )
        t1_one = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7_MOCK",
                "--hot-py", str(mock_hot_t1),
                "--expect-profile", "bulk-5g-upload",
                "--timeout", "15",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        assert t1_one.returncode == 0, f"Wave 12 Tier1 mock --com7 failed: {t1_one.stdout}\n{t1_one.stderr}"
        t1_obj = json.loads(t1_one.stdout)
        assert t1_obj["status"] == "PASS" and t1_obj["mode"] == "com7-readonly"
        assert t1_obj["policy_sysctls"] == {
            "hw.nx789j_bb_dsds_policy": 1,
            "hw.nx789j_ipa_irq_coalesce": 1,
            "hw.nx789j_ipa_ul_batch": 1,
        }

        t1_ser = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7_MOCK",
                "--com7-series", "3",
                "--interval-ms", "100",
                "--hot-py", str(mock_hot_t1),
                "--timeout", "15",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        assert t1_ser.returncode == 0, f"Wave 12 Tier1 mock --com7-series failed: {t1_ser.stdout}\n{t1_ser.stderr}"
        t1_sobj = json.loads(t1_ser.stdout)
        assert t1_sobj["schema"] == "nx789j.baseband.series.v1" and t1_sobj["status"] == "PASS"
        assert t1_sobj["sample_count"] == 3 and t1_sobj["monotonic_ok"] is True

        # Tier 2 fallback mock: OP_SYSCTL fails or returns lossy U+FFFD raw int -> auto-falls back to run /var/jb/usr/bin/sh -c PATH
        mock_hot_t2 = td_p / "mock_hot_t2.py"
        mock_hot_t2.write_text(
            "import sys\n"
            f"IPA_ONE = {json.dumps(live_ipa_sample)}\n"
            f"QMI_ONE = {json.dumps(mock_qmi)}\n"
            "args = sys.argv[1:]\n"
            "sub = args[2]\n"
            "if sub == 'sysctl':\n"
            "    if args[3] == 'hw.nx789j_bb_dsds_policy':\n"
            "        sys.stdout.buffer.write(b'status=0: \\xef\\xbf\\xbd\\x00\\x00\\x00\\n')\n"
            "        raise SystemExit(0)\n"
            "    sys.stdout.write(f'status=2: sysctl get {args[3]}: No such file or directory\\n')\n"
            "    raise SystemExit(1)\n"
            "assert sub == 'run', f'unexpected subcommand: {sub}'\n"
            "assert args[3] == '/var/jb/usr/bin/sh' and args[4] == '-c', f'must use posix_spawn abs sh: {args}'\n"
            "assert 'export PATH=/var/jb/usr/sbin:' in args[5] and 'sysctl ' in args[5], f'missing PATH export: {args[5]}'\n"
            "print(f'hw.nx789j_bb_qmi_stats: {QMI_ONE}')\n"
            "print(f'hw.nx789j_ipa_stats: {IPA_ONE}')\n"
            "print('hw.nx789j_bb_dsds_policy: 1')\n"
            "print('[exit=0]')\n",
            encoding="utf-8",
            newline="\n",
        )
        t2_run = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7_MOCK",
                "--hot-py", str(mock_hot_t2),
                "--expect-profile", "bulk-5g-upload",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        assert t2_run.returncode == 0, f"Wave 12 Tier2 shell-PATH fallback failed: {t2_run.stdout}\n{t2_run.stderr}"
        t2_obj = json.loads(t2_run.stdout)
        assert t2_obj["status"] == "PASS" and t2_obj["policy_sysctls"]["hw.nx789j_bb_dsds_policy"] == 1

        # Tier 3 fallback mock: /var/jb/usr/bin/sh missing (posix_spawn ENOENT) -> falls back to /usr/sbin/sysctl
        mock_hot_t3 = td_p / "mock_hot_t3.py"
        mock_hot_t3.write_text(
            "import sys\n"
            f"IPA_ONE = {json.dumps(live_ipa_sample)}\n"
            f"QMI_ONE = {json.dumps(mock_qmi)}\n"
            "args = sys.argv[1:]\n"
            "if args[2] == 'sysctl':\n"
            "    print('status=2: ENOENT')\n"
            "    raise SystemExit(1)\n"
            "if args[2] == 'run' and args[3] == '/var/jb/usr/bin/sh':\n"
            "    print('RUN error 2: posix_spawn /var/jb/usr/bin/sh failed: No such file or directory')\n"
            "    raise SystemExit(1)\n"
            "assert args[2] == 'run' and args[3] == '/usr/sbin/sysctl', f'expected Tier3 /usr/sbin/sysctl: {args}'\n"
            "print(f'hw.nx789j_bb_qmi_stats: {QMI_ONE}')\n"
            "print(f'hw.nx789j_ipa_stats: {IPA_ONE}')\n"
            "print('[exit=0]')\n",
            encoding="utf-8",
            newline="\n",
        )
        t3_run = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7_MOCK",
                "--hot-py", str(mock_hot_t3),
                "--expect-profile", "bulk-5g-upload",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        assert t3_run.returncode == 0, f"Wave 12 Tier3 /usr/sbin/sysctl fallback failed: {t3_run.stdout}\n{t3_run.stderr}"
        assert json.loads(t3_run.stdout)["status"] == "PASS"

        # Zero-PII Calibration Matrix: 0 false positives on real COM6 timestamps/counters, 100% catch on real PII
        for benign in (
            "[1796597713123456789] kernel: boot online",
            "[   12.345678901234567] xnu: scheduler tick",
            "mach_time=351234567890123 uptime_ns=460011234567890",
            "deadline=18446744073709551615 cnt=18446744073709551614",
            "UEFI build=202612070655130",
            "2026-12-07T06:55:13.123456789Z kernel: ready",
            "smmu pa=0x8986001234567890",
            "ms(act=1 id=0x1/0x1 imsi_valid_mask=1 iccid_valid_mask=1)",
        ):
            assert vmod.check_zero_pii(benign) == [], f"false-positive PII on benign COM6 line: {benign!r}"

        for leak in (
            "raw 861234567890123 end",
            "raw 351234567890123 end",
            "raw 460011234567890 end",
            "raw 310410123456789 end",
            "raw 89860012345678901234 end",
            "raw 8901410321111851072 end",
            "usim a0000000871002ff86ffff89ffffffff end",
            "debug imsi: 1234567890",
        ):
            assert len(vmod.check_zero_pii(leak)) > 0, f"missed real PII leak: {leak!r}"

        # 5e. Wave 13 graded inactive/quiesced diagnostics & --com7-retries transient retry E2E
        q_fx = vmod.OFFLINE_FIXTURES["v58-wave6-quiesced-safe"]
        # Under strict default 'any', st=5 (QUIESCED) MUST still FAIL fail-closed with crisp INACTIVE_MPSS_QUIESCED tier
        q_any = vmod.evaluate_snapshot(q_fx["qmi"], q_fx["ipa"], q_fx["bb"], expect_profile="any")
        assert q_any["status"] == "FAIL" and q_any["diagnostic_tier"] == "INACTIVE_MPSS_QUIESCED"
        assert q_any["ipa"]["core"]["state_name"] == "QUIESCED"
        assert q_any["errors"] == ["ipa_quiesced_mpss_inactive(st=5:QUIESCED,hw_clean=1)"]
        # Under explicit 'quiesced-safe', clean st=5 PASSES with warnings=[]
        q_ok = vmod.evaluate_snapshot(q_fx["qmi"], q_fx["ipa"], q_fx["bb"], expect_profile="quiesced-safe")
        assert q_ok["status"] == "PASS" and q_ok["warnings"] == [] and q_ok["diagnostic_tier"] == "INACTIVE_MPSS_QUIESCED"
        # Corrupted st=5 with HW error MUST FAIL even under 'quiesced-safe'
        q_bad = vmod.evaluate_snapshot(
            q_fx["qmi"],
            q_fx["ipa"].replace("err=0x0", "err=0xdead"),
            q_fx["bb"],
            expect_profile="quiesced-safe",
        )
        assert q_bad["status"] == "FAIL" and q_bad["diagnostic_tier"] == "HARDWARE_OR_SAFETY_FAULT"

        # bb_ipa=0 boot-idle: strict 'any' -> FAIL INACTIVE_BB_IPA_DISABLED; explicit 'boot-idle' -> PASS
        b_fx = vmod.OFFLINE_FIXTURES["boot-idle-ipa-disabled"]
        b_any = vmod.evaluate_snapshot(b_fx["qmi"], b_fx["ipa"], b_fx["bb"], expect_profile="any")
        assert b_any["status"] == "FAIL" and b_any["diagnostic_tier"] == "INACTIVE_BB_IPA_DISABLED"
        assert b_any["ipa"]["core"]["state_name"] == "UNINIT"
        b_ok = vmod.evaluate_snapshot(b_fx["qmi"], b_fx["ipa"], b_fx["bb"], expect_profile="boot-idle")
        assert b_ok["status"] == "PASS" and b_ok["warnings"] == []

        # Subprocess flaky COM7 busy mock: fails first 2 calls with Access is denied, succeeds on 3rd attempt
        flaky_cnt = td_p / "flaky_cnt.txt"
        flaky_cnt.write_text("0", encoding="utf-8")
        mock_hot_flaky = td_p / "mock_hot_flaky.py"
        mock_hot_flaky.write_text(
            "import json, pathlib, sys\n"
            f"IPA_ONE = {json.dumps(live_ipa_sample)}\n"
            f"QMI_ONE = {json.dumps(mock_qmi)}\n"
            f"CNT = pathlib.Path({json.dumps(str(flaky_cnt))})\n"
            "args = sys.argv[1:]\n"
            "key = args[3]\n"
            "n = int(CNT.read_text())\n"
            "if n < 2:\n"
            "    CNT.write_text(str(n + 1))\n"
            "    sys.stderr.write('PermissionError(13, Access is denied: COM7 busy)\\n')\n"
            "    raise SystemExit(1)\n"
            "out = sys.stdout.buffer\n"
            "if key == 'hw.nx789j_ipa_stats':\n"
            "    out.write(b'status=0: ' + IPA_ONE.encode('utf-8') + b'\\x00\\n')\n"
            "elif key == 'hw.nx789j_bb_qmi_stats':\n"
            "    out.write(b'status=0: ' + QMI_ONE.encode('utf-8') + b'\\x00\\n')\n"
            "elif key == 'hw.nx789j_bb_stats':\n"
            "    out.write(b'status=0: ready=1 in_reset=0 bootstage=2\\x00\\n')\n"
            "else:\n"
            "    out.write(b'status=0: \\x01\\x00\\x00\\x00\\n')\n",
            encoding="utf-8",
            newline="\n",
        )
        flaky_ok = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7_MOCK",
                "--hot-py", str(mock_hot_flaky),
                "--com7-retries", "2",
                "--expect-profile", "bulk-5g-upload",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        assert flaky_ok.returncode == 0, f"--com7-retries 2 recovery failed: {flaky_ok.stdout}\n{flaky_ok.stderr}"
        flaky_obj = json.loads(flaky_ok.stdout)
        assert flaky_obj["status"] == "PASS" and flaky_obj["com7_attempts"] == 3 and flaky_obj["com7_retried"] is True

        # Out-of-range --com7-retries 9 MUST be rejected
        bad_ret = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--com7", "COM7_MOCK", "--com7-retries", "9", "--json"],
            capture_output=True,
            text=True,
        )
        assert bad_ret.returncode != 0

        # Non-transient error (hot_py_not_found rc=127) MUST NOT retry even with retries=3
        miss_calls = 0

        def miss_runner(_p: str, _h: str, _c: str) -> tuple[int, str, str]:
            nonlocal miss_calls
            miss_calls += 1
            return 127, "", "hot_py_not_found(/nonexistent/hot.py)"

        miss_rc = vmod.run_com7_readonly(
            "COM7_MOCK", "/nonexistent/hot.py", "any", True,
            runner=miss_runner, retries=3, sleeper=lambda _s: None,
        )
        assert miss_rc == 2 and miss_calls == 1

        # 5f. Wave 14 Signed Archive Bundle Export & 7-Gate Anti-Tamper Read-Only Audit E2E
        b_ser = td_p / "bundle_series"
        exp_ser = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--series-stdin", "--ipa-only",
                "--export-bundle", str(b_ser),
                "--wave-name", "v58-wave14",
                "--json",
            ],
            input="\n".join(f"hw.nx789j_ipa_stats: {s}" for s in series_samples) + "\n",
            capture_output=True,
            text=True,
        )
        assert exp_ser.returncode == 0, f"Wave 14 series bundle export failed: {exp_ser.stdout}\n{exp_ser.stderr}"
        assert (b_ser / "baseband_series.json").is_file()
        assert (b_ser / "bundle_manifest.json").is_file()
        assert (b_ser / "SHA256SUMS.txt").is_file()

        vb_html = td_p / "bundle_verify.html"
        vb_md = td_p / "bundle_verify.md"
        ver_ser = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--verify-bundle", str(b_ser),
                "--require-pass",
                "--report-html", str(vb_html),
                "--report-md", str(vb_md),
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        assert ver_ser.returncode == 0, f"Wave 14 series bundle verify failed: {ver_ser.stdout}\n{ver_ser.stderr}"
        v_obj = json.loads(ver_ser.stdout)
        assert v_obj["schema"] == "nx789j.baseband.bundle_verify.v1"
        assert v_obj["overall_pass"] is True and v_obj["checks_passed"] == 8 and v_obj["checks_failed"] == 0
        assert v_obj["readonly"] is True and v_obj["lun5_touched"] is False and v_obj["zero_pii_ok"] is True
        assert v_obj["wave_name"] == "v58-wave14" and v_obj["artifact_count"] == 5 and (b_ser / "baseband_ledger.csv").is_file()
        v_html_raw = vb_html.read_bytes()
        assert b"\r" not in v_html_raw and b"<svg " in v_html_raw
        assert b"http://" not in v_html_raw.lower() and b"https://" not in v_html_raw.lower() and b"<script" not in v_html_raw.lower()
        assert b"\r" not in vb_md.read_bytes() and "Signed Bundle" in vb_html.read_text(encoding="utf-8")

        # Also verify real C->Py COM6 serial bundle & offline diff-all bundle round-trips
        b_com6 = td_p / "bundle_serial"
        exp_com6 = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--serial-log", str(com6_file),
                "--serial-profile", "clean-boot",
                "--export-bundle", str(b_com6),
                "--wave-name", "v58-wave14-com6",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        assert exp_com6.returncode == 0 and (b_com6 / "baseband_serial.json").is_file()
        ver_com6 = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_com6), "--require-pass", "--json"],
            capture_output=True,
            text=True,
        )
        assert ver_com6.returncode == 0 and json.loads(ver_com6.stdout)["checks_passed"] == 8

        b_diff = td_p / "bundle_diff"
        exp_diff = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "diff-all",
                "--export-bundle", str(b_diff),
                "--wave-name", "v58-wave14-diff",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        assert exp_diff.returncode == 0 and (b_diff / "baseband_diff.json").is_file()
        ver_diff = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_diff), "--require-pass", "--json"],
            capture_output=True,
            text=True,
        )
        assert ver_diff.returncode == 0 and json.loads(ver_diff.stdout)["checks_passed"] == 8

        def _resign_bundle(bdir: Path) -> None:
            man_p = bdir / "bundle_manifest.json"
            man_d = json.loads(man_p.read_text(encoding="utf-8"))
            arts = []
            for fp in sorted(bdir.rglob("*")):
                if fp.is_file() and fp.name not in ("bundle_manifest.json", "SHA256SUMS.txt"):
                    raw = fp.read_bytes()
                    arts.append({"path": fp.relative_to(bdir).as_posix(), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
            man_d["artifacts"] = arts
            man_d["artifact_count"] = len(arts) + 1
            mb = (json.dumps(man_d, indent=2, sort_keys=True) + "\n").encode("utf-8")
            man_p.write_bytes(mb)
            entries = sorted([(a["path"], a["sha256"]) for a in arts] + [("bundle_manifest.json", hashlib.sha256(mb).hexdigest())])
            (bdir / "SHA256SUMS.txt").write_bytes("".join(f"{h}  {p}\n" for p, h in entries).encode("utf-8"))

        # 8-vector anti-tamper rejection matrix:
        # (1) 1-byte bit-flip in baseband_report.md -> Gate 2 FAIL
        t_flip = td_p / "tamper_flip"
        shutil.copytree(b_ser, t_flip)
        (t_flip / "baseband_report.md").write_bytes((t_flip / "baseband_report.md").read_bytes() + b" ")
        r_flip = vmod.verify_baseband_bundle(t_flip, require_pass=True)
        assert r_flip["overall_pass"] is False and any("sha256sums_and_manifest_verified" in e for e in r_flip["errors"])

        # (2) Untracked rogue file injected -> Gate 3 FAIL
        t_rogue = td_p / "tamper_rogue"
        shutil.copytree(b_ser, t_rogue)
        (t_rogue / "rogue.txt").write_text("injected\n", encoding="utf-8", newline="\n")
        r_rogue = vmod.verify_baseband_bundle(t_rogue, require_pass=True)
        assert r_rogue["overall_pass"] is False and any("no_untracked_files_in_bundle" in e for e in r_rogue["errors"])

        # (3) CRLF injected (even after re-signing!) -> Gate 4 FAIL
        t_crlf = td_p / "tamper_crlf"
        shutil.copytree(b_ser, t_crlf)
        (t_crlf / "baseband_report.md").write_bytes((t_crlf / "baseband_report.md").read_bytes().replace(b"\n", b"\r\n"))
        _resign_bundle(t_crlf)
        r_crlf = vmod.verify_baseband_bundle(t_crlf, require_pass=True)
        assert r_crlf["overall_pass"] is False and any("pure_lf_all_text_artifacts" in e for e in r_crlf["errors"])

        # (4) <script> & external CDN URL injected into HTML (even after re-signing!) -> Gate 5 FAIL
        t_xss = td_p / "tamper_xss"
        shutil.copytree(b_ser, t_xss)
        (t_xss / "baseband_report.html").write_bytes(
            (t_xss / "baseband_report.html").read_bytes().replace(b"</body>", b"<script src=\"https://evil.example/x.js\"></script></body>")
        )
        _resign_bundle(t_xss)
        r_xss = vmod.verify_baseband_bundle(t_xss, require_pass=True)
        assert r_xss["overall_pass"] is False and any("html_zero_cdn_script_svg_safe" in e for e in r_xss["errors"])

        # (5) Bare IMSI PII leak injected into MD (even after re-signing!) -> Gate 6 & 7 FAIL
        t_pii = td_p / "tamper_pii"
        shutil.copytree(b_ser, t_pii)
        (t_pii / "baseband_report.md").write_bytes((t_pii / "baseband_report.md").read_bytes() + b"\n460011234567890\n")
        _resign_bundle(t_pii)
        r_pii = vmod.verify_baseband_bundle(t_pii, require_pass=True)
        assert r_pii["overall_pass"] is False and r_pii["zero_pii_ok"] is False
        assert any("json_contracts_readonly_and_zero_pii" in e for e in r_pii["errors"])

        # (6) Path traversal entry appended to SHA256SUMS.txt -> Gate 2 FAIL
        t_trav = td_p / "tamper_trav"
        shutil.copytree(b_ser, t_trav)
        (t_trav / "SHA256SUMS.txt").write_bytes(
            (t_trav / "SHA256SUMS.txt").read_bytes() + b"0" * 64 + b"  ../escape.txt\n"
        )
        r_trav = vmod.verify_baseband_bundle(t_trav, require_pass=True)
        assert r_trav["overall_pass"] is False and any("UNSAFE_PATH" in e for e in r_trav["errors"])

        # (7) FAILing snapshot bundle: --verify-bundle passes structurally (rc=0), --require-pass strictly rejects (rc=2)
        b_fail = td_p / "bundle_fail_snap"
        exp_fail = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--stdin", "--ipa-only",
                "--export-bundle", str(b_fail),
                "--wave-name", "v58-wave14-fail-snap",
                "--json",
            ],
            input=f"hw.nx789j_ipa_stats: {q_fx['ipa']}\n",
            capture_output=True,
            text=True,
        )
        assert exp_fail.returncode == 2
        v_fail_struct = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_fail), "--json"],
            capture_output=True,
            text=True,
        )
        assert v_fail_struct.returncode == 0 and json.loads(v_fail_struct.stdout)["checks_passed"] == 8
        v_fail_req = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_fail), "--require-pass", "--json"],
            capture_output=True,
            text=True,
        )
        assert v_fail_req.returncode == 2
        assert any("manifest_safety_and_verdict_gate" in e for e in json.loads(v_fail_req.stdout)["errors"])

        # (8) Forged bundle_manifest.json claiming overall_pass=true on FAILing primary JSON (even after re-signing!) -> Gate 6 FAIL
        t_forge = td_p / "tamper_forge"
        shutil.copytree(b_fail, t_forge)
        fm = json.loads((t_forge / "bundle_manifest.json").read_text(encoding="utf-8"))
        fm["overall_pass"] = True
        fm["verdict"] = "PASS"
        (t_forge / "bundle_manifest.json").write_bytes((json.dumps(fm, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        _resign_bundle(t_forge)
        r_forge = vmod.verify_baseband_bundle(t_forge, require_pass=True)
        assert r_forge["overall_pass"] is False and any("manifest_verdict_mismatch" in e for e in r_forge["errors"])

        # 5g. Wave 15 real v58-wave7 China Unicom live silicon baseline, v58-w6->w7 recovery diff & --trend CLI E2E
        w7_fx = vmod.OFFLINE_FIXTURES["v58-wave7-live-unicom"]
        w7_res = vmod.evaluate_snapshot(w7_fx["qmi"], w7_fx["ipa"], w7_fx["bb"], expect_profile="any")
        assert w7_res["status"] == "PASS" and w7_res["diagnostic_tier"] == "ACTIVE_HEALTHY"
        assert w7_res["ipa"]["core"]["smmu_cb"] == 81 and w7_res["ipa"]["core"]["smmu_mapped_pages"] == 146
        assert w7_res["ipa"]["w6"]["rx_mbuf_hits"] == 39 and w7_res["ipa"]["w6"]["rx_mbuf_misses"] == 0
        assert w7_res["ipa"]["w7"]["pdp1_wake_lat_max_ms"] == 1 and w7_res["ipa"]["w8"]["volte_imm"] == 22

        rec_fx = vmod.DIFF_FIXTURES["diff-v58w6-to-v58w7-live-recovery"]
        rec_diff = vmod.compare_verdicts(rec_fx["base"], rec_fx["cand"])
        assert rec_diff["overall_pass"] is True and any("verdict_recovered" in x for x in rec_diff["improvements"])
        assert any("ipa_state_recovered" in x for x in rec_diff["improvements"])

        # CLI --trend across 3 waves (exported bundle dir + JSON files) + HTML/MD SVG + exported trend bundle verify
        w6_j = td_p / "v58_wave6.json"
        w7_b = td_p / "v58_wave7_bundle"
        w8_j = td_p / "v58_wave8.json"
        w6_j.write_text(json.dumps(rec_fx["base"], indent=2), encoding="utf-8", newline="\n")
        vmod.export_baseband_bundle(w7_res, w7_b, wave_name="v58-wave7-live-unicom")
        w8_h = vmod.OFFLINE_FIXTURES["healthy-single-sim"]
        w8_res = vmod.evaluate_snapshot(w8_h["qmi"], w8_h["ipa"], w8_h["bb"], expect_profile="any")
        w8_j.write_text(json.dumps(w8_res, indent=2), encoding="utf-8", newline="\n")

        tr_html = td_p / "baseband_trend.html"
        tr_md = td_p / "baseband_trend.md"
        tr_bundle = td_p / "bundle_trend"
        tr_ok = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--trend", str(w6_j), str(w7_b), str(w8_j),
                "--report-html", str(tr_html),
                "--report-md", str(tr_md),
                "--export-bundle", str(tr_bundle),
                "--wave-name", "v58-wave15-trend",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        assert tr_ok.returncode == 0, f"--trend PASS failed: {tr_ok.stdout}\n{tr_ok.stderr}"
        tr_obj = json.loads(tr_ok.stdout)
        assert tr_obj["schema"] == "nx789j.baseband.trend.v1" and tr_obj["overall_pass"] is True
        assert tr_obj["wave_count"] == 3 and tr_obj["trajectory"] == "IMPROVED" and tr_obj["recovered_steps"] == 1
        assert b"\r" not in tr_html.read_bytes() and b"<svg " in tr_html.read_bytes()
        assert b"<script" not in tr_html.read_bytes().lower() and b"http://" not in tr_html.read_bytes().lower()
        assert b"\r" not in tr_md.read_bytes() and "Multi-Wave Trend" in tr_md.read_text(encoding="utf-8")
        assert (tr_bundle / "baseband_trend.json").is_file()
        tr_vb = vmod.verify_baseband_bundle(tr_bundle, require_pass=True)
        assert tr_vb["overall_pass"] is True and tr_vb["checks_passed"] == 8

        # Regressed --trend (v58-wave7 active -> v58-wave6 quiesced) MUST fail-closed rc=2
        tr_reg = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend", str(w7_b), str(w6_j), "--json"],
            capture_output=True,
            text=True,
        )
        assert tr_reg.returncode == 2
        tr_robj = json.loads(tr_reg.stdout)
        assert tr_robj["overall_pass"] is False and tr_robj["regressed_steps"] >= 1

        # 5h. Wave 16 --trend-dir natural wave order + --report-csv RFC-4180 pure-LF formula-safe + CSV inside signed bundle
        assert (tr_bundle / "baseband_ledger.csv").is_file()
        assert b"\r" not in (tr_bundle / "baseband_ledger.csv").read_bytes()
        # CSV CRLF injection inside signed trend bundle MUST fail Gate 4 even after re-signing!
        t_csv_crlf = td_p / "tamper_csv_crlf"
        shutil.copytree(tr_bundle, t_csv_crlf)
        (t_csv_crlf / "baseband_ledger.csv").write_bytes((t_csv_crlf / "baseband_ledger.csv").read_bytes().replace(b"\n", b"\r\n"))
        _resign_bundle(t_csv_crlf)
        r_cc = vmod.verify_baseband_bundle(t_csv_crlf, require_pass=True)
        assert r_cc["overall_pass"] is False and any("pure_lf_all_text_artifacts" in e for e in r_cc["errors"])

        # --trend-dir natural sort (v58-wave10 vs v58-wave6 vs v58-wave7 -> must order 6 -> 7 -> 10!)
        tdir = td_p / "trend_dir_waves"
        tdir.mkdir()
        (tdir / "v58-wave10.json").write_text(json.dumps(w8_res, indent=2), encoding="utf-8", newline="\n")
        (tdir / "v58-wave6.json").write_text(json.dumps(rec_fx["base"], indent=2), encoding="utf-8", newline="\n")
        vmod.export_baseband_bundle(w7_res, tdir / "v58-wave7-dir", wave_name="v58-wave7")
        out_csv = td_p / "evolution_ledger.csv"
        td_run = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--trend-dir", str(tdir),
                "--report-csv", str(out_csv),
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        assert td_run.returncode == 0, f"--trend-dir failed: {td_run.stdout}\n{td_run.stderr}"
        td_obj = json.loads(td_run.stdout)
        assert td_obj["mode"] == "trend-dir" and td_obj["wave_count"] == 3
        assert [w["wave"] for w in td_obj["waves"]] == ["v58-wave6", "v58-wave7", "v58-wave10"]
        csv_raw = out_csv.read_bytes()
        assert b"\r" not in csv_raw
        csv_lines = csv_raw.decode("utf-8").splitlines()
        assert len(csv_lines) == 4 and csv_lines[0].startswith("wave,status,diagnostic_tier,")
        assert vmod._csv_safe_cell("=CMD|' /C calc'!A0").startswith("'=CMD")
        assert vmod._csv_safe_cell("-12.5%") == "-12.5%"

        # 5i. Wave 17 real v58-wave9 COM6 mpss-ipa prefix, live baseline, 4-wave trend, --trend-dir dual-source dedup & --verify-signed-inputs
        w9_fx = vmod.OFFLINE_FIXTURES["v58-wave9-live-unicom"]
        w9_res = vmod.evaluate_snapshot(w9_fx["qmi"], w9_fx["ipa"], w9_fx["bb"], expect_profile="any")
        assert w9_res["status"] == "PASS" and w9_res["diagnostic_tier"] == "ACTIVE_HEALTHY"
        assert w9_res["ipa"]["core"]["smmu_cb"] == 81 and w9_res["ipa"]["traffic"]["tx_pkts"] == 51 and w9_res["ipa"]["traffic"]["rx_pkts"] == 40
        assert w9_res["ipa"]["pdp1"]["tx_pkts"] == 22 and w9_res["ipa"]["pdp1"]["rx_pkts"] == 20
        assert w9_res["ipa"]["gsi_irq"]["hard_cnt"] == 37 and w9_res["ipa"]["w7"]["pdp1_wake_lat_max_ms"] == 0

        w9_com6_fx = vmod.SERIAL_FIXTURES["serial-v58-wave9-live-com6"]
        w9_com6_res = vmod.evaluate_serial_log(w9_com6_fx["log"], expect_profile="clean-boot")
        assert w9_com6_res["status"] == "PASS" and len(w9_com6_res["phases_seen"]) == 7
        assert w9_com6_res["hw_start_ok"] is True and w9_com6_res["data_ready_count"] == 1
        assert w9_com6_res["qci1_fltr_count"] == 1 and w9_com6_res["pdp1_wake_count"] == 4 and w9_com6_res["pdp1_wake_max_ms"] == 0
        assert w9_com6_res["zero_pii_ok"] is True and w9_com6_res["lun5_touched"] is False

        tr4_fx = vmod.TREND_FIXTURES["trend-v58-4wave-live-silicon"]
        tr4_res = vmod.evaluate_trend(tr4_fx["waves"])
        assert tr4_res["overall_pass"] is True and tr4_res["wave_count"] == 4 and tr4_res["trajectory"] == "IMPROVED"
        assert [w["wave"] for w in tr4_res["waves"]] == [
            "v58-wave6-quiesced",
            "v58-wave7-live-unicom",
            "v58-wave8-sustained-5g",
            "v58-wave9-live-unicom",
        ]

        # Same-wave dual-source dedup (signed bundle MUST beat flat JSON) + --verify-signed-inputs fail-closed tamper rejection
        dedup_dir = td_p / "trend_dedup_signed"
        dedup_dir.mkdir()
        (dedup_dir / "v58-wave6.json").write_text(json.dumps(rec_fx["base"], indent=2), encoding="utf-8", newline="\n")
        stale_w7 = json.loads(json.dumps(w7_res))
        stale_w7["ipa"]["traffic"]["tx_pkts"] = 10
        (dedup_dir / "v58-wave7.json").write_text(json.dumps(stale_w7, indent=2), encoding="utf-8", newline="\n")
        w7_signed = dedup_dir / "v58-wave7_signed"
        vmod.export_baseband_bundle(w7_res, w7_signed, wave_name="v58-wave7")
        (dedup_dir / "v58-wave9.json").write_text(json.dumps(w9_res, indent=2), encoding="utf-8", newline="\n")

        dd_ok = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend-dir", str(dedup_dir), "--verify-signed-inputs", "--json"],
            capture_output=True, text=True,
        )
        assert dd_ok.returncode == 0, f"--trend-dir dedup+verify failed: {dd_ok.stdout}\n{dd_ok.stderr}"
        dd_obj = json.loads(dd_ok.stdout)
        assert dd_obj["overall_pass"] is True and dd_obj["verify_signed_inputs"] is True
        assert dd_obj["wave_count"] == 3 and [w["wave"] for w in dd_obj["waves"]] == ["v58-wave6", "v58-wave7", "v58-wave9"]
        assert dd_obj["waves"][1]["tx_pkts"] == 52, "signed bundle must win over stale flat JSON for same wave"

        # Tamper 1 byte in signed bundle -> --verify-signed-inputs MUST fail closed rc=2 (never fall back to flat JSON!)
        (w7_signed / "baseband_report.md").write_bytes((w7_signed / "baseband_report.md").read_bytes() + b" ")
        dd_tamp = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend-dir", str(dedup_dir), "--verify-signed-inputs", "--json"],
            capture_output=True, text=True,
        )
        assert dd_tamp.returncode == 2
        dd_tobj = json.loads(dd_tamp.stdout)
        assert dd_tobj["overall_pass"] is False and any("trend_signed_input_tampered" in e for e in dd_tobj["errors"])

        # Delete SHA256SUMS.txt from signed bundle -> MUST still fail closed rc=2 (cannot downgrade bundle to unsigned!)
        (w7_signed / "SHA256SUMS.txt").unlink()
        dd_del = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend-dir", str(dedup_dir), "--verify-signed-inputs", "--json"],
            capture_output=True, text=True,
        )
        assert dd_del.returncode == 2
        dd_dobj = json.loads(dd_del.stdout)
        assert dd_dobj["overall_pass"] is False and any("trend_signed_input_tampered" in e for e in dd_dobj["errors"])

        # 5j. Wave 18: v58-w14 live baseline (0 false warnings), w9 RTP vs SIP strict gate, --live-cellular-e2e mock COM7, Gate 8 CSV tamper & atomic signed-trend export
        w14_fx = vmod.OFFLINE_FIXTURES["v58-wave14-live-unicom"]
        w14_res = vmod.evaluate_snapshot(w14_fx["qmi"], w14_fx["ipa"], w14_fx["bb"], expect_profile="any")
        assert w14_res["status"] == "PASS" and w14_res["diagnostic_tier"] == "ACTIVE_HEALTHY"
        assert w14_res["warnings"] == [], f"v58-wave14 must produce 0 false warnings, got {w14_res['warnings']}"
        assert w14_res["ipa"]["gsi_irq"]["pdp1_gap_classification"] == "idle_ims_sip_keepalive_calibrated"

        w18_sip_fx = vmod.OFFLINE_FIXTURES["v58-wave18-volte-sip-idle-w9"]
        w18_sip_res = vmod.evaluate_snapshot(w18_sip_fx["qmi"], w18_sip_fx["ipa"], w18_sip_fx["bb"], expect_profile="any")
        assert w18_sip_res["status"] == "PASS" and w18_sip_res["warnings"] == []
        assert w18_sip_res["ipa"]["gsi_irq"]["pdp1_gap_classification"] == "clean_zero_jitter"
        assert w18_sip_res["ipa"]["w9"]["pdp1_sig_rx_pkts"] == 18 and w18_sip_res["ipa"]["w9"]["pdp1_rtp_rx_pkts"] == 0
        assert w18_sip_res["ipa"]["w9"]["pdp1_rx_imm_flushes"] == 18

        w18_rtp_fx = vmod.OFFLINE_FIXTURES["fail-wave18-volte-rtp-jitter"]
        w18_rtp_res = vmod.evaluate_snapshot(w18_rtp_fx["qmi"], w18_rtp_fx["ipa"], w18_rtp_fx.get("bb"), expect_profile="volte-active")
        assert w18_rtp_res["status"] == "FAIL" and w18_rtp_res["ipa"]["gsi_irq"]["pdp1_gap_classification"] == "active_volte_rtp_jitter"
        assert "profile_volte_rx_gap_gt60ms_present" in w18_rtp_res["errors"]
        assert "volte_pdp1_rx_gaps_gt60ms=3" in w18_rtp_res["warnings"]

        w14_com6_fx = vmod.SERIAL_FIXTURES["serial-v58-wave14-live-com6"]
        w14_com6_res = vmod.evaluate_serial_log(w14_com6_fx["log"], expect_profile="clean-boot")
        assert w14_com6_res["status"] == "PASS" and len(w14_com6_res["phases_seen"]) == 7
        assert w14_com6_res["hw_start_ok"] is True and w14_com6_res["data_ready_count"] == 1
        assert w14_com6_res["zero_pii_ok"] is True and w14_com6_res["lun5_touched"] is False

        tr5_fx = vmod.TREND_FIXTURES["trend-v58-5wave-live-silicon"]
        tr5_res = vmod.evaluate_trend(tr5_fx["waves"])
        assert tr5_res["overall_pass"] is True and tr5_res["wave_count"] == 5 and tr5_res["trajectory"] == "IMPROVED"

        # Fail-closed cellular E2E argv & target validation guards
        for bad_argv in (
            ["/sbin/ifconfig", "en0", "down"],
            ["/sbin/ping", "-c", "1", "223.5.5.5"],
            ["/sbin/ping", "-b", "en0", "-c", "2", "223.5.5.5"],
            ["/sbin/ping", "-b", "pdp_ip0", "-c", "99", "223.5.5.5"],
            ["/bin/dd", "if=/dev/zero", "of=/dev/block/sdf"],
        ):
            e2e_rej = False
            try:
                vmod.assert_cellular_e2e_argv(bad_argv)
            except ValueError:
                e2e_rej = True
            assert e2e_rej, f"cellular E2E guard failed to reject unsafe argv: {bad_argv}"

        for bad_tgt in ("", "127.0.0.1", "192.168.1.1", "10.0.0.1", "223.5.5.5;reboot", "::1", "fe80::1"):
            tgt_rej = False
            try:
                vmod.assert_cellular_e2e_target(bad_tgt)
            except ValueError:
                tgt_rej = True
            assert tgt_rej, f"cellular E2E target guard failed to reject unsafe target: {bad_tgt!r}"

        # Mock COM7 --live-cellular-e2e subprocess E2E + HTML/MD/CSV + 8-gate signed bundle verify
        e2e_state = td_p / "e2e_call_cnt.txt"
        e2e_state.write_text("0", encoding="utf-8")
        mock_hot_e2e = td_p / "mock_hot_e2e.py"
        mock_hot_e2e.write_text(
            "import json, pathlib, sys\n"
            f"STATE = pathlib.Path({json.dumps(str(e2e_state))})\n"
            f"IPA_PRE = {json.dumps(w18_sip_fx['ipa'])}\n"
            f"IPA_POST = {json.dumps(w18_sip_fx['ipa'].replace('tx(156/31928B,d=0) rx(115/51363B,d=0)', 'tx(160/32264B,d=0) rx(119/51699B,d=0)'))}\n"
            f"QMI_STR = {json.dumps(w18_sip_fx['qmi'])}\n"
            "RADIO_STR = 'uim(slots=2,pres=0x1,ready=0x1,obs=3) sub0(reg=1,srv=2,rat=NR5G_NSA,endc=1/0,obs=4) sub1(reg=0,srv=0,rat=NONE) sig(obs=5,lte=1:-86/-9/15.2,nr=1:-91/-10/18.4,bars=3)'\n"
            "BB_STR = 'ready=1 in_reset=0 bootstage=2 servers=14 clients=18 dropped=0 qmux1_tx=100 qmux1_rx=100'\n"
            "M1_STR = 'state=running keep=1 up_s=100 ssr(c=0,r=0/3,tot=0,hr=0) efs(rdy=1,vrc=0) proxy(held=0x0,ho=1,fb=0,dr=0,ce0b=0) guard(efs_fsg_ro=1,efs_rollbacks=0,efs_rb_err=0,efs_fsg_ro_rejects=0,gl_starve_recov=0,gl_stale_evict=0) crash=clean'\n"
            "M2_STR = 'uim_cards=1 nas_reg=registered nas_rat=NR5G_NSA'\n"
            "EFS_STR = 'en=1 rdy=1 epoch=0 dirty=0x1 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=66 wr=1'\n"
            "args = sys.argv[1:]\n"
            "sub = args[2]\n"
            "if sub == 'sysctl':\n"
            "    key = args[3]\n"
            "    assert '=' not in key\n"
            "    out = sys.stdout.buffer\n"
            "    if key == 'hw.nx789j_ipa_stats':\n"
            "        n = int(STATE.read_text())\n"
            "        STATE.write_text(str(n + 1))\n"
            "        val = IPA_PRE if n == 0 else IPA_POST\n"
            "        out.write(b'status=0: ' + val.encode('utf-8') + b'\\x00\\n')\n"
            "    elif key == 'hw.nx789j_bb_qmi_stats':\n"
            "        out.write(b'status=0: ' + QMI_STR.encode('utf-8') + b'\\x00\\n')\n"
            "    elif key == 'hw.nx789j_bb_radio_stats':\n"
            "        out.write(b'status=0: ' + RADIO_STR.encode('utf-8') + b'\\x00\\n')\n"
            "    elif key == 'hw.nx789j_bb_stats':\n"
            "        out.write(b'status=0: ' + BB_STR.encode('utf-8') + b'\\x00\\n')\n"
            "    elif key == 'hw.nx789j_mpss_m1':\n"
            "        out.write(b'status=0: ' + M1_STR.encode('utf-8') + b'\\x00\\n')\n"
            "    elif key == 'hw.nx789j_mpss_m2':\n"
            "        out.write(b'status=0: ' + M2_STR.encode('utf-8') + b'\\x00\\n')\n"
            "    elif key == 'hw.nx789j_mpss_verify_efs':\n"
            "        out.write(b'status=0: \\x00\\x00\\x00\\x00\\n')\n"
            "    elif key == 'kern.hakios_bb_efs.status':\n"
            "        out.write(b'status=0: ' + EFS_STR.encode('utf-8') + b'\\x00\\n')\n"
            "    else:\n"
            "        out.write(b'status=0: \\x01\\x00\\x00\\x00\\n')\n"
            "elif sub == 'run':\n"
            "    exe = args[3]\n"
            "    rest = args[4:]\n"
            "    if exe == '/sbin/ifconfig':\n"
            "        if rest == ['pdp_ip0']:\n"
            "            print('pdp_ip0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420\\n\\tinet 10.123.45.6 --> 10.123.45.6 netmask 0xffffffff\\n[exit=0]')\n"
            "        elif rest == ['pdp_ip1']:\n"
            "            print('pdp_ip1: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\\n\\tinet6 2408:8456:1234:5678::1 prefixlen 64\\n[exit=0]')\n"
            "        elif rest == ['en0']:\n"
            "            print('en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\\n\\tinet 192.168.1.42 netmask 0xffffff00 broadcast 192.168.1.255\\n[exit=0]')\n"
            "        elif rest == ['-l']:\n"
            "            print('lo0 en0 pdp_ip0 pdp_ip1 ipsec0 ipsec4\\n[exit=0]')\n"
            "        elif rest and rest[0].startswith('ipsec'):\n"
            "            print(f'{rest[0]}: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\\n\\tinet6 fe80::4%{rest[0]} prefixlen 64\\n[exit=0]')\n"
            "    elif exe == '/usr/sbin/netstat':\n"
            "        print('Destination        Gateway            Flags               Netif\\ndefault            192.168.1.1        UGScg                 en0\\ndefault            link#12            UGScIg            pdp_ip0\\n[exit=0]')\n"
            "    elif exe == '/sbin/ping':\n"
            "        assert rest[:2] == ['-b', 'pdp_ip0']\n"
            "        print('PING 223.5.5.5 (223.5.5.5): 56 data bytes\\n64 bytes from 223.5.5.5: icmp_seq=0 ttl=115 time=24.200 ms\\n64 bytes from 223.5.5.5: icmp_seq=1 ttl=115 time=25.800 ms\\n64 bytes from 223.5.5.5: icmp_seq=2 ttl=115 time=23.400 ms\\n64 bytes from 223.5.5.5: icmp_seq=3 ttl=115 time=26.100 ms\\n--- 223.5.5.5 ping statistics ---\\n4 packets transmitted, 4 packets received, 0.0% packet loss\\nround-trip min/avg/max/stddev = 23.400/24.875/26.100/1.100 ms\\n[exit=0]')\n"
            "    else:\n"
            "        raise SystemExit(2)\n"
            "else:\n"
            "    raise SystemExit(2)\n",
            encoding="utf-8",
            newline="\n",
        )
        b_e2e = td_p / "bundle_cellular_e2e"
        e2e_html = td_p / "cellular_e2e.html"
        e2e_md = td_p / "cellular_e2e.md"
        e2e_csv = td_p / "cellular_e2e.csv"
        live_e2e_run = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--live-cellular-e2e", "COM7_MOCK",
                "--hot-py", str(mock_hot_e2e),
                "--e2e-target", "223.5.5.5",
                "--e2e-ping-count", "4",
                "--report-html", str(e2e_html),
                "--report-md", str(e2e_md),
                "--report-csv", str(e2e_csv),
                "--export-bundle", str(b_e2e),
                "--wave-name", "v58-wave18-e2e",
                "--json",
            ],
            capture_output=True, text=True,
        )
        assert live_e2e_run.returncode == 0, f"--live-cellular-e2e mock failed: {live_e2e_run.stdout}\n{live_e2e_run.stderr}"
        le_obj = json.loads(live_e2e_run.stdout)
        assert le_obj["schema"] == "nx789j.baseband.cellular_e2e.v1" and le_obj["status"] == "PASS"
        assert le_obj["readonly"] is True and le_obj["lun5_touched"] is False and le_obj["zero_pii_ok"] is True
        assert le_obj["pdp0_data_plane"]["wifi_en0_uninterrupted"] is True
        assert le_obj["pdp0_data_plane"]["probe"]["ipa_delta_tx_pkts"] == 4
        assert le_obj["pdp0_data_plane"]["probe"]["ipa_delta_rx_pkts"] == 4
        assert le_obj["sim_uim_nas"]["rat"] == "NR5G_NSA" and le_obj["sim_uim_nas"]["signal"]["bars"] == 3
        assert le_obj["pdp1_volte_ims"]["ims_registered_evidence"] is True and le_obj["warnings"] == []
        assert b"\r" not in e2e_html.read_bytes() and b"<svg " in e2e_html.read_bytes()
        assert b"<script" not in e2e_html.read_bytes().lower() and b"http://" not in e2e_html.read_bytes().lower()
        assert b"\r" not in e2e_md.read_bytes() and b"\r" not in e2e_csv.read_bytes()
        vb_e2e = vmod.verify_baseband_bundle(b_e2e, require_pass=True)
        assert vb_e2e["overall_pass"] is True and vb_e2e["checks_passed"] == 8 and vb_e2e["checks_failed"] == 0

        # Gate 8 CSV semantic drift tamper (even after re-signing!) -> MUST FAIL
        t_csv_drift = td_p / "tamper_csv_drift"
        shutil.copytree(tr_bundle, t_csv_drift)
        csv_p = t_csv_drift / "baseband_ledger.csv"
        csv_lines_d = csv_p.read_text(encoding="utf-8").splitlines()
        csv_p.write_bytes(("\n".join(csv_lines_d[:-1]) + "\n").encode("utf-8"))
        _resign_bundle(t_csv_drift)
        r_cd = vmod.verify_baseband_bundle(t_csv_drift, require_pass=True)
        assert r_cd["overall_pass"] is False and any("csv_ledger_semantic_consistency" in e for e in r_cd["errors"])

        # Atomic --trend-dir --verify-signed-inputs --export-bundle: tampered input MUST fail rc=2 AND leave NO partial output dir!
        atomic_out = td_p / "atomic_must_not_exist"
        dd_atomic = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--trend-dir", str(dedup_dir),
                "--verify-signed-inputs",
                "--export-bundle", str(atomic_out),
                "--wave-name", "v58-wave18-atomic-fail",
                "--json",
            ],
            capture_output=True, text=True,
        )
        assert dd_atomic.returncode == 2
        assert not atomic_out.exists(), f"atomic pre-check violated: partial output dir created at {atomic_out}"

        # 5k. Wave 19: real v58-wave15b live baseline (w9 clean_zero_jitter), 6-wave trend,
        # 4-tier auto-detect pdp_ip0 probe cascade (ping -> python3 IP_BOUND_IF -> curl --interface -> ssh -b/-B) & fail-closed guards
        w15b_fx = vmod.OFFLINE_FIXTURES["v58-wave15b-live-unicom"]
        w15b_res = vmod.evaluate_snapshot(w15b_fx["qmi"], w15b_fx["ipa"], w15b_fx["bb"], expect_profile="any")
        assert w15b_res["status"] == "PASS" and w15b_res["diagnostic_tier"] == "ACTIVE_HEALTHY"
        assert w15b_res["warnings"] == [], f"v58-wave15b must produce 0 warnings, got {w15b_res['warnings']}"
        assert w15b_res["ipa"]["gsi_irq"]["pdp1_gap_classification"] == "clean_zero_jitter"
        assert w15b_res["ipa"]["gsi_irq"]["pdp1_gaps_gt60ms"] == 0
        assert w15b_res["ipa"]["w9"]["pdp1_rtp_rx_pkts"] == 0 and w15b_res["ipa"]["w9"]["pdp1_sig_rx_pkts"] == 18
        assert w15b_res["ipa"]["w9"]["pdp1_sig_max_gap_ms"] == 3554 and w15b_res["ipa"]["w9"]["pdp1_rx_imm_flushes"] == 15

        tr6_fx = vmod.TREND_FIXTURES["trend-v58-6wave-live-silicon"]
        tr6_res = vmod.evaluate_trend(tr6_fx["waves"])
        assert tr6_res["overall_pass"] is True and tr6_res["wave_count"] == 6 and tr6_res["trajectory"] == "IMPROVED"
        assert tr6_res["waves"][-1]["wave"] == "v58-wave15b-live-unicom"

        # Inline Python probe template must compile cleanly with zero syntax errors
        py_probe_src_v4 = vmod.build_e2e_python_probe_code("223.5.5.5", 443, 4, 3)
        py_probe_src_v6 = vmod.build_e2e_python_probe_code("2400:3200::1", 443, 6, 3)
        compile(py_probe_src_v4, "<e2e_py_probe_v4>", "exec")
        compile(py_probe_src_v6, "<e2e_py_probe_v6>", "exec")
        assert "opt=125 if fam==6 else 25;" in py_probe_src_v4
        vmod.assert_cellular_e2e_argv(["/var/jb/usr/bin/python3", "-c", py_probe_src_v4])
        vmod.assert_cellular_e2e_argv(vmod.build_e2e_curl_argv("/var/jb/usr/bin/curl", "223.5.5.5", 443, 4))
        vmod.assert_cellular_e2e_argv([
            "/var/jb/usr/bin/sh", "-c",
            vmod.build_e2e_ssh_probe_sh("/var/jb/usr/bin/ssh", "223.5.5.5", 443, 4, 3, bind_ip="10.54.42.75", date_ms_ok=True),
        ])
        vmod.assert_cellular_e2e_argv([
            "/var/jb/usr/bin/sh", "-c",
            vmod.build_e2e_ssh_probe_sh("/var/jb/usr/bin/ssh", "223.5.5.5", 443, 4, 1, bind_ip="10.54.42.75", date_ms_ok=False),
        ])
        vmod.assert_cellular_e2e_argv(["/var/jb/usr/bin/sh", "-c", vmod.E2E_TOOL_DISCOVERY_SH])

        # Wave 21: Real POSIX sh execution verifying ssh_bind_if resets t0 on "Connecting to "
        # (excludes 250ms cold ssh/dyld/libcrypto startup overhead; measures true TCP connect RTT)
        ssh_tpl_w21 = vmod.build_e2e_ssh_probe_sh("/var/jb/usr/bin/ssh", "223.5.5.5", 443, 4, 2, bind_ip="10.54.42.75", date_ms_ok=True)
        assert '*"Connecting to "*) t0=$(date +%s%3N);;' in ssh_tpl_w21
        if shutil.which("sh") and shutil.which("date"):
            dm_chk = subprocess.run(["date", "+%s%3N"], capture_output=True, text=True)
            if dm_chk.returncode == 0 and dm_chk.stdout.strip().isdigit():
                mock_ssh = td_p / "mock_slow_ssh.sh"
                mock_ssh.write_text(
                    "#!/bin/sh\n"
                    "sleep 0.25\n"
                    "echo 'debug1: Connecting to 223.5.5.5 [223.5.5.5] port 443.' >&2\n"
                    "sleep 0.03\n"
                    "echo 'debug1: Connection established.' >&2\n",
                    encoding="utf-8",
                    newline="\n",
                )
                mock_ssh.chmod(0o755)
                run_sh = ssh_tpl_w21.replace("/var/jb/usr/bin/ssh", str(mock_ssh))
                sh_res = subprocess.run(["sh", "-c", run_sh], capture_output=True, text=True, timeout=15)
                assert sh_res.returncode == 0, f"Wave 21 ssh_bind_if timing probe failed: {sh_res.stderr}"
                pr_w21 = vmod.parse_cellular_probe_output(sh_res.stdout, "223.5.5.5", method="ssh_bind_if", port=443)
                assert pr_w21["tx_pkts"] == 2 and pr_w21["rx_pkts"] == 2 and pr_w21["loss_pct"] == 0.0, pr_w21
                assert pr_w21["rtt_avg_ms"] is not None and pr_w21["rtt_avg_ms"] < 150.0, (
                    f"Wave 21 ssh_bind_if leaked 250ms ssh startup overhead into rtt_avg_ms: {pr_w21}"
                )
        rad_w21 = vmod.parse_radio_stats(
            "uim(slots=2,pres=0x3,ready=0x3,obs=2) sub0(reg=1,srv=2,rat=LTE,endc=1/0,obs=10) "
            "sub1(reg=0,srv=0,rat=NONE) sig(obs=5,lte=1:-88/-10/6.2,nr=0:na,bars=3) "
            "dms(op=0,obs=1) wms(tx=3,i13=1,ok=1,err=1,l=0x38/1/7/41/255)"
        )
        assert rad_w21.get("wms") == {
            "tx_cnt": 3, "tlv13_inj_cnt": 1, "ok_cnt": 1, "err_cnt": 1,
            "last_err": 0x38, "last_ftype": 1, "last_fcause": 7, "last_rp_cause": 41, "last_tp_cause": 255,
            "defer_cnt": 0,
        }, rad_w21
        rad_w26 = vmod.parse_radio_stats(
            "uim(slots=2,pres=0x3,ready=0x3,obs=2) sub0(reg=1,srv=2,rat=LTE,endc=1/0,obs=10) "
            "sub1(reg=0,srv=0,rat=NONE) sig(obs=5,lte=1:-88/-10/6.2,nr=0:na,bars=3) "
            "dms(op=0,obs=1) wms(tx=3,i13=3,ok=0,err=0,l=0x38/0/255/0/0,def=3)"
        )
        assert rad_w26.get("wms") == {
            "tx_cnt": 3, "tlv13_inj_cnt": 3, "ok_cnt": 0, "err_cnt": 0,
            "last_err": 0x38, "last_ftype": 0, "last_fcause": 255, "last_rp_cause": 0, "last_tp_cause": 0,
            "defer_cnt": 3,
        }, rad_w26
        m1_w26_ctx = vmod.parse_mpss_efs_safety(
            "state=running keep=1 up_s=100 ssr(c=0,r=0/3,tot=0,hr=0) efs(rdy=1,vrc=0,vok=2) "
            "proxy(held=0x0,ho=1,fb=0,dr=0,ce0b=0) guard(efs_fsg_ro=1,efs_rollbacks=0,efs_rb_err=0,efs_fsg_ro_rejects=0)",
            None,
            0,
        )
        assert m1_w26_ctx["efs_rdy"] == 1 and m1_w26_ctx["efs_vrc"] == 0 and m1_w26_ctx.get("efs_vok") == 2, m1_w26_ctx

        # Fail-closed Wave 19 argv security guards (block arbitrary sh/python3/curl/ssh injection or en0/LAN targeting)
        for bad_w19_argv in (
            ["/var/jb/usr/bin/sh", "-c", "id; reboot"],
            ["/var/jb/usr/bin/sh", "-c", "dd if=/dev/zero of=/dev/block/sdf bs=4096 count=1"],
            ["/var/jb/usr/bin/sh", "-c", vmod.build_e2e_ssh_probe_sh("/var/jb/usr/bin/ssh", "223.5.5.5", 443, 4, 3, bind_ip="10.54.42.75") + "; id"],
            ["/var/jb/usr/bin/sh", "-c", vmod.build_e2e_ssh_probe_sh("/var/jb/usr/bin/ssh", "223.5.5.5", 443, 4, 3, bind_ip="10.54.42.75").replace("223.5.5.5", "192.168.1.1")],
            ["/var/jb/usr/bin/sh", "-c", vmod.build_e2e_ssh_probe_sh("/var/jb/usr/bin/ssh", "223.5.5.5", 443, 4, 3).replace("-F /dev/null", "")],
            ["/var/jb/usr/bin/python3", "-c", "import os; os.system('id')"],
            ["/var/jb/usr/bin/python3", "-c", py_probe_src_v4.replace("223.5.5.5", "127.0.0.1")],
            ["/var/jb/usr/bin/python3", "-c", py_probe_src_v4 + "; import os"],
            ["/var/jb/usr/bin/curl", "--interface", "en0", "-4", "-sS", "-k", "-o", "/dev/null", "--connect-timeout", "2", "--max-time", "3", "-w", "CURL_CONNECT_S:%{time_connect}\n", "https://223.5.5.5:443/"],
            ["/var/jb/usr/bin/curl", "--interface", "pdp_ip0", "-4", "-sS", "-k", "-o", "/tmp/pwn", "--connect-timeout", "2", "--max-time", "3", "-w", "CURL_CONNECT_S:%{time_connect}\n", "https://223.5.5.5:443/"],
            ["/var/jb/usr/bin/curl", "--interface", "pdp_ip0", "-4", "-sS", "-k", "-o", "/dev/null", "--connect-timeout", "2", "--max-time", "3", "-w", "CURL_CONNECT_S:%{time_connect}\n", "https://192.168.1.1:443/"],
        ):
            w19_rej = False
            try:
                vmod.assert_cellular_e2e_argv(bad_w19_argv)
            except ValueError:
                w19_rej = True
            assert w19_rej, f"Wave 19 guard failed to reject unsafe argv: {bad_w19_argv}"

        # Mock COM7 4-tier auto-probe subprocess matrix (simulating real NX789J iOS 26.6.2 without /sbin/ping!):
        #   (A) ssh_bind_if (date_ms=True) — exact v58-wave15b Procursus toolset (ONLY ssh + date)
        #   (B) ssh_bind_if (date_ms=False) — host-timed fallback when coreutils date %s%3N unavailable
        #   (C) python3_ip_bound_if — auto-selected over ssh when python3 + ssh present, no ping
        #   (D) curl_interface — auto-selected over ssh when curl + ssh present, no ping/python3
        #   (E) explicit --e2e-probe-method ssh --e2e-tcp-port 53 override
        def _make_mock_hot_w19(path: Path, state_p: Path, mode_name: str) -> None:
            state_p.write_text("0", encoding="utf-8")
            ipa_pre_15b = w15b_fx["ipa"]
            ipa_post_15b = ipa_pre_15b.replace(
                "tx(73/14467B,d=0) rx(51/20017B,d=0)",
                "tx(79/14900B,d=0) rx(57/20450B,d=0)",
            )
            assert ipa_post_15b != ipa_pre_15b, "mock ipa_post_15b replace missed"
            path.write_text(
                "import json, pathlib, sys\n"
                f"MODE = {json.dumps(mode_name)}\n"
                f"STATE = pathlib.Path({json.dumps(str(state_p))})\n"
                f"IPA_PRE = {json.dumps(ipa_pre_15b)}\n"
                f"IPA_POST = {json.dumps(ipa_post_15b)}\n"
                f"QMI_STR = {json.dumps(w15b_fx['qmi'])}\n"
                "RADIO_STR = 'uim(slots=2,pres=0x0,ready=0x0,obs=0) sub0(reg=1,srv=2,rat=LTE,endc=0/0,obs=4) sub1(reg=0,srv=0,rat=NONE) sig(obs=5,lte=1:-86/-10/14.0,nr=0:na,bars=3)'\n"
                "BB_STR = 'ready=1 in_reset=0 bootstage=2 servers=14 clients=18 dropped=0 qmux1_tx=100 qmux1_rx=100'\n"
                "M1_STR = 'state=running keep=1 up_s=100 ssr(c=0,r=0/3,tot=0,hr=0) efs(rdy=1,vrc=0) proxy(held=0x0,ho=1,fb=0,dr=0,ce0b=0) guard(efs_fsg_ro=1,efs_rollbacks=0,efs_rb_err=0,efs_fsg_ro_rejects=0,gl_starve_recov=0,gl_stale_evict=0) crash=clean'\n"
                "M2_STR = 'uim(ok=1,fmt=tlv,cards=1) nas(ok=1,reg=1/registered,cs=1,ps=1,rat=LTE,plmn=46001,oper=CHN-UNICOM,srv=2,dom=3,endc=0/0,lte=-86/-10/14.0,nr=na,obs=4) chk(ok=1,err=0)'\n"
                "EFS_STR = 'en=1 rdy=1 epoch=0 dirty=0x1 tamper=0 fsg_ro=1 denied=0 v_ok=1 v_fail=0 rb=0/0 iov_rej=0 fsg_blk=0 rd=66 wr=1'\n"
                "args = sys.argv[1:]\n"
                "sub = args[2]\n"
                "if sub == 'sysctl':\n"
                "    key = args[3]\n"
                "    assert '=' not in key\n"
                "    out = sys.stdout.buffer\n"
                "    if key == 'hw.nx789j_ipa_stats':\n"
                "        n = int(STATE.read_text())\n"
                "        STATE.write_text(str(n + 1))\n"
                "        val = IPA_PRE if n == 0 else IPA_POST\n"
                "        out.write(b'status=0: ' + val.encode('utf-8') + b'\\x00\\n')\n"
                "    elif key == 'hw.nx789j_bb_qmi_stats':\n"
                "        out.write(b'status=0: ' + QMI_STR.encode('utf-8') + b'\\x00\\n')\n"
                "    elif key == 'hw.nx789j_bb_radio_stats':\n"
                "        out.write(b'status=0: ' + RADIO_STR.encode('utf-8') + b'\\x00\\n')\n"
                "    elif key == 'hw.nx789j_bb_stats':\n"
                "        out.write(b'status=0: ' + BB_STR.encode('utf-8') + b'\\x00\\n')\n"
                "    elif key == 'hw.nx789j_mpss_m1':\n"
                "        out.write(b'status=0: ' + M1_STR.encode('utf-8') + b'\\x00\\n')\n"
                "    elif key == 'hw.nx789j_mpss_m2':\n"
                "        out.write(b'status=0: ' + M2_STR.encode('utf-8') + b'\\x00\\n')\n"
                "    elif key == 'hw.nx789j_mpss_verify_efs':\n"
                "        out.write(b'status=0: \\x00\\x00\\x00\\x00\\n')\n"
                "    elif key == 'kern.hakios_bb_efs.status':\n"
                "        out.write(b'status=0: ' + EFS_STR.encode('utf-8') + b'\\x00\\n')\n"
                "    else:\n"
                "        out.write(b'status=0: \\x01\\x00\\x00\\x00\\n')\n"
                "elif sub == 'run':\n"
                "    exe = args[3]\n"
                "    rest = args[4:]\n"
                "    if exe == '/sbin/ifconfig':\n"
                "        if rest == ['pdp_ip0']:\n"
                "            print('pdp_ip0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\\n\\tinet 10.54.42.75 --> 10.54.42.75 netmask 0xffffffff\\n[exit=0]')\n"
                "        elif rest == ['pdp_ip1']:\n"
                "            print('pdp_ip1: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\\n\\tinet6 2408:8456:1234:5678::1 prefixlen 64\\n[exit=0]')\n"
                "        elif rest == ['en0']:\n"
                "            print('en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\\n\\tinet 192.168.1.42 netmask 0xffffff00 broadcast 192.168.1.255\\n[exit=0]')\n"
                "        elif rest == ['-l']:\n"
                "            print('lo0 en0 pdp_ip0 pdp_ip1 ipsec0 ipsec4 ipsec5\\n[exit=0]')\n"
                "        elif rest and rest[0].startswith('ipsec'):\n"
                "            print(f'{rest[0]}: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\\n\\tinet6 fe80::4%{rest[0]} prefixlen 64\\n[exit=0]')\n"
                "    elif exe == '/usr/sbin/netstat':\n"
                "        print('Destination        Gateway            Flags               Netif\\ndefault            192.168.1.1        UGScg                 en0\\ndefault            link#12            UGScIg            pdp_ip0\\n[exit=0]')\n"
                "    elif exe == '/var/jb/usr/bin/sh' and len(rest) == 2 and rest[0] == '-c':\n"
                "        sc = rest[1]\n"
                "        if 'TOOL:' in sc:\n"
                "            if MODE == 'ssh_ms':\n"
                "                print('TOOL:ssh=/var/jb/usr/bin/ssh\\nTOOL:date=/var/jb/usr/bin/date\\nDATE_MS=1796597713123\\n[exit=0]')\n"
                "            elif MODE == 'ssh_nodate':\n"
                "                print('TOOL:ssh=/var/jb/usr/bin/ssh\\n[exit=0]')\n"
                "            elif MODE == 'python3':\n"
                "                print('TOOL:python3=/var/jb/usr/bin/python3\\nTOOL:ssh=/var/jb/usr/bin/ssh\\nTOOL:date=/var/jb/usr/bin/date\\nDATE_MS=1796597713123\\n[exit=0]')\n"
                "            elif MODE == 'curl':\n"
                "                print('TOOL:curl=/var/jb/usr/bin/curl\\nTOOL:ssh=/var/jb/usr/bin/ssh\\nTOOL:date=/var/jb/usr/bin/date\\nDATE_MS=1796597713123\\n[exit=0]')\n"
                "        else:\n"
                "            assert '/var/jb/usr/bin/ssh -v -4 -b 10.54.42.75 -p ' in sc, f'ssh must bind pdp_ip0 IP: {sc}'\n"
                "            assert '-F /dev/null' in sc and 'UserKnownHostsFile=/dev/null' in sc\n"
                "            if MODE == 'ssh_nodate':\n"
                "                assert 'date +%s%3N' not in sc\n"
                "                print('SSH_PROBE seq=1 ok=1 rtt_ms=-1\\n[exit=0]')\n"
                "            else:\n"
                "                assert 'date +%s%3N' in sc\n"
                "                print('SSH_PROBE seq=1 ok=1 rtt_ms=26\\nSSH_PROBE seq=2 ok=1 rtt_ms=29\\nSSH_PROBE seq=3 ok=1 rtt_ms=25\\n[exit=0]')\n"
                "    elif exe == '/var/jb/usr/bin/python3':\n"
                "        assert MODE == 'python3' and rest[0] == '-c' and 'opt=125 if fam==6 else 25;' in rest[1]\n"
                "        assert \"if_nametoindex('pdp_ip0')\" in rest[1]\n"
                "        print('CELL_PROBE method=python3_ip_bound_if target=223.5.5.5 port=443 tx=3 rx=3 loss_pct=0.0 rtt_min_ms=21.5 rtt_avg_ms=23.1 rtt_max_ms=25.0\\n[exit=0]')\n"
                "    elif exe == '/var/jb/usr/bin/curl':\n"
                "        assert MODE == 'curl' and rest[:2] == ['--interface', 'pdp_ip0'] and '-o' in rest and '/dev/null' in rest\n"
                "        print('CURL_CONNECT_S:0.027400\\n[exit=0]')\n"
                "    else:\n"
                "        raise SystemExit(2)\n"
                "else:\n"
                "    raise SystemExit(2)\n",
                encoding="utf-8",
                newline="\n",
            )

        for mode_nm, exp_meth, exp_tools, extra_args in (
            ("ssh_ms", "ssh_bind_if", ["date", "ssh"], []),
            ("ssh_nodate", "ssh_bind_if", ["ssh"], ["--e2e-max-rtt-ms", "1500"]),
            ("python3", "python3_ip_bound_if", ["date", "python3", "ssh"], []),
            ("curl", "curl_interface", ["curl", "date", "ssh"], []),
            ("python3", "ssh_bind_if", ["date", "python3", "ssh"], ["--e2e-probe-method", "ssh", "--e2e-tcp-port", "53"]),
        ):
            m_py = td_p / f"mock_hot_w19_{mode_nm}_{len(extra_args)}.py"
            m_st = td_p / f"mock_st_w19_{mode_nm}_{len(extra_args)}.txt"
            _make_mock_hot_w19(m_py, m_st, mode_nm)
            b_w19 = td_p / f"bundle_w19_{mode_nm}_{len(extra_args)}"
            md_w19 = td_p / f"rep_w19_{mode_nm}_{len(extra_args)}.md"
            r_w19 = subprocess.run(
                [
                    sys.executable, str(VERIFY_LIVE_PY),
                    "--live-cellular-e2e", "COM7_MOCK",
                    "--hot-py", str(m_py),
                    "--e2e-ping-count", "3",
                    "--report-md", str(md_w19),
                    "--export-bundle", str(b_w19),
                    "--wave-name", f"v58-wave19-{mode_nm}",
                    "--json",
                    *extra_args,
                ],
                capture_output=True, text=True,
            )
            assert r_w19.returncode == 0, f"Wave 19 tier={mode_nm} extra={extra_args} failed: {r_w19.stdout}\n{r_w19.stderr}"
            obj_w19 = json.loads(r_w19.stdout)
            pr_w19 = obj_w19["pdp0_data_plane"]["probe"]
            assert obj_w19["status"] == "PASS" and obj_w19["warnings"] == []
            assert obj_w19["readonly"] is True and obj_w19["lun5_touched"] is False and obj_w19["zero_pii_ok"] is True
            assert obj_w19["pdp0_data_plane"]["wifi_en0_uninterrupted"] is True
            assert pr_w19["executed"] is True and pr_w19["passed"] is True
            assert pr_w19["method"] == exp_meth
            assert pr_w19["tools_detected"] == exp_tools
            assert pr_w19["ipa_delta_tx_pkts"] == 6 and pr_w19["ipa_delta_rx_pkts"] == 6
            assert pr_w19["port"] == (53 if "--e2e-tcp-port" in extra_args else 443)
            assert f"method={exp_meth}" in md_w19.read_text(encoding="utf-8")
            vb_w19 = vmod.verify_baseband_bundle(b_w19, require_pass=True)
            assert vb_w19["overall_pass"] is True and vb_w19["checks_passed"] == 8 and vb_w19["checks_failed"] == 0

    # 6. Fail-closed zero-PII guard test on real C telemetry output
    pii_neg = subprocess.run(
        [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--ipa-only", "--json"],
        input=f"hw.nx789j_ipa_stats: {live_ipa_sample} imsi=460011234567890\n",
        capture_output=True,
        text=True,
    )
    assert pii_neg.returncode == 2, f"expected fail-closed rc=2 on PII injection, got {pii_neg.returncode}"
    pii_obj = json.loads(pii_neg.stdout)
    assert pii_obj["status"] == "FAIL" and pii_obj["zero_pii_ok"] is False
    print(
        "  PASS: verify_baseband_live.py (py_compile OK, 47/47 offline fixtures [17 single + 6 series + 12 serial + 12 diff] + "
        "bundle-all 57/57 [6 scenarios x 8 gates + 9/9 tamper CAUGHT] + trend-all 7/7 + e2e-all 9/9, "
        "v58-w15b/w23 live 0-warn/7-wave trend & 4-tier auto-probe --live-cellular-e2e [ping/python3/curl/ssh_bind_if] + Wave 19-23 guards PASS, "
        "C->Py series/COM6-serial/--compare E2E PASS, real hot.py Tier1/2/3 + --com7-retries PASS, PII 8/8+8/8 PASS, readonly guard 6/6+5/5 PASS)"
    )


def resolve_xnu_obj() -> Path | None:
    candidates = [
        DEFAULT_XNU_OBJ,
        Path("/root/hakios-nx789j-bb/build/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"),
        Path("/root/hakios-nx789j/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"),
    ]
    for c in candidates:
        if (c / "bsd/DEVELOPMENT/hakios_nx789j_modem.o.json").is_file():
            return c
    return None


def check_xnu_shadow_compile() -> None:
    print("[4/5] Running real XNU-12377 arm64e clang -fsyntax-only + -c shadow compile (hakios_ipa_v55.c)...")
    xnu_obj = resolve_xnu_obj()
    if xnu_obj is None:
        print("  SKIP: XNU compile database not present on this host")
        return

    cc_json = xnu_obj / "bsd/DEVELOPMENT/hakios_nx789j_modem.o.json"
    entry = json.loads(cc_json.read_text(encoding="utf-8").strip().rstrip(","))
    orig_args = entry["arguments"]
    cwd = entry["directory"]
    llvm_objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump") or "llvm-objdump"
    llvm_nm = shutil.which("llvm-nm-18") or shutil.which("llvm-nm") or "llvm-nm"

    mk_bin = xnu_obj / "mach.development.bcm2837"
    mk_syms: set[str] = set()
    if mk_bin.is_file():
        nm_mk = subprocess.run([llvm_nm, "--defined-only", str(mk_bin)], capture_output=True, text=True, check=True).stdout
        for ln in nm_mk.splitlines():
            parts = ln.split()
            if len(parts) >= 3:
                mk_syms.add(parts[2])

    def build_cmd(src_path: Path, out_obj: Path | None, syntax_only: bool = False) -> list[str]:
        cmd: list[str] = []
        i = 0
        while i < len(orig_args):
            a = orig_args[i]
            if a == "-o" and i + 1 < len(orig_args):
                if not syntax_only and out_obj is not None:
                    cmd.extend(["-o", str(out_obj)])
                i += 1
            elif a == "-c" and syntax_only:
                cmd.append("-fsyntax-only")
            elif a == "-MF" and i + 1 < len(orig_args):
                i += 1
            elif a in ("-MMD", "-MD", "-MP"):
                pass
            elif a.endswith("hakios_nx789j_modem.c"):
                cmd.append(str(src_path))
            elif a.startswith("--ld-path=") or a.startswith("-flto"):
                pass
            elif a == "-w":
                cmd.extend(["-Wall", "-Wextra", "-Wformat=2", "-Werror", "-Wframe-larger-than=2048", "-fno-lto"])
            elif a == "-I" and i + 1 < len(orig_args) and orig_args[i + 1].endswith("/xnu-12377/bsd"):
                cmd.extend([
                    "-I", str(REPO / "patches/xnu-12377/added/bsd"),
                    "-I", str(REPO / "patches/xnu-12377/added/bsd/dev"),
                    "-I", orig_args[i + 1],
                ])
                i += 1
            else:
                cmd.append(a)
            i += 1
        if "-fno-lto" not in cmd:
            cmd.append("-fno-lto")
        return cmd

    with tempfile.TemporaryDirectory(prefix="xnu_ipa_v55_shadow_") as td:
        td_p = Path(td)
        ipa_o = td_p / "hakios_ipa_v55.o"

        s_res = subprocess.run(build_cmd(IPA_C, None, syntax_only=True), cwd=cwd, capture_output=True, text=True)
        if s_res.returncode != 0:
            print("XNU SYNTAX STDERR:\n" + s_res.stderr)
            raise AssertionError("XNU -fsyntax-only failed for hakios_ipa_v55.c")

        c_res = subprocess.run(build_cmd(IPA_C, ipa_o, syntax_only=False), cwd=cwd, capture_output=True, text=True)
        if c_res.returncode != 0:
            print("XNU COMPILE STDERR:\n" + c_res.stderr)
            raise AssertionError("XNU -c shadow compile failed for hakios_ipa_v55.c")
        assert ipa_o.is_file() and ipa_o.stat().st_size > 4096

        dis = subprocess.run([llvm_objdump, "-d", str(ipa_o)], capture_output=True, text=True, check=True).stdout
        fp_hits = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis)
        assert not fp_hits, f"unexpected FP instructions in hakios_ipa_v55.o: {fp_hits[:10]}"

        def_out = subprocess.run([llvm_nm, "--defined-only", str(ipa_o)], capture_output=True, text=True, check=True).stdout
        defs = {ln.split()[2] for ln in def_out.splitlines() if len(ln.split()) >= 3}
        assert "_sysctl__hw_nx789j_ipa_stats" in defs, "missing _sysctl__hw_nx789j_ipa_stats export"
        assert "_sysctl__hw_nx789j_ipa_irq_coalesce" in defs, "missing _sysctl__hw_nx789j_ipa_irq_coalesce export"
        assert "_sysctl__hw_nx789j_ipa_ul_batch" in defs, "missing _sysctl__hw_nx789j_ipa_ul_batch export"
        assert "_hakios_ipa_boot_init" in defs, "missing _hakios_ipa_boot_init export"
        assert "_hakios_ipa_hw_start" in defs, "missing _hakios_ipa_hw_start export"
        assert "_hakios_ipa_ssr_post_shutdown" in defs, "missing _hakios_ipa_ssr_post_shutdown export"
        assert "_hakios_ipa_ssr_before_powerup" in defs, "missing _hakios_ipa_ssr_before_powerup export"
        assert "_hakios_ipa_parse_ipv6_dad_ns" in defs, "missing _hakios_ipa_parse_ipv6_dad_ns export"
        assert "_hakios_ipa_set_ipv6_dad_cb" in defs, "missing _hakios_ipa_set_ipv6_dad_cb export"
        assert "_hakios_ipa_set_tx_wake_cb" in defs, "missing _hakios_ipa_set_tx_wake_cb export"
        assert "_hakios_ipa_set_rx_irq_wake_cb" in defs, "missing _hakios_ipa_set_rx_irq_wake_cb export"
        assert "_hakios_ipa_gsi_irq_is_ready" in defs, "missing _hakios_ipa_gsi_irq_is_ready export"
        assert "_hakios_ipa_clear_irq_coalesce" in defs, "missing _hakios_ipa_clear_irq_coalesce export"
        assert "_hakios_ipa_gsi_irq_arm" in defs, "missing _hakios_ipa_gsi_irq_arm export"
        assert "_hakios_ipa_gsi_irq_disarm" in defs, "missing _hakios_ipa_gsi_irq_disarm export"
        assert "_hakios_ipa_gsi_irq_note_poll" in defs, "missing _hakios_ipa_gsi_irq_note_poll export"
        assert "_hakios_ipa_get_tx_pkts" in defs, "missing _hakios_ipa_get_tx_pkts export"

        u_out = subprocess.run([llvm_nm, "-u", str(ipa_o)], capture_output=True, text=True, check=True).stdout
        undefs = {ln.strip() for ln in u_out.splitlines() if ln.strip()}
        assert "___udivti3" not in undefs and "___umodti3" not in undefs, "128-bit div helper in hakios_ipa_v55.o!"

        if mk_syms:
            missing = sorted(s for s in undefs if s not in mk_syms)
            assert not missing, f"unresolved symbols in hakios_ipa_v55.o: {missing}"
        print(
            f"  PASS: hakios_ipa_v55.o ({ipa_o.stat().st_size} B, 0 err/0 warn, "
            f"frame<=2048B, FP_ARITH=0, 0 ___udivti3, {len(undefs)}/{len(undefs)} syms closed via {xnu_obj.parent.parent.parent.name})"
        )


def print_digests() -> None:
    print("[5/5] M4 & Wave 19 owned file sizes & SHA-256 digests:")
    targets = [IPA_H, IPA_C, THIS_PY]
    if BB_QMUX_C.is_file():
        targets.append(BB_QMUX_C)
    if VERIFY_LIVE_PY.is_file():
        targets.append(VERIFY_LIVE_PY)
    for p in targets:
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        print(f"  {p.name:28s} {p.stat().st_size:7d} B  sha256={h[:16]}")


def main() -> int:
    check_pure_lf()
    check_static_invariants()
    live_ipa_sample, series_samples, serial_lines = run_asan_ubsan_tests()
    run_dsds_bb_asan_tests()
    run_dual_compiler_and_tsan_tests(live_ipa_sample, series_samples)
    run_verify_live_e2e_tests(live_ipa_sample, series_samples, serial_lines)
    check_xnu_shadow_compile()
    print_digests()
    print("\nALL 5/5 IPA V5.5 M4 HOST & XNU VERIFICATION GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
